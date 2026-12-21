//! Incremental register maintenance, correction ordering, availability, and provenance tests.

use super::*;

pub(super) fn correction_outcome(
    kernel: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    intent: &Intent,
    expected: Result<&str, &'static str>,
) -> Option<usize> {
    let usd = kernel.book.units.lookup("USD").unwrap();
    let head = kernel.db.frontier().unwrap();
    let actual = kernel_post(kernel, intent, usd, refs);
    let reference = oracle.post(intent);
    match expected {
        Ok(period) => {
            let index = refs.len();
            assert_eq!(
                reference,
                Verdict::Posted {
                    index,
                    period: period.into()
                },
                "{intent:?}"
            );
            let posted = actual.expect("kernel admits the specified lawful correction");
            assert_eq!(posted.period(), Some(period));
            refs.push(posted.entry_ref());
            Some(index)
        }
        Err(code) => {
            assert_eq!(reference, Verdict::Refused { code }, "{intent:?}");
            assert_eq!(actual.unwrap_err().code, code, "{intent:?}");
            assert_eq!(kernel.db.frontier().unwrap(), head, "refusal wrote nothing");
            None
        }
    }
}

/// One Reclassification of `refs[target]` on both engines (fa-xvba): the
/// kernel receives the intent with a `Reclassifies` supersession, the oracle
/// [`Oracle::reclassify`]; both give `expected`, and a refusal writes nothing.
pub(super) fn reclass_outcome(
    kernel: &mut Kernel,
    oracle: &mut Oracle,
    refs: &mut Vec<EntryRef>,
    intent: &Intent,
    target: usize,
    expected: Result<&str, &'static str>,
) -> Option<usize> {
    let usd = kernel.book.units.lookup("USD").unwrap();
    let head = kernel.db.frontier().unwrap();
    let mut req = kernel_request(kernel, intent, usd, refs);
    req.proposal.supersession = vec![Supersession {
        target: refs[target],
        kind: SupersessionKind::Reclassifies,
        reason_code: intent.supersession_reason,
    }];
    let ctx = kernel.ctx();
    let db = &mut kernel.db;
    let book = &kernel.book;
    let actual = kernel
        .runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel");
    let reference = oracle.reclassify(intent, target);
    match expected {
        Ok(period) => {
            let index = refs.len();
            assert_eq!(
                reference,
                Verdict::Posted {
                    index,
                    period: period.into()
                },
                "{intent:?}"
            );
            let posted = actual.expect("kernel admits the reclassification");
            assert_eq!(posted.period(), Some(period));
            refs.push(posted.entry_ref());
            Some(index)
        }
        Err(code) => {
            assert_eq!(reference, Verdict::Refused { code }, "{intent:?}");
            assert_eq!(actual.unwrap_err().code, code, "{intent:?}");
            assert_eq!(kernel.db.frontier().unwrap(), head, "refusal wrote nothing");
            None
        }
    }
}

pub(super) fn correction_period_order_and_reasons_match_independent_oracle_across_seeds() {
    for seed in [7, 0x529a_4571, 0x9812_73bb] {
        let (mut kernel, mut oracle, _) = setup();
        let mut rng = Rng(seed);
        for (step, period) in [
            "FY2026-OPEN",
            "FY2026-P01",
            "FY2026-P03",
            "FY2026-P04",
            "FY2026-P05",
            "FY2026-P12",
            "FY2026-A1",
        ]
        .into_iter()
        .enumerate()
        {
            open_period(&mut kernel, &mut oracle, period, step as u64);
        }
        let ctx = kernel.ctx();
        kernel
            .runtime
            .block_on(create_periods(
                &mut kernel.db,
                &ctx,
                &kernel.book,
                2027,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &kernel.book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        oracle.create_periods(2027);
        open_period(&mut kernel, &mut oracle, "FY2027-P01", 8);
        let mut refs = Vec::new();
        for n in 0..6 {
            let amount = i128::from(rng.below(1_000_000)) + 1;
            let original = maintenance_intent(
                "Original",
                DateDay::parse("2026-04-15").unwrap(),
                amount,
                &format!("order-original-{n}"),
            );
            let target = correction_outcome(
                &mut kernel,
                &mut oracle,
                &mut refs,
                &original,
                Ok("FY2026-P04"),
            )
            .unwrap();
            let mut reversal = original.clone();
            reversal.class = "Reversal".into();
            reversal.key = format!("order-reversal-{n}").into_bytes();
            reversal.reverses = Some(target);
            reversal.supersession_reason = if n % 2 == 0 { 2 } else { 4 };
            for leg in &mut reversal.legs {
                leg.side = leg.side.flipped();
            }
            reversal.date = DateDay::parse("2026-03-31").unwrap();
            correction_outcome(
                &mut kernel,
                &mut oracle,
                &mut refs,
                &reversal,
                Err("FA-REF-053"),
            );
            let chosen_reason = reversal.supersession_reason;
            // 12 (ScheduledAccrualReversal) is reserved for the scheduler (fa-cvg).
            for invalid_reason in [0, 12, u16::MAX] {
                reversal.supersession_reason = invalid_reason;
                correction_outcome(
                    &mut kernel,
                    &mut oracle,
                    &mut refs,
                    &reversal,
                    Err("FA-REF-054"),
                );
            }
            reversal.supersession_reason = chosen_reason;
            let (day, period) = if n % 2 == 0 {
                ("2026-04-01", "FY2026-P04")
            } else {
                ("2026-05-01", "FY2026-P05")
            };
            reversal.date = DateDay::parse(day).unwrap();
            correction_outcome(&mut kernel, &mut oracle, &mut refs, &reversal, Ok(period));
            reversal.supersession_reason = 9;
            correction_outcome(
                &mut kernel,
                &mut oracle,
                &mut refs,
                &reversal,
                Err("FA-REF-052"),
            );
        }
        let mut opening = maintenance_intent(
            "Adjusting",
            DateDay::parse("2026-01-01").unwrap(),
            i128::from(rng.below(10_000)) + 1,
            "opening-order",
        );
        opening.discriminator = Some("FY2026-OPEN".into());
        let target = correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &opening,
            Ok("FY2026-OPEN"),
        )
        .unwrap();
        opening.class = "Reversal".into();
        opening.key = b"reverse-opening-order".to_vec();
        opening.reverses = Some(target);
        opening.date = DateDay::parse("2026-01-02").unwrap();
        opening.discriminator = None;
        for leg in &mut opening.legs {
            leg.side = leg.side.flipped();
        }
        correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &opening,
            Ok("FY2026-P01"),
        );
        let mut adjusted = maintenance_intent(
            "Original",
            DateDay::parse("2026-12-31").unwrap(),
            i128::from(rng.below(10_000)) + 1,
            "adjustment-order",
        );
        adjusted.discriminator = Some("FY2026-A1".into());
        correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &adjusted,
            Err("FA-REF-010"),
        );
        adjusted.class = "Adjusting".into();
        let target = correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &adjusted,
            Ok("FY2026-A1"),
        )
        .unwrap();
        adjusted.class = "Reversal".into();
        adjusted.key = b"reverse-adjustment-order".to_vec();
        adjusted.reverses = Some(target);
        for leg in &mut adjusted.legs {
            leg.side = leg.side.flipped();
        }
        correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &adjusted,
            Err("FA-REF-010"),
        );
        adjusted.discriminator = None;
        correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &adjusted,
            Err("FA-REF-053"),
        );
        adjusted.date = DateDay::parse("2027-01-01").unwrap();
        correction_outcome(
            &mut kernel,
            &mut oracle,
            &mut refs,
            &adjusted,
            Ok("FY2027-P01"),
        );
        for period in [
            "FY2026-OPEN",
            "FY2026-P01",
            "FY2026-P03",
            "FY2026-P04",
            "FY2026-P05",
            "FY2026-P12",
            "FY2026-A1",
            "FY2027-P01",
        ] {
            let maintained = maintain(&mut kernel, period);
            maintained_matches_oracle(&maintained, &oracle, kernel.book.book_id);
        }
    }
}

pub(super) fn incremental_registers_consume_only_new_entries_and_release_the_original_period() {
    let (mut k, mut oracle, periods) = setup();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    open_period(&mut k, &mut oracle, &periods[3], 2);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let april = DateDay::from_ymd(2026, 4, 15).unwrap();
    maintain(&mut k, &periods[2]);
    maintain(&mut k, &periods[3]);
    let mut refs = Vec::new();
    for n in 1..=24 {
        let i = maintenance_intent("Original", march, n, &format!("inc-{n}"));
        refs.push(kernel_post(&mut k, &i, usd, &refs).unwrap().entry_ref());
        assert!(matches!(oracle.post(&i), Verdict::Posted { .. }));
        let result = maintain(&mut k, &periods[2]);
        maintained_matches_oracle(&result, &oracle, k.book.book_id);
        assert_eq!(
            result.entries_decoded, 1,
            "prior entries must not be decoded again"
        );
        assert_eq!(result.fold.entries, n as u64);
        let head = k.db.frontier().unwrap();
        assert!(!maintain(&mut k, &periods[2]).wrote);
        assert_eq!(
            k.db.frontier().unwrap(),
            head,
            "no self-generated maintenance loop"
        );
    }
    // A reversal contributes opposite legs without removing the original.
    let mut reversal = maintenance_intent("Reversal", march, 1, "undo-first");
    for leg in &mut reversal.legs {
        leg.side = match leg.side {
            fa_reference::Side::Debit => fa_reference::Side::Credit,
            fa_reference::Side::Credit => fa_reference::Side::Debit,
        };
    }
    reversal.reverses = Some(0);
    refs.push(
        kernel_post(&mut k, &reversal, usd, &refs)
            .unwrap()
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&reversal), Verdict::Posted { .. }));
    let reversed = maintain(&mut k, &periods[2]);
    maintained_matches_oracle(&reversed, &oracle, k.book.book_id);
    assert_eq!(reversed.entries_decoded, 1);
    assert_eq!(reversed.fold.entries, 25);
    assert_eq!(reversed.fold.cells.len(), 2);
    assert!(
        reversed
            .fold
            .cells
            .iter()
            .all(|c| c.debits + c.credits == 301)
    );
    // Several holds arrive before one advance; the two columns remain distinct.
    let first_hold = refs.len();
    for n in 0..3 {
        let i = maintenance_intent("Pending", march, 80, &format!("hold-{n}"));
        refs.push(kernel_post(&mut k, &i, usd, &refs).unwrap().entry_ref());
        assert!(matches!(oracle.post(&i), Verdict::Posted { .. }));
    }
    let held = maintain(&mut k, &periods[2]);
    assert_eq!(held.entries_decoded, 3);
    maintained_matches_oracle(&held, &oracle, k.book.book_id);
    assert_eq!(held.fold.pending.len(), 2);
    assert!(
        held.fold
            .pending
            .iter()
            .all(|c| c.debits + c.credits == 240)
    );
    let mut partial = maintenance_intent("Resolution", april, 60, "partial");
    partial.resolves = Some(Resolve {
        target: first_hold,
        posts: Some(vec![0, 1]),
    });
    refs.push(
        kernel_post(&mut k, &partial, usd, &refs)
            .unwrap()
            .entry_ref(),
    );
    assert!(matches!(oracle.post(&partial), Verdict::Posted { .. }));
    let released = maintain(&mut k, &periods[2]);
    maintained_matches_oracle(&released, &oracle, k.book.book_id);
    assert_eq!(released.fold.pending.len(), 2);
    assert!(
        released
            .fold
            .pending
            .iter()
            .all(|c| c.debits + c.credits == 160)
    );
    let posted = maintain(&mut k, &periods[3]);
    maintained_matches_oracle(&posted, &oracle, k.book.book_id);
    assert_eq!(posted.fold.cells.len(), 2);
    assert_eq!(posted.fold.entries, 1);
    assert!(posted.fold.cells.iter().all(|c| c.debits + c.credits == 60));
    // Empty-legged cross-period voids release the full remaining reservations.
    for target in [first_hold + 1, first_hold + 2] {
        let mut void = maintenance_intent("Resolution", april, 0, &format!("void-{target}"));
        void.resolves = Some(Resolve {
            target,
            posts: None,
        });
        refs.push(kernel_post(&mut k, &void, usd, &refs).unwrap().entry_ref());
        assert!(matches!(oracle.post(&void), Verdict::Posted { .. }));
    }
    assert!(maintain(&mut k, &periods[2]).fold.pending.is_empty());
    maintained_matches_oracle(&maintain(&mut k, &periods[2]), &oracle, k.book.book_id);
    maintained_matches_oracle(&maintain(&mut k, &periods[3]), &oracle, k.book.book_id);
    // Recovery replaces the derived values but leaves the exact fold unchanged.
    let before = fold_period(&k.db, &k.book, &periods[2]).unwrap();
    let ctx = k.ctx();
    let rebuilt = k
        .runtime
        .block_on(fa_registers::rebuild(&mut k.db, &ctx, &k.book, &periods[2]))
        .unwrap();
    assert!(rebuilt.rebuilt);
    assert_eq!(rebuilt.fold, before);
    assert_eq!(maintain(&mut k, &periods[2]).fold, before);
}

pub(super) fn incremental_pending_overflow_can_resolve_before_the_consumed_frontier() {
    pending_overflow_history(false);
}

pub(super) fn atomic_pending_overflow_rebuild_preserves_the_consumed_frontier() {
    pending_overflow_history(true);
}

fn pending_overflow_history(atomic_release: bool) {
    for cached_hold in [false, true] {
        let (mut k, mut oracle, periods) = setup();
        let period = &periods[2];
        open_period(&mut k, &mut oracle, period, 1);
        let usd = k.book.units.lookup("USD").unwrap();
        let date = DateDay::from_ymd(2026, 3, 15).unwrap();
        let mut refs = Vec::new();
        let large = maintenance_intent("Pending", date, i128::MAX, "large-hold");
        refs.push(kernel_post(&mut k, &large, usd, &refs).unwrap().entry_ref());
        assert!(matches!(oracle.post(&large), Verdict::Posted { .. }));
        if cached_hold {
            maintained_matches_oracle(&maintain(&mut k, period), &oracle, k.book.book_id);
        }
        let small = maintenance_intent("Pending", date, 1, "small-hold");
        let before = k.db.frontier().unwrap();
        let refusal = kernel_post(&mut k, &small, usd, &refs).unwrap_err();
        assert_eq!(refusal.code, "FA-REF-198", "{refusal}");
        assert_eq!(oracle.post(&small), Verdict::Refused { code: "FA-REF-198" });
        // Even unlimited accounts have representability bounds. Refusing
        // before publication preserves both the journal and cached cursor.
        let at_cap = fold_period(&k.db, &k.book, period).unwrap();
        assert_eq!(at_cap.pending.len(), 2);
        assert!(
            at_cap
                .pending
                .iter()
                .all(|cell| cell.debits.checked_add(cell.credits) == Some(i128::MAX))
        );
        assert_eq!(k.db.frontier().unwrap(), before);

        let mut release = maintenance_intent("Resolution", date, 0, "release-large-hold");
        release.resolves = Some(Resolve {
            target: 0,
            posts: None,
        });
        let small_target = if atomic_release {
            let resolution_vid = fa_journal::rows::resolution_vid(refs[0].vid);
            let mut small = small;
            for step in 0u64.. {
                let candidate = format!("small-hold-{step}").into_bytes();
                if fa_model::entry_vid(k.book.book_id, &PRINCIPAL.0.to_le_bytes(), &candidate).0
                    < resolution_vid.0
                {
                    small.key = candidate;
                    break;
                }
            }
            // One atomic frontier releases the large hold and admits the small
            // one. The small VId comes first, deliberately exercising the
            // incremental tail's exact full-fold fallback on transient overflow.
            let batch = [small.clone(), release.clone()];
            let posted = kernel_batch(&mut k, "release-and-rebook", &batch, usd, &refs).unwrap();
            let target = refs.len();
            refs.extend(posted.entries);
            assert!(matches!(
                oracle.post_batch(b"release-and-rebook", &batch),
                fa_reference::BatchVerdict::Posted { .. }
            ));
            target
        } else {
            refs.push(
                kernel_post(&mut k, &release, usd, &refs)
                    .unwrap()
                    .entry_ref(),
            );
            assert!(matches!(oracle.post(&release), Verdict::Posted { .. }));
            // The rejected key is unconsumed. A later commit admits this exact
            // original proposal once the earlier release has freed its capacity.
            let target = refs.len();
            refs.push(kernel_post(&mut k, &small, usd, &refs).unwrap().entry_ref());
            assert!(matches!(oracle.post(&small), Verdict::Posted { .. }));
            target
        };

        let recovered = maintain(&mut k, period);
        if atomic_release {
            assert!(recovered.rebuilt, "cached_hold={cached_hold}");
        } else {
            // Separate commits have no transient over-capacity prefix: a cold
            // cursor replays from origin, and a cached one decodes just the two
            // new entries, without invoking the full-fold fallback.
            assert!(!recovered.rebuilt, "cached_hold={cached_hold}");
            if cached_hold {
                assert_eq!(recovered.entries_decoded, 2);
            } else {
                assert!(recovered.entries_decoded >= 3);
            }
        }
        maintained_matches_oracle(&recovered, &oracle, k.book.book_id);
        assert_eq!(recovered.fold.pending.len(), 2);
        assert!(
            recovered
                .fold
                .pending
                .iter()
                .all(|cell| cell.debits + cell.credits == 1)
        );
        assert!(!maintain(&mut k, period).wrote);

        release.key = b"release-small-hold".to_vec();
        release.resolves.as_mut().unwrap().target = small_target;
        kernel_post(&mut k, &release, usd, &refs).unwrap();
        assert!(matches!(oracle.post(&release), Verdict::Posted { .. }));
        let empty = maintain(&mut k, period);
        assert!(!empty.rebuilt);
        assert!(empty.fold.pending.is_empty());
        maintained_matches_oracle(&empty, &oracle, k.book.book_id);
    }
}

pub(super) fn atomic_pending_resolutions_agree_with_oracle_and_maintained_registers() {
    for resolution_first_in_journal in [false, true] {
        let (mut k, mut oracle, periods) = setup_reservation_limits();
        let (march, april) = (&periods[2], &periods[3]);
        open_period(&mut k, &mut oracle, march, 1);
        open_period(&mut k, &mut oracle, april, 2);
        let usd = k.book.units.lookup("USD").unwrap();
        let held_on = DateDay::from_ymd(2026, 3, 15).unwrap();
        let resolved_on = DateDay::from_ymd(2026, 4, 10).unwrap();
        let mut refs = Vec::new();
        maintain(&mut k, march);
        maintain(&mut k, april);
        for (held_amount, amount) in [(150, 0), (150, 60), (i128::MAX, 0)] {
            let mut hold = maintenance_intent("Pending", held_on, held_amount, "atomic-hold");
            hold.key = (0..256u64)
                .find_map(|nonce| {
                    let key = format!("atomic-hold-{held_amount}-{amount}-{nonce}").into_bytes();
                    let vid = fa_model::entry_vid(k.book.book_id, &PRINCIPAL.0.to_le_bytes(), &key);
                    ((fa_journal::rows::resolution_vid(vid).0 < vid.0)
                        == resolution_first_in_journal)
                        .then_some(key)
                })
                .expect("cover the requested VId order within the fixture budget");
            let mut release = maintenance_intent(
                "Resolution",
                resolved_on,
                amount,
                &format!("atomic-resolution-{held_amount}-{amount}"),
            );
            release.resolves = Some(Resolve {
                target: refs.len(),
                posts: (amount != 0).then(|| vec![0, 1]),
            });
            let mut extended = refs.clone();
            extended.push(predicted_ref(&k, &hold, usd, &refs));
            let members = [hold, release];
            let batch_key = format!("atomic-pair-{held_amount}-{amount}");
            let before = k.db.frontier().unwrap();
            let historical =
                fa_registers::fold_period_at(&k.db, &k.book, march, Some(before)).unwrap();
            let historical_availability =
                verify_availability(&k.db, &k.book, Some(before)).unwrap();
            let posted = kernel_batch(&mut k, &batch_key, &members, usd, &extended).unwrap();
            assert_eq!(posted.recorded_at.0, before.0 + 1);
            assert_eq!(
                posted.entries[1].vid < posted.entries[0].vid,
                resolution_first_in_journal
            );
            for reference in &posted.entries {
                assert_eq!(
                    fa_journal::post::read_entry(&k.db, reference.vid)
                        .unwrap()
                        .unwrap()
                        .1,
                    posted.recorded_at
                );
            }
            assert!(matches!(
                oracle.post_batch(batch_key.as_bytes(), &members),
                fa_reference::BatchVerdict::Posted { .. }
            ));
            refs.extend(posted.entries);
            assert_eq!(
                fa_registers::fold_period_at(&k.db, &k.book, march, Some(before)).unwrap(),
                historical,
                "atomic publication cannot expose an intermediate reservation"
            );
            assert_eq!(
                verify_availability(&k.db, &k.book, Some(before)).unwrap(),
                historical_availability
            );
            let before_verify = k.db.frontier().unwrap();
            let availability = verify_availability(&k.db, &k.book, None);
            assert_eq!(k.db.frontier().unwrap(), before_verify);
            let availability = availability.unwrap();
            assert!(availability.is_green(), "{availability:?}");
            assert_eq!(availability.accounts_checked, 2);
            assert_cell_in(&k, &oracle, "1000", None, 0);
            assert_cell_in(&k, &oracle, "6000", Some(march), 0);
            assert_cell_in(&k, &oracle, "6000", Some(april), 0);
            for period in [march, april] {
                let advance = maintain(&mut k, period);
                assert!(
                    !advance.rebuilt,
                    "same-commit ordering is handled in the delta fold"
                );
                assert!(advance.fold.pending.is_empty());
                assert!(advance.fold.pending_holds().is_empty());
                maintained_matches_oracle(&advance, &oracle, k.book.book_id);
                assert!(!maintain(&mut k, period).wrote);
            }
        }
    }
}

pub(super) fn availability_releases_prior_reservations_before_same_commit_births() {
    let (mut k, mut oracle, periods) = setup_reservation_limits();
    let march = &periods[2];
    open_period(&mut k, &mut oracle, march, 1);
    let usd = k.book.units.lookup("USD").unwrap();
    let date = DateDay::from_ymd(2026, 3, 15).unwrap();
    let mut refs = Vec::new();
    let large = maintenance_intent("Pending", date, i128::MAX, "availability-large");
    refs.push(kernel_post(&mut k, &large, usd, &refs).unwrap().entry_ref());
    assert!(matches!(oracle.post(&large), Verdict::Posted { .. }));
    let before = k.db.frontier().unwrap();
    let historical = verify_availability(&k.db, &k.book, Some(before)).unwrap();
    assert!(historical.is_green(), "{historical:?}");
    assert_eq!(historical.accounts_checked, 2);

    let mut release = maintenance_intent("Resolution", date, 0, "availability-release-large");
    release.resolves = Some(Resolve {
        target: 0,
        posts: None,
    });
    let resolution = fa_journal::rows::resolution_vid(refs[0].vid);
    let key = (0..256u64)
        .map(|n| format!("availability-small-{n}"))
        .find(|key| {
            fa_model::entry_vid(k.book.book_id, &PRINCIPAL.0.to_le_bytes(), key.as_bytes())
                < resolution
        })
        .expect("exercise the overflowing VId order, never select an easier order");
    let small = maintenance_intent("Pending", date, 1, &key);
    let members = [release, small];
    let posted = kernel_batch(
        &mut k,
        "availability-release-and-rebook",
        &members,
        usd,
        &refs,
    )
    .unwrap();
    assert_eq!(posted.recorded_at.0, before.0 + 1);
    assert!(posted.entries[1].vid < posted.entries[0].vid);
    assert!(matches!(
        oracle.post_batch(b"availability-release-and-rebook", &members),
        fa_reference::BatchVerdict::Posted { .. }
    ));
    let before_verify = k.db.frontier().unwrap();
    let availability = verify_availability(&k.db, &k.book, None);
    assert_eq!(k.db.frontier().unwrap(), before_verify);
    let availability = availability.unwrap();
    assert!(availability.is_green(), "{availability:?}");
    assert_eq!(availability.accounts_checked, 2);
    assert_cell_in(&k, &oracle, "1000", None, 0);
    assert_cell_in(&k, &oracle, "6000", Some(march), 0);
    assert_eq!(
        verify_availability(&k.db, &k.book, Some(before)).unwrap(),
        historical
    );

    // Valid atomic reservations must not excuse a damaged cell. Keep the
    // historical valid frontier while planting damage in this test's store.
    let valid_frontier = k.db.frontier().unwrap();
    let expense = account_vid(k.book.book_id, "6000");
    let cell = fa_journal::limit::cell_vid(expense, Some(march));
    let ctx = k.ctx();
    let mut damaged = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    damaged.set_vertex_property(cell, fa_model::symbols::property::GENERATION, None);
    k.runtime
        .block_on(async { k.db.write(&ctx.commit(), damaged).await })
        .unwrap();
    let drifted = verify_availability(&k.db, &k.book, None).unwrap();
    assert!(!drifted.is_green());
    assert!(drifted.drift.iter().any(|d| {
        d.code == "6000" && d.period.as_deref() == Some(march.as_str()) && d.stored.is_none()
    }));
    assert_eq!(
        verify_availability(&k.db, &k.book, Some(valid_frontier)).unwrap(),
        availability
    );

    // Append a canonical copy under a false resolution identity rather than
    // editing an existing journal object. The shared target validator must
    // refuse the forged/duplicate resolution before comparing derived cells.
    let original = k.db.vertex(posted.entries[0].vid).unwrap().unwrap();
    let forged = VId(u128::MAX);
    assert!(k.db.vertex(forged).unwrap().is_none());
    let mut duplicate = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    duplicate.create_vertex(
        forged,
        original.labels.to_vec(),
        fa_journal::rows::scalar_props(&original.props).unwrap(),
    );
    k.runtime
        .block_on(async { k.db.write(&ctx.commit(), duplicate).await })
        .unwrap();
    let error = verify_availability(&k.db, &k.book, None).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("invalid or duplicate pending resolution"),
        "{error}"
    );
    assert_eq!(
        verify_availability(&k.db, &k.book, Some(valid_frontier)).unwrap(),
        availability
    );
}

/// fa-715: a trial balance and a period activity at the head served from
/// maintained cells plus the exact tail equal the literal fold at every
/// step of a history of postings, holds and releases in four periods whose
/// registers advance at random points. The maintained path must actually
/// answer both.
pub(super) fn maintained_trial_balances_equal_the_literal_fold_at_every_step() {
    let (mut k, mut oracle, periods) = setup();
    for (i, code) in periods[..4].iter().enumerate() {
        open_period(&mut k, &mut oracle, code, 70_000 + i as u64);
    }
    let usd = k.book.units.lookup("USD").unwrap();
    let mut rng = Rng(0x0715_5EED_715A_0715);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut live_holds: Vec<(usize, DateDay)> = Vec::new();
    let selections: Vec<Vec<String>> = vec![
        vec![periods[0].clone()],
        vec![periods[1].clone()],
        vec![periods[3].clone()],
        vec![periods[0].clone(), periods[2].clone()],
    ];
    let mut maintained_reads = 0usize;
    let mut maintained_activity = 0usize;
    for step in 0..96u64 {
        let month = 1 + u8::try_from(rng.below(4)).expect("month");
        let date = DateDay::from_ymd(2026, month, 10).unwrap();
        let key = format!("tb-{step}");
        match rng.below(10) {
            0..=5 => {
                let amount = 1 + i128::from(rng.below(1_000));
                let intent = maintenance_intent("Original", date, amount, &key);
                let posted = kernel_post(&mut k, &intent, usd, &refs).expect("original posts");
                refs.push(posted.entry_ref());
            }
            6 | 7 => {
                let amount = 1 + i128::from(rng.below(1_000));
                let intent = maintenance_intent("Pending", date, amount, &key);
                let posted = kernel_post(&mut k, &intent, usd, &refs).expect("hold posts");
                live_holds.push((refs.len(), date));
                refs.push(posted.entry_ref());
            }
            8 if !live_holds.is_empty() => {
                let pick = usize::try_from(rng.below(live_holds.len() as u64)).expect("index");
                let (target, held_on) = live_holds.remove(pick);
                let mut release = maintenance_intent("Resolution", held_on, 0, &key);
                release.resolves = Some(Resolve {
                    target,
                    posts: None,
                });
                let posted = kernel_post(&mut k, &release, usd, &refs).expect("release posts");
                refs.push(posted.entry_ref());
            }
            _ => {
                let period = periods[usize::try_from(rng.below(4)).expect("period")].clone();
                maintain(&mut k, &period);
            }
        }
        for selection in &selections {
            let literal = trial_balance(&k.db, &k.book, selection).unwrap();
            let (served, how) =
                fa_registers::trial_balance_served(&k.db, &k.book, selection).unwrap();
            assert_eq!(
                served, literal,
                "step {step}, {selection:?}, served {how:?}"
            );
            if matches!(how, fa_registers::Served::Maintained(_)) {
                maintained_reads += 1;
            }
            let literal = period_activity(&k.db, &k.book, selection, None).unwrap();
            let (served, how) =
                fa_registers::period_activity_served(&k.db, &k.book, selection).unwrap();
            assert_eq!(
                served, literal,
                "step {step}, activity {selection:?}, served {how:?}"
            );
            if matches!(how, fa_registers::Served::Maintained(_)) {
                maintained_activity += 1;
            }
        }
    }
    assert!(maintained_reads > 0, "maintained cells never answered");
    assert!(
        maintained_activity > 0,
        "maintained cells never answered an activity read"
    );
}

/// fa-715 tail-work witness: 300 postings to a later period change neither
/// the answer nor the decoded tail; one new March posting is decoded once
/// per maintained contributing period. This counter excludes snapshot metadata
/// enumeration and the canonical-prefix scan used to prove unmaintained
/// periods empty; it is not a witness of total history-independent read work.
pub(super) fn a_maintained_head_read_decodes_only_its_tail_regardless_of_unrelated_history() {
    let (mut k, mut oracle, periods) = setup();
    let (january, march, april) = (periods[0].clone(), periods[2].clone(), periods[3].clone());
    for (i, code) in [&january, &march, &april].into_iter().enumerate() {
        open_period(&mut k, &mut oracle, code, 71_000 + i as u64);
    }
    let usd = k.book.units.lookup("USD").unwrap();
    let in_march = DateDay::from_ymd(2026, 3, 10).unwrap();
    let in_april = DateDay::from_ymd(2026, 4, 10).unwrap();
    let mut refs = Vec::new();
    let first = maintenance_intent("Original", in_march, 500, "march-0");
    refs.push(kernel_post(&mut k, &first, usd, &refs).unwrap().entry_ref());
    for i in 0..300 {
        let later = maintenance_intent("Original", in_april, 1 + i, &format!("april-{i}"));
        refs.push(kernel_post(&mut k, &later, usd, &refs).unwrap().entry_ref());
    }
    let selection = vec![march.clone()];
    let (_, cold) = fa_registers::trial_balance_served(&k.db, &k.book, &selection).unwrap();
    assert!(
        matches!(&cold, fa_registers::Served::Literal(reason) if reason.contains(&march)),
        "March has postings and no cells yet: {cold:?}"
    );
    maintain(&mut k, &january);
    maintain(&mut k, &march);
    let (served, how) = fa_registers::trial_balance_served(&k.db, &k.book, &selection).unwrap();
    assert_eq!(served, trial_balance(&k.db, &k.book, &selection).unwrap());
    assert_eq!(how.tail_length(), Some(0), "{how:?}");
    let second = maintenance_intent("Original", in_march, 7, "march-1");
    refs.push(
        kernel_post(&mut k, &second, usd, &refs)
            .unwrap()
            .entry_ref(),
    );
    let (served, how) = fa_registers::trial_balance_served(&k.db, &k.book, &selection).unwrap();
    assert_eq!(served, trial_balance(&k.db, &k.book, &selection).unwrap());
    assert_eq!(how.tail_length(), Some(2), "{how:?}");
}

/// fa-715 planted negative: a register cell whose amount no longer matches
/// its fold digest is never served. The read falls back to the literal fold
/// (the right answer) and `verify registers` reports the drift.
pub(super) fn a_drifted_register_cell_is_never_served() {
    use fa_model::symbols::{property, relation};

    let (mut k, mut oracle, periods) = setup();
    let march = periods[2].clone();
    open_period(&mut k, &mut oracle, &march, 72_000);
    let usd = k.book.units.lookup("USD").unwrap();
    let in_march = DateDay::from_ymd(2026, 3, 10).unwrap();
    let intent = maintenance_intent("Original", in_march, 500, "march-0");
    kernel_post(&mut k, &intent, usd, &[]).unwrap();
    maintain(&mut k, &march);
    let selection = vec![march.clone()];
    let literal = trial_balance(&k.db, &k.book, &selection).unwrap();
    let (served, how) = fa_registers::trial_balance_served(&k.db, &k.book, &selection).unwrap();
    assert_eq!(served, literal);
    assert!(
        matches!(how, fa_registers::Served::Maintained(_)),
        "{how:?}"
    );

    let cell = fa_registers::register_vid(
        k.book.book_id,
        &fa_registers::CellKey {
            account: account_vid(k.book.book_id, "6000"),
            unit_id: usd.0,
            period: march.clone(),
        },
    );
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.set_vertex_property(
        cell,
        property::DEBITS_POSTED,
        Some(rows::scalar_bytes("debits", 501i128.to_le_bytes().to_vec()).unwrap()),
    );
    let ctx = k.ctx();
    k.runtime
        .block_on(k.db.write(&ctx.commit(), write))
        .unwrap();
    let (served, how) = fa_registers::trial_balance_served(&k.db, &k.book, &selection).unwrap();
    assert!(matches!(how, fa_registers::Served::Literal(_)), "{how:?}");
    assert_eq!(served.rows, literal.rows, "the literal fold still answers");
    assert!(
        !fa_registers::verify_period(&k.db, &k.book, &march)
            .unwrap()
            .is_green()
    );
}

/// Historical reports read the register version that existed at their
/// coordinate, not the current maintained state. A cross-period partial
/// resolution releases the whole reservation only at its own recorded time.
pub(super) fn historical_maintained_reports_pin_cells_tail_and_pending_resolution() {
    let (mut k, mut oracle, periods) = setup();
    let (march, april) = (periods[2].clone(), periods[3].clone());
    open_period(&mut k, &mut oracle, &march, 73_000);
    open_period(&mut k, &mut oracle, &april, 73_001);
    let usd = k.book.units.lookup("USD").unwrap();
    let in_march = DateDay::from_ymd(2026, 3, 10).unwrap();
    let march_end = DateDay::from_ymd(2026, 3, 31).unwrap();
    let before_posting = DateDay::from_ymd(2026, 3, 9).unwrap();
    let in_april = DateDay::from_ymd(2026, 4, 10).unwrap();
    let selection = vec![march.clone()];
    let mut refs = Vec::new();
    for (class, amount, key) in [("Original", 500, "initial"), ("Pending", 80, "hold")] {
        let intent = maintenance_intent(class, in_march, amount, key);
        refs.push(
            kernel_post(&mut k, &intent, usd, &refs)
                .unwrap()
                .entry_ref(),
        );
    }
    let first = maintain(&mut k, &march);
    let mut snapshots = Vec::new();
    for step in 0..3 {
        if step == 1 {
            let intent = maintenance_intent("Original", in_march, 7, "tail");
            refs.push(
                kernel_post(&mut k, &intent, usd, &refs)
                    .unwrap()
                    .entry_ref(),
            );
        } else if step == 2 {
            let mut resolution = maintenance_intent("Resolution", in_april, 60, "partial");
            resolution.resolves = Some(Resolve {
                target: 1,
                posts: Some(vec![0, 1]),
            });
            refs.push(
                kernel_post(&mut k, &resolution, usd, &refs)
                    .unwrap()
                    .entry_ref(),
            );
        }
        let at = k.db.frontier().unwrap();
        snapshots.push((
            at,
            trial_balance_at(&k.db, &k.book, &selection, Some(at)).unwrap(),
            period_activity(&k.db, &k.book, &selection, Some(at)).unwrap(),
        ));
    }
    assert_eq!(
        snapshots[0].1.pending_unit_totals.get(&usd.0),
        Some(&(80, 80))
    );
    assert_eq!(
        snapshots[1].1.pending_unit_totals.get(&usd.0),
        Some(&(80, 80))
    );
    assert_eq!(
        snapshots[2].1.pending_unit_totals.get(&usd.0),
        Some(&(0, 0))
    );
    maintain(&mut k, &march);
    maintain(&mut k, &april);
    let late = maintenance_intent("Original", in_march, 888, "later-backdated");
    kernel_post(&mut k, &late, usd, &refs).unwrap();
    maintain(&mut k, &march);
    let head = k.db.frontier().unwrap();
    let cx = k.ctx();
    let mut history = fa_registers::ReportHistoryMemo::default();
    for (tail, (at, stock, activity)) in snapshots.into_iter().enumerate() {
        for (actual, expected) in [
            (
                fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(at))
                    .unwrap(),
                stock,
            ),
            (
                fa_registers::period_activity_served_at(&k.db, &k.book, &selection, Some(at))
                    .unwrap(),
                activity,
            ),
            (
                fa_registers::balance_as_of_served(
                    &k.db,
                    &cx.query(),
                    &k.book,
                    march_end,
                    Some(at),
                    Some(&mut history),
                )
                .unwrap(),
                fa_registers::balance_as_of(&k.db, &k.book, march_end, Some(at)).unwrap(),
            ),
        ] {
            let (report, served) = actual;
            assert_eq!(
                report.canonical_bytes().unwrap(),
                expected.canonical_bytes().unwrap()
            );
            assert_eq!(report, expected, "snapshot {}: {served:?}", at.0);
            assert_eq!(served.tail_length(), Some(tail), "{served:?}");
            assert!(matches!(
                served,
                fa_registers::Served::Maintained(ref rows)
                    if rows == &vec![(march.clone(), first.through, tail)]
            ));
        }
    }
    let (midperiod, served) = fa_registers::balance_as_of_served(
        &k.db,
        &cx.query(),
        &k.book,
        before_posting,
        Some(head),
        Some(&mut history),
    )
    .unwrap();
    assert!(matches!(served, fa_registers::Served::Literal(ref reason)
        if reason.contains("straddles 2026-03-09")));
    assert!(midperiod.rows.is_empty());
    assert_eq!(
        midperiod,
        fa_registers::balance_as_of(&k.db, &k.book, before_posting, Some(head)).unwrap()
    );
    assert_eq!(
        k.db.frontier().unwrap(),
        head,
        "historical reads never publish"
    );

    // The derived March boundary now claims March 9 is the period's last
    // day, which would include a March 10 posting from its maintained cells.
    let mut drift = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
    drift.set_vertex_property(
        fa_model::period_vid(&k.book.calendar.id, &march),
        fa_model::symbols::property::PERIOD_END,
        Some(fgdb_types::CanonicalScalar::Int(i64::from(in_march.0))),
    );
    k.runtime.block_on(k.db.write(&cx.commit(), drift)).unwrap();
    let (report, served) = fa_registers::balance_as_of_served(
        &k.db,
        &cx.query(),
        &k.book,
        before_posting,
        None,
        Some(&mut history),
    )
    .unwrap();
    assert!(matches!(served, fa_registers::Served::Literal(ref reason)
        if reason.contains("period dates differ from the book calendar")));
    assert!(report.rows.is_empty());
}

/// A later cache cannot serve an earlier unmaintained snapshot. Conversely,
/// later postings cannot make a historically empty period appear populated.
pub(super) fn historical_maintained_reports_use_literal_fallback_before_cache_publication() {
    let (mut k, mut oracle, periods) = setup();
    let march = periods[2].clone();
    open_period(&mut k, &mut oracle, &march, 74_000);
    let usd = k.book.units.lookup("USD").unwrap();
    let in_march = DateDay::from_ymd(2026, 3, 10).unwrap();
    let selection = vec![march.clone()];
    let empty_at = k.db.frontier().unwrap();
    let empty = trial_balance_at(&k.db, &k.book, &selection, Some(empty_at)).unwrap();
    kernel_post(
        &mut k,
        &maintenance_intent("Original", in_march, 123, "uncached"),
        usd,
        &[],
    )
    .unwrap();
    let uncached_at = k.db.frontier().unwrap();
    let uncached = trial_balance_at(&k.db, &k.book, &selection, Some(uncached_at)).unwrap();
    maintain(&mut k, &march);
    let (report, served) =
        fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(empty_at)).unwrap();
    assert_eq!(report, empty);
    assert_eq!(served.tail_length(), Some(0));
    let (report, served) =
        fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(uncached_at))
            .unwrap();
    assert_eq!(report, uncached);
    assert!(matches!(served, fa_registers::Served::Literal(_)));
    let (report, served) =
        fa_registers::period_activity_served_at(&k.db, &k.book, &selection, Some(uncached_at))
            .unwrap();
    assert_eq!(
        report,
        period_activity(&k.db, &k.book, &selection, Some(uncached_at)).unwrap()
    );
    assert!(matches!(served, fa_registers::Served::Literal(_)));
    let future = CommitSeq(k.db.frontier().unwrap().0.checked_add(1).unwrap());
    assert!(matches!(
        fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(future)),
        Err(fa_registers::RegisterError::InvalidSelection(_))
    ));
    assert!(matches!(
        fa_registers::period_activity_served_at(&k.db, &k.book, &selection, Some(future)),
        Err(fa_registers::RegisterError::InvalidSelection(_))
    ));
}

/// Corruption is evaluated at the selected snapshot: an earlier intact
/// cache remains usable, and repairing the current cache does not make a
/// historically damaged version authoritative.
pub(super) fn historical_maintained_reports_fall_back_on_snapshot_corruption() {
    use fa_model::symbols::{property, relation};

    let (mut k, mut oracle, periods) = setup();
    let march = periods[2].clone();
    open_period(&mut k, &mut oracle, &march, 75_000);
    let usd = k.book.units.lookup("USD").unwrap();
    let in_march = DateDay::from_ymd(2026, 3, 10).unwrap();
    let selection = vec![march.clone()];
    kernel_post(
        &mut k,
        &maintenance_intent("Original", in_march, 500, "intact"),
        usd,
        &[],
    )
    .unwrap();
    maintain(&mut k, &march);
    let intact_at = k.db.frontier().unwrap();
    let intact = trial_balance_at(&k.db, &k.book, &selection, Some(intact_at)).unwrap();
    let account = account_vid(k.book.book_id, "6000");
    let cell = fa_registers::register_vid(
        k.book.book_id,
        &fa_registers::CellKey {
            account,
            unit_id: usd.0,
            period: march.clone(),
        },
    );
    let ctx = k.ctx();
    let mut snapshots = Vec::new();
    for (damaged_state, damaged_checkpoint) in [(false, false), (true, false), (true, true)] {
        let mut write = WriteBatch::new(relation::IN_PERIOD);
        if damaged_state {
            write.set_vertex_property(
                fa_registers::maintainer::state_vid(k.book.book_id, &march),
                property::FA_DIGEST,
                Some(rows::scalar_bytes("digest", vec![0; 32]).unwrap()),
            );
        } else {
            write.set_vertex_property(
                cell,
                property::DEBITS_POSTED,
                Some(rows::scalar_bytes("debits", 501i128.to_le_bytes().to_vec()).unwrap()),
            );
        }
        if damaged_checkpoint {
            write.set_vertex_property(
                fa_registers::checkpoint::head_vid(k.book.book_id, &march),
                property::TARGET_REF,
                Some(rows::scalar_bytes("checkpoint pointer", vec![0]).unwrap()),
            );
        }
        k.runtime
            .block_on(k.db.write(&ctx.commit(), write))
            .unwrap();
        snapshots.push((k.db.frontier().unwrap(), damaged_checkpoint));
        k.runtime
            .block_on(fa_registers::rebuild(&mut k.db, &ctx, &k.book, &march))
            .unwrap();
    }
    // Later metadata must not change a historical report's account names.
    let mut write = WriteBatch::new(relation::IN_BOOK);
    write.set_vertex_property(
        account,
        property::NAME,
        Some(rows::scalar_text("name", "Later name").unwrap()),
    );
    k.runtime
        .block_on(k.db.write(&ctx.commit(), write))
        .unwrap();
    let (report, served) =
        fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(intact_at)).unwrap();
    assert_eq!(report, intact);
    assert_eq!(served.tail_length(), Some(0));
    let march_end = DateDay::from_ymd(2026, 3, 31).unwrap();
    let mut history = fa_registers::ReportHistoryMemo::default();
    for (at, damaged_checkpoint) in snapshots {
        let literal = trial_balance_at(&k.db, &k.book, &selection, Some(at)).unwrap();
        let (report, served) =
            fa_registers::trial_balance_served_at(&k.db, &k.book, &selection, Some(at)).unwrap();
        assert_eq!(
            report.canonical_bytes().unwrap(),
            literal.canonical_bytes().unwrap()
        );
        assert!(
            matches!(served, fa_registers::Served::Literal(_)),
            "{served:?}"
        );
        let literal = period_activity(&k.db, &k.book, &selection, Some(at)).unwrap();
        let (report, served) =
            fa_registers::period_activity_served_at(&k.db, &k.book, &selection, Some(at)).unwrap();
        assert_eq!(report, literal);
        assert!(
            matches!(served, fa_registers::Served::Literal(_)),
            "{served:?}"
        );
        let (report, served) = fa_registers::balance_as_of_served(
            &k.db,
            &ctx.query(),
            &k.book,
            march_end,
            Some(at),
            Some(&mut history),
        )
        .unwrap();
        assert_eq!(
            report,
            balance_as_of(&k.db, &k.book, march_end, Some(at)).unwrap()
        );
        if damaged_checkpoint {
            assert!(
                matches!(served, fa_registers::Served::Literal(_)),
                "{served:?}"
            );
        } else {
            let checkpoint = fa_registers::checkpoint::latest_before(
                &k.db,
                &ctx.query(),
                &k.book,
                &march,
                at,
                at,
            )
            .unwrap()
            .expect("intact journaled checkpoint");
            assert_eq!(
                served,
                fa_registers::Served::Maintained(vec![(march.clone(), checkpoint.through, 0)]),
            );
        }
    }
}

pub(super) fn incremental_registers_reject_stale_or_foreign_preparation_and_recover_after_reopen() {
    let chart: Vec<ChartRow> = ACCOUNTS
        .iter()
        .map(|(code, ty, leaf)| (*code, *ty, *leaf, 0, None))
        .collect();
    let (mut k, mut oracle, periods, vfs) = setup_store(&chart);
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    maintain(&mut k, &periods[2]);
    let ctx = k.ctx();
    let before = k.db.frontier().unwrap();
    let abandoned = k
        .runtime
        .block_on(fa_registers::prepare_advance(
            &mut k.db,
            &ctx,
            &k.book,
            &periods[2],
        ))
        .unwrap();
    drop(abandoned);
    assert_eq!(
        k.db.frontier().unwrap(),
        before,
        "preparation never publishes cells/cursor"
    );
    let stale = k
        .runtime
        .block_on(fa_registers::prepare_advance(
            &mut k.db,
            &ctx,
            &k.book,
            &periods[2],
        ))
        .unwrap();
    kernel_post(
        &mut k,
        &maintenance_intent("Original", march, 17, "after-plan"),
        usd,
        &[],
    )
    .unwrap();
    let posted = k.db.frontier().unwrap();
    let result = k.runtime.block_on(fa_registers::publish_advance(
        &mut k.db, &ctx, &k.book, stale,
    ));
    assert!(matches!(
        result,
        Err(fa_registers::RegisterError::StaleFold)
    ));
    assert_eq!(k.db.frontier().unwrap(), posted);
    // Drop the actual substrate handle with an unconsumed posting and reopen.
    let Kernel {
        runtime,
        root,
        db,
        book,
        evidence,
        agent_evidence,
    } = k;
    drop(db);
    let db = runtime
        .block_on(Database::open_with_vfs(
            &ctx.commit(),
            vfs.clone(),
            vfs.database_dir(),
            db_keys(),
        ))
        .unwrap();
    let mut k = Kernel {
        runtime,
        root,
        db,
        book,
        evidence,
        agent_evidence,
    };
    let advanced = maintain(&mut k, &periods[2]);
    assert_eq!(advanced.entries_decoded, 1);
    assert_eq!(advanced.fold.entries, 1);

    // Same book id and same numeric frontier do not identify the same journal.
    let (mut other, mut other_oracle, other_periods) = setup();
    open_period(&mut other, &mut other_oracle, &other_periods[2], 1);
    maintain(&mut other, &other_periods[2]);
    kernel_post(
        &mut other,
        &maintenance_intent("Original", march, 999, "after-plan"),
        usd,
        &[],
    )
    .unwrap();
    maintain(&mut other, &other_periods[2]);
    assert_eq!(other.db.frontier().unwrap(), k.db.frontier().unwrap());
    assert_ne!(
        other.db.partition_root().unwrap(),
        k.db.partition_root().unwrap()
    );
    let foreign = k
        .runtime
        .block_on(fa_registers::prepare_advance(
            &mut k.db,
            &ctx,
            &k.book,
            &periods[2],
        ))
        .unwrap();
    let other_ctx = other.ctx();
    let before = other.db.frontier().unwrap();
    let result = other.runtime.block_on(fa_registers::publish_advance(
        &mut other.db,
        &other_ctx,
        &other.book,
        foreign,
    ));
    assert!(matches!(
        result,
        Err(fa_registers::RegisterError::StaleFold)
    ));
    assert_eq!(other.db.frontier().unwrap(), before);
    maintain(&mut other, &other_periods[2]);
}

pub(super) fn incremental_registers_verify_corruption_and_rebuild_without_changing_journal() {
    use fa_model::symbols::{property, relation};
    let (mut k, mut oracle, periods) = setup();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let posted = kernel_post(
        &mut k,
        &maintenance_intent("Original", march, 123, "fund"),
        usd,
        &[],
    )
    .unwrap();
    let good = maintain(&mut k, &periods[2]).fold;
    let ctx = k.ctx();
    let state = fa_registers::maintainer::state_vid(k.book.book_id, &periods[2]);
    for forged_checksum in [false, true] {
        let row = k.db.vertex(state).unwrap().unwrap();
        let mut payload = rows::bytes(&row, property::FA_PAYLOAD, "state").unwrap();
        // Change the entry counter while leaving every amount and fold digest intact.
        assert_eq!(payload[14], 1, "this fixture has a contribution watermark");
        payload[23] ^= 1;
        let mut write = WriteBatch::new(relation::IN_PERIOD);
        write.set_vertex_property(
            state,
            property::FA_PAYLOAD,
            Some(rows::scalar_bytes("state", payload.clone()).unwrap()),
        );
        if forged_checksum {
            let mut h = fgdb_crypto::Hasher::new();
            h.update(b"fa:register-state-payload:v1");
            h.update(&k.book.book_id.0);
            h.update(&(periods[2].len() as u64).to_le_bytes());
            h.update(periods[2].as_bytes());
            h.update(&payload);
            write.set_vertex_property(
                state,
                property::FA_DIGEST,
                Some(rows::scalar_bytes("digest", h.finalize().0.to_vec()).unwrap()),
            );
        }
        k.runtime
            .block_on(k.db.write(&ctx.commit(), write))
            .unwrap();
        assert!(
            !fa_registers::verify_period(&k.db, &k.book, &periods[2])
                .unwrap()
                .is_green(),
            "neither a broken checksum nor a coherently forged counter is proof"
        );
        if !forged_checksum {
            let frontier = k.db.frontier().unwrap();
            assert!(
                k.runtime
                    .block_on(fa_registers::advance(&mut k.db, &ctx, &k.book, &periods[2]))
                    .is_err()
            );
            assert_eq!(k.db.frontier().unwrap(), frontier);
        }
        let result = k
            .runtime
            .block_on(fa_registers::rebuild(&mut k.db, &ctx, &k.book, &periods[2]))
            .unwrap();
        assert_eq!(result.fold, good);
        maintain(&mut k, &periods[2]);
    }
    // An omitted/changed amount is caught independently, then repaired from truth.
    let rvid = fa_registers::register_vid(k.book.book_id, &good.cells[0].key);
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.set_vertex_property(
        rvid,
        property::DEBITS_POSTED,
        Some(rows::scalar_bytes("amount", 999i128.to_le_bytes().to_vec()).unwrap()),
    );
    k.runtime
        .block_on(k.db.write(&ctx.commit(), write))
        .unwrap();
    assert!(
        !fa_registers::verify_period(&k.db, &k.book, &periods[2])
            .unwrap()
            .is_green()
    );
    assert!(
        k.runtime
            .block_on(fa_registers::advance(&mut k.db, &ctx, &k.book, &periods[2]))
            .is_err()
    );
    // The existing materialize API repairs both cells and maintenance state.
    k.runtime
        .block_on(fa_registers::materialize(&mut k.db, &ctx, &k.book, &good))
        .unwrap();
    assert_eq!(
        fa_journal::post::read_entry(&k.db, posted.entry_ref().vid)
            .unwrap()
            .unwrap()
            .0
            .entry_digest,
        posted.entry_ref().entry_digest,
        "repair never edits the committed posting"
    );
    maintain(&mut k, &periods[2]);

    // Forge a cursor across a real unconsumed posting, recomputing the state
    // checksum. Integrity alone is not verification of the omitted contribution.
    kernel_post(
        &mut k,
        &maintenance_intent("Original", march, 7, "skipped"),
        usd,
        &[],
    )
    .unwrap();
    let frontier = k.db.frontier().unwrap();
    let row = k.db.vertex(state).unwrap().unwrap();
    let mut payload = rows::bytes(&row, property::FA_PAYLOAD, "state").unwrap();
    payload[6..14].copy_from_slice(&frontier.0.to_le_bytes());
    let mut h = fgdb_crypto::Hasher::new();
    h.update(b"fa:register-state-payload:v1");
    h.update(&k.book.book_id.0);
    h.update(&(periods[2].len() as u64).to_le_bytes());
    h.update(periods[2].as_bytes());
    h.update(&payload);
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.set_vertex_property(
        state,
        property::FA_PAYLOAD,
        Some(rows::scalar_bytes("state", payload).unwrap()),
    );
    write.set_vertex_property(
        state,
        property::FA_DIGEST,
        Some(rows::scalar_bytes("digest", h.finalize().0.to_vec()).unwrap()),
    );
    k.runtime
        .block_on(k.db.write(&ctx.commit(), write))
        .unwrap();
    let verified = fa_registers::verify_period(&k.db, &k.book, &periods[2]).unwrap();
    assert!(!verified.is_green());
    assert!(
        verified
            .projection_errors
            .iter()
            .any(|e| e.contains("journal prefix"))
    );
    let repaired = k
        .runtime
        .block_on(fa_registers::rebuild(&mut k.db, &ctx, &k.book, &periods[2]))
        .unwrap();
    assert_eq!(repaired.fold.entries, 2);
    assert_eq!(repaired.fold.cells.len(), 2);
    assert!(
        repaired
            .fold
            .cells
            .iter()
            .all(|c| c.debits + c.credits == 130)
    );
    maintain(&mut k, &periods[2]);
}

pub(super) fn incremental_registers_consume_every_expiry_in_a_single_commit() {
    let (mut k, mut oracle, periods) = setup();
    open_period(&mut k, &mut oracle, &periods[2], 1);
    let usd = k.book.units.lookup("USD").unwrap();
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    kernel_tick(&mut k, 100, "initial").unwrap();
    for n in 0..5 {
        kernel_post_timed(
            &mut k,
            &maintenance_intent("Pending", march, 80, &format!("timed-{n}")),
            usd,
            &[],
            10,
        )
        .unwrap();
    }
    let held = maintain(&mut k, &periods[2]);
    assert_eq!(held.fold.pending.len(), 2);
    assert!(held.fold.pending.iter().all(|c| c.entry_count == 5));
    kernel_tick(&mut k, 110, "due").unwrap();
    let batch = kernel_sweep(&mut k, 3).unwrap().unwrap();
    assert_eq!(batch.expired.len(), 3);
    let partial = maintain(&mut k, &periods[2]);
    assert_eq!(partial.fold.pending.len(), 2);
    assert!(
        partial
            .fold
            .pending
            .iter()
            .all(|c| c.entry_count == 2 && c.debits + c.credits == 160)
    );
    assert_eq!(kernel_sweep(&mut k, 3).unwrap().unwrap().expired.len(), 2);
    assert!(maintain(&mut k, &periods[2]).fold.pending.is_empty());
}

/// Public caller claims must agree with the independent model before any
/// journal effect, including when the same identity is retried without them.
pub(super) fn public_post_provenance_and_envelope_claims_match_the_independent_oracle() {
    use fa_reference::{ClaimedBaseTotals, ClaimedOrigin, PostClaims};

    #[derive(Clone, Copy)]
    enum Claim {
        Native,
        Certificate,
        BaseTotals,
        Rule,
        Sweep,
        Schedule,
        Control,
    }
    let cases = [
        Claim::Native,
        Claim::Certificate,
        Claim::BaseTotals,
        Claim::Rule,
        Claim::Sweep,
        Claim::Schedule,
        Claim::Control,
    ];
    let mut observed = [0; 7];
    for seed in [0x51a9_u64, 0xb42d] {
        let (mut k, mut oracle, periods) = setup();
        open_period(&mut k, &mut oracle, &periods[2], 1);
        let usd = k.book.units.lookup("USD").unwrap();
        let date = DateDay::from_ymd(2026, 3, 15).unwrap();
        let mut rng = Rng(seed);
        for (kind, (case, count)) in cases.into_iter().zip(observed.iter_mut()).enumerate() {
            *count += 1;
            let amount = i128::from(rng.below(10_000) + 1);
            let intent =
                maintenance_intent("Original", date, amount, &format!("claims-{seed}-{kind}"));
            let mut request = kernel_request(&k, &intent, usd, &[]);
            let mut claims = PostClaims::default();
            let oid = [rng.below(256) as u8; 32];
            match case {
                Claim::Native => {}
                Claim::Certificate => {
                    request.plan_certificate = Some(Oid(oid));
                    claims.plan_certificate = Some(oid);
                }
                Claim::BaseTotals => {
                    request.proposal.base_totals = Some(fa_model::BaseTotals {
                        unit_id: usd.0,
                        debits: amount,
                        credits: amount,
                        fx_law_oid: Oid(oid),
                        rate_doc_oids: vec![Oid([0x91; 32])],
                        residual: None,
                    });
                    claims.base_totals = Some(ClaimedBaseTotals {
                        unit: usd.0,
                        debits: amount,
                        credits: amount,
                    });
                }
                Claim::Rule => {
                    request.proposal.origin = EntryOrigin::Rule {
                        rule_version_oid: Oid(oid),
                        event_ref: VId(u128::from(rng.next())),
                        inputs_digest: [0x92; 32],
                    };
                    claims.origin = ClaimedOrigin::Rule;
                }
                Claim::Sweep => {
                    request.proposal.origin = EntryOrigin::Sweep {
                        sweep_kind: 1,
                        tick_evidence_oid: Oid(oid),
                    };
                    claims.origin = ClaimedOrigin::Sweep;
                }
                Claim::Schedule => {
                    request.proposal.origin = EntryOrigin::Schedule {
                        schedule_ref: VId(u128::from(rng.next())),
                        trigger: fa_model::ScheduleTrigger::Sweep {
                            tick_ref: VId(u128::from(rng.next())),
                        },
                    };
                    claims.origin = ClaimedOrigin::Schedule;
                }
                Claim::Control => {
                    request.proposal.origin = EntryOrigin::Control {
                        control_kind: fa_model::ControlKind::TIME_TICK,
                        spec_body_digest: oid,
                    };
                    claims.origin = ClaimedOrigin::Control;
                }
            }
            request.proposal.validate().expect("one encodable claim");
            let before = k.db.frontier().unwrap();
            let known = oracle.known();
            let ctx = k.ctx();
            let actual = k
                .runtime
                .block_on(post(&mut k.db, &ctx, &k.book, request))
                .expect("kernel");
            let expected = oracle.post_with_claims(&intent, &claims);
            if kind == 0 {
                assert!(matches!(actual, Ok(Posted::Committed { .. })), "{actual:?}");
                assert!(matches!(expected, Verdict::Posted { .. }), "{expected:?}");
            } else {
                let refusal = actual.expect_err("unverified public claim");
                // A claimed rule origin is verified rather than refused outright:
                // its event's closure comes first (fa-c34), and no event exists.
                let (kernel_code, model_code) = if matches!(case, Claim::Rule) {
                    ("FA-REF-080", fa_reference::evidence::EVIDENCE_MINIMUM)
                } else {
                    ("FA-REF-102", fa_reference::code::CLASS_NOT_IMPLEMENTED)
                };
                assert_eq!(
                    refusal.code, kernel_code,
                    "seed={seed} kind={kind}: {refusal}"
                );
                assert_eq!(expected, Verdict::Refused { code: model_code });
                assert_eq!(k.db.frontier().unwrap(), before, "refusal changes no state");
                assert_eq!(oracle.known(), known, "oracle refusal changes no state");
            }
            // The same identity is usable after a refusal, and an ordinary
            // successful request is still idempotent in both implementations.
            let native = kernel_post(&mut k, &intent, usd, &[]).unwrap();
            let model_native = oracle.post(&intent);
            if kind == 0 {
                assert!(matches!(native, Posted::AlreadyRecorded { .. }));
                assert!(matches!(model_native, Verdict::Recorded { .. }));
            } else {
                assert!(matches!(native, Posted::Committed { .. }));
                assert!(matches!(model_native, Verdict::Posted { .. }));
            }
            assert!(matches!(
                kernel_post(&mut k, &intent, usd, &[]).unwrap(),
                Posted::AlreadyRecorded { .. }
            ));
            assert!(matches!(oracle.post(&intent), Verdict::Recorded { .. }));
            let maintained = maintain(&mut k, &periods[2]);
            maintained_matches_oracle(&maintained, &oracle, k.book.book_id);
        }
    }
    assert_eq!(
        observed, [2; 7],
        "every claim and the native control ran for both seeds"
    );
}
