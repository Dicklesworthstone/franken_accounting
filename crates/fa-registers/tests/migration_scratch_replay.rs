//! Scratch replay, replay verification, pending-resolution replay, and large
//! migration fragment storage tests (split from `tests/migration.rs`).

#[path = "migration/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

#[path = "migration/replay_resolutions.rs"]
mod replay_resolutions;
#[path = "migration/storage.rs"]
mod storage;

/// Plan §15.2 against the oracle: a history of finalized and abandoned runs,
/// trunk posts, an approval recorded for a not-yet-posted proposal, and
/// maintenance commits (materialized registers) replays into a scratch book
/// at several prefixes. Every map verifies; at every recorded coordinate the
/// scratch fold at the translated sequence equals the oracle's; maintenance
/// is never replayed; the approval binds the same proposal on both books.
/// Planted: a gap, a non-monotone map, a wrong marker, shifted scratch
/// sequences (135), and history a replay does not reproduce (134).
#[test]
fn scratch_replay_equals_the_source_at_every_mapped_seq() {
    let (mut k, mut oracle) = setup();
    let mut rng = Rng(0x005C_4A7C_4E00);
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let mut checkpoints: Vec<(CommitSeq, Known)> = vec![(k.db.frontier().unwrap(), oracle.known())];
    let mut maintenance_commits = Vec::new();
    for r in 0..3 {
        let (spec, chunks) = plan_run(&mut rng, &format!("replay-run-{r}"));
        let run = kernel_open(
            &mut k,
            &spec,
            &format!("replay-open-{r}"),
            &["post", "migrate"],
        )
        .expect("opens")
        .run;
        let o = oracle
            .open_run(&spec, format!("replay-open-{r}").as_bytes(), &ops)
            .expect("oracle opens");
        checkpoints.push((k.db.frontier().unwrap(), oracle.known()));
        for (i, legs) in chunks.iter().enumerate() {
            let key = format!("replay-{r}-{i}");
            post_chunk(&mut k, run, &key, legs.clone());
            assert!(matches!(
                oracle.post_migration(o, &chunk_intent(&key, legs.clone())),
                Verdict::Posted { .. }
            ));
            checkpoints.push((k.db.frontier().unwrap(), oracle.known()));
            let amount = 100 + i128::try_from(i).unwrap();
            let trunk = trunk_intent(
                &format!("replay-t-{r}-{i}"),
                vec![
                    leg(fa_reference::Side::Debit, "6000", amount),
                    leg(fa_reference::Side::Credit, "1000", amount),
                ],
            );
            let proposal = EntryPayload {
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                ..chunk_payload(&k, VId(0), &trunk, Shape::NoRun, None)
            };
            kernel_post(&mut k, proposal, &["post"], false).expect("trunk posts");
            assert!(matches!(oracle.post(&trunk), Verdict::Posted { .. }));
            checkpoints.push((k.db.frontier().unwrap(), oracle.known()));
        }
        let finalize = r != 1;
        let control = if finalize {
            kind::FINALIZE
        } else {
            kind::ABANDON
        };
        let close_key = format!("replay-close-{r}");
        let plan = kernel_plan(&k, run, control, &close_key).expect("plans");
        kernel_transition(&mut k, plan, finalize).expect("closes");
        if finalize {
            oracle
                .finalize_run(o, chunks.len(), close_key.as_bytes(), &ops, 2)
                .expect("oracle finalizes");
        } else {
            oracle
                .abandon_run(o, chunks.len(), close_key.as_bytes(), &ops)
                .expect("oracle abandons");
        }
        checkpoints.push((k.db.frontier().unwrap(), oracle.known()));
        // Maintenance: materialize the Opening period's register.
        let fold = fa_registers::fold_period(&k.db, &k.book, OPENING).expect("fold");
        let ctx = k.ctx();
        let (db, book) = (&mut k.db, &k.book);
        let seq = k
            .runtime
            .block_on(async move { fa_registers::materialize(db, &ctx, book, &fold).await })
            .expect("materialized");
        maintenance_commits.push(seq);
        checkpoints.push((seq, oracle.known()));
        // Maintenance: the native register maintainer advances P01's cells
        // and cursor (its first call creates the RegisterState vertex, later
        // ones move its properties); once, a rebuild replaces them.
        let ctx = k.ctx();
        let (db, book) = (&mut k.db, &k.book);
        let maintained = k
            .runtime
            .block_on(async move {
                if r == 2 {
                    fa_registers::rebuild(db, &ctx, book, P01).await
                } else {
                    fa_registers::advance(db, &ctx, book, P01).await
                }
            })
            .expect("maintained");
        assert!(maintained.wrote, "every round publishes");
        maintenance_commits.push(maintained.published_at);
        checkpoints.push((maintained.published_at, oracle.known()));
    }
    // An approval recorded for a proposal not yet posted anywhere.
    let pending = trunk_intent(
        "replay-approved",
        vec![
            leg(fa_reference::Side::Debit, "1200", 4_242),
            leg(fa_reference::Side::Credit, "4000", 4_242),
        ],
    );
    let approved_proposal = EntryPayload {
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        ..chunk_payload(&k, VId(0), &pending, Shape::NoRun, None)
    };
    let approvals = approve(&mut k, approved_proposal.proposal_digest().unwrap());
    let head = k.db.frontier().unwrap();
    assert!(
        k.db.vertices_at(head)
            .unwrap()
            .iter()
            .any(|v| v.labels.contains(&fa_model::symbols::label::REGISTER_STATE)),
        "the source holds the maintainer's state"
    );

    let mut refused: BTreeMap<&'static str, usize> = BTreeMap::new();
    let prefixes = [
        checkpoints[checkpoints.len() / 3].0,
        checkpoints[2 * checkpoints.len() / 3].0,
        head,
    ];
    let mut last = None;
    for prefix in prefixes {
        let mut scratch = empty_scratch(&k);
        let map = replay(&mut k, &mut scratch, prefix).expect("replays");
        verify(&k, &scratch, &map).expect("the map verifies");
        assert!(map.pairs.iter().all(|p| p.source_seq <= prefix));
        for m in maintenance_commits.iter().filter(|m| **m <= prefix) {
            assert!(
                map.pairs.iter().all(|p| p.source_seq != *m),
                "a maintenance-only commit is never replayed"
            );
        }
        let at = scratch.frontier().unwrap();
        assert!(
            scratch
                .vertices_at(at)
                .unwrap()
                .iter()
                .all(|v| !v.labels.contains(&fa_model::symbols::label::REGISTER)),
            "no materialized register reaches a scratch book"
        );
        assert!(
            scratch
                .vertices_at(at)
                .unwrap()
                .iter()
                .all(|v| !v.labels.contains(&fa_model::symbols::label::REGISTER_STATE)),
            "no maintainer state reaches a scratch book"
        );
        // The map answers only inside [0, source_prefix].
        assert_eq!(
            map.translate(map.source_prefix),
            map.pairs.last().map(|p| p.scratch_seq)
        );
        assert_eq!(map.translate(CommitSeq(map.source_prefix.0 + 1)), None);
        for (seq, known) in checkpoints.iter().filter(|(s, _)| *s <= prefix) {
            let scratch_seq = map.translate(*seq).expect("after genesis");
            assert_scratch_fold(&k, &scratch, &oracle, OPENING, scratch_seq, *known);
            assert_scratch_fold(&k, &scratch, &oracle, P01, scratch_seq, *known);
        }

        // Planted maps (135).
        let n = map.pairs.len();
        let mut gap = map.clone();
        gap.pairs.remove(n / 2);
        let mut swapped = map.clone();
        let (a, b) = (
            swapped.pairs[n - 2].scratch_seq,
            swapped.pairs[n - 1].scratch_seq,
        );
        swapped.pairs[n - 2].scratch_seq = b;
        swapped.pairs[n - 1].scratch_seq = a;
        let mut marker = map.clone();
        marker.pairs[n / 2].source_marker[0] ^= 0xff;
        let mut shifted = map.clone();
        for p in &mut shifted.pairs {
            p.scratch_seq = CommitSeq(p.scratch_seq.0.saturating_sub(1));
        }
        for (bad, first_difference) in [
            (&gap, Some(n / 2)),
            (&swapped, None),
            (&marker, Some(n / 2)),
            (&shifted, None),
        ] {
            let r = verify(&k, &scratch, bad).expect_err("a planted map");
            assert_eq!((r.code, r.exit), ("FA-REF-135", exit::VERIFICATION), "{r}");
            if let Some(first) = first_difference {
                assert_eq!(
                    r.message,
                    format!(
                        "the map does not name exactly the source's accounting commits through {}: {n} expected, {} named, first difference at pair {first}",
                        prefix.0,
                        bad.pairs.len()
                    )
                );
            }
            *refused.entry("FA-REF-135").or_default() += 1;
        }
        // At the head, a prefix moved past the source's frontier and nothing
        // else changed: the commit set through it is the same, so only the
        // frontier check sees it.
        if prefix == head {
            let mut future = map.clone();
            future.source_prefix = CommitSeq(head.0 + 1);
            let r = verify(&k, &scratch, &future).expect_err("a prefix past the frontier");
            assert_eq!((r.code, r.exit), ("FA-REF-135", exit::VERIFICATION), "{r}");
            assert!(r.message.contains("past the source frontier"), "{r}");
            *refused.entry("FA-REF-135").or_default() += 1;
        }
        last = Some((scratch, map));
    }

    // Before the book's genesis there is no book to replay: the replay is
    // refused (100), and a map claiming such a prefix is refused (135) even
    // over an empty database, where an empty map would otherwise match.
    let genesis =
        k.db.vertex(fa_journal::rows::book_root())
            .unwrap()
            .expect("the source book")
            .created_at;
    assert!(genesis.0 >= 1, "genesis is a commit");
    let before_genesis = CommitSeq(genesis.0 - 1);
    let mut nothing = empty_scratch(&k);
    let r = replay(&mut k, &mut nothing, before_genesis).expect_err("no book yet");
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("precedes the book's genesis"), "{r}");
    let empty = SeqMap {
        source_book: k.book.book_id,
        source_prefix: before_genesis,
        pairs: Vec::new(),
    };
    let r = verify(&k, &nothing, &empty).expect_err("an empty map is not a scratch book");
    assert_eq!((r.code, r.exit), ("FA-REF-135", exit::VERIFICATION), "{r}");
    *refused.entry("FA-REF-135").or_default() += 1;

    // The approval recorded before the replay binds the same proposal on the
    // scratch book: posted there with it, and then on the source, the two
    // entries are the same object.
    let (mut scratch, _) = last.expect("a head replay");
    let ctx = k.ctx();
    let req = PostRequest {
        proposal: approved_proposal.clone(),
        approvals: approvals.clone(),
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let book = &k.book;
    let on_scratch = k
        .runtime
        .block_on(async { post(&mut scratch, &ctx, book, req).await })
        .expect("kernel")
        .expect("the approval holds on the scratch book");
    let req = PostRequest {
        proposal: approved_proposal,
        approvals,
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let on_source = kernel_post_req(&mut k, req).expect("and on the source");
    assert_eq!(
        on_scratch.entry_ref(),
        on_source.entry_ref(),
        "identity and digest preserved"
    );

    // History a replay does not reproduce (134): a deleted vertex (twice,
    // different objects) and a removed property — none of which fa writes.
    for planted in 0..3u128 {
        let (mut src, _) = setup();
        let mut w = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
        if planted < 2 {
            w.create_vertex(
                VId(0xdead + planted),
                vec![fa_model::symbols::label::DOCUMENT],
                Vec::new(),
            );
        } else {
            w.set_vertex_property(
                fa_journal::rows::book_root(),
                fa_model::symbols::property::NAME,
                None,
            );
        }
        write_raw(&mut src, w);
        if planted < 2 {
            let mut d = WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
            d.delete_vertex(VId(0xdead + planted));
            write_raw(&mut src, d);
        }
        let mut scratch = empty_scratch(&src);
        let at = src.db.frontier().unwrap();
        let r = replay(&mut src, &mut scratch, at).expect_err("not reproducible");
        assert_eq!((r.code, r.exit), ("FA-REF-134", exit::FOUNDATION), "{r}");
        *refused.entry("FA-REF-134").or_default() += 1;
    }
    for code in ["FA-REF-134", "FA-REF-135"] {
        let got = refused.get(code).copied().unwrap_or(0);
        assert!(got >= 3, "{code} planted {got} times");
    }

    // The same families on maintenance are dropped, not refused: a
    // RegisterState vertex with an edge, then a property removal and the
    // edge's retirement, then the vertex's, replay to nothing.
    let (mut src, _) = setup();
    let before = src.db.frontier().unwrap();
    let state = VId(0x5747_e000);
    let root = fa_journal::rows::book_root();
    let rel = fa_model::symbols::relation::IN_BOOK;
    let eid = fa_journal::rows::edge_id(rel, state, root);
    let mut w = WriteBatch::new(rel);
    w.create_vertex(
        state,
        vec![fa_model::symbols::label::REGISTER_STATE],
        Vec::new(),
    );
    w.set_vertex_property(
        state,
        fa_model::symbols::property::NAME,
        Some(fgdb_types::CanonicalScalar::Int(1)),
    );
    w.add_edge(eid, state, root, Vec::new());
    write_raw(&mut src, w);
    let mut w = WriteBatch::new(rel);
    w.set_vertex_property(state, fa_model::symbols::property::NAME, None);
    w.delete_edge(eid);
    write_raw(&mut src, w);
    let mut w = WriteBatch::new(rel);
    w.delete_vertex(state);
    write_raw(&mut src, w);
    let mut scratch = empty_scratch(&src);
    let at = src.db.frontier().unwrap();
    assert!(at > before);
    let map = replay(&mut src, &mut scratch, at).expect("maintenance is dropped, not refused");
    assert!(map.pairs.iter().all(|p| p.source_seq <= before));
    verify(&src, &scratch, &map).expect("the map verifies");
}

/// A replay is about objects, not only totals: two books with the same
/// postings under different idempotency keys fold to identical cells but
/// hold different entries (their identities differ). One book's SeqMap
/// verifies against its own scratch replay and refuses (135) against the
/// other's, though every fold agrees — only the entry comparison sees it.
#[test]
fn a_scratch_book_with_equal_folds_but_other_entries_is_refused() {
    let build = |suffix: &str| {
        let (mut k, _) = setup();
        for i in 0..3i128 {
            let trunk = trunk_intent(
                &format!("same-{suffix}-{i}"),
                vec![
                    leg(fa_reference::Side::Debit, "6000", 500 + i),
                    leg(fa_reference::Side::Credit, "1000", 500 + i),
                ],
            );
            let proposal = EntryPayload {
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                ..chunk_payload(&k, VId(0), &trunk, Shape::NoRun, None)
            };
            kernel_post(&mut k, proposal, &["post"], false).expect("posts");
        }
        let mut scratch = empty_scratch(&k);
        let head = k.db.frontier().unwrap();
        let map = replay(&mut k, &mut scratch, head).expect("replays");
        (k, scratch, map)
    };
    let (a, a_scratch, a_map) = build("a");
    let (_b, b_scratch, _) = build("b");
    verify(&a, &a_scratch, &a_map).expect("its own replay verifies");
    let last = a_map.pairs.last().unwrap().scratch_seq;
    let fold = |db: &Database<MemVfs>| {
        fold_period_at(db, &a.book, P01, Some(last))
            .expect("fold")
            .cells
    };
    assert_eq!(fold(&a_scratch), fold(&b_scratch), "the folds agree");
    let r = verify(&a, &b_scratch, &a_map).expect_err("other objects");
    assert_eq!((r.code, r.exit), ("FA-REF-135", exit::VERIFICATION), "{r}");
    assert!(r.message.contains("different entries"), "{r}");
}

/// Deliberately literal pair oracle for the carried replay reader (fa-vr7q).
/// The map's source commit/marker checks remain the production verifier's;
/// these fixtures use real replay maps and compare selection and folds by
/// rereading each complete prefix, independently of the carried selector.
fn literal_replay_pairs(
    k: &Kernel,
    scratch: &Database<MemVfs>,
    map: &SeqMap,
) -> Result<fa_registers::replay::ReplayVerification, String> {
    let mut entries_checked = 0;
    let mut folds_checked = 0;
    for pair in &map.pairs {
        let source = fa_registers::entries_at(&k.db, &k.book, pair.source_seq)
            .map_err(|error| format!("kernel: {error}"))?;
        let target = fa_registers::entries_at(scratch, &k.book, pair.scratch_seq)
            .map_err(|error| format!("kernel: {error}"))?;
        let identities = |entries: &[(VId, fa_model::Entry, CommitSeq)]| {
            entries
                .iter()
                .map(|(vid, entry, _)| (*vid, entry.entry_digest))
                .collect::<BTreeMap<_, _>>()
        };
        if identities(&source) != identities(&target) {
            return Err(format!(
                "FA-REF-135: at source {} / scratch {} the books select different entries ({} vs {})",
                pair.source_seq.0,
                pair.scratch_seq.0,
                source.len(),
                target.len(),
            ));
        }
        entries_checked += source.len();
        let periods: BTreeSet<_> = source
            .iter()
            .filter(|(_, entry, _)| !entry.proposal.legs.is_empty())
            .map(|(_, entry, _)| fa_registers::entry_period(&k.book, entry))
            .collect::<Result<_, _>>()
            .map_err(|error| format!("kernel: {error}"))?;
        for period in periods {
            let a = fold_period_at(&k.db, &k.book, &period, Some(pair.source_seq))
                .map_err(|error| format!("kernel: {error}"))?;
            let b = fold_period_at(scratch, &k.book, &period, Some(pair.scratch_seq))
                .map_err(|error| format!("kernel: {error}"))?;
            if a.cells != b.cells || a.pending != b.pending || a.entries != b.entries {
                return Err(format!(
                    "FA-REF-135: at source {} / scratch {} period `{period}` folds differently",
                    pair.source_seq.0, pair.scratch_seq.0,
                ));
            }
            folds_checked += 1;
        }
    }
    Ok(fa_registers::replay::ReplayVerification {
        seq_map_digest: map.digest().unwrap(),
        pairs_checked: map.pairs.len(),
        entries_checked,
        folds_checked,
    })
}

fn replay_result(
    result: Result<
        Result<fa_registers::replay::ReplayVerification, Refusal>,
        fa_registers::RegisterError,
    >,
) -> Result<fa_registers::replay::ReplayVerification, String> {
    result
        .map_err(|error| format!("kernel: {error}"))?
        .map_err(|refusal| format!("{}: {}", refusal.code, refusal.message))
}

fn post_replay_native(k: &mut Kernel, index: usize) -> Posted {
    let trunk = trunk_intent(
        &format!("replay-carried-{index}"),
        vec![
            leg(fa_reference::Side::Debit, "6000", 500),
            leg(fa_reference::Side::Credit, "1000", 500),
        ],
    );
    let proposal = EntryPayload {
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        ..chunk_payload(k, VId(0), &trunk, Shape::NoRun, None)
    };
    kernel_post(k, proposal, &["post"], false).expect("native posting")
}

#[test]
fn replay_verification_decodes_only_each_pairs_new_rows() {
    let (mut k, _) = setup();
    let mut prefixes = Vec::new();
    for index in 0..32 {
        post_replay_native(&mut k, index);
        if matches!(index, 7 | 15 | 31) {
            prefixes.push(k.db.frontier().unwrap());
        }
    }
    let head = k.db.frontier().unwrap();
    let mut scratch = empty_scratch(&k);
    let map = replay(&mut k, &mut scratch, head).unwrap();
    let mut previous = None;
    for prefix in prefixes {
        let selected = SeqMap {
            source_book: map.source_book,
            source_prefix: prefix,
            pairs: map
                .pairs
                .iter()
                .filter(|pair| pair.source_seq <= prefix)
                .cloned()
                .collect(),
        };
        let (result, work) =
            fa_registers::replay::verify_replay_counted(&k.db, &scratch, &k.book, &selected)
                .expect("counted replay");
        let verified = result.expect("the real replay verifies");
        assert_eq!(
            Ok(verified.clone()),
            literal_replay_pairs(&k, &scratch, &selected)
        );
        let selected_entries = fa_registers::entries_at(&k.db, &k.book, prefix).unwrap();
        let entries = selected_entries.len();
        let legs: usize = selected_entries
            .iter()
            .map(|(_, entry, _)| entry.proposal.legs.len())
            .sum();
        eprintln!("replay prefix={prefix:?} entries={entries} work={work:?}");
        assert_eq!(
            work.source_map_batches,
            usize::try_from(prefix.0).unwrap() + usize::from(prefix < head),
            "visit the authenticated prefix and at most one later batch"
        );
        assert_eq!(
            work.identities_compared,
            2 * entries,
            "compare each new identity once per book"
        );
        assert_eq!(
            work.appended_legs,
            2 * legs,
            "fold each new leg once per book"
        );
        assert_eq!(
            work.full_fold_pairs, 1,
            "only the initial empty prefix takes the literal path"
        );
        assert_eq!(
            work.cells_compared, legs,
            "compare only the two changed cells per posting"
        );
        for side in [&work.source, &work.scratch] {
            assert_eq!(
                side.full_reads, 1,
                "native suffixes never rescan the prefix"
            );
            assert_eq!(
                side.entries_decoded, entries,
                "decode each immutable entry once"
            );
            assert!(side.vertices_read >= side.entries_decoded);
            assert!(side.delta_rows > 0);
        }
        if let Some((old_entries, old_decoded)) = previous {
            assert_eq!(
                work.source.entries_decoded - old_decoded,
                entries - old_entries
            );
        }
        previous = Some((entries, work.source.entries_decoded));
        assert!(
            verified.entries_checked > work.source.entries_decoded,
            "every historical pair is still checked despite decoding only its suffix"
        );
    }
}

#[test]
fn replay_verification_carries_pending_cells_and_refolds_releases() {
    use fa_model::{ControlPayload, Disposition, Pending};

    let (mut k, _) = setup();
    let mut checkpoints = Vec::new();
    for index in 0..2 {
        let intent = trunk_intent(
            &format!("replay-hold-{index}"),
            vec![
                leg(fa_reference::Side::Debit, "6000", 500),
                leg(fa_reference::Side::Credit, "1000", 500),
            ],
        );
        let mut hold = chunk_payload(&k, VId(0), &intent, Shape::NoRun, None);
        hold.class = EntryClass::PENDING;
        hold.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        });
        let held = kernel_post(&mut k, hold.clone(), &["post"], false).unwrap();
        checkpoints.push((k.db.frontier().unwrap(), 500));
        post_replay_native(&mut k, 100 + index);
        let mut resolution = hold;
        resolution.class = EntryClass::RESOLUTION;
        resolution.idempotency_key = format!("replay-release-{index}").into_bytes();
        let disposition = if index == 0 {
            for leg in &mut resolution.legs {
                leg.amount.mantissa = 250;
            }
            resolution.unit_totals = EntryPayload::fold_unit_totals(&resolution.legs).unwrap();
            Disposition::Posts {
                source_ordinals: vec![0, 1],
            }
        } else {
            resolution.legs.clear();
            resolution.unit_totals.clear();
            resolution.control = Some(ControlPayload::ReservationRelease);
            Disposition::Voids
        };
        resolution.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(held.entry_ref()),
            disposition: Some(disposition),
        });
        kernel_post(&mut k, resolution, &["post"], false).unwrap();
        checkpoints.push((k.db.frontier().unwrap(), 0));
        post_replay_native(&mut k, 200 + index);
    }
    let head = k.db.frontier().unwrap();
    let mut scratch = empty_scratch(&k);
    let map = replay(&mut k, &mut scratch, head).unwrap();
    let (verdict, work) =
        fa_registers::replay::verify_replay_counted(&k.db, &scratch, &k.book, &map).unwrap();
    assert_eq!(
        Ok(verdict.unwrap()),
        literal_replay_pairs(&k, &scratch, &map)
    );
    assert_eq!(
        work.full_fold_pairs, 1,
        "only genesis needs a literal fold; both releases carry their original holds"
    );
    assert_eq!(work.resolved_holds, 4, "two targets on each book");
    assert_eq!(
        work.released_legs, 8,
        "both complete original vectors on each book"
    );
    assert!(
        work.appended_legs >= 12,
        "new holds and later postings resume additive folding"
    );
    for (at, expected_pending) in checkpoints {
        let fold = fold_period_at(&k.db, &k.book, P01, Some(at)).unwrap();
        assert_eq!(
            fold.pending.iter().map(|cell| cell.debits).sum::<i128>(),
            expected_pending
        );
    }
}

#[test]
fn replay_verification_preserves_the_literal_capacity_error() {
    use fa_model::symbols::{label, relation};

    let (mut k, _) = setup();
    post_replay_native(&mut k, 0);
    let intent = trunk_intent(
        "replay-capacity-tamper",
        vec![
            leg(fa_reference::Side::Debit, "6000", i128::MAX),
            leg(fa_reference::Side::Credit, "1000", i128::MAX),
        ],
    );
    let entry = chunk_payload(&k, VId(0), &intent, Shape::NoRun, None)
        .seal(Vec::new(), None)
        .unwrap();
    let mut raw = WriteBatch::new(relation::IN_BOOK);
    raw.create_vertex(
        VId(0x7fff_0101),
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    // Bypass posting admission deliberately: a verifier must diagnose a
    // retained gross-column overflow, even when both books carry it.
    write_raw(&mut k, raw);
    let head = k.db.frontier().unwrap();
    let mut scratch = empty_scratch(&k);
    let map = replay(&mut k, &mut scratch, head).unwrap();
    let expected = literal_replay_pairs(&k, &scratch, &map);
    assert!(expected.as_ref().unwrap_err().contains("cell capacity"));
    assert_eq!(
        replay_result(fa_registers::replay::verify_replay(
            &k.db, &scratch, &k.book, &map
        )),
        expected
    );
}

#[test]
fn replay_verification_rechecks_periods_even_without_new_entries() {
    use fa_model::symbols::{label, property, relation};

    let (mut k, _) = setup();
    post_replay_native(&mut k, 0);
    let head = k.db.frontier().unwrap();
    let mut scratch = empty_scratch(&k);
    let mut map = replay(&mut k, &mut scratch, head).unwrap();
    let mut metadata = WriteBatch::new(relation::IN_BOOK);
    metadata.set_vertex_property(
        fa_journal::rows::book_root(),
        property::NAME,
        Some(fa_journal::rows::scalar_text("book.name", "period mutation").unwrap()),
    );
    write_raw(&mut k, metadata.clone());
    metadata.set_vertex_label(
        fa_model::period_vid(&k.book.calendar.id, P01),
        label::PERIOD,
        false,
    );
    let ctx = k.ctx();
    k.runtime
        .block_on(scratch.write(&ctx.commit(), metadata))
        .unwrap();
    let source_seq = k.db.frontier().unwrap();
    map.source_prefix = source_seq;
    map.pairs.push(fa_journal::scratch::SeqPair {
        source_seq,
        source_marker: k
            .db
            .delta_since(CommitSeq(source_seq.0 - 1))
            .unwrap()
            .next()
            .unwrap()
            .commit_marker_identity()
            .marker_oid
            .0,
        scratch_seq: scratch.frontier().unwrap(),
    });
    let expected = literal_replay_pairs(&k, &scratch, &map);
    assert!(
        expected
            .as_ref()
            .unwrap_err()
            .contains("this book has no period `")
    );
    assert_eq!(
        replay_result(fa_registers::replay::verify_replay(
            &k.db, &scratch, &k.book, &map
        )),
        expected
    );
}

#[test]
fn replay_verification_meets_every_planted_tamper_as_a_full_read_does() {
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    for planted in ["delete", "relabel", "rewrite", "rewrite-then-restore"] {
        let (mut k, _) = setup();
        let entry = post_replay_native(&mut k, 0).entry_ref();
        post_replay_native(&mut k, 1);
        let mut scratch = empty_scratch(&k);
        let head = k.db.frontier().unwrap();
        let mut map = replay(&mut k, &mut scratch, head).unwrap();
        assert_eq!(
            replay_result(fa_registers::replay::verify_replay(
                &k.db, &scratch, &k.book, &map
            )),
            literal_replay_pairs(&k, &scratch, &map),
        );
        let original = fa_journal::rows::bytes(
            &scratch.vertex(entry.vid).unwrap().unwrap(),
            property::FA_PAYLOAD,
            "entry.payload",
        )
        .unwrap();
        let rounds = if planted == "rewrite-then-restore" {
            2
        } else {
            1
        };
        for round in 0..rounds {
            // A mapped accounting metadata commit with no new postings.
            // Only the scratch side is damaged; the source map and markers
            // remain authentic, so the pair selection must detect it.
            let mut metadata = WriteBatch::new(relation::IN_BOOK);
            metadata.set_vertex_property(
                fa_journal::rows::book_root(),
                property::NAME,
                Some(
                    fa_journal::rows::scalar_text("book.name", &format!("Replay round {round}"))
                        .unwrap(),
                ),
            );
            write_raw(&mut k, metadata.clone());
            let mut changed = metadata;
            match (planted, round) {
                ("delete", _) => changed.delete_vertex(entry.vid),
                ("relabel", _) => changed.set_vertex_label(entry.vid, label::ENTRY, false),
                (_, 1) => changed.set_vertex_property(
                    entry.vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(original.clone()).unwrap()),
                ),
                _ => {
                    let mut body = fa_model::Entry::decode(&original).unwrap();
                    body.proposal.description = Erasable::seal(
                        &"changed after posting".to_string(),
                        None,
                        &k.book.seal_key,
                        [0x44; 32],
                        [0x55; 24],
                    );
                    let rewritten = body
                        .proposal
                        .seal(body.approvals, body.plan_certificate)
                        .unwrap();
                    changed.set_vertex_property(
                        entry.vid,
                        property::FA_PAYLOAD,
                        Some(CanonicalScalar::bytes(rewritten.encode().unwrap()).unwrap()),
                    )
                }
            };
            let ctx = k.ctx();
            k.runtime
                .block_on(scratch.write(&ctx.commit(), changed))
                .unwrap();
            let source_seq = k.db.frontier().unwrap();
            map.source_prefix = source_seq;
            map.pairs.push(fa_journal::scratch::SeqPair {
                source_seq,
                source_marker: k
                    .db
                    .delta_since(CommitSeq(source_seq.0 - 1))
                    .unwrap()
                    .next()
                    .unwrap()
                    .commit_marker_identity()
                    .marker_oid
                    .0,
                scratch_seq: scratch.frontier().unwrap(),
            });
        }
        let expected = literal_replay_pairs(&k, &scratch, &map);
        assert!(
            expected.as_ref().unwrap_err().contains("different entries"),
            "{planted}"
        );
        let actual = replay_result(fa_registers::replay::verify_replay(
            &k.db, &scratch, &k.book, &map,
        ));
        assert_eq!(
            actual, expected,
            "{planted}: same first bad pair and refusal"
        );
        if planted == "rewrite-then-restore" {
            let restored =
                fa_registers::entries_at(&scratch, &k.book, scratch.frontier().unwrap()).unwrap();
            assert_eq!(
                restored
                    .iter()
                    .find(|(vid, _, _)| *vid == entry.vid)
                    .unwrap()
                    .1
                    .entry_digest,
                entry.entry_digest,
                "a valid-looking head cannot hide the damaged historical pair",
            );
        }
    }
}

/// An approval recorded in a scratch book binds nothing on trunk (FA-REF-017).
/// Recorded on trunk (its identity derives from book, approver, digest and
/// epoch, so it is the same reference), it admits the proposal, and the trunk
/// entry is the scratch entry, identity and digest preserved.
#[test]
fn an_approval_recorded_in_a_scratch_book_binds_nothing_on_trunk() {
    let (mut k, _) = setup();
    let mut scratch = empty_scratch(&k);
    let head = k.db.frontier().unwrap();
    let map = replay(&mut k, &mut scratch, head).expect("replays");
    verify(&k, &scratch, &map).expect("the map verifies");
    let intent = trunk_intent(
        "draft-approved",
        vec![
            leg(fa_reference::Side::Debit, "6000", 321),
            leg(fa_reference::Side::Credit, "1000", 321),
        ],
    );
    let proposal = EntryPayload {
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        ..chunk_payload(&k, VId(0), &intent, Shape::NoRun, None)
    };
    let digest = proposal.proposal_digest().expect("digest");
    let ctx = k.ctx();
    let book = &k.book;
    let req = ApprovalRequest {
        capability: Capability::embedded(BOB, &["approve"]).expect("approve"),
        approved_proposal_digest: digest,
        role: 0,
    };
    let drafted_approval = k
        .runtime
        .block_on(signed_approval::approve(
            &mut scratch,
            &ctx,
            book,
            req,
            None,
        ))
        .expect("kernel")
        .expect("recorded in the scratch book")
        .approval();
    let req = PostRequest {
        proposal: proposal.clone(),
        approvals: vec![drafted_approval],
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let drafted = k
        .runtime
        .block_on(async { post(&mut scratch, &ctx, book, req).await })
        .expect("kernel")
        .expect("posts in the scratch book");
    let req = PostRequest {
        proposal: proposal.clone(),
        approvals: vec![drafted_approval],
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let r = kernel_post_req(&mut k, req).expect_err("the approval is not a trunk object");
    assert_eq!(r.code, "FA-REF-017", "{r}");
    let trunk_approval = approve_by(&mut k, digest, &[BOB]);
    assert_eq!(trunk_approval, vec![drafted_approval], "the same reference");
    let req = PostRequest {
        proposal,
        approvals: trunk_approval,
        capability: capability(&["post"]),
        plan_certificate: None,
    };
    let promoted = kernel_post_req(&mut k, req).expect("posts on trunk");
    assert_eq!(
        promoted.entry_ref(),
        drafted.entry_ref(),
        "identity and digest preserved from draft to trunk"
    );
}
