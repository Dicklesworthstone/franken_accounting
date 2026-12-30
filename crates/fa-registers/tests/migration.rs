//! Migration runs against the reference oracle (plan §8.6, bead fa-xo0).
//!
//! A seeded history of runs — opened over a declared legacy trial balance,
//! staged chunk by chunk, finalized under two approvals or abandoned and
//! retried under a new key — interleaved with ordinary trunk posts, is
//! applied to the real kernel on the substrate and to the oracle. Every
//! verdict must agree, and at every recorded known-at coordinate the
//! kernel's folds of the Opening period and of P01 must equal the oracle's
//! literal folds under the FA-INV-07 migration predicate: a chunk counts
//! only where its run is finalized. Crash points (lab VFS) show the
//! activation is all or nothing.

#[path = "migration/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

/// A book with the chart, FY2026's periods, FY2026-OPEN locked (Migration
/// is admissible only there) and P01 open, and the trial balance document.
#[test]
fn migration_activation_cannot_make_existing_gross_registers_unrepresentable() {
    let (mut k, mut oracle) = setup();
    let spec = RunSpec {
        key: "capacity-run".into(),
        opening_date: opening_date(),
        lines: vec![
            ("1000".into(), usd().0, i128::MAX),
            ("2000".into(), usd().0, -i128::MAX),
        ],
        periods: vec![],
        full_detail: None,
    };
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let run = kernel_open(&mut k, &spec, "capacity-open", &["post", "migrate"])
        .unwrap()
        .run;
    let oracle_run = oracle.open_run(&spec, b"capacity-open", &ops).unwrap();
    let chunk = chunk_intent(
        "capacity-chunk",
        vec![
            leg(fa_reference::Side::Debit, "1000", i128::MAX),
            leg(fa_reference::Side::Credit, "2000", i128::MAX),
        ],
    );
    post_chunk(&mut k, run, "capacity-chunk", chunk.legs.clone());
    assert!(matches!(
        oracle.post_migration(oracle_run, &chunk),
        Verdict::Posted { .. }
    ));
    let trunk = trunk_intent(
        "one-live-unit",
        vec![
            leg(fa_reference::Side::Debit, "1000", 1),
            leg(fa_reference::Side::Credit, "2000", 1),
        ],
    );
    let payload = chunk_payload(&k, run, &trunk, Shape::NoRun, None);
    kernel_post(&mut k, payload, &["post"], false).unwrap();
    assert!(matches!(oracle.post(&trunk), Verdict::Posted { .. }));
    let proposal = kernel_plan(&k, run, kind::FINALIZE, "capacity-finalize").unwrap();
    let approvals = approve(&mut k, proposal.proposal_digest().unwrap());
    let request = RunControlRequest {
        proposal,
        capability: capability(&["post", "migrate"]),
        approvals,
    };
    let ctx = k.ctx();
    let head = k.db.frontier().unwrap();
    let refusal = k
        .runtime
        .block_on(transition_run(&mut k.db, &ctx, &k.book, request))
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-198", 3), "{refusal}");
    assert_eq!(
        k.db.frontier().unwrap(),
        head,
        "the refused activation published nothing"
    );
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Open
    );
    assert_eq!(
        oracle.finalize_run(oracle_run, 1, b"capacity-finalize", &ops, 2),
        Err("FA-REF-198")
    );
}

#[test]
fn kernel_and_oracle_agree_on_migration_runs() {
    let (mut k, mut oracle) = setup();
    let mut rng = Rng(0x00C0_FFEE_D00D_5EED);
    let mut runs: Vec<LiveRun> = Vec::new();
    let mut closed: Vec<usize> = Vec::new();
    let mut checkpoints: Vec<(CommitSeq, Known)> = Vec::new();
    let mut f = Floors::default();
    let mut retry_of: Option<String> = None;
    let mut serial = 0u64;

    for step in 0..440u64 {
        serial += 1;
        let roll = rng.below(100);
        let open_runs: Vec<usize> = (0..runs.len()).filter(|i| !closed.contains(i)).collect();
        if roll < 10 || open_runs.is_empty() {
            // Open a run; sometimes a planted refusal.
            let key = format!("run-{serial}");
            let (mut spec, chunks) = plan_run(&mut rng, &key);
            let prefix = retry_of.take().unwrap_or_else(|| format!("c{serial}"));
            let plant = rng.below(10);
            let mut ops = vec!["post", "migrate"];
            match plant {
                0 => {
                    // The declared balance does not balance (131).
                    spec.lines[0].2 += 1;
                }
                1 => spec.opening_date = DateDay::from_ymd(2026, 1, 2).unwrap(),
                2 => ops = vec!["post"],
                3 if !runs.is_empty() => {
                    // A run key already used (032).
                    spec.key = runs[rng.below(runs.len() as u64) as usize].key.clone();
                }
                _ => {}
            }
            let control_key = format!("open-{serial}");
            let kernel = kernel_open(&mut k, &spec, &control_key, &ops);
            let owned_ops: Vec<String> = ops.iter().map(|o| (*o).to_string()).collect();
            let model = oracle.open_run(&spec, control_key.as_bytes(), &owned_ops);
            agree(step, "open", code_of(&kernel), model.map(|_| ()));
            assert_eq!(
                kernel.is_ok(),
                model.is_ok(),
                "step {step}: the kernel and the oracle disagree on whether the run opened"
            );
            match kernel {
                Ok(opened) => {
                    let index = model.expect("the oracle opened it too");
                    assert_eq!(opened.to, RunState::Open);
                    f.opened += 1;
                    runs.push(LiveRun {
                        vid: opened.run,
                        oracle: index,
                        chunks,
                        posted: 0,
                        prefix,
                        key: spec.key.clone(),
                        legacy: Vec::new(),
                    });
                }
                Err(r) => refuse(&mut f, r.code),
            }
        } else if roll < 55 {
            // Post into a run: the next planned chunk, or a planted negative.
            let i = open_runs[rng.below(open_runs.len() as u64) as usize];
            let plant = rng.below(16);
            let (vid, oi) = (runs[i].vid, runs[i].oracle);
            let next = runs[i].posted;
            if next >= runs[i].chunks.len() && plant > 9 {
                continue;
            }
            let base = runs[i]
                .chunks
                .get(next)
                .cloned()
                .unwrap_or_else(|| runs[i].chunks[0].clone());
            let key = format!("{}-{next}", runs[i].prefix);
            let mut intent = chunk_intent(&key, base.clone());
            let mut shape = Shape::Chunk;
            let mut approved = true;
            let mut legacy = None;
            let mut target = (vid, Some(oi));
            let mut advances = next < runs[i].chunks.len();
            let mut planted = true;
            match plant {
                0 => {
                    intent.legs[1].mantissa += 1; // unbalanced: 001
                    intent.key = format!("bad-{serial}").into_bytes();
                    advances = false;
                }
                1 => {
                    // Dated in P02, naming no period: 132.
                    intent.date = DateDay::from_ymd(2026, 2, 10).unwrap();
                    intent.discriminator = None;
                    intent.key = format!("p02-{serial}").into_bytes();
                    advances = false;
                }
                2 if !closed.is_empty() => {
                    // Into a finalized or abandoned run: 130.
                    let c = closed[rng.below(closed.len() as u64) as usize];
                    target = (runs[c].vid, Some(runs[c].oracle));
                    intent.key = format!("late-{serial}").into_bytes();
                    advances = false;
                }
                3 => {
                    shape = Shape::NoRun;
                    intent.key = format!("norun-{serial}").into_bytes();
                    target = (vid, None);
                    advances = false;
                }
                4 => {
                    shape = Shape::ProvenanceOnOriginal;
                    intent.class = "Original".into();
                    intent.key = format!("prov-{serial}").into_bytes();
                    advances = false;
                }
                5 => {
                    // Balanced in EUR, but the chart accounts require USD (003).
                    let eur = UnitRegistry::with_defaults().lookup("EUR").unwrap().0;
                    for leg in &mut intent.legs {
                        leg.unit = eur;
                    }
                    intent.key = format!("unit-{serial}").into_bytes();
                    advances = false;
                }
                6 => {
                    approved = false; // 012
                    intent.approvals = 0;
                    intent.key = format!("noappr-{serial}").into_bytes();
                    advances = false;
                }
                7 if next > 0 => {
                    // An identical retry of the last chunk: the recorded outcome.
                    intent = chunk_intent(
                        &format!("{}-{}", runs[i].prefix, next - 1),
                        runs[i].chunks[next - 1].clone(),
                    );
                    legacy = runs[i].legacy[next - 1];
                    advances = false;
                }
                8 if next > 0 => {
                    // The same key with different content: 032.
                    intent = chunk_intent(
                        &format!("{}-{}", runs[i].prefix, next - 1),
                        base.iter()
                            .map(|l| Leg {
                                mantissa: l.mantissa + 1,
                                ..l.clone()
                            })
                            .collect(),
                    );
                    advances = false;
                }
                9..=11 => {
                    // A legacy timestamp long before genesis: provenance
                    // only, never recorded time (doctrine 6).
                    legacy = Some(-1_000_000_000_000_000_000);
                    planted = false;
                }
                _ => planted = false,
            }
            if !advances && !planted {
                continue;
            }
            let proposal = chunk_payload(&k, target.0, &intent, shape, legacy);
            let before = k.db.frontier().unwrap();
            let kernel = kernel_post(&mut k, proposal, &["post", "migrate"], approved);
            let model = match (shape, target.1) {
                (Shape::Chunk, Some(o)) | (Shape::ProvenanceOnOriginal, Some(o)) => {
                    oracle.post_migration(o, &intent)
                }
                _ => oracle.post(&intent),
            };
            agree(step, "chunk", code_of(&kernel), verdict_code(&model));
            assert_eq!(
                outcome_kind(&kernel),
                verdict_kind(&model),
                "step {step}: kernel {kernel:?} vs oracle {model:?}"
            );
            match &kernel {
                Ok(Posted::Committed { recorded_at, .. }) => {
                    // Recorded time is the commit's sequence, whatever the
                    // legacy system claimed.
                    assert!(*recorded_at > before, "step {step}");
                    assert_eq!(*recorded_at, k.db.frontier().unwrap());
                    if legacy.is_some() {
                        f.legacy_timestamps += 1;
                    }
                    if advances {
                        runs[i].posted += 1;
                        runs[i].legacy.push(legacy);
                        f.chunks += 1;
                    }
                }
                Ok(Posted::AlreadyRecorded { .. }) => f.recorded += 1,
                Err(r) => refuse(&mut f, r.code),
            }
        } else if roll < 72 {
            // Finalize a run.
            let i = open_runs[rng.below(open_runs.len() as u64) as usize];
            let (vid, oi) = (runs[i].vid, runs[i].oracle);
            let plant = rng.below(8);
            let key = format!("fin-{serial}");
            if plant == 0 && runs[i].posted == runs[i].chunks.len() {
                // A stale plan: planned, then a net-zero chunk lands (030).
                let stale = kernel_plan(&k, vid, kind::FINALIZE, &key).expect("plans");
                let planned = oracle.run_chunks(oi);
                let zero = chunk_intent(
                    &format!("{}-zero-{serial}", runs[i].prefix),
                    vec![
                        leg(fa_reference::Side::Debit, "1000", 7),
                        leg(fa_reference::Side::Credit, "1000", 7),
                    ],
                );
                let zero_payload = chunk_payload(&k, vid, &zero, Shape::Chunk, None);
                let posted = kernel_post(&mut k, zero_payload, &["post", "migrate"], true);
                let model = oracle.post_migration(oi, &zero);
                agree(
                    step,
                    "net-zero chunk",
                    code_of(&posted),
                    verdict_code(&model),
                );
                let kernel = kernel_transition(&mut k, stale, true);
                let ops = vec!["post".to_string(), "migrate".to_string()];
                let model = oracle.finalize_run(oi, planned, key.as_bytes(), &ops, 2);
                agree(step, "stale finalize", code_of(&kernel), model);
                if let Err(r) = kernel {
                    refuse(&mut f, r.code);
                }
                continue;
            }
            let approved = plant != 1;
            let ops = vec!["post".to_string(), "migrate".to_string()];
            match kernel_plan(&k, vid, kind::FINALIZE, &key) {
                Ok(proposal) => {
                    let planned = oracle.run_chunks(oi);
                    let kernel = kernel_transition(&mut k, proposal, approved);
                    let model = oracle.finalize_run(
                        oi,
                        planned,
                        key.as_bytes(),
                        &ops,
                        if approved { 2 } else { 0 },
                    );
                    agree(step, "finalize", code_of(&kernel), model);
                    match kernel {
                        Ok(done) => {
                            assert_eq!(done.to, RunState::Finalized);
                            assert_eq!(done.chunks.len(), planned);
                            f.finalized += 1;
                            closed.push(i);
                        }
                        Err(r) => refuse(&mut f, r.code),
                    }
                }
                Err(r) => {
                    let model =
                        oracle.finalize_run(oi, oracle.run_chunks(oi), key.as_bytes(), &ops, 2);
                    agree(step, "finalize plan", Err(r.code), model);
                    refuse(&mut f, r.code);
                }
            }
        } else if roll < 78 {
            // Abandon a run; usually retry it under a new key with the same chunk keys.
            let i = open_runs[rng.below(open_runs.len() as u64) as usize];
            let (vid, oi) = (runs[i].vid, runs[i].oracle);
            let key = format!("abn-{serial}");
            let proposal = kernel_plan(&k, vid, kind::ABANDON, &key).expect("an open run plans");
            let planned = oracle.run_chunks(oi);
            let kernel = kernel_transition(&mut k, proposal, false);
            let ops = vec!["post".to_string(), "migrate".to_string()];
            let model = oracle.abandon_run(oi, planned, key.as_bytes(), &ops);
            agree(step, "abandon", code_of(&kernel), model);
            assert_eq!(kernel.expect("abandoned").to, RunState::Abandoned);
            f.abandoned += 1;
            closed.push(i);
            if rng.chance(70) {
                retry_of = Some(runs[i].prefix.clone());
                f.retried += 1;
            }
        } else if roll < 84 && !closed.is_empty() {
            // Finalize (or abandon) a closed run again: 130 from the plan.
            let c = closed[rng.below(closed.len() as u64) as usize];
            let key = format!("again-{serial}");
            let kernel = kernel_plan(&k, runs[c].vid, kind::FINALIZE, &key);
            let ops = vec!["post".to_string(), "migrate".to_string()];
            let model = oracle.finalize_run(
                runs[c].oracle,
                oracle.run_chunks(runs[c].oracle),
                key.as_bytes(),
                &ops,
                2,
            );
            agree(step, "finalize twice", code_of(&kernel), model);
            refuse(&mut f, kernel.expect_err("a closed run never plans").code);
        } else {
            // Ordinary trunk activity in P01.
            let a = FREE[rng.below(6) as usize];
            let mut b = FREE[rng.below(6) as usize];
            while b == a {
                b = FREE[rng.below(6) as usize];
            }
            let x = 1 + i128::from(rng.below(9_000));
            let intent = trunk_intent(
                &format!("t-{serial}"),
                vec![
                    leg(fa_reference::Side::Debit, a, x),
                    leg(fa_reference::Side::Credit, b, x),
                ],
            );
            let proposal = EntryPayload {
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                ..chunk_payload(&k, VId(0), &intent, Shape::NoRun, None)
            };
            let kernel = kernel_post(&mut k, proposal, &["post"], false);
            let model = oracle.post(&intent);
            agree(step, "trunk", code_of(&kernel), verdict_code(&model));
            f.trunk += 1;
        }
        checkpoints.push((k.db.frontier().unwrap(), oracle.known()));
        if step % 20 == 19 {
            for (seq, known) in checkpoints.iter().step_by(4) {
                assert_fold(&k, &oracle, OPENING, *seq, *known, step);
                assert_fold(&k, &oracle, P01, *seq, *known, step);
                f.known_checks += 1;
            }
        }
    }
    // Every recorded coordinate, at the end.
    for (seq, known) in &checkpoints {
        assert_fold(&k, &oracle, OPENING, *seq, *known, 440);
    }
    // Abandoned runs' chunks stay journaled: their entries still read back.
    for c in &closed {
        if oracle.run_state(runs[*c].oracle) == Some(fa_reference::RunState::Abandoned)
            && runs[*c].posted > 0
        {
            let vid = fa_model::migration_entry_vid(
                k.book.book_id,
                runs[*c].vid,
                format!("{}-0", runs[*c].prefix).as_bytes(),
            );
            assert!(
                k.db.vertex(vid).unwrap().is_some(),
                "an abandoned run's chunk is journaled, never deleted"
            );
        }
    }

    // Coverage floors: every outcome the law can reach, reached repeatedly.
    let floors: [(&str, usize, usize); 9] = [
        ("runs opened", f.opened, 10),
        ("chunks staged", f.chunks, 30),
        ("runs finalized", f.finalized, 3),
        ("runs abandoned", f.abandoned, 2),
        ("retry runs reusing chunk keys", f.retried, 2),
        (
            "legacy timestamps as provenance only",
            f.legacy_timestamps,
            3,
        ),
        ("identical retries recorded", f.recorded, 3),
        ("trunk posts", f.trunk, 20),
        ("known-at comparisons", f.known_checks, 100),
    ];
    for (what, got, floor) in floors {
        assert!(got >= floor, "{what}: {got} < {floor}");
    }
    for code in [
        "FA-REF-001", // an unbalanced chunk
        "FA-REF-131", // a fold that does not tie out (or a declared balance that does not balance)
        "FA-REF-130", // a closed run: a chunk, or a second Finalize
        "FA-REF-132", // outside a run: no run, provenance on an Original, a Normal period
        "FA-REF-012", // a chunk or a Finalize without its approvals
        "FA-REF-032", // a run key reused, or a chunk key with new content
        "FA-REF-003", // a balanced chunk in a unit its accounts do not admit
    ] {
        let got = f.refused.get(code).copied().unwrap_or(0);
        assert!(got >= 3, "{code} planted {got} times: {:?}", f.refused);
    }
}

/// Crash points around activation (fa-kjl acceptance): between chunks the
/// run stays Open and its committed chunks invisible; a Finalize staged but
/// not published changes nothing; after the Finalize publishes, the whole
/// run is visible at every known-at from its commit on, and never before.
#[test]
fn activation_is_all_or_nothing_across_crash_points() {
    let (mut k, _) = setup();
    let mut rng = Rng(0x0BAD_CAFE);
    let (spec, chunks) = plan_run(&mut rng, "crash-run");
    let run = kernel_open(&mut k, &spec, "open-crash", &["post", "migrate"])
        .expect("opens")
        .run;
    post_chunk(&mut k, run, "crash-0", chunks[0].clone());

    // Crash between chunks: chunk 1 staged in a transaction that never commits.
    let staged = fa_model::migration_entry_vid(k.book.book_id, run, b"crash-1");
    let purposes = k.ctx();
    let txn_cx = purposes.txn();
    let mut doomed = k.db.begin(&txn_cx).expect("begin");
    let mut write = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    write.create_vertex(staged, vec![fa_model::symbols::label::ENTRY], Vec::new());
    doomed
        .write_ordered(&mut k.db, vec![write])
        .expect("staged, never committed");
    let committed = k.db.frontier().unwrap();
    drop(doomed);
    let mut k = crash_and_reopen(k);
    assert_eq!(k.db.frontier().unwrap(), committed);
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Open
    );
    let first = fa_model::migration_entry_vid(k.book.book_id, run, b"crash-0");
    assert!(
        k.db.vertex(first).unwrap().is_some(),
        "chunk 0 is journaled"
    );
    assert!(k.db.vertex(staged).unwrap().is_none(), "chunk 1 never was");
    assert!(
        opening_net(&k, None).is_empty(),
        "an Open run's chunks are invisible"
    );

    for (i, legs) in chunks.iter().enumerate().skip(1) {
        post_chunk(&mut k, run, &format!("crash-{i}"), legs.clone());
    }
    assert!(opening_net(&k, None).is_empty());

    // Crash before the Finalize publishes: the activation's compare-and-set
    // staged, then dropped.
    let proposal = kernel_plan(&k, run, kind::FINALIZE, "fin-crash").expect("ties out");
    let digest = proposal.proposal_digest().unwrap();
    let approvals = approve(&mut k, digest);
    let purposes = k.ctx();
    let txn_cx = purposes.txn();
    let mut doomed = k.db.begin(&txn_cx).expect("begin");
    let mut write = WriteBatch::new(fa_model::symbols::relation::IN_MIGRATION_RUN);
    write.compare_and_set_vertex_property(
        run,
        fa_model::symbols::property::STATE,
        Some(fgdb_types::CanonicalScalar::Int(0)),
        fgdb_types::CanonicalScalar::Int(1),
        fgdb::WriteMismatchPolicy::AbortWrite,
    );
    doomed
        .write_ordered(&mut k.db, vec![write])
        .expect("staged, never committed");
    let before_finalize = k.db.frontier().unwrap();
    drop(doomed);
    let mut k = crash_and_reopen(k);
    assert_eq!(k.db.frontier().unwrap(), before_finalize);
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Open
    );
    assert!(opening_net(&k, None).is_empty());

    // The Finalize publishes (the same approved proposal), then a crash.
    let req = RunControlRequest {
        proposal,
        capability: capability(&["post", "migrate"]),
        approvals,
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let done = k
        .runtime
        .block_on(async move { transition_run(db, &ctx, book, req).await })
        .expect("kernel")
        .expect("finalized");
    assert_eq!(done.chunks.len(), chunks.len());
    let k = crash_and_reopen(k);
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Finalized
    );
    assert_eq!(
        opening_net(&k, None),
        declared(&spec),
        "the whole run, at once"
    );
    assert_eq!(
        opening_net(&k, Some(done.recorded_at)),
        declared(&spec),
        "visible from the Finalize's own commit"
    );
    assert!(
        opening_net(&k, Some(before_finalize)).is_empty(),
        "and never at an earlier known-at"
    );
    let opened = read_run(&k.db, run, Some(before_finalize))
        .unwrap()
        .unwrap();
    assert_eq!(opened.state, RunState::Open);
    // The Finalize's state write versions the run vertex at its own commit;
    // the run still opened when it opened.
    let finalized = read_run(&k.db, run, None).unwrap().unwrap();
    assert!(opened.opened_at < done.recorded_at);
    assert_eq!(finalized.opened_at, opened.opened_at);
    assert_eq!(
        k.db.vertex(run).unwrap().unwrap().created_at,
        done.recorded_at,
        "the selected version is the Finalize's"
    );
}

#[test]
fn migration_controls_refuse_base_totals_without_consuming_their_keys() {
    let (mut k, _) = setup();
    let (spec, _) = plan_run(&mut Rng(0x00F1_7001), "valued-control");
    let body = body_of(&k, &spec);
    let totals = || fa_model::BaseTotals {
        unit_id: usd().0,
        debits: 0,
        credits: 0,
        fx_law_oid: Oid([0x91; 32]),
        rate_doc_oids: vec![Oid([0x92; 32])],
        residual: None,
    };
    let mut proposal = open_proposal(
        &k.book,
        PRINCIPAL,
        &body,
        vec![k.tb],
        b"valued-open",
        sealed(&k.book, "open run"),
    )
    .unwrap();
    proposal.base_totals = Some(totals());
    let encoded = proposal.clone().seal(Vec::new(), None).unwrap();
    assert_eq!(
        fa_model::Entry::decode(&encoded.encode().unwrap()).unwrap(),
        encoded,
        "publication refusal preserves the existing durable decoder"
    );
    let head = k.db.frontier().unwrap();
    let req = RunControlRequest {
        proposal,
        capability: capability(&["post", "migrate"]),
        approvals: Vec::new(),
    };
    let ctx = k.ctx();
    let refusal = k
        .runtime
        .block_on(open_run(&mut k.db, &ctx, &k.book, &body, req))
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", exit::USAGE));
    assert!(refusal.message.contains("base_totals"), "{refusal}");
    assert_eq!(k.db.frontier().unwrap(), head);

    let run = kernel_open(&mut k, &spec, "valued-open", &["post", "migrate"])
        .expect("a native control with the same key opens")
        .run;
    let clean = kernel_plan(&k, run, kind::ABANDON, "valued-abandon").unwrap();
    let mut valued = clean.clone();
    valued.base_totals = Some(totals());
    let head = k.db.frontier().unwrap();
    let refusal = kernel_transition(&mut k, valued, false).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", exit::USAGE));
    assert!(refusal.message.contains("base_totals"), "{refusal}");
    assert_eq!(k.db.frontier().unwrap(), head);
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Open
    );
    kernel_transition(&mut k, clean, false).expect("the same valid transition still works");
    assert_eq!(
        read_run(&k.db, run, None).unwrap().unwrap().state,
        RunState::Abandoned
    );
}

/// An invalid final chunk (fa-kjl acceptance): Finalize refuses and names
/// the lines that do not tie out; the run is abandoned (its chunks stay
/// journaled and invisible); a retry under a new run key reuses the chunk
/// keys — the identity includes the run — and finalizes.
#[test]
fn an_invalid_final_chunk_is_abandoned_and_the_retry_finalizes() {
    let (mut k, mut oracle) = setup();
    let mut rng = Rng(0x00F1_4A11);
    let (spec, chunks) = plan_run(&mut rng, "run-a");
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let run_a = kernel_open(&mut k, &spec, "open-a", &["post", "migrate"])
        .expect("opens")
        .run;
    let oracle_a = oracle
        .open_run(&spec, b"open-a", &ops)
        .expect("oracle opens");
    let last = chunks.len() - 1;
    for (i, legs) in chunks.iter().enumerate() {
        let mut legs = legs.clone();
        if i == last {
            for l in &mut legs {
                l.mantissa += 5; // balanced, but not the legacy figure
            }
        }
        let intent = chunk_intent(&format!("chunk-{i}"), legs.clone());
        post_chunk(&mut k, run_a, &format!("chunk-{i}"), legs);
        assert!(matches!(
            oracle.post_migration(oracle_a, &intent),
            Verdict::Posted { .. }
        ));
    }
    let refused = kernel_plan(&k, run_a, kind::FINALIZE, "fin-a").expect_err("does not tie out");
    assert_eq!(refused.code, "FA-REF-131", "{refused}");
    assert_eq!(
        oracle.finalize_run(oracle_a, chunks.len(), b"fin-a", &ops, 2),
        Err("FA-REF-131")
    );
    let bad = &chunks[last][0].account;
    assert!(refused.message.contains(&format!("`{bad}`")), "{refused}");
    // Defence in depth: a Finalize built by hand, binding the run's true
    // chunk digest, approved twice, still refuses at commit (the kernel
    // refolds; it never trusts the plan).
    let run = read_run(&k.db, run_a, None).unwrap().expect("run A");
    let tie = tie_out(&k.db, &k.book, &run, k.db.frontier().unwrap()).unwrap();
    assert!(!tie.mismatches.is_empty());
    let forged = fa_journal::migration::control_proposal(
        &k.book,
        PRINCIPAL,
        run_a,
        run.body.digest().unwrap(),
        kind::FINALIZE,
        tie.digest,
        run.body.opening_date,
        b"fin-forged",
        sealed(&k.book, "run transition"),
        Vec::new(),
    );
    let r = kernel_transition(&mut k, forged, true).expect_err("the fold does not tie out");
    assert_eq!((r.code, r.exit), ("FA-REF-131", exit::REFUSAL), "{r}");
    assert_eq!(
        read_run(&k.db, run_a, None).unwrap().unwrap().state,
        RunState::Open
    );

    let abandon = kernel_plan(&k, run_a, kind::ABANDON, "abn-a").expect("an open run plans");
    let abandoned = kernel_transition(&mut k, abandon, false).expect("abandoned");
    assert_eq!(abandoned.to, RunState::Abandoned);
    oracle
        .abandon_run(oracle_a, chunks.len(), b"abn-a", &ops)
        .expect("oracle abandons");

    // The retry: a new run key, the same chunk keys.
    let mut retry = spec.clone();
    retry.key = "run-b".into();
    let run_b = kernel_open(&mut k, &retry, "open-b", &["post", "migrate"])
        .expect("opens")
        .run;
    let oracle_b = oracle
        .open_run(&retry, b"open-b", &ops)
        .expect("oracle opens");
    for (i, legs) in chunks.iter().enumerate() {
        let posted = post_chunk(&mut k, run_b, &format!("chunk-{i}"), legs.clone());
        assert!(
            matches!(posted, Posted::Committed { .. }),
            "a new run is a new identity, never the abandoned run's recorded outcome"
        );
        assert!(matches!(
            oracle.post_migration(oracle_b, &chunk_intent(&format!("chunk-{i}"), legs.clone())),
            Verdict::Posted { .. }
        ));
    }
    let before = k.db.frontier().unwrap();
    let known_before = oracle.known();
    let fin = kernel_plan(&k, run_b, kind::FINALIZE, "fin-b").expect("ties out");
    kernel_transition(&mut k, fin, true).expect("finalized");
    oracle
        .finalize_run(oracle_b, chunks.len(), b"fin-b", &ops, 2)
        .expect("oracle finalizes");

    assert_eq!(
        opening_net(&k, None),
        declared(&spec),
        "run B only, never run A"
    );
    assert_fold(
        &k,
        &oracle,
        OPENING,
        k.db.frontier().unwrap(),
        oracle.known(),
        0,
    );
    assert_fold(&k, &oracle, OPENING, before, known_before, 0);
    for i in 0..chunks.len() {
        let a =
            fa_model::migration_entry_vid(k.book.book_id, run_a, format!("chunk-{i}").as_bytes());
        assert!(
            k.db.vertex(a).unwrap().is_some(),
            "run A's chunks stay journaled"
        );
    }
    // A closed run takes nothing more: a late chunk into A is 130.
    let late = chunk_intent("late", chunks[0].clone());
    let late_payload = chunk_payload(&k, run_a, &late, Shape::Chunk, None);
    let r = kernel_post(&mut k, late_payload, &["post", "migrate"], true)
        .expect_err("an abandoned run is closed");
    assert_eq!(r.code, "FA-REF-130", "{r}");
}

#[test]
fn maintainer_tracks_migration_visibility_across_activation_and_abandonment() {
    let (mut k, mut oracle) = setup();
    let mut rng = Rng(0x00A6_71A7_E001);
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let advance = |k: &mut Kernel| {
        let ctx = k.ctx();
        k.runtime
            .block_on(fa_registers::advance(&mut k.db, &ctx, &k.book, OPENING))
            .expect("the maintainer advances")
    };
    let mut baseline = advance(&mut k).fold;
    for r in 0..3 {
        let key = format!("maintained-run-{r}");
        let open_key = format!("maintained-open-{r}");
        let (spec, chunks) = plan_run(&mut rng, &key);
        let run = kernel_open(&mut k, &spec, &open_key, &["post", "migrate"])
            .expect("opens")
            .run;
        let o = oracle
            .open_run(&spec, open_key.as_bytes(), &ops)
            .expect("oracle opens");
        for (i, legs) in chunks.iter().enumerate() {
            let chunk_key = format!("maintained-{r}-{i}");
            post_chunk(&mut k, run, &chunk_key, legs.clone());
            assert!(matches!(
                oracle.post_migration(o, &chunk_intent(&chunk_key, legs.clone())),
                Verdict::Posted { .. }
            ));
            // One run leaves every chunk in the unread suffix; another
            // consumes each invisible chunk before its later activation.
            if r != 2 {
                let staged = advance(&mut k);
                assert!(!staged.rebuilt);
                assert_eq!(staged.fold, baseline, "Open chunks never contribute");
                assert!(
                    fa_registers::verify_period(&k.db, &k.book, OPENING)
                        .unwrap()
                        .is_green()
                );
            }
        }
        let before = k.db.frontier().unwrap();
        let known_before = oracle.known();
        let finalize = r != 0;
        let kind = if finalize {
            kind::FINALIZE
        } else {
            kind::ABANDON
        };
        let close_key = format!("maintained-close-{r}");
        let plan = kernel_plan(&k, run, kind, &close_key).expect("plans");
        let transition = kernel_transition(&mut k, plan, finalize).expect("closes");
        if finalize {
            oracle
                .finalize_run(o, chunks.len(), close_key.as_bytes(), &ops, 2)
                .expect("oracle finalizes");
        } else {
            oracle
                .abandon_run(o, chunks.len(), close_key.as_bytes(), &ops)
                .expect("oracle abandons");
        }
        // Beside a period whose register ends after the run was closed, this
        // one's still ends before it: a chunk activated in between is not in
        // the shorter prefix, although it was recorded there (fa-v2jx).
        let ctx = k.ctx();
        k.runtime
            .block_on(fa_registers::advance(
                &mut k.db,
                &ctx,
                &k.book,
                "FY2026-P01",
            ))
            .expect("the maintainer advances the other period");
        let query = ctx.query();
        let periods = [OPENING, "FY2026-P01"];
        let alone: Vec<_> = periods
            .iter()
            .map(|period| {
                fa_registers::verify_period_with_context(&k.db, &query, &k.book, period).unwrap()
            })
            .collect();
        assert!(alone.iter().all(|verified| verified.is_green()));
        let together: Vec<_> =
            fa_registers::verify_periods_with_context(&k.db, &query, &k.book, &periods)
                .into_iter()
                .map(Result::unwrap)
                .collect();
        assert_eq!(together, alone);
        let published = advance(&mut k);
        assert_eq!(published.rebuilt, finalize);
        if finalize {
            assert_eq!(published.fold.watermark, Some(transition.recorded_at));
            assert_eq!(
                published.fold,
                fold_period_at(&k.db, &k.book, OPENING, published.fold.watermark).unwrap(),
                "the contributing watermark includes migration activation"
            );
            let account = account_vid(k.book.book_id, &spec.lines[0].0);
            let explanation = fa_registers::explain_balance(&k.db, &k.book, account, OPENING, None)
                .expect("the activation has an explanation");
            assert_eq!(explanation.last_changed_at(), Some(transition.recorded_at));
            for contribution in &explanation.contributions {
                let (entry, recorded_at) = fa_journal::post::read_entry(&k.db, contribution.entry)
                    .unwrap()
                    .expect("the entry is still journaled");
                assert_eq!(contribution.recorded_at, recorded_at);
                if matches!(entry.proposal.origin, EntryOrigin::Migration { run_ref, .. } if run_ref == run)
                {
                    assert_eq!(contribution.visible_at, transition.recorded_at);
                    assert!(contribution.recorded_at < contribution.visible_at);
                }
            }
            for change in &explanation.history {
                let historical =
                    fold_period_at(&k.db, &k.book, OPENING, Some(change.recorded_at)).unwrap();
                let amounts = historical
                    .cells
                    .iter()
                    .find(|c| c.key.account == account && c.key.unit_id == change.unit_id)
                    .map_or((0, 0), |c| (c.debits, c.credits));
                assert_eq!((change.debits, change.credits), amounts);
            }
        }
        let entity = fa_registers::fold_period_by_entity(&k.db, &k.book, OPENING, None)
            .expect("entity fold");
        assert_eq!(entity.watermark, published.fold.watermark);
        if let Some(at) = entity.watermark {
            let historical = fa_registers::fold_period_by_entity(&k.db, &k.book, OPENING, Some(at))
                .expect("entity fold at its watermark");
            assert_eq!(historical.cells, entity.cells);
            assert_eq!(historical.pending, entity.pending);
            assert_eq!(historical.fold_digest, entity.fold_digest);
        }
        assert_eq!(
            published.fold,
            fold_period_at(&k.db, &k.book, OPENING, None).unwrap()
        );
        assert_fold(&k, &oracle, OPENING, before, known_before, r);
        assert_fold(
            &k,
            &oracle,
            OPENING,
            k.db.frontier().unwrap(),
            oracle.known(),
            r,
        );
        assert!(
            fa_registers::verify_period(&k.db, &k.book, OPENING)
                .unwrap()
                .is_green()
        );
        let repeated = advance(&mut k);
        assert!(!repeated.wrote, "activation contributes exactly once");
        assert_eq!(repeated.fold, published.fold);
        baseline = published.fold;
    }
}

/// Plan §8.6 PeriodBalances (the mid-year go-live) and §7.2 Historical
/// periods, kernel against oracle. A book going live on April 1 is born with
/// P01–P03 Historical and Locked. A PeriodBalances run stages the opening
/// balances (January 1) and one chunk per elapsed period; they are invisible
/// until Finalize, which ties out cumulatively per period; afterwards every
/// period folds as the oracle's. Planted, each reaching one check: an
/// Original in a Historical period (010, the Historical rule, not the Locked
/// matrix cell); opening a Historical period (040, the Historical rule, not
/// the state machine); a body that skips a period (100); a PeriodBalances run
/// in a book with no opening date (100); a chunk naming no period (132); a
/// chunk in a period the run does not declare (132); an OpeningOnly run's
/// chunk in a Historical period (132); and a mismatch confined to P02 (131,
/// every mismatched line naming P02) while P03's cumulative still ties out.
#[test]
fn period_balances_tie_out_cumulatively_and_historical_periods_admit_only_migration() {
    let (mut k, mut oracle) = setup_with(Some((go_live(), GO_LIVE_PERIOD)));
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |m: u8, d: u8| DateDay::from_ymd(2026, m, d).unwrap();
    let mut step = 0u64;
    let mut next = || {
        step += 1;
        step
    };

    // An Original dated in P02, a Historical period: refused by the
    // Historical rule (its cite), whatever the Locked matrix cell says.
    let original = Intent {
        date: day(2, 10),
        ..trunk_intent(
            "into-history",
            vec![leg(dr, "6000", 50), leg(cr, "1000", 50)],
        )
    };
    let payload = chunk_payload(&k, VId(0), &original, Shape::NoRun, None);
    let r =
        kernel_post(&mut k, payload, &["post"], false).expect_err("history admits only Migration");
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(
        r.cite.contains("Historical periods admit only Migration"),
        "{r}"
    );
    assert_eq!(verdict_code(&oracle.post(&original)), Err("FA-REF-010"));

    // Opening P02: the Historical rule's refusal, not the state machine's.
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
                    "FY2026-P02",
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-history",
                    desc,
                    &capability(&["close"]),
                    &[],
                )
                .await
            })
            .expect("kernel")
    };
    let r = opened.expect_err("a Historical period never transitions");
    assert_eq!(r.code, "FA-REF-040", "{r}");
    assert!(r.message.contains("is Historical"), "{r}");
    assert_eq!(
        oracle.transition("FY2026-P02", PeriodTransition::Open),
        Err("FA-REF-040")
    );

    let p01 = tb(10_500, 0, -500, 0);
    let p02 = tb(10_300, 0, -500, 200);
    let p03 = tb(10_600, 0, -800, 200);
    let spec = |key: &str, periods: Vec<(&str, TrialBalance)>| RunSpec {
        full_detail: None,
        key: key.into(),
        opening_date: opening_date(),
        lines: tb(10_000, 0, 0, 0),
        periods: periods
            .into_iter()
            .map(|(p, l)| (p.to_string(), l))
            .collect(),
    };

    // A body that skips P02 is refused at the Open (100, the history check).
    let skips = spec(
        "skips",
        vec![(P01, p01.clone()), ("FY2026-P03", p03.clone())],
    );
    let r = kernel_open(&mut k, &skips, "open-skips", &["post", "migrate"])
        .expect_err("every elapsed period, in order");
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("elapsed periods"), "{r}");
    assert_eq!(
        oracle.open_run(&skips, b"open-skips", &ops),
        Err("FA-REF-100")
    );

    // Run A: P02 is short 100 of cash (parked in payables) and P03 makes it
    // good, so only P02's cumulative trial balance fails to tie out.
    let a_spec = spec(
        "mismatch",
        vec![
            (P01, p01.clone()),
            ("FY2026-P02", p02.clone()),
            ("FY2026-P03", p03.clone()),
        ],
    );
    let a = kernel_open(&mut k, &a_spec, "open-a", &["post", "migrate"])
        .expect("opens")
        .run;
    let oa = oracle
        .open_run(&a_spec, b"open-a", &ops)
        .expect("oracle opens");
    let a_chunks = [
        period_chunk(
            "a-open",
            Some(OPENING),
            opening_date(),
            vec![leg(dr, "1000", 10_000), leg(cr, "3000", 10_000)],
        ),
        period_chunk(
            "a-p01",
            Some(P01),
            day(1, 31),
            vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
        ),
        period_chunk(
            "a-p02",
            Some("FY2026-P02"),
            day(2, 28),
            vec![
                leg(dr, "6000", 200),
                leg(cr, "1000", 100),
                leg(cr, "2000", 100),
            ],
        ),
        period_chunk(
            "a-p03",
            Some("FY2026-P03"),
            day(3, 31),
            vec![
                leg(dr, "1000", 200),
                leg(dr, "2000", 100),
                leg(cr, "4000", 300),
            ],
        ),
    ];
    for intent in &a_chunks {
        let s = next();
        stage_both(&mut k, &mut oracle, (a, oa), intent, s, "run A chunk").expect("stages");
    }
    let tie = tie_out(
        &k.db,
        &k.book,
        &read_run(&k.db, a, None).unwrap().unwrap(),
        k.db.frontier().unwrap(),
    )
    .expect("tie-out");
    assert_eq!(tie.chunks.len(), 4);
    assert!(!tie.mismatches.is_empty());
    assert!(
        tie.mismatches
            .iter()
            .all(|l| l.period.as_deref() == Some("FY2026-P02")),
        "only P02 fails: {:?}",
        tie.mismatches
    );
    let r = kernel_plan(&k, a, kind::FINALIZE, "finalize-a").expect_err("P02 does not tie out");
    assert_eq!((r.code, r.exit), ("FA-REF-131", exit::REFUSAL), "{r}");
    assert!(r.message.contains("through `FY2026-P02`"), "{r}");
    assert_eq!(
        oracle.finalize_run(oa, 4, b"finalize-a", &ops, 2),
        Err("FA-REF-131")
    );
    let abandon = kernel_plan(&k, a, kind::ABANDON, "abandon-a").expect("plans");
    kernel_transition(&mut k, abandon, false).expect("abandons");
    oracle
        .abandon_run(oa, 4, b"abandon-a", &ops)
        .expect("oracle abandons");

    // Run B, well formed. Planted chunks first: no period named (132 at the
    // naming rule), a period the run does not declare (132 at the run rule).
    let b_spec = spec(
        "go-live",
        vec![(P01, p01), ("FY2026-P02", p02), ("FY2026-P03", p03)],
    );
    let b = kernel_open(&mut k, &b_spec, "open-b", &["post", "migrate"])
        .expect("opens")
        .run;
    let ob = oracle
        .open_run(&b_spec, b"open-b", &ops)
        .expect("oracle opens");
    let unnamed = period_chunk(
        "b-unnamed",
        None,
        day(1, 31),
        vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
    );
    let s = next();
    assert_eq!(
        stage_both(
            &mut k,
            &mut oracle,
            (b, ob),
            &unnamed,
            s,
            "a chunk naming no period"
        ),
        Err("FA-REF-132")
    );
    let live = period_chunk(
        "b-live",
        Some(GO_LIVE_PERIOD),
        day(4, 10),
        vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
    );
    let s = next();
    assert_eq!(
        stage_both(
            &mut k,
            &mut oracle,
            (b, ob),
            &live,
            s,
            "a chunk in an undeclared period"
        ),
        Err("FA-REF-132")
    );
    let b_chunks = [
        period_chunk(
            "b-open",
            Some(OPENING),
            opening_date(),
            vec![leg(dr, "1000", 10_000), leg(cr, "3000", 10_000)],
        ),
        period_chunk(
            "b-p01",
            Some(P01),
            day(1, 31),
            vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
        ),
        period_chunk(
            "b-p02",
            Some("FY2026-P02"),
            day(2, 28),
            vec![leg(dr, "6000", 200), leg(cr, "1000", 200)],
        ),
        period_chunk(
            "b-p03",
            Some("FY2026-P03"),
            day(3, 31),
            vec![leg(dr, "1000", 300), leg(cr, "4000", 300)],
        ),
    ];
    for intent in &b_chunks {
        let s = next();
        stage_both(&mut k, &mut oracle, (b, ob), intent, s, "run B chunk").expect("stages");
    }

    // An OpeningOnly run's chunk in a Historical period: 132 at the run rule.
    let c_spec = spec("opening-only", Vec::new());
    let c = kernel_open(&mut k, &c_spec, "open-c", &["post", "migrate"])
        .expect("opens")
        .run;
    let oc = oracle
        .open_run(&c_spec, b"open-c", &ops)
        .expect("oracle opens");
    let historical = period_chunk(
        "c-p01",
        Some(P01),
        day(1, 31),
        vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
    );
    let s = next();
    assert_eq!(
        stage_both(
            &mut k,
            &mut oracle,
            (c, oc),
            &historical,
            s,
            "OpeningOnly into history"
        ),
        Err("FA-REF-132")
    );

    // Staged: every period folds empty on both sides.
    let periods = [OPENING, P01, "FY2026-P02", "FY2026-P03"];
    for p in periods {
        let s = next();
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), s);
        assert!(
            fold_period_at(&k.db, &k.book, p, None)
                .unwrap()
                .cells
                .is_empty(),
            "{p} staged"
        );
    }

    // Finalize B: every period folds as the oracle's, and P02 is its chunk.
    let fin = kernel_plan(&k, b, kind::FINALIZE, "finalize-b").expect("ties out");
    kernel_transition(&mut k, fin, true).expect("finalizes");
    oracle
        .finalize_run(ob, 4, b"finalize-b", &ops, 2)
        .expect("oracle finalizes");
    for p in periods {
        let s = next();
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), s);
        assert!(
            !fold_period_at(&k.db, &k.book, p, None)
                .unwrap()
                .cells
                .is_empty(),
            "{p} active"
        );
    }
    let p02 = fold_period_at(&k.db, &k.book, "FY2026-P02", None).unwrap();
    let cash = p02
        .cells
        .iter()
        .find(|c| c.key.account == account_vid(k.book.book_id, "1000"))
        .expect("cash moved in P02");
    assert_eq!((cash.debits, cash.credits), (0, 200));

    // A book with no opening date has no Historical period to declare.
    let (mut plain, mut plain_oracle) = setup();
    let r = kernel_open(&mut plain, &b_spec, "open-plain", &["post", "migrate"])
        .expect_err("no opening date");
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("no opening date"), "{r}");
    assert_eq!(
        plain_oracle.open_run(&b_spec, b"open-plain", &ops),
        Err("FA-REF-100")
    );
}

/// A sole-source historical import keeps its year-end closing chunk visible.
/// Migration retains its own class, not the source's original accounting class;
/// an income fold must refuse that ambiguous Closing-period chunk rather than
/// silently treating its equity transfer as negative revenue.
#[test]
fn income_activity_refuses_visible_migration_in_a_closing_period() {
    use fa_registers::fold_period_functional_excluding_classes;

    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let earned = usd_lines(&[("1000", 300), ("4000", -300)]);
    let periods = (1..=12)
        .map(|month| {
            (
                format!("FY2025-P{month:02}"),
                if month < 3 {
                    Vec::new()
                } else {
                    earned.clone()
                },
            )
        })
        .collect();
    let spec = full_detail("statement-history", Vec::new(), periods, Vec::new(), true);
    let run = kernel_open(
        &mut k,
        &spec,
        "open-statement-history",
        &["post", "migrate"],
    )
    .expect("opens a sole-source historical run")
    .run;
    let reference = oracle
        .open_run(&spec, b"open-statement-history", &ops)
        .unwrap();
    stage_all(
        &mut k,
        &mut oracle,
        (run, reference),
        &[
            period_chunk(
                "earned",
                Some("FY2025-P03"),
                DateDay::from_ymd(2025, 3, 15).unwrap(),
                vec![leg(dr, "1000", 300), leg(cr, "4000", 300)],
            ),
            period_chunk(
                "closed",
                Some("FY2025-CLOSE"),
                DateDay::from_ymd(2025, 12, 31).unwrap(),
                vec![leg(dr, "4000", 300), leg(cr, "3000", 300)],
            ),
        ],
        "historical statement source",
    );
    let staged = k.db.frontier().unwrap();
    let closing = ["FY2025-CLOSE".to_string()];
    let functional_staged = fold_period_functional_excluding_classes(
        &k.db,
        &k.book,
        &closing[0],
        Some(staged),
        &[EntryClass::CLOSING],
    )
    .unwrap();
    assert!(functional_staged.cells.is_empty());
    assert!(
        fa_registers::period_activity_excluding_classes(
            &k.db,
            &k.book,
            &closing,
            Some(staged),
            &[EntryClass::CLOSING],
        )
        .unwrap()
        .rows
        .is_empty(),
        "unfinalized migration remains invisible"
    );
    finalize_both(
        &mut k,
        &mut oracle,
        (run, reference),
        2,
        "finalize-statement-history",
    );
    let ordinary = fa_registers::period_activity(&k.db, &k.book, &closing, None).unwrap();
    assert_eq!(ordinary.unit_totals[&usd().0], (300, 300));
    let refused = fa_registers::period_activity_excluding_classes(
        &k.db,
        &k.book,
        &closing,
        None,
        &[EntryClass::CLOSING],
    )
    .expect_err("the retained Migration class does not establish its source classification");
    assert!(
        matches!(refused, fa_registers::RegisterError::InvalidSelection(ref why)
        if why.contains("migration entry") && why.contains("FY2025-CLOSE"))
    );
    let as_of_refused = fa_registers::activity_as_of_excluding_classes(
        &k.db,
        &k.book,
        DateDay::from_ymd(2025, 12, 31).unwrap(),
        None,
        &[EntryClass::CLOSING],
    )
    .expect_err("cumulative XBRL income must refuse the same ambiguous Closing-period migration");
    assert!(matches!(
        as_of_refused, fa_registers::RegisterError::InvalidSelection(ref why)
            if why.contains("migration entry") && why.contains("FY2025-CLOSE")
    ));
    let functional_refused = fold_period_functional_excluding_classes(
        &k.db,
        &k.book,
        &closing[0],
        None,
        &[EntryClass::CLOSING],
    )
    .expect_err("functional income must also refuse ambiguous imported Closing activity");
    assert!(
        matches!(functional_refused, fa_registers::RegisterError::InvalidSelection(ref why)
        if why.contains("migration entry") && why.contains("FY2025-CLOSE"))
    );
    let functional_income = fold_period_functional_excluding_classes(
        &k.db,
        &k.book,
        "FY2025-P03",
        None,
        &[EntryClass::CLOSING],
    )
    .unwrap();
    assert_eq!(functional_income.total_debits().unwrap(), 300);
    assert_eq!(functional_income.total_credits().unwrap(), 300);
    assert_eq!(
        fold_period_functional_excluding_classes(
            &k.db,
            &k.book,
            &closing[0],
            Some(staged),
            &[EntryClass::CLOSING],
        )
        .unwrap(),
        functional_staged,
        "functional visibility remains pinned after migration activation"
    );
    let income = fa_registers::period_activity_excluding_classes(
        &k.db,
        &k.book,
        &["FY2025-P03".into()],
        None,
        &[EntryClass::CLOSING],
    )
    .unwrap();
    assert_eq!(
        income
            .rows
            .iter()
            .find(|row| row.code == "4000")
            .unwrap()
            .credits,
        300
    );
    assert!(
        fa_registers::period_activity_excluding_classes(
            &k.db,
            &k.book,
            &closing,
            Some(staged),
            &[EntryClass::CLOSING],
        )
        .unwrap()
        .rows
        .is_empty(),
        "historical visibility remains pinned after finalization"
    );
}

/// Plan §8.6 FullDetail (ruling 3675), kernel against oracle. Prior years: a
/// book going live at the fiscal-year start imports FY2025 legacy detail;
/// the detail ties out cumulatively, the Opening chunk ties to the chain at
/// the opening date, and the detail, dated before the run's opening date,
/// stays out of every fold: FY2025's periods fold empty on both sides, so
/// nothing is counted twice. Mid-year: a book going live April 1 imports
/// January–March detail on top of the January 1 opening balances; that
/// detail is dated on or after the run's opening date and counts. Planted:
/// an Opening chunk whose lines disagree with the chain at the fiscal-year
/// start (131, every mismatch naming the Opening period); a non-sole run
/// whose periods start after its opening date (100).
#[test]
fn full_detail_counts_detail_by_date_and_ties_the_opening_to_the_chain() {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let (dr, cr) = (fa_reference::Side::Debit, fa_reference::Side::Credit);
    let day = |y: i32, m: u8, d: u8| DateDay::from_ymd(y, m, d).unwrap();

    // Prior years: the go-live is 2026-01-01, so FY2025 is Historical.
    let (mut k, mut oracle) = setup_with(Some((opening_date(), P01)));
    create_year(&mut k, &mut oracle, 2025);
    let funded = usd_lines(&[("1000", 1_000), ("3000", -1_000)]);
    let billed = usd_lines(&[("1000", 700), ("1200", 300), ("3000", -1_000)]);
    let prior = full_detail(
        "prior-years",
        billed.clone(),
        (1..=12)
            .map(|m| {
                let cum = if m < 6 {
                    funded.clone()
                } else {
                    billed.clone()
                };
                (format!("FY2025-P{m:02}"), cum)
            })
            .collect(),
        Vec::new(),
        false,
    );
    let run = kernel_open(&mut k, &prior, "open-prior", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&prior, b"open-prior", &ops)
        .expect("oracle opens");
    let chunks = [
        period_chunk(
            "prior-open",
            Some(OPENING),
            opening_date(),
            vec![
                leg(dr, "1000", 700),
                leg(dr, "1200", 300),
                leg(cr, "3000", 1_000),
            ],
        ),
        period_chunk(
            "prior-jan",
            Some("FY2025-P01"),
            day(2025, 1, 15),
            vec![leg(dr, "1000", 1_000), leg(cr, "3000", 1_000)],
        ),
        period_chunk(
            "prior-jun",
            Some("FY2025-P06"),
            day(2025, 6, 10),
            vec![leg(dr, "1200", 300), leg(cr, "1000", 300)],
        ),
    ];
    stage_all(&mut k, &mut oracle, (run, o), &chunks, "prior-year chunk");
    finalize_both(&mut k, &mut oracle, (run, o), 3, "finalize-prior");
    for p in [OPENING, "FY2025-P01", "FY2025-P06"] {
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), 1);
    }
    for p in ["FY2025-P01", "FY2025-P06"] {
        assert!(
            fold_period_at(&k.db, &k.book, p, None)
                .unwrap()
                .cells
                .is_empty(),
            "{p}: detail before the opening date is summarized, not counted"
        );
    }
    assert!(
        !fold_period_at(&k.db, &k.book, OPENING, None)
            .unwrap()
            .cells
            .is_empty()
    );

    // Mid-year: the go-live is April 1; January–March detail counts.
    let (mut k, mut oracle) = setup_with(Some((go_live(), GO_LIVE_PERIOD)));
    let base = usd_lines(&[("1000", 5_000), ("3000", -5_000)]);
    let after_p01 = usd_lines(&[("1000", 5_500), ("3000", -5_000), ("4000", -500)]);
    let after_p03 = usd_lines(&[
        ("1000", 5_300),
        ("3000", -5_000),
        ("4000", -500),
        ("6000", 200),
    ]);
    let mid_periods = || {
        vec![
            (P01.to_string(), after_p01.clone()),
            ("FY2026-P02".to_string(), after_p01.clone()),
            ("FY2026-P03".to_string(), after_p03.clone()),
        ]
    };
    let detail = |prefix: &str| {
        [
            period_chunk(
                &format!("{prefix}-jan"),
                Some(P01),
                day(2026, 1, 20),
                vec![leg(dr, "1000", 500), leg(cr, "4000", 500)],
            ),
            period_chunk(
                &format!("{prefix}-mar"),
                Some("FY2026-P03"),
                day(2026, 3, 5),
                vec![leg(dr, "6000", 200), leg(cr, "1000", 200)],
            ),
        ]
    };

    // Planted: periods that start after the run's opening date (100).
    let late = full_detail(
        "late",
        base.clone(),
        mid_periods().into_iter().skip(1).collect(),
        after_p01.clone(),
        false,
    );
    let r = kernel_open(&mut k, &late, "open-late", &["post", "migrate"])
        .expect_err("the chain has no value at the opening date");
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("after the run's opening date"), "{r}");
    assert_eq!(
        oracle.open_run(&late, b"open-late", &ops),
        Err("FA-REF-100")
    );

    // Planted: the Opening chunk carries 6,000 while the chain says 5,000.
    let off = usd_lines(&[("1000", 6_000), ("3000", -6_000)]);
    let wrong = full_detail(
        "wrong-opening",
        off.clone(),
        mid_periods(),
        base.clone(),
        false,
    );
    let run = kernel_open(&mut k, &wrong, "open-wrong", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&wrong, b"open-wrong", &ops)
        .expect("oracle opens");
    let mut chunks = vec![period_chunk(
        "wrong-open",
        Some(OPENING),
        opening_date(),
        vec![leg(dr, "1000", 6_000), leg(cr, "3000", 6_000)],
    )];
    chunks.extend(detail("wrong"));
    stage_all(
        &mut k,
        &mut oracle,
        (run, o),
        &chunks,
        "mismatched run chunk",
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
    let r = kernel_plan(&k, run, kind::FINALIZE, "finalize-wrong").expect_err("disagrees");
    assert_eq!((r.code, r.exit), ("FA-REF-131", exit::REFUSAL), "{r}");
    assert!(r.message.contains(&format!("through `{OPENING}`")), "{r}");
    assert_eq!(
        oracle.finalize_run(o, 3, b"finalize-wrong", &ops, 2),
        Err("FA-REF-131")
    );
    let abandon = kernel_plan(&k, run, kind::ABANDON, "abandon-wrong").expect("plans");
    kernel_transition(&mut k, abandon, false).expect("abandons");
    oracle
        .abandon_run(o, 3, b"abandon-wrong", &ops)
        .expect("oracle abandons");

    // The well-formed mid-year run: opening plus January–March detail.
    let mid = full_detail("mid-year", base.clone(), mid_periods(), base.clone(), false);
    let run = kernel_open(&mut k, &mid, "open-mid", &["post", "migrate"])
        .expect("opens")
        .run;
    let o = oracle
        .open_run(&mid, b"open-mid", &ops)
        .expect("oracle opens");
    let mut chunks = vec![period_chunk(
        "mid-open",
        Some(OPENING),
        opening_date(),
        vec![leg(dr, "1000", 5_000), leg(cr, "3000", 5_000)],
    )];
    chunks.extend(detail("mid"));
    stage_all(&mut k, &mut oracle, (run, o), &chunks, "mid-year chunk");
    finalize_both(&mut k, &mut oracle, (run, o), 3, "finalize-mid");
    for p in [OPENING, P01, "FY2026-P02", "FY2026-P03"] {
        assert_fold(&k, &oracle, p, k.db.frontier().unwrap(), oracle.known(), 2);
    }
    assert!(
        !fold_period_at(&k.db, &k.book, P01, None)
            .unwrap()
            .cells
            .is_empty(),
        "detail on or after the opening date counts"
    );
}

#[test]
fn entry_to_migration_run_uses_in_migration_run_and_reads_legacy_controls() {
    let (mut k, _) = setup();
    let mut rng = Rng(0x00FA_7713);
    let (spec, chunks) = plan_run(&mut rng, "in-migration-run-edge");
    let opened = kernel_open(&mut k, &spec, "open-edge", &["post", "migrate"]).expect("opens");
    let run = opened.run;
    let mut expected_vids = vec![opened.control_entry];
    for (i, legs) in chunks.iter().enumerate() {
        let key = format!("edge-chunk-{i}");
        let posted = post_chunk(&mut k, run, &key, legs.clone());
        expected_vids.push(posted.entry_ref().vid);
    }
    let before_finalize = k.db.frontier().unwrap();
    let fin_plan = kernel_plan(&k, run, kind::FINALIZE, "fin-edge").expect("ties out");
    let finalized = kernel_transition(&mut k, fin_plan, true).expect("finalized");
    expected_vids.push(finalized.control_entry);

    let head = k.db.frontier().unwrap();
    let incoming: Vec<_> =
        k.db.edges_at(head)
            .expect("edges_at")
            .into_iter()
            .filter(|e| e.entry.dst == run)
            .collect();
    assert!(
        incoming
            .iter()
            .all(|e| e.entry.relation != fa_model::symbols::relation::CONTROLS),
        "new books write zero CONTROLS edges into MigrationRun"
    );
    let in_run_edges: Vec<_> = incoming
        .iter()
        .filter(|e| e.entry.relation == fa_model::symbols::relation::IN_MIGRATION_RUN)
        .collect();
    assert_eq!(in_run_edges.len(), expected_vids.len());

    let vids_now = fa_journal::run_entries(&k.db, run, None).expect("run_entries at head");
    assert_eq!(vids_now, expected_vids);

    let vids_before = fa_journal::run_entries(&k.db, run, Some(before_finalize))
        .expect("run_entries before finalize");
    assert_eq!(
        vids_before,
        expected_vids[..expected_vids.len() - 1],
        "known-at filter excludes the later finalize control"
    );

    // Old-format fixture: replace IN_MIGRATION_RUN edges into `run` with legacy
    // CONTROLS edges (simulating a book written before fa-yyl3) and verify the
    // versioned readers still resolve every run entry, tie-out, and fold.
    let mut retire = WriteBatch::new(fa_model::symbols::relation::IN_MIGRATION_RUN);
    for edge in &in_run_edges {
        retire.delete_edge(edge.entry.eid);
    }
    write_raw(&mut k, retire);
    let mut legacy = WriteBatch::new(fa_model::symbols::relation::CONTROLS);
    for &src in &expected_vids {
        let eid = fa_journal::rows::edge_id(fa_model::symbols::relation::CONTROLS, src, run);
        legacy.add_edge(eid, src, run, Vec::new());
    }
    write_raw(&mut k, legacy);

    let legacy_vids =
        fa_journal::run_entries(&k.db, run, None).expect("legacy CONTROLS run_entries");
    assert_eq!(
        legacy_vids, expected_vids,
        "versioned reader accepts legacy CONTROLS edges on old-format books"
    );
    let run_record = read_run(&k.db, run, None)
        .expect("read_run")
        .expect("run exists");
    assert_eq!(run_record.state, RunState::Finalized);
    let tie = tie_out(&k.db, &k.book, &run_record, k.db.frontier().unwrap()).expect("tie_out");
    assert!(tie.mismatches.is_empty());
    assert_eq!(opening_net(&k, None), declared(&spec));
}
