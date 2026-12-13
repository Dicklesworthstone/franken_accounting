//! Atomic batches, drafts, dimension law, and Z-set projection differential tests.

use super::*;

/// fa-nl7: atomic batches against the independent oracle's literal batch
/// model (clone the oracle, post every member, keep the clone only when all
/// post) over seeded histories. Planted: an unbalanced member, a member
/// whose key an earlier batch recorded, a forward settlement, a changed
/// retry under a recorded key; and lawful in-batch applications (a receipt
/// settling an invoice earlier in its own batch) and identical retries.
/// Every verdict agrees, a refused batch writes nothing, and every register
/// cell of every period agrees at the end.
pub(super) fn batches_are_atomic_and_agree_with_the_independent_oracle_across_seeds() {
    for seed in [3_u64, 0x51ed_270b, 0x9e37_79b9] {
        let (mut k, mut oracle, periods) = setup();
        open_period(&mut k, &mut oracle, "FY2026-P03", 0);
        open_period(&mut k, &mut oracle, "FY2026-P04", 1);
        let usd = k.book.units.lookup("USD").unwrap();
        let dates = [
            DateDay::parse("2026-03-10").unwrap(),
            DateDay::parse("2026-04-20").unwrap(),
        ];
        let leg = |side, account: &str, mantissa| Leg {
            side,
            account: account.into(),
            unit: usd.0,
            entity: None,
            mantissa,
        };
        let mut rng = Rng(seed);
        let mut refs: Vec<EntryRef> = Vec::new();
        let mut recorded: Vec<(String, Vec<Intent>)> = Vec::new();
        let mut used_keys: Vec<Vec<u8>> = Vec::new();
        let (mut committed, mut refused, mut retried, mut in_batch_applications) = (0, 0, 0, 0);
        for b in 0..24 {
            let key = format!("batch-{seed}-{b}");
            let n = 1 + rng.below(3) as usize;
            let mut members: Vec<Intent> = Vec::new();
            for m in 0..n {
                let amount = 1 + rng.below(50_000) as i128;
                let date = dates[rng.below(2) as usize];
                let member_key = format!("{key}-m{m}").into_bytes();
                let mut intent = maintenance_intent("Original", date, amount, "");
                intent.key = member_key;
                // An invoice, sometimes followed by its own application.
                if rng.chance(40) {
                    intent.legs = vec![
                        leg(fa_reference::Side::Debit, "1200", amount),
                        leg(fa_reference::Side::Credit, "4000", amount),
                    ];
                }
                members.push(intent);
            }
            // An in-batch application: the last member pays an earlier
            // invoice member, within its amount.
            if let Some(pos) = members
                .iter()
                .position(|i| i.legs[0].account == "1200")
                .filter(|_| rng.chance(70))
            {
                let invoice_amount = members[pos].legs[0].mantissa;
                let paid = 1 + rng.below(invoice_amount as u64) as i128;
                let mut receipt = maintenance_intent("Original", dates[1], paid, "");
                receipt.key = format!("{key}-rcpt").into_bytes();
                receipt.legs = vec![
                    leg(fa_reference::Side::Debit, "1000", paid),
                    leg(fa_reference::Side::Credit, "1200", paid),
                ];
                receipt.settles = vec![Settle {
                    leg: 1,
                    target: refs.len() + pos,
                    ordinal: 0,
                    mantissa: paid,
                }];
                members.push(receipt);
            }
            // Plants.
            match rng.below(10) {
                0 => {
                    let last = members.len() - 1;
                    members[last].legs[1].mantissa += 1;
                }
                1 if !used_keys.is_empty() => {
                    members[0].key = used_keys[rng.below(used_keys.len() as u64) as usize].clone();
                }
                2 => {
                    // A forward settlement: the first member pays a member
                    // that comes later in the batch.
                    let mut later = maintenance_intent("Original", dates[0], 900, "");
                    later.key = format!("{key}-later").into_bytes();
                    later.legs = vec![
                        leg(fa_reference::Side::Debit, "1200", 900),
                        leg(fa_reference::Side::Credit, "4000", 900),
                    ];
                    let mut early = maintenance_intent("Original", dates[0], 100, "");
                    early.key = format!("{key}-early").into_bytes();
                    early.legs = vec![
                        leg(fa_reference::Side::Debit, "1000", 100),
                        leg(fa_reference::Side::Credit, "1200", 100),
                    ];
                    early.settles = vec![Settle {
                        leg: 1,
                        target: refs.len() + 1,
                        ordinal: 0,
                        mantissa: 100,
                    }];
                    members = vec![early, later];
                }
                _ => {}
            }
            // Predicted refs for in-batch targets, in member order.
            let mut extended = refs.clone();
            for intent in &members {
                if intent.settles.iter().all(|s| s.target < extended.len()) {
                    let predicted = predicted_ref(&k, intent, usd, &extended);
                    extended.push(predicted);
                } else {
                    // A forward target: give the kernel a placeholder ref
                    // that names no entry, as an unstaged member would.
                    extended.push(EntryRef {
                        vid: VId(u128::from(rng.next())),
                        entry_digest: [0; 32],
                    });
                }
            }
            let head = k.db.frontier().unwrap();
            let expected = oracle.post_batch(key.as_bytes(), &members);
            let actual = kernel_batch(&mut k, &key, &members, usd, &extended);
            match (&expected, actual) {
                (fa_reference::BatchVerdict::Posted { indices }, Ok(posted)) => {
                    assert!(!posted.already_recorded, "seed {seed} batch {b}");
                    assert_eq!(indices.len(), posted.entries.len(), "seed {seed} batch {b}");
                    assert_eq!(indices[0], refs.len(), "seed {seed} batch {b}");
                    assert_eq!(posted.recorded_at.0, head.0 + 1, "one commit");
                    in_batch_applications +=
                        members.iter().filter(|m| !m.settles.is_empty()).count();
                    refs.extend(posted.entries.iter().copied());
                    used_keys.extend(members.iter().map(|m| m.key.clone()));
                    recorded.push((key.clone(), members.clone()));
                    committed += 1;
                }
                (fa_reference::BatchVerdict::Refused { member, code }, Err(r)) => {
                    assert_eq!(r.code, *code, "seed {seed} batch {b}: {r}");
                    if let Some(i) = member {
                        assert!(
                            r.message.starts_with(&format!("batch member {i}")),
                            "seed {seed} batch {b}: {r}"
                        );
                    }
                    assert_eq!(
                        k.db.frontier().unwrap(),
                        head,
                        "a refused batch wrote nothing"
                    );
                    refused += 1;
                }
                (expected, actual) => {
                    panic!("seed {seed} batch {b}: oracle {expected:?}, kernel {actual:?}")
                }
            }
            // Retries of a recorded batch: identical (the outcome) or changed
            // (a conflict).
            if !recorded.is_empty() && rng.chance(30) {
                let (rkey, rmembers) = recorded[rng.below(recorded.len() as u64) as usize].clone();
                let head = k.db.frontier().unwrap();
                let ov = oracle.post_batch(rkey.as_bytes(), &rmembers);
                let kv =
                    kernel_batch(&mut k, &rkey, &rmembers, usd, &refs).expect("identical retry");
                let fa_reference::BatchVerdict::Recorded { indices } = ov else {
                    panic!("seed {seed}: oracle retry {ov:?}");
                };
                assert!(kv.already_recorded);
                assert_eq!(
                    kv.entries,
                    indices.iter().map(|i| refs[*i]).collect::<Vec<_>>()
                );
                let changed = vec![rmembers[0].clone()];
                if changed != rmembers {
                    let ov = oracle.post_batch(rkey.as_bytes(), &changed);
                    let r = kernel_batch(&mut k, &rkey, &changed, usd, &refs).unwrap_err();
                    assert_eq!(
                        ov,
                        fa_reference::BatchVerdict::Refused {
                            member: None,
                            code: r.code
                        }
                    );
                }
                assert_eq!(k.db.frontier().unwrap(), head, "retries write nothing");
                retried += 1;
            }
        }
        eprintln!(
            "seed {seed}: committed {committed} refused {refused} retried {retried} in-batch applications {in_batch_applications}"
        );
        assert!(
            committed >= 8 && refused >= 2 && retried >= 2,
            "seed {seed}"
        );
        assert!(
            in_batch_applications >= 2,
            "seed {seed}: in-batch applications"
        );
        assert_eq!(oracle.journal_len(), refs.len());
        for code in &periods {
            let kernel_fold = fold_period(&k.db, &k.book, code).unwrap();
            let model_fold = oracle.fold(code);
            assert_eq!(
                kernel_fold.cells.len(),
                model_fold.len(),
                "{code}: cell count"
            );
            for cell in &kernel_fold.cells {
                let account_code = ACCOUNTS
                    .iter()
                    .map(|(c, ..)| *c)
                    .find(|c| account_vid(k.book.book_id, c) == cell.key.account)
                    .expect("known account");
                let m = model_fold
                    .get(&(account_code.to_string(), cell.key.unit_id))
                    .expect("oracle cell");
                assert_eq!(
                    m.debits.to_i128(),
                    Some(cell.debits),
                    "{code}/{account_code}"
                );
                assert_eq!(
                    m.credits.to_i128(),
                    Some(cell.credits),
                    "{code}/{account_code}"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Drafts (plan §15.2, bead fa-s7x)
// ---------------------------------------------------------------------------

const APPROVER: VId = VId(70);
const CLERK: VId = VId(71);

fn draft_request(k: &Kernel, capability: Capability) -> DraftRequest {
    DraftRequest {
        capability,
        effective_date: control_day(),
        description: fresh_seal(&k.book.seal_key, "draft record"),
    }
}

fn kernel_open_draft(k: &mut Kernel, name: &str) -> Result<DraftRecorded, Refusal> {
    let req = draft_request(k, Capability::embedded(PRINCIPAL, &["post"]).unwrap());
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { open_draft(db, &ctx, book, name, req).await })
        .expect("draft kernel")
}

fn kernel_plan_draft(
    k: &mut Kernel,
    name: &str,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<DraftPlanned, Refusal> {
    let post = kernel_request(k, intent, usd, refs);
    let typed = PostIntent::new(post.proposal, post.approvals).expect("typed intent");
    let req = draft_request(k, post.capability);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { plan_into_draft(db, &ctx, book, name, typed, req).await })
        .expect("draft kernel")
}

fn kernel_promote_draft(
    k: &mut Kernel,
    name: &str,
    capability: Capability,
) -> Result<DraftPromoted, Refusal> {
    let req = draft_request(k, capability);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { promote_draft(db, &ctx, book, name, req).await })
        .expect("draft kernel")
}

fn kernel_discard_draft(
    k: &mut Kernel,
    name: &str,
    capability: Capability,
) -> Result<DraftRecorded, Refusal> {
    let req = draft_request(k, capability);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { discard_draft(db, &ctx, book, name, req).await })
        .expect("draft kernel")
}

/// fa-s7x: drafts against the independent oracle's literal draft model
/// (an owned intent log; a plan is a rehearsal on a thrown-away copy; a
/// promotion is the oracle's own batch law, behind its approver and
/// segregation rules) over seeded histories. Planted: an unbalanced
/// intent, another intent under a planned key, an unknown draft, a promoter
/// without approve, the owner promoting, April closing between planning and
/// promotion, planning into a promoted or discarded draft; and identical
/// re-plans, re-promotions and re-discards. Every verdict agrees, every
/// refusal writes nothing, and every period fold agrees at the end.
pub(super) fn drafts_agree_with_the_independent_oracle_across_seeds() {
    for seed in [5_u64, 0x00d0_cafe, 0x7f4a_7c15] {
        let (mut k, mut oracle, periods) = setup();
        open_period(&mut k, &mut oracle, "FY2026-P03", 0);
        open_period(&mut k, &mut oracle, "FY2026-P04", 1);
        let usd = k.book.units.lookup("USD").unwrap();
        let dates = [
            DateDay::parse("2026-03-10").unwrap(),
            DateDay::parse("2026-04-20").unwrap(),
        ];
        let mut rng = Rng(seed);
        let mut refs: Vec<EntryRef> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        let mut april_closed = false;
        let (mut promoted, mut refused, mut retried) = (0, 0, 0);
        let approver = || Capability::embedded(APPROVER, &["approve", "post"]).unwrap();
        for step in 0..60_u64 {
            let head = k.db.frontier().unwrap();
            let action = rng.below(10);
            let label = format!("seed {seed} step {step} action {action}");
            // Live targets, so positives occur as often as the planted
            // negatives (unknown, empty, closed drafts) do.
            let open_names: Vec<String> = names
                .iter()
                .filter(|n| {
                    oracle
                        .draft(n)
                        .is_some_and(|d| d.state == fa_reference::DraftState::Open)
                })
                .cloned()
                .collect();
            let ready: Vec<String> = open_names
                .iter()
                .filter(|n| oracle.draft(n).is_some_and(|d| !d.intents.is_empty()))
                .cloned()
                .collect();
            // Whether the oracle's verdict is a new record (one commit).
            let mut commits = false;
            match action {
                // Open a new draft (sometimes the identical retry).
                0 | 1 => {
                    let name = if !names.is_empty() && rng.chance(20) {
                        names[rng.below(names.len() as u64) as usize].clone()
                    } else {
                        let n = format!("d{seed}-{step}");
                        names.push(n.clone());
                        n
                    };
                    let expected = oracle.open_draft(&name, "p7");
                    let actual = kernel_open_draft(&mut k, &name);
                    match (&expected, &actual) {
                        (DraftVerdict::Recorded, Ok(r)) => {
                            assert!(!r.already_recorded, "{label}");
                            commits = true;
                        }
                        (DraftVerdict::AlreadyRecorded, Ok(r)) => {
                            assert!(r.already_recorded, "{label}");
                            retried += 1;
                        }
                        _ => panic!("{label}: oracle {expected:?}, kernel {actual:?}"),
                    }
                }
                // Plan an intent (planted: unbalanced, a reused key, unknown).
                2..=5 => {
                    let name = if names.is_empty() || rng.chance(5) {
                        format!("nope-{step}")
                    } else if !open_names.is_empty() && rng.chance(80) {
                        open_names[rng.below(open_names.len() as u64) as usize].clone()
                    } else {
                        names[rng.below(names.len() as u64) as usize].clone()
                    };
                    let amount = 1 + rng.below(40_000) as i128;
                    let date = dates[rng.below(2) as usize];
                    let mut intent = maintenance_intent(
                        "Original",
                        date,
                        amount,
                        &format!("plan-{seed}-{step}"),
                    );
                    match rng.below(8) {
                        0 => intent.legs[1].mantissa += 1,
                        1 => {
                            if let Some(planned) =
                                oracle.draft(&name).and_then(|d| d.intents.first()).cloned()
                            {
                                // The identical intent, or another under its key.
                                intent = planned;
                                if rng.chance(50) {
                                    intent.legs[0].mantissa += 1;
                                    intent.legs[1].mantissa += 1;
                                }
                            }
                        }
                        _ => {}
                    }
                    let expected = oracle.plan_into_draft(&name, "p7", &intent);
                    let actual = kernel_plan_draft(&mut k, &name, &intent, usd, &refs);
                    eprintln!("{label}: plan into {name}: oracle {expected:?}");
                    match (&expected, &actual) {
                        (DraftVerdict::Recorded, Ok(p)) => {
                            assert!(!p.recorded.already_recorded && p.plan.is_some(), "{label}");
                            commits = true;
                        }
                        (DraftVerdict::AlreadyRecorded, Ok(p)) => {
                            assert!(p.recorded.already_recorded && p.plan.is_none(), "{label}");
                            retried += 1;
                        }
                        (DraftVerdict::Refused { code, .. }, Err(r)) => {
                            assert_eq!(r.code, *code, "{label}: {r}");
                            refused += 1;
                        }
                        _ => panic!("{label}: oracle {expected:?}, kernel {actual:?}"),
                    }
                }
                // Promote (planted: a clerk without approve, the owner).
                6 | 7 => {
                    let Some(name) = (if !ready.is_empty() && rng.chance(70) {
                        Some(ready[rng.below(ready.len() as u64) as usize].clone())
                    } else {
                        (!names.is_empty())
                            .then(|| names[rng.below(names.len() as u64) as usize].clone())
                    }) else {
                        continue;
                    };
                    let (who, ops, cap) = match rng.below(6) {
                        0 => (
                            "clerk",
                            vec!["post"],
                            Capability::embedded(CLERK, &["post"]).unwrap(),
                        ),
                        1 => (
                            "p7",
                            vec!["approve", "post"],
                            Capability::embedded(PRINCIPAL, &["approve", "post"]).unwrap(),
                        ),
                        _ => ("approver", vec!["approve", "post"], approver()),
                    };
                    let expected = oracle.promote_draft(&name, who, &ops);
                    let actual = kernel_promote_draft(&mut k, &name, cap);
                    eprintln!("{label}: promote {name} by {who}: oracle {expected:?}");
                    match (&expected, &actual) {
                        (DraftVerdict::Promoted { indices, already }, Ok(p)) => {
                            assert_eq!(p.already_recorded, *already, "{label}");
                            if *already {
                                assert_eq!(
                                    p.entries,
                                    indices.iter().map(|i| refs[*i]).collect::<Vec<_>>(),
                                    "{label}"
                                );
                                retried += 1;
                            } else {
                                assert_eq!(indices.len(), p.entries.len(), "{label}");
                                assert_eq!(indices[0], refs.len(), "{label}");
                                assert_eq!(p.recorded_at.0, head.0 + 1, "{label}: one commit");
                                refs.extend(p.entries.iter().copied());
                                promoted += 1;
                                commits = true;
                            }
                        }
                        (DraftVerdict::Refused { member, code }, Err(r)) => {
                            assert_eq!(r.code, *code, "{label}: {r}");
                            if let Some(i) = member {
                                assert!(
                                    r.message.starts_with(&format!("batch member {i}")),
                                    "{label}: {r}"
                                );
                            }
                            refused += 1;
                        }
                        _ => panic!("{label}: oracle {expected:?}, kernel {actual:?}"),
                    }
                }
                // Discard (the owner, or an approver; sometimes a retry).
                8 => {
                    let Some(name) = (!names.is_empty())
                        .then(|| names[rng.below(names.len() as u64) as usize].clone())
                    else {
                        continue;
                    };
                    let (who, ops, cap) = if rng.chance(50) {
                        (
                            "p7",
                            vec!["post"],
                            Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
                        )
                    } else {
                        ("approver", vec!["approve", "post"], approver())
                    };
                    let expected = oracle.discard_draft(&name, who, &ops);
                    let actual = kernel_discard_draft(&mut k, &name, cap);
                    match (&expected, &actual) {
                        (DraftVerdict::Recorded, Ok(r)) => {
                            assert!(!r.already_recorded, "{label}");
                            commits = true;
                        }
                        (DraftVerdict::AlreadyRecorded, Ok(r)) => {
                            assert!(r.already_recorded, "{label}");
                            retried += 1;
                        }
                        (DraftVerdict::Refused { code, .. }, Err(r)) => {
                            assert_eq!(r.code, *code, "{label}: {r}");
                            refused += 1;
                        }
                        _ => panic!("{label}: oracle {expected:?}, kernel {actual:?}"),
                    }
                }
                // Trunk moves under the drafts: April closes, once.
                _ => {
                    if april_closed || step < 20 {
                        continue;
                    }
                    for (i, t) in [PeriodTransition::SoftClose, PeriodTransition::Close]
                        .into_iter()
                        .enumerate()
                    {
                        let kt =
                            kernel_transition(&mut k, "FY2026-P04", t, 1000 + 2 * step + i as u64)
                                .expect("April moves");
                        assert_eq!(
                            Ok((kt.from, kt.to)),
                            oracle.transition("FY2026-P04", t),
                            "{label}"
                        );
                    }
                    april_closed = true;
                    continue;
                }
            }
            assert_eq!(
                k.db.frontier().unwrap().0 - head.0,
                u64::from(commits),
                "{label}: a new record is one commit; a refusal or retry writes nothing"
            );
        }
        eprintln!("seed {seed}: drafts promoted {promoted} refused {refused} retried {retried}");
        assert!(
            promoted >= 2 && refused >= 4 && retried >= 1,
            "seed {seed}: promoted {promoted} refused {refused} retried {retried}"
        );
        assert_eq!(oracle.journal_len(), refs.len());
        for code in &periods {
            let kernel_fold = fold_period(&k.db, &k.book, code).unwrap();
            let model_fold = oracle.fold(code);
            assert_eq!(
                kernel_fold.cells.len(),
                model_fold.len(),
                "{code}: cell count"
            );
            for cell in &kernel_fold.cells {
                let account_code = ACCOUNTS
                    .iter()
                    .map(|(c, ..)| *c)
                    .find(|c| account_vid(k.book.book_id, c) == cell.key.account)
                    .expect("known account");
                let m = model_fold
                    .get(&(account_code.to_string(), cell.key.unit_id))
                    .expect("oracle cell");
                assert_eq!(
                    m.debits.to_i128(),
                    Some(cell.debits),
                    "{code}/{account_code}"
                );
                assert_eq!(
                    m.credits.to_i128(),
                    Some(cell.credits),
                    "{code}/{account_code}"
                );
            }
        }
    }
}

const COST_CENTER: u32 = 2;
const DEPARTMENT: u32 = 3;

/// The schema_change capability the fixture's chart was installed with: a
/// dimension control is a book-scoped schema change (fa-ficc).
fn schema_change_capability() -> Capability {
    Capability::embedded(PRINCIPAL, &["schema_change"]).expect("schema_change")
}

fn dimension_note(k: &Kernel) -> Erasable<String> {
    Erasable::seal(
        &"dimension control".to_string(),
        None,
        &k.book.seal_key,
        [3; 32],
        [4; 24],
    )
}

/// `fa dimension add` on the kernel for the oracle's `value`.
fn kernel_declare(k: &mut Kernel, value: &DimensionValue, key: &str) -> Result<(), Refusal> {
    let kind = fa_model::dimension_kind_of(value.kind).expect("registered kind");
    let spec = fa_journal::dimension::DimensionValueSpec {
        dimension: kind.code.into(),
        code: value.code.clone(),
        name: value.code.clone(),
        parent: value.parent.clone(),
        valid_from: value.valid_from,
        valid_to: value.valid_to,
    };
    let (ctx, note, capability) = (k.ctx(), dimension_note(k), schema_change_capability());
    let (db, book) = (&mut k.db, &k.book);
    k.runtime
        .block_on(async move {
            fa_journal::dimension::create_dimension_value(
                db,
                &ctx,
                book,
                &spec,
                PRINCIPAL,
                key.as_bytes(),
                note,
                &capability,
            )
            .await
        })
        .expect("kernel")
        .map(|_| ())
}

/// `fa dimension require` (or `--remove`) on the kernel.
fn kernel_require(
    k: &mut Kernel,
    dimension: &str,
    account: &str,
    required: bool,
    key: &str,
) -> Result<(), Refusal> {
    let spec = fa_journal::dimension::DimensionRequirementSpec {
        dimension: dimension.into(),
        account: account_vid(k.book.book_id, account),
        required,
    };
    let (ctx, note, capability) = (k.ctx(), dimension_note(k), schema_change_capability());
    let (db, book) = (&mut k.db, &k.book);
    k.runtime
        .block_on(async move {
            fa_journal::dimension::record_dimension_requirement(
                db,
                &ctx,
                book,
                &spec,
                PRINCIPAL,
                key.as_bytes(),
                note,
                &capability,
            )
            .await
        })
        .expect("kernel")
        .map(|_| ())
}

/// `fa dimension close` on the kernel.
fn kernel_close(
    k: &mut Kernel,
    dimension: &str,
    code: &str,
    closed_on: DateDay,
    key: &str,
) -> Result<(), Refusal> {
    let spec = fa_journal::dimension::DimensionCloseSpec {
        dimension: dimension.into(),
        code: code.into(),
        closed_on,
    };
    let (ctx, note, capability) = (k.ctx(), dimension_note(k), schema_change_capability());
    let (db, book) = (&mut k.db, &k.book);
    k.runtime
        .block_on(async move {
            fa_journal::dimension::close_dimension_value(
                db,
                &ctx,
                book,
                &spec,
                PRINCIPAL,
                key.as_bytes(),
                note,
                &capability,
            )
            .await
        })
        .expect("kernel")
        .map(|_| ())
}

/// The kernel post of `intent` with each leg's registered-kind tags in its
/// dimension_set, sorted by dimension id as the leg format requires.
fn kernel_post_tagged(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    tags: &[Vec<DimensionTag>],
) -> Result<Posted, Refusal> {
    let mut req = kernel_request(k, intent, usd, refs);
    for (leg, tags) in req.proposal.legs.iter_mut().zip(tags) {
        for tag in tags {
            let kind = fa_model::dimension_kind_of(tag.value_kind).expect("registered kind");
            leg.dimension_set.push((
                tag.dimension,
                fa_model::dimension_value_vid(k.book.book_id, kind.code, &tag.code),
            ));
        }
        leg.dimension_set.sort_unstable_by_key(|(id, _)| *id);
    }
    let ctx = k.ctx();
    let (db, book) = (&mut k.db, &k.book);
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
}

fn tag(dimension: u32, value_kind: u32, code: &str) -> Vec<DimensionTag> {
    vec![DimensionTag {
        dimension,
        value_kind,
        code: code.into(),
    }]
}

/// fa-ficc, FA-INV-01.dimensions: the kernel and the reference agree on the
/// dimension law over seeded histories, step by step, and on the registers
/// at the end. Each history declares cost_center values (one always
/// effective, its child, one with a February–March window) and a department
/// value, then interleaves:
/// - Originals whose 6000 leg names no cost_center, a held value, an
///   unknown one, or a department value under cost_center, and whose 1000
///   leg sometimes names the department;
/// - turning 6000's cost_center requirement on and off;
/// - Reversals of earlier posts dated anywhere in the open months, which
///   carry their target's tags and are dictated, so neither a requirement
///   nor a closed window binds them;
/// - closes of values on dates that are lawful, already the end, extending,
///   emptying, or behind a tagged leg.
///
/// Every outcome the law can give is reached across the seeds.
pub(super) fn kernel_and_oracle_agree_on_the_dimension_law_across_seeds() {
    let mut total: BTreeMap<&'static str, usize> = BTreeMap::new();
    for i in 1..=8u64 {
        for (label, n) in dimension_campaign(splitmix(i.wrapping_add(0x00D1_A5E7))) {
            *total.entry(label).or_default() += n;
        }
    }
    eprintln!("fa-ficc dimension law over 8 seeds: {total:?}");
    for label in [
        "posted untagged",
        "posted tagged",
        "refused missing",
        "refused unknown",
        "refused wrong kind",
        "refused outside window",
        "reversal of a tagged entry",
        "reversal outside its tag's window",
        "reversal of an untagged entry under a requirement",
        "close",
        "close at its end",
        "close refused behind a tagged leg",
        "close refused extending or emptying",
        "requirement",
        "tagged fold",
    ] {
        assert!(
            total.get(label).copied().unwrap_or(0) > 0,
            "the campaign never reached `{label}`: {total:?}"
        );
    }
}

/// One seeded dimension history (see
/// [`kernel_and_oracle_agree_on_the_dimension_law_across_seeds`]); the
/// counts of each outcome it reached.
fn dimension_campaign(seed: u64) -> BTreeMap<&'static str, usize> {
    let (mut k, mut oracle, periods) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    for month in 1..=6u64 {
        open_period(
            &mut k,
            &mut oracle,
            &format!("FY2026-P{month:02}"),
            7_000 + month,
        );
    }
    let day = |m: u8, d: u8| DateDay::from_ymd(2026, m, d).unwrap();
    let values = [
        DimensionValue {
            kind: COST_CENTER,
            code: "CC10".into(),
            parent: None,
            valid_from: None,
            valid_to: None,
        },
        DimensionValue {
            kind: COST_CENTER,
            code: "CC11".into(),
            parent: Some("CC10".into()),
            valid_from: None,
            valid_to: None,
        },
        DimensionValue {
            kind: COST_CENTER,
            code: "CC20".into(),
            parent: None,
            valid_from: Some(day(2, 1)),
            valid_to: Some(day(4, 1)),
        },
        DimensionValue {
            kind: DEPARTMENT,
            code: "D1".into(),
            parent: None,
            valid_from: None,
            valid_to: None,
        },
    ];
    // The test's own copy of each cost_center window, to label outcomes.
    let mut windows: BTreeMap<String, (Option<DateDay>, Option<DateDay>)> = BTreeMap::new();
    for (n, value) in values.iter().enumerate() {
        kernel_declare(&mut k, value, &format!("dimension-{n}")).expect("the kernel declares");
        oracle
            .declare_dimension_value(value.clone())
            .expect("the oracle declares");
        if value.kind == COST_CENTER {
            windows.insert(value.code.clone(), (value.valid_from, value.valid_to));
        }
    }
    let effective = |windows: &BTreeMap<String, (Option<DateDay>, Option<DateDay>)>,
                     code: &str,
                     date: DateDay| {
        windows
            .get(code)
            .is_some_and(|(from, to)| from.is_none_or(|f| date >= f) && to.is_none_or(|t| date < t))
    };
    let mut rng = Rng(seed);
    let mut seen: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut tags_of: BTreeMap<usize, Vec<Vec<DimensionTag>>> = BTreeMap::new();
    let mut originals: Vec<usize> = Vec::new();
    let mut required = false;
    for step in 0..60u64 {
        let what = format!("seed {seed:#018x} step {step}");
        let head = k.db.frontier().unwrap();
        match rng.below(10) {
            0 => {
                required = !required;
                kernel_require(
                    &mut k,
                    "cost_center",
                    "6000",
                    required,
                    &format!("req-{step}"),
                )
                .unwrap_or_else(|r| panic!("{what}: the kernel refused a requirement: {r}"));
                oracle.require_dimension(COST_CENTER, "6000", required);
                *seen.entry("requirement").or_default() += 1;
            }
            1 => {
                let (code, closed_on) = [
                    ("CC20", day(3, 1)),
                    ("CC20", day(4, 1)),
                    ("CC20", day(5, 1)),
                    ("CC20", day(2, 1)),
                    ("CC10", day(5, 15)),
                    ("CC11", day(1, 10)),
                ][rng.below(6) as usize];
                let at_end = windows
                    .get(code)
                    .is_some_and(|(_, to)| *to == Some(closed_on));
                let kernel = kernel_close(
                    &mut k,
                    "cost_center",
                    code,
                    closed_on,
                    &format!("close-{step}"),
                );
                let reference = oracle.close_dimension_value(COST_CENTER, code, closed_on);
                assert_eq!(
                    kernel.as_ref().map(|_| ()).map_err(|r| r.code),
                    reference,
                    "{what}: close {code} on {closed_on:?}"
                );
                let label = match reference {
                    Ok(()) if at_end => "close at its end",
                    Ok(()) => {
                        if let Some(window) = windows.get_mut(code) {
                            window.1 = Some(closed_on);
                        }
                        "close"
                    }
                    Err("FA-REF-195") => "close refused behind a tagged leg",
                    Err(_) => "close refused extending or emptying",
                };
                *seen.entry(label).or_default() += 1;
            }
            2 if !originals.is_empty() => {
                let target = originals[rng.below(originals.len() as u64) as usize];
                let date = day(1 + rng.below(6) as u8, 1 + rng.below(28) as u8);
                let intent = reversal_of(&oracle, target, date, format!("rev-{step}").into_bytes());
                let tags = tags_of.get(&target).cloned().unwrap_or_default();
                let kernel = kernel_post_tagged(&mut k, &intent, usd, &refs, &tags);
                let reference = oracle.post(&intent);
                let index = refs.len();
                match (&kernel, &reference) {
                    (Ok(posted), Verdict::Posted { index: at, .. }) => {
                        assert_eq!(*at, index, "{what}");
                        refs.push(posted.entry_ref());
                        let cost: Vec<&DimensionTag> = tags
                            .iter()
                            .flatten()
                            .filter(|t| t.dimension == COST_CENTER)
                            .collect();
                        if !cost.is_empty() {
                            tags_of.insert(index, tags.clone());
                            *seen.entry("reversal of a tagged entry").or_default() += 1;
                            if cost.iter().any(|t| !effective(&windows, &t.code, date)) {
                                *seen.entry("reversal outside its tag's window").or_default() += 1;
                            }
                        } else if required {
                            *seen
                                .entry("reversal of an untagged entry under a requirement")
                                .or_default() += 1;
                        }
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "{what}: reversal of {target}");
                        assert_eq!(k.db.frontier().unwrap(), head, "{what}: a refusal wrote");
                    }
                    other => panic!("{what}: reversal of {target} diverged: {other:?}"),
                }
            }
            _ => {
                let date = day(1 + rng.below(6) as u8, 1 + rng.below(28) as u8);
                let legs = two_legs(usd, "6000", "1000", 1 + rng.below(5_000) as i128);
                let intent = race_intent(
                    "Original",
                    date,
                    legs,
                    format!("post-{step}").into_bytes(),
                    &["post"],
                );
                let (cost, chosen) = match rng.below(7) {
                    0 | 1 => (Vec::new(), "untagged"),
                    2 => (tag(COST_CENTER, COST_CENTER, "CC10"), "held"),
                    3 => (tag(COST_CENTER, COST_CENTER, "CC11"), "held"),
                    4 => (tag(COST_CENTER, COST_CENTER, "CC20"), "held"),
                    5 => (tag(COST_CENTER, COST_CENTER, "CC99"), "unknown"),
                    _ => (tag(COST_CENTER, DEPARTMENT, "D1"), "wrong kind"),
                };
                let department = if rng.chance(30) {
                    tag(DEPARTMENT, DEPARTMENT, "D1")
                } else {
                    Vec::new()
                };
                let tags = vec![cost, department];
                let kernel = kernel_post_tagged(&mut k, &intent, usd, &refs, &tags);
                let reference = oracle.post_dimensioned(&intent, &tags);
                let index = refs.len();
                match (&kernel, &reference) {
                    (Ok(posted), Verdict::Posted { index: at, .. }) => {
                        assert_eq!(*at, index, "{what}");
                        refs.push(posted.entry_ref());
                        originals.push(index);
                        if tags.iter().any(|t| !t.is_empty()) {
                            tags_of.insert(index, tags.clone());
                        }
                        let label = if chosen == "untagged" {
                            "posted untagged"
                        } else {
                            "posted tagged"
                        };
                        *seen.entry(label).or_default() += 1;
                    }
                    (Err(r), Verdict::Refused { code }) => {
                        assert_eq!(r.code, *code, "{what}: {chosen} on {date:?}");
                        assert_eq!(k.db.frontier().unwrap(), head, "{what}: a refusal wrote");
                        let label = match (*code, chosen) {
                            ("FA-REF-005", _) => "refused missing",
                            ("FA-REF-195", _) => "refused outside window",
                            ("FA-REF-100", "unknown") => "refused unknown",
                            ("FA-REF-100", "wrong kind") => "refused wrong kind",
                            _ => "refused otherwise",
                        };
                        *seen.entry(label).or_default() += 1;
                    }
                    other => panic!("{what}: {chosen} post on {date:?} diverged: {other:?}"),
                }
            }
        }
    }
    // fa-ficc: `fa tb --dimension`'s literal tagged fold agrees with the
    // reference's own, for a value with its child, the child alone, the
    // windowed value and the department value.
    let through = day(6, 30);
    for (dimension, codes) in [
        (COST_CENTER, &["CC10", "CC11"][..]),
        (COST_CENTER, &["CC11"][..]),
        (COST_CENTER, &["CC20"][..]),
        (DEPARTMENT, &["D1"][..]),
    ] {
        let kind = fa_model::dimension_kind_of(dimension).expect("registered kind");
        let filter = fa_registers::DimensionFilter {
            dimension,
            values: codes
                .iter()
                .map(|code| fa_model::dimension_value_vid(k.book.book_id, kind.code, code))
                .collect(),
        };
        let kernel: BTreeMap<(String, u32), (i128, i128)> =
            fa_registers::balance_as_of_tagged(&k.db, &k.book, through, None, &filter)
                .expect("the kernel's tagged fold")
                .rows
                .iter()
                .filter(|row| row.debits != 0 || row.credits != 0)
                .map(|row| ((row.code.clone(), row.unit_id), (row.debits, row.credits)))
                .collect();
        let values: BTreeSet<String> = codes.iter().map(|code| (*code).to_string()).collect();
        let reference: BTreeMap<(String, u32), (i128, i128)> = oracle
            .stock_tagged(through, dimension, &values)
            .into_iter()
            .map(|(cell, folded)| {
                let debits = folded.debits.to_i128().expect("i128 debits");
                let credits = folded.credits.to_i128().expect("i128 credits");
                (cell, (debits, credits))
            })
            .filter(|(_, (debits, credits))| *debits != 0 || *credits != 0)
            .collect();
        assert_eq!(
            kernel, reference,
            "seed {seed:#018x}: the tagged fold of {codes:?}"
        );
        if !reference.is_empty() {
            *seen.entry("tagged fold").or_default() += 1;
        }
    }
    assert_registers_agree(&k, &oracle, &periods, &refs, &format!("seed {seed:#018x}"));
    seen
}

/// `fa-r8zg.8` differential acceptance test: incremental `delta_since` Z-set
/// projection maintenance must equal a fresh `rebuild_from_db` bit-for-bit at
/// every historical `known_at` and effective-date window across originals,
/// reversals, and period transitions, and reject planted corruption.
pub(super) fn zset_projection_rebuild_equals_maintained() {
    let (mut k, _oracle, periods) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    let mut maintained = fa_registers::BitemporalProjectionIndex::new(k.book.book_id);
    let mut seqs = Vec::new();

    // Advance over initial genesis/chart/period commits.
    let init_work = maintained.advance_from_db(&k.db, &k.book, None).unwrap();
    let seq0 = k.db.frontier().unwrap();
    assert_eq!(maintained.watermark(), seq0);
    assert_eq!(init_work.full_rebuilds, 0);
    seqs.push(seq0);

    // Post across multiple dates and commit a reversal to exercise positive & negative weights.
    let jan_15 = DateDay::from_ymd(2026, 1, 15).unwrap();
    let feb_10 = DateDay::from_ymd(2026, 2, 10).unwrap();
    let mar_20 = DateDay::from_ymd(2026, 3, 20).unwrap();

    // Open January, February, and March periods (setup leaves FY2026 periods Future).
    kernel_transition(&mut k, &periods[0], PeriodTransition::Open, 101).unwrap();
    kernel_transition(&mut k, &periods[1], PeriodTransition::Open, 102).unwrap();
    kernel_transition(&mut k, &periods[2], PeriodTransition::Open, 103).unwrap();

    let post_rent = |k: &mut Kernel, day: DateDay, cents: i128, key: &[u8]| -> EntryRef {
        let intent = maintenance_intent("Original", day, cents, std::str::from_utf8(key).unwrap());
        let Posted::Committed { entry_ref, .. } = kernel_post(k, &intent, usd, &[]).unwrap() else {
            panic!("expected fresh commit");
        };
        entry_ref
    };

    let e1 = post_rent(&mut k, jan_15, 12_500, b"zset-diff-1");
    maintained.advance_from_db(&k.db, &k.book, None).unwrap();
    seqs.push(k.db.frontier().unwrap());

    let _e2 = post_rent(&mut k, feb_10, 7_800, b"zset-diff-2");
    maintained.advance_from_db(&k.db, &k.book, None).unwrap();
    seqs.push(k.db.frontier().unwrap());

    let _e3 = post_rent(&mut k, mar_20, 4_200, b"zset-diff-3");
    maintained.advance_from_db(&k.db, &k.book, None).unwrap();
    seqs.push(k.db.frontier().unwrap());

    // Reverse e1 in January to exercise Abelian group cancellation (exact side-swap in original leg order).
    let mut rev_intent = maintenance_intent("Reversal", jan_15, 12_500, "zset-diff-1-rev");
    for leg in &mut rev_intent.legs {
        leg.side = leg.side.flipped();
    }
    rev_intent.reverses = Some(0);
    let Posted::Committed { .. } = kernel_post(&mut k, &rev_intent, usd, &[e1]).unwrap() else {
        panic!("expected reversal commit");
    };
    let tail_work = maintained.advance_from_db(&k.db, &k.book, None).unwrap();
    let head = k.db.frontier().unwrap();
    assert_eq!(tail_work.delta_commits_ingested, 1);
    seqs.push(head);

    // Fresh rebuild from scratch at head must match incrementally maintained index
    // bit-for-bit across EVERY historical CommitSeq and effective-date window.
    let rebuilt =
        fa_registers::BitemporalProjectionIndex::rebuild_from_db(&k.db, &k.book, None).unwrap();
    assert_eq!(rebuilt.watermark(), maintained.watermark());

    let windows = [
        (None, None),
        (Some(jan_15), Some(jan_15)),
        (Some(jan_15), Some(feb_10)),
        (Some(feb_10), Some(mar_20)),
        (Some(mar_20), Some(jan_15)), // inverted window -> empty Z-set
    ];
    for seq in &seqs {
        let rebuilt_at =
            fa_registers::BitemporalProjectionIndex::rebuild_from_db(&k.db, &k.book, Some(*seq))
                .unwrap();
        for (from, through) in windows {
            let m_slice = maintained
                .query_at(Id128::TRUNK, *seq, from, through)
                .unwrap();
            let r_slice = rebuilt.query_at(Id128::TRUNK, *seq, from, through).unwrap();
            let rat_slice = rebuilt_at
                .query_at(Id128::TRUNK, *seq, from, through)
                .unwrap();
            assert_eq!(
                m_slice.digest, r_slice.digest,
                "maintained vs head-rebuild mismatch at seq={} window=({from:?},{through:?})",
                seq.0
            );
            assert_eq!(m_slice.zset, r_slice.zset);
            assert_eq!(m_slice.digest, rat_slice.digest);
            assert_eq!(m_slice.zset, rat_slice.zset);
        }
    }

    // Negative control: future CommitSeq is refused without mutating watermark.
    let future = CommitSeq(head.0 + 42);
    assert!(
        maintained
            .advance_from_db(&k.db, &k.book, Some(future))
            .is_err()
    );
    assert_eq!(maintained.watermark(), head);
}
