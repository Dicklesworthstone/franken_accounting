//! Genesis period, policy, production, REA, registration, scenario, and time outcome-key tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/period_outcome_keys.rs"]
mod period_outcome_keys;
#[path = "genesis/policy_outcome_keys.rs"]
mod policy_outcome_keys;
#[path = "genesis/production_outcome_keys.rs"]
mod production_outcome_keys;
#[path = "genesis/rea_outcome_keys.rs"]
mod rea_outcome_keys;
#[path = "genesis/registration_outcome_keys.rs"]
mod registration_outcome_keys;
#[path = "genesis/scenario_outcome_keys.rs"]
mod scenario_outcome_keys;
#[path = "genesis/time_outcome_keys.rs"]
mod time_outcome_keys;

/// fa-r8zg.38: in every state up to three commands reach, and in longer picked
/// orders of Plain, InAdditionTo, AfterReversal,
/// Replace, Reverse, UndoReversal, and retries by two principals, the real
/// FrankenGraphDB kernel agrees with `fa_reference::document_places::DocumentState`,
/// keeps at most one live entry per place, never follows any place twice,
/// refuses cross-document replacement, and passes `verify_document_claims`.
#[test]
fn each_place_under_a_number_holds_at_most_one_live_entry_in_every_order_of_operations() {
    use std::collections::{BTreeMap, BTreeSet};

    use fa_journal::outcome::document_claim::{
        place_start, read_claim_state, verify_document_claims,
    };
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};
    use fa_reference::document_places::{
        Actor, Command, DocumentPlacesModel, DocumentState, Outcome as ModelOutcome, PlantedFault,
    };
    use fa_reference::lifecycle::LifecycleModel as _;

    let actor_vid = |a: Actor| match a {
        Actor::Alice => PRINCIPAL,
        Actor::Bob => VId(8),
    };

    let doc_id = DocumentIdentity::Numbered {
        kind: DocumentKind::Invoice,
        legal_entity: None,
        party: None,
        raw_number: "B-77".into(),
    };

    // Execute one command sequence simultaneously against both the reference model
    // and a fresh real FrankenGraphDB kernel book, asserting step-by-step equivalence.
    let run_trace = |trace: &[Command]| {
        let mut h = harness();
        let mut model = DocumentState::initial();
        let mut id_to_ref: BTreeMap<u8, EntryRef> = BTreeMap::new();
        let mut id_to_proposal: BTreeMap<u8, EntryPayload> = BTreeMap::new();
        let mut step_counter = 0u64;

        for &cmd in trace {
            step_counter += 1;
            let expected = model.apply(cmd, PlantedFault::None);

            // Build deterministic retry-safe idempotency key matching fa-r8zg.38 item 3.
            let kernel_result: Result<(EntryRef, bool), Refusal> = match cmd {
                Command::Plain(actor) => {
                    let who = actor_vid(actor);
                    let key = format!("plain:{who:?}").into_bytes();
                    let mut p = h.proposal(h.rent_legs(10_000), &key, EntryClass::ORIGINAL);
                    p.principal_ref = who;
                    p.set_document_claim(&DocumentClaimExtension {
                        identity: doc_id.clone(),
                        action: DocumentPlaceAction::Plain,
                        duplicate_reason: None,
                    })
                    .expect("claim");
                    let req = PostRequest {
                        proposal: p.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post(req).map(|posted| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                p,
                            );
                        }
                        (r, is_retry)
                    })
                }
                Command::InAdditionTo { actor, target } => {
                    let who = actor_vid(actor);
                    let target_ref = id_to_ref[&target];
                    // Bind both the retry key and the action anchor to the immutable
                    // first entry of target's place so late retries after Replace match!
                    let head = h.db.frontier().expect("frontier");
                    let start = place_start(&h.db, &h.book, target_ref.vid, head).expect("read");
                    let anchor_ref = start
                        .and_then(|vid| id_to_ref.values().find(|entry| entry.vid == vid))
                        .copied()
                        .unwrap_or(target_ref);
                    let key = format!("add:{who:?}:{:032x}", anchor_ref.vid.0).into_bytes();
                    let mut p = h.proposal(h.rent_legs(12_000), &key, EntryClass::ORIGINAL);
                    p.principal_ref = who;
                    p.set_document_claim(&DocumentClaimExtension {
                        identity: doc_id.clone(),
                        action: DocumentPlaceAction::InAdditionTo { target: anchor_ref },
                        duplicate_reason: None,
                    })
                    .expect("claim");
                    let req = PostRequest {
                        proposal: p.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post(req).map(|posted| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                p,
                            );
                        }
                        (r, is_retry)
                    })
                }
                Command::AfterReversal { actor, reversal } => {
                    let who = actor_vid(actor);
                    let rev_ref = id_to_ref[&reversal];
                    let key = format!("after-rev:{who:?}:{:032x}", rev_ref.vid.0).into_bytes();
                    let mut p = h.proposal(h.rent_legs(15_000), &key, EntryClass::ORIGINAL);
                    p.principal_ref = who;
                    p.set_document_claim(&DocumentClaimExtension {
                        identity: doc_id.clone(),
                        action: DocumentPlaceAction::AfterReversal { reversal: rev_ref },
                        duplicate_reason: None,
                    })
                    .expect("claim");
                    let req = PostRequest {
                        proposal: p.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post(req).map(|posted| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                p,
                            );
                        }
                        (r, is_retry)
                    })
                }
                Command::Replace { actor, target } => {
                    let who = actor_vid(actor);
                    let target_ref = id_to_ref[&target];
                    let rev_key = format!("rep-rev:{who:?}:{:032x}", target_ref.vid.0).into_bytes();
                    let rep_key = format!("rep-new:{who:?}:{:032x}", target_ref.vid.0).into_bytes();
                    let mut rev = h.reversal_of_entry(target_ref, &rev_key);
                    rev.principal_ref = who;
                    let mut rep = h.proposal(
                        h.rent_legs(11_000 + i128::from(target)),
                        &rep_key,
                        EntryClass::REPLACEMENT,
                    );
                    rep.principal_ref = who;
                    rep.supersession = vec![Supersession {
                        target: target_ref,
                        kind: SupersessionKind::Replaces,
                        reason_code: 1,
                    }];
                    rep.set_document_claim(&DocumentClaimExtension {
                        identity: doc_id.clone(),
                        action: DocumentPlaceAction::KeepPlace {
                            replaced: target_ref,
                        },
                        duplicate_reason: None,
                    })
                    .expect("claim");
                    let rev_req = PostRequest {
                        proposal: rev,
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    let rep_req = PostRequest {
                        proposal: rep.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post_pair(rev_req, rep_req).map(|(_, posted)| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                rep,
                            );
                        }
                        (r, is_retry)
                    })
                }
                Command::Reverse { actor, target } => {
                    let who = actor_vid(actor);
                    let target_ref = id_to_ref[&target];
                    let key = format!("rev:{who:?}:{:032x}", target_ref.vid.0).into_bytes();
                    let mut rev = h.reversal_of_entry(target_ref, &key);
                    rev.principal_ref = who;
                    let req = PostRequest {
                        proposal: rev.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post(req).map(|posted| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                rev,
                            );
                        }
                        (r, is_retry)
                    })
                }
                Command::UndoReversal { actor, reversal } => {
                    let who = actor_vid(actor);
                    let rev_ref = id_to_ref[&reversal];
                    let key = format!("undo:{who:?}:{:032x}", rev_ref.vid.0).into_bytes();
                    let mut undo = h.reversal_of_entry(rev_ref, &key);
                    undo.principal_ref = who;
                    let req = PostRequest {
                        proposal: undo.clone(),
                        approvals: Vec::new(),
                        plan_certificate: None,
                        capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
                    };
                    h.post(req).map(|posted| {
                        let r = posted.entry_ref();
                        let is_retry = matches!(posted, Posted::AlreadyRecorded { .. });
                        if !is_retry {
                            id_to_proposal.insert(
                                match expected {
                                    ModelOutcome::Committed { entry_id, .. } => entry_id,
                                    _ => 0,
                                },
                                undo,
                            );
                        }
                        (r, is_retry)
                    })
                }
            };

            let outcome = match &kernel_result {
                Ok((entry, false)) => format!("recorded {:032x}", entry.vid.0),
                Ok((entry, true)) => format!("retry of {:032x}", entry.vid.0),
                Err(refusal) => format!("refused: {refusal:?}"),
            };
            eprintln!("claim {doc_id:?}, step {step_counter}, {cmd:?}: {outcome}");
            match (expected, kernel_result) {
                (ModelOutcome::Committed { entry_id, .. }, Ok((entry_ref, false))) => {
                    id_to_ref.insert(entry_id, entry_ref);
                }
                (ModelOutcome::Retry { entry_id, .. }, Ok((entry_ref, true))) => {
                    assert_eq!(
                        entry_ref, id_to_ref[&entry_id],
                        "retry must return the exact prior entry (step {step_counter}, cmd {cmd:?})"
                    );
                }
                (ModelOutcome::Refused(_), Err(_)) => {}
                (exp, got) => {
                    panic!(
                        "kernel/model divergence at step {step_counter} ({cmd:?}) in trace {trace:?}: model={exp:?}, kernel={got:?}"
                    );
                }
            }

            // Assert kernel claim state invariants after every single operation.
            let head = h.db.frontier().expect("frontier");
            if let Some(st) = read_claim_state(&h.db, &h.book, &doc_id, head).expect("read claim") {
                eprintln!("  places {:?}", st.places);
                assert_eq!(st.places.len(), model.places.len(), "place count drift");
                for (kp, mp) in st.places.iter().zip(&model.places) {
                    assert_eq!(kp.live_entry.is_some(), mp.live_entry.is_some());
                    assert_eq!(
                        kp.followed_by.map(|v| usize::try_from(v).unwrap()),
                        mp.followed_by.map(usize::from)
                    );
                }
                let cx = h.ctx();
                verify_document_claims(&h.db, &cx, &h.book, head).expect("verify_document_claims");
            }
        }
    };

    // Representative adversarial and multi-actor operation orders covering all 6 actions + retries.
    let traces: &[&[Command]] = &[
        // 1. Plain by Alice, Plain by Bob (refused), Plain retry by Alice (retry), Reverse by Alice,
        //    Plain by Bob (refused -> must use AfterReversal), AfterReversal by Bob, AfterReversal by Alice (refused).
        &[
            Command::Plain(Actor::Alice),
            Command::Plain(Actor::Bob),
            Command::Plain(Actor::Alice),
            Command::Reverse {
                actor: Actor::Alice,
                target: 1,
            },
            Command::Plain(Actor::Bob),
            Command::AfterReversal {
                actor: Actor::Bob,
                reversal: 2,
            },
            Command::AfterReversal {
                actor: Actor::Alice,
                reversal: 2,
            },
            Command::UndoReversal {
                actor: Actor::Alice,
                reversal: 2,
            },
        ],
        // 2. Plain -> Replace -> InAdditionTo -> retry InAdditionTo after Replace -> second InAdditionTo refused.
        &[
            Command::Plain(Actor::Alice),
            Command::Replace {
                actor: Actor::Alice,
                target: 1,
            },
            Command::InAdditionTo {
                actor: Actor::Bob,
                target: 2,
            },
            Command::InAdditionTo {
                actor: Actor::Bob,
                target: 1,
            },
            Command::InAdditionTo {
                actor: Actor::Alice,
                target: 2,
            },
            Command::InAdditionTo {
                actor: Actor::Alice,
                target: 3,
            },
        ],
        // 3. Plain -> Reverse -> UndoReversal -> Reverse(undo) -> AfterReversal -> Replace -> Reverse.
        &[
            Command::Plain(Actor::Alice),
            Command::Reverse {
                actor: Actor::Alice,
                target: 1,
            },
            Command::UndoReversal {
                actor: Actor::Bob,
                reversal: 2,
            },
            Command::AfterReversal {
                actor: Actor::Alice,
                reversal: 2,
            },
            Command::Reverse {
                actor: Actor::Bob,
                target: 3,
            },
            Command::AfterReversal {
                actor: Actor::Alice,
                reversal: 4,
            },
            Command::Replace {
                actor: Actor::Bob,
                target: 5,
            },
            Command::Reverse {
                actor: Actor::Alice,
                target: 6,
            },
        ],
        // 4. Empty place cannot be followed by InAdditionTo; must refill via AfterReversal first.
        &[
            Command::Plain(Actor::Alice),
            Command::Reverse {
                actor: Actor::Alice,
                target: 1,
            },
            Command::InAdditionTo {
                actor: Actor::Bob,
                target: 1,
            },
            Command::AfterReversal {
                actor: Actor::Bob,
                reversal: 2,
            },
            Command::InAdditionTo {
                actor: Actor::Alice,
                target: 3,
            },
            Command::Reverse {
                actor: Actor::Bob,
                target: 3,
            },
            Command::Reverse {
                actor: Actor::Alice,
                target: 4,
            },
            Command::AfterReversal {
                actor: Actor::Alice,
                reversal: 6,
            },
        ],
    ];
    for trace in traces {
        run_trace(trace);
    }

    // Then every state that up to three commands can reach, and in each of
    // them every command that must change nothing: the refusals and retries.
    let places = DocumentPlacesModel::new(PlantedFault::None);
    let mut reached = BTreeSet::from([DocumentState::initial()]);
    let mut level = vec![(DocumentState::initial(), Vec::new())];
    let mut states_run = 0;
    for depth in 0..=3 {
        let mut next = Vec::new();
        for (state, path) in level {
            let mut trace: Vec<Command> = path.clone();
            for cmd in places.commands(&state, depth) {
                let mut after = state.clone();
                let outcome = after.apply(cmd, PlantedFault::None);
                if !matches!(outcome, ModelOutcome::Committed { .. }) {
                    trace.push(cmd);
                } else if reached.insert(after.canonical_actors()) {
                    let mut longer = path.clone();
                    longer.push(cmd);
                    next.push((after, longer));
                }
            }
            run_trace(&trace);
            states_run += 1;
        }
        level = next;
    }
    eprintln!("kernel and model agree in {states_run} states");
    assert!(states_run > 40, "only {states_run} states were run");

    // Also verify a replacement cannot change a claimed document into a different document number.
    let mut h = harness();
    let mut p = h.proposal(h.rent_legs(10_000), b"orig-doc", EntryClass::ORIGINAL);
    p.set_document_claim(&DocumentClaimExtension {
        identity: doc_id.clone(),
        action: DocumentPlaceAction::Plain,
        duplicate_reason: None,
    })
    .expect("claim");
    let orig_ref = h
        .post(h.request(p, &["post", "read"]))
        .expect("post orig")
        .entry_ref();
    let rev = h.reversal_of_entry(orig_ref, b"bad-rep-rev");
    let mut bad_rep = h.proposal(h.rent_legs(10_500), b"bad-rep-new", EntryClass::REPLACEMENT);
    bad_rep.supersession = vec![Supersession {
        target: orig_ref,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];
    bad_rep
        .set_document_claim(&DocumentClaimExtension {
            identity: DocumentIdentity::Numbered {
                kind: DocumentKind::Invoice,
                legal_entity: None,
                party: None,
                raw_number: "B-999".into(),
            },
            action: DocumentPlaceAction::KeepPlace { replaced: orig_ref },
            duplicate_reason: None,
        })
        .expect("claim");
    let err = h
        .post_pair(
            h.request(rev, &["post", "read"]),
            h.request(bad_rep, &["post", "read"]),
        )
        .expect_err("replacement changing document number must be refused");
    assert!(
        err.message.contains("cannot become another document"),
        "{}",
        err.message
    );

    // Atomic paired replacement preserving the same document identity MUST commit cleanly,
    // keep the place live on the replacement entry, and verify via `verify_document_claims`!
    let rev_ok = h.reversal_of_entry(orig_ref, b"ok-rep-rev");
    let mut rep_ok = h.proposal(h.rent_legs(10_500), b"ok-rep-new", EntryClass::REPLACEMENT);
    rep_ok.supersession = vec![Supersession {
        target: orig_ref,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];
    rep_ok
        .set_document_claim(&DocumentClaimExtension {
            identity: doc_id.clone(),
            action: DocumentPlaceAction::KeepPlace { replaced: orig_ref },
            duplicate_reason: None,
        })
        .expect("claim");
    let (_, rep_posted) = h
        .post_pair(
            h.request(rev_ok, &["post", "read"]),
            h.request(rep_ok, &["post", "read"]),
        )
        .expect("atomic replacement preserving document identity must succeed");
    let rep_ref = rep_posted.entry_ref();
    let head = h.db.frontier().expect("frontier");
    let state = read_claim_state(&h.db, &h.book, &doc_id, head)
        .expect("read claim")
        .expect("claim exists");
    assert_eq!(state.live_entries(), vec![rep_ref]);
    verify_document_claims(&h.db, &h.ctx(), &h.book, head).expect("verify_document_claims");

    // Doctrine 8: a post-only or scoped capability hitting a claimed document MUST be
    // refused WITHOUT disclosing the existing live entry's 32-hex VID in message or fix_hint!
    let mut dup = h.proposal(
        h.rent_legs(10_500),
        b"scoped-dup-attempt",
        EntryClass::ORIGINAL,
    );
    dup.principal_ref = VId(99);
    dup.set_document_claim(&DocumentClaimExtension {
        identity: doc_id.clone(),
        action: DocumentPlaceAction::Plain,
        duplicate_reason: None,
    })
    .expect("claim");
    let rep_hex = format!("{:032x}", rep_ref.vid.0);
    let post_only_cap = Capability::embedded(VId(99), &["post"]).expect("post-only cap");
    let post_only_err = h
        .post(PostRequest {
            proposal: dup.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: post_only_cap,
        })
        .expect_err("duplicate claim by post-only caller must be refused");
    assert!(
        !post_only_err.message.contains(&rep_hex) && !post_only_err.fix.contains(&rep_hex),
        "post-only refusal must not disclose entry vid {rep_hex}: {post_only_err}"
    );

    // The caller's own legs are in its scope; the recorded entry also posts
    // to rent, which is not. So the claim refuses, and names no entry.
    let mut within = dup;
    within.legs = vec![
        LegPayload::simple(Side::Debit, h.receivable, Amount::new(h.usd, 10_500)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 10_500)),
    ];
    let scoped_cap = Capability::embedded(VId(99), &["post", "read"])
        .expect("scoped cap")
        .for_accounts(&["1000", "1200"])
        .expect("account scope");
    let scoped_err = h
        .post(PostRequest {
            proposal: within,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: scoped_cap,
        })
        .expect_err("duplicate claim by account-scoped caller must be refused");
    for refused in [&post_only_err, &scoped_err] {
        assert_eq!(
            refused.code,
            fa_journal::refusal::code::IDEMPOTENCY_CONFLICT,
            "the claim refuses, not the scope: {refused}"
        );
        assert!(
            refused.message.contains("already used in this book"),
            "{refused}"
        );
    }
    assert!(
        !scoped_err.message.contains(&rep_hex) && !scoped_err.fix.contains(&rep_hex),
        "scoped refusal must not disclose entry vid {rep_hex}: {scoped_err}"
    );
}

/// fa-r8zg.38: what an entry says it enters must be what its legs post, and
/// the place it says it takes must be one it can take. Each case is refused
/// and writes nothing; the number is still free afterwards.
#[test]
fn a_claim_that_does_not_fit_its_entry_is_refused() {
    use fa_journal::refusal::code::{IDEMPOTENCY_CONFLICT, STRUCTURE};
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};

    let mut h = harness();
    let earlier = h.proposal(h.rent_legs(9_000), b"unclaimed", EntryClass::ORIGINAL);
    let earlier = h
        .post(h.request(earlier, &["post", "read"]))
        .expect("an entry that names no document")
        .entry_ref();
    let numbered = |kind, legal_entity: Option<&str>, party| DocumentIdentity::Numbered {
        kind,
        legal_entity: legal_entity.map(String::from),
        party,
        raw_number: "N-1".into(),
    };
    let invoice = numbered(DocumentKind::Invoice, None, None);
    let plain = DocumentPlaceAction::Plain;
    let cases = [
        (
            "a bill without its vendor",
            numbered(DocumentKind::Bill, None, None),
            plain,
            STRUCTURE,
        ),
        (
            "a customer on none of the legs",
            numbered(DocumentKind::Invoice, None, Some(VId(77))),
            plain,
            STRUCTURE,
        ),
        (
            "a legal entity the legs do not post for",
            numbered(DocumentKind::Invoice, Some("DE"), None),
            plain,
            STRUCTURE,
        ),
        (
            "a derivation no rule made",
            DocumentIdentity::RuleDerivation {
                event: VId(5),
                rule: VId(6),
            },
            plain,
            STRUCTURE,
        ),
        (
            "a kept place without a replacement",
            invoice.clone(),
            DocumentPlaceAction::KeepPlace { replaced: earlier },
            IDEMPOTENCY_CONFLICT,
        ),
        (
            "an undone reversal without one",
            invoice.clone(),
            DocumentPlaceAction::UndoReversal { reversal: earlier },
            IDEMPOTENCY_CONFLICT,
        ),
        (
            "a place after an entry of no document",
            invoice.clone(),
            DocumentPlaceAction::InAdditionTo { target: earlier },
            IDEMPOTENCY_CONFLICT,
        ),
        (
            "a place after a reversal of no document",
            invoice.clone(),
            DocumentPlaceAction::AfterReversal { reversal: earlier },
            IDEMPOTENCY_CONFLICT,
        ),
    ];
    let head = h.db.frontier().expect("frontier");
    let naming = |mut entry: EntryPayload, identity: DocumentIdentity, action| {
        entry
            .set_document_claim(&DocumentClaimExtension {
                identity,
                action,
                duplicate_reason: None,
            })
            .expect("a well-formed claim");
        entry
    };
    let claimed = |h: &Harness, identity: DocumentIdentity, action| {
        let entry = h.proposal(h.rent_legs(10_000), b"claimed", EntryClass::ORIGINAL);
        h.request(naming(entry, identity, action), &["post", "read"])
    };
    // Releasing a hold would leave its number taken for good.
    let hold = naming(
        h.pending(h.rent_legs(10_000), b"held"),
        invoice.clone(),
        plain,
    );
    let refused = h
        .post(h.request(hold, &["post", "read"]))
        .expect_err("a hold enters no document");
    eprintln!("claim {}, a hold: {refused}", invoice.label());
    assert_eq!(refused.code, STRUCTURE, "{refused}");
    // So would abandoning the run of a migrated entry, whichever run it is.
    let mut migrated = h.proposal(h.rent_legs(10_000), b"migrated", EntryClass::MIGRATION);
    migrated.effective_period = Some(fa_model::PeriodRef {
        calendar: h.book.calendar.id.clone(),
        code: h.march.clone(),
    });
    migrated.origin = EntryOrigin::Migration {
        run_ref: VId(99),
        source_system: "legacy".into(),
        source_id: h.statement("legacy invoice", 42),
        source_recorded_at_ns: None,
        source_entered_by: None,
        source_approved_by: None,
        batch_oid: h.evidence[0].document_oid,
    };
    let migrated = naming(migrated, invoice.clone(), plain);
    let refused = h
        .post(h.request(migrated, &["post", "read", "migrate"]))
        .expect_err("a migrated entry enters no document");
    eprintln!("claim {}, a migrated entry: {refused}", invoice.label());
    assert_eq!(refused.code, STRUCTURE, "{refused}");
    assert!(refused.message.contains("migrated entry"), "{refused}");
    // A reversal says nothing of a document unless it puts one back.
    let reversal = naming(
        h.reversal_of_entry(earlier, b"named-reversal"),
        invoice.clone(),
        DocumentPlaceAction::UndoReversal { reversal: earlier },
    );
    let refused = h
        .post(h.request(reversal, &["post", "read"]))
        .expect_err("the reversal of an entry that names no document names one");
    eprintln!("claim {}, a reversal: {refused}", invoice.label());
    assert_eq!(refused.code, IDEMPOTENCY_CONFLICT, "{refused}");
    assert_eq!(h.db.frontier().expect("frontier"), head);
    for (what, identity, action, code) in cases {
        let label = identity.label();
        let refused = h
            .post(claimed(&h, identity, action))
            .expect_err("the claim does not fit the entry");
        eprintln!("claim {label}, {what}: {refused}");
        assert_eq!(refused.code, code, "{what}: {refused}");
        assert_eq!(
            h.db.frontier().expect("frontier"),
            head,
            "{what} wrote something"
        );
    }
    h.post(claimed(&h, invoice, plain))
        .expect("the number is still free");
}

/// fa-r8zg.38: a document that has no room for another entry says so, and what
/// it holds can still be taken back: each live entry has room for its
/// reversal. The stored row stays within what one block of the store holds.
#[test]
fn a_full_document_refuses_another_entry_and_still_lets_each_be_reversed() {
    use fa_journal::outcome::document_claim::{read_claim_state, verify_document_claims};
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};

    let mut h = harness();
    let identity = DocumentIdentity::Numbered {
        kind: DocumentKind::Invoice,
        legal_entity: None,
        party: None,
        raw_number: "N-FULL".into(),
    };
    let mut live: Vec<fa_model::EntryRef> = Vec::new();
    let refused = loop {
        let mut entry = h.proposal(
            h.rent_legs(100),
            format!("shipment-{}", live.len()).as_bytes(),
            EntryClass::ORIGINAL,
        );
        entry
            .set_document_claim(&DocumentClaimExtension {
                identity: identity.clone(),
                action: live.last().map_or(DocumentPlaceAction::Plain, |last| {
                    DocumentPlaceAction::InAdditionTo { target: *last }
                }),
                duplicate_reason: None,
            })
            .expect("a well-formed claim");
        match h.post(h.request(entry, &["post", "read"])) {
            Ok(posted) => live.push(posted.entry_ref()),
            Err(refused) => break refused,
        }
        assert!(live.len() <= 56, "a document must fill up");
    };
    eprintln!("after {} entries: {refused}", live.len());
    assert_eq!(live.len(), 56);
    assert_eq!(
        refused.code,
        fa_journal::refusal::code::IDEMPOTENCY_CONFLICT,
        "{refused}"
    );
    assert!(refused.message.contains("as many entries"), "{refused}");

    for (index, entry) in live.iter().enumerate() {
        let key = format!("back-{index}");
        let reversal = h.reversal_of_entry(*entry, key.as_bytes());
        h.post(h.request(reversal, &["post", "read"]))
            .unwrap_or_else(|refused| panic!("entry {index} cannot be reversed: {refused}"));
    }
    let head = h.db.frontier().expect("frontier");
    let state = read_claim_state(&h.db, &h.book, &identity, head)
        .expect("a readable claim")
        .expect("a stored claim");
    assert!(state.live_entries().is_empty());
    let bytes = state.canonical_bytes().expect("an encodable claim").len();
    eprintln!("a full claim takes {bytes} bytes");
    // The engine writes nine bytes for every eight of a byte value.
    assert!(bytes <= 14_487, "{bytes}");
    verify_document_claims(&h.db, &h.ctx(), &h.book, head).expect("claims match the journal");
}

/// Plan §8.5: the reasons of a document claim are sealed, so only the kernel,
/// which holds the book's key, can tell that one says nothing or that nobody
/// will ever read it.
#[test]
fn a_reason_that_is_blank_or_sealed_under_another_key_is_refused() {
    use fa_journal::refusal::{code, exit};
    use fa_model::{
        DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction, Erasable,
        SealKey,
    };

    let mut h = harness();
    let book_key = h.book.seal_key.clone();
    let seal = |text: &str, key: &SealKey, salt: u8| {
        Erasable::seal(&text.to_string(), None, key, [salt; 32], [salt; 24])
    };
    let request = |h: &Harness, key: &[u8], no_number, duplicate_reason| {
        let mut entry = h.proposal(h.rent_legs(10_000), key, EntryClass::ORIGINAL);
        entry
            .set_document_claim(&DocumentClaimExtension {
                identity: DocumentIdentity::Unnumbered {
                    kind: DocumentKind::Invoice,
                    legal_entity: None,
                    party: None,
                    reason: no_number,
                },
                action: DocumentPlaceAction::Plain,
                duplicate_reason,
            })
            .expect("a well-formed claim");
        h.request(entry, &["post", "read"])
    };
    let foreign = SealKey([0xee; 32]);
    let words = seal("handwritten note", &book_key, 61);
    let head = h.db.frontier().expect("frontier");
    for (name, no_number, allowed) in [
        ("blank", seal(" \t", &book_key, 62), None),
        ("foreign key", seal("a note", &foreign, 63), None),
        (
            "blank second reason",
            words.clone(),
            Some(seal("", &book_key, 64)),
        ),
    ] {
        let refused = h
            .post(request(&h, b"unnumbered", no_number, allowed))
            .expect_err(name);
        assert_eq!(
            (refused.code, refused.exit),
            (code::STRUCTURE, exit::USAGE),
            "{name}: {refused}"
        );
        assert!(
            refused.message.starts_with("the reason this entry gives"),
            "{name}: {refused}"
        );
        assert_eq!(h.db.frontier().expect("frontier"), head, "{name}");
    }
    let allowed = Some(seal("a second note", &book_key, 65));
    h.post(request(&h, b"unnumbered", words, allowed))
        .expect("words under the book's key are a reason");
}

/// fa-r8zg.38: an Agent that may post enters a new number by itself. A second
/// entry of that number is a person's decision.
#[test]
fn an_agent_enters_a_document_again_only_with_an_approval() {
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};

    let mut h = harness();
    let request = |h: &Harness, key: &[u8], action, operator| {
        let mut entry = h.proposal(h.rent_legs(10_000), key, EntryClass::ORIGINAL);
        entry
            .set_document_claim(&DocumentClaimExtension {
                identity: DocumentIdentity::Numbered {
                    kind: DocumentKind::Invoice,
                    legal_entity: None,
                    party: None,
                    raw_number: "N-2".into(),
                },
                action,
                duplicate_reason: None,
            })
            .expect("a well-formed claim");
        let mut request = h.request(entry, &["post", "read"]);
        request.capability = request
            .capability
            .with_operator_kind(operator)
            .expect("an operator kind");
        request
    };
    let agent = fa_policy::OperatorKind::Agent;
    let first = h
        .post(request(&h, b"first", DocumentPlaceAction::Plain, agent))
        .expect("an Agent enters a new number")
        .entry_ref();
    let beside = DocumentPlaceAction::InAdditionTo { target: first };
    let head = h.db.frontier().expect("frontier");
    let refused = h
        .post(request(&h, b"second", beside, agent))
        .expect_err("an Agent alone enters it no second time");
    eprintln!("Agent beside {:032x}: {refused}", first.vid.0);
    assert_eq!(
        (refused.code, refused.exit),
        (
            fa_journal::refusal::code::APPROVALS,
            fa_journal::refusal::exit::SAFETY
        )
    );
    assert_eq!(h.db.frontier().expect("frontier"), head);
    h.post(request(
        &h,
        b"second",
        beside,
        fa_policy::OperatorKind::Human,
    ))
    .expect("a person decides it alone");
}

#[test]
fn document_claim_ignores_reclassification_reversals_and_handles_re_reversed_undo_and_batch_collisions()
 {
    use fa_journal::outcome::document_claim::{read_claim_state, verify_document_claims};
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};

    let mut h = harness();
    let doc_id = DocumentIdentity::Numbered {
        kind: DocumentKind::Invoice,
        legal_entity: None,
        party: None,
        raw_number: "INV-RECLASS-1".into(),
    };

    // 1. Post claimed invoice.
    let mut inv = h.proposal(h.rent_legs(10_000), b"inv-orig", EntryClass::ORIGINAL);
    inv.set_document_claim(&DocumentClaimExtension {
        identity: doc_id.clone(),
        action: DocumentPlaceAction::Plain,
        duplicate_reason: None,
    })
    .expect("claim");
    let inv_ref = h
        .post(h.request(inv, &["post", "read"]))
        .unwrap()
        .entry_ref();

    // 2. Reclassify the claimed invoice, then reverse the Reclassification.
    //    Reversing the Reclassification MUST NOT traverse Reclassifies to empty the invoice's claim!
    let moved = Amount::new(h.usd, 10_000);
    let mut reclass = h.proposal(
        vec![
            LegPayload::simple(Side::Credit, h.rent, moved),
            LegPayload::simple(Side::Debit, h.receivable, moved),
        ],
        b"inv-reclass",
        EntryClass::RECLASSIFICATION,
    );
    reclass.supersession = vec![Supersession {
        target: inv_ref,
        kind: SupersessionKind::Reclassifies,
        reason_code: 1,
    }];
    let reclass_ref = h
        .post(h.request(reclass, &["post", "read"]))
        .unwrap()
        .entry_ref();
    let rev_reclass = h.reversal_of_entry(reclass_ref, b"rev-inv-reclass");
    h.post(h.request(rev_reclass, &["post", "read"]))
        .expect("reversing a reclassification of a claimed invoice must succeed");

    let head = h.db.frontier().unwrap();
    let st = read_claim_state(&h.db, &h.book, &doc_id, head)
        .unwrap()
        .expect("claim must remain present");
    assert_eq!(
        st.live_entries(),
        vec![inv_ref],
        "reversing a Reclassification must not empty the original invoice's document claim"
    );
    verify_document_claims(&h.db, &h.ctx(), &h.book, head).expect("verify after reclass reversal");

    // 3. Reverse invoice -> Undo reversal -> Reverse the undo-reversal again -> verify_document_claims!
    let rev1 = h.reversal_of_entry(inv_ref, b"rev-inv-1");
    let rev1_ref = h
        .post(h.request(rev1, &["post", "read"]))
        .unwrap()
        .entry_ref();
    let undo1 = h.reversal_of_entry(rev1_ref, b"undo-inv-1");
    let undo1_ref = h
        .post(h.request(undo1, &["post", "read"]))
        .unwrap()
        .entry_ref();
    let rev2 = h.reversal_of_entry(undo1_ref, b"rev-undo-inv-1");
    let rev2_ref = h
        .post(h.request(rev2, &["post", "read"]))
        .expect("reversing an undo-reversal must succeed and empty the place again")
        .entry_ref();

    let head2 = h.db.frontier().unwrap();
    let st2 = read_claim_state(&h.db, &h.book, &doc_id, head2)
        .unwrap()
        .unwrap();
    assert!(
        st2.live_entries().is_empty(),
        "place must be empty after reversing undo"
    );
    assert_eq!(st2.places[0].emptied_by, Some(rev2_ref));
    verify_document_claims(&h.db, &h.ctx(), &h.book, head2)
        .expect("verify_document_claims must pass after Reverse -> Undo -> Reverse");

    // 4. Two entries touching the same document claim in one atomic batch MUST be refused.
    let doc_batch = DocumentIdentity::Numbered {
        kind: DocumentKind::Payment,
        legal_entity: None,
        party: None,
        raw_number: "BILL-BATCH-1".into(),
    };
    let mut b1 = h.proposal(h.rent_legs(5_000), b"batch-doc-1", EntryClass::ORIGINAL);
    b1.set_document_claim(&DocumentClaimExtension {
        identity: doc_batch.clone(),
        action: DocumentPlaceAction::Plain,
        duplicate_reason: None,
    })
    .unwrap();
    let b1_vid = fa_model::entry_vid(
        h.book.book_id,
        &b1.principal_ref.0.to_le_bytes(),
        &b1.idempotency_key,
    );
    let b1_ref = b1.clone().seal(Vec::new(), None).unwrap().entry_ref(b1_vid);
    let mut b2 = h.proposal(h.rent_legs(6_000), b"batch-doc-2", EntryClass::ORIGINAL);
    b2.set_document_claim(&DocumentClaimExtension {
        identity: doc_batch,
        action: DocumentPlaceAction::InAdditionTo { target: b1_ref },
        duplicate_reason: None,
    })
    .unwrap();
    let batch = fa_intents::PostBatch::new(
        b"same-doc-batch".to_vec(),
        vec![
            fa_intents::PostIntent::new(b1, Vec::new()).unwrap(),
            fa_intents::PostIntent::new(b2, Vec::new()).unwrap(),
        ],
    )
    .unwrap();
    let cap = Capability::embedded(PRINCIPAL, &["post", "read"]).unwrap();
    let cx = h.ctx();
    let err = h
        .runtime
        .block_on(fa_journal::batch::post_batch(
            &mut h.db, &cx, &h.book, cap, batch,
        ))
        .unwrap()
        .expect_err("two batch members mutating the same document claim must be refused");
    assert_eq!(
        err.code,
        fa_journal::refusal::code::IDEMPOTENCY_CONFLICT,
        "{err}"
    );
}
