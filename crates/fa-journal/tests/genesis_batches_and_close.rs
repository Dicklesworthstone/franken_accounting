//! Genesis atomic batches, batch plans, ordered drafts, year-end close, and lifecycle retry tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

/// fa-hoi5: a balanced proposal that claims a schema minor this build does
/// not know, carrying an extension no reader registered, is refused at
/// admission (FA-REF-208, exit 3, naming `schema_minor`) and writes nothing. At
/// its own minor the same proposal is the ordinary unregistered-tag refusal.
#[test]
fn a_proposal_claiming_a_future_schema_minor_is_refused() {
    let mut h = harness();
    let before = h.db.frontier().unwrap();
    let mut proposal = h.proposal(h.rent_legs(5_000), b"future-minor", EntryClass::ORIGINAL);
    proposal.schema_minor = fa_model::entry::SCHEMA_MINOR + 1;
    proposal.extensions = vec![(999, vec![1, 2, 3])];
    let r = h.post(h.request(proposal.clone(), &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-208", exit::REFUSAL), "{r}");
    assert_eq!(
        r.fix,
        "write the minor this build knows; register the extension first"
    );
    assert!(r.message.contains("schema_minor"), "{}", r.message);
    assert_eq!(h.db.frontier().unwrap(), before);
    let vid = fa_model::entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"future-minor");
    assert!(h.db.vertex(vid).unwrap().is_none());

    proposal.schema_minor = fa_model::entry::SCHEMA_MINOR;
    let r = h.post(h.request(proposal, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(
        r.message.contains("unregistered extension tag"),
        "{}",
        r.message
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// fa-l93 D13 (FA-INV-09): an identical period-transition retry returns
/// the recorded outcome and writes nothing; a new key, or the same key
/// naming another transition, is still the state machine's refusal.
#[test]
fn an_identical_period_transition_retry_returns_the_recorded_outcome() {
    let mut h = harness();
    let march = h.march.clone();
    // The harness's last commit opened March under the key `open-march`.
    let head = h.db.frontier().unwrap();
    let again = h
        .transition(&march, PeriodTransition::Open, b"open-march")
        .expect("an identical retry is the recorded outcome");
    assert!(again.already_recorded);
    assert_eq!(
        (again.from, again.to),
        (PeriodState::Future, PeriodState::Open)
    );
    assert_eq!(again.recorded_at, head);
    assert_eq!(
        again.control_entry,
        entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"open-march")
    );
    assert!(again.minted.is_empty() && again.blocked.is_empty());
    assert_eq!(h.db.frontier().unwrap(), head, "nothing new was written");

    let r = h
        .transition(&march, PeriodTransition::Open, b"open-march-again")
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-040", "a new key is a new request: {r}");
    let r = h
        .transition(&march, PeriodTransition::Lock, b"open-march")
        .unwrap_err();
    assert_eq!(
        r.code, "FA-REF-040",
        "the key names another transition: {r}"
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn instant_resolution_keeps_opening_date_at_its_saved_frontier() {
    use fa_time::UtcInstant;

    let mut h = harness();
    let lower = UtcInstant::parse("2026-03-15T12:00:00Z").unwrap().unix_ns();
    let upper = UtcInstant::parse("2026-03-16T12:00:00Z").unwrap().unix_ns();
    let first = h.tick(lower, b"historical-instant-lower", 1);
    let second = h.tick(upper, b"historical-instant-upper", 2);
    let frontier = h.db.frontier().unwrap();
    let selected = lower + 1;
    let original = resolve_instant_at(&h.db, &h.ctx().query(), &h.book, selected, Some(frontier))
        .unwrap()
        .unwrap();
    assert_eq!(original.lower_entry, first.entry_ref.vid);
    assert_eq!(original.upper_entry, Some(second.entry_ref.vid));

    let mut spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    spec.opening_date = Some(DateDay::from_ymd(2026, 4, 1).unwrap());
    let mut damage = fgdb::WriteBatch::new(relation::IN_BOOK);
    damage.set_vertex_property(
        book_root(),
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(spec.canonical_bytes().unwrap()).unwrap()),
    );
    h.write_raw(damage);
    let april = UtcInstant::parse("2026-04-02T00:00:00Z").unwrap().unix_ns();
    h.tick(april, b"later-instant", 3);
    let head = h.db.frontier().unwrap();

    let current = resolve_instant_at(&h.db, &h.ctx().query(), &h.book, selected, None)
        .unwrap()
        .unwrap_err();
    assert_eq!((current.code, current.exit), ("FA-REF-151", exit::REFUSAL));
    assert!(current.message.contains("BeforeBookGenesis"));
    assert_eq!(
        resolve_instant_at(&h.db, &h.ctx().query(), &h.book, selected, Some(frontier))
            .unwrap()
            .unwrap(),
        original,
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn chart_retry_keeps_its_birth_and_checks_semantics_and_authority() {
    let mut h = harness();
    let date = h.day();
    let chart = vec![AccountSpec {
        code: "1700".into(),
        name: "Equipment".into(),
        account_type: fa_model::AccountType::ASSET.0,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    }];
    let capability = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let install = |h: &mut Harness,
                   accounts: &[AccountSpec],
                   key: &[u8],
                   text: &str,
                   salt: u8,
                   cap: &Capability| {
        let cx = h.ctx();
        let description = Erasable::seal(
            &text.to_string(),
            None,
            &h.book.seal_key,
            [salt; 32],
            [salt; 24],
        );
        h.runtime.block_on(install_chart(
            &mut h.db,
            &cx,
            &h.book,
            accounts,
            PRINCIPAL,
            date,
            key,
            description,
            cap,
        ))
    };
    let first = install(
        &mut h,
        &chart,
        b"retry-chart",
        "equipment chart",
        30,
        &capability,
    )
    .unwrap()
    .unwrap();
    let cx = h.ctx();
    let role = AccountRoleSpec {
        account: account_vid(h.book.book_id, "1700"),
        role: "fixed_asset".into(),
        assigned: true,
    };
    let description = Erasable::seal(
        &"equipment role".to_string(),
        None,
        &h.book.seal_key,
        [31; 32],
        [31; 24],
    );
    h.runtime
        .block_on(record_account_role(
            &mut h.db,
            &cx,
            &h.book,
            &role,
            PRINCIPAL,
            b"retry-chart-role",
            description,
            &capability,
        ))
        .unwrap()
        .unwrap();
    let head = h.db.frontier().unwrap();
    assert!(head > first.recorded_at);
    // Different encryption nonces for the same semantic request still retry.
    let again = install(
        &mut h,
        &chart,
        b"retry-chart",
        "equipment chart",
        32,
        &capability,
    )
    .unwrap()
    .unwrap();
    assert_eq!(again, first);
    assert_eq!(h.db.frontier().unwrap(), head);

    let mut changed = chart.clone();
    changed[0].name = "Changed equipment".into();
    for (accounts, text) in [
        (changed.as_slice(), "equipment chart"),
        (chart.as_slice(), "a different reason"),
    ] {
        let refused = install(&mut h, accounts, b"retry-chart", text, 33, &capability)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, refusal::code::IDEMPOTENCY_CONFLICT);
        assert_eq!(refused.exit, refusal::exit::CONFLICT);
        assert_eq!(h.db.frontier().unwrap(), head);
    }
    let duplicate = install(
        &mut h,
        &chart,
        b"fresh-chart-key",
        "equipment chart",
        34,
        &capability,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(duplicate.code, refusal::code::STRUCTURE);
    assert_eq!(duplicate.exit, refusal::exit::USAGE);
    assert_eq!(h.db.frontier().unwrap(), head);

    let denied = install(
        &mut h,
        &chart,
        b"retry-chart",
        "equipment chart",
        35,
        &Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(denied.exit, refusal::exit::SAFETY);
    assert_eq!(h.db.frontier().unwrap(), head);
}

// ---------------------------------------------------------------------------
// PostBatch (plan §5.8–5.9, bead fa-nl7)
// ---------------------------------------------------------------------------

/// fa-nl7: an invoice and the receipt that settles it commit in one batch,
/// in one commit; the receipt sees the invoice's staged open item. The
/// IntentOutcome records both, in order, and the open amount is folded.
#[test]
fn a_batch_commits_an_invoice_and_its_application_atomically_in_one_commit() {
    let mut h = harness();
    let usd = h.usd;
    let invoice = h.invoice(50_000, b"batch-inv");
    let inv_ref = h.member_ref(&invoice);
    let receipt = h.receipt(20_000, vec![settle(inv_ref, 0, usd, 20_000)], b"batch-rcpt");
    let basis = h.db.frontier().unwrap();
    let batch = h.batch(b"batch-1", vec![invoice, receipt]);
    let posted = h.post_batch(batch).expect("the batch commits");
    eprintln!(
        "batch: outcome {:032x} at {} entries {:?}",
        posted.outcome.0,
        posted.recorded_at.0,
        posted.entries.iter().map(|e| e.vid.0).collect::<Vec<_>>()
    );
    assert!(!posted.already_recorded);
    assert_eq!(
        posted.recorded_at.0,
        basis.0 + 1,
        "one commit for the batch"
    );
    assert_eq!(posted.entries.len(), 2);
    assert_eq!(posted.entries[0], inv_ref);
    assert_eq!(posted.periods, vec![h.march.clone(), h.march.clone()]);
    for e in &posted.entries {
        let (_, seq) = read_entry(&h.db, e.vid).unwrap().expect("member recorded");
        assert_eq!(seq, posted.recorded_at);
    }
    assert_eq!(
        h.applied_to(inv_ref.vid, 0),
        20_000,
        "the application folded"
    );
    let (body, seq) = fa_journal::read_outcome(&h.db, &h.ctx().query(), posted.outcome)
        .unwrap()
        .expect("the IntentOutcome is recorded");
    assert_eq!(seq, posted.recorded_at);
    let vids: Vec<VId> = posted.entries.iter().map(|e| e.vid).collect();
    assert_eq!(body.request_digest, request_digest(b"batch-1", &vids));
    assert_eq!(body.entries, posted.entries);
}

/// The format permits more entries than one native scalar can hold. The
/// ordered outcome and its fragments must publish with all members and retry.
#[test]
fn large_batch_records_a_chunked_outcome_and_retries_without_another_commit() {
    let mut h = harness();
    let members = (0..350)
        .map(|index| {
            h.proposal(
                h.rent_legs(1),
                format!("large-member-{index}").as_bytes(),
                EntryClass::ORIGINAL,
            )
        })
        .collect();
    let batch = h.batch(b"large-outcome", members);
    let basis = h.db.frontier().unwrap();
    // Setup's own keyed controls already claim their intent keys; the batch
    // is judged by the outcome rows it adds, and leaves those untouched.
    let intent_outcome_rows = |db: &Database<MemVfs>| {
        db.vertices()
            .unwrap()
            .into_iter()
            .filter(|row| {
                row.labels
                    .contains(&fa_model::symbols::label::INTENT_OUTCOME)
            })
            .collect::<Vec<_>>()
    };
    let prior = intent_outcome_rows(&h.db);
    let posted = h.post_batch(batch.clone()).unwrap();
    assert_eq!(posted.recorded_at.0, basis.0 + 1);
    assert_eq!(posted.entries.len(), 350);
    let (body, seq) = read_outcome(&h.db, &h.ctx().query(), posted.outcome)
        .unwrap()
        .unwrap();
    assert!(body.canonical_bytes().unwrap().len() > 16_384);
    assert_eq!(body.entries, posted.entries);
    assert_eq!(seq, posted.recorded_at);
    let after = intent_outcome_rows(&h.db);
    for row in &prior {
        assert!(after.contains(row), "a prior outcome row is unchanged");
    }
    let (coverage_rows, outcome_rows): (Vec<_>, Vec<_>) = after
        .into_iter()
        .filter(|row| !prior.iter().any(|p| p.vid == row.vid))
        .partition(|row| row.vid == fa_journal::outcome::coverage_vid(h.book.book_id));
    assert!(coverage_rows.is_empty(), "coverage predates the batch");
    let coverage = prior
        .iter()
        .filter(|row| row.vid == fa_journal::outcome::coverage_vid(h.book.book_id))
        .collect::<Vec<_>>();
    assert_eq!(coverage.len(), 1);
    assert!(coverage[0].created_at <= basis);
    assert_eq!(
        outcome_rows.len(),
        posted.entries.len() + 1 + body.canonical_bytes().unwrap().len().div_ceil(4096)
    );
    for entry in &posted.entries {
        let claims: Vec<_> = outcome_rows
            .iter()
            .filter(|row| {
                matches!(fa_journal::rows::prop(row, property::TARGET_REF),
                    Some(CanonicalScalar::Bytes(target))
                        if target.as_slice() == entry.vid.0.to_le_bytes())
            })
            .collect();
        assert_eq!(claims.len(), 1, "every batch member owns its atomic key");
    }
    assert!(
        outcome_rows
            .iter()
            .all(|row| row.created_at == posted.recorded_at)
    );
    let retry = h.post_batch(batch).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.entries, posted.entries);
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at);
}

/// fa-nl7: a member refusal refuses the whole batch and names the member;
/// nothing of any member is recorded, and the same key is still free.
#[test]
fn a_refused_member_refuses_the_whole_batch_and_records_nothing() {
    let mut h = harness();
    let good = h.proposal(h.rent_legs(1_000), b"batch-good", EntryClass::ORIGINAL);
    let good_vid = h.member_ref(&good).vid;
    let unbalanced = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 100)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 99)),
        ],
        b"batch-bad",
        EntryClass::ORIGINAL,
    );
    let basis = h.db.frontier().unwrap();
    let before = h.db.vertices().unwrap();
    let batch = h.batch(b"batch-2", vec![good.clone(), unbalanced]);
    let outcome = fa_journal::outcome_vid(&h.book, &batch);
    let r = h.post_batch(batch).unwrap_err();
    eprintln!("batch: refused -> {} {}", r.code, r.message);
    assert!(r.message.starts_with("batch member 1: "), "{}", r.message);
    assert_eq!(h.db.frontier().unwrap(), basis, "nothing was recorded");
    assert_eq!(h.db.vertices().unwrap(), before);
    assert!(h.db.vertex(good_vid).unwrap().is_none());
    assert!(h.db.vertex(outcome).unwrap().is_none());
    // A forward reference is a missing target: the second member settles the
    // third, which has not been staged yet.
    let usd = h.usd;
    let later = h.invoice(500, b"batch-later");
    let later_ref = h.member_ref(&later);
    let early = h.receipt(100, vec![settle(later_ref, 0, usd, 100)], b"batch-early");
    let r = h
        .post_batch(h.batch(b"batch-3", vec![good, early, later]))
        .unwrap_err();
    eprintln!("batch: forward reference -> {} {}", r.code, r.message);
    assert!(r.message.starts_with("batch member 1: "), "{}", r.message);
    assert_eq!(h.db.frontier().unwrap(), basis);
}

/// fa-nl7 (FA-INV-09): an identical batch retry returns the recorded
/// outcome and writes nothing; the same key with different members or a
/// different order is an idempotency conflict; a member already posted
/// outside any batch refuses the batch.
#[test]
fn an_identical_batch_retry_is_the_recorded_outcome_and_a_changed_one_conflicts() {
    let mut h = harness();
    let a = h.proposal(h.rent_legs(1_000), b"retry-a", EntryClass::ORIGINAL);
    let b = h.proposal(h.rent_legs(2_000), b"retry-b", EntryClass::ORIGINAL);
    let first = h
        .post_batch(h.batch(b"batch-retry", vec![a.clone(), b.clone()]))
        .expect("the batch commits");
    let head = h.db.frontier().unwrap();
    let again = h
        .post_batch(h.batch(b"batch-retry", vec![a.clone(), b.clone()]))
        .expect("an identical retry is the recorded outcome");
    assert!(again.already_recorded);
    assert_eq!(again.outcome, first.outcome);
    assert_eq!(again.entries, first.entries);
    assert_eq!(again.recorded_at, first.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), head, "nothing new was written");
    // A retry from another process re-seals each description with fresh
    // salts: the same request, so the same recorded outcome.
    let reseal = |p: &EntryPayload| {
        let mut p = p.clone();
        p.description = Erasable::seal(
            &"March rent".to_string(),
            None,
            &h.book.seal_key,
            [9; 32],
            [8; 24],
        );
        p
    };
    let resealed = h
        .post_batch(h.batch(b"batch-retry", vec![reseal(&a), reseal(&b)]))
        .expect("a resealed identical retry is the recorded outcome");
    assert!(resealed.already_recorded);
    assert_eq!(resealed.entries, first.entries);
    assert_eq!(h.db.frontier().unwrap(), head, "nothing new was written");

    let r = h
        .post_batch(h.batch(b"batch-retry", vec![b.clone(), a.clone()]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");
    let c = h.proposal(h.rent_legs(3_000), b"retry-c", EntryClass::ORIGINAL);
    let r = h
        .post_batch(h.batch(b"batch-retry", vec![c.clone()]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");
    assert!(r.message.contains("batch key reused"), "{}", r.message);
    assert_eq!(h.db.frontier().unwrap(), head);

    // A member posted on its own first: the batch is refused, nothing new.
    let solo = h
        .post(h.request(c.clone(), &["post"]))
        .expect("posted alone");
    let r = h.post_batch(h.batch(b"batch-other", vec![c])).unwrap_err();
    assert_eq!(r.exit, exit::CONFLICT, "{r}");
    assert!(
        r.message
            .contains(&format!("{:032x}", solo.entry_ref().vid.0)),
        "{}",
        r.message
    );
}

/// fa-nl7: the batch's own shape is checked before the kernel runs.
#[test]
fn a_batch_needs_members_of_one_principal_with_distinct_keys() {
    let h = harness();
    let a = h.proposal(h.rent_legs(1_000), b"shape-a", EntryClass::ORIGINAL);
    let intent = |p: EntryPayload| fa_intents::PostIntent::new(p, Vec::new()).unwrap();
    assert!(fa_intents::PostBatch::new(b"k".to_vec(), Vec::new()).is_err());
    assert!(fa_intents::PostBatch::new(Vec::new(), vec![intent(a.clone())]).is_err());
    assert!(
        fa_intents::PostBatch::new(b"k".to_vec(), vec![intent(a.clone()), intent(a.clone())])
            .is_err(),
        "two members with one key"
    );
    let mut other = h.proposal(h.rent_legs(1_000), b"shape-b", EntryClass::ORIGINAL);
    other.principal_ref = VId(31);
    assert!(
        fa_intents::PostBatch::new(b"k".to_vec(), vec![intent(a.clone()), intent(other)]).is_err(),
        "two principals"
    );
    let batch = fa_intents::PostBatch::new(b"k".to_vec(), vec![intent(a)]).unwrap();
    let bytes = batch.canonical_bytes().unwrap();
    assert_eq!(fa_intents::PostBatch::decode(&bytes).unwrap(), batch);
    for end in [0, 8, bytes.len() - 1] {
        assert!(
            fa_intents::PostBatch::decode(&bytes[..end]).is_err(),
            "prefix {end}"
        );
    }
}

// ---------------------------------------------------------------------------
// Portable atomic batch plans (plan §5.8, §10.4)
// ---------------------------------------------------------------------------

#[test]
fn batch_plan_rehearses_an_invoice_and_application_then_retains_one_exact_retry() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let invoice = h.invoice(50_000, b"planned-batch-invoice");
    let target = h.member_ref(&invoice);
    let receipt = h.receipt(
        20_000,
        vec![settle(target, 0, h.usd, 20_000)],
        b"planned-batch-receipt",
    );
    let batch = h.batch(b"planned-batch", vec![invoice, receipt]);
    let before = h.db.frontier().unwrap();
    let vertices = h.db.vertices().unwrap();
    let plan = h.planned_batch(batch, &capability).unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(
        h.db.vertices().unwrap(),
        vertices,
        "no accounting or certificate publication"
    );
    assert_eq!(plan.prepared_entries().len(), 2);
    assert_eq!(plan.periods(), [h.march.clone(), h.march.clone()]);
    assert_eq!(plan.certificate().snapshot_seq, before);
    let bytes = plan.canonical_bytes().unwrap();
    let restored = fa_intents::BatchPlan::decode(&bytes).unwrap();
    assert_eq!(restored, plan);
    let posted = h.publish_batch_plan(restored, &capability).unwrap();
    assert!(!posted.already_recorded);
    assert_eq!(posted.recorded_at.0, before.0 + 1);
    assert_eq!(posted.entries[0], target);
    assert_eq!(h.applied_to(target.vid, 0), 20_000);
    let cvid = plan_certificate_vid(h.book.book_id, &plan.certificate_digest().unwrap());
    let certificate = h.db.vertex(cvid).unwrap().unwrap();
    assert_eq!(certificate.created_at, posted.recorded_at);
    for entry in &posted.entries {
        assert_eq!(
            read_entry(&h.db, entry.vid).unwrap().unwrap().1,
            posted.recorded_at
        );
        let edge =
            h.db.edge(edge_id(relation::CITES, entry.vid, cvid))
                .unwrap()
                .unwrap();
        assert_eq!(edge.entry.created_at, posted.recorded_at);
    }
    let unrelated = h.proposal(h.rent_legs(100), b"after-batch-plan", EntryClass::ORIGINAL);
    h.post(h.request(unrelated, &["post"])).unwrap();
    let head = h.db.frontier().unwrap();
    let retry = h.publish_batch_plan(plan, &capability).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.entries, posted.entries);
    assert_eq!(retry.recorded_at, posted.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn batch_plan_refuses_member_failure_forward_reference_and_stale_basis_without_writes() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let good = h.proposal(h.rent_legs(100), b"batch-plan-good", EntryClass::ORIGINAL);
    let mut bad = h.proposal(
        h.rent_legs(100),
        b"batch-plan-unbalanced",
        EntryClass::ORIGINAL,
    );
    bad.legs[1].amount.mantissa = 99;
    bad.unit_totals = EntryPayload::fold_unit_totals(&bad.legs).unwrap();
    let before = h.db.frontier().unwrap();
    let refusal = h
        .planned_batch(h.batch(b"bad-plan", vec![good.clone(), bad]), &capability)
        .unwrap_err();
    assert!(refusal.message.starts_with("batch member 1:"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    let later = h.invoice(500, b"batch-plan-later");
    let receipt = h.receipt(
        100,
        vec![settle(h.member_ref(&later), 0, h.usd, 100)],
        b"batch-plan-forward",
    );
    let refusal = h
        .planned_batch(h.batch(b"forward-plan", vec![receipt, later]), &capability)
        .unwrap_err();
    assert!(refusal.message.starts_with("batch member 0:"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    let plan = h
        .planned_batch(h.batch(b"stale-plan", vec![good]), &capability)
        .unwrap();
    let march = h.march.clone();
    h.transition(&march, PeriodTransition::Close, b"close-after-batch-plan")
        .unwrap();
    let closed = h.db.frontier().unwrap();
    let refusal = h.publish_batch_plan(plan, &capability).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-034", "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), closed);
}

#[test]
fn batch_plan_authentication_binds_order_previews_effects_and_current_authority() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let a = h.proposal(h.rent_legs(100), b"batch-auth-a", EntryClass::ORIGINAL);
    let b = h.proposal(h.rent_legs(200), b"batch-auth-b", EntryClass::ORIGINAL);
    let plan = h
        .planned_batch(h.batch(b"batch-auth", vec![a, b]), &capability)
        .unwrap();
    let before = h.db.frontier().unwrap();
    let mut changed = plan.certificate().clone();
    changed.effects_digest[0] ^= 1;
    let forged = fa_intents::BatchPlan::new(
        plan.batch().clone(),
        plan.prepared_entries().to_vec(),
        plan.periods().to_vec(),
        changed,
    )
    .unwrap();
    assert_eq!(
        h.publish_batch_plan(forged, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    let mut members = plan.batch().members().to_vec();
    members.reverse();
    let reordered =
        fa_intents::PostBatch::new(plan.batch().idempotency_key().to_vec(), members).unwrap();
    let mut entries = plan.prepared_entries().to_vec();
    entries.reverse();
    let mut certificate = plan.certificate().clone();
    certificate.intent_digest = reordered.digest().unwrap();
    certificate.prepared_digest =
        fa_intents::BatchPlan::prepared_digest(&entries, plan.periods()).unwrap();
    let forged =
        fa_intents::BatchPlan::new(reordered, entries, plan.periods().to_vec(), certificate)
            .unwrap();
    assert_eq!(
        h.publish_batch_plan(forged, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    let changed_capability = capability.clone().with_ceiling(h.usd, 1_000).unwrap();
    assert_eq!(
        h.publish_batch_plan(plan.clone(), &changed_capability)
            .unwrap_err()
            .code,
        "FA-REF-034"
    );
    let other = Capability::embedded(VId(99), &["post"]).unwrap();
    assert!(h.publish_batch_plan(plan.clone(), &other).is_err());
    assert_eq!(h.db.frontier().unwrap(), before);
    let bytes = plan.canonical_bytes().unwrap();
    for end in [0, 1, 13, 14, 18, bytes.len() / 2, bytes.len() - 1] {
        assert!(
            fa_intents::BatchPlan::decode(&bytes[..end]).is_err(),
            "prefix {end}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(fa_intents::BatchPlan::decode(&trailing).is_err());
    let mut future = bytes;
    future[14] = 2;
    assert!(fa_intents::BatchPlan::decode(&future).is_err());

    // A test issuer with the actual book key can authenticate a false
    // effects claim. Native re-staging, independently of authentication,
    // must still refuse it before a single member or certificate publishes.
    let mut certificate = plan.certificate().clone();
    certificate.effects_digest[0] ^= 1;
    let key = fgdb_crypto::derive_key("fa:batch-plan-authentication-key:v1", &h.book.seal_key.0);
    certificate.authentication =
        fgdb_crypto::keyed_hash(&key, &certificate.authentication_bytes().unwrap()).0;
    let forged = fa_intents::BatchPlan::new(
        plan.batch().clone(),
        plan.prepared_entries().to_vec(),
        plan.periods().to_vec(),
        certificate,
    )
    .unwrap();
    let refusal = h.publish_batch_plan(forged, &capability).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-034");
    assert!(refusal.message.contains("native effects"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn single_and_correction_plans_satisfy_required_dry_run_without_admitting_direct_writes() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"])
        .unwrap()
        .with_requires_dry_run();
    let proposal = h.proposal(
        h.rent_legs(100),
        b"required-single-plan",
        EntryClass::ORIGINAL,
    );
    let mut request = h.request(proposal, &["post"]);
    request.capability = capability.clone();
    let before = h.db.frontier().unwrap();
    let refusal = h.post(request.clone()).unwrap_err();
    assert!(refusal.message.contains("requires_dry_run"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);

    let plan = h.post_plan(request).unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    let mut certificate = plan.certificate().clone();
    certificate.authentication[0] ^= 1;
    let forged = fa_intents::PostPlan::new(
        plan.intent().clone(),
        plan.prepared_entry().clone(),
        certificate,
    )
    .unwrap();
    assert_eq!(
        h.publish_plan(forged, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    let original = h.publish_plan(plan.clone(), &capability).unwrap();
    assert_eq!(original.recorded_at().0, before.0 + 1);
    assert!(matches!(
        h.publish_plan(plan, &capability).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));

    let (mut reversal, mut replacement) = h.planned_rent_correction(original.entry_ref());
    reversal.capability = capability.clone();
    replacement.capability = capability.clone();
    let before = h.db.frontier().unwrap();
    let refusal = h
        .post_pair(reversal.clone(), replacement.clone())
        .unwrap_err();
    assert!(refusal.message.contains("requires_dry_run"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    let correction = h.replacement_plan(reversal, replacement).unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    let (reversed, replaced) = h
        .publish_replacement_plan(correction.clone(), &capability)
        .unwrap();
    assert_eq!(reversed.recorded_at(), replaced.recorded_at());
    assert_eq!(reversed.recorded_at().0, before.0 + 1);
    let retry = h.publish_replacement_plan(correction, &capability).unwrap();
    assert!(matches!(
        retry,
        (
            Posted::AlreadyRecorded { .. },
            Posted::AlreadyRecorded { .. }
        )
    ));
    assert_eq!(h.db.frontier().unwrap(), reversed.recorded_at());
}

#[test]
fn batch_plan_satisfies_required_dry_run_without_weakening_direct_commit_admission() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"])
        .unwrap()
        .with_requires_dry_run();
    let proposal = h.proposal(
        h.rent_legs(100),
        b"requires-batch-plan",
        EntryClass::ORIGINAL,
    );
    let batch = h.batch(b"requires-batch-review", vec![proposal]);
    let before = h.db.frontier().unwrap();
    let ctx = h.ctx();
    let refusal = h
        .runtime
        .block_on(fa_journal::post_batch(
            &mut h.db,
            &ctx,
            &h.book,
            capability.clone(),
            batch.clone(),
        ))
        .unwrap()
        .unwrap_err();
    assert!(refusal.message.contains("requires_dry_run"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);

    let plan = h.planned_batch(batch, &capability).unwrap();
    let mut certificate = plan.certificate().clone();
    certificate.authentication[0] ^= 1;
    let forged = fa_intents::BatchPlan::new(
        plan.batch().clone(),
        plan.prepared_entries().to_vec(),
        plan.periods().to_vec(),
        certificate,
    )
    .unwrap();
    assert_eq!(
        h.publish_batch_plan(forged, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    let posted = h.publish_batch_plan(plan.clone(), &capability).unwrap();
    assert_eq!(posted.recorded_at.0, before.0 + 1);
    assert!(
        h.publish_batch_plan(plan, &capability)
            .unwrap()
            .already_recorded
    );
    assert_eq!(h.db.frontier().unwrap(), posted.recorded_at);
}

#[test]
fn batch_plan_agent_rehearsal_cannot_publish_or_change_its_holder() {
    let mut h = harness();
    let agent = Capability::new(
        PRINCIPAL,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        PRINCIPAL,
    )
    .unwrap();
    let proposal = h.proposal(h.rent_legs(100), b"agent-batch-plan", EntryClass::ORIGINAL);
    let before = h.db.frontier().unwrap();
    let plan = h
        .planned_batch(h.batch(b"agent-batch", vec![proposal]), &agent)
        .unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    let refusal = h.publish_batch_plan(plan.clone(), &agent).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-013", "{refusal}");
    let human = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    assert_eq!(
        h.publish_batch_plan(plan, &human).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn batch_plan_rechecks_revocation_even_when_its_original_outcome_is_recorded() {
    for published in [false, true] {
        let mut h = harness();
        let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
        let proposal = h.proposal(
            h.rent_legs(100),
            b"revoked-batch-plan",
            EntryClass::ORIGINAL,
        );
        let plan = h
            .planned_batch(h.batch(b"revoked-batch", vec![proposal]), &capability)
            .unwrap();
        if published {
            h.publish_batch_plan(plan.clone(), &capability).unwrap();
        }
        let revoke = RevocationRequest {
            capability: Capability::embedded(VId(99), &["issue_capability"]).unwrap(),
            revoked: capability.commitment().unwrap(),
            effective_date: h.day(),
            idempotency_key: b"revoke-batch-authority".to_vec(),
            description: h.statement("revoke batch authority", 17),
        };
        let ctx = h.ctx();
        h.runtime
            .block_on(revoke_capability(&mut h.db, &ctx, &h.book, revoke))
            .unwrap()
            .unwrap();
        let before = h.db.frontier().unwrap();
        let refusal = h.publish_batch_plan(plan, &capability).unwrap_err();
        assert!(
            refusal.message.contains("revoked"),
            "{published}: {refusal}"
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }
}

#[test]
fn batch_plan_retains_large_transcripts_and_refuses_an_ordinary_batch_as_its_retry() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    // Each description sits just under max_description_bytes (1,020 of
    // 1,024); sixteen of them carry the plan past 16,384 bytes.
    let members = (0..16)
        .map(|index| {
            let mut proposal = h.proposal(
                h.rent_legs(100),
                format!("chunked-plan-{index}").as_bytes(),
                EntryClass::ORIGINAL,
            );
            proposal.description = h.statement(&"batch evidence ".repeat(68), index + 1);
            proposal
        })
        .collect();
    let batch = h.batch(b"chunked-batch-plan", members);
    let plan = h.planned_batch(batch.clone(), &capability).unwrap();
    assert!(plan.canonical_bytes().unwrap().len() > 16_384);
    let posted = h.publish_batch_plan(plan.clone(), &capability).unwrap();
    assert_eq!(posted.entries.len(), 16);
    assert!(
        h.publish_batch_plan(plan, &capability)
            .unwrap()
            .already_recorded
    );

    let mut h = harness();
    let member = h.proposal(
        h.rent_legs(100),
        b"ordinary-batch-member",
        EntryClass::ORIGINAL,
    );
    let batch = h.batch(b"ordinary-batch", vec![member]);
    let plan = h.planned_batch(batch.clone(), &capability).unwrap();
    h.post_batch(batch).unwrap();
    let before = h.db.frontier().unwrap();
    assert_eq!(
        h.publish_batch_plan(plan, &capability).unwrap_err().code,
        "FA-REF-034"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// A description one byte past max_description_bytes is refused as a
/// structure error before anything is written, and cannot become a batch
/// member: inside a batch it used to commit and then read back as Corrupt.
#[test]
fn an_unreadably_long_description_is_refused_before_commit() {
    let mut h = harness();
    let before = h.db.frontier().unwrap();
    let mut proposal = h.proposal(h.rent_legs(100), b"long-description", EntryClass::ORIGINAL);
    proposal.description = h.statement(&"d".repeat(1_025), 1);
    let r = h.post(h.request(proposal.clone(), &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("description"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), before);

    assert!(matches!(
        fa_intents::PostIntent::new(proposal, Vec::new()).unwrap_err(),
        fa_intents::IntentError::Entry(fa_model::EntryError::Invalid {
            what: "description",
            ..
        })
    ));
}

#[test]
fn batch_plan_authenticates_chunked_outcomes_and_rejects_a_damaged_fragment() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let members = (0..90)
        .map(|index| {
            h.proposal(
                h.rent_legs(1),
                format!("planned-outcome-{index}").as_bytes(),
                EntryClass::ORIGINAL,
            )
        })
        .collect();
    let batch = h.batch(b"planned-chunked-outcome", members);
    let plan = h.planned_batch(batch, &capability).unwrap();
    let posted = h.publish_batch_plan(plan.clone(), &capability).unwrap();
    assert!(
        h.publish_batch_plan(plan.clone(), &capability)
            .unwrap()
            .already_recorded
    );
    let fragment =
        h.db.vertices()
            .unwrap()
            .into_iter()
            .find(|row| {
                row.labels.as_slice() == [fa_model::symbols::label::INTENT_OUTCOME]
                    && row.props.len() == 3
            })
            .unwrap();
    assert_eq!(fragment.created_at, posted.recorded_at);
    let mut damaged = fa_journal::rows::bytes(&fragment, property::FA_PAYLOAD, "fragment").unwrap();
    damaged[0] ^= 1;
    let mut corrupt = fgdb::WriteBatch::new(relation::IN_BATCH);
    corrupt.set_vertex_property(
        fragment.vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(damaged).unwrap()),
    );
    h.write_raw(corrupt);
    let ctx = h.ctx();
    assert!(matches!(
        h.runtime.block_on(commit_batch_plan(
            &mut h.db, &ctx, &h.book, capability, plan, None
        )),
        Err(KernelError::Corrupt(_))
    ));
}

#[test]
fn batch_plan_retry_derives_member_identity_from_the_authenticated_request() {
    let mut h = harness();
    let capability = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let proposal = h.proposal(h.rent_legs(100), b"batch-identity", EntryClass::ORIGINAL);
    let expected = h.member_ref(&proposal);
    let batch = h.batch(b"batch-identity-review", vec![proposal]);
    let plan = h.planned_batch(batch, &capability).unwrap();
    let digest = plan.certificate_digest().unwrap();
    let cvid = plan_certificate_vid(h.book.book_id, &digest);
    let ovid = outcome_vid(&h.book, plan.batch());
    let alternate = VId(0xfeed);
    assert_ne!(alternate, expected.vid);
    let body = OutcomeBody {
        request_digest: request_digest(plan.batch().idempotency_key(), &[alternate]),
        entries: vec![plan.prepared_entries()[0].entry_ref(alternate)],
    };
    // A corrupt raw publication reproduces the payloads, authentic plan and
    // all retaining edges at the expected birth, but substitutes another
    // entry identity. Its self-consistent outcome is not this plan's retry.
    let mut rows = fgdb::WriteBatch::new(relation::CITES);
    rows.create_vertex(
        alternate,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&plan.prepared_entries()[0]).unwrap(),
    );
    rows.create_vertex(
        ovid,
        vec![fa_model::symbols::label::INTENT_OUTCOME],
        vec![(
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(body.canonical_bytes().unwrap()).unwrap(),
        )],
    );
    let ctx = h.ctx();
    let bytes = plan.canonical_bytes().unwrap();
    fa_journal::object::stage(
        &ctx.query(),
        &mut rows,
        h.book.book_id,
        cvid,
        fa_model::symbols::label::CERTIFICATE,
        fa_journal::object::ObjectKind::BatchPlan,
        &bytes,
    )
    .unwrap();
    rows.create_vertex(
        cvid,
        vec![fa_model::symbols::label::CERTIFICATE],
        vec![
            (
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(
                    fa_journal::object::payload(fa_journal::object::ObjectKind::BatchPlan, &bytes)
                        .unwrap(),
                )
                .unwrap(),
            ),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(digest.to_vec()).unwrap(),
            ),
            (
                property::BOOK_ID,
                CanonicalScalar::bytes(h.book.book_id.0.to_vec()).unwrap(),
            ),
        ],
    );
    for source in [alternate, ovid] {
        rows.add_edge(edge_id(relation::CITES, source, cvid), source, cvid, vec![]);
    }
    let mut membership = fgdb::WriteBatch::new(relation::IN_BATCH);
    membership.add_edge(
        edge_id(relation::IN_BATCH, alternate, ovid),
        alternate,
        ovid,
        vec![],
    );
    let mut txn = h.db.begin(&ctx.txn()).unwrap();
    txn.write_ordered(&mut h.db, vec![rows, membership])
        .unwrap();
    let written = h
        .runtime
        .block_on(txn.commit(&mut h.db, &ctx.commit()))
        .unwrap();
    assert_eq!(written.0, plan.certificate().snapshot_seq.0 + 1);
    let refusal = h.publish_batch_plan(plan, &capability).unwrap_err();
    assert_eq!(refusal.code, "FA-REF-034", "{refusal}");
    assert!(h.db.vertex(expected.vid).unwrap().is_none());
    assert_eq!(h.db.frontier().unwrap(), written);
}

// ---------------------------------------------------------------------------
// Drafts (plan §15.2, bead fa-s7x)
// ---------------------------------------------------------------------------

#[test]
fn ordered_draft_plans_allow_later_members_to_settle_earlier_members() {
    let mut h = harness();
    let agent = h.agent_capability();
    h.open_draft(agent.clone(), "invoice-and-receipt").unwrap();
    let mut invoice = h.invoice(1_000, b"draft-invoice");
    invoice.principal_ref = AGENT;
    let invoice_vid = fa_model::entry_vid(
        h.book.book_id,
        &AGENT.0.to_le_bytes(),
        &invoice.idempotency_key,
    );
    let planned = h
        .plan_draft(agent.clone(), "invoice-and-receipt", invoice)
        .unwrap();
    let invoice = EntryRef {
        vid: invoice_vid,
        entry_digest: planned.plan.unwrap().members()[0].entry.entry_digest,
    };
    let mut receipt = h.receipt(600, vec![settle(invoice, 0, h.usd, 600)], b"draft-receipt");
    receipt.principal_ref = AGENT;
    let planned = h.plan_draft(agent, "invoice-and-receipt", receipt).unwrap();
    assert_eq!(planned.plan.unwrap().members().len(), 2);
    assert!(h.db.vertex(invoice.vid).unwrap().is_none());
    let basis = h.db.frontier().unwrap();
    let promoted = h
        .promote(h.approver_capability(), "invoice-and-receipt")
        .unwrap();
    assert_eq!(promoted.recorded_at, fgdb_types::CommitSeq(basis.0 + 1));
    assert_eq!(promoted.entries.len(), 2);
    assert_eq!(promoted.entries[0], invoice);
    assert_eq!(h.applied_to(invoice.vid, 0), 600);
    for member in promoted.entries {
        let (entry, recorded_at) = read_entry(&h.db, member.vid).unwrap().unwrap();
        assert_eq!(recorded_at, promoted.recorded_at);
        assert_eq!(entry.proposal.principal_ref, AGENT);
    }
}

/// fa-s7x: an Agent opens a draft and plans two intents into it; each is
/// rehearsed under every posting law and journaled, and nothing reaches
/// trunk. The Agent cannot promote its own work; a Human holding `approve`
/// does, and both entries commit in one commit with the Agent as their
/// principal, exactly as the sealed intents state them. A retry is the
/// recorded promotion, and the promoted draft takes no further records.
#[test]
fn an_agent_drafts_and_a_human_promotes_the_intents_to_trunk_in_one_commit() {
    let mut h = harness();
    let agent = h.agent_capability();
    let opened = h
        .open_draft(agent.clone(), "close-03")
        .expect("an Agent opens its draft");
    assert!(!opened.already_recorded);
    let again = h
        .open_draft(agent.clone(), "close-03")
        .expect("the identical retry");
    assert!(again.already_recorded);
    assert_eq!(again.control_entry, opened.control_entry);

    let first = h.agent_rent(12_345, b"draft-rent-1");
    let second = h.agent_rent(500, b"draft-rent-2");
    let planned = h
        .plan_draft(agent.clone(), "close-03", first.clone())
        .expect("the first intent is rehearsed and journaled");
    let plan = planned.plan.expect("a fresh Plan carries its rehearsal");
    assert_eq!(plan.principal(), AGENT);
    h.plan_draft(agent.clone(), "close-03", second.clone())
        .expect("the second intent");
    let retry = h
        .plan_draft(agent.clone(), "close-03", first.clone())
        .expect("the identical Plan is its recorded outcome");
    assert!(retry.recorded.already_recorded && retry.plan.is_none());
    let mut changed = first.clone();
    changed.legs = h.rent_legs(99);
    changed.unit_totals = EntryPayload::fold_unit_totals(&changed.legs).unwrap();
    let r = h
        .plan_draft(agent.clone(), "close-03", changed)
        .unwrap_err();
    assert_eq!(
        r.code, "FA-REF-032",
        "another intent under a planned key: {r}"
    );

    let first_ref = h.member_ref(&first);
    let second_ref = h.member_ref(&second);
    for r in [&first_ref, &second_ref] {
        assert!(
            read_entry(&h.db, r.vid).unwrap().is_none(),
            "a planned intent is not a trunk entry"
        );
    }
    let view = h.draft("close-03");
    eprintln!(
        "draft close-03: {:032x} state {} intents {}",
        view.vid.0,
        view.state.name(),
        view.intents.len()
    );
    assert_eq!(view.state, DraftState::Open);
    assert_eq!(view.body.owner, AGENT);
    assert_eq!(
        view.intents
            .iter()
            .map(|i| i.intent.proposal().idempotency_key.clone())
            .collect::<Vec<_>>(),
        vec![b"draft-rent-1".to_vec(), b"draft-rent-2".to_vec()],
        "planning order"
    );
    assert!(view.intents.iter().all(|i| i.capability == agent));

    // Agent trunk admission precedes the approve-capability check; an
    // independent Human performs the promotion below.
    let r = h.promote(agent.clone(), "close-03").unwrap_err();
    assert_eq!(
        (r.code, r.exit),
        (fa_policy::denial::code::AGENT_TRUNK, exit::SAFETY),
        "{r}"
    );
    let before = h.db.frontier().unwrap();
    let promoted = h
        .promote(h.approver_capability(), "close-03")
        .expect("a Human holding approve promotes");
    eprintln!(
        "promoted: outcome {:032x} at {} entries {:?}",
        promoted.outcome.0,
        promoted.recorded_at.0,
        promoted.entries.iter().map(|e| e.vid.0).collect::<Vec<_>>()
    );
    assert!(!promoted.already_recorded);
    assert_eq!(promoted.recorded_at.0, before.0 + 1, "one commit");
    assert_eq!(promoted.entries, vec![first_ref, second_ref]);
    assert_eq!(promoted.periods, vec![h.march.clone(), h.march.clone()]);
    for r in &promoted.entries {
        let (entry, at) = read_entry(&h.db, r.vid).unwrap().expect("promoted");
        assert_eq!(at, promoted.recorded_at);
        assert_eq!(
            entry.proposal.principal_ref, AGENT,
            "the planner stays the principal"
        );
    }
    let view = h.draft("close-03");
    assert_eq!(view.state, DraftState::Promoted);
    let closure = view.closed.expect("the Promote record");
    assert_eq!(closure.by, APPROVER);
    assert_eq!(
        closure.promoted,
        Some((promoted.outcome, promoted.entries.clone()))
    );

    let retry = h
        .promote(h.approver_capability(), "close-03")
        .expect("the recorded promotion");
    assert!(retry.already_recorded);
    assert_eq!(retry.entries, promoted.entries);
    let r = h
        .plan_draft(agent.clone(), "close-03", h.agent_rent(1, b"late"))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-158", exit::REFUSAL), "{r}");
    let r = h.discard(agent, "close-03").unwrap_err();
    assert_eq!(r.code, "FA-REF-158", "{r}");
}

// Native mechanical YearEndClose (§7.5). These exercise the ordinary
// posting/plan/approval paths against real MemVfs transactions.
#[test]
fn year_end_close_preserves_offsetting_funds_untagged_balances_and_incremental_delta() {
    let (mut h, equity) = year_end_close_fixture();
    let first = year_end_close_add_fund(&mut h, "F1");
    let second = year_end_close_add_fund(&mut h, "F2");
    year_end_close_fund_activity(&mut h, Some(first), Side::Debit, 500, b"fund-one");
    year_end_close_fund_activity(&mut h, Some(second), Side::Credit, 500, b"fund-two");
    year_end_close_fund_activity(&mut h, None, Side::Debit, 100, b"fund-untagged");
    year_end_close_close_fund(&mut h, "F1");
    let prepared = year_end_close_prepare(&h);
    assert_eq!(prepared.legs().len(), 6, "opposing funds cannot cancel");
    let balances: std::collections::BTreeMap<_, _> = prepared
        .residuals()
        .iter()
        .map(|row| (row.fund, (row.net, row.base_net)))
        .collect();
    assert_eq!(balances.get(&Some(first)), Some(&(500, 500)));
    assert_eq!(balances.get(&Some(second)), Some(&(-500, -500)));
    assert_eq!(balances.get(&None), Some(&(100, 100)));
    let proposal = year_end_close_proposal(&h, &prepared, b"fund-first-close");
    let basis = fa_model::YearEndCloseBasis::decode(&proposal.extensions[0].1).unwrap();
    assert_eq!(
        basis.version,
        fa_model::closing::YEAR_END_CLOSE_FUND_VERSION
    );
    assert!(
        proposal
            .base_totals
            .as_ref()
            .unwrap()
            .rate_doc_oids
            .is_empty()
    );
    for pair in proposal.legs.as_chunks::<2>().0 {
        assert_eq!(pair[0].dimension_set, pair[1].dimension_set);
        assert_eq!(pair[0].account_ref, h.rent);
        assert_eq!(pair[1].account_ref, equity);
        assert_eq!(pair[0].base_amount, Some(pair[0].amount));
    }
    let closed = h
        .post(h.request(proposal, &["read", "post", "close"]))
        .unwrap();
    assert!(year_end_close_verify(&h, None).is_green());
    assert!(!year_end_close_verify(&h, None).needs_reclose);
    assert!(year_end_close_prepare(&h).is_noop());

    // The original effective-date window remains usable for a backdated
    // source; the law-generated close preserves the now-closed fund value.
    year_end_close_fund_activity(&mut h, Some(first), Side::Debit, 250, b"fund-late");
    assert!(!year_end_close_verify(&h, Some(closed.recorded_at())).needs_reclose);
    let delta = year_end_close_prepare(&h);
    assert_eq!(delta.legs().len(), 2);
    assert_eq!(delta.legs()[0].amount.mantissa, 250);
    assert_eq!(delta.legs()[0].dimension_set, vec![(7, first)]);
    h.post(h.request(
        year_end_close_proposal(&h, &delta, b"fund-reclose"),
        &["read", "post", "close"],
    ))
    .unwrap();
    assert!(year_end_close_prepare(&h).is_noop());
    assert!(year_end_close_verify(&h, None).is_green());
}

#[test]
fn year_end_close_fund_identity_and_control_history_are_revalidated_before_posting() {
    let (mut h, _) = year_end_close_fixture();
    let first = year_end_close_add_fund(&mut h, "F1");
    let second = year_end_close_add_fund(&mut h, "F2");
    year_end_close_fund_activity(&mut h, Some(first), Side::Debit, 500, b"fund-forgery");
    let prepared = year_end_close_prepare(&h);
    let original = year_end_close_proposal(&h, &prepared, b"fund-reviewed");
    let before = h.db.frontier().unwrap();
    for replacement in [None, Some(second)] {
        let mut forged = original.clone();
        for leg in &mut forged.legs {
            leg.dimension_set = replacement.into_iter().map(|fund| (7, fund)).collect();
        }
        forged.validate().unwrap();
        let refusal = h
            .post(h.request(forged, &["read", "post", "close"]))
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    year_end_close_close_fund(&mut h, "F1");
    let refreshed = year_end_close_prepare(&h);
    assert_eq!(refreshed.legs(), prepared.legs());
    assert_ne!(refreshed.source_digest(), prepared.source_digest());
    let before = h.db.frontier().unwrap();
    let refusal = h
        .post(h.request(original, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);
    h.post(h.request(
        year_end_close_proposal(&h, &refreshed, b"fund-refreshed"),
        &["read", "post", "close"],
    ))
    .unwrap();
}

#[test]
fn year_end_close_same_net_new_sources_invalidate_a_review() {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"basis-income"), &["post"]))
        .unwrap();
    let original = year_end_close_prepare(&h);
    let reviewed = year_end_close_proposal(&h, &original, b"reviewed-close");
    let extra = h
        .post(h.request(h.invoice(123, b"same-net-extra"), &["post"]))
        .unwrap();
    h.post(h.request(
        h.reversal_of_entry(extra.entry_ref(), b"same-net-reversal"),
        &["post"],
    ))
    .unwrap();
    let after = year_end_close_prepare(&h);
    assert_eq!(original.legs(), after.legs(), "the net money is unchanged");
    assert_ne!(
        original.source_digest(),
        after.source_digest(),
        "the source set changed"
    );
    let head = h.db.frontier().unwrap();
    let refused = h
        .post_plan(h.request(reviewed, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn aggregate_plan_invalidated_by_intervening_metadata_without_rebasing() {
    let (mut h, equity) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"aggregate-plan-income"), &["post"]))
        .unwrap();
    let calculation = year_end_close_prepare(&h);
    let proposal = year_end_close_proposal(&h, &calculation, b"aggregate-exact-prefix");
    let capability = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    let plan = h
        .post_plan(h.request(proposal.clone(), &["read", "post", "close"]))
        .unwrap();
    let basis = plan.certificate().snapshot_seq;
    let entry = entry_vid(
        h.book.book_id,
        &PRINCIPAL.0.to_le_bytes(),
        b"aggregate-exact-prefix",
    );

    // The same planted pure Certificate metadata as the point-only plan's
    // positive control. It changes no accounting source or point witness.
    let mut metadata = fgdb::WriteBatch::new(relation::IN_BOOK);
    metadata.create_vertex(
        VId(0xDEAD_BEEF_CAFE_0010),
        vec![fa_model::symbols::label::CERTIFICATE],
        vec![(
            property::FA_DIGEST,
            CanonicalScalar::bytes(vec![0xAC; 32]).unwrap(),
        )],
    );
    h.write_raw(metadata);
    let before = h.db.frontier().unwrap();
    assert_eq!(before.0, basis.0 + 1);
    let refusal = h.publish_plan(plan, &capability).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert!(refusal.message.contains(&basis.0.to_string()));
    assert!(refusal.message.contains(&before.0.to_string()));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(read_entry(&h.db, entry).unwrap().is_none());
    assert_eq!(year_end_close_net(&h, h.revenue, before), -20_000);

    // A fresh committing basis can reuse the unchanged, fully revalidated
    // economic proposal. The stale artifact itself is never rebased.
    let fresh = h
        .post_plan(h.request(proposal, &["read", "post", "close"]))
        .unwrap();
    assert_eq!(fresh.certificate().snapshot_seq, before);
    let posted = h.publish_plan(fresh.clone(), &capability).unwrap();
    assert!(matches!(posted, Posted::Committed { .. }));
    assert_eq!(posted.recorded_at().0, before.0 + 1);
    assert_eq!(year_end_close_net(&h, h.revenue, posted.recorded_at()), 0);
    assert_eq!(
        year_end_close_net(&h, equity, posted.recorded_at()),
        -20_000
    );

    h.post(h.request(h.invoice(100, b"after-aggregate-plan"), &["post"]))
        .unwrap();
    let retry_head = h.db.frontier().unwrap();
    let retry = h.publish_plan(fresh, &capability).unwrap();
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), posted.entry_ref());
    assert_eq!(retry.recorded_at(), posted.recorded_at());
    assert_eq!(h.db.frontier().unwrap(), retry_head);
}

#[test]
fn raw_case_disclosure_requires_comparisons_and_the_exact_post_witness() {
    let mut h = harness();
    let ctx = h.ctx();
    let request = CaseRequest {
        capability: Capability::embedded(PRINCIPAL, &["restate", "read"]).unwrap(),
        effective_date: h.day(),
        description: h
            .proposal(Vec::new(), b"disclosure-test", EntryClass::CASE_CONTROL)
            .description,
        idempotency_key: b"raw-disclosure".to_vec(),
    };
    let opened = h
        .runtime
        .block_on(open_case(
            &mut h.db,
            &ctx,
            &h.book,
            CaseBody {
                book_id: h.book.book_id,
                ordinal: 0,
                kind: CaseKind::Revision,
                periods: vec![h.march.clone()],
                narrative: None,
                determination: None,
            },
            request.clone(),
        ))
        .unwrap()
        .unwrap();

    // Deliberately plant an adversarial Posted mirror and a syntactically
    // complete Post control. This is NOT a valid accounting lifecycle or a
    // producer success fixture. Even that mirror must not bypass the raw
    // journal API's independently checked disclosure evidence.
    let mut proposal = h.proposal(Vec::new(), b"planted-post", EntryClass::CASE_CONTROL);
    proposal.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
    proposal.evidence.clear();
    proposal.origin = EntryOrigin::Control {
        control_kind: fa_model::ControlKind::CASE_TRANSITION,
        spec_body_digest: [7; 32],
    };
    proposal.control = Some(ControlPayload::LifecycleTransition {
        object_ref: opened.case.vid,
        from: 4,
        to: 5,
        proof_refs: Vec::new(),
        reason_code: 0,
    });
    proposal.extensions = vec![(
        fa_model::entry::CASE_POSTED_EXTENSION,
        vec![1, 0, 0, 0, 0, 0],
    )];
    let entry = proposal.seal(Vec::new(), None).unwrap();
    let post_vid = VId(0xCA5E_0001);
    let mut planted = fgdb::WriteBatch::new(relation::IN_CASE);
    planted.set_vertex_property(
        opened.case.vid,
        property::STATE,
        Some(CanonicalScalar::Int(5)),
    );
    planted.create_vertex(
        post_vid,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    h.write_raw(planted);
    let post = DisclosurePost {
        entry: post_vid,
        recorded_at: h.db.frontier().unwrap(),
    };
    // Framing-only evidence cannot pass retention/replay. It lets this raw
    // admission test reach the missing-root and Post witnesses without making
    // any claim that an arbitrary synthetic amount is a certified statement.
    let token = |anchor: DisclosurePost, marker: u128| {
        let source = |at: u64| {
            let mut w = fa_model::Writer::new();
            w.fixed(b"fa:report-certificate:v4")
                .str("fa-fold-over-prefix")
                .str("embedded-owner")
                .str("fa:statement:v1")
                .fixed(&h.book.book_id.0)
                .fixed(&Id128::TRUNK.0)
                .u64(at)
                .u8(2)
                .bytes(b"opaque definition")
                .u32(1)
                .str(&h.march)
                .u32(0)
                .fixed(&[1; 32])
                .fixed(&[2; 32])
                .u64(1)
                .u32(7);
            for _ in 0..7 {
                w.bytes(b"opaque native proof");
            }
            w.bytes(b"opaque statement")
                .fixed(&[3; 32])
                .u8(0)
                .fixed(&[4; 32]);
            w.finish().unwrap()
        };
        let before = anchor.recorded_at.0 - 1;
        let mut output = fa_model::Writer::new();
        output
            .bytes(b"fa:statement-diff:v1")
            .fixed(&h.book.book_id.0)
            .fixed(&Id128::TRUNK.0)
            .u64(before)
            .u64(anchor.recorded_at.0);
        let mut outer = fa_model::Writer::new();
        outer
            .bytes(b"fa:statement-diff-certificate:v1")
            .u128(marker)
            .fixed(&[5; 32])
            .bytes(&source(before))
            .bytes(&source(anchor.recorded_at.0))
            .bytes(&output.finish().unwrap());
        let mut bytes = outer.finish().unwrap();
        let digest = fa_model::domain_digest(b"fa:statement-diff-certificate-digest:v1", &[&bytes]);
        bytes.extend_from_slice(&digest);
        validate_disclosure_comparison(h.book.book_id, anchor, digest, &bytes).unwrap()
    };
    let wrong_sequence = DisclosurePost {
        recorded_at: fgdb_types::CommitSeq(post.recorded_at.0 + 1),
        ..post
    };
    let wrong_entry = DisclosurePost {
        entry: opened.control_entry,
        ..post
    };
    for (anchor, comparisons, contains) in [
        (post, Vec::new(), "nonempty"),
        (post, vec![token(post, 1)], "not retained"),
        (
            wrong_sequence,
            vec![token(wrong_sequence, 1)],
            "does not belong",
        ),
        (wrong_entry, vec![token(wrong_entry, 1)], "does not belong"),
        (post, vec![token(wrong_entry, 1)], "another book or Post"),
        (
            post,
            (0..fa_journal::case::MAX_DISCLOSURE_COMPARISONS)
                .map(|index| token(post, index as u128))
                .collect(),
            "not retained",
        ),
    ] {
        let head = h.db.frontier().unwrap();
        let refusal = h
            .runtime
            .block_on(disclose_case(
                &mut h.db,
                &ctx,
                &h.book,
                1,
                Oid([8; 32]),
                anchor,
                &comparisons,
                request.clone(),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-203", exit::REFUSAL),
            "{refusal:?}"
        );
        assert!(refusal.message.contains(contains), "{refusal:?}");
        assert_eq!(h.db.frontier().unwrap(), head);
    }
}

#[test]
fn year_end_close_closed_reclose_survives_review_then_exact_approval() {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"closed-income"), &["post"]))
        .unwrap();
    let initial = year_end_close_prepare(&h);
    h.post(h.request(
        year_end_close_proposal(&h, &initial, b"open-initial-close"),
        &["read", "post", "close"],
    ))
    .unwrap();
    h.transition(
        "FY2026-CLOSE",
        PeriodTransition::SoftClose,
        b"soft-close-closing",
    )
    .unwrap();
    h.transition("FY2026-CLOSE", PeriodTransition::Close, b"close-closing")
        .unwrap();
    h.post(h.request(h.invoice(777, b"closed-late-income"), &["post"]))
        .unwrap();
    let prepared = year_end_close_prepare(&h);
    let proposal = year_end_close_proposal(&h, &prepared, b"approved-reclose");
    let mut request = h.request(proposal, &["read", "post", "close", "post_closed"]);
    let before = h.db.frontier().unwrap();
    assert!(
        h.post_plan(request.clone()).is_err(),
        "Closed reclose requires an approval"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    let approval = h.approve_transition(request.proposal.proposal_digest().unwrap());
    request.approvals = vec![approval];
    assert!(h.db.frontier().unwrap() > prepared.known_at());
    let capability = request.capability.clone();
    let plan = h
        .post_plan(request)
        .expect("approval metadata preserves the reviewed source");
    h.publish_plan(plan, &capability).unwrap();
    let verified = year_end_close_verify(&h, None);
    assert!(verified.is_green());
    assert!(!verified.needs_reclose);
}

#[test]
fn year_end_close_requires_current_whole_book_authority_and_complete_routes() {
    let (mut h, equity) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"unrouted-income"), &["post"]))
        .unwrap();
    let request = fa_journal::closing::YearEndCloseRequest {
        fiscal_year: 2026,
        closing_period: "FY2026-CLOSE".into(),
    };
    let head = h.db.frontier().unwrap();
    for cap in [
        Capability::embedded(PRINCIPAL, &["post", "close"]).unwrap(),
        Capability::embedded(PRINCIPAL, &["read", "post", "close"])
            .unwrap()
            .for_periods(&["FY2026-CLOSE"])
            .unwrap(),
    ] {
        assert!(
            fa_journal::closing::prepare_year_end_close(&h.db, &h.ctx(), &h.book, &cap, &request,)
                .unwrap()
                .is_err()
        );
        assert_eq!(h.db.frontier().unwrap(), head);
    }
    let routes = [(h.rent, equity)].into();
    year_end_close_routes(&mut h, routes, b"incomplete-close-routes");
    let head = h.db.frontier().unwrap();
    let cap = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    let refused =
        fa_journal::closing::prepare_year_end_close(&h.db, &h.ctx(), &h.book, &cap, &request)
            .unwrap()
            .unwrap_err();
    assert!(refused.message.contains("no reviewed closing destination"));
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn year_end_close_explicit_pin_observes_history_but_never_restores_revoked_authority() {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"pinned-close-income"), &["post"]))
        .unwrap();
    let calculation = year_end_close_prepare(&h);
    let first = h
        .post(h.request(
            year_end_close_proposal(&h, &calculation, b"pinned-close"),
            &["read", "post", "close"],
        ))
        .unwrap();
    let pin = first.recorded_at();
    let capability = Capability::embedded(PRINCIPAL, &["read"])
        .unwrap()
        .known_at_most(pin)
        .on_branch(Id128::TRUNK)
        .unwrap();
    let historical = fa_journal::closing::verify_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &capability,
        2026,
        Some(pin),
    )
    .unwrap()
    .unwrap();
    assert_eq!(historical.known_at, pin);
    assert!(historical.is_green());
    assert!(!historical.needs_reclose);
    assert!(
        historical
            .residuals
            .iter()
            .all(|residual| residual.net == 0)
    );

    // An implicit HEAD read remains forbidden even while HEAD equals the
    // token's pin; selecting that same prefix explicitly is a separate act.
    assert_eq!(h.db.frontier().unwrap(), pin);
    let implicit = fa_journal::closing::verify_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &capability,
        2026,
        None,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!((implicit.code, implicit.exit), ("FA-REF-011", exit::SAFETY));
    assert!(implicit.message.contains("known_at"));

    h.post(h.request(h.invoice(777, b"after-pinned-close"), &["post"]))
        .unwrap();
    let head = h.db.frontier().unwrap();
    assert!(head > pin);
    assert!(year_end_close_verify(&h, None).needs_reclose);
    let retained = fa_journal::closing::verify_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &capability,
        2026,
        Some(pin),
    )
    .unwrap()
    .unwrap();
    assert_eq!(retained, historical, "later activity is outside the pin");
    for at in [Some(head), None] {
        let refusal = fa_journal::closing::verify_year_end_close(
            &h.db,
            &h.ctx(),
            &h.book,
            &capability,
            2026,
            at,
        )
        .unwrap()
        .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", exit::SAFETY));
        assert!(refusal.message.contains("known_at"));
    }
    assert_eq!(h.db.frontier().unwrap(), head, "verification never writes");

    // Revocation is checked at today's frontier, not at the selected
    // historical prefix, including before any later scope denial.
    h.revoke(&capability, 89);
    let revoked_at = h.db.frontier().unwrap();
    for at in [Some(pin), Some(head), None] {
        let refusal = fa_journal::closing::verify_year_end_close(
            &h.db,
            &h.ctx(),
            &h.book,
            &capability,
            2026,
            at,
        )
        .unwrap()
        .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", exit::SAFETY));
    }
    assert_eq!(h.db.frontier().unwrap(), revoked_at);
}

#[test]
fn year_end_close_retired_zero_accounts_keep_source_and_lifecycle_dependencies() {
    let (mut h, equity) = year_end_close_fixture();
    let expense = h
        .post(h.request(
            h.proposal(h.rent_legs(500), b"retired-expense", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap();
    h.post(h.request(
        h.reversal_of_entry(expense.entry_ref(), b"retired-expense-reversal"),
        &["post"],
    ))
    .unwrap();
    h.post(h.request(h.invoice(13_000, b"retired-year-income"), &["post"]))
        .unwrap();
    let before_retirement = year_end_close_prepare(&h);
    let prior_review = year_end_close_proposal(&h, &before_retirement, b"pre-retirement-review");
    year_end_close_retire_rent(&mut h);
    let mapped = year_end_close_prepare(&h);
    assert_eq!(mapped.legs(), before_retirement.legs());
    assert_ne!(mapped.source_digest(), before_retirement.source_digest());
    assert!(
        mapped
            .residuals()
            .iter()
            .any(|row| row.account == h.rent && row.net == 0)
    );
    assert!(mapped.legs().iter().all(|leg| leg.account_ref != h.rent));
    let head = h.db.frontier().unwrap();
    let refusal = h
        .post_plan(h.request(prior_review, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), head);

    // A revised complete map may omit the retired zero account. Its old
    // contributions still participate, and its lifecycle remains a dependency.
    let routes = [(h.revenue, equity)].into();
    year_end_close_routes(&mut h, routes, b"active-year-close-routes");
    let unmapped = year_end_close_prepare(&h);
    assert_eq!(unmapped.legs(), mapped.legs());
    assert_eq!(year_end_close_net(&h, h.rent, h.db.frontier().unwrap()), 0);
    let reviewed = year_end_close_proposal(&h, &unmapped, b"unrouted-zero-review");

    // Promotion is a native schema effect, not a test-only row mutation.
    // The nominal source stays zero and the map and monetary legs stay fixed.
    let ctx = h.ctx();
    let promoted_on = DateDay::from_ymd(2026, 4, 1).unwrap();
    let description = h.statement("Promote the retired zero account", 91);
    let capability = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    h.runtime
        .block_on(fa_journal::promote_to_summary(
            &mut h.db,
            &ctx,
            &h.book,
            "6000",
            promoted_on,
            PRINCIPAL,
            promoted_on,
            b"promote-retired-year-close-rent",
            description,
            &capability,
        ))
        .unwrap()
        .unwrap();
    let promoted = year_end_close_prepare(&h);
    assert_eq!(promoted.legs(), unmapped.legs());
    assert_eq!(promoted.routes_digest(), unmapped.routes_digest());
    assert_ne!(promoted.source_digest(), unmapped.source_digest());
    let head = h.db.frontier().unwrap();
    let refusal = h
        .post_plan(h.request(reviewed, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), head);

    let posted = h
        .post(h.request(
            year_end_close_proposal(&h, &promoted, b"retired-zero-year-close"),
            &["read", "post", "close"],
        ))
        .unwrap();
    assert_eq!(year_end_close_net(&h, h.rent, posted.recorded_at()), 0);
    assert_eq!(year_end_close_net(&h, h.revenue, posted.recorded_at()), 0);
    assert_eq!(
        year_end_close_net(&h, equity, posted.recorded_at()),
        -13_000
    );
    let verified = year_end_close_verify(&h, None);
    assert!(verified.is_green());
    assert!(!verified.needs_reclose);
}

#[test]
fn year_end_close_empties_a_retired_account_that_a_late_entry_refilled() {
    let (mut h, equity) = year_end_close_fixture();
    let expense = h
        .post(h.request(
            h.proposal(h.rent_legs(500), b"inactive-expense", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap();
    h.post(h.request(
        h.reversal_of_entry(expense.entry_ref(), b"inactive-expense-reversal"),
        &["post"],
    ))
    .unwrap();
    h.post(h.request(h.invoice(1_000, b"inactive-year-income"), &["post"]))
        .unwrap();
    year_end_close_retire_rent(&mut h);
    let zero = year_end_close_prepare(&h);
    let reviewed = year_end_close_proposal(&h, &zero, b"inactive-zero-review");

    // The late-recorded expense is still effective inside [opened, closed),
    // so the native posting law admits it. The December Closing leg lies
    // outside, and is the one leg that still reaches the account (fa-lgtf).
    h.post(h.request(
        h.proposal(
            h.rent_legs(1),
            b"late-retired-expense",
            EntryClass::ORIGINAL,
        ),
        &["post"],
    ))
    .unwrap();
    let request = fa_journal::closing::YearEndCloseRequest {
        fiscal_year: 2026,
        closing_period: "FY2026-CLOSE".into(),
    };
    let capability = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    // The account was empty in the review, and needed no route then. Now it
    // needs one, and the refusal names it.
    let routes = [(h.revenue, equity)].into();
    year_end_close_routes(&mut h, routes, b"omit-nonzero-inactive-route");
    let head = h.db.frontier().unwrap();
    let refusal = fa_journal::closing::prepare_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &capability,
        &request,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-102", exit::REFUSAL));
    assert!(
        refusal
            .message
            .contains("no reviewed closing destination: 6000"),
        "{refusal}"
    );
    assert!(refusal.fix.contains(" --route 6000:3000"), "{refusal}");
    assert_eq!(year_end_close_net(&h, h.rent, head), 1);
    assert_eq!(h.db.frontier().unwrap(), head);

    let routes = [(h.rent, equity), (h.revenue, equity)].into();
    year_end_close_routes(&mut h, routes, b"route-the-retired-account");
    let head = h.db.frontier().unwrap();
    let stale = h
        .post_plan(h.request(reviewed, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((stale.code, stale.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), head);
    let prepared = year_end_close_prepare(&h);
    let closed = h
        .post(h.request(
            year_end_close_proposal(&h, &prepared, b"refilled-account-close"),
            &["read", "post", "close"],
        ))
        .expect("the year closes")
        .recorded_at();
    assert_eq!(year_end_close_net(&h, h.rent, closed), 0);
    assert_eq!(year_end_close_net(&h, h.revenue, closed), 0);
    assert_eq!(year_end_close_net(&h, equity, closed), -999);
    let verified = year_end_close_verify(&h, None);
    assert!(verified.is_green());
    assert!(!verified.needs_reclose);
}

/// fa-xvba (plan §8.2 `Reclassifies`): a Reclassification moves a positive
/// part of its target's legs to another account and cites the target; each
/// move is bounded by what the target's earlier live reclassifications left,
/// and a reversed reclassification gives its amount back. A move beyond what
/// remains, a move to no other account, a reversed target and a missing
/// reason are refused before anything is written.
#[test]
fn reclassification_partial_negation_balances() {
    let mut h = harness();
    let posted = h
        .post(h.request(
            h.proposal(h.rent_legs(1_000), b"rent", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("the original posts");
    let (target, _) = committed(&posted).expect("committed");
    let reclass = |h: &Harness, cents: i128, key: &[u8], from: VId, to: VId| {
        let legs = vec![
            LegPayload::simple(Side::Credit, from, Amount::new(h.usd, cents)),
            LegPayload::simple(Side::Debit, to, Amount::new(h.usd, cents)),
        ];
        let mut p = h.proposal(legs, key, EntryClass::RECLASSIFICATION);
        p.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reclassifies,
            reason_code: 1,
        }];
        p
    };
    let (rent, receivable) = (h.rent, h.receivable);

    // 300 of the rent leg's 1000 moves to receivable, citing the rent entry.
    let first = h
        .post(h.request(reclass(&h, 300, b"rc-300", rent, receivable), &["post"]))
        .expect("a partial move is admitted");
    let (first_ref, _) = committed(&first).expect("committed");
    let lineage = fa_journal::post::superseded_by(&h.db, &h.book, target.vid).unwrap();
    assert_eq!(lineage.len(), 1, "{lineage:?}");
    assert_eq!(lineage[0].kind, SupersessionKind::Reclassifies);
    assert_eq!(lineage[0].target.vid, first_ref.vid);

    // 800 more exceeds the 700 the first move left; nothing is written.
    let r = h
        .post(h.request(reclass(&h, 800, b"rc-800", rent, receivable), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-185", exit::REFUSAL), "{r}");
    assert!(r.message.contains("exceeds"), "{r}");
    assert!(r.fix.contains("fa reclass"), "{r}");
    // Moving rent to rent moves it to no other account.
    let r = h
        .post(h.request(reclass(&h, 100, b"rc-self", rent, rent), &["post"]))
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-185", "{r}");
    // A reclassification names a registered reason.
    let mut unreasoned = reclass(&h, 100, b"rc-no-reason", rent, receivable);
    unreasoned.supersession[0].reason_code = 0;
    let r = h.post(h.request(unreasoned, &["post"])).unwrap_err();
    assert_eq!(r.code, "FA-REF-054", "{r}");

    // The remaining 700 moves; then nothing is left to move.
    h.post(h.request(reclass(&h, 700, b"rc-700", rent, receivable), &["post"]))
        .expect("what remains moves");
    let r = h
        .post(h.request(reclass(&h, 1, b"rc-1", rent, receivable), &["post"]))
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-185", "{r}");

    // Reversing the first reclassification gives its 300 back.
    let mut undo = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, rent, Amount::new(h.usd, 300)),
            LegPayload::simple(Side::Credit, receivable, Amount::new(h.usd, 300)),
        ],
        b"undo-rc-300",
        EntryClass::REVERSAL,
    );
    undo.supersession = vec![Supersession {
        target: first_ref,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    h.post(h.request(undo, &["post"]))
        .expect("a reclassification is reversible");
    h.post(h.request(reclass(&h, 300, b"rc-again", rent, receivable), &["post"]))
        .expect("the reversed move's amount is available again");

    // A reversed target leaves nothing to reclassify.
    let other = h
        .post(h.request(
            h.proposal(h.rent_legs(50), b"rent-2", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("another original");
    let (other_ref, _) = committed(&other).expect("committed");
    h.post(h.request(h.reversal_of(other_ref, 50, b"rev-2"), &["post"]))
        .expect("reversed");
    let mut late = reclass(&h, 10, b"rc-reversed", rent, receivable);
    late.supersession[0].target = other_ref;
    let r = h.post(h.request(late, &["post"])).unwrap_err();
    assert_eq!(r.code, "FA-REF-185", "{r}");
    assert!(r.message.contains("reversed"), "{r}");

    // Reclassifying a Reclassification whose base Original was later reversed is
    // refused by unreversed-ancestry validation, while reversing the dangling
    // Reclassification itself still succeeds.
    let chain_orig = h
        .post(h.request(
            h.proposal(h.rent_legs(80), b"rent-chain", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("chain original");
    let (chain_orig_ref, _) = committed(&chain_orig).expect("committed");
    let mut chain_rc1 = reclass(&h, 30, b"rc-chain-1", rent, receivable);
    chain_rc1.supersession[0].target = chain_orig_ref;
    let chain_rc1_out = h
        .post(h.request(chain_rc1, &["post"]))
        .expect("first reclass on chain original");
    let (chain_rc1_ref, _) = committed(&chain_rc1_out).expect("committed");
    h.post(h.request(
        h.reversal_of(chain_orig_ref, 80, b"rev-chain-orig"),
        &["post"],
    ))
    .expect("reverse chain original");
    let mut chain_rc2 = reclass(&h, 10, b"rc-chain-2", receivable, rent);
    chain_rc2.supersession[0].target = chain_rc1_ref;
    let r_anc = h.post(h.request(chain_rc2, &["post"])).unwrap_err();
    assert_eq!(r_anc.code, "FA-REF-185", "{r_anc}");
    assert!(r_anc.message.contains("ancestor"), "{r_anc}");
    let mut rev_dangling = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, rent, Amount::new(h.usd, 30)),
            LegPayload::simple(Side::Credit, receivable, Amount::new(h.usd, 30)),
        ],
        b"rev-dangling-rc1",
        EntryClass::REVERSAL,
    );
    rev_dangling.supersession = vec![Supersession {
        target: chain_rc1_ref,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    h.post(h.request(rev_dangling, &["post"]))
        .expect("reversing the dangling reclassification itself remains admissible");
}
