#![cfg(test)]

use super::*;
use crate::async_book::BOOK_BLOB_STORE;
use asupersync::lab::{AutoAdvanceTermination, LabConfig, LabRuntime};
use asupersync::types::CancelKind;
use fa_journal::{Capability, UnitPolicy};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, account_vid};
use fa_money::{Amount, Side};
use fa_time::{FiscalCalendar, PeriodKind};
use fgdb_sim::vfs::{FaultKind, FaultPlan, FaultVfs, Trigger};

mod class_scoped_approval;
mod replay_read_scope;
mod report_history;
mod rule_drafts;

fn maintenance_capability(principal: VId) -> Capability {
    Capability::embedded(principal, &["read", "verify", "maintain"]).unwrap()
}

/// Storage-layout verification only: tests already own the book's keys
/// and inspect its private database. Never exposed through the facade.
fn storage_record(book: &Book, oid: &Oid) -> fa_journal::DocumentRecord {
    let query = book.purposes().query();
    query.checkpoint().unwrap();
    query.with_restriction(|| {
        with_store!(&book.store, core => fa_journal::document_record(&core.db, oid)
                .unwrap().expect("stored document"))
    })
}

fn under_lab<T, Fut>(seed: u64, test: impl FnOnce(Cx) -> Fut + Send + 'static) -> T
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    lab_outcome(seed, test)
        .expect("join lab task")
        .expect("task finished")
}

fn under_cancelled_lab<Fut>(seed: u64, test: impl FnOnce(Cx) -> Fut + Send + 'static)
where
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    // The runtime gives cancellation precedence over a successful task
    // result. A cancelled join alone cannot prove that our assertions
    // ran: require the future to return after every assertion as well.
    let completed = Arc::new(AtomicBool::new(false));
    let completion = completed.clone();
    let outcome = lab_outcome(seed, move |root| async move {
        test(root).await;
        completion.store(true, Ordering::Release);
    });
    assert!(
        completed.load(Ordering::Acquire),
        "cancellation assertions did not finish"
    );
    assert!(
        matches!(outcome, Err(asupersync::runtime::JoinError::Cancelled(_))),
        "expected a cancelled task, got {outcome:?}"
    );
}

fn lab_outcome<T, Fut>(
    seed: u64,
    test: impl FnOnce(Cx) -> Fut + Send + 'static,
) -> Result<Option<T>, asupersync::runtime::JoinError>
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    lab_outcome_and_trace(seed, test).0
}

/// `lab_outcome`, also returning the run's trace fingerprint: the lab's
/// canonical (Foata) fingerprint of the schedule's equivalence class, so a
/// campaign counts the interleavings it actually explored.
fn lab_outcome_and_trace<T, Fut>(
    seed: u64,
    test: impl FnOnce(Cx) -> Fut + Send + 'static,
) -> (Result<Option<T>, asupersync::runtime::JoinError>, u64)
where
    Fut: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut runtime = LabRuntime::new(LabConfig::new(seed).with_auto_advance());
    let root = runtime.state.create_root_region(Budget::INFINITE);
    // Keep the task wrapper's Send proof independent of the fixture's deeply
    // nested future type. The fixture still starts inside the ambient task Cx.
    let future: std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>> =
        Box::pin(async move { test(Cx::current().expect("ambient lab context")).await });
    let (task, mut handle) = runtime
        .state
        .create_task(root, Budget::INFINITE, future)
        .expect("spawn lab task");
    runtime
        .scheduler
        .lock()
        .schedule(task, Budget::INFINITE.priority);
    let advanced = runtime.run_with_auto_advance();
    assert!(
        matches!(advanced.termination, AutoAdvanceTermination::Quiescent),
        "lab must quiesce: {advanced:?}"
    );
    let report = runtime.report();
    assert!(report.lab_test_passed(), "lab oracles: {report:?}");
    (handle.try_join(), report.trace_fingerprint)
}

/// A bounded lifecycle smoke test of the real facade, not the full
/// fa-0fl crash-point/DPOR campaign. Every filesystem sync is delayed by
/// the lab timer, and every unfenced directory entry is lost at crash.
fn lab_lifecycle(seed: u64) -> (Fold, [u8; 32], Vec<String>) {
    under_lab(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                seed,
                latency: Trigger::Always,
                latency_micros: 7,
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
            root,
        );
        let keys = BookKeys::for_development(0x61);
        let book_id = Id128([0x61; 16]);
        let (spec, usd) = spec(book_id);
        let dir = Path::new("nested/lab-book");
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            dir,
            keys.clone(),
            spec,
            Entropy::deterministic(seed),
        )
        .await
        .expect("create under the caller's lab");
        let principal = VId(1);
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        book.install_chart(
            &cx,
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let (_, periods) = book
            .create_periods(
                &cx,
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let march = periods
            .iter()
            .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code
            .clone();
        book.transition_period(
            &cx,
            &march,
            PeriodTransition::Open,
            principal,
            1,
            b"open",
            &Capability::embedded(principal, &["close"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let inline_bound = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .max_document_bytes;
        let source = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "application/octet-stream".into(),
            grade: 3,
            retrieved_by: principal,
            bytes: vec![0x61; usize::try_from(inline_bound).unwrap() + 1],
        };
        book.add_document(&cx, &source).await.unwrap().unwrap();
        let evidence = source.evidence_ref(1);
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, 150_000),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, 150_000),
            ),
        ];
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text(&cx, "lab rent").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: b"lab-rent".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let request = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(principal, &["post"]).unwrap(),
        };
        let posted = book.post(&cx, request.clone()).await.unwrap().unwrap();
        let before = book
            .advance_registers(&cx, principal, &maintenance_capability(principal), &march)
            .await
            .unwrap()
            .unwrap()
            .fold;
        assert_eq!(before.entries, 1);
        assert_eq!(before.period, march);
        assert_eq!(before.watermark, Some(posted.recorded_at()));
        assert!(before.pending.is_empty());
        let mut expected_cells = vec![
            fa_registers::Cell {
                key: fa_registers::CellKey {
                    account: account_vid(book_id, "6000"),
                    unit_id: usd.0,
                    period: march.clone(),
                },
                debits: 150_000,
                credits: 0,
                entry_count: 1,
            },
            fa_registers::Cell {
                key: fa_registers::CellKey {
                    account: account_vid(book_id, "1000"),
                    unit_id: usd.0,
                    period: march.clone(),
                },
                debits: 0,
                credits: 150_000,
                entry_count: 1,
            },
        ];
        expected_cells.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(before.cells, expected_cells);
        assert_eq!(before, book.fold_period(&cx, &march).unwrap());
        assert!(book.verify_registers(&cx, &march).unwrap().is_green());
        assert!(
            book.trial_balance(&cx, std::slice::from_ref(&march))
                .unwrap()
                .is_balanced()
        );
        drop(book);
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        let mut book =
            AsyncBook::open_with_vfs(&cx, vfs.clone(), dir, keys, Entropy::deterministic(seed))
                .await
                .expect("reopen after losing every unfenced name");
        let (entry, _) = book
            .read_entry(&cx, posted.entry_ref().vid)
            .unwrap()
            .unwrap();
        assert_eq!(entry.entry_digest, posted.entry_ref().entry_digest);
        assert_eq!(book.fold_period(&cx, &march).unwrap(), before);
        assert!(book.verify_registers(&cx, &march).unwrap().is_green());
        let reader = Capability::embedded(principal, &["read", "privileged"]).unwrap();
        let document = book
            .read_document_for(&cx, &reader, &evidence.document_oid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(document, fa_journal::DocumentRead::Full(source.clone()));
        assert!(matches!(
            book.post(&cx, request).await.unwrap().unwrap(),
            Posted::AlreadyRecorded { .. }
        ));
        assert!(
            !book
                .advance_registers(&cx, principal, &maintenance_capability(principal), &march)
                .await
                .unwrap()
                .unwrap()
                .wrote
        );
        let source_head = book.head(&cx).unwrap();
        let scratch_path = cx
            .commit()
            .with_restriction_async(vfs.canonicalize(Path::new(".")))
            .await
            .unwrap()
            .join("scratch-store");
        let scratch_db = Database::create_with_vfs(
            &cx.commit(),
            vfs.clone(),
            scratch_path.clone(),
            BookKeys::for_development(0x63).inner,
        )
        .await
        .unwrap();
        let replay_events_start = vfs.events().len();
        let replay_reader = Capability::embedded(VId(1), &["read"]).unwrap();
        let (mut scratch, map) = book
            .replay_into(
                &cx,
                &replay_reader,
                scratch_db,
                &BookKeys::for_development(0x63),
                None,
                Entropy::deterministic(seed + 1),
            )
            .await
            .unwrap()
            .unwrap();
        let verified = book
            .verify_replay(&cx, &replay_reader, &scratch, &map)
            .unwrap()
            .unwrap();
        assert_eq!(verified.pairs_checked, map.pairs.len());
        assert_eq!(
            scratch.fold_period(&cx, &march).unwrap().cells,
            expected_cells
        );
        assert_eq!(
            scratch
                .read_document_for(&cx, &reader, &evidence.document_oid)
                .await
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(source)
        );
        assert_eq!(book.head(&cx).unwrap(), source_head);
        let events = vfs.events();
        assert!(events[replay_events_start..].iter().any(|e| {
            matches!(e.kind, FaultKind::Latency { .. }) && e.path.starts_with(&scratch_path)
        }));
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::Latency { .. })
                    && e.path.to_string_lossy().contains("store"))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::Latency { .. })
                    && e.path.to_string_lossy().contains("blobs"))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::DirentLoss { .. }))
        );
        // Staging filenames deliberately carry a process-local unique
        // counter; compare fault kinds and durable accounting outputs.
        (
            before,
            entry.entry_digest,
            events.iter().map(|e| format!("{:?}", e.kind)).collect(),
        )
    })
}

#[test]
fn async_book_runs_and_replays_under_the_callers_lab_and_fault_vfs() {
    assert_eq!(lab_lifecycle(19), lab_lifecycle(19));
}

type LabBook = AsyncBook<FaultVfs<MemVfs>>;

struct PreparedFixture {
    book: LabBook,
    vfs: FaultVfs<MemVfs>,
    request: PostRequest,
    march: String,
    april: String,
    usd: fa_money::UnitId,
}

async fn prepared_fixture(root: &Cx, seed: u64) -> PreparedFixture {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
    let vfs = FaultVfs::with_clock(
        backing,
        FaultPlan {
            seed,
            latency: Trigger::Always,
            latency_micros: 1,
            ..FaultPlan::faultless()
        },
        root.clone(),
    );
    let book_id = Id128([0x69; 16]);
    let (mut spec, usd) = spec(book_id);
    spec.time_zone_policy = Some(fa_journal::TimeZonePolicy::Utc);
    let mut book = AsyncBook::create_with_vfs(
        &cx,
        vfs.clone(),
        Path::new("./prepared-book"),
        BookKeys::for_development(0x69),
        spec,
        Entropy::deterministic(seed),
    )
    .await
    .unwrap();
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &cx,
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let (_, periods) = book
        .create_periods(
            &cx,
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let period = |date| {
        periods
            .iter()
            .find(|p| p.kind == PeriodKind::Normal && p.contains(date))
            .unwrap()
            .code
            .clone()
    };
    let march = period(day);
    let april = period(DateDay::from_ymd(2026, 4, 1).unwrap());
    book.transition_period(
        &cx,
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open-march",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let document = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"Invoice: March rent, USD 1500.00".to_vec(),
    };
    book.add_document(&cx, &document).await.unwrap().unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "6000"),
            Amount::new(usd, 150_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 150_000),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: None,
        description: book.seal_text(&cx, "prepared March rent").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"prepared-rent".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![document.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    PreparedFixture {
        book,
        vfs,
        request: PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(principal, &["post"]).unwrap(),
        },
        march,
        april,
        usd,
    }
}

#[test]
fn resident_plan_and_commit_carry_only_committed_history_and_match_cold_plans() {
    under_lab(0x6c31, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c31).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let mut suffix_rows = Vec::new();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        for index in 0..32u32 {
            let mut proposal = fixture.request.proposal.clone();
            proposal.idempotency_key = format!("resident-planned-{index:02}").into_bytes();
            for leg in &mut proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
            let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
            let before = fixture.book.db.frontier().unwrap();
            // The literal path is live in this invocation, on the same book,
            // intent and frontier. Caching must not change the portable plan.
            let cold = fa_journal::plan_post_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                intent.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            let warm = if index.is_multiple_of(2) {
                fixture
                    .book
                    .plan(&cx, intent, &capability)
                    .unwrap()
                    .unwrap()
            } else {
                fixture
                    .book
                    .plan_with_history(&cx, intent, &capability)
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                warm.canonical_bytes().unwrap(),
                cold.canonical_bytes().unwrap()
            );
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                let rows = (
                    reconciliation
                        .carried_rows()
                        .expect("reconciliation suffix"),
                    capacity.carried_rows().expect("capacity suffix"),
                );
                assert!(rows.0 > 0 && rows.1 > 0);
                suffix_rows.push(rows);
            }
            if index == 15 {
                // A warm cache does not let a reader publish a writer's plan.
                let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let refusal = fixture
                    .book
                    .commit_plan(&cx, warm.clone(), &reader)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, "FA-REF-011");
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
            }
            let posted = fixture
                .book
                .commit_plan(&cx, warm.clone(), &capability)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                posted.entry_ref().entry_digest,
                warm.prepared_entry().entry_digest
            );
            // Planning already verified this prefix. Commit must reuse that
            // exact state rather than discarding it and rescanning the book.
            assert_eq!(
                fixture
                    .book
                    .carried
                    .reconciliation()
                    .unwrap()
                    .carried_rows(),
                Some(0)
            );
            assert_eq!(
                fixture.book.carried.capacity().unwrap().carried_rows(),
                Some(0)
            );
            assert!(
                fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .admitted_from_summary()
            );
            if index == 31 {
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .commit_plan(&cx, warm, &capability)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.entry_ref(), posted.entry_ref());
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(suffix_rows.len(), 31);
        // Only 31 minor units remain after 32 exact committed additions.
        // Rehearsals must not consume capacity, and the cache must refuse
        // precisely where the live literal scan refuses the 33rd addition.
        let mut overflow = fixture.request.proposal.clone();
        overflow.idempotency_key = b"resident-planned-overflow".to_vec();
        for leg in &mut overflow.legs {
            leg.amount = Amount::new(fixture.usd, 32);
        }
        overflow.unit_totals = EntryPayload::fold_unit_totals(&overflow.legs).unwrap();
        let intent = fa_intents::PostIntent::new(overflow, Vec::new()).unwrap();
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_post_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            intent.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_with_history(&cx, intent, &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
    });
}

#[test]
fn resident_batch_plans_match_cold_history_and_preserve_atomic_capacity() {
    under_lab(0x6c32, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c32).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let template = fixture.request.proposal.clone();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        let make_batch = |key: &str, amount| {
            let members = (0..2)
                .map(|ordinal| {
                    let mut proposal = template.clone();
                    proposal.idempotency_key = format!("{key}-{ordinal}").into_bytes();
                    for leg in &mut proposal.legs {
                        leg.amount = Amount::new(fixture.usd, amount);
                    }
                    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
                    fa_intents::PostIntent::new(proposal, Vec::new()).unwrap()
                })
                .collect();
            fa_intents::PostBatch::new(key.as_bytes().to_vec(), members).unwrap()
        };
        let mut suffix_rows = Vec::new();
        for index in 0..16u32 {
            let batch = make_batch(&format!("resident-batch-{index:02}"), amount);
            let before = fixture.book.db.frontier().unwrap();
            let cold = fa_journal::plan_batch_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                batch.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            let warm = if index.is_multiple_of(2) {
                fixture
                    .book
                    .plan_batch(&cx, batch, &capability)
                    .unwrap()
                    .unwrap()
            } else {
                fixture
                    .book
                    .plan_batch_with_history(&cx, batch, &capability)
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                warm.canonical_bytes().unwrap(),
                cold.canonical_bytes().unwrap()
            );
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                // Staging both members reuses this same verified prefix;
                // capacity extends once per batch, never by book size.
                assert_eq!(reconciliation.carried_rows(), Some(0));
                let rows = capacity.carried_rows().expect("batch capacity suffix");
                assert!(rows > 0);
                suffix_rows.push(rows);
            }
            if index == 7 {
                let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let refusal = fixture
                    .book
                    .commit_batch_plan(&cx, warm.clone(), &reader)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
            }
            let posted = fixture
                .book
                .commit_batch_plan(&cx, warm.clone(), &capability)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(posted.entries.len(), 2);
            for (reference, entry) in posted.entries.iter().zip(warm.prepared_entries()) {
                assert_eq!(reference.entry_digest, entry.entry_digest);
            }
            assert_eq!(
                fixture
                    .book
                    .carried
                    .reconciliation()
                    .unwrap()
                    .carried_rows(),
                Some(0)
            );
            assert_eq!(
                fixture.book.carried.capacity().unwrap().carried_rows(),
                Some(0)
            );
            assert!(
                fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .admitted_from_summary()
            );
            if index == 15 {
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .commit_batch_plan(&cx, warm, &capability)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.entries, posted.entries);
                assert!(retry.already_recorded);
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert_eq!(suffix_rows.len(), 15);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        // Each member of 16 minor units fits the remaining 31 units by itself.
        // Together they must be refused atomically by both paths.
        let overflow = make_batch("resident-batch-overflow", 16);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_batch_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            overflow.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_batch_with_history(&cx, overflow, &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
    });
}

#[test]
fn resident_replacement_history_matches_cold_plans_and_preserves_atomic_capacity() {
    under_lab(0x6c33, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c33).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        let make_pair = |target, original: &EntryPayload, key: &str, corrected| {
            let mut reversal = original.clone();
            reversal.class = EntryClass::REVERSAL;
            reversal.idempotency_key = format!("{key}-reversal").into_bytes();
            reversal.supersession = vec![fa_model::Supersession {
                target,
                kind: fa_model::SupersessionKind::Reverses,
                reason_code: 1,
            }];
            for leg in &mut reversal.legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
            reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
            let mut replacement = original.clone();
            replacement.class = EntryClass::REPLACEMENT;
            replacement.idempotency_key = format!("{key}-replacement").into_bytes();
            replacement.supersession = vec![fa_model::Supersession {
                target,
                kind: fa_model::SupersessionKind::Replaces,
                reason_code: 1,
            }];
            for leg in &mut replacement.legs {
                leg.amount = Amount::new(fixture.usd, corrected);
            }
            replacement.unit_totals = EntryPayload::fold_unit_totals(&replacement.legs).unwrap();
            (
                fa_intents::PostIntent::new(reversal, Vec::new()).unwrap(),
                fa_intents::PostIntent::new(replacement, Vec::new()).unwrap(),
            )
        };
        let request = |intent: &fa_intents::PostIntent| PostRequest {
            proposal: intent.proposal().clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: capability.clone(),
        };
        let mut suffix_rows = Vec::new();
        let mut last = None;
        for index in 0..16u32 {
            let mut original = fixture.request.clone();
            original.proposal.idempotency_key =
                format!("resident-correction-{index:02}-original").into_bytes();
            for leg in &mut original.proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            original.proposal.unit_totals =
                EntryPayload::fold_unit_totals(&original.proposal.legs).unwrap();
            let target = fixture
                .book
                .post(&cx, original.clone())
                .await
                .unwrap()
                .unwrap()
                .entry_ref();
            let (reversal, replacement) = make_pair(
                target,
                &original.proposal,
                &format!("resident-correction-{index:02}"),
                amount.checked_add(1).unwrap(),
            );
            let before = fixture.book.db.frontier().unwrap();
            // The independent literal admission runs against this exact live
            // book and prefix; rehearsal cannot publish either member.
            let cold = fa_journal::plan_replacement_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                reversal.clone(),
                replacement.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let posted = if index < 4 {
                // No resident rehearsal prewarms these direct corrections.
                let posted = fixture
                    .book
                    .post_replacement_pair(&cx, request(&reversal), request(&replacement))
                    .await
                    .unwrap()
                    .unwrap();
                if index == 3 {
                    let after = fixture.book.db.frontier().unwrap();
                    let retry = fixture
                        .book
                        .post_replacement_pair(&cx, request(&reversal), request(&replacement))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(retry.0.entry_ref(), posted.0.entry_ref());
                    assert_eq!(retry.1.entry_ref(), posted.1.entry_ref());
                    assert_eq!(fixture.book.db.frontier().unwrap(), after);
                }
                posted
            } else {
                let warm = if index.is_multiple_of(2) {
                    fixture
                        .book
                        .plan_replacement(&cx, reversal, replacement.clone(), &capability)
                        .unwrap()
                        .unwrap()
                } else {
                    fixture
                        .book
                        .plan_replacement_with_history(
                            &cx,
                            reversal,
                            replacement.clone(),
                            &capability,
                        )
                        .await
                        .unwrap()
                        .unwrap()
                };
                assert_eq!(
                    warm.canonical_bytes().unwrap(),
                    cold.canonical_bytes().unwrap()
                );
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                let rows = fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .carried_rows()
                    .unwrap();
                assert!(rows > 0);
                suffix_rows.push(rows);
                if index == 7 {
                    let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                    let rows = fixture.book.db.vertices().unwrap();
                    let refusal = fixture
                        .book
                        .commit_replacement_plan(&cx, warm.clone(), &reader)
                        .await
                        .unwrap()
                        .unwrap_err();
                    assert_eq!(refusal.code, "FA-REF-011");
                    assert_eq!(fixture.book.db.frontier().unwrap(), before);
                    assert_eq!(fixture.book.db.vertices().unwrap(), rows);
                }
                let posted = fixture
                    .book
                    .commit_replacement_plan(&cx, warm.clone(), &capability)
                    .await
                    .unwrap()
                    .unwrap();
                if index == 15 {
                    let after = fixture.book.db.frontier().unwrap();
                    let retry = fixture
                        .book
                        .commit_replacement_plan(&cx, warm, &capability)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(retry.0.entry_ref(), posted.0.entry_ref());
                    assert_eq!(retry.1.entry_ref(), posted.1.entry_ref());
                    assert_eq!(fixture.book.db.frontier().unwrap(), after);
                }
                posted
            };
            assert_eq!(posted.0.recorded_at(), posted.1.recorded_at());
            assert_eq!(
                posted.0.entry_ref().entry_digest,
                cold.reversal().prepared_entry().entry_digest
            );
            assert_eq!(
                posted.1.entry_ref().entry_digest,
                cold.replacement().prepared_entry().entry_digest
            );
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert_eq!(reconciliation.carried_rows(), Some(0));
            assert_eq!(capacity.carried_rows(), Some(0));
            assert!(capacity.admitted_from_summary());
            last = Some((posted.1.entry_ref(), replacement.proposal().clone()));
        }
        assert_eq!(suffix_rows.len(), 12);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        // Sixteen original/replacement debits leave exactly 15 minor units.
        // The reversal fits, but its replacement of 16 must publish neither.
        let (target, original) = last.unwrap();
        let (reversal, replacement) =
            make_pair(target, &original, "resident-correction-overflow", 16);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_replacement_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            reversal.clone(),
            replacement.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_replacement_with_history(&cx, reversal.clone(), replacement.clone(), &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        let direct = fixture
            .book
            .post_replacement_pair(&cx, request(&reversal), request(&replacement))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(direct, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        // The refused keys remain free: the exact fitting correction succeeds.
        let (reversal, replacement) =
            make_pair(target, &original, "resident-correction-overflow", 15);
        let plan = fixture
            .book
            .plan_replacement_with_history(&cx, reversal, replacement, &capability)
            .await
            .unwrap()
            .unwrap();
        let posted = fixture
            .book
            .commit_replacement_plan(&cx, plan, &capability)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(posted.0.recorded_at(), posted.1.recorded_at());
        assert_eq!(fixture.book.db.frontier().unwrap().0, before.0 + 1);
    });
}

#[test]
fn resident_balancing_history_matches_cold_plans_and_current_limit_cells() {
    under_lab(0x6c34, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c34).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let capped = account_vid(context.book_id, "1100");
        fixture
            .book
            .install_chart(
                &cx,
                &[AccountSpec {
                    code: "1100".into(),
                    name: "Capped cash".into(),
                    account_type: 1,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(fixture.usd),
                    parent_code: None,
                    limit: Some(fa_journal::BalanceLimit {
                        lower: Some(0),
                        upper: Some(325),
                        scope: fa_journal::LimitScope::Lifetime,
                    }),
                }],
                capability.holder(),
                fixture.request.proposal.effective_date,
                b"resident-balancing-chart",
                &Capability::embedded(capability.holder(), &["schema_change"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let mut template = fixture.request.clone();
        template.proposal.legs[0].account_ref = capped;
        template.proposal.legs[1].account_ref = account_vid(context.book_id, "6000");
        let request = |key: &str, amount| {
            let mut request = template.clone();
            request.proposal.idempotency_key = key.as_bytes().to_vec();
            for leg in &mut request.proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            request.proposal.unit_totals =
                EntryPayload::fold_unit_totals(&request.proposal.legs).unwrap();
            request
        };
        let mut suffix_rows = Vec::new();
        for index in 0..32u32 {
            let requested = if index == 31 { 100 } else { 10 };
            let expected = if index == 31 { 15 } else { 10 };
            let request = request(&format!("resident-balancing-{index:02}"), requested);
            let proposal = fa_journal::balancing_proposal(request.proposal.clone(), 0).unwrap();
            let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
            let before = fixture.book.db.frontier().unwrap();
            let cold = fa_journal::plan_post_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                intent,
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            if index == 15 {
                let mut denied = request.clone();
                denied.capability = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let old_prefix = (
                    fixture.book.carried.reconciliation().unwrap().verified_at(),
                    fixture.book.carried.capacity().unwrap().verified_at(),
                );
                let refusal = fixture
                    .book
                    .post_balancing(&cx, denied, 0)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, "FA-REF-011");
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
                assert_eq!(
                    (
                        fixture.book.carried.reconciliation().unwrap().verified_at(),
                        fixture.book.carried.capacity().unwrap().verified_at(),
                    ),
                    old_prefix
                );
            }
            let balanced = fixture
                .book
                .post_balancing(&cx, request.clone(), 0)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(balanced.requested, requested);
            assert_eq!(balanced.moved, expected);
            assert_eq!(
                balanced.posted.entry_ref().entry_digest,
                cold.prepared_entry().entry_digest
            );
            let (entry, _) = fixture
                .book
                .read_entry(&cx, balanced.posted.entry_ref().vid)
                .unwrap()
                .unwrap();
            assert!(
                entry
                    .proposal
                    .legs
                    .iter()
                    .all(|leg| leg.amount.mantissa == expected)
            );
            let original_request = fa_journal::limit::request_form(&entry.proposal)
                .unwrap()
                .unwrap();
            assert!(
                original_request
                    .legs
                    .iter()
                    .all(|leg| leg.amount.mantissa == requested)
            );
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                let rows = (
                    reconciliation.carried_rows().unwrap(),
                    capacity.carried_rows().unwrap(),
                );
                assert!(rows.0 > 0 && rows.1 > 0);
                suffix_rows.push(rows);
            }
            if index == 31 {
                // The full limit cannot change the recorded request's outcome.
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .post_balancing(&cx, request.clone(), 0)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.requested, 100);
                assert_eq!(retry.moved, 15);
                assert_eq!(retry.posted.entry_ref(), balanced.posted.entry_ref());
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
                let mut changed = request;
                for leg in &mut changed.proposal.legs {
                    leg.amount = Amount::new(fixture.usd, 101);
                }
                changed.proposal.unit_totals =
                    EntryPayload::fold_unit_totals(&changed.proposal.legs).unwrap();
                let refusal = fixture
                    .book
                    .post_balancing(&cx, changed, 0)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(
                    refusal.code,
                    fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
                );
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert_eq!(suffix_rows.len(), 31);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        let refused = request("resident-balancing-full", 1);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let proposal = fa_journal::balancing_proposal(refused.proposal.clone(), 0).unwrap();
        let cold = fa_journal::plan_post_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            fa_intents::PostIntent::new(proposal, Vec::new()).unwrap(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .post_balancing(&cx, refused.clone(), 0)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, fa_journal::refusal::code::AVAILABILITY_UPPER);
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        // Another admitted write changes the real limit cell. A previous
        // refusal must not consume the key or poison the carried summary.
        let mut release = request("resident-balancing-release", 1);
        for leg in &mut release.proposal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        release.proposal.unit_totals =
            EntryPayload::fold_unit_totals(&release.proposal.legs).unwrap();
        fixture.book.post(&cx, release).await.unwrap().unwrap();
        let admitted = fixture
            .book
            .post_balancing(&cx, refused, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((admitted.requested, admitted.moved), (1, 1));
    });
}

fn prepare_fixture_post(
    book: &mut LabBook,
    cx: &PurposeContexts,
    request: PostRequest,
) -> Box<fa_journal::post::PreparedPost> {
    let context = book.context().clone();
    match fa_journal::post::prepare_post(&mut book.db, cx, &context, request)
        .unwrap()
        .unwrap()
    {
        fa_journal::post::PostPreparation::Ready(prepared) => Some(prepared),
        fa_journal::post::PostPreparation::AlreadyRecorded(_) => None,
    }
    .expect("fixture must prepare a fresh transaction")
}

fn prepare_fixture_transition(
    book: &mut LabBook,
    cx: &PurposeContexts,
    period: &str,
    transition: PeriodTransition,
    capability: &Capability,
) -> fa_journal::period::PreparedTransition {
    let context = book.context().clone();
    let description = book.seal_text(cx, "prepared period transition").unwrap();
    fa_journal::period::prepare_transition(
        &mut book.db,
        cx,
        &context,
        period,
        transition,
        VId(1),
        1,
        b"prepared-transition",
        description,
        capability,
        &[],
    )
    .unwrap()
    .unwrap()
}

fn journal_entries(book: &LabBook, cx: &PurposeContexts) -> Vec<(VId, Entry, CommitSeq)> {
    let mut entries: Vec<_> = cx
        .query()
        .with_restriction(|| book.db.vertices())
        .unwrap()
        .into_iter()
        .filter(|row| row.labels.contains(&fa_model::symbols::label::ENTRY))
        .map(|row| {
            let (entry, at) = book.read_entry(cx, row.vid).unwrap().unwrap();
            (row.vid, entry, at)
        })
        .collect();
    entries.sort_by_key(|(vid, _, _)| *vid);
    entries
}

fn assert_rent_cells(fold: &Fold, book_id: Id128, usd: fa_money::UnitId, reversed: bool) {
    assert_eq!(fold.entries, 1);
    assert!(fold.pending.is_empty());
    let mut expected = vec![
        fa_registers::Cell {
            key: fa_registers::CellKey {
                account: account_vid(book_id, "6000"),
                unit_id: usd.0,
                period: fold.period.clone(),
            },
            debits: if reversed { 0 } else { 150_000 },
            credits: if reversed { 150_000 } else { 0 },
            entry_count: 1,
        },
        fa_registers::Cell {
            key: fa_registers::CellKey {
                account: account_vid(book_id, "1000"),
                unit_id: usd.0,
                period: fold.period.clone(),
            },
            debits: if reversed { 150_000 } else { 0 },
            credits: if reversed { 0 } else { 150_000 },
            entry_count: 1,
        },
    ];
    expected.sort_by(|a, b| a.key.cmp(&b.key));
    assert_eq!(fold.cells, expected);
}

fn drive_prepared_lab(runtime: &mut LabRuntime) {
    let advanced = runtime.run_with_auto_advance();
    assert!(
        matches!(advanced.termination, AutoAdvanceTermination::Quiescent),
        "prepared transaction lab must finish: {advanced:?}"
    );
    let report = runtime.report();
    assert!(report.lab_test_passed(), "prepared lab oracles: {report:?}");
}

/// One explored schedule of [`prepared_post_close_race`]: its seed, which
/// side won, and the book it left (the head after the serial follow-ups and
/// the March fold's digest).
struct RaceObservation {
    seed: u64,
    post_won: bool,
    head: CommitSeq,
    fold_digest: [u8; 32],
}

/// Both original transactions survive the rendezvous. Only the database
/// handle is serialized; neither witness set is refreshed before commit.
fn prepared_post_close_race(runtime: &mut LabRuntime) -> RaceObservation {
    use asupersync::sync::{Barrier, Mutex, OwnedMutexGuard};
    use std::sync::Arc;

    let seed = runtime.config().seed;
    let region = runtime.state.create_root_region(Budget::INFINITE);
    let (setup, mut setup_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let fixture = prepared_fixture(&root, seed).await;
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let basis = fixture.book.head(&cx).unwrap();
            let entries = journal_entries(&fixture.book, &cx).len();
            (fixture, basis, entries)
        })
        .unwrap();
    runtime.scheduler.lock().schedule(setup, 0);
    drive_prepared_lab(runtime);
    let (fixture, basis, entries) = setup_handle.try_join().unwrap().unwrap();
    let PreparedFixture {
        book,
        vfs,
        request,
        march,
        usd,
        ..
    } = fixture;
    let store_path = book.db.path().to_path_buf();
    let race_events_start = vfs.events().len();
    let shared = Arc::new(Mutex::new(book));
    let barrier = Arc::new(Barrier::new(2));
    let post_book = Arc::clone(&shared);
    let post_barrier = Arc::clone(&barrier);
    let retry = request.clone();
    let (post_task, mut post_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let prepared = {
                let mut book = post_book.lock(&root).await.unwrap();
                prepare_fixture_post(&mut book, &cx, request)
            };
            let basis = prepared.basis();
            post_barrier.wait(&root).await.unwrap();
            asupersync::runtime::yield_now().await;
            let outcome = {
                let mut book = OwnedMutexGuard::lock(post_book, &root).await.unwrap();
                prepared.commit(&mut book.db, &cx).await.unwrap()
            };
            (basis, outcome)
        })
        .unwrap();
    let close_book = Arc::clone(&shared);
    let close_period = march.clone();
    let (close_task, mut close_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let prepared = {
                let mut book = close_book.lock(&root).await.unwrap();
                prepare_fixture_transition(
                    &mut book,
                    &cx,
                    &close_period,
                    PeriodTransition::SoftClose,
                    &Capability::embedded(VId(1), &["close"]).unwrap(),
                )
            };
            let basis = prepared.basis();
            barrier.wait(&root).await.unwrap();
            asupersync::runtime::yield_now().await;
            let outcome = {
                let mut book = OwnedMutexGuard::lock(close_book, &root).await.unwrap();
                prepared.commit(&mut book.db, &cx).await.unwrap()
            };
            (basis, outcome)
        })
        .unwrap();
    {
        let mut scheduler = runtime.scheduler.lock();
        scheduler.schedule(post_task, 0);
        scheduler.schedule(close_task, 0);
    }
    drive_prepared_lab(runtime);
    assert!(vfs.events()[race_events_start..].iter().any(|event| {
        matches!(event.kind, FaultKind::Latency { .. }) && event.path.starts_with(&store_path)
    }));
    let (post_basis, post) = post_handle.try_join().unwrap().unwrap();
    let (close_basis, close) = close_handle.try_join().unwrap().unwrap();
    assert_eq!((post_basis, close_basis), (basis, basis));
    let post_won = match (&post, &close) {
        (Ok(Posted::Committed { recorded_at, .. }), Err(refusal)) => {
            assert_eq!(*recorded_at, CommitSeq(basis.0 + 1));
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
            Some(true)
        }
        (Err(refusal), Ok(closed)) => {
            assert_eq!(closed.recorded_at, CommitSeq(basis.0 + 1));
            // The soft close moved March under the post (plan §7.3).
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-186", 6));
            assert!(
                refusal.message.contains("was Open") && refusal.message.contains("now SoftClosed"),
                "{refusal}"
            );
            Some(false)
        }
        _ => None,
    };
    assert!(
        post_won.is_some(),
        "seed {seed}: expected one commit and one witness conflict: {:?}",
        (&post, &close)
    );
    let post_won = post_won.expect("the asserted outcome identifies one winner");
    let (verify, mut verify_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut book = OwnedMutexGuard::lock(shared, &root).await.unwrap();
            assert_eq!(book.head(&cx).unwrap(), CommitSeq(basis.0 + 1));
            assert_eq!(journal_entries(&book, &cx).len(), entries + 1);
            let proposed_vid = fa_model::entry_vid(
                retry.proposal.book_id,
                &retry.proposal.principal_ref.0.to_le_bytes(),
                &retry.proposal.idempotency_key,
            );
            let stored = book.read_entry(&cx, proposed_vid).unwrap();
            assert_eq!(stored.is_some(), post_won);
            if let Some((entry, at)) = stored {
                assert_eq!(entry.proposal, retry.proposal);
                assert_eq!(at, CommitSeq(basis.0 + 1));
            }
            if post_won {
                let before = book.head(&cx).unwrap();
                assert!(matches!(
                    book.post(&cx, retry).await.unwrap().unwrap(),
                    Posted::AlreadyRecorded { .. }
                ));
                assert_eq!(book.head(&cx).unwrap(), before);
                // A new close after the posting is a legal serial history.
                let fresh = prepare_fixture_transition(
                    &mut book,
                    &cx,
                    &march,
                    PeriodTransition::SoftClose,
                    &Capability::embedded(VId(1), &["close"]).unwrap(),
                );
                fresh.commit(&mut book.db, &cx).await.unwrap().unwrap();
                assert_eq!(journal_entries(&book, &cx).len(), entries + 2);
            }
            assert_eq!(
                book.periods(&cx)
                    .unwrap()
                    .iter()
                    .find(|p| p.code == march)
                    .unwrap()
                    .state,
                fa_time::PeriodState::SoftClosed,
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            if post_won {
                assert_rent_cells(&fold, book.context().book_id, usd, false);
                assert_eq!(fold.watermark, Some(CommitSeq(basis.0 + 1)));
            } else {
                assert_eq!(fold.entries, 0);
                assert!(fold.cells.is_empty() && fold.pending.is_empty());
                assert_eq!(fold.watermark, None);
            }
            assert_eq!(fold, book.fold_period(&cx, &march).unwrap());
            assert!(book.verify_registers(&cx, &march).unwrap().is_green());
            let head = book.head(&cx).unwrap();
            let scratch_path = cx
                .commit()
                .with_restriction_async(vfs.canonicalize(Path::new(".")))
                .await
                .unwrap()
                .join("race-replay");
            let scratch_db = Database::create_with_vfs(
                &cx.commit(),
                vfs.clone(),
                scratch_path.clone(),
                BookKeys::for_development(0x6a).inner,
            )
            .await
            .unwrap();
            let replay_events_start = vfs.events().len();
            let replay_reader = Capability::embedded(VId(1), &["read"]).unwrap();
            let (scratch, map) = book
                .replay_into(
                    &cx,
                    &replay_reader,
                    scratch_db,
                    &BookKeys::for_development(0x6a),
                    None,
                    Entropy::deterministic(seed + 100),
                )
                .await
                .unwrap()
                .unwrap();
            let verified = book
                .verify_replay(&cx, &replay_reader, &scratch, &map)
                .unwrap()
                .unwrap();
            assert!(!map.pairs.is_empty());
            assert_eq!(verified.pairs_checked, map.pairs.len());
            let replayed = scratch.fold_period(&cx, &march).unwrap();
            assert_eq!(replayed.cells, fold.cells);
            assert_eq!(replayed.pending, fold.pending);
            assert_eq!(replayed.entries, fold.entries);
            let source_entries = journal_entries(&book, &cx);
            let replay_entries = journal_entries(&scratch, &cx);
            assert_eq!(replay_entries.len(), source_entries.len());
            for ((source_vid, source, source_at), (replay_vid, replay, replay_at)) in
                source_entries.iter().zip(&replay_entries)
            {
                assert_eq!(replay_vid, source_vid);
                assert_eq!(replay, source);
                assert_eq!(
                    *replay_at,
                    map.pairs
                        .iter()
                        .find(|pair| pair.source_seq == *source_at)
                        .expect("every replayed entry has a mapped creating commit")
                        .scratch_seq,
                );
            }
            assert_eq!(
                replayed.watermark,
                fold.watermark.map(|at| {
                    map.pairs
                        .iter()
                        .find(|pair| pair.source_seq == at)
                        .expect("the contributing commit must be replayed")
                        .scratch_seq
                })
            );
            assert_eq!(book.head(&cx).unwrap(), head);
            let events = vfs.events();
            assert!(events[replay_events_start..].iter().any(|e| {
                matches!(e.kind, FaultKind::Latency { .. }) && e.path.starts_with(&scratch_path)
            }));
            (head, fold.fold_digest)
        })
        .unwrap();
    runtime.scheduler.lock().schedule(verify, 0);
    drive_prepared_lab(runtime);
    let (head, fold_digest) = verify_handle.try_join().unwrap().unwrap();
    RaceObservation {
        seed,
        post_won,
        head,
        fold_digest,
    }
}

#[test]
fn prepared_post_and_close_preserve_witnesses_under_16_lab_schedules() {
    use asupersync::lab::{ExplorerConfig, ScheduleExplorer};
    use std::cell::RefCell;

    // A bounded seed sweep, not exhaustive DPOR. Coverage is observed
    // from real commit outcomes, not inferred from the number of runs.
    let winners = RefCell::new(std::collections::BTreeSet::new());
    let mut explorer = ScheduleExplorer::new(
        ExplorerConfig::new(0, 16)
            .worker_count(2)
            .max_steps(100_000),
    );
    let report = explorer.explore(|runtime| {
        winners
            .borrow_mut()
            .insert(prepared_post_close_race(runtime).post_won);
    });
    assert!(!report.has_violations(), "{report:?}");
    assert_eq!(report.total_runs, 16);
    assert_eq!(
        winners.into_inner(),
        std::collections::BTreeSet::from([false, true])
    );
}

/// fa-0fl: the same post-vs-close race under asupersync's DPOR-guided
/// explorer instead of a fixed seed sweep: each next schedule is derived
/// from the races the previous run's trace exhibited, with Foata-class
/// fingerprints and sleep-set pruning. The explorer's own contract is
/// guided coverage, not a certified-optimal DPOR proof, so this asserts
/// what it observed: races detected, no violation in any explored run, and
/// both outcomes (the post wins, the close wins) reached.
///
/// It also produces FA-ART-LAB-01, the work witness behind scoreboard row
/// G2-01 (fa-vtzt): the run and class counts, the SHA-256 of the seeds run,
/// and one BLAKE3 digest per run of its seed, winner, head and March fold.
/// The witness is recomputed on every run and must equal the ledger row, so
/// a manifest this exploration did not produce fails here. After a
/// deliberate change, rerun with `--nocapture` and copy the printed fields
/// into the manifest and its ledger row.
#[test]
fn prepared_post_and_close_preserve_witnesses_under_dpor_guided_exploration() {
    use asupersync::lab::{DporExplorer, ExplorerConfig};
    use fa_registry::evidence_artifacts::{ArtifactWitness, EvidenceArtifacts, LabCampaignWitness};
    use std::cell::RefCell;

    let observations = RefCell::new(Vec::new());
    let mut explorer = DporExplorer::new(
        ExplorerConfig::new(0, 32)
            .worker_count(2)
            .max_steps(100_000),
    );
    let report = explorer.explore(|runtime| {
        observations
            .borrow_mut()
            .push(prepared_post_close_race(runtime));
    });
    let coverage = explorer.dpor_coverage();
    assert!(!report.has_violations(), "{report:?}");
    assert!(coverage.total_races > 0, "{coverage:?}");
    let observations = observations.into_inner();
    assert_eq!(
        observations
            .iter()
            .map(|o| o.post_won)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([false, true]),
        "runs {} classes {}",
        report.total_runs,
        report.unique_classes
    );

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut seeds = b"fa:lab-seeds:post-vs-close:v1".to_vec();
    seeds.extend_from_slice(&u32::try_from(observations.len()).unwrap().to_le_bytes());
    for o in &observations {
        seeds.extend_from_slice(&o.seed.to_le_bytes());
    }
    let witness = LabCampaignWitness {
        seed_manifest_sha256: hex(&fa_docket::intake::sha256(&seeds)),
        schedule_count: u64::try_from(report.total_runs).unwrap(),
        explored_interleavings: u64::try_from(report.unique_classes).unwrap(),
        certificate_hashes_blake3: observations
            .iter()
            .map(|o| {
                hex(&fa_model::domain_digest(
                    b"fa:lab-witness:post-vs-close:v1",
                    &[
                        &o.seed.to_le_bytes(),
                        &[u8::from(o.post_won)],
                        &o.head.0.to_le_bytes(),
                        &o.fold_digest,
                    ],
                ))
            })
            .collect(),
    };
    println!(
        "FA-ART-LAB-01 witness:\nseed_manifest_sha256 = \"{}\"\nschedule_count = {}\nexplored_interleavings = {}\ncertificate_hashes_blake3 = [{}]",
        witness.seed_manifest_sha256,
        witness.schedule_count,
        witness.explored_interleavings,
        witness
            .certificate_hashes_blake3
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let ledger = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    let row = ledger.get("FA-ART-LAB-01").expect("FA-ART-LAB-01 row");
    assert_eq!(
        row.witness,
        ArtifactWitness::LabCampaign(witness),
        "FA-ART-LAB-01 is not what this exploration observed"
    );
}

async fn unrelated_document(book: &mut LabBook, cx: &PurposeContexts) {
    book.add_document(
        cx,
        &fa_journal::Document {
            book_id: book.context().book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"A different invoice, unrelated to the prepared transaction".to_vec(),
        },
    )
    .await
    .unwrap()
    .unwrap();
}

#[test]
fn prepared_post_rechecks_its_capability_expiry_without_rejecting_unrelated_commits() {
    for expires_in in [1, 3] {
        under_lab(61 + expires_in, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut fixture = prepared_fixture(&root, 61 + expires_in).await;
            let basis = fixture.book.head(&cx).unwrap();
            fixture.request.capability = fixture
                .request
                .capability
                .expiring_at(CommitSeq(basis.0 + expires_in));
            let prepared = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
            assert_eq!(prepared.basis(), basis);
            unrelated_document(&mut fixture.book, &cx).await;
            let before = fixture.book.head(&cx).unwrap();
            assert_eq!(before, CommitSeq(basis.0 + 1));
            let entries = journal_entries(&fixture.book, &cx);
            let result = prepared.commit(&mut fixture.book.db, &cx).await.unwrap();
            if expires_in == 1 {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-014", 7));
                assert_eq!(fixture.book.head(&cx).unwrap(), before);
                assert_eq!(journal_entries(&fixture.book, &cx), entries);
                assert!(
                    fixture
                        .book
                        .fold_period(&cx, &fixture.march)
                        .unwrap()
                        .cells
                        .is_empty()
                );
            } else {
                assert_eq!(result.unwrap().recorded_at(), CommitSeq(before.0 + 1));
                assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 1);
                let fold = fixture
                    .book
                    .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &fixture.march)
                    .await
                    .unwrap()
                    .unwrap()
                    .fold;
                assert_rent_cells(&fold, fixture.book.context().book_id, fixture.usd, false);
                assert!(
                    fixture
                        .book
                        .verify_registers(&cx, &fixture.march)
                        .unwrap()
                        .is_green()
                );
            }
        });
    }
}

#[test]
fn prepared_post_checks_capacity_against_intervening_financial_publications() {
    under_lab(65, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 65).await;
        let mut intervening = fixture.request.clone();
        intervening.proposal.idempotency_key = b"intervening-capacity-consumer".to_vec();
        for leg in &mut intervening.proposal.legs {
            leg.amount.mantissa = i128::MAX - 100_000;
        }
        intervening.proposal.unit_totals =
            EntryPayload::fold_unit_totals(&intervening.proposal.legs).unwrap();
        let prepared = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
        fixture.book.post(&cx, intervening).await.unwrap().unwrap();
        let head = fixture.book.head(&cx).unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let refusal = prepared
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
        assert!(
            refusal
                .message
                .contains(&format!("guarded prefix {}", head.0))
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), head);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        let fold = fixture.book.fold_period(&cx, &fixture.march).unwrap();
        assert_eq!(fold.entries, 1);
        assert!(
            fold.cells
                .iter()
                .all(|cell| { cell.debits.max(cell.credits) == i128::MAX - 100_000 })
        );
    });
}

/// The cases every fa-0fl commit crash-point matrix runs: each of the
/// substrate's seven commit crash points, then the no-crash control. The
/// second field is whether the crashed publication must survive the reopen,
/// or `None` past the commit marker, where the commit may or may not have
/// reached disk.
fn commit_crash_cases() -> [(Option<fgdb::CrashPoint>, Option<bool>); 8] {
    use fgdb::CrashPoint;
    [
        (Some(CrashPoint::BeforeCapsule), Some(false)),
        (Some(CrashPoint::AfterCapsuleBeforeD1), Some(false)),
        (
            Some(CrashPoint::AfterCapsuleFileSyncBeforeDirectorySync),
            Some(false),
        ),
        (
            Some(CrashPoint::AfterCapsuleDirectorySyncBeforeParentDirectorySync),
            Some(false),
        ),
        (Some(CrashPoint::AfterD1), Some(false)),
        (Some(CrashPoint::AfterMarkerBeforeD2), None),
        (
            Some(CrashPoint::AfterMarkerFileSyncBeforeDirectorySync),
            None,
        ),
        (None, Some(true)),
    ]
}

/// One run of an fa-0fl crash-point matrix: the barrier whose publication
/// crashed, the `commit_crash_cases` case and the seed it ran under, whether
/// the crashed publication survived the reopen, and the book the run left
/// after its recovery checks (the head and the March fold's digest).
struct CrashObservation {
    barrier: &'static str,
    case: u8,
    seed: u64,
    kept: bool,
    head: CommitSeq,
    fold_digest: [u8; 32],
}

/// fa-0fl, the crash-point matrix for one post: the prepared rent post's
/// publication crashes at each of the substrate's seven registered commit
/// crash points, the fault VFS then loses every unsynced byte, and the book
/// reopens. A crash before the commit marker leaves no entry; a crash point
/// the commit's write path never passes leaves an ordinary commit, which
/// must survive. After the marker the commit may or may not have reached
/// disk, but never partly:
/// the entry is whole (read back, folded into its cells, registers verified)
/// or absent, the earlier journal is untouched, and a retry of the same
/// intent records it exactly once. The no-crash control commits.
#[test]
fn a_post_crashed_at_every_commit_point_is_whole_or_absent_after_reopen() {
    post_crash_matrix();
}

/// The runs of the post's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
fn post_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 700 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                usd,
                ..
            } = prepared_fixture(&root, seed).await;
            let book_id = book.context().book_id;
            let before = journal_entries(&book, &cx);
            let prepared = prepare_fixture_post(&mut book, &cx, request.clone());
            let outcome = prepared.commit_with_crash(&mut book.db, &cx, point).await;
            // A crash point this publication's write path never passes (a
            // parent directory that needs no sync, say) leaves an ordinary
            // commit; one it passes fails the publication. Either way, a
            // completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let committed = match after.len().checked_sub(before.len()) {
                Some(0) => false,
                Some(1) => true,
                other => panic!("{point:?}: {other:?} new entries"),
            };
            if published {
                assert!(committed, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(committed, expected, "{point:?}");
            }
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            if committed {
                assert_rent_cells(&fold, book_id, usd, false);
            } else {
                assert!(fold.cells.is_empty(), "{point:?}: {fold:?}");
            }
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = book.post(&cx, request).await.unwrap().unwrap();
            assert_eq!(
                matches!(retried, Posted::AlreadyRecorded { .. }),
                committed,
                "{point:?}: {retried:?}"
            );
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 1);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, book_id, usd, false);
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "post",
                case,
                seed,
                kept: committed,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// An Approved restatement case on the prepared lab book, for the Post's
/// crash-point matrix. A PriorPeriodAdjustment case over February posts one
/// plain March entry the planner (VId 4) planned in its scenario; two
/// Humans (VIds 2, 3) approve its manifest, and VId 1 opens, rehearses and
/// will post it.
/// The rehearsal names a retained trial-balance certificate. That is all the
/// journal's Rehearse record requires: its certificate is a retained
/// CERTIFICATE vertex. The facade's `Book::rehearse_case` is what demands a
/// replayed scenario diff, and it runs only on the sync book. This matrix
/// judges the Post's one publication, not the rehearsal.
struct ApprovedCase {
    book: LabBook,
    vfs: FaultVfs<MemVfs>,
    march: String,
    usd: fa_money::UnitId,
    poster: Capability,
    date: DateDay,
}

async fn approved_case(root: &Cx, seed: u64) -> ApprovedCase {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let PreparedFixture {
        mut book,
        vfs,
        request,
        march,
        usd,
        ..
    } = prepared_fixture(root, seed).await;
    let book_id = book.context().book_id;
    let date = DateDay::from_ymd(2026, 3, 15).unwrap();
    let restate = Capability::embedded(VId(1), &["restate", "read", "produce"]).unwrap();
    let planner_vid = VId(4);
    let planner = Capability::embedded(planner_vid, &["post", "read"]).unwrap();
    let mut documents = Vec::new();
    for bytes in [
        &b"Adjustment memo: a February receipt was never recorded"[..],
        &b"Controller's determination: correct February in March"[..],
    ] {
        let document = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: bytes.to_vec(),
        };
        book.add_document(&cx, &document).await.unwrap().unwrap();
        documents.push(document.oid());
    }
    let mut documents = documents.into_iter();
    let (narrative, authority) = (documents.next().unwrap(), documents.next().unwrap());
    // A prior-period adjustment corrects February through retained earnings
    // (FA-REF-202): an Equity leaf holding that role takes the credit.
    let schema = Capability::embedded(VId(1), &["schema_change"]).unwrap();
    book.open_account(
        &cx,
        &AccountSpec {
            code: "3000".into(),
            name: "Retained earnings".into(),
            account_type: fa_model::AccountType::EQUITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        date,
        None,
        VId(1),
        date,
        b"crash-retained-earnings",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    book.record_account_role(
        &cx,
        &crate::account_role::AccountRoleSpec {
            account: account_vid(book_id, "3000"),
            role: "retained_earnings".into(),
            assigned: true,
        },
        VId(1),
        b"crash-retained-earnings-role",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    book.open_case(
        &cx,
        restate.clone(),
        fa_journal::CaseKind::PriorPeriodAdjustment,
        vec!["FY2026-P02".into()],
        Some(narrative),
        Some(fa_journal::Determination {
            day: DateDay::from_ymd(2026, 3, 10).unwrap(),
            authority,
        }),
        date,
        b"crash-case",
    )
    .await
    .unwrap()
    .unwrap();
    let fork_at = book.head(&cx).unwrap();
    book.open_scenario(
        &cx,
        planner.clone(),
        "adjusted",
        fa_journal::ScenarioFork::default(),
        date,
        "The unrecorded February receipt",
    )
    .await
    .unwrap()
    .unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 50_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "3000"),
            Amount::new(usd, 50_000),
        ),
    ];
    let mut planned = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        principal_ref: planner_vid,
        description: book.seal_text(&cx, "the February receipt").unwrap(),
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        idempotency_key: b"crash-case-receipt".to_vec(),
        ..request.proposal.clone()
    };
    planned
        .with_prior_period_adjustment(&fa_model::PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: "FY2026-P02".into(),
        })
        .unwrap();
    let plan = book
        .record_scenario_intent(
            &cx,
            planner,
            "adjusted",
            fa_intents::PostIntent::new(planned, Vec::new()).unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .control_entry;
    let certified = book
        .certify_trial_balance(
            &cx,
            crate::TrialBalanceSelection::Periods(vec!["FY2026-P02".into(), march.clone()]),
            None,
        )
        .unwrap()
        .unwrap();
    let retained = book
        .retain_certificate(&cx, VId(1), &restate, &certified.certificate)
        .await
        .unwrap()
        .unwrap();
    book.rehearse_case(
        &cx,
        restate.clone(),
        1,
        fa_journal::Rehearsal {
            scenario: "adjusted".into(),
            certificate: retained.digest,
            fork_at,
            // A prior-period adjustment reviews the corrected period and
            // its posting effect in March (FA-REF-177).
            periods: vec!["FY2026-P02".into(), march.clone()],
            intents: vec![plan],
        },
        date,
        b"crash-rehearsal",
    )
    .await
    .unwrap()
    .unwrap();
    let digest = book
        .case_manifest(&cx, 1)
        .unwrap()
        .unwrap()
        .digest()
        .unwrap();
    let mut approvals = Vec::new();
    for who in [2, 3] {
        let approved = book
            .approve(
                &cx,
                Capability::embedded(VId(who), &["approve"]).unwrap(),
                digest,
            )
            .await
            .unwrap()
            .unwrap();
        approvals.push(approved.approval().approval_vid);
    }
    book.approve_case(&cx, restate, 1, approvals, date, b"crash-dual")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        book.case(&cx, 1).unwrap().unwrap().state,
        fa_journal::CaseState::Approved
    );
    ApprovedCase {
        book,
        vfs,
        march,
        usd,
        poster: Capability::embedded(VId(1), &["restate", "post", "read"]).unwrap(),
        date,
    }
}

/// fa-75j4 acceptance ("crash between approval and post recovers to
/// all-or-nothing"), on the fa-0fl harness: an Approved case's Post, its
/// entry, its Post record and the case's Approved → Posted compare-and-set
/// in one publication, crashes at each of the substrate's seven commit
/// crash points. The fault VFS then loses every unsynced byte and the book
/// reopens. Then:
/// - Either the case is Posted with its entry and Post record both
///   journaled, or it is still Approved with neither, never a partial Post.
/// - A crash before the commit marker keeps nothing; the control keeps it.
/// - March's cells fold exactly what survived and verify.
/// - The retried Post is the recorded case exactly when the crash kept it,
///   and leaves the case Posted with its two entries either way.
#[test]
fn a_case_post_crashed_at_every_commit_point_is_posted_or_still_approved_after_reopen() {
    case_post_crash_matrix();
}

fn case_post_crash_matrix() -> Vec<CrashObservation> {
    use fa_journal::CaseState;
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1300 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let ApprovedCase {
                mut book,
                vfs,
                march,
                usd,
                poster,
                date,
            } = approved_case(&root, seed).await;
            let book_id = book.context().book_id;
            let before = journal_entries(&book, &cx);
            let outcome = book
                .post_case_with_crash(&cx, poster.clone(), 1, date, b"crash-post", point)
                .await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication.
            // Either way, a completed publication must survive the crash.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let state = book.case(&cx, 1).unwrap().unwrap().state;
            // The case's entry and its Post record are its two new entries.
            let kept = match (after.len().checked_sub(before.len()), state) {
                (Some(0), CaseState::Approved) => false,
                (Some(2), CaseState::Posted) => true,
                (new, state) => {
                    panic!("{point:?}: a partial Post: {new:?} new entries, case {state:?}")
                }
            };
            if published {
                assert!(kept, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(kept, expected, "{point:?}");
            }
            let receipt_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "1000")
                        && cell.key.unit_id == usd.0
                        && cell.debits == 50_000
                })
            };
            let retained_earnings_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "3000")
                        && cell.key.unit_id == usd.0
                        && cell.credits == 50_000
                })
            };
            let current_expense_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "6000")
                        && (cell.debits != 0 || cell.credits != 0)
                })
            };
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(receipt_cell(&fold), kept, "{point:?}: {fold:?}");
            assert_eq!(retained_earnings_cell(&fold), kept, "{point:?}: {fold:?}");
            assert!(!current_expense_cell(&fold), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = book
                .post_case(&cx, poster, 1, date, b"crash-post")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(retried.already_recorded, kept, "{point:?}");
            assert_eq!(retried.case.state, CaseState::Posted, "{point:?}");
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 2);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(receipt_cell(&fold), "{point:?}: {fold:?}");
            assert!(retained_earnings_cell(&fold), "{point:?}: {fold:?}");
            assert!(!current_expense_cell(&fold), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "case_post",
                case,
                seed,
                kept,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// fa-0fl, the crash-point matrix for an atomic batch (plan §5.8): three
/// rent members in one PostBatch, one publication, crashed at each of the
/// substrate's seven commit crash points; the fault VFS then loses every
/// unsynced byte and the book reopens. All three members are journaled or
/// none is, never a partial batch; the period's cells fold exactly what
/// survived and verify; and the retried batch is the recorded outcome
/// exactly when the crash kept it, leaving three entries either way. A
/// crash before the commit marker keeps nothing; the control keeps all.
#[test]
fn a_batch_crashed_at_every_commit_point_is_all_or_none_after_reopen() {
    batch_crash_matrix();
}

/// The runs of the atomic batch's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
fn batch_crash_matrix() -> Vec<CrashObservation> {
    use fa_journal::refusal::{code, exit};
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 900 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                ..
            } = prepared_fixture(&root, seed).await;
            let members = (0..3)
                .map(|i| {
                    let mut proposal = request.proposal.clone();
                    proposal.idempotency_key = format!("crash-batch-{i}").into_bytes();
                    fa_intents::PostIntent::new(proposal, Vec::new()).unwrap()
                })
                .collect();
            let batch = fa_intents::PostBatch::new(b"crash-batch".to_vec(), members).unwrap();
            let before = journal_entries(&book, &cx);
            let context = book.context().clone();
            // Retain the exact ordered entries before publication. A crash
            // campaign must check the outcome's identities and digests, not
            // only whether three entries were counted after recovery.
            let basis = book.head(&cx).unwrap();
            let plan = fa_journal::plan_batch_with_history(
                &mut book.db,
                &cx,
                &context,
                request.capability.clone(),
                batch.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(book.head(&cx).unwrap(), basis, "{point:?}: plan wrote");
            let expected_entries: Vec<_> = plan
                .prepared_entries()
                .iter()
                .map(|entry| {
                    entry.entry_ref(fa_model::entry_vid(
                        entry.proposal.book_id,
                        &entry.proposal.principal_ref.0.to_le_bytes(),
                        &entry.proposal.idempotency_key,
                    ))
                })
                .collect();
            let expected_outcome = fa_journal::outcome_vid(&context, &batch);
            let expected_members: Vec<_> = expected_entries.iter().map(|entry| entry.vid).collect();
            let expected_body = fa_journal::OutcomeBody {
                request_digest: fa_journal::request_digest(
                    batch.idempotency_key(),
                    &expected_members,
                ),
                entries: expected_entries,
            };
            let outcome = fa_journal::post_batch_with_crash(
                &mut book.db,
                &cx,
                &context,
                request.capability.clone(),
                batch.clone(),
                point,
            )
            .await;
            // A crash point this publication's write path never passes (a
            // parent directory that needs no sync, say) leaves an ordinary
            // commit; one it passes fails the publication. Either way, a
            // completed publication must survive the crash below.
            let acknowledged = outcome
                .as_ref()
                .ok()
                .and_then(|result| result.as_ref().ok())
                .cloned();
            let published = acknowledged.is_some();
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let kept = match after.len().checked_sub(before.len()) {
                Some(0) => false,
                Some(3) => true,
                other => panic!("{point:?}: {other:?} of the batch's 3 members survived"),
            };
            if published {
                assert!(kept, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(kept, expected, "{point:?}");
            }
            let retained =
                fa_journal::read_outcome(&book.db, &cx.query(), expected_outcome).unwrap();
            assert_eq!(
                retained.is_some(),
                kept,
                "{point:?}: entries and IntentOutcome must survive together"
            );
            if let Some((body, recorded_at)) = &retained {
                assert_eq!(body, &expected_body, "{point:?}: retained outcome changed");
                for entry_ref in &body.entries {
                    let (vid, entry, entry_seq) = after
                        .iter()
                        .find(|(vid, _, _)| *vid == entry_ref.vid)
                        .expect("every retained outcome member is in the journal");
                    assert_eq!(&entry.entry_ref(*vid), entry_ref, "{point:?}");
                    assert_eq!(entry_seq, recorded_at, "{point:?}: split publication");
                }
                if let Some(acknowledged) = &acknowledged {
                    assert_eq!(acknowledged.outcome, expected_outcome, "{point:?}");
                    assert_eq!(acknowledged.entries, body.entries, "{point:?}");
                    assert_eq!(acknowledged.recorded_at, *recorded_at, "{point:?}");
                }
            }
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(fold.entries, if kept { 3 } else { 0 }, "{point:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let before_retry = book.head(&cx).unwrap();
            let retried = book
                .post_batch(&cx, batch.clone(), &request.capability)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(retried.already_recorded, kept, "{point:?}");
            assert_eq!(retried.outcome, expected_outcome, "{point:?}");
            assert_eq!(retried.entries, expected_body.entries, "{point:?}");
            if let Some((_, recorded_at)) = &retained {
                assert_eq!(retried.recorded_at, *recorded_at, "{point:?}");
                assert_eq!(
                    book.head(&cx).unwrap(),
                    before_retry,
                    "{point:?}: retry wrote"
                );
            }
            assert_eq!(
                fa_journal::read_outcome(&book.db, &cx.query(), expected_outcome).unwrap(),
                Some((expected_body.clone(), retried.recorded_at)),
                "{point:?}: retry must retain the same outcome"
            );
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 3);
            let settled_head = book.head(&cx).unwrap();
            let settled_vertices = book.db.vertices().unwrap();

            // A new client's canonical request must return the original
            // EntryRefs and CommitSeq without another publication.
            let decoded = fa_intents::PostBatch::decode(&batch.canonical_bytes().unwrap()).unwrap();
            let again = book
                .post_batch(&cx, decoded, &request.capability)
                .await
                .unwrap()
                .unwrap();
            assert!(again.already_recorded, "{point:?}");
            assert_eq!(again.outcome, retried.outcome, "{point:?}");
            assert_eq!(again.entries, retried.entries, "{point:?}");
            assert_eq!(again.recorded_at, retried.recorded_at, "{point:?}");
            assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?}");
            assert_eq!(book.db.vertices().unwrap(), settled_vertices, "{point:?}");

            // Recovery must also preserve the key's exclusion law. A
            // reordered batch and a changed member are conflicts, and a
            // single-entry intent cannot take the batch's scoped key.
            let reordered = fa_intents::PostBatch::new(
                batch.idempotency_key().to_vec(),
                batch.members().iter().rev().cloned().collect(),
            )
            .unwrap();
            let mut changed_members = batch.members().to_vec();
            let mut changed = changed_members[1].proposal().clone();
            changed.description = book.seal_text(&cx, "changed batch member").unwrap();
            changed_members[1] = fa_intents::PostIntent::new(changed, Vec::new()).unwrap();
            let changed =
                fa_intents::PostBatch::new(batch.idempotency_key().to_vec(), changed_members)
                    .unwrap();
            for (name, conflicting) in [("reordered", reordered), ("changed", changed)] {
                let refusal = book
                    .post_batch(&cx, conflicting, &request.capability)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(
                    (refusal.code, refusal.exit),
                    (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT),
                    "{point:?} {name}: {refusal}"
                );
                assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?} {name}");
                assert_eq!(
                    book.db.vertices().unwrap(),
                    settled_vertices,
                    "{point:?} {name}: conflict wrote"
                );
            }
            let mut competing = request.clone();
            competing.proposal.idempotency_key = batch.idempotency_key().to_vec();
            let refusal = book.post(&cx, competing).await.unwrap().unwrap_err();
            assert_eq!(
                (refusal.code, refusal.exit),
                (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT),
                "{point:?}: {refusal}"
            );
            assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?}");
            assert_eq!(book.db.vertices().unwrap(), settled_vertices, "{point:?}");
            assert_eq!(
                fa_journal::read_outcome(&book.db, &cx.query(), expected_outcome).unwrap(),
                Some((expected_body, retried.recorded_at)),
                "{point:?}: a losing request overwrote the durable winner"
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(fold.entries, 3, "{point:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "batch",
                case,
                seed,
                kept,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// The journal's own verifiers after a crash and reopen (fa-0fl in-sim
/// oracles): every leg projection equals its entry's payload, and every
/// period's state equals the fold of its journaled transitions.
fn assert_journal_verifies(book: &LabBook, cx: &PurposeContexts, point: Option<fgdb::CrashPoint>) {
    assert!(
        book.verify_projections(cx, None).unwrap().is_green(),
        "{point:?}: projections"
    );
    assert!(
        book.verify_periods(cx, None).unwrap().is_green(),
        "{point:?}: periods"
    );
}

/// The state of `code` in `book`'s period table.
fn period_state(book: &LabBook, cx: &PurposeContexts, code: &str) -> fa_time::PeriodState {
    book.periods(cx)
        .unwrap()
        .into_iter()
        .find(|p| p.code == code)
        .expect("the fixture's period")
        .state
}

/// fa-0fl, the crash-point matrix for a period transition: the soft close
/// of March crashes at each of the substrate's seven commit crash points,
/// the fault VFS loses every unsynced byte, and the book reopens. March is
/// then either still Open with no new transition journaled, or SoftClosed
/// with exactly its one transition: never a state without its journaled
/// transition, or the reverse. A crash before the commit marker leaves
/// March Open; the control closes it. A retried soft close lands exactly
/// once, and the period law holds after it: the fixture's plain post into
/// March is refused (FA-REF-011, exit 7: the soft-closed period needs
/// post_softclosed, which the fixture's capability lacks).
#[test]
fn a_soft_close_crashed_at_every_commit_point_is_whole_or_absent_after_reopen() {
    soft_close_crash_matrix();
}

/// The runs of the soft close's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
fn soft_close_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 800 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                ..
            } = prepared_fixture(&root, seed).await;
            let close = Capability::embedded(VId(1), &["close"]).unwrap();
            let before = book.period_transitions(&cx, &march).unwrap().len();
            assert_eq!(period_state(&book, &cx, &march), fa_time::PeriodState::Open);
            let prepared = prepare_fixture_transition(
                &mut book,
                &cx,
                &march,
                PeriodTransition::SoftClose,
                &close,
            );
            let outcome = prepared.commit_with_crash(&mut book.db, &cx, point).await;
            // A crash point this publication's write path never passes (a
            // parent directory that needs no sync, say) leaves an ordinary
            // commit; one it passes fails the publication. Either way, a
            // completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let closed = match book
                .period_transitions(&cx, &march)
                .unwrap()
                .len()
                .checked_sub(before)
            {
                Some(0) => false,
                Some(1) => true,
                other => panic!("{point:?}: {other:?} new transitions"),
            };
            if published {
                assert!(closed, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(closed, expected, "{point:?}");
            }
            assert_eq!(
                period_state(&book, &cx, &march),
                if closed {
                    fa_time::PeriodState::SoftClosed
                } else {
                    fa_time::PeriodState::Open
                },
                "{point:?}: the period state and its journaled transitions disagree"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = prepare_fixture_transition(
                &mut book,
                &cx,
                &march,
                PeriodTransition::SoftClose,
                &close,
            )
            .commit(&mut book.db, &cx)
            .await
            .unwrap()
            .unwrap();
            assert_eq!(retried.already_recorded, closed, "{point:?}");
            assert_eq!(
                period_state(&book, &cx, &march),
                fa_time::PeriodState::SoftClosed
            );
            assert_eq!(
                book.period_transitions(&cx, &march).unwrap().len(),
                before + 1
            );
            let refusal = book.post(&cx, request).await.unwrap().unwrap_err();
            // The soft-closed period admits an Original entry only under
            // post_softclosed, which the fixture's capability lacks.
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7), "{point:?}");
            // Nothing reached March: its fold is empty.
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(fold.cells.is_empty(), "{point:?}: {fold:?}");
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "soft_close",
                case,
                seed,
                kept: closed,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// fa-0fl, the crash-point matrix for the register maintainer: the barrier
/// between consuming the journal's delta and publishing the period's cursor
/// (scoreboard GEN-06). March holds one posted rent whose cells an advance
/// has published. A second rent is posted, and the advance that consumes it
/// is crashed at each of the substrate's seven commit crash points; the fault
/// VFS then loses every unsynced byte and the book reopens. The maintained
/// state is the old one (the first cursor, one entry) or the new one (the
/// cursor at the second post, two entries), never a mix: registers verify
/// either way, a completed publication survives, and a fresh advance reaches
/// the literal fold of both rents. A crash before the commit marker keeps the
/// old state; the no-crash control publishes the new one.
#[test]
fn a_register_advance_crashed_at_every_commit_point_is_old_or_new_after_reopen() {
    register_advance_crash_matrix();
}

/// The runs of the register maintainer's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
fn register_advance_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1000 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                usd,
                ..
            } = prepared_fixture(&root, seed).await;
            let book_id = book.context().book_id;
            let context = book.context().clone();
            let mut second = request.clone();
            second.proposal.idempotency_key = b"prepared-rent-2".to_vec();
            second.proposal.description = book.seal_text(&cx, "second March rent").unwrap();
            book.post(&cx, request).await.unwrap().unwrap();
            book.advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap();
            let old = fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap();
            assert!(old.is_some(), "the first advance publishes a cursor");
            book.post(&cx, second.clone()).await.unwrap().unwrap();
            let journal = journal_entries(&book, &cx);
            let new = book.db.frontier().unwrap();
            let outcome = fa_registers::maintainer::advance_with_crash(
                &mut book.db,
                &cx,
                &context,
                &march,
                point,
            )
            .await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication. Either
            // way, a completed publication must survive the crash below.
            let published = outcome.is_ok();
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            assert!(
                journal_entries(&book, &cx) == journal,
                "{point:?}: a crashed advance changed the journal"
            );
            let cursor = fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap();
            let moved = if cursor == old {
                false
            } else if cursor == Some(new) {
                true
            } else {
                panic!("{point:?}: cursor {cursor:?} is neither {old:?} nor {new:?}")
            };
            if published {
                assert!(moved, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(moved, expected, "{point:?}");
            }
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}: the {} state does not verify",
                if moved { "new" } else { "old" }
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(fold.entries, 2, "{point:?}: {fold:?}");
            let cell = |code: &str| {
                fold.cells
                    .iter()
                    .find(|c| c.key.account == account_vid(book_id, code) && c.key.unit_id == usd.0)
                    .map(|c| (c.debits, c.credits, c.entry_count))
            };
            assert_eq!(cell("6000"), Some((300_000, 0, 2)), "{point:?}");
            assert_eq!(cell("1000"), Some((0, 300_000, 2)), "{point:?}");
            assert_eq!(
                fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap(),
                Some(new),
                "{point:?}: the fresh advance publishes the cursor at the second post"
            );
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "register_advance",
                case,
                seed,
                kept: moved,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// fa-0fl, scoreboard GEN-06 ("crash at every barrier … and recover"): every
/// barrier's crash-point matrix, run as one campaign. The post, the atomic
/// batch and the soft close crash between plan and commit (at the crash
/// points before the commit marker) and between commit and ack (after it);
/// the register maintainer crashes between consuming the journal's delta
/// and publishing its watermark. Each run recovers under its own matrix's
/// assertions, and every barrier is seen both losing its crashed
/// publication and keeping it.
///
/// It also produces FA-ART-LAB-02: the run count, the distinct (barrier,
/// case) cells run, the SHA-256 of the seeds, and one BLAKE3 digest per run
/// of its barrier, case, seed, outcome, head and March fold. The witness is
/// recomputed on every run and must equal the ledger row, so a manifest
/// this campaign did not produce fails here. After a deliberate change,
/// rerun with `--nocapture` and copy the printed fields into the manifest
/// and its ledger row.
#[test]
fn every_barrier_crashed_at_every_commit_point_recovers_as_fa_art_lab_02() {
    let runs: Vec<CrashObservation> = [
        post_crash_matrix(),
        batch_crash_matrix(),
        soft_close_crash_matrix(),
        register_advance_crash_matrix(),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_lab_campaign(
        "FA-ART-LAB-02",
        b"fa:lab-seeds:all-barriers:v1",
        b"fa:lab-witness:all-barriers:v1",
        &runs,
        &["batch", "post", "register_advance", "soft_close"],
    );
}

/// An fa-0fl crash campaign's coverage and its ledger row. Every run is a
/// distinct (barrier, case) cell, and each of `barriers` is seen with both
/// outcomes. The witness is computed from the runs: the SHA-256 of
/// `seed_domain` ‖ the run count ‖ each run's barrier, case and seed; the run
/// and cell counts; and one BLAKE3 digest under `witness_domain` per run of
/// its barrier, case, seed, outcome, head and March fold. It is printed,
/// then asserted equal to `id`'s ledger row.
fn assert_lab_campaign(
    id: &str,
    seed_domain: &[u8],
    witness_domain: &[u8],
    runs: &[CrashObservation],
    barriers: &[&'static str],
) {
    use fa_registry::evidence_artifacts::LabCampaignWitness;
    use std::collections::{BTreeMap, BTreeSet};

    let cells: BTreeSet<_> = runs.iter().map(|r| (r.barrier, r.case)).collect();
    assert_eq!(cells.len(), runs.len(), "a (barrier, case) cell ran twice");
    let mut outcomes = BTreeMap::<&str, BTreeSet<bool>>::new();
    for r in runs {
        outcomes.entry(r.barrier).or_default().insert(r.kept);
    }
    assert_eq!(
        outcomes,
        barriers
            .iter()
            .map(|barrier| (*barrier, BTreeSet::from([false, true])))
            .collect(),
        "every barrier must be seen with both outcomes"
    );

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut seeds = seed_domain.to_vec();
    seeds.extend_from_slice(&u32::try_from(runs.len()).unwrap().to_le_bytes());
    for r in runs {
        seeds.push(u8::try_from(r.barrier.len()).unwrap());
        seeds.extend_from_slice(r.barrier.as_bytes());
        seeds.push(r.case);
        seeds.extend_from_slice(&r.seed.to_le_bytes());
    }
    let witness = LabCampaignWitness {
        seed_manifest_sha256: hex(&fa_docket::intake::sha256(&seeds)),
        schedule_count: u64::try_from(runs.len()).unwrap(),
        explored_interleavings: u64::try_from(cells.len()).unwrap(),
        certificate_hashes_blake3: runs
            .iter()
            .map(|r| {
                hex(&fa_model::domain_digest(
                    witness_domain,
                    &[
                        r.barrier.as_bytes(),
                        &[r.case],
                        &r.seed.to_le_bytes(),
                        &[u8::from(r.kept)],
                        &r.head.0.to_le_bytes(),
                        &r.fold_digest,
                    ],
                ))
            })
            .collect(),
    };
    assert_lab_witness(id, witness);
}

/// Print a lab campaign's computed witness in the ledger's field syntax,
/// then require it to equal `id`'s row in `evidence_artifacts.toml`, so a
/// manifest the campaign did not produce fails its producing test.
fn assert_lab_witness(id: &str, witness: fa_registry::evidence_artifacts::LabCampaignWitness) {
    use fa_registry::evidence_artifacts::{ArtifactWitness, EvidenceArtifacts};

    println!(
        "{id} witness:\nseed_manifest_sha256 = \"{}\"\nschedule_count = {}\nexplored_interleavings = {}\ncertificate_hashes_blake3 = [{}]",
        witness.seed_manifest_sha256,
        witness.schedule_count,
        witness.explored_interleavings,
        witness
            .certificate_hashes_blake3
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let ledger = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    let row = ledger
        .get(id)
        .unwrap_or_else(|| panic!("{id}: no ledger row"));
    assert_eq!(
        row.witness,
        ArtifactWitness::LabCampaign(witness),
        "{id} is not what this campaign observed"
    );
}

/// Three timed holds in March, due: the anchor tick, three `Pending` posts
/// with a 5 ns timeout, then a corroborated tick 10 ns later, under which a
/// sweep may expire them as the book's `System` principal.
struct TimedHolds {
    fixture: PreparedFixture,
    holds: Vec<fa_model::EntryRef>,
    sweeper: Capability,
}

async fn timed_holds(root: &Cx, seed: u64) -> TimedHolds {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let mut fixture = prepared_fixture(root, seed).await;
    let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
    let system = fa_journal::rows::system_principal(fixture.book.context().book_id);
    let sweeper = Capability::new(
        system,
        fa_policy::Profile::System,
        &[fa_policy::Op::Post],
        system,
    )
    .unwrap();
    let march_ns =
        u64::try_from(DateDay::from_ymd(2026, 3, 15).unwrap().0).unwrap() * 86_400_000_000_000;
    fixture
        .book
        .record_tick(&cx, march_ns, true, &witness)
        .await
        .unwrap()
        .unwrap();
    let mut holds = Vec::new();
    for i in 0..3 {
        let mut hold = fixture.request.clone();
        hold.proposal.class = EntryClass::PENDING;
        hold.proposal.idempotency_key = format!("timed-hold-{i}").into_bytes();
        hold.proposal.pending = Some(fa_model::Pending {
            timeout_ns: Some(5),
            resolution_of: None,
            disposition: None,
        });
        let posted = fixture.book.post(&cx, hold).await.unwrap().unwrap();
        holds.push(posted.entry_ref());
    }
    fixture
        .book
        .record_tick(&cx, march_ns + 10, true, &witness)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 3);
    TimedHolds {
        fixture,
        holds,
        sweeper,
    }
}

/// How many of `holds` have their one resolution (plan §5.4: a pending
/// entry's resolution identity is derived from it).
fn resolved(book: &LabBook, holds: &[fa_model::EntryRef]) -> usize {
    holds
        .iter()
        .filter(|hold| {
            book.db
                .vertex(fa_journal::rows::resolution_vid(hold.vid))
                .unwrap()
                .is_some()
        })
        .count()
}

/// fa-0fl, the crash-point matrix for the expiry sweep (plan §5.4,
/// scoreboard G2-04): three timed holds are due, and the sweep's one batch
/// publication crashes at each of the substrate's seven commit crash points;
/// the fault VFS then loses every unsynced byte and the book reopens. All
/// three holds are expired (three `Expires` resolutions and the batch's
/// `SweepControl` entry) or none is, never a partial batch; registers,
/// projections and periods verify either way; a completed publication
/// survives; and a rerun of the sweep expires exactly what the crash left
/// due, so every hold ends resolved exactly once. A crash before the commit
/// marker expires nothing; the control expires all three.
#[test]
fn an_expiry_sweep_crashed_at_every_commit_point_expires_all_or_none_after_reopen() {
    expiry_sweep_crash_matrix();
}

/// The runs of the expiry sweep's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-03 reuses them.
fn expiry_sweep_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1100 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let TimedHolds {
                fixture:
                    PreparedFixture {
                        mut book,
                        vfs,
                        march,
                        ..
                    },
                holds,
                sweeper,
            } = timed_holds(&root, seed).await;
            let before = journal_entries(&book, &cx);
            let outcome = book.sweep_expiry_with_crash(&cx, &sweeper, 3, point).await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication. Either
            // way, a completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(Some(_))));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let expired = match (resolved(&book, &holds), book.due_holds(&cx).unwrap().len()) {
                (0, 3) => false,
                (3, 0) => true,
                other => {
                    panic!("{point:?}: {other:?} (resolved, still due) of the batch's 3 holds")
                }
            };
            if published {
                assert!(expired, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(expired, expected, "{point:?}");
            }
            assert_eq!(
                after.len() - before.len(),
                if expired { 4 } else { 0 },
                "{point:?}: three resolutions and the SweepControl entry, or nothing"
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(
                fold.pending.is_empty(),
                expired,
                "{point:?}: March's reservations are released exactly when its holds expired: {fold:?}"
            );
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let rerun = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
            assert_eq!(
                rerun.map(|batch| batch.expired.len()),
                if expired { None } else { Some(3) },
                "{point:?}: the rerun expires exactly what the crash left due"
            );
            assert!(book.due_holds(&cx).unwrap().is_empty(), "{point:?}");
            assert_eq!(resolved(&book, &holds), 3, "{point:?}");
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 4);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(fold.pending.is_empty(), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "expiry_sweep",
                case,
                seed,
                kept: expired,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// fa-0fl, a manual void racing the expiry sweep (plan §5.4, FA-INV-08: a
/// pending entry is resolved at most once). The void of the first of three
/// due holds is prepared while the hold is live, and the two commits land
/// in both orders. When the void commits first, the sweep expires only the
/// other two, and the void's retry is its recorded outcome. When the sweep
/// commits first it expires all three; the prepared void's witness of the
/// hold has moved, so its commit is a conflict that writes nothing
/// (FA-REF-030, exit 6), and the re-plan its fix names finds the hold
/// already resolved (FA-REF-062, exit 6). Either way every hold has exactly
/// one resolution, the winner's, and registers, projections and periods
/// verify.
#[test]
fn a_manual_void_and_the_expiry_sweep_resolve_each_hold_exactly_once_in_both_orders() {
    void_and_sweep_orders();
}

/// The runs of the void-vs-sweep orders above (case 0: the void commits
/// first; case 1: the sweep does); FA-ART-LAB-03 reuses them.
fn void_and_sweep_orders() -> Vec<CrashObservation> {
    (0u8..2)
        .map(|case| {
            let seed = 1200 + u64::from(case);
            under_lab(seed, move |root| async move {
                let cx = PurposeContexts::narrow_runtime_root(&root);
                let TimedHolds {
                    fixture:
                        PreparedFixture {
                            mut book,
                            request,
                            march,
                            ..
                        },
                    holds,
                    sweeper,
                } = timed_holds(&root, seed).await;
                let mut void = request.clone();
                void.proposal.class = EntryClass::RESOLUTION;
                void.proposal.idempotency_key = b"manual-void".to_vec();
                void.proposal.description = book
                    .seal_text(&cx, "manual void of the first timed hold")
                    .unwrap();
                void.proposal.legs = Vec::new();
                void.proposal.unit_totals = Vec::new();
                void.proposal.control = Some(fa_model::ControlPayload::ReservationRelease);
                void.proposal.pending = Some(fa_model::Pending {
                    timeout_ns: None,
                    resolution_of: Some(holds[0]),
                    disposition: Some(fa_model::Disposition::Voids),
                });
                let prepared = prepare_fixture_post(&mut book, &cx, void.clone());
                let void_first = case == 0;
                let before = journal_entries(&book, &cx);
                let (voided, swept) = if void_first {
                    let voided = prepared.commit(&mut book.db, &cx).await.unwrap();
                    let swept = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
                    (voided, swept)
                } else {
                    let swept = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
                    let voided = prepared.commit(&mut book.db, &cx).await.unwrap();
                    (voided, swept)
                };
                let swept = swept.expect("due holds remain for the sweep");
                let expired: Vec<_> = swept.expired.iter().map(|(hold, _)| *hold).collect();
                if void_first {
                    assert!(matches!(voided, Ok(Posted::Committed { .. })), "{voided:?}");
                    assert_eq!(expired, holds[1..], "the sweep skips the voided hold");
                } else {
                    // The void's plan read the hold before the sweep resolved
                    // it, so its witness moved: a conflict that writes nothing.
                    let refusal = voided.unwrap_err();
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        ("FA-REF-030", 6),
                        "{refusal:?}"
                    );
                    assert_eq!(expired, holds, "the sweep expires all three");
                }
                // The retry its refusal names: the recorded void, or a re-plan
                // that finds the hold already resolved by the sweep.
                let retried = book.post(&cx, void).await.unwrap();
                if void_first {
                    assert!(
                        matches!(retried, Ok(Posted::AlreadyRecorded { .. })),
                        "{retried:?}"
                    );
                } else {
                    let refusal = retried.unwrap_err();
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        ("FA-REF-062", 6),
                        "{refusal:?}"
                    );
                }
                assert_eq!(
                    journal_entries(&book, &cx).len(),
                    before.len() + 4,
                    "three resolutions and the SweepControl entry, whoever won"
                );
                let first = book
                    .read_entry(&cx, fa_journal::rows::resolution_vid(holds[0].vid))
                    .unwrap()
                    .expect("the first hold's one resolution")
                    .0;
                let disposition = first.proposal.pending.and_then(|p| p.disposition);
                assert_eq!(
                    matches!(disposition, Some(fa_model::Disposition::Voids)),
                    void_first,
                    "{disposition:?}"
                );
                assert_eq!(resolved(&book, &holds), 3);
                assert!(book.due_holds(&cx).unwrap().is_empty());
                let fold = book
                    .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                    .await
                    .unwrap()
                    .unwrap()
                    .fold;
                assert!(fold.pending.is_empty(), "{fold:?}");
                assert!(book.verify_registers(&cx, &march).unwrap().is_green());
                assert_journal_verifies(&book, &cx, None);
                CrashObservation {
                    barrier: "void_vs_sweep",
                    case,
                    seed,
                    kept: void_first,
                    head: book.head(&cx).unwrap(),
                    fold_digest: fold.fold_digest,
                }
            })
        })
        .collect()
}

/// fa-0fl, scoreboard G2-04 ("two-phase entries with expiry sweeps under
/// lab"): the expiry sweep's crash-point matrix and the void-vs-sweep
/// orders, run as one campaign under the lab runtime and its fault VFS.
/// Every run ends with each timed hold resolved exactly once, and both
/// barriers are seen with each outcome: a crashed sweep that kept its batch
/// and one that lost it, a void that won and one that lost.
///
/// It also produces FA-ART-LAB-03: the run count, the distinct (barrier,
/// case) cells run, the SHA-256 of the seeds, and one BLAKE3 digest per run
/// of its barrier, case, seed, outcome, head and March fold. The witness is
/// recomputed on every run and must equal the ledger row; after a
/// deliberate change, rerun with `--nocapture` and copy the printed fields
/// into the manifest and its ledger row.
#[test]
fn two_phase_holds_expire_exactly_once_under_lab_as_fa_art_lab_03() {
    let runs: Vec<CrashObservation> = [expiry_sweep_crash_matrix(), void_and_sweep_orders()]
        .into_iter()
        .flatten()
        .collect();
    assert_lab_campaign(
        "FA-ART-LAB-03",
        b"fa:lab-seeds:two-phase-expiry:v1",
        b"fa:lab-witness:two-phase-expiry:v1",
        &runs,
        &["expiry_sweep", "void_vs_sweep"],
    );
}

/// One Genesis run's durable results, independent of the runtime and
/// filesystem it ran on: the head after the idempotent retry, BLAKE3 of the
/// replayed trial balance's canonical bytes and of its certificate's, and
/// March's fold digest.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GenesisOutcome {
    head: CommitSeq,
    tb_blake3: [u8; 32],
    certificate_blake3: [u8; 32],
    fold_digest: [u8; 32],
}

/// What a Genesis run's first half hands its reopened second half.
struct GenesisBeforeCrash {
    rent: PostRequest,
    rent_ref: fa_model::EntryRef,
    march: String,
    fold: Fold,
    certified: crate::CertifiedTrialBalance,
}

const GENESIS_KEYS: u8 = 0x47;

/// Plan §19's Genesis slice (scoreboard GEN-01 … GEN-05 and GEN-07 …
/// GEN-10) on the runtime and filesystem the caller supplies, up to the
/// crash. The book is dropped on return.
async fn genesis_until_crash<V: Vfs + Clone>(
    cx: &PurposeContexts,
    vfs: V,
    dir: &Path,
    seed: u64,
) -> GenesisBeforeCrash {
    let book_id = Id128([GENESIS_KEYS; 16]);
    let (spec, usd) = spec(book_id);
    // GEN-01: create a book.
    let mut book = AsyncBook::create_with_vfs(
        cx,
        vfs,
        dir,
        BookKeys::for_development(GENESIS_KEYS),
        spec,
        Entropy::deterministic(seed),
    )
    .await
    .expect("GEN-01: create the book");
    let principal = VId(1);
    let schema = Capability::embedded(principal, &["schema_change"]).unwrap();
    let close = Capability::embedded(principal, &["close"]).unwrap();
    // GEN-02: the chart and calendar, as journaled schema effects.
    book.install_chart(
        cx,
        &chart(usd),
        principal,
        DateDay::from_ymd(2026, 2, 1).unwrap(),
        b"genesis-chart",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    let (_, periods) = book
        .create_periods(cx, 2026, principal, &schema)
        .await
        .unwrap()
        .unwrap();
    let period = |day: DateDay| {
        periods
            .iter()
            .find(|p| p.kind == PeriodKind::Normal && p.contains(day))
            .expect("a normal period")
            .code
            .clone()
    };
    let february_day = DateDay::from_ymd(2026, 2, 15).unwrap();
    let march_day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let (february, march) = (period(february_day), period(march_day));
    for (code, key) in [
        (&february, &b"open-february"[..]),
        (&march, &b"open-march"[..]),
    ] {
        book.transition_period(cx, code, PeriodTransition::Open, principal, 1, key, &close)
            .await
            .unwrap()
            .unwrap();
    }
    let document = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"Invoices: February and March rent, USD 1500.00 each".to_vec(),
    };
    book.add_document(cx, &document).await.unwrap().unwrap();
    let evidence = document.evidence_ref(1);
    let poster = Capability::embedded(principal, &["post"]).unwrap();
    // A rent entry: `debit` cents to 6000, `credit` cents from 1000.
    let request = |description, day: DateDay, key: &[u8], debit: i128, credit: i128| {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, debit),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, credit),
            ),
        ];
        PostRequest {
            proposal: EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description,
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: vec![evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            },
            approvals: Vec::new(),
            plan_certificate: None,
            capability: poster.clone(),
        }
    };
    // February's rent, then February soft-closed and closed: GEN-10's
    // Closed period.
    let description = book.seal_text(cx, "February rent").unwrap();
    book.post(
        cx,
        request(
            description,
            february_day,
            b"genesis-february-rent",
            150_000,
            150_000,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    for (transition, key) in [
        (PeriodTransition::SoftClose, &b"soft-close-february"[..]),
        (PeriodTransition::Close, &b"close-february"[..]),
    ] {
        book.transition_period(cx, &february, transition, principal, 1, key, &close)
            .await
            .unwrap()
            .unwrap();
    }
    // GEN-03: a balanced two-leg entry through admit, resolve, laws, plan
    // and commit.
    let description = book.seal_text(cx, "March rent").unwrap();
    let rent = request(
        description,
        march_day,
        b"genesis-march-rent",
        150_000,
        150_000,
    );
    let posted = book.post(cx, rent.clone()).await.unwrap().unwrap();
    assert!(
        matches!(posted, Posted::Committed { .. }),
        "GEN-03: {posted:?}"
    );
    let head = book.head(cx).unwrap();
    // GEN-09: an unbalanced proposal is refused with exit 3 and the
    // per-unit imbalance, and nothing is written.
    let description = book.seal_text(cx, "unbalanced rent").unwrap();
    let refusal = book
        .post(
            cx,
            request(
                description,
                march_day,
                b"genesis-unbalanced",
                120_000,
                119_999,
            ),
        )
        .await
        .unwrap()
        .expect_err("GEN-09: an unbalanced proposal posted");
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-001", fa_journal::exit::REFUSAL),
        "GEN-09: {refusal:?}"
    );
    assert!(
        refusal
            .message
            .contains("debits 1200.00 USD ≠ credits 1199.99 USD (difference 0.01 USD)"),
        "GEN-09: {}",
        refusal.message
    );
    assert_eq!(book.head(cx).unwrap(), head, "GEN-09 wrote");
    // GEN-10: an Original into the Closed period is refused with exit 7 and
    // its matrix cell, even under `post_closed`, and nothing is written.
    let description = book.seal_text(cx, "late February rent").unwrap();
    let mut late = request(description, february_day, b"genesis-late", 150_000, 150_000);
    late.capability = Capability::embedded(principal, &["post", "post_closed"]).unwrap();
    let refusal = book
        .post(cx, late)
        .await
        .unwrap()
        .expect_err("GEN-10: an Original posted into a Closed period");
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-010", fa_journal::exit::SAFETY),
        "GEN-10: {refusal:?}"
    );
    assert!(
        refusal.cite.contains("Original") && refusal.cite.contains("Closed"),
        "GEN-10: {}",
        refusal.cite
    );
    assert_eq!(book.head(cx).unwrap(), head, "GEN-10 wrote");
    // GEN-04: the derived legs exist and equal the payload.
    let projections = book.verify_projections(cx, None).unwrap();
    assert!(projections.is_green(), "GEN-04: {projections:?}");
    assert_eq!(projections.legs_checked, 4, "GEN-04: {projections:?}");
    // GEN-05: the register maintainer advances and balance = fold.
    let maintainer = maintenance_capability(principal);
    book.advance_registers(cx, principal, &maintainer, &february)
        .await
        .unwrap()
        .unwrap();
    let fold = book
        .advance_registers(cx, principal, &maintainer, &march)
        .await
        .unwrap()
        .unwrap()
        .fold;
    assert_rent_cells(&fold, book_id, usd, false);
    assert_eq!(fold, book.fold_period(cx, &march).unwrap(), "GEN-05");
    // GEN-07: the certified trial balance.
    let certified = book
        .certify_trial_balance(
            cx,
            crate::TrialBalanceSelection::Periods(vec![february.clone(), march.clone()]),
            None,
        )
        .unwrap()
        .unwrap();
    assert!(
        certified.report.is_balanced(),
        "GEN-07: {:?}",
        certified.report
    );
    // GEN-08: `verify registers` is green.
    for code in [&february, &march] {
        assert!(
            book.verify_registers(cx, code).unwrap().is_green(),
            "GEN-08: {code}"
        );
    }
    GenesisBeforeCrash {
        rent,
        rent_ref: posted.entry_ref(),
        march,
        fold,
        certified,
    }
}

/// The Genesis slice's GEN-06 recovery and GEN-11 on the reopened book:
/// the entry is whole, its retry is recorded once, registers and
/// projections verify, and the trial balance's certificate replays to the
/// same bytes.
async fn genesis_after_reopen<V: Vfs + Clone>(
    cx: &PurposeContexts,
    vfs: V,
    dir: &Path,
    seed: u64,
    before: GenesisBeforeCrash,
) -> GenesisOutcome {
    let mut book = AsyncBook::open_with_vfs(
        cx,
        vfs,
        dir,
        BookKeys::for_development(GENESIS_KEYS),
        Entropy::deterministic(seed),
    )
    .await
    .expect("GEN-06: reopen after the crash");
    let (entry, _) = book
        .read_entry(cx, before.rent_ref.vid)
        .unwrap()
        .expect("GEN-06: the committed entry survived");
    assert_eq!(entry.entry_digest, before.rent_ref.entry_digest, "GEN-06");
    assert_eq!(
        book.fold_period(cx, &before.march).unwrap(),
        before.fold,
        "GEN-06"
    );
    let head = book.head(cx).unwrap();
    let retried = book.post(cx, before.rent).await.unwrap().unwrap();
    assert!(
        matches!(retried, Posted::AlreadyRecorded { .. }),
        "GEN-06: {retried:?}"
    );
    assert_eq!(book.head(cx).unwrap(), head, "the idempotent retry wrote");
    assert!(
        book.verify_registers(cx, &before.march).unwrap().is_green(),
        "GEN-08 after the reopen"
    );
    assert!(
        book.verify_projections(cx, None).unwrap().is_green(),
        "GEN-04 after the reopen"
    );
    // GEN-11: the certificate replays to the trial balance's bytes.
    let replayed = book
        .replay_trial_balance(cx, &before.certified.certificate)
        .unwrap()
        .unwrap();
    let bytes = replayed.canonical_bytes().unwrap();
    assert_eq!(
        bytes,
        before.certified.report.canonical_bytes().unwrap(),
        "GEN-11"
    );
    GenesisOutcome {
        head,
        tb_blake3: fa_model::domain_digest(b"fa:lab-genesis:trial-balance:v1", &[&bytes]),
        certificate_blake3: fa_model::domain_digest(
            b"fa:lab-genesis:certificate:v1",
            &[&before.certified.certificate.canonical_bytes().unwrap()],
        ),
        fold_digest: before.fold.fold_digest,
    }
}

/// One Genesis run under the lab runtime over a fault VFS: seeded sync
/// latency, and a crash that loses every directory entry no sync fenced.
/// Returns its outcome and its trace fingerprint.
fn genesis_under_lab(seed: u64) -> (GenesisOutcome, u64) {
    let (outcome, trace) = lab_outcome_and_trace(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                seed,
                latency: Trigger::PerMille(500),
                latency_micros: 1 + seed % 7,
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
            root,
        );
        let dir = Path::new("./genesis-book");
        let before = genesis_until_crash(&cx, vfs.clone(), dir, seed).await;
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        genesis_after_reopen(&cx, vfs, dir, seed, before).await
    });
    (
        outcome.expect("join lab task").expect("task finished"),
        trace,
    )
}

/// The same Genesis run live: the production runtime over the host
/// filesystem, in a fresh temporary directory. A live run cannot lose
/// power, so its crash is a process restart: the handle is dropped and the
/// book reopens from disk.
fn genesis_live(seed: u64) -> GenesisOutcome {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fa-genesis-live-{}-{seed}-{suffix}",
        std::process::id()
    ));
    let before = runtime.block_on(genesis_until_crash(&cx, UnixVfs::new(), &dir, seed));
    let outcome = runtime.block_on(genesis_after_reopen(
        &cx,
        UnixVfs::new(),
        &dir,
        seed,
        before,
    ));
    std::fs::remove_dir_all(&dir).unwrap();
    outcome
}

/// fa-0fl, scoreboard G1-01: "Genesis slice green under lab and live".
/// Every Genesis row (GEN-01 … GEN-11) runs at the facade:
/// - under the lab runtime over a fault VFS for 32 seeds (seeded sync
///   latency; the crash loses every unfenced directory entry);
/// - live for 4 of those seeds: the production runtime over the host
///   filesystem, with a process restart in place of the crash.
///
/// Every run is green. A rerun lab seed is the same run, trace included.
/// Each live run's head, trial balance bytes, certificate bytes and March
/// fold equal its lab seed's.
///
/// It also produces FA-ART-LAB-04:
/// - the run count;
/// - the number of distinct lab trace fingerprints (the schedules the lab
///   actually explored);
/// - the SHA-256 of the (mode, seed) list;
/// - one BLAKE3 digest per run of its mode, seed, head, trial balance,
///   certificate and fold.
///
/// The witness is recomputed on every run and must equal the ledger row.
/// After a deliberate change, rerun with `--nocapture` and copy the printed
/// fields into the manifest and its ledger row.
#[test]
fn genesis_slice_is_green_under_lab_and_live_as_fa_art_lab_04() {
    use fa_registry::evidence_artifacts::LabCampaignWitness;
    use std::collections::BTreeSet;

    let mut runs = Vec::new();
    let mut traces = BTreeSet::new();
    for seed in 1..=32 {
        let (outcome, trace) = genesis_under_lab(seed);
        if seed == 1 {
            assert_eq!(
                genesis_under_lab(seed),
                (outcome.clone(), trace),
                "a rerun lab seed must be the same run"
            );
        }
        traces.insert(trace);
        runs.push(("lab", seed, outcome));
    }
    for seed in 1..=4 {
        let live = genesis_live(seed);
        let lab = runs
            .iter()
            .find(|(mode, s, _)| *mode == "lab" && *s == seed)
            .map(|(_, _, outcome)| outcome.clone())
            .expect("the lab ran this seed");
        assert_eq!(live, lab, "seed {seed}: live and lab disagree");
        runs.push(("live", seed, live));
    }

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut seeds = b"fa:lab-seeds:genesis-lab-and-live:v1".to_vec();
    seeds.extend_from_slice(&u32::try_from(runs.len()).unwrap().to_le_bytes());
    for (mode, seed, _) in &runs {
        seeds.push(u8::try_from(mode.len()).unwrap());
        seeds.extend_from_slice(mode.as_bytes());
        seeds.extend_from_slice(&seed.to_le_bytes());
    }
    assert_lab_witness(
        "FA-ART-LAB-04",
        LabCampaignWitness {
            seed_manifest_sha256: hex(&fa_docket::intake::sha256(&seeds)),
            schedule_count: u64::try_from(runs.len()).unwrap(),
            explored_interleavings: u64::try_from(traces.len()).unwrap(),
            certificate_hashes_blake3: runs
                .iter()
                .map(|(mode, seed, outcome)| {
                    hex(&fa_model::domain_digest(
                        b"fa:lab-witness:genesis-lab-and-live:v1",
                        &[
                            mode.as_bytes(),
                            &seed.to_le_bytes(),
                            &outcome.head.0.to_le_bytes(),
                            &outcome.tb_blake3,
                            &outcome.certificate_blake3,
                            &outcome.fold_digest,
                        ],
                    ))
                })
                .collect(),
        },
    );
}

#[test]
fn prepared_transition_rechecks_its_capability_expiry_without_rejecting_unrelated_commits() {
    for expires_in in [1, 3] {
        under_lab(71 + expires_in, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut fixture = prepared_fixture(&root, 71 + expires_in).await;
            let basis = fixture.book.head(&cx).unwrap();
            let capability = Capability::embedded(VId(1), &["close"])
                .unwrap()
                .expiring_at(CommitSeq(basis.0 + expires_in));
            let prepared = prepare_fixture_transition(
                &mut fixture.book,
                &cx,
                &fixture.march,
                PeriodTransition::SoftClose,
                &capability,
            );
            assert_eq!(prepared.basis(), basis);
            unrelated_document(&mut fixture.book, &cx).await;
            let before = fixture.book.head(&cx).unwrap();
            assert_eq!(before, CommitSeq(basis.0 + 1));
            let entries = journal_entries(&fixture.book, &cx);
            let result = prepared.commit(&mut fixture.book.db, &cx).await.unwrap();
            let expected_state = if expires_in == 1 {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-014", 7));
                assert_eq!(fixture.book.head(&cx).unwrap(), before);
                assert_eq!(journal_entries(&fixture.book, &cx), entries);
                fa_time::PeriodState::Open
            } else {
                assert_eq!(result.unwrap().recorded_at, CommitSeq(before.0 + 1));
                assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 1);
                fa_time::PeriodState::SoftClosed
            };
            assert_eq!(
                fixture
                    .book
                    .periods(&cx)
                    .unwrap()
                    .iter()
                    .find(|p| p.code == fixture.march)
                    .unwrap()
                    .state,
                expected_state
            );
        });
    }
}

#[test]
fn prepared_post_and_transition_conflict_when_their_acting_capability_is_revoked() {
    under_lab(81, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 81).await;
        let capability = Capability::embedded(VId(1), &["post", "close"]).unwrap();
        fixture.request.capability = capability.clone();
        let request = fixture.request.clone();
        let basis = fixture.book.head(&cx).unwrap();
        let before_entries = journal_entries(&fixture.book, &cx);
        let post = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
        let transition = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.march,
            PeriodTransition::SoftClose,
            &capability,
        );
        assert_eq!((post.basis(), transition.basis()), (basis, basis));
        let context = fixture.book.context().clone();
        let revocation = fa_journal::RevocationRequest {
            capability: Capability::embedded(VId(2), &["issue_capability"]).unwrap(),
            revoked: capability.commitment().unwrap(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            idempotency_key: b"revoke-prepared-actor".to_vec(),
            description: fixture
                .book
                .seal_text(&cx, "revoke prepared actor")
                .unwrap(),
        };
        let revoked =
            fa_journal::revoke_capability(&mut fixture.book.db, &cx, &context, revocation)
                .await
                .unwrap()
                .unwrap();
        assert!(!revoked.already_recorded);
        assert_eq!(revoked.recorded_at, CommitSeq(basis.0 + 1));
        let after_revocation = journal_entries(&fixture.book, &cx);
        assert_eq!(after_revocation.len(), before_entries.len() + 1);
        assert!(after_revocation.iter().any(|(vid, entry, at)| {
            *vid == revoked.control_entry
                && *at == revoked.recorded_at
                && entry.proposal.class == EntryClass::POLICY_CONTROL
        }));

        // Both preparations retain the original absent-revocation
        // witness. Neither may silently adopt authority from a new basis.
        let post_refusal = post
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((post_refusal.code, post_refusal.exit), ("FA-REF-030", 6));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        let transition_refusal = transition
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (transition_refusal.code, transition_refusal.exit),
            ("FA-REF-030", 6)
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);

        // Fresh preparation observes the journaled revocation and names
        // that refusal, without appending either abandoned operation.
        let refusal = fa_journal::post::prepare_post(&mut fixture.book.db, &cx, &context, request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        let description = fixture
            .book
            .seal_text(&cx, "fresh revoked transition")
            .unwrap();
        let refusal = fa_journal::period::prepare_transition(
            &mut fixture.book.db,
            &cx,
            &context,
            &fixture.march,
            PeriodTransition::SoftClose,
            VId(1),
            1,
            b"fresh-revoked-transition",
            description,
            &capability,
            &[],
        )
        .unwrap()
        .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.march)
                .unwrap()
                .state,
            fa_time::PeriodState::Open
        );
        let fold = fixture.book.fold_period(&cx, &fixture.march).unwrap();
        assert_eq!(fold.entries, 0);
        assert!(fold.cells.is_empty() && fold.pending.is_empty());
    });
}

#[test]
fn prepared_open_conflicts_with_a_new_due_schedule_and_fresh_open_mints_once() {
    under_lab(83, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 83).await;
        let april_day = DateDay::from_ymd(2026, 4, 1).unwrap();
        let context = fixture.book.context().clone();
        let tick = fa_journal::TickRequest {
            observed_utc_ns: u64::try_from(april_day.0).unwrap() * 86_400_000_000_000,
            source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok: true,
            principal_ref: VId(1),
            capability: Capability::embedded(VId(1), &["witness"]).unwrap(),
            idempotency_key: b"april-tick".to_vec(),
            description: fixture.book.seal_text(&cx, "April begins").unwrap(),
        };
        fa_journal::record_tick(&mut fixture.book.db, &cx, &context, tick)
            .await
            .unwrap()
            .unwrap();
        // The fresh Open mints the due reversal, so the opener must also be
        // able to post it; a close-only Open is refused atomically.
        let capability = Capability::embedded(VId(1), &["close", "post"]).unwrap();
        let prepared = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.april,
            PeriodTransition::Open,
            &capability,
        );
        let basis = prepared.basis();
        fixture.request.proposal.class = EntryClass::ADJUSTING;
        fixture.request.proposal =
            fa_journal::with_auto_reverse(fixture.request.proposal, april_day);
        let original = fixture
            .book
            .post(&cx, fixture.request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.recorded_at(), CommitSeq(basis.0 + 1));
        let before = fixture.book.head(&cx).unwrap();
        let entries = journal_entries(&fixture.book, &cx);
        let refusal = prepared
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.april)
                .unwrap()
                .state,
            fa_time::PeriodState::Future
        );
        // Opening the period also mints the due reversal. Close authority
        // alone must not authorize that posting or publish the transition.
        let description = fixture.book.seal_text(&cx, "close-only Open").unwrap();
        let refusal = fa_journal::period::prepare_transition(
            &mut fixture.book.db,
            &cx,
            &context,
            &fixture.april,
            PeriodTransition::Open,
            VId(1),
            1,
            b"close-only-open",
            description,
            &Capability::embedded(VId(1), &["close"]).unwrap(),
            &[],
        )
        .unwrap()
        .expect_err("a due reversal requires post authority");
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.april)
                .unwrap()
                .state,
            fa_time::PeriodState::Future
        );
        let fresh = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.april,
            PeriodTransition::Open,
            &capability,
        );
        let opened = fresh
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap();
        assert!(opened.blocked.is_empty());
        assert_eq!(opened.minted.len(), 1);
        assert_eq!(opened.minted[0].0, original.entry_ref());
        let (reversal, at) = fixture
            .book
            .read_entry(&cx, opened.minted[0].1.vid)
            .unwrap()
            .unwrap();
        assert_eq!(at, opened.recorded_at);
        assert_eq!(reversal.entry_digest, opened.minted[0].1.entry_digest);
        assert_eq!(reversal.proposal.class, EntryClass::REVERSAL);
        assert_eq!(reversal.proposal.effective_date, april_day);
        assert_eq!(reversal.proposal.supersession.len(), 1);
        assert_eq!(
            reversal.proposal.supersession[0].target,
            original.entry_ref()
        );
        assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 2);
        for (period, reversed) in [(&fixture.march, false), (&fixture.april, true)] {
            let fold = fixture
                .book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), period)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, context.book_id, fixture.usd, reversed);
            assert_eq!(
                fold.watermark,
                Some(if reversed {
                    opened.recorded_at
                } else {
                    original.recorded_at()
                })
            );
            assert_eq!(fold, fixture.book.fold_period(&cx, period).unwrap());
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, period)
                    .unwrap()
                    .is_green()
            );
        }
        let before = fixture.book.head(&cx).unwrap();
        assert!(
            fixture
                .book
                .transition_period(
                    &cx,
                    &fixture.april,
                    PeriodTransition::Open,
                    VId(1),
                    1,
                    b"second-open",
                    &capability,
                )
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(
            journal_entries(&fixture.book, &cx)
                .iter()
                .filter(|(_, entry, _)| entry.proposal.class == EntryClass::REVERSAL)
                .count(),
            1
        );
    });
}

#[test]
fn denied_manual_sweep_does_not_advance_index_or_frontier() {
    use fa_journal::refusal::code;
    use fa_policy::{Op, Profile};

    let book_id = Id128([90; 16]);
    let (mut spec, _) = spec(book_id);
    spec.time_zone_policy = Some(fa_journal::TimeZonePolicy::Utc);
    let mut book = Book::create_memory(
        BookKeys::for_development(90),
        spec,
        Entropy::deterministic(90),
    )
    .unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
    let observed = fa_time::UtcInstant::parse("2026-03-15T12:00:00Z")
        .unwrap()
        .unix_ns();
    runtime
        .block_on(book.record_tick(&cx, observed, true, &witness))
        .unwrap()
        .unwrap();
    let system = fa_journal::rows::system_principal(book_id);
    let authorized = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    let denied = Capability::new(VId(1), Profile::System, &[Op::Post], system).unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let before = book.head().unwrap();
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );
    assert_eq!(
        book.sweep_now(&denied, 16).unwrap().unwrap_err().code,
        code::CAPABILITY
    );
    assert_eq!(
        book.sweep_now(&authorized, 0).unwrap().unwrap_err().code,
        code::STRUCTURE
    );
    assert_eq!(book.head().unwrap(), before);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    // Advancing a cold index first would consume the only recorded frontier
    // at which this capability is current.
    let expiring = authorized.clone().expiring_at(CommitSeq(before.0 + 1));
    let outcome = book.sweep_now(&expiring, 16).unwrap().unwrap();
    assert_eq!(outcome, fa_journal::Swept::default());
    let index = book.verify_sweep_index(&reader).unwrap().unwrap();
    assert!(index.index_present && index.is_green());

    runtime
        .block_on(book.record_tick(&cx, observed + 1, false, &witness))
        .unwrap()
        .unwrap();
    let before = book.head().unwrap();
    assert_eq!(
        book.sweep_now(&authorized, 16).unwrap().unwrap_err().code,
        code::TICK_UNCORROBORATED
    );
    assert_eq!(book.head().unwrap(), before);
    assert_eq!(
        book.verify_sweep_index(&reader).unwrap().unwrap().through,
        index.through
    );
}

#[test]
fn manual_sweep_preserves_progress_at_executor_expiry_without_advancing_index() {
    use fa_policy::{Op, Profile};

    let (mut book, _, _, rent) = certified_fixture();
    let anchor = fa_time::UtcInstant::parse("2026-03-15T12:00:00Z")
        .unwrap()
        .unix_ns();
    certificate_tick(&mut book, anchor, true);
    let mut proposal = book.read_entry(rent).unwrap().unwrap().0.proposal;
    proposal.class = EntryClass::PENDING;
    proposal.idempotency_key = b"finite-executor-hold".to_vec();
    proposal.pending = Some(fa_model::Pending {
        timeout_ns: Some(5),
        resolution_of: None,
        disposition: None,
    });
    let hold = book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    certificate_tick(&mut book, anchor + 10, true);
    let system = fa_journal::rows::system_principal(book.context().book_id);
    let executor = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let stop_at = CommitSeq(book.head().unwrap().0 + 1);
    let expiring = executor.clone().expiring_at(stop_at);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    let (swept, index_through) = book
        .sweep_now_with_index_watermark(&expiring, 16)
        .unwrap()
        .unwrap();
    assert_eq!(index_through, None);
    let [batch] = swept.expiry.as_slice() else {
        panic!("expected one expiry batch: {swept:?}");
    };
    assert_eq!(batch.expired.len(), 1);
    assert_eq!(batch.expired[0].0, hold);
    assert_eq!(batch.recorded_at, stop_at);
    assert_eq!(
        swept.stopped.unwrap().code,
        fa_policy::denial::code::EXPIRED
    );
    assert_eq!(book.head().unwrap(), stop_at);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    let (swept, index_through) = book
        .sweep_now_with_index_watermark(&executor, 16)
        .unwrap()
        .unwrap();
    assert_eq!(swept, fa_journal::Swept::default());
    assert!(book.due_holds().unwrap().is_empty());
    let index = book.verify_sweep_index(&reader).unwrap().unwrap();
    assert!(index.index_present && index.is_green());
    assert_eq!(index_through, index.through);
}

/// Declared ticks exercise committed-tick semantics in one lab runtime,
/// without asserting the accuracy of a physical clock.
#[test]
fn async_timing_adapters_expire_and_reverse_under_the_callers_fault_vfs() {
    under_lab(89, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 89).await;
        let store_path = fixture.book.db.path().to_path_buf();
        let book_id = fixture.book.context().book_id;
        let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
        let system = fa_journal::rows::system_principal(book_id);
        let sweeper = Capability::new(
            system,
            fa_policy::Profile::System,
            &[fa_policy::Op::Post],
            system,
        )
        .unwrap();
        let march_day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let april_day = DateDay::from_ymd(2026, 4, 1).unwrap();
        let march_ns = u64::try_from(march_day.0).unwrap() * 86_400_000_000_000;
        let april_ns = u64::try_from(april_day.0).unwrap() * 86_400_000_000_000;
        assert_eq!(fixture.book.latest_tick(&cx).unwrap(), None);
        let tick_events_start = fixture.vfs.events().len();
        let anchor = fixture
            .book
            .record_tick(&cx, march_ns, true, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(!anchor.already_recorded);
        assert_eq!(fixture.book.latest_tick(&cx).unwrap(), Some(anchor.tick));
        assert!(
            fixture.vfs.events()[tick_events_start..]
                .iter()
                .any(|event| {
                    matches!(event.kind, FaultKind::Latency { .. })
                        && event.path.starts_with(&store_path)
                })
        );

        let mut hold_request = fixture.request.clone();
        hold_request.proposal.class = EntryClass::PENDING;
        hold_request.proposal.idempotency_key = b"timing-hold".to_vec();
        hold_request.proposal.pending = Some(fa_model::Pending {
            timeout_ns: Some(5),
            resolution_of: None,
            disposition: None,
        });
        let hold = fixture.book.post(&cx, hold_request).await.unwrap().unwrap();
        fixture.request.proposal.class = EntryClass::ADJUSTING;
        fixture.request.proposal =
            fa_journal::with_auto_reverse(fixture.request.proposal, april_day);
        let adjustment = fixture
            .book
            .post(&cx, fixture.request)
            .await
            .unwrap()
            .unwrap();
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());

        let uncorroborated = fixture
            .book
            .record_tick(&cx, april_ns, false, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(!uncorroborated.already_recorded);
        assert_eq!(
            fixture.book.due_holds(&cx).unwrap(),
            vec![fa_journal::DueHold {
                hold: hold.entry_ref(),
                recorded_at: hold.recorded_at(),
                deadline_ns: march_ns + 5,
            }]
        );
        let due = fixture.book.due_reversals(&cx).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].schedule.target, adjustment.entry_ref());
        assert!(matches!(
            due[0].status,
            fa_journal::ReversalStatus::Waiting { .. }
        ));
        let before = fixture.book.head(&cx).unwrap();
        let entries = journal_entries(&fixture.book, &cx);
        for refusal in [
            fixture
                .book
                .sweep_expiry(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
            fixture
                .book
                .sweep_reversals(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
            fixture
                .book
                .sweep(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
        ] {
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-144", 3));
        }
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        let opened = fixture
            .book
            .transition_period(
                &cx,
                &fixture.april,
                PeriodTransition::Open,
                VId(1),
                1,
                b"timing-open-april",
                &Capability::embedded(VId(1), &["close"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(opened.minted.is_empty());

        let reached = fixture
            .book
            .record_tick(&cx, april_ns + 1, true, &witness)
            .await
            .unwrap()
            .unwrap();
        let before = fixture.book.head(&cx).unwrap();
        let repeated = fixture
            .book
            .record_tick(&cx, april_ns + 1, true, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(repeated.already_recorded);
        assert_eq!(repeated.entry_ref, reached.entry_ref);
        assert_eq!(repeated.recorded_at, reached.recorded_at);
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        let sweep_events_start = fixture.vfs.events().len();
        let swept = fixture.book.sweep(&cx, &sweeper, 1).await.unwrap().unwrap();
        assert!(
            fixture.vfs.events()[sweep_events_start..]
                .iter()
                .any(|event| {
                    matches!(event.kind, FaultKind::Latency { .. })
                        && event.path.starts_with(&store_path)
                })
        );
        assert_eq!(swept.expiry.len(), 1);
        assert_eq!(swept.reversals.len(), 1);
        assert_eq!(swept.expiry[0].tick, reached.tick);
        assert_eq!(swept.expiry[0].expired.len(), 1);
        assert_eq!(swept.expiry[0].expired[0].0, hold.entry_ref());
        assert_eq!(swept.expiry[0].remaining_due, 0);
        assert_eq!(swept.reversals[0].minted.len(), 1);
        assert_eq!(swept.reversals[0].minted[0].0, adjustment.entry_ref());
        assert!(swept.reversals[0].blocked.is_empty());
        assert_eq!(swept.reversals[0].remaining, 0);
        assert_eq!(swept.expiry[0].recorded_at, CommitSeq(before.0 + 1));
        assert_eq!(swept.reversals[0].recorded_at, CommitSeq(before.0 + 2));
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());
        let before = fixture.book.head(&cx).unwrap();
        assert_eq!(
            fixture.book.sweep(&cx, &sweeper, 1).await.unwrap().unwrap(),
            fa_journal::Swept::default()
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        for (period, reversed, watermark) in [
            (&fixture.march, false, swept.expiry[0].recorded_at),
            (&fixture.april, true, swept.reversals[0].recorded_at),
        ] {
            let fold = fixture
                .book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), period)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, book_id, fixture.usd, reversed);
            assert_eq!(fold.watermark, Some(watermark));
            assert_eq!(fold, fixture.book.fold_period(&cx, period).unwrap());
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, period)
                    .unwrap()
                    .is_green()
            );
        }
    });
}

#[test]
fn async_book_honors_caller_cancellation_before_reads_and_writes() {
    under_cancelled_lab(23, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                latency: Trigger::Always,
                latency_micros: 1,
                ..FaultPlan::faultless()
            },
            root.clone(),
        );
        let (spec, _) = spec(Id128([0x62; 16]));
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            Path::new("cancelled-book"),
            BookKeys::for_development(0x62),
            spec.clone(),
            Entropy::deterministic(23),
        )
        .await
        .unwrap();
        let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
        let system = fa_journal::rows::system_principal(book.context().book_id);
        let sweeper = Capability::new(
            system,
            fa_policy::Profile::System,
            &[fa_policy::Op::Post],
            system,
        )
        .unwrap();
        // Real held evidence and an approved release ensure cancellation
        // prevents an otherwise admissible mutation, not merely a refusal.
        let counsel = Capability::embedded(VId(1), &["hold", "read", "privileged"]).unwrap();
        let day = DateDay::from_ymd(2026, 3, 20).unwrap();
        let order = fa_journal::Document {
            book_id: spec.book_id,
            kind: 15,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"PRESERVATION ORDER (lab fixture)".to_vec(),
        };
        let order = book.add_document(&cx, &order).await.unwrap().unwrap();
        let statement = fa_journal::Document {
            book_id: spec.book_id,
            kind: 5,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"ACCOUNT 0012-3456-7890 (lab fixture)\n".repeat(200),
        };
        let statement = book.add_document(&cx, &statement).await.unwrap().unwrap();
        let hold = book
            .place_legal_hold(
                &cx,
                &counsel,
                fa_journal::HoldReach::Subjects(vec![statement.vid]),
                &order.oid,
                b"lab-hold",
                day,
                "preserve evidence",
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            book.legal_holds_on(&cx, statement.vid).unwrap(),
            vec![hold.hold]
        );
        assert!(book.legal_hold(&cx, hold.hold).unwrap().is_some());
        let release = book
            .plan_legal_hold_release(&cx, &counsel, hold.hold, VId(1), day, b"lab-release")
            .unwrap()
            .unwrap();
        let digest = book.legal_hold_release_digest(&release).unwrap();
        let approval = book
            .approve(
                &cx,
                Capability::embedded(VId(2), &["approve"]).unwrap(),
                digest,
            )
            .await
            .unwrap()
            .unwrap()
            .approval();
        let events = vfs.events().len();
        let head = book.head(&cx).unwrap();
        root.cancel_with(CancelKind::User, Some("caller cancelled"));
        assert!(matches!(book.head(&cx), Err(BookError::Context(_))));
        assert!(matches!(book.latest_tick(&cx), Err(BookError::Context(_))));
        assert!(matches!(book.due_holds(&cx), Err(BookError::Context(_))));
        assert!(matches!(
            book.due_reversals(&cx),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.record_tick(&cx, 1, true, &witness).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep_expiry(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep_reversals(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.legal_hold(&cx, hold.hold),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.legal_holds_on(&cx, statement.vid),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.plan_legal_hold_release(
                &cx,
                &counsel,
                hold.hold,
                VId(1),
                day,
                b"cancelled-release"
            ),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.release_legal_hold(&cx, &release, &counsel, &[approval])
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.place_legal_hold(
                &cx,
                &counsel,
                fa_journal::HoldReach::Subjects(vec![statement.vid]),
                &order.oid,
                b"cancelled-hold",
                day,
                "cancelled hold",
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.derive_redacted_view(&cx, &counsel, &statement.oid)
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.read_document_for(&cx, &counsel, &statement.oid).await,
            Err(BookError::Context(_))
        ));
        // Inspect directly only as the test oracle: the public read
        // path correctly refuses the cancelled caller above.
        assert_eq!(book.db.frontier().unwrap(), head);
        assert!(matches!(
            book.create_periods(
                &cx,
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap()
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.seal_text(&cx, "cancelled"),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("must-not-create"),
                BookKeys::for_development(0x62),
                spec,
                Entropy::deterministic(23),
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert_eq!(
            vfs.events().len(),
            events,
            "cancelled calls perform no syncs"
        );
    });
}

#[test]
fn async_book_database_creation_observes_injected_write_failure() {
    under_lab(29, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::new(
            backing,
            FaultPlan {
                write_enospc: Trigger::Always,
                ..FaultPlan::faultless()
            },
        );
        let (spec, _) = spec(Id128([0x63; 16]));
        assert!(
            AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("enospc-book"),
                BookKeys::for_development(0x63),
                spec,
                Entropy::deterministic(29),
            )
            .await
            .is_err()
        );
        assert!(
            vfs.events()
                .iter()
                .any(|e| matches!(e.kind, FaultKind::WriteEnospc { .. }))
        );
    });
}

#[test]
fn directory_book_accepts_a_relative_host_path_without_changing_cwd() {
    // UnixVfs refuses `..` at rename. Run the relative-path operation
    // beneath a child-specific cwd. Only that child changes cwd after
    // create and again after reopen; external bytes must remain bound
    // to the original book. Absolute reads in the parent also prevent
    // a child invocation matching zero tests from satisfying the oracle.
    const CHILD: &str = "FA_RELATIVE_BOOK_ROOT_CHILD";
    let keys = BookKeys::for_development(0x64);
    let reader = Capability::embedded(VId(3), &["read", "privileged"]).unwrap();
    let document = |byte| fa_journal::Document {
        book_id: Id128([0x64; 16]),
        kind: 1,
        mime: "application/octet-stream".into(),
        grade: 3,
        retrieved_by: VId(3),
        bytes: vec![byte; 16 * 1024 * 1024 + 1],
    };
    if std::env::var_os(CHILD).is_some() {
        let original = std::env::current_dir().unwrap();
        let relative = Path::new("nested/book");
        let (spec, _) = spec(Id128([0x64; 16]));
        let mut book =
            Book::create_dir(relative, keys.clone(), spec, Entropy::deterministic(31)).unwrap();
        let moved = original.join("after-create");
        std::fs::create_dir(&moved).unwrap();
        std::env::set_current_dir(&moved).unwrap();
        let first = document(b'c');
        let added = book.add_document(&first).unwrap().unwrap();
        assert!(matches!(
            storage_record(&book, &added.oid).storage,
            fa_journal::Storage::External { .. }
        ));
        assert_eq!(
            book.read_document_for(&reader, &added.oid)
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(first)
        );
        let head = book.head().unwrap();
        drop(book);
        std::env::set_current_dir(&original).unwrap();
        let mut book = Book::open_dir(relative, keys, Entropy::deterministic(31)).unwrap();
        assert_eq!(book.head().unwrap(), head);
        let moved = original.join("after-open");
        std::fs::create_dir(&moved).unwrap();
        std::env::set_current_dir(&moved).unwrap();
        let second = document(b'o');
        let added = book.add_document(&second).unwrap().unwrap();
        assert!(matches!(
            storage_record(&book, &added.oid).storage,
            fa_journal::Storage::External { .. }
        ));
        assert_eq!(
            book.read_document_for(&reader, &added.oid)
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(second)
        );
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fa-relative-{}-{suffix}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "book::tests::directory_book_accepts_a_relative_host_path_without_changing_cwd",
            "--exact",
        ])
        .env(CHILD, "1")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "the relative-book child failed:\n{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let mut reopened = Book::open_dir(&dir.join("nested/book"), keys, Entropy::deterministic(31))
        .expect("the child created a reopenable book under its relative path");
    assert_eq!(reopened.context().book_id, Id128([0x64; 16]));
    assert!(reopened.head().unwrap().0 > 0);
    for byte in *b"co" {
        let source = document(byte);
        assert_eq!(
            reopened
                .read_document_for(&reader, &source.oid())
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(source),
            "an absolute reopen reads bytes attached after a cwd change"
        );
    }
    for alternate in ["after-create", "after-open"] {
        assert!(dir.join(alternate).is_dir(), "the child reached this phase");
        assert!(
            !dir.join(alternate).join("nested").exists(),
            "no book files were written beneath the later cwd"
        );
    }
    assert_eq!(std::env::current_dir().unwrap(), cwd);
}

#[test]
fn keys_outside_the_book_directory_survive_loss_of_unsynced_names() {
    under_lab(37, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let keys = BookKeys::for_development(0x65);
        for fence_directories in [false, true] {
            let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
            let vfs = FaultVfs::new(
                backing,
                FaultPlan {
                    dirent_loss: Trigger::Always,
                    ..FaultPlan::faultless()
                },
            );
            let path = Path::new("./separate-key-custody/nested/book.keys");
            cx.commit()
                .with_restriction_async(vfs.create_dir_all(path.parent().unwrap()))
                .await
                .unwrap();
            if fence_directories {
                keys.save_with_vfs(&cx.commit(), &vfs, path).await.unwrap();
                assert_eq!(vfs.pending_dirent_ops(), 0);
                assert!(matches!(
                    BookKeys::for_development(0x66)
                        .save_with_vfs(&cx.commit(), &vfs, path)
                        .await,
                    Err(BookError::KeyFile(_))
                ));
            } else {
                // Reproduce the old save sequence, including a real
                // file sync. No book constructor touches this directory.
                cx.commit()
                    .with_restriction_async(async {
                        let mut file = vfs
                            .open(path, &OpenOptions::new().write(true).create_new(true))
                            .await
                            .unwrap();
                        let text = format!(
                            "{}\n{}\n{}\n",
                            hex(keys.inner.k_oid()),
                            hex(&keys.namespace()),
                            hex(keys.inner.dek())
                        );
                        file.write_all(text.as_bytes()).await.unwrap();
                        sync_file(&mut file).await.unwrap();
                    })
                    .await;
                assert!(vfs.pending_dirent_ops() > 0);
            }
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, path).await;
            if fence_directories {
                let loaded = loaded.unwrap();
                assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
                assert_eq!(loaded.namespace(), keys.namespace());
                assert_eq!(loaded.inner.dek(), keys.inner.dek());
                assert!(
                    !vfs.events()
                        .iter()
                        .any(|event| { matches!(event.kind, FaultKind::DirentLoss { .. }) })
                );
            } else {
                assert!(matches!(loaded, Err(BookError::Io(_, _))));
                assert!(
                    vfs.events()
                        .iter()
                        .any(|event| { matches!(event.kind, FaultKind::DirentLoss { .. }) })
                );
            }
        }
    });
}

#[test]
fn key_save_refuses_directory_spellings_without_creating_a_key_file() {
    under_lab(43, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let keys = BookKeys::for_development(0x69);
        for path in [
            "./new.keys/",
            "./new.keys/.",
            "./new.keys//./",
            ".",
            "..",
            "",
        ] {
            assert!(matches!(
                keys.save_with_vfs(&cx.commit(), &vfs, Path::new(path)).await,
                Err(BookError::Io(_, error))
                    if error.kind() == std::io::ErrorKind::InvalidInput
            ));
            assert_eq!(
                cx.query()
                    .with_restriction_async(vfs.metadata(Path::new("./new.keys")))
                    .await
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::NotFound
            );
        }
        let path = Path::new("./new.keys");
        keys.save_with_vfs(&cx.commit(), &vfs, path).await.unwrap();
        let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, path)
            .await
            .unwrap();
        assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
        assert_eq!(loaded.namespace(), keys.namespace());
        assert_eq!(loaded.inner.dek(), keys.inner.dek());
    });
}

#[cfg(unix)]
#[test]
fn key_save_fences_a_symlinked_directorys_canonical_ancestors() {
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let keys = BookKeys::for_development(0x68);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root_dir =
        std::env::temp_dir().join(format!("fa-key-symlink-{}-{suffix}", std::process::id()));
    std::fs::create_dir_all(&root_dir).unwrap();
    let root_dir = std::fs::canonicalize(&root_dir).unwrap();
    let target = root_dir.join("real/deep");
    let alias = root_dir.join("alias");
    let path = alias.join("book.keys");
    let vfs = FaultVfs::new(
        UnixVfs::new(),
        FaultPlan {
            dirent_loss: Trigger::Always,
            ..FaultPlan::faultless()
        },
    );
    runtime.block_on(async {
        cx.commit()
            .with_restriction_async(vfs.create_dir_all(&target))
            .await
            .unwrap();
        assert_eq!(vfs.pending_dirent_ops(), 2);
        cx.commit()
            .with_restriction(|| std::os::unix::fs::symlink(&target, &alias))
            .unwrap();
        keys.save_with_vfs(&cx.commit(), &vfs, &path).await.unwrap();
        // Fencing only alias and its lexical ancestors misses real's
        // entry for deep. A key save must bind that target parent too.
        assert_eq!(vfs.pending_dirent_ops(), 0);
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        let loaded = BookKeys::load_with_vfs(&cx.query(), &vfs, &path)
            .await
            .expect("the exact keys survive a directory-loss crash");
        assert_eq!(loaded.inner.k_oid(), keys.inner.k_oid());
        assert_eq!(loaded.namespace(), keys.namespace());
        assert_eq!(loaded.inner.dek(), keys.inner.dek());
    });
}

#[test]
fn key_file_io_honors_caller_cancellation_before_observation() {
    under_cancelled_lab(41, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        root.cancel_with(CancelKind::User, Some("key custody cancelled"));
        // The paths deliberately do not exist: an I/O attempt would
        // produce a filesystem error, not the caller's cancellation.
        assert!(matches!(
            BookKeys::for_development(0x67)
                .save_with_vfs(&cx.commit(), &vfs, Path::new("missing/book.keys"))
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            BookKeys::load_with_vfs(&cx.query(), &vfs, Path::new("missing/book.keys")).await,
            Err(BookError::Context(_))
        ));
    });
}

#[test]
fn keys_never_print_and_round_trip_through_the_key_file() {
    assert_eq!(
        format!("{:?}", BookKeys::for_development(1)),
        "BookKeys(<redacted>)"
    );
    assert_eq!(
        format!("{:?}", Entropy::deterministic(1)),
        "Entropy::Deterministic"
    );
    let dir = std::env::temp_dir().join(format!("fa-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("book.keys");
    let keys = BookKeys::generate(&Entropy::deterministic(3)).unwrap();
    keys.save(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(keys.save(&path).is_err(), "never overwritten");
    let back = BookKeys::load(&path).unwrap();
    assert_eq!(back.inner.k_oid(), keys.inner.k_oid());
    assert_eq!(back.inner.dek(), keys.inner.dek());
    assert_eq!(back.namespace(), keys.namespace());
    assert_eq!(unhex(&hex(&[0xab; 32])), Some([0xab; 32]));
    assert_eq!(unhex("zz"), None);
}

#[test]
fn checkpoint_requires_its_holder_witness_authority_and_current_capability() {
    use fa_policy::{Capability as PolicyCapability, Op, Profile};

    let (spec, _) = spec(Id128([0x45; 16]));
    let mut book = Book::create_memory(
        BookKeys::for_development(45),
        spec,
        Entropy::deterministic(45),
    )
    .unwrap();
    let before = book.head().unwrap();
    let principal = VId(45);
    let witness = PolicyCapability::embedded(principal, &["witness"]).unwrap();
    let reader = PolicyCapability::embedded(principal, &["read"]).unwrap();
    assert!(PolicyCapability::new(principal, Profile::Agent, &[Op::Witness], VId(1)).is_err());
    let agent = PolicyCapability::new(principal, Profile::Agent, &[Op::Read], VId(1)).unwrap();
    for (actor, cap, code) in [
        (principal, reader, "FA-REF-011"),
        (VId(46), witness.clone(), "FA-REF-011"),
        (principal, agent, "FA-REF-013"),
        (principal, witness.clone().expiring_at(before), "FA-REF-014"),
    ] {
        let refusal = book.checkpoint(actor, &cap).unwrap().unwrap_err();
        assert_eq!((refusal.code, refusal.exit), (code, 7));
        assert_eq!(book.head().unwrap(), before);
    }
    let acc_reader = PolicyCapability::embedded(principal, &["read"]).unwrap();
    assert!(
        book.verify_accumulator(&acc_reader)
            .unwrap()
            .unwrap()
            .states
            .is_empty()
    );
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    assert!(published.stored.recorded_at > before);
    let checked = book.verify_accumulator(&acc_reader).unwrap().unwrap();
    assert!(checked.is_green());
    assert_eq!(checked.states.len(), 1);
    assert_eq!(checked.states[0].oid, published.stored.oid);

    // Revoked (fa-bcd): refused before the journal is read, nothing
    // written; another capability of the same principal still publishes.
    let req = fa_journal::RevocationRequest {
        capability: PolicyCapability::embedded(VId(47), &["issue_capability"]).unwrap(),
        revoked: witness.commitment().unwrap(),
        effective_date: fa_time::DateDay::from_ymd(2026, 1, 1).unwrap(),
        idempotency_key: b"revoke-witness".to_vec(),
        description: fa_model::Erasable::seal(
            &"revoke".to_string(),
            None,
            &book.context().seal_key,
            [0x47; 32],
            [0x47; 24],
        ),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let revoked_at = book.head().unwrap();
    let refusal = book.checkpoint(principal, &witness).unwrap().unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
    assert_eq!(book.head().unwrap(), revoked_at);
    let renewed = PolicyCapability::embedded(principal, &["witness", "read"]).unwrap();
    book.checkpoint(principal, &renewed).unwrap().unwrap();
    assert_eq!(
        book.verify_accumulator(&acc_reader)
            .unwrap()
            .unwrap()
            .states
            .len(),
        2
    );
}

#[test]
fn register_maintenance_with_caller_context_preserves_cancellation_and_exact_folds() {
    let (mut book, usd, day, _) = certified_fixture();
    let principal = VId(1);
    let capability = maintenance_capability(principal);
    let period = "FY2026-P03";
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let expected = book.fold_period(period).unwrap();
    assert_eq!(expected.entries, 1);
    assert_eq!(expected.cells.len(), 2);
    let first = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(first.wrote);
    assert_eq!(first.fold, expected);
    assert!(book.verify_registers(period).unwrap().is_green());

    post_rent(
        &mut book,
        usd,
        principal,
        day,
        b"after-maintenance",
        150_000,
    )
    .unwrap()
    .unwrap();
    let expected = book.fold_period(period).unwrap();
    assert_eq!(expected.entries, 2);
    let before = book.head().unwrap();
    let lagged = book.verify_registers(period).unwrap();
    assert!(lagged.stale);
    assert!(lagged.lag_entries > 0);

    let cancelled = runtime.request_cx_with_budget(Budget::INFINITE);
    cancelled.cancel_with(CancelKind::User, Some("stop serving register maintenance"));
    assert!(matches!(
        runtime.block_on(book.advance_registers_with(&cancelled, principal, &capability, period)),
        Err(BookError::Context(_))
    ));
    assert_eq!(book.head().unwrap(), before);
    assert_eq!(book.verify_registers(period).unwrap(), lagged);
    assert_eq!(book.fold_period(period).unwrap(), expected);

    let resumed = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(resumed.wrote);
    assert_eq!(resumed.fold, expected);
    let verified = book.verify_registers(period).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.verified_through, Some(resumed.through));
    let published_at = book.head().unwrap();
    let repeated = runtime
        .block_on(book.advance_registers_with(&root, principal, &capability, period))
        .unwrap()
        .unwrap();
    assert!(!repeated.wrote);
    assert_eq!(repeated.fold, expected);
    assert_eq!(book.head().unwrap(), published_at);
    assert!(book.latest_tick(&capability).unwrap().unwrap().is_none());
}

#[test]
fn register_maintenance_requires_explicit_current_whole_book_authority() {
    use fa_policy::{Op, Profile, possession_digest};

    type Write = fn(&mut Book, VId, &Capability, &str) -> Outcome<Fold>;
    let writers: [(&str, Write); 3] = [
        ("advance", |book, principal, capability, period| {
            book.advance_registers(principal, capability, period)
                .map(|result| result.map(|advance| advance.fold))
        }),
        ("materialize", |book, principal, capability, period| {
            book.materialize_registers(principal, capability, period)
                .map(|result| result.map(|(fold, _)| fold))
        }),
        ("rebuild", |book, principal, capability, period| {
            book.rebuild_registers(principal, capability, period)
                .map(|result| result.map(|advance| advance.fold))
        }),
    ];

    for (name, write) in writers {
        let (mut book, usd, day, _) = certified_fixture();
        let principal = VId(1);
        let period = "FY2026-P03";
        let book_id = book.context().book_id;
        let embedded = maintenance_capability(principal);
        let issuer =
            Capability::embedded(VId(47), &["issue_capability", "read", "verify", "maintain"])
                .unwrap();
        let issued = Capability::new(
            principal,
            Profile::Human,
            &[Op::Read, Op::Verify, Op::Maintain],
            issuer.holder(),
        )
        .unwrap()
        .for_books(&[book_id])
        .unwrap()
        .holder_bound(possession_digest(&[0x71; 32]));
        book.issue_capability(
            issuer.clone(),
            issued.clone(),
            day,
            b"issue-maintainer",
            "Maintain derived registers",
        )
        .unwrap()
        .unwrap();
        let before = book.head().unwrap();
        let expected = book.fold_period(period).unwrap();
        assert_eq!(expected.entries, 1, "{name}");
        assert_eq!(expected.cells.len(), 2, "{name}");
        assert!(expected.cells.iter().all(|cell| cell.key.unit_id == usd.0));

        for (case, actor, capability, code) in [
            (
                "missing maintain",
                principal,
                Capability::embedded(principal, &["read", "verify"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "missing read",
                principal,
                Capability::embedded(principal, &["verify", "maintain"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "missing verify",
                principal,
                Capability::embedded(principal, &["read", "maintain"]).unwrap(),
                "FA-REF-011",
            ),
            ("wrong holder", VId(2), embedded.clone(), "FA-REF-011"),
            (
                "wrong book",
                principal,
                embedded.clone().for_books(&[Id128([0x72; 16])]).unwrap(),
                "FA-REF-011",
            ),
            (
                "account scope",
                principal,
                embedded.clone().for_accounts(&["6000"]).unwrap(),
                "FA-REF-011",
            ),
            (
                "period scope",
                principal,
                embedded.clone().for_periods(&[period]).unwrap(),
                "FA-REF-011",
            ),
            (
                "expired",
                principal,
                embedded.clone().expiring_at(before),
                "FA-REF-014",
            ),
            (
                "Agent profile has no maintenance authority",
                principal,
                Capability::new(
                    principal,
                    Profile::Agent,
                    &[Op::Read, Op::Verify],
                    principal,
                )
                .unwrap(),
                "FA-REF-011",
            ),
        ] {
            let result = write(&mut book, actor, &capability, period).unwrap();
            assert_eq!(book.head().unwrap(), before, "{name}: {case}");
            assert_eq!(
                book.fold_period(period).unwrap(),
                expected,
                "{name}: {case}"
            );
            let refusal = result.unwrap_err();
            assert_eq!((refusal.code, refusal.exit), (code, 7), "{name}: {case}");
            if case == "missing maintain" {
                assert!(refusal.message.contains("maintain"), "{refusal}");
            }
        }

        let maintained = write(&mut book, principal, &issued, period)
            .unwrap()
            .unwrap();
        assert_eq!(maintained, expected, "{name}");
        let published_at = book.head().unwrap();
        assert!(published_at > before, "{name}: real publication");
        assert!(book.verify_registers(period).unwrap().is_green(), "{name}");
        let reader = Capability::embedded(principal, &["read", "verify"]).unwrap();
        let balance = {
            let read_scope = book.read_scope(principal, &reader).unwrap().unwrap();
            read_scope
                .trial_balance_at(&[period.to_string()], None)
                .unwrap()
                .unwrap()
        };
        assert_eq!(balance.unit_totals[&usd.0], (150_000, 150_000), "{name}");
        assert_eq!(
            book.head().unwrap(),
            published_at,
            "{name}: verify is read-only"
        );
        let repeated = book
            .advance_registers(principal, &issued, period)
            .unwrap()
            .unwrap();
        assert!(!repeated.wrote, "{name}: already-current advance");
        assert_eq!(repeated.fold, expected, "{name}");
        assert_eq!(book.head().unwrap(), published_at, "{name}: no-op retry");

        let revocation = fa_journal::RevocationRequest {
            capability: issuer,
            revoked: issued.commitment().unwrap(),
            effective_date: day,
            idempotency_key: b"revoke-maintainer".to_vec(),
            description: book.seal_text("Revoke register maintenance").unwrap(),
        };
        let purposes = book.purposes();
        let context = book.context().clone();
        with_store!(&mut book.store, core => book.runtime.block_on(async {
            fa_journal::revoke_capability(&mut core.db, &purposes, &context, revocation).await
        }))
        .unwrap()
        .unwrap();
        let revoked_at = book.head().unwrap();
        let result = write(&mut book, principal, &issued, period).unwrap();
        assert_eq!(book.head().unwrap(), revoked_at, "{name}: revoked");
        let refusal = result.unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7), "{name}");
        assert!(book.verify_registers(period).unwrap().is_green(), "{name}");
        assert_eq!(
            book.head().unwrap(),
            revoked_at,
            "{name}: verify is read-only"
        );
    }
}

/// The authorized facade reaches the existing maintained HEAD path while
/// fixed prefixes, scope caveats and damaged-cache fallback remain exact.
#[test]
fn authorized_head_reads_use_maintained_cells_and_preserve_history_and_scope() {
    use fa_model::symbols::{property, relation};
    use fa_registers::Served;

    let book_id = Id128([0xb3; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0xb3),
        spec,
        Entropy::deterministic(0xb3),
    )
    .unwrap();
    let principal = VId(0xb3);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2026,
        principal,
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let march = "FY2026-P03".to_string();
    let periods = [march.clone()];
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let first = post_rent(&mut book, usd, principal, day, b"first", 150_000)
        .unwrap()
        .unwrap();
    let first_at = first.recorded_at();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let snapshot = |book: &Book| {
        let query = book.purposes().query();
        query.with_restriction(|| with_store!(&book.store, core => core.db.vertices()).unwrap())
    };

    // With no cache, the new API reports its literal fallback honestly.
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (report, served) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ] {
        assert!(matches!(served, Served::Literal(_)), "{served:?}");
        assert_eq!(report.unit_totals[&usd.0], (150_000, 150_000));
    }
    assert_eq!(snapshot(&book), before);

    let advance = book
        .advance_registers(principal, &maintenance_capability(principal), &march)
        .unwrap()
        .unwrap();
    assert!(advance.wrote);
    post_rent(&mut book, usd, principal, day, b"tail", 150_000)
        .unwrap()
        .unwrap();
    // The resident delta window also contains another period's entries.
    // A March-only reader may read its report, not that global tail metadata.
    book.transition_period(
        "FY2026-P04",
        PeriodTransition::Open,
        principal,
        1,
        b"open-april",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"outside-period",
        150_000,
    )
    .unwrap()
    .unwrap();
    let head = book.head().unwrap();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let literal_stock = book
        .trial_balance_at(&read_cap, &periods, Some(head))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&read_cap, &periods, Some(head))
        .unwrap()
        .unwrap();
    let historical = book
        .trial_balance_at(&read_cap, &periods, Some(first_at))
        .unwrap()
        .unwrap();
    assert_eq!(literal_stock.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(literal_activity.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(historical.unit_totals[&usd.0], (150_000, 150_000));
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (actual, served, expected) in [
        {
            let (report, served) = scope.trial_balance_served(&periods).unwrap().unwrap();
            (report, served, &literal_stock)
        },
        {
            let (report, served) = scope.period_activity_served(&periods).unwrap().unwrap();
            (report, served, &literal_activity)
        },
    ] {
        assert_eq!(
            actual.canonical_bytes().unwrap(),
            expected.canonical_bytes().unwrap()
        );
        let Served::Maintained(cursors) = served else {
            panic!("expected maintained cells plus the committed tail: {served:?}");
        };
        assert_eq!(cursors.len(), 1);
        assert_eq!((&cursors[0].0, cursors[0].1), (&march, advance.through));
        assert!(cursors[0].2 > 0, "the later posting must be decoded");
    }
    assert_eq!(
        scope.trial_balance_at(&periods, None).unwrap().unwrap(),
        literal_stock
    );
    assert_eq!(
        scope.period_activity(&periods, None).unwrap().unwrap(),
        literal_activity
    );
    assert_eq!(
        scope
            .trial_balance_at(&periods, Some(first_at))
            .unwrap()
            .unwrap(),
        historical
    );

    let limited = reader.clone().for_periods(&[&march]).unwrap();
    let scope = book.read_scope(principal, &limited).unwrap().unwrap();
    let (activity, served) = scope.period_activity_served(&periods).unwrap().unwrap();
    assert_eq!(activity, literal_activity);
    assert!(
        matches!(&served, Served::Literal(reason) if reason.contains("`periods` caveat")),
        "a scoped report must not expose the whole-book tail: {served:?}"
    );
    let through_march = reader
        .clone()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap());
    let effective_scope = book.read_scope(principal, &through_march).unwrap().unwrap();
    let (stock, served) = effective_scope
        .trial_balance_served(&periods)
        .unwrap()
        .unwrap();
    assert_eq!(stock, literal_stock);
    assert!(
        matches!(&served, Served::Literal(reason) if reason.contains("`effective` caveat")),
        "a date-bound report must not expose the whole-book tail: {served:?}"
    );
    let assert_caveat = |refusal: Refusal, name: &str| {
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{name}` caveat")),
            "{refusal:?}"
        );
    };
    assert_caveat(
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        "periods",
    );
    assert_caveat(
        scope
            .period_activity_served(&["FY2026-P04".into()])
            .unwrap()
            .unwrap_err(),
        "periods",
    );
    let pinned = reader.clone().known_at_most(first_at);
    let scope = book.read_scope(principal, &pinned).unwrap().unwrap();
    assert_caveat(
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        "known_at",
    );
    assert_caveat(
        scope.period_activity_served(&periods).unwrap().unwrap_err(),
        "known_at",
    );
    assert_eq!(
        scope
            .trial_balance_at(&periods, Some(first_at))
            .unwrap()
            .unwrap(),
        historical
    );
    assert_eq!(book.head().unwrap(), head);
    assert_eq!(snapshot(&book), before);

    // Reject a damaged cell, then recover from the independently validated
    // immutable checkpoint and its exact tail without repairing either cache.
    let cell = fa_registers::register_vid(
        book_id,
        &fa_registers::CellKey {
            account: account_vid(book_id, "6000"),
            unit_id: usd.0,
            period: march.clone(),
        },
    );
    let contexts = book.purposes();
    let mut change = fgdb::WriteBatch::new(relation::IN_PERIOD);
    change.set_vertex_property(
        cell,
        property::DEBITS_POSTED,
        Some(fa_journal::rows::mantissa_scalar("damaged register", 999_999).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
        .unwrap();
    let damaged_at = book.head().unwrap();
    let context = book.context().clone();
    let query = contexts.query();
    query.checkpoint().unwrap();
    let (_, mutable_cells) = query
        .with_restriction(|| {
            with_store!(&book.store, core => fa_registers::period_activity_served_at(
                &core.db, &context, &periods, Some(damaged_at),
            ))
        })
        .unwrap();
    assert!(matches!(mutable_cells, Served::Literal(_)));
    assert!(!book.verify_registers(&march).unwrap().is_green());
    let literal_stock = book
        .trial_balance_at(&reader, &periods, Some(damaged_at))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&reader, &periods, Some(damaged_at))
        .unwrap()
        .unwrap();
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for ((report, served), literal) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ]
    .into_iter()
    .zip([literal_stock, literal_activity])
    {
        let Served::Maintained(cursors) = served else {
            panic!("the intact checkpoint must recover the damaged cells: {served:?}");
        };
        assert_eq!(cursors.len(), 1);
        assert_eq!((&cursors[0].0, cursors[0].1), (&march, advance.through));
        assert!(cursors[0].2 > 0);
        assert_eq!(report.known_at, damaged_at);
        assert_eq!(report.unit_totals[&usd.0], (300_000, 300_000));
        assert_eq!(
            report.canonical_bytes().unwrap(),
            literal.canonical_bytes().unwrap()
        );
    }
    assert_eq!(book.head().unwrap(), damaged_at);
    assert_eq!(snapshot(&book), before);

    // When the disposable checkpoint pointer is also unusable, both report
    // families must fold the journal literally. Immutable checkpoint bodies
    // and entries remain untouched, and a read still repairs nothing.
    let mut change = fgdb::WriteBatch::new(relation::IN_PERIOD);
    change.set_vertex_property(
        fa_registers::checkpoint::head_vid(book_id, &march),
        property::TARGET_REF,
        None,
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
        .unwrap();
    let damaged_at = book.head().unwrap();
    let before = snapshot(&book);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for (report, served) in [
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        scope.period_activity_served(&periods).unwrap().unwrap(),
    ] {
        assert!(matches!(served, Served::Literal(_)), "{served:?}");
        assert_eq!(report.known_at, damaged_at);
        assert_eq!(report.unit_totals[&usd.0], (300_000, 300_000));
    }
    assert_eq!(book.head().unwrap(), damaged_at);
    assert_eq!(snapshot(&book), before);
}

/// A selected historical prefix can use its own maintained state under a
/// known-at ceiling, even after later postings and cache damage at HEAD.
#[test]
fn authorized_historical_reports_pin_cache_tail_and_authority_to_the_selected_prefix() {
    use fa_model::symbols::{property, relation};
    use fa_registers::Served;

    let (mut book, usd, day, _) = certified_fixture();
    let principal = VId(1);
    let periods = ["FY2026-P03".to_string()];
    let source = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"INVOICE (facade fixture source document)".to_vec(),
    };
    let before_cache = book.head().unwrap();
    let advance = book
        .advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    assert!(advance.wrote);
    let selected = post_rent_citing(
        &mut book,
        usd,
        principal,
        day,
        b"historical-tail",
        (12_345, 12_345),
        &source,
    )
    .unwrap()
    .unwrap()
    .recorded_at();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let literal_stock = book
        .trial_balance_at(&read_cap, &periods, Some(selected))
        .unwrap()
        .unwrap();
    let literal_activity = book
        .period_activity(&read_cap, &periods, Some(selected))
        .unwrap()
        .unwrap();
    assert_eq!(literal_stock.unit_totals[&usd.0], (162_345, 162_345));
    let reader = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(selected);
    let assert_reports = |book: &Book| {
        let scope = book.read_scope(principal, &reader).unwrap().unwrap();
        let reports = [
            scope
                .trial_balance_served_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            scope
                .period_activity_served_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
        ];
        for ((report, served), expected) in reports.iter().zip([&literal_stock, &literal_activity])
        {
            assert_eq!(report.known_at, selected);
            assert_eq!(
                report.canonical_bytes().unwrap(),
                expected.canonical_bytes().unwrap()
            );
            let Served::Maintained(cursors) = served else {
                panic!("historical resident state must serve the admitted prefix: {served:?}");
            };
            assert_eq!(cursors.len(), 1);
            assert_eq!(
                (&cursors[0].0, cursors[0].1),
                (&periods[0], advance.through)
            );
            assert!(
                cursors[0].2 > 0,
                "the selected prefix includes a tail posting"
            );
        }
        assert_eq!(
            scope
                .trial_balance_at(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            literal_stock
        );
        assert_eq!(
            scope
                .period_activity(&periods, Some(selected))
                .unwrap()
                .unwrap(),
            literal_activity
        );
        reports
    };
    let historical_reports = assert_reports(&book);

    // A backdated future publication and a newer cache must not enter either
    // the historical answer or its disclosed serving cursor/tail count.
    post_rent_citing(
        &mut book,
        usd,
        principal,
        day,
        b"later-backdated",
        (700_000, 700_000),
        &source,
    )
    .unwrap()
    .unwrap();
    book.advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    assert_eq!(assert_reports(&book), historical_reports);
    assert_eq!(
        book.trial_balance(&read_cap, &periods)
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (862_345, 862_345)
    );

    // Damage only the current cache. The historical read must not inspect
    // or repair it, nor silently widen a known-at ceiling to the head.
    let contexts = book.purposes();
    let cell = fa_registers::register_vid(
        book.context().book_id,
        &fa_registers::CellKey {
            account: account_vid(book.context().book_id, "6000"),
            unit_id: usd.0,
            period: periods[0].clone(),
        },
    );
    let mut damage = fgdb::WriteBatch::new(relation::IN_PERIOD);
    damage.set_vertex_property(
        cell,
        property::DEBITS_POSTED,
        Some(fa_journal::rows::mantissa_scalar("damaged current cache", 1).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), damage)))
        .unwrap();
    let head = book.head().unwrap();
    let snapshot = || {
        contexts
            .query()
            .with_restriction(|| with_store!(&book.store, core => core.db.vertices()).unwrap())
    };
    let before = snapshot();
    assert_eq!(assert_reports(&book), historical_reports);
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    for refusal in [
        scope.trial_balance_served(&periods).unwrap().unwrap_err(),
        scope.period_activity_served(&periods).unwrap().unwrap_err(),
    ] {
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(refusal.message.contains("`known_at` caveat"));
    }
    // A prefix preceding all caches uses the complete literal report.
    for (report, served) in [
        scope
            .trial_balance_served_at(&periods, Some(before_cache))
            .unwrap()
            .unwrap(),
        scope
            .period_activity_served_at(&periods, Some(before_cache))
            .unwrap()
            .unwrap(),
    ] {
        assert!(matches!(served, Served::Literal(_)), "{served:?}");
        assert_eq!(report.known_at, before_cache);
        assert_eq!(report.unit_totals[&usd.0], (150_000, 150_000));
    }
    // A period caveat still disallows inspecting the global delta window,
    // even when that window contains an otherwise admissible historical tail.
    let restricted = reader.clone().for_periods(&[&periods[0]]).unwrap();
    let scope = book.read_scope(principal, &restricted).unwrap().unwrap();
    let (activity, served) = scope
        .period_activity_served_at(&periods, Some(selected))
        .unwrap()
        .unwrap();
    assert_eq!(activity, literal_activity);
    assert!(
        matches!(served, Served::Literal(ref reason) if reason.contains("`periods` caveat")),
        "{served:?}"
    );
    assert_eq!(book.head().unwrap(), head);
    assert_eq!(snapshot(), before, "historical reads must write no repair");
}

/// Reads under a capability (fa-llx; fa-t6m "historical read using a
/// revoked token"): admitted once against current policy, then every
/// read judged by the scope caveats before its query is constructed —
/// refused, never filtered.
#[test]
fn scoped_reads_refuse_before_construction_and_a_revoked_token_never_reads_history() {
    let book_id = Id128([0x48; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x48),
        spec,
        Entropy::deterministic(0x48),
    )
    .unwrap();
    let principal = VId(48);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let posted = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .unwrap()
        .unwrap();
    let vid = posted.entry_ref().vid;
    let recorded = posted.recorded_at();
    let before = CommitSeq(recorded.0 - 1);
    let rent = account_vid(book_id, "6000");
    let months = [march.clone()];
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let caveat = |r: Refusal, caveat: &str| {
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{}", r.message);
        assert!(
            r.message.contains(&format!("`{caveat}` caveat")),
            "{}",
            r.message
        );
    };

    // Admission: the holder, `read`, and (until whole-entry visibility)
    // no `accounts` caveat.
    for (actor, cap) in [
        (VId(49), reader.clone()),
        (
            principal,
            Capability::embedded(principal, &["post"]).unwrap(),
        ),
        (principal, reader.clone().for_accounts(&["6000"]).unwrap()),
    ] {
        let r = book.read_scope(actor, &cap).unwrap().unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{}", r.message);
    }

    // Unscoped: the facade's reads; a frontier before the entry selects
    // nothing.
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    let (entry, seq) = scope.read_entry(vid, None).unwrap().unwrap().unwrap();
    assert_eq!(
        (entry.entry_digest, seq),
        (posted.entry_ref().entry_digest, recorded)
    );
    assert_eq!(scope.read_entry(vid, Some(before)).unwrap().unwrap(), None);
    assert_eq!(
        scope.trial_balance_at(&months, None).unwrap().unwrap(),
        book.trial_balance(&reader, &months).unwrap().unwrap()
    );

    // known_at ≤ pin: the head and any later frontier refuse; the pin admits.
    let pinned = reader.clone().known_at_most(before);
    let scope = book.read_scope(principal, &pinned).unwrap().unwrap();
    for known_at in [None, Some(recorded)] {
        caveat(
            scope
                .trial_balance_at(&months, known_at)
                .unwrap()
                .unwrap_err(),
            "known_at",
        );
    }
    caveat(
        scope.read_entry(vid, None).unwrap().unwrap_err(),
        "known_at",
    );
    assert_eq!(
        scope
            .trial_balance_at(&months, Some(before))
            .unwrap()
            .unwrap(),
        book.trial_balance_at(&reader, &months, Some(before))
            .unwrap()
            .unwrap()
    );

    // periods ⊆ {March}: March's activity and explanation admit; the
    // trial balance (stock from inception), the as-of, another period
    // and an entry read (its period is unknown before the read) refuse.
    let march_only = reader.clone().for_periods(&[march.as_str()]).unwrap();
    let scope = book.read_scope(principal, &march_only).unwrap().unwrap();
    scope.period_activity(&months, None).unwrap().unwrap();
    let explained = scope.explain_balance(rent, &march, None).unwrap().unwrap();
    assert_eq!(explained.contributions.len(), 1);
    caveat(
        scope.trial_balance_at(&months, None).unwrap().unwrap_err(),
        "periods",
    );
    caveat(
        scope.balance_as_of(day, None).unwrap().unwrap_err(),
        "periods",
    );
    caveat(
        scope
            .period_activity(&["FY2026-P04".to_string()], None)
            .unwrap()
            .unwrap_err(),
        "periods",
    );
    caveat(scope.read_entry(vid, None).unwrap().unwrap_err(), "periods");

    // effective ≤ March 31: through March admits; April refuses.
    let through_march = reader
        .clone()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap());
    let scope = book.read_scope(principal, &through_march).unwrap().unwrap();
    scope.trial_balance_at(&months, None).unwrap().unwrap();
    scope.balance_as_of(day, None).unwrap().unwrap();
    caveat(
        scope
            .balance_as_of(DateDay::from_ymd(2026, 4, 1).unwrap(), None)
            .unwrap()
            .unwrap_err(),
        "effective",
    );

    // branch = <draft>: no trunk read.
    let drafted = reader.clone().on_branch(Id128([0xd7; 16])).unwrap();
    let scope = book.read_scope(principal, &drafted).unwrap().unwrap();
    caveat(
        scope.trial_balance_at(&months, None).unwrap().unwrap_err(),
        "branch",
    );

    // Historical selectors never resurrect authority: expired or revoked
    // now, the token reads nothing, not even the frontier before its end.
    let head = book.head().unwrap();
    let expired = reader.clone().expiring_at(head);
    let r = book.read_scope(principal, &expired).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-014", 7));
    let req = fa_journal::RevocationRequest {
        capability: Capability::embedded(VId(47), &["issue_capability"]).unwrap(),
        revoked: reader.commitment().unwrap(),
        effective_date: day,
        idempotency_key: b"revoke-reader".to_vec(),
        description: book.seal_text("revoke").unwrap(),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let r = book.read_scope(principal, &reader).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-023", 7));
    book.read_scope(principal, &pinned)
        .unwrap()
        .expect("another capability of the same reader still reads");
}

/// `produce` authorizes a production and is checked before any read;
/// the body names no producer (an Agent's production is the same bytes)
/// while the receipt does; an outsider verifies both with the book's
/// public key; with no published state there is nothing to produce.
#[test]
fn bundles_require_produce_and_verify_with_the_book_key() {
    use fa_policy::{Capability as PolicyCapability, Op, Profile};

    let (spec, _) = spec(Id128([0x47; 16]));
    let mut book = Book::create_memory(
        BookKeys::for_development(47),
        spec,
        Entropy::deterministic(47),
    )
    .unwrap();
    let principal = VId(47);
    let request = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: true,
    };
    let producer = PolicyCapability::embedded(principal, &["produce", "read"]).unwrap();
    assert_eq!(
        book.produce_bundle(principal, &producer, None, &request)
            .unwrap()
            .unwrap(),
        None,
        "no published state"
    );
    let witness = PolicyCapability::embedded(principal, &["witness"]).unwrap();
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    let at = book.head().unwrap();
    for (actor, cap, code) in [
        (principal, witness, "FA-REF-011"),
        (VId(48), producer.clone(), "FA-REF-011"),
        (principal, producer.clone().expiring_at(at), "FA-REF-014"),
    ] {
        let refusal = book
            .produce_bundle(actor, &cap, None, &request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), (code, 7));
    }
    // `produce` alone never discloses the journal: a Prefix bundle lists
    // every leaf, so production also needs whole-book read (fa-ku9).
    let produce_only = PolicyCapability::embedded(principal, &["produce"]).unwrap();
    let refusal = book
        .produce_bundle(principal, &produce_only, None, &request)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
    let agent =
        PolicyCapability::new(principal, Profile::Agent, &[Op::Produce, Op::Read], VId(1)).unwrap();
    let by_agent = book
        .produce_bundle(principal, &agent, None, &request)
        .unwrap()
        .unwrap()
        .expect("the latest state");
    let produced = book
        .produce_bundle(principal, &producer, Some(published.stored.oid), &request)
        .unwrap()
        .unwrap()
        .expect("the named state");
    assert_eq!(
        produced.bundle, by_agent.bundle,
        "the body names no producer"
    );
    assert_ne!(produced.receipt, by_agent.receipt, "the receipt does");
    let report = fa_verify::verify_bundle(
        &produced.bundle.bytes,
        &[book.checkpoint_public_key()],
        Some(&produced.receipt),
    )
    .unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    let facts = report.receipt.expect("the receipt verified");
    assert_eq!(
        (facts.producer_principal, facts.produced_at_seq),
        (principal.0, at.0)
    );
    assert_eq!(facts.capability_commitment, producer.commitment().unwrap());
    assert_eq!(
        book.produce_bundle(principal, &producer, Some(fa_model::Oid([9; 32])), &request)
            .unwrap()
            .unwrap(),
        None,
        "a state not on the chain"
    );
}

/// Bundle admission covers every integrity and document read, not just the
/// selected output. Even an old state or one account's interval verifies
/// complete retained journal records against HEAD (fa-0x0, fa-2q91).
#[test]
fn bundles_judge_current_integrity_reach_before_selecting_historical_states() {
    let (mut book, usd, day, entry) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["produce", "read"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let original = book
        .produce_bundle(principal, &producer, Some(first.stored.oid), &prefix)
        .unwrap()
        .unwrap()
        .unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        DateDay(day.0 + 20),
        b"later-rent",
        150_000,
    )
    .unwrap()
    .unwrap();
    let second = book.checkpoint(principal, &witness).unwrap().unwrap();
    let head = book.head().unwrap();
    let cash = account_vid(book.context().book_id, "1000");
    let interval = |to: i32, balance: Option<Option<i32>>| fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Index(fa_notary::ScopeRequest::Account {
            account: cash,
            from: day.0 - 14,
            to,
        }),
        balances: balance
            .map(|effective_through| fa_notary::BalanceRequest {
                account: cash,
                unit: usd.0,
                effective_through,
            })
            .into_iter()
            .collect(),
        inline_documents: false,
    };
    let state_of =
        |produced: &crate::book::ProducedBundle| produced.checkpoint.checkpoint.body.state_oid;
    let refused = |book: &mut Book, cap: &Capability, state, request, caveat: &str| {
        let refusal = book
            .produce_bundle(principal, cap, state, request)
            .unwrap()
            .expect_err("out of scope");
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{caveat}`")),
            "{}",
            refusal.message
        );
        refusal
    };

    let latest = book
        .produce_bundle(principal, &producer, None, &prefix)
        .unwrap()
        .unwrap()
        .expect("the latest state");
    assert_eq!(state_of(&latest), second.stored.oid);

    // A narrow output does not bound the integrity read. All six caveats
    // refuse before selection, including an interval within its effective
    // bound and a named entry wholly contained in the earlier checkpoint.
    let within = interval(day.0, Some(Some(day.0)));
    let past = interval(day.0 + 20, None);
    let every_day = interval(day.0, Some(None));
    let named_entry = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Entries(vec![entry]),
        balances: Vec::new(),
        inline_documents: false,
    };
    for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
        let expected = refused(&mut book, &scoped, None, &prefix, caveat);
        for request in [&prefix, &within, &past, &every_day, &named_entry] {
            for state in [
                None,
                Some(first.stored.oid),
                Some(second.stored.oid),
                Some(Oid([0xff; 32])),
            ] {
                assert_eq!(
                    refused(&mut book, &scoped, state, request, caveat),
                    expected,
                    "scope refusal reveals neither state existence nor selected contents"
                );
            }
        }
    }
    for pin in [CommitSeq(first.stored.recorded_at.0 - 1), head] {
        refused(
            &mut book,
            &producer.clone().known_at_most(pin),
            Some(first.stored.oid),
            &prefix,
            "known_at",
        );
    }

    // Current whole-book authority can still select the exact historical
    // checkpoint after later posts. Its body remains identical and verifies
    // independently; its new receipt records the present production time.
    let historical = book
        .produce_bundle(principal, &producer, Some(first.stored.oid), &prefix)
        .unwrap()
        .unwrap()
        .expect("the historical state remains available to admitted authority");
    assert_eq!(state_of(&historical), first.stored.oid);
    assert_eq!(historical.bundle, original.bundle);
    let report = fa_verify::verify_bundle(
        &historical.bundle.bytes,
        &[book.checkpoint_public_key()],
        Some(&historical.receipt),
    )
    .unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
    assert_eq!(
        report.manifest.through_seq, first.stored.state.through_seq.0,
        "the bundle proves the requested state's prefix"
    );
    for request in [&within, &named_entry] {
        let selected = book
            .produce_bundle(principal, &producer, Some(first.stored.oid), request)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified = fa_verify::verify_bundle(
            &selected.bundle.bytes,
            &[book.checkpoint_public_key()],
            Some(&selected.receipt),
        )
        .unwrap();
        assert!(verified.verified(), "{:#?}", verified.checks);
    }
    assert_eq!(
        book.head().unwrap(),
        head,
        "exports and refusals publish nothing"
    );
}

#[test]
fn retiring_an_embedded_signing_key_refuses_prepared_and_new_signatures() {
    let (mut book, _, day, _) = certified_fixture();
    let holder = VId(1);
    let capability = Capability::embedded(holder, &["approve"]).unwrap();
    let key = fa_notary::SigningKey::from_seed(&[234; 32]);
    let wrong_key = fa_notary::SigningKey::from_seed(&[235; 32]);
    book.register_principal_key(
        capability.clone(),
        &key,
        None,
        day,
        b"embedded-principal-key",
        "Register the embedded approver's key",
    )
    .unwrap()
    .unwrap();
    let proposal = [79; 32];
    let prepared = book
        .prepare_approval_signature(&capability, proposal)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.public_key, key.public_key());
    let digest = prepared.approval.digest().unwrap();
    let signature = fa_policy::PrincipalSignature {
        scheme: fa_policy::principal_key::SCHEME_ED25519,
        generation: prepared.generation,
        key_id: prepared.key_id,
        bytes: key.sign(&fa_policy::principal_key::approval_message(&digest)),
    };

    let before = book.head().unwrap();
    let retire = |book: &mut Book, signer: &fa_notary::SigningKey| {
        book.retire_principal_key(
            capability.clone(),
            signer,
            day,
            b"retire-embedded-principal-key",
            "Retire the embedded approver's key",
        )
        .unwrap()
    };
    let refusal = retire(&mut book, &wrong_key).unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PRINCIPAL_KEY);
    assert_eq!(book.head().unwrap(), before);

    let retired = retire(&mut book, &key).unwrap();
    assert!(!retired.already_recorded);
    assert_eq!(retired.key_id, prepared.key_id);
    let replayed = retire(&mut book, &key).unwrap();
    assert!(replayed.already_recorded);
    assert_eq!(replayed.control_entry, retired.control_entry);
    assert_eq!(replayed.recorded_at, retired.recorded_at);

    let prepare_refusal = book
        .prepare_approval_signature(&capability, proposal)
        .unwrap()
        .unwrap_err();
    let detached_refusal = book
        .approve_detached(capability.clone(), proposal, signature)
        .unwrap()
        .unwrap_err();
    let direct_refusal = book
        .approve_signed(capability.clone(), proposal, &key)
        .unwrap()
        .unwrap_err();
    let unsigned_refusal = book.approve(capability, proposal).unwrap().unwrap_err();
    for refusal in [
        prepare_refusal,
        detached_refusal,
        direct_refusal,
        unsigned_refusal,
    ] {
        assert_eq!(refusal.code, fa_journal::refusal::code::APPROVAL_SIGNATURE);
        assert!(refusal.message.contains("retired"));
    }
    assert_eq!(book.head().unwrap(), retired.recorded_at);
}

#[test]
fn principal_key_history_applies_the_same_admission_to_async_and_sync_reads() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let approver = Capability::embedded(principal, &["approve"]).unwrap();
    let other_approver = Capability::embedded(VId(2), &["approve"]).unwrap();
    let reader = Capability::embedded(VId(2), &["read"]).unwrap();
    let unrelated = Capability::embedded(principal, &["post"]).unwrap();
    let signer = fa_notary::SigningKey::from_seed(&[232; 32]);
    let registered = book
        .register_principal_key(
            approver.clone(),
            &signer,
            None,
            day,
            b"principal-key-history-admission",
            "Register the principal's signing key",
        )
        .unwrap()
        .unwrap();
    let pinned_reader = reader.clone().known_at_most(registered.recorded_at);
    let pinned_approver = approver.clone().known_at_most(registered.recorded_at);
    let purposes = book.purposes();

    for allowed in [&approver, &reader] {
        let synchronous = book.principal_keys(allowed, principal).unwrap().unwrap();
        let asynchronous =
            with_store!(&book.store, core => core.principal_keys(&purposes, allowed, principal))
                .unwrap()
                .unwrap();
        assert_eq!(synchronous, asynchronous);
        assert_eq!(asynchronous.len(), 1);
        assert_eq!(asynchronous[0].control_entry, registered.control_entry);
        assert_eq!(asynchronous[0].key.public_key, signer.public_key());
    }

    for denied in [
        &other_approver,
        &unrelated,
        &pinned_reader,
        &pinned_approver,
    ] {
        let synchronous = book.principal_keys(denied, principal).unwrap().unwrap_err();
        let asynchronous =
            with_store!(&book.store, core => core.principal_keys(&purposes, denied, principal))
                .unwrap()
                .unwrap_err();
        assert_eq!(synchronous.code, asynchronous.code);
        assert_eq!(asynchronous.exit, fa_journal::exit::SAFETY);
    }
    assert_eq!(book.head().unwrap(), registered.recorded_at);
}

#[test]
fn portable_trial_balance_replays_across_principal_key_retirement() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let approver = Capability::embedded(principal, &["approve"]).unwrap();
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let signer = fa_notary::SigningKey::from_seed(&[234; 32]);
    book.register_principal_key(
        approver.clone(),
        &signer,
        None,
        day,
        b"report-key-registration",
        "Register the report fixture's approval key",
    )
    .unwrap()
    .unwrap();

    let selection = crate::TrialBalanceSelection::AsOf(day);
    let before = book
        .certify_trial_balance(selection.clone(), None)
        .unwrap()
        .unwrap();
    let retired = book
        .retire_principal_key(
            approver,
            &signer,
            day,
            b"report-key-retirement",
            "Retire the report fixture's approval key",
        )
        .unwrap()
        .unwrap();
    let after = book
        .certify_trial_balance(selection, None)
        .unwrap()
        .unwrap();
    assert_eq!(after.certificate.known_at, retired.recorded_at);
    assert!(after.certificate.known_at > before.certificate.known_at);
    assert_eq!(
        after.certificate.journal_leaves,
        before.certificate.journal_leaves + 1
    );
    assert_eq!(after.report.rows, before.report.rows);

    let checkpoint = book.checkpoint(principal, &witness).unwrap().unwrap();
    let trusted_keys = [book.checkpoint_public_key()];
    let produced = book
        .produce_report_bundle(
            principal,
            &producer,
            Some(checkpoint.stored.oid),
            &after.certificate,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let verified = fa_verify::report::verify_report(
        &produced.bundle.bytes,
        &trusted_keys,
        None,
        Some(&produced.receipt),
    )
    .unwrap();
    assert_eq!(verified.known_at, retired.recorded_at.0);
    assert_eq!(verified.certificate_digest, after.certificate.digest);
    assert_eq!(verified.output_digest, after.certificate.output_digest);

    let parent = crate::consolidation::ReplayedParentTrialBalance::verify_portable_parent(
        &crate::consolidation::PortableParentBundle {
            bundle: &produced.bundle.bytes,
            trusted_keys: &trusted_keys,
            expected_checkpoint: None,
            receipt: Some(&produced.receipt),
            expected_certificate: Some(&after.certificate.digest),
        },
    )
    .unwrap();
    assert_eq!(parent.trial_balance(), &after.report);
}

#[test]
fn production_format_refusals_assign_no_bates_and_preserve_the_journal() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let key = fa_notary::SigningKey::from_seed(&[233; 32]);
    book.register_principal_key(
        Capability::embedded(principal, &["approve"]).unwrap(),
        &key,
        None,
        day,
        b"production-format-key",
        "Register the production formatter test's attesting principal",
    )
    .unwrap()
    .unwrap();
    book.sign_with_principal_key(key);
    let document = book.documents(None).unwrap().unwrap()[0].oid;
    let documents = vec![fa_journal::ProducedDocument {
        document,
        pages: None,
        designation: None,
    }];
    let claims = crate::PrivilegeClaims::default();
    for (index, (matter, prefix, label, message)) in [
        (
            "matter,with-comma",
            "CASE",
            None,
            "cannot be represented exactly",
        ),
        (
            "comma-prefix",
            "CASE,",
            None,
            "cannot be represented exactly",
        ),
        (
            "matterþwith-thorn",
            "CASE",
            None,
            "cannot be represented exactly",
        ),
        (
            "ambiguous-exhibit",
            "CASE",
            Some("A;B"),
            "cannot be represented exactly",
        ),
        (
            "forward-path-prefix",
            "../../escape",
            None,
            "path separator",
        ),
        ("backward-path-prefix", "..\\escape", None, "path separator"),
    ]
    .into_iter()
    .enumerate()
    {
        // These are admitted journal objects. Format-specific refusals belong
        // to production preflight, before its irreversible Bates assignment.
        book.open_production(
            producer.clone(),
            fa_journal::ProductionProfile {
                book_id: book.context().book_id,
                matter: matter.into(),
                bates_prefix: prefix.into(),
                first_bates: 41,
                load_file_format: 1,
                protective_order: None,
            },
            day,
            format!("format-profile-{index}").as_bytes(),
        )
        .unwrap()
        .unwrap();
        if let Some(label) = label {
            book.mark_exhibit(producer.clone(), matter, document, label)
                .unwrap()
                .unwrap();
        }
        let before = book.head().unwrap();
        let profile = book
            .production(&producer, matter)
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(profile.next_bates, 41);
        assert!(profile.ranges.is_empty());
        let refusal = book
            .produce_volume(
                &producer,
                matter,
                documents.clone(),
                &claims,
                "VOL001",
                day,
                format!("format-refusal-{index}").as_bytes(),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", 2));
        assert!(refusal.message.contains(message), "{matter}: {refusal:?}");
        assert_eq!(book.head().unwrap(), before, "{matter}");
        assert_eq!(
            book.production(&producer, matter)
                .unwrap()
                .unwrap()
                .unwrap(),
            profile,
            "{matter}"
        );
        let reader = Capability::embedded(producer.holder(), &["read"]).unwrap();
        assert!(
            book.document_bates_ranges(&reader, &document)
                .unwrap()
                .unwrap()
                .is_empty()
        );
    }

    // Direct journal production is independent of delivery. Rendering its
    // already assigned ranges must also refuse an escaping native filename.
    for matter in ["forward-path-prefix", "backward-path-prefix"] {
        let produced = book
            .produce(
                producer.clone(),
                matter,
                documents.clone(),
                day,
                format!("direct-{matter}").as_bytes(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(produced.ranges[0].range.start, 41);
        let before = book.head().unwrap();
        let refusal = book
            .production_volume(&producer, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-100", 2));
        assert!(refusal.message.contains("path separator"));
        assert_eq!(book.head().unwrap(), before);
    }

    book.open_production(
        producer.clone(),
        fa_journal::ProductionProfile {
            book_id: book.context().book_id,
            matter: "representable-matter".into(),
            bates_prefix: "CASE".into(),
            first_bates: 41,
            load_file_format: 1,
            protective_order: None,
        },
        day,
        b"format-positive-profile",
    )
    .unwrap()
    .unwrap();
    book.mark_exhibit(producer.clone(), "representable-matter", document, "Px-12")
        .unwrap()
        .unwrap();
    let before = book.head().unwrap();
    let (produced, rendered) = book
        .produce_volume(
            &producer,
            "representable-matter",
            documents,
            &claims,
            "VOL001",
            day,
            b"format-positive-volume",
        )
        .unwrap()
        .unwrap();
    assert!(book.head().unwrap() > before);
    assert_eq!(rendered.records[0].bates.start_number, 41);
    assert!(produced.next_bates > 41);
    assert!(!rendered.natives.is_empty());
    assert_eq!(
        fa_formats::load_file::parse_concordance_dat(rendered.dat.as_ref().unwrap()).unwrap(),
        rendered.records
    );
    let before = book.head().unwrap();
    assert_eq!(
        book.production_volume(&producer, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap(),
        rendered
    );
    assert_eq!(book.head().unwrap(), before);
}

#[test]
fn production_volumes_judge_scope_and_current_authority_before_matter_reads() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    book.open_production(
        producer.clone(),
        fa_journal::ProductionProfile {
            book_id: book.context().book_id,
            matter: "known-matter".into(),
            bates_prefix: "CASE".into(),
            first_bates: 1,
            load_file_format: 1,
            protective_order: None,
        },
        day,
        b"open-scope-matter",
    )
    .unwrap()
    .unwrap();
    let document = book.documents(None).unwrap().unwrap()[0].oid;
    let documents = vec![fa_journal::ProducedDocument {
        document,
        pages: None,
        designation: None,
    }];
    let produced = book
        .produce(
            producer.clone(),
            "known-matter",
            documents.clone(),
            day,
            b"scope-volume-source",
        )
        .unwrap()
        .unwrap();
    let claims = crate::PrivilegeClaims::default();
    let rendered = book
        .production_volume(&producer, &produced, &claims, "VOL001")
        .unwrap()
        .unwrap();
    assert!(!rendered.natives.is_empty());
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    assert_eq!(
        book.production_volume(&reader, &produced, &claims, "VOL001")
            .unwrap()
            .unwrap(),
        rendered,
        "rendering existing ranges remains a read, without new production authority"
    );
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let before = book.head().unwrap();
    let mut denied: Vec<_> = proof_scope_denials(&producer, day, before)
        .into_iter()
        .map(|(caveat, capability)| (Some(caveat), capability, "FA-REF-011"))
        .collect();
    denied.push((None, producer.clone().expiring_at(before), "FA-REF-014"));
    denied.push((
        None,
        Capability::embedded(principal, &["produce"]).unwrap(),
        "FA-REF-011",
    ));
    for (caveat, capability, code) in denied {
        let mut expected = None;
        for matter in ["known-matter", "unknown-matter"] {
            for volume in ["VOL001", "not/a/volume"] {
                for refusal in [
                    book.produce_bundle_volume(
                        principal,
                        &capability,
                        matter,
                        Some(Oid([0xff; 32])),
                        &prefix,
                        &claims,
                        volume,
                        day,
                        Some(b"denied-bundle-volume"),
                    )
                    .unwrap()
                    .unwrap_err(),
                    book.produce_volume(
                        &capability,
                        matter,
                        documents.clone(),
                        &claims,
                        volume,
                        day,
                        b"denied-document-volume",
                    )
                    .unwrap()
                    .unwrap_err(),
                    book.production_volume(&capability, &produced, &claims, volume)
                        .unwrap()
                        .unwrap_err(),
                ] {
                    assert_eq!((refusal.code, refusal.exit), (code, 7));
                    if let Some(caveat) = caveat {
                        assert!(refusal.message.contains(&format!("`{caveat}`")));
                    }
                    if let Some(expected) = &expected {
                        assert_eq!(
                            &refusal, expected,
                            "no matter or volume detail before authority"
                        );
                    } else {
                        expected = Some(refusal);
                    }
                }
            }
        }
    }
    assert_eq!(
        book.head().unwrap(),
        before,
        "refusal assigns no Bates numbers"
    );
}

fn proof_scope_denials(
    capability: &Capability,
    day: DateDay,
    pin: CommitSeq,
) -> [(&'static str, Capability); 6] {
    [
        (
            "accounts",
            capability.clone().for_accounts(&["1000"]).unwrap(),
        ),
        (
            "periods",
            capability.clone().for_periods(&["FY2026-P03"]).unwrap(),
        ),
        ("effective", capability.clone().effective_through(day)),
        ("known_at", capability.clone().known_at_most(pin)),
        (
            "branch",
            capability.clone().on_branch(Id128([0xd1; 16])).unwrap(),
        ),
        (
            "books",
            capability.clone().for_books(&[Id128([0xf1; 16])]).unwrap(),
        ),
    ]
}

/// Proofs recompute the whole chain at HEAD even when the output names
/// one entry, account or historical checkpoint. The embedded facade must
/// enforce that actual reach as the CLI does (fa-0x0); in particular, a
/// balance proof's complete payload closure cannot leak the other account.
#[test]
fn proof_exports_require_whole_book_scope_before_checkpoint_selection() {
    use crate::{ProofKind, ProofRequest, SuffixRequest};
    use fa_policy::{Op, Profile};

    let (mut book, usd, day, entry) = certified_fixture();
    let principal = VId(1);
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    post_rent(
        &mut book,
        usd,
        principal,
        day,
        b"proof-suffix-rent",
        150_000,
    )
    .unwrap()
    .unwrap();
    let second = book.checkpoint(principal, &witness).unwrap().unwrap();
    let before = book.head().unwrap();
    let producer = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let book_scoped = producer
        .clone()
        .for_books(&[book.context().book_id])
        .unwrap();
    let agent =
        Capability::new(principal, Profile::Agent, &[Op::Read, Op::Produce], VId(1)).unwrap();
    let old =
        fa_verify::Checkpoint::decode(&crate::proof::checkpoint_bytes(&first.stored).unwrap())
            .unwrap();
    let new =
        fa_verify::Checkpoint::decode(&crate::proof::checkpoint_bytes(&second.stored).unwrap())
            .unwrap();

    for kind in [
        ProofKind::State,
        ProofKind::Checkpoint,
        ProofKind::SignedCheckpoint,
        ProofKind::Inclusion {
            entry,
            with_record: false,
        },
        ProofKind::Inclusion {
            entry,
            with_record: true,
        },
        ProofKind::Consistency {
            next_state: second.stored.oid,
        },
        ProofKind::Prefix,
        ProofKind::PrefixWithRecords,
        ProofKind::Balance {
            account: account_vid(book.context().book_id, "1000"),
            unit: usd,
            effective_through: Some(day),
        },
    ] {
        let request = ProofRequest {
            state: Some(first.stored.oid),
            kind,
        };
        let produced = book
            .export_proof(principal, &book_scoped, request)
            .unwrap()
            .unwrap();
        let by_agent = book
            .export_proof(principal, &agent, request)
            .unwrap()
            .unwrap();
        assert_eq!(
            produced, by_agent,
            "read-only proofs remain lawful for an Agent"
        );
        assert_eq!(produced.checkpoint.oid, first.stored.oid);
        assert!(!produced.bytes.is_empty());
        if kind == ProofKind::State {
            let state = fa_verify::verify_state(&produced.bytes).unwrap();
            assert_eq!(state.oid, first.stored.oid.0);
            assert_eq!(state.checkpoint, old);
        }
        if kind == ProofKind::PrefixWithRecords {
            fa_verify::proof::production::derivation::verify_prefix_with_records(
                &produced.bytes,
                &old,
            )
            .expect("complete authorized payload prefix verifies offline");
        }
        for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
            let refusal = book
                .export_proof(principal, &scoped, request)
                .unwrap()
                .expect_err("a requested proof never widens read scope");
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7), "{kind:?}");
            assert!(
                refusal.message.contains(&format!("`{caveat}`")),
                "{refusal:?}"
            );
            let absent = book
                .export_proof(
                    principal,
                    &scoped,
                    ProofRequest {
                        state: Some(Oid([0xff; 32])),
                        ..request
                    },
                )
                .unwrap()
                .unwrap_err();
            assert_eq!(
                refusal, absent,
                "scope refusal does not reveal checkpoint existence"
            );
        }
    }

    let request = SuffixRequest {
        state: first.stored.oid,
        next_state: Some(second.stored.oid),
    };
    let suffix = book
        .export_suffix(principal, &producer, request)
        .unwrap()
        .unwrap();
    fa_verify::verify_consistency(&suffix.consistency, &old, &new).unwrap();
    assert_eq!(suffix.records.len() as u64, new.leaf_count - old.leaf_count);
    assert!(!suffix.records.is_empty());
    for record in &suffix.records {
        assert_eq!(
            fa_verify::verify_inclusion(record, &new).unwrap().record,
            fa_verify::RecordCheck::Recomputed,
        );
    }
    for (caveat, scoped) in proof_scope_denials(&producer, day, first.stored.recorded_at) {
        let refusal = book
            .export_suffix(principal, &scoped, request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert!(
            refusal.message.contains(&format!("`{caveat}`")),
            "{refusal:?}"
        );
        let absent = book
            .export_suffix(
                principal,
                &scoped,
                SuffixRequest {
                    state: Oid([0xff; 32]),
                    next_state: None,
                },
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal, absent);
    }
    assert_eq!(
        book.head().unwrap(),
        before,
        "export and refusal publish nothing"
    );
}

/// The same whole-chain verification powers witness cosigning. Scope
/// admission precedes checkpoint selection and even decoding caller-supplied
/// prior/onto bytes; those inputs cannot turn a scoped reader into a witness
/// of out-of-scope history (fa-0x0).
#[test]
fn checkpoint_witnesses_judge_scope_before_inputs_or_signatures() {
    let (mut book, _, day, _) = certified_fixture();
    let principal = VId(1);
    let witness = Capability::embedded(principal, &["read", "witness"]).unwrap();
    let book_scoped = witness
        .clone()
        .for_books(&[book.context().book_id])
        .unwrap();
    let published = book.checkpoint(principal, &witness).unwrap().unwrap();
    let before = book.head().unwrap();
    let key = fa_notary::SigningKey::from_seed(&[0x76; 32]);
    let request = crate::WitnessRequest {
        state: Some(published.stored.oid),
        ..crate::WitnessRequest::default()
    };
    let cosigned = book
        .witness_checkpoint(principal, &book_scoped, &key, request)
        .unwrap()
        .unwrap();
    let verified = fa_verify::verify_checkpoint(
        &cosigned.cosigned,
        &[book.checkpoint_public_key(), key.public_key()],
    )
    .expect("both authorized signatures verify independently");
    assert_eq!(verified.signed_by.len(), 2);
    assert_eq!(cosigned.checkpoint.oid, published.stored.oid);
    for (caveat, scoped) in proof_scope_denials(&witness, day, published.stored.recorded_at) {
        for requested in [
            request,
            crate::WitnessRequest::default(),
            crate::WitnessRequest {
                state: Some(Oid([0xff; 32])),
                ..request
            },
            crate::WitnessRequest {
                previous: Some(b"not a checkpoint"),
                ..request
            },
            crate::WitnessRequest {
                onto: Some(b"not a checkpoint"),
                ..request
            },
        ] {
            let refusal = book
                .witness_checkpoint(principal, &scoped, &key, requested)
                .unwrap()
                .expect_err("a scoped witness cannot observe or cosign the whole chain");
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
            assert!(
                refusal.message.contains(&format!("`{caveat}`")),
                "{refusal:?}"
            );
        }
    }
    assert_eq!(
        book.head().unwrap(),
        before,
        "cosigning and refusal publish nothing"
    );
}

fn spec(book_id: Id128) -> (BookSpec, fa_money::UnitId) {
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let units = fa_money::UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    (
        BookSpec {
            book_id,
            name: "Facade Co".into(),
            base_unit: usd,
            calendar,
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        usd,
    )
}

fn post_rent(
    book: &mut Book,
    usd: fa_money::UnitId,
    principal: VId,
    day: DateDay,
    key: &[u8],
    cents_credit: i128,
) -> Outcome<Posted> {
    let source = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"INVOICE (facade fixture source document)".to_vec(),
    };
    post_rent_citing(
        book,
        usd,
        principal,
        day,
        key,
        (150_000, cents_credit),
        &source,
    )
}

/// Post explicit debit/credit amounts, citing `source` (added first).
/// [`post_rent`] keeps its fixed debit for the original imbalance negative.
fn post_rent_citing(
    book: &mut Book,
    usd: fa_money::UnitId,
    principal: VId,
    day: DateDay,
    key: &[u8],
    (cents_debit, cents_credit): (i128, i128),
    source: &fa_journal::Document,
) -> Outcome<Posted> {
    let book_id = book.context().book_id;
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "6000"),
            Amount::new(usd, cents_debit),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "1000"),
            Amount::new(usd, cents_credit),
        ),
    ];
    book.add_document(source)?
        .expect("the fixture document is admitted");
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: None,
        description: book.seal_text("March rent")?,
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![source.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    book.post(PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(principal, &["post"]).expect("post"),
    })
}

fn chart(usd: fa_money::UnitId) -> Vec<AccountSpec> {
    vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6000".into(),
            name: "Rent".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ]
}

fn certified_fixture() -> (Book, fa_money::UnitId, DateDay, VId) {
    let (spec, usd) = spec(Id128([0xc1; 16]));
    let mut book = Book::create_memory(
        BookKeys::for_development(0xc1),
        spec,
        Entropy::deterministic(193),
    )
    .unwrap();
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"cert-chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2026,
        VId(1),
        &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    for code in ["FY2026-P03", "FY2026-P04"] {
        book.transition_period(
            code,
            PeriodTransition::Open,
            principal,
            1,
            code.as_bytes(),
            &Capability::embedded(principal, &["close"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    }
    let posted = post_rent(&mut book, usd, principal, day, b"cert-rent", 150_000)
        .unwrap()
        .unwrap();
    (book, usd, day, posted.entry_ref().vid)
}

fn certificate_tick(book: &mut Book, ns: u64, monotonic_ok: bool) -> fa_journal::Ticked {
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
    runtime
        .block_on(book.record_tick(&root, ns, monotonic_ok, &witness))
        .unwrap()
        .unwrap()
}

#[test]
fn production_receipts_bind_the_selected_checkpoint_time_evidence() {
    let (mut book, _, _, _) = certified_fixture();
    let principal = VId(1);
    let producer = Capability::embedded(principal, &["produce", "read"]).unwrap();
    let witness = Capability::embedded(principal, &["witness"]).unwrap();
    let first_tick = certificate_tick(&mut book, 1_000, true);
    let certified = book
        .certify_trial_balance(
            crate::TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    let first = book.checkpoint(principal, &witness).unwrap().unwrap();
    let prefix = fa_notary::BundleRequest {
        scope: fa_notary::BundleScope::Prefix,
        balances: Vec::new(),
        inline_documents: false,
    };
    let produce = |book: &mut Book, state, expected_time| {
        let at = book.head().unwrap();
        let keys = [book.checkpoint_public_key()];
        let bundle = book
            .produce_bundle(principal, &producer, Some(state), &prefix)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified =
            fa_verify::verify_bundle(&bundle.bundle.bytes, &keys, Some(&bundle.receipt)).unwrap();
        assert!(verified.verified(), "{:#?}", verified.checks);
        let receipt = verified.receipt.unwrap();
        assert_eq!(receipt.produced_at_seq, at.0);
        assert_eq!(receipt.time_evidence_oid, Some(expected_time));
        assert_eq!(
            bundle.checkpoint.checkpoint.body.time_evidence_oid,
            Some(Oid(expected_time))
        );

        let report = book
            .produce_report_bundle(principal, &producer, Some(state), &certified.certificate)
            .unwrap()
            .unwrap()
            .unwrap();
        let verified_report = fa_verify::report::verify_report(
            &report.bundle.bytes,
            &keys,
            None,
            Some(&report.receipt),
        )
        .unwrap();
        let receipt = verified_report.receipt.unwrap();
        assert_eq!(receipt.produced_at_seq, at.0);
        assert_eq!(receipt.time_evidence_oid, Some(expected_time));
        assert_eq!(
            verified_report.checkpoint.time_evidence_oid,
            Some(expected_time)
        );
        (bundle, report)
    };
    let (original, original_report) = produce(
        &mut book,
        first.stored.oid,
        first_tick.entry_ref.entry_digest,
    );

    // Later observations do not rewrite an older prefix's authenticated time.
    // The production sequence advances, while both content bundles remain exact.
    let later_tick = certificate_tick(&mut book, 1_100, false);
    let (historical, historical_report) = produce(
        &mut book,
        first.stored.oid,
        first_tick.entry_ref.entry_digest,
    );
    assert_eq!(historical.bundle, original.bundle);
    assert_eq!(historical_report.bundle, original_report.bundle);
    assert_ne!(historical.receipt, original.receipt);
    assert_ne!(historical_report.receipt, original_report.receipt);

    // A new checkpoint binds the actual latest tick, including its explicit
    // uncorroborated flag. Carrying that digest does not upgrade its evidence.
    let latest = book.checkpoint(principal, &witness).unwrap().unwrap();
    produce(
        &mut book,
        latest.stored.oid,
        later_tick.entry_ref.entry_digest,
    );
}

#[test]
fn instant_certificates_keep_their_original_frontier_and_tick_brackets() {
    use crate::{ReportCertificate, TrialBalanceSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let selection = TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let refused = book.resolve_known_at_instant(base).unwrap().unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-151", 3));

    let lower = certificate_tick(&mut book, base + 100, true);
    post_rent(&mut book, usd, VId(1), day, b"inside-first-bucket", 150_000)
        .unwrap()
        .unwrap();
    let frontier = book.head().unwrap();
    let open = book
        .certify_trial_balance_at_instant(selection.clone(), base + 105)
        .unwrap()
        .unwrap();
    let evidence = open.certificate.time_selection.as_ref().unwrap();
    assert_eq!(evidence.resolution.frontier, frontier.0);
    assert_eq!(evidence.resolution.resolved_seq, frontier.0);
    assert_eq!(evidence.lower_entry, lower.tick.entry);
    assert!(evidence.resolution.upper.is_none());
    assert!(evidence.upper_entry.is_none());
    assert_eq!(open.report.unit_totals[&usd.0], (300_000, 300_000));
    assert_eq!(book.head().unwrap(), frontier, "certification is read-only");

    // New commits can extend a still-open bucket. Its earlier certificate
    // must replay the old frontier, even after an upper tick later arrives.
    post_rent(&mut book, usd, VId(1), day, b"extend-open-bucket", 150_000)
        .unwrap()
        .unwrap();
    let before_upper = book.head().unwrap();
    let upper = certificate_tick(&mut book, base + 110, false);
    post_rent(&mut book, usd, VId(1), day, b"after-upper-tick", 150_000)
        .unwrap()
        .unwrap();
    let current = book.head().unwrap();
    let closed = book
        .certify_trial_balance_at_instant(selection.clone(), base + 105)
        .unwrap()
        .unwrap();
    let time = closed.certificate.time_selection.as_ref().unwrap();
    assert_eq!(time.resolution.frontier, current.0);
    assert_eq!(time.resolution.resolved_seq, before_upper.0);
    assert_eq!(time.upper_entry, Some(upper.tick.entry));
    assert_eq!(
        time.resolution.upper.unwrap().recorded_at,
        upper.recorded_at.0
    );
    assert_eq!(time.resolution.precision_grade(), "tick_bucket");
    assert_eq!(
        time.resolution.source_grade(),
        "uncorroborated_daemon_clock"
    );
    assert_eq!(closed.report.unit_totals[&usd.0], (450_000, 450_000));
    assert_eq!(
        book.trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &["FY2026-P03".into()],
        )
        .unwrap()
        .unwrap()
        .unit_totals[&usd.0],
        (600_000, 600_000)
    );

    for saved in [&open, &closed] {
        let encoded = saved.certificate.canonical_bytes().unwrap();
        assert!(encoded.starts_with(crate::certificate::INSTANT_CERTIFICATE_FORMAT));
        let decoded = ReportCertificate::decode(&encoded).unwrap();
        assert_eq!(decoded, saved.certificate);
        assert_eq!(
            book.replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &decoded,)
                .unwrap()
                .unwrap(),
            saved.report
        );
    }
    assert_eq!(book.head().unwrap(), current, "replay appends nothing");
    let exact = book.resolve_known_at_instant(base + 110).unwrap().unwrap();
    assert_eq!(exact.lower_entry, upper.tick.entry);
    assert_eq!(exact.resolution.resolved_seq, current.0);
    assert!(exact.upper_entry.is_none());
    let before_first = book
        .resolve_known_at_instant(base + 99)
        .unwrap()
        .unwrap_err();
    assert_eq!((before_first.code, before_first.exit), ("FA-REF-151", 3));

    // A self-consistent rehash cannot substitute a different tick identity.
    let mut forged = closed.certificate.clone();
    forged.time_selection.as_mut().unwrap().lower_entry = VId(0xdead);
    let raw = forged.canonical_bytes().unwrap();
    let mut hasher = fgdb_crypto::Hasher::new();
    hasher.update(crate::certificate::INSTANT_CERTIFICATE_FORMAT);
    hasher.update(&raw[..raw.len() - 32]);
    forged.digest = hasher.finalize().0;
    let decoded = ReportCertificate::decode(&forged.canonical_bytes().unwrap()).unwrap();
    let refusal = book
        .replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &decoded)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));

    let sequence = book
        .certify_trial_balance(selection, Some(frontier))
        .unwrap()
        .unwrap();
    assert!(sequence.certificate.time_selection.is_none());
    assert!(
        sequence
            .certificate
            .canonical_bytes()
            .unwrap()
            .starts_with(crate::certificate::CERTIFICATE_FORMAT)
    );
    assert_eq!(sequence.report, open.report);
}

#[test]
fn instant_certificate_replay_checks_upper_tick_beyond_the_report_prefix() {
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{property, relation};
    for retire in [false, true] {
        let (mut book, _, day, _) = certified_fixture();
        let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
            .unwrap()
            .unix_ns();
        certificate_tick(&mut book, base + 100, true);
        let upper = certificate_tick(&mut book, base + 110, true);
        let certificate = book
            .certify_trial_balance_at_instant(TrialBalanceSelection::AsOf(day), base + 105)
            .unwrap()
            .unwrap()
            .certificate;
        let frontier = CommitSeq(
            certificate
                .time_selection
                .as_ref()
                .unwrap()
                .resolution
                .frontier,
        );
        assert!(certificate.known_at < upper.recorded_at);
        assert!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .is_ok()
        );

        // The upper bracket lies outside the report's native read closure.
        // Its later alteration must still invalidate the time interpretation.
        let contexts = book.purposes();
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        if retire {
            change.delete_vertex(upper.entry_ref.vid);
        } else {
            change.set_vertex_property(
                upper.entry_ref.vid,
                property::FA_PAYLOAD,
                Some(fgdb_types::CanonicalScalar::bytes(b"rewritten tick".to_vec()).unwrap()),
            );
        }
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change))).unwrap();
        let historical =
            with_store!(&book.store, core => core.db.vertex_at(upper.entry_ref.vid, frontier))
                .unwrap()
                .unwrap();
        let old = Entry::decode(
            &fa_journal::rows::bytes(&historical, property::FA_PAYLOAD, "tick.payload").unwrap(),
        )
        .unwrap();
        assert!(matches!(
            old.proposal.control,
            Some(fa_model::ControlPayload::TimeTick { observed_utc_ns, .. })
                if observed_utc_ns == base + 110
        ));
        let head = book.head().unwrap();
        let refusal = book
            .replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
        assert!(
            book.certificate_status(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .is_err()
        );
        assert_eq!(
            book.head().unwrap(),
            head,
            "failed reads never repair or append"
        );
    }
}

#[test]
fn certified_trial_balance_replays_after_later_and_backdated_postings() {
    use crate::{CertificateStatus, ReportCertificate, TrialBalanceSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let before = book.head().unwrap();
    let selection = TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let certified = book
        .certify_trial_balance(selection.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.head().unwrap(),
        before,
        "certification must not write to its input book"
    );
    assert_eq!(certified.report.known_at, before);
    assert_eq!(certified.report.unit_totals[&usd.0], (150_000, 150_000));
    assert_eq!(
        certified.certificate.inputs.len(),
        7,
        "metadata is part of the certified closure"
    );
    assert!(
        certified
            .certificate
            .inputs
            .iter()
            .all(|input| input.plan.snapshot_seq == before)
    );
    let serialized = certified.certificate.canonical_bytes().unwrap();
    let certificate = ReportCertificate::decode(&serialized).unwrap();
    assert_eq!(certificate, certified.certificate);
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    assert_eq!(
        book.replay_trial_balance(&reader, &certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert!(matches!(
        book.certificate_status(&reader, &certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));
    // Repeated selections normalize to exactly the same artifact at the
    // same sequence, independent of caller spelling/order.
    let duplicate = book
        .certify_trial_balance(
            TrialBalanceSelection::Periods(vec!["FY2026-P03".into(), "FY2026-P03".into()]),
            Some(before),
        )
        .unwrap()
        .unwrap();
    assert_eq!(duplicate.certificate.canonical_bytes().unwrap(), serialized);

    post_rent(
        &mut book,
        usd,
        VId(1),
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"later-april",
        150_000,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        book.certificate_status(&reader, &certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));
    assert_eq!(
        book.replay_trial_balance(&reader, &certificate)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        certificate.output
    );
    let backdated = post_rent(&mut book, usd, VId(1), day, b"backdated-march", 150_000)
        .unwrap()
        .unwrap();
    let superseded = match book
        .certificate_status(&reader, &certificate)
        .unwrap()
        .unwrap()
    {
        CertificateStatus::SupersededBy {
            later_entries,
            checked_at,
            cases,
        } => {
            assert!(cases.is_empty());
            Ok((later_entries, checked_at))
        }
        state => Err(format!(
            "backdated in-scope posting did not supersede report: {state:?}"
        )),
    };
    let (later_entries, checked_at) =
        superseded.expect("backdated in-scope posting did not supersede report");
    assert_eq!(later_entries, vec![backdated.entry_ref().vid]);
    assert_eq!(checked_at, book.head().unwrap());
    assert_eq!(
        book.trial_balance(&reader, &["FY2026-P03".into()])
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (300_000, 300_000)
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "replay must never replace the certified coordinate with HEAD"
    );
    assert_eq!(
        book.certify_trial_balance(selection, Some(before))
            .unwrap()
            .unwrap()
            .certificate
            .canonical_bytes()
            .unwrap(),
        serialized
    );
}

#[test]
fn generic_certificates_replay_exact_reports_and_retain_each_report_family() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{CertificateStatus, ReportCertificate, ReportOutput, ReportSelection};
    let (mut book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    let expected = [
        ReportOutput::ExplainBalance(Box::new(
            book.explain_balance(cash, "FY2026-P03", Some(at)).unwrap(),
        )),
        ReportOutput::OpenItems(book.open_items_report(Some(cash), Some(at)).unwrap()),
        ReportOutput::OpenItems(book.open_items_report(None, Some(at)).unwrap()),
    ];
    let selections = [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ];
    let mut certified = Vec::new();
    for (selection, expected) in selections.into_iter().zip(expected) {
        let result = book
            .certify_report(selection.clone(), Some(at))
            .unwrap()
            .unwrap();
        assert_eq!(result.report, expected);
        assert_eq!(result.report.known_at(), at);
        assert_eq!(result.certificate.known_at, at);
        assert_eq!(result.certificate.selection, selection);
        assert_eq!(
            result.certificate.output,
            result.report.canonical_bytes().unwrap()
        );
        assert_eq!(
            result.certificate.output_format(),
            selection.output_format()
        );
        assert!(result.certificate.time_selection.is_none());
        let bytes = result.certificate.canonical_bytes().unwrap();
        assert!(bytes.starts_with(crate::certificate::REPORT_CERTIFICATE_FORMAT));
        assert_eq!(
            ReportCertificate::decode(&bytes).unwrap(),
            result.certificate
        );
        assert_eq!(
            book.replay_report(&result.certificate).unwrap().unwrap(),
            result.report
        );
        assert_eq!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &result.certificate,
            )
            .unwrap()
            .unwrap_err()
            .code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "the typed trial-balance API must refuse a different report family"
        );
        certified.push(result);
    }
    assert_eq!(
        book.head().unwrap(),
        at,
        "certification and replay are reads"
    );
    assert_ne!(
        certified[1].certificate.digest, certified[2].certificate.digest,
        "the account filter is part of the certificate identity"
    );
    for result in certified {
        let retained = book
            .retain_certificate(VId(1), &producer, &result.certificate)
            .unwrap()
            .unwrap();
        let loaded = book.read_certificate(&retained.digest).unwrap().unwrap();
        assert_eq!(loaded, result.certificate);
        assert_eq!(book.replay_report(&loaded).unwrap().unwrap(), result.report);
        assert_eq!(
            book.retain_certificate(VId(1), &producer, &loaded)
                .unwrap()
                .unwrap(),
            retained
        );
        assert_eq!(book.head().unwrap(), retained.recorded_at);
        assert_eq!(
            book.certificate_status(&producer, &loaded)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current {
                checked_at: retained.recorded_at,
            }
        );
    }
    // Trial-balance callers retain the original sequence wire version.
    let trial = book
        .certify_report(crate::TrialBalanceSelection::AsOf(day).into(), Some(at))
        .unwrap()
        .unwrap();
    assert!(
        trial
            .certificate
            .canonical_bytes()
            .unwrap()
            .starts_with(crate::certificate::CERTIFICATE_FORMAT)
    );
    assert_eq!(
        trial.report,
        ReportOutput::TrialBalance(
            book.balance_as_of(&producer, day, Some(at))
                .unwrap()
                .unwrap()
        )
    );
}

#[test]
fn report_status_respects_account_filters_and_the_complete_explanation_fold() {
    use crate::{CertificateStatus, ReportSelection};
    let (mut book, usd, day, original) = certified_fixture();
    let book_id = book.context().book_id;
    let cash = account_vid(book_id, "1000");
    let explanation = book
        .certify_report(
            ReportSelection::ExplainBalance {
                account: cash,
                period: "FY2026-P03".into(),
            },
            None,
        )
        .unwrap()
        .unwrap();
    let filtered = book
        .certify_report(
            ReportSelection::OpenItems {
                account: Some(cash),
            },
            None,
        )
        .unwrap()
        .unwrap();
    let all = book
        .certify_report(ReportSelection::OpenItems { account: None }, None)
        .unwrap()
        .unwrap();
    let accounts = [
        AccountSpec {
            code: "2000".into(),
            name: "Other asset".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7000".into(),
            name: "Other expense".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    book.install_chart(
        &accounts,
        VId(1),
        day,
        b"additional-report-accounts",
        &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    for result in [&explanation, &filtered, &all] {
        assert!(
            matches!(
                book.certificate_status(&reader, &result.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "unrelated accounts with no contributions do not change rendered reports"
        );
    }
    let mut proposal = book.read_entry(original).unwrap().unwrap().0.proposal;
    proposal.idempotency_key = b"other-accounts-same-period".to_vec();
    for leg in &mut proposal.legs {
        leg.account_ref = if leg.account_ref == cash {
            account_vid(book_id, "2000")
        } else {
            account_vid(book_id, "7000")
        };
    }
    let later = book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid;
    assert!(
        matches!(
            book.certificate_status(&reader, &filtered.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ),
        "the filtered open-item report excludes other accounts"
    );
    for result in [&explanation, &all] {
        assert!(
            matches!(
                book.certificate_status(&reader, &result.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. }
                    if later_entries == vec![later]
            ),
            "an explanation binds the whole period fold; unfiltered open items include every account"
        );
    }
    for result in [&explanation, &filtered, &all] {
        assert_eq!(
            book.replay_report(&result.certificate).unwrap().unwrap(),
            result.report,
            "a superseded report still replays its exact original output"
        );
    }
    let april = post_rent(
        &mut book,
        usd,
        VId(1),
        DateDay::from_ymd(2026, 4, 15).unwrap(),
        b"april-open-item",
        150_000,
    )
    .unwrap()
    .unwrap()
    .entry_ref()
    .vid;
    assert!(
        matches!(
            book.certificate_status(&reader, &explanation.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy { later_entries, .. }
                if later_entries == vec![later]
        ),
        "an April posting does not add to the March explanation's affected entries"
    );
    assert!(
        matches!(
            book.certificate_status(&reader, &filtered.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy { later_entries, .. }
                if later_entries == vec![april]
        ),
        "open items have no effective-date cutoff"
    );
}

#[test]
fn report_replay_keeps_historical_account_metadata_and_status_refuses_rebinding() {
    use crate::{ReportOutput, ReportSelection};
    use fa_model::symbols::{property, relation};
    let (mut book, _, _, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    let mut results = Vec::new();
    for selection in [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ] {
        results.push(book.certify_report(selection, Some(at)).unwrap().unwrap());
    }
    // This raw rewrite plants corruption; no supported chart operation
    // currently changes an existing account's immutable identity.
    let contexts = book.purposes();
    let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
    change.set_vertex_property(
        cash,
        property::NAME,
        Some(fa_journal::rows::scalar_text("changed account name", "Changed Cash").unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change)))
            .unwrap();
    let after = book.head().unwrap();
    assert!(after > at);
    assert_eq!(
        book.open_items_report(Some(cash), None).unwrap().accounts[&cash].name,
        "Changed Cash"
    );
    assert_eq!(
        book.open_items_report(Some(cash), Some(at))
            .unwrap()
            .accounts[&cash]
            .name,
        "Cash"
    );
    assert_eq!(
        book.explain_balance(cash, "FY2026-P03", Some(at))
            .unwrap()
            .account_row
            .name,
        "Cash"
    );
    for result in results {
        let replayed = book.replay_report(&result.certificate).unwrap().unwrap();
        assert_eq!(replayed, result.report);
        assert!(
            matches!(
                replayed,
                ReportOutput::ExplainBalance(_) | ReportOutput::OpenItems(_)
            ),
            "selected an explanation or open-items report"
        );
        match &replayed {
            ReportOutput::ExplainBalance(report) => assert_eq!(report.account_row.name, "Cash"),
            ReportOutput::OpenItems(report) => assert_eq!(report.accounts[&cash].name, "Cash"),
            ReportOutput::TrialBalance(_)
            | ReportOutput::FunctionalTrialBalance(_)
            | ReportOutput::FunctionalDimensionTrialBalance(_)
            | ReportOutput::Statement(_)
            | ReportOutput::CustomStatement(_)
            | ReportOutput::FunctionalStatement(_)
            | ReportOutput::Consolidation(_)
            | ReportOutput::FunctionalConsolidation(_)
            | ReportOutput::DimensionTrialBalance(_)
            | ReportOutput::RegulatorySchedule(_) => {}
        }
        let refusal = book
            .certificate_status(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &result.certificate,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    }
    assert_eq!(
        book.head().unwrap(),
        after,
        "replay and status do not repair the chart"
    );
}

#[test]
fn certification_requires_genesis_and_the_historical_runtime_context() {
    use crate::{ReportSelection, TrialBalanceSelection};
    let (book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let at = book.head().unwrap();
    for selection in [
        TrialBalanceSelection::AsOf(day).into(),
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
        ReportSelection::OpenItems { account: None },
    ] {
        let error = book
            .certify_report(selection, Some(CommitSeq(0)))
            .unwrap_err();
        assert!(
            matches!(
                error,
                BookError::Registers(fa_registers::RegisterError::InvalidSelection(_))
            ),
            "{error}"
        );
    }
    let certificate = book
        .certify_report(TrialBalanceSelection::AsOf(day).into(), Some(at))
        .unwrap()
        .unwrap()
        .certificate;
    let mut context = book.context().clone();
    context.calendar = FiscalCalendar::monthly("different-calendar", 1, 1).unwrap();
    let purposes = book.purposes();
    let error = with_store!(&book.store, core => crate::certificate::certify_report(
        &core.db,
        &purposes,
        &context,
        TrialBalanceSelection::AsOf(day).into(),
        Some(at),
    ))
    .unwrap_err();
    assert!(error.to_string().contains("context differs"), "{error}");
    let refusal = with_store!(&book.store, core => crate::certificate::replay_report(
        &core.db,
        &purposes,
        &context,
        &certificate,
    ))
    .unwrap()
    .unwrap_err();
    assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert_eq!(book.head().unwrap(), at);
}

#[test]
fn generic_instant_certificates_preserve_the_original_sequence_and_tick_brackets() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{ReportCertificate, ReportSelection};
    let (mut book, usd, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let base = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let lower = certificate_tick(&mut book, base + 100, true);
    post_rent(
        &mut book,
        usd,
        VId(1),
        day,
        b"generic-inside-bucket",
        150_000,
    )
    .unwrap()
    .unwrap();
    let selected_at = book.head().unwrap();
    let upper = certificate_tick(&mut book, base + 110, true);
    post_rent(
        &mut book,
        usd,
        VId(1),
        day,
        b"generic-after-bucket",
        150_000,
    )
    .unwrap()
    .unwrap();
    let frontier = book.head().unwrap();
    let mut results = Vec::new();
    for selection in [
        ReportSelection::ExplainBalance {
            account: cash,
            period: "FY2026-P03".into(),
        },
        ReportSelection::OpenItems {
            account: Some(cash),
        },
    ] {
        let result = book
            .certify_report_at_instant(selection.clone(), base + 105)
            .unwrap()
            .unwrap();
        let time = result.certificate.time_selection.as_ref().unwrap();
        assert_eq!(time.resolution.frontier, frontier.0);
        assert_eq!(time.resolution.resolved_seq, selected_at.0);
        assert_eq!(time.lower_entry, lower.tick.entry);
        assert_eq!(time.upper_entry, Some(upper.tick.entry));
        assert_eq!(result.certificate.known_at, selected_at);
        assert_eq!(
            result.report,
            book.certify_report(selection, Some(selected_at))
                .unwrap()
                .unwrap()
                .report
        );
        let encoded = result.certificate.canonical_bytes().unwrap();
        assert!(encoded.starts_with(crate::certificate::REPORT_CERTIFICATE_FORMAT));
        assert_eq!(
            ReportCertificate::decode(&encoded).unwrap(),
            result.certificate
        );
        results.push(result);
    }
    assert_eq!(book.head().unwrap(), frontier);
    certificate_tick(&mut book, base + 120, true);
    for result in results {
        let retained = book
            .retain_certificate(VId(1), &producer, &result.certificate)
            .unwrap()
            .unwrap();
        let loaded = book.read_certificate(&retained.digest).unwrap().unwrap();
        assert_eq!(loaded, result.certificate);
        assert_eq!(book.replay_report(&loaded).unwrap().unwrap(), result.report);
        let mut altered = loaded;
        altered
            .time_selection
            .as_mut()
            .unwrap()
            .resolution
            .requested_utc_ns += 1;
        let refusal = book.replay_report(&altered).unwrap().unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(book.head().unwrap(), retained.recorded_at);
    }
}

#[test]
fn certificate_status_detects_period_catalog_changes_without_a_new_entry() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_at = certified.certificate.known_at;
    // Period creation commits one undated SchemaControl with the fiscal
    // year's Period projections (fa-ehd); the control carries no legs.
    // An as-of report displays every discovered period through its cutoff.
    let (born_at, _) = book
        .create_periods(
            2025,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let after = book.head().unwrap();
    assert!(after > original_at);
    let current = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    assert_ne!(current.report.periods, certified.report.periods);
    assert_eq!(current.report.rows, certified.report.rows);
    assert_eq!(
        current.certificate.journal_leaves,
        certified.certificate.journal_leaves + 1,
        "the fiscal-year birth is exactly one journaled control"
    );
    let (control, recorded) = book
        .read_entry(fa_journal::period_creation::creation_vid(
            book.context(),
            2025,
        ))
        .unwrap()
        .expect("the retained birth control");
    assert_eq!(recorded, born_at);
    assert_eq!(control.proposal.class, EntryClass::SCHEMA_CONTROL);
    assert!(
        control.proposal.legs.is_empty(),
        "no later accounting Entry can explain this period-membership change"
    );
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let refusal = book
        .certificate_status(&reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    assert_eq!(
        book.replay_trial_balance(&reader, &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report,
        "metadata changes do not rewrite the original historical report"
    );
    assert_eq!(
        book.certificate_status(&reader, &current.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { checked_at: after }
    );
    assert_eq!(book.head().unwrap(), after);
}

#[test]
fn native_certificate_retention_requires_produce() {
    use crate::TrialBalanceSelection;
    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let before = book.head().unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let refused = book
        .retain_certificate(VId(1), &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-011", 7));
    assert!(refused.message.contains("produce"));
    assert_eq!(book.head().unwrap(), before);
    assert!(
        book.read_certificate(&certified.certificate.digest)
            .unwrap()
            .is_err()
    );

    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert!(retained.recorded_at > before);
    assert_eq!(
        book.read_certificate(&retained.digest).unwrap().unwrap(),
        certified.certificate
    );
    let published = book.head().unwrap();
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained
    );
    assert_eq!(
        book.head().unwrap(),
        published,
        "exact retry publishes nothing"
    );
    assert_eq!(
        book.retain_certificate(VId(1), &reader, &certified.certificate)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "an existing locator does not grant retention authority"
    );
    assert_eq!(book.head().unwrap(), published);
}

#[test]
fn native_certificate_retention_checks_presented_and_current_authority() {
    use crate::TrialBalanceSelection;
    use fa_policy::{Op, Profile, possession_digest};

    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let original_fold = book
        .trial_balance(&reader, &["FY2026-P03".to_string()])
        .unwrap()
        .unwrap();
    let agent_report = book
        .certify_trial_balance(
            TrialBalanceSelection::Activity(vec!["FY2026-P03".to_string()]),
            Some(certified.certificate.known_at),
        )
        .unwrap()
        .unwrap();
    let issuer = Capability::embedded(VId(62), &["issue_capability", "read", "produce"]).unwrap();
    let principal = VId(63);
    let producer = Capability::new(
        principal,
        Profile::Human,
        &[Op::Read, Op::Produce],
        issuer.holder(),
    )
    .unwrap()
    .for_books(&[certified.certificate.book_id])
    .unwrap()
    .holder_bound(possession_digest(&[63; 32]));
    let agent = Capability::new(
        VId(64),
        Profile::Agent,
        &[Op::Read, Op::Produce],
        issuer.holder(),
    )
    .unwrap()
    .on_branch(Id128::TRUNK)
    .unwrap()
    .holder_bound(possession_digest(&[64; 32]));
    for (capability, key) in [
        (&producer, b"issue-certificate-producer".as_slice()),
        (&agent, b"issue-agent-certificate-producer".as_slice()),
    ] {
        book.issue_capability(
            issuer.clone(),
            capability.clone(),
            day,
            key,
            "Explicit certificate production authority",
        )
        .unwrap()
        .unwrap();
    }
    let owner = Capability::embedded(principal, &["read", "produce"]).unwrap();
    let before_retention = book.head().unwrap();
    let refusals = [
        (
            "missing read",
            principal,
            Capability::embedded(principal, &["produce"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "missing produce",
            principal,
            Capability::embedded(principal, &["read"]).unwrap(),
            "FA-REF-011",
        ),
        ("wrong holder", VId(65), producer.clone(), "FA-REF-011"),
        (
            "excluded book",
            principal,
            owner.clone().for_books(&[Id128([0xd1; 16])]).unwrap(),
            "FA-REF-011",
        ),
        (
            "expired now",
            principal,
            owner.clone().expiring_at(before_retention),
            "FA-REF-014",
        ),
        (
            "account scope",
            principal,
            owner.clone().for_accounts(&["1000"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "period scope",
            principal,
            owner.clone().for_periods(&["FY2026-P03"]).unwrap(),
            "FA-REF-011",
        ),
        (
            "effective scope",
            principal,
            owner.clone().effective_through(day),
            "FA-REF-011",
        ),
        (
            "known-at scope",
            principal,
            owner.clone().known_at_most(certified.certificate.known_at),
            "FA-REF-011",
        ),
        (
            "other branch scope",
            principal,
            owner.clone().on_branch(Id128([0xd2; 16])).unwrap(),
            "FA-REF-011",
        ),
        (
            "unissued holder-bound capability",
            principal,
            owner.holder_bound(possession_digest(&[65; 32])),
            "FA-REF-156",
        ),
    ];
    let mut retained = None;
    for existing in [false, true] {
        if existing {
            let stored = book
                .retain_certificate(principal, &producer, &certified.certificate)
                .unwrap()
                .unwrap();
            assert!(stored.recorded_at > before_retention);
            retained = Some(stored);
        }
        for (case, actor, capability, code) in &refusals {
            let before = book.head().unwrap();
            let outcome = book
                .retain_certificate(*actor, capability, &certified.certificate)
                .unwrap();
            assert_eq!(book.head().unwrap(), before, "{case}, existing={existing}");
            let refusal = outcome.unwrap_err();
            assert_eq!((refusal.code, refusal.exit), (*code, 7), "{case}");
            let loaded = book
                .read_certificate(&certified.certificate.digest)
                .unwrap();
            if existing {
                assert_eq!(loaded.unwrap().canonical_bytes().unwrap(), original_bytes);
            } else {
                assert_eq!(loaded.unwrap_err().code, "FA-REF-150");
            }
        }
    }
    let stored = retained.unwrap();
    let published = book.head().unwrap();
    assert_eq!(
        book.retain_certificate(principal, &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        stored
    );
    assert_eq!(book.head().unwrap(), published);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );

    // Production is metadata, not an Agent accounting post to trunk. Require
    // a genuinely new artifact so an idempotent shortcut cannot fake admission.
    assert_eq!(agent.profile(), Profile::Agent);
    assert_ne!(agent_report.certificate.digest, stored.digest);
    let agent_stored = book
        .retain_certificate(agent.holder(), &agent, &agent_report.certificate)
        .unwrap()
        .unwrap();
    assert!(agent_stored.recorded_at > published);
    assert_eq!(
        book.read_certificate(&agent_stored.digest)
            .unwrap()
            .unwrap(),
        agent_report.certificate
    );
    let after_fold = book
        .trial_balance(&reader, &["FY2026-P03".to_string()])
        .unwrap()
        .unwrap();
    assert_eq!(after_fold.known_at, agent_stored.recorded_at);
    assert_eq!(after_fold.rows, original_fold.rows);
    assert_eq!(after_fold.unit_totals, original_fold.unit_totals);
    assert_eq!(
        after_fold.pending_unit_totals,
        original_fold.pending_unit_totals
    );
    assert_eq!(after_fold.periods, original_fold.periods);
    assert_eq!(
        after_fold.effective_through,
        original_fold.effective_through
    );
    assert_eq!(after_fold.activity, original_fold.activity);
    assert_eq!(
        book.trial_balance_at(
            &reader,
            &["FY2026-P03".to_string()],
            Some(original_fold.known_at),
        )
        .unwrap()
        .unwrap(),
        original_fold
    );

    for (revoked, actor, capability, certificate, key) in [
        (
            producer.commitment().unwrap(),
            principal,
            &producer,
            &certified.certificate,
            b"revoke-certificate-producer".as_slice(),
        ),
        (
            issuer.commitment().unwrap(),
            agent.holder(),
            &agent,
            &agent_report.certificate,
            b"revoke-certificate-issuer".as_slice(),
        ),
    ] {
        book.revoke_capability(
            Capability::embedded(VId(66), &["issue_capability"]).unwrap(),
            revoked,
            day,
            key,
            "Withdraw certificate production authority",
        )
        .unwrap()
        .unwrap();
        let before = book.head().unwrap();
        let refusal = book
            .retain_certificate(actor, capability, certificate)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(book.head().unwrap(), before);
    }
    assert_eq!(
        book.read_certificate(&stored.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
}

#[test]
fn retained_certificates_are_idempotent_without_changing_the_certified_report() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let original_at = certified.certificate.known_at;
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(retained.digest, certified.certificate.digest);
    assert!(retained.recorded_at > original_at);
    assert_eq!(book.head().unwrap(), retained.recorded_at);
    assert_eq!(
        book.read_certificate(&retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained,
        "retention retries return the original storage outcome"
    );
    assert_eq!(book.head().unwrap(), retained.recorded_at);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );
    assert_eq!(
        book.certificate_status(&producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current {
            checked_at: retained.recorded_at,
        }
    );
    let after = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        after.certificate.journal_root,
        certified.certificate.journal_root
    );
    assert_eq!(
        after.certificate.journal_leaves, certified.certificate.journal_leaves,
        "retaining a report creates no accounting Entry"
    );
    let original_again = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), Some(original_at))
        .unwrap()
        .unwrap();
    assert_eq!(
        original_again.certificate.canonical_bytes().unwrap(),
        original_bytes
    );

    let before_refusal = book.head().unwrap();
    let mut altered = certified.certificate.clone();
    altered.output[0] ^= 1;
    let refusal = book
        .retain_certificate(VId(1), &producer, &altered)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(book.head().unwrap(), before_refusal);
    assert_eq!(
        book.read_certificate(&[0xe7; 32])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-150"
    );

    let (foreign_spec, _) = spec(Id128([0xd1; 16]));
    let mut foreign = Book::create_memory(
        BookKeys::for_development(0xd1),
        foreign_spec,
        Entropy::deterministic(209),
    )
    .unwrap();
    let foreign_head = foreign.head().unwrap();
    let refusal = foreign
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(foreign.head().unwrap(), foreign_head);
}

#[test]
fn historical_inline_certificate_retries_do_not_reselect_placement() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, usd, day, original) = certified_fixture();
    let template = book.read_entry(original).unwrap().unwrap().0.proposal;
    let mut selected = None;
    // Add distinct, posted leaf accounts: more entries on the same
    // accounts change totals, but do not add trial-balance rows. Do not
    // pad a certificate or alter its committed output to create a size.
    for n in 0..128 {
        let certified = book
            .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap();
        assert_eq!(certified.report.rows.len(), n + 2);
        let bytes = certified.certificate.canonical_bytes().unwrap();
        let payload = CanonicalScalar::bytes(bytes.clone()).unwrap();
        if payload.canonical_encoded_len().unwrap()
            > crate::certificate_store::MAX_INLINE_CERTIFICATE_BYTES
        {
            selected = Some((certified, bytes, payload));
            break;
        }
        let code = format!("7{n:03}");
        book.install_chart(
            &[AccountSpec {
                code: code.clone(),
                name: format!("Rent allocation {n}"),
                account_type: 5,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            }],
            VId(1),
            day,
            format!("legacy-inline-chart-{n}").as_bytes(),
            &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
        let mut proposal = template.clone();
        proposal.idempotency_key = format!("legacy-inline-rent-{n}").into_bytes();
        proposal.legs[0].account_ref = account_vid(book.context().book_id, &code);
        book.post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap();
    }
    let (certified, bytes, payload) =
        selected.expect("the bounded real history crosses the inline policy cutoff");
    let certificate = certified.certificate;
    let vid =
        crate::certificate_store::certificate_vid(book.context().book_id, &certificate.digest);

    // Reproduce the historical producer's first retention, which always
    // stored canonical bytes inline. Native admission must accept the
    // complete row: a format-valid but oversized fixture is not enough.
    let mut properties = vec![
        (property::FA_PAYLOAD, payload),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(certificate.digest.to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(book.context().book_id.0.to_vec()).unwrap(),
        ),
    ];
    properties.sort_by_key(|(key, _)| key.0);
    let purposes = book.purposes();
    let mut create = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    create.create_vertex(vid, vec![label::CERTIFICATE], properties);
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), create)))
            .expect("the historical inline representation fits the native row");
    let recorded_at = book.head().unwrap();
    assert!(recorded_at > certificate.known_at);

    assert_eq!(
        book.read_certificate(&certificate.digest).unwrap().unwrap(),
        certificate
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report
    );
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    assert_eq!(retained.digest, certificate.digest);
    assert_eq!(retained.recorded_at, recorded_at);
    assert_eq!(book.head().unwrap(), recorded_at);
    let row = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    assert_eq!(row.created_at, recorded_at);
    assert_eq!(
        fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "historical certificate").unwrap(),
        bytes,
        "retry preserves the original inline bytes despite the new placement policy"
    );
}

#[test]
fn initial_certificate_retention_can_follow_unrelated_commits() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;

    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original_bytes = certified.certificate.canonical_bytes().unwrap();
    let document = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"Unrelated document recorded before delayed certificate retention".to_vec(),
    };
    book.add_document(&document).unwrap().unwrap();
    let after_unrelated = book.head().unwrap();
    assert!(after_unrelated > certified.certificate.known_at);
    let retained = book
        .retain_certificate(VId(1), &producer, &certified.certificate)
        .unwrap()
        .unwrap();
    assert!(retained.recorded_at > after_unrelated);
    assert_eq!(
        book.read_certificate(&retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original_bytes
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certified.certificate)
            .unwrap()
            .unwrap(),
        retained
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "delayed retention preserves the original historical report"
    );
    assert_eq!(book.head().unwrap(), retained.recorded_at);
}

#[test]
fn restored_certificate_bytes_do_not_hide_a_later_record_version() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::{ReportCertificate, TrialBalanceSelection};
    use fa_model::symbols::{property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let certificate = certified.certificate;
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    let vid = crate::certificate_store::certificate_vid(book.context().book_id, &retained.digest);
    let original = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    let purposes = book.purposes();
    let mut damage = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    damage.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0x71; 32]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), damage)))
            .unwrap();
    let mut restore = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    restore.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(
            fa_journal::rows::prop(&original, property::FA_DIGEST)
                .unwrap()
                .clone(),
        ),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), restore)))
            .unwrap();

    let current = with_store!(&book.store, core => core.db.vertex(vid))
        .unwrap()
        .unwrap();
    assert_eq!(
        current.props, original.props,
        "all exact bytes were restored"
    );
    assert_eq!(current.labels, original.labels);
    assert!(current.created_at > retained.recorded_at);
    let same_version = with_store!(&book.store, core => core.db.vertex_at(vid, current.created_at))
        .unwrap()
        .unwrap();
    assert_eq!(
        same_version, current,
        "comparing only the claimed creating snapshot cannot detect the rewrite"
    );
    let before_refusal = book.head().unwrap();
    let refusal = book
        .read_certificate(&retained.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert!(refusal.message.contains("existed before"), "{refusal}");
    let refusal = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(
        book.head().unwrap(),
        before_refusal,
        "no silent repair or re-retention"
    );

    let historical = with_store!(&book.store, core => core.db.vertex_at(vid, retained.recorded_at))
        .unwrap()
        .unwrap();
    let original_bytes =
        fa_journal::rows::bytes(&historical, property::FA_PAYLOAD, "historical certificate")
            .unwrap();
    assert_eq!(
        ReportCertificate::decode(&original_bytes).unwrap(),
        certificate
    );
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified.report,
        "the original report and certificate remain readable in history"
    );
    assert_eq!(book.head().unwrap(), before_refusal);
}

#[test]
fn retained_certificate_rewrites_and_retirements_are_refused_without_repairing_history() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    for mutation in 0..5 {
        let (mut book, _, day, _) = certified_fixture();
        let certificate = book
            .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap()
            .certificate;
        let retained = book
            .retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap();
        let vid =
            crate::certificate_store::certificate_vid(book.context().book_id, &retained.digest);
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        match mutation {
            0 => change.set_vertex_property(
                vid,
                property::FA_PAYLOAD,
                Some(CanonicalScalar::bytes(b"rewritten certificate".to_vec()).unwrap()),
            ),
            1 => change.set_vertex_property(
                vid,
                property::FA_DIGEST,
                Some(CanonicalScalar::bytes(vec![0x71; 32]).unwrap()),
            ),
            2 => change.set_vertex_property(
                vid,
                property::BOOK_ID,
                Some(CanonicalScalar::bytes(vec![0x72; 16]).unwrap()),
            ),
            3 => change.set_vertex_label(vid, label::CERTIFICATE, false),
            _ => change.delete_vertex(vid),
        };
        let purposes = book.purposes();
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), change)))
                .unwrap();
        let after_tamper = book.head().unwrap();
        let refusal = book
            .read_certificate(&retained.digest)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
        let refusal = book
            .retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
        assert_eq!(book.head().unwrap(), after_tamper);
        let original =
            with_store!(&book.store, core => core.db.vertex_at(vid, retained.recorded_at))
                .unwrap()
                .unwrap();
        assert_eq!(
            fa_journal::rows::bytes(&original, property::FA_PAYLOAD, "retained certificate")
                .unwrap(),
            certificate.canonical_bytes().unwrap()
        );
    }
}

#[test]
fn retained_certificate_cannot_be_rebound_from_an_earlier_unrelated_record() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{label, property, relation};
    use fgdb_types::CanonicalScalar;

    let (mut book, _, day, _) = certified_fixture();
    let certificate = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap()
        .certificate;
    let vid =
        crate::certificate_store::certificate_vid(book.context().book_id, &certificate.digest);
    let mut properties = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(b"unrelated original payload".to_vec()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(certificate.digest.to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            CanonicalScalar::bytes(book.context().book_id.0.to_vec()).unwrap(),
        ),
    ];
    properties.sort_by_key(|(key, _)| key.0);
    let purposes = book.purposes();
    let mut create = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    create.create_vertex(vid, vec![label::CERTIFICATE], properties);
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), create)))
            .unwrap();
    let mut replace = fgdb::WriteBatch::new(relation::DERIVED_FROM);
    replace.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(certificate.canonical_bytes().unwrap()).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), replace)))
            .unwrap();
    let after_rebind = book.head().unwrap();
    let refusal = book
        .read_certificate(&certificate.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    let refusal = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(book.head().unwrap(), after_rebind);
}

#[test]
fn certificate_binds_selectors_registry_native_inputs_and_exact_amounts() {
    use crate::{ReportCertificate, TrialBalanceSelection};
    let (book, _, day, _) = certified_fixture();
    let certified = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let original = certified.certificate;
    let activity = book
        .certify_trial_balance(
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    assert_ne!(activity.certificate.digest, original.digest);
    assert!(activity.report.activity);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &activity.certificate,
        )
        .unwrap()
        .unwrap(),
        activity.report
    );
    for tamper in 0..8 {
        let mut altered = original.clone();
        match tamper {
            0 => altered.known_at = CommitSeq(altered.known_at.0 + 1),
            1 => altered.selection = TrialBalanceSelection::AsOf(DateDay(day.0 - 1)).into(),
            2 => altered.registry_digest[0] ^= 1,
            3 => altered.inputs[0].result_digest.0[0] ^= 1,
            4 => {
                altered.inputs.pop();
            }
            5 => altered.output[0] ^= 1,
            6 => altered.output_digest[0] ^= 1,
            _ => altered.journal_leaves += 1,
        }
        let refusal = book
            .replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &altered)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "tamper {tamper}"
        );
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
        assert!(ReportCertificate::decode(&altered.canonical_bytes().unwrap()).is_err());
    }
    let wire = original.canonical_bytes().unwrap();
    for length in [0, 1, 23, 24, wire.len() / 2, wire.len() - 1] {
        assert!(
            ReportCertificate::decode(&wire[..length]).is_err(),
            "truncation {length}"
        );
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(ReportCertificate::decode(&trailing).is_err());
    // Changing one exact amount by a single minor unit changes the output
    // commitment; display precision or a float tolerance cannot mask it.
    let mut changed_report = certified.report;
    changed_report.rows[0].debits += 1;
    assert_ne!(changed_report.canonical_bytes().unwrap(), original.output);
}

/// fa-t8gk: certificates bind canonical registry content. One retained
/// before that change carries the raw-text closure and still replays; one
/// sealed under registries this executable does not carry is a typed
/// refusal naming both closures, never an opaque mismatch.
#[test]
fn replay_takes_the_retained_raw_text_closure_and_names_an_unavailable_one() {
    use crate::{ReportSelection, TrialBalanceSelection};
    let hex = |bytes: &[u8; 32]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let (book, _, day, _) = certified_fixture();
    let cash = account_vid(book.context().book_id, "1000");
    let trial = book
        .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap();
    let open_items = book
        .certify_report(ReportSelection::OpenItems { account: None }, None)
        .unwrap()
        .unwrap();
    let explain = book
        .certify_report(
            ReportSelection::ExplainBalance {
                account: cash,
                period: "FY2026-P03".into(),
            },
            None,
        )
        .unwrap()
        .unwrap();
    // Trial balances and open items bind the same 4 read registries; only
    // balance explanations also bind reason_codes.
    assert_eq!(
        trial.certificate.registry_digest,
        open_items.certificate.registry_digest
    );
    assert_ne!(
        trial.certificate.registry_digest,
        explain.certificate.registry_digest
    );

    for closure in [
        trial.certificate.legacy_registry_closure(),
        trial.certificate.legacy_v2_registry_closure(),
    ] {
        let legacy = trial.certificate.resealed_under(closure);
        assert_ne!(legacy.registry_digest, trial.certificate.registry_digest);
        assert_eq!(
            book.replay_trial_balance(&Capability::embedded(VId(1), &["read"]).unwrap(), &legacy)
                .unwrap()
                .unwrap(),
            trial.report
        );
    }
    for (certified, closure) in [
        (
            &open_items,
            open_items.certificate.legacy_registry_closure(),
        ),
        (
            &open_items,
            open_items.certificate.legacy_v2_registry_closure(),
        ),
        (&explain, explain.certificate.legacy_registry_closure()),
        (&explain, explain.certificate.legacy_v2_registry_closure()),
    ] {
        let legacy = certified.certificate.resealed_under(closure);
        assert_ne!(
            legacy.registry_digest,
            certified.certificate.registry_digest
        );
        assert_eq!(
            book.replay_report(&legacy).unwrap().unwrap(),
            certified.report
        );
    }

    for (certificate, registries) in [
        (&trial.certificate, "units, foundations is"),
        (&open_items.certificate, "units, foundations is"),
        (&explain.certificate, "foundations, reason_codes is"),
    ] {
        let foreign = certificate.resealed_under([7; 32]);
        let refusal = book.replay_report(&foreign).unwrap().unwrap_err();
        assert_eq!(
            refusal.code,
            crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE
        );
        assert_eq!(refusal.exit, fa_journal::exit::ENVIRONMENT);
        assert!(refusal.message.contains(&"07".repeat(32)), "{refusal:?}");
        assert!(
            refusal.message.contains(&hex(&certificate.registry_digest)),
            "{refusal:?}"
        );
        assert!(refusal.message.contains("account_types"), "{refusal:?}");
        assert!(refusal.message.contains(registries), "{refusal:?}");
    }
}

#[test]
fn certificate_replay_detects_rewrites_and_retirements_after_its_snapshot() {
    use crate::TrialBalanceSelection;
    use fa_model::symbols::{property, relation};
    for retire in [false, true] {
        let (mut book, _, day, target) = certified_fixture();
        let certificate = book
            .certify_trial_balance(TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap()
            .certificate;
        let contexts = book.purposes();
        let mut change = fgdb::WriteBatch::new(relation::HAS_LEG);
        if retire {
            change.delete_vertex(target);
        } else {
            change.set_vertex_property(
                target,
                property::FA_PAYLOAD,
                Some(fgdb_types::CanonicalScalar::bytes(b"rewritten".to_vec()).unwrap()),
            );
        }
        with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&contexts.commit(), change))).unwrap();
        // The historical snapshot remains readable, which is why checking
        // only its accumulator would overlook this later journal rewrite.
        let old_row =
            with_store!(&book.store, core => core.db.vertex_at(target, certificate.known_at))
                .unwrap()
                .unwrap();
        let old = Entry::decode(
            &fa_journal::rows::bytes(&old_row, property::FA_PAYLOAD, "entry.payload").unwrap(),
        )
        .unwrap();
        assert_eq!(old.proposal.effective_date, day);
        let refusal = book
            .replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
        assert!(
            book.certificate_status(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certificate,
            )
            .unwrap()
            .is_err()
        );
    }
}

fn certificate_migration_fixture(
    full_detail: bool,
) -> (
    Book,
    fa_money::UnitId,
    fa_model::EvidenceRef,
    fa_journal::RunBody,
) {
    let (mut spec, usd) = spec(Id128([0xc2; 16]));
    spec.opening_date = Some(DateDay::from_ymd(2026, 2, 1).unwrap());
    let mut book = Book::create_memory(
        BookKeys::for_development(0xc2),
        spec,
        Entropy::deterministic(194),
    )
    .unwrap();
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    book.install_chart(
        &chart(usd),
        VId(1),
        day,
        b"migration-chart",
        &fa_journal::Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2025,
        VId(1),
        &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    book.create_periods(
        2026,
        VId(1),
        &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    let document = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 18,
        mime: "text/csv".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"account,USD debit balance\n1000,1000\n6000,-1000\n".to_vec(),
    };
    book.add_document(&document).unwrap().unwrap();
    let lines = vec![
        fa_journal::TrialBalanceLine {
            account_code: "1000".into(),
            unit: usd,
            mantissa: 1_000,
        },
        fa_journal::TrialBalanceLine {
            account_code: "6000".into(),
            unit: usd,
            mantissa: -1_000,
        },
    ];
    let body = fa_journal::RunBody {
        book_id: book.context().book_id,
        run_key: "certified-migration".into(),
        source_system: "certificate-legacy".into(),
        mode: if full_detail {
            fa_journal::RunMode::FullDetail
        } else {
            fa_journal::RunMode::OpeningOnly
        },
        trial_balance: document.oid(),
        opening_date: day,
        periods: if full_detail {
            ["FY2025-P12", "FY2026-P01"]
                .into_iter()
                .map(|period| fa_journal::PeriodBalance {
                    period_code: period.into(),
                    trial_balance: document.oid(),
                    lines: lines.clone(),
                })
                .collect()
        } else {
            Vec::new()
        },
        lines,
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    (book, usd, document.evidence_ref(1), body)
}

fn certificate_open_run(
    book: &mut Book,
    evidence: fa_model::EvidenceRef,
    body: &fa_journal::RunBody,
) -> VId {
    let proposal = fa_journal::migration::open_proposal(
        book.context(),
        VId(1),
        body,
        vec![evidence],
        b"certificate-open-run",
        book.seal_text("import legacy balances").unwrap(),
    )
    .unwrap();
    book.open_migration_run(
        body,
        fa_journal::RunControlRequest {
            proposal,
            capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
            approvals: Vec::new(),
        },
    )
    .unwrap()
    .unwrap()
    .run
}

fn certificate_approvals(book: &mut Book, proposal: &EntryPayload) -> Vec<fa_model::ApprovalRef> {
    let digest = proposal.proposal_digest().unwrap();
    [VId(2), VId(3)]
        .into_iter()
        .map(|principal| {
            book.approve(
                Capability::embedded(principal, &["approve"]).unwrap(),
                digest,
            )
            .unwrap()
            .unwrap()
            .approval()
        })
        .collect()
}

fn certificate_stage_chunk(
    book: &mut Book,
    evidence: fa_model::EvidenceRef,
    body: &fa_journal::RunBody,
    period: &str,
    day: DateDay,
) -> VId {
    let usd = body.lines[0].unit;
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(body.book_id, "1000"),
            Amount::new(usd, 1_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(body.book_id, "6000"),
            Amount::new(usd, 1_000),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::MIGRATION,
        effective_date: day,
        document_date: None,
        description: book.seal_text("legacy chunk").unwrap(),
        effective_period: Some(fa_model::PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: period.into(),
        }),
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: period.as_bytes().to_vec(),
        origin: EntryOrigin::Migration {
            run_ref: body.vid(),
            source_system: body.source_system.clone(),
            source_id: book.seal_text(period).unwrap(),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: body.trial_balance,
        },
        principal_ref: VId(1),
        session_ref: None,
        evidence: vec![evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let approvals = certificate_approvals(book, &proposal);
    book.post(PostRequest {
        proposal,
        approvals,
        plan_certificate: None,
        capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
    })
    .unwrap()
    .unwrap()
    .entry_ref()
    .vid
}

fn certificate_transition_run(book: &mut Book, run: VId, kind: u8) -> VId {
    let proposal = book
        .plan_migration_transition(
            run,
            kind,
            VId(1),
            b"certificate-transition-run",
            book.seal_text("legacy run outcome").unwrap(),
        )
        .unwrap()
        .unwrap();
    let approvals = if kind == fa_journal::migration::kind::FINALIZE {
        certificate_approvals(book, &proposal)
    } else {
        Vec::new()
    };
    book.transition_migration_run(fa_journal::RunControlRequest {
        proposal,
        capability: Capability::embedded(VId(1), &["post", "migrate"]).unwrap(),
        approvals,
    })
    .unwrap()
    .unwrap()
    .control_entry
}

#[test]
fn certificate_status_tracks_migration_activation_not_staging_or_abandonment() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    use fa_journal::migration::kind;
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let selection = TrialBalanceSelection::AsOf(body.opening_date);
        let before_run = book
            .certify_trial_balance(selection.clone(), None)
            .unwrap()
            .unwrap();
        let run = certificate_open_run(&mut book, evidence, &body);
        assert!(matches!(
            book.certificate_status(&reader, &before_run.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ));
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        assert!(
            matches!(
                book.certificate_status(&reader, &before_run.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "staging is invisible until the run finalizes"
        );
        let staged = book
            .certify_trial_balance(selection, None)
            .unwrap()
            .unwrap();
        assert!(staged.report.rows.is_empty());
        let control = certificate_transition_run(&mut book, run, outcome);
        let current = book
            .balance_as_of(&reader, body.opening_date, None)
            .unwrap()
            .unwrap();
        if outcome == kind::FINALIZE {
            assert_eq!(current.unit_totals[&usd.0], (1_000, 1_000));
            assert!(matches!(
                book.certificate_status(&reader, &before_run.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. }
                    if later_entries == vec![chunk, control]
            ));
            assert!(
                matches!(
                    book.certificate_status(&reader, &staged.certificate)
                        .unwrap()
                        .unwrap(),
                    CertificateStatus::SupersededBy { later_entries, .. }
                        if later_entries == vec![control]
                ),
                "a finalize activates chunks recorded before certification too"
            );
        } else {
            assert!(current.rows.is_empty());
            for certified in [&before_run, &staged] {
                assert!(
                    matches!(
                        book.certificate_status(&reader, &certified.certificate)
                            .unwrap()
                            .unwrap(),
                        CertificateStatus::Current { .. }
                    ),
                    "abandoned chunks never contribute"
                );
            }
        }
        for certified in [&before_run, &staged] {
            assert_eq!(
                book.replay_trial_balance(
                    &Capability::embedded(VId(1), &["read"]).unwrap(),
                    &certified.certificate,
                )
                .unwrap()
                .unwrap(),
                certified.report,
                "the original known-at remains reproducible across lifecycle changes"
            );
        }
    }
}

#[test]
fn retained_roll_forward_status_tracks_migration_activation_without_writing() {
    use crate::{CertificateStatus, ReportArtifact, ReportArtifactExpectation, RollForwardRequest};
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let request = RollForwardRequest {
                accounts: vec![account_vid(body.book_id, "1000")],
                units: vec![usd.0],
                label: "Opening migration cash".into(),
                effective_from: body.opening_date,
                effective_through: body.opening_date,
                known_at: Some(book.head().unwrap()),
            };
            let certified = book
                .certify_roll_forward(VId(1), &capability, &request)
                .unwrap()
                .unwrap();
            ReportArtifact::try_from(&certified.certificate).unwrap()
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let before_run = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let staged = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "a staged migration changes no selected posted cash"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (artifact, causes) in [
            (&before_run, vec![chunk, control]),
            (&staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "only finalization makes the staged entries contribute"
            );
            book.replay_report_artifact(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
            )
            .unwrap()
            .unwrap();
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay are read-only"
        );
    }
}

#[test]
fn retained_summary_status_tracks_migration_activation_without_rewriting_history() {
    use crate::{
        CertificateStatus, ReportArtifact, ReportArtifactExpectation, SummaryRequest, SummaryScope,
        TrialBalanceSelection,
    };
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, _usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let certified = book
                .certify_summary_trial_balance(
                    VId(1),
                    &capability,
                    &SummaryRequest {
                        selection: TrialBalanceSelection::AsOf(body.opening_date),
                        scope: SummaryScope::AllRoots,
                        known_at: Some(book.head().unwrap()),
                    },
                )
                .unwrap()
                .unwrap();
            ReportArtifact::try_from(&certified.certificate).unwrap()
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let before_run = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let staged = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "staged migration entries do not contribute to the summary source"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (artifact, causes) in [
            (&before_run, vec![chunk, control]),
            (&staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "finalization activates older staged entries; abandonment never does"
            );
            let replayed = book
                .replay_report_artifact(
                    VId(1),
                    &capability,
                    &artifact.canonical_bytes().unwrap(),
                    Some(artifact.digest()),
                )
                .unwrap()
                .unwrap();
            assert_eq!(replayed.output, artifact.output());
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay never publish"
        );
    }
}

#[test]
fn retained_aging_status_tracks_migration_activation_without_rewriting_history() {
    use crate::{
        AgingBuckets, AgingRequest, CertificateStatus, ReportArtifact, ReportArtifactExpectation,
    };
    use fa_journal::migration::kind;
    let capability = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, _usd, evidence, body) = certificate_migration_fixture(false);
        let certify = |book: &Book| {
            let certified = book
                .certify_effective_date_aging(
                    VId(1),
                    &capability,
                    &AgingRequest {
                        account: Some(account_vid(body.book_id, "1000")),
                        effective_through: body.opening_date,
                        known_at: Some(book.head().unwrap()),
                        buckets: AgingBuckets::new(vec![30]).unwrap(),
                    },
                )
                .unwrap()
                .unwrap();
            let artifact = ReportArtifact::try_from(&certified.certificate).unwrap();
            (certified, artifact)
        };
        let status = |book: &Book, artifact: &ReportArtifact| {
            book.report_artifact_status(
                VId(1),
                &capability,
                &artifact.canonical_bytes().unwrap(),
                Some(artifact.digest()),
                ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap()
        };
        let (before_report, before_run) = certify(&book);
        let run = certificate_open_run(&mut book, evidence, &body);
        let chunk =
            certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let (staged_report, staged) = certify(&book);
        for artifact in [&before_run, &staged] {
            assert_eq!(
                status(&book, artifact),
                CertificateStatus::Current {
                    checked_at: book.head().unwrap()
                },
                "unfinalized migration entries cannot supersede an aging"
            );
        }
        let control = certificate_transition_run(&mut book, run, outcome);
        let head = book.head().unwrap();
        for (certified, artifact, causes) in [
            (&before_report, &before_run, vec![chunk, control]),
            (&staged_report, &staged, vec![control]),
        ] {
            assert_eq!(
                status(&book, artifact),
                if outcome == kind::FINALIZE {
                    CertificateStatus::SupersededBy {
                        checked_at: head,
                        later_entries: causes,
                        cases: Vec::new(),
                    }
                } else {
                    CertificateStatus::Current { checked_at: head }
                },
                "finalization activates even chunks that predate the certificate; abandonment never does"
            );
            assert_eq!(
                book.replay_effective_date_aging(VId(1), &capability, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                certified.report,
                "the historical aging remains reproducible after activation or abandonment"
            );
        }
        assert_eq!(
            book.head().unwrap(),
            head,
            "status and replay are read-only"
        );
    }
}

#[test]
fn certificate_status_excludes_full_detail_summarized_by_opening_balances() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, usd, evidence, body) = certificate_migration_fixture(true);
    let prior_day = DateDay::from_ymd(2025, 12, 31).unwrap();
    let selections = [
        TrialBalanceSelection::AsOf(prior_day),
        TrialBalanceSelection::Activity(vec!["FY2025-P12".into()]),
    ];
    let mut excluded = Vec::new();
    for selection in &selections {
        excluded.push(
            book.certify_trial_balance(selection.clone(), None)
                .unwrap()
                .unwrap(),
        );
    }
    let run = certificate_open_run(&mut book, evidence, &body);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2025-P12", prior_day);
    for selection in &selections {
        excluded.push(
            book.certify_trial_balance(selection.clone(), None)
                .unwrap()
                .unwrap(),
        );
    }
    let opening = book
        .certify_trial_balance(
            TrialBalanceSelection::Activity(vec!["FY2026-OPEN".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    let control = certificate_transition_run(&mut book, run, fa_journal::migration::kind::FINALIZE);
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    for certified in &excluded {
        assert!(certified.report.rows.is_empty());
        assert!(
            matches!(
                book.certificate_status(&read_cap, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "FullDetail before the run's opening date stays excluded after finalization"
        );
        assert_eq!(
            book.replay_trial_balance(&read_cap, &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report
        );
    }
    assert!(
        book.balance_as_of(&read_cap, prior_day, None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(
        book.period_activity(&read_cap, &["FY2025-P12".into()], None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(
        book.period_activity(&read_cap, &["FY2026-OPEN".into()], None)
            .unwrap()
            .unwrap()
            .unit_totals[&usd.0],
        (1_000, 1_000)
    );
    assert!(matches!(
        book.certificate_status(&read_cap, &opening.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::SupersededBy { later_entries, .. } if later_entries == vec![control]
    ));
}

#[test]
fn certificate_status_ignores_period_controls_but_tracks_later_reservation_releases() {
    use crate::{CertificateStatus, TrialBalanceSelection};
    let (mut book, usd, day, rent) = certified_fixture();
    let read = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let request = crate::RollForwardRequest {
        accounts: vec![account_vid(book.context().book_id, "1000")],
        units: vec![usd.0],
        label: "Posted cash excludes reservations".into(),
        effective_from: day,
        effective_through: day,
        known_at: Some(book.head().unwrap()),
    };
    let certified_cash = book
        .certify_roll_forward(VId(1), &read, &request)
        .unwrap()
        .unwrap();
    let cash = crate::ReportArtifact::try_from(&certified_cash.certificate).unwrap();
    let assert_cash_current = |book: &Book| {
        assert_eq!(
            book.report_artifact_status(
                VId(1),
                &read,
                &cash.canonical_bytes().unwrap(),
                Some(cash.digest()),
                crate::ReportArtifactExpectation::AsSupplied,
            )
            .unwrap()
            .unwrap(),
            CertificateStatus::Current {
                checked_at: book.head().unwrap()
            },
            "reservation changes do not alter posted roll-forward contributions"
        );
    };
    let mut pending = book.read_entry(rent).unwrap().unwrap().0.proposal;
    pending.class = EntryClass::PENDING;
    pending.idempotency_key = b"certified-pending".to_vec();
    pending.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let target = book
        .post(PostRequest {
            proposal: pending.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    assert_cash_current(&book);
    let mut certificates = Vec::new();
    for selection in [
        TrialBalanceSelection::AsOf(day),
        TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
    ] {
        let certified = book
            .certify_trial_balance(selection, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            certified.report.pending_unit_totals[&usd.0],
            (150_000, 150_000)
        );
        certificates.push(certified);
    }
    book.transition_period(
        "FY2026-P03",
        PeriodTransition::SoftClose,
        VId(1),
        1,
        b"certified-soft-close",
        &Capability::embedded(VId(1), &["close"]).unwrap(),
    )
    .unwrap()
    .unwrap();
    for certified in &certificates {
        assert!(
            matches!(
                book.certificate_status(&read, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::Current { .. }
            ),
            "period state alone changes no trial-balance contribution"
        );
    }
    let mut release = pending;
    release.class = EntryClass::RESOLUTION;
    release.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    release.idempotency_key = b"certified-release".to_vec();
    release.legs.clear();
    release.unit_totals.clear();
    release.control = Some(fa_model::ControlPayload::ReservationRelease);
    release.pending = Some(fa_model::Pending {
        timeout_ns: None,
        resolution_of: Some(target),
        disposition: Some(fa_model::Disposition::Voids),
    });
    let resolution = book
        .post(PostRequest {
            proposal: release,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid;
    assert_eq!(
        book.balance_as_of(&read, day, None)
            .unwrap()
            .unwrap()
            .pending_unit_totals[&usd.0],
        (0, 0)
    );
    assert_cash_current(&book);
    for certified in certificates {
        assert!(
            matches!(
                book.certificate_status(&read, &certified.certificate)
                    .unwrap()
                    .unwrap(),
                CertificateStatus::SupersededBy { later_entries, .. } if later_entries == vec![resolution]
            ),
            "the zero-leg April resolution releases March's selected reservation"
        );
        assert_eq!(
            book.replay_trial_balance(
                &Capability::embedded(VId(1), &["read"]).unwrap(),
                &certified.certificate,
            )
            .unwrap()
            .unwrap(),
            certified.report
        );
    }
}

/// Plan §15.2 through the facade: the scratch book (its own runtime and
/// store) folds as the source does and verifies against its SeqMap; a
/// later checkpoint cannot invalidate a historical replay. A scenario
/// post lands in the scratch book only; a map with a pair removed is
/// FA-REF-135.
#[test]
fn a_scratch_replay_reproduces_the_book_and_scenario_posts_stay_in_it() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let book_id = Id128([0x5c; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5c),
        spec,
        Entropy::deterministic(0x5c),
    )
    .expect("create");
    let genesis = book.head().unwrap();
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    for key in [&b"rent-1"[..], b"rent-2"] {
        post_rent(&mut book, usd, principal, day, key, 150_000)
            .expect("kernel")
            .expect("admitted");
    }
    let historical_prefix = book.head().unwrap();
    // Maintained registers and source-bound report artifacts are not
    // accounting inputs to a scratch book.
    assert!(
        book.advance_registers(principal, &maintenance_capability(principal), &march)
            .expect("maintenance I/O")
            .expect("maintained")
            .wrote
    );
    let certificate = book
        .certify_trial_balance(crate::TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap()
        .certificate;
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    let checkpoint = book
        .checkpoint(
            principal,
            &Capability::embedded(principal, &["witness"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let source_head = book.head().unwrap();
    let root_vid = fa_journal::rows::book_root();
    let current_root = with_store!(&book.store, core => core.db.vertex(root_vid))
        .unwrap()
        .unwrap();
    assert_eq!(current_root.created_at, checkpoint.stored.recorded_at);
    assert!(current_root.created_at > historical_prefix);

    // The root's current version starts at the checkpoint, but its
    // original creating commit still admits this earlier monetary prefix.
    let replay_reader = Capability::embedded(principal, &["read"]).unwrap();
    let (historical, historical_map) = book
        .replay_into_scratch(
            &replay_reader,
            Some(historical_prefix),
            BookKeys::for_development(0x5e),
            Entropy::deterministic(0x5e),
        )
        .unwrap()
        .expect("checkpoint maintenance cannot move genesis");
    book.verify_replay(&replay_reader, &historical, &historical_map)
        .unwrap()
        .expect("the historical map still verifies after the checkpoint");
    assert_eq!(historical_map.source_prefix, historical_prefix);
    let first = historical_map.pairs.first().expect("the genesis pair");
    assert_eq!(first.source_seq, genesis);
    let genesis_marker = with_store!(&book.store, core => {
        core.db.delta_since(CommitSeq(0)).map(|mut history| {
            history
                .find(|batch| batch.commit_seq() == genesis)
                .expect("the authenticated genesis commit")
                .commit_marker_identity()
                .marker_oid
                .0
        })
    })
    .unwrap();
    assert_eq!(first.source_marker, genesis_marker);
    let original_root = with_store!(&book.store, core => core.db.vertex_at(root_vid, genesis))
        .unwrap()
        .unwrap();
    // The replayed root as of its own genesis: later replayed controls
    // may re-version the root (a row's created_at starts its current
    // version), so its birth is read from the creating commit.
    let replayed_genesis =
        with_store!(&historical.store, core => fa_journal::scratch::source_genesis(&core.db))
            .unwrap()
            .expect("the scratch book has a genesis");
    assert_eq!(replayed_genesis, first.scratch_seq);
    // The replayed root is the source root as of the replayed prefix: the
    // same birth, the same properties, and its current version created by
    // the scratch commit that replays the source version's commit.
    let source_root_at_prefix =
        with_store!(&book.store, core => core.db.vertex_at(root_vid, historical_prefix))
            .unwrap()
            .unwrap();
    let replayed_root = with_store!(&historical.store, core => core.db.vertex(root_vid))
        .unwrap()
        .unwrap();
    let mapped = historical_map
        .pairs
        .iter()
        .find(|pair| pair.source_seq == source_root_at_prefix.created_at)
        .expect("the root's version at the prefix is a replayed commit")
        .scratch_seq;
    assert_eq!(replayed_root.created_at, mapped);
    assert_eq!(replayed_root.birth_ordinal, original_root.birth_ordinal);
    assert_eq!(replayed_root.props, source_root_at_prefix.props);
    assert_eq!(
        historical.fold_period(&march).unwrap().cells,
        book.fold_period(&march).unwrap().cells
    );

    let before_genesis = book
        .replay_into_scratch(
            &replay_reader,
            Some(CommitSeq(0)),
            BookKeys::for_development(0x5c),
            Entropy::deterministic(0x5c),
        )
        .expect("kernel")
        .expect_err("a scratch Book requires its genesis");
    assert_eq!(
        (before_genesis.code, before_genesis.exit),
        (
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE
        )
    );
    assert_eq!(book.head().unwrap(), source_head);

    let (mut scratch, map) = book
        .replay_into_scratch(
            &replay_reader,
            None,
            BookKeys::for_development(0x5d),
            Entropy::deterministic(0x5d),
        )
        .expect("kernel")
        .expect("replays");
    let verified = book
        .verify_replay(&replay_reader, &scratch, &map)
        .expect("kernel")
        .expect("verifies");
    assert_eq!(verified.pairs_checked, map.pairs.len());
    assert!(verified.entries_checked >= 2, "{verified:?}");
    assert_eq!(
        map.pairs, historical_map.pairs,
        "only maintenance followed the historical accounting prefix"
    );
    assert_eq!(
        map.translate(checkpoint.stored.recorded_at),
        historical_map.translate(historical_prefix),
        "a checkpoint translates to the preceding accounting commit"
    );
    assert!(
        !map.pairs
            .iter()
            .any(|pair| pair.source_seq == retained.recorded_at),
        "retaining a source-bound certificate is not a scratch accounting commit"
    );
    let refusal = scratch
        .read_certificate(&retained.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(
        book.read_certificate(&retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        certificate.canonical_bytes().unwrap(),
        "the source retains its original certificate"
    );
    assert_eq!(
        scratch.fold_period(&march).unwrap().cells,
        book.fold_period(&march).unwrap().cells
    );
    let scratch_rows = scratch.purposes().query().with_restriction(|| {
            with_store!(&scratch.store, core => core.db.vertices_at(core.db.frontier().unwrap()))
        }).unwrap();
    assert!(
        scratch_rows.iter().all(|v| {
            !v.labels.contains(&fa_model::symbols::label::REGISTER_STATE)
                && !v
                    .labels
                    .contains(&fa_model::symbols::label::REGISTER_CHECKPOINT)
                && !v.labels.contains(&fa_model::symbols::label::CERTIFICATE)
        }),
        "no maintainer state, complete register checkpoint or source-bound certificate reaches the scratch book"
    );

    post_rent(&mut scratch, usd, principal, day, b"what-if", 150_000)
        .expect("kernel")
        .expect("a scenario post");
    assert_eq!(
        book.head().unwrap(),
        source_head,
        "the source never sees a scenario"
    );
    assert_ne!(
        scratch.fold_period(&march).unwrap().cells,
        book.fold_period(&march).unwrap().cells
    );
    // The map still describes the replayed prefix; a removed pair does not.
    assert!(
        book.verify_replay(&replay_reader, &scratch, &map)
            .unwrap()
            .is_ok()
    );
    let mut gap = map.clone();
    gap.pairs.remove(1);
    let refused = book
        .verify_replay(&replay_reader, &scratch, &gap)
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-135", 8), "{refused}");
}

#[test]
fn memory_book_creates_installs_opens_posts_folds_and_refuses() {
    let book_id = Id128([3; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5a),
        spec,
        Entropy::deterministic(7),
    )
    .expect("create");
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    assert_eq!(
        book.periods()
            .unwrap()
            .iter()
            .filter(|p| p.state == fa_time::PeriodState::Open)
            .count(),
        1
    );

    let posted = post_rent(&mut book, usd, principal, day, b"rent-2026-03", 150_000)
        .expect("kernel")
        .expect("admitted");
    let (entry, seq) = book
        .read_entry(posted.entry_ref().vid)
        .unwrap()
        .expect("row");
    assert_eq!(entry.entry_digest, posted.entry_ref().entry_digest);
    assert_eq!(seq, posted.recorded_at());
    assert_eq!(
        entry
            .proposal
            .description
            .open(&book.context().seal_key, 1024)
            .unwrap(),
        "March rent"
    );

    let refusal = post_rent(&mut book, usd, principal, day, b"rent-bad", 149_999)
        .expect("kernel")
        .unwrap_err();
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-001", fa_journal::exit::REFUSAL)
    );

    let (fold, _) = book
        .materialize_registers(principal, &maintenance_capability(principal), &march)
        .unwrap()
        .unwrap();
    assert_eq!(fold.entries, 1);
    assert!(book.verify_registers(&march).unwrap().is_green());
    let tb = book
        .trial_balance(
            &Capability::embedded(principal, &["read"]).unwrap(),
            &[march],
        )
        .unwrap()
        .unwrap();
    assert!(tb.is_balanced());
    assert_eq!(
        book.accounts()
            .unwrap()
            .iter()
            .map(|a| a.code.as_str())
            .collect::<Vec<_>>(),
        vec!["1000", "6000"]
    );
}

#[test]
fn attestations_through_the_facade_promote_an_upload_and_stand_in_for_a_document() {
    let book_id = Id128([0x47; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x47),
        spec,
        Entropy::deterministic(0x47),
    )
    .expect("create");
    let (preparer, reviewer) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        preparer,
        day,
        b"chart",
        &fa_journal::Capability::embedded(preparer, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        preparer,
        1,
        b"open",
        &Capability::embedded(preparer, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    let upload = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 4,
        retrieved_by: preparer,
        bytes: b"INVOICE (an agent's upload, facade fixture)".to_vec(),
    };
    book.add_document(&upload)
        .expect("kernel")
        .expect("admitted");
    let rent = |book: &Book, key: &[u8], evidence: Vec<fa_model::EvidenceRef>| {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, 900),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, 900),
            ),
        ];
        EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text("rent").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: preparer,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    };
    let request = |proposal: EntryPayload| PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(preparer, &["post"]).expect("post"),
    };
    let cites_upload = rent(&book, b"reviewed", vec![upload.evidence_ref(1)]);
    let refused = book
        .post(request(cites_upload.clone()))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-086");
    let approver = Capability::embedded(reviewer, &["approve"]).expect("approve");
    let reviewed = book
        .record_review(&approver, &upload.oid(), Vec::new())
        .expect("kernel")
        .expect("recorded");
    assert!(!reviewed.already_recorded);
    assert!(book.post(request(cites_upload)).unwrap().is_ok());

    let undocumented = rent(&book, b"asserted", Vec::new());
    let poster = Capability::embedded(preparer, &["post"]).expect("post");
    let refused = book
        .record_manual_assertion(&poster, &undocumented, 999, "no invoice is issued")
        .expect("kernel")
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-112");
    book.record_manual_assertion(&poster, &undocumented, 1, "no invoice is issued")
        .expect("kernel")
        .expect("recorded");
    assert!(book.post(request(undocumented)).unwrap().is_ok());
}

#[test]
fn explain_balance_resolves_the_account_at_the_requested_sequence() {
    let book_id = Id128([4; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5b),
        spec,
        Entropy::deterministic(7),
    )
    .expect("create");
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    // Periods first: as known at `before_chart` no account exists.
    let (before_chart, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    let installed = book
        .install_chart(
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .expect("kernel")
        .expect("installs");
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .expect("kernel")
        .expect("admitted");
    let cash = account_vid(book_id, "1000");
    let refused = book
        .explain_balance(cash, &march, Some(before_chart))
        .unwrap_err();
    assert!(
        matches!(
            refused,
            BookError::Registers(fa_registers::RegisterError::InvalidSelection(_))
        ),
        "{refused}"
    );
    assert_eq!(refused.exit(), fa_journal::exit::USAGE);
    let historical_items = book.open_items_report(Some(cash), Some(before_chart));
    assert!(matches!(
        historical_items,
        Err(BookError::Registers(
            fa_registers::RegisterError::InvalidSelection(_)
        ))
    ));
    for selection in [
        crate::ReportSelection::ExplainBalance {
            account: cash,
            period: march.clone(),
        },
        crate::ReportSelection::OpenItems {
            account: Some(cash),
        },
    ] {
        assert!(matches!(
            book.certify_report(selection, Some(before_chart)),
            Err(BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(_)
            ))
        ));
    }
    let empty_items = book
        .open_items_report(Some(cash), Some(installed.recorded_at))
        .unwrap();
    assert_eq!(empty_items.accounts[&cash].name, "Cash");
    assert!(empty_items.items.is_empty());
    let then = book
        .explain_balance(cash, &march, Some(installed.recorded_at))
        .unwrap();
    assert_eq!(then.account_row.name, "Cash");
    assert!(then.contributions.is_empty() && then.cells.is_empty());
    let now = book.explain_balance(cash, &march, None).unwrap();
    assert_eq!(now.contributions.len(), 1);
    assert_eq!(
        now.cells.iter().map(|c| c.credits).collect::<Vec<_>>(),
        vec![150_000]
    );
}

#[test]
fn a_document_past_the_inline_bound_lives_in_the_blob_store_and_every_read_verifies() {
    let dir = std::env::temp_dir().join(format!("fa-blobs-{}", std::process::id()));
    let keys = BookKeys::generate(&Entropy::deterministic(11)).unwrap();
    let (spec, _usd) = spec(Id128([0x48; 16]));
    let principal = VId(3);
    let document = |bytes: Vec<u8>| fa_journal::Document {
        book_id: spec.book_id,
        kind: 1,
        mime: "application/octet-stream".into(),
        grade: 3,
        retrieved_by: principal,
        bytes,
    };
    let big = document(vec![b'q'; 16 * 1024 * 1024 + 1]);
    let small = document(b"INVOICE (stays inline)".to_vec());
    let (oid, locator) = {
        let mut book =
            Book::create_dir(&dir, keys.clone(), spec.clone(), Entropy::deterministic(11))
                .expect("create_dir");
        let added = book.add_document(&big).expect("kernel").expect("admitted");
        let record = storage_record(&book, &added.oid);
        let locator = match record.storage {
            fa_journal::Storage::External { store, locator } => Some((store, locator)),
            fa_journal::Storage::Inline(_) => None,
        };
        let (store, locator) = locator.expect("routed to the blob store");
        assert_eq!(store, BOOK_BLOB_STORE);
        assert!(
            dir.join("blobs")
                .join(&locator[..2])
                .join(&locator)
                .exists()
        );
        let inline = book
            .add_document(&small)
            .expect("kernel")
            .expect("admitted");
        assert!(matches!(
            storage_record(&book, &inline.oid).storage,
            fa_journal::Storage::Inline(_)
        ));
        (added.oid, locator)
    };
    // Reopened, the document reads back byte-identically.
    let mut book = Book::open_dir(&dir, keys, Entropy::deterministic(12)).expect("open_dir");
    let reader = Capability::embedded(principal, &["read", "privileged"]).unwrap();
    assert_eq!(
        book.read_document_for(&reader, &oid).unwrap().unwrap(),
        fa_journal::DocumentRead::Full(big.clone())
    );
    // A byte changed on disk: refused (exit 8), never the changed bytes.
    let path = dir.join("blobs").join(&locator[..2]).join(&locator);
    let mut changed = big.bytes.clone();
    changed[0] = b'Q';
    std::fs::write(&path, &changed).unwrap();
    let r = book.read_document_for(&reader, &oid).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-085", 8), "{r}");
    // The blob moved away: refused (exit 5), never a silent null.
    std::fs::rename(&path, path.with_extension("moved")).unwrap();
    let r = book.read_document_for(&reader, &oid).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-116", 5), "{r}");
}

#[test]
fn a_legal_hold_through_the_facade_lifts_only_with_a_second_humans_approval() {
    let book_id = Id128([0x48; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x48),
        spec,
        Entropy::deterministic(0x48),
    )
    .expect("create");
    let (counsel, approver) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: counsel,
        bytes: bytes.to_vec(),
    };
    let order = book
        .add_document(&doc(b"PRESERVATION ORDER (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let holder = Capability::embedded(counsel, &["hold"]).expect("hold");
    let placed = book
        .place_legal_hold(
            &holder,
            fa_journal::HoldReach::Subjects(vec![ledger.vid]),
            &order.oid,
            b"hold",
            day,
            "litigation hold",
        )
        .expect("kernel")
        .expect("placed");
    let reader = Capability::embedded(counsel, &["read"]).expect("read");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        vec![placed.hold]
    );
    let plan = book
        .plan_legal_hold_release(&holder, placed.hold, counsel, day, b"release")
        .expect("kernel")
        .expect("planned");
    let digest = book.legal_hold_release_digest(&plan).unwrap();
    let r = book
        .release_legal_hold(&plan, &holder, &[])
        .expect("kernel")
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-012", "{r}");
    let approval = book
        .approve(
            Capability::embedded(approver, &["approve"]).expect("approve"),
            digest,
        )
        .expect("kernel")
        .expect("approved")
        .approval();
    let released = book
        .release_legal_hold(&plan, &holder, &[approval])
        .expect("kernel")
        .expect("released");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        Vec::<VId>::new()
    );
    assert_eq!(
        book.legal_hold(&reader, placed.hold)
            .unwrap()
            .unwrap()
            .expect("a hold")
            .released,
        Some((released.release, released.recorded_at))
    );
}

/// The receiver's fork (plan §15.6, fa-k07b): refused before anything is
/// written unless the capability holds receivership, hold and post; then a
/// book-scope hold through the appointment and the `receivership` scenario
/// forked there on the order. Repeating it is its recorded outcome, and a
/// book has one receivership.
#[test]
fn the_receivership_fork_needs_its_authority_and_is_one_per_book() {
    let book_id = Id128([0x4a; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4a),
        spec,
        Entropy::deterministic(0x4a),
    )
    .expect("create");
    let receiver = VId(1);
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: receiver,
        bytes: bytes.to_vec(),
    };
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (pre-appointment)"))
        .expect("kernel")
        .expect("admitted");
    let order = book
        .add_document(&doc(b"ORDER APPOINTING RECEIVER (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let appointment = book.head().expect("head");

    for (what, ops) in [
        ("without receivership", &["hold", "post"][..]),
        ("without hold", &["receivership", "post"][..]),
        ("without post", &["receivership", "hold"][..]),
    ] {
        let cap = Capability::embedded(receiver, ops).expect("capability");
        let r = book
            .fork_receivership(cap, order.oid, None, day, "receivership")
            .expect("kernel")
            .unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{what}: {r}");
        assert_eq!(
            book.head().expect("head"),
            appointment,
            "{what}: nothing written"
        );
    }

    let cap = Capability::embedded(receiver, &["receivership", "hold", "post"]).expect("receiver");
    let forked = book
        .fork_receivership(cap.clone(), order.oid, None, day, "receivership")
        .expect("kernel")
        .expect("forked");
    assert_eq!(forked.appointment, appointment);
    assert_eq!(forked.hold.through, Some(appointment));
    assert!(!forked.hold.already_recorded && !forked.branch.already_recorded);
    let reader = Capability::embedded(receiver, &["read"]).expect("read");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        vec![forked.hold.hold],
        "the pre-appointment document is held"
    );
    let post_only = Capability::embedded(receiver, &["post"]).expect("post");
    assert_eq!(
        book.scenario(&post_only, fa_journal::RECEIVERSHIP)
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::CAPABILITY,
        "scenario read requires read authority"
    );
    let branch = book
        .scenario(&reader, fa_journal::RECEIVERSHIP)
        .unwrap()
        .unwrap()
        .expect("the receivership branch");
    assert_eq!(branch.body.fork_at, appointment);
    assert_eq!(branch.assumptions, vec![order.oid]);

    // The same fork again, without --at or naming the appointment, is the
    // recorded outcome; another appointment is refused.
    for at in [None, Some(appointment)] {
        let again = book
            .fork_receivership(cap.clone(), order.oid, at, day, "receivership")
            .expect("kernel")
            .expect("recorded");
        assert!(again.hold.already_recorded && again.branch.already_recorded);
        assert_eq!(
            (again.appointment, again.hold.hold),
            (appointment, forked.hold.hold)
        );
    }
    let head = book.head().expect("head");
    let r = book
        .fork_receivership(
            cap,
            order.oid,
            Some(CommitSeq(appointment.0 - 1)),
            day,
            "receivership",
        )
        .expect("kernel")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", 6), "{r}");
    assert_eq!(book.head().expect("head"), head, "nothing written");
}

/// A fork the `receivership` scenario's Open would refuse (another
/// principal already opened that name) is refused before the hold is
/// written: nothing is left behind.
#[test]
fn a_refused_receivership_fork_writes_no_hold() {
    let book_id = Id128([0x4b; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4b),
        spec,
        Entropy::deterministic(0x4b),
    )
    .expect("create");
    let receiver = VId(1);
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: receiver,
        bytes: bytes.to_vec(),
    };
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (pre-appointment)"))
        .expect("kernel")
        .expect("admitted");
    let order = book
        .add_document(&doc(b"ORDER APPOINTING RECEIVER (refused fork)"))
        .expect("kernel")
        .expect("admitted");
    let other = Capability::embedded(VId(9), &["post"]).expect("post");
    book.open_scenario(
        other,
        fa_journal::RECEIVERSHIP,
        fa_journal::ScenarioFork::default(),
        day,
        "a scenario that took the name",
    )
    .expect("kernel")
    .expect("opened");
    let head = book.head().expect("head");
    let cap = Capability::embedded(receiver, &["receivership", "hold", "post"]).expect("receiver");
    let r = book
        .fork_receivership(cap, order.oid, None, day, "receivership")
        .expect("kernel")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", 6), "{r}");
    assert_eq!(book.head().expect("head"), head, "nothing written");
    let reader = Capability::embedded(receiver, &["read"]).expect("read");
    assert!(
        book.legal_holds_on(&reader, ledger.vid)
            .unwrap()
            .unwrap()
            .is_empty(),
        "no hold"
    );
}

#[test]
fn a_bank_statement_through_the_facade_reads_redacted_until_privileged() {
    let book_id = Id128([0x49; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x49),
        spec,
        Entropy::deterministic(0x49),
    )
    .expect("create");
    let statement = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"ACCOUNT 0012-3456-7890 (facade fixture)
"
        .repeat(200),
    };
    let added = book
        .add_document(&statement)
        .expect("kernel")
        .expect("admitted");
    let reader = Capability::embedded(VId(2), &["read"]).expect("read");
    let counsel = Capability::embedded(VId(1), &["read", "privileged"]).expect("privileged");
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(statement.doc_commit())
    );
    assert_eq!(book.document_commitment(&Oid([0xee; 32])).unwrap(), None);
    let r = book
        .read_document_for(&reader, &added.oid)
        .expect("kernel")
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-142", "{r}");
    book.derive_redacted_view(&counsel, &added.oid)
        .expect("kernel")
        .expect("derived");
    let read = book
        .read_document_for(&reader, &added.oid)
        .expect("kernel")
        .expect("a view");
    assert!(
        matches!(&read, fa_journal::DocumentRead::Redacted(v) if v.verify().is_ok()),
        "{read:?}"
    );
    assert_eq!(
        book.read_document_for(&counsel, &added.oid)
            .expect("kernel")
            .expect("the bytes"),
        fa_journal::DocumentRead::Full(statement)
    );
}

/// A bundle reads each cited document as the producing capability may
/// see it (plan §9.6, doctrine 8). A bank statement is governed by
/// redaction contract 1. Before its view is derived, a reader without
/// `privileged` produces nothing over it (142), and `produce` without
/// `read` is refused at the document (011). With the view, the reader's
/// stub-only bundle is byte for byte the privileged holder's (the view
/// proves the kind, length and chunk root the bytes give) and carries
/// none of the bytes, while inlining is refused (128). The privileged
/// holder inlines the bytes, and both bundles verify. Once revoked, the
/// reader is refused before the journal is read (023).
#[test]
fn a_bundle_inlines_a_governed_document_only_for_a_capability_that_reveals_it() {
    let book_id = Id128([0x4a; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4a),
        spec,
        Entropy::deterministic(0x4a),
    )
    .expect("create");
    let (counsel, reader) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        counsel,
        day,
        b"chart",
        &fa_journal::Capability::embedded(counsel, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        counsel,
        1,
        b"open",
        &Capability::embedded(counsel, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    let statement = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: counsel,
        bytes: b"ACCOUNT 0012-3456-7890 (bundle fixture)\n".repeat(200),
    };
    post_rent_citing(
        &mut book,
        usd,
        counsel,
        day,
        b"rent",
        (150_000, 150_000),
        &statement,
    )
    .expect("kernel")
    .expect("admitted");
    let witness = Capability::embedded(counsel, &["witness"]).expect("witness");
    book.checkpoint(counsel, &witness).unwrap().unwrap();

    let produce = |book: &mut Book, who: VId, cap: &Capability, inline_documents: bool| {
        let request = fa_notary::BundleRequest {
            scope: fa_notary::BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents,
        };
        book.produce_bundle(who, cap, None, &request)
            .expect("kernel")
            .map(|produced| produced.expect("the latest state"))
    };
    let revealing =
        Capability::embedded(counsel, &["produce", "read", "privileged"]).expect("privileged");
    let viewing = Capability::embedded(reader, &["produce", "read"]).expect("read");
    for inline in [true, false] {
        let r = produce(&mut book, reader, &viewing, inline).unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-142", 3), "{r}");
    }
    let unread = Capability::embedded(reader, &["produce"]).expect("produce");
    let r = produce(&mut book, reader, &unread, false).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{r}");

    book.derive_redacted_view(&revealing, &statement.oid())
        .expect("kernel")
        .expect("derived");
    let r = produce(&mut book, reader, &viewing, true).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-128", 3), "{r}");
    let stubbed = produce(&mut book, reader, &viewing, false).expect("a stub-only bundle");
    let by_counsel = produce(&mut book, counsel, &revealing, false).expect("the same bundle");
    assert_eq!(
        stubbed.bundle, by_counsel.bundle,
        "the view proves the stub the bytes give"
    );
    let inlined = produce(&mut book, counsel, &revealing, true).expect("an inline bundle");
    let holds = |bytes: &[u8]| bytes.windows(22).any(|w| w == b"ACCOUNT 0012-3456-7890");
    assert!(holds(&inlined.bundle.bytes), "the statement is inlined");
    assert!(
        !holds(&stubbed.bundle.bytes),
        "a stub carries none of its bytes"
    );
    let key = book.checkpoint_public_key();
    for produced in [&stubbed, &inlined] {
        let report =
            fa_verify::verify_bundle(&produced.bundle.bytes, &[key], Some(&produced.receipt))
                .unwrap();
        assert!(report.verified(), "{:#?}", report.checks);
    }

    let req = fa_journal::RevocationRequest {
        capability: Capability::embedded(counsel, &["issue_capability"]).unwrap(),
        revoked: viewing.commitment().unwrap(),
        effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
        idempotency_key: b"revoke-viewing".to_vec(),
        description: fa_model::Erasable::seal(
            &"revoke".to_string(),
            None,
            &book.context().seal_key,
            [0x4a; 32],
            [0x4a; 24],
        ),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let r = produce(&mut book, reader, &viewing, false).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-023", 7), "{r}");
}

#[test]
fn public_document_commitment_does_not_decode_bytes_or_trust_a_rebound_digest() {
    use fa_model::symbols::{property, relation};
    use fgdb::WriteBatch;
    use fgdb_types::CanonicalScalar;

    let book_id = Id128([0x4b; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4b),
        spec,
        Entropy::deterministic(0x4b),
    )
    .unwrap();
    let document = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"privileged inline bytes".to_vec(),
    };
    let added = book.add_document(&document).unwrap().unwrap();
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(document.doc_commit())
    );
    let ctx = book.purposes();
    let vid = fa_journal::evidence::document_vid(&added.oid);
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&ctx.commit(), batch))).unwrap();
    // The public mirror lookup neither fetches nor decodes a private
    // payload. Its result is not a byte-verification certificate.
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(document.doc_commit())
    );
    let counsel = Capability::embedded(VId(1), &["read", "privileged"]).unwrap();
    let refusal = book
        .read_document_for(&counsel, &added.oid)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-085");
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&ctx.commit(), batch))).unwrap();
    assert!(matches!(
        book.document_commitment(&added.oid),
        Err(BookError::Kernel(KernelError::Corrupt(_)))
    ));
}

#[test]
fn directory_book_persists_across_reopen() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let dir = std::env::temp_dir().join(format!("fa-book-{}", std::process::id()));
    let keys = BookKeys::generate(&Entropy::deterministic(9)).unwrap();
    let book_id = Id128([5; 16]);
    let (spec, usd) = spec(book_id);
    let principal = VId(2);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let march;
    let entry_ref;
    let certified_report;
    let retained_certificate;
    {
        let mut book =
            Book::create_dir(&dir, keys.clone(), spec.clone(), Entropy::deterministic(7))
                .expect("create_dir");
        book.install_chart(
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .expect("kernel")
        .expect("installs");
        let (_, periods) = book
            .create_periods(
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
            )
            .expect("periods")
            .expect("admitted");
        march = periods
            .iter()
            .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code
            .clone();
        book.transition_period(
            &march,
            PeriodTransition::Open,
            principal,
            1,
            b"open",
            &Capability::embedded(principal, &["close"]).expect("close"),
        )
        .expect("kernel")
        .expect("opens");
        let empty = book
            .advance_registers(principal, &maintenance_capability(principal), &march)
            .expect("maintenance I/O")
            .expect("initialize maintainer");
        assert!(empty.fold.cells.is_empty());
        entry_ref = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
            .expect("kernel")
            .expect("admitted")
            .entry_ref();
        certified_report = book
            .certify_trial_balance(crate::TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap();
        retained_certificate = book
            .retain_certificate(VId(1), &producer, &certified_report.certificate)
            .unwrap()
            .unwrap();
    }
    // A wrong key does not open the store.
    assert!(
        Book::open_dir(
            &dir,
            BookKeys::for_development(1),
            Entropy::deterministic(7)
        )
        .is_err()
    );
    let mut book = Book::open_dir(&dir, keys, Entropy::deterministic(8)).expect("open_dir");
    assert_eq!(book.context().book_id, book_id);
    assert_eq!(book.context().calendar, spec.calendar);
    let certificate = book
        .read_certificate(&retained_certificate.digest)
        .unwrap()
        .expect("the retained certificate survived reopen");
    assert_eq!(certificate, certified_report.certificate);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified_report.report
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap(),
        retained_certificate
    );
    assert_eq!(book.head().unwrap(), retained_certificate.recorded_at);
    let (entry, _) = book
        .read_entry(entry_ref.vid)
        .unwrap()
        .expect("the entry survived reopen");
    assert_eq!(entry.entry_digest, entry_ref.entry_digest);
    let advanced = book
        .advance_registers(principal, &maintenance_capability(principal), &march)
        .expect("maintenance I/O")
        .expect("advance after reopen");
    assert_eq!(advanced.entries_decoded, 1);
    assert_eq!(advanced.fold, book.fold_period(&march).unwrap());
    assert!(book.verify_registers(&march).unwrap().is_green());
    assert!(
        !book
            .advance_registers(principal, &maintenance_capability(principal), &march)
            .unwrap()
            .unwrap()
            .wrote
    );
    let rebuilt = book
        .rebuild_registers(principal, &maintenance_capability(principal), &march)
        .expect("maintenance I/O")
        .expect("rebuild through facade");
    assert_eq!(rebuilt.fold, advanced.fold);
    assert!(book.verify_registers(&march).unwrap().is_green());
    // The journal is still open for business, and the same key is still recorded.
    let again = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .expect("kernel")
        .expect("recorded");
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    assert!(
        book.trial_balance(
            &Capability::embedded(principal, &["read"]).unwrap(),
            &[march],
        )
        .unwrap()
        .unwrap()
        .is_balanced()
    );
}

/// VFS calls in order: the operation and every path argument it was given.
type Calls = Vec<(&'static str, Vec<PathBuf>)>;

/// Real `UnixVfs` I/O with every path argument recorded in call order and
/// no result special-cased (fa-40l (B), JadePeak 4047, CobaltGull 4048).
#[derive(Clone)]
struct RecordingVfs {
    inner: UnixVfs,
    calls: std::sync::Arc<std::sync::Mutex<Calls>>,
}

impl RecordingVfs {
    fn new() -> Self {
        Self {
            inner: UnixVfs::new(),
            calls: std::sync::Arc::default(),
        }
    }

    fn note(&self, op: &'static str, paths: &[&Path]) {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((op, paths.iter().map(|p| p.to_path_buf()).collect()));
    }

    /// Every call recorded since the last take, in order.
    fn take(&self) -> Calls {
        std::mem::take(&mut *self.calls.lock().expect("recorder lock"))
    }
}

impl Vfs for RecordingVfs {
    type File = <UnixVfs as Vfs>::File;

    fn open(
        &self,
        path: &Path,
        opts: &OpenOptions,
    ) -> impl std::future::Future<Output = std::io::Result<Self::File>> + Send {
        self.note("open", &[path]);
        self.inner.open(path, opts)
    }

    fn metadata(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::Metadata>> + Send {
        self.note("metadata", &[path]);
        self.inner.metadata(path)
    }

    fn symlink_metadata(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::Metadata>> + Send {
        self.note("symlink_metadata", &[path]);
        self.inner.symlink_metadata(path)
    }

    fn set_permissions(
        &self,
        path: &Path,
        perm: asupersync::fs::Permissions,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("set_permissions", &[path]);
        self.inner.set_permissions(path, perm)
    }

    fn create_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("create_dir", &[path]);
        self.inner.create_dir(path)
    }

    fn create_dir_all(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("create_dir_all", &[path]);
        self.inner.create_dir_all(path)
    }

    fn remove_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_dir", &[path]);
        self.inner.remove_dir(path)
    }

    fn remove_dir_all(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_dir_all", &[path]);
        self.inner.remove_dir_all(path)
    }

    fn read_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::ReadDir>> + Send {
        self.note("read_dir", &[path]);
        self.inner.read_dir(path)
    }

    fn remove_file(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_file", &[path]);
        self.inner.remove_file(path)
    }

    fn rename(
        &self,
        from: &Path,
        to: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("rename", &[from, to]);
        self.inner.rename(from, to)
    }

    fn copy(
        &self,
        src: &Path,
        dst: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<u64>> + Send {
        self.note("copy", &[src, dst]);
        self.inner.copy(src, dst)
    }

    fn hard_link(
        &self,
        original: &Path,
        link: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("hard_link", &[original, link]);
        self.inner.hard_link(original, link)
    }

    fn canonicalize(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<PathBuf>> + Send {
        self.note("canonicalize", &[path]);
        self.inner.canonicalize(path)
    }

    fn read_link(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<PathBuf>> + Send {
        self.note("read_link", &[path]);
        self.inner.read_link(path)
    }

    fn read(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<Vec<u8>>> + Send {
        self.note("read", &[path]);
        self.inner.read(path)
    }

    fn read_to_string(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<String>> + Send {
        self.note("read_to_string", &[path]);
        self.inner.read_to_string(path)
    }

    fn write(
        &self,
        path: &Path,
        contents: &[u8],
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("write", &[path]);
        self.inner.write(path, contents)
    }
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// The records before and including the `canonicalize` of `spelled`
/// (DurableDirectory's preflight on the caller's spelling), and the rest.
fn split_preflight(calls: Calls, spelled: &Path) -> (Calls, Calls) {
    let end = calls
        .iter()
        .position(|(op, paths)| *op == "canonicalize" && paths[..] == [spelled.to_path_buf()]);
    assert!(end.is_some(), "no canonicalize of {spelled:?}: {calls:?}");
    let mut preflight = calls;
    let rest = preflight.split_off(end.map_or(0, |i| i + 1));
    (preflight, rest)
}

/// fa-40l acceptance (B), scoped to the 4046 boundary: a book spelled
/// with a `..` component reaches the VFS with that spelling only in
/// `DurableDirectory`'s preflight (create, metadata, the ancestor fence
/// and `canonicalize`); every argument handed on afterwards — to
/// `Database`, to the blob store, and by every later operation and the
/// reopen — carries no `..` and lies on the canonical root's line. Real
/// `UnixVfs` refuses a `..` at rename, so the renames recorded below
/// passing is the same fact from the host's side. No claim that the
/// substrate tolerates `..`: this pins where it stops.
#[cfg(unix)]
#[test]
fn a_dotdot_book_spelling_stops_at_the_durable_directory_preflight() {
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("fa-40l-dotdot-{}-{suffix}", std::process::id()));
    let caller = base.join("caller");
    std::fs::create_dir_all(&caller).unwrap();
    let spelled = caller.join("..").join("x");
    let caller_parent = caller.join("..");
    assert!(has_parent_dir(&spelled));
    let canonical = std::fs::canonicalize(&base).unwrap().join("x");
    let vfs = RecordingVfs::new();
    let keys = BookKeys::for_development(0x6b);
    let book_id = Id128([0x6b; 16]);
    let (spec, usd) = spec(book_id);
    let on_the_canonical_line = |p: &Path| p.starts_with(&canonical) || canonical.starts_with(p);
    runtime.block_on(async {
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            &spelled,
            keys.clone(),
            spec,
            Entropy::deterministic(0x6b),
        )
        .await
        .expect("a `..` spelling creates the book");
        let (preflight, handed) = split_preflight(vfs.take(), &spelled);
        let dotdot = |calls: &Calls| -> Calls {
            calls
                .iter()
                .filter(|(_, paths)| paths.iter().any(|p| has_parent_dir(p)))
                .cloned()
                .collect()
        };
        assert_eq!(
            dotdot(&preflight),
            vec![
                ("create_dir_all", vec![spelled.clone()]),
                ("metadata", vec![spelled.clone()]),
                ("symlink_metadata", vec![spelled.clone()]),
                ("open", vec![spelled.clone()]),
                ("symlink_metadata", vec![caller_parent.clone()]),
                ("open", vec![caller_parent.clone()]),
                ("canonicalize", vec![spelled.clone()]),
            ],
            "the preflight's `..` records are exactly these: {preflight:?}"
        );

        let principal = VId(1);
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        book.install_chart(
            &cx,
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let inline_bound = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .max_document_bytes;
        let document = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "application/octet-stream".into(),
            grade: 3,
            retrieved_by: principal,
            bytes: vec![0x62; usize::try_from(inline_bound).unwrap() + 1],
        };
        book.add_document(&cx, &document).await.unwrap().unwrap();
        let operated = vfs.take();
        drop(book);

        let reopened = AsyncBook::open_with_vfs(
            &cx,
            vfs.clone(),
            &spelled,
            keys,
            Entropy::deterministic(0x6c),
        )
        .await
        .expect("the same spelling reopens the book");
        assert_eq!(reopened.accounts(&cx).unwrap().len(), chart(usd).len());
        let (reopen_preflight, reopen_handed) = split_preflight(vfs.take(), &spelled);
        assert_eq!(
            dotdot(&reopen_preflight),
            vec![
                ("metadata", vec![spelled.clone()]),
                ("symlink_metadata", vec![spelled.clone()]),
                ("open", vec![spelled.clone()]),
                ("symlink_metadata", vec![caller_parent.clone()]),
                ("open", vec![caller_parent.clone()]),
                ("canonicalize", vec![spelled.clone()]),
            ],
            "reopen's preflight `..` records: {reopen_preflight:?}"
        );

        // Everything handed on after the preflight: no `..` anywhere,
        // and every path on the canonical root's line (the root, under
        // it, or one of its ancestors' fences).
        for (phase, calls) in [
            ("create", &handed),
            ("operations", &operated),
            ("reopen", &reopen_handed),
        ] {
            assert!(!calls.is_empty(), "{phase} recorded nothing");
            for (op, paths) in calls {
                for p in paths {
                    assert!(!has_parent_dir(p), "{phase}: {op} {p:?} carries `..`");
                    assert!(
                        on_the_canonical_line(p),
                        "{phase}: {op} {p:?} is off the canonical root {canonical:?}"
                    );
                }
            }
        }
        // Publication actually ran through the recorder: the external
        // document's bytes were renamed into the canonical blob store.
        let blobs = canonical.join("blobs");
        assert!(
            operated.iter().any(|(op, paths)| *op == "rename"
                && paths.last().is_some_and(|to| to.starts_with(&blobs))),
            "no blob publication rename under {blobs:?}: {operated:?}"
        );
    });
}

/// `fa-zc5w` acceptance test: sync `Book` reads take `&Cx`, `&Capability`, and
/// a plan §4.8 `Coordinate`, enforce capability caveats before storage
/// observation, resolve `SystemSelector::AsOfTime` strictly from journaled
/// `TimeEvidence`, refuse non-trunk coordinates, and observe cancellation on
/// long trial balances.
#[test]
fn sync_reads_require_capability_and_context() {
    use crate::{Coordinate, EffectiveSelector};

    let rt = RuntimeBuilder::new().build().unwrap();
    let live_cx = rt.request_cx_with_budget(Budget::INFINITE);

    let mut book = Book::create_memory(
        BookKeys::for_development(0x5c),
        BookSpec {
            book_id: Id128([0x5c; 16]),
            name: "API conformance book".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: FiscalCalendar::monthly("api-conformance", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x5c),
    )
    .unwrap();
    let usd = book.context().units.lookup("USD").unwrap();
    let principal = VId(71);
    let schema = Capability::embedded(
        principal,
        &["schema_change", "close", "read", "post", "witness"],
    )
    .unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let jan_10 = DateDay::from_ymd(2026, 1, 10).unwrap();
    let feb_15 = DateDay::from_ymd(2026, 2, 15).unwrap();
    let mar_20 = DateDay::from_ymd(2026, 3, 20).unwrap();

    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
        b"zc5w-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &schema)
        .unwrap()
        .unwrap();
    for p in ["FY2026-P01", "FY2026-P02", "FY2026-P03"] {
        book.transition_period(
            p,
            fa_time::PeriodTransition::Open,
            principal,
            1,
            format!("open-{p}").as_bytes(),
            &schema,
        )
        .unwrap()
        .unwrap();
    }
    let doc = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"invoice evidence".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let ev = doc.evidence_ref(1);

    let cash = account_vid(book.context().book_id, "1000");
    let rev = account_vid(book.context().book_id, "4000");
    let post_entry = |book: &mut Book, day: DateDay, amount: i128, key: &[u8]| -> VId {
        let legs = vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, amount)),
            LegPayload::simple(Side::Credit, rev, Amount::new(usd, amount)),
        ];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: Some(day),
            description: book.seal_text("zc5w entry").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x5c; 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        book.post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: schema.clone(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid
    };

    // Post across Jan, Feb, and Mar with retained TimeEvidence ticks bracketing Jan
    // from Feb+Mar so AsOfTime resolves the [tick0, tick1) bucket strictly before Feb.
    let tick0_ns: u64 = 1_768_003_200_000_000_000; // 2026-01-10T00:00:00Z
    rt.block_on(book.record_tick(&live_cx, tick0_ns, true, &schema))
        .unwrap()
        .unwrap();
    let e_jan = post_entry(&mut book, jan_10, 10_000, b"zc5w-jan");
    let seq_after_jan = book.head().unwrap();
    let tick1_ns: u64 = 1_768_521_600_000_000_000; // 2026-01-16T00:00:00Z
    rt.block_on(book.record_tick(&live_cx, tick1_ns, true, &schema))
        .unwrap()
        .unwrap();
    let _e_feb = post_entry(&mut book, feb_15, 25_000, b"zc5w-feb");
    let _e_mar = post_entry(&mut book, mar_20, 40_000, b"zc5w-mar");
    // Extra postings to ensure a genuinely multi-entry trial balance fold.
    for i in 0..20i128 {
        let key = format!("zc5w-extra-{i}");
        post_entry(&mut book, mar_20, 100 + i, key.as_bytes());
    }
    let tick2_ns = tick1_ns + 86_400_000_000_000 * 60;
    rt.block_on(book.record_tick(&live_cx, tick2_ns, true, &schema))
        .unwrap()
        .unwrap();

    // 1. Positive reads across EffectiveSelector & SystemSelector variants.
    let tb_period = book
        .trial_balance_at_coordinate(&live_cx, &read_cap, &Coordinate::period("FY2026-P02"))
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_period
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        35_000
    );

    let tb_activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::Activity(vec!["FY2026-P02".into()])),
        )
        .unwrap()
        .unwrap();
    assert!(tb_activity.activity);
    assert_eq!(
        tb_activity
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        25_000
    );

    let tb_range = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::Range {
                start: DateDay::from_ymd(2026, 2, 1).unwrap(),
                end: DateDay::from_ymd(2026, 3, 1).unwrap(),
            }),
        )
        .unwrap()
        .unwrap();
    assert!(tb_range.activity);
    assert_eq!(
        tb_range
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        25_000
    );

    let tb_ytd = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::YearToDate(
                DateDay::from_ymd(2026, 2, 28).unwrap(),
            )),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_ytd
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        35_000
    );

    let tb_as_of_seq = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::at_seq(
                seq_after_jan,
                EffectiveSelector::Period("FY2026-P03".into()),
            ),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_as_of_seq
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );

    // AsOfTime resolves strictly from retained TimeEvidence ticks: an instant in
    // [tick0, tick1) resolves to tick1.recorded_at - 1 (seq_after_jan), and an
    // instant before the first retained tick refuses with FA-REF-151.
    let tb_as_of_time = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::as_of_time(tick0_ns, EffectiveSelector::Period("FY2026-P03".into())),
        )
        .unwrap()
        .unwrap();
    assert_eq!(tb_as_of_time.known_at, seq_after_jan);
    assert_eq!(
        tb_as_of_time
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );
    let pre_tick_err = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::as_of_time(tick0_ns - 1, EffectiveSelector::Period("FY2026-P03".into())),
        )
        .unwrap()
        .expect_err("instant before first retained TimeEvidence tick must refuse");
    assert_eq!(pre_tick_err.code, fa_journal::temporal::INSTANT_UNAVAILABLE);

    // Default coordinate (trunk@head, All) covers all posted periods.
    let tb_all = book
        .trial_balance_at_coordinate(&live_cx, &read_cap, &Coordinate::default())
        .unwrap()
        .unwrap();
    let expected_all: i128 = 10_000 + 25_000 + 40_000 + (0..20i128).map(|i| 100 + i).sum::<i128>();
    assert_eq!(
        tb_all
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        expected_all
    );

    // Explain balance and entry reads at Coordinate.
    let explained = book
        .explain_balance_at_coordinate(&live_cx, &read_cap, cash, &Coordinate::period("FY2026-P01"))
        .unwrap()
        .unwrap();
    assert_eq!(explained.cells[0].debits, 10_000);
    let (entry, _) = book
        .read_entry_at_coordinate(&live_cx, &read_cap, e_jan, &Coordinate::default())
        .unwrap()
        .unwrap()
        .expect("entry present");
    assert_eq!(entry.proposal.effective_date, jan_10);

    // 2. Doctrine 8 refusals BEFORE observation: missing read op, non-trunk branch,
    //    and out-of-scope effective caveat.
    let no_read_err = book
        .trial_balance_at_coordinate(&live_cx, &no_read_cap, &Coordinate::period("FY2026-P01"))
        .unwrap()
        .expect_err("capability without read op must be refused");
    assert_eq!(no_read_err.exit, fa_journal::exit::SAFETY);

    let non_trunk_err = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::period("FY2026-P01").on_branch(Id128([9; 16])),
        )
        .unwrap()
        .expect_err("non-trunk coordinate must refuse explicitly");
    assert_eq!(
        non_trunk_err.code,
        fa_journal::refusal::code::CLASS_NOT_IMPLEMENTED
    );

    let jan_only = Capability::embedded(principal, &["read"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 1, 31).unwrap());
    let oos_err = book
        .trial_balance_at_coordinate(&live_cx, &jan_only, &Coordinate::period("FY2026-P02"))
        .unwrap()
        .expect_err("period beyond effective caveat must refuse before observation");
    assert_eq!(oos_err.exit, fa_journal::exit::SAFETY);

    // Choosing HEAD differs from selecting the same sequence explicitly.
    let head = book.head().unwrap();
    let pinned = read_cap.clone().known_at_most(head);
    let fixed_jan = Coordinate::at_seq(head, EffectiveSelector::Period("FY2026-P01".into()));
    let pinned_scope = book
        .read_scope_in(&live_cx, principal, &pinned)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.trial_balance_at_coordinate(&live_cx, &pinned, &fixed_jan)
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.explain_balance_at_coordinate(&live_cx, &pinned, cash, &fixed_jan)
            .unwrap()
            .unwrap()
            .cells[0]
            .debits,
        10_000
    );
    assert!(
        book.read_entry_at_coordinate(
            &live_cx,
            &pinned,
            e_jan,
            &Coordinate::at_seq(head, EffectiveSelector::All)
        )
        .unwrap()
        .unwrap()
        .is_some()
    );
    let latest_jan = Coordinate::period("FY2026-P01");
    for outcome in [
        book.trial_balance_at_coordinate(&live_cx, &pinned, &latest_jan)
            .unwrap()
            .map(|_| ()),
        book.explain_balance_at_coordinate(&live_cx, &pinned, cash, &latest_jan)
            .unwrap()
            .map(|_| ()),
        book.read_entry_at_coordinate(&live_cx, &pinned, e_jan, &Coordinate::default())
            .unwrap()
            .map(|_| ()),
        pinned_scope
            .trial_balance_at(&["FY2026-P01".into()], None)
            .unwrap()
            .map(|_| ()),
        pinned_scope.admit_as_of(jan_10, None).unwrap().map(|_| ()),
        pinned_scope
            .period_at("FY2026-P01", None)
            .unwrap()
            .map(|_| ()),
        pinned_scope.read_entry(e_jan, None).unwrap().map(|_| ()),
        pinned_scope
            .trial_balance_at_coordinate(&Coordinate::at_seq(
                CommitSeq(head.0 + 1),
                EffectiveSelector::Period("FY2026-P01".into()),
            ))
            .unwrap()
            .map(|_| ()),
    ] {
        let refusal =
            outcome.expect_err("a historical-only reader must select an allowed sequence");
        assert!(refusal.message.contains("`known_at` caveat"), "{refusal:?}");
    }

    let january_activity = EffectiveSelector::Activity(vec!["FY2026-P01".into()]);
    let period_only = read_cap.clone().for_periods(&["FY2026-P01"]).unwrap();
    let activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &period_only,
            &Coordinate::trunk_head(january_activity.clone()),
        )
        .unwrap()
        .unwrap();
    let historic_activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &period_only.known_at_most(head),
            &Coordinate::at_seq(head, january_activity),
        )
        .unwrap()
        .unwrap();
    assert_eq!(historic_activity, activity);

    // 3. Cancellation on caller `&Cx` is genuinely observed on sync reads!
    let cancelled_cx = rt.request_cx_with_budget(Budget::INFINITE);
    cancelled_cx.set_cancel_requested(true);
    assert!(
        matches!(
            book.trial_balance_at_coordinate(
                &cancelled_cx,
                &read_cap,
                &Coordinate::period("FY2026-P03")
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort trial_balance_at_coordinate with BookError::Context"
    );
    assert!(
        matches!(
            book.explain_balance_at_coordinate(
                &cancelled_cx,
                &read_cap,
                cash,
                &Coordinate::period("FY2026-P01")
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort explain_balance_at_coordinate with BookError::Context"
    );
    assert!(
        matches!(
            book.read_entry_at_coordinate(&cancelled_cx, &read_cap, e_jan, &Coordinate::default()),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort read_entry_at_coordinate with BookError::Context"
    );

    // Mid-scope cancellation: open ReadScope while live, then cancel Cx before
    // running a literal TB fold; the fold must abort with BookError::Context.
    let mid_cx = rt.request_cx_with_budget(Budget::INFINITE);
    let scope = book
        .read_scope_in(&mid_cx, principal, &jan_only)
        .unwrap()
        .unwrap();
    mid_cx.set_cancel_requested(true);
    assert!(
        matches!(
            scope.trial_balance_at_coordinate(&Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx after ReadScope admission must abort the literal trial balance fold"
    );
    assert!(
        matches!(
            scope.explain_balance_at_coordinate(cash, &Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx after ReadScope admission must abort explain_balance_at_coordinate"
    );

    // 4. Context-accepting constructors & replay scope honor cancellation BEFORE
    //    touching storage/filesystem.
    let spec_copy = book.spec().unwrap();
    assert!(
        matches!(
            Book::create_memory_in(
                &cancelled_cx,
                BookKeys::for_development(0x5d),
                spec_copy.clone(),
                Entropy::deterministic(0x5d),
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::create_memory_in before genesis"
    );
    assert!(
        matches!(
            Book::open_dir_in(
                &cancelled_cx,
                std::path::Path::new("/nonexistent-zc5w-book"),
                BookKeys::for_development(0x5d),
                Entropy::deterministic(0x5d),
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::open_dir_in before filesystem inspection"
    );
    let replay = Book::create_memory_in(
        &live_cx,
        BookKeys::for_development(0x5d),
        spec_copy,
        Entropy::deterministic(0x5d),
    )
    .unwrap();
    assert!(
        matches!(
            book.read_scope_for_replay_in(&cancelled_cx, &replay, principal, &read_cap),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::read_scope_for_replay_in"
    );

    // 5. EffectiveSelector::All rejects future CommitSeq without scanning.
    let head = book.head().unwrap();
    assert!(
        matches!(
            book.trial_balance_at_coordinate(
                &live_cx,
                &read_cap,
                &Coordinate::at_seq(CommitSeq(head.0 + 99), EffectiveSelector::All),
            ),
            Err(BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(ref msg)
            )) if msg.contains("beyond book head")
        ),
        "EffectiveSelector::All must reject a future CommitSeq as InvalidSelection"
    );

    // 6. Migrated whole-book reads enforce read capability before observation.
    assert_eq!(
        book.productions(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.productions(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.scenarios(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.scenarios(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.active_retention_policies(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.active_retention_policies(&read_cap)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.uncorrected_misstatements(&no_read_cap, "FY2026")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.uncorrected_misstatements(&read_cap, "FY2026")
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.check_checkpoint_cadence(&no_read_cap, 100, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.check_checkpoint_cadence(&read_cap, 100, None)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.uncorrected_by_line("FY2026", "income-statement", "balance-sheet", &no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.uncorrected_by_line("FY2026", "income-statement", "balance-sheet", &read_cap)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.latest_tick_with(&live_cx, &no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(matches!(
        book.latest_tick_with(&cancelled_cx, &read_cap),
        Err(BookError::Context(_))
    ));
    assert!(
        book.latest_tick_with(&live_cx, &read_cap)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_eq!(
        book.corroborated_tick_at_with(&live_cx, &no_read_cap, head)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(matches!(
        book.corroborated_tick_at_with(&cancelled_cx, &read_cap, head),
        Err(BookError::Context(_))
    ));
    assert!(
        book.corroborated_tick_at_with(&live_cx, &read_cap, head)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_eq!(
        book.fold_periods(&no_read_cap, &["FY2026-P01"])
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.fold_periods(&jan_only, &["FY2026-P02"])
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.fold_periods(&jan_only, &["FY2026-P01"])
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        book.unmatched_bank_lines(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(book.unmatched_bank_lines(&read_cap).unwrap().unwrap().0, 0);
    assert_eq!(
        book.statement_issuances(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.statement_issuances(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.legal_hold(&no_read_cap, VId(0x999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.legal_hold(&read_cap, VId(0x999))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.legal_holds_on(&no_read_cap, e_jan)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.legal_holds_on(&read_cap, e_jan)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.document_bates_ranges(&no_read_cap, &doc.oid())
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.document_bates_ranges(&read_cap, &doc.oid())
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let diff_sel = crate::TrialBalanceSelection::Periods(vec!["FY2026-P01".into()]);
    assert_eq!(
        book.ledger_diff(&no_read_cap, &diff_sel, seq_after_jan, Some(head))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.ledger_diff(&read_cap, &diff_sel, seq_after_jan, Some(head))
            .unwrap()
            .unwrap()
            .to,
        head
    );
    assert_eq!(
        book.verify_sweep_index(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_sweep_index(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.read_run(&no_read_cap, VId(0x999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.read_run(&read_cap, VId(0x999))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.case(&no_read_cap, 1).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.case(&read_cap, 1).unwrap().unwrap().is_none());
    assert_eq!(
        book.cases(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.cases(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.case_manifest(&no_read_cap, 1)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.case_manifest(&read_cap, 1).unwrap().unwrap_err().code,
        fa_journal::refusal::code::CASE_UNKNOWN
    );
    assert_eq!(
        book.checkpoints(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.checkpoints(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.originally_reported(&no_read_cap, "FY2026-P01")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.originally_reported(&jan_only, "FY2026-P02")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.originally_reported(&jan_only, "FY2026-P01")
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::NOT_ORIGINALLY_REPORTED
    );
    assert_eq!(
        book.issued_to(&no_read_cap, "FY2026-P01", fa_journal::IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.issued_to(&jan_only, "FY2026-P02", fa_journal::IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.verify_schedules(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_schedules(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    let p01 = vec!["FY2026-P01".to_string()];
    let p02 = vec!["FY2026-P02".to_string()];
    assert_eq!(
        book.trial_balance_served(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance_served(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.trial_balance_served(&jan_only, &p01).unwrap().is_ok());
    assert_eq!(
        book.period_activity_served(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.period_activity_served(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.period_activity_served(&jan_only, &p01)
            .unwrap()
            .is_ok()
    );
    // register_principal_key refuses missing approve op before observing existing keys.
    let signing_key = fa_notary::SigningKey::from_seed(&[0x5e; 32]);
    assert_eq!(
        book.register_principal_key(
            no_read_cap.clone(),
            &signing_key,
            None,
            jan_10,
            b"zc5w-key-refused",
            "unauthorized key registration",
        )
        .unwrap()
        .unwrap_err()
        .exit,
        fa_journal::exit::SAFETY
    );

    // Wave 8 migrated Book reads & pre-observation admission checks:
    assert_eq!(
        book.admit_statement_issuance(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let close_cap = Capability::embedded(principal, &["close"]).unwrap();
    assert!(book.admit_statement_issuance(&close_cap).unwrap().is_ok());

    assert_eq!(
        book.plan_legal_hold_release(&read_cap, VId(0x999), principal, jan_10, b"rel-denied")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.events(&no_read_cap, None).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.events(&read_cap, None).unwrap().unwrap().is_empty());
    assert_eq!(
        book.migration_source_manifest(&no_read_cap, VId(0x999), None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.migration_source_manifest(&read_cap, VId(0x999), None)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.custody_chain(&no_read_cap, &doc.oid())
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.custody_chain(&read_cap, &doc.oid())
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    let feb_10 = DateDay::from_ymd(2026, 2, 10).unwrap();
    let jan_only_date = Capability::embedded(principal, &["read"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 1, 31).unwrap());
    assert_eq!(
        book.format_journal(&no_read_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.format_journal(&jan_only_date, feb_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.format_journal(&jan_only_date, jan_10, None)
            .unwrap()
            .is_ok()
    );
    let cert_p02 = book
        .certify_trial_balance(crate::TrialBalanceSelection::Periods(p02.clone()), None)
        .unwrap()
        .unwrap()
        .certificate;
    assert_eq!(
        book.replay_trial_balance(&no_read_cap, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.replay_trial_balance(&jan_only, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.replay_trial_balance(&read_cap, &cert_p02)
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        book.access_log(&no_read_cap, CommitSeq(0))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.access_log(&read_cap, CommitSeq(0)).unwrap().is_ok());
    assert_eq!(
        book.verify_fx_conversions(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_fx_conversions(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.verify_periods(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_periods(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.period_activity(&no_read_cap, &p01, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.period_activity(&jan_only, &p02, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.period_activity(&jan_only, &p01, None).unwrap().is_ok());

    // Wave 9 migrated Book reads & instant-certificate upper-tick frontier enforcement:
    assert_eq!(
        book.latest_tick(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.latest_tick(&jan_only).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    let prev_tick = book
        .latest_tick(&read_cap)
        .unwrap()
        .unwrap()
        .expect("earlier instant-coordinate test recorded a tick");
    assert_eq!(
        Some(prev_tick),
        book.latest_tick_with(&live_cx, &read_cap).unwrap().unwrap()
    );

    assert_eq!(
        book.certificate_status(&no_read_cap, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.certificate_status(&jan_only, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.certificate_status(&read_cap, &cert_p02)
            .unwrap()
            .is_ok()
    );

    let tb_before = book.head().unwrap();
    let pinned_tb_cap = read_cap.clone().known_at_most(CommitSeq(tb_before.0 - 1));
    assert_eq!(
        book.trial_balance(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance_at(&pinned_tb_cap, &p01, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.trial_balance_at(&pinned_tb_cap, &p01, Some(CommitSeq(tb_before.0 - 1)))
            .unwrap()
            .is_ok()
    );
    assert!(book.trial_balance(&jan_only, &p01).unwrap().is_ok());

    // Instant-certificate replay observes TimeEvidence ticks up to
    // `time_selection.resolution.frontier` (> `known_at`), so a token pinned
    // only to `known_at` must be refused before replaying the upper bracket.
    let base_ns = prev_tick.observed_utc_ns + 1_000;
    certificate_tick(&mut book, base_ns + 100, true);
    certificate_tick(&mut book, base_ns + 110, true);
    let instant_cert = book
        .certify_trial_balance_at_instant(crate::TrialBalanceSelection::AsOf(jan_10), base_ns + 105)
        .unwrap()
        .unwrap()
        .certificate;
    let instant_frontier = CommitSeq(
        instant_cert
            .time_selection
            .as_ref()
            .unwrap()
            .resolution
            .frontier,
    );
    assert!(
        instant_cert.known_at < instant_frontier,
        "instant certificate upper tick must sit beyond report known_at"
    );
    let pinned_to_known_at = read_cap.clone().known_at_most(instant_cert.known_at);
    assert_eq!(
        book.replay_trial_balance(&pinned_to_known_at, &instant_cert)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "replay_trial_balance must not observe upper-bracket TimeEvidence beyond known_at_pin"
    );
    let pinned_to_frontier = read_cap.clone().known_at_most(instant_frontier);
    assert!(
        book.replay_trial_balance(&pinned_to_frontier, &instant_cert)
            .unwrap()
            .is_ok()
    );

    // Wave 10 migrated Book::balance_as_of & kernel revocation pre-observation checks:
    assert_eq!(
        book.balance_as_of(&no_read_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let p01_periods_only = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();
    assert_eq!(
        book.balance_as_of(&p01_periods_only, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of spans from inception and must refuse periods-scoped capabilities"
    );
    assert_eq!(
        book.balance_as_of(&jan_only_date, feb_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of must refuse effective dates beyond the effective caveat"
    );
    assert_eq!(
        book.balance_as_of(&pinned_tb_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of at HEAD must refuse known_at-pinned capabilities"
    );
    assert!(
        book.balance_as_of(&jan_only_date, jan_10, None)
            .unwrap()
            .is_ok()
    );
    assert!(book.balance_as_of(&read_cap, feb_10, None).unwrap().is_ok());

    // Kernel revocation/expiry pre-observation checks (Wave 10):
    // A revoked or expired capability must fail with exit::SAFETY BEFORE
    // record_confirmation probes book.units (UNIT_UNREGISTERED exit 3), BEFORE
    // record_representation / record_manual_assertion unseal under book.seal_key
    // or disclose book.book_id, and before register_principal_key / transition_period.
    let issuer = Capability::embedded(
        VId(910),
        &["issue_capability", "produce", "approve", "close", "post"],
    )
    .unwrap();
    let holder = VId(911);
    let revocable = fa_policy::Capability::new(
        holder,
        fa_policy::Profile::Human,
        &[
            fa_policy::Op::Produce,
            fa_policy::Op::Approve,
            fa_policy::Op::Close,
            fa_policy::Op::Post,
        ],
        issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x91; 32]));
    book.issue_capability(
        issuer.clone(),
        revocable.clone(),
        jan_10,
        b"wave10-issue-revocable",
        "Wave 10 revocation pre-observation check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        issuer,
        revocable.commitment().unwrap(),
        jan_10,
        b"wave10-revoke-revocable",
        "Revoke Wave 10 capability",
    )
    .unwrap()
    .unwrap();
    let expired_produce = Capability::embedded(holder, &["produce"])
        .unwrap()
        .expiring_at(book.head().unwrap());
    let probe_doc = Oid([0x93; 32]);
    let signing_key = fa_notary::SigningKey::from_seed(&[0x92; 32]);
    let bogus_unit = Amount::new(fa_money::UnitId(999_999), 100);
    let conf_revoked = book
        .record_confirmation(&revocable, &probe_doc, VId(912), bogus_unit, jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conf_revoked.code, conf_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE book.units oracle"
    );
    let conf_expired = book
        .record_confirmation(&expired_produce, &probe_doc, VId(912), bogus_unit, jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conf_expired.code, conf_expired.exit),
        ("FA-REF-014", fa_journal::exit::SAFETY),
        "expired capability must fail BEFORE book.units oracle"
    );
    let rep_revoked = book
        .record_representation(&revocable, &probe_doc, &[], jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (rep_revoked.code, rep_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE checking claims/seal_key"
    );
    let wrong_book_proposal = EntryPayload {
        schema_minor: 0,
        book_id: Id128([0xde; 16]),
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: jan_10,
        document_date: None,
        description: book.seal_text("probe").unwrap(),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: None,
        base_totals: None,
        idempotency_key: b"wave10-manual-probe".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x94; 32]),
            intent_kind: 1,
        },
        principal_ref: holder,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let manual_revoked = book
        .record_manual_assertion(&revocable, &wrong_book_proposal, 9_999, "   ")
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (manual_revoked.code, manual_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE unsealing statement or disclosing book_id"
    );
    let key_revoked = book
        .register_principal_key(
            revocable.clone(),
            &signing_key,
            None,
            jan_10,
            b"wave10-revoked-key",
            "Revoked principal key registration",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (key_revoked.code, key_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY)
    );
    let period_revoked = book
        .transition_period(
            "FY2026-P01",
            PeriodTransition::SoftClose,
            holder,
            1,
            b"wave10-revoked-period",
            &revocable,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (period_revoked.code, period_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY)
    );

    // Wave 11 migrated Book reads & issue/revoke pre-observation revocation checks:
    // 1. verify_accumulator requires whole-book Read.
    for denied in [&no_read_cap, &jan_only, &p01_periods_only, &pinned_tb_cap] {
        assert_eq!(
            book.verify_accumulator(denied).unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
    }
    assert!(
        book.verify_accumulator(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );

    // 2. principal_keys admits whole-book Read or self-registration Approve.
    let holder_approve = Capability::embedded(holder, &["approve"]).unwrap();
    let other_approve = Capability::embedded(VId(919), &["approve"]).unwrap();
    assert_eq!(
        book.principal_keys(&no_read_cap, holder)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.principal_keys(&other_approve, holder)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.principal_keys(&revocable, holder)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-023"
    );
    assert!(book.principal_keys(&read_cap, holder).unwrap().is_ok());
    assert!(
        book.principal_keys(&holder_approve, holder)
            .unwrap()
            .is_ok()
    );

    // 3. assertion_holds admits whole-book Read or trunk Reconcile.
    let reconciler = Capability::embedded(holder, &["reconcile"]).unwrap();
    assert_eq!(
        book.assertion_holds(&no_read_cap, VId(999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.assertion_holds(&jan_only, VId(999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.assertion_holds(&read_cap, VId(999)).unwrap().is_ok());
    assert!(book.assertion_holds(&reconciler, VId(999)).unwrap().is_ok());

    // 4. production, engagement, engagements admit whole-book Read or trunk Produce.
    let producer_only = Capability::embedded(holder, &["produce"]).unwrap();
    for denied in [&no_read_cap, &jan_only, &p01_periods_only] {
        assert_eq!(
            book.production(denied, "M1").unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
        assert_eq!(
            book.engagement(denied, "E1").unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
        assert_eq!(
            book.engagements(denied).unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
    }
    assert_eq!(
        book.production(&revocable, "M1").unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert_eq!(
        book.engagement(&revocable, "E1").unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert_eq!(
        book.engagements(&revocable).unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert!(book.production(&read_cap, "M1").unwrap().is_ok());
    assert!(book.production(&producer_only, "M1").unwrap().is_ok());
    assert!(book.engagement(&read_cap, "E1").unwrap().is_ok());
    assert!(book.engagement(&producer_only, "E1").unwrap().is_ok());
    assert!(book.engagements(&read_cap).unwrap().is_ok());
    assert!(book.engagements(&producer_only).unwrap().is_ok());

    // 5. Revoked `issue_capability` token must refuse with FA-REF-023 BEFORE
    //    empty-idempotency-key or unbound-issued-capability STRUCTURE checks.
    let root_issuer = Capability::embedded(VId(920), &["issue_capability", "read"]).unwrap();
    let revocable_issuer = fa_policy::Capability::new(
        VId(921),
        fa_policy::Profile::Human,
        &[fa_policy::Op::IssueCapability, fa_policy::Op::Read],
        root_issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x95; 32]));
    book.issue_capability(
        root_issuer.clone(),
        revocable_issuer.clone(),
        jan_10,
        b"wave11-issue-revocable-issuer",
        "Issue revocable issuer for Wave 11 check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        root_issuer,
        revocable_issuer.commitment().unwrap(),
        jan_10,
        b"wave11-revoke-revocable-issuer",
        "Revoke issuer for Wave 11 check",
    )
    .unwrap()
    .unwrap();
    let revoke_err = book
        .revoke_capability(
            revocable_issuer.clone(),
            [0xaa; 32],
            jan_10,
            b"",
            "empty key must not shadow FA-REF-023",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (revoke_err.code, revoke_err.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked issuer must fail revoke_capability BEFORE empty-key STRUCTURE check"
    );
    let unbound_child = fa_policy::Capability::new(
        VId(922),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Read],
        VId(999),
    )
    .unwrap();
    let issue_err = book
        .issue_capability(
            revocable_issuer.clone(),
            unbound_child,
            jan_10,
            b"",
            "bad child must not shadow FA-REF-023",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (issue_err.code, issue_err.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked issuer must fail issue_capability BEFORE child STRUCTURE check"
    );

    // 6. Wave 12 capability ratchet: `Book::evaluate_register_equals` and
    //    `Book::assertion_holds` enforce Read or whole-book trunk Reconcile
    //    (refusing missing op, Agent, scoped Reconcile, and revoked tokens).
    let eval_cell = fa_registers::EntityCellKey {
        account: cash,
        unit_id: usd.0,
        period: "FY2026-P01".into(),
        entity: None,
    };
    let agent_reconcile = fa_policy::Capability::new(
        VId(923),
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Reconcile],
        principal,
    )
    .unwrap();
    let scoped_reconcile = Capability::embedded(principal, &["reconcile"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();
    let reconcile_only = Capability::embedded(principal, &["reconcile"]).unwrap();
    let reconcile_issuer =
        Capability::embedded(VId(924), &["issue_capability", "reconcile"]).unwrap();
    let revocable_reconcile = fa_policy::Capability::new(
        VId(925),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Reconcile],
        reconcile_issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x96; 32]));
    book.issue_capability(
        reconcile_issuer.clone(),
        revocable_reconcile.clone(),
        jan_10,
        b"wave12-issue-revocable-reconcile",
        "Issue revocable reconciler for Wave 12 check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        reconcile_issuer,
        revocable_reconcile.commitment().unwrap(),
        jan_10,
        b"wave12-revoke-revocable-reconcile",
        "Revoke reconciler for Wave 12 check",
    )
    .unwrap()
    .unwrap();
    for denied in [
        &no_read_cap,
        &p01_periods_only,
        &agent_reconcile,
        &scoped_reconcile,
    ] {
        assert_eq!(
            book.evaluate_register_equals(denied, &eval_cell, None)
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::SAFETY,
            "evaluate_register_equals must refuse unauthorized or scoped capability"
        );
        assert_eq!(
            book.assertion_holds(denied, VId(0xdead))
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::SAFETY,
            "assertion_holds must refuse unauthorized or scoped capability"
        );
    }
    for revoked_cap in [&revocable_issuer, &revocable_reconcile] {
        assert_eq!(
            book.evaluate_register_equals(revoked_cap, &eval_cell, None)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-023",
            "evaluate_register_equals must return FA-REF-023 for revoked Read or Reconcile"
        );
        assert_eq!(
            book.assertion_holds(revoked_cap, VId(0xdead))
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-023",
            "assertion_holds must return FA-REF-023 for revoked Read or Reconcile"
        );
    }
    let eval_by_read = book
        .evaluate_register_equals(&read_cap, &eval_cell, None)
        .unwrap()
        .unwrap();
    let eval_by_reconcile = book
        .evaluate_register_equals(&reconcile_only, &eval_cell, None)
        .unwrap()
        .unwrap();
    assert_eq!(eval_by_read, eval_by_reconcile);
    assert_eq!(eval_by_read.amount.mantissa, 10_000);

    // 7. Maintained-register fast path also observes caller Cx cancellation.
    let maintain = Capability::embedded(principal, &["read", "verify", "maintain"]).unwrap();
    book.advance_registers(principal, &maintain, "FY2026-P01")
        .unwrap()
        .unwrap();
    let maint_cx = rt.request_cx_with_budget(Budget::INFINITE);
    let maint_scope = book
        .read_scope_in(&maint_cx, principal, &read_cap)
        .unwrap()
        .unwrap();
    let (tb_served, served) = maint_scope
        .trial_balance_served(&["FY2026-P01".into()])
        .unwrap()
        .unwrap();
    assert!(matches!(served, fa_registers::Served::Maintained(_)));
    assert_eq!(
        tb_served
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );
    maint_cx.set_cancel_requested(true);
    assert!(
        matches!(
            maint_scope.trial_balance_at_coordinate(&Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx must abort maintained-register trial_balance_at_coordinate"
    );
}

#[test]
fn zset_bitemporal_projection_matches_full_snapshot_refold_and_scales_incrementally() {
    let book_id = Id128([0x88; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x88),
        BookSpec {
            book_id,
            name: "Z-set projection equivalence book".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: FiscalCalendar::monthly("zset-eq", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x88),
    )
    .unwrap();
    let usd = book.context().units.lookup("USD").unwrap();
    let principal = VId(880);
    let schema = Capability::embedded(
        principal,
        &["schema_change", "close", "read", "post", "witness"],
    )
    .unwrap();
    let post_cap = Capability::embedded(principal, &["post"]).unwrap();
    let jan_01 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let jan_15 = DateDay::from_ymd(2026, 1, 15).unwrap();
    let jan_20 = DateDay::from_ymd(2026, 1, 20).unwrap();
    let feb_15 = DateDay::from_ymd(2026, 2, 15).unwrap();
    let feb_20 = DateDay::from_ymd(2026, 2, 20).unwrap();

    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        jan_01,
        b"zset-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &schema)
        .unwrap()
        .unwrap();
    for p in ["FY2026-P01", "FY2026-P02"] {
        book.transition_period(
            p,
            fa_time::PeriodTransition::Open,
            principal,
            1,
            format!("open-{p}").as_bytes(),
            &schema,
        )
        .unwrap()
        .unwrap();
    }
    let doc = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"zset projection source".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let ev = doc.evidence_ref(1);

    // Record two real REA parties and a valid-time CONTROLS edge `[2026-01-15, 2026-02-15)`.
    let holdco = book
        .create_party(
            &fa_model::PartySpec {
                code: "HOLDCO".into(),
                kind: fa_model::PartyKind::RelatedEntity,
                name: book.seal_text("HoldCo LLC").unwrap(),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            principal,
            jan_01,
            b"zset-party-holdco",
            &schema,
        )
        .unwrap()
        .unwrap()
        .target_vid;
    let opco = book
        .create_party(
            &fa_model::PartySpec {
                code: "OPCO".into(),
                kind: fa_model::PartyKind::RelatedEntity,
                name: book.seal_text("OpCo Inc").unwrap(),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            principal,
            jan_01,
            b"zset-party-opco",
            &schema,
        )
        .unwrap()
        .unwrap()
        .target_vid;
    book.record_relationship(
        &fa_model::RelationshipSpec {
            from: holdco,
            to: opco,
            kind: fa_model::RelationshipKind::Controls,
            basis: "majority_voting_control".into(),
            valid_from: jan_15,
            valid_to: Some(feb_15),
        },
        principal,
        jan_15,
        b"zset-controls-edge",
        &schema,
    )
    .unwrap()
    .unwrap();

    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let post_batch = |book: &mut Book, start: u32, count: u32, day: DateDay| {
        for i in start..(start + count) {
            let amount = i128::from(i + 1) * 100;
            let legs = vec![
                LegPayload::simple(Side::Debit, cash, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, rev, Amount::new(usd, amount)),
            ];
            let proposal = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: Some(day),
                description: book.seal_text(&format!("zset sale {i}")).unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: format!("zset-sale-{i}").into_bytes(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x88; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: vec![ev],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            book.post(PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: post_cap.clone(),
            })
            .unwrap()
            .unwrap();
        }
    };

    // Batch 1: 40 entries in January (> 2 Fenwick chunks of size 16).
    post_batch(&mut book, 0, 40, jan_20);
    let seq_batch1 = book.head().unwrap();

    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let scoped_read_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();

    let mut index = fa_registers::BitemporalProjectionIndex::new(book_id);
    // Doctrine #8: period-scoped capability must be refused before observing whole-book projection.
    assert_eq!(
        book.advance_projection_index(&scoped_read_cap, &mut index, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let work1 = book
        .advance_projection_index(&read_cap, &mut index, None)
        .unwrap()
        .unwrap();
    assert_eq!(index.watermark(), seq_batch1);
    assert!(work1.delta_commits_ingested >= 40);

    // Exact bit-for-bit equivalence: incremental index == rebuild_from_db == full Snapshot::read refold.
    let slice1 = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch1), None, None)
        .unwrap()
        .unwrap();
    assert!(
        slice1.work.fenwick_blocks_read <= 4,
        "expected O(log N) Fenwick blocks, saw {}",
        slice1.work.fenwick_blocks_read
    );
    assert!(slice1.work.tail_deltas_read < fa_registers::FENWICK_CHUNK_SIZE as u64);

    // Historical CONTROLS edge semantics preserved: active on Jan 20, inactive on Feb 20.
    let (controls_jan, _) =
        Book::query_projection_controls(&index, Id128::TRUNK, seq_batch1, jan_20).unwrap();
    assert_eq!(controls_jan.len(), 1);
    assert_eq!(controls_jan[0].from, holdco);
    assert_eq!(controls_jan[0].to, opco);
    assert_eq!(controls_jan[0].rel_kind, fa_registers::REL_KIND_CONTROLS);

    let (controls_feb, _) =
        Book::query_projection_controls(&index, Id128::TRUNK, seq_batch1, feb_20).unwrap();
    assert!(controls_feb.is_empty());

    // Batch 2: 20 more entries in February; incremental advance ingests ONLY the 20 new commits!
    post_batch(&mut book, 40, 20, feb_20);
    let seq_batch2 = book.head().unwrap();
    let work2 = book
        .advance_projection_index(&read_cap, &mut index, None)
        .unwrap()
        .unwrap();
    assert_eq!(
        work2.delta_commits_ingested, 20,
        "incremental delta_since must ingest only the 20 new commits, not full history"
    );
    assert_eq!(work2.entries_decoded, 20);

    // Both historical seq_batch1 and current seq_batch2 match independent full Snapshot refolds,
    // including effective-date range filtering (February only).
    let slice_hist = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch1), None, None)
        .unwrap()
        .unwrap();
    assert_eq!(slice_hist.digest, slice1.digest);
    let slice_head = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch2), None, None)
        .unwrap()
        .unwrap();
    assert_ne!(slice_head.digest, slice1.digest);
    let slice_feb_only = book
        .verify_projection_index(
            &read_cap,
            &index,
            Some(seq_batch2),
            Some(feb_15),
            Some(feb_20),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        slice_feb_only.zset.weight_of(&fa_registers::ProjectionKey {
            book_id,
            branch_id: Id128::TRUNK,
            effective_date: feb_20,
            kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                account: cash,
                unit_id: usd.0,
            },
        }),
        20
    );

    // Deterministic rebuild equals incrementally maintained index byte-for-byte (FA-INV-04).
    let rebuilt = book
        .rebuild_projection_index(&read_cap, Some(seq_batch2))
        .unwrap()
        .unwrap();
    let rebuilt_slice = rebuilt
        .query_at(Id128::TRUNK, seq_batch2, None, None)
        .unwrap();
    assert_eq!(rebuilt_slice.digest, slice_head.digest);

    // Negative control: mutating the derived index is caught by verify_projection_index.
    let mut poisoned = fa_registers::BitemporalProjectionIndex::new(book_id);
    let mut fake_delta = fa_registers::ZSet::new();
    fake_delta
        .add_weight(
            fa_registers::ProjectionKey {
                book_id,
                branch_id: Id128::TRUNK,
                effective_date: jan_20,
                kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                    account: cash,
                    unit_id: usd.0,
                },
            },
            999,
        )
        .unwrap();
    poisoned
        .append_commit_delta(seq_batch2, 1, fake_delta)
        .unwrap();
    assert!(
        book.verify_projection_index(&read_cap, &poisoned, Some(seq_batch2), None, None)
            .is_err(),
        "poisoned derived Z-set projection must fail verification against full refold"
    );
}

#[test]
fn zset_bitemporal_projection_honors_migration_activation_abandonment_and_window_bounds() {
    use fa_journal::migration::kind;

    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();

    // 1. OpeningOnly: staged chunk is invisible until FINALIZE, stays invisible on ABANDON,
    // and historical known_at queries before FINALIZE remain invisible after FINALIZE (FA-INV-07).
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let cash = account_vid(body.book_id, "1000");
        let run = certificate_open_run(&mut book, evidence, &body);
        certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let seq_staged = book.head().unwrap();

        let mut inc_index = fa_registers::BitemporalProjectionIndex::new(body.book_id);
        book.advance_projection_index(&read_cap, &mut inc_index, None)
            .unwrap()
            .unwrap();
        let staged_slice = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_staged), None, None)
            .unwrap()
            .unwrap();
        let cash_key = fa_registers::ProjectionKey {
            book_id: body.book_id,
            branch_id: Id128::TRUNK,
            effective_date: body.opening_date,
            kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                account: cash,
                unit_id: usd.0,
            },
        };
        assert_eq!(
            staged_slice.zset.weight_of(&cash_key),
            0,
            "staged migration chunk must be invisible before finalization"
        );

        // Also start a rebuilt index at seq_staged so we prove rebuild -> advance continuity.
        let mut rebuilt_then_advanced = book
            .rebuild_projection_index(&read_cap, Some(seq_staged))
            .unwrap()
            .unwrap();

        // Future CommitSeq must be refused cleanly without mutating watermark.
        let future_seq = CommitSeq(seq_staged.0 + 999);
        assert!(
            book.advance_projection_index(&read_cap, &mut inc_index, Some(future_seq))
                .is_err(),
            "future CommitSeq must be refused"
        );
        assert_eq!(inc_index.watermark(), seq_staged);

        // Inverted effective-date window must yield an empty Z-set on both paths.
        let inverted = book
            .verify_projection_index(
                &read_cap,
                &inc_index,
                Some(seq_staged),
                Some(DateDay::from_ymd(2026, 2, 1).unwrap()),
                Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(inverted.zset.support_len(), 0);

        // Transition the migration run (FINALIZE or ABANDON) and advance both indexes.
        certificate_transition_run(&mut book, run, outcome);
        let seq_after = book.head().unwrap();
        book.advance_projection_index(&read_cap, &mut inc_index, None)
            .unwrap()
            .unwrap();
        book.advance_projection_index(&read_cap, &mut rebuilt_then_advanced, None)
            .unwrap()
            .unwrap();

        let after_inc = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_after), None, None)
            .unwrap()
            .unwrap();
        let after_rebuilt_adv = book
            .verify_projection_index(
                &read_cap,
                &rebuilt_then_advanced,
                Some(seq_after),
                None,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(after_inc.digest, after_rebuilt_adv.digest);

        // Fresh full rebuild at seq_after must match byte-for-byte.
        let fresh_rebuilt = book
            .rebuild_projection_index(&read_cap, Some(seq_after))
            .unwrap()
            .unwrap();
        let after_fresh = fresh_rebuilt
            .query_at(Id128::TRUNK, seq_after, None, None)
            .unwrap();
        assert_eq!(after_inc.digest, after_fresh.digest);

        let expected_weight = if outcome == kind::FINALIZE { 1 } else { 0 };
        assert_eq!(after_inc.zset.weight_of(&cash_key), expected_weight);

        // Historical query at seq_staged MUST remain invisible even after FINALIZE.
        let hist_before_finalize = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_staged), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(hist_before_finalize.zset.weight_of(&cash_key), 0);
    }

    // 2. Non-sole FullDetail (Ruling 3675 F3): pre-opening chunk stays invisible even after
    // FINALIZE while opening-day chunk becomes visible, matching Snapshot::read bit-for-bit.
    let (mut book, usd, evidence, body) = certificate_migration_fixture(true);
    let cash = account_vid(body.book_id, "1000");
    let pre_opening = DateDay::from_ymd(2025, 12, 15).unwrap();
    let run = certificate_open_run(&mut book, evidence, &body);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2025-P12", pre_opening);
    certificate_transition_run(&mut book, run, kind::FINALIZE);
    let seq_final = book.head().unwrap();

    let mut full_detail_index = fa_registers::BitemporalProjectionIndex::new(body.book_id);
    book.advance_projection_index(&read_cap, &mut full_detail_index, None)
        .unwrap()
        .unwrap();
    let verified = book
        .verify_projection_index(&read_cap, &full_detail_index, Some(seq_final), None, None)
        .unwrap()
        .unwrap();
    let pre_key = fa_registers::ProjectionKey {
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        effective_date: pre_opening,
        kind: fa_registers::ProjectionKind::AccountPostingIncidence {
            account: cash,
            unit_id: usd.0,
        },
    };
    let open_key = fa_registers::ProjectionKey {
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        effective_date: body.opening_date,
        kind: fa_registers::ProjectionKind::AccountPostingIncidence {
            account: cash,
            unit_id: usd.0,
        },
    };
    assert_eq!(
        verified.zset.weight_of(&pre_key),
        0,
        "pre-opening non-sole FullDetail chunk must remain excluded after FINALIZE"
    );
    assert_eq!(
        verified.zset.weight_of(&open_key),
        1,
        "opening-day FullDetail chunk must activate on FINALIZE"
    );
    let rebuilt_full = book
        .rebuild_projection_index(&read_cap, Some(seq_final))
        .unwrap()
        .unwrap();
    assert_eq!(
        rebuilt_full
            .query_at(Id128::TRUNK, seq_final, None, None)
            .unwrap()
            .digest,
        verified.digest
    );
}
