#![cfg(test)]

use super::*;
use crate::async_book::BOOK_BLOB_STORE;
use crate::signed_approval::{ApproveWithKey, ApproveWithKeyAsync};
use asupersync::lab::{AutoAdvanceTermination, LabConfig, LabRuntime};
use asupersync::types::CancelKind;
use fa_journal::{AccountSpec, Capability, PostRequest, Posted, UnitPolicy};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, account_vid};
use fa_money::{Amount, Side};
use fa_registers::Fold;
use fa_time::{FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb::Database;
use fgdb_sim::vfs::{FaultKind, FaultPlan, FaultVfs, Trigger};

mod authority_reads;
mod certificates;
mod certificates_migration;
mod class_scoped_approval;
mod crash_matrix;
mod facade_governance;
mod lab_concurrency;
mod lab_holds_genesis;
mod lab_resident;
mod lifecycle_conformance;
mod replay_read_scope;
mod report_history;
mod rule_drafts;
mod sync_reads_and_zset;
mod trace_validation;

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
    crash_matrix::post_crash_matrix();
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

#[test]
fn a_register_advance_crashed_at_every_commit_point_is_old_or_new_after_reopen() {
    crash_matrix::register_advance_crash_matrix();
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
        crash_matrix::post_crash_matrix(),
        batch_crash_matrix(),
        crash_matrix::soft_close_crash_matrix(),
        crash_matrix::register_advance_crash_matrix(),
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

// Top-level test entrypoints pinned by registries/, scripts/, or --exact self-exec.

#[test]
fn prepared_post_and_close_preserve_witnesses_under_dpor_guided_exploration() {
    lab_concurrency::run_prepared_post_and_close_preserve_witnesses_under_dpor_guided_exploration();
}

#[test]
fn two_phase_holds_expire_exactly_once_under_lab_as_fa_art_lab_03() {
    lab_holds_genesis::run_two_phase_holds_expire_exactly_once_under_lab_as_fa_art_lab_03();
}

#[test]
fn genesis_slice_is_green_under_lab_and_live_as_fa_art_lab_04() {
    lab_holds_genesis::run_genesis_slice_is_green_under_lab_and_live_as_fa_art_lab_04();
}

#[test]
fn directory_book_accepts_a_relative_host_path_without_changing_cwd() {
    authority_reads::run_directory_book_accepts_a_relative_host_path_without_changing_cwd();
}

#[test]
fn instant_certificates_keep_their_original_frontier_and_tick_brackets() {
    certificates::run_instant_certificates_keep_their_original_frontier_and_tick_brackets();
}

#[test]
fn replay_takes_the_retained_raw_text_closure_and_names_an_unavailable_one() {
    certificates_migration::run_replay_takes_the_retained_raw_text_closure_and_names_an_unavailable_one();
}

#[test]
fn explain_balance_resolves_the_account_at_the_requested_sequence() {
    facade_governance::run_explain_balance_resolves_the_account_at_the_requested_sequence();
}

#[test]
fn a_bank_statement_through_the_facade_reads_redacted_until_privileged() {
    facade_governance::run_a_bank_statement_through_the_facade_reads_redacted_until_privileged();
}
