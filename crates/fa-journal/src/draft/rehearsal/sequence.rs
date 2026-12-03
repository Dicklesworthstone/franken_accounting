//! A sequence of whole drafts in one owned scratch database. The current
//! reader is admitted on the original source once; it is never looked up in
//! the older hypothetical database as though that were the authority frontier.

use super::*;
use crate::recurring::{
    RecurringCloseRehearsal, rehearse_recurring_close_into, stage_reviewed_close,
};
use fa_model::close_run::RecurringCloseSelection;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftSequenceRehearsalRequest {
    /// Execution order selected by the caller's bounded dependency graph.
    pub names: Vec<String>,
    pub known_at: CommitSeq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftRehearsalStep {
    /// Original control records at the scratch coordinate just before this
    /// step. Only `known_at` advances; source identities and bytes stay intact.
    pub source: DraftRehearsalSource,
    pub view: DraftView,
    pub batch: BatchPosted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftSequenceRehearsal {
    pub seq_map: SeqMap,
    pub steps: Vec<DraftRehearsalStep>,
}

/// The recurring input committed by the close graph, distinguished from the
/// moving census used by a standalone close forecast.
pub struct ReviewedRecurringTask<'a> {
    pub period: &'a str,
    pub task: VId,
    pub selection: &'a RecurringCloseSelection,
}

/// Pending monetary effects in one replay of a durable close graph.
pub struct CloseEffectsRehearsal {
    pub sequence: DraftSequenceRehearsal,
    pub recurring: Option<BatchPosted>,
}

/// The ordered recurring effects and draft publications on the same replay
/// of the original prefix. The recurring rehearsal carries their shared map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecurringDraftRehearsal {
    pub recurring: RecurringCloseRehearsal,
    pub drafts: Vec<DraftRehearsalStep>,
}

fn at_draft(index: usize, name: &str, refusal: Refusal) -> Refusal {
    Refusal {
        message: format!("draft sequence `{name}`: {}", refusal.message),
        ..refusal
    }
    .at("draft", name)
    .at("draft_index", index)
}

fn check_sequence(names: &[String]) -> Result<(), Refusal> {
    if names.len() > fa_model::limits::MAX_CLOSE_RUN_TASKS
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
    {
        return Err(usage(
            "a combined rehearsal requires a bounded sequence of distinct drafts",
            "select each open draft at most once in dependency order",
        ));
    }
    for name in names {
        check_name(name)?;
    }
    Ok(())
}

/// Rehearse a bounded sequence of distinct open drafts. Each uses its original
/// planner capabilities and approvals in one fresh atomic native publication,
/// observing all preceding hypothetical effects. A refusal drops the owned
/// target; the source is never partially promoted or changed.
pub async fn rehearse_drafts_into<V: Vfs + Clone>(
    source: &mut Database<V>,
    target: Database<MemVfs>,
    cx: &PurposeContexts,
    book: &BookContext,
    reviewer: &Capability,
    request: DraftSequenceRehearsalRequest,
) -> Outcome<(Database<MemVfs>, DraftSequenceRehearsal)> {
    let Some(first_name) = request.names.first() else {
        return Ok(Err(usage(
            "a combined rehearsal requires a bounded nonempty sequence of distinct drafts",
            "select each open draft at most once in dependency order",
        )));
    };
    if let Err(refusal) = check_sequence(&request.names) {
        return Ok(Err(refusal));
    }
    // This existing factory owns and checks the empty target, admits current
    // original-source reads, validates all first-draft history, replays exactly
    // one source prefix and runs the unchanged native atomic posting path.
    let (mut target, first) = match rehearse_draft_into(
        source,
        target,
        cx,
        book,
        reviewer,
        DraftRehearsalRequest {
            name: first_name.clone(),
            known_at: request.known_at,
        },
    )
    .await?
    {
        Ok(rehearsed) => rehearsed,
        Err(refusal) => return Ok(Err(at_draft(0, first_name, refusal))),
    };
    let mut sequence = DraftSequenceRehearsal {
        seq_map: first.seq_map,
        steps: vec![DraftRehearsalStep {
            source: first.source,
            view: first.view,
            batch: first.batch,
        }],
    };
    match apply_draft_sequence(source, &mut target, cx, book, &request, 1).await? {
        Ok(steps) => sequence.steps.extend(steps),
        Err(refusal) => return Ok(Err(refusal)),
    }
    Ok(Ok((target, sequence)))
}

/// Replay one recorded prefix, post the native occurrences due through the
/// close period, then apply the named drafts in order. Every draft observes
/// the recurring entries and all preceding draft effects. The source's
/// current reader authorizes the original prefix, and the retained planners
/// authorize their hypothetical effects under the native posting laws.
pub async fn rehearse_recurring_and_drafts_into<V: Vfs + Clone>(
    source: &mut Database<V>,
    target: Database<MemVfs>,
    cx: &PurposeContexts,
    book: &BookContext,
    reviewer: &Capability,
    period: &str,
    request: DraftSequenceRehearsalRequest,
) -> Outcome<(Database<MemVfs>, RecurringDraftRehearsal)> {
    if let Err(refusal) = check_sequence(&request.names) {
        return Ok(Err(refusal));
    }
    let (mut target, recurring) = match rehearse_recurring_close_into(
        source,
        target,
        cx,
        book,
        reviewer,
        period,
        request.known_at,
    )
    .await?
    {
        Ok(rehearsed) => rehearsed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let drafts = match apply_draft_sequence(source, &mut target, cx, book, &request, 0).await? {
        Ok(steps) => steps,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(Ok((target, RecurringDraftRehearsal { recurring, drafts })))
}

/// Replay a durable close graph's pending monetary effects. The recurring task
/// uses the same single outcome publication as live execution, without
/// claiming that a scratch reviewer has System or close execution authority.
pub async fn rehearse_close_effects_into<V: Vfs + Clone>(
    source: &mut Database<V>,
    mut target: Database<MemVfs>,
    cx: &PurposeContexts,
    book: &BookContext,
    reviewer: &Capability,
    request: DraftSequenceRehearsalRequest,
    recurring: Option<ReviewedRecurringTask<'_>>,
) -> Outcome<(Database<MemVfs>, CloseEffectsRehearsal)> {
    let Some(recurring) = recurring else {
        return Ok(
            rehearse_drafts_into(source, target, cx, book, reviewer, request)
                .await?
                .map(|(target, sequence)| {
                    (
                        target,
                        CloseEffectsRehearsal {
                            sequence,
                            recurring: None,
                        },
                    )
                }),
        );
    };
    let scope = match crate::policy::admit_reads(source, book, reviewer.holder(), reviewer)? {
        Ok(scope) => scope,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = scope.whole_book(request.known_at) {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = check_sequence(&request.names) {
        return Ok(Err(refusal));
    }
    if target.frontier()? != CommitSeq(0)
        || !crate::op_witness::vertices_at(&target, CommitSeq(0))?.is_empty()
    {
        return Ok(Err(usage(
            "a close rehearsal requires an empty memory database at sequence zero",
            "create a fresh open_memory database for this rehearsal",
        )));
    }
    let seq_map = match crate::scratch::replay_into_preserving_publications(
        source,
        &mut target,
        cx,
        book,
        request.known_at,
    )
    .await?
    {
        Ok(map) => map,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if target.frontier()? != request.known_at {
        return Err(corrupt(
            "close effects replay selected a different source prefix",
        ));
    }
    let mut staged =
        match stage_reviewed_close(&mut target, cx, book, recurring.period, recurring.selection)? {
            Ok(staged) => staged,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let outcome = match staged.stage_outcome(&mut target, cx, book, recurring.task)? {
        Ok(outcome) => outcome,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let entries = staged.entries.clone();
    let recorded_at = match staged.commit(&mut target, cx, None).await? {
        Ok(seq) => seq,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let steps = match apply_draft_sequence(source, &mut target, cx, book, &request, 0).await? {
        Ok(steps) => steps,
        Err(refusal) => return Ok(Err(refusal)),
    };
    Ok(Ok((
        target,
        CloseEffectsRehearsal {
            sequence: DraftSequenceRehearsal { seq_map, steps },
            recurring: Some(BatchPosted {
                outcome,
                entries,
                periods: Vec::new(),
                recorded_at,
                already_recorded: false,
            }),
        },
    )))
}

/// The callers own the replay and have already admitted the original
/// source. They return the target only if every ordered effect succeeds.
async fn apply_draft_sequence<V: Vfs + Clone>(
    source: &Database<V>,
    target: &mut Database<MemVfs>,
    cx: &PurposeContexts,
    book: &BookContext,
    request: &DraftSequenceRehearsalRequest,
    start: usize,
) -> Outcome<Vec<DraftRehearsalStep>> {
    let mut steps = Vec::with_capacity(request.names.len() - start);
    for (index, name) in request.names.iter().enumerate().skip(start) {
        // Original history is validated before looking at a copied draft. A
        // removed/restored source mirror cannot be hidden by scratch filtering.
        let original_request = DraftRehearsalRequest {
            name: name.clone(),
            known_at: request.known_at,
        };
        let (original_source, original_view) = match capture(source, cx, book, &original_request)? {
            Ok(captured) => captured,
            Err(refusal) => return Ok(Err(at_draft(index, name, refusal))),
        };
        let before = target.frontier()?;
        let current_request = DraftRehearsalRequest {
            name: name.clone(),
            known_at: before,
        };
        let (copied_source, copied_view) = match capture(target, cx, book, &current_request)? {
            Ok(captured) => captured,
            Err(refusal) => return Ok(Err(at_draft(index, name, refusal))),
        };
        let mut normalized_source = copied_source.clone();
        normalized_source.known_at = request.known_at;
        if normalized_source != original_source || copied_view != original_view {
            return Err(corrupt(
                "combined scratch draft differs from its complete original source",
            ));
        }
        let batch = match apply_reviewed_draft(target, cx, book, &copied_view, before).await? {
            Ok(batch) => batch,
            Err(refusal) => return Ok(Err(at_draft(index, name, refusal))),
        };
        steps.push(DraftRehearsalStep {
            source: copied_source,
            view: copied_view,
            batch,
        });
    }
    Ok(Ok(steps))
}
