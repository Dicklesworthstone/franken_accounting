//! Complete native counterfactual operations on the shared CLI/MCP surface.
//!
//! Request construction uses the scenario's isolated history. The facade then
//! rehearses the complete ordered batch before retaining one Plan control.

use super::{
    Args, Ctx, Fail, Json, PostBatch, PostIntent, batch_member_fail, batch_plan,
    build_post_request_with_prior, emit_scenario_batch, usage,
};

const FIX: &str = "fa batch --scenario <name> --intent <batch.json> --json; the document is {\"idempotency_key\":\"...\",\"intents\":[<entry intent>, ...]}";

/// Source authority is admitted before the isolated history is built. A
/// delegation issued after the fork cannot authenticate against that older
/// history, so parser-only derivations use the same embedded rehearsal
/// posture as native scenario replay. Preserve the operator's SoD identity;
/// the original capability still authorizes and is retained with every member.
pub(super) fn preparation_capability(
    capability: &fa_policy::Capability,
) -> Result<fa_policy::Capability, Fail> {
    let profile = match capability.profile() {
        fa_policy::Profile::Agent => fa_policy::Profile::Human,
        profile => profile,
    };
    let ops: Vec<_> = capability.ops().iter().copied().collect();
    fa_policy::Capability::new(capability.holder(), profile, &ops, capability.holder())
        .and_then(|prepared| {
            if profile == fa_policy::Profile::Human {
                prepared.with_operator_kind(capability.operator_kind())
            } else {
                Ok(prepared)
            }
        })
        .map_err(|error| Fail::Internal(format!("scenario preparation capability: {error}")))
}

/// Source construction uses only the admitted owner's isolated scenario.
pub(super) fn source_book(
    book: &mut fa::Book,
    capability: &fa_policy::Capability,
    name: &str,
) -> Result<fa::ScenarioBook, Fail> {
    if let Some(view) = book.scenario(capability, name)??
        && view.body.owner != capability.holder()
    {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::NotHolder {
                holder: view.body.owner,
                principal: capability.holder(),
            },
        )));
    }
    // This also supplies the normal unknown-scenario refusal. A discarded
    // scenario still materializes its immutable history for complete retries;
    // the batch writer independently refuses any new append to it.
    Ok(book.materialize_scenario(capability, name)??)
}

/// A failure to derive an entry from `scenario`'s replay. What trunk gained
/// after the fork (a rate document, say) is not in that replay, so a fix that
/// adds it to trunk helps only a later fork, and the refusal says so.
pub(super) fn at_the_fork(scenario: &fa::ScenarioBook, failure: Fail) -> Fail {
    match failure {
        Fail::Refusal(refusal) => Fail::Refusal(scenario.refused_at_fork(refusal)),
        Fail::RefusalDetail(boxed) => {
            let (refusal, detail) = *boxed;
            Fail::RefusalDetail(Box::new((scenario.refused_at_fork(refusal), detail)))
        }
        other => other,
    }
}

/// Reusing a retained request's seal is lawful only after comparing every
/// semantic proposal field and approval. This keeps dependent EntryRefs and
/// source-derived carrying bases stable on exact retries; changed requests
/// keep their new bytes and are judged by the ordinary scenario writer.
pub(super) fn preserve_retained_member(
    book: &fa::Book,
    requested: PostIntent,
    retained: Option<&PostIntent>,
) -> Result<PostIntent, Fail> {
    let Some(retained) = retained else {
        return Ok(requested);
    };
    if retained.approvals() != requested.approvals() {
        return Ok(requested);
    }
    let old = retained.proposal();
    let new = requested.proposal();
    let same = match (
        old.semantic_digest(&book.context().seal_key),
        new.semantic_digest(&book.context().seal_key),
    ) {
        (Ok(old), Ok(new)) => old == new,
        _ => old
            .proposal_digest()
            .and_then(|old| new.proposal_digest().map(|new| old == new))
            .map_err(|error| Fail::Internal(format!("scenario retry proposal digest: {error}")))?,
    };
    Ok(if same { retained.clone() } else { requested })
}

pub(super) fn run(ctx: &mut Ctx<'_>, args: &Args, name: &str, doc: &Json) -> Result<(), Fail> {
    if !args.flag_all("--draft").is_empty()
        || args.switch("--dry-run")
        || !args.flag_all("--plan-out").is_empty()
        || args.switch("--review-only")
    {
        return Err(usage(
            "a scenario batch retains its complete rehearsal; draft, dry-run and review-only modes cannot be combined with it",
            FIX,
        ));
    }
    for flag in [
        "--balancing",
        "--timeout-ns",
        "--reverse-on",
        "--prior-period-error",
        "--evidence",
        "--relates-to",
        "--event",
        "--approval",
        "--review",
        "--digest",
        "--review-out",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!("a scenario batch takes no outer {flag}; nothing was retained"),
                "put each entry's native fields in its member intent; use the dedicated scenario command for a source-derived review",
            ));
        }
    }
    if name.is_empty()
        || name.trim() != name
        || name.len() > fa_journal::scenario::MAX_SCENARIO_NAME_BYTES
        || name.chars().any(char::is_control)
        || args.flag_all("--scenario").len() > 1
        || args
            .flag("--scenario")
            .is_some_and(|selected| selected != name)
    {
        return Err(usage("select exactly one valid scenario name", FIX));
    }
    let Json::Obj(fields) = doc else {
        return Err(usage("a scenario batch must be an object", FIX));
    };
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| !matches!(field.as_str(), "idempotency_key" | "intents"))
    {
        return Err(usage(
            format!("scenario batch: unknown field `{field}`"),
            FIX,
        ));
    }
    let Some(Json::Str(key)) = doc.get("idempotency_key") else {
        return Err(usage(
            "a scenario batch needs a string idempotency_key",
            FIX,
        ));
    };
    if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(usage(
            "the scenario batch key must contain 1..=max_idempotency_key_bytes bytes",
            FIX,
        ));
    }
    let Some(Json::Arr(members)) = doc.get("intents") else {
        return Err(usage("scenario batch intents must be an array", FIX));
    };
    if members.is_empty() || members.len() > fa_model::limits::MAX_BATCH_ENTRIES {
        return Err(usage(
            "a scenario batch contains 1..=max_batch_entries complete native entry intents",
            FIX,
        ));
    }
    for (index, member) in members.iter().enumerate() {
        if !matches!(member, Json::Obj(_)) {
            return Err(batch_member_fail(
                index,
                usage(
                    "a scenario batch member must be an entry-intent object",
                    FIX,
                ),
            ));
        }
        if crate::disposal::is_batch_review(member) {
            return Err(batch_member_fail(
                index,
                usage(
                    "a generic scenario batch does not accept inline lot-disposal reviews",
                    "use native, reviewed external-subledger or retained-rate FX entry intents here; use fa invoice --scenario for inventory sales or the dedicated scenario builder for other source-bound effects",
                ),
            ));
        }
    }

    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_read(&capability, who, book.context().book_id)
            .and_then(|()| {
                fa_policy::require(&capability, fa_policy::Op::Post, "running a scenario batch")
            })
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        book.admit_scenario_plan(&capability)??;
        Ok(())
    })?;
    let source_bound = members
        .iter()
        .any(|member| member.get("fx").is_some() || member.get("external_subledger").is_some());
    let (mut scenario, retained) = if source_bound {
        book.materialize_scenario_batch_source(&capability, name, key.as_bytes(), &[])??
    } else {
        (source_book(&mut book, &capability, name)?, Vec::new())
    };
    let preparation_capability = preparation_capability(&capability)?;
    let mut earlier = batch_plan::PriorEntries::new();
    let mut intents = Vec::with_capacity(members.len());
    for (index, member) in members.iter().enumerate() {
        if source_bound && index > 0 {
            // A source-derived member sees every preceding effect: carrying
            // relief for FX applications and consumed source identities for
            // external feeds. Post those candidates in the native protected
            // scratch factory, always at the original operation's retry basis.
            scenario = book
                .materialize_scenario_batch_source(&capability, name, key.as_bytes(), &intents)??
                .0;
        }
        let built = build_post_request_with_prior(
            out,
            &mut scenario.book,
            args,
            None,
            member,
            who,
            preparation_capability.clone(),
            &earlier,
            None,
        )
        .map_err(|failure| batch_member_fail(index, at_the_fork(&scenario, failure)))?;
        let intent =
            PostIntent::new(built.request.proposal, built.request.approvals).map_err(|error| {
                batch_member_fail(
                    index,
                    usage(format!("invalid scenario intent: {error}"), FIX),
                )
            })?;
        let intent = preserve_retained_member(&book, intent, retained.get(index))
            .map_err(|failure| batch_member_fail(index, failure))?;
        // target_entry first selects the scratch book's immutable entry. A
        // retry's fresh seal salts therefore cannot change an EntryRef to an
        // already retained member. Otherwise only an earlier incoming member
        // is available; forward references and duplicate identities refuse.
        batch_plan::remember(&mut earlier, &intent)
            .map_err(|failure| batch_member_fail(index, failure))?;
        intents.push(intent);
    }
    let batch = PostBatch::new(key.as_bytes().to_vec(), intents)
        .map_err(|error| usage(format!("invalid scenario batch: {error}"), FIX))?;
    let run = book.run_batch_in_scenario(capability, name, batch.clone())??;
    emit_scenario_batch(out, &book, name, &batch, &run)
}
