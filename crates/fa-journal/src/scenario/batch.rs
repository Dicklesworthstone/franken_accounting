//! Ordered scenario additions retained in one immutable Plan record.
//! The envelope is the atomic publication and retry boundary; replay exposes
//! its members in their encoded order, never in hash-derived identity order.

use super::*;

const BATCH_VERSION: u16 = 2;

pub(super) struct DecodedPlanRecord {
    pub(super) kind: Kind,
    pub(super) discriminator: Vec<u8>,
    pub(super) members: Vec<(PostIntent, Capability)>,
}

fn batch_bytes(key: &[u8], members: &[Vec<u8>]) -> Result<Vec<u8>, KernelError> {
    let mut w = Writer::new();
    w.u16(BATCH_VERSION).bytes(key).list(members, |w, bytes| {
        w.bytes(bytes);
    });
    Ok(w.finish()?)
}

/// V1 remains one intent. V2 binds a nonempty ordered PostBatch as complete
/// V1 frames, including one identical planner capability for every member.
pub(super) fn decode_plan_record(bytes: &[u8]) -> Result<DecodedPlanRecord, KernelError> {
    if bytes.get(..2) != Some(BATCH_VERSION.to_le_bytes().as_slice()) {
        let member = decode_intent(bytes)?;
        if intent_bytes(&member.0, &member.1)? != bytes {
            return Err(KernelError::Corrupt("noncanonical scenario intent".into()));
        }
        return Ok(DecodedPlanRecord {
            kind: Kind::Plan,
            discriminator: member.0.proposal().idempotency_key.clone(),
            members: vec![member],
        });
    }
    if bytes.len() > fa_model::limits::MAX_EXTENSION_BYTES {
        return Err(KernelError::Corrupt(
            "oversized scenario batch extension".into(),
        ));
    }
    let mut r = Reader::new(bytes);
    r.u16("scenario_batch.version").map_err(decode)?;
    let key = r
        .bytes(
            fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES,
            "scenario_batch.key",
        )
        .map_err(decode)?
        .to_vec();
    let encoded = r
        .list(
            fa_model::limits::MAX_BATCH_ENTRIES,
            "scenario_batch.members",
            |r| {
                Ok(r.bytes(
                    fa_model::limits::MAX_EXTENSION_BYTES,
                    "scenario_batch.member",
                )?
                .to_vec())
            },
        )
        .map_err(decode)?;
    r.finish().map_err(decode)?;
    let mut members = Vec::with_capacity(encoded.len());
    for bytes in &encoded {
        // Nested groups are not members: decode_intent admits V1 only.
        let member = decode_intent(bytes)?;
        if intent_bytes(&member.0, &member.1)? != *bytes {
            return Err(KernelError::Corrupt(
                "noncanonical scenario batch member".into(),
            ));
        }
        members.push(member);
    }
    let batch = PostBatch::new(
        key.clone(),
        members.iter().map(|member| member.0.clone()).collect(),
    )
    .map_err(intent_error)?;
    let first = &members[0].1;
    if members.iter().any(|member| &member.1 != first)
        || first.holder() != batch.principal()
        || batch_bytes(&key, &encoded)? != bytes
    {
        return Err(KernelError::Corrupt(
            "scenario batch does not bind one canonical ordered request and planner".into(),
        ));
    }
    Ok(DecodedPlanRecord {
        kind: Kind::PlanBatch,
        discriminator: key,
        members,
    })
}

fn same_member(
    book: &BookContext,
    retained: &PlannedIntent,
    requested: &PostIntent,
    capability: &Capability,
) -> Result<bool, KernelError> {
    if retained.capability != *capability || retained.intent.approvals() != requested.approvals() {
        return Ok(false);
    }
    Ok(
        match (
            retained.intent.proposal().semantic_digest(&book.seal_key),
            requested.proposal().semantic_digest(&book.seal_key),
        ) {
            (Ok(old), Ok(new)) => old == new,
            _ => {
                retained.intent.proposal().proposal_digest()?
                    == requested.proposal().proposal_digest()?
            }
        },
    )
}

fn check_batch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    batch: &PostBatch,
    capability: &Capability,
) -> Outcome<Checked> {
    for (index, intent) in batch.members().iter().enumerate() {
        if let Err(refusal) = check_plan_authority(db, book, name, intent, capability)? {
            return Ok(Err(refusal.at("member", index)));
        }
        if !crate::batch::batchable(intent.proposal().class) {
            return Ok(Err(usage(
                "a scenario batch accepts ordinary batchable PostEntry intents",
                "use the dedicated case workflow for Closing, Revision or Restatement",
            )
            .at("member", index)));
        }
    }
    let Some(view) = read_scenario(db, book, name)? else {
        return Ok(Err(unknown(name)));
    };
    if view.body.owner != capability.holder() {
        return Ok(Err(denial(&Denial::NotHolder {
            holder: view.body.owner,
            principal: capability.holder(),
        })));
    }
    let evid = entry_vid(
        book.book_id,
        &view.body.owner.0.to_le_bytes(),
        &record_key(Kind::PlanBatch, view.vid, batch.idempotency_key()),
    );
    let retained: Vec<_> = view
        .intents
        .iter()
        .filter(|member| member.record == evid)
        .collect();
    if !retained.is_empty() {
        let mut same = retained.len() == batch.members().len();
        for (old, new) in retained.iter().zip(batch.members()) {
            same &= same_member(book, old, new, capability)?;
        }
        if !same {
            let row = db.vertex(evid)?.ok_or_else(|| {
                KernelError::Corrupt("a scenario batch's original record vanished".into())
            })?;
            return Ok(Err(conflict_with(&row)));
        }
        return Ok(Ok(Checked::Recorded(ScenarioRecorded {
            scenario: view.vid,
            control_entry: evid,
            recorded_at: retained[0].recorded_at,
            already_recorded: true,
        })));
    }
    if view.state != ScenarioState::Open {
        return Ok(Err(not_open(&view.body, view.state)));
    }
    if let Some(row) = db.vertex(evid)? {
        return Ok(Err(conflict_with(&row)));
    }
    if view
        .intents
        .len()
        .checked_add(batch.members().len())
        .is_none_or(|length| length > fa_model::limits::MAX_BATCH_ENTRIES)
    {
        return Ok(Err(usage(
            "the complete scenario would exceed max_batch_entries; nothing was appended",
            "fork another scenario for this complete counterfactual operation",
        )));
    }
    if view
        .intents
        .iter()
        .any(|member| member.intent.proposal().class == EntryClass::CLOSING)
    {
        return Ok(Err(crate::closing::case_scope_refusal()));
    }
    for (index, intent) in batch.members().iter().enumerate() {
        let proposal = intent.proposal();
        if let Some(prior) = view
            .intents
            .iter()
            .find(|member| member.intent.proposal().idempotency_key == proposal.idempotency_key)
        {
            let row = db.vertex(prior.record)?.ok_or_else(|| {
                KernelError::Corrupt("a scenario member's original record vanished".into())
            })?;
            return Ok(Err(conflict_with(&row).at("member", index)));
        }
        if view
            .body
            .from
            .is_some_and(|from| proposal.effective_date < from)
        {
            return Ok(Err(Refusal::new(
                code::SCENARIO_BEFORE_START,
                exit::REFUSAL,
                "a batch member precedes the scenario's counterfactual start",
                CITE,
                "date every member on or after the scenario's from date",
            )
            .at("member", index)));
        }
        if let Err(refusal) = check_lot_scope(&view, intent, view.intents.len() + index + 1)? {
            return Ok(Err(refusal.at("member", index)));
        }
    }
    Ok(Ok(Checked::Admitted(view)))
}

/// Admit every member's current authority before reading the scenario.
/// An exact complete retry returns its original control without replaying.
pub fn admit_scenario_batch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    batch: &PostBatch,
    capability: &Capability,
) -> Outcome<Option<ScenarioRecorded>> {
    Ok(
        check_batch(db, book, name, batch, capability)?.map(|checked| match checked {
            Checked::Recorded(recorded) => Some(recorded),
            Checked::Admitted(_) => None,
        }),
    )
}

/// Append a complete, previously rehearsed batch in one ScenarioControl.
/// As for plan_into_scenario, the facade is responsible for scratch rehearsal;
/// this writer rechecks authority, ownership, keys, scope and membership.
pub async fn plan_batch_into_scenario<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    name: &str,
    batch: PostBatch,
    req: ScenarioRequest,
) -> Outcome<ScenarioRecorded> {
    let view = match check_batch(db, book, name, &batch, &req.capability)? {
        Err(refusal) => return Ok(Err(refusal)),
        Ok(Checked::Recorded(recorded)) => return Ok(Ok(recorded)),
        Ok(Checked::Admitted(view)) => view,
    };
    let members = batch
        .members()
        .iter()
        .map(|intent| intent_bytes(intent, &req.capability))
        .collect::<Result<Vec<_>, _>>()?;
    let extension = batch_bytes(batch.idempotency_key(), &members)?;
    if extension.len() > fa_model::limits::MAX_EXTENSION_BYTES {
        return Ok(Err(usage(
            "the atomic scenario batch exceeds max_extension_bytes; nothing was appended",
            "reduce the complete operation's retained input size; do not split dependent members",
        )));
    }
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::PlanBatch,
        view.body.owner,
        batch.idempotency_key(),
        &req,
        Vec::new(),
        vec![(fa_model::entry::SCENARIO_INTENT_EXTENSION, extension)],
    )?;
    if proposal.validate().is_err() {
        return Ok(Err(usage(
            "the complete batch is not a valid ScenarioControl entry",
            "reduce the complete operation's retained input size",
        )));
    }
    append_plan_record(db, ctx, book, name, &view, proposal, &req.capability).await
}
