//! `fa event`, `fa search`, `fa verify search`, and `fa verify retention`
//! (plan §8.5, §9; beads fa-qip, fa-7uhr).

use fa::{Book, BookError};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::document;

use super::{
    Args, Ctx, Fail, Json, admit_whole_book_read, hex, known_at_flag, known_at_read_flag, obj,
    reject_future_whole_book_prefix, render_amount, s, unhandled, usage,
};

/// The codes of the legal entities among `ev`'s participants, ascending: the
/// companies the event happened to.
fn event_entities<'a>(ev: &fa_journal::EventRow, rea: &'a fa_journal::ReaSnapshot) -> Vec<&'a str> {
    let mut codes: Vec<&str> = ev
        .spec
        .participants
        .iter()
        .filter_map(|vid| rea.legal_entities.get(vid))
        .map(|entity| entity.code.as_str())
        .collect();
    codes.sort_unstable();
    codes
}

pub(super) fn event_summary_json(ev: &fa_journal::EventRow, rea: &fa_journal::ReaSnapshot) -> Json {
    obj(vec![
        ("vid", s(format!("{:032x}", ev.vid.0))),
        ("code", s(&ev.spec.code)),
        ("kind", s(ev.spec.kind.name())),
        ("occurred_on", s(ev.spec.occurred_on.render())),
        (
            "entities",
            Json::Arr(event_entities(ev, rea).into_iter().map(s).collect()),
        ),
        ("event_digest", s(hex(&ev.event_digest))),
        ("recorded_at", Json::Int(i128::from(ev.created_at.0))),
    ])
}

/// The recorded event `target` names in `rea`: its 32-hex vid (optionally
/// `EV:`-prefixed) or its code.
pub(crate) fn find_event<'a>(
    rea: &'a fa_journal::ReaSnapshot,
    book_id: fa_model::Id128,
    target: &str,
) -> Option<&'a fa_journal::EventRow> {
    let stripped = target.strip_prefix("EV:").unwrap_or(target);
    if stripped.len() == 32
        && stripped.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(raw) = u128::from_str_radix(stripped, 16)
    {
        rea.events
            .get(&VId(raw))
            .or_else(|| rea.events.values().find(|e| e.spec.code == target))
    } else {
        let derived = fa_model::event_vid(book_id, stripped);
        rea.events
            .get(&derived)
            .or_else(|| rea.events.values().find(|e| e.spec.code == stripped))
    }
}

fn event_detail_json(
    ev: &fa_journal::EventRow,
    rea: &fa_journal::ReaSnapshot,
    book: &Book,
) -> Result<Json, Fail> {
    let seal_key = &book.context().seal_key;
    let units = &book.context().units;
    let description = ev
        .spec
        .description
        .open(seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
        .unwrap_or_default();
    let participants: Vec<Json> = ev
        .spec
        .participants
        .iter()
        .map(|p| s(format!("{:032x}", p.0)))
        .collect();
    let mut resources = Vec::with_capacity(ev.spec.resources.len());
    for r in &ev.spec.resources {
        resources.push(obj(vec![
            ("label", s(&r.label)),
            (
                "instrument",
                r.instrument
                    .map_or(Json::Null, |inst| s(format!("{:032x}", inst.0))),
            ),
            ("amount", s(render_amount(r.amount, units)?)),
        ]));
    }
    let evidence: Vec<Json> = ev
        .spec
        .evidence
        .iter()
        .map(|e| {
            obj(vec![
                ("document_oid", s(hex(&e.document_oid.0))),
                ("doc_commit", s(hex(&e.doc_commit))),
                ("role", Json::Int(i128::from(e.role))),
            ])
        })
        .collect();
    let external_ids: Vec<Json> = ev
        .spec
        .external_ids
        .iter()
        .map(|ext| {
            let id_str = ext
                .id
                .open(seal_key, fa_model::limits::MAX_EXTERNAL_ID_BYTES)
                .unwrap_or_default();
            obj(vec![("system", s(&ext.system)), ("id", s(id_str))])
        })
        .collect();
    Ok(obj(vec![
        ("vid", s(format!("{:032x}", ev.vid.0))),
        ("code", s(&ev.spec.code)),
        ("kind", s(ev.spec.kind.name())),
        ("occurred_on", s(ev.spec.occurred_on.render())),
        ("description", s(description)),
        (
            "entities",
            Json::Arr(event_entities(ev, rea).into_iter().map(s).collect()),
        ),
        ("participants", Json::Arr(participants)),
        ("resources", Json::Arr(resources)),
        ("evidence", Json::Arr(evidence)),
        ("external_ids", Json::Arr(external_ids)),
        ("event_digest", s(hex(&ev.event_digest))),
        ("recorded_at", Json::Int(i128::from(ev.created_at.0))),
    ]))
}

fn gather_search_records(
    book: &mut Book,
    who: VId,
    capability: &Capability,
    known_at: Option<CommitSeq>,
    wants: impl Fn(fa::SearchRecordKind) -> bool,
) -> Result<Vec<fa::SearchIndexableRecord>, Fail> {
    let mut records = Vec::new();
    // Documents are read through this capability. One it sees only
    // redacted, may not read, or that is erased contributes nothing; one
    // that fails its own proof is drift and fails the search (exit 8).
    if wants(fa::SearchRecordKind::Document) {
        for summary in book.documents(capability, known_at)?? {
            let document = match book.read_document_for(capability, &summary.oid)? {
                Ok(fa_journal::DocumentRead::Full(document)) => document,
                Err(refusal) if refusal.exit == fa_journal::exit::VERIFICATION => {
                    return Err(Fail::Refusal(refusal));
                }
                Ok(fa_journal::DocumentRead::Redacted(_)) | Err(_) => continue,
            };
            if let Some(text) = fa::document_search_text(&document) {
                records.push(fa::SearchIndexableRecord {
                    id: fa::SearchRecordId::Document(summary.oid),
                    recorded_at: summary.recorded_at.0,
                    subject_ref: None,
                    text,
                });
            }
        }
    }
    // Findings are the certified replays of every run recorded at the
    // frontier, never a graph cache: a run that does not replay fails the
    // search. Each finding is searched by its procedure and narrative.
    if wants(fa::SearchRecordKind::Finding) {
        let mut request = fa::findings::lookup::FindingRunPageRequest {
            known_at,
            after: None,
            limit: fa::findings::lookup::MAX_FINDING_RUN_PAGE,
        };
        loop {
            let page = book.finding_runs(who, capability, &request)??;
            for run in &page.runs {
                let recorded =
                    book.read_findings_with_history(who, capability, &run.certificate_digest)??;
                for (vid, finding) in recorded.finding_ids.iter().zip(&recorded.report.findings) {
                    records.push(fa::SearchIndexableRecord {
                        id: fa::SearchRecordId::Finding(*vid),
                        recorded_at: recorded.recorded_at.0,
                        subject_ref: None,
                        text: format!("{}\n{}", finding.procedure, finding.narrative),
                    });
                }
            }
            let Some(next) = page.next_cursor else {
                break;
            };
            request.after = Some(next);
        }
    }
    Ok(records)
}

pub(super) fn verify_search(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa verify search [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir> --json";
    if args.positional.len() != 2
        || args.flag("--period").is_some()
        || args.flag("--fiscal-year").is_some()
    {
        return Err(usage(
            "verify search rebuilds and checks the full-text index at one recorded prefix and takes no period filter",
            EXAMPLE,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let mut resolved_known_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Verify],
            "verifying the full-text search index",
        )?;
        let (known_at, _) = known_at_flag(args, book, &ctx.out, &capability)?;
        if let Some(seq) = known_at
            && let super::RecordedSeqCheck::BeyondHead(head) =
                super::check_recorded_seq_not_future(book, &capability, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    } else {
        ctx.out.at_book(&book)?;
    }
    let records = gather_search_records(&mut book, who, &capability, known_at, |_| true)?;
    let v = book.verify_search(&capability, known_at, &records)??;
    ctx.out.at_prefix(&book, v.known_at);
    ctx.out.event(
        "search_verified",
        vec![
            ("known_at", Json::Int(i128::from(v.known_at.0))),
            ("entries", Json::Int(v.entries as i128)),
            ("documents", Json::Int(v.documents as i128)),
            ("findings", Json::Int(v.findings as i128)),
            ("records", Json::Int(v.records as i128)),
            ("corpus_hash", s(hex(&v.corpus_hash))),
            ("index_digest", s(hex(&v.index_digest))),
        ],
        &format!(
            "search index verified from journal at {}: {} records ({} entries, {} documents, {} findings), manifest {}",
            v.known_at.0,
            v.records,
            v.entries,
            v.documents,
            v.findings,
            hex(&v.index_digest),
        ),
    );
    Ok(())
}

pub(super) fn verify_retention(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa verify retention --book <dir> --json";
    if args.positional.len() != 2
        || args.flag("--period").is_some()
        || args.flag("--fiscal-year").is_some()
    {
        return Err(usage(
            "verify retention checks all active retention policies at current head and takes no period filter",
            EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "verify"])?;
    let book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_read(
            book,
            &capability,
            &[fa_policy::Op::Verify],
            "verifying retention policies",
        )
    })?;
    let ev_policy = fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map_err(|e| Fail::Internal(format!("the embedded evidence policy: {e}")))?;
    let verified = book.verify_retention_policies(&capability)??;
    let policies_json: Vec<Json> = verified
        .active_policies
        .iter()
        .map(|a| document::retention_policy_row_json(a, &ev_policy))
        .collect();
    if verified.is_green() {
        ctx.out.at_book(&book)?;
        ctx.out.event(
            "retention_verified",
            vec![
                ("policies_checked", Json::Int(policies_json.len() as i128)),
                ("policies", Json::Arr(policies_json)),
            ],
            &format!(
                "retention policies verified: {} active policy(ies) green",
                verified.active_policies.len()
            ),
        );
        Ok(())
    } else {
        Err(Fail::Verification {
            message: format!(
                "retention policy verification found {} drift(s): {}",
                verified.drifts.len(),
                verified.drifts.join("; ")
            ),
            detail: obj(vec![
                ("policies", Json::Arr(policies_json)),
                (
                    "drifts",
                    Json::Arr(verified.drifts.iter().map(s).collect()),
                ),
            ]),
            cite: Some(
                "plan §8.5 (retention floors are registered Policy objects bound to verified authority documents)"
                    .into(),
            ),
            fix: Some(
                "retain this finding: inspect the cited PolicyControl entry, policy vertex and authority document"
                    .into(),
            ),
        })
    }
}

/// `fa search <query> [--kind entry|document|finding|all]` (plan §9, fa-qip):
/// rank the entries whose description or memos match the query, the
/// documents whose text does, and the findings whose procedure or narrative
/// does, from one BM25 index rebuilt from the journal at the selected
/// frontier for this query alone and never stored. It reads every entry,
/// document and recorded finding run, so it is admitted as a whole-book read.
/// Text the book's key does not open (erased, or sealed under a subject's
/// key) is never indexed, and a document is indexed only when this
/// capability reads it whole: its own UTF-8 text, or a derived document's
/// extracted text.
pub(super) fn search_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa search \"office rent\" [--kind entry|document|finding|all] [--as-known-at HEAD|<seq>] [--limit 20] --book <dir> --json";
    let query = match args.positional.as_slice() {
        [_, query] => query.as_str(),
        _ => {
            return Err(usage(
                "fa search takes exactly one query (quote a phrase)",
                EXAMPLE,
            ));
        }
    };
    if query.trim().is_empty() || query.len() > 1024 {
        return Err(usage("a search query is 1..=1024 bytes of text", EXAMPLE));
    }
    if args.flag_all("--limit").len() > 1 {
        return Err(usage("--limit may be supplied only once", EXAMPLE));
    }
    let limit = match args.flag("--limit") {
        None => 20,
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=200).contains(n))
            .ok_or_else(|| usage(format!("--limit `{raw}` is not 1..=200"), EXAMPLE))?,
    };
    let kind = match args.flag("--kind").unwrap_or("all") {
        "all" => None,
        "entry" => Some(fa::SearchRecordKind::Entry),
        "document" => Some(fa::SearchRecordKind::Document),
        "finding" => Some(fa::SearchRecordKind::Finding),
        other => {
            return Err(usage(
                format!("--kind `{other}` is not entry, document, finding or all"),
                EXAMPLE,
            ));
        }
    };
    let wants = |wanted: fa::SearchRecordKind| kind.is_none_or(|only| only == wanted);
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut resolved_known_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        admit_whole_book_read(book, &capability, &[], "searching the journal")?;
        let (known_at, _) = known_at_flag(args, book, &ctx.out, &capability)?;
        if let Some(seq) = known_at
            && let super::RecordedSeqCheck::BeyondHead(head) =
                super::check_recorded_seq_not_future(book, &capability, seq)?
        {
            let msg = match head {
                Some(head) => format!("known-at sequence {} is beyond book head {}", seq.0, head.0),
                None => format!("known-at sequence {} is beyond book head", seq.0),
            };
            return Err(Fail::Book(BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(msg),
            )));
        }
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    } else {
        ctx.out.at_book(&book)?;
    }
    let records = gather_search_records(&mut book, who, &capability, known_at, wants)?;
    let results = book.search(&capability, query, known_at, &records, kind)??;
    ctx.out.at_prefix(&book, results.known_at);
    let shown = &results.hits[..results.hits.len().min(limit)];
    let hits: Vec<Json> = shown
        .iter()
        .map(|hit| {
            obj(vec![
                ("kind", s(hit.kind.as_str())),
                ("id", s(hit.id.canonical_hex())),
                ("recorded_at", Json::Int(i128::from(hit.recorded_at))),
                ("score_micro", Json::Int(i128::from(hit.score_micro))),
                (
                    "matched_terms",
                    Json::Arr(hit.matched_terms.iter().map(s).collect()),
                ),
                ("snippet", s(&hit.snippet)),
            ])
        })
        .collect();
    let human = if shown.is_empty() {
        format!(
            "nothing matches `{query}` at {} ({} entries, documents and findings carry searchable text)",
            results.known_at.0, results.records
        )
    } else {
        shown
            .iter()
            .map(|hit| format!("{}  {}", hit.id.canonical_hex(), hit.snippet))
            .collect::<Vec<_>>()
            .join("\n")
    };
    ctx.out.event(
        "search_results",
        vec![
            ("query", s(query)),
            ("known_at", Json::Int(i128::from(results.known_at.0))),
            ("records", Json::Int(results.records as i128)),
            ("index_digest", s(hex(&results.index_digest))),
            ("total", Json::Int(results.hits.len() as i128)),
            ("hits", Json::Arr(hits)),
        ],
        &human,
    );
    Ok(())
}

pub(super) fn event_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let who = ctx.principal(args);
    match args.positional.get(1).map(String::as_str) {
        Some("record") => {
            if let Some(extra) = args.positional.get(2) {
                return Err(usage(
                    format!("unexpected positional `{extra}` for `fa event record`"),
                    "fa event record --code EV-1001 --kind sale --occurred-on 2026-03-15 --evidence <oid>... --book <dir> --json",
                ));
            }
            for flag in [
                "--code",
                "--kind",
                "--occurred-on",
                "--description",
                "--entity",
                "--effective",
                "--key",
            ] {
                if args.flag_all(flag).len() > 1 {
                    return Err(usage(
                        format!("{flag} may be supplied at most once"),
                        "fa event record --code EV-1001 --kind sale --occurred-on 2026-03-15 --evidence <oid>...",
                    ));
                }
            }
            let code = args
                .require("--code", "<CODE>, for example EV-1001")?
                .to_string();
            let kind_str = args.require(
                "--kind",
                "sale|purchase|receipt|payment|shipment|return|accrual|depreciation",
            )?;
            let kind = fa_model::EventKind::from_name(kind_str).ok_or_else(|| {
                usage(
                    format!("unknown event kind `{kind_str}`"),
                    "--kind sale|purchase|receipt|payment|shipment|return|accrual|depreciation",
                )
            })?;
            let occurred_raw = args.require("--occurred-on", "YYYY-MM-DD")?;
            let occurred_on = DateDay::parse(occurred_raw).map_err(|e| {
                usage(
                    format!("--occurred-on `{occurred_raw}`: {e:?}"),
                    "--occurred-on YYYY-MM-DD",
                )
            })?;
            let effective_date = match args.flag("--effective") {
                Some(raw) => DateDay::parse(raw).map_err(|e| {
                    usage(
                        format!("--effective `{raw}`: {e:?}"),
                        "--effective YYYY-MM-DD",
                    )
                })?,
                None => occurred_on,
            };
            let capability = ctx.capability(args, &["post"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                fa_policy::require(&capability, fa_policy::Op::Post, "recording an REA event")
                    .and_then(|()| fa_policy::admit_direct_write(&capability))
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.admit_current(&capability)??;
                Ok(())
            })?;
            let book_id = book.context().book_id;
            let mut participants = Vec::new();
            for raw_p in args.flag_all("--participant") {
                let stripped = raw_p.strip_prefix("P:").unwrap_or(raw_p);
                let p_vid = if stripped.len() == 32
                    && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                    && let Ok(val) = u128::from_str_radix(stripped, 16)
                {
                    VId(val)
                } else {
                    fa_model::party_vid(book_id, stripped)
                };
                if !participants.contains(&p_vid) {
                    participants.push(p_vid);
                }
            }
            if let Some(entity) = args.flag("--entity") {
                let company = book.event_company(who, &capability, entity)??;
                if !participants.contains(&company) {
                    participants.push(company);
                }
            }
            participants.sort_unstable_by_key(|v| v.0);
            let mut resources = Vec::new();
            for raw_r in args.flag_all("--resource") {
                let parts: Vec<&str> = raw_r.split(':').collect();
                let (label_str, amount_str, inst_opt) = match parts.as_slice() {
                    [lbl, amt] => (*lbl, *amt, None),
                    [lbl, amt, inst] => (*lbl, *amt, Some(*inst)),
                    _ => {
                        return Err(usage(
                            format!(
                                "--resource `{raw_r}` must be `<label>:<amount>[:<instrument>]`"
                            ),
                            "--resource cash:100.00\\ USD or --resource inventory:10.00\\ USD:INST-1",
                        ));
                    }
                };
                if label_str.is_empty() || label_str.len() > 64 {
                    return Err(usage(
                        format!("--resource label `{label_str}` must be 1..=64 bytes"),
                        "--resource revenue:100.00\\ USD",
                    ));
                }
                let amount = fa_journal::parse_amount_on(
                    &book.context().units,
                    book.unit_cutovers(),
                    amount_str,
                    effective_date,
                )
                .map_err(|e| {
                    usage(
                        format!("--resource `{raw_r}` amount `{amount_str}`: {e}"),
                        "--resource cash:100.00\\ USD",
                    )
                })?;
                let instrument = inst_opt.map(|inst_s| {
                    let stripped = inst_s.strip_prefix("I:").unwrap_or(inst_s);
                    if stripped.len() == 32
                        && stripped.bytes().all(|b| b.is_ascii_hexdigit())
                        && let Ok(val) = u128::from_str_radix(stripped, 16)
                    {
                        VId(val)
                    } else {
                        fa_model::instrument_vid(book_id, stripped)
                    }
                });
                resources.push(fa_model::EventResource {
                    label: label_str.to_string(),
                    amount,
                    instrument,
                });
            }
            resources.sort_by(|a, b| {
                a.label.cmp(&b.label).then_with(|| {
                    a.instrument
                        .map_or(0, |v| v.0)
                        .cmp(&b.instrument.map_or(0, |v| v.0))
                })
            });
            let mut external_ids = Vec::new();
            for raw_ext in args.flag_all("--external-id") {
                let (sys, ext_id) = raw_ext.split_once(':').ok_or_else(|| {
                    usage(
                        format!("--external-id `{raw_ext}` must be `<system>:<id>`"),
                        "--external-id stripe:ch_12345",
                    )
                })?;
                if sys.is_empty() || ext_id.is_empty() {
                    return Err(usage(
                        format!("--external-id `{raw_ext}` system and id must be non-empty"),
                        "--external-id stripe:ch_12345",
                    ));
                }
                external_ids.push(fa_model::ExternalId {
                    system: sys.to_string(),
                    id: book.seal_text(ext_id)?,
                });
            }
            external_ids.sort_by(|a, b| {
                a.system
                    .cmp(&b.system)
                    .then_with(|| a.id.field_digest().cmp(&b.id.field_digest()))
            });
            let evidence = document::parse_evidence(&Json::Null, args, &mut book)?;
            let description_str = args.flag("--description").unwrap_or("");
            let description = book.seal_text(description_str)?;
            let key_str = args
                .flag("--key")
                .map(str::to_string)
                .unwrap_or_else(|| format!("event:{code}"));
            let spec = fa_model::EventSpec {
                code: code.clone(),
                kind,
                occurred_on,
                description,
                participants,
                resources,
                evidence,
                external_ids,
            };
            let event_digest = spec
                .event_digest()
                .map_err(|e| usage(format!("invalid event spec: {e}"), "fa event record --help"))?;
            let recorded =
                book.record_event(&spec, who, effective_date, key_str.as_bytes(), &capability)??;
            ctx.out.at_book(&book)?;
            let vid_hex = format!("{:032x}", recorded.target_vid.0);
            let ctrl_hex = format!("{:032x}", recorded.control_entry.0);
            let dig_hex = hex(&event_digest);
            ctx.out.event(
                "event_recorded",
                vec![
                    ("event_vid", s(&vid_hex)),
                    ("code", s(&code)),
                    ("kind", s(kind.name())),
                    ("occurred_on", s(occurred_on.render())),
                    ("event_digest", s(&dig_hex)),
                    ("control_entry", s(&ctrl_hex)),
                    ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
                    ("already_recorded", Json::Bool(recorded.already_recorded)),
                ],
                &format!(
                    "{} event `{code}` ({vid_hex}, kind {}) occurred on {}, recorded at {}",
                    if recorded.already_recorded {
                        "already recorded"
                    } else {
                        "recorded"
                    },
                    kind.name(),
                    occurred_on.render(),
                    recorded.recorded_at.0
                ),
            );
            Ok(())
        }
        Some("show") => {
            let target = args
                .positional
                .get(2)
                .map(String::as_str)
                .or_else(|| args.flag("--code"))
                .ok_or_else(|| {
                    usage(
                        "`fa event show` needs an event code or 32-hex vid",
                        "fa event show EV-1001 --book <dir> --json",
                    )
                })?;
            if let Some(extra) = args.positional.get(3) {
                return Err(usage(
                    format!("unexpected positional `{extra}`"),
                    "fa event show <code|vid> [--as-known-at HEAD|<seq>] --book <dir>",
                ));
            }
            let capability = ctx.capability(args, &["read"])?;
            let mut admitted_seq = None;
            let book = ctx.books.open_admitted_unstamped(args, |book| {
                let scope = book.read_scope(who, &capability)??;
                let (known_at, _) = known_at_read_flag(args, book, &ctx.out, &capability)?;
                let seq = scope.admit_whole_book(known_at)??;
                reject_future_whole_book_prefix(book, &capability, known_at)?;
                admitted_seq = Some(seq);
                Ok(())
            })?;
            let seq = admitted_seq
                .ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
            let rea = book.rea_snapshot(&capability, Some(seq))??;
            ctx.out.at_prefix(&book, rea.known_at);
            let ev_row = find_event(&rea, book.context().book_id, target).ok_or_else(|| {
                usage(
                    format!("no event `{target}` in this book at {}", rea.known_at.0),
                    "fa event list --book <dir> --json",
                )
            })?;
            let detail = event_detail_json(ev_row, &rea, &book)?;
            ctx.out.event(
                "event_shown",
                vec![("detail", detail)],
                &format!(
                    "event `{}` ({:032x}) · kind {} · occurred on {} · recorded at {}",
                    ev_row.spec.code,
                    ev_row.vid.0,
                    ev_row.spec.kind.name(),
                    ev_row.spec.occurred_on.render(),
                    ev_row.created_at.0
                ),
            );
            Ok(())
        }
        Some("list") => {
            if let Some(extra) = args.positional.get(2) {
                return Err(usage(
                    format!("unexpected positional `{extra}`"),
                    "fa event list [--as-known-at HEAD|<seq>] --book <dir>",
                ));
            }
            let capability = ctx.capability(args, &["read"])?;
            let mut admitted_seq = None;
            let book = ctx.books.open_admitted_unstamped(args, |book| {
                let scope = book.read_scope(who, &capability)??;
                let (known_at, _) = known_at_read_flag(args, book, &ctx.out, &capability)?;
                let seq = scope.admit_whole_book(known_at)??;
                reject_future_whole_book_prefix(book, &capability, known_at)?;
                admitted_seq = Some(seq);
                Ok(())
            })?;
            let seq = admitted_seq
                .ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
            let rea = book.rea_snapshot(&capability, Some(seq))??;
            ctx.out.at_prefix(&book, rea.known_at);
            let mut rows: Vec<&fa_journal::EventRow> = rea.events.values().collect();
            rows.sort_by(|a, b| {
                a.spec
                    .occurred_on
                    .cmp(&b.spec.occurred_on)
                    .then_with(|| a.spec.code.cmp(&b.spec.code))
                    .then_with(|| a.vid.cmp(&b.vid))
            });
            let items: Vec<Json> = rows.iter().map(|r| event_summary_json(r, &rea)).collect();
            let human = if rows.is_empty() {
                format!("0 events at {}", rea.known_at.0)
            } else {
                rows.iter()
                    .map(|r| {
                        format!(
                            "{:<16} {:<14} {}  {:032x}  @{}",
                            r.spec.code,
                            r.spec.kind.name(),
                            r.spec.occurred_on.render(),
                            r.vid.0,
                            r.created_at.0
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            ctx.out.event(
                "events_listed",
                vec![
                    ("known_at", Json::Int(i128::from(rea.known_at.0))),
                    ("count", Json::Int(items.len() as i128)),
                    ("events", Json::Arr(items)),
                ],
                &human,
            );
            Ok(())
        }
        other => Err(unhandled("event", other)),
    }
}
