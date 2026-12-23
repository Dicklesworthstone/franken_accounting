//! The document an entry enters, as a command names it (bead fa-r8zg.38).
//!
//! An intent's `document` object says which invoice, bill, receipt, payment
//! or credit note the entry is, so the kernel can refuse the same document
//! twice whoever enters it, on whatever route. `fa invoice`, `fa bill`,
//! `fa receipt` and `fa payment` write the object from `--number`, and every
//! route that builds an entry from an intent reads it here: `fa post`,
//! batches, drafts, scenarios and MCP.

use fa::{Book, DocumentStanding};
use fa_journal::refusal::Refusal;
use fa_journal::{BatchPosted, Posted};
use fa_model::document_claim::{MAX_DOCUMENT_FIELD_BYTES, MAX_DOCUMENT_REASON_BYTES, is_blank};
use fa_model::{
    DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction, Entry, EntryClass,
    EntryPayload, EntryRef, Erasable, SealKey,
};
use fa_policy::Capability;
use fgdb_types::VId;

use super::{
    Args, Fail, Json, Out, Verb, batch_plan, obj, parse_vid, s, untrusted_text_json, usage,
};

const FIX: &str = "\"document\": {\"kind\": \"bill\", \"number\": \"B-77\", \"party\": \"<party code>\"}, optionally with \"entity\", and \"in_addition_to\": \"<entry vid>\" or \"after_reversal\": \"<reversal vid>\"";
const FIELDS: [&str; 7] = [
    "kind",
    "number",
    "no_number",
    "party",
    "entity",
    "in_addition_to",
    "after_reversal",
];

/// The two flags that name a place, and their fields in the object.
const PLACES: [(&str, &str); 2] = [
    ("--in-addition-to", "in_addition_to"),
    ("--after-reversal", "after_reversal"),
];

/// The place flag of this command, if any: at most one, once, with an entry.
pub(crate) fn place_flag(args: &Args) -> Result<Option<(&'static str, VId)>, Fail> {
    let mut named = None;
    for (flag, field) in PLACES {
        let values = args.flag_all(flag);
        if values.is_empty() {
            continue;
        }
        if values.len() > 1 || named.is_some() {
            return Err(usage(
                "a document takes one place: --in-addition-to or --after-reversal, once",
                "--in-addition-to <entry> enters it beside that entry; --after-reversal <reversal> enters it again after that reversal",
            ));
        }
        named = Some((field, parse_vid(values[0], flag)?));
    }
    Ok(named)
}

/// The entry that a request records for the place it names, and that its
/// default key is made from: the reversal, or the first entry of the place
/// that the document is entered beside. Neither ever changes, while the entry
/// a person names may be that place's latest correction; so naming either one
/// asks for the same place, and a late retry finds its own entry. An entry
/// that only a draft or a scenario holds is taken as it is named.
fn place_entry(
    book: &mut Book,
    capability: &Capability,
    field: &str,
    named: VId,
) -> Result<VId, Fail> {
    if field == "after_reversal" || capability.branch().is_some() {
        return Ok(named);
    }
    Ok(book
        .document_place_start(capability, named)??
        .unwrap_or(named))
}

/// The place that `field` and the entry named in it ask for. Its reference
/// carries the entry's own digest, so it is read under the caller's posting
/// authority.
fn place(
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    field: &str,
    vid: VId,
) -> Result<DocumentPlaceAction, Fail> {
    let vid = place_entry(book, capability, field, vid)?;
    let Some(entry) = batch_plan::target_entry(book, capability, earlier, vid)? else {
        return Err(usage(
            format!("{field}: no entry {:032x} in this book", vid.0),
            "name an entry of the same document, or the reversal of one: entering the document without a place says which entry it met",
        ));
    };
    let named = entry.entry_ref(vid);
    Ok(if field == "after_reversal" {
        DocumentPlaceAction::AfterReversal { reversal: named }
    } else {
        DocumentPlaceAction::InAdditionTo { target: named }
    })
}

/// The place this command's flag names, from the entries on record.
pub(crate) fn recorded_place(
    book: &mut Book,
    capability: &Capability,
    args: &Args,
) -> Result<Option<DocumentPlaceAction>, Fail> {
    let Some((field, vid)) = place_flag(args)? else {
        return Ok(None);
    };
    let earlier = batch_plan::PriorEntries::new();
    Ok(Some(place(book, capability, &earlier, field, vid)?))
}

/// The key of a request whose flag names a place, from `base`, the key the
/// same command has without the flag: naming a place makes another request
/// ([`place_entry`]). A key the caller chose is kept. For a scenario the key
/// has the entry as it is named: it is needed before the scenario's own
/// entries can be looked at.
pub(super) fn request_key(
    book: &mut Book,
    capability: &Capability,
    args: &Args,
    base: &str,
) -> Result<String, Fail> {
    let Some((field, vid)) = place_flag(args)?.filter(|_| args.flag("--key").is_none()) else {
        return Ok(base.to_string());
    };
    let entry = if args.flag("--scenario").is_some() {
        vid
    } else {
        place_entry(book, capability, field, vid)?
    };
    Ok(super::hex(&fa_model::placed_document_key(
        base.as_bytes(),
        field,
        entry,
    )))
}

/// The `document` object of a typed command: its kind, its number or why it
/// has none, whose it is, and the place its flags name.
pub(crate) fn object(
    args: &Args,
    kind: DocumentKind,
    party: &str,
    entity: Option<&str>,
) -> Result<Option<Json>, Fail> {
    let mut fields = vec![("kind", s(kind.name())), ("party", s(party))];
    match (args.flag("--number"), args.flag("--no-number")) {
        (Some(number), None) => fields.push(("number", s(number))),
        (None, Some(reason)) => fields.push(("no_number", s(reason))),
        (None, None) if place_flag(args)?.is_some() => {
            return Err(usage(
                "--in-addition-to and --after-reversal name a place of a numbered document",
                "add --number <the document's number>",
            ));
        }
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => {
            return Err(usage(
                "--number gives the document's number and --no-number says why it has none",
                "keep one of the two",
            ));
        }
    }
    if let Some(entity) = entity {
        fields.push(("entity", s(entity)));
    }
    if let Some((field, vid)) = place_flag(args)? {
        fields.push((field, s(format!("{:032x}", vid.0))));
    }
    Ok(Some(obj(fields)))
}

/// What `entry` records of its document: the event's `entry_document` object
/// (null when it records none) and the lines a person reads. Numbers and
/// reasons are what someone typed, so they are marked as untrusted text. A
/// reason `key` does not open is null, like a description.
pub(super) fn shown(
    entry: &EntryPayload,
    vid: &str,
    key: &SealKey,
) -> Result<(Json, Vec<String>), Fail> {
    let Some(claim) = entry
        .document_claim()
        .map_err(|error| Fail::Internal(format!("stored document: {error}")))?
    else {
        return Ok((Json::Null, Vec::new()));
    };
    let typed = |value: Option<&String>| untrusted_text_json(value.cloned(), format!("E:{vid}"));
    let opened = |reason: &Erasable<String>| reason.open(key, MAX_DOCUMENT_REASON_BYTES).ok();
    let hex_vid = |vid: Option<VId>| vid.map_or(Json::Null, |vid| s(format!("{:032x}", vid.0)));
    let (mut kind, mut entity, mut party, mut event) = (None, None, None, None);
    let (mut number, mut no_number) = (None, None);
    match &claim.identity {
        DocumentIdentity::Numbered {
            kind: k,
            legal_entity,
            party: p,
            raw_number,
        } => {
            (kind, entity, party) = (Some(*k), legal_entity.as_ref(), *p);
            number = Some(raw_number);
        }
        DocumentIdentity::Unnumbered {
            kind: k,
            legal_entity,
            party: p,
            reason,
        } => {
            (kind, entity, party) = (Some(*k), legal_entity.as_ref(), *p);
            no_number = opened(reason);
        }
        DocumentIdentity::RuleDerivation { event: e, .. } => event = Some(*e),
        DocumentIdentity::Undeclared => {}
    }
    let (place, named) = match claim.action {
        DocumentPlaceAction::Plain => (None, None),
        DocumentPlaceAction::InAdditionTo { target } => (Some("in_addition_to"), Some(target.vid)),
        DocumentPlaceAction::AfterReversal { reversal } => {
            (Some("after_reversal"), Some(reversal.vid))
        }
        DocumentPlaceAction::KeepPlace { replaced } => (Some("replaces"), Some(replaced.vid)),
        DocumentPlaceAction::UndoReversal { reversal } => {
            (Some("undoes_reversal"), Some(reversal.vid))
        }
    };
    let mut lines = Vec::new();
    if claim.identity != DocumentIdentity::Undeclared {
        let mut line = format!("document: {}", claim.identity.label());
        if let Some(reason) = &no_number {
            line.push_str(&format!(" ({reason})"));
        }
        if let (Some(place), Some(named)) = (place, named) {
            line.push_str(&format!(", {} {:032x}", place.replace('_', " "), named.0));
        }
        lines.push(line);
    }
    let allowed = claim.duplicate_reason.as_ref().and_then(opened);
    if claim.duplicate_reason.is_some() {
        let reason = allowed.as_deref().unwrap_or("(the reason is sealed)");
        lines.push(format!("possible duplicate allowed: {reason}"));
    }
    let object = obj(vec![
        ("kind", kind.map_or(Json::Null, |kind| s(kind.name()))),
        ("number", typed(number)),
        ("no_number", typed(no_number.as_ref())),
        ("entity", entity.map_or(Json::Null, s)),
        ("party", hex_vid(party)),
        ("event", hex_vid(event)),
        ("place", place.map_or(Json::Null, s)),
        ("place_entry", hex_vid(named)),
        ("duplicate_reason", typed(allowed.as_ref())),
    ]);
    Ok((object, lines))
}

/// `capability`, with the read an embedded owner always has. A token keeps
/// exactly what it was given.
fn reading(out: &Out, capability: &Capability) -> Result<Capability, Fail> {
    if out.is_bound() || capability.holds(fa_policy::Op::Read) {
        return Ok(capability.clone());
    }
    let mut ops: Vec<&str> = capability.ops().iter().map(|op| op.name()).collect();
    ops.push(fa_policy::Op::Read.name());
    Capability::embedded(capability.holder(), &ops)
        .map_err(|e| Fail::Internal(format!("the embedded read capability: {e}")))
}

/// The refusal of a dry run that went without the read its commit does not
/// need ([`crate::fx::request_ops`]). When a document may be the reason, the
/// same plan is asked for once more with that read, only for its refusal: it
/// says which entry holds the document.
pub(crate) fn explained<T>(
    out: &Out,
    capability: &Capability,
    refusal: Refusal,
    again: impl FnOnce(&Capability) -> fa::Outcome<T>,
) -> Fail {
    if refusal.code == fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
        && !capability.holds(fa_policy::Op::Read)
        && let Ok(reader) = reading(out, capability)
        && reader.holds(fa_policy::Op::Read)
        && let Ok(Err(told)) = again(&reader)
    {
        return told.into();
    }
    refusal.into()
}

/// The refusal that offers `--after-reversal`, as `verb` can follow it. The
/// kernel offers the flag to be added to the refused command, and agents run
/// what they are offered. An intent and a plan do not take it, a derivation
/// of all rules names no place, and a key that the caller chose may be that of
/// the earlier entry: those are told in words what to do instead.
pub(crate) fn offered_to(verb: &Verb, args: &Args, refusal: Refusal) -> Refusal {
    let [flag, reversal] = refusal.rerun_args() else {
        return refusal;
    };
    if flag != "--after-reversal" {
        return refusal;
    }
    let fix = if verb.name == "rule" && args.flag("--rule").is_none() {
        format!(
            "derive that rule by itself, with --rule <ir_digest> --after-reversal {reversal}; `fa rule list` shows its ir_digest"
        )
    } else if !verb.flags.contains(flag) || args.flag("--key").is_some() {
        format!(
            "enter it again under a new key and name the reversal: --after-reversal {reversal}, or \"after_reversal\": \"{reversal}\" in the `document` of its intent"
        )
    } else {
        return refusal;
    };
    let mut refusal = refusal.rerun_with(Vec::new());
    refusal.fix = fix;
    refusal
}

/// Say what became of the document when a repeated command only found its old
/// entry: exit 0 without this would read as if the entry still stood.
pub(crate) fn note_repeat(
    out: &Out,
    book: &Book,
    capability: &Capability,
    posted: &Posted,
) -> Result<(), Fail> {
    match posted {
        Posted::AlreadyRecorded { entry_ref, .. } => {
            note_standing(out, book, capability, entry_ref.vid)
        }
        Posted::Committed { .. } => Ok(()),
    }
}

/// [`note_repeat`] for the members of a batch.
pub(crate) fn note_repeated_batch(
    out: &Out,
    book: &Book,
    capability: &Capability,
    posted: &BatchPosted,
) -> Result<(), Fail> {
    if posted.already_recorded {
        for entry in &posted.entries {
            note_standing(out, book, capability, entry.vid)?;
        }
    }
    Ok(())
}

fn note_standing(
    out: &Out,
    book: &Book,
    capability: &Capability,
    recorded: VId,
) -> Result<(), Fail> {
    match book.document_standing(&reading(out, capability)?, recorded)?? {
        None | Some(DocumentStanding::Stands) => {}
        Some(DocumentStanding::Reversed(Some(reversal))) => out.warn(format!(
            "nothing was posted: the document of entry {:032x} is not entered now, entry {1:032x} reversed it. To enter it again, name that reversal: --after-reversal {1:032x} (in an intent, `after_reversal` in `document`)",
            recorded.0, reversal.0
        )),
        Some(DocumentStanding::Reversed(None)) => out.warn(format!(
            "nothing was posted: the document of entry {:032x} is not entered now, an entry that you may not read reversed it. Ask whoever can read this book which one: --after-reversal needs it",
            recorded.0
        )),
        Some(DocumentStanding::Live(Some(live))) => out.warn(format!(
            "nothing was posted: the document of entry {:032x} now stands as entry {:032x}. To take it out of the books, reverse that one",
            recorded.0, live.0
        )),
        Some(DocumentStanding::Live(None)) => out.warn(format!(
            "nothing was posted: the document of entry {:032x} now stands as another entry, which you may not read. Ask whoever can read this book which one",
            recorded.0
        )),
    }
    Ok(())
}

/// `text`, the reason for `what`, sealed like every free text of an entry
/// (plan §8.5).
fn sealed_reason(book: &Book, what: &str, text: &str) -> Result<Erasable<String>, Fail> {
    if is_blank(text) || text.len() > MAX_DOCUMENT_REASON_BYTES {
        return Err(usage(
            format!("{what} needs a reason in words, of at most {MAX_DOCUMENT_REASON_BYTES} bytes"),
            "say why in a few words",
        ));
    }
    Ok(book.seal_text(text)?)
}

/// Put the intent's `document`, and the reason a possible duplicate was
/// allowed, on the proposal. Both are part of what the entry records.
pub(super) fn attach(
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    doc: &Json,
    duplicate_reason: Option<String>,
    proposal: &mut EntryPayload,
) -> Result<(), Fail> {
    let document = match doc.get("document") {
        None | Some(Json::Null) => None,
        Some(Json::Obj(fields)) => Some(fields),
        Some(_) => return Err(usage("intent: `document` must be an object", FIX)),
    };
    let duplicate_reason = duplicate_reason
        .map(|text| sealed_reason(book, "a possible duplicate that is meant", &text))
        .transpose()?;
    let claim = match document {
        Some(fields) => {
            if matches!(proposal.class, EntryClass::PENDING | EntryClass::REVERSAL)
                || proposal.legs.is_empty()
            {
                return Err(usage(
                    "intent: only an entry that posts names its document; a hold reserves, and a reversal keeps the document of the entry it reverses",
                    "remove `document` from this intent",
                ));
            }
            if proposal.class == EntryClass::MIGRATION {
                return Err(usage(
                    "intent: a migrated entry names no document: if its run were abandoned, the number would stay taken",
                    "remove `document` from this intent, and give the number in `description`",
                ));
            }
            let (identity, action) = parse(book, capability, earlier, fields, proposal)?;
            DocumentClaimExtension {
                identity,
                action,
                duplicate_reason,
            }
        }
        // A reversal repeats its target exactly and is no duplicate of it.
        None if duplicate_reason.is_none() || proposal.class == EntryClass::REVERSAL => {
            return Ok(());
        }
        None => DocumentClaimExtension {
            identity: DocumentIdentity::Undeclared,
            action: DocumentPlaceAction::Plain,
            duplicate_reason,
        },
    };
    proposal.set_document_claim(&claim).map_err(|_| {
        usage(
            format!(
                "intent: `document` needs a number of at most {MAX_DOCUMENT_FIELD_BYTES} bytes, or a reason for having none"
            ),
            FIX,
        )
    })
}

/// A replacement keeps the document and the place of the entry it replaces.
/// One whose intent names no document records the one `target` names, so that
/// it says itself what it enters; the kernel refuses one that names another.
pub(super) fn keep_place(
    proposal: &mut EntryPayload,
    target: &EntryPayload,
    replaced: EntryRef,
) -> Result<(), Fail> {
    let internal = |error: fa_model::EntryError| Fail::Internal(error.to_string());
    let mut claim = match proposal.document_claim().map_err(internal)? {
        Some(claim) => claim,
        None => match target.document_claim().map_err(internal)? {
            Some(kept) if kept.identity.has_claim_place() => {
                let mut identity = kept.identity;
                // The customer is no part of an invoice's number, so a
                // replacement may correct it: record whom its legs name.
                if let DocumentIdentity::Numbered { kind, party, .. } = &mut identity
                    && !kind.party_counts()
                {
                    *party = proposal.legs.iter().find_map(|leg| {
                        leg.dimension_set
                            .iter()
                            .find(|(dimension, _)| *dimension == fa_model::PARTY_DIMENSION)
                            .map(|(_, party)| *party)
                    });
                }
                DocumentClaimExtension {
                    identity,
                    action: DocumentPlaceAction::Plain,
                    duplicate_reason: None,
                }
            }
            _ => return Ok(()),
        },
    };
    if claim.action != DocumentPlaceAction::Plain {
        return Err(usage(
            "a replacement keeps the place of the entry it replaces",
            "remove `in_addition_to` and `after_reversal` from the replacement intent",
        ));
    }
    if claim.identity.has_claim_place() {
        claim.action = DocumentPlaceAction::KeepPlace { replaced };
    }
    proposal.set_document_claim(&claim).map_err(internal)
}

/// What the reversal of `reversal` records: the document that `reversal` took
/// out of the books, and that the new entry puts back. `None` when it took
/// none, or, in a draft, when the entry it reversed is not the draft's own;
/// the kernel then follows the reversals back to the document itself.
pub(super) fn put_back(
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    reversal: &Entry,
    vid: VId,
) -> Result<Option<DocumentClaimExtension>, Fail> {
    let [link] = reversal.proposal.supersession.as_slice() else {
        return Ok(None);
    };
    if reversal.proposal.class != EntryClass::REVERSAL
        || link.reason_code == fa_registry::reason_codes::SCHEDULED_ACCRUAL_REVERSAL
    {
        return Ok(None);
    }
    let taken_out = if capability.branch().is_some() {
        earlier.get(&link.target.vid).cloned()
    } else {
        batch_plan::target_entry(book, capability, earlier, link.target.vid)?
    };
    let Some(taken_out) = taken_out else {
        return Ok(None);
    };
    Ok(taken_out
        .proposal
        .document_claim()
        .map_err(|error| Fail::Internal(format!("stored document: {error}")))?
        .filter(|claim| claim.identity.has_claim_place())
        .map(|claim| DocumentClaimExtension {
            identity: claim.identity,
            action: DocumentPlaceAction::UndoReversal {
                reversal: reversal.entry_ref(vid),
            },
            duplicate_reason: None,
        }))
}

fn parse(
    book: &mut Book,
    capability: &Capability,
    earlier: &batch_plan::PriorEntries,
    fields: &[(String, Json)],
    proposal: &EntryPayload,
) -> Result<(DocumentIdentity, DocumentPlaceAction), Fail> {
    let mut seen = std::collections::BTreeMap::new();
    for (name, value) in fields {
        let text = match value {
            Json::Null => None,
            Json::Str(text) => Some(text.as_str()),
            _ => {
                return Err(usage(
                    format!("intent: `document.{name}` must be a string"),
                    FIX,
                ));
            }
        };
        if !FIELDS.contains(&name.as_str()) || seen.insert(name.as_str(), text).is_some() {
            return Err(usage(
                format!("intent: `document` has an unknown or repeated field `{name}`"),
                FIX,
            ));
        }
    }
    let field = |name: &str| seen.get(name).copied().flatten();
    let kind = field("kind")
        .and_then(DocumentKind::from_name)
        .ok_or_else(|| {
            let names: Vec<&str> = DocumentKind::ALL.iter().map(|kind| kind.name()).collect();
            usage(
                format!("intent: `document.kind` is one of {}", names.join(", ")),
                FIX,
            )
        })?;
    let book_id = book.context().book_id;
    let party = field("party").map(|code| fa_model::party_value_vid(book_id, code));
    let legal_entity = book.document_entity(capability, &proposal.legs, field("entity"))??;
    if let Some(unseen) = field("number").and_then(fa_model::unseen_in_number) {
        return Err(usage(
            format!(
                "the document's number contains a character that cannot be seen (U+{:04X}), so it would differ from the same number typed by hand",
                u32::from(unseen)
            ),
            "type the number instead of pasting it",
        ));
    }
    let identity = match (field("number"), field("no_number")) {
        (Some(number), None) => DocumentIdentity::Numbered {
            kind,
            legal_entity,
            party,
            raw_number: number.to_string(),
        },
        (None, Some(reason)) => DocumentIdentity::Unnumbered {
            kind,
            legal_entity,
            party,
            reason: sealed_reason(book, "a document without a number", reason)?,
        },
        _ => {
            return Err(usage(
                "intent: `document` gives its `number`, or says in `no_number` why it has none",
                FIX,
            ));
        }
    };
    let mut places = PLACES
        .iter()
        .filter_map(|(_, name)| field(name).map(|vid| (*name, vid)));
    let action = match (places.next(), places.next()) {
        (None, _) => DocumentPlaceAction::Plain,
        (Some(_), Some(_)) => {
            return Err(usage(
                "intent: `document` takes one place: `in_addition_to` or `after_reversal`",
                FIX,
            ));
        }
        (Some(_), None) if !identity.has_claim_place() => {
            return Err(usage(
                "intent: a document without a number has no place to follow or to fill",
                "enter it without `in_addition_to` and `after_reversal`",
            ));
        }
        (Some((name, text)), None) => {
            let vid = parse_vid(text, &format!("document.{name}"))?;
            place(book, capability, earlier, name, vid)?
        }
    };
    Ok((identity, action))
}
