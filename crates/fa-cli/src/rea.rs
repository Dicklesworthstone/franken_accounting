//! REA parties, instruments and relationships on the CLI (plan §4.1, §4.5,
//! §9.1). The kernel journals each one as a SchemaChange control under
//! `schema_change` authority. Until now only the library and the demo could
//! create them, so on a real book `fa event record --participant`,
//! `--resource …:<instrument>` and the related-party graph procedures had
//! nothing to name. Names and identifiers are sealed with the book's key,
//! as event external ids are; a party's name is untrusted text when read
//! back.

use std::collections::BTreeMap;
use std::rc::Rc;

use fa_journal::{AcquisitionAllocationSpec, AcquisitionComponent};
use fa_model::{
    DepositCapacity, DepositParticipant, DepositProduct, DepositProfileSpec, DepositRole,
    ExternalId, ExternalIdBinding, Id128, InstrumentKind, InstrumentSpec, LegalEntityFullSpec, Oid,
    OwnershipPct, PartyKind, PartySpec, RelationshipKind, RelationshipSpec, account_vid,
    legal_entity_vid,
};
use fa_money::{Amount, UnitId};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Out, date_flag, known_at_read_flag, parse_json, registered_unit_code,
    reject_future_whole_book_prefix, render_amount, untrusted_text_json, usage,
};
use crate::json::{Json, obj, s};

const PARTY_EXAMPLE: &str = "fa party add <party.json|-> | fa party relate <from> <to> --kind owns|controls|related --basis <code> --valid-from YYYY-MM-DD [--valid-to YYYY-MM-DD] [--pct <num>/<den>] | fa party bind <code> --external-id <system>:<id> | fa party ownership <owner> <target> --as-of YYYY-MM-DD | fa party list";
const INSTRUMENT_EXAMPLE: &str = "fa instrument add <instrument.json|-> | fa instrument profile <profile.json|-> | fa instrument list";
const ENTITY_EXAMPLE: &str = "fa entity add <entity.json|-> | fa entity list | fa entity acquisition-allocation <allocation.json|-> [--key K] | fa entity acquisition-allocations [--as-known-at HEAD|<seq>]";

pub(crate) fn party_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("add") => party_add(ctx, args),
        Some("relate") => party_relate(ctx, args),
        Some("bind") => party_bind(ctx, args),
        Some("identifiers") => party_identifiers(ctx, args),
        Some("ownership") => party_ownership(ctx, args),
        Some("list") => party_list(ctx, args),
        _ => Err(usage(
            "party has the subcommands add, relate, bind, identifiers, ownership and list",
            PARTY_EXAMPLE,
        )),
    }
}

pub(crate) fn entity_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("add") => entity_add(ctx, args),
        Some("list") => entity_list(ctx, args),
        Some("acquisition-allocation") => entity_acquisition_allocation(ctx, args),
        Some("acquisition-allocations") => entity_acquisition_allocations(ctx, args),
        _ => Err(usage(
            "entity has the subcommands add, list, acquisition-allocation and acquisition-allocations",
            ENTITY_EXAMPLE,
        )),
    }
}

pub(crate) fn instrument_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("add") => instrument_add(ctx, args),
        Some("profile") => instrument_profile(ctx, args),
        Some("list") => instrument_list(ctx, args),
        _ => Err(usage(
            "instrument has the subcommands add, profile and list",
            INSTRUMENT_EXAMPLE,
        )),
    }
}

/// Admit the whole-book read against current native authority before the
/// book's identity, frontier or contents reach any output (plan §1 rule 8).
/// These listings are not decomposed into branches, known-at, periods,
/// effective dates or accounts, so a token scoped by any of them reads none
/// of them (fail closed, as findings do).
pub(crate) fn admit_read(book: &fa::Book, who: VId, cap: &fa::Capability) -> Result<(), Fail> {
    let _ = book.read_scope(who, cap)??;
    fa_policy::reach(cap, &fa_policy::Reach::whole_book(true), None)
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))
}

/// The one JSON object an `add` reads, with its fields checked against
/// `allowed` so a misspelled field is a usage error, never ignored.
fn read_object(
    files: &crate::cli::Files,
    args: &Args,
    allowed: &[&str],
    example: &str,
) -> Result<Json, Fail> {
    let [_, _, path] = args.positional.as_slice() else {
        return Err(usage("add needs one JSON file (or - for stdin)", example));
    };
    let doc = parse_json(path, &files.read_text(path)?)?;
    let Json::Obj(fields) = &doc else {
        return Err(usage(format!("{path} must be one JSON object"), example));
    };
    if let Some((field, _)) = fields.iter().find(|(f, _)| !allowed.contains(&f.as_str())) {
        return Err(usage(
            format!("{path}: unknown field `{field}`"),
            format!("fields: {}", allowed.join(", ")),
        ));
    }
    Ok(doc)
}

fn required<'a>(doc: &'a Json, field: &str, example: &str) -> Result<&'a str, Fail> {
    doc.get(field)
        .and_then(Json::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            usage(
                format!("`{field}` is required (a non-empty string)"),
                example,
            )
        })
}

fn party_kind(name: &str) -> Result<PartyKind, Fail> {
    (1..=u8::MAX)
        .map_while(PartyKind::from_tag)
        .find(|k| k.name().eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            let names: Vec<&str> = (1..=u8::MAX)
                .map_while(PartyKind::from_tag)
                .map(PartyKind::name)
                .collect();
            usage(
                format!("unknown party kind `{name}`"),
                format!("kind: {}", names.join("|")),
            )
        })
}

fn instrument_kind(name: &str) -> Result<InstrumentKind, Fail> {
    (1..=u8::MAX)
        .map_while(InstrumentKind::from_tag)
        .find(|k| k.name().eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            let names: Vec<&str> = (1..=u8::MAX)
                .map_while(InstrumentKind::from_tag)
                .map(InstrumentKind::name)
                .collect();
            usage(
                format!("unknown instrument kind `{name}`"),
                format!("kind: {}", names.join("|")),
            )
        })
}

/// `external_ids: [{"system": "...", "id": "..."}]` as plaintext pairs,
/// sorted, which is what a retry compares.
fn requested_ids(doc: &Json) -> Result<Vec<(String, String)>, Fail> {
    let rows = match doc.get("external_ids") {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(Json::Arr(rows)) => rows,
        Some(_) => {
            return Err(usage(
                "`external_ids` must be an array",
                "external_ids: [{\"system\": \"qbo\", \"id\": \"55\"}]",
            ));
        }
    };
    let mut ids = Vec::with_capacity(rows.len());
    for row in rows {
        let (Some(system), Some(id)) = (
            row.get("system").and_then(Json::as_str),
            row.get("id").and_then(Json::as_str),
        ) else {
            return Err(usage(
                "each external id is {\"system\": \"...\", \"id\": \"...\"}",
                "external_ids: [{\"system\": \"qbo\", \"id\": \"55\"}]",
            ));
        };
        ids.push((system.to_string(), id.to_string()));
    }
    ids.sort();
    Ok(ids)
}

/// The requested external ids, sealed and in the kernel's order
/// (`(system, field_digest)`).
fn sealed_ids(book: &fa::Book, ids: &[(String, String)]) -> Result<Vec<ExternalId>, Fail> {
    let mut sealed = Vec::with_capacity(ids.len());
    for (system, id) in ids {
        sealed.push(ExternalId {
            system: system.clone(),
            id: book.seal_text(id)?,
        });
    }
    sealed.sort_by(|a, b| (&a.system, a.id.field_digest()).cmp(&(&b.system, b.id.field_digest())));
    Ok(sealed)
}

/// A party (or legal entity) named by code, or by its 32-hex vertex id,
/// resolved against an already-admitted REA snapshot.
fn party_ref_in(rea: &fa_journal::ReaSnapshot, raw: &str) -> Result<VId, Fail> {
    let stripped = raw.strip_prefix("P:").unwrap_or(raw);
    if stripped.len() == 32
        && let Ok(v) = u128::from_str_radix(stripped, 16)
    {
        return Ok(VId(v));
    }
    rea.parties
        .values()
        .find(|p| p.code == stripped)
        .map(|p| p.vid)
        .or_else(|| {
            rea.legal_entities
                .values()
                .find(|e| e.code == stripped)
                .map(|e| e.vid)
        })
        .ok_or_else(|| {
            usage(
                format!("no party or legal entity `{stripped}` in this book"),
                "fa party list --json names the parties; fa party add records one",
            )
        })
}

/// Deterministic party vertex id from a code or explicit 32-hex VId; write
/// kernels validate existence under their own write authority without
/// requiring whole-book read.
fn party_vid_arg(book_id: fa_model::Id128, raw: &str) -> VId {
    let stripped = raw.strip_prefix("P:").unwrap_or(raw);
    if stripped.len() == 32
        && let Ok(v) = u128::from_str_radix(stripped, 16)
    {
        return VId(v);
    }
    fa_model::party_vid(book_id, stripped)
}

fn emit_recorded(
    out: &Out,
    book: &fa::Book,
    object: &str,
    code: &str,
    recorded: &fa_journal::ReaControlRecorded,
) -> Result<(), Fail> {
    out.at_book(book)?;
    out.event(
        "rea_recorded",
        vec![
            ("object", s(object)),
            ("code", s(code)),
            ("target", s(format!("{:032x}", recorded.target_vid.0))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{object} {code} recorded as {:032x} (control entry {:032x}, recorded at {}){}",
            recorded.target_vid.0,
            recorded.control_entry.0,
            recorded.recorded_at.0,
            if recorded.already_recorded {
                "; already recorded, nothing new was written"
            } else {
                ""
            },
        ),
    );
    Ok(())
}

fn party_add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "{\"code\": \"V-17\", \"kind\": \"Vendor\", \"name\": \"Acme Supplies\", \"identifiers\": {\"ein\": \"12-3456789\"}, \"external_ids\": [{\"system\": \"qbo\", \"id\": \"55\"}]}";
    if args.positional.len() != 3 {
        return Err(usage("add needs one JSON file (or - for stdin)", FIX));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut parsed_party = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        let doc = read_object(
            &ctx.files,
            args,
            &["code", "kind", "name", "identifiers", "external_ids"],
            FIX,
        )?;
        let code = required(&doc, "code", FIX)?.to_string();
        let kind = party_kind(required(&doc, "kind", FIX)?)?;
        let name = required(&doc, "name", FIX)?.to_string();
        let mut identifiers: BTreeMap<String, String> = BTreeMap::new();
        match doc.get("identifiers") {
            None | Some(Json::Null) => {}
            Some(Json::Obj(fields)) => {
                for (key, value) in fields {
                    let Some(value) = value.as_str() else {
                        return Err(usage(format!("identifier `{key}` must be a string"), FIX));
                    };
                    identifiers.insert(key.clone(), value.to_string());
                }
            }
            Some(_) => return Err(usage("`identifiers` must be an object of strings", FIX)),
        }
        let ids = requested_ids(&doc)?;
        let date = date_flag(args, DateDay(0))?;
        parsed_party = Some((code, kind, name, identifiers, ids, date));
        Ok(())
    })?;
    let (code, kind, name, identifiers, ids, date) =
        parsed_party.ok_or_else(|| Fail::Internal("party spec missing after admission".into()))?;
    let key = args
        .flag("--key")
        .map_or_else(|| format!("party:{code}"), str::to_string);
    let mut sealed = Vec::with_capacity(identifiers.len());
    for (field, value) in &identifiers {
        sealed.push((field.clone(), book.seal_text(value)?));
    }
    let spec = PartySpec {
        code: code.clone(),
        kind,
        name: book.seal_text(&name)?,
        identifiers: sealed,
        external_ids: sealed_ids(&book, &ids)?,
    };
    let recorded = book.create_party(&spec, who, date, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "party", &code, &recorded)
}

fn instrument_add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "{\"code\": \"BA-1\", \"name\": \"Operating account\", \"kind\": \"BankAccount\", \"unit\": \"USD\", \"held_at\": \"BANK-1\", \"mirrors\": \"1000\"}";
    if args.positional.len() != 3 {
        return Err(usage("add needs one JSON file (or - for stdin)", FIX));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut parsed_instrument = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        let doc = read_object(
            &ctx.files,
            args,
            &[
                "code",
                "name",
                "kind",
                "unit",
                "held_at",
                "mirrors",
                "external_ids",
            ],
            FIX,
        )?;
        ctx.typed = Some(Rc::new(doc.clone()));
        let code = required(&doc, "code", FIX)?.to_string();
        let name = required(&doc, "name", FIX)?.to_string();
        let kind = instrument_kind(required(&doc, "kind", FIX)?)?;
        let unit_code = required(&doc, "unit", FIX)?;
        let held_at = required(&doc, "held_at", FIX)?.to_string();
        let mirrors = required(&doc, "mirrors", FIX)?.to_string();
        let unit = book.context().units.lookup(unit_code).ok_or_else(|| {
            usage(
                format!("unknown unit `{unit_code}`"),
                "unit: a registered unit code such as USD",
            )
        })?;
        parsed_instrument = Some((doc, code, name, kind, unit, held_at, mirrors));
        Ok(())
    })?;
    let (doc, code, name, kind, unit, held_at, mirrors) = parsed_instrument
        .ok_or_else(|| Fail::Internal("instrument spec missing after admission".into()))?;
    let book_id = book.context().book_id;
    let held_at = held_at.as_str();
    let mirrors = mirrors.as_str();
    let ids = requested_ids(&doc)?;
    let key = args
        .flag("--key")
        .map_or_else(|| format!("instrument:{code}"), str::to_string);
    let held_at_party = party_vid_arg(book_id, held_at);
    let mirrors_account = account_vid(book_id, mirrors);
    let spec = InstrumentSpec {
        code: code.clone(),
        name,
        kind,
        unit,
        held_at_party,
        mirrors_account,
        external_ids: sealed_ids(&book, &ids)?,
    };
    let date = date_flag(args, DateDay(0))?;
    let recorded = book.create_instrument(&spec, who, date, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "instrument", &code, &recorded)
}

/// A deposit's FDIC Part 370 profile (plan §15.6 workflow 3, bead
/// `fa-p370`): its ownership right and capacity, product category, primary
/// customer, optional accrued-interest leaf and complete participant set,
/// from `valid_from`. The kernel judges the set as a whole.
fn instrument_profile(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "{\"instrument\": \"DEP-1001\", \"capacity\": \"JNT\", \"product\": \"MMDA\", \"primary\": \"CUST-001\", \"interest_account\": \"2101\", \"valid_from\": \"2026-01-01\", \"participants\": [{\"party\": \"CUST-001\", \"role\": \"owner\", \"ownership_bps\": 5000}, {\"party\": \"CUST-002\", \"role\": \"owner\", \"ownership_bps\": 5000}]}";
    if args.positional.len() != 3 {
        return Err(usage("add needs one JSON file (or - for stdin)", FIX));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut parsed_deposit = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        let doc = read_object(
            &ctx.files,
            args,
            &[
                "instrument",
                "capacity",
                "product",
                "primary",
                "interest_account",
                "valid_from",
                "participants",
            ],
            FIX,
        )?;
        ctx.typed = Some(Rc::new(doc.clone()));
        let instrument = required(&doc, "instrument", FIX)?.to_string();
        let capacity_code = required(&doc, "capacity", FIX)?;
        let capacity = DepositCapacity::from_code(capacity_code).ok_or_else(|| {
            let codes: Vec<&str> = DepositCapacity::ALL.iter().map(|c| c.code()).collect();
            usage(
                format!(
                    "`capacity` `{capacity_code}` is not a Part 370 ownership right and capacity code"
                ),
                format!("capacity: {}", codes.join("|")),
            )
        })?;
        let product_code = required(&doc, "product", FIX)?;
        let product = DepositProduct::from_code(product_code).ok_or_else(|| {
            let codes: Vec<&str> = DepositProduct::ALL.iter().map(|p| p.code()).collect();
            usage(
                format!("`product` `{product_code}` is not a deposit product category"),
                format!("product: {}", codes.join("|")),
            )
        })?;
        let primary = required(&doc, "primary", FIX)?.to_string();
        let valid_from = optional_date(&doc, "valid_from", FIX)?
            .ok_or_else(|| usage("`valid_from` is required (YYYY-MM-DD)", FIX))?;
        let interest = match doc.get("interest_account") {
            None | Some(Json::Null) => None,
            Some(Json::Str(code)) if !code.is_empty() => Some(code.clone()),
            Some(_) => {
                return Err(usage("`interest_account` is an account code, or null", FIX));
            }
        };
        if doc.get("participants").and_then(Json::as_arr).is_none() {
            return Err(usage("`participants` is a list of objects", FIX));
        }
        parsed_deposit = Some((doc, instrument, capacity, product, primary, valid_from, interest));
        Ok(())
    })?;
    let (doc, instrument, capacity, product, primary, valid_from, interest) = parsed_deposit
        .ok_or_else(|| Fail::Internal("deposit profile spec missing after admission".into()))?;
    let primary = primary.as_str();
    let Some(rows) = doc.get("participants").and_then(Json::as_arr) else {
        return Err(usage("`participants` is a list of objects", FIX));
    };
    let book_id = book.context().book_id;
    let count = |row: &Json, field: &str| -> Result<u32, Fail> {
        match row.get(field) {
            None | Some(Json::Null) => Ok(0),
            Some(Json::Int(n)) => u32::try_from(*n)
                .map_err(|_| usage(format!("`{field}` must be a non-negative integer"), FIX)),
            Some(_) => Err(usage(format!("`{field}` must be an integer"), FIX)),
        }
    };
    let mut participants = Vec::with_capacity(rows.len());
    for row in rows {
        let Json::Obj(fields) = row else {
            return Err(usage("each participant is an object", FIX));
        };
        if let Some((field, _)) = fields.iter().find(|(f, _)| {
            !["party", "role", "ownership_bps", "beneficiaries"].contains(&f.as_str())
        }) {
            return Err(usage(
                format!("participant: unknown field `{field}`"),
                "participant fields: party, role, ownership_bps, beneficiaries",
            ));
        }
        let role_name = required(row, "role", FIX)?;
        let role = DepositRole::from_name(role_name).ok_or_else(|| {
            usage(
                format!(
                    "participant role `{role_name}` is not owner, beneficiary, agent or trustee"
                ),
                FIX,
            )
        })?;
        participants.push(DepositParticipant {
            party: party_vid_arg(book_id, required(row, "party", FIX)?),
            role,
            ownership_bps: count(row, "ownership_bps")?,
            beneficiary_count: count(row, "beneficiaries")?,
        });
    }
    participants.sort_by_key(|p| (p.party, p.role));
    let interest_account = interest.map(|code| account_vid(book_id, &code));
    let spec = DepositProfileSpec {
        instrument: fa_model::instrument_vid(book_id, &instrument),
        product,
        capacity,
        primary_party: party_vid_arg(book_id, primary),
        interest_account,
        participants,
        valid_from,
    };
    let key = args.flag("--key").map_or_else(
        || format!("deposit-profile:{instrument}:{valid_from}"),
        str::to_string,
    );
    let recorded = book.record_deposit_profile(&spec, who, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "deposit_profile", &instrument, &recorded)
}

fn party_relate(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, from, to] = args.positional.as_slice() else {
        return Err(usage("party relate needs <from> and <to>", PARTY_EXAMPLE));
    };
    for flag in [
        "--kind",
        "--basis",
        "--valid-from",
        "--valid-to",
        "--pct",
        "--key",
    ] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("party relate takes only one {flag}"),
                PARTY_EXAMPLE,
            ));
        }
    }
    let day = |flag: &str| -> Result<Option<DateDay>, Fail> {
        args.flag(flag)
            .map(|text| {
                DateDay::parse(text)
                    .map_err(|e| usage(format!("{flag} `{text}`: {e:?}"), "YYYY-MM-DD"))
            })
            .transpose()
    };
    let valid_from = day("--valid-from")?.ok_or_else(|| {
        usage(
            "party relate needs --valid-from YYYY-MM-DD (no date defaults to today)",
            PARTY_EXAMPLE,
        )
    })?;
    let valid_to = day("--valid-to")?;
    let basis = args
        .flag("--basis")
        .ok_or_else(|| {
            usage(
                "party relate needs --basis <code> from relationship_bases.toml",
                "--basis equity_voting | beneficial_ownership | majority_voting_control | common_control | …",
            )
        })?
        .to_string();
    let kind_name = args.flag("--kind").unwrap_or("");
    let kind = match (kind_name, args.flag("--pct")) {
        ("owns", Some(pct)) => {
            let ratio = pct
                .split_once('/')
                .and_then(|(n, d)| {
                    Some((
                        n.trim().parse::<i128>().ok()?,
                        d.trim().parse::<u128>().ok()?,
                    ))
                })
                .and_then(|(n, d)| OwnershipPct::new(n, d))
                .ok_or_else(|| {
                    usage(
                        format!("--pct `{pct}` is not an exact ownership ratio in (0, 1]"),
                        "--pct 51/100 (an exact rational, never a float)",
                    )
                })?;
            RelationshipKind::Owns { pct: ratio }
        }
        ("owns", None) => {
            return Err(usage(
                "an owns relationship needs --pct <num>/<den>",
                "--pct 51/100",
            ));
        }
        ("controls" | "related", Some(_)) => {
            return Err(usage("--pct applies only to --kind owns", PARTY_EXAMPLE));
        }
        ("controls", None) => RelationshipKind::Controls,
        ("related", None) => RelationshipKind::RelatedTo,
        (other, _) => {
            return Err(usage(
                format!("unknown relationship kind `{other}`"),
                "--kind owns|controls|related",
            ));
        }
    };
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change", "read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        Ok(())
    })?;
    let (from_vid, to_vid) = match book.rea_snapshot(&capability, None)? {
        Ok(rea) => (party_ref_in(&rea, from)?, party_ref_in(&rea, to)?),
        Err(_) => {
            let book_id = book.context().book_id;
            (party_vid_arg(book_id, from), party_vid_arg(book_id, to))
        }
    };
    let spec = RelationshipSpec {
        from: from_vid,
        to: to_vid,
        kind,
        basis: basis.clone(),
        valid_from,
        valid_to,
    };
    let key = args.flag("--key").map_or_else(
        || {
            format!(
                "relationship:{from}:{to}:{kind_name}:{basis}:{}",
                valid_from.render()
            )
        },
        str::to_string,
    );
    let date = date_flag(args, DateDay(0))?;
    let recorded = book.record_relationship(&spec, who, date, key.as_bytes(), &capability)??;
    emit_recorded(
        &ctx.out,
        &book,
        "relationship",
        &format!("{from}->{to}"),
        &recorded,
    )
}

/// The longest OWNS chain `fa party ownership` follows unless asked.
const OWNERSHIP_DEPTH: usize = 8;

/// `fa party ownership <owner> <target> --as-of YYYY-MM-DD [--max-depth N]`
/// (plan §4.5, §11.4 related-party exposure): the owner's effective stake in
/// the target on that day, the exact sum over simple OWNS paths of at most N
/// edges of the product of their stakes, from relationships whose valid time
/// covers the day. A read of the journaled REA graph; no date defaults to
/// today, and the stake is an exact ratio.
fn party_ownership(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa party ownership <owner> <target> --as-of YYYY-MM-DD [--max-depth 1..=16] --json";
    let [_, _, owner_raw, target_raw] = args.positional.as_slice() else {
        return Err(usage("party ownership needs <owner> and <target>", EXAMPLE));
    };
    for flag in ["--as-of", "--max-depth"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("party ownership takes only one {flag}"),
                EXAMPLE,
            ));
        }
    }
    let as_of_text = args.flag("--as-of").ok_or_else(|| {
        usage(
            "party ownership needs --as-of YYYY-MM-DD (no date defaults to today)",
            EXAMPLE,
        )
    })?;
    let as_of = DateDay::parse(as_of_text)
        .map_err(|e| usage(format!("--as-of `{as_of_text}`: {e:?}"), "YYYY-MM-DD"))?;
    let max_depth = match args.flag("--max-depth") {
        None => OWNERSHIP_DEPTH,
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|depth| (1..=16).contains(depth))
            .ok_or_else(|| usage(format!("--max-depth `{text}` is not 1..=16"), EXAMPLE))?,
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_read(book, who, &cap))?;
    let rea = book.rea_snapshot(&cap, None)??;
    let owner = party_ref_in(&rea, owner_raw)?;
    let target = party_ref_in(&rea, target_raw)?;
    if owner == target {
        return Err(usage(
            "the owner and the target are the same party",
            "name two different parties or legal entities",
        ));
    }
    let stake = rea
        .effective_ownership_as_of(owner, target, as_of, max_depth)
        .ok_or_else(|| {
            usage(
                format!(
                    "the exact stake over OWNS chains of up to {max_depth} edges overflows a 128-bit ratio"
                ),
                "lower --max-depth",
            )
        })?;
    let ratio = format!("{}/{}", stake.num(), stake.den());
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "effective_ownership",
        vec![
            ("owner_vid", s(format!("{:032x}", owner.0))),
            ("target_vid", s(format!("{:032x}", target.0))),
            ("as_of", s(as_of.to_string())),
            ("max_depth", Json::Int(max_depth as i128)),
            ("stake", s(&ratio)),
            ("known_at", Json::Int(i128::from(rea.known_at.0))),
        ],
        &format!(
            "{owner_raw} holds {ratio} of {target_raw} on {as_of} (OWNS chains of up to {max_depth} edges)"
        ),
    );
    Ok(())
}

fn party_list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "party list takes no argument",
            "fa party list --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_read(book, who, &cap))?;
    let rea = book.rea_snapshot(&cap, None)??;
    let key = &book.context().seal_key;
    let mut parties: Vec<_> = rea.parties.values().collect();
    parties.sort_by(|a, b| a.code.cmp(&b.code));
    let rows: Vec<Json> = parties
        .iter()
        .map(|p| {
            obj(vec![
                ("code", s(&p.code)),
                ("kind", s(p.kind.name())),
                ("vid", s(format!("{:032x}", p.vid.0))),
                (
                    "dimension_id",
                    Json::Int(i128::from(fa_model::PARTY_DIMENSION)),
                ),
                (
                    "dimension_value_vid",
                    s(format!("{:032x}", p.dimension_value_vid.0)),
                ),
                (
                    "name",
                    untrusted_text_json(
                        p.name
                            .open(key, fa_model::limits::MAX_DESCRIPTION_BYTES)
                            .ok(),
                        format!("P:{:032x}", p.vid.0),
                    ),
                ),
                ("created_at", Json::Int(i128::from(p.created_at.0))),
            ])
        })
        .collect();
    let human: Vec<String> = parties
        .iter()
        .map(|p| format!("{:<16} {:<16} {:032x}", p.code, p.kind.name(), p.vid.0))
        .collect();
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "parties",
        vec![
            ("known_at", Json::Int(i128::from(rea.known_at.0))),
            ("parties", Json::Arr(rows)),
            ("relationships", Json::Int(rea.relationships.len() as i128)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

fn instrument_list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "instrument list takes no argument",
            "fa instrument list --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_read(book, who, &cap))?;
    let rea = book.rea_snapshot(&cap, None)??;
    let units = &book.context().units;
    let mut instruments: Vec<_> = rea.instruments.values().collect();
    instruments.sort_by(|a, b| a.code.cmp(&b.code));
    let rows: Vec<Json> = instruments
        .iter()
        .map(|i| {
            obj(vec![
                ("code", s(&i.code)),
                ("name", s(&i.name)),
                ("kind", s(i.kind.name())),
                (
                    "unit",
                    units.get(i.unit).map_or(Json::Null, |u| s(u.code.as_str())),
                ),
                ("vid", s(format!("{:032x}", i.vid.0))),
                ("held_at", s(format!("{:032x}", i.held_at_party.0))),
                ("mirrors", s(format!("{:032x}", i.mirrors_account.0))),
                ("created_at", Json::Int(i128::from(i.created_at.0))),
            ])
        })
        .collect();
    let human: Vec<String> = instruments
        .iter()
        .map(|i| format!("{:<16} {:<16} {}", i.code, i.kind.name(), i.name))
        .collect();
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "instruments",
        vec![
            ("known_at", Json::Int(i128::from(rea.known_at.0))),
            ("instruments", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

/// An optional `YYYY-MM-DD` field of an add's JSON object.
fn optional_date(doc: &Json, field: &str, example: &str) -> Result<Option<DateDay>, Fail> {
    match doc.get(field) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(text)) => DateDay::parse(text)
            .map(Some)
            .map_err(|e| usage(format!("`{field}`: {e}"), example)),
        Some(_) => Err(usage(format!("`{field}` must be YYYY-MM-DD"), example)),
    }
}

/// A legal entity (plan §4.1, §4.5): a reporting entity with its
/// jurisdiction, functional unit and life span. A code the book declared at
/// genesis (`fa book create --entity`) is lifted to this full specification
/// under its declared name; any other code is a new legal entity.
fn entity_add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "{\"code\": \"ACME-DE\", \"name\": \"Acme GmbH\", \"jurisdiction\": \"DE\", \"functional_unit\": \"USD\", \"formed\": \"2019-04-01\", \"external_ids\": [{\"system\": \"lei\", \"id\": \"5299001ABCDEF\"}]}";
    if args.positional.len() != 3 {
        return Err(usage("add needs one JSON file (or - for stdin)", FIX));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut parsed_entity = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        let doc = read_object(
            &ctx.files,
            args,
            &[
                "code",
                "name",
                "jurisdiction",
                "functional_unit",
                "formed",
                "dissolved",
                "external_ids",
            ],
            FIX,
        )?;
        let code = required(&doc, "code", FIX)?.to_string();
        let name = required(&doc, "name", FIX)?.to_string();
        let jurisdiction = required(&doc, "jurisdiction", FIX)?.to_string();
        let unit_code = required(&doc, "functional_unit", FIX)?;
        let formed = optional_date(&doc, "formed", FIX)?;
        let dissolved = optional_date(&doc, "dissolved", FIX)?;
        let ids = requested_ids(&doc)?;
        let functional_unit = book.context().units.lookup(unit_code).ok_or_else(|| {
            usage(
                format!("unknown unit `{unit_code}`"),
                "functional_unit: a registered unit code such as USD",
            )
        })?;
        parsed_entity = Some((
            code,
            name,
            jurisdiction,
            functional_unit,
            formed,
            dissolved,
            ids,
        ));
        Ok(())
    })?;
    let (code, name, jurisdiction, functional_unit, formed, dissolved, ids) = parsed_entity
        .ok_or_else(|| Fail::Internal("entity spec missing after admission".into()))?;
    let key = args
        .flag("--key")
        .map_or_else(|| format!("entity:{code}"), str::to_string);
    let spec = LegalEntityFullSpec {
        code: code.clone(),
        name,
        jurisdiction,
        functional_unit,
        formed,
        dissolved,
        external_ids: sealed_ids(&book, &ids)?,
    };
    let date = date_flag(args, DateDay(0))?;
    let recorded = book.create_legal_entity(&spec, who, date, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "legal_entity", &code, &recorded)
}

fn entity_list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "entity list takes no argument",
            "fa entity list --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_read(book, who, &cap))?;
    let rea = book.rea_snapshot(&cap, None)??;
    let units = &book.context().units;
    let mut entities: Vec<_> = rea.legal_entities.values().collect();
    entities.sort_by(|a, b| a.code.cmp(&b.code));
    let rows: Vec<Json> = entities
        .iter()
        .map(|e| {
            obj(vec![
                ("code", s(&e.code)),
                ("name", s(&e.name)),
                ("jurisdiction", s(&e.jurisdiction)),
                (
                    "functional_unit",
                    units
                        .get(e.functional_unit)
                        .map_or(Json::Null, |u| s(u.code.as_str())),
                ),
                ("formed", e.formed.map_or(Json::Null, |d| s(d.to_string()))),
                (
                    "dissolved",
                    e.dissolved.map_or(Json::Null, |d| s(d.to_string())),
                ),
                ("external_ids", Json::Int(e.external_ids.len() as i128)),
                ("vid", s(format!("{:032x}", e.vid.0))),
                ("created_at", Json::Int(i128::from(e.created_at.0))),
            ])
        })
        .collect();
    let human: Vec<String> = entities
        .iter()
        .map(|e| format!("{:<16} {:<8} {}", e.code, e.jurisdiction, e.name))
        .collect();
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "legal_entities",
        vec![
            ("known_at", Json::Int(i128::from(rea.known_at.0))),
            ("entities", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

fn parse_allocation_amount(
    doc: &Json,
    field: &str,
    book: &fa::Book,
    effective_date: DateDay,
    expected_unit: Option<UnitId>,
    example: &str,
) -> Result<Amount, Fail> {
    let units = &book.context().units;
    let raw = required(doc, field, example)?;
    let amount = fa_journal::parse_amount_on(units, book.unit_cutovers(), raw, effective_date)
        .map_err(|e| {
            usage(
                format!("`{field}` (`{raw}`): {e}"),
                format!("{field}: \"16558.00 USD\""),
            )
        })?;
    if let Some(expected) = expected_unit
        && amount.unit != expected
    {
        let exp_code = registered_unit_code(expected, units)?;
        let got_code = registered_unit_code(amount.unit, units)?;
        return Err(usage(
            format!("`{field}` uses unit `{got_code}`, expected `{exp_code}`"),
            format!("supply every amount in `{exp_code}`"),
        ));
    }
    Ok(amount)
}

/// Journal an immutable reviewed acquisition-date consolidation allocation
/// (`fa entity acquisition-allocation <file|-> [--key K]`; plan §12.3,
/// bead `fa-consolidation-acquisition-allocation-7jbc`).
fn entity_acquisition_allocation(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "{\"parent\": \"PARENT\", \"subsidiary\": \"SUB\", \"acquisition_date\": \"2026-01-01\", \"ownership_bps\": 10000, \"consideration\": \"16558.00 USD\", \"historical_equity\": \"8088.00 USD\", \"goodwill_account\": \"1800\", \"goodwill\": \"0.00 USD\", \"components\": [{\"entity\": \"SUB\", \"account\": \"1500\", \"side\": \"debit\", \"amount\": \"8000.00 USD\", \"label\": \"PP&E step-up\"}], \"evidence\": \"D:<64-hex>\"}";
    if args.positional.len() != 3 {
        return Err(usage(
            "entity acquisition-allocation needs one JSON file (or - for stdin)",
            FIX,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut parsed: Option<(
        String,
        String,
        Option<String>,
        String,
        AcquisitionAllocationSpec,
    )> = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        let doc = read_object(
            &ctx.files,
            args,
            &[
                "parent",
                "subsidiary",
                "acquisition_date",
                "unit",
                "ownership_bps",
                "consideration",
                "historical_equity",
                "goodwill_account",
                "goodwill",
                "components",
                "evidence",
            ],
            FIX,
        )?;
        ctx.typed = Some(Rc::new(doc.clone()));
        let parent_code = required(&doc, "parent", FIX)?.to_string();
        let subsidiary_code = required(&doc, "subsidiary", FIX)?.to_string();
        let acq_date_str = required(&doc, "acquisition_date", FIX)?;
        let acquisition_date = DateDay::parse(acq_date_str)
            .map_err(|e| usage(format!("`acquisition_date`: {e}"), FIX))?;
        let bps_raw = doc
            .get("ownership_bps")
            .and_then(|v| match v {
                Json::Int(n) => Some(*n),
                _ => None,
            })
            .ok_or_else(|| {
                usage(
                    "`ownership_bps` is required (an exact integer in 1..=10000)",
                    FIX,
                )
            })?;
        let ownership_bps = u16::try_from(bps_raw)
            .ok()
            .filter(|bps| (1..=10_000).contains(bps))
            .ok_or_else(|| usage("`ownership_bps` must be in 1..=10000", FIX))?;
        let units = &book.context().units;
        let declared_unit = match doc.get("unit") {
            None | Some(Json::Null) => None,
            Some(Json::Str(u)) => Some(
                crate::cli::resolve_unit_on(book, u, acquisition_date).ok_or_else(|| {
                    usage(
                        format!("unknown unit `{u}`"),
                        "unit: a registered unit code such as USD",
                    )
                })?,
            ),
            Some(_) => return Err(usage("`unit` must be a registered unit code string", FIX)),
        };
        let consideration = parse_allocation_amount(
            &doc,
            "consideration",
            book,
            acquisition_date,
            declared_unit,
            FIX,
        )?;
        let unit = consideration.unit;
        let unit_code = registered_unit_code(unit, units)?;
        let historical_equity = parse_allocation_amount(
            &doc,
            "historical_equity",
            book,
            acquisition_date,
            Some(unit),
            FIX,
        )?;
        let goodwill = match doc.get("goodwill") {
            None | Some(Json::Null) => Amount { unit, mantissa: 0 },
            Some(_) => {
                parse_allocation_amount(&doc, "goodwill", book, acquisition_date, Some(unit), FIX)?
            }
        };
        let goodwill_account_code = match doc.get("goodwill_account") {
            None | Some(Json::Null) => None,
            Some(Json::Str(c)) if !c.trim().is_empty() => Some(c.clone()),
            Some(_) => {
                return Err(usage(
                    "`goodwill_account` must be a non-empty account code or null",
                    FIX,
                ));
            }
        };
        let evidence_str = required(&doc, "evidence", FIX)?;
        let evidence_oid = Oid(crate::document::hex32(evidence_str, "evidence")?);
        let book_id = book.context().book_id;
        let parent_entity = Id128(legal_entity_vid(book_id, &parent_code).0.to_be_bytes());
        let subsidiary_entity = Id128(legal_entity_vid(book_id, &subsidiary_code).0.to_be_bytes());
        let goodwill_account_id = goodwill_account_code
            .as_deref()
            .map(|c| account_vid(book_id, c).0);

        let mut components = Vec::new();
        match doc.get("components") {
            None | Some(Json::Null) => {}
            Some(Json::Arr(rows)) => {
                for (idx, row) in rows.iter().enumerate() {
                    let Json::Obj(fields) = row else {
                        return Err(usage(
                            format!("components[{idx}] must be a JSON object"),
                            FIX,
                        ));
                    };
                    const COMP_FIELDS: &[&str] = &["entity", "account", "side", "amount", "label"];
                    if let Some((f, _)) = fields
                        .iter()
                        .find(|(f, _)| !COMP_FIELDS.contains(&f.as_str()))
                    {
                        return Err(usage(
                            format!("components[{idx}]: unknown field `{f}`"),
                            "component fields: entity, account, side, amount, label",
                        ));
                    }
                    let comp_entity = required(row, "entity", FIX)?;
                    let comp_account = required(row, "account", FIX)?;
                    let comp_side = match required(row, "side", FIX)? {
                        "debit" => 0u8,
                        "credit" => 1u8,
                        other => {
                            return Err(usage(
                                format!(
                                    "components[{idx}].side `{other}` must be `debit` or `credit`"
                                ),
                                FIX,
                            ));
                        }
                    };
                    let comp_amount = parse_allocation_amount(
                        row,
                        "amount",
                        book,
                        acquisition_date,
                        Some(unit),
                        FIX,
                    )?;
                    let comp_label = required(row, "label", FIX)?.to_string();
                    components.push(AcquisitionComponent {
                        entity_id: Id128(legal_entity_vid(book_id, comp_entity).0.to_be_bytes()),
                        account_id: account_vid(book_id, comp_account).0,
                        side: comp_side,
                        mantissa: comp_amount.mantissa,
                        label: comp_label,
                    });
                }
            }
            Some(_) => return Err(usage("`components` must be an array of objects", FIX)),
        }
        let spec = AcquisitionAllocationSpec {
            parent_entity,
            subsidiary_entity,
            acquisition_date,
            unit_id: unit.0,
            ownership_bps,
            consideration_mantissa: consideration.mantissa,
            historical_equity_mantissa: historical_equity.mantissa,
            goodwill_account_id,
            goodwill_mantissa: goodwill.mantissa,
            components,
            evidence_oid,
        };
        parsed = Some((
            parent_code,
            subsidiary_code,
            goodwill_account_code,
            unit_code,
            spec,
        ));
        Ok(())
    })?;
    let (parent_code, subsidiary_code, goodwill_account_code, unit_code, spec) = parsed
        .ok_or_else(|| Fail::Internal("acquisition allocation missing after admission".into()))?;
    let key = args.flag("--key").map_or_else(
        || {
            format!(
                "acq-alloc:{parent_code}:{subsidiary_code}:{}:{unit_code}",
                spec.acquisition_date.render()
            )
        },
        str::to_string,
    );
    let recorded =
        book.record_acquisition_allocation(&spec, who, key.as_bytes(), &capability)??;
    let units = &book.context().units;
    let unit = UnitId(recorded.control.spec.unit_id);
    let consideration_str = render_amount(
        Amount {
            unit,
            mantissa: recorded.control.spec.consideration_mantissa,
        },
        units,
    )?;
    let historical_str = render_amount(
        Amount {
            unit,
            mantissa: recorded.control.spec.historical_equity_mantissa,
        },
        units,
    )?;
    let goodwill_str = render_amount(
        Amount {
            unit,
            mantissa: recorded.control.spec.goodwill_mantissa,
        },
        units,
    )?;
    let evidence_hex = format!(
        "D:{}",
        fa_journal::evidence::hex(&recorded.control.spec.evidence_oid.0)
    );
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "acquisition_allocation_recorded",
        vec![
            ("parent", s(&parent_code)),
            ("subsidiary", s(&subsidiary_code)),
            ("acquisition_date", s(recorded.control.spec.acquisition_date.render())),
            ("unit", s(&unit_code)),
            (
                "ownership_bps",
                Json::Int(i128::from(recorded.control.spec.ownership_bps)),
            ),
            ("consideration", s(&consideration_str)),
            ("historical_equity", s(&historical_str)),
            (
                "goodwill_account",
                goodwill_account_code.as_deref().map_or(Json::Null, s),
            ),
            ("goodwill", s(&goodwill_str)),
            (
                "components",
                Json::Int(recorded.control.spec.components.len() as i128),
            ),
            ("evidence", s(&evidence_hex)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control.entry.vid.0)),
            ),
            (
                "recorded_at",
                Json::Int(i128::from(recorded.control.recorded_at.0)),
            ),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "acquisition allocation {parent_code} -> {subsidiary_code} ({}) consideration {consideration_str}, historical equity {historical_str}, goodwill {goodwill_str} ({} components, evidence {evidence_hex}, control entry {:032x}, recorded at {}){}",
            recorded.control.spec.acquisition_date.render(),
            recorded.control.spec.components.len(),
            recorded.control.entry.vid.0,
            recorded.control.recorded_at.0,
            if recorded.already_recorded {
                "; already recorded, nothing new was written"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// List admitted acquisition-date consolidation allocations at `known_at` (or HEAD).
fn entity_acquisition_allocations(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "entity acquisition-allocations takes no positional arguments",
            "fa entity acquisition-allocations [--as-known-at HEAD|<seq>] --json",
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let book = ctx
        .books
        .open_admitted_unstamped(args, |book| admit_read(book, who, &cap))?;
    let (known_at, _) = known_at_read_flag(args, &book, &ctx.out, &cap)?;
    reject_future_whole_book_prefix(&book, &cap, known_at)?;
    let seq = match known_at {
        Some(s) => s,
        None => book.head(&cap)??,
    };
    ctx.out.at_prefix(&book, seq);
    let controls = book.acquisition_allocations_at(Some(seq), &cap)??;
    let rea = book.rea_snapshot(&cap, Some(seq))??;
    let entity_codes: BTreeMap<Id128, String> = rea
        .legal_entities
        .values()
        .map(|e| (Id128(e.vid.0.to_be_bytes()), e.code.clone()))
        .collect();
    let account_codes: BTreeMap<u128, String> = book
        .accounts_at(seq, &cap)??
        .into_iter()
        .map(|a| (a.vid.0, a.code))
        .collect();
    let units = &book.context().units;
    let mut rows = Vec::with_capacity(controls.len());
    let mut human = Vec::with_capacity(controls.len());
    for ctrl in &controls {
        let sp = &ctrl.spec;
        let parent = entity_codes
            .get(&sp.parent_entity)
            .cloned()
            .unwrap_or_else(|| sp.parent_entity.to_hex());
        let subsidiary = entity_codes
            .get(&sp.subsidiary_entity)
            .cloned()
            .unwrap_or_else(|| sp.subsidiary_entity.to_hex());
        let unit = UnitId(sp.unit_id);
        let unit_code = registered_unit_code(unit, units)?;
        let consideration = render_amount(
            Amount {
                unit,
                mantissa: sp.consideration_mantissa,
            },
            units,
        )?;
        let historical_equity = render_amount(
            Amount {
                unit,
                mantissa: sp.historical_equity_mantissa,
            },
            units,
        )?;
        let goodwill = render_amount(
            Amount {
                unit,
                mantissa: sp.goodwill_mantissa,
            },
            units,
        )?;
        let goodwill_account = sp.goodwill_account_id.map(|id| {
            account_codes
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("{id:032x}"))
        });
        let evidence = format!("D:{}", fa_journal::evidence::hex(&sp.evidence_oid.0));
        human.push(format!(
            "{parent} -> {subsidiary} {} ({} bps) consideration {consideration} equity {historical_equity} goodwill {goodwill}",
            sp.acquisition_date.render(),
            sp.ownership_bps
        ));
        rows.push(obj(vec![
            ("parent", s(&parent)),
            ("subsidiary", s(&subsidiary)),
            ("acquisition_date", s(sp.acquisition_date.render())),
            ("unit", s(&unit_code)),
            ("ownership_bps", Json::Int(i128::from(sp.ownership_bps))),
            ("consideration", s(&consideration)),
            ("historical_equity", s(&historical_equity)),
            (
                "goodwill_account",
                goodwill_account.as_deref().map_or(Json::Null, s),
            ),
            ("goodwill", s(&goodwill)),
            ("components", Json::Int(sp.components.len() as i128)),
            ("evidence", s(&evidence)),
            ("control_entry", s(format!("{:032x}", ctrl.entry.vid.0))),
            ("recorded_at", Json::Int(i128::from(ctrl.recorded_at.0))),
        ]));
    }
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "acquisition_allocations",
        vec![
            ("known_at", Json::Int(i128::from(seq.0))),
            ("allocations", Json::Arr(rows)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

/// `fa party identifiers <code> --identifier <name>=<value>... --key <change>`
/// (plan §4.5, §14.4): replace a party's identifier set (bank routing and
/// account numbers, tax ids). Changing a vendor's bank details is the
/// business-email-compromise vector, so the change is named by the caller's
/// --key (no default: one derived from the values would leak them, one
/// derived from the code would collide across changes), every value is
/// sealed with the book's key and never echoed, and the change needs
/// schema_change authority. `--clear` removes every identifier.
fn party_identifiers(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str = "fa party identifiers <party code> --identifier <name>=<value>... --key <change-id>   (or --clear --key <change-id>)";
    let [_, _, target] = args.positional.as_slice() else {
        return Err(usage("party identifiers needs one party code", FIX));
    };
    let key = match args.flag_all("--key").as_slice() {
        [key] if !key.is_empty() => *key,
        _ => {
            return Err(usage(
                "party identifiers needs exactly one --key naming the change (for example chg-2026-03-17)",
                FIX,
            ));
        }
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    for raw in args.flag_all("--identifier") {
        let Some((name, value)) = raw
            .split_once('=')
            .filter(|(name, value)| !name.is_empty() && !value.is_empty())
        else {
            // Never echo the value: it may be a bank account number.
            return Err(usage("an --identifier is not <name>=<value>", FIX));
        };
        pairs.push((name.to_string(), value.to_string()));
    }
    if pairs.is_empty() != args.switch("--clear") {
        return Err(usage(
            "give the new identifier set with --identifier <name>=<value>..., or --clear to remove every identifier",
            FIX,
        ));
    }
    pairs.sort();
    if let Some(pair) = pairs.windows(2).find(|w| w[0].0 == w[1].0) {
        return Err(usage(
            format!("identifier `{}` is given twice", pair[0].0),
            FIX,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        Ok(())
    })?;
    let party_vid = party_vid_arg(book.context().book_id, target);
    let mut identifiers = Vec::with_capacity(pairs.len());
    for (name, value) in &pairs {
        identifiers.push((name.clone(), book.seal_text(value)?));
    }
    let update = fa_model::PartyIdentifierUpdate {
        party_vid,
        identifiers,
    };
    let date = date_flag(args, DateDay(0))?;
    let recorded =
        book.update_party_identifiers(&update, who, date, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "party_identifiers", target, &recorded)
}

/// Bind an external system's identifier to a party, legal entity or
/// instrument (plan §4.5): the id another system knows it by, sealed with
/// the book's key. One (system, id) names one vertex; the default key names
/// the target and system, never the sealed id. The target is a code, refused
/// when it names more than one kind, or a 32-hex vertex id.
fn party_bind(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const FIX: &str =
        "fa party bind <party|entity|instrument code> --external-id <system>:<id> [--key K]";
    let [_, _, target] = args.positional.as_slice() else {
        return Err(usage("party bind needs one target code", FIX));
    };
    let raw = match args.flag_all("--external-id").as_slice() {
        [one] => *one,
        _ => return Err(usage("party bind takes exactly one --external-id", FIX)),
    };
    let (system, id) = raw
        .split_once(':')
        .filter(|(system, id)| !system.is_empty() && !id.is_empty())
        // The id is sealed once recorded; a malformed one is not echoed.
        .ok_or_else(|| usage("--external-id is not <system>:<id>", FIX))?;
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change", "read"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        Ok(())
    })?;
    // Codes are unique within a kind, not across kinds: when read authority is
    // held, disambiguate across party, legal entity and instrument; a
    // schema-change-only token falls back to deterministic vertex addressing
    // without observing the REA snapshot.
    let wanted = u128::from_str_radix(target, 16)
        .ok()
        .filter(|_| target.len() == 32)
        .map(VId);
    let target_vid = match book.rea_snapshot(&capability, None)? {
        Ok(rea) => {
            let named = |code: &str, vid: VId| wanted.map_or(code == *target, |w| w == vid);
            let found: Vec<(&str, VId)> = rea
                .parties
                .values()
                .filter(|p| named(&p.code, p.vid))
                .map(|p| ("party", p.vid))
                .chain(
                    rea.legal_entities
                        .values()
                        .filter(|e| named(&e.code, e.vid))
                        .map(|e| ("legal entity", e.vid)),
                )
                .chain(
                    rea.instruments
                        .values()
                        .filter(|i| named(&i.code, i.vid))
                        .map(|i| ("instrument", i.vid)),
                )
                .collect();
            match found.as_slice() {
                [] => {
                    return Err(usage(
                        format!("no party, legal entity or instrument `{target}` in this book"),
                        "fa party list, fa entity list or fa instrument list names them",
                    ));
                }
                [(_, vid)] => *vid,
                many => {
                    let kinds = many
                        .iter()
                        .map(|(kind, vid)| format!("{kind} {:032x}", vid.0))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(usage(
                        format!("`{target}` names more than one target: {kinds}"),
                        format!("fa party bind <vertex id> --external-id {system}:<id>"),
                    ));
                }
            }
        }
        Err(_) => wanted.unwrap_or_else(|| fa_model::party_vid(book.context().book_id, target)),
    };
    let key = args
        .flag("--key")
        .map_or_else(|| format!("bind:{target}:{system}"), str::to_string);
    let binding = ExternalIdBinding {
        target_vid,
        external_id: ExternalId {
            system: system.to_string(),
            id: book.seal_text(id)?,
        },
    };
    let date = date_flag(args, DateDay(0))?;
    let recorded = book.bind_external_id(&binding, who, date, key.as_bytes(), &capability)??;
    emit_recorded(&ctx.out, &book, "external_id", target, &recorded)
}
