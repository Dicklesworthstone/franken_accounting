//! Ops for chapter 01, The journal, each named `journal.<op>`:
//!
//! - `journal.book`: a scripted book on the fa-reference oracle, wider than the shared
//!   `ledger` op: legal entities, availability limits, two-phase holds and their
//!   resolutions, timed holds with ticks and the expiry sweep, and atomic batches with
//!   their idempotent retries.
//! - `journal.policy`: one proposal judged by the production authority laws: fa-policy
//!   admission and segregation of duties, fa-registry's admissibility matrix and SoD rows,
//!   and approvals bound to fa-model's BLAKE3 proposal digest.
//! - `journal.lineage`: a correction chain judged by fa-palimpsest (paired replacement,
//!   reversal ancestry, reclassification) over entries sealed by fa-model, and both
//!   readings of the books from `explain_lineage` at every commit.

use std::collections::{BTreeMap, BTreeSet};

use fa_reference::{Account, BatchVerdict, Intent, Leg, Limit, Oracle, Resolve, Settle, Side, Verdict};
use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};

use crate::R;
use crate::json::{Json, Out};

pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    match op {
        "journal.book" => Some(book(req, out)),
        "journal.policy" => Some(policy(req, out)),
        "journal.lineage" => Some(lineage(req, out)),
        _ => None,
    }
}

fn index(v: i64, what: &str) -> Result<usize, String> {
    usize::try_from(v).map_err(|_| format!("{what} is negative"))
}

// ---------------------------------------------------------------- journal.book

fn side_of(l: &Json) -> Side {
    match l.str("side").unwrap_or("D") {
        "C" | "credit" | "Credit" => Side::Credit,
        _ => Side::Debit,
    }
}

fn intent_of(step: &Json) -> Result<Intent, String> {
    let mut legs = Vec::new();
    for l in step.arr("legs") {
        legs.push(Leg {
            side: side_of(l),
            account: l.str("account").ok_or("leg without account")?.into(),
            unit: u32::try_from(l.int("unit").unwrap_or(0)).map_err(|_| "bad unit")?,
            entity: l.str("entity").map(str::to_string),
            mantissa: l.i128("m").ok_or("leg without mantissa `m`")?,
        });
    }
    let ops = match step.get("ops") {
        Some(Json::Arr(items)) => items
            .iter()
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect(),
        _ => vec!["post".to_string()],
    };
    let resolves = match step.get("resolves") {
        None | Some(Json::Null) => None,
        Some(r) => Some(Resolve {
            target: index(r.int("target").ok_or("resolves without target")?, "target")?,
            posts: match r.get("posts") {
                Some(Json::Arr(items)) => Some(
                    items
                        .iter()
                        .map(|i| {
                            i.as_i128()
                                .and_then(|v| u16::try_from(v).ok())
                                .ok_or("bad posts ordinal")
                        })
                        .collect::<Result<Vec<u16>, _>>()?,
                ),
                _ => None,
            },
        }),
    };
    let mut settles = Vec::new();
    for s in step.arr("settles") {
        settles.push(Settle {
            leg: index(s.int("leg").ok_or("settle without leg")?, "leg")?,
            target: index(s.int("target").ok_or("settle without target")?, "target")?,
            ordinal: index(s.int("ordinal").ok_or("settle without ordinal")?, "ordinal")?,
            mantissa: s.i128("m").ok_or("settle without `m`")?,
        });
    }
    Ok(Intent {
        class: step.str("class").unwrap_or("Original").into(),
        date: crate::day(step.str("date").ok_or("post without date")?)?,
        discriminator: None,
        legs,
        key: step.str("key").unwrap_or("").as_bytes().to_vec(),
        ops,
        approvals: index(step.int("approvals").unwrap_or(0), "approvals")?,
        reverses: step.int("reverses").map(|r| index(r, "reverses")).transpose()?,
        supersession_reason: u16::try_from(step.int("reason").unwrap_or(1)).map_err(|_| "bad reason")?,
        resolves,
        settles,
    })
}

fn transition_of(to: &str) -> Result<PeriodTransition, String> {
    Ok(match to {
        "open" => PeriodTransition::Open,
        "soft_close" => PeriodTransition::SoftClose,
        "close" => PeriodTransition::Close,
        "lock" => PeriodTransition::Lock,
        "reopen" => PeriodTransition::Reopen {
            to: PeriodState::Open,
        },
        "reopen_soft" => PeriodTransition::Reopen {
            to: PeriodState::SoftClosed,
        },
        other => return Err(format!("unknown transition `{other}`")),
    })
}

fn verdict(out: &mut Out, v: &Verdict) {
    match v {
        Verdict::Posted { index, period } => {
            out.s("verdict", "posted").n("index", *index as i64).s("period", period);
        }
        Verdict::Recorded { index } => {
            out.s("verdict", "recorded").n("index", *index as i64);
        }
        Verdict::Refused { code } => {
            out.s("verdict", "refused").s("code", code);
        }
    }
}

fn indices(out: &mut Out, list: &[usize]) {
    out.arr_at("indices");
    for i in list {
        out.item_n(*i as i64);
    }
    out.end_arr();
}

/// A scripted book on the oracle. Steps run in order; each reports its verdict. A batch
/// posts all of its members or none of them; a tick journals time evidence; a sweep
/// expires the timed holds the latest tick has reached.
fn book(req: &Json, out: &mut Out) -> R {
    let fy = i32::try_from(req.int("fy").unwrap_or(2026)).map_err(|_| "bad fy")?;
    let calendar = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let mut o = Oracle::new(calendar);
    for a in req.arr("accounts") {
        let code = a.str("code").ok_or("account without code")?;
        o.add_account(Account {
            code: code.into(),
            is_leaf: a.bool("leaf").unwrap_or(true),
            unit: a.int("unit").map(|u| u32::try_from(u).unwrap_or(u32::MAX)),
        });
        if let Some(limit) = a.get("limit") {
            o.set_limit(
                code,
                Limit {
                    normal: if limit.str("normal") == Some("C") { Side::Credit } else { Side::Debit },
                    lower: limit.i128("lower"),
                    upper: limit.i128("upper"),
                    per_period: limit.bool("per_period").unwrap_or(false),
                },
            );
        }
    }
    o.create_periods(fy);
    let entities: Vec<&str> = req.arr("entities").iter().filter_map(Json::as_str).collect();
    if !entities.is_empty() {
        o.declare_entities(&entities);
    }

    out.arr_at("steps");
    for step in req.arr("steps") {
        out.obj();
        let t = step.str("t").unwrap_or("post");
        out.s("t", t);
        match t {
            "period" => {
                let code = step.str("period").ok_or("period step without period")?;
                out.s("period", code);
                match o.transition(code, transition_of(step.str("to").unwrap_or(""))?) {
                    Ok((from, to)) => {
                        out.s("verdict", "transitioned")
                            .s("from", crate::state_name(from))
                            .s("to", crate::state_name(to));
                    }
                    Err(code) => {
                        out.s("verdict", "refused").s("code", code);
                    }
                }
            }
            "batch" => {
                let key = step.str("key").unwrap_or("").as_bytes().to_vec();
                let mut members = Vec::new();
                for m in step.arr("members") {
                    members.push(intent_of(m)?);
                }
                out.n("members", members.len() as i64);
                match o.post_batch(&key, &members) {
                    BatchVerdict::Posted { indices: list } => {
                        out.s("verdict", "posted");
                        indices(out, &list);
                    }
                    BatchVerdict::Recorded { indices: list } => {
                        out.s("verdict", "recorded");
                        indices(out, &list);
                    }
                    BatchVerdict::Refused { member, code } => {
                        out.s("verdict", "refused")
                            .s("code", code)
                            .opt_n("member", member.map(|m| m as i64));
                    }
                }
            }
            "tick" => {
                let ns = u64::try_from(step.i128("ns").ok_or("tick without ns")?)
                    .map_err(|_| "tick ns out of range")?;
                match o.record_tick(ns) {
                    Ok(i) => {
                        out.s("verdict", "recorded").n("tick", i as i64);
                    }
                    Err(code) => {
                        out.s("verdict", "refused").s("code", code);
                    }
                }
            }
            "sweep" => {
                let max = index(step.int("max").unwrap_or(64), "max")?;
                match o.sweep_batch(max) {
                    Ok(Some(batch)) => {
                        out.s("verdict", "swept").big("tick", i128::from(batch.tick));
                        out.arr_at("expired");
                        for (hold, resolution) in &batch.expired {
                            out.obj()
                                .n("hold", *hold as i64)
                                .n("resolution", *resolution as i64)
                                .end_obj();
                        }
                        out.end_arr().n("remaining", batch.remaining_due as i64);
                    }
                    Ok(None) => {
                        out.s("verdict", "nothing_due");
                    }
                    Err(code) => {
                        out.s("verdict", "refused").s("code", code);
                    }
                }
            }
            _ => {
                let intent = intent_of(step)?;
                let v = match step.i128("timeout_ns") {
                    Some(ns) => o.post_timed(
                        &intent,
                        u64::try_from(ns).map_err(|_| "timeout out of range")?,
                    ),
                    None => o.post(&intent),
                };
                verdict(out, &v);
            }
        }
        out.end_obj();
    }
    out.end_arr();

    let entries = o.entries();
    if req.bool("journal") != Some(false) {
        out.arr_at("journal");
        for (i, e) in entries.iter().enumerate() {
            out.obj()
                .n("index", i as i64)
                .s("class", &e.class)
                .s("date", &e.date.render())
                .s("period", &e.period)
                .s("key", &String::from_utf8_lossy(&e.key));
            out.opt_n("reverses", e.reverses.map(|r| r as i64));
            out.opt_n("resolves", e.resolves.map(|r| r as i64));
            if e.class == "Pending" {
                match o.deadline(i) {
                    Some(d) => out.big("deadline", i128::from(d)),
                    None => out.null("deadline"),
                };
            }
            out.arr_at("legs");
            for l in &e.legs {
                out.obj()
                    .s("side", if l.side == Side::Debit { "D" } else { "C" })
                    .s("account", &l.account)
                    .n("unit", i64::from(l.unit))
                    .opt_s("entity", l.entity.as_deref())
                    .big("m", l.mantissa)
                    .end_obj();
            }
            out.end_arr().end_obj();
        }
        out.end_arr();
    }
    out.n("entries", entries.len() as i64);

    // Holds that are still pending (no resolution yet), and those the latest tick has reached.
    let resolved: BTreeSet<usize> = entries.iter().filter_map(|e| e.resolves).collect();
    out.arr_at("open_holds");
    for (i, e) in entries.iter().enumerate() {
        if e.class == "Pending" && !resolved.contains(&i) {
            out.item_n(i as i64);
        }
    }
    out.end_arr();
    out.arr_at("due");
    for h in o.due() {
        out.item_n(h as i64);
    }
    out.end_arr();
    match o.latest_tick() {
        Some(t) => out.big("now", i128::from(t)),
        None => out.null("now"),
    };

    let horizon = DateDay::from_ymd(fy + 1, 12, 31).map_err(|e| format!("{e:?}"))?;
    out.arr_at("tb");
    for ((account, unit), cell) in &o.stock_known(horizon, o.known()) {
        out.obj()
            .s("account", account)
            .n("unit", i64::from(*unit))
            .big("debits", cell.debits.to_i128().unwrap_or(0))
            .big("credits", cell.credits.to_i128().unwrap_or(0))
            .n("entries", cell.entry_count as i64)
            .end_obj();
    }
    out.end_arr();

    if let Some(period) = req.str("entity_period") {
        out.arr_at("by_entity");
        for ((account, unit, entity), cell) in &o.fold_by_entity(period) {
            out.obj()
                .s("account", account)
                .n("unit", i64::from(*unit))
                .opt_s("entity", entity.as_deref())
                .big("debits", cell.debits.to_i128().unwrap_or(0))
                .big("credits", cell.credits.to_i128().unwrap_or(0))
                .n("entries", cell.entry_count as i64)
                .end_obj();
        }
        out.end_arr();
    }

    let limited: Vec<&str> = req.arr("availability").iter().filter_map(Json::as_str).collect();
    if !limited.is_empty() {
        out.arr_at("availability");
        for account in limited {
            let a = o.availability(account);
            out.obj()
                .s("account", account)
                .big("debits_posted", a.debits_posted.to_i128().unwrap_or(0))
                .big("credits_posted", a.credits_posted.to_i128().unwrap_or(0))
                .big("debits_pending", a.debits_pending.to_i128().unwrap_or(0))
                .big("credits_pending", a.credits_pending.to_i128().unwrap_or(0))
                .n("generation", a.generation as i64)
                .end_obj();
        }
        out.end_arr();
    }
    Ok(())
}

// ---------------------------------------------------------------- shared: sealed entries

use fa_model::entry::SCHEMA_MINOR;
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128, LegPayload, Oid, SealKey,
    domain_digest,
};

/// The key the page seals entry descriptions under. A description is an erasable field: the
/// digests commit to its sealed form, so it can be erased later without breaking a digest.
const SEAL: SealKey = SealKey([0x5e; 32]);

fn book_id(name: &str) -> Id128 {
    let d = domain_digest(b"fa:web:book:v1", &[name.as_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    Id128(id)
}

fn hex(bytes: &[u8]) -> String {
    crate::hex(bytes)
}

fn class_named(name: &str) -> Result<EntryClass, String> {
    EntryClass::ALL
        .iter()
        .find(|(_, n, _)| *n == name)
        .map(|(tag, _, _)| EntryClass(*tag))
        .ok_or_else(|| format!("unknown class `{name}`"))
}

struct LegIn {
    side: fa_money::Side,
    account: String,
    unit: fa_money::UnitId,
    m: i128,
}

fn legs_in(list: &[Json]) -> Result<Vec<LegIn>, String> {
    let mut legs = Vec::new();
    for l in list {
        legs.push(LegIn {
            side: match l.str("side").unwrap_or("D") {
                "C" => fa_money::Side::Credit,
                _ => fa_money::Side::Debit,
            },
            account: l.str("account").ok_or("leg without account")?.to_string(),
            unit: fa_money::UnitId(u32::try_from(l.int("unit").unwrap_or(0)).map_err(|_| "bad unit")?),
            m: l.i128("m").ok_or("leg without `m`")?,
        });
    }
    Ok(legs)
}

fn leg_payloads(book: Id128, legs: &[LegIn]) -> Vec<LegPayload> {
    legs.iter()
        .map(|l| {
            LegPayload::simple(
                l.side,
                fa_model::account_vid(book, &l.account),
                fa_money::Amount::new(l.unit, l.m),
            )
        })
        .collect()
}

/// A proposal as the kernel would receive it: canonical, with its description sealed and
/// one evidence reference, prepared by `principal` under idempotency key `key`.
fn proposal(
    book: Id128,
    class: EntryClass,
    date: DateDay,
    description: &str,
    principal: &str,
    key: &str,
    legs: Vec<LegPayload>,
    supersession: Vec<fa_model::Supersession>,
) -> Result<EntryPayload, String> {
    let unit_totals = EntryPayload::fold_unit_totals(&legs).map_err(|e| e.to_string())?;
    let seed = domain_digest(b"fa:web:entry:v1", &[&book.0, key.as_bytes()]);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&seed[..24]);
    Ok(EntryPayload {
        schema_minor: SCHEMA_MINOR,
        book_id: book,
        branch_id: Id128::TRUNK,
        class,
        effective_date: date,
        document_date: None,
        description: Erasable::seal(&description.to_string(), None, &SEAL, seed, nonce),
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(b"fa:web:intent:v1", &[key.as_bytes()])),
            intent_kind: 1,
        },
        principal_ref: fa_model::principal_vid(principal),
        session_ref: None,
        evidence: vec![EvidenceRef {
            document_oid: Oid(domain_digest(b"fa:web:document:v1", &[key.as_bytes()])),
            doc_commit: domain_digest(b"fa:web:doc-commit:v1", &[key.as_bytes()]),
            role: 1,
        }],
        supersession,
        pending: None,
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    })
}

// ---------------------------------------------------------------- journal.policy

/// One proposal through the production authority checks, in the posting kernel's order:
/// admission of the preparer's capability, the admissibility matrix cell for the class in
/// the period's state, each approval's binding to the proposal digest, and the SoD rule.
/// Every gate is evaluated and reported; the kernel itself stops at the first refusal.
fn policy(req: &Json, out: &mut Out) -> R {
    use fa_policy::{
        Approval, Approver, Capability, Denial, Op, OperatorKind, Party, Profile, Steward,
    };
    use fa_registry::{Admissibility, Decision, EntryClasses};

    let book = book_id("journal-policy");
    let class_name = req.str("class").unwrap_or("Adjusting");
    let class = class_named(class_name)?;
    let state = PeriodState::from_name(req.str("state").unwrap_or("Open"))
        .ok_or("unknown period state")?;
    let date = crate::day(req.str("date").unwrap_or("2026-03-31"))?;
    let usd = crate::units().lookup("USD").ok_or("USD is not registered")?;
    let epoch = 1u64;

    // Names travel in messages as 32-hex-digit principal vids; the page reads them by name.
    let mut names: Vec<(String, String)> = Vec::new();
    for who in std::iter::once(req.get("preparer"))
        .flatten()
        .chain(req.arr("approvers").iter())
    {
        if let Some(name) = who.str("name") {
            let hexed = format!("{:032x}", fa_model::principal_vid(name).0);
            if !names.iter().any(|(_, h)| *h == hexed) {
                names.push((name.to_string(), hexed));
            }
        }
    }

    let ops_of = |list: &[Json]| -> Result<Vec<Op>, String> {
        list.iter()
            .map(|o| {
                let n = o.as_str().ok_or("op is not a string")?;
                Op::from_name(n).ok_or_else(|| format!("unknown op `{n}`"))
            })
            .collect()
    };
    let profile_of = |p: Option<&str>| match p.unwrap_or("Human") {
        "Agent" => Profile::Agent,
        "System" => Profile::System,
        _ => Profile::Human,
    };

    // The proposal the approvers saw, and the one presented at commit (edited when asked).
    let p = req.get("preparer").ok_or("no preparer")?;
    let preparer_name = p.str("name").ok_or("preparer without name")?;
    let legs_seen = legs_in(req.arr("legs"))?;
    let legs_now = match req.get("legs_now") {
        Some(Json::Arr(list)) => legs_in(list)?,
        _ => legs_in(req.arr("legs"))?,
    };
    let description = req.str("description").unwrap_or("Adjusting entry");
    let key = req.str("key").unwrap_or("adj-1");
    let seen = proposal(
        book,
        class,
        date,
        description,
        preparer_name,
        key,
        leg_payloads(book, &legs_seen),
        Vec::new(),
    )?;
    let now = proposal(
        book,
        class,
        date,
        description,
        preparer_name,
        key,
        leg_payloads(book, &legs_now),
        Vec::new(),
    )?;
    now.validate().map_err(|e| format!("proposal: {e}"))?;
    let digest_seen = seen.proposal_digest().map_err(|e| e.to_string())?;
    let digest_now = now.proposal_digest().map_err(|e| e.to_string())?;
    out.s("digest", &hex(&digest_now))
        .s("digest_approved", &hex(&digest_seen));

    let deny = |out: &mut Out, d: &Denial, names: &[(String, String)]| {
        let mut message = d.message();
        for (name, hexed) in names {
            message = message.replace(hexed.as_str(), name);
        }
        out.b("ok", false)
            .s("code", d.code())
            .s("kind", d.kind())
            .s("message", &message)
            .s("fix", &d.fix())
            .s("text_by", "fa-policy");
    };

    // The preparer's capability, as the steward would issue it.
    let preparer_vid = fa_model::principal_vid(preparer_name);
    let preparer_ops = ops_of(p.arr("ops"))?;
    let mut cap = Capability::new(
        preparer_vid,
        profile_of(p.str("profile")),
        &preparer_ops,
        fa_model::principal_vid("steward"),
    )
    .map_err(|e| format!("the preparer's capability cannot be issued: {e:?}"))?;
    if p.str("operator") == Some("Agent") {
        cap = cap
            .with_operator_kind(OperatorKind::Agent)
            .map_err(|e| format!("the preparer's capability cannot be issued: {e:?}"))?;
    }
    if let Some(ceiling) = p.i128("ceiling") {
        cap = cap
            .with_ceiling(usd, ceiling)
            .map_err(|e| format!("bad ceiling: {e:?}"))?;
    }
    out.obj_at("preparer")
        .s("name", preparer_name)
        .s("vid", &format!("{:032x}", preparer_vid.0))
        .s("profile", cap.profile().name())
        .s("sod_profile", cap.sod_profile().name());
    out.arr_at("ops");
    for op in &preparer_ops {
        out.item_s(op.name());
    }
    out.end_arr().end_obj();

    let mut first: Option<String> = None;
    let fail = |gate: &str, first: &mut Option<String>| {
        if first.is_none() {
            *first = Some(gate.to_string());
        }
    };

    out.arr_at("gates");

    // 1. Admission (fa-policy `admit_base_for_post`): before any read of the book.
    let pairs: Vec<(fa_money::UnitId, i128)> = legs_now.iter().map(|l| (l.unit, l.m)).collect();
    let admit_intent = fa_policy::Intent {
        principal: preparer_vid,
        trunk: true,
        op: Op::Post,
        book,
        legs: &pairs,
    };
    out.obj().s("gate", "admission").s("by", "fa_policy::admit_base_for_post");
    match fa_policy::admit_base_for_post(&cap, &admit_intent) {
        Ok(()) => {
            out.b("ok", true);
        }
        Err(d) => {
            deny(out, &d, &names);
            fail("admission", &mut first);
        }
    }
    out.end_obj();

    // 2. The period law: the admissibility matrix cell for this class in this state.
    let classes = EntryClasses::embedded().map_err(|e| e.to_string())?;
    let matrix = Admissibility::embedded(&classes).map_err(|e| e.to_string())?;
    out.obj()
        .s("gate", "period")
        .s("by", "registries/admissibility.toml")
        .s("state", state.name());
    let mut matrix_approvals = 0u8;
    match matrix.decide_disposition(class_name, state, false) {
        Some(Decision::Admit) => {
            out.s("cell", "admit").b("ok", true);
        }
        Some(Decision::With { op, approvals }) => {
            matrix_approvals = approvals;
            out.s("cell", &format!("with:{op}{}", if approvals > 0 { format!(",{approvals}") } else { String::new() }))
                .s("op", &op)
                .n("needs", i64::from(approvals));
            let needed = Op::from_name(&op).ok_or("matrix names an unknown op")?;
            match fa_policy::require(
                &cap,
                needed,
                &format!("`{class_name}` in a {} period", state.name()),
            ) {
                Ok(()) => {
                    out.b("ok", true);
                }
                Err(d) => {
                    deny(out, &d, &names);
                    fail("period", &mut first);
                }
            }
        }
        Some(Decision::Refuse) | None => {
            // fa-journal is not compiled into the page, so this rebuilds its period-law
            // refusal (crates/fa-journal/src/post.rs, the `Decision::Refuse` arm) from the
            // same matrix: the message and the lawful routes its fix lists.
            let period = format!("FY{}-P{:02}", date.year(), date.month());
            let fix = if state == PeriodState::Future {
                format!("open period `{period}` first: fa period open {period}")
            } else {
                let posted = |c: &str| {
                    !matches!(c, "Migration" | "Allocation" | "Revaluation")
                        && [
                            "Reclassification",
                            "PriorPeriodAdjustment",
                            "Revision",
                            "Restatement",
                            "Original",
                            "Adjusting",
                            "Reversal",
                            "Pending",
                            "Resolution",
                            "Closing",
                        ]
                        .contains(&c)
                };
                let postings: Vec<String> = matrix
                    .admitting(state, false)
                    .into_iter()
                    .filter(|(c, _)| posted(c) && *c != "Resolution" && matrix.note(c, state) != Some("case"))
                    .map(|(c, d)| match d {
                        Decision::With { op, approvals: 0 } => format!("{c} (with `{op}`)"),
                        Decision::With { op, approvals: 1 } => format!("{c} (with `{op}` and 1 approval)"),
                        Decision::With { op, approvals } => format!("{c} (with `{op}` and {approvals} approvals)"),
                        Decision::Admit | Decision::Refuse => c.to_string(),
                    })
                    .collect();
                let releases: Vec<String> = matrix
                    .admitting(state, true)
                    .into_iter()
                    .filter(|(c, _)| *c == "Resolution" && posted(c))
                    .map(|(c, _)| format!("{c} releases"))
                    .collect();
                let name = state.name();
                let mut fix = format!(
                    "keep the entry's true effective date; never re-date it to escape the period law: {}",
                    match (postings.is_empty(), releases.is_empty()) {
                        (false, _) => format!("a {name} period admits {}", postings.join(", ")),
                        (true, false) => format!(
                            "a {name} period admits no posting class in this build, only {}",
                            releases.join(", ")
                        ),
                        (true, true) => format!("a {name} period admits no entry in this build"),
                    }
                );
                if class_name == "Reversal" {
                    fix.push_str("; a Reversal may instead be dated in the next Open period (Appendix B Reverse)");
                }
                if matches!(state, PeriodState::Closed | PeriodState::Locked) {
                    fix.push_str(&format!(
                        "; a reopen of a {name} period is case-bound and refused in this build, so correct what it reports through a restatement case: fa case open --kind Restatement --periods <code>, then fa case determine, rehearse and approve <case>, and fa case post <case>"
                    ));
                }
                fix.push_str("; `fa period list --json` shows each period's state");
                fix
            };
            out.s("cell", "refuse")
                .b("ok", false)
                .s("code", "FA-REF-010")
                .s("kind", "period_law")
                .s(
                    "message",
                    &format!("`{class_name}` is not admissible in period `{period}` ({})", state.name()),
                )
                .s("fix", &fix)
                .s("text_by", "fa-journal");
            fail("period", &mut first);
        }
    }
    out.end_obj();

    // 3. Approvals: each is recorded over the digest its approver saw, then bound at commit.
    let mut approvers: Vec<Approver> = Vec::new();
    out.obj()
        .s("gate", "binding")
        .s("by", "fa_policy::Approval::check_binding");
    out.arr_at("approvals");
    let mut binding_ok = true;
    let mut binding_denial: Option<Denial> = None;
    for a in req.arr("approvers") {
        let name = a.str("name").ok_or("approver without name")?;
        let vid = fa_model::principal_vid(name);
        out.obj().s("name", name).s("vid", &format!("{:032x}", vid.0));
        let ops = ops_of(a.arr("ops"))?;
        let issued = Capability::new(vid, profile_of(a.str("profile")), &ops, fa_model::principal_vid("steward"));
        let cap_a = match issued {
            Ok(c) => c,
            Err(e) => {
                // The steward cannot even issue this grant: no approval exists to cite.
                out.s("status", "unissuable")
                    .s("message", &format!("{e}"))
                    .end_obj();
                continue;
            }
        };
        match Approval::by(&cap_a, Op::Approve, book, digest_seen, epoch, 0) {
            Err(e) => {
                out.s("status", "unissuable").s("message", &format!("{e}")).end_obj();
            }
            Ok(Err(d)) => {
                out.s("status", "refused");
                let mut message = d.message();
                for (n, h) in &names {
                    message = message.replace(h.as_str(), n);
                }
                out.s("code", d.code()).s("message", &message).end_obj();
                if binding_denial.is_none() {
                    binding_denial = Some(d);
                }
                binding_ok = false;
            }
            Ok(Ok(approval)) => {
                let record = approval.digest().map_err(|e| e.to_string())?;
                out.s("record", &hex(&record))
                    .s("approved", &hex(&approval.approved_proposal_digest));
                match approval.check_binding(
                    approvers.len(),
                    &approval.approved_proposal_digest,
                    &digest_now,
                    book,
                    epoch,
                ) {
                    Ok(()) => {
                        out.s("status", "binds");
                        approvers.push(Approver::from(&approval));
                    }
                    Err(d) => {
                        out.s("status", "stale").s("code", d.code());
                        if binding_denial.is_none() {
                            binding_denial = Some(d);
                        }
                        binding_ok = false;
                    }
                }
                out.end_obj();
            }
        }
    }
    out.end_arr();
    match &binding_denial {
        None => {
            out.b("ok", binding_ok);
        }
        Some(d) => {
            deny(out, d, &names);
            fail("binding", &mut first);
        }
    }
    out.end_obj();

    // 4. Segregation of duties: the sod_policy.toml rule for this class and state.
    let steward = Steward::embedded().map_err(|e| e.to_string())?;
    let key = fa_policy::sod::posting_key(class_name, state, false);
    let (rule, r) = steward.sod.requirement(&key);
    out.obj()
        .s("gate", "sod")
        .s("by", "fa_policy::Steward::segregate")
        .s("rule", rule)
        .n("approvers", i64::from(r.approvers))
        .n("matrix_approvals", i64::from(matrix_approvals))
        .n("required", i64::from(matrix_approvals.max(r.approvers)))
        .s("approver_op", &r.approver_op)
        .n("agent_human", i64::from(r.agent_prepared_human_approvers))
        .s("cite", &r.cite);
    out.arr_at("profiles");
    for p in &r.approver_profiles {
        out.item_s(p);
    }
    out.end_arr();
    out.arr_at("exclusions");
    for e in &r.exclusions {
        out.item_s(e);
    }
    out.end_arr();
    out.n("bound", approvers.len() as i64);
    match steward.segregate(&key, matrix_approvals, Party::for_capability(preparer_vid, &cap), &approvers) {
        Ok(()) => {
            out.b("ok", true);
        }
        Err(d) => {
            deny(out, &d, &names);
            fail("sod", &mut first);
        }
    }
    out.end_obj();
    out.end_arr();

    out.opt_s("refused_at", first.as_deref());
    out.s("policy_oid", &hex(&steward.policy_oid));
    Ok(())
}

// ---------------------------------------------------------------- journal.lineage

/// A correction chain over one mistaken entry, judged move by move by fa-palimpsest the way
/// the posting kernel calls it, and read back with `explain_lineage` at every commit.
///
/// Moves: `reverse` (a Reversal), `replace` (a Reversal and a Replacement in one commit),
/// `replace_alone` (a Replacement with no Reversal) and `reclassify` (a Reclassification).
/// Each names its `target` by its position in the chain (0 is the original). A move that
/// fails stops the chain; the moves before it stand.
fn lineage(req: &Json, out: &mut Out) -> R {
    use fa_model::{Entry, Supersession, SupersessionKind};
    use fa_palimpsest::{
        PalimpsestError, SupersessionNode, check_target_reversible, explain_lineage,
        is_exact_side_swap, remaining_after_reclassifications, validate_reclassification,
        validate_replacement_pair, validate_unreversed_ancestry,
    };

    let book = book_id("journal-lineage");
    let principal = req.str("principal").unwrap_or("ap-clerk");

    // Commit sequences: fgdb's CommitSeq, reached through fa-palimpsest's public SeqPair.
    let origin = fa_palimpsest::SeqPair {
        source_seq: Default::default(),
        source_marker: [0; 32],
        scratch_seq: Default::default(),
    }
    .source_seq;
    let mut seq = vec![origin];
    let next_seq = |seq: &mut Vec<_>| -> Result<_, String> {
        let last = *seq.last().unwrap_or(&origin);
        let n = last.checked_successor().map_err(|e| e.to_string())?;
        seq.push(n);
        Ok(n)
    };

    // Account codes by vid, to name net positions.
    let mut codes: BTreeMap<u128, String> = BTreeMap::new();
    let mut note_codes = |legs: &[LegIn]| {
        for l in legs {
            codes.insert(fa_model::account_vid(book, &l.account).0, l.account.clone());
        }
    };

    let o = req.get("original").ok_or("no original")?;
    let original_legs = legs_in(o.arr("legs"))?;
    note_codes(&original_legs);
    let original_key = o.str("key").unwrap_or("orig");
    let original = proposal(
        book,
        EntryClass::ORIGINAL,
        crate::day(o.str("date").ok_or("original without date")?)?,
        o.str("description").unwrap_or("Original"),
        principal,
        original_key,
        leg_payloads(book, &original_legs),
        Vec::new(),
    )?
    .seal(Vec::new(), None)
    .map_err(|e| e.to_string())?;
    let first_seq = next_seq(&mut seq)?;
    let mut chain = vec![(
        fa_model::entry_vid(book, principal.as_bytes(), original_key.as_bytes()),
        original,
        first_seq,
    )];
    let root_vid = chain[0].0;

    // Where a message comes from: fa-palimpsest's own error text, or fa-journal's refusal
    // wording rebuilt here (fa-journal is not compiled into the page), or this engine.
    let refusal = |out: &mut Out, code: &str, message: &str, by: &str| {
        out.s("verdict", "refused").s("code", code).s("message", message).s("text_by", by);
    };

    out.arr_at("moves");
    let mut stopped = false;
    for (mi, m) in req.arr("moves").iter().enumerate() {
        if stopped {
            break;
        }
        out.obj().n("move", mi as i64);
        let kind = m.str("kind").ok_or("move without kind")?;
        out.s("kind", kind);
        let date = crate::day(m.str("date").ok_or("move without date")?)?;
        let target_at = index(m.int("target").unwrap_or(0), "target")?;
        let Some((target_vid, target_entry, _)) = chain.get(target_at).cloned() else {
            return Err(format!("move {mi} targets entry {target_at}, which is not in the chain"));
        };
        let target_ref = target_entry.entry_ref(target_vid);
        let reason = u16::try_from(m.int("reason").unwrap_or(2)).map_err(|_| "bad reason")?;
        let key = m.str("key").unwrap_or("move").to_string();
        let description = m.str("description").unwrap_or(kind).to_string();
        let legs = legs_in(m.arr("legs"))?;
        note_codes(&legs);
        let sup = |kind: SupersessionKind| {
            vec![Supersession {
                target: target_ref,
                kind,
                reason_code: reason,
            }]
        };

        // What the kernel reads before admitting a Reversal: the target is a reversible
        // class, and neither it nor any SUPERSEDES ancestor already stands reversed.
        // On failure it names the reversed vid; the callers word it the way fa-journal does.
        let ancestry = |chain: &Vec<(_, Entry, _)>| -> Result<Result<(), u128>, String> {
            let report = explain_lineage(chain, root_vid, None)
                .map_err(|e| e.to_string())?
                .ok_or("the chain lost its root")?;
            let live: BTreeMap<u128, bool> = report.entries.iter().map(|e| (e.vid.0, e.live)).collect();
            let mut nodes = BTreeMap::new();
            let mut reversed = BTreeSet::new();
            for (vid, entry, _) in chain {
                if !live.get(&vid.0).copied().unwrap_or(true) {
                    reversed.insert(*vid);
                }
                let parent = entry.proposal.supersession.iter().find_map(|s| {
                    matches!(
                        s.kind,
                        SupersessionKind::Reclassifies | SupersessionKind::Revises | SupersessionKind::Restates
                    )
                    .then_some(s.target.vid)
                });
                nodes.insert(
                    *vid,
                    SupersessionNode {
                        vid: *vid,
                        class: entry.proposal.class,
                        supersedes: parent,
                    },
                );
            }
            Ok(validate_unreversed_ancestry(&nodes, &reversed, target_vid).map_err(|v| v.0))
        };

        match kind {
            "reverse" | "replace" => {
                if let Err(PalimpsestError::TargetClassNotReversible { class, why, corrective_route }) =
                    check_target_reversible(&target_entry.proposal)
                {
                    refusal(
                        out,
                        "FA-REF-050",
                        &format!("the target is a {class}: {why}; {corrective_route}"),
                        "page",
                    );
                    stopped = true;
                    out.end_obj();
                    continue;
                }
                match ancestry(&chain)? {
                    Err(v) => {
                        // fa-journal refuses a second Reversal by its identity (post.rs,
                        // `identity_conflict`); an ancestor's reversal is worded here.
                        // The Reversal that took the target, for fa-journal's 052 wording.
                        let reversal = chain.iter().find_map(|(vid, e, _)| {
                            (e.proposal.class == EntryClass::REVERSAL
                                && e.proposal.supersession.iter().any(|s| {
                                    s.kind == SupersessionKind::Reverses && s.target.vid.0 == v
                                }))
                            .then_some(vid.0)
                        });
                        match reversal.filter(|_| v == target_vid.0) {
                            Some(by) => refusal(
                                out,
                                "FA-REF-052",
                                &format!("the target is already reversed by entry {by:032x}"),
                                "fa-journal",
                            ),
                            None => refusal(
                                out,
                                "FA-REF-052",
                                &format!("entry {v:032x}, a supersession ancestor of the target, already stands reversed"),
                                "page",
                            ),
                        }
                        stopped = true;
                        out.end_obj();
                        continue;
                    }
                    Ok(()) => {}
                }
                // The reversal: given legs, or the exact side-swap of the target.
                let reversal_legs = match m.get("reversal_legs") {
                    Some(Json::Arr(list)) => {
                        let l = legs_in(list)?;
                        note_codes(&l);
                        leg_payloads(book, &l)
                    }
                    _ => target_entry
                        .proposal
                        .legs
                        .iter()
                        .map(|l| {
                            let mut s = l.clone();
                            s.side = match l.side {
                                fa_money::Side::Debit => fa_money::Side::Credit,
                                fa_money::Side::Credit => fa_money::Side::Debit,
                            };
                            s
                        })
                        .collect(),
                };
                let rev_key = format!("{key}-reversal");
                let reversal = proposal(
                    book,
                    EntryClass::REVERSAL,
                    date,
                    &format!("Reversal: {description}"),
                    principal,
                    &rev_key,
                    reversal_legs,
                    sup(SupersessionKind::Reverses),
                )?;
                if !is_exact_side_swap(&target_entry.proposal.legs, &reversal.legs) {
                    refusal(
                        out,
                        "FA-REF-051",
                        &format!("the legs are not the exact side-swap of entry {:032x}", target_vid.0),
                        "fa-journal",
                    );
                    stopped = true;
                    out.end_obj();
                    continue;
                }
                let commit = next_seq(&mut seq)?;
                if kind == "reverse" {
                    let sealed = reversal.seal(Vec::new(), None).map_err(|e| e.to_string())?;
                    let vid = fa_model::entry_vid(book, principal.as_bytes(), rev_key.as_bytes());
                    out.s("verdict", "posted").arr_at("entries").item_s(&format!("{:032x}", vid.0)).end_arr();
                    chain.push((vid, sealed, commit));
                } else {
                    let replacement = proposal(
                        book,
                        EntryClass::REPLACEMENT,
                        date,
                        &description,
                        principal,
                        &key,
                        leg_payloads(book, &legs),
                        sup(SupersessionKind::Replaces),
                    )?;
                    if let Err(e) = validate_replacement_pair(&target_entry.proposal, target_ref, &reversal, &replacement) {
                        // The kernel's replacement_shape() refusal, carrying Palimpsest's reason.
                        seq.pop();
                        refusal(out, "FA-REF-051", &e.to_string(), "fa-palimpsest");
                        stopped = true;
                        out.end_obj();
                        continue;
                    }
                    let rev_vid = fa_model::entry_vid(book, principal.as_bytes(), rev_key.as_bytes());
                    let rep_vid = fa_model::entry_vid(book, principal.as_bytes(), key.as_bytes());
                    out.s("verdict", "posted")
                        .arr_at("entries")
                        .item_s(&format!("{:032x}", rev_vid.0))
                        .item_s(&format!("{:032x}", rep_vid.0))
                        .end_arr();
                    chain.push((rev_vid, reversal.seal(Vec::new(), None).map_err(|e| e.to_string())?, commit));
                    chain.push((rep_vid, replacement.seal(Vec::new(), None).map_err(|e| e.to_string())?, commit));
                }
            }
            "replace_alone" => {
                // The kernel refuses this at intake (FA-REF-160). Palimpsest says why: the
                // lineage it would leave holds a Replacement no Reversal pairs.
                let replacement = proposal(
                    book,
                    EntryClass::REPLACEMENT,
                    date,
                    &description,
                    principal,
                    &key,
                    leg_payloads(book, &legs),
                    sup(SupersessionKind::Replaces),
                )?
                .seal(Vec::new(), None)
                .map_err(|e| e.to_string())?;
                let commit = next_seq(&mut seq)?;
                let mut trial = chain.clone();
                let vid = fa_model::entry_vid(book, principal.as_bytes(), key.as_bytes());
                trial.push((vid, replacement, commit));
                seq.pop();
                match explain_lineage(&trial, root_vid, None) {
                    Err(e) => refusal(out, "FA-REF-160", &e.to_string(), "fa-palimpsest"),
                    Ok(_) => refusal(
                        out,
                        "FA-REF-160",
                        "a Replacement entry cannot be posted standalone without its paired Reversal in one batch",
                        "fa-journal",
                    ),
                }
                // The vid of the entry that was proposed and refused, so the page can name it.
                out.s("proposed", &format!("{:032x}", vid.0));
                stopped = true;
            }
            "reclassify" => {
                let reclass = proposal(
                    book,
                    EntryClass::RECLASSIFICATION,
                    date,
                    &description,
                    principal,
                    &key,
                    leg_payloads(book, &legs),
                    sup(SupersessionKind::Reclassifies),
                )?;
                if let Err(v) = ancestry(&chain)? {
                    // fa-journal's wording (post.rs, `reclassification_admissible`).
                    let message = if v == target_vid.0 {
                        format!(
                            "the Reclassification's target {:032x} is reversed: a reversed entry leaves nothing to reclassify",
                            target_vid.0
                        )
                    } else {
                        format!(
                            "the Reclassification's target {:032x} has reversed supersession ancestor {v:032x}: an adjustment whose base entry was reversed leaves nothing to reclassify",
                            target_vid.0
                        )
                    };
                    refusal(out, "FA-REF-185", &message, "fa-journal");
                    stopped = true;
                    out.end_obj();
                    continue;
                }
                let prior: Vec<&fa_model::EntryPayload> = chain
                    .iter()
                    .filter(|(_, e, _)| {
                        e.proposal.class == EntryClass::RECLASSIFICATION
                            && e.proposal
                                .supersession
                                .iter()
                                .any(|s| s.kind == SupersessionKind::Reclassifies && s.target.vid == target_vid)
                    })
                    .map(|(_, e, _)| &e.proposal)
                    .collect();
                let checked = remaining_after_reclassifications(&target_entry.proposal, &prior)
                    .and_then(|remaining| validate_reclassification(&remaining, target_ref, &reclass));
                if let Err(e) = checked {
                    refusal(out, "FA-REF-185", &e.to_string(), "fa-palimpsest");
                    stopped = true;
                    out.end_obj();
                    continue;
                }
                let commit = next_seq(&mut seq)?;
                let vid = fa_model::entry_vid(book, principal.as_bytes(), key.as_bytes());
                out.s("verdict", "posted").arr_at("entries").item_s(&format!("{:032x}", vid.0)).end_arr();
                chain.push((vid, reclass.seal(Vec::new(), None).map_err(|e| e.to_string())?, commit));
            }
            other => return Err(format!("unknown move `{other}`")),
        }
        out.end_obj();
    }
    out.end_arr();

    // The chain as committed: each entry's identity, digest, class and edges.
    let report = explain_lineage(&chain, root_vid, None)
        .map_err(|e| e.to_string())?
        .ok_or("the chain lost its root")?;
    let position: BTreeMap<u128, usize> = chain.iter().enumerate().map(|(i, (v, _, _))| (v.0, i)).collect();
    out.arr_at("chain");
    for (i, (vid, entry, commit)) in chain.iter().enumerate() {
        let summary = report.entries.iter().find(|e| e.vid == *vid);
        out.obj()
            .n("at", i as i64)
            .s("vid", &format!("{:032x}", vid.0))
            .s("digest", &hex(&entry.entry_digest))
            .s("proposal", &hex(&entry.proposal_digest))
            .s("class", entry.proposal.class.name().unwrap_or("?"))
            .s("date", &entry.proposal.effective_date.render())
            .n("commit", commit.0 as i64)
            .b("live", summary.is_some_and(|s| s.live))
            .b("reverses_reversal", summary.is_some_and(|s| s.reverses_reversal));
        out.arr_at("legs");
        for l in &entry.proposal.legs {
            out.obj()
                .s("side", if l.side == fa_money::Side::Debit { "D" } else { "C" })
                .s("account", codes.get(&l.account_ref.0).map_or("?", String::as_str))
                .big("m", l.amount.mantissa)
                .end_obj();
        }
        out.end_arr();
        out.arr_at("edges");
        if let Some(s) = summary {
            for e in &s.supersedes {
                out.obj()
                    .s("kind", &format!("{:?}", e.kind))
                    .s("law", e.netting_law.as_str())
                    .opt_n("target", position.get(&e.target_vid.0).map(|p| *p as i64))
                    .n("reason", i64::from(e.reason_code))
                    .end_obj();
            }
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    out.b("fully_reversed", report.fully_reversed)
        .opt_n(
            "replaced_by",
            report.replaced_by.and_then(|v| position.get(&v.0)).map(|p| *p as i64),
        );

    // Account vids by code, so the page can name the vids in Palimpsest's messages.
    out.arr_at("accounts");
    for (vid, code) in &codes {
        out.arr().item_s(&format!("{vid:032x}")).item_s(code).end_arr();
    }
    out.end_arr();

    // Both readings, and every one between: the net positions as known at each commit.
    out.arr_at("readings");
    let last = chain.last().map(|(_, _, s)| *s).unwrap_or(origin);
    for s in seq.iter().skip(1).filter(|s| **s <= last) {
        let r = explain_lineage(&chain, root_vid, Some(*s))
            .map_err(|e| e.to_string())?
            .ok_or("the chain lost its root")?;
        out.obj().n("known_at", s.0 as i64).n("entries", r.entries.len() as i64);
        out.arr_at("positions");
        for p in &r.net_positions {
            out.obj()
                .s("account", codes.get(&p.account_ref.0).map_or("?", String::as_str))
                .big("debits", p.debits)
                .big("credits", p.credits)
                .big("net", p.net_debit)
                .end_obj();
        }
        out.end_arr().end_obj();
    }
    out.end_arr();
    Ok(())
}
