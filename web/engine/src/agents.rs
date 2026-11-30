//! Ops for chapter 10 Agents and 11 The engine, each named `agents.<op>`. Only this chapter's
//! figures call them. Shared helpers (`crate::day`, `crate::units`, the `crate::json` reader and
//! writer, ...) come from the crate root.
//!
//! Every verdict here is decided by production code compiled to wasm32: `fa-policy` (capabilities,
//! admission, expiry, approvals and segregation of duties) over the registries `fa-registry`
//! embeds. Where the kernel (`fa-journal`, which does not build for wasm32) composes several
//! `fa-policy` calls for one act, the composition below follows its source and says where it is;
//! the decision inside each call is the production one. The duplicate-payment procedure runs on
//! the reference oracle's naive Lantern (`fa_reference::lantern`), because `fa-lantern` needs the
//! journal.

use std::collections::BTreeMap;

use fa_model::{EntryClass, Id128, domain_digest, draft_branch, principal_vid};
use fa_policy::sod::{self, Approver, Party, Witnessed};
use fa_policy::{
    Approval, Capability, Denial, Intent, Observes, Op, OperatorKind, Profile, ProfileTemplate,
    Reach,
};
use fa_registry::capability_caveats::CapabilityCaveats;
use fa_registry::sod_policy::SodPolicy;
use fa_registry::{Admissibility, Decision, EntryClasses};
use fa_time::{DateDay, FiscalCalendar, PeriodState};

use crate::json::{Json, Out};
use crate::{R, day, state_name};

pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "agents.templates" => templates(out),
        "agents.policy" => policy(req, out),
        "agents.rules" => rules(out),
        "agents.lantern" => lantern(req, out),
        _ => return None,
    })
}

// ---------------------------------------------------------------- shared

/// A CommitSeq without naming its crate (fgdb-types is not one of this engine's dependencies):
/// `Capability::expires_at` returns `Option<CommitSeq>`, whose `Default` is sequence 0, and the
/// newtype's field is public.
macro_rules! seq {
    ($cap:expr, $n:expr) => {{
        let mut s = $cap.expires_at().unwrap_or_default();
        s.0 = $n;
        s
    }};
}

/// The book: a recorded book id (32 hex digits), or one derived from a name.
fn book_id(name: &str) -> Id128 {
    if name.len() == 32 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut id = [0u8; 16];
        for (i, chunk) in name.as_bytes().chunks(2).enumerate() {
            id[i] = std::str::from_utf8(chunk)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .unwrap_or(0);
        }
        return Id128(id);
    }
    let d = domain_digest(b"fa-web:book", &[name.as_bytes()]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    Id128(id)
}

fn op_of(name: &str) -> Result<Op, String> {
    Op::from_name(name).ok_or_else(|| format!("`{name}` is not an op"))
}

fn class_of(name: &str) -> Result<EntryClass, String> {
    EntryClass::from_name(name).ok_or_else(|| format!("`{name}` is not an entry class"))
}

fn state_of(name: &str) -> Result<PeriodState, String> {
    Ok(match name {
        "Future" => PeriodState::Future,
        "Open" => PeriodState::Open,
        "SoftClosed" => PeriodState::SoftClosed,
        "Closed" => PeriodState::Closed,
        "Locked" => PeriodState::Locked,
        other => return Err(format!("`{other}` is not a period state")),
    })
}

fn template_of(name: &str) -> Result<ProfileTemplate, String> {
    ProfileTemplate::from_name(name).ok_or_else(|| format!("`{name}` is not a profile template"))
}

/// Principals by name, with each name's vertex id, so denial text can name people, not hex.
struct Names(BTreeMap<String, String>);

impl Names {
    fn add(&mut self, name: &str) {
        self.0
            .insert(format!("{:032x}", principal_vid(name).0), name.to_string());
    }
    fn say(&self, text: &str) -> String {
        let mut t = text.to_string();
        for (hex, name) in &self.0 {
            t = t.replace(hex, name);
        }
        t
    }
}

fn denial(out: &mut Out, d: &Denial, names: &Names) {
    out.b("ok", false)
        .s("code", d.code())
        .s("kind", d.kind())
        .n("exit", i64::from(d.exit()))
        .s("message", &names.say(&d.message()))
        .s("cite", &d.cite())
        .s("fix", &names.say(&d.fix()));
    if let Denial::OutOfScope { caveat, .. } = d {
        out.s("caveat", caveat);
    }
}

fn verdict(out: &mut Out, r: Result<(), Denial>, names: &Names) {
    match r {
        Ok(()) => {
            out.b("ok", true);
        }
        Err(d) => denial(out, &d, names),
    }
}

fn ops_list(out: &mut Out, key: &str, ops: impl IntoIterator<Item = Op>) {
    out.arr_at(key);
    for op in ops {
        out.item_s(op.name());
    }
    out.end_arr();
}

/// `[[unit, mantissa], ...]` legs, unit by code.
fn legs(v: &Json) -> Result<Vec<(fa_money::UnitId, i128)>, String> {
    let reg = crate::units();
    let mut out = Vec::new();
    for leg in v.arr("legs") {
        let Json::Arr(pair) = leg else {
            return Err("a leg is [unit, mantissa]".into());
        };
        let code = pair.first().and_then(Json::as_str).ok_or("leg without unit")?;
        let unit = reg.lookup(code).ok_or_else(|| format!("unknown unit `{code}`"))?;
        let m = pair
            .get(1)
            .and_then(Json::as_i128)
            .ok_or("leg without mantissa")?;
        out.push((unit, m));
    }
    Ok(out)
}

/// One capability from a request object: a registered template with its ops (default ops when
/// absent), or a raw `profile` (Agent, Human, System) to show what `Capability::new` refuses, and
/// the caveats the figures use.
fn capability(p: &Json, book: Id128) -> Result<Result<Capability, String>, String> {
    let name = p.str("name").ok_or("principal without name")?;
    let holder = principal_vid(name);
    let issuer = principal_vid(p.str("issuer").unwrap_or("controller"));
    let ops: Option<Vec<Op>> = match p.get("ops") {
        Some(Json::Arr(items)) => Some(
            items
                .iter()
                .map(|i| op_of(i.as_str().unwrap_or("")))
                .collect::<Result<_, _>>()?,
        ),
        _ => None,
    };
    let built = if let Some(profile) = p.str("profile") {
        let profile = Profile::from_name(profile).ok_or("unknown profile")?;
        Capability::new(holder, profile, ops.as_deref().unwrap_or(&[]), issuer)
    } else {
        let t = template_of(p.str("template").unwrap_or("agent"))?;
        Capability::from_template(holder, t, ops.as_deref(), issuer)
    };
    let mut cap = match built {
        Ok(c) => c,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let reg = crate::units();
    for c in p.arr("ceiling") {
        let Json::Arr(pair) = c else { continue };
        let code = pair.first().and_then(Json::as_str).unwrap_or("USD");
        let unit = reg.lookup(code).ok_or("unknown ceiling unit")?;
        let max = pair.get(1).and_then(Json::as_i128).ok_or("ceiling without max")?;
        cap = match cap.with_ceiling(unit, max) {
            Ok(c) => c,
            Err(e) => return Ok(Err(e.to_string())),
        };
    }
    if let Some(n) = p.int("expires_at") {
        let at = seq!(cap, n as u64);
        cap = cap.expiring_at(at);
    }
    if p.bool("books") == Some(true) {
        cap = cap.for_books(&[book]).map_err(|e| e.to_string())?;
    }
    if let Some(r) = p.int("redaction") {
        cap = cap.with_redaction(r as u16).map_err(|e| e.to_string())?;
    }
    if let Some(n) = p.int("known_at") {
        let pin = seq!(cap, n as u64);
        cap = cap.known_at_most(pin);
    }
    if let Some(draft) = p.str("branch") {
        cap = cap
            .on_branch(draft_branch(book, draft))
            .map_err(|e| e.to_string())?;
    }
    let periods: Vec<&str> = p.arr("periods").iter().filter_map(Json::as_str).collect();
    if !periods.is_empty() {
        cap = cap.for_periods(&periods).map_err(|e| e.to_string())?;
    }
    if p.str("operator_kind") == Some("agent") {
        cap = match cap.with_operator_kind(OperatorKind::Agent) {
            Ok(c) => c,
            Err(e) => return Ok(Err(e.to_string())),
        };
    }
    if p.bool("requires_dry_run") == Some(true) {
        cap = cap.with_requires_dry_run();
    }
    Ok(Ok(cap))
}

/// The capability a registered template's documented required caveats call for, holding the
/// template's whole ops ceiling: the widest token of that profile the steward could issue.
fn widest(t: ProfileTemplate, book: Id128) -> Result<Capability, String> {
    let holder = principal_vid(t.cli_name());
    let mut cap = Capability::from_template(
        holder,
        t,
        Some(t.ops_ceiling()),
        principal_vid("controller"),
    )
    .map_err(|e| e.to_string())?;
    for caveat in t.required_caveats() {
        cap = match *caveat {
            "books" => cap.for_books(&[book]).map_err(|e| e.to_string())?,
            "redaction" => cap.with_redaction(1).map_err(|e| e.to_string())?,
            "expires_at" => {
                let at = seq!(cap, 1_000);
                cap.expiring_at(at)
            }
            "known_at" => {
                let pin = seq!(cap, 900);
                cap.known_at_most(pin)
            }
            _ => cap,
        };
    }
    t.validate_capability(&cap).map_err(|e| e.to_string())?;
    Ok(cap)
}

fn trunk_intent<'a>(cap: &Capability, op: Op, book: Id128, legs: &'a [(fa_money::UnitId, i128)]) -> Intent<'a> {
    Intent {
        principal: cap.holder(),
        trunk: true,
        op,
        book,
        legs,
    }
}

/// The kernel's posting admission for one period state: the base checks for a post
/// (`admit_base_for_post`), then the reach of the act, which names its period and class.
fn admit_post(
    cap: &Capability,
    op: Op,
    book: Id128,
    legs: &[(fa_money::UnitId, i128)],
    class: EntryClass,
    period: Option<&str>,
    through: Option<DateDay>,
) -> Result<(), Denial> {
    let codes: Vec<&str> = period.into_iter().collect();
    fa_policy::admit_base_for_post(cap, &trunk_intent(cap, op, book, legs))?;
    fa_policy::reach_class(
        cap,
        &Reach {
            branch: Some(Id128::TRUNK),
            observes: Observes::Head,
            periods: period.map(|_| codes.as_slice()),
            through,
            accounts: None,
        },
        None,
        class,
    )
}

/// Promotion as `fa-journal`'s `promote_draft_in` composes it (draft.rs): the promoter's
/// DraftControl admission on trunk with the registered preparer op (`admit_base`), not the
/// owner (`SelfApproval`, rule draft-promote), current at the head, and covering every member's
/// legs and class (`admit_base_for_post` with op approve, `require_class`); then every member's
/// planner, re-admitted with every check but the Agent trunk rule (`admit_base_for_plan`) and
/// current at the head.
#[allow(clippy::too_many_arguments)]
fn promote(
    cap: &Capability,
    owner: &Capability,
    book: Id128,
    members: &[(Vec<(fa_money::UnitId, i128)>, EntryClass)],
    at: u64,
) -> Result<(), (Denial, &'static str)> {
    let tag = |s: &'static str| move |d: Denial| (d, s);
    fa_policy::admit_base(cap, &trunk_intent(cap, Op::Approve, book, &[])).map_err(tag("promoter"))?;
    if cap.holder() == owner.holder() {
        return Err((
            Denial::SelfApproval {
                rule: "draft-promote".into(),
                approver: cap.holder(),
            },
            "owner",
        ));
    }
    fa_policy::current(cap, seq!(cap, at)).map_err(tag("promoter"))?;
    for (legs, class) in members {
        fa_policy::admit_base_for_post(cap, &trunk_intent(cap, Op::Approve, book, legs))
            .and_then(|()| fa_policy::require_class(cap, Some(*class)))
            .map_err(tag("member"))?;
    }
    for (legs, _) in members {
        fa_policy::admit_base_for_plan(owner, &trunk_intent(owner, Op::Post, book, legs))
            .and_then(|()| fa_policy::current(owner, seq!(owner, at)))
            .map_err(tag("planner"))?;
    }
    Ok(())
}

fn policy_tables() -> Result<(SodPolicy, Admissibility), String> {
    let classes = EntryClasses::embedded().map_err(|e| format!("{e:?}"))?;
    let matrix = Admissibility::embedded(&classes).map_err(|e| format!("{e:?}"))?;
    let sod = SodPolicy::embedded(&classes, &matrix).map_err(|e| format!("{e:?}"))?;
    Ok((sod, matrix))
}

// ---------------------------------------------------------------- templates

/// The ten profile templates as `fa-policy` compiles them, checked against
/// `capability_caveats.toml` cell by cell, and the widest capability of each template run through
/// a fixed list of acts.
fn templates(out: &mut Out) -> R {
    let book = book_id("larkspur");
    let names = {
        let mut n = Names(BTreeMap::new());
        for t in ProfileTemplate::ALL {
            n.add(t.cli_name());
        }
        n.add("controller");
        n
    };
    let toml = CapabilityCaveats::embedded().map_err(|e| format!("{e:?}"))?;
    out.arr_at("ops");
    for op in Op::ALL {
        let row = toml.op_by_name(op.name());
        out.obj()
            .s("name", op.name())
            .n("tag", i64::from(op.tag()))
            .b("agent_forbidden", Profile::Agent.forbidden_ops().contains(&op))
            .b("system_forbidden", Profile::System.forbidden_ops().contains(&op))
            .b(
                "registry_agrees",
                row.is_some_and(|r| {
                    r.agent_forbidden == Profile::Agent.forbidden_ops().contains(&op)
                        && r.system_forbidden == Profile::System.forbidden_ops().contains(&op)
                }),
            )
            .s("summary", row.map_or("", |r| r.summary.as_str()))
            .end_obj();
    }
    out.end_arr();

    let mut cells = 0i64;
    let mut agree = 0i64;
    out.arr_at("templates");
    for t in ProfileTemplate::ALL {
        let row = toml.profiles.iter().find(|r| r.name == t.name());
        out.obj()
            .s("name", t.name())
            .s("cli", t.cli_name())
            .s("base", t.base_profile().name())
            .b("external", t.is_external());
        ops_list(out, "ceiling", t.ops_ceiling().iter().copied());
        ops_list(out, "default", t.default_ops().iter().copied());
        out.arr_at("required");
        for c in t.required_caveats() {
            out.item_s(c);
        }
        out.end_arr();
        for op in Op::ALL {
            cells += 1;
            let ours = t.ops_ceiling().contains(&op);
            if row.is_some_and(|r| r.ops_ceiling.iter().any(|o| o == op.name()) == ours) {
                agree += 1;
            }
        }
        let same_defaults = row.is_some_and(|r| {
            let mut a: Vec<&str> = r.default_ops.iter().map(String::as_str).collect();
            let mut b: Vec<&str> = t.default_ops().iter().map(|o| o.name()).collect();
            a.sort_unstable();
            b.sort_unstable();
            a == b
        });
        out.b("defaults_agree", same_defaults);
        out.s("summary", row.map_or("", |r| r.summary.as_str()));

        // The widest token of this template, through each act.
        out.arr_at("acts");
        match widest(t, book) {
            Err(e) => {
                out.obj().s("error", &e).end_obj();
            }
            Ok(cap) => {
                let usd = crate::units().lookup("USD").ok_or("no USD")?;
                let legs = [(usd, 1_842_000i128), (usd, 1_842_000i128)];
                let draft = draft_branch(book, "dup-corvid-4471");
                let owner = Capability::from_template(
                    principal_vid("agent-7"),
                    ProfileTemplate::Agent,
                    None,
                    principal_vid("controller"),
                )
                .map_err(|e| e.to_string())?;
                let reversal = class_of("Reversal")?;
                let acts: [(&str, Result<(), Denial>); 12] = [
                    (
                        "read",
                        fa_policy::admit_read(&cap, cap.holder(), book)
                            .and_then(|()| fa_policy::reach(&cap, &Reach::whole_book(true), None)),
                    ),
                    (
                        "rehearse",
                        fa_policy::admit_base_for_plan(&cap, &trunk_intent(&cap, Op::Post, book, &legs)),
                    ),
                    (
                        "post_open",
                        admit_post(&cap, Op::Post, book, &legs, reversal, Some("FY2026-P03"), None),
                    ),
                    (
                        "post_softclosed",
                        admit_post(&cap, Op::PostSoftclosed, book, &legs, reversal, Some("FY2026-P03"), None),
                    ),
                    (
                        "post_closed",
                        admit_post(&cap, Op::PostClosed, book, &legs, reversal, Some("FY2026-P02"), None),
                    ),
                    (
                        "draft",
                        fa_policy::admit_draft_container(&cap, cap.holder(), Op::Post, book, draft),
                    ),
                    (
                        "promote",
                        promote(&cap, &owner, book, &[(legs.to_vec(), reversal)], 100)
                            .map_err(|(d, _)| d),
                    ),
                    (
                        "approve",
                        match Approval::by(&cap, Op::Approve, book, [7; 32], 1, 0) {
                            Ok(r) => r.map(|_| ()),
                            Err(e) => return Err(e.to_string()),
                        },
                    ),
                    ("close", fa_policy::admit(&cap, &trunk_intent(&cap, Op::Close, book, &[]))),
                    ("restate", fa_policy::admit(&cap, &trunk_intent(&cap, Op::Restate, book, &[]))),
                    (
                        "issue",
                        fa_policy::admit(&cap, &trunk_intent(&cap, Op::IssueCapability, book, &[])),
                    ),
                    ("hold", fa_policy::admit(&cap, &trunk_intent(&cap, Op::Hold, book, &[]))),
                ];
                for (act, r) in acts {
                    out.obj().s("act", act);
                    verdict(out, r, &names);
                    out.end_obj();
                }
            }
        }
        out.end_arr();
        out.end_obj();
    }
    out.end_arr();
    out.obj_at("parity")
        .n("cells", cells)
        .n("agree", agree)
        .end_obj();

    // What no issuer can build: an Agent capability holding each forbidden op.
    out.arr_at("unissuable");
    for op in Op::ALL {
        let r = Capability::new(
            principal_vid("agent-7"),
            Profile::Agent,
            &[Op::Read, op],
            principal_vid("controller"),
        );
        out.obj().s("op", op.name()).b("ok", r.is_ok());
        if let Err(e) = r {
            out.s("error", &e.to_string());
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- policy

/// A scripted session: principals and their capabilities, then acts, each decided by
/// `fa-policy`. Act kinds: `issue`, `read`, `plan`, `post`, `direct`, `draft`, `promote`,
/// `approve`, `bind`, `current`, `sod`.
fn policy(req: &Json, out: &mut Out) -> R {
    let book = book_id(req.str("book").unwrap_or("larkspur"));
    let mut names = Names(BTreeMap::new());
    let mut caps: BTreeMap<String, Result<Capability, String>> = BTreeMap::new();
    out.arr_at("principals");
    for p in req.arr("principals") {
        let name = p.str("name").ok_or("principal without name")?;
        names.add(name);
        let cap = capability(p, book)?;
        out.obj()
            .s("name", name)
            .s("vid", &format!("{:032x}", principal_vid(name).0));
        match &cap {
            Ok(c) => {
                out.b("ok", true)
                    .s("profile", c.profile().name())
                    .s("sod_profile", c.sod_profile().name())
                    .s("operator_kind", c.operator_kind().name());
                ops_list(out, "ops", c.ops().iter().copied());
                if let Ok(commitment) = c.commitment() {
                    out.s("commitment", &crate::hex(&commitment));
                }
                if let Some(t) = p.str("template").and_then(ProfileTemplate::from_name) {
                    match t.validate_capability(c) {
                        Ok(()) => out.b("template_ok", true),
                        Err(e) => out.b("template_ok", false).s("template_error", &e.to_string()),
                    };
                }
            }
            Err(e) => {
                out.b("ok", false).s("error", e);
            }
        }
        out.end_obj();
        caps.insert(name.to_string(), cap);
    }
    out.end_arr();
    let (sod_policy, matrix) = policy_tables()?;
    let get = |who: &str| -> Result<&Capability, String> {
        match caps.get(who) {
            Some(Ok(c)) => Ok(c),
            Some(Err(e)) => Err(format!("`{who}` holds no capability: {e}")),
            None => Err(format!("unknown principal `{who}`")),
        }
    };

    out.arr_at("acts");
    for a in req.arr("acts") {
        let act = a.str("act").ok_or("act without kind")?;
        let who = a.str("who").unwrap_or("");
        out.obj().s("act", act).s("who", who);
        if let Some(id) = a.str("id") {
            out.s("id", id);
        }
        match act {
            "read" => {
                let cap = get(who)?;
                let r = fa_policy::admit_read(cap, cap.holder(), book)
                    .and_then(|()| fa_policy::reach(cap, &Reach::whole_book(true), None));
                verdict(out, r, &names);
            }
            "plan" | "post" | "direct" => {
                let cap = get(who)?;
                let legs = legs(a)?;
                let op = op_of(a.str("op").unwrap_or("post"))?;
                let r = match act {
                    "plan" => fa_policy::admit_base_for_plan(cap, &trunk_intent(cap, op, book, &legs)),
                    "direct" => fa_policy::admit(cap, &trunk_intent(cap, op, book, &legs)),
                    _ => admit_post(
                        cap,
                        op,
                        book,
                        &legs,
                        class_of(a.str("class").unwrap_or("Original"))?,
                        a.str("period"),
                        a.str("through").map(day).transpose()?,
                    ),
                };
                verdict(out, r, &names);
            }
            "draft" => {
                let cap = get(who)?;
                let op = op_of(a.str("op").unwrap_or("post"))?;
                let name = a.str("draft").ok_or("draft act without draft")?;
                out.s("branch", &draft_branch(book, name).to_hex())
                    .s("draft_vid", &format!("{:032x}", fa_model::draft_vid(book, name).0));
                verdict(
                    out,
                    fa_policy::admit_draft_container(cap, cap.holder(), op, book, draft_branch(book, name)),
                    &names,
                );
            }
            "promote" => {
                let cap = get(who)?;
                let owner = get(a.str("owner").ok_or("promote without owner")?)?;
                let mut members = Vec::new();
                for m in a.arr("members") {
                    members.push((legs(m)?, class_of(m.str("class").unwrap_or("Reversal"))?));
                }
                let at = a.int("at").unwrap_or(1) as u64;
                // The launch session's own gate first: the verb's registered op.
                if a.bool("session") == Some(true)
                    && let Err(d) = fa_policy::require(cap, Op::Approve, "fa draft promote")
                {
                    out.s("stage", "session");
                    denial(out, &d, &names);
                    // And what the kernel's admission would say behind it.
                    let k = promote(cap, owner, book, &members, at);
                    out.obj_at("kernel");
                    match k {
                        Ok(()) => {
                            out.b("ok", true);
                        }
                        Err((d, stage)) => {
                            out.s("stage", stage);
                            denial(out, &d, &names);
                        }
                    }
                    out.end_obj();
                } else {
                    match promote(cap, owner, book, &members, at) {
                        Ok(()) => {
                            out.b("ok", true);
                        }
                        Err((d, stage)) => {
                            out.s("stage", stage);
                            denial(out, &d, &names);
                        }
                    }
                }
            }
            "approve" => {
                let cap = get(who)?;
                let digest = digest_of(a.str("proposal").unwrap_or(""))?;
                match Approval::by(cap, Op::Approve, book, digest, a.int("epoch").unwrap_or(1) as u64, 0)
                    .map_err(|e| e.to_string())?
                {
                    Ok(approval) => {
                        out.b("ok", true);
                        if let Ok(d) = approval.digest() {
                            out.s("approval", &crate::hex(&d));
                        }
                    }
                    Err(d) => denial(out, &d, &names),
                }
            }
            "bind" => {
                let cap = get(who)?;
                let approved = digest_of(a.str("approved").unwrap_or(""))?;
                let proposal = digest_of(a.str("proposal").unwrap_or(""))?;
                let epoch = a.int("epoch").unwrap_or(1) as u64;
                let current = a.int("current_epoch").unwrap_or(epoch as i64) as u64;
                match Approval::by(cap, Op::Approve, book, approved, epoch, 0)
                    .map_err(|e| e.to_string())?
                {
                    Ok(approval) => verdict(
                        out,
                        approval.check_binding(0, &approved, &proposal, book, current),
                        &names,
                    ),
                    Err(d) => denial(out, &d, &names),
                }
            }
            "current" => {
                let cap = get(who)?;
                let at = a.int("at").unwrap_or(0) as u64;
                verdict(out, fa_policy::current(cap, seq!(cap, at)), &names);
            }
            "sod" => {
                let preparer = get(a.str("preparer").ok_or("sod without preparer")?)?;
                let class = a.str("class").ok_or("sod without class")?;
                let key = match a.str("transition") {
                    Some(t) => sod::control_key(class, a.str("state").map(state_of).transpose()?, t),
                    None => sod::posting_key(
                        class,
                        state_of(a.str("state").unwrap_or("Open"))?,
                        a.bool("posts").unwrap_or(false),
                    ),
                };
                let (rule, requirement) = sod_policy.requirement(&key);
                let cell = match (a.str("transition"), a.str("state")) {
                    (None, Some(s)) => match matrix.decide(class, state_of(s)?) {
                        Some(Decision::With { approvals, .. }) => *approvals,
                        _ => 0,
                    },
                    _ => 0,
                };
                let mut approvers = Vec::new();
                for name in a.arr("approvers").iter().filter_map(Json::as_str) {
                    let c = get(name)?;
                    approvers.push(Approver {
                        principal: c.holder(),
                        profile: c.sod_profile(),
                        op: if c.holds(Op::Approve) { Op::Approve } else { Op::Read },
                    });
                }
                out.s("rule", rule)
                    .n("required", i64::from(cell.max(requirement.approvers)))
                    .n("human", i64::from(requirement.agent_prepared_human_approvers))
                    .s("rule_cite", &requirement.cite);
                verdict(
                    out,
                    sod::evaluate_in(
                        rule,
                        requirement,
                        cell,
                        Party::for_capability(preparer.holder(), preparer),
                        &approvers,
                        Witnessed::default(),
                    ),
                    &names,
                );
            }
            other => return Err(format!("unknown act `{other}`")),
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

fn digest_of(text: &str) -> Result<[u8; 32], String> {
    let t = text.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut d = [0u8; 32];
        for (i, chunk) in t.as_bytes().chunks(2).enumerate() {
            let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
            d[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
        }
        Ok(d)
    } else {
        // Anything else is the page's own text: digest it under the page's domain.
        Ok(domain_digest(b"fa-web:proposal", &[t.as_bytes()]))
    }
}

// ---------------------------------------------------------------- rules

/// Every registered SoD rule, with the admissibility cell's approval count for posting rules.
fn rules(out: &mut Out) -> R {
    let (sod_policy, matrix) = policy_tables()?;
    out.arr_at("rules");
    for r in &sod_policy.rules {
        let cell = match (&r.key.transition, r.key.state) {
            (None, Some(s)) => match matrix.decide(&r.key.class, s) {
                Some(Decision::With { op, approvals }) => Some((op.clone(), *approvals)),
                Some(Decision::Admit) => Some(("post".to_string(), 0)),
                _ => None,
            },
            _ => None,
        };
        out.obj()
            .s("name", &r.name)
            .s("class", &r.key.class)
            .opt_s("state", r.key.state.map(state_name))
            .opt_s("transition", r.key.transition.as_deref())
            .opt_s("preparer_op", r.preparer_op.as_deref())
            .n("approvers", i64::from(r.requirement.approvers))
            .s("approver_op", &r.requirement.approver_op)
            .n("human", i64::from(r.requirement.agent_prepared_human_approvers));
        out.arr_at("profiles");
        for p in &r.requirement.approver_profiles {
            out.item_s(p);
        }
        out.end_arr();
        out.arr_at("exclusions");
        for e in &r.requirement.exclusions {
            out.item_s(e);
        }
        out.end_arr();
        if let Some((op, n)) = cell {
            out.s("cell_op", &op).n("cell_approvals", i64::from(n));
        }
        out.s("cite", &r.requirement.cite).end_obj();
    }
    out.end_arr();
    Ok(())
}

// ---------------------------------------------------------------- lantern

/// The oracle's duplicate procedures (fa_reference::lantern, the naive definitions fa-lantern is
/// differentially tested against) over a journal the page sends: the `journal` array the
/// `ledger` op returns, with each row's preparer.
fn lantern(req: &Json, out: &mut Out) -> R {
    use fa_reference::lantern::{Leg, Row, same_same_different, same_same_same};
    let fy = req.int("fy").unwrap_or(2026) as i32;
    let cal = FiscalCalendar::monthly("cal", 1, 1).map_err(|e| format!("{e:?}"))?;
    let periods = cal.periods_for_year(fy).map_err(|e| format!("{e:?}"))?;
    let reg = crate::units();
    let mut rows = Vec::new();
    for (index, e) in req.arr("journal").iter().enumerate() {
        let date = day(e.str("date").ok_or("journal row without date")?)?;
        let period = e.str("period").unwrap_or("").to_string();
        let def = periods.iter().find(|p| p.code == period);
        let mut legs = Vec::new();
        for l in e.arr("legs") {
            let unit = l.int("unit").unwrap_or(0) as u32;
            let scale = reg
                .get(fa_money::UnitId(unit))
                .map_or(2, |u| u32::from(u.scale));
            legs.push(Leg {
                account: l.str("account").unwrap_or("").to_string(),
                debit: l.str("side") == Some("D"),
                unit,
                scale,
                mantissa: l.i128("m").unwrap_or(0),
            });
        }
        rows.push(Row {
            index,
            date,
            document_date: None,
            period,
            period_start: def.map(|p| p.start),
            period_end: def.map_or(date, |p| p.end),
            legs,
            preparer: e.str("by").unwrap_or("").to_string(),
            approvers: Vec::new(),
            description_chars: Some(e.str("description").map_or(0, str::len)),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: e.int("reverses").map(|r| r as usize),
            replaces: None,
        });
    }
    let window = req.int("window").unwrap_or(30) as i32;
    out.n("population", rows.len() as i64).n("window", i64::from(window));
    out.arr_at("same_same_different");
    for (a, b) in same_same_different(&rows, window) {
        out.obj()
            .n("a", a as i64)
            .n("b", b as i64)
            .n("days", i64::from(rows[b].date.0 - rows[a].date.0))
            .end_obj();
    }
    out.end_arr();
    out.arr_at("same_same_same");
    for group in same_same_same(&rows) {
        out.arr();
        for i in group {
            out.item_n(i as i64);
        }
        out.end_arr();
    }
    out.end_arr();
    Ok(())
}
