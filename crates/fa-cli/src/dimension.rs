//! Dimensions on the CLI (plan §4.1, bead fa-ficc). `fa dimension add`
//! journals one value of a registered dimension (cost center, department,
//! project and the other kinds in `fa_model::DIMENSION_KINDS`), `fa
//! dimension list` lists them, and a post intent's leg tags values with
//! `"dimensions": {"cost_center": "CC10"}`. The kernel checks each tagged
//! value exists in its dimension and is effective on the entry's date.

use std::collections::{BTreeMap, BTreeSet};

use fa::dimension::{
    DimensionCloseSpec, DimensionConstraintSpec, DimensionRequirementSpec, DimensionValueRow,
    DimensionValueSpec,
};
use fa::{Book, TrialBalanceSelection};
use fa_model::{Id128, account_vid, dimension_kind, dimension_value_vid};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Files, Out, TbDimension, known_at_read_flag, render_tagged_trial_balance,
    selected_periods_at, usage,
};
use crate::json::{Json, obj, s};

const ADD: &str = "fa dimension add <dimension> <code> --name <name> [--parent <code>] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--key K]";
const LIST: &str = "fa dimension list [<dimension>] [--as-known-at HEAD|<seq>]";
const REQUIRE: &str = "fa dimension require <dimension|party> <account> [--remove] [--key K]";
const CLOSE: &str = "fa dimension close <dimension> <code> --on YYYY-MM-DD [--key K]";
const CONSTRAIN: &str = "fa dimension constrain <dimension> <account> [--allow <code>]... [--forbid <code>]... [--allow-none | --clear] [--key K]";
const CONSTRAINTS: &str = "fa dimension constraints [<dimension>] [--as-known-at HEAD|<seq>]";

fn kinds() -> String {
    fa_journal::dimension::kinds_listing()
}

/// The code of the dimension a `dimension_set` entry names by id.
pub(crate) fn code_of(id: u32) -> &'static str {
    match id {
        fa_model::LEGAL_ENTITY_DIMENSION => fa_model::LEGAL_ENTITY_DIMENSION_CODE,
        fa_model::PARTY_DIMENSION => fa_model::PARTY_DIMENSION_CODE,
        other => fa_model::dimension_kind_of(other).map_or("unregistered", |kind| kind.code),
    }
}

/// The codes behind the values of `dimensions`, which reports hold as ids. A
/// caller who may not list the values gets none, and still sees the ids.
pub(crate) fn value_codes(
    book: &Book,
    capability: &Capability,
    known_at: CommitSeq,
    dimensions: &BTreeSet<u32>,
) -> Result<BTreeMap<(u32, VId), String>, Fail> {
    use fa_model::{LEGAL_ENTITY_DIMENSION, PARTY_DIMENSION};
    let mut codes = BTreeMap::new();
    if dimensions.contains(&LEGAL_ENTITY_DIMENSION)
        && let Ok(scope) = book.read_scope(capability.holder(), capability)?
        && let Ok(spec) = scope.genesis_spec_at(Some(known_at))?
    {
        let book_id = book.context().book_id;
        codes.extend(spec.entities.into_iter().map(|entity| {
            let value = fa_model::entity_value_vid(book_id, &entity.code);
            ((LEGAL_ENTITY_DIMENSION, value), entity.code)
        }));
    }
    if dimensions.contains(&PARTY_DIMENSION)
        && let Ok(rea) = book.rea_snapshot(capability, Some(known_at))?
    {
        codes.extend(
            rea.parties
                .into_values()
                .map(|party| ((PARTY_DIMENSION, party.dimension_value_vid), party.code)),
        );
    }
    if dimensions
        .iter()
        .any(|id| ![LEGAL_ENTITY_DIMENSION, PARTY_DIMENSION].contains(id))
        && let Ok((_, values, _)) = book.dimension_values(Some(known_at), capability)?
    {
        codes.extend(
            values
                .into_iter()
                .map(|row| ((row.dimension_id, row.vid), row.spec.code)),
        );
    }
    Ok(codes)
}

pub(crate) fn dimension_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let command = args.positional.get(1).map(String::as_str);
    let allowed: &[&str] = match command {
        Some("add") => &["--name", "--parent", "--from", "--to", "--key"],
        Some("list" | "constraints") => &["--as-known-at"],
        Some("require") => &["--remove", "--key"],
        Some("close") => &["--on", "--key"],
        Some("constrain") => &["--allow", "--forbid", "--allow-none", "--clear", "--key"],
        _ => &[],
    };
    for flag in [
        "--name",
        "--parent",
        "--from",
        "--to",
        "--key",
        "--as-known-at",
        "--on",
        "--remove",
        "--allow",
        "--forbid",
        "--allow-none",
        "--clear",
    ] {
        if (args.flag(flag).is_some() || args.switch(flag)) && !allowed.contains(&flag) {
            return Err(usage(
                format!("{flag} does not apply to this dimension subcommand"),
                format!("{ADD} | {LIST} | {REQUIRE} | {CLOSE} | {CONSTRAIN} | {CONSTRAINTS}"),
            ));
        }
    }
    match command {
        Some("add") => add(ctx, args),
        Some("list") => list(ctx, args),
        Some("require") => require(ctx, args),
        Some("close") => close(ctx, args),
        Some("constrain") => constrain(ctx, args),
        Some("constraints") => constraints(ctx, args),
        _ => Err(usage(
            "dimension has the subcommands add, list, require, close, constrain and constraints",
            format!("{ADD} | {LIST} | {REQUIRE} | {CLOSE} | {CONSTRAIN} | {CONSTRAINTS}"),
        )),
    }
}

/// One `dimension_value` object (verbs.toml shape).
fn value_json(row: &DimensionValueRow) -> Json {
    let day = |day: Option<DateDay>| day.map_or(Json::Null, |day| s(day.render()));
    obj(vec![
        ("dimension", s(&row.spec.dimension)),
        ("code", s(&row.spec.code)),
        ("name", s(&row.spec.name)),
        ("parent", row.spec.parent.as_ref().map_or(Json::Null, s)),
        ("valid_from", day(row.spec.valid_from)),
        ("valid_to", day(row.spec.valid_to)),
        ("dimension_id", Json::Int(i128::from(row.dimension_id))),
        ("vid", s(format!("{:032x}", row.vid.0))),
        ("recorded_at", Json::Int(i128::from(row.created_at.0))),
    ])
}

fn window(row: &DimensionValueRow) -> String {
    match (row.spec.valid_from, row.spec.valid_to) {
        (None, None) => "always".into(),
        (Some(from), None) => format!("from {}", from.render()),
        (None, Some(to)) => format!("before {}", to.render()),
        (Some(from), Some(to)) => format!("{} to {}", from.render(), to.render()),
    }
}

fn registered(dimension: &str, example: &str) -> Result<(), Fail> {
    if dimension_kind(dimension).is_none() {
        return Err(usage(
            format!("`{dimension}` is not a registered dimension"),
            format!("name one of: {} ({example})", kinds()),
        ));
    }
    Ok(())
}

/// `fa dimension add <dimension> <code> --name <name> …`.
fn add(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, dimension, code] = args.positional.as_slice() else {
        return Err(usage(
            "dimension add names one dimension and one value code",
            ADD,
        ));
    };
    registered(dimension, ADD)?;
    let Some(name) = args.flag("--name") else {
        return Err(usage("dimension add needs --name", ADD));
    };
    let day = |flag: &str| -> Result<Option<DateDay>, Fail> {
        args.flag(flag)
            .map(|text| {
                DateDay::parse(text)
                    .map_err(|e| usage(format!("{flag} `{text}`: {e:?}"), "YYYY-MM-DD"))
            })
            .transpose()
    };
    let spec = DimensionValueSpec {
        dimension: dimension.clone(),
        code: code.clone(),
        name: name.to_string(),
        parent: args.flag("--parent").map(str::to_string),
        valid_from: day("--from")?,
        valid_to: day("--to")?,
    };
    if let Some(problem) = spec.problem() {
        return Err(usage(problem, ADD));
    }
    let key = args
        .flag("--key")
        .map_or_else(|| format!("dimension:{dimension}:{code}"), str::to_string);
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        Ok(())
    })?;
    let recorded = book.create_dimension_value(&spec, who, key.as_bytes(), &capability)??;
    ctx.out.at_book(&book)?;
    let value = &recorded.value;
    ctx.out.event(
        "dimension_value_recorded",
        vec![
            ("value", value_json(value)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{} {} ({}), effective {}{}{} (control {:032x}, recorded at {})",
            value.spec.dimension,
            value.spec.code,
            value.spec.name,
            window(value),
            value
                .spec
                .parent
                .as_ref()
                .map_or_else(String::new, |parent| format!(", under {parent}")),
            if recorded.already_recorded {
                "; nothing was written"
            } else {
                ""
            },
            recorded.control_entry.0,
            value.created_at.0,
        ),
    );
    Ok(())
}

/// `fa dimension close <dimension> <code> --on YYYY-MM-DD [--key K]`.
fn close(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, dimension, code] = args.positional.as_slice() else {
        return Err(usage(
            "dimension close names one dimension and one value code",
            CLOSE,
        ));
    };
    registered(dimension, CLOSE)?;
    let Some(on) = args.flag("--on") else {
        return Err(usage("dimension close needs --on", CLOSE));
    };
    let closed_on =
        DateDay::parse(on).map_err(|e| usage(format!("--on `{on}`: {e:?}"), "--on YYYY-MM-DD"))?;
    let spec = DimensionCloseSpec {
        dimension: dimension.clone(),
        code: code.clone(),
        closed_on,
    };
    let key = args.flag("--key").map_or_else(
        || format!("dimension-close:{dimension}:{code}:{on}"),
        str::to_string,
    );
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        Ok(())
    })?;
    let recorded = book.close_dimension_value(&spec, who, key.as_bytes(), &capability)??;
    ctx.out.at_book(&book)?;
    let value = &recorded.value;
    ctx.out.event(
        "dimension_value_recorded",
        vec![
            ("value", value_json(value)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{} {} is effective {}{}",
            value.spec.dimension,
            value.spec.code,
            window(value),
            if recorded.already_recorded {
                "; nothing was written"
            } else {
                ""
            },
        ),
    );
    Ok(())
}

/// `fa dimension require <dimension> <account> [--remove] [--key K]`.
fn require(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, dimension, account] = args.positional.as_slice() else {
        return Err(usage(
            "dimension require names one dimension and one account",
            REQUIRE,
        ));
    };
    if dimension != fa_model::PARTY_DIMENSION_CODE {
        registered(dimension, REQUIRE)?;
    }
    let required = !args.switch("--remove");
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &cap)??;
        crate::rea::admit_read(book, who, &cap)
    })?;
    let spec = DimensionRequirementSpec {
        dimension: dimension.clone(),
        account: account_vid(book.context().book_id, account),
        required,
    };
    // A change already in place writes nothing, so the head names each
    // change exactly and an exact retry finds it.
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => format!(
            "dimension-require:{dimension}:{account}:{required}:{}",
            book.head(&cap)??.0
        ),
    };
    let recorded = book.record_dimension_requirement(&spec, who, key.as_bytes(), &cap)??;
    ctx.out.at_book(&book)?;
    let state = if required {
        "requires"
    } else {
        "no longer requires"
    };
    ctx.out.event(
        "dimension_requirement_recorded",
        vec![
            ("dimension", s(dimension)),
            ("account", s(account)),
            ("required", Json::Bool(required)),
            (
                "control_entry",
                recorded
                    .control_entry
                    .map_or(Json::Null, |vid| s(format!("{:032x}", vid.0))),
            ),
            (
                "recorded_at",
                recorded
                    .recorded_at
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &format!(
            "{account} {state} a {dimension} value on every leg{}",
            if recorded.already_recorded {
                "; nothing was written"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// Normalize repeated exact codes to their canonical order. Repeating a
/// code is an error; no comma splitting or descendant expansion is implicit.
fn constraint_codes(args: &Args, flag: &str) -> Result<Vec<String>, Fail> {
    let mut codes: Vec<String> = args
        .flag_all(flag)
        .into_iter()
        .map(str::to_string)
        .collect();
    if codes.iter().any(String::is_empty) {
        return Err(usage(
            format!("{flag} needs a nonempty value code"),
            CONSTRAIN,
        ));
    }
    codes.sort();
    if codes.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(usage(format!("{flag} repeats a value code"), CONSTRAIN));
    }
    Ok(codes)
}

fn constraint_fields(spec: &DimensionConstraintSpec, account: &str) -> Vec<(&'static str, Json)> {
    vec![
        ("dimension", s(&spec.dimension)),
        ("account", s(account)),
        ("account_vid", s(format!("{:032x}", spec.account.0))),
        (
            "allowed",
            spec.allowed.as_ref().map_or(Json::Null, |values| {
                Json::Arr(values.iter().map(s).collect())
            }),
        ),
        (
            "forbidden",
            Json::Arr(spec.forbidden.iter().map(s).collect()),
        ),
    ]
}

fn constraint_summary(spec: &DimensionConstraintSpec, account: &str) -> String {
    let allowed = match &spec.allowed {
        None => "any value".to_string(),
        Some(values) if values.is_empty() => "no tagged values".to_string(),
        Some(values) => values.join(", "),
    };
    let forbidden = if spec.forbidden.is_empty() {
        "none".to_string()
    } else {
        spec.forbidden.join(", ")
    };
    format!(
        "{account} / {}: allowed {allowed}; forbidden {forbidden}",
        spec.dimension
    )
}

/// Replace a policy as a whole. Omitted --allow means an unrestricted
/// allowlist; --allow-none represents an explicitly empty allowlist.
fn constrain(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, dimension, account] = args.positional.as_slice() else {
        return Err(usage(
            "dimension constrain names one dimension and one posting account",
            CONSTRAIN,
        ));
    };
    registered(dimension, CONSTRAIN)?;
    let clear = args.switch("--clear");
    let allow_none = args.switch("--allow-none");
    let has_allow = args.flag("--allow").is_some();
    let has_forbid = args.flag("--forbid").is_some();
    if clear && (allow_none || has_allow || has_forbid) {
        return Err(usage(
            "--clear cannot be combined with value restrictions",
            CONSTRAIN,
        ));
    }
    if allow_none && has_allow {
        return Err(usage(
            "--allow-none cannot be combined with --allow",
            CONSTRAIN,
        ));
    }
    if !(clear || allow_none || has_allow || has_forbid) {
        return Err(usage(
            "choose --allow, --forbid, --allow-none or --clear",
            CONSTRAIN,
        ));
    }
    if args.flag_all("--key").len() > 1 {
        return Err(usage("--key must be supplied at most once", CONSTRAIN));
    }
    let allowed = if allow_none || has_allow {
        Some(constraint_codes(args, "--allow")?)
    } else {
        None
    };
    let forbidden = constraint_codes(args, "--forbid")?;
    if allowed.as_ref().is_some_and(|values| {
        forbidden
            .iter()
            .any(|value| values.binary_search(value).is_ok())
    }) {
        return Err(usage(
            "a value cannot be both explicitly allowed and forbidden",
            CONSTRAIN,
        ));
    }
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "schema_change"])?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &cap)??;
        crate::rea::admit_read(book, who, &cap)
    })?;
    let spec = DimensionConstraintSpec {
        dimension: dimension.clone(),
        account: account_vid(book.context().book_id, account),
        allowed,
        forbidden,
    };
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => format!(
            "dc:{:032x}:{}",
            fa_model::dimension_constraint_vid(book.context().book_id, dimension, spec.account).0,
            book.head(&cap)??.0
        ),
    };
    let recorded = book.record_dimension_constraint(&spec, who, key.as_bytes(), &cap)??;
    let mut fields = constraint_fields(&recorded.spec, account);
    fields.extend([
        (
            "control_entry",
            recorded
                .control_entry
                .map_or(Json::Null, |vid| s(format!("{:032x}", vid.0))),
        ),
        (
            "recorded_at",
            recorded
                .recorded_at
                .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
        ),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "dimension_constraint_recorded",
        fields,
        &format!(
            "{}; required-dimension setting unchanged{}",
            constraint_summary(&recorded.spec, account),
            if recorded.already_recorded {
                "; nothing was written"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// Inspect policies at a fixed prefix, including retained clear controls.
fn constraints(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let only = match args.positional.as_slice() {
        [_, _] => None,
        [_, _, dimension] => {
            registered(dimension, CONSTRAINTS)?;
            Some(dimension.as_str())
        }
        _ => {
            return Err(usage(
                "dimension constraints takes at most one dimension",
                CONSTRAINTS,
            ));
        }
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut resolved = None;
    let out = &ctx.out;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (known_at, _) = known_at_read_flag(args, book, out, &cap)?;
        let at = scope.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        resolved = Some((known_at, at));
        Ok(())
    })?;
    let (known_at, at) = resolved.ok_or_else(|| {
        Fail::Internal("dimension constraints known-at coordinate is missing".into())
    })?;
    ctx.out.at_prefix(&book, at);
    let (at, rows) = book.dimension_constraints(known_at, &cap)??;
    let codes: std::collections::BTreeMap<VId, String> = book
        .accounts_at(at, &cap)??
        .into_iter()
        .map(|account| (account.vid, account.code))
        .collect();
    let mut policies = Vec::new();
    let mut human = Vec::new();
    for row in rows {
        if only.is_some_and(|only| row.spec.dimension != only) {
            continue;
        }
        let account = codes
            .get(&row.spec.account)
            .cloned()
            .unwrap_or_else(|| format!("{:032x}", row.spec.account.0));
        let mut fields = constraint_fields(&row.spec, &account);
        fields.extend([
            ("vid", s(format!("{:032x}", row.vid.0))),
            ("control_entry", s(format!("{:032x}", row.control_entry.0))),
            ("recorded_at", Json::Int(i128::from(row.recorded_at.0))),
        ]);
        policies.push(obj(fields));
        human.push(constraint_summary(&row.spec, &account));
    }
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "dimension_constraints",
        vec![
            ("known_at", Json::Int(i128::from(at.0))),
            ("dimension", only.map_or(Json::Null, s)),
            ("constraints", Json::Arr(policies)),
        ],
        &if human.is_empty() {
            "no account-specific dimension value restrictions recorded".to_string()
        } else {
            human.join("\n")
        },
    );
    Ok(())
}

/// `fa dimension list [<dimension>] [--as-known-at …]`.
fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let only = match args.positional.as_slice() {
        [_, _] => None,
        [_, _, dimension] => {
            registered(dimension, LIST)?;
            Some(dimension.as_str())
        }
        _ => {
            return Err(usage("dimension list takes at most one dimension", LIST));
        }
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut resolved = None;
    let out = &ctx.out;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (known_at, _) = known_at_read_flag(args, book, out, &cap)?;
        let at = scope.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        resolved = Some((known_at, at));
        Ok(())
    })?;
    let (known_at, at) = resolved
        .ok_or_else(|| Fail::Internal("dimension list known-at coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let (at, values, requirements) = book.dimension_values(known_at, &cap)??;
    let codes: std::collections::BTreeMap<VId, String> = book
        .accounts_at(at, &cap)??
        .into_iter()
        .map(|account| (account.vid, account.code))
        .collect();
    let mut requirement_items = Vec::new();
    let mut requirement_lines = Vec::new();
    for (kind, accounts) in &requirements {
        if only.is_some_and(|only| only != kind.code) {
            continue;
        }
        let mut named: Vec<&str> = accounts
            .iter()
            .map(|vid| codes.get(vid).map_or("?", String::as_str))
            .collect();
        named.sort_unstable();
        if !named.is_empty() {
            requirement_lines.push(format!("{} is required on {}", kind.code, named.join(", ")));
        }
        requirement_items.push(obj(vec![
            ("dimension", s(kind.code)),
            ("accounts", Json::Arr(named.into_iter().map(s).collect())),
        ]));
    }
    let values: Vec<&DimensionValueRow> = values
        .iter()
        .filter(|row| only.is_none_or(|only| row.spec.dimension == only))
        .collect();
    let human: Vec<String> = values
        .iter()
        .map(|row| {
            format!(
                "{:<12} {:<12} {:<32} {:<12} {}",
                row.spec.dimension,
                row.spec.code,
                row.spec.name,
                row.spec.parent.as_deref().unwrap_or("-"),
                window(row)
            )
        })
        .collect();
    ctx.out.at_prefix(&book, at);
    ctx.out.event(
        "dimension_values",
        vec![
            ("known_at", Json::Int(i128::from(at.0))),
            ("dimension", only.map_or(Json::Null, s)),
            (
                "values",
                Json::Arr(values.iter().map(|row| value_json(row)).collect()),
            ),
            ("requirements", Json::Arr(requirement_items)),
        ],
        &if human.is_empty() {
            format!(
                "no dimension values; create one with {ADD} (dimensions: {})",
                kinds()
            )
        } else {
            human
                .into_iter()
                .chain(requirement_lines)
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

/// `fa tb … --dimension <dimension>=<value>`: the trial balance over only
/// the legs tagged with that value or a value under it, folded literally
/// under whole-book read, and with `--certify` a retained report
/// certificate (native v8 or functional v13) that `fa replay` re-executes.
/// Only the plain stock, activity and as-of selections.
pub(crate) fn tb(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const TB: &str = "fa tb ((--period <code>)... | --fiscal-year N) --dimension <dimension|party|legal_entity>=<value> [--functional] [--activity] [--certify [--certificate-out <new-file>]] | fa tb --as-of YYYY-MM-DD --dimension <dimension|party|legal_entity>=<value> [--functional] (note: party and analytic dimensions close with their nominal account; for a closed year's per-party or 1099-style totals, pass --activity over the year's operating/fiscal periods so Closing entries are excluded)";
    for flag in [
        "--root",
        "--branch",
        "--as-issued-to",
        "--as-reported-in",
        "--render",
        "--out",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!("--dimension does not combine with {flag}"),
                TB,
            ));
        }
    }
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage("--certificate-out may be supplied only once", TB));
    }
    for switch in [
        "--summary",
        "--as-originally-reported",
        "--as-currently-stated",
    ] {
        if args.switch(switch) {
            return Err(usage(
                format!("--dimension does not combine with {switch}"),
                TB,
            ));
        }
    }
    if args.positional.len() != 1 {
        return Err(usage("unexpected trial-balance argument", TB));
    }
    let named = args.flag_all("--dimension");
    let [named] = named.as_slice() else {
        return Err(usage("--dimension may be supplied only once", TB));
    };
    let Some((dimension, value)) = named
        .split_once('=')
        .filter(|(dimension, value)| !dimension.is_empty() && !value.is_empty())
    else {
        return Err(usage(
            format!("--dimension `{named}` names <dimension>=<value>"),
            TB,
        ));
    };
    // The company is the legal-entity dimension, named as --entity names it.
    let dimension = if dimension == "entity" {
        fa_model::LEGAL_ENTITY_DIMENSION_CODE
    } else {
        dimension
    };
    let company = dimension == fa_model::LEGAL_ENTITY_DIMENSION_CODE;
    if dimension != fa_model::PARTY_DIMENSION_CODE && !company {
        registered(dimension, TB)?;
    }
    let as_of = if let Some(date) = args.flag("--as-of") {
        if args.flag("--period").is_some()
            || args.flag("--fiscal-year").is_some()
            || args.switch("--activity")
        {
            return Err(usage(
                "--as-of cannot be combined with --period, --fiscal-year or --activity",
                TB,
            ));
        }
        Some(
            DateDay::parse(date)
                .map_err(|e| usage(format!("--as-of `{date}`: {e:?}"), "--as-of YYYY-MM-DD"))?,
        )
    } else {
        None
    };
    let who = ctx.principal(args);
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let cap = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let mut requested = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        if certify {
            crate::cli::admit_direct_certification(
                book,
                &cap,
                "certifying a dimensioned trial balance",
            )?;
        }
        let scope = book.read_scope(who, &cap)??;
        let resolved = known_at_read_flag(args, book, out, &cap)?;
        scope.admit_whole_book(if certify { None } else { resolved.0 })??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, resolved.0)?;
        requested = Some(resolved);
        Ok(())
    })?;
    let (known_at, requested_utc_ns) =
        requested.ok_or_else(|| Fail::Internal("dimension known-at selector is missing".into()))?;
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    }
    let selection = if let Some(day) = as_of {
        TrialBalanceSelection::AsOf(day)
    } else {
        let periods = selected_periods_at(args, &mut book, who, &cap, known_at)?;
        if args.switch("--activity") {
            TrialBalanceSelection::Activity(periods)
        } else {
            TrialBalanceSelection::Periods(periods)
        }
    };
    if args.switch("--functional") {
        return functional_tb(
            &ctx.out,
            &ctx.files,
            args,
            &mut book,
            &cap,
            selection,
            known_at,
            requested_utc_ns,
            dimension,
            value,
        );
    }
    if certify {
        // As `fa tb --certify`: current authority and whole-book reach are
        // admitted, and the certified history prepared, before the fold.
        let report_selection = fa::ReportSelection::DimensionTrialBalance {
            selection: selection.clone(),
            dimension: dimension.to_string(),
            value: value.to_string(),
        };
        crate::cli::prepare_native_certificate_history(&mut book, &cap, known_at)?;
        book.read_scope(who, &cap)??
            .admit_report(&report_selection, known_at)??;
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_report_at_instant(&cap, report_selection, instant)??,
            None => book.certify_report(&cap, report_selection, known_at)??,
        };
        ctx.out
            .time_selection(certified.certificate.time_selection.as_ref());
        let fa::ReportOutput::DimensionTrialBalance(report) = certified.report else {
            return Err(Fail::Internal(
                "dimension certification returned another report kind".into(),
            ));
        };
        let (bytes, retained) = crate::notary::retain_report_certificate(
            &mut book,
            &ctx.files,
            args,
            &certified.certificate,
            &cap,
        )?;
        ctx.out.at_prefix(&book, report.trial_balance.known_at);
        render_tagged_trial_balance(
            &ctx.out,
            &book,
            &report.trial_balance,
            &selection,
            &TbDimension {
                dimension: &report.dimension,
                value: &report.value,
                values: &report.values,
            },
            Some(&crate::cli::hex(&certified.certificate.digest)),
        )?;
        crate::notary::emit_report_certificate(
            &ctx.out,
            args,
            &certified.certificate,
            &bytes,
            &retained,
        );
        return Ok(());
    }
    book.prepare_report_history(who, &cap, known_at)??;
    let report = book.dimension_trial_balance(&selection, known_at, dimension, value, &cap)??;
    ctx.out.at_prefix(&book, report.trial_balance.known_at);
    render_tagged_trial_balance(
        &ctx.out,
        &book,
        &report.trial_balance,
        &selection,
        &TbDimension {
            dimension: &report.dimension,
            value: &report.value,
            values: &report.values,
        },
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn functional_tb(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut fa::Book,
    capability: &fa_policy::Capability,
    selection: TrialBalanceSelection,
    known_at: Option<fgdb_types::CommitSeq>,
    requested_utc_ns: Option<u64>,
    dimension: &str,
    value: &str,
) -> Result<(), Fail> {
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let (report, certificate) = if certify {
        let certified = match requested_utc_ns {
            Some(instant) => book.certify_functional_dimension_trial_balance_at_instant(
                capability, selection, instant, dimension, value,
            )??,
            None => book.certify_functional_dimension_trial_balance(
                capability, selection, known_at, dimension, value,
            )??,
        };
        out.time_selection(certified.certificate.time_selection.as_ref());
        let fa::ReportOutput::FunctionalDimensionTrialBalance(report) = certified.report else {
            return Err(Fail::Internal(
                "functional dimension certification returned another report kind".into(),
            ));
        };
        (*report, Some(certified.certificate))
    } else {
        (
            book.functional_dimension_trial_balance(
                capability, selection, known_at, dimension, value,
            )??,
            None,
        )
    };
    let units = crate::cli::units_at_known_at(book, report.trial_balance.known_at);
    let presentation = crate::fx::functional_dimension_presentation(&report, &units)?;
    let retained = certificate
        .as_ref()
        .map(|certificate| {
            crate::notary::retain_report_certificate(book, files, args, certificate, capability)
        })
        .transpose()?;
    let digest = certificate
        .as_ref()
        .map(|certificate| crate::cli::hex(&certificate.digest));
    out.at_prefix(book, report.trial_balance.known_at);
    crate::fx::emit_functional_trial_balance(
        out,
        &report.trial_balance,
        presentation,
        digest.as_deref(),
    );
    if let (Some(certificate), Some((bytes, retained))) = (certificate.as_ref(), retained) {
        crate::notary::emit_report_certificate(out, args, certificate, &bytes, &retained);
    }
    Ok(())
}

/// A leg's `"dimensions": {"cost_center": "CC10", …}` as `dimension_set`
/// entries. The legal entity and the party keep their own `entity` and
/// `party` fields.
pub(crate) fn leg_dimensions(leg: &Json, what: &str, book: Id128) -> Result<Vec<(u32, VId)>, Fail> {
    const EXAMPLE: &str = "\"dimensions\": {\"cost_center\": \"CC10\", \"project\": \"P-7\"}";
    let fields = match leg.get("dimensions") {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(Json::Obj(fields)) => fields,
        Some(_) => {
            return Err(usage(
                format!("{what}: `dimensions` must be an object of value codes"),
                EXAMPLE,
            ));
        }
    };
    let mut out = Vec::with_capacity(fields.len());
    for (dimension, value) in fields {
        let Some(kind) = dimension_kind(dimension) else {
            let fix = match dimension.as_str() {
                "legal_entity" | "entity" => {
                    "name the legal entity in the leg's `entity` field".to_string()
                }
                "party" => "name the party in the leg's `party` field".to_string(),
                _ => format!("the dimensions are {}", kinds()),
            };
            return Err(usage(
                format!("{what}: `{dimension}` is not a registered dimension"),
                fix,
            ));
        };
        let Some(code) = value.as_str().filter(|code| !code.is_empty()) else {
            return Err(usage(
                format!("{what}: dimensions.{dimension} must be a non-empty value code"),
                EXAMPLE,
            ));
        };
        if out.iter().any(|(id, _)| *id == kind.id) {
            return Err(usage(
                format!("{what}: dimensions names `{dimension}` twice"),
                "a leg carries one value of each dimension",
            ));
        }
        out.push((kind.id, dimension_value_vid(book, kind.code, code)));
    }
    Ok(out)
}

/// The legal entity an intent's `"entity": "MAIN"` names for every leg it
/// makes, as a `dimension_set` entry. A book with several companies needs one
/// on each leg; the kernel checks the code is one of the book's.
pub(crate) fn intent_entity(
    intent: &Json,
    what: &str,
    book: Id128,
) -> Result<Option<(u32, VId)>, Fail> {
    match intent.get("entity") {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Str(code)) if !code.is_empty() => Ok(Some((
            fa_model::LEGAL_ENTITY_DIMENSION,
            fa_model::entity_value_vid(book, code),
        ))),
        Some(_) => Err(usage(
            format!("{what}: entity must be a non-empty code"),
            "\"entity\": \"MAIN\"; `fa entity list` names this book's companies",
        )),
    }
}

/// The dimensions every leg of an intent carries: its `entity` and its
/// `dimensions`, ascending by dimension as the model requires.
pub(crate) fn intent_dimensions(
    intent: &Json,
    what: &str,
    book: Id128,
) -> Result<Vec<(u32, VId)>, Fail> {
    let mut out = leg_dimensions(intent, what, book)?;
    out.extend(intent_entity(intent, what, book)?);
    out.sort_by_key(|(dimension, _)| *dimension);
    Ok(out)
}
