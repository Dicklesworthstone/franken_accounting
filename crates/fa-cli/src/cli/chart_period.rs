//! Chart, period lifecycle, approval, and whole-book read admission handlers
//! (extracted from `cli.rs`, `fa-r8zg.5`).

use std::io::Read;

use fa::book::{Book, BookError};
use fa_journal::refusal::command_word;
use fa_journal::{AccountSpec, BalanceLimit, Capability, UnitPolicy};
use fa_model::{AccountType, EntryClass};
use fa_money::{Amount, Side};
use fa_registry::reason_codes::ReasonCodes;
use fa_time::{DateDay, PeriodState, PeriodTransition};
use fgdb_types::VId;

use crate::args::{Args, UsageError};
use crate::fx::strict_object;
use crate::json::{self, Json, obj, s};
use crate::recurring::scheduled;
use crate::templates;

use super::{
    Ctx, Fail, Files, OPERATOR_PLAN_GUIDANCE, Out, Stdin, approve_any_review_bytes,
    confirm_plan_digest, date_flag, hex, kind_name, operator_command, optional_str, parse_digest,
    parse_json, parse_vid, period_plan_only, quoted_argument, read_plan_bytes, read_review_bytes,
    registered_unit_code, render_amount, req_str, unhandled, usage, verify_confirm_plan,
    write_post_plan,
};

/// `fa chart open|close|promote` (plan §4.3, §5.6): an account's life cycle
/// after the chart is installed, each step one journaled `SchemaChange`
/// under `schema_change` authority. `open` takes one account object in the
/// chart format and its first effective day. `close` ends an account
/// (`[opened, closed)`: nothing posts on or after the day). `promote` makes a
/// leaf a summary account from that day. No date defaults to today: the CLI
/// never reads a clock.
fn chart_lifecycle(ctx: &mut Ctx<'_>, args: &Args, action: &str) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa chart open <account.json|-> --opened YYYY-MM-DD [--closed YYYY-MM-DD] | fa chart close <code> --on YYYY-MM-DD | fa chart promote <code> --on YYYY-MM-DD   [--key K]";
    if args.positional.len() != 3 {
        return Err(usage(
            match action {
                "open" => "chart open needs one account file (or - for stdin)",
                _ => "chart close and promote need one account code",
            },
            EXAMPLE,
        ));
    }
    for flag in ["--opened", "--closed", "--on", "--key", "--date"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(
                format!("chart {action} takes only one {flag}"),
                EXAMPLE,
            ));
        }
    }
    let applicable: &[&str] = match action {
        "open" => &["--opened", "--closed"],
        _ => &["--on"],
    };
    for flag in ["--opened", "--closed", "--on", "--template"] {
        if args.flag(flag).is_some() && !applicable.contains(&flag) {
            return Err(usage(
                format!("{flag} does not apply to chart {action}"),
                EXAMPLE,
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
    let required_day = |flag: &str| -> Result<DateDay, Fail> {
        day(flag)?.ok_or_else(|| {
            usage(
                format!("chart {action} needs {flag} YYYY-MM-DD (no date defaults to today)"),
                EXAMPLE,
            )
        })
    };
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["schema_change"])?;
    let out = &ctx.out;
    let target = args.positional[2].as_str();
    let date = date_flag(args, DateDay(0))?;
    let recorded = match action {
        "open" => {
            let opened = required_day("--opened")?;
            let closed = day("--closed")?;
            let text = ctx.files.read_text(target)?;
            let account = parse_json(target, &text)?;
            if !matches!(account, Json::Obj(_)) || account.get("accounts").is_some() {
                return Err(usage(
                    "chart open takes one account object, not a chart",
                    "{\"code\":\"6100\",\"name\":\"Office supplies\",\"type\":\"Expense\",\"unit\":\"USD\"}; fa chart import installs a whole chart",
                ));
            }
            let mut book = ctx.books.open(args)?;
            let base_unit = book.base_unit();
            let wrapped = obj(vec![("accounts", Json::Arr(vec![account]))]).render();
            let specs = parse_chart_specs_fail(target, &wrapped, base_unit, &book.context().units)?;
            let [spec] = specs.as_slice() else {
                return Err(Fail::Internal(
                    "one account object parsed to several specs".into(),
                ));
            };
            let roles = crate::chart_role::chart_roles(target, &wrapped, &specs)?;
            let key = args
                .flag("--key")
                .map_or_else(|| format!("account-open:{}", spec.code), str::to_string);
            let recorded =
                book.open_account(spec, opened, closed, who, date, key.as_bytes(), &capability)??;
            // fa-kxc4: the opened account's roles, each its own control keyed
            // under the open's key, so a retried open completes them.
            let mut role_items = Vec::with_capacity(roles.len());
            for (code, role) in &roles {
                let role_spec = fa::account_role::AccountRoleSpec {
                    account: fa_model::account_vid(book.context().book_id, code),
                    role: role.clone(),
                    assigned: true,
                };
                let role_key = crate::chart_role::seeded_role_key(
                    format!("{key}:role:{role}").into_bytes(),
                    key.as_bytes(),
                    code,
                    role,
                );
                let held = book.record_account_role(&role_spec, who, &role_key, &capability)??;
                role_items.push(crate::chart_role::account_role_json(&held.control, code));
            }
            out.at_book(&book)?;
            (spec.code.clone(), recorded, role_items)
        }
        _ => {
            let on = required_day("--on")?;
            let mut book = ctx.books.open(args)?;
            let key = args.flag("--key").map_or_else(
                || format!("account-{action}:{target}:{}", on.render()),
                str::to_string,
            );
            let recorded = if action == "close" {
                book.close_account(target, on, who, date, key.as_bytes(), &capability)??
            } else {
                book.promote_to_summary(target, on, who, date, key.as_bytes(), &capability)??
            };
            out.at_book(&book)?;
            (target.to_string(), recorded, Vec::new())
        }
    };
    let (code, recorded, role_items) = recorded;
    let done = match action {
        "open" => format!("opened account {code}"),
        "close" => format!("closed account {code}"),
        _ => format!("promoted to summary account {code}"),
    };
    lifecycle_event(out, action, &code, &recorded, role_items, &done);
    Ok(())
}

/// One recorded step of an account's life cycle.
fn lifecycle_event(
    out: &Out,
    action: &str,
    code: &str,
    recorded: &fa_journal::AccountLifecycleRecorded,
    roles: Vec<Json>,
    done: &str,
) {
    out.event(
        "account_lifecycle",
        vec![
            ("action", s(action)),
            ("code", s(code)),
            ("account", s(format!("{:032x}", recorded.account_vid.0))),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
            ("roles", Json::Arr(roles)),
        ],
        &format!(
            "{done} (control entry {:032x}, recorded at {}){}",
            recorded.control_entry.0,
            recorded.recorded_at.0,
            if recorded.already_recorded {
                "; already recorded, nothing new was written"
            } else {
                ""
            },
        ),
    );
}

/// `fa chart side <code> debit|credit [--key K]` (plan §4.3, fa-r8zg.51): give
/// an account that was opened or imported with the wrong normal side the other
/// one, while nothing recorded rests on it. It needs read as well as
/// schema_change, for the default key counts the corrections already made: an
/// exact retry finds the recorded one, and a later correction back is new.
fn chart_side(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa chart side <code> debit|credit [--key K]";
    let [_, _, code, side] = args.positional.as_slice() else {
        return Err(usage(
            "chart side needs one account code and the side it should have",
            EXAMPLE,
        ));
    };
    let wanted = match side.as_str() {
        "debit" => Side::Debit,
        "credit" => Side::Credit,
        _ => {
            return Err(usage(
                format!("`{side}` is not a side of an account"),
                "name debit or credit, the side on which the account's balance normally stands",
            ));
        }
    };
    for flag in ["--key", "--date"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("chart side takes only one {flag}"), EXAMPLE));
        }
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "schema_change"])?;
    let date = date_flag(args, DateDay(0))?;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rea_change(who, &capability)??;
        crate::rea::admit_read(book, who, &capability)
    })?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => {
            let chart = book.chart_at(book.head(&capability)??, &capability)??;
            let vid = fa_model::account_vid(book.context().book_id, code);
            let made = chart.side_corrections(vid);
            let stands = chart
                .accounts()
                .get(&vid)
                .is_some_and(|account| (account.normal_balance == 1) == (wanted == Side::Credit));
            format!(
                "account-side:{code}:{side}:{}",
                if stands { made.saturating_sub(1) } else { made }
            )
        }
    };
    let recorded =
        book.correct_account_side(code, wanted, who, date, key.as_bytes(), &capability)??;
    ctx.out.at_book(&book)?;
    lifecycle_event(
        &ctx.out,
        "side",
        code,
        &recorded,
        Vec::new(),
        &format!("account {code} is now {side}-normal"),
    );
    Ok(())
}

/// Parse a chart JSON document into [`AccountSpec`] rows against `base_unit`
/// and `units` without opening a book or touching disk.
pub fn parse_chart_specs(
    path: &str,
    text: &str,
    base_unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<AccountSpec>, UsageError> {
    parse_chart_specs_fail(path, text, base_unit, units).map_err(|f| match f {
        Fail::Usage(u) => u,
        _ => UsageError {
            message: "chart parse failure".to_string(),
            fix: "fa robot-docs examples".to_string(),
        },
    })
}

fn parse_chart_specs_fail(
    path: &str,
    text: &str,
    base_unit: fa_money::UnitId,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<AccountSpec>, Fail> {
    let doc = parse_json(path, text)?;
    strict_object(
        &doc,
        &["accounts", "template", "version", "description"],
        "chart",
        "a chart is {\"accounts\": [{\"code\": \"1000\", \"name\": \"Cash\", \"type\": \"Asset\", \"unit\": \"USD\"}]}, optionally with template, version and description",
    )?;
    let rows = doc.get("accounts").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "chart: `accounts` must be an array",
            "fa robot-docs examples",
        )
    })?;
    let mut accounts = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let what = format!("accounts[{i}]");
        strict_object(
            row,
            &[
                "code",
                "name",
                "type",
                "unit",
                "leaf",
                "parent",
                "normal_balance",
                "normal_balance_reason",
                "lower_bound",
                "upper_bound",
                "limit_scope",
                "roles",
            ],
            &what,
            "an account has code and type, and may have name, unit, leaf, parent, normal_balance, normal_balance_reason, lower_bound, upper_bound, limit_scope and roles; a summary account says \"leaf\": false",
        )?;
        let code = req_str(row, "code", &what)?;
        let name = optional_str(row, "name", &what)?.unwrap_or(code);
        let type_name = req_str(row, "type", &what)?;
        let account_type = AccountType::ALL
            .iter()
            .find(|(_, n, ..)| n.eq_ignore_ascii_case(type_name))
            .map(|(t, ..)| *t)
            .ok_or_else(|| {
                usage(
                    format!("{what}: unknown type `{type_name}`"),
                    "type: Asset|Liability|Equity|Revenue|Expense|Memo|Statistical|OffBalance",
                )
            })?;
        // A contra account (accumulated depreciation, treasury stock) states
        // the side opposite its type's; otherwise the type's side holds.
        let normal_balance = match row.get("normal_balance") {
            None | Some(Json::Null) => AccountType(account_type).normal_balance().unwrap_or(0),
            Some(Json::Str(side)) if side == "debit" => 0,
            Some(Json::Str(side)) if side == "credit" => 1,
            Some(_) => {
                return Err(usage(
                    format!("{what}: `normal_balance` must be \"debit\" or \"credit\""),
                    "normal_balance: \"credit\" (a contra account; omit it for the type's own side)",
                ));
            }
        };
        let is_leaf = match row.get("leaf") {
            None | Some(Json::Null) => true,
            Some(Json::Bool(leaf)) => *leaf,
            Some(_) => {
                return Err(usage(
                    format!("{what}: `leaf` must be true or false"),
                    "leaf: false (a summary account; omit it for an account that takes postings)",
                ));
            }
        };
        let unit_policy = match optional_str(row, "unit", &what)? {
            None | Some("any") => UnitPolicy::AnyUnit,
            Some("any-currency") => UnitPolicy::AnyCurrency,
            Some("base") => UnitPolicy::Single(base_unit),
            Some(u) => UnitPolicy::Single(units.lookup(u).ok_or_else(|| {
                usage(
                    format!("{what}: unknown unit `{u}`"),
                    "unit: USD|EUR|…|base|any|any-currency",
                )
            })?),
        };
        let parent_code = optional_str(row, "parent", &what)?.map(str::to_string);
        // Balance bounds (plan §5.4–5.5): exact decimals in the
        // account's single unit and its normal-balance sign.
        let bound = |key: &str| -> Result<Option<i128>, Fail> {
            let text = match row.get(key) {
                None | Some(Json::Null) => return Ok(None),
                Some(Json::Str(text)) => text,
                Some(_) => {
                    return Err(usage(
                        format!("{what}: `{key}` must be a decimal string"),
                        format!("{key}: \"0.00\" (exact, in the account's unit)"),
                    ));
                }
            };
            let UnitPolicy::Single(unit) = unit_policy else {
                return Err(usage(
                    format!("{what}: `{key}` needs the account's single unit"),
                    "unit: \"USD\" (a balance bound is stated in one registered unit)",
                ));
            };
            let unit_spec = units
                .get(unit)
                .map(|u| format!("{}@v{}", u.code, u.version))
                .unwrap_or_default();
            Amount::parse(&format!("{text} {unit_spec}"), units)
                .map(|a| Some(a.mantissa))
                .map_err(|e| {
                    usage(
                        format!("{what}: {key} `{text}`: {e:?}"),
                        format!("{key}: \"0.00\" (exact, at the unit's scale)"),
                    )
                })
        };
        let (lower, upper) = (bound("lower_bound")?, bound("upper_bound")?);
        // A lifetime limit bounds the account's whole history; a
        // period limit (a budget cap) bounds each fiscal period.
        let scope = match row.get("limit_scope") {
            None | Some(Json::Null) => fa_journal::LimitScope::Lifetime,
            Some(Json::Str(s)) if s == "lifetime" => fa_journal::LimitScope::Lifetime,
            Some(Json::Str(s)) if s == "period" => fa_journal::LimitScope::Period,
            Some(other) => {
                return Err(usage(
                    format!("{what}: limit_scope {} is not a scope", other.render()),
                    "limit_scope: \"lifetime\" (default) or \"period\" (a budget cap per fiscal period)",
                ));
            }
        };
        if row.get("limit_scope").is_some_and(|v| *v != Json::Null)
            && lower.is_none()
            && upper.is_none()
        {
            return Err(usage(
                format!("{what}: limit_scope names no bound to scope"),
                "add lower_bound and/or upper_bound, or drop limit_scope",
            ));
        }
        let limit = (lower.is_some() || upper.is_some()).then_some(BalanceLimit {
            lower,
            upper,
            scope,
        });
        accounts.push(AccountSpec {
            code: code.to_string(),
            name: name.to_string(),
            account_type,
            normal_balance,
            is_leaf,
            unit_policy,
            parent_code,
            limit,
        });
    }
    Ok(accounts)
}

pub(super) fn chart_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let sub = args.positional.get(1).map(String::as_str);
    // The usage of `chart limit` and `chart lot-policy` names --as-known-at
    // for their `show` alone.
    if args.flag("--as-known-at").is_some()
        && !matches!(
            (sub, args.positional.get(2).map(String::as_str)),
            (Some("roles"), _) | (Some("lot-policy" | "limit"), Some("show"))
        )
    {
        return Err(usage(
            "--as-known-at is an input to chart roles, chart limit show and chart lot-policy show",
            "fa chart roles --as-known-at <seq> | fa chart limit show <code> --as-known-at <seq> | fa chart lot-policy show --account <code> --as-known-at <seq>",
        ));
    }
    match sub {
        Some("role") => return crate::chart_role::role(ctx, args),
        Some("roles") => return crate::chart_role::roles(ctx, args),
        _ => {}
    }
    let who = ctx.principal(args);
    let out = &ctx.out;
    match sub {
        Some("import") => {
            // A chart comes from a file (or `-`), or from an embedded
            // template (plan §4.3, fa-48m): exactly one of the two.
            let capability = ctx.capability(args, &["schema_change"])?;
            let template = match args.flag("--template") {
                None => None,
                Some(name) => Some(templates::find(name).ok_or_else(|| {
                    let known: Vec<&str> = templates::TEMPLATES.iter().map(|t| t.name).collect();
                    usage(
                        format!("unknown chart template `{name}`"),
                        format!("fa chart templates --json lists them: {}", known.join(", ")),
                    )
                })?),
            };
            let (path, text) = match (template, args.positional.get(2)) {
                (Some(_), Some(file)) => {
                    return Err(usage(
                        format!("chart import takes a file or --template, not both (got `{file}`)"),
                        "fa chart import --template us-gaap-smb --book <dir>",
                    ));
                }
                (Some(t), None) => (format!("template:{}", t.name), t.text.to_string()),
                (None, Some(file)) => (file.clone(), ctx.files.read_text(file)?),
                (None, None) => {
                    return Err(usage(
                        "chart import needs a file or --template <name>",
                        "fa chart import chart.json --book <dir>  (or --template us-gaap-smb)",
                    ));
                }
            };
            let path = &path;
            let _ = parse_json(path, &text)?;
            let mut book = ctx.books.open(args)?;
            // `"unit": "base"` is the book's own base unit, journaled at
            // genesis, so one chart document serves a book in any currency.
            let base_unit = book.base_unit();
            let units = &book.context().units;
            let accounts = parse_chart_specs_fail(path, &text, base_unit, units)?;
            let roles = crate::chart_role::chart_roles(path, &text, &accounts)?;
            let key = match args.flag("--key") {
                Some(k) => k.as_bytes().to_vec(),
                None => templates::chart_key(&text).into_bytes(),
            };
            let installed = if args.flag("--date").is_some() {
                let date = date_flag(args, DateDay(0))?;
                book.install_chart(&accounts, who, date, &key, &capability)??
            } else {
                book.install_chart_undated(&accounts, who, &key, &capability)??
            };
            // Each account role is its own control, keyed under the chart's
            // key, so a retried import completes them without duplicates.
            let mut role_items = Vec::with_capacity(roles.len());
            for (code, role) in &roles {
                let spec = fa::account_role::AccountRoleSpec {
                    account: fa_model::account_vid(book.context().book_id, code),
                    role: role.clone(),
                    assigned: true,
                };
                let role_key = crate::chart_role::seeded_role_key(
                    [key.as_slice(), format!(":role:{code}:{role}").as_bytes()].concat(),
                    &key,
                    code,
                    role,
                );
                let recorded = book.record_account_role(&spec, who, &role_key, &capability)??;
                role_items.push(crate::chart_role::account_role_json(
                    &recorded.control,
                    code,
                ));
            }
            out.at_book(&book)?;
            out.event(
                "chart_installed",
                vec![
                    ("accounts", Json::Int(installed.accounts as i128)),
                    (
                        "control_entry",
                        s(format!("{:032x}", installed.control_entry.0)),
                    ),
                    (
                        "recorded_at",
                        Json::Int(i128::from(installed.recorded_at.0)),
                    ),
                    ("template", template.map_or(Json::Null, |t| s(t.name))),
                    ("roles", Json::Arr(role_items)),
                ],
                &format!(
                    "installed {} accounts{} (control entry {:032x}, recorded at {}){}",
                    installed.accounts,
                    template.map_or_else(String::new, |t| format!(" from template {}", t.name)),
                    installed.control_entry.0,
                    installed.recorded_at.0,
                    if roles.is_empty() {
                        String::new()
                    } else {
                        format!("; {} account role(s) assigned", roles.len())
                    },
                ),
            );
            Ok(())
        }
        Some("lot-policy") => crate::disposal::policy_cmd(ctx, args),
        Some("limit") => crate::account_limit::limit_cmd(ctx, args),
        Some(action @ ("open" | "close" | "promote")) => chart_lifecycle(ctx, args, action),
        Some("side") => chart_side(ctx, args),
        Some("templates") => {
            if let Some(extra) = args.positional.get(2) {
                return Err(usage(
                    format!("unexpected argument `{extra}`"),
                    "fa chart templates --json",
                ));
            }
            let mut items = Vec::with_capacity(templates::TEMPLATES.len());
            let mut human = Vec::with_capacity(templates::TEMPLATES.len());
            for template in templates::TEMPLATES {
                let listed = templates::listing(template).map_err(Fail::Internal)?;
                human.push(format!(
                    "{:<22} v{}  {:>3} accounts ({} leaves)  {}",
                    listed.name, listed.version, listed.accounts, listed.leaves, listed.description
                ));
                items.push(obj(vec![
                    ("name", s(listed.name)),
                    ("version", Json::Int(listed.version)),
                    ("description", s(&listed.description)),
                    ("accounts", Json::Int(listed.accounts as i128)),
                    ("leaves", Json::Int(listed.leaves as i128)),
                    ("key", s(&listed.key)),
                ]));
            }
            out.event(
                "chart_templates",
                vec![("templates", Json::Arr(items))],
                &human.join("\n"),
            );
            Ok(())
        }
        Some("list") => {
            let read_cap = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                super::admit_whole_book_read(book, &read_cap, &[], "listing the chart")
            })?;
            let rows = book.accounts(&read_cap)??;
            let units = &book.context().units;
            let items: Vec<Json> = rows
                .iter()
                .map(|a| Ok(obj(account_fields(a, units)?)))
                .collect::<Result<_, Fail>>()?;
            if out.json {
                out.event("accounts", vec![("accounts", Json::Arr(items))], "");
            } else {
                for a in &rows {
                    out.line(format!(
                        "{:<12} {:<32} {:<12} {}",
                        a.code,
                        a.name,
                        AccountType(a.account_type).name().unwrap_or("?"),
                        if a.is_leaf { "leaf" } else { "summary" }
                    ));
                }
            }
            Ok(())
        }
        Some("show") => {
            const EXAMPLE: &str = "fa chart show 1000 --book <dir> --json";
            let code = match args.positional.get(2) {
                Some(code) if args.positional.len() == 3 => code,
                _ => return Err(usage("chart show needs exactly one account code", EXAMPLE)),
            };
            let capability = ctx.capability(args, &["read"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_read(&capability, capability.holder(), book.context().book_id)
                    .and_then(|()| {
                        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.admit_current(&capability)??;
                Ok(())
            })?;
            let head = book.head(&capability)??;
            let chart = book.chart_at(head, &capability)??;
            let accounts = chart.accounts();
            let Some(account) = accounts.values().find(|a| &a.code == code) else {
                let account = fa_model::account_vid(book.context().book_id, code);
                return Err(fa_journal::Refusal::unknown_account(account, head).into());
            };
            let code_of = |vid: &VId| accounts.get(vid).map(|a| a.code.clone());
            let parent = chart.parents().get(&account.vid).and_then(code_of);
            let mut children: Vec<String> = chart
                .children()
                .get(&account.vid)
                .map(|c| c.iter().filter_map(code_of).collect())
                .unwrap_or_default();
            children.sort();
            let effectivity = chart.account_effectivity(account.vid).unwrap_or_default();
            let day = |d: Option<DateDay>| d.map_or(Json::Null, |d| s(d.render()));
            let side = if account.normal_balance == 0 {
                "debit"
            } else {
                "credit"
            };
            let history = book.account_limit_history(account.vid, Some(head), &capability)??;
            let units = &book.context().units;
            let limit_changes = history
                .changes
                .iter()
                .map(|change| {
                    crate::account_limit::change_json(
                        change,
                        match account.unit_policy {
                            UnitPolicy::Single(unit) => Some(unit),
                            _ => None,
                        },
                        units,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut fields = account_fields(account, units)?;
            fields.extend([
                ("limit_changes", Json::Arr(limit_changes)),
                ("normal_side", s(side)),
                ("parent", parent.as_ref().map_or(Json::Null, s)),
                ("children", Json::Arr(children.iter().map(s).collect())),
                ("opened", day(effectivity.opened)),
                ("closed", day(effectivity.closed)),
                ("promoted_on", day(effectivity.promoted_on)),
                ("created_at", Json::Int(i128::from(account.created_at.0))),
            ]);
            let human = format!(
                "{} {} ({}, {}, {}-normal){}{}{}{}",
                account.code,
                account.name,
                AccountType(account.account_type).name().unwrap_or("?"),
                if account.is_leaf { "leaf" } else { "summary" },
                side,
                parent.map_or_else(String::new, |p| format!("\n  parent: {p}")),
                if children.is_empty() {
                    String::new()
                } else {
                    format!("\n  children: {}", children.join(", "))
                },
                effectivity
                    .closed
                    .map_or_else(String::new, |d| format!("\n  closed on {}", d.render())),
                match history.changes.len() {
                    0 => String::new(),
                    n => format!("\n  limit changed {n} time(s): fa chart limit show {code}"),
                },
            );
            out.event("chart_account", vec![("account", obj(fields))], &human);
            Ok(())
        }
        other => Err(unhandled("chart", other)),
    }
}

/// One chart row as `chart list` and `chart show` print it (shape `account`).
fn account_fields(
    a: &fa_journal::AccountRow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let bound = |a: &fa_journal::AccountRow, m: Option<i128>| -> Result<Json, Fail> {
        match (a.unit_policy, m) {
            (UnitPolicy::Single(u), Some(m)) => Ok(s(render_amount(Amount::new(u, m), units)?)),
            _ => Ok(Json::Null),
        }
    };
    Ok(vec![
        ("lower_bound", bound(a, a.limit.and_then(|l| l.lower))?),
        ("upper_bound", bound(a, a.limit.and_then(|l| l.upper))?),
        (
            "limit_scope",
            a.limit.map_or(Json::Null, |l| {
                s(match l.scope {
                    fa_journal::LimitScope::Lifetime => "lifetime",
                    fa_journal::LimitScope::Period => "period",
                })
            }),
        ),
        ("code", s(&a.code)),
        ("name", s(&a.name)),
        ("type", s(AccountType(a.account_type).name().unwrap_or("?"))),
        ("leaf", Json::Bool(a.is_leaf)),
        (
            "unit",
            s(match a.unit_policy {
                UnitPolicy::Single(u) => registered_unit_code(u, units)?,
                UnitPolicy::AnyCurrency => "any-currency".into(),
                UnitPolicy::AnyUnit => "any".into(),
            }),
        ),
    ])
}

// ---------------------------------------------------------------------------
// period
// ---------------------------------------------------------------------------

const ACCEPT_WAITING_USAGE: &str = "fa period soft-close <code> --accept-waiting <why> | fa period close <code> --reason Scheduled --accept-waiting <why> --yes   (closes without the scheduled reversals that are not in the journal, and records why; with --plan, the plan already carries it)";
const MAX_ACCEPT_WAITING_BYTES: usize = 512;

const CASE_REOPEN_USAGE: &str = "fa period reopen <code> --to open|soft-closed --reason <name> --case <case> --plan-out <file>   (<case> is the number of an Approved restatement case that affects the period: fa case list)";

/// The restatement case `--case` names for a reopen. Two people approve such
/// a reopen, so the flag belongs to the command that writes the plan, and
/// the plan then carries the case.
fn reopening_case(args: &Args, code: &str) -> Result<Option<u32>, Fail> {
    let text = match args.flag_all("--case").as_slice() {
        [] => return Ok(None),
        [text] => *text,
        _ => {
            return Err(usage(
                "--case must be supplied only once",
                CASE_REOPEN_USAGE,
            ));
        }
    };
    let case = text.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
        usage(
            format!("--case `{text}` is not a case number"),
            CASE_REOPEN_USAGE,
        )
    })?;
    let code = command_word(code);
    let to = args
        .flag("--to")
        .map_or_else(String::new, |to| format!(" --to {}", command_word(to)));
    if args.flag("--plan").is_some() {
        return Err(usage(
            "--case does not apply to --plan: the plan carries the case its approvals bind",
            format!(
                "fa period reopen {code}{to} --plan <file> --approval <vid> --approval <vid> --yes"
            ),
        ));
    }
    if !args.switch("--dry-run") && args.flag("--plan-out").is_none() {
        let reason = command_word(args.flag("--reason").unwrap_or_default());
        return Err(usage(
            "a reopen under a case needs two approvals, so it is planned before it is committed",
            format!(
                "fa period reopen {code}{to} --reason {reason} --case {case} --plan-out <file>"
            ),
        ));
    }
    Ok(Some(case))
}

/// The case a transition was planned under, as robot data.
fn case_number(case: Option<u32>) -> Json {
    case.map_or(Json::Null, |case| Json::Int(i128::from(case)))
}

/// The case a transition was planned under, inside a printed sentence.
fn under_case(case: Option<u32>) -> String {
    case.map_or_else(String::new, |case| {
        format!(" under restatement case {case}")
    })
}

/// The reason a close goes ahead without its scheduled reversals. It is
/// sealed into the transition's description, so it is bounded with it.
pub(crate) fn accept_waiting(args: &Args) -> Result<Option<&str>, Fail> {
    let given = args.flag_all("--accept-waiting");
    let reason: &str = match given.as_slice() {
        [] => return Ok(None),
        [reason] => reason,
        _ => {
            return Err(usage(
                "--accept-waiting must be supplied only once",
                ACCEPT_WAITING_USAGE,
            ));
        }
    };
    if reason.trim().is_empty() || reason.len() > MAX_ACCEPT_WAITING_BYTES {
        return Err(usage(
            format!("--accept-waiting needs a reason of 1..={MAX_ACCEPT_WAITING_BYTES} bytes"),
            ACCEPT_WAITING_USAGE,
        ));
    }
    if args.flag("--plan").is_some() {
        return Err(usage(
            "--accept-waiting does not apply to --plan: the plan carries what its approvals bind",
            ACCEPT_WAITING_USAGE,
        ));
    }
    Ok(Some(reason))
}

/// The scheduled reversals and recurring entries of a period just opened;
/// `None` under a capability that may open a period but not read the book.
fn opened_schedule(
    book: &Book,
    capability: &Capability,
    tr: &fa_journal::Transitioned,
) -> Result<Option<Vec<scheduled::Item>>, Fail> {
    if !capability.holds(fa_policy::Op::Read) {
        return Ok(None);
    }
    let mut items: Vec<_> = tr
        .minted
        .iter()
        .map(|(target, reversal)| scheduled::minted(&tr.period, target.vid, reversal.vid))
        .collect();
    items.extend(
        scheduled::automatic(book, capability)?
            .into_iter()
            .filter(|item| item.period.as_deref() == Some(tr.period.as_str())),
    );
    Ok(Some(items))
}

struct OpeningPreview {
    scheduled: Vec<Json>,
    blocked: Vec<Json>,
    tick: Option<VId>,
}

/// Render the actual prepared opening effects. The kernel has already run
/// the same admission, availability and execution-budget checks as commit;
/// this list is never inferred from merely due schedule candidates.
fn opening_preview(
    book: &Book,
    capability: &Capability,
    plan: &fa_journal::TransitionPlan,
) -> Result<OpeningPreview, Fail> {
    let Some(effects) = &plan.opening_effects else {
        return Ok(OpeningPreview {
            scheduled: Vec::new(),
            blocked: Vec::new(),
            tick: None,
        });
    };
    let schedule_dates = book.opening_preview_schedule_dates(capability, plan)??;
    if schedule_dates.len() != effects.minted.len() {
        return Err(Fail::Internal(
            "prepared reversal schedule count drifted".into(),
        ));
    }
    let mut scheduled = Vec::with_capacity(effects.minted.len());
    for ((target, reversal), (date_vid, reverse_on)) in effects.minted.iter().zip(schedule_dates) {
        if date_vid != target.vid {
            return Err(Fail::Internal(
                "prepared reversal schedule order drifted".into(),
            ));
        }
        scheduled.push(obj(vec![
            (
                "schedule",
                s(format!(
                    "{:032x}",
                    fa_journal::rows::schedule_vid(target.vid).0
                )),
            ),
            ("target", s(format!("{:032x}", target.vid.0))),
            ("target_digest", s(hex(&target.entry_digest))),
            ("reverse_on", s(reverse_on.render())),
            ("reversal", s(format!("{:032x}", reversal.vid.0))),
            ("reversal_digest", s(hex(&reversal.entry_digest))),
        ]));
    }
    let blocked = effects
        .blocked
        .iter()
        .map(|(target, reason)| {
            obj(vec![
                ("target", s(format!("{:032x}", target.vid.0))),
                ("target_digest", s(hex(&target.entry_digest))),
                ("reason", s(reason)),
            ])
        })
        .collect();
    Ok(OpeningPreview {
        scheduled,
        blocked,
        tick: effects.tick,
    })
}

pub(super) fn period_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let sub = args.positional.get(1).map(String::as_str);
    let accept_waiting = accept_waiting(args)?;
    if accept_waiting.is_some() && !matches!(sub, Some("soft-close" | "close")) {
        return Err(usage(
            "--accept-waiting applies only to a soft close or a close",
            ACCEPT_WAITING_USAGE,
        ));
    }
    if args.flag("--case").is_some() && sub != Some("reopen") {
        return Err(usage(
            "--case names the restatement case a Closed or Locked period reopens under; no other period command takes one",
            CASE_REOPEN_USAGE,
        ));
    }
    if confirm_plan_digest(args)?.is_some() {
        if !matches!(
            sub,
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        ) {
            return Err(usage(
                "--confirm-plan applies only to a planned period transition",
                "fa period <transition> <code> --plan <file|-> --confirm-plan <proposal_digest> --json",
            ));
        }
        if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
            return Err(usage(
                "--confirm-plan commits a planned proposal and cannot be combined with --dry-run or --plan-out",
                "prepare with --dry-run or --plan-out first, then commit with --plan <file|-> --confirm-plan <proposal_digest>",
            ));
        }
        if args.flag("--plan").is_none() {
            return Err(usage(
                "--confirm-plan requires --plan <file|-> from a prior --dry-run or --plan-out",
                "prepare with --dry-run first, then commit with --plan - --confirm-plan <proposal_digest>",
            ));
        }
    }
    if args.switch("--dry-run") {
        if !matches!(
            sub,
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        ) {
            return Err(usage(
                "--dry-run prepares a period transition only",
                "fa period <transition> <code> --dry-run --json",
            ));
        }
        if args.flag("--plan-out").is_some()
            || args.flag("--plan").is_some()
            || !args.flag_all("--approval").is_empty()
        {
            return Err(usage(
                "--dry-run returns a proposal inline and cannot be combined with --plan-out, --plan, or --approval",
                "prepare with --dry-run first; an authorized owner commits the exact returned bytes separately",
            ));
        }
    }
    match sub {
        Some("create") => {
            let fy: i32 = args
                .require("--fiscal-year", "2026")?
                .parse()
                .map_err(|_| usage("--fiscal-year must be a year", "--fiscal-year 2026"))?;
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["schema_change"])?;
            let mut book = ctx.books.open(args)?;
            let (seq, periods) = book.create_periods(fy, principal, &capability)??;
            out.at_book(&book)?;
            let codes: Vec<Json> = periods.iter().map(|p| s(&p.code)).collect();
            out.event("periods_created", vec![("fiscal_year", Json::Int(i128::from(fy))), ("periods", Json::Arr(codes)), ("recorded_at", Json::Int(i128::from(seq.0)))], &format!("recorded {} periods for FY{fy}; inspect birth states with `fa period list` and open current periods with `fa period open <code>`", periods.len()));
            Ok(())
        }
        Some("list") => {
            let read_cap = ctx.capability(args, &["read"])?;
            let book = ctx.books.open_admitted(args, |book| {
                super::admit_whole_book_read(book, &read_cap, &[], "listing periods")
            })?;
            let rows = book.periods(&read_cap)??;
            let items: Vec<Json> = rows
                .iter()
                .map(|p| {
                    obj(vec![
                        ("code", s(&p.code)),
                        ("state", s(p.state.name())),
                        ("kind", s(kind_name(p.kind))),
                        ("start", s(p.start.render())),
                        ("end", s(p.end.render())),
                        ("fiscal_year", Json::Int(i128::from(p.fiscal_year))),
                    ])
                })
                .collect();
            if out.json {
                out.event("periods", vec![("periods", Json::Arr(items))], "");
            } else {
                for p in &rows {
                    out.line(format!(
                        "{:<14} {:<10} {:<11} {} .. {}",
                        p.code,
                        p.state.name(),
                        kind_name(p.kind),
                        p.start.render(),
                        p.end.render()
                    ));
                }
            }
            Ok(())
        }
        Some(t @ ("open" | "soft-close" | "close" | "lock" | "reopen")) => {
            let code = args.positional.get(2).ok_or_else(|| {
                usage(
                    format!("period {t} needs a period code"),
                    format!("fa period {t} FY2026-P03 --book <dir>"),
                )
            })?;
            let transition = match t {
                "open" => PeriodTransition::Open,
                "soft-close" => PeriodTransition::SoftClose,
                "close" => PeriodTransition::Close,
                "lock" => PeriodTransition::Lock,
                _ => PeriodTransition::Reopen {
                    to: match args.flag("--to").unwrap_or("open") {
                        "open" => PeriodState::Open,
                        "soft-closed" => PeriodState::SoftClosed,
                        other => {
                            return Err(usage(format!("--to `{other}`"), "--to open|soft-closed"));
                        }
                    },
                },
            };
            let case = reopening_case(args, code)?;
            // Every transition is journaled with its reason (plan §7.3,
            // fa-cvg): a registered name or code of the transition's scope.
            // A routine open or soft close defaults to Scheduled; close, lock
            // and reopen say why. The kernel refuses an unregistered code. A
            // plan carries the reason its approvals bind.
            let scope = fa_journal::period::reason_scope(transition);
            let reasons = ReasonCodes::embedded()
                .map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
            let reason: Option<u16> = match args.flag("--reason") {
                Some(_) if args.flag("--plan").is_some() => {
                    return Err(usage(
                        "--reason does not apply to --plan: the plan carries the reason its approvals bind",
                        format!("fa period {t} {code} --plan <file> [--approval <vid>]..."),
                    ));
                }
                None if args.flag("--plan").is_some() => None,
                Some(given) => Some(match given.parse::<u16>() {
                    Ok(number) => number,
                    Err(_) => reasons
                        .rows
                        .iter()
                        .find(|r| r.scope == scope && r.name == given)
                        .map(|r| r.code)
                        .ok_or_else(|| {
                            usage(
                                format!("--reason `{given}` is not a registered {scope} reason"),
                                format!("--reason <name>, one of: {}", reasons.listing(scope)),
                            )
                        })?,
                }),
                None if matches!(
                    transition,
                    PeriodTransition::Open | PeriodTransition::SoftClose
                ) =>
                {
                    Some(
                        reasons
                            .rows
                            .iter()
                            .find(|r| r.scope == scope && r.name == "Scheduled")
                            .map(|r| r.code)
                            .ok_or_else(|| {
                                Fail::Internal(format!(
                                    "reason_codes.toml has no {scope} Scheduled"
                                ))
                            })?,
                    )
                }
                None => {
                    return Err(usage(
                        format!("period {t} needs --reason: the journal records why"),
                        format!(
                            "fa period {t} {code} --reason <name>, one of: {}",
                            reasons.listing(scope)
                        ),
                    ));
                }
            };
            let who = ctx.principal(args);
            let op = fa_journal::policy::steward()
                .map_err(BookError::Kernel)?
                .transition_op("PeriodControl", fa_journal::transition_name(transition))
                .ok_or_else(|| {
                    Fail::Internal(format!("no PeriodControl {t} rule in sod_policy.toml"))
                })?;
            // Opening may publish due scheduled reversals atomically with the
            // period transition. The embedded owner authorizes both effects;
            // a launch-bound capability remains unchanged in `capability`.
            // A close names the scheduled reversals it would leave out, and a
            // Closed or Locked period reopens under a restatement case: both
            // are the book's content.
            let implied_ops = match transition {
                PeriodTransition::Open => vec![op.name(), "post", "read"],
                PeriodTransition::SoftClose
                | PeriodTransition::Close
                | PeriodTransition::Reopen { .. } => vec![op.name(), "read"],
                PeriodTransition::Lock => vec![op.name()],
            };
            let capability = ctx.capability(args, &implied_ops)?;
            // The default key observes the period's current version below.
            // Class admission must precede that observation too.
            fa_policy::require_class(&capability, Some(EntryClass::PERIOD_CONTROL))
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let plan_only = period_plan_only("period", args);
            let read_only_bound_preview =
                ctx.authority().is_some() && plan_only && !capability.holds(op);
            let mut book = ctx.books.open(args)?;
            let transition_key = |book: &Book| -> Result<Vec<u8>, Fail> {
                if let Some(key) = args.flag("--key") {
                    return Ok(key.as_bytes().to_vec());
                }
                // The visible period row's version starts at its state
                // transition. Reopening can return to the same state name,
                // while unrelated approvals do not change this version.
                let version = if read_only_bound_preview {
                    book.read_scope(who, &capability)??
                        .period_at(code, None)??
                        .map(|period| period.created_at)
                } else {
                    book.period_transition_version(code, transition, who, &capability, plan_only)??
                }
                .map_or(0, |seq| seq.0);
                let digest = fa_model::domain_digest(
                    b"fa:period-transition-key:v1",
                    &[code.as_bytes(), t.as_bytes(), &version.to_le_bytes()],
                );
                Ok(hex(&digest).into_bytes())
            };
            let approval_flags = args.flag_all("--approval");
            // Every branch but the plan commit has a reason of its own.
            let given_reason = || {
                reason.ok_or_else(|| Fail::Internal("only a period plan carries its reason".into()))
            };
            let operator_plan_actions = |path: &str| {
                if !out.is_bound() || !out.can_confirm() {
                    return Vec::new();
                }
                let mut command = format!(
                    "period {t} {} --plan {}",
                    quoted_argument(code),
                    quoted_argument(path)
                );
                if t == "reopen"
                    && let Some(to) = args.flag("--to")
                {
                    command.push_str(&format!(" --to {}", quoted_argument(to)));
                }
                vec![(
                    operator_command(args, &command),
                    OPERATOR_PLAN_GUIDANCE.into(),
                )]
            };
            // A close must not leave out a reversal the book scheduled for
            // this period (fa-r8zg.33). With --accept-waiting it may, and the
            // note says so in the journal. A plan carries its own note.
            let note = if args.flag("--plan").is_none() {
                book.admit_close_over_reversals(code, transition, &capability, accept_waiting)??
            } else {
                None
            };
            let plan_transition =
                |book: &Book, key: &[u8]| -> Result<fa_journal::TransitionPlan, Fail> {
                    if let (Some(case), PeriodTransition::Reopen { to }) = (case, transition) {
                        return Ok(book.plan_case_reopen(
                            &capability,
                            code,
                            to,
                            case,
                            who,
                            given_reason()?,
                            key,
                        )??);
                    }
                    Ok(match &note {
                        Some(note) => book.plan_transition_noted(
                            &capability,
                            code,
                            transition,
                            who,
                            given_reason()?,
                            key,
                            note,
                        )??,
                        None => book.plan_transition(
                            &capability,
                            code,
                            transition,
                            who,
                            given_reason()?,
                            key,
                        )??,
                    })
                };
            // A plan seals the description once (R4), so an approval
            // recorded by another principal, in another process, binds the
            // proposal the commit rebuilds from the plan's inputs. Plan files
            // resolve against the caller's working directory, as every file
            // argument does (a daemon writes and reads the client's).
            if args.switch("--dry-run") {
                let key = transition_key(&book)?;
                // Read-only sessions may inspect the state-machine proposal.
                // Select that limited scope before execution; never turn an
                // actual rehearsal refusal into a successful fallback.
                let plan = if matches!(transition, PeriodTransition::Open)
                    && capability.holds(op)
                    && capability.holds(fa_policy::Op::Post)
                {
                    book.plan_open_transition(code, who, given_reason()?, &key, &capability)??
                } else {
                    plan_transition(&book, &key)?
                };
                let digest = book.plan_digest(&plan)??;
                let bytes = plan
                    .encode()
                    .map_err(|e| Fail::Internal(format!("plan encoding: {e}")))?;
                let encoded = hex(&bytes);
                let OpeningPreview {
                    scheduled,
                    blocked,
                    tick: reversal_tick,
                } = opening_preview(&book, &capability, &plan)?;
                let scope = if plan.opening_effects.is_some() {
                    "period-opening-effects"
                } else {
                    "period-transition-proposal"
                };
                let proposal_only_open =
                    matches!(transition, PeriodTransition::Open) && plan.opening_effects.is_none();
                let mints = if proposal_only_open {
                    " Scheduled reversals have not been rehearsed; an authorized operator must prepare a full opening plan before publication.".to_owned()
                } else if plan.opening_effects.is_none() {
                    String::new()
                } else {
                    format!(
                        " The authenticated opening prepares {} scheduled reversal(s) and {} blocked outcome(s); any change to these outcomes requires a new plan.",
                        scheduled.len(),
                        blocked.len(),
                    )
                };
                let actions = if proposal_only_open {
                    Vec::new()
                } else {
                    operator_plan_actions("-")
                };
                let guidance = actions
                    .first()
                    .map_or_else(String::new, |(command, why)| format!("\n{why}: {command}"));
                out.event_with_actions(
                    "period_plan",
                    vec![
                        ("period", s(&plan.period_code)),
                        ("from", s(plan.from.name())),
                        ("to", s(plan.to.name())),
                        ("case", case_number(plan.case)),
                        ("principal", s(format!("{:032x}", plan.principal_ref.0))),
                        ("proposal_digest", s(hex(&digest))),
                        ("bytes", s(&encoded)),
                        ("scope", s(scope)),
                        ("scheduled_reversals", Json::Arr(scheduled)),
                        ("blocked_reversals", Json::Arr(blocked)),
                        (
                            "reversal_tick",
                            reversal_tick.map_or(Json::Null, |t| s(format!("{:032x}", t.0))),
                        ),
                    ],
                    &format!("{}: planned {} → {}{}; nothing was written.{mints} Approvals bind proposal {}. Commit authority and required approvals are checked separately.{guidance}\nCanonical period plan bytes (hex):\n{encoded}", plan.period_code, plan.from.name(), plan.to.name(), under_case(plan.case), hex(&digest)),
                    &actions,
                );
                return Ok(());
            }
            if let Some(path) = args.flag("--plan-out") {
                if args.flag("--plan").is_some() || !approval_flags.is_empty() {
                    return Err(usage(
                        "--plan-out writes a plan and commits nothing",
                        format!(
                            "commit it with `fa period {t} {code} --plan <file> [--approval <vid>]...`"
                        ),
                    ));
                }
                if path.is_empty() || path == "-" {
                    return Err(usage(
                        "--plan-out names a new file; - is not an output file",
                        "use --dry-run to receive the complete plan bytes as hex on stdout",
                    ));
                }
                let key = transition_key(&book)?;
                let plan = if matches!(transition, PeriodTransition::Open) {
                    book.plan_open_transition(code, who, given_reason()?, &key, &capability)??
                } else {
                    plan_transition(&book, &key)?
                };
                let digest = book.plan_digest(&plan)??;
                let bytes = plan
                    .encode()
                    .map_err(|e| Fail::Internal(format!("plan encoding: {e}")))?;
                let OpeningPreview {
                    scheduled,
                    blocked,
                    tick: reversal_tick,
                } = opening_preview(&book, &capability, &plan)?;
                write_post_plan(&ctx.files, path, &bytes)?;
                let actions = operator_plan_actions(path);
                let guidance = actions
                    .first()
                    .map_or_else(String::new, |(command, why)| format!("\n{why}: {command}"));
                out.event_with_actions(
                    "period_planned",
                    vec![
                        ("period", s(&plan.period_code)),
                        ("from", s(plan.from.name())),
                        ("to", s(plan.to.name())),
                        ("case", case_number(plan.case)),
                        ("proposal_digest", s(hex(&digest))),
                        ("plan", s(path)),
                        ("scope", s(if plan.opening_effects.is_some() { "period-opening-effects" } else { "period-transition-proposal" })),
                        ("scheduled_reversals", Json::Arr(scheduled)),
                        ("blocked_reversals", Json::Arr(blocked)),
                        ("reversal_tick", reversal_tick.map_or(Json::Null, |tick| s(format!("{:032x}", tick.0)))),
                    ],
                    &format!(
                        "{}: planned {} → {}{}; approvals bind proposal {}; commit with --plan {path}{guidance}",
                        plan.period_code,
                        plan.from.name(),
                        plan.to.name(),
                        under_case(plan.case),
                        hex(&digest)
                    ),
                    &actions,
                );
                return Ok(());
            }
            let mut left_out = Vec::new();
            let mut reopened_under = None;
            let tr = match args.flag("--plan") {
                Some(path) => {
                    let bytes =
                        read_plan_bytes(&ctx.files, path, b"fa:period-plan", "period transition")?;
                    let plan = fa_journal::TransitionPlan::decode(&bytes).map_err(|e| {
                        usage(
                            format!("{path} is not a period plan: {e}"),
                            format!("write one with `fa period {t} {code} --plan-out <file>`"),
                        )
                    })?;
                    if plan.period_code != *code || !plan.is_for(transition) {
                        return Err(usage(
                            format!(
                                "{path} plans `{}` {} → {}, not `{t} {code}`",
                                plan.period_code,
                                plan.from.name(),
                                plan.to.name()
                            ),
                            "commit a plan with the subcommand and period it was made for",
                        ));
                    }
                    let digest = book.plan_digest(&plan)??;
                    verify_confirm_plan(args, &hex(&digest), "period transition plan")?;
                    let approvals = approval_flags
                        .iter()
                        .map(|v| {
                            Ok(fa_model::ApprovalRef {
                                approval_vid: parse_vid(v, "--approval")?,
                                approved_digest: digest,
                            })
                        })
                        .collect::<Result<Vec<_>, Fail>>()?;
                    book.admit_planned_close(&plan, transition, &capability)??;
                    left_out = book.reversals_left_out(code, transition, &capability)??;
                    reopened_under = plan.case;
                    book.transition_planned(&plan, transition, &capability, &approvals)??
                }
                None if !approval_flags.is_empty() => {
                    return Err(usage(
                        "--approval binds a planned proposal",
                        format!(
                            "plan first with `fa period {t} {code} --plan-out <file>`, approve its proposal_digest with `fa approve --proposal <proposal_digest> --sign-key <key file>`, then commit with `--plan <file> --approval <vid>`"
                        ),
                    ));
                }
                None => {
                    let key = transition_key(&book)?;
                    // The same command again, after the period closed: its
                    // request is the one on record, with the note of that day.
                    let recorded = match accept_waiting {
                        Some(reason) => {
                            book.recorded_close_note(&capability, code, transition, &key, reason)??
                        }
                        None => None,
                    };
                    let note = recorded.or(note);
                    if note.is_some() {
                        left_out = book.reversals_left_out(code, transition, &capability)??;
                    }
                    book.transition_period_noted(
                        code,
                        transition,
                        who,
                        given_reason()?,
                        &key,
                        &capability,
                        note.as_deref(),
                    )??
                }
            };
            out.at_book(&book)?;
            out.effective(format!("period:{}", tr.period));
            if tr.already_recorded {
                // An identical retry (fa-l93 D13): the request's recorded
                // control entry, nothing new written.
                let (entry_digest, recorded_at) =
                    book.period_control_record(&capability, transition, &tr)??;
                out.event(
                    "recorded",
                    vec![
                        ("vid", s(format!("{:032x}", tr.control_entry.0))),
                        ("entry_digest", s(hex(&entry_digest))),
                        ("recorded_at", Json::Int(i128::from(recorded_at.0))),
                        ("requested", Json::Null),
                        ("moved", Json::Null),
                    ],
                    &format!(
                        "{}: {} → {} already recorded as {:032x} at {} (same idempotency key); nothing new was written",
                        tr.period,
                        tr.from.name(),
                        tr.to.name(),
                        tr.control_entry.0,
                        recorded_at.0
                    ),
                );
                return Ok(());
            }
            // What the book scheduled for this period and where each item
            // stands: minted by this opening, waiting or blocked after it, or
            // left out by this close.
            let items = if matches!(transition, PeriodTransition::Open) {
                opened_schedule(&book, &capability, &tr)?
            } else {
                (left_out.is_empty() || fa::may_name_reversals(&capability))
                    .then(|| left_out.iter().map(scheduled::left_out).collect())
            };
            let mut human = format!(
                "{}: {} → {}{} (recorded at {})",
                tr.period,
                tr.from.name(),
                tr.to.name(),
                under_case(reopened_under),
                tr.recorded_at.0
            );
            for item in items.iter().flatten() {
                human.push_str(&format!("\n  {}", item.line()));
            }
            if accept_waiting.is_some() && left_out.is_empty() {
                human.push_str(
                    "\n  no scheduled reversal was missing, so --accept-waiting recorded nothing",
                );
            }
            out.event(
                "period_transitioned",
                vec![
                    ("period", s(&tr.period)),
                    ("from", s(tr.from.name())),
                    ("to", s(tr.to.name())),
                    ("case", case_number(reopened_under)),
                    ("control_entry", s(format!("{:032x}", tr.control_entry.0))),
                    ("recorded_at", Json::Int(i128::from(tr.recorded_at.0))),
                    (
                        "scheduled",
                        items.map_or(Json::Null, |items| {
                            Json::Arr(items.iter().map(scheduled::Item::json).collect())
                        }),
                    ),
                ],
                &human,
            );
            Ok(())
        }
        other => Err(unhandled("period", other)),
    }
}

// ---------------------------------------------------------------------------
// approve
// ---------------------------------------------------------------------------

/// `fa approve --proposal <digest>` (R4) or `fa approve --review <file|-|hex> --digest <64-hex>`:
/// record an Approval binding a planned proposal's digest or a portable entry,
/// allocation or settlement review under the caller's capability. The kernel
/// refuses an approval its approver's registered key did not sign (fa-z46b),
/// so each form needs `--sign-key` or a detached `--approval-signature`.
pub(super) fn approve_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if crate::principal::detached_approval(ctx, args)? {
        return Ok(());
    }
    if let Some(input) = args.flag("--proposals") {
        if args.positional.len() != 1
            || args.flag_all("--proposals").len() != 1
            || ["--proposal", "--review", "--digest"]
                .iter()
                .any(|flag| args.flag(flag).is_some())
        {
            return Err(usage(
                "--proposals occurs once, takes no positional arguments, and cannot be combined with --proposal, --review or --digest",
                APPROVAL_GROUP_EXAMPLE,
            ));
        }
        let capability = ctx.capability(args, &["approve"])?;
        let routed_through_daemon = ctx.routed_through_daemon();
        let files = &ctx.files;
        let mut parsed_digests = None;
        let mut key = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            fa_policy::admit_base(
                &capability,
                &fa_policy::Intent {
                    principal: capability.holder(),
                    trunk: true,
                    op: fa_policy::Op::Approve,
                    book: book.context().book_id,
                    legs: &[],
                },
            )
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .and_then(|()| fa_policy::require_class(&capability, None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(&capability)??;
            // Admit current launch authority before observing group input or the
            // client key. Validate the complete selection and load the key before
            // stamping HEAD, committing an AccessEvent, or publishing approvals.
            parsed_digests = Some(read_approval_group(files, input)?);
            key = crate::principal::load_principal_key_from_files(
                files,
                routed_through_daemon,
                args,
                "--sign-key",
            )?;
            Ok(())
        })?;
        let digests = parsed_digests
            .ok_or_else(|| Fail::Internal("approval group digests are missing".into()))?;
        warn_unseen_content(&ctx.out, digests.len());
        for digest in digests {
            // Each native transaction rechecks current authority, revocation,
            // policy epoch and signing key before its idempotency lookup.
            let approved = match &key {
                Some(key) => book.approve_signed(capability.clone(), digest, key)??,
                None => book.approve(capability.clone(), digest)??,
            };
            emit_approved(&ctx.out, &book, approved, ApprovalContent::DigestOfGroup)?;
        }
        return Ok(());
    }
    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--proposal").is_some() {
            return Err(usage(
                "supply either --proposal <digest> or --review <file|-|hex> --digest <64-hex>, not both",
                "fa approve --review <file|-|hex> --digest <review_digest> --sign-key <key file>",
            ));
        }
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving a saved review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_any_review_bytes(ctx, args, &bytes, digest);
    }
    if args.flag("--digest").is_some() {
        return Err(usage(
            "--digest requires --review",
            "fa approve --review <file|-|hex> --digest <review_digest> --sign-key <key file>, or fa approve --proposal <proposal_digest> --sign-key <key file>",
        ));
    }
    let text = args.flag("--proposal").ok_or_else(|| {
        usage(
            "approve needs --proposal <digest> (or --review <file|-|hex> --digest <review_digest>)",
            "fa approve --proposal <proposal_digest> --sign-key <key file> (the digest is 64 hex, printed by `fa period <t> <code> --plan-out <file>`)",
        )
    })?;
    let digest = parse_digest(text, "--proposal")?;
    let capability = ctx.capability(args, &["approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    let files = &ctx.files;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let approved = match &key {
        Some(key) => book.approve_signed(capability, digest, key)??,
        None => book.approve(capability, digest)??,
    };
    emit_approved(&ctx.out, &book, approved, ApprovalContent::DigestOnly)
}

const APPROVAL_GROUP_EXAMPLE: &str = "fa approve --proposals '<JSON array of 64-hex digests>' --sign-key <key file> --as <approver>, or --proposals - for stdin; at most 4096 unique digests and 1 MiB";
const MAX_APPROVAL_GROUP_BYTES: usize = 1024 * 1024;
const MAX_APPROVAL_GROUP_MEMBERS: usize = 4096;

fn read_approval_group(files: &Files, input: &str) -> Result<Vec<[u8; 32]>, Fail> {
    let oversized = || usage("approval group exceeds 1 MiB", APPROVAL_GROUP_EXAMPLE);
    let bytes = if input == "-" {
        match &files.stdin {
            Stdin::Forwarded(bytes) => {
                if bytes.len() > MAX_APPROVAL_GROUP_BYTES {
                    return Err(oversized());
                }
                bytes.clone()
            }
            Stdin::Missing => {
                return Err(usage(
                    "--proposals - needs forwarded stdin",
                    APPROVAL_GROUP_EXAMPLE,
                ));
            }
            Stdin::Process => {
                let mut bytes = Vec::new();
                std::io::stdin()
                    .lock()
                    .take(MAX_APPROVAL_GROUP_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|error| {
                        usage(
                            format!("approval group stdin: {error}"),
                            APPROVAL_GROUP_EXAMPLE,
                        )
                    })?;
                bytes
            }
        }
    } else {
        if input.len() > MAX_APPROVAL_GROUP_BYTES {
            return Err(oversized());
        }
        input.as_bytes().to_vec()
    };
    if bytes.len() > MAX_APPROVAL_GROUP_BYTES {
        return Err(oversized());
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| usage("approval group must be UTF-8 JSON", APPROVAL_GROUP_EXAMPLE))?;
    let Json::Arr(values) = json::parse(text).map_err(|error| {
        usage(
            format!("invalid approval group JSON: {error}"),
            APPROVAL_GROUP_EXAMPLE,
        )
    })?
    else {
        return Err(usage(
            "approval group must be a JSON array",
            APPROVAL_GROUP_EXAMPLE,
        ));
    };
    if values.is_empty() || values.len() > MAX_APPROVAL_GROUP_MEMBERS {
        return Err(usage(
            "approval group needs 1 to 4096 digests",
            APPROVAL_GROUP_EXAMPLE,
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let text = value.as_str().ok_or_else(|| {
                usage(
                    format!("approval group member {index} must be a digest string"),
                    APPROVAL_GROUP_EXAMPLE,
                )
            })?;
            let digest = parse_digest(text, &format!("approval group member {index}"))?;
            if !seen.insert(digest) {
                return Err(usage(
                    format!("duplicate approval group digest at member {index}"),
                    APPROVAL_GROUP_EXAMPLE,
                ));
            }
            Ok(digest)
        })
        .collect()
}

/// Say that an approval was given without its content on the screen, and how
/// to see the content (bead fa-r8zg.43).
fn warn_unseen_content(out: &Out, digests: usize) {
    let what = if digests == 1 {
        "you are approving a digest; its content was not shown".to_string()
    } else {
        format!("you are approving {digests} digests; their content was not shown")
    };
    out.warn(format!(
        "{what}. To see an entry before you approve it, run `fa approve --review <file> --digest <review_digest> --prepare-signature --as <approver>`, which records nothing; `fa draft show <name>` shows a draft's entries"
    ));
}

/// What an approver was shown of what they approve.
pub(crate) enum ApprovalContent {
    Entry {
        data: Json,
        lines: Vec<String>,
    },
    /// Only the digest was supplied.
    DigestOnly,
    /// One digest of a group, for which the group already warned.
    DigestOfGroup,
    /// A lot policy, asset schedule or account limit: it has no legs, and what
    /// it sets is not rendered here.
    SchemaControl,
    /// The capability approves but does not hold `read`, so nothing of the
    /// book, such as an account's name, may be shown to it.
    MayNotRead,
}

impl ApprovalContent {
    /// The `content` field, with the text below `human`, or a warning that
    /// nothing was shown.
    pub(crate) fn show(self, out: &Out, human: &mut String) -> Json {
        match self {
            Self::Entry { data, lines } => {
                for line in &lines {
                    human.push('\n');
                    human.push_str(line);
                }
                return data;
            }
            Self::DigestOnly => warn_unseen_content(out, 1),
            Self::DigestOfGroup => {}
            Self::SchemaControl => out.warn(
                "what this schema review sets (a lot policy, an asset schedule or an account limit) is not shown with its approval; compare it with the output of the command that saved the review",
            ),
            Self::MayNotRead => out.warn(
                "the content of what you are approving is not shown: your capability holds `approve` but not `read`",
            ),
        }
        Json::Null
    }
}

/// The content of the supplied `proposal`, read before it is approved.
pub(crate) fn approval_content(
    book: &Book,
    capability: &Capability,
    proposal: &fa_model::EntryPayload,
) -> Result<ApprovalContent, Fail> {
    if !capability.holds(fa_policy::Op::Read) {
        return Ok(ApprovalContent::MayNotRead);
    }
    let entries = book.review_entries(capability, fa_model::Id128::TRUNK, &[proposal], 0..1)??;
    let reviewed = entries
        .first()
        .ok_or_else(|| Fail::Internal("the reviewed entry is missing".into()))?;
    let vid = fa_model::entry_vid(
        book.context().book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let mut lines = vec![format!(
        "entry: {} {} in {} desc={} by {:032x}",
        reviewed.class.name().unwrap_or("?"),
        reviewed.effective_date.render(),
        reviewed.period.as_deref().unwrap_or("no single period"),
        super::entry_review::text_human(&reviewed.description),
        reviewed.preparer.0
    )];
    let attention = super::entry_review::attention(book, &entries, false)?;
    lines.extend(super::entry_review::attention_lines(&attention));
    // A saved review holds the amounts that post, a balancing leg's too.
    let planned = super::entry_review::Planned {
        vid,
        proposal,
        amounts_settled: true,
    };
    let (data, text) = super::entry_review::entry(book, &planned, reviewed)?;
    lines.extend(text);
    Ok(ApprovalContent::Entry { data, lines })
}

/// An approval, with the content that was approved, or a warning that the
/// approver was not shown it.
pub(crate) fn emit_approved(
    out: &Out,
    book: &Book,
    approved: fa_journal::Approved,
    content: ApprovalContent,
) -> Result<(), Fail> {
    let approval = approved.approval();
    let recorded_at = approved.recorded_at();
    let (epoch, already) = match approved {
        fa_journal::Approved::Recorded {
            security_policy_epoch,
            ..
        } => (Json::Int(i128::from(security_policy_epoch)), false),
        fa_journal::Approved::AlreadyRecorded { .. } => (Json::Null, true),
    };
    out.at_write(book, recorded_at, already)?;
    let mut human = format!(
        "approval {:032x} of proposal {} ({})",
        approval.approval_vid.0,
        hex(&approval.approved_digest),
        if already {
            "already recorded"
        } else {
            "recorded"
        }
    );
    let content = content.show(out, &mut human);
    out.event(
        "approved",
        vec![
            (
                "approval_vid",
                s(format!("{:032x}", approval.approval_vid.0)),
            ),
            ("approved_digest", s(hex(&approval.approved_digest))),
            ("security_policy_epoch", epoch),
            ("recorded_at", Json::Int(i128::from(recorded_at.0))),
            ("already_recorded", Json::Bool(already)),
            ("content", content),
        ],
        &human,
    );
    Ok(())
}

/// Admit complete current authority before a command observes book metadata.
pub(crate) fn admit_whole_book_read(
    book: &Book,
    capability: &Capability,
    ops: &[fa_policy::Op],
    purpose: &str,
) -> Result<(), Fail> {
    admit_whole_book_read_class(book, capability, ops, purpose, None)
}

pub(crate) fn admit_whole_book_read_class(
    book: &Book,
    capability: &Capability,
    ops: &[fa_policy::Op],
    purpose: &str,
    class: Option<EntryClass>,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| match class {
            Some(class) => {
                fa_policy::reach_class(capability, &fa_policy::Reach::whole_book(true), None, class)
            }
            None => fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None),
        })
        .and_then(|()| {
            for op in ops {
                fa_policy::require(capability, *op, purpose)?;
            }
            Ok(())
        })
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??;
    Ok(())
}
