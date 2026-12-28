//! `fa rule check|propose|list|show|activate|withdraw|eval|derive|backtest|test`
//! (plan §10.3, §10.5, §10.6, bead fa-c34). A Canon posting rule is a text file. `check` compiles it against
//! the book's units: names, unit types, registered rounding laws and
//! dimensions, and the per-unit balance proof. It reports the IR's content
//! address and the rule's dependency set. `propose` journals the version
//! under `rule_change`; `list` and `show` read the versions the book holds;
//! `eval` runs a rule, from a file or a journaled version, over one recorded
//! REA event and reports the legs it derives. `activate` binds a version to
//! its name from a date (through a last one, with `--until`) under dual
//! control, `withdraw` takes the name out of force the same way, and
//! `derive` posts what the version in force derives from an event; the
//! kernel re-derives it in the commit. `backtest` reports the events whose
//! entries a candidate version would change, and `test` runs a rule over its
//! golden corpus.

mod landed_cost;

use fa::rule::{
    CompiledRule, Derivation, EvalError, InputType, InputValue, Inputs,
    RULE_ACTIVATION_PLAN_DOMAIN, RULE_WITHDRAWAL_PLAN_DOMAIN, RuleActivationPlan, RuleAuthority,
    RuleBatchInputs, RuleBindings, RuleIntentKind, RuleNameRow, RuleVersionRow, RuleWithdrawalPlan,
    compile_rule, evaluation_refusal, rule_intent_refusal,
};
use fa_journal::rule::unknown_version;
use fa_money::{Amount, Side};
use fa_time::DateDay;

use crate::args::{Args, nearest};
use crate::cli::{
    Ctx, Fail, Files, Out, check_post_planning_options, document_claim, emit_batch_plan,
    emit_post_plan, find_event, hex, known_at_read_flag, parse_vid, plan_batch_into_draft,
    plan_intent_into_draft, read_plan_bytes, staged_entries, usage, warn_of_similar_planned,
    write_new_output_file,
};
use crate::json::{Json, obj, s};

const CHECK: &str = "fa rule check <rule-file|->";
const PROPOSE: &str = "fa rule propose <rule-file|-> [--key K]";
const LIST: &str = "fa rule list [--as-known-at HEAD|<seq>]";
const SHOW: &str = "fa rule show <ir_digest> [--as-known-at HEAD|<seq>]";
const ACTIVATE: &str = "fa rule activate <ir_digest> --from YYYY-MM-DD [--until YYYY-MM-DD] [--key K] --dry-run [--plan-out <new-file>]";
const COMMIT: &str = "fa rule activate --plan <file|-> --approval <vid> --approval <vid>";
const WITHDRAW: &str = "fa rule withdraw <rule-name> --from YYYY-MM-DD --reason <text> [--key K] --dry-run [--plan-out <new-file>]";
const COMMIT_WITHDRAWAL: &str =
    "fa rule withdraw --plan <file|-> --approval <vid> --approval <vid>";
const DERIVE: &str = "fa rule derive --event <code|vid> [--input <rule-name>.<input>=<value>]... [--rule <ir_digest> [--input <input>=<value>]... [--key K] [--after-reversal <reversal vid> | --in-addition-to <entry vid>]] [--dry-run [--plan-out <new-file>] | --draft <name>]";
const EVAL: &str = "fa rule eval (<rule-file|-> | --rule <ir_digest>) --event <code|vid> [--input <name>=<value>]... [--as-known-at HEAD|<seq>]";
const TEST: &str = "fa rule test (<rule-file|-> | --rule <ir_digest>) --golden <file|dir>...";
const GOLDEN: &str = "a golden case: [event] kind = \"sale\", occurred_on = \"2026-03-12\", resources = [\"net:40.00 USD\"]; optional [inputs] as_of = \"2026-03-31\"; [expect] legs = [\"debit 1000 40.00 USD\", \"credit 6000 40.00 USD region=EU\"] with an optional effective = \"2026-03-12\" and, for a rule that reverses, reverse_on = \"2026-04-01\", or refused = \"<part of the refusal>\"";
const BACKTEST: &str = "fa rule backtest (<rule-file|-> | --rule <ir_digest>) [--compare <ir_digest>] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--input <name>=<value>]... [--as-known-at HEAD|<seq>]";

pub(crate) fn rule_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let subcommand = args.positional.get(1).map(String::as_str);
    if args.flag("--plan-out").is_some()
        && matches!(subcommand, Some("activate" | "withdraw"))
        && !args.switch("--dry-run")
    {
        return Err(usage(
            "--plan-out saves the plan that rule activate or withdraw makes with --dry-run",
            format!("{ACTIVATE} | {WITHDRAW}"),
        ));
    }
    match subcommand {
        Some("check") => check(ctx, args),
        Some("propose") => propose(ctx, args),
        Some("list") => list(ctx, args),
        Some("show") => show(ctx, args),
        Some("activate") => activate(ctx, args),
        Some("withdraw") => withdraw(ctx, args),
        Some("eval") => eval(ctx, args),
        Some("derive") => derive(ctx, args),
        Some("backtest") => backtest(ctx, args),
        Some("test") => test(ctx, args),
        Some("landed-cost") => landed_cost::run(ctx, args),
        _ => Err(usage(
            "rule has the subcommands check, propose, list, show, activate, withdraw, eval, derive, backtest, test and landed-cost",
            format!(
                "{CHECK} | {PROPOSE} | {LIST} | {SHOW} | {ACTIVATE} | {WITHDRAW} | {EVAL} | {DERIVE} | {BACKTEST} | {TEST} | {}",
                landed_cost::LANDED_COST
            ),
        )),
    }
}

fn source<'a>(args: &'a Args, line: &str) -> Result<&'a str, Fail> {
    match args.positional.as_slice() {
        [_, _, file] => Ok(file),
        _ => Err(usage("name one rule file, or `-` for stdin", line)),
    }
}

fn digest_arg(text: &str, line: &str) -> Result<[u8; 32], Fail> {
    let bad = || {
        usage(
            format!("`{text}` is not a rule version's 64-hex ir_digest"),
            format!("{line}   (fa rule list names each version's ir_digest)"),
        )
    };
    if text.len() != 64 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = text
            .get(i * 2..i * 2 + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(bad)?;
    }
    Ok(out)
}

fn strings<'a>(items: impl IntoIterator<Item = &'a String>) -> Json {
    Json::Arr(items.into_iter().map(s).collect())
}

fn rule_fields(rule: &CompiledRule) -> Vec<(&'static str, Json)> {
    vec![
        ("rule", s(rule.name())),
        ("version", Json::Int(i128::from(rule.version()))),
        ("event_kind", s(rule.event().name())),
        ("produces", s(rule.produces().name())),
        ("ir_digest", s(hex(&rule.ir_digest()))),
        ("authority", s(authority_posture(rule))),
    ]
}

fn authority_posture(rule: &CompiledRule) -> &'static str {
    match rule.authority() {
        RuleAuthority::LegacyUnbounded => "legacy_unbounded",
        RuleAuthority::Declared(_) => "declared",
    }
}

/// The inputs and dependency set `check` and `show` report.
fn dependency_fields(
    rule: &CompiledRule,
    units: &fa_money::UnitRegistry,
) -> Vec<(&'static str, Json)> {
    let deps = rule.dependencies();
    let inputs: Vec<String> = rule
        .inputs()
        .iter()
        .map(|input| match &input.ty {
            InputType::Date => format!("{}: date", input.name),
            InputType::Amount(unit) => format!(
                "{}: amount {}",
                input.name,
                units
                    .get(*unit)
                    .map_or_else(|| format!("#{}", unit.0), fa_money::Unit::spelling)
            ),
        })
        .collect();
    let resources: Vec<String> = deps
        .resources
        .iter()
        .map(|(label, unit)| format!("{label}:{unit}"))
        .collect();
    let tags: Vec<String> = deps
        .dimensions
        .iter()
        .map(|(dimension, code)| format!("{dimension}={code}"))
        .collect();
    vec![
        ("inputs", strings(&inputs)),
        ("accounts", strings(&deps.accounts)),
        ("units", strings(&deps.units)),
        ("laws", strings(&deps.laws)),
        ("resources", strings(&resources)),
        ("dimensions", strings(&tags)),
        ("authority_grants", authority_grants(rule, units)),
    ]
}

/// The ceilings a rule declares for its own legs; null when it declares none.
fn authority_grants(rule: &CompiledRule, units: &fa_money::UnitRegistry) -> Json {
    match rule.authority() {
        RuleAuthority::LegacyUnbounded => Json::Null,
        RuleAuthority::Declared(grants) => Json::Arr(
            grants
                .iter()
                .map(|grant| {
                    let dimensions: Vec<String> = grant
                        .dims
                        .iter()
                        .map(|(dimension, code)| format!("{dimension}={code}"))
                        .collect();
                    obj(vec![
                        (
                            "side",
                            s(match grant.side {
                                Side::Debit => "debit",
                                Side::Credit => "credit",
                            }),
                        ),
                        ("account", s(&grant.account)),
                        ("ceiling", s(grant.ceiling.render(units))),
                        ("dimensions", strings(&dimensions)),
                    ])
                })
                .collect(),
        ),
    }
}

/// What an approver of `rule` allows it to post, in one sentence.
fn authority_sentence(rule: &CompiledRule, units: &fa_money::UnitRegistry) -> String {
    let RuleAuthority::Declared(grants) = rule.authority() else {
        return "This rule has no amount limit of its own: whatever the event says, it posts."
            .to_string();
    };
    let limits: Vec<String> = grants
        .iter()
        .map(|grant| {
            let side = match grant.side {
                Side::Debit => "debit",
                Side::Credit => "credit",
            };
            let dimensions: String = grant
                .dims
                .iter()
                .map(|(dimension, code)| format!(" {dimension}={code}"))
                .collect();
            format!(
                "{side} {}{dimensions} up to {}",
                grant.account,
                grant.ceiling.render(units)
            )
        })
        .collect();
    format!(
        "Per event, this rule may post at most: {}.",
        limits.join("; ")
    )
}

fn accounts_line(rule: &CompiledRule) -> String {
    rule.dependencies()
        .accounts
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `fa rule check <rule-file|->`.
fn check(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let path = source(args, CHECK)?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut source_text = None;
    let book = ctx.books.open_admitted(args, |book| {
        crate::rea::admit_read(book, who, &cap)?;
        source_text = Some(ctx.files.read_text(path)?);
        Ok(())
    })?;
    let text = source_text.ok_or_else(|| Fail::Internal("rule source text is missing".into()))?;
    let rule = compile_rule(book.context(), &text).map_err(Fail::Refusal)?;
    let mut fields = rule_fields(&rule);
    fields.push((
        "ir_bytes",
        Json::Int(i128::try_from(rule.ir().len()).unwrap_or(i128::MAX)),
    ));
    fields.extend(dependency_fields(&rule, &book.context().units));
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "rule_checked",
        fields,
        &format!(
            "rule {} v{} for {} events balances in every unit; IR {}\nposts to {}",
            rule.name(),
            rule.version(),
            rule.event().name(),
            hex(&rule.ir_digest()),
            accounts_line(&rule)
        ),
    );
    Ok(())
}

/// `fa rule propose <rule-file|-> [--key K]`.
fn propose(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let path = source(args, PROPOSE)?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["rule_change"])?;
    let mut source_text = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_rule_change(who, &cap)??;
        source_text = Some(ctx.files.read_text(path)?);
        Ok(())
    })?;
    let text = source_text.ok_or_else(|| Fail::Internal("rule source text is missing".into()))?;
    // The default key is the source's own digest (64 hex digits, within the
    // key bound), so proposing the same text again is a retry.
    let key = args.flag("--key").map_or_else(
        || {
            hex(&fa_model::domain_digest(
                b"fa-cli:rule-propose-key:v1",
                &[text.as_bytes()],
            ))
        },
        str::to_string,
    );
    let recorded = book.propose_rule_version(&text, who, key.as_bytes(), &cap)??;
    ctx.out.at_book(&book)?;
    let version = &recorded.version;
    let mut fields = rule_fields(&version.rule);
    fields.extend([
        ("rule_version_vid", s(format!("{:032x}", version.vid.0))),
        ("proposed_at", Json::Int(i128::from(version.created_at.0))),
        (
            "control_entry",
            recorded
                .control_entry
                .map_or(Json::Null, |entry| s(format!("{:032x}", entry.0))),
        ),
        ("already_recorded", Json::Bool(recorded.already_recorded)),
    ]);
    ctx.out.event(
        "rule_proposed",
        fields,
        &format!(
            "rule {} v{} is version {}{}; it is not active until an activation names it",
            version.rule.name(),
            version.rule.version(),
            hex(&version.rule.ir_digest()),
            if recorded.already_recorded {
                " (already recorded; nothing was written)"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

fn version_json(version: &RuleVersionRow) -> Json {
    let rule = &version.rule;
    obj(vec![
        ("rule", s(rule.name())),
        ("version", Json::Int(i128::from(rule.version()))),
        ("event_kind", s(rule.event().name())),
        ("produces", s(rule.produces().name())),
        ("ir_digest", s(hex(&rule.ir_digest()))),
        ("proposed_at", Json::Int(i128::from(version.created_at.0))),
        ("accounts", strings(&rule.dependencies().accounts)),
        ("authority", s(authority_posture(rule))),
    ])
}

fn bindings_json(rule: &str, bindings: &RuleBindings) -> Vec<Json> {
    bindings
        .0
        .iter()
        .map(|binding| {
            obj(vec![
                ("rule", s(rule)),
                ("effective_from", s(binding.effective_from.render())),
                ("effective_until", day_json(binding.effective_until)),
                (
                    "ir_digest",
                    if binding.withdrawn {
                        Json::Null
                    } else {
                        s(hex(&binding.ir_digest))
                    },
                ),
                ("withdrawn", Json::Bool(binding.withdrawn)),
                (
                    "reason",
                    binding.withdrawal_reason.as_ref().map_or(Json::Null, s),
                ),
            ])
        })
        .collect()
}

/// One line per activation or withdrawal of `rule`, in date order.
fn binding_lines<'a>(
    rule: &'a str,
    bindings: &'a RuleBindings,
) -> impl Iterator<Item = String> + 'a {
    bindings.0.iter().map(move |binding| {
        if binding.withdrawn {
            format!(
                "{rule} withdrawn from {}: {}",
                binding.effective_from.render(),
                binding
                    .withdrawal_reason
                    .as_deref()
                    .unwrap_or("no reason recorded")
            )
        } else {
            format!(
                "{rule} in force from {} at version {}",
                force_dates(binding.effective_from, binding.effective_until),
                hex(&binding.ir_digest)
            )
        }
    })
}

/// The lines of a plan that takes back recorded changes of `rule`, for a
/// person to read before they approve it; empty when it takes back none.
fn takes_back(rule: &str, displaces: &RuleBindings) -> String {
    if displaces.0.is_empty() {
        return String::new();
    }
    let lines: String = binding_lines(rule, displaces)
        .map(|line| format!("  {line}\n"))
        .collect();
    format!(
        "It takes back these recorded changes of the rule, and its approvals cover that:\n{lines}"
    )
}

/// The key of a planned rule change: `--key`, or the digest of what the
/// change says and of the record that last changed the rule. So planning it
/// again plans the same entry, and the same change after another one is a new
/// entry.
fn change_key(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    args: &Args,
    rule: &str,
    domain: &[u8],
    says: &[&[u8]],
) -> Result<String, Fail> {
    if let Some(key) = args.flag("--key") {
        return Ok(key.to_string());
    }
    let changed = book
        .rule_changed_at(capability, rule)??
        .map(|record| record.0.to_le_bytes());
    let mut says = says.to_vec();
    says.push(
        changed
            .as_ref()
            .map(|record| record.as_slice())
            .unwrap_or_default(),
    );
    Ok(hex(&fa_model::domain_digest(domain, &says)))
}

fn day_json(day: Option<DateDay>) -> Json {
    day.map_or(Json::Null, |day| s(day.render()))
}

/// The dates a version is in force, as a message gives them after "from".
fn force_dates(from: DateDay, until: Option<DateDay>) -> String {
    match until {
        None => from.render(),
        Some(until) => format!("{} through {}", from.render(), until.render()),
    }
}

/// Write a planned rule change to the new file `--plan-out` names, where
/// `--plan` reads it back.
fn save_plan(files: &Files, args: &Args, bytes: &[u8], what: &str) -> Result<(), Fail> {
    match args.flag("--plan-out") {
        None => Ok(()),
        Some(path) => write_new_output_file(files, path, bytes, what, "--plan-out"),
    }
}

/// `fa rule activate`: plan with `--dry-run`, or commit an approved plan.
fn activate(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let approvals = args.flag_all("--approval");
    match (args.switch("--dry-run"), args.flag("--plan")) {
        (true, None) if approvals.is_empty() => plan_activation(ctx, args),
        (false, Some(path)) => {
            if ["--from", "--until", "--key"]
                .iter()
                .any(|flag| args.flag(flag).is_some())
            {
                return Err(usage(
                    "--from, --until and --key belong to the plan; --plan carries what its approvals bind",
                    COMMIT,
                ));
            }
            commit_activation(ctx, args, path, &approvals)
        }
        (true, _) => Err(usage(
            "--dry-run plans an activation and commits nothing; it takes no --plan or --approval",
            ACTIVATE,
        )),
        (false, None) => Err(usage(
            "rule activate needs --dry-run (to plan an activation) or --plan (to commit an approved one)",
            format!(
                "{ACTIVATE}; then two approvers run `fa approve --proposal <proposal_digest> --sign-key <key file> --as <approver>`; then {COMMIT}"
            ),
        )),
    }
}

fn plan_activation(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, target] = args.positional.as_slice() else {
        return Err(usage(
            "rule activate names one version's ir_digest",
            ACTIVATE,
        ));
    };
    let digest = digest_arg(target, ACTIVATE)?;
    let Some(from) = args.flag("--from") else {
        return Err(usage(
            "rule activate needs --from: the date it takes effect",
            ACTIVATE,
        ));
    };
    let from = DateDay::parse(from)
        .map_err(|e| usage(format!("--from `{from}`: {e:?}"), "--from YYYY-MM-DD"))?;
    let until = args
        .flag("--until")
        .map(|day| day_arg("--until", day))
        .transpose()?;
    let capability = ctx.capability(args, &["rule_change"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_rule_change(&capability, book))?;
    let rule = book.rule_to_activate(&capability, &digest)??;
    let last_day = until.map(|day| day.0.to_le_bytes());
    let key = change_key(
        &book,
        &capability,
        args,
        rule.name(),
        b"fa-cli:rule-activate-key:v2",
        &[
            &digest,
            &from.0.to_le_bytes(),
            last_day
                .as_ref()
                .map(|day| day.as_slice())
                .unwrap_or_default(),
        ],
    )?;
    let plan = match until {
        None => book.plan_rule_activation(&capability, &digest, from, key.as_bytes())??,
        Some(until) => {
            book.plan_rule_activation_until(&capability, &digest, from, until, key.as_bytes())??
        }
    };
    let units = &book.context().units;
    let proposal = plan
        .proposal_digest(book.context())
        .map_err(|e| Fail::Internal(format!("rule activation digest: {e}")))?;
    let bytes = plan
        .encode()
        .map_err(|e| Fail::Internal(format!("rule activation plan encoding: {e}")))?;
    save_plan(&ctx.files, args, &bytes, "rule activation plan")?;
    let encoded = hex(&bytes);
    if let Some(until) = plan.effective_until {
        ctx.out.warn(format!(
            "after {} no version of rule {} is in force: a version this one replaces does not come back by itself",
            until.render(),
            plan.rule_name
        ));
    }
    let taken = takes_back(&plan.rule_name, &plan.displaces);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "rule_activation_plan",
        vec![
            ("rule", s(&plan.rule_name)),
            ("ir_digest", s(hex(&plan.ir_digest))),
            ("effective_from", s(plan.effective_from.render())),
            ("effective_until", day_json(plan.effective_until)),
            (
                "displaces",
                Json::Arr(bindings_json(&plan.rule_name, &plan.displaces)),
            ),
            ("authority", s(authority_posture(&rule))),
            ("authority_grants", authority_grants(&rule, units)),
            ("principal", s(format!("{:032x}", plan.principal_ref.0))),
            ("proposal_digest", s(hex(&proposal))),
            ("bytes", s(&encoded)),
            ("scope", s("rule-activation-proposal")),
        ],
        &format!(
            "planned activating rule {} at version {} from {}; nothing was written. {}{}{taken}Two approvers who are not the planner approve proposal {} (`fa approve --proposal {} --sign-key <key file>`); commit with `fa rule activate --plan <file|-> --approval <vid> --approval <vid>`.\nCanonical rule activation plan bytes (hex):\n{encoded}",
            plan.rule_name,
            hex(&plan.ir_digest),
            force_dates(plan.effective_from, plan.effective_until),
            authority_sentence(&rule, units),
            if taken.is_empty() { " " } else { "\n" },
            hex(&proposal),
            hex(&proposal)
        ),
    );
    Ok(())
}

fn commit_activation(
    ctx: &mut Ctx<'_>,
    args: &Args,
    path: &str,
    approvals: &[&str],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["rule_change"])?;
    let mut parsed_activation = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_rule_change(&capability, book)?;
        let bytes = read_plan_bytes(
            &ctx.files,
            path,
            RULE_ACTIVATION_PLAN_DOMAIN,
            "rule activation",
        )?;
        let plan = RuleActivationPlan::decode(&bytes).map_err(|e| {
            usage(
                format!("{path} is not a rule activation plan: {e}"),
                ACTIVATE,
            )
        })?;
        let digest = plan
            .proposal_digest(book.context())
            .map_err(|e| Fail::Internal(format!("rule activation digest: {e}")))?;
        parsed_activation = Some((plan, approval_refs(approvals, digest)?));
        Ok(())
    })?;
    let (plan, approvals) = parsed_activation
        .ok_or_else(|| Fail::Internal("rule activation plan missing after admission".into()))?;
    let activated = book.activate_rule_version(&capability, plan, approvals)??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "rule_activated",
        vec![
            ("rule", s(&activated.rule_name)),
            ("ir_digest", s(hex(&activated.binding.ir_digest))),
            (
                "effective_from",
                s(activated.binding.effective_from.render()),
            ),
            (
                "effective_until",
                day_json(activated.binding.effective_until),
            ),
            (
                "control_entry",
                s(format!("{:032x}", activated.control_entry.0)),
            ),
            (
                "recorded_at",
                Json::Int(i128::from(activated.recorded_at.0)),
            ),
            (
                "approvals",
                Json::Int(i128::try_from(activated.approvals).unwrap_or(i128::MAX)),
            ),
            ("already_recorded", Json::Bool(activated.already_recorded)),
        ],
        &format!(
            "{} rule {} at version {} from {} (record {})",
            if activated.already_recorded {
                "already activated:"
            } else {
                "activated"
            },
            activated.rule_name,
            hex(&activated.binding.ir_digest),
            force_dates(
                activated.binding.effective_from,
                activated.binding.effective_until
            ),
            activated.recorded_at.0
        ),
    );
    Ok(())
}

/// Authority for changing which rule version is in force, checked before
/// the command observes the book's rules or reads a plan.
fn admit_rule_change(capability: &fa_policy::Capability, book: &fa::Book) -> Result<(), Fail> {
    fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::RuleChange,
            book: book.context().book_id,
            legs: &[],
        },
        fa_model::EntryClass::POLICY_CONTROL,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.admit_current(capability)??;
    Ok(())
}

/// `fa rule withdraw`: plan with `--dry-run`, or commit an approved plan.
fn withdraw(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let approvals = args.flag_all("--approval");
    match (args.switch("--dry-run"), args.flag("--plan")) {
        (true, None) if approvals.is_empty() => plan_withdrawal(ctx, args),
        (false, Some(path)) => {
            if ["--from", "--reason", "--key"]
                .iter()
                .any(|flag| args.flag(flag).is_some())
                || args.positional.len() != 2
            {
                return Err(usage(
                    "the rule name, --from, --reason and --key belong to the plan; --plan carries what its approvals bind",
                    COMMIT_WITHDRAWAL,
                ));
            }
            commit_withdrawal(ctx, args, path, &approvals)
        }
        (true, _) => Err(usage(
            "--dry-run plans a withdrawal and commits nothing; it takes no --plan or --approval",
            WITHDRAW,
        )),
        (false, None) => Err(usage(
            "rule withdraw needs --dry-run (to plan a withdrawal) or --plan (to commit an approved one)",
            format!(
                "{WITHDRAW}; then two approvers run `fa approve --proposal <proposal_digest> --sign-key <key file> --as <approver>`; then {COMMIT_WITHDRAWAL}"
            ),
        )),
    }
}

/// What a withdrawal leaves uncovered, read at one recorded prefix.
struct WithdrawalGap {
    kind: fa_model::EventKind,
    /// Other rule names in force for `kind` on the withdrawal date, each with
    /// its last date when its timeline has an end.
    covered_by: Vec<(String, Option<DateDay>)>,
    /// How many recorded events this rule covers until it is withdrawn.
    losing: usize,
    /// Those of them no other rule covers, by date and code.
    events: Vec<(String, DateDay)>,
}

/// The last date a rule name is in force, when its timeline has an end.
fn last_date(bindings: &RuleBindings) -> Option<DateDay> {
    let last = bindings.0.iter().rposition(|binding| !binding.withdrawn)?;
    let (ended, after) = bindings.0.get(last..)?.split_first()?;
    let eve = after
        .first()
        .and_then(|withdrawal| withdrawal.effective_from.pred().ok());
    ended.effective_until.into_iter().chain(eve).min()
}

fn withdrawal_gap(
    book: &fa::Book,
    capability: &fa_policy::Capability,
    plan: &RuleWithdrawalPlan,
) -> Result<WithdrawalGap, Fail> {
    let rea = book.rea_snapshot(capability, None)??;
    let (_, versions) = book.rule_versions(Some(rea.known_at), capability)??;
    let (_, names) = book.rule_names(Some(rea.known_at), capability)??;
    let kinds: std::collections::BTreeMap<[u8; 32], fa_model::EventKind> = versions
        .iter()
        .map(|version| (version.rule.ir_digest(), version.rule.event()))
        .collect();
    let kind = *kinds
        .get(&plan.ir_digest)
        .ok_or_else(|| Fail::Internal("the withdrawn rule version is not in this book".into()))?;
    let reads = |name: &RuleNameRow, kind: fa_model::EventKind, day: DateDay| {
        name.bindings
            .in_force(day)
            .is_some_and(|digest| kinds.get(&digest) == Some(&kind))
    };
    let others_on = |kind: fa_model::EventKind, day: DateDay| {
        names
            .iter()
            .filter(|name| name.name != plan.rule_name && reads(name, kind, day))
            .map(|name| (name.name.clone(), last_date(&name.bindings)))
            .collect::<Vec<_>>()
    };
    // The version in force on an event's own date decides whether the rule
    // covers it: a later one, taken back as well, may read another kind.
    let withdrawn = names.iter().find(|name| name.name == plan.rule_name);
    let losing: Vec<_> = rea
        .events
        .values()
        .map(|event| &event.spec)
        .filter(|event| {
            event.occurred_on >= plan.effective_from
                && withdrawn.is_some_and(|name| reads(name, event.kind, event.occurred_on))
        })
        .collect();
    let mut events: Vec<(String, DateDay)> = losing
        .iter()
        .filter(|event| others_on(event.kind, event.occurred_on).is_empty())
        .map(|event| (event.code.clone(), event.occurred_on))
        .collect();
    events.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    Ok(WithdrawalGap {
        kind,
        covered_by: others_on(kind, plan.effective_from),
        losing: losing.len(),
        events,
    })
}

/// What the withdrawal of `rule` changes, for a person to read before they
/// approve it.
fn withdrawal_effect(rule: &str, gap: &WithdrawalGap) -> String {
    let kind = gap.kind.name();
    let covered = if gap.covered_by.is_empty() {
        format!(
            "From that date no rule covers {kind} events: fa rule derive refuses them until another version is activated."
        )
    } else {
        let others = gap
            .covered_by
            .iter()
            .map(|(name, last)| match last {
                Some(day) => format!("{name} (through {})", day.render()),
                None => name.clone(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "From that date {rule} posts nothing for {kind} events; they keep the entries of {others}."
        )
    };
    if gap.losing == 0 {
        return format!("{covered}\nNo recorded event loses its rule.");
    }
    let losing = format!(
        "{covered}\n{} recorded event(s) can no longer be derived with {rule} (an entry already posted stays)",
        gap.losing
    );
    if gap.events.is_empty() {
        return format!("{losing}; each keeps another rule.");
    }
    let shown = gap
        .events
        .iter()
        .take(10)
        .map(|(code, day)| format!("{code} ({})", day.render()))
        .collect::<Vec<_>>()
        .join(", ");
    let more = match gap.events.len().saturating_sub(10) {
        0 => String::new(),
        more => format!(" and {more} more (--json lists them all)"),
    };
    format!(
        "{losing}; {} of them have no rule left: {shown}{more}.",
        gap.events.len()
    )
}

fn plan_withdrawal(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, name] = args.positional.as_slice() else {
        return Err(usage("rule withdraw names one rule", WITHDRAW));
    };
    let Some(from) = args.flag("--from") else {
        return Err(usage(
            "rule withdraw needs --from: the first date the rule is out of force",
            WITHDRAW,
        ));
    };
    let from = day_arg("--from", from)?;
    let reason = args.require("--reason", "why the rule leaves force")?;
    // The plan reports the events it leaves without a rule, so planning
    // reads the book's events as well as its rules.
    let capability = ctx.capability(args, &["rule_change", "read"])?;
    let book = ctx
        .books
        .open_admitted(args, |book| admit_rule_change(&capability, book))?;
    let key = change_key(
        &book,
        &capability,
        args,
        name,
        b"fa-cli:rule-withdraw-key:v2",
        &[name.as_bytes(), &from.0.to_le_bytes(), reason.as_bytes()],
    )?;
    let plan = book.plan_rule_withdrawal(&capability, name, from, reason, key.as_bytes())??;
    let gap = withdrawal_gap(&book, &capability, &plan)?;
    let proposal = plan
        .proposal_digest(book.context())
        .map_err(|e| Fail::Internal(format!("rule withdrawal digest: {e}")))?;
    let bytes = plan
        .encode()
        .map_err(|e| Fail::Internal(format!("rule withdrawal plan encoding: {e}")))?;
    save_plan(&ctx.files, args, &bytes, "rule withdrawal plan")?;
    let encoded = hex(&bytes);
    let effect = withdrawal_effect(&plan.rule_name, &gap);
    let taken = takes_back(&plan.rule_name, &plan.displaces);
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "rule_withdrawal_plan",
        vec![
            ("rule", s(&plan.rule_name)),
            ("ir_digest", s(hex(&plan.ir_digest))),
            ("event_kind", s(gap.kind.name())),
            ("effective_from", s(plan.effective_from.render())),
            ("reason", s(&plan.reason)),
            (
                "displaces",
                Json::Arr(bindings_json(&plan.rule_name, &plan.displaces)),
            ),
            (
                "covered_by",
                strings(gap.covered_by.iter().map(|(name, _)| name)),
            ),
            (
                "events_losing_rule",
                Json::Int(i128::try_from(gap.losing).unwrap_or(i128::MAX)),
            ),
            (
                "events_without_rule",
                Json::Arr(
                    gap.events
                        .iter()
                        .map(|(code, day)| {
                            obj(vec![
                                ("event_code", s(code)),
                                ("occurred_on", s(day.render())),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("principal", s(format!("{:032x}", plan.principal_ref.0))),
            ("proposal_digest", s(hex(&proposal))),
            ("bytes", s(&encoded)),
            ("scope", s("rule-withdrawal-proposal")),
        ],
        &format!(
            "planned withdrawing rule {} (version {}) from {}: {}; nothing was written.\n{effect}\n{taken}Two approvers who are not the planner approve proposal {} (`fa approve --proposal {} --sign-key <key file>`); commit with `{COMMIT_WITHDRAWAL}`.\nCanonical rule withdrawal plan bytes (hex):\n{encoded}",
            plan.rule_name,
            hex(&plan.ir_digest),
            plan.effective_from.render(),
            plan.reason,
            hex(&proposal),
            hex(&proposal)
        ),
    );
    Ok(())
}

fn commit_withdrawal(
    ctx: &mut Ctx<'_>,
    args: &Args,
    path: &str,
    approvals: &[&str],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["rule_change"])?;
    let mut parsed = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_rule_change(&capability, book)?;
        let bytes = read_plan_bytes(
            &ctx.files,
            path,
            RULE_WITHDRAWAL_PLAN_DOMAIN,
            "rule withdrawal",
        )?;
        let plan = RuleWithdrawalPlan::decode(&bytes).map_err(|e| {
            usage(
                format!("{path} is not a rule withdrawal plan: {e}"),
                WITHDRAW,
            )
        })?;
        let digest = plan
            .proposal_digest(book.context())
            .map_err(|e| Fail::Internal(format!("rule withdrawal digest: {e}")))?;
        parsed = Some((plan, approval_refs(approvals, digest)?));
        Ok(())
    })?;
    let (plan, approvals) = parsed
        .ok_or_else(|| Fail::Internal("rule withdrawal plan missing after admission".into()))?;
    let version = plan.ir_digest;
    let reason = plan.reason.clone();
    let withdrawn = book.withdraw_rule_name(&capability, plan, approvals)??;
    ctx.out.at_book(&book)?;
    ctx.out.event(
        "rule_withdrawn",
        vec![
            ("rule", s(&withdrawn.rule_name)),
            ("ir_digest", s(hex(&version))),
            (
                "effective_from",
                s(withdrawn.binding.effective_from.render()),
            ),
            ("reason", s(&reason)),
            (
                "control_entry",
                s(format!("{:032x}", withdrawn.control_entry.0)),
            ),
            (
                "recorded_at",
                Json::Int(i128::from(withdrawn.recorded_at.0)),
            ),
            (
                "approvals",
                Json::Int(i128::try_from(withdrawn.approvals).unwrap_or(i128::MAX)),
            ),
            ("already_recorded", Json::Bool(withdrawn.already_recorded)),
        ],
        &format!(
            "{} rule {} from {} (record {}): {reason}. Entries already posted keep their rule version {}.",
            if withdrawn.already_recorded {
                "already withdrew"
            } else {
                "withdrew"
            },
            withdrawn.rule_name,
            withdrawn.binding.effective_from.render(),
            withdrawn.recorded_at.0,
            hex(&version),
        ),
    );
    Ok(())
}

/// The cited approvals, each bound to the plan's proposal `digest`.
fn approval_refs(approvals: &[&str], digest: [u8; 32]) -> Result<Vec<fa_model::ApprovalRef>, Fail> {
    approvals
        .iter()
        .map(|v| {
            Ok(fa_model::ApprovalRef {
                approval_vid: parse_vid(v, "--approval")?,
                approved_digest: digest,
            })
        })
        .collect()
}

/// `fa rule derive --rule <ir_digest> --event <code|vid> [--input …] [--key K]`:
/// Prepare a portable native plan with --dry-run, retain a selected intent or
/// complete automatic group with --draft, or post the derivation. Every route runs the
/// kernel's derivation and output-authority checks; publication revalidates them.
fn derive(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    derivation_draft(args)?;
    if args.positional.len() != 2 {
        return Err(usage(
            "rule derive takes no positional; name the version with --rule",
            DERIVE,
        ));
    }
    let Some(target) = args.flag("--event") else {
        return Err(usage("rule derive needs --event", DERIVE));
    };
    if args.flag_all("--rule").len() > 1 {
        return Err(usage(
            "name one --rule, or omit it to derive the complete matching set atomically",
            DERIVE,
        ));
    }
    let Some(rule) = args.flag("--rule") else {
        return derive_all(ctx, args, target);
    };
    derive_selected(ctx, args, target, rule, None)
}

/// A typed business operation shares the exact Canon derivation and native
/// plan/post pipeline with rule derive. Its family is checked in the facade;
/// the caller supplies inputs, never replacement effects or reversal timing.
pub(crate) fn derive_business_intent(
    ctx: &mut Ctx<'_>,
    args: &Args,
    kind: RuleIntentKind,
) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    derivation_draft(args)?;
    let example = format!(
        "fa {} --rule <ir_digest> --event <code|vid> [--input <name>=<value>]... [--key K] [--dry-run [--plan-out <new-file>] | --draft <name>]",
        kind.name().to_ascii_lowercase(),
    );
    if args.positional.len() != 1 {
        return Err(usage(
            "a rule-backed business intent takes no positional",
            example,
        ));
    }
    for flag in ["--rule", "--event", "--key"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("supply exactly one {flag}"), example));
        }
    }
    for flag in [
        "--intent",
        "--date",
        "--debit",
        "--credit",
        "--amount",
        "--entity",
        "--dimension",
        "--reverse-on",
        "--description",
        "--evidence",
        "--period",
        "--scenario",
        "--plan",
        "--approval",
        "--review",
        "--review-out",
        "--allow-duplicate",
    ] {
        if !args.flag_all(flag).is_empty() {
            return Err(usage(
                format!(
                    "{flag} cannot override a rule-backed intent: the selected rule and recorded event own its effects, evidence and reversal schedule"
                ),
                example,
            ));
        }
    }
    let rule = args
        .flag("--rule")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            usage(
                "a rule-backed business intent requires --rule",
                example.clone(),
            )
        })?;
    let event = args
        .flag("--event")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            usage(
                "a rule-backed business intent requires --event",
                example.clone(),
            )
        })?;
    derive_selected(ctx, args, event, rule, Some(kind))
}

fn derivation_draft(args: &Args) -> Result<Option<&str>, Fail> {
    if args.flag_all("--draft").len() > 1 {
        return Err(usage("supply exactly one --draft", DERIVE));
    }
    let draft = args.flag("--draft");
    if draft.is_some() && (args.switch("--dry-run") || args.flag("--plan-out").is_some()) {
        return Err(usage(
            "--draft retains a rehearsed derivation; it cannot be combined with --dry-run or --plan-out",
            "choose --draft <name> to retain the intent, or --dry-run to prepare a portable native plan",
        ));
    }
    if draft.is_some_and(str::is_empty) {
        return Err(usage("--draft requires the owned draft's name", DERIVE));
    }
    Ok(draft)
}

/// Select one immutable version and event, parse only the rule's declared
/// inputs, then use the same facade preparation and native posting laws on
/// every surface. A business intent additionally requires its rule family.
fn derive_selected(
    ctx: &mut Ctx<'_>,
    args: &Args,
    target: &str,
    selected_rule: &str,
    kind: Option<RuleIntentKind>,
) -> Result<(), Fail> {
    let digest = digest_arg(selected_rule, DERIVE)?;
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "post"])?;
    if let Some(name) = derivation_draft(args)?
        && cap.branch().is_some()
    {
        // A confined preparer receives only its admitted posting effects.
        // Resolve the explicit event address without listing the REA graph,
        // and leave rule metadata and source-based diagnostics in the factory.
        let mut book = ctx.books.open_admitted(args, |book| {
            book.admit_draft_sources(&cap, name)??;
            Ok(())
        })?;
        let target = target.strip_prefix("EV:").unwrap_or(target);
        let event = if target.len() == 32 && target.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            parse_vid(target, "event")?
        } else {
            fa_model::event_vid(book.context().book_id, target)
        };
        let given = supplied_inputs(&args.flag_all("--input"), &book)?;
        let key = args.flag("--key").map(str::as_bytes);
        let intent = match kind {
            Some(kind) => {
                book.prepare_rule_intent_in_draft(&cap, name, kind, &digest, event, &given, key)??
            }
            None => book.prepare_rule_entry_in_draft(&cap, name, &digest, event, &given, key)??,
        };
        let intent = in_place(&mut book, &cap, args, intent)?;
        warn_of_similar_derived(&ctx.out, &mut book, &cap, Some(name), &[intent.proposal()])?;
        return plan_intent_into_draft(&ctx.out, &mut book, cap, name, intent);
    }
    let mut admitted_seq = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        admitted_seq = Some(scope.admit_whole_book(None)??);
        Ok(())
    })?;
    let seq =
        admitted_seq.ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
    let rea = book.rea_snapshot(&cap, Some(seq))??;
    let event = find_event(&rea, book.context().book_id, target).ok_or_else(|| {
        usage(
            format!("no event `{target}` in this book at {}", rea.known_at.0),
            "fa event list --book <dir> --json",
        )
    })?;
    let event_vid = event.vid;
    let (_, version) = book.rule_version(&digest, Some(rea.known_at), &cap)??;
    let rule = version.ok_or_else(|| unknown_version(&digest))?.rule;
    if let Some(kind) = kind {
        kind.validate_rule(&rule)
            .map_err(|error| rule_intent_refusal(&rule, &error))?;
    }
    let given = inputs(
        &rule,
        &args.flag_all("--input"),
        &book,
        Some(event.spec.occurred_on),
        &book.context().units,
    )?;
    let key = match args.flag("--key") {
        Some(key) => key.to_string(),
        None => default_key(event_vid, &rule, &given)?,
    };
    if kind.is_none()
        && derivation_draft(args)?.is_none()
        && let Some(run) =
            book.rule_without_entry(&cap, &digest, event_vid, &given, key.as_bytes())??
    {
        let without_entry = record_runs(&mut book, &cap, args, vec![run])?;
        ctx.out.at_book(&book)?;
        emit_derivations(&ctx.out, &event.spec.code, &[], None, &without_entry, &[]);
        return Ok(());
    }
    let intent = match kind {
        Some(kind) => {
            book.prepare_rule_intent(&cap, kind, &digest, event_vid, &given, key.as_bytes())??
        }
        None => book.prepare_rule_entry(&cap, &digest, event_vid, &given, key.as_bytes())??,
    };
    let intent = in_place(&mut book, &cap, args, intent)?;
    if let Some(name) = derivation_draft(args)? {
        warn_of_similar_derived(&ctx.out, &mut book, &cap, Some(name), &[intent.proposal()])?;
        return plan_intent_into_draft(&ctx.out, &mut book, cap, name, intent);
    }
    if args.switch("--dry-run") {
        // The plan warns by itself.
        let plan = book.plan(intent, &cap)??;
        ctx.out.at_book(&book)?;
        return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &cap);
    }
    warn_of_similar_derived(&ctx.out, &mut book, &cap, None, &[intent.proposal()])?;
    let posted = book.post(fa_journal::PostRequest {
        proposal: intent.proposal().clone(),
        approvals: intent.approvals().to_vec(),
        capability: cap.clone(),
        plan_certificate: None,
    })??;
    ctx.out.at_book(&book)?;
    document_claim::note_repeat(&ctx.out, &book, &cap, &posted)?;
    crate::cli::emit_posted(&ctx.out, posted, rule.produces().name(), false, None, None)
}

/// Point out what the entries that a rule derives look like, before they are
/// posted or go to `draft`. Someone may have entered the event by hand. Never
/// a refusal: the rule computes its entry whole, so there is no room for the
/// reason why it is separate.
fn warn_of_similar_derived(
    out: &Out,
    book: &mut fa::Book,
    cap: &fa_policy::Capability,
    draft: Option<&str>,
    derived: &[&fa_model::EntryPayload],
) -> Result<(), Fail> {
    let staged = match draft.map(|name| staged_entries(book, cap, name)) {
        Some(Ok(staged)) => staged,
        // Who may not read the draft is told that nothing was compared.
        None | Some(Err(Fail::Refusal(_))) => Vec::new(),
        Some(Err(other)) => return Err(other),
    };
    let staged: Vec<_> = staged
        .iter()
        .map(|(vid, entry)| (*vid, &entry.proposal))
        .collect();
    warn_of_similar_planned(out, book, derived, cap, &staged)
}

fn proposals(batch: &fa::PostBatch) -> Vec<&fa_model::EntryPayload> {
    batch
        .members()
        .iter()
        .map(fa::PostIntent::proposal)
        .collect()
}

/// The derivation at the place its flag names, beside or after an earlier
/// entry of the same rule and event, or unchanged without a flag.
fn in_place(
    book: &mut fa::Book,
    cap: &fa_policy::Capability,
    args: &Args,
    intent: fa::PostIntent,
) -> Result<fa::PostIntent, Fail> {
    Ok(match document_claim::recorded_place(book, cap, args)? {
        Some(place) => fa::rule::derivation_in_place(&intent, place, args.flag("--key").is_some())?,
        None => intent,
    })
}

/// The request itself, within the 64-byte key bound: deriving the same
/// version over the same event with the same inputs is a retry.
fn default_key(
    event: fgdb_types::VId,
    rule: &CompiledRule,
    inputs: &Inputs,
) -> Result<String, Fail> {
    fa::rule::default_derivation_key(rule, event, inputs)
        .map_err(|error| usage(format!("the inputs do not fit the rule: {error}"), DERIVE))
}

/// Without --rule, derive the complete active matching set in one native
/// atomic batch. Inputs are scoped by rule name; a missing input or rule, or
/// any refused member, prevents every publication. --dry-run retains the same
/// complete request, including every member's exact input values.
fn derive_all(ctx: &mut Ctx<'_>, args: &Args, target: &str) -> Result<(), Fail> {
    if args.flag("--key").is_some() {
        return Err(usage(
            "--key names one rule's derivation: give --rule with it",
            DERIVE,
        ));
    }
    if document_claim::place_flag(args)?.is_some() {
        return Err(usage(
            "--in-addition-to and --after-reversal name one rule's entry: give --rule with them",
            DERIVE,
        ));
    }
    let supplied = args.flag_all("--input");
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "post"])?;
    if let Some(name) = derivation_draft(args)?
        && cap.branch().is_some()
    {
        // The confined factory returns only the complete admitted posting
        // group. It keeps the event and rule catalog behind draft admission.
        let mut book = ctx.books.open_admitted(args, |book| {
            book.admit_draft_sources(&cap, name)??;
            Ok(())
        })?;
        let target = target.strip_prefix("EV:").unwrap_or(target);
        let event = if target.len() == 32 && target.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            parse_vid(target, "event")?
        } else {
            fa_model::event_vid(book.context().book_id, target)
        };
        let inputs = automatic_inputs(&supplied, &book, None)?;
        let batch = if supplied.is_empty() {
            book.prepare_rule_batch_in_draft(&cap, name, event)??
        } else {
            book.prepare_rule_batch_with_inputs_in_draft(&cap, name, event, &inputs)??
        };
        warn_of_similar_derived(&ctx.out, &mut book, &cap, Some(name), &proposals(&batch))?;
        return plan_batch_into_draft(&ctx.out, &mut book, cap, name, batch);
    }
    let mut admitted_seq = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        admitted_seq = Some(scope.admit_whole_book(None)??);
        Ok(())
    })?;
    let seq =
        admitted_seq.ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
    let rea = book.rea_snapshot(&cap, Some(seq))??;
    let event = find_event(&rea, book.context().book_id, target).ok_or_else(|| {
        usage(
            format!("no event `{target}` in this book at {}", rea.known_at.0),
            "fa event list --book <dir> --json",
        )
    })?;
    let inputs = automatic_inputs(&supplied, &book, Some(event.spec.occurred_on))?;
    let prepared = if supplied.is_empty() {
        book.prepare_rule_batch(&cap, event.vid)??
    } else {
        book.prepare_rule_batch_with_inputs(&cap, event.vid, &inputs)??
    };
    // Planning and drafting write nothing, so a rule without an entry must
    // be on record before the rest of its group can be complete there.
    let draft = derivation_draft(args)?;
    if (draft.is_some() || (args.switch("--dry-run") && prepared.batch.is_some()))
        && let Some(refusal) = prepared.unrecorded()
    {
        return Err(refusal.into());
    }
    let fa::rule::PreparedRuleBatch {
        event_code,
        rules,
        batch,
        without_entry,
        lapsed,
    } = prepared;
    // A posted derivation lists these in its result; a plan has no such list.
    let note_lapsed = |out: &Out| {
        for rule in &lapsed {
            out.warn(lapsed_rule(rule, &event_code));
        }
    };
    if let (Some(name), Some(batch)) = (draft, batch.as_ref()) {
        note_lapsed(&ctx.out);
        warn_of_similar_derived(&ctx.out, &mut book, &cap, Some(name), &proposals(batch))?;
        return plan_batch_into_draft(&ctx.out, &mut book, cap, name, batch.clone());
    }
    if args.switch("--dry-run")
        && let Some(batch) = batch
    {
        note_lapsed(&ctx.out);
        let plan = book.plan_batch(batch, &cap)??;
        return emit_batch_plan(&ctx.out, &book, &ctx.files, args, &plan, &cap);
    }
    // Each run without an entry is its own true record. Once they stand, the
    // kernel accepts the group without those rules and posts it atomically.
    let without_entry = record_runs(&mut book, &cap, args, without_entry)?;
    let posted = match batch {
        Some(batch) if !args.switch("--dry-run") => {
            warn_of_similar_derived(&ctx.out, &mut book, &cap, None, &proposals(&batch))?;
            let posted = book.post_batch(batch, &cap)?;
            // The refusal speaks for the entries alone.
            if posted.is_err() {
                for (run, _) in &without_entry {
                    if let Some(at) = run.recorded_at {
                        ctx.out.warn(format!(
                            "no entry was posted, but one run is on record at sequence {}: {}",
                            at.0,
                            run.reason()
                        ));
                    }
                }
            }
            Some(posted?)
        }
        _ => None,
    };
    if posted
        .as_ref()
        .is_some_and(|posted| posted.entries.len() != rules.len())
    {
        return Err(Fail::Internal(
            "the recorded automatic batch has a different member count".into(),
        ));
    }
    ctx.out.at_book(&book)?;
    if let Some(posted) = &posted {
        document_claim::note_repeated_batch(&ctx.out, &book, &cap, posted)?;
    }
    emit_derivations(
        &ctx.out,
        &event_code,
        &rules,
        posted.as_ref(),
        &without_entry,
        &lapsed,
    );
    Ok(())
}

/// What a rule that left force before the event's date means for the event.
fn lapsed_rule(rule: &fa_journal::rule::LapsedRule, event_code: &str) -> String {
    format!(
        "rule `{}` {}, so it posts nothing for event {event_code}",
        rule.name, rule.how
    )
}

/// Record each run that is not on record yet, unless this is a dry run. The
/// flag says whether the run was already recorded.
fn record_runs(
    book: &mut fa::Book,
    cap: &fa_policy::Capability,
    args: &Args,
    runs: Vec<fa::rule::RuleWithoutEntry>,
) -> Result<Vec<(fa::rule::RuleWithoutEntry, bool)>, Fail> {
    let dry_run = args.switch("--dry-run");
    runs.into_iter()
        .map(|mut run| {
            let mut already = run.recorded_at.is_some();
            if !already && !dry_run {
                let recorded = book.record_rule_no_entry(cap, &run)??;
                run.recorded_at = Some(recorded.recorded_at);
                already = recorded.already_recorded;
            }
            Ok((run, already))
        })
        .collect()
}

/// The outcome of deriving an event: the entries posted together, the rules
/// that ran and produced none, and those no longer in force on its date.
fn emit_derivations(
    out: &Out,
    event_code: &str,
    rules: &[fa::rule::RuleBatchMember],
    posted: Option<&fa_journal::BatchPosted>,
    without_entry: &[(fa::rule::RuleWithoutEntry, bool)],
    lapsed: &[fa_journal::rule::LapsedRule],
) {
    let derived: Vec<Json> = posted
        .into_iter()
        .flat_map(|posted| {
            rules.iter().zip(&posted.entries).map(|(rule, entry)| {
                obj(vec![
                    ("rule", s(&rule.name)),
                    ("ir_digest", s(hex(&rule.ir_digest))),
                    ("vid", s(format!("{:032x}", entry.vid.0))),
                    ("recorded_at", Json::Int(i128::from(posted.recorded_at.0))),
                    ("already_recorded", Json::Bool(posted.already_recorded)),
                ])
            })
        })
        .collect();
    let mut lines = Vec::new();
    if let Some(posted) = posted {
        lines.push(format!(
            "event {event_code}: {} rule-derived entr{} {} atomically at sequence {}",
            derived.len(),
            if derived.len() == 1 { "y" } else { "ies" },
            if posted.already_recorded {
                "already recorded"
            } else {
                "posted"
            },
            posted.recorded_at.0,
        ));
    }
    lines.extend(without_entry.iter().map(|(run, already)| {
        let standing = match (run.recorded_at, already) {
            (None, _) => "not recorded (dry run)".to_string(),
            (Some(at), true) => format!("already recorded at sequence {}", at.0),
            (Some(at), false) => format!("recorded at sequence {}", at.0),
        };
        format!("no entry: {}; {standing}", run.reason())
    }));
    lines.extend(lapsed.iter().map(|rule| lapsed_rule(rule, event_code)));
    out.event(
        "rule_derivations",
        vec![
            ("event_code", s(event_code)),
            (
                "entries",
                Json::Int(i128::try_from(derived.len()).unwrap_or(i128::MAX)),
            ),
            ("derived", Json::Arr(derived)),
            (
                "skipped",
                Json::Arr(
                    lapsed
                        .iter()
                        .map(|rule| {
                            obj(vec![
                                ("rule", s(&rule.name)),
                                ("ir_digest", s(hex(&rule.ir_digest))),
                                ("reason", s(&rule.how)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "without_entry",
                Json::Arr(
                    without_entry
                        .iter()
                        .map(|(run, already)| {
                            obj(vec![
                                ("rule", s(&run.name)),
                                ("ir_digest", s(hex(&run.run.ir_digest))),
                                ("reason", s(run.reason())),
                                (
                                    "recorded_at",
                                    run.recorded_at
                                        .map_or(Json::Null, |at| Json::Int(i128::from(at.0))),
                                ),
                                ("already_recorded", Json::Bool(*already)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ],
        &lines.join("\n"),
    );
}

/// `fa rule list [--as-known-at HEAD|<seq>]`.
fn list(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage("rule list takes no positional", LIST));
    }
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
    let (requested_at, at) = resolved
        .ok_or_else(|| Fail::Internal("rule list known-at coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let (at, versions) = book.rule_versions(requested_at, &cap)??;
    let (_, names) = book.rule_names(Some(at), &cap)??;
    ctx.out.at_prefix(&book, at);
    let human: Vec<String> = versions
        .iter()
        .map(|v| {
            format!(
                "{:<24} v{:<4} {:<12} {} (proposed at {})",
                v.rule.name(),
                v.rule.version(),
                v.rule.event().name(),
                hex(&v.rule.ir_digest()),
                v.created_at.0
            )
        })
        .collect();
    ctx.out.event(
        "rule_versions",
        vec![
            (
                "count",
                Json::Int(i128::try_from(versions.len()).unwrap_or(i128::MAX)),
            ),
            (
                "versions",
                Json::Arr(versions.iter().map(version_json).collect()),
            ),
            (
                "bindings",
                Json::Arr(
                    names
                        .iter()
                        .flat_map(|name| bindings_json(&name.name, &name.bindings))
                        .collect(),
                ),
            ),
        ],
        &if human.is_empty() {
            "no rule versions (fa rule propose <file>)".to_string()
        } else {
            human
                .into_iter()
                .chain(
                    names
                        .iter()
                        .flat_map(|name| binding_lines(&name.name, &name.bindings)),
                )
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

/// `fa rule show <ir_digest> [--as-known-at HEAD|<seq>]`.
fn show(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let [_, _, target] = args.positional.as_slice() else {
        return Err(usage("rule show names one version's ir_digest", SHOW));
    };
    let digest = digest_arg(target, SHOW)?;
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
    let (requested_at, at) = resolved
        .ok_or_else(|| Fail::Internal("rule show known-at coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let (at, version) = book.rule_version(&digest, requested_at, &cap)??;
    ctx.out.at_prefix(&book, at);
    let version = version.ok_or_else(|| unknown_version(&digest))?;
    let rule = &version.rule;
    let mut fields = rule_fields(rule);
    fields.push(("proposed_at", Json::Int(i128::from(version.created_at.0))));
    fields.extend(dependency_fields(rule, &book.context().units));
    fields.push(("source", s(&version.spec.source)));
    ctx.out.event(
        "rule_version",
        fields,
        &format!(
            "rule {} v{} for {} events, version {} (proposed at {})\nposts to {}\n\n{}",
            rule.name(),
            rule.version(),
            rule.event().name(),
            hex(&rule.ir_digest()),
            version.created_at.0,
            accounts_line(rule),
            version.spec.source
        ),
    );
    Ok(())
}

/// Parse a value without observing any source declaration. Canon checks the
/// supplied type and unit inside its admitted native boundary.
fn supplied_input_value(
    name: &str,
    value: &str,
    book: &fa::Book,
    on_date: Option<DateDay>,
) -> Result<InputValue, Fail> {
    match DateDay::parse(value) {
        Ok(date) => Ok(InputValue::Date(date)),
        Err(_) => match on_date {
            Some(day) => {
                fa_journal::parse_amount_on(&book.context().units, book.unit_cutovers(), value, day)
            }
            None => Amount::parse(value, &book.context().units),
        }
        .map(InputValue::Amount)
        .map_err(|error| {
            usage(
                format!("--input {name}: `{value}` is neither a date nor an exact amount: {error}"),
                "supply YYYY-MM-DD or an exact amount with its unit, such as \"10.00 USD\"",
            )
        }),
    }
}

/// Automatic derivation scopes every value to exactly one active rule name.
/// The native factory checks that every scope belongs to the complete set and
/// that each rule receives exactly its declared inputs.
fn automatic_inputs(
    given: &[&str],
    book: &fa::Book,
    on_date: Option<DateDay>,
) -> Result<RuleBatchInputs, Fail> {
    let mut out = RuleBatchInputs::new();
    let mut names = std::collections::BTreeSet::new();
    for &raw in given {
        let Some((qualified, value)) = raw.split_once('=') else {
            return Err(usage(
                format!("--input `{raw}` is not <rule-name>.<input>=<value>"),
                DERIVE,
            ));
        };
        let Some((rule, name)) = qualified.split_once('.') else {
            return Err(usage(
                format!("automatic --input `{qualified}` needs a rule-name scope"),
                "--input <rule-name>.<input>=<value>; with --rule, use --input <input>=<value>",
            ));
        };
        if rule.is_empty() || name.is_empty() || name.contains('.') {
            return Err(usage(
                format!("--input `{qualified}` is not one rule name and one input name"),
                DERIVE,
            ));
        }
        if !names.insert(qualified) {
            return Err(usage(
                format!("--input `{qualified}` was supplied more than once"),
                "supply each rule's input exactly once",
            ));
        }
        let value = supplied_input_value(qualified, value, book, on_date)?;
        out.entry(rule.to_string()).or_default().set(name, value);
    }
    Ok(out)
}

/// Parse only caller-supplied values for a source-only draft. The native
/// factory checks the selected rule's declarations without exposing them.
fn supplied_inputs(given: &[&str], book: &fa::Book) -> Result<Inputs, Fail> {
    let mut out = Inputs::new();
    let mut names = std::collections::BTreeSet::new();
    for &raw in given {
        let Some((name, value)) = raw.split_once('=') else {
            return Err(usage(
                format!("--input `{raw}` is not <name>=<value>"),
                "--input as_of=2026-03-31 or --input fee=\"10.00 USD\"",
            ));
        };
        if !names.insert(name) {
            return Err(usage(
                format!("--input `{name}` was supplied more than once"),
                "supply each input exactly once",
            ));
        }
        out.set(name, supplied_input_value(name, value, book, None)?);
    }
    Ok(out)
}

fn inputs(
    rule: &CompiledRule,
    given: &[&str],
    book: &fa::Book,
    on_date: Option<DateDay>,
    fallback_units: &fa_money::UnitRegistry,
) -> Result<Inputs, Fail> {
    let mut out = Inputs::new();
    let mut names = std::collections::BTreeSet::new();
    for &raw in given {
        let Some((name, value)) = raw.split_once('=') else {
            return Err(usage(
                format!("--input `{raw}` is not <name>=<value>"),
                "--input as_of=2026-03-31 or --input fee=\"10.00 USD\"",
            ));
        };
        if !names.insert(name) {
            return Err(usage(
                format!("--input `{name}` was supplied more than once"),
                "supply each input exactly once",
            ));
        }
        let Some(decl) = rule.inputs().iter().find(|decl| decl.name == name) else {
            let declared: Vec<&str> = rule.inputs().iter().map(|d| d.name.as_str()).collect();
            return Err(usage(
                format!(
                    "the rule declares no input `{name}`; it declares [{}]",
                    declared.join(", ")
                ),
                EVAL,
            ));
        };
        let parsed = match &decl.ty {
            InputType::Date => DateDay::parse(value).map(InputValue::Date).map_err(|e| {
                usage(
                    format!("--input {name}: `{value}` is not a date ({e:?})"),
                    format!("--input {name}=YYYY-MM-DD"),
                )
            })?,
            InputType::Amount(unit) => {
                let amount = match on_date {
                    Some(day) => fa_journal::parse_amount_on(
                        &book.context().units,
                        book.unit_cutovers(),
                        value,
                        day,
                    ),
                    None => Amount::parse(value, fallback_units),
                }
                .map_err(|e| {
                    usage(
                        format!("--input {name}: `{value}`: {e}"),
                        format!("--input {name}=\"12.50 <UNIT>\""),
                    )
                })?;
                if amount.unit != *unit {
                    return Err(usage(
                        format!("--input {name} is declared in another unit than `{value}`"),
                        "fa rule check <file> lists each input's unit",
                    ));
                }
                InputValue::Amount(amount)
            }
        };
        out.set(name, parsed);
    }
    Ok(out)
}

fn side_name(side: Side) -> &'static str {
    match side {
        Side::Debit => "debit",
        Side::Credit => "credit",
    }
}

fn leg_json(leg: &fa::rule::DerivedLeg, units: &fa_money::UnitRegistry) -> Json {
    obj(vec![
        ("side", s(side_name(leg.side))),
        ("account", s(&leg.account)),
        ("amount", s(leg.amount.render(units))),
        (
            "dimensions",
            Json::Arr(
                leg.dims
                    .iter()
                    .map(|(dimension, code)| s(format!("{dimension}={code}")))
                    .collect(),
            ),
        ),
    ])
}

/// `fa rule eval (<rule-file|-> | --rule <ir_digest>) --event <code|vid>
/// [--input <name>=<value>]...`.
fn eval(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let Some(target) = args.flag("--event") else {
        return Err(usage("rule eval needs --event", EVAL));
    };
    let from_journal = match (args.flag("--rule"), args.positional.len()) {
        (Some(digest), 2) => Some(digest_arg(digest, EVAL)?),
        (None, 3) => None,
        _ => {
            return Err(usage(
                "rule eval takes one rule file or `--rule <ir_digest>`, not both",
                EVAL,
            ));
        }
    };
    let rule_path = match from_journal {
        Some(_) => None,
        None => Some(source(args, EVAL)?),
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut admitted_seq = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (known_at, _) = known_at_read_flag(args, book, &ctx.out, &cap)?;
        let seq = scope.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        admitted_seq = Some(seq);
        Ok(())
    })?;
    let seq =
        admitted_seq.ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
    let text = match rule_path {
        Some(path) => Some(ctx.files.read_text(path)?),
        None => None,
    };
    let rea = book.rea_snapshot(&cap, Some(seq))??;
    ctx.out.at_prefix(&book, rea.known_at);
    let rule = match (&text, from_journal) {
        (Some(text), _) => compile_rule(book.context(), text).map_err(Fail::Refusal)?,
        (None, Some(digest)) => {
            let (_, version) = book.rule_version(&digest, Some(rea.known_at), &cap)??;
            version.ok_or_else(|| unknown_version(&digest))?.rule
        }
        (None, None) => return Err(Fail::Internal("rule eval selected no rule".into())),
    };
    let event = find_event(&rea, book.context().book_id, target).ok_or_else(|| {
        usage(
            format!("no event `{target}` in this book at {}", rea.known_at.0),
            "fa event list --book <dir> --json",
        )
    })?;
    let units = crate::cli::units_at_known_at(&book, rea.known_at);
    let units = units.as_ref();
    let given = inputs(
        &rule,
        &args.flag_all("--input"),
        &book,
        Some(event.spec.occurred_on),
        units,
    )?;
    let derived: Derivation =
        fa::rule::evaluate(&rule, &event.spec, &given).map_err(|error| match &error {
            EvalError::MissingInput { name } => usage(
                format!("the rule declares input `{name}`; supply it"),
                format!("--input {name}=<value>"),
            ),
            _ => Fail::Refusal(evaluation_refusal(
                book.context(),
                &rule,
                &event.spec.code,
                &error,
            )),
        })?;
    ctx.out.known_at(rea.known_at);
    let mut human = vec![format!(
        "rule {} v{} over event {} derives {} legs effective {}{} (nothing is posted)",
        rule.name(),
        rule.version(),
        event.spec.code,
        derived.legs.len(),
        derived.effective.render(),
        derived.reverse_on.map_or(String::new(), |day| format!(
            ", reversing on {}",
            day.render()
        ))
    )];
    human.extend(derived.legs.iter().map(|leg| {
        format!(
            "{:<6} {:<12} {:>20} {}",
            side_name(leg.side),
            leg.account,
            leg.amount.render(units),
            leg.dims
                .iter()
                .map(|(dimension, code)| format!("{dimension}={code}"))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }));
    let mut fields = rule_fields(&rule);
    fields.extend([
        ("event_code", s(&event.spec.code)),
        ("event_vid", s(format!("{:032x}", event.vid.0))),
        ("event_digest", s(hex(&derived.event_digest))),
        ("inputs_digest", s(hex(&derived.inputs_digest))),
        ("effective", s(derived.effective.render())),
        ("reverse_on", day_json(derived.reverse_on)),
        (
            "legs",
            Json::Arr(
                derived
                    .legs
                    .iter()
                    .map(|leg| leg_json(leg, units))
                    .collect(),
            ),
        ),
    ]);
    ctx.out.event("rule_evaluated", fields, &human.join("\n"));
    Ok(())
}

/// `fa rule backtest (<rule-file|-> | --rule <ir_digest>) [--compare
/// <ir_digest>] [--from D] [--to D] [--input …] [--as-known-at …]` (plan
/// §10.6): run a candidate version over the book's recorded events of its
/// kind and report every event whose entry would differ from the
/// baseline's. The baseline is the `--compare` version, or else the version
/// of the candidate's rule name in force on the event's date (what `fa rule
/// derive` posts). Two derivations are the same entry when their effective
/// dates and legs agree, in any order. Nothing is written.
fn backtest(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let from_journal = match (args.flag("--rule"), args.positional.len()) {
        (Some(digest), 2) => Some(digest_arg(digest, BACKTEST)?),
        (None, 3) => None,
        _ => {
            return Err(usage(
                "rule backtest takes one rule file or `--rule <ir_digest>`, not both",
                BACKTEST,
            ));
        }
    };
    let compare = args
        .flag("--compare")
        .map(|digest| digest_arg(digest, BACKTEST))
        .transpose()?;
    let from = args
        .flag("--from")
        .map(|day| day_arg("--from", day))
        .transpose()?;
    let to = args
        .flag("--to")
        .map(|day| day_arg("--to", day))
        .transpose()?;
    if let (Some(from), Some(to)) = (from, to)
        && from > to
    {
        return Err(usage(
            format!("--from {} is after --to {}", from.render(), to.render()),
            BACKTEST,
        ));
    }
    let rule_path = match from_journal {
        Some(_) => None,
        None => Some(source(args, BACKTEST)?),
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut admitted_seq = None;
    let book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let (known_at, _) = known_at_read_flag(args, book, &ctx.out, &cap)?;
        let seq = scope.admit_whole_book(known_at)??;
        crate::cli::reject_future_whole_book_prefix(book, &cap, known_at)?;
        admitted_seq = Some(seq);
        Ok(())
    })?;
    let seq =
        admitted_seq.ok_or_else(|| Fail::Internal("event snapshot prefix is missing".into()))?;
    let text = match rule_path {
        Some(path) => Some(ctx.files.read_text(path)?),
        None => None,
    };
    let rea = book.rea_snapshot(&cap, Some(seq))??;
    ctx.out.at_prefix(&book, rea.known_at);
    let held = |digest: &[u8; 32]| -> Result<CompiledRule, Fail> {
        let (_, version) = book.rule_version(digest, Some(rea.known_at), &cap)??;
        Ok(version.ok_or_else(|| unknown_version(digest))?.rule)
    };
    let candidate = match (&text, from_journal) {
        (Some(text), _) => compile_rule(book.context(), text).map_err(Fail::Refusal)?,
        (None, Some(digest)) => held(&digest)?,
        (None, None) => return Err(Fail::Internal("rule backtest selected no rule".into())),
    };
    let units = crate::cli::units_at_known_at(&book, rea.known_at);
    let units = units.as_ref();
    let raw = args.flag_all("--input");
    let given = inputs(&candidate, &raw, &book, None, units)?;
    let mut versions = std::collections::BTreeMap::new();
    if let Some(digest) = compare {
        let rule = held(&digest)?;
        if rule.event() != candidate.event() {
            return Err(usage(
                format!(
                    "--compare {} is rule {} for event {}, not {}",
                    hex(&digest),
                    rule.name(),
                    rule.event().name(),
                    candidate.event().name()
                ),
                "compare versions of rules for the same event kind",
            ));
        }
        versions.insert(digest, rule);
    }
    // Without --compare: the candidate's name's activations decide.
    let bindings = match compare {
        Some(_) => None,
        None => {
            let (_, names) = book.rule_names(Some(rea.known_at), &cap)??;
            names
                .into_iter()
                .find(|name| name.name == candidate.name())
                .map(|name| name.bindings)
        }
    };
    let mut events: Vec<&fa_journal::EventRow> = rea
        .events
        .values()
        .filter(|event| {
            event.spec.kind == candidate.event()
                && from.is_none_or(|from| event.spec.occurred_on >= from)
                && to.is_none_or(|to| event.spec.occurred_on <= to)
        })
        .collect();
    events.sort_by(|a, b| {
        a.spec
            .occurred_on
            .cmp(&b.spec.occurred_on)
            .then_with(|| a.spec.code.cmp(&b.spec.code))
    });
    let (mut same, mut differs, mut refused, mut no_baseline) = (0i128, 0i128, 0i128, 0i128);
    let mut rows = Vec::new();
    let mut human = Vec::new();
    for event in &events {
        let baseline_digest = compare.or_else(|| {
            bindings
                .as_ref()
                .and_then(|bindings| bindings.in_force(event.spec.occurred_on))
        });
        if let Some(digest) = baseline_digest
            && !versions.contains_key(&digest)
        {
            versions.insert(digest, held(&digest)?);
        }
        let mine = fa::rule::evaluate(&candidate, &event.spec, &given);
        let theirs = match baseline_digest.and_then(|digest| versions.get(&digest)) {
            Some(rule) => {
                // The baseline takes the --input values it declares.
                let declared: Vec<&str> = raw
                    .iter()
                    .copied()
                    .filter(|raw| {
                        raw.split_once('=').is_some_and(|(name, _)| {
                            rule.inputs().iter().any(|decl| decl.name == name)
                        })
                    })
                    .collect();
                Some(fa::rule::evaluate(
                    rule,
                    &event.spec,
                    &inputs(rule, &declared, &book, Some(event.spec.occurred_on), units)?,
                ))
            }
            None => None,
        };
        let (outcome, detail) = match (&mine, &theirs) {
            (Ok(a), Some(Ok(b))) if same_entry(a, b, units) => {
                same += 1;
                continue;
            }
            (Ok(_), Some(Ok(_))) => {
                differs += 1;
                ("differs", None)
            }
            (Err(error), Some(Ok(_))) => {
                refused += 1;
                ("candidate_refused", Some(format!("candidate: {error}")))
            }
            (Ok(_), Some(Err(error))) => {
                refused += 1;
                ("baseline_refused", Some(format!("baseline: {error}")))
            }
            (Err(mine), Some(Err(theirs))) => {
                refused += 1;
                (
                    "both_refused",
                    Some(format!("candidate: {mine}; baseline: {theirs}")),
                )
            }
            (_, None) => {
                no_baseline += 1;
                (
                    "no_baseline",
                    mine.as_ref()
                        .err()
                        .map(|error| format!("candidate: {error}")),
                )
            }
        };
        let effective = |derived: Option<&Derivation>| {
            derived.map_or(Json::Null, |derived| s(derived.effective.render()))
        };
        let legs = |derived: Option<&Derivation>| {
            Json::Arr(derived.map_or_else(Vec::new, |derived| {
                derived
                    .legs
                    .iter()
                    .map(|leg| leg_json(leg, units))
                    .collect()
            }))
        };
        let theirs = theirs.as_ref().and_then(|theirs| theirs.as_ref().ok());
        human.push(format!(
            "{} {} {outcome}{}{}",
            event.spec.code,
            event.spec.occurred_on.render(),
            baseline_digest.map_or(String::new(), |digest| format!(
                " (baseline {})",
                hex(&digest)
            )),
            detail
                .as_deref()
                .map_or(String::new(), |detail| format!(": {detail}")),
        ));
        rows.push(obj(vec![
            ("event_code", s(&event.spec.code)),
            ("occurred_on", s(event.spec.occurred_on.render())),
            ("outcome", s(outcome)),
            (
                "baseline",
                baseline_digest.map_or(Json::Null, |digest| s(hex(&digest))),
            ),
            ("effective", effective(mine.as_ref().ok())),
            ("baseline_effective", effective(theirs)),
            (
                "reverse_on",
                day_json(mine.as_ref().ok().and_then(|derived| derived.reverse_on)),
            ),
            (
                "baseline_reverse_on",
                day_json(theirs.and_then(|derived| derived.reverse_on)),
            ),
            ("legs", legs(mine.as_ref().ok())),
            ("baseline_legs", legs(theirs)),
            ("detail", detail.map_or(Json::Null, s)),
        ]));
    }
    ctx.out.known_at(rea.known_at);
    human.insert(
        0,
        format!(
            "rule {} v{} over {} {} event{}: {same} same, {differs} differ, {refused} refused, {no_baseline} without a baseline (nothing is posted)",
            candidate.name(),
            candidate.version(),
            events.len(),
            candidate.event().name(),
            if events.len() == 1 { "" } else { "s" },
        ),
    );
    let day = |day: Option<DateDay>| day.map_or(Json::Null, |day| s(day.render()));
    let mut fields = rule_fields(&candidate);
    fields.extend([
        (
            "compare",
            compare.map_or(Json::Null, |digest| s(hex(&digest))),
        ),
        ("from", day(from)),
        ("to", day(to)),
        ("events", Json::Int(events.len() as i128)),
        ("same", Json::Int(same)),
        ("differs", Json::Int(differs)),
        ("refused", Json::Int(refused)),
        ("no_baseline", Json::Int(no_baseline)),
        ("rows", Json::Arr(rows)),
    ]);
    ctx.out.event("rule_backtest", fields, &human.join("\n"));
    Ok(())
}

/// Two derivations post the same entry: the same effective date, the same
/// reversal (or none), and the same legs, in any order.
fn same_entry(a: &Derivation, b: &Derivation, units: &fa_money::UnitRegistry) -> bool {
    a.effective == b.effective
        && a.reverse_on == b.reverse_on
        && leg_keys(&a.legs, units) == leg_keys(&b.legs, units)
}

/// `fa rule test (<rule-file|-> | --rule <ir_digest>) --golden <file|dir>...`
/// (plan §10.5): run the rule over its golden corpus. Each case is one TOML
/// file: an event, the inputs, and the entry or refusal the rule must
/// derive (GOLDEN). A directory contributes its `*.toml` files in name
/// order. Every case runs; unless all hold, the report is a verification
/// failure (exit 8). Nothing is written.
fn test(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let from_journal = match (args.flag("--rule"), args.positional.len()) {
        (Some(digest), 2) => Some(digest_arg(digest, TEST)?),
        (None, 3) => None,
        _ => {
            return Err(usage(
                "rule test takes one rule file or `--rule <ir_digest>`, not both",
                TEST,
            ));
        }
    };
    let corpus = args.flag_all("--golden");
    if corpus.is_empty() {
        return Err(usage("rule test needs --golden <file|dir>", TEST));
    }
    let rule_path = match from_journal {
        Some(_) => None,
        None => Some(source(args, TEST)?),
    };
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read"])?;
    let mut cases = Vec::new();
    let mut text = None;
    let book = ctx.books.open_admitted(args, |book| {
        let scope = book.read_scope(who, &cap)??;
        let _admitted = scope.admit_whole_book(None)??;
        for path in &corpus {
            let resolved = ctx.files.resolve(path);
            if !resolved.is_dir() {
                cases.push((path.to_string(), ctx.files.read_text(path)?));
                continue;
            }
            let listing = |e: std::io::Error| usage(format!("--golden {path}: {e}"), TEST);
            let mut names = Vec::new();
            for entry in std::fs::read_dir(&resolved).map_err(listing)? {
                let entry = entry.map_err(listing)?;
                // Regular files only: a symlink could name a file outside a
                // contained directory.
                let name = entry.file_name().to_string_lossy().into_owned();
                if entry.file_type().is_ok_and(|kind| kind.is_file()) && name.ends_with(".toml") {
                    names.push(name);
                }
            }
            names.sort();
            for name in names {
                let file = format!("{}/{name}", path.trim_end_matches('/'));
                let text = ctx.files.read_text(&file)?;
                cases.push((file, text));
            }
        }
        if cases.is_empty() {
            return Err(usage(
                format!("no golden case (*.toml) in {}", corpus.join(", ")),
                GOLDEN,
            ));
        }
        text = match rule_path {
            Some(path) => Some(ctx.files.read_text(path)?),
            None => None,
        };
        Ok(())
    })?;
    let rule = match (&text, from_journal) {
        (Some(text), _) => compile_rule(book.context(), text).map_err(Fail::Refusal)?,
        (None, Some(digest)) => {
            let (at, version) = book.rule_version(&digest, None, &cap)??;
            ctx.out.known_at(at);
            version.ok_or_else(|| unknown_version(&digest))?.rule
        }
        (None, None) => return Err(Fail::Internal("rule test selected no rule".into())),
    };
    let units = &book.context().units;
    let (mut passed, mut failed) = (0i128, 0i128);
    let mut rows = Vec::new();
    let mut human = Vec::new();
    for (file, text) in &cases {
        let case = golden_case(file, text, &rule, &book)?;
        let derived = fa::rule::evaluate(&rule, &case.event, &case.inputs);
        let failure = match (&derived, &case.expect) {
            (
                Ok(derived),
                Expect::Entry {
                    effective,
                    reverse_on,
                    legs,
                },
            ) => {
                let mut wrong = Vec::new();
                if derived.reverse_on != *reverse_on {
                    let render = |day: Option<DateDay>| {
                        day.map_or_else(|| "no reversal".to_string(), |day| day.render())
                    };
                    wrong.push(format!(
                        "reverses on {} where the golden expects {}",
                        render(derived.reverse_on),
                        render(*reverse_on)
                    ));
                }
                if let Some(effective) = effective
                    && *effective != derived.effective
                {
                    wrong.push(format!(
                        "effective {} where the golden expects {}",
                        derived.effective.render(),
                        effective.render()
                    ));
                }
                let actual = leg_keys(&derived.legs, units);
                if actual != *legs {
                    wrong.push(format!(
                        "legs [{}] where the golden expects [{}]",
                        render_keys(&actual),
                        render_keys(legs)
                    ));
                }
                (!wrong.is_empty()).then(|| wrong.join("; "))
            }
            (Ok(derived), Expect::Refused(expected)) => Some(format!(
                "derived {} legs where the golden expects a refusal containing `{expected}`",
                derived.legs.len()
            )),
            (Err(error), Expect::Refused(expected)) => (!error.to_string().contains(expected))
                .then(|| format!("refused `{error}`, which does not contain `{expected}`")),
            (Err(error), Expect::Entry { .. }) => Some(format!(
                "refused `{error}` where the golden expects an entry"
            )),
        };
        let outcome = match &failure {
            None => {
                passed += 1;
                "pass"
            }
            Some(_) => {
                failed += 1;
                "fail"
            }
        };
        human.push(format!(
            "{outcome} {file}{}",
            failure
                .as_deref()
                .map_or(String::new(), |why| format!(": {why}"))
        ));
        let ok = derived.as_ref().ok();
        rows.push(obj(vec![
            ("file", s(file)),
            ("outcome", s(outcome)),
            ("detail", failure.map_or(Json::Null, s)),
            (
                "effective",
                ok.map_or(Json::Null, |derived| s(derived.effective.render())),
            ),
            (
                "reverse_on",
                day_json(ok.and_then(|derived| derived.reverse_on)),
            ),
            (
                "legs",
                Json::Arr(ok.map_or_else(Vec::new, |derived| {
                    derived
                        .legs
                        .iter()
                        .map(|leg| leg_json(leg, units))
                        .collect()
                })),
            ),
            (
                "refusal",
                derived
                    .as_ref()
                    .err()
                    .map_or(Json::Null, |error| s(error.to_string())),
            ),
        ]));
    }
    let summary = format!(
        "rule {} v{}: {passed} of {} golden case{} hold",
        rule.name(),
        rule.version(),
        cases.len(),
        if cases.len() == 1 { "" } else { "s" },
    );
    let mut fields = rule_fields(&rule);
    fields.extend([
        ("cases", Json::Int(cases.len() as i128)),
        ("passed", Json::Int(passed)),
        ("failed", Json::Int(failed)),
        ("rows", Json::Arr(rows)),
    ]);
    if failed > 0 {
        return Err(Fail::Verification {
            message: format!("{summary}; {failed} failed: {}", human.join("; ")),
            detail: obj(fields),
            cite: Some("plan §10.5: every rule version ships a golden corpus".into()),
            fix: Some(
                "fix the rule; if the change is intended, review the diff of golden outputs and update the case's [expect]"
                    .into(),
            ),
        });
    }
    human.insert(0, summary);
    ctx.out.event("rule_tested", fields, &human.join("\n"));
    Ok(())
}

/// One leg as a golden case compares it: account, side, rendered amount,
/// and its dimension tags in order.
type LegKey = (String, &'static str, String, Vec<(String, String)>);

/// The legs of an entry as a sorted list of keys: two entries with the same
/// keys are the same entry, whatever order the rule wrote the legs in.
fn leg_keys(legs: &[fa::rule::DerivedLeg], units: &fa_money::UnitRegistry) -> Vec<LegKey> {
    let mut keys: Vec<LegKey> = legs
        .iter()
        .map(|leg| {
            let mut dims = leg.dims.clone();
            dims.sort();
            (
                leg.account.clone(),
                side_name(leg.side),
                leg.amount.render(units),
                dims,
            )
        })
        .collect();
    keys.sort();
    keys
}

fn render_keys(keys: &[LegKey]) -> String {
    keys.iter()
        .map(|(account, side, amount, dims)| {
            let tags: String = dims
                .iter()
                .map(|(dimension, code)| format!(" {dimension}={code}"))
                .collect();
            format!("{side} {account} {amount}{tags}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What a golden case expects: an entry (its legs, and its effective date
/// when the case names one) or a refusal whose text contains a fragment.
enum Expect {
    Entry {
        effective: Option<DateDay>,
        /// Compared always: a case without `reverse_on` expects no reversal.
        reverse_on: Option<DateDay>,
        legs: Vec<LegKey>,
    },
    Refused(String),
}

struct GoldenCase {
    event: fa_model::EventSpec,
    inputs: Inputs,
    expect: Expect,
}

/// Parse one golden case. The event is built in memory, never recorded: its
/// code is the file's stem, and it has no participants, evidence or
/// description (no rule reads them).
fn golden_case(
    file: &str,
    text: &str,
    rule: &CompiledRule,
    book: &fa::Book,
) -> Result<GoldenCase, Fail> {
    use fa_registry::toml::Value;
    let units = &book.context().units;
    let seal = &book.context().seal_key;
    let bad = |what: String| usage(format!("golden case {file}: {what}"), GOLDEN);
    let doc = fa_registry::toml::parse(text).map_err(|e| bad(e.to_string()))?;
    let table = |name: &str| {
        doc.tables
            .get(name)
            .ok_or_else(|| bad(format!("it has no [{name}] table")))
    };
    fn string<'t>(
        table: &'t fa_registry::toml::Table,
        key: &str,
    ) -> Result<Option<&'t str>, String> {
        table
            .get(key)
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| format!("`{key}` is not a string"))
            })
            .transpose()
    }
    // A name nobody reads would make the case check less than it says.
    fn only<'n>(
        names: impl IntoIterator<Item = &'n String>,
        known: &[&str],
        place: &str,
    ) -> Result<(), String> {
        let Some(name) = names
            .into_iter()
            .find(|name| !known.contains(&name.as_str()))
        else {
            return Ok(());
        };
        let hint = nearest(name, known)
            .map_or_else(String::new, |meant| format!("; did you mean `{meant}`?"));
        Err(format!("{place} has an unknown `{name}`{hint}"))
    }
    let day = |text: &str, key: &str| {
        DateDay::parse(text).map_err(|e| bad(format!("{key} `{text}` is not a date ({e:?})")))
    };
    only(doc.tables.keys(), &["event", "inputs", "expect"], "it").map_err(bad)?;
    only(doc.root.keys().chain(doc.arrays.keys()), &[], "it").map_err(bad)?;
    let event = table("event")?;
    only(
        event.keys(),
        &["kind", "occurred_on", "resources"],
        "[event]",
    )
    .map_err(bad)?;
    let kind_name = string(event, "kind")
        .map_err(bad)?
        .ok_or_else(|| bad("[event] has no kind".into()))?;
    let kind = fa_model::EventKind::from_name(kind_name)
        .ok_or_else(|| bad(format!("unknown event kind `{kind_name}`")))?;
    let occurred_on = day(
        string(event, "occurred_on")
            .map_err(bad)?
            .ok_or_else(|| bad("[event] has no occurred_on".into()))?,
        "occurred_on",
    )?;
    let listed: &[Value] = match event.get("resources") {
        None => &[],
        Some(value) => value
            .as_array()
            .ok_or_else(|| bad("[event] resources is not an array".into()))?,
    };
    let mut resources = Vec::new();
    for item in listed {
        let raw = item
            .as_str()
            .ok_or_else(|| bad("resources are strings `<label>:<amount>`".into()))?;
        let (label, amount) = raw
            .split_once(':')
            .ok_or_else(|| bad(format!("resource `{raw}` is not `<label>:<amount>`")))?;
        let amount = fa_journal::parse_amount_on(units, book.unit_cutovers(), amount, occurred_on)
            .map_err(|e| bad(format!("resource `{raw}`: {e}")))?;
        resources.push(fa_model::EventResource {
            label: label.to_string(),
            amount,
            instrument: None,
        });
    }
    let code = std::path::Path::new(file)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .filter(|stem| !stem.is_empty())
        .ok_or_else(|| bad("its file name has no stem".into()))?;
    let event = fa_model::EventSpec {
        code,
        kind,
        occurred_on,
        description: fa_model::Erasable::seal(&String::new(), None, seal, [0; 32], [0; 24]),
        participants: Vec::new(),
        resources,
        evidence: Vec::new(),
        external_ids: Vec::new(),
    };
    let mut given = Vec::new();
    if let Some(declared) = doc.tables.get("inputs") {
        for (name, value) in declared {
            let value = value
                .as_str()
                .ok_or_else(|| bad(format!("input `{name}` is not a string")))?;
            given.push(format!("{name}={value}"));
        }
    }
    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    let inputs = inputs(rule, &given, book, Some(occurred_on), units)?;
    let expect = table("expect")?;
    let expect = match (expect.get("legs"), string(expect, "refused").map_err(bad)?) {
        (Some(legs), None) => {
            only(
                expect.keys(),
                &["legs", "effective", "reverse_on"],
                "[expect]",
            )
            .map_err(bad)?;
            let mut keys = Vec::new();
            for item in legs
                .as_array()
                .ok_or_else(|| bad("[expect] legs is not an array".into()))?
            {
                let raw = item
                    .as_str()
                    .ok_or_else(|| bad("[expect] legs are strings".into()))?;
                keys.push(
                    golden_leg(raw, book, occurred_on)
                        .map_err(|why| bad(format!("leg `{raw}`: {why}")))?,
                );
            }
            keys.sort();
            Expect::Entry {
                effective: string(expect, "effective")
                    .map_err(bad)?
                    .map(|text| day(text, "effective"))
                    .transpose()?,
                reverse_on: string(expect, "reverse_on")
                    .map_err(bad)?
                    .map(|text| day(text, "reverse_on"))
                    .transpose()?,
                legs: keys,
            }
        }
        (None, Some(fragment)) => {
            only(expect.keys(), &["refused"], "[expect] with refused").map_err(bad)?;
            Expect::Refused(fragment.to_string())
        }
        _ => {
            return Err(bad(
                "[expect] holds either legs = [...] or refused = \"...\"".into(),
            ));
        }
    };
    Ok(GoldenCase {
        event,
        inputs,
        expect,
    })
}

/// `debit 1000 40.00 USD [dimension=code]...`.
fn golden_leg(raw: &str, book: &fa::Book, occurred_on: DateDay) -> Result<LegKey, String> {
    let units = &book.context().units;
    let words: Vec<&str> = raw.split_whitespace().collect();
    let [side, account, number, unit, tags @ ..] = words.as_slice() else {
        return Err(
            "expected `<debit|credit> <account> <amount> <unit> [dimension=code]...`".into(),
        );
    };
    let side = match *side {
        "debit" => side_name(Side::Debit),
        "credit" => side_name(Side::Credit),
        other => return Err(format!("side `{other}` is not debit or credit")),
    };
    let amount = fa_journal::parse_amount_on(
        units,
        book.unit_cutovers(),
        &format!("{number} {unit}"),
        occurred_on,
    )
    .map_err(|e| e.to_string())?;
    let mut dims = Vec::new();
    for tag in tags {
        let (dimension, code) = tag
            .split_once('=')
            .ok_or_else(|| format!("tag `{tag}` is not dimension=code"))?;
        dims.push((dimension.to_string(), code.to_string()));
    }
    dims.sort();
    Ok(((*account).to_string(), side, amount.render(units), dims))
}

fn day_arg(flag: &str, text: &str) -> Result<DateDay, Fail> {
    DateDay::parse(text).map_err(|error| {
        usage(
            format!("{flag} `{text}` is not a date ({error:?})"),
            format!("{flag} YYYY-MM-DD"),
        )
    })
}
