//! Triage, help, capabilities, and robot-docs commands (plan §15.3, Appendix D;
//! extracted from `cli.rs`, `fa-r8zg.5`).

use std::path::{Path, PathBuf};

use fa::book::BookError;

use crate::args::{Args, UsageError, nearest};
use crate::authority::LaunchAuthority;
use crate::json::{Json, obj, s};
use crate::verbs::{self, Registry, Verb};

use super::{Ctx, Fail, Out, VERSION, hex, named_book, registry, shell_word, unhandled, usage};

/// Where bare `fa` stands (plan §15.3): the book this invocation would use
/// (`--book`, else FA_BOOK, else the working directory when it is a book)
/// and whether a fad serves it. Nothing is opened and no lease is taken: the
/// book is a directory probe, the daemon its lease file and one status call.
pub(super) struct Here {
    /// The named directory, or the working directory when it is a book.
    pub(super) book: Option<PathBuf>,
    /// serving | busy | absent | not answering; null when `book` is not a book
    /// directory (genesis created no store there).
    pub(super) daemon: Option<&'static str>,
}

/// How long bare `fa` waits for that status. A fad works on one request at a
/// time and answers nobody else until it is done, and this answer fills only
/// one line, so it is not worth a command's whole time limit.
const STATUS_WAIT_MS: u64 = 2_000;

pub(super) fn here(args: &Args, cwd: Option<&Path>, reg: &Registry) -> Here {
    use crate::lease::Lease;
    // `cwd` is the client's directory over fad; `None` is this process's.
    let here_dir = cwd
        .map(Path::to_path_buf)
        .or_else(|| std::env::current_dir().ok());
    let book = named_book(args, cwd).or_else(|| here_dir.filter(|dir| Lease::is_book_dir(dir)));
    let daemon = book
        .as_deref()
        .filter(|dir| Lease::is_book_dir(dir))
        .map(|dir| {
            // One command at work is no fad, and gone in a moment.
            if Lease::holder(dir, &reg.daemon.lease).is_none_or(|note| Lease::is_command(&note)) {
                return "absent";
            }
            let status = crate::wire::Request {
                op: crate::wire::Op::Status,
                argv: vec!["--json".to_string()],
                cwd: None,
                stdin: None,
                token: None,
                work_witness: false,
                files: None,
            };
            let mut daemon = reg.daemon.clone();
            daemon.request_timeout_ms = STATUS_WAIT_MS;
            match crate::client::call(&dir.join(&daemon.socket), &status, &daemon) {
                Ok(_) => "serving",
                // Somebody listens there: without a listener the connection
                // is refused at once.
                Err(crate::client::ClientError::Timeout { .. }) => "busy",
                Err(_) => "not answering",
            }
        });
    Here { book, daemon }
}

impl Here {
    pub(super) fn text(&self) -> String {
        match (&self.book, self.daemon) {
            (Some(dir), Some(daemon)) => {
                let dir = dir.display();
                let fad = match daemon {
                    "serving" => "a fad serves it: commands route through it".to_string(),
                    "busy" => format!(
                        "a fad serves it and is at work on another command: fad status --book {dir} --json answers when it is free"
                    ),
                    "absent" => "no fad serves it: commands open it directly".to_string(),
                    _ => format!(
                        "its fad lease is held but no fad answers: fad status --book {dir} --json"
                    ),
                };
                format!(
                    "here\n  book {dir} ({fad})\n  \
                     fa triage --book {dir} --json   (state and what needs attention)\n  \
                     fa next --book {dir} --json   (the most urgent step)\n  \
                     fa doctor --book {dir} --json   (every health check and its fix)\n  \
                     fa period list --book {dir} --json\n  \
                     fa capabilities --json\n\n"
                )
            }
            (Some(dir), None) => format!(
                "here\n  {} is not a book: fa book create --book <dir> --name \"My Co\" --time-zone UTC makes one\n\n",
                dir.display()
            ),
            (None, _) => "here\n  no book: pass --book <dir> or set FA_BOOK (the working directory is not a book)\n\n"
                .to_string(),
        }
    }
}

pub(super) fn triage_text() -> String {
    format!(
        "fa {VERSION} — FrankenAccounting\n\
         A double-entry, evidence-native ledger on FrankenGraphDB. Agents: add --json to any command.\n\n\
         start here\n  \
         fa book create --book <dir> --name \"My Co\" --time-zone UTC [--base-unit USD]\n  \
         fa chart import <chart.json> --book <dir>\n  \
         fa period create --fiscal-year 2026 --book <dir>; fa period open FY2026-P03 --book <dir>\n  \
         fa post --intent entry.json --book <dir> --json\n  \
         fa reserve --intent hold.json --book <dir> --json; fa resolve --intent res.json --book <dir> --json\n  \
         fa tb --period FY2026-P03 --book <dir> --json\n  \
         fa explain balance 1000 --period FY2026-P03 --book <dir> --json\n  \
         fa verify registers --period FY2026-P03 --book <dir>\n\n\
         discover\n  \
         fa --robot-triage  (where to start, without opening a book)\n  \
         fa capabilities --summary --json  (commands, environment and exit codes)\n  \
         fa robot-docs bookkeeping month  (one month worked through, from the first command to the close)\n  \
         fa robot-docs bookkeeping correct  (a closed month was wrong: which way, how many people)\n  \
         fa robot-docs bookkeeping move  (bring the books of another program here)\n  \
         fa robot-docs bookkeeping year  (close a year and begin the next one)\n  \
         fa robot-docs investigate --json  (intake, reconcile, trace, history, resume, verify, case)\n  \
         fa robot-docs commands [name] --json  (find by command, event or flag)\n  \
         fa capabilities --json · fa robot-docs guide|exit-codes|examples|schema · fa --help · fa <command> --help\n\n\
         exit codes: 0 ok · 2 usage · 3 accounting-law refusal · 4 environment · 5 foundation · 6 conflict · 7 safety · 8 verification (never 1)\n"
    )
}

/// Whether a usage line is a command someone can type: it starts with the
/// verb, or with an alias that leads to it (`import qbo` for `bank`). Every
/// other line explains.
fn is_command(reg: &Registry, verb: &Verb, line: &str) -> bool {
    let first = line.split_whitespace().next();
    first == Some(verb.name.as_str())
        || reg.aliases.iter().any(|alias| {
            alias.expands.first() == Some(&verb.name)
                && alias.name.split_whitespace().next() == first
        })
}

/// The command list (`verb` = None) or one verb's usage, from verbs.toml.
fn help_text(reg: &Registry, verb: Option<&Verb>, exhaustive: bool) -> String {
    let mut text = String::new();
    match verb {
        None => {
            text.push_str(&triage_text());
            text.push_str(
                "\ncommands (fa help VERB [SUBCOMMAND] for usage, fa help for all forms)\n",
            );
            for v in &reg.verbs {
                if exhaustive {
                    for line in &v.usage {
                        text.push_str(&format!("  {line}\n"));
                    }
                } else {
                    text.push_str(&format!("  {} {}\n", v.name, v.subcommands.join("|")));
                }
            }
            if !reg.aliases.is_empty() {
                text.push_str("\naliases\n");
                for a in &reg.aliases {
                    text.push_str(&format!("  {} = {}\n", a.name, a.expands.join(" ")));
                }
            }
        }
        Some(v) => {
            text.push_str(&format!("fa {} — {}\n\n", v.name, v.summary));
            if !v.subcommands.is_empty() {
                text.push_str(&format!(
                    "one subcommand alone\n  fa help {} {}\n\n",
                    v.name,
                    v.subcommands.join("|")
                ));
            }
            text.push_str("usage\n");
            let (commands, notes): (Vec<_>, Vec<_>) =
                v.usage.iter().partition(|line| is_command(reg, v, line));
            for line in commands {
                text.push_str(&format!("  fa {line}\n"));
            }
            if !notes.is_empty() {
                text.push_str("\nnotes\n");
                for line in notes {
                    text.push_str(&format!("  {line}\n"));
                }
            }
            if !v.flags.is_empty() || !v.switches.is_empty() {
                text.push_str(&format!(
                    "\nflags\n  {}\n",
                    v.flags
                        .iter()
                        .chain(&v.switches)
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(" · ")
                ));
            }
            let exits: Vec<String> = v.exits.iter().map(u8::to_string).collect();
            text.push_str(&format!(
                "\nevents (--json)\n  {}\nexits\n  {}\nexample\n  {}\n",
                v.events.join(" · "),
                exits.join(" · "),
                v.example
            ));
        }
    }
    text.push_str(&format!("\nglobal flags\n  {}\n", reg.global.usage));
    text
}

/// Only narrow the output if the registry provides a matching synopsis.
fn scoped_help(verb: &Verb, sub: &str, child: Option<&str>) -> Result<Option<String>, Fail> {
    if verb.subcommands.is_empty() {
        return Ok(None);
    }
    if !verb.subcommands.iter().any(|s| s == sub) {
        let known: Vec<_> = verb.subcommands.iter().map(String::as_str).collect();
        let name = &verb.name;
        let fix = nearest(sub, &known).map_or_else(
            || format!("fa help {name} --json"),
            |n| format!("fa help {name} {n} --json"),
        );
        return Err(usage(format!("no subcommand `{sub}` for `fa {name}`"), fix));
    }
    let mut lines = Vec::new();
    let mut nested = Vec::new();
    let mut takes_operand = false;
    for line in verb.usage_of(sub) {
        if let Some(third) = line.split_whitespace().nth(2) {
            takes_operand |= third.starts_with('<');
            if child.is_some_and(|action| third.split('|').any(|v| v == action)) {
                nested.push(format!("fa {line}"));
            }
        }
        lines.push(format!("fa {line}"));
    }
    // Formats with a shared parameterized synopsis retain their parent.
    if !nested.is_empty() {
        lines = nested;
    } else if let Some(action) = child
        && !takes_operand
        && !verb.has_nested_subcommand(sub, action)
        && verb
            .nested_subcommands
            .iter()
            .any(|s| s.split_whitespace().next() == Some(sub))
    {
        return Err(usage(
            "unknown nested help topic",
            format!("fa help {} {sub} --json", verb.name),
        ));
    }
    if lines.is_empty() {
        return Ok(None);
    }
    Ok(Some(lines.join("\n")))
}

pub(super) fn emit_help(
    out: &Out,
    reg: &Registry,
    verb: Option<&Verb>,
    sub: Option<&str>,
    child: Option<&str>,
) -> Result<(), Fail> {
    let scoped = match (verb, sub) {
        (Some(v), Some(selector)) => scoped_help(v, selector, child)?.map(|text| {
            format!(
                "{text}\nFull constraints, flags and events: fa help {} --json",
                v.name
            )
        }),
        _ => None,
    };
    let text = scoped.unwrap_or_else(|| help_text(reg, verb, false));
    help_event(out, verb, &text);
    Ok(())
}

fn help_event(out: &Out, verb: Option<&Verb>, text: &str) {
    out.event(
        "help",
        vec![
            ("verb", verb.map_or(Json::Null, |v| s(&v.name))),
            ("text", s(text)),
        ],
        text.trim_end(),
    );
}

pub(super) fn help_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let reg = registry()?;
    match args.positional.get(1) {
        None => {
            help_event(out, None, &help_text(reg, None, true));
            Ok(())
        }
        Some(word) => {
            if let Some(route) = reg.tool_routes.iter().find(|r| r.wire == *word)
                && let Some(v) = reg.verb(&route.verb)
            {
                if args.positional.len() != 2 {
                    return Err(usage(
                        "help takes a single MCP tool name",
                        format!("fa help {word} --json"),
                    ));
                }
                let mut forms = Vec::new();
                for sub in &route.subcommands {
                    if let Some(text) = scoped_help(v, sub, None)? {
                        forms.push(text);
                    }
                }
                if forms.is_empty() {
                    forms.push(help_text(reg, Some(v), false));
                }
                let selector = route.selector.as_ref().map_or_else(String::new, |key| {
                    format!(" ({key}: {})", route.subcommands.join("|"))
                });
                let text = format!(
                    "{word} maps to fa {}{selector}\n{}\nTool mapping: fa robot-docs commands {word} --json",
                    v.name,
                    forms.join("\n")
                );
                help_event(out, Some(v), &text);
                return Ok(());
            }
            let words = reg.expand_alias(args.positional.get(1..).unwrap_or_default());
            let name = words.first().unwrap_or(word);
            match reg.verb(name) {
                Some(v) => {
                    let sub = words.get(1).map(String::as_str);
                    if sub.is_some() && v.subcommands.is_empty() {
                        return Err(usage(
                            format!("fa {name} has no subcommands"),
                            format!("fa help {name} --json"),
                        ));
                    }
                    if let Some(sub) = sub
                        && words.len() > 2
                        && !(words.len() == 3 && v.has_nested_subcommand(sub, &words[2]))
                    {
                        let fix = if v.subcommands.iter().any(|s| s == sub) {
                            format!("fa help {name} {sub} --json")
                        } else {
                            format!("fa help {name} --json")
                        };
                        return Err(usage(
                            "help takes a verb and a registered subcommand only",
                            fix,
                        ));
                    }
                    emit_help(out, reg, Some(v), sub, words.get(2).map(String::as_str))
                }
                None => Err(usage(
                    format!("no command `{word}`"),
                    discovery_hint(reg, args.positional.get(1..).unwrap_or_default())
                        .unwrap_or_else(|| {
                            match nearest(
                                word,
                                &reg.verbs
                                    .iter()
                                    .map(|v| v.name.as_str())
                                    .collect::<Vec<_>>(),
                            ) {
                                Some(n) => format!("fa help {n}"),
                                None => "fa help".to_string(),
                            }
                        }),
                )),
            }
        }
    }
}

pub(super) fn capabilities_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let reg = registry()?;
    if let Some(term) = args.positional.get(1) {
        let fix = if reg.verb(term).is_some()
            || reg.event(term).is_some()
            || reg.tool_routes.iter().any(|r| r.wire == *term)
        {
            format!("fa robot-docs commands {term} --json")
        } else {
            "fa capabilities --summary --json".into()
        };
        return Err(usage("capabilities takes no positional arguments", fix));
    }
    let bound_cap = ctx.capability(args, &[])?;
    let commitment = bound_cap
        .commitment()
        .map_err(|e| Fail::Internal(format!("capability commitment: {e}")))?;
    let exits = fa_registry::ExitCodes::embedded().map_err(BookError::Registry)?;
    let codes: Vec<Json> = exits
        .rows
        .iter()
        .map(|r| {
            obj(vec![
                ("code", Json::Int(i128::from(r.code))),
                ("name", s(&r.name)),
                ("meaning", s(&r.meaning)),
            ])
        })
        .collect();
    let mut fields = vec![
        ("version", s(VERSION)),
        ("contract_version", Json::Int(reg.envelope.version)),
        (
            "verbs",
            Json::Arr(reg.verbs.iter().map(|v| s(&v.name)).collect()),
        ),
        ("exit_codes", Json::Arr(codes)),
        (
            "environment",
            obj(vec![
                (
                    "FA_BOOK",
                    s("default book directory unless --book is supplied"),
                ),
                (
                    "FA_TOKEN",
                    s("issued token file unless --token is supplied"),
                ),
                ("NO_COLOR", s("nonempty disables styling")),
                ("CI", s("nonempty except false or 0 disables styling")),
                ("TERM", s("dumb disables styling")),
            ]),
        ),
        (
            "features",
            Json::Arr(
                [
                    "ndjson",
                    "toon",
                    "command_lookup",
                    "mcp_catalog",
                    "investigation_guide",
                ]
                .into_iter()
                .map(s)
                .collect(),
            ),
        ),
    ];
    if args.switch("--summary") {
        if out.json {
            out.event("capabilities_summary", fields, "");
        } else {
            out.line(obj(fields).render());
        }
        return Ok(());
    }
    let classes = fa_registry::EntryClasses::embedded().map_err(BookError::Registry)?;
    let class_names: Vec<Json> = classes.rows.iter().map(|c| s(&c.name)).collect();
    let invariants =
        fa_registry::invariants::Invariants::embedded().map_err(BookError::Registry)?;
    let op_costs = fa_registry::g0::OperationCosts::embedded().map_err(BookError::Registry)?;
    let slo = fa_registry::g0::SloRegistry::embedded(&op_costs).map_err(BookError::Registry)?;
    fields.extend([
        (
            "aliases",
            Json::Arr(
                reg.aliases
                    .iter()
                    .map(|a| {
                        obj(vec![
                            ("name", s(&a.name)),
                            ("expands", s(a.expands.join(" "))),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("entry_classes", Json::Arr(class_names)),
        (
            "robot_mode",
            obj(vec![
                ("flag", s("--json")),
                ("envelope", s(&reg.envelope.description)),
                ("schema", s("fa robot-docs schema [<event>] --json")),
            ]),
        ),
        ("stdout", s("data")),
        ("stderr", s("diagnostics")),
        ("tui", Json::Bool(false)),
        (
            "capability",
            capability_model(ctx.authority.as_ref(), &commitment)?,
        ),
        (
            "dangerous",
            Json::Arr(
                reg.dangerous
                    .iter()
                    .map(|d| {
                        obj(vec![
                            ("verb", s(&d.verb)),
                            ("subcommand", d.subcommand.as_ref().map_or(Json::Null, s)),
                            ("condition", s(d.condition.text())),
                            ("safe", s(&d.safe)),
                        ])
                    })
                    .collect(),
            ),
        ),
        // The invariant clauses this build enforces (fa-37f, MaroonSquirrel
        // 3229): `live` have a running checker; `gate_g1` is Gate G1's set.
        (
            "invariants",
            obj(vec![
                (
                    "live",
                    Json::Arr(invariants.live_clause_ids().iter().map(s).collect()),
                ),
                (
                    "gate_g1",
                    Json::Arr(invariants.gate_g1.iter().map(s).collect()),
                ),
            ]),
        ),
        (
            "slo_manifests",
            Json::Arr(slo.activated_manifest_ids().iter().map(s).collect()),
        ),
        // Every registered Lantern procedure with the claim class of its
        // output (doctrine 12, fa-vpk); `fa procedure list` has the full rows.
        (
            "procedures",
            Json::Arr(
                fa_lantern::catalog::registered()
                    .map_err(|e| Fail::Internal(format!("procedure registry: {e}")))?
                    .iter()
                    .map(|row| {
                        obj(vec![
                            ("id", s(&row.id)),
                            ("version", Json::Int(i128::from(row.version))),
                            ("claim", s(row.claim.name())),
                            ("summary", s(&row.summary)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]);

    if out.json {
        out.event("capabilities", fields, "");
    } else {
        out.line(obj(fields).render());
    }
    Ok(())
}

/// The capability model this build enforces (plan §14.2, §14.4; fa-policy):
/// the closed op vocabulary, the profiles and the ops each can never hold,
/// the caveats' semantics, and the embedded posture's binding.
fn capability_model(
    authority: Option<&LaunchAuthority>,
    commitment: &[u8; 32],
) -> Result<Json, Fail> {
    let steward = fa_journal::policy::steward().map_err(BookError::Kernel)?;
    let names = |ops: &[fa_policy::Op]| Json::Arr(ops.iter().map(|o| s(o.name())).collect());
    Ok(obj(vec![
        ("ops", names(&fa_policy::Op::ALL)),
        (
            "profiles",
            Json::Arr(
                fa_policy::Profile::ALL
                    .iter()
                    .map(|p| {
                        obj(vec![
                            ("name", s(p.name())),
                            ("forbidden_ops", names(p.forbidden_ops())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "ceilings",
            s(
                "amount <= A bounds every leg's mantissa in its unit; a ceiling-bearing capability admits only the units it bounds (FA-REF-015)",
            ),
        ),
        (
            "expiry",
            s(
                "a declared CommitSeq bound: admitted iff the book head at admission is below expires_at (FA-REF-014)",
            ),
        ),
        (
            "agent_trunk",
            s(
                "an Agent-profile capability never writes trunk (FA-REF-013). Rehearse post, reverse, reserve and resolve with --dry-run (plan §15.3). Use --draft NAME to retain work for independent approval.",
            ),
        ),
        (
            "binding",
            obj(vec![
                ("commitment", s(hex(commitment))),
                (
                    "flags",
                    Json::Arr(if authority.is_some() {
                        Vec::new()
                    } else {
                        vec![s("--as <principal>"), s("--grant <op>")]
                    }),
                ),
                (
                    "posture",
                    s(match authority {
                        Some(authority) if authority.issued().is_some() => "issued-token",
                        Some(_) => "mcp-launch-config",
                        None => "embedded-owner",
                    }),
                ),
                (
                    "profile",
                    s(authority
                        .map_or(fa_policy::Profile::Human, |a| a.capability().profile())
                        .name()),
                ),
                (
                    "ceilings",
                    Json::Arr(authority.map_or_else(Vec::new, |authority| {
                        authority
                            .capability()
                            .ceilings()
                            .iter()
                            .map(|(unit, max)| s(format!("unit_id={}, max_mantissa={max}", unit.0)))
                            .collect()
                    })),
                ),
                (
                    "expires_at",
                    authority
                        .and_then(|authority| authority.capability().expires_at())
                        .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
                ),
                (
                    "trust_boundary",
                    s(if authority.is_some_and(LaunchAuthority::can_confirm) {
                        "The presented Human operator token fixes the principal, exact operations and caveats. The kernel checks current issuance, revocation and expiry. --yes or a reviewed --plan can confirm an admitted command, but cannot add rights or replace identity, book, keys or file containment. MCP rejects this operator token; tokens within its ceiling retain the restricted MCP posture on every route."
                    } else if authority.is_some_and(|a| a.issued().is_some()) {
                        "Issued token. The principal, operations and caveats remain bound across direct and daemon requests. Session requests cannot supply --as, --grant or --yes. The kernel checks current issuance, revocation and expiry."
                    } else if authority.is_some() {
                        "MCP binds one capability from trusted operator launch configuration. Requests cannot choose identity, grants, confirmation or daemon routing. Launch configuration does not authenticate the operator. The envelope lists this session's actual launch template and ops."
                    } else {
                        "embedded-owner posture: the calling process supplies --as and self-issues Human-profile operations per command with --grant, without ceilings or expiry. The fad argv route has the same owner posture for a same-uid peer; a request carrying an issued token (fa --token) is bound to that token's principal and journaled capability instead. MCP uses a separate launch binding: a launch-config session refuses the daemon route, a --token session presents its token to fad. The kernel evaluates supplied authority; it does not authenticate the operator."
                    }),
                ),
            ]),
        ),
        ("policy_oid", s(hex(&steward.policy_oid))),
    ]))
}

/// The words of a command that came as one (`"bank import"`), as zsh passes an
/// unquoted `$command`. `None` unless they begin with a registered command.
pub(super) fn taken_apart(reg: &Registry, word: &str) -> Option<Vec<String>> {
    let words: Vec<String> = word.split_whitespace().map(str::to_string).collect();
    let [first, _, ..] = words.as_slice() else {
        return None;
    };
    let known = reg.verb(first).is_some() || reg.leading_alias(&words).is_some();
    known.then_some(words)
}

/// The usage error for words no verb or alias answers: a registered name of
/// another kind or a first guess (`verbs.toml` `[[first_guess]]`), then a
/// command that came as one word, then the nearest spelling. It names a
/// command and never runs one.
pub(super) fn unknown_command(reg: &Registry, words: &[String]) -> UsageError {
    let word = words.first().map_or("", String::as_str);
    let hint = discovery_hint(reg, words);
    if hint.is_none()
        && let Some(apart) = taken_apart(reg, word)
    {
        return UsageError {
            message: format!(
                "`{word}` came as one word, so no command matches it. Pass its words separately (in zsh `${{=name}}` splits a variable)"
            ),
            fix: format!("fa help {} --json", reg.typed_command(&apart)),
        };
    }
    let fix = hint.unwrap_or_else(|| {
        let mut known: Vec<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
        known.extend(reg.aliases.iter().map(|a| a.name.as_str()));
        match nearest(word, &known) {
            Some(n) => format!("did you mean `fa {n}`?"),
            None => "run `fa --help`".to_string(),
        }
    });
    UsageError {
        message: format!("unknown command `{word}`"),
        fix,
    }
}

/// The usage error for a word that is no subcommand of `verb`: what someone
/// who types these two words usually means (`fa close month`), then the
/// nearest spelling, then the command for an account or an entry named without
/// its subcommand, then the subcommands there are.
pub(super) fn unknown_subcommand(reg: &Registry, verb: &Verb, sub: &str) -> UsageError {
    let known: Vec<&str> = verb.subcommands.iter().map(String::as_str).collect();
    UsageError {
        message: format!("`fa {}` has no subcommand `{sub}`", verb.name),
        fix: match (
            reg.first_guess(&[verb.name.as_str(), sub]),
            nearest(sub, &known),
        ) {
            (Some(command), _) => command.to_owned(),
            (None, Some(n)) => format!("did you mean `fa {} {n}`?", verb.name),
            (None, None) => subject_without_subcommand(&verb.name, sub)
                .unwrap_or_else(|| format!("fa {} {}", verb.name, known.join("|"))),
        },
    }
}

/// `fa gl 1000`, `fa explain 1000` and `fa explain <entry vid>`: a code that
/// begins with a digit is an account, 32 hex digits are an entry.
fn subject_without_subcommand(verb: &str, word: &str) -> Option<String> {
    let entry = word.len() == 32 && word.bytes().all(|byte| byte.is_ascii_hexdigit());
    let account = word.len() < 32 && word.starts_with(|first: char| first.is_ascii_digit());
    let named = shell_word(word);
    match verb {
        "explain" if entry => Some(format!("fa explain entry {named}")),
        "explain" if account => Some(format!("fa explain balance {named} --period <code>")),
        "gl" if account => Some(format!("fa gl detail --account {named} --period <code>")),
        _ => None,
    }
}

fn discovery_hint(reg: &Registry, words: &[String]) -> Option<String> {
    // A written-down answer comes before a name that happens to match:
    // `accounts` is also an event, but whoever types it wants the chart.
    if let Some(command) = reg.first_guess(words) {
        return Some(command.to_owned());
    }
    let word = words.first()?.as_str();
    if reg.tool_routes.iter().any(|r| r.wire == word) {
        return Some(format!("fa robot-docs commands {word} --json"));
    }
    if reg.event(word).is_some() || reg.shape(word).is_some() {
        return Some(format!("fa robot-docs schema {word} --json"));
    }
    word.starts_with("fa_")
        .then(|| command_suggestion(reg, word))
}

type Actions = Vec<(String, String)>;

#[derive(Default)]
struct Lookup {
    matches: Vec<Json>,
    command: Option<Json>,
}

fn command_doc(reg: &Registry, verb: &Verb) -> Json {
    let list = |names: &[String]| Json::Arr(names.iter().map(s).collect());
    let routes = reg
        .tool_routes
        .iter()
        .filter(|r| r.verb == verb.name)
        .map(|r| {
            obj(vec![
                ("tool", s(&r.wire)),
                ("cluster", s(&r.cluster)),
                ("on_demand", Json::Bool(r.on_demand)),
                ("selector", r.selector.as_ref().map_or(Json::Null, s)),
                ("subcommands", list(&r.subcommands)),
            ])
        })
        .collect();
    obj(vec![
        ("verb", s(&verb.name)),
        ("writes", Json::Bool(verb.writes)),
        ("flags", list(&verb.flags)),
        ("switches", list(&verb.switches)),
        ("subcommands", list(&verb.subcommands)),
        ("events", list(&verb.events)),
        (
            "exits",
            Json::Arr(verb.exits.iter().map(|&n| Json::Int(n.into())).collect()),
        ),
        ("mcp", Json::Arr(routes)),
    ])
}

fn command_suggestion(reg: &Registry, term: &str) -> String {
    let mut names: Vec<_> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
    names.extend(reg.aliases.iter().map(|a| a.name.as_str()));
    names.extend(reg.tool_routes.iter().map(|r| r.wire.as_str()));
    names.extend(
        reg.events
            .iter()
            .chain(&reg.shapes)
            .map(|e| e.name.as_str()),
    );
    names.extend(
        reg.verbs
            .iter()
            .flat_map(|v| v.subcommands.iter().map(String::as_str)),
    );
    names.extend(
        reg.value_flags()
            .into_iter()
            .chain(reg.switches())
            .map(|f| f.trim_start_matches("--")),
    );
    names.extend(
        reg.global
            .flag_aliases
            .iter()
            .map(|(f, _)| f.trim_start_matches("--")),
    );
    nearest(term.trim_start_matches("--"), &names).map_or_else(
        || "fa robot-docs commands --json".to_string(),
        |name| {
            let term = if name.contains(' ') {
                format!("'{name}'")
            } else {
                name.into()
            };
            format!("fa robot-docs commands {term} --json")
        },
    )
}

/// The subcommands whose own next word is `word`, as `document attest` takes
/// `manual`. Only their usage lines name such a word. A placeholder or an
/// optional word is not one, nor is an example's period code.
fn parents_of<'a>(verb: &'a Verb, word: &str) -> Vec<&'a str> {
    let literal = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "-.|".contains(c);
    let takes_word = |sub: &&str| {
        verb.usage_of(sub).any(|line| {
            line.split_whitespace().nth(2).is_some_and(|third| {
                third.chars().all(literal) && third.split('|').any(|name| name == word)
            })
        })
    };
    let subcommands = verb.subcommands.iter().map(String::as_str);
    subcommands.filter(takes_word).collect()
}

/// A verb with its subcommand (`document add`), and the subcommand's own next
/// word where it has one (`document hold release`): the usage of just that.
fn subcommand_index(
    reg: &Registry,
    words: &[String],
    actions: &mut Actions,
    lookup: &mut Lookup,
) -> Result<Option<String>, Fail> {
    let (name, sub, child) = match words {
        [name, sub] => (name, sub, None),
        [name, sub, child] => (name, sub, Some(child.as_str())),
        _ => return Ok(None),
    };
    let Some(verb) = reg.verb(name) else {
        return Ok(None);
    };
    if verb.subcommands.is_empty() {
        return Err(usage(
            format!("fa {name} has no subcommands"),
            format!("fa robot-docs commands {name} --json"),
        ));
    }
    let Some(text) = scoped_help(verb, sub, child)? else {
        return Ok(None);
    };
    let topic = match child {
        Some(child) if verb.has_nested_subcommand(sub, child) => format!("{name} {sub} {child}"),
        _ => format!("{name} {sub}"),
    };
    lookup.matches.push(s(name));
    lookup.command = Some(command_doc(reg, verb));
    actions.push((
        format!("fa help {topic} --json"),
        format!("Inspect {topic} usage"),
    ));
    Ok(Some(text))
}

/// Resolve exact names against the same registry used by dispatch. Return
/// executable help actions, with no request text spliced into a command.
fn command_index(
    reg: &Registry,
    name: Option<&str>,
    actions: &mut Actions,
    lookup: &mut Lookup,
) -> Result<String, Fail> {
    let Some(term) = name else {
        let names: Vec<_> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
        lookup.matches.extend(names.iter().copied().map(s));
        actions.push((
            "fa robot-docs investigate --json".into(),
            "Choose a forensic workflow".into(),
        ));
        return Ok(format!(
            "{} commands. Use fa robot-docs commands <verb, verb and subcommand, alias, MCP tool, event, shape, subcommand or flag without dashes> --json.\n{}",
            names.len(),
            names.join(" ")
        ));
    };
    if reg.alias(term).is_none()
        && let Some(words) = taken_apart(reg, term)
        && let Some(text) = subcommand_index(reg, &reg.expand_alias(&words), actions, lookup)?
    {
        return Ok(text);
    }
    let flag = format!("--{}", term.trim_start_matches("--"));
    let canonical = reg.flag_alias(&flag).unwrap_or(&flag);
    let alias = reg.alias(term);
    let tool = reg.tool_routes.iter().find(|r| r.wire == term);
    let command = alias
        .and_then(|a| a.expands.first())
        .or_else(|| tool.map(|r| &r.verb))
        .map_or(term, String::as_str);
    let mut lines = Vec::new();
    if let Some(route) = tool {
        lines.push(format!(
            "{} maps to fa {} [{}]",
            route.wire,
            route.verb,
            route.subcommands.join("|")
        ));
    }
    if let Some(a) = alias {
        lines.push(format!("{} = fa {}", a.name, a.expands.join(" ")));
    }
    if reg.event(term).is_some() || reg.shape(term).is_some() {
        actions.push((
            format!("fa robot-docs schema {term} --json"),
            "Inspect the registered fields".into(),
        ));
        lines.push(format!("Schema: {term}"));
    }
    if reg
        .global
        .flags
        .iter()
        .chain(&reg.global.switches)
        .any(|f| f == canonical)
    {
        lines.push(format!("Global flag {canonical}. {}", reg.global.usage));
    }
    for v in reg
        .verb(command)
        .into_iter()
        .chain(reg.verbs.iter().filter(|v| v.name != command))
    {
        let mut topic = v.name.clone();
        let why = if v.name == command {
            lookup.command = Some(command_doc(reg, v));
            format!(
                "subcommands [{}], events [{}]",
                v.subcommands.join(" "),
                v.events.join(" ")
            )
        } else if v.events.iter().any(|e| e == term) {
            format!("emits {term}")
        } else if v.accepts(canonical) {
            format!("accepts {canonical}")
        } else if v.subcommands.iter().any(|s| s == term) {
            format!("has subcommand {term}")
        } else {
            let parents = parents_of(v, term);
            let Some(first) = parents.first() else {
                continue;
            };
            if parents.len() == 1 {
                topic = format!("{} {first}", v.name);
            }
            let found: Vec<_> = parents.iter().map(|sub| format!("{sub} {term}")).collect();
            format!("has subcommand {}", found.join(", "))
        };
        lookup.matches.push(s(&v.name));
        lines.push(format!("{}: {why}", v.name));
        if actions.len() < 8 {
            actions.push((format!("fa help {topic} --json"), why));
        }
    }
    if lines.is_empty() {
        return Err(usage(
            "no matching verb, alias, MCP tool, event, shape, subcommand or flag",
            command_suggestion(reg, term),
        ));
    }
    Ok(lines.join("\n"))
}

/// A named page of `fa robot-docs`: its name, why someone reads it, its text
/// and the verbs whose usage it leads to.
type Page = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
);

/// Worked bookkeeping (fa-gngq, fa-1lnf, fa-qk45). The `operability` tests run every
/// command of each page as printed: `correct` in the folder that `month`
/// leaves, the others in an empty one.
const BOOKKEEPING: &[Page] = &[
    (
        "month",
        "Keep one month, from an empty folder to a package that a stranger checks",
        include_str!("bookkeeping/month.txt"),
        &["post", "bill", "invoice", "schedule", "bank", "period"],
    ),
    (
        "correct",
        "A closed month was wrong: which way, and how many people",
        include_str!("bookkeeping/correct.txt"),
        &["reverse", "replace", "reclass", "case", "period"],
    ),
    (
        "move",
        "Bring the books of another program here: balances, unpaid invoices and assets",
        include_str!("bookkeeping/move.txt"),
        &["book", "post", "schedule", "bank", "migrate"],
    ),
    (
        "year",
        "Close a year: late corrections, the closing entry, and the next year",
        include_str!("bookkeeping/year.txt"),
        &["close", "period", "statement"],
    ),
];

// Keep the handoff short. Only navigation goes into next_actions. Examples
// requiring book-specific parameters or writes stay in the explanatory text.
const WORKFLOWS: &[Page] = &[
    (
        "intake",
        "Inventory sources, trace invoices and review ambiguities",
        "From the checkout run python3 -B scripts/forensic_intake.py DIR. MCP cannot scan host directories. Pass arrays without a shell. Append selectors to read_argv to keep options, --expect-manifest and --expect-units. Follow next_argv until null. Run issues_argv or select --issues=CODE. For unfamiliar headers pass a reviewed columns_template to --columns JSON. For monthly_template confirm fiscal year end, currency and grouping. Monthly totals are read-only. Run invoices_argv or select --invoice=NUMBER. Use invoice_review.group_selector_argv for competing bills and legs. Search PDFs via files[].text_argv --find=TEXT. Verify extracted lines against originals. A match cannot prove payment. Run accounts_argv or select --account=CODE, then cells[].selector_argv for legs and legs[].selector_argv for entries and matches. Run files[].group_argv for CSV, tables[].group_argv for worksheets or files[].scan_argv for exhibits. Compare via files[].bank_preview.argv_prefix with --book, --token, --instrument and --draft. For downloads review files[].bank_layout.argv_prefix and add --statement JSON from independent controls. Verify dates, identities, --bank-positive and --bank-decimal. See scripts/forensic_book.py --help --json for Agent rehearsal. Authorized imports use bank import, migrate import or document import.",
        &["migrate", "bank", "document"],
    ),
    (
        "reconcile",
        "Check cash and outstanding items",
        "Compare source rows with fa bank status and fa bank history. Inspect proposals with fa bank match under the required authority. Follow next_actions for posted examples at known_at. For intake previews append a row's entry_selector_argv to replay.argv_prefix with the same inputs for the verified journal entry, legs and original evidence. Draft-only rows have no trunk lookup. For CSV with --cash-account, open proposals and check source_row. Append local_cash_review.selector_argv to read_argv for a local entry or local_cash_review.group_selector_argv for all competing records. Local files can disagree with book proposals. Separate unmatched rows, duplicate candidates and split settlements. Compare fa gl aging --reconcile and fa open-items with the same account and cutoff. A candidate never authorizes confirmation.",
        &["bank", "open-items", "gl"],
    ),
    (
        "trace",
        "Trace one amount to its source",
        "fa explain balance ACCOUNT --period PERIOD --summary --json (fa_read_explain_balance, summary=true). Keep known_at and fold_digest. Follow next_offset with --as-known-at SEQ --offset N until null. Cells repeat on every page. Follow legs[].entry with fa explain entry E:VID and fa explain lineage E:VID at that same --as-known-at SEQ. Use fa explain evidence E:VID for current custody. In MCP use fa_orient_explain with subject and target.",
        &["explain", "trace", "finding"],
    ),
    (
        "history",
        "Compare two retained cutoffs",
        "fa diff --from OLD_SEQ --to NEW_SEQ --period PERIOD --json (fa_forensics_ledger_diff). Use recorded sequences, not effective dates. Recheck each side with fa explain balance ACCOUNT --period PERIOD --as-known-at SEQ --json. A current export alone cannot reconstruct what an earlier source system knew.",
        &["diff", "explain"],
    ),
    (
        "resume",
        "Transfer an investigation without sharing credentials",
        "Save the book identity, coordinate, selection, E:VID references, unresolved questions and certificate OID. With production authority, --certify retains a report. In the same book use fa certificate status C:OID --json and fa replay C:OID --json. Reuse the original selection and independent expectations. A later supersession can coexist with a valid historical replay.",
        &["certificate", "replay"],
    ),
    (
        "verify",
        "Challenge an independent report",
        "Use fa-verify help report --json outside the book. Obtain the key, checkpoint and expected selection independently. Compare each disputed installment with --pin-installment ENTRY:ORDINAL:DAY:UNIT:ENTITY:UNPAID from separate records. Exit 8 means verification failed. Successful replay alone cannot establish source completeness.",
        &["bundle", "verify"],
    ),
    (
        "case",
        "Inspect discrepancies in published trustee exhibits",
        "From the source checkout run python3 -B scripts/forensic_case_run.py scan --pdf ORIGINAL. For a retained CSV use intake's scan_argv with --exhibit-csv and --csv-sha256. Append --compact --limit 512 for changes, use columns to decode each row and follow selector_argv.next_page until next_offset is null. Narrow by --account or --row. CSV checks cover retained rows only. Use run for native analysis and verify with an independently retained key and checkpoint. Distinguish a printed discrepancy from a finding of misconduct.",
        &["procedure", "finding"],
    ),
];

/// The page `name` of `topic`, or without a name the list of its pages.
fn page(
    topic: &str,
    pages: &[Page],
    name: Option<&str>,
    actions: &mut Actions,
    lookup: &mut Lookup,
) -> Result<String, Fail> {
    let names: Vec<_> = pages.iter().map(|page| page.0).collect();
    let Some(term) = name else {
        for &(page, why, _, _) in pages {
            lookup.matches.push(s(page));
            actions.push((format!("fa robot-docs {topic} {page} --json"), why.into()));
        }
        return Ok(format!(
            "fa robot-docs {topic} {} --json\nMCP: fa_orient_robot_docs with topic {topic} and optional name. Commands use your existing book and authority.",
            names.join("|")
        ));
    };
    let Some(&(_, _, text, verbs)) = pages.iter().find(|page| page.0 == term) else {
        return Err(usage(
            format!("`fa robot-docs {topic}` has no page `{term}`"),
            nearest(term, &names).map_or_else(
                || format!("fa robot-docs {topic} --json"),
                |page| format!("fa robot-docs {topic} {page} --json"),
            ),
        ));
    };
    for verb in verbs {
        lookup.matches.push(s(*verb));
        actions.push((
            format!("fa help {verb} --json"),
            format!("Inspect {verb} usage and constraints"),
        ));
    }
    Ok(text.into())
}

pub(super) fn robot_docs_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    let topic = args.positional.get(1);
    // `commands` takes a command as it is typed: `document add`.
    let named = args.positional.get(2..).unwrap_or_default();
    let most = if topic.is_some_and(|topic| topic == "commands") {
        3
    } else {
        1
    };
    let joined = named.join(" ");
    let name = (!named.is_empty()).then_some(joined.as_str());
    let mut actions = Actions::new();
    let mut lookup = Lookup::default();
    if named.len() > most
        || (name.is_some()
            && !matches!(
                topic.map(String::as_str),
                Some("bookkeeping" | "commands" | "investigate" | "schema")
            ))
    {
        return Err(usage(
            "only bookkeeping, investigate and schema take one optional name, and commands a name or a command with its subcommand. Use guide, examples or exit-codes alone",
            "fa help robot-docs --json",
        ));
    }
    let text = match topic.map(String::as_str) {
        Some("commands") => command_index(registry()?, name, &mut actions, &mut lookup)?,
        Some("bookkeeping") => page("bookkeeping", BOOKKEEPING, name, &mut actions, &mut lookup)?,
        Some("investigate") => page("investigate", WORKFLOWS, name, &mut actions, &mut lookup)?,
        Some("exit-codes") => {
            let exits = fa_registry::ExitCodes::embedded().map_err(BookError::Registry)?;
            exits
                .rows
                .iter()
                .map(|r| format!("{} {:<13} {}\n", r.code, r.name, r.meaning))
                .collect()
        }
        Some("guide") => GUIDE.to_string(),
        Some("examples") => EXAMPLES.to_string(),
        Some("schema") => return robot_schema(out, registry()?, args.positional.get(2)),
        _ => return Err(unhandled("robot-docs", topic.map(String::as_str))),
    };
    let text = match &ctx.authority {
        Some(authority) if authority.can_confirm() => format!(
            "This command is bound to Human operator `{}` under its issued token, with exact ops [{}]. Identity and grants cannot be overridden. --yes or a reviewed --plan confirms an admitted operation; scope, current issuance, expiry, revocation and independent approvals still apply. Direct and daemon commands use the same token, and file paths remain confined. MCP cannot bind this operator token.\n\n{}",
            authority.principal(),
            authority
                .capability()
                .ops()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>()
                .join(", "),
            text
        ),
        Some(authority) if authority.issued().is_some() => format!(
            "Issued token for `{}` with profile `{}`. See authority.ops for the granted operations. Direct and daemon commands retain this binding. Omit --as, --grant and --yes. Request an independent operator for actions outside this authority.\n\n{}",
            authority.principal(),
            authority.profile_name(),
            text
        ),
        Some(authority) => format!(
            "This MCP server is bound at launch to principal `{}` under the `{}` template, with ops [{}]. Tool requests cannot override identity, grants, confirmation, book or keys. Dangerous commits require independent operator review until confirm_plan is available. The current daemon route cannot carry this authority and is refused. Launch configuration trusts the operator; it is not operator authentication. CLI --as/--grant/--yes examples below describe the operator's embedded-owner command line.\n\n{}",
            authority.principal(),
            authority.profile().name(),
            authority
                .capability()
                .ops()
                .iter()
                .map(|op| op.name())
                .collect::<Vec<_>>()
                .join(", "),
            text
        ),
        None => text,
    };
    out.event_with_actions(
        "robot_docs",
        vec![
            ("topic", s(topic.map_or("", String::as_str))),
            ("text", s(&text)),
            ("name", name.map_or(Json::Null, s)),
            ("matches", Json::Arr(lookup.matches)),
            ("command", lookup.command.unwrap_or(Json::Null)),
        ],
        text.trim_end(),
        &actions,
    );
    Ok(())
}

fn field_docs(fields: &[verbs::Field]) -> Json {
    Json::Arr(
        fields
            .iter()
            .map(|f| obj(vec![("name", s(&f.name)), ("type", s(&f.type_text))]))
            .collect(),
    )
}

/// What `fa robot-docs schema` prints for a reader (fa-b0em): the envelope and
/// the names of the events, by command. The fields of all of them are more
/// than anyone takes in. `schema <event>` prints one, `--json` the whole.
fn schema_index(reg: &Registry) -> String {
    let mut text = format!(
        "envelope\n  {}\n  discriminator: `{}`\n  types: {}\n\nevents by command (fa robot-docs schema <event> prints one with its fields and shapes)\n",
        reg.envelope.description,
        reg.envelope.discriminator,
        verbs::TYPES.join(" · ")
    );
    for verb in &reg.verbs {
        text.push_str(&format!("  {}: {}\n", verb.name, verb.events.join(" ")));
    }
    let others: Vec<&str> = reg
        .events
        .iter()
        .map(|event| event.name.as_str())
        .filter(|name| reg.emitters(name).is_empty())
        .collect();
    text.push_str(&format!(
        "  no single command: {}\n\nfa robot-docs schema --json is the whole contract, for a program: every event, shape and field\n",
        others.join(" ")
    ));
    text
}

/// `fa robot-docs schema [<name>]`: one event or shape with the shapes it
/// references, or without a name every one of them as JSON and their names as
/// text. All of it is printed from verbs.toml.
fn robot_schema(out: &Out, reg: &Registry, name: Option<&String>) -> Result<(), Fail> {
    let (events, shapes): (Vec<&verbs::Schema>, Vec<&verbs::Schema>) = match name {
        None => (reg.events.iter().collect(), reg.shapes.iter().collect()),
        Some(n) => match (reg.event(n), reg.shape(n)) {
            (Some(e), _) => (vec![e], reg.closure(&[e])),
            (None, Some(sh)) => {
                let mut shapes = vec![sh];
                shapes.extend(reg.closure(&[sh]));
                (Vec::new(), shapes)
            }
            (None, None) => {
                if let Some(v) = reg.verb(n) {
                    return Err(usage(
                        format!(
                            "{} is a command. Its events are {}",
                            v.name,
                            v.events.join(", ")
                        ),
                        format!("fa robot-docs commands {} --json", v.name),
                    ));
                }
                let mut known: Vec<&str> = reg.events.iter().map(|e| e.name.as_str()).collect();
                known.extend(reg.shapes.iter().map(|s| s.name.as_str()));
                return Err(usage(
                    format!("no event or shape `{n}` in the robot schema"),
                    match nearest(n, &known) {
                        Some(k) => format!("fa robot-docs schema {k}"),
                        None => "fa robot-docs schema (lists every event)".to_string(),
                    },
                ));
            }
        },
    };
    if out.json {
        out.event(
            "robot_schema",
            vec![
                (
                    "envelope",
                    obj(vec![
                        ("discriminator", s(&reg.envelope.discriminator)),
                        ("version", Json::Int(reg.envelope.version)),
                        ("fields", field_docs(&reg.envelope.fields)),
                        (
                            "frames",
                            Json::Arr(reg.envelope.frames.iter().map(s).collect()),
                        ),
                        ("description", s(&reg.envelope.description)),
                        (
                            "types",
                            Json::Arr(verbs::TYPES.iter().map(|t| s(*t)).collect()),
                        ),
                    ]),
                ),
                (
                    "events",
                    Json::Arr(
                        events
                            .iter()
                            .map(|e| {
                                obj(vec![
                                    ("name", s(&e.name)),
                                    ("doc", s(&e.doc)),
                                    ("book", Json::Bool(e.book)),
                                    (
                                        "verbs",
                                        Json::Arr(
                                            reg.emitters(&e.name).into_iter().map(s).collect(),
                                        ),
                                    ),
                                    ("fields", field_docs(&e.fields)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "shapes",
                    Json::Arr(
                        shapes
                            .iter()
                            .map(|sh| {
                                obj(vec![
                                    ("name", s(&sh.name)),
                                    ("doc", s(&sh.doc)),
                                    ("fields", field_docs(&sh.fields)),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ],
            "",
        );
        return Ok(());
    }
    if name.is_none() {
        out.line(schema_index(reg));
        return Ok(());
    }
    for e in &events {
        let emitters = reg.emitters(&e.name);
        out.line(format!(
            "event {} ({}) — {}",
            e.name,
            if emitters.is_empty() {
                "any command".to_string()
            } else {
                emitters.join(", ")
            },
            e.doc
        ));
        for f in &e.fields {
            out.line(format!("  {}: {}", f.name, f.type_text));
        }
    }
    for sh in &shapes {
        out.line(format!("shape {} — {}", sh.name, sh.doc));
        for f in &sh.fields {
            out.line(format!("  {}: {}", f.name, f.type_text));
        }
    }
    Ok(())
}

const GUIDE: &str = "fa robot-docs guide\n\
\n\
First time here: `fa robot-docs bookkeeping month` keeps one month from an empty folder to a package that a stranger checks, every command in order. Books that another program kept until now: `fa robot-docs bookkeeping move`. After the twelfth month: `fa robot-docs bookkeeping year`. The rules behind it:\n\
\n\
1. Every command accepts --json (or --format json|toon|text). Parse --json stdout line by line; each line is one JSON object {v, event, book, coordinate, data, certificate, authority, warnings, next_actions}: `event` names the schema of `data`; `book` and `coordinate` say which book and (branch, known_at, effective) the line describes; `authority` declares the actual execution binding; `next_actions` are the commands usually run next (add the same --book in the owner's CLI). Prefer `--format toon` on tabular read verbs (`tb`, `open-items`, `gl`, `chart list`, `period list`, `explain balance`, `statement`) when feeding large register, open-item, or trial-balance tables into an agent context window: TOON v3.0 encodes uniform object arrays as compact `rows[N]{f1,f2,...}:` tables while keeping every amount an exact string with its unit.\n\
2. Read the exit code before the output: 0 success (empty results are 0), 2 usage, 3 accounting-law refusal, 4 environment, 5 foundation/I-O, 6 conflict (retry with a fresh read), 7 safety block (period law, capability, an unconfirmed dangerous operation), 8 verification failure. 1 is never emitted.\n\
3. Every non-zero exit is exactly one `error` line: data {class, exit, refusal_id, message, cite, fix, detail, refusal}. `refusal_id` (FA-REF-nnn) is the refusal catalog code when one applies, and `refusal` is then its Appendix D object: `where` (leg, account, period …), `why` (law, policy or matrix cell), `fix.argv` (a command that parses against the registry, when the fix names one), `fix.or_field_change` (the field and the values it admits). Do the `fix`; do not invent a leg, a date, or an approval. FA-REF-007 means the operation cannot be undone in practice: its fix names the safe alternative; add --yes only when the operation is intended (`fa capabilities --json` lists them under `dangerous`).\n\
4. Amounts are strings with the unit: \"1500.00 USD\". Never floats. Dates are civil YYYY-MM-DD; recorded time is assigned by the journal, never supplied.\n\
5. Corrections are new entries that cite the original; nothing is edited in place. Reversal is live. A corrected Replacement posts only as a pair with its Reversal (`fa reverse <vid> --reason <name> --replace-with <file>`); a standalone Replacement is FA-REF-160. A Reclassification moves part of an entry to another account (`fa reclass <vid> --from <account> --to <account> --amount \"<amount>\" --reason <name>`; FA-REF-185 when it moves more than the target's legs have left). A PriorPeriodAdjustment, a Revision or a Restatement posts only as an approved restatement case's entry (`fa case post <case>`), FA-REF-178 otherwise; a Revision or Restatement case plans each entry in its scenario with `revises` or `restates` naming the posting it corrects and the delta legs. A Restatement's two approvers share no session lineage: neither's capability was issued, directly or further up the chain, by the other or by a preparer of the case.\n\
6. Idempotency: every intent carries idempotency_key; resubmitting returns the recorded outcome (event \"recorded\"), never a duplicate.\n\
7. Posting into a non-Open period is decided by the admissibility matrix; the refusal cites the (class, state) cell and names the admissible class or capability. `fa robot-docs bookkeeping correct` compares the ways to correct a closed month and works them through.\n\
8. Two-phase: `fa reserve` posts a Pending (amounts in the pending columns, never posted); `fa resolve` names it with `resolves` and either posts a sub-vector (`legs`, each drawn from one hold leg — same account and side, at most the reserved amount; add `source_ordinal` when the hold has several such legs) or voids it (`disposition: \"voids\"`). The rest of the hold is released either way. One resolution per hold: a second is exit 6 (FA-REF-062); resolving a non-hold is FA-REF-060.\n\
9. Explain before you trust: `fa explain balance <account> --period <code> --json` returns the account's register cells, the fold digest they belong to, every contributing leg with its entry and recorded_at, and the cells' known-at history; the legs re-add to the cells exactly. Add --as-known-at <seq> to see what was known then.\n\
10. Schemas (generated from registries/verbs.toml): `fa robot-docs schema` names the events of each command and `fa robot-docs schema <event>` prints one with its fields. `fa robot-docs schema --json` is the whole contract, for a program, and too large to read. `fa <command> --help` prints that command's usage, flags, events and exits; `fa help <command> <subcommand>` prints one subcommand's usage alone.\n\
11. Application: a leg may carry `settles: [{entry, ordinal, amount}]` to apply itself to an open item — the opposite side on the same account and unit, at most the item's open amount (FA-REF-072 names what is open). `fa open-items --account <code>` lists items with their applications. Reversing a receipt reopens the invoice (its applications are undone, never re-entered); an invoice with live applications cannot be reversed until its receipts are (FA-REF-073).\n\
12. Corrections require a registered reason: `fa reverse <vid> --reason WrongAccount --json` derives the opposite legs and retains the target's date by default; --effective selects an explicit same-or-later admissible period. A Reversal passed to `fa post` likewise carries `reason`, for example \"WrongAmount\". `fa entry show <reversal vid> --json` reports the immutable supersession and its reason. Other requires a description; no reason code proves the explanation true.\n\
13. Retain a report for replay: `fa tb --period FY2026-P03 --certify --json`, `fa explain balance 1000 --period FY2026-P03 --certify --json`, and `fa open-items --account 1000 --certify --json` retain the report's certificate in the book. Each emits its original report event followed by report_certificate, binding the selector, known-at, historical account metadata and native history. `fa replay C:<oid> --json` reproduces the original report, and `fa certificate status C:<oid> --json` names later relevant entries without changing it. --certificate-out report.cert also writes a new external copy, never overwriting one. File and complete inline hex remain accepted; MCP accepts the returned oid or bytes as certificate. Certification writes metadata, never accounting entries; uncertified reads do not write. Scope is fa-fold-over-prefix with embedded-owner authority.\n\
14. Rehearse an entry before writing: add --dry-run to post, reverse, reserve or resolve. The actual posting laws run, their staged transaction is aborted, and one plan event returns the exact sealed proposal, native effects digest, snapshot and complete canonical bytes. --plan-out <new-file> saves a private binary copy without replacing a file. Review it, then `fa commit --plan <file|-> --json` with the same owner --as and --grant; stdin accepts the bytes hex string. MCP uses fa_post_commit_plan with plan set to that string and keeps its launch-bound capability unchanged: ordinary Preparer plans can commit, Agent trunk posting still refuses, and dangerous void commits remain unavailable until separate confirmation exists. A first commit atomically retains its graph Certificate and CITES edge; an exact retry returns plan_committed with already_recorded=true. Any intervening book publication invalidates this first same-snapshot plan and requires another dry run. --balancing works with --dry-run, --draft and --scenario: the request is retained and the preview shows its exact admitted amount; drafts retain the reviewed effects and refuse changed amounts on promotion. Planning collects no new approvals. A dry-run void releases nothing; the owner explicitly confirms its exact artifact, while MCP must ask the operator to separately prepare and confirm a release. Public plan digests are data fields, never native object-store OIDs in the envelope.\n\
15. An Agent (or anyone) works on a draft (plan §15.2): `fa draft new <name>`, then the same post, reverse, reserve or resolve command with --draft <name> (or `fa draft plan <name> --intent <file|->`). Use `fa draft plan <name> --json` without --intent to validate the existing draft at the current head. Over MCP use fa_draft_manage with action plan and just the name. Every append rehearses the whole ordered draft, so later intents can use earlier members' effects. The exact reviewed entries are retained; later members and --balancing requests see the staged availability. Nothing reaches trunk. `fa draft show <name> --json` is the approver's review: every planned leg with its account, amount, party and memo, the grade of its evidence, what needs attention, the effect on every balance, and the digest a promotion takes (50 entries a page; --all shows every one). A principal holding approve who is not the draft's owner runs `fa draft promote <name> --yes`: every intent is admitted again against current trunk (period law, ceilings, revocation, evidence) and its resolved entry must still match the retained review. All post in one batch, or none do; the planner stays each entry's principal. `fa draft discard <name>` closes a draft without posting. Over MCP the fa.draft cluster is on demand (`fa-mcp --cluster fa.draft`); promotion is host-only.\n\
16. Correct an entry in one step: `fa reverse <vid> --reason WrongAmount --replace-with corrected.json --json` posts the exact reversal and the corrected entry together, both or neither, citing the target under one reason (event corrected). corrected.json is an ordinary entry intent (legs, optional effective_date and description); its date and period default to the target's.\n\
17. Export for an auditor or another ledger: `fa export ads|saft|csv-gl|beancount|hledger|ndjson --period FY2026-P03 [--out <new path>] --json` writes what the trial balance folds (pending holds excluded) with its export coordinate certificate; ads writes four tables into a new directory. It needs read and produce. Over MCP the fa.io cluster is on demand.\n\
18. Maintain the chart and the REA graph: `fa chart open <account.json> --opened <day>`, `fa chart close <code> --on <day>`, `fa chart promote <code> --on <day>`, `fa chart side <code> debit|credit` (corrects an account opened with the wrong normal side, while nothing recorded rests on it); `fa party add <party.json>`, `fa party relate <from> <to> --kind owns --basis equity_voting --valid-from <day> --pct 51/100`, `fa instrument add <instrument.json>`, `fa entity add <entity.json>` (a legal entity's jurisdiction, functional unit and life span; a code declared at book creation is lifted), `fa party bind <code> --external-id qbo:55`, `fa party identifiers <code> --identifier bank_account=<value>... --key <change-id>` (replaces the party's identifier set under a named change; values sealed, never echoed; host-only over MCP). Each is a journaled schema change (schema_change authority) and no date defaults to today. Events then name parties with --participant and instruments with --resource <label>:<amount>:<instrument>.\n\
19. Read a period as it was first reported: `fa tb --period FY2026-P03 --as-originally-reported --json` pins known-at to the certificate its first StatementIssuance issued, else to its first Lock (never its first Close, never HEAD); a period neither issued nor locked is refused with FA-REF-161. `--as-issued-to <audience>` reads it as issued to that audience (FA-REF-173 when it never was) and `--as-reported-in C:<oid>` as reported in that retained statement certificate (FA-REF-174 when the certificate does not report the period). Record an issuance with `fa statement issue`.\n\
20. Typed documents: `fa invoice --party C-17 --number 10442 --date 2026-03-14 --receivable 1200 --revenue 4000 --line 'qty=10 unit_price=\"125.00 USD\" item=SKU-9' --evidence <oid> --dry-run --json` (and `fa bill ... --payable 2000 --expense 6000`) builds the entry from its lines and posts through fa post's path (--dry-run, --plan-out, --draft, --scenario); `fa receipt --party C-17 --number WIRE-IN-1 --date 2026-03-20 --cash 1000 --receivable 1200 --amount \"1290.00 USD\" --applies <invoice vid>` (and `fa payment`) settles it, its number becoming the cash leg's memo that fa bank match compares with a statement line's reference. You name every account. Invoice and bill lines may pair tax_amount=\"<positive amount> <UNIT>\" with tax_account=<code> to retain an exact source-declared tax separately from the net line amount; the same-unit tax increases the gross party balance. No tax rate, jurisdiction or treatment is inferred. An intent leg may name `entity` and `party` codes; in a multi-entity book every leg names its entity. `fa document list [--kind BankStatement]` lists held documents as metadata.\n\
21. Ask what-if or but-for (plan §15.2, §15.6.5): `fa scenario fork but-for-breach --from 2025-07-01 [--at HEAD|<seq>] --evidence <assumption oid>` forks a counterfactual over the trunk prefix at that sequence (when trunk has closed those months, add `--periods open-for-scenario`: only this scenario may then post into them, trunk's periods stay closed, and its reports state what they were); `fa scenario run but-for-breach --intent receipt.json` (or fa post, invoice, bill, receipt or payment with --scenario but-for-breach) rehearses each intent on the scenario and journals it there, never on trunk; `fa scenario diff but-for-breach --period FY2025-P12 --json` is the exact change per account and unit against trunk as known at the fork (the damages schedule). Each run and diff replays the trunk prefix into a scratch book and posts every intent again under every posting law. `fa tb|statement|explain|open-items|gl|query ... --branch scenario:but-for-breach` runs the same read on the scenario's replay, and `--branch draft:<name>` on a draft's rehearsal (trunk with its planned intents posted, as promotion would), both uncertified with the branch in the coordinate. `fa scenario diff ... --certify` retains the diff as a certificate bound to trunk at the fork and the intents it covers: `fa replay C:<oid>` reproduces it byte for byte, and `fa certificate status C:<oid>` names the intents run since.\n\
22. Ask the graph anything (plan §15.5): `fa query \"MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code, l.side, SUM(l.amount) AS total FOR PERIOD 'FY2026-P03' AS KNOWN AT 120\" --json` runs native GQL over entries, legs, accounts, units, periods, parties and documents at one recorded sequence (query_rows: the native statement it ran, columns, rows, result_digest). Select with AS KNOWN AT <seq>|HEAD|'<instant>', FOR PERIOD '<code>' (the period an entry posted to), EFFECTIVE BETWEEN '<date>' AND '<date>' and AT BRANCH trunk | 'scenario:<name>' (a scenario's replay, as --branch reads it). Amounts aggregate only per unit and compare only within one pinned unit (FA-REF-189); other clauses are refused naming the admissible form (FA-REF-188). Rows are the graph as recorded, pending holds included: a balance is `fa query \"CALL fa.trial_balance FOR PERIOD 'FY2026-P03'\"`, which is `fa tb` itself. Add --certify to retain the result's certificate (read and produce): `fa replay C:<oid>` replays the native read and reproduces the rows byte for byte, and `fa certificate status C:<oid>` says whether the statement still answers the same at HEAD.\n";

const EXAMPLES: &str = "fa robot-docs examples\n\
\n\
# chart.json\n\
{\"accounts\":[{\"code\":\"1000\",\"name\":\"Cash\",\"type\":\"Asset\",\"leaf\":true,\"unit\":\"USD\"},\n\
              {\"code\":\"6000\",\"name\":\"Rent\",\"type\":\"Expense\",\"leaf\":true,\"unit\":\"USD\"}]}\n\
\n\
# entry.json\n\
{\"class\":\"Original\",\"effective_date\":\"2026-03-15\",\"description\":\"March rent\",\"idempotency_key\":\"inv-1001\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"1500.00 USD\"},\n\
          {\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"1500.00 USD\"}]}\n\
\n\
fa book create --book ./books/myco --name \"My Co\" --time-zone UTC --json\n\
fa chart import chart.json --book ./books/myco --json\n\
fa period create --fiscal-year 2026 --book ./books/myco --json\n\
fa period open FY2026-P03 --book ./books/myco --json\n\
fa post --intent entry.json --book ./books/myco --json      # exit 0, event posted\n\
fa post --intent entry.json --book ./books/myco --json      # exit 0, event recorded (same idempotency_key)\n\
fa tb --period FY2026-P03 --book ./books/myco --json\n\
fa tb --as-of 2026-03-15 --as-known-at HEAD --book ./books/myco --json\n\
fa tb --period FY2026-P03 --activity --book ./books/myco --json\n\
fa registers materialize --period FY2026-P03 --book ./books/myco\n\
fa verify registers --period FY2026-P03 --book ./books/myco  # exit 8 on drift\n\
\n\
# intercompany.json (a book created with --entity A:Alpha --entity B:Beta)\n\
# Both complete entity entries publish atomically; pair ordinals are zero-based.\n\
# Its chart includes 1000 Cash, 1200 Receivable, 4000 Revenue and 6000 Expense.\n\
{\"effective_date\":\"2026-03-15\",\"idempotency_key\":\"internal-sale-1\",\n\
 \"intercompany_pairs\":[{\"pair_key\":\"sale-A-B-1\",\"left_leg\":1,\"right_leg\":2}],\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"1200\",\"amount\":\"100.00 USD\",\"entity\":\"A\"},\n\
         {\"side\":\"credit\",\"account\":\"4000\",\"amount\":\"100.00 USD\",\"entity\":\"A\"},\n\
         {\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"100.00 USD\",\"entity\":\"B\"},\n\
         {\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"100.00 USD\",\"entity\":\"B\"}]}\n\
fa post --intent intercompany.json --evidence <source-oid> --book ./books/group --json\n\
# Fresh pair declarations require whole-book authority. Exact authorized retries and reversals retain their target scope.\n\
# Keys are unique within this book and remain spent after exact reversal.\n\
# This native profile requires the book's base unit; cross-book and FX matching refuse.\n\
fa verify projections --book ./books/group --json\n\
\n\
# hold.json (a Pending: 80.00 reserved, nothing posted)\n\
{\"effective_date\":\"2026-03-10\",\"description\":\"PO 77 hold\",\"idempotency_key\":\"hold-77\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"80.00 USD\"},{\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"80.00 USD\"}]}\n\
# res.json (posts 60.00 of the hold; the other 20.00 is released)\n\
{\"resolves\":\"<vid from the reserve event>\",\"effective_date\":\"2026-03-20\",\"idempotency_key\":\"res-77\",\n\
 \"legs\":[{\"side\":\"debit\",\"account\":\"6000\",\"amount\":\"60.00 USD\"},{\"side\":\"credit\",\"account\":\"1000\",\"amount\":\"60.00 USD\"}]}\n\
# void.json (releases the whole hold)\n\
{\"resolves\":\"<vid>\",\"disposition\":\"voids\",\"effective_date\":\"2026-03-21\",\"idempotency_key\":\"void-77\"}\n\
fa reserve --intent hold.json --book ./books/myco --json      # exit 0, event posted, class Pending\n\
fa resolve --intent res.json --book ./books/myco --json       # exit 0, event posted, class Resolution\n\
fa resolve --intent void.json --book ./books/myco --json      # exit 6, FA-REF-062: the hold is already resolved\n\
\n\
# invoice.json / receipt.json (the receipt's credit leg settles the invoice's debit leg 0)\n\
{\"effective_date\":\"2026-03-05\",\"idempotency_key\":\"inv-9\",\"legs\":[{\"side\":\"debit\",\"account\":\"1200\",\"amount\":\"500.00 USD\"},{\"side\":\"credit\",\"account\":\"4000\",\"amount\":\"500.00 USD\"}]}\n\
{\"effective_date\":\"2026-03-20\",\"idempotency_key\":\"rcpt-9\",\"legs\":[{\"side\":\"debit\",\"account\":\"1000\",\"amount\":\"300.00 USD\"},\n\
  {\"side\":\"credit\",\"account\":\"1200\",\"amount\":\"300.00 USD\",\"settles\":[{\"entry\":\"<invoice vid>\",\"ordinal\":0,\"amount\":\"300.00 USD\"}]}]}\n\
fa open-items --account 1200 --book ./books/myco --json       # open 200.00 on the invoice's leg 0\n\
fa verify open-items --book ./books/myco                      # exit 8 if an applied mirror drifts from the fold\n\
\n\
fa explain balance 1000 --period FY2026-P03 --book ./books/myco --json   # cells, fold digest, every leg, history\n\
fa explain balance 1000 --period FY2026-P03 --as-known-at 12 --book ./books/myco --json\n\
fa robot-docs schema balance_explained --json\n\
\n\
# fa query: GQL over the book's graph in the FrankenAccounting profile (fa robot-docs schema query_rows)\n\
fa query \"MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, COUNT(*) AS legs ORDER BY account FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json\n\
fa query \"MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side EFFECTIVE AT '2026-03-31'\" --book ./books/myco --json\n\
fa query \"MATCH (a:Account) RETURN a.code AS KNOWN AT HEAD\" --book ./books/myco --json   # or AS KNOWN AT <seq>: the chart as recorded then\n\
fa query \"CALL fa.trial_balance FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json   # is fa tb --period FY2026-P03\n\
fa query \"CALL fa.statement('income-statement') FOR PERIOD 'FY2026-P03'\" --book ./books/myco --json\n\
fa query \"CALL fa.jet('round_amounts')\" --book ./books/myco --json   # is fa procedure run jet.round_amounts\n\
fa query \"EXPLAIN (CERTIFICATE) MATCH (a:Account) RETURN a.code\" --book ./books/myco --json   # retains a certificate; fa replay C:<oid> reproduces it\n";
