//! CLI integration tests for verb registry parity, robot schema, explain
//! balance, three-way matching, event emission coverage, and budget caps
//! (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

#[test]
fn compact_discovery_reports_the_registered_contract() {
    let summary = fa(None, &["capabilities", "--summary", "--json"]);
    let full = fa(None, &["capabilities", "--json"]);
    assert_eq!((summary.0, full.0), (0, 0));
    assert!(summary.1.len() < 6000 && summary.1.len() < full.1.len());
    let short = doc(&summary.1);
    let long = doc(&full.1);
    for field in [
        "version",
        "contract_version",
        "verbs",
        "features",
        "environment",
        "exit_codes",
    ] {
        assert!(short.get(field).is_some(), "{field}");
        assert_eq!(short.get(field), long.get(field), "{field}");
    }
    assert!(short.get("procedures").is_none() && long.get("procedures").is_some());
    let reg = registry().unwrap();
    assert_eq!(arr(&short, "verbs").len(), reg.verbs.len());
    let (code, start, _) = fa(None, &["--robot-triage"]);
    assert_eq!(code, 0);
    assert_eq!(start, fa(None, &["--json"]).1);
    for action in arr(&robot_line(&start), "next_actions") {
        let words: Vec<_> = text(action, "command").split_whitespace().skip(1).collect();
        let (exit, reply, _) = fa(None, &words);
        assert_eq!(exit, 0, "{words:?}");
        assert!(reg.check_line(reply.trim()).is_ok());
    }
    for words in [
        &["--robot-triage", "post"][..],
        &["help", "tb", "unknown", "--json"],
        &["help", "explain", "entry", "extra", "--json"],
        &["capabilities", "explain", "--json"],
    ] {
        let (exit, reply, _) = fa(None, words);
        assert_eq!(exit, 2, "{words:?}");
        assert!(text(&doc(&reply), "fix").contains("fa "));
    }
}

#[test]
fn command_lookup_is_bidirectional_and_suggests_only_known_names() {
    let reg = registry().unwrap();
    for verb in ["entity", "event"] {
        let (exit, reply, _) = fa(None, &["robot-docs", "commands", verb, "--json"]);
        assert_eq!(exit, 0);
        assert_eq!(
            arr(&doc(&reply), "matches").first().and_then(Json::as_str),
            Some(verb)
        );
        assert!(
            arr(&robot_line(&reply), "next_actions")
                .iter()
                .any(|a| text(a, "command") == format!("fa help {verb} --json"))
        );
    }
    for name in ["explain", "fa_read_explain_balance"] {
        let (exit, reply, _) = fa(None, &["robot-docs", "commands", name, "--json"]);
        assert_eq!(exit, 0, "{reply}");
        assert_eq!(reg.check_line(reply.trim()), Ok("robot_docs"));
        let payload = doc(&reply);
        let command = payload.get("command").unwrap();
        assert_eq!(text(command, "verb"), "explain");
        let routes = arr(command, "mcp");
        assert!(
            routes
                .iter()
                .any(|r| text(r, "tool") == "fa_read_explain_balance")
        );
        assert!(routes.iter().any(|r| text(r, "tool") == "fa_orient_explain"
            && text(r, "selector") == "subject"));
    }
    for (wrong, right) in [
        ("balance_explianed", "balance_explained"),
        ("trial-balnace", "trial-balance"),
        ("as-knwon-at", "as-known-at"),
        ("fa_read_explain_balnace", "fa_read_explain_balance"),
    ] {
        let (exit, reply, _) = fa(None, &["robot-docs", "commands", wrong, "--json"]);
        assert_eq!(exit, 2);
        assert_eq!(
            text(&doc(&reply), "fix"),
            format!("fa robot-docs commands {right} --json")
        );
        assert_eq!(fa(None, &["robot-docs", "commands", right, "--json"]).0, 0);
    }
}

#[test]
fn agent_discovery_is_scoped_and_recoverable() {
    let (code, summary, _) = fa(None, &["--help", "--json"]);
    assert_eq!(code, 0);
    assert!(summary.len() < 16_000 && summary.contains("robot-docs investigate"));
    let (code, all, _) = fa(None, &["help", "--json"]);
    assert_eq!(code, 0);
    let all = doc(&all);
    for verb in &registry().unwrap().verbs {
        assert!(summary.contains(&verb.name));
        for line in &verb.usage {
            assert!(text(&all, "text").contains(line), "{}", verb.name);
        }
    }
    let (code, focused, _) = fa(None, &["help", "explain", "entry", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(
        focused,
        fa(None, &["explain", "entry", "--help", "--json"]).1
    );
    assert!(focused.contains("explain entry") && focused.contains("--as-known-at"));
    assert!(!focused.contains("explain balance") && focused.len() < 1800);
    for (args, clue) in [
        (
            &["help", "explain", "entyr", "--json"][..],
            "fa help explain entry",
        ),
        (&["investigate", "--json"], "robot-docs investigate"),
        (
            &["robot-docs", "investigate", "verfy", "--json"],
            "investigate verify",
        ),
        (
            &["robot-docs", "guide", "extra", "--json"],
            "fa help robot-docs",
        ),
        (
            &["robot-docs", "schema", "explain", "--json"],
            "commands explain",
        ),
        (&["help", "--book", "--json"], "--book=<value>"),
        (&["help", "--format", "--json"], "--format=<value>"),
    ] {
        let (code, out, _) = fa(None, args);
        assert_eq!(code, 2, "{args:?} {out}");
        assert_eq!(out.lines().count(), 1);
        assert!(text(&doc(&out), "fix").contains(clue), "{out}");
    }
}

#[test]
fn help_resolves_registered_tools_without_invoking_them() {
    let reg = registry().unwrap();
    for route in &reg.tool_routes {
        let argv = ["help".to_string(), route.wire.clone(), "--json".to_string()];
        let (code, response) = fa_cli::entry::fa(&argv, true);
        assert_eq!(code, 0, "{argv:?} {response:?}");
        assert_eq!(reg.check_line(response.stdout.trim()), Ok("help"));
        let help = doc(&response.stdout);
        assert_eq!(text(&help, "verb"), route.verb);
        assert!(text(&help, "text").contains(&route.wire));
    }
    let (code, reply, _) = fa(None, &["help", "fa_read_explain_balance", "--json"]);
    assert_eq!(code, 0);
    assert!(reply.contains("explain balance") && !reply.contains("explain entry"));
    let (code, reply, _) = fa(None, &["help", "fa_orient_explain", "--json"]);
    assert_eq!(code, 0);
    assert!(reply.contains("subject") && reply.contains("explain entry"));
    let (code, reply, _) = fa(None, &["help", "document", "hold", "release", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(
        reply,
        fa(None, &["document", "hold", "release", "--help", "--json"]).1
    );
    assert!(reply.contains("hold release") && !reply.contains("hold place"));
    // A file operand and a registered action with shared usage remain valid.
    assert_eq!(
        fa(None, &["bank", "import", "file.csv", "--help", "--json"]).0,
        0
    );
    assert_eq!(
        fa(None, &["migrate", "import", "csv", "--help", "--json"]).0,
        0
    );
    for args in [
        ["migrate", "import", "csz", "--help", "--json"],
        ["help", "migrate", "import", "csz", "--json"],
    ] {
        let (code, reply, _) = fa(None, &args);
        assert_eq!(code, 2);
        assert_eq!(text(&doc(&reply), "fix"), "fa help migrate import --json");
    }
    for (argv, fix) in [
        (
            &["fa_read_explain_balance", "--json"][..],
            "fa robot-docs commands fa_read_explain_balance --json",
        ),
        (
            &["help", "fa_read_explain_balnace", "--json"],
            "fa robot-docs commands fa_read_explain_balance --json",
        ),
        (
            &["help", "fa_read_explain_balance", "extra", "--json"],
            "fa help fa_read_explain_balance --json",
        ),
        (
            &["help", "balance_explained", "--json"],
            "fa robot-docs schema balance_explained --json",
        ),
        (&["help", "schema", "--json"], "fa robot-docs schema"),
        (
            &["help", "intake", "--json"],
            "fa robot-docs investigate intake --json",
        ),
    ] {
        let (code, reply, _) = fa(None, argv);
        assert_eq!(code, 2, "{argv:?} {reply}");
        assert_eq!(text(&doc(&reply), "fix"), fix);
        let retry = fix.split_whitespace().skip(1).collect::<Vec<_>>();
        assert_eq!(fa(None, &retry).0, 0, "{fix}");
    }
}

/// Someone who has never kept books here finds the worked pages from the first
/// thing they type (fa-gngq). That the pages then run as printed is the
/// `operability` target's test.
#[test]
fn the_bookkeeping_pages_are_found_from_the_places_a_newcomer_looks() {
    const MONTH: &str = "fa robot-docs bookkeeping month --json";
    const CORRECT: &str = "fa robot-docs bookkeeping correct --json";
    const MOVE: &str = "fa robot-docs bookkeeping move --json";
    const YEAR: &str = "fa robot-docs bookkeeping year --json";
    const INDEX: &str = "fa robot-docs bookkeeping --json";
    let next = |argv: &[&str]| -> Vec<String> {
        let (code, reply, _) = fa(None, argv);
        assert_eq!(code, 0, "{argv:?} {reply}");
        arr(&robot_line(&reply), "next_actions")
            .iter()
            .map(|action| text(action, "command").to_string())
            .collect()
    };
    for (argv, page) in [
        (&["--json"][..], MONTH),
        (&["capabilities", "--json"], INDEX),
        (&["capabilities", "--summary", "--json"], INDEX),
        (&["robot-docs", "bookkeeping", "--json"], MONTH),
        (&["robot-docs", "bookkeeping", "--json"], CORRECT),
        (&["robot-docs", "bookkeeping", "--json"], MOVE),
        (&["robot-docs", "bookkeeping", "--json"], YEAR),
    ] {
        let steps = next(argv);
        assert!(steps.iter().any(|step| step == page), "{argv:?} {steps:?}");
    }
    for argv in [&[][..], &["--help"], &["robot-docs", "guide"]] {
        let (code, shown, _) = fa(None, argv);
        assert_eq!(code, 0, "{argv:?}");
        for page in [
            "bookkeeping month",
            "bookkeeping correct",
            "bookkeeping move",
            "bookkeeping year",
        ] {
            assert!(shown.contains(page), "{argv:?} does not name {page}");
        }
    }

    // The first words of someone who does not know this program, and a page
    // name typed wrong.
    for (argv, fix) in [
        (&["tutorial", "--json"][..], MONTH),
        (&["getting", "started", "--json"], MONTH),
        (&["close", "month", "--json"], MONTH),
        (&["corrections", "--json"], CORRECT),
        (&["move", "in", "--json"], MOVE),
        (&["opening", "balances", "--json"], MOVE),
        (&["migrate", "quickbooks", "--json"], MOVE),
        (&["year", "end", "--json"], YEAR),
        (&["closing", "entries", "--json"], YEAR),
        (&["close", "year", "--json"], YEAR),
        (&["robot-docs", "bookkeeping", "mnoth", "--json"], MONTH),
        (&["robot-docs", "bookkeeping", "payroll", "--json"], INDEX),
    ] {
        let (code, reply, _) = fa(None, argv);
        assert_eq!(code, 2, "{argv:?} {reply}");
        assert_eq!(text(&doc(&reply), "fix"), fix, "{argv:?}");
        let retry: Vec<&str> = fix.split_whitespace().skip(1).collect();
        assert_eq!(fa(None, &retry).0, 0, "{fix}");
    }
    // A subcommand that is only misspelled still gets its spelling.
    let (code, reply, _) = fa(None, &["close", "statsu", "--json"]);
    assert_eq!(code, 2, "{reply}");
    assert!(
        text(&doc(&reply), "fix").contains("fa close status"),
        "{reply}"
    );
}

/// Whoever brings books along names the day of the old balances, and a book
/// opens on the first day of a period (fa-1lnf). The refusal names the period
/// of that day and the page that explains the choice, and leaves no folder.
#[test]
fn an_opening_day_inside_a_month_is_answered_with_the_days_that_work() -> std::io::Result<()> {
    let book = tmp("opening-day")?.join("book");
    let create = |day: &str| {
        let words = [
            "book",
            "create",
            "--name",
            "Moved Co",
            "--opening-date",
            day,
        ];
        fa(Some(&book), &[&words[..], &["--json"]].concat())
    };
    let (code, reply, _) = create("2025-12-31");
    assert_eq!(code, 2, "{reply}");
    let refused = doc(&reply);
    let message = text(&refused, "message");
    assert!(
        message.contains("it lies in FY2025-P12, from 2025-12-01 through 2025-12-31"),
        "{message}"
    );
    assert!(
        text(&refused, "fix").contains("`fa robot-docs bookkeeping move`"),
        "{reply}"
    );
    assert!(!book.exists());
    assert_eq!(create("2025-12-01").0, 0);
    Ok(())
}

#[test]
fn agent_forensic_routes_are_discoverable() {
    for (term, needle) in [
        ("trial-balance", "fa help tb"),
        ("balance_explained", "fa help explain"),
        ("certificate-out", "fa help"),
        ("explain", "entry_explained"),
        ("as-known-at", "explain: accepts --as-known-at"),
        ("from", "diff: accepts --from"),
    ] {
        let args = ["robot-docs", "commands", term, "--json"];
        let (code, out, err) = fa(None, &args);
        assert_eq!(code, 0, "{out} {err}");
        assert!(out.contains(needle), "{out}");
        if term == "as-known-at" {
            assert!(!out.contains("diff: accepts --as-known-at"), "{out}");
        }
        assert!(arr(&robot_line(&out), "next_actions").len() <= 8);
    }
    let (code, out, err) = fa(None, &["robot-docs", "investigate", "--json"]);
    assert_eq!(code, 0, "{out} {err}");
    let index = robot_line(&out);
    let steps = arr(&index, "next_actions");
    assert_eq!(steps.len(), 7);
    for action in steps {
        let command = text(action, "command");
        let args: Vec<_> = command.split_whitespace().skip(1).collect();
        assert!(command.starts_with("fa robot-docs investigate "));
        let (code, out, err) = fa(None, &args);
        assert_eq!(code, 0, "{command} {err}");
        assert!(out.len() < 2500 && !text(&doc(&out), "text").is_empty());
        if args.contains(&"intake") {
            assert!(text(action, "why").contains("invoice"));
            assert!(out.contains("--expect-units"));
            for step in [
                "issues_argv",
                "--issues=CODE",
                "columns_template",
                "--columns JSON",
                "monthly_template",
                "files[].text_argv",
                "--find=TEXT",
                "invoices_argv",
                "--invoice=NUMBER",
                "invoice_review.group_selector_argv",
                "files[].bank_preview.argv_prefix",
                "files[].bank_layout.argv_prefix",
                "--statement JSON",
                "--bank-decimal",
                "accounts_argv",
                "--account=CODE",
                "cells[].selector_argv",
                "legs[].selector_argv",
            ] {
                assert!(text(&doc(&out), "text").contains(step), "{step} in {out}");
            }
            assert!(
                out.contains("group_argv")
                    && out.contains("read_argv")
                    && out.contains("scan_argv")
            );
        }
        if args.contains(&"reconcile") {
            assert!(out.contains("source_row") && out.contains("local_cash_review.selector_argv"));
            assert!(out.contains("local_cash_review.group_selector_argv"));
            assert!(out.contains("entry_selector_argv") && out.contains("replay.argv_prefix"));
            assert!(out.contains("next_actions") && out.contains("known_at"));
        }
        if args.contains(&"verify") {
            assert!(out.contains("fa-verify help report --json"));
        }
        if args.contains(&"case") {
            assert!(
                out.contains("--compact --limit 512") && out.contains("selector_argv.next_page")
            );
        }
        let line = robot_line(&out);
        assert!(!arr(&line, "next_actions").is_empty());
        for link in arr(&line, "next_actions") {
            let argv: Vec<_> = text(link, "command").split_whitespace().collect();
            assert!(
                matches!(argv.as_slice(), ["fa", "help", verb, "--json"]
                if registry().unwrap().verb(verb).is_some()),
                "{argv:?}"
            );
        }
    }
}

#[test]
fn verbs_toml_is_the_single_verb_registry_and_the_binary_agrees() -> std::io::Result<()> {
    let reg = registry().expect("verbs.toml");
    let nowhere = tmp("parity")?.join("not-a-book");

    // `fa capabilities` lists exactly the registry's verbs and aliases.
    let (code, out, _) = fa(None, &["capabilities", "--json"]);
    assert_eq!(code, 0, "{out}");
    let caps = doc(&out);
    let listed: Vec<&str> = arr(&caps, "verbs")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    let registered: Vec<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(listed, registered);
    assert_eq!(
        names(arr(&caps, "aliases")),
        reg.aliases
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>()
    );

    for verb in &reg.verbs {
        // Help comes from the registry row, in both modes.
        let (code, out, err) = fa(None, &[&verb.name, "--help", "--json"]);
        assert_eq!(code, 0, "{}: {out}\n{err}", verb.name);
        let help = doc(&out);
        assert_eq!(text(&help, "verb"), verb.name);
        let (code, human, _) = fa(None, &["help", &verb.name]);
        assert_eq!(code, 0, "{human}");
        for line in &verb.usage {
            assert!(
                text(&help, "text").contains(line.as_str()),
                "{}: {line}",
                verb.name
            );
            assert!(
                human.contains(line.as_str()),
                "{}: {line}\n{human}",
                verb.name
            );
        }
        // A handler answers every registered spelling: whatever it needs
        // next (an argument, a book) it says so, and it is never a parity
        // defect (exit 5, "has no handler") or an unknown command.
        let calls: Vec<Vec<&str>> = if verb.subcommands.is_empty() {
            vec![vec![verb.name.as_str()]]
        } else {
            verb.subcommands
                .iter()
                .map(|sub| vec![verb.name.as_str(), sub.as_str()])
                .collect()
        };
        for mut call in calls {
            // Checkpoint publication admits its witness before opening a
            // book. Give this dispatch probe that authority so the absent
            // book remains its next required input. Missing-grant refusal
            // is independently covered by the checkpoint command tests.
            if verb.name == "checkpoint" {
                call.extend(["--grant", "witness"]);
            }
            // A dangerous operation's gate answers before its handler (exit
            // 7; the dangerous-operation tests cover it): confirm it so the
            // probe reaches the handler.
            if reg
                .dangerous_for(&verb.name, call.get(1).copied())
                .next()
                .is_some()
            {
                call.push("--yes");
            }
            call.push("--json");
            let (code, out, err) = fa(Some(&nowhere), &call);
            assert!(
                [0, 2, 4].contains(&code) && !out.contains("has no handler"),
                "{call:?}: exit {code}\n{out}\n{err}"
            );
            assert!(!out.contains("unknown command"), "{call:?}: {out}");
        }
        // A subcommand the registry lacks is a usage error naming the real ones.
        if !verb.subcommands.is_empty() {
            let (code, out, _) = fa(Some(&nowhere), &[&verb.name, "nosuchsub", "--json"]);
            assert_eq!(code, 2, "{out}");
            assert!(
                out.contains("has no subcommand") && out.contains(&verb.subcommands.join("|")),
                "{out}"
            );
        }
    }
    assert!(
        !nowhere.exists(),
        "no parity probe may create a book: {}",
        nowhere.display()
    );

    // Aliases expand to their registered verbs; a two-word alias (`book
    // verify`) is two argv words.
    for alias in &reg.aliases {
        let mut argv: Vec<&str> = alias.name.split(' ').collect();
        argv.extend(["--help", "--json"]);
        let (code, out, _) = fa(None, &argv);
        assert_eq!(code, 0, "{}: {out}", alias.name);
        assert_eq!(
            Some(text(&doc(&out), "verb")),
            alias.expands.first().map(String::as_str)
        );
    }

    // Flags belong to commands: another verb's flag is refused with this
    // command's own flags as the fix, here none beyond the global ones; a flag
    // with no verb names the commands.
    let (code, out, _) = fa(None, &["verify", "open-items", "--activity", "--json"]);
    assert_eq!(code, 2, "{out}");
    let refused = doc(&out);
    assert!(
        text(&refused, "message").contains("--activity is not a flag of `fa verify open-items`")
            && text(&refused, "fix").contains(
                "`fa verify open-items` takes only the global flags; \
                 see `fa verify open-items --help`"
            ),
        "{out}"
    );
    let (code, out, _) = fa(None, &["--period", "FY2026-P03", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "message").contains("needs a command"),
        "{out}"
    );
    // The flag list the parser corrects against is the registry's.
    let (code, _, err) = fa(None, &["explain", "balance", "1000", "--perod", "P"]);
    assert_eq!(code, 2);
    assert!(err.contains("--period"), "{err}");
    // The parser refuses a flag no verb registers, so a handler that reads one
    // is finished code nobody can reach (`fa asset dispose --fraction` was).
    let unregistered = |source: &str| -> (usize, Vec<String>) {
        let source: String = source.split_whitespace().collect();
        let read: Vec<&str> = [".flag(\"", ".flag_all(\"", ".switch(\"", ".require(\""]
            .iter()
            .flat_map(|reader| source.split(reader).skip(1))
            .filter_map(|rest| rest.split('"').next())
            .filter(|flag| flag.starts_with("--"))
            .collect();
        let missing = read
            .iter()
            .filter(|&&flag| {
                !(reg.global.flags.iter().any(|f| f == flag)
                    || reg.global.switches.iter().any(|f| f == flag)
                    || reg.verbs.iter().any(|v| v.accepts(flag)))
            })
            .map(|flag| (*flag).to_string())
            .collect();
        (read.len(), missing)
    };
    assert_eq!(
        unregistered("args\n    .require(\"--no-such-flag\", \"N\")?; args.flag(\"--period\")"),
        (2, vec!["--no-such-flag".to_string()])
    );
    let mut reads = 0;
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = dirs.pop() {
        for item in std::fs::read_dir(dir)? {
            let path = item?.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let (read, missing) = unregistered(&std::fs::read_to_string(&path)?);
                assert!(
                    missing.is_empty(),
                    "{} reads flags verbs.toml does not register: {missing:?}",
                    path.display()
                );
                reads += read;
            }
        }
    }
    assert!(reads >= 1_000, "the scan is not vacuous: {reads}");
    // Unknown verbs are corrected against verbs and aliases.
    let (code, out, _) = fa(None, &["trial-balanse", "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "fix").contains("fa trial-balance"),
        "{out}"
    );
    Ok(())
}

#[test]
fn robot_docs_schema_prints_the_envelope_and_every_event_from_the_registry() {
    let reg = registry().expect("verbs.toml");
    let (code, out, err) = fa(None, &["robot-docs", "schema", "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    assert!(err.is_empty(), "{err}");
    let schema = doc(&out);
    let envelope = schema.get("envelope").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&envelope, "discriminator"), "event");
    assert!(text(&envelope, "description").contains("one JSON object per line"));
    // The envelope (Appendix D): its version, the fields every line carries
    // beside `event` and `data`, and the wire frames that carry none.
    assert_eq!(int(&envelope, "version"), Some(reg.envelope.version));
    assert_eq!(
        arr(&envelope, "fields")
            .iter()
            .map(|f| (text(f, "name"), text(f, "type")))
            .collect::<Vec<_>>(),
        reg.envelope
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.type_text.as_str()))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        arr(&envelope, "frames")
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>(),
        vec!["fad_request", "fad_response"]
    );
    for e in arr(&schema, "events") {
        let declared = reg.event(text(e, "name")).map(|d| d.book);
        assert_eq!(
            e.get("book"),
            declared.map(Json::Bool).as_ref(),
            "{}",
            text(e, "name")
        );
    }
    let fields_of = |item: &Json| -> Vec<(String, String)> {
        arr(item, "fields")
            .iter()
            .map(|f| (text(f, "name").to_string(), text(f, "type").to_string()))
            .collect()
    };
    let printed: Vec<(String, Vec<(String, String)>)> = arr(&schema, "events")
        .iter()
        .map(|e| (text(e, "name").to_string(), fields_of(e)))
        .collect();
    let expected: Vec<(String, Vec<(String, String)>)> = reg
        .events
        .iter()
        .map(|e| {
            (
                e.name.clone(),
                e.fields
                    .iter()
                    .map(|f| (f.name.clone(), f.type_text.clone()))
                    .collect(),
            )
        })
        .collect();
    assert_eq!(printed, expected);
    assert_eq!(
        names(arr(&schema, "shapes")),
        reg.shapes
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
    );
    for e in arr(&schema, "events") {
        let verbs: Vec<&str> = arr(e, "verbs").iter().filter_map(Json::as_str).collect();
        assert_eq!(verbs, reg.emitters(text(e, "name")), "{}", text(e, "name"));
    }

    // One event: it and exactly the shapes it references.
    let (code, out, _) = fa(
        None,
        &["robot-docs", "schema", "balance_explained", "--json"],
    );
    assert_eq!(code, 0, "{out}");
    let one = doc(&out);
    assert_eq!(names(arr(&one, "events")), vec!["balance_explained"]);
    let shapes: BTreeSet<&str> = names(arr(&one, "shapes")).into_iter().collect();
    let want: BTreeSet<&str> = [
        "explained_cell",
        "closing_cell",
        "contribution",
        "lineage",
        "evidence_head",
        "cell_change",
    ]
    .into_iter()
    .collect();
    assert_eq!(shapes, want);

    // An unknown name is a usage error with the nearest real one.
    let (code, out, _) = fa(
        None,
        &["robot-docs", "schema", "balance_explaned", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        text(&doc(&out), "fix").contains("fa robot-docs schema balance_explained"),
        "{out}"
    );

    // Human mode prints the same event as text.
    let (code, human, _) = fa(None, &["robot-docs", "schema", "balance_explained"]);
    assert_eq!(code, 0);
    assert!(
        human.contains("event balance_explained (replay, explain, query)")
            && human.contains("  contributions: [contribution]")
            && human.contains("shape contribution"),
        "{human}"
    );
}

/// fa-b0em: an agent that asked for the schema as text got every field of
/// every event, 397 KB, twice while it kept one month of books.
#[test]
fn the_schema_alone_is_an_index_a_reader_can_take_in() {
    let reg = registry().unwrap();
    let (code, index, err) = fa(None, &["robot-docs", "schema"]);
    assert_eq!(code, 0, "{err}");
    assert!(index.len() < 16_000, "{} bytes", index.len());
    let lines: BTreeSet<&str> = index.lines().collect();
    for verb in &reg.verbs {
        let line = format!("  {}: {}", verb.name, verb.events.join(" "));
        assert!(lines.contains(line.as_str()), "{line}\n{index}");
    }
    let others: Vec<&str> = reg
        .events
        .iter()
        .map(|event| event.name.as_str())
        .filter(|name| reg.emitters(name).is_empty())
        .collect();
    let line = format!("  no single command: {}", others.join(" "));
    assert!(lines.contains(line.as_str()), "{line}\n{index}");
    for command in [
        "fa robot-docs schema <event>",
        "fa robot-docs schema --json",
    ] {
        assert!(index.contains(command), "{command}\n{index}");
    }
    assert_eq!(
        text(&doc(&fa(None, &["schema", "--json"]).1), "fix"),
        "fa robot-docs schema"
    );
}

/// fa-b0em: zsh passes an unquoted `$command` as one word, so an agent's loop
/// over the commands asked for `fa "book create" --help` and learned nothing.
#[test]
fn a_command_given_as_one_word_is_understood() -> std::io::Result<()> {
    for (words, help) in [
        (&["book", "create"][..], "fa help book create --json"),
        (&["bank", "import"], "fa help bank import --json"),
        (
            &["document", "hold", "release"],
            "fa help document hold --json",
        ),
    ] {
        let one = words.join(" ");
        let (code, usage, _) = fa(None, &[words, &["--help", "--json"]].concat());
        assert_eq!(code, 0, "{one}: {usage}");
        assert_eq!(
            fa(None, &[&one, "--help", "--json"]),
            (0, usage, String::new())
        );
        assert_eq!(
            fa(None, &["help", &one, "--json"]),
            fa(None, &[&["help"][..], words, &["--json"]].concat())
        );
        let found = fa(None, &["robot-docs", "commands", &one, "--json"]);
        assert_eq!(found.0, 0, "{one}: {}", found.1);
        assert_eq!(
            found,
            fa(
                None,
                &[&["robot-docs", "commands"][..], words, &["--json"]].concat()
            )
        );
        // Without --help it would act, so it is refused and the help named.
        let (code, refused, _) = fa(None, &[&one, "--json"]);
        assert_eq!(code, 2, "{one}: {refused}");
        let refused = doc(&refused);
        assert!(text(&refused, "message").contains("one word"), "{one}");
        assert_eq!(text(&refused, "fix"), help);
        let retry: Vec<&str> = help.split_whitespace().skip(1).collect();
        assert_eq!(fa(None, &retry).0, 0, "{help}");
    }

    let book = tmp("one-word")?.join("book");
    let (code, reply, _) = fa(Some(&book), &["book create", "--name", "One Co", "--json"]);
    assert_eq!(code, 2, "{reply}");
    assert!(!book.exists());

    // The lookup shows that subcommand alone, and `--help` names the way there.
    let (_, reply, _) = fa(
        None,
        &["robot-docs", "commands", "document", "add", "--json"],
    );
    let found = doc(&reply);
    assert_eq!(
        arr(&found, "matches")
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>(),
        ["document"]
    );
    let usage = text(&found, "text");
    assert!(
        usage.contains("fa document add ") && !usage.contains("fa document erase"),
        "{usage}"
    );
    assert_eq!(
        arr(&robot_line(&reply), "next_actions")
            .iter()
            .map(|action| text(action, "command"))
            .collect::<Vec<_>>(),
        ["fa help document add --json"]
    );
    let (_, reply, _) = fa(None, &["bank", "--help", "--json"]);
    let bank = doc(&reply);
    let (short_form, _) = text(&bank, "text").split_once("\nusage\n").unwrap();
    assert!(short_form.contains("fa help bank import|"), "{short_form}");

    // A word that is no command stays one, however it came.
    for (argv, fix) in [
        (
            &["bank improt", "--help", "--json"][..],
            "fa help bank import --json",
        ),
        (
            &["robot-docs", "commands", "document", "ad", "--json"],
            "fa help document add --json",
        ),
        (
            &["robot-docs", "commands", "post entry", "--json"],
            "fa robot-docs commands post --json",
        ),
        (
            &["robot-docs", "schema", "posted", "error", "--json"],
            "fa help robot-docs --json",
        ),
    ] {
        let (code, reply, _) = fa(None, argv);
        assert_eq!(code, 2, "{argv:?} {reply}");
        assert_eq!(text(&doc(&reply), "fix"), fix, "{argv:?}");
    }
    let (code, reply, _) = fa(None, &["no such thing", "--json"]);
    assert_eq!(code, 2, "{reply}");
    assert!(reply.contains("unknown command `no such thing`"), "{reply}");
    Ok(())
}

/// fa-t7qx: the explanation called April's movement, -100.00, the "balance of
/// 1000 Cash", while the trial balance for April showed 900.00.
#[test]
fn explain_balance_names_the_movement_and_shows_the_closing_balance_the_trial_balance_shows()
-> std::io::Result<()> {
    let dir = tmp("explain-closing")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Closing Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, date: &str, debit: &str, credit: &str, amount: &str| -> i128 {
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        let posted = doc(&ok(&[
            "post",
            "--intent",
            &path,
            "--evidence",
            &ev,
            "--json",
        ]));
        int(&posted, "recorded_at").expect("recorded sequence")
    };
    let march_at = post("capital", "2026-03-05", "1000", "3000", "1000.00");
    post("rent", "2026-04-07", "6000", "1000", "100.00");

    // (period, the period before, known at, the period's movement, the
    // balance carried in, the balance at its end)
    let at_march = march_at.to_string();
    for (period, before, at, movement, opening, balance) in [
        ("FY2026-P02", "FY2026-P01", "HEAD", None, None, None),
        (
            "FY2026-P03",
            "FY2026-P02",
            "HEAD",
            Some("1000.00 USD"),
            None,
            Some("1000.00 USD"),
        ),
        (
            "FY2026-P04",
            "FY2026-P03",
            "HEAD",
            Some("-100.00 USD"),
            Some("1000.00 USD"),
            Some("900.00 USD"),
        ),
        (
            "FY2026-P05",
            "FY2026-P04",
            "HEAD",
            None,
            Some("900.00 USD"),
            Some("900.00 USD"),
        ),
        (
            "FY2026-P04",
            "FY2026-P03",
            at_march.as_str(),
            None,
            Some("1000.00 USD"),
            Some("1000.00 USD"),
        ),
    ] {
        let explain = [
            "explain",
            "balance",
            "1000",
            "--period",
            period,
            "--as-known-at",
            at,
        ];
        let ex = doc(&ok(&[&explain[..], &["--json"]].concat()));
        let net = |rows: &[Json]| -> Option<String> {
            assert!(rows.len() <= 1, "one unit in this book: {rows:?}");
            rows.first().map(|row| text(row, "net").to_string())
        };
        assert_eq!(
            net(array_field(&ex, "cells")).as_deref(),
            movement,
            "{period} {at}"
        );
        assert_eq!(
            net(array_field(&ex, "closing")).as_deref(),
            balance,
            "{period} {at}"
        );
        assert_eq!(
            net(array_field(&ex, "opening")).as_deref(),
            opening,
            "{period} {at}"
        );
        // No special period posts within these months.
        assert!(
            array_field(&ex, "other_periods").is_empty(),
            "{period} {at}"
        );

        let tb = doc(&ok(&[
            "tb",
            "--period",
            period,
            "--as-known-at",
            at,
            "--json",
        ]));
        let shown: Vec<Json> = arr(&tb, "rows")
            .iter()
            .filter(|row| text(row, "code") == "1000")
            .cloned()
            .collect();
        assert_eq!(net(&shown).as_deref(), balance, "{period} {at}: fa tb");
        // What it carries in is what the trial balance shows for the period before.
        let tb_before = doc(&ok(&[
            "tb",
            "--period",
            before,
            "--as-known-at",
            at,
            "--json",
        ]));
        let carried: Vec<Json> = arr(&tb_before, "rows")
            .iter()
            .filter(|row| text(row, "code") == "1000")
            .cloned()
            .collect();
        assert_eq!(net(&carried).as_deref(), opening, "{before} {at}: fa tb");

        let human = ok(&explain);
        assert!(
            human.starts_with(&format!("movement of 1000 Cash (Asset) in {period} ")),
            "{human}"
        );
        let line = match balance {
            Some(amount) => format!(
                "balance at the end of {period}, every earlier period included: {amount} (debits"
            ),
            None => format!("balance at the end of {period}: none, nothing is posted by then"),
        };
        assert!(human.contains(&line), "{line}\n{human}");
        let carried_line = match opening {
            Some(amount) => format!(
                "balance carried into {period}, every posting dated before it: {amount} (debits minus credits)"
            ),
            None => format!("balance carried into {period}: none, nothing is posted before it"),
        };
        assert!(human.contains(&carried_line), "{carried_line}\n{human}");
        assert!(!human.contains("by other periods"), "{human}");
        assert!(!human.contains("balance of 1000"), "{human}");
    }
    // A flow account has the same two figures: May carries in April's rent.
    let rent = doc(&ok(&[
        "explain",
        "balance",
        "6000",
        "--period",
        "FY2026-P05",
        "--json",
    ]));
    let net_of = |field: &str| -> Vec<String> {
        array_field(&rent, field)
            .iter()
            .map(|row| text(row, "net").to_string())
            .collect()
    };
    assert_eq!(net_of("opening"), ["100.00 USD"], "{rent:?}");
    assert_eq!(net_of("closing"), ["100.00 USD"], "{rent:?}");
    assert!(net_of("cells").is_empty(), "{rent:?}");
    assert!(net_of("other_periods").is_empty(), "{rent:?}");
    Ok(())
}

/// The array `field` of an explanation holds: a balance an owner reads is
/// never null, and `arr` would read null as empty.
fn array_field<'a>(ex: &'a Json, field: &str) -> &'a [Json] {
    ex.get(field)
        .and_then(Json::as_arr)
        .unwrap_or_else(|| panic!("{field} is not an array: {ex:?}"))
}

/// fa-t7qx: an Opening period shares the year's first day with January, and
/// `fa tb --period FY2026-P01` counts its postings, because it takes every
/// posting dated by the period's last day. The explanation shows them on a
/// line of their own, so the balance carried in, the period's own movement
/// and what other periods post within its days add up to the closing balance.
#[test]
fn explain_balance_shows_what_other_periods_post_within_the_period() -> std::io::Result<()> {
    let dir = tmp("explain-shared-days")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Shared Days Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-OPEN", "--json"]);
    ok(&["period", "open", "FY2026-P01", "--json"]);
    let ev = source_doc(&dir, &book);
    let post = |key: &str, date: &str, period: Option<&str>, amount: &str| {
        // A special period admits only registered classes (FA-REF-010).
        let period = period.map_or(String::new(), |p| {
            format!(r#","class":"Adjusting","effective_period":"{p}""#)
        });
        let path = write(
            &dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{date}"{period},"idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"3000","amount":"{amount} USD"}}]}}"#
            ),
        );
        ok(&["post", "--intent", &path, "--evidence", &ev, "--json"]);
    };
    post("opening", "2026-01-01", Some("FY2026-OPEN"), "500.00");
    post("january", "2026-01-20", None, "200.00");

    let nets = |ex: &Json, field: &str| -> Vec<String> {
        array_field(ex, field)
            .iter()
            .map(|row| text(row, "net").to_string())
            .collect()
    };
    let january = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P01",
        "--json",
    ]));
    assert_eq!(nets(&january, "cells"), ["200.00 USD"], "{january:?}");
    assert!(nets(&january, "opening").is_empty(), "{january:?}");
    assert_eq!(
        nets(&january, "other_periods"),
        ["500.00 USD"],
        "{january:?}"
    );
    assert_eq!(nets(&january, "closing"), ["700.00 USD"], "{january:?}");
    let tb = doc(&ok(&["tb", "--period", "FY2026-P01", "--json"]));
    let cash: Vec<String> = arr(&tb, "rows")
        .iter()
        .filter(|row| text(row, "code") == "1000")
        .map(|row| text(row, "net").to_string())
        .collect();
    assert_eq!(cash, ["700.00 USD"], "{tb:?}");
    let human = ok(&["explain", "balance", "1000", "--period", "FY2026-P01"]);
    for line in [
        "balance carried into FY2026-P01: none, nothing is posted before it",
        "posted within FY2026-P01 by other periods (special periods share its days): 500.00 USD (debits minus credits)",
        "balance at the end of FY2026-P01, every earlier period included: 700.00 USD (debits",
    ] {
        assert!(human.contains(line), "{line}\n{human}");
    }

    // The Opening period itself: its posting is its own movement, and
    // January's is dated after its one day.
    let opening = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-OPEN",
        "--json",
    ]));
    assert_eq!(nets(&opening, "cells"), ["500.00 USD"], "{opening:?}");
    assert!(nets(&opening, "opening").is_empty(), "{opening:?}");
    assert!(nets(&opening, "other_periods").is_empty(), "{opening:?}");
    assert_eq!(nets(&opening, "closing"), ["500.00 USD"], "{opening:?}");
    Ok(())
}

/// Parse an explanation's single USD cell into
/// (debits, credits, entry_count, debits_pending, credits_pending, pending_count).
fn usd_cell(ex: &Json) -> Option<(String, String, i128, String, String, i128)> {
    let cells = arr(ex, "cells");
    assert!(cells.len() <= 1, "one unit in this book: {cells:?}");
    cells.first().map(|c| {
        (
            text(c, "debits").to_string(),
            text(c, "credits").to_string(),
            int(c, "entry_count").unwrap_or(-1),
            text(c, "debits_pending").to_string(),
            text(c, "credits_pending").to_string(),
            int(c, "pending_count").unwrap_or(-1),
        )
    })
}

#[test]
fn explain_balance_lists_every_leg_re_adds_to_the_cell_and_replays_its_history()
-> std::io::Result<()> {
    let dir = tmp("explain")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Explain Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1","name":"Assets","type":"Asset","leaf":false,"unit":"USD"},{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD","parent":"1"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P02", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let post = |verb: &str, name: &str, body: &str| -> (String, i128) {
        let path = write(&dir, name, body);
        let posted = doc(&ok(&[verb, "--intent", &path, "--evidence", &ev, "--json"]));
        (
            text(&posted, "vid").to_string(),
            int(&posted, "recorded_at").unwrap_or(-1),
        )
    };
    let leg = |side: &str, account: &str, amount: &str| {
        format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD"}}"#)
    };
    let pair = |amount: &str| {
        format!(
            "[{},{}]",
            leg("debit", "6000", amount),
            leg("credit", "1000", amount)
        )
    };
    // February (another period: never in March's explanation).
    post(
        "post",
        "feb.json",
        &format!(
            r#"{{"effective_date":"2026-02-20","idempotency_key":"feb","legs":{}}}"#,
            pair("100.00")
        ),
    );
    let (rent, rent_at) = post(
        "post",
        "rent.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"rent","legs":{}}}"#,
            pair("1500.00")
        ),
    );
    let (extra, extra_at) = post(
        "post",
        "extra.json",
        &format!(
            r#"{{"effective_date":"2026-03-10","idempotency_key":"extra","legs":{}}}"#,
            pair("200.00")
        ),
    );
    let (rev, rev_at) = post(
        "post",
        "rev.json",
        &format!(
            r#"{{"class":"Reversal","reverses":"{extra}","reason":"Duplicate","effective_date":"2026-03-11","idempotency_key":"rev"}}"#
        ),
    );
    let (hold, hold_at) = post(
        "reserve",
        "hold.json",
        &format!(
            r#"{{"effective_date":"2026-03-12","idempotency_key":"hold","legs":{}}}"#,
            pair("80.00")
        ),
    );
    let (res, res_at) = post(
        "resolve",
        "res.json",
        &format!(
            r#"{{"resolves":"{hold}","effective_date":"2026-03-20","idempotency_key":"res","legs":{}}}"#,
            pair("60.00")
        ),
    );
    let (hold2, hold2_at) = post(
        "reserve",
        "hold2.json",
        &format!(
            r#"{{"effective_date":"2026-03-25","idempotency_key":"hold2","legs":{}}}"#,
            pair("30.00")
        ),
    );

    let head = ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--json",
    ]);
    let ex = doc(&head);
    assert_eq!(text(&ex, "account"), "1000");
    let compact = ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--summary",
        "--json",
    ]);
    assert!(compact.len() < head.len());
    let first = doc(&compact);
    assert_eq!(int(&first, "offset"), Some(0));
    assert_eq!(int(&first, "next_offset"), Some(4));
    let (rc, continuation, err) = follow_next_action(&book, &compact, "FY2026-P03");
    assert_eq!(rc, 0, "{continuation} {err}");
    let last = doc(&continuation);
    assert_eq!(int(&last, "offset"), Some(4));
    assert_eq!(last.get("next_offset"), Some(&Json::Null));
    for page in [&first, &last] {
        for key in ["fold_digest", "cells", "known_at", "period", "account"] {
            assert_eq!(page.get(key), ex.get(key));
        }
        assert_eq!(
            int(page, "total_legs"),
            Some(arr(&ex, "contributions").len() as i128)
        );
        assert!(page.get("history").is_none());
    }
    let all: Vec<_> = arr(&first, "legs")
        .iter()
        .chain(arr(&last, "legs"))
        .collect();
    assert_eq!(all.len(), arr(&ex, "contributions").len());
    for (leg, original) in all.into_iter().zip(arr(&ex, "contributions")) {
        for key in [
            "entry",
            "ordinal",
            "recorded_at",
            "effective_date",
            "side",
            "amount",
            "column",
            "entry_digest",
        ] {
            assert_eq!(leg.get(key), original.get(key));
        }
    }
    let seq = int(&ex, "known_at").unwrap().to_string();
    for extra in [
        &["--summary", "--offset", "4"][..],
        &["--summary", "--offset", "4", "--as-known-at", "HEAD"],
        &["--summary", "--offset", "5", "--as-known-at", &seq],
        &["--summary", "--offset", "8", "--as-known-at", &seq],
        &["--offset", "4", "--as-known-at", &seq],
        &["--summary", "--certify"],
    ] {
        let mut argv = vec![
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--json",
        ];
        argv.extend_from_slice(extra);
        let (code, out, _) = fa(Some(&book), &argv);
        assert_eq!(code, 2, "{argv:?} {out}");
        assert_eq!(text(&robot_line(&out), "event"), "error");
    }
    assert_eq!(text(&ex, "name"), "Cash");
    assert_eq!(text(&ex, "type"), "Asset");
    assert_eq!(ex.get("certificate"), Some(&Json::Null));
    // Posted: credits 1500 + 200 + 60, debits 200 (the reversal), four
    // entries; pending: the unresolved 30 hold. The resolved 80 hold is in
    // neither column.
    assert_eq!(
        usd_cell(&ex),
        Some((
            "200.00 USD".into(),
            "1760.00 USD".into(),
            4,
            "0.00 USD".into(),
            "30.00 USD".into(),
            1
        ))
    );
    assert_eq!(text(&arr(&ex, "cells")[0], "net"), "-1560.00 USD");
    let contributions = arr(&ex, "contributions");
    let summary: Vec<(String, i128, i128, String, String, String)> = contributions
        .iter()
        .map(|c| {
            (
                text(c, "entry").to_string(),
                int(c, "recorded_at").unwrap_or(-1),
                int(c, "ordinal").unwrap_or(-1),
                text(c, "side").to_string(),
                text(c, "amount").to_string(),
                text(c, "column").to_string(),
            )
        })
        .collect();
    let row = |vid: &str, at: i128, side: &str, amount: &str, column: &str| {
        (
            vid.to_string(),
            at,
            1,
            side.to_string(),
            format!("{amount} USD"),
            column.to_string(),
        )
    };
    assert_eq!(
        summary,
        vec![
            row(&rent, rent_at, "credit", "1500.00", "posted"),
            row(&extra, extra_at, "credit", "200.00", "posted"),
            row(&rev, rev_at, "debit", "200.00", "posted"),
            row(&hold, hold_at, "credit", "80.00", "released"),
            row(&res, res_at, "credit", "60.00", "posted"),
            row(&hold2, hold2_at, "credit", "30.00", "pending"),
        ],
        "{head}"
    );
    let by_entry = |vid: &str| contributions.iter().find(|c| text(c, "entry") == vid);
    // Every leg names its entry's evidence heads: the cited source document.
    for c in contributions {
        let heads: Vec<&str> = arr(c, "evidence")
            .iter()
            .map(|e| text(e, "document_oid"))
            .collect();
        assert_eq!(heads, vec![ev.as_str()], "{head}");
    }
    let reversal = by_entry(&rev).cloned().unwrap_or(Json::Null);
    assert_eq!(text(&reversal, "class"), "Reversal");
    let lineage = arr(&reversal, "supersedes");
    assert_eq!(lineage.len(), 1, "{head}");
    assert_eq!(
        (text(&lineage[0], "entry"), text(&lineage[0], "kind")),
        (extra.as_str(), "Reverses")
    );
    let released = by_entry(&hold).cloned().unwrap_or(Json::Null);
    assert_eq!(int(&released, "released_at"), Some(res_at));
    let resolution = by_entry(&res).cloned().unwrap_or(Json::Null);
    assert_eq!(text(&resolution, "resolves"), hold);
    assert_eq!(resolution.get("released_at"), Some(&Json::Null));

    // The same cell, from the trial balance's own fold: the explanation re-adds.
    let tb = ok(&["tb", "--period", "FY2026-P03", "--activity", "--json"]);
    let cash = arr(&doc(&tb), "rows")
        .iter()
        .find(|r| text(r, "code") == "1000")
        .cloned()
        .unwrap_or(Json::Null);
    let cell = usd_cell(&ex).unwrap_or_default();
    assert_eq!(
        (
            text(&cash, "debits"),
            text(&cash, "credits"),
            text(&cash, "credits_pending")
        ),
        (cell.0.as_str(), cell.1.as_str(), cell.4.as_str())
    );

    // The known-at history: one point per recorded sequence that touched the
    // cell, ending at the head's values; each point equals the explanation
    // as known at that sequence (a fresh read of the journal prefix).
    let history = arr(&ex, "history");
    let points: Vec<i128> = history
        .iter()
        .map(|h| int(h, "recorded_at").unwrap_or(-1))
        .collect();
    assert_eq!(
        points,
        vec![rent_at, extra_at, rev_at, hold_at, res_at, hold2_at]
    );
    assert_eq!(int(&ex, "last_changed_at"), Some(hold2_at));
    for h in history {
        let at = int(h, "recorded_at").unwrap_or(-1).to_string();
        let then = doc(&ok(&[
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &at,
            "--json",
        ]));
        assert_eq!(
            int(&then, "known_at").map(|n| n.to_string()),
            Some(at.clone())
        );
        let (d, c, _, dp, cp, _) = usd_cell(&then).unwrap_or_default();
        assert_eq!(
            (d.as_str(), c.as_str(), dp.as_str(), cp.as_str()),
            (
                text(h, "debits"),
                text(h, "credits"),
                text(h, "debits_pending"),
                text(h, "credits_pending")
            ),
            "as known at {at}"
        );
    }
    // Before the reversal was recorded, it is not part of the explanation.
    let before = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &extra_at.to_string(),
        "--json",
    ]));
    assert_eq!(arr(&before, "contributions").len(), 2);

    // Another period explains only its own legs; an untouched account in a
    // period is an empty result, exit 0.
    let feb = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P02",
        "--json",
    ]));
    assert_eq!(arr(&feb, "contributions").len(), 1);
    assert_eq!(text(&arr(&feb, "cells")[0], "credits"), "100.00 USD");
    let empty = doc(&ok(&[
        "explain",
        "balance",
        "6000",
        "--period",
        "FY2026-P01",
        "--json",
    ]));
    assert!(arr(&empty, "cells").is_empty() && arr(&empty, "contributions").is_empty());
    assert_eq!(empty.get("last_changed_at"), Some(&Json::Null));

    // The alias `fa balance` is the same read.
    assert_eq!(
        ok(&["balance", "1000", "--period", "FY2026-P03", "--json"]),
        head
    );
    // Human mode: plain text, the contributions table.
    let human = ok(&["explain", "balance", "1000", "--period", "FY2026-P03"]);
    assert!(
        human.contains("contributions (by recorded sequence)")
            && human.contains(&format!("released at {res_at}"))
            && !human.contains("\"event\""),
        "{human}"
    );

    // A missing object is a refusal and names the nearest one the book has.
    for (account, period, exit, id, near) in [
        (
            "100",
            "FY2026-P03",
            3,
            "FA-REF-004",
            "did you mean 1000 Cash?",
        ),
        (
            "1000",
            "FY2027-P03",
            7,
            "FA-REF-021",
            "did you mean FY2026-P03",
        ),
    ] {
        let (code, out, err) = fa(
            Some(&book),
            &["explain", "balance", account, "--period", period, "--json"],
        );
        assert_eq!(code, exit, "{out}\n{err}");
        assert_eq!(text(&doc(&out), "refusal_id"), id, "{out}");
        assert!(out.contains(near) && err.contains(near), "{out}\n{err}");
    }
    // Refusals name the fix.
    for (args, needle) in [
        (
            vec!["explain", "balance", "1", "--period", "FY2026-P03"],
            "summary account",
        ),
        (vec!["explain", "balance", "1000"], "--period"),
        (
            vec![
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P02",
                "--period",
                "FY2026-P03",
            ],
            "one period at a time",
        ),
        (
            vec![
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "2026-03-15T00:00:00",
            ],
            "invalid --as-known-at selector",
        ),
        (
            vec![
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                "18446744073709551615",
            ],
            "beyond book head",
        ),
        (vec!["explain"], "needs a subcommand: balance"),
        (vec!["explain", "balanse", "1000"], "fa explain balance"),
    ] {
        let mut args = args;
        args.push("--json");
        let (code, out, err) = fa(Some(&book), &args);
        assert_eq!(code, 2, "args={args:?}\n{out}\n{err}");
        assert!(
            out.contains(needle) && err.contains(needle),
            "args={args:?}: {needle}\n{out}\n{err}"
        );
    }
    Ok(())
}

/// Three original CSV sources whose item identities, quantities and prices
/// agree. Intake returns their actual retained OIDs, including the reference
/// the receiving report and invoice must carry back to the purchase order.
fn retained_purchase_sources(dir: &Path, book: &Path) -> [String; 3] {
    let add = |name: &str, kind: &str, body: &str| {
        let path = write(dir, name, body);
        let (code, out, err) = fa(
            Some(book),
            &[
                "document",
                "add",
                &path,
                "--kind",
                kind,
                "--mime",
                "text/csv",
                "--grade",
                "HumanUpload",
                "--json",
            ],
        );
        assert_eq!(code, 0, "{kind}: {out}\n{err}");
        text(&doc(&out), "oid").to_string()
    };
    let purchase_order = add(
        "matching-purchase-order.csv",
        "PurchaseOrder",
        "vendor,item_code,quantity,unit_price,currency\nSupplier,SKU-1,4,2.50,USD\n",
    );
    let receipt = add(
        "matching-receiving-report.csv",
        "ReceivingReport",
        &format!("purchase_order_oid,item_code,quantity_received\n{purchase_order},SKU-1,4\n"),
    );
    let invoice = add(
        "matching-invoice.csv",
        "Invoice",
        &format!(
            "purchase_order_oid,vendor,item_code,quantity_billed,unit_price_billed,total_billed,currency\n{purchase_order},Supplier,SKU-1,4,2.50,10.00,USD\n"
        ),
    );
    [purchase_order, receipt, invoice]
}

#[test]
fn three_way_matching_records_bound_access_before_delivery_and_preserves_replay()
-> std::io::Result<()> {
    use fa_cli::authority::{LaunchAuthority, LaunchProfile};
    use fa_cli::cli::Files;
    use fa_cli::entry::fa_with_authority;

    let dir = tmp("matching-bound-access")?;
    let book = dir.join("book");
    let owner = |args: &[&str]| {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "{args:?}: {out}\n{err}");
        out
    };
    owner(&[
        "book",
        "create",
        "--name",
        "Bound purchase matching",
        "--json",
    ]);
    let [purchase_order, receipt, invoice] = retained_purchase_sources(&dir, &book);
    let before = field(&owner(&["book", "info", "--json"]), "known_at")
        .expect("book frontier")
        .parse::<i128>()
        .unwrap();
    let authority = LaunchAuthority::new(
        book.clone(),
        None,
        "purchase-agent",
        LaunchProfile::Agent,
        &["read", "reconcile"],
    )
    .unwrap();
    let invoke = |args: &[String]| {
        let (code, captured) = fa_with_authority(args, Files::default(), &authority, true);
        assert_eq!(code, 0, "{args:?}: {captured:?}");
        let argv: Vec<_> = args.iter().map(String::as_str).collect();
        assert_eq!(
            check_robot_output(&argv, i32::from(code), &captured.stdout),
            vec!["three_way_match"]
        );
        let event = json::parse(captured.stdout.trim()).unwrap();
        assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
        event
    };
    let args: Vec<String> = [
        "match",
        "three-way",
        "--purchase-order",
        &purchase_order,
        "--receiving-report",
        &receipt,
        "--invoice-document",
        &invoice,
        "--item",
        "SKU-1",
        "--json",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let matched = invoke(&args);
    let result = matched.get("data").unwrap();
    assert_eq!(text(result, "verdict"), "matched");
    assert_eq!(text(result, "invoice_total"), "10.00 USD");
    let log = doc(&owner(&[
        "access",
        "log",
        "--since",
        &before.to_string(),
        "--json",
    ]));
    let events = arr(&log, "events");
    assert_eq!(events.len(), 1, "{log:?}");
    let access = &events[0];
    assert_eq!(text(access, "command"), "match three-way");
    assert_eq!(text(access, "principal_name"), "purchase-agent");
    assert_eq!(int(access, "observed_at"), Some(before));
    assert_eq!(int(access, "recorded_at"), Some(before + 1));
    assert_eq!(int(result, "known_at"), int(access, "recorded_at"));
    assert_eq!(
        arr(access, "ops"),
        &[Json::Str("read".into()), Json::Str("reconcile".into())]
    );

    // Each protected delivery is recorded again, but the source/result stay
    // pinned to the first answer's numeric prefix and independent digest.
    let replay: Vec<_> = arr(result, "replay_argv")
        .iter()
        .skip(1)
        .map(|arg| arg.as_str().unwrap().to_string())
        .collect();
    let replayed = invoke(&replay);
    assert_eq!(replayed.get("data"), Some(result));
    let log = doc(&owner(&[
        "access",
        "log",
        "--since",
        &before.to_string(),
        "--json",
    ]));
    let events = arr(&log, "events");
    assert_eq!(events.len(), 2, "{log:?}");
    assert_eq!(text(&events[1], "command"), "match three-way");
    assert_eq!(int(&events[1], "recorded_at"), Some(before + 2));
    assert_ne!(text(&events[0], "vid"), text(&events[1], "vid"));
    let after = owner(&["book", "info", "--json"]);
    assert_eq!(
        field(&after, "known_at").unwrap().parse::<i128>().unwrap(),
        before + 2,
        "only the two access receipts advanced the book"
    );
    Ok(())
}

fn exercise_retention_events(
    dir: &Path,
    book: &Path,
    invoice: &str,
    run: &mut impl FnMut(&[&str]) -> String,
) {
    let authority_file = write(
        dir,
        "retention-authority.txt",
        "Invoices must be retained for 365 days.",
    );
    let authority = doc(&run(&[
        "document",
        "add",
        &authority_file,
        "--kind",
        "Contract",
        "--grade",
        "HumanUpload",
    ]));
    let plan = dir.join("invoice-retention.plan");
    let plan = plan.to_str().unwrap();
    let review = doc(&run(&[
        "document",
        "retention",
        "activate",
        "--authority",
        text(&authority, "oid"),
        "--scope",
        "book",
        "--floor-days",
        "365",
        "--from",
        "2026-01-01",
        "--dry-run",
        "--plan-out",
        plan,
        "--grant",
        "rule_change",
        "--as",
        "operator",
    ]));
    let proposal = text(&review, "proposal_digest");
    let first = doc(&run(&[
        "approve",
        "--proposal",
        proposal,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(book, "controller"),
    ]));
    let second = doc(&run(&[
        "approve",
        "--proposal",
        proposal,
        "--as",
        "auditor",
        "--sign-key",
        &signing_key(book, "auditor"),
    ]));
    run(&[
        "document",
        "retention",
        "activate",
        "--plan",
        plan,
        "--approval",
        text(&first, "approval_vid"),
        "--approval",
        text(&second, "approval_vid"),
        "--grant",
        "rule_change",
        "--as",
        "operator",
    ]);
    assert_eq!(
        int(&doc(&run(&["document", "retention", "list"])), "count"),
        Some(1)
    );
    assert_eq!(
        int(&doc(&run(&["verify", "retention"])), "policies_checked"),
        Some(1)
    );
    run(&[
        "document",
        "retention",
        "cadence",
        "--cadence-commits",
        "50",
        "--cadence-days",
        "30",
    ]);
    let head = field(&run(&["book", "info"]), "known_at")
        .unwrap()
        .to_string();
    let preview = doc(&run(&[
        "document",
        "retention",
        "cut",
        invoice,
        "--seq",
        &head,
        "--day",
        "2028-01-02",
        "--grant",
        "erase",
        "--dry-run",
    ]));
    assert_eq!(preview.get("admissible"), Some(&Json::Bool(true)));

    // fa-oimc: ExternalEvidencePolicy dry-run plan, dual-Human activation,
    // by-reference document intake, and show.
    let ext_empty = doc(&run(&["document", "external-policy-show"]));
    assert_eq!(ext_empty.get("found"), Some(&Json::Bool(false)));
    assert_eq!(text(&ext_empty, "effective_mode"), "RetainCanonicalBytes");
    let ext_plan = dir.join("external-evidence-policy.plan");
    let ext_plan = ext_plan.to_str().unwrap();
    let ext_review = doc(&run(&[
        "document",
        "external-policy-set",
        "--mode",
        "ByReferenceOnly",
        "--authority",
        text(&authority, "oid"),
        "--reason",
        "contract external evidence policy",
        "--dry-run",
        "--plan-out",
        ext_plan,
        "--grant",
        "rule_change",
        "--as",
        "operator",
    ]));
    let ext_prop = text(&ext_review, "proposal_digest");
    let ext_a1 = doc(&run(&[
        "approve",
        "--proposal",
        ext_prop,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(book, "controller"),
    ]));
    let ext_a2 = doc(&run(&[
        "approve",
        "--proposal",
        ext_prop,
        "--as",
        "auditor",
        "--sign-key",
        &signing_key(book, "auditor"),
    ]));
    run(&[
        "document",
        "external-policy-set",
        "--plan",
        ext_plan,
        "--approval",
        text(&ext_a1, "approval_vid"),
        "--approval",
        text(&ext_a2, "approval_vid"),
        "--grant",
        "rule_change",
        "--as",
        "operator",
    ]);
    let ext_active = doc(&run(&["document", "external-policy-show"]));
    assert_eq!(ext_active.get("found"), Some(&Json::Bool(true)));
    assert_eq!(text(&ext_active, "effective_mode"), "ByReferenceOnly");
    let ref_file = write(dir, "external-ref.txt", "external commitment only");
    let by_ref = doc(&run(&[
        "document",
        "add-by-reference",
        &ref_file,
        "--kind",
        "Invoice",
        "--mime",
        "text/plain",
        "--grade",
        "HumanUpload",
    ]));
    assert_eq!(int(&by_ref, "size"), Some(24));
}

// Only a reviewed close whose terminal task depends on both issued statements
// can replay a package. Keep the standalone year-end close as a separate run.
fn check_statement_package(dir: &Path, book: &Path, run: &mut impl FnMut(&[&str]) -> String) {
    let period = "FY2026-P11";
    let certificate = |out: String| {
        let line = out
            .lines()
            .find(|line| field(line, "event") == Some("report_certificate"))
            .unwrap();
        text(&doc(line), "oid").to_owned()
    };
    for statement in ["balance-sheet", "income-statement"] {
        let oid = certificate(run(&["statement", statement, "--for", period, "--certify"]));
        let plan = doc(&run(&[
            "statement",
            "issue",
            "--certificate",
            &oid,
            "--issued-to",
            "auditor",
            "--dry-run",
        ]));
        let path = write(
            dir,
            &format!("issue-{statement}.plan"),
            text(&plan, "bytes"),
        );
        let approved = doc(&run(&[
            "approve",
            "--proposal",
            text(&plan, "proposal_digest"),
            "--as",
            "controller",
            "--sign-key",
            &signing_key(book, "controller"),
        ]));
        run(&[
            "statement",
            "issue",
            "--plan",
            &path,
            "--approval",
            text(&approved, "approval_vid"),
        ]);
    }
    let name = "events-package";
    run(&[
        "close",
        "start",
        "--run",
        name,
        "--period",
        period,
        "--tasks",
        r#"{"statement_package":"auditor","transition":"close"}"#,
    ]);
    let review = |out| format!("C:{}", certificate(out));
    let initial = review(run(&["close", "dry-run", "--run", name, "--certify"]));
    run(&[
        "close",
        "run",
        "--run",
        name,
        "--rehearsal",
        &initial,
        "--yes",
    ]);
    let path = dir.join("events-package.plan").display().to_string();
    run(&[
        "close",
        "step",
        "--run",
        name,
        "--task",
        "finish",
        "--key",
        "events-package-close",
        "--reason",
        "AuditComplete",
        "--dry-run",
        "--plan-out",
        &path,
    ]);
    let remaining = review(run(&["close", "dry-run", "--run", name, "--certify"]));
    run(&[
        "close",
        "step",
        "--run",
        name,
        "--task",
        "finish",
        "--plan",
        &path,
        "--rehearsal",
        &remaining,
        "--yes",
    ]);
    let terminal = run(&["book", "info"]);
    let package = run(&[
        "close",
        "status",
        "--run",
        name,
        "--package-audience",
        "auditor",
    ]);
    assert_eq!(
        package
            .lines()
            .filter(|line| field(line, "event") == Some("statement"))
            .count(),
        2
    );
    assert_eq!(
        int(&doc(&package), "completed_at"),
        Some(field(&terminal, "known_at").unwrap().parse().unwrap())
    );
}

/// Record a corroborated clock reading at `instant` through the kernel, as a
/// sweep run then would have (fa-r8zg.56).
fn record_old_tick(book: &Path, instant: &str) {
    let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
    let mut opened = fa::Book::open_dir(book, keys, fa::Entropy::production()).unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
    let witness = fa_policy::Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
    let observed = fa_time::UtcInstant::parse(instant).unwrap();
    runtime
        .block_on(opened.record_tick(&cx, observed.unix_ns(), true, &witness))
        .unwrap()
        .unwrap();
}

#[test]
fn every_declared_event_is_emitted_by_the_binary() -> std::io::Result<()> {
    let reg = registry().expect("verbs.toml");
    let dir = tmp("events")?;
    let book = dir.join("book");
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut run = |with_book: bool, args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, _) = fa(with_book.then_some(book.as_path()), &argv);
        seen.extend(check_robot_output(&argv, code, &out));
        (code, out)
    };
    assert_eq!(run(false, &["--version"]).0, 0);
    assert_eq!(run(false, &[]).0, 0);
    assert_eq!(run(false, &["--help"]).0, 0);
    assert_eq!(run(false, &["capabilities"]).0, 0);
    assert_eq!(run(false, &["capabilities", "--summary"]).0, 0);
    assert_eq!(run(false, &["robot-docs", "guide"]).0, 0);
    assert_eq!(run(false, &["robot-docs", "schema"]).0, 0);
    assert_eq!(run(false, &["chart", "templates"]).0, 0);
    assert_eq!(run(false, &["law", "list"]).0, 0);
    assert_eq!(run(false, &["law", "show", "HalfEven"]).0, 0);
    assert_eq!(run(false, &["unit", "list"]).0, 0);
    assert_eq!(run(false, &["nosuchverb"]).0, 2);
    assert_eq!(run(true, &["book", "info"]).0, 4);
    assert_eq!(run(true, &["book", "create", "--name", "Events Co"]).0, 0);
    assert_eq!(run(true, &["book", "info"]).0, 0);
    let (code, out) = run(true, &["entry", "lookup", "operator", "never-posted"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(text(&doc(&out), "status"), "Unknown");
    assert_eq!(run(true, &["doctor"]).0, 0);
    assert_eq!(run(true, &["triage"]).0, 0);
    assert_eq!(run(true, &["next"]).0, 0);
    assert_eq!(
        run(true, &["checkpoint", "create", "--grant", "witness"]).0,
        0
    );
    assert_eq!(run(true, &["verify", "accumulator"]).0, 0);
    // fa-waow: the chain the create above journaled, newest first.
    let (code, out) = run(true, &["checkpoint", "list"]);
    assert_eq!(code, 0, "{out}");
    let listed = doc(&out);
    let states = arr(&listed, "checkpoints");
    assert_eq!(states.len(), 1, "{out}");
    assert_eq!(states[0].get("prev_state_oid"), Some(&Json::Null), "{out}");
    // fa-qtfd: a witness key, then that witness's cosignature of the state.
    let witness_key = dir.join("witness.key").display().to_string();
    let (code, witness_key_out) = run(false, &["checkpoint", "witness-key", "--out", &witness_key]);
    assert_eq!(code, 0, "{witness_key_out}");
    let witness_pubkey = text(&doc(&witness_key_out), "public_key").to_string();
    // fa-kae: a principal's signing key, and its registration by a principal
    // of its own (the operator's later approvals here stay unsigned).
    let principal_key = dir.join("principal.key").display().to_string();
    assert_eq!(
        run(false, &["principal", "key", "new", "--out", &principal_key]).0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "principal",
                "key",
                "add",
                "--sign-key",
                &principal_key,
                "--as",
                "key-holder"
            ]
        )
        .0,
        0
    );
    let cosigned = dir.join("cosigned.cp").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "checkpoint",
                "witness",
                "--grant",
                "witness",
                "--key",
                &witness_key,
                "--out",
                &cosigned,
            ],
        )
        .0,
        0
    );
    // fa-qtfd: journaled WitnessPolicy plan, dual-Human activation, and show.
    let (code, wp_empty) = run(true, &["checkpoint", "policy-show"]);
    assert_eq!(code, 0, "{wp_empty}");
    assert_eq!(doc(&wp_empty).get("found"), Some(&Json::Bool(false)));
    let wp_plan_path = dir.join("witness-policy.plan").display().to_string();
    let witness_spec = format!("{witness_pubkey}:contract-w1");
    let (code, wp_plan_out) = run(
        true,
        &[
            "checkpoint",
            "policy-set",
            "--witness",
            &witness_spec,
            "--quorum",
            "1",
            "--reason",
            "contract witness policy",
            "--dry-run",
            "--plan-out",
            &wp_plan_path,
            "--grant",
            "rule_change",
            "--as",
            "operator",
        ],
    );
    assert_eq!(code, 0, "{wp_plan_out}");
    let wp_digest = text(&doc(&wp_plan_out), "proposal_digest").to_string();
    let (code, wp_app1) = run(
        true,
        &[
            "approve",
            "--proposal",
            &wp_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
        ],
    );
    assert_eq!(code, 0, "{wp_app1}");
    let (code, wp_app2) = run(
        true,
        &[
            "approve",
            "--proposal",
            &wp_digest,
            "--as",
            "auditor",
            "--sign-key",
            &signing_key(&book, "auditor"),
        ],
    );
    assert_eq!(code, 0, "{wp_app2}");
    let wp_v1 = text(&doc(&wp_app1), "approval_vid").to_string();
    let wp_v2 = text(&doc(&wp_app2), "approval_vid").to_string();
    let (code, wp_act_out) = run(
        true,
        &[
            "checkpoint",
            "policy-set",
            "--plan",
            &wp_plan_path,
            "--approval",
            &wp_v1,
            "--approval",
            &wp_v2,
            "--grant",
            "rule_change",
            "--as",
            "operator",
        ],
    );
    assert_eq!(code, 0, "{wp_act_out}");
    let (code, wp_show_out) = run(true, &["checkpoint", "policy-show"]);
    assert_eq!(code, 0, "{wp_show_out}");
    assert_eq!(doc(&wp_show_out).get("found"), Some(&Json::Bool(true)));
    assert_eq!(
        run(true, &["checkpoint", "list", "--period", "FY2026-P03"]).0,
        2
    );
    assert_eq!(run(true, &["recover", "projections", "--dry-run"]).0, 0);
    assert_eq!(run(true, &["recover", "outcomes", "--dry-run"]).0, 0);
    assert_eq!(run(true, &["proof", "signed-checkpoint"]).0, 0);
    // The suffix from the only state to the latest (itself): an explicit
    // consistency proof and no records.
    let state_oid = states[0]
        .get("oid")
        .and_then(Json::as_str)
        .expect("a state oid")
        .to_string();
    assert_eq!(run(true, &["proof", "suffix", "--state", &state_oid]).0, 0);
    assert_eq!(run(true, &["bundle", "produce"]).0, 0);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    assert_eq!(run(true, &["chart", "import", &chart]).0, 0);
    assert_eq!(run(true, &["chart", "list"]).0, 0);
    // fa-kxc4: an account role, then every registered role and its holders.
    assert_eq!(run(true, &["chart", "role", "1000", "suspense"]).0, 0);
    assert_eq!(
        run(true, &["chart", "role", "3000", "retained_earnings"]).0,
        0
    );
    assert_eq!(run(true, &["chart", "roles"]).0, 0);
    // fa-ficc: a dimension value, then the values.
    assert_eq!(
        run(
            true,
            &["dimension", "add", "cost_center", "CC10", "--name", "Ops"]
        )
        .0,
        0
    );
    // Required, then not, so the posts below need no cost center.
    assert_eq!(
        run(true, &["dimension", "require", "cost_center", "6000"]).0,
        0
    );
    assert_eq!(
        run(
            true,
            &["dimension", "require", "cost_center", "6000", "--remove"]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["dimension", "list"]).0, 0);
    // fa-thp: a book unit, then a precision version of it. Nothing below posts
    // XAU, so its cutover constrains no later command.
    assert_eq!(
        run(
            true,
            &["unit", "add", "XAU", "--scale", "6", "--kind", "commodity"]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "unit",
                "version",
                "XAU",
                "--scale",
                "8",
                "--effective-from",
                "2026-06-01"
            ]
        )
        .0,
        0
    );
    // fa-waow: no drafts or scenarios yet; trunk is implicit.
    let (code, out) = run(true, &["branch", "list"]);
    assert_eq!(code, 0, "{out}");
    let branches = doc(&out);
    assert!(arr(&branches, "drafts").is_empty(), "{out}");
    assert!(arr(&branches, "scenarios").is_empty(), "{out}");
    assert_eq!(run(true, &["branch", "show"]).0, 2);
    // fa-waow: one account with its place in the tree.
    let (code, out) = run(true, &["chart", "show", "1000"]);
    assert_eq!(code, 0, "{out}");
    let shown = doc(&out);
    let account = shown.get("account").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&account, "code"), "1000", "{out}");
    assert_eq!(text(&account, "normal_side"), "debit", "{out}");
    assert!(int(&account, "created_at").is_some(), "{out}");
    assert_eq!(run(true, &["chart", "show", "1001"]).0, 3);
    assert_eq!(run(true, &["chart", "show"]).0, 2);
    assert_eq!(
        run(true, &["period", "create", "--fiscal-year", "2026"]).0,
        0
    );
    assert_eq!(run(true, &["period", "list"]).0, 0);
    // fa-waow: the calendar's rule and its periods, created or not.
    let (code, out) = run(true, &["calendar", "show"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(text(&doc(&out), "kind"), "monthly", "{out}");
    let (code, out) = run(true, &["calendar", "periods", "--fiscal-year", "2027"]);
    assert_eq!(code, 0, "{out}");
    let previewed = doc(&out);
    let previewed = arr(&previewed, "periods");
    assert!(!previewed.is_empty(), "{out}");
    assert!(
        previewed
            .iter()
            .all(|p| p.get("created") == Some(&Json::Bool(false))),
        "{out}"
    );
    let (code, out) = run(true, &["calendar", "periods", "--fiscal-year", "2026"]);
    assert_eq!(code, 0, "{out}");
    assert!(
        arr(&doc(&out), "periods")
            .iter()
            .any(|p| text(p, "code") == "FY2026-P03" && p.get("created") == Some(&Json::Bool(true))),
        "{out}"
    );
    assert_eq!(run(true, &["calendar", "periods"]).0, 2);
    assert_eq!(run(true, &["period", "open", "FY2026-P03"]).0, 0);
    let source = write(
        &dir,
        "source.txt",
        "INVOICE (event fixture source document)",
    );
    let (code, out) = run(
        true,
        &[
            "document",
            "add",
            &source,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let ev = field(&out, "oid").unwrap_or_default().to_string();
    let source_commit = text(&doc(&out), "doc_commit").to_owned();
    assert_eq!(source_commit.len(), 64);
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out) = run(true, &["post", "--intent", &rent, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    let vid = field(&out, "vid").unwrap_or_default().to_string();
    assert_eq!(
        run(true, &["post", "--intent", &rent, "--evidence", &ev]).0,
        0
    );
    let bad = write(
        &dir,
        "bad.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"bad","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"9.99 USD"}]}"#,
    );
    assert_eq!(
        run(true, &["post", "--intent", &bad, "--evidence", &ev]).0,
        3
    );
    // Rehearse and commit the complete batch artifact; its ordinary exact
    // retry also emits batch_posted without adding another posting.
    let batch = write(
        &dir,
        "batch.json",
        &format!(
            r#"{{"idempotency_key":"batch","intents":[{{"effective_date":"2026-03-15","idempotency_key":"batch-rent","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"1.00 USD"}},{{"side":"credit","account":"1000","amount":"1.00 USD"}}]}}]}}"#
        ),
    );
    let batch_plan = dir.join("atomic-batch.plan").display().to_string();
    let (code, planned) = run(
        true,
        &[
            "post",
            "--intent",
            &batch,
            "--dry-run",
            "--plan-out",
            &batch_plan,
        ],
    );
    assert_eq!(code, 0, "{planned}");
    assert_eq!(field(&planned, "event"), Some("batch_plan"));
    let (code, committed) = run(true, &["commit", "--plan", &batch_plan]);
    assert_eq!(code, 0, "{committed}");
    assert_eq!(field(&committed, "event"), Some("batch_plan_committed"));
    assert_eq!(run(true, &["post", "--intent", &batch]).0, 0);
    // Drafts (fa-s7x): open, plan by --draft and by `draft plan`, inspect,
    // promote as another principal holding approve, and discard another.
    let draft_intent = |key: &str| {
        format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"{key}","evidence":["{ev}"],"legs":[{{"side":"debit","account":"6000","amount":"2.00 USD"}},{{"side":"credit","account":"1000","amount":"2.00 USD"}}]}}"#
        )
    };
    let d1 = write(&dir, "draft1.json", &draft_intent("draft-rent-1"));
    let d2 = write(&dir, "draft2.json", &draft_intent("draft-rent-2"));
    assert_eq!(run(true, &["draft", "new", "close-03"]).0, 0);
    assert_eq!(
        run(true, &["post", "--intent", &d1, "--draft", "close-03"]).0,
        0
    );
    assert_eq!(
        run(true, &["draft", "plan", "close-03", "--intent", &d2]).0,
        0
    );
    let (code, preview) = run(true, &["draft", "plan", "close-03"]);
    assert_eq!(code, 0, "{preview}");
    assert_eq!(field(&preview, "event"), Some("draft_preview"));
    assert!(preview.contains("\"member_count\":2"), "{preview}");
    assert_eq!(run(true, &["draft", "list"]).0, 0);
    let (code, detail) = run(true, &["draft", "show", "close-03"]);
    assert_eq!(code, 0, "{detail}");
    let detail = doc(&detail);
    assert_eq!(detail.get("evidence_visible"), Some(&Json::Bool(true)));
    let intents = arr(&detail, "intents");
    assert_eq!(intents.len(), 2);
    for intent in intents {
        let citations = arr(intent, "evidence");
        assert_eq!(citations.len(), 1);
        assert_eq!(text(&citations[0], "document_oid"), ev);
        assert_eq!(text(&citations[0], "doc_commit"), source_commit);
        assert_eq!(int(&citations[0], "role"), Some(1));
    }
    assert_eq!(
        run(
            true,
            &[
                "close",
                "dry-run",
                "--period",
                "FY2026-P03",
                "--draft",
                "close-03"
            ],
        )
        .0,
        0,
    );
    let (code, out) = run(
        true,
        &[
            "draft",
            "promote",
            "close-03",
            "--as",
            "controller",
            "--yes",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(run(true, &["draft", "new", "scratch"]).0, 0);
    assert_eq!(
        run(
            true,
            &["draft", "discard", "scratch", "--reason", "superseded"]
        )
        .0,
        0
    );
    let s1 = write(&dir, "scenario1.json", &draft_intent("scenario-rent-1"));
    assert_eq!(run(true, &["scenario", "fork", "what-if"]).0, 0);
    assert_eq!(
        run(true, &["scenario", "run", "what-if", "--intent", &s1]).0,
        0
    );
    assert_eq!(run(true, &["scenario", "list"]).0, 0);
    assert_eq!(run(true, &["scenario", "show", "what-if"]).0, 0);
    assert_eq!(
        run(
            true,
            &["scenario", "diff", "what-if", "--period", "FY2026-P03"]
        )
        .0,
        0
    );
    // Cover the scenario controls with a fresh checkpoint before producing
    // the recipient package. The earlier book checkpoint predates the fork.
    let (code, checkpoint) = run(true, &["checkpoint", "create", "--grant", "witness"]);
    assert_eq!(code, 0, "{checkpoint}");
    let (code, package) = run(
        true,
        &[
            "bundle",
            "produce",
            "--scope",
            "scenario:what-if",
            "--period",
            "FY2026-P03",
            "--state",
            text(&doc(&checkpoint), "oid"),
            "--redaction",
            "privileged-v2",
            "--claim",
            "conditional-arithmetic",
        ],
    );
    assert_eq!(code, 0, "{package}");
    assert_eq!(field(&package, "event"), Some("scenario_package_produced"));
    assert_eq!(text(&doc(&package), "claim"), "conditional_arithmetic");
    assert_eq!(run(true, &["scenario", "discard", "what-if"]).0, 0);
    // Litigation productions (fa-6l9).
    assert_eq!(
        run(
            true,
            &[
                "production",
                "open",
                "events-matter",
                "--bates-prefix",
                "EVT"
            ]
        )
        .0,
        0
    );
    let volume = dir.join("events-volume").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "produce",
                "--matter",
                "events-matter",
                "--document",
                &ev,
                "--out",
                &volume
            ]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["production", "list"]).0, 0);
    assert_eq!(run(true, &["production", "show", "events-matter"]).0, 0);
    assert_eq!(run(true, &["production", "document", &ev]).0, 0);
    // fa-9ccl: an exhibit label on the produced document, in the open matter.
    assert_eq!(
        run(
            true,
            &[
                "exhibit",
                "mark",
                &ev,
                "--label",
                "EVT-1",
                "--matter",
                "events-matter"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["document", "show", &ev]).0, 0);
    // Audit engagements (fa-zgn): open, propose, pass, list and show.
    assert_eq!(
        run(
            true,
            &[
                "engagement",
                "open",
                "events-engagement",
                "--kind",
                "audit",
                "--period",
                "FY2026-P03",
                "--overall",
                "100.00 USD",
                "--performance",
                "75.00 USD",
                "--clearly-trivial",
                "5.00 USD"
            ]
        )
        .0,
        0
    );
    let adjustment = write(
        &dir,
        "adjustment.json",
        r#"{"effective_date":"2026-03-20","description":"Unrecorded rent","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"5.00 USD"}]}"#,
    );
    assert_eq!(
        run(
            true,
            &[
                "adjustment",
                "propose",
                "--engagement",
                "events-engagement",
                "--intent",
                &adjustment
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "adjustment",
                "pass",
                "--engagement",
                "events-engagement",
                "--proposal",
                "1",
                "--reason",
                "ClearlyTrivial"
            ]
        )
        .0,
        0
    );
    // Recorded audit samples (fa-r8zg.54): a draw journaled before its items
    // are shown, then evaluated from its record.
    let secret = write(
        &dir,
        "auditor.secret",
        "4f1c9a27d80e6b35c2a7194e0d5bf86a31e7c0d92b4a58f6e1c3d7092a6b4e18\n",
    );
    let (code, recorded) = run(
        true,
        &[
            "engagement",
            "draw",
            "events-engagement",
            "--account",
            "6000",
            "--method",
            "mus",
            "--seed",
            "7",
            "--secret",
            &secret,
            "--interval",
            "5.00 USD",
            "--confidence",
            "95",
        ],
    );
    assert_eq!(code, 0, "{recorded}");
    let selected: Vec<String> = arr(&doc(&recorded), "selected")
        .iter()
        .map(|row| {
            format!(
                r#"{{"item_id":"{}","audited":"{}"}}"#,
                text(row, "item_id"),
                text(row, "book_value")
            )
        })
        .collect();
    assert!(!selected.is_empty(), "{recorded}");
    let recorded_audit = write(
        &dir,
        "recorded_audited.json",
        &format!(r#"{{"items":[{}]}}"#, selected.join(",")),
    );
    let (code, evaluated) = run(
        true,
        &[
            "sample",
            "evaluate",
            "--engagement",
            "events-engagement",
            "--draw",
            "1",
            "--seed",
            "7",
            "--secret",
            &secret,
            "--audited",
            &recorded_audit,
        ],
    );
    assert_eq!(code, 0, "{evaluated}");
    assert_eq!(run(true, &["engagement", "list"]).0, 0);
    assert_eq!(run(true, &["engagement", "show", "events-engagement"]).0, 0);
    assert_eq!(run(true, &["engagement", "sud", "events-engagement"]).0, 0);
    assert_eq!(
        run(
            true,
            &["engagement", "file", "events-engagement", "--document", &ev]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "engagement",
                "complete",
                "events-engagement",
                "--report-release",
                "2026-04-15",
                "--completion-date",
                "2026-04-30"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "engagement",
                "open",
                "events-next",
                "--kind",
                "audit",
                "--period",
                "FY2026-P04",
                "--overall",
                "100.00 USD",
                "--performance",
                "75.00 USD",
                "--clearly-trivial",
                "5.00 USD"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "engagement",
                "carry-forward",
                "events-next",
                "--from",
                "events-engagement"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["tb", "--period", "FY2026-P03"]).0, 0);
    assert_eq!(
        run(true, &["tb", "--period", "FY2026-P03", "--render", "md"]).0,
        0
    );
    assert_eq!(run(true, &["search", "rent"]).0, 0);
    // fa-qip: the index rebuilt from the journal equals the one searched.
    assert_eq!(run(true, &["verify", "search"]).0, 0);
    // fa-gpd4: a host sweep with nothing due still reports what it swept.
    assert_eq!(run(true, &["sweep", "now"]).0, 0);
    assert_eq!(
        run(true, &["diff", "--from", "HEAD", "--period", "FY2026-P03"]).0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "query",
                "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, COUNT(*) AS legs FOR PERIOD 'FY2026-P03'"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["open-items"]).0, 0);
    assert_eq!(
        run(
            true,
            &[
                "sample",
                "uniform",
                "--account",
                "6000",
                "--seed",
                "7",
                "--size",
                "1"
            ]
        )
        .0,
        0
    );
    // An MUS draw, then its evaluation with every selected item at book.
    let (code, mus) = run(
        true,
        &[
            "sample",
            "mus",
            "--account",
            "6000",
            "--seed",
            "7",
            "--interval",
            "5.00 USD",
        ],
    );
    assert_eq!(code, 0, "{mus}");
    let drawn = doc(&mus);
    let audited: Vec<String> = arr(&drawn, "selected")
        .iter()
        .map(|row| {
            format!(
                r#"{{"item_id":"{}","audited":"{}"}}"#,
                text(row, "item_id"),
                text(row, "book_value")
            )
        })
        .collect();
    let audited = write(
        &dir,
        "audited.json",
        &format!(r#"{{"items":[{}]}}"#, audited.join(",")),
    );
    let drawn_at = field(&mus, "known_at").unwrap_or_default().to_string();
    let (code, evaluated) = run(
        true,
        &[
            "sample",
            "evaluate",
            "--account",
            "6000",
            "--seed",
            "7",
            "--interval",
            "5.00 USD",
            "--as-known-at",
            &drawn_at,
            "--audited",
            &audited,
            "--confidence",
            "95",
        ],
    );
    assert_eq!(code, 0, "{evaluated}");
    assert_eq!(run(true, &["procedure", "list"]).0, 0);
    assert_eq!(run(true, &["procedure", "run", "jet.round_amounts"]).0, 0);
    let scores = write(
        &dir,
        "calibration.json",
        r#"{
        "clean_scores":[0,0,0,1,1,1,1,1,2,2,2,2,2,2,2,2,2,2,3,4],
        "labeled_items":[{"score":0,"anomaly":false},{"score":1,"anomaly":false},
          {"score":2,"anomaly":false},{"score":3,"anomaly":true},{"score":4,"anomaly":true}],
        "candidate_thresholds":[1,2,3,4]}"#,
    );
    let (code, card) = run(
        true,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            &scores,
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
    );
    assert_eq!(code, 0, "{card}");
    assert_eq!(text(&doc(&card), "procedure"), "jet.round_amounts");
    let ebh_scores = write(
        &dir,
        "calibration-ebh.json",
        r#"{
        "clean_scores":[0,0,0,1,1,1,1,1,2,2,2,2,2,2,2,2,2,2,3,4],
        "labeled_items":[{"score":0,"anomaly":false},{"score":1,"anomaly":false},
          {"score":2,"anomaly":false},{"score":3,"anomaly":true},{"score":4,"anomaly":true}],
        "candidate_thresholds":[1,2,3,4],
        "fdr_alpha_bps":1000,
        "ebh_hypotheses":[
          {"procedure":"jet.round_amounts","key":"f1","e_value_scaled":450000},
          {"procedure":"jet.weekend","key":"f2","score":2,"calibrator":"vovk_wang_half"}
        ]}"#,
    );
    let (code, ebh_card) = run(
        true,
        &[
            "procedure",
            "calibrate",
            "jet.round_amounts",
            "--parameter",
            "round_power",
            "--file",
            &ebh_scores,
            "--alpha-bps",
            "1500",
            "--delta-bps",
            "500",
        ],
    );
    assert_eq!(code, 0, "{ebh_card}");
    assert_eq!(
        field(ebh_card.lines().nth(1).unwrap(), "event"),
        Some("findings_ebh_calibrated")
    );
    assert_eq!(run(true, &["jet"]).0, 0);
    let (_, info) = run(true, &["book", "info"]);
    let at = field(&info, "known_at").unwrap();
    let (code, out) = run(true, &["jet", "--period", "FY2026", "--known-at", at]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        field(out.lines().next().unwrap(), "event"),
        Some("audit_scope")
    );
    assert_eq!(run(true, &["benford"]).0, 0);
    // Recorded findings: the Sunday rent is a jet.weekend observation; a
    // second principal reviews it; the canonical workpaper replays.
    let (code, out) = run(true, &["finding", "record", "jet.weekend"]);
    assert_eq!(code, 0, "{out}");
    let recorded = doc(&out);
    let certificate = text(&recorded, "certificate").to_string();
    let selected = format!(
        "F:{}",
        arr(&recorded, "finding_ids")
            .first()
            .and_then(Json::as_str)
            .unwrap_or_default()
    );
    assert_eq!(run(true, &["finding", "runs"]).0, 0);
    assert_eq!(
        run(true, &["finding", "list", "--certificate", &certificate]).0,
        0
    );
    assert_eq!(run(true, &["finding", "show", &selected]).0, 0);
    assert_eq!(
        run(
            true,
            &["engagement", "file", "events-next", "--finding", &selected]
        )
        .0,
        0
    );
    // The run behind the finding is filed by its certificate (plan §11.12).
    let (code, out) = run(
        true,
        &[
            "engagement",
            "file",
            "events-next",
            "--certificate",
            &format!("C:{certificate}"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(
        true,
        &[
            "finding",
            "review",
            &selected,
            "--action",
            "acknowledge",
            "--note",
            "Weekend rent confirmed with the landlord",
            "--as",
            "reviewer",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let workpaper = dir.join("findings.fawp").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "finding",
                "export",
                "--certificate",
                &certificate,
                "--export-format",
                "canonical",
                "--out",
                &workpaper,
            ],
        )
        .0,
        0
    );
    assert_eq!(run(true, &["finding", "replay", &workpaper]).0, 0);
    assert_eq!(run(true, &["entry", "show", &vid]).0, 0);
    assert_eq!(run(true, &["entry", "show", "00"]).0, 0);
    assert_eq!(
        run(
            true,
            &[
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--summary"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &["explain", "balance", "1000", "--period", "FY2026-P03"]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &["registers", "materialize", "--period", "FY2026-P03"]
        )
        .0,
        0
    );
    assert_eq!(
        run(true, &["verify", "registers", "--period", "FY2026-P03"]).0,
        0
    );
    assert_eq!(
        run(true, &["verify", "entities", "--period", "FY2026-P03"]).0,
        0
    );
    assert_eq!(run(true, &["verify", "open-items"]).0, 0);
    assert_eq!(run(true, &["verify", "replay"]).0, 0);
    assert_eq!(run(true, &["verify", "projections"]).0, 0);
    assert_eq!(run(true, &["verify", "retention"]).0, 0);
    assert_eq!(run(true, &["verify", "search"]).0, 0);
    assert_eq!(run(true, &["verify", "availability"]).0, 0);
    let (code, out) = run(true, &["verify", "usage"]);
    assert_eq!(code, 0, "{out}");
    let usage = doc(&out);
    assert_eq!(int(&usage, "charges_checked"), Some(0));
    assert_eq!(int(&usage, "cells_checked"), Some(0));
    assert!(arr(&usage, "drift").is_empty());
    assert_eq!(run(true, &["verify", "schedules"]).0, 0);
    // FY2026 exists and FY2026-P03 was opened by a journaled transition.
    assert_eq!(run(true, &["verify", "periods"]).0, 0);
    // fa-waow: every target above in one call, each with its own event, then
    // one verdict.
    let (code, out) = run(true, &["verify", "book"]);
    assert_eq!(code, 0, "{out}");
    let verdict = doc(&out);
    assert_eq!(verdict.get("green"), Some(&Json::Bool(true)), "{out}");
    let ran: Vec<&str> = arr(&verdict, "targets")
        .iter()
        .map(|t| text(t, "target"))
        .collect();
    assert_eq!(
        ran,
        [
            "projections",
            "periods",
            "approvals",
            "schedules",
            "assets",
            "accumulator",
            "rules",
            "documents",
            "open-items",
            "availability",
            "usage",
            "fx-conversion",
            "retention",
            "entities",
            "registers",
            "functional-registers",
            "search",
            "replay"
        ]
    );
    assert!(
        arr(&verdict, "targets")
            .iter()
            .all(|t| text(t, "verdict") == "pass"),
        "{out}"
    );
    for event in [
        "projections_verified",
        "assets_verified",
        "rules_verified",
        "documents_verified",
        "registers_verified",
        "functional_registers_verified",
        "retention_verified",
        "search_verified",
        "replay_verified",
    ] {
        assert!(
            out.contains(&format!("\"event\":\"{event}\"")),
            "{event}: {out}"
        );
    }
    assert_eq!(
        run(true, &["verify", "book", "--period", "FY2026-P03"]).0,
        2
    );
    let more = write(
        &dir,
        "more.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"more","legs":[{"side":"debit","account":"6000","amount":"1.00 USD"},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    let more_plan = dir.join("more.plan").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "post",
                "--intent",
                &more,
                "--evidence",
                &ev,
                "--dry-run",
                "--plan-out",
                &more_plan,
            ],
        )
        .0,
        0
    );
    assert_eq!(run(true, &["commit", "--plan", &more_plan]).0, 0);
    let (code, stale) = run(true, &["verify", "registers", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "ordinary lag is not corruption: {stale}");
    let stale_data = doc(&stale);
    let checks = arr(&stale_data, "periods");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].get("stale"), Some(&Json::Bool(true)));
    assert_eq!(int(&checks[0], "lag_entries"), Some(1));
    assert!(int(&checks[0], "verified_through").is_some());
    assert_eq!(text(&checks[0], "cache_status"), "verified");
    let envelope = json::parse(&stale).unwrap();
    let actions = arr(&envelope, "next_actions");
    assert_eq!(actions.len(), 1);
    assert_eq!(
        text(&actions[0], "command"),
        "fa registers advance --period FY2026-P03 --json"
    );
    let (code, out) = run(true, &["registers", "advance", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    let (code, current) = run(true, &["verify", "registers", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{current}");
    let current_data = doc(&current);
    let checks = arr(&current_data, "periods");
    assert_eq!(checks[0].get("stale"), Some(&Json::Bool(false)));
    assert_eq!(int(&checks[0], "lag_entries"), Some(0));
    let envelope = json::parse(&current).unwrap();
    assert!(arr(&envelope, "next_actions").is_empty());
    assert_eq!(
        run(true, &["reverse", &vid, "--reason", "WrongAccount"]).0,
        0
    );
    // A correction pair (corrected), an export (journal_exported), the chart
    // and REA controls (account_lifecycle, rea_recorded) and their lists
    // (parties, instruments).
    let rent2 = write(
        &dir,
        "rent2.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"rent-2","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, out) = run(true, &["post", "--intent", &rent2, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    let vid2 = field(&out, "vid").unwrap_or_default().to_string();
    let corrected = write(
        &dir,
        "corrected.json",
        r#"{"legs":[{"side":"debit","account":"6000","amount":"12.00 USD"},{"side":"credit","account":"1000","amount":"12.00 USD"}]}"#,
    );
    assert_eq!(
        run(
            true,
            &[
                "reverse",
                &vid2,
                "--reason",
                "WrongAmount",
                "--replace-with",
                &corrected,
                "--evidence",
                &ev,
            ],
        )
        .0,
        0
    );
    // Rehearse a separate correction and publish its complete pair artifact,
    // covering both additive plan events through the declared robot schema.
    let planned_original = write(
        &dir,
        "planned-correction-original.json",
        r#"{"effective_date":"2026-03-16","idempotency_key":"rent-pair-plan","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    let (code, original) = run(
        true,
        &["post", "--intent", &planned_original, "--evidence", &ev],
    );
    assert_eq!(code, 0, "{original}");
    let (code, before_review) = run(true, &["book", "info"]);
    assert_eq!(code, 0, "{before_review}");
    let (code, reviewed) = run(
        true,
        &[
            "replace",
            field(&original, "vid").unwrap(),
            "--reason",
            "WrongAmount",
            "--intent",
            &corrected,
            "--evidence",
            &ev,
            "--review-only",
        ],
    );
    assert_eq!(code, 0, "{reviewed}");
    assert_eq!(field(&reviewed, "event"), Some("replacement_reviewed"));
    assert_eq!(field(&reviewed, "review_digest").unwrap().len(), 64);
    let (code, after_review) = run(true, &["book", "info"]);
    assert_eq!(code, 0, "{after_review}");
    assert_eq!(after_review, before_review, "reviewing writes nothing");
    let pair_path = dir.join("atomic-correction.plan").display().to_string();
    let (code, planned) = run(
        true,
        &[
            "reverse",
            field(&original, "vid").unwrap(),
            "--reason",
            "WrongAmount",
            "--replace-with",
            &corrected,
            "--evidence",
            &ev,
            "--dry-run",
            "--plan-out",
            &pair_path,
        ],
    );
    assert_eq!(code, 0, "{planned}");
    assert_eq!(field(&planned, "event"), Some("replacement_plan"));
    let (code, committed) = run(true, &["commit", "--plan", &pair_path]);
    assert_eq!(code, 0, "{committed}");
    assert_eq!(
        field(&committed, "event"),
        Some("replacement_plan_committed")
    );
    assert_eq!(
        run(true, &["export", "csv-gl", "--period", "FY2026-P03"]).0,
        0
    );
    let gl = dir.join("events-gl.csv").display().to_string();
    assert_eq!(
        run(
            true,
            &["export", "csv-gl", "--period", "FY2026-P03", "--out", &gl]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["verify", "export", "csv-gl", &gl]).0, 0);
    let office = write(
        &dir,
        "office.json",
        r#"{"code":"6100","name":"Office","type":"Expense","unit":"USD"}"#,
    );
    assert_eq!(
        run(true, &["chart", "open", &office, "--opened", "2026-03-01"]).0,
        0
    );
    let bank = write(
        &dir,
        "bank-party.json",
        r#"{"code":"BANK-1","kind":"Bank","name":"First Bank"}"#,
    );
    assert_eq!(run(true, &["party", "add", &bank]).0, 0);
    assert_eq!(run(true, &["party", "list"]).0, 0);
    let holder = write(
        &dir,
        "holder-party.json",
        r#"{"code":"H-1","kind":"BeneficialOwner","name":"Holder"}"#,
    );
    assert_eq!(run(true, &["party", "add", &holder]).0, 0);
    assert_eq!(
        run(
            true,
            &[
                "party",
                "ownership",
                "H-1",
                "BANK-1",
                "--as-of",
                "2026-03-31"
            ]
        )
        .0,
        0
    );
    let account = write(
        &dir,
        "instrument.json",
        r#"{"code":"BA-1","name":"Operating","kind":"BankAccount","unit":"USD","held_at":"BANK-1","mirrors":"1000"}"#,
    );
    assert_eq!(run(true, &["instrument", "add", &account]).0, 0);
    assert_eq!(run(true, &["instrument", "list"]).0, 0);
    let draft_statement = write(
        &dir,
        "events-bank-draft.xml",
        r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
<BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
<Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
<Ntry><Amt Ccy="USD">1.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>EVENT-DRAFT</AcctSvcrRef></Ntry>
</Stmt></BkToCstmrStmt></Document>"#,
    );
    let (code, out) = run(true, &["draft", "new", "bank-source"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(
        true,
        &[
            "bank",
            "import",
            &draft_statement,
            "--draft",
            "bank-source",
            "--instrument",
            "BA-1",
            "--bank-format",
            "camt053",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("bank_draft_imported"));
    let intake = doc(&out);
    assert_eq!(text(&intake, "name"), "bank-source");
    assert_eq!(text(&intake, "instrument"), "BA-1");
    assert_eq!(int(&intake, "line_count"), Some(1));
    let (code, out) = run(
        true,
        &["draft", "discard", "bank-source", "--reason", "done"],
    );
    assert_eq!(code, 0, "{out}");
    // A book without deposits exports an empty Part 370 package (the
    // contents are tests/cli/part370.rs's).
    assert_eq!(
        run(true, &["export", "part370", "--as-of", "2026-03-31"]).0,
        0
    );
    // A retained statement is matched to an actual cash leg. The exact
    // emitted command is independently confirmed and inventoried afterward.
    assert_eq!(run(true, &["entity", "list"]).0, 0);
    assert_eq!(run(true, &["document", "list"]).0, 0);
    let bank_cash = write(
        &dir,
        "events-bank-cash.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"events-bank-cash","legs":[{"side":"debit","account":"1000","amount":"10.00 USD","memo":"R-1"},{"side":"credit","account":"6000","amount":"10.00 USD"}]}"#,
    );
    let (code, out) = run(true, &["post", "--intent", &bank_cash, "--evidence", &ev]);
    assert_eq!(code, 0, "{out}");
    let statement = write(
        &dir,
        "events-statement.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n\
1,BANK-1,USD,2026-03-31,0.00,10.00,2026-03-05,2026-03-05,CRDT,10.00,Payer,R-1\n",
    );
    let (code, out) = run(
        true,
        &[
            "bank",
            "import",
            &statement,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let manifest = field(&out, "manifest_oid").unwrap_or_default().to_string();
    let (code, out) = run(true, &["draft", "new", "events-reconciliation"]);
    assert_eq!(code, 0, "{out}");
    let pending = write(&dir, "pending-rent.json", &draft_intent("pending-rent"));
    let (code, out) = run(
        true,
        &[
            "post",
            "--intent",
            &pending,
            "--draft",
            "events-reconciliation",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(
        true,
        &[
            "bank",
            "match",
            "--import",
            &manifest,
            "--draft",
            "events-reconciliation",
            "--grant",
            "privileged",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let rehearsal = doc(&out);
    assert_eq!(arr(&rehearsal, "draft_entries").len(), 1, "{out}");
    assert_eq!(arr(&rehearsal, "proposals").len(), 1, "{out}");
    let (code, out) = run(
        true,
        &[
            "bank",
            "match",
            "--import",
            &manifest,
            "--grant",
            "privileged",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let bank_matches = doc(&out);
    let [bank_proposal] = arr(&bank_matches, "proposals") else {
        panic!("one retained bank line: {out}");
    };
    assert_eq!(int(bank_proposal, "eligible_candidate_count"), Some(1));
    assert_eq!(bank_proposal.get("ambiguous"), Some(&Json::Bool(false)));
    let mut confirmation_args: Vec<_> = text(bank_proposal, "confirmation_command")
        .strip_prefix("fa ")
        .expect("the actual proposal supplies its confirmation command")
        .split_ascii_whitespace()
        .filter(|argument| *argument != "--json")
        .collect();
    confirmation_args.extend(["--as", "event-bank-reviewer"]);
    let (code, out) = run(true, &confirmation_args);
    assert_eq!(code, 0, "{out}");
    let confirmed = doc(&out);
    assert_eq!(confirmed.get("entry_ref"), bank_proposal.get("entry_ref"));
    assert_eq!(
        text(&confirmed, "proposal_digest"),
        text(bank_proposal, "proposal_digest")
    );
    assert_eq!(
        text(&confirmed, "confirmed_by"),
        format!("{:032x}", fa_model::principal_vid("event-bank-reviewer").0)
    );
    let (code, out) = run(
        true,
        &[
            "bank",
            "status",
            "--import",
            &manifest,
            "--grant",
            "privileged",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let confirmation_status = doc(&out);
    assert_eq!(int(&confirmation_status, "confirmed_lines"), Some(1));
    assert_eq!(int(&confirmation_status, "remaining_lines"), Some(0));
    assert_eq!(
        confirmation_status.get("reconciled_through"),
        Some(&Json::Null)
    );
    let (code, out) = run(true, &["bank", "history", "--import", &manifest]);
    assert_eq!(code, 0, "{out}");
    let history = doc(&out);
    assert_eq!(int(&history, "confirmation_count"), Some(1));
    assert_eq!(int(&history, "active_count"), Some(1));
    let (code, out) = run(
        true,
        &[
            "bank",
            "unmatch",
            "--match",
            text(&confirmed, "match_vid"),
            "--digest",
            text(&confirmed, "match_digest"),
            "--reason",
            "the receipt belongs to another line",
            "--yes",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        text(
            doc(&out)
                .get("target")
                .expect("exact released confirmation"),
            "vid"
        ),
        text(&confirmed, "match_vid")
    );
    let (code, out) = run(true, &["bank", "history", "--import", &manifest]);
    assert_eq!(code, 0, "{out}");
    let history = doc(&out);
    assert_eq!(int(&history, "confirmation_count"), Some(1));
    assert_eq!(int(&history, "unmatch_count"), Some(1));
    assert_eq!(int(&history, "active_count"), Some(0));
    // The released line is matched again, this time by a person's selection.
    let cash_leg = format!(
        "{}:{}",
        text(
            confirmed.get("entry_ref").expect("the exact match's entry"),
            "vid"
        ),
        int(&confirmed, "leg_ordinal").expect("the exact match's leg")
    );
    let (code, out) = run(
        true,
        &[
            "bank",
            "propose",
            "--import",
            &manifest,
            "--line",
            "1",
            "--entry",
            &cash_leg,
            "--reason",
            "the payer confirmed this receipt",
            "--grant",
            "privileged",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("bank_proposal_recorded"));
    let selected = doc(&out);
    let selected = text(selected.get("proposal").expect("the proposal"), "proposal").to_string();
    let (code, out) = run(
        true,
        &[
            "bank",
            "confirm",
            "--proposal",
            &selected,
            "--grant",
            "privileged",
            "--as",
            "event-bank-reviewer",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("bank_proposal_confirmed"));
    let setting = ["bank", "self-confirmation"];
    let mut allow = setting.to_vec();
    allow.extend(["--allow", "true", "--reason", "one person keeps this book"]);
    for (words, event) in [
        (&allow[..], "bank_self_confirmation_recorded"),
        (&setting[..], "bank_self_confirmations"),
    ] {
        let (code, out) = run(true, words);
        assert_eq!(code, 0, "{out}");
        assert_eq!(field(&out, "event"), Some(event));
    }
    let certificate = dir.join("events.cert").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "tb",
                "--period",
                "FY2026-P03",
                "--certificate-out",
                &certificate
            ]
        )
        .0,
        0
    );
    assert_eq!(run(true, &["replay", &certificate]).0, 0);
    // --output writes the replayed bytes and emits the `report_replayed` receipt.
    let replayed = dir.join("replayed.report").display().to_string();
    assert_eq!(
        run(true, &["replay", &certificate, "--output", &replayed]).0,
        0
    );
    assert_eq!(run(true, &["certificate", "status", &certificate]).0, 0);
    assert_eq!(
        run(true, &["statement", "balance-sheet", "--for", "FY2026-P03"]).0,
        0
    );
    // A statement issuance (fa-wrrw): planned, approved in another hand,
    // committed from the exact plan, then listed. Record the original
    // reporting basis before the case workflows and their Post frontier.
    let (code, out) = run(
        true,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let issued = field(&out, "oid").unwrap_or_default().to_string();
    let (code, out) = run(
        true,
        &[
            "statement",
            "issue",
            "--certificate",
            &issued,
            "--issued-to",
            "auditor",
            "--dry-run",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let issue_plan = write(&dir, "issue.plan", field(&out, "bytes").unwrap_or_default());
    let issue_digest = field(&out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (code, out) = run(
        true,
        &[
            "approve",
            "--proposal",
            &issue_digest,
            "--prepare-signature",
            "--as",
            "key-holder",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(
        true,
        &[
            "approve",
            "--proposal",
            &issue_digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let issue_approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    let (code, out) = run(
        true,
        &[
            "statement",
            "issue",
            "--plan",
            &issue_plan,
            "--approval",
            &issue_approval,
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(run(true, &["statement", "issuances"]).0, 0);
    let (code, request) = run(
        true,
        &[
            "principal",
            "key",
            "retire",
            "--prepare-retirement",
            "--as",
            "key-holder",
        ],
    );
    assert_eq!(code, 0, "{request}");
    let (code, receipt) = run(
        true,
        &[
            "principal",
            "key",
            "retire",
            "--sign-key",
            &principal_key,
            "--as",
            "key-holder",
        ],
    );
    assert_eq!(code, 0, "{receipt}");
    assert_eq!(
        text(&doc(&receipt), "key_id"),
        text(&doc(&request), "key_id")
    );
    // Principal metadata registration & inspection (fa-651f).
    let (code, reg_out) = run(
        true,
        &[
            "principal",
            "register",
            "--name",
            "contract-agent",
            "--kind",
            "agent",
            "--program",
            "fa-bot",
            "--model-family",
            "claude-4",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    assert_eq!(code, 0, "{reg_out}");
    let (code, show_out) = run(true, &["principal", "show", "--name", "contract-agent"]);
    assert_eq!(code, 0, "{show_out}");
    // A restatement case (fa-75j4): opened, determined, read.
    assert_eq!(
        run(
            true,
            &[
                "case",
                "open",
                "--kind",
                "Restatement",
                "--periods",
                "FY2026-P03"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "case",
                "determine",
                "1",
                "--on",
                "2026-04-02",
                "--authority",
                &ev
            ]
        )
        .0,
        0
    );
    // Rehearsed on a scenario whose diff certificate covers the period.
    assert_eq!(
        run(true, &["scenario", "fork", "restated", "--as", "analyst"]).0,
        0
    );
    let restated = write(&dir, "restated.json", &draft_intent("restated-rent"));
    assert_eq!(
        run(
            true,
            &[
                "scenario", "run", "restated", "--intent", &restated, "--as", "analyst"
            ]
        )
        .0,
        0
    );
    let rehearsal = dir.join("rehearsal.cert").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "scenario",
                "diff",
                "restated",
                "--period",
                "FY2026-P03",
                "--certificate-out",
                &rehearsal
            ]
        )
        .0,
        0
    );
    let (code, out) = run(
        true,
        &["case", "rehearse", "1", "--certificate", &rehearsal],
    );
    assert_eq!(code, 0, "{out}");
    let rehearsed = doc(&out);
    let case = rehearsed.get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Rehearsed", "{out}");
    let attached = case.get("rehearsal").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&attached, "scenario"), "restated", "{out}");
    assert_eq!(arr(&attached, "intents").len(), 1, "{out}");
    // Approved under dual control (fa-75j4 slice 3): the analyst planned
    // the case's entry, so the analyst's approval is refused.
    let (code, out) = run(true, &["case", "approve", "1", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    let manifest = doc(&out);
    assert_eq!(arr(&manifest, "entries").len(), 1, "{out}");
    let digest = text(&manifest, "digest").to_string();
    let mut approval = |who: &str| {
        let (code, out) = run(
            true,
            &[
                "approve",
                "--proposal",
                &digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
            ],
        );
        assert_eq!(code, 0, "{out}");
        text(&doc(&out), "approval_vid").to_string()
    };
    let by_analyst = approval("analyst");
    let by_controller = approval("controller");
    let by_auditor = approval("auditor");
    let (code, out) = run(
        true,
        &[
            "case",
            "approve",
            "1",
            "--approval",
            &by_analyst,
            "--approval",
            &by_controller,
        ],
    );
    assert_eq!(code, 7, "{out}");
    assert!(out.contains("prepared an entry in this case"), "{out}");
    let (code, out) = run(
        true,
        &[
            "case",
            "approve",
            "1",
            "--approval",
            &by_controller,
            "--approval",
            &by_auditor,
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approved = doc(&out);
    let case = approved.get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Approved", "{out}");
    assert_eq!(run(true, &["case", "approve", "1"]).0, 2);
    assert_eq!(run(true, &["case", "show", "1"]).0, 0);
    assert_eq!(run(true, &["case", "list"]).0, 0);
    // A PriorPeriodAdjustment case posts its approved entry (fa-75j4 slice
    // 4a): correct March through retained earnings in the current April
    // period. The analyst explicitly marks the affected prior period on
    // the scenario template; two Humans who planned nothing approve it,
    // and one batch publishes the adjustment and its Post record, once.
    assert_eq!(run(true, &["period", "open", "FY2026-P04"]).0, 0);
    let (code, out) = run(
        true,
        &[
            "case",
            "open",
            "--kind",
            "PriorPeriodAdjustment",
            "--periods",
            "FY2026-P03",
            "--determined-on",
            "2026-04-02",
            "--authority",
            &ev,
        ],
    );
    assert_eq!(code, 0, "{out}");
    let opened = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(int(&opened, "case"), Some(2), "{out}");
    assert_eq!(text(&opened, "state"), "Determined", "{out}");
    assert_eq!(
        run(true, &["scenario", "fork", "adjusted", "--as", "analyst"]).0,
        0
    );
    let adjusted = write(
        &dir,
        "adjusted.json",
        &format!(
            r#"{{"effective_date":"2026-04-02","idempotency_key":"adjusted-rent","relates_to":"FY2026-P03","evidence":["{ev}"],"legs":[{{"side":"debit","account":"3000","amount":"2.00 USD"}},{{"side":"credit","account":"1000","amount":"2.00 USD"}}]}}"#
        ),
    );
    let (code, out) = run(
        true,
        &[
            "scenario", "run", "adjusted", "--intent", &adjusted, "--as", "analyst",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let adjusting = dir.join("adjusting.cert").display().to_string();
    assert_eq!(
        run(
            true,
            &[
                "scenario",
                "diff",
                "adjusted",
                "--period",
                "FY2026-P03",
                "--period",
                "FY2026-P04",
                "--certificate-out",
                &adjusting
            ]
        )
        .0,
        0
    );
    let (code, out) = run(
        true,
        &["case", "rehearse", "2", "--certificate", &adjusting],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(true, &["case", "approve", "2", "--dry-run"]);
    assert_eq!(code, 0, "{out}");
    let adjustment_digest = text(&doc(&out), "digest").to_string();
    let mut approve_adjustment = |who: &str| {
        let (code, out) = run(
            true,
            &[
                "approve",
                "--proposal",
                &adjustment_digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&book, who),
            ],
        );
        assert_eq!(code, 0, "{out}");
        text(&doc(&out), "approval_vid").to_string()
    };
    let by_controller = approve_adjustment("controller");
    let by_auditor = approve_adjustment("auditor");
    let (code, out) = run(
        true,
        &[
            "case",
            "approve",
            "2",
            "--approval",
            &by_controller,
            "--approval",
            &by_auditor,
        ],
    );
    assert_eq!(code, 0, "{out}");
    // An approver may not post what they approved: the entry's own
    // PriorPeriodAdjustment row excludes its preparer.
    let (code, out) = run(true, &["case", "post", "2", "--as", "controller"]);
    assert_eq!(code, 7, "{out}");
    let (code, out) = run(true, &["case", "post", "2"]);
    assert_eq!(code, 0, "{out}");
    let posted = doc(&out);
    assert_eq!(posted.get("already_recorded"), Some(&Json::Bool(false)));
    let case = posted.get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Posted", "{out}");
    let entries = arr(&case, "posted");
    assert_eq!(entries.len(), 1, "{out}");
    let entry = text(&entries[0], "entry").to_string();
    let (code, out) = run(true, &["explain", "entry", &entry]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("PriorPeriodAdjustment"), "{out}");
    let (code, out) = run(true, &["case", "post", "2"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(true)));
    let (code, out) = run(true, &["case", "diff", "2", "--statements", "--certify"]);
    assert_eq!(code, 0, "{out}");
    let statement_bases: Vec<_> = out
        .lines()
        .filter(|line| field(line, "event") == Some("case_statement_basis"))
        .map(doc)
        .collect();
    assert_eq!(statement_bases.len(), 5, "{out}");
    let disclosure_comparisons: Vec<String> = out
        .lines()
        .filter(|line| field(line, "event") == Some("statement_diff"))
        .map(|line| field(line, "certificate").unwrap().to_string())
        .collect();
    assert_eq!(disclosure_comparisons.len(), 5, "{out}");
    assert!(
        statement_bases[..3].iter().all(|basis| {
            text(basis, "basis") == "first-issuance"
                && text(basis, "basis_period") == "FY2026-P03"
                && int(basis, "issuance_ordinal") == Some(1)
        }),
        "{out}"
    );
    let ppa_posted_at = int(&posted, "recorded_at").unwrap();
    assert!(
        statement_bases[3..].iter().all(|basis| {
            text(basis, "basis") == "before-post-impact"
                && text(basis, "period") == "FY2026-P04"
                && text(basis, "basis_period") == "FY2026-P04"
                && int(basis, "before_known_at") == ppa_posted_at.checked_sub(1)
                && int(basis, "after_known_at") == Some(ppa_posted_at)
                && basis.get("issuance_ordinal") == Some(&Json::Null)
        }),
        "the current correction has its own explicitly labelled Post bridge: {out}"
    );
    let comparisons: Vec<_> = out
        .lines()
        .filter(|line| field(line, "event") == Some("statement_diff"))
        .map(doc)
        .collect();
    assert!(
        comparisons[..3]
            .iter()
            .all(|comparison| { comparison.get("amounts_changed") == Some(&Json::Bool(false)) }),
        "the historical source period correctly has no posted change: {out}"
    );
    let impact = &comparisons[3];
    assert_eq!(text(impact, "name"), "balance-sheet");
    for code in ["assets", "equity", "total_equity"] {
        let lines = arr(impact, "lines");
        let line = lines
            .iter()
            .find(|line| text(line, "code") == code)
            .unwrap();
        assert_eq!(
            arr(line, "delta"),
            vec![Json::Str("-2.00 USD".into())],
            "{out}"
        );
    }
    assert_eq!(text(&comparisons[4], "name"), "income-statement");
    assert_eq!(
        comparisons[4].get("amounts_changed"),
        Some(&Json::Bool(false)),
        "a prior-period adjustment never becomes current income: {out}"
    );
    // Current-period equity separates the correction from current income
    // and retains the exact case/period citation in certified replay.
    let equity_args = [
        "statement",
        "equity-roll-forward",
        "--from",
        "2026-04-01",
        "--to",
        "2026-04-30",
        "--unit",
        "USD",
        "--label",
        "ppa-current-period",
    ];
    let (code, out) = run(true, &equity_args);
    assert_eq!(code, 0, "{out}");
    let equity = doc(&out);
    let unit = &arr(&equity, "units")[0];
    assert_eq!(text(unit, "prior_period_adjustments"), "-2.00 USD", "{out}");
    assert_eq!(text(unit, "net_income"), "0.00 USD", "{out}");
    assert_eq!(text(unit, "other_equity_movements"), "0.00 USD", "{out}");
    assert_eq!(text(unit, "tie_out_residual"), "0.00 USD", "{out}");
    assert_eq!(
        text(unit, "closing_total_equity"),
        text(unit, "opening_equity_as_adjusted"),
        "{out}"
    );
    let movements = arr(&equity, "movements");
    assert_eq!(movements.len(), 1, "{out}");
    assert_eq!(
        text(&movements[0], "kind"),
        "prior_period_adjustment",
        "{out}"
    );
    assert_eq!(int(&movements[0], "case"), Some(2), "{out}");
    assert_eq!(text(&movements[0], "relates_to"), "FY2026-P03", "{out}");
    assert_eq!(text(&movements[0], "effective_date"), "2026-04-02", "{out}");
    assert_eq!(text(&movements[0], "account"), "3000", "{out}");
    assert_eq!(text(&movements[0], "amount"), "2.00 USD", "{out}");
    let known_at = int(&equity, "known_at").expect("the independently observed prefix");
    let expectation = format!(
        r#"{{"kind":"equity-roll-forward","units":["USD"],"label":"ppa-current-period","from":"2026-04-01","through":"2026-04-30","known_at":{known_at},"issuance_accounts":[],"distribution_accounts":[]}}"#
    );
    let equity_certificate = dir.join("ppa-equity.cert").display().to_string();
    let known_at = known_at.to_string();
    let mut certify = equity_args.to_vec();
    certify.extend([
        "--as-known-at",
        &known_at,
        "--certificate-out",
        &equity_certificate,
    ]);
    let (code, out) = run(true, &certify);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        text(&doc(&out), "output_format"),
        "fa:equity-roll-forward-report:v2",
        "{out}"
    );
    let equity_output_digest = text(&doc(&out), "output_digest").to_string();
    let (code, out) = run(
        true,
        &["replay", &equity_certificate, "--expect", &expectation],
    );
    assert_eq!(code, 0, "{out}");
    let replayed_equity = out
        .lines()
        .find(|line| field(line, "event") == Some("equity_roll_forward"))
        .expect("replay renders the certified equity statement before its receipt");
    assert_eq!(
        doc(replayed_equity),
        equity,
        "the retained certificate replays every amount and citation"
    );
    assert_eq!(text(&doc(&out), "output_digest"), equity_output_digest);
    let comparison_expectation = format!(
        r#"{{"kind":"equity-roll-forward-diff","units":["USD"],"label":"ppa-current-period","from":"2026-04-01","through":"2026-04-30","known_at":{known_at},"after_known_at":{known_at},"issuance_accounts":[],"distribution_accounts":[]}}"#
    );
    let (code, out) = run(
        true,
        &[
            "statement",
            "diff",
            "--before-certificate",
            &equity_certificate,
            "--after-certificate",
            &equity_certificate,
            "--expect",
            &comparison_expectation,
        ],
    );
    assert_eq!(code, 0, "{out}");
    let comparison = doc(&out);
    assert_eq!(field(&out, "event"), Some("equity_roll_forward_diff"));
    assert_eq!(
        text(&comparison, "before_certificate"),
        text(&comparison, "after_certificate"),
        "equal frontiers retain the identical original certificate: {out}"
    );
    assert_eq!(
        arr(&comparison, "before_movements"),
        arr(&comparison, "after_movements"),
        "{out}"
    );
    let comparison_units = arr(&comparison, "units");
    assert_eq!(comparison_units.len(), 1, "{out}");
    for unit in comparison_units {
        assert_eq!(text(unit, "unit"), "USD", "{out}");
        let lines = arr(unit, "lines");
        assert_eq!(lines.len(), 15, "{out}");
        for line in lines {
            assert_eq!(text(line, "before"), text(line, "after"), "{out}");
            assert_eq!(text(line, "delta"), "0.00 USD", "{out}");
        }
    }
    // The case-specific equity bridge independently selects the actual April
    // correction at Post-1/Post, even though certificate retention has already
    // advanced HEAD. March is the period corrected, not the posting window.
    let ppa_equity_args = [
        "case",
        "diff",
        "2",
        "--equity",
        "--period",
        "FY2026-P04",
        "--unit",
        "USD",
        "--label",
        "ppa-case-equity",
    ];
    let plain_request_path = dir
        .join("ppa-case-equity-plain.request")
        .display()
        .to_string();
    let mut plain_args = ppa_equity_args.to_vec();
    plain_args.extend(["--request-out", &plain_request_path]);
    let (code, before_equity_read) = run(true, &["book", "info"]);
    assert_eq!(code, 0, "{before_equity_read}");
    let (code, plain_out) = run(true, &plain_args);
    assert_eq!(code, 0, "{plain_out}");
    assert_eq!(field(&plain_out, "event"), Some("case_equity_diff"));
    let plain_equity = doc(&plain_out);
    assert_eq!(
        json::parse(plain_out.trim()).unwrap().get("certificate"),
        Some(&Json::Null),
        "plain equity comparison does not retain a certificate: {plain_out}"
    );
    let (code, after_equity_read) = run(true, &["book", "info"]);
    assert_eq!(code, 0, "{after_equity_read}");
    assert_eq!(
        before_equity_read, after_equity_read,
        "plain case equity writes no book state"
    );
    let assert_case_equity = |bridge: &Json| {
        assert_eq!(int(bridge, "case"), Some(2));
        assert_eq!(text(bridge, "period"), "FY2026-P04");
        assert_eq!(text(bridge, "basis"), "before-post-impact");
        assert_eq!(int(bridge, "before_known_at"), ppa_posted_at.checked_sub(1));
        assert_eq!(int(bridge, "after_known_at"), Some(ppa_posted_at));
        let units = arr(bridge, "units");
        assert_eq!(units.len(), 1);
        assert_eq!(text(&units[0], "unit"), "USD");
        let lines = arr(&units[0], "lines");
        let expected = [
            ("opening_contributed_equity", "0.00 USD"),
            ("opening_unclosed_earnings", "0.00 USD"),
            ("opening_total_equity", "0.00 USD"),
            ("prior_period_adjustments", "-2.00 USD"),
            ("opening_equity_as_adjusted", "-2.00 USD"),
            ("net_income", "0.00 USD"),
            ("issuances", "0.00 USD"),
            ("distributions", "0.00 USD"),
            ("other_equity_movements", "0.00 USD"),
            ("closing_transfers_net", "0.00 USD"),
            ("net_equity_change", "-2.00 USD"),
            ("closing_contributed_equity", "-2.00 USD"),
            ("closing_unclosed_earnings", "0.00 USD"),
            ("closing_total_equity", "-2.00 USD"),
            ("equity_tie_out_residual", "0.00 USD"),
        ];
        assert_eq!(lines.len(), expected.len());
        for (line, (code, delta)) in lines.iter().zip(expected) {
            assert_eq!(text(line, "code"), code);
            assert_eq!(text(line, "delta"), delta, "{code}: {bridge:?}");
            let field = if code == "equity_tie_out_residual" {
                "tie_out_residual"
            } else {
                code
            };
            assert_eq!(
                text(line, "after"),
                text(&arr(&equity, "units")[0], field),
                "{code}"
            );
            if delta == "0.00 USD" {
                assert_eq!(text(line, "before"), text(line, "after"), "{code}");
            }
        }
        assert!(arr(bridge, "before_movements").is_empty());
        let movements = arr(bridge, "after_movements");
        assert_eq!(movements.len(), 1);
        assert_eq!(int(&movements[0], "case"), Some(2));
        assert_eq!(text(&movements[0], "kind"), "prior_period_adjustment");
        assert_eq!(text(&movements[0], "relates_to"), "FY2026-P03");
        assert_eq!(text(&movements[0], "effective_date"), "2026-04-02");
        assert_eq!(text(&movements[0], "account"), "3000");
        assert_eq!(text(&movements[0], "amount"), "2.00 USD");
    };
    assert_case_equity(&plain_equity);
    assert_eq!(text(&plain_equity, "request_file"), plain_request_path);
    let equity_request_bytes = std::fs::read(&plain_request_path)?;
    let request_hex: String = equity_request_bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(text(&plain_equity, "verification_request_hex"), request_hex);
    let equity_request = fa::EquityRollForwardDiffRequest::decode(&equity_request_bytes).unwrap();
    let offline_request =
        fa_verify::report::EquityRollForwardDiffRequest::decode(&equity_request_bytes).unwrap();
    assert_eq!(i128::from(offline_request.before), ppa_posted_at - 1);
    assert_eq!(i128::from(offline_request.after), ppa_posted_at);
    assert_eq!(offline_request.label, "ppa-case-equity");
    assert_eq!(
        offline_request.effective_from,
        fa_time::DateDay::parse("2026-04-01").unwrap().0
    );
    assert_eq!(
        offline_request.effective_through,
        fa_time::DateDay::parse("2026-04-30").unwrap().0
    );
    assert_eq!(offline_request.units, equity_request.before.units);
    assert!(offline_request.issuance_accounts.is_empty());
    assert!(offline_request.distribution_accounts.is_empty());

    let wrong_period_args = [
        "case",
        "diff",
        "2",
        "--equity",
        "--period",
        "FY2026-P03",
        "--unit",
        "USD",
        "--label",
        "ppa-case-equity",
    ];
    let (code, out) = run(true, &wrong_period_args);
    assert_eq!(
        code, 3,
        "the source period is not the actual PPA posting period: {out}"
    );
    assert!(out.contains("FA-REF-203"), "{out}");
    for extra in [vec!["--as-known-at", "HEAD"], vec!["--statements"]] {
        let mut invalid = ppa_equity_args.to_vec();
        invalid.extend(extra);
        let (code, out) = run(true, &invalid);
        assert_eq!(
            code, 2,
            "a case equity bridge has one fixed purpose and frontier: {invalid:?}: {out}"
        );
    }
    let equity_request_path = dir.join("ppa-case-equity.request").display().to_string();
    let mut case_equity_certify = ppa_equity_args.to_vec();
    case_equity_certify.extend(["--certify", "--request-out", &equity_request_path]);
    let (code, certified_out) = run(true, &case_equity_certify);
    assert_eq!(code, 0, "{certified_out}");
    let certified_equity_line = certified_out
        .lines()
        .find(|line| field(line, "event") == Some("case_equity_diff"))
        .expect("certified case comparison renders its actual equity bridge");
    let certified_equity = doc(certified_equity_line);
    assert_case_equity(&certified_equity);
    assert_eq!(
        text(&certified_equity, "verification_request_hex"),
        request_hex
    );
    assert_eq!(std::fs::read(&equity_request_path)?, equity_request_bytes);
    let ppa_equity_certificate = field(certified_equity_line, "certificate")
        .unwrap()
        .to_string();
    assert_eq!(ppa_equity_certificate.len(), 64, "{certified_out}");
    assert_eq!(
        text(&doc(&certified_out), "output_format"),
        "fa:equity-roll-forward-diff:v1"
    );
    let ppa_equity_expectation = format!(
        r#"{{"kind":"equity-roll-forward-diff","units":["USD"],"label":"ppa-case-equity","from":"2026-04-01","through":"2026-04-30","known_at":{},"after_known_at":{ppa_posted_at},"issuance_accounts":[],"distribution_accounts":[]}}"#,
        ppa_posted_at - 1,
    );
    let (code, out) = run(
        true,
        &[
            "replay",
            &ppa_equity_certificate,
            "--expect",
            &ppa_equity_expectation,
        ],
    );
    assert_eq!(code, 0, "{out}");
    let replayed_comparison = out
        .lines()
        .find(|line| field(line, "event") == Some("equity_roll_forward_diff"))
        .map(doc)
        .expect("retained equity comparison renders its original report");
    assert_eq!(
        arr(&replayed_comparison, "units"),
        arr(&certified_equity, "units")
    );
    assert_eq!(
        arr(&replayed_comparison, "after_movements"),
        arr(&certified_equity, "after_movements")
    );
    // Disclosed in a Disclosure document once another principal reviewed
    // it (fa-75j4 slice 5), then closed.
    let note = write(
        &dir,
        "disclosure.txt",
        "Note 2: correction of an error in the prior period",
    );
    let (code, out) = run(
        true,
        &[
            "document",
            "add",
            &note,
            "--kind",
            "Disclosure",
            "--grade",
            "HumanUpload",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let note_oid = field(&out, "oid").unwrap_or_default().to_string();
    let mut disclose_args = vec!["case", "disclose", "2", "--document", &note_oid];
    for digest in &disclosure_comparisons {
        disclose_args.extend(["--certificate", digest]);
    }
    let (code, out) = run(true, &disclose_args);
    assert_eq!(code, 3, "an unreviewed disclosure is refused: {out}");
    assert!(out.contains("FA-REF-179"), "{out}");
    assert_eq!(
        run(true, &["attest", "review", &note_oid, "--as", "reviewer"]).0,
        0
    );
    let mut missing_current = vec!["case", "disclose", "2", "--document", &note_oid];
    for digest in &disclosure_comparisons[..3] {
        missing_current.extend(["--certificate", digest]);
    }
    let (code, out) = run(true, &missing_current);
    assert_eq!(
        code, 3,
        "historical zero comparisons cannot omit the current correction: {out}"
    );
    assert!(out.contains("FA-REF-203"), "{out}");
    let (code, unchanged) = run(true, &["case", "show", "2"]);
    assert_eq!(code, 0, "{unchanged}");
    let unchanged_case = doc(&unchanged).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&unchanged_case, "state"), "Posted", "{unchanged}");
    // Supplemental equity has its own independent, canonical question. It
    // never substitutes for the complete required statement comparison set.
    for extra in [
        vec!["--equity-certificate", ppa_equity_certificate.as_str()],
        vec!["--equity-request", equity_request_path.as_str()],
    ] {
        let mut incomplete = disclose_args.clone();
        incomplete.extend(extra);
        let (code, out) = run(true, &incomplete);
        assert_eq!(
            code, 2,
            "each equity certificate needs its paired request: {out}"
        );
    }
    let mut equity_only = vec!["case", "disclose", "2", "--document", &note_oid];
    equity_only.extend([
        "--equity-certificate",
        &ppa_equity_certificate,
        "--equity-request",
        &equity_request_path,
    ]);
    let (code, out) = run(true, &equity_only);
    assert_eq!(
        code, 3,
        "equity does not replace mandatory statements: {out}"
    );
    assert!(out.contains("FA-REF-203"), "{out}");
    let mut incomplete_with_equity = missing_current.clone();
    incomplete_with_equity.extend([
        "--equity-certificate",
        &ppa_equity_certificate,
        "--equity-request",
        &equity_request_path,
    ]);
    let (code, out) = run(true, &incomplete_with_equity);
    assert_eq!(
        code, 3,
        "even valid equity cannot omit current statement comparisons: {out}"
    );
    assert!(out.contains("FA-REF-203"), "{out}");
    for wrong in ["frontier", "period", "label"] {
        let mut request = equity_request.clone();
        match wrong {
            "frontier" => {
                let at = request.before.known_at.as_mut().unwrap();
                at.0 = at.0.checked_sub(1).unwrap();
            }
            "period" => {
                request.before.effective_from = fa_time::DateDay::parse("2026-03-01").unwrap();
                request.before.effective_through = fa_time::DateDay::parse("2026-03-31").unwrap();
            }
            "label" => request.before.label = "another-equity-question".into(),
            _ => unreachable!(),
        }
        let request_path = dir
            .join(format!("ppa-equity-wrong-{wrong}.request"))
            .display()
            .to_string();
        std::fs::write(&request_path, request.canonical_bytes().unwrap())?;
        let mut invalid = disclose_args.clone();
        invalid.extend([
            "--equity-certificate",
            &ppa_equity_certificate,
            "--equity-request",
            &request_path,
        ]);
        let (code, out) = run(true, &invalid);
        assert_eq!(
            code, 3,
            "a validly encoded but different {wrong} question must refuse: {out}"
        );
        assert!(out.contains("FA-REF-203"), "{out}");
    }
    let (code, unchanged) = run(true, &["case", "show", "2"]);
    assert_eq!(code, 0, "{unchanged}");
    let unchanged_case = doc(&unchanged).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(
        text(&unchanged_case, "state"),
        "Posted",
        "all refused attachments leave the case posted: {unchanged}"
    );
    disclose_args.extend([
        "--equity-certificate",
        &ppa_equity_certificate,
        "--equity-request",
        &equity_request_path,
    ]);
    let (code, out) = run(true, &disclose_args);
    assert_eq!(code, 0, "{out}");
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Disclosed", "{out}");
    assert_eq!(doc(&out).get("already_recorded"), Some(&Json::Bool(false)));
    let disclosed_at = int(&doc(&out), "recorded_at").unwrap();
    let disclosure = case.get("disclosure").cloned().unwrap_or(Json::Null);
    assert_eq!(arr(&disclosure, "comparisons").len(), 6);
    let attached: BTreeSet<_> = arr(&disclosure, "comparisons")
        .iter()
        .map(|digest| digest.as_str().unwrap().to_string())
        .collect();
    let mut expected: BTreeSet<_> = disclosure_comparisons.iter().cloned().collect();
    expected.insert(ppa_equity_certificate.clone());
    assert_eq!(
        attached, expected,
        "the retained disclosure includes all five statements and the supplemental equity bridge"
    );
    assert_eq!(int(&disclosure, "posted_at"), Some(ppa_posted_at));
    let (code, retry) = run(true, &disclose_args);
    assert_eq!(code, 0, "{retry}");
    assert_eq!(doc(&retry).get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(int(&doc(&retry), "recorded_at"), Some(disclosed_at));
    assert_eq!(
        doc(&retry).get("case"),
        Some(&case),
        "exact retry preserves the original attachments: {retry}"
    );
    let (code, out) = run(true, &["case", "close", "2"]);
    assert_eq!(code, 0, "{out}");
    let case = doc(&out).get("case").cloned().unwrap_or(Json::Null);
    assert_eq!(text(&case, "state"), "Closed", "{out}");
    assert_eq!(
        run(
            true,
            &["statement", "lint", "--definition", "balance-sheet"]
        )
        .0,
        0
    );
    let (code, out) = run(
        true,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--present-in",
            "thousands",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(true, &["access", "log"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = run(true, &["registers", "advance", "--period", "FY2026-P03"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        run(true, &["verify", "registers", "--period", "FY2026-P03"]).0,
        0
    );
    // A planned, approved lock (R4): `period_planned`, then `approved`.
    assert_eq!(
        run(
            true,
            &[
                "period",
                "close",
                "FY2026-P04",
                "--reason",
                "Scheduled",
                "--yes"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            true,
            &[
                "period",
                "lock",
                "FY2026-P04",
                "--reason",
                "Scheduled",
                "--dry-run"
            ]
        )
        .0,
        0
    );
    let plan = dir.join("lock.plan").display().to_string();
    let (code, out) = run(
        true,
        &[
            "period",
            "lock",
            "FY2026-P04",
            "--reason",
            "Scheduled",
            "--plan-out",
            &plan,
        ],
    );
    assert_eq!(code, 0, "{out}");
    let digest = field(&out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (code, out) = run(
        true,
        &[
            "approve",
            "--proposal",
            &digest,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&book, "controller"),
        ],
    );
    assert_eq!(code, 0, "{out}");
    let approval = field(&out, "approval_vid").unwrap_or_default().to_string();
    assert_eq!(
        run(
            true,
            &[
                "period",
                "lock",
                "FY2026-P04",
                "--plan",
                &plan,
                "--approval",
                &approval
            ]
        )
        .0,
        0
    );

    // A filed report compared with the certified statement (fa-r8zg.47).
    let filing = write(
        &dir,
        "filed.csv",
        "concept,period,unit,value\nRevenue,2026-03-01..2026-03-31,USD,0.00\n",
    );
    let (code, out) = run(
        true,
        &[
            "document",
            "add",
            &filing,
            "--kind",
            "Disclosure",
            "--grade",
            "HumanUpload",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let filing = text_of(&out, "oid");
    let filing_map = write(
        &dir,
        "filed-map.json",
        r#"{"facts":[{"concept":"Revenue","row":"income-statement/revenue"}],
            "csv":{"delimiter":",","header":true,"concept":1,"period":2,"unit":3,"value":4}}"#,
    );
    let issued = format!("C:{issued}");
    let (code, out) = run(
        true,
        &[
            "procedure",
            "run",
            "tieout.filing",
            "--document",
            &filing,
            "--map",
            &filing_map,
            "--against",
            &issued,
        ],
    );
    assert_eq!(code, 0, "{out}");

    // Additional report, docket, steward, migration, allocation, and settlement events.
    let book2 = dir.join("book2");
    let mut run2 = |args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(book2.as_path()), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        (code, out)
    };
    run2(&[
        "book",
        "create",
        "--name",
        "Events Co 2",
        "--opening-date",
        "2026-01-01",
    ]);
    let chart2 = write(
        &dir,
        "chart2.json",
        r#"{"accounts":[
            {"code":"100","name":"Assets","type":"Asset","leaf":false,"unit":"USD"},
            {"code":"1000","name":"Cash","type":"Asset","parent":"100","leaf":true,"unit":"USD"},
            {"code":"1400","name":"Inventory","type":"Asset","parent":"100","leaf":true,"unit":"any"},
            {"code":"3000","name":"Equity","type":"Equity","leaf":true,"unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}
        ]}"#,
    );
    run2(&["chart", "import", &chart2, "--date", "2026-01-01"]);
    run2(&["period", "create", "--fiscal-year", "2026"]);
    run2(&["period", "open", "FY2026-P01"]);
    let close_plan = dir.join("p01_close.plan").display().to_string();
    let (_, cp_out) = run2(&[
        "period",
        "close",
        "FY2026-P01",
        "--reason",
        "Scheduled",
        "--plan-out",
        &close_plan,
    ]);
    let cp_digest = field(&cp_out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (_, cp_app_out) = run2(&[
        "approve",
        "--proposal",
        &cp_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book2, "controller"),
    ]);
    let cp_app = field(&cp_app_out, "approval_vid")
        .unwrap_or_default()
        .to_string();
    run2(&[
        "period",
        "close",
        "FY2026-P01",
        "--plan",
        &close_plan,
        "--approval",
        &cp_app,
    ]);
    let lock_plan = dir.join("p01_lock.plan").display().to_string();
    let (_, lp_out) = run2(&[
        "period",
        "lock",
        "FY2026-P01",
        "--reason",
        "Scheduled",
        "--plan-out",
        &lock_plan,
    ]);
    let lp_digest = field(&lp_out, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (_, lp_app_out) = run2(&[
        "approve",
        "--proposal",
        &lp_digest,
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&book2, "controller"),
    ]);
    let lp_app = field(&lp_app_out, "approval_vid")
        .unwrap_or_default()
        .to_string();
    run2(&[
        "period",
        "lock",
        "FY2026-P01",
        "--plan",
        &lock_plan,
        "--approval",
        &lp_app,
    ]);
    run2(&["period", "open", "FY2026-P03"]);

    run2(&["tb", "--summary", "--period", "FY2026-P03"]);
    run2(&[
        "gl",
        "detail",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    run2(&[
        "gl",
        "roll-forward",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    run2(&[
        "statement",
        "equity-roll-forward",
        "--from",
        "2026-01-01",
        "--to",
        "2026-03-31",
        "--issuance",
        "3000",
    ]);
    run2(&["gl", "aging", "--as-of", "2026-03-25", "--account", "1000"]);
    run2(&[
        "gl",
        "aging",
        "--as-of",
        "2026-03-25",
        "--account",
        "1000",
        "--basis",
        "due-date",
    ]);
    run2(&[
        "aging",
        "--as-of",
        "2026-03-25",
        "--account",
        "1000",
        "--reconcile",
    ]);
    run2(&[
        "gl",
        "aging",
        "--as-of",
        "2026-03-25",
        "--all-posting",
        "--reconcile",
    ]);
    run2(&["lots", "--account", "1400"]);
    let cf_direct = write(
        &dir,
        "cf_direct.json",
        r#"{"name":"cf-d","cash_accounts":["1000"],"assignments":[]}"#,
    );
    run2(&[
        "gl",
        "cash-flow",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &cf_direct,
    ]);
    let cf_rules = write(
        &dir,
        "cf_rules.json",
        r#"{"name":"cf-r","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"},{"account":"6000","activity":"operating"}]}"#,
    );
    run2(&[
        "gl",
        "cash-flow",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &cf_rules,
    ]);
    let cash_plan = dir.join("events-cash.plan").display().to_string();
    let (_, cash_review) = run2(&[
        "cash-policy",
        "define",
        "--file",
        &cf_rules,
        "--policy-version",
        "1",
        "--from",
        "2026-03-01",
        "--key",
        "events-cash-policy",
        "--plan-out",
        &cash_plan,
    ]);
    let cash_digest = field(&cash_review, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (_, cash_first) = run2(&[
        "approve",
        "--proposal",
        &cash_digest,
        "--as",
        "cash-approver-a",
        "--sign-key",
        &signing_key(&book2, "cash-approver-a"),
    ]);
    let (_, cash_second) = run2(&[
        "approve",
        "--proposal",
        &cash_digest,
        "--as",
        "cash-approver-b",
        "--sign-key",
        &signing_key(&book2, "cash-approver-b"),
    ]);
    run2(&[
        "cash-policy",
        "activate",
        "--plan",
        &cash_plan,
        "--digest",
        &cash_digest,
        "--approval",
        field(&cash_first, "approval_vid").unwrap_or_default(),
        "--approval",
        field(&cash_second, "approval_vid").unwrap_or_default(),
        "--yes",
    ]);
    run2(&[
        "cash-policy",
        "show",
        "--name",
        "cf-r",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    run2(&[
        "gl",
        "cash-flow",
        "--policy-name",
        "cf-r",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
    ]);
    let cf_split = write(
        &dir,
        "cf_split.json",
        r#"{"name":"cf-s","cash_accounts":["1000"],"splits":[]}"#,
    );
    run2(&[
        "gl",
        "cash-flow",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &cf_split,
    ]);
    let cf_indirect = write(
        &dir,
        "cf_indirect.json",
        r#"{"name":"cf-i","cash_policy":"cf-d","cash_accounts":["1000"],"assignments":[],"adjustments":[]}"#,
    );
    run2(&[
        "gl",
        "cash-flow",
        "--indirect",
        "--income-period",
        "FY2026-P03",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-31",
        "--policy",
        &cf_indirect,
    ]);
    run2(&["statement", "lint", "--definition", "balance-sheet"]);
    run2(&[
        "statement",
        "diff",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        "8",
        "--after",
        "HEAD",
    ]);
    run2(&[
        "statement",
        "trace",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        "8",
        "--after",
        "HEAD",
    ]);
    let trace_certificate = dir.join("trace.cert").display().to_string();
    run2(&[
        "statement",
        "trace",
        "--definition",
        "balance-sheet",
        "--for",
        "FY2026-P03",
        "--before",
        "8",
        "--after",
        "HEAD",
        "--certificate-out",
        &trace_certificate,
    ]);
    let trace_workpaper = dir.join("trace.jsonl").display().to_string();
    run2(&[
        "replay",
        &trace_certificate,
        "--workpaper-out",
        &trace_workpaper,
    ]);

    let mut bank_bytes = String::from("HEADER_PAGE_1_ACCOUNT_NUMBER_SECRET\n");
    while bank_bytes.len() < 4096 {
        bank_bytes.push('A');
    }
    bank_bytes.push_str("CHUNK_1_DISCLOSED_STATEMENT_LINES\n");
    let bank_path = write(&dir, "bank_ev.txt", &bank_bytes);
    let (_, added_bank) = run2(&[
        "document",
        "add",
        &bank_path,
        "--kind",
        "BankStatement",
        "--grade",
        "AgentUpload",
    ]);
    let bank_oid = field(&added_bank, "oid").unwrap_or_default().to_string();
    run2(&["document", "redact", &bank_oid, "--grant", "privileged"]);
    run2(&["document", "read", &bank_oid]);
    run2(&["document", "disclose", &bank_oid, "--chunk", "1"]);
    run2(&["document", "custody", &bank_oid, "--to", "records_clerk"]);
    run2(&["document", "custody", &bank_oid]);
    run2(&["attest", "review", &bank_oid, "--as", "reviewer"]);
    let fee_entry = write(
        &dir,
        "fee_ev.json",
        r#"{"effective_date":"2026-03-10","idempotency_key":"ev-fee","legs":[{"side":"debit","account":"6000","amount":"25.00 USD"},{"side":"credit","account":"1000","amount":"25.00 USD"}],"description":"Fee"}"#,
    );
    let (_, fee_posted) = run2(&["post", "--intent", &fee_entry, "--evidence", &bank_oid]);
    let fee_vid = field(&fee_posted, "vid").unwrap_or_default().to_string();
    run2(&["checkpoint", "create", "--grant", "witness"]);
    run2(&[
        "proof",
        "evidence-disclosure",
        "--entry",
        &fee_vid,
        "--document",
        &bank_oid,
        "--chunk",
        "1",
    ]);

    let order_path = write(&dir, "order_ev.txt", "PRESERVATION ORDER");
    let (_, added_order) = run2(&[
        "document",
        "add",
        &order_path,
        "--kind",
        "CourtOrder",
        "--grade",
        "HumanUpload",
    ]);
    let order_oid = field(&added_order, "oid").unwrap_or_default().to_string();
    let (_, placed_hold) = run2(&[
        "hold",
        "place",
        "--authority",
        &order_oid,
        "--subject",
        &bank_oid,
        "--effective",
        "2026-03-15",
        "--description",
        "Hold",
    ]);
    let hold_vid = field(&placed_hold, "hold_vid")
        .unwrap_or_default()
        .to_string();
    run2(&["hold", "show", &hold_vid]);
    run2(&["hold", "list", "--subject", &bank_oid]);
    // Party-scoped legal hold + investigator workpaper (fa-newk).
    let party_evt = write(
        &dir,
        "party-evt-hold.json",
        r#"{"code":"EVT-P1","kind":"Vendor","name":"Event Hold Party"}"#,
    );
    assert_eq!(run2(&["party", "add", &party_evt]).0, 0);
    let (ph_code, placed_party_hold) = run2(&[
        "hold",
        "place",
        "--authority",
        &order_oid,
        "--scope",
        "party:EVT-P1",
        "--coverage",
        "continuing",
        "--purpose",
        "Event schema contract check",
        "--effective",
        "2026-03-16",
    ]);
    assert_eq!(ph_code, 0, "{placed_party_hold}");
    let party_hold_vid = field(&placed_party_hold, "hold_vid")
        .unwrap_or_default()
        .to_string();
    let (wp_code, party_wp) = run2(&[
        "hold",
        "workpaper",
        &party_hold_vid,
        "--interpretation",
        "Schema contract smoke note",
    ]);
    assert_eq!(wp_code, 0, "{party_wp}");
    assert_eq!(field(&party_wp, "event"), Some("party_hold_workpaper"));
    // fa-k07b: the receiver's fork on the order (a book-scope hold and the
    // receivership branch).
    run2(&["book", "fork", "receivership", "--authority", &order_oid]);
    let rel_plan = dir.join("rel_ev.plan").display().to_string();
    let (_, rel_planned) = run2(&[
        "hold",
        "release",
        &hold_vid,
        "--effective",
        "2026-03-20",
        "--plan-out",
        &rel_plan,
    ]);
    let rel_digest = field(&rel_planned, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (_, rel_app_out) = run2(&[
        "approve",
        "--proposal",
        &rel_digest,
        "--as",
        "general_counsel",
        "--sign-key",
        &signing_key(&book2, "general_counsel"),
    ]);
    let rel_app = field(&rel_app_out, "approval_vid")
        .unwrap_or_default()
        .to_string();
    run2(&[
        "hold",
        "release",
        &hold_vid,
        "--plan",
        &rel_plan,
        "--approval",
        &rel_app,
    ]);

    let tb_doc_path = write(&dir, "tb_ev.json", r#"{"legacy":"tb"}"#);
    let (_, added_tb) = run2(&[
        "document",
        "add",
        &tb_doc_path,
        "--kind",
        "Spreadsheet",
        "--grade",
        "HumanUpload",
    ]);
    let tb_oid = field(&added_tb, "oid").unwrap_or_default().to_string();
    let mig_open = write(
        &dir,
        "mig_open_ev.json",
        &format!(
            r#"{{
                "run_key":"mig-ev",
                "source_system":"legacy",
                "mode":"OpeningOnly",
                "trial_balance":"{tb_oid}",
                "opening_date":"2026-01-01",
                "lines":[
                    {{"account":"1000","unit":"USD","debit":"500.00"}},
                    {{"account":"3000","unit":"USD","credit":"500.00"}}
                ]
            }}"#
        ),
    );
    let (_, mig_opened) = run2(&["migrate", "open", "--intent", &mig_open]);
    let run_vid = field(&mig_opened, "run_vid")
        .unwrap_or_default()
        .to_string();
    run2(&["migrate", "show", &run_vid]);
    let mig_plan = dir.join("mig_ev.plan").display().to_string();
    run2(&["migrate", "abandon", "mig-ev", "--plan-out", &mig_plan]);

    let alloc_ev = write(
        &dir,
        "alloc_ev.json",
        r#"{"source":"6000","source_side":"credit","total":"1.00 USD","effective_date":"2026-03-20","idempotency_key":"alloc-ev","method":"largest_remainder","targets":[{"account":"1000","weight":1}]}"#,
    );
    run2(&["allocate", "--intent", &alloc_ev, "--review-only"]);
    let settle_ev = write(
        &dir,
        "settle_ev.json",
        &format!(
            r#"{{"effective_date":"2026-03-20","idempotency_key":"settle-ev","evidence":["{bank_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"25.00 USD"}},{{"side":"credit","account":"6000","amount":"25.00 USD"}}],"payment_leg":0,"targets":[{{"entry":"{fee_vid}","ordinal":1}}]}}"#
        ),
    );
    run2(&["settle", "--intent", &settle_ev, "--review-only"]);
    // fa-6f3g: a sealed post review (post_reviewed); nothing is published.
    run2(&[
        "post",
        "--intent",
        &fee_entry,
        "--evidence",
        &bank_oid,
        "--review-only",
    ]);
    run2(&["explain", "entry", &fee_vid]);
    run2(&["explain", "lineage", &fee_vid]);
    run2(&["document", "attach", &fee_vid, "--evidence", &bank_oid]);
    // fa-lzrn: a PDF's text layer as a derived document.
    let pdf_stream = "BT /F1 12 Tf (EVENTS INVOICE) Tj ET";
    let pdf_path = write(
        &dir,
        "events.pdf",
        &format!(
            "%PDF-1.7\n1 0 obj\n<< /Length {} >>\nstream\n{pdf_stream}\nendstream\nendobj\n%%EOF\n",
            pdf_stream.len()
        ),
    );
    let (_, added_pdf) = run2(&[
        "document",
        "add",
        &pdf_path,
        "--kind",
        "Invoice",
        "--mime",
        "application/pdf",
        "--grade",
        "HumanUpload",
    ]);
    let pdf_oid = field(&added_pdf, "oid").unwrap_or_default().to_string();
    run2(&["document", "extract", &pdf_oid]);
    run2(&["explain", "evidence", &fee_vid]);
    run2(&["explain", "period", "FY2026-P03"]);
    run2(&["explain", "refusal", "FA-REF-001"]);
    run2(&[
        "explain",
        "register",
        "1000",
        "--period",
        "FY2026-P03",
        "--unit",
        "USD",
    ]);
    let (_, imp_ev) = run2(&[
        "document",
        "import",
        "run",
        &tb_doc_path,
        "--source",
        "Connector",
        "--key",
        "imp-ev",
    ]);
    let imp_vid = field(&imp_ev, "run_vid").unwrap_or_default().to_string();
    run2(&["document", "import", "receipt", &imp_vid]);
    run2(&[
        "event",
        "record",
        "--code",
        "EV-1001",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-15",
        "--evidence",
        &bank_oid,
    ]);
    run2(&["event", "show", "EV-1001"]);
    run2(&["event", "list"]);
    // fa-c34: a Canon rule checked against the book, then evaluated over EV-1001.
    let fee_rule = write(
        &dir,
        "fee.rule",
        r#"rule fee v1 for event Sale { debit "1000" "1.00 USD" credit "4000" "1.00 USD" }"#,
    );
    run2(&["rule", "check", &fee_rule]);
    run2(&["rule", "eval", &fee_rule, "--event", "EV-1001"]);
    let (_, proposed) = run2(&["rule", "propose", &fee_rule]);
    let fee_digest = field(&proposed, "ir_digest")
        .unwrap_or_default()
        .to_string();
    run2(&["rule", "list"]);
    run2(&["rule", "show", &fee_digest]);
    // fa-c34: the version activated under dual control.
    let (_, planned_rule) = run2(&[
        "rule",
        "activate",
        &fee_digest,
        "--from",
        "2026-03-01",
        "--dry-run",
    ]);
    let rule_proposal = field(&planned_rule, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let rule_plan = write(
        &dir,
        "fee-activate.plan",
        field(&planned_rule, "bytes").unwrap_or_default(),
    );
    let (_, first) = run2(&[
        "approve",
        "--proposal",
        &rule_proposal,
        "--as",
        "rule-approver-a",
        "--sign-key",
        &signing_key(&book2, "rule-approver-a"),
    ]);
    let (_, second) = run2(&[
        "approve",
        "--proposal",
        &rule_proposal,
        "--as",
        "rule-approver-b",
        "--sign-key",
        &signing_key(&book2, "rule-approver-b"),
    ]);
    let event_keys = fa::BookKeys::load(&book2.join("book.keys")).unwrap();
    let event_head = || {
        let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        fa::Book::open_dir(&book2, event_keys.clone(), fa::Entropy::production())
            .unwrap()
            .head(&cap)
            .unwrap()
            .unwrap()
    };
    let before_activation = event_head();
    let derive = ["rule", "derive", "--event", "EV-1001", "--json"];
    let (code, out, err) = fa(Some(&book2), &derive);
    assert_eq!(code, 3, "{out}\n{err}");
    assert!(out.contains("FA-REF-196"), "{out}");
    assert_eq!(
        check_robot_output(&derive, code, &out),
        vec!["error".to_string()]
    );
    assert_eq!(
        event_head(),
        before_activation,
        "a refused derivation wrote"
    );
    run2(&["rule", "backtest", &fee_rule]);
    let fee_golden = write(
        &dir,
        "fee_golden.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-15\"\n\n[expect]\nlegs = [\"debit 1000 1.00 USD\", \"credit 4000 1.00 USD\"]\n",
    );
    run2(&["rule", "test", &fee_rule, "--golden", &fee_golden]);
    run2(&[
        "rule",
        "activate",
        "--plan",
        &rule_plan,
        "--approval",
        field(&first, "approval_vid").unwrap_or_default(),
        "--approval",
        field(&second, "approval_vid").unwrap_or_default(),
    ]);
    run2(&["rule", "derive", "--event", "EV-1001"]);
    // fa-r8zg.37: the rule leaves force later, under the same dual control.
    let (_, withdrawal) = run2(&[
        "rule",
        "withdraw",
        "fee",
        "--from",
        "2026-03-20",
        "--reason",
        "fee schedule ended",
        "--dry-run",
    ]);
    let withdrawal_plan = write(
        &dir,
        "fee-withdraw.plan",
        field(&withdrawal, "bytes").unwrap_or_default(),
    );
    let withdrawal_approvals = ["rule-approver-a", "rule-approver-b"].map(|approver| {
        let (_, approved) = run2(&[
            "approve",
            "--proposal",
            field(&withdrawal, "proposal_digest").unwrap_or_default(),
            "--as",
            approver,
            "--sign-key",
            &signing_key(&book2, approver),
        ]);
        text_of(&approved, "approval_vid")
    });
    run2(&[
        "rule",
        "withdraw",
        "--plan",
        &withdrawal_plan,
        "--approval",
        &withdrawal_approvals[0],
        "--approval",
        &withdrawal_approvals[1],
    ]);
    run2(&["verify", "periods"]);
    run2(&[
        "capability",
        "revoke",
        "--commitment",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    // Issuance (fa-v62): the issuer holds every op it grants.
    let ev_token = dir.join("ev-agent.token").display().to_string();
    let (_, issued) = run2(&[
        "capability",
        "issue",
        "--holder",
        "ev-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--out",
        &ev_token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
    ]);
    let ev_commitment = field(&issued, "commitment").unwrap_or_default().to_string();
    // Dual-control capability issuance for Op::Restate (fa-651f):
    // single-principal direct issuance refuses with exit 7 (FA-REF-012) and writes no file;
    // --dry-run --plan-out prepares `capability_issuance_plan`, two independent Humans
    // approve its `proposal_digest`, and --plan --approval x2 commits `capability_issued`.
    let denied_restate_token = dir.join("ev-restate-denied.token").display().to_string();
    let denied_restate_args = [
        "capability",
        "issue",
        "--holder",
        "ev-restate",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "restate",
        "--out",
        &denied_restate_token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "restate",
        "--json",
    ];
    let (restate_denied_code, restate_denied_out, restate_denied_err) =
        fa(Some(&book2), &denied_restate_args);
    assert_eq!(
        restate_denied_code, 7,
        "{restate_denied_out}\n{restate_denied_err}"
    );
    assert!(
        restate_denied_out.contains("FA-REF-012"),
        "{restate_denied_out}"
    );
    assert_eq!(
        check_robot_output(
            &denied_restate_args,
            restate_denied_code,
            &restate_denied_out
        ),
        vec!["error".to_string()]
    );
    assert!(
        !std::path::Path::new(&denied_restate_token).exists(),
        "refused restate issuance must write no token file"
    );
    let ev_restate_plan = dir.join("ev-restate.plan").display().to_string();
    let ev_restate_token = dir.join("ev-restate.token").display().to_string();
    let (_, planned_restate) = run2(&[
        "capability",
        "issue",
        "--holder",
        "ev-restate",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "restate",
        "--dry-run",
        "--plan-out",
        &ev_restate_plan,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "restate",
    ]);
    let restate_digest = field(&planned_restate, "proposal_digest")
        .unwrap_or_default()
        .to_string();
    let (_, restate_a1) = run2(&[
        "approve",
        "--proposal",
        &restate_digest,
        "--as",
        "ev-restate-approver-1",
        "--sign-key",
        &signing_key(&book2, "ev-restate-approver-1"),
        "--grant",
        "approve",
    ]);
    let (_, restate_a2) = run2(&[
        "approve",
        "--proposal",
        &restate_digest,
        "--as",
        "ev-restate-approver-2",
        "--sign-key",
        &signing_key(&book2, "ev-restate-approver-2"),
        "--grant",
        "approve",
    ]);
    run2(&[
        "capability",
        "issue",
        "--plan",
        &ev_restate_plan,
        "--approval",
        field(&restate_a1, "approval_vid").unwrap_or_default(),
        "--approval",
        field(&restate_a2, "approval_vid").unwrap_or_default(),
        "--out",
        &ev_restate_token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "restate",
    ]);
    run2(&["capability", "list"]);
    run2(&["capability", "show", "--commitment", &ev_commitment]);
    // The earlier cash-flow policies deliberately describe an empty book.
    // Add the nonempty dimension fixture after those workflows finish.
    run2(&[
        "dimension",
        "add",
        "cost_center",
        "EVENTS",
        "--name",
        "Events cost center",
    ]);
    let (_, constraint) = run2(&[
        "dimension",
        "constrain",
        "cost_center",
        "6000",
        "--allow",
        "EVENTS",
        "--key",
        "events-cost-center-constraint",
    ]);
    assert_eq!(
        field(&constraint, "event"),
        Some("dimension_constraint_recorded")
    );
    let (_, constraints) = run2(&["dimension", "constraints", "cost_center"]);
    assert_eq!(field(&constraints, "event"), Some("dimension_constraints"));
    let constraints = doc(&constraints);
    let [constraint] = arr(&constraints, "constraints") else {
        panic!(
            "one recorded cost-center constraint: {}",
            constraints.render()
        );
    };
    assert_eq!(text(constraint, "account"), "6000");
    assert_eq!(arr(constraint, "allowed"), &[Json::Str("EVENTS".into())]);
    let dimension_source = write(
        &dir,
        "events-dimension-source.txt",
        "Invoice for the tagged event fixture",
    );
    let (_, dimension_document) = run2(&[
        "document",
        "add",
        &dimension_source,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    let dimension_document = doc(&dimension_document);
    let dimension_post = write(
        &dir,
        "events-dimension-post.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"events-functional-dimension","legs":[{"side":"debit","account":"6000","amount":"1.00 USD","dimensions":{"cost_center":"EVENTS"}},{"side":"credit","account":"1000","amount":"1.00 USD"}]}"#,
    );
    run2(&[
        "post",
        "--intent",
        &dimension_post,
        "--evidence",
        text(&dimension_document, "oid"),
    ]);
    let (_, dimension_report) = run2(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--dimension",
        "cost_center=EVENTS",
        "--functional",
    ]);
    assert_eq!(
        field(&dimension_report, "event"),
        Some("functional_dimension_trial_balance")
    );
    let dimension_report = doc(&dimension_report);
    assert_eq!(arr(&dimension_report, "rows").len(), 1);
    assert_eq!(
        text(&arr(&dimension_report, "rows")[0], "debits"),
        "1.00 USD"
    );
    assert_eq!(dimension_report.get("balanced"), Some(&Json::Bool(false)));
    let demo_dir = dir.join("demo-ev");
    let demo_args = [
        "demo",
        "init",
        "--scenario",
        "retail",
        "--seed",
        "7",
        "--json",
    ];
    let (dc, do_, derr) = fa(Some(&demo_dir), &demo_args);
    assert_eq!(dc, 0, "{do_}\n{derr}");
    seen.extend(check_robot_output(&demo_args, dc, &do_));

    // Year-end closing (fa-4o0): routes, review, close, verification and a
    // zero re-close, the workflow tests/closing.rs exercises in depth.
    let book3 = dir.join("book3");
    let mut run3 = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(book3.as_path()), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run3(&[
        "book",
        "create",
        "--name",
        "Events Co 3",
        "--opening-date",
        "2026-01-01",
    ]);
    let chart3 = write(
        &dir,
        "chart3.json",
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    run3(&["chart", "import", &chart3]);
    run3(&["period", "create", "--fiscal-year", "2026"]);
    run3(&["period", "open", "FY2026-P11"]);
    check_statement_package(&dir, &book3, &mut run3);
    run3(&["period", "open", "FY2026-P12"]);
    run3(&["period", "open", "FY2026-CLOSE"]);
    let workpaper = write(
        &dir,
        "workpaper.txt",
        "Reviewed workpaper documenting the year's sales and their closing computation.",
    );
    let added = run3(&[
        "document",
        "add",
        &workpaper,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]);
    let workpaper_oid = field(&added, "oid").unwrap_or_default().to_string();
    run3(&[
        "close",
        "map",
        "--route",
        "4000:3000",
        "--effective-from",
        "2026-01-01",
        "--key",
        "routes-2026",
    ]);
    run3(&["close", "routes", "--as-of", "2026-12-31"]);
    let sale = write(
        &dir,
        "year-sale.json",
        r#"{"effective_date":"2026-12-30","idempotency_key":"year-sale","legs":[{"side":"debit","account":"1000","amount":"100.00 USD"},{"side":"credit","account":"4000","amount":"100.00 USD"}]}"#,
    );
    run3(&["post", "--intent", &sale, "--evidence", &workpaper_oid]);
    let review_out = dir.join("year-end.review").display().to_string();
    run3(&[
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "first",
        "--evidence",
        &workpaper_oid,
        "--review-out",
        &review_out,
    ]);
    run3(&[
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "first",
        "--evidence",
        &workpaper_oid,
        "--yes",
    ]);
    run3(&["verify", "close", "FY2026"]);
    let zero = run3(&[
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "zero",
        "--evidence",
        &workpaper_oid,
        "--yes",
    ]);
    assert_eq!(field(&zero, "event"), Some("closing_noop"), "{zero}");

    // A reviewed close run (fa-4o0) with one period task: its status, its
    // combined rehearsal, resumable execution stopping at the transition that
    // needs a reviewed plan, the task's sealed plan, and the plan executed.
    run3(&[
        "close",
        "start",
        "--run",
        "events-run",
        "--period",
        "FY2026-P12",
        "--tasks",
        r#"[{"id":"finish","transition":"close"}]"#,
    ]);
    run3(&["close", "status", "--run", "events-run"]);
    run3(&["close", "dry-run", "--run", "events-run"]);
    run3(&["close", "run", "--run", "events-run", "--yes"]);
    let close_plan = dir.join("events-run.plan").display().to_string();
    run3(&[
        "close",
        "step",
        "--run",
        "events-run",
        "--task",
        "finish",
        "--key",
        "events-run-close",
        "--reason",
        "AuditComplete",
        "--dry-run",
        "--plan-out",
        &close_plan,
    ]);
    run3(&[
        "close",
        "step",
        "--run",
        "events-run",
        "--task",
        "finish",
        "--plan",
        &close_plan,
        "--yes",
    ]);

    // A mid-year book supplies a native locked Opening period. A distinct
    // retained source and trial balance produce one sealed migration chunk,
    // which two independent reviewers approve before staging.
    let book4 = dir.join("legacy-events-book");
    let mut run4 = |args: &[&str], expected: i32| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(book4.as_path()), &argv);
        assert_eq!(code, expected, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run4(
        &[
            "book",
            "create",
            "--name",
            "Legacy source event coverage",
            "--opening-date",
            "2026-07-01",
        ],
        0,
    );
    let legacy_chart = write(
        &dir,
        "legacy-events-chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Opening equity","type":"Equity","unit":"USD"}]}"#,
    );
    run4(&["chart", "import", &legacy_chart], 0);
    run4(&["period", "create", "--fiscal-year", "2026"], 0);
    let legacy_source = write(
        &dir,
        "legacy-events-source.csv",
        "Transaction ID,Date,Account,Debit,Credit,Currency,Memo/Description,Created At,Created By\n\
robot-opening,2025-12-20,Legacy Cash,125.50,,USD,Cash source,2025-12-20T12:30:00Z,legacy-author\n\
robot-opening,2025-12-20,Legacy Equity,,125.50,USD,Equity source,2025-12-20T12:30:00Z,legacy-author\n",
    );
    let source_added = run4(
        &[
            "document",
            "add",
            &legacy_source,
            "--kind",
            "Spreadsheet",
            "--mime",
            "text/csv",
            "--grade",
            "HumanUpload",
        ],
        0,
    );
    let legacy_source_oid = text(&doc(&source_added), "oid").to_string();
    let legacy_tb = write(
        &dir,
        "legacy-events-tb.csv",
        "account,unit,debit,credit\n1000,USD,125.50,\n3000,USD,,125.50\n",
    );
    let tb_added = run4(
        &[
            "document",
            "add",
            &legacy_tb,
            "--kind",
            "Spreadsheet",
            "--mime",
            "text/csv",
            "--grade",
            "HumanUpload",
        ],
        0,
    );
    let legacy_tb_oid = text(&doc(&tb_added), "oid").to_string();
    assert_ne!(legacy_source_oid, legacy_tb_oid);
    let legacy_run_intent = write(
        &dir,
        "legacy-events-run.json",
        &format!(
            r#"{{"run_key":"legacy-events","source_system":"quickbooks-csv","mode":"OpeningOnly","trial_balance":"{legacy_tb_oid}","opening_date":"2026-01-01","lines":[{{"account":"1000","unit":"USD","debit":"125.50"}},{{"account":"3000","unit":"USD","credit":"125.50"}}]}}"#
        ),
    );
    let opened = run4(&["migrate", "open", "--intent", &legacy_run_intent], 0);
    let legacy_run = text(&doc(&opened), "run_vid").to_string();
    let legacy_import_intent = write(
        &dir,
        "legacy-events-import.json",
        &format!(
            r#"{{"run":"MR:{legacy_run}","source":"D:{legacy_source_oid}","format":"quickbooks-csv","account_map":{{"Legacy Cash":"1000","Legacy Equity":"3000"}}}}"#
        ),
    );
    let prepared = doc(&run4(
        &[
            "migrate",
            "import",
            "--action",
            "prepare",
            "--intent",
            &legacy_import_intent,
        ],
        0,
    ));
    assert_eq!(int(&prepared, "row_count"), Some(2));
    assert_eq!(int(&prepared, "chunk_count"), Some(1));
    assert_eq!(int(&prepared, "recorded_count"), Some(0));
    let package = text(&prepared, "package_oid").to_string();
    let [chunk] = arr(&prepared, "chunks") else {
        panic!("one complete source journal entry: {}", prepared.render());
    };
    let chunk_digest = text(chunk, "proposal_digest").to_string();
    let shown = doc(&run4(
        &[
            "migrate",
            "import",
            "--action",
            "show",
            "--package",
            &package,
        ],
        0,
    ));
    assert_eq!(text(&shown, "package_oid"), package);
    assert_eq!(shown.get("chunks"), prepared.get("chunks"));
    // Group staging emits its typed progress before the native approval
    // refusal, even when no chunk has been admitted. The package remains
    // resumable and has no recorded migration chunk.
    let unapproved_selection = write(
        &dir,
        "legacy-events-unapproved-selection.json",
        r#"{"chunks":[{"index":0,"approvals":[]}]}"#,
    );
    let refused = run4(
        &[
            "migrate",
            "import",
            "--action",
            "stage",
            "--package",
            &package,
            "--intent",
            &unapproved_selection,
        ],
        7,
    );
    let lines: Vec<&str> = refused.lines().collect();
    assert_eq!(lines.len(), 2, "{refused}");
    assert_eq!(field(lines[0], "event"), Some("migration_import_progress"));
    assert_eq!(field(lines[1], "event"), Some("error"));
    assert_eq!(text(&doc(lines[1]), "refusal_id"), "FA-REF-012");
    let progress = doc(lines[0]);
    assert_eq!(progress.get("atomic"), Some(&Json::Bool(false)));
    assert_eq!(int(&progress, "selected_count"), Some(1));
    assert_eq!(int(&progress, "completed_count"), Some(0));
    assert_eq!(int(&progress, "failed_chunk_index"), Some(0));
    assert_eq!(text(&progress, "phase"), "posting");
    assert!(arr(&progress, "chunks").is_empty());
    let still_unstaged = doc(&run4(
        &[
            "migrate",
            "import",
            "--action",
            "show",
            "--package",
            &package,
        ],
        0,
    ));
    assert_eq!(int(&still_unstaged, "recorded_count"), Some(0));
    let first_approval = doc(&run4(
        &[
            "approve",
            "--proposal",
            &chunk_digest,
            "--as",
            "legacy-event-reviewer-one",
            "--sign-key",
            &signing_key(&book4, "legacy-event-reviewer-one"),
        ],
        0,
    ));
    let second_approval = doc(&run4(
        &[
            "approve",
            "--proposal",
            &chunk_digest,
            "--as",
            "legacy-event-reviewer-two",
            "--sign-key",
            &signing_key(&book4, "legacy-event-reviewer-two"),
        ],
        0,
    ));
    let first_approval = text(&first_approval, "approval_vid");
    let second_approval = text(&second_approval, "approval_vid");
    assert_ne!(first_approval, second_approval);
    let staged = doc(&run4(
        &[
            "migrate",
            "import",
            "--action",
            "stage",
            "--package",
            &package,
            "--chunk",
            "0",
            "--approval",
            first_approval,
            "--approval",
            second_approval,
        ],
        0,
    ));
    assert_eq!(text(&staged, "proposal_digest"), chunk_digest);
    assert_eq!(int(&staged, "recorded_count"), Some(1));
    assert_eq!(int(&staged, "chunk_count"), Some(1));
    assert_eq!(staged.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(staged.get("ready_to_finalize"), Some(&Json::Bool(true)));
    // The grouped retry preserves the exact individually committed receipt.
    let approved_selection = write(
        &dir,
        "legacy-events-approved-selection.json",
        &format!(
            r#"{{"chunks":[{{"index":0,"approvals":["{first_approval}","{second_approval}"]}}]}}"#
        ),
    );
    let grouped = doc(&run4(
        &[
            "migrate",
            "import",
            "--action",
            "stage",
            "--package",
            &package,
            "--intent",
            &approved_selection,
        ],
        0,
    ));
    assert_eq!(grouped.get("atomic"), Some(&Json::Bool(false)));
    assert_eq!(int(&grouped, "selected_count"), Some(1));
    assert_eq!(int(&grouped, "completed_count"), Some(1));
    assert_eq!(int(&grouped, "recorded_count"), Some(1));
    assert_eq!(grouped.get("ready_to_finalize"), Some(&Json::Bool(true)));
    let [receipt] = arr(&grouped, "chunks") else {
        panic!("one selected chunk: {}", grouped.render());
    };
    assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(receipt.get("entry_vid"), staged.get("entry_vid"));
    assert_eq!(receipt.get("recorded_at"), staged.get("recorded_at"));
    assert_eq!(
        receipt.get("proposal_digest"),
        staged.get("proposal_digest")
    );
    let opening_tb = doc(&run4(&["tb", "--period", "FY2026-OPEN"], 0));
    assert!(
        arr(&opening_tb, "rows").is_empty(),
        "staging remains invisible until native finalization"
    );

    // An exact statement close is exercised in its own book, so the preceding
    // event fixtures do not accidentally contribute unrelated cash activity.
    let book5 = dir.join("bank-close-events-book");
    let mut run5 = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(book5.as_path()), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run5(&["book", "create", "--name", "Bank close events"]);
    let close_chart = write(
        &dir,
        "bank-close-chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    run5(&["chart", "import", &close_chart]);
    run5(&["period", "create", "--fiscal-year", "2026"]);
    run5(&["period", "open", "FY2026-P03"]);
    let close_source = write(
        &dir,
        "bank-close-source.txt",
        "Receipt for the bank close fixture",
    );
    let close_evidence = doc(&run5(&[
        "document",
        "add",
        &close_source,
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]));
    let close_evidence = text(&close_evidence, "oid");
    let close_cash = write(
        &dir,
        "bank-close-cash.json",
        r#"{"effective_date":"2026-03-05","idempotency_key":"events-bank-close-cash","legs":[{"side":"debit","account":"1000","amount":"10.00 USD","memo":"RECON-EVENT"},{"side":"credit","account":"4000","amount":"10.00 USD"}]}"#,
    );
    run5(&[
        "post",
        "--intent",
        &close_cash,
        "--evidence",
        close_evidence,
    ]);
    let close_statement = write(
        &dir,
        "bank-close-statement.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n\
1,BANK-CLOSE,USD,2026-03-31,0.00,10.00,2026-03-05,2026-03-05,CRDT,10.00,Payer,RECON-EVENT\n",
    );
    let close_import = doc(&run5(&[
        "bank",
        "import",
        &close_statement,
        "--bank-format",
        "csv",
        "--account",
        "1000",
    ]));
    let close_manifest = text(&close_import, "manifest_oid");
    let close_matches = doc(&run5(&[
        "bank",
        "match",
        "--import",
        close_manifest,
        "--grant",
        "privileged",
    ]));
    let [close_proposal] = arr(&close_matches, "proposals") else {
        panic!("one closing statement line: {}", close_matches.render());
    };
    let mut close_confirmation_args: Vec<_> = text(close_proposal, "confirmation_command")
        .strip_prefix("fa ")
        .expect("the proposal supplies its native confirmation command")
        .split_ascii_whitespace()
        .filter(|argument| *argument != "--json")
        .collect();
    close_confirmation_args.extend(["--as", "event-close-reviewer"]);
    let close_confirmation = doc(&run5(&close_confirmation_args));
    let close_reviewed = int(&close_confirmation, "recorded_at").unwrap().to_string();
    let closed = doc(&run5(&[
        "bank",
        "reconcile",
        "--import",
        close_manifest,
        "--source-known-at",
        &close_reviewed,
        "--grant",
        "privileged",
        "--yes",
    ]));
    let reconciliation = closed.get("reconciliation").unwrap();
    assert_eq!(text(reconciliation, "cash_balance"), "10.00 USD");
    assert_eq!(
        reconciliation.get("already_recorded"),
        Some(&Json::Bool(false))
    );
    let close_status = doc(&run5(&[
        "bank",
        "reconciliation",
        "--import",
        close_manifest,
    ]));
    assert_eq!(int(&close_status, "reconciliation_count"), Some(1));
    assert_eq!(int(&close_status, "drifted_count"), Some(0));
    assert_eq!(text(&close_status, "reconciled_through"), "2026-03-31");

    let rate_path = write(
        &dir,
        "event-fx-rate.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-31","retrieved_at_ns":1774915200000000000,"purpose":"period_close","source":"event fixture uploaded rate"}"#,
    );
    let rate = doc(&run5(&["fx", "rate", "add", "--from-json", &rate_path]));
    assert_eq!(text(&rate, "kind"), "Rate");
    assert_eq!(text(&rate, "grade"), "HumanUpload");
    let functional_activity = doc(&run5(&[
        "tb",
        "--functional",
        "--activity",
        "--period",
        "FY2026-P03",
    ]));
    assert_eq!(text(&functional_activity, "scope"), "period_activity");
    assert_eq!(text(&functional_activity, "base_unit"), "USD");
    let functional_stock = doc(&run5(&["tb", "--functional", "--as-of", "2026-03-31"]));
    assert_eq!(text(&functional_stock, "scope"), "stock");
    assert_eq!(text(&functional_stock, "effective_through"), "2026-03-31");
    assert_eq!(functional_stock.get("balanced"), Some(&Json::Bool(true)));
    run5(&[
        "registers",
        "advance",
        "--functional",
        "--period",
        "FY2026-P03",
    ]);

    let fx_book = dir.join("fx-revaluation-events-book");
    let mut run_fx = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&fx_book), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run_fx(&["book", "create", "--name", "Revaluation event source"]);
    let fx_chart = write(
        &dir,
        "fx-revaluation-chart.json",
        r#"{"accounts":[
            {"code":"1010","name":"EUR cash","type":"Asset","unit":"EUR"},
            {"code":"1200","name":"EUR receivable","type":"Asset","unit":"EUR"},
            {"code":"1290","name":"AR valuation","type":"Asset","unit":"USD"},
            {"code":"1350","name":"Supplier prepayments","type":"Asset","unit":"USD"},
            {"code":"1400","name":"Inventory lots","type":"Asset","unit":"any"},
            {"code":"2050","name":"Freight clearing","type":"Liability","unit":"USD"},
            {"code":"2991","name":"FX conversion clearing","type":"Equity","unit":"any-currency"},
            {"code":"4000","name":"EUR revenue","type":"Revenue","unit":"EUR"},
            {"code":"4900","name":"Unrealized FX","type":"Revenue","unit":"USD"}
        ]}"#,
    );
    run_fx(&["chart", "import", &fx_chart]);
    run_fx(&["period", "create", "--fiscal-year", "2026"]);
    run_fx(&["period", "open", "FY2026-P03"]);
    run_fx(&[
        "fx",
        "routes",
        "set",
        "--route",
        "1200:1290:4900",
        "--effective-from",
        "2026-01-01",
        "--key",
        "fx-route-events",
    ]);
    let routes = doc(&run_fx(&["fx", "routes", "show", "--as-of", "2026-03-31"]));
    assert_eq!(arr(&routes, "routes").len(), 1);
    let spot_path = write(
        &dir,
        "fx-revaluation-spot.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"1","rate_den":"1","rounding":"HalfEven","as_of":"2026-03-05","retrieved_at_ns":1772668800000000000,"purpose":"spot_close","source":"retained transaction quote"}"#,
    );
    let spot = doc(&run_fx(&["fx", "rate", "add", "--from-json", &spot_path]));
    let fx_invoice = write(
        &dir,
        "fx-revaluation-invoice.txt",
        "Actual FX invoice fixture",
    );
    let fx_evidence = doc(&run_fx(&[
        "document",
        "add",
        &fx_invoice,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]));
    let fx_intent = write(
        &dir,
        "fx-revaluation-post.json",
        &format!(
            r#"{{"effective_date":"2026-03-05","idempotency_key":"fx-event-invoice","legs":[{{"side":"debit","account":"1200","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{}"]}}}}"#,
            text(&spot, "oid")
        ),
    );
    run_fx(&[
        "post",
        "--intent",
        &fx_intent,
        "--evidence",
        text(&fx_evidence, "oid"),
    ]);
    let close_rate = doc(&run_fx(&["fx", "rate", "add", "--from-json", &rate_path]));
    let closing_oid = format!("D:{}", text(&close_rate, "oid"));

    // The receivable is EUR 100 and was initially carried at USD 100.
    // Exercise both new report events before posting the separate revaluation.
    let mut add_period_rate = |name, base, quote, numerator, purpose| {
        let path = write(
            &dir,
            name,
            &format!(
                r#"{{"base_unit":"{base}","quote_unit":"{quote}","rate_num":"{numerator}","rate_den":"100","rounding":"HalfEven","as_of":"2026-03-31","retrieved_at_ns":1774915200000000000,"purpose":"{purpose}","source":"FX event fixture"}}"#
            ),
        );
        let rate = doc(&run_fx(&["fx", "rate", "add", "--from-json", &path]));
        format!("D:{}", text(&rate, "oid"))
    };
    let usd_average = add_period_rate("fx-usd-average.json", "USD", "EUR", 105, "period_average");
    let eur_close = add_period_rate("fx-eur-close.json", "EUR", "USD", 90, "period_close");
    let eur_average = add_period_rate("fx-eur-average.json", "EUR", "USD", 80, "period_average");
    let remeasured = doc(&run_fx(&[
        "fx",
        "remeasure",
        "--period",
        "FY2026-P03",
        "--record-unit",
        "EUR",
        "--closing-rate",
        &closing_oid,
        "--average-rate",
        &usd_average,
    ]));
    assert_eq!(remeasured.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(
        text(&remeasured, "delta_remeasurement_gain_credit"),
        "5.00 USD"
    );
    let translated = doc(&run_fx(&[
        "fx",
        "translate",
        "--period",
        "FY2026-P03",
        "--reporting-unit",
        "EUR",
        "--closing-rate",
        &eur_close,
        "--average-rate",
        &eur_average,
    ]));
    assert_eq!(translated.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(text(&translated, "total_assets"), "90.00 EUR");
    assert_eq!(text(&translated, "translated_net_income"), "80.00 EUR");

    let reviewed = doc(&run_fx(&[
        "fx",
        "revalue",
        "--period",
        "FY2026-P03",
        "--account",
        "1200",
        "--rate",
        &closing_oid,
        "--key",
        "fx-event-revalue",
        "--review-only",
    ]));
    assert_eq!(text(&reviewed, "source_native_net"), "100.00 EUR");
    assert_eq!(text(&reviewed, "current_carrying_net"), "100.00 USD");
    assert_eq!(text(&reviewed, "delta"), "10.00 USD");
    run_fx(&[
        "fx",
        "revalue",
        "--review",
        text(&reviewed, "bytes"),
        "--digest",
        text(&reviewed, "review_digest"),
        "--yes",
    ]);
    let noop = doc(&run_fx(&[
        "fx",
        "revalue",
        "--period",
        "FY2026-P03",
        "--account",
        "1200",
        "--rate",
        &closing_oid,
        "--key",
        "fx-event-noop",
        "--yes",
    ]));
    assert_eq!(text(&noop, "current_carrying_net"), "110.00 USD");
    assert_eq!(text(&noop, "target_base_net"), "110.00 USD");

    // Importer previews use the retained rate and source document. Observe
    // their actual envelopes through the same census validator as the fold.
    let spot_oid = text(&spot, "oid");
    let evidence_oid = text(&fx_evidence, "oid");
    let customs_input = write(
        &dir,
        "fx-events-customs.json",
        &format!(r#"{{"foreign_invoice":"125.00 EUR","rate":"D:{spot_oid}"}}"#),
    );
    let customs = doc(&run_fx(&[
        "fx",
        "customs-basis",
        "--from-json",
        &customs_input,
    ]));
    assert_eq!(text(&customs, "customs_value"), "125.00 USD");
    let prepayment_input = write(
        &dir,
        "fx-events-prepayment.json",
        &format!(
            r#"{{"kind":"prepayment","date":"2026-03-05","key":"prepayment-events","description":"Supplier advance","evidence":["D:{evidence_oid}"],"prepayment_account":"1350","foreign_cash_account":"1010","conversion_account":"2991","foreign_amount":"25.00 EUR","rate":"D:{spot_oid}"}}"#
        ),
    );
    let prepayment = doc(&run_fx(&[
        "fx",
        "purchase",
        "--from-json",
        &prepayment_input,
    ]));
    assert_eq!(text(&prepayment, "carrying_base"), "25.00 USD");

    let landed_container = r#"{"container_id":"EVENTS-IMPORT","effective_date":"2026-03-05","lots":[
        {"lot_code":"A","quantity":1,"weight":3,"fob_value":"50.00 USD"},
        {"lot_code":"B","quantity":1,"weight":1,"fob_value":"50.00 USD"}
    ]}"#;
    let landed_rule = |version, basis| {
        format!(
            r#"{{"name":"events_freight","version":{version},"unit":"USD","inventory_account":"1400","lot_dimension":"lot","components":[{{"name":"freight","kind":"ocean_freight","clearing_account":"2050","value_spec":{{"kind":"declared_amount"}},"basis":"{basis}","allocation":{{"law":"LargestRemainder"}}}}]}}"#
        )
    };
    let freight_invoice = write(
        &dir,
        "fx-events-freight.txt",
        "Freight invoice for EVENTS-IMPORT",
    );
    let freight = doc(&run_fx(&[
        "document",
        "add",
        &freight_invoice,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]));
    let landed_inputs = format!(
        r#"[{{"component":"freight","source_document":"D:{}","amount":"10.00 USD"}}]"#,
        text(&freight, "oid")
    );
    let by_weight = landed_rule(1, "weight");
    let by_value = landed_rule(2, "value");
    let evaluate = write(
        &dir,
        "fx-events-landed-cost.json",
        &format!(
            r#"{{"container":{landed_container},"rule":{by_weight},"inputs":{landed_inputs}}}"#
        ),
    );
    let evaluated = doc(&run_fx(&["rule", "landed-cost", "--from-json", &evaluate]));
    assert_eq!(text(&evaluated, "total_capitalized"), "10.00 USD");
    let backtest = write(
        &dir,
        "fx-events-landed-backtest.json",
        &format!(
            r#"{{"mode":"backtest","container":{landed_container},"rules":[{by_weight},{by_value}],"inputs":{landed_inputs}}}"#
        ),
    );
    let backtested = doc(&run_fx(&["rule", "landed-cost", "--from-json", &backtest]));
    assert_eq!(int(&backtested, "versions_count"), Some(2));

    // Native controls expose definition and reconciliation events through
    // the same registry-checked binary. Populated histories are covered by
    // the dedicated subledger integration tests.
    let subledger_book = dir.join("native-subledger-events-book");
    let mut run_subledger = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&subledger_book), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run_subledger(&["book", "create", "--name", "Native subledger events"]);
    let subledger_chart = write(
        &dir,
        "native-subledger-chart.json",
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"}]}"#,
    );
    run_subledger(&["chart", "import", &subledger_chart]);
    run_subledger(&[
        "subledger",
        "add",
        "AR",
        "--control",
        "1200",
        "--kind",
        "receivables",
    ]);
    run_subledger(&["subledger", "list"]);
    run_subledger(&["subledger", "show", "AR"]);
    let reconciled = doc(&run_subledger(&[
        "subledger",
        "verify",
        "AR",
        "--as-of",
        "2026-03-31",
    ]));
    assert_eq!(reconciled.get("reconciled"), Some(&Json::Bool(true)));

    // An approved recurring schedule's life cycle and a reviewed external
    // feed, each event through the binary. Their histories are covered by
    // tests/recurring.rs and tests/subledger/external.rs.
    let feed_book = dir.join("recurring-and-feed-events-book");
    let mut run_feed = |args: &[&str]| -> Json {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&feed_book), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        doc(&out)
    };
    run_feed(&[
        "book",
        "create",
        "--name",
        "Recurring and feed events",
        "--opening-date",
        "2026-01-01",
        "--time-zone",
        "UTC",
    ]);
    let feed_chart = write(
        &dir,
        "feed-chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    );
    run_feed(&["chart", "import", &feed_chart]);
    run_feed(&["period", "create", "--fiscal-year", "2026"]);
    run_feed(&["period", "open", "FY2026-P03"]);
    let vendor = write(
        &dir,
        "feed-vendor.json",
        r#"{"code":"V-1","kind":"Vendor","name":"V-1"}"#,
    );
    run_feed(&["party", "add", &vendor]);
    let lease = write(&dir, "lease.txt", "Reviewed lease: monthly rent 50.00 USD.");
    let lease = run_feed(&[
        "document",
        "add",
        &lease,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
    ]);
    let template = write(
        &dir,
        "rent-template.json",
        &format!(
            r#"{{"effective_date":"2026-03-31","description":"Monthly rent","idempotency_key":"rent-template","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#,
            text(&lease, "oid")
        ),
    );
    let rent_plan = dir.join("rent.plan").display().to_string();
    let planned = run_feed(&[
        "schedule",
        "recurring",
        "create",
        "rent",
        "--template",
        &template,
        "--every-months",
        "1",
        "--month-end",
        "ClampToMonthEnd",
        "--end",
        "2026-12-31",
        "--dry-run",
        "--plan-out",
        &rent_plan,
    ]);
    let approval = run_feed(&[
        "approve",
        "--proposal",
        text(&planned, "proposal_digest"),
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&feed_book, "controller"),
    ]);
    run_feed(&[
        "schedule",
        "recurring",
        "create",
        "rent",
        "--plan",
        &rent_plan,
        "--approval",
        text(&approval, "approval_vid"),
    ]);
    assert_eq!(
        arr(&run_feed(&["schedule", "recurring", "list"]), "schedules").len(),
        1
    );
    // The rent waits in the list of scheduled work too (fa-r8zg.37).
    assert!(!arr(&run_feed(&["schedule", "list"]), "scheduled").is_empty());
    let stopped = run_feed(&[
        "schedule",
        "recurring",
        "cancel",
        "rent",
        "--reason",
        "lease ended",
    ]);
    let cancelled_at = int(&stopped, "recorded_at").unwrap().to_string();
    for (operation, items) in [
        ("dry-run", "charges"),
        ("fx-rates", "scopes"),
        ("bank-coverage", "manifest_oids"),
    ] {
        let report = run_feed(&[
            "close",
            operation,
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &cancelled_at,
        ]);
        assert_eq!(text(&report, "period"), "FY2026-P03");
        assert!(arr(&report, items).is_empty());
    }
    run_feed(&[
        "close",
        "dry-run",
        "--include-recurring",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &cancelled_at,
    ]);
    let batch = write(
        &dir,
        "feed-batch.json",
        &format!(
            r#"{{"feed":"vendor-ap","batch_key":"events-001","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"100.00 USD"}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"100.00 USD","party":"V-1"}}]}}"#,
            "01".repeat(32),
            "02".repeat(32),
        ),
    );
    let detail = dir.join("feed-detail.bin").display().to_string();
    let prepared = run_feed(&["subledger", "detail", "--input", &batch, "--out", &detail]);
    let workpaper = run_feed(&[
        "document",
        "add",
        &detail,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]);
    let workpaper = text(&workpaper, "oid").to_string();
    run_feed(&["attest", "review", &workpaper, "--as", "reviewer"]);
    let posted = run_feed(&[
        "subledger",
        "feed",
        "--document",
        &format!("D:{workpaper}"),
        "--date",
        "2026-03-15",
        "--key",
        "events-feed",
    ]);
    let verified = run_feed(&["subledger", "verify-feed", text(&posted, "vid")]);
    assert_eq!(verified.get("reconciled"), Some(&Json::Bool(true)));
    let fed = run_feed(&[
        "subledger",
        "reconcile-feed",
        "vendor-ap",
        "--control",
        "2000",
        "--as-of",
        "2026-03-31",
    ]);
    assert_eq!(fed.get("reconciled"), Some(&Json::Bool(true)));
    // The payables credit belongs to the vendor dimension. Resolve it
    // independently of the posted batch, just as a source extract would.
    let parties = run_feed(&["party", "list"]);
    let vendor = arr(&parties, "parties")
        .iter()
        .find(|party| text(party, "code") == "V-1")
        .unwrap();
    let manifest_input = write(
        &dir,
        "events-feed-parent.json",
        &format!(
            r#"{{"feed":"vendor-ap","extract_id":"march","from":"2026-03-01","through":"2026-03-31","detail_rows":2,
        "children":[{{"batch_key":"events-001","doc_commit":"{}"}}],
        "totals":[{{"account":"6000","debits":"100.00 USD","credits":"0.00 USD"}},
                   {{"account":"2000","debits":"0.00 USD","credits":"100.00 USD",
                     "dimension_set":[{{"dimension":{},"value":"{}"}}]}}]}}"#,
            text(&prepared, "doc_commit"),
            int(vendor, "dimension_id").unwrap(),
            text(vendor, "dimension_value_vid")
        ),
    );
    let path = dir.join("feed-parent.bin").display().to_string();
    let parent = run_feed(&[
        "subledger",
        "manifest",
        "--input",
        &manifest_input,
        "--out",
        &path,
    ]);
    let retained = run_feed(&[
        "document",
        "add",
        &path,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
        "--mime",
        text(&parent, "mime"),
    ]);
    let oid = text(&retained, "oid");
    run_feed(&["attest", "review", oid, "--as", "reviewer"]);
    let verified = run_feed(&["subledger", "verify-manifest", oid]);
    assert_eq!(text(&verified, "status"), "complete");
    assert_eq!(int(&verified, "actual_rows"), Some(2));

    // A consolidation needs a book of two legal entities.
    let group = dir.join("group");
    let chart = write(
        &dir,
        "group-chart.json",
        r#"{"accounts":[
        {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
        {"code":"1500","name":"Equipment","type":"Asset","unit":"USD"},
        {"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]}
    ]}"#,
    );
    let mut run_group = |args: &[&str]| -> Json {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(group.as_path()), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        doc(&out)
    };
    run_group(&[
        "book", "create", "--name", "Group Co", "--entity", "A:Alpha", "--entity", "B:Beta",
    ]);
    run_group(&["chart", "import", &chart]);
    run_group(&["period", "create", "--fiscal-year", "2026"]);
    run_group(&["consolidate", "--period", "FY2026-P03"]);
    run_group(&["period", "open", "FY2026-P01"]);
    run_group(&[
        "party",
        "relate",
        "A",
        "B",
        "--kind",
        "owns",
        "--basis",
        "equity_voting",
        "--valid-from",
        "2026-01-01",
        "--pct",
        "1/1",
    ]);
    let support = write(
        &dir,
        "allocation.txt",
        "Acquisition-date equipment valuation",
    );
    let evidence = run_group(&[
        "document",
        "add",
        &support,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]);
    let allocation = write(
        &dir,
        "allocation.json",
        &format!(
            r#"{{"parent":"A","subsidiary":"B","acquisition_date":"2026-01-01","ownership_bps":10000,
        "consideration":"125.00 USD","historical_equity":"100.00 USD","goodwill":"0.00 USD",
        "components":[{{"entity":"B","account":"1500","side":"debit","amount":"25.00 USD","label":"Equipment step-up"}}],
        "evidence":"D:{}"}}"#,
            text(&evidence, "oid")
        ),
    );
    let recorded = run_group(&["entity", "acquisition-allocation", &allocation]);
    assert_eq!(recorded.get("already_recorded"), Some(&Json::Bool(false)));
    let listed = run_group(&["entity", "acquisition-allocations"]);
    assert_eq!(arr(&listed, "allocations").len(), 1);

    // fa-doa9: a regulatory schedule needs the chart it maps by code.
    let bank = dir.join("bank");
    for args in [
        vec!["book", "create", "--name", "Bank Co"],
        vec!["chart", "import", "--template", "us-bank-call-report"],
        vec!["period", "create", "--fiscal-year", "2026"],
        vec![
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            "RC",
            "--quarter",
            "2026Q1",
            "--for",
            "FY2026-P03",
        ],
    ] {
        let mut argv = args.clone();
        argv.push("--json");
        let (code, out, err) = fa(Some(bank.as_path()), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
    }

    // fa-qh60: an approved company layout through the CLI: template, define,
    // two independent approvals, activate, then the native and functional
    // custom statements.
    let layout = dir.join("company-layout-events-book");
    let mut run_layout = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(layout.as_path()), &argv);
        assert_eq!(code, 0, "args={argv:?}\n{out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run_layout(&["book", "create", "--name", "Layout Co"]);
    run_layout(&["chart", "import", "--template", "us-gaap-smb"]);
    run_layout(&["period", "create", "--fiscal-year", "2026"]);
    run_layout(&["period", "open", "FY2026-P03"]);
    let layout_evidence = source_doc(&dir, &layout);
    let layout_sale = write(
        &dir,
        "layout-sale.json",
        r#"{"effective_date":"2026-03-14","idempotency_key":"layout-sale","legs":[{"side":"debit","account":"1200","amount":"10.00 USD"},{"side":"credit","account":"4000","amount":"10.00 USD"}]}"#,
    );
    run_layout(&[
        "post",
        "--intent",
        &layout_sale,
        "--evidence",
        &layout_evidence,
    ]);
    let template_path = dir.join("company-income-template.toml");
    run_layout(&[
        "statement",
        "template",
        "--definition",
        "income-statement",
        "--out",
        template_path.to_str().unwrap(),
    ]);
    let template = std::fs::read_to_string(&template_path)?;
    assert!(
        template.contains("\nname = \"income-statement\"\n"),
        "{template}"
    );
    let company = write(
        &dir,
        "company-income.toml",
        &template.replacen(
            "\nname = \"income-statement\"\n",
            "\nname = \"company-income\"\n",
            1,
        ),
    );
    let layout_plan = dir.join("company-income.plan").display().to_string();
    let review = run_layout(&[
        "statement",
        "define",
        "--file",
        &company,
        "--from",
        "2026-01-01",
        "--key",
        "company-income-v1",
        "--plan-out",
        &layout_plan,
    ]);
    let proposal = field(&review, "proposal_digest")
        .expect("a define review names its proposal")
        .to_string();
    let first = run_layout(&[
        "approve",
        "--proposal",
        &proposal,
        "--as",
        "layout-reviewer-a",
        "--sign-key",
        &signing_key(&layout, "layout-reviewer-a"),
    ]);
    let second = run_layout(&[
        "approve",
        "--proposal",
        &proposal,
        "--as",
        "layout-reviewer-b",
        "--sign-key",
        &signing_key(&layout, "layout-reviewer-b"),
    ]);
    let first = field(&first, "approval_vid").unwrap().to_string();
    let second = field(&second, "approval_vid").unwrap().to_string();
    run_layout(&[
        "statement",
        "activate",
        "--plan",
        &layout_plan,
        "--approval",
        &first,
        "--approval",
        &second,
    ]);
    run_layout(&[
        "statement",
        "custom",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
    ]);
    run_layout(&[
        "statement",
        "custom",
        "--definition",
        "company-income",
        "--for",
        "FY2026-P03",
        "--functional",
    ]);

    // Source matching must emit its registered event through real document
    // intake and comparison, not by inserting a fabricated coverage name.
    let matching_book = dir.join("matching-events-book");
    let mut run_matching = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&matching_book), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run_matching(&["book", "create", "--name", "Purchase matching events"]);
    let [purchase_order, receipt, invoice] = retained_purchase_sources(&dir, &matching_book);
    let matched = doc(&run_matching(&[
        "match",
        "three-way",
        "--purchase-order",
        &purchase_order,
        "--receiving-report",
        &receipt,
        "--invoice-document",
        &invoice,
        "--item",
        "SKU-1",
    ]));
    assert_eq!(text(&matched, "verdict"), "matched");
    assert_eq!(text(&matched, "invoice_total"), "10.00 USD");
    assert_eq!(matched.get("confirmed"), Some(&Json::Bool(false)));

    let complete = doc(&run_matching(&[
        "match",
        "three-way",
        "--purchase-order",
        &purchase_order,
        "--receiving-report",
        &receipt,
        "--invoice-document",
        &invoice,
        "--all-items",
    ]));
    assert_eq!(int(&complete, "matched_count"), Some(1));
    assert_eq!(int(&complete, "exception_count"), Some(0));

    exercise_retention_events(&dir, &matching_book, &invoice, &mut run_matching);

    // The layout book has posted activity. Compare it to its adjustment layer
    // at the same reporting period using the retained parent anchor.
    run_matching(&["chart", "import", "--template", "us-gaap-smb"]);
    run_matching(&["period", "create", "--fiscal-year", "2026"]);
    let parent = layout.to_str().unwrap();
    run_matching(&[
        "recon",
        "anchor",
        "--parent-book",
        parent,
        "--grant",
        "schema_change",
    ]);
    run_matching(&[
        "recon",
        "book-to-book",
        "--period",
        "FY2026-P03",
        "--parent-book",
        parent,
    ]);

    // Lot policy, lot disposal and asset-cost schedules emit their registered
    // events through the real commands (083e1ccde, 23bd97ee1, f267b9a8b).
    let assets_book = dir.join("lots-and-assets-events-book");
    let mut run_assets = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, err) = fa(Some(&assets_book), &argv);
        assert_eq!(code, 0, "{argv:?}: {out}\n{err}");
        seen.extend(check_robot_output(&argv, code, &out));
        out
    };
    run_assets(&["book", "create", "--name", "Lot and asset events"]);
    let assets_chart = write(
        &dir,
        "lots-assets-chart.json",
        r#"{"accounts":[
        {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
        {"code":"1100","name":"Receivables","type":"Asset","unit":"USD"},
        {"code":"1400","name":"Inventory","type":"Asset","unit":"any"},
        {"code":"1410","name":"Scrap","type":"Asset","unit":"any"},
        {"code":"1498","name":"Scrap quantity offset","type":"Equity","unit":"KG"},
        {"code":"1499","name":"Quantity offset","type":"Equity","unit":"SHARE"},
        {"code":"1500","name":"Equipment","type":"Asset","unit":"USD"},
        {"code":"1590","name":"Accumulated cost","type":"Asset","normal_balance":"credit","unit":"USD"},
        {"code":"2300","name":"Deferred revenue","type":"Liability","unit":"USD"},
        {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
        {"code":"5100","name":"Cost of goods sold","type":"Expense","unit":"USD"},
        {"code":"6100","name":"Depreciation","type":"Expense","unit":"USD"}
    ]}"#,
    );
    run_assets(&["chart", "import", &assets_chart]);
    run_assets(&["period", "create", "--fiscal-year", "2026"]);
    run_assets(&["period", "open", "FY2026-P01"]);
    run_assets(&["period", "open", "FY2026-P02"]);
    let assets_evidence = format!("D:{}", source_doc(&dir, &assets_book));
    let funding = write(
        &dir,
        "events-prepay.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"events-prepay","legs":[
        {"side":"debit","account":"1000","amount":"1.00 USD"},
        {"side":"credit","account":"2300","amount":"1.00 USD"}
    ]}"#,
    );
    let prepaid = run_assets(&["post", "--intent", &funding, "--evidence", &assets_evidence]);
    let forecast = doc(&run_assets(&[
        "schedule",
        "recognize",
        "--account",
        "2300",
        "--source",
        field(&prepaid, "vid").unwrap(),
        "--leg",
        "1",
        "--start",
        "2026-01-31",
        "--end",
        "2026-02-02",
    ]));
    assert_eq!(arr(&forecast, "periods").len(), 2);
    let progress = doc(&run_assets(&[
        "schedule",
        "recognize",
        "--account",
        "2300",
        "--source",
        field(&prepaid, "vid").unwrap(),
        "--leg",
        "1",
        "--start",
        "2026-01-31",
        "--end",
        "2026-02-02",
        "--progress",
        "--revenue",
        "4000",
    ]));
    assert_eq!(text(&progress, "revenue"), "4000");
    run_assets(&["chart", "lot-policy", "show", "--account", "1400"]);
    let lot_policy = |account: &'static str, key: &'static str| {
        [
            "chart",
            "lot-policy",
            "set",
            "--account",
            account,
            "--law",
            "FIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-01-01",
            "--key",
            key,
        ]
    };
    // An account limit changes only with someone else's approval.
    let limit = doc(&run_assets(&[
        "chart",
        "limit",
        "set",
        "1500",
        "--lower",
        "0.00",
        "--reason",
        "equipment never carries a credit balance",
        "--review-only",
    ]));
    let limit_approval = doc(&run_assets(&[
        "approve",
        "--review",
        text(&limit, "bytes"),
        "--digest",
        text(&limit, "review_digest"),
        "--as",
        "controller",
        "--sign-key",
        &signing_key(&assets_book, "controller"),
    ]));
    run_assets(&[
        "chart",
        "limit",
        "set",
        "--review",
        text(&limit, "bytes"),
        "--digest",
        text(&limit, "review_digest"),
        "--approval",
        text(&limit_approval, "approval_vid"),
    ]);
    run_assets(&["chart", "limit", "show", "1500"]);
    let shares = lot_policy("1400", "events-lot-policy");
    run_assets(&[&shares[..], &["--review-only"][..]].concat());
    run_assets(&shares);
    let lots = write(
        &dir,
        "events-lots.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"events-lots","legs":[
        {"side":"debit","account":"1400","amount":"10.000000 SHARE"},
        {"side":"credit","account":"1499","amount":"10.000000 SHARE"},
        {"side":"debit","account":"1400","amount":"100.00 USD"},
        {"side":"credit","account":"1000","amount":"100.00 USD"}
    ]}"#,
    );
    run_assets(&["post", "--intent", &lots, "--evidence", &assets_evidence]);
    run_assets(&lot_policy("1410", "events-scrap-policy"));
    let scrap = write(
        &dir,
        "events-scrap.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"events-scrap","legs":[
        {"side":"debit","account":"1410","amount":"10.000000 KG"},
        {"side":"credit","account":"1498","amount":"10.000000 KG"},
        {"side":"debit","account":"1410","amount":"100.00 USD"},
        {"side":"credit","account":"1000","amount":"100.00 USD"}
    ]}"#,
    );
    let posted = run_assets(&["post", "--intent", &scrap, "--evidence", &assets_evidence]);
    let quote = write(
        &dir,
        "events-quote.json",
        &format!(
            r#"{{"account":"1410","acquisition":"{}","quantity_ordinal":0,"quantity_unit":"KG","currency":"USD",
        "rate_num":"267","rate_den":"20","as_of":"2026-01-31","retrieved_at_ns":1,"source":"January settlement"}}"#,
            field(&posted, "vid").unwrap()
        ),
    );
    let rate = doc(&run_assets(&[
        "fx",
        "commodity",
        "rate",
        "add",
        "--from-json",
        &quote,
    ]));
    let oid = format!("D:{}", text(&rate, "oid"));
    let mark = doc(&run_assets(&[
        "fx",
        "commodity",
        "remeasure",
        "--rate",
        &oid,
    ]));
    assert_eq!(text(&mark, "market_value"), "133.50 USD");
    let scenario_customer = write(
        &dir,
        "scenario-invoice-customer.json",
        r#"{"code":"SCENARIO-CUSTOMER","kind":"Customer","name":"Counterfactual customer"}"#,
    );
    run_assets(&["party", "add", &scenario_customer]);
    run_assets(&["scenario", "fork", "inventory-invoice-events"]);
    let scenario_invoice = run_assets(&[
        "invoice",
        "--scenario",
        "inventory-invoice-events",
        "--party",
        "SCENARIO-CUSTOMER",
        "--number",
        "SCENARIO-EVENT-1",
        "--date",
        "2026-01-15",
        "--receivable",
        "1100",
        "--revenue",
        "4000",
        "--line",
        "qty=3 unit_price=\"25.00 USD\" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=FIFO",
        "--evidence",
        &assets_evidence,
    ]);
    assert_eq!(
        field(&scenario_invoice, "event"),
        Some("scenario_batch_run")
    );
    let scenario_invoice = doc(&scenario_invoice);
    assert_eq!(int(&scenario_invoice, "ordinal"), Some(1));
    assert_eq!(arr(&scenario_invoice, "members").len(), 2);
    assert_eq!(scenario_invoice.get("rehearsed"), Some(&Json::Bool(true)));
    run_assets(&[
        "dispose",
        "--account",
        "1400",
        "--quantity",
        "3.000000 SHARE",
        "--quantity-offset",
        "1499",
        "--cost-offset",
        "5100",
        "--date",
        "2026-01-15",
        "--key",
        "events-disposal",
        "--evidence",
        &assets_evidence,
        "--review-only",
    ]);
    let equipment = write(
        &dir,
        "events-equipment.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"events-equipment","legs":[
        {"side":"debit","account":"1500","amount":"100.00 USD"},
        {"side":"credit","account":"1000","amount":"100.00 USD"}
    ]}"#,
    );
    let acquired = doc(&run_assets(&[
        "post",
        "--intent",
        &equipment,
        "--evidence",
        &assets_evidence,
    ]));
    let acquisition = text(&acquired, "vid").to_string();
    let schedule = [
        "schedule",
        "asset",
        "create",
        "events-press",
        "--kind",
        "depreciation",
        "--acquisition",
        acquisition.as_str(),
        "--leg",
        "0",
        "--first-period",
        "FY2026-P01",
        "--periods",
        "1",
        "--salvage",
        "0.00 USD",
        "--expense",
        "6100",
        "--accumulated",
        "1590",
        "--rounding-law",
        "HalfEven",
        "--date",
        "2026-01-05",
        "--key",
        "events-press",
    ];
    run_assets(&[&schedule[..], &["--review-only"][..]].concat());
    run_assets(&schedule);
    run_assets(&["schedule", "asset", "list"]);
    let capacity = write(
        &dir,
        "events-consumption.json",
        r#"{"remaining_capacity":"12 YD3","periods":[{"period":"FY2026-P01","consumed":"12 YD3"}]}"#,
    );
    let usage = doc(&run_assets(&[
        "schedule",
        "asset",
        "consumption",
        "events-press",
        "--from-json",
        &capacity,
    ]));
    assert_eq!(text(&usage, "remaining_depreciable"), "0.00 USD");
    let charge = |period: &'static str, key: &'static str| {
        [
            "depreciate",
            "--schedule",
            "events-press",
            "--period",
            period,
            "--key",
            key,
            "--evidence",
        ]
    };
    // A one-period life: the first period's charge is reviewed, then posted;
    // the second period has nothing left to recognize.
    run_assets(
        &[
            &charge("FY2026-P01", "events-charge-review")[..],
            &[assets_evidence.as_str(), "--review-only"][..],
        ]
        .concat(),
    );
    run_assets(
        &[
            &charge("FY2026-P01", "events-charge")[..],
            &[assets_evidence.as_str()][..],
        ]
        .concat(),
    );
    run_assets(
        &[
            &charge("FY2026-P02", "events-charge-noop")[..],
            &[assets_evidence.as_str()][..],
        ]
        .concat(),
    );
    run_assets(&["schedule", "asset", "register"]);

    // fa-r8zg.56: a book whose last confirmed clock record is more than a
    // year old waits for a person to confirm the gap.
    let dormant = dir.join("dormant");
    let mut run_dormant = |args: &[&str]| -> (i32, String) {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (code, out, _) = fa(Some(dormant.as_path()), &argv);
        seen.extend(check_robot_output(&argv, code, &out));
        (code, out)
    };
    let (code, out) = run_dormant(&[
        "book",
        "create",
        "--name",
        "Dormant Co",
        "--time-zone",
        "UTC",
    ]);
    assert_eq!(code, 0, "{out}");
    record_old_tick(&dormant, "2025-06-01T12:00:00Z");
    // The sweep records this host's clock, which reveals the gap.
    run_dormant(&["sweep", "now"]);
    let (code, out) = run_dormant(&[
        "schedule",
        "confirm-clock",
        "--reason",
        "The company was dormant",
        "--as",
        "alice",
        "--yes",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(int(&doc(&out), "gap_days") > Some(366), "{out}");

    // The daemon's frames and its own output are fad's to emit (crates/fad tests).
    let declared: BTreeSet<String> = reg
        .events
        .iter()
        .map(|e| e.name.clone())
        .filter(|name| !reg.daemon.events.contains(name))
        .collect();
    assert_eq!(
        seen, declared,
        "every declared event is emitted, and nothing undeclared is"
    );
    Ok(())
}

/// A chart row's `normal_balance` makes a contra account (accumulated
/// depreciation) credit-normal; omitted, the type's side holds; any other
/// value is refused before anything is installed.
#[test]
fn chart_import_reads_a_contra_accounts_normal_balance() -> std::io::Result<()> {
    let dir = tmp("contra-chart")?;
    let book = dir.join("book");
    let (code, out, err) = fa(
        Some(&book),
        &["book", "create", "--name", "Contra Co", "--json"],
    );
    assert_eq!(code, 0, "{out}\n{err}");
    let sideways = write(
        &dir,
        "sideways.json",
        r#"{"accounts":[{"code":"1590","name":"Accumulated","type":"Asset","normal_balance":"sideways","unit":"USD"}]}"#,
    );
    let (code, out, _) = fa(Some(&book), &["chart", "import", &sideways, "--json"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("normal_balance"), "{out}");
    let (code, out, _) = fa(Some(&book), &["chart", "show", "1590", "--json"]);
    assert_eq!(code, 3, "a refused chart installs nothing: {out}");
    assert_eq!(text(&doc(&out), "refusal_id"), "FA-REF-004", "{out}");
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[
        {"code":"1500","name":"Equipment","type":"Asset","unit":"USD"},
        {"code":"1590","name":"Accumulated depreciation","type":"Asset","normal_balance":"credit","unit":"USD"},
        {"code":"3900","name":"Treasury stock","type":"Equity","normal_balance":"debit","unit":"USD"}
    ]}"#,
    );
    let (code, out, err) = fa(Some(&book), &["chart", "import", &chart, "--json"]);
    assert_eq!(code, 0, "{out}\n{err}");
    for (account, side) in [("1500", "debit"), ("1590", "credit"), ("3900", "debit")] {
        let (code, out, err) = fa(Some(&book), &["chart", "show", account, "--json"]);
        assert_eq!(code, 0, "{out}\n{err}");
        let shown = doc(&out).get("account").cloned().unwrap_or(Json::Null);
        assert_eq!(text(&shown, "normal_side"), side, "{account}: {out}");
    }
    Ok(())
}

#[test]
fn balance_bounds_refuse_breaches_and_availability_verifies_by_refold() -> std::io::Result<()> {
    let dir = tmp("limits")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Limit Co", "--json"]);

    // A bound is an exact string in the account's single unit.
    for (name, chart, needle) in [
        (
            "any.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"any","lower_bound":"0.00"}]}"#,
            "single unit",
        ),
        (
            "number.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD","lower_bound":0}]}"#,
            "decimal string",
        ),
        (
            "scale.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD","lower_bound":"0.001"}]}"#,
            "lower_bound",
        ),
    ] {
        let path = write(&dir, name, chart);
        let (code, out, _) = fa(Some(&book), &["chart", "import", &path, "--json"]);
        assert_eq!(code, 2, "{name}: {out}");
        assert!(out.contains(needle), "{name}: {out}");
    }
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD","lower_bound":"0.00"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    let listed = doc(&ok(&["chart", "list", "--json"]));
    let account = |code: &str| {
        arr(&listed, "accounts")
            .iter()
            .find(|a| text(a, "code") == code)
            .cloned()
            .unwrap_or(Json::Null)
    };
    assert_eq!(text(&account("1000"), "lower_bound"), "0.00 USD");
    assert_eq!(account("1000").get("upper_bound"), Some(&Json::Null));
    assert_eq!(account("6000").get("lower_bound"), Some(&Json::Null));
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);

    let intent = |name: &str, key: &str, debit: &str, credit: &str, amount: &str| {
        write(
            &dir,
            name,
            &format!(
                r#"{{"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        )
    };
    let sale = intent("sale.json", "sale", "1000", "4000", "100.00");
    ok(&["post", "--intent", &sale, "--evidence", &ev, "--json"]);
    // Cash may not go below its bound: 100 - 150 < 0.
    let big = intent("big.json", "big", "6000", "1000", "150.00");
    let (code, out, err) = fa(
        Some(&book),
        &["post", "--intent", &big, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-090"), "{out}");
    let rent = intent("rent.json", "rent", "6000", "1000", "60.00");
    let posted_rent = ok(&["post", "--intent", &rent, "--evidence", &ev, "--json"]);
    // Correct the rent to 50.00: a Reversal (+60.00 to cash) and a
    // Replacement (-50.00) both move the limited cell, and the refold must
    // count the Replacement too, not only Original/Adjusting/Reversal.
    let rent_vid = field(&posted_rent, "vid").unwrap_or_default().to_string();
    let corrected = write(
        &dir,
        "rent-corrected.json",
        r#"{"description":"rent, corrected","legs":[{"side":"debit","account":"6000","amount":"50.00 USD"},{"side":"credit","account":"1000","amount":"50.00 USD"}]}"#,
    );
    ok(&[
        "reverse",
        &rent_vid,
        "--reason",
        "WrongAmount",
        "--replace-with",
        &corrected,
        "--evidence",
        &ev,
        "--json",
    ]);
    // A reservation is an outflow too: 50 available, 60 is refused, 30 holds.
    let hold = intent("hold.json", "hold", "6000", "1000", "60.00");
    let (code, out, _) = fa(
        Some(&book),
        &["reserve", "--intent", &hold, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-090"), "{out}");
    let small = intent("small.json", "small", "6000", "1000", "30.00");
    ok(&["reserve", "--intent", &small, "--evidence", &ev, "--json"]);

    let verified = doc(&ok(&["verify", "availability", "--json"]));
    assert_eq!(int(&verified, "accounts_checked"), Some(1));
    assert!(arr(&verified, "drift").is_empty());
    let cash = arr(&verified, "accounts")
        .first()
        .cloned()
        .unwrap_or(Json::Null);
    assert_eq!(
        (
            text(&cash, "account"),
            text(&cash, "normal"),
            text(&cash, "lower_bound"),
            text(&cash, "net"),
            text(&cash, "pending_out"),
            text(&cash, "pending_in"),
        ),
        (
            "1000",
            "debit",
            "0.00 USD",
            "50.00 USD",
            "30.00 USD",
            "0.00 USD"
        )
    );
    assert_eq!(cash.get("upper_bound"), Some(&Json::Null));
    let human = ok(&["verify", "availability"]);
    assert!(human.contains("1 limited accounts"), "{human}");
    Ok(())
}

#[test]
fn explain_balance_resolves_the_account_as_known_at_the_requested_sequence() -> std::io::Result<()>
{
    let dir = tmp("explain-history")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "History Co", "--json"]);
    // Periods first: at this sequence the chart does not exist yet.
    let created = doc(&ok(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--json",
    ]));
    let before_chart = int(&created, "recorded_at").unwrap_or(-1).to_string();
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    let installed = doc(&ok(&["chart", "import", &chart, "--json"]));
    let with_chart = int(&installed, "recorded_at").unwrap_or(-1).to_string();
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    let rent = write(
        &dir,
        "rent.json",
        r#"{"effective_date":"2026-03-15","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#,
    );
    ok(&["post", "--intent", &rent, "--evidence", &ev, "--json"]);

    // As known before the chart, Cash does not exist: refused with the
    // sequence it does exist from, never described with today's metadata.
    let (code, out, err) = fa(
        Some(&book),
        &[
            "explain",
            "balance",
            "1000",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &before_chart,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-004", "{out}");
    assert!(
        text(&refused, "message").contains(&format!("as known at {before_chart}"))
            && text(&refused, "fix").contains(&format!("--as-known-at {with_chart}")),
        "{out}"
    );
    // Positive control: as known at the chart's installation the account
    // exists, with today's posting not yet recorded.
    let then = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &with_chart,
        "--json",
    ]));
    assert_eq!(
        (text(&then, "name"), text(&then, "type")),
        ("Cash", "Asset")
    );
    assert_eq!(
        int(&then, "known_at").map(|n| n.to_string()),
        Some(with_chart)
    );
    assert!(arr(&then, "contributions").is_empty() && arr(&then, "cells").is_empty());
    let now = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--json",
    ]));
    assert_eq!(arr(&now, "contributions").len(), 1);
    Ok(())
}

#[test]
fn human_explain_shows_released_only_history_and_an_untouched_account_is_empty()
-> std::io::Result<()> {
    let dir = tmp("released")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Released Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    let ev = source_doc(&dir, &book);
    // Reserve 80, then void it: the hold's legs are released, nothing posts.
    let hold = write(
        &dir,
        "hold.json",
        r#"{"effective_date":"2026-03-12","idempotency_key":"hold","legs":[{"side":"debit","account":"6000","amount":"80.00 USD"},{"side":"credit","account":"1000","amount":"80.00 USD"}]}"#,
    );
    let held = doc(&ok(&[
        "reserve",
        "--intent",
        &hold,
        "--evidence",
        &ev,
        "--json",
    ]));
    let hold_vid = text(&held, "vid").to_string();
    let void = write(
        &dir,
        "void.json",
        &format!(
            r#"{{"resolves":"{hold_vid}","disposition":"voids","effective_date":"2026-03-21","idempotency_key":"void"}}"#
        ),
    );
    let voided = doc(&ok(&["resolve", "--intent", &void, "--yes", "--json"]));
    let void_at = int(&voided, "recorded_at").unwrap_or(-1);

    let ex = doc(&ok(&[
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--json",
    ]));
    assert!(arr(&ex, "cells").is_empty(), "nothing posted or pending");
    let legs = arr(&ex, "contributions");
    assert_eq!(legs.len(), 1);
    assert_eq!(
        (text(&legs[0], "column"), int(&legs[0], "released_at")),
        ("released", Some(void_at))
    );
    assert_eq!(int(&ex, "last_changed_at"), Some(void_at));

    // Human mode shows the same released leg and history, never "no legs".
    let human = ok(&["explain", "balance", "1000", "--period", "FY2026-P03"]);
    assert!(!human.contains("no legs on this account"), "{human}");
    assert!(
        human.contains("every leg below is a released reservation")
            && human.contains(&hold_vid)
            && human.contains(&format!("released at {void_at}"))
            && human.contains(&format!("last changed at recorded sequence {void_at}")),
        "{human}"
    );
    // Control: an account no leg touched in the period is empty, exit 0.
    let empty = ok(&["explain", "balance", "1000", "--period", "FY2026-P04"]);
    assert!(
        empty.contains("no legs on this account in FY2026-P04") && !empty.contains("contributions"),
        "{empty}"
    );
    Ok(())
}

/// Every policy refusal's fix names only verbs and flags this build
/// registers (fa-llx, review D-L1): a fix an agent copies must run. One
/// instance of every `fa_policy::Denial` variant; each `fa <verb>` must be a
/// registered verb, and each `--flag` a global flag or switch or one some verb
/// accepts. The match below is exhaustive, so a new variant fails to compile
/// until it is listed here.
#[test]
fn policy_refusal_fixes_name_only_registered_verbs_and_flags() {
    use fa_policy::{Denial, Op, Profile};
    use fgdb_types::{CommitSeq, VId};
    let reg = registry().expect("verbs.toml");
    let rule = || "adjusting-closed".to_string();
    let all = vec![
        Denial::NotHolder {
            holder: VId(1),
            principal: VId(2),
        },
        Denial::MissingOp {
            op: Op::PostClosed,
            what: "posting".into(),
        },
        Denial::AgentOnTrunk,
        Denial::Expired {
            expires_at: CommitSeq(3),
            at: CommitSeq(4),
        },
        Denial::CeilingExceeded {
            leg: 0,
            unit: fa_money::UnitId(0),
            mantissa: 2,
            ceiling: 1,
        },
        Denial::UnboundedUnit {
            leg: 0,
            unit: fa_money::UnitId(1),
        },
        Denial::SelfApproval {
            rule: rule(),
            approver: VId(1),
        },
        Denial::DuplicateApprover {
            rule: rule(),
            approver: VId(1),
        },
        Denial::SharedSigningKey {
            rule: rule(),
            approver: VId(1),
            other: VId(2),
        },
        Denial::CasePreparer {
            rule: rule(),
            approver: VId(1),
        },
        Denial::SharedSessionLineage {
            rule: rule(),
            approver: VId(1),
            issuer: VId(2),
        },
        Denial::SharedModelFamily {
            rule: rule(),
            approver: VId(1),
            family: "claude-opus".into(),
        },
        Denial::ApproverProfile {
            rule: rule(),
            approver: VId(1),
            profile: Profile::Agent,
            allowed: vec!["Human".into()],
        },
        Denial::ApproverOp {
            rule: rule(),
            approver: VId(1),
            recorded: Op::Verify,
            required: "approve".into(),
        },
        Denial::HumanApproversRequired {
            rule: rule(),
            required: 1,
            supplied: 0,
        },
        Denial::UnsupportedExclusion {
            rule: rule(),
            exclusion: "case_preparer".into(),
        },
        // The arm for an exclusion, op or profile no slice decides.
        Denial::UnsupportedExclusion {
            rule: rule(),
            exclusion: "approver_op `audit`".into(),
        },
        Denial::TooFewApprovals {
            rule: rule(),
            required: 1,
            supplied: 0,
        },
        Denial::ApprovalBinding { index: 0 },
        Denial::UnknownApproval {
            index: 0,
            approval: VId(9),
        },
        Denial::StaleApproval {
            index: 0,
            recorded_epoch: 0,
            current_epoch: 1,
        },
        Denial::UnsupportedPolicy {
            cited: [0xab; 32],
            enforced: [0xcd; 32],
        },
        Denial::OutOfScope {
            caveat: "books",
            value: "0101".into(),
        },
        Denial::Revoked {
            revoked_at: CommitSeq(5),
        },
    ];
    // Exhaustiveness: listing a variant above is enforced by this match.
    for d in &all {
        match d {
            Denial::NotHolder { .. }
            | Denial::MissingOp { .. }
            | Denial::AgentOnTrunk
            | Denial::Expired { .. }
            | Denial::CeilingExceeded { .. }
            | Denial::UnboundedUnit { .. }
            | Denial::SelfApproval { .. }
            | Denial::DuplicateApprover { .. }
            | Denial::SharedSigningKey { .. }
            | Denial::CasePreparer { .. }
            | Denial::SharedSessionLineage { .. }
            | Denial::SharedModelFamily { .. }
            | Denial::ApproverProfile { .. }
            | Denial::ApproverOp { .. }
            | Denial::HumanApproversRequired { .. }
            | Denial::UnsupportedExclusion { .. }
            | Denial::TooFewApprovals { .. }
            | Denial::ApprovalBinding { .. }
            | Denial::UnknownApproval { .. }
            | Denial::StaleApproval { .. }
            | Denial::UnsupportedPolicy { .. }
            | Denial::OutOfScope { .. }
            | Denial::Revoked { .. } => {}
        }
    }
    let verb_names: BTreeSet<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
    let flag_known = |flag: &str| {
        reg.global.flags.iter().any(|f| f == flag)
            || reg.global.switches.iter().any(|f| f == flag)
            || reg.verbs.iter().any(|v| v.accepts(flag))
    };
    let trim = |t: &str| {
        t.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .to_string()
    };
    let mut verbs_named = 0;
    let mut flags_named = 0;
    for d in &all {
        let fix = d.fix();
        let tokens: Vec<String> = fix.split_whitespace().map(trim).collect();
        for (i, t) in tokens.iter().enumerate() {
            if t == "fa" {
                let verb = tokens.get(i + 1).map(String::as_str).unwrap_or("");
                assert!(
                    verb_names.contains(verb),
                    "{} fix names `fa {verb}`, which verbs.toml does not register: {fix}",
                    d.code()
                );
                verbs_named += 1;
            }
            if t.starts_with("--") {
                assert!(
                    flag_known(t),
                    "{} fix names `{t}`, which verbs.toml does not register: {fix}",
                    d.code()
                );
                flags_named += 1;
            }
        }
    }
    // The scan is not vacuous: today's fixes name `fa capabilities --json`,
    // `--as` and `--grant`.
    assert!(
        verbs_named >= 1 && flags_named >= 3,
        "{verbs_named} {flags_named}"
    );
    let agent = Denial::AgentOnTrunk;
    assert!(agent.cite().contains("fa-s7x"), "{}", agent.cite());
}

/// Every refusal-catalog fix template, and every reversal target class's
/// corrective route (the Reverses refusal's fix), names only registered
/// verbs or aliases, and a registered subcommand wherever its verb has
/// subcommands (fa-s3wz; plan §15.3 "errors that teach"): a fix that points
/// at a surface this build does not have is not a fix.
#[test]
fn refusal_catalog_fixes_name_only_registered_commands() {
    let reg = registry().expect("verbs.toml");
    let catalog =
        fa_registry::refusal_catalog::RefusalCatalog::embedded().expect("refusal_catalog.toml");
    let classes = fa_registry::EntryClasses::embedded().expect("entry_classes.toml");
    let targets = fa_registry::g0::SupersessionKinds::embedded(&classes)
        .expect("supersession_kinds.toml")
        .target_classes;
    // Prose, not commands: "replay with the fa executable whose registries..."
    // and "`fa` sends the command to the serving fad".
    const PROSE: &[&str] = &["fa executable", "fa sends"];
    let word = |t: &str| {
        t.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '<'))
            .to_string()
    };
    let unregistered = |fix: &str| -> Vec<String> {
        let tokens: Vec<String> = fix.split_whitespace().map(word).collect();
        let mut bad = Vec::new();
        for (i, t) in tokens.iter().enumerate() {
            let next = tokens.get(i + 1).map_or("", String::as_str);
            if t != "fa" || PROSE.contains(&format!("fa {next}").as_str()) {
                continue;
            }
            let after = tokens.get(i + 2).map_or("", String::as_str);
            // An alias that expands to a verb and its subcommand (`fa hold`
            // is `fa document hold`) leaves no subcommand to check.
            // An alias may take two words itself (`fa sweep now`).
            let alias = reg
                .alias(&format!("{next} {after}"))
                .or_else(|| reg.alias(next));
            let (name, sub) = match alias.map(|a| a.expands.as_slice()) {
                Some([verb]) => (verb.as_str(), after),
                Some([verb, ..]) => (verb.as_str(), ""),
                Some([]) | None => (next, after),
            };
            let Some(verb) = reg.verb(name) else {
                bad.push(format!("fa {next}"));
                continue;
            };
            let names_a_sub = sub.starts_with(|c: char| c.is_ascii_lowercase());
            if !verb.subcommands.is_empty()
                && names_a_sub
                && !verb.subcommands.iter().any(|s| s == sub)
            {
                bad.push(format!("fa {next} {sub}"));
            }
        }
        bad
    };
    let mut commands = 0;
    let fixes = catalog
        .rows
        .iter()
        .map(|row| (row.code.as_str(), row.fix.as_str()))
        .chain(
            targets
                .iter()
                .map(|row| (row.class.as_str(), row.corrective_route.as_str())),
        );
    for (whose, fix) in fixes {
        assert!(
            unregistered(fix).is_empty(),
            "{whose} fix names {:?}, which verbs.toml does not register: {fix}",
            unregistered(fix)
        );
        commands += fix.matches("fa ").count();
    }
    assert!(commands >= 45, "the scan is not vacuous: {commands}");
    // Planted negatives: an unregistered verb, a subcommand the verb does not
    // have, and the route this bead replaced. An alias still passes.
    assert!(
        !reg.verb("period")
            .unwrap()
            .subcommands
            .iter()
            .any(|s| s == "freeze")
    );
    assert_eq!(
        unregistered(
            "consolidate with fa concordat merge, or fa period freeze FY2026-P03, or advance the watermark via `fa sweep`"
        ),
        ["fa concordat", "fa period freeze", "fa sweep"]
    );
    assert!(unregistered("release it with `fa hold release <hold-vid>`").is_empty());
}

/// No text calls a registered command unavailable (fa-7ib0). A group that
/// kept a book per company was told cross-book consolidation was not
/// available while `fa consolidate --input` did exactly that, and the
/// operation-cost registry called the close task DAG unavailable beside
/// `fa close`. Every registry line, every library source line, and every line
/// of the website's sources (web/src, web/engine/src: the site said cross-book
/// consolidation had no verb long after it had one, fa-yn7g) that claims a
/// surface is missing must match a row here, and each row says why its
/// claim is still true: the command that would deliver it is unregistered,
/// its foundation row is not consumed live, verbs.toml still keeps the MCP
/// commands it names host-only, or a reason no registry records. A claim
/// without a row fails, a row without a claim fails, and a row whose anchor
/// no longer holds fails. `unavailable` alone is not a claim phrase: its hits
/// are data missing at run time (a rate, a document, a period). Source lines
/// are read without comment lines, and a file's scan ends at an inline
/// `#[cfg(test)] mod … {`, since test modules sit at the end of a file.
#[test]
fn no_text_calls_a_registered_command_unavailable() -> std::io::Result<()> {
    const CLAIMS: &[&str] = &[
        "not available yet",
        "not yet available",
        "not available in this build",
        "not built yet",
        "this build has no",
        "this build posts no",
        "refused in this build",
        "not live in this build",
        "remain unavailable",
        "yet (fa-",
        "lands with",
        "land with",
    ];
    /// Why a claim is still true.
    enum Holds {
        /// `fa <verb> [<subcommand>] [--flag]...` would deliver it, and
        /// verbs.toml does not register it.
        Unregistered(&'static str),
        /// Its foundation_dependencies.toml row is not consumed live.
        Foundation(&'static str),
        /// verbs.toml still keeps commands host-only under this MCP tier.
        McpTier(&'static str),
        /// No registry records it; the reason does.
        Because(&'static str),
    }
    use Holds::*;
    const CONFIRM: Holds = McpTier("pending_confirm_plan");
    const ELIMINATIONS: Holds = Because(
        "each consolidation run computes its eliminations; promoting them to trunk (plan §12.3) is fa-76hy",
    );
    // (file, lowercase text of the claim, why it is still true)
    let rows: &[(&str, &str, Holds)] = &[
        (
            "registries/procedures.toml",
            "land with the business-day calendar",
            Because(
                "no holiday or business-day calendar exists; fa calendar is the fiscal calendar",
            ),
        ),
        (
            "registries/refusal_catalog.toml",
            "erasure is not available in this build",
            Foundation("R-ERASE"),
        ),
        (
            "registries/supersession_kinds.toml",
            "this build posts no elimination entry",
            ELIMINATIONS,
        ),
        (
            "registries/verbs.toml",
            "remain unavailable to class-scoped tokens",
            Because("by design: an opaque proposal digest establishes no entry class"),
        ),
        (
            "crates/fa-cli/src/cli/help_docs.rs",
            "dangerous void commits remain unavailable",
            CONFIRM,
        ),
        (
            "crates/fa-mcp/src/registry.rs",
            "dangerous commits remain unavailable through mcp",
            CONFIRM,
        ),
        (
            "crates/fa-mcp/src/server.rs",
            "commits remain unavailable",
            CONFIRM,
        ),
        (
            "crates/fa/src/consolidation.rs",
            "does not eliminate yet (fa-76hy)",
            Because("unrealized profit on intragroup sales into inventory (fa-76hy)"),
        ),
        (
            "crates/fa-journal/src/disposal.rs",
            "under an fx law yet (fa-nr9h)",
            Because("a governed lot account takes no FX-law-valued leg (fa-nr9h)"),
        ),
        (
            "crates/fa-journal/src/evidence.rs",
            "erasure is not available in this build",
            Foundation("R-ERASE"),
        ),
        (
            "crates/fa-journal/src/retention.rs",
            "(r-erase) are not live in this build",
            Foundation("R-ERASE"),
        ),
        (
            "crates/fa-journal/src/policy.rs",
            "date-scoped policy versions land with",
            Because("this build embeds one security policy and refuses any other"),
        ),
        (
            "crates/fa-journal/src/sweep.rs",
            "ticks land with their evidence rules",
            Because("AuthorityDocument and SubstrateMarker ticks have no evidence rule"),
        ),
        (
            "crates/fa-journal/src/post/authorize.rs",
            "this build posts no elimination entry",
            ELIMINATIONS,
        ),
        (
            "web/src/chapters/world.ts",
            "nothing posts a cta yet (fa-q3cx)",
            Because("posting the CTA from a basis the kernel derives from the journal is fa-q3cx"),
        ),
        (
            "crates/fa-policy/src/denial.rs",
            "control writes remain unavailable under this caveat",
            Because("fa_policy::admit_direct_write refuses every control commit under it"),
        ),
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let reg = registry().expect("verbs.toml");
    let ledger =
        fa_registry::foundations::Ledger::embedded().expect("foundation_dependencies.toml");
    let verbs_toml = std::fs::read_to_string(root.join("registries/verbs.toml"))?;
    // `comment` is the line-comment prefix: "//" in Rust and TypeScript, "#"
    // in TOML. TypeScript's JSDoc lines are read, which is the stricter way.
    let claims_in = |text: &str, comment: &str| -> Vec<String> {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let mut found = Vec::new();
        for (i, t) in lines.iter().enumerate() {
            if *t == "#[cfg(test)]" {
                let item = lines[i + 1..]
                    .iter()
                    .find(|l| !l.is_empty() && !l.starts_with("#["));
                if item
                    .is_some_and(|l| l.ends_with('{') && l.split_whitespace().any(|w| w == "mod"))
                {
                    break;
                }
            }
            let low = t.to_lowercase();
            if !t.starts_with(comment) && CLAIMS.iter().any(|p| low.contains(*p)) {
                found.push(low);
            }
        }
        found
    };
    let holds = |why: &Holds| -> Result<(), String> {
        match *why {
            Unregistered(command) => {
                let mut words = command.split_whitespace();
                let verb = reg.verb(words.next().unwrap_or(""));
                let rest: Vec<&str> = words.collect();
                let sub = rest.first().copied().filter(|w| !w.starts_with("--"));
                let registered = verb.is_some_and(|v| {
                    sub.is_none_or(|s| v.subcommands.iter().any(|x| x == s))
                        && rest
                            .iter()
                            .filter(|w| w.starts_with("--"))
                            .all(|flag| v.takes(sub, flag))
                });
                if registered {
                    Err(format!("`fa {command}` is registered in verbs.toml"))
                } else {
                    Ok(())
                }
            }
            Foundation(row) => match ledger.capabilities.iter().find(|c| c.row == row) {
                Some(c) if c.fa_status != fa_registry::foundations::FaStatus::Live => Ok(()),
                Some(_) => Err(format!("foundation row {row} is consumed live now")),
                None => Err(format!("foundation_dependencies.toml has no row {row}")),
            },
            McpTier(tier) => {
                if verbs_toml.contains(&format!("tier = \"{tier}\"")) {
                    Ok(())
                } else {
                    Err(format!(
                        "verbs.toml keeps no command host-only under {tier}"
                    ))
                }
            }
            Because(reason) if reason.trim().is_empty() => Err("the row gives no reason".into()),
            Because(_) => Ok(()),
        }
    };
    let check = |hits: &[(String, String)], rows: &[(&str, &str, Holds)]| -> Vec<String> {
        let mut failures = Vec::new();
        let mut claimed = vec![false; rows.len()];
        for (file, line) in hits {
            let mut matched = false;
            for (k, (f, snippet, _)) in rows.iter().enumerate() {
                if file.as_str() == *f && line.contains(*snippet) {
                    claimed[k] = true;
                    matched = true;
                }
            }
            if !matched {
                failures.push(format!(
                    "{file} claims a surface is missing and no row says why that is still true; if a registered command delivers it, name that command instead, else add a row: {line}"
                ));
            }
        }
        for ((file, snippet, why), claimed) in rows.iter().zip(claimed) {
            if !claimed {
                failures.push(format!(
                    "the row ({file}, {snippet}) matches no claim; remove it"
                ));
            } else if let Err(e) = holds(why) {
                failures.push(format!(
                    "{file} still says `{snippet}`, but {e}; name what delivers it instead"
                ));
            }
        }
        failures
    };
    let mut hits: Vec<(String, String)> = Vec::new();
    let (mut files, mut web) = (0, 0);
    let mut dirs = vec![
        root.join("registries"),
        root.join("web/src"),
        root.join("web/engine/src"),
    ];
    for item in std::fs::read_dir(root.join("crates"))? {
        dirs.push(item?.path().join("src"));
    }
    while let Some(dir) = dirs.pop() {
        if !dir.is_dir() {
            continue;
        }
        for item in std::fs::read_dir(&dir)? {
            let path = item?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if path.is_dir() {
                if name != "tests" {
                    dirs.push(path);
                }
                continue;
            }
            let rel = path
                .strip_prefix(&root)
                .expect("a workspace file")
                .to_string_lossy()
                .replace('\\', "/");
            let rust = name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs");
            let ts = name.ends_with(".ts") && !name.ends_with(".test.ts");
            let comment = if rust || ts {
                "//"
            } else if name.ends_with(".toml") && rel.starts_with("registries/") {
                "#"
            } else {
                continue;
            };
            files += 1;
            if rel.starts_with("web/") {
                web += 1;
            }
            for line in claims_in(&std::fs::read_to_string(&path)?, comment) {
                hits.push((rel.clone(), line));
            }
        }
    }
    let failures = check(&hits, rows);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(
        files >= 1_000 && web >= 100 && hits.len() >= rows.len(),
        "the scan is not vacuous: {files} files ({web} of the website), {} claims",
        hits.len()
    );
    // Planted negatives. The sentence this bead replaced is a claim, and a
    // row for it cannot hold, since `fa consolidate --input` is registered.
    let old = claims_in("\"cross-book consolidation is not available yet\"", "//");
    assert_eq!(old.len(), 1, "{old:?}");
    let planted = [("crates/fa-journal/src/genesis.rs".to_string(), old.concat())];
    assert_eq!(check(&planted, &[]).len(), 1, "a claim without a row fails");
    assert_eq!(
        check(&[], &rows[..1]).len(),
        1,
        "a row without a claim fails"
    );
    let stale = check(
        &planted,
        &[(
            "crates/fa-journal/src/genesis.rs",
            "not available yet",
            Unregistered("consolidate --input"),
        )],
    );
    assert!(
        stale.len() == 1 && stale[0].contains("`fa consolidate --input` is registered"),
        "{stale:?}"
    );
    assert!(holds(&Unregistered("consolidate --across-books")).is_ok());
    assert!(holds(&Unregistered("close run")).is_err());
    assert!(
        holds(&Foundation("R-API")).is_err(),
        "a live foundation row"
    );
    assert!(holds(&McpTier("no_such_tier")).is_err());
    assert!(holds(&Because(" ")).is_err());
    // A comment line and an inline test module are not read; an out-of-line
    // `mod tests;` does not end the scan.
    assert!(claims_in("// not built yet", "//").is_empty());
    assert!(claims_in("#[cfg(test)]\nmod tests {\n    \"not built yet\"\n}", "//").is_empty());
    assert_eq!(
        claims_in(
            "#[cfg(test)]\nmod tests;\nconst A: &str = \"not built yet\";",
            "//"
        )
        .len(),
        1
    );
    // The website's row as world.ts held it until fa-yn7g is a claim, and a
    // row for it cannot hold, since `fa fx translate` is registered; a TOML
    // comment is not read.
    let site = claims_in(
        "      [\"today\", \"Translation and remeasurement laws in fa-registers, no verb yet (fa-rn6g)\"],",
        "//",
    );
    assert_eq!(site.len(), 1, "{site:?}");
    let stale_site = check(
        &[("web/src/chapters/world.ts".to_string(), site.concat())],
        &[(
            "web/src/chapters/world.ts",
            "no verb yet (fa-rn6g)",
            Unregistered("fx translate"),
        )],
    );
    assert!(
        stale_site.len() == 1 && stale_site[0].contains("`fa fx translate` is registered"),
        "{stale_site:?}"
    );
    assert!(claims_in("# not built yet", "#").is_empty());
    Ok(())
}

/// A legal entity in another functional currency is refused at book
/// creation, and the fix it prints creates that entity's own book (fa-s3wz).
#[test]
fn a_functional_unit_refusal_prints_a_book_create_that_runs() -> std::io::Result<()> {
    let dir = tmp("functional-unit-fix")?;
    let (code, out, err) = fa(
        Some(&dir.join("group")),
        &[
            "book",
            "create",
            "--name",
            "Group",
            "--base-unit",
            "USD",
            "--entity",
            "EU:EU Sub:EUR",
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    let refusal = doc(&out);
    assert_eq!(text(&refusal, "refusal_id"), "FA-REF-003");
    let fix = text(&refusal, "fix");
    // It names the cross-book consolidation that runs today (fa-7ib0).
    assert!(
        !fix.contains("Concordat")
            && fix.contains("fa consolidate --period <code> --input <members.json>")
            && !fix.contains("not available"),
        "{fix}"
    );
    let command = fix
        .split_once("(fa ")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(command, _)| command)
        .unwrap_or_else(|| panic!("no command in {fix}"));
    let argv: Vec<String> = command
        .split_whitespace()
        .map(|t| t.replace("<name>", "EU-Sub"))
        .chain(["--json".to_string()])
        .collect();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, out, err) = fa(Some(&dir.join("eu")), &argv);
    assert_eq!(code, 0, "the printed fix {argv:?} must run:\n{out}\n{err}");
    Ok(())
}

#[test]
fn budget_caps_bound_each_period_and_balancing_moves_what_the_limit_admits() -> std::io::Result<()>
{
    let dir = tmp("budget")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| -> String {
        let (code, out, err) = fa(Some(&book), args);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        out
    };
    ok(&["book", "create", "--name", "Budget Co", "--json"]);
    // A scope must be a known one, and must scope a bound.
    for (name, chart, needle) in [
        (
            "weekly.json",
            r#"{"accounts":[{"code":"6000","name":"Rent","type":"Expense","unit":"USD","upper_bound":"100.00","limit_scope":"weekly"}]}"#,
            "is not a scope",
        ),
        (
            "unbound.json",
            r#"{"accounts":[{"code":"6000","name":"Rent","type":"Expense","unit":"USD","limit_scope":"period"}]}"#,
            "names no bound",
        ),
    ] {
        let path = write(&dir, name, chart);
        let (code, out, _) = fa(Some(&book), &["chart", "import", &path, "--json"]);
        assert_eq!(code, 2, "{name}: {out}");
        assert!(out.contains(needle), "{name}: {out}");
    }
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD","lower_bound":"0.00"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD","upper_bound":"100.00","limit_scope":"period"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    let listed = ok(&["chart", "list", "--json"]);
    for (code, scope) in [("1000", "lifetime"), ("6000", "period"), ("4000", "null")] {
        let row = listed
            .split('{')
            .find(|r| field(r, "code") == Some(code))
            .unwrap_or_default();
        assert_eq!(field(row, "limit_scope"), Some(scope), "{code}: {listed}");
    }
    ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
    ok(&["period", "open", "FY2026-P03", "--json"]);
    ok(&["period", "open", "FY2026-P04", "--json"]);
    let ev = source_doc(&dir, &book);
    let intent = |name: &str, key: &str, date: &str, debit: &str, credit: &str, amount: &str| {
        write(
            &dir,
            name,
            &format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        )
    };
    let sale = intent("sale.json", "sale", "2026-03-01", "1000", "4000", "1000.00");
    ok(&["post", "--intent", &sale, "--evidence", &ev, "--json"]);
    // The budget is per period: 80 of 100 in March, 30 more is refused there,
    // and April has its own 100.
    let march = intent("m80.json", "m80", "2026-03-05", "6000", "1000", "80.00");
    let posted = ok(&["post", "--intent", &march, "--evidence", &ev, "--json"]);
    assert!(posted.contains("\"requested\":null"), "{posted}");
    let over = intent("m30.json", "m30", "2026-03-06", "6000", "1000", "30.00");
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &over, "--evidence", &ev, "--json"],
    );
    assert_eq!(code, 3, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-091"), "{out}");
    let april = intent("a30.json", "a30", "2026-04-06", "6000", "1000", "30.00");
    ok(&["post", "--intent", &april, "--evidence", &ev, "--json"]);

    // Balancing on the Rent leg (leg 0): 50 asked, the March cap admits 20.
    let ask = intent("b50.json", "b50", "2026-03-07", "6000", "1000", "50.00");
    let balanced = ok(&[
        "post",
        "--intent",
        &ask,
        "--evidence",
        &ev,
        "--balancing",
        "0",
        "--json",
    ]);
    assert_eq!(field(&balanced, "event"), Some("posted"), "{balanced}");
    assert_eq!(
        field(&balanced, "requested"),
        Some("50.00 USD"),
        "{balanced}"
    );
    assert_eq!(field(&balanced, "moved"), Some("20.00 USD"), "{balanced}");
    // The request is the identity: the same request replays the recorded
    // outcome; another amount under the same key is a conflict.
    let again = ok(&[
        "post",
        "--intent",
        &ask,
        "--evidence",
        &ev,
        "--balancing",
        "0",
        "--json",
    ]);
    assert_eq!(field(&again, "event"), Some("recorded"), "{again}");
    assert_eq!(
        (field(&again, "requested"), field(&again, "moved")),
        (Some("50.00 USD"), Some("20.00 USD")),
        "{again}"
    );
    let other = intent("b60.json", "b50", "2026-03-07", "6000", "1000", "60.00");
    let (code, out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &other,
            "--evidence",
            &ev,
            "--balancing",
            "0",
            "--json",
        ],
    );
    assert_eq!(code, 6, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-032"), "{out}");
    let tb = ok(&["tb", "--period", "FY2026-P03", "--activity", "--json"]);
    let rent = tb
        .split('{')
        .find(|r| field(r, "code") == Some("6000"))
        .unwrap_or_default();
    assert_eq!(field(rent, "debits"), Some("100.00 USD"), "{tb}");

    // Shape and spelling refusals.
    let (code, out, _) = fa(
        Some(&book),
        &[
            "post",
            "--intent",
            &ask,
            "--evidence",
            &ev,
            "--balancing",
            "2",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-093"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["post", "--intent", &ask, "--balancing", "debit", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("is not a leg ordinal"), "{out}");
    let (code, out, _) = fa(
        Some(&book),
        &["resolve", "--intent", &ask, "--balancing", "0", "--json"],
    );
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("--balancing is not a flag of `fa resolve`"),
        "{out}"
    );

    // Verify reports each budget cell with its period.
    let verified = ok(&["verify", "availability", "--json"]);
    let cells: u64 = field(&verified, "cells_checked")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    assert!(
        cells >= 2,
        "a lifetime cell plus the budget's period cells: {verified}"
    );
    let march_row = verified
        .split('{')
        .find(|r| field(r, "account") == Some("6000") && field(r, "period") == Some("FY2026-P03"))
        .unwrap_or_default();
    assert_eq!(field(march_row, "net"), Some("100.00 USD"), "{verified}");
    let april_row = verified
        .split('{')
        .find(|r| field(r, "account") == Some("6000") && field(r, "period") == Some("FY2026-P04"))
        .unwrap_or_default();
    assert_eq!(field(april_row, "net"), Some("30.00 USD"), "{verified}");
    let cash_row = verified
        .split('{')
        .find(|r| field(r, "account") == Some("1000"))
        .unwrap_or_default();
    assert_eq!(field(cash_row, "period"), Some("null"), "{verified}");
    Ok(())
}
