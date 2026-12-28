use super::*;

/// The driver evidence joins the caller's in ascending order, whichever
/// side of it the driver's oid falls on, and is never cited twice.
#[test]
fn allocation_driver_evidence_keeps_the_evidence_ascending() {
    let ev = |b: u8| fa_model::EvidenceRef {
        document_oid: Oid([b; 32]),
        doc_commit: [0; 32],
        role: 0,
    };
    for (caller, driver) in [
        (vec![ev(0x10), ev(0xf0)], ev(0x00)),
        (vec![ev(0x10)], ev(0x80)),
    ] {
        let mut evidence = caller.clone();
        with_driver_evidence(&mut evidence, driver);
        assert!(evidence.windows(2).all(|w| w[0] < w[1]), "{evidence:?}");
        assert_eq!(evidence.len(), caller.len() + 1);
    }
    let mut evidence = vec![ev(0x10), ev(0x20)];
    with_driver_evidence(&mut evidence, ev(0x20));
    assert_eq!(evidence, [ev(0x10), ev(0x20)]);
}

/// The trial balance's net is checked arithmetic: an in-range difference
/// is exact, including a full-range negative, and one outside `i128` is
/// a foundation failure naming the account, never a wrapped value.
#[test]
fn the_trial_balance_net_is_checked_arithmetic() {
    assert_eq!(tb_net("1000", 500, 200).ok(), Some(300));
    assert_eq!(tb_net("1000", 0, i128::MAX).ok(), Some(-i128::MAX));
    let named = match tb_net("6000", i128::MIN, 1) {
        Err(Fail::Internal(message)) => message.contains("6000"),
        _ => false,
    };
    assert!(
        named,
        "an out-of-range net is a foundation failure naming the account"
    );
}

/// The other half of the parity gate (the binary tests prove every
/// registered verb and subcommand reaches a handler): a handler whose
/// verb is not in verbs.toml would be unreachable, so the two lists are
/// the same verbs in the same order.
#[test]
fn handlers_and_the_verb_registry_name_the_same_verbs() {
    let reg = verbs::registry().expect("verbs.toml");
    let handled: Vec<&str> = HANDLERS.iter().map(|(name, _)| *name).collect();
    let registered: Vec<&str> = reg.verbs.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(handled, registered);
}

/// The commands a synopsis names: its leading literal words, once for each
/// alternative (`subledger detail|feed` is two commands).
fn commands_named(synopsis: &str) -> Vec<Vec<String>> {
    let literal = |word: &&str| {
        word.starts_with(|c: char| c.is_ascii_lowercase())
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-.|".contains(&b))
    };
    let mut commands = vec![Vec::new()];
    for word in synopsis.split_whitespace().take_while(literal) {
        commands = word
            .split('|')
            .flat_map(|name| {
                commands.iter().map(move |command: &Vec<String>| {
                    let mut command = command.clone();
                    command.push(name.to_string());
                    command
                })
            })
            .collect();
    }
    commands
}

/// Whether a slot takes a host file: it says so, shows a file extension, or
/// offers `-` for stdin in its place.
fn takes_a_file(slot: &str) -> bool {
    slot.split('|').any(|choice| choice == "-")
        || [".json", ".toml", ".csv", ".md", ".fab"]
            .iter()
            .any(|extension| slot.contains(extension))
        || slot
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| matches!(word, "file" | "dir" | "directory" | "path"))
}

/// The file arguments a synopsis declares: the flag in front of the slot, or
/// for a positional the number of positional slots before it.
fn files_declared(synopsis: &str) -> Vec<Result<&str, usize>> {
    let mut declared = Vec::new();
    let mut positionals = 0;
    let mut rest = synopsis;
    while let Some((before, tail)) = rest.split_once('<') {
        let Some((slot, after)) = tail.split_once('>') else {
            break;
        };
        let flag = before
            .strip_suffix(' ')
            .and_then(|text| text.rsplit([' ', '[', '(']).next())
            .filter(|word| word.starts_with("--"));
        if takes_a_file(slot) {
            declared.push(flag.ok_or(positionals));
        }
        if flag.is_none() {
            positionals += 1;
        }
        rest = after;
    }
    declared
}

/// Two routes confine host paths, a launch-bound session and fad, and both
/// ask `host_path_arguments`. An argument missing there is read or written
/// outside the root (fa-8ng9), so each file a usage line declares is in that
/// list or stays out for a reason given here.
#[test]
fn every_declared_file_argument_is_confined_or_exempt() {
    const PROBE: &str = "../outside";
    const SIGNING_KEY: &str = "the client reads the principal's own 0600 key; fad refuses the flag";
    const PARENT_BOOK: &str =
        "the handler opens no other book or host file in a bound or daemon session";
    const GROUP_CERTIFICATE: &str = "refused before any read in a bound or daemon session: admit_request for member books, and one book takes no group certificate";
    const EXEMPT: &[(&str, &str, &str)] = &[
        ("allocate", "--sign-key", SIGNING_KEY),
        ("approve", "--sign-key", SIGNING_KEY),
        ("assert-balance", "--sign-key", SIGNING_KEY),
        ("bank", "--sign-key", SIGNING_KEY),
        ("document", "--sign-key", SIGNING_KEY),
        ("exhibit", "--sign-key", SIGNING_KEY),
        ("principal", "--sign-key", SIGNING_KEY),
        ("principal", "--endorse-key", SIGNING_KEY),
        ("settle", "--sign-key", SIGNING_KEY),
        (
            "approve",
            "--proposals",
            "inline JSON or stdin, never a path",
        ),
        (
            "document",
            "--entries",
            "inline JSON or stdin, never a path",
        ),
        (
            "consolidate",
            "--input",
            "admit_request takes only forwarded stdin",
        ),
        ("consolidate", "--token", "read when the session starts"),
        ("consolidate", "--certificate", GROUP_CERTIFICATE),
        ("consolidate", "--month-certificates", GROUP_CERTIFICATE),
        ("recon", "--parent-book", PARENT_BOOK),
        ("recon", "--ancestor-book", PARENT_BOOK),
        ("recon", "--parent-bundle", PARENT_BOOK),
        ("recon", "--parent-certificate", PARENT_BOOK),
        ("recon", "--parent-checkpoint", PARENT_BOOK),
        ("recon", "--parent-receipt", PARENT_BOOK),
    ];

    let reg = verbs::registry().expect("verbs.toml");
    let (value_flags, switches) = (reg.value_flags(), reg.switches());
    let confined = |verb: &str, argv: &[String]| {
        let args = crate::args::parse(argv, &value_flags, &switches)
            .unwrap_or_else(|error| panic!("{argv:?}: {}", error.message));
        host_path_arguments(verb, &args)
            .iter()
            .any(|(_, value, _)| value.starts_with(PROBE))
    };

    let mut checked = 0;
    let mut open = std::collections::BTreeSet::new();
    let mut exempted = std::collections::BTreeSet::new();
    for verb in &reg.verbs {
        for line in &verb.usage {
            // The remark behind a synopsis is prose, and so is a line that
            // does not start with the verb.
            let synopsis = line.split("   (").next().unwrap_or(line);
            if synopsis.split_whitespace().next() != Some(verb.name.as_str()) {
                continue;
            }
            for command in commands_named(synopsis) {
                for declared in files_declared(synopsis) {
                    let mut argv = command.clone();
                    let argument = match declared {
                        Ok(flag) => {
                            argv.push(format!("{flag}={PROBE}"));
                            flag
                        }
                        Err(before) => {
                            argv.extend(std::iter::repeat_n("x".to_string(), before));
                            argv.push(PROBE.to_string());
                            "a positional file"
                        }
                    };
                    checked += 1;
                    if confined(&verb.name, &argv) {
                        continue;
                    }
                    match EXEMPT
                        .iter()
                        .find(|(name, flag, _)| *name == verb.name && *flag == argument)
                    {
                        Some(row) => {
                            exempted.insert(*row);
                        }
                        None => {
                            open.insert(format!("{}: {argument}", command.join(" ")));
                        }
                    }
                }
            }
        }
    }
    // An output flag needs no usage line to be found by its name.
    for flag in value_flags
        .iter()
        .filter(|flag| **flag == "--output" || flag.ends_with("-out"))
    {
        checked += 1;
        if !confined("any", &["any".to_string(), format!("{flag}={PROBE}")]) {
            open.insert(format!("any command: {flag}"));
        }
    }
    assert!(
        open.is_empty(),
        "host files no containment check sees; add them to host_path_arguments: {open:#?}"
    );
    let stale: Vec<_> = EXEMPT
        .iter()
        .filter(|row| !exempted.contains(*row))
        .collect();
    assert!(stale.is_empty(), "exemptions nothing needs: {stale:#?}");
    // The scan reads prose; one that found nothing would pass as well.
    assert!(checked > 250, "only {checked} file arguments found");
}

/// A `--review` value is left out of the host-path checks only when the
/// reader decodes it as inline bytes; one it opens as a file, like a short
/// hex name such as `cafe`, is a host path both routes confine.
#[test]
fn a_review_the_reader_opens_as_a_file_is_a_confined_host_path() {
    let reg = verbs::registry().expect("verbs.toml");
    let (value_flags, switches) = (reg.value_flags(), reg.switches());
    let confined = |value: &str| {
        let argv = ["post".to_string(), format!("--review={value}")];
        let args = crate::args::parse(&argv, &value_flags, &switches)
            .unwrap_or_else(|error| panic!("{argv:?}: {}", error.message));
        host_path_arguments("post", &args)
            .iter()
            .any(|(flag, path, _)| *flag == "--review" && path == value)
    };
    let short = "ab".repeat(13);
    let inline = "ab".repeat(14);
    let odd = format!("{inline}a");
    for (value, path) in [
        ("cafe", true),
        (short.as_str(), true),
        (odd.as_str(), true),
        ("review.json", true),
        (inline.as_str(), false),
        ("-", false),
    ] {
        assert_eq!(confined(value), path, "--review={value}");
        assert_eq!(
            super::plan_commit::inline_review_hex(value),
            !path && value != "-",
            "the reader decodes --review={value} as bytes"
        );
    }
}

/// A subcommand takes the flags its usage lines name, so a flag no line names
/// can be given to no command, and one help never mentions is found by nobody
/// (fa-mlpa).
#[test]
fn every_registered_flag_is_named_in_a_usage_line() {
    let reg = verbs::registry().expect("verbs.toml");
    let mut missing = Vec::new();
    for verb in &reg.verbs {
        for sub in &verb.subcommands {
            if verb.usage_of(sub).next().is_none() {
                missing.push(format!("{} {sub}: no usage line", verb.name));
            }
        }
        for flag in verb.flags.iter().chain(&verb.switches) {
            let named = if verb.subcommands.is_empty() {
                verb.usage.iter().any(|line| {
                    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                        .any(|word| word == flag)
                })
            } else {
                verb.subcommands
                    .iter()
                    .any(|sub| verb.takes(Some(sub), flag))
            };
            if !named {
                missing.push(format!("{}: {flag}", verb.name));
            }
        }
    }
    assert!(missing.is_empty(), "verbs.toml: {missing:#?}");
}

/// A refusal for want of a right says to run the same command again with
/// `--grant <right>` (`fa_journal::policy::refusal`), so every command takes
/// the flag, and none ignores a right that does not exist.
#[test]
fn every_command_takes_the_right_a_refusal_asks_for() {
    let reg = verbs::registry().expect("verbs.toml");
    for verb in &reg.verbs {
        let subcommands = verb.subcommands.iter().map(Some);
        for sub in subcommands.chain(verb.subcommands.is_empty().then_some(None)) {
            let typed: Vec<String> = std::iter::once(&verb.name).chain(sub).cloned().collect();
            let with_right = |right: &str| {
                let mut args = Args {
                    positional: typed.clone(),
                    ..Args::default()
                };
                args.flags.insert("--grant".into(), vec![right.into()]);
                check_flags(reg, Some(verb), &args, &typed)
            };
            assert!(with_right("reconcile").is_ok(), "{typed:?}");
            let Err(Fail::Usage(error)) = with_right("reconcle") else {
                panic!("{typed:?} ignores a right that does not exist");
            };
            assert!(
                error.message.contains("did you mean `reconcile`"),
                "{typed:?}: {}",
                error.message
            );
        }
    }
}

/// Every flag of a verb against every subcommand of it: either the usage of
/// the subcommand names the flag or the command is refused. Handlers do not
/// look for flags they do not know, so a flag let through here is dropped
/// (fa-ee2m).
#[test]
fn a_flag_its_subcommand_does_not_name_is_refused_before_anything_runs() {
    let reg = verbs::registry().expect("verbs.toml");
    let mut refused = 0;
    for verb in &reg.verbs {
        for sub in &verb.subcommands {
            let typed = vec![verb.name.clone(), sub.clone()];
            for flag in verb.flags.iter().chain(&verb.switches) {
                let mut args = Args {
                    positional: typed.clone(),
                    ..Args::default()
                };
                if verb.flags.contains(flag) {
                    args.flags.insert(flag.clone(), vec!["x".into()]);
                } else {
                    args.switches.push(flag.clone());
                }
                match check_flags(reg, Some(verb), &args, &typed) {
                    Ok(()) => assert!(
                        verb.takes(Some(sub), flag),
                        "{} {sub} dropped {flag}",
                        verb.name
                    ),
                    Err(Fail::Usage(error)) => {
                        assert!(!verb.takes(Some(sub), flag), "{} {sub} {flag}", verb.name);
                        assert!(
                            error.message.starts_with(&format!(
                                "{flag} is not a flag of `fa {}`; it belongs to {} ",
                                reg.typed_command(&typed),
                                verb.name
                            )),
                            "{}",
                            error.message
                        );
                        refused += 1;
                    }
                    Err(_) => panic!("{} {sub} {flag}: not a usage error", verb.name),
                }
            }
        }
    }
    assert!(refused > 3_000, "only {refused} foreign flags tried");

    // The check comes before the book is looked for: this one does not exist.
    let argv: Vec<String> = [
        "period",
        "close",
        "FY2026-P01",
        "--to",
        "Open",
        "--book",
        "./no-such-book",
        "--json",
    ]
    .map(String::from)
    .to_vec();
    let (code, out) = run(&argv, Books::Dir, Files::default(), true);
    assert_eq!(code, exit::USAGE, "{}", out.stdout);
    assert!(
        out.stdout
            .contains("--to is not a flag of `fa period close`"),
        "{}",
        out.stdout
    );
}

fn render_fixture(unit: fa_money::UnitId) -> fa_registers::TrialBalance {
    fa_registers::TrialBalance {
        periods: vec!["FY2026-P03".into()],
        known_at: CommitSeq(9),
        effective_through: Some(DateDay(0)),
        activity: false,
        rows: vec![fa_registers::TbRow {
            account: VId(1),
            code: "1000".into(),
            name: "Cash".into(),
            account_type: AccountType(1),
            unit_id: unit.0,
            debits: 1_234,
            credits: 1_234,
            debits_pending: 25,
            credits_pending: 25,
        }],
        unit_totals: [(unit.0, (1_234, 1_234))].into_iter().collect(),
        pending_unit_totals: [(unit.0, (25, 25))].into_iter().collect(),
    }
}

#[test]
fn unknown_units_refuse_reports_before_any_success_output() {
    let units = fa_money::UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let unknown = fa_money::UnitId(u32::MAX);
    assert!(units.get(unknown).is_none());
    let certificate = "a".repeat(64);
    let reg = verbs::registry().expect("verbs.toml");
    for location in ["row", "posted total", "pending total"] {
        let mut tb = render_fixture(usd);
        match location {
            "row" => tb.rows.push(fa_registers::TbRow {
                account: VId(2),
                code: "2000".into(),
                unit_id: unknown.0,
                ..tb.rows[0].clone()
            }),
            "posted total" => {
                tb.unit_totals.insert(unknown.0, (0, 0));
            }
            _ => {
                tb.pending_unit_totals.insert(unknown.0, (0, 0));
            }
        }
        let selection = TrialBalanceSelection::Periods(tb.periods.clone());
        for json in [false, true] {
            let out = Out::new(json, true);
            let result = render_trial_balance_with_units(
                &out,
                &units,
                &tb,
                &selection,
                Some(&certificate),
                None,
            );
            assert!(matches!(
                &result,
                Err(Fail::Book(BookError::Kernel(
                    fa_journal::KernelError::Corrupt(_)
                )))
            ));
            let (code, captured) = finish_into(out, result);
            assert_eq!(code, exit::FOUNDATION, "{location}: {}", captured.stderr);
            assert!(
                captured.stderr.contains("unknown unit"),
                "{}",
                captured.stderr
            );
            assert!(
                captured.stderr.contains("unit reconciliation"),
                "{}",
                captured.stderr
            );
            if json {
                assert_eq!(captured.stdout.lines().count(), 1, "{}", captured.stdout);
                assert_eq!(
                    reg.check_line(captured.stdout.trim_end()),
                    Ok("error"),
                    "{}",
                    captured.stdout
                );
                assert!(captured.stdout.contains(r#""exit":5"#));
                assert!(captured.stdout.contains(r#""class":"foundation""#));
                assert!(captured.stdout.contains(r#""certificate":null"#));
                assert!(!captured.stdout.contains(r#""event":"trial_balance""#));
            } else {
                assert!(
                    captured.stdout.is_empty(),
                    "{location}: {}",
                    captured.stdout
                );
            }
        }
    }
}

#[test]
fn registered_amounts_keep_report_text_and_certificate_binding() {
    let units = fa_money::UnitRegistry::with_defaults();
    let tb = render_fixture(units.lookup("USD").unwrap());
    let selection = TrialBalanceSelection::Periods(tb.periods.clone());
    let certificate = "b".repeat(64);
    let reg = verbs::registry().expect("verbs.toml");
    for json in [false, true] {
        let out = Out::new(json, true);
        out.said.borrow_mut().at = Some(At {
            book: "0a1b".into(),
            branch: "trunk".into(),
            known_at: CommitSeq(10),
            effective: "all".into(),
        });
        let result = render_trial_balance_with_units(
            &out,
            &units,
            &tb,
            &selection,
            Some(&certificate),
            None,
        );
        let (code, captured) = finish_into(out, result);
        assert_eq!(code, exit::SUCCESS, "{}", captured.stderr);
        assert!(captured.stderr.is_empty(), "{}", captured.stderr);
        assert!(captured.stdout.contains("12.34 USD"), "{}", captured.stdout);
        assert!(captured.stdout.contains("0.25 USD"), "{}", captured.stdout);
        if json {
            assert_eq!(
                reg.check_line(captured.stdout.trim_end()),
                Ok("trial_balance"),
                "{}",
                captured.stdout
            );
            assert!(captured.stdout.contains(r#""net":"0.00 USD""#));
            assert!(captured.stdout.contains(r#""known_at":9"#));
            assert!(
                captured
                    .stdout
                    .contains(&format!(r#""certificate":"{certificate}""#)),
                "{}",
                captured.stdout
            );
        } else {
            assert!(captured.stdout.contains("balanced: true"));
        }
    }
}

/// A drift row only arises from a tampered store, which no binary test
/// can produce: check the rendered rows (a cell rebound to another
/// account, a missing cell) against the robot schema here.
#[test]
fn availability_drift_rows_render_to_the_schema() {
    let reg = verbs::registry().expect("verbs.toml");
    let cell = |posted: i128| fa_journal::LimitCell {
        debits_posted: posted,
        credits_posted: 0,
        debits_pending: 0,
        credits_pending: 0,
        generation: 1,
    };
    let limit = BalanceLimit {
        lower: Some(0),
        upper: None,
        scope: fa_journal::LimitScope::Lifetime,
    };
    let inherited = fa_journal::limit::CellLimitState::Inherited(limit);
    let v = fa_registers::AvailabilityVerification {
        known_at: CommitSeq(9),
        accounts_checked: 2,
        cells_checked: 2,
        accounts: vec![fa_registers::AccountAvailability {
            account: VId(1),
            code: "1000".into(),
            period: None,
            normal: Side::Debit,
            limit,
            limit_state: inherited,
            cell: cell(4_000),
            net: 4_000,
            pending_out: 0,
            pending_in: 0,
        }],
        drift: vec![
            fa_registers::AvailabilityDrift {
                account: VId(1),
                code: "1000".into(),
                stored: Some(cell(4_000)),
                refolded: cell(4_000),
                stored_account: Some(VId(2)),
                stored_account_code: Some("1100".into()),
                period: None,
                stored_period: None,
                stored_limit_state: Some(inherited),
                refolded_limit_state: inherited,
            },
            fa_registers::AvailabilityDrift {
                account: VId(3),
                code: "1200".into(),
                stored: None,
                refolded: cell(0),
                stored_account: None,
                stored_account_code: None,
                // A budget cap's cell that claims another period.
                period: Some("FY2026-P03".into()),
                stored_period: Some("FY2026-P04".into()),
                stored_limit_state: None,
                refolded_limit_state: inherited,
            },
        ],
    };
    let amount = |_: &str, m: i128| -> Result<Json, Fail> {
        Ok(s(format!("{}.{:02} USD", m / 100, m % 100)))
    };
    let rendered = availability_fields(&v, &amount);
    assert!(rendered.is_ok(), "every amount renders");
    let at = At {
        book: "0a1b".into(),
        branch: "trunk".into(),
        known_at: CommitSeq(9),
        effective: "all".into(),
    };
    let data = obj(rendered.unwrap_or_default());
    let line = robot_line("availability_verified", data, Some(&at), &[]).render();
    assert_eq!(reg.check_line(&line), Ok("availability_verified"), "{line}");
    assert!(
        line.contains(&format!(r#""stored_account":"{:032x}""#, 2))
            && line.contains(r#""stored_account_code":"1100""#)
            && line.contains(r#""stored":null"#)
            && line.contains(r#""period":"FY2026-P03""#)
            && line.contains(r#""stored_period":"FY2026-P04""#)
            && line.contains(r#""cells_checked":2"#)
            && line.contains(r#""net":"40.00 USD""#),
        "{line}"
    );
    let missing_units = fa_money::UnitRegistry::empty();
    let corrupt_amount = |_: &str, m: i128| -> Result<Json, Fail> {
        Ok(s(render_amount(
            Amount::new(fa_money::UnitId(7), m),
            &missing_units,
        )?))
    };
    assert!(matches!(
        availability_fields(&v, &corrupt_amount),
        Err(Fail::Book(BookError::Kernel(
            fa_journal::KernelError::Corrupt(_)
        )))
    ));
}

/// Styling is resolved once (plan Appendix D determinism): only a
/// terminal with nothing asking for plain output is styled; robot mode,
/// a daemon capture, --no-color, NO_COLOR, CI and TERM=dumb never are,
/// and an empty NO_COLOR or CI=false/0 asks for nothing.
#[test]
fn styling_is_off_unless_a_terminal_asks_for_nothing_plain() {
    let none = |_: &str| None::<String>;
    let styled = Style::resolve(false, false, false, true, none);
    assert_eq!(styled.header("code"), "\u{1b}[1mcode\u{1b}[0m");
    let only = |name: &'static str, value: &'static str| {
        move |k: &str| (k == name).then(|| value.to_string())
    };
    for (what, style) in [
        ("robot mode", Style::resolve(true, false, false, true, none)),
        ("--no-color", Style::resolve(false, true, false, true, none)),
        (
            "a daemon capture",
            Style::resolve(false, false, true, true, none),
        ),
        (
            "not a terminal",
            Style::resolve(false, false, false, false, none),
        ),
        (
            "NO_COLOR",
            Style::resolve(false, false, false, true, only("NO_COLOR", "1")),
        ),
        (
            "CI",
            Style::resolve(false, false, false, true, only("CI", "true")),
        ),
        (
            "TERM=dumb",
            Style::resolve(false, false, false, true, only("TERM", "dumb")),
        ),
    ] {
        assert_eq!(style, Style::PLAIN, "{what}");
        assert_eq!(style.header("code"), "code", "{what}");
    }
    for (name, value) in [
        ("NO_COLOR", ""),
        ("CI", "false"),
        ("CI", "0"),
        ("TERM", "xterm-256color"),
    ] {
        let style = Style::resolve(false, false, false, true, only(name, value));
        assert_eq!(style, styled, "{name}={value}");
    }
}

#[test]
fn retained_closing_draft_append_needs_no_publication_tick() {
    let reg = verbs::registry().expect("verbs.toml");
    for (flags, needs_tick) in [
        (
            vec!["--review", "aa", "--digest", "bb", "--draft", "annual"],
            false,
        ),
        (vec!["--review-only"], false),
        (vec!["--review-out", "review"], false),
        (vec!["--dry-run"], false),
        (vec!["--plan-out", "plan"], false),
        (vec!["--review", "aa", "--digest", "bb"], true),
        (vec!["--draft", "annual"], true),
        (vec!["--review", "aa", "--draft", "annual"], true),
        (vec!["--yes"], true),
    ] {
        let argv: Vec<String> = ["close", "year-end"]
            .into_iter()
            .chain(flags)
            .map(str::to_string)
            .collect();
        let parsed = crate::args::parse(&argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(
            needs_command_time_evidence("close", &parsed),
            needs_tick,
            "{argv:?}"
        );
    }
}

#[test]
fn retained_case_reclose_scenario_append_needs_no_publication_tick() {
    let reg = verbs::registry().expect("verbs.toml");
    for (flags, needs_tick) in [
        (
            vec!["--review", "aa", "--digest", "bb", "--scenario", "reclose"],
            false,
        ),
        (vec!["--case-review", "--review-out", "review"], false),
        // Whatever else the command names, a close with --scenario goes to
        // that scenario or is refused. It never writes to trunk.
        (vec!["--scenario", "reclose"], false),
        (vec!["--review", "aa", "--scenario", "reclose"], false),
        (
            vec!["--review", "aa", "--digest", "bb", "--draft", "reclose"],
            false,
        ),
        (vec!["--review", "aa", "--draft", "reclose"], true),
        (vec!["--case-review"], true),
        (vec![], true),
    ] {
        let argv: Vec<String> = ["close", "year-end"]
            .into_iter()
            .chain(flags)
            .map(str::to_string)
            .collect();
        let parsed = crate::args::parse(&argv, &reg.value_flags(), &reg.switches()).unwrap();
        assert_eq!(
            needs_command_time_evidence("close", &parsed),
            needs_tick,
            "{argv:?}"
        );
    }
}

#[test]
fn statement_render_and_demo_verification_failures_preserve_exit_classes() {
    // Rendering input/capacity/overflow errors map to FA-REF-152 (exit 3), never exit 5.
    for error in [
        fa::StatementError::Input("PDF content exceeds the 14400-unit page limit".into()),
        fa::StatementError::Input("trial balance table exceeds MAX_IR_ROWS (4096)".into()),
        fa::StatementError::Overflow {
            line: "total_trial_balance".into(),
            column: "Debits".into(),
            unit_id: 1,
        },
        fa::StatementError::Definition("missing section".into()),
    ] {
        match statement_render_fail("rendering pdf", error) {
            Fail::Refusal(refusal) => {
                assert_eq!(refusal.code, fa::statements::STATEMENT_INVALID);
                assert_eq!(refusal.exit, exit::REFUSAL);
                assert!(!refusal.fix.is_empty());
            }
            _ => panic!("expected FA-REF-152 refusal (exit 3)"),
        }
    }

    // Planted negative controls: genuine codec errors remain foundation failures (exit 5).
    let decode_err = fa_model::Reader::new(&[]).u8("test").unwrap_err();
    for error in [
        fa::StatementError::Encode(fa_model::EncodeError::LengthOverflow),
        fa::StatementError::Decode(decode_err),
    ] {
        assert!(matches!(
            statement_render_fail("statement IR", error),
            Fail::Internal(_)
        ));
    }

    // Demo self-verification failure maps to exit 8 (Fail::Verification), not exit 5.
    match demo_error_to_fail(fa_demo::DemoError::Verification(
        "register verification failed for FY2026-P01".into(),
    )) {
        Fail::Verification { message, fix, .. } => {
            assert!(message.contains("FY2026-P01"));
            assert!(fix.as_deref().is_some_and(|h| h.contains("fa verify book")));
        }
        _ => panic!("expected Fail::Verification (exit 8)"),
    }
    assert!(matches!(
        demo_error_to_fail(fa_demo::DemoError::Book(BookError::NoBook)),
        Fail::Book(BookError::NoBook)
    ));
}

#[test]
fn book_error_surfaces_actionable_fix_hints_and_withholds_them_on_corruption() {
    let argv = vec!["book".to_string(), "info".to_string(), "--json".to_string()];
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .build()
        .expect("runtime");
    let cancelled_root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    cancelled_root.set_cancel_requested(true);
    let cancelled_err = cancelled_root
        .checkpoint()
        .expect_err("cancelled context must fail checkpoint");

    for (error, expected_exit, expected_fix_fragment) in [
        (BookError::NoBook, exit::ENVIRONMENT, "fa book create"),
        (
            BookError::KeyFile("permission denied".into()),
            exit::ENVIRONMENT,
            "--keys",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::StaleFold),
            exit::CONFLICT,
            "--known-at",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::InvalidSelection(
                "unknown period FY2099-P01".into(),
            )),
            exit::USAGE,
            "fa period list",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::Overflow),
            exit::REFUSAL,
            "i128",
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Unregistered {
                procedure: "nope.proc".into(),
            }),
            exit::USAGE,
            "fa procedure list",
        ),
        (
            BookError::Context(Box::new(cancelled_err)),
            exit::FOUNDATION,
            "retry",
        ),
    ] {
        let (code, captured) = book_error(&argv, error, true);
        assert_eq!(code, expected_exit);
        let line = captured
            .stdout
            .lines()
            .next()
            .expect("robot error NDJSON line");
        assert!(
            line.contains("\"event\":\"error\""),
            "expected robot error event: {line}"
        );
        assert!(
            line.contains(expected_fix_fragment),
            "expected fix fragment `{expected_fix_fragment}` in {line}"
        );
        assert!(
            !line.contains("\"fix\":null"),
            "expected non-null fix in {line}"
        );
    }

    // Planted negative controls: genuine corruption / drift / runtime failures must emit `"fix":null`.
    for (error, expected_exit) in [
        (
            BookError::Registers(fa_registers::RegisterError::ProjectionDrift(
                "corrupted register cell".into(),
            )),
            exit::FOUNDATION,
        ),
        (
            BookError::Kernel(fa_journal::KernelError::Corrupt(
                "invalid stored entry".into(),
            )),
            exit::FOUNDATION,
        ),
        (
            BookError::Runtime("worker thread panicked".into()),
            exit::ENVIRONMENT,
        ),
    ] {
        let (code, captured) = book_error(&argv, error, true);
        assert_eq!(code, expected_exit);
        let line = captured
            .stdout
            .lines()
            .next()
            .expect("robot error NDJSON line");
        assert!(
            line.contains("\"fix\":null"),
            "corruption/runtime error must not invent a fix hint: {line}"
        );
    }
}

/// fa-r8zg.54: a draw's and an evaluation's `--secret` names a file the
/// command reads, so a launch-bound session reads it only inside its
/// `--files` root, and fad only inside its `--files-root`, like `--audited`.
#[test]
fn an_auditor_secret_is_a_host_path_both_containment_checks_walk() {
    let reg = verbs::registry().expect("verbs.toml");
    for words in [
        vec![
            "engagement",
            "draw",
            "FY26-audit",
            "--account",
            "1000",
            "--method",
            "mus",
            "--seed",
            "7",
            "--secret",
            "auditor.secret",
            "--interval",
            "300.00 USD",
            "--confidence",
            "95",
        ],
        vec![
            "sample",
            "evaluate",
            "--engagement",
            "FY26-audit",
            "--draw",
            "1",
            "--seed",
            "7",
            "--secret",
            "auditor.secret",
            "--audited",
            "audited.json",
        ],
    ] {
        let argv: Vec<String> = words.into_iter().map(str::to_string).collect();
        let parsed = crate::args::parse(&argv, &reg.value_flags(), &reg.switches()).unwrap();
        let paths = host_path_arguments(&argv[0], &parsed);
        assert!(
            paths.iter().any(|(flag, value, kind)| {
                *flag == "--secret"
                    && &**value == "auditor.secret"
                    && *kind == bound_admission::HostPath::Content
            }),
            "{argv:?}: {paths:?}"
        );
    }
}
