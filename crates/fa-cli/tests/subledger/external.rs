//! Retained, independently reviewed external detail through the real CLI.

use super::*;

#[test]
fn retained_reviewed_detail_plans_posts_and_reconciles_once() {
    let f = Fixture::new();
    // Intentionally unordered source identities exercise canonical ordering.
    // The two expense rows must aggregate, while the vendor attribution on
    // the complete payable counterpart must survive the summary and report.
    let input = f.file(
        "external-batch.json",
        &format!(
            r#"{{"feed":"vendor-ap","batch_key":"march-001","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"60.00 USD"}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"100.00 USD","party":"V-1"}},{{"source_digest":"{}","account":"6000","side":"debit","amount":"40.00 USD"}}]}}"#,
            "02".repeat(32),
            "03".repeat(32),
            "01".repeat(32),
        ),
    );
    let retained = f.dir.join("external-detail.bin");
    let retained = retained.to_str().unwrap();
    let before = f.head();
    let prepared = data(&f.ok(&["subledger", "detail", "--input", &input, "--out", retained]));
    assert_eq!(prepared.get("detail_rows"), Some(&Json::Int(3)));
    assert_eq!(prepared.get("summary_legs"), Some(&Json::Int(2)));
    assert_eq!(text(&prepared, "kind"), "Workpaper");
    assert_eq!(f.head(), before, "detail preparation does not publish");
    let document = data(&f.ok(&[
        "document",
        "add",
        retained,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]));
    let oid = text(&document, "oid");
    assert_eq!(oid, text(&prepared, "document_oid"));
    let source = format!("D:{oid}");
    let args = [
        "subledger",
        "feed",
        "--document",
        &source,
        "--date",
        "2026-03-15",
        "--key",
        "external-summary-001",
    ];

    let (exit, refusal) = f.run(&args);
    assert_eq!(exit, 3, "unreviewed source must refuse: {refusal}");
    assert!(refusal.contains("FA-REF-192"), "{refusal}");
    f.ok(&["attest", "review", &oid, "--as", "reviewer"]);

    let reviewed = f.head();
    let mut dry_run = args.to_vec();
    dry_run.push("--dry-run");
    let rehearsal = f.ok(&dry_run);
    let event = json::parse(rehearsal.lines().last().unwrap()).unwrap();
    assert_eq!(event.get("event"), Some(&Json::Str("plan".into())));
    assert_eq!(rows(&data(&rehearsal), "legs").len(), 2);
    assert_eq!(f.head(), reviewed, "rehearsal does not publish");

    let posted = data(&f.ok(&args));
    let entry = text(&posted, "vid");
    let posted_at = f.head();
    let report = data(&f.ok(&["subledger", "verify-feed", &entry]));
    assert_eq!(report.get("reconciled"), Some(&Json::Bool(true)));
    assert_eq!(report.get("detail_rows"), Some(&Json::Int(3)));
    assert_eq!(text(&report, "feed"), "vendor-ap");
    assert_eq!(text(&report, "batch_key"), "march-001");
    assert_eq!(text(&report, "document_oid"), oid);
    assert_eq!(report.get("doc_commit"), prepared.get("doc_commit"));
    assert_eq!(rows(&report, "summary_legs").len(), 2);
    for leg in rows(&report, "summary_legs") {
        assert_eq!(text(leg, "amount"), "100.00 USD");
        let dimensions = rows(leg, "dimension_set");
        match text(leg, "side").as_str() {
            "debit" => assert!(dimensions.is_empty()),
            "credit" => {
                assert_eq!(dimensions.len(), 1);
                assert_eq!(
                    dimensions[0].get("dimension"),
                    Some(&Json::Int(i128::from(fa_model::PARTY_DIMENSION))),
                );
                assert_eq!(text(&dimensions[0], "value").len(), 32);
            }
            side => panic!("unexpected side {side}"),
        }
    }
    assert_eq!(f.head(), posted_at, "reconciliation is read-only");

    let retry = f.ok(&args);
    let retry = json::parse(retry.lines().last().unwrap()).unwrap();
    assert_eq!(retry.get("event"), Some(&Json::Str("recorded".into())));
    assert_eq!(f.head(), posted_at, "exact retry adds nothing");

    let mut duplicate = args;
    duplicate[7] = "another-posting-key";
    let (exit, refusal) = f.run(&duplicate);
    assert_eq!(exit, 3, "the source identity is unique: {refusal}");
    assert!(refusal.contains("FA-REF-192"), "{refusal}");
    assert_eq!(f.head(), posted_at, "duplicate source publishes nothing");
}

fn event_data(output: &str, expected: &str) -> Json {
    output
        .lines()
        .map(|line| json::parse(line).unwrap())
        .find(|event| event.get("event").and_then(Json::as_str) == Some(expected))
        .unwrap_or_else(|| panic!("missing {expected}: {output}"))
        .get("data")
        .unwrap()
        .clone()
}

fn retain_daily_detail(f: &Fixture, key: &str) -> (String, String) {
    let input = f.file(&format!("{key}.json"), &format!(
        r#"{{"feed":"daily","batch_key":"{key}","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"1.00 USD"}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"1.00 USD"}}]}}"#,
        "01".repeat(32), "02".repeat(32),
    ));
    let path = f.dir.join(format!("{key}.bin"));
    let prepared = data(&f.ok(&[
        "subledger",
        "detail",
        "--input",
        &input,
        "--out",
        path.to_str().unwrap(),
    ]));
    let doc = data(&f.ok(&[
        "document",
        "add",
        path.to_str().unwrap(),
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]));
    let oid = text(&doc, "oid");
    (oid, text(&prepared, "doc_commit"))
}

#[test]
fn external_feed_batch_posts_all_reviewed_sources_at_one_sequence_or_none() {
    let f = Fixture::new();
    let (first, _) = retain_daily_detail(&f, "route-1");
    let (second, _) = retain_daily_detail(&f, "route-2");
    f.ok(&["attest", "review", &first, "--as", "reviewer"]);
    let input = f.file("feed-members.json", &format!(
        r#"[{{"document":"D:{first}","date":"2026-03-15","key":"post-route-1"}},{{"document":"D:{second}","date":"2026-03-15","key":"post-route-2"}}]"#
    ));
    let args = ["subledger", "feed", "--key", "routes", "--input", &input];
    let before = f.head();
    let (exit, refusal) = f.run(&args);
    assert_eq!(exit, 3, "{refusal}");
    assert!(refusal.contains("FA-REF-192"), "{refusal}");
    assert_eq!(
        f.head(),
        before,
        "a later unreviewed source cannot partially publish"
    );

    f.ok(&["attest", "review", &second, "--as", "reviewer"]);
    let before = f.head().parse::<i128>().unwrap();
    let duplicate = f.file("duplicate-source.json", &format!(
        r#"[{{"document":"D:{first}","date":"2026-03-15","key":"post-route-1"}},{{"document":"D:{first}","date":"2026-03-15","key":"another-member-key"}}]"#
    ));
    let (exit, refusal) = f.run(&[
        "subledger",
        "feed",
        "--key",
        "routes",
        "--input",
        &duplicate,
    ]);
    assert_eq!(exit, 3, "{refusal}");
    assert!(refusal.contains("FA-REF-192"), "{refusal}");
    assert_eq!(
        f.head(),
        before.to_string(),
        "duplicate delivery within the batch rolls back both members"
    );

    let mut rehearse = args.to_vec();
    rehearse.push("--dry-run");
    event_data(&f.ok(&rehearse), "batch_plan");
    assert_eq!(f.head(), before.to_string());

    let posted = event_data(&f.ok(&args), "batch_posted");
    let at = before + 1;
    assert_eq!(posted.get("recorded_at"), Some(&Json::Int(at)));
    assert_eq!(posted.get("already_recorded"), Some(&Json::Bool(false)));
    let members = rows(&posted, "members");
    assert_eq!(members.len(), 2);
    for (member, expected) in members.iter().zip(["route-1", "route-2"]) {
        let report = data(&f.ok(&["subledger", "verify-feed", &text(member, "vid")]));
        assert_eq!(text(&report, "batch_key"), expected);
        assert_eq!(report.get("reconciled"), Some(&Json::Bool(true)));
    }
    let retry = event_data(&f.ok(&args), "batch_posted");
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("outcome"), posted.get("outcome"));
    let retried = rows(&retry, "members");
    assert_eq!(retried.len(), members.len());
    for (original, recorded) in members.iter().zip(retried) {
        assert_eq!(original.get("vid"), recorded.get("vid"));
        assert_eq!(original.get("entry_digest"), recorded.get("entry_digest"));
    }
    assert_eq!(f.head(), at.to_string());
}

/// Two deliveries of one feed may post the same amounts on the same day. Each
/// is known by its reviewed document and has no room for a reason, so an
/// Agent, who needs one elsewhere, stages them and is told (fa-r8zg.38).
#[test]
fn an_agent_stages_equal_deliveries_of_a_feed_and_is_told() {
    let f = Fixture::new();
    let deliveries = ["route-1", "route-2", "route-3", "route-4"].map(|key| {
        let (oid, _) = retain_daily_detail(&f, key);
        f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
        format!("D:{oid}")
    });
    let feed = |document: &str, key: &str| {
        [
            "subledger",
            "feed",
            "--document",
            document,
            "--date",
            "2026-03-15",
            "--key",
            key,
        ]
        .map(str::to_string)
    };
    let posted = f.ok(&feed(&deliveries[0], "post-1")
        .each_ref()
        .map(String::as_str));
    let recorded = text(&data(&posted), "vid");

    let token = f.dir.join("feed-agent.tok");
    let token = token.to_str().unwrap();
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "feed-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--book-scope",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--out",
        token,
    ]);
    let as_agent = |args: &[&str], stdin: Option<&str>| {
        let mut full = vec!["--token", token];
        full.extend_from_slice(args);
        let (status, output) = f.run_with(&full, stdin);
        assert_eq!(status, 0, "args={args:?}\n{output}");
        let line = json::parse(output.lines().last().unwrap()).unwrap();
        rows(&line, "warnings")
            .iter()
            .map(|warning| warning.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    as_agent(&["draft", "new", "feeds"], None);
    let single = feed(&deliveries[1], "post-2");
    let mut single = single.each_ref().map(String::as_str).to_vec();
    single.extend(["--draft", "feeds"]);
    let said = as_agent(&single, None);
    assert!(
        said.iter().any(|warning| warning.contains(&recorded)),
        "{said:?}"
    );
    // A token session reads no host path, so the batch comes in on stdin.
    let members = format!(
        r#"[{{"document":"{}","date":"2026-03-15","key":"post-3"}},{{"document":"{}","date":"2026-03-15","key":"post-4"}}]"#,
        deliveries[2], deliveries[3],
    );
    let said = as_agent(
        &[
            "subledger",
            "feed",
            "--key",
            "routes",
            "--input",
            "-",
            "--draft",
            "feeds",
        ],
        Some(&members),
    );
    for member in ["member 0 ", "member 1 "] {
        assert!(
            said.iter()
                .any(|warning| warning.starts_with(member) && warning.contains(&recorded)),
            "{said:?}"
        );
    }

    // What cannot be recorded with it is refused before the posting laws are.
    for more in [
        r#""allow_duplicate":"Another route""#,
        r#""document":{"kind":"bill","number":"R-2","party":"V-1"}"#,
    ] {
        let intent = f.file(
            "named-feed.json",
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"named","external_subledger":"{}",{more}}}"#,
                deliveries[2],
            ),
        );
        let (exit, refusal) = f.run(&["post", "--intent", &intent]);
        assert_eq!(exit, 2, "{refusal}");
        assert!(refusal.contains("which is posted once"), "{refusal}");
    }
}

fn scenario_read_cap() -> fa_policy::Capability {
    fa_policy::Capability::embedded(fa_model::principal_vid("owner"), &["read"]).unwrap()
}

fn open_scenario_source(f: &Fixture) -> fa::Book {
    fa::Book::open_dir(
        &f.book,
        fa::BookKeys::load(&f.book.join("book.keys")).unwrap(),
        fa::Entropy::production(),
    )
    .unwrap()
}

fn scenario_amounts(f: &Fixture, name: &str, amount: &str) {
    let branch = format!("scenario:{name}");
    let report = data(&f.ok(&["tb", "--period", "FY2026-P03", "--branch", &branch]));
    for (code, side) in [("6000", "debits"), ("2000", "credits")] {
        let row = rows(&report, "rows")
            .iter()
            .find(|row| text(row, "code") == code)
            .unwrap();
        assert_eq!(text(row, side), amount);
    }
}

#[test]
fn native_subledger_commands_refuse_feed_only_scenario_mode_without_writes() {
    let f = Fixture::new();
    f.register("AR", "1200", "receivables");
    f.ok(&["scenario", "fork", "feed-only"]);
    let before = f.head();
    for mut command in [
        vec![
            "subledger",
            "add",
            "AP",
            "--control",
            "2000",
            "--kind",
            "payables",
        ],
        vec!["subledger", "list"],
        vec!["subledger", "show", "AR"],
        vec!["subledger", "verify", "AR", "--as-of", "2026-03-31"],
    ] {
        let expected = format!(
            "--scenario is not a flag of `fa subledger {}`; it belongs to subledger feed",
            command[1]
        );
        command.extend(["--scenario", "feed-only"]);
        let (exit, refusal) = f.run(&command);
        assert_eq!(exit, 2, "unsupported scenario mode: {command:?}: {refusal}");
        assert!(refusal.contains(&expected), "{refusal}");
        assert_eq!(
            f.head(),
            before,
            "a hypothetical request must not change trunk"
        );
    }
    // Registration remains available when the caller explicitly uses trunk.
    f.register("AP", "2000", "payables");
}

#[test]
fn external_feed_scenario_keeps_reviewed_sources_and_delivery_claims_off_trunk() {
    let f = Fixture::new();
    let (oid, _) = retain_daily_detail(&f, "hypothetical-delivery");
    f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
    f.ok(&["scenario", "fork", "feed-forecast"]);
    let source = format!("D:{oid}");
    let args = [
        "subledger",
        "feed",
        "--document",
        &source,
        "--date",
        "2026-03-15",
        "--key",
        "hypothetical-summary",
        "--description",
        "Counterfactual vendor costs",
        "--scenario",
        "feed-forecast",
    ];
    let before = f.head().parse::<i128>().unwrap();
    let trunk = data(&f.ok(&["tb", "--period", "FY2026-P03"]));
    let planned = event_data(&f.ok(&args), "scenario_run");
    assert_eq!(planned.get("recorded_at"), Some(&Json::Int(before + 1)));
    assert_eq!(planned.get("ordinal"), Some(&Json::Int(1)));
    assert_eq!(planned.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(f.head(), (before + 1).to_string());
    assert_eq!(
        data(&f.ok(&["tb", "--period", "FY2026-P03"])).get("rows"),
        trunk.get("rows"),
        "a hypothetical delivery never posts its summary to trunk"
    );
    let vid = fgdb_types::VId(u128::from_str_radix(&text(&planned, "entry"), 16).unwrap());
    {
        let read_cap = scenario_read_cap();
        let mut source = open_scenario_source(&f);
        assert!(
            source
                .read_entry(&read_cap, vid)
                .unwrap()
                .unwrap()
                .is_none()
        );
        let materialized = source
            .materialize_scenario(&read_cap, "feed-forecast")
            .unwrap()
            .unwrap();
        let entry = materialized
            .book
            .read_entry(&read_cap, vid)
            .unwrap()
            .unwrap()
            .unwrap()
            .0;
        assert_eq!(entry.proposal.legs.len(), 2);
        assert!(
            entry
                .proposal
                .legs
                .iter()
                .all(|leg| leg.amount.mantissa == 100)
        );
        assert_eq!(materialized.view.intents.len(), 1);
    }
    scenario_amounts(&f, "feed-forecast", "1.00 USD");

    // The actual delivery remains available and may use the same posting
    // identity after the fork. Its seal and source claim belong to trunk.
    let actual = data(&f.ok(&args[..args.len() - 2]));
    assert_eq!(text(&actual, "vid"), text(&planned, "entry"));
    assert_eq!(
        data(&f.ok(&["subledger", "verify-feed", &text(&actual, "vid")])).get("reconciled"),
        Some(&Json::Bool(true))
    );
    let at = f.head();
    let retry = event_data(&f.ok(&args), "scenario_run");
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(retry.get("control_entry"), planned.get("control_entry"));
    assert_eq!(retry.get("entry"), planned.get("entry"));
    assert_eq!(retry.get("recorded_at"), planned.get("recorded_at"));
    assert_eq!(f.head(), at, "retry ignores the later trunk delivery claim");
    scenario_amounts(&f, "feed-forecast", "1.00 USD");
}

#[test]
fn external_feed_scenario_batch_is_atomic_and_retries_its_original_source_prefix() {
    let f = Fixture::new();
    let (first, _) = retain_daily_detail(&f, "forecast-first");
    let (second, _) = retain_daily_detail(&f, "forecast-second");
    let (later, _) = retain_daily_detail(&f, "forecast-later");
    for oid in [&first, &second, &later] {
        f.ok(&["attest", "review", oid, "--as", "reviewer"]);
    }
    f.ok(&["scenario", "fork", "feed-batch"]);
    let members = |first_description: &str, second_document: &str| {
        format!(
            r#"[{{"document":"D:{first}","date":"2026-03-15","key":"forecast-post-first","description":"{first_description}"}},{{"document":"D:{second_document}","date":"2026-03-15","key":"forecast-post-second"}}]"#
        )
    };
    let duplicate = f.file(
        "forecast-duplicate.json",
        &members("Original review", &first),
    );
    let input = f.file(
        "forecast-members.json",
        &members("Original review", &second),
    );
    let args = [
        "subledger",
        "feed",
        "--input",
        &input,
        "--key",
        "forecast-group",
        "--scenario",
        "feed-batch",
    ];
    let before = f.head().parse::<i128>().unwrap();
    let mut duplicate_args = args;
    duplicate_args[3] = &duplicate;
    let (exit, refusal) = f.run(&duplicate_args);
    assert_eq!(exit, 3, "duplicate delivery must refuse: {refusal}");
    assert!(refusal.contains("FA-REF-192"), "{refusal}");
    assert_eq!(f.head(), before.to_string(), "no partial scenario Plan");
    assert!(
        open_scenario_source(&f)
            .scenario(&scenario_read_cap(), "feed-batch")
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );

    let original = event_data(&f.ok(&args), "scenario_batch_run");
    assert_eq!(original.get("recorded_at"), Some(&Json::Int(before + 1)));
    assert_eq!(original.get("ordinal"), Some(&Json::Int(1)));
    assert_eq!(rows(&original, "members").len(), 2);
    assert_eq!(original.get("rehearsed"), Some(&Json::Bool(true)));
    assert_eq!(f.head(), (before + 1).to_string());
    {
        let read_cap = scenario_read_cap();
        let mut source = open_scenario_source(&f);
        let scenario = source
            .materialize_scenario(&read_cap, "feed-batch")
            .unwrap()
            .unwrap();
        assert_eq!(scenario.view.intents.len(), 2);
        assert_eq!(
            scenario.view.intents[0].record,
            scenario.view.intents[1].record
        );
        assert_eq!(
            scenario.view.intents[0].recorded_at,
            scenario.view.intents[1].recorded_at
        );
        for member in rows(&original, "members") {
            let vid = fgdb_types::VId(u128::from_str_radix(&text(member, "entry"), 16).unwrap());
            assert!(
                source
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            assert!(
                scenario
                    .book
                    .read_entry(&read_cap, vid)
                    .unwrap()
                    .unwrap()
                    .is_some()
            );
        }
    }
    scenario_amounts(&f, "feed-batch", "2.00 USD");
    f.ok(&[
        "subledger",
        "feed",
        "--document",
        &later,
        "--date",
        "2026-03-15",
        "--key",
        "later-in-scenario",
        "--scenario",
        "feed-batch",
    ]);
    f.ok(&[
        "subledger",
        "feed",
        "--document",
        &first,
        "--date",
        "2026-03-15",
        "--key",
        "actual-first",
    ]);
    scenario_amounts(&f, "feed-batch", "3.00 USD");
    let changed = f.file("forecast-changed.json", &members("Changed review", &second));
    for discard in [false, true] {
        if discard {
            f.ok(&["scenario", "discard", "feed-batch"]);
        }
        let at = f.head();
        let retry = event_data(&f.ok(&args), "scenario_batch_run");
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        for field in ["control_entry", "recorded_at", "ordinal", "members"] {
            assert_eq!(retry.get(field), original.get(field), "{field}");
        }
        let mut changed_args = args;
        changed_args[3] = &changed;
        let (exit, refusal) = f.run(&changed_args);
        assert_eq!(
            exit, 6,
            "changed group cannot reuse its identity: {refusal}"
        );
        assert_eq!(f.head(), at, "neither an exact nor changed retry appends");
    }
}

#[test]
fn external_feed_scenarios_refuse_sources_and_reviews_received_after_the_fork() {
    let f = Fixture::new();
    let (reviewed, _) = retain_daily_detail(&f, "reviewed-before-fork");
    let (unreviewed, _) = retain_daily_detail(&f, "reviewed-after-fork");
    f.ok(&["attest", "review", &reviewed, "--as", "reviewer"]);
    f.ok(&["scenario", "fork", "frozen-feed"]);
    f.ok(&["attest", "review", &unreviewed, "--as", "reviewer"]);
    let (late, _) = retain_daily_detail(&f, "received-after-fork");
    f.ok(&["attest", "review", &late, "--as", "reviewer"]);
    let before = f.head();
    for (index, (source, expected)) in [(&unreviewed, "FA-REF-192"), (&late, "FA-REF-081")]
        .into_iter()
        .enumerate()
    {
        let key = format!("frozen-source-{index}");
        let args = [
            "subledger",
            "feed",
            "--document",
            source,
            "--date",
            "2026-03-15",
            "--key",
            &key,
        ];
        let mut current = args.to_vec();
        current.push("--dry-run");
        event_data(&f.ok(&current), "plan");

        let mut hypothetical = args.to_vec();
        hypothetical.extend(["--scenario", "frozen-feed"]);
        let (exit, refusal) = f.run(&hypothetical);
        assert_eq!(exit, 3, "fork-local evidence required: {refusal}");
        assert!(refusal.contains(expected), "{refusal}");

        let batch = f.file(&format!("frozen-batch-{index}.json"), &format!(
            r#"{{"idempotency_key":"frozen-group-{index}","intents":[{{"effective_date":"2026-03-15","idempotency_key":"good-member","external_subledger":"D:{reviewed}"}},{{"effective_date":"2026-03-15","idempotency_key":"bad-member","external_subledger":"D:{source}"}}]}}"#
        ));
        let (exit, refusal) = f.run(&["batch", "--intent", &batch, "--scenario", "frozen-feed"]);
        assert_eq!(
            exit, 3,
            "a deficient later member refuses the group: {refusal}"
        );
        assert!(refusal.contains(expected), "{refusal}");
        assert_eq!(f.head(), before, "no source failure publishes a Plan");
    }
    assert!(
        open_scenario_source(&f)
            .scenario(&scenario_read_cap(), "frozen-feed")
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    f.ok(&[
        "subledger",
        "feed",
        "--document",
        &reviewed,
        "--date",
        "2026-03-15",
        "--key",
        "supported-at-fork",
        "--scenario",
        "frozen-feed",
    ]);
    scenario_amounts(&f, "frozen-feed", "1.00 USD");
}

#[test]
fn reviewed_parent_detects_missing_and_unexpected_deliveries_at_a_fixed_prefix() {
    let f = Fixture::new();
    let batch = |key: &str| {
        let (oid, commitment) = retain_daily_detail(&f, key);
        f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
        (oid, commitment)
    };
    let (child, commit) = batch("expected");
    let (extra, _) = batch("extra");
    let input = f.file("source-parent.json", &format!(
        r#"{{"feed":"daily","extract_id":"march","from":"2026-03-01","through":"2026-03-31","detail_rows":2,"children":[{{"batch_key":"expected","doc_commit":"{commit}"}}],"totals":[{{"account":"6000","debits":"1.00 USD","credits":"0.00 USD"}},{{"account":"2000","debits":"0.00 USD","credits":"1.00 USD"}}]}}"#,
    ));
    let path = f.dir.join("parent.bin");
    let path = path.to_str().unwrap();
    let prepared = data(&f.ok(&["subledger", "manifest", "--input", &input, "--out", path]));
    let doc = data(&f.ok(&[
        "document",
        "add",
        path,
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
        "--mime",
        &text(&prepared, "mime"),
    ]));
    let parent = text(&doc, "oid");
    let command = ["subledger", "verify-manifest", &parent];
    let unreviewed_at = f.head();
    assert_eq!(f.run(&command).0, 3);
    f.ok(&["attest", "review", &parent, "--as", "reviewer"]);
    let incomplete_at = f.head();
    let incomplete = |(exit, output): (i32, String)| {
        assert_eq!(exit, 8, "{output}");
        event_data(&output, "external_feed_manifest_verified")
    };
    let report = incomplete(f.run(&command));
    assert_eq!(text(&report, "status"), "incomplete");
    assert_eq!(rows(&report, "missing"), [Json::Str("expected".into())]);
    assert_eq!(rows(&report, "cell_mismatches").len(), 2);
    assert_eq!(f.head(), incomplete_at);

    let post = |oid: &str, key: &str| {
        f.ok(&[
            "subledger",
            "feed",
            "--document",
            oid,
            "--date",
            "2026-03-15",
            "--key",
            key,
        ]);
    };
    post(&child, "original");
    let complete_at = f.head();
    let complete = data(&f.ok(&command));
    assert_eq!(text(&complete, "status"), "complete");
    assert_eq!(complete.get("actual_rows"), Some(&Json::Int(2)));
    post(&extra, "additional");
    let report = incomplete(f.run(&command));
    assert_eq!(text(&report, "status"), "incomplete");
    assert_eq!(rows(&report, "unexpected"), [Json::Str("extra".into())]);
    let historical =
        |at: &str| f.run(&["subledger", "verify-manifest", &parent, "--as-known-at", at]);
    assert_eq!(historical(&unreviewed_at).0, 3);
    assert_eq!(
        text(&incomplete(historical(&incomplete_at)), "status"),
        "incomplete"
    );
    assert_eq!(data(&historical(&complete_at).1), complete);
}

#[test]
fn aggregate_feed_certificate_reopens_replays_and_exposes_zero_net_control_contamination() {
    let f = Fixture::new();
    let detail = f.file("aggregate-source.json", &format!(
        r#"{{"feed":"vendor-ap","batch_key":"aggregate-001","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"100.00 USD"}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"100.00 USD","party":"V-1"}}]}}"#,
        "01".repeat(32), "02".repeat(32),
    ));
    let detail_path = f.dir.join("aggregate-detail.bin");
    f.ok(&[
        "subledger",
        "detail",
        "--input",
        &detail,
        "--out",
        detail_path.to_str().unwrap(),
    ]);
    let document = data(&f.ok(&[
        "document",
        "add",
        detail_path.to_str().unwrap(),
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]));
    let oid = text(&document, "oid");
    f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
    f.ok(&[
        "subledger",
        "feed",
        "--document",
        &format!("D:{oid}"),
        "--date",
        "2026-03-15",
        "--key",
        "aggregate-summary",
    ]);
    let at = f.head();
    let request = [
        "subledger",
        "reconcile-feed",
        "vendor-ap",
        "--control",
        "2000",
        "--as-of",
        "2026-03-31",
    ];
    let plain = data(&f.ok(&request));
    assert_eq!(plain.get("reconciled"), Some(&Json::Bool(true)));
    assert_eq!(rows(&plain, "batches").len(), 1);
    assert!(rows(&plain, "unattributed").is_empty());
    assert_eq!(
        text(&rows(&plain, "totals")[0], "detail_credits"),
        "100.00 USD"
    );
    assert_eq!(
        text(&rows(&plain, "totals")[0], "register_credits"),
        "100.00 USD"
    );
    assert_eq!(f.head(), at, "plain reconciliation does not publish");

    let path = f.dir.join("aggregate.cert");
    let mut certify = request.to_vec();
    certify.extend(["--certificate-out", path.to_str().unwrap()]);
    let produced = f.ok(&certify);
    assert_eq!(event_data(&produced, "external_feed_reconciled"), plain);
    let metadata = event_data(&produced, "report_certificate");
    let locator = format!("C:{}", text(&metadata, "oid"));
    assert!(text(&metadata, "replay_command").contains("--expect"));
    let bytes = std::fs::read(&path).unwrap();
    let artifact = fa::ReportArtifact::decode(&bytes).unwrap();
    assert_eq!(artifact.family(), fa::ReportArtifactFamily::ExternalFeed);
    let expected = format!(
        r#"{{"kind":"external-feed-reconciliation","feed":"vendor-ap","control_account":"2000","through":"2026-03-31","known_at":{at}}}"#,
    );
    assert_eq!(
        text(
            &data(&f.ok(&["certificate", "status", &locator, "--expect", &expected])),
            "status"
        ),
        "Current"
    );
    for wrong in [
        expected.replace("vendor-ap", "different-feed"),
        expected.replace("2000", "1200"),
        expected.replace("2026-03-31", "2026-03-30"),
    ] {
        let (exit, refusal) = f.run(&["replay", &locator, "--expect", &wrong]);
        assert_eq!(exit, 8, "wrong recipient request: {refusal}");
    }
    let (exit, refusal) = f.run(&["replay", &locator]);
    assert_eq!(
        exit, 8,
        "a delivered artifact cannot provide its own expected request: {refusal}"
    );

    // Equal debit and credit additions leave the net balance unchanged. They
    // still have no reviewed source in this feed and must never disappear.
    let contamination = f.file("unmatched-control.json", r#"{"effective_date":"2026-03-16","idempotency_key":"unmatched-control","legs":[{"side":"debit","account":"2000","amount":"10.00 USD","party":"V-1"},{"side":"credit","account":"2000","amount":"10.00 USD","party":"V-1"}]}"#);
    f.ok(&[
        "post",
        "--intent",
        &contamination,
        "--evidence",
        &f.evidence,
    ]);
    let current = data(&f.ok(&request));
    assert_eq!(current.get("reconciled"), Some(&Json::Bool(false)));
    assert_eq!(rows(&current, "unattributed").len(), 2);
    assert_eq!(
        text(&rows(&current, "totals")[0], "detail_credits"),
        "100.00 USD"
    );
    assert_eq!(
        text(&rows(&current, "totals")[0], "control_credits"),
        "110.00 USD"
    );
    assert_eq!(
        text(&rows(&current, "totals")[0], "control_debits"),
        "10.00 USD"
    );
    let status = data(&f.ok(&["certificate", "status", &locator, "--expect", &expected]));
    assert_eq!(text(&status, "status"), "SupersededBy");
    assert_eq!(rows(&status, "later_entries").len(), 1);
    let before = f.head();
    let output = f.dir.join("aggregate.replayed");
    let replayed = f.ok(&[
        "replay",
        &locator,
        "--expect",
        &expected,
        "--output",
        output.to_str().unwrap(),
    ]);
    assert_eq!(event_data(&replayed, "external_feed_reconciled"), plain);
    assert_eq!(std::fs::read(&output).unwrap(), artifact.output());
    assert_eq!(f.head(), before, "historical replay does not publish");
}

#[test]
fn external_feed_dimensions_preserve_canonical_bytes_and_gross_cells() {
    let f = Fixture::new();
    for center in ["OPS", "SALES"] {
        f.ok(&["dimension", "add", "cost_center", center, "--name", center]);
    }
    let project = data(&f.ok(&["dimension", "add", "project", "P-7", "--name", "P-7"]));
    let project = project.get("value").unwrap();
    let project_id = project.get("dimension_id").unwrap().clone();
    let project_vid = text(project, "vid");
    f.ok(&["dimension", "require", "cost_center", "6000"]);
    let input = format!(
        r#"{{"feed":"dimensional","batch_key":"march","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"60.00 USD","dimensions":{{"project":"P-7","cost_center":"OPS"}}}},{{"source_digest":"{}","account":"6000","side":"debit","amount":"40.00 USD","dimensions":{{"cost_center":"OPS","project":"P-7"}}}},{{"source_digest":"{}","account":"6000","side":"debit","amount":"25.00 USD","dimensions":{{"project":"P-7","cost_center":"SALES"}}}},{{"source_digest":"{}","account":"6000","side":"credit","amount":"25.00 USD","dimensions":{{"cost_center":"SALES","project":"P-7"}}}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"100.00 USD","party":"V-1","dimensions":{{"project":"P-7","cost_center":"OPS"}}}}]}}"#,
        "02".repeat(32),
        "01".repeat(32),
        "03".repeat(32),
        "04".repeat(32),
        "05".repeat(32),
    );
    let source = f.file("dimensional.json", &input);
    let path = f.dir.join("dimensional.bin");
    let before = f.head();
    let prepared = data(&f.ok(&[
        "subledger",
        "detail",
        "--input",
        &source,
        "--out",
        path.to_str().unwrap(),
    ]));
    assert_eq!(prepared.get("detail_rows"), Some(&Json::Int(5)));
    assert_eq!(prepared.get("summary_legs"), Some(&Json::Int(4)));
    assert_eq!(
        prepared.get("encoded_bytes"),
        Some(&Json::Int(i128::from(
            std::fs::metadata(&path).unwrap().len()
        )))
    );
    assert_eq!(
        prepared.get("max_encoded_bytes"),
        Some(&Json::Int(fa::MAX_EXTERNAL_DETAIL_BYTES as i128))
    );
    let reordered = input
        .replace(
            r#""project":"P-7","cost_center":"OPS""#,
            r#""cost_center":"OPS","project":"P-7""#,
        )
        .replace(
            r#""project":"P-7","cost_center":"SALES""#,
            r#""cost_center":"SALES","project":"P-7""#,
        );
    let reordered = f.file("reordered-dimensions.json", &reordered);
    let equivalent = data(&f.ok(&["subledger", "detail", "--input", &reordered]));
    assert_eq!(equivalent.get("bytes"), prepared.get("bytes"));
    assert_eq!(equivalent.get("doc_commit"), prepared.get("doc_commit"));
    assert_eq!(f.head(), before, "preparing retained detail is read-only");

    let document = data(&f.ok(&[
        "document",
        "add",
        path.to_str().unwrap(),
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
    ]));
    let oid = text(&document, "oid");
    f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
    let args = [
        "subledger",
        "feed",
        "--document",
        &oid,
        "--date",
        "2026-03-15",
        "--key",
        "dimensional-summary",
    ];
    let posted = data(&f.ok(&args));
    let at = f.head();
    let report = data(&f.ok(&["subledger", "verify-feed", &text(&posted, "vid")]));
    assert_eq!(report.get("reconciled"), Some(&Json::Bool(true)));
    assert_eq!(rows(&report, "summary_legs").len(), 4);
    let mut attributed_counterparts = 0;
    for leg in rows(&report, "summary_legs") {
        let dimensions = rows(leg, "dimension_set");
        assert!(dimensions.iter().any(|dimension| {
            dimension.get("dimension") == Some(&project_id)
                && text(dimension, "value") == project_vid
        }));
        let ids: Vec<_> = dimensions
            .iter()
            .map(|dimension| match dimension.get("dimension") {
                Some(Json::Int(id)) => *id,
                other => panic!("dimension id: {other:?}"),
            })
            .collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
        if ids.contains(&i128::from(fa_model::PARTY_DIMENSION)) {
            attributed_counterparts += 1;
            assert_eq!(dimensions.len(), 3);
            assert_eq!(text(leg, "side"), "credit");
            assert_eq!(text(leg, "amount"), "100.00 USD");
        }
    }
    assert_eq!(attributed_counterparts, 1);
    for (center, debits, credits) in [
        ("OPS", "100.00 USD", "0.00 USD"),
        ("SALES", "25.00 USD", "25.00 USD"),
    ] {
        let selector = format!("cost_center={center}");
        let tb = data(&f.ok(&["tb", "--period", "FY2026-P03", "--dimension", &selector]));
        let expense = rows(&tb, "rows")
            .iter()
            .find(|row| text(row, "code") == "6000")
            .unwrap();
        assert_eq!(text(expense, "debits"), debits);
        assert_eq!(text(expense, "credits"), credits);
    }
    f.ok(&args);
    assert_eq!(f.head(), at, "retry and dimensional reads add no entries");
    f.ok(&["verify", "registers", "--period", "FY2026-P03"]);
}

#[test]
fn feed_preflight_measures_the_canonical_byte_bound_before_creating_output() {
    let f = Fixture::new();
    let source = |count: usize| {
        let rows = (1..=count)
            .map(|i| {
                let (side, account) = if i % 2 == 1 {
                    ("debit", "6000")
                } else {
                    ("credit", "2000")
                };
                format!(r#"{{"source_digest":"{i:064x}","account":"{account}","side":"{side}","amount":"1.00 USD"}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        f.file("sizing.json", &format!(r#"{{"feed":"daily","batch_key":"march","effective_date":"2026-03-15","rows":[{rows}]}}"#))
    };
    let before = f.head();
    let measured = |count| {
        let prepared = data(&f.ok(&["subledger", "detail", "--input", &source(count)]));
        i128::try_from(text(&prepared, "bytes").len() / 2).unwrap()
    };
    // Each canonical row in this fixture has the same width. Measure two
    // valid populations to predict the oversize result independently.
    let small = measured(64);
    let medium = measured(96);
    let expected = medium + (medium - small);
    let out = f.dir.join("oversized.bin");
    let (exit, output) = f.run(&[
        "subledger",
        "detail",
        "--input",
        &source(128),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(exit, 3, "{output}");
    let refused = data(&output);
    let refusal = refused.get("refusal").unwrap();
    assert_eq!(text(refusal, "code"), "FA-REF-192");
    let locus = refusal.get("where").unwrap();
    assert_eq!(locus.get("encoded_bytes"), Some(&Json::Int(expected)));
    assert_eq!(
        locus.get("max_encoded_bytes"),
        Some(&Json::Int(fa::MAX_EXTERNAL_DETAIL_BYTES as i128))
    );
    assert!(!out.exists());
    assert_eq!(f.head(), before);
}

#[test]
fn external_feed_dimensions_reject_bad_shapes_and_enforce_posting_policy() {
    let f = Fixture::new();
    for code in ["OPS", "BLOCKED"] {
        f.ok(&["dimension", "add", "cost_center", code, "--name", code]);
    }
    f.ok(&[
        "dimension",
        "add",
        "cost_center",
        "FUTURE",
        "--name",
        "Future center",
        "--from",
        "2026-03-16",
    ]);
    f.ok(&[
        "dimension",
        "add",
        "cost_center",
        "EXPIRED",
        "--name",
        "Expired center",
        "--from",
        "2026-03-01",
        "--to",
        "2026-03-15",
    ]);
    f.ok(&["dimension", "require", "cost_center", "6000"]);
    f.ok(&[
        "dimension",
        "constrain",
        "cost_center",
        "6000",
        "--forbid",
        "BLOCKED",
    ]);
    let batch = |key: &str, dimensions: &str| {
        format!(
            r#"{{"feed":"dimension-policy","batch_key":"{key}","effective_date":"2026-03-15","rows":[{{"source_digest":"{}","account":"6000","side":"debit","amount":"1.00 USD","dimensions":{dimensions}}},{{"source_digest":"{}","account":"2000","side":"credit","amount":"1.00 USD","party":"V-1"}}]}}"#,
            "01".repeat(32),
            "02".repeat(32),
        )
    };
    let before = f.head();
    for (index, dimensions) in [
        r#""OPS""#,
        r#"["OPS"]"#,
        r#"{"not_registered":"OPS"}"#,
        r#"{"cost_center":7}"#,
        r#"{"cost_center":""}"#,
        r#"{"party":"V-1"}"#,
        r#"{"cost_center":"OPS","cost_center":"BLOCKED"}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let key = format!("bad-shape-{index}");
        let input = f.file(&format!("{key}.json"), &batch(&key, dimensions));
        let path = f.dir.join(format!("{key}.bin"));
        let (exit, refusal) = f.run(&[
            "subledger",
            "detail",
            "--input",
            &input,
            "--out",
            path.to_str().unwrap(),
        ]);
        assert_eq!(exit, 2, "dimensions={dimensions}: {refusal}");
        assert!(
            !path.exists(),
            "invalid detail must not create a retained artifact"
        );
        assert_eq!(f.head(), before);
    }
    for (key, dimensions, expected_exit, refusal_id) in [
        ("missing", "{}", 3, "FA-REF-005"),
        (
            "unknown",
            r#"{"cost_center":"UNDECLARED"}"#,
            2,
            "FA-REF-100",
        ),
        ("future", r#"{"cost_center":"FUTURE"}"#, 3, "FA-REF-195"),
        ("expired", r#"{"cost_center":"EXPIRED"}"#, 3, "FA-REF-195"),
        ("forbidden", r#"{"cost_center":"BLOCKED"}"#, 3, "FA-REF-207"),
    ] {
        let input = f.file(&format!("{key}.json"), &batch(key, dimensions));
        let path = f.dir.join(format!("{key}.bin"));
        f.ok(&[
            "subledger",
            "detail",
            "--input",
            &input,
            "--out",
            path.to_str().unwrap(),
        ]);
        let document = data(&f.ok(&[
            "document",
            "add",
            path.to_str().unwrap(),
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ]));
        let oid = text(&document, "oid");
        f.ok(&["attest", "review", &oid, "--as", "reviewer"]);
        let before = f.head();
        let args = [
            "subledger",
            "feed",
            "--document",
            &oid,
            "--date",
            "2026-03-15",
            "--key",
            key,
        ];
        let mut dry_run = args.to_vec();
        dry_run.push("--dry-run");
        for command in [dry_run.as_slice(), args.as_slice()] {
            let (exit, refusal) = f.run(command);
            assert_eq!(exit, expected_exit, "{key}: {refusal}");
            assert!(refusal.contains(refusal_id), "{key}: {refusal}");
            assert_eq!(f.head(), before, "{key}: refused detail must not post");
        }
    }
}
