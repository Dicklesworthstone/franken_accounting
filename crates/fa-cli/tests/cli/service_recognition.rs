use super::*;

struct ReleaseBook {
    dir: PathBuf,
    book: PathBuf,
    funding: String,
    evidence: String,
}

impl ReleaseBook {
    fn new(name: &str, amount: &str) -> std::io::Result<Self> {
        let dir = tmp(name)?;
        let book = dir.join("book");
        let mut fixture = Self {
            dir,
            book,
            funding: String::new(),
            evidence: String::new(),
        };
        fixture.ok(&["book", "create", "--name", "Daily Service"]);
        let chart = write(
            &fixture.dir,
            "chart.json",
            r#"{"accounts":[
                {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
                {"code":"2300","name":"Deferred service","type":"Liability","unit":"USD"},
                {"code":"4000","name":"Service revenue","type":"Revenue","unit":"USD"}
            ]}"#,
        );
        fixture.ok(&["chart", "import", &chart]);
        fixture.ok(&["period", "create", "--fiscal-year", "2024"]);
        fixture.ok(&["period", "open", "FY2024-P02"]);
        fixture.ok(&[
            "dimension",
            "add",
            "department",
            "OPS",
            "--name",
            "Operations",
            "--from",
            "2024-01-01",
        ]);
        for account in ["2300", "4000"] {
            fixture.ok(&["dimension", "require", "department", account]);
        }
        fixture.evidence = source_doc(&fixture.dir, &fixture.book);
        let intent = write(
            &fixture.dir,
            "funding.json",
            &format!(
                r#"{{"effective_date":"2024-02-27","idempotency_key":"prepay","legs":[
                    {{"side":"debit","account":"1000","amount":"{amount} USD"}},
                    {{"side":"credit","account":"2300","amount":"{amount} USD","dimensions":{{"department":"OPS"}}}}
                ]}}"#,
            ),
        );
        let posted = fixture.ok(&["post", "--intent", &intent, "--evidence", &fixture.evidence]);
        fixture.funding = field(&posted, "vid").unwrap().to_string();
        Ok(fixture)
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let mut args = args.to_vec();
        args.push("--json");
        fa(Some(&self.book), &args)
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, out, err) = self.run(args);
        assert_eq!(code, 0, "{args:?}: {out} {err}");
        out
    }

    fn head(&self) -> u64 {
        field(&self.ok(&["book", "info"]), "known_at")
            .unwrap()
            .parse()
            .unwrap()
    }

    fn selectors(&self) -> Vec<&str> {
        vec![
            "schedule",
            "recognize",
            "--account",
            "2300",
            "--source",
            &self.funding,
            "--leg",
            "1",
            "--start",
            "2024-02-28",
            "--end",
            "2024-03-01",
        ]
    }

    fn plan_args<'a>(&'a self, path: &'a str) -> Vec<&'a str> {
        let mut args = self.selectors();
        args.extend([
            "--revenue",
            "4000",
            "--key",
            "service-release",
            "--dry-run",
            "--plan-out",
            path,
        ]);
        args
    }
}

impl ReleaseBook {
    fn through_args<'a>(&'a self, period: &'a str, key: &'a str, path: &'a str) -> Vec<&'a str> {
        let mut args = self.selectors();
        args.extend([
            "--through-period",
            period,
            "--revenue",
            "4000",
            "--key",
            key,
            "--dry-run",
            "--plan-out",
            path,
        ]);
        args
    }

    fn refuse_through(&self, args: &[&str], path: &str) {
        let before = self.head();
        let (code, out, err) = self.run(args);
        assert_eq!(code, 2, "{args:?}: {out} {err}");
        assert!(!Path::new(path).exists(), "refused plan left a file");
        assert_eq!(self.head(), before);
    }

    fn release_through(&self, period: &str, key: &str, date: &str, amount: &str) {
        let path = self.dir.join(format!("{key}.plan")).display().to_string();
        let before = self.head();
        let out = self.ok(&self.through_args(period, key, &path));
        assert_eq!(field(&out, "event"), Some("batch_plan"));
        let planned = doc(&out);
        let members = arr(&planned, "members");
        assert_eq!(members.len(), 1);
        let entry = &members[0];
        assert_eq!(text(entry, "period"), period);
        assert_eq!(text(entry, "effective_date"), date);
        assert_eq!(text(entry, "class"), "Adjusting");
        assert_eq!(
            text(&arr(entry, "evidence")[0], "document_oid"),
            self.evidence
        );
        let legs = arr(entry, "legs");
        assert_eq!(legs.len(), 2);
        assert_eq!(text(&legs[0], "account"), "2300");
        assert_eq!(text(&legs[1], "account"), "4000");
        for leg in legs {
            assert_eq!(text(leg, "amount"), amount);
            assert_eq!(arr(leg, "dimensions").len(), 1);
        }
        let links = arr(&legs[0], "settles");
        assert_eq!(links.len(), 1);
        assert_eq!(text(&links[0], "entry"), self.funding);
        assert_eq!(int(&links[0], "ordinal"), Some(1));
        assert_eq!(text(&links[0], "amount"), amount);
        assert_eq!(self.head(), before);

        let commit = ["commit", "--plan", &path, "--grant", "read"];
        let posted = doc(&self.ok(&commit));
        assert_eq!(posted.get("already_recorded"), Some(&Json::Bool(false)));
        assert_eq!(text(&posted, "plan_digest"), text(&planned, "plan_digest"));
        let retry = doc(&self.ok(&commit));
        assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
        for key in [
            "members",
            "recorded_at",
            "certificate_digest",
            "plan_digest",
        ] {
            assert_eq!(retry.get(key), posted.get(key), "{key}");
        }
        let activity = doc(&self.ok(&["tb", "--period", period, "--activity"]));
        for (code, side) in [("2300", "debits"), ("4000", "credits")] {
            let row = arr(&activity, "rows")
                .iter()
                .find(|row| text(row, "code") == code)
                .unwrap();
            assert_eq!(text(row, side), amount);
        }
        assert_eq!(self.head(), before + 1);
    }
}

#[test]
fn recognition_advances_only_through_the_selected_period_on_the_original_service_term()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-progress", "1.00")?;
    // Leap day completes two of three service days. March is still unopened.
    f.release_through("FY2024-P02", "feb-release", "2024-02-29", "0.67 USD");
    let outstanding = doc(&f.ok(&["open-items", "--account", "2300"]));
    let funding = arr(&outstanding, "items")
        .iter()
        .find(|row| text(row, "entry") == f.funding)
        .unwrap();
    assert_eq!(text(funding, "applied"), "0.67 USD");
    assert_eq!(text(funding, "open"), "0.33 USD");
    let path = f.dir.join("refused.plan").display().to_string();
    f.refuse_through(&f.through_args("FY2024-P02", "repeat-feb", &path), &path);

    f.ok(&["period", "open", "FY2024-P03"]);
    let mut changed = f.through_args("FY2024-P03", "changed-term", &path);
    let end = changed.iter().position(|arg| *arg == "--end").unwrap();
    changed[end + 1] = "2024-03-02";
    f.refuse_through(&changed, &path);
    // Ceiling also yields 0.67 for February. A matching amount cannot
    // establish that a prior release used the selected rounding law.
    let mut rounding = f.through_args("FY2024-P03", "changed-rounding", &path);
    rounding.extend(["--rounding-law", "Ceiling"]);
    f.refuse_through(&rounding, &path);

    f.release_through("FY2024-P03", "mar-release", "2024-03-01", "0.33 USD");
    f.refuse_through(&f.through_args("FY2024-P03", "repeat-mar", &path), &path);
    Ok(())
}

#[test]
fn recognition_rejects_an_out_of_term_cutoff_and_a_refund_equal_to_the_first_release()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-refund-progress", "1.00")?;
    f.ok(&["period", "open", "FY2024-P03"]);
    let path = f.dir.join("refused.plan").display().to_string();
    let mut no_plan = f.selectors();
    no_plan.extend(["--through-period", "FY2024-P02"]);
    f.refuse_through(&no_plan, &path);
    for (period, key) in [("FY2024-P01", "too-early"), ("FY2024-P04", "too-late")] {
        f.refuse_through(&f.through_args(period, key, &path), &path);
    }

    // The funding, date, evidence, dimensions and amount all match the
    // February target. This linked debit returned cash to the customer.
    let refund = write(
        &f.dir,
        "refund.json",
        &format!(
            r#"{{"effective_date":"2024-02-29","idempotency_key":"feb-refund","legs":[
                {{"side":"debit","account":"2300","amount":"0.67 USD","dimensions":{{"department":"OPS"}},
                 "settles":[{{"entry":"{}","ordinal":1,"amount":"0.67 USD"}}]}},
                {{"side":"credit","account":"1000","amount":"0.67 USD"}}
            ]}}"#,
            f.funding,
        ),
    );
    f.ok(&["post", "--intent", &refund, "--evidence", &f.evidence]);
    let open = doc(&f.ok(&["open-items", "--account", "2300"]));
    let item = arr(&open, "items")
        .iter()
        .find(|row| text(row, "entry") == f.funding)
        .unwrap();
    assert_eq!(text(item, "applied"), "0.67 USD");
    assert_eq!(text(item, "open"), "0.33 USD");
    f.refuse_through(&f.through_args("FY2024-P03", "after-refund", &path), &path);
    Ok(())
}

impl ReleaseBook {
    fn progress_args(&self) -> Vec<&str> {
        let mut args = self.selectors();
        args.extend(["--progress", "--revenue", "4000"]);
        args
    }

    fn progress(&self, at: Option<u64>) -> Json {
        let head = self.head();
        let seq = at.map(|seq| seq.to_string());
        let mut args = self.progress_args();
        if let Some(seq) = seq.as_deref() {
            args.extend(["--as-known-at", seq]);
        }
        let out = self.ok(&args);
        assert_eq!(field(&out, "event"), Some("service_recognition_progress"));
        let report = doc(&out);
        assert_eq!(
            int(&report, "known_at"),
            Some(i128::from(at.unwrap_or(head)))
        );
        assert_eq!(text(&report, "revenue"), "4000");
        assert_eq!(text(&report, "term_digest").len(), 64);
        assert_eq!(self.head(), head, "reading progress must not publish");
        report
    }

    fn check_progress_entry(&self, row: &Json, date: &str, recorded_at: u64) {
        assert_eq!(text(row, "status"), "posted");
        assert_eq!(int(row, "recorded_at"), Some(i128::from(recorded_at)));
        let entry = text(row, "entry");
        assert_eq!(entry.len(), 32);
        let shown = doc(&self.ok(&["entry", "show", entry]));
        assert_eq!(text(&shown, "class"), "Adjusting");
        assert_eq!(text(&shown, "effective_date"), date);
        assert_eq!(text(row, "entry_digest"), text(&shown, "entry_digest"));
        assert_eq!(int(row, "recorded_at"), int(&shown, "recorded_at"));
    }
}

fn check_unposted_release(row: &Json, status: &str) {
    assert_eq!(text(row, "status"), status);
    for field in ["entry", "entry_digest", "recorded_at"] {
        assert_eq!(row.get(field), Some(&Json::Null), "{field}: {row:?}");
    }
}

#[test]
fn recognition_progress_replays_each_prefix_and_distinguishes_projected_from_live_remaining()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-progress-history", "1.00")?;
    let before = f.head();
    let initial = f.progress(None);
    assert_eq!(text(&initial, "original_funding"), "1.00 USD");
    assert_eq!(text(&initial, "recognized"), "0.00 USD");
    assert_eq!(text(&initial, "remaining"), "1.00 USD");
    let periods = arr(&initial, "periods");
    assert_eq!(periods.len(), 2);
    for (row, (code, release, remaining)) in periods.iter().zip([
        ("FY2024-P02", "0.67 USD", "0.33 USD"),
        ("FY2024-P03", "0.33 USD", "0.00 USD"),
    ]) {
        assert_eq!(text(row, "period"), code);
        assert_eq!(text(row, "release"), release);
        assert_eq!(text(row, "remaining"), remaining);
        check_unposted_release(row, "outstanding");
    }

    f.release_through("FY2024-P02", "feb-progress", "2024-02-29", "0.67 USD");
    let feb = f.head();
    let partial = f.progress(None);
    assert_eq!(text(&partial, "recognized"), "0.67 USD");
    assert_eq!(text(&partial, "remaining"), "0.33 USD");
    let rows = arr(&partial, "periods");
    assert_eq!(rows.len(), 2);
    f.check_progress_entry(&rows[0], "2024-02-29", feb);
    assert_eq!(rows[1], periods[1]);

    // Ceiling has the same February amount. Its term still differs.
    let mut changed = f.progress_args();
    changed.extend(["--rounding-law", "Ceiling"]);
    let (code, out, err) = f.run(&changed);
    assert_eq!(code, 2, "{out} {err}");
    assert_eq!(f.head(), feb);

    f.ok(&["period", "open", "FY2024-P03"]);
    f.release_through("FY2024-P03", "mar-progress", "2024-03-01", "0.33 USD");
    let mar = f.head();
    let complete = f.progress(None);
    assert_eq!(text(&complete, "recognized"), "1.00 USD");
    assert_eq!(text(&complete, "remaining"), "0.00 USD");
    for report in [&partial, &complete] {
        assert_eq!(text(report, "original_funding"), "1.00 USD");
        assert_eq!(text(report, "term_digest"), text(&initial, "term_digest"));
    }
    let final_rows = arr(&complete, "periods");
    assert_eq!(final_rows.len(), 2);
    assert_eq!(final_rows[0], rows[0]);
    f.check_progress_entry(&final_rows[1], "2024-03-01", mar);
    assert_eq!(f.progress(Some(before)), initial);
    assert_eq!(f.progress(Some(feb)), partial);
    assert_eq!(f.progress(Some(mar)), complete);
    assert_eq!(f.head(), mar);
    Ok(())
}

#[test]
fn recognition_progress_excludes_a_linked_refund_and_marks_rounded_zero_periods()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-progress-refund", "0.01")?;
    let before = f.head();
    let initial = f.progress(None);
    let rows = arr(&initial, "periods");
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "release"), "0.01 USD");
    check_unposted_release(&rows[0], "outstanding");
    assert_eq!(text(&rows[1], "release"), "0.00 USD");
    check_unposted_release(&rows[1], "zero");

    // A fully settled credit need not have earned any revenue.
    let refund = write(
        &f.dir,
        "progress-refund.json",
        &format!(
            r#"{{"effective_date":"2024-02-29","idempotency_key":"progress-refund","legs":[
                {{"side":"debit","account":"2300","amount":"0.01 USD","dimensions":{{"department":"OPS"}},
                 "settles":[{{"entry":"{}","ordinal":1,"amount":"0.01 USD"}}]}},
                {{"side":"credit","account":"1000","amount":"0.01 USD"}}
            ]}}"#,
            f.funding,
        ),
    );
    f.ok(&["post", "--intent", &refund, "--evidence", &f.evidence]);
    let after = f.head();
    let (code, out, err) = f.run(&f.progress_args());
    assert_eq!(code, 2, "{out} {err}");
    assert_eq!(f.progress(Some(before)), initial);
    assert_eq!(f.head(), after);
    Ok(())
}

#[test]
fn recognition_plans_one_atomic_settlement_batch_and_retries_its_exact_receipt()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-release", "1.00")?;
    let path = f.dir.join("release.plan").display().to_string();
    let args = f.plan_args(&path);
    let before = f.head();
    // February is open, March is not. The later member must refuse the
    // complete plan without publishing February or leaking a usable plan.
    let (code, out, err) = f.run(&args);
    assert_ne!(code, 0, "{out} {err}");
    assert!(out.contains("batch member 1"), "{out} {err}");
    assert!(!Path::new(&path).exists());
    assert_eq!(f.head(), before);

    f.ok(&["period", "open", "FY2024-P03"]);
    let before = f.head();
    let forecast = doc(&f.ok(&f.selectors()));
    let planned = f.ok(&args);
    assert_eq!(field(&planned, "event"), Some("batch_plan"));
    let planned = doc(&planned);
    let members = arr(&planned, "members");
    assert_eq!(members.len(), 2);
    for (index, (period, date, amount)) in [
        ("FY2024-P02", "2024-02-29", "0.67 USD"),
        ("FY2024-P03", "2024-03-01", "0.33 USD"),
    ]
    .into_iter()
    .enumerate()
    {
        let entry = &members[index];
        assert_eq!(text(entry, "class"), "Adjusting");
        assert_eq!(text(entry, "period"), period);
        assert_eq!(text(entry, "effective_date"), date);
        assert_eq!(text(&arr(entry, "evidence")[0], "document_oid"), f.evidence);
        let legs = arr(entry, "legs");
        assert_eq!(legs.len(), 2);
        assert_eq!(text(&legs[0], "account"), "2300");
        assert_eq!(text(&legs[1], "account"), "4000");
        assert_eq!(text(&legs[0], "amount"), amount);
        assert_eq!(text(&legs[1], "amount"), amount);
        assert_eq!(arr(&legs[0], "dimensions").len(), 1);
        assert_eq!(arr(&legs[0], "dimensions"), arr(&legs[1], "dimensions"));
        let applications = arr(&legs[0], "settles");
        assert_eq!(applications.len(), 1);
        assert_eq!(text(&applications[0], "entry"), f.funding);
        assert_eq!(
            text(&applications[0], "entry_digest"),
            text(&forecast, "funding_digest")
        );
        assert_eq!(int(&applications[0], "ordinal"), Some(1));
        assert_eq!(text(&applications[0], "amount"), amount);
        assert!(arr(&legs[1], "settles").is_empty());
    }
    assert_ne!(text(&members[0], "vid"), text(&members[1], "vid"));
    let saved = fa::BatchPlan::decode(&std::fs::read(&path)?).unwrap();
    assert_eq!(saved.prepared_entries().len(), 2);
    assert_eq!(saved.certificate().snapshot_seq.0, before);
    assert_eq!(f.head(), before, "the review writes no releases");

    let commit = ["commit", "--plan", &path, "--grant", "read"];
    let posted = doc(&f.ok(&commit));
    assert_eq!(posted.get("already_recorded"), Some(&Json::Bool(false)));
    assert_eq!(text(&posted, "plan_digest"), text(&planned, "plan_digest"));
    assert_eq!(f.head(), before + 1);
    for (period, amount) in [("FY2024-P02", "0.67 USD"), ("FY2024-P03", "0.33 USD")] {
        let activity = doc(&f.ok(&["tb", "--period", period, "--activity"]));
        let rows = arr(&activity, "rows");
        let deferred = rows.iter().find(|row| text(row, "code") == "2300").unwrap();
        let earned = rows.iter().find(|row| text(row, "code") == "4000").unwrap();
        assert_eq!(text(deferred, "debits"), amount);
        assert_eq!(text(earned, "credits"), amount);
    }
    let retry = doc(&f.ok(&commit));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    for key in ["outcome", "members", "recorded_at", "certificate_digest"] {
        assert_eq!(retry.get(key), posted.get(key), "{key}");
    }
    let other = f.dir.join("repeat.plan").display().to_string();
    assert_eq!(f.run(&f.plan_args(&other)).0, 2, "funding is exhausted");
    assert!(!Path::new(&other).exists());
    assert_eq!(f.head(), before + 1);
    Ok(())
}

#[test]
fn recognition_rejects_a_stale_batch_after_a_competing_application() -> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-stale", "1.00")?;
    f.ok(&["period", "open", "FY2024-P03"]);
    let path = f.dir.join("stale.plan").display().to_string();
    f.ok(&f.plan_args(&path));
    let refund = write(
        &f.dir,
        "refund.json",
        &format!(
            r#"{{"effective_date":"2024-02-28","idempotency_key":"partial-refund","legs":[
                {{"side":"debit","account":"2300","amount":"0.25 USD","dimensions":{{"department":"OPS"}},
                  "settles":[{{"entry":"{}","ordinal":1,"amount":"0.25 USD"}}]}},
                {{"side":"credit","account":"1000","amount":"0.25 USD"}}
            ]}}"#,
            f.funding,
        ),
    );
    f.ok(&["post", "--intent", &refund, "--evidence", &f.evidence]);
    let after_refund = f.head();
    let (code, out, err) = f.run(&["commit", "--plan", &path, "--grant", "read"]);
    assert_eq!(code, 6, "{out} {err}");
    assert!(out.contains("FA-REF-034"), "{out}");
    let fresh = f.dir.join("fresh.plan").display().to_string();
    assert_eq!(f.run(&f.plan_args(&fresh)).0, 2);
    assert!(!Path::new(&fresh).exists());
    let open = doc(&f.ok(&["open-items", "--account", "2300"]));
    let item = arr(&open, "items")
        .iter()
        .find(|row| text(row, "entry") == f.funding)
        .unwrap();
    assert_eq!(text(item, "open"), "0.75 USD");
    assert_eq!(text(item, "applied"), "0.25 USD");
    assert_eq!(f.head(), after_refund);
    Ok(())
}

#[test]
fn recognition_rechecks_unattributed_refunds_instead_of_refreshing_posting_intents()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-unattributed", "1.00")?;
    f.ok(&["period", "open", "FY2024-P03"]);
    let path = f.dir.join("release.plan").display().to_string();
    f.ok(&f.plan_args(&path));
    let stale = |args: &[&str]| {
        let before = f.head();
        let (code, out, err) = f.run(args);
        assert_eq!(code, 6, "{out} {err}");
        let envelope = json::parse(out.trim()).unwrap();
        assert_eq!(text(&envelope, "event"), "error");
        let refusal = envelope.get("data").expect("robot refusal payload");
        assert_eq!(text(refusal, "refusal_id"), "FA-REF-034");
        let detail = refusal.get("detail").unwrap();
        assert_eq!(detail.get("fresh_plan"), Some(&Json::Null));
        let replan = detail.get("replan_refusal").unwrap();
        assert_eq!(text(replan, "refusal_id"), "FA-REF-034");
        assert!(text(replan, "fix").contains("schedule recognize"));
        assert_eq!(f.head(), before);
    };
    // Post alone could rehearse these ordinary Adjusting entries, but could
    // not observe the liability account used to authorize the release.
    stale(&["commit", "--plan", &path]);
    let refund = write(
        &f.dir,
        "unattributed.json",
        r#"{"effective_date":"2024-02-28","idempotency_key":"unattributed-refund","legs":[
            {"side":"debit","account":"2300","amount":"0.25 USD","dimensions":{"department":"OPS"}},
            {"side":"credit","account":"1000","amount":"0.25 USD"}
        ]}"#,
    );
    f.ok(&["post", "--intent", &refund, "--evidence", &f.evidence]);
    // No SETTLES link means the funding leg itself is still completely open.
    // A plain native replan could apply all 1.00 and over-release by 0.25.
    stale(&["commit", "--plan", &path, "--grant", "read"]);
    let after_refund = f.head();
    let fresh = f.dir.join("fresh.plan").display().to_string();
    let (code, out, err) = f.run(&f.plan_args(&fresh));
    assert_eq!(code, 2, "{out} {err}");
    assert!(out.contains("cannot be attributed"), "{out} {err}");
    assert!(!Path::new(&fresh).exists());
    assert_eq!(f.head(), after_refund);
    Ok(())
}

#[test]
fn recognition_skips_zero_releases_and_admits_planning_before_source_observation()
-> std::io::Result<()> {
    let f = ReleaseBook::new("recognition-tiny", "0.01")?;
    f.ok(&["period", "open", "FY2024-P03"]);
    let token = f.dir.join("reader.token").display().to_string();
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "recognition-reader",
        "--profile",
        "human",
        "--op",
        "read",
        "--out",
        &token,
        "--grant",
        "issue_capability",
    ]);
    let before = f.head();
    let path = f.dir.join("tiny.plan").display().to_string();
    let mut denied = f.plan_args(&path);
    denied.extend(["--token", &token]);
    let (code, out, err) = f.run(&denied);
    assert_eq!(code, 7, "{out} {err}");
    let refusal = json::parse(out.trim()).unwrap();
    assert_eq!(refusal.get("book"), Some(&Json::Null));
    assert_eq!(refusal.get("coordinate"), Some(&Json::Null));
    assert!(!Path::new(&path).exists());
    for extra in [
        vec!["--revenue", "4000", "--key", "unreviewed"],
        vec!["--dry-run", "--revenue", "1000", "--key", "cash"],
        vec!["--dry-run", "--revenue", "4000"],
        vec!["--dry-run", "--key", "missing-account"],
        vec![
            "--dry-run",
            "--revenue",
            "4000",
            "--key",
            "historical",
            "--as-known-at",
            "HEAD",
        ],
        vec!["--plan-out", &path],
    ] {
        let mut args = f.selectors();
        args.extend(extra);
        let (code, out, err) = f.run(&args);
        assert_eq!(code, 2, "{args:?}: {out} {err}");
    }
    assert!(!Path::new(&path).exists());
    assert_eq!(f.head(), before);
    // HalfEven rounds the cumulative 2/3-cent target to one cent in
    // February. March has no effect and must not get a zero-value entry.
    let planned = doc(&f.ok(&f.plan_args(&path)));
    let members = arr(&planned, "members");
    assert_eq!(members.len(), 1);
    assert_eq!(text(&members[0], "period"), "FY2024-P02");
    assert_eq!(text(&arr(&members[0], "legs")[0], "amount"), "0.01 USD");
    assert_eq!(f.head(), before);
    Ok(())
}

#[test]
fn recognition_forecast_binds_live_funding_and_refuses_an_unattributed_refund()
-> std::io::Result<()> {
    let dir = tmp("service-recognition")?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| {
        let (code, out, err) = fa(Some(&book), argv);
        assert_eq!(code, 0, "{argv:?}: {out} {err}");
        out
    };
    ok(&["book", "create", "--name", "Service Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2300","name":"Deferred service","type":"Liability","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2024", "--json"]);
    ok(&["period", "open", "FY2024-P02", "--json"]);
    let evidence = source_doc(&dir, &book);
    let funding = write(
        &dir,
        "funding.json",
        r#"{"effective_date":"2024-02-27","idempotency_key":"prepay","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"2300","amount":"1.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &funding,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let id = field(&posted, "vid").unwrap();
    let args = [
        "schedule",
        "recognize",
        "--account",
        "2300",
        "--source",
        id,
        "--leg",
        "1",
        "--start",
        "2024-02-28",
        "--end",
        "2024-03-01",
        "--json",
    ];
    let frontier = || {
        field(&ok(&["book", "info", "--json"]), "known_at")
            .unwrap()
            .to_owned()
    };
    let before = frontier();
    let forecast = ok(&args);
    let values = doc(&forecast);
    assert_eq!(
        field(&forecast, "event"),
        Some("service_recognition_forecast")
    );
    assert_eq!(text(&values, "funding_entry"), id);
    assert_eq!(text(&values, "rounding_law"), "HalfEven");
    assert_eq!(text(&values, "funding_digest").len(), 64);
    assert_eq!(text(&values, "unapplied_funding"), "1.00 USD");
    let schedule = arr(&values, "periods");
    assert_eq!(
        (text(&schedule[0], "period"), text(&schedule[0], "release")),
        ("FY2024-P02", "0.67 USD")
    );
    assert_eq!(
        (text(&schedule[1], "period"), text(&schedule[1], "release")),
        ("FY2024-P03", "0.33 USD")
    );
    assert_eq!(text(&schedule[1], "remaining"), "0.00 USD");
    assert_eq!(frontier(), before);
    let refund = write(
        &dir,
        "refund.json",
        r#"{"effective_date":"2024-02-28","idempotency_key":"refund","legs":[{"side":"debit","account":"2300","amount":"0.25 USD"},{"side":"credit","account":"1000","amount":"0.25 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &refund,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let after = frontier();
    assert_eq!(fa(Some(&book), &args).0, 2);
    let mut history = args.to_vec();
    history.extend(["--as-known-at", &before, "--rounding-law", "Floor"]);
    let historical = doc(&ok(&history));
    assert_eq!(text(&historical, "rounding_law"), "Floor");
    assert_eq!(text(&arr(&historical, "periods")[0], "release"), "0.66 USD");
    assert_eq!(text(&arr(&historical, "periods")[1], "release"), "0.34 USD");
    assert_eq!(frontier(), after);
    Ok(())
}
