//! Current-rate consolidation from persisted foreign member books and replayed
//! native history. All expected amounts are independent, exact USD/CAD fixtures.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

#[path = "cli_support/older_book.rs"]
mod older_book;
// `consolidated_suite` loads this file beside others that use the fixture.
#[allow(clippy::duplicate_mod)]
#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-multi-book-translation-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("fixture directory: {error}"),
        }
    }
}

fn data(output: &str) -> Json {
    json::parse(output.lines().last().expect("robot event"))
        .unwrap()
        .get("data")
        .unwrap()
        .clone()
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

/// The commitment of the recorded group-transaction amount a translation line
/// takes (fa-zx30). Every line carries the field; it is null on a line
/// translated at its rate.
fn recorded_source(line: &Json) -> Option<&str> {
    match line
        .get("transaction_amount_source")
        .expect("transaction_amount_source")
    {
        Json::Null => None,
        source => Some(source.as_str().expect("transaction_amount_source")),
    }
}

fn set(value: &mut Json, key: &str, replacement: Json) {
    let Json::Obj(fields) = value else {
        panic!("object")
    };
    if let Some((_, field)) = fields.iter_mut().find(|(field, _)| field == key) {
        *field = replacement;
    } else {
        fields.push((key.to_string(), replacement));
    }
}

fn members_mut(value: &mut Json) -> &mut [Json] {
    let Json::Obj(fields) = value else {
        panic!("input object")
    };
    let Json::Arr(members) = &mut fields
        .iter_mut()
        .find(|(key, _)| key == "members")
        .unwrap()
        .1
    else {
        panic!("members array")
    };
    members
}

fn translation_input(value: &mut Json) -> &mut Json {
    let Json::Obj(fields) = &mut members_mut(value)[1] else {
        panic!("foreign member")
    };
    &mut fields
        .iter_mut()
        .find(|(key, _)| key == "translation")
        .unwrap()
        .1
}

#[derive(Clone)]
struct Snapshot {
    period: &'static str,
    group_at: u64,
    parent_at: u64,
    subsidiary_at: u64,
    closing: String,
    average: String,
    historical: String,
}

impl Snapshot {
    fn members(&self) -> Json {
        json::parse(&format!(
            r#"[{{"entity":"P","book":"parent","period":"{}","known_at":{},"mapping_version":1,"accounts":{{"P100":"1000","P150":"1500","P300":"3000","P400":"4000"}}}},{{"entity":"S","book":"subsidiary","period":"{}","known_at":{},"mapping_version":7,"accounts":{{"S100":"1000","S300":"3000","S310":"3100","S320":"3400","S400":"4000","S500":"5000"}},"translation":{{"cta_account":"3300","closing_rate":"D:{}","average_rate":"{}","historical_rates":["{}"]}}}}]"#,
            self.period,
            self.parent_at,
            self.period,
            self.subsidiary_at,
            self.closing,
            self.average,
            self.historical,
        ))
        .unwrap()
    }
}

fn manifest(current: &Snapshot, history: &[Snapshot]) -> Json {
    let mut fields = vec![("members".into(), current.members())];
    if !history.is_empty() {
        fields.push((
            "history".into(),
            Json::Arr(
                history
                    .iter()
                    .map(|prior| {
                        Json::Obj(vec![
                            ("period".into(), Json::Str(prior.period.into())),
                            ("known_at".into(), Json::Int(i128::from(prior.group_at))),
                            ("members".into(), prior.members()),
                        ])
                    })
                    .collect(),
            ),
        ));
    }
    Json::Obj(fields)
}

fn dividend_manifest(current: &Snapshot, history: &[Snapshot], historical_rate: &str) -> Json {
    let mut input = manifest(current, history);
    let add_rate = |value: &mut Json| {
        let translation = translation_input(value);
        let mut rates = rows(translation, "historical_rates").to_vec();
        rates.push(Json::Str(historical_rate.into()));
        set(translation, "historical_rates", Json::Arr(rates));
    };
    add_rate(&mut input);
    if !history.is_empty() {
        let mut prior = rows(&input, "history").to_vec();
        for period in &mut prior {
            add_rate(period);
        }
        set(&mut input, "history", Json::Arr(prior));
    }
    input
}

enum Source {
    Parent,
    Subsidiary,
}

struct Fixture {
    dir: PathBuf,
    group: PathBuf,
    parent: PathBuf,
    subsidiary: PathBuf,
    parent_evidence: String,
    subsidiary_evidence: String,
    march: Snapshot,
}

impl Fixture {
    fn new() -> Self {
        Self::with_accounts(["", "", ""])
    }

    /// The same books with extra accounts (each list starts with a comma)
    /// appended to the group, parent and subsidiary charts.
    fn with_accounts(extra: [&str; 3]) -> Self {
        let dir = temporary();
        let mut f = Self {
            group: dir.join("group"),
            parent: dir.join("parent"),
            subsidiary: dir.join("subsidiary"),
            dir,
            parent_evidence: String::new(),
            subsidiary_evidence: String::new(),
            march: Snapshot {
                period: "FY2026-P03",
                group_at: 0,
                parent_at: 0,
                subsidiary_at: 0,
                closing: String::new(),
                average: String::new(),
                historical: String::new(),
            },
        };
        f.ok(
            &f.group,
            &[
                "book",
                "create",
                "--name",
                "Group",
                "--entity",
                "P:Parent",
                "--entity",
                "S:Subsidiary",
            ],
        );
        f.ok(
            &f.parent,
            &[
                "book",
                "create",
                "--name",
                "USD parent",
                "--entity",
                "LOCAL-P:Local parent",
            ],
        );
        f.ok(
            &f.subsidiary,
            &[
                "book",
                "create",
                "--name",
                "CAD subsidiary",
                "--base-unit",
                "CAD",
                "--entity",
                "LOCAL-S:Local subsidiary",
            ],
        );
        let charts = [
            (
                &f.group,
                "group-chart.json",
                r#"{"accounts":[
{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},
{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},
{"code":"3100","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},
{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},
{"code":"3300","name":"Translation adjustment","type":"Equity","unit":"USD"},
{"code":"3400","name":"Dividends","type":"Equity","unit":"USD"},
{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},
{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
            ),
            (
                &f.parent,
                "parent-chart.json",
                r#"{"accounts":[
{"code":"P100","name":"Parent cash","type":"Asset","unit":"USD"},
{"code":"P150","name":"Parent investment","type":"Asset","unit":"USD"},
{"code":"P300","name":"Parent capital","type":"Equity","unit":"USD"},
{"code":"P400","name":"Parent revenue","type":"Revenue","unit":"USD"}]}"#,
            ),
            (
                &f.subsidiary,
                "subsidiary-chart.json",
                r#"{"accounts":[
{"code":"S100","name":"Subsidiary cash","type":"Asset","unit":"CAD"},
{"code":"S300","name":"Subsidiary capital","type":"Equity","unit":"CAD","roles":["contributed_capital"]},
{"code":"S310","name":"Subsidiary retained earnings","type":"Equity","unit":"CAD","roles":["retained_earnings"]},
{"code":"S320","name":"Subsidiary dividends","type":"Equity","unit":"CAD","roles":["dividends"]},
{"code":"S400","name":"Subsidiary revenue","type":"Revenue","unit":"CAD"},
{"code":"S500","name":"Subsidiary expense","type":"Expense","unit":"CAD"}]}"#,
            ),
        ];
        for ((book, name, chart), extra) in charts.into_iter().zip(extra) {
            let chart = format!("{}{extra}]}}", chart.strip_suffix("]}").unwrap());
            let path = f.file(name, &chart);
            f.ok(book, &["chart", "import", &path]);
            f.ok(book, &["period", "create", "--fiscal-year", "2026"]);
            f.ok(book, &["period", "open", "FY2026-P03"]);
            f.ok(book, &["period", "open", "FY2026-P04"]);
        }
        f.parent_evidence = f.evidence(&f.parent, "parent-evidence.txt");
        f.subsidiary_evidence = f.evidence(&f.subsidiary, "subsidiary-evidence.txt");
        f.post(
            Source::Parent,
            "2026-03-01",
            "parent-capital",
            &[
                ("debit", "P100", "10000.00"),
                ("credit", "P300", "10000.00"),
            ],
        );
        // 80% of CAD 10,000 translated at the retained historical rate 0.70.
        f.post(
            Source::Parent,
            "2026-03-01",
            "parent-investment",
            &[("debit", "P150", "5600.00"), ("credit", "P100", "5600.00")],
        );
        f.post(
            Source::Subsidiary,
            "2026-03-01",
            "subsidiary-capital",
            &[
                ("debit", "S100", "10000.00"),
                ("credit", "S300", "10000.00"),
            ],
        );
        f.post(
            Source::Subsidiary,
            "2026-03-15",
            "march-trade",
            &[
                ("debit", "S100", "2000.00"),
                ("debit", "S500", "1000.00"),
                ("credit", "S400", "3000.00"),
            ],
        );
        f.march.historical = f.rate("capital-spot", "spot_close", "2026-03-01", "7", "10");
        f.march.closing = f.rate("march-close", "period_close", "2026-03-31", "3", "4");
        f.march.average = f.rate("march-average", "period_average", "2026-03-31", "18", "25");
        f.ok(
            &f.group,
            &[
                "party",
                "relate",
                "P",
                "S",
                "--kind",
                "owns",
                "--basis",
                "equity_voting",
                "--valid-from",
                "2026-03-01",
                "--pct",
                "8000/10000",
            ],
        );
        [f.march.group_at, f.march.parent_at, f.march.subsidiary_at] = f.heads();
        f
    }

    fn file(&self, name: &str, contents: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }

    fn run(&self, book: &Path, args: &[&str]) -> (i32, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&self.dir)
            .arg("--book")
            .arg(book)
            .args(args)
            .args(["--json", "--via", "direct"])
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .env_remove("FA_KEYS")
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stdout.trim().is_empty(), "{args:?}: {stderr}");
        for line in stdout.lines() {
            registry()
                .unwrap()
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error}\n{stdout}\n{stderr}"));
        }
        (output.status.code().unwrap_or(-1), stdout)
    }

    fn ok(&self, book: &Path, args: &[&str]) -> Json {
        let (exit, output) = self.run(book, args);
        assert_eq!(exit, 0, "{args:?}: {output}");
        data(&output)
    }

    fn head(&self, book: &Path) -> u64 {
        let (exit, output) = self.run(book, &["book", "info"]);
        assert_eq!(exit, 0, "{output}");
        let event = json::parse(output.lines().last().unwrap()).unwrap();
        let Some(Json::Int(at)) = event.get("coordinate").unwrap().get("known_at") else {
            panic!("book coordinate")
        };
        u64::try_from(*at).unwrap()
    }

    fn heads(&self) -> [u64; 3] {
        [
            self.head(&self.group),
            self.head(&self.parent),
            self.head(&self.subsidiary),
        ]
    }

    fn evidence(&self, book: &Path, name: &str) -> String {
        let path = self.file(
            name,
            "Native source accounting evidence for the translation fixture.",
        );
        text(
            &self.ok(
                book,
                &[
                    "document",
                    "add",
                    &path,
                    "--kind",
                    "Invoice",
                    "--grade",
                    "HumanUpload",
                ],
            ),
            "oid",
        )
        .into()
    }

    fn post(&self, source: Source, date: &str, key: &str, legs: &[(&str, &str, &str)]) -> Json {
        let (book, entity, unit, evidence) = match source {
            Source::Parent => (&self.parent, "LOCAL-P", "USD", &self.parent_evidence),
            Source::Subsidiary => (
                &self.subsidiary,
                "LOCAL-S",
                "CAD",
                &self.subsidiary_evidence,
            ),
        };
        let legs = legs.iter().map(|(side, account, amount)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} {unit}","entity":"{entity}"}}"#)
        }).collect::<Vec<_>>().join(",");
        let input = self.file(&format!("{key}.json"), &format!(
            r#"{{"idempotency_key":"{key}","effective_date":"{date}","evidence":["{evidence}"],"legs":[{legs}]}}"#,
        ));
        self.ok(book, &["post", "--intent", &input])
    }

    fn rate(
        &self,
        name: &str,
        purpose: &str,
        date: &str,
        numerator: &str,
        denominator: &str,
    ) -> String {
        self.rate_in(
            &self.subsidiary,
            name,
            purpose,
            date,
            numerator,
            denominator,
        )
    }

    /// A rate document with the same bytes, and so the same commitment, in
    /// whichever book adds it.
    fn rate_in(
        &self,
        book: &Path,
        name: &str,
        purpose: &str,
        date: &str,
        numerator: &str,
        denominator: &str,
    ) -> String {
        self.rate_quoted(
            book,
            name,
            ("USD", "CAD"),
            purpose,
            date,
            (numerator, denominator),
        )
    }

    /// A rate document quoting `quote` in `base`: the subsidiary values and
    /// revalues a dollar balance at rates quoted in Canadian dollars.
    fn rate_quoted(
        &self,
        book: &Path,
        name: &str,
        (base, quote): (&str, &str),
        purpose: &str,
        date: &str,
        (numerator, denominator): (&str, &str),
    ) -> String {
        let input = self.file(&format!("{name}.json"), &format!(
            r#"{{"base_unit":"{base}","quote_unit":"{quote}","rate_num":"{numerator}","rate_den":"{denominator}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1777593600000000000,"purpose":"{purpose}","source":"retained fixture {name}"}}"#,
        ));
        text(
            &self.ok(book, &["fx", "rate", "add", "--from-json", &input]),
            "oid",
        )
        .into()
    }

    /// A parent entry in a transaction currency at the parent's own rate.
    fn post_parent_fx(
        &self,
        date: &str,
        key: &str,
        legs: &[(&str, &str, &str)],
        rate: &str,
    ) -> Json {
        let book = (&*self.parent, "LOCAL-P", &*self.parent_evidence);
        self.post_legs(book, date, key, legs, Some(rate))
    }

    /// A subsidiary entry in a transaction currency at its own rate.
    fn post_subsidiary_fx(
        &self,
        date: &str,
        key: &str,
        legs: &[(&str, &str, &str)],
        rate: &str,
    ) -> Json {
        let book = (&*self.subsidiary, "LOCAL-S", &*self.subsidiary_evidence);
        self.post_legs(book, date, key, legs, Some(rate))
    }

    /// A subsidiary entry in the units its legs name, with no rate.
    fn post_subsidiary_native(&self, date: &str, key: &str, legs: &[(&str, &str, &str)]) -> Json {
        let book = (&*self.subsidiary, "LOCAL-S", &*self.subsidiary_evidence);
        self.post_legs(book, date, key, legs, None)
    }

    /// A euro sale the subsidiary's older book holds without a rate; answers
    /// its id.
    fn older_euro_sale(&self, date: &str, key: &str, amount: &str) -> String {
        older_book::post_unvalued(
            &self.subsidiary,
            (key, date),
            &self.subsidiary_evidence,
            Some("LOCAL-S"),
            &[("debit", "S105", amount), ("credit", "S405", amount)],
        )
    }

    fn post_legs(
        &self,
        (book, entity, evidence): (&Path, &str, &str),
        date: &str,
        key: &str,
        legs: &[(&str, &str, &str)],
        rate: Option<&str>,
    ) -> Json {
        let legs = legs.iter().map(|(side, account, amount)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount}","entity":"{entity}"}}"#)
        }).collect::<Vec<_>>().join(",");
        let fx = rate.map_or_else(String::new, |rate| {
            format!(r#","fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#)
        });
        let input = self.file(&format!("{key}.json"), &format!(
            r#"{{"idempotency_key":"{key}","effective_date":"{date}","evidence":["{evidence}"],"legs":[{legs}]{fx}}}"#,
        ));
        self.ok(book, &["post", "--intent", &input])
    }

    fn reviewed_group_adjustment(&self, key: &str, credit_account: &str) {
        let evidence = self.evidence(&self.group, &format!("{key}-evidence.txt"));
        let intent = self.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"Adjusting","idempotency_key":"{key}","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"5000","amount":"50.00 USD","entity":"S"}},{{"side":"credit","account":"{credit_account}","amount":"50.00 USD","entity":"S"}}]}}"#,
            ),
        );
        let path = self.dir.join(format!("{key}.review"));
        let path = path.to_str().unwrap();
        let review = self.ok(
            &self.group,
            &["post", "--intent", &intent, "--review-out", path],
        );
        let approval = self.ok(
            &self.group,
            &[
                "approve",
                "--proposal",
                text(&review, "proposal_digest"),
                "--as",
                "independent-group-controller",
                "--sign-key",
                &signing_key(&self.group, "independent-group-controller"),
            ],
        );
        self.ok(
            &self.group,
            &[
                "post",
                "--review",
                path,
                "--digest",
                text(&review, "review_digest"),
                "--approval",
                text(&approval, "approval_vid"),
            ],
        );
    }

    fn april(&self) -> Snapshot {
        self.post(
            Source::Subsidiary,
            "2026-04-15",
            "april-trade",
            &[
                ("debit", "S100", "600.00"),
                ("debit", "S500", "400.00"),
                ("credit", "S400", "1000.00"),
            ],
        );
        self.april_snapshot()
    }

    fn april_snapshot(&self) -> Snapshot {
        let closing = self.rate("april-close", "period_close", "2026-04-30", "4", "5");
        let average = self.rate("april-average", "period_average", "2026-04-30", "39", "50");
        let [group_at, parent_at, subsidiary_at] = self.heads();
        Snapshot {
            period: "FY2026-P04",
            group_at,
            parent_at,
            subsidiary_at,
            closing,
            average,
            historical: self.march.historical.clone(),
        }
    }

    fn consolidate(&self, name: &str, current: &Snapshot, input: &Json) -> (i32, String) {
        let path = self.file(name, &input.render());
        self.run(
            &self.group,
            &[
                "consolidate",
                "--period",
                current.period,
                "--as-known-at",
                &current.group_at.to_string(),
                "--input",
                &path,
            ],
        )
    }

    fn report(&self, name: &str, current: &Snapshot, history: &[Snapshot]) -> Json {
        let (exit, output) = self.consolidate(name, current, &manifest(current, history));
        assert_eq!(exit, 0, "{output}");
        data(&output)
    }

    /// Certify one month as fa-y8ou's next steps take it: retain its
    /// Workpaper (as operator), have reviewer review it, save and replay the
    /// review, and have controller approve its proposal. The group
    /// certificate is saved as `name`.cert; returns its group_certificate.
    fn certify_month(&self, name: &str, current: &Snapshot, history: &[Snapshot]) -> Json {
        let input = self.file(
            &format!("{name}.json"),
            &manifest(current, history).render(),
        );
        let at = current.group_at.to_string();
        let run = |extra: &[&str]| {
            let mut args = vec![
                "consolidate",
                "--period",
                current.period,
                "--as-known-at",
                &at,
                "--input",
                &input,
            ];
            args.extend_from_slice(extra);
            self.ok(&self.group, &args)
        };
        let retained = run(&["--eliminations", "retain"]);
        let document = text(retained.get("elimination_journal").unwrap(), "document");
        self.ok(
            &self.group,
            &["attest", "review", document, "--as", "reviewer"],
        );
        let review_file = format!("{name}.review");
        let review = run(&[
            "--eliminations",
            &format!("D:{document}"),
            "--review-out",
            &review_file,
        ]);
        let digest = text(&review, "review_digest");
        let locations = Json::Obj(
            rows(&review, "member_sources")
                .iter()
                .map(|source| {
                    let path = match text(source, "entity") {
                        "P" => "./parent",
                        "S" => "./subsidiary",
                        other => panic!("unexpected member {other}"),
                    };
                    (text(source, "book_id").into(), Json::Str(path.into()))
                })
                .collect(),
        );
        let locations = self.file(&format!("{name}-locations.json"), &locations.render());
        let certify = |extra: &[&str]| {
            let mut args = vec![
                "consolidate",
                "--period",
                current.period,
                "--input",
                &locations,
                "--review",
                &review_file,
                "--digest",
                digest,
                "--certify",
            ];
            args.extend_from_slice(extra);
            self.ok(&self.group, &args)
        };
        let plan = certify(&["--dry-run"]);
        let proposal = text(plan.get("group_certificate").unwrap(), "proposal_digest");
        let approved = self.ok(
            &self.group,
            &[
                "approve",
                "--proposal",
                proposal,
                "--as",
                "controller",
                "--sign-key",
                &signing_key(&self.group, "controller"),
            ],
        );
        let certificate = format!("{name}.cert");
        let certified = certify(&[
            "--approval",
            text(&approved, "approval_vid"),
            "--certificate-out",
            &certificate,
        ]);
        certified.get("group_certificate").unwrap().clone()
    }

    fn reprice(&self, manifest: &str, current: &Snapshot, original: &Json) -> Vec<u8> {
        let file = format!("{manifest}.evidence");
        let exported = self.ok(
            &self.group,
            &[
                "consolidate",
                "--period",
                current.period,
                "--as-known-at",
                &current.group_at.to_string(),
                "--input",
                manifest,
                "--output",
                &file,
                "--include-plan",
                "--expect-run",
                text(original, "run_digest"),
                "--expect-input",
                text(original, "input_digest"),
            ],
        );
        assert_eq!(text(&exported, "run_digest"), text(original, "run_digest"));
        let bytes = std::fs::read(self.dir.join(&file)).unwrap();
        let args = [
            "multi-book",
            &file,
            "--require-plan",
            "--json",
            "--expect-run-digest",
            text(&exported, "translation_run_digest"),
            "--expect-input-digest",
            text(&exported, "translation_source_input_digest"),
            "--expect-plan-digest",
            text(&exported, "translation_plan_digest"),
        ]
        .map(str::to_owned);
        let result = fa_verify::cli::run(&args, &|path| {
            assert_eq!(path, file);
            Ok(bytes.clone())
        });
        assert_eq!(result.exit, 0, "{}", result.stdout);
        for field in [
            r#""plan_checked":true"#,
            r#""group_financials_recomputed":false"#,
            r#""translation_certificate_checked":true"#,
            r#""translation_plan_digest_pinned":true"#,
            r#""journal_replayed":false"#,
        ] {
            assert!(result.stdout.contains(field), "{}", result.stdout);
        }
        // A line that carries a counterparty's recorded amount is checked
        // against the plan, not repriced (`fa-zx30`).
        let lines = rows(translation(original), "lines");
        let recorded = lines
            .iter()
            .filter(|line| recorded_source(line).is_some())
            .count();
        let count = lines.len() - recorded;
        assert!(
            result
                .stdout
                .contains(&format!(r#""recorded_line_count":{recorded}"#)),
            "{}",
            result.stdout
        );
        assert!(
            result
                .stdout
                .contains(&format!(r#""repriced_line_count":{count}"#)),
            "{}",
            result.stdout
        );
        self.check_sources(manifest, current, original);
        bytes
    }

    fn check_sources(&self, manifest: &str, current: &Snapshot, original: &Json) -> Vec<u8> {
        let file = format!("{manifest}.sources");
        let exported = self.ok(
            &self.group,
            &[
                "consolidate",
                "--period",
                current.period,
                "--as-known-at",
                &current.group_at.to_string(),
                "--input",
                manifest,
                "--output",
                &file,
                "--include-sources",
            ],
        );
        assert_eq!(text(&exported, "run_digest"), text(original, "run_digest"));
        let bytes = std::fs::read(self.dir.join(&file)).unwrap();
        let args = [
            "multi-book",
            &file,
            "--json",
            "--require-sources",
            "--require-plan",
            "--expect-run-digest",
            text(&exported, "translation_run_digest"),
            "--expect-input-digest",
            text(&exported, "translation_source_input_digest"),
            "--expect-plan-digest",
            text(&exported, "translation_plan_digest"),
        ]
        .map(str::to_owned);
        let result = fa_verify::cli::run(&args, &|path| {
            assert_eq!(path, file);
            Ok(bytes.clone())
        });
        assert_eq!(result.exit, 0, "{}", result.stdout);
        for field in [
            r#""sources_checked":true"#,
            r#""group_financials_recomputed":true"#,
            r#""plan_checked":true"#,
            r#""ownership_source":"source-input""#,
            r#""nci_bps":2000"#,
            r#""journal_replayed":false"#,
        ] {
            assert!(result.stdout.contains(field), "{}", result.stdout);
        }
        bytes
    }
}

#[test]
fn issued_reader_replays_translated_history_only_for_authorized_member_ids() {
    use asupersync::{Budget, runtime::RuntimeBuilder};
    use fa_cli::authority::{CapabilityToken, LaunchAuthority, MemberAccess};
    use fa_cli::cli::{Stdin, run_for_daemon_bound};
    use json::{obj, s};

    let f = Fixture::new();
    let april = f.april();
    let march = std::slice::from_ref(&f.march);
    let expected = f.report("direct.json", &april, march);
    assert_april(&expected);
    let root = f.dir.canonicalize().unwrap();
    let issue = |book: &Path, file: &str| {
        let path = root.join(file);
        let issued = f.ok(
            book,
            &[
                "capability",
                "issue",
                "--holder",
                "group-reader",
                "--profile",
                "agent",
                "--op",
                "read",
                "--book-scope",
                "--out",
                path.to_str().unwrap(),
                "--grant",
                "issue_capability",
                "--grant",
                "read",
            ],
        );
        (path, text(&issued, "commitment").to_owned())
    };
    let (group, commitment) = issue(&f.group, "group.token");
    let (other, other_commitment) = issue(&f.group, "other.token");
    assert_ne!(commitment, other_commitment);
    let (parent, parent_commitment) = issue(&f.parent, "parent.token");
    let (subsidiary, _) = issue(&f.subsidiary, "subsidiary.token");
    let id = |book: &Path| text(&f.ok(book, &["book", "info"]), "book_id").to_owned();
    let p = id(&f.parent);
    let sub = id(&f.subsidiary);
    let grant = |entity: &str, id: &str, book: &Path, token: &Path| {
        obj(vec![
            ("entity", s(entity)),
            ("book_id", s(id)),
            (
                "directory",
                s(book.canonicalize().unwrap().to_str().unwrap()),
            ),
            ("token", s(token.to_str().unwrap())),
        ])
    };
    let mut config = obj(vec![
        ("group_capability", s(commitment)),
        (
            "members",
            Json::Arr(vec![
                grant("P", &p, &f.parent, &parent),
                grant("S", &sub, &f.subsidiary, &subsidiary),
            ]),
        ),
    ]);
    let keys = fa::BookKeys::load(&f.group.join("book.keys")).unwrap();
    let mut held = fa::Book::open_dir(&f.group, keys, fa::Entropy::production()).unwrap();
    let rt = RuntimeBuilder::new().build().unwrap();
    let cx = rt.request_cx_with_budget(Budget::INFINITE);
    let group_id = held.context().book_id;
    let load = |name, config: &Json, files: Option<&Path>| {
        f.file(name, &config.render());
        MemberAccess::load(&cx, &root.join(name), group_id, files)
    };
    assert!(load("overlap.json", &config, Some(&root)).is_err());
    let access = load("access.json", &config, None).unwrap();
    set(&mut members_mut(&mut config)[1], "entity", s("P"));
    assert!(load("duplicate.json", &config, None).is_err());
    members_mut(&mut config)[1] = grant("S", &sub, &f.subsidiary, &parent);
    assert!(load("wrong-token.json", &config, None).is_err());

    let session = |path: &Path| {
        let token = CapabilityToken::decode(&std::fs::read(path).unwrap()).unwrap();
        LaunchAuthority::from_token(f.group.clone(), None, &token).unwrap()
    };
    let reader = access.bind(session(&group));
    let mut request = |authority: &LaunchAuthority, input: &Json, flags: &[&str]| {
        let mut argv = [
            "consolidate",
            "--period",
            april.period,
            "--as-known-at",
            &april.group_at.to_string(),
            "--input",
            "-",
            "--json",
        ]
        .map(str::to_owned)
        .to_vec();
        argv.extend(flags.iter().map(|flag| (*flag).to_owned()));
        run_for_daemon_bound(
            &argv,
            &mut held,
            f.group.clone(),
            None,
            None,
            Stdin::Forwarded(input.render().into_bytes()),
            authority,
            true,
        )
    };
    let inline = |parent: &str, child: &str| {
        let mut input = manifest(&april, march);
        let mut prior = rows(&input, "history")[0].clone();
        for row in [&mut input, &mut prior] {
            let members = members_mut(row);
            set(&mut members[0], "book", s(parent));
            set(&mut members[1], "book", s(child));
        }
        set(&mut input, "history", Json::Arr(vec![prior]));
        input
    };
    let input = inline(&p, &sub);
    let heads = || [f.head(&f.parent), f.head(&f.subsidiary)];
    let before = heads();
    let mut bad_current = input.clone();
    set(
        &mut members_mut(&mut bad_current)[1],
        "book",
        s(f.subsidiary.to_str().unwrap()),
    );
    let mut bad_history = input.clone();
    set(
        &mut bad_history,
        "history",
        inline(&p, &p).get("history").unwrap().clone(),
    );
    let mut mismatch = input.clone();
    set(&mut members_mut(&mut mismatch)[1], "book_id", s(&p));
    for bad in [&bad_current, &bad_history, &mismatch] {
        let (code, out) = request(&reader, bad, &[]);
        assert_eq!(code, 7, "{out:?}");
        assert!(!out.stdout.contains(f.dir.to_str().unwrap()));
    }
    let (code, out) = request(&access.bind(session(&other)), &input, &[]);
    assert_eq!(code, 7, "{out:?}");
    let (code, out) = request(&reader, &input, &["--eliminations", "retain"]);
    assert_eq!(code, 7, "{out:?}");
    let (code, out) = request(&reader, &input, &["--include-plan"]);
    assert_eq!(code, 7, "{out:?}");
    let (code, out) = request(
        &reader,
        &input,
        &["--include-plan", "--output", "unauthorized.bin"],
    );
    assert_eq!(code, 7, "{out:?}");
    assert_eq!(text(&data(&out.stdout), "refusal_id"), "FA-REF-011");
    assert!(!out.stdout.contains("unauthorized.bin"));
    assert!(!f.dir.join("unauthorized.bin").exists());
    for options in [
        &["--include-sources"][..],
        &["--output", "secret.bin", "--include-sources"],
    ] {
        let (code, out) = request(&reader, &input, options);
        assert_eq!(code, 7, "{out:?}");
        assert_eq!(text(&data(&out.stdout), "refusal_id"), "FA-REF-011");
        assert!(!out.stdout.contains("secret.bin"));
    }
    assert!(!f.dir.join("secret.bin").exists());
    assert_eq!(
        heads(),
        before,
        "invalid requests must not touch either member"
    );
    let lease = fa_cli::lease::Lease::acquire(
        &f.parent,
        &registry().unwrap().daemon.lease,
        "fad pid=123 private writer note",
    )
    .unwrap();
    let (code, out) = request(&reader, &input, &[]);
    assert_eq!(code, 6, "{out:?}");
    assert!(out.stdout.contains("FA-REF-018"));
    assert!(!out.stdout.contains("private writer note"));
    assert!(!out.stdout.contains(f.parent.to_str().unwrap()));
    drop(lease);
    members_mut(&mut config)[1] = grant("S", &sub, &f.subsidiary, &subsidiary);
    let incomplete = root.join("missing-keys");
    std::fs::create_dir_all(incomplete.join("store")).unwrap();
    members_mut(&mut config)[0] = grant("P", &p, &incomplete, &parent);
    let unavailable = load("unavailable.json", &config, None)
        .unwrap()
        .bind(session(&group));
    let (code, out) = request(&unavailable, &input, &[]);
    assert_eq!(code, 4, "{out:?}");
    assert!(!out.stdout.contains("missing-keys"));
    assert!(!out.stdout.contains("book.keys"));
    assert_eq!(heads(), before);
    let (code, out) = request(&reader, &input, &[]);
    assert_eq!(code, 0, "{out:?}");
    assert_eq!(data(&out.stdout), expected);
    assert_eq!(
        heads(),
        before.map(|head| head + 2),
        "one receipt per member and period"
    );
    let log = f.ok(&f.parent, &["access", "log"]);
    let events = rows(&log, "events");
    assert_eq!(events.len(), 2);
    for event in events {
        assert_eq!(text(event, "capability"), parent_commitment);
        assert_eq!(text(event, "command"), "consolidate");
        assert_eq!(text(event, "principal_name"), "group-reader");
    }
    assert_ne!(
        text(&events[0], "request_digest"),
        text(&events[1], "request_digest")
    );

    // The history read appends a receipt at head+1. It must never make
    // this previously future pin valid for the following period.
    let mut future = input.clone();
    set(
        &mut members_mut(&mut future)[0],
        "known_at",
        Json::Int(i128::from(heads()[0] + 1)),
    );
    let (code, out) = request(&reader, &future, &[]);
    assert_eq!(code, 2, "{out:?}");
    assert!(out.stdout.contains("beyond the book head"), "{out:?}");

    let original = text(&expected, "run_digest");
    let source = text(&expected, "input_digest");
    let pins = ["--expect-run", original, "--expect-input", source];
    let (code, out) = request(&reader, &input, &pins);
    assert_eq!(code, 0, "{out:?}");
    assert_eq!(data(&out.stdout), expected);
    let (code, out) = request(
        &reader,
        &input,
        &["--expect-run", original, "--expect-input", &"00".repeat(32)],
    );
    assert_eq!(code, 8, "{out:?}");
    let detail = data(&out.stdout);
    assert_eq!(text(detail.get("detail").unwrap(), "run_digest"), original);
    assert_eq!(text(detail.get("detail").unwrap(), "input_digest"), source);
    let mut remapped = input.clone();
    set(
        &mut members_mut(&mut remapped)[0],
        "mapping_version",
        Json::Int(2),
    );
    let (code, out) = request(&reader, &remapped, &pins);
    assert_eq!(code, 8, "{out:?}");
    let detail = data(&out.stdout);
    assert_ne!(text(detail.get("detail").unwrap(), "run_digest"), original);
    assert_ne!(text(detail.get("detail").unwrap(), "input_digest"), source);

    f.ok(
        &f.parent,
        &[
            "capability",
            "revoke",
            "--commitment",
            &parent_commitment,
            "--grant",
            "issue_capability",
            "--yes",
        ],
    );
    let revoked = heads();
    let (code, out) = request(&reader, &input, &[]);
    assert_eq!(code, 7, "{out:?}");
    assert!(out.stdout.contains("FA-REF-023"), "{out:?}");
    assert_eq!(heads(), revoked);

    let expires = revoked[0] + 2;
    let short = root.join("short.token");
    f.ok(
        &f.parent,
        &[
            "capability",
            "issue",
            "--holder",
            "group-reader",
            "--profile",
            "agent",
            "--op",
            "read",
            "--book-scope",
            "--out",
            short.to_str().unwrap(),
            "--expires-at",
            &expires.to_string(),
            "--grant",
            "issue_capability",
            "--grant",
            "read",
        ],
    );
    members_mut(&mut config)[0] = grant("P", &p, &f.parent, &short);
    let expiring = load("short.json", &config, None)
        .unwrap()
        .bind(session(&group));
    for _ in 0..2 {
        let (code, out) = request(&expiring, &input, &[]);
        assert_eq!(code, 7, "{out:?}");
        assert!(out.stdout.contains("FA-REF-014"), "{out:?}");
        assert!(!out.stdout.contains("consolidation_run"));
        assert_eq!(heads(), [expires, revoked[1]]);
    }
}

fn translation(report: &Json) -> &Json {
    assert_eq!(rows(report, "member_translations").len(), 1);
    let member = &rows(report, "member_translations")[0];
    assert_eq!(text(member, "entity"), "S");
    assert_eq!(text(member, "functional_unit"), "CAD");
    assert_eq!(text(member, "reporting_unit"), "USD");
    assert_eq!(text(member, "retained_earnings_account"), "S310");
    assert_eq!(text(member, "cta_account"), "3300");
    assert_eq!(text(member, "translation_digest").len(), 64);
    let source = rows(report, "member_sources")
        .iter()
        .find(|source| text(source, "entity") == "S")
        .unwrap();
    assert_eq!(text(member, "book_id"), text(source, "book_id"));
    member
}

fn assert_group(report: &Json, assets: &str, nci: &str, income: &str) {
    assert_eq!(report.get("multi_book"), Some(&Json::Bool(true)));
    assert_eq!(report.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(report, "base_unit"), "USD");
    assert_eq!(text(report, "valuation_basis"), "retained-current-rate");
    assert_eq!(rows(report, "members").len(), 2);
    assert_eq!(rows(report, "member_sources").len(), 2);
    assert_eq!(text(report, "input_digest").len(), 64);
    assert_eq!(text(report, "run_digest").len(), 64);
    assert_eq!(rows(report, "equity").len(), 1);
    assert_eq!(
        text(
            &rows(report, "equity")[0],
            "non_controlling_interest_equity"
        ),
        nci
    );
    for (statement, code, amount) in [
        ("balance_sheet", "assets", assets),
        ("balance_sheet", "total_equity", assets),
        ("balance_sheet", "balance_check", "0.00 USD"),
        ("income_statement", "net_income", income),
    ] {
        let statement = report.get(statement).unwrap();
        assert_eq!(
            text(statement, "scope"),
            "multi-book-current-rate-consolidated"
        );
        let line = rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code)
            .unwrap();
        assert_eq!(rows(line, "amounts"), [Json::Str(amount.to_string())]);
    }
}

fn assert_cta(member: &Json, amounts: [&str; 6]) {
    for (field, expected) in [
        "prior_cumulative_cta_credit",
        "opening_net_assets_retranslation",
        "period_net_income_spread",
        "equity_and_dividend_spread",
        "delta_cta_credit",
        "ending_cumulative_cta_credit",
    ]
    .into_iter()
    .zip(amounts)
    {
        assert_eq!(text(member.get("cta").unwrap(), field), expected, "{field}");
    }
}

fn assert_april(report: &Json) {
    assert_group(report, "14480.00 USD", "2016.00 USD", "374.40 USD");
    let member = translation(report);
    assert_eq!(text(member, "translated_net_income"), "468.00 USD");
    assert_eq!(text(member, "prior_retained_earnings"), "1440.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "1908.00 USD");
    // Opening CAD 12,000 moves from .75 to .80; CAD 600 of new income
    // has a .02 closing/average spread. Prior capital retains its .70 rate.
    assert_cta(
        member,
        [
            "560.00 USD",
            "600.00 USD",
            "12.00 USD",
            "0.00 USD",
            "612.00 USD",
            "1172.00 USD",
        ],
    );
}

#[test]
fn source_evidence_distinguishes_quiet_activity_from_carried_stock() {
    let f = Fixture::new();
    let april = f.april_snapshot();
    let before = f.heads();
    let report = f.report("quiet.json", &april, std::slice::from_ref(&f.march));
    let member = translation(&report);
    // March cash and contributed capital remain. Neither March income leg
    // belongs in April's activity, even though it still exists in stock.
    assert_eq!(rows(member, "lines").len(), 2);
    assert_eq!(text(member, "average_rate"), april.average);
    f.reprice("quiet.json", &april, &report);
    assert_eq!(f.heads(), before);
}

fn frame(bytes: &[u8], pos: &mut usize) -> std::ops::Range<usize> {
    let n = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    let start = *pos;
    *pos += n;
    start..*pos
}

#[test]
fn source_replay_refuses_balanced_changes_to_monetary_nci_and_statement_rows() {
    use fa_verify::multi_book::verify_translated_multi_book_cocycle;

    let f = Fixture::new();
    let before = f.heads();
    let report = f.report("money.json", &f.march, &[]);
    assert_group(&report, "13400.00 USD", "1800.00 USD", "1152.00 USD");
    let bytes = f.check_sources("money.json", &f.march, &report);
    let mut cursor = b"fa:translated-multi-book-sources:v1".len();
    let run = frame(&bytes, &mut cursor);
    let verify = |file: &[u8]| verify_translated_multi_book_cocycle(file, &Default::default());
    let check = |file: &[u8], reason: &str| {
        // The altered output still passes the bare report's balancing and
        // formula checks. The additional evidence must reject it without pins.
        let bare = verify(&file[run.clone()]).unwrap();
        assert_eq!(bare.consolidated_total_equity, 1_340_000);
        let err = verify(file).unwrap_err();
        assert_eq!(err.predicate, "multi_book_group_replay", "{err}");
        assert!(err.message.contains(reason), "{err}");
        let args = ["multi-book", "report.bin", "--require-sources", "--json"].map(str::to_owned);
        let result = fa_verify::cli::run(&args, &|_| Ok(file.to_vec()));
        assert_eq!(result.exit, 8, "{}", result.stdout);
        assert!(result.stdout.contains(reason), "{}", result.stdout);
    };
    let start = |magic: &[u8]| {
        let mut offsets = bytes[run.clone()]
            .windows(magic.len())
            .enumerate()
            .filter_map(|(i, w)| (w == magic).then_some(run.start + i));
        let pair = [offsets.next().unwrap(), offsets.next().unwrap()];
        assert!(offsets.next().is_none());
        pair
    };
    let [balance, income] = start(b"FA-STATEMENT\0");
    let change = |file: &mut [u8], at: usize, from: i128, to: i128| {
        assert_eq!(&file[at..at + 16], &from.to_le_bytes());
        file[at..at + 16].copy_from_slice(&to.to_le_bytes());
    };
    // Shift one cent from controlling to minority equity. Compensate in
    // equity eliminations to keep both reconciliation equations exact.
    let mut shifted = bytes.clone();
    let equity = balance - 4 - 6 * 16;
    change(&mut shifted, equity + 2 * 16, -740_000, -740_001);
    change(&mut shifted, equity + 3 * 16, 180_000, 180_001);
    change(&mut shifted, equity + 4 * 16, 1_160_000, 1_159_999);
    check(&shifted, "NCI equity expected 180000, observed 180001");

    // Increase both sides of an NCI allocation. This preserves the entry's
    // debit/credit equality as well as every reported financial total.
    let mut allocation = bytes.clone();
    let prefix = b"ELIM-NCI-";
    let mut at = run.start
        + bytes[run.clone()]
            .windows(prefix.len())
            .position(|w| w == prefix)
            .unwrap()
        - 4;
    let _code = frame(&bytes, &mut at);
    let _description = frame(&bytes, &mut at);
    at += 4; // reporting unit
    assert_eq!(bytes[at..at + 4], 2u32.to_le_bytes());
    for leg in [at + 4, at + 4 + 68] {
        let debit = leg + 16 + 16 + 4;
        let amount = if bytes[debit..debit + 16] == [0; 16] {
            debit + 16
        } else {
            debit
        };
        let n = i128::from_le_bytes(bytes[amount..amount + 16].try_into().unwrap());
        assert!(n > 0);
        change(&mut allocation, amount, n, n + 1);
    }
    check(
        &allocation,
        "pair, elimination or equity reconciliation differs",
    );

    // Change revenue and expenses by the same cent, preserving net income.
    let mut inflated = bytes.clone();
    for amount in [216_000i128, 100_800] {
        let at = bytes[income..run.end]
            .windows(16)
            .position(|w| w == amount.to_le_bytes())
            .unwrap();
        change(&mut inflated, income + at, amount, amount + 1);
    }
    check(&inflated, "income statement differs");

    // Keep both sides of the balance sheet equal by shifting gross assets
    // and liabilities together, leaving posted and total equity unchanged.
    let mut gross = bytes.clone();
    let mut values = bytes[balance..income]
        .windows(16)
        .enumerate()
        .filter_map(|(i, w)| (w == 1_340_000i128.to_le_bytes()).then_some(balance + i));
    let assets = values.next().unwrap();
    let _total_equity = values.next().unwrap();
    let liabilities_and_equity = values.next().unwrap();
    assert!(values.next().is_none());
    change(&mut gross, assets, 1_340_000, 1_340_001);
    let liabilities = assets + 16 + 4 + "liabilities".len() + 4 + "Liabilities".len() + 8;
    change(&mut gross, liabilities, 0, 1);
    change(&mut gross, liabilities_and_equity, 1_340_000, 1_340_001);
    check(&gross, "balance sheet differs");
    assert_eq!(f.heads(), before);
}

#[test]
fn source_evidence_binds_direct_ownership_and_rejects_balanced_income_substitution() {
    use fa_verify::multi_book::{
        TRANSLATED_MULTI_BOOK_FORMAT, verify_translated_multi_book_cocycle,
    };

    let f = Fixture::new();
    let before = f.heads();
    let report = f.report("sources.json", &f.march, &[]);
    let bytes = f.check_sources("sources.json", &f.march, &report);
    let verify = |bytes: &[u8]| verify_translated_multi_book_cocycle(bytes, &Default::default());
    let checked = verify(&bytes).unwrap();
    let foreign = &checked.members[0];
    let entity = fa_model::Id128(foreign.entity_id).to_hex();
    for (stake, expected) in [("8000", 0), ("7999", 8), ("4000,4000", 8)] {
        let args = [
            "multi-book",
            "file",
            "--require-sources",
            "--json",
            "--ownership",
            &format!("{entity}:{stake}"),
        ]
        .map(str::to_owned);
        let result = fa_verify::cli::run(&args, &|_| Ok(bytes.clone()));
        assert_eq!(result.exit, expected, "{}", result.stdout);
        if expected != 0 {
            assert!(
                result.stdout.contains("multi_book_ownership_partition"),
                "{}",
                result.stdout
            );
        }
    }

    // Change both March activity rows by one cent. This preserves net
    // income, the balanced fold and every translated amount in the file.
    let mut cursor = b"fa:translated-multi-book-sources:v1".len();
    let run = frame(&bytes, &mut cursor);
    let _plan = frame(&bytes, &mut cursor);
    let packet = frame(&bytes, &mut cursor);
    let mut cursor = packet.start;
    let input = frame(&bytes, &mut cursor);
    assert!(frame(&bytes, &mut cursor).is_empty());
    assert!(frame(&bytes, &mut cursor).is_empty());
    let reseal = |file: &mut [u8]| {
        let hash = fa_model::domain_digest(
            b"fa:multi-book-consolidation-input:v1",
            &[&file[input.clone()]],
        );
        let slot = run.start + TRANSLATED_MULTI_BOOK_FORMAT.len();
        file[slot..slot + 32].copy_from_slice(&hash);
    };
    // A one-basis-point change still partitions exactly with the new
    // minority share. Even with the digest resealed and no ownership pin,
    // the parent's investment must agree with its share of capital.
    let mut diluted = bytes.clone();
    let stake = [&foreign.entity_id[..], &8000u16.to_le_bytes()].concat();
    let at = input.start
        + bytes[input.clone()]
            .windows(stake.len())
            .rposition(|w| w == stake)
            .unwrap()
        + foreign.entity_id.len();
    diluted[at..at + 2].copy_from_slice(&7999u16.to_le_bytes());
    reseal(&mut diluted);
    let error = verify(&diluted).unwrap_err();
    assert_eq!(error.predicate, "multi_book_group_replay", "{error}");
    assert!(
        error.message.contains("parent investment differs"),
        "{error}"
    );

    let mut altered = bytes.clone();
    for (debit, credit, side) in [(100_000i128, 0i128, 0), (0, 300_000, 16)] {
        let row = [
            &foreign.functional_unit.to_le_bytes()[..],
            &debit.to_le_bytes(),
            &credit.to_le_bytes(),
        ]
        .concat();
        // Activity follows stock in each source.
        let offset = bytes[input.clone()]
            .windows(row.len())
            .rposition(|w| w == row)
            .unwrap();
        let at = input.start + offset + 4 + side;
        altered[at..at + 16].copy_from_slice(&(debit + credit + 1).to_le_bytes());
    }
    assert_eq!(
        verify(&altered).unwrap_err().predicate,
        "multi_book_input_digest"
    );
    // Even without a trusted pin, recomputing the input commitment cannot
    // disguise the disagreement with the individual translated lines.
    reseal(&mut altered);
    let error = verify(&altered).unwrap_err();
    assert_eq!(error.predicate, "multi_book_sources", "{error}");
    assert_eq!(error.coordinates.member_id, Some(foreign.entity_id));
    assert!(
        error.message.contains("functional contribution differs"),
        "{error}"
    );
    // Preserve the original input, plan and amounts but redirect just one
    // member's first account in the embedded group vector.
    let magic = b"fa:multi-book-consolidation-run:v1";
    let group = run.start
        + bytes[run.clone()]
            .windows(magic.len())
            .position(|w| w == magic)
            .unwrap();
    let mut cursor = group + magic.len() + 32 + 4 + 16 + 16 + 16 + 8;
    let _period = frame(&bytes, &mut cursor);
    let first_target = cursor + 8 + 32 + 8 + 4 + 16;
    let mut redirected = bytes;
    redirected[first_target] ^= 1;
    let error = verify(&redirected).unwrap_err();
    assert_eq!(error.predicate, "multi_book_sources", "{error}");
    assert!(error.message.contains("group mapping"), "{error}");
    assert_eq!(f.heads(), before);
}

#[test]
fn native_pins_check_the_replayed_sources_before_export_or_retention() {
    let f = Fixture::new();
    let before = f.heads();
    let report = f.report("original.json", &f.march, &[]);
    let input = f.file("pins.json", &manifest(&f.march, &[]).render());
    let run = text(&report, "run_digest");
    let source = text(&report, "input_digest");
    let check = |extra: &[&str]| {
        let known_at = f.march.group_at.to_string();
        let mut args = vec![
            "consolidate",
            "--period",
            f.march.period,
            "--as-known-at",
            &known_at,
            "--input",
            &input,
        ];
        args.extend_from_slice(extra);
        f.run(&f.group, &args)
    };
    let (code, out) = check(&["--expect-run", run, "--expect-input", source]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(data(&out), report);
    let bad = "00".repeat(32);
    for extra in [
        ["--output", "refused.bin"],
        ["--review-out", "refused.review"],
        ["--eliminations", "retain"],
    ] {
        let (code, out) = check(&[
            "--expect-run",
            &bad,
            "--expect-input",
            source,
            extra[0],
            extra[1],
        ]);
        assert_eq!(code, 8, "{out}");
        let error = data(&out);
        let detail = error.get("detail").unwrap();
        assert_eq!(text(detail, "expected_run_digest"), bad);
        assert_eq!(text(detail, "run_digest"), run);
        assert_eq!(text(detail, "input_digest"), source);
    }
    for invalid in [
        vec!["--include-plan"],
        vec!["--include-sources"],
        vec!["--expect-run", "xyz"],
        vec!["--expect-input", source],
        vec!["--expect-run", run, "--expect-run", run],
    ] {
        let (code, out) = check(&invalid);
        assert_eq!(code, 2, "{out}");
    }
    assert!(!f.dir.join("refused.bin").exists());
    assert!(!f.dir.join("refused.review").exists());
    let bytes = f.reprice("pins.json", &f.march, &report);
    let (code, out) = check(&["--output", "bare.bin"]);
    assert_eq!(code, 0, "{out}");
    let bare = std::fs::read(f.dir.join("bare.bin")).unwrap();
    let bare_run =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&bare, &Default::default())
            .unwrap();
    let full_run =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&bytes, &Default::default())
            .unwrap();
    assert!(!bare_run.plan_checked && full_run.plan_checked);
    assert!(!bare_run.sources_checked && !full_run.sources_checked);
    for stripped in [&bare, &bytes] {
        let result = fa_verify::cli::run(
            &["multi-book", "stripped", "--require-sources", "--json"].map(str::to_owned),
            &|_| Ok(stripped.clone()),
        );
        assert_eq!(result.exit, 8);
        assert!(result.stdout.contains("multi_book_sources_required"));
    }
    assert_eq!(bare_run.run_digest, full_run.run_digest);
    assert_eq!(bare_run.members, full_run.members);
    let (code, _) = check(&["--output", "bare.bin", "--include-plan"]);
    assert_ne!(code, 0);
    assert_eq!(std::fs::read(f.dir.join("bare.bin")).unwrap(), bare);
    assert_eq!(f.heads(), before);
}

#[test]
fn native_current_rate_cli_translates_retained_evidence_and_replays_pinned_sources() {
    let f = Fixture::new();
    let before = f.heads();
    let report = f.report("march.json", &f.march, &[]);
    assert_group(&report, "13400.00 USD", "1800.00 USD", "1152.00 USD");
    let member = translation(&report);
    assert_eq!(text(member, "closing_rate"), f.march.closing);
    assert_eq!(text(member, "average_rate"), f.march.average);
    assert_eq!(
        rows(member, "historical_rates"),
        [Json::Str(f.march.historical.clone())]
    );
    assert_eq!(text(member, "translated_net_income"), "1440.00 USD");
    assert_eq!(text(member, "prior_retained_earnings"), "0.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "1440.00 USD");
    assert_eq!(rows(member, "lines").len(), 4);
    for (kind, functional, reporting, purpose) in [
        ("asset", "12000.00 CAD", "9000.00 USD", "period_close"),
        (
            "contributed_equity",
            "10000.00 CAD",
            "7000.00 USD",
            "spot_close",
        ),
        ("revenue", "3000.00 CAD", "2160.00 USD", "period_average"),
        ("expense", "1000.00 CAD", "720.00 USD", "period_average"),
    ] {
        let line = rows(member, "lines")
            .iter()
            .find(|line| text(line, "kind") == kind)
            .unwrap();
        assert_eq!(text(line, "functional_amount"), functional, "{kind}");
        assert_eq!(text(line, "reporting_amount"), reporting, "{kind}");
        assert_eq!(text(line, "rate_purpose"), purpose, "{kind}");
        assert_eq!(text(line, "rate_doc_commit").len(), 64);
        if kind == "contributed_equity" {
            assert_eq!(text(line, "historical_date"), "2026-03-01");
        } else {
            assert_eq!(line.get("historical_date"), Some(&Json::Null));
        }
    }
    // CAD 2,000 of income has a .03 closing/average spread; CAD 10,000
    // of capital has a .05 closing/historical spread. Neither is a plug.
    assert_cta(
        member,
        [
            "0.00 USD",
            "0.00 USD",
            "60.00 USD",
            "500.00 USD",
            "560.00 USD",
            "560.00 USD",
        ],
    );
    assert_eq!(f.report("march-replay.json", &f.march, &[]), report);
    assert_eq!(f.heads(), before, "consolidation must not post entries");

    f.post(
        Source::Subsidiary,
        "2026-03-20",
        "later-sale",
        &[("debit", "S100", "250.00"), ("credit", "S400", "250.00")],
    );
    let after_sale = f.heads();
    assert!(after_sale[2] > before[2]);
    assert_eq!(
        f.report("march-after-later-sale.json", &f.march, &[]),
        report
    );
    assert_eq!(
        f.heads(),
        after_sale,
        "replay must retain all three journals"
    );
}

#[test]
fn native_current_rate_review_replays_the_original_rate_history_after_a_backdated_sale() {
    let f = Fixture::new();
    let april = f.april();
    let before = f.heads();
    let input = manifest(&april, std::slice::from_ref(&f.march));
    let path = f.file("review-april.json", &input.render());
    let report = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            april.period,
            "--input",
            &path,
            "--review-out",
            "april.review",
        ],
    );
    assert_april(&report);
    assert_eq!(report.get("review_verified"), Some(&Json::Bool(false)));
    let digest = text(&report, "review_digest");
    assert_eq!(digest.len(), 64);
    assert_eq!(f.heads(), before);
    let saved = std::fs::read_to_string(f.dir.join("april.review")).unwrap();
    assert!(!saved.contains(f.dir.to_str().unwrap()));
    for evidence in [
        f.march.period,
        april.period,
        &f.march.closing,
        &f.march.average,
        &f.march.historical,
        &april.closing,
        &april.average,
    ] {
        assert!(
            saved.contains(evidence),
            "missing retained selection {evidence}"
        );
    }

    // A fresh April run using this later prefix must revisit March. The
    // reviewed run still uses the original source vector in both periods.
    f.post(
        Source::Subsidiary,
        "2026-03-20",
        "late-march-review-sale",
        &[("debit", "S100", "100.00"), ("credit", "S400", "100.00")],
    );
    let after = f.heads();
    assert!(after[2] > before[2]);
    let mut latest = april.clone();
    latest.subsidiary_at = after[2];
    let (exit, output) = f.consolidate(
        "stale-april-history.json",
        &latest,
        &manifest(&latest, std::slice::from_ref(&f.march)),
    );
    assert_eq!(exit, 3, "{output}");
    assert!(
        output.contains("posted opening history changed"),
        "{output}"
    );

    let locations = Json::Obj(
        rows(&report, "member_sources")
            .iter()
            .map(|source| {
                let path = match text(source, "entity") {
                    "P" => "./parent",
                    "S" => "./subsidiary",
                    other => panic!("unexpected member {other}"),
                };
                (text(source, "book_id").into(), Json::Str(path.into()))
            })
            .collect(),
    );
    let locations = f.file("review-locations.json", &locations.render());
    let replayed = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            april.period,
            "--input",
            &locations,
            "--review",
            "april.review",
            "--digest",
            digest,
        ],
    );
    assert_april(&replayed);
    let export = |review: &str, pin: &str, file: &str| {
        f.run(
            &f.group,
            &[
                "consolidate",
                "--period",
                april.period,
                "--input",
                &locations,
                "--review",
                review,
                "--digest",
                pin,
                "--output",
                file,
            ],
        )
    };
    // A self-consistent replacement file hash is not a source replay. A
    // failed comparison must not leave a seemingly verified file behind.
    let forged = saved.replacen(text(&report, "run_digest"), &"aa".repeat(32), 1);
    assert_ne!(forged, saved);
    let forged_pin = fa_verify::blake3::hex(&fa_model::domain_digest(
        b"fa:native-consolidation-review:v1",
        &[forged.as_bytes()],
    ));
    f.file("altered.review", &forged);
    let (exit, failure) = export("altered.review", &forged_pin, "rejected.bin");
    assert_eq!(exit, 8, "{failure}");
    assert!(failure.contains("recomputation"), "{failure}");
    assert!(!f.dir.join("rejected.bin").exists());
    let (exit, result) = export("april.review", digest, "reviewed.bin");
    assert_eq!(exit, 0, "{result}");
    let exported = data(&result);
    assert_eq!(exported.get("review_verified"), Some(&Json::Bool(true)));
    assert_eq!(text(&exported, "review_digest"), digest);
    assert_eq!(text(&exported, "run_digest"), text(&report, "run_digest"));
    let bytes = std::fs::read(f.dir.join("reviewed.bin")).unwrap();
    let offline =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&bytes, &Default::default())
            .unwrap();
    assert_eq!(
        fa_verify::blake3::hex(&offline.run_digest),
        text(&exported, "translation_run_digest"),
    );
    let mut expected = report;
    set(&mut expected, "review_verified", Json::Bool(true));
    assert_eq!(
        replayed, expected,
        "both rate histories and CTA must replay"
    );
    assert_eq!(f.heads(), after);
}

#[test]
fn elimination_journal_follows_the_replayed_usd_cad_earnings_and_cta_opening() {
    let f = Fixture::new();
    let april = f.april();
    let before = f.heads();
    let march = f.report("prior.json", &f.march, &[]);
    let mut input = manifest(&april, std::slice::from_ref(&f.march));
    let preview = |name: &str, value: &Json| {
        let path = f.file(name, &value.render());
        f.ok(
            &f.group,
            &[
                "consolidate",
                "--period",
                april.period,
                "--as-known-at",
                &april.group_at.to_string(),
                "--input",
                &path,
                "--eliminations",
                "preview",
            ],
        )
    };
    let report = preview("movement.json", &input);
    assert_april(&report);
    let reporting = report.get("reporting_journal").unwrap();
    assert_eq!(
        reporting.get("previous_run_digest"),
        march.get("run_digest")
    );
    let [translation] = rows(reporting, "entries") else {
        panic!("one CAD member")
    };
    let cta: Vec<_> = rows(translation, "legs")
        .iter()
        .filter(|leg| text(leg, "code") == "3300")
        .collect();
    assert_eq!(cta.len(), 1);
    assert_eq!(text(cta[0], "credits"), "612.00 USD");
    assert_eq!(text(cta[0], "debits"), "0.00 USD");
    let journal = report.get("elimination_journal").unwrap();
    assert_eq!(journal.get("previous_run_digest"), march.get("run_digest"));
    let entries = rows(journal, "entries");
    assert_eq!(entries.len(), 2);
    // Capital is unchanged. The 20% outside share moves from March income
    // to retained earnings, receives its share of April income, and takes
    // exactly 20% of the 612.00 USD CTA movement in reserves.
    let legs = entries
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .collect::<Vec<_>>();
    assert_eq!(legs.len(), 5);
    for (code, side, amount) in [
        ("3100", "debits", "288.00 USD"),
        ("3300", "debits", "122.40 USD"),
        ("3200", "credits", "410.40 USD"),
        ("5900", "credits", "194.40 USD"),
        ("3200", "debits", "194.40 USD"),
    ] {
        assert!(
            legs.iter()
                .any(|leg| text(leg, "code") == code && text(leg, side) == amount)
        );
    }
    // A same-period revision must run April twice from March, never carry
    // the superseded April result forward as an additional period.
    let mut prior = manifest(&april, &[]);
    set(
        &mut prior,
        "known_at",
        Json::Int(i128::from(april.group_at)),
    );
    set(
        &mut prior,
        "run_digest",
        report.get("run_digest").unwrap().clone(),
    );
    set(&mut input, "supersedes", prior);
    let repeated = preview("same-period.json", &input);
    assert_april(&repeated);
    let revision = repeated.get("elimination_journal").unwrap();
    assert_eq!(
        revision.get("previous_run_digest"),
        report.get("run_digest")
    );
    assert!(rows(revision, "entries").is_empty());
    let revised_stock = repeated.get("reporting_journal").unwrap();
    assert!(rows(revised_stock, "entries").is_empty());
    assert_eq!(
        revised_stock.get("previous_run_digest"),
        report.get("run_digest")
    );
    assert_eq!(f.heads(), before);
}

#[test]
fn native_current_rate_cli_replays_history_for_exact_retained_earnings_and_cta() {
    let f = Fixture::new();
    let april = f.april();
    let before = f.heads();
    let report = f.report("april.json", &april, std::slice::from_ref(&f.march));
    assert_april(&report);
    assert_eq!(text(translation(&report), "closing_rate"), april.closing);
    assert_eq!(text(translation(&report), "average_rate"), april.average);
    assert_eq!(
        f.report("april-replay.json", &april, std::slice::from_ref(&f.march)),
        report,
        "fresh processes must derive identical carries from retained history",
    );
    let ownership =
        json::parse(r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"}]"#).unwrap();
    let mut selected = manifest(&april, std::slice::from_ref(&f.march));
    set(&mut selected, "ownership", ownership.clone());
    let mut prior = rows(&selected, "history")[0].clone();
    set(&mut prior, "ownership", ownership);
    set(&mut selected, "history", Json::Arr(vec![prior.clone()]));
    let (exit, output) = f.consolidate("april-selected-ownership.json", &april, &selected);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), report);
    assert_eq!(rows(&report, "ownership_bindings").len(), 1);
    assert_eq!(
        text(
            &rows(&report, "ownership_bindings")[0],
            "investment_account"
        ),
        "1500"
    );
    // The prior CAD balances belong to the subsidiary in this group. A fresh
    // Worker cannot assign its carry to the parent by relabeling both members.
    let mut reassigned = selected.clone();
    let mut members = rows(&reassigned, "members").to_vec();
    set(&mut members[0], "entity", Json::Str("S".into()));
    set(&mut members[1], "entity", Json::Str("P".into()));
    set(&mut reassigned, "members", Json::Arr(members));
    let (exit, output) = f.consolidate("april-reassigned-entity.json", &april, &reassigned);
    assert_eq!(exit, 3, "{output}");
    assert!(
        output.contains("different consolidation book or legal entity"),
        "{output}"
    );

    // Empty explicit lists must be checked in both periods. Silently ignoring
    // a historical selection would reuse a carry derived from another question.
    let mut missing_current = selected.clone();
    set(&mut missing_current, "ownership", Json::Arr(Vec::new()));
    let (exit, output) = f.consolidate(
        "april-missing-current-ownership.json",
        &april,
        &missing_current,
    );
    assert_eq!(exit, 3, "{output}");
    set(&mut prior, "ownership", Json::Arr(Vec::new()));
    set(&mut selected, "history", Json::Arr(vec![prior]));
    let (exit, output) = f.consolidate("april-missing-prior-ownership.json", &april, &selected);
    assert_eq!(exit, 3, "{output}");
    assert_eq!(f.heads(), before, "history replay is also a read");
}

#[test]
fn native_current_rate_cli_attributes_a_prior_capital_reversal_to_its_movement_period() {
    let f = Fixture::new();
    let capital = f.post(
        Source::Subsidiary,
        "2026-03-01",
        "temporary-capital",
        &[("debit", "S100", "2000.00"), ("credit", "S300", "2000.00")],
    );
    let investment = f.post(
        Source::Parent,
        "2026-03-01",
        "temporary-investment",
        &[("debit", "P150", "1120.00"), ("credit", "P100", "1120.00")],
    );
    let mut march = f.march.clone();
    [march.group_at, march.parent_at, march.subsidiary_at] = f.heads();
    let first = f.report("march-added-capital.json", &march, &[]);
    assert_group(&first, "13780.00 USD", "2100.00 USD", "1152.00 USD");
    assert_cta(
        translation(&first),
        [
            "0.00 USD",
            "0.00 USD",
            "60.00 USD",
            "600.00 USD",
            "660.00 USD",
            "660.00 USD",
        ],
    );

    let mut april = f.april();
    for (book, entry, key) in [
        (&f.subsidiary, &capital, "reverse-temporary-capital"),
        (&f.parent, &investment, "reverse-temporary-investment"),
    ] {
        f.ok(
            book,
            &[
                "reverse",
                text(entry, "vid"),
                "--reason",
                "WrongAmount",
                "--effective",
                "2026-04-16",
                "--period",
                "FY2026-P04",
                "--key",
                key,
                "--grant",
                "read",
            ],
        );
    }
    let heads = f.heads();
    [april.group_at, april.parent_at, april.subsidiary_at] = heads;
    let second = f.report(
        "april-return-capital.json",
        &april,
        std::slice::from_ref(&march),
    );
    assert_group(&second, "14480.00 USD", "2016.00 USD", "374.40 USD");
    f.reprice("april-return-capital.json", &april, &second);
    assert_cta(
        translation(&second),
        [
            "660.00 USD",
            "700.00 USD",
            "12.00 USD",
            "-200.00 USD",
            "512.00 USD",
            "1172.00 USD",
        ],
    );
    let equity_lines: Vec<_> = rows(translation(&second), "lines")
        .iter()
        .filter(|line| text(line, "kind") == "contributed_equity")
        .collect();
    assert_eq!(equity_lines.len(), 3);
    for line in equity_lines {
        assert_eq!(text(line, "historical_date"), "2026-03-01");
        assert_eq!(text(line, "rate_purpose"), "spot_close");
    }
    // No April 16 historical quote was supplied. Fresh processes rebuild the
    // same March carry and the exact April movement from original entries.
    assert_eq!(
        f.report(
            "april-return-capital-replay.json",
            &april,
            std::slice::from_ref(&march)
        ),
        second,
    );
    assert_eq!(f.report("march-before-return.json", &march, &[]), first);
    assert_eq!(f.heads(), heads);
}

#[test]
fn native_current_rate_cli_carries_historical_dividends_without_retranslating_them() {
    let mut f = Fixture::new();
    f.post(
        Source::Subsidiary,
        "2026-03-20",
        "march-dividend",
        &[("debit", "S320", "1000.00"), ("credit", "S100", "1000.00")],
    );
    let dividend_rate = f.rate("dividend-spot", "spot_close", "2026-03-20", "37", "50");
    [f.march.group_at, f.march.parent_at, f.march.subsidiary_at] = f.heads();
    let first_input = dividend_manifest(&f.march, &[], &dividend_rate);
    let (exit, output) = f.consolidate("march-dividend.json", &f.march, &first_input);
    assert_eq!(exit, 0, "{output}");
    let first = data(&output);
    assert_group(&first, "12650.00 USD", "1650.00 USD", "1152.00 USD");
    let member = translation(&first);
    assert_eq!(text(member, "ending_retained_earnings"), "700.00 USD");
    let dividends: Vec<_> = rows(member, "lines")
        .iter()
        .filter(|line| text(line, "kind") == "dividend")
        .collect();
    assert_eq!(dividends.len(), 1);
    assert_eq!(text(dividends[0], "side"), "debit");
    assert_eq!(text(dividends[0], "functional_amount"), "1000.00 CAD");
    assert_eq!(text(dividends[0], "reporting_amount"), "740.00 USD");
    assert_eq!(text(dividends[0], "historical_date"), "2026-03-20");
    assert_eq!(text(dividends[0], "rate_purpose"), "spot_close");
    assert_cta(
        member,
        [
            "0.00 USD",
            "0.00 USD",
            "60.00 USD",
            "490.00 USD",
            "550.00 USD",
            "550.00 USD",
        ],
    );

    let april = f.april();
    let before = f.heads();
    let second_input = dividend_manifest(&april, std::slice::from_ref(&f.march), &dividend_rate);
    let (exit, output) = f.consolidate("april-after-dividend.json", &april, &second_input);
    assert_eq!(exit, 0, "{output}");
    let second = data(&output);
    assert_group(&second, "13680.00 USD", "1856.00 USD", "374.40 USD");
    f.reprice("april-after-dividend.json", &april, &second);
    let member = translation(&second);
    assert_eq!(text(member, "translated_net_income"), "468.00 USD");
    assert_eq!(text(member, "prior_retained_earnings"), "700.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "1168.00 USD");
    assert!(
        rows(member, "lines")
            .iter()
            .all(|line| text(line, "kind") != "dividend"),
        "a prior distribution is already included in carried retained earnings",
    );
    assert_cta(
        member,
        [
            "550.00 USD",
            "550.00 USD",
            "12.00 USD",
            "0.00 USD",
            "562.00 USD",
            "1112.00 USD",
        ],
    );

    // The April source still contains the March distribution. Its original
    // retained Rate evidence remains mandatory even with no new dividend.
    let mut omitted = second_input.clone();
    set(
        translation_input(&mut omitted),
        "historical_rates",
        Json::Arr(vec![Json::Str(f.march.historical.clone())]),
    );
    let (exit, output) = f.consolidate("omitted-dividend-basis.json", &april, &omitted);
    assert_eq!(exit, 3, "{output}");
    assert!(output.contains("historical"), "{output}");

    let (exit, output) = f.consolidate("april-after-dividend-replay.json", &april, &second_input);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), second);
    let (exit, output) = f.consolidate("march-dividend-replay.json", &f.march, &first_input);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), first);
    assert_eq!(
        f.heads(),
        before,
        "translation and history replay are reads"
    );
}

#[test]
fn native_current_rate_cli_reverses_a_prior_dividend_at_its_original_rate() {
    let mut f = Fixture::new();
    let dividend = f.post(
        Source::Subsidiary,
        "2026-03-20",
        "reversible-dividend",
        &[("debit", "S320", "1000.00"), ("credit", "S100", "1000.00")],
    );
    let dividend_rate = f.rate("dividend-spot", "spot_close", "2026-03-20", "37", "50");
    [f.march.group_at, f.march.parent_at, f.march.subsidiary_at] = f.heads();
    let mut april = f.april();
    f.ok(
        &f.subsidiary,
        &[
            "reverse",
            text(&dividend, "vid"),
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-04-16",
            "--period",
            "FY2026-P04",
            "--key",
            "reverse-prior-dividend",
            "--grant",
            "read",
        ],
    );
    let before = f.heads();
    [april.group_at, april.parent_at, april.subsidiary_at] = before;
    let input = dividend_manifest(&april, std::slice::from_ref(&f.march), &dividend_rate);
    let (exit, output) = f.consolidate("april-dividend-reversal.json", &april, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group(&report, "14480.00 USD", "2016.00 USD", "374.40 USD");
    f.reprice("april-dividend-reversal.json", &april, &report);
    let member = translation(&report);
    assert_eq!(text(member, "prior_retained_earnings"), "700.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "1908.00 USD");
    let dividends: Vec<_> = rows(member, "lines")
        .iter()
        .filter(|line| text(line, "kind") == "dividend")
        .collect();
    assert_eq!(dividends.len(), 1);
    assert_eq!(text(dividends[0], "side"), "credit");
    assert_eq!(text(dividends[0], "functional_amount"), "1000.00 CAD");
    assert_eq!(text(dividends[0], "reporting_amount"), "740.00 USD");
    assert_eq!(text(dividends[0], "historical_date"), "2026-03-20");
    assert_cta(
        member,
        [
            "550.00 USD",
            "550.00 USD",
            "12.00 USD",
            "60.00 USD",
            "622.00 USD",
            "1172.00 USD",
        ],
    );
    // No April 16 SpotClose document exists: reversal lineage supplies the
    // original declaration date, while the current period receives its CTA.
    let (exit, output) = f.consolidate("april-dividend-reversal-replay.json", &april, &input);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), report);
    assert_eq!(f.heads(), before);
}

#[test]
fn native_current_rate_cli_carries_prior_intercompany_income_through_history() {
    let f = Fixture::new();
    let parent_fee = f.post(
        Source::Parent,
        "2026-03-16",
        "parent-service-fee",
        &[("debit", "P100", "720.00"), ("credit", "P400", "720.00")],
    );
    let subsidiary_fee = f.post(
        Source::Subsidiary,
        "2026-03-16",
        "subsidiary-service-fee",
        &[("debit", "S500", "1000.00"), ("credit", "S100", "1000.00")],
    );
    let parent_id = text(&f.ok(&f.parent, &["book", "info"]), "book_id").to_owned();
    let subsidiary_id = text(&f.ok(&f.subsidiary, &["book", "info"]), "book_id").to_owned();
    let selector = |local: &Json, leg: u8, peer: &Json, peer_leg: u8, peer_book: &str| {
        json::parse(&format!(
            r#"{{"pair_key":"service-fee","entry":"{}","entry_digest":"{}","leg":{},"counterparty_book_id":"{}","counterparty_entry":"{}","counterparty_entry_digest":"{}","counterparty_leg":{}}}"#,
            text(local, "vid"), text(local, "entry_digest"), leg, peer_book,
            text(peer, "vid"), text(peer, "entry_digest"), peer_leg,
        )).unwrap()
    };
    let paired_members = |snapshot: &Snapshot| {
        let mut result = snapshot.members();
        let Json::Arr(members) = &mut result else {
            panic!("members")
        };
        set(
            &mut members[0],
            "intercompany",
            Json::Arr(vec![selector(
                &parent_fee,
                1,
                &subsidiary_fee,
                0,
                &subsidiary_id,
            )]),
        );
        set(
            &mut members[1],
            "intercompany",
            Json::Arr(vec![selector(
                &subsidiary_fee,
                0,
                &parent_fee,
                1,
                &parent_id,
            )]),
        );
        result
    };
    let mut march = f.march.clone();
    [march.group_at, march.parent_at, march.subsidiary_at] = f.heads();
    let march_input = Json::Obj(vec![("members".into(), paired_members(&march))]);
    let (exit, output) = f.consolidate("march-paired.json", &march, &march_input);
    assert_eq!(exit, 0, "{output}");
    assert_group(&data(&output), "13370.00 USD", "1650.00 USD", "1296.00 USD");

    let april = f.april();
    let prior = Json::Obj(vec![
        ("period".into(), Json::Str(march.period.into())),
        ("known_at".into(), Json::Int(i128::from(march.group_at))),
        ("members".into(), paired_members(&march)),
    ]);
    let input = Json::Obj(vec![
        ("members".into(), paired_members(&april)),
        ("history".into(), Json::Arr(vec![prior.clone()])),
    ]);
    let heads = f.heads();
    let (exit, output) = f.consolidate("april-paired.json", &april, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group(&report, "14400.00 USD", "1856.00 USD", "374.40 USD");
    let translated = translation(&report);
    assert_eq!(text(translated, "prior_retained_earnings"), "720.00 USD");
    assert_eq!(text(translated, "ending_retained_earnings"), "1188.00 USD");
    assert_cta(
        translated,
        [
            "530.00 USD",
            "550.00 USD",
            "12.00 USD",
            "0.00 USD",
            "562.00 USD",
            "1092.00 USD",
        ],
    );
    assert_eq!(f.heads(), heads);
    let (exit, replay) = f.consolidate("april-paired-replay.json", &april, &input);
    assert_eq!(exit, 0, "{replay}");
    assert_eq!(data(&replay), report);

    // Export only April. Its opening carry must come from the actual March
    // pair at the historical average, even after the April rate changes.
    let exported = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            april.period,
            "--as-known-at",
            &april.group_at.to_string(),
            "--input",
            "april-paired.json",
            "--output",
            "april-paired.bin",
        ],
    );
    assert_eq!(text(&exported, "run_digest"), text(&report, "run_digest"));
    let bytes = std::fs::read(f.dir.join("april-paired.bin")).unwrap();
    f.reprice("april-paired.json", &april, &report);
    let checked =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&bytes, &Default::default())
            .expect("offline replay of the actual translated carry");
    assert_eq!(checked.group_member_count, 2);
    assert_eq!(checked.consolidated_total_equity, 1_440_000);
    assert_eq!(checked.non_controlling_interest_equity, 185_600);
    assert_eq!(checked.intercompany_carries.len(), 1);
    let carry = &checked.intercompany_carries[0];
    assert_eq!(carry.pair_key, "service-fee");
    assert_eq!(carry.functional_net, 100_000);
    assert_eq!(carry.reporting_net, 72_000);
    // The bare file has no independent way to bind a functional carry.
    // A source export supplies both its opening and period activity.
    let mut packet = std::fs::read(f.dir.join("april-paired.json.sources")).unwrap();
    let mut cursor = b"fa:translated-multi-book-sources:v1".len();
    let run = frame(&packet, &mut cursor);
    assert_eq!(&packet[run.clone()], bytes.as_slice());
    let at = run.end - 32;
    assert_eq!(packet[at..at + 16], 100_000i128.to_le_bytes());
    packet[at..at + 16].copy_from_slice(&100_001i128.to_le_bytes());
    fa_verify::multi_book::verify_translated_multi_book_cocycle(&packet[run], &Default::default())
        .unwrap();
    let mismatch =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&packet, &Default::default())
            .unwrap_err();
    assert_eq!(mismatch.coordinates.member_id, Some(carry.entity_id));
    assert_eq!(mismatch.coordinates.pair_id.as_deref(), Some("service-fee"));
    assert!(mismatch.message.contains("opening plus translated income"));
    // The v1 extension ends with this single reporting net. A one-cent
    // change must disagree with March's opening reversal even without pins.
    let mut forged = bytes;
    let last = forged.len() - 16;
    assert_eq!(forged[last..], 72_000i128.to_le_bytes());
    forged[last..].copy_from_slice(&72_001i128.to_le_bytes());
    let error =
        fa_verify::multi_book::verify_translated_multi_book_cocycle(&forged, &Default::default())
            .unwrap_err();
    assert_eq!(error.coordinates.member_id, Some(carry.entity_id));
    assert_eq!(error.coordinates.pair_id.as_deref(), Some("service-fee"));
    assert!(
        error.message.contains("expected reporting net 72000"),
        "{error}"
    );
    assert_eq!(f.heads(), heads);

    // A successful prior report without these associations cannot supply
    // opening values for newly asserted historical pair attribution.
    let mut wrong_prior = prior;
    set(&mut wrong_prior, "members", march.members());
    let wrong_history = Json::Obj(vec![
        ("members".into(), paired_members(&april)),
        ("history".into(), Json::Arr(vec![wrong_prior])),
    ]);
    let (exit, refusal) = f.consolidate("april-wrong-attribution.json", &april, &wrong_history);
    assert_eq!(exit, 3, "{refusal}");
    assert!(
        refusal.contains("intercompany attribution changed"),
        "{refusal}"
    );
    assert!(
        !refusal.contains("\"event\":\"consolidation_run\""),
        "{refusal}"
    );
    assert_eq!(f.heads(), heads);
}

#[test]
fn native_current_rate_cli_keeps_reviewed_group_adjustments_in_usd_across_periods() {
    let f = Fixture::new();
    let april = f.april();
    let march_original = f.report("march-original.json", &f.march, &[]);
    let april_original = f.report(
        "april-original.json",
        &april,
        std::slice::from_ref(&f.march),
    );
    assert_april(&april_original);

    f.reviewed_group_adjustment("group-usd-expense", "1000");
    let adjusted_heads = f.heads();
    let mut march_adjusted = f.march.clone();
    march_adjusted.group_at = adjusted_heads[0];
    let mut april_adjusted = april.clone();
    april_adjusted.group_at = adjusted_heads[0];
    let march = f.report("march-group-adjustment.json", &march_adjusted, &[]);
    f.check_sources("march-group-adjustment.json", &march_adjusted, &march);
    // USD 50 is added after CAD translation, then 80/20 ownership is
    // applied. It must not be multiplied by either CAD translation rate.
    assert_group(&march, "13350.00 USD", "1790.00 USD", "1112.00 USD");
    assert_eq!(translation(&march), translation(&march_original));
    let adjustment_source = march.get("group_adjustments").unwrap();
    assert_eq!(
        adjustment_source.get("known_at"),
        Some(&Json::Int(i128::from(adjusted_heads[0]))),
    );
    assert_eq!(text(adjustment_source, "source_digest").len(), 64);

    let next = f.report(
        "april-group-adjustment.json",
        &april_adjusted,
        std::slice::from_ref(&march_adjusted),
    );
    // The prior adjustment remains in cumulative stock but is not charged
    // to April income again and does not change the member's CTA carry.
    assert_group(&next, "14430.00 USD", "2006.00 USD", "374.40 USD");
    assert_eq!(translation(&next), translation(&april_original));
    assert_eq!(
        f.report("march-still-pinned.json", &f.march, &[]),
        march_original,
    );
    assert_eq!(
        f.report(
            "april-still-pinned.json",
            &april,
            std::slice::from_ref(&f.march)
        ),
        april_original,
    );
    assert_eq!(f.heads(), adjusted_heads);

    // Independent approval does not authorize overwriting the current-rate
    // calculator's CTA. The reserved route still refuses an asserted amount.
    f.reviewed_group_adjustment("asserted-group-cta", "3300");
    let unsupported_heads = f.heads();
    let mut selected = march_adjusted.clone();
    selected.group_at = unsupported_heads[0];
    let (exit, output) = f.consolidate("asserted-cta.json", &selected, &manifest(&selected, &[]));
    assert_eq!(exit, 3, "{output}");
    assert!(output.contains("CTA"), "{output}");
    assert_eq!(
        f.report("approved-still-pinned.json", &march_adjusted, &[]),
        march,
    );
    assert_eq!(f.heads(), unsupported_heads);
}

#[test]
fn native_current_rate_cli_refuses_missing_wrong_kind_future_and_wrong_purpose_rates() {
    let f = Fixture::new();
    assert_group(
        &f.report("baseline.json", &f.march, &[]),
        "13400.00 USD",
        "1800.00 USD",
        "1152.00 USD",
    );
    let late = f.rate("later-close", "period_close", "2026-03-31", "3", "4");
    let wrong_purpose = f.rate(
        "not-a-closing-rate",
        "period_average",
        "2026-03-31",
        "3",
        "4",
    );
    let wrong_date = f.rate("not-march-end", "period_close", "2026-04-30", "3", "4");
    let before = f.heads();
    for (name, closing, known_at, message) in [
        (
            "missing",
            "00".repeat(32),
            f.march.subsidiary_at,
            "not retained",
        ),
        (
            "invoice",
            f.subsidiary_evidence.clone(),
            f.march.subsidiary_at,
            "Rate",
        ),
        ("future", late, f.march.subsidiary_at, "not retained"),
        ("purpose", wrong_purpose, before[2], "purposes"),
        ("date", wrong_date, before[2], "period end"),
    ] {
        let mut selected = f.march.clone();
        selected.closing = closing;
        selected.subsidiary_at = known_at;
        let (exit, output) = f.consolidate(
            &format!("bad-rate-{name}.json"),
            &selected,
            &manifest(&selected, &[]),
        );
        assert_eq!(exit, 3, "{name}: {output}");
        assert!(output.contains(message), "{name}: {output}");
    }
    assert_eq!(
        f.heads(),
        before,
        "invalid evidence cannot change a journal"
    );
}

#[test]
fn native_current_rate_cli_requires_history_and_refuses_asserted_opening_amounts() {
    let f = Fixture::new();
    let april = f.april();
    assert_april(&f.report("valid-history.json", &april, std::slice::from_ref(&f.march)));
    let before = f.heads();
    let (exit, output) = f.consolidate("missing-history.json", &april, &manifest(&april, &[]));
    assert_eq!(exit, 3, "{output}");
    assert!(output.contains("inception"), "{output}");

    for field in [
        "opening",
        "prior_retained_earnings",
        "cumulative_cta_credit",
    ] {
        let mut input = manifest(&april, std::slice::from_ref(&f.march));
        set(
            translation_input(&mut input),
            field,
            Json::Str("999999.00 USD".into()),
        );
        let (exit, output) = f.consolidate(&format!("asserted-{field}.json"), &april, &input);
        assert_eq!(exit, 2, "{field}: {output}");
        assert!(output.contains(field), "{field}: {output}");
    }
    assert_eq!(f.heads(), before);
}

#[test]
fn native_current_rate_cli_requires_replayed_history_after_backdated_source_activity() {
    let f = Fixture::new();
    let april = f.april();
    let original = f.report(
        "april-original.json",
        &april,
        std::slice::from_ref(&f.march),
    );
    assert_april(&original);
    f.post(
        Source::Subsidiary,
        "2026-03-20",
        "backdated-march-sale",
        &[("debit", "S100", "100.00"), ("credit", "S400", "100.00")],
    );
    let before = f.heads();
    let mut latest = april.clone();
    latest.subsidiary_at = before[2];
    let (exit, output) = f.consolidate(
        "stale-history.json",
        &latest,
        &manifest(&latest, std::slice::from_ref(&f.march)),
    );
    assert_eq!(exit, 3, "{output}");
    assert!(
        output.contains("posted opening history changed"),
        "{output}"
    );
    assert_eq!(
        f.report("still-pinned.json", &april, std::slice::from_ref(&f.march)),
        original,
        "a restatement must not alter the old pinned answer",
    );

    let mut restated_march = f.march.clone();
    restated_march.subsidiary_at = before[2];
    let repaired = f.report("replayed-restatement.json", &latest, &[restated_march]);
    assert_group(&repaired, "14560.00 USD", "2032.00 USD", "374.40 USD");
    let member = translation(&repaired);
    assert_eq!(text(member, "prior_retained_earnings"), "1512.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "1980.00 USD");
    assert_cta(
        member,
        [
            "563.00 USD",
            "605.00 USD",
            "12.00 USD",
            "0.00 USD",
            "617.00 USD",
            "1180.00 USD",
        ],
    );
    assert_ne!(repaired.get("run_digest"), original.get("run_digest"));
    assert_eq!(f.heads(), before);
}

#[test]
fn native_current_rate_cli_binds_opening_capital_to_the_same_historical_rate_identity() {
    let f = Fixture::new();
    let april = f.april();
    let original = f.report(
        "april-original.json",
        &april,
        std::slice::from_ref(&f.march),
    );
    assert_april(&original);
    // The rate is numerically equal but has different retained source evidence.
    let replacement = f.rate(
        "independent-capital-quote",
        "spot_close",
        "2026-03-01",
        "7",
        "10",
    );
    assert_ne!(replacement, f.march.historical);
    let before = f.heads();
    let mut latest = april.clone();
    latest.subsidiary_at = before[2];
    let mut replayed_march = f.march.clone();
    replayed_march.subsidiary_at = before[2];
    let old_evidence = f.report(
        "old-evidence-same-prefixes.json",
        &latest,
        std::slice::from_ref(&replayed_march),
    );
    assert_april(&old_evidence);
    latest.historical = replacement.clone();
    let (exit, output) = f.consolidate(
        "changed-capital-basis.json",
        &latest,
        &manifest(&latest, std::slice::from_ref(&f.march)),
    );
    assert_eq!(exit, 3, "{output}");
    assert!(output.contains("historical Rate basis"), "{output}");

    replayed_march.historical = replacement;
    let replayed = f.report("new-evidence-history.json", &latest, &[replayed_march]);
    assert_april(&replayed);
    // Both runs use identical source prefixes and numerical rates. Only the
    // selected historical evidence and its replayed predecessor have changed.
    assert_eq!(
        replayed.get("member_sources"),
        old_evidence.get("member_sources")
    );
    assert_ne!(
        replayed.get("input_digest"),
        old_evidence.get("input_digest")
    );
    assert_ne!(replayed.get("run_digest"), old_evidence.get("run_digest"));
    assert_eq!(f.heads(), before);
}

/// One sale inside the group (`fa-zx30`). On 10 March the USD parent invoices
/// its 80% CAD subsidiary CAD 1,000.00 on credit at that day's rate, 0.70.
/// The March average rate is 0.72 and the closing rate 0.75. The parent holds
/// the receivable in CAD; the subsidiary owes it in its own currency.
struct GroupSale {
    f: Fixture,
    sale: Json,
    purchase: Json,
    /// Each member's account mapping to the group chart.
    accounts: [&'static str; 2],
}

/// Group accounts for the pairs, with the intercompany roles.
const GROUP_PAIR_ACCOUNTS: &str = r#",{"code":"1700","name":"Due from group","type":"Asset","unit":"USD","roles":["intercompany"]},
{"code":"2800","name":"Due to group","type":"Liability","unit":"USD","roles":["intercompany"]},
{"code":"4700","name":"Exchange differences","type":"Revenue","unit":"USD"},
{"code":"4800","name":"Sales to group","type":"Revenue","unit":"USD","roles":["intercompany_activity"]},
{"code":"5800","name":"Bought from group","type":"Expense","unit":"USD","roles":["intercompany_activity"]},
{"code":"3900","name":"FX conversion","type":"Equity","unit":"USD"}"#;

impl GroupSale {
    fn new() -> Self {
        let f = Fixture::with_accounts([
            GROUP_PAIR_ACCOUNTS,
            r#",{"code":"P170","name":"Due from group, CAD","type":"Asset","unit":"CAD","roles":["receivable"]},
{"code":"P171","name":"Due from group, valuation","type":"Asset","unit":"USD","roles":["receivable"]},
{"code":"P390","name":"FX conversion","type":"Equity","unit":"any-currency"},
{"code":"P470","name":"Exchange differences","type":"Revenue","unit":"USD"},
{"code":"P480","name":"Sales to group, CAD","type":"Revenue","unit":"CAD"},
{"code":"P490","name":"Realized exchange differences","type":"Revenue","unit":"USD"}"#,
            r#",{"code":"S280","name":"Due to group","type":"Liability","unit":"CAD","roles":["payable"]},
{"code":"S580","name":"Bought from group","type":"Expense","unit":"CAD"}"#,
        ]);
        f.ok(
            &f.parent,
            &[
                "fx",
                "routes",
                "set",
                "--route",
                "P170:P171:P470",
                "--effective-from",
                "2026-01-01",
                "--key",
                "group-receivable-routes",
                "--yes",
            ],
        );
        let spot = f.rate_in(
            &f.parent,
            "sale-spot",
            "spot_close",
            "2026-03-10",
            "7",
            "10",
        );
        let sale = f.post_parent_fx(
            "2026-03-10",
            "group-sale",
            &[
                ("debit", "P170", "1000.00 CAD"),
                ("credit", "P480", "1000.00 CAD"),
            ],
            &spot,
        );
        let purchase = f.post(
            Source::Subsidiary,
            "2026-03-10",
            "group-purchase",
            &[("debit", "S580", "1000.00"), ("credit", "S280", "1000.00")],
        );
        Self {
            f,
            sale,
            purchase,
            accounts: [
                r#"{"P100":"1000","P150":"1500","P170":"1700","P171":"1700","P300":"3000","P390":"3900","P400":"4000","P470":"4700","P480":"4800","P490":"4700"}"#,
                r#"{"S100":"1000","S280":"2800","S300":"3000","S310":"3100","S320":"3400","S400":"4000","S500":"5000","S580":"5800"}"#,
            ],
        }
    }

    /// The parent bills the subsidiary USD 100.70 on 10 March, in the group's
    /// own currency. The subsidiary books the purchase in dollars, which its
    /// spot rate of 10/7 values at CAD 143.86, and keeps the payable in
    /// dollars: an entry's legs balance in each unit before they are valued.
    fn in_dollars() -> Self {
        let f = Fixture::with_accounts([
            GROUP_PAIR_ACCOUNTS,
            r#",{"code":"P172","name":"Due from group","type":"Asset","unit":"USD","roles":["receivable"]},
{"code":"P482","name":"Sales to group","type":"Revenue","unit":"USD"}"#,
            r#",{"code":"S281","name":"Due to group, USD","type":"Liability","unit":"USD","roles":["payable"]},
{"code":"S282","name":"Due to group, valuation","type":"Liability","unit":"CAD","roles":["payable"]},
{"code":"S470","name":"Exchange differences","type":"Revenue","unit":"CAD"},
{"code":"S580","name":"Bought from group","type":"Expense","unit":"any-currency"}"#,
        ]);
        f.ok(
            &f.subsidiary,
            &[
                "fx",
                "routes",
                "set",
                "--route",
                "S281:S282:S470",
                "--effective-from",
                "2026-01-01",
                "--key",
                "group-payable-routes",
                "--yes",
            ],
        );
        let sale = f.post(
            Source::Parent,
            "2026-03-10",
            "group-sale",
            &[("debit", "P172", "100.70"), ("credit", "P482", "100.70")],
        );
        let spot = f.rate_quoted(
            &f.subsidiary,
            "purchase-spot",
            ("CAD", "USD"),
            "spot_close",
            "2026-03-10",
            ("10", "7"),
        );
        let purchase = f.post_subsidiary_fx(
            "2026-03-10",
            "group-purchase",
            &[
                ("debit", "S580", "100.70 USD"),
                ("credit", "S281", "100.70 USD"),
            ],
            &spot,
        );
        Self {
            f,
            sale,
            purchase,
            accounts: [
                r#"{"P100":"1000","P150":"1500","P172":"1700","P300":"3000","P400":"4000","P482":"4800"}"#,
                r#"{"S100":"1000","S281":"2800","S282":"2800","S300":"3000","S310":"3100","S320":"3400","S400":"4000","S470":"4700","S500":"5000","S580":"5800"}"#,
            ],
        }
    }

    /// The parent bills the subsidiary EUR 100.00 on 10 March, a currency of
    /// neither book. Both book it in euros: the parent's spot rate of 11/10
    /// values it at USD 110.00, the subsidiary's 3/2 at CAD 150.00.
    fn in_euros() -> Self {
        let f = Fixture::with_accounts([
            GROUP_PAIR_ACCOUNTS,
            r#",{"code":"P173","name":"Due from group, EUR","type":"Asset","unit":"EUR","roles":["receivable"]},
{"code":"P174","name":"Due from group, valuation","type":"Asset","unit":"USD","roles":["receivable"]},
{"code":"P471","name":"Exchange differences","type":"Revenue","unit":"USD"},
{"code":"P482","name":"Sales to group","type":"Revenue","unit":"any-currency"}"#,
            r#",{"code":"S283","name":"Due to group, EUR","type":"Liability","unit":"EUR","roles":["payable"]},
{"code":"S284","name":"Due to group, valuation","type":"Liability","unit":"CAD","roles":["payable"]},
{"code":"S470","name":"Exchange differences","type":"Revenue","unit":"CAD"},
{"code":"S580","name":"Bought from group","type":"Expense","unit":"any-currency"}"#,
        ]);
        for (book, route, key) in [
            (&f.parent, "P173:P174:P471", "group-receivable-routes"),
            (&f.subsidiary, "S283:S284:S470", "group-payable-routes"),
        ] {
            f.ok(
                book,
                &[
                    "fx",
                    "routes",
                    "set",
                    "--route",
                    route,
                    "--effective-from",
                    "2026-01-01",
                    "--key",
                    key,
                    "--yes",
                ],
            );
        }
        let spot = f.rate_quoted(
            &f.parent,
            "sale-spot",
            ("USD", "EUR"),
            "spot_close",
            "2026-03-10",
            ("11", "10"),
        );
        let sale = f.post_parent_fx(
            "2026-03-10",
            "group-sale",
            &[
                ("debit", "P173", "100.00 EUR"),
                ("credit", "P482", "100.00 EUR"),
            ],
            &spot,
        );
        let spot = f.rate_quoted(
            &f.subsidiary,
            "purchase-spot",
            ("CAD", "EUR"),
            "spot_close",
            "2026-03-10",
            ("3", "2"),
        );
        let purchase = f.post_subsidiary_fx(
            "2026-03-10",
            "group-purchase",
            &[
                ("debit", "S580", "100.00 EUR"),
                ("credit", "S283", "100.00 EUR"),
            ],
            &spot,
        );
        Self {
            f,
            sale,
            purchase,
            accounts: [
                r#"{"P100":"1000","P150":"1500","P173":"1700","P174":"1700","P300":"3000","P400":"4000","P471":"4700","P482":"4800"}"#,
                r#"{"S100":"1000","S283":"2800","S284":"2800","S300":"3000","S310":"3100","S320":"3400","S400":"4000","S470":"4700","S500":"5000","S580":"5800"}"#,
            ],
        }
    }

    /// The parent revalues its receivable at the end of March: per item, as
    /// the group needs, unless `allocate` is false.
    fn revalue(&self, key: &str, numerator: &str, denominator: &str, allocate: bool) -> String {
        let f = &self.f;
        let rate = f.rate_in(
            &f.parent,
            key,
            "period_close",
            "2026-03-31",
            numerator,
            denominator,
        );
        let rate = format!("D:{rate}");
        let mut args = vec![
            "fx",
            "revalue",
            "--period",
            "FY2026-P03",
            "--account",
            "P170",
            "--rate",
            &rate,
            "--key",
            key,
            "--yes",
        ];
        if allocate {
            args.push("--allocate-open-items");
        }
        let (exit, output) = f.run(&f.parent, &args);
        assert_eq!(exit, 0, "{output}");
        output
    }

    /// Revalue `account` per item at the end of March, at `numerator /
    /// denominator` of `base` per `quote`, in the book that holds it.
    fn revalue_at(
        &self,
        book: &Path,
        account: &str,
        units: (&str, &str),
        (numerator, denominator): (&str, &str),
    ) {
        let f = &self.f;
        let key = format!("close-{}-{numerator}-{denominator}", account.to_lowercase());
        let rate = f.rate_quoted(
            book,
            &key,
            units,
            "period_close",
            "2026-03-31",
            (numerator, denominator),
        );
        let rate = format!("D:{rate}");
        f.ok(
            book,
            &[
                "fx",
                "revalue",
                "--period",
                "FY2026-P03",
                "--account",
                account,
                "--rate",
                &rate,
                "--key",
                &key,
                "--allocate-open-items",
                "--yes",
            ],
        );
    }

    /// The March input naming both pairs: the receivable against the payable
    /// and the sale against the purchase.
    fn input(&self) -> (Snapshot, Json) {
        let mut march = self.f.march.clone();
        [march.group_at, march.parent_at, march.subsidiary_at] = self.f.heads();
        let members = self.members(&march, None);
        (march, Json::Obj(vec![("members".into(), members)]))
    }

    /// Both members at `at`, with the March pairs and, once the invoice is
    /// paid, the parent's receipt against the subsidiary's payment.
    fn members(&self, at: &Snapshot, settlement: Option<(&Json, &Json)>) -> Json {
        let f = &self.f;
        let parent_id = text(&f.ok(&f.parent, &["book", "info"]), "book_id").to_owned();
        let subsidiary_id = text(&f.ok(&f.subsidiary, &["book", "info"]), "book_id").to_owned();
        let selector = |key: &str, local: &Json, leg: u8, peer: &Json, peer_leg: u8, book: &str| {
            json::parse(&format!(
                r#"{{"pair_key":"{key}","entry":"{}","entry_digest":"{}","leg":{leg},"counterparty_book_id":"{book}","counterparty_entry":"{}","counterparty_entry_digest":"{}","counterparty_leg":{peer_leg}}}"#,
                text(local, "vid"), text(local, "entry_digest"),
                text(peer, "vid"), text(peer, "entry_digest"),
            ))
            .unwrap()
        };
        let mut members = json::parse(&format!(
            r#"[{{"entity":"P","book":"parent","period":"{0}","known_at":{1},"mapping_version":1,"accounts":{6}}},{{"entity":"S","book":"subsidiary","period":"{0}","known_at":{2},"mapping_version":7,"accounts":{7},"translation":{{"cta_account":"3300","closing_rate":"D:{3}","average_rate":"{4}","historical_rates":["{5}"]}}}}]"#,
            at.period,
            at.parent_at,
            at.subsidiary_at,
            at.closing,
            at.average,
            at.historical,
            self.accounts[0],
            self.accounts[1],
        ))
        .unwrap();
        let Json::Arr(rows) = &mut members else {
            panic!("members")
        };
        let (sale, purchase) = (&self.sale, &self.purchase);
        let mut parent = vec![
            selector("balance", sale, 0, purchase, 1, &subsidiary_id),
            selector("goods", sale, 1, purchase, 0, &subsidiary_id),
        ];
        let mut subsidiary = vec![
            selector("balance", purchase, 1, sale, 0, &parent_id),
            selector("goods", purchase, 0, sale, 1, &parent_id),
        ];
        if let Some((receipt, payment)) = settlement {
            // A settlement posts the settled receivable first; the legs on
            // the conversion account follow it.
            parent.push(selector("payment", receipt, 0, payment, 0, &subsidiary_id));
            subsidiary.push(selector("payment", payment, 0, receipt, 0, &parent_id));
        }
        set(&mut rows[0], "intercompany", Json::Arr(parent));
        set(&mut rows[1], "intercompany", Json::Arr(subsidiary));
        members
    }
}

#[test]
fn a_credit_sale_inside_the_group_is_eliminated_at_its_own_rate() {
    use fa_verify::multi_book::{
        TRANSLATED_MULTI_BOOK_FORMAT, verify_translated_multi_book_cocycle,
    };

    let sale = GroupSale::new();
    sale.revalue("march-close", "3", "4", true);
    let f = &sale.f;
    let (march, input) = sale.input();
    let (exit, output) = f.consolidate("group-sale.json", &march, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    // The parent's receivable (700 at the sale's rate plus its 50
    // revaluation) eliminates against the payable at 0.75, needing no
    // counterpart in the subsidiary. The purchase takes the parent's 700 of
    // sales instead of 720 at the average rate. The parent's 50 exchange gain
    // stays in profit (IAS 21.45). Subsidiary income 2,160 - 720 - 700 = 740;
    // group income 750 + 740 = 1,490 less 20% of 740; NCI 20% of 8,250.
    assert_group(&report, "13400.00 USD", "1650.00 USD", "1342.00 USD");
    let member = translation(&report);
    assert_eq!(text(member, "translated_net_income"), "740.00 USD");
    // Income at the closing rate is 750: the translation adjustment takes the
    // 10 spread on income and 500 on capital, 510 instead of 530.
    assert_cta(
        member,
        [
            "0.00 USD",
            "0.00 USD",
            "10.00 USD",
            "500.00 USD",
            "510.00 USD",
            "510.00 USD",
        ],
    );
    let mut recorded: Vec<_> = rows(member, "lines")
        .iter()
        .filter(|line| recorded_source(line).is_some())
        .map(|line| {
            (
                text(line, "kind"),
                text(line, "reporting_amount"),
                text(line, "transaction_amount_source").len(),
            )
        })
        .collect();
    recorded.sort_unstable();
    assert_eq!(
        recorded,
        [
            ("expense", "700.00 USD", 64),
            ("liability", "750.00 USD", 64)
        ]
    );

    // Offline, with the plan alone and with the sources.
    // reprice exported and checked the sources as well.
    f.reprice("group-sale.json", &march, &report);
    let packet = std::fs::read(f.dir.join("group-sale.json.sources")).unwrap();
    let verify = |bytes: &[u8]| verify_translated_multi_book_cocycle(bytes, &Default::default());
    let checked = verify(&packet).unwrap();
    assert_eq!(checked.members[0].recorded_line_count, 2);
    // Make the purchase one cent dearer in the plan and recompute the plan
    // commitment. The run's lines no longer carry the recorded amount, and
    // the parent's own journal never held it.
    let mut cursor = b"fa:translated-multi-book-sources:v1".len();
    let run = frame(&packet, &mut cursor);
    let plan = frame(&packet, &mut cursor);
    let tag = b"fa:intercompany-transaction-amounts:v1";
    let suffix = plan.start
        + packet[plan.clone()]
            .windows(tag.len())
            .position(|w| w == tag)
            .unwrap();
    let key = b"\x05\x00\x00\x00goods";
    let at = suffix
        + packet[suffix..plan.end]
            .windows(key.len())
            .position(|w| w == key)
            .unwrap()
        + key.len();
    assert_eq!(packet[at], 2, "revenue/expense pair");
    let income = at + 1 + 16;
    assert_eq!(packet[income..income + 16], 70_000i128.to_le_bytes());
    let mut forged = packet.clone();
    forged[income..income + 16].copy_from_slice(&70_001i128.to_le_bytes());
    let digest = fa_model::domain_digest(
        b"fa:multi-book-translation-plan:v1",
        &[&forged[plan.clone()]],
    );
    let slot = run.start + TRANSLATED_MULTI_BOOK_FORMAT.len() + 32;
    forged[slot..slot + 32].copy_from_slice(&digest);
    verify(&forged[run.clone()]).expect("the bare run names no recorded amount");
    let error = verify(&forged).unwrap_err();
    assert_eq!(error.predicate, "multi_book_recorded_amount", "{error}");
    assert_eq!(error.coordinates.pair_id.as_deref(), Some("goods"));
    let mut plan_only = b"fa:translated-multi-book-evidence:v1".to_vec();
    for range in [run, plan] {
        let len = u32::try_from(range.len()).unwrap();
        plan_only.extend_from_slice(&len.to_le_bytes());
        plan_only.extend_from_slice(&forged[range]);
    }
    let error = verify(&plan_only).unwrap_err();
    assert_eq!(error.predicate, "multi_book_repricing", "{error}");
    assert!(
        error
            .message
            .contains("expected reporting magnitude 70001, observed 70000"),
        "{error}"
    );
}

#[test]
fn a_group_receivable_that_was_not_revalued_is_refused_with_the_command_to_run() {
    let sale = GroupSale::new();
    let f = &sale.f;
    let (march, input) = sale.input();
    let heads = f.heads();
    let (exit, refusal) = f.consolidate("unrevalued.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "intercompany pair balance: P holds the group balance on account P170",
        "has not revalued it per item at the group's closing rate for FY2026-P03",
        "IAS 21.45, ASC 830-20-35-1",
        "fa fx revalue --period FY2026-P03 --account P170 --rate D:",
        "--allocate-open-items --yes",
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
    assert_eq!(f.heads(), heads);

    // A revaluation at a closing rate the group does not use is refused too.
    sale.revalue("other-close", "19", "25", true);
    let (march, input) = sale.input();
    let (exit, refusal) = f.consolidate("other-rate.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "P revalued account P170 at the end of FY2026-P03 with rate document D:",
        "both must use the same rate document",
        "reverse that revaluation, then run: fa fx revalue --period FY2026-P03",
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
}

#[test]
fn a_revaluation_without_item_allocation_is_refused_with_the_command_to_redo_it() {
    let sale = GroupSale::new();
    sale.revalue("march-close", "3", "4", false);
    let f = &sale.f;
    let (march, input) = sale.input();
    let (exit, refusal) = f.consolidate("aggregate.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "intercompany pair balance: P revalued account P170 for FY2026-P03 without per-item allocation",
        "reverse that revaluation and revalue per item: fa fx revalue --period FY2026-P03 --account P170 --rate D:",
        "--allocate-open-items --yes",
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
}

/// No pair can name a revaluation, so the refusal asks for the invoice that it
/// values, also where only the valuation account is mapped to a group account
/// that needs pairs.
#[test]
fn a_missing_pair_is_asked_for_by_the_invoice_and_not_by_its_revaluation() {
    let mut sale = GroupSale::new();
    sale.revalue("march-close", "3", "4", true);
    let invoice = format!(
        r#""entry":"{}","entry_digest":"{}","leg":0}}"#,
        text(&sale.sale, "vid"),
        text(&sale.sale, "entry_digest")
    );
    let only_the_valuation = r#"{"P100":"1000","P150":"1500","P170":"1000","P171":"1700","P300":"3000","P390":"3900","P400":"4000","P470":"4700","P480":"4800","P490":"4700"}"#;
    for (name, mapping, account) in [
        ("both-accounts.json", sale.accounts[0], "P170"),
        ("valuation-only.json", only_the_valuation, "P171"),
    ] {
        sale.accounts[0] = mapping;
        let (march, _) = sale.input();
        let mut members = sale.members(&march, None);
        let Json::Arr(rows_of) = &mut members else {
            panic!("members")
        };
        for member in rows_of {
            let goods = rows(member, "intercompany")[1..].to_vec();
            set(member, "intercompany", Json::Arr(goods));
        }
        let input = Json::Obj(vec![("members".into(), members)]);
        let (exit, output) = sale.f.consolidate(name, &march, &input);
        assert_eq!(exit, 3, "{output}");
        let said = data(&output);
        let message = text(&said, "message");
        assert!(
            message.contains(&format!("account {account} ")),
            "{name}: {output}"
        );
        assert!(
            text(&said, "fix").contains(&invoice),
            "{name}: {invoice}: {output}"
        );
    }
}

#[test]
fn a_dollar_invoice_to_the_subsidiary_is_eliminated_to_the_cent_at_the_reciprocal_rate() {
    use fa_verify::multi_book::verify_translated_multi_book_cocycle;

    let sale = GroupSale::in_dollars();
    let f = &sale.f;
    // The subsidiary has not revalued its dollar payable. The group's
    // closing rate is quoted in dollars, which a book revaluing in Canadian
    // dollars cannot use, so the refusal names its exact reciprocal.
    let (march, input) = sale.input();
    let heads = f.heads();
    let (exit, refusal) = f.consolidate("dollar-unrevalued.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "intercompany pair balance: S holds the group balance on account S281 in USD, the group's currency, and has not revalued it per item at the reciprocal of the group's closing rate for FY2026-P03",
        "IAS 21.23, 21.45, ASC 830-20-35-1",
        "add the reciprocal of the group's closing rate D:",
        "(base_unit CAD, quote_unit USD, rate_num 4, rate_den 3, as_of 2026-03-31, purpose period_close)",
        "then run: fa fx revalue --period FY2026-P03 --account S281 --rate D:<that document> --allocate-open-items --yes",
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
    assert_eq!(f.heads(), heads);

    // At 4/3 the payable is CAD 134.27: the subsidiary's own exchange gain
    // of 9.59 goes to S470, against the valuation account S282.
    sale.revalue_at(&f.subsidiary, "S281", ("CAD", "USD"), ("4", "3"));
    let (march, input) = sale.input();
    let (exit, output) = f.consolidate("dollar-sale.json", &march, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    // Converted on their own at 0.75, the payable's lines would be 107.90
    // and 7.19: USD 100.71 against the parent's 100.70. The valuation line
    // keeps its conversion and the payable's own line takes the rest, 107.89,
    // so the pair eliminates to the cent and the CTA takes the difference.
    assert_eq!(
        eliminated(&report, "eliminations", "balance"),
        (10_070, 10_070)
    );
    assert_eq!(
        eliminated(&report, "income_eliminations", "goods"),
        (10_070, 10_070)
    );
    // Subsidiary income 2,160 - 720 - 100.70 + 6.90 (its gain at 0.72) =
    // 1,346.20. Net assets 9,000 - 100.70 = 8,899.30, so the CTA is 553.10
    // and NCI 20% of 8,899.30. Group income 100.70 + 1,346.20 less 20% of
    // 1,346.20.
    assert_group(&report, "13400.00 USD", "1779.86 USD", "1177.66 USD");
    let member = translation(&report);
    assert_eq!(text(member, "translated_net_income"), "1346.20 USD");
    assert_eq!(
        text(member.get("cta").unwrap(), "ending_cumulative_cta_credit"),
        "553.10 USD"
    );
    let (mut recorded, mut converted) = (Vec::new(), Vec::new());
    for line in rows(member, "lines") {
        let row = (text(line, "kind"), text(line, "reporting_amount"));
        if let Some(source) = recorded_source(line) {
            assert_eq!(source.len(), 64);
            recorded.push(row);
        } else {
            converted.push(row);
        }
    }
    recorded.sort_unstable();
    assert_eq!(
        recorded,
        [("expense", "100.70 USD"), ("liability", "107.89 USD")]
    );
    assert!(
        converted.contains(&("liability", "7.19 USD")),
        "{converted:?}"
    );

    // Offline, with the plan alone and with the sources.
    // reprice exported and checked the sources as well.
    f.reprice("dollar-sale.json", &march, &report);
    let packet = std::fs::read(f.dir.join("dollar-sale.json.sources")).unwrap();
    let checked = verify_translated_multi_book_cocycle(&packet, &Default::default()).unwrap();
    assert_eq!(checked.members[0].recorded_line_count, 2);
}

#[test]
fn a_euro_invoice_inside_the_group_eliminates_only_when_both_books_measure_it_alike() {
    use fa_verify::multi_book::verify_translated_multi_book_cocycle;

    // Each book revalues the euro balance at a period-end rate of its own;
    // the parent at 6/5 dollars, to USD 120.00. No group rate covers the
    // euro, so the pair is translated at the closing rate and must eliminate
    // exactly: the subsidiary's line never takes the parent's amount.
    let mismatched = GroupSale::in_euros();
    let f = &mismatched.f;
    mismatched.revalue_at(&f.parent, "P173", ("USD", "EUR"), ("6", "5"));
    let (march, input) = mismatched.input();
    let heads = f.heads();
    let (exit, refusal) = f.consolidate("euro-unrevalued.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "intercompany pair balance: S holds the group balance on account S283 in EUR, which is neither member's currency, and has not revalued it per item at the end of FY2026-P03",
        "add a period_close rate document for EUR in CAD as of 2026-03-31 with fa fx rate add --from-json, then run: fa fx revalue --period FY2026-P03 --account S283 --rate D:<that document> --allocate-open-items --yes",
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
    assert_eq!(f.heads(), heads);
    // At 31/20 the subsidiary carries CAD 155.00: USD 116.25 at 0.75, 3.75
    // short of the parent's 120.00. Nothing absorbs the difference.
    mismatched.revalue_at(&f.subsidiary, "S283", ("CAD", "EUR"), ("31", "20"));
    let (march, input) = mismatched.input();
    let heads = f.heads();
    let (exit, refusal) = f.consolidate("euro-mismatched.json", &march, &input);
    assert_eq!(exit, 3, "{refusal}");
    assert!(
        (refusal.contains("unmatched intercompany pair `balance`")
            && refusal.contains("residual 375 "))
            || refusal.contains("intercompany accounts are 3.75 USD out of balance"),
        "{refusal}"
    );
    assert_eq!(f.heads(), heads);

    // At 8/5 the subsidiary carries CAD 160.00, USD 120.00 at 0.75: the
    // cross rate agrees and the pair eliminates. The purchase still takes
    // the parent's 110.00 of sales: both books recorded the invoice in euros.
    let sale = GroupSale::in_euros();
    let f = &sale.f;
    sale.revalue_at(&f.parent, "P173", ("USD", "EUR"), ("6", "5"));
    sale.revalue_at(&f.subsidiary, "S283", ("CAD", "EUR"), ("8", "5"));
    let (march, input) = sale.input();
    let (exit, output) = f.consolidate("euro-sale.json", &march, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_eq!(
        eliminated(&report, "eliminations", "balance"),
        (12_000, 12_000)
    );
    assert_eq!(
        eliminated(&report, "income_eliminations", "goods"),
        (11_000, 11_000)
    );
    // Subsidiary income 2,160 - 720 - 110.00 - 7.20 (its CAD 10.00 loss at
    // 0.72) = 1,322.80. Net assets 9,000 - 120.00 = 8,880.00: CTA 557.20,
    // NCI 20%. Group income 120.00 (the sale and the parent's gain of 10.00)
    // + 1,322.80 less 20% of 1,322.80.
    assert_group(&report, "13400.00 USD", "1776.00 USD", "1178.24 USD");
    let member = translation(&report);
    assert_eq!(text(member, "translated_net_income"), "1322.80 USD");
    assert_eq!(
        text(member.get("cta").unwrap(), "ending_cumulative_cta_credit"),
        "557.20 USD"
    );
    let (mut recorded, mut converted) = (Vec::new(), Vec::new());
    for line in rows(member, "lines") {
        let row = (text(line, "kind"), text(line, "reporting_amount"));
        if recorded_source(line).is_some() {
            recorded.push(row);
        } else {
            converted.push(row);
        }
    }
    assert_eq!(recorded, [("expense", "110.00 USD")]);
    for line in [("liability", "112.50 USD"), ("liability", "7.50 USD")] {
        assert!(converted.contains(&line), "{line:?}: {converted:?}");
    }
    // reprice exported and checked the sources as well.
    f.reprice("euro-sale.json", &march, &report);
    let packet = std::fs::read(f.dir.join("euro-sale.json.sources")).unwrap();
    let checked = verify_translated_multi_book_cocycle(&packet, &Default::default()).unwrap();
    assert_eq!(checked.members[0].recorded_line_count, 1);
}

/// Subsidiary accounts in units that carry no money (`fa-j3tm`).
const QUANTITY_ACCOUNTS: &str = r#",{"code":"S160","name":"Shares held","type":"Asset","unit":"SHARE"},
{"code":"S360","name":"Share quantity offset","type":"Equity","unit":"SHARE"},
{"code":"S610","name":"Volunteer hours","type":"Expense","unit":"HOUR"},
{"code":"S620","name":"Donated hours","type":"Revenue","unit":"HOUR"}"#;

/// Subsidiary accounts in euros, a currency the subsidiary has no rate for.
const EURO_ACCOUNTS: &str = r#",{"code":"S105","name":"Cash in euros","type":"Asset","unit":"EUR"},
{"code":"S405","name":"Revenue in euros","type":"Revenue","unit":"EUR"}"#;

/// The March snapshot at the books' current heads.
fn march_now(f: &Fixture) -> Snapshot {
    let mut march = f.march.clone();
    [march.group_at, march.parent_at, march.subsidiary_at] = f.heads();
    march
}

#[test]
fn a_member_book_that_records_hours_and_shares_is_consolidated() {
    // Hours and a lot of shares carry no amount in any currency. The
    // functional folds leave them out and so must the native sources, the
    // share lot's equity offset included (`fa-j3tm`). Having no money in
    // them, the accounts need no mapping.
    let f = Fixture::with_accounts(["", "", QUANTITY_ACCOUNTS]);
    f.post_subsidiary_native(
        "2026-03-12",
        "volunteer-hours",
        &[
            ("debit", "S610", "40.00 HOUR"),
            ("credit", "S620", "40.00 HOUR"),
        ],
    );
    f.post_subsidiary_native(
        "2026-03-13",
        "share-lot",
        &[
            ("debit", "S160", "25.000000 SHARE"),
            ("credit", "S360", "25.000000 SHARE"),
        ],
    );
    let report = f.report("march-quantities.json", &march_now(&f), &[]);
    assert_group(&report, "13400.00 USD", "1800.00 USD", "1152.00 USD");
    let member = translation(&report);
    assert_eq!(text(member, "translated_net_income"), "1440.00 USD");
    assert_eq!(rows(member, "lines").len(), 4);
}

#[test]
fn an_unvalued_foreign_entry_reversed_or_dated_later_leaves_the_consolidation_alone() {
    // An entry in euros with no rate carries nothing the group can know.
    // With its exact reversal both count as zero at any rate, as the
    // functional folds count them; dated after the period, no fold of the
    // period reaches it (`fa-j3tm`).
    let f = Fixture::with_accounts(["", "", EURO_ACCOUNTS]);
    let unvalued = f.older_euro_sale("2026-03-12", "unvalued-euros", "50.00 EUR");
    f.ok(
        &f.subsidiary,
        &[
            "reverse",
            &unvalued,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-03-20",
            "--period",
            "FY2026-P03",
            "--key",
            "reverse-unvalued-euros",
            "--grant",
            "read",
        ],
    );
    f.older_euro_sale("2026-04-05", "april-euros", "20.00 EUR");
    let report = f.report("march-unvalued.json", &march_now(&f), &[]);
    assert_group(&report, "13400.00 USD", "1800.00 USD", "1152.00 USD");
    assert_eq!(
        text(translation(&report), "translated_net_income"),
        "1440.00 USD"
    );
}

#[test]
fn an_unvalued_foreign_entry_in_the_period_is_refused_with_the_way_to_value_it() {
    // Without its reversal the euro entry is refused, not left out. The
    // member's books are what is refused (exit 3, not a usage error), with the
    // entry named and the way to post it again with a rate.
    let f = Fixture::with_accounts(["", "", EURO_ACCOUNTS]);
    let unvalued = f.older_euro_sale("2026-03-12", "unvalued-euros", "50.00 EUR");
    let march = march_now(&f);
    let heads = f.heads();
    let (exit, refusal) = f.consolidate("march-unvalued.json", &march, &manifest(&march, &[]));
    assert_eq!(exit, 3, "{refusal}");
    for needle in [
        "FA-REF-222",
        "is in EUR and carries no value in CAD",
        &format!("fa replace {unvalued} --reason"),
    ] {
        assert!(refusal.contains(needle), "{needle}: {refusal}");
    }
    assert!(!refusal.contains("corrupt"), "{refusal}");
    assert_eq!(f.heads(), heads);
}

/// Cents of a rendered amount such as `750.00 USD`.
fn cents(amount: &str) -> i128 {
    let (number, _) = amount.split_once(' ').unwrap();
    number.replace('.', "").parse().unwrap()
}

/// Total debits and credits of the eliminations in `list` whose code names
/// pair `key`.
fn eliminated(report: &Json, list: &str, key: &str) -> (i128, i128) {
    let needle = format!("-{key}-");
    let entries: Vec<_> = rows(report, list)
        .iter()
        .filter(|entry| text(entry, "code").contains(&needle))
        .collect();
    assert!(!entries.is_empty(), "no {list} entry for {key}: {report:?}");
    entries
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .fold((0, 0), |(debits, credits), leg| {
            (
                debits + cents(text(leg, "debits")),
                credits + cents(text(leg, "credits")),
            )
        })
}

#[test]
fn the_parents_revaluation_of_a_group_receivable_needs_no_counterpart() {
    let sale = GroupSale::new();
    let f = &sale.f;
    let before = f.heads();
    sale.revalue("march-close", "3", "4", true);
    // The revaluation is the parent's own entry; the subsidiary posts nothing.
    let after = f.heads();
    assert_eq!(after[2], before[2]);
    assert!(after[1] > before[1]);
    let (march, input) = sale.input();
    let (exit, output) = f.consolidate("no-counterpart.json", &march, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    // The receivable's two parts (700 at the sale's rate, 50 revaluation)
    // eliminate against the payable at 0.75 and nothing else.
    assert_eq!(
        eliminated(&report, "eliminations", "balance"),
        (75_000, 75_000)
    );
    // Only the sale is eliminated from income: the 50 exchange gain stays
    // in group profit (IAS 21.45).
    assert_eq!(
        eliminated(&report, "income_eliminations", "goods"),
        (70_000, 70_000)
    );
    for entry in rows(&report, "income_eliminations") {
        assert!(
            rows(entry, "legs")
                .iter()
                .all(|leg| text(leg, "code") != "4700"),
            "{entry:?}"
        );
    }
    assert_group(&report, "13400.00 USD", "1650.00 USD", "1342.00 USD");
    let pair = rows(&report, "intercompany_pairs")
        .iter()
        .find(|pair| text(pair, "pair_key") == "balance")
        .unwrap();
    let parent = [pair.get("left").unwrap(), pair.get("right").unwrap()]
        .into_iter()
        .find(|side| text(side, "entity") == "P")
        .unwrap();
    assert_eq!(text(parent, "account"), "P170");
    assert_eq!(text(parent, "stock_net"), "750.00 USD");
}

#[test]
fn a_settled_group_invoice_leaves_nothing_behind_in_later_months() {
    let sale = GroupSale::new();
    sale.revalue("march-close", "3", "4", true);
    let f = &sale.f;
    let (march, march_input) = sale.input();
    let (exit, output) = f.consolidate("settled-march.json", &march, &march_input);
    assert_eq!(exit, 0, "{output}");

    // On 20 April the subsidiary pays CAD 1,000.00 and the parent receives
    // USD 800.00 at that day's 0.80, against its carrying amount of 750.
    let payment = f.post(
        Source::Subsidiary,
        "2026-04-20",
        "group-payment",
        &[("debit", "S280", "1000.00"), ("credit", "S100", "1000.00")],
    );
    let spot = f.rate_in(
        &f.parent,
        "receipt-spot",
        "settlement",
        "2026-04-20",
        "4",
        "5",
    );
    let intent = f.file(
        "group-receipt.json",
        &format!(
            r#"{{"idempotency_key":"group-receipt","effective_date":"2026-04-20","evidence":["{}"],"legs":[{{"side":"debit","account":"P100","amount":"800.00 USD","entity":"LOCAL-P"}},{{"side":"credit","account":"P170","amount":"1000.00 CAD","entity":"LOCAL-P","settles":[{{"entry":"{}","ordinal":0,"amount":"1000.00 CAD"}}]}}],"fx":{{"law":"SettlementAllocatedCarrying","rates":["D:{spot}"],"conversion_account":"P390","realized_fx_account":"P490"}}}}"#,
            f.parent_evidence,
            text(&sale.sale, "vid"),
        ),
    );
    let receipt = f.ok(&f.parent, &["post", "--intent", &intent]);
    let april = f.april_snapshot();
    let input = Json::Obj(vec![
        (
            "members".into(),
            sale.members(&april, Some((&receipt, &payment))),
        ),
        (
            "history".into(),
            Json::Arr(vec![Json::Obj(vec![
                ("period".into(), Json::Str(march.period.into())),
                ("known_at".into(), Json::Int(i128::from(march.group_at))),
                ("members".into(), sale.members(&march, None)),
            ])]),
        ),
    ]);
    let heads = f.heads();
    let (exit, output) = f.consolidate("settled-april.json", &april, &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    // Parent cash 4,400 + 800; subsidiary cash CAD 11,000 at 0.80. Nothing
    // of the invoice is left. The parent's 50 realized gain is April's only
    // income; NCI is 20% of 8,800.
    assert_group(&report, "14000.00 USD", "1760.00 USD", "50.00 USD");
    let member = translation(&report);
    assert_eq!(text(member, "translated_net_income"), "0.00 USD");
    // March's income carries at the parent's 700, not 720 at the average.
    assert_eq!(text(member, "prior_retained_earnings"), "740.00 USD");
    assert_eq!(text(member, "ending_retained_earnings"), "740.00 USD");
    // Opening net assets CAD 11,000 move from 0.75 to 0.80.
    assert_cta(
        member,
        [
            "510.00 USD",
            "550.00 USD",
            "0.00 USD",
            "0.00 USD",
            "550.00 USD",
            "1060.00 USD",
        ],
    );
    // The invoice and the payment each take the parent's 700 and cancel.
    let mut fixed: Vec<_> = rows(member, "lines")
        .iter()
        .filter(|line| recorded_source(line).is_some())
        .map(|line| {
            (
                text(line, "kind"),
                text(line, "side"),
                text(line, "reporting_amount"),
            )
        })
        .collect();
    fixed.sort_unstable();
    assert_eq!(
        fixed,
        [
            ("liability", "credit", "700.00 USD"),
            ("liability", "debit", "700.00 USD"),
        ]
    );
    for key in ["balance", "payment"] {
        let (debits, credits) = eliminated(&report, "eliminations", key);
        assert_eq!(debits, credits, "{key}");
    }
    assert_eq!(f.heads(), heads);
    // reprice exported and checked the sources as well.
    f.reprice("settled-april.json", &april, &report);
}

/// `fa consolidate --for <range> [--compare <range>]` over `input` at the
/// current period's group sequence (fa-zynl).
fn consolidate_for(
    f: &Fixture,
    name: &str,
    range: &str,
    compare: Option<&str>,
    current: &Snapshot,
    input: &Json,
) -> (i32, String) {
    let path = f.file(name, &input.render());
    let at = current.group_at.to_string();
    let mut args = vec!["consolidate", "--for", range];
    if let Some(compare) = compare {
        args.extend(["--compare", compare]);
    }
    args.extend(["--as-known-at", &at, "--input", &path]);
    f.run(&f.group, &args)
}

/// Each income statement line's one amount in cents, by code.
fn income_lines(report: &Json) -> Vec<(String, i128)> {
    rows(report.get("income_statement").unwrap(), "lines")
        .iter()
        .map(|line| {
            let [amount] = rows(line, "amounts") else {
                panic!("one column: {}", line.render())
            };
            (
                text(line, "code").to_string(),
                cents(amount.as_str().unwrap()),
            )
        })
        .collect()
}

fn net_income(report: &Json) -> i128 {
    income_lines(report)
        .into_iter()
        .find(|(code, _)| code == "net_income")
        .unwrap()
        .1
}

/// The minority's share of the income: debits less credits of the income
/// eliminations on the NCI income account, in cents.
fn nci_income(report: &Json) -> i128 {
    rows(report, "income_eliminations")
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .filter(|leg| text(leg, "code") == "5900")
        .map(|leg| cents(text(leg, "debits")) - cents(text(leg, "credits")))
        .sum()
}

#[test]
fn a_range_of_member_books_is_the_sum_of_its_translated_months() {
    let f = Fixture::new();
    let april = f.april();
    let history = std::slice::from_ref(&f.march);
    let march = f.report("march.json", &f.march, &[]);
    let month = f.report("april.json", &april, history);
    assert_april(&month);
    let before = f.heads();
    let (exit, output) = consolidate_for(
        &f,
        "range.json",
        "FY2026-P03..FY2026-P04",
        None,
        &april,
        &manifest(&april, history),
    );
    assert_eq!(exit, 0, "{output}");
    let range = data(&output);

    // The balance sheet, equity, sources and translations are April's run.
    for field in [
        "known_at",
        "effective_through",
        "run_digest",
        "input_digest",
        "members",
        "eliminations",
        "equity",
        "balance_sheet",
        "member_sources",
        "member_translations",
        "intercompany_pairs",
        "ownership_bindings",
        "rounding_law",
        "functional",
        "multi_book",
        "base_unit",
        "valuation_basis",
        "group_adjustments",
        "translation_run_digest",
        "translation_source_input_digest",
        "translation_plan_digest",
    ] {
        assert!(range.get(field).is_some(), "{field}");
        assert_eq!(range.get(field), month.get(field), "{field}");
    }
    assert_eq!(text(&range, "period"), "FY2026-P03..FY2026-P04");
    assert_eq!(
        rows(&range, "periods"),
        [
            Json::Str("FY2026-P03".into()),
            Json::Str("FY2026-P04".into())
        ]
    );
    assert_eq!(month.get("month_runs"), Some(&Json::Null));
    // Each month is its own run: March replayed from history is the run of
    // March read alone.
    let runs = rows(&range, "month_runs");
    assert_eq!(runs.len(), 2);
    for (run, report) in runs.iter().zip([&march, &month]) {
        assert_eq!(text(run, "period"), text(report, "period"));
        for field in ["known_at", "run_digest", "input_digest"] {
            assert_eq!(run.get(field), report.get(field), "{field}");
        }
    }

    // The income statement is the months' sum, each translated at its own
    // average rate and never again at one average: the subsidiary's CAD
    // 2,000 of March at .72 and CAD 600 of April at .78 are USD 1,440.00 and
    // 468.00, of which the parent keeps 80%.
    let (march_lines, april_lines) = (income_lines(&march), income_lines(&month));
    assert_eq!(march_lines.len(), april_lines.len());
    let sum: Vec<(String, i128)> = march_lines
        .iter()
        .zip(&april_lines)
        .map(|((code, march), (other, april))| {
            assert_eq!(code, other);
            (code.clone(), march + april)
        })
        .collect();
    assert_eq!(income_lines(&range), sum);
    assert_eq!(
        (net_income(&march), net_income(&month), net_income(&range)),
        (115_200, 37_440, 152_640)
    );
    // The minority's share is the sum of the months' rounded shares, and
    // the roll-forward holds to the cent: April's NCI equity is its share of
    // the subsidiary's capital at its .70 historical rate (1,400.00), of the
    // range's earnings and of the cumulative CTA (1,172.00).
    assert_eq!(
        (nci_income(&march), nci_income(&month), nci_income(&range)),
        (28_800, 9_360, 38_160)
    );
    let nci_equity = cents(text(
        &rows(&range, "equity")[0],
        "non_controlling_interest_equity",
    ));
    assert_eq!(nci_equity, 140_000 + nci_income(&range) + 117_200 / 5);

    // April beside March: each column is its own months' sum.
    let (exit, output) = consolidate_for(
        &f,
        "beside.json",
        "FY2026-P04",
        Some("FY2026-P03"),
        &april,
        &manifest(&april, history),
    );
    assert_eq!(exit, 0, "{output}");
    let beside = data(&output);
    assert_eq!(text(&beside, "run_digest"), text(&month, "run_digest"));
    assert_eq!(income_lines(&beside), april_lines);
    let earlier = beside.get("comparative").unwrap();
    assert_eq!(text(earlier, "period"), "FY2026-P03");
    for field in [
        "effective_through",
        "run_digest",
        "eliminations",
        "equity",
        "balance_sheet",
    ] {
        assert_eq!(earlier.get(field), march.get(field), "{field}");
    }
    assert_eq!(income_lines(earlier), march_lines);
    assert_eq!(rows(earlier, "month_runs").len(), 1);
    assert_eq!(f.heads(), before, "a range of member books is a read");
}

#[test]
fn a_range_with_a_missing_month_names_it() {
    let f = Fixture::new();
    let april = f.april();
    let history = std::slice::from_ref(&f.march);
    let before = f.heads();
    let refused = |name: &str, range: &str, compare: Option<&str>, prior: &[Snapshot]| {
        let (exit, output) =
            consolidate_for(&f, name, range, compare, &april, &manifest(&april, prior));
        assert_eq!(exit, 2, "{output}");
        output
    };
    // April's manifest without March in its history.
    let output = refused("no-march.json", "FY2026-P03..FY2026-P04", None, &[]);
    assert!(
        output.contains(
            "--for FY2026-P03..FY2026-P04 needs FY2026-P03, and the manifest's history has no FY2026-P03"
        ),
        "{output}"
    );
    // A comparative month comes from history too.
    let output = refused("no-earlier.json", "FY2026-P04", Some("FY2026-P03"), &[]);
    assert!(
        output.contains(
            "--compare FY2026-P03 needs FY2026-P03, and the manifest's history has no FY2026-P03"
        ),
        "{output}"
    );
    // The range's last month is the manifest's own period, never history.
    let output = refused(
        "april-twice.json",
        "FY2026-P03..FY2026-P04",
        None,
        &[f.march.clone(), april.clone()],
    );
    assert!(
        output.contains("history must not contain the requested current group period FY2026-P04"),
        "{output}"
    );
    let output = refused(
        "overlap.json",
        "FY2026-P03..FY2026-P04",
        Some("FY2026-P04"),
        history,
    );
    assert!(
        output.contains(
            "--compare FY2026-P04 and --for FY2026-P03..FY2026-P04 both include FY2026-P04"
        ),
        "{output}"
    );
    // A fiscal year includes its adjustment period, which no member-book run
    // selects: the refusal names the year's months.
    let output = refused("year.json", "FY2026", None, history);
    assert!(
        output.contains("FY2026 includes the adjustment period FY2026-A1"),
        "{output}"
    );
    assert!(
        output.contains("fa consolidate --for FY2026-P01..FY2026-P12 --input members.json"),
        "{output}"
    );
    // Across a year end, the fix is one range per fiscal year, not the
    // refused range again.
    let output = refused("cross-year.json", "FY2026-P11..FY2027-P02", None, history);
    assert!(
        output.contains("FY2026-P11..FY2027-P02 includes the adjustment period FY2026-A1"),
        "{output}"
    );
    assert!(
        output.contains(
            "fa consolidate --for FY2026-P11..FY2026-P12 --input members.json --book <group-dir> --json, then fa consolidate --for FY2027-P01..FY2027-P02 --input members.json"
        ),
        "{output}"
    );
    assert!(
        !output.contains("--for FY2026-P11..FY2027-P02 --input"),
        "{output}"
    );
    // --period is one month: a range given to it names --for.
    let path = f.file("period.json", &manifest(&april, history).render());
    let (exit, output) = f.run(
        &f.group,
        &["consolidate", "--period", "FY2026-Q2", "--input", &path],
    );
    assert_eq!(exit, 2, "{output}");
    assert!(
        output.contains("fa consolidate --for FY2026-Q2 --input members.json"),
        "{output}"
    );
    // A range is read-only: a journal, review, export or run pin is each
    // one month's. A range certificate is made from its months' certificates
    // (a_member_book_range_without_a_month_certificate_names_the_month).
    for extra in [
        &["--eliminations", "preview"][..],
        &["--review-out", "range.review"],
        &["--output", "range.bin"],
        &["--expect-run", "00"],
    ] {
        let mut args = vec![
            "consolidate",
            "--for",
            "FY2026-P03..FY2026-P04",
            "--input",
            &path,
        ];
        args.extend(extra);
        let (exit, output) = f.run(&f.group, &args);
        assert_eq!(exit, 2, "{extra:?}: {output}");
        assert!(
            output.contains(&format!(
                "{} takes one month of member books, and --for names a range",
                extra[0]
            )),
            "{extra:?}: {output}"
        );
    }
    assert_eq!(f.heads(), before, "refusals write nothing");
}

/// `fa consolidate --for <range> --input --month-certificates <file>` over
/// `listing`, with `extra`, at April's group sequence (fa-bfrg).
fn range_certificate_command(
    f: &Fixture,
    april: &Snapshot,
    listing: &Json,
    extra: &[&str],
) -> (i32, String) {
    let input = f.file(
        "range-members.json",
        &manifest(april, std::slice::from_ref(&f.march)).render(),
    );
    let listing = f.file("months.json", &listing.render());
    let at = april.group_at.to_string();
    let mut args = vec![
        "consolidate",
        "--for",
        "FY2026-P03..FY2026-P04",
        "--as-known-at",
        &at,
        "--input",
        &input,
        "--month-certificates",
        &listing,
    ];
    args.extend_from_slice(extra);
    f.run(&f.group, &args)
}

/// A --month-certificates listing: each (period, certificate file).
fn month_listing(months: &[(&str, &str)]) -> Json {
    Json::Arr(
        months
            .iter()
            .map(|(period, file)| {
                Json::Obj(vec![
                    ("period".into(), Json::Str((*period).into())),
                    ("certificate".into(), Json::Str((*file).into())),
                ])
            })
            .collect(),
    )
}

/// fa-bfrg: March and April, each certified on its own, are certified as
/// one range. The range replays both months and regenerates each month's
/// certificate from that replay, so a range certificate names exactly the
/// certificates its months were given. One more Human, who prepared none of
/// the Workpapers, approves the range after both month approvals.
#[test]
fn a_range_of_certified_months_is_certified_by_one_more_independent_approval() {
    let f = Fixture::new();
    let april = f.april();
    let history = std::slice::from_ref(&f.march);
    let march_certificate = f.certify_month("march", &f.march, &[]);
    let april_certificate = f.certify_month("april", &april, history);
    let listing = month_listing(&[("FY2026-P03", "march.cert"), ("FY2026-P04", "april.cert")]);
    let range = |extra: &[&str]| range_certificate_command(&f, &april, &listing, extra);

    let head = f.heads();
    let (exit, output) = range(&["--certify", "--dry-run"]);
    assert_eq!(exit, 0, "{output}");
    let plan = data(&output);
    let planned = plan.get("range_certificate").unwrap();
    assert_eq!(text(planned, "range"), "FY2026-P03..FY2026-P04");
    let proposal = text(planned, "proposal_digest");
    assert_eq!(proposal.len(), 64);
    for field in ["approval_vid", "certificate_digest", "bytes", "verified"] {
        assert_eq!(planned.get(field), Some(&Json::Null), "{field}");
    }
    // Each month is the certificate its own month gave, over the run the
    // range itself reads for it.
    let months = rows(planned, "months");
    let runs = rows(&plan, "month_runs");
    assert_eq!(months.len(), 2);
    for ((month, run), certificate) in months
        .iter()
        .zip(runs)
        .zip([&march_certificate, &april_certificate])
    {
        assert_eq!(text(month, "period"), text(run, "period"));
        assert_eq!(month.get("run_digest"), run.get("run_digest"));
        for field in [
            "certificate_digest",
            "approval_vid",
            "approver",
            "approved_at",
        ] {
            assert_eq!(month.get(field), certificate.get(field), "{field}");
        }
        assert_eq!(
            text(month, "uploader"),
            format!("{:032x}", fa_model::principal_vid("operator").0)
        );
    }
    assert_eq!(f.heads(), head, "a plan writes nothing");

    let approve = |principal: &str, target: &str| {
        f.ok(
            &f.group,
            &[
                "approve",
                "--proposal",
                target,
                "--as",
                principal,
                "--sign-key",
                &signing_key(&f.group, principal),
            ],
        )
    };
    // The one who stored both Workpapers cannot approve the range.
    let uploader = approve("operator", proposal);
    let head = f.heads();
    let (exit, output) = range(&[
        "--certify",
        "--approval",
        text(&uploader, "approval_vid"),
        "--certificate-out",
        "refused-range.cert",
    ]);
    assert!(matches!(exit, 3 | 7 | 8), "{output}");
    assert!(
        !output.contains(r#""event":"consolidation_run""#),
        "{output}"
    );
    assert!(!f.dir.join("refused-range.cert").exists());
    assert_eq!(f.heads(), head);

    let approved = approve("controller", proposal);
    let approval = text(&approved, "approval_vid");
    let head = f.heads();
    let (exit, output) = range(&[
        "--certify",
        "--approval",
        approval,
        "--certificate-out",
        "range.cert",
    ]);
    assert_eq!(exit, 0, "{output}");
    let certified = data(&output);
    let certificate = certified.get("range_certificate").unwrap();
    assert_eq!(text(certificate, "proposal_digest"), proposal);
    assert_eq!(text(certificate, "approval_vid"), approval);
    assert_eq!(
        text(certificate, "approver"),
        format!("{:032x}", fa_model::principal_vid("controller").0)
    );
    assert_eq!(certificate.get("approved_at"), approved.get("recorded_at"));
    assert_eq!(text(certificate, "certificate_digest").len(), 64);
    assert_eq!(certificate.get("verified"), Some(&Json::Bool(false)));
    assert_eq!(certificate.get("months"), planned.get("months"));
    let bytes = std::fs::read(f.dir.join("range.cert")).unwrap();
    assert_eq!(
        text(certificate, "bytes"),
        fa_journal::evidence::hex(&bytes)
    );
    // The range certificate embeds both month certificates.
    for file in ["march.cert", "april.cert"] {
        let month = std::fs::read(f.dir.join(file)).unwrap();
        assert!(
            bytes.windows(month.len()).any(|window| window == month),
            "{file} is in the range certificate"
        );
    }
    // The same approval gives the same bytes; a saved file is never replaced.
    let (exit, output) = range(&["--certify", "--approval", approval]);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output).get("range_certificate"), Some(certificate));
    let (exit, output) = range(&[
        "--certify",
        "--approval",
        approval,
        "--certificate-out",
        "range.cert",
    ]);
    assert_eq!(exit, 2, "{output}");
    assert_eq!(std::fs::read(f.dir.join("range.cert")).unwrap(), bytes);

    let (exit, output) = range(&["--certificate", "range.cert"]);
    assert_eq!(exit, 0, "{output}");
    let verified = data(&output);
    let verified = verified.get("range_certificate").unwrap();
    assert_eq!(verified.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(
        verified.get("certificate_digest"),
        certificate.get("certificate_digest")
    );
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for (file, malformed) in [
        ("tampered-range.cert", tampered),
        ("truncated-range.cert", bytes[..bytes.len() - 1].to_vec()),
    ] {
        std::fs::write(f.dir.join(file), malformed).unwrap();
        let (exit, output) = range(&["--certificate", file]);
        assert_eq!(exit, 8, "{output}");
        assert!(
            output.contains("group range certificate differs"),
            "{output}"
        );
        assert!(
            !output.contains(r#""event":"consolidation_run""#),
            "{output}"
        );
    }

    // A month's file must be the certificate of that month's run.
    let swapped = month_listing(&[("FY2026-P03", "april.cert"), ("FY2026-P04", "april.cert")]);
    let (exit, output) =
        range_certificate_command(&f, &april, &swapped, &["--certify", "--dry-run"]);
    assert_eq!(exit, 8, "{output}");
    assert!(
        output.contains(
            "the certificate of FY2026-P03 certifies another run than the one this range replays for it"
        ),
        "{output}"
    );
    let mut altered = std::fs::read(f.dir.join("march.cert")).unwrap();
    *altered.last_mut().unwrap() ^= 1;
    std::fs::write(f.dir.join("altered-march.cert"), altered).unwrap();
    let altered = month_listing(&[
        ("FY2026-P03", "altered-march.cert"),
        ("FY2026-P04", "april.cert"),
    ]);
    let (exit, output) =
        range_certificate_command(&f, &april, &altered, &["--certify", "--dry-run"]);
    assert_eq!(exit, 8, "{output}");
    assert!(
        output.contains(
            "the certificate file of FY2026-P03 differs from the certificate its approval gives"
        ),
        "{output}"
    );
    // Certifying and checking leave every book and its ledger alone.
    assert_eq!(f.heads(), head);
}

/// fa-txeu: a recipient checks a range's group certificate, and each month's,
/// with nothing but the certificate, the group book's complete prefix with its
/// records (`fa proof prefix --with-record`) and that prefix's signed
/// checkpoint (`fa proof signed-checkpoint`). Every approval is signed by the
/// key generation its approver registered in the group book, the range binds
/// its months in order, and each month binds the group run the host prints.
/// A prefix that ends before the range approval, a changed signature, another
/// book's key or prefix, the wrong kind of certificate, a wrong run pin and an
/// unsigned checkpoint are each refused.
#[test]
fn a_certified_member_book_range_replays_and_verifies_offline() {
    // The offline reader requires the recorded tags the policy writes.
    assert_eq!(
        fa_verify::group_certificate::HUMAN_PROFILE,
        fa_policy::Profile::Human.tag()
    );
    assert_eq!(
        fa_verify::group_certificate::APPROVE_OP,
        fa_policy::Op::Approve.tag()
    );

    let f = Fixture::new();
    let april = f.april();
    let history = std::slice::from_ref(&f.march);
    let issued = [
        f.certify_month("march", &f.march, &[]),
        f.certify_month("april", &april, history),
    ];
    // Each month's group run as the host prints it from the member books.
    let runs = [
        f.report("march-run.json", &f.march, &[]),
        f.report("april-run.json", &april, history),
    ];
    let listing = month_listing(&[("FY2026-P03", "march.cert"), ("FY2026-P04", "april.cert")]);
    let range = |extra: &[&str]| range_certificate_command(&f, &april, &listing, extra);
    let (exit, output) = range(&["--certify", "--dry-run"]);
    assert_eq!(exit, 0, "{output}");
    let plan = data(&output);
    let proposal = text(plan.get("range_certificate").unwrap(), "proposal_digest");

    // What a recipient is given from a book: its complete prefix, and that
    // prefix's checkpoint signed by the book's checkpoint key.
    let export = |book: &Path, name: &str| -> [String; 3] {
        let state = f.ok(book, &["checkpoint", "create", "--grant", "witness"]);
        let state = text(&state, "oid");
        let (prefix, checkpoint) = (format!("{name}.prefix"), format!("{name}.checkpoint"));
        f.ok(
            book,
            &[
                "proof",
                "prefix",
                "--with-record",
                "--state",
                state,
                "--out",
                &prefix,
            ],
        );
        let signed = f.ok(
            book,
            &[
                "proof",
                "signed-checkpoint",
                "--state",
                state,
                "--out",
                &checkpoint,
            ],
        );
        let key = text(&signed, "checkpoint_public_key").to_owned();
        [prefix, checkpoint, key]
    };
    // Exported after both months were approved, before the range is.
    let early = export(&f.group, "early");
    let approved = f.ok(
        &f.group,
        &[
            "approve",
            "--proposal",
            proposal,
            "--as",
            "controller",
            "--sign-key",
            &signing_key(&f.group, "controller"),
        ],
    );
    let (exit, output) = range(&[
        "--certify",
        "--approval",
        text(&approved, "approval_vid"),
        "--certificate-out",
        "range.cert",
    ]);
    assert_eq!(exit, 0, "{output}");
    let certified = data(&output);
    let certified = certified.get("range_certificate").unwrap();
    let (exit, output) = range(&["--certificate", "range.cert"]);
    assert_eq!(exit, 0, "{output}");
    // The range's figures as the host reports them for its certificate.
    let replayed = data(&output);
    let given = export(&f.group, "group");

    // `fa-verify <args> --prefix P --checkpoint C --key K --json`, reading
    // only the files it is named.
    let offline = |exported: &[String; 3], args: &[&str]| -> (i32, Json) {
        let [prefix, checkpoint, key] = exported;
        let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        for arg in [
            "--prefix",
            prefix.as_str(),
            "--checkpoint",
            checkpoint.as_str(),
            "--key",
            key.as_str(),
            "--json",
        ] {
            argv.push(arg.to_owned());
        }
        let result = fa_verify::cli::run(&argv, &|file| std::fs::read(f.dir.join(file)));
        let report = json::parse(result.stdout.trim())
            .unwrap_or_else(|e| panic!("{e:?}: {}{}", result.stdout, result.stderr));
        (result.exit, report)
    };
    let names = |report: &Json| -> Vec<String> {
        rows(report, "checks")
            .iter()
            .map(|check| text(check, "check").to_owned())
            .collect()
    };
    let check = |report: &Json, name: &str| -> Json {
        rows(report, "checks")
            .iter()
            .find(|check| text(check, "check") == name)
            .unwrap_or_else(|| panic!("no {name} check: {}", report.render()))
            .clone()
    };
    let principal = |name: &str| format!("{:032x}", fa_model::principal_vid(name).0);

    // The range and both months verify, as the host stated them.
    let (exit, report) = offline(
        &given,
        &[
            "group-range-certificate",
            "range.cert",
            "--expect",
            text(certified, "certificate_digest"),
        ],
    );
    assert_eq!(exit, 0, "{}", report.render());
    assert_eq!(text(&report, "verdict"), "verified");
    assert_eq!(
        names(&report),
        [
            "checkpoint",
            "group_range_certificate",
            "expected_certificate"
        ]
    );
    let verified = check(&report, "group_range_certificate");
    let detail = verified.get("detail").unwrap();
    for field in [
        "range",
        "proposal_digest",
        "security_policy_epoch",
        "approval_vid",
        "approver",
        "approved_at",
        "certificate_digest",
    ] {
        assert_eq!(detail.get(field), certified.get(field), "{field}");
    }
    assert_eq!(text(detail, "approver"), principal("controller"));
    assert_eq!(detail.get("key_generation"), Some(&Json::Int(0)));
    let months = rows(detail, "months");
    assert_eq!(months.len(), 2);
    for ((month, row), (certificate, run)) in months
        .iter()
        .zip(rows(certified, "months"))
        .zip(issued.iter().zip(&runs))
    {
        for field in [
            "period",
            "run_digest",
            "certificate_digest",
            "approval_vid",
            "approver",
            "approved_at",
            "uploader",
        ] {
            assert_eq!(month.get(field), row.get(field), "{field}");
        }
        for field in [
            "proposal_digest",
            "security_policy_epoch",
            "uploaded_at",
            "reviewer",
            "reviewed_at",
        ] {
            assert_eq!(month.get(field), certificate.get(field), "{field}");
        }
        assert_eq!(text(month, "workpaper"), text(certificate, "document"));
        assert_eq!(text(month, "run_digest"), text(run, "run_digest"));
        assert_eq!(text(month, "uploader"), principal("operator"));
        assert_eq!(text(month, "reviewer"), principal("reviewer"));
        assert_eq!(month.get("key_generation"), Some(&Json::Int(0)));
    }
    for (file, (certificate, run)) in ["march.cert", "april.cert"]
        .into_iter()
        .zip(issued.iter().zip(&runs))
    {
        let (exit, report) = offline(
            &given,
            &[
                "group-certificate",
                file,
                "--expect",
                text(certificate, "certificate_digest"),
                "--expect-run",
                text(run, "run_digest"),
            ],
        );
        assert_eq!(exit, 0, "{file}: {}", report.render());
        assert_eq!(
            names(&report),
            [
                "checkpoint",
                "group_certificate",
                "expected_run",
                "expected_certificate"
            ]
        );
        // Both months were approved before the early export, so it serves them.
        let (exit, report) = offline(&early, &["group-certificate", file]);
        assert_eq!(exit, 0, "{file}: {}", report.render());
    }

    // An exported run is tied to its month's certificate: with the group run
    // preimage, fa-verify recomputes the run digest the certificate binds,
    // which group-certificate --expect-run checked above.
    let multi_book = |file: &str, extra: &[&str]| -> (i32, Json) {
        let mut argv = vec![
            "multi-book".to_owned(),
            file.to_owned(),
            "--json".to_owned(),
        ];
        argv.extend(extra.iter().map(|arg| (*arg).to_owned()));
        let result = fa_verify::cli::run(&argv, &|file| std::fs::read(f.dir.join(file)));
        let report = json::parse(result.stdout.trim())
            .unwrap_or_else(|e| panic!("{e:?}: {}{}", result.stdout, result.stderr));
        (result.exit, report)
    };
    let months: [(&str, &Snapshot, &[Snapshot]); 2] =
        [("march", &f.march, &[]), ("april", &april, history)];
    let mut exports = Vec::new();
    for ((name, current, past), run) in months.into_iter().zip(&runs) {
        let input = f.file(
            &format!("{name}-tie.json"),
            &manifest(current, past).render(),
        );
        let at = current.group_at.to_string();
        let consolidate = |extra: &[&str]| {
            let mut args = vec![
                "consolidate",
                "--period",
                current.period,
                "--as-known-at",
                &at,
                "--input",
                &input,
            ];
            args.extend_from_slice(extra);
            f.run(&f.group, &args)
        };
        let (exit, output) = consolidate(&["--include-group"]);
        assert_eq!(exit, 2, "--include-group needs --output: {output}");
        let (exit, output) = consolidate(&["--output", &format!("{name}.bare")]);
        assert_eq!(exit, 0, "{output}");
        let (exit, output) = consolidate(&["--output", &format!("{name}.tie"), "--include-group"]);
        assert_eq!(exit, 0, "{output}");
        let exported = data(&output);
        assert_eq!(text(&exported, "run_digest"), text(run, "run_digest"));
        // The preimage wraps the bare run, which is unchanged.
        let bare = std::fs::read(f.dir.join(format!("{name}.bare"))).unwrap();
        let tie = std::fs::read(f.dir.join(format!("{name}.tie"))).unwrap();
        assert!(tie.starts_with(b"fa:translated-multi-book-group:v1"));
        assert!(tie.ends_with(&bare) && tie.len() > bare.len());
        exports.push(exported);
    }
    for (index, name) in ["march", "april"].into_iter().enumerate() {
        let (run, other) = (&runs[index], &runs[1 - index]);
        let file = format!("{name}.tie");
        let (exit, report) = multi_book(&file, &["--expect-group-run", text(run, "run_digest")]);
        assert_eq!(exit, 0, "{file}: {}", report.render());
        let detail = check(&report, "multi_book").get("detail").unwrap().clone();
        assert_eq!(text(&detail, "group_run_digest"), text(run, "run_digest"));
        assert_eq!(
            detail.get("group_run_digest_pinned"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            text(&detail, "run_digest"),
            text(&exports[index], "translation_run_digest")
        );
        let failed = |file: &str, pin: &str, predicate: &str| {
            let (exit, report) = multi_book(file, &["--expect-group-run", pin]);
            assert_eq!(exit, 8, "{file}: {}", report.render());
            let detail = check(&report, "multi_book").get("detail").unwrap().clone();
            assert_eq!(text(&detail, "predicate"), predicate, "{file}");
        };
        // The other month's certified run is not this file.
        failed(
            &file,
            text(other, "run_digest"),
            "multi_book_group_run_digest",
        );
        // A bare export carries no preimage, so it cannot be tied.
        failed(
            &format!("{name}.bare"),
            text(run, "run_digest"),
            "multi_book_group_run_required",
        );
        // One changed byte of the specification moves the digest: the host's
        // bytes are what was hashed. The tag is 33 bytes, then a u32 length.
        let mut changed = std::fs::read(f.dir.join(&file)).unwrap();
        changed[33 + 4] ^= 1;
        std::fs::write(f.dir.join(format!("{name}.changed")), &changed).unwrap();
        failed(
            &format!("{name}.changed"),
            text(run, "run_digest"),
            "multi_book_group_run_digest",
        );
    }

    // The range's figures, recomputed offline from its months' exported
    // runs, are the ones the host reports for the range it certified.
    let with_runs = |runs: &[&str]| -> (i32, Json) {
        let mut args = vec!["group-range-certificate", "range.cert"];
        for run in runs {
            args.extend(["--month-run", *run]);
        }
        offline(&given, &args)
    };
    let (exit, report) = with_runs(&["march.tie", "april.tie"]);
    assert_eq!(exit, 0, "{}", report.render());
    assert_eq!(
        names(&report),
        [
            "checkpoint",
            "group_range_certificate",
            "group_range_figures"
        ]
    );
    let figures = check(&report, "group_range_figures")
        .get("detail")
        .unwrap()
        .clone();
    let mantissa = |leg: &Json, field: &str| text(leg, field).parse::<i128>().unwrap();
    let income: Vec<(String, i128)> = rows(&figures, "income")
        .iter()
        .map(|line| (text(line, "code").to_owned(), mantissa(line, "amount")))
        .collect();
    assert_eq!(income, income_lines(&replayed));
    assert_eq!(net_income(&replayed), 152_640);
    // The minority's share among them is the sum of the months' rounded
    // shares, as the host sums it.
    assert_eq!(nci_income(&replayed), 38_160);
    type Eliminations = Vec<(String, String, Vec<(String, i128, i128)>)>;
    let eliminations = |report: &Json, amount: &dyn Fn(&Json, &str) -> i128| -> Eliminations {
        rows(report, "income_eliminations")
            .iter()
            .map(|entry| {
                let legs = rows(entry, "legs")
                    .iter()
                    .map(|leg| {
                        (
                            text(leg, "account").to_owned(),
                            amount(leg, "debits"),
                            amount(leg, "credits"),
                        )
                    })
                    .collect();
                (
                    text(entry, "code").to_owned(),
                    text(entry, "description").to_owned(),
                    legs,
                )
            })
            .collect()
    };
    let host = eliminations(&replayed, &|leg, field| cents(text(leg, field)));
    assert!(!host.is_empty());
    assert_eq!(eliminations(&figures, &mantissa), host);
    // The range's equity is April's, and each translated member April
    // carried from March opened with what it closed March with.
    let [equity] = rows(&replayed, "equity") else {
        panic!("one equity reconciliation: {}", replayed.render())
    };
    for field in [
        "consolidated_total_equity",
        "non_controlling_interest_equity",
    ] {
        assert_eq!(
            mantissa(&figures, field),
            cents(text(equity, field)),
            "{field}"
        );
    }
    assert_eq!(figures.get("members_carried"), Some(&Json::Int(1)));
    assert_eq!(figures.get("members_entered"), Some(&Json::Int(0)));

    // A refused range figure exits 8 and names what failed.
    let figures_refused = |runs: &[&str], predicate: &str| {
        let (exit, report) = with_runs(runs);
        assert_eq!(exit, 8, "{runs:?}: {}", report.render());
        let failed = check(&report, "group_range_figures");
        assert_eq!(text(&failed, "result"), "fail", "{runs:?}");
        assert_eq!(
            text(failed.get("detail").unwrap(), "predicate"),
            predicate,
            "{runs:?}: {}",
            report.render()
        );
    };
    // A month missing, the months out of order, a bare export and a file
    // that does not verify.
    figures_refused(&["march.tie"], "group_range_month_runs");
    figures_refused(&["april.tie", "march.tie"], "group_range_month_run");
    figures_refused(
        &["march.tie", "april.bare"],
        "group_range_month_run_required",
    );
    figures_refused(&["march.tie", "april.changed"], "group_range_month_run");
    let mut cut = std::fs::read(f.dir.join("april.tie")).unwrap();
    cut.pop();
    std::fs::write(f.dir.join("april.cut"), &cut).unwrap();
    figures_refused(&["march.tie", "april.cut"], "multi_book_decode");

    // Each refusal exits 8 and fails the named check.
    let refused = |exported: &[String; 3], args: &[&str], name: &str| -> (Json, Json) {
        let (exit, report) = offline(exported, args);
        assert_eq!(exit, 8, "{args:?}: {}", report.render());
        assert_eq!(text(&report, "verdict"), "failed");
        let failed = check(&report, name);
        assert_eq!(
            text(&failed, "result"),
            "fail",
            "{args:?}: {}",
            report.render()
        );
        (report, failed)
    };
    let predicate = |failed: &Json| text(failed.get("detail").unwrap(), "predicate").to_owned();
    let reason = |failed: &Json| text(failed, "reason").to_owned();

    // The early prefix ends before the range approval, so it cannot show it.
    let (_, failed) = refused(
        &early,
        &["group-range-certificate", "range.cert"],
        "group_range_certificate",
    );
    assert_eq!(predicate(&failed), "group_certificate_prefix");
    assert!(
        reason(&failed).contains("export the prefix and checkpoint after it"),
        "{}",
        failed.render()
    );

    // One changed byte of the range approval's Ed25519 signature: the record
    // ends with it, after the tag, approval, sequence and proposal.
    let bytes = std::fs::read(f.dir.join("range.cert")).unwrap();
    let length = |at: usize| {
        usize::try_from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())).unwrap()
    };
    let proposal_at = b"fa:group-range-certificate:v1".len() + 16 + 8;
    let record_at = proposal_at + 4 + length(proposal_at) + 32;
    let record_end = record_at + 4 + length(record_at);
    let mut forged = bytes.clone();
    forged[record_end - 1] ^= 1;
    std::fs::write(f.dir.join("forged-range.cert"), forged).unwrap();
    let (_, failed) = refused(
        &given,
        &["group-range-certificate", "forged-range.cert"],
        "group_range_certificate",
    );
    assert_eq!(predicate(&failed), "group_certificate_signature");

    // The group's checkpoint under the parent book's key is not trusted, and
    // nothing is judged under it; the parent's own prefix is another book's.
    let parent = export(&f.parent, "parent");
    let foreign_key = [given[0].clone(), given[1].clone(), parent[2].clone()];
    let (report, _) = refused(
        &foreign_key,
        &["group-range-certificate", "range.cert"],
        "checkpoint",
    );
    assert_eq!(names(&report), ["checkpoint"]);
    let (_, failed) = refused(
        &parent,
        &["group-range-certificate", "range.cert"],
        "group_range_certificate",
    );
    assert_eq!(predicate(&failed), "group_certificate_prefix");
    assert!(
        reason(&failed).contains("export both from the group book"),
        "{}",
        failed.render()
    );

    // A month is not a range, and a range is not a month.
    for (command, file, name) in [
        (
            "group-range-certificate",
            "march.cert",
            "group_range_certificate",
        ),
        ("group-certificate", "range.cert", "group_certificate"),
    ] {
        let (_, failed) = refused(&given, &[command, file], name);
        assert_eq!(predicate(&failed), "group_certificate_decode");
    }

    // March's certificate is not April's run.
    let (report, failed) = refused(
        &given,
        &[
            "group-certificate",
            "march.cert",
            "--expect-run",
            text(&runs[1], "run_digest"),
        ],
        "expected_run",
    );
    assert_eq!(text(&check(&report, "group_certificate"), "result"), "pass");
    assert!(
        reason(&failed).contains("the group run digest you supplied"),
        "{}",
        failed.render()
    );

    // The approver's key chain is read under a signed checkpoint only.
    let argv = [
        "group-certificate",
        "march.cert",
        "--prefix",
        given[0].as_str(),
        "--checkpoint",
        given[1].as_str(),
        "--unsigned-checkpoint",
        "--json",
    ]
    .map(str::to_owned);
    let unsigned = fa_verify::cli::run(&argv, &|file| std::fs::read(f.dir.join(file)));
    assert_eq!(unsigned.exit, 2, "{}", unsigned.stdout);
    assert!(
        unsigned.stdout.contains("needs a signed checkpoint"),
        "{}",
        unsigned.stdout
    );
}

/// fa-bfrg: what a range certificate needs is named before any month is
/// read: each month's certificate, a range of two or more months, and the
/// listing with --for and a certificate operation.
#[test]
fn a_member_book_range_without_a_month_certificate_names_the_month() {
    let f = Fixture::new();
    let april = f.april();
    let before = f.heads();
    let refused = |listing: &Json, extra: &[&str]| {
        let (exit, output) = range_certificate_command(&f, &april, listing, extra);
        assert_eq!(exit, 2, "{output}");
        output
    };
    let plan = ["--certify", "--dry-run"];
    let output = refused(&month_listing(&[("FY2026-P04", "april.cert")]), &plan);
    assert!(
        output.contains(
            "FY2026-P03..FY2026-P04 needs the certificate of FY2026-P03, and --month-certificates names none for FY2026-P03"
        ),
        "{output}"
    );
    assert!(
        output.contains("fa consolidate --period FY2026-P03 --input locations.json --review <file> --digest <review_digest> --certify --approval <vid> --certificate-out <file>"),
        "{output}"
    );
    let output = refused(
        &month_listing(&[
            ("FY2026-P03", "march.cert"),
            ("FY2026-P04", "april.cert"),
            ("FY2026-P05", "may.cert"),
        ]),
        &plan,
    );
    assert!(
        output.contains(
            "--month-certificates names FY2026-P05, which is not a month of FY2026-P03..FY2026-P04"
        ),
        "{output}"
    );
    let output = refused(
        &month_listing(&[("FY2026-P04", "april.cert"), ("FY2026-P04", "april.cert")]),
        &plan,
    );
    assert!(
        output.contains("--month-certificates names FY2026-P04 twice"),
        "{output}"
    );
    // The listing goes with a certificate operation, and the operation with
    // the listing.
    let listing = month_listing(&[("FY2026-P03", "march.cert"), ("FY2026-P04", "april.cert")]);
    let output = refused(&listing, &[]);
    assert!(
        output.contains("--month-certificates goes with a range certificate operation"),
        "{output}"
    );
    let input = f.file(
        "certify-range.json",
        &manifest(&april, std::slice::from_ref(&f.march)).render(),
    );
    let listing_file = f.file("listed.json", &listing.render());
    for (args, message) in [
        (
            vec!["--for", "FY2026-P03..FY2026-P04", "--certify", "--dry-run"],
            "--certify with --for certifies the range from the certificates of its months, and --month-certificates names none",
        ),
        (
            vec![
                "--period",
                "FY2026-P04",
                "--month-certificates",
                &listing_file,
            ],
            "--month-certificates lists the certificates of a range's months and goes with --for",
        ),
        (
            vec![
                "--for",
                "FY2026-P04",
                "--month-certificates",
                &listing_file,
                "--certify",
                "--dry-run",
            ],
            "a range certificate binds two or more months, and FY2026-P04 is one",
        ),
        (
            vec![
                "--for",
                "FY2026-P04",
                "--compare",
                "FY2026-P03",
                "--month-certificates",
                &listing_file,
                "--certify",
                "--dry-run",
            ],
            "a range certificate covers one range, and --compare adds a column",
        ),
    ] {
        let mut command = vec!["consolidate", "--input", &input];
        command.extend(args.iter().copied());
        let (exit, output) = f.run(&f.group, &command);
        assert_eq!(exit, 2, "{args:?}: {output}");
        assert!(output.contains(message), "{args:?}: {output}");
    }
    // One book takes no group certificate: the listing is refused there,
    // never ignored.
    let (exit, output) = f.run(
        &f.group,
        &[
            "consolidate",
            "--period",
            "FY2026-P04",
            "--month-certificates",
            &listing_file,
        ],
    );
    assert_eq!(exit, 2, "{output}");
    assert!(
        output.contains(
            "--month-certificates certifies a range of member-book months and needs native member books"
        ),
        "{output}"
    );
    // The fix is the range form, not the one-month review.
    assert!(
        output.contains(
            "fa consolidate --for <first>..<last> --input members.json --month-certificates months.json"
        ),
        "{output}"
    );
    assert_eq!(f.heads(), before, "refusals write nothing");
}
