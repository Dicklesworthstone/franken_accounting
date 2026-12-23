//! Current-rate consolidation from persisted foreign member books and replayed
//! native history. All expected amounts are independent, exact USD/CAD fixtures.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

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
        for (book, name, chart) in charts {
            let path = f.file(name, chart);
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
        let input = self.file(&format!("{name}.json"), &format!(
            r#"{{"base_unit":"USD","quote_unit":"CAD","rate_num":"{numerator}","rate_den":"{denominator}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1777593600000000000,"purpose":"{purpose}","source":"retained fixture {name}"}}"#,
        ));
        text(
            &self.ok(
                &self.subsidiary,
                &["fx", "rate", "add", "--from-json", &input],
            ),
            "oid",
        )
        .into()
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
        let count = rows(translation(original), "lines").len();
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
