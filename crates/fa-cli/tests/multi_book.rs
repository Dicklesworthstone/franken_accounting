//! Native member books through the real persisted CLI and its authority boundary.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Books, Files, Stdin, run_for_daemon, run_with_authority};
use fa_cli::json::{self, Json};
use fa_cli::lease::Lease;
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
            "fa-multi-book-cli-{}-{}",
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
    value.get(key).and_then(Json::as_str).unwrap()
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).unwrap()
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

fn member(value: &mut Json, index: usize) -> &mut Json {
    let Json::Obj(fields) = value else {
        panic!("input object")
    };
    let Json::Arr(members) = &mut fields
        .iter_mut()
        .find(|(key, _)| key == "members")
        .unwrap()
        .1
    else {
        panic!("members array");
    };
    &mut members[index]
}

/// The `(command, why)` pairs an answer names in `next_actions`.
fn next_actions(output: &str) -> Vec<(String, String)> {
    let event = json::parse(output.lines().last().expect("robot event")).unwrap();
    rows(&event, "next_actions")
        .iter()
        .map(|action| {
            (
                text(action, "command").to_string(),
                text(action, "why").to_string(),
            )
        })
        .collect()
}

/// The words a POSIX shell makes of `command`: single quotes keep spaces,
/// and `'\''` puts a quote inside them.
fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quoted = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                quoted = !quoted;
                started = true;
            }
            '\\' if !quoted => {
                word.extend(chars.next());
                started = true;
            }
            ' ' if !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    assert!(!quoted, "unterminated quote in {command}");
    if started {
        words.push(word);
    }
    words
}

struct Fixture {
    dir: PathBuf,
    group: PathBuf,
    parent: PathBuf,
    subsidiary: PathBuf,
    sibling: PathBuf,
    has_sibling: bool,
    parent_evidence: String,
    subsidiary_evidence: String,
    group_at: u64,
    parent_at: u64,
    subsidiary_at: u64,
    sibling_at: u64,
}

impl Fixture {
    fn new() -> Self {
        Self::create(false)
    }

    fn with_sibling() -> Self {
        Self::create(true)
    }

    fn create(has_sibling: bool) -> Self {
        let dir = temporary();
        let mut f = Self {
            group: dir.join("group"),
            parent: dir.join("parent"),
            subsidiary: dir.join("subsidiary"),
            sibling: dir.join("sibling"),
            has_sibling,
            dir,
            parent_evidence: String::new(),
            subsidiary_evidence: String::new(),
            group_at: 0,
            parent_at: 0,
            subsidiary_at: 0,
            sibling_at: 0,
        };
        let mut group_args = vec![
            "book",
            "create",
            "--name",
            "Group",
            "--entity",
            "P:Parent",
            "--entity",
            "S:Subsidiary",
        ];
        if has_sibling {
            group_args.extend(["--entity", "T:Second subsidiary"]);
        }
        f.ok(&f.group, &group_args);
        f.ok(
            &f.parent,
            &[
                "book",
                "create",
                "--name",
                "Parent source",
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
                "Subsidiary source",
                "--entity",
                "LOCAL-S:Local subsidiary",
            ],
        );
        let charts = [
            (
                &f.group,
                "group-chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
            ),
            (
                &f.parent,
                "parent-chart.json",
                r#"{"accounts":[{"code":"P100","name":"Parent cash","type":"Asset","unit":"USD"},{"code":"P150","name":"Parent investment","type":"Asset","unit":"USD"},{"code":"P300","name":"Parent capital","type":"Equity","unit":"USD"}]}"#,
            ),
            (
                &f.subsidiary,
                "subsidiary-chart.json",
                r#"{"accounts":[{"code":"S100","name":"Subsidiary cash","type":"Asset","unit":"USD"},{"code":"S300","name":"Subsidiary capital","type":"Equity","unit":"USD"},{"code":"S400","name":"Subsidiary revenue","type":"Revenue","unit":"USD"},{"code":"S500","name":"Subsidiary expense","type":"Expense","unit":"USD"}]}"#,
            ),
        ];
        for (book, name, chart) in charts {
            let mut chart = json::parse(chart).unwrap();
            if has_sibling && (book == &f.group || book == &f.parent) {
                let additional = if book == &f.group {
                    r#"{"code":"1600","name":"Second investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]}"#
                } else {
                    r#"{"code":"P160","name":"Second parent investment","type":"Asset","unit":"USD"}"#
                };
                let mut accounts = rows(&chart, "accounts").to_vec();
                accounts.push(json::parse(additional).unwrap());
                set(&mut chart, "accounts", Json::Arr(accounts));
            }
            let path = f.file(name, &chart.render());
            f.ok(book, &["chart", "import", &path]);
            f.ok(book, &["period", "create", "--fiscal-year", "2026"]);
            f.ok(book, &["period", "open", "FY2026-P03"]);
        }
        f.parent_evidence = f.evidence(&f.parent, "parent-evidence.txt");
        f.subsidiary_evidence = f.evidence(&f.subsidiary, "subsidiary-evidence.txt");
        f.post(
            &f.parent,
            "LOCAL-P",
            &f.parent_evidence,
            "parent-capital",
            &[("debit", "P100", "1000.00"), ("credit", "P300", "1000.00")],
        );
        f.post(
            &f.parent,
            "LOCAL-P",
            &f.parent_evidence,
            "parent-investment",
            &[("debit", "P150", "400.00"), ("credit", "P100", "400.00")],
        );
        f.post(
            &f.subsidiary,
            "LOCAL-S",
            &f.subsidiary_evidence,
            "subsidiary-capital",
            &[("debit", "S100", "500.00"), ("credit", "S300", "500.00")],
        );
        f.post(
            &f.subsidiary,
            "LOCAL-S",
            &f.subsidiary_evidence,
            "subsidiary-trade",
            &[
                ("debit", "S100", "60.00"),
                ("debit", "S500", "40.00"),
                ("credit", "S400", "100.00"),
            ],
        );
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
                "2026-01-01",
                "--pct",
                "8000/10000",
            ],
        );
        if has_sibling {
            f.ok(
                &f.sibling,
                &[
                    "book",
                    "create",
                    "--name",
                    "Second subsidiary source",
                    "--entity",
                    "LOCAL-T:Second local subsidiary",
                ],
            );
            let chart = f.file(
                "sibling-chart.json",
                r#"{"accounts":[{"code":"T100","name":"Second cash","type":"Asset","unit":"USD"},{"code":"T300","name":"Second capital","type":"Equity","unit":"USD"},{"code":"T400","name":"Second revenue","type":"Revenue","unit":"USD"},{"code":"T500","name":"Second expense","type":"Expense","unit":"USD"}]}"#,
            );
            f.ok(&f.sibling, &["chart", "import", &chart]);
            f.ok(&f.sibling, &["period", "create", "--fiscal-year", "2026"]);
            f.ok(&f.sibling, &["period", "open", "FY2026-P03"]);
            let evidence = f.evidence(&f.sibling, "sibling-evidence.txt");
            f.post(
                &f.sibling,
                "LOCAL-T",
                &evidence,
                "sibling-capital",
                &[("debit", "T100", "200.00"), ("credit", "T300", "200.00")],
            );
            f.post(
                &f.sibling,
                "LOCAL-T",
                &evidence,
                "sibling-trade",
                &[
                    ("debit", "T100", "20.00"),
                    ("debit", "T500", "10.00"),
                    ("credit", "T400", "30.00"),
                ],
            );
            f.post(
                &f.parent,
                "LOCAL-P",
                &f.parent_evidence,
                "parent-second-investment",
                &[("debit", "P160", "150.00"), ("credit", "P100", "150.00")],
            );
            f.ok(
                &f.group,
                &[
                    "party",
                    "relate",
                    "P",
                    "T",
                    "--kind",
                    "owns",
                    "--basis",
                    "equity_voting",
                    "--valid-from",
                    "2026-01-01",
                    "--pct",
                    "7500/10000",
                ],
            );
            f.sibling_at = f.head(&f.sibling);
        }
        f.group_at = f.head(&f.group);
        f.parent_at = f.head(&f.parent);
        f.subsidiary_at = f.head(&f.subsidiary);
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
        for line in stdout.lines() {
            registry()
                .unwrap()
                .check_line(line)
                .unwrap_or_else(|error| {
                    panic!("{args:?}: {error}\n{stdout}");
                });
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
            panic!("book coordinate");
        };
        u64::try_from(*at).unwrap()
    }

    fn evidence(&self, book: &Path, name: &str) -> String {
        let path = self.file(name, "Native member source accounting evidence.");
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
        .to_string()
    }

    fn post(
        &self,
        book: &Path,
        entity: &str,
        evidence: &str,
        key: &str,
        legs: &[(&str, &str, &str)],
    ) {
        let legs = legs.iter().map(|(side, account, amount)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#)
        }).collect::<Vec<_>>().join(",");
        let input = self.file(&format!("{key}.json"), &format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{legs}]}}"#,
        ));
        self.ok(book, &["post", "--intent", &input]);
    }

    fn group_adjustment(
        &self,
        key: &str,
        entity: &str,
        legs: &[(&str, &str, &str)],
        reviewer: Option<&str>,
    ) -> Json {
        let evidence = self.evidence(&self.group, &format!("{key}-evidence.txt"));
        let legs = legs
            .iter()
            .map(|(side, account, amount)| {
                format!(
                    r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{entity}"}}"#,
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let input = self.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"class":"Adjusting","idempotency_key":"{key}","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{legs}]}}"#,
            ),
        );
        let review_path = self.dir.join(format!("{key}.review"));
        let review_path = review_path.to_str().unwrap();
        let review = self.ok(
            &self.group,
            &["post", "--intent", &input, "--review-out", review_path],
        );
        let approval = reviewer.map(|reviewer| {
            let approved = self.ok(
                &self.group,
                &[
                    "approve",
                    "--proposal",
                    text(&review, "proposal_digest"),
                    "--as",
                    reviewer,
                    "--sign-key",
                    &signing_key(&self.group, reviewer),
                ],
            );
            text(&approved, "approval_vid").to_string()
        });
        let mut args = vec![
            "post",
            "--review",
            review_path,
            "--digest",
            text(&review, "review_digest"),
        ];
        if let Some(approval) = &approval {
            args.extend(["--approval", approval]);
        }
        self.ok(&self.group, &args)
    }

    fn manifest(&self) -> Json {
        let mut manifest = json::parse(&format!(
            r#"{{"members":[{{"entity":"P","book":"parent","period":"FY2026-P03","known_at":{},"mapping_version":1,"accounts":{{"P100":"1000","P150":"1500","P300":"3000"}}}},{{"entity":"S","book":"subsidiary","period":"FY2026-P03","known_at":{},"mapping_version":7,"accounts":{{"S100":"1000","S300":"3000","S400":"4000","S500":"5000"}}}}]}}"#,
            self.parent_at, self.subsidiary_at,
        )).unwrap();
        if self.has_sibling {
            let mut mapping = member(&mut manifest, 0).get("accounts").unwrap().clone();
            set(&mut mapping, "P160", Json::Str("1600".into()));
            set(member(&mut manifest, 0), "accounts", mapping);
            let mut members = rows(&manifest, "members").to_vec();
            members.push(json::parse(&format!(
                r#"{{"entity":"T","book":"sibling","period":"FY2026-P03","known_at":{},"mapping_version":3,"accounts":{{"T100":"1000","T300":"3000","T400":"4000","T500":"5000"}}}}"#,
                self.sibling_at,
            )).unwrap());
            set(&mut manifest, "members", Json::Arr(members));
        }
        manifest
    }

    fn consolidate(&self, name: &str, manifest: &Json) -> (i32, String) {
        let path = self.file(name, &manifest.render());
        self.run(
            &self.group,
            &[
                "consolidate",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                &self.group_at.to_string(),
                "--input",
                &path,
            ],
        )
    }

    fn review_command(&self, input: &str, options: &[&str]) -> (i32, String) {
        let mut args = vec!["consolidate", "--period", "FY2026-P03", "--input", input];
        args.extend_from_slice(options);
        self.run(&self.group, &args)
    }

    fn export_review(&self, manifest: &Json, output: &str) -> Json {
        let input = self.file("review-members.json", &manifest.render());
        let (exit, result) = self.review_command(&input, &["--review-out", output]);
        assert_eq!(exit, 0, "{result}");
        let report = data(&result);
        assert_eq!(report.get("review_verified"), Some(&Json::Bool(false)));
        let digest = text(&report, "review_digest");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        report
    }

    fn locations(&self, report: &Json) -> Json {
        Json::Obj(
            rows(report, "member_sources")
                .iter()
                .map(|source| {
                    let directory = match text(source, "entity") {
                        "P" => &self.parent,
                        "S" => &self.subsidiary,
                        "T" => &self.sibling,
                        other => panic!("unexpected member {other}"),
                    };
                    (
                        text(source, "book_id").to_string(),
                        Json::Str(directory.to_str().unwrap().to_string()),
                    )
                })
                .collect(),
        )
    }
}

fn assert_group(report: &Json, assets: &str, nci: &str, income: &str) {
    assert_group_size(report, 2, assets, nci, income);
}

fn assert_group_size(report: &Json, member_count: usize, assets: &str, nci: &str, income: &str) {
    assert_eq!(report.get("multi_book"), Some(&Json::Bool(true)));
    assert_eq!(report.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(report, "base_unit"), "USD");
    assert_eq!(rows(report, "members").len(), member_count);
    assert_eq!(rows(report, "member_sources").len(), member_count);
    assert_eq!(text(report, "input_digest").len(), 64);
    assert_eq!(text(report, "run_digest").len(), 64);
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
            "multi-book-functional-consolidated"
        );
        let line = rows(statement, "lines")
            .iter()
            .find(|line| text(line, "code") == code)
            .unwrap();
        assert_eq!(rows(line, "amounts"), [Json::Str(amount.to_string())]);
    }
}

#[test]
fn native_review_reopens_the_original_member_and_group_prefixes_without_paths() {
    let f = Fixture::with_sibling();
    let mut input = f.manifest();
    let ownership = json::parse(
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
    ).unwrap();
    set(&mut input, "ownership", ownership);
    let report = f.export_review(&input, "group.review");
    assert_group_size(&report, 3, "1230.00 USD", "167.00 USD", "63.00 USD");
    let digest = text(&report, "review_digest");
    let saved = std::fs::read_to_string(f.dir.join("group.review")).unwrap();
    assert!(matches!(json::parse(&saved).unwrap(), Json::Obj(_)));
    assert!(!saved.contains(f.dir.to_str().unwrap()));
    for directory in ["parent", "subsidiary", "sibling"] {
        assert!(!saved.contains(&format!(r#":"{directory}""#)), "{saved}");
    }
    for source in rows(&report, "member_sources") {
        assert!(saved.contains(text(source, "book_id")), "{saved}");
    }

    // Directory spellings, array order and object key order are delivery
    // details. They cannot alter the reviewed accounting question.
    let mut reordered = input.clone();
    let mut bindings = rows(&reordered, "ownership").to_vec();
    bindings.reverse();
    set(&mut reordered, "ownership", Json::Arr(bindings));
    let mut members = rows(&reordered, "members").to_vec();
    for entry in &mut members {
        let absolute = f.dir.join(text(entry, "book"));
        set(entry, "book", Json::Str(absolute.to_str().unwrap().into()));
    }
    members.reverse();
    set(&mut reordered, "members", Json::Arr(members));
    // Json::render sorts object keys. Deliberately change the wire order
    // after rendering so the parser actually sees a different chart order.
    let canonical = reordered.render();
    let reordered = canonical.replacen(
        r#""P100":"1000","P150":"1500""#,
        r#""P150":"1500","P100":"1000""#,
        1,
    );
    assert_ne!(reordered, canonical);
    let path = f.file("reordered.json", &reordered);
    let (exit, result) = f.review_command(&path, &["--review-out", "reordered.review"]);
    assert_eq!(exit, 0, "{result}");
    let duplicate = data(&result);
    assert_eq!(duplicate, report);
    assert_eq!(
        std::fs::read_to_string(f.dir.join("reordered.review")).unwrap(),
        saved,
        "a canonical review cannot depend on member directory paths or input order"
    );
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    assert_eq!(f.head(&f.sibling), f.sibling_at);

    // Neither a later member sale nor a later independently approved
    // reporting-book adjustment may silently replace a reviewed prefix.
    f.post(
        &f.subsidiary,
        "LOCAL-S",
        &f.subsidiary_evidence,
        "unreviewed-later-sale",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    f.group_adjustment(
        "later-group-expense",
        "S",
        &[("debit", "5000", "50.00"), ("credit", "1000", "50.00")],
        Some("independent-controller"),
    );
    let later_group = f.head(&f.group);
    let later_member = f.head(&f.subsidiary);
    assert!(later_group > f.group_at && later_member > f.subsidiary_at);
    let locations = f.file("locations.json", &f.locations(&report).render());
    let (exit, result) = f.review_command(
        &locations,
        &["--review", "group.review", "--digest", digest],
    );
    assert_eq!(exit, 0, "{result}");
    let replayed = data(&result);
    assert_group_size(&replayed, 3, "1230.00 USD", "167.00 USD", "63.00 USD");
    let mut expected = report.clone();
    set(&mut expected, "review_verified", Json::Bool(true));
    assert_eq!(replayed, expected, "all disclosed commitments must replay");
    assert_eq!(f.head(&f.group), later_group);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), later_member);
    assert_eq!(f.head(&f.sibling), f.sibling_at);
}

#[test]
fn native_review_requires_the_pinned_digest_and_exact_location_inventory() {
    let f = Fixture::new();
    let mut manifest = f.manifest();
    let report = f.export_review(&manifest, "original.review");
    let digest = text(&report, "review_digest");
    let saved = std::fs::read_to_string(f.dir.join("original.review")).unwrap();
    let locations = f.locations(&report);
    let location_file = f.file("locations.json", &locations.render());

    // A new mapping version can leave every displayed amount unchanged.
    // It is nevertheless a distinct review and cannot reuse the old digest.
    set(member(&mut manifest, 1), "mapping_version", Json::Int(8));
    let revised = f.export_review(&manifest, "revised.review");
    assert_group(&revised, "1160.00 USD", "112.00 USD", "48.00 USD");
    assert_ne!(revised.get("input_digest"), report.get("input_digest"));
    assert_ne!(revised.get("review_digest"), report.get("review_digest"));
    let input = f.file("new-mapping.json", &manifest.render());
    let (exit, result) = f.review_command(&input, &["--review-out", "original.review"]);
    assert_eq!(exit, 2, "{result}");
    assert_eq!(
        std::fs::read_to_string(f.dir.join("original.review")).unwrap(),
        saved,
        "export must never replace a previous review"
    );

    let tampered = saved.replacen("FY2026-P03", "FY2026-P02", 1);
    assert_ne!(tampered, saved);
    f.file("tampered.review", &tampered);
    let lease_name = registry().unwrap().daemon.lease.clone();
    let parent_note = std::fs::read(f.parent.join(&lease_name)).unwrap();
    let sub_note = std::fs::read(f.subsidiary.join(&lease_name)).unwrap();
    for (review, expected) in [
        ("original.review", text(&revised, "review_digest")),
        ("revised.review", digest),
        ("tampered.review", digest),
    ] {
        let (exit, result) =
            f.review_command(&location_file, &["--review", review, "--digest", expected]);
        assert_eq!(exit, 8, "{review}: {result}");
        assert_eq!(
            std::fs::read(f.parent.join(&lease_name)).unwrap(),
            parent_note
        );
        assert_eq!(
            std::fs::read(f.subsidiary.join(&lease_name)).unwrap(),
            sub_note
        );
    }
    // An adversary can recompute a checksum. Even with that replacement
    // digest the saved report must agree with freshly folded source books.
    let forged = saved.replacen(text(&report, "run_digest"), &"aa".repeat(32), 1);
    assert_ne!(forged, saved);
    let forged_digest: String =
        fa_model::domain_digest(b"fa:native-consolidation-review:v1", &[forged.as_bytes()])
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
    f.file("forged.review", &forged);
    let (exit, result) = f.review_command(
        &location_file,
        &["--review", "forged.review", "--digest", &forged_digest],
    );
    assert_eq!(exit, 8, "{result}");
    assert!(result.contains("recomputation"), "{result}");

    for options in [
        vec!["--review", "original.review"],
        vec!["--digest", digest],
        vec![
            "--review",
            "original.review",
            "--digest",
            digest,
            "--as-known-at",
            "1",
        ],
        vec![
            "--review",
            "original.review",
            "--digest",
            digest,
            "--known-at",
            "1",
        ],
        vec![
            "--review",
            "original.review",
            "--digest",
            digest,
            "--review-out",
            "second.review",
        ],
    ] {
        let (exit, result) = f.review_command(&location_file, &options);
        assert_eq!(exit, 2, "{options:?}: {result}");
    }
    assert!(!f.dir.join("second.review").exists());

    let Json::Obj(entries) = locations else {
        panic!("member book locations")
    };
    let mut extra = entries.clone();
    extra.push(("ff".repeat(16), Json::Str("unreviewed-book".into())));
    let mut bad_type = entries.clone();
    bad_type[0].1 = Json::Int(1);
    let mut bad_id = entries.clone();
    bad_id[0].0 = "A1".repeat(16);
    for invalid in [
        Json::Arr(Vec::new()),
        Json::Obj(vec![entries[0].clone()]),
        Json::Obj(extra),
        Json::Obj(bad_type),
        Json::Obj(bad_id),
        manifest,
    ] {
        let path = f.file("bad-locations.json", &invalid.render());
        let (exit, result) =
            f.review_command(&path, &["--review", "original.review", "--digest", digest]);
        assert_eq!(exit, 2, "{}: {result}", invalid.render());
    }
    let mut substituted = entries;
    let parent = substituted[0].1.clone();
    substituted[0].1 = substituted[1].1.clone();
    substituted[1].1 = parent;
    let path = f.file("swapped-locations.json", &Json::Obj(substituted).render());
    let (exit, result) =
        f.review_command(&path, &["--review", "original.review", "--digest", digest]);
    assert_ne!(exit, 0, "member book substitution was accepted: {result}");
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
}

#[test]
fn native_multi_book_cli_resolves_a_common_instant_on_each_members_own_clock() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;

    fn tick(directory: &Path, instant: u64) -> u64 {
        let keys = fa::BookKeys::load(&directory.join("book.keys")).unwrap();
        let mut book =
            fa::Book::open_dir(directory, keys, fa::Entropy::deterministic(170)).unwrap();
        let runtime = RuntimeBuilder::new().build().unwrap();
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let capability =
            fa::Capability::embedded(fa_model::principal_vid("time-witness"), &["witness"])
                .unwrap();
        runtime
            .block_on(book.record_tick(&cx, instant, true, &capability))
            .unwrap()
            .unwrap()
            .recorded_at
            .0
    }

    let f = Fixture::new();
    let mut input = f.manifest();
    for index in 0..2 {
        let Json::Obj(fields) = member(&mut input, index) else {
            panic!("member")
        };
        fields.retain(|(name, _)| name != "known_at");
    }
    let path = f.file("common-cutoff.json", &input.render());
    let instant = "2026-03-31T00:00:00.000000000Z";
    let ns = fa_time::UtcInstant::parse(instant).unwrap().unix_ns();
    let run = || {
        f.run(
            &f.group,
            &[
                "consolidate",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                instant,
                "--input",
                &path,
            ],
        )
    };
    let group_at = tick(&f.group, ns);
    let parent_at = tick(&f.parent, ns);
    let (exit, output) = run();
    assert_ne!(
        exit, 0,
        "a member without TimeEvidence was accepted: {output}"
    );
    let subsidiary_at = tick(&f.subsidiary, ns);
    tick(&f.subsidiary, ns + 1_000_000_000);
    f.post(
        &f.subsidiary,
        "LOCAL-S",
        &f.subsidiary_evidence,
        "after-common-cutoff",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    let (exit, output) = run();
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group(&report, "1160.00 USD", "112.00 USD", "48.00 USD");
    for (entity, at) in [("P", parent_at), ("S", subsidiary_at)] {
        let source = rows(&report, "member_sources")
            .iter()
            .find(|s| text(s, "entity") == entity)
            .unwrap();
        assert_eq!(source.get("known_at"), Some(&Json::Int(i128::from(at))));
        let time = source.get("time_evidence").unwrap();
        assert_eq!(text(time, "requested_instant"), instant);
        assert_eq!(time.get("resolved_seq"), source.get("known_at"));
        assert_eq!(
            time.get("lower").unwrap().get("recorded_at"),
            source.get("known_at")
        );
    }
    // A sequence alone loses how the instant was resolved. Preserve each
    // book's evidence as it stood when the review was made, even if a later
    // witness supplies an upper bracket that did not yet exist.
    let (exit, exported) = f.review_command(
        &path,
        &["--as-known-at", instant, "--review-out", "instant.review"],
    );
    assert_eq!(exit, 0, "{exported}");
    let event = json::parse(exported.lines().last().unwrap()).unwrap();
    let coordinate = event.get("coordinate").unwrap();
    let group_time = coordinate.get("time_evidence").unwrap();
    assert_eq!(text(group_time, "requested_instant"), instant);
    assert_eq!(
        group_time.get("frontier"),
        Some(&Json::Int(i128::from(group_at)))
    );
    let mut expected = data(&exported);
    assert_eq!(expected.get("member_sources"), report.get("member_sources"));
    let locations = f.file("instant-locations.json", &f.locations(&expected).render());
    let digest = text(&expected, "review_digest").to_string();
    f.post(
        &f.parent,
        "LOCAL-P",
        &f.parent_evidence,
        "capital-before-new-upper-tick",
        &[("debit", "P100", "10.00"), ("credit", "P300", "10.00")],
    );
    let later_group = tick(&f.group, ns + 2_000_000_000);
    let later_parent = tick(&f.parent, ns + 2_000_000_000);
    let later_sub = tick(&f.subsidiary, ns + 2_000_000_000);
    let (exit, fresh) = run();
    assert_eq!(exit, 0, "{fresh}");
    assert_group(&data(&fresh), "1170.00 USD", "112.00 USD", "48.00 USD");
    let (exit, replay) = f.review_command(
        &locations,
        &["--review", "instant.review", "--digest", &digest],
    );
    assert_eq!(exit, 0, "{replay}");
    let replayed_event = json::parse(replay.lines().last().unwrap()).unwrap();
    assert_eq!(replayed_event.get("coordinate"), Some(coordinate));
    set(&mut expected, "review_verified", Json::Bool(true));
    assert_eq!(data(&replay), expected);
    assert_eq!(f.head(&f.group), later_group);
    assert_eq!(f.head(&f.parent), later_parent);
    assert_eq!(f.head(&f.subsidiary), later_sub);

    // The disclosed source sequences reproduce the same accounting commitments.
    for (index, at) in [parent_at, subsidiary_at].into_iter().enumerate() {
        set(
            member(&mut input, index),
            "known_at",
            Json::Int(i128::from(at)),
        );
    }
    let path = f.file("resolved-cutoffs.json", &input.render());
    let pinned = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &group_at.to_string(),
            "--input",
            &path,
        ],
    );
    assert_eq!(report.get("run_digest"), pinned.get("run_digest"));
    assert_eq!(report.get("input_digest"), pinned.get("input_digest"));
}

#[test]
fn native_multi_book_cli_maps_accounts_and_replays_independent_member_prefixes() {
    let f = Fixture::new();
    let original = f.manifest();
    let (exit, output) = f.consolidate("members.json", &original);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group(&report, "1160.00 USD", "112.00 USD", "48.00 USD");
    assert_eq!(report.get("group_adjustments"), Some(&Json::Null));
    for (entity, expected) in [("P", f.parent_at), ("S", f.subsidiary_at)] {
        let source = rows(&report, "member_sources")
            .iter()
            .find(|source| text(source, "entity") == entity)
            .unwrap();
        assert_eq!(
            source.get("known_at"),
            Some(&Json::Int(i128::from(expected)))
        );
        assert_eq!(text(source, "source_digest").len(), 64);
        assert!(!rows(source, "account_mapping").is_empty());
    }
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    f.post(
        &f.subsidiary,
        "LOCAL-S",
        &f.subsidiary_evidence,
        "later-sale",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    let later = f.head(&f.subsidiary);
    let (exit, output) = f.consolidate("historical.json", &original);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(
        data(&output),
        report,
        "a later source publication cannot move a pinned member"
    );

    let mut updated = original.clone();
    set(
        member(&mut updated, 1),
        "known_at",
        Json::Int(i128::from(later)),
    );
    let (exit, output) = f.consolidate("updated.json", &updated);
    assert_eq!(exit, 0, "{output}");
    let revised = data(&output);
    assert_group(&revised, "1185.00 USD", "117.00 USD", "68.00 USD");
    assert_ne!(revised.get("run_digest"), report.get("run_digest"));
    assert_ne!(revised.get("input_digest"), report.get("input_digest"));
    assert_eq!(
        f.head(&f.group),
        f.group_at,
        "consolidation posts no entries"
    );
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), later);
}

#[test]
fn elimination_workpaper_replays_review_and_records_only_the_revision() {
    let f = Fixture::new();
    let run = |name: &str, manifest: &Json, mode: &str| {
        let path = f.file(name, &manifest.render());
        f.run(
            &f.group,
            &[
                "consolidate",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                &f.group_at.to_string(),
                "--input",
                &path,
                "--eliminations",
                mode,
            ],
        )
    };
    let original = f.manifest();
    let (exit, output) = run("preview.json", &original, "preview");
    assert_eq!(exit, 0, "{output}");
    let first = data(&output);
    let preview = first.get("elimination_journal").unwrap();
    assert_eq!(preview.get("document"), Some(&Json::Null));
    assert_eq!(preview.get("previous_run_digest"), Some(&Json::Null));
    // Capital and unclosed earnings. Period NCI must not be included twice.
    assert_eq!(rows(preview, "entries").len(), 2);
    assert_eq!(f.head(&f.group), f.group_at);

    let (exit, output) = run("retain.json", &original, "retain");
    assert_eq!(exit, 0, "{output}");
    let retained = data(&output);
    let receipt = retained.get("elimination_journal").unwrap();
    assert_eq!(receipt.get("digest"), preview.get("digest"));
    assert_eq!(receipt.get("entries"), preview.get("entries"));
    assert_eq!(receipt.get("already_recorded"), Some(&Json::Bool(false)));
    let document = text(receipt, "document");
    let recorded = f.head(&f.group);
    assert!(recorded > f.group_at);
    let (exit, output) = run("retry.json", &original, "retain");
    assert_eq!(exit, 0, "{output}");
    let retry = data(&output);
    let retry = retry.get("elimination_journal").unwrap();
    assert_eq!(retry.get("document"), receipt.get("document"));
    assert_eq!(retry.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(f.head(&f.group), recorded);
    let (exit, output) = run("before-review.json", &original, document);
    assert_eq!(exit, 3, "{output}");
    assert!(!output.contains("\"event\":\"consolidation_run\""));
    f.ok(
        &f.group,
        &["attest", "review", document, "--as", "reviewer"],
    );
    let reviewed = f.head(&f.group);
    let (exit, output) = run("verified.json", &original, &format!("D:{document}"));
    assert_eq!(exit, 0, "{output}");
    let verified = data(&output);
    let verified = verified.get("elimination_journal").unwrap();
    assert_eq!(text(verified, "reviewer").len(), 32);
    assert_eq!(
        verified.get("reviewed_at"),
        Some(&Json::Int(i128::from(reviewed)))
    );
    assert_eq!(verified.get("digest"), receipt.get("digest"));

    // Re-open a read-only review of the already attested Workpaper. A
    // review must never be able to create or re-retain a document.
    let locations = f.file("journal-locations.json", &f.locations(&first).render());
    let check_review = |manifest: &Json, mode: &str, path: &str, expected: &Json| {
        let input = f.file("journal-input.json", &manifest.render());
        let (exit, output) = f.review_command(
            &input,
            &[
                "--as-known-at",
                &f.group_at.to_string(),
                "--eliminations",
                mode,
                "--review-out",
                path,
            ],
        );
        assert_eq!(exit, 0, "{output}");
        let mut review = data(&output);
        assert_eq!(review.get("elimination_journal"), Some(expected));
        let digest = text(&review, "review_digest");
        let (exit, output) = f.review_command(
            &locations,
            &[
                "--review",
                path,
                "--digest",
                digest,
                "--eliminations",
                "retain",
            ],
        );
        assert_eq!(exit, 2, "{output}");
        let (exit, output) = f.review_command(&locations, &["--review", path, "--digest", digest]);
        assert_eq!(exit, 0, "{output}");
        set(&mut review, "review_verified", Json::Bool(true));
        assert_eq!(data(&output), review);
        assert_eq!(f.head(&f.group), reviewed);
    };
    check_review(&original, document, "approved.review", verified);
    let input = f.file("no-retention.json", &original.render());
    let (exit, output) = f.review_command(
        &input,
        &["--eliminations", "retain", "--review-out", "invalid.review"],
    );
    assert_eq!(exit, 2, "{output}");
    assert!(!f.dir.join("invalid.review").exists());
    assert_eq!(f.head(&f.group), reviewed);

    let mut remap = original.clone();
    set(member(&mut remap, 1), "mapping_version", Json::Int(8));
    let (exit, output) = run("same-amounts.json", &remap, document);
    assert_eq!(
        exit, 3,
        "unchanged amounts cannot transfer a review: {output}"
    );
    let mut prior = original.clone();
    set(&mut prior, "known_at", Json::Int(i128::from(f.group_at)));
    set(
        &mut prior,
        "run_digest",
        first.get("run_digest").unwrap().clone(),
    );
    let mut revision = original.clone();
    set(&mut revision, "supersedes", prior.clone());
    let (exit, output) = run("unchanged.json", &revision, "preview");
    assert_eq!(exit, 0, "{output}");
    assert!(rows(data(&output).get("elimination_journal").unwrap(), "entries").is_empty());
    f.post(
        &f.subsidiary,
        "LOCAL-S",
        &f.subsidiary_evidence,
        "late-income",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    let later = f.head(&f.subsidiary);
    set(
        member(&mut revision, 1),
        "known_at",
        Json::Int(i128::from(later)),
    );
    let (exit, output) = run("correction.json", &revision, "preview");
    assert_eq!(exit, 0, "{output}");
    let changed = data(&output);
    assert_group(&changed, "1185.00 USD", "117.00 USD", "68.00 USD");
    let delta = changed.get("elimination_journal").unwrap();
    assert_eq!(delta.get("previous_run_digest"), first.get("run_digest"));
    check_review(&revision, "preview", "correction.review", delta);
    let [entry] = rows(delta, "entries") else {
        panic!("expected just the NCI correction")
    };
    assert!(text(entry, "code").starts_with("ELIM-NCI-"));
    let legs = rows(entry, "legs");
    assert_eq!(legs.len(), 2);
    for (code, side) in [("3200", "credits"), ("5900", "debits")] {
        let leg = legs.iter().find(|leg| text(leg, "code") == code).unwrap();
        assert_eq!(text(leg, side), "5.00 USD");
    }
    set(&mut prior, "run_digest", Json::Str("ab".repeat(32)));
    set(&mut revision, "supersedes", prior);
    let (exit, output) = run("wrong-prior.json", &revision, "retain");
    assert_eq!(exit, 8, "{output}");
    assert!(output.contains("superseded run_digest"));
    assert_eq!(f.head(&f.group), reviewed);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), later);
    let (exit, output) = run("original-after-correction.json", &original, document);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output).get("elimination_journal"), Some(verified));
}

#[test]
fn group_certificate_requires_the_reviewed_workpaper_and_a_distinct_approval() {
    let f = Fixture::with_sibling();
    let mut manifest = f.manifest();
    let ownership = json::parse(
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
    ).unwrap();
    set(&mut manifest, "ownership", ownership);
    let input = f.file("members.json", &manifest.render());
    let group_rows = || rows(&f.ok(&f.group, &["tb", "--period", "FY2026-P03"]), "rows").to_vec();
    let before = group_rows();
    let pin = f.group_at.to_string();
    let (exit, output) =
        f.review_command(&input, &["--as-known-at", &pin, "--eliminations", "retain"]);
    assert_eq!(exit, 0, "{output}");
    let retained = data(&output);
    let document = text(retained.get("elimination_journal").unwrap(), "document");
    f.ok(
        &f.group,
        &["attest", "review", document, "--as", "reviewer"],
    );
    let reviewed_at = f.head(&f.group);
    let (exit, output) = f.review_command(
        &input,
        &[
            "--as-known-at",
            &pin,
            "--eliminations",
            &format!("D:{document}"),
            "--review-out",
            "group.review",
        ],
    );
    assert_eq!(exit, 0, "{output}");
    let review = data(&output);
    let locations = f.file("locations.json", &f.locations(&review).render());
    let digest = text(&review, "review_digest");
    let certify = |extra: &[&str]| {
        let mut args = vec!["--review", "group.review", "--digest", digest, "--certify"];
        args.extend_from_slice(extra);
        f.review_command(&locations, &args)
    };
    let (exit, output) = certify(&["--dry-run"]);
    assert_eq!(exit, 0, "{output}");
    let plan = data(&output);
    assert_eq!(plan.get("review_verified"), Some(&Json::Bool(true)));
    let planned = plan.get("group_certificate").unwrap();
    let proposal = text(planned, "proposal_digest");
    assert_eq!(proposal.len(), 64);
    assert_ne!(proposal, digest);
    assert_eq!(planned.get("certificate_digest"), Some(&Json::Null));
    assert_eq!(f.head(&f.group), reviewed_at);

    // A genuine approval over the raw export digest cannot authorize this
    // statement set. The uploader also cannot approve their own work.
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
    for invalid in [approve("controller", digest), approve("operator", proposal)] {
        let head = f.head(&f.group);
        let (exit, output) = certify(&[
            "--approval",
            text(&invalid, "approval_vid"),
            "--certificate-out",
            "invalid.cert",
        ]);
        assert!(matches!(exit, 3 | 7 | 8), "{output}");
        assert!(!output.contains(r#""event":"consolidation_run""#));
        assert!(!f.dir.join("invalid.cert").exists());
        assert_eq!(f.head(&f.group), head);
    }

    let approved = approve("controller", proposal);
    let head = f.head(&f.group);
    let approval = text(&approved, "approval_vid");
    let (exit, output) = certify(&["--approval", approval, "--certificate-out", "group.cert"]);
    assert_eq!(exit, 0, "{output}");
    let result = data(&output);
    assert_group_size(&result, 3, "1230.00 USD", "167.00 USD", "63.00 USD");
    assert_eq!(result.get("review_digest"), review.get("review_digest"));
    assert_eq!(result.get("run_digest"), review.get("run_digest"));
    let cert = result.get("group_certificate").unwrap();
    assert_eq!(text(cert, "proposal_digest"), proposal);
    assert_eq!(text(cert, "certificate_digest").len(), 64);
    assert_eq!(text(cert, "approval_vid"), approval);
    assert_eq!(text(cert, "document"), document);
    assert_eq!(
        cert.get("reviewed_at"),
        Some(&Json::Int(i128::from(reviewed_at)))
    );
    assert_eq!(cert.get("approved_at"), approved.get("recorded_at"));
    assert_eq!(
        cert.get("security_policy_epoch"),
        approved.get("security_policy_epoch")
    );
    for (field, principal) in [
        ("uploader", "operator"),
        ("reviewer", "reviewer"),
        ("approver", "controller"),
    ] {
        assert_eq!(
            text(cert, field),
            format!("{:032x}", fa_model::principal_vid(principal).0)
        );
    }
    let bytes = std::fs::read(f.dir.join("group.cert")).unwrap();
    assert!(!bytes.is_empty());
    assert_eq!(text(cert, "bytes"), fa_journal::evidence::hex(&bytes));
    let (exit, output) = certify(&["--approval", approval]);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output).get("group_certificate"), Some(cert));

    let verify = |path: &str| {
        f.review_command(
            &locations,
            &[
                "--review",
                "group.review",
                "--digest",
                digest,
                "--certificate",
                path,
            ],
        )
    };
    let (exit, output) = verify("group.cert");
    assert_eq!(exit, 0, "{output}");
    let verified = data(&output);
    let verified = verified.get("group_certificate").unwrap();
    assert_eq!(verified.get("verified"), Some(&Json::Bool(true)));
    assert_eq!(
        verified.get("certificate_digest"),
        cert.get("certificate_digest")
    );
    assert_eq!(cert.get("verified"), Some(&Json::Bool(false)));
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for (file, malformed) in [
        ("tampered.cert", tampered),
        ("truncated.cert", bytes[..bytes.len() - 1].to_vec()),
        ("extended.cert", [bytes.as_slice(), &[0]].concat()),
    ] {
        std::fs::write(f.dir.join(file), malformed).unwrap();
        let (exit, output) = verify(file);
        assert_ne!(exit, 0, "{output}");
        assert!(output.contains("group certificate differs"), "{output}");
        assert!(!output.contains(r#""event":"consolidation_run""#));
    }
    let (exit, output) = certify(&["--approval", approval, "--certificate-out", "group.cert"]);
    assert_eq!(exit, 2, "{output}");
    assert_eq!(std::fs::read(f.dir.join("group.cert")).unwrap(), bytes);

    // Workpaper, review and approvals advance the reporting book. Producing
    // the certificate must leave every ledger and the selected prefixes alone.
    assert_eq!(f.head(&f.group), head);
    assert_eq!(group_rows(), before);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    assert_eq!(f.head(&f.sibling), f.sibling_at);
}

/// fa-y8ou: every answer on the way to a group certificate names the next
/// command with what it knows filled in, and running exactly those commands,
/// with only the signers, their keys, the member locations and new file
/// names filled in, ends in a certificate that checks.
#[test]
fn a_group_certificate_is_reached_by_following_the_printed_commands() {
    let f = Fixture::with_sibling();
    let mut manifest = f.manifest();
    let ownership = json::parse(
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
    ).unwrap();
    set(&mut manifest, "ownership", ownership);
    let input = f.file("members.json", &manifest.render());
    // The words of a named command with its blanks filled, as `run` takes
    // them (it adds --book, --json and --via itself).
    let argv = |command: &str, fill: &[(&str, &str)]| -> Vec<String> {
        let mut words = shell_words(command);
        assert_eq!(words.first().map(String::as_str), Some("fa"), "{command}");
        assert_eq!(
            words.last().map(String::as_str),
            Some("--json"),
            "{command}"
        );
        words.remove(0);
        words.pop();
        for word in &mut words {
            if let Some((_, value)) = fill.iter().find(|(blank, _)| *blank == word.as_str()) {
                *word = (*value).to_string();
            }
        }
        assert!(
            !words.iter().any(|word| word.starts_with('<')),
            "a blank is left in {command}"
        );
        words
    };
    let follow = |command: &str, fill: &[(&str, &str)]| {
        let words = argv(command, fill);
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        f.run(&f.group, &words)
    };

    // 1. The preview names the retention, pinned to the group's sequence
    // before the Workpaper.
    let before = f.head(&f.group);
    let (exit, output) = f.review_command(&input, &["--eliminations", "preview"]);
    assert_eq!(exit, 0, "{output}");
    let steps = next_actions(&output);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(
        steps[0].0.contains(&format!("--as-known-at {before} "))
            && steps[0].0.contains("--eliminations retain"),
        "{steps:?}"
    );

    // 2. Retention names the review of its Workpaper and then its replay.
    let (exit, output) = follow(&steps[0].0, &[]);
    assert_eq!(exit, 0, "{output}");
    assert!(f.head(&f.group) > before);
    let retained = data(&output);
    let document = text(retained.get("elimination_journal").unwrap(), "document").to_string();
    let steps = next_actions(&output);
    assert_eq!(steps.len(), 2, "{steps:?}");
    assert!(
        steps[0].0.starts_with(&format!(
            "fa document attest review {document} --as <reviewer> --sign-key <key-file>"
        )),
        "{steps:?}"
    );
    assert!(steps[0].1.contains("FA-REF-206"), "{steps:?}");
    assert!(
        steps[1].0.contains(&format!("--as-known-at {before} "))
            && steps[1].0.contains(&format!(
                "--eliminations D:{document} --review-out <review-file>"
            )),
        "{steps:?}"
    );

    // 3. A reviewer with a registered key signs the review.
    let reviewer_key = signing_key(&f.group, "reviewer");
    let (exit, output) = follow(
        &steps[0].0,
        &[("<reviewer>", "reviewer"), ("<key-file>", &reviewer_key)],
    );
    assert_eq!(exit, 0, "{output}");

    // 4. The reviewed Workpaper and the saved review name the plan, and which
    // member books its locations must name.
    let (exit, output) = follow(&steps[1].0, &[("<review-file>", "group.review")]);
    assert_eq!(exit, 0, "{output}");
    let review = data(&output);
    let digest = text(&review, "review_digest").to_string();
    let steps = next_actions(&output);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(
        steps[0].0.contains(&format!(
            "--input <locations.json> --review group.review --digest {digest} --certify --dry-run"
        )),
        "{steps:?}"
    );
    for source in rows(&review, "member_sources") {
        assert!(steps[0].1.contains(text(source, "book_id")), "{steps:?}");
    }
    let locations = f.file("locations.json", &f.locations(&review).render());

    // 5. The plan names the approval and the certificate, in robot and in
    // human output.
    let reviewed_at = f.head(&f.group);
    let plan_command = steps[0].0.clone();
    let (exit, output) = follow(&plan_command, &[("<locations.json>", &locations)]);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(f.head(&f.group), reviewed_at);
    let proposal = text(
        data(&output).get("group_certificate").unwrap(),
        "proposal_digest",
    )
    .to_string();
    let steps = next_actions(&output);
    assert_eq!(steps.len(), 2, "{steps:?}");
    assert!(
        steps[0].0.starts_with(&format!(
            "fa approve --proposal {proposal} --as <approver> --sign-key <key-file>"
        )),
        "{steps:?}"
    );
    assert!(
        steps[1]
            .0
            .contains("--certify --approval <approval_vid> --certificate-out <certificate-file>"),
        "{steps:?}"
    );
    let human = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .arg("--book")
        .arg(&f.group)
        .args(argv(&plan_command, &[("<locations.json>", &locations)]))
        .args(["--via", "direct"])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .unwrap();
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    for (command, why) in &steps {
        assert!(human.contains(&format!("`{command}`: {why}")), "{human}");
    }

    // 6. The controller approves.
    let controller_key = signing_key(&f.group, "controller");
    let (exit, output) = follow(
        &steps[0].0,
        &[
            ("<approver>", "controller"),
            ("<key-file>", &controller_key),
        ],
    );
    assert_eq!(exit, 0, "{output}");
    let approval = text(&data(&output), "approval_vid").to_string();

    // 7. The certificate names its check.
    let (exit, output) = follow(
        &steps[1].0,
        &[
            ("<approval_vid>", &approval),
            ("<locations.json>", &locations),
            ("<certificate-file>", "group.cert"),
        ],
    );
    assert_eq!(exit, 0, "{output}");
    assert!(f.dir.join("group.cert").exists());
    let steps = next_actions(&output);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert!(steps[0].0.contains("--certificate group.cert"), "{steps:?}");

    // 8. The check passes and names nothing more.
    let (exit, output) = follow(&steps[0].0, &[]);
    assert_eq!(exit, 0, "{output}");
    let verified = data(&output);
    assert_eq!(
        verified.get("group_certificate").unwrap().get("verified"),
        Some(&Json::Bool(true))
    );
    assert!(next_actions(&output).is_empty(), "{output}");
}

/// fa-5fbh: a group run takes a stated grant, as the other certifying reads
/// do. It runs under that grant, gives the same answer as without it, and the
/// command it names next carries the grant and runs. An op name that does not
/// exist is refused at usage, naming the nearest op, and nothing is written.
#[test]
fn a_group_run_under_a_stated_grant_is_admitted_or_refused_by_that_grant() {
    let f = Fixture::with_sibling();
    let mut manifest = f.manifest();
    let ownership = json::parse(
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
    ).unwrap();
    set(&mut manifest, "ownership", ownership);
    let input = f.file("members.json", &manifest.render());
    let before = f.head(&f.group);

    let (exit, plain) = f.review_command(&input, &["--eliminations", "preview"]);
    assert_eq!(exit, 0, "{plain}");
    let (exit, granted) = f.review_command(
        &input,
        &[
            "--eliminations",
            "preview",
            "--as",
            "operator",
            "--grant",
            "produce",
        ],
    );
    assert_eq!(exit, 0, "{granted}");
    for digest in ["run_digest", "input_digest"] {
        assert_eq!(
            text(&data(&granted), digest),
            text(&data(&plain), digest),
            "{digest}"
        );
    }
    let unstated = next_actions(&plain);
    let stated = next_actions(&granted);
    assert_eq!((unstated.len(), stated.len()), (1, 1), "{stated:?}");
    assert!(!unstated[0].0.contains("--grant"), "{unstated:?}");
    assert!(
        stated[0]
            .0
            .ends_with(" --eliminations retain --as operator --grant produce --json"),
        "{stated:?}"
    );
    assert_eq!(f.head(&f.group), before);

    // The named command is run as printed, without --json, which `run` adds.
    let mut words = shell_words(&stated[0].0);
    assert_eq!(words.remove(0), "fa");
    assert_eq!(words.pop().as_deref(), Some("--json"));
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (exit, output) = f.run(&f.group, &words);
    assert_eq!(exit, 0, "{output}");
    assert!(f.head(&f.group) > before, "the Workpaper is stored");

    let at = f.head(&f.group);
    let (exit, refused) =
        f.review_command(&input, &["--eliminations", "preview", "--grant", "produc"]);
    assert_eq!(exit, 2, "{refused}");
    assert!(
        refused.contains("`produc` is not a capability op; did you mean `produce`?"),
        "{refused}"
    );
    assert_eq!(f.head(&f.group), at);
}

#[test]
fn group_certificate_cannot_be_planned_from_an_unattested_review() {
    let f = Fixture::new();
    let manifest = f.manifest();
    let input = f.file("members.json", &manifest.render());
    let plain = f.export_review(&manifest, "plain.review");
    let locations = f.file("locations.json", &f.locations(&plain).render());
    let (exit, output) = f.review_command(
        &input,
        &[
            "--eliminations",
            "preview",
            "--review-out",
            "preview.review",
        ],
    );
    assert_eq!(exit, 0, "{output}");
    let preview = data(&output);
    for (path, review) in [("plain.review", plain), ("preview.review", preview)] {
        let (exit, output) = f.review_command(
            &locations,
            &[
                "--review",
                path,
                "--digest",
                text(&review, "review_digest"),
                "--certify",
                "--dry-run",
            ],
        );
        assert!(matches!(exit, 2 | 3 | 8), "{output}");
        assert!(!output.contains(r#""event":"consolidation_run""#));
    }
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
}

#[test]
fn native_multi_book_cli_includes_reviewed_group_adjustments_before_nci_and_pins_replay() {
    let mut f = Fixture::new();
    let manifest = f.manifest();
    let unadjusted_at = f.group_at;
    let (exit, output) = f.consolidate("before-adjustment.json", &manifest);
    assert_eq!(exit, 0, "{output}");
    let unadjusted = data(&output);
    assert_group(&unadjusted, "1160.00 USD", "112.00 USD", "48.00 USD");

    let posted = f.group_adjustment(
        "reviewed-subsidiary-expense",
        "S",
        &[("debit", "5000", "50.00"), ("credit", "1000", "50.00")],
        Some("independent-group-controller"),
    );
    assert_eq!(text(&posted, "class"), "Adjusting");
    let adjusted_at = f.head(&f.group);
    assert!(adjusted_at > unadjusted_at);
    f.group_at = adjusted_at;
    let (exit, output) = f.consolidate("reviewed-adjustment.json", &manifest);
    assert_eq!(exit, 0, "{output}");
    let adjusted = data(&output);
    // The subsidiary earns 60 - 50 = 10. Its 20% NCI earns 2, leaving 8
    // for the parent; applying the adjustment after NCI would report -2.
    assert_group(&adjusted, "1110.00 USD", "102.00 USD", "8.00 USD");
    let source = adjusted.get("group_adjustments").unwrap();
    assert_eq!(
        source.get("known_at"),
        Some(&Json::Int(i128::from(adjusted_at))),
    );
    assert_eq!(text(source, "period"), "FY2026-P03");
    assert_eq!(text(source, "effective_from"), "2026-03-01");
    assert_eq!(text(source, "effective_through"), "2026-03-31");
    assert_eq!(text(source, "source_digest").len(), 64);
    let group_info = f.ok(&f.group, &["book", "info"]);
    assert_eq!(text(source, "book_id"), text(&group_info, "book_id"));
    assert_eq!(
        adjusted.get("member_sources"),
        unadjusted.get("member_sources"),
        "group adjustments must not mutate or repin native member books",
    );
    assert_ne!(adjusted.get("run_digest"), unadjusted.get("run_digest"));
    assert_ne!(adjusted.get("input_digest"), unadjusted.get("input_digest"));

    f.group_adjustment(
        "reviewed-subsidiary-expense-reduction",
        "S",
        &[("debit", "1000", "20.00"), ("credit", "5000", "20.00")],
        Some("another-group-controller"),
    );
    let latest = f.head(&f.group);
    let (exit, output) = f.consolidate("pinned-adjustment.json", &manifest);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), adjusted);

    f.group_at = unadjusted_at;
    let (exit, output) = f.consolidate("pinned-unadjusted.json", &manifest);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), unadjusted);

    f.group_at = latest;
    let (exit, output) = f.consolidate("latest-adjustments.json", &manifest);
    assert_eq!(exit, 0, "{output}");
    let revised = data(&output);
    assert_group(&revised, "1130.00 USD", "106.00 USD", "24.00 USD");
    assert_ne!(revised.get("run_digest"), adjusted.get("run_digest"));
    assert_ne!(
        revised
            .get("group_adjustments")
            .unwrap()
            .get("source_digest"),
        source.get("source_digest"),
    );
    assert_eq!(f.head(&f.group), latest, "the read posts no new entries");
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
}

#[test]
fn native_multi_book_cli_refuses_unapproved_and_reserved_group_adjustments() {
    for (name, debit, credit, reviewer) in [
        ("unapproved", "5000", "1000", None),
        ("nci", "5000", "3200", Some("group-controller")),
        ("nci-income", "5900", "1000", Some("group-controller")),
        ("investment", "1500", "1000", Some("group-controller")),
        ("capital", "1000", "3000", Some("group-controller")),
    ] {
        let mut f = Fixture::new();
        let manifest = f.manifest();
        let original_at = f.group_at;
        let (exit, output) = f.consolidate("baseline.json", &manifest);
        assert_eq!(exit, 0, "{output}");
        let baseline = data(&output);
        f.group_adjustment(
            name,
            "S",
            &[("debit", debit, "50.00"), ("credit", credit, "50.00")],
            reviewer,
        );
        let latest = f.head(&f.group);
        f.group_at = latest;
        let (exit, output) = f.consolidate("unsupported-adjustment.json", &manifest);
        assert_eq!(exit, 3, "{name}: {output}");
        assert!(output.contains("FA-REF-194"), "{name}: {output}");
        assert!(
            output.contains(if reviewer.is_none() {
                "approval"
            } else {
                "cannot change"
            }),
            "{name}: {output}",
        );
        f.group_at = original_at;
        let (exit, output) = f.consolidate("original-still-replays.json", &manifest);
        assert_eq!(exit, 0, "{name}: {output}");
        assert_eq!(data(&output), baseline);
        assert_eq!(f.head(&f.group), latest);
        assert_eq!(f.head(&f.parent), f.parent_at);
        assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    }
}

#[test]
fn native_multi_book_cli_refuses_bad_input_before_loading_and_rejects_incompatible_sources() {
    let f = Fixture::new();
    let lease_name = registry().unwrap().daemon.lease.clone();
    let parent_note = std::fs::read(f.parent.join(&lease_name)).unwrap();
    let sub_note = std::fs::read(f.subsidiary.join(&lease_name)).unwrap();
    for (field, value) in [
        ("known_at", Json::Str("HEAD".into())),
        ("known_at", Json::Int(0)),
        ("known_at", Json::Int(i128::from(u64::MAX) + 1)),
        ("mapping_version", Json::Int(0)),
        ("accounts", Json::Arr(Vec::new())),
        ("unexpected", Json::Bool(true)),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("malformed.json", &input);
        assert_eq!(exit, 2, "{field}: {output}");
        assert_eq!(
            std::fs::read(f.parent.join(&lease_name)).unwrap(),
            parent_note
        );
        assert_eq!(
            std::fs::read(f.subsidiary.join(&lease_name)).unwrap(),
            sub_note
        );
    }
    for (field, value, expected) in [
        ("book", Json::Str("parent/.".into()), "distinct"),
        ("book", Json::Str("group".into()), "distinct"),
        ("entity", Json::Str("P".into()), "duplicate"),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("duplicate.json", &input);
        assert_eq!(exit, 2, "{output}");
        assert!(output.contains(expected), "{output}");
    }
    for (field, value) in [
        ("period", Json::Str("FY2026-P02".into())),
        (
            "accounts",
            json::parse(r#"{"S100":"1000","S300":"3000","S400":"4000"}"#).unwrap(),
        ),
        (
            "accounts",
            json::parse(r#"{"S100":"1000","S300":"3000","S400":"1000","S500":"5000"}"#).unwrap(),
        ),
    ] {
        let mut input = f.manifest();
        set(member(&mut input, 1), field, value);
        let (exit, output) = f.consolidate("incompatible.json", &input);
        assert_eq!(exit, 3, "{field}: {output}");
    }
    let held = Lease::acquire(&f.subsidiary, &lease_name, "test writer").unwrap();
    let (exit, output) = f.consolidate("held-member.json", &f.manifest());
    assert_eq!(exit, 6, "{output}");
    assert!(output.contains("FA-REF-018"), "{output}");
    drop(held);
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
}

#[test]
fn translated_output_rejects_incompatible_requests_without_creating_files() {
    let f = Fixture::new();
    let manifest = f.file("base.json", &f.manifest().render());
    for (extra, expected) in [
        (vec!["--output", "single.bin"], 2),
        (vec!["--input", &manifest, "--output", "-"], 2),
        (vec!["--input", &manifest, "--output", "base.bin"], 3),
        (
            vec!["--input", &manifest, "--output", "cert.bin", "--certify"],
            2,
        ),
        (
            vec![
                "--input",
                &manifest,
                "--output",
                "retain.bin",
                "--eliminations",
                "retain",
            ],
            2,
        ),
        (
            vec![
                "--input",
                &manifest,
                "--output",
                "review.bin",
                "--review-out",
                "second.review",
            ],
            2,
        ),
        (
            vec![
                "--input", &manifest, "--output", "one.bin", "--output", "two.bin",
            ],
            2,
        ),
    ] {
        let mut args = vec!["consolidate", "--period", "FY2026-P03"];
        args.extend(extra);
        let (exit, output) = f.run(&f.group, &args);
        assert_eq!(exit, expected, "{args:?} {output}");
        assert!(!output.contains(r#""event":"consolidation_run""#));
    }
    for name in [
        "single.bin",
        "-",
        "base.bin",
        "cert.bin",
        "retain.bin",
        "review.bin",
        "second.review",
        "one.bin",
        "two.bin",
    ] {
        assert!(!f.dir.join(name).exists(), "{name}");
    }
    assert_eq!(f.head(&f.group), f.group_at);
}

#[test]
fn native_multi_book_cli_denies_bound_and_daemon_host_paths_before_input() {
    let missing = temporary().join("unopened-group");
    let authority = LaunchAuthority::new(
        missing.clone(),
        None,
        "reader",
        LaunchProfile::Preparer,
        &["read"],
    )
    .unwrap();
    let argv: Vec<String> = [
        "consolidate",
        "--period",
        "FY2026-P03",
        "--input",
        "-",
        "--json",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let (exit, output) = run_with_authority(
        &argv,
        Books::Dir,
        Files {
            cwd: None,
            stdin: Stdin::Missing,
        },
        &authority,
        true,
    );
    assert_eq!(exit, 7, "{output:?}");
    let event = json::parse(output.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(event.get("book"), Some(&Json::Null));
    assert_eq!(event.get("coordinate"), Some(&Json::Null));
    assert!(!missing.exists());
    let mut export = argv.clone();
    export.extend(["--output".to_owned(), "forbidden.bin".to_owned()]);
    let (exit, output) = run_with_authority(
        &export,
        Books::Dir,
        Files {
            cwd: missing.parent().map(Path::to_owned),
            stdin: Stdin::Missing,
        },
        &authority,
        true,
    );
    // Without a launch files root the path itself is illegal.
    assert_eq!(exit, 2, "{output:?}");
    assert!(
        output
            .stdout
            .contains("--output cannot name a host filesystem path"),
        "{output:?}"
    );
    assert!(!missing.exists());
    assert!(!missing.parent().unwrap().join("forbidden.bin").exists());

    // Asking for the plan itself crosses the disclosure boundary, whether
    // or not a manifest and an admissible host path were also supplied.
    let mut with_plan = export.clone();
    with_plan.push("--include-plan".to_owned());
    let no_manifest = ["consolidate", "--include-plan", "--json"].map(str::to_owned);
    for request in [&with_plan[..], &no_manifest] {
        let (exit, output) = run_with_authority(
            request,
            Books::Dir,
            Files {
                cwd: missing.parent().map(Path::to_owned),
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        );
        assert_eq!(exit, 7, "{output:?}");
        assert_eq!(text(&data(&output.stdout), "refusal_id"), "FA-REF-011");
        assert!(!output.stdout.contains("forbidden.bin"));
        assert!(!missing.exists());
        assert!(!missing.parent().unwrap().join("forbidden.bin").exists());
    }

    // An admissible output location still grants no member-book authority.
    let rooted = authority
        .clone()
        .with_files(missing.parent().map(Path::to_owned))
        .unwrap();
    let check_rooted = |request: &[String]| {
        let (exit, output) = run_with_authority(
            request,
            Books::Dir,
            Files {
                cwd: missing.parent().map(Path::to_owned),
                stdin: Stdin::Missing,
            },
            &rooted,
            true,
        );
        assert_eq!(exit, 7, "{output:?}");
        let event = json::parse(output.stdout.lines().last().unwrap()).unwrap();
        assert_eq!(event.get("book"), Some(&Json::Null));
        assert_eq!(event.get("coordinate"), Some(&Json::Null));
        assert_eq!(text(&data(&output.stdout), "refusal_id"), "FA-REF-011");
        assert!(
            output.stdout.contains("native multi-book consolidation"),
            "{output:?}"
        );
        assert!(!missing.exists());
    };
    check_rooted(&export);
    check_rooted(&with_plan);
    let mut manifest = argv.clone();
    *manifest.iter_mut().find(|v| *v == "-").unwrap() = "missing.json".to_owned();
    check_rooted(&manifest);
    assert!(!missing.parent().unwrap().join("forbidden.bin").exists());

    let f = Fixture::new();
    let keys = fa::BookKeys::load(&f.group.join("book.keys")).unwrap();
    let mut book = fa::Book::open_dir(&f.group, keys, fa::Entropy::production()).unwrap();
    let (exit, output) = run_for_daemon(
        &argv,
        &mut book,
        f.group.clone(),
        Some(f.dir.clone()),
        Some(f.dir.clone()),
        Stdin::Missing,
        true,
    );
    assert_eq!(exit, 7, "{output:?}");
    assert!(
        output.stdout.contains("native multi-book consolidation"),
        "{output:?}"
    );
    let (exit, output) = run_for_daemon(
        &export,
        &mut book,
        f.group.clone(),
        Some(f.dir.clone()),
        Some(f.dir.clone()),
        Stdin::Missing,
        true,
    );
    assert_eq!(exit, 7, "{output:?}");
    assert!(!f.dir.join("forbidden.bin").exists());
    let digest = "00".repeat(32);
    f.file(
        "denied.review",
        "This file must not be interpreted as a review.",
    );
    for flags in [
        vec!["--review-out", "forbidden.review"],
        vec!["--review", "denied.review", "--digest", &digest],
    ] {
        let mut request = argv.clone();
        request.extend(flags.into_iter().map(str::to_string));
        check_rooted(&request);
        assert!(!missing.parent().unwrap().join("forbidden.review").exists());
        let (exit, output) = run_with_authority(
            &request,
            Books::Dir,
            Files {
                cwd: None,
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        );
        // A launch without a files root may reject host paths before the
        // native command's own authority check runs.
        assert!(
            exit == 7
                || (exit == 2 && output.stdout.contains("cannot name a host filesystem path")),
            "{output:?}"
        );
        assert!(!missing.exists());
        let (exit, output) = run_for_daemon(
            &request,
            &mut book,
            f.group.clone(),
            Some(f.dir.clone()),
            Some(f.dir.clone()),
            Stdin::Missing,
            true,
        );
        assert_eq!(exit, 7, "{output:?}");
        assert!(!f.dir.join("forbidden.review").exists());
    }
    drop(book);
    assert_eq!(f.head(&f.group), f.group_at);
}

#[test]
fn native_multi_book_cli_assigns_distinct_investments_to_siblings_and_replays_the_group_prefix() {
    let mut f = Fixture::with_sibling();
    let mut input = f.manifest();
    let (exit, output) = f.consolidate("ambiguous-investments.json", &input);
    assert_eq!(exit, 3, "{output}");
    assert!(
        output.contains("several investment_in_subsidiary accounts"),
        "{output}"
    );
    let ownership = json::parse(
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
    ).unwrap();
    set(&mut input, "ownership", ownership.clone());
    let (exit, output) = f.consolidate("selected-investments.json", &input);
    assert_eq!(exit, 0, "{output}");
    let report = data(&output);
    assert_group_size(&report, 3, "1230.00 USD", "167.00 USD", "63.00 USD");
    assert_eq!(rows(&report, "ownership_bindings").len(), 2);
    for (binding, subsidiary, account, bps) in [
        (&rows(&report, "ownership_bindings")[0], "S", "1500", 8_000),
        (&rows(&report, "ownership_bindings")[1], "T", "1600", 7_500),
    ] {
        assert_eq!(text(binding, "parent"), "P");
        assert_eq!(text(binding, "subsidiary"), subsidiary);
        assert_eq!(text(binding, "investment_account"), account);
        assert_eq!(binding.get("ownership_bps"), Some(&Json::Int(bps)));
    }
    let mut permuted = input.clone();
    let Json::Arr(mut bindings) = ownership else {
        panic!("ownership array")
    };
    bindings.reverse();
    set(&mut permuted, "ownership", Json::Arr(bindings));
    let mut members = rows(&permuted, "members").to_vec();
    members.reverse();
    set(&mut permuted, "members", Json::Arr(members));
    let (exit, output) = f.consolidate("permuted-investments.json", &permuted);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(data(&output), report);
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    assert_eq!(f.head(&f.sibling), f.sibling_at);

    f.ok(
        &f.group,
        &[
            "chart",
            "role",
            "1600",
            "investment_in_subsidiary",
            "--remove",
        ],
    );
    let changed_group = f.head(&f.group);
    assert!(changed_group > f.group_at);
    let (exit, output) = f.consolidate("historical-investments.json", &input);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(
        data(&output),
        report,
        "historical ownership resolves historical roles"
    );
    f.group_at = changed_group;
    let (exit, output) = f.consolidate("missing-current-role.json", &input);
    assert_eq!(exit, 3, "{output}");
    assert!(output.contains("investment_in_subsidiary role"), "{output}");
    assert_eq!(f.head(&f.group), changed_group);
}

#[test]
fn native_multi_book_cli_requires_exact_historical_ownership_without_asserted_stakes() {
    let f = Fixture::with_sibling();
    let lease_name = registry().unwrap().daemon.lease.clone();
    let sources = [&f.parent, &f.subsidiary, &f.sibling];
    let lease_notes: Vec<_> = sources
        .iter()
        .map(|book| std::fs::read(book.join(&lease_name)).unwrap())
        .collect();
    for malformed in [
        "null",
        r#""automatic""#,
        r#"[{"parent":"P","subsidiary":"S"}]"#,
        r#"[{"parent":1,"subsidiary":"S","investment_account":"1500"}]"#,
        r#"[{"parent":" P","subsidiary":"S","investment_account":"1500"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500","ownership_bps":10000}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"P","subsidiary":"S","investment_account":"1600"}]"#,
    ] {
        let mut input = f.manifest();
        set(&mut input, "ownership", json::parse(malformed).unwrap());
        let (exit, output) = f.consolidate("malformed-ownership.json", &input);
        assert_eq!(exit, 2, "{malformed}: {output}");
        for (book, note) in sources.iter().zip(&lease_notes) {
            assert_eq!(std::fs::read(book.join(&lease_name)).unwrap(), *note);
        }
    }
    for unsupported in [
        "[]",
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"S","subsidiary":"T","investment_account":"1600"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1500"},{"parent":"Missing","subsidiary":"T","investment_account":"1600"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"Missing"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1000"},{"parent":"P","subsidiary":"T","investment_account":"1600"}]"#,
        r#"[{"parent":"P","subsidiary":"S","investment_account":"1600"},{"parent":"P","subsidiary":"T","investment_account":"1500"}]"#,
    ] {
        let mut input = f.manifest();
        set(&mut input, "ownership", json::parse(unsupported).unwrap());
        let (exit, output) = f.consolidate("unsupported-ownership.json", &input);
        assert_eq!(exit, 3, "{unsupported}: {output}");
        assert!(output.contains("FA-REF-194"), "{output}");
    }
    assert_eq!(f.head(&f.group), f.group_at);
    assert_eq!(f.head(&f.parent), f.parent_at);
    assert_eq!(f.head(&f.subsidiary), f.subsidiary_at);
    assert_eq!(f.head(&f.sibling), f.sibling_at);
}
