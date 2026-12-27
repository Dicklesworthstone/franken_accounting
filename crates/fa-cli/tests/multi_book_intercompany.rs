//! Persisted cross-book intercompany selection, elimination and reversal lineage.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};
use fa_cli::verbs::registry;

#[path = "cli_support/signing_key.rs"]
mod signing_key;
use signing_key::signing_key;

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-multi-book-intercompany-cli-{}-{}",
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
        panic!("object");
    };
    if let Some((_, field)) = fields.iter_mut().find(|(field, _)| field == key) {
        *field = replacement;
    } else {
        fields.push((key.to_string(), replacement));
    }
}

fn array_mut<'a>(value: &'a mut Json, key: &str) -> &'a mut Vec<Json> {
    let Json::Obj(fields) = value else {
        panic!("object");
    };
    let Json::Arr(values) = &mut fields.iter_mut().find(|(field, _)| field == key).unwrap().1
    else {
        panic!("array");
    };
    values
}

fn member(value: &mut Json, index: usize) -> &mut Json {
    &mut array_mut(value, "members")[index]
}

fn selection(value: &mut Json, member_index: usize, pair_index: usize) -> &mut Json {
    &mut array_mut(member(value, member_index), "intercompany")[pair_index]
}

#[derive(Clone)]
struct Entry {
    vid: String,
    digest: String,
}

impl Entry {
    fn posted(value: &Json) -> Self {
        Self {
            vid: text(value, "vid").to_string(),
            digest: text(value, "entry_digest").to_string(),
        }
    }
}

struct NativeBook {
    path: PathBuf,
    entity: &'static str,
    id: String,
    evidence: String,
}

#[derive(Clone)]
struct Pair {
    key: String,
    parent: Entry,
    subsidiary: Entry,
    parent_leg: u16,
    subsidiary_leg: u16,
}

impl Pair {
    fn selector(&self, parent: bool, counterparty: &NativeBook) -> Json {
        let (local, leg, remote, remote_leg) = if parent {
            (
                &self.parent,
                self.parent_leg,
                &self.subsidiary,
                self.subsidiary_leg,
            )
        } else {
            (
                &self.subsidiary,
                self.subsidiary_leg,
                &self.parent,
                self.parent_leg,
            )
        };
        json::parse(&format!(
            r#"{{"pair_key":"{}","entry":"E:{}","entry_digest":"{}","leg":{},"counterparty_book_id":"{}","counterparty_entry":"{}","counterparty_entry_digest":"{}","counterparty_leg":{}}}"#,
            self.key, local.vid, local.digest, leg, counterparty.id,
            remote.vid, remote.digest, remote_leg,
        )).unwrap()
    }
}

struct Fixture {
    dir: PathBuf,
    group: PathBuf,
    parent: NativeBook,
    subsidiary: NativeBook,
    group_at: u64,
}

impl Fixture {
    fn new(ownership_bps: u16) -> Self {
        let dir = temporary();
        let mut f = Self {
            group: dir.join("group"),
            parent: NativeBook {
                path: dir.join("parent"),
                entity: "LOCAL-P",
                id: String::new(),
                evidence: String::new(),
            },
            subsidiary: NativeBook {
                path: dir.join("subsidiary"),
                entity: "LOCAL-S",
                id: String::new(),
                evidence: String::new(),
            },
            dir,
            group_at: 0,
        };
        f.ok(
            &f.group,
            &[
                "book",
                "create",
                "--name",
                "Intercompany group",
                "--entity",
                "P:Parent",
                "--entity",
                "S:Subsidiary",
            ],
        );
        f.parent.id = text(
            &f.ok(
                &f.parent.path,
                &[
                    "book",
                    "create",
                    "--name",
                    "Parent source",
                    "--entity",
                    "LOCAL-P:Local parent",
                ],
            ),
            "book_id",
        )
        .to_string();
        f.subsidiary.id = text(
            &f.ok(
                &f.subsidiary.path,
                &[
                    "book",
                    "create",
                    "--name",
                    "Subsidiary source",
                    "--entity",
                    "LOCAL-S:Local subsidiary",
                ],
            ),
            "book_id",
        )
        .to_string();
        for (book, name, chart) in [
            (
                &f.group,
                "group-chart.json",
                r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Intercompany receivable","type":"Asset","unit":"USD","roles":["intercompany"]},{"code":"1500","name":"Investment","type":"Asset","unit":"USD","roles":["investment_in_subsidiary"]},{"code":"2100","name":"Intercompany payable","type":"Liability","unit":"USD","roles":["intercompany"]},{"code":"3000","name":"Capital","type":"Equity","unit":"USD","roles":["contributed_capital"]},{"code":"3100","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"3200","name":"NCI","type":"Equity","unit":"USD","roles":["noncontrolling_interest"]},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"5000","name":"Expense","type":"Expense","unit":"USD"},{"code":"5900","name":"NCI income","type":"Expense","unit":"USD","roles":["noncontrolling_interest_income"]}]}"#,
            ),
            (
                &f.parent.path,
                "parent-chart.json",
                r#"{"accounts":[{"code":"P100","name":"Cash","type":"Asset","unit":"USD"},{"code":"P120","name":"Intercompany receivable","type":"Asset","unit":"USD","roles":["intercompany"]},{"code":"P150","name":"Investment","type":"Asset","unit":"USD"},{"code":"P300","name":"Capital","type":"Equity","unit":"USD"},{"code":"P310","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},{"code":"P400","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
            ),
            (
                &f.subsidiary.path,
                "subsidiary-chart.json",
                r#"{"accounts":[{"code":"S100","name":"Cash","type":"Asset","unit":"USD"},{"code":"S210","name":"Intercompany payable","type":"Liability","unit":"USD","roles":["intercompany"]},{"code":"S300","name":"Capital","type":"Equity","unit":"USD"},{"code":"S310","name":"Retained earnings","type":"Equity","unit":"USD","roles":["retained_earnings"]},{"code":"S400","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"S500","name":"Expense","type":"Expense","unit":"USD"}]}"#,
            ),
        ] {
            let path = f.file(name, chart);
            f.ok(book, &["chart", "import", &path]);
            f.ok(book, &["period", "create", "--fiscal-year", "2026"]);
            f.ok(book, &["period", "open", "FY2026-P03"]);
            f.ok(book, &["period", "open", "FY2026-P04"]);
        }
        f.parent.evidence = f.evidence(&f.parent.path, "parent-evidence.txt");
        f.subsidiary.evidence = f.evidence(&f.subsidiary.path, "subsidiary-evidence.txt");
        f.post(
            &f.parent,
            "parent-capital",
            "2026-03-01",
            &[("debit", "P100", "1000.00"), ("credit", "P300", "1000.00")],
        );
        let investment = match ownership_bps {
            10_000 => "500.00",
            8_000 => "400.00",
            _ => panic!("fixture requires 100% or 80% ownership"),
        };
        f.post(
            &f.parent,
            "parent-investment",
            "2026-03-01",
            &[
                ("debit", "P150", investment),
                ("credit", "P100", investment),
            ],
        );
        f.post(
            &f.subsidiary,
            "subsidiary-capital",
            "2026-03-01",
            &[("debit", "S100", "500.00"), ("credit", "S300", "500.00")],
        );
        f.post(
            &f.subsidiary,
            "external-subsidiary-trade",
            "2026-03-10",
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
                &format!("{ownership_bps}/10000"),
            ],
        );
        f.group_at = f.head(&f.group);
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

    fn heads(&self) -> [u64; 3] {
        [
            self.head(&self.group),
            self.head(&self.parent.path),
            self.head(&self.subsidiary.path),
        ]
    }

    fn evidence(&self, book: &Path, name: &str) -> String {
        let path = self.file(
            name,
            "Retained source evidence for native intercompany entries.",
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
        .to_string()
    }

    fn post(
        &self,
        source: &NativeBook,
        key: &str,
        date: &str,
        legs: &[(&str, &str, &str)],
    ) -> Entry {
        let legs = legs.iter().map(|(side, account, amount)| {
            format!(r#"{{"side":"{side}","account":"{account}","amount":"{amount} USD","entity":"{}"}}"#, source.entity)
        }).collect::<Vec<_>>().join(",");
        let path = self.file(&format!("{key}.json"), &format!(
            r#"{{"idempotency_key":"{key}","effective_date":"{date}","evidence":["{}"],"legs":[{legs}]}}"#,
            source.evidence,
        ));
        Entry::posted(&self.ok(&source.path, &["post", "--intent", &path]))
    }

    fn reverse(&self, source: &NativeBook, key: &str, date: &str, target: &Entry) -> Entry {
        let path = self.file(&format!("{key}.json"), &format!(
            r#"{{"class":"Reversal","reverses":"{}","reason":"DataEntryError","effective_date":"{date}","idempotency_key":"{key}"}}"#,
            target.vid,
        ));
        Entry::posted(&self.ok(&source.path, &["post", "--intent", &path]))
    }

    fn prepare_closing(&self, source: &NativeBook, routes: &[&str]) {
        self.ok(&source.path, &["period", "open", "FY2026-P12"]);
        self.ok(&source.path, &["period", "open", "FY2026-CLOSE"]);
        let mut args = vec![
            "close",
            "map",
            "--effective-from",
            "2026-01-01",
            "--key",
            "intrinsic-intercompany-closing-map",
        ];
        for route in routes {
            args.extend(["--route", *route]);
        }
        self.ok(&source.path, &args);
    }

    fn close_source(&self, source: &NativeBook, key: &str) {
        let evidence_path = self.file(
            &format!("{key}-workpaper.txt"),
            "Reproduce the complete native fiscal-year income and its retained-earnings routes.",
        );
        let evidence = self.ok(
            &source.path,
            &[
                "document",
                "add",
                &evidence_path,
                "--kind",
                "Workpaper",
                "--grade",
                "HumanUpload",
            ],
        );
        let closed = self.ok(
            &source.path,
            &[
                "close",
                "year-end",
                "--fiscal-year",
                "2026",
                "--period",
                "FY2026-CLOSE",
                "--key",
                key,
                "--evidence",
                text(&evidence, "oid"),
                "--yes",
            ],
        );
        assert_eq!(text(&closed, "class"), "Closing");
    }

    /// Plan `command`, have `approvers` approve it, and commit the plan.
    fn approved(&self, book: &Path, command: &[&str], terms: &[&str], approvers: &[&str]) -> Json {
        let name = book.file_name().unwrap().to_str().unwrap();
        let plan = self.dir.join(format!("{name}-{}.plan", command.join("-")));
        let plan = plan.to_str().unwrap();
        let planned = self.ok(book, &[command, terms, &["--plan-out", plan]].concat());
        let digest = text(&planned, "proposal_digest");
        let approvals: Vec<Json> = approvers
            .iter()
            .map(|who| {
                let key = signing_key(book, who);
                self.ok(
                    book,
                    &[
                        "approve",
                        "--proposal",
                        digest,
                        "--as",
                        who,
                        "--sign-key",
                        &key,
                    ],
                )
            })
            .collect();
        let mut commit = [command, &["--plan", plan]].concat();
        for approval in &approvals {
            commit.extend(["--approval", text(approval, "approval_vid")]);
        }
        self.ok(book, &commit)
    }

    /// 300.00 that the old system already showed on 1 January 2026.
    fn migrate_opening(&self, source: &NativeBook, debit: &str, credit: &str) -> Entry {
        let entity = source.entity;
        let paper = self.file(
            &format!("{entity}-old-system.csv"),
            &format!("{debit},300.00,\n{credit},,300.00\n"),
        );
        let old = self.ok(
            &source.path,
            &[
                "document",
                "add",
                &paper,
                "--kind",
                "Spreadsheet",
                "--grade",
                "HumanUpload",
            ],
        );
        let old = text(&old, "oid");
        let run = self.file(
            &format!("{entity}-run.json"),
            &format!(
                r#"{{"run_key":"go-live","source_system":"ledger","mode":"OpeningOnly","trial_balance":"{old}","opening_date":"2026-01-01","lines":[{{"account":"{debit}","unit":"USD","debit":"300.00"}},{{"account":"{credit}","unit":"USD","credit":"300.00"}}]}}"#
            ),
        );
        let chunk = self.file(
            &format!("{entity}-chunk.json"),
            &format!(
                r#"{{"effective_date":"2026-01-01","effective_period":"FY2026-OPEN","idempotency_key":"opening","evidence":["{old}"],"description":"Opening balances","legs":[{{"side":"debit","account":"{debit}","amount":"300.00 USD","entity":"{entity}"}},{{"side":"credit","account":"{credit}","amount":"300.00 USD","entity":"{entity}"}}]}}"#
            ),
        );
        let book = &source.path;
        self.ok(book, &["migrate", "open", "--intent", &run]);
        self.ok(book, &["period", "open", "FY2026-OPEN"]);
        self.ok(book, &["period", "soft-close", "FY2026-OPEN"]);
        let scheduled = ["--reason", "Scheduled"];
        let close = ["period", "close", "FY2026-OPEN", "--yes"];
        self.ok(book, &[&close[..], &scheduled].concat());
        let lock = ["period", "lock", "FY2026-OPEN"];
        self.approved(book, &lock, &scheduled, &["controller"]);
        let both = ["controller", "auditor"];
        let stage = ["migrate", "stage", "go-live"];
        let staged = self.approved(book, &stage, &["--intent", &chunk], &both);
        self.approved(book, &["migrate", "finalize", "go-live"], &[], &both);
        Entry::posted(&staged)
    }

    fn loan(&self) -> Pair {
        Pair {
            key: "working-capital-loan".into(),
            parent: self.post(
                &self.parent,
                "parent-loan",
                "2026-03-15",
                &[("debit", "P120", "200.00"), ("credit", "P100", "200.00")],
            ),
            subsidiary: self.post(
                &self.subsidiary,
                "subsidiary-loan",
                "2026-03-15",
                &[("debit", "S100", "200.00"), ("credit", "S210", "200.00")],
            ),
            parent_leg: 0,
            subsidiary_leg: 1,
        }
    }

    fn service(&self, parent_amount: &str, subsidiary_amount: &str, subsidiary_date: &str) -> Pair {
        Pair {
            key: "service-fee".into(),
            parent: self.post(
                &self.parent,
                "parent-fee",
                "2026-03-15",
                &[
                    ("debit", "P100", parent_amount),
                    ("credit", "P400", parent_amount),
                ],
            ),
            subsidiary: self.post(
                &self.subsidiary,
                "subsidiary-fee",
                subsidiary_date,
                &[
                    ("debit", "S500", subsidiary_amount),
                    ("credit", "S100", subsidiary_amount),
                ],
            ),
            parent_leg: 1,
            subsidiary_leg: 0,
        }
    }

    fn external_parent_sale(&self) {
        self.post(
            &self.parent,
            "external-parent-sale",
            "2026-03-16",
            &[("debit", "P100", "70.00"), ("credit", "P400", "70.00")],
        );
    }

    fn manifest(&self, period: &str, heads: [u64; 3], pairs: &[Pair]) -> Json {
        let mut input = json::parse(&format!(
            r#"{{"members":[{{"entity":"P","book":"parent","period":"{period}","known_at":{},"mapping_version":1,"accounts":{{"P100":"1000","P120":"1200","P150":"1500","P300":"3000","P310":"3100","P400":"4000"}}}},{{"entity":"S","book":"subsidiary","period":"{period}","known_at":{},"mapping_version":7,"accounts":{{"S100":"1000","S210":"2100","S300":"3000","S310":"3100","S400":"4000","S500":"5000"}}}}]}}"#,
            heads[1], heads[2],
        )).unwrap();
        set(
            member(&mut input, 0),
            "intercompany",
            Json::Arr(
                pairs
                    .iter()
                    .map(|pair| pair.selector(true, &self.subsidiary))
                    .collect(),
            ),
        );
        set(
            member(&mut input, 1),
            "intercompany",
            Json::Arr(
                pairs
                    .iter()
                    .map(|pair| pair.selector(false, &self.parent))
                    .collect(),
            ),
        );
        input
    }

    fn consolidate(&self, name: &str, period: &str, manifest: &Json) -> (i32, String) {
        let path = self.file(name, &manifest.render());
        self.run(
            &self.group,
            &[
                "consolidate",
                "--period",
                period,
                "--as-known-at",
                &self.group_at.to_string(),
                "--input",
                &path,
            ],
        )
    }

    fn report(&self, name: &str, period: &str, manifest: &Json) -> Json {
        let (exit, output) = self.consolidate(name, period, manifest);
        assert_eq!(exit, 0, "{output}");
        data(&output)
    }

    fn refused(&self, name: &str, period: &str, manifest: &Json) {
        let (exit, output) = self.consolidate(name, period, manifest);
        assert_eq!(exit, 3, "{name}: {output}");
        assert!(
            !output.contains("\"event\":\"consolidation_run\""),
            "{output}"
        );
    }
}

fn assert_line(report: &Json, statement: &str, code: &str, amount: &str) {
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

fn assert_group(
    report: &Json,
    assets: &str,
    revenue: &str,
    statement_expense: &str,
    controlling_income: &str,
    nci: &str,
) {
    assert_eq!(report.get("multi_book"), Some(&Json::Bool(true)));
    assert_eq!(report.get("functional"), Some(&Json::Bool(true)));
    assert_eq!(text(report, "base_unit"), "USD");
    assert_eq!(rows(report, "member_sources").len(), 2);
    assert_eq!(text(report, "input_digest").len(), 64);
    assert_eq!(text(report, "run_digest").len(), 64);
    for (code, amount) in [
        ("assets", assets),
        ("liabilities", "0.00 USD"),
        ("total_equity", assets),
        ("balance_check", "0.00 USD"),
    ] {
        assert_line(report, "balance_sheet", code, amount);
    }
    for (code, amount) in [
        ("revenue", revenue),
        ("expense", statement_expense),
        ("net_income", controlling_income),
    ] {
        assert_line(report, "income_statement", code, amount);
    }
    assert_eq!(
        text(
            &rows(report, "equity")[0],
            "non_controlling_interest_equity"
        ),
        nci
    );
}

fn pair<'a>(report: &'a Json, key: &str, kind: &str) -> &'a Json {
    let pair = rows(report, "intercompany_pairs")
        .iter()
        .find(|pair| text(pair, "pair_key") == key)
        .unwrap();
    assert_eq!(text(pair, "kind"), kind);
    pair
}

fn endpoint<'a>(pair: &'a Json, entity: &str) -> &'a Json {
    ["left", "right"]
        .iter()
        .map(|side| pair.get(side).unwrap())
        .find(|side| text(side, "entity") == entity)
        .unwrap()
}

fn assert_endpoint(
    actual: &Json,
    source: &NativeBook,
    root: &Entry,
    leg: u16,
    account: &str,
    nets: (&str, &str),
) {
    assert_eq!(text(actual, "book_id"), source.id);
    assert_eq!(text(actual, "entry"), root.vid);
    assert_eq!(text(actual, "entry_digest"), root.digest);
    assert_eq!(actual.get("leg"), Some(&Json::Int(i128::from(leg))));
    assert_eq!(text(actual, "account"), account);
    assert_eq!(text(actual, "functional_unit"), "USD");
    assert_eq!(text(actual, "stock_net"), nets.0);
    assert_eq!(text(actual, "income_net"), nets.1);
    assert_eq!(text(actual, "source_digest").len(), 64);
}

#[test]
fn native_intercompany_cli_eliminates_selected_legs_and_replays_independent_prefixes() {
    let f = Fixture::new(10_000);
    let loan = f.loan();
    let service = f.service("120.00", "120.00", "2026-03-15");
    f.external_parent_sale();
    let heads = f.heads();
    let manifest = f.manifest("FY2026-P03", heads, &[loan.clone(), service.clone()]);
    let report = f.report("march.json", "FY2026-P03", &manifest);
    // Revenue 170 and expense 40 remain: only the selected fee of 120 disappears.
    assert_group(
        &report,
        "1130.00 USD",
        "170.00 USD",
        "40.00 USD",
        "130.00 USD",
        "0.00 USD",
    );
    assert_eq!(rows(&report, "intercompany_pairs").len(), 2);
    let loan_report = pair(&report, &loan.key, "receivable_payable");
    assert_endpoint(
        endpoint(loan_report, "P"),
        &f.parent,
        &loan.parent,
        0,
        "P120",
        ("200.00 USD", "200.00 USD"),
    );
    assert_endpoint(
        endpoint(loan_report, "S"),
        &f.subsidiary,
        &loan.subsidiary,
        1,
        "S210",
        ("-200.00 USD", "-200.00 USD"),
    );
    let service_report = pair(&report, &service.key, "revenue_expense");
    assert_endpoint(
        endpoint(service_report, "P"),
        &f.parent,
        &service.parent,
        1,
        "P400",
        ("-120.00 USD", "-120.00 USD"),
    );
    assert_endpoint(
        endpoint(service_report, "S"),
        &f.subsidiary,
        &service.subsidiary,
        0,
        "S500",
        ("120.00 USD", "120.00 USD"),
    );
    assert_eq!(
        f.report("march-again.json", "FY2026-P03", &manifest),
        report
    );
    assert_eq!(
        f.heads(),
        heads,
        "consolidation is read-only in all three books"
    );

    // The review must preserve the exact selected posting legs. Neither
    // the other revenue on P400 nor a subsequent sale belongs to the pair.
    let review = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--input",
            "march.json",
            "--review-out",
            "pairs.review",
        ],
    );
    assert_eq!(
        review.get("intercompany_pairs"),
        report.get("intercompany_pairs")
    );
    assert_eq!(review.get("run_digest"), report.get("run_digest"));
    assert_eq!(review.get("review_verified"), Some(&Json::Bool(false)));
    let digest = text(&review, "review_digest");
    let locations = f.file(
        "pair-locations.json",
        &Json::Obj(vec![
            (f.parent.id.clone(), Json::Str("parent".into())),
            (f.subsidiary.id.clone(), Json::Str("subsidiary".into())),
        ])
        .render(),
    );

    f.post(
        &f.subsidiary,
        "later-external-sale",
        "2026-03-20",
        &[("debit", "S100", "25.00"), ("credit", "S400", "25.00")],
    );
    let later_heads = f.heads();
    let replayed = f.ok(
        &f.group,
        &[
            "consolidate",
            "--period",
            "FY2026-P03",
            "--input",
            &locations,
            "--review",
            "pairs.review",
            "--digest",
            digest,
        ],
    );
    let mut expected = review;
    set(&mut expected, "review_verified", Json::Bool(true));
    assert_eq!(
        replayed, expected,
        "all pair roots and elimination legs replay"
    );
    assert_eq!(
        f.report("march-pinned.json", "FY2026-P03", &manifest),
        report
    );
    let mut updated = manifest.clone();
    set(
        member(&mut updated, 1),
        "known_at",
        Json::Int(i128::from(later_heads[2])),
    );
    let revised = f.report("march-revised.json", "FY2026-P03", &updated);
    assert_group(
        &revised,
        "1155.00 USD",
        "195.00 USD",
        "40.00 USD",
        "155.00 USD",
        "0.00 USD",
    );
    assert_ne!(revised.get("input_digest"), report.get("input_digest"));
    assert_ne!(revised.get("run_digest"), report.get("run_digest"));
    for (entity, expected) in [("P", heads[1]), ("S", later_heads[2])] {
        let source = rows(&revised, "member_sources")
            .iter()
            .find(|source| text(source, "entity") == entity)
            .unwrap();
        assert_eq!(
            source.get("known_at"),
            Some(&Json::Int(i128::from(expected)))
        );
    }
    assert_eq!(f.heads(), later_heads);
}

#[test]
fn native_intercompany_cli_replays_reversals_without_hiding_zero_net_role_history() {
    let f = Fixture::new(10_000);
    let loan = f.loan();
    let service = f.service("120.00", "120.00", "2026-03-15");
    f.external_parent_sale();
    let march_heads = f.heads();
    let pairs = [loan.clone(), service.clone()];
    let march_manifest = f.manifest("FY2026-P03", march_heads, &pairs);
    let march = f.report("original-march.json", "FY2026-P03", &march_manifest);
    let parent_loan_reversal =
        f.reverse(&f.parent, "reverse-parent-loan", "2026-04-15", &loan.parent);
    f.reverse(
        &f.parent,
        "reverse-parent-fee",
        "2026-04-15",
        &service.parent,
    );
    let one_sided = f.manifest("FY2026-P04", f.heads(), &pairs);
    f.refused("one-sided-reversals.json", "FY2026-P04", &one_sided);
    let subsidiary_loan_reversal = f.reverse(
        &f.subsidiary,
        "reverse-subsidiary-loan",
        "2026-04-15",
        &loan.subsidiary,
    );
    f.reverse(
        &f.subsidiary,
        "reverse-subsidiary-fee",
        "2026-04-15",
        &service.subsidiary,
    );
    let april_heads = f.heads();
    let april_manifest = f.manifest("FY2026-P04", april_heads, &pairs);
    let april = f.report("april.json", "FY2026-P04", &april_manifest);
    assert_group(
        &april,
        "1130.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
    );
    let loan_report = pair(&april, &loan.key, "receivable_payable");
    assert_endpoint(
        endpoint(loan_report, "P"),
        &f.parent,
        &loan.parent,
        0,
        "P120",
        ("0.00 USD", "-200.00 USD"),
    );
    assert_endpoint(
        endpoint(loan_report, "S"),
        &f.subsidiary,
        &loan.subsidiary,
        1,
        "S210",
        ("0.00 USD", "200.00 USD"),
    );
    let service_report = pair(&april, &service.key, "revenue_expense");
    assert_endpoint(
        endpoint(service_report, "P"),
        &f.parent,
        &service.parent,
        1,
        "P400",
        ("0.00 USD", "120.00 USD"),
    );
    assert_endpoint(
        endpoint(service_report, "S"),
        &f.subsidiary,
        &service.subsidiary,
        0,
        "S500",
        ("0.00 USD", "-120.00 USD"),
    );
    assert_ne!(
        endpoint(service_report, "P").get("source_digest"),
        endpoint(pair(&march, &service.key, "revenue_expense"), "P").get("source_digest"),
    );
    assert_eq!(
        f.report("april-again.json", "FY2026-P04", &april_manifest),
        april
    );
    assert_eq!(
        f.report("original-march-again.json", "FY2026-P03", &march_manifest),
        march
    );

    // Known April reversals do not change March amounts, but their provenance is retained.
    let later_known_march = f.report(
        "march-with-later-prefixes.json",
        "FY2026-P03",
        &f.manifest("FY2026-P03", april_heads, &pairs),
    );
    assert_group(
        &later_known_march,
        "1130.00 USD",
        "170.00 USD",
        "40.00 USD",
        "130.00 USD",
        "0.00 USD",
    );
    let later_fee = pair(&later_known_march, &service.key, "revenue_expense");
    assert_endpoint(
        endpoint(later_fee, "P"),
        &f.parent,
        &service.parent,
        1,
        "P400",
        ("-120.00 USD", "-120.00 USD"),
    );
    assert_ne!(
        endpoint(later_fee, "P").get("source_digest"),
        endpoint(pair(&march, &service.key, "revenue_expense"), "P").get("source_digest"),
    );

    // IC-role gross debit and credit activity still requires the loan's root selection.
    let omitted = f.manifest("FY2026-P04", april_heads, std::slice::from_ref(&service));
    f.refused("omitted-zero-net-loan.json", "FY2026-P04", &omitted);
    let mut selected_reversal = loan.clone();
    selected_reversal.parent = parent_loan_reversal;
    selected_reversal.subsidiary = subsidiary_loan_reversal;
    let reversal_roots = f.manifest("FY2026-P04", april_heads, &[selected_reversal, service]);
    f.refused("reversal-is-not-root.json", "FY2026-P04", &reversal_roots);
    assert_eq!(f.heads(), april_heads);
}

/// The subsidiary pays its loan back. The refusal names the leg of the payment
/// that no pair covers, and that pair is all the report still needs.
#[test]
fn native_intercompany_cli_names_the_posting_that_no_pair_covers() {
    let f = Fixture::new(10_000);
    let loan = f.loan();
    let repayment = Pair {
        key: "loan-repaid".into(),
        parent: f.post(
            &f.parent,
            "parent-repaid",
            "2026-04-10",
            &[("debit", "P100", "200.00"), ("credit", "P120", "200.00")],
        ),
        subsidiary: f.post(
            &f.subsidiary,
            "subsidiary-repaid",
            "2026-04-10",
            &[("debit", "S210", "200.00"), ("credit", "S100", "200.00")],
        ),
        parent_leg: 1,
        subsidiary_leg: 0,
    };
    let heads = f.heads();
    let unnamed = f.manifest("FY2026-P04", heads, std::slice::from_ref(&loan));
    let (exit, output) = f.consolidate("payment-not-named.json", "FY2026-P04", &unnamed);
    assert_eq!(exit, 3, "{output}");
    let missing = format!(
        r#""entry":"{}","entry_digest":"{}","leg":1}}"#,
        repayment.parent.vid, repayment.parent.digest
    );
    let said = data(&output);
    assert!(text(&said, "fix").contains(&missing), "{output}");
    // The member's own chart asks for pairs, so another mapping would not do.
    let role = "`fa chart role <account> intercompany --remove`";
    assert!(text(&said, "fix").contains(role), "{output}");

    let named = f.manifest("FY2026-P04", heads, &[loan, repayment]);
    assert_group(
        &f.report("payment-named.json", "FY2026-P04", &named),
        "1060.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
    );

    // Nothing inside the group: the investment is mapped to the wrong account.
    let mut mistaken = named;
    let accounts =
        r#"{"P100":"1000","P120":"1200","P150":"1200","P300":"3000","P310":"3100","P400":"4000"}"#;
    set(
        member(&mut mistaken, 0),
        "accounts",
        json::parse(accounts).unwrap(),
    );
    let (exit, output) = f.consolidate("wrong-mapping.json", "FY2026-P04", &mistaken);
    assert_eq!(exit, 3, "{output}");
    let said = data(&output);
    assert!(text(&said, "message").contains("member P: "), "{output}");
    assert!(text(&said, "fix").contains("map account P150"), "{output}");
}

/// A loan inside the group that came in with both members' opening balances. No
/// pair can name it, and the refusal says the way out: an entry in each book
/// moves it to a new account, the two new legs are the pair, and the old account
/// stops being an intercompany one, in the member's chart and in the mapping.
/// Neither of the last two is enough alone.
#[test]
fn native_intercompany_cli_pairs_a_migrated_balance_that_moved_to_a_new_account() {
    let mut f = Fixture::new(10_000);
    let old_payables = f.file(
        "old-payables.json",
        r#"{"code":"2900","name":"Other liabilities","type":"Liability","unit":"USD"}"#,
    );
    f.ok(
        &f.group,
        &["chart", "open", &old_payables, "--opened", "2026-01-01"],
    );
    f.group_at = f.head(&f.group);
    let refused = |name: &str, input: &Json, message: &str, fixes: &[&str]| {
        let (exit, output) = f.consolidate(name, "FY2026-P04", input);
        assert_eq!(exit, 3, "{output}");
        let said = data(&output);
        assert!(text(&said, "message").contains(message), "{output}");
        for needle in fixes {
            assert!(text(&said, "fix").contains(needle), "{needle}: {output}");
        }
    };
    let opening = Pair {
        key: "opening-loan".into(),
        parent: f.migrate_opening(&f.parent, "P120", "P300"),
        subsidiary: f.migrate_opening(&f.subsidiary, "S100", "S210"),
        parent_leg: 0,
        subsidiary_leg: 1,
    };
    let remove = "`fa chart role <account> intercompany --remove`";
    let way_out = [
        "move the balance by an ordinary entry, dated no later than the last day of this period",
        "to a new account with the role intercompany",
        remove,
    ];
    let migrated = "came in with the opening balances, and no pair can name it";
    let unnamed = f.manifest("FY2026-P04", f.heads(), &[]);
    refused("not-named.json", &unnamed, migrated, &way_out);
    let named = f.manifest("FY2026-P04", f.heads(), &[opening]);
    refused("named.json", &named, migrated, &way_out);

    let mut moved = Vec::new();
    for (book, account, kind, legs) in [
        (
            &f.parent,
            "P121",
            "Asset",
            [("debit", "P121", "300.00"), ("credit", "P120", "300.00")],
        ),
        (
            &f.subsidiary,
            "S211",
            "Liability",
            [("debit", "S210", "300.00"), ("credit", "S211", "300.00")],
        ),
    ] {
        let path = f.file(
            &format!("{account}.json"),
            &format!(
                r#"{{"code":"{account}","name":"By agreement","type":"{kind}","unit":"USD","roles":["intercompany"]}}"#
            ),
        );
        f.ok(
            &book.path,
            &["chart", "open", &path, "--opened", "2026-04-01"],
        );
        moved.push(f.post(book, &format!("move-to-{account}"), "2026-04-02", &legs));
    }
    let subsidiary = moved.pop().unwrap();
    let agreed = Pair {
        key: "loan-by-agreement".into(),
        parent: moved.pop().unwrap(),
        subsidiary,
        parent_leg: 0,
        subsidiary_leg: 1,
    };
    let manifest = |old_receivable: &str, old_payable: &str| {
        let mut input = f.manifest("FY2026-P04", f.heads(), std::slice::from_ref(&agreed));
        for (index, accounts) in [
            format!(
                r#"{{"P100":"1000","P120":"{old_receivable}","P121":"1200","P150":"1500","P300":"3000","P310":"3100","P400":"4000"}}"#
            ),
            format!(
                r#"{{"S100":"1000","S210":"{old_payable}","S211":"2100","S300":"3000","S310":"3100","S400":"4000","S500":"5000"}}"#
            ),
        ]
        .into_iter()
        .enumerate()
        {
            set(
                member(&mut input, index),
                "accounts",
                json::parse(&accounts).unwrap(),
            );
        }
        input
    };
    let only_mapped = manifest("1000", "2900");
    refused("only-mapped.json", &only_mapped, migrated, &[remove]);
    for (book, account) in [(&f.parent, "P120"), (&f.subsidiary, "S210")] {
        f.ok(
            &book.path,
            &["chart", "role", account, "intercompany", "--remove"],
        );
    }
    let only_the_role = manifest("1200", "2100");
    let map = ["map account P120 to a group account without an intercompany role"];
    refused("only-the-role.json", &only_the_role, migrated, &map);
    assert_group(
        &f.report("moved.json", "FY2026-P04", &manifest("1000", "2900")),
        "1360.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
    );
}

#[test]
fn native_intercompany_cli_names_the_member_whose_retained_earnings_are_unmarked() {
    let f = Fixture::new(10_000);
    let service = f.service("120.00", "120.00", "2026-03-15");
    f.prepare_closing(&f.parent, &["P400:P310"]);
    f.prepare_closing(&f.subsidiary, &["S400:S310", "S500:S310"]);
    f.close_source(&f.parent, "close-parent-income");
    let role = ["chart", "role", "P310", "retained_earnings"];
    f.ok(&f.parent.path, &[&role[..], &["--remove"]].concat());
    let unmarked = f.manifest("FY2026-P12", f.heads(), std::slice::from_ref(&service));
    let (exit, output) = f.consolidate("unmarked.json", "FY2026-P12", &unmarked);
    assert_eq!(exit, 3, "{output}");
    let said = data(&output);
    let message = text(&said, "message");
    assert!(message.starts_with("member P: "), "{output}");
    let command = "`fa chart role <account> retained_earnings`";
    assert!(text(&said, "fix").contains(command), "{output}");

    // Two marked accounts are one too many, and the refusal says how to take
    // the role from one of them.
    f.ok(&f.parent.path, &role);
    let other = ["chart", "role", "P300", "retained_earnings"];
    f.ok(&f.parent.path, &other);
    let twice = f.manifest("FY2026-P12", f.heads(), std::slice::from_ref(&service));
    let (exit, output) = f.consolidate("marked-twice.json", "FY2026-P12", &twice);
    assert_eq!(exit, 3, "{output}");
    let said = data(&output);
    assert!(text(&said, "message").starts_with("member P: "), "{output}");
    let command = "`fa chart role <account> retained_earnings --remove`";
    assert!(text(&said, "fix").contains(command), "{output}");

    f.ok(&f.parent.path, &[&other[..], &["--remove"]].concat());
    let marked = f.manifest("FY2026-P12", f.heads(), std::slice::from_ref(&service));
    let report = f.report("marked.json", "FY2026-P12", &marked);
    let parent = endpoint(pair(&report, &service.key, "revenue_expense"), "P");
    let closed = parent.get("closing").unwrap();
    assert_eq!(text(closed, "retained_earnings_account"), "P310");
}

#[test]
fn native_intercompany_cli_refuses_unreciprocated_forged_and_reused_endpoints() {
    let f = Fixture::new(10_000);
    let before_loan = f.heads();
    let baseline = f.report(
        "without-intercompany.json",
        "FY2026-P03",
        &f.manifest("FY2026-P03", before_loan, &[]),
    );
    assert!(rows(&baseline, "intercompany_pairs").is_empty());
    let loan = f.loan();
    let heads = f.heads();
    let valid = f.manifest("FY2026-P03", heads, std::slice::from_ref(&loan));
    assert_group(
        &f.report("valid-loan.json", "FY2026-P03", &valid),
        "1060.00 USD",
        "100.00 USD",
        "40.00 USD",
        "60.00 USD",
        "0.00 USD",
    );
    let mut missing_side = valid.clone();
    set(
        member(&mut missing_side, 1),
        "intercompany",
        Json::Arr(Vec::new()),
    );
    f.refused("missing-counterpart.json", "FY2026-P03", &missing_side);

    let mut wrong_book = valid.clone();
    set(
        selection(&mut wrong_book, 0, 0),
        "counterparty_book_id",
        Json::Str(f.parent.id.clone()),
    );
    f.refused("wrong-counterparty-book.json", "FY2026-P03", &wrong_book);

    let mut wrong_digest = valid.clone();
    set(
        selection(&mut wrong_digest, 0, 0),
        "entry_digest",
        Json::Str("00".repeat(32)),
    );
    f.refused("wrong-native-digest.json", "FY2026-P03", &wrong_digest);

    let mut wrong_counterpart_digest = valid.clone();
    set(
        selection(&mut wrong_counterpart_digest, 0, 0),
        "counterparty_entry_digest",
        Json::Str("00".repeat(32)),
    );
    f.refused(
        "wrong-counterpart-digest.json",
        "FY2026-P03",
        &wrong_counterpart_digest,
    );

    let mut wrong_ordinal = valid.clone();
    set(
        selection(&mut wrong_ordinal, 0, 0),
        "counterparty_leg",
        Json::Int(0),
    );
    f.refused("wrong-counterpart-leg.json", "FY2026-P03", &wrong_ordinal);

    let mut reused = valid.clone();
    for index in 0..2 {
        let mut duplicate = selection(&mut reused, index, 0).clone();
        set(
            &mut duplicate,
            "pair_key",
            Json::Str("same-root-another-key".into()),
        );
        array_mut(member(&mut reused, index), "intercompany").push(duplicate);
    }
    let (exit, output) = f.consolidate("reused-native-root.json", "FY2026-P03", &reused);
    assert_eq!(exit, 2, "{output}");
    assert!(output.contains("entry/leg"), "{output}");
    assert!(
        !output.contains("\"event\":\"consolidation_run\""),
        "{output}"
    );

    let mut future_root = valid.clone();
    set(
        member(&mut future_root, 0),
        "known_at",
        Json::Int(i128::from(before_loan[1])),
    );
    f.refused(
        "entry-after-selected-prefix.json",
        "FY2026-P03",
        &future_root,
    );
    assert_eq!(
        f.heads(),
        heads,
        "invalid selections publish no accounting changes"
    );
}

#[test]
fn native_intercompany_cli_accepts_identity_only_and_refuses_asserted_amounts_or_kind() {
    let f = Fixture::new(10_000);
    let service = f.service("120.00", "120.00", "2026-03-15");
    let heads = f.heads();
    let valid = f.manifest("FY2026-P03", heads, &[service]);
    assert_group(
        &f.report("identity-only.json", "FY2026-P03", &valid),
        "1060.00 USD",
        "100.00 USD",
        "40.00 USD",
        "60.00 USD",
        "0.00 USD",
    );
    for (field, value) in [
        ("amount", "120.00 USD"),
        ("stock_net", "-120.00 USD"),
        ("income_net", "-120.00 USD"),
        ("kind", "revenue_expense"),
    ] {
        let mut forged = valid.clone();
        set(selection(&mut forged, 0, 0), field, Json::Str(value.into()));
        let (exit, output) = f.consolidate(&format!("forged-{field}.json"), "FY2026-P03", &forged);
        assert_eq!(exit, 2, "{field}: {output}");
        assert!(output.contains(field), "{output}");
    }
    assert_eq!(f.heads(), heads);
}

#[test]
fn native_intercompany_cli_refuses_real_amount_residuals_and_period_activity_mismatches() {
    let f = Fixture::new(10_000);
    let service = f.service("120.00", "119.99", "2026-03-15");
    let heads = f.heads();
    let mismatch = f.manifest("FY2026-P03", heads, &[service]);
    f.refused("one-cent-residual.json", "FY2026-P03", &mismatch);
    assert_eq!(f.heads(), heads);

    let g = Fixture::new(10_000);
    let service = g.service("120.00", "120.00", "2026-04-15");
    let heads = g.heads();
    // End stocks match in April, but the parent booked March revenue and the
    // subsidiary booked April expense; a stock-only match cannot erase the timing gap.
    let wrong_period = g.manifest("FY2026-P04", heads, &[service]);
    g.refused(
        "matching-stock-different-activity.json",
        "FY2026-P04",
        &wrong_period,
    );
    assert_eq!(g.heads(), heads);
}

#[test]
fn native_intercompany_cli_preserves_minority_loss_allocation_before_fee_elimination() {
    let f = Fixture::new(8_000);
    let service = f.service("120.00", "120.00", "2026-03-15");
    let heads = f.heads();
    let manifest = f.manifest("FY2026-P03", heads, &[service]);
    let report = f.report("eighty-percent-fee.json", "FY2026-P03", &manifest);
    // Subsidiary income is 100 - 40 - 120 = -60. Its minority share is -12:
    // external group earnings 60 split into controlling 72 and minority -12.
    // External expense remains 40. The rendered Expense subtotal includes the
    // NCI loss credit of 12, so it is 28 and net_income is controlling income 72.
    assert_group(
        &report,
        "1160.00 USD",
        "100.00 USD",
        "28.00 USD",
        "72.00 USD",
        "88.00 USD",
    );
    assert_eq!(
        text(&rows(&report, "equity")[0], "controlling_interest_equity"),
        "1072.00 USD"
    );
    let nci_legs: Vec<_> = rows(&report, "income_eliminations")
        .iter()
        .flat_map(|entry| rows(entry, "legs"))
        .filter(|leg| text(leg, "code") == "5900")
        .collect();
    assert_eq!(nci_legs.len(), 1);
    assert_eq!(text(nci_legs[0], "debits"), "0.00 USD");
    assert_eq!(text(nci_legs[0], "credits"), "12.00 USD");
    assert_eq!(rows(&report, "intercompany_pairs").len(), 1);
    assert_eq!(
        f.report("eighty-percent-fee-again.json", "FY2026-P03", &manifest),
        report
    );
    assert_eq!(f.heads(), heads);
}

#[test]
fn native_intercompany_cli_follows_intrinsic_closing_and_later_economic_reversals() {
    let f = Fixture::new(8_000);
    let service = f.service("120.00", "120.00", "2026-03-15");
    f.prepare_closing(&f.parent, &["P400:P310"]);
    f.prepare_closing(&f.subsidiary, &["S400:S310", "S500:S310"]);
    let before = f.heads();
    let before_input = f.manifest("FY2026-P12", before, std::slice::from_ref(&service));
    let unclosed = f.report("unclosed-december.json", "FY2026-P12", &before_input);
    assert_group(
        &unclosed,
        "1160.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "88.00 USD",
    );

    f.close_source(&f.parent, "close-parent-income");
    let parent_heads = f.heads();
    let parent_input = f.manifest("FY2026-P12", parent_heads, std::slice::from_ref(&service));
    let parent_closed = f.report("parent-closed.json", "FY2026-P12", &parent_input);
    assert_group(
        &parent_closed,
        "1160.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "88.00 USD",
    );
    let selected = pair(&parent_closed, &service.key, "revenue_expense");
    let parent = endpoint(selected, "P");
    let subsidiary = endpoint(selected, "S");
    assert_eq!(text(parent, "stock_net"), "0.00 USD");
    assert_eq!(text(parent, "income_net"), "0.00 USD");
    let closed = parent.get("closing").unwrap();
    assert_eq!(text(closed, "retained_earnings_account"), "P310");
    assert_eq!(text(closed, "closed_net"), "-120.00 USD");
    assert_eq!(text(closed, "current_closed_net"), "0.00 USD");
    assert_eq!(text(subsidiary, "stock_net"), "120.00 USD");
    assert_eq!(subsidiary.get("closing"), Some(&Json::Null));
    let elimination = rows(&parent_closed, "eliminations")
        .iter()
        .find(|entry| text(entry, "code").starts_with("ELIM-IC-STOCK-service-fee-"))
        .unwrap();
    let mut accounts: Vec<_> = rows(elimination, "legs")
        .iter()
        .map(|leg| text(leg, "code"))
        .collect();
    accounts.sort_unstable();
    assert_eq!(accounts, ["3100", "5000"]);

    f.close_source(&f.subsidiary, "close-subsidiary-income");
    let closed_heads = f.heads();
    let closed_input = f.manifest("FY2026-P12", closed_heads, std::slice::from_ref(&service));
    let both_closed = f.report("both-closed.json", "FY2026-P12", &closed_input);
    assert_group(
        &both_closed,
        "1160.00 USD",
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        "88.00 USD",
    );
    let selected = pair(&both_closed, &service.key, "revenue_expense");
    let subsidiary = endpoint(selected, "S");
    assert_eq!(text(subsidiary, "stock_net"), "0.00 USD");
    let closed = subsidiary.get("closing").unwrap();
    assert_eq!(text(closed, "retained_earnings_account"), "S310");
    assert_eq!(text(closed, "closed_net"), "120.00 USD");
    assert_eq!(text(closed, "current_closed_net"), "0.00 USD");
    assert_eq!(
        f.report("both-closed-replay.json", "FY2026-P12", &closed_input),
        both_closed,
    );
    assert_eq!(
        f.report("parent-closed-replay.json", "FY2026-P12", &parent_input),
        parent_closed,
    );
    assert_eq!(
        f.report("before-closing-replay.json", "FY2026-P12", &before_input),
        unclosed,
    );
    assert_eq!(
        f.heads(),
        closed_heads,
        "source preparation and reporting are reads"
    );

    // Each original fee has net-zero lifetime activity after reversal, but its
    // old retained contribution and new nominal reversal both still exist.
    f.reverse(
        &f.parent,
        "return-parent-fee",
        "2026-12-20",
        &service.parent,
    );
    f.reverse(
        &f.subsidiary,
        "return-subsidiary-fee",
        "2026-12-20",
        &service.subsidiary,
    );
    let reversed_heads = f.heads();
    let reversed_input = f.manifest("FY2026-P12", reversed_heads, std::slice::from_ref(&service));
    let reversed = f.report("reversed-after-closing.json", "FY2026-P12", &reversed_input);
    assert_group(
        &reversed,
        "1160.00 USD",
        "0.00 USD",
        "24.00 USD",
        "-24.00 USD",
        "112.00 USD",
    );
    let selected = pair(&reversed, &service.key, "revenue_expense");
    assert_eq!(text(endpoint(selected, "P"), "stock_net"), "120.00 USD");
    assert_eq!(text(endpoint(selected, "S"), "stock_net"), "-120.00 USD");
    let elimination = rows(&reversed, "eliminations")
        .iter()
        .find(|entry| text(entry, "code").starts_with("ELIM-IC-STOCK-service-fee-"))
        .unwrap();
    assert_eq!(rows(elimination, "legs").len(), 4);
    assert_eq!(
        f.report(
            "reversed-after-closing-replay.json",
            "FY2026-P12",
            &reversed_input
        ),
        reversed,
    );
    assert_eq!(
        f.report(
            "retained-original-closing.json",
            "FY2026-P12",
            &closed_input
        ),
        both_closed,
    );
    assert_eq!(f.heads(), reversed_heads);
}
