//! Real CLI revaluation retains its closing evidence and portable proposal,
//! posts only cumulative functional deltas, and rejects stale or unauthorized
//! source reads before publishing an adjustment.

#![forbid(unsafe_code)]

#[path = "fx_revaluation/settlement.rs"]
mod settlement;
#[path = "cli_support/signing_key.rs"]
mod signing_key;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa::{Book, BookKeys, Entropy, PostIntent, PostPlan};
use fa_cli::json::{self, Json};
use fa_journal::refusal::code;
use fa_model::entry::FX_REVALUATION_EXTENSION;
use fa_model::{Entry, EntryClass, FxRevaluationBasis};
use fa_money::{Amount, Side, UnitRegistry};
use fgdb_types::VId;

const PERIOD: &str = "FY2026-P01";

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn integer(value: &Json, key: &str) -> i128 {
    match value.get(key).expect(key) {
        Json::Int(value) => *value,
        other => panic!("{key} is not an integer: {other:?}"),
    }
}

/// A replayed close rehearsal is the recorded one, field for field, but for
/// `waiting_reversals`. That list is read from the journal of the day the
/// rehearsal runs, so a replay states null there, never an empty list.
#[track_caller]
fn assert_rehearsal_replays(replay: &Json, review: &Json) {
    let certified = |value: &Json| {
        let Json::Obj(fields) = data(value) else {
            panic!("expected a rehearsal: {value:?}");
        };
        let mut fields = fields.clone();
        fields.retain(|(key, _)| key != "waiting_reversals");
        fields
    };
    assert!(rows(data(review), "waiting_reversals").is_empty());
    assert_eq!(data(replay).get("waiting_reversals"), Some(&Json::Null));
    assert_eq!(certified(replay), certified(review));
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn run_many(book: &Path, args: &[&str], stdin: Option<&[u8]>) -> (i32, Vec<Json>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run fa");
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let registry = fa_cli::verbs::registry().unwrap();
    let events: Vec<_> = stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error}\n{stdout}\n{stderr}"));
            json::parse(line).unwrap()
        })
        .collect();
    assert!(!events.is_empty(), "{args:?}: {stderr}");
    (output.status.code().unwrap(), events)
}

fn run(book: &Path, args: &[&str], stdin: Option<&[u8]>) -> (i32, Json) {
    let (status, mut events) = run_many(book, args, stdin);
    assert_eq!(events.len(), 1, "{args:?}: {events:?}");
    (status, events.pop().unwrap())
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run(book, args, None);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn head(book: &Path) -> i128 {
    let info = ok(book, &["book", "info"]);
    integer(info.get("coordinate").unwrap(), "known_at")
}

fn fx_agent(f: &Fixture, grants: &[&str], args: &[&str]) -> (u8, Json) {
    fx_agent_with_input(f, grants, args, None)
}

fn fx_agent_with_input(
    f: &Fixture,
    grants: &[&str],
    args: &[&str],
    input: Option<&str>,
) -> (u8, Json) {
    let (status, mut events) = fx_agent_many_with_input(f, grants, args, input);
    assert_eq!(events.len(), 1, "args={args:?}: {events:?}");
    (status, events.pop().unwrap())
}

fn fx_agent_many_with_input(
    f: &Fixture,
    grants: &[&str],
    args: &[&str],
    input: Option<&str>,
) -> (u8, Vec<Json>) {
    let authority = fa_cli::authority::LaunchAuthority::new(
        f.book.clone(),
        None,
        "fx-agent",
        fa_cli::authority::LaunchProfile::Agent,
        grants,
    )
    .expect("fixed FX Agent authority");
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--json".into());
    let (status, output) = fa_cli::entry::fa_with_authority(
        &argv,
        fa_cli::cli::Files {
            cwd: None,
            stdin: input.map_or(fa_cli::cli::Stdin::Missing, |text| {
                fa_cli::cli::Stdin::Forwarded(text.as_bytes().to_vec())
            }),
        },
        &authority,
        true,
    );
    let registry = fa_cli::verbs::registry().expect("registry");
    let events = output
        .stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .expect("registered FX Agent result");
            let event = json::parse(line).expect("robot line");
            assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
            event
        })
        .collect();
    (status, events)
}

fn agent_ok(f: &Fixture, args: &[&str]) -> Json {
    let (status, event) = fx_agent(f, &["read", "post"], args);
    assert_eq!(status, 0, "args={args:?}: {}", event.render());
    event
}

/// AccessEvents recorded after `since` (fa-7dw): a read-only token's command
/// records one before it observes the book, refused or not.
fn access_events_since(book: &Path, since: i128) -> i128 {
    let log = ok(book, &["access", "log", "--since", &since.to_string()]);
    integer(log.get("data").unwrap(), "count")
}

fn leg_nets(review: &Json) -> BTreeMap<String, i128> {
    let units = UnitRegistry::embedded().unwrap();
    let mut nets = BTreeMap::<String, i128>::new();
    for leg in rows(data(review), "legs") {
        let amount = Amount::parse(text(leg, "amount"), &units).unwrap();
        assert_eq!(amount.unit, units.lookup("USD").unwrap());
        let signed = match text(leg, "side") {
            "debit" => amount.mantissa,
            "credit" => -amount.mantissa,
            side => panic!("unexpected side {side}"),
        };
        let net = nets.entry(text(leg, "account").into()).or_default();
        *net = net.checked_add(signed).unwrap();
    }
    nets
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
    routes: Json,
}

impl Fixture {
    fn new() -> Self {
        Self::with_entities(&[])
    }

    fn with_entities(entities: &[&str]) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-fx-revaluation-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create retained fixture {}: {error}", dir.display()),
            }
        };
        let book = dir.join("book");
        let mut create = vec!["book", "create", "--name", "Retained FX closing"];
        for entity in entities {
            create.extend(["--entity", entity]);
        }
        ok(&book, &create);
        let chart = dir.join("chart.json");
        std::fs::write(&chart, r#"{"accounts":[
            {"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},
            {"code":"1290","name":"Receivable Valuation","type":"Asset","unit":"USD"},
            {"code":"1500","name":"Equipment","type":"Asset","unit":"USD"},
            {"code":"1590","name":"Accumulated Depreciation","type":"Asset","normal_balance":"credit","unit":"USD"},
            {"code":"2200","name":"EUR Payable","type":"Liability","unit":"EUR"},
            {"code":"2290","name":"Payable Valuation","type":"Liability","unit":"USD"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
            {"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
            {"code":"4700","name":"Unrealized Gain","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"EUR Expense","type":"Expense","unit":"EUR"},
            {"code":"6500","name":"Depreciation Expense","type":"Expense","unit":"USD"},
            {"code":"6700","name":"Unrealized Loss","type":"Expense","unit":"USD"}
        ]}"#).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        ok(&book, &["period", "open", PERIOD]);
        let source = dir.join("invoices.txt");
        std::fs::write(&source, "Retained customer and supplier invoices.").unwrap();
        let evidence = ok(
            &book,
            &[
                "document",
                "add",
                source.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let routes = ok(
            &book,
            &[
                "fx",
                "routes",
                "set",
                "--route",
                "1200:1290:4700",
                "--route",
                "2200:2290:6700",
                "--effective-from",
                "2026-01-01",
                "--key",
                "monetary-exposure-routes",
                "--yes",
            ],
        );
        assert_eq!(text(&routes, "event"), "fx_routes_recorded");
        assert_eq!(integer(data(&routes), "routes"), 2);
        Self {
            dir,
            book,
            evidence: text(data(&evidence), "oid").into(),
            routes,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn rate(&self, name: &str, purpose: &str, date: &str, numerator: u32, rounding: &str) -> Json {
        let path = self.file(
            &format!("{name}-rate.json"),
            &format!(r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"10","rounding":"{rounding}","as_of":"{date}","retrieved_at_ns":1767571200000000000,"purpose":"{purpose}","source":"retained {name}"}}"#),
        );
        let added = ok(&self.book, &["fx", "rate", "add", "--from-json", &path]);
        assert_eq!(text(&added, "event"), "fx_rate_added");
        assert_eq!(text(data(&added), "grade"), "HumanUpload");
        added
    }

    fn closing_rate(&self, numerator: u32) -> Json {
        self.rate(
            &format!("closing-{numerator}"),
            "period_close",
            "2026-01-31",
            numerator,
            "HalfEven",
        )
    }

    fn post_source(&self, key: &str, liability: bool, amount: &str) -> Json {
        self.post_source_for(key, liability, amount, None)
    }

    fn post_source_for(
        &self,
        key: &str,
        liability: bool,
        amount: &str,
        entity: Option<&str>,
    ) -> Json {
        let rate = self.rate(key, "spot_close", "2026-01-05", 11, "HalfEven");
        let oid = text(data(&rate), "oid");
        let (debit, credit) = if liability {
            ("6000", "2200")
        } else {
            ("1200", "4000")
        };
        let entity = entity.map_or(String::new(), |entity| format!(",\"entity\":\"{entity}\""));
        let path = self.file(
            &format!("{key}.json"),
            &format!(r#"{{"effective_date":"2026-01-05","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} EUR"{entity}}},{{"side":"credit","account":"{credit}","amount":"{amount} EUR"{entity}}}],"fx":{{"law":"SpotClose","rates":["D:{oid}"]}}}}"#),
        );
        ok(
            &self.book,
            &[
                "post",
                "--intent",
                &path,
                "--evidence",
                &self.evidence,
                "--yes",
            ],
        )
    }

    fn review(&self, key: &str, account: &str, rate: &str) -> Json {
        ok(
            &self.book,
            &[
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                account,
                "--rate",
                rate,
                "--key",
                key,
                "--review-only",
            ],
        )
    }

    fn save_review(&self, key: &str, account: &str, rate: &str) -> (String, Json) {
        let path = self.path(&format!("{key}.review"));
        let reviewed = ok(
            &self.book,
            &[
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                account,
                "--rate",
                rate,
                "--key",
                key,
                "--review-out",
                &path,
            ],
        );
        (path, reviewed)
    }

    fn save_plan(&self, key: &str, review: &str, digest: &str) -> String {
        let path = self.path(&format!("{key}.plan"));
        let planned = ok(
            &self.book,
            &[
                "fx",
                "revalue",
                "--review",
                review,
                "--digest",
                digest,
                "--dry-run",
                "--plan-out",
                &path,
            ],
        );
        assert_eq!(text(&planned, "event"), "plan");
        path
    }

    fn commit(&self, plan: &str) -> Json {
        ok(
            &self.book,
            &["commit", "--plan", plan, "--grant", "read", "--yes"],
        )
    }

    fn entry(&self, vid: &str) -> Entry {
        let keys = BookKeys::load(&self.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&self.book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
        book.read_entry(&read_cap, VId(u128::from_str_radix(vid, 16).unwrap()))
            .unwrap()
            .unwrap()
            .unwrap()
            .0
    }
}

#[test]
fn close_fx_rates_require_every_account_and_entity_at_one_recorded_prefix() {
    let f = Fixture::with_entities(&["A:Alpha", "B:Beta"]);
    f.post_source_for("asset-a", false, "100.00", Some("A"));
    f.post_source_for("asset-b", false, "75.00", Some("B"));
    f.post_source_for("liability-a", true, "50.00", Some("A"));
    let spot = f.rate("wrong-purpose", "spot_close", "2026-01-31", 12, "HalfEven");
    let rate_unchanged = f.closing_rate(11);
    let rate_changed = f.closing_rate(12);
    let at = head(&f.book).to_string();
    let request = [
        "close",
        "fx-rates",
        "--period",
        PERIOD,
        "--as-known-at",
        &at,
    ];
    let inventory = ok(&f.book, &request);
    assert_eq!(text(&inventory, "event"), "close_fx_rates");
    assert_eq!(data(&inventory).get("prepared"), Some(&Json::Bool(false)));
    assert_eq!(text(data(&inventory), "closing_date"), "2026-01-31");
    let scopes = rows(data(&inventory), "scopes");
    assert_eq!(scopes.len(), 3);
    let assets: Vec<_> = scopes
        .iter()
        .filter(|row| text(row, "account") == "1200")
        .collect();
    assert_eq!(assets.len(), 2);
    assert_ne!(text(assets[0], "entity"), text(assets[1], "entity"));
    assert!(scopes.iter().all(|row| {
        text(row, "unit") == "EUR" && row.get("rate_document") == Some(&Json::Null)
    }));
    let rate_binding = |row: &Json, rate: &Json| {
        format!(
            "{}/{}=D:{}",
            text(row, "account_vid"),
            text(row, "entity"),
            text(data(rate), "oid")
        )
    };
    let selections: Vec<_> = scopes
        .iter()
        .map(|row| {
            let rate = if row == assets[0] {
                &rate_unchanged
            } else {
                &rate_changed
            };
            rate_binding(row, rate)
        })
        .collect();
    let prepare = |bindings: &[&str]| {
        let mut args = request.to_vec();
        for binding in bindings {
            args.extend(["--rate-binding", binding]);
        }
        run(&f.book, &args, None)
    };
    let sorted: Vec<_> = selections.iter().map(String::as_str).collect();
    let (status, prepared) = prepare(&sorted);
    assert_eq!(status, 0, "{}", prepared.render());
    assert_eq!(data(&prepared).get("prepared"), Some(&Json::Bool(true)));
    let results = rows(data(&prepared), "scopes");
    assert_eq!(results.len(), scopes.len());
    for (row, expected) in results.iter().zip(scopes) {
        assert_eq!(text(row, "account_vid"), text(expected, "account_vid"));
        assert_eq!(text(row, "entity"), text(expected, "entity"));
        assert_eq!(text(row, "source_digest").len(), 64);
    }
    assert_eq!(
        results
            .iter()
            .filter(|row| row.get("noop") == Some(&Json::Bool(true)))
            .count(),
        1
    );
    let payable = results
        .iter()
        .find(|row| text(row, "account") == "2200")
        .unwrap();
    assert_eq!(text(payable, "delta"), "-5.00 USD");
    assert_eq!(prepare(&[sorted[0], sorted[1]]).0, 2);
    assert_eq!(prepare(&[sorted[0], sorted[0], sorted[2]]).0, 2);
    let surplus = format!("{:032x}=D:{}", 1, text(data(&rate_changed), "oid"));
    assert_eq!(prepare(&[sorted[0], sorted[1], sorted[2], &surplus]).0, 2);
    assert_eq!(
        prepare(&[&rate_binding(&scopes[0], &spot), sorted[1], sorted[2]]).0,
        2
    );

    let late_rate = f.closing_rate(13);
    f.post_source_for("late-asset-b", false, "1.00", Some("B"));
    let before = head(&f.book);
    let (status, refused) = prepare(&[&rate_binding(&scopes[0], &late_rate), sorted[1], sorted[2]]);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), code::EVIDENCE_UNKNOWN);
    let (status, replayed) = prepare(&[sorted[2], sorted[1], sorted[0]]);
    assert_eq!(status, 0, "{}", replayed.render());
    assert_eq!(data(&replayed), data(&prepared));
    assert_eq!(head(&f.book), before);
}

#[test]
fn reviewed_asset_and_fx_drafts_rehearse_at_one_recorded_prefix() {
    let f = Fixture::new();
    f.post_source("close-eur-receivable", false, "100.00");
    let closing = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let acquisition = f.file(
        "close-asset.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"close-acquisition","legs":[
            {"side":"debit","account":"1500","amount":"100.00 USD"},
            {"side":"credit","account":"3000","amount":"100.00 USD"}
        ]}"#,
    );
    let acquired = ok(
        &f.book,
        &[
            "post",
            "--intent",
            &acquisition,
            "--evidence",
            &f.evidence,
            "--yes",
        ],
    );
    ok(
        &f.book,
        &[
            "schedule",
            "asset",
            "create",
            "press",
            "--kind",
            "depreciation",
            "--acquisition",
            text(data(&acquired), "vid"),
            "--leg",
            "0",
            "--first-period",
            PERIOD,
            "--periods",
            "3",
            "--salvage",
            "0.00 USD",
            "--expense",
            "6500",
            "--accumulated",
            "1590",
            "--rounding-law",
            "HalfEven",
            "--date",
            "2026-01-05",
            "--key",
            "close-press",
        ],
    );
    let checklist = ok(&f.book, &["close", "dry-run", "--period", PERIOD]);
    let [charge] = rows(data(&checklist), "charges") else {
        panic!("expected one scheduled charge: {checklist:?}");
    };
    assert_eq!(text(charge, "amount"), "33.33 USD");
    let at = integer(data(&checklist), "known_at").to_string();
    let evidence = format!("{}=D:{}", text(charge, "schedule_entry"), f.evidence);
    agent_ok(&f, &["draft", "new", "asset-close"]);
    let asset = agent_ok(
        &f,
        &[
            "close",
            "stage-assets",
            "--period",
            PERIOD,
            "--as-known-at",
            &at,
            "--draft",
            "asset-close",
            "--evidence",
            &evidence,
            "--key",
            "close-depreciation",
        ],
    );
    assert_eq!(text(&asset, "event"), "draft_planned");
    let fx_review = agent_ok(
        &f,
        &[
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &rate,
            "--as-known-at",
            &at,
            "--key",
            "close-revaluation",
            "--review-only",
        ],
    );
    assert_eq!(integer(data(&fx_review), "known_at").to_string(), at);
    assert_eq!(text(data(&fx_review), "delta"), "10.00 USD");
    agent_ok(&f, &["draft", "new", "fx-close"]);
    let stage_fx = [
        "close",
        "stage-fx",
        "--period",
        PERIOD,
        "--account",
        "1200",
        "--rate",
        &rate,
        "--as-known-at",
        &at,
        "--key",
        "close-revaluation",
        "--draft",
        "fx-close",
    ];
    let fx = agent_ok(&f, &stage_fx);
    assert_eq!(text(&fx, "event"), "draft_planned");
    let retry = agent_ok(&f, &stage_fx);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&retry), "control_entry"),
        text(data(&fx), "control_entry")
    );
    let asset_entry = text(data(&asset), "entry");
    let fx_entry = text(data(&fx), "entry");
    agent_ok(&f, &["draft", "new", "changed-close"]);
    let plan_adjustment = |key: &str, amount: &str| {
        let adjustment = format!(
            r#"{{"effective_date":"2026-01-06","idempotency_key":"{key}","legs":[
                {{"side":"debit","account":"1500","amount":"{amount} USD"}},
                {{"side":"credit","account":"3000","amount":"{amount} USD"}}
            ]}}"#
        );
        let (status, event) = fx_agent_with_input(
            &f,
            &["read", "post"],
            &[
                "post",
                "--intent",
                "-",
                "--evidence",
                &f.evidence,
                "--draft",
                "changed-close",
            ],
            Some(&adjustment),
        );
        assert_eq!(status, 0, "{event:?}");
        assert_eq!(text(&event, "event"), "draft_planned");
    };
    plan_adjustment("before-close-review", "1.00");
    let review_at = head(&f.book);
    let selected = review_at.to_string();
    let tasks = r#"[
        {"id":"asset","depends_on":["fx"],"draft":"asset-close"},
        {"id":"fx","draft":"fx-close"},
        {"id":"finish","depends_on":["asset"],"transition":"close"}
    ]"#;
    let start = |tasks: &str, at: &str| {
        let args = [
            "close",
            "start",
            "--run",
            "month-end",
            "--period",
            PERIOD,
            "--as-known-at",
            at,
            "--tasks",
            tasks,
            "--as",
            "close-controller",
        ];
        run(&f.book, &args, None)
    };
    let missing = tasks.replace("fx-close", "missing-fx-draft");
    let (code, refused) = start(&missing, &selected);
    assert_ne!(code, 0, "{refused:?}");
    assert!(refused.render().contains("missing-fx-draft"));
    assert_eq!(head(&f.book), review_at, "retain no partial draft reviews");
    let (code, refused) = start(tasks, &(review_at + 1).to_string());
    assert_eq!(code, 2, "{refused:?}");
    assert!(refused.render().contains("already recorded sequence"));
    assert_eq!(head(&f.book), review_at);
    let cycle = tasks.replace(
        r#""id":"fx","draft":"fx-close""#,
        r#""id":"fx","depends_on":["asset"],"draft":"fx-close""#,
    );
    let (code, refused) = start(&cycle, &selected);
    assert_ne!(code, 0, "{refused:?}");
    assert!(refused.render().contains("close_run.cycle"), "{refused:?}");
    assert_eq!(head(&f.book), review_at, "a cycle retains no reviews");

    plan_adjustment("after-close-review", "2.00");
    let changed = head(&f.book);
    let stale = tasks.replace("fx-close", "changed-close");
    let (code, refused) = start(&stale, &selected);
    assert_ne!(code, 0, "{refused:?}");
    assert!(
        refused.render().contains("membership changed"),
        "{refused:?}"
    );
    assert_eq!(
        head(&f.book),
        changed,
        "stale membership retains no reviews"
    );

    let (code, started) = start(tasks, &selected);
    assert_eq!(code, 0, "{started:?}");
    let run_view = data(&started).get("run").unwrap();
    let [asset_task, _, fx_task] = rows(run_view, "tasks") else {
        panic!("expected named drafts and a transition: {started:?}");
    };
    for (task, name) in [(asset_task, "asset-close"), (fx_task, "fx-close")] {
        assert_eq!(text(task, "draft"), name);
        let review = ok(&f.book, &["replay", text(task, "certificate")]);
        assert_eq!(integer(data(&review), "source_known_at"), review_at);
    }
    let opened = head(&f.book);
    let (code, retry) = start(tasks, &selected);
    assert_eq!(code, 0, "{retry:?}");
    assert_eq!(data(&retry), data(&started));
    assert_eq!(
        head(&f.book),
        opened,
        "recover the original graph and reviews"
    );
    let before = head(&f.book);
    let report = ok(&f.book, &["close", "dry-run", "--run", "month-end"]);
    assert_eq!(text(&report, "event"), "close_run_rehearsal");
    assert_eq!(integer(data(&report), "source_known_at"), before);
    assert_eq!(
        data(&report).get("complete_on_trunk"),
        Some(&Json::Bool(false))
    );
    let [fx_task, asset_task, finish] = rows(data(&report), "tasks") else {
        panic!("expected two monetary tasks and one transition: {report:?}");
    };
    for (task, id, entry) in [
        (fx_task, "fx", fx_entry),
        (asset_task, "asset", asset_entry),
    ] {
        assert_eq!(text(task, "id"), id);
        assert_eq!(text(task, "state"), "rehearsed");
        let [effect] = rows(task, "entries") else {
            panic!("expected one native effect: {task:?}");
        };
        assert_eq!(text(effect, "vid"), entry);
    }
    assert!(integer(fx_task, "recorded_at") < integer(asset_task, "recorded_at"));
    assert_eq!(text(finish, "state"), "transition-review-required");
    for (account, delta) in [("1290", "10.00 USD"), ("6500", "33.33 USD")] {
        let line = rows(data(&report), "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .unwrap();
        assert_eq!(text(line, "delta"), delta);
    }
    assert_eq!(head(&f.book), before);

    let (code, events) = run_many(
        &f.book,
        &[
            "close",
            "dry-run",
            "--run",
            "month-end",
            "--statement",
            "income-statement",
            "--certify",
        ],
        None,
    );
    assert_eq!(code, 0, "{events:?}");
    let [review, certificate] = events.as_slice() else {
        panic!("expected combined rehearsal and its certificate: {events:?}");
    };
    assert_eq!(text(review, "event"), "close_run_rehearsal");
    assert_eq!(rows(data(review), "tasks"), rows(data(&report), "tasks"));
    assert_eq!(rows(data(review), "rows"), rows(data(&report), "rows"));
    let [statement] = rows(data(review), "statements") else {
        panic!("expected an income statement: {review:?}");
    };
    assert_eq!(text(statement, "definition"), "income-statement");
    assert_eq!(text(certificate, "event"), "report_certificate");
    let locator = format!("C:{}", text(data(certificate), "oid"));
    let replay = ok(&f.book, &["replay", &locator]);
    assert_rehearsal_replays(&replay, review);
}

#[test]
fn period_close_rehearses_discovered_assets_and_fx_at_one_prefix() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = loop {
        let dir = std::env::temp_dir().join(format!(
            "fa-combined-period-close-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("create combined close fixture {}: {error}", dir.display()),
        }
    };
    let book = dir.join("book");
    let write_file = |name: &str, content: &str| -> String {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    ok(
        &book,
        &[
            "book",
            "create",
            "--name",
            "Combined month-end close",
            "--opening-date",
            "2026-01-01",
            "--time-zone",
            "UTC",
        ],
    );
    let chart = write_file(
        "chart.json",
        r#"{"accounts":[
            {"code":"1000","name":"Operating Cash","type":"Asset","unit":"USD"},
            {"code":"1010","name":"Reserve Cash","type":"Asset","unit":"USD","lower_bound":"0.00"},
            {"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},
            {"code":"1290","name":"Receivable Valuation","type":"Asset","unit":"USD"},
            {"code":"1500","name":"Equipment","type":"Asset","unit":"USD"},
            {"code":"1590","name":"Accumulated Depreciation","type":"Asset","normal_balance":"credit","unit":"USD"},
            {"code":"2100","name":"Accrued Liabilities","type":"Liability","unit":"USD"},
            {"code":"2200","name":"EUR Payable","type":"Liability","unit":"EUR"},
            {"code":"2290","name":"Payable Valuation","type":"Liability","unit":"USD"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
            {"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
            {"code":"4010","name":"USD Revenue","type":"Revenue","unit":"USD"},
            {"code":"4700","name":"Unrealized Gain","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"EUR Expense","type":"Expense","unit":"EUR"},
            {"code":"6100","name":"Shared Overhead","type":"Expense","unit":"USD"},
            {"code":"6200","name":"Rent Accrual","type":"Expense","unit":"USD"},
            {"code":"6500","name":"Depreciation Expense","type":"Expense","unit":"USD"},
            {"code":"6700","name":"Unrealized Loss","type":"Expense","unit":"USD"}
        ]}"#,
    );
    ok(&book, &["chart", "import", &chart]);
    ok(&book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&book, &["period", "open", PERIOD]);
    for cc in ["SHARED", "ENG", "SALES"] {
        ok(
            &book,
            &["dimension", "add", "cost_center", cc, "--name", cc],
        );
    }
    ok(&book, &["dimension", "require", "cost_center", "6100"]);

    // Register a bank instrument and retain a reconciled period-end statement.
    let bank_party = write_file(
        "bank-party.json",
        r#"{"code":"PARTY-OPERATING","kind":"Bank","name":"Operating bank"}"#,
    );
    ok(&book, &["party", "add", &bank_party]);
    let bank_instrument = write_file(
        "bank-instrument.json",
        r#"{"code":"OPERATING","name":"Operating cash","kind":"BankAccount","unit":"USD","held_at":"PARTY-OPERATING","mirrors":"1000"}"#,
    );
    ok(&book, &["instrument", "add", &bank_instrument]);

    let source_path = write_file("evidence.txt", "Retained invoices, lease and asset memos.");
    let evidence_doc = ok(
        &book,
        &[
            "document",
            "add",
            &source_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let evidence = text(data(&evidence_doc), "oid").to_string();

    let routes = ok(
        &book,
        &[
            "fx",
            "routes",
            "set",
            "--route",
            "1200:1290:4700",
            "--route",
            "2200:2290:6700",
            "--effective-from",
            "2026-01-01",
            "--key",
            "combined-fx-routes",
            "--yes",
        ],
    );
    let f = Fixture {
        dir: dir.clone(),
        book: book.clone(),
        evidence: evidence.clone(),
        routes,
    };

    // Seed operating cash sale and reconcile bank coverage at period end.
    let sale = write_file(
        "cash-sale.json",
        r#"{"effective_date":"2026-01-10","idempotency_key":"cash-sale","legs":[
            {"side":"debit","account":"1000","amount":"100.00 USD","memo":"SALE"},
            {"side":"credit","account":"4010","amount":"100.00 USD","memo":"SALE"}
        ]}"#,
    );
    ok(
        &book,
        &["post", "--intent", &sale, "--evidence", &evidence, "--yes"],
    );
    let reserve_seed = write_file(
        "reserve-seed.json",
        r#"{"effective_date":"2026-01-10","idempotency_key":"reserve-seed","legs":[
            {"side":"debit","account":"1010","amount":"100.00 USD"},
            {"side":"credit","account":"3000","amount":"100.00 USD"}
        ]}"#,
    );
    ok(
        &book,
        &[
            "post",
            "--intent",
            &reserve_seed,
            "--evidence",
            &evidence,
            "--yes",
        ],
    );
    let csv = write_file(
        "operating-bank.csv",
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,OPERATING-1,USD,2026-01-31,0.00,100.00,2026-01-10,2026-01-10,CRDT,100.00,Customer,SALE\n",
    );
    let imported = ok(
        &book,
        &[
            "bank",
            "import",
            &csv,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ],
    );
    let bank_manifest = text(data(&imported), "manifest_oid").to_string();
    let matched = ok(
        &book,
        &[
            "bank",
            "match",
            "--import",
            &bank_manifest,
            "--grant",
            "privileged",
        ],
    );
    let proposal = &rows(data(&matched), "proposals")[0];
    let line_ordinal = integer(proposal, "line_ordinal").to_string();
    let match_known_at = integer(data(&matched), "known_at").to_string();
    ok(
        &book,
        &[
            "bank",
            "confirm",
            "--import",
            &bank_manifest,
            "--line-ordinal",
            &line_ordinal,
            "--proposal-digest",
            text(proposal, "proposal_digest"),
            "--source-known-at",
            &match_known_at,
            "--proposer",
            text(proposal, "proposer"),
            "--as",
            "bank-confirmer",
            "--grant",
            "privileged",
        ],
    );
    let reconcile_at = head(&book).to_string();
    ok(
        &book,
        &[
            "bank",
            "reconcile",
            "--import",
            &bank_manifest,
            "--source-known-at",
            &reconcile_at,
            "--as",
            "statement-reviewer",
            "--grant",
            "privileged",
            "--yes",
        ],
    );

    // Seed shared overhead for balance-derived allocation.
    let shared_overhead = write_file(
        "shared-overhead.json",
        r#"{"effective_date":"2026-01-08","idempotency_key":"shared-overhead","legs":[
            {"side":"debit","account":"6100","amount":"100.00 USD","dimensions":{"cost_center":"SHARED"}},
            {"side":"credit","account":"2100","amount":"100.00 USD"}
        ]}"#,
    );
    ok(
        &book,
        &[
            "post",
            "--intent",
            &shared_overhead,
            "--evidence",
            &evidence,
            "--yes",
        ],
    );

    // Seed depreciable equipment and create its asset schedule.
    let acquisition = write_file(
        "close-asset.json",
        r#"{"effective_date":"2026-01-05","idempotency_key":"combined-acquisition","legs":[
            {"side":"debit","account":"1500","amount":"100.00 USD"},
            {"side":"credit","account":"3000","amount":"100.00 USD"}
        ]}"#,
    );
    let acquired = ok(
        &book,
        &[
            "post",
            "--intent",
            &acquisition,
            "--evidence",
            &evidence,
            "--yes",
        ],
    );
    ok(
        &book,
        &[
            "schedule",
            "asset",
            "create",
            "press",
            "--kind",
            "depreciation",
            "--acquisition",
            text(data(&acquired), "vid"),
            "--leg",
            "0",
            "--first-period",
            PERIOD,
            "--periods",
            "3",
            "--salvage",
            "0.00 USD",
            "--expense",
            "6500",
            "--accumulated",
            "1590",
            "--rounding-law",
            "HalfEven",
            "--date",
            "2026-01-05",
            "--key",
            "combined-press",
        ],
    );

    // Seed two FX-routed exposures (one nonzero delta, one zero-delta no-op) and retained closing rates.
    f.post_source("combined-eur-receivable", false, "100.00");
    f.post_source("combined-eur-payable", true, "50.00");
    let closing_12 = f.closing_rate(12);
    let closing_11 = f.closing_rate(11);
    let rate_12 = format!("D:{}", text(data(&closing_12), "oid"));
    let rate_11 = format!("D:{}", text(data(&closing_11), "oid"));

    // Create an independently approved recurring accrual schedule and record period-end TimeEvidence.
    let recurring_template = write_file(
        "accrued-rent.json",
        &format!(
            r#"{{"effective_date":"2026-01-31","description":"Monthly rent accrual","idempotency_key":"accrued-rent-template","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"6200","amount":"25.00 USD"}},{{"side":"credit","account":"2100","amount":"25.00 USD"}}]}}"#
        ),
    );
    let recurring_plan_path = f.path("accrued-rent.plan");
    let recurring_plan = ok(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "accrued-rent",
            "--template",
            &recurring_template,
            "--every-months",
            "1",
            "--month-end",
            "ClampToMonthEnd",
            "--end",
            "2026-12-31",
            "--dry-run",
            "--plan-out",
            &recurring_plan_path,
        ],
    );
    let recurring_approval = ok(
        &book,
        &[
            "approve",
            "--proposal",
            text(data(&recurring_plan), "proposal_digest"),
            "--as",
            "recurring-approver",
            "--sign-key",
            &signing_key::signing_key(&book, "recurring-approver"),
        ],
    );
    ok(
        &book,
        &[
            "schedule",
            "recurring",
            "create",
            "accrued-rent",
            "--plan",
            &recurring_plan_path,
            "--approval",
            text(data(&recurring_approval), "approval_vid"),
        ],
    );
    {
        let keys = BookKeys::load(&book.join("book.keys")).unwrap();
        let mut opened = Book::open_dir(&book, keys, Entropy::production()).unwrap();
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let witness = fa_policy::Capability::embedded(VId(7), &["witness"]).unwrap();
        let tick = fa_time::UtcInstant::parse("2026-01-31T12:00:00Z").unwrap();
        runtime
            .block_on(opened.record_tick(&cx, tick.unix_ns(), true, &witness))
            .unwrap()
            .unwrap();
    }

    // 1. Discover due assets, full FX rate inventory, and bank coverage at ONE recorded prefix.
    let baseline_tb = ok(&book, &["tb", "--period", PERIOD]);
    let checklist = ok(&book, &["close", "dry-run", "--period", PERIOD]);
    let [charge] = rows(data(&checklist), "charges") else {
        panic!("expected one due asset charge: {checklist:?}");
    };
    assert_eq!(text(charge, "amount"), "33.33 USD");
    let discover_at = integer(data(&checklist), "known_at");
    let discover_at_arg = discover_at.to_string();

    let fx_inventory = ok(
        &book,
        &[
            "close",
            "fx-rates",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
        ],
    );
    let scopes = rows(data(&fx_inventory), "scopes");
    assert_eq!(
        scopes.len(),
        2,
        "expected both EUR scopes: {fx_inventory:?}"
    );
    let scope_binding = |code: &str, rate_ref: &str| -> String {
        let scope = scopes
            .iter()
            .find(|row| text(row, "account") == code)
            .unwrap_or_else(|| panic!("missing scope {code}: {scopes:?}"));
        format!("{}={rate_ref}", text(scope, "account_vid"))
    };
    let ar_binding = scope_binding("1200", &rate_12);
    let ap_binding = scope_binding("2200", &rate_11);

    let bank_inventory = ok(
        &book,
        &[
            "close",
            "bank-coverage",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
        ],
    );
    assert_eq!(
        rows(data(&bank_inventory), "manifest_oids"),
        &[Json::Str(bank_manifest.clone())]
    );

    // 2. Missing inputs refuse explicitly without inferring evidence; zero-delta FX reports noop.
    agent_ok(&f, &["draft", "new", "asset-close"]);
    agent_ok(&f, &["draft", "new", "fx-close"]);
    let before_refusals = head(&book);
    let (status, missing_asset_ev) = fx_agent(
        &f,
        &["read", "post"],
        &[
            "close",
            "stage-assets",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
            "--draft",
            "asset-close",
            "--key",
            "close-depreciation",
        ],
    );
    assert_ne!(
        status, 0,
        "missing asset evidence must refuse: {missing_asset_ev:?}"
    );
    assert_eq!(head(&book), before_refusals);

    let (status, missing_fx_binding) = fx_agent(
        &f,
        &["read", "post"],
        &[
            "close",
            "stage-fx",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
            "--draft",
            "fx-close",
            "--key",
            "close-revaluation",
            "--rate-binding",
            &ar_binding,
        ],
    );
    assert_eq!(
        status, 2,
        "incomplete FX bindings must refuse: {missing_fx_binding:?}"
    );
    assert_eq!(head(&book), before_refusals);

    let prepared_fx = ok(
        &book,
        &[
            "close",
            "fx-rates",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
            "--rate-binding",
            &ar_binding,
            "--rate-binding",
            &ap_binding,
        ],
    );
    assert_eq!(data(&prepared_fx).get("prepared"), Some(&Json::Bool(true)));
    let prepared_scopes = rows(data(&prepared_fx), "scopes");
    let ar_prepared = prepared_scopes
        .iter()
        .find(|row| text(row, "account") == "1200")
        .unwrap();
    assert_eq!(text(ar_prepared, "delta"), "10.00 USD");
    let ap_prepared = prepared_scopes
        .iter()
        .find(|row| text(row, "account") == "2200")
        .unwrap();
    assert_eq!(
        ap_prepared.get("noop"),
        Some(&Json::Bool(true)),
        "zero-delta scope must report an explicit no-op: {ap_prepared:?}"
    );

    // 3. Stage discovered asset charges, full FX inventory, and balance-derived allocation into drafts.
    let asset_evidence = format!("{}=D:{evidence}", text(charge, "schedule_entry"));
    let staged_asset = agent_ok(
        &f,
        &[
            "close",
            "stage-assets",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
            "--draft",
            "asset-close",
            "--evidence",
            &asset_evidence,
            "--key",
            "close-depreciation",
        ],
    );
    assert_eq!(text(&staged_asset, "event"), "draft_planned");
    let asset_entry = text(data(&staged_asset), "entry").to_string();

    let staged_fx = agent_ok(
        &f,
        &[
            "close",
            "stage-fx",
            "--period",
            PERIOD,
            "--as-known-at",
            &discover_at_arg,
            "--draft",
            "fx-close",
            "--key",
            "close-revaluation",
            "--rate-binding",
            &ar_binding,
            "--rate-binding",
            &ap_binding,
        ],
    );
    assert_eq!(text(&staged_fx, "event"), "draft_planned");
    let fx_entry = text(data(&staged_fx), "entry").to_string();

    let alloc_intent = write_file(
        "alloc-overhead.json",
        r#"{"source":"6100","dimensions":{"cost_center":"SHARED"},"effective_date":"2026-01-31","idempotency_key":"close-overhead-alloc","description":"Allocate shared January overhead","source_period":"FY2026-P01","unit":"USD","method":"largest_remainder","targets":[{"account":"6100","weight":3,"dimensions":{"cost_center":"ENG"}},{"account":"6100","weight":2,"dimensions":{"cost_center":"SALES"}}]}"#,
    );
    let alloc_review_path = f.path("alloc-overhead.review");
    let alloc_driver_path = f.path("alloc-overhead.basis");
    let alloc_review = ok(
        &book,
        &[
            "allocate",
            "--intent",
            &alloc_intent,
            "--review-out",
            &alloc_review_path,
            "--workpaper-out",
            &alloc_driver_path,
        ],
    );
    assert_eq!(text(data(&alloc_review), "total"), "100.00 USD");
    ok(
        &book,
        &[
            "document",
            "add",
            &alloc_driver_path,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ],
    );
    ok(&book, &["draft", "new", "alloc-close"]);
    let staged_alloc = ok(
        &book,
        &[
            "allocate",
            "--review",
            &alloc_review_path,
            "--digest",
            text(data(&alloc_review), "review_digest"),
            "--draft",
            "alloc-close",
        ],
    );
    assert_eq!(text(&staged_alloc, "event"), "draft_planned");
    let alloc_entry = text(data(&staged_alloc), "entry").to_string();

    // Trunk trial balance remains untouched after staging.
    assert_eq!(
        rows(data(&ok(&book, &["tb", "--period", PERIOD])), "rows"),
        rows(data(&baseline_tb), "rows")
    );

    // 4. Assemble one combined CloseRun (recurring + asset + FX + allocation + bank + close)
    //    and rehearse/certify it in one scratch book with exact statement deltas and replay.
    let review_at = head(&book);
    let review_at_arg = review_at.to_string();
    let tasks = format!(
        r#"[
            {{"id":"recurring","post_recurring":{review_at}}},
            {{"id":"asset","depends_on":["recurring"],"draft":"asset-close"}},
            {{"id":"fx","depends_on":["asset"],"draft":"fx-close"}},
            {{"id":"alloc","depends_on":["fx"],"draft":"alloc-close"}},
            {{"id":"bank","depends_on":["alloc"],"verify_bank_instrument_coverage":true}},
            {{"id":"finish","depends_on":["bank"],"transition":"close"}}
        ]"#
    );
    let started = ok(
        &book,
        &[
            "close",
            "start",
            "--run",
            "month-end",
            "--period",
            PERIOD,
            "--as-known-at",
            &review_at_arg,
            "--tasks",
            &tasks,
            "--as",
            "close-controller",
            "--grant",
            "reconcile",
        ],
    );
    assert_eq!(text(&started, "event"), "close_run");

    let (code, events) = run_many(
        &book,
        &[
            "close",
            "dry-run",
            "--run",
            "month-end",
            "--statement",
            "balance-sheet",
            "--statement",
            "income-statement",
            "--certify",
            "--grant",
            "reconcile",
        ],
        None,
    );
    assert_eq!(code, 0, "combined rehearsal must certify: {events:?}");
    let [review, certificate] = events.as_slice() else {
        panic!("expected combined close rehearsal and certificate: {events:?}");
    };
    assert_eq!(text(review, "event"), "close_run_rehearsal");
    assert_eq!(
        data(review).get("complete_on_trunk"),
        Some(&Json::Bool(false))
    );
    let [
        rec_task,
        asset_task,
        fx_task,
        alloc_task,
        bank_task,
        finish_task,
    ] = rows(data(review), "tasks")
    else {
        panic!("expected all 6 ordered close tasks: {review:?}");
    };
    assert_eq!(text(rec_task, "id"), "recurring");
    assert_eq!(text(rec_task, "state"), "rehearsed");
    assert_eq!(rows(rec_task, "entries").len(), 1);
    for (task, id, expected_vid) in [
        (asset_task, "asset", asset_entry.as_str()),
        (fx_task, "fx", fx_entry.as_str()),
        (alloc_task, "alloc", alloc_entry.as_str()),
    ] {
        assert_eq!(text(task, "id"), id);
        assert_eq!(text(task, "state"), "rehearsed");
        let [effect] = rows(task, "entries") else {
            panic!("expected one native effect for {id}: {task:?}");
        };
        assert_eq!(text(effect, "vid"), expected_vid);
    }
    assert!(integer(rec_task, "recorded_at") < integer(asset_task, "recorded_at"));
    assert!(integer(asset_task, "recorded_at") < integer(fx_task, "recorded_at"));
    assert!(integer(fx_task, "recorded_at") < integer(alloc_task, "recorded_at"));
    assert_eq!(text(bank_task, "id"), "bank");
    assert_eq!(
        text(bank_task, "state"),
        "bank-instrument-coverage-verified"
    );
    let bank_cov = bank_task.get("bank_instrument_coverage").unwrap();
    let [bank_row] = rows(bank_cov, "instruments") else {
        panic!("expected one reconciled bank instrument: {bank_cov:?}");
    };
    assert_eq!(text(bank_row, "code"), "OPERATING");
    assert_eq!(text(bank_row, "manifest_oid"), bank_manifest);
    assert_eq!(text(finish_task, "id"), "finish");
    assert_eq!(text(finish_task, "state"), "transition-review-required");
    assert_eq!(text(finish_task, "transition"), "close");

    for (account, expected_delta) in [
        ("6200", "25.00 USD"),
        ("6500", "33.33 USD"),
        ("1590", "-33.33 USD"),
        ("1290", "10.00 USD"),
        ("4700", "-10.00 USD"),
    ] {
        let row = rows(data(review), "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .unwrap_or_else(|| panic!("missing delta row for {account}: {review:?}"));
        assert_eq!(text(row, "delta"), expected_delta, "account {account}");
    }
    let statements = rows(data(review), "statements");
    assert_eq!(statements.len(), 2, "expected BS + IS: {review:?}");
    let mut statement_defs: Vec<_> = statements
        .iter()
        .map(|stmt| text(stmt, "definition"))
        .collect();
    statement_defs.sort_unstable();
    assert_eq!(statement_defs, vec!["balance-sheet", "income-statement"]);

    let cert_locator = format!("C:{}", text(data(certificate), "oid"));
    let replayed = ok(&book, &["replay", &cert_locator, "--grant", "reconcile"]);
    assert_rehearsal_replays(&replayed, review);
    assert_eq!(
        rows(data(&ok(&book, &["tb", "--period", PERIOD])), "rows"),
        rows(data(&baseline_tb), "rows"),
        "combined rehearsal must leave trunk accounting balances untouched"
    );

    // 5. Two interacting valid tasks cannot bypass a combined account lower bound.
    for (draft, key, amount) in [
        ("spend-a", "limit-spend-a", "60.00"),
        ("spend-b", "limit-spend-b", "61.00"),
    ] {
        agent_ok(&f, &["draft", "new", draft]);
        let spend_json = format!(
            r#"{{"effective_date":"2026-01-20","idempotency_key":"{key}","legs":[
                {{"side":"debit","account":"6200","amount":"{amount} USD"}},
                {{"side":"credit","account":"1010","amount":"{amount} USD"}}
            ]}}"#
        );
        let (status, planned) = fx_agent_with_input(
            &f,
            &["read", "post"],
            &[
                "post",
                "--intent",
                "-",
                "--evidence",
                &evidence,
                "--draft",
                draft,
            ],
            Some(&spend_json),
        );
        assert_eq!(
            status, 0,
            "each {amount} USD draft is individually valid: {planned:?}"
        );
    }
    let limit_at = head(&book).to_string();
    let limit_tasks = r#"[
        {"id":"a","draft":"spend-a"},
        {"id":"b","depends_on":["a"],"draft":"spend-b"}
    ]"#;
    ok(
        &book,
        &[
            "close",
            "start",
            "--run",
            "combined-limit",
            "--period",
            PERIOD,
            "--as-known-at",
            &limit_at,
            "--tasks",
            limit_tasks,
            "--as",
            "close-controller",
        ],
    );
    let before_limit_check = head(&book);
    let (status, refused_dry) = run(
        &book,
        &["close", "dry-run", "--run", "combined-limit"],
        None,
    );
    assert_ne!(
        status, 0,
        "combined overspend must refuse rehearsal: {refused_dry:?}"
    );
    assert_eq!(
        text(data(&refused_dry), "refusal_id"),
        code::AVAILABILITY_LOWER,
        "{refused_dry:?}"
    );
    assert_eq!(head(&book), before_limit_check);

    let (status, refused_run) = run(
        &book,
        &[
            "close",
            "run",
            "--run",
            "combined-limit",
            "--as",
            "close-controller",
            "--yes",
        ],
        None,
    );
    assert_ne!(
        status, 0,
        "combined overspend must refuse execution: {refused_run:?}"
    );
    assert_eq!(
        text(data(&refused_run), "refusal_id"),
        code::AVAILABILITY_LOWER,
        "{refused_run:?}"
    );
    assert_eq!(
        head(&book),
        before_limit_check,
        "preflight must stop before promoting spend-a"
    );
    let spend_a_state = ok(&book, &["draft", "show", "spend-a"]);
    assert_eq!(
        text(data(&spend_a_state).get("draft").unwrap(), "state"),
        "open"
    );

    // 6. A later contributing posting invalidates the prior close review and requires rerun,
    //    while historical replay of the retained certificate stays intact.
    f.post_source("late-contributing-eur", false, "25.00");
    let after_drift = head(&book);
    let (status, stale_rehearsal) = run(
        &book,
        &[
            "close",
            "dry-run",
            "--run",
            "month-end",
            "--grant",
            "reconcile",
        ],
        None,
    );
    assert_eq!(
        status, 6,
        "contributing FX posting must invalidate rehearsal: {stale_rehearsal:?}"
    );
    assert_eq!(
        text(data(&stale_rehearsal), "refusal_id"),
        code::PLAN_INVALIDATED
    );
    assert_eq!(head(&book), after_drift);

    let (status, stale_exec) = run(
        &book,
        &[
            "close",
            "run",
            "--run",
            "month-end",
            "--rehearsal",
            &cert_locator,
            "--as",
            "close-controller",
            "--grant",
            "reconcile",
            "--yes",
        ],
        None,
    );
    assert_eq!(
        status, 6,
        "stale certified review must refuse execution: {stale_exec:?}"
    );
    assert_eq!(
        text(data(&stale_exec), "refusal_id"),
        code::PLAN_INVALIDATED
    );
    assert_eq!(head(&book), after_drift);

    let historical_replay = ok(&book, &["replay", &cert_locator, "--grant", "reconcile"]);
    assert_rehearsal_replays(&historical_replay, review);
}

#[test]
fn pinned_revaluation_refuses_late_evidence_and_stale_exposure_without_staging() {
    let f = Fixture::new();
    f.post_source("first-exposure", false, "100.00");
    let on_time = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&on_time), "oid"));
    let zero = f.closing_rate(11);
    let zero_rate = format!("D:{}", text(data(&zero), "oid"));
    ok(&f.book, &["draft", "new", "pinned-fx-close"]);
    let at = head(&f.book).to_string();
    let late = f.closing_rate(13);
    let late_rate = format!("D:{}", text(data(&late), "oid"));
    let path = f.file(
        "late-source.txt",
        "Supplemental invoice received after the checklist.",
    );
    let late_source = ok(
        &f.book,
        &[
            "document",
            "add",
            &path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let late_source = text(data(&late_source), "oid");
    let stage = |rate: &str, extra: &[&str]| {
        let mut args = vec![
            "close",
            "stage-fx",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            rate,
            "--as-known-at",
            &at,
            "--key",
            "pinned-fx-key",
            "--draft",
            "pinned-fx-close",
        ];
        args.extend_from_slice(extra);
        run(&f.book, &args, None)
    };
    let before = head(&f.book);
    let (code, refused) = stage(&rate, &["--yes"]);
    assert_eq!(code, 2, "{}", refused.render());
    let (code, refused) = stage(&late_rate, &[]);
    assert_eq!(code, 3, "{}", refused.render());
    assert!(refused.render().contains("Rate document was absent"));
    let (code, refused) = stage(&rate, &["--evidence", late_source]);
    assert_eq!(code, 2, "{}", refused.render());
    assert!(refused.render().contains("was absent or differed"));
    let (code, refused) = stage(&zero_rate, &["--evidence", late_source]);
    assert_eq!(code, 2, "{}", refused.render());
    assert!(refused.render().contains("was absent or differed"));
    let (code, unchanged) = stage(&zero_rate, &[]);
    assert_eq!(code, 0, "{}", unchanged.render());
    assert_eq!(text(&unchanged, "event"), "fx_revaluation_noop");
    assert_eq!(head(&f.book), before);

    f.post_source("new-exposure", false, "50.00");
    let before = head(&f.book);
    let historical = ok(
        &f.book,
        &[
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &rate,
            "--as-known-at",
            &at,
            "--key",
            "pinned-fx-key",
            "--review-only",
        ],
    );
    assert_eq!(text(data(&historical), "delta"), "10.00 USD");
    assert_eq!(integer(data(&historical), "known_at").to_string(), at);
    let (code, refused) = stage(&rate, &[]);
    assert_eq!(code, 6, "{}", refused.render());
    assert_eq!(
        text(data(&refused), "refusal_id"),
        fa_journal::refusal::code::PLAN_INVALIDATED
    );
    let (code, refused) = stage(&zero_rate, &[]);
    assert_eq!(code, 6, "{}", refused.render());
    assert!(refused.render().contains("FX no-op no longer reproduces"));
    let draft = ok(&f.book, &["draft", "show", "pinned-fx-close"]);
    assert!(rows(data(&draft), "intents").is_empty());
    assert_eq!(head(&f.book), before);
}

#[test]
fn agent_revaluation_review_survives_a_draft_and_independent_human_promotion() {
    const DRAFT: &str = "reviewed-january-fx";
    let f = Fixture::new();
    f.post_source("agent-exposure", false, "100.00");
    let closing = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    agent_ok(&f, &["draft", "new", DRAFT]);
    let original = ok(&f.book, &["tb", "--period", PERIOD]);
    let review = agent_ok(
        &f,
        &[
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &rate,
            "--key",
            "agent-fx-january",
            "--review-only",
        ],
    );
    assert_eq!(text(&review, "event"), "fx_revaluation_reviewed");
    assert_eq!(text(data(&review), "delta"), "10.00 USD");
    assert_eq!(
        leg_nets(&review),
        BTreeMap::from([("1290".into(), 1_000), ("4700".into(), -1_000),])
    );
    let append = [
        "fx",
        "revalue",
        "--review",
        text(data(&review), "bytes"),
        "--digest",
        text(data(&review), "review_digest"),
        "--draft",
        DRAFT,
    ];
    let planned = agent_ok(&f, &append);
    assert_eq!(text(&planned, "event"), "draft_planned");
    assert_eq!(
        text(data(&planned), "proposal_digest"),
        text(data(&review), "proposal_digest"),
    );
    let before = head(&f.book);
    let retry = agent_ok(&f, &append);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        text(data(&retry), "control_entry"),
        text(data(&planned), "control_entry"),
    );
    assert_eq!(head(&f.book), before);
    let current = ok(&f.book, &["tb", "--period", PERIOD]);
    assert_eq!(rows(data(&current), "rows"), rows(data(&original), "rows"));
    {
        let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
        let draft = book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                DRAFT,
            )
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(draft.intents.len(), 1);
        assert_eq!(
            hex(&draft.intents[0].intent.canonical_bytes().unwrap()),
            text(data(&review), "bytes"),
            "the original sealed source and Rate choices survive restart",
        );
        assert!(!draft.intents[0].capability.holds(fa::Op::Approve));
    }
    let (status, refused) = fx_agent(&f, &["read", "post"], &append[..6]);
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(
        text(data(&refused), "refusal_id"),
        fa_policy::denial::code::AGENT_TRUNK,
        "{}",
        refused.render()
    );
    let (status, refused) = run(
        &f.book,
        &["draft", "promote", DRAFT, "--as", "fx-agent", "--yes"],
        None,
    );
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(head(&f.book), before);
    let promote = ["draft", "promote", DRAFT, "--as", "fx-controller", "--yes"];
    let promoted = ok(&f.book, &promote);
    assert_eq!(text(&promoted, "event"), "draft_promoted");
    assert_eq!(rows(data(&promoted), "entries").len(), 1);
    let entry = rows(data(&promoted), "entries")[0].as_str().unwrap();
    assert_eq!(entry, text(data(&planned), "entry"));
    let retained = PostIntent::decode(&decode_hex(text(data(&review), "bytes"))).unwrap();
    assert_eq!(f.entry(entry).proposal, *retained.proposal());
    let after = head(&f.book);
    let retried = ok(&f.book, &promote);
    assert_eq!(
        data(&retried).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), after);
}

#[test]
fn independent_account_revaluations_share_a_draft_and_promote_all_or_none() {
    const DRAFT: &str = "all-january-exposures";
    for (allocated, changed_source) in [(false, false), (true, false), (false, true)] {
        let f = Fixture::new();
        f.post_source("batch-receivable", false, "100.00");
        f.post_source("batch-payable", true, "50.00");
        let closing = f.closing_rate(12);
        let rate = format!("D:{}", text(data(&closing), "oid"));
        agent_ok(&f, &["draft", "new", DRAFT]);
        let original = ok(&f.book, &["tb", "--period", PERIOD]);
        let mut reviews = Vec::new();
        for (account, key, expected_delta) in [
            ("1200", "batch-receivable-revaluation", "10.00 USD"),
            ("2200", "batch-payable-revaluation", "-5.00 USD"),
        ] {
            let mut args = vec![
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                account,
                "--rate",
                &rate,
                "--key",
                key,
                "--review-only",
            ];
            if allocated {
                args.push("--allocate-open-items");
            }
            let review = agent_ok(&f, &args);
            assert_eq!(text(data(&review), "delta"), expected_delta);
            let planned = agent_ok(
                &f,
                &[
                    "fx",
                    "revalue",
                    "--review",
                    text(data(&review), "bytes"),
                    "--digest",
                    text(data(&review), "review_digest"),
                    "--draft",
                    DRAFT,
                ],
            );
            assert_eq!(text(&planned, "event"), "draft_planned");
            assert_eq!(
                text(data(&planned), "proposal_digest"),
                text(data(&review), "proposal_digest"),
            );
            reviews.push(review);
        }
        let current = ok(&f.book, &["tb", "--period", PERIOD]);
        assert_eq!(rows(data(&current), "rows"), rows(data(&original), "rows"));
        {
            let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
            let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
            let draft = book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    DRAFT,
                )
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(draft.intents.len(), 2);
            for (planned, reviewed) in draft.intents.iter().zip(&reviews) {
                assert_eq!(
                    hex(&planned.intent.canonical_bytes().unwrap()),
                    text(data(reviewed), "bytes"),
                    "each reviewed source and Rate survives reopening the complete draft",
                );
            }
        }
        if changed_source {
            f.post_source("later-batch-payable", true, "20.00");
        }
        let before = head(&f.book);
        let original = ok(&f.book, &["tb", "--period", PERIOD]);
        let promote = ["draft", "promote", DRAFT, "--as", "fx-controller", "--yes"];
        let (status, promoted) = run(&f.book, &promote, None);
        if changed_source {
            assert_eq!(status, 6, "{}", promoted.render());
            assert_eq!(text(data(&promoted), "refusal_id"), code::PLAN_INVALIDATED);
            assert_eq!(head(&f.book), before);
            let current = ok(&f.book, &["tb", "--period", PERIOD]);
            assert_eq!(rows(data(&current), "rows"), rows(data(&original), "rows"));
            let draft = ok(&f.book, &["draft", "show", DRAFT]);
            assert_eq!(text(data(&draft).get("draft").unwrap(), "state"), "open");
            assert_eq!(rows(data(&draft), "intents").len(), 2);
            continue;
        }
        assert_eq!(status, 0, "{}", promoted.render());
        assert_eq!(text(&promoted, "event"), "draft_promoted");
        let entries = rows(data(&promoted), "entries");
        assert_eq!(entries.len(), 2);
        for (entry, review) in entries.iter().zip(&reviews) {
            let retained = PostIntent::decode(&decode_hex(text(data(review), "bytes"))).unwrap();
            assert_eq!(
                f.entry(entry.as_str().unwrap()).proposal,
                *retained.proposal()
            );
        }
        let after = head(&f.book);
        let retry = ok(&f.book, &promote);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(rows(data(&retry), "entries"), entries);
        assert_eq!(head(&f.book), after);
        // Both aggregate and allocated publications remain valid history.
        for (account, carrying) in [("1200", "120.00 USD"), ("2200", "-60.00 USD")] {
            let observed = f.review("after-atomic-revaluation", account, &rate);
            assert_eq!(text(&observed, "event"), "fx_revaluation_noop");
            assert_eq!(text(data(&observed), "current_carrying_net"), carrying);
        }
        assert_eq!(head(&f.book), after);

        verify_atomic_fx_report(&f);
    }
}

fn verify_atomic_fx_report(f: &Fixture) {
    let certificate_file = f.dir.join("atomic-fx.cert");
    let (status, certified) = run_many(
        &f.book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-01-31",
            "--certificate-out",
            certificate_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(status, 0, "{certified:?}");
    assert_eq!(certified.len(), 2);
    assert_eq!(text(&certified[1], "event"), "report_certificate");
    let certificate =
        fa::ReportArtifact::decode(&std::fs::read(&certificate_file).unwrap()).unwrap();
    let locator = format!("C:{}", text(data(&certified[1]), "oid"));
    let checkpoint = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let signed = ok(
        &f.book,
        &[
            "proof",
            "signed-checkpoint",
            "--state",
            text(data(&checkpoint), "oid"),
        ],
    );
    let key: [u8; 32] = decode_hex(text(data(&signed), "checkpoint_public_key"))
        .try_into()
        .unwrap();
    let exported = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &locator,
            "--state",
            text(data(&checkpoint), "oid"),
        ],
    );
    let verified = fa_verify::report::verify_report_expected(
        &decode_hex(text(data(&exported), "bytes")),
        &[key],
        None,
        Some(&decode_hex(text(data(&exported), "receipt"))),
        Some(certificate.digest()),
    )
    .expect("atomic native FX revaluations reproduce from their signed functional artifact");
    assert_eq!(verified.output, certificate.output());
    assert!(verified.functional_trial_balance.is_some());
}

#[test]
fn entity_revaluations_share_one_account_batch_and_replay_offline() {
    const DRAFT: &str = "january-entity-exposures";
    for allocated in [false, true] {
        let f = Fixture::with_entities(&["A:Alpha", "B:Beta"]);
        f.post_source_for("entity-a-receivable", false, "100.00", Some("A"));
        f.post_source_for("entity-b-receivable", false, "75.00", Some("B"));
        let closing = f.closing_rate(12);
        let rate = format!("D:{}", text(data(&closing), "oid"));
        let at = head(&f.book).to_string();
        if !allocated {
            let mixed = "mixed-fx-modes";
            agent_ok(&f, &["draft", "new", mixed]);
            let single = |entity, key| {
                vec![
                    "close",
                    "stage-fx",
                    "--period",
                    PERIOD,
                    "--account",
                    "1200",
                    "--entity",
                    entity,
                    "--key",
                    key,
                    "--rate",
                    rate.as_str(),
                    "--as-known-at",
                    at.as_str(),
                    "--draft",
                    mixed,
                ]
            };
            agent_ok(&f, &single("A", "entity-a-aggregate"));
            let mut changed = single("B", "entity-b-allocated");
            changed.push("--allocate-open-items");
            let (status, refusal) = fx_agent(&f, &["read", "post"], &changed);
            assert_eq!(status, 3, "{refusal:?}");
            assert_eq!(
                text(data(&refusal), "refusal_id"),
                code::CLASS_NOT_IMPLEMENTED
            );
            let draft = ok(&f.book, &["draft", "show", mixed]);
            assert_eq!(rows(data(&draft), "intents").len(), 1);
        }
        agent_ok(&f, &["draft", "new", DRAFT]);
        let baseline = ok(&f.book, &["tb", "--period", PERIOD]);
        let rates = ok(
            &f.book,
            &[
                "close",
                "fx-rates",
                "--period",
                PERIOD,
                "--as-known-at",
                &at,
            ],
        );
        let scopes = rows(data(&rates), "scopes");
        assert_eq!(scopes.len(), 2);
        let bindings: Vec<_> = scopes
            .iter()
            .map(|scope| {
                format!(
                    "{}/{}={rate}",
                    text(scope, "account_vid"),
                    text(scope, "entity")
                )
            })
            .collect();
        let stage = |at: &str, selected: &[&str]| {
            let mut args = vec![
                "close",
                "stage-fx",
                "--period",
                PERIOD,
                "--as-known-at",
                at,
                "--key",
                "revalue-all-entities",
                "--draft",
                DRAFT,
            ];
            if allocated {
                args.push("--allocate-open-items");
            }
            for binding in selected {
                args.extend(["--rate-binding", *binding]);
            }
            fx_agent_many_with_input(&f, &["read", "post"], &args, None)
        };
        for invalid in [vec![bindings[0].as_str()], vec![&bindings[0], &bindings[0]]] {
            let (status, refused) = stage(&at, &invalid);
            assert_eq!(status, 2, "{refused:?}");
        }
        let draft = ok(&f.book, &["draft", "show", DRAFT]);
        assert!(rows(data(&draft), "intents").is_empty());
        let (status, planned) = stage(&at, &[&bindings[1], &bindings[0]]);
        assert_eq!(status, 0, "{planned:?}");
        assert_eq!(planned.len(), 2);
        let control = text(data(&planned[0]), "control_entry");
        for event in &planned {
            assert_eq!(text(event, "event"), "draft_planned");
            assert_eq!(text(data(event), "control_entry"), control);
        }
        let staged: Vec<_> = planned
            .iter()
            .map(|event| text(data(event), "entry"))
            .collect();
        let (status, retry) = stage(&at, &[&bindings[0], &bindings[1]]);
        assert_eq!(status, 0, "{retry:?}");
        assert_eq!(retry.len(), 2);
        for (event, entry) in retry.iter().zip(&staged) {
            assert_eq!(text(data(event), "entry"), *entry);
            assert_eq!(text(data(event), "control_entry"), control);
            assert_eq!(data(event).get("already_recorded"), Some(&Json::Bool(true)));
        }
        let preview = ok(&f.book, &["tb", "--period", PERIOD]);
        assert_eq!(rows(data(&preview), "rows"), rows(data(&baseline), "rows"));

        let promoted = ok(
            &f.book,
            &["draft", "promote", DRAFT, "--as", "fx-controller", "--yes"],
        );
        let entries = rows(data(&promoted), "entries");
        assert_eq!(
            entries
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect::<Vec<_>>(),
            staged
        );
        {
            let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
            let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
            let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
            let sequence = integer(data(&promoted), "recorded_at");
            let amounts = BTreeMap::from([("A", 1000), ("B", 750)].map(|(code, delta)| {
                (
                    fa_model::entity_value_vid(book.context().book_id, code),
                    delta,
                )
            }));
            for (entry, scope) in staged.iter().zip(scopes) {
                let vid = VId(u128::from_str_radix(entry, 16).unwrap());
                let (posted, recorded_at) =
                    book.read_entry(&read_cap, vid).unwrap().unwrap().unwrap();
                assert_eq!(i128::from(recorded_at.0), sequence);
                let expected = VId(u128::from_str_radix(text(scope, "entity"), 16).unwrap());
                assert_eq!(posted.proposal.legs[0].amount.mantissa, amounts[&expected]);
                assert!(posted.proposal.legs.iter().all(|leg| {
                    leg.dimension_set
                        .contains(&(fa_model::LEGAL_ENTITY_DIMENSION, expected))
                }));
            }
        }
        for (entity, carrying) in [("A", "120.00 USD"), ("B", "90.00 USD")] {
            let review = ok(
                &f.book,
                &[
                    "fx",
                    "revalue",
                    "--period",
                    PERIOD,
                    "--account",
                    "1200",
                    "--entity",
                    entity,
                    "--rate",
                    &rate,
                    "--key",
                    "observe-after-promotion",
                    "--review-only",
                ],
            );
            assert_eq!(text(&review, "event"), "fx_revaluation_noop");
            assert_eq!(text(data(&review), "current_carrying_net"), carrying);
        }
        let after = head(&f.book).to_string();
        let (status, noop) = stage(&after, &[&bindings[0], &bindings[1]]);
        assert_eq!(status, 0, "{noop:?}");
        let [noop] = noop.as_slice() else {
            panic!("expected the complete zero inventory");
        };
        assert_eq!(text(noop, "event"), "close_fx_rates");
        let zero = rows(data(noop), "scopes");
        assert_eq!(zero.len(), 2);
        assert!(
            zero.iter()
                .all(|scope| scope.get("noop") == Some(&Json::Bool(true)))
        );
        verify_atomic_fx_report(&f);
    }
}

fn closing_bindings<const N: usize>(
    f: &Fixture,
    at: &str,
    selections: [(&str, &Json); N],
) -> [String; N] {
    let book_id = {
        let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
        book.context().book_id
    };
    let inventory = ok(
        &f.book,
        &["close", "fx-rates", "--period", PERIOD, "--as-known-at", at],
    );
    let scopes = rows(data(&inventory), "scopes");
    assert_eq!(scopes.len(), N);
    selections.map(|(entity, rate)| {
        let vid = fa_model::entity_value_vid(book_id, entity);
        let scope = scopes
            .iter()
            .find(|scope| text(scope, "entity") == format!("{:032x}", vid.0))
            .unwrap();
        format!(
            "{}/{:032x}=D:{}",
            text(scope, "account_vid"),
            vid.0,
            text(data(rate), "oid")
        )
    })
}

fn stage_closing_bindings(f: &Fixture, at: &str, draft: &str, bindings: &[String]) -> (u8, Json) {
    let mut args = vec![
        "close",
        "stage-fx",
        "--period",
        PERIOD,
        "--as-known-at",
        at,
        "--key",
        "mixed-fx-close",
        "--draft",
        draft,
    ];
    for binding in bindings {
        args.extend(["--rate-binding", binding.as_str()]);
    }
    fx_agent(f, &["read", "post"], &args)
}

#[test]
fn mixed_fx_close_inventory_rechecks_omitted_and_new_scopes_before_staging() {
    let f = Fixture::with_entities(&["A:Alpha", "B:Beta", "C:Gamma"]);
    f.post_source_for("mixed-a", false, "100.00", Some("A"));
    f.post_source_for("mixed-b", false, "100.00", Some("B"));
    let adjustment_rate = f.closing_rate(12);
    let noop_rate = f.closing_rate(11);
    for draft in ["original-fx", "refresh-fx", "expanded-fx"] {
        agent_ok(&f, &["draft", "new", draft]);
    }
    let at = head(&f.book).to_string();
    let bindings = closing_bindings(&f, &at, [("A", &adjustment_rate), ("B", &noop_rate)]);
    let stage = |at: &str, draft: &str| stage_closing_bindings(&f, at, draft, &bindings);
    let (status, original) = stage(&at, "original-fx");
    assert_eq!(status, 0, "{}", original.render());
    assert_eq!(text(&original, "event"), "draft_planned");

    f.post_source_for("changed-omitted-b", false, "50.00", Some("B"));
    let changed = head(&f.book);
    let (status, refused) = stage(&at, "refresh-fx");
    assert_eq!(status, 6, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
    assert!(refused.render().contains("omitted FX scope"));
    let draft = ok(&f.book, &["draft", "show", "refresh-fx"]);
    assert!(rows(data(&draft), "intents").is_empty());
    assert_eq!(head(&f.book), changed);

    let (status, retry) = stage(&at, "original-fx");
    assert_eq!(status, 0, "{}", retry.render());
    assert_eq!(
        text(data(&retry), "control_entry"),
        text(data(&original), "control_entry")
    );
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), changed);

    let refreshed = changed.to_string();
    let (status, planned) = stage(&refreshed, "refresh-fx");
    assert_eq!(status, 0, "{}", planned.render());
    assert_eq!(text(&planned, "event"), "draft_planned");
    f.post_source_for("new-scope-c", false, "25.00", Some("C"));
    let expanded = head(&f.book);
    let (status, refused) = stage(&refreshed, "expanded-fx");
    assert_eq!(status, 6, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
    assert!(refused.render().contains("FX closing inventory changed"));
    let draft = ok(&f.book, &["draft", "show", "expanded-fx"]);
    assert!(rows(data(&draft), "intents").is_empty());
    assert_eq!(head(&f.book), expanded);
}

#[test]
fn retained_fx_close_inventory_is_rechecked_at_rehearsal_and_promotion() {
    for new_scope in [false, true] {
        const DRAFT: &str = "retained-fx-close";
        let f = Fixture::with_entities(&["A:Alpha", "B:Beta", "C:Gamma"]);
        f.post_source_for("retained-a", false, "100.00", Some("A"));
        f.post_source_for("retained-b", false, "100.00", Some("B"));
        let adjustment = f.closing_rate(12);
        let zero = f.closing_rate(11);
        let other_zero = f.rate("other-zero", "period_close", "2026-01-31", 11, "HalfEven");
        agent_ok(&f, &["draft", "new", DRAFT]);
        let at = head(&f.book).to_string();
        let selections = [("A", &adjustment), ("B", &zero)];
        let bindings = closing_bindings(&f, &at, selections);
        let stage = |bindings: &[String]| stage_closing_bindings(&f, &at, DRAFT, bindings);
        let (status, initial) = stage(&bindings);
        assert_eq!(status, 0, "{}", initial.render());

        let branch = format!("draft:{DRAFT}");
        let rehearse = ["tb", "--period", PERIOD, "--branch", &branch];
        let promote = ["draft", "promote", DRAFT, "--as", "fx-controller", "--yes"];
        let before = head(&f.book);
        let rehearsal = ok(&f.book, &rehearse);
        let trunk = ok(&f.book, &["tb", "--period", PERIOD]);
        assert_ne!(rows(data(&rehearsal), "rows"), rows(data(&trunk), "rows"));
        assert_eq!(head(&f.book), before);

        if new_scope {
            let rate = f.rate("draft-payable", "spot_close", "2026-01-05", 11, "HalfEven");
            let oid = text(data(&rate), "oid");
            let companion = format!(
                r#"{{"effective_date":"2026-01-05","idempotency_key":"draft-payable","legs":[{{"side":"debit","account":"6000","amount":"25.00 EUR","entity":"C"}},{{"side":"credit","account":"2200","amount":"25.00 EUR","entity":"C"}}],"fx":{{"law":"SpotClose","rates":["D:{oid}"]}}}}"#
            );
            let after_rate = head(&f.book);
            let (status, refused) = fx_agent_with_input(
                &f,
                &["read", "post"],
                &[
                    "post",
                    "--intent",
                    "-",
                    "--draft",
                    DRAFT,
                    "--evidence",
                    &f.evidence,
                ],
                Some(&companion),
            );
            assert_eq!(status, 6, "{}", refused.render());
            assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
            assert!(
                refused
                    .render()
                    .contains("another draft member changes a routed FX source")
            );
            assert_eq!(head(&f.book), after_rate);
        }

        let (key, entity, detail) = if new_scope {
            ("retained-c", "C", "FX closing inventory changed")
        } else {
            ("changed-retained-b", "B", "omitted FX scope")
        };
        f.post_source_for(key, false, "50.00", Some(entity));
        let changed = head(&f.book);
        for command in [&rehearse[..], &promote[..]] {
            let (status, refused) = run(&f.book, command, None);
            assert_eq!(status, 6, "{command:?}: {}", refused.render());
            assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
            assert!(refused.render().contains(detail));
            assert_eq!(head(&f.book), changed);
        }
        let (status, retry) = stage(&bindings);
        assert_eq!(status, 0, "{}", retry.render());
        assert_eq!(
            text(data(&retry), "control_entry"),
            text(data(&initial), "control_entry")
        );
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        let different = closing_bindings(&f, &at, [("A", &adjustment), ("B", &other_zero)]);
        let (status, refused) = stage(&different);
        assert_eq!(status, 6, "{}", refused.render());
        assert_eq!(head(&f.book), changed);
        let draft = ok(&f.book, &["draft", "show", DRAFT]);
        assert_eq!(text(data(&draft).get("draft").unwrap(), "state"), "open");
        assert_eq!(rows(data(&draft), "intents").len(), 1);

        let fresh_draft = "fresh-retained-close";
        agent_ok(&f, &["draft", "new", fresh_draft]);
        let now = head(&f.book).to_string();
        let fresh = if new_scope {
            closing_bindings(&f, &now, [selections[0], selections[1], ("C", &zero)]).to_vec()
        } else {
            closing_bindings(&f, &now, selections).to_vec()
        };
        let (status, fresh_plan) = stage_closing_bindings(&f, &now, fresh_draft, &fresh);
        assert_eq!(status, 0, "{}", fresh_plan.render());
        let promote = [
            "draft",
            "promote",
            fresh_draft,
            "--as",
            "fx-controller",
            "--yes",
        ];
        let posted = ok(&f.book, &promote);
        assert_eq!(text(&posted, "event"), "draft_promoted");
        assert_eq!(rows(data(&posted), "entries").len(), 1);
        f.post_source_for("after-fx-promotion", false, "25.00", Some("B"));
        let after = head(&f.book);
        let retry = ok(&f.book, &promote);
        assert_eq!(
            rows(data(&retry), "entries"),
            rows(data(&posted), "entries")
        );
        assert_eq!(head(&f.book), after);
    }
}

#[test]
fn revaluation_draft_restoration_refuses_mode_changes_and_stale_source_publication() {
    const DRAFT: &str = "reviewed-fx-source";
    let f = Fixture::new();
    f.post_source("original-draft-exposure", false, "100.00");
    let closing = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    agent_ok(&f, &["draft", "new", DRAFT]);
    let request = [
        "fx",
        "revalue",
        "--period",
        PERIOD,
        "--account",
        "1200",
        "--rate",
        &rate,
        "--key",
        "retained-agent-fx",
        "--review-only",
    ];
    let review = agent_ok(&f, &request);
    let append = [
        "fx",
        "revalue",
        "--review",
        text(data(&review), "bytes"),
        "--digest",
        text(data(&review), "review_digest"),
        "--draft",
        DRAFT,
    ];
    let before = head(&f.book);
    for grants in [&["read"][..], &["post"][..]] {
        let (status, refused) = fx_agent(&f, grants, &append);
        assert_eq!(status, 7, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), code::CAPABILITY);
        assert_eq!(head(&f.book), before);
    }
    for extra in [
        vec!["--dry-run"],
        vec!["--review-only"],
        vec!["--plan-out", "unwritten.plan"],
        vec!["--plan", "unread.plan"],
        vec!["--allocate-open-items"],
        vec!["--account", "2200"],
        vec!["--rate", &rate],
        vec!["--key", "unreviewed-key"],
        vec!["--post"],
        vec!["--yes"],
    ] {
        let mut args = append.to_vec();
        args.extend(extra);
        let (status, refused) = fx_agent(&f, &["read", "post"], &args);
        assert_ne!(status, 0, "{}", refused.render());
        assert_eq!(head(&f.book), before);
    }
    let mut fresh_draft = request.to_vec();
    fresh_draft.extend(["--draft", DRAFT]);
    assert_ne!(fx_agent(&f, &["read", "post"], &fresh_draft).0, 0);
    let mut wrong_holder = append.to_vec();
    wrong_holder.extend(["--as", "different-fx-preparer"]);
    let (status, refused) = run(&f.book, &wrong_holder, None);
    assert_eq!(status, 2, "{}", refused.render());
    let wrong_digest = "00".repeat(32);
    let mut wrong_review = append;
    wrong_review[5] = &wrong_digest;
    assert_ne!(fx_agent(&f, &["read", "post"], &wrong_review).0, 0);
    wrong_review = append;
    wrong_review[3] = "/outside-launch-root/fx.review";
    assert_ne!(fx_agent(&f, &["read", "post"], &wrong_review).0, 0);
    assert_eq!(head(&f.book), before);
    let planned = agent_ok(&f, &append);
    assert_eq!(text(&planned, "event"), "draft_planned");

    let mut second_request = request;
    second_request[9] = "second-agent-fx";
    let second = agent_ok(&f, &second_request);
    let before = head(&f.book);
    let (status, refused) = fx_agent(
        &f,
        &["read", "post"],
        &[
            "fx",
            "revalue",
            "--review",
            text(data(&second), "bytes"),
            "--digest",
            text(data(&second), "review_digest"),
            "--draft",
            DRAFT,
        ],
    );
    assert_ne!(
        status,
        0,
        "revaluations of the same source must refuse: {}",
        refused.render()
    );
    assert_eq!(head(&f.book), before);

    f.post_source("later-draft-exposure", false, "50.00");
    let before = head(&f.book);
    let original = ok(&f.book, &["tb", "--period", PERIOD]);
    let (status, refused) = run(
        &f.book,
        &["draft", "promote", DRAFT, "--as", "fx-controller", "--yes"],
        None,
    );
    assert_eq!(status, 6, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
    assert_eq!(head(&f.book), before);
    let current = ok(&f.book, &["tb", "--period", PERIOD]);
    assert_eq!(rows(data(&current), "rows"), rows(data(&original), "rows"));
    let draft = ok(&f.book, &["draft", "show", DRAFT]);
    assert_eq!(text(data(&draft).get("draft").unwrap(), "state"), "open");
    assert_eq!(rows(data(&draft), "intents").len(), 1);
}

#[test]
fn retained_review_plan_and_cli_post_preserve_signed_cumulative_adjustments_and_exact_retries() {
    let f = Fixture::new();
    let asset = f.post_source("customer-invoice", false, "100.00");
    let liability = f.post_source("supplier-invoice", true, "100.00");
    let original_asset = f.entry(text(data(&asset), "vid"));
    let original_liability = f.entry(text(data(&liability), "vid"));
    let closing = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let before = head(&f.book);
    let (review_file, reviewed) = f.save_review("asset-120", "1200", &rate);
    assert_eq!(text(&reviewed, "event"), "fx_revaluation_reviewed");
    assert_eq!(
        head(&f.book),
        before,
        "review publishes no entry or metadata"
    );
    for (field, expected) in [
        ("period", PERIOD),
        ("closing_date", "2026-01-31"),
        ("source_native_net", "100.00 EUR"),
        ("source_base_net", "110.00 USD"),
        ("prior_adjustment_net", "0.00 USD"),
        ("current_carrying_net", "110.00 USD"),
        ("target_base_net", "120.00 USD"),
        ("delta", "10.00 USD"),
    ] {
        assert_eq!(text(data(&reviewed), field), expected, "{field}");
    }
    assert_eq!(integer(data(&reviewed), "known_at"), before);
    assert_eq!(
        leg_nets(&reviewed),
        BTreeMap::from([("1290".into(), 1_000), ("4700".into(), -1_000)]),
    );
    let saved = std::fs::read(&review_file).unwrap();
    assert_eq!(saved, decode_hex(text(data(&reviewed), "bytes")));
    let intent = PostIntent::decode(&saved).unwrap();
    assert_eq!(intent.canonical_bytes().unwrap(), saved);
    assert_eq!(intent.proposal().class, EntryClass::REVALUATION);
    assert_eq!(
        hex(&intent.digest().unwrap()),
        text(data(&reviewed), "review_digest")
    );
    let basis = FxRevaluationBasis::decode(
        &intent
            .proposal()
            .extensions
            .iter()
            .find(|(tag, _)| *tag == FX_REVALUATION_EXTENSION)
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(hex(&basis.rate_document.0), text(data(&closing), "oid"));
    assert_eq!(hex(&basis.rate_commit), text(data(&closing), "doc_commit"));
    assert_eq!(hex(&basis.routes_digest), text(data(&f.routes), "digest"));
    assert_eq!(
        hex(&basis.source_digest),
        text(data(&reviewed), "source_digest")
    );
    assert_eq!(i128::from(basis.observed_at.0), before);
    let plan_file = f.save_plan(
        "asset-120",
        &review_file,
        text(data(&reviewed), "review_digest"),
    );
    let plan = PostPlan::decode(&std::fs::read(&plan_file).unwrap()).unwrap();
    assert_eq!(
        plan.proposal(),
        intent.proposal(),
        "sealed reviewed proposal survives reopening"
    );
    assert_eq!(head(&f.book), before, "planning publishes nothing");
    let posted = f.commit(&plan_file);
    // plan_committed carries the entry identity, not its class; the class
    // is the committed proposal's, which is the reviewed one (Revaluation).
    assert_eq!(text(&posted, "event"), "plan_committed");
    assert_eq!(
        f.entry(text(data(&posted), "vid")).proposal,
        *intent.proposal()
    );

    let liability_review = f.review("liability-120", "2200", &rate);
    for (field, expected) in [
        ("source_native_net", "-100.00 EUR"),
        ("source_base_net", "-110.00 USD"),
        ("current_carrying_net", "-110.00 USD"),
        ("target_base_net", "-120.00 USD"),
        ("delta", "-10.00 USD"),
    ] {
        assert_eq!(text(data(&liability_review), field), expected, "{field}");
    }
    assert_eq!(
        leg_nets(&liability_review),
        BTreeMap::from([("2290".into(), -1_000), ("6700".into(), 1_000)]),
    );
    let liability_post = ok(
        &f.book,
        &[
            "fx",
            "revalue",
            "--review",
            text(data(&liability_review), "bytes"),
            "--digest",
            text(data(&liability_review), "review_digest"),
            "--yes",
        ],
    );
    assert_eq!(text(&liability_post, "event"), "posted");
    let liability_intent =
        PostIntent::decode(&decode_hex(text(data(&liability_review), "bytes"))).unwrap();
    assert_eq!(
        f.entry(text(data(&liability_post), "vid")).proposal,
        *liability_intent.proposal()
    );

    let before_noop = head(&f.book);
    for (account, carrying) in [("1200", "120.00 USD"), ("2200", "-120.00 USD")] {
        let noop = ok(
            &f.book,
            &[
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                account,
                "--rate",
                &rate,
                "--key",
                "no-empty-adjustment",
                "--yes",
            ],
        );
        assert_eq!(text(&noop, "event"), "fx_revaluation_noop");
        assert_eq!(text(data(&noop), "current_carrying_net"), carrying);
        assert_eq!(text(data(&noop), "target_base_net"), carrying);
        assert_eq!(head(&f.book), before_noop);
    }

    let next_quote = f.closing_rate(13);
    let next_rate = format!("D:{}", text(data(&next_quote), "oid"));
    for (account, sign) in [("1200", 1), ("2200", -1)] {
        let key = format!("{account}-130");
        let next = f.review(&key, account, &next_rate);
        let units = UnitRegistry::embedded().unwrap();
        for (field, expected) in [
            ("source_base_net", sign * 11_000),
            ("prior_adjustment_net", sign * 1_000),
            ("current_carrying_net", sign * 12_000),
            ("target_base_net", sign * 13_000),
            ("delta", sign * 1_000),
        ] {
            assert_eq!(
                Amount::parse(text(data(&next), field), &units)
                    .unwrap()
                    .mantissa,
                expected
            );
        }
        let later = ok(
            &f.book,
            &[
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                account,
                "--rate",
                &next_rate,
                "--key",
                &key,
                "--yes",
            ],
        );
        assert_eq!(text(&later, "event"), "posted");
        let entry = f.entry(text(data(&later), "vid"));
        assert_eq!(entry.proposal.legs.len(), 2);
        assert!(
            entry
                .proposal
                .legs
                .iter()
                .all(|leg| leg.amount.mantissa == 1_000)
        );
        assert_eq!(
            entry.proposal.legs[0].side,
            if sign == 1 { Side::Debit } else { Side::Credit }
        );
    }
    let before_retry = head(&f.book);
    let retry = f.commit(&plan_file);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&retry), "vid"), text(data(&posted), "vid"));
    let (status, restored_retry) = run(
        &f.book,
        &[
            "fx",
            "revalue",
            "--review",
            "-",
            "--digest",
            text(data(&liability_review), "review_digest"),
            "--yes",
        ],
        Some(&liability_intent.canonical_bytes().unwrap()),
    );
    assert_eq!(status, 0, "{}", restored_retry.render());
    // A direct post retry reports `recorded` (fa post's retry event); only
    // plan commits carry already_recorded.
    assert_eq!(text(&restored_retry, "event"), "recorded");
    assert_eq!(
        text(data(&restored_retry), "vid"),
        text(data(&liability_post), "vid")
    );
    assert_eq!(head(&f.book), before_retry);
    assert_eq!(f.entry(text(data(&asset), "vid")), original_asset);
    assert_eq!(f.entry(text(data(&liability), "vid")), original_liability);

    let functional = ok(&f.book, &["tb", "--functional", "--period", PERIOD]);
    for side in ["debits", "credits"] {
        assert_eq!(
            text(data(&functional).get("totals").unwrap(), side),
            "260.00 USD"
        );
    }
    let native = ok(&f.book, &["tb", "--period", PERIOD]);
    for (unit, expected) in [("EUR", "200.00 EUR"), ("USD", "40.00 USD")] {
        let total = rows(data(&native), "unit_totals")
            .iter()
            .find(|row| text(row, "unit") == unit)
            .unwrap();
        assert_eq!(text(total, "debits"), expected);
        assert_eq!(text(total, "credits"), expected);
    }
    assert_eq!(head(&f.book), before_retry);
}

#[test]
fn a_later_invoice_invalidates_saved_review_and_plan_without_publishing_stale_amounts() {
    let f = Fixture::new();
    f.post_source("reviewed-exposure", false, "100.00");
    let closing = f.closing_rate(12);
    let rate = format!("D:{}", text(data(&closing), "oid"));
    let (review_file, review) = f.save_review("stale-close", "1200", &rate);
    let digest = text(data(&review), "review_digest");
    let plan = f.save_plan("stale-close", &review_file, digest);
    f.post_source("later-exposure", false, "50.00");
    let before = head(&f.book);
    let attempts = [
        vec![
            "fx",
            "revalue",
            "--review",
            &review_file,
            "--digest",
            digest,
            "--yes",
        ],
        vec![
            "fx",
            "revalue",
            "--review",
            &review_file,
            "--digest",
            digest,
            "--dry-run",
        ],
        vec!["commit", "--plan", &plan, "--grant", "read", "--yes"],
    ];
    for args in attempts {
        let (status, refused) = run(&f.book, &args, None);
        assert_eq!(status, 6, "{args:?}: {}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
        assert_eq!(head(&f.book), before);
    }
    let fresh = f.review("fresh-close", "1200", &rate);
    assert_ne!(
        text(data(&fresh), "source_digest"),
        text(data(&review), "source_digest")
    );
    for (field, expected) in [
        ("source_native_net", "150.00 EUR"),
        ("source_base_net", "165.00 USD"),
        ("current_carrying_net", "165.00 USD"),
        ("target_base_net", "180.00 USD"),
        ("delta", "15.00 USD"),
    ] {
        assert_eq!(text(data(&fresh), field), expected, "{field}");
    }
    let fresh_plan = f.save_plan(
        "fresh-close",
        text(data(&fresh), "bytes"),
        text(data(&fresh), "review_digest"),
    );
    let posted = f.commit(&fresh_plan);
    assert_eq!(text(&posted, "event"), "plan_committed");
    let committed = f.entry(text(data(&posted), "vid")).proposal;
    assert_eq!(committed.class, EntryClass::REVALUATION);
    assert!(
        committed
            .legs
            .iter()
            .all(|leg| leg.amount.mantissa == 1_500)
    );
}

#[test]
fn current_read_authority_precedes_rate_and_review_file_access_even_for_historical_routes() {
    let f = Fixture::new();
    let route_pin = integer(data(&f.routes), "recorded_at").to_string();
    let post_only = f.path("post-only.token");
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "fx-poster",
            "--profile",
            "human",
            "--op",
            "post",
            "--grant",
            "issue_capability",
            "--grant",
            "post",
            "--out",
            &post_only,
        ],
    );
    let reader = f.path("route-reader.token");
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "fx-route-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--known-at-most",
            &route_pin,
            "--out",
            &reader,
        ],
    );
    f.post_source("later-invoice", false, "100.00");
    let before = head(&f.book);
    let absent = format!("D:{}", "ff".repeat(32));
    let missing_review = f.path("no-such-review");
    let digest = "00".repeat(32);
    for args in [
        vec![
            "--token",
            &post_only,
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &absent,
            "--key",
            "denied",
            "--review-only",
        ],
        vec![
            "--token",
            &post_only,
            "fx",
            "revalue",
            "--review",
            &missing_review,
            "--digest",
            &digest,
            "--dry-run",
        ],
    ] {
        let (status, denied) = run(&f.book, &args, None);
        assert_eq!(status, 7, "{}", denied.render());
        assert_eq!(text(data(&denied), "refusal_id"), code::CAPABILITY);
        assert!(text(data(&denied), "message").contains("read"));
        assert_eq!(head(&f.book), before);
    }
    let historical = ok(
        &f.book,
        &[
            "--token",
            &reader,
            "fx",
            "routes",
            "show",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            &route_pin,
        ],
    );
    assert_eq!(text(&historical, "event"), "fx_routes");
    assert_eq!(data(&historical).get("found"), Some(&Json::Bool(true)));
    assert_eq!(
        integer(data(&historical), "known_at").to_string(),
        route_pin
    );
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at").to_string(),
        route_pin
    );
    assert_eq!(
        text(data(&historical), "digest"),
        text(data(&f.routes), "digest")
    );
    let route_codes: BTreeMap<_, _> = rows(data(&historical), "routes")
        .iter()
        .map(|route| {
            (
                text(route, "account"),
                (
                    text(route, "valuation_account"),
                    text(route, "unrealized_account"),
                ),
            )
        })
        .collect();
    assert_eq!(
        route_codes,
        BTreeMap::from([("1200", ("1290", "4700")), ("2200", ("2290", "6700"))])
    );
    let before_denied = head(&f.book);
    let (status, denied) = run(
        &f.book,
        &[
            "--token",
            &reader,
            "fx",
            "routes",
            "show",
            "--as-of",
            "2026-01-31",
        ],
        None,
    );
    assert_eq!(status, 7, "{}", denied.render());
    assert!(text(data(&denied), "message").contains("known_at"));
    assert!(
        matches!(denied.get("coordinate"), None | Some(Json::Null)),
        "{}",
        denied.render()
    );
    assert!(
        matches!(denied.get("book"), None | Some(Json::Null)),
        "{}",
        denied.render()
    );
    assert_eq!(head(&f.book), before_denied);
    assert_eq!(
        head(&f.book),
        before + access_events_since(&f.book, before),
        "only the token session's AccessEvents were written"
    );

    // An explicit future sequence (head + 1) must refuse before AccessEvent
    // advances HEAD to that sequence.
    let open_reader = f.path("open-route-reader.token");
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "fx-open-route-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--out",
            &open_reader,
        ],
    );
    let before_future = head(&f.book);
    let future_seq = (before_future + 1).to_string();
    let (status, denied_future) = run(
        &f.book,
        &[
            "--token",
            &open_reader,
            "fx",
            "routes",
            "show",
            "--as-of",
            "2026-01-31",
            "--as-known-at",
            &future_seq,
        ],
        None,
    );
    assert_eq!(status, 2, "{}", denied_future.render());
    assert!(
        text(data(&denied_future), "message").contains("cannot select a future recorded sequence"),
        "{}",
        denied_future.render()
    );
    assert!(
        matches!(denied_future.get("coordinate"), None | Some(Json::Null)),
        "{}",
        denied_future.render()
    );
    assert_eq!(head(&f.book), before_future);
}

#[test]
fn closing_rate_law_and_unambiguous_review_selectors_are_required_before_publication() {
    let f = Fixture::new();
    f.post_source("exposure", false, "100.00");
    let valid = f.closing_rate(12);
    let wrong_date = f.rate("wrong-date", "period_close", "2026-01-30", 12, "HalfEven");
    let wrong_purpose = f.rate("wrong-purpose", "spot_close", "2026-01-31", 12, "HalfEven");
    let wrong_rounding = f.rate("wrong-rounding", "period_close", "2026-01-31", 12, "HalfUp");
    let before = head(&f.book);
    for (key, rate) in [
        ("wrong-date", wrong_date),
        ("wrong-purpose", wrong_purpose),
        ("wrong-rounding", wrong_rounding),
    ] {
        let selected = format!("D:{}", text(data(&rate), "oid"));
        let (status, refused) = run(
            &f.book,
            &[
                "fx",
                "revalue",
                "--period",
                PERIOD,
                "--account",
                "1200",
                "--rate",
                &selected,
                "--key",
                key,
                "--review-only",
            ],
            None,
        );
        assert_eq!(status, 2, "{key}: {}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), code::STRUCTURE);
        assert_eq!(head(&f.book), before);
    }
    let selected = format!("D:{}", text(data(&valid), "oid"));
    let good = f.review("valid-close", "1200", &selected);
    assert_eq!(text(data(&good), "delta"), "10.00 USD");
    let missing_book = f.dir.join("no-such-book");
    let missing_review = f.path("no-such-review");
    let digest = "00".repeat(32);
    for args in [
        vec![
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &selected,
            "--review-only",
        ],
        vec!["fx", "revalue", "--review", &missing_review, "--dry-run"],
        vec![
            "fx",
            "revalue",
            "--review",
            &missing_review,
            "--digest",
            "invalid",
            "--dry-run",
        ],
        vec![
            "fx",
            "revalue",
            "--review",
            &missing_review,
            "--digest",
            &digest,
            "--period",
            PERIOD,
            "--dry-run",
        ],
        vec![
            "fx",
            "revalue",
            "--period",
            PERIOD,
            "--account",
            "1200",
            "--rate",
            &selected,
            "--key",
            "ambiguous",
            "--review-only",
            "--dry-run",
        ],
    ] {
        let (status, refused) = run(&missing_book, &args, None);
        assert_eq!(status, 2, "{args:?}: {}", refused.render());
    }
    assert!(!missing_book.exists());
    assert_eq!(head(&f.book), before);
}
