//! Exercise native asset schedules and source-derived charges through the real
//! CLI, including retained reviews, cumulative rounding, plans and refusals.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fa::{Book, BookKeys, Entropy, PostIntent, PostPlan, SchemaControlReview};
use fa_cli::json::{self, Json};
use fa_journal::refusal::code;
use fa_model::{AssetScheduleSpec, ControlPayload, Entry, EntryClass};
use fa_money::{Amount, Side, UnitRegistry};
use fgdb_types::VId;

const FIRST: &str = "FY2026-P01";
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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

fn call_many(book: &Path, step: &str, args: &[&str], expected: i32) -> Vec<Json> {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(Stdio::null())
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let status = output.status.code().unwrap();
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(
        status, expected,
        "{step}: argv={args:?}\nstdout={stdout}\nstderr={stderr}"
    );
    let registry = fa_cli::verbs::registry().unwrap();
    lines
        .into_iter()
        .map(|line| {
            registry.check_line(line).unwrap_or_else(|error| {
                panic!("{step}: {error}\nstdout={stdout}\nstderr={stderr}")
            });
            json::parse(line)
                .unwrap_or_else(|error| panic!("{step}: invalid robot JSON: {error:?}"))
        })
        .collect()
}

fn call(book: &Path, step: &str, args: &[&str], expected: i32) -> Json {
    let mut events = call_many(book, step, args, expected);
    assert_eq!(events.len(), 1, "{step}: {events:?}");
    events.pop().unwrap()
}

fn ok(book: &Path, step: &str, args: &[&str]) -> Json {
    call(book, step, args, 0)
}

fn head(book: &Path) -> i128 {
    let info = ok(book, "read frontier", &["book", "info"]);
    integer(info.get("coordinate").unwrap(), "known_at")
}

fn asset_agent(f: &Fixture, grants: &[&str], args: &[&str]) -> (u8, Json) {
    let authority = fa_cli::authority::LaunchAuthority::new(
        f.book.clone(),
        None,
        "asset-agent",
        fa_cli::authority::LaunchProfile::Agent,
        grants,
    )
    .expect("fixed asset Agent authority");
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--json".into());
    let (status, output) = fa_cli::entry::fa_with_authority(
        &argv,
        fa_cli::cli::Files {
            cwd: None,
            stdin: fa_cli::cli::Stdin::Missing,
        },
        &authority,
        true,
    );
    let lines: Vec<_> = output.stdout.lines().collect();
    assert_eq!(lines.len(), 1, "args={args:?}: {output:?}");
    fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0])
        .expect("registered asset Agent result");
    let event = json::parse(lines[0]).expect("robot line");
    assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
    (status, event)
}

fn agent_ok(f: &Fixture, args: &[&str]) -> Json {
    let (status, event) = asset_agent(f, &["read", "post"], args);
    assert_eq!(status, 0, "args={args:?}: {}", event.render());
    event
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
    acquisition: String,
    first_period: String,
    acquisition_date: String,
}

impl Fixture {
    fn new() -> Self {
        Self::on_calendar(
            "monthly",
            None,
            "2026-01-05",
            FIRST,
            &[2026],
            &[FIRST, "FY2026-P02", "FY2026-P03", "FY2026-P04"],
        )
    }

    fn on_calendar(
        calendar: &str,
        custom_periods: Option<&str>,
        acquisition_date: &str,
        first_period: &str,
        years: &[i32],
        service_periods: &[&str],
    ) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let path = std::env::temp_dir().join(format!(
                "fa-asset-cost-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create retained fixture {}: {error}", path.display()),
            }
        };
        let book = dir.join("book");
        let calendar_file = dir.join("periods.json");
        let mut create = vec![
            "book",
            "create",
            "--name",
            "Asset cost CLI",
            "--calendar",
            calendar,
        ];
        if let Some(periods) = custom_periods {
            std::fs::write(&calendar_file, periods).unwrap();
            create.extend(["--periods", calendar_file.to_str().unwrap()]);
        }
        ok(&book, "create book", &create);
        let chart = dir.join("chart.json");
        std::fs::write(&chart, r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1500","name":"Long lived asset","type":"Asset","unit":"USD"},
            {"code":"1590","name":"Accumulated cost","type":"Asset","normal_balance":"credit","unit":"USD"},
            {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
            {"code":"6100","name":"Asset cost expense","type":"Expense","unit":"USD"}
        ]}"#).unwrap();
        ok(
            &book,
            "import chart",
            &["chart", "import", chart.to_str().unwrap()],
        );
        for year in years {
            ok(
                &book,
                "materialize year",
                &["period", "create", "--fiscal-year", &year.to_string()],
            );
        }
        for period in service_periods {
            ok(&book, "open service period", &["period", "open", period]);
        }
        let source = dir.join("invoice.txt");
        std::fs::write(
            &source,
            "Acquisition invoice and approved service-life estimate.",
        )
        .unwrap();
        let document = ok(
            &book,
            "retain invoice",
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
        let mut fixture = Self {
            dir,
            book,
            evidence: format!("D:{}", text(data(&document), "oid")),
            acquisition: String::new(),
            first_period: first_period.into(),
            acquisition_date: acquisition_date.into(),
        };
        let acquisition = fixture.post_source("asset-acquisition", "1500", "1000", "100.00");
        fixture.acquisition = text(data(&acquisition), "vid").into();
        fixture
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    fn post_source(&self, key: &str, debit: &str, credit: &str, amount: &str) -> Json {
        let path = self.path(&format!("{key}.json"));
        std::fs::write(
            &path,
            format!(
                r#"{{
            "effective_date":"{}","idempotency_key":"{key}","legs":[
                {{"side":"debit","account":"{debit}","amount":"{amount} USD"}},
                {{"side":"credit","account":"{credit}","amount":"{amount} USD"}}
            ]}}"#,
                self.acquisition_date,
            ),
        )
        .unwrap();
        ok(
            &self.book,
            key,
            &["post", "--intent", &path, "--evidence", &self.evidence],
        )
    }

    fn schedule_args<'a>(&'a self, name: &'a str, kind: &'a str, salvage: &'a str) -> Vec<&'a str> {
        self.schedule_args_for_leg(name, kind, salvage, "0")
    }

    fn schedule_args_for_leg<'a>(
        &'a self,
        name: &'a str,
        kind: &'a str,
        salvage: &'a str,
        leg: &'a str,
    ) -> Vec<&'a str> {
        vec![
            "schedule",
            "asset",
            "create",
            name,
            "--kind",
            kind,
            "--acquisition",
            &self.acquisition,
            "--leg",
            leg,
            "--first-period",
            &self.first_period,
            "--periods",
            "3",
            "--salvage",
            salvage,
            "--expense",
            "6100",
            "--accumulated",
            "1590",
            "--rounding-law",
            "HalfEven",
            "--date",
            &self.acquisition_date,
            "--key",
            name,
        ]
    }

    fn schedule(&self, name: &str, kind: &str, salvage: &str) -> (Json, Json, AssetScheduleSpec) {
        let before = head(&self.book);
        let path = self.path(&format!("{name}.review"));
        let mut args = self.schedule_args(name, kind, salvage);
        args.extend(["--review-out", &path]);
        let review = ok(&self.book, "review immutable schedule", &args);
        assert_eq!(text(&review, "event"), "asset_schedule_review");
        assert_eq!(
            head(&self.book),
            before,
            "schedule review publishes nothing"
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes, decode_hex(text(data(&review), "bytes")));
        // A schedule is a Control-origin schema control, retained in its own
        // codec: it is never a PostEntry intent.
        assert!(PostIntent::decode(&bytes).is_err());
        let intent = SchemaControlReview::decode(&bytes).unwrap();
        assert_eq!(intent.canonical_bytes().unwrap(), bytes);
        assert_eq!(
            hex(&intent.digest().unwrap()),
            text(data(&review), "review_digest")
        );
        assert_eq!(
            hex(&intent.proposal().proposal_digest().unwrap()),
            text(data(&review), "proposal_digest")
        );
        assert_eq!(intent.proposal().class, EntryClass::SCHEMA_CONTROL);
        let Some(ControlPayload::SchemaChange {
            kind,
            canonical_bytes,
        }) = &intent.proposal().control
        else {
            panic!("schedule review must retain a schema-control proposal");
        };
        assert_eq!(*kind, fa_model::asset_cost::SCHEMA_CHANGE_ASSET_SCHEDULE);
        let spec = AssetScheduleSpec::decode(canonical_bytes).unwrap();
        assert_eq!(spec.name, name);
        assert_eq!(
            spec.acquisition.vid.0,
            u128::from_str_radix(&self.acquisition, 16).unwrap()
        );
        assert_eq!(spec.acquisition_ordinal, 0);
        assert_eq!(spec.useful_life_periods, 3);
        let recorded = ok(
            &self.book,
            "record exact schedule review",
            &[
                "schedule",
                "asset",
                "create",
                name,
                "--review",
                &path,
                "--digest",
                text(data(&review), "review_digest"),
            ],
        );
        assert_eq!(text(&recorded, "event"), "asset_schedule_recorded");
        assert_eq!(
            data(&recorded).get("already_recorded"),
            Some(&Json::Bool(false))
        );
        let historical = ok(
            &self.book,
            "schedule absent before registration",
            &[
                "schedule",
                "asset",
                "list",
                "--as-known-at",
                &before.to_string(),
            ],
        );
        assert_eq!(integer(data(&historical), "known_at"), before);
        // Earlier schedules of the same book may exist; this one may not.
        assert!(
            rows(data(&historical), "schedules")
                .iter()
                .all(|row| row.get("terms").map(|terms| text(terms, "name")) != Some(name)),
            "{}",
            historical.render()
        );
        let shown = ok(
            &self.book,
            "show schedule",
            &["schedule", "asset", "show", name],
        );
        assert_eq!(
            rows(data(&shown), "schedules"),
            std::slice::from_ref(data(&recorded).get("schedule").unwrap())
        );
        (review, recorded, spec)
    }

    fn charge_args<'a>(
        &'a self,
        verb: &'a str,
        name: &'a str,
        period: &'a str,
        key: &'a str,
    ) -> Vec<&'a str> {
        vec![
            verb,
            "--schedule",
            name,
            "--period",
            period,
            "--key",
            key,
            "--evidence",
            &self.evidence,
        ]
    }

    fn review(&self, verb: &str, name: &str, period: &str, key: &str) -> Json {
        let mut args = self.charge_args(verb, name, period, key);
        args.push("--review-only");
        let before = head(&self.book);
        let reviewed = ok(&self.book, "review cumulative charge", &args);
        assert_eq!(text(&reviewed, "event"), "asset_charge_review");
        assert_eq!(integer(data(&reviewed), "known_at"), before);
        assert_eq!(head(&self.book), before, "charge review publishes nothing");
        reviewed
    }

    fn post_review(&self, verb: &str, review: &Json) -> Json {
        ok(
            &self.book,
            "post unchanged charge",
            &[
                verb,
                "--review",
                text(data(review), "bytes"),
                "--digest",
                text(data(review), "review_digest"),
            ],
        )
    }

    fn plan(&self, verb: &str, review: &Json, name: &str) -> (String, PostPlan) {
        let path = self.path(name);
        let before = head(&self.book);
        let planned = ok(
            &self.book,
            "plan unchanged charge",
            &[
                verb,
                "--review",
                text(data(review), "bytes"),
                "--digest",
                text(data(review), "review_digest"),
                "--dry-run",
                "--plan-out",
                &path,
            ],
        );
        assert_eq!(text(&planned, "event"), "plan");
        assert_eq!(head(&self.book), before, "planning publishes nothing");
        let plan = PostPlan::decode(&std::fs::read(&path).unwrap()).unwrap();
        (path, plan)
    }

    fn commit(&self, path: &str) -> Json {
        ok(
            &self.book,
            "commit native plan",
            &["commit", "--plan", path, "--grant", "read", "--yes"],
        )
    }

    fn entry(&self, vid: &str) -> Entry {
        let keys = BookKeys::load(&self.book.join("book.keys")).unwrap();
        let book = Book::open_dir(&self.book, keys, Entropy::production()).unwrap();
        let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
        book.read_entry(&read_cap, VId(u128::from_str_radix(vid, 16).unwrap()))
            .unwrap()
            .unwrap()
            .unwrap()
            .0
    }
}

fn assert_charge(
    review: &Json,
    spec: &AssetScheduleSpec,
    amount: &str,
    period: &str,
    date: &str,
) -> PostIntent {
    let units = UnitRegistry::embedded().unwrap();
    let expected = Amount::parse(amount, &units).unwrap();
    assert_eq!(text(data(review), "cost"), "100.00 USD");
    assert_eq!(text(data(review), "delta"), amount);
    let bytes = decode_hex(text(data(review), "bytes"));
    let intent = PostIntent::decode(&bytes).unwrap();
    assert_eq!(intent.canonical_bytes().unwrap(), bytes);
    // A charge is an ordinary Intent-origin posting, never a schema control.
    assert!(SchemaControlReview::new(intent.proposal().clone()).is_err());
    assert_eq!(
        hex(&intent.digest().unwrap()),
        text(data(review), "review_digest")
    );
    assert_eq!(
        hex(&intent.proposal().proposal_digest().unwrap()),
        text(data(review), "proposal_digest")
    );
    let proposal = intent.proposal();
    assert_eq!(proposal.class, EntryClass::ADJUSTING);
    assert_eq!(
        proposal.effective_date,
        fa_time::DateDay::parse(date).unwrap()
    );
    assert_eq!(proposal.effective_period.as_ref().unwrap().code, period);
    assert_eq!(proposal.legs.len(), 2);
    assert_eq!(rows(data(review), "legs").len(), 2);
    for (index, account, side) in [
        (0, spec.expense_account, Side::Debit),
        (1, spec.accumulated_account, Side::Credit),
    ] {
        assert_eq!(proposal.legs[index].account_ref, account);
        assert_eq!(proposal.legs[index].side, side);
        assert_eq!(proposal.legs[index].amount, expected);
        assert_eq!(text(&rows(data(review), "legs")[index], "amount"), amount);
        assert_eq!(
            text(&rows(data(review), "legs")[index], "account_vid"),
            format!("{:032x}", account.0)
        );
        let shown = rows(&rows(data(review), "legs")[index], "dimensions");
        assert_eq!(shown.len(), proposal.legs[index].dimension_set.len());
        for (shown, (dimension, value)) in shown.iter().zip(&proposal.legs[index].dimension_set) {
            assert_eq!(integer(shown, "dimension"), i128::from(*dimension));
            assert_eq!(text(shown, "value"), format!("{:032x}", value.0));
        }
    }
    let basis = proposal.asset_charge_basis().unwrap().unwrap();
    assert_eq!(basis.through_period.code, period);
    assert_eq!(
        i128::from(basis.known_at.0),
        integer(data(review), "known_at")
    );
    assert_eq!(
        format!("{:032x}", basis.schedule.vid.0),
        text(data(review), "schedule_entry")
    );
    assert_eq!(
        hex(&basis.schedule.entry_digest),
        text(data(review), "schedule_digest")
    );
    assert_eq!(text(data(review), "kind"), spec.kind.name());
    assert_eq!(
        proposal.evidence.len(),
        1,
        "the invoice survives review and plan transport"
    );
    intent
}

#[test]
fn agent_asset_reviews_promote_independent_depreciation_and_amortization_atomically() {
    const DRAFT: &str = "asset-cost-january";
    let mut f = Fixture::new();
    f.schedule("press", "depreciation", "0.00 USD");
    let second_source = f.post_source("license-acquisition", "1500", "1000", "100.00");
    f.acquisition = text(data(&second_source), "vid").into();
    f.schedule("license", "amortization", "10.00 USD");
    agent_ok(&f, &["draft", "new", DRAFT]);
    let original = ok(
        &f.book,
        "read balances before draft",
        &["tb", "--period", FIRST],
    );
    let mut reviews = Vec::new();
    let mut planned_entries = Vec::new();
    for (verb, schedule, key, delta) in [
        ("depreciate", "press", "draft-press-january", "33.33 USD"),
        ("amortize", "license", "draft-license-january", "30.00 USD"),
    ] {
        let mut request = f.charge_args(verb, schedule, FIRST, key);
        request.push("--review-only");
        let review = agent_ok(&f, &request);
        assert_eq!(text(&review, "event"), "asset_charge_review");
        assert_eq!(text(data(&review), "delta"), delta);
        let append = [
            verb,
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
        let after_append = head(&f.book);
        let retry = agent_ok(&f, &append);
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(
            text(data(&retry), "control_entry"),
            text(data(&planned), "control_entry"),
        );
        assert_eq!(head(&f.book), after_append);
        planned_entries.push(text(data(&planned), "entry").to_string());
        reviews.push(review);
    }
    let current = ok(
        &f.book,
        "draft preserves trunk balances",
        &["tb", "--period", FIRST],
    );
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
        for (retained, review) in draft.intents.iter().zip(&reviews) {
            assert_eq!(
                hex(&retained.intent.canonical_bytes().unwrap()),
                text(data(review), "bytes"),
                "the complete sealed review survives restart",
            );
            assert!(!retained.capability.holds(fa::Op::Approve));
        }
    }
    let before = head(&f.book);
    call(
        &f.book,
        "a Human with the planner's identity cannot self-promote",
        &["draft", "promote", DRAFT, "--as", "asset-agent", "--yes"],
        7,
    );
    assert_eq!(head(&f.book), before);
    let promote = [
        "draft",
        "promote",
        DRAFT,
        "--as",
        "asset-controller",
        "--yes",
    ];
    let promoted = ok(
        &f.book,
        "promote independent source-bound charges",
        &promote,
    );
    assert_eq!(text(&promoted, "event"), "draft_promoted");
    assert_eq!(rows(data(&promoted), "entries").len(), 2);
    for ((entry, expected), review) in rows(data(&promoted), "entries")
        .iter()
        .zip(&planned_entries)
        .zip(&reviews)
    {
        assert_eq!(entry.as_str(), Some(expected.as_str()));
        let retained = PostIntent::decode(&decode_hex(text(data(review), "bytes"))).unwrap();
        assert_eq!(f.entry(expected).proposal, *retained.proposal());
    }
    let after = head(&f.book);
    let retry = ok(&f.book, "retry the exact promotion", &promote);
    assert_eq!(
        data(&retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(head(&f.book), after);
}

#[test]
fn asset_drafts_refuse_stale_sources_and_cannot_bypass_authority_or_review_modes() {
    const DRAFT: &str = "reviewed-asset-charge";
    let f = Fixture::new();
    f.schedule("press", "depreciation", "0.00 USD");
    agent_ok(&f, &["draft", "new", DRAFT]);
    let mut request = f.charge_args("depreciate", "press", FIRST, "agent-press");
    request.push("--review-only");
    let review = agent_ok(&f, &request);
    let append = [
        "depreciate",
        "--review",
        text(data(&review), "bytes"),
        "--digest",
        text(data(&review), "review_digest"),
        "--draft",
        DRAFT,
    ];
    let before = head(&f.book);
    for grants in [&["read"][..], &["post"][..]] {
        let (status, refused) = asset_agent(&f, grants, &append);
        assert_eq!(status, 7, "{}", refused.render());
        assert_eq!(text(data(&refused), "refusal_id"), code::CAPABILITY);
        assert_eq!(head(&f.book), before);
    }
    for extra in [
        vec!["--dry-run"],
        vec!["--review-only"],
        vec!["--plan-out", "unwritten.plan"],
        vec!["--plan", "unread.plan"],
        vec!["--schedule", "press"],
        vec!["--key", "unreviewed-key"],
    ] {
        let mut args = append.to_vec();
        args.extend(extra);
        let (status, refused) = asset_agent(&f, &["read", "post"], &args);
        assert_ne!(status, 0, "{}", refused.render());
        assert_eq!(head(&f.book), before);
    }
    let mut fresh_draft = request.clone();
    fresh_draft.extend(["--draft", DRAFT]);
    assert_ne!(asset_agent(&f, &["read", "post"], &fresh_draft).0, 0);
    let native = &append[..5];
    let (status, refused) = asset_agent(&f, &["read", "post"], native);
    assert_eq!(status, 7, "an Agent cannot publish: {}", refused.render());
    assert_eq!(head(&f.book), before);
    let mut wrong_digest = append;
    wrong_digest[4] = ZERO_DIGEST;
    assert_ne!(asset_agent(&f, &["read", "post"], &wrong_digest).0, 0);
    let mut host_review = append;
    host_review[2] = "/outside-launch-root/asset.review";
    assert_ne!(asset_agent(&f, &["read", "post"], &host_review).0, 0);
    assert_eq!(head(&f.book), before);
    let planned = agent_ok(&f, &append);
    assert_eq!(text(&planned, "event"), "draft_planned");

    // The approved source amount changed after review: the complete draft must
    // refuse without posting its retained, now obsolete recognition a second time.
    let competing = f.review("depreciate", "press", FIRST, "controller-press");
    f.post_review("depreciate", &competing);
    let before = head(&f.book);
    let original = ok(
        &f.book,
        "read competed balances",
        &["tb", "--period", FIRST],
    );
    let refused = call(
        &f.book,
        "refuse stale asset draft promotion",
        &[
            "draft",
            "promote",
            DRAFT,
            "--as",
            "asset-controller",
            "--yes",
        ],
        6,
    );
    assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
    assert_eq!(head(&f.book), before);
    let unchanged = ok(
        &f.book,
        "stale promotion leaves balances unchanged",
        &["tb", "--period", FIRST],
    );
    assert_eq!(
        rows(data(&unchanged), "rows"),
        rows(data(&original), "rows")
    );
    let draft = ok(
        &f.book,
        "stale draft remains reviewable",
        &["draft", "show", DRAFT],
    );
    assert_eq!(text(data(&draft).get("draft").unwrap(), "state"), "open");
}

#[test]
fn depreciation_review_plan_commit_rounding_and_exact_retries_preserve_the_acquisition() {
    let f = Fixture::new();
    let acquisition = f.entry(&f.acquisition);
    let (schedule_review, recorded, spec) = f.schedule("press", "depreciation", "0.00 USD");
    let first = f.review("depreciate", "press", FIRST, "press-january");
    let intent = assert_charge(&first, &spec, "33.33 USD", FIRST, "2026-01-31");
    assert_eq!(text(data(&first), "target"), "33.33 USD");
    assert_eq!(text(data(&first), "recognized"), "0.00 USD");
    let (path, plan) = f.plan("depreciate", &first, "january.plan");
    assert_eq!(
        plan.proposal(),
        intent.proposal(),
        "planning preserves the exact reviewed bytes"
    );
    let posted = f.commit(&path);
    assert_eq!(text(&posted, "event"), "plan_committed");
    assert_eq!(
        f.entry(text(data(&posted), "vid")).proposal,
        *intent.proposal()
    );

    // Cumulative rounding allocates the middle cent: round(100 * 2/3) minus
    // the already posted 33.33 is 33.34, not another independently rounded 33.33.
    for (period, key, amount, target, recognized, date) in [
        (
            "FY2026-P02",
            "press-february",
            "33.34 USD",
            "66.67 USD",
            "33.33 USD",
            "2026-02-28",
        ),
        (
            "FY2026-P03",
            "press-march",
            "33.33 USD",
            "100.00 USD",
            "66.67 USD",
            "2026-03-31",
        ),
    ] {
        let review = f.review("depreciate", "press", period, key);
        let intent = assert_charge(&review, &spec, amount, period, date);
        assert_eq!(text(data(&review), "target"), target);
        assert_eq!(text(data(&review), "recognized"), recognized);
        let posted = f.post_review("depreciate", &review);
        assert_eq!(text(&posted, "event"), "posted");
        assert_eq!(
            f.entry(text(data(&posted), "vid")).proposal,
            *intent.proposal()
        );
    }
    let before = head(&f.book);
    let noop = ok(
        &f.book,
        "fully depreciated asset is a no-op",
        &f.charge_args("depreciate", "press", "FY2026-P04", "press-complete"),
    );
    assert_eq!(text(&noop, "event"), "asset_charge_noop");
    for (field, amount) in [
        ("cost", "100.00 USD"),
        ("target", "100.00 USD"),
        ("recognized", "100.00 USD"),
        ("delta", "0.00 USD"),
    ] {
        assert_eq!(text(data(&noop), field), amount, "{field}");
    }
    assert_eq!(integer(data(&noop), "known_at"), before);

    let retry = f.post_review("depreciate", &first);
    assert_eq!(text(&retry, "event"), "recorded");
    assert_eq!(text(data(&retry), "vid"), text(data(&posted), "vid"));
    let plan_retry = f.commit(&path);
    assert_eq!(
        data(&plan_retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(text(data(&plan_retry), "vid"), text(data(&posted), "vid"));
    let schedule_retry = ok(
        &f.book,
        "schedule retry after later charges",
        &[
            "schedule",
            "asset",
            "create",
            "press",
            "--review",
            text(data(&schedule_review), "bytes"),
            "--digest",
            text(data(&schedule_review), "review_digest"),
        ],
    );
    assert_eq!(
        data(&schedule_retry).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    assert_eq!(
        data(&schedule_retry).get("schedule"),
        data(&recorded).get("schedule")
    );
    assert_eq!(
        head(&f.book),
        before,
        "no-op and exact retries must publish nothing"
    );
    assert_eq!(
        f.entry(&f.acquisition),
        acquisition,
        "charges never rewrite original acquisition cost"
    );
}

#[test]
fn amortization_catches_up_skipped_periods_and_preserves_salvage() {
    let f = Fixture::new();
    let (_, _, spec) = f.schedule("license", "amortization", "10.00 USD");
    let first = f.review("amortize", "license", FIRST, "license-january");
    assert_charge(&first, &spec, "30.00 USD", FIRST, "2026-01-31");
    assert_eq!(text(data(&first), "target"), "30.00 USD");
    assert_eq!(text(data(&first), "recognized"), "0.00 USD");
    // An unrelated journal append leaves the independently derived asset
    // state unchanged, so the retained monetary proposal remains usable.
    f.post_source("unrelated-capital", "1000", "3000", "1.00");
    f.post_review("amortize", &first);
    let catchup = f.review("amortize", "license", "FY2026-P03", "license-catchup");
    let intent = assert_charge(&catchup, &spec, "60.00 USD", "FY2026-P03", "2026-03-31");
    assert_eq!(text(data(&catchup), "target"), "90.00 USD");
    assert_eq!(text(data(&catchup), "recognized"), "30.00 USD");
    let posted = f.post_review("amortize", &catchup);
    assert_eq!(
        f.entry(text(data(&posted), "vid")).proposal,
        *intent.proposal()
    );
    let before = head(&f.book);
    for period in ["FY2026-P03", "FY2026-P04"] {
        let noop = ok(
            &f.book,
            "salvage is not amortized",
            &f.charge_args("amortize", "license", period, "license-complete"),
        );
        assert_eq!(text(&noop, "event"), "asset_charge_noop");
        assert_eq!(text(data(&noop), "target"), "90.00 USD");
        assert_eq!(text(data(&noop), "recognized"), "90.00 USD");
        assert_eq!(text(data(&noop), "delta"), "0.00 USD");
    }
    assert_eq!(head(&f.book), before);
}

#[test]
fn weekly_asset_charges_count_fiscal_periods_across_the_fifty_third_week() {
    for (calendar, first) in [
        ("4-4-5:nearest:saturday:12", "FY2025-P12"),
        ("52-53:nearest:saturday:12", "FY2025-P13"),
    ] {
        let f = Fixture::on_calendar(
            calendar,
            None,
            "2025-12-01",
            first,
            &[2025, 2026],
            &[first, "FY2026-P01", "FY2026-P02", "FY2026-P03"],
        );
        let (_, _, spec) = f.schedule("retail-machine", "depreciation", "0.00 USD");
        // The 53rd week lengthens the last fiscal period, not the asset's
        // explicitly declared number of equal service periods.
        let initial = f.review("depreciate", "retail-machine", first, "retail-first");
        assert_charge(&initial, &spec, "33.33 USD", first, "2026-01-03");
        f.post_review("depreciate", &initial);
        let after_first = head(&f.book);

        let catchup = f.review(
            "depreciate",
            "retail-machine",
            "FY2026-P02",
            "retail-catchup",
        );
        assert_charge(&catchup, &spec, "66.67 USD", "FY2026-P02", "2026-02-28");
        assert_eq!(text(data(&catchup), "target"), "100.00 USD");
        assert_eq!(text(data(&catchup), "recognized"), "33.33 USD");
        let posted = f.post_review("depreciate", &catchup);
        ok(
            &f.book,
            "reverse catch-up without forgetting fiscal coverage",
            &[
                "reverse",
                text(data(&posted), "vid"),
                "--reason",
                "WrongAmount",
                "--grant",
                "read",
            ],
        );
        let before = head(&f.book);
        call(
            &f.book,
            "reversal cannot move asset coverage backward",
            &f.charge_args(
                "depreciate",
                "retail-machine",
                "FY2026-P01",
                "retail-backward",
            ),
            2,
        );
        assert_eq!(head(&f.book), before);
        let replacement = f.review(
            "depreciate",
            "retail-machine",
            "FY2026-P02",
            "retail-restored",
        );
        assert_charge(&replacement, &spec, "66.67 USD", "FY2026-P02", "2026-02-28");
        f.post_review("depreciate", &replacement);
        let complete = head(&f.book);
        let noop = ok(
            &f.book,
            "completed fiscal life stays a no-op",
            &f.charge_args(
                "depreciate",
                "retail-machine",
                "FY2026-P03",
                "retail-complete",
            ),
        );
        assert_eq!(text(&noop, "event"), "asset_charge_noop");
        assert_eq!(text(data(&noop), "recognized"), "100.00 USD");
        let historical = ok(
            &f.book,
            "historical register retains original fiscal coverage",
            &[
                "schedule",
                "asset",
                "register",
                "--as-known-at",
                &after_first.to_string(),
            ],
        );
        assert_eq!(
            text(&rows(data(&historical), "rows")[0], "recognized"),
            "33.33 USD"
        );
        assert_eq!(head(&f.book), complete);
        ok(
            &f.book,
            "verify fiscal asset history",
            &["verify", "schedules"],
        );
    }
}

#[test]
fn custom_stub_and_unequal_periods_amortize_by_declared_service_period_count() {
    let periods = r#"{"years":[
        {"fiscal_year":2025,"periods":[
            {"start":"2025-11-01","end":"2025-11-30"},
            {"start":"2025-12-01","end":"2026-01-03"}
        ]},
        {"fiscal_year":2026,"periods":[
            {"start":"2026-01-04","end":"2026-01-10"},
            {"start":"2026-01-11","end":"2026-02-28"},
            {"start":"2026-03-01","end":"2026-12-31"}
        ]}
    ]}"#;
    let f = Fixture::on_calendar(
        "custom",
        Some(periods),
        "2025-12-01",
        "FY2025-P02",
        &[2025, 2026],
        &["FY2025-P02", "FY2026-P01", "FY2026-P02", "FY2026-P03"],
    );
    let (_, _, spec) = f.schedule("stub-license", "amortization", "10.00 USD");
    for (ordinal, period, date, target) in [
        (1, "FY2025-P02", "2026-01-03", "30.00 USD"),
        (2, "FY2026-P01", "2026-01-10", "60.00 USD"),
        (3, "FY2026-P02", "2026-02-28", "90.00 USD"),
    ] {
        let review = f.review(
            "amortize",
            "stub-license",
            period,
            &format!("stub-{ordinal}"),
        );
        assert_charge(&review, &spec, "30.00 USD", period, date);
        assert_eq!(text(data(&review), "target"), target);
        f.post_review("amortize", &review);
    }
    let before = head(&f.book);
    let noop = ok(
        &f.book,
        "retain salvage after the complete custom lifetime",
        &f.charge_args("amortize", "stub-license", "FY2026-P03", "stub-complete"),
    );
    assert_eq!(text(&noop, "event"), "asset_charge_noop");
    assert_eq!(text(data(&noop), "target"), "90.00 USD");
    assert_eq!(head(&f.book), before);
    ok(
        &f.book,
        "verify custom asset history",
        &["verify", "schedules"],
    );
}

#[test]
fn stale_charge_reviews_and_plans_refuse_without_publishing_and_fresh_review_recovers() {
    let f = Fixture::new();
    let (_, _, spec) = f.schedule("press", "depreciation", "0.00 USD");
    let reviewed = f.review("depreciate", "press", "FY2026-P02", "stale-press");
    assert_charge(&reviewed, &spec, "66.67 USD", "FY2026-P02", "2026-02-28");
    let (plan, _) = f.plan("depreciate", &reviewed, "stale.plan");
    let competing = f.review("depreciate", "press", FIRST, "competing-press");
    assert_charge(&competing, &spec, "33.33 USD", FIRST, "2026-01-31");
    f.post_review("depreciate", &competing);
    let before = head(&f.book);
    let restore = vec![
        "depreciate",
        "--review",
        text(data(&reviewed), "bytes"),
        "--digest",
        text(data(&reviewed), "review_digest"),
    ];
    let mut replan = restore.clone();
    replan.push("--dry-run");
    for args in [
        restore,
        replan,
        vec!["commit", "--plan", &plan, "--grant", "read", "--yes"],
    ] {
        let refused = call(&f.book, "refuse obsolete native basis", &args, 6);
        assert_eq!(text(data(&refused), "refusal_id"), code::PLAN_INVALIDATED);
        assert_eq!(head(&f.book), before);
    }
    let fresh = f.review("depreciate", "press", "FY2026-P02", "fresh-press");
    assert_charge(&fresh, &spec, "33.34 USD", "FY2026-P02", "2026-02-28");
    assert_eq!(text(data(&fresh), "target"), "66.67 USD");
    assert_eq!(text(data(&fresh), "recognized"), "33.33 USD");
    assert_ne!(
        text(data(&fresh), "review_digest"),
        text(data(&reviewed), "review_digest")
    );
    assert_eq!(
        text(&f.post_review("depreciate", &fresh), "event"),
        "posted"
    );
}

#[test]
fn malformed_asset_commands_and_changed_reviews_cannot_publish() {
    let f = Fixture::new();
    let before = head(&f.book);
    for (flag, value) in [
        ("--kind", "mark-to-market"),
        ("--leg", "-1"),
        ("--periods", "three"),
        ("--periods", "0"),
        ("--periods", "1201"),
        ("--salvage", "-0.01 USD"),
        ("--rounding-law", "nearest-ish"),
        ("--date", "2026-02-30"),
    ] {
        let mut args = f.schedule_args("invalid", "depreciation", "0.00 USD");
        let index = args.iter().position(|arg| *arg == flag).unwrap();
        args[index + 1] = value;
        call(&f.book, "reject malformed schedule selector", &args, 2);
        assert_eq!(head(&f.book), before);
    }
    let overlong = "n".repeat(fa_model::asset_cost::MAX_ASSET_SCHEDULE_NAME + 1);
    for name in ["", overlong.as_str()] {
        let mut args = f.schedule_args(name, "depreciation", "0.00 USD");
        let key = args.iter().position(|arg| *arg == "--key").unwrap();
        args[key + 1] = "invalid-name";
        call(&f.book, "reject invalid schedule name", &args, 2);
        assert_eq!(head(&f.book), before);
    }
    for (flag, value) in [
        ("--salvage", "100.01 USD"),
        ("--salvage", "0.00 EUR"),
        ("--expense", "1500"),
        ("--accumulated", "1000"),
        ("--leg", "1"),
    ] {
        let mut args = f.schedule_args("invalid", "depreciation", "0.00 USD");
        let index = args.iter().position(|arg| *arg == flag).unwrap();
        args[index + 1] = value;
        let refused = call(
            &f.book,
            "reject invalid source or accounting route",
            &args,
            2,
        );
        assert_eq!(text(data(&refused), "refusal_id"), code::STRUCTURE);
        assert_eq!(head(&f.book), before);
    }
    for flag in ["--expense", "--accumulated"] {
        let mut args = f.schedule_args("invalid", "depreciation", "0.00 USD");
        let index = args.iter().position(|arg| *arg == flag).unwrap();
        args[index + 1] = "9999";
        let refused = call(&f.book, "name an account the book lacks", &args, 3);
        assert_eq!(text(data(&refused), "refusal_id"), code::UNKNOWN_ACCOUNT);
        assert!(text(data(&refused), "message").contains("account `9999`"));
        assert_eq!(head(&f.book), before);
    }
    let (schedule_review, _, _) = f.schedule("press", "depreciation", "0.00 USD");
    let reviewed = f.review("depreciate", "press", FIRST, "retained-press");
    let before = head(&f.book);
    let restore = vec![
        "depreciate",
        "--review",
        text(data(&reviewed), "bytes"),
        "--digest",
        text(data(&reviewed), "review_digest"),
    ];
    let mut changed_key = restore.clone();
    changed_key.extend(["--key", "unreviewed-key"]);
    let mut changed_evidence = restore.clone();
    changed_evidence.extend(["--evidence", &f.evidence]);
    let mut approval_without_review =
        f.charge_args("depreciate", "press", FIRST, "unreviewed-approval");
    approval_without_review.extend(["--approval", "00000000000000000000000000000001"]);
    let mut schedule_approval = f.schedule_args("unreviewed-schedule", "depreciation", "0.00 USD");
    schedule_approval.extend(["--approval", "00000000000000000000000000000001"]);
    for args in [
        changed_key,
        changed_evidence,
        approval_without_review,
        schedule_approval,
        vec!["depreciate", "--review", "00", "--digest", ZERO_DIGEST],
        vec![
            "depreciate",
            "--review",
            text(data(&reviewed), "bytes"),
            "--digest",
            ZERO_DIGEST,
        ],
        vec![
            "amortize",
            "--review",
            text(data(&reviewed), "bytes"),
            "--digest",
            text(data(&reviewed), "review_digest"),
        ],
        vec![
            "schedule",
            "asset",
            "create",
            "other-name",
            "--review",
            text(data(&schedule_review), "bytes"),
            "--digest",
            text(data(&schedule_review), "review_digest"),
        ],
    ] {
        call(
            &f.book,
            "reject malformed or changed retained review",
            &args,
            2,
        );
        assert_eq!(head(&f.book), before);
    }
    let wrong_kind = call(
        &f.book,
        "refuse wrong charge kind",
        &f.charge_args("amortize", "press", FIRST, "wrong-kind"),
        2,
    );
    assert_eq!(text(data(&wrong_kind), "refusal_id"), code::STRUCTURE);
    assert_eq!(head(&f.book), before);
    assert_eq!(
        text(&f.post_review("depreciate", &reviewed), "event"),
        "posted",
        "refusals must not consume the reviewed outcome"
    );
}

#[test]
fn typed_and_raw_reversals_retain_the_exact_asset_charge_basis() {
    let f = Fixture::new();
    f.schedule("press", "depreciation", "0.00 USD");
    let review = f.review("depreciate", "press", FIRST, "press-charge");
    let posted = f.post_review("depreciate", &review);
    let original_vid = text(data(&posted), "vid");
    let original = f.entry(original_vid);
    let basis = original.proposal.asset_charge_basis().unwrap().unwrap();
    let reverse_args = [
        "reverse",
        original_vid,
        "--reason",
        "WrongAmount",
        "--grant",
        "read",
    ];
    let reversed = ok(&f.book, "reverse governed asset charge", &reverse_args);
    assert_eq!(text(&reversed, "event"), "reversed");
    let reversal_vid = text(data(&reversed), "vid");
    let reversal = f.entry(reversal_vid);
    assert_eq!(reversal.proposal.class, EntryClass::REVERSAL);
    assert!(reversal.proposal.schema_minor >= fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR);
    assert_eq!(
        reversal.proposal.asset_charge_basis().unwrap().unwrap(),
        basis
    );
    assert_eq!(reversal.proposal.extensions, original.proposal.extensions);
    assert_eq!(reversal.proposal.legs.len(), original.proposal.legs.len());
    for (actual, original) in reversal.proposal.legs.iter().zip(&original.proposal.legs) {
        let mut opposite = original.clone();
        opposite.side = match original.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        assert_eq!(*actual, opposite);
    }
    let before_retry = head(&f.book);
    let retry = ok(&f.book, "retry exact asset reversal", &reverse_args);
    assert_eq!(text(data(&retry), "vid"), reversal_vid);
    assert_eq!(head(&f.book), before_retry);

    let restore_path = f.path("restore-charge.json");
    std::fs::write(
        &restore_path,
        format!(
            r#"{{"class":"Reversal","reverses":"{reversal_vid}","reason":"DataEntryError","effective_date":"2026-01-31","idempotency_key":"restore-press-charge"}}"#
        ),
    )
    .unwrap();
    let restored = ok(
        &f.book,
        "restore asset charge through raw reversal intent",
        &["post", "--intent", &restore_path, "--grant", "read"],
    );
    let restored_vid = text(data(&restored), "vid").to_string();
    let restored = f.entry(&restored_vid);
    assert_eq!(restored.proposal.class, EntryClass::REVERSAL);
    assert!(restored.proposal.schema_minor >= fa_model::entry::ASSET_CHARGE_SCHEMA_MINOR);
    assert_eq!(
        restored.proposal.asset_charge_basis().unwrap().unwrap(),
        basis
    );
    assert_eq!(restored.proposal.extensions, original.proposal.extensions);
    assert_eq!(restored.proposal.legs, original.proposal.legs);
    let before_retry = head(&f.book);
    let retry = f.post_review("depreciate", &review);
    assert_eq!(text(data(&retry), "vid"), original_vid);
    assert_eq!(head(&f.book), before_retry);
    ok(
        &f.book,
        "verify restored schedule history",
        &["verify", "schedules"],
    );

    // Sealing a reversal takes the read of the asset's history by itself, and
    // so does posting the review: no printed command names that right.
    let undo_path = f.path("undo-charge.json");
    std::fs::write(
        &undo_path,
        format!(
            r#"{{"class":"Reversal","reverses":"{restored_vid}","reason":"WrongAmount","effective_date":"2026-01-31","idempotency_key":"undo-press-charge"}}"#
        ),
    )
    .unwrap();
    let sealed_path = f.path("undo-charge.review");
    let sealed = ok(
        &f.book,
        "seal a reversal of the restored charge",
        &["post", "--intent", &undo_path, "--review-out", &sealed_path],
    );
    let undone = ok(
        &f.book,
        "post the sealed reversal",
        &[
            "post",
            "--review",
            &sealed_path,
            "--digest",
            text(data(&sealed), "review_digest"),
        ],
    );
    let undone = f.entry(text(data(&undone), "vid"));
    assert_eq!(
        undone.proposal.asset_charge_basis().unwrap().unwrap(),
        basis
    );
    assert_eq!(undone.proposal.legs, reversal.proposal.legs);
}

#[test]
fn close_period_discovers_exact_asset_charges_without_posting() {
    let f = Fixture::new();
    let empty = ok(
        &f.book,
        "discover before schedule",
        &["close", "dry-run", "--period", FIRST],
    );
    assert!(rows(data(&empty), "charges").is_empty());

    let (_, recorded, _) = f.schedule("press", "depreciation", "0.00 USD");
    let at = head(&f.book);
    let january = ok(
        &f.book,
        "discover first charge",
        &["close", "dry-run", "--period", FIRST],
    );
    assert_eq!(text(&january, "event"), "close_asset_charges");
    assert_eq!(text(data(&january), "period"), FIRST);
    assert_eq!(text(data(&january), "effective_date"), "2026-01-31");
    assert_eq!(integer(data(&january), "known_at"), at);
    let charges = rows(data(&january), "charges");
    assert_eq!(charges.len(), 1);
    assert_eq!(text(&charges[0], "verb"), "depreciate");
    assert_eq!(text(&charges[0], "schedule"), "press");
    assert_eq!(
        text(&charges[0], "schedule_entry"),
        text(data(&recorded).get("schedule").unwrap(), "entry")
    );
    assert_eq!(charges[0].get("evidence_required"), Some(&Json::Bool(true)));
    assert_eq!(text(&charges[0], "amount"), "33.33 USD");
    assert_eq!(head(&f.book), at);

    let review = f.review("depreciate", "press", FIRST, "close-asset-january");
    assert_eq!(text(data(&review), "delta"), text(&charges[0], "amount"));
    f.post_review("depreciate", &review);
    let after_post = head(&f.book);
    let settled = ok(
        &f.book,
        "discover after charge",
        &["close", "dry-run", "--period", FIRST],
    );
    assert!(rows(data(&settled), "charges").is_empty());

    let historical = ok(
        &f.book,
        "discover at the original review prefix",
        &[
            "close",
            "dry-run",
            "--period",
            FIRST,
            "--as-known-at",
            &at.to_string(),
        ],
    );
    assert_eq!(data(&historical), data(&january));
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at"),
        at
    );

    let next = ok(
        &f.book,
        "discover the second rounded charge",
        &["close", "dry-run", "--period", "FY2026-P02"],
    );
    let charges = rows(data(&next), "charges");
    assert_eq!(charges.len(), 1);
    assert_eq!(text(&charges[0], "amount"), "33.34 USD");
    assert_eq!(head(&f.book), after_post);
}

#[test]
fn close_stages_due_assets_atomically_with_evidence_at_the_checklist_prefix() {
    let mut f = Fixture::new();
    let draft = "close-assets";
    f.schedule("press", "depreciation", "0.00 USD");
    let license = f.post_source("license-source", "1500", "1000", "100.00");
    f.acquisition = text(data(&license), "vid").into();
    f.schedule("license", "amortization", "10.00 USD");
    ok(
        &f.book,
        "open asset staging draft",
        &["draft", "new", draft],
    );
    let checklist = ok(
        &f.book,
        "discover due charges",
        &["close", "dry-run", "--period", FIRST],
    );
    let at = integer(data(&checklist), "known_at");
    let charges = rows(data(&checklist), "charges");
    assert_eq!(charges.len(), 2);
    let base = ok(&f.book, "read unchanged trunk", &["tb", "--period", FIRST]);
    let late_path = f.path("late-evidence.txt");
    std::fs::write(&late_path, "An invoice received after the checklist").unwrap();
    let late = ok(
        &f.book,
        "record late evidence",
        &[
            "document",
            "add",
            &late_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let late_binding = format!(
        "{}=D:{}",
        text(&charges[1], "schedule_entry"),
        text(data(&late), "oid")
    );
    let bindings: Vec<_> = charges
        .iter()
        .map(|charge| format!("{}={}", text(charge, "schedule_entry"), f.evidence))
        .collect();
    let seq = at.to_string();
    let args = [
        "close",
        "stage-assets",
        "--period",
        FIRST,
        "--draft",
        draft,
        "--key",
        "asset-close-january",
        "--as-known-at",
        &seq,
        "--evidence",
        &bindings[0],
    ];
    let before = head(&f.book);
    let missing = call(&f.book, "missing schedule evidence", &args, 2);
    assert!(
        missing
            .render()
            .contains("missing evidence for due schedule")
    );
    let mut stage = args.to_vec();
    stage.extend(["--evidence", &late_binding]);
    let future = call(&f.book, "late schedule evidence", &stage, 2);
    assert!(future.render().contains("was absent at sequence"));
    assert_eq!(head(&f.book), before);

    *stage.last_mut().unwrap() = &bindings[1];
    let events = call_many(&f.book, "stage both assets", &stage, 0);
    assert_eq!(events.len(), 2);
    let record = text(data(&events[0]), "control_entry");
    for event in &events {
        assert_eq!(text(event, "event"), "draft_planned");
        assert_eq!(text(data(event), "control_entry"), record);
        assert_eq!(
            data(event).get("already_recorded"),
            Some(&Json::Bool(false))
        );
    }
    let staged_at = head(&f.book);
    assert_eq!(staged_at, before + 1);
    let retry = call_many(&f.book, "retry unchanged evidence-bound batch", &stage, 0);
    assert_eq!(retry.len(), 2);
    for event in &retry {
        assert_eq!(text(data(event), "control_entry"), record);
        assert_eq!(data(event).get("already_recorded"), Some(&Json::Bool(true)));
    }
    assert_eq!(head(&f.book), staged_at);
    let after = ok(
        &f.book,
        "confirm trunk balance unchanged",
        &["tb", "--period", FIRST],
    );
    assert_eq!(rows(data(&base), "rows"), rows(data(&after), "rows"));
    let rehearsal = ok(
        &f.book,
        "review staged native effects",
        &["close", "dry-run", "--draft", draft, "--period", FIRST],
    );
    assert_eq!(integer(data(&rehearsal), "plans"), 2);
    let keys = BookKeys::load(&f.book.join("book.keys")).unwrap();
    let book = Book::open_dir(&f.book, keys, Entropy::production()).unwrap();
    let draft = book
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            draft,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    for (planned, charge) in draft.intents.iter().zip(charges) {
        let proposal = planned.intent.proposal();
        let basis = proposal.asset_charge_basis().unwrap().unwrap();
        assert_eq!(i128::from(basis.known_at.0), at);
        assert_eq!(
            format!("{:032x}", basis.schedule.vid.0),
            text(charge, "schedule_entry")
        );
        assert_eq!(proposal.evidence.len(), 1);
        assert_eq!(
            format!("D:{}", hex(&proposal.evidence[0].document_oid.0)),
            f.evidence
        );
    }
}

#[test]
fn close_stages_shared_acquisition_schedules_in_separate_drafts() {
    let mut f = Fixture::new();
    let path = f.path("one-invoice-two-assets.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"effective_date":"{}","idempotency_key":"one-invoice-two-assets","legs":[
                {{"side":"debit","account":"1500","amount":"100.00 USD"}},
                {{"side":"debit","account":"1500","amount":"90.00 USD"}},
                {{"side":"credit","account":"1000","amount":"190.00 USD"}}
            ]}}"#,
            f.acquisition_date,
        ),
    )
    .unwrap();
    let acquisition = ok(
        &f.book,
        "post two assets on one invoice",
        &["post", "--intent", &path, "--evidence", &f.evidence],
    );
    f.acquisition = text(data(&acquisition), "vid").into();
    for (name, leg) in [("press", "0"), ("mill", "1")] {
        ok(
            &f.book,
            "register one acquisition leg",
            &f.schedule_args_for_leg(name, "depreciation", "0.00 USD", leg),
        );
        ok(&f.book, "open charge draft", &["draft", "new", name]);
    }
    let checklist = ok(
        &f.book,
        "discover both charges",
        &["close", "dry-run", "--period", FIRST],
    );
    let charges = rows(data(&checklist), "charges");
    assert_eq!(charges.len(), 2);
    let at = integer(data(&checklist), "known_at").to_string();
    let stage = |draft: &str, schedule: &str, binding: Option<&str>, status| {
        let mut args = vec![
            "close",
            "stage-assets",
            "--period",
            FIRST,
            "--draft",
            draft,
            "--as-known-at",
            &at,
            "--key",
            draft,
            "--schedule-entry",
            schedule,
        ];
        if let Some(binding) = binding {
            args.extend(["--evidence", binding]);
        }
        call(&f.book, "stage selected schedule", &args, status)
    };
    let before = head(&f.book);
    let missing_schedule = "00000000000000000000000000000000";
    let absent = stage("press", missing_schedule, None, 2);
    assert!(
        text(data(&absent), "message").contains("has no due charge at that prefix"),
        "{}",
        absent.render()
    );
    assert_eq!(head(&f.book), before);
    let malformed = stage("press", missing_schedule, Some(""), 2);
    assert!(
        text(data(&malformed), "message").contains("--evidence must bind <schedule-entry>=D:<oid>"),
        "{}",
        malformed.render()
    );
    assert_eq!(head(&f.book), before);
    let unused = call(
        &f.book,
        "refuse the staging selector on the discovery command",
        &[
            "close",
            "dry-run",
            "--period",
            FIRST,
            "--schedule-entry",
            text(&charges[0], "schedule_entry"),
        ],
        2,
    );
    assert_eq!(
        text(data(&unused), "message"),
        "--schedule-entry is not a flag of `fa close dry-run`; it belongs to close stage-assets"
    );
    assert_eq!(head(&f.book), before);
    let mut expected = Vec::new();
    for (name, amount) in [("press", "33.33 USD"), ("mill", "30.00 USD")] {
        let charge = charges
            .iter()
            .find(|row| text(row, "schedule") == name)
            .unwrap();
        assert_eq!(text(charge, "amount"), amount);
        let selection = text(charge, "schedule_entry");
        let evidence = format!("{selection}={}", f.evidence);
        let planned = stage(name, selection, Some(&evidence), 0);
        assert_eq!(text(&planned, "event"), "draft_planned");
        expected.push(text(data(&planned), "entry").to_owned());
        let staged_at = head(&f.book);
        let retry = stage(name, selection, Some(&evidence), 0);
        assert_eq!(
            text(data(&retry), "entry"),
            expected.last().unwrap().as_str()
        );
        assert_eq!(
            data(&retry).get("already_recorded"),
            Some(&Json::Bool(true))
        );
        assert_eq!(head(&f.book), staged_at);
    }
    let tasks = r#"[{"id":"press","draft":"press"},
        {"id":"mill","depends_on":["press"],"draft":"mill"}]"#;
    ok(
        &f.book,
        "open both reviews at the post-staging prefix",
        &[
            "close",
            "start",
            "--run",
            "two-assets",
            "--period",
            FIRST,
            "--as-known-at",
            &head(&f.book).to_string(),
            "--as",
            "close-controller",
            "--tasks",
            tasks,
        ],
    );
    let before = head(&f.book);
    let rehearsal = ok(
        &f.book,
        "rehearse both parts of the invoice in order",
        &["close", "dry-run", "--run", "two-assets"],
    );
    let tasks = rows(data(&rehearsal), "tasks");
    assert_eq!(tasks.len(), 2);
    for ((task, name), entry) in tasks.iter().zip(["press", "mill"]).zip(expected) {
        assert_eq!(text(task, "id"), name);
        assert_eq!(text(task, "state"), "rehearsed");
        let entries = rows(task, "entries");
        assert_eq!(entries.len(), 1);
        assert_eq!(text(&entries[0], "vid"), entry);
    }
    let expense = rows(data(&rehearsal), "rows")
        .iter()
        .find(|row| text(row, "code") == "6100")
        .unwrap();
    assert_eq!(text(expense, "delta"), "63.33 USD");
    assert_eq!(head(&f.book), before);
}

#[test]
fn asset_register_tracks_recorded_balances_and_reversals_without_writes() {
    fn position(
        report: &Json,
        source_live: bool,
        recognized: &str,
        carrying: &str,
        remaining: &str,
        covered: Option<&str>,
    ) {
        assert_eq!(text(report, "event"), "asset_register");
        assert_eq!(
            text(data(report), "basis"),
            "all schedule effects recorded through known_at; no effective-date cutoff"
        );
        let rows = rows(data(report), "rows");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(text(row, "original_cost"), "100.00 USD");
        assert_eq!(row.get("source_live"), Some(&Json::Bool(source_live)));
        assert_eq!(text(row, "recognized"), recognized);
        assert_eq!(text(row, "carrying_amount"), carrying);
        assert_eq!(text(row, "remaining_depreciable"), remaining);
        match covered {
            Some(period) => assert_eq!(text(row, "covered_through"), period),
            None => assert_eq!(row.get("covered_through"), Some(&Json::Null)),
        }
        let terms = row.get("schedule").unwrap().get("terms").unwrap();
        assert_eq!(text(terms, "name"), "press");
    }

    let f = Fixture::new();
    f.schedule("press", "depreciation", "0.00 USD");
    let before_charge = head(&f.book);
    let review = f.review("depreciate", "press", FIRST, "press-charge");
    let posted = f.post_review("depreciate", &review);
    let charge_vid = text(data(&posted), "vid");
    let after_charge = head(&f.book);
    let current = ok(
        &f.book,
        "read current asset register",
        &["schedule", "asset", "register"],
    );
    position(
        &current,
        true,
        "33.33 USD",
        "66.67 USD",
        "66.67 USD",
        Some(FIRST),
    );
    assert_eq!(integer(data(&current), "known_at"), after_charge);
    assert_eq!(
        integer(current.get("coordinate").unwrap(), "known_at"),
        after_charge
    );
    let explicit_head = ok(
        &f.book,
        "read asset register at explicit HEAD after reopening",
        &["schedule", "asset", "register", "--as-known-at", "HEAD"],
    );
    assert_eq!(data(&explicit_head), data(&current));
    assert_eq!(
        integer(explicit_head.get("coordinate").unwrap(), "known_at"),
        after_charge
    );
    let before_charge_arg = before_charge.to_string();
    let historical = ok(
        &f.book,
        "read asset register before first charge",
        &[
            "schedule",
            "asset",
            "register",
            "--as-known-at",
            &before_charge_arg,
        ],
    );
    position(
        &historical,
        true,
        "0.00 USD",
        "100.00 USD",
        "100.00 USD",
        None,
    );
    assert_eq!(integer(data(&historical), "known_at"), before_charge);
    assert_eq!(
        integer(historical.get("coordinate").unwrap(), "known_at"),
        before_charge
    );
    assert_eq!(
        head(&f.book),
        after_charge,
        "register reads publish nothing"
    );

    ok(
        &f.book,
        "reverse charge before correcting acquisition",
        &[
            "reverse",
            charge_vid,
            "--reason",
            "WrongAmount",
            "--grant",
            "read",
        ],
    );
    let after_reversal = head(&f.book);
    let restored = ok(
        &f.book,
        "read restored asset carrying amount",
        &["schedule", "asset", "register"],
    );
    position(
        &restored,
        true,
        "0.00 USD",
        "100.00 USD",
        "100.00 USD",
        Some(FIRST),
    );
    assert_eq!(head(&f.book), after_reversal);
    ok(
        &f.book,
        "reverse acquisition after reversing all charges",
        &[
            "reverse",
            &f.acquisition,
            "--reason",
            "DataEntryError",
            "--grant",
            "read",
        ],
    );
    let after_source_reversal = head(&f.book);
    let removed = ok(
        &f.book,
        "read register after acquisition reversal",
        &["schedule", "asset", "register"],
    );
    position(
        &removed,
        false,
        "0.00 USD",
        "0.00 USD",
        "0.00 USD",
        Some(FIRST),
    );
    let after_charge_arg = after_charge.to_string();
    let historical = ok(
        &f.book,
        "read original charge state after later reversals",
        &[
            "schedule",
            "asset",
            "register",
            "--as-known-at",
            &after_charge_arg,
        ],
    );
    position(
        &historical,
        true,
        "33.33 USD",
        "66.67 USD",
        "66.67 USD",
        Some(FIRST),
    );
    assert_eq!(integer(data(&historical), "known_at"), after_charge);
    assert_eq!(head(&f.book), after_source_reversal);
    let retried = f.post_review("depreciate", &review);
    assert_eq!(text(&retried, "event"), "recorded");
    assert_eq!(text(data(&retried), "vid"), charge_vid);
    assert_eq!(head(&f.book), after_source_reversal);
}

#[test]
fn dimensioned_acquisitions_retain_attribution_in_charge_review_plan_and_posting() {
    for (kind, verb) in [("depreciation", "depreciate"), ("amortization", "amortize")] {
        let mut f = Fixture::new();
        for (dimension, value) in [
            ("cost_center", "MACHINING"),
            ("cost_center", "SALES"),
            ("department", "OPS"),
        ] {
            ok(
                &f.book,
                "declare source dimensions",
                &["dimension", "add", dimension, value, "--name", value],
            );
        }
        for account in ["1500", "6100", "1590"] {
            for dimension in ["cost_center", "department"] {
                ok(
                    &f.book,
                    "require acquisition and charge attribution",
                    &["dimension", "require", dimension, account],
                );
            }
        }
        let source_path = f.path("dimensioned-acquisition.json");
        std::fs::write(
            &source_path,
            r#"{"effective_date":"2026-01-05","idempotency_key":"dimensioned-acquisition","legs":[
                {"side":"debit","account":"1500","amount":"100.00 USD",
                 "dimensions":{"cost_center":"MACHINING","department":"OPS"}},
                {"side":"credit","account":"1000","amount":"100.00 USD"}
            ]}"#,
        )
        .unwrap();
        let source = ok(
            &f.book,
            "post attributed acquisition",
            &["post", "--intent", &source_path, "--evidence", &f.evidence],
        );
        f.acquisition = text(data(&source), "vid").into();
        let acquisition = f.entry(&f.acquisition);
        let dimensions = acquisition.proposal.legs[0].dimension_set.clone();
        assert_eq!(dimensions.len(), 2);
        assert!(acquisition.proposal.legs[1].dimension_set.is_empty());
        let (_, _, spec) = f.schedule("dimensioned", kind, "0.00 USD");
        let review = f.review(verb, "dimensioned", FIRST, "dimensioned-january");
        let intent = assert_charge(&review, &spec, "33.33 USD", FIRST, "2026-01-31");
        for leg in &intent.proposal().legs {
            assert_eq!(leg.dimension_set, dimensions);
        }

        // A newly sealed review cannot redirect the charge to another valid
        // center even when the forged debit and credit still balance.
        let mut proposal = intent.proposal().clone();
        let cost_center = fa_model::dimension_kind("cost_center").unwrap().id;
        let sales = fa_model::dimension_value_vid(proposal.book_id, "cost_center", "SALES");
        for leg in &mut proposal.legs {
            for (dimension, value) in &mut leg.dimension_set {
                if *dimension == cost_center {
                    *value = sales;
                }
            }
        }
        let forged = PostIntent::new(proposal, Vec::new()).unwrap();
        let forged_bytes = hex(&forged.canonical_bytes().unwrap());
        let forged_digest = hex(&forged.digest().unwrap());
        let before = head(&f.book);
        let refused = call(
            &f.book,
            "refuse redirected asset charge",
            &[verb, "--review", &forged_bytes, "--digest", &forged_digest],
            2,
        );
        assert_eq!(text(data(&refused), "refusal_id"), code::STRUCTURE);
        assert_eq!(head(&f.book), before);

        let (path, plan) = f.plan(verb, &review, "dimensioned-january.plan");
        assert_eq!(plan.proposal(), intent.proposal());
        let posted = f.commit(&path);
        assert_eq!(
            f.entry(text(data(&posted), "vid")).proposal,
            *intent.proposal()
        );
        let retry_head = head(&f.book);
        let retry = f.post_review(verb, &review);
        assert_eq!(text(data(&retry), "vid"), text(data(&posted), "vid"));
        assert_eq!(head(&f.book), retry_head);
        assert_eq!(f.entry(&f.acquisition), acquisition);

        let tb = ok(
            &f.book,
            "read asset charges by source center",
            &[
                "tb",
                "--period",
                FIRST,
                "--dimension",
                "cost_center=MACHINING",
            ],
        );
        for (account, debit, credit) in [
            ("6100", "33.33 USD", "0.00 USD"),
            ("1590", "0.00 USD", "33.33 USD"),
        ] {
            let row = rows(data(&tb), "rows")
                .iter()
                .find(|row| text(row, "code") == account)
                .unwrap();
            assert_eq!(text(row, "debits"), debit);
            assert_eq!(text(row, "credits"), credit);
        }

        let february = f.review(verb, "dimensioned", "FY2026-P02", "dimensioned-february");
        assert_charge(&february, &spec, "33.34 USD", "FY2026-P02", "2026-02-28");
        ok(
            &f.book,
            "close source center after January",
            &[
                "dimension",
                "close",
                "cost_center",
                "MACHINING",
                "--on",
                "2026-02-01",
            ],
        );
        let before = head(&f.book);
        let refused = call(
            &f.book,
            "recheck current dimension effectivity for retained charge",
            &[
                verb,
                "--review",
                text(data(&february), "bytes"),
                "--digest",
                text(data(&february), "review_digest"),
            ],
            3,
        );
        assert_eq!(
            text(data(&refused), "refusal_id"),
            code::DIMENSION_NOT_EFFECTIVE
        );
        assert_eq!(head(&f.book), before);
        ok(
            &f.book,
            "verify dimensioned acquisition and exact charge history",
            &["verify", "schedules"],
        );
    }
}

#[test]
fn consumption_forecast_starts_after_booked_coverage_and_revises_only_future_charges() {
    let f = Fixture::new();
    f.schedule("landfill", "depreciation", "10.00 USD");
    let before_charge = head(&f.book);
    let review = f.review("depreciate", "landfill", FIRST, "landfill-january");
    f.post_review("depreciate", &review);
    let at = head(&f.book);
    let path = f.path("consumption.json");
    let forecast = r#"{"remaining_capacity":"12 YD3","periods":[
        {"period":"FY2026-P02","consumed":"4 YD3"},
        {"period":"FY2026-P03","revised_remaining_capacity":"5 YD3","consumed":"2 YD3"},
        {"period":"FY2026-P04","consumed":"3 YD3"}
    ]}"#;
    std::fs::write(&path, forecast).unwrap();
    let args = [
        "schedule",
        "asset",
        "consumption",
        "landfill",
        "--from-json",
        &path,
    ];
    let out = ok(
        &f.book,
        "forecast depletion after booked January charge",
        &args,
    );
    assert_eq!(text(&out, "event"), "asset_consumption_forecast");
    assert_eq!(integer(data(&out), "known_at"), at);
    assert_eq!(text(data(&out), "covered_through"), FIRST);
    assert_eq!(text(data(&out), "booked_recognition"), "30.00 USD");
    assert_eq!(text(data(&out), "opening_depreciable"), "60.00 USD");
    assert_eq!(text(data(&out), "remaining_depreciable"), "0.00 USD");
    let projected = rows(data(&out), "periods");
    assert_eq!(
        projected
            .iter()
            .map(|row| text(row, "charge"))
            .collect::<Vec<_>>(),
        ["20.00 USD", "16.00 USD", "24.00 USD"]
    );
    assert_eq!(text(&projected[1], "opening_capacity"), "8.000000 YD3");
    assert_eq!(
        text(&projected[1], "revised_remaining_capacity"),
        "5.000000 YD3"
    );
    assert_eq!(text(&projected[2], "remaining_capacity"), "0.000000 YD3");
    assert_eq!(head(&f.book), at);

    for invalid in [
        forecast.replace("FY2026-P02", FIRST),
        forecast.replace("FY2026-P03", "FY2026-P04"),
        forecast.replace("4 YD3", "13 YD3"),
        forecast.replace("2 YD3\"", "2 TONNE\""),
        forecast.replace(
            "\"remaining_capacity\":\"12 YD3\"",
            "\"remaining_capacity\":\"12 USD\"",
        ),
    ] {
        std::fs::write(&path, invalid).unwrap();
        call(
            &f.book,
            "refuse invalid projected capacity or period",
            &args,
            2,
        );
    }
    std::fs::write(
        &path,
        r#"{"remaining_capacity":"3 YD3","periods":[{"period":"FY2026-P01","consumed":"1 YD3"}]}"#,
    )
    .unwrap();
    let mut historical = args.to_vec();
    let prefix = before_charge.to_string();
    historical.extend(["--as-known-at", &prefix]);
    let out = ok(
        &f.book,
        "forecast from register before first charge",
        &historical,
    );
    assert_eq!(text(data(&out), "booked_recognition"), "0.00 USD");
    assert_eq!(text(data(&out), "opening_depreciable"), "90.00 USD");
    assert_eq!(text(&rows(data(&out), "periods")[0], "charge"), "30.00 USD");
    assert_eq!(head(&f.book), at);
}

#[test]
fn whole_book_schedule_reads_admit_the_prefix_before_disclosing_book_coordinates() {
    let f = Fixture::new();
    f.schedule("press", "depreciation", "0.00 USD");
    let allowed = head(&f.book).to_string();
    let token = f.path("prefix-reader.token");
    ok(
        &f.book,
        "issue read token limited to the selected prefix",
        &[
            "capability",
            "issue",
            "--holder",
            "prefix-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--known-at-most",
            &allowed,
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ],
    );
    for command in [
        vec!["schedule", "asset", "show", "press"],
        vec!["schedule", "asset", "list"],
        vec!["schedule", "asset", "register"],
        vec![
            "schedule",
            "asset",
            "consumption",
            "press",
            "--from-json",
            "-",
        ],
        vec![
            "schedule",
            "recognize",
            "--account",
            "2300",
            "--source",
            "00000000000000000000000000000001",
            "--leg",
            "1",
            "--start",
            "2026-01-01",
            "--end",
            "2026-01-31",
        ],
    ] {
        let mut args = command;
        args.extend(["--token", &token, "--as-known-at", "HEAD"]);
        let refusal = call(&f.book, "refuse HEAD above the token ceiling", &args, 7);
        assert_eq!(text(data(&refusal), "refusal_id"), code::CAPABILITY);
        assert_eq!(refusal.get("book"), Some(&Json::Null));
        assert_eq!(refusal.get("coordinate"), Some(&Json::Null));
    }
    let admitted = ok(
        &f.book,
        "read the allowed historical register",
        &[
            "schedule",
            "asset",
            "register",
            "--token",
            &token,
            "--as-known-at",
            &allowed,
        ],
    );
    assert_eq!(integer(data(&admitted), "known_at").to_string(), allowed);
}

#[test]
fn depreciation_runs_on_every_shipped_chart_with_its_own_accounts() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let specs: &[(&str, &str, &str, &str, &str)] = &[
        ("us-gaap-smb", "1010", "1510", "6700", "1590"),
        ("ifrs-sme", "2500", "1100", "7500", "1190"),
        ("us-bank-call-report", "1110", "1600", "5720", "1690"),
    ];
    for &(template, cash, asset, expense, accumulated) in specs {
        let dir = loop {
            let path = std::env::temp_dir().join(format!(
                "fa-shipped-chart-depr-{template}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            if std::fs::create_dir(&path).is_ok() {
                break path;
            }
        };
        let book = dir.join("book");
        ok(
            &book,
            "create book",
            &["book", "create", "--name", template],
        );
        ok(
            &book,
            "import shipped chart",
            &["chart", "import", "--template", template],
        );
        ok(
            &book,
            "create periods",
            &["period", "create", "--fiscal-year", "2026"],
        );
        for period in ["FY2026-P01", "FY2026-P02", "FY2026-P03"] {
            ok(&book, "open period", &["period", "open", period]);
        }
        let doc_path = dir.join("van-invoice.txt");
        std::fs::write(&doc_path, "Equipment purchase invoice for 1,200.00 USD.").unwrap();
        let doc = ok(
            &book,
            "add invoice",
            &[
                "document",
                "add",
                doc_path.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
            ],
        );
        let ev = format!("D:{}", text(data(&doc), "oid"));
        let acq_intent = dir.join("acq.json");
        std::fs::write(
            &acq_intent,
            format!(
                r#"{{"effective_date":"2026-01-05","idempotency_key":"acq-{template}","legs":[
                    {{"side":"debit","account":"{asset}","amount":"1200.00 USD"}},
                    {{"side":"credit","account":"{cash}","amount":"1200.00 USD"}}
                ]}}"#
            ),
        )
        .unwrap();
        let acq = ok(
            &book,
            "post acquisition",
            &[
                "post",
                "--intent",
                acq_intent.to_str().unwrap(),
                "--evidence",
                &ev,
            ],
        );
        let acq_vid = text(data(&acq), "vid").to_string();

        // Create schedule using the chart's own asset, depreciation expense,
        // and contra accumulated-depreciation accounts.
        ok(
            &book,
            "create schedule on shipped chart",
            &[
                "schedule",
                "asset",
                "create",
                "equip-1",
                "--kind",
                "depreciation",
                "--acquisition",
                &acq_vid,
                "--leg",
                "0",
                "--first-period",
                "FY2026-P01",
                "--periods",
                "12",
                "--salvage",
                "0.00 USD",
                "--expense",
                expense,
                "--accumulated",
                accumulated,
                "--rounding-law",
                "HalfEven",
                "--date",
                "2026-01-05",
                "--key",
                "sched-equip-1",
            ],
        );

        // Depreciate three periods (100.00 USD per month = 300.00 USD total).
        for (i, period) in ["FY2026-P01", "FY2026-P02", "FY2026-P03"]
            .iter()
            .enumerate()
        {
            let key = format!("depr-{template}-{}", i + 1);
            ok(
                &book,
                "depreciate period",
                &[
                    "depreciate",
                    "--schedule",
                    "equip-1",
                    "--period",
                    period,
                    "--key",
                    &key,
                    "--evidence",
                    &ev,
                ],
            );
        }

        // Check register, balance sheet, and income statement all succeed cleanly.
        let reg = ok(&book, "asset register", &["schedule", "asset", "register"]);
        let row = &rows(data(&reg), "rows")[0];
        assert_eq!(text(row, "recognized"), "300.00 USD", "{template}");
        assert_eq!(text(row, "carrying_amount"), "900.00 USD", "{template}");
        // The chart marks its cash account, so the cash the van cost is not
        // listed as an asset that lacks a schedule.
        let assets = ok(&book, "verify assets", &["verify", "assets"]);
        assert!(
            rows(data(&assets), "unscheduled_assets").is_empty(),
            "{template}: {assets:?}"
        );
        ok(
            &book,
            "balance sheet",
            &["statement", "balance-sheet", "--for", "FY2026-P03"],
        );
        ok(
            &book,
            "income statement",
            &["statement", "income-statement", "--for", "FY2026-P03"],
        );
    }
}

#[test]
fn printed_schedule_examples_use_the_right_accounts_of_the_shipped_chart() {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = loop {
        let path = std::env::temp_dir().join(format!(
            "fa-schedule-example-check-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        if std::fs::create_dir(&path).is_ok() {
            break path;
        }
    };
    let book = dir.join("book");
    ok(
        &book,
        "create book",
        &["book", "create", "--name", "Example Co"],
    );
    ok(
        &book,
        "import us-gaap-smb",
        &["chart", "import", "--template", "us-gaap-smb"],
    );

    // Trigger the printed schedule usage/example text via a missing-flag call.
    let usage_ev = call(
        &book,
        "capture printed schedule example",
        &["schedule", "asset", "create", "demo-van"],
        2,
    );
    let fix = text(data(&usage_ev), "fix");
    let tokens: Vec<&str> = fix.split_whitespace().collect();
    let flag_val = |flag: &str| -> String {
        tokens
            .windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].trim_matches(|c| c == ',' || c == ';').to_string())
            .unwrap_or_else(|| panic!("printed example missing {flag}: {fix}"))
    };
    let example_expense = flag_val("--expense");
    let example_accum = flag_val("--accumulated");

    // Check by account NAME in the shipped us-gaap-smb chart (not just code!):
    // --expense must be Depreciation expense (6700), never Salaries and wages (6100),
    // and --accumulated must be Accumulated depreciation (1590, credit-normal contra-asset).
    let chart = ok(&book, "list chart", &["chart", "list"]);
    let accounts = rows(data(&chart), "accounts");
    let find_acct = |code: &str| {
        accounts
            .iter()
            .find(|a| a.get("code").and_then(Json::as_str) == Some(code))
            .unwrap_or_else(|| panic!("account `{code}` missing from us-gaap-smb"))
    };
    let exp_acct = find_acct(&example_expense);
    let acc_acct = find_acct(&example_accum);
    let exp_name = text(exp_acct, "name").to_ascii_lowercase();
    let acc_name = text(acc_acct, "name").to_ascii_lowercase();
    assert!(
        exp_name.contains("depreciation"),
        "printed --expense `{example_expense}` resolved to `{exp_name}` instead of depreciation expense"
    );
    assert!(
        !exp_name.contains("salar"),
        "printed --expense must not point to salaries: `{exp_name}`"
    );
    assert!(
        acc_name.contains("accumulated depreciation"),
        "printed --accumulated `{example_accum}` resolved to `{acc_name}`"
    );
}

/// A book imported from the old v2 template, whose accumulated depreciation
/// 1590 was debit-normal, with equipment bought for 600.00 USD.
struct OldTemplateBook {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
    acquisition: String,
}

impl OldTemplateBook {
    /// `fa schedule asset create van-1`, six months, charged to `accumulated`.
    fn schedule(&self, step: &str, accumulated: &str, exit: i32) -> Json {
        call(
            &self.book,
            step,
            &[
                "schedule",
                "asset",
                "create",
                "van-1",
                "--kind",
                "depreciation",
                "--acquisition",
                &self.acquisition,
                "--leg",
                "0",
                "--first-period",
                "FY2026-P01",
                "--periods",
                "6",
                "--salvage",
                "0.00 USD",
                "--expense",
                "6700",
                "--accumulated",
                accumulated,
                "--rounding-law",
                "HalfEven",
                "--date",
                "2026-01-05",
                "--key",
                "sched-van",
            ],
            exit,
        )
    }

    /// The first month's charge, and what the register then says of the van.
    fn depreciate(&self) {
        ok(
            &self.book,
            "depreciate P01",
            &[
                "depreciate",
                "--schedule",
                "van-1",
                "--period",
                "FY2026-P01",
                "--key",
                "depr-van-p01",
                "--evidence",
                &self.evidence,
            ],
        );
        let register = ok(
            &self.book,
            "check register",
            &["schedule", "asset", "register"],
        );
        let row = &rows(data(&register), "rows")[0];
        assert_eq!(text(row, "recognized"), "100.00 USD");
        assert_eq!(text(row, "carrying_amount"), "500.00 USD");
    }

    /// The January trial balance: account code to net amount.
    fn balances(&self) -> BTreeMap<String, String> {
        let report = ok(
            &self.book,
            "January trial balance",
            &["tb", "--period", "FY2026-P01"],
        );
        rows(data(&report), "rows")
            .iter()
            .map(|row| (text(row, "code").into(), text(row, "net").into()))
            .collect()
    }
}

fn old_template_book() -> OldTemplateBook {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = loop {
        let path = std::env::temp_dir().join(format!(
            "fa-old-template-depr-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        if std::fs::create_dir(&path).is_ok() {
            break path;
        }
    };
    let book = dir.join("book");
    ok(
        &book,
        "create book",
        &["book", "create", "--name", "Legacy Template Co"],
    );
    // Simulate a book imported from the old v2 template where 1590 lacked `normal_balance`.
    let old_chart = dir.join("old-v2-chart.json");
    std::fs::write(
        &old_chart,
        r#"{"accounts":[
            {"code":"1010","name":"Operating checking","type":"Asset","unit":"base"},
            {"code":"1510","name":"Equipment","type":"Asset","unit":"base"},
            {"code":"1590","name":"Accumulated depreciation (contra-asset)","type":"Asset","unit":"base"},
            {"code":"6700","name":"Depreciation expense","type":"Expense","unit":"base"}
        ]}"#,
    )
    .unwrap();
    ok(
        &book,
        "import old v2 chart",
        &["chart", "import", old_chart.to_str().unwrap()],
    );
    ok(
        &book,
        "create periods",
        &["period", "create", "--fiscal-year", "2026"],
    );
    ok(&book, "open P01", &["period", "open", "FY2026-P01"]);
    let doc_path = dir.join("inv.txt");
    std::fs::write(&doc_path, "Equipment invoice 600.00 USD.").unwrap();
    let doc = ok(
        &book,
        "add invoice",
        &[
            "document",
            "add",
            doc_path.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let ev = format!("D:{}", text(data(&doc), "oid"));
    let acq_path = dir.join("acq.json");
    std::fs::write(
        &acq_path,
        r#"{"effective_date":"2026-01-05","idempotency_key":"legacy-acq","legs":[
            {"side":"debit","account":"1510","amount":"600.00 USD"},
            {"side":"credit","account":"1010","amount":"600.00 USD"}
        ]}"#,
    )
    .unwrap();
    let acq = ok(
        &book,
        "post acquisition",
        &[
            "post",
            "--intent",
            acq_path.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );
    let acquisition = text(data(&acq), "vid").to_string();
    OldTemplateBook {
        dir,
        book,
        evidence: ev,
        acquisition,
    }
}

/// Nothing is posted to 1590 yet: the refusal names the command that gives the
/// account its side, and the same schedule is then admitted.
#[test]
fn a_book_from_the_old_template_reaches_depreciation_by_following_the_refusal() {
    let f = old_template_book();
    let refused = f.schedule("refuse old debit-side 1590", "1590", 2);
    let msg = text(data(&refused), "message");
    let fix = text(data(&refused), "fix");
    println!("old-v2-chart: {msg}; fix: {fix}; exit 2");
    assert!(
        msg.contains("1590") && msg.contains("Accumulated depreciation (contra-asset)"),
        "refusal must name the account: {msg}"
    );
    assert!(
        msg.contains("declared side debit") && msg.contains("requires side credit"),
        "refusal must name declared and needed sides: {msg}"
    );
    assert!(fix.contains("`fa chart side 1590 credit`"), "{fix}");

    let before = f.balances();
    let corrected = ok(
        &f.book,
        "follow the refusal",
        &["chart", "side", "1590", "credit"],
    );
    assert_eq!(text(&corrected, "event"), "account_lifecycle");
    assert_eq!(text(data(&corrected), "action"), "side");
    assert_eq!(f.balances(), before, "a side changes no amount");
    f.schedule("the same schedule again", "1590", 0);
    f.depreciate();
    let after = f.balances();
    assert_eq!(after["1590"], "-100.00 USD");
    assert_eq!(after["6700"], "100.00 USD");

    // The charge rests on the corrected side, so it can not be turned back.
    let head_before = head(&f.book);
    let refused = call(
        &f.book,
        "turn the side back",
        &["chart", "side", "1590", "debit"],
        3,
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-223");
    // Its expense account has no contra side to need, and is posted to as well.
    let refused = call(
        &f.book,
        "turn the expense account",
        &["chart", "side", "6700", "credit"],
        3,
    );
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-223");
    assert_eq!(head(&f.book), head_before, "a refusal writes nothing");
}

/// A schedule that has charged nothing yet needs its accounts' sides too.
#[test]
fn a_side_an_asset_schedule_needs_stays_before_the_first_charge() {
    let f = old_template_book();
    ok(
        &f.book,
        "correct 1590",
        &["chart", "side", "1590", "credit"],
    );
    f.schedule("schedule the van", "1590", 0);
    for (account, side) in [("1590", "debit"), ("6700", "credit")] {
        let refused = call(
            &f.book,
            "turn an account of the schedule",
            &["chart", "side", account, side],
            3,
        );
        let refused = data(&refused);
        assert_eq!(text(refused, "refusal_id"), "FA-REF-223");
        assert!(
            text(refused, "message").contains("asset schedule `van-1` charges it"),
            "{}",
            text(refused, "message")
        );
        assert!(
            text(refused, "fix").contains("fa chart open"),
            "{}",
            text(refused, "fix")
        );
    }
    f.depreciate();
}

/// Depreciation was already recorded by hand on the debit-normal 1590: its side
/// stays, and both refusals lead to a new contra account and a
/// reclassification into it.
#[test]
fn a_posted_account_of_the_old_template_moves_to_a_new_contra_account() {
    let f = old_template_book();
    let by_hand = f.dir.join("by-hand.json");
    std::fs::write(
        &by_hand,
        r#"{"effective_date":"2026-01-10","idempotency_key":"by-hand","legs":[
            {"side":"debit","account":"6700","amount":"50.00 USD"},
            {"side":"credit","account":"1590","amount":"50.00 USD"}
        ]}"#,
    )
    .unwrap();
    let posted = ok(
        &f.book,
        "depreciation by hand",
        &[
            "post",
            "--intent",
            by_hand.to_str().unwrap(),
            "--evidence",
            &f.evidence,
        ],
    );
    let by_hand = text(data(&posted), "vid").to_string();

    let refused = f.schedule("refuse posted debit-side 1590", "1590", 2);
    let fix = text(data(&refused), "fix");
    assert!(
        fix.contains("fa chart open") && fix.contains("credit") && !fix.contains("fa chart side"),
        "a posted account keeps its side: {fix}"
    );
    let refused = call(
        &f.book,
        "refuse to turn a posted account",
        &["chart", "side", "1590", "credit"],
        3,
    );
    let refused = data(&refused);
    assert_eq!(text(refused, "refusal_id"), "FA-REF-223");
    let msg = text(refused, "message");
    let fix = text(refused, "fix");
    println!("old-v2-chart: {msg}; fix: {fix}; exit 3");
    assert!(
        msg.contains("2026-01-10"),
        "the refusal names the entry's day: {msg}"
    );
    let place = refused
        .get("refusal")
        .and_then(|refusal| refusal.get("where"));
    assert_eq!(text(place.unwrap(), "entry"), by_hand);
    assert!(
        fix.contains("fa chart open <account.json> --opened <YYYY-MM-DD>")
            && fix.contains("fa reclass <vid> --from 1590 --to <new code>"),
        "{fix}"
    );

    // Follow it: open a credit-normal contra-asset leaf, reclassify the entry
    // into it, then schedule and charge there.
    let contra_file = f.dir.join("1595.json");
    std::fs::write(
        &contra_file,
        r#"{"code":"1595","name":"Accumulated depreciation (credit contra)","type":"Asset","normal_balance":"credit","unit":"base"}"#,
    )
    .unwrap();
    ok(
        &f.book,
        "open credit-normal contra account",
        &[
            "chart",
            "open",
            contra_file.to_str().unwrap(),
            "--opened",
            "2026-01-01",
            "--key",
            "open-1595",
        ],
    );
    ok(
        &f.book,
        "move the entry's amount into it",
        &[
            "reclass",
            &by_hand,
            "--from",
            "1590",
            "--to",
            "1595",
            "--amount",
            "50.00 USD",
            "--reason",
            "WrongAccount",
        ],
    );
    let moved = f.balances();
    assert_eq!(moved["1590"], "0.00 USD");
    assert_eq!(moved["1595"], "-50.00 USD");
    f.schedule("create schedule on new contra account", "1595", 0);
    f.depreciate();
    let after = f.balances();
    assert_eq!(after["1590"], "0.00 USD");
    assert_eq!(after["1595"], "-150.00 USD");
    assert_eq!(after["6700"], "150.00 USD");
}

fn setup_asset_disposal_book(tag: &str) -> (PathBuf, PathBuf, String, String) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = loop {
        let path = std::env::temp_dir().join(format!(
            "fa-asset-disposal-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        if std::fs::create_dir(&path).is_ok() {
            break path;
        }
    };
    let book = dir.join("book");
    ok(&book, "create book", &["book", "create", "--name", tag]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1500","name":"Land","type":"Asset","unit":"USD"},
            {"code":"1510","name":"Vehicles","type":"Asset","unit":"USD"},
            {"code":"1590","name":"Accumulated depreciation","type":"Asset","unit":"USD","normal_balance":"credit"},
            {"code":"3000","name":"Equity","type":"Equity","unit":"USD"},
            {"code":"4900","name":"Gain or loss on disposal","type":"Revenue","unit":"USD"},
            {"code":"6700","name":"Depreciation expense","type":"Expense","unit":"USD"},
            {"code":"6800","name":"Impairment loss","type":"Expense","unit":"USD"}
        ]}"#,
    )
    .unwrap();
    ok(
        &book,
        "import chart",
        &["chart", "import", chart.to_str().unwrap()],
    );
    ok(
        &book,
        "create periods",
        &["period", "create", "--fiscal-year", "2026"],
    );
    for p in ["FY2026-P01", "FY2026-P02", "FY2026-P03", "FY2026-P04"] {
        ok(&book, "open period", &["period", "open", p]);
    }
    let doc = dir.join("van-invoice.txt");
    std::fs::write(&doc, "Delivery van acquisition and sale contract.").unwrap();
    let doc_ev = ok(
        &book,
        "add document",
        &[
            "document",
            "add",
            doc.to_str().unwrap(),
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let ev = format!("D:{}", text(data(&doc_ev), "oid"));
    // Fund cash and buy a 1,200.00 USD delivery van on 2026-01-05 (12-month life, 0 salvage => 100/mo).
    let fund = dir.join("fund.json");
    std::fs::write(
        &fund,
        r#"{"effective_date":"2026-01-02","idempotency_key":"fund-1","legs":[{"side":"debit","account":"1000","amount":"5000.00 USD"},{"side":"credit","account":"3000","amount":"5000.00 USD"}]}"#,
    )
    .unwrap();
    ok(
        &book,
        "fund cash",
        &[
            "post",
            "--intent",
            fund.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );
    let acq_file = dir.join("acq.json");
    std::fs::write(
        &acq_file,
        r#"{"effective_date":"2026-01-05","idempotency_key":"buy-van","legs":[{"side":"debit","account":"1510","amount":"1200.00 USD"},{"side":"credit","account":"1000","amount":"1200.00 USD"}]}"#,
    )
    .unwrap();
    let acq = ok(
        &book,
        "buy van",
        &[
            "post",
            "--intent",
            acq_file.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );
    let acq_vid = text(data(&acq), "vid").to_string();
    ok(
        &book,
        "create van schedule",
        &[
            "schedule",
            "asset",
            "create",
            "VAN",
            "--kind",
            "depreciation",
            "--acquisition",
            &acq_vid,
            "--leg",
            "0",
            "--first-period",
            "FY2026-P01",
            "--periods",
            "12",
            "--salvage",
            "0.00 USD",
            "--expense",
            "6700",
            "--accumulated",
            "1590",
            "--rounding-law",
            "HalfEven",
            "--date",
            "2026-01-05",
            "--key",
            "sched-van",
        ],
    );
    (dir, book, ev, acq_vid)
}

fn run_raw_json(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .stdin(Stdio::null())
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let line = stdout.lines().next().expect("NDJSON line");
    (
        output.status.code().unwrap_or(-1),
        json::parse(line).expect("parse robot JSON"),
    )
}

#[test]
fn a_sold_asset_stops_depreciating_and_the_gain_is_exact() {
    let (_dir, book, ev, _acq_vid) = setup_asset_disposal_book("sold-van");
    // Depreciate Jan & Feb (200.00 USD total).
    for p in ["FY2026-P01", "FY2026-P02"] {
        ok(
            &book,
            "depreciate van",
            &[
                "depreciate",
                "--schedule",
                "VAN",
                "--period",
                p,
                "--key",
                &format!("depr-{p}"),
                "--evidence",
                &ev,
            ],
        );
    }

    // Dry-run disposal in March with `--final-period half` (50.00 USD final depr ->
    // 250.00 USD total accum -> 950.00 USD carrying) for 1,100.00 USD proceeds ->
    // exact 150.00 USD gain on 4900!
    ok(
        &book,
        "dry-run disposal",
        &[
            "asset",
            "dispose",
            "--schedule",
            "VAN",
            "--date",
            "2026-03-15",
            "--proceeds",
            "1100.00 USD",
            "--proceeds-account",
            "1000",
            "--gain-loss",
            "4900",
            "--final-period",
            "half",
            "--key",
            "sell-van-1",
            "--evidence",
            &ev,
            "--dry-run",
        ],
    );

    // Commit disposal.
    let disposed = ok(
        &book,
        "dispose van",
        &[
            "asset",
            "dispose",
            "--schedule",
            "VAN",
            "--date",
            "2026-03-15",
            "--proceeds",
            "1100.00 USD",
            "--proceeds-account",
            "1000",
            "--gain-loss",
            "4900",
            "--final-period",
            "half",
            "--key",
            "sell-van-1",
            "--evidence",
            &ev,
        ],
    );
    let disposal_vid = text(data(&disposed), "vid").to_string();

    // Check trial balance through P03: Vehicles (1510) = 0, Accum (1590) = 0,
    // Depr expense (6700) = 250.00 USD debit, Gain on disposal (4900) = 150.00 USD credit!
    let tb = ok(
        &book,
        "tb after disposal",
        &["tb", "--period", "FY2026-P03"],
    );
    let tb_rows = rows(data(&tb), "rows");
    let row_of = |code: &str| {
        tb_rows
            .iter()
            .find(|r| r.get("code").and_then(Json::as_str) == Some(code))
            .expect("account row in tb")
    };
    assert_eq!(text(row_of("1510"), "net"), "0.00 USD");
    assert_eq!(text(row_of("1590"), "net"), "0.00 USD");
    assert_eq!(text(row_of("6700"), "debits"), "250.00 USD");
    assert_eq!(text(row_of("4900"), "credits"), "150.00 USD");

    // Later depreciation in April MUST be refused and name the disposal entry!
    let refused = call(
        &book,
        "depreciation after disposal refused",
        &[
            "depreciate",
            "--schedule",
            "VAN",
            "--period",
            "FY2026-P04",
            "--key",
            "depr-apr-after-sale",
            "--evidence",
            &ev,
        ],
        3,
    );
    assert_eq!(text(data(&refused), "refusal_id"), code::ASSET_LIFECYCLE);
    assert!(
        text(data(&refused), "message").contains(&disposal_vid),
        "refusal must name disposal entry {disposal_vid}: {refused:?}"
    );

    // `fa verify assets` ties cleanly with zero differences.
    let (vcode, verified) = run_raw_json(&book, &["verify", "assets"]);
    assert_eq!(
        vcode, 0,
        "verify assets must tie after disposal: {verified:?}"
    );
    assert_eq!(data(&verified).get("tied"), Some(&Json::Bool(true)));

    // The sale fell through. Reversing the disposal puts the van back at its
    // two months of depreciation, and the schedule takes charges again.
    ok(
        &book,
        "reverse the disposal",
        &[
            "reverse",
            &disposal_vid,
            "--reason",
            "DataEntryError",
            "--grant",
            "read",
        ],
    );
    ok(
        &book,
        "depreciate the van again",
        &[
            "depreciate",
            "--schedule",
            "VAN",
            "--period",
            "FY2026-P03",
            "--key",
            "depr-mar-after-reversal",
            "--evidence",
            &ev,
        ],
    );
    let register = ok(&book, "register", &["schedule", "asset", "register"]);
    let row = &rows(data(&register), "rows")[0];
    assert_eq!(text(row, "recognized"), "300.00 USD");
    assert_eq!(text(row, "carrying_amount"), "900.00 USD");
    let (vcode, verified) = run_raw_json(&book, &["verify", "assets"]);
    assert_eq!(vcode, 0, "assets must tie after the reversal: {verified:?}");
    assert_eq!(data(&verified).get("tied"), Some(&Json::Bool(true)));
}

/// Half of the van is sold and the rest is impaired and restored, all through
/// `fa`: the kernel tests cover the arithmetic, this covers the commands, their
/// registration and their output shapes.
#[test]
fn a_partly_sold_van_is_impaired_and_restored_only_as_its_framework_allows() {
    let (_dir, book, ev, _acq_vid) = setup_asset_disposal_book("impaired-van");
    let depreciate = |period: &str| {
        ok(
            &book,
            "depreciate the van",
            &[
                "depreciate",
                "--schedule",
                "VAN",
                "--period",
                period,
                "--key",
                &format!("depr-{period}"),
                "--evidence",
                &ev,
            ],
        );
    };
    // `ok` also checks the event against its registered shape.
    let carrying = |want: &str| {
        let verified = ok(&book, "the register ties", &["verify", "assets"]);
        assert_eq!(data(&verified).get("tied"), Some(&Json::Bool(true)));
        let row = &rows(data(&verified), "schedules")[0];
        assert_eq!(text(row, "carrying_amount"), want, "{verified:?}");
        row.clone()
    };
    let impairment = |date: &str, amount: &str, framework: &str, key: &str| {
        [
            "asset",
            "impair",
            "--schedule",
            "VAN",
            "--date",
            date,
            "--carrying",
            amount,
            "--loss",
            "6800",
            "--framework",
            framework,
            "--key",
            key,
            "--evidence",
            &ev,
        ]
        .map(str::to_string)
        .to_vec()
    };
    let run = |step: &str, args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ok(&book, step, &args)
    };

    // One month in, half of the 1,200.00 van goes for 500.00. Its share is
    // 600.00 less 50.00 depreciation, so the sale loses 50.00.
    depreciate("FY2026-P01");
    ok(
        &book,
        "sell half of the van",
        &[
            "asset",
            "dispose",
            "--schedule",
            "VAN",
            "--date",
            "2026-02-10",
            "--fraction",
            "1/2",
            "--final-period",
            "none",
            "--proceeds",
            "500.00 USD",
            "--proceeds-account",
            "1000",
            "--gain-loss",
            "4900",
            "--key",
            "sell-half",
            "--evidence",
            &ev,
        ],
    );
    let row = carrying("550.00 USD");
    assert_eq!(text(&row, "active_cost"), "600.00 USD");
    assert_eq!(row.get("retired_by"), Some(&Json::Null));
    let tb = ok(
        &book,
        "tb after the sale",
        &["tb", "--period", "FY2026-P02"],
    );
    let loss = rows(data(&tb), "rows")
        .iter()
        .find(|r| r.get("code").and_then(Json::as_str) == Some("4900"))
        .expect("the disposal account");
    assert_eq!(text(loss, "debits"), "50.00 USD");

    // The remaining 550.00 spreads over eleven months.
    depreciate("FY2026-P02");
    carrying("500.00 USD");

    // A dry run plans the write-down and changes nothing.
    let impair = impairment("2026-03-02", "300.00 USD", "ifrs", "impair-van");
    let before = head(&book);
    let mut rehearsal = impair.clone();
    rehearsal.push("--dry-run".into());
    run("rehearse the impairment", &rehearsal);
    assert_eq!(head(&book), before);
    run("impair the van", &impair);
    let row = carrying("300.00 USD");
    assert_eq!(text(&row, "net_impairment"), "200.00 USD");

    // 300.00 over the ten months left.
    depreciate("FY2026-P03");
    carrying("270.00 USD");

    // US GAAP never restores value; IFRS restores it only up to what the van
    // would carry without the impairment: 600.00 less three times 50.00.
    let before = head(&book);
    let mut us_gaap = impairment("2026-04-02", "400.00 USD", "us-gaap", "restore-us-gaap");
    us_gaap.push("--reversal".into());
    let args: Vec<&str> = us_gaap.iter().map(String::as_str).collect();
    let (code, refused) = run_raw_json(&book, &args);
    assert_eq!(code, 3, "{refused:?}");
    assert_eq!(text(data(&refused), "refusal_id"), code::ASSET_LIFECYCLE);
    assert!(
        text(data(&refused), "message").contains("US GAAP"),
        "{refused:?}"
    );
    assert_eq!(head(&book), before, "a refusal records nothing");
    let mut ifrs = impairment("2026-04-02", "10000.00 USD", "ifrs", "restore-ifrs");
    ifrs.push("--reversal".into());
    let restored = run("restore the van's value", &ifrs);
    carrying("450.00 USD");

    // The memo was wrong. Reversing the restoration returns the earlier amount.
    ok(
        &book,
        "reverse the restoration",
        &[
            "reverse",
            text(data(&restored), "vid"),
            "--reason",
            "DataEntryError",
            "--grant",
            "read",
        ],
    );
    carrying("270.00 USD");
}

#[test]
fn a_hand_posted_sale_is_reported_as_a_register_difference() {
    let (dir, book, ev, _acq_vid) = setup_asset_disposal_book("hand-sale");
    ok(
        &book,
        "depreciate jan",
        &[
            "depreciate",
            "--schedule",
            "VAN",
            "--period",
            "FY2026-P01",
            "--key",
            "depr-jan",
            "--evidence",
            &ev,
        ],
    );

    // Hand-post a sale crediting 1510 and debiting 1590 without `fa asset dispose`.
    let hand_sale = dir.join("hand-sale.json");
    std::fs::write(
        &hand_sale,
        r#"{"effective_date":"2026-02-10","idempotency_key":"hand-sale-1","legs":[
            {"side":"debit","account":"1000","amount":"1000.00 USD"},
            {"side":"debit","account":"1590","amount":"100.00 USD"},
            {"side":"credit","account":"1510","amount":"1200.00 USD"},
            {"side":"debit","account":"4900","amount":"100.00 USD"}
        ]}"#,
    )
    .unwrap();
    ok(
        &book,
        "hand-posted sale",
        &[
            "post",
            "--intent",
            hand_sale.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );

    // `fa verify assets` MUST exit 8 (Verification) and name the register differences on 1510 & 1590!
    let (vcode, err_ev) = run_raw_json(&book, &["verify", "assets"]);
    assert_eq!(
        vcode, 8,
        "hand-posted sale must fail verify assets: {err_ev:?}"
    );
    let msg = text(data(&err_ev), "message");
    assert!(msg.contains("1510") || msg.contains("1590"), "{msg}");

    // `fa triage` MUST also surface the failing `"assets"` check!
    let triage = ok(&book, "triage catches hand-posted sale", &["triage"]);
    let derived = rows(data(&triage), "derived");
    let assets_check = derived
        .iter()
        .find(|c| c.get("name").and_then(Json::as_str) == Some("assets"))
        .expect("triage derived must include assets check");
    assert_eq!(text(assets_check, "status"), "fail");
}

/// The commands a fix prints between backticks, as argv after `fa`.
fn printed_commands(fix: &str) -> Vec<Vec<String>> {
    let spans = fix.split('`').skip(1).step_by(2);
    spans
        .map(|span| {
            let mut words = Vec::new();
            for (index, part) in span.split('\'').enumerate() {
                if index % 2 == 1 {
                    words.push(part.to_string());
                } else {
                    words.extend(part.split_whitespace().map(str::to_string));
                }
            }
            assert_eq!(words.remove(0), "fa", "{fix}");
            words
        })
        .collect()
}

/// fa-yh4t: a press that cost 2,400.00 USD comes from other books, which had
/// recognized 600.00 USD of it. Who does not say so is told, and the printed
/// command takes it over.
#[test]
fn a_half_depreciated_machine_is_taken_over_and_the_register_ties() {
    let (dir, book, ev, _acq_vid) = setup_asset_disposal_book("taken-over");
    let bring = |name: &str, cost: &str, recognized: &str, rest: &str| {
        let file = dir.join(format!("{name}.json"));
        std::fs::write(
            &file,
            format!(
                r#"{{"effective_date":"2026-01-02","idempotency_key":"{name}","legs":[
                    {{"side":"debit","account":"1510","amount":"{cost}"}},
                    {{"side":"credit","account":"1590","amount":"{recognized}"}},
                    {{"side":"credit","account":"3000","amount":"{rest}"}}
                ]}}"#
            ),
        )
        .unwrap();
        let file = file.to_str().unwrap();
        let args = ["post", "--intent", file, "--evidence", &ev];
        text(data(&ok(&book, "bring the asset", &args)), "vid").to_string()
    };
    let create = |name: &str, acquisition: &str, periods: &str| -> Vec<String> {
        [
            ["schedule", "asset"],
            ["create", name],
            ["--kind", "depreciation"],
            ["--acquisition", acquisition],
            ["--leg", "0"],
            ["--first-period", "FY2026-P01"],
            ["--periods", periods],
            ["--salvage", "0.00 USD"],
            ["--expense", "6700"],
            ["--accumulated", "1590"],
            ["--rounding-law", "HalfEven"],
            ["--date", "2026-01-05"],
            ["--key", name],
        ]
        .concat()
        .into_iter()
        .map(str::to_string)
        .collect()
    };
    let run = |step: &str, args: &[String], expected: i32| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        call(&book, step, &args, expected)
    };

    let press = bring("press", "2400.00 USD", "600.00 USD", "1800.00 USD");
    let before = head(&book);
    let refused = run("nothing said", &create("PRESS", &press, "18"), 2);
    let message = text(data(&refused), "message");
    assert!(message.contains("leg 1 (600.00 USD)"), "{message}");
    assert_eq!(head(&book), before, "a usage error records nothing");
    let fix = text(data(&refused), "fix");
    let printed = printed_commands(fix);
    let [show, take_over, leave] = &printed[..] else {
        panic!("three printed commands: {fix}");
    };
    run("the first printed command only reads", show, 0);
    assert!(leave.windows(2).any(|w| w == ["--accumulated-leg", "none"]));

    let recorded = run("the printed command takes the press over", take_over, 0);
    let schedule = data(&recorded).get("schedule").unwrap();
    let terms = schedule.get("terms").unwrap();
    assert_eq!(integer(terms, "accumulated_leg"), 1);
    let repeated = run("the same command again", take_over, 0);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );

    // The register starts where the old books stopped, and each of the
    // eighteen months left takes 100.00.
    let recognized = |expected: &str, carrying: &str| {
        let register = ok(&book, "asset register", &["schedule", "asset", "register"]);
        let row = rows(data(&register), "rows")
            .iter()
            .find(|row| {
                let terms = row.get("schedule").unwrap().get("terms").unwrap();
                text(terms, "name") == "PRESS"
            })
            .expect("the press is in the register");
        assert_eq!(text(row, "original_cost"), "2400.00 USD");
        assert_eq!(text(row, "recognized"), expected);
        assert_eq!(text(row, "carrying_amount"), carrying);
        ok(&book, "the register ties", &["verify", "assets"]);
    };
    recognized("600.00 USD", "1800.00 USD");
    let charge = ["depreciate", "--schedule", "PRESS", "--period", FIRST];
    let evidence = ["--key", "press-jan", "--evidence", &ev];
    ok(&book, "january", &[&charge[..], &evidence[..]].concat());
    recognized("700.00 USD", "1700.00 USD");

    // Someone who says the credit belongs elsewhere is believed, a repeat
    // without the flag finds the same schedule, and the register says which
    // credit it misses.
    let lathe = bring("lathe", "500.00 USD", "50.00 USD", "450.00 USD");
    let mut left = create("LATHE", &lathe, "10");
    let plain = left.clone();
    left.extend(["--accumulated-leg", "none"].map(str::to_string));
    let recorded = run("the credit is not the lathe's", &left, 0);
    let schedule = data(&recorded).get("schedule").unwrap();
    assert_eq!(
        schedule.get("terms").unwrap().get("accumulated_leg"),
        Some(&Json::Null)
    );
    let repeated = run("the same schedule, nothing said", &plain, 0);
    assert_eq!(
        data(&repeated).get("already_recorded"),
        Some(&Json::Bool(true))
    );
    let (status, untied) = run_raw_json(&book, &["verify", "assets"]);
    assert_eq!(status, 8, "{untied:?}");
    let message = text(data(&untied), "message");
    let named = format!("leg 1 of entry {lathe} credits it, and no schedule names that leg");
    assert!(message.contains(&named), "{message}");
    let fix = text(data(&untied), "fix");
    assert!(fix.contains("--accumulated-leg 1"), "{fix}");
}

#[test]
fn land_without_a_schedule_is_listed_and_does_not_break_the_tie() {
    let (dir, book, ev, _acq_vid) = setup_asset_disposal_book("land-unscheduled");
    // Buy 250,000.00 USD of Land on 1500 (no depreciation schedule!).
    let fund_land = dir.join("fund-land.json");
    std::fs::write(
        &fund_land,
        r#"{"effective_date":"2026-01-03","idempotency_key":"fund-land","legs":[{"side":"debit","account":"1000","amount":"250000.00 USD"},{"side":"credit","account":"3000","amount":"250000.00 USD"}]}"#,
    )
    .unwrap();
    ok(
        &book,
        "fund land",
        &[
            "post",
            "--intent",
            fund_land.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );
    let buy_land = dir.join("buy-land.json");
    std::fs::write(
        &buy_land,
        r#"{"effective_date":"2026-01-06","idempotency_key":"buy-land","legs":[{"side":"debit","account":"1500","amount":"250000.00 USD"},{"side":"credit","account":"1000","amount":"250000.00 USD"}]}"#,
    )
    .unwrap();
    ok(
        &book,
        "buy land",
        &[
            "post",
            "--intent",
            buy_land.to_str().unwrap(),
            "--evidence",
            &ev,
        ],
    );

    // `fa verify assets` MUST exit 0 (tied == true), list Land (1500) as "not scheduled",
    // and keep scheduled assets tied to 1510/1590 with zero differences.
    let (vcode, verified) = run_raw_json(&book, &["verify", "assets"]);
    assert_eq!(
        vcode, 0,
        "unscheduled Land must not break verify assets: {verified:?}"
    );
    let vdata = data(&verified);
    assert_eq!(vdata.get("tied"), Some(&Json::Bool(true)));
    assert!(rows(vdata, "differences").is_empty());
    let unscheduled = rows(vdata, "unscheduled_assets");
    let land = unscheduled
        .iter()
        .find(|u| u.get("account").and_then(Json::as_str) == Some("1500"))
        .expect("Land 1500 must be listed in unscheduled_assets");
    assert_eq!(text(land, "status"), "not scheduled");
    assert_eq!(text(land, "ledger_balance"), "250000.00 USD");

    // `fa triage` also reports the assets check as `ok` (no false alarm).
    let triage = ok(&book, "triage with unscheduled land", &["triage"]);
    let assets_check = rows(data(&triage), "derived")
        .iter()
        .find(|c| c.get("name").and_then(Json::as_str) == Some("assets"))
        .expect("triage assets check");
    assert_eq!(text(assets_check, "status"), "ok");
}
