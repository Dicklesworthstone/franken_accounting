//! Real CLI processes distinguish cumulative functional stock from period
//! activity and preserve each report's effective and recorded coordinates.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use asupersync::Budget;
use asupersync::runtime::RuntimeBuilder;
use fa::{Book, BookKeys, Entropy};
use fa_cli::json::{self, Json};
use fa_model::symbols::{property, relation};
use fgdb::{Database, DatabaseKeys, ReadError, WriteBatch};
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CanonicalScalar, CommitSeq};

#[path = "fx_stock/custom_statement.rs"]
mod custom_statement;
#[path = "fx_stock/functional_health.rs"]
mod functional_health;
#[path = "fx_stock/functional_registers.rs"]
mod functional_registers;
#[path = "fx_stock/issuance.rs"]
mod issuance;
#[path = "cli_support/older_book.rs"]
mod older_book;
#[path = "cli_support/signing_key.rs"]
mod signing_key;

use signing_key::signing_key;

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

fn unhex(value: &str) -> Vec<u8> {
    assert!(value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value.get(key).and_then(Json::as_arr).expect(key)
}

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{args:?}: {stdout}\n{stderr}");
    fa_cli::verbs::registry()
        .unwrap()
        .check_line(lines[0])
        .unwrap_or_else(|error| panic!("{args:?}: {error}\n{stdout}\n{stderr}"));
    (
        output.status.code().unwrap(),
        json::parse(lines[0]).unwrap(),
    )
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run(book, args);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn ok_many(book: &Path, args: &[&str]) -> Vec<Json> {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(["--via", "direct"])
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env_remove("FA_KEYS")
        .output()
        .expect("run multi-event fa command");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {stdout}\n{stderr}");
    let registry = fa_cli::verbs::registry().unwrap();
    stdout
        .lines()
        .map(|line| {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("{args:?}: {error}\n{line}"));
            json::parse(line).unwrap()
        })
        .collect()
}

fn statement_amounts<'a>(report: &'a Json, code: &str, unit: &str) -> &'a [Json] {
    let line = rows(report, "lines")
        .iter()
        .find(|line| text(line, "code") == code && text(line, "unit") == unit)
        .unwrap_or_else(|| panic!("missing statement line {code}/{unit}: {report:?}"));
    rows(line, "amounts")
}

fn head(book: &Path) -> i128 {
    let info = ok(book, &["book", "info"]);
    integer(info.get("coordinate").unwrap(), "known_at")
}

/// AccessEvents recorded after `since` (fa-7dw): a read-only token's command
/// records one before it observes the book, refused or not.
fn access_events_since(book: &Path, since: i128) -> i128 {
    let log = ok(book, &["access", "log", "--since", &since.to_string()]);
    integer(log.get("data").unwrap(), "count")
}

fn total_debits(event: &Json) -> &str {
    text(data(event).get("totals").unwrap(), "debits")
}

/// The units a report or a close left out, as `column/unit/legs`.
fn left_out(event: &Json) -> Vec<String> {
    rows(data(event), "excluded_quantity_units")
        .iter()
        .map(|row| {
            format!(
                "{}/{}/{}",
                row.get("column").and_then(Json::as_str).unwrap_or("-"),
                text(row, "unit"),
                integer(row, "legs")
            )
        })
        .collect()
}

fn db_keys(seed: u8) -> DatabaseKeys {
    DatabaseKeys::new(
        [seed; 32],
        DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
        [seed.wrapping_add(2); 32],
    )
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Fixture {
    fn new() -> Self {
        Self::create(None)
    }

    fn create(known_seed: Option<u8>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-fx-stock-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match std::fs::create_dir(&dir) {
                Ok(()) => break dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create {}: {error}", dir.display()),
            }
        };
        let book = dir.join("book");
        if let Some(seed) = known_seed {
            let keys = BookKeys::for_development(seed);
            let created = Book::create_dir(
                &book,
                keys.clone(),
                fa_journal::BookSpec {
                    book_id: fa_model::Id128([seed; 16]),
                    name: "Cold cumulative FX history".into(),
                    base_unit: fa_money::UnitRegistry::embedded()
                        .unwrap()
                        .lookup("USD")
                        .unwrap(),
                    calendar: fa_time::FiscalCalendar::monthly("fx-stock-cold", 1, 1).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(u64::from(seed)),
            )
            .unwrap();
            drop(created);
            keys.save(&book.join("book.keys")).unwrap();
        } else {
            ok(&book, &["book", "create", "--name", "Carried FX balances"]);
        }
        let chart = dir.join("chart.json");
        std::fs::write(&chart, r#"{"accounts":[{"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"}]}"#).unwrap();
        ok(&book, &["chart", "import", chart.to_str().unwrap()]);
        ok(&book, &["period", "create", "--fiscal-year", "2026"]);
        for period in ["FY2026-P01", "FY2026-P02"] {
            ok(&book, &["period", "open", period]);
        }
        let source = dir.join("invoices.txt");
        std::fs::write(&source, "Retained January and February invoices.").unwrap();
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
        Self {
            dir,
            book,
            evidence: text(data(&evidence), "oid").into(),
        }
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    }

    fn rate(&self, name: &str, date: &str, numerator: u32) -> String {
        let divisor = [10, 5, 2, 1]
            .into_iter()
            .find(|divisor| numerator.is_multiple_of(*divisor))
            .unwrap();
        let numerator = numerator / divisor;
        let denominator = 10 / divisor;
        let path = self.file(
            &format!("{name}-rate.json"),
            &format!(r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{numerator}","rate_den":"{denominator}","rounding":"HalfEven","as_of":"{date}","retrieved_at_ns":1767571200000000000,"purpose":"spot_close","source":"{name}"}}"#),
        );
        let rate = ok(&self.book, &["fx", "rate", "add", "--from-json", &path]);
        text(data(&rate), "oid").into()
    }

    fn post(&self, key: &str, date: &str, amount: &str, numerator: u32) -> Json {
        let oid = self.rate(key, date, numerator);
        let path = self.file(
            &format!("{key}.json"),
            &format!(r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1200","amount":"{amount} EUR"}},{{"side":"credit","account":"4000","amount":"{amount} EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{oid}"]}}}}"#),
        );
        ok(
            &self.book,
            &["post", "--intent", &path, "--evidence", &self.evidence],
        )
    }

    /// A sale an older book holds in euros alone; answers its id.
    fn post_unvalued(&self, key: &str, date: &str, amount: &str) -> String {
        let amount = format!("{amount} EUR");
        older_book::post_unvalued(
            &self.book,
            (key, date),
            &self.evidence,
            None,
            &[("debit", "1200", &amount), ("credit", "4000", &amount)],
        )
    }

    /// Close a soft-closed period and lock it for good.
    fn lock(&self, period: &str) {
        let book = &self.book;
        let reason = ["--reason", "Scheduled"];
        ok(
            book,
            &[&["period", "close", period, "--yes"][..], &reason].concat(),
        );
        let plan = self.dir.join(format!("{period}.plan"));
        let plan = plan.to_str().unwrap();
        let lock = ["period", "lock", period];
        let planned = ok(book, &[&lock[..], &reason, &["--plan-out", plan]].concat());
        let approval = self.approve(text(data(&planned), "proposal_digest"), "controller");
        ok(
            book,
            &[&lock[..], &["--plan", plan, "--approval", &approval]].concat(),
        );
    }

    /// `who` approves the proposal; answers the approval's id.
    fn approve(&self, digest: &str, who: &str) -> String {
        let approved = ok(
            &self.book,
            &[
                "approve",
                "--proposal",
                digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(&self.book, who),
            ],
        );
        text(data(&approved), "approval_vid").into()
    }

    /// Carry `scenario` through the book's restatement case number `case`:
    /// opened for `period`, rehearsed, approved by two people and posted.
    fn restate(&self, case: &str, scenario: &str, period: &str) {
        let book = &self.book;
        let certificate = self.dir.join(format!("{scenario}.cert"));
        let certificate = certificate.to_str().unwrap();
        ok(
            book,
            &[
                "case",
                "open",
                "--kind",
                "Restatement",
                "--periods",
                period,
                "--determined-on",
                "2027-01-02",
                "--authority",
                &self.evidence,
            ],
        );
        let diff = ["scenario", "diff", scenario, "--period", period];
        ok_many(
            book,
            &[&diff[..], &["--certificate-out", certificate]].concat(),
        );
        ok(
            book,
            &["case", "rehearse", case, "--certificate", certificate],
        );
        let approve = ["case", "approve", case];
        let manifest = ok(book, &[&approve[..], &["--dry-run"]].concat());
        let digest = text(data(&manifest), "digest");
        let [first, second] = ["controller", "auditor"].map(|who| self.approve(digest, who));
        let approvals = ["--approval", &first, "--approval", &second];
        ok(book, &[&approve[..], &approvals].concat());
        let posted = ok(book, &["case", "post", case]);
        let case = data(&posted).get("case").expect("the case");
        assert_eq!(text(case, "state"), "Posted", "{}", posted.render());
        assert_eq!(rows(case, "posted").len(), 1, "{}", posted.render());
    }

    /// Every report, given as its certificate file and object id, is the same
    /// when an outsider computes it from its bundle.
    fn verify_offline(&self, reports: &[(PathBuf, String)]) {
        let book = &self.book;
        let checkpoint = ok(book, &["checkpoint", "create", "--grant", "witness"]);
        let state = text(data(&checkpoint), "oid");
        let signed = ok(book, &["proof", "signed-checkpoint", "--state", state]);
        let key: [u8; 32] = unhex(text(data(&signed), "checkpoint_public_key"))
            .try_into()
            .unwrap();
        for (file, oid) in reports {
            let certificate = fa::ReportCertificate::decode(&std::fs::read(file).unwrap()).unwrap();
            let reference = format!("C:{oid}");
            let produced = ok(
                book,
                &[
                    "bundle",
                    "produce",
                    "--certificate",
                    &reference,
                    "--state",
                    state,
                ],
            );
            let offline = fa_verify::report::verify_report_expected(
                &unhex(text(data(&produced), "bytes")),
                &[key],
                None,
                Some(&unhex(text(data(&produced), "receipt"))),
                Some(&certificate.digest),
            )
            .unwrap_or_else(|error| panic!("{}: {error:?}", file.display()));
            assert_eq!(offline.output, certificate.output, "{}", file.display());
        }
    }

    fn compact(&self, seed: u8) {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open(
                &cx.commit(),
                &self.book.join("store"),
                db_keys(seed),
            ))
            .unwrap();
        let before = db.frontier().unwrap();
        runtime.block_on(db.compact(&cx.commit())).unwrap();
        assert_eq!(db.frontier().unwrap(), before);
        drop(db);
        let cold = runtime
            .block_on(Database::open(
                &cx.commit(),
                &self.book.join("store"),
                db_keys(seed),
            ))
            .unwrap();
        assert!(matches!(
            cold.delta_since(CommitSeq(0)),
            Err(ReadError::DeltaCursorRetired { .. })
        ));
        assert_eq!(cold.frontier().unwrap(), before);
    }

    fn forge_january_end(&self, seed: u8) -> CommitSeq {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open(
                &cx.commit(),
                &self.book.join("store"),
                db_keys(seed),
            ))
            .unwrap();
        let period = fa_model::period_vid("fx-stock-cold", "FY2026-P01");
        let before = db.vertex(period).unwrap().unwrap();
        assert_eq!(
            fa_journal::rows::prop(&before, property::PERIOD_END),
            Some(&CanonicalScalar::Int(i64::from(
                fa_time::DateDay::from_ymd(2026, 2, 1).unwrap().0
            )))
        );
        let mut damage = WriteBatch::new(relation::IN_BOOK);
        damage.set_vertex_property(
            period,
            property::PERIOD_END,
            Some(CanonicalScalar::Int(i64::from(
                fa_time::DateDay::from_ymd(2026, 3, 1).unwrap().0,
            ))),
        );
        runtime.block_on(db.write(&cx.commit(), damage)).unwrap()
    }
}

#[test]
fn functional_stock_carries_prior_periods_without_changing_activity_or_native_currency_rows() {
    let f = Fixture::new();
    f.post("january", "2026-01-05", "100.00", 11);
    let february = f.post("february", "2026-02-05", "50.00", 12);
    let pin = integer(data(&february), "recorded_at").to_string();
    let stock = ok(&f.book, &["tb", "--functional", "--period", "FY2026-P02"]);
    assert_eq!(text(&stock, "event"), "functional_stock_balance");
    assert_eq!(text(data(&stock), "scope"), "stock");
    assert_eq!(text(data(&stock), "effective_through"), "2026-02-28");
    assert_eq!(text(data(&stock), "base_unit"), "USD");
    assert_eq!(total_debits(&stock), "170.00 USD");
    assert_eq!(integer(data(&stock), "entries"), 2);
    assert_eq!(data(&stock).get("balanced"), Some(&Json::Bool(true)));
    assert!(rows(data(&stock), "pending_rows").is_empty());
    let activity = ok(
        &f.book,
        &["tb", "--functional", "--activity", "--period", "FY2026-P02"],
    );
    assert_eq!(text(&activity, "event"), "functional_trial_balance");
    assert_eq!(text(data(&activity), "scope"), "period_activity");
    assert_eq!(total_debits(&activity), "60.00 USD");
    assert_eq!(integer(data(&activity), "entries"), 1);
    for (cutoff, expected) in [
        ("2026-01-04", "0.00 USD"),
        ("2026-01-05", "110.00 USD"),
        ("2026-02-04", "110.00 USD"),
        ("2026-02-05", "170.00 USD"),
    ] {
        let report = ok(&f.book, &["tb", "--functional", "--as-of", cutoff]);
        assert_eq!(text(data(&report), "effective_through"), cutoff);
        assert_eq!(total_debits(&report), expected);
    }

    f.post("late-january", "2026-01-20", "20.00", 13);
    let current = ok(&f.book, &["tb", "--functional", "--period", "FY2026-P02"]);
    assert_eq!(total_debits(&current), "196.00 USD");
    let january = ok(&f.book, &["tb", "--functional", "--as-of", "2026-01-31"]);
    assert_eq!(total_debits(&january), "136.00 USD");
    let historical = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P02",
            "--as-known-at",
            &pin,
        ],
    );
    assert_eq!(data(&historical), data(&stock));
    let native = ok(&f.book, &["tb", "--period", "FY2026-P02"]);
    let euro = rows(data(&native), "unit_totals")
        .iter()
        .find(|row| text(row, "unit") == "EUR")
        .unwrap();
    assert_eq!(text(euro, "debits"), "170.00 EUR");
    assert_eq!(text(euro, "credits"), "170.00 EUR");
    let receivable = rows(data(&current), "rows")
        .iter()
        .find(|row| text(row, "account") == "1200")
        .unwrap();
    assert_eq!(text(receivable, "net"), "196.00 USD");

    f.rate("later-quote", "2026-01-05", 90);
    let before_reads = head(&f.book);
    let unchanged = ok(&f.book, &["tb", "--functional", "--as-of", "2026-02-28"]);
    for field in [
        "rows",
        "pending_rows",
        "totals",
        "pending_totals",
        "entries",
    ] {
        assert_eq!(data(&unchanged).get(field), data(&current).get(field));
    }
    assert_eq!(head(&f.book), before_reads);
}

#[test]
fn known_at_bounded_reader_can_read_its_stock_prefix_after_later_period_postings() {
    let f = Fixture::new();
    let first = f.post("pinned-january", "2026-01-05", "100.00", 11);
    let pin = integer(data(&first), "recorded_at").to_string();
    let token = f.dir.join("stock-reader.token").display().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "stock-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--known-at-most",
            &pin,
            "--out",
            &token,
        ],
    );
    f.post("later-february", "2026-02-05", "50.00", 12);
    let before = head(&f.book);
    for selector in [["--period", "FY2026-P02"], ["--as-of", "2026-02-28"]] {
        let historical = ok(
            &f.book,
            &[
                "--token",
                &token,
                "tb",
                "--functional",
                selector[0],
                selector[1],
                "--as-known-at",
                &pin,
            ],
        );
        assert_eq!(total_debits(&historical), "110.00 USD");
        assert_eq!(integer(data(&historical), "known_at").to_string(), pin);
        let (status, denied) = run(
            &f.book,
            &[
                "--token",
                &token,
                "tb",
                "--functional",
                selector[0],
                selector[1],
            ],
        );
        assert_eq!(status, 7, "{}", denied.render());
        assert!(text(data(&denied), "message").contains("known_at"));
    }
    assert_eq!(
        head(&f.book),
        before + access_events_since(&f.book, before),
        "only the token session's AccessEvents were written"
    );
}

#[test]
fn historical_period_stock_hydrates_cold_compacted_history_before_resolving_the_period() {
    const SEED: u8 = 0xe7;
    let f = Fixture::create(Some(SEED));
    let first = f.post("cold-january", "2026-01-05", "100.00", 11);
    let pin = integer(data(&first), "recorded_at").to_string();
    let expected = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P02",
            "--as-known-at",
            &pin,
        ],
    );
    let token = f.dir.join("cold-stock-reader.token").display().to_string();
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "cold-stock-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--known-at-most",
            &pin,
            "--out",
            &token,
        ],
    );
    f.post("cold-later-february", "2026-02-05", "50.00", 12);
    let before = head(&f.book);
    f.compact(SEED);
    let historical = ok(
        &f.book,
        &[
            "--token",
            &token,
            "tb",
            "--functional",
            "--period",
            "FY2026-P02",
            "--as-known-at",
            &pin,
        ],
    );
    assert_eq!(data(&historical), data(&expected));
    assert_eq!(total_debits(&historical), "110.00 USD");
    assert_eq!(integer(data(&historical), "entries"), 1);
    assert_eq!(
        head(&f.book),
        before + access_events_since(&f.book, before),
        "history hydration publishes nothing; the only writes are the token's AccessEvents"
    );
}

#[test]
fn forged_period_end_cannot_extend_current_stock_but_does_not_rewrite_an_earlier_prefix() {
    const SEED: u8 = 0xe8;
    let f = Fixture::create(Some(SEED));
    f.post("period-end-january", "2026-01-05", "100.00", 11);
    f.post("period-end-february", "2026-02-05", "50.00", 12);
    let expected = ok(&f.book, &["tb", "--functional", "--period", "FY2026-P01"]);
    let pin = integer(data(&expected), "known_at").to_string();
    assert_eq!(total_debits(&expected), "110.00 USD");
    let damaged_at = f.forge_january_end(SEED);
    let (status, refused) = run(&f.book, &["tb", "--functional", "--period", "FY2026-P01"]);
    assert_eq!(status, 8, "{}", refused.render());
    assert_eq!(text(&refused, "event"), "error");
    assert_eq!(text(data(&refused), "class"), "verification");

    let historical = ok(
        &f.book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P01",
            "--as-known-at",
            &pin,
        ],
    );
    assert_eq!(data(&historical), data(&expected));
    let explicit = ok(&f.book, &["tb", "--functional", "--as-of", "2026-01-31"]);
    assert_eq!(text(data(&explicit), "effective_through"), "2026-01-31");
    assert_eq!(total_debits(&explicit), "110.00 USD");
    assert_eq!(integer(data(&explicit), "entries"), 1);
    assert_eq!(data(&explicit).get("rows"), data(&expected).get("rows"));
    assert_eq!(head(&f.book), i128::from(damaged_at.0));
}

#[test]
fn ambiguous_stock_and_activity_selections_refuse_before_opening_a_book() {
    let absent = std::env::temp_dir().join(format!("fa-fx-stock-absent-{}", std::process::id()));
    assert!(!absent.exists());
    // Repeated --period stock selections are valid since 8e03326a, so they
    // reach the book; only a period or activity mixed with --as-of is ambiguous.
    for selection in [
        vec![
            "tb",
            "--functional",
            "--period",
            "FY2026-P01",
            "--as-of",
            "2026-02-28",
        ],
        vec!["tb", "--functional", "--activity", "--as-of", "2026-02-28"],
    ] {
        let (status, refused) = run(&absent, &selection);
        assert_eq!(status, 2, "{selection:?}: {}", refused.render());
        assert_eq!(text(data(&refused), "class"), "usage");
        assert_eq!(refused.get("book"), Some(&Json::Null));
    }
    assert!(!absent.exists());
}

#[test]
fn functional_statement_cli_reopens_cold_history_certifies_replays_and_tracks_backdates() {
    let seed = 0xe8;
    let fixture = Fixture::create(Some(seed));
    fixture.post("statement-january", "2026-01-05", "100.00", 11);
    fixture.post("statement-february", "2026-02-05", "200.00", 12);
    fixture.compact(seed);
    let before = head(&fixture.book);
    let native = ok(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    assert_eq!(
        statement_amounts(data(&native), "assets", "EUR"),
        &[
            Json::Str("300.00 EUR".into()),
            Json::Str("100.00 EUR".into())
        ]
    );
    let balance = ok(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    assert_eq!(
        text(data(&balance), "scope"),
        "single-book-functional-currency"
    );
    assert_eq!(
        text(data(&balance), "valuation_basis"),
        "retained-base-amounts"
    );
    assert_eq!(text(data(&balance), "base_unit"), "USD");
    assert_eq!(data(&balance).get("functional"), Some(&Json::Bool(true)));
    assert_eq!(
        statement_amounts(data(&balance), "assets", "USD"),
        &[
            Json::Str("350.00 USD".into()),
            Json::Str("110.00 USD".into())
        ]
    );
    assert_eq!(
        statement_amounts(data(&balance), "balance_check", "USD"),
        &[Json::Str("0.00 USD".into()), Json::Str("0.00 USD".into())]
    );
    assert!(
        rows(data(&balance), "lines")
            .iter()
            .all(|line| text(line, "unit") == "USD")
    );
    assert_eq!(
        head(&fixture.book),
        before,
        "functional read must not publish a valuation"
    );

    let certificate_path = fixture.dir.join("functional-statement.cert");
    let original = ok_many(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--certificate-out",
            certificate_path.to_str().unwrap(),
            "--render",
            "md",
        ],
    );
    assert_eq!(original.len(), 3);
    assert_eq!(text(&original[0], "event"), "statement");
    assert_eq!(
        statement_amounts(data(&original[0]), "net_income", "USD"),
        &[
            Json::Str("240.00 USD".into()),
            Json::Str("110.00 USD".into())
        ]
    );
    assert_eq!(text(&original[1], "event"), "report_certificate");
    assert_eq!(text(&original[2], "event"), "rendered");
    assert!(
        text(data(&original[2]), "markdown").contains("Valuation basis: functional currency USD")
    );
    let certificate =
        fa::ReportCertificate::decode(&std::fs::read(&certificate_path).unwrap()).unwrap();
    assert!(matches!(
        certificate.selection,
        fa::ReportSelection::FunctionalStatement(_)
    ));
    let reference = format!("C:{}", text(data(&original[1]), "oid"));
    let replay = ok_many(&fixture.book, &["replay", &reference]);
    assert_eq!(
        replay[0], original[0],
        "retained replay keeps the explicit functional basis"
    );
    assert_eq!(
        text(
            data(&ok(&fixture.book, &["certificate", "status", &reference])),
            "status"
        ),
        "Current"
    );

    fixture.post("statement-backdate", "2026-01-20", "10.00", 13);
    let status = ok(&fixture.book, &["certificate", "status", &reference]);
    assert_eq!(text(data(&status), "status"), "SupersededBy");
    assert!(!rows(data(&status), "later_entries").is_empty());
    assert_eq!(
        ok_many(&fixture.book, &["replay", &reference])[0],
        original[0]
    );
    let historical = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
            "--as-known-at",
            &certificate.known_at.0.to_string(),
        ],
    );
    assert_eq!(data(&historical), data(&original[0]));
    let current = ok(
        &fixture.book,
        &[
            "statement",
            "income-statement",
            "--functional",
            "--for",
            "FY2026-P02",
            "--compare",
            "FY2026-P01",
        ],
    );
    assert_eq!(
        statement_amounts(data(&current), "net_income", "USD"),
        &[
            Json::Str("240.00 USD".into()),
            Json::Str("123.00 USD".into())
        ]
    );
}

#[test]
fn functional_statement_cli_refuses_unsupported_workflows_and_unvalued_foreign_rows() {
    let fixture = Fixture::new();
    // A functional statement diff is a supported workflow (ef8b3dee8): it is
    // judged on the journal, so a frontier before the period existed is a
    // law refusal naming the period and the sequence, not a usage error.
    let (code, refused) = run(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--functional",
            "--for",
            "FY2026-P01",
            "--definition",
            "balance-sheet",
            "--before",
            "1",
        ],
    );
    assert_eq!(code, 7, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-021");
    assert!(
        text(data(&refused), "message")
            .contains("this book has no period `FY2026-P01` as known at 1"),
        "{}",
        refused.render()
    );
    for args in [
        vec![
            "statement",
            "lint",
            "--functional",
            "--definition",
            "balance-sheet",
        ],
        vec![
            "statement",
            "equity-roll-forward",
            "--functional",
            "--from",
            "2026-01-01",
            "--to",
            "2026-01-31",
        ],
    ] {
        assert_eq!(run(&fixture.book, &args).0, 2, "{args:?}");
    }
    // Issued functional views are supported, but an unissued and unlocked
    // period still has no original reporting coordinate.
    let before = head(&fixture.book);
    let (status, refused) = run(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--functional",
            "--for",
            "FY2026-P01",
            "--as-originally-reported",
        ],
    );
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-161");
    assert_eq!(head(&fixture.book), before);
    // Functional two-frontier diffs are supported. Sequence 1 predates this
    // period, so that query names a missing period, not an unsupported verb.
    let before = head(&fixture.book);
    let (status, refused) = run(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--functional",
            "--for",
            "FY2026-P01",
            "--definition",
            "balance-sheet",
            "--before",
            "1",
        ],
    );
    assert_eq!(status, 7, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-021");
    let frontier = before.to_string();
    let compared = ok(
        &fixture.book,
        &[
            "statement",
            "diff",
            "--functional",
            "--for",
            "FY2026-P01",
            "--definition",
            "balance-sheet",
            "--before",
            &frontier,
        ],
    );
    assert_eq!(text(&compared, "event"), "statement_diff");
    assert_eq!(data(&compared).get("functional"), Some(&Json::Bool(true)));
    assert_eq!(
        head(&fixture.book),
        before,
        "both report paths are read-only"
    );
    fixture.post_unvalued("unvalued-statement", "2026-02-05", "10.00");
    let before = head(&fixture.book);
    let (status, event) = run(
        &fixture.book,
        &[
            "statement",
            "balance-sheet",
            "--functional",
            "--for",
            "FY2026-P02",
        ],
    );
    assert_ne!(status, 0, "{}", event.render());
    assert_ne!(text(&event, "event"), "statement");
    assert_eq!(head(&fixture.book), before);
}

/// fa-r8zg.32: euro sales, a share lot, shares given to staff, hours, and a
/// euro sale that an older `fa` recorded without its rate. The commands the
/// refusals name lead to a trial balance, both statements and the closed year,
/// and a person without the book can check each of them.
#[test]
fn a_book_with_foreign_sales_and_a_share_lot_reports_and_closes() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let chart = fixture.file(
        "lots.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1300","name":"Shares held","type":"Asset","unit":"any"},{"code":"1310","name":"Shares received or given","type":"Asset","unit":"SHARE"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"any"},{"code":"6100","name":"Shares given to staff","type":"Expense","unit":"any"},{"code":"9010","name":"Hours worked","type":"Statistical","unit":"HOUR"}]}"#,
    );
    ok(book, &["chart", "import", &chart]);
    ok(book, &["period", "open", "FY2026-CLOSE"]);
    ok(
        book,
        &[
            "close",
            "map",
            "--route",
            "4000:3000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "map-2026",
        ],
    );
    fixture.post("january-sale", "2026-01-05", "100.00", 11);
    fixture.post("february-sale", "2026-02-05", "50.00", 12);
    for (key, date, legs) in [
        (
            "shares-bought",
            "2026-02-03",
            r#"{"side":"debit","account":"1300","amount":"10 SHARE"},{"side":"credit","account":"1310","amount":"10 SHARE"},{"side":"debit","account":"1300","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}"#,
        ),
        (
            "shares-to-staff",
            "2026-02-04",
            r#"{"side":"debit","account":"6100","amount":"2 SHARE"},{"side":"credit","account":"1310","amount":"2 SHARE"}"#,
        ),
        (
            "hours",
            "2026-02-06",
            r#"{"side":"debit","account":"9010","amount":"8 HOUR"}"#,
        ),
    ] {
        let intent = fixture.file(
            &format!("{key}.json"),
            &format!(r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{legs}]}}"#),
        );
        ok(
            book,
            &["post", "--intent", &intent, "--evidence", &fixture.evidence],
        );
    }
    let sale = fixture.post_unvalued("old-sale", "2026-02-10", "30.00");
    let paper = fixture.file("result.txt", "How the result of the year was computed.");
    let paper = ok(
        book,
        &[
            "document",
            "add",
            &paper,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ],
    );
    let paper = text(data(&paper), "oid");

    let balance = ["tb", "--functional", "--period", "FY2026-P02"];
    let position = [
        "statement",
        "balance-sheet",
        "--functional",
        "--for",
        "FY2026-P02",
    ];
    let income = [
        "statement",
        "income-statement",
        "--functional",
        "--for",
        "FY2026-P02",
    ];
    let close = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "close-2026",
        "--evidence",
        paper,
    ];
    let review = [&close[..], &["--review-only"]].concat();
    // January ends before the sale, so its report stands.
    let january = ["tb", "--functional", "--period", "FY2026-P01"];
    assert_eq!(total_debits(&ok(book, &january)), "110.00 USD");
    let before = head(book);
    for command in [&balance[..], &position[..], &income[..], &review[..]] {
        let (status, refused) = run(book, command);
        assert_eq!(status, 3, "{command:?}: {}", refused.render());
        let refused = data(&refused);
        assert_eq!(text(refused, "refusal_id"), "FA-REF-222", "{command:?}");
        assert!(text(refused, "message").contains(&sale), "{command:?}");
        for step in [
            "`fa fx rate add --from-json <rate.json>`".to_string(),
            format!("`fa replace {sale} --reason"),
        ] {
            assert!(text(refused, "fix").contains(&step), "{command:?}: {step}");
        }
    }
    assert_eq!(head(book), before, "a refusal records nothing");

    let rate = fixture.rate("old-sale-rate", "2026-02-10", 12);
    let corrected = fixture.file(
        "old-sale-corrected.json",
        &format!(
            r#"{{"legs":[{{"side":"debit","account":"1200","amount":"30.00 EUR"}},{{"side":"credit","account":"4000","amount":"30.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#
        ),
    );
    ok(
        book,
        &[
            "replace",
            &sale,
            "--reason",
            "DataEntryError",
            "--intent",
            &corrected,
            "--evidence",
            &fixture.evidence,
        ],
    );

    // 110.00 of January, then 60.00 and 36.00; the shares cost 1,000.00.
    let mut reports = Vec::new();
    for (name, command, expected) in [
        ("balance", &balance[..], ["-/HOUR/1", "-/SHARE/4"]),
        (
            "position",
            &position[..],
            ["current/HOUR/1", "current/SHARE/4"],
        ),
        ("income", &income[..], ["current/HOUR/1", "current/SHARE/4"]),
    ] {
        let file = fixture.dir.join(format!("{name}.cert"));
        let certified = [command, &["--certificate-out", file.to_str().unwrap()]].concat();
        let events = ok_many(book, &certified);
        assert_eq!(left_out(&events[0]), expected, "{name}");
        match name {
            "balance" => assert_eq!(total_debits(&events[0]), "1206.00 USD"),
            "position" => assert_eq!(
                statement_amounts(data(&events[0]), "assets", "USD"),
                [Json::Str("206.00 USD".into())]
            ),
            _ => assert_eq!(
                statement_amounts(data(&events[0]), "net_income", "USD"),
                [Json::Str("96.00 USD".into())]
            ),
        }
        reports.push((file, text(data(&events[1]), "oid").to_string()));
    }

    let reviewed = ok(book, &review);
    assert_eq!(text(&reviewed, "event"), "closing_reviewed");
    assert_eq!(left_out(&reviewed), ["-/SHARE/1"]);
    let residuals = rows(data(&reviewed), "residuals");
    assert_eq!(residuals.len(), 1, "{}", reviewed.render());
    assert_eq!(text(&residuals[0], "account"), "4000");
    assert_eq!(text(&residuals[0], "net"), "-180.00 EUR");
    assert_eq!(text(&residuals[0], "base_net"), "-206.00 USD");
    ok(book, &[&close[..], &["--yes"]].concat());
    let verified = ok(book, &["verify", "close", "FY2026"]);
    assert_eq!(left_out(&verified), ["-/SHARE/1"]);
    let file = fixture.dir.join("closed.cert");
    let closed = ok_many(
        book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-12-31",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    let net = |account: &str| -> Vec<String> {
        rows(data(&closed[0]), "rows")
            .iter()
            .filter(|row| text(row, "account") == account)
            .map(|row| text(row, "net").to_string())
            .collect()
    };
    assert_eq!(net("3000"), ["-206.00 USD"]);
    assert_eq!(net("4000"), ["0.00 USD"]);
    reports.push((file, text(data(&closed[1]), "oid").to_string()));
    fixture.verify_offline(&reports);
}

/// fa-grdf: a book kept in dollars buys 10 shares for 1,000.00 EUR in one
/// entry: the shares with their cost in dollars, the euros through a
/// conversion account at the day's rate. The lot carries that cost, the
/// reports leave the shares out of every money total, the year closes, and a
/// person without the book checks each report.
#[test]
fn shares_bought_in_euros_report_and_close_as_one_entry() {
    let fixture = Fixture::new();
    let book = &fixture.book;
    let chart = fixture.file(
        "shares.json",
        r#"{"accounts":[{"code":"1300","name":"Shares held","type":"Asset","unit":"any"},{"code":"1310","name":"Shares received","type":"Asset","unit":"SHARE"},{"code":"2991","name":"Currency conversion","type":"Liability","unit":"any-currency"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"any"}]}"#,
    );
    ok(book, &["chart", "import", &chart]);
    ok(book, &["period", "open", "FY2026-CLOSE"]);
    ok(
        book,
        &[
            "close",
            "map",
            "--route",
            "4000:3000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "map-2026",
        ],
    );
    // The euros come from a sale, at 1.10 on its day.
    fixture.post("january-sale", "2026-01-05", "1000.00", 11);

    // A price of shares is not an exchange rate.
    let price = fixture.file(
        "share-price.json",
        r#"{"base_unit":"USD","quote_unit":"SHARE","rate_num":"110","rate_den":"1","rounding":"HalfEven","as_of":"2026-02-03","retrieved_at_ns":1767571200000000000,"purpose":"spot_close","source":"a share price"}"#,
    );
    let before = head(book);
    let (status, refused) = run(book, &["fx", "rate", "add", "--from-json", &price]);
    assert_eq!(status, 2, "{}", refused.render());
    assert!(
        text(data(&refused), "message").contains("quote_unit SHARE is not a currency"),
        "{}",
        refused.render()
    );
    assert_eq!(head(book), before, "a refusal records nothing");

    let rate = fixture.rate("purchase", "2026-02-03", 11);
    let intent = fixture.file(
        "shares-bought.json",
        &format!(
            r#"{{"effective_date":"2026-02-03","idempotency_key":"shares-bought","legs":[{{"side":"debit","account":"1300","amount":"10 SHARE"}},{{"side":"credit","account":"1310","amount":"10 SHARE"}},{{"side":"debit","account":"1300","amount":"1100.00 USD"}},{{"side":"credit","account":"2991","amount":"1100.00 USD"}},{{"side":"debit","account":"2991","amount":"1000.00 EUR"}},{{"side":"credit","account":"1200","amount":"1000.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#
        ),
    );
    ok(
        book,
        &["post", "--intent", &intent, "--evidence", &fixture.evidence],
    );

    // The lot carries the cost in dollars.
    let lot = ok(
        book,
        &[
            "lots",
            "--account",
            "1300",
            "--relieve",
            "10 SHARE",
            "--law",
            "FIFO",
        ],
    );
    let plan = data(&lot).get("disposal_plan").expect("disposal_plan");
    assert_eq!(text(plan, "total_cost"), "1100.00 USD", "{}", lot.render());

    let paper = fixture.file("result.txt", "How the result of the year was computed.");
    let paper = ok(
        book,
        &[
            "document",
            "add",
            &paper,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ],
    );
    let paper = text(data(&paper), "oid");
    let net = |event: &Json, account: &str| -> Vec<String> {
        rows(data(event), "rows")
            .iter()
            .filter(|row| text(row, "account") == account)
            .map(|row| text(row, "net").to_string())
            .collect()
    };
    let balance = ["tb", "--functional", "--period", "FY2026-P02"];
    let position = [
        "statement",
        "balance-sheet",
        "--functional",
        "--for",
        "FY2026-P02",
    ];
    let mut reports = Vec::new();
    for (name, command) in [("balance", &balance[..]), ("position", &position[..])] {
        let file = fixture.dir.join(format!("{name}.cert"));
        let certified = [command, &["--certificate-out", file.to_str().unwrap()]].concat();
        let events = ok_many(book, &certified);
        if name == "balance" {
            assert_eq!(left_out(&events[0]), ["-/SHARE/2"]);
            assert_eq!(net(&events[0], "1300"), ["1100.00 USD"]);
            assert_eq!(net(&events[0], "2991"), ["0.00 USD"]);
            assert_eq!(net(&events[0], "4000"), ["-1100.00 USD"]);
        } else {
            assert_eq!(left_out(&events[0]), ["current/SHARE/2"]);
            assert_eq!(
                statement_amounts(data(&events[0]), "assets", "USD"),
                [Json::Str("1100.00 USD".into())]
            );
        }
        reports.push((file, text(data(&events[1]), "oid").to_string()));
    }

    let close = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "close-2026",
        "--evidence",
        paper,
    ];
    let reviewed = ok(book, &[&close[..], &["--review-only"]].concat());
    let residuals = rows(data(&reviewed), "residuals");
    assert_eq!(residuals.len(), 1, "{}", reviewed.render());
    assert_eq!(text(&residuals[0], "account"), "4000");
    assert_eq!(text(&residuals[0], "net"), "-1000.00 EUR");
    assert_eq!(text(&residuals[0], "base_net"), "-1100.00 USD");
    ok(book, &[&close[..], &["--yes"]].concat());
    ok(book, &["verify", "close", "FY2026"]);
    let file = fixture.dir.join("closed.cert");
    let closed = ok_many(
        book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-12-31",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    assert_eq!(net(&closed[0], "3000"), ["-1100.00 USD"]);
    assert_eq!(net(&closed[0], "1300"), ["1100.00 USD"]);
    reports.push((file, text(data(&closed[1]), "oid").to_string()));
    fixture.verify_offline(&reports);
}

/// fa-683g: a euro sale of a closed and locked year was recorded too low. A
/// case adds the rest at the rate of the sale's own day, and a second case
/// closes the year again. January and the year's end follow in dollars, and a
/// person without the book checks both reports.
#[test]
fn a_foreign_sale_in_a_locked_year_is_restated_in_a_case_and_reported() {
    let f = Fixture::new();
    let book = &f.book;
    let chart = f.file(
        "equity.json",
        r#"{"accounts":[{"code":"3000","name":"Retained earnings","type":"Equity","unit":"any-currency"}]}"#,
    );
    ok(book, &["chart", "import", &chart]);
    ok(book, &["period", "open", "FY2026-CLOSE"]);
    ok(
        book,
        &[
            "close",
            "map",
            "--route",
            "4000:3000",
            "--effective-from",
            "2026-01-01",
            "--key",
            "map-2026",
        ],
    );
    let sale = f.post("january-sale", "2026-01-05", "100.00", 11);
    let sale = text(data(&sale), "vid");
    let paper = f.file("result.txt", "How the result of the year was computed.");
    let kind = ["--kind", "Workpaper", "--grade", "HumanUpload"];
    let paper = ok(book, &[&["document", "add", &paper][..], &kind].concat());
    let close = [
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--evidence",
        text(data(&paper), "oid"),
        "--key",
    ];
    ok(book, &[&close[..], &["close-2026", "--yes"]].concat());
    for period in ["FY2026-P01", "FY2026-P02", "FY2026-CLOSE"] {
        f.lock(period);
    }

    let fork = |scenario: &str| ok(book, &["scenario", "fork", scenario, "--as", "analyst"]);
    let add_the_rest = |scenario: &str, rate: Option<&str>| {
        let fx = rate.map_or_else(String::new, |rate| {
            format!(r#","fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#)
        });
        let intent = f.file(
            "the-rest.json",
            &format!(
                r#"{{"class":"Restatement","restates":"{sale}","reason":"WrongAmount","idempotency_key":"the-rest","legs":[{{"side":"debit","account":"1200","amount":"20.00 EUR"}},{{"side":"credit","account":"4000","amount":"20.00 EUR"}}]{fx}}}"#
            ),
        );
        let analyst = ["--as", "analyst", "--grant", "restate"];
        run(
            book,
            &[
                &["scenario", "run", scenario, "--intent", &intent][..],
                &analyst,
            ]
            .concat(),
        )
    };
    fork("too-early");
    let found = f.rate("day-of-discovery", "2026-02-10", 12);
    let rate = f.rate("day-of-sale", "2026-01-05", 11);
    fork("restated");
    for (scenario, rate, refusal, word) in [
        // The way out: the rate first, then the scenario.
        (
            "restated",
            None,
            "FA-REF-222",
            "after that fork the case's scenario with `fa scenario fork <name>`",
        ),
        ("restated", Some(&found), "FA-REF-100", "FxRateDocument"),
        (
            "too-early",
            Some(&rate),
            "FA-REF-081",
            "reaches only a scenario forked after it",
        ),
    ] {
        let (status, refused) = add_the_rest(scenario, rate.map(String::as_str));
        assert!(matches!(status, 2 | 3), "{}", refused.render());
        let refused = data(&refused);
        assert_eq!(text(refused, "refusal_id"), refusal);
        assert!(text(refused, "fix").contains(word), "{refused:?}");
    }
    let (status, planned) = add_the_rest("restated", Some(&rate));
    assert_eq!(status, 0, "{}", planned.render());
    f.restate("1", "restated", "FY2026-P01");

    let review = f.dir.join("close-again.review").display().to_string();
    let analyst = ["--as", "analyst"];
    let again = ["close-again", "--case-review", "--review-out", &review];
    let reviewed = ok(book, &[&close[..], &again, &analyst].concat());
    let residuals = rows(data(&reviewed), "residuals");
    assert_eq!(residuals.len(), 1, "{}", reviewed.render());
    assert_eq!(text(&residuals[0], "net"), "-20.00 EUR");
    assert_eq!(text(&residuals[0], "base_net"), "-22.00 USD");
    fork("closed-again");
    let digest = text(data(&reviewed), "review_digest");
    let append = ["close", "year-end", "--review", &review, "--digest", digest];
    let into = ["--scenario", "closed-again"];
    ok(book, &[&append[..], &into, &analyst].concat());
    f.restate("2", "closed-again", "FY2026-CLOSE");
    ok(book, &["verify", "close", "FY2026"]);

    let mut reports = Vec::new();
    for (name, range, expected) in [
        (
            "january",
            ["--period", "FY2026-P01"],
            [
                ("1200", "132.00 USD"),
                ("3000", "0.00 USD"),
                ("4000", "-132.00 USD"),
            ],
        ),
        (
            "year",
            ["--as-of", "2026-12-31"],
            [
                ("1200", "132.00 USD"),
                ("3000", "-132.00 USD"),
                ("4000", "0.00 USD"),
            ],
        ),
    ] {
        let file = f.dir.join(format!("{name}.cert"));
        let out = ["--certificate-out", file.to_str().unwrap()];
        let events = ok_many(book, &[&["tb", "--functional"][..], &range, &out].concat());
        for (account, amount) in expected {
            let row = rows(data(&events[0]), "rows")
                .iter()
                .find(|row| text(row, "account") == account);
            let net = row.map_or("0.00 USD", |row| text(row, "net"));
            assert_eq!(net, amount, "{name} {account}");
        }
        reports.push((file, text(data(&events[1]), "oid").to_string()));
    }
    f.verify_offline(&reports);
}

/// Old books that hold 500.00 EUR and 40.00 USD, and the run that imports them
/// as an opening balance.
struct OldBooks {
    fixture: Fixture,
    source: String,
    run: String,
    shares: bool,
}

impl OldBooks {
    fn new() -> Self {
        Self::open(false)
    }

    /// The same books, whose clients also handed over 10 shares (fa-grdf).
    fn with_shares() -> Self {
        Self::open(true)
    }

    fn open(shares: bool) -> Self {
        let fixture = Fixture::new();
        let book = &fixture.book;
        let chart = fixture.file(
            "opening-chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"any-currency"},{"code":"1300","name":"Shares held","type":"Asset","unit":"any"},{"code":"3100","name":"Share capital","type":"Equity","unit":"any"}]}"#,
        );
        ok(book, &["chart", "import", &chart]);
        for step in ["open", "soft-close"] {
            ok(book, &["period", step, "FY2026-OPEN"]);
        }
        fixture.lock("FY2026-OPEN");
        let paper = |name: &str, content: &str| {
            let path = fixture.file(name, content);
            let added = ok(
                book,
                &[
                    "document",
                    "add",
                    &path,
                    "--kind",
                    "Spreadsheet",
                    "--grade",
                    "HumanUpload",
                ],
            );
            text(data(&added), "oid").to_string()
        };
        // The run's lines in account order, as the balance document gives them:
        // the shares held after 1200 and the share capital after 3000.
        // (`migrate open` stores declared lines in the book's order whatever
        // order they come in, fa-4kch.)
        let (handed_over, held, shares_held, share_capital) = if shares {
            (
                "clients,2025-12-31,Shares held,10,,SHARE,Shares handed over,2025-12-31T12:00:00Z,old-books\n\
                 clients,2025-12-31,Share capital,,10,SHARE,Shares handed over,2025-12-31T12:00:00Z,old-books\n",
                "1300,SHARE,10,\n3100,SHARE,,10\n",
                r#",{"account":"1300","unit":"SHARE","debit":"10"}"#,
                r#",{"account":"3100","unit":"SHARE","credit":"10"}"#,
            )
        } else {
            ("", "", "", "")
        };
        let source = paper(
            "old-ledger.csv",
            &format!(
                "Transaction ID,Date,Account,Debit,Credit,Currency,Memo/Description,Created At,Created By\n\
                 clients,2025-12-31,Clients abroad,500.00,,EUR,Open invoices,2025-12-31T12:00:00Z,old-books\n\
                 clients,2025-12-31,Capital,,500.00,EUR,Open invoices,2025-12-31T12:00:00Z,old-books\n\
                 {handed_over}\
                 cash,2025-12-31,Bank,40.00,,USD,Cash,2025-12-31T12:00:00Z,old-books\n\
                 cash,2025-12-31,Capital,,40.00,USD,Cash,2025-12-31T12:00:00Z,old-books\n"
            ),
        );
        let balance = paper(
            "old-balance.csv",
            &format!(
                "account,unit,debit,credit\n1000,USD,40.00,\n1200,EUR,500.00,\n3000,USD,,40.00\n3000,EUR,,500.00\n{held}"
            ),
        );
        let run = fixture.file(
            "run.json",
            &format!(
                r#"{{"run_key":"go-live","source_system":"quickbooks-csv","mode":"OpeningOnly","trial_balance":"{balance}","opening_date":"2026-01-01","lines":[{{"account":"1000","unit":"USD","debit":"40.00"}},{{"account":"1200","unit":"EUR","debit":"500.00"}}{shares_held},{{"account":"3000","unit":"USD","credit":"40.00"}},{{"account":"3000","unit":"EUR","credit":"500.00"}}{share_capital}]}}"#
            ),
        );
        let opened = ok(book, &["migrate", "open", "--intent", &run]);
        let run = text(data(&opened), "run_vid").to_string();
        Self {
            fixture,
            source,
            run,
            shares,
        }
    }

    /// Prepare the import; `rates` are the documents its `fx` names.
    fn prepare(&self, rates: &[&str]) -> (i32, Json) {
        let fx = if rates.is_empty() {
            String::new()
        } else {
            let rates: Vec<_> = rates.iter().map(|oid| format!(r#""D:{oid}""#)).collect();
            format!(
                r#","fx":{{"law":"SpotClose","rates":[{}]}}"#,
                rates.join(",")
            )
        };
        let shares = if self.shares {
            r#","Shares held":"1300","Share capital":"3100""#
        } else {
            ""
        };
        let intent = self.fixture.file(
            "import.json",
            &format!(
                r#"{{"run":"MR:{}","source":"D:{}","format":"quickbooks-csv","account_map":{{"Clients abroad":"1200","Capital":"3000","Bank":"1000"{shares}}}{fx}}}"#,
                self.run, self.source
            ),
        );
        run(
            &self.fixture.book,
            &[
                "migrate", "import", "--action", "prepare", "--intent", &intent,
            ],
        )
    }

    /// Stage every chunk of the prepared package and finish the run.
    fn finish(&self, prepared: &Json) {
        let f = &self.fixture;
        let package = format!("D:{}", text(data(prepared), "package_oid"));
        let both = |digest: &str| ["controller", "partner"].map(|who| f.approve(digest, who));
        for chunk in rows(data(prepared), "chunks") {
            let [first, second] = both(text(chunk, "proposal_digest"));
            ok(
                &f.book,
                &[
                    "migrate",
                    "import",
                    "--action",
                    "stage",
                    "--package",
                    &package,
                    "--chunk",
                    &integer(chunk, "index").to_string(),
                    "--approval",
                    &first,
                    "--approval",
                    &second,
                ],
            );
        }
        let plan = f.dir.join("finalize.plan").display().to_string();
        let planned = ok(
            &f.book,
            &["migrate", "finalize", &self.run, "--plan-out", &plan],
        );
        let [first, second] = both(text(data(&planned), "proposal_digest"));
        ok(
            &f.book,
            &[
                "migrate",
                "finalize",
                &self.run,
                "--plan",
                &plan,
                "--approval",
                &first,
                "--approval",
                &second,
            ],
        );
    }
}

/// Each leg of a prepared import, as `chunk/account amount = value`.
fn prepared_legs(prepared: &Json) -> Vec<String> {
    rows(data(prepared), "chunks")
        .iter()
        .flat_map(|chunk| {
            let index = integer(chunk, "index");
            rows(chunk, "legs").iter().map(move |leg| {
                format!(
                    "{index}/{} {} = {}",
                    text(leg, "account"),
                    text(leg, "amount"),
                    leg.get("base_amount").and_then(Json::as_str).unwrap_or("-")
                )
            })
        })
        .collect()
}

/// The entries in foreign money without a value, as both commands report them.
fn unvalued(book: &Path) -> (i128, Option<String>) {
    let [checked, triage] = [&["verify", "fx-conversion"][..], &["triage"]].map(|command| {
        let event = ok(book, command);
        (
            integer(data(&event), "unvalued_foreign_entries"),
            data(&event)
                .get("first_unvalued_entry")
                .and_then(Json::as_str)
                .map(str::to_string),
        )
    });
    assert_eq!(checked, triage);
    checked
}

/// fa-r8zg.32: old books often hold no rate. They can still be imported; the
/// person hears it while the run can still be given one, and the finished
/// import is listed, not discovered at the close.
#[test]
fn imported_history_without_rates_still_imports_and_is_listed() {
    let old = OldBooks::new();
    let book = &old.fixture.book;
    let warning = |event: &Json| -> String {
        let warnings = rows(event, "warnings");
        assert_eq!(warnings.len(), 1, "{}", event.render());
        warnings[0].as_str().unwrap().to_string()
    };
    let hint = r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}"#;

    // One chunk written by hand hears the same as a whole package.
    let chunk = old.fixture.file(
        "chunk.json",
        &format!(
            r#"{{"effective_date":"2026-01-01","effective_period":"FY2026-OPEN","idempotency_key":"by-hand","legs":[{{"side":"debit","account":"1200","amount":"500.00 EUR"}},{{"side":"credit","account":"3000","amount":"500.00 EUR"}}],"evidence":["{}"]}}"#,
            old.source
        ),
    );
    let plan = old.fixture.dir.join("chunk.plan").display().to_string();
    let planned = ok(
        book,
        &[
            "migrate",
            "stage",
            &old.run,
            "--intent",
            &chunk,
            "--plan-out",
            &plan,
        ],
    );
    let heard = warning(&planned);
    assert!(
        heard.starts_with(
            "chunk `by-hand` of 2026-01-01 holds EUR without its value in USD, the book's currency: "
        ),
        "{heard}"
    );
    assert!(heard.contains(hint), "{heard}");

    // The rate values the money of an entry, so one that moves shares too
    // hears the same, stays one chunk, and takes the rate (fa-grdf).
    let mixed = |key: &str, fx: &str| {
        old.fixture.file(
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-01-01","effective_period":"FY2026-OPEN","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1200","amount":"500.00 EUR"}},{{"side":"credit","account":"3000","amount":"500.00 EUR"}},{{"side":"debit","account":"1300","amount":"10 SHARE"}},{{"side":"credit","account":"3100","amount":"10 SHARE"}}],"evidence":["{}"]{fx}}}"#,
                old.source
            ),
        )
    };
    let stage = |chunk: &str| {
        ok(
            book,
            &["migrate", "stage", &old.run, "--intent", chunk, "--dry-run"],
        )
    };
    let heard = warning(&stage(&mixed("with-shares", "")));
    assert!(
        !heard.contains("split")
            && heard.contains("`fa fx rate add --from-json <rate.json>`")
            && heard.contains(hint),
        "{heard}"
    );
    let rate = old.fixture.rate("opening", "2026-01-01", 11);
    let fx = format!(r#","fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#);
    let valued = stage(&mixed("with-shares-valued", &fx));
    assert!(rows(&valued, "warnings").is_empty(), "{}", valued.render());

    let (status, prepared) = old.prepare(&[]);
    assert_eq!(status, 0, "{}", prepared.render());
    let heard = warning(&prepared);
    assert!(
        heard.starts_with(
            "chunk 0 of 2026-01-01 holds EUR without its value in USD, the book's currency: "
        ),
        "{heard}"
    );
    assert!(
        heard.contains("`fa fx rate add --from-json <rate.json>`") && heard.contains(hint),
        "{heard}"
    );
    assert_eq!(
        prepared_legs(&prepared),
        [
            "0/1200 500.00 EUR = -",
            "0/3000 500.00 EUR = -",
            "1/1000 40.00 USD = -",
            "1/3000 40.00 USD = -",
        ]
    );
    assert_eq!(unvalued(book), (0, None), "an open run counts nowhere");

    old.finish(&prepared);
    let entry = text(&rows(data(&prepared), "chunks")[0], "entry_vid");
    assert_eq!(unvalued(book), (1, Some(entry.to_string())));
    let native = ok(book, &["tb", "--as-of", "2026-01-31"]);
    assert!(
        rows(data(&native), "rows")
            .iter()
            .any(|row| text(row, "code") == "1200" && text(row, "net") == "500.00 EUR"),
        "{}",
        native.render()
    );
    let (status, refused) = run(book, &["tb", "--functional", "--as-of", "2026-01-31"]);
    assert_eq!(status, 3, "{}", refused.render());
    let refused = data(&refused);
    assert_eq!(text(refused, "refusal_id"), "FA-REF-222");
    assert!(text(refused, "message").contains(entry));
    // Its own period is locked for good, so the correction takes a later day.
    let fix = text(refused, "fix");
    let replace = format!(
        "`fa replace {entry} --reason <name> --effective <YYYY-MM-DD> --intent <corrected.json>`"
    );
    assert!(
        fix.starts_with("an imported entry is corrected on a later day, in an open month: ")
            && fix.contains(&replace)
            && fix.contains(hint),
        "{fix}"
    );
    // The survey gives the same answer.
    let survey = ok(book, &["triage"]);
    let why = rows(&survey, "next_actions")
        .iter()
        .map(|step| text(step, "why"))
        .find(|why| why.contains("in foreign money"))
        .expect("a step about the unvalued entry");
    assert!(
        why.contains("an imported entry: `fa replace` records it again on a day of an open month"),
        "{why}"
    );
}

/// fa-ir9f: an opening balance imported in euros without a rate is recorded
/// again with one, as the refused report says. From then on the reports are in
/// dollars, and the opening period alone names the entry that completes it.
#[test]
fn an_unvalued_opening_balance_gets_its_rate_and_the_year_reports_in_dollars() {
    let old = OldBooks::new();
    let book = &old.fixture.book;
    let (status, prepared) = old.prepare(&[]);
    assert_eq!(status, 0, "{}", prepared.render());
    old.finish(&prepared);
    let entry = text(&rows(data(&prepared), "chunks")[0], "entry_vid");
    assert_eq!(unvalued(book), (1, Some(entry.to_string())));

    let day = "2026-01-02";
    let rate = old.fixture.rate("go-live", day, 11);
    let corrected = old.fixture.file(
        "corrected.json",
        &format!(
            r#"{{"effective_date":"{day}","legs":[{{"side":"debit","account":"1200","amount":"500.00 EUR"}},{{"side":"credit","account":"3000","amount":"500.00 EUR"}}],"evidence":["{}"],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#,
            old.source
        ),
    );
    let corrected = ok(
        book,
        &[
            "replace",
            entry,
            "--reason",
            "DataEntryError",
            "--effective",
            day,
            "--intent",
            &corrected,
        ],
    );
    let reversal = text(data(&corrected), "reversal");
    assert_eq!(unvalued(book), (0, None));
    for range in [["--as-of", "2026-01-31"], ["--period", "FY2026-P02"]] {
        let report = ok(book, &[&["tb", "--functional"][..], &range].concat());
        assert_eq!(
            total_debits(&report),
            "590.00 USD",
            "500.00 EUR at 1.10 and 40.00 USD: {range:?}"
        );
    }

    let (status, refused) = run(book, &["tb", "--functional", "--period", "FY2026-OPEN"]);
    assert_eq!(status, 3, "{}", refused.render());
    let refused = data(&refused);
    assert_eq!(text(refused, "refusal_id"), "FA-REF-222");
    assert!(
        text(refused, "message").contains(&format!("entry {reversal} is its exact opposite"))
            && text(refused, "fix").starts_with("choose a range that covers both"),
        "{}",
        refused.render()
    );

    // An outsider computes the same from the import, its reversal and the
    // entry that replaces it.
    let reports: Vec<_> = [
        &["tb", "--period", "FY2026-P01"][..],
        &["tb", "--functional", "--as-of", "2026-01-31"],
        &[
            "statement",
            "balance-sheet",
            "--functional",
            "--for",
            "FY2026-P01",
        ],
        &["open-items", "--account", "1200"],
    ]
    .iter()
    .enumerate()
    .map(|(n, command)| {
        let file = old.fixture.dir.join(format!("corrected-{n}.cert"));
        let certified = [command, &["--certificate-out", file.to_str().unwrap()][..]].concat();
        let events = ok_many(book, &certified);
        let certificate = data(events.last().unwrap());
        (file, text(certificate, "oid").to_string())
    })
    .collect();
    old.fixture.verify_offline(&reports);
}

/// fa-ir9f: a year closes on income in euros without a value only together
/// with its exact opposite. A reversal in the next year would keep that year
/// from closing too. So the refusal names December while it is only
/// soft-closed, and that day works; once December is locked it names no day.
/// A sale with its value is reversed in January.
#[test]
fn a_sale_without_a_value_is_not_sent_into_the_next_year() {
    let f = Fixture::new();
    let book = &f.book;
    for period in ["FY2026-P11", "FY2026-P12"] {
        ok(book, &["period", "open", period]);
    }
    let undone = f.post_unvalued("undone-sale", "2026-11-14", "20.00");
    let sale = f.post_unvalued("old-sale", "2026-11-15", "30.00");
    let valued = f.post("november-sale", "2026-11-16", "10.00", 11);
    let valued = text(data(&valued), "vid");
    for period in ["FY2026-P11", "FY2026-P12"] {
        ok(book, &["period", "soft-close", period]);
    }
    f.lock("FY2026-P11");
    ok(book, &["period", "create", "--fiscal-year", "2027"]);
    ok(book, &["period", "open", "FY2027-P01"]);

    let refused = |entry: &str, day: &[&str]| -> (String, Option<String>) {
        let undo = ["reverse", entry, "--reason", "DataEntryError"];
        let (status, event) = run(book, &[&undo[..], day].concat());
        assert_eq!(status, 7, "{}", event.render());
        let error = data(&event);
        let offered = error
            .get("refusal")
            .and_then(|refusal| refusal.get("fix"))
            .and_then(|fix| fix.get("or_field_change"))
            .filter(|change| **change != Json::Null)
            .map(|change| rows(change, "one_of")[0].as_str().unwrap().to_string());
        (text(error, "fix").to_string(), offered)
    };
    let (told, offered) = refused(&undone, &[]);
    assert!(
        told.contains("`FY2026-P12` is closed, not locked, and still takes a correction"),
        "{told}"
    );
    let day = offered.expect("December still takes it");
    assert_eq!(day, "2026-12-01", "{told}");
    ok(
        book,
        &[
            "reverse",
            &undone,
            "--reason",
            "DataEntryError",
            "--effective",
            &day,
        ],
    );

    // A sale that belongs in the next year is recorded there with the rate of
    // its day. Only its reversal has to stay in 2026, so the refusal says to
    // open February 2027 and does not move the sale into December.
    let rate = f.rate("next-year", "2027-02-15", 12);
    let moved = f.file(
        "next-year.json",
        &format!(
            r#"{{"effective_date":"2027-02-15","legs":[{{"side":"debit","account":"1200","amount":"30.00 EUR"}},{{"side":"credit","account":"4000","amount":"30.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#
        ),
    );
    let replace = ["replace", &sale, "--reason", "WrongPeriod"];
    let halves = ["--effective", &day, "--intent", &moved];
    let evidence = ["--evidence", &f.evidence];
    let (status, event) = run(book, &[&replace[..], &halves, &evidence].concat());
    assert_eq!(status, 7, "{}", event.render());
    let told = text(data(&event), "fix");
    assert!(
        told.contains("fa period open FY2027-P02") && !told.contains("the first open day"),
        "{told}"
    );

    f.lock("FY2026-P12");
    // February 2027 is not open yet and 2028 not created. Neither helps, so
    // nobody is told to open or create it.
    for day in [None, Some("2027-02-15"), Some("2028-01-15")] {
        let day: Vec<&str> = day.map_or(vec![], |day| vec!["--effective", day]);
        let (told, offered) = refused(&sale, &day);
        assert!(
            told.starts_with("no other day helps: ")
                && told.contains("FY2026 has no later month that is not locked")
                && told.contains(&format!("`fa entry show {sale}` shows its amounts")),
            "{day:?}: {told}"
        );
        assert_eq!(offered, None, "{day:?}: {told}");
    }
    let (told, offered) = refused(valued, &[]);
    assert_eq!(offered.as_deref(), Some("2027-01-01"), "{told}");
    for (day, next) in [
        ("2027-02-15", "fa period open FY2027-P02"),
        ("2028-01-15", "fa period create --fiscal-year 2028"),
    ] {
        let (told, _) = refused(valued, &["--effective", day]);
        assert!(told.contains(next), "{day}: {told}");
    }
    // The MCP server tells by the class that a correction was refused, also
    // where no period exists whose state could refuse it.
    let ahead = ["--reason", "DataEntryError", "--effective", "2028-01-15"];
    let (_, event) = run(book, &[&["reverse", valued][..], &ahead].concat());
    let place = data(&event)
        .get("refusal")
        .and_then(|refusal| refusal.get("where"))
        .expect("the refusal says where");
    assert_eq!(text(data(&event), "refusal_id"), "FA-REF-021");
    assert_eq!(text(place, "class"), "Reversal");
}

/// fa-r8zg.32: a hold in euros carries the value of the day it was entered, so
/// neither a share of it nor an amount says what a part is worth on a later
/// day. Both name the command that posts the part with the rate of its day.
#[test]
fn part_of_a_euro_hold_is_posted_by_following_the_refusal() {
    let f = Fixture::new();
    let book = &f.book;
    let amounts = |amount: &str, rate: &str| {
        format!(
            r#""legs":[{{"side":"debit","account":"1200","amount":"{amount} EUR"}},{{"side":"credit","account":"4000","amount":"{amount} EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}"#
        )
    };
    let entered = amounts("100.00", &f.rate("hold", "2026-01-05", 11));
    let hold = f.file(
        "hold.json",
        &format!(r#"{{"effective_date":"2026-01-05","idempotency_key":"hold",{entered}}}"#),
    );
    let held = ok(
        book,
        &["reserve", "--intent", &hold, "--evidence", &f.evidence],
    );
    let held = text(data(&held), "vid");

    let before = head(book);
    for how in [
        &["--amount", "60.00 EUR"][..],
        &["--proportion", "0.6", "--law", "BalancedLargestRemainder"],
    ] {
        let part = ["post-reserve", held, "--date", "2026-01-12"];
        let (status, refused) = run(book, &[&part[..], how].concat());
        assert!(matches!(status, 2 | 3), "{}", refused.render());
        let fix = text(data(&refused), "fix");
        for step in [
            "`fa resolve --intent <resolution.json>`",
            r#""disposition":"posts""#,
            r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}"#,
        ] {
            assert!(fix.contains(step), "{fix}");
        }
    }
    assert_eq!(head(book), before, "a refusal records nothing");

    let posted = amounts("60.00", &f.rate("part", "2026-01-12", 12));
    let part = f.file(
        "part.json",
        &format!(
            r#"{{"resolves":"{held}","disposition":"posts","effective_date":"2026-01-12","idempotency_key":"part",{posted}}}"#
        ),
    );
    ok(
        book,
        &["resolve", "--intent", &part, "--evidence", &f.evidence],
    );
    let january = ok(book, &["tb", "--functional", "--period", "FY2026-P01"]);
    assert_eq!(total_debits(&january), "72.00 USD", "60.00 EUR at 1.20");
    assert_eq!(unvalued(book), (0, None));
}

/// fa-7jga: one batch may record an entry and take it back. An outsider can
/// still check the dollars of a book that also settled a euro invoice.
#[test]
fn an_entry_and_its_reversal_in_one_batch_verify_offline_beside_a_settled_euro_invoice() {
    let f = Fixture::new();
    let book = &f.book;
    let chart = f.file(
        "dollar-chart.json",
        r#"{"accounts":[{"code":"1100","name":"Cash","type":"Asset","unit":"USD"},{"code":"3900","name":"FX conversion","type":"Equity","unit":"any-currency"},{"code":"4100","name":"Fees","type":"Revenue","unit":"USD"},{"code":"4900","name":"Realized FX","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(book, &["chart", "import", &chart]);
    let party = f.file(
        "customer.json",
        r#"{"code":"CUST","kind":"Customer","name":"Foreign customer"}"#,
    );
    ok(book, &["party", "add", &party]);
    let spot = f.rate("invoice", "2026-01-05", 11);
    let invoice = f.file(
        "invoice.json",
        &format!(
            r#"{{"effective_date":"2026-01-05","idempotency_key":"invoice","legs":[{{"side":"debit","account":"1200","party":"CUST","amount":"100.00 EUR"}},{{"side":"credit","account":"4000","amount":"100.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{spot}"]}}}}"#
        ),
    );
    let invoice = ok(
        book,
        &["post", "--intent", &invoice, "--evidence", &f.evidence],
    );

    // The entry's id is known from the plan, so the same batch can name it.
    let wrong = format!(
        r#"{{"effective_date":"2026-01-10","idempotency_key":"wrong","legs":[{{"side":"debit","account":"1100","amount":"20.00 USD"}},{{"side":"credit","account":"4100","amount":"20.00 USD"}}],"evidence":["{}"]}}"#,
        f.evidence
    );
    let batch = |name: &str, intents: &str| {
        f.file(
            &format!("{name}.json"),
            &format!(r#"{{"idempotency_key":"{name}","intents":[{intents}]}}"#),
        )
    };
    let planned = ok(
        book,
        &["batch", "--intent", &batch("alone", &wrong), "--dry-run"],
    );
    let target = text(&rows(data(&planned), "members")[0], "vid");
    let back = format!(
        r#"{{"class":"Reversal","reverses":"{target}","reason":"DataEntryError","effective_date":"2026-01-10","idempotency_key":"back"}}"#
    );
    let both = batch("both", &format!("{wrong},{back}"));
    ok(book, &["batch", "--intent", &both]);

    let settlement = f.file(
        "settlement.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"115","rate_den":"100","rounding":"HalfEven","as_of":"2026-01-20","retrieved_at_ns":1768867200000000000,"purpose":"settlement","source":"Bank receipt advice"}"#,
    );
    let settlement = ok(book, &["fx", "rate", "add", "--from-json", &settlement]);
    let applied = format!("{}:0=100.00 EUR", text(data(&invoice), "vid"));
    ok(
        book,
        &[
            "receipt",
            "--party",
            "CUST",
            "--number",
            "R-1",
            "--date",
            "2026-01-20",
            "--cash",
            "1100",
            "--receivable",
            "1200",
            "--amount",
            "115.00 USD",
            "--applies",
            &applied,
            "--fx-rate",
            text(data(&settlement), "oid"),
            "--conversion",
            "3900",
            "--realized-fx",
            "4900",
            "--evidence",
            &f.evidence,
        ],
    );

    let file = f.dir.join("january.cert");
    let january = ok_many(
        book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P01",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    // The invoice 110.00, the batch 40.00, and the receipt: 110.00 relieved,
    // 115.00 in cash and the 5.00 gained.
    assert_eq!(total_debits(&january[0]), "380.00 USD");
    f.verify_offline(&[(file, text(data(&january[1]), "oid").into())]);
}

/// fa-lh12: a month end promotes one draft with the revaluation of its euros
/// and the accrued rent. An outsider can check the dollars of that book.
#[test]
fn a_revaluation_and_an_accrual_promoted_together_verify_offline() {
    let f = Fixture::new();
    let book = &f.book;
    let chart = f.file(
        "month-end-chart.json",
        r#"{"accounts":[{"code":"1290","name":"Receivable valuation","type":"Asset","unit":"USD"},{"code":"2300","name":"Accrued rent","type":"Liability","unit":"USD"},{"code":"4700","name":"Unrealized gain","type":"Revenue","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    );
    ok(book, &["chart", "import", &chart]);
    f.post("january-sale", "2026-01-05", "100.00", 11);
    ok(
        book,
        &[
            "fx",
            "routes",
            "set",
            "--route",
            "1200:1290:4700",
            "--effective-from",
            "2026-01-01",
            "--key",
            "routes",
            "--yes",
        ],
    );
    let closing = f.file(
        "closing-rate.json",
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"12","rate_den":"10","rounding":"HalfEven","as_of":"2026-01-31","retrieved_at_ns":1769817600000000000,"purpose":"period_close","source":"ECB closing rate"}"#,
    );
    let closing = ok(book, &["fx", "rate", "add", "--from-json", &closing]);
    let closing = format!("D:{}", text(data(&closing), "oid"));

    ok(book, &["draft", "new", "month-end", "--as", "clerk"]);
    let review = ok(
        book,
        &[
            "fx",
            "revalue",
            "--period",
            "FY2026-P01",
            "--account",
            "1200",
            "--rate",
            &closing,
            "--key",
            "revalue",
            "--as",
            "clerk",
            "--review-only",
        ],
    );
    ok(
        book,
        &[
            "fx",
            "revalue",
            "--review",
            text(data(&review), "bytes"),
            "--digest",
            text(data(&review), "review_digest"),
            "--as",
            "clerk",
            "--draft",
            "month-end",
        ],
    );
    let rent = f.file(
        "rent.json",
        r#"{"class":"Adjusting","effective_date":"2026-01-31","idempotency_key":"rent","legs":[{"side":"debit","account":"6100","amount":"7.00 USD"},{"side":"credit","account":"2300","amount":"7.00 USD"}]}"#,
    );
    // The draft holds a member whose planner could read the book. Whoever adds
    // to it needs that right too, and the refusal names it.
    let mut accrual = vec![
        "post",
        "--intent",
        rent.as_str(),
        "--evidence",
        f.evidence.as_str(),
        "--as",
        "clerk",
        "--draft",
        "month-end",
    ];
    let (status, refused) = run(book, &accrual);
    assert_eq!(status, 7, "{}", refused.render());
    let refusal = data(&refused).get("refusal").unwrap();
    let missing = rows(refusal.get("fix").unwrap(), "rerun_with");
    accrual.extend(missing.iter().map(|word| word.as_str().unwrap()));
    assert_eq!(accrual[9..], ["--grant", "read"]);
    ok(book, &accrual);
    let promoted = ok(
        book,
        &[
            "draft",
            "promote",
            "month-end",
            "--as",
            "controller",
            "--yes",
        ],
    );
    assert_eq!(rows(data(&promoted), "entries").len(), 2);

    let file = f.dir.join("january.cert");
    let january = ok_many(
        book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P01",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    // The sale at 1.10, ten dollars more at the closing 1.20, and the rent.
    assert_eq!(total_debits(&january[0]), "127.00 USD");
    f.verify_offline(&[(file, text(data(&january[1]), "oid").into())]);
}

/// fa-r8zg.32: the same books, imported with the rate of the opening date, are
/// in every report in the book's own currency, and an outsider can check it.
#[test]
fn an_import_takes_the_rate_of_the_opening_date_and_reports_in_dollars() {
    let old = OldBooks::new();
    let (f, book) = (&old.fixture, &old.fixture.book);
    let of_the_old_books = f.rate("last-day-of-2025", "2025-12-31", 12);
    let rate = f.rate("opening", "2026-01-01", 11);
    let other = f.rate("opening-again", "2026-01-01", 13);
    let before = head(book);
    for (rates, reason) in [
        (
            &[of_the_old_books.as_str()][..],
            "the rate of 2025-12-31 for EUR values no imported entry: the first entry in EUR without a value is of 2026-01-01",
        ),
        (
            &[rate.as_str(), &of_the_old_books],
            "the rate of 2025-12-31 for EUR values no imported entry: no entry without a value moves EUR",
        ),
        (
            &[rate.as_str(), &other],
            "intent.fx.rates names two rates of 2026-01-01 for EUR",
        ),
        (&[old.source.as_str()], "which is no rate document"),
    ] {
        let (status, refused) = old.prepare(rates);
        assert_eq!(status, 2, "{}", refused.render());
        let message = text(data(&refused), "message");
        assert!(message.contains(reason), "{message}");
    }
    assert_eq!(head(book), before, "a refusal records nothing");

    let (status, prepared) = old.prepare(&[&rate]);
    assert_eq!(status, 0, "{}", prepared.render());
    assert!(
        rows(&prepared, "warnings").is_empty(),
        "{}",
        prepared.render()
    );
    let valued = [
        "0/1200 500.00 EUR = 550.00 USD",
        "0/3000 500.00 EUR = 550.00 USD",
        "1/1000 40.00 USD = -",
        "1/3000 40.00 USD = -",
    ];
    assert_eq!(prepared_legs(&prepared), valued);
    // A reader of the retained package sees the values computed again.
    let package = format!("D:{}", text(data(&prepared), "package_oid"));
    let shown = ok(
        book,
        &[
            "migrate",
            "import",
            "--action",
            "show",
            "--package",
            &package,
        ],
    );
    assert_eq!(prepared_legs(&shown), valued);

    old.finish(&prepared);
    assert_eq!(unvalued(book), (0, None));
    f.post("january-sale", "2026-01-05", "100.00", 12);
    let file = f.dir.join("january.cert");
    let events = ok_many(
        book,
        &[
            "tb",
            "--functional",
            "--as-of",
            "2026-01-31",
            "--certificate-out",
            file.to_str().unwrap(),
        ],
    );
    // 550.00 and 40.00 of the old books, then 120.00.
    assert_eq!(total_debits(&events[0]), "710.00 USD");
    f.verify_offline(&[(file, text(data(&events[1]), "oid").to_string())]);
}

/// fa-grdf: old books whose clients also handed over shares import with the
/// rate of the opening date as well. The euros take their value, the shares
/// in the same entry none, and the finished import lists no entry without a
/// value.
#[test]
fn an_import_that_moves_shares_takes_the_rate_of_its_money() {
    let old = OldBooks::with_shares();
    let (f, book) = (&old.fixture, &old.fixture.book);
    let rate = f.rate("opening", "2026-01-01", 11);
    let (status, prepared) = old.prepare(&[&rate]);
    assert_eq!(status, 0, "{}", prepared.render());
    assert!(
        rows(&prepared, "warnings").is_empty(),
        "{}",
        prepared.render()
    );
    let legs = prepared_legs(&prepared);
    let of = |unit: &str| -> Vec<&str> {
        legs.iter()
            .filter(|leg| leg.contains(&format!(" {unit} = ")))
            .map(|leg| leg.rsplit(" = ").next().unwrap())
            .collect()
    };
    assert_eq!(of("EUR"), ["550.00 USD"; 2], "{legs:?}");
    assert_eq!(of("SHARE"), ["-"; 2], "{legs:?}");
    // The shares stand in the entry of the euros.
    let chunk = |unit: &str| {
        legs.iter()
            .filter(|leg| leg.contains(&format!(" {unit} = ")))
            .map(|leg| leg.split('/').next().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(chunk("SHARE"), chunk("EUR"), "{legs:?}");

    old.finish(&prepared);
    assert_eq!(unvalued(book), (0, None));
}

/// fa-r8zg.32: closing a month must not put a foreign entry without a value out
/// of reach. The refusals alone lead from the failing report to a corrected
/// month: its own rate, the right to post there, and one independent approval.
#[test]
fn an_unvalued_entry_in_a_closed_month_can_be_given_its_rate_and_reported() {
    let f = Fixture::new();
    let book = &f.book;
    f.post("january-sale", "2026-01-05", "100.00", 12);
    let sale = f.post_unvalued("old-sale", "2026-01-15", "30.00");
    ok(book, &["period", "soft-close", "FY2026-P01"]);
    ok(
        book,
        &[
            "period",
            "close",
            "FY2026-P01",
            "--reason",
            "Scheduled",
            "--yes",
        ],
    );
    assert_eq!(unvalued(book), (1, Some(sale.clone())));
    let january = ["tb", "--functional", "--period", "FY2026-P01"];
    let (status, refused) = run(book, &january);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-222");
    assert!(text(data(&refused), "fix").contains(&format!("`fa replace {sale} --reason")));

    let rate = f.rate("old-sale-rate", "2026-01-15", 11);
    let corrected = f.file(
        "old-sale-corrected.json",
        &format!(
            r#"{{"legs":[{{"side":"debit","account":"1200","amount":"30.00 EUR"}},{{"side":"credit","account":"4000","amount":"30.00 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#
        ),
    );
    let correction = [
        "replace",
        &sale,
        "--reason",
        "DataEntryError",
        "--intent",
        &corrected,
        "--evidence",
        &f.evidence,
    ];
    let before = head(book);
    let mut granted: Vec<String> = Vec::new();
    let mut seen = Vec::new();
    let last = loop {
        let mut command = correction.to_vec();
        command.extend(granted.iter().map(String::as_str));
        let (status, refused) = run(book, &command);
        assert_eq!(status, 7, "{}", refused.render());
        let refused = data(&refused);
        seen.push(text(refused, "refusal_id").to_string());
        let Some(more) = refused
            .get("refusal")
            .and_then(|refusal| refusal.get("fix"))
            .and_then(|fix| fix.get("rerun_with"))
            .and_then(Json::as_arr)
        else {
            break text(refused, "fix").to_string();
        };
        assert!(seen.len() < 4, "{seen:?}");
        granted.extend(more.iter().map(|word| word.as_str().unwrap().to_string()));
    };
    assert_eq!(seen, ["FA-REF-011", "FA-REF-007", "FA-REF-012"]);
    assert_eq!(granted, ["--grant", "post_closed", "--yes"]);
    assert!(
        last.contains("--review-out that of a correction"),
        "it says where the digest to approve comes from: {last}"
    );
    assert_eq!(head(book), before, "a refusal records nothing");

    // A person signs the review, so one that could not be posted is not made.
    let review = f.dir.join("correction.review").display().to_string();
    let bare = f.file(
        "old-sale-bare.json",
        r#"{"legs":[{"side":"debit","account":"1200","amount":"30.00 EUR"},{"side":"credit","account":"4000","amount":"30.00 EUR"}]}"#,
    );
    let mut without_rate = correction.to_vec();
    without_rate[5] = &bare;
    without_rate.extend(["--review-out", &review]);
    let (status, refused) = run(book, &without_rate);
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-222");
    assert!(!Path::new(&review).exists());

    let reviewed = ok(
        book,
        &[&correction[..], &["--review-out", &review]].concat(),
    );
    let replacement = rows(data(&reviewed), "members")
        .iter()
        .find(|member| text(member, "class") == "Replacement")
        .unwrap();
    // The signer sees the value in dollars that will be posted.
    for leg in rows(replacement, "legs") {
        assert_eq!(text(leg, "amount"), "30.00 EUR");
        assert_eq!(text(leg, "base_amount"), "33.00 USD");
    }
    let approval = f.approve(text(replacement, "proposal_digest"), "controller");
    let digest = text(data(&reviewed), "review_digest");
    let mut command = vec![
        "replace",
        "--review",
        &review,
        "--digest",
        digest,
        "--approval",
        &approval,
    ];
    command.extend(granted.iter().map(String::as_str));
    let posted = ok(book, &command);
    assert_eq!(text(&posted, "event"), "corrected");
    for period in ["reversal_period", "replacement_period"] {
        assert_eq!(text(data(&posted), period), "FY2026-P01");
    }

    assert_eq!(unvalued(book), (0, None));
    let file = f.dir.join("january.cert");
    let events = ok_many(
        book,
        &[&january[..], &["--certificate-out", file.to_str().unwrap()]].concat(),
    );
    // 120.00 and 33.00; the first sale and its reversal count as zero.
    assert_eq!(total_debits(&events[0]), "153.00 USD");
    f.verify_offline(&[(file, text(data(&events[1]), "oid").to_string())]);
}

/// fa-r8zg.32: one entry in foreign money without its value used to stop every
/// later report in the book's own currency. A command that builds an entry
/// values it with the day's rate, or refuses it before a person reviews it or
/// anything is written.
#[test]
fn every_command_that_builds_an_entry_values_foreign_amounts_or_refuses_them_early() {
    const DAY: &str = "2026-01-12";
    const SALE: (&str, &str) = ("1200", "4000");
    const COST: (&str, &str) = ("6000", "2000");
    let fixture = Fixture::new();
    let book = &fixture.book;
    for (code, kind) in [
        ("2000", "Liability"),
        ("6000", "Expense"),
        ("6010", "Expense"),
    ] {
        let account = fixture.file(
            &format!("{code}.json"),
            &format!(
                r#"{{"code":"{code}","name":"EUR {kind} {code}","type":"{kind}","unit":"EUR"}}"#
            ),
        );
        ok(book, &["chart", "open", &account, "--opened", "2026-01-01"]);
    }
    for (code, kind) in [("CUST", "Customer"), ("VEND", "Vendor")] {
        let party = fixture.file(
            &format!("{code}.json"),
            &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{kind}"}}"#),
        );
        ok(book, &["party", "add", &party]);
    }
    ok(book, &["draft", "new", "january"]);

    let entry = |key: &str, (debit, credit): (&str, &str), amount: &str, fx: &str| {
        format!(
            r#"{{"effective_date":"{DAY}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{debit}","amount":"{amount} EUR"}},{{"side":"credit","account":"{credit}","amount":"{amount} EUR"}}],"evidence":["{}"]{fx}}}"#,
            fixture.evidence
        )
    };
    let line = |args: &[&str]| -> Vec<String> { args.iter().map(ToString::to_string).collect() };
    // The commands that can name the day's rate, called with it or without.
    let commands = |word: &str, fx: &str, flag: &[&str]| -> Vec<Vec<String>> {
        let file = |name: &str, accounts: (&str, &str)| {
            let key = format!("{name}-{word}");
            fixture.file(&format!("{key}.json"), &entry(&key, accounts, "10.00", fx))
        };
        let member = entry(&format!("member-{word}"), SALE, "10.00", fx);
        let batch = fixture.file(
            &format!("batch-{word}.json"),
            &format!(r#"{{"idempotency_key":"batch-{word}","intents":[{member}]}}"#),
        );
        let document = |verb: &str, party: &str, own: [&str; 4]| {
            let mut args = line(&[
                verb,
                "--party",
                party,
                "--number",
                &format!("{verb}-{word}"),
                "--date",
                DAY,
                "--line",
                r#"amount="10.00 EUR" item=work"#,
                "--evidence",
                &fixture.evidence,
            ]);
            args.extend(line(&own));
            args.extend(line(flag));
            args
        };
        vec![
            line(&["post", "--intent", &file("post", SALE)]),
            line(&["accrue", "--intent", &file("accrue", COST)]),
            line(&["defer", "--intent", &file("defer", SALE)]),
            line(&["batch", "--intent", &batch]),
            document(
                "invoice",
                "CUST",
                ["--receivable", "1200", "--revenue", "4000"],
            ),
            document("bill", "VEND", ["--payable", "2000", "--expense", "6000"]),
            line(&["reserve", "--intent", &file("hold", SALE)]),
            line(&["post", "--intent", &file("plan", SALE), "--dry-run"]),
            line(&["post", "--intent", &file("review", SALE), "--review-only"]),
            line(&[
                "post",
                "--intent",
                &file("draft", SALE),
                "--draft",
                "january",
            ]),
        ]
    };
    let call = |args: &[String]| {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(book, &args)
    };
    // Six entries of 10.00 EUR at 1.10; a hold, a plan, a review and a draft
    // are not in the trial balance.
    let balanced = |expected: &str| {
        let report = ok(book, &["tb", "--functional", "--period", "FY2026-P01"]);
        let totals = data(&report).get("totals").unwrap();
        assert_eq!(
            (text(totals, "debits"), text(totals, "credits")),
            (expected, expected),
            "{}",
            report.render()
        );
    };

    let rate = format!("D:{}", fixture.rate("january", DAY, 11));
    let fx = format!(r#","fx":{{"law":"SpotClose","rates":["{rate}"]}}"#);
    let mut answers = Vec::new();
    for args in commands("valued", &fx, &["--fx-rate", &rate]) {
        let (status, answer) = call(&args);
        assert_eq!(status, 0, "{args:?}: {}", answer.render());
        answers.push(answer);
    }
    let sale = text(data(&answers[0]), "vid").to_string();
    balanced("66.00 USD");

    // The same without the rate, and the commands that have no way to name one.
    let mut entered = commands("bare", "", &[]);
    let corrected = |key: &str, fx: &str| {
        let intent = fixture.file(&format!("{key}.json"), &entry(key, SALE, "9.00", fx));
        line(&[
            "replace",
            &sale,
            "--reason",
            "WrongAmount",
            "--intent",
            &intent,
        ])
    };
    entered.push(corrected("corrected-bare", ""));
    entered.push(line(&[
        "accrue",
        "--date",
        DAY,
        "--debit",
        "6000",
        "--credit",
        "2000",
        "--amount",
        "10.00 EUR",
        "--evidence",
        &fixture.evidence,
    ]));
    let allocation = fixture.file(
        "allocation.json",
        &format!(
            r#"{{"source":"6000","effective_date":"{DAY}","idempotency_key":"share","description":"Share the cost","total":"10.00 EUR","source_side":"credit","method":"largest_remainder","targets":[{{"account":"6010","weight":1}}]}}"#
        ),
    );
    let batch = fixture.file(
        "feed.json",
        &format!(
            r#"{{"feed":"shop","batch_key":"january","effective_date":"{DAY}","rows":[{{"source_digest":"{}","account":"1200","side":"debit","amount":"10.00 EUR"}},{{"source_digest":"{}","account":"4000","side":"credit","amount":"10.00 EUR"}}]}}"#,
            "01".repeat(32),
            "02".repeat(32)
        ),
    );
    let detail = fixture.dir.join("feed.bin").display().to_string();
    ok(
        book,
        &["subledger", "detail", "--input", &batch, "--out", &detail],
    );
    let summary = ok(
        book,
        &[
            "document",
            "add",
            &detail,
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ],
    );
    let summary = text(data(&summary), "oid");
    ok(book, &["attest", "review", summary, "--as", "reviewer"]);
    let built = [
        line(&["allocate", "--intent", &allocation, "--dry-run"]),
        line(&["allocate", "--intent", &allocation, "--review-only"]),
        line(&["allocate", "--intent", &allocation]),
        line(&[
            "subledger",
            "feed",
            "--document",
            &format!("D:{summary}"),
            "--date",
            DAY,
            "--key",
            "shop-january",
        ]),
    ];
    let before = head(book);
    let refused = |args: &[String], needle: &str| {
        let (status, answer) = call(args);
        assert_eq!(status, 3, "{args:?}: {}", answer.render());
        let answer = data(&answer);
        assert_eq!(text(answer, "refusal_id"), "FA-REF-222", "{args:?}");
        let message = text(answer, "message");
        assert!(message.contains(needle), "{args:?}: {message}");
        assert!(
            text(answer, "fix").contains("`fa fx rate add --from-json <rate.json>`"),
            "{args:?}: {}",
            answer.render()
        );
    };
    for args in &entered {
        refused(args, "is in EUR and carries no value in USD");
    }
    for args in &built {
        refused(args, "does not take foreign amounts yet");
    }
    assert_eq!(head(book), before, "a refusal records nothing");
    balanced("66.00 USD");

    // A correction carries the rate too: the sale of 11.00 is undone and stands
    // again at 9.90.
    let (status, answer) = call(&corrected("corrected", &fx));
    assert_eq!(status, 0, "{}", answer.render());
    balanced("86.90 USD");

    // A schedule needs a book with a time zone.
    let zoned = fixture.dir.join("zoned");
    ok(
        &zoned,
        &["book", "create", "--name", "Zoned", "--time-zone", "UTC"],
    );
    let chart = fixture.dir.join("chart.json").display().to_string();
    ok(&zoned, &["chart", "import", &chart]);
    let template = fixture.file("rent.json", &entry("rent", SALE, "10.00", ""));
    let (status, answer) = run(
        &zoned,
        &[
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
            "--dry-run",
        ],
    );
    assert_eq!(status, 3, "{}", answer.render());
    assert_eq!(text(data(&answer), "refusal_id"), "FA-REF-222");
    assert!(
        text(data(&answer), "message").contains("a recurring entry does not take foreign amounts"),
        "{}",
        answer.render()
    );
}

#[test]
fn functional_statement_file_at_cold_head_replays_and_reports_status_without_retention() {
    let seed = 0xe9;
    let fixture = Fixture::create(Some(seed));
    fixture.post("file-only-january", "2026-01-05", "100.00", 11);
    fixture.post("file-only-february", "2026-02-05", "200.00", 12);
    let before = head(&fixture.book);
    let mut book = Book::open_dir(
        &fixture.book,
        BookKeys::for_development(seed),
        Entropy::deterministic(991),
    )
    .unwrap();
    let capability = fa::Capability::embedded(fgdb_types::VId(1), &["read", "produce"]).unwrap();
    let certified = book
        .certify_functional_statement(
            capability.holder(),
            &capability,
            fa::StatementSelection {
                definition: fa::StatementDefinition::embedded("balance-sheet").unwrap(),
                periods: vec!["FY2026-P02".into()],
                comparative: vec!["FY2026-P01".into()],
            },
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        book.head(&capability).unwrap().unwrap(),
        certified.certificate.known_at
    );
    let path = fixture.dir.join("unretained-functional-statement.cert");
    std::fs::write(&path, certified.certificate.canonical_bytes().unwrap()).unwrap();
    drop(book);
    fixture.compact(seed);
    let replay = ok(&fixture.book, &["replay", path.to_str().unwrap()]);
    assert_eq!(
        text(data(&replay), "valuation_basis"),
        "retained-base-amounts"
    );
    assert_eq!(integer(data(&replay), "known_at"), before);
    assert_eq!(
        statement_amounts(data(&replay), "assets", "USD"),
        &[
            Json::Str("350.00 USD".into()),
            Json::Str("110.00 USD".into())
        ]
    );
    let status = ok(
        &fixture.book,
        &["certificate", "status", path.to_str().unwrap()],
    );
    assert_eq!(text(data(&status), "status"), "Current");
    assert_eq!(head(&fixture.book), before);
}

#[test]
fn functional_trial_balance_certifies_each_scope_and_replays_after_backdates_and_reopen() {
    const SEED: u8 = 0xeb;
    let fixture = Fixture::create(Some(SEED));
    fixture.post("tb-certificate-january", "2026-01-05", "100.00", 11);
    fixture.post("tb-certificate-february", "2026-02-05", "200.00", 12);
    let prefix = head(&fixture.book).to_string();
    fixture.compact(SEED);
    let mut retained = Vec::new();
    for (name, selection, expected) in [
        (
            "activity",
            vec!["--activity", "--period", "FY2026-P02"],
            "240.00 USD",
        ),
        ("period-stock", vec!["--period", "FY2026-P02"], "350.00 USD"),
        ("date-stock", vec!["--as-of", "2026-02-28"], "350.00 USD"),
    ] {
        let mut args = vec!["tb", "--functional"];
        args.extend(selection);
        args.extend(["--as-known-at", &prefix]);
        let before_read = head(&fixture.book);
        let plain = ok(&fixture.book, &args);
        assert_eq!(
            head(&fixture.book),
            before_read,
            "plain read publishes nothing"
        );
        let file = fixture.dir.join(format!("{name}.cert"));
        args.extend(["--certificate-out", file.to_str().unwrap()]);
        let original = ok_many(&fixture.book, &args);
        assert_eq!(original.len(), 2);
        assert_eq!(data(&original[0]), data(&plain));
        assert_eq!(total_debits(&original[0]), expected);
        assert_eq!(text(data(&original[0]), "base_unit"), "USD");
        assert_eq!(integer(data(&original[0]), "known_at").to_string(), prefix);
        assert_eq!(text(&original[1], "event"), "report_certificate");
        assert_eq!(
            text(data(&original[1]), "output_format"),
            "fa:functional-trial-balance:v1"
        );
        let oid = text(data(&original[1]), "oid");
        assert_eq!(original[0].get("certificate"), Some(&Json::Str(oid.into())));
        let bytes = std::fs::read(&file).unwrap();
        assert!(bytes.starts_with(b"fa:report-certificate:v10"));
        let certificate = fa::ReportCertificate::decode(&bytes).unwrap();
        assert_eq!(certificate.canonical_bytes().unwrap(), bytes);
        assert!(matches!(
            &certificate.selection,
            fa::ReportSelection::FunctionalTrialBalance(_)
        ));
        let reference = format!("C:{oid}");
        assert_eq!(
            ok_many(&fixture.book, &["replay", &reference])[0],
            original[0]
        );
        retained.push((name, reference, original[0].clone()));
    }

    // A later quote is not a revaluation and cannot supersede carried amounts.
    fixture.rate("later-unused-quote", "2026-02-05", 99);
    for (_, reference, original) in &retained {
        let status = ok(&fixture.book, &["certificate", "status", reference]);
        assert_eq!(text(data(&status), "status"), "Current");
        assert_eq!(ok_many(&fixture.book, &["replay", reference])[0], *original);
    }
    fixture.post(
        "tb-certificate-backdated-january",
        "2026-01-20",
        "10.00",
        13,
    );
    for (name, reference, original) in &retained {
        let status = ok(&fixture.book, &["certificate", "status", reference]);
        assert_eq!(
            text(data(&status), "status"),
            if *name == "activity" {
                "Current"
            } else {
                "SupersededBy"
            },
            "January contributes to February stock, not February activity"
        );
        assert_eq!(ok_many(&fixture.book, &["replay", reference])[0], *original);
    }
    fixture.post(
        "tb-certificate-backdated-february",
        "2026-02-20",
        "5.00",
        14,
    );
    fixture.compact(SEED);
    for (_, reference, original) in &retained {
        let status = ok(&fixture.book, &["certificate", "status", reference]);
        assert_eq!(text(data(&status), "status"), "SupersededBy");
        assert!(!rows(data(&status), "later_entries").is_empty());
        assert_eq!(ok_many(&fixture.book, &["replay", reference])[0], *original);
    }
    assert_eq!(
        total_debits(&ok(
            &fixture.book,
            &["tb", "--functional", "--period", "FY2026-P02"]
        )),
        "370.00 USD"
    );
}

#[test]
fn functional_selected_periods_and_fiscal_year_preserve_activity_stock_and_replay() {
    const SEED: u8 = 0xd2;
    let fixture = Fixture::create(Some(SEED));
    fixture.post("selected-january", "2026-01-05", "100.00", 11);
    fixture.post("selected-february", "2026-02-05", "200.00", 12);
    ok(&fixture.book, &["period", "open", "FY2026-P03"]);
    fixture.post("selected-march", "2026-03-05", "50.00", 14);
    let at = head(&fixture.book).to_string();
    let mut retained = Vec::new();
    for (name, selection, expected, entries) in [
        (
            "selected-activity",
            vec![
                "--activity",
                "--period",
                "FY2026-P03",
                "--period",
                "FY2026-P01",
                "--period",
                "FY2026-P03",
            ],
            "180.00 USD",
            2,
        ),
        (
            "selected-stock",
            vec!["--period", "FY2026-P03", "--period", "FY2026-P01"],
            "420.00 USD",
            3,
        ),
        (
            "annual-activity",
            vec!["--activity", "--fiscal-year", "2026"],
            "420.00 USD",
            3,
        ),
        (
            "annual-stock",
            vec!["--fiscal-year", "2026"],
            "420.00 USD",
            3,
        ),
    ] {
        let path = fixture.dir.join(format!("{name}.cert"));
        let mut args = vec!["tb", "--functional"];
        args.extend(selection);
        args.extend(["--as-known-at", &at]);
        let plain = ok(&fixture.book, &args);
        assert_eq!(total_debits(&plain), expected);
        assert_eq!(integer(data(&plain), "entries"), entries);
        if name.ends_with("activity") {
            assert_eq!(text(data(&plain), "scope"), "selected_period_activity");
            let periods = rows(data(&plain), "periods");
            assert!(periods.len() > 1);
            if name.starts_with("selected") {
                assert_eq!(
                    periods,
                    &[
                        Json::Str("FY2026-P01".into()),
                        Json::Str("FY2026-P03".into())
                    ]
                );
            }
        } else {
            assert_eq!(
                text(data(&plain), "effective_through"),
                if name.starts_with("annual") {
                    "2026-12-31"
                } else {
                    "2026-03-31"
                }
            );
        }
        args.extend(["--certificate-out", path.to_str().unwrap()]);
        let certified = ok_many(&fixture.book, &args);
        assert_eq!(data(&certified[0]), data(&plain));
        let reference = format!("C:{}", text(data(&certified[1]), "oid"));
        assert_eq!(
            ok_many(&fixture.book, &["replay", &reference])[0],
            certified[0]
        );
        let bytes = std::fs::read(&path).unwrap();
        let certificate = fa::ReportCertificate::decode(&bytes).unwrap();
        assert_eq!(certificate.canonical_bytes().unwrap(), bytes);
        retained.push((name, reference, certified[0].clone(), bytes));
    }

    // Reordered/repeated selectors name one canonical question. Their retry
    // must return the same certificate, without adding another publication.
    let before = head(&fixture.book);
    let canonical_path = fixture.dir.join("canonical-selected-activity.cert");
    ok_many(
        &fixture.book,
        &[
            "tb",
            "--functional",
            "--activity",
            "--period",
            "FY2026-P01",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &at,
            "--certificate-out",
            canonical_path.to_str().unwrap(),
        ],
    );
    assert_eq!(std::fs::read(canonical_path).unwrap(), retained[0].3);
    assert_eq!(head(&fixture.book), before);

    // February is inside the stock cutoff and annual selection, but outside
    // the two disjoint activity periods. Freshness must respect that gap.
    fixture.post("selected-later-february", "2026-02-10", "10.00", 15);
    fixture.compact(SEED);
    for (name, reference, original, _) in &retained {
        let status = ok(&fixture.book, &["certificate", "status", reference]);
        assert_eq!(
            text(data(&status), "status"),
            if *name == "selected-activity" {
                "Current"
            } else {
                "SupersededBy"
            }
        );
        assert_eq!(ok_many(&fixture.book, &["replay", reference])[0], *original);
    }
    fixture.post("selected-later-january", "2026-01-10", "5.00", 16);
    for (_, reference, original, _) in &retained {
        let status = ok(&fixture.book, &["certificate", "status", reference]);
        assert_eq!(text(data(&status), "status"), "SupersededBy");
        assert_eq!(ok_many(&fixture.book, &["replay", reference])[0], *original);
    }
}

#[test]
fn functional_dimension_selectors_preserve_sparse_activity_stock_and_robot_schema() {
    let fixture = Fixture::new();
    ok(&fixture.book, &["period", "open", "FY2026-P03"]);
    ok(
        &fixture.book,
        &[
            "dimension",
            "add",
            "cost_center",
            "CC",
            "--name",
            "Selected costs",
        ],
    );
    for (key, date, amount, numerator) in [
        ("dimension-january", "2026-01-05", "10.00", 11),
        ("dimension-february", "2026-02-05", "20.00", 12),
        ("dimension-march", "2026-03-05", "5.00", 14),
    ] {
        let rate = fixture.rate(key, date, numerator);
        let intent = fixture.file(
            &format!("{key}.json"),
            &format!(r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1200","amount":"{amount} EUR","dimensions":{{"cost_center":"CC"}}}},{{"side":"credit","account":"4000","amount":"{amount} EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#),
        );
        ok(
            &fixture.book,
            &["post", "--intent", &intent, "--evidence", &fixture.evidence],
        );
    }
    fixture.post("dimension-untagged", "2026-03-10", "100.00", 11);
    let at = head(&fixture.book).to_string();
    for (name, selector, expected, entries) in [
        (
            "one-activity",
            vec!["--period", "FY2026-P01", "--activity"],
            "11.00 USD",
            1,
        ),
        ("one-stock", vec!["--period", "FY2026-P03"], "42.00 USD", 3),
        (
            "selected-activity",
            vec![
                "--period",
                "FY2026-P03",
                "--period",
                "FY2026-P01",
                "--activity",
            ],
            "18.00 USD",
            2,
        ),
        (
            "selected-stock",
            vec!["--period", "FY2026-P03", "--period", "FY2026-P01"],
            "42.00 USD",
            3,
        ),
        (
            "year-activity",
            vec!["--fiscal-year", "2026", "--activity"],
            "42.00 USD",
            3,
        ),
        ("year-stock", vec!["--fiscal-year", "2026"], "42.00 USD", 3),
        ("date-stock", vec!["--as-of", "2026-02-28"], "35.00 USD", 2),
    ] {
        let mut args = vec!["tb", "--functional", "--dimension", "cost_center=CC"];
        args.extend(selector);
        args.extend(["--as-known-at", &at, "--certify"]);
        // ok_many validates every event against the exact registered schema,
        // including null selector fields in single-period and date reports.
        let events = ok_many(&fixture.book, &args);
        assert_eq!(
            text(&events[0], "event"),
            "functional_dimension_trial_balance"
        );
        assert_eq!(total_debits(&events[0]), expected, "{name}");
        assert_eq!(integer(data(&events[0]), "entries"), entries, "{name}");
        assert_eq!(data(&events[0]).get("balanced"), Some(&Json::Bool(false)));
        let reference = format!("C:{}", text(data(&events[1]), "oid"));
        assert_eq!(
            ok_many(&fixture.book, &["replay", &reference])[0],
            events[0],
            "{name}: retained historical output"
        );
    }
}

#[test]
fn functional_trial_balance_certification_requires_produce_and_never_writes_a_denied_file() {
    let fixture = Fixture::new();
    fixture.post("tb-reader-only", "2026-01-05", "100.00", 11);
    let token = fixture.dir.join("tb-reader-only.token");
    ok(
        &fixture.book,
        &[
            "capability",
            "issue",
            "--holder",
            "tb-reader",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--out",
            token.to_str().unwrap(),
        ],
    );
    let output = fixture.dir.join("denied-functional-tb.cert");
    let before = head(&fixture.book);
    for selection in [
        vec!["--period", "FY2026-P01", "--certify"],
        vec!["--activity", "--period", "FY2026-P01", "--certify"],
        vec![
            "--as-of",
            "2026-01-31",
            "--certificate-out",
            output.to_str().unwrap(),
        ],
    ] {
        let mut args = vec!["--token", token.to_str().unwrap(), "tb", "--functional"];
        args.extend(selection);
        let (code, denied) = run(&fixture.book, &args);
        assert_eq!(code, 7, "{}", denied.render());
        assert_eq!(text(&denied, "event"), "error");
        assert_eq!(denied.get("certificate"), Some(&Json::Null));
        assert!(text(data(&denied), "message").contains("produce"));
    }
    assert!(!output.exists());
    assert_eq!(
        head(&fixture.book),
        before + access_events_since(&fixture.book, before),
        "denied retention publishes no certificate; external reads retain only their access audit"
    );
}

#[test]
fn functional_trial_balance_certificate_keeps_original_instant_brackets_on_replay() {
    const LOWER_NS: u64 = 1_773_576_000_000_000_000;
    const UPPER_NS: u64 = 1_773_576_010_000_000_000;
    const INSTANT: &str = "2026-03-15T12:00:05Z";
    let fixture = Fixture::new();
    let keys = BookKeys::load(&fixture.book.join("book.keys")).unwrap();
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = fa::Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
    let tick = |instant| {
        let mut book = Book::open_dir(&fixture.book, keys.clone(), Entropy::production()).unwrap();
        runtime
            .block_on(book.record_tick(&root, instant, true, &witness))
            .unwrap()
            .unwrap()
    };
    tick(LOWER_NS);
    fixture.post("instant-tb-january", "2026-01-05", "100.00", 11);
    let expected_prefix = head(&fixture.book);
    tick(UPPER_NS);
    let earlier = ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    fixture.post("instant-tb-later", "2026-02-05", "200.00", 12);
    let original = ok_many(
        &fixture.book,
        &[
            "tb",
            "--functional",
            "--period",
            "FY2026-P02",
            "--as-known-at",
            INSTANT,
            "--certify",
        ],
    );
    assert_eq!(original.len(), 2);
    assert_eq!(integer(data(&original[0]), "known_at"), expected_prefix);
    assert_eq!(total_debits(&original[0]), "110.00 USD");
    let time = original[0]
        .get("coordinate")
        .and_then(|coordinate| coordinate.get("time_evidence"))
        .expect("retained instant resolution");
    assert_eq!(text(time, "precision"), "tick_bucket");
    assert_eq!(integer(time, "resolved_seq"), expected_prefix);
    let reference = format!("C:{}", text(data(&original[1]), "oid"));
    tick(UPPER_NS + 10_000_000_000);
    assert_eq!(
        ok_many(&fixture.book, &["replay", &reference])[0],
        original[0]
    );

    let certificate =
        fa::ReportCertificate::decode(&unhex(text(data(&original[1]), "bytes"))).unwrap();
    let selected_time = certificate.time_selection.as_ref().unwrap();
    assert!(selected_time.resolution.frontier > certificate.known_at.0);
    assert!(integer(data(&earlier), "through_seq") >= expected_prefix);
    assert!(integer(data(&earlier), "through_seq") < i128::from(selected_time.resolution.frontier));
    // Covering the monetary prefix and both ticks is still insufficient
    // when the retained observation frontier extends beyond the checkpoint.
    let before = head(&fixture.book);
    let (status, refusal) = run(
        &fixture.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &reference,
            "--state",
            text(data(&earlier), "oid"),
        ],
    );
    assert_eq!(status, 3, "{}", refusal.render());
    assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-126");
    assert_eq!(head(&fixture.book), before);

    let checkpoint = ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    let key: [u8; 32] = unhex(text(data(&checkpoint), "public_key"))
        .try_into()
        .unwrap();
    let before = head(&fixture.book);
    let produced = ok(
        &fixture.book,
        &[
            "bundle",
            "produce",
            "--certificate",
            &reference,
            "--state",
            text(data(&checkpoint), "oid"),
        ],
    );
    let verified = fa_verify::report::verify_report_expected(
        &unhex(text(data(&produced), "bytes")),
        &[key],
        None,
        Some(&unhex(text(data(&produced), "receipt"))),
        Some(&certificate.digest),
    )
    .unwrap();
    assert_eq!(i128::from(verified.known_at), expected_prefix);
    assert_eq!(verified.output, certificate.output);
    assert!(verified.functional_trial_balance.is_some());
    let verified_time = verified.time_selection.as_ref().unwrap();
    assert_eq!(verified_time.requested_utc_ns, LOWER_NS + 5_000_000_000);
    assert_eq!(verified_time.frontier, selected_time.resolution.frontier);
    assert_eq!(verified_time.resolved_seq, certificate.known_at.0);
    assert_eq!(verified_time.lower_entry, selected_time.lower_entry.0);
    assert_eq!(
        verified_time.upper_entry,
        selected_time.upper_entry.map(|entry| entry.0)
    );
    assert_eq!(head(&fixture.book), before, "export is read-only");
}

/// The checkpoint key is an explicit fixture-owner trust premise. The
/// dependency-free verifier owns its signature, record and selector parsers.
fn check_retained_source_exports(
    fixture: &Fixture,
    source: fa_model::EntryRef,
    payload: &[u8],
    recorded_at: CommitSeq,
    earlier_state: &Json,
) -> (i128, [u8; 32]) {
    use fa_verify::proof::production::derivation::verify_prefix_with_status;

    let key_hex = text(data(earlier_state), "public_key");
    let key: [u8; 32] = unhex(key_hex).try_into().unwrap();
    let earlier_oid = text(data(earlier_state), "oid");
    let before = head(&fixture.book);
    let old_signed = ok(
        &fixture.book,
        &["proof", "signed-checkpoint", "--state", earlier_oid],
    );
    let old_anchor =
        fa_verify::verify_checkpoint(&unhex(text(data(&old_signed), "bytes")), &[key]).unwrap();
    assert!(old_anchor.checkpoint.through_seq < recorded_at.0);
    let old_export = ok(
        &fixture.book,
        &["proof", "prefix", "--with-record", "--state", earlier_oid],
    );
    let old_bytes = unhex(text(data(&old_export), "bytes"));
    let old_prefix = verify_prefix_with_status(&old_bytes, &old_anchor.checkpoint).unwrap();
    assert_eq!(old_prefix.record_check, fa_verify::RecordCheck::Recomputed);
    assert!(
        old_prefix
            .prefix
            .envelopes
            .iter()
            .all(|leaf| leaf.record_digest != source.entry_digest),
        "an earlier authentic checkpoint does not preserve this later source"
    );
    assert_eq!(head(&fixture.book), before);

    // Publication is an explicit authorized action. Export never silently
    // creates a checkpoint, repairs the journal, or blesses its accounting.
    let state = ok(
        &fixture.book,
        &["checkpoint", "create", "--grant", "witness"],
    );
    assert!(integer(data(&state), "through_seq") >= i128::from(recorded_at.0));
    assert_eq!(text(data(&state), "public_key"), key_hex);
    let published = head(&fixture.book);
    assert!(published > before);
    let oid = text(data(&state), "oid");
    // Only the proof of a single balance needs the sums. The checkpoint says
    // which account it cannot sum, and that proof alone refuses.
    assert!(rows(earlier_state, "warnings").is_empty());
    let [warning] = rows(&state, "warnings") else {
        panic!("expected one warning: {state:?}");
    };
    let warning = warning.as_str().unwrap();
    assert!(
        warning.contains("--totals-only") && warning.contains("`1200` in `EUR`"),
        "{warning}"
    );
    let (status, refused) = run(
        &fixture.book,
        &[
            "bundle",
            "produce",
            "--totals-only",
            "--balance",
            "1200:EUR:2026-01-05",
            "--state",
            oid,
        ],
    );
    assert_eq!(status, 3, "{}", refused.render());
    assert_eq!(text(data(&refused), "refusal_id"), "FA-REF-148");
    let verified = ok(&fixture.book, &["verify", "accumulator"]);
    assert_eq!(text(data(&verified), "status"), "verified");
    assert_eq!(rows(data(&verified), "states").len(), 2);
    assert_eq!(head(&fixture.book), published);
    let signed_path = fixture.dir.join("retained-source.ckpt");
    ok(
        &fixture.book,
        &[
            "proof",
            "signed-checkpoint",
            "--state",
            oid,
            "--out",
            signed_path.to_str().unwrap(),
        ],
    );
    let signed_bytes = std::fs::read(&signed_path).unwrap();
    let anchor = fa_verify::verify_checkpoint(&signed_bytes, &[key]).unwrap();
    let state_oid: [u8; 32] = unhex(oid).try_into().unwrap();
    assert_eq!(anchor.state_oid, state_oid);
    assert!(anchor.checkpoint.through_seq >= recorded_at.0);
    let mut stranger = key;
    stranger[0] ^= 0x80;
    assert!(fa_verify::verify_checkpoint(&signed_bytes, &[stranger]).is_err());

    let prefix_path = fixture.dir.join("retained-source.prefix");
    let prefix_args = [
        "proof",
        "prefix",
        "--with-record",
        "--state",
        oid,
        "--out",
        prefix_path.to_str().unwrap(),
    ];
    let prefix_export = ok(&fixture.book, &prefix_args);
    let claim = data(&prefix_export).get("claim").unwrap();
    assert_eq!(claim.get("with_record"), Some(&Json::Bool(true)));
    assert_eq!(text(claim, "payload_coverage"), "all_checkpoint_entries");
    let prefix_bytes = std::fs::read(&prefix_path).unwrap();
    let prefix = verify_prefix_with_status(&prefix_bytes, &anchor.checkpoint).unwrap();
    assert_eq!(prefix.record_check, fa_verify::RecordCheck::Recomputed);
    assert_eq!(prefix.prefix.scope, "seq_range_complete");
    let source_leaves = prefix
        .prefix
        .envelopes
        .iter()
        .filter(|leaf| leaf.record_digest == source.entry_digest)
        .collect::<Vec<_>>();
    assert_eq!(source_leaves.len(), 1);
    assert_eq!(source_leaves[0].commit_seq, recorded_at.0);
    let positions = prefix_bytes
        .windows(payload.len())
        .enumerate()
        .filter_map(|(index, bytes)| (bytes == payload).then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(positions.len(), 1, "exact native payload must be preserved");
    assert!(verify_prefix_with_status(&prefix_bytes, &old_anchor.checkpoint).is_err());
    assert!(verify_prefix_with_status(&old_bytes, &anchor.checkpoint).is_err());
    let mut changed_amount = prefix_bytes.clone();
    let amount_offset = payload
        .windows(16)
        .position(|bytes| bytes == i128::MAX.to_le_bytes())
        .unwrap();
    changed_amount[positions[0] + amount_offset] ^= 1;
    assert!(verify_prefix_with_status(&changed_amount, &anchor.checkpoint).is_err());
    assert!(
        verify_prefix_with_status(&prefix_bytes[..prefix_bytes.len() - 1], &anchor.checkpoint)
            .is_err()
    );

    let inclusion_path = fixture.dir.join("retained-source.inclusion");
    let entry_id = format!("{:032x}", source.vid.0);
    ok(
        &fixture.book,
        &[
            "proof",
            "inclusion",
            "--entry",
            &entry_id,
            "--with-record",
            "--state",
            oid,
            "--out",
            inclusion_path.to_str().unwrap(),
        ],
    );
    let inclusion_bytes = std::fs::read(&inclusion_path).unwrap();
    let included = fa_verify::verify_inclusion(&inclusion_bytes, &anchor.checkpoint).unwrap();
    assert_eq!(included.record, fa_verify::RecordCheck::Recomputed);
    assert_eq!(included.envelope.record_digest, source.entry_digest);
    assert_eq!(included.envelope.commit_seq, recorded_at.0);
    assert!(
        inclusion_bytes
            .windows(payload.len())
            .any(|bytes| bytes == payload)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [&signed_path, &prefix_path, &inclusion_path] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    let (status, _) = run(&fixture.book, &prefix_args);
    assert_eq!(
        status, 5,
        "existing source export must never be overwritten"
    );
    assert_eq!(std::fs::read(&prefix_path).unwrap(), prefix_bytes);
    assert_eq!(head(&fixture.book), published);

    for (kind, path) in [("inclusion", &inclusion_path), ("prefix", &prefix_path)] {
        let argv = [
            kind,
            path.to_str().unwrap(),
            "--checkpoint",
            signed_path.to_str().unwrap(),
            "--key",
            key_hex,
            "--json",
        ]
        .map(str::to_string);
        let output = fa_verify::cli::run(&argv, &|path| std::fs::read(path));
        assert_eq!(
            output.exit, 0,
            "{kind}: {}\n{}",
            output.stdout, output.stderr
        );
        let report = json::parse(output.stdout.trim()).unwrap();
        assert_eq!(text(&report, "verdict"), "verified");
        let check = rows(&report, "checks")
            .iter()
            .find(|check| text(check, "check") == kind)
            .unwrap();
        let detail = check.get("detail").unwrap();
        assert_eq!(
            text(
                detail,
                if kind == "prefix" {
                    "record_check"
                } else {
                    "record"
                }
            ),
            "recomputed"
        );
        if kind == "prefix" {
            assert_eq!(
                text(detail, "scope_derivation"),
                "all_prefix_payloads_checked"
            );
        }
    }
    let (status, refusal) = run(&fixture.book, &["tb", "--period", "FY2026-P01"]);
    assert_eq!(status, 3, "{}", refusal.render());
    assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-198");
    assert_eq!(head(&fixture.book), published);
    (published, state_oid)
}

#[test]
fn retained_capacity_refuses_reports_but_preserves_historical_reads_inspection_and_export() {
    for (fitting_net, cached) in [(false, false), (false, true), (true, false), (true, true)] {
        let seed = 0xe7;
        let fixture = Fixture::create(Some(seed));
        fixture.post("retained-safe", "2026-01-05", "1.00", 10);
        let cached_through = cached.then(|| {
            let advanced = ok(
                &fixture.book,
                &["registers", "advance", "--period", "FY2026-P01"],
            );
            integer(data(&advanced), "through")
        });
        let safe = head(&fixture.book);
        let earlier_state = (!fitting_net).then(|| {
            ok(
                &fixture.book,
                &["checkpoint", "create", "--grant", "witness"],
            )
        });
        if fitting_net {
            // The current writer lawfully fills the opposite gross columns.
            // The later injected entry then overflows gross with a fitting net.
            let rate = fixture.rate("retained-opposite", "2026-01-05", 10);
            let intent = fixture.file("opposite.json", &format!(r#"{{"effective_date":"2026-01-05","idempotency_key":"retained-opposite","legs":[{{"side":"credit","account":"1200","amount":"1701411834604692317316873037158841057.27 EUR"}},{{"side":"debit","account":"4000","amount":"1701411834604692317316873037158841057.27 EUR"}}],"fx":{{"law":"SpotClose","rates":["D:{rate}"]}}}}"#));
            ok(
                &fixture.book,
                &["post", "--intent", &intent, "--evidence", &fixture.evidence],
            );
        }
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open(
                &cx.commit(),
                &fixture.book.join("store"),
                db_keys(seed),
            ))
            .unwrap();
        let original = db
            .vertices()
            .unwrap()
            .iter()
            .filter(|row| row.labels.contains(&fa_model::symbols::label::ENTRY))
            .map(|row| {
                fa_model::Entry::decode(
                    &fa_journal::rows::bytes(row, property::FA_PAYLOAD, "retained payload")
                        .unwrap(),
                )
                .unwrap()
            })
            .find(|entry| entry.proposal.idempotency_key == b"retained-safe")
            .unwrap();
        let mut proposal = original.proposal;
        proposal.idempotency_key = b"retained-over-cap".to_vec();
        for leg in &mut proposal.legs {
            leg.amount.mantissa = i128::MAX;
            leg.base_amount.as_mut().unwrap().mantissa = i128::MAX;
        }
        proposal.unit_totals = fa_model::EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        let base = proposal.base_totals.as_mut().unwrap();
        base.debits = i128::MAX;
        base.credits = i128::MAX;
        let vid = fa_model::entry_vid(
            proposal.book_id,
            &proposal.principal_ref.0.to_le_bytes(),
            &proposal.idempotency_key,
        );
        let entry = proposal.seal(Vec::new(), None).unwrap();
        let units = fa_money::UnitRegistry::embedded().unwrap();
        let mut has_leg = WriteBatch::new(relation::HAS_LEG);
        has_leg.create_vertex(
            vid,
            vec![fa_model::symbols::label::ENTRY],
            fa_model::entry_mirrors(&entry).unwrap(),
        );
        let mut posts = WriteBatch::new(relation::POSTS_TO);
        let mut in_unit = WriteBatch::new(relation::IN_UNIT);
        for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
            let ordinal = u16::try_from(ordinal).unwrap();
            let leg_vid = fa_journal::rows::leg_vid(vid, ordinal);
            let mut mirrors =
                fa_model::leg_mirrors(leg, ordinal, entry.proposal.effective_date, &units).unwrap();
            mirrors.push((
                property::APPLIED,
                fa_journal::rows::mantissa_scalar("applied", 0).unwrap(),
            ));
            has_leg.create_vertex(leg_vid, vec![fa_model::symbols::label::LEG], mirrors);
            has_leg.add_edge(
                fa_journal::rows::edge_id(relation::HAS_LEG, vid, leg_vid),
                vid,
                leg_vid,
                vec![(property::ORDINAL, CanonicalScalar::Int(i64::from(ordinal)))],
            );
            posts.add_edge(
                fa_journal::rows::edge_id(relation::POSTS_TO, leg_vid, leg.account_ref),
                leg_vid,
                leg.account_ref,
                Vec::new(),
            );
            let unit = units.get(leg.amount.unit).unwrap();
            let unit_vid = fa_model::unit_vid(
                entry.proposal.book_id,
                &format!("{}@v{}", unit.code, unit.version),
            );
            in_unit.add_edge(
                fa_journal::rows::edge_id(relation::IN_UNIT, leg_vid, unit_vid),
                leg_vid,
                unit_vid,
                Vec::new(),
            );
        }
        let mut in_period = WriteBatch::new(relation::IN_PERIOD);
        let period = fa_model::period_vid("fx-stock-cold", "FY2026-P01");
        in_period.add_edge(
            fa_journal::rows::edge_id(relation::IN_PERIOD, vid, period),
            vid,
            period,
            Vec::new(),
        );
        // Fault-injection of retained source, not a current-writer escape hatch.
        // The native marker assigns recorded time; no timestamp is supplied.
        let mut txn = db.begin(&cx.txn()).unwrap();
        txn.write_ordered(&mut db, vec![has_leg, posts, in_unit, in_period])
            .unwrap();
        runtime.block_on(txn.commit(&mut db, &cx.commit())).unwrap();
        let invalid_head = db.frontier().unwrap();
        let before_rows = db.vertices().unwrap();
        drop(db);

        let mut refusing_commands = vec![
            vec!["tb", "--period", "FY2026-P01"],
            vec!["tb", "--functional", "--period", "FY2026-P01"],
            vec!["verify", "entities", "--period", "FY2026-P01"],
            vec!["registers", "advance", "--period", "FY2026-P01"],
            vec![
                "registers",
                "materialize",
                "--period",
                "FY2026-P01",
                "--yes",
            ],
        ];
        if cached_through.is_none() {
            refusing_commands.push(vec!["verify", "registers", "--period", "FY2026-P01"]);
        }
        for args in refusing_commands {
            let (status, refusal) = run(&fixture.book, &args);
            assert_eq!(status, 3, "{args:?}: {}", refusal.render());
            assert_eq!(text(&refusal, "event"), "error");
            assert_eq!(text(data(&refusal), "refusal_id"), "FA-REF-198");
            assert!(refusal.render().contains(&format!("{:032x}", vid.0)));
            if args.get(1) == Some(&"entities") {
                assert!(
                    refusal.render().contains("entity <default>;"),
                    "{}",
                    refusal.render()
                );
            }
            assert!(
                fa_cli::verbs::registry()
                    .unwrap()
                    .check_line(&refusal.render())
                    .is_ok()
            );
            assert_eq!(head(&fixture.book), i128::from(invalid_head.0));
        }
        if let Some(through) = cached_through {
            // Verification certifies the stored prefix, not an unread head.
            // Preserve that useful read without claiming the invalid tail.
            let verified = ok(
                &fixture.book,
                &["verify", "registers", "--period", "FY2026-P01"],
            );
            assert_eq!(text(&verified, "event"), "registers_verified");
            let periods = rows(data(&verified), "periods");
            assert_eq!(periods.len(), 1);
            let period = &periods[0];
            assert_eq!(period.get("green"), Some(&Json::Bool(true)));
            assert_eq!(period.get("stale"), Some(&Json::Bool(true)));
            assert_eq!(integer(period, "verified_through"), through);
            assert!(through < i128::from(invalid_head.0));
            let unread = before_rows
                .iter()
                .filter(|row| {
                    row.labels.contains(&fa_model::symbols::label::ENTRY)
                        && i128::from(row.created_at.0) > through
                })
                .count();
            assert!(unread > 0);
            assert_eq!(
                integer(period, "lag_entries"),
                i128::try_from(unread).unwrap()
            );
            assert_eq!(text(period, "refold_digest"), text(period, "stored_digest"));
            assert!(!rows(&verified, "warnings").is_empty());
            assert!(!rows(&verified, "next_actions").is_empty());
            assert_eq!(head(&fixture.book), i128::from(invalid_head.0));
        }
        let historic = ok(
            &fixture.book,
            &[
                "tb",
                "--functional",
                "--period",
                "FY2026-P01",
                "--as-known-at",
                &safe.to_string(),
            ],
        );
        assert_eq!(total_debits(&historic), "1.00 USD");
        let source = format!("{:032x}", vid.0);
        ok(&fixture.book, &["entry", "show", &source]);
        let output = fixture.dir.join("retained-source.ndjson");
        let args = [
            "export",
            "ndjson",
            "--period",
            "FY2026-P01",
            "--out",
            output.to_str().unwrap(),
        ];
        if fitting_net {
            let exported = ok(&fixture.book, &args);
            assert_eq!(integer(data(&exported), "entries"), 3);
            let exported_bytes = std::fs::read_to_string(&output).unwrap();
            assert!(
                exported_bytes.contains(&source),
                "retained source must be exported"
            );
        } else {
            // FormatJournal requires representable net balances. Retain this
            // unsupported escape-path boundary, with no truncated output.
            let (status, refused) = run(&fixture.book, &args);
            assert_eq!(status, 5, "{}", refused.render());
            assert_eq!(text(&refused, "event"), "error");
            assert!(!output.exists());
        }
        let reopened = runtime
            .block_on(Database::open(
                &cx.commit(),
                &fixture.book.join("store"),
                db_keys(seed),
            ))
            .unwrap();
        assert_eq!(reopened.frontier().unwrap(), invalid_head);
        assert_eq!(reopened.vertices().unwrap(), before_rows);
        let (retained, recorded_at) = fa_journal::post::read_entry(&reopened, vid)
            .unwrap()
            .unwrap();
        assert_eq!(retained, entry);
        assert_eq!(recorded_at, invalid_head);
        if let Some(earlier_state) = earlier_state {
            let source_row = reopened.vertex(vid).unwrap().unwrap();
            let payload =
                fa_journal::rows::bytes(&source_row, property::FA_PAYLOAD, "source").unwrap();
            drop(reopened);
            let (published, state_oid) = check_retained_source_exports(
                &fixture,
                entry.entry_ref(vid),
                &payload,
                recorded_at,
                &earlier_state,
            );
            let after = runtime
                .block_on(Database::open(
                    &cx.commit(),
                    &fixture.book.join("store"),
                    db_keys(seed),
                ))
                .unwrap();
            assert_eq!(i128::from(after.frontier().unwrap().0), published);
            for row in before_rows {
                let mut current = after.vertex(row.vid).unwrap().unwrap();
                // Explicit checkpoint publication advances only the Book's
                // derived head pointer. Its earlier version remains readable;
                // journal entries and every unrelated property stay exact.
                if row.labels.contains(&fa_model::symbols::label::BOOK) {
                    let mut historical = after.vertex_at(row.vid, invalid_head).unwrap().unwrap();
                    assert_eq!(row.retired_at, None);
                    assert_eq!(
                        historical.retired_at.map(|seq| i128::from(seq.0)),
                        Some(published)
                    );
                    historical.retired_at = None;
                    assert_eq!(historical, row);
                    assert_eq!(
                        fa_journal::rows::bytes(&current, property::ACCUMULATOR_HEAD, "head")
                            .unwrap(),
                        state_oid
                    );
                    assert_eq!(i128::from(current.created_at.0), published);
                    current.created_at = row.created_at;
                    current
                        .props
                        .retain(|(key, _)| *key != property::ACCUMULATOR_HEAD);
                    let mut original = row;
                    original
                        .props
                        .retain(|(key, _)| *key != property::ACCUMULATOR_HEAD);
                    assert_eq!(current, original);
                } else {
                    assert_eq!(current, row);
                }
            }
        }
    }
}
#[path = "fx_stock/portable.rs"]
mod portable;
