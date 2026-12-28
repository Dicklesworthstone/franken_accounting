//! Real-binary litigation productions (fa-6l9, plan §13.2): journaled Bates
//! numbering per matter, the volume a production writes (Concordance DAT,
//! Opticon OPT, natives), redacted listings for governed sources, exact
//! re-runs, and refusals that journal nothing and create no directory.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

fn data(value: &Json) -> &Json {
    value.get("data").expect("robot data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).and_then(Json::as_str).expect(key)
}

fn rows<'a>(value: &'a Json, key: &str) -> &'a [Json] {
    value
        .get(key)
        .and_then(|v| match v {
            Json::Arr(rows) => Some(rows.as_slice()),
            _ => None,
        })
        .expect(key)
}

fn flag(value: &Json, key: &str) -> bool {
    matches!(value.get(key), Some(Json::Bool(true)))
}

fn run(book: &Path, args: &[&str]) -> (i32, Json) {
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .arg("--book")
        .arg(book)
        .args(args)
        .arg("--json")
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{args:?}: {stdout}\n{stderr}");
    let checked = fa_cli::verbs::registry()
        .expect("registry")
        .check_line(lines[0]);
    assert!(checked.is_ok(), "{args:?}: {checked:?}\n{stdout}\n{stderr}");
    (
        output.status.code().expect("exit code"),
        json::parse(lines[0]).expect("robot line"),
    )
}

fn ok(book: &Path, args: &[&str]) -> Json {
    let (status, output) = run(book, args);
    assert_eq!(status, 0, "{args:?}: {}", output.render());
    output
}

fn refused(book: &Path, args: &[&str], exit: i32, id: &str) -> Json {
    let (status, output) = run(book, args);
    assert_eq!(status, exit, "{args:?}: {}", output.render());
    assert_eq!(text(data(&output), "refusal_id"), id, "{}", output.render());
    output
}

fn head(book: &Path) -> String {
    ok(book, &["book", "info"])
        .get("coordinate")
        .and_then(|c| c.get("known_at"))
        .map(Json::render)
        .expect("known_at")
}

struct Fixture {
    dir: PathBuf,
    book: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = loop {
            let dir = std::env::temp_dir().join(format!(
                "fa-production-cli-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&dir) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                created => {
                    created.expect("create the fixture directory");
                    break dir;
                }
            }
        };
        let book = dir.join("book");
        ok(&book, &["book", "create", "--name", "Production"]);
        Self { dir, book }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    fn document(&self, name: &str, body: &str, kind: &str) -> String {
        let mime = if name.ends_with(".csv") {
            "text/csv"
        } else {
            "text/plain"
        };
        let path = self.dir.join(name);
        std::fs::write(&path, body).expect("write source");
        let added = ok(
            &self.book,
            &[
                "document",
                "add",
                path.to_str().expect("utf-8 path"),
                "--kind",
                kind,
                "--mime",
                mime,
                "--grade",
                "HumanUpload",
            ],
        );
        text(data(&added), "oid").to_string()
    }
}

/// `(document, beg, end, assigned)` per produced range.
fn spans(output: &Json) -> Vec<(String, String, String, bool)> {
    rows(data(output), "ranges")
        .iter()
        .map(|r| {
            (
                text(r, "document").to_string(),
                text(r, "beg_bates").to_string(),
                text(r, "end_bates").to_string(),
                flag(r, "assigned"),
            )
        })
        .collect()
}

#[test]
fn a_production_journals_continuing_bates_numbers_and_writes_its_volume() {
    let f = Fixture::new();
    let invoice = f.document("invoice.txt", "INVOICE 1001 for Acme", "Invoice");
    let contract = f.document("contract.txt", "MASTER SERVICES AGREEMENT", "Invoice");
    let order = f.document("order.txt", "STIPULATED PROTECTIVE ORDER", "Invoice");
    let opened = ok(
        &f.book,
        &[
            "production",
            "open",
            "SEC-v-Acme",
            "--bates-prefix",
            "ACME-SEC",
            "--protective-order",
            &order,
        ],
    );
    assert_eq!(text(&opened, "event"), "production_opened");
    let summary = data(&opened).get("production").expect("summary");
    assert_eq!(text(summary, "protective_order"), order);
    assert_eq!(text(summary, "load_file"), "dat");

    let out = f.path("vol-1");
    let first = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "SEC-v-Acme",
            "--document",
            &format!("{invoice}:3:confidential"),
            "--document",
            &contract,
            "--out",
            &out,
        ],
    );
    assert_eq!(text(&first, "event"), "production_recorded");
    assert_eq!(
        spans(&first),
        vec![
            (
                invoice.clone(),
                "ACME-SEC-00000001".into(),
                "ACME-SEC-00000003".into(),
                true
            ),
            (
                contract.clone(),
                "ACME-SEC-00000004".into(),
                "ACME-SEC-00000004".into(),
                true
            ),
        ]
    );
    assert_eq!(text(data(&first), "next_bates"), "ACME-SEC-00000005");
    let dat = std::fs::read_to_string(format!("{out}/VOL001.dat")).expect("dat");
    assert!(dat.contains("ACME-SEC-00000001"), "{dat}");
    assert!(dat.contains("CONFIDENTIAL"), "{dat}");
    assert!(dat.contains(&invoice), "{dat}");
    let opt = std::fs::read_to_string(format!("{out}/VOL001.opt")).expect("opt");
    assert!(opt.contains("ACME-SEC-00000004"), "{opt}");
    assert_eq!(
        std::fs::read(format!("{out}/NATIVES/ACME-SEC-00000001.txt")).expect("native"),
        b"INVOICE 1001 for Acme"
    );
    let files: Vec<&str> = rows(data(&first), "files")
        .iter()
        .map(|f| text(f, "name"))
        .collect();
    assert_eq!(
        files,
        vec![
            "VOL001.dat",
            "VOL001.opt",
            "PRIVILEGE_LOG.md",
            "NATIVES/ACME-SEC-00000001.txt",
            "NATIVES/ACME-SEC-00000004.txt"
        ]
    );

    // The identical command is the recorded production: same numbers, same
    // volume bytes, nothing journaled.
    let before = head(&f.book);
    let again_out = f.path("vol-1-again");
    let again = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "SEC-v-Acme",
            "--document",
            &format!("{invoice}:3:confidential"),
            "--document",
            &contract,
            "--out",
            &again_out,
        ],
    );
    assert!(flag(data(&again), "already_recorded"));
    assert_eq!(spans(&again), spans(&first));
    assert_eq!(
        std::fs::read(format!("{again_out}/VOL001.dat")).expect("dat"),
        dat.as_bytes()
    );
    assert_eq!(head(&f.book), before);

    // A new document continues the numbering; the produced one keeps its range.
    let later = f.document("later.txt", "LATER EMAIL", "Invoice");
    let second = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "SEC-v-Acme",
            "--document",
            &contract,
            "--document",
            &format!("{later}:2"),
            "--out",
            &f.path("vol-2"),
            "--volume",
            "VOL002",
        ],
    );
    assert_eq!(
        spans(&second),
        vec![
            (
                contract.clone(),
                "ACME-SEC-00000004".into(),
                "ACME-SEC-00000004".into(),
                false
            ),
            (
                later.clone(),
                "ACME-SEC-00000005".into(),
                "ACME-SEC-00000006".into(),
                true
            ),
        ]
    );
    assert!(Path::new(&f.path("vol-2")).join("VOL002.opt").exists());

    // A second matter numbers the same document from its own start.
    ok(
        &f.book,
        &[
            "production",
            "open",
            "Doe-v-Acme",
            "--bates-prefix",
            "DOE",
            "--start",
            "500",
        ],
    );
    let doe = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "Doe-v-Acme",
            "--document",
            &format!("{invoice}::aeo"),
            "--out",
            &f.path("doe-1"),
        ],
    );
    assert_eq!(
        spans(&doe),
        vec![(
            invoice.clone(),
            "DOE-00000500".into(),
            "DOE-00000500".into(),
            true
        )]
    );

    let shown = ok(&f.book, &["production", "show", "SEC-v-Acme"]);
    let listed: Vec<(&str, &str)> = rows(data(&shown), "ranges")
        .iter()
        .map(|r| (text(r, "beg_bates"), text(r, "designation")))
        .collect();
    assert_eq!(
        listed,
        vec![
            ("ACME-SEC-00000001", "confidential"),
            ("ACME-SEC-00000004", "none"),
            ("ACME-SEC-00000005", "none"),
        ]
    );
    let all = ok(&f.book, &["production", "list"]);
    let matters: Vec<&str> = rows(data(&all), "productions")
        .iter()
        .map(|p| text(p, "matter"))
        .collect();
    assert_eq!(matters, vec!["SEC-v-Acme", "Doe-v-Acme"]);
    let ranges = ok(&f.book, &["production", "document", &invoice]);
    let per_matter: Vec<(&str, &str)> = rows(data(&ranges), "ranges")
        .iter()
        .map(|r| (text(r, "matter"), text(r, "beg_bates")))
        .collect();
    assert_eq!(
        per_matter,
        vec![
            ("Doe-v-Acme", "DOE-00000500"),
            ("SEC-v-Acme", "ACME-SEC-00000001")
        ]
    );
    let none = ok(&f.book, &["production", "document", &order]);
    assert!(rows(data(&none), "ranges").is_empty());

    // `fa doc show` (plan §13.2): one document's list metadata with its
    // range in every matter, its custody chain and the holds on it; never
    // its bytes.
    let placed = ok(
        &f.book,
        &[
            "document",
            "hold",
            "place",
            "--authority",
            &order,
            "--subject",
            &invoice,
        ],
    );
    let custody = ok(&f.book, &["document", "custody", &invoice]);
    let listed = ok(&f.book, &["document", "list"]);
    let shown = ok(&f.book, &["doc", "show", &invoice]);
    assert_eq!(text(&shown, "event"), "document_shown");
    let doc = data(&shown);
    let row = rows(data(&listed), "documents")
        .iter()
        .find(|d| text(d, "oid") == invoice)
        .expect("the invoice is listed");
    for key in [
        "oid",
        "kind",
        "mime",
        "grade",
        "size",
        "doc_commit",
        "recorded_at",
    ] {
        assert_eq!(doc.get(key), row.get(key), "{key}");
    }
    assert_eq!(rows(doc, "bates"), rows(data(&ranges), "ranges"));
    assert_eq!(rows(doc, "custody"), rows(data(&custody), "events"));
    assert!(!rows(doc, "custody").is_empty());
    assert_eq!(
        rows(doc, "holds")
            .iter()
            .map(|h| h.as_str().expect("a hold vid"))
            .collect::<Vec<_>>(),
        vec![text(data(&placed), "hold_vid")]
    );
    assert!(doc.get("bytes_hex").is_none() && doc.get("text").is_none());
    let unproduced = ok(&f.book, &["document", "show", &order]);
    assert!(rows(data(&unproduced), "bates").is_empty());
    assert!(rows(data(&unproduced), "holds").is_empty());
    // Planted: an oid the book does not hold, and a call without an oid.
    refused(
        &f.book,
        &["document", "show", &"ab".repeat(32)],
        3,
        "FA-REF-081",
    );
    assert_eq!(run(&f.book, &["document", "show"]).0, 2);
    // Show reads the head: a list's known-at selector, or any other
    // document flag, is refused rather than ignored.
    for flag in [["--as-known-at", "1"], ["--kind", "Invoice"]] {
        let mut args = vec!["document", "show", order.as_str()];
        args.extend(flag);
        let (code, out) = run(&f.book, &args);
        assert_eq!(code, 2, "{args:?}: {}", out.render());
    }
}

#[test]
fn a_governed_source_is_listed_redacted_unless_the_producer_reveals_it() {
    let f = Fixture::new();
    let statement = f.document(
        "statement.csv",
        "date,amount,reference\n2026-03-02,100.00,BANK-123\n",
        "BankStatement",
    );
    ok(
        &f.book,
        &["production", "open", "M-1", "--bates-prefix", "M1"],
    );
    // Without a derived view the document cannot be delivered to this
    // reader: refused before any number is journaled.
    let before = head(&f.book);
    let early = f.path("no-view");
    refused(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &statement,
            "--out",
            &early,
        ],
        3,
        "FA-REF-142",
    );
    assert_eq!(head(&f.book), before);
    assert!(!Path::new(&early).exists());
    let shown = ok(&f.book, &["production", "show", "M-1"]);
    assert!(rows(data(&shown), "ranges").is_empty());

    ok(
        &f.book,
        &["document", "redact", &statement, "--grant", "privileged"],
    );
    let out = f.path("redacted");
    let produced = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &statement,
            "--out",
            &out,
        ],
    );
    let range = &rows(data(&produced), "ranges")[0];
    assert!(flag(range, "redacted"), "{}", produced.render());
    assert_eq!(range.get("native"), Some(&Json::Null));
    assert!(!Path::new(&out).join("NATIVES").exists());
    let dat = std::fs::read_to_string(format!("{out}/VOL001.dat")).expect("dat");
    assert!(dat.contains("statement-account-block"), "{dat}");
    assert!(!dat.contains("BANK-123"), "{dat}");
    // The redaction is logged; no claim states its date, so none is shown.
    let logged = rows(data(&produced), "privilege_log");
    assert_eq!(logged.len(), 1, "{}", produced.render());
    assert_eq!(logged[0].get("date"), Some(&Json::Null));
    assert_eq!(text(&logged[0], "bates"), "M1-00000001..=M1-00000001");
    assert!(text(&logged[0], "treatment").starts_with("REDACTED_IN_PART(contract=1"));
    let log = std::fs::read_to_string(format!("{out}/PRIVILEGE_LOG.md")).expect("log");
    assert!(log.contains("| UNSPECIFIED |"), "{log}");
    assert!(!log.contains("1970-01-01"), "{log}");

    // The owner who holds privileged produces the same range with its native.
    let revealed_out = f.path("revealed");
    let revealed = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &statement,
            "--out",
            &revealed_out,
            "--grant",
            "privileged",
        ],
    );
    // The identical request is the recorded production, rendered for a
    // reader who sees the bytes: the same range, now with its native.
    assert!(flag(data(&revealed), "already_recorded"));
    let range = &rows(data(&revealed), "ranges")[0];
    assert!(!flag(range, "redacted"));
    assert_eq!(text(range, "beg_bates"), "M1-00000001");
    assert!(
        std::fs::read_to_string(format!("{revealed_out}/{}", text(range, "native")))
            .expect("native")
            .contains("BANK-123")
    );
}

#[test]
fn refused_productions_journal_nothing_and_create_no_volume() {
    let f = Fixture::new();
    let invoice = f.document("invoice.txt", "INVOICE", "Invoice");
    ok(
        &f.book,
        &["production", "open", "M-1", "--bates-prefix", "M1"],
    );
    ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &format!("{invoice}:2"),
            "--out",
            &f.path("v1"),
        ],
    );
    let before = head(&f.book);

    // An existing directory is refused before anything is journaled.
    let taken = f.path("taken");
    std::fs::create_dir(&taken).expect("taken dir");
    let later = f.document("later.txt", "LATER", "Invoice");
    let before_later = head(&f.book);
    let (status, output) = run(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &later,
            "--out",
            &taken,
        ],
    );
    assert_eq!(status, 2, "{}", output.render());
    assert_eq!(head(&f.book), before_later);
    let shown = ok(&f.book, &["production", "show", "M-1"]);
    assert_eq!(rows(data(&shown), "ranges").len(), 1);

    let cases: Vec<(Vec<String>, i32, &str)> = vec![
        (
            vec![
                "produce".into(),
                "--matter".into(),
                "M-9".into(),
                "--document".into(),
                invoice.clone(),
                "--out".into(),
                f.path("x1"),
            ],
            3,
            "FA-REF-170",
        ),
        (
            vec![
                "produce".into(),
                "--matter".into(),
                "M-1".into(),
                "--document".into(),
                format!("{invoice}:5"),
                "--out".into(),
                f.path("x2"),
            ],
            3,
            "FA-REF-171",
        ),
        (
            vec![
                "produce".into(),
                "--matter".into(),
                "M-1".into(),
                "--document".into(),
                format!("{invoice}::aeo"),
                "--out".into(),
                f.path("x3"),
            ],
            3,
            "FA-REF-171",
        ),
        (
            vec![
                "produce".into(),
                "--matter".into(),
                "M-1".into(),
                "--document".into(),
                "ab".repeat(32),
                "--out".into(),
                f.path("x4"),
            ],
            3,
            "FA-REF-081",
        ),
        (
            vec![
                "production".into(),
                "open".into(),
                "M-1".into(),
                "--bates-prefix".into(),
                "OTHER".into(),
            ],
            6,
            "FA-REF-032",
        ),
        (
            vec!["production".into(), "show".into(), "M-9".into()],
            3,
            "FA-REF-170",
        ),
    ];
    for (args, exit, id) in &cases {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        refused(&f.book, &args, *exit, id);
    }
    for path in ["x1", "x2", "x3", "x4"] {
        assert!(!Path::new(&f.path(path)).exists(), "{path}");
    }
    for args in [
        vec![
            "production",
            "open",
            "M-2",
            "--bates-prefix",
            "M2",
            "--load-file",
            "pdf",
        ],
        vec!["production", "open", "M-2", "--bates-prefix", "M 2"],
        vec![
            "produce",
            "--matter",
            "M-1",
            "--document",
            "nope",
            "--out",
            "unused",
        ],
    ] {
        let (status, output) = run(&f.book, &args);
        assert_eq!(status, 2, "{args:?}: {}", output.render());
    }
    assert_eq!(head(&f.book), before_later);
    assert_ne!(before, before_later, "the later document was recorded");
}

#[test]
fn withheld_documents_and_claims_fill_the_privilege_log_and_are_checked_before_journaling() {
    let f = Fixture::new();
    let invoice = f.document("invoice.txt", "INVOICE 7", "Invoice");
    let memo = f.document("memo.txt", "PRIVILEGED LEGAL MEMO", "Invoice");
    let statement = f.document(
        "statement.csv",
        "date,amount,reference\n2026-03-02,100.00,BANK-9\n",
        "BankStatement",
    );
    ok(
        &f.book,
        &["document", "redact", &statement, "--grant", "privileged"],
    );
    ok(
        &f.book,
        &["production", "open", "M-1", "--bates-prefix", "M1"],
    );
    let claims = f.dir.join("claims.json");
    std::fs::write(
        &claims,
        format!(
            r#"[{{"document": "{memo}", "date": "2026-02-01", "author": "Outside Counsel", "recipients": ["CFO", "GC"], "description": "Legal advice on the March accrual", "basis": "Attorney-client privilege"}},
{{"document": "{statement}", "date": "2026-03-05", "author": "First Bank", "description": "Account statement", "basis": "Account numbers redacted under the protective order"}}]"#
        ),
    )
    .expect("claims");
    let claims = claims.display().to_string();
    let out = f.path("vol");
    let produced = ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &invoice,
            "--document",
            &statement,
            "--withhold",
            &memo,
            "--privilege",
            &claims,
            "--out",
            &out,
        ],
    );
    // The withheld memo is numbered by no range and never produced.
    assert_eq!(
        spans(&produced),
        vec![
            (
                invoice.clone(),
                "M1-00000001".into(),
                "M1-00000001".into(),
                true
            ),
            (
                statement.clone(),
                "M1-00000002".into(),
                "M1-00000002".into(),
                true
            ),
        ]
    );
    let logged = rows(data(&produced), "privilege_log");
    assert_eq!(logged.len(), 2, "{}", produced.render());
    let row = |oid: &str| {
        logged
            .iter()
            .find(|r| text(r, "document") == oid)
            .expect("a privilege row for the document")
    };
    assert_eq!(row(&memo).get("bates"), Some(&Json::Null));
    assert_eq!(text(row(&memo), "treatment"), "WITHHELD_IN_FULL");
    assert_eq!(text(row(&memo), "date"), "2026-02-01");
    assert_eq!(text(row(&statement), "bates"), "M1-00000002..=M1-00000002");
    assert!(text(row(&statement), "treatment").starts_with("REDACTED_IN_PART(contract=1"));
    assert_eq!(text(row(&statement), "author"), "First Bank");
    let log = std::fs::read_to_string(format!("{out}/PRIVILEGE_LOG.md")).expect("log");
    assert!(log.contains("| WITHHELD |"), "{log}");
    assert!(log.contains("Attorney-client privilege"), "{log}");
    assert!(log.contains("CFO; GC"), "{log}");
    assert!(log.contains("2026-03-05"), "{log}");
    let dat = std::fs::read_to_string(format!("{out}/VOL001.dat")).expect("dat");
    assert!(
        !dat.contains(&memo),
        "a withheld document is not in the load file"
    );
    let natives: Vec<String> = std::fs::read_dir(Path::new(&out).join("NATIVES"))
        .expect("natives")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        natives,
        vec!["M1-00000001.txt".to_string()],
        "only the invoice ships bytes"
    );

    // Every bad claim is refused before anything is journaled.
    let before = head(&f.book);
    let unclaimed = f.dir.join("unclaimed.json");
    std::fs::write(&unclaimed, "[]").expect("empty claims");
    let full = f.dir.join("full.json");
    std::fs::write(
        &full,
        format!(
            r#"[{{"document": "{invoice}", "date": "2026-02-01", "author": "A", "description": "D", "basis": "B"}}]"#
        ),
    )
    .expect("claim on a full document");
    let typo = f.dir.join("typo.json");
    std::fs::write(
        &typo,
        format!(
            r#"[{{"document": "{memo}", "date": "2026-02-01", "author": "A", "descripton": "D", "basis": "B"}}]"#
        ),
    )
    .expect("typo claim");
    let later = f.document("later.txt", "LATER", "Invoice");
    let before_later = head(&f.book);
    assert_ne!(before, before_later);
    let refusals: Vec<(Vec<String>, i32)> = vec![
        // withheld without a claim
        (
            vec![
                "--withhold".into(),
                memo.clone(),
                "--privilege".into(),
                unclaimed.display().to_string(),
            ],
            2,
        ),
        // a claim on a document produced in full
        (vec!["--privilege".into(), full.display().to_string()], 2),
        // produced and withheld at once
        (
            vec![
                "--withhold".into(),
                later.clone(),
                "--privilege".into(),
                claims.clone(),
            ],
            2,
        ),
        // an unknown field
        (
            vec![
                "--withhold".into(),
                memo.clone(),
                "--privilege".into(),
                typo.display().to_string(),
            ],
            2,
        ),
    ];
    for (i, (extra, exit)) in refusals.into_iter().enumerate() {
        let out = f.path(&format!("refused-{i}"));
        let mut args = vec![
            "produce".to_string(),
            "--matter".into(),
            "M-1".into(),
            "--document".into(),
            later.clone(),
            "--out".into(),
            out.clone(),
        ];
        args.extend(extra);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (status, output) = run(&f.book, &args);
        assert_eq!(status, exit, "case {i}: {}", output.render());
        assert!(!Path::new(&out).exists(), "case {i}");
    }
    refused(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-1",
            "--document",
            &later,
            "--withhold",
            &"cd".repeat(32),
            "--privilege",
            &claims,
            "--out",
            &f.path("refused-unknown"),
        ],
        3,
        "FA-REF-081",
    );
    assert_eq!(
        head(&f.book),
        before_later,
        "no refused production journaled"
    );
    let shown = ok(&f.book, &["production", "show", "M-1"]);
    assert_eq!(rows(data(&shown), "ranges").len(), 2);
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn a_bundle_production_numbers_the_cited_documents_and_delivers_the_bundle_edrm_and_fre902() {
    let f = Fixture::new();
    let chart = f.dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    )
    .expect("chart");
    ok(
        &f.book,
        &["chart", "import", chart.to_str().expect("utf-8")],
    );
    ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&f.book, &["period", "open", "FY2026-P03"]);
    let lease = f.document("lease.txt", "OFFICE LEASE, MARCH RENT", "Invoice");
    let rent = f.dir.join("rent.json");
    std::fs::write(
        &rent,
        r#"{"effective_date":"2026-03-15","idempotency_key":"rent","legs":[{"side":"debit","account":"6000","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
    )
    .expect("intent");
    ok(
        &f.book,
        &[
            "post",
            "--intent",
            rent.to_str().expect("utf-8"),
            "--evidence",
            &lease,
        ],
    );
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    ok(
        &f.book,
        &[
            "production",
            "open",
            "M-B",
            "--bates-prefix",
            "MB",
            "--load-file",
            "both",
        ],
    );
    let before = head(&f.book);

    // EDRM binds a bundle digest: a document-named production of this matter
    // is refused, and so is naming documents beside --bundle.
    for args in [
        vec![
            "produce",
            "--matter",
            "M-B",
            "--document",
            lease.as_str(),
            "--out",
            "unused-1",
        ],
        vec![
            "produce",
            "--matter",
            "M-B",
            "--bundle",
            "--document",
            lease.as_str(),
            "--out",
            "unused-2",
        ],
        vec![
            "produce",
            "--matter",
            "M-B",
            "--account",
            "1000",
            "--out",
            "unused-3",
        ],
    ] {
        let (status, output) = run(&f.book, &args);
        assert_eq!(status, 2, "{args:?}: {}", output.render());
    }
    assert_eq!(head(&f.book), before);

    let out = f.path("bundle-vol");
    let produced = ok(
        &f.book,
        &["produce", "--matter", "M-B", "--bundle", "--out", &out],
    );
    assert_eq!(
        spans(&produced),
        vec![(
            lease.clone(),
            "MB-00000001".into(),
            "MB-00000001".into(),
            true
        )],
        "the one document the in-scope entry cites"
    );
    let files: Vec<&str> = rows(data(&produced), "files")
        .iter()
        .map(|f| text(f, "name"))
        .collect();
    assert_eq!(
        files,
        vec![
            "VOL001.dat",
            "VOL001.opt",
            "VOL001.xml",
            "PRIVILEGE_LOG.md",
            "VOL001.fab",
            "VOL001.receipt",
            "FRE902_DECLARATION.md",
            "FRE902_VERIFICATION.md",
            "FRE902_NOTICE.md",
            "NATIVES/MB-00000001.txt",
        ]
    );
    let bundle = data(&produced).get("bundle").expect("bundle");
    let digest = text(bundle, "digest");
    let key: [u8; 32] = unhex(text(bundle, "checkpoint_public_key"))
        .try_into()
        .expect("32-byte key");
    assert!(text(bundle, "verify").starts_with("fa-verify bundle "));
    let fab = std::fs::read(format!("{out}/VOL001.fab")).expect("bundle");
    let receipt = std::fs::read(format!("{out}/VOL001.receipt")).expect("receipt");
    let report =
        fa_verify::verify_bundle(&fab, &[key], Some(&receipt)).expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert!(report.receipt.is_some(), "the receipt verified");
    assert_eq!(fa_verify::blake3::hex(&report.digest), digest);
    let edrm = std::fs::read_to_string(format!("{out}/VOL001.xml")).expect("edrm");
    assert!(
        edrm.contains(&format!("BundleDigestBlake3=\"{digest}\"")),
        "{edrm}"
    );
    assert!(edrm.contains("MB-00000001"), "{edrm}");
    let declaration =
        std::fs::read_to_string(format!("{out}/FRE902_DECLARATION.md")).expect("declaration");
    assert!(declaration.contains(digest), "{declaration}");
    assert!(declaration.contains("MB-00000001"), "{declaration}");
    assert!(declaration.contains("M-B"), "{declaration}");
    assert!(
        declaration.contains(
            "| Document OID | Kind | BLAKE3 Commitment (`doc_commit`) | Matter Bates Range |"
        ),
        "{declaration}"
    );
    let doc_row = declaration
        .lines()
        .find(|line| line.starts_with(&format!("| `{lease}` |")))
        .expect("declaration Section 2 row for produced lease document");
    let cells: Vec<&str> = doc_row
        .split('|')
        .map(str::trim)
        .filter(|cell| !cell.is_empty())
        .collect();
    assert_eq!(cells.len(), 4, "{doc_row}");
    let declared_kind = cells[1].trim_matches('`');
    let declared_commit = cells[2].trim_matches('`');
    let native_path = format!("{out}/NATIVES/MB-00000001.txt");
    assert_eq!(
        std::fs::read(&native_path).expect("native"),
        b"OFFICE LEASE, MARCH RENT"
    );
    let verify_ok = fa_verify::cli::run(
        &[
            "doc-commit".into(),
            native_path.clone(),
            "--kind".into(),
            declared_kind.into(),
            "--expect".into(),
            declared_commit.into(),
            "--json".into(),
        ],
        &|p| std::fs::read(p),
    );
    assert_eq!(
        verify_ok.exit,
        fa_verify::cli::EXIT_VERIFIED,
        "{}",
        verify_ok.stdout
    );
    let tampered_path = format!("{out}/tampered-native.txt");
    let mut tampered = std::fs::read(&native_path).expect("native");
    tampered[0] ^= 0x01;
    std::fs::write(&tampered_path, &tampered).expect("write tampered native");
    let verify_tampered = fa_verify::cli::run(
        &[
            "doc-commit".into(),
            tampered_path,
            "--kind".into(),
            declared_kind.into(),
            "--expect".into(),
            declared_commit.into(),
            "--json".into(),
        ],
        &|p| std::fs::read(p),
    );
    assert_eq!(
        verify_tampered.exit,
        fa_verify::cli::EXIT_FAILED,
        "{}",
        verify_tampered.stdout
    );

    // The identical production is its recorded outcome; the bundle is the
    // same bytes.
    let after = head(&f.book);
    let again_out = f.path("bundle-vol-again");
    let again = ok(
        &f.book,
        &[
            "produce", "--matter", "M-B", "--bundle", "--out", &again_out,
        ],
    );
    assert!(flag(data(&again), "already_recorded"));
    assert_eq!(spans(&again), spans(&produced));
    assert_eq!(
        std::fs::read(format!("{again_out}/VOL001.fab")).expect("bundle"),
        fab
    );
    assert_eq!(head(&f.book), after);

    // A withheld cited document never rides the bundle.
    let claims = f.dir.join("claims.json");
    std::fs::write(
        &claims,
        format!(
            r#"[{{"document": "{lease}", "date": "2026-03-01", "author": "Landlord", "description": "Lease", "basis": "Work product"}}]"#
        ),
    )
    .expect("claims");
    let inline_out = f.path("inline-withheld");
    let (status, output) = run(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-B",
            "--bundle",
            "--inline-documents",
            "--withhold",
            &lease,
            "--privilege",
            claims.to_str().expect("utf-8"),
            "--out",
            &inline_out,
        ],
    );
    assert_eq!(status, 2, "{}", output.render());
    assert!(!Path::new(&inline_out).exists());
    // Withholding every cited document leaves nothing to number.
    let (status, output) = run(
        &f.book,
        &[
            "produce",
            "--matter",
            "M-B",
            "--bundle",
            "--withhold",
            &lease,
            "--privilege",
            claims.to_str().expect("utf-8"),
            "--out",
            &f.path("nothing"),
        ],
    );
    assert_eq!(status, 2, "{}", output.render());
    assert_eq!(head(&f.book), after);
}

/// This host's UTC day, as `fa sweep now` reads it.
fn today() -> fa_time::DateDay {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970");
    fa_time::DateDay(i32::try_from(since.as_secs() / 86_400).expect("a day"))
}

/// The number `row` states in the certification's table of counts, if the
/// table has the row.
fn count(certification: &str, row: &str) -> Option<u64> {
    let start = format!("| {row} | ");
    certification
        .lines()
        .find_map(|line| line.strip_prefix(&start))?
        .trim_end_matches(" |")
        .parse()
        .ok()
}

/// fa-r8zg.46: a volume holds the unsigned FRE 902(11) certification, and an
/// outsider with the volume alone recomputes it: `fa-verify` runs the printed
/// command in a folder without the book. One changed count does not pass. A
/// production without the records has no such page.
#[test]
fn a_bundle_production_certifies_when_its_records_were_made_and_an_outsider_recomputes_it() {
    let f = Fixture::new();
    let chart = f.dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"},{"code":"6100","name":"Fees","type":"Expense","unit":"USD"}]}"#,
    )
    .expect("chart");
    ok(
        &f.book,
        &["chart", "import", chart.to_str().expect("utf-8")],
    );
    let today = today();
    ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
    if today.year() != 2026 {
        let year = today.year().to_string();
        ok(&f.book, &["period", "create", "--fiscal-year", &year]);
    }
    let month = format!("FY{}-P{:02}", today.year(), today.month());
    for period in ["FY2026-P03", month.as_str()] {
        ok(&f.book, &["period", "open", period]);
    }
    ok(
        &f.book,
        &[
            "principal",
            "register",
            "--name",
            "bot",
            "--kind",
            "agent",
            "--program",
            "fa-bot",
            "--model-family",
            "claude-4",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    let lease = f.document("lease.txt", "OFFICE LEASE, MARCH RENT", "Invoice");
    let fee = f.document("fee.txt", "BANK FEE ADVICE", "Invoice");
    let memo = f.document("memo.txt", "COUNSEL ON THE FEE DISPUTE", "Invoice");
    let post = |key: &str, date: &str, account: &str, amount: &str, document: &str, by: &[&str]| {
        let intent = f.dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"effective_date":"{date}","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{account}","amount":"{amount}"}},{{"side":"credit","account":"1000","amount":"{amount}"}}]}}"#
            ),
        )
        .expect("intent");
        let mut args = vec![
            "post",
            "--intent",
            intent.to_str().expect("utf-8"),
            "--evidence",
            document,
        ];
        args.extend(by);
        text(data(&ok(&f.book, &args)), "vid").to_string()
    };
    let day = today.render();
    let late = post("rent", "2026-03-15", "6000", "100.00 USD", &lease, &[]);
    let by_agent = post("fee", &day, "6100", "7.00 USD", &fee, &["--as", "bot"]);
    let privileged = post("advice", &day, "6100", "900.00 USD", &memo, &[]);
    // The host's clock, recorded after the three entries.
    ok(&f.book, &["sweep", "now"]);
    ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    ok(
        &f.book,
        &["production", "open", "M-C", "--bates-prefix", "MC"],
    );
    let claims = f.dir.join("claims.json");
    std::fs::write(
        &claims,
        format!(
            r#"[{{"document": "{memo}", "date": "2026-12-01", "author": "Outside Counsel", "description": "Legal advice", "basis": "Attorney-client privilege"}}]"#
        ),
    )
    .expect("claims");
    let claims = claims.display().to_string();
    let produce = |out: &str, more: &[&str]| {
        let mut args = vec![
            "produce",
            "--matter",
            "M-C",
            "--bundle",
            "--withhold",
            &memo,
            "--privilege",
            &claims,
            "--out",
            out,
        ];
        args.extend(more);
        run(&f.book, &args)
    };

    // A review is a person and a day, it is about a certification, and that
    // is made with a bundle. A `<` in the page could hide the facts below it.
    let before = head(&f.book);
    for more in [
        vec!["--counsel", "R. Alvarez"],
        vec!["--reviewed-on", "2026-12-01"],
        vec!["--counsel", "R. Alvarez", "--reviewed-on", "last week"],
        vec!["--counsel", " ", "--reviewed-on", "2026-12-01"],
        vec!["--counsel", "<!-- R", "--reviewed-on", "2026-12-01"],
    ] {
        let mut args = vec!["--with-recording-facts"];
        args.extend(more);
        let (status, output) = produce(&f.path("refused"), &args);
        assert_eq!(status, 2, "{args:?}: {}", output.render());
    }
    let (status, output) = produce(
        &f.path("refused"),
        &["--counsel", "R. Alvarez", "--reviewed-on", "2026-12-01"],
    );
    assert_eq!(status, 2, "{}", output.render());
    assert!(
        output.render().contains("add --with-recording-facts"),
        "{}",
        output.render()
    );
    for more in [
        vec!["--with-recording-facts"],
        vec!["--counsel", "R. Alvarez", "--reviewed-on", "2026-12-01"],
    ] {
        let refused = f.path("refused");
        let mut args = vec!["produce", "--matter", "M-C", "--document", &lease];
        args.extend(["--out", refused.as_str()]);
        args.extend(more);
        let (status, output) = run(&f.book, &args);
        assert_eq!(status, 2, "{}", output.render());
        assert!(output.render().contains("--bundle"), "{}", output.render());
    }
    assert_eq!(head(&f.book), before, "no refused production journaled");
    assert!(!Path::new(&f.path("refused")).exists());

    let out = f.path("certified");
    let (status, produced) = produce(
        &out,
        &[
            "--with-recording-facts",
            "--counsel",
            "R. Alvarez",
            "--reviewed-on",
            "2026-12-01",
        ],
    );
    assert_eq!(status, 0, "{}", produced.render());
    let bundle = data(&produced).get("bundle").expect("bundle");
    let stated = bundle.get("certification").expect("certification");
    assert_eq!(text(stated, "file"), "FRE902_11_CERTIFICATION.md");
    assert_eq!(text(stated, "counsel"), "R. Alvarez");
    assert_eq!(text(stated, "reviewed_on"), "2026-12-01");
    let certification =
        std::fs::read_to_string(format!("{out}/FRE902_11_CERTIFICATION.md")).expect("template");
    for (field, row, expected) in [
        ("entries", "Total in-scope entries", 3),
        ("withheld", "Privileged entries withheld", 1),
        ("before_effective_date", "Recorded before effective date", 0),
        ("within_1_day", "Recorded within 1 day of effective date", 1),
        ("late", "Recorded more than 30 days after effective date", 1),
        ("no_clock_evidence", "No clock evidence (delay unknown)", 0),
        ("unknown_principal", "Principal kind: unknown kind", 1),
        ("agent_made", "Weak items: agent-made", 1),
        ("asserted", "Weak items: manual assertion", 0),
    ] {
        assert_eq!(
            stated.get(field),
            Some(&Json::Int(i128::from(expected))),
            "{field}: {}",
            stated.render()
        );
        assert_eq!(
            count(&certification, row),
            Some(expected),
            "{row}:\n{certification}"
        );
    }
    assert!(certification.contains("reviewed by R. Alvarez on 2026-12-01"));
    assert!(certification.contains("Signature: `____"), "never signed");
    assert!(certification.contains(&late) && certification.contains(&by_agent));
    assert!(
        !certification.contains(&privileged),
        "an entry that cites a withheld document is counted, not described"
    );

    // The recipient: three files in a folder of their own, and the command
    // the production printed.
    let outside = f.dir.join("outside");
    std::fs::create_dir(&outside).expect("the recipient's folder");
    for name in ["VOL001.fab", "VOL001.receipt", "FRE902_11_CERTIFICATION.md"] {
        std::fs::copy(format!("{out}/{name}"), outside.join(name)).expect("deliver");
    }
    // Its file names are quoted for a shell; none of them holds a space here.
    let printed = text(bundle, "verify");
    assert!(
        printed.ends_with(&format!(
            " --certification '{out}/FRE902_11_CERTIFICATION.md'"
        )),
        "{printed}"
    );
    let printed = printed.replace(&format!("{out}/"), "").replace('\'', "");
    let words: Vec<&str> = printed.split_whitespace().collect();
    assert_eq!(words[0], "fa-verify");
    assert_eq!(
        words[words.len() - 2..],
        ["--certification", "FRE902_11_CERTIFICATION.md"]
    );
    let check = |args: &[&str], expected: i32| {
        let result = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .current_dir(&outside)
            .env_clear()
            .args(args)
            .arg("--json")
            .output()
            .expect("run fa-verify");
        assert_eq!(result.status.code(), Some(expected), "{result:?}");
        String::from_utf8(result.stdout).expect("utf-8")
    };
    let verified = check(&words[1..], 0);
    for name in ["identity", "withheld", "counts", "schedule", "custody"] {
        let name = format!("certification_{name}");
        assert!(verified.contains(&name), "{name}: {verified}");
    }
    let altered = certification.replace(
        "| Weak items: agent-made | 1 |",
        "| Weak items: agent-made | 0 |",
    );
    assert_ne!(altered, certification);
    std::fs::write(outside.join("altered.md"), &altered).expect("alter");
    let mut against_altered = words[1..].to_vec();
    *against_altered.last_mut().expect("the certification") = "altered.md";
    check(&against_altered, 8);

    // Without the switch there is no certification, and fa-verify passes none
    // against a bundle that lacks the records.
    let plain_out = f.path("plain");
    let (status, plain) = produce(&plain_out, &[]);
    assert_eq!(status, 0, "{}", plain.render());
    let bundle = data(&plain).get("bundle").expect("bundle");
    assert_eq!(bundle.get("certification"), Some(&Json::Null));
    assert!(!text(bundle, "verify").contains("--certification"));
    assert!(!Path::new(&format!("{plain_out}/FRE902_11_CERTIFICATION.md")).exists());
    std::fs::copy(format!("{plain_out}/VOL001.fab"), outside.join("plain.fab")).expect("deliver");
    let key = text(bundle, "checkpoint_public_key");
    let without = ["bundle", "plain.fab", "--key", key];
    check(&without, 0);
    let mut asked = without.to_vec();
    asked.extend(["--certification", "FRE902_11_CERTIFICATION.md"]);
    let unjudged = check(&asked, 8);
    assert!(unjudged.contains("--with-recording-facts"), "{unjudged}");
}

#[test]
fn exhibit_mark_journals_attestation() {
    let f = Fixture::new();
    let invoice = f.document("invoice.txt", "INVOICE 2042", "Invoice");
    let contract = f.document("contract.txt", "CONTRACT 2042", "Invoice");

    // Marking in an unknown matter refuses before journaling anything.
    refused(
        &f.book,
        &[
            "exhibit",
            "mark",
            &invoice,
            "--label",
            "Px-12",
            "--matter",
            "SEC-2026-0042",
        ],
        3,
        "FA-REF-170",
    );

    ok(
        &f.book,
        &[
            "production",
            "open",
            "SEC-2026-0042",
            "--bates-prefix",
            "ACME-SEC",
        ],
    );

    let marked = ok(
        &f.book,
        &[
            "exhibit",
            "mark",
            &invoice,
            "--label",
            "Px-12",
            "--matter",
            "SEC-2026-0042",
        ],
    );
    assert_eq!(text(&marked, "event"), "exhibit_marked");
    assert_eq!(text(data(&marked), "matter"), "SEC-2026-0042");
    assert_eq!(text(data(&marked), "document"), invoice);
    assert_eq!(text(data(&marked), "label"), "Px-12");
    assert!(!flag(data(&marked), "already_recorded"));

    // Repeating the identical exhibit mark is idempotent and writes nothing.
    let before = head(&f.book);
    let again = ok(
        &f.book,
        &[
            "exhibit",
            "mark",
            &invoice,
            "--label",
            "Px-12",
            "--matter",
            "SEC-2026-0042",
        ],
    );
    assert!(flag(data(&again), "already_recorded"));
    assert_eq!(
        text(data(&again), "attestation"),
        text(data(&marked), "attestation")
    );
    assert_eq!(head(&f.book), before);

    // Marking a different document with the same exhibit label in the same matter is refused (FA-REF-032).
    refused(
        &f.book,
        &[
            "exhibit",
            "mark",
            &contract,
            "--label",
            "Px-12",
            "--matter",
            "SEC-2026-0042",
        ],
        6,
        "FA-REF-032",
    );

    // `fa production show` displays the journaled exhibit mark attestation.
    let shown = ok(&f.book, &["production", "show", "SEC-2026-0042"]);
    let exhibits = rows(data(&shown), "exhibits");
    assert_eq!(exhibits.len(), 1);
    assert_eq!(text(&exhibits[0], "label"), "Px-12");
    assert_eq!(text(&exhibits[0], "document"), invoice);
    assert_eq!(
        text(&exhibits[0], "attestation"),
        text(data(&marked), "attestation")
    );

    // Producing the marked document includes its exhibit label in the Concordance DAT load file.
    let out = f.path("vol-exhibit");
    ok(
        &f.book,
        &[
            "produce",
            "--matter",
            "SEC-2026-0042",
            "--document",
            &invoice,
            "--out",
            &out,
        ],
    );
    let dat = std::fs::read_to_string(format!("{out}/VOL001.dat")).expect("dat");
    assert!(dat.contains("Px-12"), "{dat}");
}

#[test]
fn produce_refuses_requires_dry_run_pre_stamp_without_access_or_file_read() {
    let f = Fixture::new();
    let invoice = f.document("invoice.txt", "Invoice body for dry-run guard", "Invoice");
    ok(
        &f.book,
        &[
            "production",
            "open",
            "SEC-2026-DRYRUN",
            "--bates-prefix",
            "ACME",
        ],
    );
    let token = f.path("dry-run-producer.token");
    ok(
        &f.book,
        &[
            "capability",
            "issue",
            "--holder",
            "dry-run-producer",
            "--profile",
            "human",
            "--op",
            "read",
            "--grant",
            "read",
            "--op",
            "produce",
            "--grant",
            "produce",
            "--requires-dry-run",
            "--grant",
            "issue_capability",
            "--out",
            &token,
        ],
    );

    std::fs::write(f.dir.join("malformed-privilege.json"), "not-valid-json{{{").unwrap();
    let before_head = head(&f.book);
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .arg("--book")
        .arg(&f.book)
        .args([
            "--token",
            &token,
            "produce",
            "--matter",
            "SEC-2026-DRYRUN",
            "--document",
            &invoice,
            "--privilege",
            "malformed-privilege.json",
            "--out",
            "vol-dryrun-blocked",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "{stdout}");
    let line = json::parse(lines[0]).expect("robot line");
    assert_eq!(output.status.code(), Some(7), "{}", line.render());
    assert_eq!(
        line.get("coordinate"),
        Some(&Json::Null),
        "refused produce leaked book/HEAD coordinate: {}",
        line.render()
    );
    assert_eq!(
        head(&f.book),
        before_head,
        "refused produce committed spurious AccessEvent"
    );
    assert!(
        !f.dir.join("vol-dryrun-blocked").exists(),
        "refused produce must not create --out directory"
    );
}

#[test]
fn an_older_checkpoint_refuses_a_totals_only_balance_and_names_the_next_step() {
    let f = Fixture::new();
    let chart = f.path("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[
            {"code":"1000","name":"Operating Cash","type":"Asset","unit":"USD"},
            {"code":"3000","name":"Owner Equity","type":"Equity","unit":"USD"},
            {"code":"4000","name":"Secret Revenue Account","type":"Revenue","unit":"USD"}
        ]}"#,
    )
    .expect("write chart");
    ok(&f.book, &["chart", "import", &chart]);
    ok(&f.book, &["period", "create", "--fiscal-year", "2026"]);
    ok(&f.book, &["period", "open", "FY2026-P01"]);
    let ev = f.document(
        "voucher.txt",
        "Source voucher for cash postings.",
        "Invoice",
    );
    let p1 = f.path("p1.json");
    std::fs::write(
        &p1,
        r#"{"effective_date":"2026-01-10","idempotency_key":"tot-1","legs":[{"side":"debit","account":"1000","amount":"500.00 USD"},{"side":"credit","account":"3000","amount":"500.00 USD"}]}"#,
    )
    .unwrap();
    ok(&f.book, &["post", "--intent", &p1, "--evidence", &ev]);
    let p2 = f.path("p2.json");
    std::fs::write(
        &p2,
        r#"{"effective_date":"2026-01-15","idempotency_key":"tot-2","legs":[{"side":"debit","account":"1000","amount":"125.00 USD"},{"side":"credit","account":"4000","amount":"125.00 USD"}]}"#,
    )
    .unwrap();
    ok(&f.book, &["post", "--intent", &p2, "--evidence", &ev]);

    // Plant a genuine legacy minor-0 checkpoint (without totals_index_root)
    // directly via fa-notary, simulating a book checkpointed before minor 1.
    let minor0_oid_hex = {
        fn parse_hex32(line: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (dst, pair) in out
                .iter_mut()
                .zip(line.trim().as_bytes().as_chunks::<2>().0)
            {
                *dst = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            }
            out
        }
        fn blake3_compress_1block(cv: [u32; 8], msg: &[u8], flags: u32) -> [u32; 8] {
            const IV: [u32; 8] = [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ];
            const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
            let mut block = [0u8; 64];
            block[..msg.len()].copy_from_slice(msg);
            let mut m = [0u32; 16];
            for (dst, chunk) in m.iter_mut().zip(block.as_chunks::<4>().0) {
                *dst = u32::from_le_bytes(*chunk);
            }
            let mut s = [
                cv[0],
                cv[1],
                cv[2],
                cv[3],
                cv[4],
                cv[5],
                cv[6],
                cv[7],
                IV[0],
                IV[1],
                IV[2],
                IV[3],
                0,
                0,
                msg.len() as u32,
                flags,
            ];
            let g = |s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
                s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
                s[d] = (s[d] ^ s[a]).rotate_right(16);
                s[c] = s[c].wrapping_add(s[d]);
                s[b] = (s[b] ^ s[c]).rotate_right(12);
                s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
                s[d] = (s[d] ^ s[a]).rotate_right(8);
                s[c] = s[c].wrapping_add(s[d]);
                s[b] = (s[b] ^ s[c]).rotate_right(7);
            };
            for round in 0..7 {
                g(&mut s, 0, 4, 8, 12, m[0], m[1]);
                g(&mut s, 1, 5, 9, 13, m[2], m[3]);
                g(&mut s, 2, 6, 10, 14, m[4], m[5]);
                g(&mut s, 3, 7, 11, 15, m[6], m[7]);
                g(&mut s, 0, 5, 10, 15, m[8], m[9]);
                g(&mut s, 1, 6, 11, 12, m[10], m[11]);
                g(&mut s, 2, 7, 8, 13, m[12], m[13]);
                g(&mut s, 3, 4, 9, 14, m[14], m[15]);
                if round < 6 {
                    let mut next = [0u32; 16];
                    for (i, &p) in PERM.iter().enumerate() {
                        next[i] = m[p];
                    }
                    m = next;
                }
            }
            let mut out = [0u32; 8];
            for i in 0..8 {
                out[i] = s[i] ^ s[i + 8];
            }
            out
        }
        fn blake3_derive_key(context: &str, material: &[u8]) -> [u8; 32] {
            const IV: [u32; 8] = [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ];
            let ctx_cv = blake3_compress_1block(IV, context.as_bytes(), 1 | 2 | 8 | 32);
            let key_cv = blake3_compress_1block(ctx_cv, material, 1 | 2 | 8 | 64);
            let mut out = [0u8; 32];
            for (dst, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(key_cv) {
                *dst = w.to_le_bytes();
            }
            out
        }

        let keys_text = std::fs::read_to_string(f.book.join("book.keys")).expect("read book.keys");
        let key_lines: Vec<&str> = keys_text.lines().filter(|l| !l.trim().is_empty()).collect();
        let k_oid = parse_hex32(key_lines[0]);
        let namespace = parse_hex32(key_lines[1]);
        let dek = parse_hex32(key_lines[2]);
        let mut mat = [0u8; 64];
        mat[..32].copy_from_slice(&k_oid);
        mat[32..].copy_from_slice(&namespace);
        let seed = blake3_derive_key("fa:checkpoint-signing-seed:v1", &mat);
        let signer = fa_notary::SigningKey::from_seed(&seed);
        let seal_key = fa_model::SealKey(blake3_derive_key("fa:erasable:book:v1", &dek));

        // Cross-check signer matches Book's own checkpoint public key before planting.
        {
            let loaded_keys = fa::BookKeys::load(&f.book.join("book.keys")).expect("load keys");
            let opened =
                fa::Book::open_dir(&f.book, loaded_keys, fa::Entropy::production()).expect("open");
            assert_eq!(signer.public_key(), opened.checkpoint_public_key());
        }

        let rt = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = rt.request_cx_with_budget(asupersync::Budget::INFINITE);
        let cx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
        let db_keys = fgdb::DatabaseKeys::new(
            k_oid,
            fgdb_types::ids::DatabaseSecurityNamespaceId(namespace),
            dek,
        );
        let mut db = rt
            .block_on(fgdb::Database::open(
                &cx.commit(),
                &f.book.join("store"),
                db_keys,
            ))
            .expect("open book store");
        let spec = fa_journal::genesis::read_book_spec(&db)
            .expect("read spec")
            .expect("book spec present");
        let book_ctx = fa_journal::BookContext {
            book_id: spec.book_id,
            calendar: spec.calendar,
            units: fa_money::UnitRegistry::embedded().unwrap(),
            seal_key,
            symbols: fa_model::SymbolTable::compiled(),
        };
        let cp = rt
            .block_on(fa_notary::checkpoint(&mut db, &cx, &book_ctx, &signer))
            .expect("legacy minor-0 checkpoint kernel")
            .expect("legacy minor-0 checkpoint admitted");
        assert!(cp.checkpoint.checkpoint.body.totals_index_root.is_none());
        cp.stored
            .oid
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };

    // 1. Requesting `--totals-only` against the minor-0 checkpoint MUST be
    //    refused (exit 3) and explicitly name `fa checkpoint` as the next step!
    let err = refused(
        &f.book,
        &[
            "bundle",
            "produce",
            "--totals-only",
            "--balance",
            "1000:USD:2026-01-31",
            "--state",
            &minor0_oid_hex,
        ],
        3,
        fa_notary::code::CHECKPOINT_NO_TOTALS_INDEX,
    );
    let msg = text(data(&err), "message");
    let fix = text(data(&err), "fix");
    assert!(msg.contains("minor 0"), "{msg}");
    assert!(
        fix.contains("fa checkpoint"),
        "refusal fix must name the next step (`fa checkpoint`): {fix}"
    );

    // 2. Following the refusal's next step: create a new minor-1 checkpoint.
    let new_cp = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let minor1_oid = text(data(&new_cp), "oid").to_string();
    assert_ne!(minor1_oid, minor0_oid_hex);

    // Both the older minor-0 checkpoint and the new minor-1 checkpoint verify cleanly!
    let acc_v = ok(&f.book, &["verify", "accumulator"]);
    assert_eq!(text(data(&acc_v), "status"), "verified");
    assert_eq!(rows(data(&acc_v), "states").len(), 2);

    // 3. No clock record precedes that checkpoint, so nothing in it shows that
    //    the day is over. A recipient would reject the bundle: the producer
    //    refuses first, writes no file and names the way there.
    let out_bundle = f.path("totals-1000.fab");
    let out_receipt = f.path("totals-1000.receipt");
    let not_over = |balance: &str, state: &str| {
        let err = refused(
            &f.book,
            &[
                "bundle",
                "produce",
                "--totals-only",
                "--balance",
                balance,
                "--state",
                state,
                "--out",
                &out_bundle,
                "--receipt-out",
                &out_receipt,
            ],
            3,
            fa_notary::code::TOTALS_DAY_NOT_OVER,
        );
        assert!(!std::path::Path::new(&out_bundle).exists());
        assert!(!std::path::Path::new(&out_receipt).exists());
        (
            text(data(&err), "message").to_string(),
            text(data(&err), "fix").to_string(),
        )
    };
    let (msg, fix) = not_over("1000:USD:2026-01-31", &minor1_oid);
    assert!(msg.contains("2026-01-31"), "{msg}");
    assert!(msg.contains("no clock record precedes"), "{msg}");
    assert!(
        fix.contains("`fa sweep now`") && fix.contains("`fa checkpoint create --grant witness`"),
        "{fix}"
    );

    // Following it: record the clock, then sign a checkpoint that carries it.
    ok(&f.book, &["sweep", "now"]);
    let clocked_cp = ok(&f.book, &["checkpoint", "create", "--grant", "witness"]);
    let clocked_oid = text(data(&clocked_cp), "oid").to_string();
    // The record speaks for the days it lies behind, never for one to come.
    let (msg, _) = not_over("1000:USD:2099-01-31", &clocked_oid);
    assert!(
        msg.contains("2099-01-31") && msg.contains("the last clock record"),
        "{msg}"
    );

    // 4. Produce the totals-only bundle against that checkpoint and verify it
    //    offline with standalone `fa-verify`, proving zero out-of-scope
    //    accounts/text appear in the bundle bytes!
    let produced = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--totals-only",
            "--balance",
            "1000:USD:2026-01-31",
            "--state",
            &clocked_oid,
            "--out",
            &out_bundle,
            "--receipt-out",
            &out_receipt,
        ],
    );
    assert_eq!(text(data(&produced), "scope"), "totals_only");
    let pk_hex = text(data(&produced), "checkpoint_public_key");
    let pk_bytes: [u8; 32] = pk_hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();

    let bundle_bytes = std::fs::read(&out_bundle).expect("read totals bundle");
    // Out-of-scope account codes/names must NEVER leak into totals-only bundle bytes!
    assert!(
        !bundle_bytes
            .windows(b"Secret Revenue Account".len())
            .any(|w| w == b"Secret Revenue Account"),
        "out-of-scope account name leaked into totals-only bundle"
    );

    let balance_of = |bundle_bytes: &[u8]| {
        fa_verify::totals::verify_totals_bundle(
            bundle_bytes,
            &[pk_bytes],
            &fa_verify::totals::TotalsBundleExpectation {
                account_code: "1000".into(),
                unit_code: "USD".into(),
                day: fa_time::DateDay::from_ymd(2026, 1, 31).unwrap().0,
                utc_offset_seconds: None,
            },
        )
        .expect("offline fa-verify must accept totals-only bundle")
        .balance
    };
    // The balance is proved; how much moved to reach it stays hidden until the
    // producer discloses it with --with-movements.
    let balance = balance_of(&bundle_bytes);
    assert_eq!(balance.net, 62_500);
    assert_eq!((balance.debits, balance.credits), (None, None));
    // The printed command is run below as a shell reads it, so the folder has
    // a space and an apostrophe in its name.
    std::fs::create_dir(f.path("Dana's proofs")).expect("proof folder");
    let with_movements = f.path("Dana's proofs/totals-1000-movements.fab");
    let produced = ok(
        &f.book,
        &[
            "bundle",
            "produce",
            "--totals-only",
            "--balance",
            "1000:USD:2026-01-31",
            "--with-movements",
            "--state",
            &clocked_oid,
            "--out",
            &with_movements,
            "--receipt-out",
            &f.path("Dana's proofs/totals-1000-movements.receipt"),
        ],
    );
    let balance = balance_of(&std::fs::read(&with_movements).expect("read totals bundle"));
    assert_eq!(balance.net, 62_500);
    assert_eq!((balance.debits, balance.credits), (Some(62_500), Some(0)));

    // The printed command, unchanged, accepts the bundle and its receipt.
    let printed = text(data(&produced), "verify");
    let (code, checked) = run_printed_verify(printed);
    assert_eq!(code, 0, "{printed}\n{checked}");
    assert!(checked.contains("\"check\":\"receipt\""), "{checked}");
    // Planted: the receipt of the bundle without movements is not this one's.
    let foreign = printed.replacen(
        "Dana'\\''s proofs/totals-1000-movements.receipt",
        "totals-1000.receipt",
        1,
    );
    assert_ne!(foreign, printed);
    let (code, checked) = run_printed_verify(&foreign);
    assert_eq!(code, 8, "{foreign}\n{checked}");
}

/// Run a printed `fa-verify …` command through a shell, as its reader would,
/// asking for JSON; the exit code and everything it printed.
fn run_printed_verify(printed: &str) -> (i32, String) {
    let rest = printed
        .strip_prefix("fa-verify ")
        .expect("the printed command runs fa-verify");
    // ubs:ignore[rust.security.shell-command] — the shell's reading of this program's own printed command is what is tested
    let done = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("\"$FA_VERIFY\" {rest} --json"))
        .env("FA_VERIFY", env!("CARGO_BIN_FILE_FA_VERIFY"))
        .output()
        .expect("run fa-verify");
    (
        done.status.code().expect("fa-verify exits"),
        format!(
            "{}{}",
            String::from_utf8_lossy(&done.stdout),
            String::from_utf8_lossy(&done.stderr)
        ),
    )
}
