//! fa-0x0: an issued token's scope caveats (periods, an effective-date
//! bound, a known-at pin) are judged before a read's query is constructed
//! (doctrine 8). Analytical reads refuse an out-of-scope reach, FA-REF-011
//! exit 7; entry show admits a whole entry from scalar metadata or masks it
//! as absent. An issuer can never mint a grant that drops its own caveats.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fa_cli::json::{self, Json};

fn temporary() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-read-scope-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create {}: {error}", path.display()),
        }
    }
}

fn data(event: &Json) -> &Json {
    event.get("data").expect("event data")
}

fn text<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("missing string {key}: {value:?}"))
}

fn number(value: &Json, key: &str) -> i128 {
    match value.get(key) {
        Some(Json::Int(value)) => *value,
        _ => panic!("missing integer {key}: {value:?}"),
    }
}

fn assert_entry_absent(event: &Json, vid: &str) {
    assert_eq!(text(event, "event"), "entry", "{event:?}");
    let mut fields = vec![("found", Json::Bool(false)), ("vid", json::s(vid))];
    for field in [
        "class",
        "effective_date",
        "document_date",
        "recorded_at",
        "entry_digest",
        "proposal_digest",
        "description",
        "approvals",
        "legs",
        "supersedes",
        "application",
        "fx_differences",
        "document",
    ] {
        fields.push((field, Json::Null));
    }
    assert_eq!(data(event), &json::obj(fields), "{event:?}");
}

/// A book with Cash and Revenue, March and April open, one cited receipt,
/// and one posting in each month.
struct Fixture {
    dir: PathBuf,
    /// The leaves both postings use.
    cash: &'static str,
    revenue: &'static str,
    march: Json,
    april: Json,
}

impl Fixture {
    fn new() -> Self {
        Self::on_chart("1000", "4000", &["chart.json"])
    }

    /// The same book on the shipped bank chart, which holds every account the
    /// FFIEC schedules map.
    fn bank() -> Self {
        Self::on_chart("1110", "4110", &["--template", "us-bank-call-report"])
    }

    fn on_chart(cash: &'static str, revenue: &'static str, chart: &[&str]) -> Self {
        let mut fixture = Self {
            dir: temporary(),
            cash,
            revenue,
            march: Json::Null,
            april: Json::Null,
        };
        fixture.ok(&["book", "create", "--name", "Scoped reads"]);
        std::fs::write(
            fixture.dir.join("chart.json"),
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
        )
        .unwrap();
        fixture.ok(&[&["chart", "import"][..], chart].concat());
        fixture.ok(&["period", "create", "--fiscal-year", "2026"]);
        fixture.ok(&["period", "open", "FY2026-P03"]);
        fixture.ok(&["period", "open", "FY2026-P04"]);
        std::fs::write(
            fixture.dir.join("receipt.txt"),
            b"Receipts for March and April",
        )
        .unwrap();
        let document = fixture.ok(&[
            "document",
            "add",
            "receipt.txt",
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ]);
        let evidence = text(data(&document), "oid").to_string();
        fixture.march = fixture.post(&evidence, "march", "2026-03-10", "5.00");
        fixture.april = fixture.post(&evidence, "april", "2026-04-10", "7.00");
        fixture
    }

    fn run_events(&self, args: &[&str]) -> (i32, Vec<Json>) {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&self.dir)
            .args(["--book", "book"])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(!lines.is_empty(), "args={args:?}\n{stdout}\n{stderr}");
        let registry = fa_cli::verbs::registry().unwrap();
        let mut events = Vec::with_capacity(lines.len());
        for line in lines {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("robot schema: {error}\n{stdout}\n{stderr}"));
            events.push(json::parse(line).unwrap());
        }
        let exit = output.status.code().unwrap_or(-1);
        if !stderr.is_empty() {
            eprintln!("read-scope argv={args:?} exit={exit}\nstderr={stderr}");
        }
        (exit, events)
    }

    fn run(&self, args: &[&str]) -> (i32, Json) {
        let (exit, mut events) = self.run_events(args);
        assert_eq!(events.len(), 1, "args={args:?}\n{events:?}");
        (exit, events.pop().unwrap())
    }

    fn ok(&self, args: &[&str]) -> Json {
        let (exit, event) = self.run(args);
        assert_eq!(exit, 0, "args={args:?}\n{event:?}");
        event
    }

    fn ok_events(&self, args: &[&str]) -> Vec<Json> {
        let (exit, events) = self.run_events(args);
        assert_eq!(exit, 0, "args={args:?}\n{events:?}");
        events
    }

    /// Refused for its scope before any query: FA-REF-011, exit 7, naming
    /// the caveat; never an answer.
    fn out_of_scope(&self, args: &[&str], caveat: &str) {
        let (exit, event) = self.run(args);
        assert_eq!(exit, 7, "args={args:?}\n{event:?}");
        assert_eq!(text(&event, "event"), "error", "{event:?}");
        assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011", "{event:?}");
        assert!(
            text(data(&event), "message").contains(caveat),
            "args={args:?}: {event:?}"
        );
    }

    /// Refused before `open_admitted` stamps the book or HEAD frontier:
    /// exit 7, FA-REF-011, `book: null`, and `coordinate: null`.
    fn out_of_scope_unstamped(&self, args: &[&str], caveat: &str) {
        let (exit, event) = self.run(args);
        assert_eq!(exit, 7, "args={args:?}\n{event:?}");
        assert_eq!(text(&event, "event"), "error", "{event:?}");
        assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011", "{event:?}");
        assert!(
            text(data(&event), "message").contains(caveat),
            "args={args:?}: {event:?}"
        );
        assert_eq!(
            event.get("book"),
            Some(&Json::Null),
            "unstamped refusal must not disclose book id: args={args:?}\n{event:?}"
        );
        assert_eq!(
            event.get("coordinate"),
            Some(&Json::Null),
            "unstamped refusal must not disclose HEAD coordinate: args={args:?}\n{event:?}"
        );
    }

    fn post(&self, evidence: &str, key: &str, date: &str, amount: &str) -> Json {
        let name = format!("{key}.json");
        let (cash, revenue) = (self.cash, self.revenue);
        std::fs::write(
            self.dir.join(&name),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":[{{"side":"debit","account":"{cash}","amount":"{amount} USD"}},{{"side":"credit","account":"{revenue}","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        self.ok(&["post", "--intent", &name, "--evidence", evidence])
    }

    /// A read-only Human token for `holder`, issued by the embedded owner
    /// with the given scope flags; returns the token file and commitment.
    fn issue(&self, holder: &str, scope: &[&str]) -> (String, String) {
        self.issue_ops(holder, &["read"], scope)
    }

    fn issue_ops(&self, holder: &str, ops: &[&str], scope: &[&str]) -> (String, String) {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            holder,
            "--profile",
            "human",
            "--out",
            &token,
            "--grant",
            "issue_capability",
        ];
        for op in ops {
            args.extend(["--op", *op, "--grant", *op]);
        }
        args.extend_from_slice(scope);
        let issued = self.ok(&args);
        let commitment = text(data(&issued), "commitment").to_string();
        (token, commitment)
    }

    fn scope_of(&self, commitment: &str) -> Json {
        let detail = self.ok(&["capability", "show", "--commitment", commitment]);
        data(&detail).get("capability").unwrap().clone()
    }

    fn rows(&self, args: &[&str]) -> Json {
        data(&self.ok(args)).get("rows").unwrap().clone()
    }
}

#[test]
fn scoped_tokens_read_inside_their_caveats_and_are_refused_outside_them() {
    let f = Fixture::new();
    let march_vid = text(data(&f.march), "vid").to_string();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();

    // A token confined to March reads March's activity and its explanations.
    let (march, commitment) = f.issue_ops(
        "auditor-march",
        &["read", "produce"],
        &["--period", "FY2026-P03"],
    );
    let scope = f.scope_of(&commitment);
    assert_eq!(
        scope.get("periods"),
        Some(&Json::Arr(vec![json::s("FY2026-P03")])),
        "{scope:?}"
    );
    assert_eq!(scope.get("known_at_most"), Some(&Json::Null));
    assert_eq!(scope.get("effective_through"), Some(&Json::Null));
    let read = f.ok(&[
        "--token",
        &march,
        "tb",
        "--period",
        "FY2026-P03",
        "--activity",
    ]);
    assert_eq!(
        data(&read).get("rows"),
        Some(&f.rows(&["tb", "--period", "FY2026-P03", "--activity"])),
        "the same rows the owner reads, not a filtered subset"
    );
    let served = data(&read).get("served").unwrap();
    assert_eq!(text(served, "mode"), "literal", "{read:?}");
    assert!(text(served, "reason").contains("FA-REF-011"), "{read:?}");
    let march_balance = f.ok(&[
        "--token",
        &march,
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
    ]);
    assert_eq!(
        march_balance.get("next_actions"),
        Some(&Json::Arr(vec![])),
        "a period-only reader cannot explain an arbitrary whole entry"
    );
    // The cells are March's own movement. The balance would also tell this
    // reader what the account held before March (fa-t7qx).
    assert_eq!(
        data(&march_balance).get("closing"),
        Some(&Json::Null),
        "{march_balance:?}"
    );
    assert_eq!(
        data(&march_balance).get("opening"),
        Some(&Json::Null),
        "{march_balance:?}"
    );
    assert_eq!(
        data(&march_balance).get("other_periods"),
        Some(&Json::Null),
        "{march_balance:?}"
    );
    assert_ne!(
        data(&f.ok(&["explain", "balance", "1000", "--period", "FY2026-P03"])).get("closing"),
        Some(&Json::Null),
        "the owner may read it"
    );
    for args in [
        vec!["explain", "period", "FY2026-P03"],
        vec!["explain", "register", "1000", "--period", "FY2026-P03"],
    ] {
        let mut scoped = vec!["--token", march.as_str()];
        scoped.extend(args);
        f.ok(&scoped);
    }
    // Entry show judges the complete entry's scope before opening its
    // payload. Explanations still reach accounts, lineage or evidence beyond
    // that single entry, and remain refused along with other broad reads.
    let entry = f.ok(&["--token", &march, "entry", "show", &march_vid]);
    assert_eq!(data(&entry), data(&f.ok(&["entry", "show", &march_vid])));
    // An entry's digest opens the same entry, but finding it searches the
    // whole book, and that is more than this reader may see.
    let march_digest = text(data(&entry), "entry_digest");
    assert_eq!(
        data(&entry),
        data(&f.ok(&["entry", "show", march_digest])),
        "the digest names the same entry"
    );
    f.out_of_scope(
        &["--token", &march, "entry", "show", march_digest],
        "`periods`",
    );
    let april_vid = text(data(&f.april), "vid");
    assert_entry_absent(
        &f.ok(&["--token", &march, "entry", "show", april_vid]),
        april_vid,
    );
    for args in [
        vec!["tb", "--period", "FY2026-P03"],
        vec!["tb", "--period", "FY2026-P04", "--activity"],
        vec!["tb", "--as-of", "2026-03-20"],
        vec!["tb", "--period", "FY2026-P04", "--activity", "--certify"],
        vec!["explain", "balance", "1000", "--period", "FY2026-P04"],
        vec!["explain", "period", "FY2026-P04"],
        vec!["explain", "register", "1000", "--period", "FY2026-P04"],
        vec!["open-items"],
        vec!["explain", "entry", &march_vid],
        vec!["explain", "lineage", &march_vid],
        vec!["explain", "evidence", &march_vid],
    ] {
        let mut scoped = vec!["--token", march.as_str()];
        scoped.extend(args);
        f.out_of_scope(&scoped, "`periods`");
    }

    // A token bounded to effective dates through March 31 reads stock
    // balances through March, never April.
    let (through, _) = f.issue("auditor-q1", &["--effective-through", "2026-03-31"]);
    assert_eq!(
        f.rows(&["--token", &through, "tb", "--period", "FY2026-P03"]),
        f.rows(&["tb", "--period", "FY2026-P03"]),
    );
    f.ok(&["--token", &through, "tb", "--as-of", "2026-03-20"]);
    f.out_of_scope(
        &["--token", &through, "tb", "--period", "FY2026-P04"],
        "`effective`",
    );
    f.out_of_scope(&["--token", &through, "open-items"], "`effective`");
    assert_eq!(
        data(&f.ok(&["--token", &through, "entry", "show", &march_vid])),
        data(&f.ok(&["entry", "show", &march_vid])),
    );
    assert_entry_absent(
        &f.ok(&["--token", &through, "entry", "show", april_vid]),
        april_vid,
    );

    // A token pinned at the March posting reads that frontier and nothing
    // recorded after it: the April posting is invisible to it, and the head
    // is refused rather than answered as of the pin.
    let (pinned, commitment) = f.issue("auditor-pinned", &["--known-at-most", &pin_text]);
    assert_eq!(
        f.scope_of(&commitment).get("known_at_most"),
        Some(&Json::Int(pin))
    );
    let at_pin = f.rows(&[
        "--token",
        &pinned,
        "tb",
        "--period",
        "FY2026-P04",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(
        at_pin,
        f.rows(&["tb", "--period", "FY2026-P04", "--as-known-at", &pin_text])
    );
    assert_ne!(at_pin, f.rows(&["tb", "--period", "FY2026-P04"]));
    let pinned_balance = f.ok(&[
        "--token",
        &pinned,
        "explain",
        "balance",
        "1000",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &pin_text,
    ]);
    let next = pinned_balance
        .get("next_actions")
        .unwrap()
        .as_arr()
        .unwrap();
    assert_eq!(
        text(&next[0], "command"),
        format!("fa explain entry E:{march_vid} --as-known-at {pin} --json")
    );
    let pinned_entry = f.ok(&[
        "--token",
        &pinned,
        "explain",
        "entry",
        &march_vid,
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(
        text(data(&pinned_entry), "entry_digest"),
        text(data(&f.march), "entry_digest")
    );
    assert_eq!(
        number(pinned_entry.get("coordinate").unwrap(), "known_at"),
        pin
    );
    let next = pinned_entry.get("next_actions").unwrap().as_arr().unwrap();
    assert_eq!(
        next.len(),
        1,
        "a pinned reader must not be sent to a HEAD-only evidence view"
    );
    assert_eq!(
        text(&next[0], "command"),
        format!("fa explain lineage E:{march_vid} --as-known-at {pin} --json")
    );
    f.out_of_scope_unstamped(
        &[
            "--token",
            &pinned,
            "explain",
            "entry",
            &march_vid,
            "--as-known-at",
            &(pin + 1).to_string(),
        ],
        "`known_at`",
    );
    f.out_of_scope_unstamped(
        &[
            "--token",
            &march,
            "explain",
            "entry",
            &march_vid,
            "--as-known-at",
            &pin_text,
        ],
        "`periods`",
    );
    f.ok(&[
        "--token",
        &pinned,
        "explain",
        "lineage",
        &march_vid,
        "--as-known-at",
        &pin_text,
    ]);
    // A register explanation also verifies the stored cells at the head,
    // so a pinned token is refused it even at its pin.
    f.out_of_scope(
        &[
            "--token",
            &pinned,
            "explain",
            "register",
            "1000",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &pin_text,
        ],
        "`known_at`",
    );
    for args in [
        vec!["tb", "--period", "FY2026-P04"],
        vec!["entry", "show", &march_vid],
        vec!["open-items"],
        vec!["explain", "period", "FY2026-P03"],
        vec!["explain", "entry", &march_vid],
        vec!["explain", "lineage", &march_vid],
        vec!["explain", "evidence", &march_vid],
        vec!["explain", "register", "1000", "--period", "FY2026-P03"],
    ] {
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend(args);
        f.out_of_scope(&scoped, "`known_at`");
    }
}

#[test]
fn entry_lookup_recovers_visible_effects_after_grant_rotation() {
    let f = Fixture::new();
    let receipt = f.ok(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let (writer, commitment) = f.issue_ops("posting-worker", &["read", "post"], &[]);
    // The fixture already posted this key under a different principal.
    let publication = f.ok(&[
        "--token",
        &writer,
        "post",
        "--intent",
        "march.json",
        "--evidence",
        text(data(&receipt), "oid"),
    ]);
    let expected = f.ok(&["entry", "show", text(data(&publication), "vid")]);
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let (reader, _) = f.issue("replacement-reader", &["--period", "FY2026-P03"]);
    let lookup =
        |principal: &str, key: &str| f.ok(&["--token", &reader, "entry", "lookup", principal, key]);
    let result = lookup("posting-worker", "march");
    assert_eq!(text(&result, "event"), "entry");
    assert_eq!(data(&result), data(&expected));
    assert_eq!(result.get("book"), expected.get("book"));
    let other = lookup("operator", "march");
    assert_eq!(data(&other).get("vid"), data(&f.march).get("vid"));
    assert_ne!(data(&result).get("vid"), data(&other).get("vid"));
    // Invisible, wrong namespace, and absent targets must be indistinguishable.
    for (principal, key) in [
        ("operator", "april"),
        ("another-worker", "march"),
        ("posting-worker", "missing"),
    ] {
        let event = lookup(principal, key);
        assert_eq!(text(&event, "event"), "entry_lookup_unknown");
        assert_eq!(
            data(&event),
            &json::obj(vec![("status", json::s("Unknown"))])
        );
    }
    for key in ["march", "missing"] {
        let (exit, event) = f.run(&["--token", &writer, "entry", "lookup", "posting-worker", key]);
        assert_eq!(exit, 7, "{event:?}");
        assert_eq!(event.get("book"), Some(&Json::Null));
        assert_eq!(event.get("coordinate"), Some(&Json::Null));
    }
}

#[test]
fn entry_lookup_recovers_target_derived_corrections_and_resolutions() {
    let f = Fixture::new();
    let receipt = f.ok(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&receipt), "oid");
    let legs = r#"[{"side":"debit","account":"1000","amount":"9.00 USD"},{"side":"credit","account":"4000","amount":"9.00 USD"}]"#;
    let intent = |key: &str| {
        format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-10","evidence":["{evidence}"],"legs":{legs}}}"#
        )
    };
    std::fs::write(
        f.dir.join("corrected.json"),
        format!(
            r#"{{"idempotency_key":"sale-corrected","effective_date":"2026-03-10","legs":{legs}}}"#
        ),
    )
    .unwrap();
    let pair = f.ok(&[
        "reverse",
        text(data(&f.march), "vid"),
        "--reason",
        "WrongAmount",
        "--key",
        "sale-reversed",
        "--replace-with",
        "corrected.json",
        "--evidence",
        evidence,
    ]);
    std::fs::write(f.dir.join("hold.json"), intent("customer-hold")).unwrap();
    let hold = f.ok(&["reserve", "--intent", "hold.json"]);
    let resolution = f.ok(&[
        "post-reserve",
        text(data(&hold), "vid"),
        "--date",
        "2026-03-11",
        "--amount",
        "3.00 USD",
        "--key",
        "settled-hold",
        "--evidence",
        evidence,
    ]);
    let (reader, _) = f.issue("recovery-reader", &["--period", "FY2026-P03"]);
    let (excluded, _) = f.issue("other-period-reader", &["--period", "FY2026-P04"]);
    let lookup = |token: &str, poster: &str, key: &str| {
        f.ok(&["--token", token, "entry", "lookup", poster, key])
    };
    for (key, class, publication, vid_field) in [
        ("sale-reversed", "Reversal", &pair, "reversal"),
        ("sale-corrected", "Replacement", &pair, "replacement"),
        ("customer-hold", "Pending", &hold, "vid"),
        ("settled-hold", "Resolution", &resolution, "vid"),
    ] {
        let expected = f.ok(&["entry", "show", text(data(publication), vid_field)]);
        let result = lookup(&reader, "operator", key);
        assert_eq!(text(data(&result), "class"), class);
        assert_eq!(data(&result), data(&expected));
        assert_eq!(
            data(&result).get("recorded_at"),
            data(publication).get("recorded_at")
        );
        assert_eq!(
            text(&lookup(&excluded, "operator", key), "event"),
            "entry_lookup_unknown"
        );
        assert_eq!(
            text(&lookup(&reader, "different-poster", key), "event"),
            "entry_lookup_unknown"
        );
    }
    std::fs::write(
        f.dir.join("batch.json"),
        format!(
            r#"{{"idempotency_key":"batch-key","intents":[{}]}}"#,
            intent("member-key")
        ),
    )
    .unwrap();
    f.ok(&["batch", "--intent", "batch.json"]);
    let unknown = lookup(&reader, "operator", "absent");
    assert_eq!(text(&unknown, "event"), "entry_lookup_unknown");
    assert_eq!(
        data(&lookup(&reader, "operator", "batch-key")),
        data(&unknown)
    );
    assert_eq!(
        text(&lookup(&reader, "operator", "member-key"), "event"),
        "entry"
    );
}

#[test]
fn entry_show_admits_whole_entries_and_never_discloses_partial_legs() {
    let f = Fixture::new();
    let march_vid = text(data(&f.march), "vid");
    let april_vid = text(data(&f.april), "vid");
    let missing = "ffffffffffffffffffffffffffffffff";
    let owner = f.ok(&["entry", "show", march_vid]);
    let (accounts, commitment) = f.issue(
        "entry-accounts",
        &["--account", "1000", "--account", "4000"],
    );
    let (original, _) = f.issue("entry-original", &["--class", "Original"]);
    let (combined, _) = f.issue(
        "entry-combined",
        &[
            "--account",
            "1000",
            "--account",
            "4000",
            "--period",
            "FY2026-P03",
            "--effective-through",
            "2026-03-31",
            "--class",
            "Original",
        ],
    );
    for token in [&accounts, &original, &combined] {
        let shown = f.ok(&["--token", token, "entry", "show", march_vid]);
        assert_eq!(data(&shown), data(&owner), "{shown:?}");
        assert_entry_absent(
            &f.ok(&["--token", token, "entry", "show", missing]),
            missing,
        );
    }
    assert_entry_absent(
        &f.ok(&["--token", &combined, "entry", "show", april_vid]),
        april_vid,
    );

    // Access to only one leg does not expose the other leg, description,
    // evidence commitments, recording time, or even the entry's existence.
    let (cash_only, _) = f.issue("entry-cash-only", &["--account", "1000"]);
    let (adjusting, _) = f.issue("entry-adjusting", &["--class", "Adjusting"]);
    for token in [&cash_only, &adjusting] {
        for vid in [march_vid, april_vid, missing] {
            assert_entry_absent(&f.ok(&["--token", token, "entry", "show", vid]), vid);
        }
    }
    // An account restriction cannot vacuously admit a book control with no
    // monetary legs, even when the holder knows its exact identifier.
    let control = f.scope_of(&commitment);
    let control_vid = text(&control, "control_entry");
    assert_eq!(
        data(&f.ok(&["entry", "show", control_vid])).get("found"),
        Some(&Json::Bool(true)),
    );
    assert_entry_absent(
        &f.ok(&["--token", &accounts, "entry", "show", control_vid]),
        control_vid,
    );
    // Account-scoped activity admits individual legs. The same mixed sale
    // was invisible as an entry to cash_only above. April's 7.00 stays out.
    let activity = |token: &str| {
        let event = f.ok(&[
            "--token",
            token,
            "tb",
            "--period",
            "FY2026-P03",
            "--activity",
        ]);
        assert_eq!(text(&event, "event"), "trial_balance");
        assert_eq!(text(data(&event), "mode"), "scoped_activity");
        data(&event).get("rows").unwrap().clone()
    };
    let both = activity(&accounts);
    assert_eq!(
        both,
        f.rows(&["tb", "--period", "FY2026-P03", "--activity"])
    );
    let rows = both.as_arr().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(text(&rows[0], "code"), "1000");
    assert_eq!(text(&rows[0], "debits"), "5.00 USD");
    assert_eq!(text(&rows[0], "credits"), "0.00 USD");
    assert_eq!(text(&rows[1], "code"), "4000");
    assert_eq!(text(&rows[1], "credits"), "5.00 USD");
    assert_eq!(text(&rows[1], "debits"), "0.00 USD");
    assert_eq!(activity(&cash_only), Json::Arr(vec![rows[0].clone()]));
    for command in [
        vec!["explain", "entry", march_vid],
        vec!["explain", "evidence", march_vid],
        vec!["tb", "--period", "FY2026-P03"],
        vec!["tb", "--period", "FY2026-P03", "--activity", "--functional"],
        vec!["query", "MATCH (a:Account) RETURN a.code"],
    ] {
        let mut args = vec!["--token", accounts.as_str()];
        args.extend(command);
        f.out_of_scope(&args, "`accounts`");
    }
}

#[test]
fn entry_show_rejects_historical_and_branch_selectors_before_opening_the_book() {
    let f = Fixture::new();
    let vid = text(data(&f.march), "vid");
    let (token, _) = f.issue("entry-head-only", &["--period", "FY2026-P03"]);
    let before = f.ok(&["book", "info"]);
    for (flag, value) in [
        ("--as-known-at", "1"),
        ("--as-known-at", "HEAD"),
        ("--as-known-at", "2026-03-15T12:00:00Z"),
        ("--known-at", "1"),
        ("--branch", "trunk"),
        ("--branch", "scenario:missing"),
        ("--branch", "draft:missing"),
    ] {
        let (exit, refused) = f.run(&["--token", &token, "entry", "show", vid, flag, value]);
        assert_eq!(exit, 2, "{refused:?}");
        assert_eq!(text(&refused, "event"), "error", "{refused:?}");
        assert_eq!(refused.get("book"), Some(&Json::Null), "{refused:?}");
        assert_eq!(refused.get("coordinate"), Some(&Json::Null), "{refused:?}");
    }
    assert_eq!(
        before.get("coordinate"),
        f.ok(&["book", "info"]).get("coordinate"),
        "unsupported selectors cannot write an access receipt",
    );
}

#[test]
fn held_scoped_entry_reads_check_current_authority_before_delivery() {
    use fa::{Book, BookKeys, Entropy};
    use fa_cli::authority::LaunchAuthority;
    use fa_cli::cli::{Books, Files, Stdin, run_with_authority};
    use fa_model::principal_vid;
    use fa_policy::{Capability, CapabilityToken};
    use fa_time::DateDay;

    let f = Fixture::new();
    let march_vid = text(data(&f.march), "vid");
    let april_vid = text(data(&f.april), "vid");
    let missing = "ffffffffffffffffffffffffffffffff";
    let expected = f.ok(&["entry", "show", march_vid]);
    let (token_path, _) = f.issue(
        "held-entry-reader",
        &[
            "--account",
            "1000",
            "--account",
            "4000",
            "--period",
            "FY2026-P03",
        ],
    );
    let token = CapabilityToken::decode(&std::fs::read(f.dir.join(token_path)).unwrap()).unwrap();
    let book_dir = f.dir.join("book");
    let authority = LaunchAuthority::from_token(book_dir.clone(), None, &token).unwrap();
    let keys = BookKeys::load(&book_dir.join("book.keys")).unwrap();
    let mut book = Book::open_dir(&book_dir, keys, Entropy::production()).unwrap();
    let run = |book: &mut Book, vid: &str| {
        let argv = ["entry", "show", vid, "--json"]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        let (exit, captured) = run_with_authority(
            &argv,
            Books::Held {
                book,
                dir: book_dir.clone(),
            },
            Files {
                cwd: None,
                stdin: Stdin::Missing,
            },
            &authority,
            true,
        );
        let lines = captured.stdout.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 1, "{captured:?}");
        fa_cli::verbs::registry()
            .unwrap()
            .check_line(lines[0])
            .unwrap();
        let event = json::parse(lines[0]).unwrap();
        assert_eq!(event.get("authority"), Some(&authority.envelope_json()));
        (exit, event)
    };
    // The shared held-book dispatcher is used by fad and the MCP session.
    // Both a visible target and a masked one produce one audited delivery.
    let head_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    for vid in [march_vid, april_vid, missing] {
        let before = book.head(&head_cap).unwrap().unwrap();
        let (exit, event) = run(&mut book, vid);
        assert_eq!(exit, 0, "{event:?}");
        if vid == march_vid {
            assert_eq!(data(&event), data(&expected));
        } else {
            assert_entry_absent(&event, vid);
        }
        let audit_reader = Capability::embedded(principal_vid("operator"), &["read"]).unwrap();
        let access = book.access_log(&audit_reader, before).unwrap().unwrap();
        assert_eq!(access.len(), 1);
        assert_eq!(access[0].record.command, "entry show");
        assert_eq!(access[0].record.principal_name, "held-entry-reader");
        assert_eq!(access[0].observed_at, before);
        assert_eq!(access[0].recorded_at.0, before.0 + 1);
        assert_eq!(
            book.head(&head_cap).unwrap().unwrap(),
            access[0].recorded_at
        );
    }
    let issuer = Capability::embedded(principal_vid("operator"), &["issue_capability"]).unwrap();
    book.revoke_capability(
        issuer,
        token.capability().commitment().unwrap(),
        DateDay::parse("2026-03-20").unwrap(),
        b"revoke-held-entry-reader",
        "Withdraw scoped entry access",
    )
    .unwrap()
    .unwrap();
    let revoked_head = book.head(&head_cap).unwrap().unwrap();
    for vid in [march_vid, april_vid, missing] {
        let (exit, event) = run(&mut book, vid);
        assert_eq!(exit, 7, "{event:?}");
        assert_eq!(text(data(&event), "refusal_id"), "FA-REF-023", "{event:?}");
        assert_eq!(event.get("book"), Some(&Json::Null), "{event:?}");
        assert_eq!(event.get("coordinate"), Some(&Json::Null), "{event:?}");
        assert_eq!(book.head(&head_cap).unwrap().unwrap(), revoked_head);
    }
    let audit_reader = Capability::embedded(principal_vid("operator"), &["read"]).unwrap();
    assert!(
        book.access_log(&audit_reader, revoked_head)
            .unwrap()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn scenario_branch_reads_admit_the_complete_replay_before_looking_up_the_name() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at").to_string();
    // Reuse the fixture's receipt, so the hypothetical posting's evidence is
    // part of the fork rather than a later trunk-only document.
    let receipt = f.ok(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&receipt), "oid").to_string();
    let fork = f.ok(&["scenario", "fork", "read-scope", "--date", "2026-03-15"]);
    let fork_at = number(data(&fork), "fork_at");

    // Current authority can be issued after the immutable data fork. The
    // retained token is holder-bound; its absence from that old prefix does
    // not make it unissued on the authorizing trunk.
    let (reader, reader_commitment) = f.issue("scenario-reader", &[]);
    assert!(number(&f.scope_of(&reader_commitment), "issued_at") > fork_at);
    let token =
        fa_policy::CapabilityToken::decode(&std::fs::read(f.dir.join(&reader)).unwrap()).unwrap();
    assert!(token.capability().possession().is_some());
    let (period, _) = f.issue("scenario-period", &["--period", "FY2026-P03"]);
    let (effective, _) = f.issue("scenario-effective", &["--effective-through", "2026-03-31"]);
    let (known_at, _) = f.issue("scenario-known-at", &["--known-at-most", &pin]);
    let (account, _) = f.issue("scenario-account", &["--account", "1000"]);
    let (writer, _) = f.issue_ops("scenario-writer", &["post"], &[]);
    std::fs::write(
        f.dir.join("scenario-sale.json"),
        format!(
            r#"{{"idempotency_key":"scenario-sale","effective_date":"2026-03-15","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"2.00 USD"}},{{"side":"credit","account":"4000","amount":"2.00 USD"}}]}}"#
        ),
    )
    .unwrap();
    f.ok(&[
        "scenario",
        "run",
        "read-scope",
        "--intent",
        "scenario-sale.json",
    ]);
    f.post(&evidence, "later-trunk", "2026-03-20", "11.00");

    // Selecting only March's activity does not confine materialization: it
    // replays April and the rest of the fork prefix too. A missing name must
    // produce the same authority refusal as an existing branch, never disclose
    // FA-REF-162 or observe its content before the scope check.
    for (token, caveat) in [
        (&period, "`periods`"),
        (&effective, "`effective`"),
        (&known_at, "`known_at`"),
        (&account, "`accounts`"),
        (&writer, "`read`"),
    ] {
        for branch in ["scenario:read-scope", "scenario:does-not-exist"] {
            for functional in [false, true] {
                let mut argv = vec![
                    "--token",
                    token,
                    "tb",
                    "--period",
                    "FY2026-P03",
                    "--activity",
                    "--branch",
                    branch,
                ];
                if functional {
                    argv.push("--functional");
                }
                let (exit, refused) = f.run(&argv);
                assert_eq!(exit, 7, "{argv:?}: {refused:?}");
                assert_eq!(text(&refused, "event"), "error", "{refused:?}");
                assert_eq!(
                    text(data(&refused), "refusal_id"),
                    "FA-REF-011",
                    "{refused:?}"
                );
                assert!(
                    text(data(&refused), "message").contains(caveat),
                    "{argv:?}: {refused:?}"
                );
                assert_eq!(refused.get("book"), Some(&Json::Null), "{refused:?}");
                assert_eq!(
                    refused.get("coordinate"),
                    Some(&Json::Null),
                    "refused replay must disclose no scratch coordinate: {refused:?}"
                );
            }
        }
    }

    // The same period-scoped token still reads its admitted trunk activity.
    let selected = ["tb", "--period", "FY2026-P03", "--activity"];
    let mut scoped = vec!["--token", period.as_str()];
    scoped.extend(selected);
    assert_eq!(f.rows(&scoped), f.rows(&selected));

    // The bound reader sees the same historical-plus-hypothetical content as
    // the owner. Later trunk activity and current issuance controls do not
    // become part of that materialization.
    let mut owner_branch = selected.to_vec();
    owner_branch.extend(["--branch", "scenario:read-scope"]);
    let expected = f.ok(&owner_branch);
    let expected_rows = data(&expected).get("rows").unwrap();
    let trunk_rows = f.rows(&selected);
    assert_ne!(expected_rows, &trunk_rows);
    for (rows, debits) in [(expected_rows, "7.00 USD"), (&trunk_rows, "16.00 USD")] {
        let Json::Arr(rows) = rows else {
            panic!("expected trial-balance rows: {rows:?}");
        };
        let cash = rows.iter().find(|row| text(row, "code") == "1000").unwrap();
        assert_eq!(text(cash, "debits"), debits);
    }
    let mut branch_read = vec!["--token", reader.as_str()];
    branch_read.extend(owner_branch);
    let read = f.ok(&branch_read);
    assert_eq!(
        text(read.get("coordinate").unwrap(), "branch"),
        "scenario:read-scope"
    );
    assert_eq!(read.get("coordinate"), expected.get("coordinate"));
    assert_eq!(data(&read), data(&expected));

    // These report paths perform their own scope admission on the selected
    // book. Each must retain the current token's authority while reading the
    // same historical data, including an empty open-item result for cash.
    // GL omits --unit so its default is resolved through the admitted source.
    for command in [
        vec!["tb", "--period", "FY2026-P03", "--summary"],
        vec!["tb", "--period", "FY2026-P03", "--functional"],
        vec!["tb", "--period", "FY2026-P03", "--activity", "--functional"],
        vec!["tb", "--as-of", "2026-03-31", "--functional"],
        vec!["tb", "--fiscal-year", "2026", "--functional"],
        vec!["statement", "balance-sheet", "--for", "FY2026-P03"],
        vec!["explain", "balance", "1000", "--period", "FY2026-P03"],
        vec!["explain", "period", "FY2026-P03"],
        vec!["explain", "register", "1000", "--period", "FY2026-P03"],
        vec!["explain", "entry", text(data(&f.march), "vid")],
        vec!["explain", "lineage", text(data(&f.march), "vid")],
        vec!["explain", "evidence", text(data(&f.march), "vid")],
        vec!["open-items", "--account", "1000"],
        vec!["open-items", "--account", "1000", "--as-of", "2026-03-31"],
        vec!["gl", "aging", "--account", "1000", "--as-of", "2026-03-31"],
        vec![
            "gl",
            "aging",
            "--account",
            "1000",
            "--as-of",
            "2026-03-31",
            "--basis",
            "due-date",
        ],
        vec![
            "gl",
            "detail",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
        ],
        vec![
            "gl",
            "roll-forward",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-03-31",
        ],
    ] {
        let mut owner = command.clone();
        owner.extend(["--branch", "scenario:read-scope"]);
        let expected = f.ok(&owner);
        let mut bound = vec!["--token", reader.as_str()];
        bound.extend(owner);
        let read = f.ok(&bound);
        assert_eq!(data(&read), data(&expected), "{command:?}");
        if command[0] == "explain" {
            assert_eq!(
                read.get("next_actions"),
                Some(&Json::Arr(vec![])),
                "a branch result cannot suggest trunk lookups: {command:?}"
            );
        }
        assert_eq!(
            read.get("coordinate"),
            expected.get("coordinate"),
            "{command:?}"
        );
        assert_eq!(
            text(read.get("coordinate").unwrap(), "branch"),
            "scenario:read-scope",
            "{command:?}"
        );
    }

    // Query constructs its own admitted native read after branch selection;
    // the same late-issued holder must work there as well as in the TB fold.
    let revenue = "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code: '4000'}), (l)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side";
    let owner_query = ["query", revenue, "--branch", "scenario:read-scope"];
    let expected_query = f.rows(&owner_query);
    assert_ne!(expected_query, f.rows(&["query", revenue]));
    let mut reader_query = vec!["--token", reader.as_str()];
    reader_query.extend(owner_query);
    assert_eq!(f.rows(&reader_query), expected_query);
    let (exit, missing) = f.run(&[
        "--token",
        &reader,
        "tb",
        "--period",
        "FY2026-P03",
        "--branch",
        "scenario:does-not-exist",
    ]);
    assert_eq!(exit, 3, "{missing:?}");
    assert_eq!(text(data(&missing), "refusal_id"), "FA-REF-162");
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &reader_commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let head = || {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    // Issuance consumes the next marker. This bound is above the historical
    // fork but already expired at the current trunk where admission occurs.
    let expires_at = (head() + 1).to_string();
    let (expired, expired_commitment) = f.issue("scenario-expired", &["--expires-at", &expires_at]);
    assert!(number(&f.scope_of(&expired_commitment), "issued_at") > fork_at);
    assert_eq!(head().to_string(), expires_at);
    let before_refusals = head();
    for (token, code, reason) in [
        (&reader, "FA-REF-023", "revoked"),
        (&expired, "FA-REF-014", "expired"),
    ] {
        for branch in ["scenario:read-scope", "scenario:does-not-exist"] {
            for functional in [false, true] {
                let mut argv = vec![
                    "--token",
                    token,
                    "tb",
                    "--period",
                    "FY2026-P03",
                    "--branch",
                    branch,
                ];
                if functional {
                    argv.push("--functional");
                }
                let (exit, refused) = f.run(&argv);
                assert_eq!(exit, 7, "{argv:?}: {refused:?}");
                assert_eq!(text(data(&refused), "refusal_id"), code, "{refused:?}");
                assert!(
                    text(data(&refused), "message").contains(reason),
                    "{refused:?}"
                );
                assert_eq!(refused.get("book"), Some(&Json::Null), "{refused:?}");
                assert_eq!(refused.get("coordinate"), Some(&Json::Null), "{refused:?}");
            }
        }
    }
    assert_eq!(
        head(),
        before_refusals,
        "denied authority writes no access receipt"
    );
}

#[test]
fn exports_enforce_the_same_scope_as_stock_reads_before_disclosing_or_writing() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let (pinned, _) = f.issue_ops(
        "export-pinned",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let selected = [
        "export",
        "csv-gl",
        "--period",
        "FY2026-P04",
        "--as-known-at",
        &pin_text,
    ];
    let mut scoped = vec!["--token", pinned.as_str()];
    scoped.extend(selected);
    let exported = f.ok(&scoped);
    let owner = f.ok(&selected);
    assert_eq!(data(&exported), data(&owner));
    assert_eq!(number(data(&exported), "entries"), 1);
    assert_eq!(number(data(&exported), "known_at"), pin);
    assert_eq!(number(exported.get("coordinate").unwrap(), "known_at"), pin);
    assert_eq!(
        number(
            data(&f.ok(&["export", "csv-gl", "--period", "FY2026-P04"])),
            "entries"
        ),
        2,
        "the historical export must not silently substitute today's journal"
    );

    // Every format shares admission, including ADS's directory output.
    for format in [
        "ads",
        "saft",
        "csv-gl",
        "beancount",
        "hledger",
        "ndjson",
        "xbrl",
    ] {
        let path = format!("refused-{format}");
        f.out_of_scope(
            &[
                "--token",
                &pinned,
                "export",
                format,
                "--as-of",
                "2026-04-30",
                "--out",
                &path,
            ],
            "`known_at`",
        );
        assert!(
            !f.dir.join(path).exists(),
            "refusal creates no export file or directory"
        );
    }
    f.out_of_scope(
        &[
            "--token",
            &pinned,
            "export",
            "csv-gl",
            "--as-of",
            "2026-04-30",
            "--as-known-at",
            &(pin + 1).to_string(),
        ],
        "`known_at`",
    );
    // Resolving an instant currently observes TimeEvidence at HEAD; it is
    // refused before that lookup, even when no tick exists for the instant.
    f.out_of_scope(
        &[
            "--token",
            &pinned,
            "export",
            "csv-gl",
            "--as-of",
            "2026-03-31",
            "--as-known-at",
            "2026-03-31T00:00:00Z",
        ],
        "`known_at`",
    );

    let (march, _) = f.issue_ops(
        "export-march",
        &["read", "produce"],
        &["--period", "FY2026-P03"],
    );
    // --period sets a cumulative boundary, not an activity-only export.
    f.out_of_scope(
        &[
            "--token",
            &march,
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
        ],
        "`periods`",
    );
    let (through, _) = f.issue_ops(
        "export-through",
        &["read", "produce"],
        &["--effective-through", "2026-03-31"],
    );
    let bounded = f.ok(&[
        "--token",
        &through,
        "export",
        "csv-gl",
        "--period",
        "FY2026-P03",
    ]);
    // The token's export pins the frontier it observed; its AccessEvent
    // (fa-7dw) then advances the head, so the owner's export of the same
    // selection names that frontier.
    let observed = number(bounded.get("coordinate").unwrap(), "known_at").to_string();
    assert_eq!(
        data(&bounded),
        data(&f.ok(&[
            "export",
            "csv-gl",
            "--as-of",
            "2026-03-31",
            "--as-known-at",
            &observed
        ]))
    );
    f.out_of_scope(
        &[
            "--token",
            &through,
            "export",
            "csv-gl",
            "--period",
            "FY2026-P04",
        ],
        "`effective`",
    );
    let (account, _) = f.issue_ops(
        "export-account",
        &["read", "produce"],
        &["--account", "1000"],
    );
    f.out_of_scope(
        &[
            "--token",
            &account,
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
        ],
        "`accounts`",
    );
    let (reader, _) = f.issue("export-without-produce", &[]);
    f.out_of_scope(
        &[
            "--token",
            &reader,
            "export",
            "csv-gl",
            "--period",
            "FY2026-P03",
        ],
        "`produce`",
    );

    // A later period's existence must not be borrowed from the head while
    // resolving an otherwise authorized historical export.
    f.ok(&["period", "create", "--fiscal-year", "2027"]);
    let (exit, unknown) = f.run(&[
        "--token",
        &pinned,
        "export",
        "csv-gl",
        "--period",
        "FY2027-P01",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(exit, 7, "{unknown:?}");
    assert_eq!(text(data(&unknown), "refusal_id"), "FA-REF-021");
    assert!(
        text(data(&unknown), "message").contains("no period `FY2027-P01`"),
        "{unknown:?}"
    );
}

/// fa-2q91 / fa-0x0: `--with-proofs` checks complete retained journal and
/// checkpoint integrity at HEAD even for a historical state or one account.
/// Its actual reach is admitted before opening the book. Authorized callers
/// still export independently verifiable historical and account-scoped ADS.
#[test]
fn ads_proofs_disclose_only_what_the_token_reaches() {
    let f = Fixture::new();
    let first = f.ok(&["checkpoint", "create", "--grant", "witness"]);
    let receipt = data(&f.ok(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]))
    .clone();
    f.post(text(&receipt, "oid"), "april-late", "2026-04-20", "9.00");
    let second = f.ok(&["checkpoint", "create", "--grant", "witness"]);
    let pin = number(data(&first), "recorded_at");
    let (pinned, _) = f.issue_ops(
        "ads-pinned",
        &["read", "produce"],
        &["--known-at-most", &pin.to_string()],
    );
    let (whole, _) = f.issue_ops("ads-whole", &["read", "produce"], &[]);
    let exported = f.ok(&[
        "--token",
        &whole,
        "export",
        "ads",
        "--as-of",
        "2026-04-30",
        "--out",
        "historical-ads",
        "--with-proofs",
        "--state",
        text(data(&first), "oid"),
    ]);
    let proof = data(&exported).get("proof").expect("proof");
    assert_eq!(text(proof, "state"), text(data(&first), "oid"));
    assert_ne!(text(proof, "state"), text(data(&second), "oid"));
    assert_eq!(
        number(data(&exported), "known_at"),
        number(data(&first), "through_seq")
    );
    assert_eq!(
        number(data(&exported), "entries"),
        2,
        "March and April, before the later posting"
    );
    let dir = f.dir.join("historical-ads");
    let read = |name: &str| std::fs::read(dir.join(name)).expect(name);
    let key: [u8; 32] = (0..32)
        .map(|i| {
            u8::from_str_radix(&text(proof, "checkpoint_public_key")[2 * i..2 * i + 2], 16).unwrap()
        })
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let report = fa_verify::ads::verify_ads(
        &String::from_utf8(read("ADS_Coordinate_Certificate.toml")).unwrap(),
        &String::from_utf8(read("Chart_of_Accounts.txt")).unwrap(),
        &String::from_utf8(read("GL_Detail.txt")).unwrap(),
        &String::from_utf8(read("Trial_Balance.txt")).unwrap(),
        &read("ADS_Proof.fab"),
        &[key],
        Some(&read("ADS_Proof.receipt")),
    )
    .unwrap();
    assert!(report.verified(), "{:?}", report.failures);
    assert_eq!(report.entries, 2);
    // The selected historical state's chart, judged against its declarations.
    assert_eq!(report.chart_rows, Some(2));

    let refused_before_open = |args: &[&str], caveat: &str| {
        let (exit, event) = f.run(args);
        assert_eq!(exit, 7, "{event:?}");
        assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011");
        assert!(text(data(&event), "message").contains(caveat));
        assert_eq!(event.get("book"), Some(&Json::Null), "{event:?}");
        assert_eq!(event.get("coordinate"), Some(&Json::Null), "{event:?}");
        data(&event).clone()
    };
    // No selected state, including the old in-pin one or a nonexistent oid,
    // can hide the HEAD integrity reads. Refusals reveal no state existence.
    let mut pinned_refusal = None;
    for (index, state) in [
        text(data(&first), "oid"),
        text(data(&second), "oid"),
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ]
    .into_iter()
    .enumerate()
    {
        let output = format!("denied-pinned-{index}");
        let refusal = refused_before_open(
            &[
                "--token",
                &pinned,
                "export",
                "ads",
                "--as-of",
                "2026-04-30",
                "--out",
                &output,
                "--with-proofs",
                "--state",
                state,
            ],
            "`known_at`",
        );
        if let Some(expected) = &pinned_refusal {
            assert_eq!(&refusal, expected);
        } else {
            pinned_refusal = Some(refusal);
        }
        assert!(!f.dir.join(output).exists());
    }

    // March's stock is within an effective bound; its proofs are not.
    let (through, _) = f.issue_ops(
        "ads-through",
        &["read", "produce"],
        &["--effective-through", "2026-03-31"],
    );
    let march = [
        "--token",
        through.as_str(),
        "export",
        "ads",
        "--period",
        "FY2026-P03",
        "--out",
    ];
    f.ok(&[&march[..], &["march-ads"]].concat());
    refused_before_open(
        &[&march[..], &["march-proofs", "--with-proofs"]].concat(),
        "`effective`",
    );
    assert!(!f.dir.join("march-proofs").exists());

    // Output narrowing does not narrow the integrity reads. A rejected
    // account/period request is refused before even resolving the period.
    for (token, caveat) in [(&through, "`effective`"), (&pinned, "`known_at`")] {
        for period in ["FY2026-P03", "FY2099-P01"] {
            refused_before_open(
                &[
                    "--token",
                    token,
                    "export",
                    "ads",
                    "--account",
                    "1000",
                    "--period",
                    period,
                    "--out",
                    "denied-cash",
                    "--with-proofs",
                ],
                caveat,
            );
        }
    }
    assert!(!f.dir.join("denied-cash").exists());

    // A whole-book capability still produces the narrower account output.
    let verify_dir = |name: &str, proof: &Json| {
        let dir = f.dir.join(name);
        let read = |file: &str| std::fs::read(dir.join(file)).expect(file);
        let hex = text(proof, "checkpoint_public_key");
        let key: [u8; 32] = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        fa_verify::ads::verify_ads(
            &String::from_utf8(read("ADS_Coordinate_Certificate.toml")).unwrap(),
            &String::from_utf8(read("Chart_of_Accounts.txt")).unwrap(),
            &String::from_utf8(read("GL_Detail.txt")).unwrap(),
            &String::from_utf8(read("Trial_Balance.txt")).unwrap(),
            &read("ADS_Proof.fab"),
            &[key],
            Some(&read("ADS_Proof.receipt")),
        )
        .unwrap()
    };
    let cash = f.ok(&[
        "--token",
        &whole,
        "export",
        "ads",
        "--period",
        "FY2026-P03",
        "--out",
        "march-cash",
        "--account",
        "1000",
        "--with-proofs",
    ]);
    let proof = data(&cash).get("proof").expect("proof");
    assert_eq!(text(proof, "completeness"), "scope_index_complete");
    let report = verify_dir("march-cash", proof);
    assert!(report.verified(), "{:?}", report.failures);
    assert_eq!(report.account_scope.as_deref(), Some("1000"));
    assert_eq!(report.effective_through, "2026-03-31");

    // Historical account output also remains available after later postings.
    let historical_cash = f.ok(&[
        "--token",
        &whole,
        "export",
        "ads",
        "--account",
        "1000",
        "--period",
        "FY2026-P03",
        "--out",
        "historical-cash",
        "--with-proofs",
        "--state",
        text(data(&first), "oid"),
    ]);
    let proof = data(&historical_cash).get("proof").expect("proof");
    assert_eq!(text(proof, "state"), text(data(&first), "oid"));
    let report = verify_dir("historical-cash", proof);
    assert!(report.verified(), "{:?}", report.failures);
}

#[test]
fn event_reads_and_book_surveys_require_current_authority_at_their_actual_reach() {
    let f = Fixture::new();
    let document = f.ok(&[
        "document",
        "add",
        "receipt.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&document), "oid");
    let march = f.ok(&[
        "event",
        "record",
        "--code",
        "EV-MARCH",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-03-15",
        "--description",
        "March event",
        "--evidence",
        evidence,
    ]);
    let pin = number(data(&march), "recorded_at");
    let pin_text = pin.to_string();
    f.ok(&[
        "event",
        "record",
        "--code",
        "EV-APRIL",
        "--kind",
        "sale",
        "--occurred-on",
        "2026-04-15",
        "--description",
        "April event",
        "--evidence",
        evidence,
    ]);
    let (pinned, commitment) = f.issue("events-pinned", &["--known-at-most", &pin_text]);
    for args in [
        vec![
            "event",
            "show",
            "EV-MARCH",
            "--as-known-at",
            pin_text.as_str(),
        ],
        vec!["event", "list", "--as-known-at", pin_text.as_str()],
    ] {
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend_from_slice(&args);
        let read = f.ok(&scoped);
        assert_eq!(data(&read), data(&f.ok(&args)));
        assert_eq!(number(read.get("coordinate").unwrap(), "known_at"), pin);
    }
    assert_eq!(
        number(
            data(&f.ok(&[
                "--token",
                &pinned,
                "event",
                "list",
                "--as-known-at",
                &pin_text
            ])),
            "count"
        ),
        1
    );
    assert_eq!(number(data(&f.ok(&["event", "list"])), "count"), 2);

    for (holder, scope, caveat) in [
        ("survey-period", vec!["--period", "FY2026-P03"], "`periods`"),
        (
            "survey-effective",
            vec!["--effective-through", "2026-03-31"],
            "`effective`",
        ),
        ("survey-account", vec!["--account", "1000"], "`accounts`"),
    ] {
        let (token, _) = f.issue(holder, &scope);
        for args in [
            vec!["event", "show", "EV-MARCH"],
            vec!["event", "show", "EV-UNKNOWN"],
            vec!["event", "list"],
            vec!["triage"],
            vec!["next"],
        ] {
            let mut scoped = vec!["--token", token.as_str()];
            scoped.extend(args);
            f.out_of_scope(&scoped, caveat);
        }
    }
    for args in [
        vec!["event", "show", "EV-MARCH"],
        vec!["event", "list"],
        vec!["event", "list", "--as-known-at", "2026-03-31T00:00:00Z"],
        vec!["triage"],
        vec!["next"],
    ] {
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend(args);
        f.out_of_scope(&scoped, "`known_at`");
    }

    let (reader, _) = f.issue("survey-reader", &[]);
    // The token-bound command owns a temporary MCP session while the owner
    // reads directly. Compare every book fact, excluding only that live
    // transport's daemon diagnostic.
    let book_facts = |event: &Json| {
        let Json::Obj(fields) = data(event) else {
            panic!("survey data is not an object: {event:?}");
        };
        fields
            .iter()
            .filter(|(name, _)| name != "daemon")
            .cloned()
            .collect::<Vec<_>>()
    };
    for verb in ["triage", "next"] {
        assert_eq!(
            book_facts(&f.ok(&["--token", &reader, verb])),
            book_facts(&f.ok(&[verb]))
        );
    }
    let (writer, _) = f.issue_ops("survey-no-read", &["post"], &[]);
    for args in [
        vec!["event", "show", "EV-MARCH"],
        vec!["event", "list"],
        vec!["triage"],
        vec!["next"],
    ] {
        let mut denied = vec!["--token", writer.as_str()];
        denied.extend(args);
        f.out_of_scope(&denied, "`read`");
    }

    // Historical selection never resurrects a token revoked now.
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let (exit, refused) = f.run(&[
        "--token",
        &pinned,
        "event",
        "list",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(exit, 7, "{refused:?}");
    assert!(
        text(data(&refused), "message").contains("revoked"),
        "{refused:?}"
    );
}

#[test]
fn a_scoped_issuer_issues_nothing_and_an_unknown_period_is_usage() {
    let f = Fixture::new();
    let (lead, _) = f.issue(
        "lead",
        &["--op", "issue_capability", "--period", "FY2026-P03"],
    );
    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    // Issuance is a whole-book act: an issuer confined to March is refused
    // before anything is journaled, whatever scope the grant would carry,
    // so it can never mint a grant wider than itself.
    for (holder, scope) in [
        ("junior-wide", vec![]),
        ("junior", vec!["--period", "FY2026-P03"]),
    ] {
        let token = format!("{holder}.token");
        let mut args = vec![
            "capability",
            "issue",
            "--issuer-token",
            lead.as_str(),
            "--holder",
            holder,
            "--profile",
            "human",
            "--op",
            "read",
            "--out",
            token.as_str(),
        ];
        args.extend(scope);
        let before = head(&f);
        f.out_of_scope(&args, "`periods`");
        assert_eq!(head(&f), before, "nothing is journaled");
        assert!(
            !f.dir.join(&token).exists(),
            "a refused grant writes no token"
        );
    }

    // A scope the book does not have would read nothing: refused before
    // issuance, with the refusal every other command gives for it.
    let before = head(&f);
    for (flag, typed, id, code) in [
        ("--period", "FY2099-P01", "FA-REF-021", 7),
        ("--account", "9999", "FA-REF-004", 3),
        ("--entity", "NOPE", "FA-REF-104", 3),
    ] {
        let (exit, unknown) = f.run(&[
            "capability",
            "issue",
            "--holder",
            "auditor-unknown",
            "--profile",
            "human",
            "--op",
            "read",
            flag,
            typed,
            "--out",
            "unknown.token",
            "--grant",
            "issue_capability",
        ]);
        assert_eq!(exit, code, "{flag}: {unknown:?}");
        assert_eq!(text(data(&unknown), "refusal_id"), id, "{unknown:?}");
        assert!(
            text(data(&unknown), "message").contains(typed),
            "{unknown:?}"
        );
        assert_eq!(head(&f), before);
        assert!(!f.dir.join("unknown.token").exists());
    }
}

/// fa-r8zg.48: naming what a caller typed must not tell them what a token
/// hides. Under a token for account 1000, account 4000 (which exists) and
/// 9999 (which does not) are refused with the same words, and neither
/// refusal suggests a code.
#[test]
fn a_hidden_account_and_a_missing_account_refuse_with_identical_text() {
    let f = Fixture::new();
    let (token, _) = f.issue_ops("scoped-preparer", &["read", "post"], &["--account", "1000"]);
    let evidence = {
        let listed = f.ok(&["document", "list"]);
        let documents = data(&listed).get("documents").and_then(Json::as_arr);
        text(&documents.expect("documents")[0], "oid").to_string()
    };
    for account in ["4000", "9999"] {
        std::fs::write(
            f.dir.join(format!("to-{account}.json")),
            format!(
                r#"{{"idempotency_key":"k","effective_date":"2026-03-10","legs":[{{"side":"debit","account":"1000","amount":"5.00 USD"}},{{"side":"credit","account":"{account}","amount":"5.00 USD"}}]}}"#
            ),
        )
        .unwrap();
    }
    for command in [
        "explain balance ACCOUNT --period FY2026-P03",
        "chart show ACCOUNT",
        "gl lots --account ACCOUNT",
        "gl detail --account ACCOUNT --from 2026-03-01 --to 2026-03-31",
        "open-items --account ACCOUNT",
        "sample uniform --account ACCOUNT --seed 7 --size 1",
        "tb --period FY2026-P03 --summary --root ACCOUNT",
        "post --intent to-ACCOUNT.json --evidence OID",
        "post --intent to-ACCOUNT.json --evidence OID --dry-run",
    ] {
        let refused = |account: &str| {
            let line = command
                .replace("ACCOUNT", account)
                .replace("OID", &evidence);
            let mut args = vec!["--token", token.as_str()];
            args.extend(line.split_whitespace());
            let (exit, event) = f.run(&args);
            let said = |key: &str| text(data(&event), key).replace(account, "ACCOUNT");
            assert_eq!(said("refusal_id"), "FA-REF-011", "{line}: {event:?}");
            assert!(!said("fix").contains("did you mean"), "{event:?}");
            (exit, said("message"), said("fix"))
        };
        assert_eq!(refused("4000"), refused("9999"), "{command}");
    }
}

/// Every launch-bound command whose `[[bound]]` rule does not say
/// `reach = "judged"` reaches the whole book at its head, so a token carrying
/// a periods, effective or known-at caveat is refused before the book is
/// opened (no book, no coordinate), never answered (fa-0x0: `fa event list`
/// used to answer one). The commands come from the registry, so a new rule
/// is covered the day it lands.
#[test]
fn every_command_that_does_not_judge_its_reach_refuses_a_scoped_token() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at").to_string();
    let held = ["read", "post", "verify", "reconcile", "produce"];
    // `issue` already grants read.
    let mut ops = Vec::new();
    for &op in &held[1..] {
        ops.extend(["--op", op, "--grant", op]);
    }
    let tokens: Vec<(String, &str)> = [
        (["--period", "FY2026-P03"], "`periods`", "march"),
        (
            ["--effective-through", "2026-03-31"],
            "`effective`",
            "through",
        ),
        (["--known-at-most", pin.as_str()], "`known_at`", "pinned"),
    ]
    .into_iter()
    .map(|(scope, caveat, holder)| {
        let mut args = ops.clone();
        args.extend(scope);
        (f.issue(holder, &args).0, caveat)
    })
    .collect();

    let reg = fa_cli::verbs::registry().unwrap();
    let switches = reg.switches();
    let mut exercised = 0;
    for (index, rule) in reg.bound.iter().enumerate() {
        if rule.judged
            || rule.ops.is_empty()
            || !rule.ops.iter().all(|op| held.contains(&op.as_str()))
        {
            continue;
        }
        let mut flags: Vec<&str> = Vec::new();
        for flag in rule.when_all.iter().chain(rule.when_any.first()) {
            flags.push(flag.as_str());
            if !switches.contains(&flag.as_str()) {
                flags.push("1");
            }
        }
        if let (Some(flag), Some(value)) = (&rule.flag, rule.values.first()) {
            flags.extend([flag.as_str(), value.as_str()]);
        }
        let present = |flag: &str| flags.contains(&flag);
        let value = |flag: &str| {
            flags
                .iter()
                .position(|f| *f == flag)
                .and_then(|i| flags.get(i + 1))
                .map(|v| (*v).to_string())
        };
        for verb in &rule.verbs {
            let registered = &reg.verb(verb).unwrap().subcommands;
            let candidates: Vec<Option<&str>> = if !rule.subcommands.is_empty() {
                rule.subcommands.iter().map(|s| Some(s.as_str())).collect()
            } else if !registered.is_empty() {
                registered.iter().map(|s| Some(s.as_str())).collect()
            } else {
                vec![None]
            };
            let arg = rule.args.first().map(String::as_str);
            // The first subcommand this rule decides (an earlier rule may
            // decide the others).
            let sub = candidates
                .into_iter()
                .find(|sub| {
                    reg.bound_rule(verb, *sub, arg, &present, &value)
                        .is_some_and(|(decided, _)| decided == index)
                })
                .unwrap_or_else(|| panic!("bound rule {index} decides no `{verb}` command"));
            let mut argv: Vec<&str> = vec![verb.as_str()];
            argv.extend(sub);
            argv.extend(arg);
            if verb == "query" && arg.is_none() {
                // Exercise reach admission with a syntactically valid query.
                argv.push("MATCH (n) RETURN n");
            }
            argv.extend(flags.iter().copied());
            for (token, caveat) in &tokens {
                let mut scoped = vec!["--token", token.as_str()];
                scoped.extend(argv.iter().copied());
                let (exit, event) = f.run(&scoped);
                assert_eq!(exit, 7, "rule {index}: {scoped:?}\n{event:?}");
                assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011", "{event:?}");
                let message = text(data(&event), "message");
                assert!(
                    message.contains("reaches the whole book") && message.contains(caveat),
                    "rule {index}: {scoped:?}: {message}"
                );
                assert_eq!(
                    event.get("book"),
                    Some(&Json::Null),
                    "{scoped:?}: {event:?}"
                );
                assert_eq!(
                    event.get("coordinate"),
                    Some(&Json::Null),
                    "{scoped:?}: {event:?}"
                );
            }
            exercised += 1;
        }
    }
    // Statement diffs, events, documents, drafts, scenarios, gl, verify,
    // export, proofs and the rest: well over the five judged readers.
    assert!(exercised >= 40, "only {exercised} commands exercised");

    // The judged readers still answer inside the scope.
    let (march, _) = &tokens[0];
    f.ok(&[
        "--token",
        march,
        "tb",
        "--period",
        "FY2026-P03",
        "--activity",
    ]);
}

/// fa-5c1 (planted negative): a query reads the whole graph, so a token
/// scoped to one account is refused every statement before the book is
/// opened. A statement naming an account inside the scope and one naming an
/// account outside it get the same envelope: the refusal tells the holder
/// nothing about the chart, and no answer is filtered down to the scope.
#[test]
fn an_account_scoped_token_is_refused_every_query_before_the_book_is_opened() {
    let f = Fixture::new();
    let (cashier, _) = f.issue("query-account", &["--account", "1000"]);
    let refused = |statement: &str| {
        let (exit, event) = f.run(&["--token", &cashier, "query", statement]);
        assert_eq!(exit, 7, "{statement}: {event:?}");
        assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011", "{event:?}");
        let message = text(data(&event), "message");
        assert!(
            message.contains("reaches the whole book") && message.contains("`accounts`"),
            "{statement}: {message}"
        );
        assert_eq!(event.get("book"), Some(&Json::Null), "{event:?}");
        assert_eq!(event.get("coordinate"), Some(&Json::Null), "{event:?}");
        event
    };
    let inside = refused("MATCH (a:Account) WHERE a.code = '1000' RETURN a.code");
    let outside = refused("MATCH (a:Account) WHERE a.code = '4000' RETURN a.code");
    // The probes differ only by the statement each refusal echoes back.
    for field in ["event", "authority", "book", "certificate", "coordinate"] {
        assert_eq!(inside.get(field), outside.get(field), "{field}");
    }
    for field in ["refusal_id", "class", "exit", "cite"] {
        assert_eq!(
            data(&inside).get(field),
            data(&outside).get(field),
            "{field}"
        );
    }
    assert_eq!(
        text(data(&inside), "message").replace("'1000'", "'4000'"),
        text(data(&outside), "message"),
        "the probes are indistinguishable"
    );
    // The same statement answers for an unscoped reader.
    let (reader, _) = f.issue("query-reader", &[]);
    let rows = f.rows(&[
        "--token",
        &reader,
        "query",
        "MATCH (a:Account) WHERE a.code = '4000' RETURN a.code",
    ]);
    assert_eq!(rows, json::parse(r#"[["4000"]]"#).unwrap());
}

#[test]
fn direct_procedure_certification_admits_current_whole_book_read_and_produce_before_open() {
    let f = Fixture::new();
    let (reader, _) = f.issue("procedure-reader", &[]);
    let (producer, _) = f.issue_ops("procedure-producer", &["read", "produce"], &[]);
    let (bank_reader, _) = f.issue_ops(
        "procedure-bank-reader",
        &["read", "reconcile", "produce"],
        &[],
    );
    let (scoped, _) = f.issue_ops(
        "procedure-account-scoped",
        &["read", "produce"],
        &["--account", "1000"],
    );
    let plain = f.ok(&["--token", &reader, "procedure", "run", "jet.round_amounts"]);
    assert_eq!(text(&plain, "event"), "procedure_run");
    let head = || {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    let before = head();
    for (token, missing) in [(&reader, "produce"), (&scoped, "reaches the whole book")] {
        for output_only in [false, true] {
            let mut arguments = vec![
                "--token",
                token.as_str(),
                "procedure",
                "run",
                "jet.round_amounts",
            ];
            if output_only {
                arguments.extend(["--certificate-out", "denied-procedure.certificate"]);
            } else {
                arguments.push("--certify");
            }
            let (exit, error) = f.run(&arguments);
            assert_eq!(exit, 7, "{arguments:?}: {error:?}");
            assert!(text(data(&error), "message").contains(missing), "{error:?}");
            assert_eq!(error.get("book"), Some(&Json::Null), "{error:?}");
            assert_eq!(error.get("coordinate"), Some(&Json::Null), "{error:?}");
            assert_eq!(head(), before, "the refused call never opens the book");
        }
    }
    assert!(!f.dir.join("denied-procedure.certificate").exists());

    // Certifying a bank procedure still needs the separate reconcile right,
    // before its source population or even the book's coordinate is observed.
    for selector in [
        "recon.bank_statement_drift",
        "recon.bank_statement_drift@1",
        "graph.kiting",
        "graph.kiting@1",
    ] {
        for operation in [
            vec!["procedure", "run", selector],
            vec!["procedure", "run", selector, "--certify"],
            vec!["finding", "record", selector],
        ] {
            let mut arguments = vec!["--token", producer.as_str()];
            arguments.extend(operation);
            let (exit, error) = f.run(&arguments);
            assert_eq!(exit, 7, "{arguments:?}: {error:?}");
            assert!(text(data(&error), "message").contains("reconcile"));
            assert_eq!(error.get("book"), Some(&Json::Null));
            assert_eq!(error.get("coordinate"), Some(&Json::Null));
            assert_eq!(head(), before);
        }
    }

    // Exact instrument identities/value dates require the already established
    // native full-source bank authority, even before opening an empty book.
    for selector in ["graph.kiting", "graph.kiting@1"] {
        for operation in [
            vec!["procedure", "run", selector],
            vec!["procedure", "run", selector, "--certify"],
            vec!["finding", "record", selector],
        ] {
            let mut arguments = vec!["--token", bank_reader.as_str()];
            arguments.extend(operation);
            let (exit, error) = f.run(&arguments);
            assert_eq!(exit, 7, "{arguments:?}: {error:?}");
            assert!(text(data(&error), "message").contains("privileged"));
            assert_eq!(error.get("book"), Some(&Json::Null));
            assert_eq!(error.get("coordinate"), Some(&Json::Null));
            assert_eq!(head(), before);
        }
    }

    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args([
            "--book",
            "book",
            "--token",
            &producer,
            "procedure",
            "run",
            "jet.round_amounts",
            "--effective-through",
            "2026-03-31",
            "--certificate-out",
            "admitted-procedure.certificate",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("certify with explicit read and produce authority");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}\n{:?}", output.stderr);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    for line in &lines {
        fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
    }
    let report = json::parse(lines[0]).unwrap();
    let metadata = json::parse(lines[1]).unwrap();
    assert_eq!(text(&report, "event"), "procedure_run");
    assert_eq!(text(&metadata, "event"), "report_certificate");
    let oid = text(data(&metadata), "oid");
    assert_eq!(text(&report, "certificate"), oid);
    let encoded = std::fs::read(f.dir.join("admitted-procedure.certificate")).unwrap();
    fa::procedure_certificate::ProcedureCertificate::decode(&encoded).unwrap();
    let replayed = f.ok(&["--token", &reader, "replay", &format!("C:{oid}")]);
    assert_eq!(data(&replayed), data(&report));
    assert_eq!(
        number(data(&f.ok(&["finding", "runs"])), "total_recorded_runs"),
        0
    );
}

#[test]
fn constant_procedure_calls_admit_the_direct_operations_before_opening_the_book() {
    let f = Fixture::new();
    let (reader, _) = f.issue("query-procedure-reader", &[]);
    let (producer, _) = f.issue_ops("query-procedure-producer", &["read", "produce"], &[]);
    let (scoped, _) = f.issue_ops(
        "query-procedure-scoped",
        &["read", "produce"],
        &["--account", "1000"],
    );
    let statement = "CALL fa.jet('round_amounts@2', {round_power: 2}) EFFECTIVE AT '2026-03-31'";
    let head = || {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    let before = head();
    for (token, message) in [(&reader, "produce"), (&scoped, "reaches the whole book")] {
        for mode in ["certify", "file", "explain"] {
            let query = if mode == "explain" {
                format!("EXPLAIN (CERTIFICATE) {statement}")
            } else {
                statement.to_string()
            };
            let mut arguments = vec!["--token", token.as_str(), "query", query.as_str()];
            match mode {
                "certify" => arguments.push("--certify"),
                "file" => arguments.extend(["--certificate-out", "denied-query-procedure.cert"]),
                _ => {}
            }
            let (exit, error) = f.run(&arguments);
            assert_eq!(exit, 7, "{arguments:?}: {error:?}");
            assert!(text(data(&error), "message").contains(message), "{error:?}");
            assert_eq!(error.get("book"), Some(&Json::Null), "{error:?}");
            assert_eq!(error.get("coordinate"), Some(&Json::Null), "{error:?}");
            assert_eq!(head(), before, "refusal must precede access logging");
        }
    }
    for selector in ["bank_statement_drift", "bank_statement_drift@1"] {
        for mode in ["plain", "certify", "file", "explain"] {
            let call = format!("CALL fa.recon('{selector}')");
            let query = if mode == "explain" {
                format!("EXPLAIN (CERTIFICATE) {call}")
            } else {
                call
            };
            let mut arguments = vec!["--token", producer.as_str(), "query", query.as_str()];
            match mode {
                "certify" => arguments.push("--certify"),
                "file" => arguments.extend(["--certificate-out", "denied-query-procedure.cert"]),
                _ => {}
            }
            let (exit, error) = f.run(&arguments);
            assert_eq!(exit, 7, "{arguments:?}: {error:?}");
            assert!(
                text(data(&error), "message").contains("reconcile"),
                "{error:?}"
            );
            assert_eq!(error.get("book"), Some(&Json::Null));
            assert_eq!(error.get("coordinate"), Some(&Json::Null));
            assert_eq!(head(), before);
        }
    }
    for (query, expected_exit) in [
        ("CALL fa.jet('round_amounts@01')", 3),
        ("CALL fa.jet('round_amounts@65535')", 2),
        ("CALL fa.jet('round_amounts') YIELD findings", 3),
    ] {
        let (exit, error) = f.run(&[
            "--token",
            &producer,
            "query",
            query,
            "--certificate-out",
            "denied-query-procedure.cert",
        ]);
        assert_eq!(exit, expected_exit, "{query}: {error:?}");
        assert_eq!(error.get("book"), Some(&Json::Null));
        assert_eq!(error.get("coordinate"), Some(&Json::Null));
        assert_eq!(
            head(),
            before,
            "invalid selectors are judged without opening"
        );
    }
    assert!(!f.dir.join("denied-query-procedure.cert").exists());

    let query = format!("EXPLAIN (CERTIFICATE) {statement} AS KNOWN AT {before}");
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args([
            "--book",
            "book",
            "--token",
            &producer,
            "query",
            &query,
            "--certificate-out",
            "admitted-query-procedure.cert",
            "--json",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("certify a constant CALL with direct read and produce authority");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}\n{:?}", output.stderr);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    for line in &lines {
        fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
    }
    let report = json::parse(lines[0]).unwrap();
    let metadata = json::parse(lines[1]).unwrap();
    assert_eq!(text(&report, "event"), "procedure_run");
    assert_eq!(text(&metadata, "event"), "report_certificate");
    let oid = text(data(&metadata), "oid");
    assert_eq!(text(&report, "certificate"), oid);
    let encoded = std::fs::read(f.dir.join("admitted-query-procedure.cert")).unwrap();
    let certificate = fa::procedure_certificate::ProcedureCertificate::decode(&encoded).unwrap();
    assert_eq!(certificate.known_at().0, u64::try_from(before).unwrap());
    assert_eq!(certificate.report().version, 2);
    let replayed = f.ok(&["--token", &reader, "replay", &format!("C:{oid}")]);
    assert_eq!(data(&replayed), data(&report));
    assert_eq!(
        number(data(&f.ok(&["finding", "runs"])), "total_recorded_runs"),
        0
    );
}

#[test]
fn per_row_open_amount_uses_the_existing_query_authority_boundary() {
    let f = Fixture::new();
    let statement = "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code:'1000'}) CALL fa.open_amount(l) YIELD open, age_days WHERE age_days >= 20 RETURN a.code AS account, open, age_days EFFECTIVE AT '2026-03-31'";
    let (reader, _) = f.issue_ops("pipeline-reader", &["read", "produce"], &[]);
    let rows = f.rows(&["--token", &reader, "query", statement]);
    assert_eq!(rows, json::parse(r#"[["1000","5",21]]"#).unwrap());

    let (scoped, _) = f.issue_ops(
        "pipeline-scoped",
        &["read", "produce"],
        &["--account", "1000"],
    );
    for statement in [statement.to_string(), statement.replace("'1000'", "'4000'")] {
        for (query, certify) in [
            (statement.clone(), false),
            (statement.clone(), true),
            (format!("EXPLAIN (CERTIFICATE) {statement}"), false),
        ] {
            let mut args = vec!["--token", scoped.as_str(), "query", query.as_str()];
            if certify {
                args.push("--certify");
            }
            let (exit, event) = f.run(&args);
            assert_eq!(exit, 7, "{event:?}");
            assert_eq!(text(data(&event), "refusal_id"), "FA-REF-011");
            assert!(text(data(&event), "message").contains("reaches the whole book"));
            assert_eq!(
                event.get("book"),
                Some(&Json::Null),
                "scope denied before book open"
            );
            assert_eq!(event.get("coordinate"), Some(&Json::Null));
        }
    }

    let (read_only, _) = f.issue("pipeline-read-only", &[]);
    assert_eq!(f.rows(&["--token", &read_only, "query", statement]), rows);
    for (query, certify) in [
        (statement.to_string(), true),
        (format!("EXPLAIN (CERTIFICATE) {statement}"), false),
    ] {
        let mut args = vec!["--token", read_only.as_str(), "query", query.as_str()];
        if certify {
            args.push("--certify");
        }
        let (exit, event) = f.run(&args);
        assert_eq!(exit, 7, "{event:?}");
        assert!(text(data(&event), "message").contains("produce"));
        assert_eq!(event.get("book"), Some(&Json::Null));
        assert_eq!(event.get("coordinate"), Some(&Json::Null));

        // A certificate emits two events; the single-event fixture runner
        // remains appropriate for the authority refusals above.
        let mut command = Command::new(env!("CARGO_BIN_EXE_fa"));
        command
            .current_dir(&f.dir)
            .args(["--book", "book", "--token", &reader, "query", &query]);
        if certify {
            command.arg("--certify");
        }
        let output = command
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("certify pipeline");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{stdout}\n{:?}", output.stderr);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        for line in &lines {
            fa_cli::verbs::registry().unwrap().check_line(line).unwrap();
        }
        let certified = json::parse(lines[0]).unwrap();
        let certificate = json::parse(lines[1]).unwrap();
        assert_eq!(text(&certified, "event"), "query_rows");
        assert_eq!(data(&certified).get("rows"), Some(&rows));
        assert_eq!(text(&certificate, "event"), "report_certificate");
        let oid = text(data(&certificate), "oid");
        let replayed = f.ok(&["--token", &reader, "replay", &format!("C:{oid}")]);
        assert_eq!(data(&replayed), data(&certified));
    }
}

/// A pinned auditor reads a complete historical ledger prefix under current
/// authority. Output selectors cannot widen account or date caveats, and
/// certificate retention remains a separately admitted operation.
#[test]
fn pinned_auditors_read_plain_ledger_detail_and_roll_forward_at_their_prefix() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let later = (pin + 1).to_string();
    let (pinned, commitment) = f.issue_ops(
        "ledger-pinned",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    let before = head(&f);
    for sub in ["detail", "roll-forward"] {
        // Omit --unit deliberately: the default must be read from the
        // authorized historical Book row, not from current book metadata.
        let selected = [
            "gl",
            sub,
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-04-30",
            "--as-known-at",
            pin_text.as_str(),
        ];
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend(selected);
        let read = f.ok(&scoped);
        assert_eq!(data(&read), data(&f.ok(&selected)));
        assert_eq!(number(read.get("coordinate").unwrap(), "known_at"), pin);
        assert_ne!(
            data(&read),
            data(&f.ok(&selected[..8])),
            "the later April posting must not enter the historical report"
        );
        // A read-only token's read writes exactly one thing, its AccessEvent
        // (fa-7dw): every head advance since `before` is one, so no
        // certificate was retained.
        let recorded = number(
            data(&f.ok(&["access", "log", "--since", &before.to_string()])),
            "count",
        );
        assert!(recorded >= 1, "the token read is recorded");
        assert_eq!(
            head(&f),
            before + recorded,
            "plain reads write only their AccessEvents; they never retain a certificate"
        );
        // Every refusal below precedes the book: nothing, not even an
        // AccessEvent, is written.
        let settled = head(&f);

        for suffix in [
            vec![],
            vec!["--as-known-at", "HEAD"],
            vec!["--as-known-at", later.as_str()],
            vec!["--as-known-at", "2026-03-31T00:00:00Z"],
        ] {
            let mut outside = vec!["--token", pinned.as_str()];
            outside.extend_from_slice(&selected[..8]);
            outside.extend(suffix);
            let (exit, error) = f.run(&outside);
            assert_eq!(exit, 7, "{outside:?}: {error:?}");
            assert_eq!(text(data(&error), "refusal_id"), "FA-REF-011");
            assert!(text(data(&error), "message").contains("known_at"));
            assert_eq!(error.get("book"), Some(&Json::Null));
            assert_eq!(error.get("coordinate"), Some(&Json::Null));
        }
        // Certificate publication/replay still requires its own complete
        // native closure and head authority; a plain read grant is not enough.
        let output = format!("refused-{sub}.certificate");
        let mut retaining = scoped.clone();
        retaining.extend(["--certificate-out", &output]);
        f.out_of_scope(&retaining, "known_at");
        assert!(!f.dir.join(output).exists());
        assert_eq!(head(&f), settled);
    }

    for (holder, scope, caveat) in [
        ("ledger-march", vec!["--period", "FY2026-P03"], "periods"),
        (
            "ledger-through",
            vec!["--effective-through", "2026-04-30"],
            "effective",
        ),
        ("ledger-account", vec!["--account", "1000"], "accounts"),
    ] {
        let (token, _) = f.issue(holder, &scope);
        let before = head(&f);
        for sub in ["detail", "roll-forward"] {
            f.out_of_scope(
                &[
                    "--token",
                    &token,
                    "gl",
                    sub,
                    "--account",
                    "1000",
                    "--from",
                    "2026-03-01",
                    "--to",
                    "2026-03-31",
                    "--as-known-at",
                    &pin_text,
                ],
                caveat,
            );
        }
        assert_eq!(head(&f), before);
    }

    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let revoked_head = head(&f);
    for sub in ["detail", "roll-forward"] {
        let (exit, error) = f.run(&[
            "--token",
            &pinned,
            "gl",
            sub,
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-04-30",
            "--as-known-at",
            &pin_text,
        ]);
        assert_eq!(exit, 7, "{error:?}");
        assert_eq!(text(data(&error), "refusal_id"), "FA-REF-023");
        assert_eq!(error.get("book"), Some(&Json::Null));
        assert_eq!(error.get("coordinate"), Some(&Json::Null));
    }
    assert_eq!(head(&f), revoked_head);
}

/// Plain aging admits its entire recorded prefix before folding or resolving
/// historical account metadata. Presentation filters are not scope predicates.
#[test]
fn pinned_auditors_read_plain_aging_at_their_prefix() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let later = (pin + 1).to_string();
    let (pinned, commitment) = f.issue_ops(
        "aging-pinned",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    let before = head(&f);
    for basis in [None, Some("effective-date"), Some("due-date")] {
        let mut selected = vec!["gl", "aging", "--account", "1000", "--as-of", "2026-04-30"];
        if let Some(basis) = basis {
            selected.extend(["--basis", basis]);
        }
        let current = f.ok(&selected);
        let mut historical = selected.clone();
        historical.extend(["--as-known-at", pin_text.as_str()]);
        let expected = f.ok(&historical);
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend(historical);
        let read = f.ok(&scoped);
        assert_eq!(data(&read), data(&expected));
        assert_eq!(number(read.get("coordinate").unwrap(), "known_at"), pin);
        // This is an accounting difference, not just a different coordinate:
        // April contributes a second open item only at the head. Without
        // contractual terms, due-date aging retains honest unscheduled items.
        let item_key = if basis == Some("due-date") {
            "unscheduled"
        } else {
            "items"
        };
        let items = |event: &Json| match data(event).get(item_key) {
            Some(Json::Arr(items)) => items.clone(),
            _ => panic!("missing {item_key}: {event:?}"),
        };
        assert_eq!(items(&read).len(), 1, "{read:?}");
        assert_eq!(items(&current).len(), 2, "{current:?}");
        assert_eq!(text(&items(&read)[0], "original"), "5.00 USD");
        eprintln!(
            "pinned-aging argv={scoped:?} exit=0 event={} known_at={pin} items=1 head_items=2",
            text(&read, "event")
        );

        let settled = head(&f);
        for suffix in [
            vec![],
            vec!["--as-known-at", "HEAD"],
            vec!["--as-known-at", later.as_str()],
            vec!["--as-known-at", "2026-03-31T00:00:00Z"],
        ] {
            let mut outside = vec!["--token", pinned.as_str()];
            outside.extend_from_slice(&selected);
            outside.extend(suffix);
            f.out_of_scope(&outside, "known_at");
        }
        let mut reconcile = scoped.clone();
        reconcile.push("--reconcile");
        f.out_of_scope(&reconcile, "known_at");
        let mut certifying = scoped.clone();
        certifying.push("--certify");
        f.out_of_scope(&certifying, "known_at");
        let output = format!("refused-aging-{}.certificate", basis.unwrap_or("default"));
        let mut retaining = scoped.clone();
        retaining.extend(["--certificate-out", output.as_str()]);
        f.out_of_scope(&retaining, "known_at");
        assert!(!f.dir.join(output).exists());
        assert_eq!(head(&f), settled, "refusals publish no AccessEvent");
    }
    let recorded = number(
        data(&f.ok(&["access", "log", "--since", &before.to_string()])),
        "count",
    );
    assert_eq!(recorded, 3, "one AccessEvent per admitted token read");
    assert_eq!(head(&f), before + recorded);

    for (holder, scope, caveat) in [
        ("aging-march", vec!["--period", "FY2026-P03"], "periods"),
        (
            "aging-through",
            vec!["--effective-through", "2026-04-30"],
            "effective",
        ),
        ("aging-account", vec!["--account", "1000"], "accounts"),
    ] {
        let (token, _) = f.issue(holder, &scope);
        let before = head(&f);
        for basis in ["effective-date", "due-date"] {
            f.out_of_scope(
                &[
                    "--token",
                    &token,
                    "gl",
                    "aging",
                    "--account",
                    "1000",
                    "--as-of",
                    "2026-04-30",
                    "--basis",
                    basis,
                    "--as-known-at",
                    &pin_text,
                ],
                caveat,
            );
        }
        assert_eq!(head(&f), before);
    }
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let revoked_head = head(&f);
    for basis in ["effective-date", "due-date"] {
        let args = [
            "--token",
            &pinned,
            "gl",
            "aging",
            "--account",
            "1000",
            "--as-of",
            "2026-04-30",
            "--basis",
            basis,
            "--as-known-at",
            &pin_text,
        ];
        let (exit, error) = f.run(&args);
        assert_eq!(exit, 7, "{args:?}: {error:?}");
        assert_eq!(text(data(&error), "refusal_id"), "FA-REF-023");
        assert_eq!(error.get("book"), Some(&Json::Null));
        assert_eq!(error.get("coordinate"), Some(&Json::Null));
    }
    assert_eq!(head(&f), revoked_head);
}

#[test]
fn pinned_auditors_read_plain_cash_flow_at_their_prefix() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let (pinned, commitment) = f.issue("cash-flow-pinned", &["--known-at-most", &pin_text]);
    let (producer, _) = f.issue_ops(
        "cash-flow-pinned-producer",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    let source = f.ok(&[
        "gl",
        "detail",
        "--account",
        "1000",
        "--from",
        "2026-03-01",
        "--to",
        "2026-04-30",
        "--as-known-at",
        &pin_text,
    ]);
    let lines = data(&source).get("lines").and_then(Json::as_arr).unwrap();
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    let assignment = json::obj(vec![
        ("entry_digest", line.get("entry_digest").unwrap().clone()),
        ("leg_index", line.get("leg_index").unwrap().clone()),
        ("activity", json::s("operating")),
    ]);
    let direct = json::obj(vec![
        ("name", json::s("cash-pinned")),
        ("assignments", Json::Arr(vec![assignment])),
    ]);
    let rules = json::obj(vec![
        ("name", json::s("cash-pinned")),
        (
            "account_rules",
            Json::Arr(vec![json::obj(vec![
                ("account", json::s("4000")),
                ("activity", json::s("operating")),
            ])]),
        ),
    ]);
    let split = json::obj(vec![
        ("name", json::s("cash-pinned")),
        (
            "splits",
            Json::Arr(vec![json::obj(vec![
                ("entry_digest", line.get("entry_digest").unwrap().clone()),
                ("leg_index", line.get("leg_index").unwrap().clone()),
                ("reason", json::s("The original operating receipt")),
                (
                    "portions",
                    Json::Arr(vec![json::obj(vec![
                        ("activity", json::s("operating")),
                        ("amount", json::s("5.00 USD")),
                    ])]),
                ),
            ])]),
        ),
    ]);
    let mut indirect = rules.clone();
    let Json::Obj(fields) = &mut indirect else {
        unreachable!()
    };
    fields.push(("adjustments".into(), Json::Arr(Vec::new())));
    let before = head(&f);
    let mut questions = Vec::new();
    for (kind, event, policy, indirect) in [
        ("explicit", "cash_flow", direct, false),
        ("rules", "policy_cash_flow", rules, false),
        ("split", "split_cash_flow", split, false),
        ("indirect", "indirect_cash_flow", indirect, true),
    ] {
        let policy_path = format!("{kind}-cash-policy.json");
        std::fs::write(f.dir.join(&policy_path), policy.render()).unwrap();
        let mut selected = vec![
            "gl",
            "cash-flow",
            "--account",
            "1000",
            "--from",
            "2026-03-01",
            "--to",
            "2026-04-30",
            "--policy",
            policy_path.as_str(),
        ];
        if indirect {
            selected.extend([
                "--indirect",
                "--income-period",
                "FY2026-P03",
                "--income-period",
                "FY2026-P04",
            ]);
        }
        let mut historical = selected.clone();
        historical.extend(["--as-known-at", pin_text.as_str()]);
        let expected = f.ok(&historical);
        let mut scoped = vec!["--token", pinned.as_str()];
        scoped.extend_from_slice(&historical);
        let read = f.ok(&scoped);
        assert_eq!(text(&read, "event"), event);
        assert_eq!(data(&read), data(&expected));
        assert_eq!(number(read.get("coordinate").unwrap(), "known_at"), pin);
        let units = data(&read).get("units").and_then(Json::as_arr).unwrap();
        assert_eq!(units.len(), 1);
        assert_eq!(text(&units[0], "opening"), "0.00 USD");
        if indirect {
            assert_eq!(text(&units[0], "operating"), "5.00 USD");
        } else {
            let operating = units[0].get("operating").unwrap();
            assert_eq!(text(operating, "inflows"), "5.00 USD");
            assert_eq!(text(operating, "outflows"), "0.00 USD");
            assert_eq!(text(operating, "net"), "5.00 USD");
        }
        for field in ["net_change", "closing"] {
            assert_eq!(text(&units[0], field), "5.00 USD", "{kind}/{field}");
        }
        // Account rules classify both real receipts at HEAD, while the pin
        // includes only March's receipt, even across the same effective window.
        if kind == "rules" || indirect {
            let current = f.ok(&selected);
            let units = data(&current).get("units").and_then(Json::as_arr).unwrap();
            assert_eq!(text(&units[0], "closing"), "12.00 USD");
        }
        let settled = head(&f);
        let later = (pin + 1).to_string();
        for suffix in [
            vec![],
            vec!["--as-known-at", "HEAD"],
            vec!["--as-known-at", later.as_str()],
            vec!["--as-known-at", "2026-03-31T00:00:00Z"],
        ] {
            let mut outside = vec!["--token", pinned.as_str()];
            outside.extend_from_slice(&selected);
            outside.extend(suffix);
            let policy_index = outside.iter().position(|word| *word == "--policy").unwrap() + 1;
            outside[policy_index] = "missing-cash-policy.json";
            f.out_of_scope(&outside, "known_at");
        }
        let output = format!("{kind}-cash-certificate.bin");
        let mut certified = vec!["--token", producer.as_str()];
        certified.extend_from_slice(&historical);
        certified.extend(["--certify", "--certificate-out", output.as_str()]);
        f.out_of_scope(&certified, "known_at");
        assert!(!f.dir.join(output).exists());
        assert_eq!(head(&f), settled, "refusals publish no AccessEvent");
        questions.push(
            historical
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
        );
    }
    let recorded = number(
        data(&f.ok(&["access", "log", "--since", &before.to_string()])),
        "count",
    );
    assert_eq!(
        recorded, 4,
        "one AccessEvent per admitted logical token read"
    );
    assert_eq!(head(&f), before + recorded);
    for (holder, scope, caveat) in [
        (
            "cash-flow-period",
            vec!["--period", "FY2026-P03"],
            "periods",
        ),
        (
            "cash-flow-effective",
            vec!["--effective-through", "2026-04-30"],
            "effective",
        ),
        ("cash-flow-account", vec!["--account", "1000"], "accounts"),
    ] {
        let (token, _) = f.issue(holder, &scope);
        let settled = head(&f);
        for question in &questions {
            let mut denied = vec!["--token", token.as_str()];
            denied.extend(question.iter().map(String::as_str));
            f.out_of_scope(&denied, caveat);
            let policy_index = denied.iter().position(|word| *word == "--policy").unwrap() + 1;
            denied[policy_index] = "missing-cash-policy.json";
            f.out_of_scope(&denied, caveat);
        }
        assert_eq!(head(&f), settled);
    }
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let settled = head(&f);
    for question in &questions {
        let mut denied = vec!["--token", pinned.as_str()];
        denied.extend(question.iter().map(String::as_str));
        let (exit, refusal) = f.run(&denied);
        assert_eq!(exit, 7, "{refusal:?}");
        assert!(text(data(&refusal), "message").contains("revoked"));
    }
    assert_eq!(head(&f), settled);
}

/// A statement's columns are judged by what their basis folds (fa-0x0): an
/// activity statement reaches exactly its periods, a stock statement every
/// period through its latest one, both at the selected frontier. Inside the
/// scope the answer is the owner's; outside it the read is refused.
#[test]
fn a_statement_reaches_what_its_basis_folds() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at").to_string();
    let (march, _) = f.issue("examiner-march", &["--period", "FY2026-P03"]);
    let (through, _) = f.issue("examiner-through", &["--effective-through", "2026-03-31"]);
    let (pinned, _) = f.issue("examiner-pinned", &["--known-at-most", &pin]);
    let same = |token: &str, args: &[&str]| {
        let mut scoped = vec!["--token", token];
        scoped.extend_from_slice(args);
        assert_eq!(
            data(&f.ok(&scoped)),
            data(&f.ok(args)),
            "{args:?}: the owner's statement"
        );
    };
    let refused = |token: &str, args: &[&str], caveat: &str| {
        let mut scoped = vec!["--token", token];
        scoped.extend_from_slice(args);
        f.out_of_scope(&scoped, caveat);
    };
    let income = ["statement", "income-statement", "--for", "FY2026-P03"];
    let balance = ["statement", "balance-sheet", "--for", "FY2026-P03"];

    same(&march, &income);
    refused(
        &march,
        &[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--compare",
            "FY2026-P04",
        ],
        "`periods`",
    );
    refused(&march, &balance, "`periods`");

    same(&through, &balance);
    same(&through, &income);
    refused(
        &through,
        &["statement", "balance-sheet", "--for", "FY2026-P04"],
        "`effective`",
    );

    let at_pin = [
        "statement",
        "balance-sheet",
        "--for",
        "FY2026-P04",
        "--as-known-at",
        pin.as_str(),
    ];
    same(&pinned, &at_pin);
    refused(
        &pinned,
        &["statement", "balance-sheet", "--for", "FY2026-P04"],
        "`known_at`",
    );
    // A diff compares two frontiers and is not judged column by column: it
    // reaches the whole book, so every scoped token is refused.
    refused(
        &through,
        &[
            "statement",
            "diff",
            "--definition",
            "balance-sheet",
            "--for",
            "FY2026-P03",
            "--before",
            "1",
        ],
        "reaches the whole book",
    );
}

#[test]
fn known_at_bounded_and_scoped_tokens_admit_at_pin_and_never_leak_head_or_access_on_refusal() {
    let f = Fixture::bank();
    let march_vid = text(data(&f.march), "vid").to_string();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let past_pin = (pin + 1).to_string();
    let zero_digest = "0000000000000000000000000000000000000000000000000000000000000000";

    let (pinned, _) = f.issue("w23-pinned", &["--known-at-most", &pin_text]);
    let (pinned_producer, _) = f.issue_ops(
        "w23-pinned-producer",
        &["read", "produce"],
        &["--known-at-most", &pin_text],
    );
    let (march_only, _) = f.issue_ops(
        "w23-march-only",
        &["read", "produce"],
        &["--period", "FY2026-P03"],
    );
    let (through_march, _) = f.issue("w23-through-march", &["--effective-through", "2026-03-31"]);
    let (cash_only, _) = f.issue("w23-cash-only", &["--account", f.cash]);
    let (readonly_whole, _) = f.issue("w23-readonly-whole", &[]);

    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };
    assert!(head(&f) > pin);

    // 1. Positive proofs: a `known_at_most`-pinned reader succeeds at `--as-known-at <pin>`
    //    across lot-policy, chart roles, rule list, regulatory schedule, and external-feed
    //    reconciliation. Every envelope coordinate reports the selected prefix.
    let lot_args = [
        "chart",
        "lot-policy",
        "show",
        "--account",
        f.cash,
        "--as-known-at",
        &pin_text,
    ];
    let mut lot_token_args = vec!["--token", pinned.as_str()];
    lot_token_args.extend(lot_args);
    let lot_policy = f.ok(&lot_token_args);
    assert_eq!(
        number(lot_policy.get("coordinate").unwrap(), "known_at"),
        pin
    );
    assert_eq!(data(&lot_policy), data(&f.ok(&lot_args)));

    let roles = f.ok(&[
        "--token",
        &pinned,
        "chart",
        "roles",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(
        number(roles.get("coordinate").unwrap(), "known_at"),
        pin,
        "chart roles must pin coordinate.known_at to the historical prefix, not HEAD"
    );
    assert_eq!(
        data(&roles),
        data(&f.ok(&["chart", "roles", "--as-known-at", &pin_text]))
    );

    let rules = f.ok(&[
        "--token",
        &pinned,
        "rule",
        "list",
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(number(rules.get("coordinate").unwrap(), "known_at"), pin);
    assert_eq!(
        data(&rules),
        data(&f.ok(&["rule", "list", "--as-known-at", &pin_text]))
    );

    // Even when `rule show` exits 2 for an unknown digest at an admitted prefix,
    // its coordinate must report `pin` and never leak HEAD.
    let (exit, missing_rule) = f.run(&[
        "--token",
        &pinned,
        "rule",
        "show",
        zero_digest,
        "--as-known-at",
        &pin_text,
    ]);
    assert_eq!(exit, 2, "{missing_rule:?}");
    assert_eq!(
        number(missing_rule.get("coordinate").unwrap(), "known_at"),
        pin,
        "missing-rule usage error must keep the pinned sequence, not HEAD"
    );

    let reg_args = [
        "statement",
        "regulatory",
        "--form",
        "041",
        "--schedule",
        "RC",
        "--quarter",
        "2026Q1",
        "--for",
        "FY2026-P03",
        "--as-known-at",
        pin_text.as_str(),
    ];
    let expected_reg = f.ok_events(&reg_args);
    let mut scoped_reg = vec!["--token", pinned.as_str()];
    scoped_reg.extend_from_slice(&reg_args);
    let actual_reg = f.ok_events(&scoped_reg);
    assert_eq!(actual_reg.len(), 2, "{actual_reg:?}");
    for (actual, expected) in actual_reg.iter().zip(expected_reg.iter()) {
        assert_eq!(number(actual.get("coordinate").unwrap(), "known_at"), pin);
        assert_eq!(data(actual), data(expected));
    }

    let feed_args = [
        "subledger",
        "reconcile-feed",
        "payroll",
        "--control",
        f.cash,
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        pin_text.as_str(),
    ];
    let expected_feed = f.ok(&feed_args);
    let mut scoped_feed = vec!["--token", pinned.as_str()];
    scoped_feed.extend_from_slice(&feed_args);
    let actual_feed = f.ok(&scoped_feed);
    assert_eq!(
        number(actual_feed.get("coordinate").unwrap(), "known_at"),
        pin
    );
    assert_eq!(data(&actual_feed), data(&expected_feed));

    // 2. Negative pre-stamp + zero-AccessEvent proofs across all seven read surfaces:
    //    requesting HEAD or a sequence past the pin, or using an out-of-scope token,
    //    must refuse BEFORE `open_admitted` stamps book/HEAD or publishes an AccessEvent.
    let settled = head(&f);
    for (token, caveat) in [
        (&pinned, "`known_at`"),
        (&march_only, "`periods`"),
        (&through_march, "`effective`"),
        (&cash_only, "`accounts`"),
    ] {
        f.out_of_scope_unstamped(
            &[
                "--token",
                token,
                "chart",
                "lot-policy",
                "show",
                "--account",
                f.cash,
            ],
            caveat,
        );
    }

    let commands: Vec<Vec<&str>> = vec![
        vec!["chart", "roles"],
        vec!["rule", "list"],
        vec!["rule", "show", zero_digest],
        vec![
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            "RC",
            "--quarter",
            "2026Q1",
            "--for",
            "FY2026-P03",
        ],
        vec![
            "subledger",
            "reconcile-feed",
            "payroll",
            "--control",
            f.cash,
            "--as-of",
            "2026-03-31",
        ],
        vec!["subledger", "verify-feed", march_vid.as_str()],
    ];

    for cmd in &commands {
        for suffix in [
            vec![],
            vec!["--as-known-at", "HEAD"],
            vec!["--as-known-at", past_pin.as_str()],
        ] {
            let mut argv = vec!["--token", pinned.as_str()];
            argv.extend_from_slice(cmd);
            argv.extend_from_slice(&suffix);
            f.out_of_scope_unstamped(&argv, "`known_at`");
        }
        let mut period_argv = vec!["--token", march_only.as_str()];
        period_argv.extend_from_slice(cmd);
        f.out_of_scope_unstamped(&period_argv, "`periods`");
        let mut accounts_argv = vec!["--token", cash_only.as_str()];
        accounts_argv.extend_from_slice(cmd);
        f.out_of_scope_unstamped(&accounts_argv, "`accounts`");
        // `statement regulatory` for FY2026-P03 is inside `--effective-through 2026-03-31`,
        // while every whole-book read command refuses `--effective-through`.
        if cmd[0] != "statement" {
            let mut effective_argv = vec!["--token", through_march.as_str()];
            effective_argv.extend_from_slice(cmd);
            f.out_of_scope_unstamped(&effective_argv, "`effective`");
        }
    }
    // Regulatory schedule for April is outside `--effective-through 2026-03-31`.
    f.out_of_scope_unstamped(
        &[
            "--token",
            through_march.as_str(),
            "statement",
            "regulatory",
            "--form",
            "041",
            "--schedule",
            "RC",
            "--quarter",
            "2026Q1",
            "--for",
            "FY2026-P04",
        ],
        "`effective`",
    );
    assert_eq!(
        head(&f),
        settled,
        "pre-stamp scope refusals must publish no AccessEvent"
    );

    // 3. Certification retention guards: missing `produce` and `known_at`-pinned
    //    producers must refuse pre-stamp, publish no AccessEvent, and never write
    //    `--certificate-out` files to disk.
    let cert_cases: Vec<(&str, &str, Vec<&str>, &str)> = vec![
        (
            "readonly regulatory",
            readonly_whole.as_str(),
            vec![
                "statement",
                "regulatory",
                "--form",
                "041",
                "--schedule",
                "RC",
                "--quarter",
                "2026Q1",
                "--for",
                "FY2026-P03",
                "--certify",
                "--certificate-out",
                "denied-readonly-rc.bin",
            ],
            "produce",
        ),
        (
            "readonly reconcile-feed",
            readonly_whole.as_str(),
            vec![
                "subledger",
                "reconcile-feed",
                "payroll",
                "--control",
                f.cash,
                "--as-of",
                "2026-03-31",
                "--certify",
                "--certificate-out",
                "denied-readonly-feed.bin",
            ],
            "produce",
        ),
        (
            "pinned producer regulatory",
            pinned_producer.as_str(),
            vec![
                "statement",
                "regulatory",
                "--form",
                "041",
                "--schedule",
                "RC",
                "--quarter",
                "2026Q1",
                "--for",
                "FY2026-P03",
                "--as-known-at",
                pin_text.as_str(),
                "--certify",
                "--certificate-out",
                "denied-pinned-rc.bin",
            ],
            "`known_at`",
        ),
        (
            "pinned producer reconcile-feed",
            pinned_producer.as_str(),
            vec![
                "subledger",
                "reconcile-feed",
                "payroll",
                "--control",
                f.cash,
                "--as-of",
                "2026-03-31",
                "--as-known-at",
                pin_text.as_str(),
                "--certify",
                "--certificate-out",
                "denied-pinned-feed.bin",
            ],
            "`known_at`",
        ),
    ];
    for (label, token, cmd, expected_msg) in &cert_cases {
        let mut argv = vec!["--token", *token];
        argv.extend_from_slice(cmd);
        f.out_of_scope_unstamped(&argv, expected_msg);
        let out_file = cmd.last().unwrap();
        assert!(
            !f.dir.join(out_file).exists(),
            "{label}: refused certification must not create {out_file}"
        );
    }
    assert_eq!(
        head(&f),
        settled,
        "refused certifications must publish no AccessEvent"
    );

    // Native `tb --certify` must refuse whole-book retention authority
    // pre-stamp, publishing no AccessEvent and creating no `--certificate-out`.
    let tb_out = "denied-pinned-tb.bin";
    f.out_of_scope_unstamped(
        &[
            "--token",
            &pinned_producer,
            "tb",
            "--period",
            "FY2026-P03",
            "--as-known-at",
            &pin_text,
            "--certify",
            "--certificate-out",
            tb_out,
        ],
        "`known_at`",
    );
    assert!(
        !f.dir.join(tb_out).exists(),
        "tb --certify must not write --certificate-out when retention is refused"
    );
    assert_eq!(
        head(&f),
        settled,
        "refused native tb --certify must publish no AccessEvent"
    );
}

#[test]
fn native_certify_and_scoped_read_gates_refuse_pre_stamp_without_file_or_head_leak() {
    let f = Fixture::new();
    let pin = number(data(&f.march), "recorded_at");
    let pin_text = pin.to_string();
    let head = |f: &Fixture| {
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at",
        )
    };

    // Issue a dry-run-only Human producer, a read-only Agent token, a
    // period-scoped reader, a pinned reader, and a pinned verifier. (An Agent
    // with explicit `read, produce` is allowed to retain metadata-only
    // certificates per `AsyncBook::retain_certificate`, and the capability
    // codec forbids an explicit `--requires-dry-run` on the Agent profile;
    // Human `--requires-dry-run` and Agent missing `produce` must both refuse
    // pre-stamp with FA-REF-011 and zero host writes.)
    let (dry_run_producer, _) = f.issue_ops(
        "w27-dry-run-producer",
        &["read", "produce"],
        &["--requires-dry-run"],
    );
    let agent_read_only_token = "w27-agent-read-only.token".to_string();
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "w27-agent-read-only",
        "--profile",
        "agent",
        "--op",
        "read",
        "--grant",
        "read",
        "--grant",
        "issue_capability",
        "--out",
        &agent_read_only_token,
    ]);
    let (march_only, _) = f.issue("w27-march-only", &["--period", "FY2026-P03"]);
    let (pinned_reader, _) = f.issue("w27-pinned-reader", &["--known-at-most", &pin_text]);
    let (read_only, _) = f.issue("w27-read-only", &[]);
    let (pinned_verifier, _) = f.issue_ops(
        "w27-pinned-verifier",
        &["read", "verify"],
        &["--known-at-most", &pin_text],
    );

    let settled = head(&f);
    assert!(
        settled > pin,
        "fixture head ({settled}) must exceed pin ({pin}) to test HEAD leak"
    );

    // 1. Direct-write certification gates: Human `--requires-dry-run` and
    // read-only Agent capabilities must refuse pre-stamp (exit 7, `book: null`,
    // `coordinate: null`, zero AccessEvents) and never write `--render --out`,
    // `--csv-out`, or `--certificate-out`.
    let certify_cases = [
        (
            "tb --render --certify dry-run",
            &dry_run_producer,
            vec![
                "tb",
                "--period",
                "FY2026-P03",
                "--render",
                "md",
                "--out",
                "w27-denied-tb.md",
                "--certify",
            ],
            Some("w27-denied-tb.md"),
            "FA-REF-011",
        ),
        (
            "tb --render --certify agent read-only",
            &agent_read_only_token,
            vec![
                "tb",
                "--period",
                "FY2026-P03",
                "--render",
                "md",
                "--out",
                "w27-denied-tb-agent.md",
                "--certify",
            ],
            Some("w27-denied-tb-agent.md"),
            "FA-REF-011",
        ),
        (
            "tb --summary --certify dry-run",
            &dry_run_producer,
            vec!["tb", "--summary", "--period", "FY2026-P03", "--certify"],
            None,
            "FA-REF-011",
        ),
        (
            "statement balance-sheet --render --certify agent read-only",
            &agent_read_only_token,
            vec![
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--render",
                "md",
                "--out",
                "w27-denied-bs.md",
                "--certify",
            ],
            Some("w27-denied-bs.md"),
            "FA-REF-011",
        ),
        (
            "statement balance-sheet --functional --certify dry-run",
            &dry_run_producer,
            vec![
                "statement",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--functional",
                "--certify",
            ],
            None,
            "FA-REF-011",
        ),
        (
            "statement diff --certify dry-run",
            &dry_run_producer,
            vec![
                "statement",
                "diff",
                "--definition",
                "balance-sheet",
                "--for",
                "FY2026-P03",
                "--before",
                "1",
                "--certify",
            ],
            None,
            "FA-REF-011",
        ),
        (
            "statement equity-roll-forward --certify dry-run",
            &dry_run_producer,
            vec![
                "statement",
                "equity-roll-forward",
                "--for",
                "FY2026-P03",
                "--certify",
            ],
            None,
            "FA-REF-011",
        ),
        (
            "open-items --csv-out --certify dry-run",
            &dry_run_producer,
            vec![
                "open-items",
                "--account",
                "1000",
                "--csv-out",
                "w27-denied-oi.csv",
                "--certify",
            ],
            Some("w27-denied-oi.csv"),
            "FA-REF-011",
        ),
        (
            "explain balance --certify dry-run",
            &dry_run_producer,
            vec![
                "explain",
                "balance",
                "1000",
                "--period",
                "FY2026-P03",
                "--certify",
            ],
            None,
            "FA-REF-011",
        ),
        (
            "gl detail --certify dry-run",
            &dry_run_producer,
            vec![
                "gl",
                "detail",
                "--account",
                "1000",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
                "--certify",
            ],
            None,
            "FA-REF-011",
        ),
        (
            "procedure run --certify dry-run",
            &dry_run_producer,
            vec!["procedure", "run", "jet.round_amounts", "--certify"],
            None,
            "FA-REF-011",
        ),
    ];
    for (label, token, cmd, out_file, expected_refusal) in &certify_cases {
        let mut argv: Vec<&str> = vec!["--token", token];
        argv.extend_from_slice(cmd);
        let (exit, event) = f.run(&argv);
        assert_eq!(exit, 7, "{label}: {event:?}");
        assert_eq!(
            text(data(&event), "refusal_id"),
            *expected_refusal,
            "{label}: {event:?}"
        );
        assert_eq!(
            event.get("book"),
            Some(&Json::Null),
            "{label} leaked book: {event:?}"
        );
        assert_eq!(
            event.get("coordinate"),
            Some(&Json::Null),
            "{label} leaked coordinate: {event:?}"
        );
        if let Some(path) = out_file {
            assert!(
                !f.dir.join(path).exists(),
                "{label} wrote host output file {path} on refusal"
            );
        }
    }
    assert_eq!(
        head(&f),
        settled,
        "refused direct-write certifications must publish no AccessEvent"
    );

    // 2. Scoped read and functional verify gates refuse pre-stamp with zero
    // AccessEvents and unstamped envelopes.
    let pre_stamp_scope_cases: Vec<(&str, &str, Vec<&str>, &str)> = vec![
        (
            "tb out-of-scope period",
            &march_only,
            vec!["tb", "--period", "FY2026-P04", "--activity"],
            "`periods`",
        ),
        (
            "statement income-statement out-of-scope period",
            &march_only,
            vec!["statement", "income-statement", "--for", "FY2026-P04"],
            "`periods`",
        ),
        (
            "open-items period-scoped",
            &march_only,
            vec!["open-items"],
            "`periods`",
        ),
        (
            "open-items --as-of period-scoped",
            &march_only,
            vec!["open-items", "--as-of", "2026-03-31"],
            "`periods`",
        ),
        (
            "explain balance out-of-scope period",
            &march_only,
            vec!["explain", "balance", "1000", "--period", "FY2026-P04"],
            "`periods`",
        ),
        (
            "cash-policy show period-scoped",
            &march_only,
            vec![
                "cash-policy",
                "show",
                "--name",
                "missing-policy",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
            ],
            "`periods`",
        ),
        (
            "verify registers --functional missing verify op",
            &read_only,
            vec![
                "verify",
                "registers",
                "--functional",
                "--period",
                "FY2026-P03",
            ],
            "verify",
        ),
        (
            "verify registers --functional pinned HEAD",
            &pinned_verifier,
            vec![
                "verify",
                "registers",
                "--functional",
                "--period",
                "FY2026-P03",
            ],
            "`known_at`",
        ),
    ];
    for (label, token, cmd, expected_msg) in &pre_stamp_scope_cases {
        let mut argv = vec!["--token", *token];
        argv.extend_from_slice(cmd);
        f.out_of_scope_unstamped(&argv, expected_msg);
        assert_eq!(
            head(&f),
            settled,
            "{label} must publish no AccessEvent on pre-stamp refusal"
        );
    }

    // 3. Pinned readers on unstamped historical paths never receive HEAD in
    // either error or success envelopes.
    let pinned_error_cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "event show missing at pin",
            vec![
                "--token",
                &pinned_reader,
                "event",
                "show",
                "NO-SUCH-EVENT",
                "--as-known-at",
                &pin_text,
            ],
        ),
        (
            "rule show missing at pin",
            vec![
                "--token",
                &pinned_reader,
                "rule",
                "show",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "--as-known-at",
                &pin_text,
            ],
        ),
        (
            "gl detail invalid date range at pin",
            vec![
                "--token",
                &pinned_reader,
                "gl",
                "detail",
                "--account",
                "1000",
                "--from",
                "2026-03-31",
                "--to",
                "2026-03-01",
                "--as-known-at",
                &pin_text,
            ],
        ),
        (
            "cash-policy show missing at pin",
            vec![
                "--token",
                &pinned_reader,
                "cash-policy",
                "show",
                "--name",
                "missing-policy",
                "--from",
                "2026-03-01",
                "--to",
                "2026-03-31",
                "--as-known-at",
                &pin_text,
            ],
        ),
        (
            "statement equity-roll-forward missing period at pin",
            vec![
                "--token",
                &pinned_reader,
                "statement",
                "equity-roll-forward",
                "--for",
                "FY2099-P01",
                "--as-known-at",
                &pin_text,
            ],
        ),
    ];
    for (label, argv) in &pinned_error_cases {
        let (exit, event) = f.run(argv);
        assert_ne!(exit, 0, "{label}: {event:?}");
        assert_eq!(
            number(event.get("coordinate").unwrap(), "known_at"),
            pin,
            "{label} leaked HEAD in error coordinate: {event:?}"
        );
    }

    for (label, argv) in [
        (
            "chart roles at pin",
            vec![
                "--token",
                pinned_reader.as_str(),
                "chart",
                "roles",
                "--as-known-at",
                pin_text.as_str(),
            ],
        ),
        (
            "rule list at pin",
            vec![
                "--token",
                pinned_reader.as_str(),
                "rule",
                "list",
                "--as-known-at",
                pin_text.as_str(),
            ],
        ),
        (
            "event list at pin",
            vec![
                "--token",
                pinned_reader.as_str(),
                "event",
                "list",
                "--as-known-at",
                pin_text.as_str(),
            ],
        ),
    ] {
        let ok = f.ok(&argv);
        assert_eq!(
            number(ok.get("coordinate").unwrap(), "known_at"),
            pin,
            "{label} must stamp pinned coordinate: {ok:?}"
        );
    }
}

/// fa-0x0.1: an account-subtree capability serves certified period activity
/// through the CLI and resident daemon dispatch (`run_for_daemon_bound`),
/// folds only visible legs without disclosing mixed-scope entry identities or
/// sibling accounts, emits schema-valid non-whole-book events, and refuses
/// stock reads, HEAD probes, out-of-scope periods, dry-run direct writes, and
/// replay against any different reach.
#[test]
fn account_subtree_token_serves_certified_period_activity_and_replays_cli_and_resident() {
    let dir = temporary();
    let book_dir = dir.join("book");
    let run_events = |args: &[&str]| -> (i32, Vec<Json>) {
        let mut argv = args.to_vec();
        argv.push("--book");
        let b = book_dir.to_str().unwrap();
        argv.push(b);
        argv.push("--json");
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .args(&argv)
            .current_dir(&dir)
            .env_remove("FA_BOOK")
            .env_remove("FA_KEYS")
            .env_remove("FA_PRINCIPAL")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(!lines.is_empty(), "args={args:?}\n{stdout}\n{stderr}");
        let registry = fa_cli::verbs::registry().unwrap();
        let mut events = Vec::with_capacity(lines.len());
        for line in lines {
            registry
                .check_line(line)
                .unwrap_or_else(|error| panic!("robot schema: {error}\n{stdout}\n{stderr}"));
            events.push(json::parse(line).unwrap());
        }
        (output.status.code().unwrap_or(-1), events)
    };
    let ok = |args: &[&str]| -> Json {
        let (exit, mut events) = run_events(args);
        assert_eq!(exit, 0, "args={args:?}\n{events:?}");
        assert_eq!(events.len(), 1, "args={args:?}\n{events:?}");
        events.pop().unwrap()
    };

    ok(&["book", "create", "--name", "Scoped Subtree CLI"]);
    // Real summary subtree: 1000 -> {1010, 1020}; unrelated accounts 2000, 4000, 5000.
    std::fs::write(
        dir.join("chart.json"),
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","leaf":false,"unit":"USD"},
            {"code":"1010","name":"Operating Cash","type":"Asset","leaf":true,"parent":"1000","unit":"USD"},
            {"code":"1020","name":"Petty Cash","type":"Asset","leaf":true,"parent":"1000","unit":"USD"},
            {"code":"2000","name":"Accounts Payable","type":"Liability","leaf":true,"unit":"USD"},
            {"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"},
            {"code":"5000","name":"Operating Expense","type":"Expense","leaf":true,"unit":"USD"}
        ]}"#,
    )
    .unwrap();
    ok(&["chart", "import", "chart.json"]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    ok(&["period", "open", "FY2026-P04"]);
    std::fs::write(dir.join("support.txt"), "Scoped activity support").unwrap();
    let evidence = text(
        data(&ok(&[
            "document",
            "add",
            "support.txt",
            "--kind",
            "Receipt",
            "--grade",
            "HumanUpload",
        ])),
        "oid",
    )
    .to_string();

    let post = |key: &str, date: &str, legs_json: &str| -> (String, String) {
        let name = format!("{key}.json");
        std::fs::write(
            dir.join(&name),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","legs":{legs_json}}}"#
            ),
        )
        .unwrap();
        let ev = ok(&["post", "--intent", &name, "--evidence", &evidence]);
        (
            text(data(&ev), "vid").to_string(),
            text(data(&ev), "entry_digest").to_string(),
        )
    };

    // 1. Purely in-scope transfer inside 1000 (1010 <-> 1020, 50.00 USD)
    let _inside = post(
        "s-inside",
        "2026-03-05",
        r#"[{"side":"debit","account":"1010","amount":"50.00 USD"},{"side":"credit","account":"1020","amount":"50.00 USD"}]"#,
    );
    // 2. Mixed-scope sale (1010 inside 1000, 4000 outside 1000, 70.00 USD)
    let (mixed_vid, mixed_digest) = post(
        "s-mixed",
        "2026-03-12",
        r#"[{"side":"debit","account":"1010","amount":"70.00 USD"},{"side":"credit","account":"4000","amount":"70.00 USD"}]"#,
    );
    // 3. Purely out-of-scope expense (5000 <-> 2000, 100.00 USD)
    let _outside = post(
        "s-outside",
        "2026-03-18",
        r#"[{"side":"debit","account":"5000","amount":"100.00 USD"},{"side":"credit","account":"2000","amount":"100.00 USD"}]"#,
    );
    // 4. Out-of-period April sale touching 1010 (888.00 USD)
    let _april = post(
        "s-april",
        "2026-04-05",
        r#"[{"side":"debit","account":"1010","amount":"888.00 USD"},{"side":"credit","account":"4000","amount":"888.00 USD"}]"#,
    );

    let settled = number(ok(&["book", "info"]).get("coordinate").unwrap(), "known_at");
    let settled_text = settled.to_string();

    let issue_token = |holder: &str, ops: &[&str], extra: &[&str]| -> String {
        let out_file = format!("{holder}.token");
        let mut argv = vec!["capability", "issue", "--holder", holder];
        for op in ops {
            argv.extend(["--op", *op, "--grant", *op]);
        }
        argv.extend(["--grant", "issue_capability", "--out", &out_file]);
        argv.extend_from_slice(extra);
        ok(&argv);
        out_file
    };

    let cash_producer = issue_token(
        "cash-subtree-producer",
        &["read", "produce"],
        &[
            "--account",
            "1000",
            "--period",
            "FY2026-P03",
            "--known-at-most",
            &settled_text,
        ],
    );
    let rev_reader = issue_token(
        "rev-subtree-reader",
        &["read"],
        &["--account", "4000", "--period", "FY2026-P03"],
    );
    let narrow_reader = issue_token(
        "narrow-1010-reader",
        &["read"],
        &["--account", "1010", "--period", "FY2026-P03"],
    );
    let dry_run_cash = issue_token(
        "cash-dry-run-producer",
        &["read", "produce"],
        &[
            "--profile",
            "human",
            "--account",
            "1000",
            "--period",
            "FY2026-P03",
            "--requires-dry-run",
        ],
    );
    let cash_read_only = issue_token(
        "cash-read-only",
        &["read"],
        &["--account", "1000", "--period", "FY2026-P03"],
    );
    let periods_only_reader = issue_token(
        "periods-only-reader",
        &["read"],
        &["--period", "FY2026-P03"],
    );

    // 1. Plain uncertified scoped period activity succeeds via CLI.
    let plain = ok(&[
        "--token",
        &cash_producer,
        "tb",
        "--period",
        "FY2026-P03",
        "--activity",
        "--as-known-at",
        &settled_text,
    ]);
    assert_eq!(text(&plain, "event"), "trial_balance");
    assert_eq!(text(data(&plain), "mode"), "scoped_activity");
    assert_eq!(data(&plain).get("balanced"), Some(&Json::Bool(false)));
    assert!(
        text(data(&plain).get("served").unwrap(), "reason").contains("not whole-book"),
        "scoped tb must declare non-whole-book scope: {plain:?}"
    );
    let Json::Arr(rows) = data(&plain).get("rows").unwrap() else {
        panic!("rows array: {plain:?}");
    };
    let codes: Vec<&str> = rows.iter().map(|r| text(r, "code")).collect();
    assert_eq!(codes, vec!["1010", "1020"]);
    assert_eq!(text(&rows[0], "debits"), "120.00 USD");
    assert_eq!(text(&rows[0], "credits"), "0.00 USD");
    assert_eq!(text(&rows[1], "debits"), "0.00 USD");
    assert_eq!(text(&rows[1], "credits"), "50.00 USD");
    let plain_rendered = plain.render();
    assert!(!plain_rendered.contains(&mixed_vid));
    assert!(!plain_rendered.contains(&mixed_digest));
    assert!(!plain_rendered.contains("4000"));
    assert!(!plain_rendered.contains("Revenue"));

    // 2. Certified scoped period activity retains scope-bound certificate and writes --certificate-out.
    let (cert_exit, cert_events) = run_events(&[
        "--token",
        &cash_producer,
        "tb",
        "--period",
        "FY2026-P03",
        "--activity",
        "--as-known-at",
        &settled_text,
        "--certify",
        "--certificate-out",
        "scoped.cert",
    ]);
    assert_eq!(cert_exit, 0, "{cert_events:?}");
    assert_eq!(cert_events.len(), 2, "{cert_events:?}");
    assert_eq!(text(&cert_events[0], "event"), "trial_balance");
    assert_eq!(text(&cert_events[1], "event"), "report_certificate");
    assert_eq!(
        text(data(&cert_events[1]), "replay_scope"),
        "fa-scoped-period-activity-over-prefix"
    );
    assert_eq!(
        text(data(&cert_events[1]), "output_format"),
        "fa:scoped-period-activity:v1"
    );
    assert_eq!(number(data(&cert_events[1]), "journal_leaves"), 0);
    let cert_oid = text(data(&cert_events[1]), "oid").to_string();
    let cert_bytes = std::fs::read(dir.join("scoped.cert")).expect("scoped.cert written");
    assert!(!cert_bytes.windows(4).any(|w| w == b"4000"));
    assert!(!cert_bytes.windows(7).any(|w| w == b"Revenue"));

    // 3. Matching account-subtree token replays C:<oid> via CLI.
    let cid = format!("C:{cert_oid}");
    let (rep_exit, rep_events) = run_events(&["--token", &cash_producer, "replay", &cid]);
    assert_eq!(rep_exit, 0, "{rep_events:?}");
    assert_eq!(rep_events.len(), 2, "{rep_events:?}");
    assert_eq!(text(&rep_events[0], "event"), "trial_balance");
    assert_eq!(text(data(&rep_events[0]), "mode"), "scoped_activity");
    assert_eq!(text(&rep_events[1], "event"), "report_replayed");
    assert_eq!(
        text(data(&rep_events[1]), "family"),
        "scoped-period-activity"
    );

    // 4. Whole-book auditor replays C:<oid> and scoped.cert with matching --expect,
    //    and refuses mismatched --expect (different account_roots or periods).
    let good_expect =
        r#"{"kind":"scoped-period-activity","periods":["FY2026-P03"],"account_roots":["1000"]}"#;
    let (wb_exit, wb_events) = run_events(&["replay", &cid, "--expect", good_expect]);
    assert_eq!(wb_exit, 0, "{wb_events:?}");
    assert_eq!(text(&wb_events[1], "event"), "report_replayed");

    let (file_exit, file_events) = run_events(&["replay", "scoped.cert", "--expect", good_expect]);
    assert_eq!(file_exit, 0, "{file_events:?}");
    assert_eq!(text(&file_events[1], "event"), "report_replayed");

    let bad_expect =
        r#"{"kind":"scoped-period-activity","periods":["FY2026-P03"],"account_roots":["4000"]}"#;
    let (bad_exit, bad_events) = run_events(&["replay", &cid, "--expect", bad_expect]);
    assert_eq!(bad_exit, 8, "{bad_events:?}");

    // 5. Pre-stamp refusals: zero AccessEvents, zero host files, book/coordinate null.
    let before_refusals = number(ok(&["book", "info"]).get("coordinate").unwrap(), "known_at");
    for (label, argv, expected_exit, expected_code) in [
        (
            "stock tb without --activity",
            vec![
                "--token",
                cash_producer.as_str(),
                "tb",
                "--period",
                "FY2026-P03",
                "--as-known-at",
                settled_text.as_str(),
            ],
            7,
            "FA-REF-011",
        ),
        (
            "pinned scoped token asking HEAD",
            vec![
                "--token",
                cash_producer.as_str(),
                "tb",
                "--period",
                "FY2026-P03",
                "--activity",
            ],
            7,
            "FA-REF-011",
        ),
        (
            "out-of-scope period P04",
            vec![
                "--token",
                cash_producer.as_str(),
                "tb",
                "--period",
                "FY2026-P04",
                "--activity",
                "--as-known-at",
                settled_text.as_str(),
            ],
            7,
            "FA-REF-011",
        ),
        (
            "dry-run scoped certify",
            vec![
                "--token",
                dry_run_cash.as_str(),
                "tb",
                "--period",
                "FY2026-P03",
                "--activity",
                "--certify",
                "--certificate-out",
                "denied-scoped.cert",
            ],
            7,
            "FA-REF-011",
        ),
        (
            "read-only scoped certify",
            vec![
                "--token",
                cash_read_only.as_str(),
                "tb",
                "--period",
                "FY2026-P03",
                "--activity",
                "--certify",
            ],
            7,
            "FA-REF-011",
        ),
        (
            "periods-only token replay C:<oid>",
            vec![
                "--token",
                periods_only_reader.as_str(),
                "replay",
                cid.as_str(),
            ],
            7,
            "FA-REF-011",
        ),
        (
            "sibling 4000 token replay C:<oid>",
            vec!["--token", rev_reader.as_str(), "replay", cid.as_str()],
            8,
            fa::certificate::code::CERTIFICATE_INVALID,
        ),
        (
            "narrow 1010 token replay scoped.cert",
            vec!["--token", narrow_reader.as_str(), "replay", "scoped.cert"],
            8,
            fa::certificate::code::CERTIFICATE_INVALID,
        ),
    ] {
        let (exit, mut events) = run_events(&argv);
        assert_eq!(exit, expected_exit, "{label}: {events:?}");
        assert_eq!(events.len(), 1, "{label}: {events:?}");
        let ev = events.pop().unwrap();
        assert_eq!(
            text(data(&ev), "refusal_id"),
            expected_code,
            "{label}: {ev:?}"
        );
        assert_eq!(ev.get("book"), Some(&Json::Null), "{label}: {ev:?}");
        assert_eq!(ev.get("coordinate"), Some(&Json::Null), "{label}: {ev:?}");
    }
    assert!(
        !dir.join("denied-scoped.cert").exists(),
        "refused scoped certify must never write --certificate-out"
    );
    assert_eq!(
        number(ok(&["book", "info"]).get("coordinate").unwrap(), "known_at"),
        before_refusals,
        "pre-stamp scoped refusals must record zero AccessEvents"
    );

    // 6. Resident dispatch (`fa_cli::cli::run_for_daemon_bound`, exact `fad` path
    //    over a held `Book`): certifies, replays matching reach, refuses sibling reach.
    let keys = fa::BookKeys::load(&book_dir.join("book.keys")).unwrap();
    let mut held = fa::Book::open_dir(&book_dir, keys, fa::Entropy::production()).unwrap();
    let load_auth = |token_file: &str| {
        let bytes = std::fs::read(dir.join(token_file)).unwrap();
        let token = fa_cli::authority::CapabilityToken::decode(&bytes).unwrap();
        fa_cli::authority::LaunchAuthority::from_operator_token(book_dir.clone(), None, &token)
            .unwrap()
            .with_files(Some(dir.clone()))
            .unwrap()
    };
    let cash_auth = load_auth(&cash_producer);
    let rev_auth = load_auth(&rev_reader);
    let registry = fa_cli::verbs::registry().unwrap();
    let resident_call =
        |held: &mut fa::Book, auth: &fa_cli::authority::LaunchAuthority, args: &[&str]| {
            let argv: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let (exit, captured) = fa_cli::cli::run_for_daemon_bound(
                &argv,
                held,
                book_dir.clone(),
                Some(dir.clone()),
                Some(dir.clone()),
                fa_cli::cli::Stdin::Missing,
                auth,
                true,
            );
            let mut events = Vec::new();
            for line in captured.stdout.lines() {
                registry
                    .check_line(line)
                    .unwrap_or_else(|e| panic!("resident schema: {e}\n{}", captured.stdout));
                events.push(json::parse(line).unwrap());
            }
            (exit, events)
        };

    let (r_exit, r_events) = resident_call(
        &mut held,
        &cash_auth,
        &[
            "tb",
            "--period",
            "FY2026-P03",
            "--activity",
            "--as-known-at",
            &settled_text,
            "--certify",
            "--json",
        ],
    );
    assert_eq!(r_exit, 0, "{r_events:?}");
    assert_eq!(r_events.len(), 2, "{r_events:?}");
    assert_eq!(text(data(&r_events[0]), "mode"), "scoped_activity");
    assert_eq!(text(data(&r_events[1]), "oid"), cert_oid);

    let (rr_exit, rr_events) = resident_call(&mut held, &cash_auth, &["replay", &cid, "--json"]);
    assert_eq!(rr_exit, 0, "{rr_events:?}");
    assert_eq!(
        text(data(&rr_events[1]), "family"),
        "scoped-period-activity"
    );

    let (rb_exit, rb_events) = resident_call(&mut held, &rev_auth, &["replay", &cid, "--json"]);
    assert_eq!(rb_exit, 8, "{rb_events:?}");
    assert_eq!(rb_events[0].get("book"), Some(&Json::Null));
}

#[test]
fn entities_and_dimensions_tokens_issue_show_admitted_entries_and_refuse_outside_scope() {
    // 1. Create a multi-entity book (US, EU declared at genesis) and cost_center values (ENG, OPS).
    let f = Fixture {
        dir: temporary(),
        cash: "1000",
        revenue: "4000",
        march: Json::Null,
        april: Json::Null,
    };
    f.ok(&[
        "book",
        "create",
        "--name",
        "Entity dimension scope",
        "--entity",
        "US:US Operating Co",
        "--entity",
        "EU:EU Operating GmbH",
    ]);
    std::fs::write(
        f.dir.join("chart.json"),
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    f.ok(&["chart", "import", "chart.json"]);
    f.ok(&["period", "create", "--fiscal-year", "2026"]);
    f.ok(&["period", "open", "FY2026-P03"]);
    f.ok(&[
        "dimension",
        "add",
        "cost_center",
        "ENG",
        "--name",
        "Engineering",
    ]);
    f.ok(&[
        "dimension",
        "add",
        "cost_center",
        "OPS",
        "--name",
        "Operations",
    ]);

    std::fs::write(
        f.dir.join("dim-doc.txt"),
        b"Tagged entity/dimension invoice",
    )
    .unwrap();
    let doc = f.ok(&[
        "document",
        "add",
        "dim-doc.txt",
        "--kind",
        "Receipt",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&doc), "oid").to_string();

    let post_tagged = |key: &str, ent: &str, cc: &str| -> String {
        let name = format!("{key}.json");
        std::fs::write(
            f.dir.join(&name),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"2026-03-15","legs":[{{"side":"debit","account":"1000","amount":"10.00 USD","entity":"{ent}","dimensions":{{"cost_center":"{cc}"}}}},{{"side":"credit","account":"4000","amount":"10.00 USD","entity":"{ent}","dimensions":{{"cost_center":"{cc}"}}}}]}}"#
            ),
        )
        .unwrap();
        let posted = f.ok(&["post", "--intent", &name, "--evidence", &evidence]);
        text(data(&posted), "vid").to_string()
    };
    let vid_us_eng = post_tagged("cli-us-eng", "US", "ENG");
    let vid_eu_eng = post_tagged("cli-eu-eng", "EU", "ENG");
    let vid_us_ops = post_tagged("cli-us-ops", "US", "OPS");

    // Balanced 4-leg multi-entity entry (balanced per entity for FA-INV-01.per-entity).
    std::fs::write(
        f.dir.join("cli-mixed-ent.json"),
        r#"{"idempotency_key":"cli-mixed-ent","effective_date":"2026-03-15","legs":[{"side":"debit","account":"1000","amount":"10.00 USD","entity":"US","dimensions":{"cost_center":"ENG"}},{"side":"credit","account":"4000","amount":"10.00 USD","entity":"US","dimensions":{"cost_center":"ENG"}},{"side":"debit","account":"1000","amount":"10.00 USD","entity":"EU","dimensions":{"cost_center":"ENG"}},{"side":"credit","account":"4000","amount":"10.00 USD","entity":"EU","dimensions":{"cost_center":"ENG"}}]}"#,
    )
    .unwrap();
    let vid_mixed = text(
        data(&f.ok(&[
            "post",
            "--intent",
            "cli-mixed-ent.json",
            "--evidence",
            &evidence,
        ])),
        "vid",
    )
    .to_string();

    // 2. CLI issuance with --entity and --dimension; verify capability show JSON + syntax guards.
    let (us_tok, us_commit) = f.issue("ent-us-reader", &["--entity", "US"]);
    let (eng_tok, eng_commit) = f.issue("dim-eng-reader", &["--dimension", "cost_center=ENG"]);
    let (both_tok, both_commit) = f.issue(
        "ent-us-dim-eng-reader",
        &["--entity", "US", "--dimension", "cost_center=ENG"],
    );
    let (acc_ent_tok, _) = f.issue(
        "acc-and-ent-reader",
        &["--account", "1000", "--account", "4000", "--entity", "US"],
    );

    let us_scope = f.scope_of(&us_commit);
    assert_eq!(
        us_scope.get("entities"),
        Some(&Json::Arr(vec![Json::Str("US".into())]))
    );
    assert_eq!(us_scope.get("dimensions"), Some(&Json::Null));

    let eng_scope = f.scope_of(&eng_commit);
    assert_eq!(eng_scope.get("entities"), Some(&Json::Null));
    assert_eq!(
        eng_scope
            .get("dimensions")
            .and_then(|d| d.get("cost_center")),
        Some(&Json::Arr(vec![Json::Str("ENG".into())]))
    );

    let both_scope = f.scope_of(&both_commit);
    assert_eq!(
        both_scope.get("entities"),
        Some(&Json::Arr(vec![Json::Str("US".into())]))
    );
    assert_eq!(
        both_scope
            .get("dimensions")
            .and_then(|d| d.get("cost_center")),
        Some(&Json::Arr(vec![Json::Str("ENG".into())]))
    );

    for bad_dim in ["cost_center", "=ENG", "cost_center=", "bogus_dim=X"] {
        let (exit, err) = f.run(&[
            "capability",
            "issue",
            "--holder",
            "bad-dim",
            "--profile",
            "human",
            "--op",
            "read",
            "--dimension",
            bad_dim,
            "--out",
            "never-created.token",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
        ]);
        assert_eq!(exit, 2, "bad_dim={bad_dim}: {err:?}");
        assert!(!f.dir.join("never-created.token").exists());
    }

    // 3. Whole-entry visibility via `fa entry show`: admits complete match, hides partial/outside.
    let owner_us_eng = f.ok(&["entry", "show", &vid_us_eng]);
    let owner_us_ops = f.ok(&["entry", "show", &vid_us_ops]);
    let owner_eu_eng = f.ok(&["entry", "show", &vid_eu_eng]);
    let owner_mixed = f.ok(&["entry", "show", &vid_mixed]);

    assert_eq!(
        data(&f.ok(&["--token", &us_tok, "entry", "show", &vid_us_eng])),
        data(&owner_us_eng)
    );
    assert_eq!(
        data(&f.ok(&["--token", &us_tok, "entry", "show", &vid_us_ops])),
        data(&owner_us_ops)
    );
    assert_entry_absent(
        &f.ok(&["--token", &us_tok, "entry", "show", &vid_eu_eng]),
        &vid_eu_eng,
    );
    assert_entry_absent(
        &f.ok(&["--token", &us_tok, "entry", "show", &vid_mixed]),
        &vid_mixed,
    );

    assert_eq!(
        data(&f.ok(&["--token", &eng_tok, "entry", "show", &vid_us_eng])),
        data(&owner_us_eng)
    );
    assert_eq!(
        data(&f.ok(&["--token", &eng_tok, "entry", "show", &vid_eu_eng])),
        data(&owner_eu_eng)
    );
    assert_eq!(
        data(&f.ok(&["--token", &eng_tok, "entry", "show", &vid_mixed])),
        data(&owner_mixed)
    );
    assert_entry_absent(
        &f.ok(&["--token", &eng_tok, "entry", "show", &vid_us_ops]),
        &vid_us_ops,
    );

    assert_eq!(
        data(&f.ok(&["--token", &both_tok, "entry", "show", &vid_us_eng])),
        data(&owner_us_eng)
    );
    for hidden in [&vid_eu_eng, &vid_us_ops, &vid_mixed] {
        assert_entry_absent(
            &f.ok(&["--token", &both_tok, "entry", "show", hidden]),
            hidden,
        );
    }

    // 4. Whole-book & account-subtree reads refuse unstamped BEFORE observation with zero AccessEvents.
    let before_refusals = number(
        f.ok(&["book", "info"]).get("coordinate").unwrap(),
        "known_at",
    );
    f.out_of_scope_unstamped(
        &["--token", &us_tok, "tb", "--period", "FY2026-P03"],
        "`entities`",
    );
    f.out_of_scope_unstamped(
        &["--token", &eng_tok, "tb", "--period", "FY2026-P03"],
        "`dimensions`",
    );
    f.out_of_scope_unstamped(
        &[
            "--token",
            &acc_ent_tok,
            "tb",
            "--period",
            "FY2026-P03",
            "--activity",
        ],
        "`entities`",
    );
    assert_eq!(
        number(
            f.ok(&["book", "info"]).get("coordinate").unwrap(),
            "known_at"
        ),
        before_refusals,
        "pre-open entity/dimension refusals must record zero AccessEvents"
    );

    // 5. Draft write scope via `fa post --draft` with entity/dimension-confined Agent token.
    let opened = f.ok(&["draft", "new", "ent-draft", "--as", "ent-agent"]);
    let draft_branch = text(data(&opened), "draft").to_string();
    let draft_tok = "ent-agent-draft.token";
    f.ok(&[
        "capability",
        "issue",
        "--holder",
        "ent-agent",
        "--profile",
        "agent",
        "--op",
        "post",
        "--branch",
        &draft_branch,
        "--entity",
        "US",
        "--dimension",
        "cost_center=ENG",
        "--out",
        draft_tok,
        "--grant",
        "issue_capability",
        "--grant",
        "post",
    ]);
    let write_intent = |name: &str, ent: &str, cc: &str| {
        std::fs::write(
            f.dir.join(name),
            format!(
                r#"{{"idempotency_key":"{name}","effective_date":"2026-03-15","legs":[{{"side":"debit","account":"1000","amount":"3.00 USD","entity":"{ent}","dimensions":{{"cost_center":"{cc}"}}}},{{"side":"credit","account":"4000","amount":"3.00 USD","entity":"{ent}","dimensions":{{"cost_center":"{cc}"}}}}]}}"#
            ),
        )
        .unwrap();
    };
    write_intent("draft-good.json", "US", "ENG");
    write_intent("draft-bad-ent.json", "EU", "ENG");
    write_intent("draft-bad-dim.json", "US", "OPS");

    let planned = f.ok(&[
        "--token",
        draft_tok,
        "post",
        "--draft",
        "ent-draft",
        "--intent",
        "draft-good.json",
        "--evidence",
        &evidence,
    ]);
    assert_eq!(text(&planned, "event"), "draft_planned");

    f.out_of_scope(
        &[
            "--token",
            draft_tok,
            "post",
            "--draft",
            "ent-draft",
            "--intent",
            "draft-bad-ent.json",
            "--evidence",
            &evidence,
        ],
        "`entities`",
    );
    f.out_of_scope(
        &[
            "--token",
            draft_tok,
            "post",
            "--draft",
            "ent-draft",
            "--intent",
            "draft-bad-dim.json",
            "--evidence",
            &evidence,
        ],
        "`dimensions`",
    );
}

/// fa-r8zg.38: a document number is taken for the whole book, so someone who
/// may post but not read the entry holding it must be told that it is taken.
/// That is all they are told: which entry, by whom, when and for how much
/// stays behind the read scope.
#[test]
fn a_claimed_number_outside_the_callers_scope_names_no_entry() {
    let f = Fixture::new();
    let evidence = data(&f.ok(&["document", "list"]))
        .get("documents")
        .and_then(Json::as_arr)
        .and_then(|documents| documents.first())
        .map(|document| text(document, "oid").to_string())
        .expect("the fixture's receipt");
    let invoice = |key: &str, date: &str, amount: &str, place: &str| {
        let name = format!("{key}.json");
        std::fs::write(
            f.dir.join(&name),
            format!(
                r#"{{"idempotency_key":"{key}","effective_date":"{date}","document":{{"kind":"invoice","number":"INV-7"{place}}},"legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        name
    };
    let held = invoice("held", "2026-03-12", "31.00", "");
    let held = f.ok(&["post", "--intent", &held, "--evidence", &evidence]);
    let held = text(data(&held), "vid").to_string();
    let head = || {
        let read = f.ok(&["tb", "--period", "FY2026-P04"]);
        number(read.get("coordinate").unwrap(), "known_at")
    };

    let refused = |token: &str, exit: i32, code: &str| -> Json {
        let before = head();
        let (status, event) = f.run(&[
            "--token",
            token,
            "post",
            "--intent",
            "again.json",
            "--evidence",
            &evidence,
        ]);
        assert_eq!(status, exit, "{event:?}");
        assert_eq!(text(data(&event), "refusal_id"), code, "{event:?}");
        assert_eq!(head(), before, "a refused post writes nothing");
        event
    };
    invoice("again", "2026-04-12", "32.00", "");
    let (april_only, _) = f.issue_ops(
        "april-clerk",
        &["read", "post"],
        &["--period", "FY2026-P04"],
    );
    let (post_only, _) = f.issue_ops("post-clerk", &["post"], &[]);
    let (reader, _) = f.issue_ops("reading-clerk", &["read", "post"], &[]);

    // A token for one period posts nothing to trunk, so it is refused before
    // any number is looked at and does not even learn that this one is taken.
    let scoped_clerk = || {
        let said = refused(&april_only, 7, "FA-REF-011").render();
        for hidden in [held.as_str(), "31.00", "2026-03-12", "already"] {
            assert!(!said.contains(hidden), "{hidden}: {said}");
        }
    };
    scoped_clerk();

    // Whoever may post but not read learns that it is taken, and no more.
    let event = refused(&post_only, 6, "FA-REF-032");
    let said = event.render();
    let told = text(data(&event), "message").to_string();
    assert!(told.contains("is already used in this book"), "{said}");
    for hidden in [held.as_str(), "31.00", "2026-03-12", "at sequence"] {
        assert!(!said.contains(hidden), "{hidden}: {said}");
    }
    // Nothing to run: they have to ask someone.
    let fix = data(&event)
        .get("refusal")
        .and_then(|refusal| refusal.get("fix"))
        .unwrap();
    assert_eq!(fix.get("command"), Some(&Json::Null), "{said}");
    assert_eq!(fix.get("rerun_with"), Some(&Json::Null), "{said}");

    // Whoever may read the entry is told which one it is.
    let named = |event: &Json, vid: &str| {
        let message = text(data(event), "message");
        assert!(
            message.contains(vid) && message.contains("31.00 USD"),
            "{message}"
        );
    };
    named(&refused(&reader, 6, "FA-REF-032"), &held);

    // Once the number is reversed, the others are told the same: that it was
    // is for someone who may read it.
    let reversal = f.ok(&["reverse", &held, "--reason", "WrongAmount"]);
    let reversal = text(data(&reversal), "vid").to_string();
    scoped_clerk();
    let event = refused(&post_only, 6, "FA-REF-032");
    let said = event.render();
    assert_eq!(text(data(&event), "message"), told, "{said}");
    for hidden in [held.as_str(), reversal.as_str(), "31.00"] {
        assert!(!said.contains(hidden), "{hidden}: {said}");
    }
    named(&refused(&reader, 6, "FA-REF-032"), &reversal);
    // Told the reversal by a colleague, a clerk may enter it again.
    let place = format!(r#","after_reversal":"{reversal}""#);
    let again = invoice("april-place", "2026-04-12", "32.00", &place);
    let entered = f.ok(&[
        "--token",
        &post_only,
        "post",
        "--intent",
        &again,
        "--evidence",
        &evidence,
    ]);
    assert_eq!(text(&entered, "event"), "posted", "{entered:?}");
}

/// fa-r8zg.43: a reviewer whose token reaches one account of a draft reads
/// that account's legs and learns that others exist, but nothing of what they
/// say: no account, name, memo, description, evidence, balance or warning.
#[test]
fn a_scoped_reader_sees_hidden_leg_counts_not_content() {
    let f = Fixture::new();
    std::fs::write(f.dir.join("contract.txt"), b"Contract for the scoped draft").unwrap();
    let document = f.ok(&[
        "document",
        "add",
        "contract.txt",
        "--kind",
        "Contract",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&document), "oid").to_string();
    let opened = f.ok(&["draft", "new", "scoped"]);
    let branch = text(data(&opened), "draft").to_string();
    std::fs::write(
        f.dir.join("scoped.json"),
        r#"{"idempotency_key":"scoped","effective_date":"2026-03-15","description":"Settlement with Quillfeather","legs":[{"side":"debit","account":"1000","amount":"3.17 USD","memo":"wire in"},{"side":"credit","account":"4000","amount":"3.17 USD","memo":"confidential rebate"}]}"#,
    )
    .unwrap();
    f.ok(&[
        "post",
        "--draft",
        "scoped",
        "--intent",
        "scoped.json",
        "--evidence",
        &evidence,
    ]);
    let whole = f.ok(&["draft", "show", "scoped", "--as", "reviewer"]);
    assert_eq!(number(data(&whole), "hidden_legs"), 0);

    let (token, _) = f.issue_ops(
        "clerk",
        &["read", "approve"],
        &["--branch", &branch, "--account", "1000"],
    );
    let args = ["--token", token.as_str(), "draft", "show", "scoped"];
    let shown = f.ok(&args);
    let detail = data(&shown);
    assert_eq!(number(detail, "legs"), 2);
    assert_eq!(number(detail, "hidden_legs"), 1);
    assert_eq!(detail.get("evidence_visible"), Some(&Json::Bool(false)));
    for absent in ["effects", "source_digest", "source_known_at"] {
        assert_eq!(detail.get(absent), Some(&Json::Null), "{absent}");
    }
    assert!(text(detail, "effects_not_shown").contains("reads the whole book"));
    assert_eq!(text(detail, "entries_only_digest").len(), 64);
    let content = detail.get("intents").unwrap().as_arr().unwrap()[0]
        .get("content")
        .unwrap();
    assert_eq!(number(content, "hidden_legs"), 1);
    assert_eq!(text(content, "description_state"), "withheld");
    for absent in ["description", "documents", "warnings", "unchecked"] {
        assert_eq!(content.get(absent), Some(&Json::Null), "{absent}");
    }
    let [leg] = content.get("legs").unwrap().as_arr().unwrap() else {
        panic!("one leg is in scope: {content:?}");
    };
    assert_eq!(number(leg, "ordinal"), 0);
    assert_eq!(text(leg, "account"), "1000");
    assert_eq!(text(leg, "amount"), "3.17 USD");
    assert_eq!(
        text(leg.get("memo").unwrap(), "untrusted_content"),
        "wire in"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args(["--book", "book"])
        .args(args)
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    assert!(output.status.success());
    let screen = String::from_utf8(output.stdout).unwrap();
    assert!(
        screen.contains("1 leg(s) outside your capability's scope"),
        "{screen}"
    );
    let robot = detail.render();
    for secret in ["Revenue", "Quillfeather", "confidential rebate", &evidence] {
        assert!(
            whole.render().contains(secret),
            "the control names {secret}"
        );
        assert!(!robot.contains(secret), "{secret}: {robot}");
        assert!(!screen.contains(secret), "{secret}: {screen}");
    }
    // Promoting needs the whole book, so this reader is offered no command
    // that would be refused, and is told what was not checked.
    assert!(!screen.contains("promote:"), "{screen}");
    assert!(screen.contains("was not checked"), "{screen}");
}

/// fa-r8zg.43: what an entry reverses or releases belongs to the whole entry.
/// A reader of one account learns that something is withheld, never which
/// entry it is, also for an entry without a leg to count.
#[test]
fn a_scoped_reader_is_not_shown_what_an_entry_reverses_or_releases() {
    let f = Fixture::new();
    std::fs::write(f.dir.join("terms.txt"), b"Support for the scoped terms").unwrap();
    let document = f.ok(&[
        "document",
        "add",
        "terms.txt",
        "--kind",
        "Contract",
        "--grade",
        "HumanUpload",
    ]);
    let evidence = text(data(&document), "oid").to_string();
    let on_trunk = |verb: &str, key: &str| {
        let file = format!("{key}.json");
        let intent = format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-15","legs":[{{"side":"debit","account":"1000","amount":"2.00 USD"}},{{"side":"credit","account":"4000","amount":"2.00 USD"}}]}}"#
        );
        std::fs::write(f.dir.join(&file), intent).unwrap();
        let done = f.ok(&[verb, "--intent", &file, "--evidence", &evidence]);
        text(data(&done), "vid").to_string()
    };
    let sale = on_trunk("post", "secret-sale");
    let hold = on_trunk("reserve", "secret-hold");
    let opened = f.ok(&["draft", "new", "terms"]);
    let branch = text(data(&opened), "draft").to_string();
    for (verb, file, intent) in [
        (
            "post",
            "reversal.json",
            format!(
                r#"{{"class":"Reversal","effective_date":"2026-03-15","idempotency_key":"scoped-reversal","reverses":"{sale}","reason":"WrongAmount"}}"#
            ),
        ),
        (
            "resolve",
            "void.json",
            format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"scoped-void","resolves":"{hold}","disposition":"voids"}}"#
            ),
        ),
    ] {
        std::fs::write(f.dir.join(file), intent).unwrap();
        f.ok(&[verb, "--draft", "terms", "--intent", file, "--yes"]);
    }
    let whole = f
        .ok(&["draft", "show", "terms", "--as", "reviewer"])
        .render();

    let (token, _) = f.issue_ops(
        "clerk",
        &["read", "approve"],
        &["--branch", &branch, "--account", "1000"],
    );
    let shown = f.ok(&["--token", &token, "draft", "show", "terms"]);
    let intents = data(&shown).get("intents").unwrap().as_arr().unwrap();
    for (intent, hidden) in intents.iter().zip([1, 0]) {
        let content = intent.get("content").unwrap();
        assert_eq!(number(content, "hidden_legs"), hidden);
        assert_eq!(content.get("whole"), Some(&Json::Bool(false)));
        for withheld in [
            "supersedes",
            "resolves",
            "disposition",
            "document_date",
            "reverse_on",
            "other_terms",
        ] {
            assert_eq!(content.get(withheld), Some(&Json::Null), "{withheld}");
        }
    }
    let output = Command::new(env!("CARGO_BIN_EXE_fa"))
        .current_dir(&f.dir)
        .args([
            "--book", "book", "--token", &token, "draft", "show", "terms",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .output()
        .expect("run fa");
    assert!(output.status.success());
    let screen = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        screen
            .matches("not shown, as you do not reach all of this entry")
            .count(),
        2,
        "{screen}"
    );
    for secret in [&sale, &hold] {
        assert!(whole.contains(secret.as_str()), "the control names it");
        assert!(!shown.render().contains(secret.as_str()), "{shown:?}");
        assert!(!screen.contains(secret.as_str()), "{screen}");
    }
}
