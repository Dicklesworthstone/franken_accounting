//! End to end over stdio (beads fa-xex/fa-23r): the real `fa-mcp` binary is started
//! on a temp book and spoken to as an MCP host would — newline-delimited
//! JSON-RPC on its stdin/stdout — through `server/discover`, `tools/list`,
//! `tools/call` and `resources/read`. Every tool result's first content
//! block must equal, byte for byte, the `data` payload the CLI's own front
//! door (`fa_cli::entry::fa`, the function the `fa` binary's `main` calls)
//! prints for an operation admitted by the launch authority. Agent trunk
//! posting and caller-selected authority must be refused without publication.
//!
//! Every request and response is printed with the prefix `fa-mcp-e2e:` so a
//! reader can grep the transcript; the last line is the verdict.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fa_cli::json::Json;
use fastmcp_rust::{JsonValue, json};

#[path = "e2e_stdio/aging_bundle.rs"]
mod aging_bundle;
#[path = "e2e_stdio/cash_flow_bundle.rs"]
mod cash_flow_bundle;
#[path = "e2e_stdio/draft_review.rs"]
mod draft_review;
#[path = "e2e_stdio/explanation_bundle.rs"]
mod explanation_bundle;
#[path = "e2e_stdio/importer.rs"]
mod importer;
#[path = "e2e_stdio/indirect_cash_flow_basis.rs"]
mod indirect_cash_flow_basis;
#[path = "e2e_stdio/intercompany.rs"]
mod intercompany;
#[path = "e2e_stdio/native_subledger_bundle.rs"]
mod native_subledger_bundle;
#[path = "e2e_stdio/open_items_bundle.rs"]
mod open_items_bundle;
#[path = "e2e_stdio/roll_forward_bundle.rs"]
mod roll_forward_bundle;

const PROTOCOL: &str = "2026-07-28";
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(180);

fn log(line: impl AsRef<str>) {
    println!("fa-mcp-e2e: {}", line.as_ref());
}

fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("fa-mcp-{}-{name}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return d,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create {}: {e}", d.display()),
        }
    }
}

/// The CLI's front door, captured: exit code and stdout. A non-zero exit
/// logs its one `error` line so a fixture refusal is readable in the log.
fn cli(args: &[&str]) -> (u8, String) {
    let argv: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
    let (code, out) = fa_cli::entry::fa(&argv, true);
    log(format!("cli  $ fa {} -> exit {code}", args.join(" ")));
    if code != 0 {
        log(format!(
            "cli    {}",
            out.stdout.lines().last().unwrap_or("")
        ));
    }
    (code, out.stdout)
}

/// Record a source document and return its oid: the evidence an Original
/// entry must cite (`evidence_policy.toml`: `min_documents = 1`).
fn source_document(dir: &Path, book: &str) -> String {
    let file = dir.join("source.txt");
    std::fs::write(&file, "INVOICE (fa-mcp e2e source document)").unwrap();
    let data = cli_data(&[
        "document",
        "add",
        &file.display().to_string(),
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--book",
        book,
        "--json",
    ]);
    let doc = fa_cli::json::parse(&data).expect("document data");
    let oid = doc
        .get("oid")
        .and_then(Json::as_str)
        .expect("oid")
        .to_string();
    assert_eq!(oid.len(), 64, "{data}");
    oid
}

/// The `data` payload of the CLI's one robot line, canonical.
fn cli_data(args: &[&str]) -> String {
    let (code, stdout) = cli(args);
    assert_eq!(code, 0, "fa {}:\n{stdout}", args.join(" "));
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "one robot line:\n{stdout}");
    let line = fa_cli::json::parse(lines[0]).expect("a robot line");
    line.get("data").expect("data").render()
}

/// The book's recorded frontier, read through the owner's CLI. The owner is
/// not a bound session, so this read leaves no access receipt (fa-7dw).
fn head(book: &str) -> u64 {
    let (code, stdout) = cli(&["book", "info", "--book", book, "--json"]);
    assert_eq!(code, 0, "{stdout}");
    let line: JsonValue = fastmcp_rust::serde_json::from_str(stdout.trim()).expect("a robot line");
    line["coordinate"]["known_at"]
        .as_u64()
        .expect("book info known_at")
}

/// fa-7dw: a bound session's read commits its AccessEvent before it
/// observes the book. Everything published after `before` must be exactly
/// such receipts by `principal`, one sequence each, in order, and nothing
/// else may move the frontier. Returns the receipts' commands.
fn access_receipts_since(book: &str, before: u64, principal: &str) -> Vec<String> {
    let since = before.to_string();
    let log = cli_data(&["access", "log", "--since", &since, "--book", book, "--json"]);
    let log: JsonValue = fastmcp_rust::serde_json::from_str(&log).unwrap();
    let events = log["events"].as_array().expect("access events");
    let mut commands = Vec::with_capacity(events.len());
    for (n, event) in (1..).zip(events) {
        assert_eq!(event["principal_name"], json!(principal), "{event}");
        assert_eq!(event["recorded_at"], json!(before + n), "{event}");
        commands.push(event["command"].as_str().expect("command").to_string());
    }
    assert_eq!(
        head(book),
        before + events.len() as u64,
        "only access receipts moved the frontier after {before}: {commands:?}"
    );
    commands
}

struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<String>,
    next_id: u64,
}

impl Mcp {
    fn start(book: &Path) -> Self {
        Self::start_with(book, &[])
    }

    fn start_with(book: &Path, launch: &[&str]) -> Self {
        log(format!(
            "spawn {} --book {} {}",
            env!("CARGO_BIN_EXE_fa-mcp"),
            book.display(),
            launch.join(" "),
        ));
        let mut child = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
            .args(["--book", &book.display().to_string()])
            .args(launch)
            .env_remove("FA_BOOK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn fa-mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            child,
            stdin: Some(stdin),
            rx,
            next_id: 0,
        }
    }

    fn discover(&mut self) -> JsonValue {
        let discovery = self.result("server/discover", json!({}));
        assert_eq!(discovery["supportedVersions"], json!([PROTOCOL]));
        assert_eq!(
            discovery["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            json!("fa-mcp"),
            "{discovery}"
        );
        discovery
    }

    fn send(&mut self, message: &JsonValue) {
        let text = message.to_string();
        log(format!("->   {text}"));
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(text.as_bytes()).expect("write");
        stdin.write_all(b"\n").expect("write");
        stdin.flush().expect("flush");
    }

    /// Send one request and wait for its response (notifications are logged
    /// and skipped). Returns the whole response object.
    fn request(&mut self, method: &str, mut params: JsonValue) -> JsonValue {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        self.request_raw(method, params)
    }

    fn request_raw(&mut self, method: &str, params: JsonValue) -> JsonValue {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        let started = Instant::now();
        loop {
            let remaining = RESPONSE_TIMEOUT
                .checked_sub(started.elapsed())
                .unwrap_or_default();
            let line = self.rx.recv_timeout(remaining).unwrap_or_else(|e| {
                panic!("no response to {method} (id {id}) within {RESPONSE_TIMEOUT:?}: {e}")
            });
            let shown = if line.len() > 600 {
                let mut end = 600;
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                format!("{}… ({} bytes)", &line[..end], line.len())
            } else {
                line.clone()
            };
            log(format!("<-   {shown}"));
            let v: JsonValue = fastmcp_rust::serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }

    fn result(&mut self, method: &str, params: JsonValue) -> JsonValue {
        let response = self.request(method, params);
        assert!(
            response.get("error").is_none(),
            "{method} failed: {response}"
        );
        assert_eq!(response["result"]["resultType"], "complete", "{response}");
        if method == "resources/read" {
            assert_eq!(response["result"]["ttlMs"], 0, "{response}");
            assert_eq!(response["result"]["cacheScope"], "private", "{response}");
        }
        response["result"].clone()
    }

    /// Close stdin and wait for the process to end; its exit code.
    fn finish(mut self) -> i32 {
        drop(self.stdin.take());
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return status.code().unwrap_or(-1);
            }
            if started.elapsed() > Duration::from_secs(30) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("fa-mcp did not exit within 30 s of stdin closing");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        // A failed assertion must not leave this test's server running.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// fa-r8zg.43: an agent or reviewer on MCP reads the same review of a draft as
/// an approver at the command line: its legs, evidence, effects and paging. A
/// draft may be named like a flag, with spaces and quotes.
#[test]
fn the_draft_resource_shows_the_same_legs_as_the_cli() {
    let fixture = draft_review::Fixture::new();
    let mut mcp = Mcp::start_with(
        &fixture.book,
        &["--principal", "draft-resource-reader", "--grant", "read"],
    );
    mcp.discover();
    for (n, (name, uri_name)) in [("--robot", "--robot"), ("z's first", "z%27s%20first")]
        .into_iter()
        .enumerate()
    {
        cli_data(&[
            "draft",
            "new",
            "--book",
            &fixture.book_arg,
            "--json",
            "--",
            name,
        ]);
        let input = fixture.dir.join(format!("resource-{n}.json"));
        let document = json!({
            "effective_date": "2026-03-10",
            "idempotency_key": format!("resource-{n}"),
            "description": "Shown on both surfaces",
            "legs": [
                {"side": "debit", "account": "1000", "amount": "12.34 USD", "memo": "both"},
                {"side": "credit", "account": "6000", "amount": "12.34 USD"},
            ],
        });
        std::fs::write(&input, document.to_string()).unwrap();
        cli_data(&[
            "post",
            "--intent",
            input.to_str().unwrap(),
            "--evidence",
            &fixture.evidence,
            &format!("--draft={name}"),
            "--book",
            &fixture.book_arg,
            "--json",
        ]);
        let read = mcp.result(
            "resources/read",
            json!({"uri": format!("resource://fa/draft/default/{uri_name}")}),
        );
        let resource: JsonValue =
            fastmcp_rust::serde_json::from_str(read["contents"][0]["text"].as_str().unwrap())
                .unwrap();
        let mut command: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
            "draft",
            "show",
            "--book",
            &fixture.book_arg,
            "--json",
            "--",
            name,
        ]))
        .unwrap();
        // The command's reader owns the draft, which only the attention list
        // says; everything else is one review, with one digest to promote by.
        assert_eq!(command["attention"][0]["kind"], json!("OwnDraft"));
        command["attention"] = json!([]);
        assert_eq!(resource, command, "{name}");
        assert!(resource["source_digest"].is_string(), "{resource}");
        let legs = resource["intents"][0]["content"]["legs"]
            .as_array()
            .expect("legs");
        assert_eq!(legs.len(), 2, "{resource}");
        for (leg, account) in legs.iter().zip(["1000", "6000"]) {
            assert_eq!(leg["account"], json!(account));
            assert_eq!(leg["amount"], json!("12.34 USD"));
        }
        assert_eq!(
            resource["intents"][0]["content"]["documents"][0]["document_oid"],
            json!(fixture.evidence)
        );
    }
    assert_eq!(mcp.finish(), 0);
}

/// A tool call's outcome: the first content block's text and `isError`.
fn call_tool(mcp: &mut Mcp, name: &str, arguments: JsonValue) -> (bool, String, JsonValue) {
    let result = mcp.result("tools/call", json!({"name": name, "arguments": arguments}));
    let is_error = result
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let content = result["content"].as_array().expect("content");
    assert!(!content.is_empty(), "{name}: empty content: {result}");
    assert_eq!(content[0]["type"], json!("text"), "{result}");
    let text = content[0]["text"].as_str().expect("text").to_string();
    (is_error, text, result)
}

fn structured_error(text: &str) -> JsonValue {
    let v: JsonValue = fastmcp_rust::serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("not a structured error ({e}): {text}"));
    for key in [
        "type",
        "message",
        "recoverable",
        "fix_hint",
        "suggested_tool_calls",
        "exit",
        "refusal_id",
        "cite",
        "detail",
        "authority",
    ] {
        assert!(
            v.get(key).is_some(),
            "structured error lacks `{key}`: {text}"
        );
    }
    v
}

#[test]
fn financial_statements_and_retained_replay_use_the_same_agent_bound_surface() {
    let dir = tmp("statements");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Statement MCP",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Retained earnings","type":"Equity","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#).unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    // The March income statement retained before and after the rent posting,
    // so an agent can bridge exactly those two certificates below.
    let retain = || {
        let (code, stdout) = cli(&[
            "statement",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--certify",
            "--book",
            &b,
            "--json",
        ]);
        assert_eq!(code, 0, "{stdout}");
        let receipt = fa_cli::json::parse(stdout.lines().last().unwrap()).unwrap();
        let digest = receipt
            .get("data")
            .unwrap()
            .get("oid")
            .and_then(Json::as_str);
        format!("C:{}", digest.unwrap())
    };
    let reported = retain();
    let intent = dir.join("rent.json");
    std::fs::write(&intent, r#"{"idempotency_key":"statement-rent","effective_date":"2026-03-15","legs":[{"side":"debit","account":"6000","amount":"10.00 USD"},{"side":"credit","account":"1000","amount":"10.00 USD"}]}"#).unwrap();
    cli_data(&[
        "post",
        "--intent",
        intent.to_str().unwrap(),
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]);
    let restated = retain();
    let expected_bridge = cli_data(&[
        "statement",
        "diff",
        "--before-certificate",
        &reported,
        "--after-certificate",
        &restated,
        "--book",
        &b,
        "--json",
    ]);
    // Close the real year's nominal balance with separately retained Workpaper
    // evidence before computing either CLI or bound-MCP historical expectations.
    cli_data(&[
        "close",
        "map",
        "--route",
        "6000:3000",
        "--effective-from",
        "2026-01-01",
        "--key",
        "mcp-close-routes",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-CLOSE", "--book", &b, "--json"]);
    let workpaper = dir.join("closing-workpaper.txt");
    std::fs::write(&workpaper, "FY2026 nominal close calculation (fa-mcp e2e)").unwrap();
    let held = cli_data(&[
        "document",
        "add",
        workpaper.to_str().unwrap(),
        "--kind",
        "Workpaper",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]);
    let held: JsonValue = fastmcp_rust::serde_json::from_str(&held).unwrap();
    let workpaper_oid = held["oid"].as_str().unwrap();
    let (code, output) = cli(&[
        "close",
        "year-end",
        "--fiscal-year",
        "2026",
        "--period",
        "FY2026-CLOSE",
        "--key",
        "mcp-year-close",
        "--evidence",
        workpaper_oid,
        "--yes",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 0, "{output}");
    let expected_close = cli_data(&["verify", "close", "FY2026", "--book", &b, "--json"]);
    let closed: JsonValue = fastmcp_rust::serde_json::from_str(&expected_close).unwrap();
    assert_eq!(closed["nominal_zero_at_close"], json!(true));
    assert_eq!(closed["needs_reclose"], json!(false));
    let close_pin = closed["known_at"].as_u64().unwrap().to_string();
    let expected_routes = cli_data(&[
        "close",
        "routes",
        "--as-of",
        "2026-12-31",
        "--as-known-at",
        &close_pin,
        "--book",
        &b,
        "--json",
    ]);

    let session_start = head(&b);
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.close",
            "--cluster",
            "fa.proof",
            "--grant",
            "read",
            "--grant",
            "verify",
        ],
    );
    mcp.discover();
    for (tool, arguments, expected_data, event) in [
        (
            "fa_close_routes",
            json!({"as_of": "2026-12-31", "as_known_at": close_pin}),
            &expected_routes,
            "closing_routes",
        ),
        (
            "fa_close_verify",
            json!({"fiscal_year": "FY2026", "as_known_at": close_pin}),
            &expected_close,
            "close_verified",
        ),
    ] {
        let (error, output, metadata) = call_tool(&mut mcp, tool, arguments);
        assert!(!error, "{tool}: {output}");
        assert_eq!(&output, expected_data, "{tool}");
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(envelope["events"], json!([event]));
        assert_eq!(envelope["authority"]["profile"], json!("agent"));
    }
    // A HEAD report through MCP records its access receipt before it
    // observes (fa-7dw); the owner's CLI then reads at the frontier it left.
    let (error, output, metadata) = call_tool(
        &mut mcp,
        "fa_read_statement",
        json!({
            "name": "income-statement", "for": "FY2026-P03", "compare": "FY2026-P02",
        }),
    );
    assert!(!error, "{output}");
    let expected = cli_data(&[
        "statement",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--compare",
        "FY2026-P02",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(output, expected);
    // The closing inspections and the statement published nothing but their
    // own receipts: an accidental publication would show here.
    assert_eq!(
        access_receipts_since(&b, session_start, "mcp-agent"),
        ["close routes", "verify close", "statement"]
    );
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(envelope["events"], json!(["statement"]));
    assert_eq!(envelope["authority"]["profile"], json!("agent"));
    // A statement without for is still refused, now by the CLI (exit 2).
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        json!({"name": "balance-sheet"}),
    );
    assert!(error, "{output}");
    assert_eq!(structured_error(&output)["exit"], json!(2), "{output}");
    // Lint admits the chart prefix before its access receipt advances HEAD.
    let lint_at = head(&b);
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        json!({"name": "lint", "definition": "us_gaap_small_company_balance_sheet"}),
    );
    assert!(!error, "{output}");
    assert_eq!(
        output,
        cli_data(&[
            "statement",
            "lint",
            "--definition",
            "us_gaap_small_company_balance_sheet",
            "--as-known-at",
            &lint_at.to_string(),
            "--book",
            &b,
            "--json",
        ])
    );
    assert_eq!(
        access_receipts_since(&b, lint_at, "mcp-agent"),
        ["statement"]
    );
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        json!({
            "name": "balance-sheet", "for": "FY2026-P03", "certificate_out": null,
        }),
    );
    assert!(error, "{output}");
    let denied = structured_error(&output);
    assert_eq!(denied["type"], json!("forbidden_path"));
    assert_eq!(denied["authority"]["profile"], json!("agent"));
    // Two retained statements bridge by their oids. The stated period is
    // checked against them, and a certificate input is never a host path.
    let bridge = |period: &str, after: &str| {
        json!({
            "name": "diff", "for": period,
            "before_certificate": reported, "after_certificate": after,
        })
    };
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        bridge("FY2026-P03", &restated),
    );
    assert!(!error, "{output}");
    assert_eq!(output, expected_bridge);
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        bridge("FY2026-P02", &restated),
    );
    assert!(error, "{output}");
    assert_eq!(structured_error(&output)["exit"], json!(8), "{output}");
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_statement",
        bridge("FY2026-P03", chart.to_str().unwrap()),
    );
    assert!(error, "{output}");
    assert!(
        output.contains("--after-certificate cannot name a host filesystem path"),
        "{output}"
    );
    // The default reader cannot acquire produce authority from a certify flag.
    let before_refusals = cli_data(&["book", "info", "--book", &b, "--json"]);
    let refusals_start = head(&b);
    for (tool, args) in [
        (
            "fa_read_trial_balance",
            json!({"period": "FY2026-P03", "certify": true}),
        ),
        (
            "fa_read_statement",
            json!({"name": "balance-sheet", "for": "FY2026-P03", "certify": true}),
        ),
        (
            "fa_read_explain_balance",
            json!({"account": "1000", "period": "FY2026-P03", "certify": true}),
        ),
        (
            "fa_read_open_items",
            json!({"account": "1000", "certify": true}),
        ),
        (
            "fa_read_trial_balance",
            json!({"period": "FY2026-P03", "summary": true, "certify": true}),
        ),
        (
            "fa_proof_gl",
            json!({"view": "roll-forward", "account": "1000", "from": "2026-03-01", "to": "2026-03-31", "certify": true}),
        ),
        (
            "fa_proof_gl",
            json!({"view": "aging", "as_of": "2026-03-31", "certify": true}),
        ),
    ] {
        let (error, output, _) = call_tool(&mut mcp, tool, args);
        assert!(error, "{output}");
        let refused = structured_error(&output);
        assert_eq!(refused["refusal_id"], json!("FA-REF-011"));
        assert!(output.contains("produce"), "{output}");
    }
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_refusals,
        "refused report publication must not advance the frontier"
    );
    assert_eq!(
        head(&b),
        refusals_start,
        "a denied certification leaves no access receipt either"
    );
    assert_eq!(mcp.finish(), 0);

    let mut producer = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.proof",
            "--grant",
            "read",
            "--grant",
            "produce",
        ],
    );
    producer.discover();
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_statement",
        json!({
            "name": "balance-sheet", "for": "FY2026-P03", "compare": "FY2026-P02", "certify": true,
        }),
    );
    assert!(!error, "{output}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(certified.as_array().unwrap().len(), 2);
    assert_eq!(certified[0]["columns"].as_array().unwrap().len(), 2);
    assert_eq!(certified[1]["file"], JsonValue::Null);
    let replay_oid = format!("C:{}", certified[1]["oid"].as_str().unwrap());
    for certificate in [
        replay_oid,
        certified[1]["bytes"].as_str().unwrap().to_string(),
    ] {
        let (error, replay, _) = call_tool(
            &mut producer,
            "fa_read_replay",
            json!({"certificate": certificate}),
        );
        assert!(!error, "{replay}");
        assert_eq!(replay, certified[0].to_string());
    }
    for (tool, family, event_name, args) in [
        (
            "fa_read_trial_balance",
            "summary",
            "summary_trial_balance",
            json!({"period": "FY2026-P03", "summary": true, "root": ["1000"], "certify": true}),
        ),
        (
            "fa_proof_gl",
            "roll-forward",
            "roll_forward",
            json!({"view": "roll-forward", "account": "1000", "from": "2026-03-01", "to": "2026-03-31", "certify": true}),
        ),
        (
            "fa_proof_gl",
            "roll-forward",
            "general_ledger",
            json!({"view": "detail", "account": "1000", "unit": "USD", "from": "2026-03-01", "to": "2026-03-31", "label": "MCP March detail", "certify": true}),
        ),
        (
            "fa_proof_gl",
            "effective-date-aging",
            "aging",
            json!({"view": "aging", "account": "1000", "as_of": "2026-03-31", "bucket": ["0", "30", "60"], "certify": true}),
        ),
    ] {
        let (error, output, metadata) = call_tool(&mut producer, tool, args);
        assert!(!error, "{family}: {output}");
        let certified: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
        assert_eq!(certified.as_array().unwrap().len(), 2);
        assert_eq!(certified[1]["file"], JsonValue::Null);
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(
            envelope["events"],
            json!([event_name, "report_certificate"])
        );
        assert_eq!(envelope["certificate"], certified[1]["oid"]);
        for certificate in [
            format!("C:{}", certified[1]["oid"].as_str().unwrap()),
            certified[1]["bytes"].as_str().unwrap().to_string(),
        ] {
            let mut replay_args = if event_name == "general_ledger" {
                json!({
                    "certificate": certificate,
                    "view": "detail",
                    "account": "1000",
                    "unit": "USD",
                    "from": "2026-03-01",
                    "to": "2026-03-31",
                    "label": "MCP March detail",
                    "as_known_at": certified[0]["known_at"].to_string(),
                })
            } else {
                json!({"certificate": certificate})
            };
            let (error, output, metadata) =
                call_tool(&mut producer, "fa_read_replay", replay_args.clone());
            assert!(!error, "{family}: {output}");
            let replayed: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
            assert_eq!(replayed[0], certified[0]);
            assert_eq!(replayed[1]["family"], json!(family));
            assert_eq!(replayed[1]["output_digest"], certified[1]["output_digest"]);
            let envelope: JsonValue = fastmcp_rust::serde_json::from_str(
                metadata["content"][1]["text"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(envelope["events"], json!([event_name, "report_replayed"]));
            if event_name == "general_ledger" {
                let mut conflicting = replay_args.clone();
                conflicting["expect"] = json!("{}");
                let (error, output, metadata) =
                    call_tool(&mut producer, "fa_read_replay", conflicting);
                assert!(error, "conflicting detail request: {output}");
                assert!(output.contains("separate request formats"), "{output}");
                assert_eq!(metadata["content"].as_array().unwrap().len(), 1);
                replay_args["account"] = json!("6000");
                let (error, output, metadata) =
                    call_tool(&mut producer, "fa_read_replay", replay_args);
                assert!(error, "changed detail scope: {output}");
                assert_eq!(structured_error(&output)["refusal_id"], json!("FA-REF-150"));
                assert_eq!(metadata["content"].as_array().unwrap().len(), 1);
            }
        }
    }
    // Split cash uses an inline policy object, while replay carries the
    // independently retained unit-tagged request in a separate expect string.
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_proof_gl",
        json!({"view":"detail","account":"1000","unit":"USD","from":"2026-03-01","to":"2026-03-31"}),
    );
    assert!(!error, "split source: {output}");
    let source: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(source["lines"].as_array().unwrap().len(), 1);
    let line = &source["lines"][0];
    assert_eq!(line["credits"], json!("10.00 USD"));
    let split_policy = json!({
        "name":"mcp-payment-split",
        "cash_accounts":["1000"],
        "splits":[{
            "entry_digest":line["entry_digest"],
            "leg_index":line["leg_index"],
            "reason":"Independently specified principal and interest",
            "portions":[
                {"activity":"operating","amount":"4.00 USD"},
                {"activity":"financing","amount":"6.00 USD"}
            ]
        }]
    });
    let split_expected = json!({
        "kind":"split-cash-flow",
        "accounts":["1000"],"units":["USD"],"label":"cash-flow",
        "from":"2026-03-01","through":"2026-03-31",
        "known_at":source["known_at"],"policy":split_policy.clone()
    });
    let (error, output, metadata) = call_tool(
        &mut producer,
        "fa_proof_gl",
        json!({
            "view":"cash-flow","account":"1000","unit":"USD",
            "from":"2026-03-01","to":"2026-03-31",
            "as_known_at":source["known_at"].to_string(),
            "policy":split_policy,"certify":true
        }),
    );
    assert!(!error, "inline split policy: {output}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(
        certified[0]["units"][0]["operating"]["outflows"],
        json!("4.00 USD")
    );
    assert_eq!(
        certified[0]["units"][0]["financing"]["outflows"],
        json!("6.00 USD")
    );
    assert_eq!(
        certified[1]["output_format"],
        json!("fa:cash-flow-split:v1")
    );
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        envelope["events"],
        json!(["split_cash_flow", "report_certificate"])
    );
    for certificate in [
        format!("C:{}", certified[1]["oid"].as_str().unwrap()),
        certified[1]["bytes"].as_str().unwrap().to_string(),
    ] {
        let (error, output, _) = call_tool(
            &mut producer,
            "fa_read_replay",
            json!({"certificate":certificate,"expect":split_expected.to_string()}),
        );
        assert!(!error, "split replay: {output}");
        let replayed: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
        assert_eq!(replayed["family"], json!("split-cash-flow"));
        assert_eq!(replayed["output_digest"], certified[1]["output_digest"]);
    }
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_certificate_status",
        json!({
            "certificate":format!("C:{}", certified[1]["oid"].as_str().unwrap()),
            "expect":split_expected.to_string()
        }),
    );
    assert!(!error, "split freshness: {output}");
    let status: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(status["status"], json!("Current"));
    let mut wrong_units = split_expected;
    wrong_units["policy"]["splits"][0]["portions"][0]["amount"] = json!("4.00 EUR");
    wrong_units["policy"]["splits"][0]["portions"][1]["amount"] = json!("6.00 EUR");
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_replay",
        json!({"certificate":certified[1]["bytes"],"expect":wrong_units.to_string()}),
    );
    assert!(
        error,
        "same-scale recipient currency substitution: {output}"
    );
    assert_eq!(structured_error(&output)["refusal_id"], json!("FA-REF-150"));
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_certificate_status",
        json!({
            "certificate":format!("C:{}", certified[1]["oid"].as_str().unwrap()),
            "expect":wrong_units.to_string()
        }),
    );
    assert!(
        error,
        "freshness refuses recipient currency substitution: {output}"
    );
    assert_eq!(structured_error(&output)["refusal_id"], json!("FA-REF-150"));
    // The whole-book aging portfolio is reachable over MCP, and it replays
    // only against the independently retained request its receipt prints.
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_proof_gl",
        json!({"view": "aging", "all_posting": true, "reconcile": true, "as_of": "2026-03-31", "certify": true}),
    );
    assert!(!error, "{output}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(certified.as_array().unwrap().len(), 2, "{output}");
    assert_eq!(certified[0]["scope"], json!("all-posting"));
    assert_eq!(certified[0]["complete"], json!(true));
    let portfolio = format!("C:{}", certified[1]["oid"].as_str().unwrap());
    let expect = certified[1]["replay_command"]
        .as_str()
        .unwrap()
        .split_once(" --expect '")
        .unwrap()
        .1
        .split_once('\'')
        .unwrap()
        .0
        .to_string();
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_replay",
        json!({"certificate": portfolio, "expect": expect}),
    );
    assert!(!error, "{output}");
    let replayed: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    // A portfolio replays to its report_replayed receipt alone (one event).
    assert!(replayed.is_object(), "{output}");
    let receipt = &replayed;
    assert_eq!(receipt["family"], json!("aging-portfolio"), "{output}");
    assert_eq!(receipt["output_digest"], certified[1]["output_digest"]);
    // MCP accepts no host paths, so the recipient-bound workpaper comes back
    // inline in workpaper_exported.text.
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_replay",
        json!({"certificate": portfolio, "expect": expect, "workpaper": true}),
    );
    assert!(!error, "{output}");
    let replayed: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    let exported = replayed
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event.get("text").is_some_and(JsonValue::is_string))
        .unwrap_or_else(|| panic!("no inline workpaper: {output}"));
    assert_eq!(exported["family"], json!("aging-portfolio"));
    assert_eq!(exported["file"], JsonValue::Null);
    let workpaper = exported["text"].as_str().unwrap();
    assert!(workpaper.lines().count() > 1, "{workpaper}");
    assert_eq!(exported["lines"], json!(workpaper.lines().count()));
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_replay",
        json!({"certificate": portfolio}),
    );
    assert!(
        error,
        "a portfolio never replays without its request: {output}"
    );
    assert!(output.contains("--expect"), "{output}");
    // An agent reconciles from saved sources by their oids: an aging and a
    // stock trial balance certified at one prefix are reused byte-for-byte.
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_proof_gl",
        json!({"view": "aging", "account": "1000", "as_of": "2026-03-31", "bucket": ["0", "30", "60"], "certify": true}),
    );
    assert!(!error, "{output}");
    let aged: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    let prefix = aged[0]["known_at"].to_string();
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_trial_balance",
        json!({"as_of": "2026-03-31", "as_known_at": prefix, "certify": true}),
    );
    assert!(!error, "{output}");
    let control: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    let question = json!({
        "view": "aging", "reconcile": true, "account": "1000", "as_of": "2026-03-31",
        "bucket": ["0", "30", "60"], "as_known_at": prefix,
    });
    let (error, plain, _) = call_tool(&mut producer, "fa_proof_gl", question.clone());
    assert!(!error, "{plain}");
    let mut saved = question.clone();
    saved["aging_certificate"] = json!(format!("C:{}", aged[1]["oid"].as_str().unwrap()));
    saved["control_certificate"] = json!(format!("C:{}", control[1]["oid"].as_str().unwrap()));
    saved["certify"] = json!(true);
    let (error, output, _) = call_tool(&mut producer, "fa_proof_gl", saved.clone());
    assert!(!error, "{output}");
    let reconciled: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    let plain: JsonValue = fastmcp_rust::serde_json::from_str(&plain).unwrap();
    assert_eq!(
        reconciled[0], plain,
        "the saved sources answer the same question"
    );
    assert_eq!(
        reconciled[1]["output_format"],
        json!("fa:aging-control-reconciliation:v1")
    );
    saved["control_certificate"] = json!(chart.to_str().unwrap());
    let (error, output, _) = call_tool(&mut producer, "fa_proof_gl", saved);
    assert!(error, "{output}");
    assert!(
        output.contains("--control-certificate cannot name a host filesystem path"),
        "{output}"
    );
    // A producer certifies the bridge between exactly those retained
    // statements, then attributes it to each intermediate publication.
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_statement",
        json!({
            "name": "diff", "for": "FY2026-P03", "certify": true,
            "before_certificate": reported, "after_certificate": restated,
        }),
    );
    assert!(!error, "{output}");
    let bridged: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(bridged.as_array().unwrap().len(), 2, "{output}");
    let expected: JsonValue = fastmcp_rust::serde_json::from_str(&expected_bridge).unwrap();
    assert_eq!(bridged[0], expected);
    let comparison = format!("C:{}", bridged[1]["oid"].as_str().unwrap());
    let (error, output, _) = call_tool(
        &mut producer,
        "fa_read_statement",
        json!({"name": "trace", "for": "FY2026-P03", "from_diff": comparison, "certify": true}),
    );
    assert!(!error, "{output}");
    let traced: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(traced.as_array().unwrap().len(), 2, "{output}");
    let (error, replay, _) = call_tool(
        &mut producer,
        "fa_read_replay",
        json!({"certificate": format!("C:{}", traced[1]["oid"].as_str().unwrap())}),
    );
    assert!(!error, "{replay}");
    assert_eq!(replay, traced[0].to_string());
    assert_eq!(producer.finish(), 0);
}

#[test]
fn the_server_over_stdio_matches_the_cli_byte_for_byte_on_data() {
    let dir = tmp("e2e");
    let book = dir.join("book");
    let b = book.display().to_string();
    // A real book with a chart, a fiscal year, an open period and one entry,
    // all through the CLI's front door.
    assert_eq!(
        cli(&[
            "book", "create", "--book", &b, "--name", "MCP E2E", "--json"
        ])
        .0,
        0
    );
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    assert_eq!(
        cli(&[
            "chart",
            "import",
            &chart.display().to_string(),
            "--book",
            &b,
            "--json"
        ])
        .0,
        0
    );
    assert_eq!(
        cli(&[
            "period",
            "create",
            "--fiscal-year",
            "2026",
            "--book",
            &b,
            "--json"
        ])
        .0,
        0
    );
    assert_eq!(
        cli(&["period", "open", "FY2026-P03", "--book", &b, "--json"]).0,
        0
    );
    let entry = dir.join("entry.json");
    std::fs::write(
        &entry,
        r#"{"class":"Original","effective_date":"2026-03-15","description":"March rent","idempotency_key":"inv-1001","legs":[{"side":"debit","account":"6000","amount":"1500.00 USD"},{"side":"credit","account":"1000","amount":"1500.00 USD"}]}"#,
    )
    .unwrap();
    let oid = source_document(&dir, &b);
    assert_eq!(
        cli(&[
            "post",
            "--intent",
            &entry.display().to_string(),
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json"
        ])
        .0,
        0
    );

    // Read/verify authority cannot publish derived cells. Rejection precedes
    // the book open (and any read-only AccessEvent), on the real transport.
    let before_maintenance = cli_data(&["book", "info", "--book", &b, "--json"]);
    let mut read_only = Mcp::start_with(
        &book,
        &[
            "--profile",
            "preparer",
            "--principal",
            "operator",
            "--grant",
            "read",
            "--grant",
            "verify",
        ],
    );
    read_only.discover();
    for action in ["advance", "materialize"] {
        let (is_error, text, _) = call_tool(
            &mut read_only,
            "fa_book_advance_registers",
            json!({"action": action, "period": "FY2026-P03"}),
        );
        assert!(is_error, "{action} without maintain: {text}");
        assert!(
            text.contains("FA-REF-011") && text.contains("maintain"),
            "{text}"
        );
        assert_eq!(
            cli_data(&["book", "info", "--book", &b, "--json"]),
            before_maintenance
        );
    }
    let (is_error, text, _) = call_tool(
        &mut read_only,
        "fa_book_verify",
        json!({"target": "open-items"}),
    );
    assert!(!is_error, "read/verify remains available: {text}");
    let (is_error, text, _) =
        call_tool(&mut read_only, "fa_book_verify", json!({"target": "book"}));
    assert!(!is_error, "{text}");
    let events: Vec<JsonValue> = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let summary = events.last().expect("whole-book verdict");
    assert_eq!(summary["green"], true, "{summary}");
    for target in ["search", "retention"] {
        assert!(
            summary["targets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["target"] == target && row["verdict"] == "pass"),
            "{summary}"
        );
    }
    assert_eq!(read_only.finish(), 0);

    // A trusted Preparer must explicitly receive maintenance authority.
    // A nonempty grant list replaces defaults, so retain read/post/verify and
    // produce for the certificate-producing parity routes exercised below.
    let maintainer_launch = [
        "--profile",
        "preparer",
        "--principal",
        "operator",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "verify",
        "--grant",
        "produce",
        "--grant",
        "maintain",
    ];
    let mut mcp = Mcp::start_with(&book, &maintainer_launch);
    mcp.discover();

    // tools/list: exactly the registry's default-surface wire names (plan
    // §15.4: on-demand clusters need `--cluster`), each with an object schema.
    let registry = fa_mcp::registry::McpRegistry::embedded().expect("[mcp]");
    let expected: std::collections::BTreeSet<String> = registry
        .exposed(&[])
        .map(fa_mcp::registry::ToolSpec::wire_name)
        .chain(
            fa_mcp::registry::MACROS
                .iter()
                .map(fa_mcp::registry::MacroSpec::wire_name),
        )
        .collect();
    let mut listed = std::collections::BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = cursor
            .as_ref()
            .map_or_else(|| json!({}), |c| json!({"cursor": c}));
        let page = mcp.result("tools/list", params);
        for tool in page["tools"].as_array().expect("tools") {
            let name = tool["name"].as_str().expect("name").to_string();
            assert_eq!(tool["inputSchema"]["type"], json!("object"), "{name}");
            if name == "fa_post_reverse" {
                assert_eq!(
                    tool["inputSchema"]["properties"]["reason"]["type"],
                    json!(["string", "integer"]),
                    "a new reversal names its registered reason: {tool}"
                );
                assert!(
                    !tool["inputSchema"]["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("reason")),
                    "a retained review already binds its reason: {tool}"
                );
                for property in ["review", "digest"] {
                    assert_eq!(
                        tool["inputSchema"]["properties"][property]["type"],
                        json!("string")
                    );
                }
                assert!(
                    tool["description"].as_str().unwrap().contains("review"),
                    "discovery must explain the alternative: {tool}"
                );
            }
            for argument in fa_mcp::registry::FORBIDDEN_ARGUMENTS {
                assert!(
                    tool["inputSchema"]["properties"].get(*argument).is_none(),
                    "{name} exposes {argument}"
                );
            }
            assert!(
                tool["description"]
                    .as_str()
                    .is_some_and(|d| d.contains("Do:")),
                "{name}"
            );
            if matches!(
                name.as_str(),
                "fa_read_trial_balance" | "fa_read_explain_balance" | "fa_read_open_items"
            ) {
                assert_eq!(
                    tool["inputSchema"]["properties"]["certify"]["type"],
                    json!("boolean")
                );
                assert!(
                    tool["inputSchema"]["properties"]
                        .get("certificate_out")
                        .is_none(),
                    "MCP report certificates are returned inline"
                );
            }
            listed.insert(name);
        }
        match page.get("nextCursor").and_then(JsonValue::as_str) {
            Some(c) => cursor = Some(c.to_string()),
            None => break,
        }
    }
    assert_eq!(listed, expected, "tools/list differs from the registry");
    log(format!(
        "tools/list: {} tools, all registry wire names",
        listed.len()
    ));

    // Discovery shares the catalogue while declaring the actual binding.
    let (is_error, text, _) = call_tool(&mut mcp, "fa_orient_capabilities", json!({}));
    assert!(!is_error, "{text}");
    let mut actual: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let mut expected: JsonValue =
        fastmcp_rust::serde_json::from_str(&cli_data(&["capabilities", "--json"])).unwrap();
    assert_eq!(
        actual["capability"]["binding"]["posture"],
        "mcp-launch-config"
    );
    assert_eq!(actual["capability"]["binding"]["flags"], json!([]));
    assert_eq!(
        expected["capability"]["binding"]["posture"],
        "embedded-owner"
    );
    actual["capability"]["binding"] = JsonValue::Null;
    expected["capability"]["binding"] = JsonValue::Null;
    assert_eq!(
        actual, expected,
        "capability catalogue differs beyond launch binding"
    );
    log("fa_orient_capabilities: same catalogue, actual launch-bound authority");

    // Start without knowledge of the stage name. Follow the advertised
    // invoice action with the launch authority still bound to this session.
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_orient_robot_docs",
        json!({"topic":"investigate"}),
    );
    assert!(!is_error, "{text}");
    let index: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    let action = index["next_actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["why"].as_str().is_some_and(|why| why.contains("invoice")))
        .expect("invoice investigation route");
    let call = &action["call"];
    assert_eq!(call["tool"], "fa_orient_robot_docs");
    assert_eq!(
        call["arguments"],
        json!({"topic":"investigate","name":"intake"})
    );
    let (is_error, text, _) = call_tool(
        &mut mcp,
        call["tool"].as_str().unwrap(),
        call["arguments"].clone(),
    );
    assert!(!is_error, "{text}");
    let guide: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let cli_guide: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "robot-docs",
        "investigate",
        "intake",
        "--json",
    ]))
    .unwrap();
    let instructions = guide["text"].as_str().unwrap();
    assert!(instructions.contains("principal `operator`"));
    assert!(instructions.ends_with(cli_guide["text"].as_str().unwrap()));
    assert!(instructions.contains("--invoice=NUMBER"));
    assert!(instructions.contains("invoice_review.group_selector_argv"));
    assert!(instructions.contains("--columns JSON"));
    assert!(instructions.contains("monthly_template"));
    assert!(instructions.contains("files[].text_argv --find=TEXT"));
    assert!(instructions.contains("MCP cannot scan host directories"));

    // fa.read: the trial balance of the open period — equals the CLI's data.
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P03"}),
    );
    assert!(!is_error, "{text}");
    let expected = cli_data(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert_eq!(
        text, expected,
        "fa_read_trial_balance != fa tb --json (data)"
    );
    assert!(
        text.contains("\"1500.00 USD\""),
        "the posted entry is in the trial balance: {text}"
    );
    let envelope: JsonValue = fastmcp_rust::serde_json::from_str(
        result["content"][1]["text"].as_str().expect("envelope"),
    )
    .expect("envelope JSON");
    assert_eq!(envelope["events"], json!(["trial_balance"]));
    assert_eq!(
        envelope["authority"],
        json!({
            "posture": "mcp-launch-config", "principal": "operator", "profile": "preparer",
            "ops": ["read", "post", "verify", "produce", "maintain"],
        })
    );
    assert!(envelope["coordinate"]["known_at"].is_number(), "{envelope}");
    assert_eq!(
        envelope["coordinate"]["effective"],
        json!("period:FY2026-P03"),
        "{envelope}"
    );
    log("fa_read_trial_balance == fa tb --period FY2026-P03 --json: byte-identical data");

    // The real MCP transport reaches the same incremental maintainer as
    // the CLI. A subsequent no-op has byte-identical data on both surfaces.
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_book_advance_registers",
        json!({"period": "FY2026-P03"}),
    );
    assert!(!is_error, "{text}");
    let advanced: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(advanced["entries"], json!(1));
    assert_eq!(advanced["cells"], json!(2));
    assert_eq!(advanced["wrote"], json!(true));
    assert_eq!(advanced["rebuilt"], json!(false));
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["registers_advanced"]));
    let (is_error, no_op, _) = call_tool(
        &mut mcp,
        "fa_book_advance_registers",
        json!({"period": "FY2026-P03"}),
    );
    assert!(!is_error, "{no_op}");
    let data: JsonValue = fastmcp_rust::serde_json::from_str(&no_op).unwrap();
    assert_eq!(data["wrote"], json!(false));
    assert_eq!(data["recorded_at"], JsonValue::Null);
    assert_eq!(data["entries_decoded"], json!(0));
    assert_eq!(
        no_op,
        cli_data(&[
            "registers",
            "advance",
            "--period",
            "FY2026-P03",
            "--book",
            &b,
            "--json"
        ])
    );
    let (is_error, verified, _) = call_tool(
        &mut mcp,
        "fa_book_verify",
        json!({"target": "registers", "period": "FY2026-P03"}),
    );
    assert!(!is_error, "{verified}");
    log(
        "fa_book_advance_registers: maintained, independently verified, then byte-identical CLI no-op",
    );

    // A write through the server: the entry is recorded (same key: `recorded`).
    let intent: JsonValue =
        fastmcp_rust::serde_json::from_str(&std::fs::read_to_string(&entry).unwrap()).unwrap();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid]}),
    );
    assert!(!is_error, "{text}");
    let recorded: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let vid = recorded["vid"].as_str().expect("vid").to_string();
    let (is_error, text, _) = call_tool(&mut mcp, "fa_read_show_entry", json!({"vid": vid}));
    assert!(!is_error, "{text}");
    assert_eq!(
        text,
        cli_data(&["entry", "show", &vid, "--book", &b, "--json"])
    );
    log(
        "fa_post_post (same idempotency key) -> recorded; fa_read_show_entry == fa entry show --json",
    );

    let mut refused = intent.clone();
    refused["idempotency_key"] = json!("refused-rent");
    refused["legs"][1]["amount"] = json!("1499.99 USD");
    let mut outcome = None;
    for replay in [false, true] {
        let (error, text, _) = call_tool(
            &mut mcp,
            "fa_post_post",
            json!({"intent": refused, "evidence": [oid], "record_refusal": true}),
        );
        assert!(error, "{text}");
        let reply = structured_error(&text);
        assert_eq!(reply["exit"], json!(3), "{reply}");
        assert_eq!(reply["refusal_id"], json!("FA-REF-001"));
        let detail = &reply["detail"];
        assert_eq!(detail["already_recorded"], json!(replay));
        let identity = (
            detail["outcome_vid"].as_str().unwrap().to_owned(),
            detail["recorded_at"].as_u64().unwrap(),
        );
        if let Some(first) = outcome.replace(identity.clone()) {
            assert_eq!(first, identity);
        }
    }

    // Retain a real certified report through the MCP transport. Inline bytes
    // satisfy replay's input without creating a host file or looking up an oid.
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P03", "certify": true}),
    );
    assert!(!is_error, "{text}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(
        certified.as_array().unwrap().len(),
        2,
        "report and certificate"
    );
    let certified_report = certified[0].to_string();
    // The uncertified historical read discloses how it was served (fa-715);
    // the certified report folds the journal and carries no serving basis.
    // Apart from that disclosure the two are byte-identical.
    let mut historical: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--as-known-at",
        &certified[1]["known_at"].to_string(),
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    assert!(historical["served"]["mode"].is_string(), "{historical}");
    assert_eq!(certified[0]["served"], JsonValue::Null);
    historical["served"] = JsonValue::Null;
    assert_eq!(certified_report, historical.to_string());
    let certificate_hex = certified[1]["bytes"].as_str().unwrap().to_string();
    let certificate_oid = certified[1]["oid"].as_str().unwrap().to_string();
    assert_eq!(certificate_oid.len(), 64);
    assert_eq!(certified[1]["file"], JsonValue::Null);
    assert_eq!(certified[1]["replay_scope"], json!("fa-fold-over-prefix"));
    assert_eq!(certified[1]["authority"], json!("embedded-owner"));
    assert!(certified[1]["recorded_at"].as_u64() > certified[1]["known_at"].as_u64());
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        envelope["events"],
        json!(["trial_balance", "report_certificate"])
    );
    assert_eq!(envelope["certificate"], json!(certificate_oid));
    let (is_error, replayed, result) = call_tool(
        &mut mcp,
        "fa_read_replay",
        json!({"certificate": certificate_hex}),
    );
    assert!(!is_error, "{replayed}");
    assert_eq!(replayed, certified_report);
    let replay_envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(replay_envelope["events"], json!(["trial_balance"]));
    assert_eq!(replay_envelope["certificate"], json!(certificate_oid));
    assert_eq!(replay_envelope["coordinate"], envelope["coordinate"]);
    for digest in [&certificate_oid, &format!("C:{certificate_oid}")] {
        let (is_error, replayed, _) =
            call_tool(&mut mcp, "fa_read_replay", json!({"certificate": digest}));
        assert!(!is_error, "{replayed}");
        assert_eq!(replayed, certified_report);
    }
    let (is_error, status, _) = call_tool(
        &mut mcp,
        "fa_read_certificate_status",
        json!({"certificate": certificate_oid}),
    );
    assert!(!is_error, "{status}");
    let current: JsonValue = fastmcp_rust::serde_json::from_str(&status).unwrap();
    assert_eq!(current["status"], json!("Current"));
    assert_eq!(current["later_entries"], json!([]));

    // The other report families use the same retained-object transport and
    // retain their original account/period snapshot across subsequent writes.
    let original_known_at = certified[1]["known_at"].to_string();
    let mut generic_certificates = Vec::new();
    for (wire, arguments, command, event, output_format) in [
        (
            "fa_read_explain_balance",
            json!({"account": "1000", "period": "FY2026-P03", "as_known_at": original_known_at, "certify": true}),
            vec!["explain", "balance", "1000", "--period", "FY2026-P03"],
            "balance_explained",
            "fa:balance-explanation:v1",
        ),
        (
            "fa_read_open_items",
            json!({"account": "1000", "as_known_at": original_known_at, "certify": true}),
            vec!["open-items", "--account", "1000"],
            "open_items",
            "fa:open-items:v1",
        ),
    ] {
        let (is_error, text, result) = call_tool(&mut mcp, wire, arguments);
        assert!(!is_error, "{wire}: {text}");
        let data: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
        assert_eq!(data.as_array().unwrap().len(), 2);
        let oid = data[1]["oid"].as_str().unwrap().to_string();
        assert_eq!(data[1]["output_format"], json!(output_format));
        assert_eq!(data[1]["known_at"], certified[1]["known_at"]);
        assert_eq!(data[1]["file"], JsonValue::Null);
        let report_text = data[0].to_string();
        let mut comparable = data[0].clone();
        if event == "balance_explained" {
            assert_eq!(comparable["certificate"], json!(oid));
            comparable["certificate"] = JsonValue::Null;
        }
        let mut plain = command;
        plain.extend([
            "--as-known-at",
            original_known_at.as_str(),
            "--book",
            b.as_str(),
            "--json",
        ]);
        let expected: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&plain)).unwrap();
        assert_eq!(comparable, expected, "{wire}: original report parity");
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(envelope["events"], json!([event, "report_certificate"]));
        assert_eq!(envelope["certificate"], json!(oid));
        for certificate in [oid.clone(), data[1]["bytes"].as_str().unwrap().to_string()] {
            let (is_error, replayed, result) = call_tool(
                &mut mcp,
                "fa_read_replay",
                json!({"certificate": certificate}),
            );
            assert!(!is_error, "{replayed}");
            assert_eq!(replayed, report_text);
            let replay_envelope: JsonValue =
                fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(replay_envelope["events"], json!([event]));
            assert_eq!(replay_envelope["coordinate"], envelope["coordinate"]);
        }
        let (is_error, status, _) = call_tool(
            &mut mcp,
            "fa_read_certificate_status",
            json!({"certificate": oid}),
        );
        assert!(!is_error, "{status}");
        let status: JsonValue = fastmcp_rust::serde_json::from_str(&status).unwrap();
        assert_eq!(status["status"], json!("Current"));
        assert_eq!(status["later_entries"], json!([]));
        generic_certificates.push((oid, report_text, envelope["coordinate"].clone()));
    }
    for (wire, arguments) in [
        (
            "fa_read_explain_balance",
            json!({"account": "9999", "period": "FY2026-P03", "certify": true}),
        ),
        (
            "fa_read_open_items",
            json!({"account": "9999", "certify": true}),
        ),
    ] {
        let (is_error, text, _) = call_tool(&mut mcp, wire, arguments);
        assert!(
            is_error,
            "{wire}: unknown account cannot become an empty certified report"
        );
        assert_eq!(structured_error(&text)["exit"], json!(3), "{text}");
    }

    // The typed reversal is the same law-enforced correction as the CLI:
    // missing and unknown reasons cannot post, and the persisted lineage
    // records the exact registered name/code the caller selected.
    // A retained review already fixes its reason, so the shared dispatcher
    // enforces this requirement for new reversals. Rejection must not post.
    let before_missing = cli_data(&["book", "info", "--book", &b, "--json"]);
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_reverse", json!({"vid": vid}));
    assert!(
        is_error,
        "missing reason must be refused before publication: {text}"
    );
    let e = structured_error(&text);
    assert_eq!(e["exit"], json!(3), "{e}");
    assert!(
        e.get("detector").is_none(),
        "the accounting dispatcher refuses: {e}"
    );
    assert_eq!(e["refusal_id"], json!("FA-REF-054"), "{e}");
    assert_eq!(
        e["message"],
        json!("a reversal requires a registered reason string"),
        "{e}"
    );
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_missing
    );
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_reverse",
        json!({"vid": vid, "reason": "WrongAcount"}),
    );
    assert!(is_error, "unregistered reason: {text}");
    let e = structured_error(&text);
    assert_eq!(e["refusal_id"], json!("FA-REF-054"), "{e}");
    assert!(
        e["fix_hint"].as_str().unwrap().contains("WrongAccount"),
        "{e}"
    );
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_reverse",
        json!({"vid": vid, "reason": "WrongAccount"}),
    );
    assert!(!is_error, "{text}");
    let reversed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(reversed["target"], json!(vid), "{reversed}");
    assert_eq!(reversed["reason_code"], json!(2), "{reversed}");
    assert_eq!(reversed["reason"], json!("WrongAccount"), "{reversed}");
    let reversal_vid = reversed["vid"].as_str().unwrap();
    let (is_error, text, _) =
        call_tool(&mut mcp, "fa_read_show_entry", json!({"vid": reversal_vid}));
    assert!(!is_error, "{text}");
    assert_eq!(
        text,
        cli_data(&["entry", "show", reversal_vid, "--book", &b, "--json"])
    );
    let shown: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(shown["supersedes"][0]["reason"], json!("WrongAccount"));
    assert_eq!(shown["supersedes"][0]["reason_code"], json!(2));
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_reverse",
        json!({"vid": vid, "reason": "WrongAccount"}),
    );
    assert!(!is_error, "retry: {text}");
    let retried: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(retried["vid"], reversed["vid"]);
    assert_eq!(retried["entry_digest"], reversed["entry_digest"]);
    log("fa_post_reverse: reason refusals, exact retry and persisted lineage agree with the CLI");

    let (is_error, status, _) = call_tool(
        &mut mcp,
        "fa_read_certificate_status",
        json!({"certificate": certificate_hex}),
    );
    assert!(!is_error, "{status}");
    let later: JsonValue = fastmcp_rust::serde_json::from_str(&status).unwrap();
    assert_eq!(later["status"], json!("SupersededBy"));
    assert_eq!(later["later_entries"], json!([reversal_vid]));
    assert_eq!(later["known_at"], current["known_at"]);
    let (is_error, replayed, _) = call_tool(
        &mut mcp,
        "fa_read_replay",
        json!({"certificate": certificate_hex}),
    );
    assert!(!is_error, "{replayed}");
    assert_eq!(
        replayed, certified_report,
        "later reversal leaves original report replayable"
    );
    for (oid, original, coordinate) in generic_certificates {
        let (is_error, status, _) = call_tool(
            &mut mcp,
            "fa_read_certificate_status",
            json!({"certificate": oid}),
        );
        assert!(!is_error, "{status}");
        let status: JsonValue = fastmcp_rust::serde_json::from_str(&status).unwrap();
        assert_eq!(status["status"], json!("SupersededBy"));
        assert_eq!(status["later_entries"], json!([reversal_vid]));
        assert_eq!(status["known_at"], certified[1]["known_at"]);
        let (is_error, replayed, result) =
            call_tool(&mut mcp, "fa_read_replay", json!({"certificate": oid}));
        assert!(!is_error, "{replayed}");
        assert_eq!(replayed, original, "historical report survives reversal");
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(envelope["coordinate"], coordinate);
    }
    let retained_hex = dir.join("report.hex");
    std::fs::write(&retained_hex, &certificate_hex).unwrap();
    assert_eq!(
        replayed,
        cli_data(&[
            "replay",
            &retained_hex.display().to_string(),
            "--book",
            &b,
            "--json"
        ])
    );
    let mut damaged = certificate_hex.clone();
    let last = damaged.pop().unwrap();
    damaged.push(if last == '0' { '1' } else { '0' });
    let (is_error, text, _) =
        call_tool(&mut mcp, "fa_read_replay", json!({"certificate": damaged}));
    assert!(is_error, "tampered certificate must refuse");
    let error = structured_error(&text);
    assert_eq!(error["exit"], json!(8), "{error}");
    assert_eq!(error["refusal_id"], json!("FA-REF-150"), "{error}");
    log(
        "certified report: inline replay matches the CLI, later reversal supersedes status, tamper refuses",
    );

    // A refusal from the dispatcher: structured, with the CLI's fix verbatim.
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P99"}),
    );
    assert!(is_error, "an unknown period is refused: {text}");
    let e = structured_error(&text);
    let (code, stdout) = cli(&["tb", "--period", "FY2026-P99", "--book", &b, "--json"]);
    assert_ne!(code, 0);
    let cli_err = fa_cli::json::parse(stdout.lines().last().unwrap()).unwrap();
    let cli_err = cli_err.get("data").unwrap();
    assert_eq!(e["exit"], json!(code), "{e}");
    assert_eq!(
        e["type"].as_str(),
        cli_err.get("class").and_then(Json::as_str),
        "{e}"
    );
    assert_eq!(
        e["message"].as_str(),
        cli_err.get("message").and_then(Json::as_str),
        "{e}"
    );
    assert_eq!(
        e["fix_hint"].as_str(),
        cli_err.get("fix").and_then(Json::as_str),
        "fix verbatim: {e}"
    );
    log(format!(
        "refusal mapped: type={} exit={} fix_hint={}",
        e["type"], e["exit"], e["fix_hint"]
    ));

    // A mistake caught before dispatch: a float in an amount.
    let mut bad = intent.clone();
    bad["idempotency_key"] = json!("inv-float");
    bad["legs"][0]["amount"] = json!(1500.5);
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_post", json!({"intent": bad}));
    assert!(is_error, "{text}");
    let e = structured_error(&text);
    assert_eq!(e["detector"], json!("float_amount"), "{e}");
    assert_eq!(e["type"], json!("usage"));
    log("detector float_amount refused a JSON number before dispatch");

    // Dangerous commits cannot be confirmed by this MCP session.
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_time_period_transition",
        json!({"transition": "close", "code": "FY2026-P03"}),
    );
    assert!(is_error, "{text}");
    let e = structured_error(&text);
    assert_eq!(e["refusal_id"], json!("FA-REF-007"), "{e}");
    assert!(
        e["suggested_tool_calls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|call| {
                call["tool"] == "fa_time_period_transition"
                    && call["arguments"]["transition"] == "close"
                    && call["arguments"]["dry_run"] == json!(true)
            }),
        "safe planning alternative: {e}"
    );
    assert!(!e["fix_hint"].as_str().unwrap().contains("--yes"));
    log("FA-REF-007 mapped with planning for independent operator review");

    // Resources: the exit codes and the served book's periods equal the CLI's data.
    let read = mcp.result("resources/read", json!({"uri": "resource://fa/exit-codes"}));
    let text = read["contents"][0]["text"].as_str().expect("text");
    let caps = fa_cli::json::parse(&cli_data(&["capabilities", "--json"])).unwrap();
    assert_eq!(text, caps.get("exit_codes").unwrap().render());
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/periods/default"}),
    );
    let text = read["contents"][0]["text"].as_str().expect("text");
    assert_eq!(text, cli_data(&["period", "list", "--book", &b, "--json"]));
    let read = mcp.result("resources/read", json!({"uri": "resource://fa/book"}));
    let text = read["contents"][0]["text"].as_str().expect("text");
    assert_eq!(text, cli_data(&["book", "info", "--book", &b, "--json"]));
    let resource_envelope: JsonValue = fastmcp_rust::serde_json::from_str(
        read["contents"][1]["text"]
            .as_str()
            .expect("resource authority"),
    )
    .unwrap();
    assert_eq!(resource_envelope["authority"]["profile"], "preparer");
    assert_eq!(resource_envelope["authority"]["principal"], "operator");
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/open-items/default/all"}),
    );
    let text = read["contents"][0]["text"]
        .as_str()
        .expect("open-items all");
    assert_eq!(text, cli_data(&["open-items", "--book", &b, "--json"]));
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/open-items/default/1000"}),
    );
    let text = read["contents"][0]["text"]
        .as_str()
        .expect("open-items 1000");
    assert_eq!(
        text,
        cli_data(&["open-items", "--account", "1000", "--book", &b, "--json"])
    );
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/findings/default"}),
    );
    let findings_res: JsonValue =
        fastmcp_rust::serde_json::from_str(read["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert!(findings_res["procedures"]["procedures"].is_array());
    assert_eq!(findings_res["findings"]["evidence"], json!("FA-EVID-L01"));
    assert_eq!(findings_res["findings"]["claim"], json!("statistical"));
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/cases/default"}),
    );
    assert_eq!(
        read["contents"][0]["text"].as_str().unwrap(),
        cli_data(&["case", "list", "--book", &b, "--json"]),
        "case resource must read the journaled cases",
    );
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/drafts/default"}),
    );
    assert_eq!(
        read["contents"][0]["text"].as_str().unwrap(),
        cli_data(&["draft", "list", "--book", &b, "--json"]),
        "draft resource must read the actual book inventory",
    );
    let read = mcp.result(
        "resources/read",
        json!({"uri": format!("resource://fa/certificates/{certificate_oid}")}),
    );
    let cert_res: JsonValue =
        fastmcp_rust::serde_json::from_str(read["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cert_res["oid"], json!(certificate_oid));
    assert_eq!(cert_res["status"], json!("SupersededBy"));
    let bundle = mcp.request(
        "resources/read",
        json!({"uri": "resource://fa/bundles/bundle-1"}),
    );
    assert!(bundle.get("error").is_some(), "unknown bundle: {bundle}");
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/capabilities/session"}),
    );
    let cap_session: JsonValue =
        fastmcp_rust::serde_json::from_str(read["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cap_session["authority"]["profile"], json!("preparer"));
    assert_eq!(cap_session["issued"], JsonValue::Null);
    let read = mcp.result(
        "resources/read",
        json!({"uri": "resource://fa/capabilities/list"}),
    );
    let cap_list: JsonValue =
        fastmcp_rust::serde_json::from_str(read["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cap_list["capabilities"], json!([]));

    // Workflow macros (§15.4): deterministic step-by-step execution and provenance.
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_macro_prepare_close",
        json!({"period": "FY2026-P03"}),
    );
    assert!(!is_error, "fa_macro_prepare_close: {text}");
    let prep_close: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(prep_close["macro"], json!("fa.macro.prepare_close"));
    assert_eq!(prep_close["step_count"], json!(5));
    assert_eq!(prep_close["steps"][3]["step"], json!("close_plan"));
    assert_eq!(
        prep_close["steps"][3]["data"]["scope"],
        json!("period-transition-proposal")
    );
    assert_eq!(prep_close["steps"][4]["step"], json!("close_asset_charges"));
    assert_eq!(prep_close["steps"][4]["data"]["charges"], json!([]));
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_macro_inspect_cash_matching",
        json!({"account": "1000", "period": "FY2026-P03"}),
    );
    assert!(!is_error, "fa_macro_inspect_cash_matching: {text}");
    let cash_macro: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(cash_macro["macro"], json!("fa.macro.inspect_cash_matching"));
    assert_eq!(cash_macro["step_count"], json!(3));
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_macro_investigate_account",
        json!({"account": "1000", "period": "FY2026-P03"}),
    );
    assert!(!is_error, "fa_macro_investigate_account: {text}");
    let inv_macro: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(inv_macro["macro"], json!("fa.macro.investigate_account"));
    assert_eq!(inv_macro["step_count"], json!(3));
    assert_eq!(inv_macro["certificates"].as_array().unwrap().len(), 1);
    let (is_error, text, metadata) = call_tool(
        &mut mcp,
        "fa_macro_certify_period_reports",
        json!({"period": "FY2026-P03"}),
    );
    assert!(!is_error, "fa_macro_certify_period_reports: {text}");
    let pkg_macro: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(pkg_macro["macro"], json!("fa.macro.certify_period_reports"));
    assert_eq!(pkg_macro["step_count"], json!(4));
    assert_eq!(pkg_macro["certificates"].as_array().unwrap().len(), 3);
    let report_frontier = pkg_macro["steps"][0]["data"][1]["known_at"]
        .as_u64()
        .expect("the first report certificate's snapshot");
    for step in &pkg_macro["steps"].as_array().unwrap()[..3] {
        assert_eq!(
            step["coordinate"]["known_at"],
            json!(report_frontier),
            "{step}"
        );
        assert_eq!(
            step["data"][1]["known_at"],
            json!(report_frontier),
            "{step}"
        );
    }
    let pkg_envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        pkg_envelope["coordinate"]["known_at"],
        json!(report_frontier)
    );
    log("live resources, unavailable resource refusals and 4 workflow macros verified over stdio");

    // A portable plan runs under the actual launch capability. Rejected
    // overrides and other launch authorities cannot publish its effects.
    let before_plan = cli_data(&["book", "info", "--book", &b, "--json"]);
    let mut planned_intent = intent.clone();
    planned_intent["idempotency_key"] = json!("mcp-portable-plan");
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": planned_intent, "evidence": [oid], "dry_run": true}),
    );
    assert!(!is_error, "{text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(planned["scope"], json!("same-snapshot-post"));
    assert_eq!(planned["authority"], json!("mcp-launch-config"));
    assert_eq!(planned["file"], JsonValue::Null);
    let envelope: JsonValue = fastmcp_rust::serde_json::from_str(
        result["content"][1]["text"]
            .as_str()
            .expect("plan envelope"),
    )
    .unwrap();
    assert_eq!(envelope["events"], json!(["plan"]));
    assert_eq!(envelope["certificate"], JsonValue::Null);
    assert_eq!(envelope["authority"], resource_envelope["authority"]);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_plan
    );
    let encoded = planned["bytes"]
        .as_str()
        .expect("canonical plan hex")
        .to_string();
    for argument in fa_mcp::registry::FORBIDDEN_ARGUMENTS {
        let mut arguments = json!({"plan": encoded});
        arguments[*argument] = JsonValue::Null;
        let (is_error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", arguments);
        assert!(is_error, "{argument}: {text}");
        let refused = structured_error(&text);
        assert_eq!(refused["type"], "forbidden_argument");
        assert_eq!(refused["data"]["argument"], *argument);
        assert_eq!(refused["authority"], resource_envelope["authority"]);
    }
    let mut damaged = encoded.clone();
    let last = damaged.pop().unwrap();
    damaged.push(if last == '0' { '1' } else { '0' });
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", json!({"plan": damaged}));
    assert!(is_error, "tampered plan: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], "FA-REF-034");
    assert_eq!(refused["exit"], 6);

    for (launch, expected_refusal) in [
        (
            vec!["--profile", "preparer", "--principal", "another-preparer"],
            "FA-REF-011",
        ),
        (vec!["--principal", "operator"], "FA-REF-013"),
        (
            vec![
                "--profile",
                "preparer",
                "--principal",
                "operator",
                "--grant",
                "read",
            ],
            "FA-REF-011",
        ),
    ] {
        let mut other = Mcp::start_with(&book, &launch);
        other.discover();
        let (is_error, text, _) =
            call_tool(&mut other, "fa_post_commit_plan", json!({"plan": encoded}));
        assert!(is_error, "{launch:?}: {text}");
        let refused = structured_error(&text);
        assert_eq!(
            refused["refusal_id"], expected_refusal,
            "{launch:?}: {refused}"
        );
        assert_eq!(refused["exit"], 7);
        assert_eq!(other.finish(), 0);
    }
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_time_approve",
        json!({"proposal": planned["proposal_digest"]}),
    );
    assert!(is_error, "{text}");
    assert_eq!(structured_error(&text)["detector"], json!("self_approval"));
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_plan
    );

    // fa-1nx: an Agent session certifying a trial balance between a Preparer's
    // dry-run plan and commit advances raw known_at without moving the
    // accounting frontier, so the Preparer's plan still commits cleanly.
    let mut agent_certifier = Mcp::start_with(&book, &["--grant", "read", "--grant", "produce"]);
    agent_certifier.discover();
    let (is_error, cert_text, _) = call_tool(
        &mut agent_certifier,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P03", "activity": true, "certify": true}),
    );
    assert!(!is_error, "Agent TB certification: {cert_text}");
    assert_eq!(agent_certifier.finish(), 0);
    let cert_events: JsonValue = fastmcp_rust::serde_json::from_str(&cert_text).unwrap();
    // fa-7dw: the certifying read records its access receipt before it
    // observes, so its certificate binds the frontier one past the plan's
    // snapshot and is recorded right after that receipt.
    let snapshot = planned["snapshot_seq"].as_u64().unwrap();
    assert_eq!(cert_events[1]["known_at"], json!(snapshot + 1));
    assert_eq!(cert_events[1]["recorded_at"], json!(snapshot + 2));

    let (is_error, text, result) =
        call_tool(&mut mcp, "fa_post_commit_plan", json!({"plan": encoded}));
    assert!(!is_error, "{text}");
    let committed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(committed["already_recorded"], json!(false));
    assert_eq!(committed["plan_digest"], planned["plan_digest"]);
    assert_eq!(
        committed["certificate_digest"],
        planned["certificate_digest"]
    );
    let envelope: JsonValue = fastmcp_rust::serde_json::from_str(
        result["content"][1]["text"]
            .as_str()
            .expect("commit envelope"),
    )
    .unwrap();
    assert_eq!(envelope["events"], json!(["plan_committed"]));
    assert_eq!(envelope["authority"], resource_envelope["authority"]);
    let (is_error, retry, _) = call_tool(&mut mcp, "fa_post_commit_plan", json!({"plan": encoded}));
    assert!(!is_error, "{retry}");
    let retried: JsonValue = fastmcp_rust::serde_json::from_str(&retry).unwrap();
    assert_eq!(retried["already_recorded"], json!(true));
    assert_eq!(retried["vid"], committed["vid"]);
    assert_eq!(retried["recorded_at"], committed["recorded_at"]);

    // A correction plan carries BOTH sealed entries through the same inline
    // transport. Agent rehearsal publishes neither; a matching Preparer
    // commits the reviewed pair in one publication, with exact retries.
    let before_pair = cli_data(&["book", "info", "--book", &b, "--json"]);
    let corrected_intent = json!({
        "idempotency_key": "mcp-correction-replacement",
        "description": "Corrected rent amount",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "1400.00 USD"},
            {"side": "credit", "account": "1000", "amount": "1400.00 USD"},
        ],
    });
    let correction_arguments = json!({
        "vid": committed["vid"], "reason": "WrongAmount",
        "key": "mcp-correction-reversal", "replace_with": corrected_intent,
        "evidence": [oid], "dry_run": true,
    });
    let mut pair_agent = Mcp::start(&book);
    pair_agent.discover();
    let (is_error, text, result) = call_tool(
        &mut pair_agent,
        "fa_post_reverse",
        correction_arguments.clone(),
    );
    assert!(!is_error, "Agent correction rehearsal: {text}");
    let agent_pair: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(agent_pair["scope"], "same-snapshot-replacement");
    assert_eq!(agent_pair["members"].as_array().unwrap().len(), 2);
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["replacement_plan"]));
    assert_eq!(envelope["next_actions"], json!([]));
    assert_eq!(envelope["authority"]["profile"], "agent");
    assert!(
        envelope["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| {
                warning
                    .as_str()
                    .is_some_and(|text| text.contains("FA-REF-013"))
            })
    );
    let (is_error, text, _) = call_tool(
        &mut pair_agent,
        "fa_post_commit_plan",
        json!({"plan": agent_pair["bytes"]}),
    );
    assert!(
        is_error,
        "an Agent rehearsal cannot grant trunk authority: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-013");
    assert_eq!(pair_agent.finish(), 0);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_pair,
        "Agent correction rehearsal and refused commit publish nothing",
    );

    let (is_error, text, result) = call_tool(&mut mcp, "fa_post_reverse", correction_arguments);
    assert!(!is_error, "Preparer correction rehearsal: {text}");
    let pair_plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(pair_plan["intent_kind"], "Replace");
    assert_eq!(pair_plan["target"], committed["vid"]);
    assert_eq!(pair_plan["scope"], "same-snapshot-replacement");
    assert_eq!(pair_plan["authority"], "mcp-launch-config");
    assert_eq!(pair_plan["file"], JsonValue::Null);
    let members = pair_plan["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert_eq!(members[0]["class"], "Reversal");
    assert_eq!(members[1]["class"], "Replacement");
    for (member, side, amount) in [
        (&members[0], "credit", "1500.00 USD"),
        (&members[1], "debit", "1400.00 USD"),
    ] {
        let expense = member["legs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|leg| leg["account"] == "6000")
            .unwrap();
        assert_eq!(expense["side"], side);
        assert_eq!(expense["amount"], amount);
    }
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["replacement_plan"]));
    assert_eq!(envelope["authority"], resource_envelope["authority"]);
    assert_eq!(envelope["certificate"], JsonValue::Null);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_pair,
        "Preparer pair rehearsal publishes no entry or certificate",
    );
    let (is_error, text, result) = call_tool(
        &mut mcp,
        "fa_post_commit_plan",
        json!({"plan": pair_plan["bytes"]}),
    );
    assert!(!is_error, "commit the reviewed correction pair: {text}");
    let pair_committed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(pair_committed["already_recorded"], false);
    assert_eq!(
        pair_committed["recorded_at"],
        pair_plan["snapshot_seq"].as_u64().unwrap() + 1,
    );
    for field in ["plan_digest", "certificate_digest"] {
        assert_eq!(pair_committed[field], pair_plan[field]);
    }
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["replacement_plan_committed"]));
    assert_eq!(envelope["authority"], resource_envelope["authority"]);
    for (field, member) in [("reversal", &members[0]), ("replacement", &members[1])] {
        let (is_error, text, _) = call_tool(
            &mut mcp,
            "fa_read_show_entry",
            json!({"vid": pair_committed[field]}),
        );
        assert!(!is_error, "read committed {field}: {text}");
        let actual: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
        assert_eq!(actual["class"], member["class"]);
        assert_eq!(actual["proposal_digest"], member["proposal_digest"]);
        assert_eq!(actual["entry_digest"], member["entry_digest"]);
        assert_eq!(actual["recorded_at"], pair_committed["recorded_at"]);
    }
    let after_pair = cli_data(&["book", "info", "--book", &b, "--json"]);
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_commit_plan",
        json!({"plan": pair_plan["bytes"]}),
    );
    assert!(!is_error, "exact correction pair retry: {text}");
    let pair_retry: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(pair_retry["already_recorded"], true);
    for field in [
        "reversal",
        "replacement",
        "reversal_digest",
        "replacement_digest",
        "recorded_at",
        "plan_digest",
        "certificate_digest",
    ] {
        assert_eq!(pair_retry[field], pair_committed[field]);
    }
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        after_pair,
    );

    // Conversely, a real accounting posting between plan and commit invalidates
    // the plan with FA-REF-034 (exit 6).
    let stale_intent = json!({
        "effective_date": "2026-03-15", "idempotency_key": "mcp-plan-stale",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "11.00 USD"},
            {"side": "credit", "account": "1000", "amount": "11.00 USD"},
        ],
    });
    let (is_error, stale_plan_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": stale_intent, "evidence": [oid], "dry_run": true}),
    );
    assert!(!is_error, "{stale_plan_text}");
    let stale_planned: JsonValue = fastmcp_rust::serde_json::from_str(&stale_plan_text).unwrap();
    let intervening_intent = json!({
        "effective_date": "2026-03-15", "idempotency_key": "mcp-plan-intervening",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "1.00 USD"},
            {"side": "credit", "account": "1000", "amount": "1.00 USD"},
        ],
    });
    let (is_error, intervening_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intervening_intent, "evidence": [oid]}),
    );
    assert!(!is_error, "{intervening_text}");
    let (is_error, stale_commit_text, _) = call_tool(
        &mut mcp,
        "fa_post_commit_plan",
        json!({"plan": stale_planned["bytes"]}),
    );
    assert!(
        is_error,
        "accounting write must invalidate plan: {stale_commit_text}"
    );
    let stale_refused = structured_error(&stale_commit_text);
    assert_eq!(stale_refused["refusal_id"], "FA-REF-034", "{stale_refused}");
    assert_eq!(stale_refused["exit"], 6, "{stale_refused}");

    // A reviewable void plan grants no dangerous confirmation to this
    // bounded Preparer. Its hold remains pending after the commit refusal.
    let hold_intent = json!({
        "effective_date": "2026-03-15", "idempotency_key": "mcp-plan-hold",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "20.00 USD"},
            {"side": "credit", "account": "1000", "amount": "20.00 USD"},
        ],
    });
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_reserve",
        json!({"intent": hold_intent, "evidence": [oid]}),
    );
    assert!(!is_error, "{text}");
    let hold: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let before_void = cli_data(&["book", "info", "--book", &b, "--json"]);
    let before_void_seq = head(&b);
    let pending = cli_data(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_resolve",
        json!({"intent": {
            "resolves": hold["vid"], "disposition": "voids",
            "effective_date": "2026-03-15", "idempotency_key": "mcp-plan-void",
        }, "dry_run": true}),
    );
    assert!(!is_error, "void rehearsal: {text}");
    let void_plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(void_plan["authority"], "mcp-launch-config");
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_commit_plan",
        json!({"plan": void_plan["bytes"]}),
    );
    assert!(is_error, "a void plan cannot confirm an MCP commit: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], "FA-REF-007");
    assert_eq!(refused["authority"], resource_envelope["authority"]);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_void
    );
    // fa-7dw: the void rehearsal records its access receipts; the refused
    // commit publishes nothing, so the hold is still pending at HEAD.
    assert_eq!(
        access_receipts_since(&b, before_void_seq, "operator"),
        ["chart list", "resolve"]
    );
    let mut still_pending: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let pending: JsonValue = fastmcp_rust::serde_json::from_str(&pending).unwrap();
    still_pending["known_at"] = pending["known_at"].clone();
    assert_eq!(still_pending, pending);
    log(
        "portable plans: zero-write rehearsal, fixed-authority commit and retry, tamper and foreign authority refused, dangerous void remains pending",
    );

    let code = mcp.finish();
    log(format!("fa-mcp exited {code} after stdin closed"));
    assert_eq!(code, 0);

    // A saved plan binds the complete acting capability, including grants
    // that the posting operation itself does not need. Dropping Maintain
    // must not turn a different capability into an exact retry.
    let before_changed_grants = cli_data(&["book", "info", "--book", &b, "--json"]);
    let mut changed_grants =
        Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    changed_grants.discover();
    let (is_error, text, _) = call_tool(
        &mut changed_grants,
        "fa_post_commit_plan",
        json!({"plan": encoded}),
    );
    assert!(
        is_error,
        "a changed grant set is not an exact retry: {text}"
    );
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], "FA-REF-034");
    assert_eq!(refused["exit"], 6);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_changed_grants
    );
    assert_eq!(changed_grants.finish(), 0);

    let plan_file = dir.join("mcp.plan.hex");
    std::fs::write(&plan_file, &encoded).unwrap();
    let mut reopened = Mcp::start_with(&book, &maintainer_launch);
    reopened.discover();
    let before_retry = cli_data(&["book", "info", "--book", &b, "--json"]);
    for arguments in [
        json!({"plan_file": plan_file.display().to_string()}),
        json!({"plan": encoded, "plan_file": plan_file.display().to_string()}),
    ] {
        let (is_error, text, _) = call_tool(&mut reopened, "fa_post_commit_plan", arguments);
        assert!(is_error, "host plan_file must be refused: {text}");
        assert_eq!(structured_error(&text)["type"], "forbidden_path");
        assert_eq!(std::fs::read_to_string(&plan_file).unwrap(), encoded);
    }
    let (is_error, text, _) = call_tool(
        &mut reopened,
        "fa_post_commit_plan",
        json!({"plan": encoded}),
    );
    assert!(!is_error, "fresh-session exact retry: {text}");
    assert_eq!(
        text, retry,
        "same bound launch and exact bytes preserve the original outcome across processes"
    );
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_retry
    );
    assert_eq!(reopened.finish(), 0);
    log(
        "VERDICT PASS: registry tools, bound authority, report and read parity, portable planning and exact cross-process retry, authority and dangerous-commit refusals",
    );
}

#[test]
fn batch_plans_rehearse_for_agents_and_commit_atomically_for_bound_preparers() {
    let dir = tmp("batch-planning");
    let book = dir.join("book");
    let b = book.display().to_string();
    let head = || {
        let (code, stdout) = cli(&["book", "info", "--book", &b, "--json"]);
        assert_eq!(code, 0, "{stdout}");
        let envelope: JsonValue = fastmcp_rust::serde_json::from_str(stdout.trim()).unwrap();
        envelope["coordinate"]["known_at"]
            .as_u64()
            .expect("the envelope carries the actual publication sequence")
    };
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Atomic batch MCP",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    ).unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let batch = json!({
        "idempotency_key": "mcp-reviewed-batch",
        "intents": [
            {
                "idempotency_key": "mcp-batch-first",
                "effective_date": "2026-03-15",
                "description": "First reviewed rent posting",
                "evidence": [oid],
                "legs": [
                    {"side": "debit", "account": "6000", "amount": "10.00 USD"},
                    {"side": "credit", "account": "1000", "amount": "10.00 USD"},
                ],
            },
            {
                "idempotency_key": "mcp-batch-second",
                "effective_date": "2026-03-16",
                "description": "Second reviewed rent posting",
                "evidence": [oid],
                "legs": [
                    {"side": "debit", "account": "6000", "amount": "5.00 USD"},
                    {"side": "credit", "account": "1000", "amount": "5.00 USD"},
                ],
            },
        ],
    });
    let before = head();
    let mut agent = Mcp::start(&book);
    agent.discover();

    // A valid first member cannot hide a later member's failed accounting
    // law, and a refused rehearsal consumes neither member nor batch key.
    let mut invalid = batch.clone();
    invalid["intents"][1]["legs"][0]["amount"] = json!("6.00 USD");
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_post_post",
        json!({"intent": invalid, "dry_run": true}),
    );
    assert!(
        error,
        "an unbalanced second batch member must refuse: {text}"
    );
    let refused = structured_error(&text);
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|message| message.contains("batch member 1")),
        "{refused}"
    );
    // fa-7dw: a rehearsal records its access receipt before it observes, so
    // a refused one leaves exactly that receipt and nothing else.
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["chart list", "post"]
    );

    // The Agent-bound batch route rehearses the complete request even when
    // dry_run is omitted; it never suggests that the artifact grants authority.
    let (error, text, result) = call_tool(&mut agent, "fa_post_post", json!({"intent": batch}));
    assert!(!error, "Agent batch rehearsal: {text}");
    let agent_plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(agent_plan["intent_kind"], "PostBatch");
    assert_eq!(agent_plan["scope"], "same-snapshot-batch");
    assert_eq!(agent_plan["members"].as_array().unwrap().len(), 2);
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["batch_plan"]));
    assert_eq!(envelope["authority"]["profile"], "agent");
    assert_eq!(envelope["next_actions"], json!([]));
    assert_eq!(envelope["certificate"], JsonValue::Null);
    assert!(
        envelope["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("FA-REF-013"))),
        "{envelope}"
    );
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_post_commit_plan",
        json!({"plan": agent_plan["bytes"]}),
    );
    assert!(
        error,
        "an Agent batch plan cannot grant trunk authority: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-013");
    assert_eq!(agent.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["chart list", "post", "chart list"],
        "Agent rehearsal and refused commit publish no member, outcome or certificate"
    );

    let before = head();

    let launch = ["--profile", "preparer", "--principal", "batch-operator"];
    let mut preparer = Mcp::start_with(&book, &launch);
    preparer.discover();
    let (error, text, _) = call_tool(
        &mut preparer,
        "fa_post_commit_plan",
        json!({"plan": agent_plan["bytes"]}),
    );
    assert!(
        error,
        "a different launch cannot adopt the Agent artifact: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-034");

    let (error, text, result) = call_tool(
        &mut preparer,
        "fa_post_post",
        json!({"intent": batch, "dry_run": true}),
    );
    assert!(!error, "Preparer batch rehearsal: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(planned["intent_kind"], "PostBatch");
    assert_eq!(planned["scope"], "same-snapshot-batch");
    assert_eq!(planned["authority"], "mcp-launch-config");
    assert_eq!(planned["file"], JsonValue::Null);
    let members = planned["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    for (index, amount) in ["10.00 USD", "5.00 USD"].into_iter().enumerate() {
        let member = &members[index];
        assert_eq!(member["index"], json!(index));
        assert_eq!(member["class"], "Original");
        assert_eq!(member["period"], "FY2026-P03");
        let legs = member["legs"].as_array().unwrap();
        assert_eq!(legs.len(), 2);
        assert!(legs.iter().all(|leg| leg["amount"] == amount));
        assert_eq!(member["evidence"][0]["document_oid"], oid);
    }
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["batch_plan"]));
    assert_eq!(envelope["authority"]["profile"], "preparer");
    assert_eq!(envelope["authority"]["principal"], "batch-operator");
    assert_eq!(envelope["next_actions"].as_array().unwrap().len(), 1);
    assert_eq!(
        envelope["next_actions"][0]["command"],
        "fa_post_commit_plan"
    );
    assert_eq!(
        access_receipts_since(&b, before, "batch-operator"),
        ["chart list", "post"],
        "the refused adoption publishes nothing; the rehearsal only its receipt"
    );
    // The receipt precedes the plan's guarded basis, so the plan stands.
    assert_eq!(planned["snapshot_seq"], json!(head()));

    let (error, text, result) = call_tool(
        &mut preparer,
        "fa_post_commit_plan",
        json!({"plan": planned["bytes"]}),
    );
    assert!(!error, "commit the complete reviewed batch: {text}");
    let committed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(committed["already_recorded"], false);
    assert_eq!(
        committed["recorded_at"],
        planned["snapshot_seq"].as_u64().unwrap() + 1
    );
    for field in ["plan_digest", "certificate_digest"] {
        assert_eq!(committed[field], planned[field]);
    }
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["batch_plan_committed"]));
    let recorded = committed["members"].as_array().unwrap();
    assert_eq!(recorded.len(), members.len());
    for (member, preview) in recorded.iter().zip(members) {
        for field in ["index", "vid", "entry_digest", "class", "period"] {
            assert_eq!(member[field], preview[field]);
        }
        let (error, text, _) = call_tool(
            &mut preparer,
            "fa_read_show_entry",
            json!({"vid": member["vid"]}),
        );
        assert!(!error, "read the committed batch member: {text}");
        let actual: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
        assert_eq!(actual["recorded_at"], committed["recorded_at"]);
        assert_eq!(actual["proposal_digest"], preview["proposal_digest"]);
        assert_eq!(actual["entry_digest"], preview["entry_digest"]);
    }
    let committed_at = committed["recorded_at"].as_u64().unwrap();
    assert_eq!(
        access_receipts_since(&b, committed_at, "batch-operator"),
        ["entry show", "entry show"],
        "the successful batch is one publication; the member reads add only their receipts"
    );
    let after = head();
    assert_eq!(preparer.finish(), 0);

    // A fresh process with the same launch authority can retry the exact
    // artifact: it recovers the one original outcome and both original entries.
    let mut retry = Mcp::start_with(&book, &launch);
    retry.discover();
    let (error, text, result) = call_tool(
        &mut retry,
        "fa_post_commit_plan",
        json!({"plan": planned["bytes"]}),
    );
    assert!(!error, "cross-process batch retry: {text}");
    let retried: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(retried["already_recorded"], true);
    for field in [
        "outcome",
        "recorded_at",
        "plan_digest",
        "certificate_digest",
    ] {
        assert_eq!(retried[field], committed[field]);
    }
    let repeated = retried["members"].as_array().unwrap();
    assert_eq!(repeated.len(), recorded.len());
    for (member, original) in repeated.iter().zip(recorded) {
        for field in ["index", "vid", "entry_digest", "class", "period"] {
            assert_eq!(member[field], original[field]);
        }
    }
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["batch_plan_committed"]));
    assert_eq!(retry.finish(), 0);
    assert_eq!(head(), after);
}

#[test]
fn default_agent_authority_survives_stdio_and_cannot_be_changed_by_a_call() {
    let dir = tmp("agent-authority");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Agent boundary",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    ).unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let intent = json!({
        "class": "Original", "effective_date": "2026-03-15",
        "description": "Agent boundary rent", "idempotency_key": "agent-rent",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "10.00 USD"},
            {"side": "credit", "account": "1000", "amount": "10.00 USD"},
        ],
    });
    let authority = json!({
        "posture": "mcp-launch-config", "principal": "mcp-agent", "profile": "agent",
        "ops": ["read", "post", "verify"],
    });
    // A legacy initialize cannot silently select a different error contract.
    // The operator gets a protocol refusal before the book is observed.
    let before_legacy = cli_data(&["book", "info", "--book", &b, "--json"]);
    let mut legacy = Mcp::start(&book);
    let refused = legacy.request_raw(
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "fa-mcp-legacy-negative", "version": fa_mcp::VERSION}}),
    );
    assert!(refused.get("result").is_none(), "{refused}");
    assert_eq!(refused["error"]["code"], -32601, "{refused}");
    legacy.discover();
    assert_eq!(legacy.finish(), 0);
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_legacy
    );
    let mut mcp = Mcp::start(&book);
    let init = mcp.discover();
    assert!(init["instructions"].as_str().unwrap().contains("mcp-agent"));

    // The default Agent can read, but cannot acquire Produce from a tool
    // argument. A separately granted producer retains the report that this
    // default session can subsequently replay.
    let before_certify = cli_data(&["book", "info", "--book", &b, "--json"]);
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P03", "certify": true}),
    );
    assert!(error, "a default Agent has no Produce authority: {text}");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-011");
    assert!(text.contains("produce"), "{text}");
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_certify
    );
    let mut producer = Mcp::start_with(&book, &["--grant", "read", "--grant", "produce"]);
    producer.discover();
    let (error, text, result) = call_tool(
        &mut producer,
        "fa_read_trial_balance",
        json!({"period": "FY2026-P03", "certify": true}),
    );
    assert!(!error, "{text}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["authority"]["ops"], json!(["read", "produce"]));
    assert_eq!(producer.finish(), 0);
    let (error, replayed, result) = call_tool(
        &mut mcp,
        "fa_read_replay",
        json!({"certificate": certified[1]["oid"]}),
    );
    assert!(!error, "{replayed}");
    assert_eq!(replayed, certified[0].to_string());
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["authority"], authority);
    let before = cli_data(&["book", "info", "--book", &b, "--json"]);

    // Valid accounting/evidence reaches Profile::Agent in the kernel; this
    // must not be replaced by a blanket adapter write ban or an owner call.
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "dry_run": false}),
    );
    assert!(error, "an Agent must not post to trunk: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], "FA-REF-013", "{refused}");
    assert_eq!(refused["exit"], 7);
    assert_eq!(refused["authority"], authority);
    // Opting into a receipt cannot give an Agent a new way to write to trunk.
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "record_refusal": true}),
    );
    assert!(error, "{text}");
    let denied = structured_error(&text);
    assert_eq!(denied["refusal_id"], "FA-REF-013", "{denied}");
    assert_eq!(denied["exit"], 7);
    assert!(denied["detail"].get("outcome_vid").is_none());
    assert_eq!(cli_data(&["book", "info", "--book", &b, "--json"]), before);
    // Plan §15.3: the Agent may rehearse the same post. The kernel runs every
    // posting law, the plan binds the Agent's capability (so it commits for
    // no one), and the book is unchanged (checked against `before` below).
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "dry_run": true}),
    );
    assert!(!error, "an Agent rehearses a trunk post: {text}");
    eprintln!("agent rehearsal over MCP: {text}");
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["authority"], authority);
    assert!(text.contains("plan_digest"), "{text}");
    assert_eq!(cli_data(&["book", "info", "--book", &b, "--json"]), before);

    // Presence is refused even for null/false and before float detection.
    for argument in fa_mcp::registry::FORBIDDEN_ARGUMENTS {
        for value in [JsonValue::Null, json!(false), json!("operator")] {
            for wire in ["fa_post_post", "fa_post_commit_plan"] {
                let mut arguments = json!({"intent": {"amount": 1.25}});
                arguments[*argument] = value.clone();
                if wire == "fa_post_commit_plan" {
                    // Missing required inline plan forces framework schema
                    // refusal. Authority still precedes a forbidden path.
                    arguments["plan_file"] = JsonValue::Null;
                }
                let (error, text, _) = call_tool(&mut mcp, wire, arguments);
                assert!(error, "forbidden {argument}: {text}");
                let refused = structured_error(&text);
                assert_eq!(refused["type"], "forbidden_argument");
                assert_eq!(refused["data"]["argument"], *argument);
                assert_eq!(refused["authority"], authority);
                assert!(refused.get("detector").is_none());
                assert_eq!(refused["suggested_tool_calls"], json!([]));
            }
        }
    }
    // An ordinary undeclared key reaches the server too (no schema closes
    // itself, so fastmcp no longer answers it with a bare -32602) and is the
    // normalizer's usage error with a spelling hint, before any dispatch
    // (fa-23r).
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"perod": "FY2026-P03"}),
    );
    assert!(error, "a misspelled key is refused: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["type"], "usage", "{refused}");
    assert_eq!(refused["exit"], 2, "{refused}");
    assert_eq!(refused["detector"], "arguments", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|m| m.contains("unknown argument `perod`")),
        "{refused}"
    );
    assert!(
        refused["fix_hint"]
            .as_str()
            .is_some_and(|f| f.contains("`period`")),
        "{refused}"
    );
    assert_eq!(refused["authority"], authority);
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_read_show_entry",
        json!({"vid": "--as=operator"}),
    );
    assert!(error, "a positional cannot inject an authority flag");
    assert_eq!(structured_error(&text)["detector"], "arguments");

    // A real owner-produced plan cannot become implicit MCP confirmation.
    let plan = dir.join("close.plan");
    cli_data(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--plan-out",
        &plan.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    let plan_bytes: String = std::fs::read(&plan)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    for arguments in [
        json!({"transition": "close", "code": "FY2026-P03"}),
        json!({"transition": "close", "code": "FY2026-P03", "plan": plan_bytes}),
    ] {
        let (error, text, _) = call_tool(&mut mcp, "fa_time_period_transition", arguments);
        assert!(error, "dangerous commit: {text}");
        let refused = structured_error(&text);
        assert_eq!(refused["refusal_id"], "FA-REF-007", "{refused}");
        assert_eq!(refused["authority"], authority);
    }

    let resource = mcp.result("resources/read", json!({"uri": "resource://fa/book"}));
    let resource_authority: JsonValue =
        fastmcp_rust::serde_json::from_str(resource["contents"][1]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(resource_authority["authority"], authority);
    let alien = mcp.request(
        "resources/read",
        json!({"uri": "resource://fa/chart/%2Fanother%2Fbook"}),
    );
    assert_eq!(
        alien["error"]["data"]["type"], "forbidden_argument",
        "{alien}"
    );
    assert_eq!(alien["error"]["data"]["authority"], authority);
    assert_eq!(cli_data(&["book", "info", "--book", &b, "--json"]), before);
    assert_eq!(mcp.finish(), 0);

    // Trusted launch grants attenuate the whole set: read is not silently
    // supplemented with the Preparer template's default post permission.
    let mut read_only = Mcp::start_with(
        &book,
        &[
            "--principal",
            "reader",
            "--profile",
            "preparer",
            "--grant",
            "read",
        ],
    );
    read_only.discover();
    let (error, text, result) = call_tool(&mut read_only, "fa_book_info", json!({}));
    assert!(!error, "{text}");
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["authority"]["ops"], json!(["read"]));
    assert_eq!(envelope["authority"]["principal"], "reader");
    for dry_run in [false, true] {
        let (error, text, _) = call_tool(
            &mut read_only,
            "fa_post_post",
            json!({"intent": intent, "evidence": [oid], "dry_run": dry_run}),
        );
        assert!(error, "read-only Preparer cannot acquire Post: {text}");
        assert_eq!(structured_error(&text)["exit"], 7);
        assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-011");
    }
    assert_eq!(cli_data(&["book", "info", "--book", &b, "--json"]), before);
    assert_eq!(read_only.finish(), 0);
}

#[test]
fn read_only_period_planning_is_inline_and_paths_cannot_touch_host_files() {
    let dir = tmp("filesystem-containment");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--name",
        "Inline plans",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let victim = dir.join("preserve.txt");
    std::fs::write(&victim, "host file must remain unchanged").unwrap();
    let paths = vec![victim.display().to_string(), "../preserve.txt".to_string()];
    #[cfg(unix)]
    let paths = {
        let mut paths = paths;
        let link = dir.join("escape-link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        paths.push(link.display().to_string());
        paths
    };
    let before = cli(&["book", "info", "--book", &b, "--json"]);
    assert_eq!(before.0, 0);
    let before_data = cli_data(&["book", "info", "--book", &b, "--json"]);
    let before_seq = head(&b);
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.evidence",
            "--principal",
            "reader",
            "--grant",
            "read",
        ],
    );
    mcp.discover();
    for path in paths {
        for (wire, argument, mut input) in [
            (
                "fa_time_period_transition",
                "plan_out",
                json!({"transition": "close", "code": "FY2026-P03"}),
            ),
            ("fa_post_post", "intent_file", json!({})),
            ("fa_post_commit_plan", "plan_file", json!({})),
            ("fa_read_replay", "file", json!({})),
            ("fa_read_certificate_status", "file", json!({})),
            // Both schema-invalid and schema-valid inputs retain the same
            // host-path refusal; neither route may inspect a host file.
            ("fa_post_commit_plan", "plan_file", json!({"plan": "00"})),
            ("fa_read_replay", "file", json!({"certificate": "00"})),
            (
                "fa_read_certificate_status",
                "file",
                json!({"certificate": "00"}),
            ),
            ("fa_chart_import_chart", "file", json!({})),
            ("fa_evidence_import_document", "file", json!({})),
            ("fa_read_trial_balance", "certificate_out", json!({})),
        ] {
            for value in [json!(path), JsonValue::Null, json!(false)] {
                input[argument] = value;
                let (error, text, _) = call_tool(&mut mcp, wire, input.clone());
                assert!(error, "{wire} must refuse a host path: {text}");
                let refused = structured_error(&text);
                assert_eq!(refused["type"], "forbidden_path", "{refused}");
                assert_eq!(refused["data"]["argument"], argument);
                assert_eq!(refused["authority"]["ops"], json!(["read"]));
                assert!(refused.get("detector").is_none());
                assert_eq!(
                    std::fs::read_to_string(&victim).unwrap(),
                    "host file must remain unchanged"
                );
            }
        }
    }
    // Ordinary missing required inputs are still refused by the framework's
    // schema check; the enrichment names the missing inline property and
    // cannot admit the call or dispatch a tool.
    for (wire, property) in [
        ("fa_post_commit_plan", "plan"),
        ("fa_read_replay", "certificate"),
        ("fa_read_certificate_status", "certificate"),
    ] {
        let (error, text, _) = call_tool(&mut mcp, wire, json!({}));
        assert!(error, "{wire} must still require its inline content");
        let refused = structured_error(&text);
        assert_eq!(refused["exit"], json!(2), "{refused}");
        assert_eq!(refused["detector"], json!("arguments"), "{refused}");
        assert_eq!(
            refused["message"],
            json!(format!("{wire}: inline `{property}` is required")),
            "{refused}"
        );
        assert_eq!(refused["authority"]["ops"], json!(["read"]), "{refused}");
    }
    assert_eq!(
        cli(&["book", "info", "--book", &b, "--json"]),
        before,
        "refused missing inputs write nothing"
    );
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_time_period_transition",
        json!({"transition": "close", "code": "FY2026-P03", "reason": "Scheduled", "dry_run": true}),
    );
    assert!(!error, "read-authorized inline preparation: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(planned["scope"], "period-transition-proposal");
    assert_eq!(planned["from"], "Open");
    assert_eq!(planned["to"], "Closed");
    assert!(
        planned["bytes"]
            .as_str()
            .unwrap()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["events"], json!(["period_plan"]));
    assert_eq!(envelope["certificate"], JsonValue::Null);
    assert_eq!(envelope["authority"]["principal"], "reader");
    // A reader can still inspect a Future period's state-machine proposal.
    // Its empty effects are not a rehearsed promise that opening posts no
    // reversals, and those bytes cannot grant execution authority.
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_time_period_transition",
        json!({"transition": "open", "code": "FY2026-P04", "dry_run": true}),
    );
    assert!(!error, "read-only opening proposal: {text}");
    let open_plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(open_plan["scope"], "period-transition-proposal");
    assert_eq!(open_plan["from"], "Future");
    assert_eq!(open_plan["to"], "Open");
    assert_eq!(open_plan["scheduled_reversals"], json!([]));
    assert_eq!(open_plan["blocked_reversals"], json!([]));
    assert_eq!(open_plan["reversal_tick"], JsonValue::Null);
    let opening_envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(opening_envelope["authority"]["ops"], json!(["read"]));
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_time_period_transition",
        json!({"transition": "open", "code": "FY2026-P04", "plan": open_plan["bytes"]}),
    );
    assert!(
        error,
        "an opening proposal cannot confer execution authority: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-011");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_time_approve",
        json!({"proposal": planned["proposal_digest"]}),
    );
    assert!(
        error,
        "the inline proposal remains subject to segregation of duties"
    );
    assert_eq!(structured_error(&text)["detector"], "self_approval");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_time_period_transition",
        json!({"transition": "close", "code": "FY2026-P03", "plan": planned["bytes"]}),
    );
    assert!(error, "inline bytes never authorize a dangerous MCP commit");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-007");
    // fa-7dw: each read-authorized plan delivery records its access receipt;
    // the refused commits and the self-approval publish nothing.
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before_data
    );
    assert_eq!(
        access_receipts_since(&b, before_seq, "reader"),
        ["period close", "period open"],
        "the recorded frontier moves only by the plan deliveries' receipts"
    );
    assert_eq!(
        std::fs::read_to_string(&victim).unwrap(),
        "host file must remain unchanged"
    );
    assert_eq!(mcp.finish(), 0);
}

#[test]
fn launch_rejects_unbounded_grants_before_serving_stdio() {
    let dir = tmp("launch-refusal");
    for profile in ["agent", "preparer"] {
        for grant in [
            "approve",
            "close",
            "post_closed",
            "migrate",
            "witness",
            "issue_capability",
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
                .args([
                    "--book",
                    &dir.display().to_string(),
                    "--profile",
                    profile,
                    "--grant",
                    grant,
                ])
                .env_remove("FA_BOOK")
                .stdin(Stdio::null())
                .output()
                .expect("launch fa-mcp");
            assert_eq!(
                output.status.code(),
                Some(7),
                "{profile} {grant}: {output:?}"
            );
            assert!(
                output.stdout.is_empty(),
                "a refused launch must not start the protocol"
            );
            assert!(String::from_utf8_lossy(&output.stderr).contains("cannot hold"));
        }
    }
    let missing = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .expect("launch without book");
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
}

/// Never silent on a panic (fa-y9z): stdout is the JSON-RPC transport, so a
/// panicking `fa-mcp` writes nothing there, reports FA-REF-153 on stderr and
/// exits 5, never Rust's 101. The panic is the debug build's `FA_TEST_PANIC`
/// trigger; a release build compiles it out.
#[test]
fn a_panicking_server_reports_fa_ref_153_on_stderr_with_exit_5() {
    let panicked = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
        .args(["--book", "/nonexistent/fa-mcp-panic-book"])
        .env_remove("FA_BOOK")
        .env("FA_TEST_PANIC", "1")
        .stdin(Stdio::null())
        .output()
        .expect("launch with the panic trigger");
    let stderr = String::from_utf8_lossy(&panicked.stderr);
    assert_eq!(panicked.status.code(), Some(5), "{stderr}");
    assert!(panicked.stdout.is_empty(), "the transport stays clean");
    assert!(stderr.contains("fa-mcp: internal error"), "{stderr}");
    assert!(stderr.contains("FA-REF-153"), "{stderr}");
    assert!(stderr.contains("FA_TEST_PANIC"), "{stderr}");
}

/// fa-v62: an operator issues a holder-bound Agent token with the CLI and
/// launches fa-mcp with it. The session's authority is the token's (posture
/// issued-token, its principal, its journaled ops); a rehearsal runs
/// under it. A tampered token file is refused at launch, before serving.
/// Once the operator revokes the grant, the kernel refuses the same
/// rehearsal (FA-REF-023): the session cannot outlive its grant.
#[test]
fn an_issued_token_binds_the_session_and_its_revocation_is_enforced() {
    let dir = tmp("issued-token");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book", "create", "--book", &b, "--name", "Token Co", "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let token = dir.join("agent-7.token");
    let t = token.display().to_string();
    let issued = cli_data(&[
        "capability",
        "issue",
        "--book",
        &b,
        "--holder",
        "agent-7",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--op",
        "verify",
        "--out",
        &t,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "verify",
        "--json",
    ]);
    log(format!("issued: {issued}"));
    let issued = fa_cli::json::parse(&issued).expect("issued data");
    let commitment = issued
        .get("commitment")
        .and_then(Json::as_str)
        .expect("commitment")
        .to_string();
    let listed = cli_data(&["capability", "list", "--book", &b, "--json"]);
    assert!(listed.contains(&commitment), "{listed}");

    // A tampered token never serves.
    let mut tampered = std::fs::read(&token).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let bad = dir.join("tampered.token");
    std::fs::write(&bad, &tampered).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
        .args(["--book", &b, "--token", &bad.display().to_string()])
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .expect("run fa-mcp");
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--token"));

    let intent = json!({
        "class": "Original", "effective_date": "2026-03-15",
        "description": "issued-token rent", "idempotency_key": "token-rent",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "10.00 USD"},
            {"side": "credit", "account": "1000", "amount": "10.00 USD"},
        ],
    });
    let authority = json!({
        "posture": "issued-token", "principal": "agent-7", "profile": "agent",
        "ops": ["read", "post", "verify"],
    });
    let mut mcp = Mcp::start_with(&book, &["--token", &t]);
    mcp.discover();
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "dry_run": true}),
    );
    assert!(!error, "the issued Agent token rehearses: {text}");
    let envelope: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["authority"], authority);

    // The operator revokes the grant; the bound session is refused at once.
    cli_data(&[
        "capability",
        "revoke",
        "--book",
        &b,
        "--commitment",
        &commitment,
        "--grant",
        "issue_capability",
        "--yes",
        "--json",
    ]);
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "dry_run": true}),
    );
    assert!(error, "a revoked grant reaches nothing: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], "FA-REF-023", "{refused}");
    assert_eq!(mcp.finish(), 0);
}

/// fa-s7x: the default Agent session works on a draft. It opens one and
/// plans a post into it (rehearsed under every posting law, journaled, not
/// on trunk); it cannot promote it over MCP. A Human controller promotes it
/// on the host, and the Agent's planned entry is then on trunk with the
/// Agent as its principal.
#[test]
fn an_agent_plans_into_a_draft_and_a_host_controller_promotes_it() {
    let help = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
        .arg("--help")
        .output()
        .expect("run fa-mcp --help");
    assert!(help.status.success(), "{help:?}");
    let usage = String::from_utf8(help.stdout).unwrap();
    for command in [
        "--cluster fa.draft",
        "fa_draft_manage",
        "fa_post_post",
        "fa draft promote",
    ] {
        assert!(usage.contains(command), "missing {command} in {usage}");
    }

    let dir = tmp("agent-draft");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book", "create", "--book", &b, "--name", "Draft Co", "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let intent = json!({
        "class": "Original", "effective_date": "2026-03-15",
        "description": "Agent draft rent", "idempotency_key": "agent-draft-rent",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "42.00 USD"},
            {"side": "credit", "account": "1000", "amount": "42.00 USD"},
        ],
    });
    // fa.draft is an on-demand cluster (plan §15.4).
    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.draft"]);
    mcp.discover();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "new", "name": "agent-close"}),
    );
    assert!(!error, "the Agent opens its draft: {text}");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "draft": "agent-close"}),
    );
    assert!(!error, "the Agent plans into its draft: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let entry = planned["entry"]
        .as_str()
        .expect("the entry promotion creates")
        .to_string();
    let before = head(&b);
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "plan", "name": "agent-close"}),
    );
    assert!(!error, "{text}");
    let metadata: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["events"], json!(["draft_preview"]));
    let preview: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(preview["member_count"], json!(1));
    assert_eq!(preview["snapshot_seq"], json!(before + 1));
    assert_eq!(preview["plan_digest"].as_str().unwrap().len(), 64);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["draft plan"]
    );
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "show", "name": "agent-close"}),
    );
    assert!(!error, "{text}");
    assert!(text.contains(&entry), "{text}");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "promote", "name": "agent-close"}),
    );
    assert!(error, "promotion is host-only: {text}");
    let (code, shown) = cli(&["entry", "show", &entry, "--book", &b, "--json"]);
    assert_eq!(code, 0, "{shown}");
    assert!(
        shown.contains("\"found\":false"),
        "a planned intent is not on trunk: {shown}"
    );

    let promoted = cli_data(&[
        "draft",
        "promote",
        "agent-close",
        "--as",
        "controller",
        "--yes",
        "--book",
        &b,
        "--json",
    ]);
    log(format!("promoted: {promoted}"));
    assert!(promoted.contains(&entry), "{promoted}");
    let (error, text, _) = call_tool(&mut mcp, "fa_read_show_entry", json!({"vid": entry}));
    assert!(!error, "{text}");
    assert!(
        text.contains("\"found\":true"),
        "the promoted entry is on trunk: {text}"
    );
    assert_eq!(mcp.finish(), 0);
}

fn bank_instrument_book(label: &str) -> (PathBuf, PathBuf, String) {
    let dir = tmp(label);
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "MCP intake",
        "--json",
    ]);
    for (verb, action, body) in [
        (
            "chart",
            "import",
            r#"{"accounts":[{"code":"1000","name":"Bank","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
        ),
        (
            "party",
            "add",
            r#"{"code":"BANK","kind":"Bank","name":"Bank"}"#,
        ),
        (
            "instrument",
            "add",
            r#"{"code":"OPERATING","name":"Operating bank","kind":"BankAccount","unit":"USD","held_at":"BANK","mirrors":"1000"}"#,
        ),
    ] {
        let path = dir.join(format!("{verb}.json"));
        std::fs::write(&path, body).unwrap();
        cli_data(&[verb, action, path.to_str().unwrap(), "--book", &b, "--json"]);
    }
    (dir, book, b)
}

const OPERATING_CSV: &str = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,EXT-1,USD,2026-03-31,0.00,50.00,2026-03-15,2026-03-15,CRDT,50.00,Payer,SALE-1\n";

fn bank_preview_book(label: &str) -> (PathBuf, PathBuf, String, String) {
    let (dir, book, b) = bank_instrument_book(label);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let evidence = source_document(&dir, &b);
    cli_data(&[
        "draft", "new", "march", "--as", "preparer", "--book", &b, "--json",
    ]);
    (dir, book, b, evidence)
}

#[test]
fn bank_preview_follows_the_advertised_posted_leg_at_the_reviewed_prefix() {
    let (dir, book, b, evidence) = bank_preview_book("bank-follow");
    let intent = dir.join("posted.json");
    std::fs::write(
        &intent,
        r#"{"effective_date":"2026-03-15","idempotency_key":"sale","legs":[{"side":"credit","account":"4000","amount":"50.00 USD"},{"side":"debit","account":"1000","amount":"50.00 USD","memo":"SALE-1"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "post",
        "--intent",
        intent.to_str().unwrap(),
        "--evidence",
        &evidence,
        "--book",
        &b,
        "--json",
    ]);
    let before = head(&b);
    let mut agent = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.bank",
            "--grant",
            "read",
            "--grant",
            "reconcile",
        ],
    );
    agent.discover();
    let envelope = |result: &JsonValue| {
        fastmcp_rust::serde_json::from_str::<JsonValue>(
            result["content"][1]["text"].as_str().unwrap(),
        )
        .unwrap()
    };
    let (error, out, result) = call_tool(
        &mut agent,
        "fa_bank_match",
        json!({"text":OPERATING_CSV,"instrument":"OPERATING","bank_format":"csv","draft":"march"}),
    );
    assert!(!error, "{out}");
    let review: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    let proposal = &review["proposals"][0];
    assert_eq!(proposal["leg_ordinal"], 1);
    let meta = envelope(&result);
    let actions = meta["next_actions"].as_array().unwrap();
    assert_eq!(actions.len(), 1);
    let call = &actions[0]["call"];
    assert_eq!(call["tool"], "fa_orient_explain");
    assert_eq!(
        call["arguments"],
        json!({"subject":"entry","target":format!("E:{}",proposal["entry_ref"]["vid"].as_str().unwrap()),
               "as_known_at":review["known_at"].to_string()})
    );
    let (error, out, result) = call_tool(
        &mut agent,
        call["tool"].as_str().unwrap(),
        call["arguments"].clone(),
    );
    assert!(!error, "{out}");
    let entry: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    let read = envelope(&result);
    assert_eq!(read["book"], meta["book"]);
    assert_eq!(read["coordinate"]["known_at"], review["known_at"]);
    assert_eq!(entry["entry_digest"], proposal["entry_ref"]["entry_digest"]);
    assert_eq!(entry["legs"][1]["account_vid"], review["account_ref"]);
    assert_eq!(entry["legs"][1]["amount"], proposal["amount"]);
    assert_eq!(entry["legs"][0]["account"], "4000");
    assert_eq!(entry["evidence"][0]["document_oid"], evidence);
    assert_eq!(agent.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["bank match", "explain entry"]
    );
}

#[test]
fn bank_preview_over_stdio_matches_a_draft_and_writes_only_an_access_receipt() {
    let (dir, book, b, evidence) = bank_preview_book("bank-preview");
    let intent = dir.join("cash.json");
    std::fs::write(&intent,r#"{"class":"Original","effective_date":"2026-03-15","idempotency_key":"draft-sale","legs":[{"side":"debit","account":"1000","amount":"50.00 USD","memo":"SALE-1"},{"side":"credit","account":"4000","amount":"50.00 USD"}]}"#).unwrap();
    let plan = cli_data(&[
        "post",
        "--draft",
        "march",
        "--intent",
        intent.to_str().unwrap(),
        "--as",
        "preparer",
        "--evidence",
        &evidence,
        "--book",
        &b,
        "--json",
    ]);
    let plan: JsonValue = fastmcp_rust::serde_json::from_str(&plan).unwrap();
    let before = head(&b);
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.bank",
            "--grant",
            "read",
            "--grant",
            "reconcile",
        ],
    );
    mcp.discover();
    let (error, out, result) = call_tool(
        &mut mcp,
        "fa_bank_match",
        json!({"text":OPERATING_CSV,"instrument":"OPERATING","bank_format":"csv","draft":"march"}),
    );
    assert!(!error, "{out}");
    let meta: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(meta["next_actions"], json!([]), "draft VID on trunk");
    let review: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    assert_eq!(review["continuity"], json!("unretained_preview"));
    assert_eq!(review["trunk_closing_difference"], json!("50.00 USD"));
    assert_eq!(review["closing_difference"], json!("0.00 USD"));
    assert_eq!(review["proposed_count"], json!(1));
    assert_eq!(review["unchanged_exact_lines"], json!([]));
    assert_eq!(review["added_exact_lines"], json!([1]));
    assert_eq!(review["lost_exact_lines"], json!([]));
    let proposal = &review["proposals"][0];
    assert_eq!(proposal["entry_ref"]["vid"], plan["entry"]);
    assert_eq!(proposal.get("confirmation_command"), Some(&JsonValue::Null));
    for field in ["counterparty", "reference"] {
        assert_eq!(
            proposal[field]["source"],
            json!(format!(
                "preview:{}",
                proposal["line_document_oid"].as_str().unwrap()
            ))
        );
    }
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["bank match"]
    );
    let lookup = cli_data(&[
        "entry",
        "show",
        plan["entry"].as_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    let entry: JsonValue = fastmcp_rust::serde_json::from_str(&lookup).unwrap();
    assert_eq!(entry["found"], json!(false));

    // A second, declared interpretation exercises the hosted inline layout
    // path. Both previews see the same cash leg without retaining evidence.
    let layout = r#"{"version":1,"name":"download-v1","headers":["Date","Description","Amount"],"delimiter":";","decimal_separator":",","date_format":"DD/MM/YYYY","booking_date":"Date","reference":"Description","amount":{"column":"Amount","positive":"credit"},"statement":{"instrument_id":"EXT-1","sequence_number":1,"currency":"USD","statement_date":"2026-03-31","opening_balance":"0,00","closing_balance":"50,00"}}"#;
    let csv = "Date;Description;Amount\r\n15/03/2026;SALE-1;50,00\r\n";
    let before = head(&b);
    let mut agent = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.bank",
            "--grant",
            "read",
            "--grant",
            "reconcile",
        ],
    );
    agent.discover();
    let (error, out, _) = call_tool(
        &mut agent,
        "fa_bank_match",
        json!({"text":csv,"bank_format":"csv","layout":layout,"instrument":"OPERATING","draft":"march"}),
    );
    assert!(!error, "{out}");
    let custom: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    assert_eq!(custom["proposals"][0]["entry_ref"], proposal["entry_ref"]);
    assert_ne!(custom["manifest_oid"], review["manifest_oid"]);
    assert_eq!(agent.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["bank match"]
    );

    // Reopening and logging another read advances the book. The historical
    // review must still reproduce the complete original draft response.
    let before = head(&b);
    let mut reviewer = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.bank",
            "--grant",
            "read",
            "--grant",
            "reconcile",
        ],
    );
    reviewer.discover();
    let mut replay = json!({
        "text": OPERATING_CSV, "bank_format": "csv", "instrument": "OPERATING",
        "draft": "march", "as_known_at": review["known_at"].to_string(),
        "expect_manifest": review["manifest_oid"]
    });
    // The read's own access receipt must not make a future prefix admissible.
    let mut future = replay.clone();
    future["as_known_at"] = json!((before + 1).to_string());
    let (error, out, _) = call_tool(&mut reviewer, "fa_bank_match", future);
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], "FA-REF-168");
    assert!(!out.contains("SALE-1"));
    let (error, out, _) = call_tool(&mut reviewer, "fa_bank_match", replay.clone());
    assert!(!error, "{out}");
    let repeated: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    assert_eq!(repeated, review);
    replay["expect_manifest"] = custom["manifest_oid"].clone();
    let (error, out, _) = call_tool(&mut reviewer, "fa_bank_match", replay);
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], "FA-REF-032");
    assert!(!out.contains("SALE-1"));
    assert_eq!(reviewer.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before, "mcp-agent"),
        ["bank match", "bank match"]
    );

    // Keep the amount and reference identical. Only the exact reviewed
    // bytes may cross the publication boundary under the preparer grant.
    let mut preparer = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.bank",
            "--profile",
            "preparer",
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "reconcile",
        ],
    );
    preparer.discover();
    let args = json!({"text":csv, "bank_format":"csv", "instrument":"OPERATING", "layout":layout, "expect_manifest":custom["manifest_oid"]});
    let mut altered = args.clone();
    altered["text"] = json!(csv.replace("\r\n", "\n"));
    let (error, out, _) = call_tool(&mut preparer, "fa_bank_import", altered);
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], json!("FA-REF-032"));
    let (error, out, _) = call_tool(&mut preparer, "fa_bank_import", args.clone());
    assert!(!error, "{out}");
    let first: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    assert_eq!(first["already_recorded"], json!(false));
    assert_eq!(first["manifest_oid"], custom["manifest_oid"]);
    let (error, out, _) = call_tool(&mut preparer, "fa_bank_import", args);
    assert!(!error, "{out}");
    let retry: JsonValue = fastmcp_rust::serde_json::from_str(&out).unwrap();
    assert_eq!(retry["already_recorded"], json!(true));
    assert_eq!(retry["receipt_hash"], first["receipt_hash"]);
    // The launch grants allow intake but not full disclosure of an earlier
    // source. Naming its real manifest cannot make that evidence readable.
    let next = json!({
        "text": OPERATING_CSV, "bank_format": "csv", "instrument": "OPERATING",
        "previous_import": first["manifest_oid"], "draft": "march"
    });
    let (error, out, _) = call_tool(&mut preparer, "fa_bank_match", next.clone());
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], json!("FA-REF-142"));
    assert!(!out.contains("SALE-1"));
    let mut intake = next;
    intake.as_object_mut().unwrap().remove("draft");
    let (error, out, _) = call_tool(&mut preparer, "fa_bank_import", intake);
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], json!("FA-REF-142"));
    assert!(!out.contains("SALE-1"));
    assert_eq!(preparer.finish(), 0);
}

#[test]
fn agent_can_retain_a_draft_statement_but_cannot_disclose_it_over_stdio() {
    let (_dir, book, b) = bank_instrument_book("bank-draft-source");
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let mut agent = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.draft",
            "--cluster",
            "fa.bank",
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "reconcile",
        ],
    );
    agent.discover();
    let (error, out, _) = call_tool(
        &mut agent,
        "fa_draft_manage",
        json!({"action":"new","name":"march"}),
    );
    assert!(!error, "{out}");
    let xml = r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
<BkToCstmrStmt><Stmt><Id>March</Id><ElctrncSeqNb>1</ElctrncSeqNb>
<Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
<Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">0.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-01</Dt></Dt></Bal>
<Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp><Amt Ccy="USD">1.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt><Dt>2026-03-31</Dt></Dt></Bal>
<Ntry><Amt Ccy="USD">1.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-05</Dt></BookgDt><ValDt><Dt>2026-03-05</Dt></ValDt><AcctSvcrRef>PRIVATE-1</AcctSvcrRef></Ntry>
</Stmt></BkToCstmrStmt></Document>"#;
    let args = json!({"draft":"march","instrument":"OPERATING","bank_format":"camt053","text":xml});
    let mut intake = || {
        let (error, out, _) = call_tool(&mut agent, "fa_bank_import", args.clone());
        assert!(!error, "{out}");
        assert!(!out.contains("PRIVATE-1"));
        fastmcp_rust::serde_json::from_str::<JsonValue>(&out).unwrap()
    };
    let first = intake();
    let retry = intake();
    assert_eq!(first["already_recorded"], json!(false));
    assert_eq!(first["line_count"], json!(1));
    assert_eq!(retry["already_recorded"], json!(true));
    assert_eq!(retry["control_entry"], first["control_entry"]);
    assert_eq!(retry["recorded_at"], first["recorded_at"]);
    let selected = format!("draft:{}", first["manifest_oid"].as_str().unwrap());
    let (error, denied, _) = call_tool(
        &mut agent,
        "fa_bank_match",
        json!({"draft":"march","instrument":"OPERATING","import":selected}),
    );
    assert!(error, "{denied}");
    assert_eq!(structured_error(&denied)["refusal_id"], json!("FA-REF-011"));
    assert!(!denied.contains("PRIVATE-1"));
    for draft in ["march", "absent"] {
        let (error, denied, _) = call_tool(&mut agent, "fa_bank_match", json!({"draft":draft}));
        assert!(error, "{denied}");
        assert_eq!(structured_error(&denied)["refusal_id"], json!("FA-REF-011"));
        assert!(!denied.contains("PRIVATE-1"));
        assert!(!denied.contains(first["manifest_oid"].as_str().unwrap()));
    }
    assert_eq!(agent.finish(), 0);
    let authorized = cli_data(&[
        "bank",
        "match",
        "--draft",
        "march",
        "--instrument",
        "OPERATING",
        "--import",
        &selected,
        "--grant",
        "privileged",
        "--book",
        &b,
        "--json",
    ]);
    assert!(authorized.contains("PRIVATE-1"), "{authorized}");
}

#[test]
fn bank_import_over_stdio_uses_the_registered_ledger_destination() {
    let (_dir, book, b) = bank_instrument_book("bank-instrument");
    let source = OPERATING_CSV;
    let launch = [
        "--cluster",
        "fa.bank",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "reconcile",
    ];
    let before = head(&b);
    let mut agent = Mcp::start_with(&book, &launch);
    agent.discover();
    let (error, out, _) = call_tool(
        &mut agent,
        "fa_bank_import",
        json!({"bank_format":"csv", "instrument":"ABSENT", "text":source}),
    );
    assert!(error, "{out}");
    assert_eq!(structured_error(&out)["refusal_id"], json!("FA-REF-013"));
    assert_eq!(agent.finish(), 0);
    assert_eq!(head(&b), before);

    let mut preparer = Mcp::start_with(
        &book,
        &[&launch[..], &["--profile", "preparer"][..]].concat(),
    );
    preparer.discover();
    let mut import = |args| {
        let (error, out, _) = call_tool(&mut preparer, "fa_bank_import", args);
        assert!(!error, "{out}");
        fastmcp_rust::serde_json::from_str::<JsonValue>(&out).unwrap()
    };
    let first = import(json!({"bank_format":"csv", "instrument":"OPERATING", "text":source}));
    assert_eq!(first["account"], json!("1000"));
    assert_eq!(first["unit"], json!("USD"));
    assert_eq!(first["already_recorded"], json!(false));
    let retry = import(json!({"bank_format":"csv", "account":"1000", "text":source}));
    assert_eq!(retry["already_recorded"], json!(true));
    assert_eq!(first["manifest_oid"], retry["manifest_oid"]);
    assert_eq!(preparer.finish(), 0);
}

#[test]
fn bank_history_over_stdio_preserves_releases_and_source_authority() {
    let dir = tmp("bank-history");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Bank history MCP",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(&chart, r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#).unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let evidence = source_document(&dir, &b);
    let reference = "MCP-PRIVATE-BANK-REFERENCE";
    let counterparty = "MCP-PRIVATE-BANK-COUNTERPARTY";
    let intent = dir.join("cash.json");
    std::fs::write(
        &intent,
        format!(r#"{{"effective_date":"2026-03-15","idempotency_key":"mcp-bank-cash","legs":[{{"side":"debit","account":"1000","amount":"50.00 USD","memo":"{reference}"}},{{"side":"credit","account":"4000","amount":"50.00 USD"}}]}}"#),
    ).unwrap();
    cli_data(&[
        "post",
        "--intent",
        intent.to_str().unwrap(),
        "--evidence",
        &evidence,
        "--book",
        &b,
        "--json",
    ]);
    let statement = dir.join("statement.csv");
    std::fs::write(
        &statement,
        format!("sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,MCP-BANK-123,USD,2026-03-31,0.00,50.00,2026-03-15,2026-03-15,CRDT,50.00,{counterparty},{reference}\n"),
    ).unwrap();
    let imported = cli_data(&[
        "bank",
        "import",
        statement.to_str().unwrap(),
        "--bank-format",
        "csv",
        "--account",
        "1000",
        "--book",
        &b,
        "--json",
    ]);
    let imported: JsonValue = fastmcp_rust::serde_json::from_str(&imported).unwrap();
    let manifest = imported["manifest_oid"].as_str().unwrap();
    let history_args = [
        "bank",
        "history",
        "--account",
        "1000",
        "--import",
        manifest,
        "--book",
        &b,
        "--json",
    ];
    let before = cli_data(&history_args);
    let before_data: JsonValue = fastmcp_rust::serde_json::from_str(&before).unwrap();
    assert_eq!(before_data["confirmation_count"], json!(0));
    assert_eq!(before_data["unmatch_count"], json!(0));
    assert_eq!(before_data["active_count"], json!(0));
    let before_pin = before_data["known_at"].as_u64().unwrap().to_string();

    // Preserve the existing confirmation selection API. Only the host can
    // disclose governed source bytes and confirm as an admitted Human.
    let proposed = cli_data(&[
        "bank",
        "match",
        "--import",
        manifest,
        "--date-window",
        "3",
        "--grant",
        "privileged",
        "--book",
        &b,
        "--json",
    ]);
    let proposed: JsonValue = fastmcp_rust::serde_json::from_str(&proposed).unwrap();
    assert_eq!(proposed["proposed_count"], json!(1));
    let proposal = &proposed["proposals"][0];
    let line = proposal["line_ordinal"].as_u64().unwrap().to_string();
    let digest = proposal["proposal_digest"].as_str().unwrap();
    let proposer = proposal["proposer"].as_str().unwrap();
    let source_pin = proposed["known_at"].as_u64().unwrap().to_string();
    let confirm_args = [
        "bank",
        "confirm",
        "--import",
        manifest,
        "--line-ordinal",
        &line,
        "--proposal-digest",
        digest,
        "--source-known-at",
        &source_pin,
        "--proposer",
        proposer,
        "--date-window",
        "3",
        "--grant",
        "privileged",
        "--as",
        "bank-reviewer",
        "--book",
        &b,
        "--json",
    ];
    let confirmed = cli_data(&confirm_args);
    let confirmed: JsonValue = fastmcp_rust::serde_json::from_str(&confirmed).unwrap();
    assert_eq!(confirmed["already_recorded"], json!(false));
    assert_eq!(confirmed["line_generation"], json!(0));
    assert_eq!(confirmed["leg_generation"], json!(0));
    let target = json!({"vid": confirmed["match_vid"], "digest": confirmed["match_digest"]});
    // The Human host closes the reviewed statement. The agent receives only
    // the independent metadata reader, never implicit source privilege or a
    // statement-close write tool.
    let reviewed = confirmed["recorded_at"].as_u64().unwrap().to_string();
    let closed = cli_data(&[
        "bank",
        "reconcile",
        "--import",
        manifest,
        "--source-known-at",
        &reviewed,
        "--grant",
        "privileged",
        "--as",
        "bank-reviewer",
        "--yes",
        "--book",
        &b,
        "--json",
    ]);
    let closed: JsonValue = fastmcp_rust::serde_json::from_str(&closed).unwrap();
    assert_eq!(closed["reconciliation"]["cash_balance"], json!("50.00 USD"));
    assert_eq!(closed["reconciliation"]["already_recorded"], json!(false));
    let reconciliation_args = [
        "bank",
        "reconciliation",
        "--import",
        manifest,
        "--book",
        &b,
        "--json",
    ];
    let active_reconciliation = cli_data(&reconciliation_args);
    let active_reconciliation_data: JsonValue =
        fastmcp_rust::serde_json::from_str(&active_reconciliation).unwrap();
    assert_eq!(active_reconciliation_data["reconciliation_count"], json!(1));
    assert_eq!(active_reconciliation_data["drifted_count"], json!(0));
    assert_eq!(
        active_reconciliation_data["reconciled_through"],
        json!("2026-03-31")
    );
    let mut before_reconciliation_args = reconciliation_args.to_vec();
    before_reconciliation_args.extend(["--as-known-at", before_pin.as_str()]);
    let before_reconciliation = cli_data(&before_reconciliation_args);
    let before_reconciliation_data: JsonValue =
        fastmcp_rust::serde_json::from_str(&before_reconciliation).unwrap();
    assert_eq!(before_reconciliation_data["reconciliation_count"], json!(0));
    let active = cli_data(&history_args);
    let active_data: JsonValue = fastmcp_rust::serde_json::from_str(&active).unwrap();
    assert_eq!(active_data["scope"], json!("match_history"));
    assert_eq!(active_data["manifest_oid"], json!(manifest));
    assert_eq!(active_data["confirmation_count"], json!(1));
    assert_eq!(active_data["unmatch_count"], json!(0));
    assert_eq!(active_data["active_count"], json!(1));
    assert_eq!(
        active_data["active"][0]["match_vid"],
        confirmed["match_vid"]
    );
    assert_eq!(
        active_data["active"][0]["match_digest"],
        confirmed["match_digest"]
    );
    assert_eq!(
        active_data["active"][0]["statement_oid"],
        imported["statement_oid"]
    );
    let active_pin = active_data["known_at"].as_u64().unwrap().to_string();
    assert_ne!(active_pin, before_pin);

    // fa-7dw: each bound read records its access receipt before it observes,
    // so the owner's CLI answers the same question after the MCP read, at the
    // frontier that read left.
    let inspect = |mcp: &mut Mcp, arguments: JsonValue, cli_args: &[&str]| {
        let (error, output, metadata) = call_tool(mcp, "fa_bank_history", arguments);
        assert!(!error, "{output}");
        assert_eq!(output, cli_data(cli_args));
        assert!(
            !output.contains(reference),
            "source reference disclosed: {output}"
        );
        assert!(
            !output.contains(counterparty),
            "source counterparty disclosed: {output}"
        );
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
                .unwrap();
        let data: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
        assert_eq!(envelope["events"], json!(["bank_match_history"]));
        assert_eq!(envelope["authority"]["profile"], json!("agent"));
        assert_eq!(envelope["coordinate"]["known_at"], data["known_at"]);
    };
    let inspect_reconciliation = |mcp: &mut Mcp, arguments: JsonValue, cli_args: &[&str]| {
        let (error, output, metadata) = call_tool(mcp, "fa_bank_reconciliation", arguments);
        assert!(!error, "{output}");
        assert_eq!(output, cli_data(cli_args), "CLI/MCP metadata parity");
        assert!(
            !output.contains(reference),
            "source reference disclosed: {output}"
        );
        assert!(
            !output.contains(counterparty),
            "source counterparty disclosed: {output}"
        );
        let envelope: JsonValue =
            fastmcp_rust::serde_json::from_str(metadata["content"][1]["text"].as_str().unwrap())
                .unwrap();
        let data: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
        assert_eq!(envelope["events"], json!(["bank_reconciliation_status"]));
        assert_eq!(envelope["authority"]["profile"], json!("agent"));
        assert_eq!(envelope["coordinate"]["known_at"], data["known_at"]);
    };
    let launch = [
        "--cluster",
        "fa.bank",
        "--grant",
        "read",
        "--grant",
        "reconcile",
    ];
    let mut before_history_args = history_args.to_vec();
    before_history_args.extend(["--as-known-at", before_pin.as_str()]);
    assert_eq!(cli_data(&before_history_args), before);
    assert_eq!(cli_data(&before_reconciliation_args), before_reconciliation);
    let session_start = head(&b);
    let mut mcp = Mcp::start_with(&book, &launch);
    mcp.discover();
    inspect(
        &mut mcp,
        json!({"account": "1000", "import": manifest}),
        &history_args,
    );
    inspect(
        &mut mcp,
        json!({"account": "1000", "import": manifest, "as_known_at": before_pin}),
        &before_history_args,
    );
    inspect_reconciliation(&mut mcp, json!({"import": manifest}), &reconciliation_args);
    inspect_reconciliation(
        &mut mcp,
        json!({"import": manifest, "as_known_at": before_pin}),
        &before_reconciliation_args,
    );

    // Existing source-bearing tools remain present and keep their original
    // privilege/Human boundary. Metadata history does not widen that authority.
    // Without `privileged` the governed statement has no redacted view
    // (FA-REF-142, a refusal: exit 3, as the CLI's governed-source test pins);
    // confirmation is the Human boundary (FA-REF-008), judged before the source.
    for (tool, arguments, refusal_id, exit) in [
        (
            "fa_bank_match",
            json!({"import": manifest}),
            "FA-REF-142",
            3,
        ),
        // Even the existence of the draft is immaterial to this caller.
        // The original governed statement must be authorized first.
        (
            "fa_bank_match",
            json!({"import": manifest, "draft": "absent-draft"}),
            "FA-REF-142",
            3,
        ),
        (
            "fa_bank_status",
            json!({"import": manifest}),
            "FA-REF-142",
            3,
        ),
        (
            "fa_bank_confirm",
            json!({
                "import": manifest, "line_ordinal": line, "proposal_digest": digest,
                "source_known_at": source_pin, "proposer": proposer, "date_window": 3,
            }),
            "FA-REF-008",
            7,
        ),
    ] {
        let (error, output, _) = call_tool(&mut mcp, tool, arguments);
        assert!(
            error,
            "{tool} must retain its source/confirmation authority: {output}"
        );
        let refused = structured_error(&output);
        assert_eq!(refused["refusal_id"], json!(refusal_id), "{tool}: {output}");
        assert_eq!(refused["exit"], json!(exit), "{tool}: {output}");
        assert_eq!(refused["authority"]["profile"], json!("agent"));
    }
    for forbidden in [json!({"grant": ["privileged"]}), json!({"yes": true})] {
        let (error, output, _) = call_tool(&mut mcp, "fa_bank_history", forbidden);
        assert!(error, "{output}");
        assert_eq!(
            structured_error(&output)["type"],
            json!("forbidden_argument")
        );
    }
    for forbidden in [
        json!({"import": manifest, "grant": ["privileged"]}),
        json!({"import": manifest, "yes": true}),
        json!({"import": manifest, "principal": "bank-reviewer"}),
    ] {
        let (error, output, _) = call_tool(&mut mcp, "fa_bank_reconciliation", forbidden);
        assert!(error, "{output}");
        assert_eq!(
            structured_error(&output)["type"],
            json!("forbidden_argument")
        );
    }
    assert_eq!(mcp.finish(), 0);
    let mut active_history_args = history_args.to_vec();
    active_history_args.extend(["--as-known-at", active_pin.as_str()]);
    assert_eq!(
        cli_data(&active_history_args),
        active,
        "reads and refusals must not change the match history"
    );
    assert_eq!(
        access_receipts_since(&b, session_start, "mcp-agent"),
        [
            "bank history",
            "bank history",
            "bank reconciliation",
            "bank reconciliation",
            "bank match",
            "bank match", // The draft review also admitted a read before FA-REF-142.
            "bank status",
        ],
        "each admitted read leaves one receipt; confirmation and forbidden arguments none"
    );

    // A release preserves the original decision and its prior active prefix.
    let released = cli_data(&[
        "bank",
        "unmatch",
        "--match",
        confirmed["match_vid"].as_str().unwrap(),
        "--digest",
        confirmed["match_digest"].as_str().unwrap(),
        "--reason",
        "the receipt belongs to another line",
        "--yes",
        "--as",
        "bank-reviewer",
        "--book",
        &b,
        "--json",
    ]);
    let released: JsonValue = fastmcp_rust::serde_json::from_str(&released).unwrap();
    assert_eq!(released["target"], target);
    assert_eq!(released["already_recorded"], json!(false));
    let after = cli_data(&history_args);
    let after_data: JsonValue = fastmcp_rust::serde_json::from_str(&after).unwrap();
    assert_eq!(after_data["confirmation_count"], json!(1));
    assert_eq!(after_data["unmatch_count"], json!(1));
    assert_eq!(after_data["active_count"], json!(0));
    assert_eq!(
        after_data["confirmations"][0]["match_vid"],
        confirmed["match_vid"]
    );
    assert_eq!(
        after_data["unmatches"][0]["unmatch_vid"],
        released["unmatch_vid"]
    );
    assert_eq!(after_data["unmatches"][0]["target"], target);
    let after_reconciliation = cli_data(&reconciliation_args);
    let after_reconciliation_data: JsonValue =
        fastmcp_rust::serde_json::from_str(&after_reconciliation).unwrap();
    assert_eq!(after_reconciliation_data["reconciliation_count"], json!(1));
    assert_eq!(after_reconciliation_data["drifted_count"], json!(1));
    assert_eq!(
        after_reconciliation_data["reconciled_through"],
        json!("2026-03-31")
    );
    let state = &after_reconciliation_data["reconciliations"][0];
    assert_eq!(state["historical_claim_verified"], json!(true));
    assert_eq!(state["match_drift"], json!(true));
    assert_eq!(state["cash_drift"], json!(false));
    assert_eq!(state["balance_drift"], json!(false));
    let after_pin = after_data["known_at"].as_u64().unwrap().to_string();
    let mut active_reconciliation_args = reconciliation_args.to_vec();
    active_reconciliation_args.extend(["--as-known-at", active_pin.as_str()]);
    assert_eq!(cli_data(&active_reconciliation_args), active_reconciliation);
    let session_start = head(&b);
    let mut mcp = Mcp::start_with(&book, &launch);
    mcp.discover();
    inspect(
        &mut mcp,
        json!({"account": "1000", "import": manifest}),
        &history_args,
    );
    inspect(
        &mut mcp,
        json!({"account": "1000", "import": manifest, "as_known_at": active_pin}),
        &active_history_args,
    );
    inspect_reconciliation(&mut mcp, json!({"import": manifest}), &reconciliation_args);
    inspect_reconciliation(
        &mut mcp,
        json!({"import": manifest, "as_known_at": active_pin}),
        &active_reconciliation_args,
    );
    assert_eq!(mcp.finish(), 0);

    let mut reader = Mcp::start_with(&book, &["--cluster", "fa.bank", "--grant", "read"]);
    reader.discover();
    for arguments in [
        json!({"account": "1000", "import": manifest}),
        json!({"account": "1000", "import": manifest, "as_known_at": active_pin}),
    ] {
        let (error, output, _) = call_tool(&mut reader, "fa_bank_history", arguments);
        assert!(
            error,
            "reconcile authority is required for metadata too: {output}"
        );
        let refused = structured_error(&output);
        assert_eq!(refused["refusal_id"], json!("FA-REF-011"));
        assert_eq!(refused["exit"], json!(7));
        assert!(output.contains("reconcile"), "{output}");
    }
    let (error, output, _) = call_tool(
        &mut reader,
        "fa_bank_reconciliation",
        json!({"import": manifest}),
    );
    assert!(error, "{output}");
    let refused = structured_error(&output);
    assert_eq!(refused["refusal_id"], json!("FA-REF-011"));
    assert_eq!(refused["exit"], json!(7));
    assert!(output.contains("reconcile"), "{output}");
    assert_eq!(reader.finish(), 0);
    let mut after_history_args = history_args.to_vec();
    after_history_args.extend(["--as-known-at", after_pin.as_str()]);
    assert_eq!(
        cli_data(&after_history_args),
        after,
        "history reads and denials must not change the history"
    );
    assert_eq!(
        access_receipts_since(&b, session_start, "mcp-agent"),
        [
            "bank history",
            "bank history",
            "bank reconciliation",
            "bank reconciliation",
        ],
        "the reconciling session's reads leave one receipt each; the reader's denials none"
    );
}

#[test]
fn agent_upload_is_self_sourced_and_forged_human_grade_is_refused() {
    let dir = tmp("e2e-agent-upload");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Agent Upload MCP",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);

    let mut mcp = Mcp::start_with(
        &book,
        &["--cluster", "fa.evidence", "--principal", "agent-uploader"],
    );
    mcp.discover();

    // 1. Agent session uploads inline text -> AgentUpload, self_sourced = true.
    let (err, text, _) = call_tool(
        &mut mcp,
        "fa_evidence_import_document",
        json!({
            "text": "INVOICE 901 uploaded by agent-uploader",
            "kind": "Invoice",
            "mime": "text/plain"
        }),
    );
    assert!(!err, "agent upload must succeed: {text}");
    let uploaded: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(uploaded["grade"], json!("AgentUpload"));
    assert_eq!(uploaded["self_sourced"], json!(true));
    let oid = uploaded["oid"].as_str().expect("oid").to_string();

    // 2. Planted negative: declaring `--grade HumanUpload` from an Agent session is refused.
    let (err, forged_out, _) = call_tool(
        &mut mcp,
        "fa_evidence_import_document",
        json!({
            "text": "INVOICE 902 forged grade",
            "kind": "Invoice",
            "mime": "text/plain",
            "grade": "HumanUpload"
        }),
    );
    assert!(
        err,
        "forged HumanUpload grade must be refused: {forged_out}"
    );
    let refused = structured_error(&forged_out);
    assert_eq!(refused["refusal_id"], json!("FA-REF-011"));

    // 3. Rehearsing a post citing the unreviewed AgentUpload document fails the self-sourced gate (FA-REF-086).
    let intent = json!({
        "idempotency_key": "vwf-self-sourced-post",
        "class": "Original",
        "effective_date": "2026-03-15",
        "description": "Agent-uploaded invoice before review",
        "evidence": [oid],
        "legs": [
            {"side": "debit", "account": "6100", "amount": "25.00 USD"},
            {"side": "credit", "account": "1000", "amount": "25.00 USD"}
        ]
    });
    let (err, pre_review_out, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": intent,
            "dry_run": true
        }),
    );
    assert!(
        err,
        "unreviewed AgentUpload must be refused by FA-REF-086: {pre_review_out}"
    );
    let refused_post = structured_error(&pre_review_out);
    assert_eq!(refused_post["refusal_id"], json!("FA-REF-086"));

    // 4. Planted negative: reviewer == uploader (`agent-uploader`) is refused (FA-REF-111).
    let (self_code, self_out) = cli(&[
        "document",
        "attest",
        "review",
        "--document",
        &oid,
        "--as",
        "agent-uploader",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(self_code, 7, "self-review must be refused: {self_out}");
    assert!(self_out.contains("FA-REF-111"), "{self_out}");

    // 5. Independent Human reviewer records a Reviewed attestation -> post rehearsal succeeds.
    let (rev_code, rev_out) = cli(&[
        "document",
        "attest",
        "review",
        "--document",
        &oid,
        "--as",
        "human-reviewer",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(rev_code, 0, "independent review must succeed: {rev_out}");

    let (err, post_review_out, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": intent,
            "dry_run": true
        }),
    );
    assert!(
        !err,
        "reviewed AgentUpload must satisfy the evidence minimum on rehearsal: {post_review_out}"
    );

    assert_eq!(mcp.finish(), 0);

    // 6. fa-5npo: MCP Preparer is recorded as an AI operator (`OperatorKind::Agent`),
    // never a Human: documents uploaded by an MCP Preparer receive `AgentUpload`
    // and require an independent Human `Reviewed` attestation before posting.
    let mut mcp_prep = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.evidence",
            "--profile",
            "preparer",
            "--principal",
            "mcp-preparer",
        ],
    );
    mcp_prep.discover();
    let (err, prep_upload_out, _) = call_tool(
        &mut mcp_prep,
        "fa_evidence_import_document",
        json!({
            "kind": "Invoice",
            "mime": "text/plain",
            "text": "Invoice #2026-888: 40.00 USD"
        }),
    );
    assert!(
        !err,
        "MCP Preparer inline upload must succeed: {prep_upload_out}"
    );
    let prep_uploaded: JsonValue = fastmcp_rust::serde_json::from_str(&prep_upload_out).unwrap();
    assert_eq!(
        prep_uploaded["grade"],
        json!("AgentUpload"),
        "MCP Preparer must be recorded as an AI operator (AgentUpload), not HumanUpload"
    );
    assert_eq!(prep_uploaded["self_sourced"], json!(true));
    let prep_oid = prep_uploaded["oid"].as_str().unwrap().to_string();
    let prep_intent = json!({
        "class": "Original",
        "effective_date": "2026-03-15",
        "description": "MCP Preparer self-uploaded invoice",
        "idempotency_key": "fa-5npo-mcp-prep-post",
        "evidence": [prep_oid],
        "legs": [
            {"side": "debit", "account": "6100", "amount": "40.00 USD"},
            {"side": "credit", "account": "1000", "amount": "40.00 USD"}
        ]
    });
    let (err, unreviewed_prep_post, _) = call_tool(
        &mut mcp_prep,
        "fa_post_post",
        json!({
            "intent": prep_intent,
            "dry_run": false
        }),
    );
    assert!(
        err,
        "MCP Preparer self-uploaded evidence without Human review must be refused: {unreviewed_prep_post}"
    );
    assert_eq!(
        structured_error(&unreviewed_prep_post)["refusal_id"],
        json!("FA-REF-086")
    );
    assert_eq!(mcp_prep.finish(), 0);
}

#[test]
fn inline_fx_rates_keep_agent_provenance_and_functional_reports_match_the_cli() {
    let dir = tmp("fx-evidence-and-activity");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--name",
        "FX transport",
        "--book",
        &b,
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},{"code":"1290","name":"Receivable Valuation","type":"Asset","unit":"USD"},{"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},{"code":"4900","name":"Unrealized FX Gain","type":"Revenue","unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let invoice = source_document(&dir, &b);
    let mut rate = json!({
        "base_unit": "USD",
        "quote_unit": "EUR",
        "rate_num": "22",
        "rate_den": "20",
        "rounding": "HalfEven",
        "as_of": "2026-03-05",
        "retrieved_at_ns": 1772712000000000000_u64,
        "purpose": "spot_close",
        "source": "Human uploaded fixture quote"
    });
    let source = dir.join("rate.json");
    std::fs::write(&source, rate.to_string()).unwrap();
    let trace_before = head(&b);
    let retained = cli_data(&[
        "fx",
        "rate",
        "add",
        "--from-json",
        source.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    let retained: JsonValue = fastmcp_rust::serde_json::from_str(&retained).unwrap();
    assert_eq!(retained["grade"], json!("HumanUpload"));
    let intent = dir.join("foreign-invoice.json");
    std::fs::write(
        &intent,
        json!({
            "idempotency_key": "mcp-functional-invoice",
            "effective_date": "2026-03-05",
            "legs": [
                {"side": "debit", "account": "1200", "amount": "100.00 EUR"},
                {"side": "credit", "account": "4000", "amount": "100.00 EUR"}
            ],
            "fx": {
                "law": "SpotClose",
                "rates": [format!("D:{}", retained["oid"].as_str().unwrap())]
            }
        })
        .to_string(),
    )
    .unwrap();
    cli_data(&[
        "post",
        "--intent",
        intent.to_str().unwrap(),
        "--evidence",
        &invoice,
        "--book",
        &b,
        "--json",
    ]);

    let trace_after = head(&b);

    // The owner installs the dedicated valuation route and retains a Human
    // closing quote before the Agent session can review the exposure.
    cli_data(&[
        "fx",
        "routes",
        "set",
        "--route",
        "1200:1290:4900",
        "--effective-from",
        "2026-01-01",
        "--key",
        "mcp-fx-routes",
        "--book",
        &b,
        "--json",
    ]);
    let mut closing_rate = rate.clone();
    closing_rate["rate_num"] = json!("12");
    closing_rate["rate_den"] = json!("10");
    closing_rate["as_of"] = json!("2026-03-31");
    closing_rate["purpose"] = json!("period_close");
    closing_rate["source"] = json!("Human uploaded March closing quote");
    let closing_source = dir.join("closing-rate.json");
    std::fs::write(&closing_source, closing_rate.to_string()).unwrap();
    let closing = cli_data(&[
        "fx",
        "rate",
        "add",
        "--from-json",
        closing_source.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    let closing: JsonValue = fastmcp_rust::serde_json::from_str(&closing).unwrap();
    assert_eq!(closing["grade"], json!("HumanUpload"));
    let closing_ref = format!("D:{}", closing["oid"].as_str().unwrap());

    let mut mcp = Mcp::start_with(
        &book,
        &["--cluster", "fa.fx", "--principal", "fx-agent-uploader"],
    );
    mcp.discover();
    rate["source"] = json!("MCP session supplied quote, without provider attestation");
    let (error, uploaded, _) = call_tool(
        &mut mcp,
        "fa_fx_rate",
        json!({"action": "add", "rate": rate}),
    );
    assert!(!error, "inline authenticated rate upload: {uploaded}");
    let uploaded: JsonValue = fastmcp_rust::serde_json::from_str(&uploaded).unwrap();
    assert_eq!(uploaded["grade"], json!("AgentUpload"));
    assert_eq!(uploaded["kind"], json!("Rate"));
    assert_eq!(uploaded["rate_num"], json!("11"));
    assert_eq!(uploaded["rate_den"], json!("10"));
    assert_eq!(uploaded["already_recorded"], json!(false));
    assert_ne!(uploaded["oid"], retained["oid"]);
    let before = cli_data(&["book", "info", "--book", &b, "--json"]);
    let before_seq = head(&b);
    let (error, repeated, _) = call_tool(
        &mut mcp,
        "fa_fx_rate",
        json!({"action": "add", "rate": rate}),
    );
    assert!(!error, "exact upload retry: {repeated}");
    let repeated: JsonValue = fastmcp_rust::serde_json::from_str(&repeated).unwrap();
    for key in ["oid", "doc_commit", "recorded_at", "grade"] {
        assert_eq!(repeated[key], uploaded[key], "{key}");
    }
    assert_eq!(repeated["already_recorded"], json!(true));
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before,
        "repeating the exact upload leaves the book at its original frontier"
    );

    let expected_routes = cli_data(&[
        "fx",
        "routes",
        "show",
        "--as-of",
        "2026-03-31",
        "--book",
        &b,
        "--json",
    ]);
    let (error, routes, _) = call_tool(
        &mut mcp,
        "fa_fx_routes",
        json!({"action": "show", "as_of": "2026-03-31"}),
    );
    assert!(
        !error,
        "registered revaluation routes through MCP: {routes}"
    );
    assert_eq!(routes, expected_routes, "MCP and CLI route data must agree");
    let routes: JsonValue = fastmcp_rust::serde_json::from_str(&routes).unwrap();
    assert_eq!(routes["found"], json!(true));
    assert_eq!(routes["routes"].as_array().unwrap().len(), 1);
    assert_eq!(routes["routes"][0]["account"], json!("1200"));
    assert_eq!(routes["routes"][0]["valuation_account"], json!("1290"));
    assert_eq!(routes["routes"][0]["unrealized_account"], json!("4900"));

    let expected_review = cli_data(&[
        "fx",
        "revalue",
        "--period",
        "FY2026-P03",
        "--account",
        "1200",
        "--rate",
        &closing_ref,
        "--key",
        "mcp-fx-review",
        "--review-only",
        "--book",
        &b,
        "--json",
    ]);
    let expected_review: JsonValue = fastmcp_rust::serde_json::from_str(&expected_review).unwrap();
    let (error, reviewed, _) = call_tool(
        &mut mcp,
        "fa_fx_revalue",
        json!({
            "period": "FY2026-P03", "account": "1200", "rate": closing_ref,
            "key": "mcp-fx-review", "review_only": true,
        }),
    );
    assert!(!error, "source-bound Agent revaluation review: {reviewed}");
    let reviewed: JsonValue = fastmcp_rust::serde_json::from_str(&reviewed).unwrap();
    // The preparers and sealed descriptions differ. The selected source,
    // rate, routing, arithmetic and proposed account effects must agree.
    for field in [
        "period",
        "closing_date",
        "known_at",
        "account",
        "account_vid",
        "entity",
        "rate_document",
        "routes_entry",
        "routes_digest",
        "source_digest",
        "source_native_net",
        "source_base_net",
        "prior_adjustment_net",
        "current_carrying_net",
        "target_base_net",
        "delta",
        "legs",
        "scope",
    ] {
        assert_eq!(reviewed[field], expected_review[field], "{field}");
    }
    assert_eq!(reviewed["source_native_net"], json!("100.00 EUR"));
    assert_eq!(reviewed["source_base_net"], json!("110.00 USD"));
    assert_eq!(reviewed["prior_adjustment_net"], json!("0.00 USD"));
    assert_eq!(reviewed["current_carrying_net"], json!("110.00 USD"));
    assert_eq!(reviewed["target_base_net"], json!("120.00 USD"));
    assert_eq!(reviewed["delta"], json!("10.00 USD"));
    assert_eq!(reviewed["rate_document"], closing["oid"]);
    assert_eq!(reviewed["legs"].as_array().unwrap().len(), 2);
    assert_eq!(reviewed["legs"][0]["account"], json!("1290"));
    assert_eq!(reviewed["legs"][0]["side"], json!("debit"));
    assert_eq!(reviewed["legs"][0]["amount"], json!("10.00 USD"));
    assert_eq!(reviewed["legs"][1]["account"], json!("4900"));
    assert_eq!(reviewed["legs"][1]["side"], json!("credit"));
    assert_eq!(reviewed["legs"][1]["amount"], json!("10.00 USD"));
    assert_eq!(reviewed["file"], JsonValue::Null);
    assert_eq!(
        reviewed["scope"],
        json!("period-end-fx-revaluation-proposal")
    );
    assert_eq!(reviewed["review_digest"].as_str().unwrap().len(), 64);
    assert!(
        reviewed["bytes"]
            .as_str()
            .unwrap()
            .starts_with("46412d494e54454e5400")
    );

    // Even an actual readable file containing this session's valid review
    // cannot turn a bound argument into host filesystem access.
    let host_review = dir.join("valid-agent-fx-review.hex");
    std::fs::write(&host_review, reviewed["bytes"].as_str().unwrap()).unwrap();
    let (error, path_refusal, _) = call_tool(
        &mut mcp,
        "fa_fx_revalue",
        json!({
            "review": host_review.display().to_string(),
            "digest": reviewed["review_digest"], "dry_run": true,
        }),
    );
    assert!(
        error,
        "MCP cannot restore a host review path: {path_refusal}"
    );
    let refused = structured_error(&path_refusal);
    assert_eq!(refused["exit"], json!(2));
    assert!(
        refused["message"]
            .as_str()
            .unwrap()
            .contains("host filesystem path")
    );

    let denial_frontier = head(&b);
    let (error, trunk_refusal, _) = call_tool(
        &mut mcp,
        "fa_fx_revalue",
        json!({"review": reviewed["bytes"], "digest": reviewed["review_digest"]}),
    );
    assert!(
        error,
        "an Agent review cannot authorize a trunk posting: {trunk_refusal}"
    );
    assert_eq!(
        structured_error(&trunk_refusal)["refusal_id"],
        json!("FA-REF-013")
    );
    let (exit, unconfirmed) = cli(&[
        "fx",
        "revalue",
        "--review",
        reviewed["bytes"].as_str().unwrap(),
        "--digest",
        reviewed["review_digest"].as_str().unwrap(),
        "--as",
        "fx-agent-uploader",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(exit, 7, "{unconfirmed}");
    let unconfirmed: JsonValue = fastmcp_rust::serde_json::from_str(&unconfirmed).unwrap();
    assert_eq!(unconfirmed["event"], json!("error"));
    assert_eq!(unconfirmed["data"]["refusal_id"], json!("FA-REF-007"));
    assert_eq!(head(&b), denial_frontier);

    // fa-7dw: the bound read commits its access receipt before it observes,
    // so the owner's CLI asks the same question at the frontier it left.
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"functional": true, "activity": true, "period": "FY2026-P03"}),
    );
    assert!(!error, "functional activity through MCP: {output}");
    let expected = cli_data(&[
        "tb",
        "--functional",
        "--activity",
        "--period",
        "FY2026-P03",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(output, expected, "MCP and CLI functional data must agree");
    let activity: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(activity["scope"], json!("period_activity"));
    assert_eq!(activity["base_unit"], json!("USD"));
    assert_eq!(activity["entries"], json!(1));
    assert_eq!(activity["totals"]["debits"], json!("110.00 USD"));
    assert_eq!(activity["totals"]["credits"], json!("110.00 USD"));
    assert_eq!(activity["balanced"], json!(true));
    let (error, stock, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"functional": true, "as_of": "2026-04-30"}),
    );
    assert!(!error, "cumulative functional stock through MCP: {stock}");
    let expected_stock = cli_data(&[
        "tb",
        "--functional",
        "--as-of",
        "2026-04-30",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(stock, expected_stock, "MCP and CLI stock data must agree");
    let stock: JsonValue = fastmcp_rust::serde_json::from_str(&stock).unwrap();
    assert_eq!(stock["scope"], json!("stock"));
    assert_eq!(stock["effective_through"], json!("2026-04-30"));
    assert_eq!(stock["totals"]["debits"], json!("110.00 USD"));
    assert_eq!(stock["totals"]["credits"], json!("110.00 USD"));
    assert_eq!(stock["entries"], json!(1));
    let (error, before_invoice, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"functional": true, "as_of": "2026-03-04"}),
    );
    assert!(!error, "stock before recognition: {before_invoice}");
    let before_invoice: JsonValue = fastmcp_rust::serde_json::from_str(&before_invoice).unwrap();
    assert_eq!(before_invoice["totals"]["debits"], json!("0.00 USD"));
    assert_eq!(before_invoice["entries"], json!(0));
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, before_seq, "fx-agent-uploader"),
        ["fx routes", "fx revalue", "tb", "tb", "tb"],
        "the reads and the review leave one receipt each; the retry and refusals none"
    );

    cli_data(&[
        "draft",
        "new",
        "fx-period-close",
        "--as",
        "fx-agent-uploader",
        "--book",
        &b,
        "--json",
    ]);
    let mut planner = Mcp::start_with(
        &book,
        &["--cluster", "fa.draft", "--principal", "fx-agent-uploader"],
    );
    planner.discover();
    let before = head(&b);
    let mut stage = json!({
        "period": "FY2026-P03", "account": "1200", "rate": closing_ref,
        "key": "fx-pinned-close", "draft": "fx-period-close",
        "as_known_at": (before + 1).to_string(),
    });
    let (error, refusal, _) = call_tool(&mut planner, "fa_draft_stage_fx", stage.clone());
    assert!(
        error,
        "a receipt must not create the selected prefix: {refusal}"
    );
    assert_eq!(structured_error(&refusal)["exit"], 2);
    assert!(refusal.contains("already recorded sequence"));
    assert_eq!(head(&b), before);
    stage["as_known_at"] = json!(reviewed["known_at"].as_u64().unwrap().to_string());
    let (error, staged, result) = call_tool(&mut planner, "fa_draft_stage_fx", stage);
    assert!(!error, "stage pinned revaluation: {staged}");
    let staged: JsonValue = fastmcp_rust::serde_json::from_str(&staged).unwrap();
    assert_eq!(staged["already_recorded"], false);
    let metadata: JsonValue =
        fastmcp_rust::serde_json::from_str(result["content"][1]["text"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["events"], json!(["draft_planned"]));
    assert_eq!(planner.finish(), 0);
    let shown = cli_data(&[
        "entry",
        "show",
        staged["entry"].as_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    let shown: JsonValue = fastmcp_rust::serde_json::from_str(&shown).unwrap();
    assert_eq!(shown["found"], false);

    // Pin the historical interval independently of MCP access receipts and
    // later Rate uploads. The original EUR invoice must still contribute its
    // recorded 110 USD carrying value through the registered statement route.
    let expected_trace = cli_data(&[
        "statement",
        "trace",
        "--functional",
        "--definition",
        "income-statement",
        "--for",
        "FY2026-P03",
        "--before",
        &trace_before.to_string(),
        "--after",
        &trace_after.to_string(),
        "--book",
        &b,
        "--json",
    ]);
    let mut producer = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.proof",
            "--principal",
            "functional-trace-reviewer",
            "--grant",
            "read",
            "--grant",
            "produce",
        ],
    );
    producer.discover();
    let arguments = json!({
        "name": "trace", "functional": true, "definition": "income-statement",
        "for": "FY2026-P03", "before": trace_before, "after": trace_after,
    });
    let (error, output, _) = call_tool(&mut producer, "fa_read_statement", arguments.clone());
    assert!(!error, "functional publication trace through MCP: {output}");
    assert_eq!(
        output, expected_trace,
        "MCP and CLI must reproduce the same pinned functional trace"
    );
    let trace: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(trace["functional"], json!(true));
    assert_eq!(trace["base_unit"], json!("USD"));
    assert_eq!(trace["valuation_basis"], json!("retained-base-amounts"));
    assert_eq!(trace["before_known_at"], json!(trace_before));
    assert_eq!(trace["after_known_at"], json!(trace_after));
    assert_eq!(
        trace["publication_count"],
        json!(trace_after - trace_before)
    );
    let revenue = trace["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["code"] == json!("revenue"))
        .unwrap();
    assert_eq!(revenue["delta"], json!(["110.00 USD"]));
    assert!(
        trace["publications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|publication| publication["unchanged"] == json!(true)
                && publication["entries"].as_array().unwrap().is_empty()),
        "the Rate import is retained as a zero-effect publication"
    );
    let mut arguments = arguments;
    arguments["certify"] = json!(true);
    let (error, output, _) = call_tool(&mut producer, "fa_read_statement", arguments);
    assert!(!error, "functional trace certificate through MCP: {output}");
    let certified: JsonValue = fastmcp_rust::serde_json::from_str(&output).unwrap();
    assert_eq!(certified.as_array().unwrap().len(), 2);
    assert_eq!(certified[0], trace);
    assert_eq!(
        certified[1]["output_format"],
        json!("fa:functional-statement-trace:v1")
    );
    for certificate in [
        format!("C:{}", certified[1]["oid"].as_str().unwrap()),
        certified[1]["bytes"].as_str().unwrap().to_string(),
    ] {
        let (error, replayed, _) = call_tool(
            &mut producer,
            "fa_read_replay",
            json!({"certificate": certificate}),
        );
        assert!(
            !error,
            "retained functional trace replay through MCP: {replayed}"
        );
        assert_eq!(replayed, expected_trace);
    }
    assert_eq!(producer.finish(), 0);
}

#[test]
fn fx_rate_transport_refuses_missing_authority_and_host_paths_before_io() {
    let dir = tmp("fx-transport-admission");
    let book = dir.join("book-that-does-not-exist");
    let rate = json!({
        "base_unit": "USD",
        "quote_unit": "EUR",
        "rate_num": "11",
        "rate_den": "10",
        "rounding": "HalfEven",
        "as_of": "2026-03-05",
        "retrieved_at_ns": 1772712000000000000_u64,
        "purpose": "spot_close",
        "source": "Denied session input"
    });
    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.fx", "--grant", "read"]);
    mcp.discover();
    let (error, output, _) = call_tool(
        &mut mcp,
        "fa_fx_rate",
        json!({"action": "add", "rate": rate}),
    );
    assert!(error, "read-only session must not upload rates: {output}");
    let refused = structured_error(&output);
    assert_eq!(refused["refusal_id"], json!("FA-REF-011"));
    assert_eq!(refused["exit"], json!(7));
    assert_eq!(refused["authority"]["ops"], json!(["read"]));
    for value in [
        json!(dir.join("private-rate.json").display().to_string()),
        JsonValue::Null,
    ] {
        let (error, output, _) = call_tool(
            &mut mcp,
            "fa_fx_rate",
            json!({"action": "add", "from_json_file": value}),
        );
        assert!(error, "host rate path must be refused: {output}");
        let refused = structured_error(&output);
        assert_eq!(refused["type"], json!("forbidden_path"));
        assert_eq!(refused["data"]["argument"], json!("from_json_file"));
        assert_eq!(refused["authority"]["ops"], json!(["read"]));
    }
    for property in ["review_out", "plan_out"] {
        for value in [
            json!(dir.join("outside-output").display().to_string()),
            JsonValue::Null,
        ] {
            let mut arguments = json!({"review_only": true});
            arguments[property] = value;
            let (error, output, _) = call_tool(&mut mcp, "fa_fx_revalue", arguments);
            assert!(error, "host revaluation output must be refused: {output}");
            let refused = structured_error(&output);
            assert_eq!(refused["type"], json!("forbidden_path"));
            assert_eq!(refused["data"]["argument"], json!(property));
            assert_eq!(refused["authority"]["ops"], json!(["read"]));
        }
    }
    assert_eq!(mcp.finish(), 0);
    assert!(!book.exists(), "denied calls must not create a book");
}

/// An Agent posts into a what-if scenario over MCP (`scenario` on the post
/// tool, plan §15.3): the scenario's trial balance carries the posting and
/// trunk's does not.
#[test]
fn an_agent_posts_into_a_scenario_over_mcp_and_trunk_is_untouched() {
    let dir = tmp("agent-scenario");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Scenario Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let intent = json!({
        "class": "Original", "effective_date": "2026-03-15",
        "description": "Agent what-if rent", "idempotency_key": "agent-scenario-rent",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "37.00 USD"},
            {"side": "credit", "account": "1000", "amount": "37.00 USD"},
        ],
    });
    // fa.scenario is an on-demand cluster (plan §15.4).
    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.scenario"]);
    mcp.discover();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_scenario_manage",
        json!({"action": "fork", "name": "what-if"}),
    );
    assert!(!error, "the Agent forks a scenario: {text}");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": intent, "evidence": [oid], "scenario": "what-if"}),
    );
    assert!(!error, "the Agent posts into its scenario: {text}");
    assert_eq!(mcp.finish(), 0);

    let trunk = cli_data(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(!trunk.contains("37.00"), "trunk is untouched: {trunk}");
    let scenario = cli_data(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--branch",
        "scenario:what-if",
        "--book",
        &b,
        "--json",
    ]);
    assert!(
        scenario.contains("37.00"),
        "the scenario carries it: {scenario}"
    );
}

#[test]
fn external_feed_tools_rehearse_single_and_atomic_counterfactual_deliveries() {
    let dir = tmp("external-feed-scenario");
    let book = dir.join("book");
    let b = book.display().to_string();
    let owner = |args: &[&str]| {
        let mut full = args.to_vec();
        full.extend(["--book", &b, "--json"]);
        fastmcp_rust::serde_json::from_str::<JsonValue>(&cli_data(&full)).unwrap()
    };
    owner(&["book", "create", "--name", "External feed forecasts"]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"6000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    owner(&["chart", "import", chart.to_str().unwrap()]);
    owner(&["period", "create", "--fiscal-year", "2026"]);
    owner(&["period", "open", "FY2026-P03"]);
    let detail = |key: &str| {
        let source = dir.join(format!("{key}.json"));
        std::fs::write(
            &source,
            json!({
                "feed": "vendor-ap", "batch_key": key, "effective_date": "2026-03-15",
                "rows": [
                    {"source_digest": "01".repeat(32), "account": "6000", "side": "debit", "amount": "1.00 USD"},
                    {"source_digest": "02".repeat(32), "account": "2000", "side": "credit", "amount": "1.00 USD"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let canonical = dir.join(format!("{key}.bin"));
        owner(&[
            "subledger",
            "detail",
            "--input",
            source.to_str().unwrap(),
            "--out",
            canonical.to_str().unwrap(),
        ]);
        let recorded = owner(&[
            "document",
            "add",
            canonical.to_str().unwrap(),
            "--kind",
            "Workpaper",
            "--grade",
            "HumanUpload",
        ]);
        let oid = recorded["oid"].as_str().unwrap().to_string();
        owner(&["attest", "review", &oid, "--as", "reviewer"]);
        format!("D:{oid}")
    };
    let first = detail("first");
    let second = detail("second");
    let third = detail("third");
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.scenario",
            "--cluster",
            "fa.subledger",
            "--cluster",
            "fa.adjust",
        ],
    );
    mcp.discover();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_scenario_manage",
        json!({"action": "fork", "name": "deliveries"}),
    );
    assert!(!error, "scenario fork: {text}");

    let single = json!({
        "document": first, "date": "2026-03-15", "key": "single-feed",
        "description": "Scenario-only vendor summary", "scenario": "deliveries"
    });
    let (error, text, _) = call_tool(&mut mcp, "fa_subledger_feed", single.clone());
    assert!(!error, "reviewed hypothetical summary: {text}");
    let first_result: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(first_result["ordinal"], json!(1));

    let group = json!({
        "intent": {
            "idempotency_key": "two-deliveries",
            "intents": [
                {"effective_date": "2026-03-15", "idempotency_key": "second-feed", "external_subledger": second},
                {"effective_date": "2026-03-15", "idempotency_key": "third-feed", "external_subledger": third}
            ]
        },
        "scenario": "deliveries"
    });
    let (error, text, _) = call_tool(&mut mcp, "fa_adjust_batch", group.clone());
    assert!(!error, "atomic hypothetical source group: {text}");
    let group_result: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(group_result["members"].as_array().unwrap().len(), 2);
    assert_eq!(group_result["ordinal"], json!(2));

    let late = detail("arrived-after-fork");
    let before = head(&b);
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_subledger_feed",
        json!({"document": late, "date": "2026-03-15", "key": "late-feed", "scenario": "deliveries"}),
    );
    assert!(error, "later trunk evidence is outside the fork: {text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["exit"], json!(3));
    assert_eq!(refusal["refusal_id"], json!("FA-REF-081"));
    access_receipts_since(&b, before, "mcp-agent");

    for (tool, request, expected) in [
        ("fa_subledger_feed", single, first_result),
        ("fa_adjust_batch", group, group_result),
    ] {
        let before = head(&b);
        let (error, text, _) = call_tool(&mut mcp, tool, request);
        assert!(!error, "unchanged scenario retry: {text}");
        let retry: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
        assert_eq!(retry["already_recorded"], json!(true));
        assert_eq!(retry["control_entry"], expected["control_entry"]);
        assert_eq!(retry["recorded_at"], expected["recorded_at"]);
        access_receipts_since(&b, before, "mcp-agent");
    }
    assert_eq!(mcp.finish(), 0);
    let trunk = owner(&["tb", "--period", "FY2026-P03"]);
    assert!(
        trunk["rows"].as_array().unwrap().iter().all(|row| {
            row["debits"] == json!("0.00 USD") && row["credits"] == json!("0.00 USD")
        }),
        "counterfactual delivery summaries never reach trunk: {trunk}"
    );
    let forecast = owner(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--branch",
        "scenario:deliveries",
    ]);
    let expense = forecast["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["code"] == json!("6000"))
        .unwrap();
    assert_eq!(expense["debits"], json!("3.00 USD"));
}

/// fa-xvba: the on-demand fa.correct cluster's reclass tool posts the same
/// Reclassification as `fa reclass` (the target leg's side, a registered
/// reason), refuses a move beyond what remains with FA-REF-185, and the
/// CLI's lineage names what it posted.
#[test]
fn the_correct_cluster_reclassifies_like_the_cli() {
    let dir = tmp("reclass");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Reclass Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","leaf":true,"unit":"USD"},{"code":"6200","name":"Travel expense","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let intent = dir.join("expense.json");
    std::fs::write(
        &intent,
        r#"{"idempotency_key":"expense","effective_date":"2026-03-15","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    )
    .unwrap();
    let intent = intent.display().to_string();
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let posted = parse(&cli_data(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]));
    let target = posted["vid"].as_str().unwrap().to_string();

    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--profile",
            "preparer",
            "--principal",
            "operator",
            "--cluster",
            "fa.correct",
        ],
    );
    mcp.discover();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_correct_reclass",
        json!({"vid": target, "from": "6100", "to": "6200", "amount": "300.00 USD", "reason": "WrongAccount"}),
    );
    assert!(!is_error, "{text}");
    let reclass = parse(&text);
    assert_eq!(reclass["class"], json!("Reclassification"), "{text}");
    let reclass_vid = reclass["vid"].as_str().unwrap().to_string();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_correct_reclass",
        json!({"vid": target, "from": "6100", "to": "6200", "amount": "800.00 USD", "reason": "WrongAccount"}),
    );
    assert!(is_error, "a move beyond what remains: {text}");
    assert_eq!(
        structured_error(&text)["refusal_id"],
        json!("FA-REF-185"),
        "{text}"
    );
    let lineage = cli_data(&["explain", "lineage", &target, "--book", &b, "--json"]);
    assert!(lineage.contains(&reclass_vid), "{lineage}");
    assert!(lineage.contains("Reclassifies"), "{lineage}");
    log("fa_correct_reclass: a partial move posts, an exceeding one is FA-REF-185, lineage agrees");
}

/// fa-i7e: the on-demand fa.billing and fa.adjust clusters post typed
/// documents as `fa invoice` and `fa accrue` do. An invoice's dry run is a
/// plan that commits through fa_post_commit_plan to the reviewed proposal;
/// an invoice and an accrual post with their classes; an Agent launch may
/// rehearse an invoice but is refused FA-REF-013 on trunk, and nothing it
/// does publishes.
#[test]
fn the_billing_and_adjust_clusters_post_typed_documents_like_the_cli() {
    let dir = tmp("billing");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Billing Co",
        "--time-zone",
        "UTC",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"2100","name":"Accrued liabilities","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Utilities","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    cli_data(&["period", "open", "FY2026-P04", "--book", &b, "--json"]);
    let customer = dir.join("customer.json");
    std::fs::write(
        &customer,
        r#"{"code":"ACME-CUST-17","kind":"Customer","name":"Acme Customer"}"#,
    )
    .unwrap();
    let customer = customer.display().to_string();
    cli_data(&["party", "add", &customer, "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let head = || cli_data(&["book", "info", "--book", &b, "--json"]);
    let invoice = |number: &str| {
        json!({
            "party": "ACME-CUST-17", "number": number, "date": "2026-03-14",
            "receivable": "1200", "revenue": "4000",
            "line": ["qty=10 unit_price=\"125.00 USD\""], "evidence": [oid],
        })
    };
    let launch = [
        "--profile",
        "preparer",
        "--principal",
        "operator",
        "--cluster",
        "fa.billing",
        "--cluster",
        "fa.adjust",
    ];

    // An Agent launch rehearses the invoice, is refused on trunk, publishes nothing.
    let before = head();
    let mut agent = Mcp::start_with(&book, &launch[4..]);
    agent.discover();
    let mut rehearsal = invoice("10441");
    rehearsal["dry_run"] = json!(true);
    let (is_error, text, _) = call_tool(&mut agent, "fa_billing_invoice", rehearsal);
    assert!(!is_error, "an Agent may rehearse an invoice: {text}");
    assert_eq!(parse(&text)["scope"], json!("same-snapshot-post"), "{text}");
    let (is_error, text, _) = call_tool(&mut agent, "fa_billing_invoice", invoice("10441"));
    assert!(is_error, "an Agent never posts an invoice to trunk: {text}");
    assert!(text.contains("FA-REF-013"), "{text}");
    assert_eq!(agent.finish(), 0);
    assert_eq!(head(), before, "the Agent launch published nothing");

    let mut mcp = Mcp::start_with(&book, &launch);
    mcp.discover();
    // The dry run is the plan; committing it posts the reviewed proposal.
    let mut planned = invoice("10442");
    planned["dry_run"] = json!(true);
    let (is_error, text, _) = call_tool(&mut mcp, "fa_billing_invoice", planned);
    assert!(!is_error, "{text}");
    let plan = parse(&text);
    assert_eq!(plan["scope"], json!("same-snapshot-post"), "{text}");
    assert_eq!(head(), before, "a dry run publishes nothing");
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_commit_plan",
        json!({"plan": plan["bytes"]}),
    );
    assert!(!is_error, "{text}");
    let committed = parse(&text);
    assert_eq!(committed["plan_digest"], plan["plan_digest"], "{text}");
    let vid = committed["vid"].as_str().unwrap().to_string();
    let entry = parse(&cli_data(&["entry", "show", &vid, "--book", &b, "--json"]));
    assert_eq!(entry["proposal_digest"], plan["proposal_digest"]);
    assert_eq!(entry["class"], json!("Original"), "{entry}");

    // A different number does not by itself establish a distinct sale. Verify
    // the cited entry and the unchanged book before explaining the second sale.
    let after_first = head();
    let mut second = invoice("10443");
    let (is_error, text, _) = call_tool(&mut mcp, "fa_billing_invoice", second.clone());
    assert!(is_error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-213");
    assert_eq!(refusal["exit"], 3);
    assert_eq!(
        refusal["data"]["refusal"]["fix"]["argv"],
        json!(["entry", "show", vid])
    );
    let hint = refusal["fix_hint"].as_str().unwrap();
    assert!(hint.contains("--allow-duplicate <reason>") && hint.contains("`allow_duplicate`"));
    // An Agent runs what it is offered: the entry to read, not the invoice.
    let offered = refusal["suggested_tool_calls"].as_array().unwrap();
    assert!(!offered.is_empty(), "{text}");
    for call in offered {
        let tool = call["tool"].as_str().unwrap();
        assert!(tool.starts_with("fa_read_"), "{text}");
    }
    assert_eq!(head(), after_first);
    // This session may commit the plans it makes, so its dry run asks too.
    let mut rehearsed = second.clone();
    rehearsed["dry_run"] = json!(true);
    let (is_error, text, _) = call_tool(&mut mcp, "fa_billing_invoice", rehearsed);
    assert!(is_error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-213", "{text}");
    assert_eq!(head(), after_first);
    second["allow_duplicate"] = json!("   ");
    let (is_error, text, _) = call_tool(&mut mcp, "fa_billing_invoice", second.clone());
    assert!(is_error, "{text}");
    assert_eq!(structured_error(&text)["exit"], 2);
    assert_eq!(head(), after_first);

    // A direct invoice and an accrual with its scheduled reversal post.
    let reason = "Separate delivery under invoice 10443 after review of 10442";
    second["allow_duplicate"] = json!(reason);
    let (is_error, text, result) = call_tool(&mut mcp, "fa_billing_invoice", second);
    assert!(!is_error, "{text}");
    let posted = parse(&text);
    assert_ne!(posted["vid"], vid);
    let envelope = parse(result["content"][1]["text"].as_str().unwrap());
    assert!(
        envelope["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains(reason)))
    );
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_adjust_accrue",
        json!({
            "date": "2026-03-31", "debit": "6000", "credit": "2100",
            "amount": "75.00 USD", "reverse_on": "2026-04-01", "evidence": [oid],
        }),
    );
    assert!(!is_error, "{text}");
    let accrued = parse(&text);
    for (vid, class) in [(&posted["vid"], "Original"), (&accrued["vid"], "Adjusting")] {
        let vid = vid.as_str().unwrap();
        let entry = parse(&cli_data(&["entry", "show", vid, "--book", &b, "--json"]));
        assert_eq!(entry["class"], json!(class), "{entry}");
    }
    let tb = cli_data(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
    assert!(
        tb.contains("2500.00 USD"),
        "two 1,250.00 USD invoices: {tb}"
    );

    // Two plans made side by side know nothing of each other. The first commit
    // overtakes the second plan, and the refusal of that one hands out no fresh
    // plan to commit unread (fa-r8zg.38).
    let accrual = |key: &str| {
        json!({
            "date": "2026-03-31", "debit": "6000", "credit": "2100",
            "amount": "90.00 USD", "key": key, "evidence": [oid], "dry_run": true,
        })
    };
    let plan = |mcp: &mut Mcp, arguments: JsonValue| -> JsonValue {
        let (is_error, text, _) = call_tool(mcp, "fa_adjust_accrue", arguments);
        assert!(!is_error, "{text}");
        json!({"plan": parse(&text)["bytes"]})
    };
    let first = plan(&mut mcp, accrual("phone-march"));
    let overtaken = plan(&mut mcp, accrual("water-march"));
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", first);
    assert!(!is_error, "{text}");
    let phone = parse(&text)["vid"].as_str().unwrap().to_string();
    let after_phone = head();
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", overtaken);
    assert!(is_error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-034", "{text}");
    assert_eq!(refusal["detail"]["fresh_plan"], JsonValue::Null, "{text}");
    let replan = &refusal["detail"]["replan_refusal"];
    assert_eq!(replan["refusal_id"], "FA-REF-213", "{text}");
    assert!(replan["fix"].as_str().unwrap().contains(&phone), "{replan}");
    assert_eq!(head(), after_phone);

    // The command that made the plan asks for the reason, and takes it.
    let mut water = accrual("water-march");
    let (is_error, text, _) = call_tool(&mut mcp, "fa_adjust_accrue", water.clone());
    assert!(is_error, "{text}");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-213");
    water["allow_duplicate"] = json!("The water bill of March, equal to the phone bill");
    let water = plan(&mut mcp, water);
    let (is_error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", water);
    assert!(!is_error, "{text}");
    assert_ne!(parse(&text)["vid"], json!(phone));

    // The members of a planned batch are asked one by one.
    let member = |key: &str, amount: &str| {
        json!({
            "effective_date": "2026-03-31", "idempotency_key": key, "evidence": [oid],
            "legs": [
                {"side": "debit", "account": "6000", "amount": amount},
                {"side": "credit", "account": "2100", "amount": amount},
            ],
        })
    };
    let mut batch = json!({
        "idempotency_key": "bills",
        "intents": [member("rent-march", "91.00 USD"), member("gas-march", "90.00 USD")],
    });
    let before_batch = head();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": batch, "dry_run": true}),
    );
    assert!(is_error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-213", "{text}");
    let message = refusal["message"].as_str().unwrap();
    assert!(message.contains("without a reason: member 1."), "{message}");
    batch["intents"][1]["allow_duplicate"] = json!("The gas bill of March");
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": batch, "dry_run": true}),
    );
    assert!(!is_error, "{text}");
    assert_eq!(parse(&text)["members"].as_array().unwrap().len(), 2);
    assert_eq!(head(), before_batch);
    assert_eq!(mcp.finish(), 0);
    log(
        "fa.billing and fa.adjust: Agent rehearses, plan commits the reviewed proposal, invoice and accrual post, plans that look like recorded entries need a reason",
    );
}

/// fa-i7e: the fa.correct cluster's replace tool commits the Reversal and
/// its Replacement as one pair, like `fa replace`; without the corrected
/// entry it is refused and nothing is written; a retry is the recorded pair,
/// and the CLI's `fa reverse --replace-with` finds it too.
#[test]
fn the_correct_cluster_replaces_like_the_cli() {
    let dir = tmp("replace");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Replace Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let intent = dir.join("expense.json");
    std::fs::write(
        &intent,
        r#"{"idempotency_key":"expense","effective_date":"2026-03-15","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    )
    .unwrap();
    let intent = intent.display().to_string();
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let posted = parse(&cli_data(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]));
    let target = posted["vid"].as_str().unwrap().to_string();
    let corrected = json!({
        "description": "Office expense, corrected",
        "legs": [
            {"side": "debit", "account": "6100", "amount": "1200.00 USD"},
            {"side": "credit", "account": "1000", "amount": "1200.00 USD"},
        ],
    });
    let before = cli_data(&["book", "info", "--book", &b, "--json"]);

    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--profile",
            "preparer",
            "--principal",
            "operator",
            "--cluster",
            "fa.correct",
        ],
    );
    mcp.discover();
    let tools = mcp.result("tools/list", json!({}));
    let replace = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "fa_correct_replace")
        .expect("the correct cluster advertises replace");
    assert_eq!(
        replace["inputSchema"]["properties"]["intent"]["type"],
        json!("object"),
        "a new pair takes the complete corrected entry: {replace}"
    );
    assert!(
        !replace["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .contains(&json!("intent")),
        "a retained review supplies the sealed corrected entry: {replace}"
    );
    for property in ["review", "digest"] {
        assert_eq!(
            replace["inputSchema"]["properties"][property]["type"],
            json!("string")
        );
    }
    // Planted: no corrected entry is refused before anything is written.
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_correct_replace",
        json!({"vid": target, "reason": "WrongAmount", "evidence": oid}),
    );
    assert!(is_error, "a replacement needs its corrected entry: {text}");
    // The conditional input requirement must still name the missing entry.
    assert!(text.contains("intent"), "{text}");
    assert_eq!(
        cli_data(&["book", "info", "--book", &b, "--json"]),
        before,
        "a refused replacement writes nothing"
    );

    let arguments =
        json!({"vid": target, "reason": "WrongAmount", "intent": corrected, "evidence": oid});
    let (is_error, text, _) = call_tool(&mut mcp, "fa_correct_replace", arguments.clone());
    assert!(!is_error, "{text}");
    let pair = parse(&text);
    assert_eq!(pair["target"], json!(target), "{text}");
    assert_eq!(pair["already_recorded"], json!(false), "{text}");
    let reversal = pair["reversal"].as_str().unwrap().to_string();
    let replacement = pair["replacement"].as_str().unwrap().to_string();
    for (entry, kind) in [(&reversal, "Reverses"), (&replacement, "Replaces")] {
        let shown = parse(&cli_data(&["entry", "show", entry, "--book", &b, "--json"]));
        let lineage = shown["supersedes"].as_array().unwrap();
        assert_eq!(lineage.len(), 1, "{shown}");
        assert_eq!(lineage[0]["entry"], json!(target), "{shown}");
        assert_eq!(lineage[0]["kind"], json!(kind), "{shown}");
    }
    let (is_error, text, _) = call_tool(&mut mcp, "fa_correct_replace", arguments);
    assert!(!is_error, "{text}");
    let retried = parse(&text);
    assert_eq!(retried["already_recorded"], json!(true), "{text}");
    assert_eq!(retried["replacement"], json!(replacement), "{text}");
    assert_eq!(mcp.finish(), 0);

    let corrected_file = dir.join("corrected.json");
    std::fs::write(&corrected_file, corrected.to_string()).unwrap();
    let corrected_file = corrected_file.display().to_string();
    let again = parse(&cli_data(&[
        "reverse",
        &target,
        "--reason",
        "WrongAmount",
        "--replace-with",
        &corrected_file,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]));
    assert_eq!(again["already_recorded"], json!(true));
    assert_eq!(again["reversal"], json!(reversal));
    log("fa_correct_replace: the pair commits once, a missing intent is refused, the CLI finds it");
}

/// fa-81lu: the steward tool's attach action records the same
/// SupplementalEvidence as `fa document attach`; the CLI's explain evidence
/// lists it; an Agent session, which never writes trunk, is refused.
#[test]
fn the_steward_attaches_supporting_evidence_like_the_cli() {
    let dir = tmp("attach");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Attach Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let invoice = source_document(&dir, &b);
    let intent = dir.join("rent.json");
    std::fs::write(
        &intent,
        r#"{"idempotency_key":"rent","effective_date":"2026-03-15","legs":[{"side":"debit","account":"6000","amount":"1500.00 USD"},{"side":"credit","account":"1000","amount":"1500.00 USD"}]}"#,
    )
    .unwrap();
    let intent = intent.display().to_string();
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let posted = parse(&cli_data(&[
        "post",
        "--intent",
        &intent,
        "--evidence",
        &invoice,
        "--book",
        &b,
        "--json",
    ]));
    let entry = posted["vid"].as_str().unwrap().to_string();
    let lease = dir.join("lease.txt");
    std::fs::write(&lease, "LEASE: twelve months at 1,500.00 USD").unwrap();
    let added = parse(&cli_data(&[
        "document",
        "add",
        &lease.display().to_string(),
        "--kind",
        "Contract",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]));
    let contract = added["oid"].as_str().unwrap().to_string();

    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--profile",
            "preparer",
            "--principal",
            "operator",
            "--cluster",
            "fa.evidence",
        ],
    );
    mcp.discover();
    let arguments =
        json!({"action": "attach", "target": entry, "evidence": [format!("{contract}:Contract")]});
    let (is_error, text, _) = call_tool(&mut mcp, "fa_evidence_steward", arguments.clone());
    assert!(!is_error, "{text}");
    let attached = parse(&text);
    assert_eq!(attached["entry"], json!(entry), "{text}");
    assert_eq!(attached["already_recorded"], json!(false), "{text}");
    assert_eq!(
        attached["documents"][0]["role"],
        json!("Contract"),
        "{text}"
    );
    let (is_error, again, _) = call_tool(&mut mcp, "fa_evidence_steward", arguments.clone());
    assert!(!is_error, "{again}");
    assert_eq!(parse(&again)["already_recorded"], json!(true), "{again}");
    assert_eq!(mcp.finish(), 0);
    let explained = parse(&cli_data(&[
        "explain", "evidence", &entry, "--book", &b, "--json",
    ]));
    assert_eq!(
        explained["supplements"][0]["supplement_vid"], attached["supplement_vid"],
        "{explained}"
    );

    let mut agent = Mcp::start_with(
        &book,
        &["--principal", "operator", "--cluster", "fa.evidence"],
    );
    agent.discover();
    let (is_error, text, _) = call_tool(&mut agent, "fa_evidence_steward", arguments);
    assert!(is_error, "an Agent session never writes trunk: {text}");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-013");
    assert_eq!(agent.finish(), 0);
    log(
        "fa_evidence_steward attach: recorded once, listed by explain evidence, refused for an Agent",
    );
}

/// fa-kaf7: the on-demand fa.audit cluster draws exactly the CLI's sample
/// under the launch-bound read surface, and evaluates an MUS sample from
/// inline audited values at the sample's recorded sequence.
#[test]
fn the_audit_cluster_draws_and_evaluates_the_clis_sample() {
    let dir = tmp("audit-sample");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book", "create", "--book", &b, "--name", "Audit Co", "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    for (key, amount) in [("a", "100.00"), ("b", "250.00"), ("c", "700.00")] {
        let intent = dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"idempotency_key":"sale-{key}","effective_date":"2026-03-15","legs":[{{"side":"debit","account":"1200","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        let intent = intent.display().to_string();
        cli_data(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ]);
    }
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };

    let session_start = head(&b);
    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.audit"]);
    mcp.discover();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_audit_sample",
        json!({"method": "uniform", "account": "1200", "seed": 7, "size": 2}),
    );
    assert!(!error, "a read-only Agent session draws a sample: {text}");
    let drawn = parse(&text);
    // fa-7dw: the draw recorded its access receipt before it observed, so
    // the owner's CLI draws the same sample at the frontier the draw left.
    let expected = parse(&cli_data(&[
        "sample",
        "uniform",
        "--account",
        "1200",
        "--seed",
        "7",
        "--size",
        "2",
        "--book",
        &b,
        "--json",
    ]));
    for key in [
        "known_at",
        "population_count",
        "population_digest",
        "sample_digest",
        "selected",
    ] {
        assert_eq!(drawn[key], expected[key], "{key}: {text}");
    }
    assert_eq!(drawn["population_count"], json!(3), "{text}");

    let known_at = drawn["known_at"].as_u64().unwrap().to_string();
    let draw = json!({
        "method": "mus", "account": "1200", "seed": 7, "interval": "300.00 USD",
        "as_known_at": known_at,
    });
    let (error, text, _) = call_tool(&mut mcp, "fa_audit_sample", draw);
    assert!(!error, "{text}");
    let mus = parse(&text);
    // Every selected item audited at its book value: no misstatement, so the
    // upper limit is the basic precision, 300.00 x 3.00 at 95%.
    let items: Vec<JsonValue> = mus["selected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!({"item_id": row["item_id"], "audited": row["book_value"]}))
        .collect();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_audit_sample",
        json!({
            "method": "evaluate", "account": "1200", "seed": 7, "interval": "300.00 USD",
            "as_known_at": known_at, "confidence": 95, "audited": {"items": items},
        }),
    );
    assert!(!error, "{text}");
    let evaluated = parse(&text);
    assert_eq!(evaluated["sample_digest"], mus["sample_digest"], "{text}");
    assert_eq!(evaluated["misstatement_count"], json!(0), "{text}");
    assert_eq!(
        evaluated["upper_misstatement_limit"],
        json!("900.00 USD"),
        "{text}"
    );
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, session_start, "mcp-agent"),
        ["sample uniform", "sample mus", "sample evaluate"]
    );

    cli_data(&[
        "chart",
        "role",
        "1200",
        "receivable",
        "--book",
        &b,
        "--json",
    ]);
    let pin = head(&b).to_string();
    let mut audit = Mcp::start_with(&book, &["--cluster", "fa.audit"]);
    audit.discover();
    let fiscal = json!({
        "method": "mus", "population": "ar-open", "seed": 20260115,
        "interval": "300.00 USD", "as_known_at": pin, "period": "FY2026"
    });
    let (error, text, _) = call_tool(&mut audit, "fa_audit_sample", fiscal.clone());
    assert!(!error, "{text}");
    let reported = parse(&text);
    assert_eq!(reported[0]["selection"], "ar-open", "{text}");
    assert_eq!(reported[0]["population_count"], 3);
    assert_eq!(reported[1]["population_total"], "1050.00 USD");
    let mut altered = fiscal;
    altered["expect_population"] = json!("00".repeat(32));
    let (error, text, _) = call_tool(&mut audit, "fa_audit_sample", altered);
    assert!(error && !text.contains("population_count"), "{text}");
    assert_eq!(audit.finish(), 0);

    let mut forensics = Mcp::start_with(&book, &["--cluster", "fa.forensics"]);
    forensics.discover();
    for (tool, name) in [
        ("fa_forensics_jet", "jet"),
        ("fa_forensics_benford", "benford"),
    ] {
        let (error, text, _) = call_tool(
            &mut forensics,
            tool,
            json!({"known_at":pin,"period":"FY2026"}),
        );
        assert!(!error, "{text}");
        let batch = parse(&text);
        assert_eq!(batch[0]["scope_digest"], reported[0]["scope_digest"]);
        assert_eq!(
            batch[0]["population_count"],
            if name == "jet" { 3 } else { 6 }
        );
        assert_eq!(batch.as_array().unwrap().last().unwrap()["family"], name);
    }
    assert_eq!(forensics.finish(), 0);
}

/// fa-5c1: the query cluster runs the CLI's `fa query`. The same statement
/// at the same sequence returns the same rows, native statement and result
/// digest; the amount law refuses before anything runs.
#[test]
fn the_query_cluster_runs_the_clis_profile_statement() {
    let dir = tmp("query-gql");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book", "create", "--book", &b, "--name", "Query Co", "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","leaf":true,"unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    for (key, amount) in [("a", "100.00"), ("b", "250.00")] {
        let intent = dir.join(format!("{key}.json"));
        std::fs::write(
            &intent,
            format!(
                r#"{{"idempotency_key":"sale-{key}","effective_date":"2026-03-15","legs":[{{"side":"debit","account":"1200","amount":"{amount} USD"}},{{"side":"credit","account":"4000","amount":"{amount} USD"}}]}}"#
            ),
        )
        .unwrap();
        let intent = intent.display().to_string();
        cli_data(&[
            "post",
            "--intent",
            &intent,
            "--evidence",
            &oid,
            "--book",
            &b,
            "--json",
        ]);
    }
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let statement = "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code AS account, l.side AS side, COUNT(*) AS legs ORDER BY account FOR PERIOD 'FY2026-P03'";
    let summed = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code AS unit, l.side AS side, SUM(l.amount) AS total ORDER BY unit, side";
    let expected_sum = parse(&cli_data(&["query", summed, "--book", &b, "--json"]));

    let session_start = head(&b);
    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.query"]);
    mcp.discover();
    let (error, text, _) = call_tool(&mut mcp, "fa_query_gql", json!({"statement": statement}));
    assert!(
        !error,
        "a read-only Agent session queries the graph: {text}"
    );
    let rows = parse(&text);
    // fa-7dw: the query recorded its access receipt before it observed, so
    // the owner's CLI asks the same statement at the frontier it left.
    let expected = parse(&cli_data(&["query", statement, "--book", &b, "--json"]));
    for key in ["known_at", "native", "columns", "rows", "result_digest"] {
        assert_eq!(rows[key], expected[key], "{key}: {text}");
    }
    assert_eq!(
        rows["rows"],
        json!([["1200", 0, 2], ["4000", 1, 2]]),
        "{text}"
    );
    let (error, text, _) = call_tool(&mut mcp, "fa_query_gql", json!({"statement": summed}));
    assert!(!error, "{text}");
    let totals = parse(&text);
    assert_eq!(
        totals["rows"],
        json!([["USD", 0, "350"], ["USD", 1, "350"]]),
        "{text}"
    );
    assert_eq!(totals["rows"], expected_sum["rows"], "{text}");
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_query_gql",
        json!({"statement": "MATCH (l:Leg) RETURN SUM(l.amount) AS total"}),
    );
    assert!(error, "a sum across units is refused: {text}");
    let refused = structured_error(&text);
    assert_eq!(refused["refusal_id"], json!("FA-REF-189"), "{text}");
    assert_eq!(refused["exit"], json!(3), "{text}");
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&b, session_start, "mcp-agent"),
        ["query", "query"]
    );
}

/// fa-5c1/fa-0x0: an issued historical reader can ask the exact same native
/// query through CLI and MCP after HEAD has advanced. Neither transport turns
/// the pin into permission for current selectors, branch metadata or retained
/// artifact lookup, and current revocation still wins over historical access.
#[test]
fn historical_query_tokens_bind_cli_and_mcp_to_the_selected_snapshot() {
    let dir = tmp("query-historical-token");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Historical Query Co",
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    let pin = head(&b);
    let statement = format!("MATCH (p:Period) RETURN COUNT(*) AS periods AS KNOWN AT {pin}");
    let parse = |text: &str| -> JsonValue { fastmcp_rust::serde_json::from_str(text).unwrap() };
    let expected = parse(&cli_data(&["query", &statement, "--book", &b, "--json"]));
    let token = dir.join("historical-reader.token").display().to_string();
    let issued = parse(&cli_data(&[
        "capability",
        "issue",
        "--book",
        &b,
        "--holder",
        "historical-reader",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "produce",
        "--known-at-most",
        &pin.to_string(),
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "produce",
        "--json",
    ]));
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2027",
        "--book",
        &b,
        "--json",
    ]);
    let current = parse(&cli_data(&[
        "query",
        "MATCH (p:Period) RETURN COUNT(*) AS periods",
        "--book",
        &b,
        "--json",
    ]));
    assert_ne!(
        current["rows"], expected["rows"],
        "the protected graph changed"
    );
    let before_cli = head(&b);
    let direct = parse(&cli_data(&[
        "query", &statement, "--token", &token, "--book", &b, "--json",
    ]));
    assert_eq!(direct, expected, "the CLI binds the historical coordinate");
    assert_eq!(
        access_receipts_since(&b, before_cli, "historical-reader"),
        ["query"]
    );

    let session_start = head(&b);
    let mut mcp = Mcp::start_with(&book, &["--token", &token, "--cluster", "fa.query"]);
    mcp.discover();
    let (error, text, result) =
        call_tool(&mut mcp, "fa_query_gql", json!({"statement": statement}));
    assert!(!error, "explicit historical query: {text}");
    assert_eq!(parse(&text), expected);
    let envelope = parse(result["content"][1]["text"].as_str().unwrap());
    assert_eq!(envelope["coordinate"]["known_at"], json!(pin));
    assert_eq!(envelope["authority"]["principal"], "historical-reader");
    let after_read = head(&b);
    for forbidden in [
        "MATCH (p:Period) RETURN COUNT(*) AS periods".to_string(),
        "MATCH (p:Period) RETURN COUNT(*) AS periods AS KNOWN AT HEAD".to_string(),
        format!(
            "MATCH (p:Period) RETURN COUNT(*) AS periods AS KNOWN AT {}",
            pin + 1
        ),
        "MATCH (p:Period) RETURN COUNT(*) AS periods AS KNOWN AT '2026-03-15T12:00:00Z'"
            .to_string(),
        "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P03' AS ORIGINALLY REPORTED"
            .to_string(),
        "MATCH (p:Period) RETURN COUNT(*) AS periods AT BRANCH 'scenario:unreadable'".to_string(),
    ] {
        let (error, text, result) =
            call_tool(&mut mcp, "fa_query_gql", json!({"statement": forbidden}));
        assert!(error, "{forbidden}: {text}");
        assert_eq!(
            structured_error(&text)["refusal_id"],
            "FA-REF-011",
            "{text}"
        );
        assert_eq!(result["content"].as_array().unwrap().len(), 1);
        let (exit, refused) = cli(&[
            "query", &forbidden, "--token", &token, "--book", &b, "--json",
        ]);
        assert_eq!(exit, 7, "{refused}");
        let refused = parse(refused.trim());
        assert_eq!(refused["data"]["refusal_id"], "FA-REF-011");
        assert!(refused["book"].is_null(), "{refused}");
        assert!(refused["coordinate"].is_null(), "{refused}");
        assert_eq!(
            head(&b),
            after_read,
            "refused reads do not publish access receipts"
        );
    }
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_query_gql",
        json!({"statement": statement, "certify": true}),
    );
    assert!(error, "CLI certification retains at HEAD: {text}");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-011");
    let (exit, refused) = cli(&[
        "replay",
        "C:0000000000000000000000000000000000000000000000000000000000000000",
        "--token",
        &token,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(exit, 7, "{refused}");
    let refused = parse(refused.trim());
    assert_eq!(refused["data"]["refusal_id"], "FA-REF-011");
    assert!(refused["book"].is_null());
    assert!(refused["coordinate"].is_null());
    assert_eq!(
        access_receipts_since(&b, session_start, "historical-reader"),
        ["query"]
    );

    // A permitted historical attempt can still fail on data absent then.
    // Its failure envelope must never substitute today's HEAD for the pin.
    let missing_period =
        format!("MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2027-P03' AS KNOWN AT {pin}");
    let before_failed_read = head(&b);
    let (exit, failed) = cli(&[
        "query",
        &missing_period,
        "--token",
        &token,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(exit, 7, "{failed}");
    let failed = parse(failed.trim());
    assert_eq!(failed["data"]["refusal_id"], "FA-REF-021");
    assert_eq!(failed["coordinate"]["known_at"], json!(pin));
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_query_gql",
        json!({"statement": missing_period}),
    );
    assert!(
        error,
        "the period was created after the selected snapshot: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-021");
    assert_eq!(
        access_receipts_since(&b, before_failed_read, "historical-reader"),
        ["query", "query"]
    );

    cli_data(&[
        "capability",
        "revoke",
        "--book",
        &b,
        "--commitment",
        issued["commitment"].as_str().unwrap(),
        "--grant",
        "issue_capability",
        "--yes",
        "--json",
    ]);
    let revoked_head = head(&b);
    let (error, text, result) =
        call_tool(&mut mcp, "fa_query_gql", json!({"statement": statement}));
    assert!(
        error,
        "a past snapshot never resurrects revoked authority: {text}"
    );
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-023");
    assert_eq!(result["content"].as_array().unwrap().len(), 1);
    assert_eq!(head(&b), revoked_head);
    assert_eq!(mcp.finish(), 0);
}

/// fa-75j4: once a Revision case is Posted (on the host: its posting needs
/// restate), the fa.case cluster's read tool returns what the Post changed
/// in each affected statement, as `fa case diff <case> --statements`: March's
/// balance sheet and income statement and the February balance sheet that
/// opens March, each the CLI's own case_statement_basis and statement_diff
/// data. A show with statements is a usage error, not a silently ignored
/// switch.
#[test]
fn the_case_cluster_reads_a_posted_cases_statement_diffs_like_the_cli() {
    let dir = tmp("case-statements");
    let book = dir.join("book");
    let b = book.display().to_string();
    let ok = |args: &[&str]| -> String {
        let mut argv = args.to_vec();
        argv.extend(["--book", b.as_str(), "--json"]);
        let (code, out) = cli(&argv);
        assert_eq!(code, 0, "fa {}:\n{out}", argv.join(" "));
        out
    };
    let last = |out: &str| -> Json {
        let line = fa_cli::json::parse(out.lines().last().unwrap_or("")).expect("a robot line");
        line.get("data").cloned().unwrap_or(Json::Null)
    };
    let text_of = |data: &Json, key: &str| -> String {
        data.get(key)
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_string()
    };
    ok(&["book", "create", "--name", "Case Co"]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Office expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    ok(&["chart", "import", &chart.display().to_string()]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P03"]);
    let oid = source_document(&dir, &b);
    let expense = dir.join("expense.json");
    std::fs::write(
        &expense,
        r#"{"effective_date":"2026-03-16","idempotency_key":"exp","legs":[{"side":"debit","account":"6100","amount":"1000.00 USD"},{"side":"credit","account":"1000","amount":"1000.00 USD"}]}"#,
    )
    .unwrap();
    let target = text_of(
        &last(&ok(&[
            "post",
            "--intent",
            &expense.display().to_string(),
            "--evidence",
            &oid,
        ])),
        "vid",
    );
    ok(&[
        "period",
        "close",
        "FY2026-P03",
        "--reason",
        "Scheduled",
        "--yes",
    ]);
    ok(&[
        "case",
        "open",
        "--kind",
        "Revision",
        "--periods",
        "FY2026-P03",
        "--determined-on",
        "2026-04-02",
        "--authority",
        &oid,
    ]);
    ok(&["scenario", "fork", "revised", "--as", "analyst"]);
    let revision = dir.join("revision.json");
    std::fs::write(
        &revision,
        format!(
            r#"{{"class":"Revision","revises":"{target}","reason":"WrongAmount","idempotency_key":"rev","legs":[{{"side":"debit","account":"6100","amount":"20.00 USD"}},{{"side":"credit","account":"1000","amount":"20.00 USD"}}]}}"#
        ),
    )
    .unwrap();
    ok(&[
        "scenario",
        "run",
        "revised",
        "--intent",
        &revision.display().to_string(),
        "--as",
        "analyst",
        "--grant",
        "restate",
    ]);
    let rehearsal = dir.join("rehearsal.cert").display().to_string();
    ok(&[
        "scenario",
        "diff",
        "revised",
        "--period",
        "FY2026-P03",
        "--certificate-out",
        &rehearsal,
    ]);
    ok(&["case", "rehearse", "1", "--certificate", &rehearsal]);
    let digest = text_of(&last(&ok(&["case", "approve", "1", "--dry-run"])), "digest");
    let approve = |who: &str| {
        let key = dir.join(format!("{who}.signing-key")).display().to_string();
        let (kcode, kout) = cli(&["principal", "key", "new", "--out", &key]);
        assert_eq!(kcode, 0, "principal key new failed: {kout}");
        ok(&["principal", "key", "add", "--sign-key", &key, "--as", who]);
        text_of(
            &last(&ok(&[
                "approve",
                "--proposal",
                &digest,
                "--as",
                who,
                "--sign-key",
                &key,
            ])),
            "approval_vid",
        )
    };
    let (controller, auditor) = (approve("controller"), approve("auditor"));
    ok(&[
        "case",
        "approve",
        "1",
        "--approval",
        &controller,
        "--approval",
        &auditor,
    ]);
    ok(&["case", "post", "1"]);
    // Each statement is its comparison basis, then its diff (fa-0hs4.7).
    let lines: Vec<(String, Json)> = ok(&["case", "diff", "1", "--statements"])
        .lines()
        .map(|line| {
            let line = fa_cli::json::parse(line).expect("a robot line");
            let event = text_of(&line, "event");
            (event, line.get("data").cloned().unwrap_or(Json::Null))
        })
        .collect();
    let events: Vec<&str> = lines.iter().map(|(event, _)| event.as_str()).collect();
    assert_eq!(
        events,
        ["case_statement_basis", "statement_diff"].repeat(3),
        "{lines:?}"
    );
    let expected: Vec<Json> = lines.into_iter().map(|(_, data)| data).collect();

    let mut mcp = Mcp::start_with(&book, &["--cluster", "fa.case"]);
    mcp.discover();
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_case_read",
        json!({"action": "diff", "target": "1", "statements": true}),
    );
    assert!(
        !error,
        "an Agent session reads the posted case's statements: {text}"
    );
    let read: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let wire: Vec<JsonValue> = expected.iter().map(fa_mcp::dispatch::to_wire).collect();
    assert_eq!(read, JsonValue::Array(wire), "{text}");
    let names: Vec<&str> = read
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "balance-sheet",
            "balance-sheet",
            "income-statement",
            "income-statement",
            "balance-sheet",
            "balance-sheet"
        ]
    );
    let (error, text, _) = call_tool(
        &mut mcp,
        "fa_case_read",
        json!({"action": "show", "target": "1", "statements": true}),
    );
    assert!(error, "statements belong to the diff: {text}");
    assert_eq!(structured_error(&text)["exit"], json!(2), "{text}");
    assert_eq!(mcp.finish(), 0);
    log("fa.case: a posted Revision case's statement diffs over MCP equal the CLI's");
}

/// fa-6his, plan Appendix D: a tool error carries `data: {fix_hint,
/// suggested_tool_calls, available_options, refusal_id, refusal}`. For a
/// kernel refusal the object is the one the CLI emits for the same failing
/// request on the same book head, instance id included; a detector that
/// knows the admissible values names them in `available_options`.
#[test]
fn error_shape_matches_appendix_d() {
    let dir = tmp("appendix-d");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Appendix D Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"100","name":"Cash and equivalents","type":"Asset","leaf":false,"unit":"USD"},{"code":"1010","name":"Petty cash","type":"Asset","leaf":true,"unit":"USD","parent":"100"},{"code":"1100","name":"Money market fund","type":"Asset","leaf":true,"unit":"USD","parent":"100"},{"code":"6000","name":"Rent","type":"Expense","leaf":true,"unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let oid = source_document(&dir, &b);
    let unbalanced = json!({
        "idempotency_key": "unbalanced",
        "effective_date": "2026-03-15",
        "legs": [
            {"side": "debit", "account": "6000", "amount": "5.00 USD"},
            {"side": "credit", "account": "1010", "amount": "4.00 USD"}
        ]
    });
    let file = dir.join("unbalanced.json");
    std::fs::write(&file, unbalanced.to_string()).unwrap();
    let file = file.display().to_string();

    let before = head(&b);
    let mut mcp = Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    mcp.discover();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": unbalanced, "evidence": [oid]}),
    );
    assert!(is_error, "an unbalanced entry is refused: {text}");
    let e = structured_error(&text);
    // fa-7dw: the refusal instance id binds the coordinate it was issued at,
    // so the owner's CLI is refused at the frontier the session left.
    assert_eq!(
        access_receipts_since(&b, before, "operator"),
        ["chart list"]
    );
    let (code, stdout) = cli(&[
        "post",
        "--intent",
        &file,
        "--evidence",
        &oid,
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(code, 3, "{stdout}");
    let cli_line: JsonValue =
        fastmcp_rust::serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    let cli_refusal = cli_line["data"]["refusal"].clone();
    assert_eq!(cli_refusal["code"], json!("FA-REF-001"), "{stdout}");
    log(format!("appendix D refusal: {e}"));
    let data = &e["data"];
    assert_eq!(
        data["refusal"], cli_refusal,
        "the CLI's object, byte for byte: {e}"
    );
    assert_eq!(data["refusal_id"], cli_refusal["id"], "{e}");
    assert_eq!(
        e["refusal_id"],
        json!("FA-REF-001"),
        "the flat code stays: {e}"
    );
    assert_eq!(data["fix_hint"], e["fix_hint"], "{e}");
    assert_eq!(
        data["suggested_tool_calls"], e["suggested_tool_calls"],
        "{e}"
    );
    assert_eq!(data["available_options"], json!([]), "{e}");
    assert_eq!(data["refusal"]["where"]["gap"], json!("1.00 USD"), "{e}");
    assert_eq!(
        data["refusal"]["why"]["law"],
        json!("FA-INV-01.per-unit"),
        "{e}"
    );

    // The summary-account detector refuses before dispatch, naming the
    // leaves it would accept; a detector carries no refusal object.
    let mut summary = unbalanced.clone();
    summary["idempotency_key"] = json!("to-summary");
    summary["legs"][1] = json!({"side": "credit", "account": "100", "amount": "5.00 USD"});
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({"intent": summary, "evidence": [oid]}),
    );
    assert!(is_error, "{text}");
    let e = structured_error(&text);
    assert_eq!(e["detector"], json!("summary_account"), "{e}");
    assert_eq!(e["data"]["refusal"], JsonValue::Null, "{e}");
    assert_eq!(
        e["data"]["available_options"],
        json!(["1010", "1100"]),
        "{e}"
    );
    log("Appendix D: MCP error data carries the CLI's refusal object and the detector's options");
}

#[test]
fn fa_orient_next_offers_audit_program_matching_cli_next() {
    let dir = tmp("orient-next-eng");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Orient Eng Co",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"3000","name":"Capital","type":"Equity","unit":"USD"}]}"#,
    )
    .unwrap();
    let chart = chart.display().to_string();
    cli_data(&["chart", "import", &chart, "--book", &b, "--json"]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P01", "--book", &b, "--json"]);
    cli_data(&[
        "engagement",
        "open",
        "FY2026-inv",
        "--kind",
        "investigation",
        "--period",
        "FY2026-P01",
        "--overall",
        "50000.00 USD",
        "--performance",
        "37500.00 USD",
        "--clearly-trivial",
        "2500.00 USD",
        "--book",
        &b,
        "--json",
    ]);

    let (code, cli_stdout) = cli(&["next", "--book", &b, "--json"]);
    assert_eq!(code, 0, "{cli_stdout}");
    let cli_line: JsonValue =
        fastmcp_rust::serde_json::from_str(cli_stdout.lines().last().unwrap()).unwrap();
    let mut cli_steps = vec![(
        cli_line["data"]["command"].as_str().unwrap().to_string(),
        cli_line["data"]["why"].as_str().unwrap().to_string(),
    )];
    for action in cli_line["next_actions"].as_array().unwrap() {
        cli_steps.push((
            action["command"].as_str().unwrap().to_string(),
            action["why"].as_str().unwrap().to_string(),
        ));
    }

    let mut mcp = Mcp::start(&book);
    mcp.discover();
    let (is_error, text, result) = call_tool(&mut mcp, "fa_orient_next", json!({}));
    assert!(!is_error, "{text}");
    let mcp_data: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let mcp_env: JsonValue = fastmcp_rust::serde_json::from_str(
        result["content"][1]["text"].as_str().expect("envelope"),
    )
    .unwrap();
    let mut mcp_steps = vec![(
        mcp_data["command"].as_str().unwrap().to_string(),
        mcp_data["why"].as_str().unwrap().to_string(),
    )];
    for action in mcp_env["next_actions"].as_array().unwrap() {
        mcp_steps.push((
            action["command"].as_str().unwrap().to_string(),
            action["why"].as_str().unwrap().to_string(),
        ));
    }
    assert_eq!(mcp_steps, cli_steps, "fa_orient_next != fa next");
    assert!(
        mcp_steps.iter().any(|(c, _)| c == "fa jet --json"),
        "{mcp_steps:?}"
    );
    assert!(
        mcp_steps
            .iter()
            .any(|(c, _)| c == "fa procedure list --json"),
        "{mcp_steps:?}"
    );
    assert_eq!(mcp.finish(), 0);
}

#[test]
fn scoped_agent_draft_and_human_promotion_roundtrip() {
    let dir = tmp("scoped-agent-draft");
    let book = dir.join("book");
    let b = book.display().to_string();
    let created: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "Scoped Agent Draft MCP",
        "--json",
    ]))
    .unwrap();
    let book_hex = created["book_id"].as_str().unwrap();
    let book_id = fa::Id128(u128::from_str_radix(book_hex, 16).unwrap().to_be_bytes());

    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"5000","name":"Expense","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    cli_data(&["period", "open", "FY2026-P04", "--book", &b, "--json"]);
    let evidence = source_document(&dir, &b);

    let draft_name = "agent-q1-sales";
    let draft_branch_hex = fa::draft_branch(book_id, draft_name).to_hex();
    let agent_token = dir.join("scoped-agent.token");
    let agent_token_str = agent_token.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "scoped-mcp-agent",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "post",
        "--branch",
        &draft_branch_hex,
        "--account",
        "1000",
        "--account",
        "4000",
        "--period",
        "FY2026-P03",
        "--effective-through",
        "2026-03-31",
        "--out",
        &agent_token_str,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--book",
        &b,
        "--json",
    ]);

    let mut mcp = Mcp::start_with(
        &book,
        &["--cluster", "fa.draft", "--token", &agent_token_str],
    );
    mcp.discover();

    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "show", "name": draft_name}),
    );
    assert!(is_error, "the confined draft has yet to be opened: {text}");
    let missing = structured_error(&text);
    assert_eq!(missing["refusal_id"], "FA-REF-157");
    let calls = missing["suggested_tool_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1, "{missing}");
    assert_eq!(calls[0]["tool"], "fa_draft_manage");
    assert_eq!(
        calls[0]["arguments"],
        json!({"action": "new", "name": draft_name})
    );

    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "new", "name": draft_name}),
    );
    assert!(
        !is_error,
        "scoped Agent must open its confined draft: {text}"
    );

    // Out-of-scope account (5000) is refused prior to modifying the draft.
    let (is_error, err_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "draft": draft_name,
            "evidence": [evidence],
            "intent": {
                "class": "Original",
                "effective_date": "2026-03-15",
                "description": "Out-of-scope expense",
                "idempotency_key": "mcp-out-of-scope-acct",
                "legs": [
                    {"side": "debit", "account": "5000", "amount": "50.00 USD"},
                    {"side": "credit", "account": "1000", "amount": "50.00 USD"}
                ]
            }
        }),
    );
    assert!(is_error, "out-of-scope account must be refused: {err_text}");
    assert!(err_text.contains("FA-REF-011"), "{err_text}");

    // In-scope proposal (1000 / 4000 in FY2026-P03) succeeds.
    let (is_error, planned_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "draft": draft_name,
            "evidence": [evidence],
            "intent": {
                "class": "Original",
                "effective_date": "2026-03-15",
                "description": "In-scope March revenue",
                "idempotency_key": "mcp-in-scope-sale",
                "legs": [
                    {"side": "debit", "account": "1000", "amount": "125.00 USD"},
                    {"side": "credit", "account": "4000", "amount": "125.00 USD"}
                ]
            }
        }),
    );
    assert!(
        !is_error,
        "in-scope draft plan must succeed: {planned_text}"
    );
    let planned_json: JsonValue = fastmcp_rust::serde_json::from_str(&planned_text).unwrap();
    let planned_entry = planned_json["entry"].as_str().unwrap().to_string();

    let (is_error, shown_text, _) = call_tool(
        &mut mcp,
        "fa_draft_manage",
        json!({"action": "show", "name": draft_name}),
    );
    assert!(
        !is_error,
        "scoped Agent must inspect its confined draft: {shown_text}"
    );
    let shown_json: JsonValue = fastmcp_rust::serde_json::from_str(&shown_text).unwrap();
    assert_eq!(shown_json["intents"].as_array().unwrap().len(), 1);
    assert_eq!(mcp.finish(), 0);

    // Narrow Human promoter missing account 4000 fails closed on trunk promotion.
    let narrow_token = dir.join("narrow-promoter.token");
    let narrow_token_str = narrow_token.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "narrow-controller",
        "--profile",
        "approver",
        "--op",
        "read",
        "--op",
        "approve",
        "--account",
        "1000",
        "--account",
        "5000",
        "--period",
        "FY2026-P03",
        "--out",
        &narrow_token_str,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    let (exit_code, narrow_out) = cli(&[
        "--token",
        &narrow_token_str,
        "draft",
        "promote",
        draft_name,
        "--yes",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(exit_code, 7, "{narrow_out}");
    assert!(narrow_out.contains("FA-REF-011"), "{narrow_out}");

    // Covering Human promoter promotes cleanly to trunk.
    let covering_token = dir.join("covering-promoter.token");
    let covering_token_str = covering_token.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "covering-controller",
        "--profile",
        "approver",
        "--op",
        "read",
        "--op",
        "approve",
        "--account",
        "1000",
        "--account",
        "4000",
        "--period",
        "FY2026-P03",
        "--out",
        &covering_token_str,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    let promoted: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "--token",
        &covering_token_str,
        "draft",
        "promote",
        draft_name,
        "--yes",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    assert_eq!(promoted["entries"], json!([planned_entry]));

    let mut mcp = Mcp::start_with(
        &book,
        &["--cluster", "fa.draft", "--token", &agent_token_str],
    );
    mcp.discover();
    let (is_error, text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "draft": draft_name,
            "evidence": [evidence],
            "intent": {
                "class": "Original",
                "effective_date": "2026-03-15",
                "description": "Revenue after draft promotion",
                "idempotency_key": "mcp-sale-after-promotion",
                "legs": [
                    {"side": "debit", "account": "1000", "amount": "1.00 USD"},
                    {"side": "credit", "account": "4000", "amount": "1.00 USD"}
                ]
            }
        }),
    );
    assert!(is_error, "a promoted draft is closed: {text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-158");
    assert!(
        refusal["fix_hint"]
            .as_str()
            .unwrap()
            .contains("obtain a capability for a new draft"),
        "{refusal}"
    );
    assert_eq!(refusal["suggested_tool_calls"], json!([]), "{refusal}");
    assert_eq!(mcp.finish(), 0);
}

#[test]
fn fa_book_principal_exposes_bitemporal_metadata_and_enforces_token_pins() {
    let dir = tmp("book-principal");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--name",
        "Principal MCP",
        "--book",
        &b,
        "--json",
    ]);

    // 1. Unregistered principal matches CLI output byte-for-byte over MCP stdio.
    let mut mcp = Mcp::start_with(&book, &["--principal", "reader", "--grant", "read"]);
    mcp.discover();
    let (is_error, missing_text, _) = call_tool(
        &mut mcp,
        "fa_book_principal",
        json!({"name": "claude-worker"}),
    );
    assert!(!is_error, "{missing_text}");
    let cli_missing = cli_data(&[
        "principal",
        "show",
        "--name",
        "claude-worker",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(missing_text, cli_missing);
    let missing_json: JsonValue = fastmcp_rust::serde_json::from_str(&missing_text).unwrap();
    assert_eq!(missing_json["found"], json!(false));

    // 2. Register gen-0 agent principal and verify live MCP parity.
    let reg0: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "principal",
        "register",
        "--name",
        "claude-worker",
        "--kind",
        "agent",
        "--program",
        "claude-code",
        "--model-family",
        "anthropic-claude-4",
        "--generation",
        "0",
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let seq0 = reg0["recorded_at"].as_u64().expect("gen-0 recorded_at");

    let (is_error, show0_text, _) = call_tool(
        &mut mcp,
        "fa_book_principal",
        json!({"name": "claude-worker"}),
    );
    assert!(!is_error, "{show0_text}");
    let cli_show0 = cli_data(&[
        "principal",
        "show",
        "--name",
        "claude-worker",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(show0_text, cli_show0);
    let show0_json: JsonValue = fastmcp_rust::serde_json::from_str(&show0_text).unwrap();
    assert_eq!(show0_json["found"], json!(true));
    assert_eq!(show0_json["kind"], json!("agent"));
    assert_eq!(show0_json["model_family"], json!("anthropic-claude-4"));
    assert_eq!(show0_json["generation"], json!(0));

    // 3. Rotate to gen-1 with a distinct model_family; verify HEAD, historical,
    //    and beyond-head coordinate refusal.
    cli_data(&[
        "principal",
        "register",
        "--name",
        "claude-worker",
        "--kind",
        "agent",
        "--program",
        "codex-cli",
        "--model-family",
        "openai-gpt-5",
        "--generation",
        "1",
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--book",
        &b,
        "--json",
    ]);

    let (is_error, head_text, _) = call_tool(
        &mut mcp,
        "fa_book_principal",
        json!({"name": "claude-worker"}),
    );
    assert!(!is_error, "{head_text}");
    let head_json: JsonValue = fastmcp_rust::serde_json::from_str(&head_text).unwrap();
    assert_eq!(head_json["generation"], json!(1));
    assert_eq!(head_json["model_family"], json!("openai-gpt-5"));

    let seq0_str = seq0.to_string();
    let (is_error, hist_text, _) = call_tool(
        &mut mcp,
        "fa_book_principal",
        json!({"name": "claude-worker", "as_known_at": seq0_str}),
    );
    assert!(!is_error, "{hist_text}");
    let hist_json: JsonValue = fastmcp_rust::serde_json::from_str(&hist_text).unwrap();
    assert_eq!(hist_json["generation"], json!(0));
    assert_eq!(hist_json["model_family"], json!("anthropic-claude-4"));

    let future = (head(&b) + 50).to_string();
    let (is_error, future_text, _) = call_tool(
        &mut mcp,
        "fa_book_principal",
        json!({"name": "claude-worker", "as_known_at": future}),
    );
    assert!(
        is_error,
        "beyond-head principal read must refuse: {future_text}"
    );
    let future_refusal = structured_error(&future_text);
    assert_eq!(future_refusal["exit"], json!(3));
    assert_eq!(future_refusal["refusal_id"], json!("FA-REF-103"));
    assert_eq!(mcp.finish(), 0);

    // 4. Doctrine 8 over MCP stdio: an Auditor token pinned at seq0 can observe
    //    as_known_at = seq0 and is refused before observation at HEAD.
    let auditor_token = dir.join("auditor-pin.token");
    let auditor_token_str = auditor_token.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "auditor-mcp",
        "--profile",
        "human",
        "--op",
        "read",
        "--known-at-most",
        &seq0_str,
        "--out",
        &auditor_token_str,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        &b,
        "--json",
    ]);

    let mut pinned = Mcp::start_with(&book, &["--token", &auditor_token_str]);
    pinned.discover();
    let (is_error, pinned_ok, _) = call_tool(
        &mut pinned,
        "fa_book_principal",
        json!({"name": "claude-worker", "as_known_at": seq0_str}),
    );
    assert!(!is_error, "pinned auditor must read at seq0: {pinned_ok}");
    let pinned_json: JsonValue = fastmcp_rust::serde_json::from_str(&pinned_ok).unwrap();
    assert_eq!(pinned_json["generation"], json!(0));

    let (is_error, pinned_head, _) = call_tool(
        &mut pinned,
        "fa_book_principal",
        json!({"name": "claude-worker"}),
    );
    assert!(
        is_error,
        "pinned auditor must not observe HEAD over MCP: {pinned_head}"
    );
    let head_refusal = structured_error(&pinned_head);
    assert_eq!(head_refusal["exit"], json!(7));
    assert_eq!(head_refusal["refusal_id"], json!("FA-REF-011"));
    assert_eq!(pinned.finish(), 0);
}

#[test]
fn fa_notary_witness_policy_exposes_bitemporal_policy_and_enforces_token_pins() {
    let dir = tmp("notary-witness-policy");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--name",
        "Witness Policy MCP",
        "--book",
        &b,
        "--json",
    ]);

    let gen_pub = |name: &str| -> String {
        let path = dir.join(format!("{name}.key")).display().to_string();
        let data: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
            "checkpoint",
            "witness-key",
            "--out",
            &path,
            "--json",
        ]))
        .unwrap();
        data["public_key"].as_str().unwrap().to_string()
    };
    let w1_pub = gen_pub("w1");
    let w2_pub = gen_pub("w2");
    let w3_pub = gen_pub("w3");

    // 1. Before activation, fa_notary_witness_policy matches CLI byte-for-byte.
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.notary",
            "--principal",
            "reader",
            "--grant",
            "read",
        ],
    );
    mcp.discover();
    let (is_error, empty_text, _) = call_tool(&mut mcp, "fa_notary_witness_policy", json!({}));
    assert!(!is_error, "{empty_text}");
    let cli_empty = cli_data(&["checkpoint", "policy-show", "--book", &b, "--json"]);
    assert_eq!(empty_text, cli_empty);
    let empty_json: JsonValue = fastmcp_rust::serde_json::from_str(&empty_text).unwrap();
    assert_eq!(empty_json["found"], json!(false));

    // 2. Activate gen-0 (2-of-2: w1, w2) on host CLI; verify MCP parity.
    let s1 = format!("{w1_pub}:w1");
    let s2 = format!("{w2_pub}:w2");
    let s3 = format!("{w3_pub}:w3");
    let p0_path = dir.join("p0.plan").display().to_string();
    let plan0: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "checkpoint",
        "policy-set",
        "--witness",
        &s1,
        "--witness",
        &s2,
        "--quorum",
        "2",
        "--reason",
        "mcp gen0 quorum",
        "--dry-run",
        "--plan-out",
        &p0_path,
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let p0_digest = plan0["proposal_digest"].as_str().unwrap().to_string();
    let key_a = dir.join("approver-a.key").display().to_string();
    let key_b = dir.join("approver-b.key").display().to_string();
    for (who, key) in [("approver-a", &key_a), ("approver-b", &key_b)] {
        let (kcode, kout) = cli(&["principal", "key", "new", "--out", key]);
        assert_eq!(kcode, 0, "principal key new failed: {kout}");
        cli_data(&[
            "principal",
            "key",
            "add",
            "--sign-key",
            key,
            "--as",
            who,
            "--book",
            &b,
            "--json",
        ]);
    }
    let app0_a: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p0_digest,
        "--as",
        "approver-a",
        "--sign-key",
        &key_a,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let app0_b: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p0_digest,
        "--as",
        "approver-b",
        "--sign-key",
        &key_b,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let act0: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "checkpoint",
        "policy-set",
        "--plan",
        &p0_path,
        "--approval",
        app0_a["approval_vid"].as_str().unwrap(),
        "--approval",
        app0_b["approval_vid"].as_str().unwrap(),
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let seq0 = act0["recorded_at"].as_u64().expect("gen-0 recorded_at");

    let (is_error, show0_text, _) = call_tool(&mut mcp, "fa_notary_witness_policy", json!({}));
    assert!(!is_error, "{show0_text}");
    let cli_show0 = cli_data(&["checkpoint", "policy-show", "--book", &b, "--json"]);
    assert_eq!(show0_text, cli_show0);
    let show0_json: JsonValue = fastmcp_rust::serde_json::from_str(&show0_text).unwrap();
    assert_eq!(show0_json["found"], json!(true));
    assert_eq!(show0_json["generation"], json!(0));
    assert_eq!(show0_json["quorum"], json!(2));

    // 3. Rotate to gen-1 (2-of-2: w2, w3); verify HEAD, historical as_known_at,
    //    and beyond-head FA-REF-103 refusal.
    let p1_path = dir.join("p1.plan").display().to_string();
    let plan1: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "checkpoint",
        "policy-set",
        "--witness",
        &s2,
        "--witness",
        &s3,
        "--quorum",
        "2",
        "--reason",
        "mcp gen1 rotation",
        "--dry-run",
        "--plan-out",
        &p1_path,
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let p1_digest = plan1["proposal_digest"].as_str().unwrap().to_string();
    let app1_a: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p1_digest,
        "--as",
        "approver-a",
        "--sign-key",
        &key_a,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let app1_b: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p1_digest,
        "--as",
        "approver-b",
        "--sign-key",
        &key_b,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    cli_data(&[
        "checkpoint",
        "policy-set",
        "--plan",
        &p1_path,
        "--approval",
        app1_a["approval_vid"].as_str().unwrap(),
        "--approval",
        app1_b["approval_vid"].as_str().unwrap(),
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]);

    let (is_error, head_text, _) = call_tool(&mut mcp, "fa_notary_witness_policy", json!({}));
    assert!(!is_error, "{head_text}");
    let head_json: JsonValue = fastmcp_rust::serde_json::from_str(&head_text).unwrap();
    assert_eq!(head_json["generation"], json!(1));

    let seq0_str = seq0.to_string();
    let (is_error, hist_text, _) = call_tool(
        &mut mcp,
        "fa_notary_witness_policy",
        json!({"as_known_at": seq0_str}),
    );
    assert!(!is_error, "{hist_text}");
    let hist_json: JsonValue = fastmcp_rust::serde_json::from_str(&hist_text).unwrap();
    assert_eq!(hist_json["generation"], json!(0));

    let future = (head(&b) + 50).to_string();
    let (is_error, future_text, _) = call_tool(
        &mut mcp,
        "fa_notary_witness_policy",
        json!({"as_known_at": future}),
    );
    assert!(is_error, "beyond-head must refuse: {future_text}");
    let future_refusal = structured_error(&future_text);
    assert_eq!(future_refusal["exit"], json!(3));
    assert_eq!(future_refusal["refusal_id"], json!("FA-REF-103"));
    assert_eq!(mcp.finish(), 0);

    // 4. Doctrine 8 over MCP stdio: Auditor token pinned at seq0 reads at seq0
    //    and refuses pre-observation at HEAD (FA-REF-011).
    let auditor_token = dir.join("auditor-wp.token").display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "auditor-wp-mcp",
        "--profile",
        "human",
        "--op",
        "read",
        "--known-at-most",
        &seq0_str,
        "--out",
        &auditor_token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        &b,
        "--json",
    ]);

    let mut pinned = Mcp::start_with(
        &book,
        &["--cluster", "fa.notary", "--token", &auditor_token],
    );
    pinned.discover();
    let (is_error, pinned_ok, _) = call_tool(
        &mut pinned,
        "fa_notary_witness_policy",
        json!({"as_known_at": seq0_str}),
    );
    assert!(!is_error, "pinned auditor must read at seq0: {pinned_ok}");
    let pinned_json: JsonValue = fastmcp_rust::serde_json::from_str(&pinned_ok).unwrap();
    assert_eq!(pinned_json["generation"], json!(0));

    let (is_error, pinned_head, _) = call_tool(&mut pinned, "fa_notary_witness_policy", json!({}));
    assert!(
        is_error,
        "pinned auditor must not observe HEAD over MCP: {pinned_head}"
    );
    let head_refusal = structured_error(&pinned_head);
    assert_eq!(head_refusal["exit"], json!(7));
    assert_eq!(head_refusal["refusal_id"], json!("FA-REF-011"));
    assert_eq!(pinned.finish(), 0);
}

#[test]
fn fa_evidence_external_policy_exposes_bitemporal_posture_and_enforces_token_pins() {
    let dir = tmp("evidence-ext-policy");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--name",
        "External Evidence Policy MCP",
        "--book",
        &b,
        "--json",
    ]);

    let auth_file = dir.join("authority.txt");
    std::fs::write(&auth_file, b"Authority resolution for ByReferenceOnly.").unwrap();
    let auth_doc: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "add",
        &auth_file.display().to_string(),
        "--kind",
        "Contract",
        "--mime",
        "text/plain",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let authority_oid = auth_doc["oid"].as_str().unwrap().to_string();

    // 1. Default posture matches CLI byte-for-byte over MCP stdio.
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.evidence",
            "--principal",
            "reader",
            "--grant",
            "read",
        ],
    );
    mcp.discover();
    let (is_error, empty_text, _) = call_tool(&mut mcp, "fa_evidence_external_policy", json!({}));
    assert!(!is_error, "{empty_text}");
    let cli_empty = cli_data(&["document", "external-policy-show", "--book", &b, "--json"]);
    assert_eq!(empty_text, cli_empty);
    let empty_json: JsonValue = fastmcp_rust::serde_json::from_str(&empty_text).unwrap();
    assert_eq!(empty_json["found"], json!(false));
    assert_eq!(empty_json["effective_mode"], json!("RetainCanonicalBytes"));

    // 2. Activate gen-0 ByReferenceOnly on host CLI; verify MCP parity.
    let p0_path = dir.join("ext-p0.plan").display().to_string();
    let plan0: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "external-policy-set",
        "--mode",
        "ByReferenceOnly",
        "--authority",
        &authority_oid,
        "--reason",
        "mcp gen0 by-ref",
        "--dry-run",
        "--plan-out",
        &p0_path,
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let p0_digest = plan0["proposal_digest"].as_str().unwrap().to_string();
    let key_a = dir.join("approver-a.key").display().to_string();
    let key_b = dir.join("approver-b.key").display().to_string();
    for (who, key) in [("approver-a", &key_a), ("approver-b", &key_b)] {
        let (kcode, kout) = cli(&["principal", "key", "new", "--out", key]);
        assert_eq!(kcode, 0, "principal key new failed: {kout}");
        cli_data(&[
            "principal",
            "key",
            "add",
            "--sign-key",
            key,
            "--as",
            who,
            "--book",
            &b,
            "--json",
        ]);
    }
    let app0_a: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p0_digest,
        "--as",
        "approver-a",
        "--sign-key",
        &key_a,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let app0_b: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p0_digest,
        "--as",
        "approver-b",
        "--sign-key",
        &key_b,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let act0: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "external-policy-set",
        "--plan",
        &p0_path,
        "--approval",
        app0_a["approval_vid"].as_str().unwrap(),
        "--approval",
        app0_b["approval_vid"].as_str().unwrap(),
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let seq0 = act0["recorded_at"].as_u64().expect("gen-0 recorded_at");

    let (is_error, show0_text, _) = call_tool(&mut mcp, "fa_evidence_external_policy", json!({}));
    assert!(!is_error, "{show0_text}");
    let cli_show0 = cli_data(&["document", "external-policy-show", "--book", &b, "--json"]);
    assert_eq!(show0_text, cli_show0);
    let show0_json: JsonValue = fastmcp_rust::serde_json::from_str(&show0_text).unwrap();
    assert_eq!(show0_json["found"], json!(true));
    assert_eq!(show0_json["generation"], json!(0));
    assert_eq!(show0_json["effective_mode"], json!("ByReferenceOnly"));

    // 3. Restore RetainCanonicalBytes (gen-1); check HEAD, historical as_known_at,
    //    and beyond-head FA-REF-103 refusal.
    let p1_path = dir.join("ext-p1.plan").display().to_string();
    let plan1: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "external-policy-set",
        "--mode",
        "RetainCanonicalBytes",
        "--authority",
        &authority_oid,
        "--reason",
        "mcp gen1 restore",
        "--dry-run",
        "--plan-out",
        &p1_path,
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let p1_digest = plan1["proposal_digest"].as_str().unwrap().to_string();
    let app1_a: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p1_digest,
        "--as",
        "approver-a",
        "--sign-key",
        &key_a,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let app1_b: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "approve",
        "--proposal",
        &p1_digest,
        "--as",
        "approver-b",
        "--sign-key",
        &key_b,
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    cli_data(&[
        "document",
        "external-policy-set",
        "--plan",
        &p1_path,
        "--approval",
        app1_a["approval_vid"].as_str().unwrap(),
        "--approval",
        app1_b["approval_vid"].as_str().unwrap(),
        "--grant",
        "rule_change",
        "--as",
        "steward",
        "--book",
        &b,
        "--json",
    ]);

    let (is_error, head_text, _) = call_tool(&mut mcp, "fa_evidence_external_policy", json!({}));
    assert!(!is_error, "{head_text}");
    let head_json: JsonValue = fastmcp_rust::serde_json::from_str(&head_text).unwrap();
    assert_eq!(head_json["generation"], json!(1));
    assert_eq!(head_json["effective_mode"], json!("RetainCanonicalBytes"));

    let seq0_str = seq0.to_string();
    let (is_error, hist_text, _) = call_tool(
        &mut mcp,
        "fa_evidence_external_policy",
        json!({"as_known_at": seq0_str}),
    );
    assert!(!is_error, "{hist_text}");
    let hist_json: JsonValue = fastmcp_rust::serde_json::from_str(&hist_text).unwrap();
    assert_eq!(hist_json["generation"], json!(0));
    assert_eq!(hist_json["effective_mode"], json!("ByReferenceOnly"));

    let future = (head(&b) + 50).to_string();
    let (is_error, future_text, _) = call_tool(
        &mut mcp,
        "fa_evidence_external_policy",
        json!({"as_known_at": future}),
    );
    assert!(is_error, "beyond-head must refuse: {future_text}");
    let future_refusal = structured_error(&future_text);
    assert_eq!(future_refusal["exit"], json!(3));
    assert_eq!(future_refusal["refusal_id"], json!("FA-REF-103"));
    assert_eq!(mcp.finish(), 0);

    // 4. Doctrine 8 over MCP stdio: Auditor token pinned at seq0 reads at seq0
    //    and refuses pre-observation at HEAD (FA-REF-011).
    let auditor_token = dir.join("auditor-ext.token").display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "auditor-ext-mcp",
        "--profile",
        "human",
        "--op",
        "read",
        "--known-at-most",
        &seq0_str,
        "--out",
        &auditor_token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--book",
        &b,
        "--json",
    ]);

    let mut pinned = Mcp::start_with(
        &book,
        &["--cluster", "fa.evidence", "--token", &auditor_token],
    );
    pinned.discover();
    let (is_error, pinned_ok, _) = call_tool(
        &mut pinned,
        "fa_evidence_external_policy",
        json!({"as_known_at": seq0_str}),
    );
    assert!(!is_error, "pinned auditor must read at seq0: {pinned_ok}");
    let pinned_json: JsonValue = fastmcp_rust::serde_json::from_str(&pinned_ok).unwrap();
    assert_eq!(pinned_json["generation"], json!(0));

    let (is_error, pinned_head, _) =
        call_tool(&mut pinned, "fa_evidence_external_policy", json!({}));
    assert!(
        is_error,
        "pinned auditor must not observe HEAD over MCP: {pinned_head}"
    );
    let head_refusal = structured_error(&pinned_head);
    assert_eq!(head_refusal["exit"], json!(7));
    assert_eq!(head_refusal["refusal_id"], json!("FA-REF-011"));
    assert_eq!(pinned.finish(), 0);
}

#[test]
fn fa_notary_bundle_produces_privilege_safe_scenario_package_and_refuses_overstrong_claim() {
    let dir = tmp("mcp-scenario-package");
    let book = dir.join("book");
    let b = book.display().to_string();

    cli_data(&[
        "book",
        "create",
        "--name",
        "MCP Scenario Pkg",
        "--book",
        &b,
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"5900","name":"Private Executive Bonus","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);

    let mut assump_bytes = b"MCP-PRIVILEGED-CHUNK0-SENTINEL".to_vec();
    assump_bytes.resize(4096, b'A');
    assump_bytes.extend_from_slice(b"MCP-DISCLOSED-CHUNK1");
    let assump_path = dir.join("assump.txt");
    std::fs::write(&assump_path, &assump_bytes).unwrap();
    let assump_doc: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "add",
        &assump_path.display().to_string(),
        "--kind",
        "Memo",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let assump_oid = assump_doc["oid"].as_str().unwrap().to_string();

    let priv_intent = dir.join("priv.json");
    std::fs::write(
        &priv_intent,
        format!(
            r#"{{"effective_date":"2026-03-01","idempotency_key":"mcp-priv-1","description":"MCP-ADJACENT-SECRET","evidence":["{assump_oid}"],"legs":[{{"side":"debit","account":"5900","amount":"8888.00 USD"}},{{"side":"credit","account":"1000","amount":"8888.00 USD"}}]}}"#
        ),
    )
    .unwrap();
    cli_data(&[
        "post",
        "--intent",
        &priv_intent.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);

    cli_data(&[
        "scenario",
        "fork",
        "but-for-breach",
        "--from",
        "2026-03-10",
        "--evidence",
        &assump_oid,
        "--book",
        &b,
        "--json",
    ]);
    let scen_intent = dir.join("scen.json");
    std::fs::write(
        &scen_intent,
        format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"mcp-scen-1","description":"MCP-PLAN-SECRET","evidence":["{assump_oid}"],"legs":[{{"side":"debit","account":"1000","amount":"250.00 USD"}},{{"side":"credit","account":"4000","amount":"250.00 USD"}}]}}"#
        ),
    )
    .unwrap();
    cli_data(&[
        "scenario",
        "run",
        "but-for-breach",
        "--intent",
        &scen_intent.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    let checkpoint: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "checkpoint",
        "create",
        "--grant",
        "witness",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();

    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--cluster",
            "fa.notary",
            "--grant",
            "read",
            "--grant",
            "produce",
        ],
    );
    mcp.discover();

    // 1. Over-strong claim is refused over MCP stdio (FA-REF-126, exit 3).
    let (is_error, refused_text, _) = call_tool(
        &mut mcp,
        "fa_notary_bundle",
        json!({
            "scope": "scenario:but-for-breach",
            "redaction": "privileged-v2",
            "period": ["FY2026-P03"],
            "claim": "native-replay",
            "recipient": "mcp-recipient-1"
        }),
    );
    assert!(
        is_error,
        "native-replay under privileged-v2 must refuse: {refused_text}"
    );
    let refusal = structured_error(&refused_text);
    assert_eq!(refusal["exit"], json!(3));
    assert_eq!(refusal["refusal_id"], json!("FA-REF-126"));

    // 2. Host output paths are rejected by MCP.
    let (is_error, host_out_err, _) = call_tool(
        &mut mcp,
        "fa_notary_bundle",
        json!({
            "scope": "scenario:but-for-breach",
            "redaction": "privileged-v2",
            "period": ["FY2026-P03"],
            "claim": "conditional-arithmetic",
            "request_out": "/tmp/forbidden.req"
        }),
    );
    assert!(
        is_error,
        "host file output must be rejected over MCP: {host_out_err}"
    );

    // 3. Explicit conditional-arithmetic succeeds inline over MCP, contains zero
    //    concealed sentinels, and verifies independently with fa-verify.
    let (is_error, ok_text, _) = call_tool(
        &mut mcp,
        "fa_notary_bundle",
        json!({
            "scope": "scenario:but-for-breach",
            "redaction": "privileged-v2",
            "period": ["FY2026-P03"],
            "claim": "conditional-arithmetic",
            "recipient": "mcp-recipient-1"
        }),
    );
    assert!(
        !is_error,
        "conditional-arithmetic MCP bundle failed: {ok_text}"
    );
    assert!(!ok_text.contains("MCP-PRIVILEGED-CHUNK0-SENTINEL"));
    assert!(!ok_text.contains("MCP-ADJACENT-SECRET"));
    assert!(!ok_text.contains("MCP-PLAN-SECRET"));
    assert!(!ok_text.contains("Private Executive Bonus"));

    let produced: JsonValue = fastmcp_rust::serde_json::from_str(&ok_text).unwrap();
    assert_eq!(produced["scope"], json!("scenario:but-for-breach"));
    assert_eq!(produced["policy_name"], json!("privileged-v2"));
    assert_eq!(produced["claim"], json!("conditional_arithmetic"));
    assert_eq!(produced["recipient"], json!("mcp-recipient-1"));

    let unhex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let pkg_bytes = unhex(produced["bytes"].as_str().unwrap());
    let rec_bytes = unhex(produced["receipt"].as_str().unwrap());
    let req_bytes = unhex(produced["request_bytes"].as_str().unwrap());
    // The inline artifacts are hex strings. Check the actual disclosure bytes.
    for bytes in [&pkg_bytes, &rec_bytes, &req_bytes] {
        for hidden in [
            "MCP-PRIVILEGED-CHUNK0-SENTINEL",
            "MCP-ADJACENT-SECRET",
            "MCP-PLAN-SECRET",
            "Private Executive Bonus",
        ] {
            assert!(!bytes.windows(hidden.len()).any(|w| w == hidden.as_bytes()));
        }
    }
    let disclosed = b"MCP-DISCLOSED-CHUNK1";
    assert!(pkg_bytes.windows(disclosed.len()).any(|w| w == disclosed));
    assert_eq!(produced["checkpoint_public_key"], checkpoint["public_key"]);
    let key: [u8; 32] = unhex(checkpoint["public_key"].as_str().unwrap())
        .try_into()
        .unwrap();
    let req = fa_verify::scenario_package::ScenarioPackageRequest::decode(&req_bytes).unwrap();
    let verified = fa_verify::scenario_package::verify_scenario_package_expected(
        &pkg_bytes,
        &[key],
        None,
        Some(&rec_bytes),
        &req,
        None,
        None,
    )
    .expect("MCP inline scenario package must verify offline");
    assert_eq!(verified.claim, "conditional_arithmetic");
    assert_eq!(verified.recipient_id, "mcp-recipient-1");
    assert_eq!(
        verified
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .delta,
        25_000
    );
    assert_eq!(mcp.finish(), 0);
}

#[test]
fn unit_evolution_add_version_date_resolved_post_and_spanning_tb_over_mcp() {
    let dir = tmp("mcp-unit-evolution");
    let book = dir.join("book");
    let b = book.display().to_string();

    cli_data(&[
        "book",
        "create",
        "--name",
        "MCP Unit Evolution Co",
        "--book",
        &b,
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"EUR"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"EUR"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        &chart.display().to_string(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    cli_data(&["period", "open", "FY2026-P04", "--book", &b, "--json"]);

    let ev_path = dir.join("invoice.txt");
    std::fs::write(&ev_path, b"MCP unit evolution supporting invoice").unwrap();
    let ev_doc: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "document",
        "add",
        &ev_path.display().to_string(),
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    let ev_oid = format!("D:{}", ev_doc["oid"].as_str().unwrap());

    // 1. An MCP session lacking schema_change MUST be refused on unit add with
    //    exit 7 and leave the book head unchanged.
    let head_before = head(&b);
    let mut reader = Mcp::start_with(&book, &["--cluster", "fa.registry", "--grant", "read"]);
    reader.discover();
    let (is_error, denied_text, _) = call_tool(
        &mut reader,
        "fa_registry_unit",
        json!({
            "action": "add",
            "code": "XAU",
            "scale": "6",
            "kind": "commodity",
            "key": "mcp-denied-xau"
        }),
    );
    assert!(
        is_error,
        "read-only session must not add unit: {denied_text}"
    );
    let denied = structured_error(&denied_text);
    assert_eq!(denied["exit"], json!(7), "{denied}");
    assert_eq!(head(&b), head_before);
    assert_eq!(reader.finish(), 0);

    // 2. MCP enforces the preparer session ceiling: even an issued Controller
    //    token carrying `schema_change` MUST be refused at server launch (exit 7).
    let token_path = dir.join("controller.token");
    let t = token_path.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--book",
        &b,
        "--holder",
        "controller-1",
        "--profile",
        "controller",
        "--op",
        "read",
        "--op",
        "post",
        "--op",
        "schema_change",
        "--out",
        &t,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "schema_change",
        "--json",
    ]);
    let ceiling_refusal = Command::new(env!("CARGO_BIN_EXE_fa-mcp"))
        .args(["--book", &b, "--token", &t, "--cluster", "fa.registry"])
        .env_remove("FA_BOOK")
        .stdin(Stdio::null())
        .output()
        .expect("run fa-mcp with schema_change token");
    assert_eq!(
        ceiling_refusal.status.code(),
        Some(7),
        "{ceiling_refusal:?}"
    );
    assert!(
        String::from_utf8_lossy(&ceiling_refusal.stderr).contains("schema_change"),
        "{ceiling_refusal:?}"
    );

    // 3. The host Controller records `unit add XAU` and `unit version EUR`
    //    (non-base currency on a USD book; scale 2 -> 4 effective 2026-04-01).
    let added: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "unit",
        "add",
        "XAU",
        "--scale",
        "6",
        "--kind",
        "commodity",
        "--key",
        "host-add-xau",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    assert_eq!(added["unit"]["code"], json!("XAU"), "{added}");
    assert_eq!(added["unit"]["scale"], json!(6), "{added}");

    let versioned: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
        "unit",
        "version",
        "EUR",
        "--scale",
        "4",
        "--effective-from",
        "2026-04-01",
        "--law",
        "ExactPowerOfTen",
        "--key",
        "host-ver-eur-v1",
        "--book",
        &b,
        "--json",
    ]))
    .unwrap();
    assert_eq!(versioned["unit"]["code"], json!("EUR"), "{versioned}");
    assert_eq!(versioned["unit"]["version"], json!(1), "{versioned}");
    assert_eq!(versioned["unit"]["scale"], json!(4), "{versioned}");
    assert_eq!(
        versioned["cutover"]["law"],
        json!("ExactPowerOfTen"),
        "{versioned}"
    );

    // The day's rate names the bare euro too: the version in force that day.
    let spot = |as_of: &str| {
        let quote = dir.join(format!("rate-{as_of}.json"));
        let terms = json!({
            "base_unit": "USD",
            "quote_unit": "EUR",
            "rate_num": "11",
            "rate_den": "10",
            "rounding": "HalfEven",
            "as_of": as_of,
            "retrieved_at_ns": 1_773_964_800_000_000_000_u64,
            "purpose": "spot_close",
            "source": "ECB reference rate"
        });
        std::fs::write(&quote, terms.to_string()).unwrap();
        let retained: JsonValue = fastmcp_rust::serde_json::from_str(&cli_data(&[
            "fx",
            "rate",
            "add",
            "--from-json",
            &quote.display().to_string(),
            "--book",
            &b,
            "--json",
        ]))
        .unwrap();
        let rate = format!("D:{}", retained["oid"].as_str().unwrap());
        json!({"law": "SpotClose", "rates": [rate]})
    };
    let (march_value, april_value) = (spot("2026-03-20"), spot("2026-04-05"));

    // 4. A Preparer MCP session with read + post inspects the journaled units
    //    and cutovers via `fa_registry_unit list`, posts pre/post-cutover bare
    //    "EUR" entries, hits FA-REF-214 on explicit superseded EUR@v0, and
    //    reads the exact spanning trial balance over MCP stdio.
    let mut mcp = Mcp::start_with(
        &book,
        &[
            "--profile",
            "preparer",
            "--principal",
            "operator",
            "--cluster",
            "fa.registry",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    mcp.discover();

    let (is_error, list_text, _) =
        call_tool(&mut mcp, "fa_registry_unit", json!({"action": "list"}));
    assert!(!is_error, "fa_registry_unit list failed: {list_text}");
    let listed: JsonValue = fastmcp_rust::serde_json::from_str(&list_text).unwrap();
    assert_eq!(listed["cutovers"].as_array().unwrap().len(), 1, "{listed}");
    assert!(
        listed["units"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["code"] == json!("XAU") && u["scale"] == json!(6)),
        "{listed}"
    );
    assert!(
        listed["units"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["code"] == json!("EUR")
                && u["version"] == json!(1)
                && u["scale"] == json!(4)),
        "{listed}"
    );

    // Pre-cutover bare "EUR" resolves to EUR@v0.
    let (is_error, mar_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": {
                "effective_date": "2026-03-20",
                "idempotency_key": "mcp-mar-eur",
                "description": "March bare EUR over MCP",
                "legs": [
                    {"side": "debit", "account": "1000", "amount": "100.00 EUR"},
                    {"side": "credit", "account": "4000", "amount": "100.00 EUR"}
                ],
                "fx": march_value
            },
            "evidence": [ev_oid]
        }),
    );
    assert!(!is_error, "March bare EUR post over MCP failed: {mar_text}");

    // Post-cutover bare "EUR" resolves to EUR@v1 (4 decimal places).
    let (is_error, apr_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": {
                "effective_date": "2026-04-05",
                "idempotency_key": "mcp-apr-eur",
                "description": "April bare 4dp EUR over MCP",
                "legs": [
                    {"side": "debit", "account": "1000", "amount": "50.1234 EUR"},
                    {"side": "credit", "account": "4000", "amount": "50.1234 EUR"}
                ],
                "fx": april_value
            },
            "evidence": [ev_oid]
        }),
    );
    assert!(
        !is_error,
        "April bare 4dp EUR post over MCP failed: {apr_text}"
    );

    // Explicit EUR@v0 after cutover MUST be refused with FA-REF-214 (exit 3).
    let (is_error, ref_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": {
                "effective_date": "2026-04-10",
                "idempotency_key": "mcp-apr-v0-refused",
                "description": "Superseded EUR@v0 after cutover",
                "legs": [
                    {"side": "debit", "account": "1000", "amount": "10.00 EUR@v0"},
                    {"side": "credit", "account": "4000", "amount": "10.00 EUR@v0"}
                ]
            },
            "evidence": [ev_oid]
        }),
    );
    assert!(
        is_error,
        "explicit EUR@v0 post-cutover must refuse: {ref_text}"
    );
    let refusal = structured_error(&ref_text);
    assert_eq!(refusal["exit"], json!(3), "{refusal}");
    assert_eq!(refusal["refusal_id"], json!("FA-REF-214"), "{refusal}");

    // Spanning Trial Balance folds March EUR@v0 + April EUR@v1 into exact EUR@v1.
    let (is_error, tb_text, _) = call_tool(
        &mut mcp,
        "fa_read_trial_balance",
        json!({"as_of": "2026-04-30"}),
    );
    assert!(
        !is_error,
        "spanning fa_read_trial_balance failed: {tb_text}"
    );
    let tb: JsonValue = fastmcp_rust::serde_json::from_str(&tb_text).unwrap();
    let rows = tb["rows"].as_array().unwrap();
    let cash = rows.iter().find(|r| r["code"] == json!("1000")).unwrap();
    let rev = rows.iter().find(|r| r["code"] == json!("4000")).unwrap();
    assert_eq!(cash["debits"], json!("150.1234 EUR@v1"), "{tb}");
    assert_eq!(rev["credits"], json!("150.1234 EUR@v1"), "{tb}");
    let conversions = tb["unit_conversions"].as_array().unwrap();
    assert_eq!(conversions.len(), 1, "{tb}");
    assert_eq!(conversions[0]["law"], json!("ExactPowerOfTen"), "{tb}");
    assert_eq!(conversions[0]["factor"], json!("100"), "{tb}");
    assert_eq!(mcp.finish(), 0);
}

#[test]
fn agent_cannot_self_certify_connector_evidence() {
    let dir = tmp("mcp-r8zg16-connector");
    let book = dir.join("book");
    let b = book.display().to_string();
    cli_data(&[
        "book",
        "create",
        "--book",
        &b,
        "--name",
        "MCP Connector Gate",
        "--json",
    ]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6100","name":"Rent","type":"Expense","unit":"USD"}]}"#,
    )
    .unwrap();
    cli_data(&[
        "chart",
        "import",
        chart.to_str().unwrap(),
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    cli_data(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);

    let mut mcp = Mcp::start_with(
        &book,
        &["--cluster", "fa.evidence", "--principal", "agent-uploader"],
    );
    mcp.discover();

    // 1. Agent attempting to self-certify Connector grade via MCP refuses FA-REF-084.
    let (err, refused_text, _) = call_tool(
        &mut mcp,
        "fa_evidence_import_document",
        json!({
            "text": "INVOICE 999 self-asserted over MCP",
            "kind": "Invoice",
            "mime": "text/plain",
            "connector": "fa-import:1",
            "transcript": "x"
        }),
    );
    assert!(
        err,
        "agent Connector upload over MCP must fail closed: {refused_text}"
    );
    let refused = structured_error(&refused_text);
    assert_eq!(refused["refusal_id"], json!("FA-REF-084"), "{refused}");
    assert_eq!(refused["exit"], json!(3), "{refused}");

    // 2. Uploading the same bytes honestly grades AgentUpload (self_sourced = true).
    let (err, uploaded_text, _) = call_tool(
        &mut mcp,
        "fa_evidence_import_document",
        json!({
            "text": "INVOICE 999 self-asserted over MCP",
            "kind": "Invoice",
            "mime": "text/plain"
        }),
    );
    assert!(!err, "honest agent upload must succeed: {uploaded_text}");
    let uploaded: JsonValue = fastmcp_rust::serde_json::from_str(&uploaded_text).unwrap();
    assert_eq!(uploaded["grade"], json!("AgentUpload"), "{uploaded}");
    assert_eq!(uploaded["self_sourced"], json!(true), "{uploaded}");
    let oid = uploaded["oid"].as_str().expect("oid").to_string();

    // 3. Rehearsing a post citing the unreviewed AgentUpload refuses FA-REF-086.
    let (err, pre_review_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": {
                "idempotency_key": "mcp-r8zg16-post",
                "class": "Original",
                "effective_date": "2026-03-15",
                "description": "Agent-uploaded invoice before review",
                "evidence": [oid],
                "legs": [
                    {"side": "debit", "account": "6100", "amount": "25.00 USD"},
                    {"side": "credit", "account": "1000", "amount": "25.00 USD"}
                ]
            },
            "dry_run": true
        }),
    );
    assert!(
        err,
        "unreviewed AgentUpload must still refuse FA-REF-086: {pre_review_text}"
    );
    let refused_post = structured_error(&pre_review_text);
    assert_eq!(
        refused_post["refusal_id"],
        json!("FA-REF-086"),
        "{refused_post}"
    );

    // 4. Independent Human Reviewed attestation then admits dry-run rehearsal.
    let (rev_code, rev_out) = cli(&[
        "document",
        "attest",
        "review",
        "--document",
        &oid,
        "--as",
        "human-reviewer",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    assert_eq!(rev_code, 0, "human review failed: {rev_out}");
    let (err, post_review_text, _) = call_tool(
        &mut mcp,
        "fa_post_post",
        json!({
            "intent": {
                "idempotency_key": "mcp-r8zg16-post",
                "class": "Original",
                "effective_date": "2026-03-15",
                "description": "Agent-uploaded invoice after human review",
                "evidence": [oid],
                "legs": [
                    {"side": "debit", "account": "6100", "amount": "25.00 USD"},
                    {"side": "credit", "account": "1000", "amount": "25.00 USD"}
                ]
            },
            "dry_run": true
        }),
    );
    assert!(
        !err,
        "reviewed AgentUpload must rehearse cleanly: {post_review_text}"
    );
    assert_eq!(mcp.finish(), 0);
}

/// fa-r8zg.38: an invoice someone already entered is not entered again by an
/// Agent, whatever key it chooses and whatever reason it gives. To enter it
/// beside the first is a person's decision: a bound Preparer, which an Agent
/// operates, is refused without an approval, and what an Agent drafts reaches
/// trunk only when a person promotes it.
#[test]
fn an_agent_cannot_post_a_known_duplicate_without_approval() {
    let dir = tmp("known-duplicate");
    let book = dir.join("book");
    let b = book.display().to_string();
    let owner = |args: &[&str]| -> JsonValue {
        let mut full = args.to_vec();
        full.extend(["--book", &b, "--json"]);
        fastmcp_rust::serde_json::from_str(&cli_data(&full)).unwrap()
    };
    owner(&["book", "create", "--name", "Known Duplicate MCP"]);
    let chart = dir.join("chart.json");
    std::fs::write(
        &chart,
        r#"{"accounts":[{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    )
    .unwrap();
    owner(&["chart", "import", chart.to_str().unwrap()]);
    owner(&["period", "create", "--fiscal-year", "2026"]);
    owner(&["period", "open", "FY2026-P03"]);
    let oid = source_document(&dir, &b);
    let intent = |key: &str, beside: Option<&str>| {
        let mut document = json!({"kind": "invoice", "number": "INV-7"});
        if let Some(first) = beside {
            document["in_addition_to"] = json!(first);
        }
        json!({
            "class": "Original", "effective_date": "2026-03-14",
            "description": "Hosting for March", "idempotency_key": key,
            "document": document,
            "legs": [
                {"side": "debit", "account": "1200", "amount": "100.00 USD"},
                {"side": "credit", "account": "4000", "amount": "100.00 USD"},
            ],
        })
    };
    let file = dir.join("first.json");
    std::fs::write(&file, intent("ann-inv-7", None).to_string()).unwrap();
    let posted = owner(&[
        "post",
        "--intent",
        file.to_str().unwrap(),
        "--evidence",
        &oid,
        "--as",
        "ann",
    ]);
    let first = posted["vid"].as_str().expect("the first entry").to_string();
    let rows = || owner(&["tb", "--period", "FY2026-P03"])["rows"].clone();
    let once = rows();

    let reason = "A second shipment under the same number";
    let mut preparer =
        Mcp::start_with(&book, &["--profile", "preparer", "--principal", "preparer"]);
    preparer.discover();
    for (what, arguments, expected) in [
        (
            "a similar entry stands",
            json!({"intent": intent("again-1", None), "evidence": [oid]}),
            "FA-REF-213",
        ),
        (
            "a reason never enters a number twice",
            json!({"intent": intent("again-2", None), "evidence": [oid], "allow_duplicate": reason}),
            "FA-REF-032",
        ),
        (
            "beside the first only with an approval",
            json!({"intent": intent("again-3", Some(&first)), "evidence": [oid], "allow_duplicate": reason}),
            "FA-REF-012",
        ),
    ] {
        let (error, text, _) = call_tool(&mut preparer, "fa_post_post", arguments);
        assert!(error, "{what}: {text}");
        let refusal = structured_error(&text);
        assert_eq!(refusal["refusal_id"], expected, "{what}: {text}");
        // An Agent runs what it is offered: only reads may be.
        for call in refusal["suggested_tool_calls"].as_array().unwrap() {
            let tool = call["tool"].as_str().unwrap();
            assert!(tool.starts_with("fa_read_"), "{what}: {text}");
        }
        assert_eq!(rows(), once, "{what}: nothing is posted");
    }
    assert_eq!(preparer.finish(), 0);

    let mut agent = Mcp::start_with(&book, &["--cluster", "fa.draft"]);
    agent.discover();
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_draft_manage",
        json!({"action": "new", "name": "second-shipment"}),
    );
    assert!(!error, "{text}");
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_post_post",
        json!({
            "intent": intent("agent-1", None), "evidence": [oid],
            "draft": "second-shipment", "allow_duplicate": reason,
        }),
    );
    assert!(error, "a known document is not drafted again: {text}");
    assert_eq!(structured_error(&text)["refusal_id"], "FA-REF-032");
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_post_post",
        json!({
            "intent": intent("agent-2", Some(&first)), "evidence": [oid],
            "draft": "second-shipment", "allow_duplicate": reason,
        }),
    );
    assert!(!error, "the Agent drafts the second shipment: {text}");
    let planned: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let second = planned["entry"]
        .as_str()
        .expect("the drafted entry")
        .to_string();
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_draft_manage",
        json!({"action": "promote", "name": "second-shipment"}),
    );
    assert!(error, "an Agent promotes nothing: {text}");
    assert_eq!(rows(), once, "a draft is not in the books");
    assert_eq!(agent.finish(), 0);

    owner(&[
        "draft",
        "promote",
        "second-shipment",
        "--as",
        "controller",
        "--yes",
    ]);
    let shown = owner(&["entry", "show", &second]);
    assert_eq!(shown["document"]["place"], "in_addition_to", "{shown}");
    assert_eq!(shown["document"]["place_entry"], first, "{shown}");
    let receivable = rows()
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["code"] == "1200")
        .cloned()
        .unwrap();
    assert_eq!(receivable["net"], "200.00 USD");
}

/// A sale and its mirror image, as an Agent would write the undoing by hand.
fn sale_and_mirror() -> (JsonValue, JsonValue) {
    let entry = |key: &str, cash: &str, revenue: &str| {
        json!({
            "effective_date": "2026-03-15", "idempotency_key": key,
            "legs": [
                {"side": cash, "account": "1000", "amount": "50.00 USD"},
                {"side": revenue, "account": "4000", "amount": "50.00 USD"},
            ],
        })
    };
    (
        entry("sale", "debit", "credit"),
        entry("undo-sale", "credit", "debit"),
    )
}

fn posted_vid(mcp: &mut Mcp, arguments: JsonValue) -> String {
    let (error, text, _) = call_tool(mcp, "fa_post_post", arguments);
    assert!(!error, "{text}");
    let posted: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    posted["vid"].as_str().expect("the entry").to_string()
}

/// fa-btfe: undoing an entry by hand would leave two unrelated entries. The
/// server refuses it, and the call it suggests records the reversal.
#[test]
fn a_bare_mirror_image_is_refused_and_its_suggested_reversal_runs() {
    let (_, book, b, evidence) = bank_preview_book("mirror-refused");
    let (sale, undo) = sale_and_mirror();
    let mut mcp = Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    mcp.discover();
    let vid = posted_vid(&mut mcp, json!({"intent": sale, "evidence": [evidence]}));

    let cash = || {
        let tb = cli_data(&["tb", "--period", "FY2026-P03", "--book", &b, "--json"]);
        let tb: JsonValue = fastmcp_rust::serde_json::from_str(&tb).unwrap();
        let rows = tb["rows"].as_array().expect("rows").clone();
        rows.iter().find(|row| row["code"] == "1000").unwrap()["net"].clone()
    };
    let mut respelled = undo.clone();
    for leg in respelled["legs"].as_array_mut().unwrap() {
        leg["amount"] = json!("50 USD");
    }
    let mut suggested = JsonValue::Null;
    for (what, arguments) in [
        ("no document", json!({"intent": undo})),
        (
            "the sale's own document",
            json!({"intent": undo, "evidence": [evidence]}),
        ),
        ("the amount spelled otherwise", json!({"intent": respelled})),
        (
            "in a batch",
            json!({"intent": {"idempotency_key": "several", "intents": [undo]}}),
        ),
    ] {
        let (error, text, _) = call_tool(&mut mcp, "fa_post_post", arguments);
        assert!(error, "{what}: {text}");
        let refusal = structured_error(&text);
        assert_eq!(refusal["refusal_id"], "FA-REF-006", "{what}: {text}");
        assert_eq!(refusal["detector"], "looks_like_reversal", "{what}: {text}");
        let fix = refusal["fix_hint"].as_str().unwrap();
        assert!(fix.contains(&format!("fa reverse {vid} ")), "{what}: {fix}");
        assert!(fix.contains("fa_evidence_import_document"), "{what}: {fix}");
        assert_eq!(cash(), "50.00 USD", "{what}: nothing is posted");
        suggested = refusal["suggested_tool_calls"][0].clone();
        assert_eq!(suggested["tool"], "fa_post_reverse", "{what}: {text}");
    }
    let (error, text, _) = call_tool(
        &mut mcp,
        suggested["tool"].as_str().unwrap(),
        suggested["arguments"].clone(),
    );
    assert!(!error, "the suggested call runs: {text}");
    let reversed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    assert_eq!(reversed["target"], json!(vid), "{text}");
    assert_eq!(cash(), "0.00 USD");
    assert_eq!(mcp.finish(), 0);
}

/// fa-btfe: a refund of the full amount is an entry of its own. The credit note
/// that shows it is all the caller needs.
#[test]
fn a_mirror_entry_citing_its_own_document_is_accepted() {
    let (dir, book, b, evidence) = bank_preview_book("mirror-accepted");
    let (sale, mut refund) = sale_and_mirror();
    refund["idempotency_key"] = json!("refund");
    let mut mcp = Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    mcp.discover();
    let sold = posted_vid(&mut mcp, json!({"intent": sale, "evidence": [evidence]}));

    let file = dir.join("credit-note.txt");
    std::fs::write(
        &file,
        "CREDIT NOTE 1: the sale of 15 March, refunded in full",
    )
    .unwrap();
    let note = cli_data(&[
        "document",
        "add",
        &file.display().to_string(),
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]);
    let note: JsonValue = fastmcp_rust::serde_json::from_str(&note).unwrap();
    let refunded = posted_vid(
        &mut mcp,
        json!({"intent": refund, "evidence": [note["oid"]]}),
    );
    assert_ne!(refunded, sold);
    let shown = cli_data(&["entry", "show", &refunded, "--book", &b, "--json"]);
    let shown: JsonValue = fastmcp_rust::serde_json::from_str(&shown).unwrap();
    assert_eq!(shown["supersedes"], json!([]), "{shown}");
    assert_eq!(mcp.finish(), 0);
}

/// fa-btfe: one bank statement can show a payment and its return, so the second
/// entry has no document of its own. The caller says why it is separate, and
/// either entry may then be sent again. The first one came from a plan.
#[test]
fn a_stated_reason_lets_a_mirror_entry_pass_and_repeats_are_answered() {
    let (_, book, _, evidence) = bank_preview_book("mirror-stated");
    let (sale, mut refund) = sale_and_mirror();
    refund["idempotency_key"] = json!("refund");
    let mut mcp = Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    mcp.discover();
    let sale = json!({"intent": sale, "evidence": [evidence]});
    let mut rehearsal = sale.clone();
    rehearsal["dry_run"] = json!(true);
    let (error, text, _) = call_tool(&mut mcp, "fa_post_post", rehearsal);
    assert!(!error, "{text}");
    let plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let commit = json!({"plan": plan["bytes"]});
    let (error, text, _) = call_tool(&mut mcp, "fa_post_commit_plan", commit);
    assert!(!error, "{text}");
    let committed: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let sold = committed["vid"].as_str().expect("the sale").to_string();

    let mut refund = json!({"intent": refund, "evidence": [evidence]});
    let (error, text, _) = call_tool(&mut mcp, "fa_post_post", refund.clone());
    assert!(error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-006", "{text}");
    let fix = refusal["fix_hint"].as_str().unwrap();
    assert!(fix.contains(&format!("fa reverse {sold} ")), "{fix}");
    assert!(fix.contains("`allow_duplicate`"), "{fix}");

    refund["allow_duplicate"] = json!("The customer was paid back the same day");
    let refunded = posted_vid(&mut mcp, refund.clone());
    assert_ne!(refunded, sold);
    assert_eq!(posted_vid(&mut mcp, sale), sold);
    assert_eq!(posted_vid(&mut mcp, refund.clone()), refunded);
    // The entry keeps the reason, so the same key without it is other content.
    refund.as_object_mut().unwrap().remove("allow_duplicate");
    let (error, text, _) = call_tool(&mut mcp, "fa_post_post", refund);
    assert!(error, "{text}");
    let refusal = structured_error(&text);
    assert_eq!(refusal["refusal_id"], "FA-REF-032", "{text}");
    let fix = refusal["fix_hint"].as_str().unwrap();
    assert!(fix.contains(&format!("fa entry show {refunded}")), "{fix}");
    assert_eq!(mcp.finish(), 0);
}

/// fa-btfe: a reversal or a replacement may be prepared as a plan or a review
/// first. Once it is committed, the reversed entry needs no undoing, and the
/// replacement is the one that must not be undone by hand.
#[test]
fn a_correction_committed_from_its_plan_or_review_is_remembered() {
    let (_, book, _, evidence) = bank_preview_book("mirror-corrected");
    let (sale, mut refund) = sale_and_mirror();
    let mut mcp = Mcp::start_with(&book, &["--profile", "preparer", "--principal", "operator"]);
    mcp.discover();
    let corrected_by_plan = |mcp: &mut Mcp, mut arguments: JsonValue| -> JsonValue {
        arguments["dry_run"] = json!(true);
        let (error, text, _) = call_tool(mcp, "fa_post_reverse", arguments);
        assert!(!error, "{text}");
        let plan: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
        let commit = json!({"plan": plan["bytes"]});
        let (error, text, _) = call_tool(mcp, "fa_post_commit_plan", commit);
        assert!(!error, "{text}");
        fastmcp_rust::serde_json::from_str(&text).unwrap()
    };
    let of = |amount: &str, entry: &JsonValue, key: &str| {
        let mut entry = entry.clone();
        entry["idempotency_key"] = json!(key);
        for leg in entry["legs"].as_array_mut().unwrap() {
            leg["amount"] = json!(amount);
        }
        entry
    };
    // Undoing the corrected refund by hand is refused in favour of `standing`.
    let refused_for = |mcp: &mut Mcp, undo: JsonValue, standing: &JsonValue| {
        let undo = json!({"intent": undo, "evidence": [evidence]});
        let (error, text, _) = call_tool(mcp, "fa_post_post", undo);
        assert!(error, "{text}");
        let refusal = structured_error(&text);
        assert_eq!(refusal["refusal_id"], "FA-REF-006", "{text}");
        let fix = refusal["fix_hint"].as_str().unwrap();
        let standing = standing.as_str().expect("the replacement");
        assert!(fix.contains(&format!("fa reverse {standing} ")), "{fix}");
    };

    let sold = posted_vid(&mut mcp, json!({"intent": sale, "evidence": [evidence]}));
    let reversal = json!({"vid": sold, "reason": "DataEntryError"});
    corrected_by_plan(&mut mcp, reversal);
    refund["idempotency_key"] = json!("refund");
    let refunded = posted_vid(&mut mcp, json!({"intent": refund, "evidence": [evidence]}));

    let mut correction = json!({"vid": refunded, "reason": "WrongAmount", "evidence": [evidence]});
    correction["replace_with"] = of("40.00 USD", &refund, "refund-corrected");
    let pair = corrected_by_plan(&mut mcp, correction.clone());
    let undo = of("40.00 USD", &sale, "undo-refund");
    refused_for(&mut mcp, undo, &pair["replacement"]);

    correction["vid"] = pair["replacement"].clone();
    correction["replace_with"] = of("30.00 USD", &refund, "refund-corrected-again");
    correction["review_only"] = json!(true);
    let (error, text, _) = call_tool(&mut mcp, "fa_post_reverse", correction);
    assert!(!error, "{text}");
    let review: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let restore = json!({"review": review["bytes"], "digest": review["review_digest"]});
    let (error, text, _) = call_tool(&mut mcp, "fa_post_reverse", restore);
    assert!(!error, "{text}");
    let pair: JsonValue = fastmcp_rust::serde_json::from_str(&text).unwrap();
    let undo = of("30.00 USD", &sale, "undo-refund-again");
    refused_for(&mut mcp, undo, &pair["replacement"]);
    assert_eq!(mcp.finish(), 0);
}
