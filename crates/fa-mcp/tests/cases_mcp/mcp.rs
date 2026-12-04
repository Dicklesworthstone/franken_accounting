//! In-process CLI front door, `fa-mcp` stdio test harness, run-variant token
//! redactor, and JSONL step logger for the MCP case runner (bead fa-yugf.33,
//! A15).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fa_oracles::cases::log::StepRecord;
use fa_oracles::cases::observe::Observation;
use fa_oracles::cases::render::ToolCallRecord;
use fastmcp_rust::{JsonValue, json};

const PROTOCOL: &str = "2026-07-28";
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(180);

/// Create a unique retained temporary directory under `std::env::temp_dir()`.
pub fn tmp(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fa-cases-mcp-{}-{name}-{n}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create {}: {e}", dir.display()),
        }
    }
}

/// Run the CLI front door in-process (`fa_cli::entry::fa`).
pub fn cli(args: &[String]) -> (u8, String) {
    let (code, out) = fa_cli::entry::fa(args, true);
    (code, out.stdout)
}

/// Run the CLI against `book`, parsing every robot envelope line.
pub fn cli_book(book: &Path, args: &[String]) -> (u8, String, Vec<Observation>) {
    let mut argv = vec!["--book".to_string(), book.display().to_string()];
    argv.extend(args.iter().cloned());
    let (code, stdout) = cli(&argv);
    let observations = Observation::from_stdout(&stdout).unwrap_or_default();
    (code, stdout, observations)
}

/// Run the CLI against `book` and assert exit 0.
pub fn cli_ok(book: &Path, args: &[String]) -> (String, Vec<Observation>) {
    let (code, stdout, observations) = cli_book(book, args);
    assert_eq!(code, 0, "fa {}:\n{stdout}", args.join(" "));
    (stdout, observations)
}

/// Return the book's current `known_at` frontier through the owner CLI (leaves
/// no `AccessEvent`, fa-7dw).
pub fn head(book: &Path) -> u64 {
    let args = vec!["book".into(), "info".into(), "--json".into()];
    let (stdout, _) = cli_ok(book, &args);
    let line: JsonValue = fastmcp_rust::serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("book info line ({e}): {stdout}"));
    line["coordinate"]["known_at"]
        .as_u64()
        .unwrap_or_else(|| panic!("book info known_at missing: {stdout}"))
}

/// Return the book's `book info` `data` object (entry/leg/account/period counts
/// and state; unaffected by fa-7dw `AccessEvent` reads, matching `e2e_stdio.rs`).
pub fn book_info_data(book: &Path) -> JsonValue {
    let args = vec!["book".into(), "info".into(), "--json".into()];
    let (stdout, _) = cli_ok(book, &args);
    let line: JsonValue = fastmcp_rust::serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("book info line ({e}): {stdout}"));
    line["data"].clone()
}

/// Replace run-variant 32+/64-hex VIds, OIDs, certificate IDs, and temp paths
/// with deterministic placeholders so `AGENT_WALKTHROUGH.md` and JSONL steps
/// are strictly run-invariant.
#[derive(Clone, Debug, Default)]
pub struct Redactor {
    /// Exact raw token -> placeholder (e.g. `<64-hex>` -> `$DOC_DOC-PH-P-1`).
    bindings: BTreeMap<String, String>,
    dynamic_counter: u64,
}

impl Redactor {
    pub fn bind(&mut self, raw: impl Into<String>, placeholder: impl Into<String>) {
        let raw = raw.into();
        if !raw.is_empty() {
            self.bindings.insert(raw, placeholder.into());
        }
    }

    /// Replace every bound token and any remaining 32+ hex run or `C:<hex>`
    /// certificate reference with a deterministic placeholder.
    pub fn redact_text(&mut self, input: &str) -> String {
        let mut out = input.to_string();
        let mut pairs: Vec<(&String, &String)> = self.bindings.iter().collect();
        pairs.sort_by(|(a, _), (b, _)| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for (raw, placeholder) in pairs {
            if out.contains(raw.as_str()) {
                out = out.replace(raw.as_str(), placeholder);
            }
        }
        // Scrub any remaining unbound `C:<hex>` or 32+ hex digest runs so lint
        // never sees a run-variant token.
        let mut scrubbed = String::with_capacity(out.len());
        let bytes = out.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if i + 2 < bytes.len() && bytes[i] == b'C' && bytes[i + 1] == b':' {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j - (i + 2) >= 16 {
                    let raw = &out[i..j];
                    let placeholder = self.bindings.get(raw).cloned().unwrap_or_else(|| {
                        self.dynamic_counter += 1;
                        let p = format!("$C_DYN_{}", self.dynamic_counter);
                        self.bindings.insert(raw.to_string(), p.clone());
                        p
                    });
                    scrubbed.push_str(&placeholder);
                    i = j;
                    continue;
                }
            }
            if bytes[i].is_ascii_hexdigit() {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j - i >= 32 {
                    let raw = &out[i..j];
                    let placeholder = self.bindings.get(raw).cloned().unwrap_or_else(|| {
                        self.dynamic_counter += 1;
                        let p = format!("$HEX_{}", self.dynamic_counter);
                        self.bindings.insert(raw.to_string(), p.clone());
                        p
                    });
                    scrubbed.push_str(&placeholder);
                    i = j;
                    continue;
                }
            }
            let ch = out[i..].chars().next().expect("valid utf-8 boundary");
            scrubbed.push(ch);
            i += ch.len_utf8();
        }
        scrubbed
    }

    pub fn redact_json(&mut self, value: &JsonValue) -> String {
        let canonical = canonical_json(value);
        self.redact_text(&canonical)
    }
}

/// Deterministic key-sorted JSON serialization for redacted MCP arguments.
pub fn canonical_json(value: &JsonValue) -> String {
    match value {
        JsonValue::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&fastmcp_rust::serde_json::to_string(k).expect("key json"));
                out.push(':');
                out.push_str(&canonical_json(&map[*k]));
            }
            out.push('}');
            out
        }
        JsonValue::Array(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        _ => value.to_string(),
    }
}

/// Real `fa-mcp` stdio server process driven over JSON-RPC 2.0.
pub struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<String>,
    next_id: u64,
}

impl Mcp {
    /// Agent template from plan §12.5 with all audit/forensics/findings/case/
    /// query/notary/draft clusters enabled.
    pub const AGENT_WALKTHROUGH_LAUNCH: &'static [&'static str] = &[
        "--cluster",
        "fa.forensics",
        "--cluster",
        "fa.findings",
        "--cluster",
        "fa.case",
        "--cluster",
        "fa.query",
        "--cluster",
        "fa.notary",
        "--cluster",
        "fa.draft",
        "--grant",
        "read",
        "--grant",
        "post",
        "--grant",
        "produce",
        "--grant",
        "verify",
    ];

    pub fn start_with(book: &Path, launch: &[&str]) -> Self {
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

    pub fn discover(&mut self) -> JsonValue {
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
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(text.as_bytes()).expect("write");
        stdin.write_all(b"\n").expect("write");
        stdin.flush().expect("flush");
    }

    fn request(&mut self, method: &str, mut params: JsonValue) -> JsonValue {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL,
            "io.modelcontextprotocol/clientCapabilities": {},
        });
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
            let v: JsonValue = fastmcp_rust::serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
            if v.get("id") == Some(&json!(id)) {
                return v;
            }
        }
    }

    pub fn result(&mut self, method: &str, params: JsonValue) -> JsonValue {
        let response = self.request(method, params);
        assert!(
            response.get("error").is_none(),
            "{method} failed: {response}"
        );
        assert_eq!(response["result"]["resultType"], "complete", "{response}");
        response["result"].clone()
    }

    pub fn finish(mut self) -> i32 {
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
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Invoke an MCP tool and return `(is_error, data_text, raw_result)`.
pub fn call_tool(mcp: &mut Mcp, name: &str, arguments: JsonValue) -> (bool, String, JsonValue) {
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

/// Parse and verify the structured error envelope emitted by `fa-mcp`.
pub fn structured_error(text: &str) -> JsonValue {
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

/// Accumulates JSONL step records (`verb = "mcp:<tool>"`) and walkthrough
/// [`ToolCallRecord`] entries across one MCP case run.
pub struct McpRecorder {
    pub case_id: String,
    pub variant: String,
    pub redactor: Redactor,
    pub steps: Vec<StepRecord>,
    pub calls: Vec<ToolCallRecord>,
    next_step: u64,
}

impl McpRecorder {
    pub fn new(case_id: &str, variant: &str, redactor: Redactor) -> Self {
        Self {
            case_id: case_id.to_string(),
            variant: variant.to_string(),
            redactor,
            steps: Vec::new(),
            calls: Vec::new(),
            next_step: 0,
        }
    }

    pub fn call(
        &mut self,
        mcp: &mut Mcp,
        section: &str,
        reference: &str,
        tool: &str,
        arguments: JsonValue,
        projection: Option<String>,
    ) -> (bool, String, JsonValue) {
        self.next_step += 1;
        let step_no = self.next_step;
        let redacted_args = self.redactor.redact_json(&arguments);
        let started = Instant::now();
        let (is_error, text, raw) = call_tool(mcp, tool, arguments);
        let elapsed_ms = i128::try_from(started.elapsed().as_millis()).unwrap_or(i128::MAX);
        let (exit, refusal_id, outcome) = if is_error {
            let err = structured_error(&text);
            let exit = err["exit"].as_i64().map(i128::from).unwrap_or(3);
            let refusal = err["refusal_id"].as_str().map(str::to_string);
            let detector = err.get("detector").and_then(JsonValue::as_str);
            let outcome = if let Some(d) = detector {
                format!("detector:{d}")
            } else if let Some(r) = refusal.as_deref() {
                format!("refused:{r}")
            } else {
                format!("error:exit={exit}")
            };
            (exit, refusal, outcome)
        } else {
            (0, None, "ok".to_string())
        };
        self.steps.push(StepRecord {
            case: self.case_id.clone(),
            book_variant: self.variant.clone(),
            branch_class: None,
            filler_variant: None,
            book_id: None,
            step: i128::from(step_no),
            reference: reference.to_string(),
            verb: format!("mcp:{tool}"),
            argv_redacted: vec![tool.to_string(), redacted_args.clone()],
            exit,
            refusal_id,
            finding_procedure: None,
            certificate_kind: None,
            elapsed_ms,
            binds: Vec::new(),
        });
        self.calls.push(ToolCallRecord {
            step: step_no,
            section: section.to_string(),
            tool: tool.to_string(),
            arguments_redacted: redacted_args,
            outcome,
            projection,
        });
        (is_error, text, raw)
    }

    /// Update the projection text of the most recently recorded call.
    pub fn set_last_projection(&mut self, projection: impl Into<String>) {
        if let Some(last) = self.calls.last_mut() {
            last.projection = Some(projection.into());
        }
    }

    /// Persist all JSONL step records to `path` and return `path`.
    pub fn write_log(&self, path: &Path) -> PathBuf {
        let mut content = String::new();
        for step in &self.steps {
            content.push_str(&step.to_line());
            content.push('\n');
        }
        std::fs::write(path, content).expect("write MCP case log");
        path.to_path_buf()
    }
}
