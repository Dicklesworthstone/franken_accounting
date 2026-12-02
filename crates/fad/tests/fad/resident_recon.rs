//! Acceptance test for fa-259c.1: resident daemon (`fad`) and hosted MCP
//! (`fa-mcp`) reconcile an anchored adjustment layer using an authenticated
//! portable parent report bundle without any access to the parent directory.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fa_cli::json::{Json, obj, parse, s};

use super::{fa, ok, tmp, write};

fn last_event(stdout: &str) -> Json {
    let line = stdout
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .expect("non-empty robot stdout");
    parse(line).expect("valid robot JSON")
}

fn data<'a>(event: &'a Json) -> &'a Json {
    event.get("data").expect("event data")
}

fn str_field<'a>(value: &'a Json, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("missing string field `{key}` in {value:?}"))
}

fn int_field(value: &Json, key: &str) -> i128 {
    match value.get(key) {
        Some(Json::Int(number)) => *number,
        _ => panic!("missing int field `{key}` in {value:?}"),
    }
}

struct ExportedParentPackage {
    book_id: String,
    known_at: i128,
    cert_digest: String,
    bundle_hex: String,
    receipt_hex: String,
    public_key_hex: String,
    signed_checkpoint_hex: String,
    statement_checkpoint_hex: String,
}

fn setup_primary_book(
    dir: &Path,
    name: &str,
    chart_json: &str,
) -> (std::path::PathBuf, String, String) {
    let book_dir = dir.join(name);
    let b = book_dir.display().to_string();
    ok(&["book", "create", "--book", &b, "--name", name, "--json"]);
    let chart = write(dir, &format!("{name}-chart.json"), chart_json);
    ok(&["chart", "import", &chart, "--book", &b, "--json"]);
    ok(&[
        "period",
        "create",
        "--fiscal-year",
        "2026",
        "--book",
        &b,
        "--json",
    ]);
    ok(&["period", "open", "FY2026-P02", "--book", &b, "--json"]);
    ok(&["period", "open", "FY2026-P03", "--book", &b, "--json"]);
    let doc_file = write(dir, &format!("{name}-source.txt"), "SOURCE MEMO");
    let added = last_event(&ok(&[
        "document",
        "add",
        &doc_file,
        "--kind",
        "Invoice",
        "--grade",
        "HumanUpload",
        "--book",
        &b,
        "--json",
    ]));
    let doc_oid = format!("D:{}", str_field(data(&added), "oid"));
    let info = last_event(&ok(&["book", "info", "--book", &b, "--json"]));
    let book_id = str_field(data(&info), "book_id").to_string();
    (book_dir, book_id, doc_oid)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).expect("utf8 hex");
        out.push(u8::from_str_radix(s, 16).expect("valid hex byte"));
    }
    out
}

fn export_tb_package(
    book_dir: &Path,
    book_id: &str,
    selector_args: &[&str],
) -> ExportedParentPackage {
    let b = book_dir.display().to_string();
    let mut tb_args = vec!["tb"];
    tb_args.extend_from_slice(selector_args);
    tb_args.extend(["--certify", "--book", &b, "--json"]);
    let tb_out = ok(&tb_args);
    let cert_event = tb_out
        .lines()
        .map(|l| parse(l).unwrap())
        .find(|e| e.get("event").and_then(Json::as_str) == Some("report_certificate"))
        .expect("report_certificate event");
    let cert_oid = format!("C:{}", str_field(data(&cert_event), "oid"));
    let cert_bytes = hex_decode(str_field(data(&cert_event), "bytes"));
    let cert = fa::ReportCertificate::decode(&cert_bytes).expect("decode parent ReportCertificate");
    let cert_digest = hex_encode(&cert.digest);
    let known_at = int_field(data(&cert_event), "known_at");
    assert_eq!(i128::from(cert.known_at.0), known_at);

    let cp_created = last_event(&ok(&[
        "checkpoint",
        "create",
        "--grant",
        "witness",
        "--book",
        &b,
        "--json",
    ]));
    let state_oid = str_field(data(&cp_created), "oid").to_string();

    let bundle_ev = last_event(&ok(&[
        "bundle",
        "produce",
        "--certificate",
        &cert_oid,
        "--state",
        &state_oid,
        "--grant",
        "produce",
        "--book",
        &b,
        "--json",
    ]));
    let bundle_hex = str_field(data(&bundle_ev), "bytes").to_string();
    let receipt_hex = str_field(data(&bundle_ev), "receipt").to_string();
    let public_key_hex = str_field(data(&bundle_ev), "checkpoint_public_key").to_string();

    let cp_ev = last_event(&ok(&[
        "proof",
        "signed-checkpoint",
        "--state",
        &state_oid,
        "--grant",
        "produce",
        "--book",
        &b,
        "--json",
    ]));
    let signed_checkpoint_hex = str_field(data(&cp_ev), "bytes").to_string();
    let statement_checkpoint_hex = str_field(data(&cp_ev), "checkpoint_bytes").to_string();

    ExportedParentPackage {
        book_id: book_id.to_string(),
        known_at,
        cert_digest,
        bundle_hex,
        receipt_hex,
        public_key_hex,
        signed_checkpoint_hex,
        statement_checkpoint_hex,
    }
}

#[test]
fn resident_recon_accepts_only_authenticated_anchored_parent() {
    let dir = tmp("resident-recon");
    let chart_json = r#"{
        "accounts": [
            {"code": "1000", "name": "Cash", "type": "Asset", "unit": "USD"},
            {"code": "4000", "name": "Revenue", "type": "Revenue", "unit": "USD"},
            {"code": "6000", "name": "Meals", "type": "Expense", "unit": "USD"}
        ]
    }"#;

    // 1. Primary GAAP parent book in its own subdirectory (later locked 0o000).
    let parent_root = dir.join("parent-root");
    std::fs::create_dir(&parent_root).unwrap();
    let (parent_dir, parent_book_id, parent_doc) =
        setup_primary_book(&parent_root, "gaap", chart_json);
    let pb = parent_dir.display().to_string();
    let parent_intent = write(
        &dir,
        "parent-march.json",
        r#"{
            "idempotency_key": "gaap-march-1",
            "effective_date": "2026-03-15",
            "description": "GAAP March revenue and meals",
            "legs": [
                {"side": "debit", "account": "1000", "amount": "5000.00 USD"},
                {"side": "credit", "account": "4000", "amount": "5000.00 USD"},
                {"side": "debit", "account": "6000", "amount": "1000.00 USD"},
                {"side": "credit", "account": "1000", "amount": "1000.00 USD"}
            ]
        }"#,
    );
    ok(&[
        "post",
        "--intent",
        &parent_intent,
        "--evidence",
        &parent_doc,
        "--book",
        &pb,
        "--json",
    ]);

    // Export the anchored March stock package, plus wrong-cutoff (Feb) and
    // activity packages at the exact same parent_known_at.
    let anchored_pkg = export_tb_package(&parent_dir, &parent_book_id, &["--as-of", "2026-03-31"]);
    let anchored_seq = anchored_pkg.known_at.to_string();
    let feb_pkg = export_tb_package(
        &parent_dir,
        &parent_book_id,
        &["--as-of", "2026-02-28", "--as-known-at", &anchored_seq],
    );
    let activity_pkg = export_tb_package(
        &parent_dir,
        &parent_book_id,
        &[
            "--period",
            "FY2026-P03",
            "--activity",
            "--as-known-at",
            &anchored_seq,
        ],
    );

    // Advance the parent book past the anchor sequence to build a wrong-seq
    // (parent-restated) package that still has a valid parent signature.
    let parent_late = write(
        &dir,
        "parent-late.json",
        r#"{
            "idempotency_key": "gaap-march-late",
            "effective_date": "2026-03-20",
            "description": "Post-anchor parent entry",
            "legs": [
                {"side": "debit", "account": "6000", "amount": "200.00 USD"},
                {"side": "credit", "account": "1000", "amount": "200.00 USD"}
            ]
        }"#,
    );
    ok(&[
        "post",
        "--intent",
        &parent_late,
        "--evidence",
        &parent_doc,
        "--book",
        &pb,
        "--json",
    ]);
    let advanced_pkg = export_tb_package(&parent_dir, &parent_book_id, &["--as-of", "2026-03-31"]);
    assert!(advanced_pkg.known_at > anchored_pkg.known_at);

    // 2. Rogue self-signed primary book with identical chart and balances.
    let rogue_root = dir.join("rogue-root");
    std::fs::create_dir(&rogue_root).unwrap();
    let (rogue_dir, rogue_book_id, rogue_doc) =
        setup_primary_book(&rogue_root, "rogue", chart_json);
    let rb = rogue_dir.display().to_string();
    ok(&[
        "post",
        "--intent",
        &parent_intent,
        "--evidence",
        &rogue_doc,
        "--book",
        &rb,
        "--json",
    ]);
    let rogue_pkg = export_tb_package(&rogue_dir, &rogue_book_id, &["--as-of", "2026-03-31"]);
    assert_ne!(rogue_pkg.public_key_hex, anchored_pkg.public_key_hex);
    assert_ne!(rogue_pkg.book_id, anchored_pkg.book_id);

    // 3. Adjustment-layer TAX book, anchored to `(parent_book_id, anchored_pkg.known_at)`
    //    with a coded M1-PERM-MEALS adjustment.
    let (layer_dir, _layer_book_id, layer_doc) = setup_primary_book(&dir, "tax", chart_json);
    let lb = layer_dir.display().to_string();
    let parent_seq_str = anchored_pkg.known_at.to_string();
    ok(&[
        "recon",
        "anchor",
        "--parent-book-id",
        &anchored_pkg.book_id,
        "--parent-known-at",
        &parent_seq_str,
        "--grant",
        "schema_change",
        "--book",
        &lb,
        "--json",
    ]);
    let tax_intent = write(
        &dir,
        "tax-m1-meals.json",
        r#"{
            "idempotency_key": "tax-m1-meals-50pct",
            "effective_date": "2026-03-31",
            "description": "50% meals disallowance (Schedule M-1 permanent)",
            "legs": [
                {"side": "debit", "account": "1000", "amount": "500.00 USD"},
                {"side": "credit", "account": "6000", "amount": "500.00 USD"}
            ]
        }"#,
    );
    ok(&[
        "recon",
        "post",
        "--reason-code",
        "M1-PERM-MEALS",
        "--intent",
        &tax_intent,
        "--evidence",
        &layer_doc,
        "--book",
        &lb,
        "--json",
    ]);

    // Capture the host native baseline bridge before locking the parent root.
    let native_ev = last_event(&ok(&[
        "recon",
        "book-to-book",
        "--period",
        "FY2026-P03",
        "--parent-book",
        &pb,
        "--parent-known-at",
        &parent_seq_str,
        "--book",
        &lb,
        "--json",
    ]));
    assert_eq!(str_field(&native_ev, "event"), "book_to_book_reconciled");
    let native_layered_known_at = int_field(data(&native_ev), "layered_known_at").to_string();
    let native_bridge_digest = str_field(data(&native_ev), "bridge_digest").to_string();
    let native_bytes = str_field(data(&native_ev), "bytes").to_string();

    // 4. Issue a bound capability token (read + reconcile) on the layer book.
    let token_path = dir.join("recon.token");
    let token = token_path.display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "resident-reconciler",
        "--profile",
        "agent",
        "--op",
        "read",
        "--op",
        "reconcile",
        "--out",
        &token,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "reconcile",
        "--book",
        &lb,
        "--json",
    ]);

    // 5. Make BOTH parent directories inaccessible on disk so neither `fad`
    //    nor hosted `fa-mcp` can read anything under them.
    std::fs::set_permissions(&parent_root, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&rogue_root, std::fs::Permissions::from_mode(0o000)).unwrap();
    struct RestorePerms<'a>(&'a Path, &'a Path);
    impl Drop for RestorePerms<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(self.1, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = RestorePerms(&parent_root, &rogue_root);

    // 6. Launch real resident `fad` hosting real `fa-mcp` over stdio, using
    //    the issued `read` + `reconcile` token and enabling `fa.match`.
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_fad"))
        .args([
            "serve",
            "--book",
            &lb,
            "--mcp",
            "stdio",
            "--cluster",
            "fa.match",
            "--token",
            &token,
            "--json",
        ])
        .env_remove("FA_BOOK")
        .env_remove("FA_TOKEN")
        .env("FA_MCP_BIN", env!("CARGO_BIN_FILE_FA_MCP"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("launch fad hosting fa-mcp");
    let mut stdin = daemon.stdin.take().expect("MCP stdin");
    let stdout = BufReader::new(daemon.stdout.take().expect("MCP stdout"));
    let (send, recv) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in stdout.lines() {
            if send.send(line).is_err() {
                break;
            }
        }
    });

    let mut id = 0i128;
    let mut request = |method: &str, params: Vec<(&str, Json)>| {
        id += 1;
        let mut params = params;
        params.push((
            "_meta",
            obj(vec![
                ("io.modelcontextprotocol/protocolVersion", s("2026-07-28")),
                ("io.modelcontextprotocol/clientCapabilities", obj(vec![])),
            ]),
        ));
        let req = obj(vec![
            ("jsonrpc", s("2.0")),
            ("id", Json::Int(id)),
            ("method", s(method)),
            ("params", obj(params)),
        ]);
        writeln!(stdin, "{}", req.render()).unwrap();
        stdin.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let line = recv
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("MCP response")
                .unwrap();
            let reply = parse(&line).expect("MCP JSON-RPC line");
            if reply.get("id") == Some(&Json::Int(id)) {
                return reply
                    .get("result")
                    .unwrap_or_else(|| panic!("{reply:?}"))
                    .clone();
            }
        }
    };

    let discovery = request("server/discover", vec![]);
    assert_eq!(
        discovery.get("supportedVersions"),
        Some(&Json::Arr(vec![s("2026-07-28")]))
    );
    let mut call_mcp = |arguments: Json| {
        request(
            "tools/call",
            vec![
                ("name", s("fa_match_book_to_book")),
                ("arguments", arguments),
            ],
        )
    };
    let read_content = |response: &Json| {
        let contents = response
            .get("content")
            .and_then(Json::as_arr)
            .expect("tool content");
        parse(
            contents[0]
                .get("text")
                .and_then(Json::as_str)
                .expect("content text"),
        )
        .expect("content JSON")
    };

    // 7A. POSITIVE (Hosted MCP): authenticated portable parent with independent
    //     parent_key + parent_receipt + signed parent_checkpoint succeeds and
    //     reproduces the exact native bridge digest and bytes at the same
    //     layered_known_at (capability issuance + bound AccessEvent advance HEAD).
    let mcp_ok = call_mcp(obj(vec![
        ("action", s("book-to-book")),
        ("period", s("FY2026-P03")),
        ("as_known_at", s(&native_layered_known_at)),
        ("parent_bundle", s(&anchored_pkg.bundle_hex)),
        (
            "parent_key",
            Json::Arr(vec![s(&anchored_pkg.public_key_hex)]),
        ),
        ("parent_receipt", s(&anchored_pkg.receipt_hex)),
        ("parent_checkpoint", s(&anchored_pkg.signed_checkpoint_hex)),
    ]));
    assert_ne!(
        mcp_ok.get("isError"),
        Some(&Json::Bool(true)),
        "hosted MCP portable parent recon failed: {mcp_ok:?}"
    );
    let mcp_data = read_content(&mcp_ok);
    assert_eq!(str_field(&mcp_data, "bridge_digest"), native_bridge_digest);
    assert_eq!(str_field(&mcp_data, "bytes"), native_bytes);
    assert_eq!(str_field(&mcp_data, "parent_book_id"), anchored_pkg.book_id);
    assert_eq!(
        int_field(&mcp_data, "parent_known_at"),
        anchored_pkg.known_at
    );
    assert_eq!(str_field(&mcp_data, "effective_through"), "2026-03-31");
    let rows = mcp_data
        .get("rows")
        .and_then(Json::as_arr)
        .expect("bridge rows");
    let meals = rows
        .iter()
        .find(|r| r.get("code").and_then(Json::as_str) == Some("6000"))
        .expect("Meals row");
    assert_eq!(str_field(meals, "parent_net"), "1000.00 USD");
    assert_eq!(str_field(meals, "adjustments_net"), "-500.00 USD");
    assert_eq!(str_field(meals, "layered_net"), "500.00 USD");

    // 7B. POSITIVE (Direct `fad` Unix socket): authenticated portable parent
    //     using --parent-expect + 80-byte statement --parent-checkpoint.
    let sock_ev = last_event(&ok(&[
        "recon",
        "book-to-book",
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        &native_layered_known_at,
        "--parent-bundle",
        &anchored_pkg.bundle_hex,
        "--parent-key",
        &anchored_pkg.public_key_hex,
        "--parent-expect",
        &anchored_pkg.cert_digest,
        "--parent-checkpoint",
        &anchored_pkg.statement_checkpoint_hex,
        "--via",
        "fad",
        "--token",
        &token,
        "--book",
        &lb,
        "--json",
    ]));
    assert_eq!(str_field(&sock_ev, "event"), "book_to_book_reconciled");
    assert_eq!(
        str_field(data(&sock_ev), "bridge_digest"),
        native_bridge_digest
    );
    assert_eq!(str_field(data(&sock_ev), "bytes"), native_bytes);

    // The same signed artifact can travel as binary stdin without becoming an
    // OS argument or requiring a filesystem path on the resident host.
    let forwarded_args: Vec<String> = [
        "recon",
        "book-to-book",
        "--as-of",
        "2026-03-31",
        "--as-known-at",
        &native_layered_known_at,
        "--parent-bundle",
        "-",
        "--parent-key",
        &anchored_pkg.public_key_hex,
        "--parent-expect",
        &anchored_pkg.cert_digest,
        "--parent-checkpoint",
        &anchored_pkg.statement_checkpoint_hex,
        "--via",
        "fad",
        "--token",
        &token,
        "--book",
        &lb,
        "--json",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let call_with_stdin = |stdin| {
        fa_cli::entry::fa_with_env_token(
            &forwarded_args,
            None,
            fa_cli::cli::Files { cwd: None, stdin },
            true,
        )
    };
    let (code, forwarded) = call_with_stdin(fa_cli::cli::Stdin::Forwarded(hex_decode(
        &anchored_pkg.bundle_hex,
    )));
    assert_eq!(code, 0, "{}\n{}", forwarded.stdout, forwarded.stderr);
    let forwarded = last_event(&forwarded.stdout);
    assert_eq!(str_field(&forwarded, "event"), "book_to_book_reconciled");
    assert_eq!(str_field(data(&forwarded), "bytes"), native_bytes);

    for (label, stdin) in [
        ("no stdin on the frame", fa_cli::cli::Stdin::Missing),
        (
            "empty input pipe",
            fa_cli::cli::Stdin::Forwarded(Vec::new()),
        ),
    ] {
        let (code, response) = call_with_stdin(stdin);
        assert_eq!(code, 2, "{label}: {}\n{}", response.stdout, response.stderr);
        let response = last_event(&response.stdout);
        assert!(
            str_field(data(&response), "message")
                .contains("forward the binary parent report bundle"),
            "{label}: {response:?}"
        );
    }

    // 8. NEGATIVE CONTROLS (Hosted MCP + direct `fad` socket):
    let assert_mcp_error = |label: &str, response: Json, needle: &str| {
        assert_eq!(
            response.get("isError"),
            Some(&Json::Bool(true)),
            "{label}: expected MCP error, got {response:?}"
        );
        let detail = read_content(&response);
        let msg = detail.get("message").and_then(Json::as_str).unwrap_or("");
        assert!(
            msg.contains(needle),
            "{label}: expected `{needle}` in error `{msg}` ({detail:?})"
        );
    };

    // 8a. Self-signed / untrusted parent bundle (signed by rogue key while
    //     caller trusts `anchored_pkg.public_key_hex`).
    assert_mcp_error(
        "self-signed untrusted key",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&rogue_pkg.bundle_hex)),
            (
                "parent_key",
                Json::Arr(vec![s(&anchored_pkg.public_key_hex)]),
            ),
            ("parent_receipt", s(&rogue_pkg.receipt_hex)),
        ])),
        "no signature by any independently trusted",
    );

    // 8b. Wrong parent book (rogue key trusted -> signature verifies, but
    //     parent_book_id mismatches the child layer's anchor).
    assert_mcp_error(
        "wrong parent book_id",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&rogue_pkg.bundle_hex)),
            ("parent_key", s(&rogue_pkg.public_key_hex)),
            ("parent_receipt", s(&rogue_pkg.receipt_hex)),
        ])),
        "parent",
    );

    // 8c. Wrong native sequence (parent advanced past child's anchored sequence).
    assert_mcp_error(
        "wrong parent sequence",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&advanced_pkg.bundle_hex)),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
            ("parent_receipt", s(&advanced_pkg.receipt_hex)),
        ])),
        "supersedes layer anchor",
    );

    // 8d. Wrong financial coordinate (February cutoff vs March period).
    assert_mcp_error(
        "wrong financial cutoff",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&feb_pkg.bundle_hex)),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
            ("parent_receipt", s(&feb_pkg.receipt_hex)),
        ])),
        "does not match layered cutoff",
    );

    // 8e. Period activity bundle instead of cumulative stock.
    assert_mcp_error(
        "activity instead of stock",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&activity_pkg.bundle_hex)),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
            ("parent_receipt", s(&activity_pkg.receipt_hex)),
        ])),
        "cumulative stock",
    );

    // 8f. Missing both receipt and expect (checkpoint alone cannot bind unit registry).
    assert_mcp_error(
        "missing receipt and expect",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&anchored_pkg.bundle_hex)),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
        ])),
        "production receipt",
    );

    // 8g. Tampered receipt signature.
    let mut bad_receipt = anchored_pkg.receipt_hex.clone();
    let flipped = if bad_receipt.ends_with('0') { '1' } else { '0' };
    bad_receipt.pop();
    bad_receipt.push(flipped);
    assert_mcp_error(
        "tampered receipt",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s(&anchored_pkg.bundle_hex)),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
            ("parent_receipt", s(&bad_receipt)),
        ])),
        "signature",
    );

    // 8h. Host filesystem path rejected in MCP `parent_bundle`.
    assert_mcp_error(
        "host path in MCP parent_bundle",
        call_mcp(obj(vec![
            ("action", s("book-to-book")),
            ("period", s("FY2026-P03")),
            ("parent_bundle", s("/tmp/should-never-open.fab")),
            ("parent_key", s(&anchored_pkg.public_key_hex)),
            ("parent_receipt", s(&anchored_pkg.receipt_hex)),
        ])),
        "inline even-length hex",
    );

    // 8i. Direct `fad` Unix socket refuses self-signed bundle, wrong checkpoint,
    //     and `--parent-book`.
    let (code, out, _err) = fa(&[
        "recon",
        "book-to-book",
        "--period",
        "FY2026-P03",
        "--parent-bundle",
        &rogue_pkg.bundle_hex,
        "--parent-key",
        &anchored_pkg.public_key_hex,
        "--parent-receipt",
        &rogue_pkg.receipt_hex,
        "--via",
        "fad",
        "--token",
        &token,
        "--book",
        &lb,
        "--json",
    ]);
    assert_ne!(code, 0, "daemon must refuse self-signed bundle: {out}");

    let (code, out, _err) = fa(&[
        "recon",
        "book-to-book",
        "--period",
        "FY2026-P03",
        "--parent-bundle",
        &anchored_pkg.bundle_hex,
        "--parent-key",
        &anchored_pkg.public_key_hex,
        "--parent-receipt",
        &anchored_pkg.receipt_hex,
        "--parent-checkpoint",
        &advanced_pkg.statement_checkpoint_hex,
        "--via",
        "fad",
        "--token",
        &token,
        "--book",
        &lb,
        "--json",
    ]);
    assert_ne!(
        code, 0,
        "daemon must refuse wrong expected checkpoint: {out}"
    );

    let (code, out, _err) = fa(&[
        "recon",
        "book-to-book",
        "--period",
        "FY2026-P03",
        "--parent-book",
        &pb,
        "--via",
        "fad",
        "--token",
        &token,
        "--book",
        &lb,
        "--json",
    ]);
    assert_ne!(code, 0, "daemon must refuse --parent-book: {out}");

    // 9. Clean daemon & hosted MCP shutdown.
    drop(stdin);
    assert!(daemon.wait().expect("wait for hosted fad").success());
    reader.join().expect("MCP stdout reader");
}
