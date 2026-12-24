//! The registered close dry-run tool reviews the exact retained draft under
//! current launch authority, and retained certificates survive a new session.

use super::*;

const PERIOD: &str = "FY2026-P03";

fn wire(text: &str) -> JsonValue {
    fastmcp_rust::serde_json::from_str(text).expect("JSON tool data")
}

fn envelope(result: &JsonValue) -> JsonValue {
    // VerbTool returns the data and provenance envelope as separate text
    // blocks. These assertions exercise the actual stdio representation.
    assert_eq!(result["content"][1]["type"], json!("text"));
    wire(result["content"][1]["text"].as_str().unwrap())
}

pub(super) struct Fixture {
    pub(super) dir: PathBuf,
    pub(super) book: PathBuf,
    pub(super) book_arg: String,
    pub(super) evidence: String,
}

impl Fixture {
    pub(super) fn new() -> Self {
        Self::with_chart(
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"6000","name":"Rent","type":"Expense","unit":"USD"}]}"#,
        )
    }

    fn with_chart(chart_json: &str) -> Self {
        let dir = tmp("draft-review");
        let book = dir.join("book");
        let book_arg = book.display().to_string();
        cli_data(&[
            "book",
            "create",
            "--book",
            &book_arg,
            "--name",
            "Draft review MCP",
            "--json",
        ]);
        let chart = dir.join("chart.json");
        std::fs::write(&chart, chart_json).unwrap();
        cli_data(&[
            "chart",
            "import",
            chart.to_str().unwrap(),
            "--book",
            &book_arg,
            "--json",
        ]);
        cli_data(&[
            "period",
            "create",
            "--fiscal-year",
            "2026",
            "--book",
            &book_arg,
            "--json",
        ]);
        cli_data(&["period", "open", PERIOD, "--book", &book_arg, "--json"]);
        let evidence = source_document(&dir, &book_arg);
        Self {
            dir,
            book,
            book_arg,
            evidence,
        }
    }

    fn dry_run(&self, name: &str) -> String {
        cli_data(&[
            "close",
            "dry-run",
            "--period",
            PERIOD,
            "--draft",
            name,
            "--book",
            &self.book_arg,
            "--json",
        ])
    }

    fn trial_balance(&self) -> String {
        cli_data(&["tb", "--period", PERIOD, "--book", &self.book_arg, "--json"])
    }

    fn draft(&self, name: &str) -> String {
        cli_data(&["draft", "show", name, "--book", &self.book_arg, "--json"])
    }

    fn retain_allocation_driver(&self, path: &Path, review: &JsonValue) {
        let document = wire(&cli_data(&[
            "document",
            "add",
            path.to_str().unwrap(),
            "--kind",
            "Workpaper",
            "--mime",
            "application/x-fa-allocation-basis",
            "--grade",
            "HumanUpload",
            "--book",
            &self.book_arg,
            "--json",
        ]));
        assert_eq!(document["oid"], review["driver_document_oid"]);
    }

    fn assert_unposted(&self, entry: &str) {
        let shown = wire(&cli_data(&[
            "entry",
            "show",
            entry,
            "--book",
            &self.book_arg,
            "--json",
        ]));
        assert_eq!(
            shown["found"],
            json!(false),
            "a rehearsal never posts on trunk: {shown}"
        );
    }
}

fn intent(key: &str, amount: &str) -> JsonValue {
    json!({
        "class": "Original",
        "effective_date": "2026-03-15",
        "description": "Retained draft rent",
        "idempotency_key": key,
        "legs": [
            {"side": "debit", "account": "6000", "amount": amount},
            {"side": "credit", "account": "1000", "amount": amount},
        ],
    })
}

#[test]
fn allocate_stage_review_uses_owned_draft_over_stdio() {
    let fixture = Fixture::with_chart(
        r#"{"accounts":[
            {"code":"6000","name":"Shared Rent","type":"Expense","unit":"USD"},
            {"code":"6100","name":"Operations Rent","type":"Expense","unit":"USD"},
            {"code":"6200","name":"Field Rent","type":"Expense","unit":"USD"}
        ]}"#,
    );
    let principal = "allocation-preparer";
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.extend(["--book", &fixture.book_arg, "--json"]);
        wire(&cli_data(&argv))
    };
    let file = fixture.dir.join("allocate-rent.json");
    std::fs::write(
        &file,
        r#"{"source":"6000","total":"25.00 USD","source_side":"credit","effective_date":"2026-03-10","idempotency_key":"mcp-allocation-review","targets":[{"account":"6100","weight":10000},{"account":"6200","weight":1}]}"#,
    )
    .unwrap();
    let driver = fixture.dir.join("allocate-rent.basis");
    let review = run(&[
        "allocate",
        "--intent",
        file.to_str().unwrap(),
        "--review-only",
        "--workpaper-out",
        driver.to_str().unwrap(),
        "--as",
        principal,
    ]);
    let bytes = review["bytes"].as_str().unwrap();
    let digest = review["review_digest"].as_str().unwrap();
    assert_eq!(review["legs"].as_array().unwrap().len(), 2, "{review}");
    run(&[
        "allocate",
        "--review",
        bytes,
        "--digest",
        digest,
        "--dry-run",
        "--as",
        principal,
    ]);
    fixture.retain_allocation_driver(&driver, &review);
    run(&[
        "draft",
        "new",
        "foreign-allocation",
        "--as",
        "other-preparer",
    ]);
    let draft = "owned-allocation";
    run(&["draft", "new", draft, "--as", principal]);
    let book_info = run(&["book", "info"]);
    let book_id = u128::from_str_radix(book_info["book_id"].as_str().unwrap(), 16).unwrap();
    let branch = fa::draft_branch(fa::Id128(book_id.to_be_bytes()), draft).to_hex();
    let issue = |name, covers_zero_target| {
        let token = fixture.dir.join(name);
        let mut args = vec![
            "capability",
            "issue",
            "--holder",
            principal,
            "--profile",
            "agent",
            "--op",
            "read",
            "--op",
            "post",
            "--branch",
            &branch,
            "--account",
            "6000",
            "--account",
            "6100",
            "--out",
            token.to_str().unwrap(),
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "post",
        ];
        if covers_zero_target {
            args.extend(["--account", "6200"]);
        }
        run(&args);
        token
    };
    let restricted = issue("restricted-allocation.token", false);
    let complete = issue("complete-allocation.token", true);
    let mut mcp = Mcp::start_with(&fixture.book, &["--token", restricted.to_str().unwrap()]);
    mcp.discover();

    let (error, body, _) = call_tool(
        &mut mcp,
        "fa_post_allocate",
        json!({"review":bytes, "digest":digest, "draft":"foreign-allocation"}),
    );
    assert!(error, "{body}");
    assert_eq!(structured_error(&body)["exit"], 7);
    let (error, body, _) = call_tool(
        &mut mcp,
        "fa_post_allocate",
        json!({"review":bytes, "digest":digest, "draft":draft}),
    );
    assert!(error, "scope must cover the zero-share target: {body}");
    let refusal = structured_error(&body);
    assert_eq!(refusal["exit"], 7);
    assert!(
        refusal["message"]
            .as_str()
            .unwrap()
            .contains("does not admit account "),
        "{body}"
    );
    assert_eq!(mcp.finish(), 0);
    let owned = wire(&fixture.draft(draft));
    assert_eq!(owned["intents"], json!([]));

    let mut mcp = Mcp::start_with(&fixture.book, &["--token", complete.to_str().unwrap()]);
    mcp.discover();
    let (error, body, _) = call_tool(
        &mut mcp,
        "fa_post_allocate",
        json!({"review":bytes, "digest":digest, "draft":draft}),
    );
    assert!(!error, "{body}");
    let staged = wire(&body);
    assert_eq!(staged["name"], draft);
    assert_eq!(staged["proposal_digest"], review["proposal_digest"]);
    assert_eq!(mcp.finish(), 0);
    fixture.assert_unposted(staged["entry"].as_str().unwrap());
}

#[test]
fn balance_allocation_review_stages_and_rehearses_over_stdio() {
    let fixture = Fixture::with_chart(
        r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
            {"code":"6100","name":"Operations Rent","type":"Expense","unit":"USD"}
        ]}"#,
    );
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.extend(["--book", &fixture.book_arg, "--json"]);
        wire(&cli_data(&argv))
    };
    let rent = fixture.dir.join("original-rent.json");
    std::fs::write(
        &rent,
        intent("original-shared-rent", "25.00 USD").to_string(),
    )
    .unwrap();
    run(&[
        "post",
        "--intent",
        rent.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
    ]);
    let allocation = fixture.dir.join("balance-review.json");
    std::fs::write(
        &allocation,
        r#"{"source":"6000","source_period":"FY2026-P03","unit":"USD","effective_date":"2026-03-20","idempotency_key":"mcp-balance-allocation","targets":[{"account":"6100","weight":1}]}"#,
    ).unwrap();
    let principal = "balance-allocation-preparer";
    let driver = fixture.dir.join("balance-review.basis");
    let review = run(&[
        "allocate",
        "--intent",
        allocation.to_str().unwrap(),
        "--review-only",
        "--workpaper-out",
        driver.to_str().unwrap(),
        "--as",
        principal,
    ]);
    let bytes = review["bytes"].as_str().unwrap();
    let digest = review["review_digest"].as_str().unwrap();
    run(&[
        "allocate",
        "--review",
        bytes,
        "--digest",
        digest,
        "--dry-run",
        "--as",
        principal,
    ]);
    fixture.retain_allocation_driver(&driver, &review);
    let draft = "rent-balance";
    run(&["draft", "new", draft, "--as", principal]);

    let mut mcp = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            principal,
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    mcp.discover();
    let (error, body, result) = call_tool(
        &mut mcp,
        "fa_post_allocate",
        json!({"review":bytes, "digest":digest, "draft":draft}),
    );
    assert!(!error, "{body}");
    let staged = wire(&body);
    assert_eq!(staged["proposal_digest"], review["proposal_digest"]);
    let at = envelope(&result)["coordinate"]["known_at"]
        .as_u64()
        .unwrap()
        .to_string();
    let (error, body, _) = call_tool(
        &mut mcp,
        "fa_close_dry_run",
        json!({"period": PERIOD, "as_known_at": at, "include_recurring":true, "staged_draft":[draft]}),
    );
    assert!(!error, "{body}");
    assert_eq!(
        wire(&body)["drafts"][0]["effects"][0]["entry"],
        staged["entry"]
    );
    assert_eq!(mcp.finish(), 0);
    fixture.assert_unposted(staged["entry"].as_str().unwrap());
}

#[test]
fn period_only_close_discovery_preserves_read_only_stdio_authority() {
    let fixture = Fixture::new();
    let before = head(&fixture.book_arg);
    let mut reader = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            "close-checklist-reader",
            "--grant",
            "read",
        ],
    );
    reader.discover();
    for (invalid, include_recurring) in [(0, false), (before + 1, false), (before + 1, true)] {
        let (error, body, _) = call_tool(
            &mut reader,
            "fa_close_dry_run",
            json!({
                "period": PERIOD,
                "as_known_at": invalid.to_string(),
                "include_recurring": include_recurring,
            }),
        );
        assert!(error, "unrecorded sequence {invalid}: {body}");
        let refused = structured_error(&body);
        assert_eq!(refused["exit"], json!(2));
        assert!(body.contains("already recorded sequence"), "{body}");
    }
    let (error, body, result) = call_tool(
        &mut reader,
        "fa_close_dry_run",
        json!({"period": PERIOD, "as_known_at": before.to_string()}),
    );
    assert!(!error, "{body}");
    let data = wire(&body);
    assert_eq!(data["period"], json!(PERIOD));
    assert_eq!(data["effective_date"], json!("2026-03-31"));
    assert_eq!(data["known_at"], json!(before));
    assert_eq!(data["charges"], json!([]));
    let metadata = envelope(&result);
    assert_eq!(metadata["events"], json!(["close_asset_charges"]));
    assert_eq!(metadata["authority"]["ops"], json!(["read"]));
    assert_eq!(metadata["certificate"], JsonValue::Null);

    let (error, body, result) = call_tool(
        &mut reader,
        "fa_close_dry_run",
        json!({"period": PERIOD, "as_known_at": before.to_string(), "include_recurring": true}),
    );
    assert!(!error, "{body}");
    let data = wire(&body);
    assert_eq!(data["period"], json!(PERIOD));
    assert_eq!(data["through"], json!("2026-03-31"));
    assert_eq!(data["source_known_at"], json!(before));
    assert_eq!(data["scratch_known_at"], json!(before));
    assert_eq!(data["time_evidence"], JsonValue::Null);
    assert_eq!(data["recurring"], json!([]));
    assert_eq!(data["drafts"], json!([]));
    let metadata = envelope(&result);
    assert_eq!(metadata["events"], json!(["close_recurring_rehearsal"]));
    assert_eq!(metadata["coordinate"]["known_at"], json!(before));
    assert_eq!(metadata["authority"]["ops"], json!(["read"]));
    assert_eq!(metadata["certificate"], JsonValue::Null);
    assert_eq!(reader.finish(), 0);
    assert_eq!(
        access_receipts_since(&fixture.book_arg, before, "close-checklist-reader"),
        ["close dry-run", "close dry-run"],
    );
}

#[test]
fn close_bank_coverage_reuses_the_admitted_historical_prefix_over_stdio() {
    let fixture = Fixture::new();
    let before = head(&fixture.book_arg);
    let mut reader = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.bank",
            "--principal",
            "bank-coverage-reader",
            "--grant",
            "read",
            "--grant",
            "reconcile",
        ],
    );
    reader.discover();
    let (error, body, result) = call_tool(
        &mut reader,
        "fa_bank_close_coverage",
        json!({"period": PERIOD, "as_known_at": before.to_string()}),
    );
    assert!(!error, "{body}");
    let data = wire(&body);
    assert_eq!(data["period"], json!(PERIOD));
    assert_eq!(data["manifest_oids"], json!([]));
    assert_eq!(data["coverage"]["verified_at"], json!(before));
    assert_eq!(data["coverage"]["instruments"], json!([]));
    let metadata = envelope(&result);
    assert_eq!(metadata["events"], json!(["close_bank_coverage"]));
    assert_eq!(metadata["authority"]["ops"], json!(["read", "reconcile"]));
    assert_eq!(reader.finish(), 0);
    assert_eq!(
        access_receipts_since(&fixture.book_arg, before, "bank-coverage-reader"),
        ["close bank-coverage"]
    );
}

#[test]
fn prepare_close_macro_includes_attested_bank_coverage_at_the_inventory_prefix() {
    let fixture = Fixture::new();
    let run = |args: &[&str]| {
        wire(&cli_data(
            &[args, &["--book", &fixture.book_arg, "--json"]].concat(),
        ))
    };
    let party = fixture.dir.join("bank-party.json");
    std::fs::write(
        &party,
        r#"{"code":"BANK-PARTY","kind":"Bank","name":"Operating bank"}"#,
    )
    .unwrap();
    run(&["party", "add", party.to_str().unwrap()]);
    let instrument = fixture.dir.join("bank-instrument.json");
    std::fs::write(
        &instrument,
        r#"{"code":"OPERATING-CLOSE","name":"Operating cash","kind":"BankAccount","unit":"USD","held_at":"BANK-PARTY","mirrors":"1000"}"#,
    )
    .unwrap();
    let registered = run(&["instrument", "add", instrument.to_str().unwrap()]);

    let principal = "macro-bank-coverage-reader";
    let launch = [
        "--principal",
        principal,
        "--grant",
        "read",
        "--grant",
        "verify",
        "--grant",
        "reconcile",
    ];
    let prepare = |mcp: &mut Mcp| {
        mcp.discover();
        call_tool(
            mcp,
            "fa_macro_prepare_close",
            json!({"period": PERIOD, "include_bank_coverage": true}),
        )
    };
    let before_missing = head(&fixture.book_arg);
    let mut mcp = Mcp::start_with(&fixture.book, &launch);
    let (error, body, _) = prepare(&mut mcp);
    assert!(error, "unreconciled bank must refuse: {body}");
    assert_eq!(structured_error(&body)["exit"], 6);
    assert!(body.contains("OPERATING-CLOSE"), "{body}");
    assert_eq!(mcp.finish(), 0);
    access_receipts_since(&fixture.book_arg, before_missing, principal);

    let statement = fixture.dir.join("operating.mt940");
    std::fs::write(
        &statement,
        ":20:OPERATING-CLOSE\n:25:OPERATING-ACCOUNT\n:28C:1\n:60F:C260301USD0,\n:62F:C260331USD0,\n",
    )
    .unwrap();
    let imported = run(&[
        "bank",
        "import",
        statement.to_str().unwrap(),
        "--bank-format",
        "mt940",
        "--account",
        "1000",
    ]);
    let manifest = imported["manifest_oid"].as_str().unwrap();
    let reviewed = head(&fixture.book_arg).to_string();
    let reconciled = run(&[
        "bank",
        "reconcile",
        "--import",
        manifest,
        "--source-known-at",
        &reviewed,
        "--grant",
        "privileged",
        "--as",
        "statement-reviewer",
        "--yes",
    ]);
    let before = head(&fixture.book_arg);
    let mut mcp = Mcp::start_with(&fixture.book, &launch);
    let (error, body, result) = prepare(&mut mcp);
    assert!(!error, "{body}");
    let reply = wire(&body);
    let steps = reply["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 6);
    let known_at = &steps[0]["coordinate"]["known_at"];
    assert_eq!(&steps[1]["coordinate"]["known_at"], known_at);
    let bank = &steps[5];
    assert_eq!(bank["step"], "close_bank_coverage");
    assert_eq!(bank["tool"], "fa_bank_close_coverage");
    assert_eq!(&bank["coordinate"]["known_at"], known_at);
    assert_eq!(&bank["data"]["coverage"]["verified_at"], known_at);
    assert_eq!(bank["data"]["manifest_oids"], json!([manifest]));
    let covered = &bank["data"]["coverage"]["instruments"][0];
    assert_eq!(covered["code"], "OPERATING-CLOSE");
    assert_eq!(covered["instrument"], registered["target"]);
    assert_eq!(
        covered["attestation"]["vid"],
        reconciled["reconciliation"]["attestation_vid"]
    );
    assert_eq!(envelope(&result)["coordinate"], steps[3]["coordinate"]);
    assert_eq!(reply["certificates"], json!([]));
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&fixture.book_arg, before, principal)
            .last()
            .map(String::as_str),
        Some("close bank-coverage")
    );
    let at = known_at.as_u64().unwrap().to_string();
    assert_eq!(
        bank["data"],
        run(&[
            "close",
            "bank-coverage",
            "--period",
            PERIOD,
            "--as-known-at",
            &at
        ])
    );
}

#[test]
fn prepare_close_macro_lists_fx_rate_bindings_at_the_inventory_prefix() {
    let fixture = Fixture::with_chart(
        r#"{"accounts":[
        {"code":"1200","name":"EUR Receivable","type":"Asset","unit":"EUR"},
        {"code":"1290","name":"Receivable Valuation","type":"Asset","unit":"USD"},
        {"code":"4000","name":"EUR Revenue","type":"Revenue","unit":"EUR"},
        {"code":"4700","name":"Unrealized Gain","type":"Revenue","unit":"USD"}
    ]}"#,
    );
    let run = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.extend(["--book", &fixture.book_arg, "--json"]);
        wire(&cli_data(&argv))
    };
    run(&[
        "fx",
        "routes",
        "set",
        "--route",
        "1200:1290:4700",
        "--effective-from",
        "2026-03-01",
        "--key",
        "macro-fx-route",
        "--yes",
    ]);
    let rate = fixture.dir.join("march-spot.json");
    std::fs::write(
        &rate,
        r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"11","rate_den":"10","rounding":"HalfEven","as_of":"2026-03-05","retrieved_at_ns":1767571200000000000,"purpose":"spot_close","source":"March spot quote"}"#,
    )
    .unwrap();
    let rate = run(&["fx", "rate", "add", "--from-json", rate.to_str().unwrap()]);
    let intent = fixture.dir.join("march-foreign-receivable.json");
    std::fs::write(
        &intent,
        json!({
            "effective_date": "2026-03-05",
            "idempotency_key": "macro-fx-receivable",
            "legs": [
                {"side": "debit", "account": "1200", "amount": "100.00 EUR"},
                {"side": "credit", "account": "4000", "amount": "100.00 EUR"}
            ],
            "fx": {
                "law": "SpotClose",
                "rates": [format!("D:{}", rate["oid"].as_str().unwrap())]
            }
        })
        .to_string(),
    )
    .unwrap();
    run(&[
        "post",
        "--intent",
        intent.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
        "--yes",
    ]);

    let prepare = |mcp: &mut Mcp| {
        mcp.discover();
        call_tool(
            mcp,
            "fa_macro_prepare_close",
            json!({"period": PERIOD, "include_fx_rates": true}),
        )
    };
    let principal = "macro-fx-reader";
    let before_refusal = head(&fixture.book_arg);
    let mut mcp = Mcp::start_with(
        &fixture.book,
        &[
            "--principal",
            principal,
            "--grant",
            "read",
            "--grant",
            "verify",
        ],
    );
    let (error, body, _) = prepare(&mut mcp);
    assert!(error, "missing Post must refuse FX discovery: {body}");
    assert_eq!(structured_error(&body)["exit"], 7);
    assert_eq!(mcp.finish(), 0);
    access_receipts_since(&fixture.book_arg, before_refusal, principal);

    let before = head(&fixture.book_arg);
    let mut mcp = Mcp::start_with(
        &fixture.book,
        &[
            "--principal",
            principal,
            "--grant",
            "read",
            "--grant",
            "post",
            "--grant",
            "verify",
        ],
    );
    let (error, body, result) = prepare(&mut mcp);
    assert!(!error, "{body}");
    let reply = wire(&body);
    let steps = reply["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 6);
    let known_at = &steps[0]["coordinate"]["known_at"];
    assert_eq!(&steps[1]["coordinate"]["known_at"], known_at);
    let fx = &steps[5];
    assert_eq!(fx["step"], "close_fx_rates");
    assert_eq!(fx["tool"], "fa_draft_close_fx_rates");
    assert_eq!(&fx["coordinate"]["known_at"], known_at);
    let data = &fx["data"];
    assert_eq!(&data["known_at"], known_at);
    assert_eq!(data["closing_date"], "2026-03-31");
    assert_eq!(data["prepared"], false);
    let scopes = data["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0]["account"], "1200");
    assert_eq!(scopes[0]["unit"], "EUR");
    for field in ["entity", "rate_document", "source_digest", "delta", "noop"] {
        assert_eq!(scopes[0].get(field), Some(&JsonValue::Null), "{field}");
    }
    assert_eq!(envelope(&result)["coordinate"], steps[3]["coordinate"]);
    assert_eq!(reply["certificates"], json!([]));
    assert_eq!(mcp.finish(), 0);
    access_receipts_since(&fixture.book_arg, before, principal);
    let at = known_at.as_u64().unwrap().to_string();
    assert_eq!(
        *data,
        run(&[
            "close",
            "fx-rates",
            "--period",
            PERIOD,
            "--as-known-at",
            &at
        ])
    );
}

#[test]
fn prepare_close_macro_discovers_due_asset_charges_at_trial_balance_snapshot() {
    let fixture = Fixture::with_chart(
        r#"{"accounts":[
        {"code":"1000","name":"Equipment","type":"Asset","unit":"USD"},
        {"code":"1590","name":"Accumulated depreciation","type":"Asset","normal_balance":"credit","unit":"USD"},
        {"code":"3000","name":"Capital","type":"Equity","unit":"USD"},
        {"code":"6000","name":"Depreciation","type":"Expense","unit":"USD"}
        ]}"#,
    );
    let source = fixture.dir.join("acquisition.json");
    std::fs::write(
        &source,
        r#"{
        "effective_date":"2026-03-15","idempotency_key":"asset-close-acquisition",
        "legs":[{"side":"debit","account":"1000","amount":"100.00 USD"},
        {"side":"credit","account":"3000","amount":"100.00 USD"}]
    }"#,
    )
    .unwrap();
    let acquired = wire(&cli_data(&[
        "post",
        "--intent",
        source.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
        "--book",
        &fixture.book_arg,
        "--json",
    ]));
    cli_data(&[
        "schedule",
        "asset",
        "create",
        "press",
        "--kind",
        "depreciation",
        "--acquisition",
        acquired["vid"].as_str().unwrap(),
        "--leg",
        "0",
        "--first-period",
        PERIOD,
        "--periods",
        "3",
        "--salvage",
        "0.00 USD",
        "--expense",
        "6000",
        "--accumulated",
        "1590",
        "--rounding-law",
        "HalfEven",
        "--date",
        "2026-03-15",
        "--key",
        "asset-close-schedule",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let before = head(&fixture.book_arg);
    let mut mcp = Mcp::start_with(&fixture.book, &["--principal", "macro-asset-reader"]);
    mcp.discover();
    let (error, body, result) = call_tool(
        &mut mcp,
        "fa_macro_prepare_close",
        json!({"period": PERIOD}),
    );
    assert!(!error, "{body}");
    let macro_reply = wire(&body);
    let steps = macro_reply["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 5);
    assert_eq!(steps[3]["step"], "close_plan");
    let assets = &steps[4];
    assert_eq!(assets["step"], "close_asset_charges");
    assert_eq!(assets["tool"], "fa_close_dry_run");
    assert_eq!(
        steps[0]["coordinate"]["known_at"],
        steps[1]["coordinate"]["known_at"]
    );
    assert_eq!(
        assets["coordinate"]["known_at"],
        steps[1]["coordinate"]["known_at"]
    );
    assert_eq!(
        assets["data"]["known_at"],
        steps[1]["coordinate"]["known_at"]
    );
    assert_eq!(assets["data"]["charges"].as_array().unwrap().len(), 1);
    let charge = &assets["data"]["charges"][0];
    assert_eq!(charge["schedule"], "press");
    assert_eq!(charge["amount"], "33.33 USD");
    assert_eq!(charge["evidence_required"], true);
    assert_eq!(envelope(&result)["coordinate"], steps[3]["coordinate"]);
    assert_eq!(mcp.finish(), 0);
    assert_eq!(
        access_receipts_since(&fixture.book_arg, before, "macro-asset-reader")
            .last()
            .map(String::as_str),
        Some("close dry-run"),
    );

    cli_data(&[
        "draft",
        "new",
        "asset-close",
        "--as",
        "macro-asset-reader",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let mut planner = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            "macro-asset-reader",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    planner.discover();
    let oid = fixture
        .evidence
        .strip_prefix("D:")
        .unwrap_or(&fixture.evidence);
    let (error, body, _) = call_tool(
        &mut planner,
        "fa_close_stage_assets",
        json!({
            "period": PERIOD,
            "as_known_at": assets["data"]["known_at"].as_u64().unwrap().to_string(),
            "draft": "asset-close",
            "key": "stage-press-march",
            "schedule_entry": charge["schedule_entry"].as_str().unwrap(),
            "evidence": [format!("{}=D:{oid}", charge["schedule_entry"].as_str().unwrap())],
        }),
    );
    assert!(!error, "{body}");
    let staged = wire(&body);
    assert_eq!(staged["already_recorded"], false);
    fixture.assert_unposted(staged["entry"].as_str().unwrap());
    assert_eq!(planner.finish(), 0);
}

#[test]
fn prepare_close_macro_previews_staged_drafts_at_the_inventory_prefix() {
    let fixture = Fixture::new();
    let names = ["z's first", "--robot"];
    let mut plans = Vec::new();
    for (index, (name, amount)) in names.iter().zip(["15.00 USD", "5.00 USD"]).enumerate() {
        cli_data(&[
            "draft",
            "new",
            "--book",
            &fixture.book_arg,
            "--json",
            "--",
            name,
        ]);
        let key = format!("macro-close-forecast-{index}");
        let input = fixture.dir.join(format!("{key}.json"));
        std::fs::write(&input, intent(&key, amount).to_string()).unwrap();
        plans.push(wire(&cli_data(&[
            "post",
            "--intent",
            input.to_str().unwrap(),
            "--evidence",
            &fixture.evidence,
            &format!("--draft={name}"),
            "--book",
            &fixture.book_arg,
            "--json",
        ])));
    }
    let before = head(&fixture.book_arg);
    let original = wire(&fixture.trial_balance());
    let mut mcp = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            "macro-forecast-reader",
        ],
    );
    mcp.discover();
    let (error, text, result) = call_tool(
        &mut mcp,
        "fa_macro_prepare_close",
        json!({"period": PERIOD, "include_recurring": true, "staged_draft": names}),
    );
    assert!(!error, "{text}");
    let payload = wire(&text);
    let steps = payload["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 6);
    let pinned = &steps[0]["coordinate"]["known_at"];
    assert_eq!(&steps[1]["coordinate"]["known_at"], pinned);
    assert_eq!(&steps[4]["coordinate"]["known_at"], pinned);
    assert!(steps[3]["coordinate"]["known_at"].as_u64().unwrap() > pinned.as_u64().unwrap());
    let preview = &steps[5];
    assert_eq!(preview["step"], "close_recurring_rehearsal");
    assert_eq!(preview["events"], json!(["close_recurring_rehearsal"]));
    assert_eq!(preview["tool"], "fa_close_dry_run");
    assert_eq!(&preview["coordinate"]["known_at"], pinned);
    assert_eq!(&preview["data"]["source_known_at"], pinned);
    assert_eq!(preview["data"]["recurring"], json!([]));
    let drafts = preview["data"]["drafts"].as_array().unwrap();
    assert_eq!(drafts.len(), 2);
    for ((draft, name), plan) in drafts.iter().zip(names).zip(&plans) {
        assert_eq!(draft["name"], name);
        assert_eq!(draft["plans"][0]["entry"], plan["control_entry"]);
        assert_eq!(draft["effects"][0]["entry"], plan["entry"]);
    }
    let amount = preview["data"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["code"] == "6000")
        .unwrap();
    assert_eq!(amount["debits"], "20.00 USD");
    let words = fa_mcp::registry::shell_split(preview["command"].as_str().unwrap());
    let sequence = pinned.as_u64().unwrap().to_string();
    assert_eq!(
        words,
        [
            "fa",
            "close",
            "dry-run",
            "--include-recurring",
            "--period",
            PERIOD,
            "--staged-draft",
            names[0],
            "--staged-draft=--robot",
            "--as-known-at",
            &sequence,
        ]
    );
    assert_eq!(envelope(&result)["coordinate"], steps[3]["coordinate"]);
    assert_eq!(payload["certificates"], json!([]));
    let (error, direct, result) = call_tool(
        &mut mcp,
        "fa_close_dry_run",
        json!({
            "period": PERIOD,
            "include_recurring": true,
            "staged_draft": names,
            "as_known_at": sequence,
        }),
    );
    assert!(!error, "{direct}");
    assert_eq!(wire(&direct), preview["data"]);
    assert_eq!(envelope(&result)["coordinate"], preview["coordinate"]);
    assert_eq!(mcp.finish(), 0);
    let receipts = access_receipts_since(&fixture.book_arg, before, "macro-forecast-reader");
    assert!(
        receipts.ends_with(&[
            "close dry-run".to_owned(),
            "close dry-run".to_owned(),
            "close dry-run".to_owned(),
        ]),
        "{receipts:?}"
    );
    for plan in plans {
        fixture.assert_unposted(plan["entry"].as_str().unwrap());
    }
    let mut after = wire(&fixture.trial_balance());
    after["known_at"] = original["known_at"].clone();
    assert_eq!(after, original);
}

#[test]
fn draft_rehearsal_over_stdio_preserves_agent_plans_and_retained_replay() {
    let fixture = Fixture::new();
    let human_name = "human-close-review";
    let agent_name = "agent-close-review";
    cli_data(&[
        "draft",
        "new",
        human_name,
        "--as",
        "human-draft-preparer",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let human_intent = fixture.dir.join("human-intent.json");
    std::fs::write(
        &human_intent,
        intent("human-review-rent", "25.00 USD").to_string(),
    )
    .unwrap();
    let human_plan = wire(&cli_data(&[
        "post",
        "--intent",
        human_intent.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
        "--draft",
        human_name,
        "--as",
        "human-draft-preparer",
        "--book",
        &fixture.book_arg,
        "--json",
    ]));
    let human_entry = human_plan["entry"].as_str().unwrap().to_string();

    // Persist the second draft through the real Agent session; a later
    // Read-only reviewer must retain this original planner's authority.
    let mut planner = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.draft",
            "--principal",
            "agent-draft-preparer",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    planner.discover();
    let (error, text, _) = call_tool(
        &mut planner,
        "fa_draft_manage",
        json!({"action": "new", "name": agent_name}),
    );
    assert!(!error, "{text}");
    let (error, text, _) = call_tool(
        &mut planner,
        "fa_post_post",
        json!({
            "draft": agent_name,
            "intent": intent("agent-review-rent", "42.00 USD"),
            "evidence": [fixture.evidence],
        }),
    );
    assert!(!error, "the real Agent plans into its draft: {text}");
    let agent_plan = wire(&text);
    let agent_entry = agent_plan["entry"].as_str().unwrap().to_string();
    assert_eq!(planner.finish(), 0);

    let names = [human_name, agent_name];
    let entries = [&human_entry, &agent_entry];
    let original_drafts = names.map(|name| fixture.draft(name));
    let original_trial_balance = fixture.trial_balance();
    let expected = names.map(|name| fixture.dry_run(name));
    assert_ne!(wire(&expected[0])["owner"], wire(&expected[1])["owner"]);
    for (report, entry) in expected.iter().zip(entries) {
        let report = wire(report);
        assert_eq!(report["plans"], json!(1));
        assert_eq!(report["entries"][0]["vid"], json!(entry));
        assert_eq!(report["rows"].as_array().unwrap().len(), 2);
        assert_eq!(
            report["rehearsal_known_at"].as_u64(),
            report["source_known_at"].as_u64().map(|at| at + 1)
        );
        fixture.assert_unposted(entry);
    }

    let reader_start = head(&fixture.book_arg);
    let mut reader = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            "draft-review-reader",
            "--grant",
            "read",
        ],
    );
    reader.discover();
    let draft_resource = reader.result(
        "resources/read",
        json!({"uri": "resource://fa/drafts/default"}),
    );
    let draft_text = draft_resource["contents"][0]["text"].as_str().unwrap();
    assert_eq!(
        draft_text,
        cli_data(&["draft", "list", "--book", &fixture.book_arg, "--json"]),
        "the read-only session sees the journaled draft inventory",
    );
    let draft_inventory = wire(draft_text);
    let drafts = draft_inventory["drafts"].as_array().unwrap();
    assert_eq!(drafts.len(), 2);
    for (index, name) in names.iter().enumerate() {
        let actual = drafts
            .iter()
            .find(|draft| draft["name"] == json!(name))
            .expect("recorded draft");
        let original = wire(&original_drafts[index]);
        assert_eq!(actual, &original["draft"]);
        assert_eq!(actual["intents"], json!(1));
        assert_eq!(actual["owner"], wire(&expected[index])["owner"]);
    }
    let resource_authority = wire(draft_resource["contents"][1]["text"].as_str().unwrap());
    assert_eq!(resource_authority["authority"]["ops"], json!(["read"]));
    // fa-shw2: the read-only session reads the journaled cases (none
    // here); a bundle identifier still resolves to nothing.
    let cases = reader.result(
        "resources/read",
        json!({"uri": "resource://fa/cases/default"}),
    );
    assert_eq!(
        wire(cases["contents"][0]["text"].as_str().unwrap()),
        json!({"cases": []})
    );
    let response = reader.request(
        "resources/read",
        json!({"uri": "resource://fa/bundles/unknown"}),
    );
    assert!(
        response.get("error").is_some(),
        "unavailable bundles: {response}"
    );
    let listed = reader.result("tools/list", json!({}));
    let tool = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == json!("fa_close_dry_run"))
        .expect("registered close dry-run tool");
    assert_eq!(
        tool["inputSchema"]["properties"]["certify"]["type"],
        json!("boolean")
    );
    for name in names.iter() {
        let (error, text, result) = call_tool(
            &mut reader,
            "fa_close_dry_run",
            json!({"period": PERIOD, "draft": name}),
        );
        assert!(!error, "{name}: {text}");
        // fa-7dw: the review records its access receipt before it observes,
        // so the owner's CLI reviews the same draft at the frontier it left.
        assert_eq!(
            text,
            fixture.dry_run(name),
            "MCP preserves the CLI's complete canonical report"
        );
        let metadata = envelope(&result);
        assert_eq!(metadata["events"], json!(["draft_diff"]));
        assert_eq!(metadata["certificate"], JsonValue::Null);
        assert_eq!(metadata["authority"]["ops"], json!(["read"]));
    }

    // An ordinary review has no publication. Produce admission for retained
    // output also precedes even an unknown draft's source lookup.
    for name in [human_name, agent_name, "unknown-close-review"] {
        let (error, text, _) = call_tool(
            &mut reader,
            "fa_close_dry_run",
            json!({"period": PERIOD, "draft": name, "certify": true}),
        );
        assert!(error, "read-only session must not retain: {text}");
        let refused = structured_error(&text);
        assert_eq!(refused["refusal_id"], json!("FA-REF-011"));
        assert_eq!(refused["authority"]["ops"], json!(["read"]));
        assert!(text.contains("produce"), "{text}");
    }
    assert_eq!(reader.finish(), 0);
    // The reads published only their own access receipts, and the refused
    // certifications nothing: no certificate metadata, no draft change.
    assert_eq!(
        access_receipts_since(&fixture.book_arg, reader_start, "draft-review-reader"),
        ["draft list", "case list", "close dry-run", "close dry-run"]
    );
    let mut balances = wire(&fixture.trial_balance());
    let original = wire(&original_trial_balance);
    balances["known_at"] = original["known_at"].clone();
    assert_eq!(balances, original, "balances stay unchanged");
    for (index, name) in names.iter().enumerate() {
        assert_eq!(fixture.draft(name), original_drafts[index]);
    }

    let mut producer = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            "draft-review-producer",
            "--grant",
            "read",
            "--grant",
            "produce",
        ],
    );
    producer.discover();
    let mut retained = Vec::new();
    for name in names {
        // The preceding certificate is a real maintenance publication. The
        // next review still retains the exact source commit coordinates.
        let preceding = wire(&fixture.dry_run(name));
        let (error, text, result) = call_tool(
            &mut producer,
            "fa_close_dry_run",
            json!({"period": PERIOD, "draft": name, "certify": true}),
        );
        assert!(!error, "{name}: {text}");
        let data = wire(&text);
        assert_eq!(
            data.as_array().unwrap().len(),
            2,
            "report plus retained certificate"
        );
        // fa-7dw: the certified review records its access receipt before it
        // observes, so its source is exactly one sequence past the owner's
        // preceding review. Everything else it derives is the same; the
        // fields bound to that source move with it.
        assert_eq!(
            data[0]["source_known_at"].as_u64(),
            preceding["source_known_at"].as_u64().map(|at| at + 1)
        );
        assert_eq!(
            data[0]["rehearsal_known_at"].as_u64(),
            data[0]["source_known_at"].as_u64().map(|at| at + 1)
        );
        let mut aligned = data[0].clone();
        for field in [
            "source_known_at",
            "rehearsal_known_at",
            "source_digest",
            "seq_map_digest",
        ] {
            aligned[field] = preceding[field].clone();
        }
        assert_eq!(aligned, preceding);
        let expected_report = data[0].to_string();
        let receipt = &data[1];
        let digest = receipt["oid"].as_str().unwrap().to_string();
        let bytes = receipt["bytes"].as_str().unwrap().to_string();
        assert_eq!(digest.len(), 64);
        assert!(!bytes.is_empty());
        assert_eq!(receipt["file"], JsonValue::Null);
        assert_eq!(receipt["output_format"], json!("fa:draft-diff:v1"));
        assert_eq!(receipt["known_at"], data[0]["source_known_at"]);
        assert!(receipt["recorded_at"].as_u64().unwrap() > receipt["known_at"].as_u64().unwrap());
        assert!(
            receipt["replay_command"]
                .as_str()
                .unwrap()
                .contains(&format!("C:{digest}"))
        );
        let metadata = envelope(&result);
        assert_eq!(
            metadata["events"],
            json!(["draft_diff", "report_certificate"])
        );
        assert_eq!(metadata["certificate"], json!(digest));
        assert_eq!(metadata["authority"]["ops"], json!(["read", "produce"]));
        let locator = format!("C:{digest}");
        for certificate in [&locator, &bytes] {
            let (error, replayed, result) = call_tool(
                &mut producer,
                "fa_read_replay",
                json!({"certificate": certificate}),
            );
            assert!(!error, "{replayed}");
            assert_eq!(wire(&replayed), data[0]);
            let replay_metadata = envelope(&result);
            assert_eq!(replay_metadata["events"], json!(["draft_diff"]));
            assert_eq!(replay_metadata["certificate"], json!(digest));
            assert_eq!(replay_metadata["coordinate"], metadata["coordinate"]);
        }
        retained.push((locator, expected_report, metadata["coordinate"].clone()));
    }
    assert_eq!(producer.finish(), 0);

    // A new read-only process recovers each retained C: object and performs
    // the original atomic rehearsal, including the older source prefix.
    let mut cold_reader = Mcp::start_with(
        &fixture.book,
        &["--principal", "cold-draft-review-reader", "--grant", "read"],
    );
    cold_reader.discover();
    for (locator, expected_report, coordinate) in &retained {
        let (error, status, result) = call_tool(
            &mut cold_reader,
            "fa_read_certificate_status",
            json!({"certificate": locator}),
        );
        assert!(!error, "cold retained freshness: {status}");
        assert_eq!(wire(&status)["status"], json!("Current"));
        assert_eq!(envelope(&result)["events"], json!(["certificate_status"]));
        let (error, replayed, result) = call_tool(
            &mut cold_reader,
            "fa_read_replay",
            json!({"certificate": locator}),
        );
        assert!(!error, "cold retained replay: {replayed}");
        assert_eq!(wire(&replayed), wire(expected_report));
        assert_eq!(&envelope(&result)["coordinate"], coordinate);
    }
    assert_eq!(cold_reader.finish(), 0);

    let before = wire(&original_trial_balance);
    let mut after = wire(&fixture.trial_balance());
    assert!(after["known_at"].as_u64().unwrap() > before["known_at"].as_u64().unwrap());
    after["known_at"] = before["known_at"].clone();
    assert_eq!(after, before, "only certificate metadata was published");
    for (index, name) in names.iter().enumerate() {
        // A review binds the book position it was read at (the digest
        // `draft promote --expect-source` takes), and publishing moved the
        // book: that position and its digest change, the draft does not.
        let (mut now, then) = (wire(&fixture.draft(name)), wire(&original_drafts[index]));
        assert!(
            now["source_known_at"].as_u64().unwrap() > then["source_known_at"].as_u64().unwrap()
        );
        assert_ne!(now["source_digest"], then["source_digest"]);
        for field in ["source_known_at", "source_digest"] {
            now[field] = then[field].clone();
        }
        assert_eq!(now, then, "only the review's book position moved");
        fixture.assert_unposted(entries[index]);
    }

    cli_data(&[
        "draft",
        "promote",
        human_name,
        "--as",
        "independent-controller",
        "--yes",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let mut status_reader = Mcp::start_with(
        &fixture.book,
        &[
            "--principal",
            "current-draft-review-reader",
            "--grant",
            "read",
        ],
    );
    status_reader.discover();
    let (locator, original, _) = &retained[0];
    let (error, status, _) = call_tool(
        &mut status_reader,
        "fa_read_certificate_status",
        json!({"certificate": locator}),
    );
    assert!(!error, "changed retained freshness: {status}");
    assert_eq!(wire(&status)["status"], json!("Changed"));
    let (error, replayed, _) = call_tool(
        &mut status_reader,
        "fa_read_replay",
        json!({"certificate": locator}),
    );
    assert!(!error, "the original review remains replayable: {replayed}");
    assert_eq!(wire(&replayed), wire(original));
    assert_eq!(status_reader.finish(), 0);
}

#[test]
fn a_pinned_draft_review_recovers_its_stdio_receipt_after_promotion() {
    let fixture = Fixture::new();
    let draft = "review-with-lost-response";
    cli_data(&["draft", "new", draft, "--book", &fixture.book_arg, "--json"]);
    let path = fixture.dir.join("planned.json");
    std::fs::write(&path, intent("retained-rent", "15.00 USD").to_string()).unwrap();
    cli_data(&[
        "post",
        "--intent",
        path.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
        "--draft",
        draft,
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let start_producer = || {
        let mut producer = Mcp::start_with(
            &fixture.book,
            &[
                "--cluster",
                "fa.close",
                "--principal",
                "historical-producer",
                "--grant",
                "read",
                "--grant",
                "produce",
            ],
        );
        producer.discover();
        producer
    };
    let mut producer = start_producer();
    let (error, text, result) = call_tool(
        &mut producer,
        "fa_close_dry_run",
        json!({"draft":draft, "period":PERIOD, "certify":true}),
    );
    assert!(!error, "original certification: {text}");
    let original = wire(&text);
    let receipt = &original[1];
    let coordinate = envelope(&result)["coordinate"].clone();
    assert_eq!(producer.finish(), 0);
    cli_data(&[
        "draft",
        "promote",
        draft,
        "--as",
        "independent-controller",
        "--yes",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);

    let before_retry = head(&fixture.book_arg);
    let mut producer = start_producer();
    let (error, text, result) = call_tool(
        &mut producer,
        "fa_close_dry_run",
        json!({
            "draft": draft,
            "period": PERIOD,
            "certify": true,
            "as_known_at": receipt["known_at"].as_u64().unwrap().to_string(),
        }),
    );
    assert!(!error, "historical retry: {text}");
    let recovered = wire(&text);
    assert_eq!(recovered[0], original[0]);
    assert_eq!(envelope(&result)["coordinate"], coordinate);
    for field in ["oid", "bytes", "known_at", "recorded_at", "output_digest"] {
        assert_eq!(recovered[1][field], receipt[field], "receipt field {field}");
    }
    assert_eq!(producer.finish(), 0);
    assert_eq!(
        head(&fixture.book_arg),
        before_retry + 1,
        "the retry records its access and reuses the original certificate"
    );
}

#[test]
fn prepare_close_macro_rehearses_the_complete_run_without_executing_it() {
    let fixture = Fixture::new();
    let run = "macro-march-close";
    let names = ["macro-first", "macro-second"];
    let mut certificates = Vec::new();
    let mut entries = Vec::new();
    for (name, amount) in names.iter().zip(["15.00 USD", "5.00 USD"]) {
        cli_data(&[
            "draft",
            "new",
            name,
            "--as",
            "macro-close-preparer",
            "--book",
            &fixture.book_arg,
            "--json",
        ]);
        let input = fixture.dir.join(format!("{name}.json"));
        std::fs::write(&input, intent(name, amount).to_string()).unwrap();
        let planned = wire(&cli_data(&[
            "post",
            "--intent",
            input.to_str().unwrap(),
            "--evidence",
            &fixture.evidence,
            "--draft",
            name,
            "--as",
            "macro-close-preparer",
            "--book",
            &fixture.book_arg,
            "--json",
        ]));
        entries.push(planned["entry"].as_str().unwrap().to_string());
        let (exit, output) = cli(&[
            "close",
            "dry-run",
            "--draft",
            name,
            "--period",
            PERIOD,
            "--certify",
            "--book",
            &fixture.book_arg,
            "--json",
        ]);
        assert_eq!(exit, 0, "{output}");
        let certificate = output
            .lines()
            .map(wire)
            .find(|line| line["event"] == json!("report_certificate"))
            .expect("retained original draft review");
        certificates.push(format!(
            "C:{}",
            certificate["data"]["oid"].as_str().unwrap()
        ));
    }
    // Task names sort against the declared dependency, so the rehearsal
    // must follow the graph rather than independently reviewing each draft.
    let tasks = json!([
        {"id": "a-second", "depends_on": ["z-first"], "certificate": certificates[1]},
        {"id": "z-first", "certificate": certificates[0]},
        {"id": "finish", "depends_on": ["a-second"], "transition": "close"},
    ])
    .to_string();
    cli_data(&[
        "close",
        "start",
        "--run",
        run,
        "--period",
        PERIOD,
        "--tasks",
        &tasks,
        "--as",
        "macro-close-controller",
        "--book",
        &fixture.book_arg,
        "--json",
    ]);
    let status = || {
        cli_data(&[
            "close",
            "status",
            "--run",
            run,
            "--book",
            &fixture.book_arg,
            "--json",
        ])
    };
    let periods = || cli_data(&["period", "list", "--book", &fixture.book_arg, "--json"]);
    let original_status = status();
    let original_periods = periods();
    let original_drafts = names.map(|name| fixture.draft(name));
    let original_balances = wire(&fixture.trial_balance());
    let before = head(&fixture.book_arg);
    let mut reader = Mcp::start_with(
        &fixture.book,
        &[
            "--principal",
            "macro-close-reader",
            "--grant",
            "read",
            "--grant",
            "verify",
        ],
    );
    reader.discover();
    let (error, text, result) = call_tool(
        &mut reader,
        "fa_macro_prepare_close",
        json!({"period": PERIOD, "run": run}),
    );
    assert!(!error, "combined macro rehearsal: {text}");
    let data = wire(&text);
    assert_eq!(data["step_count"], json!(5));
    assert_eq!(data["steps"][3]["step"], json!("close_status"));
    assert_eq!(data["steps"][3]["data"], wire(&original_status));
    assert_eq!(data["steps"][4]["step"], json!("close_run_rehearsal"));
    assert_eq!(data["steps"][4]["tool"], json!("fa_close_dry_run"));
    assert_eq!(data["certificates"], json!([]));
    let report = &data["steps"][4]["data"];
    assert_eq!(report["complete_on_trunk"], json!(false));
    let tasks = report["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), 3);
    assert_eq!(tasks[0]["id"], json!("z-first"));
    assert_eq!(tasks[1]["id"], json!("a-second"));
    assert_eq!(tasks[0]["state"], json!("rehearsed"));
    assert_eq!(tasks[1]["state"], json!("rehearsed"));
    assert_eq!(tasks[2]["state"], json!("transition-review-required"));
    let expense = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["code"] == json!("6000"))
        .unwrap();
    assert_eq!(expense["delta"], json!("20.00 USD"));
    let metadata = envelope(&result);
    assert_eq!(metadata["certificate"], JsonValue::Null);
    assert_eq!(metadata["authority"]["ops"], json!(["read", "verify"]));

    // Native period binding and missing-run refusals must survive the macro.
    for arguments in [
        json!({"period": "FY2026-P04", "run": run}),
        json!({"period": PERIOD, "run": "unknown-close-run"}),
    ] {
        let (error, text, _) = call_tool(&mut reader, "fa_macro_prepare_close", arguments);
        assert!(error, "an invalid run selection must refuse: {text}");
    }
    assert_eq!(reader.finish(), 0);
    // Bound reads journal their access receipts. They cannot also publish a
    // certificate, draft promotion, completion receipt or period transition.
    assert!(!access_receipts_since(&fixture.book_arg, before, "macro-close-reader").is_empty());
    assert_eq!(status(), original_status);
    assert_eq!(periods(), original_periods);
    let mut after = wire(&fixture.trial_balance());
    after["known_at"] = original_balances["known_at"].clone();
    assert_eq!(after, original_balances);
    for (index, name) in names.iter().enumerate() {
        assert_eq!(fixture.draft(name), original_drafts[index]);
        fixture.assert_unposted(&entries[index]);
    }
}

#[test]
fn completed_close_statements_over_stdio_match_the_original_package() {
    let fixture = Fixture::new();
    let native = |args: &[&str]| {
        let mut argv = args.to_vec();
        argv.extend(["--book", &fixture.book_arg, "--json"]);
        let (code, stdout) = cli(&argv);
        assert_eq!(code, 0, "{args:?}: {stdout}");
        stdout.lines().map(wire).collect::<Vec<_>>()
    };
    let certificate = |events: &[JsonValue]| {
        events
            .iter()
            .find(|line| line["event"] == "report_certificate")
            .unwrap()["data"]["oid"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let charge = fixture.dir.join("package-rent.json");
    std::fs::write(&charge, intent("package-rent", "93.50 USD").to_string()).unwrap();
    native(&[
        "post",
        "--intent",
        charge.to_str().unwrap(),
        "--evidence",
        &fixture.evidence,
    ]);
    let controller = "package-controller";
    let approver = "package-approver";
    let key = fixture.dir.join("package-approver.key");
    let key = key.to_str().unwrap();
    native(&["principal", "key", "new", "--out", key]);
    native(&[
        "principal",
        "key",
        "add",
        "--sign-key",
        key,
        "--as",
        approver,
    ]);
    for definition in ["balance-sheet", "income-statement"] {
        let report = native(&["statement", definition, "--for", PERIOD, "--certify"]);
        let oid = certificate(&report);
        let planned = native(&[
            "statement",
            "issue",
            "--certificate",
            &oid,
            "--issued-to",
            "auditor",
            "--dry-run",
            "--as",
            controller,
        ]);
        let plan = &planned[0]["data"];
        let file = fixture.dir.join(format!("{definition}.plan"));
        std::fs::write(&file, plan["bytes"].as_str().unwrap()).unwrap();
        let approved = native(&[
            "approve",
            "--proposal",
            plan["proposal_digest"].as_str().unwrap(),
            "--as",
            approver,
            "--sign-key",
            key,
        ]);
        native(&[
            "statement",
            "issue",
            "--plan",
            file.to_str().unwrap(),
            "--approval",
            approved[0]["data"]["approval_vid"].as_str().unwrap(),
            "--as",
            controller,
        ]);
    }
    let run = "reviewed-issued-statements";
    native(&[
        "close",
        "start",
        "--run",
        run,
        "--period",
        PERIOD,
        "--tasks",
        r#"{"statement_package":"auditor","transition":"close"}"#,
        "--as",
        controller,
    ]);
    let review = || certificate(&native(&["close", "dry-run", "--run", run, "--certify"]));
    native(&[
        "close",
        "run",
        "--run",
        run,
        "--rehearsal",
        &review(),
        "--as",
        controller,
        "--yes",
    ]);
    let transition = fixture.dir.join("finish-package.plan");
    native(&[
        "close",
        "step",
        "--run",
        run,
        "--task",
        "finish",
        "--key",
        "finish-package",
        "--reason",
        "AuditComplete",
        "--dry-run",
        "--plan-out",
        transition.to_str().unwrap(),
        "--as",
        controller,
    ]);
    native(&[
        "close",
        "step",
        "--run",
        run,
        "--task",
        "finish",
        "--plan",
        transition.to_str().unwrap(),
        "--rehearsal",
        &review(),
        "--as",
        controller,
        "--yes",
    ]);
    let expected = native(&[
        "close",
        "status",
        "--run",
        run,
        "--package-audience",
        "auditor",
    ]);
    let data: Vec<_> = expected.iter().map(|line| line["data"].clone()).collect();
    let original = data.last().unwrap();
    let digest = original["digest"].as_str().unwrap().to_string();
    assert_eq!(original["statements"].as_array().unwrap().len(), 2);
    assert!(data[1]["lines"].to_string().contains("93.50"));

    let before = head(&fixture.book_arg);
    let principal = "read-only-package-auditor";
    let mut reader = Mcp::start_with(
        &fixture.book,
        &[
            "--cluster",
            "fa.close",
            "--principal",
            principal,
            "--grant",
            "read",
        ],
    );
    reader.discover();
    let (error, status, _) = call_tool(&mut reader, "fa_close_status", json!({"run":run}));
    assert!(!error, "{status}");
    assert_eq!(wire(&status)["run"]["complete"], json!(true));
    let (error, body, result) = call_tool(
        &mut reader,
        "fa_close_status",
        json!({"run":run,"package_audience":"auditor","digest":digest}),
    );
    assert!(!error, "{body}");
    assert_eq!(wire(&body), JsonValue::Array(data));
    let metadata = envelope(&result);
    assert_eq!(
        metadata["events"],
        json!(["statement", "statement", "completed_close_statements"])
    );
    assert_eq!(
        metadata["coordinate"],
        expected.last().unwrap()["coordinate"]
    );
    assert_eq!(metadata["authority"]["ops"], json!(["read"]));
    for (arguments, reason) in [
        (
            json!({"run":run,"digest":digest}),
            "--digest requires --package-audience",
        ),
        (
            json!({"run":run,"package_audience":"lender"}),
            "different audience",
        ),
        (
            json!({"run":run,"package_audience":"auditor","digest":"00".repeat(32)}),
            "expected commitment",
        ),
    ] {
        let (error, refusal, _) = call_tool(&mut reader, "fa_close_status", arguments);
        assert!(error && refusal.contains(reason), "{refusal}");
    }
    assert_eq!(reader.finish(), 0);
    // Only the bound reader's documented access receipts may have advanced the book.
    let accesses = access_receipts_since(&fixture.book_arg, before, principal);
    assert!(!accesses.is_empty());
    assert!(accesses.iter().all(|command| command == "close status"));
}
