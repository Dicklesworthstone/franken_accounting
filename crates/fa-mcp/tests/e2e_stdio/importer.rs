//! End-to-end stdio tests for the importer FX purchase and landed-cost/excise
//! Canon MCP tools (`fa_fx_customs_basis`, `fa_fx_purchase`, `fa_rules_landed_cost`),
//! proving byte-for-byte parity with the CLI front door and post-only
//! branch-confined Agent draft staging without whole-book `read`.

use super::*;

fn wire(text: &str) -> JsonValue {
    fastmcp_rust::serde_json::from_str(text).expect("JSON tool data")
}

struct ImporterFixture {
    dir: PathBuf,
    book: PathBuf,
    book_arg: String,
    book_id: fa::Id128,
    bol_oid: String,
    duty_oid: String,
    excise_oid: String,
    credit_oid: String,
    invoice_oid: String,
    customs_rate: String,
    prepay_rate: String,
    recog_rate: String,
}

impl ImporterFixture {
    fn new() -> Self {
        let dir = tmp("importer-mcp");
        let book = dir.join("book");
        let book_arg = book.display().to_string();
        let created = wire(&cli_data(&[
            "book",
            "create",
            "--book",
            &book_arg,
            "--name",
            "Importer MCP",
            "--json",
        ]));
        let book_hex = created["book_id"].as_str().expect("book_id");
        let book_id = fa::Id128(u128::from_str_radix(book_hex, 16).unwrap().to_be_bytes());

        let chart = dir.join("chart.json");
        std::fs::write(
            &chart,
            r#"{"accounts":[
                {"code":"1010","name":"Foreign Bank EUR","type":"Asset","unit":"EUR"},
                {"code":"1150","name":"Excise Credit Receivable","type":"Asset","unit":"USD"},
                {"code":"1350","name":"Supplier Prepayments","type":"Asset","unit":"USD"},
                {"code":"1400","name":"Inventory Lots","type":"Asset","unit":"any"},
                {"code":"1410","name":"Inventory In Transit","type":"Asset","unit":"USD"},
                {"code":"1490","name":"Inventory Quantity Offset","type":"Equity","unit":"SHARE"},
                {"code":"2010","name":"Foreign AP EUR","type":"Liability","unit":"EUR"},
                {"code":"2050","name":"Freight Clearing","type":"Liability","unit":"USD"},
                {"code":"2060","name":"Duty Clearing","type":"Liability","unit":"USD"},
                {"code":"2070","name":"Excise Liability","type":"Liability","unit":"USD"},
                {"code":"2991","name":"FX Conversion Clearing","type":"Equity","unit":"any"},
                {"code":"5100","name":"Cost of Goods Sold","type":"Expense","unit":"USD"}
            ]}"#,
        )
        .unwrap();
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
        cli_data(&[
            "period",
            "open",
            "FY2026-P03",
            "--book",
            &book_arg,
            "--json",
        ]);
        cli_data(&[
            "chart",
            "lot-policy",
            "set",
            "--account",
            "1400",
            "--law",
            "FIFO",
            "--regime",
            "US-GAAP",
            "--date",
            "2026-03-01",
            "--key",
            "mcp-inventory-policy",
            "--book",
            &book_arg,
            "--json",
        ]);

        let add_doc = |fname: &str, body: &str| {
            let p = dir.join(fname);
            std::fs::write(&p, body).unwrap();
            let added = wire(&cli_data(&[
                "document",
                "add",
                p.to_str().unwrap(),
                "--kind",
                "Invoice",
                "--grade",
                "HumanUpload",
                "--book",
                &book_arg,
                "--json",
            ]));
            format!("D:{}", added["oid"].as_str().expect("doc oid"))
        };
        let bol_oid = add_doc("bol.txt", "Bill of Lading BOL-MCP-1");
        let duty_oid = add_doc("duty.txt", "Customs Entry Summary CBP-MCP-1");
        let excise_oid = add_doc("excise.txt", "Excise Filing EX-MCP-1");
        let credit_oid = add_doc("credit.txt", "CBMA Entitlement CR-MCP-1");
        let invoice_oid = add_doc("invoice.txt", "Foreign Supplier Invoice INV-MCP-1");

        let add_rate = |fname: &str, num: &str, den: &str, as_of: &str| {
            let p = dir.join(fname);
            std::fs::write(
                &p,
                format!(
                    r#"{{"base_unit":"USD","quote_unit":"EUR","rate_num":"{num}","rate_den":"{den}","rounding":"HalfEven","as_of":"{as_of}","retrieved_at_ns":1700000000000000000,"purpose":"spot_close","source":"ecb-official"}}"#
                ),
            )
            .unwrap();
            let added = wire(&cli_data(&[
                "fx",
                "rate",
                "add",
                "--from-json",
                p.to_str().unwrap(),
                "--book",
                &book_arg,
                "--json",
            ]));
            format!("D:{}", added["oid"].as_str().expect("rate oid"))
        };
        let customs_rate = add_rate("rate-customs.json", "115", "100", "2026-03-10");
        let prepay_rate = add_rate("rate-prepay.json", "110", "100", "2026-03-05");
        let recog_rate = add_rate("rate-recog.json", "120", "100", "2026-03-10");

        Self {
            dir,
            book,
            book_arg,
            book_id,
            bol_oid,
            duty_oid,
            excise_oid,
            credit_oid,
            invoice_oid,
            customs_rate,
            prepay_rate,
            recog_rate,
        }
    }

    fn write_json(&self, name: &str, value: &JsonValue) -> String {
        let p = self.dir.join(name);
        std::fs::write(&p, value.to_string()).unwrap();
        p.to_str().unwrap().to_string()
    }
}

#[test]
fn importer_fx_and_landed_cost_tools_work_over_stdio_with_cli_parity_and_confined_drafts() {
    let f = ImporterFixture::new();

    // 1. Whole-book analyst session exposing both `fa.fx` and `fa.rules`.
    let analyst_start = head(&f.book_arg);
    let mut analyst = Mcp::start_with(
        &f.book,
        &[
            "--cluster",
            "fa.fx",
            "--cluster",
            "fa.rules",
            "--principal",
            "importer-analyst",
            "--grant",
            "read",
            "--grant",
            "post",
        ],
    );
    analyst.discover();

    let listed = analyst.result("tools/list", json!({}));
    let names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "fa_fx_customs_basis",
        "fa_fx_purchase",
        "fa_rules_landed_cost",
    ] {
        assert!(
            names.contains(&expected),
            "expected {expected} in tools/list: {names:?}"
        );
    }

    // 1a. `fa_fx_customs_basis` matches `fa fx customs-basis` byte for byte.
    let customs_req = json!({
        "foreign_invoice": "10000.00 EUR",
        "rate": f.customs_rate,
    });
    let customs_file = f.write_json("customs.json", &customs_req);
    let expected_customs = cli_data(&[
        "fx",
        "customs-basis",
        "--from-json",
        &customs_file,
        "--book",
        &f.book_arg,
        "--json",
    ]);
    let (error, text, _) = call_tool(
        &mut analyst,
        "fa_fx_customs_basis",
        json!({"request": customs_req}),
    );
    assert!(!error, "fa_fx_customs_basis: {text}");
    assert_eq!(text, expected_customs);
    assert_eq!(wire(&text)["customs_value"], json!("11500.00 USD"));
    assert_eq!(wire(&text)["sets_book_carrying_value"], json!(false));

    // Host-path smuggling into `request` (string instead of inline JSON object) is refused.
    let bad_path = analyst.request(
        "tools/call",
        json!({
            "name": "fa_fx_customs_basis",
            "arguments": {"request": "/etc/passwd"},
        }),
    );
    assert!(
        bad_path.get("error").is_some() || bad_path["result"]["isError"].as_bool() == Some(true),
        "non-object request must be refused: {bad_path}"
    );

    // 1b. `fa_fx_purchase` prepayment preview and `--dry-run` rehearsal.
    let prepay_req = json!({
        "kind": "prepayment",
        "date": "2026-03-05",
        "key": "mcp-fx-prepay-1",
        "description": "MCP advance supplier wire",
        "evidence": [f.invoice_oid],
        "prepayment_account": "1350",
        "foreign_cash_account": "1010",
        "conversion_account": "2991",
        "foreign_amount": "4000.00 EUR",
        "rate": f.prepay_rate,
    });
    let (error, text, _) = call_tool(
        &mut analyst,
        "fa_fx_purchase",
        json!({"request": prepay_req}),
    );
    assert!(!error, "fa_fx_purchase preview: {text}");
    let prepay_data = wire(&text);
    assert_eq!(prepay_data["kind"], json!("prepayment"));
    assert_eq!(prepay_data["carrying_base"], json!("4400.00 USD"));
    assert_eq!(prepay_data["prepayment_leg_ordinal"], json!(0));
    assert_eq!(prepay_data["proposal_digest"].as_str().unwrap().len(), 64);

    let (error, dry_text, _) = call_tool(
        &mut analyst,
        "fa_fx_purchase",
        json!({"request": prepay_req, "dry_run": true}),
    );
    assert!(!error, "fa_fx_purchase dry_run: {dry_text}");
    let dry_data = wire(&dry_text);
    assert!(
        dry_data["proposal_digest"].as_str().is_some(),
        "dry_run returns a posting plan: {dry_text}"
    );

    let recog_req = json!({
        "kind": "recognition",
        "date": "2026-03-10",
        "key": "mcp-fx-recog-1",
        "description": "MCP container recognition",
        "evidence": [f.invoice_oid],
        "lot_account": "1410",
        "payable_account": "2010",
        "conversion_account": "2991",
        "total_foreign_invoice": "10000.00 EUR",
        "rate": f.recog_rate,
        "prepayment": null,
    });
    let (error, recog_text, _) = call_tool(
        &mut analyst,
        "fa_fx_purchase",
        json!({"request": recog_req}),
    );
    assert!(!error, "fa_fx_purchase recognition preview: {recog_text}");
    let recog_data = wire(&recog_text);
    assert_eq!(recog_data["kind"], json!("recognition"));
    assert_eq!(recog_data["carrying_base"], json!("12000.00 USD"));
    assert_eq!(recog_data["unpaid_foreign"], json!("10000.00 EUR"));
    assert_eq!(recog_data["unpaid_base"], json!("12000.00 USD"));

    // 1c. `fa_rules_landed_cost` combined evaluation (no capitalize) and multi-version backtest
    //     both match `fa rule landed-cost` byte for byte.
    let eval_req = json!({
        "mode": "evaluate",
        "container": {
            "container_id": "CONT-MCP-01",
            "effective_date": "2026-03-10",
            "lots": [
                {"lot_code": "LOT-A", "quantity": 100, "weight": 600, "fob_value": "6000.00 USD"},
                {"lot_code": "LOT-B", "quantity": 100, "weight": 400, "fob_value": "4000.00 USD"},
            ],
        },
        "rule": {
            "name": "importer_lc",
            "version": 1,
            "unit": "USD",
            "inventory_account": "1400",
            "lot_dimension": "lot",
            "components": [
                {
                    "name": "ocean_freight",
                    "kind": "ocean_freight",
                    "clearing_account": "2050",
                    "value_spec": {"kind": "declared_amount"},
                    "basis": "weight",
                    "allocation": {"law": "LargestRemainder"},
                },
                {
                    "name": "duty",
                    "kind": "duty",
                    "clearing_account": "2060",
                    "value_spec": {"kind": "declared_rate", "rounding": "HalfEven"},
                    "basis": "value",
                    "allocation": {"law": "LargestRemainder"},
                },
            ],
        },
        "inputs": [
            {"component": "ocean_freight", "source_document": f.bol_oid, "amount": "1000.00 USD"},
            {"component": "duty", "source_document": f.duty_oid, "rate_num": "5", "rate_den": "100", "basis_amount": "10000.00 USD"},
        ],
        "excise": {
            "rule": {
                "name": "importer_excise",
                "version": 1,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "liability_account": "2070",
                "credit_receivable_account": "1150",
                "treatment": "capitalize",
                "rounding": "HalfEven",
            },
            "inputs": [
                {
                    "lot_code": "LOT-A",
                    "taxability": {"kind": "taxable", "rate_num": "200", "rate_den": "1", "volume_basis": 100, "source_document": f.excise_oid},
                    "entitlement": {"entitlement_document": f.credit_oid, "eligible_quantity": 50, "amount": "50.00 USD"},
                },
                {
                    "lot_code": "LOT-B",
                    "taxability": {"kind": "explicit_zero_rate", "source_document": f.excise_oid, "declaration_note": "Accessory"},
                },
            ],
        },
    });
    let eval_file = f.write_json("lc-eval.json", &eval_req);
    let expected_eval = cli_data(&[
        "rule",
        "landed-cost",
        "--from-json",
        &eval_file,
        "--book",
        &f.book_arg,
        "--json",
    ]);
    let (error, text, _) = call_tool(
        &mut analyst,
        "fa_rules_landed_cost",
        json!({"request": eval_req}),
    );
    assert!(!error, "fa_rules_landed_cost evaluate: {text}");
    assert_eq!(text, expected_eval);
    assert_eq!(wire(&text)["total_capitalized"], json!("1650.00 USD"));

    let backtest_req = json!({
        "mode": "backtest",
        "container": eval_req["container"],
        "rules": [
            eval_req["rule"],
            {
                "name": "importer_lc",
                "version": 2,
                "unit": "USD",
                "inventory_account": "1400",
                "lot_dimension": "lot",
                "components": [
                    {
                        "name": "ocean_freight",
                        "kind": "ocean_freight",
                        "clearing_account": "2050",
                        "value_spec": {"kind": "declared_amount"},
                        "basis": "value",
                        "allocation": {"law": "EqualSplitResidualFirst"},
                    },
                    {
                        "name": "duty",
                        "kind": "duty",
                        "clearing_account": "2060",
                        "value_spec": {"kind": "declared_rate", "rounding": "HalfEven"},
                        "basis": "value",
                        "allocation": {"law": "LargestRemainder"},
                    },
                ],
            },
        ],
        "inputs": eval_req["inputs"],
    });
    let bt_file = f.write_json("lc-bt.json", &backtest_req);
    let expected_bt = cli_data(&[
        "rule",
        "landed-cost",
        "--from-json",
        &bt_file,
        "--book",
        &f.book_arg,
        "--json",
    ]);
    let (error, text, _) = call_tool(
        &mut analyst,
        "fa_rules_landed_cost",
        json!({"request": backtest_req}),
    );
    assert!(!error, "fa_rules_landed_cost backtest: {text}");
    assert_eq!(text, expected_bt);
    assert_eq!(wire(&text)["versions_count"], json!(2));

    assert_eq!(analyst.finish(), 0);
    // Every analyst call was read-only/rehearsal: ONLY AccessEvent receipts moved the frontier.
    let receipts = access_receipts_since(&f.book_arg, analyst_start, "importer-analyst");
    assert_eq!(
        receipts,
        vec!["fx customs-basis", "rule landed-cost", "rule landed-cost"],
        "expected exact access receipts for every read-only analyst tool call: {receipts:?}"
    );

    // 2. Post-only branch-confined Agent token (NO `read` op):
    //    - Refuses `fa_fx_customs_basis`, preview `fa_fx_purchase`, and preview `fa_rules_landed_cost`;
    //    - Stages foreign prepayment, foreign recognition, and capitalized lot acquisition into its owned draft.
    let draft_name = "agent-importer-draft";
    let branch_hex = fa::draft_branch(f.book_id, draft_name).to_hex();
    let agent_token = f.dir.join("agent-importer.token");
    let agent_token_str = agent_token.display().to_string();
    cli_data(&[
        "capability",
        "issue",
        "--holder",
        "importer-mcp-agent",
        "--profile",
        "agent",
        "--op",
        "post",
        "--branch",
        &branch_hex,
        "--out",
        &agent_token_str,
        "--as",
        "steward",
        "--grant",
        "issue_capability",
        "--grant",
        "post",
        "--book",
        &f.book_arg,
        "--json",
    ]);

    let mut agent = Mcp::start_with(
        &f.book,
        &[
            "--token",
            &agent_token_str,
            "--cluster",
            "fa.draft",
            "--cluster",
            "fa.fx",
            "--cluster",
            "fa.rules",
        ],
    );
    agent.discover();

    let (error, text, _) = call_tool(
        &mut agent,
        "fa_draft_manage",
        json!({"action": "new", "name": draft_name, "description": "Agent importer stdio draft"}),
    );
    assert!(!error, "open agent draft: {text}");

    // Read-requiring calls refuse with FA-REF-011 (exit 7).
    for (tool, args) in [
        ("fa_fx_customs_basis", json!({"request": customs_req})),
        ("fa_fx_purchase", json!({"request": prepay_req})),
        ("fa_rules_landed_cost", json!({"request": eval_req})),
    ] {
        let (error, text, _) = call_tool(&mut agent, tool, args);
        assert!(
            error,
            "{tool} without draft must refuse for post-only agent: {text}"
        );
        let err = structured_error(&text);
        assert_eq!(err["exit"], json!(7), "{tool}: {err}");
        assert_eq!(err["refusal_id"], json!("FA-REF-011"), "{tool}: {err}");
    }

    // Stage foreign prepayment and recognition into the confined draft without `read`.
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_fx_purchase",
        json!({"request": prepay_req, "draft": draft_name}),
    );
    assert!(
        !error,
        "confined agent fa_fx_purchase prepay --draft: {text}"
    );
    assert_eq!(wire(&text)["name"], json!(draft_name));
    assert_eq!(wire(&text)["draft"].as_str().unwrap().len(), 32);

    let (error, text, _) = call_tool(
        &mut agent,
        "fa_fx_purchase",
        json!({"request": recog_req, "draft": draft_name}),
    );
    assert!(
        !error,
        "confined agent fa_fx_purchase recog --draft: {text}"
    );
    assert_eq!(wire(&text)["name"], json!(draft_name));
    assert_eq!(wire(&text)["draft"].as_str().unwrap().len(), 32);

    // Stage capitalized lot acquisition into the confined draft without `read`.
    let mut cap_eval_req = eval_req.clone();
    cap_eval_req["capitalize"] = json!({
        "lot_code": "LOT-A",
        "inventory_account": "1400",
        "quantity_offset_account": "1490",
        "quantity": "100.000000 SHARE",
        "purchase_cost_account": "1410",
        "purchase_cost": "6000.00 USD",
        "key": "mcp-agent-cap-lot-a",
        "description": "Agent capitalized LOT-A",
        "evidence": [f.bol_oid, f.duty_oid, f.excise_oid],
    });
    let (error, text, _) = call_tool(
        &mut agent,
        "fa_rules_landed_cost",
        json!({"request": cap_eval_req, "draft": draft_name}),
    );
    assert!(
        !error,
        "confined agent fa_rules_landed_cost --draft: {text}"
    );
    assert_eq!(wire(&text)["name"], json!(draft_name));
    assert_eq!(wire(&text)["draft"].as_str().unwrap().len(), 32);

    // Promotion is host-only and refused over MCP.
    let (error, promote_err, _) = call_tool(
        &mut agent,
        "fa_draft_manage",
        json!({"action": "promote", "name": draft_name}),
    );
    assert!(error, "promotion over MCP must refuse: {promote_err}");

    assert_eq!(agent.finish(), 0);

    // Owner verifies the draft holds exactly 3 planned intents and trunk remains untouched.
    let shown = wire(&cli_data(&[
        "draft",
        "show",
        draft_name,
        "--book",
        &f.book_arg,
        "--json",
    ]));
    assert_eq!(shown["draft"]["intents"], json!(3), "{shown}");
    let tb = wire(&cli_data(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--book",
        &f.book_arg,
        "--json",
    ]));
    assert!(
        tb["rows"].as_array().unwrap().is_empty(),
        "agent draft staging must never post to trunk: {tb}"
    );

    // The Agent's bound token cannot confirm `--yes` on the host CLI (launch-bound guard),
    // and even on the host CLI the draft's owner cannot self-promote (SoD: exit 7).
    let (agent_token_promote_exit, agent_token_promote_out) = cli(&[
        "draft",
        "promote",
        draft_name,
        "--yes",
        "--token",
        &agent_token_str,
        "--book",
        &f.book_arg,
        "--json",
    ]);
    assert_eq!(
        agent_token_promote_exit, 2,
        "bound token must not supply --yes for promotion: {agent_token_promote_out}"
    );
    let (self_promote_exit, self_promote_out) = cli(&[
        "draft",
        "promote",
        draft_name,
        "--as",
        "importer-mcp-agent",
        "--yes",
        "--book",
        &f.book_arg,
        "--json",
    ]);
    assert_eq!(
        self_promote_exit, 7,
        "draft owner must not self-promote (SoD): {self_promote_out}"
    );

    // 3. A distinct Human controller promotes the Agent's 3-intent draft onto trunk,
    //    and every account balance + FIFO COGS relief ties to the exact penny.
    let promoted = wire(&cli_data(&[
        "draft",
        "promote",
        draft_name,
        "--as",
        "importer-controller",
        "--yes",
        "--book",
        &f.book_arg,
        "--json",
    ]));
    assert_eq!(promoted["name"], json!(draft_name), "{promoted}");

    let post_tb = wire(&cli_data(&[
        "tb",
        "--period",
        "FY2026-P03",
        "--book",
        &f.book_arg,
        "--json",
    ]));
    assert_eq!(post_tb["balanced"], json!(true), "{post_tb}");
    let rows = post_tb["rows"].as_array().expect("tb rows");
    for (code, expected_net) in [
        ("1010", "-4000.00 EUR"),
        ("1150", "50.00 USD"),
        ("1350", "4400.00 USD"),
        ("1400", "7050.00 USD"),
        ("1400", "100.000000 SHARE"),
        ("1410", "6000.00 USD"),
        ("1490", "-100.000000 SHARE"),
        ("2010", "-10000.00 EUR"),
        ("2050", "-600.00 USD"),
        ("2060", "-300.00 USD"),
        ("2070", "-200.00 USD"),
    ] {
        assert!(
            rows.iter()
                .any(|r| r["code"] == json!(code) && r["net"] == json!(expected_net)),
            "expected promoted TB row {code} net {expected_net}: {rows:?}"
        );
    }

    // Rehearse FIFO disposal of half the promoted capitalized lot (50/100 SHARE -> exact 3525.00 USD COGS).
    let disposed = cli_data(&[
        "dispose",
        "--account",
        "1400",
        "--quantity",
        "50.000000 SHARE",
        "--quantity-offset",
        "1490",
        "--cost-offset",
        "5100",
        "--date",
        "2026-03-15",
        "--key",
        "mcp-promoted-dispose-half",
        "--evidence",
        &f.bol_oid,
        "--dry-run",
        "--book",
        &f.book_arg,
        "--json",
    ]);
    assert!(
        disposed.contains("3525.00 USD"),
        "FIFO relief of 50/100 SHARE must relieve exact half of 7050.00 USD promoted basis: {disposed}"
    );
}
