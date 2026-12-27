//! One entry of every kind a book records, each made with the real commands
//! in a book of its own, for the offline checks in `statement_diff.rs`
//! (fa-r8zg.29). A kind the verifier stores under the wrong rule makes an
//! honest book read as altered, so every kind needs a case here.

use super::*;

/// A book with a chart, an open period, one document and one posting.
pub(super) struct Case {
    pub fixture: Fixture,
    evidence: String,
}

/// One kind of entry, and what makes it.
pub(super) struct Kind {
    pub name: &'static str,
    /// The class stored at a derived identity, and how many of its entries
    /// the act records. The trace must list them, or the case proves nothing.
    pub derived: Option<(&'static str, usize)>,
    pub act: fn(&Case),
}

const POLICY: &str = "PolicyControl";
const SWEEP: &str = "SweepControl";
const SCHEDULE: &str = "ScheduleControl";
const HOLD: &str = "HoldControl";

/// Noon UTC on 2026-03-15 and on 2026-04-01.
const MARCH_NS: u64 = 1_773_576_000_000_000_000;
const APRIL_NS: u64 = 1_775_044_800_000_000_000;

impl Case {
    pub(super) fn new() -> Self {
        let dir = temp_dir();
        let book = dir.join("book");
        let case = Self {
            fixture: Fixture { dir, book },
            evidence: String::new(),
        };
        case.ok(&[
            "book",
            "create",
            "--name",
            "Entry kinds",
            "--opening-date",
            "2026-01-01",
            "--time-zone",
            "UTC",
        ]);
        let chart = case.file(
            "chart.json",
            r#"{"accounts":[
                {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
                {"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},
                {"code":"3000","name":"Equity","type":"Equity","unit":"USD"},
                {"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},
                {"code":"6000","name":"Rent","type":"Expense","unit":"USD"},
                {"code":"6010","name":"Rent north","type":"Expense","unit":"USD"},
                {"code":"6020","name":"Rent south","type":"Expense","unit":"USD"}
            ]}"#,
        );
        case.ok(&["chart", "import", &chart]);
        case.ok(&["period", "create", "--fiscal-year", "2026"]);
        case.ok(&["period", "open", "FY2026-P03"]);
        let evidence = case.document("receipt.txt", "Retained receipts.", "Receipt");
        let case = Self { evidence, ..case };
        case.post("opening-sale", "4000", "100.00", &[]);
        case
    }

    /// Run `fa` on this book. It must succeed; every event is returned.
    fn events(&self, args: &[&str]) -> Vec<Json> {
        let output = Command::new(env!("CARGO_BIN_EXE_fa"))
            .arg("--book")
            .arg(&self.fixture.book)
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()
            .expect("run fa");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        assert!(
            output.status.success(),
            "{args:?}\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let registry = fa_cli::verbs::registry().expect("registry");
        stdout
            .lines()
            .map(|line| {
                registry
                    .check_line(line)
                    .unwrap_or_else(|error| panic!("{args:?}: {error}\n{line}"));
                json::parse(line).expect("one JSON event")
            })
            .collect()
    }

    /// The last event of a command that must succeed.
    pub(super) fn ok(&self, args: &[&str]) -> Json {
        self.events(args)
            .pop()
            .unwrap_or_else(|| panic!("{args:?} printed no event"))
    }

    pub(super) fn path(&self, name: &str) -> String {
        self.fixture.dir.join(name).display().to_string()
    }

    fn file(&self, name: &str, contents: &str) -> String {
        write(&self.fixture.dir, name, contents)
    }

    fn document(&self, name: &str, contents: &str, kind: &str) -> String {
        let source = self.file(name, contents);
        let added = self.ok(&[
            "document",
            "add",
            &source,
            "--kind",
            kind,
            "--grade",
            "HumanUpload",
        ]);
        text(&added, "oid").to_string()
    }

    /// An intent that debits cash and credits `credit`. `fields` starts it.
    fn intent(&self, key: &str, fields: &str, credit: &str, amount: &str) -> String {
        self.file(
            &format!("{key}.json"),
            &format!(
                r#"{{{fields}"effective_date":"2026-03-10","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        )
    }

    fn submit(&self, intent: &str, more: &[&str]) -> String {
        let mut args = vec!["post", "--intent", intent, "--evidence", &self.evidence];
        args.extend_from_slice(more);
        text(&self.ok(&args), "vid").to_string()
    }

    pub(super) fn post(&self, key: &str, credit: &str, amount: &str, more: &[&str]) -> String {
        self.submit(&self.intent(key, "", credit, amount), more)
    }

    /// Correct `entry` with `fa replace`: cash against `credit`, `amount`
    /// this time. Returns the Replacement's identity as the book gives it.
    pub(super) fn replace(&self, entry: &str, credit: &str, amount: &str) -> String {
        let corrected = self.file(
            "corrected.json",
            &format!(
                r#"{{"legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"{credit}","amount":"{amount} USD"}}]}}"#
            ),
        );
        let corrected = self.ok(&[
            "replace",
            entry,
            "--reason",
            "WrongAmount",
            "--intent",
            &corrected,
            "--evidence",
            &self.evidence,
        ]);
        text(&corrected, "replacement").to_string()
    }

    fn approve(&self, digest: &str, who: &str) -> String {
        let key = signing_key(&self.fixture.book, who);
        let approved = self.ok(&[
            "approve",
            "--proposal",
            digest,
            "--as",
            who,
            "--sign-key",
            &key,
        ]);
        text(&approved, "approval_vid").to_string()
    }

    /// Run `command` to a saved plan, have `approvers` approve the exact
    /// proposal, then commit that plan.
    fn planned(&self, name: &str, command: &[&str], terms: &[&str], approvers: &[&str]) {
        let plan = self.path(&format!("{name}.plan"));
        let mut args = command.to_vec();
        args.extend_from_slice(terms);
        args.extend(["--plan-out", &plan]);
        let planned = self.ok(&args);
        let digest = text(&planned, "proposal_digest");
        let approvals: Vec<String> = approvers
            .iter()
            .map(|who| self.approve(digest, who))
            .collect();
        let mut args = command.to_vec();
        args.extend(["--plan", &plan]);
        for approval in &approvals {
            args.extend(["--approval", approval]);
        }
        self.ok(&args);
    }

    /// Commit corroborated time evidence, which only a host process records.
    fn tick(&self, unix_ns: u64) {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let cx = runtime.request_cx_with_budget(asupersync::types::Budget::INFINITE);
        let witness = Capability::embedded(fgdb_types::VId(7), &["witness"]).unwrap();
        let mut book = self.fixture.open();
        runtime
            .block_on(book.record_tick(&cx, unix_ns, true, &witness))
            .unwrap()
            .unwrap();
    }

    fn adjusting(&self) -> String {
        let fields = r#""class":"Adjusting","reverse_on":"2026-04-01","#;
        self.submit(&self.intent("adjusting", fields, "4000", "2.00"), &[])
    }

    fn hold(&self) -> String {
        let order = self.document("order.txt", "PRESERVATION ORDER", "CourtOrder");
        let placed = self.ok(&[
            "hold",
            "place",
            "--authority",
            &order,
            "--subject",
            &self.evidence,
            "--effective",
            "2026-03-15",
            "--description",
            "Hold",
        ]);
        text(&placed, "hold_vid").to_string()
    }

    fn recurring(&self) {
        let template = self.file(
            "rent.json",
            &format!(
                r#"{{"effective_date":"2026-03-31","description":"Rent","idempotency_key":"rent","evidence":["{}"],"legs":[{{"side":"debit","account":"6000","amount":"50.00 USD"}},{{"side":"credit","account":"1000","amount":"50.00 USD"}}]}}"#,
                self.evidence
            ),
        );
        self.planned(
            "recurring",
            &["schedule", "recurring", "create", "rent"],
            &[
                "--template",
                &template,
                "--every-months",
                "1",
                "--month-end",
                "ClampToMonthEnd",
                "--dry-run",
            ],
            &["controller"],
        );
    }

    /// Issue a capability and return its commitment.
    pub(super) fn capability(&self) -> String {
        let token = self.path("bot.token");
        let issued = self.ok(&[
            "capability",
            "issue",
            "--holder",
            "bot",
            "--profile",
            "agent",
            "--op",
            "read",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--out",
            &token,
        ]);
        text(&issued, "commitment").to_string()
    }

    pub(super) fn revoke(&self, commitment: &str) {
        self.ok(&[
            "capability",
            "revoke",
            "--commitment",
            commitment,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--yes",
        ]);
    }

    /// Prove one saved certificate offline: `bundle produce`, then the real
    /// `fa-verify` process on the exported files alone.
    pub(super) fn verify_offline(&self, name: &str, state: &str, key: &str) -> (i32, String) {
        let produced = self.ok(&[
            "bundle",
            "produce",
            "--certificate",
            &self.path(&format!("{name}.certificate")),
            "--state",
            state,
        ]);
        let receipt = unhex(text(&produced, "receipt"));
        std::fs::write(self.path(&format!("{name}.receipt")), receipt).unwrap();
        self.check_bundle(name, &bytes(&produced), key)
    }

    pub(super) fn check_bundle(&self, name: &str, bundle: &[u8], key: &str) -> (i32, String) {
        let path = self.path(&format!("{name}.bundle"));
        std::fs::write(&path, bundle).unwrap();
        let output = Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .args(["report", &path, "--key", key, "--receipt"])
            .arg(self.path(&format!("{name}.receipt")))
            .arg("--json")
            .output()
            .expect("run fa-verify");
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8(output.stdout).expect("UTF-8 verifier output"),
        )
    }

    /// Save the certificate of one report beside the book, and return the
    /// report's own event.
    pub(super) fn certify(&self, name: &str, report: &[&str]) -> Json {
        let path = self.path(&format!("{name}.certificate"));
        let mut args = report.to_vec();
        args.extend(["--certificate-out", &path]);
        self.events(&args).swap_remove(0)
    }

    /// A certified income-statement trace of every publication after `before`.
    pub(super) fn trace(&self, name: &str, before: u64, basis: &[&str]) -> Json {
        let (before, after) = (before.to_string(), self.fixture.head().to_string());
        let mut args = vec!["statement", "trace"];
        args.extend_from_slice(basis);
        args.extend([
            "--definition",
            "income-statement",
            "--for",
            "FY2026-P03",
            "--before",
            &before,
            "--after",
            &after,
        ]);
        self.certify(name, &args)
    }

    /// The latest checkpoint state and the key that signed it.
    pub(super) fn checkpointed(&self) -> (String, String) {
        let state = self.fixture.checkpoint();
        let state = text(&state, "oid").to_string();
        let signed = exported(
            &self.fixture.book,
            &["signed-checkpoint", "--state", &state],
        );
        (state, text(&signed, "checkpoint_public_key").to_string())
    }
}

const fn plain(name: &'static str, act: fn(&Case)) -> Kind {
    Kind {
        name,
        derived: None,
        act,
    }
}

const fn derived(name: &'static str, class: &'static str, entries: usize, act: fn(&Case)) -> Kind {
    Kind {
        name,
        derived: Some((class, entries)),
        act,
    }
}

pub(super) const ENTRY_KINDS: &[Kind] = &[
    plain("posting", |c| {
        c.post("sale", "4000", "1.00", &[]);
    }),
    plain("posting by a second principal", |c| {
        c.post("sale", "4000", "1.00", &["--as", "clerk"]);
    }),
    plain("signed approval", |c| {
        c.approve(&"5a".repeat(32), "controller");
    }),
    plain("reversal", |c| {
        let entry = c.post("mistake", "4000", "1.00", &[]);
        c.ok(&["reverse", &entry, "--reason", "WrongAccount"]);
    }),
    plain("scheduled reversal", |c| {
        c.adjusting();
    }),
    // No later entry refers to the correction (fa-trhi).
    derived("replacement", "Replacement", 1, |c| {
        let entry = c.post("wrong-amount", "4000", "1.00", &[]);
        c.replace(&entry, "4000", "2.00");
    }),
    plain("reserved hold", |c| {
        let intent = c.intent("held", r#""class":"Pending","#, "4000", "1.00");
        c.ok(&["reserve", "--intent", &intent, "--evidence", &c.evidence]);
    }),
    plain("account open", |c| {
        let account = c.file(
            "account.json",
            r#"{"code":"6100","name":"Supplies","type":"Expense","unit":"USD"}"#,
        );
        c.ok(&["chart", "open", &account, "--opened", "2026-01-01"]);
    }),
    plain("account role", |c| {
        c.ok(&["chart", "role", "3000", "retained_earnings"]);
    }),
    plain("next period open", |c| {
        c.ok(&["period", "open", "FY2026-P04"]);
    }),
    plain("next fiscal year", |c| {
        c.ok(&["period", "create", "--fiscal-year", "2027"]);
    }),
    plain("period close", |c| {
        c.ok(&["period", "open", "FY2026-P02"]);
        c.ok(&["period", "soft-close", "FY2026-P02"]);
        c.ok(&[
            "period",
            "close",
            "FY2026-P02",
            "--reason",
            "Scheduled",
            "--yes",
        ]);
    }),
    plain("document", |c| {
        c.document("note.txt", "A later note.", "Receipt");
    }),
    plain("document attestation", |c| {
        c.ok(&["attest", "review", &c.evidence, "--as", "reviewer"]);
    }),
    plain("draft", |c| {
        c.ok(&["draft", "new", "close-03"]);
    }),
    plain("scenario fork", |c| {
        c.ok(&["scenario", "fork", "what-if"]);
    }),
    plain("party", |c| {
        let party = c.file(
            "party.json",
            r#"{"code":"V1","kind":"Vendor","name":"Vendor"}"#,
        );
        c.ok(&["party", "add", &party]);
    }),
    plain("legal entity", |c| {
        let entity = c.file(
            "entity.json",
            r#"{"code":"ACME-DE","name":"Acme GmbH","jurisdiction":"DE","functional_unit":"USD","formed":"2019-04-01"}"#,
        );
        c.ok(&["entity", "add", &entity]);
    }),
    plain("dimension value", |c| {
        c.ok(&["dimension", "add", "cost_center", "CC10", "--name", "Ops"]);
    }),
    plain("native subledger", |c| {
        c.ok(&[
            "subledger",
            "add",
            "AR",
            "--control",
            "1200",
            "--kind",
            "receivables",
        ]);
    }),
    plain("engagement", |c| {
        c.ok(&[
            "engagement",
            "open",
            "AUDIT",
            "--kind",
            "audit",
            "--period",
            "FY2026-P03",
            "--overall",
            "100.00 USD",
            "--performance",
            "75.00 USD",
            "--clearly-trivial",
            "5.00 USD",
        ]);
    }),
    plain("exchange rate", |c| {
        let quote = c.file(
            "quote.json",
            r#"{"base_unit":"USD","quote_unit":"EUR","rate_num":"6","rate_den":"5","rounding":"HalfEven","as_of":"2026-03-16","retrieved_at_ns":1773619200000000000,"purpose":"spot_close","source":"retained quote"}"#,
        );
        c.ok(&["fx", "rate", "add", "--from-json", &quote]);
    }),
    plain("legal hold", |c| {
        c.hold();
    }),
    plain("recurring schedule", Case::recurring),
    plain("restatement case", |c| {
        c.ok(&[
            "case",
            "open",
            "--kind",
            "Restatement",
            "--periods",
            "FY2026-P03",
        ]);
    }),
    plain("rule proposal", |c| {
        let rule = c.file(
            "sale.rule",
            "rule sale v1 for event Sale {\n  inputs { fee: amount(\"USD\") }\n  let cash = event.resource(\"cash\", \"USD\")\n  debit \"1000\" cash + fee\n  credit \"4000\" cash + fee\n}",
        );
        c.ok(&["rule", "propose", &rule]);
    }),
    plain("recorded finding", |c| {
        c.ok(&["finding", "record", "jet.weekend"]);
    }),
    plain("lot policy", |c| {
        let account = c.file(
            "inventory.json",
            r#"{"code":"1400","name":"Inventory","type":"Asset","unit":"any"}"#,
        );
        c.ok(&["chart", "open", &account, "--opened", "2026-01-01"]);
        c.ok(&[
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
            "inventory-policy",
        ]);
    }),
    plain("bank import", |c| {
        let statement = c.file(
            "statement.csv",
            "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,BANK-1,USD,2026-03-31,0.00,10.00,2026-03-05,2026-03-05,CRDT,10.00,Payer,R-1\n",
        );
        c.ok(&[
            "bank",
            "import",
            &statement,
            "--bank-format",
            "csv",
            "--account",
            "1000",
        ]);
    }),
    plain("retention policy", |c| {
        let authority = c.document("authority.txt", "Retain for 365 days.", "Contract");
        c.planned(
            "retention",
            &[
                "document",
                "retention",
                "activate",
                "--grant",
                "rule_change",
            ],
            &[
                "--authority",
                &authority,
                "--scope",
                "book",
                "--floor-days",
                "365",
                "--from",
                "2026-01-01",
                "--dry-run",
            ],
            &["controller", "auditor"],
        );
    }),
    plain("allocation", |c| {
        c.post("rent-refund", "6000", "40.00", &[]);
        let intent = c.file(
            "allocation.json",
            r#"{"source":"6000","source_side":"credit","total":"40.00 USD","effective_date":"2026-03-10","idempotency_key":"allocation","description":"Rent by site","method":"largest_remainder","targets":[{"account":"6010","weight":1},{"account":"6020","weight":3}]}"#,
        );
        let review = c.path("allocation.review");
        let reviewed = c.ok(&["allocate", "--intent", &intent, "--review-out", &review]);
        let digest = text(&reviewed, "review_digest");
        let key = signing_key(&c.fixture.book, "controller");
        let approved = c.ok(&[
            "allocate",
            "approve",
            "--review",
            &review,
            "--digest",
            digest,
            "--as",
            "controller",
            "--sign-key",
            &key,
        ]);
        c.ok(&[
            "allocate",
            "--review",
            &review,
            "--digest",
            digest,
            "--approval",
            text(&approved, "approval_vid"),
        ]);
    }),
    plain("migration", |c| {
        let balances = c.document(
            "legacy.json",
            r#"{"legacy":"trial balance"}"#,
            "Spreadsheet",
        );
        let run = c.file(
            "migration.json",
            &format!(
                r#"{{"run_key":"go-live","source_system":"netsuite","mode":"OpeningOnly","trial_balance":"{balances}","opening_date":"2026-01-01","lines":[{{"account":"1000","unit":"USD","debit":"500.00"}},{{"account":"3000","unit":"USD","credit":"500.00"}}]}}"#
            ),
        );
        c.ok(&["migrate", "open", "--intent", &run]);
        let chunk = c.file(
            "chunk.json",
            &format!(
                r#"{{"effective_date":"2026-01-01","effective_period":"FY2026-OPEN","idempotency_key":"chunk-1","evidence":["{balances}"],"legs":[{{"side":"debit","account":"1000","amount":"500.00 USD"}},{{"side":"credit","account":"3000","amount":"500.00 USD"}}],"description":"Opening balances"}}"#
            ),
        );
        // Migrated balances are admitted only into a locked opening period.
        c.ok(&["period", "open", "FY2026-OPEN"]);
        c.ok(&["period", "soft-close", "FY2026-OPEN"]);
        c.ok(&[
            "period",
            "close",
            "FY2026-OPEN",
            "--reason",
            "Scheduled",
            "--yes",
        ]);
        c.planned(
            "lock",
            &["period", "lock", "FY2026-OPEN"],
            &["--reason", "Scheduled"],
            &["controller"],
        );
        let approvers = ["controller", "auditor"];
        c.planned(
            "chunk",
            &["migrate", "stage", "go-live"],
            &["--intent", &chunk],
            &approvers,
        );
        c.planned(
            "finalize",
            &["migrate", "finalize", "go-live"],
            &[],
            &approvers,
        );
    }),
    derived("capability issue", POLICY, 1, |c| {
        c.capability();
    }),
    derived("capability revoke", POLICY, 2, |c| {
        let commitment = c.capability();
        c.revoke(&commitment);
    }),
    derived("principal key registration", POLICY, 1, |c| {
        signing_key(&c.fixture.book, "controller");
    }),
    derived("principal key retirement", POLICY, 2, |c| {
        let key = signing_key(&c.fixture.book, "controller");
        c.ok(&[
            "principal",
            "key",
            "retire",
            "--sign-key",
            &key,
            "--as",
            "controller",
        ]);
    }),
    derived("principal metadata", POLICY, 1, |c| {
        c.ok(&[
            "principal",
            "register",
            "--name",
            "close-agent",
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
        ]);
    }),
    // Two approver keys are registered on the way to each policy.
    derived("external evidence policy", POLICY, 3, |c| {
        let authority = c.document("policy.txt", "Keep commitments only.", "Contract");
        c.planned(
            "external-evidence",
            &[
                "document",
                "external-policy-set",
                "--grant",
                "rule_change",
                "--as",
                "operator",
            ],
            &[
                "--mode",
                "ByReferenceOnly",
                "--authority",
                &authority,
                "--reason",
                "commitments only",
                "--dry-run",
            ],
            &["controller", "auditor"],
        );
    }),
    derived("witness policy", POLICY, 3, |c| {
        let made = c.ok(&["checkpoint", "witness-key", "--out", &c.path("witness.key")]);
        let witness = format!("{}:witness-1", text(&made, "public_key"));
        c.planned(
            "witness",
            &[
                "checkpoint",
                "policy-set",
                "--grant",
                "rule_change",
                "--as",
                "operator",
            ],
            &[
                "--witness",
                &witness,
                "--quorum",
                "1",
                "--reason",
                "one outside witness",
                "--dry-run",
            ],
            &["controller", "auditor"],
        );
    }),
    derived("expiry sweep", SWEEP, 1, |c| {
        c.tick(MARCH_NS);
        let intent = c.intent("timed", r#""class":"Pending","#, "4000", "1.00");
        c.ok(&[
            "reserve",
            "--intent",
            &intent,
            "--evidence",
            &c.evidence,
            "--timeout-ns",
            "5",
            // Counted from the recorded MARCH_NS tick (fa-o9b7).
            "--no-tick",
        ]);
        c.tick(MARCH_NS + 10);
        assert_eq!(integer(&c.ok(&["sweep", "now"]), "expired"), 1);
    }),
    derived("reversal sweep", SWEEP, 1, |c| {
        c.ok(&["period", "open", "FY2026-P04"]);
        c.adjusting();
        c.tick(APRIL_NS);
        let swept = c.ok(&["schedule", "sweep"]);
        assert_eq!(integer(&swept, "reversals_minted"), 1);
    }),
    // Reversing the entry by hand cancels its scheduled reversal.
    derived("cancelled scheduled reversal", SCHEDULE, 1, |c| {
        let entry = c.adjusting();
        c.ok(&["reverse", &entry, "--reason", "WrongAccount"]);
    }),
    derived("cancelled recurring schedule", SCHEDULE, 2, |c| {
        c.recurring();
        c.ok(&[
            "schedule",
            "recurring",
            "cancel",
            "rent",
            "--reason",
            "lease ended",
        ]);
    }),
    derived("legal hold release", HOLD, 2, |c| {
        let hold = c.hold();
        c.planned(
            "release",
            &["hold", "release", &hold],
            &["--effective", "2026-03-20"],
            &["general_counsel"],
        );
    }),
];

/// Every entry a certified trace lists, in publication order.
pub(super) fn entries(trace: &Json) -> Vec<Json> {
    let Json::Arr(publications) = get(trace, "publications") else {
        panic!("a trace lists its publications: {trace:?}");
    };
    publications
        .iter()
        .flat_map(|publication| match publication.get("entries") {
            Some(Json::Arr(entries)) => entries.clone(),
            other => panic!("a publication lists its entries: {other:?}"),
        })
        .collect()
}

/// What the real verifier process said about one kind.
pub(super) struct Swept {
    pub name: &'static str,
    pub derived: Option<(&'static str, usize)>,
    /// Entries of the derived class the native trace lists.
    pub listed: usize,
    pub elapsed: std::time::Duration,
    /// The report, the exit and the output of `fa-verify`.
    pub reports: Vec<(&'static str, i32, String)>,
}

fn sweep_one(kind: &Kind) -> Swept {
    let started = std::time::Instant::now();
    let case = Case::new();
    let before = case.fixture.head();
    (kind.act)(&case);
    case.post("closing-sale", "4000", "3.00", &[]);
    let trace = case.trace("trace", before, &[]);
    case.trace("functional", before, &["--functional"]);
    case.certify("procedure", &["procedure", "run", "jet.round_amounts"]);
    let (state, key) = case.checkpointed();
    let reports = ["trace", "functional", "procedure"]
        .map(|name| {
            let (exit, output) = case.verify_offline(name, &state, &key);
            (name, exit, output)
        })
        .into();
    let listed = kind.derived.map_or(0, |(class, _)| {
        entries(&trace)
            .iter()
            .filter(|entry| text(entry, "class") == class)
            .count()
    });
    Swept {
        name: kind.name,
        derived: kind.derived,
        listed,
        elapsed: started.elapsed(),
        reports,
    }
}

/// Every kind, each in its own book. Two tests read the result, so it is
/// computed once; the books share nothing and run side by side.
pub(super) fn swept() -> &'static [Swept] {
    static SWEPT: std::sync::OnceLock<Vec<Swept>> = std::sync::OnceLock::new();
    SWEPT.get_or_init(|| {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let workers = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
        std::thread::scope(|scope| {
            let running: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut done = Vec::new();
                        while let Some(kind) = ENTRY_KINDS.get(next.fetch_add(1, Ordering::Relaxed))
                        {
                            done.push(sweep_one(kind));
                        }
                        done
                    })
                })
                .collect();
            running
                .into_iter()
                .flat_map(|worker| worker.join().expect("a kind's commands all succeed"))
                .collect()
        })
    })
}
