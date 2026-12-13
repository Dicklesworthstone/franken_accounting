//! Fiscal flows and opening stocks at a single CPA checkpoint (fa-msaz).
use super::cli_support::*;

struct Year {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl Year {
    fn new(name: &str) -> std::io::Result<Self> {
        let dir = tmp(name)?;
        let book = dir.join("book");
        let mut f = Self {
            dir,
            book,
            evidence: String::new(),
        };
        f.ok(&[
            "book",
            "create",
            "--name",
            "June close",
            "--year-start-month",
            "7",
        ]);
        let chart = write(
            &f.dir,
            "chart.json",
            r#"{"accounts":[
            {"code":"1000","name":"Cash","type":"Asset","unit":"USD"},
            {"code":"1200","name":"Receivable","type":"Asset","unit":"USD"},
            {"code":"4000","name":"Sales","type":"Revenue","unit":"USD"},
            {"code":"6000","name":"Fees","type":"Expense","unit":"USD"}
        ]}"#,
        );
        f.ok(&["chart", "import", &chart]);
        f.ok(&["chart", "role", "1200", "receivable"]);
        for year in ["2024", "2025", "2026"] {
            f.ok(&["period", "create", "--fiscal-year", year]);
        }
        for period in ["FY2024-P12", "FY2025-P01", "FY2025-P12", "FY2026-P01"] {
            f.ok(&["period", "open", period]);
        }
        f.evidence = source_doc(&f.dir, &f.book);
        Ok(f)
    }

    fn run(&self, args: &[&str], expected: i32) -> String {
        let mut argv = args.to_vec();
        argv.push("--json");
        let (exit, out, err) = fa(Some(&self.book), &argv);
        assert_eq!(exit, expected, "{args:?}\n{out}\n{err}");
        if exit != 0 {
            assert_eq!(out.lines().count(), 1, "{out}");
            for field in [
                "population_count",
                "scope_digest",
                "findings_digest",
                "sample_digest",
            ] {
                assert!(!out.contains(field), "{out}");
            }
        }
        out
    }

    fn ok(&self, args: &[&str]) -> String {
        self.run(args, 0)
    }

    fn post(
        &self,
        key: &str,
        day: &str,
        accounts: (&str, &str),
        amount: &str,
        settles: Option<&str>,
    ) -> (String, String) {
        let (dr, cr) = accounts;
        let relief = settles.map_or_else(String::new, |invoice| {
            format!(r#","settles":[{{"entry":"{invoice}","ordinal":0,"amount":"{amount} USD"}}]"#)
        });
        let file = write(
            &self.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"{day}","description":"x","idempotency_key":"{key}","legs":[{{"side":"debit","account":"{dr}","amount":"{amount} USD"}},{{"side":"credit","account":"{cr}","amount":"{amount} USD"{relief}}}]}}"#
            ),
        );
        let entry = doc(&self.ok(&["post", "--intent", &file, "--evidence", &self.evidence]));
        (
            text(&entry, "vid").to_owned(),
            int(&entry, "recorded_at").unwrap().to_string(),
        )
    }

    fn jet(&self, at: &str) -> String {
        self.ok(&["jet", "--period", "FY2025", "--known-at", at])
    }

    fn draw(&self, at: &str) -> String {
        self.ok(&[
            "sample",
            "mus",
            "--population",
            "ar-open",
            "--seed",
            "20260115",
            "--interval",
            "50000.00 USD",
            "--period",
            "FY2025",
            "--as-known-at",
            at,
        ])
    }
}

fn audit(out: &str) -> Json {
    let first = out.lines().next().unwrap();
    assert_eq!(field(first, "event"), Some("audit_scope"), "{first}");
    doc(first)
}

#[test]
fn off_calendar_year_excludes_prior_postings_and_late_correction() -> std::io::Result<()> {
    let f = Year::new("jet-june")?;
    let expense = ("6000", "1000");
    let (prior, _) = f.post("prior", "2024-06-30", expense, "11.00", None);
    let (first, _) = f.post("first", "2024-07-01", expense, "12.00", None);
    let (last, _) = f.post("last", "2025-06-30", expense, "13.00", None);
    let (after, pin) = f.post("after", "2025-07-01", expense, "14.00", None);
    let jet = f.jet(&pin);
    let year = audit(&jet);
    assert_eq!(text(&year, "effective_from"), "2024-07-01");
    assert_eq!(text(&year, "effective_through"), "2025-06-30");
    assert_eq!(int(&year, "population_count"), Some(2));
    let thin = jet
        .lines()
        .map(doc)
        .find(|r| text(r, "procedure") == "jet.thin_descriptions")
        .unwrap();
    let actual: Vec<_> = arr(&thin, "findings")
        .iter()
        .map(|r| text(&arr(r, "cites")[0], "entry"))
        .collect();
    let mut expected = [first.as_str(), last.as_str()];
    // Equal severity and statistic are ranked by canonical citation
    // bytes. Entry IDs encode as u128 little endian, unlike item_id text.
    expected.sort_by_key(|vid| u128::from_str_radix(vid, 16).unwrap().to_le_bytes());
    assert_eq!(actual, expected, "{}", year.render());
    assert!(!jet.contains(&prior) && !jet.contains(&after));
    let digits = f.ok(&[
        "benford",
        "--scope",
        "expenses",
        "--period",
        "FY2025",
        "--known-at",
        &pin,
    ]);
    let projected = audit(&digits);
    assert_eq!(text(&projected, "selection"), "benford-Expense");
    assert_eq!(int(&projected, "population_count"), Some(2));
    assert_eq!(
        text(&projected, "scope_digest"),
        text(&year, "scope_digest")
    );
    assert_ne!(
        text(&projected, "population_digest"),
        text(&year, "population_digest")
    );
    assert_eq!(arr(&doc(&digits), "ran").len(), 3);
    let (late, moved) = f.post("correction", "2024-07-01", ("1000", "6000"), "2.00", None);
    let replay = f.jet(&pin);
    assert_eq!(audit(&replay), year);
    assert!(!replay.contains(&late));
    let now = f.jet(&moved);
    assert!(now.contains(&late));
    assert_eq!(int(&audit(&now), "population_count"), Some(3));
    // A reversal changes liveness, yet both the original and reversal are
    // still whole journal entries in the flow population.
    let reversed = doc(&f.ok(&[
        "reverse",
        &first,
        "--reason",
        "Duplicate",
        "--effective",
        "2024-07-01",
    ]));
    assert_eq!(text(&reversed, "target"), first);
    let current = int(&reversed, "recorded_at").unwrap().to_string();
    assert_eq!(int(&audit(&f.jet(&current)), "population_count"), Some(4));
    let live = f.ok(&[
        "benford",
        "--scope",
        "expenses",
        "--period",
        "FY2025",
        "--known-at",
        &current,
    ]);
    assert_eq!(int(&audit(&live), "population_count"), Some(2));
    assert_eq!(audit(&f.jet(&pin)), year);
    Ok(())
}

#[test]
fn opening_receivable_and_in_period_relief_reconcile_to_sample() -> std::io::Result<()> {
    let f = Year::new("mus-june")?;
    let sale = ("1200", "4000");
    let receipt = ("1000", "1200");
    let (opening, _) = f.post("opening", "2024-06-30", sale, "100000.00", None);
    let (new, _) = f.post("new", "2024-07-01", sale, "65000.00", None);
    f.post("paid", "2025-06-30", receipt, "40000.00", Some(&opening));
    let (_, pin) = f.post("next", "2025-07-01", receipt, "10000.00", Some(&opening));
    let draw = f.draw(&pin);
    let scope = audit(&draw);
    let items = doc(&draw);
    assert_eq!(text(&items, "as_of"), "2025-06-30");
    assert_eq!(text(&items, "population_total"), "125000.00 USD");
    assert_eq!(int(&items, "seed"), Some(20260115));
    let mut expected = [
        (format!("{opening}:00000"), "60000.00 USD"),
        (format!("{new}:00000"), "65000.00 USD"),
    ];
    expected.sort();
    let selected: Vec<_> = arr(&items, "selected")
        .iter()
        .map(|r| (text(r, "item_id").to_owned(), text(r, "book_value")))
        .collect();
    assert_eq!(selected, expected, "{}", scope.render());
    assert_eq!(int(&scope, "population_count"), Some(2));
    assert_eq!(
        text(&scope, "scope_digest"),
        text(&audit(&f.jet(&pin)), "scope_digest")
    );
    let replay = text(&items, "replay_command");
    assert!(
        replay.contains("--population ar-open")
            && replay.contains(text(&scope, "population_digest"))
    );
    let (_, later) = f.post("late", "2025-06-30", receipt, "5000.00", Some(&opening));
    assert_eq!(audit(&f.draw(&pin)), scope);
    assert_eq!(
        text(&doc(&f.draw(&later)), "population_total"),
        "120000.00 USD"
    );
    Ok(())
}

#[test]
fn recipient_matches_the_witnessed_chain_before_replaying_a_population() -> std::io::Result<()> {
    let f = Year::new("witness-june")?;
    f.post("fees", "2024-07-01", ("6000", "1000"), "88.00", None);
    let created = doc(&f.ok(&["checkpoint", "create", "--grant", "witness"]));
    let path = |name| f.dir.join(name).display().to_string();
    let secret = path("reviewer.key");
    let cp = path("reviewed.cp");
    let witness = doc(&f.ok(&["checkpoint", "witness-key", "--out", &secret]));
    f.ok(&[
        "checkpoint",
        "witness",
        "--grant",
        "witness",
        "--key",
        &secret,
        "--out",
        &cp,
    ]);
    let verify = |key: &str| {
        Command::new(env!("CARGO_BIN_FILE_FA_VERIFY"))
            .args([
                "checkpoint",
                &cp,
                "--key",
                text(&created, "public_key"),
                "--witness",
                key,
                "--json",
            ])
            .output()
    };
    let checked = verify(text(&witness, "public_key"))?;
    let report = String::from_utf8(checked.stdout).unwrap();
    assert!(checked.status.success(), "{report}");
    assert!(!verify(&"00".repeat(32))?.status.success());
    let chain = field(&report, "substrate_chain_commitment").expect("signed chain");
    let pin = int(&created, "through_seq").unwrap().to_string();
    assert_eq!(field(&report, "through_seq"), Some(pin.as_str()));
    let run = |expected, exit| {
        f.run(
            &[
                "jet",
                "--period",
                "FY2025",
                "--known-at",
                &pin,
                "--expect-chain",
                expected,
            ],
            exit,
        )
    };
    let accepted = audit(&run(chain, 0));
    assert_eq!(text(&accepted, "substrate_chain_commitment"), chain);
    assert_eq!(text(&accepted, "book_id"), text(&created, "book"));
    let wrong_chain = run(&"00".repeat(32), 3);
    assert!(wrong_chain.contains("FA-REF-211"), "{wrong_chain}");
    Ok(())
}

#[test]
fn pinned_cpa_replay_rejects_population_substitution() -> std::io::Result<()> {
    let f = Year::new("pin-june")?;
    let (_, pin) = f.post("fees", "2024-07-01", ("6000", "1000"), "88.00", None);
    let year = audit(&f.jet(&pin));
    let digest = text(&year, "population_digest");
    assert_eq!(digest.len(), 64);
    let mut valid = vec![
        "jet",
        "--period",
        "FY2025",
        "--known-at",
        &pin,
        "--expect-population",
        digest,
    ];
    assert_eq!(audit(&f.ok(&valid)), year);
    valid[0] = "benford";
    let substituted = f.run(&valid, 3);
    assert!(substituted.contains("FA-REF-211"), "{substituted}");
    f.run(&["jet", "--period", "FY2025"], 2);
    for bad in ["HEAD", "2025-06-30T00:00:00Z", "0"] {
        f.run(&["jet", "--period", "FY2025", "--known-at", bad], 2);
    }
    f.run(
        &[
            "jet",
            "--period",
            "FY2025",
            "--known-at",
            &pin,
            "--effective-through",
            "2025-06-30",
        ],
        2,
    );
    let missing = f.run(&["jet", "--period", "FY2027", "--known-at", &pin], 3);
    assert!(missing.contains("FA-REF-210"), "{missing}");
    f.run(
        &[
            "jet",
            "--period",
            "FY2025",
            "--known-at",
            &pin,
            "--engagement",
            "absent",
        ],
        7,
    );
    let token = f.dir.join("audit.token").display().to_string();
    let issued = f.ok(&[
        "capability",
        "issue",
        "--holder",
        "cpa",
        "--profile",
        "auditor",
        "--op",
        "read",
        "--op",
        "verify",
        "--op",
        "produce",
        "--redaction",
        "1",
        "--known-at-most",
        &pin,
        "--out",
        &token,
        "--grant",
        "issue_capability",
        "--grant",
        "read",
        "--grant",
        "verify",
        "--grant",
        "produce",
    ]);
    let read = [
        "--token",
        &token,
        "jet",
        "--period",
        "FY2025",
        "--known-at",
        &pin,
    ];
    assert_eq!(int(&audit(&f.ok(&read)), "population_count"), Some(1));
    let beyond = (pin.parse::<u64>().unwrap() + 1).to_string();
    f.run(
        &[
            "--token",
            &token,
            "jet",
            "--period",
            "FY2025",
            "--known-at",
            &beyond,
        ],
        7,
    );
    f.ok(&[
        "capability",
        "revoke",
        "--commitment",
        field(&issued, "commitment").unwrap(),
        "--grant",
        "issue_capability",
        "--yes",
    ]);
    let denied = f.run(&read, 7);
    assert!(denied.contains("FA-REF-023"), "{denied}");
    Ok(())
}

#[test]
fn engagement_requires_the_original_firm_and_all_registered_periods_at_the_pin()
-> std::io::Result<()> {
    let f = Year::new("firm-june")?;
    let (_, before) = f.post("fees", "2024-07-01", ("6000", "1000"), "88.00", None);
    let list = doc(&f.ok(&["period", "list"]));
    let periods: Vec<_> = arr(&list, "periods")
        .iter()
        .map(|p| text(p, "code"))
        .filter(|code| code.starts_with("FY2025-"))
        .collect();
    assert!(periods.len() >= 12);
    for (name, codes) in [("limited", &periods[..1]), ("whole", &periods[..])] {
        let mut open = vec![
            "engagement",
            "open",
            name,
            "--kind",
            "audit",
            "--overall",
            "500.00 USD",
            "--performance",
            "375.00 USD",
            "--clearly-trivial",
            "25.00 USD",
        ];
        for code in codes {
            open.extend(["--period", *code]);
        }
        f.ok(&open);
    }
    let info = f.ok(&["book", "info"]);
    let pin = field(&info, "known_at").unwrap();
    let command = |at, name, exit| {
        f.run(
            &[
                "jet",
                "--period",
                "FY2025",
                "--known-at",
                at,
                "--engagement",
                name,
            ],
            exit,
        )
    };
    command(&before, "whole", 7);
    command(pin, "limited", 7);
    let bound = audit(&command(pin, "whole", 0));
    assert_eq!(text(&bound, "engagement"), "whole");
    assert_eq!(text(&bound, "engagement_digest").len(), 64);
    assert_ne!(
        text(&bound, "scope_digest"),
        text(&audit(&f.jet(pin)), "scope_digest")
    );
    f.run(
        &[
            "jet",
            "--period",
            "FY2025",
            "--known-at",
            pin,
            "--engagement",
            "whole",
            "--as",
            "other-firm",
        ],
        7,
    );
    Ok(())
}
