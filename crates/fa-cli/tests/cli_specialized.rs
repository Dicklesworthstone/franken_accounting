//! CLI integration tests for intercompany, Part 370, principal keys, and
//! proportional posts (split from `tests/cli.rs`, fa-r8zg.5).
#![forbid(unsafe_code)]

mod cli_support;
use cli_support::*;

#[path = "cli/intercompany.rs"]
mod intercompany;
#[path = "cli/part370.rs"]
mod part370;
#[path = "cli/principal_key.rs"]
mod principal_key;
#[path = "cli/proportional_post.rs"]
mod proportional_post;

mod reader_cards {
    use super::part370::{bank, ok};
    use super::*;

    fn deposit_credit(report: &str, expected: &str) {
        let balance = doc(report);
        let mut rows = arr(&balance, "rows")
            .iter()
            .filter(|r| text(r, "code") == "2810");
        let row = rows.next().expect("DEP-1001 liability");
        assert_eq!(text(row, "credits"), expected);
        assert_eq!(text(row, "debits"), "0.00 USD");
        assert!(rows.next().is_none());
        assert_eq!(field(report, "balanced"), Some("true"));
    }

    #[test]
    fn historical_examiner_package_survives_isolated_estate_activity() -> std::io::Result<()> {
        let (dir, book, evidence) = bank()?;
        let run = |args: &[&str]| ok(&book, args[0], args);
        let order_file = write(&dir, "order.txt", "SYNTHETIC ORDER APPOINTING RECEIVER");
        let order = doc(&run(&[
            "document",
            "add",
            &order_file,
            "--kind",
            "CourtOrder",
            "--grade",
            "HumanUpload",
            "--json",
        ]));
        let authority = text(&order, "oid");
        let at = int(&order, "recorded_at").expect("appointment receipt");
        let seq = at.to_string();
        let original = dir.join("original").display().to_string();
        let later = dir.join("later").display().to_string();
        let export = |known: &str, path: &str| {
            doc(&run(&[
                "export",
                "part370",
                "--as-of",
                "2026-04-10",
                "--as-known-at",
                known,
                "--out",
                path,
                "--json",
            ]))
        };
        let issued = export(&seq, &original);
        assert_eq!(int(&issued, "known_at"), Some(at));
        for (key, n) in [
            ("customers", 3),
            ("accounts", 5),
            ("participants", 6),
            ("pending", 1),
        ] {
            assert_eq!(int(&issued, key), Some(n));
        }
        let digest = text(&issued, "certificate_digest");
        let cert = dir.join("appointment.cert").display().to_string();
        let saved = run(&[
            "tb",
            "--period",
            "FY2026-P04",
            "--as-known-at",
            &seq,
            "--certificate-out",
            &cert,
            "--json",
        ]);
        let first = saved.lines().next().unwrap();
        deposit_credit(first, "180000.00 USD");
        assert_eq!(int(&doc(&saved), "known_at"), Some(at));
        assert_eq!(field(first, "certificate"), Some(text(&doc(&saved), "oid")));

        let post = |name: &str, date: &str, amount: &str, extra: &[&str]| {
            let file = write(
                &dir,
                &format!("{name}.json"),
                &format!(
                    r#"{{"effective_date":"{date}","idempotency_key":"{name}","legs":[{{"side":"debit","account":"1000","amount":"{amount} USD"}},{{"side":"credit","account":"2810","amount":"{amount} USD"}}]}}"#
                ),
            );
            let mut argv = vec!["post", "--intent", &file, "--evidence", &evidence, "--json"];
            argv.extend_from_slice(extra);
            run(&argv)
        };
        let late = doc(&post("late", "2026-04-05", "75000.00", &[]));
        let late_seq = int(&late, "recorded_at").expect("backdated deposit receipt");
        assert!(late_seq > at);
        let new = export("HEAD", &later);
        assert_eq!(int(&new, "known_at"), Some(late_seq));
        assert_ne!(text(&new, "certificate_digest"), digest);
        // Both packages are genuine. Only the first answers the order.
        let verify = |path: &str, flags: &[&str], code: i32| {
            let mut argv = vec!["verify", "export", "part370", path, "--json"];
            argv.extend_from_slice(flags);
            let (exit, out, err) = fa(Some(&book), &argv);
            assert_eq!(exit, code, "{argv:?}: {out}\n{err}");
            doc(&out)
        };
        let request = [
            "--expect-as-of",
            "2026-04-10",
            "--expect-known-at",
            &seq,
            "--expect-accounts",
            "5",
            "--expect-package",
            digest,
        ];
        let before = verify(&original, &request, 0);
        assert_eq!(int(&before, "known_at"), Some(at));
        assert_eq!(int(&verify(&later, &[], 0), "known_at"), Some(late_seq));
        for (flag, pin) in [
            ("--expect-known-at", seq.as_str()),
            ("--expect-package", digest),
        ] {
            let failure = verify(&later, &[flag, pin], 8);
            assert_eq!(text(failure.get("detail").unwrap(), "expectation"), flag);
        }

        let fork = doc(&run(&[
            "book",
            "fork",
            "receivership",
            "--at",
            &seq,
            "--authority",
            authority,
            "--json",
        ]));
        assert_eq!(int(&fork, "appointment"), Some(at));
        let hold = text(&fork, "hold_vid");
        let estate = post(
            "estate",
            "2026-04-12",
            "321.99",
            &["--scenario", "receivership"],
        );
        assert_eq!(field(&estate, "event"), Some("scenario_run"));
        // Each command reopens the book. Test reach, not just the hold's label.
        let shown = run(&["document", "hold", "show", hold, "--json"]);
        assert_eq!(int(&doc(&shown), "through"), Some(at));
        assert_eq!(field(&shown, "active"), Some("true"));
        for (subject, held) in [
            (evidence.as_str(), true),
            (authority, true),
            (text(&late, "vid"), false),
        ] {
            let listed = doc(&run(&[
                "document",
                "hold",
                "list",
                "--subject",
                subject,
                "--json",
            ]));
            let holds = listed
                .get("holds")
                .and_then(Json::as_arr)
                .expect("hold list");
            assert_eq!(holds.len(), usize::from(held), "{subject}");
            if held {
                assert_eq!(holds[0].as_str(), Some(hold));
            }
        }
        for (selectors, expected) in [
            (&["--as-known-at", seq.as_str()][..], "180000.00 USD"),
            (&[][..], "255000.00 USD"),
            (&["--branch", "scenario:receivership"][..], "180321.99 USD"),
        ] {
            let mut argv = vec!["tb", "--period", "FY2026-P04", "--json"];
            argv.extend_from_slice(selectors);
            deposit_credit(&run(&argv), expected);
        }
        assert_eq!(run(&["replay", &cert, "--json"]), format!("{first}\n"));
        assert_eq!(verify(&original, &request, 0), before);
        Ok(())
    }
}
