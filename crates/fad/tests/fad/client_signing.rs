//! A principal keeps its signing key while the daemon owns the writer lease.
//! Exercise the public preparation and detached commit over a real Unix socket.

use super::*;

fn daemon_head(book: &str) -> u64 {
    let (exit, out, error) = fad(&["status", "--book", book, "--json"]);
    assert_eq!(exit, 0, "{out}{error}");
    field(&out, "known_at")
        .expect("daemon's current coordinate")
        .parse()
        .expect("numeric frontier")
}

#[test]
fn client_signs_approval_while_fad_keeps_the_writer_lease_and_cannot_read_key_files() {
    let dir = tmp("client-signing");
    let (book, evidence) = book(&dir);
    let b = book.display().to_string();
    let current_key = dir.join("controller.key").display().to_string();
    let wrong_key = dir.join("unrelated.key").display().to_string();
    let token_path = dir.join("controller.token").display().to_string();
    for key in [&current_key, &wrong_key] {
        ok(&["principal", "key", "new", "--out", key, "--json"]);
    }
    ok(&[
        "principal",
        "key",
        "add",
        "--sign-key",
        &current_key,
        "--as",
        "controller",
        "--date",
        "2026-03-15",
        "--key",
        "controller-signing-key",
        "--book",
        &b,
        "--via",
        "direct",
        "--json",
    ]);
    ok(&[
        "capability",
        "issue",
        "--holder",
        "controller",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "approve",
        "--book-scope",
        "--out",
        &token_path,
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
    let scoped_token = dir.join("reviewer.token").display().to_string();
    ok(&[
        "capability",
        "issue",
        "--holder",
        "controller",
        "--profile",
        "human",
        "--op",
        "read",
        "--op",
        "approve",
        "--book-scope",
        "--account",
        "6000",
        "--account",
        "1000",
        "--period",
        "FY2026-P03",
        "--class",
        "Original",
        "--ceiling",
        "15.00 USD",
        "--out",
        &scoped_token,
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
    // Long text on every leg: the signing request shows it all and passes
    // the 4,096 bytes it was once limited to (fa-r8zg.43). The credit is two
    // legs, so the entry's amount stays what the approver's ceiling judges.
    let (description, memo) = ("d".repeat(1000), "m".repeat(500));
    let review = |name: &str, amount: &str, half: &str| {
        let input = write(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{name}","description":"{description}","legs":[{{"side":"debit","account":"6000","amount":"{amount} USD","memo":"{memo}"}},{{"side":"credit","account":"1000","amount":"{half} USD","memo":"{memo}"}},{{"side":"credit","account":"1000","amount":"{half} USD","memo":"{memo}"}}]}}"#
            ),
        );
        let path = dir.join(format!("{name}.review")).display().to_string();
        let reviewed = ok(&[
            "post",
            "--intent",
            &input,
            "--evidence",
            &evidence,
            "--review-out",
            &path,
            "--book",
            &b,
            "--json",
        ]);
        let digest = field(&reviewed, "review_digest").unwrap().to_owned();
        let proposal = field(&reviewed, "proposal_digest").unwrap().to_owned();
        (path, digest, proposal)
    };
    let (review_path, review_digest, proposal_digest) = review("bounded-rent", "12.00", "6.00");
    let (over_limit, over_digest, _) = review("excessive-rent", "16.00", "8.00");
    // Prepare a real receivable and a portable reviewed payment before the
    // writer starts serving. Both the review and the key stay client-side.
    let chart = write(
        &dir,
        "receivables.json",
        r#"{"accounts":[{"code":"1100","name":"Accounts Receivable","type":"Asset","unit":"USD"},{"code":"4000","name":"Sales","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--book", &b, "--json"]);
    let post_invoice = |name: &str| {
        let invoice = write(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{name}","legs":[{{"side":"debit","account":"1100","amount":"10.00 USD"}},{{"side":"credit","account":"4000","amount":"10.00 USD"}}]}}"#
            ),
        );
        let posted = ok(&[
            "post",
            "--intent",
            &invoice,
            "--evidence",
            &evidence,
            "--book",
            &b,
            "--json",
        ]);
        field(&posted, "vid").unwrap().to_string()
    };
    let target = post_invoice("reviewed-invoice");
    let second_target = post_invoice("second-review-invoice");
    let payment = write(
        &dir,
        "settlement.json",
        &format!(
            r#"{{"effective_date":"2026-03-15","idempotency_key":"reviewed-payment","evidence":["{evidence}"],"legs":[{{"side":"debit","account":"1000","amount":"8.00 USD"}},{{"side":"credit","account":"1100","amount":"8.00 USD"}}],"payment_leg":1,"targets":[{{"entry":"{target}","ordinal":0}}]}}"#
        ),
    );
    let payment_path = dir.join("payment.review").display().to_string();
    let exported = ok(&[
        "settle",
        "--intent",
        &payment,
        "--review-out",
        &payment_path,
        "--book",
        &b,
        "--json",
    ]);
    let payment_digest = field(&exported, "review_digest").unwrap();
    let payment_proposal = field(&exported, "proposal_digest").unwrap();
    let group = write(
        &dir,
        "group-settlement.json",
        &format!(
            r#"{{
            "effective_date":"2026-03-15","idempotency_key":"group-payment","evidence":["{evidence}"],
            "legs":[
                {{"side":"debit","account":"1000","amount":"6.00 USD"}},
                {{"side":"credit","account":"1100","amount":"3.00 USD"}},
                {{"side":"credit","account":"1100","amount":"3.00 USD"}}
            ],
            "payments":[
                {{"payment_leg":1,"targets":[{{"entry":"{target}","ordinal":0}}]}},
                {{"payment_leg":2,"targets":[{{"entry":"{second_target}","ordinal":0}}]}}
            ]
        }}"#
        ),
    );
    let group_path = dir.join("group.review").display().to_string();
    let group_exported = ok(&[
        "settle",
        "--intent",
        &group,
        "--review-out",
        &group_path,
        "--book",
        &b,
        "--json",
    ]);
    let group_digest = field(&group_exported, "review_digest").unwrap();
    let group_proposal = field(&group_exported, "proposal_digest").unwrap();
    let token = std::fs::read(&token_path).expect("issued holder token");
    let digest = "4a".repeat(32);
    let reg = registry().expect("verbs.toml");
    let socket = book.join(&reg.daemon.socket);
    // The daemon has no files-root grant. The client's key path can only be
    // resolved in the client process; publication must still use the daemon.
    let mut daemon = start_without_files_root(&book);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(Lease::holder(&book, &reg.daemon.lease).is_some());
        let before = daemon_head(&b);
        let prepared = ok(&[
            "approve",
            "--proposal",
            &digest,
            "--prepare-signature",
            "--token",
            &token_path,
            "--book",
            &b,
            "--via",
            "fad",
            "--json",
        ]);
        assert_eq!(checked(&prepared), vec!["approval_signing_request"]);
        assert_eq!(daemon_head(&b), before, "preparation publishes nothing");

        let signed = |key: &str| {
            fa(&[
                "approve",
                "--proposal",
                &digest,
                "--sign-key",
                key,
                "--token",
                &token_path,
                "--book",
                &b,
                "--via",
                "fad",
                "--json",
            ])
        };
        let (exit, out, error) = signed(&wrong_key);
        assert_eq!(exit, 7, "{out}{error}");
        assert!(out.contains("FA-REF-205"), "{out}{error}");
        assert_eq!(daemon_head(&b), before);

        // Automatic remote signing needs an independently book-scoped token.
        // Disable any ambient FA_TOKEN so this remains an actual missing-token
        // request even when the test runner itself was launched with one.
        let argv = [
            "approve",
            "--proposal",
            &digest,
            "--sign-key",
            &current_key,
            "--as",
            "controller",
            "--book",
            &b,
            "--via",
            "fad",
            "--json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        let (exit, out) =
            fa_cli::entry::fa_with_env_token(&argv, None, fa_cli::cli::Files::default(), true);
        checked(&out.stdout);
        assert_ne!(exit, 0, "{}{}", out.stdout, out.stderr);
        assert_eq!(daemon_head(&b), before);

        // A caller bypassing the client exchange still cannot make the daemon
        // load a principal key. Only public preparation and signature arguments
        // are accepted by the supported flow.
        let raw = client::call(
            &socket,
            &Request {
                op: Op::Run,
                argv: [
                    "approve",
                    "--proposal",
                    &digest,
                    "--sign-key",
                    &current_key,
                    "--book",
                    &b,
                    "--json",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                cwd: None,
                stdin: None,
                token: Some(token.clone()),
                work_witness: false,
                files: None,
            },
            &reg.daemon,
        )
        .unwrap();
        assert_ne!(raw.exit, 0, "{}{}", raw.stdout, raw.stderr);
        checked(&raw.stdout);
        assert_eq!(daemon_head(&b), before);

        let (exit, approved, error) = signed(&current_key);
        assert_eq!(exit, 0, "{approved}{error}");
        assert_eq!(checked(&approved), vec!["approved"]);
        assert_eq!(field(&approved, "already_recorded"), Some("false"));
        assert_eq!(field(&approved, "approved_digest"), Some(digest.as_str()));
        let approval_vid = field(&approved, "approval_vid").unwrap().to_string();
        let recorded_at = field(&approved, "recorded_at").unwrap().to_string();
        let recorded_head = daemon_head(&b);
        assert_eq!(recorded_head, before + 1);
        assert!(Lease::holder(&book, &reg.daemon.lease).is_some());

        let (exit, retry, error) = signed(&current_key);
        assert_eq!(exit, 0, "{retry}{error}");
        assert_eq!(field(&retry, "already_recorded"), Some("true"));
        assert_eq!(field(&retry, "approval_vid"), Some(approval_vid.as_str()));
        assert_eq!(field(&retry, "recorded_at"), Some(recorded_at.as_str()));
        assert_eq!(daemon_head(&b), recorded_head);

        // A signature must not install a credential on the resident handle.
        // Even an exact retry must still carry the current principal signature.
        let (exit, out, error) = fa(&[
            "approve",
            "--proposal",
            &digest,
            "--token",
            &token_path,
            "--book",
            &b,
            "--via",
            "fad",
            "--json",
        ]);
        assert_eq!(exit, 7, "{out}{error}");
        assert!(out.contains("FA-REF-205"), "{out}{error}");
        assert_eq!(daemon_head(&b), recorded_head);
        let sign_review = |path: &str, digest: &str, key: &str| {
            fa(&[
                "approve",
                "--review",
                path,
                "--digest",
                digest,
                "--sign-key",
                key,
                "--token",
                &scoped_token,
                "--book",
                &b,
                "--via",
                "fad",
                "--json",
            ])
        };
        for (path, digest, key) in [
            (&over_limit, &over_digest, &current_key),
            (&review_path, &over_digest, &current_key),
            (&review_path, &review_digest, &wrong_key),
        ] {
            let (exit, refused, error) = sign_review(path, digest, key);
            assert_ne!(exit, 0, "{refused}{error}");
            assert_eq!(daemon_head(&b), recorded_head);
        }
        let (exit, reviewed, error) = sign_review(&review_path, &review_digest, &current_key);
        assert_eq!(exit, 0, "{reviewed}{error}");
        for text in [&description, &memo] {
            assert!(reviewed.contains(text.as_str()), "{reviewed}");
        }
        assert!(reviewed.len() > 4096, "{} bytes", reviewed.len());
        assert_eq!(checked(&reviewed), vec!["approved"]);
        assert_eq!(
            field(&reviewed, "approved_digest"),
            Some(proposal_digest.as_str())
        );
        assert_eq!(field(&reviewed, "already_recorded"), Some("false"));
        let (exit, retry, error) = sign_review(&review_path, &review_digest, &current_key);
        assert_eq!(exit, 0, "{retry}{error}");
        assert_eq!(field(&retry, "already_recorded"), Some("true"));
        assert_eq!(
            field(&retry, "approval_vid"),
            field(&reviewed, "approval_vid")
        );
        assert_eq!(
            field(&retry, "recorded_at"),
            field(&reviewed, "recorded_at")
        );
        assert_eq!(daemon_head(&b), recorded_head + 1);
        let sign_payment = |review: &str, digest: &str, holder: &str, key: &str| {
            fa(&[
                "approve",
                "--review",
                review,
                "--digest",
                digest,
                "--sign-key",
                key,
                "--token",
                holder,
                "--book",
                &b,
                "--via",
                "fad",
                "--json",
            ])
        };
        for (path, digest, proposal) in [
            (&payment_path, payment_digest, payment_proposal),
            (&group_path, group_digest, group_proposal),
        ] {
            let before = daemon_head(&b);
            for (holder, key) in [(&scoped_token, &current_key), (&token_path, &wrong_key)] {
                let (exit, denied, error) = sign_payment(path, digest, holder, key);
                assert_eq!(exit, 7, "{denied}{error}");
                assert_eq!(daemon_head(&b), before);
            }
            let (exit, payment, error) = sign_payment(path, digest, &token_path, &current_key);
            assert_eq!(exit, 0, "{payment}{error}");
            assert_eq!(checked(&payment), vec!["approved"]);
            assert_eq!(field(&payment, "already_recorded"), Some("false"));
            assert_eq!(field(&payment, "approved_digest"), Some(proposal));
            let (exit, retry, error) = sign_payment(path, digest, &token_path, &current_key);
            assert_eq!(exit, 0, "{retry}{error}");
            assert_eq!(field(&retry, "already_recorded"), Some("true"));
            assert_eq!(
                field(&retry, "approval_vid"),
                field(&payment, "approval_vid")
            );
            assert_eq!(daemon_head(&b), before + 1);
        }
        (approval_vid, recorded_at)
    }));

    // Always release the owned process and writer lease, including on failure.
    let (stop_exit, stopped, stop_error) = fad(&["stop", "--book", &b, "--json"]);
    if stop_exit != 0 && daemon.child.try_wait().ok().flatten().is_none() {
        let _ = daemon.child.kill();
    }
    let (exit, rest) = daemon.finish();
    let (approval_vid, recorded_at) = match result {
        Ok(recorded) => recorded,
        Err(panic) => std::panic::resume_unwind(panic),
    };
    assert_eq!(stop_exit, 0, "{stopped}{stop_error}");
    assert_eq!(exit, 0, "{rest}");
    assert_eq!(checked(&rest), vec!["fad_stopped"]);
    assert_eq!(Lease::holder(&book, &reg.daemon.lease), None);

    // The existing direct signer recognizes the same durable signature and
    // outcome after the daemon closes; the exchange created no second dialect.
    let reopened = ok(&[
        "approve",
        "--proposal",
        &digest,
        "--sign-key",
        &current_key,
        "--token",
        &token_path,
        "--book",
        &b,
        "--via",
        "direct",
        "--json",
    ]);
    assert_eq!(field(&reopened, "already_recorded"), Some("true"));
    assert_eq!(
        field(&reopened, "approval_vid"),
        Some(approval_vid.as_str())
    );
    assert_eq!(field(&reopened, "recorded_at"), Some(recorded_at.as_str()));
}

#[test]
fn client_retires_key_while_fad_keeps_the_writer_lease() {
    let dir = tmp("client-retirement");
    let (book, _) = book(&dir);
    let b = book.display().to_string();
    let key = dir.join("controller.key").display().to_string();
    let token_path = dir.join("controller.token").display().to_string();
    let registered = {
        ok(&["principal", "key", "new", "--out", &key, "--json"]);
        ok(&[
            "principal",
            "key",
            "add",
            "--sign-key",
            &key,
            "--as",
            "controller",
            "--book",
            &b,
            "--via",
            "direct",
            "--json",
        ])
    };
    ok(&[
        "capability",
        "issue",
        "--holder",
        "controller",
        "--profile",
        "human",
        "--op",
        "approve",
        "--book-scope",
        "--out",
        &token_path,
        "--grant",
        "issue_capability",
        "--grant",
        "approve",
        "--book",
        &b,
        "--json",
    ]);
    let token = std::fs::read(&token_path).expect("issued holder token");
    let reg = registry().expect("verbs.toml");
    let socket = book.join(&reg.daemon.socket);
    let mut daemon = start_without_files_root(&book);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let original_lease = Lease::holder(&book, &reg.daemon.lease).expect("daemon writer lease");
        let before = daemon_head(&b);
        let flags = [
            "--token",
            token_path.as_str(),
            "--book",
            b.as_str(),
            "--via",
            "fad",
            "--json",
        ];
        let command = ["principal", "key", "retire"];
        let prepared = ok(&[command.as_slice(), &["--prepare-retirement"], &flags].concat());
        assert_eq!(checked(&prepared), vec!["principal_key_retirement_request"]);
        assert_eq!(
            field(&prepared, "principal"),
            field(&registered, "principal")
        );
        assert_eq!(field(&prepared, "key_id"), field(&registered, "key_id"));
        assert_eq!(daemon_head(&b), before);

        // A raw request still cannot cause fad to load the client-held key.
        let raw = client::call(
            &socket,
            &Request {
                op: Op::Run,
                argv: [
                    command.as_slice(),
                    &["--sign-key", key.as_str(), "--book", b.as_str(), "--json"],
                ]
                .concat()
                .into_iter()
                .map(str::to_owned)
                .collect(),
                cwd: None,
                stdin: None,
                token: Some(token),
                work_witness: false,
                files: None,
            },
            &reg.daemon,
        )
        .unwrap();
        assert_ne!(raw.exit, 0, "{}{}", raw.stdout, raw.stderr);
        assert_eq!(daemon_head(&b), before);

        let args = [command.as_slice(), &["--sign-key", key.as_str()], &flags].concat();
        let retired = ok(&args);
        assert_eq!(checked(&retired), vec!["principal_key_retired"]);
        assert_eq!(field(&retired, "already_recorded"), Some("false"));
        assert_eq!(field(&retired, "key_id"), field(&registered, "key_id"));
        assert_eq!(daemon_head(&b), before + 1);
        let replayed = ok(&args);
        assert_eq!(checked(&replayed), vec!["principal_key_retired"]);
        assert_eq!(field(&replayed, "already_recorded"), Some("true"));
        for name in ["control_entry", "recorded_at"] {
            assert_eq!(field(&replayed, name), field(&retired, name));
        }

        let digest = "42".repeat(32);
        let (exit, out, error) = fa(&[
            &[
                "approve",
                "--proposal",
                digest.as_str(),
                "--prepare-signature",
            ][..],
            &flags,
        ]
        .concat());
        assert_eq!(exit, 7, "{out}{error}");
        assert!(out.contains("FA-REF-205"), "{out}{error}");
        assert_eq!(daemon_head(&b), before + 1);
        assert_eq!(
            Lease::holder(&book, &reg.daemon.lease),
            Some(original_lease)
        );
    }));
    let (stop_exit, stopped, stop_error) = fad(&["stop", "--book", &b, "--json"]);
    if stop_exit != 0 && daemon.child.try_wait().ok().flatten().is_none() {
        let _ = daemon.child.kill();
    }
    let (exit, rest) = daemon.finish();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    assert_eq!(stop_exit, 0, "{stopped}{stop_error}");
    assert_eq!(exit, 0, "{rest}");
    assert_eq!(Lease::holder(&book, &reg.daemon.lease), None);
}
