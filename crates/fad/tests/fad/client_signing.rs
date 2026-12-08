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
    let review = |name: &str, amount: &str| {
        let input = write(
            &dir,
            &format!("{name}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-15","idempotency_key":"{name}","legs":[{{"side":"debit","account":"6000","amount":"{amount} USD"}},{{"side":"credit","account":"1000","amount":"{amount} USD"}}]}}"#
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
    let (review_path, review_digest, proposal_digest) = review("bounded-rent", "12.00");
    let (over_limit, over_digest, _) = review("excessive-rent", "16.00");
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
