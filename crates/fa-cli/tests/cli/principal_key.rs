//! Signed approvals (plan §14.5 non-repudiation, beads fa-kae and fa-z46b):
//! a principal with no registered Ed25519 key cannot approve, a registered
//! one approves only with its current key's signature, a rotation needs the
//! current key's endorsement, and a signed approval admits the period
//! transition it approves.

use super::*;

fn run(book: &Path, step: &str, args: &[&str]) -> (i32, String) {
    let mut argv = args.to_vec();
    argv.push("--json");
    let (code, out, err) = fa(Some(book), &argv);
    eprintln!(
        "{step}: argv={argv:?} exit={code} event={:?} refusal={:?}",
        field(&out, "event"),
        field(&out, "refusal_id")
    );
    (code, format!("{out}\n{err}"))
}

fn ok(book: &Path, step: &str, args: &[&str]) -> Json {
    let (code, out) = run(book, step, args);
    assert_eq!(code, 0, "{step}: {out}");
    doc(out.lines().next().unwrap_or_default())
}

fn refused(book: &Path, step: &str, args: &[&str], exit: i32, refusal: &str) {
    let (code, out) = run(book, step, args);
    assert_eq!(code, exit, "{step}: {out}");
    assert!(out.contains(refusal), "{step}: expected {refusal}: {out}");
}

#[test]
fn cli_retires_principal_key_and_returns_original_receipt() -> std::io::Result<()> {
    let dir = tmp("principal-key-retirement")?;
    let book = dir.join("book");
    ok(
        &book,
        "create",
        &["book", "create", "--name", "Retirement Co"],
    );
    let active = dir.join("active.key").display().to_string();
    let wrong = dir.join("wrong.key").display().to_string();
    for path in [&active, &wrong] {
        ok(
            &book,
            "new key",
            &["principal", "key", "new", "--out", path],
        );
    }
    let registered = ok(
        &book,
        "register",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &active,
            "--as",
            "controller",
        ],
    );
    refused(
        &book,
        "automatic daemon signing without a scoped token",
        &[
            "principal",
            "key",
            "retire",
            "--sign-key",
            &active,
            "--via",
            "fad",
        ],
        2,
        "requires an issued token confined to this book",
    );
    refused(
        &book,
        "wrong key cannot retire",
        &[
            "principal",
            "key",
            "retire",
            "--sign-key",
            &wrong,
            "--as",
            "controller",
        ],
        2,
        "FA-REF-204",
    );
    let args = [
        "principal",
        "key",
        "retire",
        "--sign-key",
        &active,
        "--as",
        "controller",
    ];
    let (exit, output) = run(&book, "retire", &args);
    assert_eq!(exit, 0, "{output}");
    assert_eq!(field(&output, "event"), Some("principal_key_retired"));
    let retired = doc(output.lines().next().unwrap_or_default());
    assert_eq!(text(&retired, "key_id"), text(&registered, "key_id"));
    assert_eq!(int(&retired, "generation"), Some(0));
    assert_eq!(retired.get("already_recorded"), Some(&Json::Bool(false)));
    let repeated = ok(&book, "retry retirement", &args);
    assert_eq!(repeated.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(
        text(&repeated, "control_entry"),
        text(&retired, "control_entry")
    );
    assert_eq!(int(&repeated, "recorded_at"), int(&retired, "recorded_at"));

    let digest = "4a".repeat(32);
    let approval = [
        "approve",
        "--proposal",
        digest.as_str(),
        "--as",
        "controller",
    ];
    for extra in [
        &[][..],
        &["--sign-key", active.as_str()][..],
        &["--prepare-signature"][..],
    ] {
        let args = [approval.as_slice(), extra].concat();
        refused(&book, "retired key cannot approve", &args, 7, "FA-REF-205");
    }
    let after_refusals = ok(&book, "retry after refusals", &args);
    assert_eq!(
        int(&after_refusals, "recorded_at"),
        int(&retired, "recorded_at")
    );
    Ok(())
}

#[test]
fn a_keyed_principal_signs_its_approvals_and_rotates_only_with_endorsement() -> std::io::Result<()>
{
    let dir = tmp("principal-key")?;
    let book = dir.join("book");
    ok(&book, "book", &["book", "create", "--name", "Signed Co"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"}]}"#,
    );
    ok(&book, "chart", &["chart", "import", &chart]);
    ok(
        &book,
        "periods",
        &["period", "create", "--fiscal-year", "2026"],
    );
    ok(&book, "open", &["period", "open", "FY2026-P01"]);
    // Each key file, with its public key and key id.
    let key = |name: &str| -> (String, String, String) {
        let path = dir.join(name).display().to_string();
        let created = ok(&book, name, &["principal", "key", "new", "--out", &path]);
        assert_eq!(text(&created, "out"), path);
        (
            path,
            text(&created, "public_key").to_string(),
            text(&created, "key_id").to_string(),
        )
    };
    let ((first, first_public_key, _), (second, _, second_key_id), (stranger, _, _)) =
        (key("c1.key"), key("c2.key"), key("x.key"));

    // No key yet: neither a signed approval, which has nothing to verify
    // against, nor an unsigned one is recorded, and the refusal names the
    // two commands that register a key.
    let digest = |n: u8| format!("{n:02x}").repeat(32);
    let known_at = || {
        let (code, out) = run(&book, "head", &["book", "info"]);
        assert_eq!(code, 0, "{out}");
        field(&out, "known_at")
            .expect("book info names its head")
            .to_owned()
    };
    let before = known_at();
    refused(
        &book,
        "signed before registration",
        &[
            "approve",
            "--proposal",
            &digest(1),
            "--as",
            "controller",
            "--sign-key",
            &first,
        ],
        7,
        "FA-REF-205",
    );
    let (code, out) = run(
        &book,
        "unsigned before registration",
        &["approve", "--proposal", &digest(1), "--as", "controller"],
    );
    assert_eq!(code, 7, "{out}");
    for named in [
        "FA-REF-205",
        "fa principal key new --out",
        "fa principal key add --sign-key",
        "distinct keys do not prove distinct people",
    ] {
        assert!(out.contains(named), "expected {named}: {out}");
    }
    assert_eq!(known_at(), before, "a refused approval publishes nothing");

    // Generation 0, proved by the key itself; a retry writes nothing.
    let added = ok(
        &book,
        "register",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &first,
            "--as",
            "controller",
        ],
    );
    assert_eq!(int(&added, "generation"), Some(0));
    assert_eq!(added.get("already_recorded"), Some(&Json::Bool(false)));
    let again = ok(
        &book,
        "register again",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &first,
            "--as",
            "controller",
        ],
    );
    assert_eq!(again.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(text(&again, "control_entry"), text(&added, "control_entry"));

    // Keyed: unsigned or wrongly signed approvals are refused.
    refused(
        &book,
        "unsigned after registration",
        &["approve", "--proposal", &digest(2), "--as", "controller"],
        7,
        "FA-REF-205",
    );
    refused(
        &book,
        "another key",
        &[
            "approve",
            "--proposal",
            &digest(2),
            "--as",
            "controller",
            "--sign-key",
            &stranger,
        ],
        7,
        "FA-REF-205",
    );
    ok(
        &book,
        "signed",
        &[
            "approve",
            "--proposal",
            &digest(2),
            "--as",
            "controller",
            "--sign-key",
            &first,
        ],
    );
    // A review approval takes the key too; here the review itself is judged
    // (signed review approvals: allocation_dimensions.rs).
    refused(
        &book,
        "a signed approval of no review",
        &[
            "approve",
            "--review",
            &digest(3),
            "--digest",
            &digest(3),
            "--sign-key",
            &first,
        ],
        2,
        "unrecognized review artifact format",
    );

    // Rotation: the current key must endorse the next one.
    let (code, out) = run(
        &book,
        "rotation unendorsed",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &second,
            "--as",
            "controller",
        ],
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--endorse-key"), "{out}");
    refused(
        &book,
        "rotation endorsed by a stranger",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &second,
            "--endorse-key",
            &stranger,
            "--as",
            "controller",
        ],
        2,
        "FA-REF-204",
    );
    let rotated = ok(
        &book,
        "rotation",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &second,
            "--endorse-key",
            &first,
            "--as",
            "controller",
        ],
    );
    assert_eq!(int(&rotated, "generation"), Some(1));
    // Its retry answers with the recorded generation, even without the
    // endorsing key: the endorsement it was recorded with is resubmitted.
    let rotated_again = ok(
        &book,
        "rotation retry",
        &[
            "principal",
            "key",
            "add",
            "--sign-key",
            &second,
            "--as",
            "controller",
        ],
    );
    assert_eq!(int(&rotated_again, "generation"), Some(1));
    assert_eq!(
        rotated_again.get("already_recorded"),
        Some(&Json::Bool(true))
    );
    refused(
        &book,
        "the rotated-out key",
        &[
            "approve",
            "--proposal",
            &digest(4),
            "--as",
            "controller",
            "--sign-key",
            &first,
        ],
        7,
        "FA-REF-205",
    );

    // A signed approval admits the transition it approves: the plan is the
    // operator's, the approval the keyed controller's.
    ok(
        &book,
        "close",
        &[
            "period",
            "close",
            "FY2026-P01",
            "--reason",
            "Scheduled",
            "--as",
            "controller",
            "--yes",
        ],
    );
    let plan = dir.join("lock.plan").display().to_string();
    let planned = ok(
        &book,
        "lock plan",
        &[
            "period",
            "lock",
            "FY2026-P01",
            "--reason",
            "Scheduled",
            "--plan-out",
            &plan,
        ],
    );
    let lock_digest = text(&planned, "proposal_digest").to_string();
    refused(
        &book,
        "unsigned lock approval",
        &["approve", "--proposal", &lock_digest, "--as", "controller"],
        7,
        "FA-REF-205",
    );
    let approved = ok(
        &book,
        "signed lock approval",
        &[
            "approve",
            "--proposal",
            &lock_digest,
            "--as",
            "controller",
            "--sign-key",
            &second,
        ],
    );
    let approval = text(&approved, "approval_vid").to_string();
    ok(
        &book,
        "lock",
        &[
            "period",
            "lock",
            "FY2026-P01",
            "--plan",
            &plan,
            "--approval",
            &approval,
        ],
    );
    // Attestations too (FA-REF-206): the keyed controller's review of the
    // operator's document is refused unsigned and under its rotated-out
    // key, and admitted under its current key.
    let invoice = write(&dir, "invoice.txt", "INVOICE 17: consulting, 1,200.00 USD");
    let added = ok(
        &book,
        "document",
        &[
            "document",
            "add",
            &invoice,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
        ],
    );
    let document = text(&added, "oid").to_string();
    let review = |key: Option<&str>| -> Vec<String> {
        let mut argv = vec![
            "document",
            "attest",
            "review",
            &document,
            "--as",
            "controller",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
        if let Some(key) = key {
            argv.extend(["--sign-key".to_string(), key.to_string()]);
        }
        argv
    };
    let refused_review = |step: &str, key: Option<&str>| {
        let argv = review(key);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        refused(&book, step, &argv, 7, "FA-REF-206");
    };
    refused_review("unsigned review", None);
    refused_review("review under the rotated-out key", Some(&first));
    let argv = review(Some(&second));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (code, out) = run(&book, "signed review", &argv);
    assert_eq!(code, 0, "{out}");
    assert_eq!(field(&out, "event"), Some("attestation_recorded"), "{out}");

    // The key controls, the signed approvals and the signed attestation
    // leave every verification green.
    ok(&book, "verify book", &["verify", "book"]);

    // Offline (fa-verify bundle format 1.1): a bundle of the prefix carries
    // the lock's signed approval and the controller's two key generations,
    // and fa-verify checks the signature against them without the book.
    ok(
        &book,
        "checkpoint",
        &["checkpoint", "create", "--grant", "witness"],
    );
    let (fab, receipt) = (dir.join("signed.fab"), dir.join("signed.receipt"));
    let produced = ok(
        &book,
        "bundle",
        &[
            "bundle",
            "produce",
            "--out",
            &fab.display().to_string(),
            "--receipt-out",
            &receipt.display().to_string(),
        ],
    );
    let checkpoint_key: [u8; 32] = unhex(text(&produced, "checkpoint_public_key"))
        .try_into()
        .expect("a 32-byte checkpoint key");
    let bundle = std::fs::read(&fab)?;
    let receipt = std::fs::read(&receipt)?;
    let report = fa_verify::verify_bundle(&bundle, &[checkpoint_key], Some(&receipt))
        .expect("a well-formed bundle");
    assert!(report.verified(), "{:#?}", report.checks);
    assert!(report.receipt.is_some(), "the receipt verified");
    assert_eq!(report.summary.format, (1, 1));
    let graded =
        |report: &fa_verify::BundleReport, name: &str| -> Vec<(String, fa_verify::Grade)> {
            report
                .checks
                .iter()
                .filter(|c| c.check == name)
                .map(|c| (c.subject.clone(), c.grade.clone()))
                .collect()
        };
    let approvals = graded(&report, "approval");
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert!(
        approvals[0].0.ends_with("signed by key generation 1"),
        "{approvals:?}"
    );
    assert_eq!(graded(&report, "key_record").len(), 2);
    assert_eq!(graded(&report, "key_chain").len(), 1);

    // Tampering is named by the check it breaks. The signed record ends
    // `u16 scheme (1) ‖ u32 generation (1) ‖ [32] key_id ‖ [64] signature`,
    // and its body's approved proposal digest sits 49 bytes before the key
    // id. (The key id alone also occurs elsewhere in a prefix bundle.)
    let mut trailer = vec![1, 0, 1, 0, 0, 0];
    trailer.extend_from_slice(&unhex(&second_key_id));
    let found: Vec<usize> = bundle
        .windows(trailer.len())
        .enumerate()
        .filter(|(_, w)| *w == trailer.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(found.len(), 1, "one signed record names generation 1's key");
    let at = found[0] + 6;
    assert_eq!(bundle[at - 49..at - 17], unhex(&lock_digest)[..]);
    let failed = |bytes: &[u8], name: &str| -> Vec<String> {
        let report = fa_verify::verify_bundle(bytes, &[checkpoint_key], None)
            .expect("still a well-formed bundle");
        assert!(!report.verified());
        graded(&report, name)
            .into_iter()
            .filter_map(|(subject, grade)| match grade {
                fa_verify::Grade::Fail(why) => Some(format!("{subject}: {why}")),
                _ => None,
            })
            .collect()
    };
    // A changed signature does not verify under generation 1.
    let mut forged = bundle.clone();
    forged[at + 32] ^= 1;
    let why = failed(&forged, "approval");
    assert!(why[0].contains("not generation 1's signature"), "{why:?}");
    // A signature over another proposal digest: the record no longer
    // derives the identity the lock cites, nor binds the lock's proposal.
    let mut other = bundle.clone();
    other[at - 49] ^= 1;
    let why = failed(&other, "approvals");
    assert!(why[0].contains("an omitted approval"), "{why:?}");
    let why = failed(&other, "approval");
    assert!(why[0].contains("not generation 1's signature"), "{why:?}");
    // A key record is authenticated by the checkpoint: a changed public key
    // fails its inclusion, and nothing that rests on it passes. A prefix
    // bundle also lists the key's entry among its in-scope entries; the
    // last occurrence is the key leaf, which follows them.
    let first_public = unhex(&first_public_key);
    let key_at = bundle
        .windows(32)
        .rposition(|w| w == first_public.as_slice())
        .expect("generation 0's record carries its public key");
    let mut swapped = bundle.clone();
    swapped[key_at] ^= 1;
    let why = failed(&swapped, "key_record");
    assert_eq!(why.len(), 1, "{why:?}");
    let report = fa_verify::verify_bundle(&swapped, &[checkpoint_key], None).expect("readable");
    assert!(
        graded(&report, "approval")
            .iter()
            .all(|(_, g)| matches!(g, fa_verify::Grade::Unrun(_))),
        "{:#?}",
        report.checks
    );

    // The signed attestation is a journal leaf: a complete prefix with its
    // records, the review's signed payload among them, verifies offline.
    let signed = ok(&book, "signed checkpoint", &["proof", "signed-checkpoint"]);
    let prefix = ok(&book, "prefix", &["proof", "prefix", "--with-record"]);
    let anchor = fa_verify::verify_checkpoint(&unhex(text(&signed, "bytes")), &[checkpoint_key])
        .expect("the signed checkpoint verifies");
    let complete = fa_verify::proof::production::derivation::verify_prefix_with_records(
        &unhex(text(&prefix, "bytes")),
        &anchor.checkpoint,
    )
    .expect("every leaf, the signed review among them, verifies");
    assert!(
        complete.envelopes.iter().any(|leaf| leaf.kind == 2),
        "the review is an attestation leaf of the prefix"
    );

    // Its attestation signatures verify offline too (fa-verify
    // attestation_signatures): the controller's chain of two generations is
    // read from the prefix, and the review is signed by generation 1, current
    // at its position.
    let prefix_bytes = unhex(text(&prefix, "bytes"));
    let signatures = fa_verify::verify_attestation_signatures(&prefix_bytes, &anchor.checkpoint)
        .expect("the prefix verifies")
        .expect("every attestation signature verifies");
    assert_eq!(signatures.signed, 1, "{signatures:?}");
    assert_eq!(signatures.keyed_principals, 1, "{signatures:?}");
    assert_eq!(signatures.key_generations, 2, "{signatures:?}");
    // The same through the CLI: `fa-verify prefix` adds the check.
    let signed_bytes = unhex(text(&signed, "bytes"));
    let read = |path: &str| match path {
        "prefix.bin" => Ok(prefix_bytes.clone()),
        "signed.bin" => Ok(signed_bytes.clone()),
        other => Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("offline verification reads only its two files, not {other}"),
        )),
    };
    let key_hex: String = checkpoint_key.iter().map(|b| format!("{b:02x}")).collect();
    let argv = [
        "prefix",
        "--proof",
        "prefix.bin",
        "--checkpoint",
        "signed.bin",
        "--key",
        &key_hex,
        "--json",
    ]
    .map(str::to_string);
    let verified = fa_verify::cli::run(&argv, &read);
    assert_eq!(verified.exit, 0, "{}\n{}", verified.stdout, verified.stderr);
    assert!(
        verified.stdout.contains(
            "{\"check\":\"attestation_signatures\",\"scope\":\"signature\",\"result\":\"pass\",\"detail\":{\"attestations\":1,\"signed\":1,\"keyed_principals\":1,\"key_generations\":2}"
        ),
        "{}",
        verified.stdout
    );
    // A changed signature byte leaves the prefix itself intact (the signature
    // is outside the attestation's digest) and is named by the signature
    // check. The trailer ends `u32 generation (1) ‖ [32] key_id ‖ [64]
    // signature`.
    let mut trailer = vec![1, 0, 0, 0];
    trailer.extend_from_slice(&unhex(&second_key_id));
    let found: Vec<usize> = prefix_bytes
        .windows(trailer.len())
        .enumerate()
        .filter(|(_, w)| *w == trailer.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "one signed attestation names generation 1's key"
    );
    let mut forged = prefix_bytes.clone();
    forged[found[0] + trailer.len()] ^= 1;
    fa_verify::proof::production::derivation::verify_prefix_with_records(
        &forged,
        &anchor.checkpoint,
    )
    .expect("the prefix still verifies: the signature is outside the digest");
    let why = fa_verify::verify_attestation_signatures(&forged, &anchor.checkpoint)
        .expect("the prefix verifies")
        .expect_err("the forged signature is refused");
    assert!(why.contains("not generation 1's signature"), "{why}");
    Ok(())
}

/// One key under two names is one signer (fa-gf54), so a second principal
/// cannot register it, not even after the first has rotated away from it.
#[test]
fn a_key_already_held_by_another_principal_is_refused() -> std::io::Result<()> {
    let dir = tmp("principal-key-shared")?;
    let book = dir.join("book");
    ok(&book, "create", &["book", "create", "--name", "One Key Co"]);
    let key = |name: &str| {
        let path = dir.join(name).display().to_string();
        ok(&book, name, &["principal", "key", "new", "--out", &path]);
        path
    };
    let (first, second, own) = (key("first.key"), key("second.key"), key("own.key"));
    let add = |key: &str, who: &str, more: &[&str]| {
        let mut args = vec!["principal", "key", "add", "--sign-key", key, "--as", who];
        args.extend(more);
        run(&book, who, &args)
    };
    let known_at = || {
        let (code, out) = run(&book, "head", &["book", "info"]);
        assert_eq!(code, 0, "{out}");
        field(&out, "known_at").expect("the head").to_owned()
    };
    let refuse = |key: &str| {
        let before = known_at();
        let (code, out) = add(key, "reviewer", &[]);
        assert_eq!(code, 2, "{out}");
        for needle in [
            "FA-REF-204",
            "another principal of this book has registered this key",
            "fa principal key new --out",
        ] {
            assert!(out.contains(needle), "expected {needle}: {out}");
        }
        assert_eq!(known_at(), before, "a refused key publishes nothing");
    };

    let (code, out) = add(&first, "controller", &[]);
    assert_eq!(code, 0, "{out}");
    refuse(&first);
    let (code, out) = add(&second, "controller", &["--endorse-key", &first]);
    assert_eq!(code, 0, "{out}");
    refuse(&first);
    refuse(&second);

    let (code, out) = add(&own, "reviewer", &[]);
    assert_eq!(code, 0, "{out}");
    Ok(())
}

fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// fa-651f end-to-end CLI verification: `fa principal register` and
/// `fa principal show` journal immutable Principal vertices, support exact
/// idempotent retries, monotonic generation rotation, bitemporal
/// `--as-known-at` reads with Doctrine-8 `known_at_most` pin enforcement, and
/// drive live `model_family` SoD enforcement on dual-control capability
/// issuance.
#[test]
fn cli_registers_rotates_and_enforces_principal_model_family_sod() -> std::io::Result<()> {
    let dir = tmp("principal-register-show-sod")?;
    let book = dir.join("book");
    ok(
        &book,
        "create book",
        &["book", "create", "--name", "Principal Metadata Co"],
    );

    // 1. Unregistered principal shows found=false with null metadata fields.
    let missing = ok(
        &book,
        "show missing",
        &["principal", "show", "--name", "unregistered-bot"],
    );
    assert_eq!(missing.get("found"), Some(&Json::Bool(false)));
    assert_eq!(missing.get("generation"), Some(&Json::Null));
    assert_eq!(missing.get("model_family"), Some(&Json::Null));

    // 2. Register two service co-approvers sharing model_family="claude-4".
    let reg_a = ok(
        &book,
        "register svc-a gen 0",
        &[
            "principal",
            "register",
            "--name",
            "svc-a",
            "--kind",
            "service",
            "--program",
            "fa-reviewer",
            "--model-family",
            "claude-4",
            "--parent-session",
            "sess-root-1",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    assert_eq!(reg_a.get("generation"), Some(&Json::Int(0)));
    assert_eq!(text(&reg_a, "kind"), "service");
    assert_eq!(text(&reg_a, "display_name"), "svc-a");
    assert_eq!(text(&reg_a, "program"), "fa-reviewer");
    assert_eq!(text(&reg_a, "model_family"), "claude-4");
    assert_eq!(text(&reg_a, "parent_session"), "sess-root-1");
    assert_eq!(reg_a.get("already_recorded"), Some(&Json::Bool(false)));

    // Exact idempotent retry returns the original generation without writing.
    let retry_a = ok(
        &book,
        "retry svc-a gen 0",
        &[
            "principal",
            "register",
            "--name",
            "svc-a",
            "--kind",
            "service",
            "--program",
            "fa-reviewer",
            "--model-family",
            "claude-4",
            "--parent-session",
            "sess-root-1",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    assert_eq!(retry_a.get("already_recorded"), Some(&Json::Bool(true)));
    assert_eq!(
        text(&retry_a, "control_entry"),
        text(&reg_a, "control_entry")
    );
    assert_eq!(retry_a.get("recorded_at"), reg_a.get("recorded_at"));

    let reg_b0 = ok(
        &book,
        "register svc-b gen 0",
        &[
            "principal",
            "register",
            "--name",
            "svc-b",
            "--kind",
            "service",
            "--program",
            "fa-reviewer",
            "--model-family",
            "claude-4",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    let gen0_seq = match reg_b0.get("recorded_at") {
        Some(Json::Int(n)) => *n,
        other => panic!("expected recorded_at int, got {other:?}"),
    };

    // Planted negative 1: caller without issue_capability is refused SAFETY (7).
    refused(
        &book,
        "missing issue_capability refused",
        &[
            "principal",
            "register",
            "--name",
            "unauth-bot",
            "--kind",
            "human",
            "--as",
            "reader-only",
            "--grant",
            "read",
        ],
        7,
        "FA-REF-011",
    );
    // Planted negative 2: Agent principal without --model-family is refused USAGE (2).
    refused(
        &book,
        "agent without model-family refused",
        &[
            "principal",
            "register",
            "--name",
            "nameless-agent",
            "--kind",
            "agent",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
        2,
        "FA-REF-100",
    );

    // 3. Live model_family SoD via CLI: dual-control restate issuance approved
    // by svc-a and svc-b (both claude-4) is refused FA-REF-008!
    let plan_path = dir.join("restate.plan").display().to_string();
    let tok_out = dir.join("restater.token").display().to_string();
    let planned = ok(
        &book,
        "plan restate issuance",
        &[
            "capability",
            "issue",
            "--holder",
            "restater",
            "--profile",
            "human",
            "--op",
            "read",
            "--op",
            "restate",
            "--dry-run",
            "--plan-out",
            &plan_path,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "restate",
        ],
    );
    let digest = text(&planned, "proposal_digest");
    let app_a = ok(
        &book,
        "approve as svc-a",
        &[
            "approve",
            "--proposal",
            digest,
            "--as",
            "svc-a",
            "--grant",
            "approve",
            "--sign-key",
            &signing_key(&book, "svc-a"),
        ],
    );
    let app_b = ok(
        &book,
        "approve as svc-b",
        &[
            "approve",
            "--proposal",
            digest,
            "--as",
            "svc-b",
            "--grant",
            "approve",
            "--sign-key",
            &signing_key(&book, "svc-b"),
        ],
    );
    let app_a_vid = text(&app_a, "approval_vid");
    let app_b_vid = text(&app_b, "approval_vid");
    refused(
        &book,
        "same model_family co-approvers refused FA-REF-008",
        &[
            "capability",
            "issue",
            "--plan",
            &plan_path,
            "--approval",
            app_a_vid,
            "--approval",
            app_b_vid,
            "--out",
            &tok_out,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "restate",
        ],
        7,
        "FA-REF-008",
    );

    // 4. Rotate svc-b to generation 1 under a distinct model family ("gpt-5").
    let reg_b1 = ok(
        &book,
        "rotate svc-b gen 1",
        &[
            "principal",
            "register",
            "--name",
            "svc-b",
            "--kind",
            "service",
            "--program",
            "fa-reviewer-v2",
            "--model-family",
            "gpt-5",
            "--generation",
            "1",
            "--as",
            "steward",
            "--grant",
            "issue_capability",
        ],
    );
    assert_eq!(reg_b1.get("generation"), Some(&Json::Int(1)));
    assert_eq!(text(&reg_b1, "model_family"), "gpt-5");
    let gen1_seq = match reg_b1.get("recorded_at") {
        Some(Json::Int(n)) => *n,
        other => panic!("expected recorded_at int, got {other:?}"),
    };

    // 5. Bitemporal `fa principal show`: historical `--as-known-at` returns gen 0,
    // HEAD returns gen 1, and beyond-HEAD sequence is refused FA-REF-005.
    let gen0_seq_s = gen0_seq.to_string();
    let gen1_seq_s = gen1_seq.to_string();
    let past_head_s = (gen1_seq + 100).to_string();
    let hist = ok(
        &book,
        "show svc-b at gen0_seq",
        &[
            "principal",
            "show",
            "--name",
            "svc-b",
            "--as-known-at",
            &gen0_seq_s,
        ],
    );
    assert_eq!(hist.get("found"), Some(&Json::Bool(true)));
    assert_eq!(hist.get("generation"), Some(&Json::Int(0)));
    assert_eq!(text(&hist, "model_family"), "claude-4");

    let head = ok(
        &book,
        "show svc-b at HEAD",
        &["principal", "show", "--name", "svc-b"],
    );
    assert_eq!(head.get("found"), Some(&Json::Bool(true)));
    assert_eq!(head.get("generation"), Some(&Json::Int(1)));
    assert_eq!(text(&head, "model_family"), "gpt-5");

    refused(
        &book,
        "beyond head refused FA-REF-103",
        &[
            "principal",
            "show",
            "--name",
            "svc-b",
            "--as-known-at",
            &past_head_s,
        ],
        3,
        "FA-REF-103",
    );

    // 6. Doctrine-8 Auditor known_at_most pin enforcement on `fa principal show`.
    let pinned_tok = dir.join("auditor-pinned.token").display().to_string();
    ok(
        &book,
        "issue pinned auditor token",
        &[
            "capability",
            "issue",
            "--holder",
            "auditor-1",
            "--profile",
            "human",
            "--op",
            "read",
            "--known-at-most",
            &gen0_seq_s,
            "--out",
            &pinned_tok,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
        ],
    );
    let pinned_ok = ok(
        &book,
        "pinned auditor reads at gen0_seq",
        &[
            "principal",
            "show",
            "--name",
            "svc-b",
            "--as-known-at",
            &gen0_seq_s,
            "--token",
            &pinned_tok,
        ],
    );
    assert_eq!(pinned_ok.get("generation"), Some(&Json::Int(0)));
    assert_eq!(text(&pinned_ok, "model_family"), "claude-4");
    refused(
        &book,
        "pinned auditor refused at HEAD",
        &[
            "principal",
            "show",
            "--name",
            "svc-b",
            "--token",
            &pinned_tok,
        ],
        7,
        "FA-REF-011",
    );
    refused(
        &book,
        "pinned auditor refused beyond pin",
        &[
            "principal",
            "show",
            "--name",
            "svc-b",
            "--as-known-at",
            &gen1_seq_s,
            "--token",
            &pinned_tok,
        ],
        7,
        "FA-REF-011",
    );

    // 7. After svc-b rotated to gpt-5, the same dual-control restate issuance
    // now succeeds because the two approvers have distinct model families!
    let issued = ok(
        &book,
        "restate issuance succeeds after model_family rotation",
        &[
            "capability",
            "issue",
            "--plan",
            &plan_path,
            "--approval",
            app_a_vid,
            "--approval",
            app_b_vid,
            "--out",
            &tok_out,
            "--as",
            "steward",
            "--grant",
            "issue_capability",
            "--grant",
            "read",
            "--grant",
            "restate",
        ],
    );
    assert_eq!(issued.get("already_recorded"), Some(&Json::Bool(false)));
    Ok(())
}
