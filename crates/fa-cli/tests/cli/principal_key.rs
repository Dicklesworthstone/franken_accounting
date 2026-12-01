//! Signed approvals (plan §14.5 non-repudiation, bead fa-kae): a principal
//! registers its own Ed25519 key, after which its approvals carry the key's
//! signature, its unsigned ones are refused, a rotation needs the current
//! key's endorsement, and a signed approval admits the period transition it
//! approves exactly as an unsigned one did.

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

    // No key yet: a signed approval has nothing to verify against, and an
    // unsigned one is admitted as it always was.
    let digest = |n: u8| format!("{n:02x}").repeat(32);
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
    ok(
        &book,
        "unsigned before registration",
        &["approve", "--proposal", &digest(1), "--as", "controller"],
    );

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

fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}
