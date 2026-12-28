//! Real process, retained-file and independent outsider paths for lot schedules.

use super::*;

struct CertifiedSchedule {
    path: String,
    handle: String,
    line: String,
    report: Json,
    receipt: Json,
    certificate: fa::LotsCertificate,
}

fn certify(
    book: &Path,
    dir: &Path,
    name: &str,
    through: Option<&str>,
    known_at: &str,
) -> std::io::Result<CertifiedSchedule> {
    let path = dir.join(format!("{name}.cert")).display().to_string();
    let mut args = vec![
        "gl",
        "lots",
        "--account",
        "1400",
        "--as-known-at",
        known_at,
        "--certificate-out",
        &path,
        "--json",
    ];
    if let Some(through) = through {
        args.extend(["--as-of", through]);
    }
    let out = ok(book, "certify lot schedule", &args);
    let lines = out.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(field(lines[0], "event"), Some("lots"));
    assert_eq!(field(lines[1], "event"), Some("report_certificate"));
    let receipt = doc(lines[1]);
    let bytes = std::fs::read(&path)?;
    let certificate = fa::LotsCertificate::decode(&bytes).unwrap();
    assert_eq!(certificate.canonical_bytes().unwrap(), bytes);
    let artifact = fa::ReportArtifact::decode(&bytes).unwrap();
    assert_eq!(artifact.family(), fa::ReportArtifactFamily::Lots);
    assert_eq!(artifact.digest(), certificate.digest());
    assert_ne!(certificate.digest(), &certificate.source().digest);
    let digest = fa_verify::blake3::hex(certificate.digest());
    assert_eq!(text(&receipt, "oid"), digest);
    assert_eq!(text(&receipt, "file"), path);
    assert_eq!(
        text(&receipt, "output_format"),
        if certificate.dimensioned() {
            "fa:lots:v2"
        } else {
            "fa:lots:v1"
        }
    );
    assert_eq!(text(&receipt, "bytes"), fa_verify::blake3::hex(&bytes));
    assert_eq!(field(lines[0], "certificate"), Some(digest.as_str()));
    assert_eq!(field(lines[1], "certificate"), Some(digest.as_str()));
    assert_eq!(certificate.source().known_at.0.to_string(), known_at);
    assert_eq!(int(&receipt, "known_at").unwrap().to_string(), known_at);
    assert!(int(&receipt, "recorded_at") > int(&receipt, "known_at"));
    assert!(int(&receipt, "native_inputs").is_some_and(|count| count > 0));
    let report = doc(lines[0]);
    assert_eq!(text(&report, "account"), "1400");
    assert_eq!(text(&report, "base_unit"), "USD");
    assert_eq!(report.get("disposal_plan"), Some(&Json::Null));
    assert_eq!(
        report.get("effective_through"),
        Some(&through.map_or(Json::Null, |day| Json::Str(day.into())))
    );
    let handle = format!("C:{digest}");
    assert!(text(&receipt, "replay_command").contains(&handle));
    assert!(text(&receipt, "replay_command").contains("--expect"));
    assert!(text(&receipt, "replay_command").contains("\"kind\":\"lots\""));
    Ok(CertifiedSchedule {
        path,
        handle,
        line: lines[0].to_string(),
        report,
        receipt,
        certificate,
    })
}

fn replay(book: &Path, dir: &Path, name: &str, saved: &CertifiedSchedule) -> std::io::Result<()> {
    let before = frontier(book);
    // Every invocation starts a new process and reopens the persisted book.
    // The retained object and an independently saved binary file must both
    // preserve the original report and the outer certificate identity.
    for (index, input) in [&saved.handle, &saved.path].into_iter().enumerate() {
        let output = dir
            .join(format!("{name}-{index}.lots"))
            .display()
            .to_string();
        let out = ok(
            book,
            "replay complete lot schedule",
            &["replay", input, "--output", &output, "--json"],
        );
        let lines = out.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 2, "{out}");
        assert_eq!(lines[0], saved.line);
        assert_eq!(field(lines[1], "event"), Some("report_replayed"));
        let receipt = doc(lines[1]);
        assert_eq!(text(&receipt, "family"), "lots");
        assert_eq!(text(&receipt, "file"), output);
        assert_eq!(
            text(&receipt, "output_digest"),
            text(&saved.receipt, "output_digest")
        );
        assert_eq!(
            std::fs::read(output)?,
            saved.certificate.output(),
            "replay reproduces every canonical lot and relief byte"
        );
    }
    assert_eq!(frontier(book), before, "replay is read-only");
    Ok(())
}

fn status(book: &Path, saved: &CertifiedSchedule) -> Json {
    doc(&ok(
        book,
        "lot certificate status",
        &["certificate", "status", &saved.handle, "--json"],
    ))
}

fn dispose(book: &Path, evidence: &str, date: &str, key: &str) -> String {
    let out = ok(
        book,
        "dispose ten shares",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "10.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            date,
            "--key",
            key,
            "--evidence",
            evidence,
            "--json",
        ],
    );
    assert_eq!(field(&out, "event"), Some("posted"));
    text(&doc(&out), "vid").to_string()
}

fn assert_pool(report: &Json, remaining: bool) {
    let lots = arr(report, "lots");
    assert_eq!(lots.len(), 2);
    for (lot, original_cost) in lots.iter().zip(["100.00 USD", "20.00 USD"]) {
        assert_eq!(text(lot, "original_quantity"), "10.000000 SHARE");
        assert_eq!(text(lot, "original_cost"), original_cost);
    }
    assert_eq!(text(&lots[0], "open_quantity"), "0.000000 SHARE");
    assert_eq!(
        text(&lots[0], "open_cost"),
        if remaining { "40.00 USD" } else { "0.00 USD" }
    );
    assert_eq!(
        text(&lots[1], "open_quantity"),
        if remaining {
            "10.000000 SHARE"
        } else {
            "0.000000 SHARE"
        }
    );
    assert_eq!(
        text(&lots[1], "open_cost"),
        if remaining { "20.00 USD" } else { "0.00 USD" }
    );
}

fn assert_cost_only(report: &Json, last_disposal: &str, live: bool) {
    let relief = arr(&arr(report, "lots")[0], "relieves")
        .iter()
        .find(|relief| {
            text(relief, "disposal_entry") == last_disposal
                && relief.get("qty_ordinal") == Some(&Json::Null)
        })
        .expect("the exhausted first layer retains its separate $40 cost application");
    assert!(int(relief, "cost_ordinal").is_some());
    assert_eq!(text(relief, "quantity"), "0.000000 SHARE");
    assert_eq!(text(relief, "cost"), "40.00 USD");
    assert_eq!(relief.get("live"), Some(&Json::Bool(live)));
}

fn portable(
    book: &Path,
    dir: &Path,
    name: &str,
    saved: &CertifiedSchedule,
    key: [u8; 32],
    base_unit: u32,
    quantity_unit: u32,
) -> std::io::Result<fa_verify::report::VerifiedLots> {
    let output = dir.join(format!("{name}.fab")).display().to_string();
    let receipt = dir.join(format!("{name}.receipt")).display().to_string();
    let before = frontier(book);
    let produced = doc(&ok(
        book,
        "produce portable lot schedule",
        &[
            "bundle",
            "produce",
            "--certificate",
            &saved.handle,
            "--out",
            &output,
            "--receipt-out",
            &receipt,
            "--json",
        ],
    ));
    assert_eq!(frontier(book), before, "bundle production is read-only");
    assert_eq!(text(&produced, "scope"), "report");
    assert_eq!(
        text(&produced, "checkpoint_public_key"),
        fa_verify::blake3::hex(&key)
    );
    let command = text(&produced, "verify");
    assert!(command.starts_with("fa-verify report "), "{command}");
    let words = command.split_whitespace().collect::<Vec<_>>();
    let digest = fa_verify::blake3::hex(saved.certificate.digest());
    let base = base_unit.to_string();
    assert!(
        words
            .windows(2)
            .any(|pair| pair == ["--expect", digest.as_str()])
    );
    assert!(
        words
            .windows(2)
            .any(|pair| pair == ["--base-unit", base.as_str()])
    );
    let bundle = std::fs::read(output)?;
    let receipt = std::fs::read(receipt)?;
    let verified = fa_verify::report::verify_lots_report_expected(
        &bundle,
        &[key],
        None,
        Some(&receipt),
        base_unit,
        Some(saved.certificate.digest()),
    )
    .expect("the dependency-free verifier independently folds the actual CLI bundle");
    assert_eq!(verified.certificate_digest, *saved.certificate.digest());
    assert_eq!(verified.output, saved.certificate.output());
    // A currency premise must come from the recipient, and the recipient's
    // expected object is the whole lot schedule, not its nested OpenItems.
    assert!(
        fa_verify::report::verify_report_expected(
            &bundle,
            &[key],
            None,
            Some(&receipt),
            Some(saved.certificate.digest()),
        )
        .is_err()
    );
    assert!(
        fa_verify::report::verify_lots_report_expected(
            &bundle,
            &[key],
            None,
            Some(&receipt),
            quantity_unit,
            Some(saved.certificate.digest()),
        )
        .is_err()
    );
    assert!(
        fa_verify::report::verify_lots_report_expected(
            &bundle,
            &[key],
            None,
            Some(&receipt),
            base_unit,
            Some(&saved.certificate.source().digest),
        )
        .is_err()
    );
    let lots = verified.lots.expect("lots are independently materialized");
    assert_eq!(lots.base_unit, base_unit);
    assert_eq!(
        lots.source_certificate_digest,
        saved.certificate.source().digest
    );
    Ok(lots)
}

#[test]
fn certified_weighted_lots_replay_and_verify_offline_across_cost_only_relief_and_reversal()
-> std::io::Result<()> {
    let (dir, book, evidence) = setup("WeightedAverage")?;
    // These are independently selected fixture premises, not fields copied
    // from the report or its producer's recommended verifier command.
    let (base_unit, quantity_unit, key) = {
        let keys = fa::BookKeys::load(&book.join("book.keys")).unwrap();
        let reopened = fa::Book::open_dir(&book, keys, fa::Entropy::production()).unwrap();
        (
            reopened.context().units.lookup("USD").unwrap().0,
            reopened.context().units.lookup("SHARE").unwrap().0,
            reopened.checkpoint_public_key(),
        )
    };
    dispose(&book, &evidence, "2026-03-15", "certified-first-disposal");
    let first_at = frontier(&book).render();
    let partial = certify(&book, &dir, "partial", None, &first_at)?;
    assert_eq!(partial.certificate.base_unit().0, base_unit);
    // $120 / 20 shares × 10 shares = $60 total cost relief. Quantity order
    // consumes the first layer but leaves $40 there and $20 in the second.
    assert_pool(&partial.report, true);
    replay(&book, &dir, "partial-before-later-posts", &partial)?;
    assert_eq!(text(&status(&book, &partial), "status"), "Current");
    let expected =
        format!(r#"{{"kind":"lots","account":"1400","through":null,"known_at":{first_at}}}"#);
    let accepted = ok(
        &book,
        "recipient-selected original lot request",
        &["replay", &partial.handle, "--expect", &expected, "--json"],
    );
    assert_eq!(accepted.lines().next().unwrap(), partial.line);
    let before_refusals = frontier(&book);
    let wrong_prefix = first_at.parse::<u64>().unwrap() - 1;
    for (name, request) in [
        (
            "account",
            format!(r#"{{"kind":"lots","account":"1000","through":null,"known_at":{first_at}}}"#),
        ),
        (
            "prefix",
            format!(
                r#"{{"kind":"lots","account":"1400","through":null,"known_at":{wrong_prefix}}}"#
            ),
        ),
        (
            "cutoff",
            format!(
                r#"{{"kind":"lots","account":"1400","through":"2026-03-10","known_at":{first_at}}}"#
            ),
        ),
    ] {
        let rejected_output = dir.join(format!("wrong-{name}.lots")).display().to_string();
        let (code, out, err) = run(
            &book,
            "refuse another recipient question",
            &[
                "replay",
                &partial.handle,
                "--expect",
                &request,
                "--output",
                &rejected_output,
                "--json",
            ],
        );
        assert_eq!(code, 8, "{name}: {out}\n{err}");
        assert_eq!(out.lines().count(), 1);
        assert_eq!(field(&out, "event"), Some("error"));
        assert!(!Path::new(&rejected_output).exists());
        assert_eq!(frontier(&book), before_refusals);
    }
    let before_retry = frontier(&book);
    let repeated = ok(
        &book,
        "repeat exact certificate inline",
        &[
            "gl",
            "lots",
            "--account",
            "1400",
            "--as-known-at",
            &first_at,
            "--certify",
            "--json",
        ],
    );
    assert_eq!(repeated.lines().next().unwrap(), partial.line);
    assert_eq!(text(&doc(&repeated), "oid"), text(&partial.receipt, "oid"));
    assert_eq!(
        int(&doc(&repeated), "recorded_at"),
        int(&partial.receipt, "recorded_at")
    );
    assert_eq!(
        frontier(&book),
        before_retry,
        "retaining the same artifact is idempotent"
    );

    let last = dispose(&book, &evidence, "2026-03-20", "certified-last-disposal");
    let changed = status(&book, &partial);
    assert_eq!(text(&changed, "status"), "SupersededBy");
    assert_eq!(arr(&changed, "later_entries"), &[Json::Str(last.clone())]);
    let exhausted_at = frontier(&book).render();
    let exhausted = certify(&book, &dir, "exhausted", None, &exhausted_at)?;
    let cutoff = certify(&book, &dir, "cutoff", Some("2026-03-20"), &exhausted_at)?;
    assert_pool(&exhausted.report, false);
    assert_cost_only(&exhausted.report, &last, true);
    assert_pool(&cutoff.report, false);

    let undo = doc(&ok(
        &book,
        "reverse final disposal on a later effective date",
        &[
            "reverse",
            &last,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-03-25",
            "--grant",
            "read",
            "--json",
        ],
    ));
    let reversal = text(&undo, "vid").to_string();
    let changed = status(&book, &exhausted);
    assert_eq!(text(&changed, "status"), "SupersededBy");
    assert_eq!(arr(&changed, "later_entries"), &[Json::Str(reversal)]);
    let still_current = status(&book, &cutoff);
    assert_eq!(text(&still_current, "status"), "Current");
    assert!(arr(&still_current, "later_entries").is_empty());
    let restored_at = frontier(&book).render();
    let restored = certify(&book, &dir, "restored", None, &restored_at)?;
    assert_pool(&restored.report, true);
    assert_cost_only(&restored.report, &last, false);
    // The current source contains the reversal, but the selected historical
    // cutoff must still show the original disposal and its live $40 relief.
    let later_cutoff = certify(
        &book,
        &dir,
        "cutoff-from-later-prefix",
        Some("2026-03-20"),
        &restored_at,
    )?;
    assert_pool(&later_cutoff.report, false);
    assert_cost_only(&later_cutoff.report, &last, true);
    replay(&book, &dir, "partial-after-reversal", &partial)?;
    replay(&book, &dir, "exhausted-after-reversal", &exhausted)?;
    replay(&book, &dir, "restored-after-reopen", &restored)?;
    replay(&book, &dir, "cutoff-after-reopen", &later_cutoff)?;

    ok(
        &book,
        "checkpoint complete history",
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    for (name, saved, remaining, live) in [
        ("exhausted", &exhausted, false, true),
        ("restored", &restored, true, false),
        ("later-cutoff", &later_cutoff, false, true),
    ] {
        let independently_folded =
            portable(&book, &dir, name, saved, key, base_unit, quantity_unit)?;
        assert_eq!(independently_folded.lots.len(), 2);
        let first = &independently_folded.lots[0];
        let second = &independently_folded.lots[1];
        assert_eq!(first.open_quantity.mantissa, 0);
        assert_eq!(first.open_cost.mantissa, if remaining { 4_000 } else { 0 });
        assert_eq!(
            second.open_quantity.mantissa,
            if remaining { 10_000_000 } else { 0 }
        );
        assert_eq!(second.open_cost.mantissa, if remaining { 2_000 } else { 0 });
        let cost_only = first
            .relieves
            .iter()
            .find(|relief| relief.qty_ordinal.is_none())
            .unwrap();
        assert_eq!(
            cost_only.disposal_entry,
            u128::from_str_radix(&last, 16).unwrap()
        );
        assert_eq!(cost_only.quantity.mantissa, 0);
        assert_eq!(cost_only.cost.mantissa, 4_000);
        assert_eq!(cost_only.live, live);
    }

    // While lots are open the share account stays a posting leaf: their
    // disposals post to it, and a summary takes no postings (fa-udh9). The
    // refusal records nothing.
    let held = frontier(&book);
    let (code, out, err) = run(
        &book,
        "refuse to turn an account with open lots into a summary",
        &["chart", "promote", "1400", "--on", "2026-03-31", "--json"],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-002"), "{out}");
    assert!(
        text(&doc(&out), "message").contains("its lot policy, with lots still open"),
        "{out}"
    );
    assert_eq!(frontier(&book), held, "the refusal writes nothing");

    // Once the restored shares are disposed of again, the share account
    // becomes a summary and keeps the lots it had.
    let again = dispose(&book, &evidence, "2026-03-28", "certified-redisposal");
    let changed = status(&book, &restored);
    assert_eq!(text(&changed, "status"), "SupersededBy");
    assert_eq!(arr(&changed, "later_entries"), &[Json::Str(again.clone())]);
    let disposed_at = frontier(&book).render();
    let disposed = certify(&book, &dir, "disposed-again", None, &disposed_at)?;
    assert_pool(&disposed.report, false);
    assert_cost_only(&disposed.report, &again, true);
    let promoted = doc(&ok(
        &book,
        "turn the lot account into a summary",
        &["chart", "promote", "1400", "--on", "2026-03-31", "--json"],
    ));
    let control = Json::Str(text(&promoted, "control_entry").to_string());
    let changed = status(&book, &restored);
    assert_eq!(text(&changed, "status"), "SupersededBy");
    assert_eq!(
        arr(&changed, "later_entries"),
        &[Json::Str(again.clone()), control.clone()]
    );
    let changed = status(&book, &disposed);
    assert_eq!(text(&changed, "status"), "SupersededBy");
    assert_eq!(arr(&changed, "later_entries"), &[control]);
    let summary_at = frontier(&book).render();
    let summary = certify(&book, &dir, "summary", None, &summary_at)?;
    assert_eq!(arr(&summary.report, "lots"), arr(&disposed.report, "lots"));
    ok(
        &book,
        "checkpoint the summary account",
        &["checkpoint", "create", "--grant", "witness", "--json"],
    );
    portable(
        &book,
        &dir,
        "summary",
        &summary,
        key,
        base_unit,
        quantity_unit,
    )?;
    assert_eq!(text(&status(&book, &summary), "status"), "Current");
    Ok(())
}

/// fa-udh9: a lot account whose lots are all disposed of can become a summary.
/// A reversal still reaches it (fa-wbwd), so undoing a disposal reopens its
/// lots on the summary, where no disposal can reach them. Reversing that
/// reversal disposes of them again, so the lots are never stranded.
#[test]
fn a_disposal_reversed_after_its_account_became_a_summary_can_be_reversed_again()
-> std::io::Result<()> {
    let (dir, book, evidence) = setup("WeightedAverage")?;
    dispose(&book, &evidence, "2026-03-15", "summary-first-disposal");
    let last = dispose(&book, &evidence, "2026-03-20", "summary-last-disposal");
    ok(
        &book,
        "turn the emptied lot account into a summary",
        &["chart", "promote", "1400", "--on", "2026-03-31", "--json"],
    );

    let undo = doc(&ok(
        &book,
        "reverse the last disposal onto the summary",
        &[
            "reverse",
            &last,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-03-31",
            "--json",
        ],
    ));
    let reversal = text(&undo, "vid").to_string();
    let reopened_at = frontier(&book).render();
    let reopened = certify(&book, &dir, "reopened-on-summary", None, &reopened_at)?;
    assert_pool(&reopened.report, true);

    // No disposal can reach the reopened lots: the account takes no postings.
    // The lot planner refuses it before anything posts, since the account is
    // no longer a posting leaf (FA-REF-071, ahead of the kernel's FA-REF-002),
    // and names the one way out: undo the reversal that reopened them
    // (fa-wqkg). The disposal it did not undo is not named.
    let stranded = |key: &str| {
        run(
            &book,
            "dispose of shares held on a summary account",
            &[
                "dispose",
                "--account",
                "1400",
                "--quantity",
                "10.000000 SHARE",
                "--quantity-offset",
                "1499",
                "--cost-offset",
                "5100",
                "--date",
                "2026-03-31",
                "--key",
                key,
                "--evidence",
                &evidence,
                "--json",
            ],
        )
    };
    let held = frontier(&book);
    let (code, out, err) = stranded("summary-stranded-disposal");
    assert_eq!(code, 3, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-071", "{out}");
    let message = text(&refused, "message");
    assert!(
        message.contains("became a summary account on 2026-03-31 and takes no new disposal")
            && message.contains("reopened when their disposals were reversed"),
        "{out}"
    );
    let fix = text(&refused, "fix");
    assert!(
        fix.contains(&format!("`fa reverse {reversal} --reason <code>`"))
            && fix.contains("`fa gl lots --account 1400`")
            && !fix.contains("fa dispose")
            && !fix.contains(&last),
        "{out}"
    );
    let place = refused.get("refusal").unwrap().get("where").unwrap();
    assert_eq!(text(place, "reopened_by"), reversal, "{out}");
    assert_eq!(text(place, "account"), "1400", "{out}");
    assert_eq!(text(place, "summary_account"), "1400", "{out}");
    // Undoing that reversal takes back every lot open on the summary.
    assert!(place.get("held_by").is_none(), "{out}");
    assert_eq!(frontier(&book), held, "the refusal writes nothing");

    // Reversing the reversal disposes of them again.
    let restored = doc(&ok(
        &book,
        "reverse the reversal",
        &[
            "reverse",
            &reversal,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-03-31",
            "--json",
        ],
    ));
    let restored = text(&restored, "vid").to_string();
    // Its disposal stands again: nothing is open, and no reversal is named.
    let (code, out, err) = stranded("summary-emptied-disposal");
    assert_eq!(code, 3, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-071", "{out}");
    assert!(
        text(&refused, "message").contains("and no lot is open on it")
            && !text(&refused, "fix").contains("fa reverse"),
        "{out}"
    );
    let place = refused.get("refusal").unwrap().get("where").unwrap();
    assert!(place.get("reopened_by").is_none(), "{out}");
    assert!(place.get("held_by").is_none(), "{out}");
    let emptied_at = frontier(&book).render();
    let emptied = certify(&book, &dir, "emptied-again", None, &emptied_at)?;
    assert_pool(&emptied.report, false);
    replay(&book, &dir, "reopened-on-summary", &reopened)?;
    replay(&book, &dir, "emptied-again", &emptied)?;

    // A third reversal undoes the disposal once more. The refusal names the
    // newest reversal of the chain, whose undo brings the disposal back; the
    // two before it are reversed already.
    let third = doc(&ok(
        &book,
        "reverse the reinstating reversal",
        &[
            "reverse",
            &restored,
            "--reason",
            "WrongAmount",
            "--effective",
            "2026-03-31",
            "--json",
        ],
    ));
    let third = text(&third, "vid").to_string();
    let held = frontier(&book);
    let (code, out, err) = stranded("summary-thrice-reversed-disposal");
    assert_eq!(code, 3, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-071", "{out}");
    let fix = text(&refused, "fix");
    assert!(
        fix.contains(&format!("`fa reverse {third} --reason <code>`"))
            && !fix.contains(&reversal)
            && !fix.contains(&restored),
        "{out}"
    );
    let place = refused.get("refusal").unwrap().get("where").unwrap();
    assert_eq!(text(place, "reopened_by"), third, "{out}");
    assert!(place.get("held_by").is_none(), "{out}");
    assert_eq!(frontier(&book), held, "the refusal writes nothing");
    Ok(())
}

/// fa-wqkg: reversing the reversal of an acquisition also reaches a summary,
/// and revives that acquisition's lots on it. No reversed disposal takes them
/// back, so the refusal names the acquisition and no command: undoing it is not
/// a disposal, and the goods are not on a posting account either.
#[test]
fn a_summary_names_the_acquisition_a_reversal_revived_on_it_and_no_command() -> std::io::Result<()>
{
    let (_dir, book, evidence) = setup("FIFO")?;
    let lots = doc(&ok(
        &book,
        "the acquisitions",
        &["gl", "lots", "--account", "1400", "--json"],
    ));
    let entry = |cost: &str| {
        let lot = arr(&lots, "lots")
            .iter()
            .find(|lot| text(lot, "original_cost") == cost)
            .unwrap();
        text(lot, "entry").to_string()
    };
    let (first, second) = (entry("100.00 USD"), entry("20.00 USD"));
    let reverse = |vid: &str, step: &str| {
        let out = ok(
            &book,
            step,
            &[
                "reverse",
                vid,
                "--reason",
                "WrongAmount",
                "--effective",
                "2026-03-31",
                "--json",
            ],
        );
        text(&doc(&out), "vid").to_string()
    };
    let undone = reverse(&first, "reverse the first acquisition");
    reverse(&second, "reverse the second acquisition");
    ok(
        &book,
        "turn the emptied lot account into a summary",
        &["chart", "promote", "1400", "--on", "2026-03-31", "--json"],
    );
    reverse(&undone, "revive the first acquisition on the summary");

    let held = frontier(&book);
    let (code, out, err) = run(
        &book,
        "dispose of shares a revived acquisition holds on a summary",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "10.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-31",
            "--key",
            "summary-revived-disposal",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    let refused = doc(&out);
    assert_eq!(text(&refused, "refusal_id"), "FA-REF-071", "{out}");
    assert!(
        text(&refused, "message")
            .contains("lots are open on it, and no reversed disposal from it can be undone"),
        "{out}"
    );
    let fix = text(&refused, "fix");
    assert!(
        fix.contains(&format!("`fa entry show {first}`"))
            && !fix.contains(&second)
            && !fix.contains("fa reverse")
            && !fix.contains("fa dispose")
            && !fix.contains("posting account that holds the goods"),
        "{out}"
    );
    let place = refused.get("refusal").unwrap().get("where").unwrap();
    assert_eq!(text(place, "held_by"), first, "{out}");
    assert!(place.get("reopened_by").is_none(), "{out}");
    assert_eq!(text(place, "summary_account"), "1400", "{out}");
    assert_eq!(frontier(&book), held, "the refusal writes nothing");
    Ok(())
}

/// A sale applies its shares and its cost to the lots it draws on. Shares are
/// not money, so the statement in the book's currency stays checkable by an
/// outsider after the sale, and after its reversal.
#[test]
fn a_statement_in_the_book_currency_verifies_offline_after_a_sale_and_its_reversal()
-> std::io::Result<()> {
    let (dir, book, evidence) = setup("WeightedAverage")?;
    // $120 of cash went into 20 shares, and half of their cost has left.
    let sale = dispose(&book, &evidence, "2026-03-15", "sale");
    for (name, assets) in [("sold", "-60.00 USD"), ("undone", "0.00 USD")] {
        if name == "undone" {
            ok(
                &book,
                "reverse the sale",
                &["reverse", &sale, "--reason", "WrongAmount", "--json"],
            );
        }
        let out = ok(
            &book,
            "certify the balance sheet",
            &[
                "statement",
                "balance-sheet",
                "--functional",
                "--for",
                "FY2026-P03",
                "--certify",
                "--json",
            ],
        );
        let lines = out.lines().map(doc).collect::<Vec<_>>();
        assert_eq!(lines.len(), 2, "{out}");
        let total = arr(&lines[0], "lines")
            .iter()
            .find(|line| text(line, "code") == "assets")
            .expect("a balance sheet has its assets");
        assert_eq!(arr(total, "amounts"), &[Json::Str(assets.into())], "{name}");
        ok(
            &book,
            "checkpoint",
            &["checkpoint", "create", "--grant", "witness", "--json"],
        );
        let file = |end: &str| dir.join(format!("{name}.{end}")).display().to_string();
        let (bundle, receipt) = (file("fab"), file("receipt"));
        let produced = doc(&ok(
            &book,
            "produce the statement's bundle",
            &[
                "bundle",
                "produce",
                "--certificate",
                &format!("C:{}", text(&lines[1], "oid")),
                "--out",
                &bundle,
                "--receipt-out",
                &receipt,
                "--json",
            ],
        ));
        let argv = [
            "report",
            &bundle,
            "--key",
            text(&produced, "checkpoint_public_key"),
            "--receipt",
            &receipt,
            "--expect",
            text(&lines[1], "oid"),
            "--json",
        ]
        .map(str::to_string);
        let offline = fa_verify::cli::run(&argv, &|file| std::fs::read(file));
        assert_eq!(
            offline.exit, 0,
            "{name}: {}{}",
            offline.stdout, offline.stderr
        );
    }
    Ok(())
}

#[test]
fn certification_refuses_advisory_relief_and_unbound_report_selectors() -> std::io::Result<()> {
    let (dir, book, _) = setup("WeightedAverage")?;
    let before = frontier(&book);
    let output = dir.join("must-not-be-certified.cert").display().to_string();
    for extra in [
        vec!["--certify"],
        vec!["--certificate-out", output.as_str()],
    ] {
        let mut args = vec![
            "gl",
            "lots",
            "--account",
            "1400",
            "--relieve",
            "10.000000 SHARE",
            "--law",
            "WeightedAverage",
            "--json",
        ];
        args.extend(extra);
        let (code, out, err) = run(&book, "refuse certification of advisory relief", &args);
        assert_eq!(code, 2, "{out}\n{err}");
        assert_eq!(out.lines().count(), 1);
        assert_eq!(field(&out, "event"), Some("error"));
        assert_eq!(field(&out, "certificate"), Some("null"));
        assert_eq!(frontier(&book), before);
        assert!(!Path::new(&output).exists());
    }
    // A certificate must answer the supplied question. Shared GL flags may
    // not be silently discarded, and an instant needs a retained resolution
    // witness that this sequence-only certificate does not carry. The
    // instant refuses before any lookup, without a TimeEvidence fixture.
    for unsupported in [
        vec!["--as-known-at", "2026-03-20T00:00:00Z"],
        vec!["--unit", "USD"],
        vec!["--from", "2026-03-01"],
        vec!["--to", "2026-03-31"],
        vec!["--label", "Selected inventory"],
        vec!["--bucket", "30"],
        vec!["--policy", "must-not-be-read.json"],
        vec!["--income-period", "FY2026-P03"],
        vec!["--reconcile"],
        vec!["--all-posting"],
        vec!["--indirect"],
        vec!["--branch", "scenario:must-not-be-opened"],
    ] {
        let mut args = vec![
            "gl",
            "lots",
            "--account",
            "1400",
            "--certify",
            "--certificate-out",
            &output,
            "--json",
        ];
        args.extend(unsupported);
        let (code, out, err) = run(&book, "refuse unsupported certified selector", &args);
        assert_eq!(code, 2, "argv={args:?}\n{out}\n{err}");
        assert_eq!(out.lines().count(), 1, "{out}");
        assert_eq!(field(&out, "event"), Some("error"));
        assert_eq!(field(&out, "certificate"), Some("null"));
        assert!(!Path::new(&output).exists());
        assert_eq!(frontier(&book), before);
    }
    // Ordinary advisory relief remains useful and read-only.
    let advisory = doc(&ok(
        &book,
        "uncommitted disposal calculation",
        &[
            "gl",
            "lots",
            "--account",
            "1400",
            "--relieve",
            "10.000000 SHARE",
            "--law",
            "WeightedAverage",
            "--json",
        ],
    ));
    assert_eq!(
        text(advisory.get("disposal_plan").unwrap(), "total_cost"),
        "60.00 USD"
    );
    assert_eq!(frontier(&book), before);
    Ok(())
}

#[test]
fn attributed_disposal_review_and_retained_schedule_preserve_exact_partition() -> std::io::Result<()>
{
    let (dir, book, evidence) = setup("FIFO")?;
    for (center, cost) in [("WAREHOUSE", "32.00"), ("SHOP", "72.00")] {
        ok(
            &book,
            "create lot cost center",
            &[
                "dimension",
                "add",
                "cost_center",
                center,
                "--name",
                center,
                "--json",
            ],
        );
        let intent = write(
            &dir,
            &format!("acquire-{center}.json"),
            &format!(
                r#"{{
                "effective_date":"2026-03-12","idempotency_key":"acquire-{center}",
                "legs":[
                    {{"side":"debit","account":"1400","amount":"8.000000 SHARE","dimensions":{{"cost_center":"{center}"}}}},
                    {{"side":"credit","account":"1499","amount":"8.000000 SHARE","dimensions":{{"cost_center":"{center}"}}}},
                    {{"side":"debit","account":"1400","amount":"{cost} USD","dimensions":{{"cost_center":"{center}"}}}},
                    {{"side":"credit","account":"1000","amount":"{cost} USD","dimensions":{{"cost_center":"{center}"}}}}
                ]
            }}"#
            ),
        );
        ok(
            &book,
            "acquire attributed inventory",
            &[
                "post",
                "--intent",
                &intent,
                "--evidence",
                &evidence,
                "--json",
            ],
        );
    }
    let before = frontier(&book);
    let review_path = dir.join("attributed.review").display().to_string();
    let review = doc(&ok(
        &book,
        "review one exact lot partition",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "3.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--dimension",
            "cost_center:WAREHOUSE",
            "--date",
            "2026-03-15",
            "--key",
            "warehouse-disposal",
            "--evidence",
            &evidence,
            "--review-out",
            &review_path,
            "--json",
        ],
    ));
    let partition = arr(&review, "dimensions");
    assert_eq!(partition.len(), 1);
    assert!(
        arr(&review, "legs")
            .iter()
            .all(|leg| arr(leg, "dimensions") == partition)
    );
    assert_eq!(
        arr(&review, "legs")
            .iter()
            .filter(|leg| text(leg, "amount") == "12.00 USD")
            .count(),
        2,
        "the selected warehouse's four-dollar cost must not pool with the shop or dimensionless lots",
    );
    assert_eq!(frontier(&book), before);
    for (dimension, expected_cost) in [
        (Some("cost_center:WAREHOUSE"), "12.00 USD"),
        (None, "30.00 USD"),
    ] {
        let mut args = vec![
            "gl",
            "lots",
            "--account",
            "1400",
            "--relieve",
            "3.000000 SHARE",
            "--law",
            "FIFO",
            "--json",
        ];
        if let Some(dimension) = dimension {
            args.extend(["--dimension", dimension]);
        }
        let report = doc(&ok(&book, "preview an exact partition", &args));
        assert_eq!(
            text(report.get("disposal_plan").unwrap(), "total_cost"),
            expected_cost
        );
    }
    let (code, out, err) = run(
        &book,
        "reject an overridden retained partition",
        &[
            "dispose",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--dimension",
            "cost_center:SHOP",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{out}\n{err}");
    assert_eq!(frontier(&book), before);
    // An assertion would move the book past the review's exact sequence.
    let (code, out, err) = run(
        &book,
        "refuse an assertion that would void the review",
        &[
            "document",
            "attest",
            "manual",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--reason",
            "NoDocumentIssued",
            "--statement",
            "synthetic disposal; nothing real is claimed",
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    assert_eq!(field(&out, "refusal_id"), Some("FA-REF-110"), "{out}");
    assert_eq!(frontier(&book), before);
    let posted = ok(
        &book,
        "publish attributed cost relief",
        &[
            "dispose",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--json",
        ],
    );
    assert_eq!(field(&posted, "event"), Some("posted"));
    let after = frontier(&book);
    let repeated = ok(
        &book,
        "retry attributed relief",
        &[
            "dispose",
            "--review",
            &review_path,
            "--digest",
            text(&review, "review_digest"),
            "--json",
        ],
    );
    assert_eq!(field(&repeated, "event"), Some("recorded"));
    assert_eq!(frontier(&book), after);
    let Json::Int(at) = after else {
        panic!("integer frontier")
    };
    let saved = certify(&book, &dir, "attributed", None, &at.to_string())?;
    assert!(saved.certificate.dimensioned());
    let lots = arr(&saved.report, "lots");
    assert_eq!(lots.len(), 4);
    let warehouse = lots
        .iter()
        .find(|lot| text(lot, "original_cost") == "32.00 USD")
        .unwrap();
    assert_eq!(arr(warehouse, "dimensions"), partition);
    assert_eq!(text(warehouse, "open_quantity"), "5.000000 SHARE");
    assert_eq!(text(warehouse, "open_cost"), "20.00 USD");
    let shop = lots
        .iter()
        .find(|lot| text(lot, "original_cost") == "72.00 USD")
        .unwrap();
    assert_ne!(arr(shop, "dimensions"), partition);
    assert_eq!(text(shop, "open_quantity"), "8.000000 SHARE");
    assert_eq!(text(shop, "open_cost"), "72.00 USD");
    // Each lot names its dimensions the way `--dimension` takes them.
    fn named(lot: &Json) -> Vec<&str> {
        arr(lot, "partition")
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect()
    }
    assert_eq!(named(warehouse), ["cost_center:WAREHOUSE"]);
    assert_eq!(named(shop), ["cost_center:SHOP"]);
    assert_eq!(
        lots.iter().filter(|lot| named(lot).is_empty()).count(),
        2,
        "the lots of the fixture have no dimensions"
    );
    let listing = ok(&book, "read the lots", &["gl", "lots", "--account", "1400"]);
    for lot in [warehouse, shop] {
        let row = format!(
            "{}:{}",
            text(lot, "entry"),
            int(lot, "qty_ordinal").unwrap()
        );
        let row = listing
            .lines()
            .find(|line| line.contains(&row))
            .unwrap_or_else(|| panic!("{row} is missing:\n{listing}"));
        for shown in [text(lot, "open_quantity"), text(lot, "open_cost")] {
            assert!(row.contains(shown), "{shown}: {row}");
        }
        assert!(row.ends_with(named(lot)[0]), "{row}");
    }
    // Retaining the certificate recorded it at the next sequence; the reads
    // after it recorded nothing.
    let held = frontier(&book);
    assert_eq!(held, Json::Int(at + 1));
    // 33 shares are left, 20 of them without a cost center. A disposal that
    // names none cannot reach the others, and learns how to.
    let (code, out, err) = run(
        &book,
        "dispose goods held under a cost center without naming it",
        &[
            "dispose",
            "--account",
            "1400",
            "--quantity",
            "21.000000 SHARE",
            "--quantity-offset",
            "1499",
            "--cost-offset",
            "5100",
            "--date",
            "2026-03-15",
            "--key",
            "unattributed-disposal",
            "--evidence",
            &evidence,
            "--json",
        ],
    );
    assert_eq!(code, 3, "{out}\n{err}");
    let short = doc(&out);
    assert!(
        text(&short, "message").contains("held under other dimensions"),
        "{out}"
    );
    for step in ["`fa gl lots --account <code>`", "--dimension"] {
        assert!(text(&short, "fix").contains(step), "{step}: {out}");
    }
    assert_eq!(frontier(&book), held, "the refusal writes nothing");
    replay(&book, &dir, "attributed", &saved)?;
    let empty = certify(
        &book,
        &dir,
        "before-acquisitions",
        Some("2026-03-01"),
        &at.to_string(),
    )?;
    assert!(
        empty.certificate.dimensioned(),
        "complete history fixes the profile before filtering"
    );
    assert!(arr(&empty.report, "lots").is_empty());
    replay(&book, &dir, "attributed-empty", &empty)?;
    Ok(())
}
