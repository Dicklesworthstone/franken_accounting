use super::*;

#[test]
fn recognition_forecast_binds_live_funding_and_refuses_an_unattributed_refund()
-> std::io::Result<()> {
    let dir = tmp("service-recognition")?;
    let book = dir.join("book");
    let ok = |argv: &[&str]| {
        let (code, out, err) = fa(Some(&book), argv);
        assert_eq!(code, 0, "{argv:?}: {out} {err}");
        out
    };
    ok(&["book", "create", "--name", "Service Co", "--json"]);
    let chart = write(
        &dir,
        "chart.json",
        r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"2300","name":"Deferred service","type":"Liability","unit":"USD"}]}"#,
    );
    ok(&["chart", "import", &chart, "--json"]);
    ok(&["period", "create", "--fiscal-year", "2024", "--json"]);
    ok(&["period", "open", "FY2024-P02", "--json"]);
    let evidence = source_doc(&dir, &book);
    let funding = write(
        &dir,
        "funding.json",
        r#"{"effective_date":"2024-02-27","idempotency_key":"prepay","legs":[{"side":"debit","account":"1000","amount":"1.00 USD"},{"side":"credit","account":"2300","amount":"1.00 USD"}]}"#,
    );
    let posted = ok(&[
        "post",
        "--intent",
        &funding,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let id = field(&posted, "vid").unwrap();
    let args = [
        "schedule",
        "recognize",
        "--account",
        "2300",
        "--source",
        id,
        "--leg",
        "1",
        "--start",
        "2024-02-28",
        "--end",
        "2024-03-01",
        "--json",
    ];
    let frontier = || {
        field(&ok(&["book", "info", "--json"]), "known_at")
            .unwrap()
            .to_owned()
    };
    let before = frontier();
    let forecast = ok(&args);
    let values = doc(&forecast);
    assert_eq!(
        field(&forecast, "event"),
        Some("service_recognition_forecast")
    );
    assert_eq!(text(&values, "funding_entry"), id);
    assert_eq!(text(&values, "rounding_law"), "HalfEven");
    assert_eq!(text(&values, "funding_digest").len(), 64);
    assert_eq!(text(&values, "unapplied_funding"), "1.00 USD");
    let schedule = arr(&values, "periods");
    assert_eq!(
        (text(&schedule[0], "period"), text(&schedule[0], "release")),
        ("FY2024-P02", "0.67 USD")
    );
    assert_eq!(
        (text(&schedule[1], "period"), text(&schedule[1], "release")),
        ("FY2024-P03", "0.33 USD")
    );
    assert_eq!(text(&schedule[1], "remaining"), "0.00 USD");
    assert_eq!(frontier(), before);
    let refund = write(
        &dir,
        "refund.json",
        r#"{"effective_date":"2024-02-28","idempotency_key":"refund","legs":[{"side":"debit","account":"2300","amount":"0.25 USD"},{"side":"credit","account":"1000","amount":"0.25 USD"}]}"#,
    );
    ok(&[
        "post",
        "--intent",
        &refund,
        "--evidence",
        &evidence,
        "--json",
    ]);
    let after = frontier();
    assert_eq!(fa(Some(&book), &args).0, 2);
    let mut history = args.to_vec();
    history.extend(["--as-known-at", &before, "--rounding-law", "Floor"]);
    let historical = doc(&ok(&history));
    assert_eq!(text(&historical, "rounding_law"), "Floor");
    assert_eq!(text(&arr(&historical, "periods")[0], "release"), "0.66 USD");
    assert_eq!(text(&arr(&historical, "periods")[1], "release"), "0.34 USD");
    assert_eq!(frontier(), after);
    Ok(())
}
