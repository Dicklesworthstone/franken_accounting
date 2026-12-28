// One document is entered once, whoever enters it (bead fa-r8zg.38), through
// the real program. Included by `cli_subledger_ops.rs`, whose helpers it uses.

/// A book several people enter documents into.
struct DocumentDesk {
    dir: PathBuf,
    book: PathBuf,
    evidence: String,
}

impl DocumentDesk {
    fn new(label: &str) -> std::io::Result<Self> {
        Self::with_entities(label, &[])
    }

    fn with_entities(label: &str, entities: &[&str]) -> std::io::Result<Self> {
        let dir = tmp(label)?;
        let book = dir.join("book");
        let mut create = vec![
            "book",
            "create",
            "--name",
            "Document Co",
            "--time-zone",
            "UTC",
            "--json",
        ];
        for entity in entities {
            create.extend(["--entity", entity]);
        }
        let ok = |args: &[&str]| {
            let (code, out, err) = fa(Some(&book), args);
            assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        };
        ok(&create);
        let chart = write(
            &dir,
            "chart.json",
            r#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","unit":"USD"},{"code":"1200","name":"Receivables","type":"Asset","unit":"USD"},{"code":"2000","name":"Payables","type":"Liability","unit":"USD"},{"code":"4000","name":"Revenue","type":"Revenue","unit":"USD"},{"code":"6000","name":"Hosting","type":"Expense","unit":"USD"}]}"#,
        );
        ok(&["chart", "import", &chart, "--json"]);
        ok(&["period", "create", "--fiscal-year", "2026", "--json"]);
        ok(&["period", "open", "FY2026-P03", "--json"]);
        for (code, kind) in [
            ("C-17", "Customer"),
            ("C-18", "Customer"),
            ("V-17", "Vendor"),
            ("V-18", "Vendor"),
        ] {
            let party = write(
                &dir,
                &format!("{code}.json"),
                &format!(r#"{{"code":"{code}","kind":"{kind}","name":"{code} Ltd"}}"#),
            );
            ok(&["party", "add", &party, "--json"]);
        }
        let evidence = source_doc(&dir, &book);
        Ok(Self {
            dir,
            book,
            evidence,
        })
    }

    /// `args` as `who`: the exit code and the whole result line.
    fn run(&self, who: &str, args: &[&str]) -> (i32, Json) {
        let mut full = args.to_vec();
        full.extend(["--as", who, "--json"]);
        let (code, out, err) = fa(Some(&self.book), &full);
        eprintln!(
            "{who}: {args:?} exit={code} event={:?} refusal={:?} vid={:?}",
            field(&out, "event"),
            field(&out, "refusal_id"),
            field(&out, "vid"),
        );
        assert!(
            !out.is_empty(),
            "{who}: {args:?} answered nothing on stdout: {err}"
        );
        (code, robot_line(&out))
    }

    fn ok(&self, who: &str, args: &[&str]) -> Json {
        let (code, line) = self.run(who, args);
        assert_eq!(code, 0, "{who}: {args:?}\n{}", line.render());
        line
    }

    /// The refusal object of a command that must exit with `code`.
    fn refused(&self, who: &str, args: &[&str], code: i32) -> Json {
        let before = self.head();
        let (exit, line) = self.run(who, args);
        assert_eq!(exit, code, "{who}: {args:?}\n{}", line.render());
        assert_eq!(self.head(), before, "a refused command posts nothing");
        data_of(&line).get("refusal").cloned().unwrap_or(Json::Null)
    }

    fn typed<'a>(&'a self, words: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
        let mut args = words.to_vec();
        args.extend(["--date", "2026-03-14", "--evidence", &self.evidence]);
        args.extend_from_slice(more);
        args
    }

    fn invoice<'a>(
        &'a self,
        party: &'a str,
        number: &'a str,
        line: &'a str,
        more: &[&'a str],
    ) -> Vec<&'a str> {
        self.typed(
            &[
                "invoice",
                "--party",
                party,
                "--number",
                number,
                "--receivable",
                "1200",
                "--revenue",
                "4000",
                "--line",
                line,
            ],
            more,
        )
    }

    /// A bill; `named` is its `--number` or why it has none.
    fn bill<'a>(
        &'a self,
        party: &'a str,
        named: &[&'a str],
        line: &'a str,
        more: &[&'a str],
    ) -> Vec<&'a str> {
        let mut words = vec![
            "bill",
            "--party",
            party,
            "--payable",
            "2000",
            "--expense",
            "6000",
            "--line",
            line,
        ];
        words.extend_from_slice(named);
        self.typed(&words, more)
    }

    fn reverse(&self, who: &str, vid: &str) -> String {
        vid_of(&self.ok(who, &["reverse", vid, "--reason", "WrongAmount"]))
    }

    /// `fa replace`, with the legs of an invoice to `party` over `amount`.
    fn replace_invoice(&self, name: &str, party: &str, amount: &str, document: &str) -> String {
        write(
            &self.dir,
            name,
            &format!(
                r#"{{"description":"corrected"{document},"legs":[{{"side":"debit","account":"1200","amount":"{amount}","party":"{party}"}},{{"side":"credit","account":"4000","amount":"{amount}"}}]}}"#
            ),
        )
    }

    fn shown_document(&self, vid: &str) -> Json {
        let shown = self.ok("ann", &["entry", "show", vid]);
        data_of(&shown)
            .get("document")
            .cloned()
            .unwrap_or(Json::Null)
    }

    fn trial_balance(&self) -> Json {
        without_served(&report(
            &self.book,
            &["tb", "--period", "FY2026-P03", "--json"],
        ))
    }

    fn head(&self) -> i128 {
        self.trial_balance()
            .get("coordinate")
            .and_then(|coordinate| int(coordinate, "known_at"))
            .expect("a read names its coordinate")
    }

    /// The net of `account` as printed, or empty when it has none.
    fn net(&self, account: &str) -> String {
        let out = report(&self.book, &["tb", "--period", "FY2026-P03", "--json"]);
        arr(&doc(&out), "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .map(|row| text(row, "net").to_string())
            .unwrap_or_default()
    }
}

fn data_of(line: &Json) -> &Json {
    line.get("data").unwrap_or(&Json::Null)
}

fn event_of(line: &Json) -> &str {
    text(line, "event")
}

fn vid_of(line: &Json) -> String {
    let vid = text(data_of(line), "vid").to_string();
    assert_eq!(vid.len(), 32, "{}", line.render());
    vid
}

fn warnings_of(line: &Json) -> Vec<&str> {
    arr(line, "warnings")
        .iter()
        .filter_map(Json::as_str)
        .collect()
}

/// The text of an untrusted-text field.
fn typed_text<'a>(object: &'a Json, key: &str) -> &'a str {
    object
        .get(key)
        .map(|value| text(value, "untrusted_content"))
        .unwrap_or_default()
}

fn fix_of(refusal: &Json) -> &Json {
    refusal.get("fix").unwrap_or(&Json::Null)
}

fn rerun_with(refusal: &Json) -> Vec<&str> {
    arr(fix_of(refusal), "rerun_with")
        .iter()
        .filter_map(Json::as_str)
        .collect()
}

/// While an entry is live, the one command a refusal offers shows it.
fn assert_offers_only_to_show(refusal: &Json, live: &str) {
    assert_eq!(text(refusal, "code"), "FA-REF-032", "{}", refusal.render());
    assert_eq!(
        text(fix_of(refusal), "command"),
        format!("fa entry show {live}"),
        "{}",
        refusal.render()
    );
    assert!(rerun_with(refusal).is_empty(), "{}", refusal.render());
}

const HUNDRED: &str = r#"amount="100.00 USD""#;
const SIXTY: &str = r#"amount="60.00 USD""#;

/// The first reproduction of the bead: receivables and revenue were doubled,
/// both commands with exit 0.
#[test]
fn one_invoice_entered_by_two_people_posts_once() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-two-people")?;
    let invoice = desk.invoice("C-17", "INV-7", HUNDRED, &[]);
    let first = vid_of(&desk.ok("ann", &invoice));
    let books = desk.trial_balance();

    let refusal = desk.refused("ben", &invoice, 6);
    assert_offers_only_to_show(&refusal, &first);
    let said = text(&refusal, "what_failed");
    assert!(
        said.contains("invoice INV-7 is already entered")
            && said.contains(&first)
            && said.contains("effective 2026-03-14")
            && said.contains("the same amount as this one"),
        "{said}"
    );
    // Neither a key of one's own nor a rehearsal makes it another invoice.
    desk.refused(
        "ben",
        &desk.invoice("C-17", "INV-7", HUNDRED, &["--key", "mine"]),
        6,
    );
    let rehearsed = desk.refused(
        "ben",
        &desk.invoice("C-17", "INV-7", HUNDRED, &["--dry-run"]),
        6,
    );
    assert_offers_only_to_show(&rehearsed, &first);
    // Another amount is said to be another amount.
    let other = desk.refused("ben", &desk.invoice("C-17", "INV-7", SIXTY, &[]), 6);
    assert!(
        text(&other, "what_failed").contains("this one is for 60.00 USD"),
        "{}",
        other.render()
    );

    // The person who entered it may repeat the command.
    let again = desk.ok("ann", &invoice);
    assert_eq!(event_of(&again), "recorded");
    assert_eq!(vid_of(&again), first);
    assert!(warnings_of(&again).is_empty(), "{}", again.render());
    assert_eq!(desk.trial_balance().get("data"), books.get("data"));
    assert_eq!(desk.net("1200"), "100.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

#[test]
fn the_reason_for_an_allowed_duplicate_is_stored_and_shown_by_entry_show() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-reason")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-1", HUNDRED, &[])));
    let shown = desk.shown_document(&first);
    assert_eq!(text(&shown, "kind"), "invoice");
    assert_eq!(typed_text(&shown, "number"), "INV-1");
    assert_eq!(shown.get("duplicate_reason"), Some(&Json::Null));

    // A person is told of the similar entry and goes on.
    let warned = desk.ok("ben", &desk.invoice("C-17", "INV-2", HUNDRED, &[]));
    assert!(
        warnings_of(&warned)
            .iter()
            .any(|warning| warning.contains("same legs and parties") && warning.contains(&first)),
        "{}",
        warned.render()
    );

    let reason = "Second monthly fee, agreed by mail";
    let allowed = ["--allow-duplicate", reason];
    let third = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-3", HUNDRED, &allowed)));
    let shown = desk.shown_document(&third);
    assert_eq!(typed_text(&shown, "duplicate_reason"), reason);
    assert_eq!(typed_text(&shown, "number"), "INV-3");

    // An entry that names no document keeps its reason as well.
    let intent = write(
        &desk.dir,
        "plain.json",
        r#"{"effective_date":"2026-03-14","idempotency_key":"plain-1","legs":[{"side":"debit","account":"6000","amount":"5.00 USD"},{"side":"credit","account":"1000","amount":"5.00 USD"}]}"#,
    );
    let mut post = vec!["post", "--intent", &intent, "--evidence", &desk.evidence];
    post.extend(allowed);
    let plain = vid_of(&desk.ok("ann", &post));
    let shown = desk.shown_document(&plain);
    assert_eq!(shown.get("kind"), Some(&Json::Null));
    assert_eq!(typed_text(&shown, "duplicate_reason"), reason);

    // The reason answers the general warning. It never enters a number twice.
    let refusal = desk.refused("ben", &desk.invoice("C-17", "INV-3", HUNDRED, &allowed), 6);
    assert_offers_only_to_show(&refusal, &third);
    Ok(())
}

#[test]
fn a_reversal_lets_one_person_enter_the_document_again_exactly_once() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-after-reversal")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let reversal = desk.reverse("ann", &first);
    let corrected = desk.invoice("C-17", "INV-7", SIXTY, &[]);

    let refusal = desk.refused("ben", &corrected, 6);
    assert!(
        text(&refusal, "what_failed").contains("was entered before and reversed by"),
        "{}",
        refusal.render()
    );
    assert_eq!(rerun_with(&refusal), ["--after-reversal", &reversal]);

    // Adding what the refusal names enters it.
    let mut again = corrected.clone();
    again.extend(["--after-reversal", &reversal]);
    let second = vid_of(&desk.ok("ben", &again));
    let shown = desk.shown_document(&second);
    assert_eq!(text(&shown, "place"), "after_reversal");
    assert_eq!(text(&shown, "place_entry"), reversal);

    // Once: for a colleague, and for the person who entered it first.
    for who in ["cat", "ann"] {
        assert_offers_only_to_show(&desk.refused(who, &again, 6), &second);
        assert_offers_only_to_show(&desk.refused(who, &corrected, 6), &second);
    }
    let repeated = desk.ok("ben", &again);
    assert_eq!(event_of(&repeated), "recorded");
    assert_eq!(vid_of(&repeated), second);
    assert_eq!(desk.net("1200"), "60.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

#[test]
fn a_typed_and_an_omitted_single_entity_are_the_same_document() -> std::io::Result<()> {
    let desk = DocumentDesk::with_entities("document-entity", &["ACME:Acme Holdings"])?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let entity = ["--entity", "ACME"];
    let refusal = desk.refused("ben", &desk.invoice("C-17", "INV-7", HUNDRED, &entity), 6);
    assert_offers_only_to_show(&refusal, &first);
    // The same person's default key differs with the entity; the document does not.
    let refusal = desk.refused("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &entity), 6);
    assert_offers_only_to_show(&refusal, &first);
    assert_eq!(text(&desk.shown_document(&first), "entity"), "ACME");
    Ok(())
}

/// One vendor may bill two legal entities under one number.
#[test]
fn one_bill_number_for_two_entities_is_two_documents() -> std::io::Result<()> {
    let desk = DocumentDesk::with_entities(
        "document-two-entities",
        &["ACME:Acme Holdings", "BETA:Beta Holdings"],
    )?;
    let number = ["--number", "B-77"];
    let bill = |entity| desk.bill("V-17", &number, HUNDRED, &["--entity", entity]);
    let first = vid_of(&desk.ok("ann", &bill("ACME")));
    let second = vid_of(&desk.ok("ben", &bill("BETA")));
    assert_ne!(first, second);
    assert_offers_only_to_show(&desk.refused("ben", &bill("ACME"), 6), &first);
    assert_offers_only_to_show(&desk.refused("ann", &bill("BETA"), 6), &second);
    Ok(())
}

/// A bill whose legs name two vendors, or two legal entities, is one bill,
/// whichever of them the person names.
#[test]
fn a_bill_with_two_owners_on_its_legs_is_entered_once() -> std::io::Result<()> {
    for (label, entities, owners) in [
        (
            "document-two-vendors",
            &[][..],
            [r#""party":"V-17""#, r#""party":"V-18""#],
        ),
        (
            "document-two-entities",
            &["US", "DE"],
            [
                r#""party":"V-17","entity":"US""#,
                r#""party":"V-17","entity":"DE""#,
            ],
        ),
    ] {
        let desk = DocumentDesk::with_entities(label, entities)?;
        let shared = |name: &str, owner: &str| {
            let [one, other] = owners;
            // Each entity balances by itself.
            let expense = |owner: &str| {
                owner
                    .split_once(",\"entity\"")
                    .map(|(_, entity)| format!(",\"entity\"{entity}"))
                    .unwrap_or_default()
            };
            let legs: Vec<String> = [(one, "60.00 USD"), (other, "40.00 USD")]
                .into_iter()
                .map(|(owner, amount)| {
                    format!(
                        r#"{{"side":"debit","account":"6000","amount":"{amount}"{}}},{{"side":"credit","account":"2000","amount":"{amount}",{owner}}}"#,
                        expense(owner)
                    )
                })
                .collect();
            write(
                &desk.dir,
                &format!("{name}.json"),
                &format!(
                    r#"{{"idempotency_key":"{name}","effective_date":"2026-03-14","description":"Shared bill","document":{{"kind":"bill","number":"T-1",{owner}}},"legs":[{}]}}"#,
                    legs.join(",")
                ),
            )
        };
        let [one, other] = [shared("one", owners[0]), shared("other", owners[1])];
        let post = |intent| ["post", "--intent", intent, "--evidence", &desk.evidence];
        let first = vid_of(&desk.ok("ann", &post(&one)));
        assert_offers_only_to_show(&desk.refused("ben", &post(&other), 6), &first);
        // Taken back, it may be entered for the other owner.
        desk.reverse("ann", &first);
        let second = vid_of(&desk.ok("ben", &post(&other)));
        assert_offers_only_to_show(
            &desk.refused("cat", &post(&shared("again", owners[0])), 6),
            &second,
        );
        desk.ok("ann", &["verify", "documents"]);
    }
    Ok(())
}

/// Agents run what a refusal offers, so `--after-reversal` is offered only to
/// a command that takes it and that it makes good. The others are told in
/// words, and following the words works.
#[test]
fn the_place_flag_is_offered_only_to_a_command_that_takes_it() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-flag-offered")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let reversal = desk.reverse("ann", &first);
    let place = format!(r#","after_reversal":"{reversal}""#);
    let intent = |key: &str, place: &str| {
        format!(
            r#"{{"idempotency_key":"{key}","effective_date":"2026-03-14","evidence":["{}"],"document":{{"kind":"invoice","number":"INV-7"{place}}},"legs":[{{"side":"debit","account":"1200","amount":"60.00 USD","party":"C-17"}},{{"side":"credit","account":"4000","amount":"60.00 USD"}}]}}"#,
            desk.evidence
        )
    };
    let batch =
        |key: &str, member: &str| format!(r#"{{"idempotency_key":"{key}","intents":[{member}]}}"#);
    let one = write(&desk.dir, "one.json", &intent("one", ""));
    let many = write(
        &desk.dir,
        "many.json",
        &batch("many", &intent("in-many", "")),
    );
    let own_key = desk.invoice("C-17", "INV-7", SIXTY, &["--key", "my-key"]);
    let commands: [(&str, &[&str]); 3] = [
        ("an intent", &["post", "--intent", &one]),
        ("a batch", &["batch", "--intent", &many]),
        ("a key of one's own", &own_key),
    ];
    for (what, command) in commands {
        let refusal = desk.refused("ben", command, 6);
        let fix = text(fix_of(&refusal), "text");
        assert!(
            rerun_with(&refusal).is_empty()
                && fix.contains("under a new key")
                && fix.contains(&format!(r#""after_reversal": "{reversal}""#)),
            "{what}: {}",
            refusal.render()
        );
    }

    let placed = write(
        &desk.dir,
        "placed.json",
        &batch("again", &intent("in-again", &place)),
    );
    desk.ok("ben", &["batch", "--intent", &placed]);
    assert_eq!(desk.net("1200"), "60.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

/// A replacement reverses the entry it corrects. Undoing that reversal alone
/// would put the wrong invoice back beside its correction.
#[test]
fn the_reversal_half_of_a_replacement_is_not_undone_beside_it() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-replacement-half")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let intent = desk.replace_invoice("corrected.json", "C-17", "110.00 USD", "");
    let corrected = desk.ok(
        "ann",
        &[
            "replace",
            &first,
            "--reason",
            "WrongAmount",
            "--intent",
            &intent,
            "--evidence",
            &desk.evidence,
        ],
    );
    let half = text(data_of(&corrected), "reversal").to_string();
    let live = text(data_of(&corrected), "replacement").to_string();
    let refusal = desk.refused("ben", &["reverse", &half, "--reason", "WrongAmount"], 6);
    assert_offers_only_to_show(&refusal, &live);
    assert_eq!(desk.net("1200"), "110.00 USD");
    Ok(())
}

/// The third reproduction of the bead: exit 0 named the reversed entry, and
/// the person had no reason to doubt it.
#[test]
fn a_retry_of_a_reversed_document_says_that_it_was_reversed() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-reversed-retry")?;
    let invoice = desk.invoice("C-17", "INV-7", HUNDRED, &[]);
    let first = vid_of(&desk.ok("ann", &invoice));
    let reversal = desk.reverse("ben", &first);
    let flag = format!("--after-reversal {reversal}");

    let retried = desk.ok("ann", &invoice);
    assert_eq!(event_of(&retried), "recorded");
    assert_eq!(vid_of(&retried), first);
    let said = warnings_of(&retried).join("\n");
    assert!(
        said.contains("nothing was posted") && said.contains(&reversal) && said.contains(&flag),
        "{said}"
    );
    // A hint at exit 0 is text; nothing offers it as the next command.
    let offered: Vec<&str> = arr(&retried, "next_actions")
        .iter()
        .map(|action| text(action, "command"))
        .collect();
    assert!(
        offered
            .iter()
            .all(|command| !command.contains("--after-reversal")),
        "{offered:?}"
    );

    // Another amount is not told to choose another key.
    let refusal = desk.refused("ann", &desk.invoice("C-17", "INV-7", SIXTY, &[]), 6);
    assert_eq!(
        rerun_with(&refusal),
        ["--after-reversal", &reversal],
        "{}",
        refusal.render()
    );
    let place = ["--after-reversal", reversal.as_str()];
    let second = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", SIXTY, &place)));

    // Now the place is filled: name its entry, and no flag.
    let late = desk.ok("ann", &invoice);
    assert_eq!(vid_of(&late), first);
    let said = warnings_of(&late).join("\n");
    assert!(
        said.contains(&second) && !said.contains("--after-reversal"),
        "{said}"
    );
    assert_eq!(desk.net("1200"), "60.00 USD");
    Ok(())
}

/// An invoice number belongs to whoever issues the invoice, a bill number to
/// the vendor.
#[test]
fn one_invoice_number_for_two_customers_is_refused() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-two-customers")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let refusal = desk.refused("ben", &desk.invoice("C-18", "INV-7", HUNDRED, &[]), 6);
    assert_offers_only_to_show(&refusal, &first);

    let number = ["--number", "B-77"];
    let one = vid_of(&desk.ok("ann", &desk.bill("V-17", &number, HUNDRED, &[])));
    let two = vid_of(&desk.ok("ben", &desk.bill("V-18", &number, HUNDRED, &[])));
    assert_ne!(one, two);
    // The customer is no part of the number, so a replacement may correct it.
    let intent = desk.replace_invoice("customer.json", "C-18", "100.00 USD", "");
    let replaced = desk.ok(
        "ann",
        &[
            "replace",
            &first,
            "--reason",
            "WrongAccount",
            "--intent",
            &intent,
            "--evidence",
            &desk.evidence,
        ],
    );
    let live = text(data_of(&replaced), "replacement").to_string();
    let refusal = desk.refused("ben", &desk.invoice("C-18", "INV-7", HUNDRED, &[]), 6);
    assert_offers_only_to_show(&refusal, &live);
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

#[test]
fn a_second_shipment_retries_safely_even_after_the_first_entry_was_replaced() -> std::io::Result<()>
{
    let desk = DocumentDesk::new("document-second-shipment")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let beside = ["--in-addition-to", first.as_str()];
    let shipment = desk.invoice("C-17", "INV-7", SIXTY, &beside);
    let second = vid_of(&desk.ok("ben", &shipment));
    let shown = desk.shown_document(&second);
    assert_eq!(text(&shown, "place"), "in_addition_to");
    assert_eq!(text(&shown, "place_entry"), first);

    let intent = desk.replace_invoice("first.json", "C-17", "110.00 USD", "");
    let corrected = desk.ok(
        "ann",
        &[
            "replace",
            &first,
            "--reason",
            "WrongAmount",
            "--intent",
            &intent,
            "--evidence",
            &desk.evidence,
        ],
    );
    // Naming the entry that corrected the first one asks for the same place.
    let correction = text(data_of(&corrected), "replacement").to_string();
    let beside_correction = ["--in-addition-to", correction.as_str()];
    for repeated in [
        shipment.clone(),
        desk.invoice("C-17", "INV-7", SIXTY, &beside_correction),
    ] {
        let late = desk.ok("ben", &repeated);
        assert_eq!(event_of(&late), "recorded");
        assert_eq!(vid_of(&late), second);
        assert!(warnings_of(&late).is_empty(), "{}", late.render());
    }
    assert_offers_only_to_show(&desk.refused("cat", &shipment, 6), &second);
    assert_eq!(desk.net("1200"), "170.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

#[test]
fn a_place_can_be_followed_once_and_the_refusal_names_only_readable_entries() -> std::io::Result<()>
{
    let desk = DocumentDesk::new("document-followed-once")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let beside = ["--in-addition-to", first.as_str()];
    let second = vid_of(&desk.ok("ben", &desk.invoice("C-17", "INV-7", SIXTY, &beside)));

    let forty = r#"amount="40.00 USD""#;
    let refusal = desk.refused("cat", &desk.invoice("C-17", "INV-7", forty, &beside), 6);
    assert_offers_only_to_show(&refusal, &second);
    assert!(
        text(&refusal, "what_failed").contains("is already there"),
        "{}",
        refusal.render()
    );

    // Someone who may post but not read learns that the place is taken, not
    // by what, by whom or for how much.
    let token = desk.dir.join("dora.token").display().to_string();
    desk.ok(
        "ann",
        &[
            "capability",
            "issue",
            "--holder",
            "dora",
            "--profile",
            "human",
            "--op",
            "post",
            "--out",
            &token,
            "--grant",
            "issue_capability",
            "--grant",
            "post",
        ],
    );
    for (place, live) in [(&[][..], &first), (&beside[..], &second)] {
        let mut args = vec!["--token", token.as_str()];
        args.extend(desk.invoice("C-17", "INV-7", forty, place));
        args.push("--json");
        let (code, out, err) = fa(Some(&desk.book), &args);
        assert_eq!(code, 6, "{out}\n{err}");
        assert_eq!(field(&out, "refusal_id"), Some("FA-REF-032"), "{out}");
        // The entry the command itself named may be repeated to it.
        if place.is_empty() {
            assert!(!out.contains(live.as_str()), "{out}");
        }
        assert!(!out.contains(&second), "{out}");
        for hidden in ["100.00 USD", "60.00 USD", "at sequence"] {
            assert!(!out.contains(hidden), "{hidden}: {out}");
        }
        let line = robot_line(&out);
        let refusal = data_of(&line).get("refusal").unwrap();
        assert_eq!(fix_of(refusal).get("command"), Some(&Json::Null), "{out}");
        assert!(rerun_with(refusal).is_empty(), "{out}");
    }

    // The next one names the entry it was shown.
    let after_second = ["--in-addition-to", second.as_str()];
    desk.ok("cat", &desk.invoice("C-17", "INV-7", forty, &after_second));
    assert_eq!(desk.net("1200"), "200.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

#[test]
fn two_people_who_answer_the_general_warning_for_one_bill_post_it_once() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-both-answer")?;
    // Last month's equal bill is what the warning is about.
    desk.ok(
        "ann",
        &desk.bill("V-17", &["--number", "B-76"], HUNDRED, &[]),
    );
    let allowed = ["--allow-duplicate", "The March fee equals the February fee"];
    let bill = desk.bill("V-17", &["--number", "B-77"], HUNDRED, &allowed);
    let entry = vid_of(&desk.ok("ann", &bill));
    assert_offers_only_to_show(&desk.refused("ben", &bill, 6), &entry);
    assert_eq!(desk.net("6000"), "200.00 USD");
    Ok(())
}

#[test]
fn a_repeated_replacement_that_was_reversed_says_so() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-replacement-retry")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let intent = desk.replace_invoice("corrected.json", "C-17", "110.00 USD", "");
    let replace = [
        "replace",
        &first,
        "--reason",
        "WrongAmount",
        "--intent",
        &intent,
        "--evidence",
        &desk.evidence,
    ];
    let corrected = desk.ok("ann", &replace);
    let replacement = text(data_of(&corrected), "replacement").to_string();
    let again = desk.ok("ann", &replace);
    assert_eq!(text(data_of(&again), "replacement"), replacement);
    assert!(warnings_of(&again).is_empty(), "{}", again.render());

    let reversal = desk.reverse("ben", &replacement);
    let late = desk.ok("ann", &replace);
    assert_eq!(text(data_of(&late), "replacement"), replacement);
    let said = warnings_of(&late).join("\n");
    assert!(
        said.contains("nothing was posted")
            && said.contains(&format!("--after-reversal {reversal}")),
        "{said}"
    );
    assert_eq!(desk.net("1200"), "0.00 USD");
    Ok(())
}

#[test]
fn a_replacement_cannot_become_another_document() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-replacement")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", HUNDRED, &[])));
    let replace = |name: &str, document: &str| {
        let intent = desk.replace_invoice(name, "C-17", "110.00 USD", document);
        [
            "replace",
            &first,
            "--reason",
            "WrongAmount",
            "--intent",
            &intent,
            "--evidence",
            &desk.evidence,
        ]
        .map(str::to_string)
    };
    let named = |number: &str| {
        format!(r#","document":{{"kind":"invoice","number":"{number}","party":"C-17"}}"#)
    };
    let other = replace("other.json", &named("INV-8"));
    let refusal = desk.refused("ann", &other.each_ref().map(String::as_str), 6);
    assert!(
        text(&refusal, "what_failed").contains("cannot become another document"),
        "{}",
        refusal.render()
    );

    // Named or not, the replacement is the same invoice in the same place.
    let same = replace("same.json", &named("inv-7"));
    let replaced = desk.ok("ann", &same.each_ref().map(String::as_str));
    let live = text(data_of(&replaced), "replacement").to_string();
    let shown = desk.shown_document(&live);
    assert_eq!(text(&shown, "place"), "replaces");
    assert_eq!(text(&shown, "place_entry"), first);
    let refusal = desk.refused("ben", &desk.invoice("C-17", "INV-7", HUNDRED, &[]), 6);
    assert_offers_only_to_show(&refusal, &live);
    // The number it could not become is still free.
    desk.ok("ben", &desk.invoice("C-17", "INV-8", SIXTY, &[]));

    // A replacement that names nothing says itself what it enters.
    let third = vid_of(&desk.ok("ann", &desk.invoice("C-18", "INV-9", SIXTY, &[])));
    let intent = desk.replace_invoice("silent.json", "C-18", "61.00 USD", "");
    let replaced = desk.ok(
        "ann",
        &[
            "replace",
            &third,
            "--reason",
            "WrongAmount",
            "--intent",
            &intent,
            "--evidence",
            &desk.evidence,
        ],
    );
    let shown = desk.shown_document(text(data_of(&replaced), "replacement"));
    assert_eq!(typed_text(&shown, "number"), "INV-9");
    assert_eq!(text(&shown, "place_entry"), third);
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

/// One bill was entered four times without a warning.
#[test]
fn one_bill_number_typed_four_ways_is_one_document_and_a_missing_number_needs_a_reason()
-> std::io::Result<()> {
    let desk = DocumentDesk::new("document-four-ways")?;
    let first = vid_of(&desk.ok(
        "ann",
        &desk.bill("V-17", &["--number", "B-77"], HUNDRED, &[]),
    ));
    let allowed = "It is another bill";
    for (number, more) in [
        ("b-77", &[][..]),
        ("B-77 ", &[]),
        // The space that word processors and web pages put in.
        ("\u{a0}B-77\u{a0}", &[]),
        (" b-77", &["--key", "bills-march-1"]),
        ("B-77", &["--key", "bills-march-1"]),
        ("b-77", &["--allow-duplicate", allowed]),
    ] {
        for who in ["ann", "ben"] {
            let bill = desk.bill("V-17", &["--number", number], HUNDRED, more);
            assert_offers_only_to_show(&desk.refused(who, &bill, 6), &first);
        }
    }
    // As typed is as stored.
    assert_eq!(typed_text(&desk.shown_document(&first), "number"), "B-77");
    // `B77` is another number; the general warning speaks of it.
    let close = desk.ok(
        "ben",
        &desk.bill("V-17", &["--number", "B77"], HUNDRED, &[]),
    );
    assert!(!warnings_of(&close).is_empty(), "{}", close.render());
    // A character nobody sees would make it yet another one.
    let pasted = desk.bill("V-17", &["--number", "B-77\u{200b}"], HUNDRED, &[]);
    let head = desk.head();
    let (exit, line) = desk.run("ben", &pasted);
    assert_eq!((exit, desk.head()), (2, head), "{}", line.render());
    assert!(
        text(data_of(&line), "message").contains("U+200B"),
        "{}",
        line.render()
    );

    // No number: a reason, and a key that finds the entry again.
    desk.refused("ann", &desk.bill("V-17", &[], SIXTY, &["--key", "k"]), 2);
    let reason = ["--no-number", "Handwritten note from the caretaker"];
    desk.refused("ann", &desk.bill("V-17", &reason, SIXTY, &[]), 2);
    let both = ["--number", "B-78", "--no-number", "None"];
    desk.refused("ann", &desk.bill("V-17", &both, SIXTY, &["--key", "k"]), 2);
    let blank = ["--no-number", "  "];
    desk.refused("ann", &desk.bill("V-17", &blank, SIXTY, &["--key", "k"]), 2);
    let entry = vid_of(&desk.ok("ann", &desk.bill("V-17", &reason, SIXTY, &["--key", "k"])));
    // The reason is sealed afresh each time. The same words are the same
    // command, and other words are another one.
    let head = desk.head();
    let again = desk.ok("ann", &desk.bill("V-17", &reason, SIXTY, &["--key", "k"]));
    assert_eq!(vid_of(&again), entry);
    let other = ["--no-number", "Lost"];
    desk.refused("ann", &desk.bill("V-17", &other, SIXTY, &["--key", "k"]), 6);
    assert_eq!(desk.head(), head);
    let shown = desk.shown_document(&entry);
    assert_eq!(text(&shown, "kind"), "bill");
    assert_eq!(shown.get("number"), Some(&Json::Null));
    assert_eq!(typed_text(&shown, "no_number"), reason[1]);
    Ok(())
}

/// Agents run what a refusal offers, and so do two of this repository's own
/// checks. While an entry is live, nothing offered may post.
#[test]
fn following_the_fix_of_a_duplicate_refusal_while_an_entry_is_live_never_posts()
-> std::io::Result<()> {
    let desk = DocumentDesk::new("document-fix-never-posts")?;
    let invoice = desk.invoice("C-17", "INV-7", HUNDRED, &[]);
    let first = vid_of(&desk.ok("ann", &invoice));
    let beside = ["--in-addition-to", first.as_str()];
    let second = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-7", SIXTY, &beside)));
    let reversal = desk.reverse("ann", &second);
    let refilled = ["--after-reversal", reversal.as_str()];
    desk.ok("ann", &desk.invoice("C-17", "INV-7", SIXTY, &refilled));

    let forty = r#"amount="40.00 USD""#;
    let stranger = vid_of(&desk.ok("ann", &desk.invoice("C-18", "INV-8", forty, &[])));
    for (what, place) in [
        ("the number is taken", &[][..]),
        ("the place is followed", &beside[..]),
        ("the reversal is used", &refilled[..]),
        ("another document's entry", &["--in-addition-to", &stranger]),
        ("not a reversal", &["--after-reversal", &first]),
    ] {
        let refusal = desk.refused("ben", &desk.invoice("C-17", "INV-7", HUNDRED, place), 6);
        let before = desk.head();
        assert!(
            rerun_with(&refusal).is_empty(),
            "{what}: {}",
            refusal.render()
        );
        let mut offered = vec![text(fix_of(&refusal), "command")];
        offered.extend(
            arr(&refusal, "alternatives")
                .iter()
                .map(|other| other.as_str().unwrap_or_else(|| text(other, "command"))),
        );
        for command in offered.into_iter().filter(|command| !command.is_empty()) {
            let words: Vec<&str> = command.split_whitespace().skip(1).collect();
            desk.ok("ben", &words);
        }
        assert_eq!(desk.head(), before, "{what}: {}", refusal.render());
    }
    assert_eq!(desk.net("1200"), "200.00 USD");
    Ok(())
}

/// Otherwise one person enters a bill without its number, a colleague enters
/// it with the number, and nobody is told.
#[test]
fn a_bill_without_a_number_and_the_same_bill_with_one_need_a_reason() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-one-has-no-number")?;
    let without = ["--no-number", "The scan cuts it off"];
    let allowed = ["--allow-duplicate", "Two deliveries on one day"];
    for (line, numbered_first) in [(HUNDRED, false), (SIXTY, true)] {
        let number = if numbered_first { "B-78" } else { "B-77" };
        let key = format!("scan-{number}");
        let numbered = desk.bill("V-17", &["--number", number], line, &[]);
        let unnumbered = desk.bill("V-17", &without, line, &["--key", &key]);
        let (one, other) = if numbered_first {
            (&numbered, &unnumbered)
        } else {
            (&unnumbered, &numbered)
        };
        let first = vid_of(&desk.ok("ann", one));
        let refusal = desk.refused("ben", other, 3);
        assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
        assert_eq!(
            text(fix_of(&refusal), "command"),
            format!("fa entry show {first}"),
            "{}",
            refusal.render()
        );
        assert!(
            text(&refusal, "what_failed").contains("has no document number"),
            "{}",
            refusal.render()
        );
        // Another vendor's equal bill is no such case.
        let elsewhere = format!("{number}-elsewhere");
        desk.ok(
            "ben",
            &desk.bill("V-18", &["--number", &elsewhere], line, &[]),
        );
        // A retry of the first is not asked for a reason.
        assert_eq!(event_of(&desk.ok("ann", one)), "recorded");
        let mut answered = other.clone();
        answered.extend(allowed);
        let entry = vid_of(&desk.ok("ben", &answered));
        assert_eq!(
            typed_text(&desk.shown_document(&entry), "duplicate_reason"),
            allowed[1]
        );
    }
    Ok(())
}

/// An assertion is journaled, and `fa commit --plan` then posts the entry it
/// supports with a warning at most. So the question that `fa post` asks about
/// an entry like another one comes before the assertion (fa-r8zg.38,
/// fa-ri7a): for an Agent always, for a person where only one of the two has
/// a document number.
#[test]
fn a_manual_assertion_for_an_entry_like_another_one_needs_the_reason_first() -> std::io::Result<()>
{
    let desk = DocumentDesk::new("document-asserted-copy")?;
    let path = |name: &str| desk.dir.join(name).display().to_string();
    // An intent without a document; `party` is a leg's further field, or
    // nothing.
    let bare = |key: &str, amount: &str, party: &str| {
        write(
            &desk.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"effective_date":"2026-03-14","idempotency_key":"{key}","legs":[{{"side":"debit","account":"1200","amount":"{amount}"{party}}},{{"side":"credit","account":"4000","amount":"{amount}"}}]}}"#
            ),
        )
    };
    // A sale of 100.00 USD to `party`, with an invoice that has a number.
    let invoiced = |key: &str, party: &str, number: &str| {
        let document =
            format!(r#","document":{{"kind":"invoice","number":"{number}","party":"{party}"}}"#);
        let sale = desk.sale(key, party, "100.00 USD", &document);
        write(&desk.dir, &format!("{key}.json"), &sale)
    };
    let attest = [
        "document",
        "attest",
        "manual",
        "--reason",
        "NoDocumentIssued",
        "--statement",
        "the customer was given no invoice",
    ];
    let why = "a second delivery, seen on the driver's list";

    // A person: the recorded sale has a number, and its like has none.
    let sold = invoiced("sold", "C-17", "INV-1");
    let first = vid_of(&desk.ok("ann", &["post", "--intent", &sold]));
    let copy = bare("copy", "100.00 USD", r#","party":"C-17""#);
    let plan = path("copy.plan");
    let mut over_copy = attest.to_vec();
    over_copy.extend(["--intent", &copy, "--plan-out", &plan]);
    let refusal = desk.refused("ben", &over_copy, 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
    assert_eq!(
        text(fix_of(&refusal), "command"),
        format!("fa entry show {first}"),
        "{}",
        refusal.render()
    );
    assert!(!desk.dir.join("copy.plan").exists());
    over_copy.extend(["--allow-duplicate", why]);
    desk.ok("ben", &over_copy);
    let entry = vid_of(&desk.ok("ben", &["commit", "--plan", &plan]));
    assert_eq!(
        typed_text(&desk.shown_document(&entry), "duplicate_reason"),
        why
    );

    // An Agent that may commit its own plans, also where no party is named.
    let token = path("bot.token");
    let mut issue = vec!["capability", "issue", "--holder", "bot", "--out", &token];
    issue.extend(["--profile", "preparer", "--operator-kind", "agent"]);
    issue.extend(["--op", "read", "--op", "post"]);
    issue.extend(["--grant", "read", "--grant", "post"]);
    issue.extend(["--grant", "issue_capability"]);
    desk.ok("ann", &issue);
    let bot = |args: &[&str]| -> std::io::Result<(i32, Json)> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&desk.dir)
            .arg("--book")
            .arg(&desk.book)
            .args(["--token", &token])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()?;
        let line = robot_line(&String::from_utf8_lossy(&output.stdout));
        Ok((output.status.code().unwrap_or(-1), line))
    };
    let fee = bare("fee", "40.00 USD", "");
    let with_paper = ["post", "--intent", &fee, "--evidence", &desk.evidence];
    let fee = vid_of(&desk.ok("ann", &with_paper));
    let fee_again = bare("fee-again", "40.00 USD", "");
    let before = desk.head();
    let mut over_fee = attest.to_vec();
    over_fee.extend(["--intent", "fee-again.json", "--plan-out", "fee.plan"]);
    let (code, line) = bot(&over_fee)?;
    assert_eq!(code, 3, "{}", line.render());
    let refusal = data_of(&line).get("refusal").expect("a refusal");
    assert_eq!(text(refusal, "code"), "FA-REF-213", "{}", line.render());
    assert!(
        text(refusal, "what_failed").contains(&fee),
        "{}",
        line.render()
    );
    assert!(!desk.dir.join("fee.plan").exists());
    assert_eq!(desk.head(), before, "a refused assertion was recorded");
    // A person is only told of the same entry.
    let told_plan = path("told.plan");
    let mut told = attest.to_vec();
    told.extend(["--intent", &fee_again, "--plan-out", &told_plan]);
    let told = desk.ok("ben", &told);
    assert!(
        warnings_of(&told).iter().any(|said| said.contains(&fee)),
        "{}",
        told.render()
    );
    over_fee.extend(["--allow-duplicate", why]);
    let (code, line) = bot(&over_fee)?;
    assert_eq!(code, 0, "{}", line.render());
    let (code, line) = bot(&["commit", "--plan", "fee.plan"])?;
    assert_eq!(code, 0, "{}", line.render());

    // A review sealed before its like was entered: `fa post --review` would
    // refuse it now, so it gets no assertion, and a reason comes too late.
    let late = bare("late", "100.00 USD", r#","party":"C-18""#);
    let review = path("late.review");
    let sealed = desk.ok("ben", &["post", "--intent", &late, "--review-out", &review]);
    let digest = text(data_of(&sealed), "review_digest");
    let meanwhile = invoiced("meanwhile", "C-18", "INV-2");
    desk.ok("ann", &["post", "--intent", &meanwhile]);
    let mut over_review = attest.to_vec();
    over_review.extend(["--review", &review, "--digest", digest]);
    let refusal = desk.refused("ben", &over_review, 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
    assert!(
        text(fix_of(&refusal), "text").contains("seal a new review"),
        "{}",
        refusal.render()
    );
    over_review.extend(["--allow-duplicate", why]);
    desk.refused("ben", &over_review, 2);
    Ok(())
}

#[test]
fn a_repeated_reversal_that_was_undone_says_that_the_document_is_live() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-undone-reversal")?;
    let invoice = desk.invoice("C-17", "INV-7", HUNDRED, &[]);
    let first = vid_of(&desk.ok("ann", &invoice));
    let reversal = desk.reverse("ben", &first);
    let undoing = desk.reverse("ann", &reversal);
    assert_eq!(desk.net("1200"), "100.00 USD");
    // The entry that puts the document back says which one it is.
    let shown = desk.shown_document(&undoing);
    assert_eq!(typed_text(&shown, "number"), "INV-7");
    assert_eq!(text(&shown, "place"), "undoes_reversal");
    assert_eq!(text(&shown, "place_entry"), reversal);
    assert_eq!(desk.shown_document(&reversal), Json::Null);

    let repeated = desk.ok("ben", &["reverse", &first, "--reason", "WrongAmount"]);
    assert_eq!(event_of(&repeated), "recorded");
    assert_eq!(vid_of(&repeated), reversal);
    let said = warnings_of(&repeated).join("\n");
    assert!(
        said.contains("nothing was posted") && said.contains(&undoing),
        "{said}"
    );
    assert_offers_only_to_show(&desk.refused("cat", &invoice, 6), &undoing);

    // What it names takes the document out of the books again.
    let last = desk.reverse("ben", &undoing);
    let refusal = desk.refused("cat", &invoice, 6);
    assert_eq!(rerun_with(&refusal), ["--after-reversal", &last]);
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

/// The goods of one invoice leave the stock once. Its revenue entry holds the
/// number; each cost entry stays until someone reverses it.
#[test]
fn an_inventory_invoice_is_entered_again_only_after_its_cost_entries_are_reversed_even_after_a_replacement()
-> std::io::Result<()> {
    for replaced in [false, true] {
        let desk = DocumentDesk::new("document-inventory")?;
        let accounts = write(
            &desk.dir,
            "stock.json",
            r#"{"accounts":[{"code":"1400","name":"Inventory","type":"Asset","unit":"any"},{"code":"1499","name":"Quantity offset","type":"Equity","unit":"SHARE"},{"code":"5100","name":"Cost of goods sold","type":"Expense","unit":"USD"}]}"#,
        );
        desk.ok("ann", &["chart", "import", &accounts, "--key", "stock"]);
        desk.ok(
            "ann",
            &[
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
                "stock-policy",
            ],
        );
        let lot = write(
            &desk.dir,
            "lot.json",
            r#"{"effective_date":"2026-03-05","idempotency_key":"lot-1","legs":[{"side":"debit","account":"1400","amount":"10.000000 SHARE"},{"side":"credit","account":"1499","amount":"10.000000 SHARE"},{"side":"debit","account":"1400","amount":"100.00 USD"},{"side":"credit","account":"1000","amount":"100.00 USD"}]}"#,
        );
        desk.ok(
            "ann",
            &["post", "--intent", &lot, "--evidence", &desk.evidence],
        );

        let three = r#"qty=3 unit_price="25.00 USD" inventory=1400 quantity_unit=SHARE quantity_offset=1499 cost_offset=5100 lot_law=FIFO"#;
        let invoice = desk.invoice("C-17", "INV-7", three, &[]);
        let posted = desk.ok("ann", &invoice);
        let members: Vec<String> = arr(data_of(&posted), "members")
            .iter()
            .map(|member| text(member, "vid").to_string())
            .collect();
        assert_eq!(members.len(), 2, "{}", posted.render());
        // Only the revenue entry is the document.
        let (revenue, cost): (Vec<String>, Vec<String>) = members
            .into_iter()
            .partition(|vid| desk.shown_document(vid) != Json::Null);
        assert_eq!((revenue.len(), cost.len()), (1, 1), "{}", posted.render());
        assert_eq!(desk.net("5100"), "30.00 USD");
        assert_offers_only_to_show(&desk.refused("ben", &invoice, 6), &revenue[0]);

        let live = if replaced {
            let intent = desk.replace_invoice("price.json", "C-17", "72.00 USD", "");
            let corrected = desk.ok(
                "ann",
                &[
                    "replace",
                    &revenue[0],
                    "--reason",
                    "WrongAmount",
                    "--intent",
                    &intent,
                    "--evidence",
                    &desk.evidence,
                ],
            );
            text(data_of(&corrected), "replacement").to_string()
        } else {
            revenue[0].clone()
        };
        let reversal = desk.reverse("ann", &live);
        let mut again = invoice.clone();
        again.extend(["--after-reversal", &reversal]);

        let refusal = desk.refused("ben", &again, 6);
        assert_eq!(text(&refusal, "code"), "FA-REF-032", "{}", refusal.render());
        let command = text(fix_of(&refusal), "command");
        assert_eq!(
            command,
            format!("fa reverse {} --reason WrongAmount", cost[0]),
            "{}",
            refusal.render()
        );
        assert_eq!(desk.net("5100"), "30.00 USD");

        // What it names is what was missing.
        let words: Vec<&str> = command.split_whitespace().skip(1).collect();
        desk.ok("ben", &words);
        assert_eq!(desk.net("5100"), "0.00 USD");
        let entered = desk.ok("ben", &again);
        assert_eq!(arr(data_of(&entered), "members").len(), 2);
        assert_eq!(desk.net("5100"), "30.00 USD");
        assert_eq!(desk.net("1200"), "75.00 USD");
        desk.ok("ann", &["verify", "documents"]);
    }
    Ok(())
}

/// The other asset tests buy with a raw intent. An ordinary purchase is a
/// bill with a number and a due date. Both describe the entry and change
/// nothing it posts, so its asset is depreciated like any other.
#[test]
fn an_asset_bought_with_a_numbered_bill_and_a_due_date_is_depreciated() -> std::io::Result<()> {
    let dir = tmp("document-asset")?;
    let book = dir.join("book");
    let ok = |args: &[&str]| {
        let mut full = args.to_vec();
        full.push("--json");
        let (code, out, err) = fa(Some(&book), &full);
        assert_eq!(code, 0, "args={args:?}\n{out}\n{err}");
        robot_line(&out)
    };
    ok(&["book", "create", "--name", "Asset Co"]);
    ok(&["chart", "import", "--template", "us-gaap-smb"]);
    ok(&["period", "create", "--fiscal-year", "2026"]);
    ok(&["period", "open", "FY2026-P01"]);
    let vendor = write(
        &dir,
        "vendor.json",
        r#"{"code":"LAPTOPS","kind":"Vendor","name":"Laptops Ltd"}"#,
    );
    ok(&["party", "add", &vendor]);
    let evidence = source_doc(&dir, &book);
    let line = r#"amount="3600.00 USD" account=1510 item=laptop"#;
    for (number, due) in [("OM-4410", None), ("OM-4411", Some("2026-02-04"))] {
        let mut bill = vec![
            "bill",
            "--party",
            "LAPTOPS",
            "--number",
            number,
            "--date",
            "2026-01-05",
            "--payable",
            "2000",
            "--line",
            line,
            "--evidence",
            &evidence,
        ];
        if let Some(day) = due {
            bill.extend(["--due-date", day]);
        }
        let bought = vid_of(&ok(&bill));
        // Leg 0 is the payable, leg 1 the laptop.
        ok(&[
            "schedule",
            "asset",
            "create",
            number,
            "--kind",
            "depreciation",
            "--acquisition",
            &bought,
            "--leg",
            "1",
            "--first-period",
            "FY2026-P01",
            "--periods",
            "36",
            "--salvage",
            "0.00 USD",
            "--expense",
            "6700",
            "--accumulated",
            "1590",
            "--rounding-law",
            "HalfEven",
            "--date",
            "2026-01-05",
            "--key",
            number,
        ]);
        ok(&[
            "depreciate",
            "--schedule",
            number,
            "--period",
            "FY2026-P01",
            "--key",
            &format!("{number}-P01"),
            "--evidence",
            &evidence,
        ]);
    }
    let books = report(&book, &["tb", "--period", "FY2026-P01", "--json"]);
    for (account, net) in [
        ("1510", "7200.00 USD"),
        ("1590", "-200.00 USD"),
        ("2000", "-7200.00 USD"),
        ("6700", "200.00 USD"),
    ] {
        let row = arr(&doc(&books), "rows")
            .iter()
            .find(|row| text(row, "code") == account)
            .map(|row| text(row, "net").to_string());
        assert_eq!(row.as_deref(), Some(net), "{account}: {books}");
    }
    ok(&["verify", "assets"]);
    ok(&["verify", "documents"]);
    Ok(())
}

impl DocumentDesk {
    /// A batch file under `key`, and its path.
    fn batch(&self, key: &str, members: &[String]) -> String {
        write(
            &self.dir,
            &format!("{key}.json"),
            &format!(
                r#"{{"idempotency_key":"{key}","intents":[{}]}}"#,
                members.join(",")
            ),
        )
    }

    /// An entry intent: a sale of `amount` to `party`, with `more` fields.
    fn sale(&self, key: &str, party: &str, amount: &str, more: &str) -> String {
        format!(
            r#"{{"effective_date":"2026-03-14","idempotency_key":"{key}","evidence":["{}"],"legs":[{{"side":"debit","account":"1200","amount":"{amount}","party":"{party}"}},{{"side":"credit","account":"4000","amount":"{amount}"}}]{more}}}"#,
            self.evidence
        )
    }
}

fn member_vids(line: &Json) -> Vec<String> {
    arr(data_of(line), "members")
        .iter()
        .map(|member| text(member, "vid").to_string())
        .collect()
}

/// `fa post` told of an entry entered before, and `fa batch` entered it again
/// without a word (fa-r8zg.38).
#[test]
fn a_batch_says_which_members_look_like_entries_that_are_there() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-batch-warns")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-1", HUNDRED, &[])));
    let numbered = |key: &str, party: &str, number: &str, amount: &str| {
        let document =
            format!(r#","document":{{"kind":"invoice","number":"{number}","party":"{party}"}}"#);
        desk.sale(key, party, amount, &document)
    };
    let batch = desk.batch(
        "march-sales",
        &[
            numbered("s-1", "C-17", "INV-2", "100.00 USD"),
            numbered("s-2", "C-18", "INV-3", "7.00 USD"),
            numbered("s-3", "C-18", "INV-4", "7.00 USD"),
            numbered("s-4", "C-18", "INV-5", "8.00 USD"),
        ],
    );
    let command = ["batch", "--intent", &batch];
    let expected = |line: &Json| {
        let said = warnings_of(line);
        assert_eq!(said.len(), 2, "{}", line.render());
        assert!(
            said[0].starts_with("member 0 ") && said[0].contains(&first),
            "{}",
            said[0]
        );
        assert!(
            said[1].starts_with("member 2 ") && said[1].contains("member 1 of this batch"),
            "{}",
            said[1]
        );
    };
    let rehearsal = desk.ok("ben", &["batch", "--intent", &batch, "--dry-run"]);
    assert_eq!(event_of(&rehearsal), "batch_plan");
    expected(&rehearsal);
    // Different numbers tell the documents apart, so a person goes on.
    let posted = desk.ok("ben", &command);
    expected(&posted);
    assert_eq!(member_vids(&posted).len(), 4);
    assert_eq!(desk.net("1200"), "222.00 USD");

    // The same command again finds its own entries, and warns of nothing.
    let again = desk.ok("ben", &command);
    assert_eq!(member_vids(&again), member_vids(&posted));
    assert!(warnings_of(&again).is_empty(), "{}", again.render());
    assert_eq!(desk.net("1200"), "222.00 USD");
    Ok(())
}

/// Where only one of two equal entries has a document number, a person needs a
/// reason as well. One refusal names every such member, and each member
/// records the reason it gives.
#[test]
fn a_batch_member_gives_its_own_reason_for_looking_like_another_entry() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-batch-reasons")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-1", HUNDRED, &[])));
    let reason = "A second delivery, seen on the driver's list";
    let stated = format!(r#","allow_duplicate":"{reason}""#);
    let members = |more: [&str; 4]| {
        [
            ("d-1", "C-17", "100.00 USD"),
            ("d-2", "C-18", "9.00 USD"),
            ("d-3", "C-17", "100.00 USD"),
            ("d-4", "C-17", "100.00 USD"),
        ]
        .iter()
        .zip(more)
        .map(|((key, party, amount), more)| desk.sale(key, party, amount, more))
        .collect::<Vec<_>>()
    };
    let refused = |name: &str, more: [&str; 4]| {
        let batch = desk.batch(name, &members(more));
        let refusal = desk.refused("ben", &["batch", "--intent", &batch], 3);
        assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
        assert_eq!(
            text(fix_of(&refusal), "command"),
            format!("fa entry show {first}"),
            "{}",
            refusal.render()
        );
        text(&refusal, "what_failed").to_string()
    };
    let said = refused("none", ["", "", "", ""]);
    assert!(said.contains("member 0, 2-3."), "{said}");
    let said = refused("one", [&stated, "", "", ""]);
    assert!(said.contains("member 2-3."), "{said}");
    assert_eq!(desk.net("1200"), "100.00 USD");

    // A reason speaks for one entry, not for the batch.
    let batch = desk.batch("whole", &members(["", "", "", ""]));
    let whole = ["post", "--intent", &batch, "--allow-duplicate", reason];
    assert_eq!(desk.run("ben", &whole).0, 2);
    let blank = desk.batch("blank", &members([r#","allow_duplicate":" ""#, "", "", ""]));
    assert_eq!(desk.run("ben", &["batch", "--intent", &blank]).0, 2);

    let batch = desk.batch("all", &members([&stated, "", &stated, &stated]));
    let posted = desk.ok("ben", &["batch", "--intent", &batch]);
    assert!(
        warnings_of(&posted)
            .iter()
            .any(|warning| warning.ends_with("(allow_duplicate) for member 0, 2-3")),
        "{}",
        posted.render()
    );
    for (index, vid) in member_vids(&posted).iter().enumerate() {
        let shown = desk.shown_document(vid);
        if index == 1 {
            assert_eq!(shown, Json::Null);
        } else {
            assert_eq!(typed_text(&shown, "duplicate_reason"), reason);
        }
    }
    assert_eq!(desk.net("1200"), "409.00 USD");
    desk.ok("ann", &["verify", "documents"]);
    Ok(())
}

/// A sale that one batch reverses and enters again is no duplicate of the
/// entry it undoes.
#[test]
fn a_batch_that_reverses_an_entry_may_enter_it_again() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-batch-reenters")?;
    let batch = desk.batch("first", &[desk.sale("r-1", "C-17", "100.00 USD", "")]);
    let first = member_vids(&desk.ok("ann", &["batch", "--intent", &batch])).remove(0);
    let undo = format!(
        r#"{{"class":"Reversal","reverses":"{first}","reason":"WrongAmount","effective_date":"2026-03-14","idempotency_key":"undo-1"}}"#
    );
    let again = desk.sale("r-2", "C-17", "100.00 USD", "");
    let batch = desk.batch("again", &[undo, again]);
    let posted = desk.ok("ann", &["batch", "--intent", &batch]);
    assert!(warnings_of(&posted).is_empty(), "{}", posted.render());
    assert_eq!(desk.net("1200"), "100.00 USD");

    // The same where the reversal waits in a draft and the entry follows it
    // there. Beside the draft, on trunk, the entry still stands.
    let second = member_vids(&posted).remove(1);
    desk.ok("ann", &["draft", "new", "corrections"]);
    desk.ok(
        "ann",
        &[
            "reverse",
            &second,
            "--reason",
            "WrongAmount",
            "--draft",
            "corrections",
        ],
    );
    let intent = write(
        &desk.dir,
        "r-3.json",
        &desk.sale("r-3", "C-17", "100.00 USD", ""),
    );
    let staged = desk.ok(
        "ann",
        &["post", "--intent", &intent, "--draft", "corrections"],
    );
    assert!(warnings_of(&staged).is_empty(), "{}", staged.render());
    let on_trunk = desk.ok("ann", &["post", "--intent", &intent, "--dry-run"]);
    assert!(
        warnings_of(&on_trunk)
            .iter()
            .any(|warning| warning.contains(&second)),
        "{}",
        on_trunk.render()
    );
    Ok(())
}

/// Whoever commits a saved plan is told what it looks like, and may be
/// someone else than whoever made it. The plan is fixed, so it is not refused.
#[test]
fn committing_a_saved_plan_names_the_similar_entry() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-plan-warns")?;
    let first = desk.batch("first", &[desk.sale("p-1", "C-17", "100.00 USD", "")]);
    let first = member_vids(&desk.ok("ann", &["batch", "--intent", &first])).remove(0);
    let single = write(
        &desk.dir,
        "p-2.json",
        &desk.sale("p-2", "C-17", "100.00 USD", ""),
    );
    let batch = desk.batch(
        "pair",
        &[
            desk.sale("p-3", "C-17", "100.00 USD", ""),
            desk.sale("p-4", "C-18", "5.00 USD", ""),
        ],
    );
    for (verb, intent, name) in [("post", &single, "single"), ("batch", &batch, "pair")] {
        let plan = desk.dir.join(format!("{name}.plan"));
        let plan = plan.to_string_lossy().into_owned();
        desk.ok(
            "ben",
            &[verb, "--intent", intent, "--dry-run", "--plan-out", &plan],
        );
        let commit = ["commit", "--plan", &plan];
        let committed = desk.ok("ben", &commit);
        assert!(
            warnings_of(&committed)
                .iter()
                .any(|warning| warning.contains(&first)),
            "{}",
            committed.render()
        );
        let again = desk.ok("ben", &commit);
        assert!(warnings_of(&again).is_empty(), "{}", again.render());
    }
    assert_eq!(desk.net("1200"), "305.00 USD");
    Ok(())
}

/// A saved plan that is committed again posts nothing. When the entry it
/// posted was reversed since, the answer says so and names the reversal.
#[test]
fn a_repeated_plan_says_that_its_entry_was_reversed() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-plan-retry")?;
    let save = |name: &str, command: &[&str]| {
        let plan = desk.dir.join(name).display().to_string();
        let mut planned = command.to_vec();
        planned.extend(["--dry-run", "--plan-out", plan.as_str()]);
        desk.ok("ann", &planned);
        plan
    };
    let commit = |plan: &str| desk.ok("ann", &["commit", "--plan", plan]);
    let told = |plan: &str, reversal: &str| {
        let again = commit(plan);
        let said = warnings_of(&again).join("\n");
        assert!(
            said.contains("nothing was posted")
                && said.contains(&format!("--after-reversal {reversal}")),
            "{}",
            again.render()
        );
    };

    let invoice = save("invoice.plan", &desk.invoice("C-17", "INV-7", HUNDRED, &[]));
    let posted = vid_of(&commit(&invoice));
    let again = commit(&invoice);
    assert_eq!(vid_of(&again), posted);
    assert!(warnings_of(&again).is_empty(), "{}", again.render());
    let reversal = desk.reverse("ben", &posted);
    told(&invoice, &reversal);

    let first = vid_of(&desk.ok("ann", &desk.invoice("C-18", "INV-8", HUNDRED, &[])));
    let intent = desk.replace_invoice("corrected.json", "C-18", "110.00 USD", "");
    let mut replace = vec!["replace", &first, "--reason", "WrongAmount"];
    replace.extend(["--intent", &intent, "--evidence", &desk.evidence]);
    let correction = save("correction.plan", &replace);
    let corrected = commit(&correction);
    let replacement = text(data_of(&corrected), "replacement").to_string();
    let again = commit(&correction);
    assert!(warnings_of(&again).is_empty(), "{}", again.render());
    let reversal = desk.reverse("ben", &replacement);
    told(&correction, &reversal);
    assert_eq!(desk.net("1200"), "0.00 USD");
    Ok(())
}

/// A review is approved for one entry. It is checked when it is sealed, and
/// again when it is posted, because a similar entry may have come between.
#[test]
fn a_review_that_looks_like_an_entry_needs_its_reason_sealed_in_it() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-review-reason")?;
    let intent = write(
        &desk.dir,
        "scan.json",
        &desk.sale("scan-1", "C-17", "100.00 USD", ""),
    );
    let seal = ["post", "--intent", &intent, "--review-only"];
    let sealed = desk.ok("ben", &seal);
    let bytes = text(data_of(&sealed), "bytes").to_string();
    let digest = text(data_of(&sealed), "review_digest").to_string();
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-1", HUNDRED, &[])));

    let restore = ["post", "--review", &bytes, "--digest", &digest];
    let refusal = desk.refused("ben", &restore, 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
    let fix = text(fix_of(&refusal), "text");
    assert!(
        fix.contains(&first) && fix.contains("seal a new review"),
        "{fix}"
    );
    let mut answered = restore.to_vec();
    answered.extend(["--allow-duplicate", "Another delivery"]);
    assert_eq!(desk.run("ben", &answered).0, 2);

    // Sealing it now asks for the reason, and the reason travels with it.
    let refusal = desk.refused("ben", &seal, 3);
    assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
    let reason = "Another delivery on the same day";
    let mut stated = seal.to_vec();
    stated.extend(["--allow-duplicate", reason]);
    let sealed = desk.ok("ben", &stated);
    let bytes = text(data_of(&sealed), "bytes").to_string();
    let digest = text(data_of(&sealed), "review_digest").to_string();
    let posted = desk.ok("ben", &["post", "--review", &bytes, "--digest", &digest]);
    let shown = desk.shown_document(&vid_of(&posted));
    assert_eq!(typed_text(&shown, "duplicate_reason"), reason);
    assert_eq!(desk.net("1200"), "200.00 USD");
    Ok(())
}

/// `fa accrue` and `fa defer` ask as `fa post` does. The reason that their
/// flag gives is recorded with the entry.
#[test]
fn an_accrual_and_a_deferral_record_why_they_are_separate() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-accrual-reason")?;
    let first = vid_of(&desk.ok("ann", &desk.invoice("C-17", "INV-1", HUNDRED, &[])));
    for (verb, reason) in [
        ("accrue", "The delivery of 14 March, not invoiced yet"),
        ("defer", "The support fee, billed before its month"),
    ] {
        let intent = write(
            &desk.dir,
            &format!("{verb}.json"),
            &desk.sale(verb, "C-17", "100.00 USD", ""),
        );
        let command = [verb, "--intent", &intent];
        let refusal = desk.refused("ben", &command, 3);
        assert_eq!(text(&refusal, "code"), "FA-REF-213", "{}", refusal.render());
        assert!(
            text(&refusal, "what_failed").contains(&first),
            "{verb}: {}",
            refusal.render()
        );
        let mut stated = command.to_vec();
        stated.extend(["--allow-duplicate", reason]);
        let posted = vid_of(&desk.ok("ben", &stated));
        let shown = desk.shown_document(&posted);
        assert_eq!(typed_text(&shown, "duplicate_reason"), reason, "{verb}");
    }
    assert_eq!(desk.net("1200"), "300.00 USD");
    Ok(())
}

/// An Agent whose plan someone else has to commit is only told in the dry run
/// what its entries look like. The draft that would keep the entry asks.
#[test]
fn an_agents_dry_run_warns_and_its_draft_asks() -> std::io::Result<()> {
    let desk = DocumentDesk::new("document-agent-rehearsal")?;
    let sold = |key: &str| desk.sale(key, "C-17", "100.00 USD", "");
    let recorded = write(&desk.dir, "day-1.json", &sold("day-1"));
    let first = vid_of(&desk.ok("ann", &["post", "--intent", &recorded]));
    write(&desk.dir, "day-2.json", &sold("day-2"));
    desk.batch("batch-3", &[sold("day-3")]);

    let token = desk.dir.join("bot.token").display().to_string();
    let mut issue = vec!["capability", "issue", "--holder", "bot", "--out", &token];
    issue.extend(["--profile", "agent", "--book-scope"]);
    issue.extend(["--op", "read", "--op", "post"]);
    issue.extend(["--grant", "read", "--grant", "post"]);
    issue.extend(["--grant", "issue_capability"]);
    desk.ok("ann", &issue);
    // A token session reaches host files only below its working directory.
    let bot = |args: &[&str]| -> std::io::Result<(i32, Json)> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_fa"))
            .current_dir(&desk.dir)
            .arg("--book")
            .arg(&desk.book)
            .args(["--token", &token])
            .args(args)
            .arg("--json")
            .env_remove("FA_BOOK")
            .env_remove("FA_TOKEN")
            .output()?;
        let line = robot_line(&String::from_utf8_lossy(&output.stdout));
        Ok((output.status.code().unwrap_or(-1), line))
    };
    for rehearsal in [
        ["post", "--intent", "day-2.json", "--dry-run"],
        ["batch", "--intent", "batch-3.json", "--dry-run"],
    ] {
        let (code, line) = bot(&rehearsal)?;
        assert_eq!(code, 0, "{}", line.render());
        assert!(
            warnings_of(&line).iter().any(|said| said.contains(&first)),
            "{}",
            line.render()
        );
    }
    let (code, line) = bot(&["draft", "new", "sales"])?;
    assert_eq!(code, 0, "{}", line.render());
    let (code, line) = bot(&["post", "--intent", "day-2.json", "--draft", "sales"])?;
    assert_eq!(code, 3, "{}", line.render());
    let refusal = data_of(&line).get("refusal").expect("a refusal");
    assert_eq!(text(refusal, "code"), "FA-REF-213", "{}", line.render());
    assert_eq!(desk.net("1200"), "100.00 USD");
    Ok(())
}
