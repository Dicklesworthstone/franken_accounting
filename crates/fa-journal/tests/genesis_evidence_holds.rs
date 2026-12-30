//! Genesis evidence intake, durable blob store, custody, timed holds, and legal hold tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

/// Plan §5.4 at the kernel boundary (fa-ctf): a timed hold needs a committed
/// tick to anchor on, and `Expires` is the sweep's — never posted. The sweep
/// itself is exercised against the oracle in fa-registers' differential.
#[test]
fn a_timed_hold_needs_a_tick_and_expires_is_never_posted() {
    let mut h = harness();
    let mut timed = h.pending(h.rent_legs(10), b"timed");
    timed.pending = Some(Pending {
        timeout_ns: Some(5),
        resolution_of: None,
        disposition: None,
    });
    let r = h.post(h.request(timed, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-095", exit::REFUSAL));
    assert!(r.fix.contains("tick"), "{}", r.fix);
    assert_eq!(latest_tick(&h.db).unwrap(), None, "no tick was journaled");
    let hold = h
        .post(h.request(h.pending(h.rent_legs(10), b"hold"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let mut expires = h.resolution_voids(hold, b"exp");
    expires.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(hold),
        disposition: Some(Disposition::Expires { at_tick: 9 }),
    });
    let r = h.post(h.request(expires, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-098", exit::USAGE));
    assert!(r.fix.contains("Resolution(Voids)"), "{}", r.fix);
    assert!(h.db.vertex(resolution_vid(hold.vid)).unwrap().is_none());
}

/// Plan §7.6/§7.7 at the kernel boundary (fa-ctf slice 2): this book's
/// genesis declares no `time_zone_policy`, so no tick can become the date a
/// scheduled reversal waits for — the request is refused (FA-REF-102, with
/// the way that this book still has), never given an implicit zone; and only
/// an Adjusting entry schedules its reversal, for a later date.
#[test]
fn a_scheduled_reversal_needs_a_declared_time_zone_policy() {
    let mut h = harness();
    let april = DateDay::from_ymd(2026, 4, 1).unwrap();
    let accrual = with_auto_reverse(
        h.proposal(h.rent_legs(10), b"accrual", EntryClass::ADJUSTING),
        april,
    );
    let r = h.post(h.request(accrual, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-102", exit::REFUSAL), "{r}");
    // A zone cannot be added to a book, so the advice begins with what works
    // in this one.
    let by_hand = r.fix.find("fa reverse <vid>").expect("the way by hand");
    let another_book = r.fix.find("--time-zone UTC").expect("the way for later");
    assert!(by_hand < another_book, "{}", r.fix);
    let original = with_auto_reverse(
        h.proposal(h.rent_legs(10), b"original", EntryClass::ORIGINAL),
        april,
    );
    let r = h.post(h.request(original, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    let early = with_auto_reverse(
        h.proposal(h.rent_legs(10), b"early", EntryClass::ADJUSTING),
        h.day(),
    );
    let r = h.post(h.request(early, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(
        h.db.vertex(entry_vid(
            h.book.book_id,
            &PRINCIPAL.0.to_le_bytes(),
            b"accrual"
        ))
        .unwrap()
        .is_none()
    );
}

/// fa-0hs4.10: the entry that posts a hold is an open item like any
/// Original. A receipt applies to the posted sub-vector, and its open amount
/// is the posted part, not the reservation.
#[test]
fn a_receipt_applies_to_the_entry_that_posted_a_hold() {
    let mut h = harness();
    let usd = h.usd;
    let held = h.invoice(50_000, b"held-invoice").legs;
    let hold = h
        .post(h.request(h.pending(held, b"held-invoice"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let posted_legs = h.invoice(30_000, b"posted-invoice").legs;
    let posted = h
        .post(h.request(
            h.resolution_posts(hold, posted_legs, vec![0, 1], b"posted-invoice"),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    h.post(h.request(
        h.receipt(20_000, vec![settle(posted, 0, usd, 20_000)], b"rcpt-posted"),
        &["post"],
    ))
    .expect("a receipt applies to the posted sub-vector");
    assert_eq!(h.applied_to(posted.vid, 0), 20_000);
    let r = h
        .post(h.request(
            h.receipt(10_001, vec![settle(posted, 0, usd, 10_001)], b"rcpt-over"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-072", exit::REFUSAL), "{r}");
    assert!(r.message.contains("but only 100.00 USD is open"), "{r}");
    assert_eq!(h.applied_to(posted.vid, 0), 20_000);
}

// ---------------------------------------------------------------------------
// Evidence (fa-lp6, plan §9.1–§9.3): content-addressed Documents
// ---------------------------------------------------------------------------

#[test]
fn documents_are_content_addressed_idempotent_and_verified_on_read() {
    let mut h = harness();
    let bytes = b"BILL 77 from Landlord LLC: April rent 1,200.00 USD";
    let doc = h.document(INVOICE, HUMAN_UPLOAD, bytes);
    let added = h.add_document(&doc).expect("admitted");
    assert!(!added.already_recorded);
    assert_eq!(
        added.doc_commit,
        fa_journal::evidence::doc_commit(INVOICE, bytes)
    );
    assert_eq!(added.oid, doc.oid());
    assert_eq!(added.vid, document_vid(&doc.oid()));
    assert_eq!(added.size, bytes.len() as u64);
    // The vertex is a Document, recorded at the commit that created it.
    let row = h.db.vertex(added.vid).unwrap().expect("document row");
    assert_eq!(row.labels, vec![fa_model::symbols::label::DOCUMENT]);
    assert_eq!(row.created_at, added.recorded_at);
    // Reading verifies the bytes against the commitment and returns them.
    assert_eq!(
        read_document(&h.db, &added.oid).unwrap().unwrap(),
        Some(doc.clone())
    );
    // The same bytes of the same kind are the recorded outcome, whatever grade
    // the second intake declares: the first intake's grade stands.
    let again = h
        .add_document(&h.document(INVOICE, AGENT_UPLOAD, bytes))
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(
        (again.oid, again.grade, again.recorded_at),
        (added.oid, HUMAN_UPLOAD, added.recorded_at)
    );
    // The kind is part of the commitment: the same bytes as a Receipt are a
    // different document.
    let receipt = h
        .add_document(&h.document(RECEIPT, HUMAN_UPLOAD, bytes))
        .expect("admitted");
    assert!(!receipt.already_recorded);
    assert_ne!(receipt.oid, added.oid);
    assert_ne!(receipt.doc_commit, added.doc_commit);
    // An oid this book never recorded reads as absent.
    assert_eq!(
        read_document(&h.db, &Oid([0xee; 32])).unwrap().unwrap(),
        None
    );
}

#[test]
fn document_intake_refuses_empty_oversized_unregistered_and_unverifiable_input() {
    let mut h = harness();
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let body = b"WIRE CONFIRMATION 9 (fixture)";
    let mut cases: Vec<(&str, Document, &str, u8)> = vec![
        (
            "empty",
            h.document(INVOICE, HUMAN_UPLOAD, b""),
            "FA-REF-083",
            exit::USAGE,
        ),
        (
            "unregistered kind",
            h.document(0, HUMAN_UPLOAD, body),
            "FA-REF-083",
            exit::USAGE,
        ),
        (
            "unregistered kind 99",
            h.document(99, HUMAN_UPLOAD, body),
            "FA-REF-083",
            exit::USAGE,
        ),
        (
            "unregistered grade",
            h.document(INVOICE, 99, body),
            "FA-REF-083",
            exit::USAGE,
        ),
        (
            "ThirdPartySigned is never declared at intake",
            h.document(INVOICE, 1, body),
            "FA-REF-084",
            exit::REFUSAL,
        ),
        (
            "Generated is never declared at intake",
            h.document(INVOICE, 5, body),
            "FA-REF-084",
            exit::REFUSAL,
        ),
        (
            "oversized",
            h.document(
                INVOICE,
                HUMAN_UPLOAD,
                &vec![b'x'; usize::try_from(policy.max_document_bytes).unwrap() + 1],
            ),
            "FA-REF-083",
            exit::USAGE,
        ),
    ];
    let mut bad_mime = h.document(INVOICE, HUMAN_UPLOAD, body);
    bad_mime.mime = "text plain".into();
    cases.push(("mime with a space", bad_mime, "FA-REF-083", exit::USAGE));
    let mut no_mime = h.document(INVOICE, HUMAN_UPLOAD, body);
    no_mime.mime = String::new();
    cases.push(("empty mime", no_mime, "FA-REF-083", exit::USAGE));
    let mut foreign = h.document(INVOICE, HUMAN_UPLOAD, body);
    foreign.book_id = Id128([1; 16]);
    cases.push(("a foreign book", foreign, "FA-REF-103", exit::USAGE));
    for (what, doc, code, exit_class) in cases {
        let r = h.add_document(&doc).unwrap_err();
        assert_eq!((r.code, r.exit), (code, exit_class), "{what}: {r}");
        assert!(!r.fix.is_empty(), "{what}: a refusal names the fix");
        // Nothing was written at the identity the document would have had.
        assert!(
            h.db.vertex(document_vid(&doc.oid())).unwrap().is_none(),
            "{what}: a refused intake writes nothing"
        );
    }
    // The grade refusal cites the registry row.
    let r = h.add_document(&h.document(INVOICE, 1, body)).unwrap_err();
    assert!(r.cite.contains("ThirdPartySigned"), "{}", r.cite);
    // And the honest declaration of the same bytes is admitted.
    assert!(
        h.add_document(&h.document(INVOICE, AGENT_UPLOAD, body))
            .is_ok()
    );
}

/// The inline bound is what one substrate row holds: a document at the
/// bound with the longest admitted MIME is recorded inline and reads back,
/// and one byte more is the typed intake refusal naming the blob store,
/// never the substrate's RowExceedsStorageLimit (exit 5). Before the bound
/// was derived from the row, a 16 KiB document failed in storage while the
/// policy promised inline bytes up to 16 MiB.
#[test]
fn the_inline_document_bound_fits_one_substrate_row() {
    use fa_journal::evidence::{MAX_INLINE_DOCUMENT_BYTES, inline_document_bound};
    let mut h = harness();
    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().unwrap();
    let bound = inline_document_bound(&policy);
    assert_eq!(
        bound,
        MAX_INLINE_DOCUMENT_BYTES.min(policy.max_document_bytes)
    );
    let size = usize::try_from(bound).unwrap();

    let mut at_bound = h.document(INVOICE, HUMAN_UPLOAD, &vec![b'q'; size]);
    at_bound.mime = "m".repeat(policy.max_mime_bytes);
    let added = h.add_document(&at_bound).expect("the bound fits one row");
    assert_eq!(added.size, bound);
    let record = document_record(&h.db, &added.oid).unwrap().unwrap();
    assert!(matches!(record.storage, Storage::Inline(_)));
    assert_eq!(
        read_document(&h.db, &added.oid).unwrap().unwrap(),
        Some(at_bound)
    );

    let head = h.db.frontier().unwrap();
    let past = h.document(INVOICE, HUMAN_UPLOAD, &vec![b'r'; size + 1]);
    let r = h.add_document(&past).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-083", exit::USAGE), "{r}");
    assert!(r.fix.contains("blob store"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), head);
}

// ---------------------------------------------------------------------------
// Evidence: a Document's mirrors never outrank its payload (fa-lp6, review
// WhiteCreek 3097)
// ---------------------------------------------------------------------------

#[test]
fn a_document_whose_mirrors_drift_from_its_payload_is_refused_and_an_untouched_one_posts() {
    let mut h = harness();
    let kind_drift = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        b"INVOICE 501 (kind mirror rewritten)",
    );
    let commit_drift = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        b"INVOICE 502 (commitment mirror rewritten)",
    );
    let intact = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 503 (untouched)");
    for d in [&kind_drift, &commit_drift, &intact] {
        h.add_document(d).expect("admitted");
    }
    // Rewrite one mirror on each of two documents, outside every law: the
    // kind mirror says Rate (an Invoice payload), the commitment mirror is
    // zeroed. The payloads are untouched.
    let mut batch = fgdb::WriteBatch::new(relation::EVIDENCED_BY);
    batch.set_vertex_property(
        document_vid(&kind_drift.oid()),
        property::CODE,
        Some(CanonicalScalar::ucs_basic_text("Rate").unwrap()),
    );
    batch.set_vertex_property(
        document_vid(&commit_drift.oid()),
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
    );
    h.write_raw(batch);

    for (doc, key) in [
        (&kind_drift, b"drift-kind" as &[u8]),
        (&commit_drift, b"drift-commit"),
    ] {
        // A post citing it is refused with exit 8; nothing is written.
        let r = h.post_citing(doc, key).unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-085", exit::VERIFICATION), "{r}");
        let evid = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), key);
        assert!(h.db.vertex(evid).unwrap().is_none());
        // Reading it back, or re-adding the same bytes, never vouches for it.
        assert!(
            matches!(read_document(&h.db, &doc.oid()), Ok(Err(ref r)) if r.code == "FA-REF-085"),
            "{:?}",
            read_document(&h.db, &doc.oid())
        );
        let again = h.add_document(doc).unwrap_err();
        assert_eq!((again.code, again.exit), ("FA-REF-085", exit::VERIFICATION));
    }
    // The refusal names the payload's kind, the authority, not the mirror's.
    let r = h.post_citing(&kind_drift, b"drift-kind-2").unwrap_err();
    assert!(r.message.contains("`Invoice`"), "{}", r.message);
    // The untouched document still posts and reads back verified.
    assert!(matches!(
        h.post_citing(&intact, b"intact").expect("admitted"),
        Posted::Committed { .. }
    ));
    assert_eq!(
        read_document(&h.db, &intact.oid()).unwrap().unwrap(),
        Some(intact.clone())
    );
}

// ---------------------------------------------------------------------------
// Self-sourced evidence does not meet the minimum until reviewed (fa-lp6,
// plan §9.3; the Reviewed attestation itself is tested below, fa-g21)
// ---------------------------------------------------------------------------

#[test]
fn self_sourced_documents_do_not_meet_the_minimum_until_reviewed() {
    let mut h = harness();
    let agents = h.document(INVOICE, AGENT_UPLOAD, b"an invoice an agent uploaded");
    h.add_document(&agents).expect("admitted");

    // Only the agent's document: refused, naming fa-g21; nothing written.
    let r = h.post_citing(&agents, b"self-only").unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-086", exit::REFUSAL), "{r}");
    assert!(r.cite.contains("Reviewed"), "{}", r.cite);
    assert!(r.fix.contains("record_review"), "{}", r.fix);
    assert!(r.fix.contains("--grade HumanUpload"), "{}", r.fix);
    let evid = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"self-only");
    assert!(h.db.vertex(evid).unwrap().is_none());

    // Alongside a document a person supplied: admitted.
    let mut p = h.proposal(h.rent_legs(7_000), b"self-plus-human", EntryClass::ORIGINAL);
    let mut cites = vec![agents.evidence_ref(ROLE_SOURCE), h.evidence[0]];
    cites.sort();
    p.evidence = cites;
    let req = h.request(p, &["post"]);
    assert!(h.post(req).is_ok());

    // A reversal rests on its target, whatever it cites.
    let target = h
        .post(h.request(h.invoice(500, b"self-target"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let mut rev = h.reversal_of_entry(target, b"self-rev");
    rev.evidence = vec![agents.evidence_ref(ROLE_SOURCE)];
    let req = h.request(rev, &["post"]);
    let r = h.post(req);
    assert!(r.is_ok(), "{r:?}");
}

/// A rate says what money was worth, not that anything happened (fa-j1ou):
/// alone it meets no minimum but that of a class that names it.
#[test]
fn a_rate_does_not_meet_the_evidence_minimum_of_an_original() {
    let mut h = harness();
    let quote = b"1 EUR = 1.10 USD on 2026-03-15";
    let rate = h.document(fa_journal::fx::RATE_DOCUMENT_KIND, HUMAN_UPLOAD, quote);
    h.add_document(&rate).expect("admitted");

    // The role it is cited in makes no difference.
    for role in [ROLE_SOURCE, fa_journal::fx::RATE_EVIDENCE_ROLE] {
        for class in [EntryClass::ORIGINAL, EntryClass::PENDING] {
            let mut p = if class == EntryClass::PENDING {
                h.pending(h.rent_legs(7_000), b"rate-only")
            } else {
                h.proposal(h.rent_legs(7_000), b"rate-only", class)
            };
            p.evidence = vec![rate.evidence_ref(role)];
            let r = h.post(h.request(p, &["post"])).unwrap_err();
            assert_eq!((r.code, r.exit), ("FA-REF-080", exit::REFUSAL), "{r}");
            assert!(r.message.contains("a Rate document says"), "{}", r.message);
            assert!(entry_absent(&h, b"rate-only"));
        }
    }

    // Beside a document of the event it takes nothing away.
    let mut p = h.proposal(h.rent_legs(7_000), b"rate-only", EntryClass::ORIGINAL);
    p.evidence.push(rate.evidence_ref(ROLE_SOURCE));
    p.evidence.sort();
    let r = h.post(h.request(p, &["post"]));
    assert!(r.is_ok(), "{r:?}");
}

// ---------------------------------------------------------------------------
// Attestations (fa-g21, plan §9.2–§9.3): a Reviewed attestation by another
// principal promotes a self-sourced document; the preparer's ManualAssertion
// stands in for a document where the class's row admits one. Each step logs
// what the kernel decided (`cargo test -- --nocapture`).
// ---------------------------------------------------------------------------

#[test]
fn a_review_by_another_approver_promotes_an_agent_upload_and_self_review_is_refused() {
    use fa_journal::attestation::{AttestationClaim, Subject, review_vid};
    let mut h = harness();
    let agents = h.document(INVOICE, AGENT_UPLOAD, b"INVOICE 601 (an agent uploaded it)");
    h.add_document(&agents).expect("admitted");
    let oid = agents.oid();

    // Unreviewed: refused 086, naming the Reviewed remedy; nothing written.
    let r = h.post_citing(&agents, b"g21-before").unwrap_err();
    eprintln!(
        "g21 review: post before any review -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-086", exit::REFUSAL), "{r}");
    assert!(r.fix.contains("record_review"), "{}", r.fix);
    assert!(entry_absent(&h, b"g21-before"));

    // The uploader reviewing its own upload: SoD, exit 7, nothing written.
    let r = h.review(PRINCIPAL, oid, Vec::new()).unwrap_err();
    eprintln!("g21 review: self-review -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-111", exit::SAFETY), "{r}");
    assert!(
        h.db.vertex(review_vid(h.book.book_id, &oid))
            .unwrap()
            .is_none()
    );

    // The Human-profile hook: a capability without `approve` is refused, and
    // an Agent capability is refused before any read (it can never hold it).
    let post_only = Capability::embedded(REVIEWER, &["post"]).expect("post");
    let r = h
        .review_as(&post_only, REVIEWER, oid, Vec::new())
        .unwrap_err();
    eprintln!(
        "g21 review: reviewer without approve -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY), "{r}");
    let agent = fa_policy::Capability::new(
        REVIEWER,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        REVIEWER,
    )
    .expect("an agent capability");
    let r = h.review_as(&agent, REVIEWER, oid, Vec::new()).unwrap_err();
    eprintln!("g21 review: agent reviewer -> {} {}", r.code, r.message);
    assert_eq!(r.code, "FA-REF-013", "{r}");

    // A document the book does not hold, as the subject or compared against.
    let ghost = h.document(INVOICE, HUMAN_UPLOAD, b"never recorded");
    let r = h.review(REVIEWER, ghost.oid(), Vec::new()).unwrap_err();
    eprintln!("g21 review: unheld subject -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-110", exit::REFUSAL), "{r}");
    let r = h.review(REVIEWER, oid, vec![ghost.oid()]).unwrap_err();
    eprintln!("g21 review: unheld comparison -> {} {}", r.code, r.message);
    assert_eq!(r.code, "FA-REF-110", "{r}");
    let r = h.review(REVIEWER, oid, vec![oid]).unwrap_err();
    assert_eq!(
        r.code, "FA-REF-100",
        "a document is not compared against itself: {r}"
    );

    // Another approver reviews it against the person's invoice: recorded,
    // with ATTESTS to the document and every mirror its payload states.
    let against = vec![h.evidence[0].document_oid];
    let reviewed = h.review(REVIEWER, oid, against.clone()).expect("recorded");
    eprintln!(
        "g21 review: recorded {:032x} at {:?}",
        reviewed.vid.0, reviewed.recorded_at
    );
    assert!(!reviewed.already_recorded);
    assert_eq!(reviewed.vid, review_vid(h.book.book_id, &oid));
    assert!(
        h.db.edge(edge_id(relation::ATTESTS, reviewed.vid, document_vid(&oid)))
            .unwrap()
            .is_some()
    );
    let (stored, seq) = read_attestation(&h.db, reviewed.vid)
        .unwrap()
        .expect("readable");
    assert_eq!(seq, reviewed.recorded_at);
    assert_eq!(stored.attestation.principal, REVIEWER);
    assert_eq!(stored.attestation.subject, Subject::Document(oid));
    assert_eq!(
        stored.attestation.claim,
        AttestationClaim::Reviewed {
            against: against.clone()
        }
    );
    assert_eq!(stored.binding.profile, fa_policy::Profile::Human);
    assert_eq!(stored.signed_digest, reviewed.signed_digest);

    // The same review again is the recorded outcome; another reviewer, or
    // another comparison, is a conflict (one Reviewed per document).
    let again = h.review(REVIEWER, oid, against.clone()).expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(again.recorded_at, reviewed.recorded_at);
    let r = h.review(OTHER_REVIEWER, oid, Vec::new()).unwrap_err();
    eprintln!("g21 review: a second reviewer -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");

    // Now the agent's upload counts: the post commits, linked to it.
    let posted = h.post_citing(&agents, b"g21-after").expect("admitted");
    let (entry, _) = committed(&posted).expect("committed");
    eprintln!(
        "g21 review: post after the review -> committed {:032x}",
        entry.vid.0
    );
    assert!(
        h.db.edge(edge_id(
            relation::EVIDENCED_BY,
            entry.vid,
            document_vid(&oid)
        ))
        .unwrap()
        .is_some()
    );
    let (_, entry_seq) = read_entry(&h.db, entry.vid).unwrap().expect("entry");
    assert!(
        reviewed.recorded_at < entry_seq,
        "the review was known first"
    );
}

#[test]
fn a_preparers_manual_assertion_stands_in_for_a_document_only_where_registered() {
    use fa_journal::attestation::{AttestationClaim, Subject, manual_assertion_vid};
    let mut h = harness();
    let mut original = h.proposal(h.rent_legs(4_200), b"g21-manual", EntryClass::ORIGINAL);
    original.evidence = Vec::new();
    let digest = original.proposal_digest().unwrap();

    // No document, no assertion: 080, whose fix names the assertion.
    let r = h.post(h.request(original.clone(), &["post"])).unwrap_err();
    eprintln!("g21 manual: post with neither -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-080", exit::REFUSAL), "{r}");
    assert!(r.fix.contains("record_manual_assertion"), "{}", r.fix);

    // An unregistered reason: exit 2, listing the registered ones.
    let text = "the landlord issues no invoice; rent is fixed by the lease of 2025-12-01";
    let r = h
        .assert_manually(PRINCIPAL, &original, 999, h.statement(text, 1))
        .unwrap_err();
    eprintln!("g21 manual: reason 999 -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-112", exit::USAGE), "{r}");
    assert!(r.fix.contains("1 NoDocumentIssued"), "{}", r.fix);

    // A class whose row admits no assertion.
    let mut hold = h.pending(h.rent_legs(4_200), b"g21-manual-hold");
    hold.evidence = Vec::new();
    let r = h
        .assert_manually(PRINCIPAL, &hold, 1, h.statement(text, 2))
        .unwrap_err();
    eprintln!("g21 manual: a Pending proposal -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-110", exit::REFUSAL), "{r}");

    // Not the preparer's: the capability is not the proposal's principal.
    let r = h
        .assert_manually(REVIEWER, &original, 1, h.statement(text, 3))
        .unwrap_err();
    eprintln!("g21 manual: another principal -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY), "{r}");

    // A blank statement, or one sealed under a key this book does not hold.
    let r = h
        .assert_manually(PRINCIPAL, &original, 1, h.statement("   ", 4))
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-100", "{r}");
    let foreign = Erasable::seal(
        &text.to_string(),
        None,
        &SealKey([0x99; 32]),
        [5; 32],
        [5; 24],
    );
    let r = h
        .assert_manually(PRINCIPAL, &original, 1, foreign)
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-100", "{r}");
    assert!(
        h.db.vertex(manual_assertion_vid(h.book.book_id, &digest))
            .unwrap()
            .is_none(),
        "no refused assertion was written"
    );

    // The preparer's assertion with a registered reason: recorded.
    let asserted = h
        .assert_manually(PRINCIPAL, &original, 1, h.statement(text, 6))
        .expect("recorded");
    eprintln!(
        "g21 manual: recorded {:032x} at {:?}",
        asserted.vid.0, asserted.recorded_at
    );
    assert_eq!(asserted.vid, manual_assertion_vid(h.book.book_id, &digest));
    let (stored, _) = read_attestation(&h.db, asserted.vid)
        .unwrap()
        .expect("readable");
    assert_eq!(stored.attestation.subject, Subject::Proposal(digest));
    assert_eq!(stored.attestation.principal, PRINCIPAL);
    let manual = match &stored.attestation.claim {
        AttestationClaim::ManualAssertion {
            reason_code,
            statement,
        } => Some((*reason_code, statement.clone())),
        AttestationClaim::Reviewed { .. }
        | AttestationClaim::RegisterEquals(_)
        | AttestationClaim::ClosingBalance(_)
        | AttestationClaim::Reconciled(_)
        | AttestationClaim::Confirmed { .. }
        | AttestationClaim::Represented { .. }
        | AttestationClaim::ExhibitMarked { .. } => None,
    };
    let (reason_code, statement) = manual.expect("a ManualAssertion");
    assert_eq!(reason_code, 1);
    assert_eq!(
        statement
            .open(&h.book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
            .unwrap(),
        text
    );
    // Re-sealed, the same statement is the recorded outcome; another is a conflict.
    let again = h
        .assert_manually(PRINCIPAL, &original, 1, h.statement(text, 7))
        .expect("recorded");
    assert!(again.already_recorded);
    let r = h
        .assert_manually(PRINCIPAL, &original, 2, h.statement("lost in the move", 8))
        .unwrap_err();
    eprintln!(
        "g21 manual: a different assertion -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");

    // The proposal it binds now posts, and the assertion ATTESTS the entry.
    let posted = h.post(h.request(original, &["post"])).expect("admitted");
    let (entry, _) = committed(&posted).expect("committed");
    eprintln!(
        "g21 manual: post with the assertion -> committed {:032x}",
        entry.vid.0
    );
    assert!(
        h.db.edge(edge_id(relation::ATTESTS, asserted.vid, entry.vid))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        h.db.in_neighbours(entry.vid, relation::ATTESTS).unwrap(),
        vec![asserted.vid]
    );

    // It binds that proposal only: another one without a document is 080.
    let mut other = h.proposal(
        h.rent_legs(4_200),
        b"g21-manual-other",
        EntryClass::ORIGINAL,
    );
    other.evidence = Vec::new();
    let r = h.post(h.request(other, &["post"])).unwrap_err();
    assert_eq!(r.code, "FA-REF-080", "{r}");

    // Adjusting admits one too.
    let mut adjusting = h.proposal(h.rent_legs(900), b"g21-manual-adj", EntryClass::ADJUSTING);
    adjusting.evidence = Vec::new();
    h.assert_manually(
        PRINCIPAL,
        &adjusting,
        4,
        h.statement("year-end accrual estimate", 9),
    )
    .expect("recorded");
    let r = h.post(h.request(adjusting, &["post"]));
    eprintln!("g21 manual: an Adjusting with an assertion -> {r:?}");
    assert!(matches!(r, Ok(Posted::Committed { .. })), "{r:?}");
}

#[test]
fn forged_attestations_are_refused_where_the_kernel_relies_on_them() {
    use fa_journal::attestation::{Attestation, AttestationClaim, Subject};
    let mut h = harness();

    // A self-review written outside the law: the post re-checks SoD (111).
    let agents = h.document(INVOICE, AGENT_UPLOAD, b"INVOICE 701 (agent upload)");
    h.add_document(&agents).expect("admitted");
    h.forge(&Attestation {
        book_id: h.book.book_id,
        claim: AttestationClaim::Reviewed {
            against: Vec::new(),
        },
        subject: Subject::Document(agents.oid()),
        principal: PRINCIPAL,
        evidence_refs: Vec::new(),
    });
    let r = h.post_citing(&agents, b"g21-forged-self").unwrap_err();
    eprintln!(
        "g21 forged: a stored self-review -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-111", exit::SAFETY), "{r}");
    assert!(entry_absent(&h, b"g21-forged-self"));

    // An assertion with a reason the registry does not hold: 112 at post.
    let mut p = h.proposal(h.rent_legs(300), b"g21-forged-reason", EntryClass::ORIGINAL);
    p.evidence = Vec::new();
    h.forge(&Attestation {
        book_id: h.book.book_id,
        claim: AttestationClaim::ManualAssertion {
            reason_code: 999,
            statement: h.statement("forged", 1),
        },
        subject: Subject::Proposal(p.proposal_digest().unwrap()),
        principal: PRINCIPAL,
        evidence_refs: Vec::new(),
    });
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    eprintln!(
        "g21 forged: an unregistered stored reason -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-112", exit::USAGE), "{r}");
    assert!(entry_absent(&h, b"g21-forged-reason"));

    // An assertion by someone other than the preparer: drift (113, exit 8).
    let mut p = h.proposal(
        h.rent_legs(300),
        b"g21-forged-principal",
        EntryClass::ORIGINAL,
    );
    p.evidence = Vec::new();
    h.forge(&Attestation {
        book_id: h.book.book_id,
        claim: AttestationClaim::ManualAssertion {
            reason_code: 1,
            statement: h.statement("forged", 2),
        },
        subject: Subject::Proposal(p.proposal_digest().unwrap()),
        principal: REVIEWER,
        evidence_refs: Vec::new(),
    });
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    eprintln!(
        "g21 forged: another principal's assertion -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-113", exit::VERIFICATION), "{r}");
    assert!(entry_absent(&h, b"g21-forged-principal"));

    // A real review whose claim mirror is rewritten: drift at post and on read.
    let other = h.document(INVOICE, AGENT_UPLOAD, b"INVOICE 702 (agent upload)");
    h.add_document(&other).expect("admitted");
    let reviewed = h
        .review(REVIEWER, other.oid(), Vec::new())
        .expect("recorded");
    let mut batch = fgdb::WriteBatch::new(relation::ATTESTS);
    batch.set_vertex_property(
        reviewed.vid,
        property::CODE,
        Some(CanonicalScalar::ucs_basic_text("ManualAssertion").unwrap()),
    );
    h.write_raw(batch);
    let r = h.post_citing(&other, b"g21-drift").unwrap_err();
    eprintln!("g21 forged: a drifted review -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-113", exit::VERIFICATION), "{r}");
    assert!(entry_absent(&h, b"g21-drift"));
    assert!(
        matches!(read_attestation(&h.db, reviewed.vid), Err(KernelError::Corrupt(ref why)) if why.contains("FA-REF-113")),
        "{:?}",
        read_attestation(&h.db, reviewed.vid)
    );
    // Recording the same review again never vouches for the drifted row.
    let r = h.review(REVIEWER, other.oid(), Vec::new()).unwrap_err();
    assert_eq!(r.code, "FA-REF-113", "{r}");
}

// ---------------------------------------------------------------------------
// Chain of custody and import runs (fa-txf, plan §9.3). Each step logs what
// the kernel decided (`cargo test -- --nocapture`).
// ---------------------------------------------------------------------------

#[test]
fn every_intake_writes_its_receipt_and_custody_passes_only_from_its_holder() {
    use fa_journal::CustodyBody;
    use fa_journal::custody::custody_vid;
    let mut h = harness();
    let doc = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 801 (custody fixture)");
    let added = h.add_document(&doc).expect("admitted");
    let oid = doc.oid();

    // Intake wrote custody event 0 in the same commit, linked to the document.
    let chain = custody_chain(&h.db, &oid).unwrap();
    eprintln!(
        "txf custody: intake {} -> chain of {} at {:?}",
        fa_journal::evidence::hex(&oid.0),
        chain.len(),
        added.recorded_at
    );
    assert_eq!(chain.len(), 1);
    assert_eq!(
        chain[0].1, added.recorded_at,
        "receipt and document commit together"
    );
    assert_eq!(
        chain[0].0.body,
        CustodyBody::Receipt {
            source: fa_model::IntakeSource::Upload {
                principal: PRINCIPAL
            },
            received_by: PRINCIPAL,
            digest_at_receipt: doc.doc_commit(),
            run_ref: None,
        }
    );
    let receipt = custody_vid(h.book.book_id, &oid, 0);
    assert!(
        h.db.edge(edge_id(relation::CUSTODY_OF, receipt, document_vid(&oid)))
            .unwrap()
            .is_some()
    );
    // A repeat intake is the recorded outcome: still one receipt.
    assert!(h.add_document(&doc).expect("recorded").already_recorded);
    assert_eq!(custody_chain(&h.db, &oid).unwrap().len(), 1);

    // The holder hands it on: event 1, chained to the receipt.
    let moved = h
        .transfer(PRINCIPAL, oid, PRINCIPAL, REVIEWER)
        .expect("recorded");
    eprintln!(
        "txf custody: transfer 7 -> 8 recorded as event {}",
        moved.index
    );
    assert_eq!(moved.index, 1);
    let chain = custody_chain(&h.db, &oid).unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].0.prev_digest, chain[0].0.digest().unwrap());
    assert_eq!(chain[1].0.holder(), REVIEWER);

    // The former holder can no longer hand it on (SoD-class refusal, exit 7);
    // a capability that is not `from`'s is refused before any read.
    let r = h
        .transfer(PRINCIPAL, oid, PRINCIPAL, OTHER_REVIEWER)
        .unwrap_err();
    eprintln!(
        "txf custody: transfer by a former holder -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-119", exit::SAFETY), "{r}");
    let r = h
        .transfer(PRINCIPAL, oid, REVIEWER, OTHER_REVIEWER)
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-011", "{r}");
    assert_eq!(
        custody_chain(&h.db, &oid).unwrap().len(),
        2,
        "nothing written"
    );

    // A complete two-event chain is citable.
    let posted = h.post_citing(&doc, b"txf-custody-ok");
    eprintln!("txf custody: post citing it -> {posted:?}");
    assert!(matches!(posted, Ok(Posted::Committed { .. })), "{posted:?}");

    // A later transfer changes who holds the document, not when the book took
    // it in: a repeat intake and the entry's evidence name the first commit,
    // and the closure as posted keeps its digest.
    let entry = posted.unwrap().entry_ref().vid;
    let explain = |h: &Harness| {
        fa_journal::explain_entry_evidence(&h.db, &h.book, entry)
            .expect("kernel")
            .expect("a committed entry")
    };
    let before = explain(&h);
    let handed_on = h
        .transfer(REVIEWER, oid, REVIEWER, OTHER_REVIEWER)
        .expect("the holder hands it on");
    assert_eq!(handed_on.index, 2);
    let repeat = h.add_document(&doc).expect("recorded");
    assert!(repeat.already_recorded);
    assert_eq!(repeat.recorded_at, added.recorded_at);
    let after = explain(&h);
    assert_eq!(after.documents[0].recorded_at, added.recorded_at);
    assert_eq!(after.documents[0].custody_events, 3);
    assert_eq!(after.closure, before.closure);
}

#[test]
fn an_import_run_records_its_documents_under_a_receipt_that_recomputes() {
    use fa_journal::CustodyBody;
    use fa_journal::import::oids_root;
    use fa_model::IntakeSource;
    let mut h = harness();
    let connector = IntakeSource::Connector {
        name: "fa-import".into(),
        version: "1".into(),
    };
    let held = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 901 (already held)");
    h.add_document(&held).expect("admitted");
    let docs: Vec<Document> = [
        b"INVOICE 902 (imported)" as &[u8],
        b"INVOICE 903 (imported)",
        b"RECEIPT 904 (imported)",
    ]
    .iter()
    .map(|b| h.document(INVOICE, HUMAN_UPLOAD, b))
    .chain([held.clone()])
    .collect();
    let importer = Capability::embedded(PRINCIPAL, &["post"]).expect("post");

    let run = h
        .import(&importer, connector.clone(), b"run-1", docs.clone())
        .expect("recorded");
    let mut oids: Vec<Oid> = docs.iter().map(Document::oid).collect();
    oids.sort();
    eprintln!(
        "txf import: run {:032x} -> {} documents, {} bytes, root {}, receipt {}",
        run.receipt.run.0,
        run.receipt.document_count,
        run.receipt.byte_count,
        fa_journal::evidence::hex(&run.receipt.oids_root),
        fa_journal::evidence::hex(&run.receipt.receipt_hash)
    );
    assert_eq!(run.receipt.document_count, 4);
    let bytes: u64 = docs.iter().map(|d| d.bytes.len() as u64).sum();
    assert_eq!(run.receipt.byte_count, bytes);
    assert_eq!(run.receipt.oids_root, oids_root(&oids));
    assert_eq!(run.already_held, vec![held.oid()]);
    assert_eq!(run.recorded.len(), 3);
    assert!(verify_receipt(&run.receipt, h.book.book_id, &oids).is_ok());
    // The journal binds what the hash does not: the sequence that recorded
    // the run. A receipt shifted only in `recorded_at` passes the offline
    // check (no claim) and is refused against the journal (exit 8).
    assert_eq!(
        verify_receipt_in(&h.db, h.book.book_id, &run.receipt, &oids).unwrap(),
        Ok(())
    );
    let shifted = fa_journal::RunReceipt {
        recorded_at: fgdb_types::CommitSeq(run.receipt.recorded_at.0 + 1),
        ..run.receipt.clone()
    };
    assert!(verify_receipt(&shifted, h.book.book_id, &oids).is_ok());
    let r = verify_receipt_in(&h.db, h.book.book_id, &shifted, &oids)
        .unwrap()
        .unwrap_err();
    eprintln!(
        "txf import: a receipt with recorded_at shifted -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-115", exit::VERIFICATION), "{r}");
    assert!(
        r.message.contains(&format!(
            "recorded at sequence {}",
            run.receipt.recorded_at.0
        )),
        "{r}"
    );
    let elsewhere = fa_journal::RunReceipt {
        run: fgdb_types::VId(0xabc),
        ..run.receipt.clone()
    };
    let r = verify_receipt_in(&h.db, h.book.book_id, &elsewhere, &oids)
        .unwrap()
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-115", "{r}");
    assert_eq!(
        fa_journal::import::read_run(&h.db, run.receipt.run).unwrap(),
        Some(run.receipt.clone())
    );

    // A tampered, short, or reordered oid list does not verify (exit 8).
    let mut tampered = oids.clone();
    tampered[1].0[0] ^= 1;
    let mut reordered = oids.clone();
    reordered.swap(0, 1);
    for (what, list) in [
        ("tampered", tampered),
        ("short", oids[..3].to_vec()),
        ("reordered", reordered),
    ] {
        let r = verify_receipt(&run.receipt, h.book.book_id, &list).unwrap_err();
        eprintln!("txf import: a {what} oid list -> {} {}", r.code, r.message);
        assert_eq!((r.code, r.exit), ("FA-REF-115", exit::VERIFICATION));
    }

    // Each recorded document's receipt names the run and its source; the
    // already-held one keeps its upload receipt.
    for oid in &run.recorded {
        let chain = custody_chain(&h.db, oid).unwrap();
        let receipt_of = match &chain[0].0.body {
            CustodyBody::Receipt {
                source, run_ref, ..
            } => Some((source.clone(), *run_ref)),
            CustodyBody::Transfer { .. } => None,
        };
        let (source, run_ref) = receipt_of.expect("custody event 0 is a receipt");
        assert_eq!(
            (source, run_ref),
            (connector.clone(), Some(run.receipt.run))
        );
        let receipt = fa_journal::custody::custody_vid(h.book.book_id, oid, 0);
        assert!(
            h.db.edge(edge_id(relation::IMPORTED_BY, receipt, run.receipt.run))
                .unwrap()
                .is_some()
        );
    }
    assert!(matches!(
        &custody_chain(&h.db, &held.oid()).unwrap()[0].0.body,
        CustodyBody::Receipt { run_ref: None, .. }
    ));
    // An imported document is citable through its run's receipt.
    let imported = docs.iter().find(|d| d.oid() == run.recorded[0]).unwrap();
    assert!(matches!(
        h.post_citing(imported, b"txf-imported"),
        Ok(Posted::Committed { .. })
    ));

    // The same run again is its recorded receipt; another under the key is 032.
    let again = h
        .import(&importer, connector.clone(), b"run-1", docs.clone())
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(again.receipt, run.receipt);
    let r = h
        .import(&importer, connector.clone(), b"run-1", docs[..2].to_vec())
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");

    // Refused before any read: an unregistered source, a repeated document,
    // an empty run, an Agent on trunk, a principal without `post`.
    let fresh = |b: &[u8]| h.document(INVOICE, HUMAN_UPLOAD, b);
    let one = vec![fresh(b"INVOICE 905")];
    let cases: Vec<(&str, Capability, IntakeSource, Vec<Document>, &str)> = vec![
        (
            "unregistered connector",
            importer.clone(),
            IntakeSource::Connector {
                name: "bank-feed".into(),
                version: "1".into(),
            },
            one.clone(),
            "FA-REF-083",
        ),
        (
            "unregistered device",
            importer.clone(),
            IntakeSource::Scan {
                device: "office-scanner".into(),
            },
            one.clone(),
            "FA-REF-083",
        ),
        (
            "a repeated document",
            importer.clone(),
            connector.clone(),
            vec![one[0].clone(), one[0].clone()],
            "FA-REF-100",
        ),
        (
            "an empty run",
            importer.clone(),
            connector.clone(),
            Vec::new(),
            "FA-REF-100",
        ),
        (
            "an agent on trunk",
            fa_policy::Capability::new(
                PRINCIPAL,
                fa_policy::Profile::Agent,
                &[fa_policy::Op::Post],
                PRINCIPAL,
            )
            .unwrap(),
            connector.clone(),
            one.clone(),
            "FA-REF-013",
        ),
        (
            "no post op",
            Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
            connector.clone(),
            one.clone(),
            "FA-REF-011",
        ),
    ];
    for (i, (what, cap, source, docs, code)) in cases.into_iter().enumerate() {
        let key = format!("run-bad-{i}");
        let r = h.import(&cap, source, key.as_bytes(), docs).unwrap_err();
        eprintln!("txf import: {what} -> {} {}", r.code, r.message);
        assert_eq!(r.code, code, "{what}: {r}");
    }
    assert!(
        custody_chain(&h.db, &one[0].oid()).unwrap().is_empty(),
        "nothing written"
    );
}

// ---------------------------------------------------------------------------
// External document storage (fa-txf part B, plan §9.1): bytes in the book's
// blob store, the commitment inline, every read verified.
// ---------------------------------------------------------------------------

/// Directory durability moved to the store constructor. Existing names may
/// still owe fences after an interrupted mkdir chain. The unfenced control
/// loses that chain; both creating and reopening an anchor must preserve it.
#[test]
fn a_durable_store_anchor_fences_preexisting_unsynced_ancestors() {
    use asupersync::fs::Vfs;
    use fa_journal::blob::DurableDirectory;
    use fgdb_sim::vfs::{FaultPlan, Trigger};
    let h = harness();
    let ctx = h.ctx();
    for mode in ["unfenced", "create", "open"] {
        let vfs = lab_vfs(FaultPlan {
            dirent_loss: Trigger::Always,
            ..FaultPlan::faultless()
        });
        h.runtime.block_on(async {
            let path = std::path::Path::new("./deep/nested/blobs");
            ctx.commit()
                .with_restriction_async(vfs.create_dir_all(path))
                .await
                .unwrap();
            assert!(
                vfs.pending_dirent_ops() >= 3,
                "{mode}: unfenced mkdir chain"
            );
            let anchor = match mode {
                "create" => Some(
                    DurableDirectory::create(&ctx.commit(), vfs.clone(), path)
                        .await
                        .unwrap(),
                ),
                "open" => Some(
                    DurableDirectory::open_existing(&ctx.commit(), vfs.clone(), path)
                        .await
                        .unwrap(),
                ),
                _ => None,
            };
            if let Some(anchor) = &anchor {
                assert!(anchor.path().is_absolute());
                assert_eq!(vfs.pending_dirent_ops(), 0, "{mode}: every ancestor fenced");
            }
            vfs.crash().await.unwrap();
            let observed = ctx.query().with_restriction_async(vfs.metadata(path)).await;
            if anchor.is_some() {
                assert!(
                    observed.unwrap().is_dir(),
                    "{mode}: the full chain survives"
                );
            } else {
                assert_eq!(
                    observed.unwrap_err().kind(),
                    std::io::ErrorKind::NotFound,
                    "the unfenced control proves the crash loses these names"
                );
            }
        });
    }
}

/// A symlink can skip the target's own ancestors in the caller's lexical
/// chain. Use the real host VFS beneath FaultVfs so symlink resolution is
/// real and a directory crash can expose the missing target-parent fence.
#[cfg(unix)]
#[test]
fn a_symlinked_store_anchor_fences_the_canonical_target_ancestors() {
    use asupersync::fs::{OpenOptions, UnixVfs, Vfs, VfsFile};
    use fa_journal::blob::DurableDirectory;
    use fgdb_sim::vfs::{FaultPlan, FaultVfs, Trigger};
    let h = harness();
    let ctx = h.ctx();
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base =
        std::env::temp_dir().join(format!("fa-symlink-anchor-{}-{suffix}", std::process::id()));
    for canonical_fences in [false, true] {
        let root = base.join(if canonical_fences {
            "fenced"
        } else {
            "lexical-only"
        });
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let target = root.join("real/deep");
        let alias = root.join("alias");
        let path = alias.join("store");
        let vfs = FaultVfs::new(
            UnixVfs::new(),
            FaultPlan {
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
        );
        h.runtime.block_on(async {
            ctx.commit()
                .with_restriction_async(vfs.create_dir_all(&target))
                .await
                .unwrap();
            assert_eq!(vfs.pending_dirent_ops(), 2, "target ancestors owe fences");
            std::os::unix::fs::symlink(&target, &alias).unwrap();
            if canonical_fences {
                let anchor = DurableDirectory::create(&ctx.commit(), vfs.clone(), &path)
                    .await
                    .unwrap();
                assert_eq!(anchor.path(), target.join("store"));
                assert_eq!(vfs.pending_dirent_ops(), 0);
            } else {
                // The old barrier: sync only the lexical chain. Opening
                // alias syncs deep, but never syncs real's entry for deep.
                ctx.commit()
                    .with_restriction_async(async {
                        vfs.create_dir_all(&path).await.unwrap();
                        for ancestor in path.ancestors() {
                            vfs.open(ancestor, &OpenOptions::new().read(true))
                                .await
                                .unwrap()
                                .sync_all()
                                .await
                                .unwrap();
                        }
                    })
                    .await;
                assert_eq!(vfs.pending_dirent_ops(), 1, "the skipped target parent");
            }
            vfs.crash().await.unwrap();
            let observed = ctx
                .query()
                .with_restriction_async(vfs.metadata(&path))
                .await;
            if canonical_fences {
                assert!(observed.unwrap().is_dir(), "the canonical chain survives");
            } else {
                assert_eq!(observed.unwrap_err().kind(), std::io::ErrorKind::NotFound);
            }
        });
    }
}

/// The publication fence under the substrate's lab VFS (WhiteCreek 3440,
/// CobaltGull 3452). With `dirent_loss = Always` a crash rolls back every
/// namespace change whose parent directory was never honestly synced: the
/// classic fsync-the-file, forget-the-directory loss. An external document's
/// blob, published through `put` and only then journaled, owes nothing when
/// intake returns and reads back after the crash; the faultless plan is the
/// harness's control.
#[test]
fn an_external_blob_survives_a_crash_that_loses_every_unsynced_name() {
    use fgdb_sim::vfs::{FaultPlan, Trigger};
    for (what, plan) in [
        ("faultless (the control)", FaultPlan::faultless()),
        (
            "every unsynced name lost",
            FaultPlan {
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
        ),
    ] {
        let mut h = harness();
        let vfs = lab_vfs(plan);
        let store = fault_store(&h, &vfs);
        let doc = h.document(
            INVOICE,
            HUMAN_UPLOAD,
            format!("INVOICE 991 (crash fixture: {what}) ")
                .repeat(150)
                .as_bytes(),
        );
        h.add_external_to(&store, &doc).expect("recorded");
        assert_eq!(
            vfs.pending_dirent_ops(),
            0,
            "{what}: nothing owes a sync once intake returns"
        );
        h.runtime.block_on(vfs.crash()).expect("crash");
        let reopened = fault_store(&h, &vfs);
        let read = h.fetch_from(&reopened, &doc.oid());
        eprintln!(
            "txf fence: {what} -> crash generation {}, read {:?}",
            vfs.generation(),
            read.as_ref().map(|d| d.as_ref().map(|d| d.bytes.len()))
        );
        assert_eq!(read, Ok(Some(doc)), "{what}");
    }
}

/// The planted negative: the same intake through a lab VFS whose directory
/// syncs lie. The names stay pending, the crash takes them, and the journal
/// row then names a blob that is gone: the read is FA-REF-116 (exit 5),
/// never a silent null. This is what the fence prevents, and proves the
/// crash test above can see an unfenced publication.
#[test]
fn a_lying_directory_sync_loses_the_blob_and_the_read_says_so() {
    use fgdb_sim::vfs::{FaultPlan, Trigger};
    let mut h = harness();
    let vfs = lab_vfs(FaultPlan {
        dirent_loss: Trigger::Always,
        dirent_lie: Trigger::Always,
        ..FaultPlan::faultless()
    });
    let store = fault_store(&h, &vfs);
    let doc = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        "INVOICE 992 (lying directory syncs) "
            .repeat(150)
            .as_bytes(),
    );
    h.add_external_to(&store, &doc)
        .expect("recorded: the lie reported success");
    assert!(
        vfs.pending_dirent_ops() > 0,
        "the lying syncs settled nothing"
    );
    h.runtime.block_on(vfs.crash()).expect("crash");
    let r = h
        .fetch_from(&fault_store(&h, &vfs), &doc.oid())
        .unwrap_err();
    eprintln!(
        "txf fence: lying directory syncs, then a crash -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-116", exit::FOUNDATION), "{r}");
}

/// Ordering, and the retry WhiteCreek 3459 named. A publication the lab VFS
/// refuses — the first write (ENOSPC) or the sync write-back (a zero space
/// budget) — never reaches the journal: intake is FA-REF-116 and nothing is
/// written. Then the retry, after a first put interrupted between creating
/// its shard and syncing it: it finds the shard present, fences it and the
/// established store anyway, and its blob survives a crash that loses every
/// unsynced name. Constructor-level ancestor recovery is exercised above.
#[test]
fn a_blob_not_made_durable_never_reaches_the_journal_and_a_retry_fences_the_chain() {
    use fgdb_sim::vfs::{FaultPlan, Trigger};
    for (what, plan) in [
        (
            "the first write refused",
            FaultPlan {
                write_enospc: Trigger::Always,
                ..FaultPlan::faultless()
            },
        ),
        (
            "the sync write-back refused",
            FaultPlan {
                space_budget: Some(0),
                ..FaultPlan::faultless()
            },
        ),
    ] {
        let mut h = harness();
        let store = fault_store(&h, &lab_vfs(plan));
        let doc = h.document(
            INVOICE,
            HUMAN_UPLOAD,
            format!("INVOICE 993 ({what}) ").repeat(150).as_bytes(),
        );
        let head = h.db.frontier().unwrap();
        let r = h.add_external_to(&store, &doc).unwrap_err();
        eprintln!("txf fence: {what} -> {} {}", r.code, r.message);
        assert_eq!(
            (r.code, r.exit),
            ("FA-REF-116", exit::FOUNDATION),
            "{what}: {r}"
        );
        assert_eq!(h.db.frontier().unwrap(), head, "{what}: nothing journaled");
        assert!(
            h.db.vertex(document_vid(&doc.oid())).unwrap().is_none(),
            "{what}: no row names the blob"
        );
    }

    let mut h = harness();
    let vfs = lab_vfs(FaultPlan {
        write_enospc: Trigger::At(1),
        dirent_loss: Trigger::Always,
        ..FaultPlan::faultless()
    });
    let store = fault_store(&h, &vfs);
    let doc = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        "INVOICE 994 (interrupted, then retried) "
            .repeat(150)
            .as_bytes(),
    );
    let r = h.add_external_to(&store, &doc).unwrap_err();
    assert_eq!(r.code, "FA-REF-116", "the interrupted first put: {r}");
    assert!(
        vfs.pending_dirent_ops() > 0,
        "the interrupted put left its directories unsynced"
    );
    h.add_external_to(&store, &doc).expect("the retry records");
    assert_eq!(
        vfs.pending_dirent_ops(),
        0,
        "the retry fenced every name the interrupted put left owing"
    );
    h.runtime.block_on(vfs.crash()).expect("crash");
    assert_eq!(
        h.fetch_from(&fault_store(&h, &vfs), &doc.oid()),
        Ok(Some(doc))
    );
}

/// The publication fence (WhiteCreek 3440/3445) on a root nested three
/// directories deep that does not exist yet: the anchor creates and fences
/// its chain, `put` creates and fences its shard, publishes under its own
/// staged name, and a second put of the same locator is harmless.
#[test]
fn a_blob_publishes_into_a_fresh_nested_root_and_republishes_harmlessly() {
    let h = harness();
    let store = blob_store(&h, "deep/nested/blobs");
    let bytes = b"BLOB (publication fixture)".to_vec();
    let locator = fa_journal::blob::locator_of(&[7; 32]);
    let ctx = h.ctx();
    h.runtime.block_on(async {
        store
            .put(&ctx.commit(), &locator, &bytes)
            .await
            .expect("published");
        store
            .put(&ctx.commit(), &locator, &bytes)
            .await
            .expect("republished");
        assert_eq!(
            store
                .get(&ctx.query(), &locator, bytes.len() as u64)
                .await
                .expect("read"),
            Some(bytes.clone())
        );
        let other = fa_journal::blob::locator_of(&[8; 32]);
        assert_eq!(
            store.get(&ctx.query(), &other, 64).await.expect("read"),
            None,
            "a blob never published reads as absent, not as an error"
        );
    });
}

/// A store over the host VFS at a relative root (WhiteCreek 3508): every
/// directory the publication fence syncs has a nonempty spelling. The host
/// VFS refuses a `..` component (asupersync `validate_safe_path`, at
/// rename), so the root must sit under the working directory, and changing
/// this process's working directory would race the other tests. The test
/// re-runs itself in a child process whose working directory is a fresh
/// temporary directory. The child opens `nested/store`, changes cwd, then
/// publishes; the parent reads the original absolute path, so a child that
/// ran nothing or a store that followed the changed cwd cannot pass.
#[test]
fn a_blob_publishes_through_a_relative_unix_root_without_changing_cwd() {
    const CHILD: &str = "FA_RELATIVE_BLOB_ROOT_CHILD";
    let locator = fa_journal::blob::locator_of(&[0x73; 32]);
    if std::env::var_os(CHILD).is_some() {
        let h = harness();
        let store = blob_store_in(&h, asupersync::fs::UnixVfs::new(), "nested/store");
        let later = std::env::current_dir().unwrap().join("later-cwd");
        std::fs::create_dir(&later).unwrap();
        std::env::set_current_dir(&later).unwrap();
        let ctx = h.ctx();
        h.runtime.block_on(async {
            store
                .put(&ctx.commit(), &locator, b"relative host blob")
                .await
                .expect("every directory sync uses a nonempty pathname");
            assert_eq!(
                store.get(&ctx.query(), &locator, 64).await.unwrap(),
                Some(b"relative host blob".to_vec())
            );
        });
        return;
    }
    let cwd = std::env::current_dir().unwrap();
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base =
        std::env::temp_dir().join(format!("fa-relative-blobs-{}-{suffix}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "a_blob_publishes_through_a_relative_unix_root_without_changing_cwd",
            "--exact",
        ])
        .env(CHILD, "1")
        .current_dir(&base)
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "the child failed:\n{}{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let published = base.join("nested/store").join(&locator[..2]).join(&locator);
    assert_eq!(
        std::fs::read(&published).expect("the child published under its relative root"),
        b"relative host blob"
    );
    assert!(base.join("later-cwd").is_dir());
    assert!(!base.join("later-cwd/nested").exists());
    assert_eq!(std::env::current_dir().unwrap(), cwd);
}

// ---------------------------------------------------------------------------
// Legal holds (fa-txf, plan §8.5, §14.6): a hold pins its subjects against
// erasure until a second, Human principal approves its release; it never
// pins the two-phase reservation sweep.
// ---------------------------------------------------------------------------

#[test]
fn a_legal_hold_pins_its_subjects_until_a_second_human_approves_its_release() {
    let mut h = harness();
    let order = h.document(INVOICE, HUMAN_UPLOAD, b"PRESERVATION ORDER 2026-17");
    h.add_document(&order).expect("admitted");
    let invoice = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 1717 (under hold)");
    h.add_document(&invoice).expect("admitted");
    let doc = document_vid(&invoice.oid());
    let entry = h
        .post(h.request(
            h.proposal(h.rent_legs(25), b"held-entry", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("posted")
        .entry_ref()
        .vid;
    let free = h
        .post(h.request(
            h.proposal(h.rent_legs(26), b"free-entry", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("posted")
        .entry_ref()
        .vid;
    let counsel = Capability::embedded(PRINCIPAL, &["hold"]).expect("hold");
    let eraser = Capability::embedded(PRINCIPAL, &["erase"]).expect("erase");

    let placed = h
        .place_hold(&counsel, vec![entry, doc], order.oid(), b"hold-1")
        .expect("placed");
    eprintln!(
        "txf hold: placed {:032x} over {} subjects at seq {}",
        placed.hold.0,
        placed.subjects.len(),
        placed.recorded_at.0
    );
    let mut both = vec![entry, doc];
    both.sort_by_key(|v| v.0);
    assert_eq!(placed.subjects, both, "the scope is canonical (ascending)");
    assert!(!placed.already_recorded);
    for s in &both {
        assert_eq!(h.holds_on(*s), vec![placed.hold]);
        assert!(
            h.db.edge(edge_id(relation::HOLDS, placed.hold, *s))
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(h.holds_on(free), Vec::<VId>::new());
    let read = read_legal_hold(&h.db, h.book.book_id, placed.hold)
        .unwrap()
        .expect("a placed hold");
    assert_eq!(
        (
            read.authority,
            read.issued_by,
            &read.subjects,
            read.released
        ),
        (order.oid(), PRINCIPAL, &both, None)
    );
    assert_eq!(read.placed_at, placed.recorded_at);

    // The same placement again is its recorded outcome; the key under other
    // content is an idempotency conflict.
    let again = h
        .place_hold(&counsel, vec![doc, entry], order.oid(), b"hold-1")
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!((again.hold, again.subjects), (placed.hold, both.clone()));
    let r = h
        .place_hold(&counsel, vec![entry], order.oid(), b"hold-1")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT), "{r}");

    // Erasure of a held subject is refused naming the hold (exit 7); of an
    // unheld one it is the registered absence; without `erase`, the
    // capability refuses before anything is read.
    let r = h.erase(&eraser, entry);
    eprintln!(
        "txf hold: erasure of a held entry -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-117", exit::SAFETY), "{r}");
    assert!(
        r.message.contains(&format!("{:032x}", placed.hold.0)),
        "{r}"
    );
    assert!(!r.fix.contains("fa "), "no verb exists to name: {}", r.fix);
    assert_eq!(h.erase(&eraser, doc).code, "FA-REF-117");
    let r = h.erase(&eraser, free);
    assert_eq!((r.code, r.exit), ("FA-REF-088", exit::REFUSAL), "{r}");
    assert_eq!(h.erase(&counsel, entry).code, "FA-REF-011");

    // A second hold over one subject: both active there, ascending.
    let second = h
        .place_hold(&counsel, vec![entry], order.oid(), b"hold-2")
        .expect("placed");
    let mut two = vec![placed.hold, second.hold];
    two.sort_by_key(|v| v.0);
    assert_eq!(h.holds_on(entry), two);
    assert_eq!(h.holds_on(doc), vec![placed.hold]);

    // Every placement law refuses, and nothing is written.
    // An Agent is refused on trunk before its ops are looked at.
    let agent = Capability::new(PRINCIPAL, Profile::Agent, &[Op::Post], VId(1)).expect("agent");
    let head = h.db.frontier().unwrap();
    let cases: Vec<(&str, &Capability, Vec<VId>, Oid, &str)> = vec![
        ("no subjects", &counsel, vec![], order.oid(), "FA-REF-100"),
        (
            "a repeated subject",
            &counsel,
            vec![entry, entry],
            order.oid(),
            "FA-REF-100",
        ),
        (
            "a subject the book does not hold",
            &counsel,
            vec![entry, VId(0xdead)],
            order.oid(),
            "FA-REF-141",
        ),
        (
            "a subject that is neither entry, document nor party",
            &counsel,
            vec![book_root()],
            order.oid(),
            "FA-REF-141",
        ),
        (
            "an authority the book does not hold",
            &counsel,
            vec![entry],
            Oid([9; 32]),
            "FA-REF-081",
        ),
        (
            "a capability without hold",
            &eraser,
            vec![entry],
            order.oid(),
            "FA-REF-011",
        ),
        (
            "an Agent on trunk",
            &agent,
            vec![entry],
            order.oid(),
            "FA-REF-013",
        ),
    ];
    for (i, (what, cap, subjects, authority, want)) in cases.into_iter().enumerate() {
        let key = format!("refused-{i}");
        let r = h
            .place_hold(cap, subjects, authority, key.as_bytes())
            .unwrap_err();
        eprintln!("txf hold: {what} -> {} {}", r.code, r.message);
        assert_eq!(r.code, want, "{what}: {r}");
        assert_eq!(h.db.frontier().unwrap(), head, "{what}: nothing written");
    }

    // Release: planned, approved by a Human other than its preparer.
    let plan = h
        .plan_hold_release(placed.hold, b"release-1")
        .expect("planned");
    assert_eq!((plan.hold, plan.authority), (placed.hold, order.oid()));
    let digest = plan.proposal_digest(&h.book).unwrap();
    let r = h.release_hold(&plan, &[]).unwrap_err();
    eprintln!(
        "txf hold: release without approval -> {} {}",
        r.code, r.message
    );
    assert_eq!(r.code, "FA-REF-012", "{r}");
    let own = h.approve_digest(PRINCIPAL, digest).expect("recorded");
    let r = h.release_hold(&plan, &[own]).unwrap_err();
    eprintln!(
        "txf hold: release approved by its preparer -> {} {}",
        r.code, r.message
    );
    assert_eq!(r.code, "FA-REF-008", "{r}");
    assert_eq!(h.holds_on(doc), vec![placed.hold], "nothing released");
    let approval = h
        .approve_digest(RELEASE_APPROVER, digest)
        .expect("recorded");
    let released = h.release_hold(&plan, &[approval]).expect("released");
    eprintln!(
        "txf hold: released {:032x} by {:032x} at seq {}",
        released.hold.0, released.release.0, released.recorded_at.0
    );
    assert!(!released.already_recorded);
    assert_eq!(
        released.release,
        fa_journal::legal_hold::release_vid(h.book.book_id, placed.hold)
    );
    assert_eq!(h.holds_on(doc), Vec::<VId>::new());
    assert_eq!(h.holds_on(entry), vec![second.hold]);
    assert_eq!(
        read_legal_hold(&h.db, h.book.book_id, placed.hold)
            .unwrap()
            .expect("still a hold")
            .released,
        Some((released.release, released.recorded_at))
    );
    // The document is no longer pinned; the entry still is, by the second hold.
    assert_eq!(h.erase(&eraser, doc).code, "FA-REF-088");
    let r = h.erase(&eraser, entry);
    assert_eq!(r.code, "FA-REF-117");
    assert!(
        r.message.contains(&format!("{:032x}", second.hold.0)),
        "{r}"
    );
    assert!(
        !r.message.contains(&format!("{:032x}", placed.hold.0)),
        "{r}"
    );

    // The same release again is its recorded outcome; another release of the
    // same hold, or a new plan for it, is refused.
    let again = h.release_hold(&plan, &[approval]).expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(again.release, released.release);
    let other = ReleasePlan {
        idempotency_key: b"release-2".to_vec(),
        ..plan.clone()
    };
    let r = h.release_hold(&other, &[approval]).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-118", exit::REFUSAL), "{r}");
    let r = h.plan_hold_release(placed.hold, b"release-3").unwrap_err();
    assert_eq!(r.code, "FA-REF-118", "{r}");
    // What is not a placed hold cannot be released.
    for (what, vid) in [("a posting entry", free), ("an unknown vid", VId(0xbeef))] {
        let r = h.plan_hold_release(vid, b"release-x").unwrap_err();
        eprintln!("txf hold: release of {what} -> {} {}", r.code, r.message);
        assert_eq!(r.code, "FA-REF-118", "{what}");
    }
    // A plan that names another authority is not this hold's, even approved.
    let forged = ReleasePlan {
        authority: invoice.oid(),
        ..h.plan_hold_release(second.hold, b"release-4")
            .expect("planned")
    };
    let digest = forged.proposal_digest(&h.book).unwrap();
    let approval = h
        .approve_digest(RELEASE_APPROVER, digest)
        .expect("recorded");
    let r = h.release_hold(&forged, &[approval]).unwrap_err();
    assert_eq!(r.code, "FA-REF-118", "{r}");
    assert_eq!(h.holds_on(entry), vec![second.hold]);

    // A revoked eraser is refused at the head (023) before the subject is
    // read, so it learns neither the hold nor the absence; before its
    // revocation the same token saw the hold, and a live token still does
    // (fa-bcd, CobaltGull 3429).
    let gone = Capability::embedded(VId(12), &["erase"]).expect("erase");
    assert_eq!(h.erase(&gone, entry).code, "FA-REF-117");
    h.revoke(&gone, 68);
    for subject in [entry, free] {
        let r = h.erase(&gone, subject);
        eprintln!("txf hold: a revoked eraser -> {} {}", r.code, r.message);
        assert_eq!(r.code, "FA-REF-023", "{r}");
        assert!(
            !r.message.contains(&format!("{:032x}", second.hold.0)),
            "{r}"
        );
    }
    assert_eq!(h.erase(&eraser, entry).code, "FA-REF-117");
}

/// A book-scope hold (plan §15.6, the receiver's pre-appointment trunk; fa-k07b)
/// pins every entry, document and party recorded at or before its sequence
/// and nothing recorded after it, through one book-level cell.
#[test]
fn a_book_scope_hold_pins_everything_recorded_through_its_sequence() {
    let mut h = harness();
    let order = h.document(INVOICE, HUMAN_UPLOAD, b"RECEIVERSHIP ORDER 2026-21");
    h.add_document(&order).expect("admitted");
    let invoice = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 2101 (pre-appointment)");
    h.add_document(&invoice).expect("admitted");
    let held_doc = document_vid(&invoice.oid());
    let held_entry = h
        .post(h.request(
            h.proposal(h.rent_legs(31), b"pre-appointment", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("posted")
        .entry_ref()
        .vid;
    let appointment = h.db.frontier().unwrap();
    let later_entry = h
        .post(h.request(
            h.proposal(h.rent_legs(32), b"post-appointment", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("posted")
        .entry_ref()
        .vid;
    let later = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 2102 (post-appointment)");
    h.add_document(&later).expect("admitted");
    let later_doc = document_vid(&later.oid());
    let counsel = Capability::embedded(PRINCIPAL, &["hold"]).expect("hold");
    let eraser = Capability::embedded(PRINCIPAL, &["erase"]).expect("erase");

    // Refused before anything is written: sequence 0, a sequence the book
    // has not recorded, and a capability without hold.
    let head = h.db.frontier().unwrap();
    let cases: Vec<(&str, &Capability, fgdb_types::CommitSeq, &str)> = vec![
        (
            "through sequence 0",
            &counsel,
            fgdb_types::CommitSeq(0),
            "FA-REF-100",
        ),
        (
            "through an unrecorded sequence",
            &counsel,
            fgdb_types::CommitSeq(head.0 + 5),
            "FA-REF-141",
        ),
        (
            "a capability without hold",
            &eraser,
            appointment,
            "FA-REF-011",
        ),
    ];
    for (i, (what, cap, through, want)) in cases.into_iter().enumerate() {
        let key = format!("book-refused-{i}");
        let r = h
            .place_reach(
                cap,
                HoldReach::Through(through),
                order.oid(),
                key.as_bytes(),
            )
            .unwrap_err();
        eprintln!("k07b book hold: {what} -> {} {}", r.code, r.message);
        assert_eq!(r.code, want, "{what}: {r}");
        assert_eq!(h.db.frontier().unwrap(), head, "{what}: nothing written");
    }

    let placed = h
        .place_reach(
            &counsel,
            HoldReach::Through(appointment),
            order.oid(),
            b"book-hold",
        )
        .expect("placed");
    eprintln!(
        "k07b book hold: placed {:032x} through seq {} at seq {}",
        placed.hold.0, appointment.0, placed.recorded_at.0
    );
    assert_eq!(
        (placed.subjects.clone(), placed.through),
        (Vec::new(), Some(appointment))
    );
    assert!(
        h.db.edge(edge_id(relation::HOLDS, placed.hold, book_root()))
            .unwrap()
            .is_some(),
        "the hold points at the book root"
    );
    // Everything recorded at or before the appointment is held, the
    // authority document included; nothing recorded after it is.
    for (what, subject) in [
        ("the pre-appointment entry", held_entry),
        ("the pre-appointment document", held_doc),
        ("the order", document_vid(&order.oid())),
    ] {
        assert_eq!(h.holds_on(subject), vec![placed.hold], "{what}");
    }
    for (what, subject) in [
        ("the post-appointment entry", later_entry),
        ("the post-appointment document", later_doc),
        ("the hold's own placement", placed.hold),
        ("the book root", book_root()),
    ] {
        assert_eq!(h.holds_on(subject), Vec::<VId>::new(), "{what}");
    }
    let r = h.erase(&eraser, held_entry);
    assert_eq!((r.code, r.exit), ("FA-REF-117", exit::SAFETY), "{r}");
    assert!(
        r.message.contains(&format!("{:032x}", placed.hold.0)),
        "{r}"
    );
    assert_eq!(h.erase(&eraser, held_doc).code, "FA-REF-117");
    assert_eq!(h.erase(&eraser, later_doc).code, "FA-REF-088");
    let read = read_legal_hold(&h.db, h.book.book_id, placed.hold)
        .unwrap()
        .expect("a placed hold");
    assert_eq!(
        (
            read.authority,
            read.through,
            read.subjects.len(),
            read.released
        ),
        (order.oid(), Some(appointment), 0, None)
    );

    // The same placement again is its recorded outcome.
    let again = h
        .place_reach(
            &counsel,
            HoldReach::Through(appointment),
            order.oid(),
            b"book-hold",
        )
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(
        (again.hold, again.through),
        (placed.hold, Some(appointment))
    );

    // Through the head: the head when placed, and the same request again is
    // that recorded hold however far the head has moved.
    let head = h.db.frontier().unwrap();
    let at_head = h
        .place_reach(&counsel, HoldReach::ThroughHead, order.oid(), b"head-hold")
        .expect("placed");
    assert_eq!(at_head.through, Some(head));
    assert_eq!(h.holds_on(later_doc), vec![at_head.hold]);
    let retried = h
        .place_reach(&counsel, HoldReach::ThroughHead, order.oid(), b"head-hold")
        .expect("recorded");
    assert!(retried.already_recorded);
    assert_eq!((retried.hold, retried.through), (at_head.hold, Some(head)));
    let mut covering = vec![placed.hold, at_head.hold];
    covering.sort_by_key(|v| v.0);
    assert_eq!(h.holds_on(held_doc), covering);
    let plan = h
        .plan_hold_release(at_head.hold, b"head-release")
        .expect("planned");
    let digest = plan.proposal_digest(&h.book).unwrap();
    let approval = h
        .approve_digest(RELEASE_APPROVER, digest)
        .expect("recorded");
    h.release_hold(&plan, &[approval]).expect("released");
    assert_eq!(h.holds_on(later_doc), Vec::<VId>::new());
    assert_eq!(h.holds_on(held_doc), vec![placed.hold]);

    // A subject hold on a covered entry stands beside the book hold.
    let named = h
        .place_hold(&counsel, vec![held_entry], order.oid(), b"named-hold")
        .expect("placed");
    let mut both = vec![placed.hold, named.hold];
    both.sort_by_key(|v| v.0);
    assert_eq!(h.holds_on(held_entry), both);

    // Releasing the book hold, approved by a second Human, unpins what only
    // it held.
    let plan = h
        .plan_hold_release(placed.hold, b"book-release")
        .expect("planned");
    let digest = plan.proposal_digest(&h.book).unwrap();
    let approval = h
        .approve_digest(RELEASE_APPROVER, digest)
        .expect("recorded");
    let released = h.release_hold(&plan, &[approval]).expect("released");
    eprintln!(
        "k07b book hold: released {:032x} at seq {}",
        released.hold.0, released.recorded_at.0
    );
    assert_eq!(h.holds_on(held_doc), Vec::<VId>::new());
    assert_eq!(h.holds_on(held_entry), vec![named.hold]);
    assert_eq!(h.erase(&eraser, held_doc).code, "FA-REF-088");
    assert_eq!(h.erase(&eraser, held_entry).code, "FA-REF-117");
}

/// Ruling 3251: a hold pins the record, never the reservation. A Pending
/// under hold still expires at its deadline, and the hold still stands on it.
#[test]
fn a_held_pending_still_expires_at_its_deadline() {
    let mut h = harness();
    let order = h.document(INVOICE, HUMAN_UPLOAD, b"PRESERVATION ORDER 2026-18");
    h.add_document(&order).expect("admitted");
    h.tick(1_000, b"tick-1", 63);
    let mut timed = h.pending(h.rent_legs(10), b"timed-held");
    timed.pending = Some(Pending {
        timeout_ns: Some(10),
        resolution_of: None,
        disposition: None,
    });
    let pending = h
        .post(h.request(timed, &["post"]))
        .expect("admitted")
        .entry_ref();
    let counsel = Capability::embedded(PRINCIPAL, &["hold"]).expect("hold");
    let placed = h
        .place_hold(&counsel, vec![pending.vid], order.oid(), b"hold-pending")
        .expect("placed");
    h.tick(1_020, b"tick-2", 64);
    let swept = h.sweep_expiry();
    let expired: Vec<(EntryRef, EntryRef)> = swept
        .expiry
        .iter()
        .flat_map(|b| b.expired.iter().cloned())
        .collect();
    eprintln!(
        "txf hold: the sweep expired {} held Pending(s)",
        expired.len()
    );
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].0, pending);
    assert_eq!(expired[0].1.vid, resolution_vid(pending.vid));
    assert!(h.db.vertex(resolution_vid(pending.vid)).unwrap().is_some());
    let (resolution, born) = read_entry(&h.db, expired[0].1.vid).unwrap().unwrap();
    let claim =
        h.db.vertex(fa_model::intent_outcome_vid(
            h.book.book_id,
            &resolution.proposal.principal_ref.0.to_le_bytes(),
            &resolution.proposal.idempotency_key,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        claim.created_at, born,
        "automatic expiry reserves its key atomically"
    );
    assert_eq!(
        fa_journal::rows::prop(&claim, property::TARGET_REF),
        Some(&CanonicalScalar::bytes(expired[0].1.vid.0.to_le_bytes().to_vec()).unwrap())
    );
    // The record is still preserved: the hold stands, erasure is refused.
    assert_eq!(h.holds_on(pending.vid), vec![placed.hold]);
    let eraser = Capability::embedded(PRINCIPAL, &["erase"]).expect("erase");
    assert_eq!(h.erase(&eraser, pending.vid).code, "FA-REF-117");
}

#[test]
fn full_sweep_preserves_hold_and_reversal_batches_at_executor_expiry() {
    let mut h = harness_configured(Vec::new(), Some(TimeZonePolicy::Utc), None);
    h.transition(&h.april.clone(), PeriodTransition::Open, b"open-april")
        .unwrap();
    let march = DateDay::from_ymd(2026, 3, 15).unwrap();
    let april = DateDay::from_ymd(2026, 4, 1).unwrap();
    let ns = |day: DateDay| u64::try_from(day.0).unwrap() * 86_400_000_000_000;
    h.tick(ns(march), b"sweep-anchor", 63);
    let holds = [b"hold-1", b"hold-2"].map(|key| {
        let mut timed = h.pending(h.rent_legs(10), key);
        timed.pending.as_mut().unwrap().timeout_ns = Some(10);
        h.post(h.request(timed, &["post"])).unwrap().entry_ref()
    });
    let targets = [b"accrual-1", b"accrual-2"].map(|key| {
        let proposal = with_auto_reverse(
            h.proposal(h.rent_legs(10), key, EntryClass::ADJUSTING),
            april,
        );
        h.post(h.request(proposal, &["post"])).unwrap().entry_ref()
    });
    h.tick(ns(april), b"sweep-due", 64);
    let system = fa_journal::rows::system_principal(h.book.book_id);
    let executor = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();

    for (index, max_batch) in [1, 16, 1].into_iter().enumerate() {
        let stop_at = fgdb_types::CommitSeq(h.db.frontier().unwrap().0 + 1);
        let expiring = executor.clone().expiring_at(stop_at);
        let swept = h.sweep_timed(expiring.clone(), max_batch).unwrap();
        assert_eq!(h.db.frontier().unwrap(), stop_at);
        assert_eq!(
            swept.stopped.as_ref().unwrap().code,
            fa_policy::denial::code::EXPIRED
        );
        if index < holds.len() {
            let [batch] = swept.expiry.as_slice() else {
                panic!("expected one expiry batch: {swept:?}");
            };
            assert_eq!(batch.expired.len(), 1);
            assert_eq!(batch.expired[0].0, holds[index]);
            assert_eq!(batch.remaining_due, holds.len() - index - 1);
            assert!(swept.reversals.is_empty());
        } else {
            assert!(swept.expiry.is_empty());
            let [batch] = swept.reversals.as_slice() else {
                panic!("expected one scheduled reversal batch: {swept:?}");
            };
            assert_eq!(batch.minted.len(), 1);
            assert_eq!(batch.minted[0].0, targets[0]);
            assert_eq!(batch.remaining, 1);
        }
        assert!(swept.recurring.is_empty());
        assert_eq!(
            h.sweep_timed(expiring, max_batch).unwrap_err().code,
            fa_policy::denial::code::EXPIRED
        );
        assert_eq!(h.db.frontier().unwrap(), stop_at);
    }

    let swept = h.sweep_timed(executor.clone(), 16).unwrap();
    assert!(swept.stopped.is_none());
    assert!(swept.expiry.is_empty());
    let [batch] = swept.reversals.as_slice() else {
        panic!("expected one remaining scheduled reversal: {swept:?}");
    };
    assert_eq!(batch.minted.len(), 1);
    assert_eq!(batch.minted[0].0, targets[1]);
    assert_eq!(batch.remaining, 0);
    let head = h.db.frontier().unwrap();
    assert_eq!(h.sweep_timed(executor, 16).unwrap(), Swept::default());
    assert_eq!(h.db.frontier().unwrap(), head);
}
