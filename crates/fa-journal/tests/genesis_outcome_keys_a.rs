//! Genesis outcome-key, chart/draft/engagement/import/recovery, and entry-storage tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use harness::*;

#[path = "genesis/chart_outcome_keys.rs"]
mod chart_outcome_keys;
#[path = "genesis/draft_outcome_keys.rs"]
mod draft_outcome_keys;
#[path = "genesis/engagement_outcome_keys.rs"]
mod engagement_outcome_keys;
#[path = "genesis/entry_storage.rs"]
mod entry_storage_tests;
#[path = "genesis/import_outcome_keys.rs"]
mod import_outcome_keys;
#[path = "genesis/outcome_batch_integrity.rs"]
mod outcome_batch_integrity_tests;
#[path = "genesis/outcome_keys.rs"]
mod outcome_key_tests;
#[path = "genesis/outcome_recovery.rs"]
mod outcome_recovery_tests;

/// fa-r8zg.38: two simultaneous transactions from different principals claiming
/// the same document number (Plain, InAdditionTo or AfterReversal)
/// conflict atomically via First-Committer-Wins in both commit orders so
/// exactly one commits and `verify_document_claims` matches the journal refold.
#[test]
fn simultaneous_posts_of_one_document_commit_exactly_one() {
    use fa_journal::outcome::document_claim::{read_claim_state, verify_document_claims};
    use fa_journal::refusal::exit;
    use fa_model::{DocumentClaimExtension, DocumentIdentity, DocumentKind, DocumentPlaceAction};

    const ALICE: VId = PRINCIPAL;
    const BOB: VId = VId(8);

    let make_req = |h: &Harness,
                    who: VId,
                    key: &[u8],
                    cents: i128,
                    claim: DocumentClaimExtension|
     -> PostRequest {
        let mut p = h.proposal(h.rent_legs(cents), key, EntryClass::ORIGINAL);
        p.principal_ref = who;
        p.set_document_claim(&claim).expect("attach document claim");
        PostRequest {
            proposal: p,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(who, &["post", "read"]).expect("cap"),
        }
    };

    // 1. Concurrent Plain posts of the same invoice number (normalized: "INV-7" vs "  inv-7 ").
    for alice_first in [true, false] {
        let mut h = harness();
        let id_alice = DocumentIdentity::Numbered {
            kind: DocumentKind::Invoice,
            legal_entity: None,
            party: None,
            raw_number: "INV-7".into(),
        };
        let id_bob = DocumentIdentity::Numbered {
            kind: DocumentKind::Invoice,
            legal_entity: None,
            party: None,
            raw_number: "  inv-7 ".into(),
        };
        let req_a = make_req(
            &h,
            ALICE,
            b"race-plain-alice",
            10_000,
            DocumentClaimExtension {
                identity: id_alice.clone(),
                action: DocumentPlaceAction::Plain,
                duplicate_reason: None,
            },
        );
        let req_b = make_req(
            &h,
            BOB,
            b"race-plain-bob",
            10_000,
            DocumentClaimExtension {
                identity: id_bob,
                action: DocumentPlaceAction::Plain,
                duplicate_reason: None,
            },
        );
        let cx = h.ctx();
        let PostPreparation::Ready(prep_a) = prepare_post(&mut h.db, &cx, &h.book, req_a)
            .expect("kernel")
            .expect("alice prepared")
        else {
            panic!("alice must prepare fresh");
        };
        let PostPreparation::Ready(prep_b) = prepare_post(&mut h.db, &cx, &h.book, req_b)
            .expect("kernel")
            .expect("bob prepared")
        else {
            panic!("bob must prepare fresh");
        };
        assert_eq!(prep_a.basis(), prep_b.basis());
        let (first, second) = if alice_first {
            (prep_a, prep_b)
        } else {
            (prep_b, prep_a)
        };
        let won = h
            .runtime
            .block_on(first.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect("first committer must win");
        let winner_vertices = h.db.vertices().expect("vertices");
        let lost = h
            .runtime
            .block_on(second.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect_err("second simultaneous committer must lose");
        assert_eq!(lost.exit, exit::CONFLICT, "{lost:?}");
        assert_eq!(h.db.vertices().expect("vertices"), winner_vertices);

        let head = h.db.frontier().expect("frontier");
        let state = read_claim_state(&h.db, &h.book, &id_alice, head)
            .expect("read claim")
            .expect("claim exists");
        assert_eq!(state.places.len(), 1);
        assert_eq!(state.live_entries(), vec![won.entry_ref()]);
        let verified = verify_document_claims(&h.db, &cx, &h.book, head).expect("verify claims");
        assert_eq!(verified.claims_verified, 1);
        assert_eq!(verified.total_places, 1);
        assert_eq!(verified.total_live_entries, 1);
    }

    // 2. Concurrent InAdditionTo following the same live place: exactly one commits.
    for alice_first in [true, false] {
        let mut h = harness();
        let id = DocumentIdentity::Numbered {
            kind: DocumentKind::Payment,
            legal_entity: None,
            party: None,
            raw_number: "PAY-77".into(),
        };
        let first_req = make_req(
            &h,
            ALICE,
            b"bill-first",
            5_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::Plain,
                duplicate_reason: None,
            },
        );
        let first_ref = h.post(first_req).expect("first bill").entry_ref();
        let req_a = make_req(
            &h,
            ALICE,
            b"follow-alice",
            6_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::InAdditionTo { target: first_ref },
                duplicate_reason: None,
            },
        );
        let req_b = make_req(
            &h,
            BOB,
            b"follow-bob",
            6_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::InAdditionTo { target: first_ref },
                duplicate_reason: None,
            },
        );
        let cx = h.ctx();
        let PostPreparation::Ready(prep_a) = prepare_post(&mut h.db, &cx, &h.book, req_a)
            .expect("kernel")
            .expect("alice follow")
        else {
            panic!("alice follow fresh");
        };
        let PostPreparation::Ready(prep_b) = prepare_post(&mut h.db, &cx, &h.book, req_b)
            .expect("kernel")
            .expect("bob follow")
        else {
            panic!("bob follow fresh");
        };
        let (first, second) = if alice_first {
            (prep_a, prep_b)
        } else {
            (prep_b, prep_a)
        };
        h.runtime
            .block_on(first.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect("first follow wins");
        let lost = h
            .runtime
            .block_on(second.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect_err("second simultaneous follow must lose");
        assert_eq!(lost.exit, exit::CONFLICT, "{lost:?}");
        let head = h.db.frontier().expect("frontier");
        let verified = verify_document_claims(&h.db, &cx, &h.book, head).expect("verify");
        assert_eq!(verified.total_places, 2);
        assert_eq!(verified.total_live_entries, 2);
    }

    // 3. Concurrent AfterReversal refilling the same emptied place: exactly one commits.
    for alice_first in [true, false] {
        let mut h = harness();
        let id = DocumentIdentity::Numbered {
            kind: DocumentKind::CustomerCredit,
            legal_entity: None,
            party: None,
            raw_number: "CN-7".into(),
        };
        let first_req = make_req(
            &h,
            ALICE,
            b"credit-orig",
            8_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::Plain,
                duplicate_reason: None,
            },
        );
        let orig_ref = h.post(first_req).expect("first credit note").entry_ref();
        let rev = h.reversal_of_entry(orig_ref, b"credit-rev");
        let rev_ref = h
            .post(h.request(rev, &["post", "read"]))
            .expect("rev")
            .entry_ref();
        let req_a = make_req(
            &h,
            ALICE,
            b"refill-alice",
            9_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::AfterReversal { reversal: rev_ref },
                duplicate_reason: None,
            },
        );
        let req_b = make_req(
            &h,
            BOB,
            b"refill-bob",
            9_000,
            DocumentClaimExtension {
                identity: id.clone(),
                action: DocumentPlaceAction::AfterReversal { reversal: rev_ref },
                duplicate_reason: None,
            },
        );
        let cx = h.ctx();
        let PostPreparation::Ready(prep_a) = prepare_post(&mut h.db, &cx, &h.book, req_a)
            .expect("kernel")
            .expect("alice refill")
        else {
            panic!("alice refill fresh");
        };
        let PostPreparation::Ready(prep_b) = prepare_post(&mut h.db, &cx, &h.book, req_b)
            .expect("kernel")
            .expect("bob refill")
        else {
            panic!("bob refill fresh");
        };
        let (first, second) = if alice_first {
            (prep_a, prep_b)
        } else {
            (prep_b, prep_a)
        };
        h.runtime
            .block_on(first.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect("first refill wins");
        let lost = h
            .runtime
            .block_on(second.commit(&mut h.db, &cx))
            .expect("kernel")
            .expect_err("second simultaneous refill must lose");
        assert_eq!(lost.exit, exit::CONFLICT, "{lost:?}");
        let head = h.db.frontier().expect("frontier");
        let verified = verify_document_claims(&h.db, &cx, &h.book, head).expect("verify");
        assert_eq!(verified.total_places, 1);
        assert_eq!(verified.total_live_entries, 1);
    }
}
