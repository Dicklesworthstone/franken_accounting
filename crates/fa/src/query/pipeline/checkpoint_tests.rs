//! A checkpoint retires the resident delta window, not immutable snapshot
//! versions. Metadata authenticates original Entry births by point reads and
//! therefore needs no extra whole-history hydration API on a cold reopen.

use super::*;

fn directory() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    loop {
        let path = std::env::temp_dir().join(format!(
            "fa-query-metadata-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create {}: {error}", path.display()),
        }
    }
}

#[test]
fn lineage_metadata_checkpoint_reopen_preserves_original_births_and_historical_replay() {
    let directory = directory();
    let mut f = Fixture::in_directory(&directory);
    let original = f.proposal(
        "checkpoint-invoice",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    );
    let target = f.post(original.clone());
    let mut reversal = original;
    reversal.class = EntryClass::REVERSAL;
    reversal.effective_date = day("2026-03-02");
    reversal.idempotency_key = b"checkpoint-reversal".to_vec();
    reversal.supersession = vec![Supersession {
        target,
        kind: SupersessionKind::Reverses,
        reason_code: 4,
    }];
    for leg in &mut reversal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
    let correction = f.post(reversal);
    let selected = f.book.head().unwrap();
    let statement = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses', reason_code:4}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.kind AS kind, s.reason_code AS reason, net_legs FOR PERIOD 'FY2026-P03'";
    let pinned = f
        .book
        .certify_query(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &format!("{statement} AS KNOWN AT {}", selected.0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(pinned.rows.rows.len(), 1);
    assert_eq!(
        pinned.rows.rows[0][..4],
        [
            QueryCell::Vertex(target.vid),
            QueryCell::Vertex(correction.vid),
            QueryCell::Text("Reverses".into()),
            QueryCell::Int(4),
        ],
    );
    let certificate =
        QueryCertificate::decode(&pinned.certificate.canonical_bytes().unwrap()).unwrap();
    f.post(f.proposal(
        "later-unrelated-entry",
        "2026-03-03",
        f.usd,
        "cash",
        "sales",
        500,
    ));
    let head = f.book.head().unwrap();
    assert!(head > selected);
    let warm = f.lineage(statement, head);
    f.book.compact_storage().unwrap();
    assert_eq!(f.book.head().unwrap(), head);
    drop(f);

    let cold = Book::open_dir(
        &directory,
        BookKeys::for_development(0x95),
        Entropy::deterministic(150),
    )
    .unwrap();
    assert_eq!(cold.head().unwrap(), head);
    let full_reader = cap(&["read"]);
    assert!(
        !cold
            .has_delta_since(&full_reader, CommitSeq(0))
            .unwrap()
            .unwrap()
    );
    let profiled = fa_query::rewrite(statement).unwrap();
    let fa_query::Selection::Native(native) = profiled.selection else {
        panic!("native metadata query");
    };
    let bounded = cap(&["read"]).known_at_most(selected);
    for denied in [
        bounded.clone(),
        cap(&["read"]).for_accounts(&["ar"]).unwrap(),
    ] {
        let refusal = cold
            .query_native_for(
                PRINCIPAL,
                &denied,
                &native,
                head,
                profiled.period.as_deref(),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, "FA-REF-011");
        assert!(
            !cold
                .has_delta_since(&full_reader, CommitSeq(0))
                .unwrap()
                .unwrap()
        );
    }
    let rows = cold
        .query_native_for(
            PRINCIPAL,
            &cap(&["read"]),
            &native,
            head,
            profiled.period.as_deref(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        rows.canonical_bytes().unwrap(),
        warm.canonical_bytes().unwrap()
    );
    let head_certificate = cold
        .certify_query(PRINCIPAL, &cap(&["read", "produce"]), statement)
        .unwrap()
        .unwrap();
    assert_eq!(head_certificate.rows, warm);
    let historical = cold
        .query_native_for(
            PRINCIPAL,
            &bounded,
            &native,
            selected,
            profiled.period.as_deref(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(historical.rows, pinned.rows.rows);
    assert_eq!(
        cold.replay_query(PRINCIPAL, &bounded, &certificate)
            .unwrap()
            .unwrap(),
        pinned.rows,
    );
    assert_eq!(
        cold.replay_query(PRINCIPAL, &cap(&["read"]), &head_certificate.certificate)
            .unwrap()
            .unwrap(),
        warm,
    );
    assert_eq!(cold.head().unwrap(), head);
    assert!(
        !cold
            .has_delta_since(&full_reader, CommitSeq(0))
            .unwrap()
            .unwrap(),
        "original-birth point reads and replay do not hydrate the retired delta window",
    );
}
