//! Raw migration chunks stay queryable, but their accounting lineage becomes
//! visible only at Finalize. Historical certificates retain that distinction.

use super::tests::Fixture;
use crate::query::{CertifiedQuery, QueryCell, QueryCertificate, QueryRows};
use crate::signed_approval::ApproveWithKey;
use fa_journal::{
    Capability, Document, PostRequest, RunBody, RunControlRequest, RunMode, TrialBalanceLine,
};
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EntryRef, PeriodRef, account_vid,
};
use fa_time::{DateDay, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

const PRINCIPAL: VId = VId(7);

fn cap(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).unwrap()
}

fn approvals(f: &mut Fixture, proposal: &EntryPayload) -> Vec<ApprovalRef> {
    let digest = proposal.proposal_digest().unwrap();
    [VId(8), VId(9)]
        .into_iter()
        .map(|principal| {
            f.book
                .approve_with_key(
                    Capability::embedded(principal, &["approve"]).unwrap(),
                    digest,
                )
                .unwrap()
                .unwrap()
                .approval()
        })
        .collect()
}

fn stage(f: &mut Fixture) -> (RunBody, EntryRef, CommitSeq) {
    let closer = cap(&["close"]);
    for (index, transition) in [
        PeriodTransition::Open,
        PeriodTransition::SoftClose,
        PeriodTransition::Close,
    ]
    .into_iter()
    .enumerate()
    {
        f.book
            .transition_period(
                "FY2026-OPEN",
                transition,
                PRINCIPAL,
                1,
                format!("lineage-opening-{index}").as_bytes(),
                &closer,
            )
            .unwrap()
            .unwrap();
    }
    let lock = f
        .book
        .plan_transition(
            &closer,
            "FY2026-OPEN",
            PeriodTransition::Lock,
            PRINCIPAL,
            1,
            b"lineage-opening-lock",
        )
        .unwrap()
        .unwrap();
    let digest = f.book.plan_digest(&lock).unwrap().unwrap();
    let approval = f
        .book
        .approve_with_key(Capability::embedded(VId(8), &["approve"]).unwrap(), digest)
        .unwrap()
        .unwrap()
        .approval();
    f.book
        .transition_planned(&lock, PeriodTransition::Lock, &closer, &[approval])
        .unwrap()
        .unwrap();

    let document = Document {
        book_id: f.book.context().book_id,
        kind: 18,
        mime: "text/csv".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"account,USD debit balance\nar,2500\nsales,-2500\n".to_vec(),
    };
    f.book.add_document(&document).unwrap().unwrap();
    let body = RunBody {
        book_id: f.book.context().book_id,
        run_key: "lineage-opening".into(),
        source_system: "legacy-lineage".into(),
        mode: RunMode::OpeningOnly,
        trial_balance: document.oid(),
        opening_date: DateDay::parse("2026-01-01").unwrap(),
        lines: [("ar", 2_500), ("sales", -2_500)]
            .into_iter()
            .map(|(account, mantissa)| TrialBalanceLine {
                account_code: account.into(),
                unit: f.usd,
                mantissa,
            })
            .collect(),
        periods: Vec::new(),
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    let proposal = f
        .book
        .open_migration_proposal(
            PRINCIPAL,
            &body,
            vec![document.evidence_ref(1)],
            b"lineage-run-open",
            f.book.seal_text("Open the lineage migration").unwrap(),
        )
        .unwrap();
    f.book
        .open_migration_run(
            &body,
            RunControlRequest {
                proposal,
                capability: cap(&["post", "migrate"]),
                approvals: Vec::new(),
            },
        )
        .unwrap()
        .unwrap();

    let mut proposal = f.proposal("lineage-chunk", "2026-01-01", f.usd, "ar", "sales", 2_500);
    proposal.class = EntryClass::MIGRATION;
    proposal.effective_period = Some(PeriodRef {
        calendar: f.book.context().calendar.id.clone(),
        code: "FY2026-OPEN".into(),
    });
    proposal.origin = EntryOrigin::Migration {
        run_ref: body.vid(),
        source_system: body.source_system.clone(),
        source_id: f.book.seal_text("legacy-lineage-chunk").unwrap(),
        source_recorded_at_ns: None,
        source_entered_by: None,
        source_approved_by: None,
        batch_oid: body.trial_balance,
    };
    proposal.evidence = vec![document.evidence_ref(1)];
    let approvals = approvals(f, &proposal);
    let entry = f
        .book
        .post(PostRequest {
            proposal,
            capability: cap(&["post", "migrate"]),
            approvals,
            plan_certificate: None,
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    (body, entry, f.book.head(&cap(&["read"])).unwrap().unwrap())
}

fn finish(f: &mut Fixture, body: &RunBody, kind: u8) -> CommitSeq {
    let mig_cap = fa_policy::Capability::embedded(PRINCIPAL, &["read", "migrate"]).unwrap();
    let proposal = f
        .book
        .plan_migration_transition(
            &mig_cap,
            body.vid(),
            kind,
            PRINCIPAL,
            b"lineage-run-terminal",
            f.book.seal_text("Resolve the lineage migration").unwrap(),
        )
        .unwrap()
        .unwrap();
    let approvals = if kind == fa_journal::migration::kind::FINALIZE {
        approvals(f, &proposal)
    } else {
        Vec::new()
    };
    f.book
        .transition_migration_run(RunControlRequest {
            proposal,
            capability: cap(&["post", "migrate"]),
            approvals,
        })
        .unwrap()
        .unwrap()
        .recorded_at
}

fn statement(seq: CommitSeq) -> String {
    format!(
        "MATCH (e:Entry) WHERE e.class = {} CALL fa.lineage_net(e) YIELD net_legs RETURN e AS entry, net_legs FOR PERIOD 'FY2026-OPEN' EFFECTIVE AT '2026-01-01' AS KNOWN AT {}",
        EntryClass::MIGRATION.0,
        seq.0,
    )
}

fn query(f: &Fixture, seq: CommitSeq) -> QueryRows {
    let fa_query::Selection::Native(native) = fa_query::rewrite(&statement(seq)).unwrap().selection
    else {
        panic!("native lineage pipeline");
    };
    f.book
        .query_native_for(
            PRINCIPAL,
            &cap(&["read"]),
            &native,
            seq,
            Some("FY2026-OPEN"),
        )
        .unwrap()
        .unwrap()
}

fn certify(f: &Fixture, seq: CommitSeq) -> CertifiedQuery {
    f.book
        .certify_query(PRINCIPAL, &cap(&["read", "produce"]), &statement(seq))
        .unwrap()
        .unwrap()
}

fn assert_replays(f: &Fixture, certified: &CertifiedQuery) {
    assert_eq!(
        certified.certificate.format(),
        crate::query::QUERY_CERTIFICATE_FORMAT_V2
    );
    assert!(certified.certificate.pipeline_source().is_some());
    assert!(certified.certificate.parameters_digest().is_some());
    let bytes = certified.certificate.canonical_bytes().unwrap();
    let decoded = QueryCertificate::decode(&bytes).unwrap();
    assert_eq!(decoded.canonical_bytes().unwrap(), bytes);
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &decoded)
            .unwrap()
            .unwrap(),
        certified.rows
    );
}

fn assert_null(rows: &QueryRows, entry: EntryRef) {
    assert_eq!(rows.columns, ["entry", "net_legs"]);
    assert_eq!(
        rows.rows,
        [vec![QueryCell::Vertex(entry.vid), QueryCell::Null]]
    );
}

fn assert_live(f: &Fixture, rows: &QueryRows, entry: EntryRef) {
    assert_eq!(rows.columns, ["entry", "net_legs"]);
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.rows[0][0], QueryCell::Vertex(entry.vid));
    let QueryCell::List(positions) = &rows.rows[0][1] else {
        panic!("a visible migration yields exact lineage positions");
    };
    assert_eq!(positions.len(), 2);
    for position in positions {
        let QueryCell::Map(fields) = position else {
            panic!("a position names its account, unit, dimensions and amounts");
        };
        assert_eq!(fields.len(), 6);
        let field = |name: &str| {
            fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
                .unwrap()
        };
        let (debits, credits, net) = if field("account")
            == &QueryCell::Vertex(account_vid(f.book.context().book_id, "ar"))
        {
            ("25.00 USD", "0.00 USD", "25.00 USD")
        } else {
            assert_eq!(
                field("account"),
                &QueryCell::Vertex(account_vid(f.book.context().book_id, "sales"))
            );
            ("0.00 USD", "25.00 USD", "-25.00 USD")
        };
        assert_eq!(field("unit_id"), &QueryCell::Int(i128::from(f.usd.0)));
        assert_eq!(field("dimensions"), &QueryCell::List(Vec::new()));
        assert_eq!(field("debits"), &QueryCell::Text(debits.into()));
        assert_eq!(field("credits"), &QueryCell::Text(credits.into()));
        assert_eq!(field("net"), &QueryCell::Text(net.into()));
    }
}

#[test]
fn lineage_migration_finalize_preserves_staged_history_and_replays_both_certificates() {
    let mut f = Fixture::new();
    let (body, entry, staged) = stage(&mut f);
    let raw = query(&f, staged);
    let read_cap = fa_policy::Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    assert_null(&raw, entry);
    assert!(
        f.book
            .explain_entry_lineage(&read_cap, entry.vid, Some(staged))
            .unwrap()
            .unwrap()
            .is_none()
    );
    let before = certify(&f, staged);
    assert_eq!(before.rows, raw);

    let finalized = finish(&mut f, &body, fa_journal::migration::kind::FINALIZE);
    assert!(finalized > staged);
    let live = query(&f, finalized);
    assert_live(&f, &live, entry);
    let explained = f
        .book
        .explain_entry_lineage(&read_cap, entry.vid, Some(finalized))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(explained.root_vid, entry.vid);
    assert_eq!(explained.known_at, Some(finalized));
    assert_eq!(explained.entries.len(), 1);
    assert_eq!(explained.net_positions.len(), 2);
    assert_eq!(
        explained
            .net_positions
            .iter()
            .map(|position| position.net_debit)
            .sum::<i128>(),
        0
    );
    assert!(
        explained
            .net_positions
            .iter()
            .any(
                |position| position.account_ref == account_vid(body.book_id, "ar")
                    && position.net_debit == 2_500
            )
    );
    let after = certify(&f, finalized);
    assert_eq!(after.rows, live);

    assert_eq!(query(&f, staged), raw);
    assert!(
        f.book
            .explain_entry_lineage(&read_cap, entry.vid, Some(staged))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_replays(&f, &before);
    assert_replays(&f, &after);
    assert_eq!(
        f.book.head(&cap(&["read"])).unwrap().unwrap(),
        finalized,
        "historical reads never publish"
    );
}

#[test]
fn abandoned_migration_lineage_stays_null_and_replays_before_and_after_abandonment() {
    let mut f = Fixture::new();
    let (body, entry, staged) = stage(&mut f);
    let before = certify(&f, staged);
    assert_null(&before.rows, entry);
    let abandoned = finish(&mut f, &body, fa_journal::migration::kind::ABANDON);
    assert!(abandoned > staged);
    let raw = query(&f, abandoned);
    let read_cap = fa_policy::Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    assert_null(&raw, entry);
    assert!(
        f.book
            .explain_entry_lineage(&read_cap, entry.vid, Some(abandoned))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(
        f.book
            .explain_entry_lineage(&read_cap, entry.vid, Some(staged))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(query(&f, staged), before.rows);
    let after = certify(&f, abandoned);
    assert_eq!(after.rows, raw);
    assert_replays(&f, &before);
    assert_replays(&f, &after);
    assert_eq!(
        f.book.head(&cap(&["read"])).unwrap().unwrap(),
        abandoned,
        "abandoned chunks remain append-only"
    );
}
