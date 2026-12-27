//! Shared in-memory substrate harness, corpus builder, and snapshot helpers
//! for the split `fa-lantern` integration test binaries (`fa-r8zg.5` Wave 5).
#![allow(dead_code, unused_imports)]

pub(crate) use std::collections::{BTreeMap, BTreeSet};

pub(crate) use asupersync::runtime::{Runtime, RuntimeBuilder};
pub(crate) use asupersync::{Budget, Cx};
pub(crate) use fa_journal::evidence::{Document, add_document};
pub(crate) use fa_journal::policy::{ApprovalRequest, Approved};
pub(crate) use fa_journal::post::read_entry;
pub(crate) use fa_journal::*;
pub(crate) use fa_lantern::aging::OpenItemsAging;
pub(crate) use fa_lantern::cutoff::PeriodBoundary;
pub(crate) use fa_lantern::digits::FirstDigit;
pub(crate) use fa_lantern::duplicates::{Near, SameSameDifferent, SameSameSame};
pub(crate) use fa_lantern::graph::{RoundTrips, Structuring};
pub(crate) use fa_lantern::jet::{
    PeriodEndTiming, PostClosing, RoundAmounts, SelfApproved, ThinDescriptions, Weekend,
};
pub(crate) use fa_lantern::numbers::{RoundAmountDensity, SequenceGaps};
pub(crate) use fa_lantern::projection::{
    ApprovalRow, PreparerRow, Preparers, documents, money_flow, preparers,
};
pub(crate) use fa_lantern::trace::{Law, Trace};
pub(crate) use fa_lantern::witness;
pub(crate) use fa_lantern::witness::determinism;
pub(crate) use fa_lantern::{
    Cite, Finding, LanternError, Meter, Params, Procedure, ProcedureRun, Severity, Snapshot,
    Statistic, run, run_over,
};
pub(crate) use fa_model::{
    AccountType, ApprovalRef, EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef,
    ExternalId, Id128, LegPayload, Oid, SealKey, SupersessionKind, SymbolTable, account_vid,
};
pub(crate) use fa_money::{Amount, Side, UnitId, UnitRegistry};
pub(crate) use fa_reference::lantern as naive;
pub(crate) use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState, PeriodTransition};
pub(crate) use fgdb::{Database, DatabaseKeys, MemVfs};
pub(crate) use fgdb_types::context::PurposeContexts;
pub(crate) use fgdb_types::ids::DatabaseSecurityNamespaceId;
pub(crate) use fgdb_types::{CommitSeq, VId};

#[path = "../../../fa-journal/tests/support/foreign_money.rs"]
pub(crate) mod foreign_money;
#[path = "../../../fa-journal/tests/support/signed_approval.rs"]
pub(crate) mod signed_approval;

pub(crate) const PREPARER: VId = VId(7);
pub(crate) const REVIEWER: VId = VId(8);

pub(crate) fn day(y: i32, m: u8, d: u8) -> DateDay {
    DateDay::from_ymd(y, m, d).unwrap()
}

/// One corpus entry and what is planted in it.
#[derive(Clone)]
pub(crate) struct Spec {
    pub(crate) date: DateDay,
    pub(crate) document_date: Option<DateDay>,
    pub(crate) description: &'static str,
    pub(crate) legs: Vec<(&'static str, Side, i128)>,
    pub(crate) external_ids: Vec<(&'static str, &'static str)>,
    /// The preparer approves the proposal before posting (planted).
    pub(crate) self_approve: bool,
    /// A reviewer approves it (a control).
    pub(crate) review: bool,
    /// Posted under `post_softclosed` into a soft-closed period (planted).
    pub(crate) soft_closed: bool,
}

impl Spec {
    pub(crate) fn simple(
        date: DateDay,
        debit: &'static str,
        credit: &'static str,
        cents: i128,
    ) -> Self {
        Self {
            date,
            document_date: None,
            description: "ordinary transaction",
            legs: vec![(debit, Side::Debit, cents), (credit, Side::Credit, cents)],
            external_ids: Vec::new(),
            self_approve: false,
            review: false,
            soft_closed: false,
        }
    }
}

pub(crate) struct Harness {
    pub(crate) runtime: Runtime,
    pub(crate) root: Cx,
    pub(crate) db: Database<MemVfs>,
    pub(crate) book: BookContext,
    pub(crate) usd: UnitId,
    pub(crate) evidence: Vec<EvidenceRef>,
    pub(crate) next_key: u32,
    pub(crate) next_salt: u8,
    /// Posted corpus entries in order: `(vid, recorded_at)`.
    pub(crate) posted: Vec<(VId, CommitSeq)>,
}

impl Harness {
    pub(crate) fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    pub(crate) fn account(&self, code: &str) -> VId {
        account_vid(self.book.book_id, code)
    }

    pub(crate) fn assign_role(&mut self, account: &str, role: &str) {
        let spec = AccountRoleSpec {
            account: self.account(account),
            role: role.into(),
            assigned: true,
        };
        let key = format!("catalog-role:{account}:{role}");
        let description = self.seal("catalog population role");
        let cx = self.ctx();
        self.runtime
            .block_on(record_account_role(
                &mut self.db,
                &cx,
                &self.book,
                &spec,
                PREPARER,
                key.as_bytes(),
                description,
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            ))
            .expect("native role control")
            .expect("registered role and account type admitted");
    }

    pub(crate) fn seal(&mut self, text: &str) -> Erasable<String> {
        self.next_salt = self.next_salt.wrapping_add(1);
        Erasable::seal(
            &text.to_string(),
            None,
            &self.book.seal_key,
            [self.next_salt; 32],
            [self.next_salt; 24],
        )
    }

    pub(crate) fn proposal(&mut self, spec: &Spec) -> EntryPayload {
        self.next_key += 1;
        let legs: Vec<LegPayload> = spec
            .legs
            .iter()
            .map(|(code, side, cents)| {
                LegPayload::simple(*side, self.account(code), Amount::new(self.usd, *cents))
            })
            .collect();
        let description = self.seal(spec.description);
        let mut external_ids = Vec::new();
        for (system, id) in &spec.external_ids {
            let id = self.seal(id);
            external_ids.push(ExternalId {
                system: (*system).to_string(),
                id,
            });
        }
        EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: spec.date,
            document_date: spec.document_date,
            description,
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: self.next_key.to_le_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: PREPARER,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids,
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub(crate) fn approve(&mut self, approver: VId, digest: [u8; 32]) -> ApprovalRef {
        let req = ApprovalRequest {
            capability: Capability::embedded(approver, &["approve"]).expect("approve"),
            approved_proposal_digest: digest,
            role: 0,
        };
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        match self
            .runtime
            .block_on(signed_approval::approve(db, &ctx, book, req, None))
            .expect("kernel")
            .expect("approval recorded")
        {
            Approved::Recorded { approval, .. } | Approved::AlreadyRecorded { approval, .. } => {
                approval
            }
        }
    }

    pub(crate) fn post(&mut self, spec: &Spec) -> VId {
        let proposal = self.proposal(spec);
        let digest = proposal.proposal_digest().expect("digest");
        let mut approvals = Vec::new();
        if spec.self_approve {
            approvals.push(self.approve(PREPARER, digest));
        }
        if spec.review {
            approvals.push(self.approve(REVIEWER, digest));
        }
        let ops: &[&str] = if spec.soft_closed {
            &["post", "post_softclosed"]
        } else {
            &["post"]
        };
        let req = PostRequest {
            proposal,
            approvals,
            plan_certificate: None,
            capability: Capability::embedded(PREPARER, ops).expect("ops"),
        };
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let outcome = self
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("admitted");
        let (vid, recorded_at) = match outcome {
            Posted::Committed {
                entry_ref,
                recorded_at,
                ..
            } => Some((entry_ref.vid, recorded_at)),
            _ => None,
        }
        .expect("a fresh corpus entry commits");
        self.posted.push((vid, recorded_at));
        vid
    }

    pub(crate) fn transition(&mut self, period: &str, transition: PeriodTransition, key: &[u8]) {
        let description = self.seal("period transition");
        let ctx = self.ctx();
        self.runtime
            .block_on(async {
                transition_period(
                    &mut self.db,
                    &ctx,
                    &self.book,
                    period,
                    transition,
                    PREPARER,
                    1,
                    key,
                    description,
                    &Capability::embedded(PREPARER, &["close"]).expect("close"),
                    &[],
                )
                .await
            })
            .expect("kernel")
            .expect("transition admitted");
    }

    pub(crate) fn period_code(&self, date: DateDay) -> String {
        self.book
            .calendar
            .periods_for_year(date.year())
            .unwrap()
            .into_iter()
            .find(|p| p.contains(date) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code
    }

    pub(crate) fn period_end(&self, date: DateDay) -> DateDay {
        self.book
            .calendar
            .periods_for_year(date.year())
            .unwrap()
            .into_iter()
            .find(|p| p.contains(date) && p.kind == PeriodKind::Normal)
            .unwrap()
            .end
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot::read(
            &self.db,
            &self.ctx().query(),
            &self.book,
            None,
            Some(day(2026, 4, 30)),
        )
        .expect("snapshot")
    }

    pub(crate) fn run(&self, p: &dyn Procedure) -> ProcedureRun {
        run(
            &self.db,
            &self.ctx().query(),
            &self.book,
            None,
            Some(day(2026, 4, 30)),
            p,
        )
        .expect("run")
    }

    pub(crate) fn index_of(&self, vid: VId) -> usize {
        self.posted
            .iter()
            .position(|(v, _)| *v == vid)
            .expect("a corpus entry")
    }

    /// The corpus index an entry citation names.
    pub(crate) fn entry_index(&self, c: &Cite) -> usize {
        match c {
            Cite::Entry(v) => Some(self.index_of(*v)),
            _ => None,
        }
        .expect("an entry citation")
    }

    /// The corpus indexes of a finding citing exactly two entries.
    pub(crate) fn entry_pair(&self, f: &Finding) -> (usize, usize) {
        match f.cites.as_slice() {
            [Cite::Entry(a), Cite::Entry(b)] => Some((self.index_of(*a), self.index_of(*b))),
            _ => None,
        }
        .expect("two entry citations")
    }

    /// The corpus indexes a run's findings cite as entries.
    pub(crate) fn cited_entries(&self, run: &ProcedureRun) -> BTreeSet<usize> {
        run.findings
            .iter()
            .flat_map(|f| f.cites.iter())
            .filter_map(|c| match c {
                Cite::Entry(v) => Some(self.index_of(*v)),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn assert_cites_resolve(&self, run: &ProcedureRun) {
        for f in &run.findings {
            for c in &f.cites {
                assert!(
                    c.resolves(&self.db, &self.book, run.coordinate.known_at)
                        .expect("resolution read"),
                    "{}: citation {c:?} does not resolve",
                    run.procedure
                );
            }
        }
    }
}

pub(crate) fn harness() -> Harness {
    harness_with_entities(Vec::new())
}

pub(crate) fn harness_with_entities(
    entities: Vec<fa_journal::genesis::LegalEntitySpec>,
) -> Harness {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x51; 32],
        DatabaseSecurityNamespaceId([0x52; 32]),
        [0x53; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x4c; 16]);
    let spec = BookSpec {
        book_id,
        name: "Lantern Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities,
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x33; 32]),
        symbols,
    };
    let chart: Vec<AccountSpec> = [
        ("1000", "Cash", 1u8, 0u8),
        ("1010", "Bank B", 1, 0),
        ("1020", "Trust account", 1, 0),
        ("1200", "Receivables", 1, 0),
        ("2000", "Payables", 2, 1),
        ("4000", "Revenue", 4, 1),
        ("6000", "Rent", 5, 0),
        ("7000", "Utilities", 5, 0),
    ]
    .iter()
    .map(|(code, name, account_type, normal_balance)| AccountSpec {
        code: (*code).into(),
        name: (*name).into(),
        account_type: *account_type,
        normal_balance: *normal_balance,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    })
    .collect();
    let first = day(2026, 1, 1);
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PREPARER,
                first,
                b"chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("installs");
    runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("periods")
        .expect("admitted");
    let source = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PREPARER,
        bytes: b"INVOICE (lantern fixture source document)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &source).await })
        .expect("kernel")
        .expect("admitted");
    let mut h = Harness {
        runtime,
        root,
        db,
        book,
        usd,
        evidence: vec![source.evidence_ref(1)],
        next_key: 0,
        next_salt: 10,
        posted: Vec::new(),
    };
    for (month, key) in [
        (1u8, &b"open-jan"[..]),
        (2, b"open-feb"),
        (3, b"open-mar"),
        (4, b"open-apr"),
    ] {
        let code = h.period_code(day(2026, month, 15));
        h.transition(&code, PeriodTransition::Open, key);
    }
    h
}

/// The planted corpus: thirty Original entries. 2026-01-01 is a Thursday,
/// so Jan 10 and Mar 28 are Saturdays and Mar 15 is a Sunday.
pub(crate) struct Corpus {
    pub(crate) specs: Vec<Spec>,
    pub(crate) round: BTreeSet<usize>,
    pub(crate) weekend: BTreeSet<usize>,
    pub(crate) period_end: BTreeSet<usize>,
    pub(crate) post_closing: BTreeSet<usize>,
    pub(crate) self_approved: BTreeSet<usize>,
    pub(crate) thin: BTreeSet<usize>,
    pub(crate) same_same_same: Vec<Vec<usize>>,
    pub(crate) same_same_different: Vec<(usize, usize)>,
    pub(crate) sequence_gap_missing: Vec<u64>,
    pub(crate) cutoff: BTreeSet<usize>,
    /// `(outbound, return)` round trips between asset accounts.
    pub(crate) round_trips: Vec<(usize, usize)>,
    /// `(payer, receiver, entries)` sub-threshold chains.
    pub(crate) structuring: Vec<(&'static str, &'static str, Vec<usize>)>,
    /// The commingled account and the tainted deposit for the tracing laws.
    pub(crate) trace: (&'static str, usize),
}

pub(crate) fn corpus() -> Corpus {
    let mut s = Vec::new();
    // 0: weekend (Saturday).
    s.push(Spec::simple(day(2026, 1, 10), "6000", "1000", 123_456));
    // 1: round (5,000.00 is a multiple of 1,000.00; both legs).
    s.push(Spec::simple(day(2026, 1, 14), "6000", "1000", 50_000_000));
    // 2: thin description.
    let mut thin = Spec::simple(day(2026, 1, 20), "7000", "1000", 8712);
    thin.description = "ok";
    s.push(thin);
    // 3: late in its period (Jan 30, one day before the last day).
    s.push(Spec::simple(day(2026, 1, 30), "6000", "1000", 99_999));
    // 4-6: an external sequence with 3 and 4 missing.
    for (i, (d, cents, id)) in [
        (3u8, 25_000, "INV-0001"),
        (5, 26_000, "INV-0002"),
        (9, 27_000, "INV-0005"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = Spec::simple(day(2026, 2, d), "7000", "2000", cents);
        e.external_ids = vec![("vendor", id)];
        let _ = i;
        s.push(e);
    }
    // 7, 8: same legs, same date; 9: same legs 13 days later.
    s.push(Spec::simple(day(2026, 2, 12), "6000", "1000", 125_000));
    s.push(Spec::simple(day(2026, 2, 12), "6000", "1000", 125_000));
    s.push(Spec::simple(day(2026, 2, 25), "6000", "1000", 125_000));
    // 10: a receivable (open item) in March.
    s.push(Spec::simple(day(2026, 3, 5), "1200", "4000", 10_000));
    // 11: cutoff — document dated in February, effective in March.
    let mut cut = Spec::simple(day(2026, 3, 20), "7000", "2000", 41_000);
    cut.document_date = Some(day(2026, 2, 27));
    s.push(cut);
    // 12: weekend (Saturday).
    s.push(Spec::simple(day(2026, 3, 28), "7000", "1000", 7330));
    // 13: an entry its preparer would have approved.
    let own = Spec::simple(day(2026, 3, 10), "6000", "1000", 30_000);
    s.push(own);
    let mut reviewed = Spec::simple(day(2026, 3, 11), "6000", "1000", 31_000);
    reviewed.review = true;
    s.push(reviewed);
    // 15: posted after March is soft-closed.
    let mut late = Spec::simple(day(2026, 3, 16), "7000", "1000", 4500);
    late.soft_closed = true;
    s.push(late);
    // 16, 17: older receivables for the aging buckets.
    s.push(Spec::simple(day(2026, 1, 8), "1200", "4000", 40_000));
    s.push(Spec::simple(day(2026, 2, 20), "1200", "4000", 5000));
    // 18, 19: kiting motif.
    s.push(Spec::simple(day(2026, 2, 16), "1010", "1000", 275_500));
    s.push(Spec::simple(day(2026, 2, 18), "1000", "1010", 275_500));
    // 20, 21: second kiting motif.
    s.push(Spec::simple(day(2026, 4, 21), "1010", "1000", 133_700));
    s.push(Spec::simple(day(2026, 4, 24), "1000", "1010", 133_700));
    // 22-24: structuring.
    s.push(Spec::simple(day(2026, 2, 17), "1000", "4000", 950_100));
    s.push(Spec::simple(day(2026, 2, 19), "1000", "4000", 970_300));
    s.push(Spec::simple(day(2026, 2, 20), "1000", "4000", 990_700));
    // 25-29: commingled trust account.
    s.push(Spec::simple(day(2026, 4, 1), "1020", "4000", 60_000));
    s.push(Spec::simple(day(2026, 4, 2), "1020", "4000", 40_000));
    s.push(Spec::simple(day(2026, 4, 6), "6000", "1020", 70_000));
    s.push(Spec::simple(day(2026, 4, 7), "1020", "4000", 30_000));
    s.push(Spec::simple(day(2026, 4, 8), "6000", "1020", 20_000));
    Corpus {
        specs: s,
        round: [1].into(),
        weekend: [0, 12].into(),
        period_end: [3].into(),
        post_closing: [15].into(),
        self_approved: BTreeSet::new(),
        thin: [2].into(),
        same_same_same: vec![vec![7, 8]],
        same_same_different: vec![(7, 9), (8, 9)],
        sequence_gap_missing: vec![2],
        cutoff: [11].into(),
        round_trips: vec![(18, 19), (20, 21)],
        structuring: vec![("4000", "1000", vec![22, 23, 24])],
        trace: ("1020", 26),
    }
}

/// Post the corpus; March is soft-closed before entry 15.
pub(crate) fn posted_corpus() -> (Harness, Corpus) {
    let mut h = harness();
    let c = corpus();
    for (i, spec) in c.specs.iter().enumerate() {
        if i == 15 {
            let march = h.period_code(day(2026, 3, 15));
            h.transition(&march, PeriodTransition::SoftClose, b"soft-close-mar");
        }
        h.post(spec);
    }
    (h, c)
}

pub(crate) fn calibrate(name: &str, planted: &BTreeSet<usize>, found: &BTreeSet<usize>) {
    let tp = planted.intersection(found).count();
    println!(
        "calibration procedure={name} planted={} found={} tp={tp} precision={tp}/{} recall={tp}/{}",
        planted.len(),
        found.len(),
        found.len(),
        planted.len()
    );
    assert_eq!(
        found, planted,
        "{name}: found {found:?}, planted {planted:?}"
    );
}

/// The role control `fa chart role` journals (bead fa-kxc4), as a snapshot
/// entry recorded at `recorded_at`.
pub(crate) fn role_entry(
    h: &Harness,
    account: VId,
    role: &str,
    recorded_at: CommitSeq,
) -> fa_lantern::SnapshotEntry {
    let key = format!("role:{:032x}:{role}", account.0);
    let spec = AccountRoleSpec {
        account,
        role: role.into(),
        assigned: true,
    };
    let description = Erasable::seal(
        &"account role".to_string(),
        None,
        &h.book.seal_key,
        [0x70; 32],
        [0x71; 24],
    );
    let (_, entry) = role_control(&h.book, &spec, PREPARER, key.as_bytes(), description).unwrap();
    fa_lantern::SnapshotEntry {
        vid: fa_model::entry_vid(h.book.book_id, &PREPARER.0.to_le_bytes(), key.as_bytes()),
        entry,
        recorded_at,
        period: String::new(),
        approvals: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_snapshot_entry(
    h: &mut Harness,
    vid: VId,
    recorded_at: CommitSeq,
    date: DateDay,
    period: &str,
    class: EntryClass,
    legs: Vec<(&str, Side, UnitId, i128)>,
    supersession: Vec<fa_model::Supersession>,
    effective_period: Option<fa_model::PeriodRef>,
    document_date: Option<DateDay>,
    origin: Option<EntryOrigin>,
    approvals: Vec<(VId, VId)>,
) -> fa_lantern::snapshot::SnapshotEntry {
    let mut proposal = h.proposal(&Spec::simple(date, "6000", "1000", 100));
    proposal.class = class;
    proposal.document_date = document_date;
    proposal.effective_period = effective_period;
    proposal.legs = legs
        .into_iter()
        .map(|(code, side, unit, mantissa)| {
            LegPayload::simple(side, h.account(code), Amount::new(unit, mantissa))
        })
        .collect();
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    proposal.supersession = supersession;
    if let Some(origin) = origin {
        proposal.origin = origin;
    }
    let entry = proposal.seal(Vec::new(), None).expect("seal entry");
    fa_lantern::snapshot::SnapshotEntry {
        vid,
        entry,
        recorded_at,
        period: period.to_string(),
        approvals,
    }
}

/// Post a generated corpus through the real kernel, with any self-approved
/// entry relabelled as a legacy migration (native self-approval is refused
/// at commit). Returns the book, the snapshot and each corpus entry's posted
/// vid, in corpus order.
pub(crate) fn corpus_snapshot(
    corpus: &fa_gen::GeneratedCorpus,
) -> (BookContext, Snapshot, Vec<VId>) {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x61; 32],
        DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open_memory");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let mut book_id_bytes = [0u8; 16];
    book_id_bytes[0] = corpus.scenario.tag();
    let book_id = Id128(book_id_bytes);
    let spec = BookSpec {
        book_id,
        name: corpus.book_name.clone(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x33; 32]),
        symbols,
    };
    let chart: Vec<AccountSpec> = corpus
        .accounts
        .iter()
        .map(|a| AccountSpec {
            code: a.code.clone(),
            name: a.name.clone(),
            account_type: a.account_type,
            normal_balance: a.normal_balance,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        })
        .collect();
    let jan1 = day(corpus.fiscal_year, 1, 1);
    let chart_desc = Erasable::seal(
        &"gen-chart".to_string(),
        None,
        &book.seal_key,
        [9; 32],
        [9; 24],
    );
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PREPARER,
                jan1,
                b"gen-chart",
                chart_desc,
                &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("install_chart")
        .expect("chart admitted");
    for a in &corpus.accounts {
        for role in &a.roles {
            let spec = AccountRoleSpec {
                account: account_vid(book.book_id, &a.code),
                role: role.clone(),
                assigned: true,
            };
            let key = format!("role:{}:{role}", a.code);
            let description = Erasable::seal(
                &"gen-role".to_string(),
                None,
                &book.seal_key,
                [8; 32],
                [8; 24],
            );
            runtime
                .block_on(async {
                    record_account_role(
                        &mut db,
                        &ctx,
                        &book,
                        &spec,
                        PREPARER,
                        key.as_bytes(),
                        description,
                        &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
                    )
                    .await
                })
                .expect("record_account_role")
                .expect("role admitted");
        }
    }
    for p in &corpus.parties {
        let kind = match p.role.as_str() {
            "customer" => fa_model::PartyKind::Customer,
            "vendor" => fa_model::PartyKind::Vendor,
            "employee" => fa_model::PartyKind::Employee,
            "bank" => fa_model::PartyKind::Bank,
            _ => fa_model::PartyKind::Counterparty,
        };
        let spec = fa_model::PartySpec {
            code: p.code.clone(),
            kind,
            name: Erasable::seal(&p.name, None, &book.seal_key, [7; 32], [7; 24]),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
        };
        let description = Erasable::seal(
            &"gen-party".to_string(),
            None,
            &book.seal_key,
            [6; 32],
            [6; 24],
        );
        runtime
            .block_on(async {
                create_party(
                    &mut db,
                    &ctx,
                    &book,
                    &spec,
                    PREPARER,
                    jan1,
                    format!("party:{}", p.code).as_bytes(),
                    description,
                    &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("create_party")
            .expect("party admitted");
    }
    let (_, periods) = runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                corpus.fiscal_year,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("create_periods")
        .expect("admitted");
    for (idx, p) in periods
        .iter()
        .filter(|p| p.kind == fa_time::PeriodKind::Normal)
        .enumerate()
    {
        let desc = Erasable::seal(
            &"open".to_string(),
            None,
            &book.seal_key,
            [idx as u8; 32],
            [idx as u8; 24],
        );
        runtime
            .block_on(async {
                transition_period(
                    &mut db,
                    &ctx,
                    &book,
                    &p.code,
                    PeriodTransition::Open,
                    PREPARER,
                    1,
                    format!("open-{}", p.code).as_bytes(),
                    desc,
                    &Capability::embedded(PREPARER, &["close"]).unwrap(),
                    &[],
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    let doc = Document {
        book_id: book.book_id,
        kind: 1,
        mime: "text/plain".to_string(),
        grade: 3,
        retrieved_by: PREPARER,
        bytes: b"fa-gen voucher".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &doc).await })
        .unwrap()
        .unwrap();
    let evidence = vec![doc.evidence_ref(1)];

    let mut posted_vids = vec![VId(0); corpus.entries.len()];
    let mut salt = 1u8;
    let mut post_idx = |idx: usize, db: &mut Database<MemVfs>| {
        let e = &corpus.entries[idx];
        salt = salt.wrapping_add(1);
        let description =
            Erasable::seal(&e.description, None, &book.seal_key, [salt; 32], [salt; 24]);
        let mut external_ids = Vec::new();
        for (sys, id) in &e.external_ids {
            salt = salt.wrapping_add(1);
            external_ids.push(ExternalId {
                system: sys.clone(),
                id: Erasable::seal(id, None, &book.seal_key, [salt; 32], [salt; 24]),
            });
        }
        let legs: Vec<LegPayload> = e
            .legs
            .iter()
            .map(|l| {
                let mut leg = LegPayload::simple(
                    l.side,
                    account_vid(book.book_id, &l.account_code),
                    Amount::new(usd, l.cents),
                );
                if let Some(code) = &l.party_code {
                    leg.dimension_set.push((
                        fa_model::PARTY_DIMENSION,
                        fa_model::party_value_vid(book.book_id, code),
                    ));
                }
                leg
            })
            .collect();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class: e.class,
            effective_date: e.effective_date,
            document_date: e.document_date,
            description,
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: e.key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: PREPARER,
            session_ref: None,
            evidence: evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids,
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let digest = proposal.proposal_digest().unwrap();
        let ops: &[&str] = if e.post_after_soft_close {
            &["post", "post_softclosed"]
        } else {
            &["post"]
        };
        if e.self_approve {
            let req = ApprovalRequest {
                capability: Capability::embedded(PREPARER, &["approve"]).unwrap(),
                approved_proposal_digest: digest,
                role: 0,
            };
            let (Approved::Recorded { approval, .. } | Approved::AlreadyRecorded { approval, .. }) =
                runtime
                    .block_on(signed_approval::approve(db, &ctx, &book, req, None))
                    .unwrap()
                    .unwrap();
            let refused_req = PostRequest {
                proposal: proposal.clone(),
                approvals: vec![approval],
                plan_certificate: None,
                capability: Capability::embedded(PREPARER, ops).unwrap(),
            };
            let refusal = runtime
                .block_on(async { post(db, &ctx, &book, refused_req).await })
                .unwrap()
                .expect_err("FA-INV-06 must refuse native self-approval");
            assert_eq!(refusal.code, "FA-REF-008");
        }
        let mut approvals = Vec::new();
        if e.review {
            let req = ApprovalRequest {
                capability: Capability::embedded(REVIEWER, &["approve"]).unwrap(),
                approved_proposal_digest: digest,
                role: 0,
            };
            let (Approved::Recorded { approval, .. } | Approved::AlreadyRecorded { approval, .. }) =
                runtime
                    .block_on(signed_approval::approve(db, &ctx, &book, req, None))
                    .unwrap()
                    .unwrap();
            approvals.push(approval);
        }
        let req = PostRequest {
            proposal,
            approvals,
            plan_certificate: None,
            capability: Capability::embedded(PREPARER, ops).unwrap(),
        };
        if let Posted::Committed { entry_ref, .. } = runtime
            .block_on(async { post(db, &ctx, &book, req).await })
            .unwrap()
            .unwrap()
        {
            posted_vids[idx] = entry_ref.vid;
        }
    };

    for (idx, ge) in corpus.entries.iter().enumerate() {
        if !ge.post_after_soft_close {
            post_idx(idx, &mut db);
        }
    }
    for (t_idx, t) in corpus.transitions.iter().enumerate() {
        let desc = Erasable::seal(
            &t.description,
            None,
            &book.seal_key,
            [(220 + t_idx) as u8; 32],
            [(220 + t_idx) as u8; 24],
        );
        runtime
            .block_on(async {
                transition_period(
                    &mut db,
                    &ctx,
                    &book,
                    &t.period_code,
                    t.transition,
                    PREPARER,
                    1,
                    format!("trans-{t_idx}").as_bytes(),
                    desc,
                    &Capability::embedded(PREPARER, &["close"]).unwrap(),
                    &[],
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    for (idx, ge) in corpus.entries.iter().enumerate() {
        if ge.post_after_soft_close {
            post_idx(idx, &mut db);
        }
    }

    let mut snapshot =
        Snapshot::read(&db, &ctx.query(), &book, None, Some(corpus.snapshot_cutoff)).unwrap();
    for (idx, ge) in corpus.entries.iter().enumerate() {
        if ge.self_approve {
            let target_vid = posted_vids[idx];
            if let Some(se) = snapshot.entries.iter_mut().find(|e| e.vid == target_vid) {
                let entered = Erasable::seal(
                    &"preparer@legacy.example".to_string(),
                    None,
                    &book.seal_key,
                    [77; 32],
                    [77; 24],
                );
                let approved = Erasable::seal(
                    &"preparer@legacy.example".to_string(),
                    None,
                    &book.seal_key,
                    [78; 32],
                    [78; 24],
                );
                let mig_id = Erasable::seal(&ge.key, None, &book.seal_key, [79; 32], [79; 24]);
                se.entry.proposal.origin = EntryOrigin::Migration {
                    run_ref: VId(900),
                    source_system: "legacy_erp".into(),
                    source_id: mig_id,
                    source_recorded_at_ns: None,
                    source_entered_by: Some(entered),
                    source_approved_by: Some(approved),
                    batch_oid: Oid([9; 32]),
                };
            }
        }
    }
    (book, snapshot, posted_vids)
}
