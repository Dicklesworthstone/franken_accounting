//! Account-subtree certified period activity acceptance tests (plan §14.2,
//! FA-INV-10.whole-entry, bead fa-0x0.1).
//!
//! Proves:
//! 1. Subtree leaves are resolved strictly downward from the capability's
//!    `accounts` roots at the admitted chart epoch and recorded prefix.
//! 2. Scoped period activity folds only visible account legs into exact
//!    per-unit amounts without loading unrelated entry payloads.
//! 3. Results agree bit-for-bit with the independent reference scoped fold
//!    in `fa_reference::read_scope::fold_scoped_period_activity`.
//! 4. Mixed-scope entries remain unobservable under ordinary `Read` (zero
//!    entry identity or sibling account disclosure in report or certificate),
//!    and become `partially_visible` only under explicit `partial_view`
//!    (still exposing zero sibling accounts).
//! 5. The certificate binds the scope commitment and refuses verification
//!    against any different reach, chart epoch, or tampered bytes.

use std::collections::BTreeSet;
use std::path::Path;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa::{
    AsyncBook, BookKeys, Capability, Entropy, ScopedPeriodActivityCertificate,
    ScopedPeriodActivityExpectation,
};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, EvidenceRef,
    Id128, LegPayload, Oid, Pending, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::{CapabilityError, Op, Profile, possession_digest};
use fa_reference::read_scope::{ScopedEntry, ScopedLeg, fold_scoped_period_activity};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb::MemVfs;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

#[path = "support/foreign_money.rs"]
mod foreign_money;
use foreign_money::ValuedAtParAsync;

const OWNER: VId = VId(1);
const AUDITOR: VId = VId(42);
const OTHER_AUDITOR: VId = VId(43);

fn ymd(month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(2026, month, day).unwrap()
}

fn owner_cap(ops: &[&str]) -> Capability {
    Capability::embedded(OWNER, ops).unwrap()
}

struct ScopedHarness {
    runtime: Runtime,
    root: Cx,
    book: AsyncBook<MemVfs>,
    usd: UnitId,
    eur: UnitId,
    evidence: Vec<EvidenceRef>,
}

impl ScopedHarness {
    fn new() -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let book_id = Id128([0xA1; 16]);
        let spec = BookSpec {
            book_id,
            name: "Scoped period activity acceptance".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("scoped-cal", 1, 0).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs,
                Path::new("scoped-activity-book"),
                BookKeys::for_development(0xA1),
                spec,
                Entropy::deterministic(0xA1),
            ))
            .unwrap();

        // Chart with a real summary subtree:
        //   1000 (Cash Summary, non-leaf)
        //     ├── 1010 (Operating Cash, leaf)
        //     └── 1020 (Petty Cash, leaf)
        //   2000 (Accounts Payable, leaf — outside 1000)
        //   4000 (Revenue, leaf — outside 1000)
        //   5000 (Operating Expense, leaf — outside 1000)
        let accounts = vec![
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: false,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "1010".into(),
                name: "Operating Cash".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: Some("1000".into()),
                limit: None,
            },
            AccountSpec {
                code: "1020".into(),
                name: "Petty Cash".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: Some("1000".into()),
                limit: None,
            },
            AccountSpec {
                code: "2000".into(),
                name: "Accounts Payable".into(),
                account_type: AccountType::LIABILITY.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "5000".into(),
                name: "Operating Expense".into(),
                account_type: AccountType::EXPENSE.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            },
        ];
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                OWNER,
                ymd(1, 1),
                b"scoped-chart-install",
                &owner_cap(&["schema_change"]),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(&cx, 2026, OWNER, &owner_cap(&["schema_change"])))
            .unwrap()
            .unwrap();
        for (period, key) in [
            ("FY2026-P03", b"open-p03".as_slice()),
            ("FY2026-P04", b"open-p04".as_slice()),
        ] {
            runtime
                .block_on(book.transition_period(
                    &cx,
                    period,
                    PeriodTransition::Open,
                    OWNER,
                    1,
                    key,
                    &owner_cap(&["close"]),
                ))
                .unwrap()
                .unwrap();
        }
        let doc = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: OWNER,
            bytes: b"Scoped period activity acceptance support".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &doc))
            .unwrap()
            .unwrap();
        Self {
            runtime,
            root,
            book,
            usd,
            eur,
            evidence: vec![doc.evidence_ref(1)],
        }
    }

    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    fn acc(&self, code: &str) -> VId {
        account_vid(self.book.context().book_id, code)
    }

    fn post(
        &mut self,
        date: DateDay,
        key: &[u8],
        rows: &[(&str, Side, UnitId, i128)],
    ) -> (VId, [u8; 32]) {
        let cx = self.cx();
        let legs: Vec<LegPayload> = rows
            .iter()
            .map(|(code, side, unit, amount)| {
                LegPayload::simple(*side, self.acc(code), Amount::new(*unit, *amount))
            })
            .collect();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: date,
            document_date: None,
            description: self
                .book
                .seal_text(&cx, "Scoped acceptance posting")
                .unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x41; 32]),
                intent_kind: 1,
            },
            principal_ref: OWNER,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        let proposal = self.runtime.block_on(self.book.at_par(&cx, proposal));
        let committed = self
            .runtime
            .block_on(self.book.post(
                &cx,
                PostRequest {
                    proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: owner_cap(&["post"]),
                },
            ))
            .unwrap()
            .unwrap();
        let entry = committed.entry_ref();
        (entry.vid, entry.entry_digest)
    }

    fn post_pending(
        &mut self,
        date: DateDay,
        key: &[u8],
        rows: &[(&str, Side, UnitId, i128)],
    ) -> (VId, [u8; 32]) {
        let cx = self.cx();
        let legs: Vec<LegPayload> = rows
            .iter()
            .map(|(code, side, unit, amount)| {
                LegPayload::simple(*side, self.acc(code), Amount::new(*unit, *amount))
            })
            .collect();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::PENDING,
            effective_date: date,
            document_date: None,
            description: self.book.seal_text(&cx, "Pending cash hold").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x42; 32]),
                intent_kind: 1,
            },
            principal_ref: OWNER,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: Some(Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        let committed = self
            .runtime
            .block_on(self.book.post(
                &cx,
                PostRequest {
                    proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: owner_cap(&["post", "hold"]),
                },
            ))
            .unwrap()
            .unwrap();
        let entry = committed.entry_ref();
        (entry.vid, entry.entry_digest)
    }

    fn resolve_pending(&mut self, date: DateDay, key: &[u8], pending: (VId, [u8; 32])) {
        let cx = self.cx();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::RESOLUTION,
            effective_date: date,
            document_date: None,
            description: self.book.seal_text(&cx, "Void pending hold").unwrap(),
            effective_period: None,
            unit_totals: Vec::new(),
            legs: Vec::new(),
            control: Some(ControlPayload::ReservationRelease),
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x43; 32]),
                intent_kind: 1,
            },
            principal_ref: OWNER,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: Some(Pending {
                timeout_ns: None,
                resolution_of: Some(fa_model::EntryRef {
                    vid: pending.0,
                    entry_digest: pending.1,
                }),
                disposition: Some(Disposition::Voids),
            }),
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        self.runtime
            .block_on(self.book.post(
                &cx,
                PostRequest {
                    proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: owner_cap(&["post", "hold"]),
                },
            ))
            .unwrap()
            .unwrap();
    }

    fn issue_subtree_token(
        &mut self,
        holder: VId,
        profile: Profile,
        ops: &[&str],
        roots: &[&str],
        periods: Option<&[&str]>,
        (known_at_most, requires_dry_run): (Option<CommitSeq>, bool),
    ) -> Capability {
        let cx = self.cx();
        let granted: Vec<_> = ops
            .iter()
            .map(|name| Op::from_name(name).unwrap())
            .collect();
        let mut secret = [0; 32];
        secret[..16].copy_from_slice(&holder.0.to_le_bytes());
        let mut cap = Capability::new(holder, profile, &granted, OWNER)
            .unwrap()
            .for_books(&[self.book.context().book_id])
            .unwrap()
            .for_accounts(roots)
            .unwrap()
            .holder_bound(possession_digest(&secret));
        if let Some(periods) = periods {
            cap = cap.for_periods(periods).unwrap();
        }
        if let Some(pin) = known_at_most {
            cap = cap.known_at_most(pin);
        }
        if requires_dry_run {
            cap = cap.with_requires_dry_run();
        }
        let mut grant_ops: Vec<&str> = ops.to_vec();
        grant_ops.push("issue_capability");
        let key = cap.commitment().unwrap();
        self.runtime
            .block_on(self.book.issue_capability(
                &cx,
                owner_cap(&grant_ops),
                cap.clone(),
                ymd(3, 1),
                &key,
                "Issue scoped period-activity capability",
            ))
            .unwrap()
            .unwrap();
        cap
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn scoped_period_activity_folds_visible_legs_without_disclosing_full_entry() {
    let mut h = ScopedHarness::new();
    let usd = h.usd;
    let eur = h.eur;

    // 1. Purely in-scope entry (1010 <-> 1020, both under summary 1000).
    let (inside_vid, inside_digest) = h.post(
        ymd(3, 5),
        b"e-inside",
        &[
            ("1010", Side::Debit, usd, 50_000),
            ("1020", Side::Credit, usd, 50_000),
        ],
    );
    // 2. Mixed-scope entry (1010 inside 1000, 4000 outside 1000, multi-unit EUR + USD).
    let (mixed_vid, mixed_digest) = h.post(
        ymd(3, 12),
        b"e-mixed",
        &[
            ("1010", Side::Debit, usd, 70_000),
            ("4000", Side::Credit, usd, 70_000),
            ("1020", Side::Debit, eur, 25_000),
            ("4000", Side::Credit, eur, 25_000),
        ],
    );
    // 3. Unresolved pending mixed-scope hold (1010 <-> 4000) — must appear in pending column.
    let (pending_open_vid, pending_open_digest) = h.post_pending(
        ymd(3, 15),
        b"e-pending-open",
        &[
            ("1010", Side::Debit, usd, 10_000),
            ("4000", Side::Credit, usd, 10_000),
        ],
    );
    // 4. Resolved pending hold (1010 <-> 4000) — must be excluded via point-read resolution_vid.
    let pending_void = h.post_pending(
        ymd(3, 16),
        b"e-pending-void",
        &[
            ("1010", Side::Debit, usd, 99_999),
            ("4000", Side::Credit, usd, 99_999),
        ],
    );
    h.resolve_pending(ymd(3, 17), b"e-pending-void-res", pending_void);

    // 5. Purely out-of-scope entries in P03 (2000 <-> 5000) — must NEVER be decoded!
    for i in 0..5_u8 {
        h.post(
            ymd(3, 18 + i),
            format!("e-outside-{i}").as_bytes(),
            &[
                ("5000", Side::Debit, usd, 100_000 + i128::from(i)),
                ("2000", Side::Credit, usd, 100_000 + i128::from(i)),
            ],
        );
    }
    // 6. Out-of-period entry touching 1010 in P04 — date pre-filter must skip BEFORE decoding!
    h.post(
        ymd(4, 5),
        b"e-april",
        &[
            ("1010", Side::Debit, usd, 888_000),
            ("4000", Side::Credit, usd, 888_000),
        ],
    );

    let settled_at = h.book.head(&h.cx()).unwrap();
    let periods = vec!["FY2026-P03".to_string()];

    // Issue ordinary Human account-subtree capability (Read + Produce, NO partial_view).
    let ordinary_cap = h.issue_subtree_token(
        AUDITOR,
        Profile::Human,
        &["read", "produce"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (Some(settled_at), false),
    );

    // Certify under ordinary Read + Produce.
    let certified = h
        .book
        .certify_scoped_period_activity(&h.cx(), AUDITOR, &ordinary_cap, &periods, Some(settled_at))
        .unwrap()
        .unwrap();

    // Verify zero unrelated entries decoded: ONLY the 4 P03 entries touching 1000
    // (e-inside, e-mixed, e-pending-open, e-pending-void) — NONE of the 5 out-of-scope
    // P03 entries and NONE of the P04 entry!
    assert_eq!(
        certified.report.work.entries_decoded, 4,
        "must decode only entries touching visible subtree inside P03 date window: {:?}",
        certified.report.work
    );
    assert_eq!(
        certified.report.subtree.leaf_codes(),
        BTreeSet::from(["1010".to_string(), "1020".to_string()])
    );

    // Compare against the independent reference scoped fold in `fa-reference`.
    let ref_entries = vec![
        ScopedEntry {
            id: format!("{:032x}", inside_vid.0),
            period: "FY2026-P03".into(),
            pending: false,
            resolved: false,
            legs: vec![
                ScopedLeg {
                    account: "1010".into(),
                    unit_id: usd.0,
                    debit: true,
                    amount: 50_000,
                },
                ScopedLeg {
                    account: "1020".into(),
                    unit_id: usd.0,
                    debit: false,
                    amount: 50_000,
                },
            ],
        },
        ScopedEntry {
            id: format!("{:032x}", mixed_vid.0),
            period: "FY2026-P03".into(),
            pending: false,
            resolved: false,
            legs: vec![
                ScopedLeg {
                    account: "1010".into(),
                    unit_id: usd.0,
                    debit: true,
                    amount: 70_000,
                },
                ScopedLeg {
                    account: "4000".into(),
                    unit_id: usd.0,
                    debit: false,
                    amount: 70_000,
                },
                ScopedLeg {
                    account: "1020".into(),
                    unit_id: eur.0,
                    debit: true,
                    amount: 25_000,
                },
                ScopedLeg {
                    account: "4000".into(),
                    unit_id: eur.0,
                    debit: false,
                    amount: 25_000,
                },
            ],
        },
        ScopedEntry {
            id: format!("{:032x}", pending_open_vid.0),
            period: "FY2026-P03".into(),
            pending: true,
            resolved: false,
            legs: vec![
                ScopedLeg {
                    account: "1010".into(),
                    unit_id: usd.0,
                    debit: true,
                    amount: 10_000,
                },
                ScopedLeg {
                    account: "4000".into(),
                    unit_id: usd.0,
                    debit: false,
                    amount: 10_000,
                },
            ],
        },
        ScopedEntry {
            id: format!("{:032x}", pending_void.0.0),
            period: "FY2026-P03".into(),
            pending: true,
            resolved: true,
            legs: vec![
                ScopedLeg {
                    account: "1010".into(),
                    unit_id: usd.0,
                    debit: true,
                    amount: 99_999,
                },
                ScopedLeg {
                    account: "4000".into(),
                    unit_id: usd.0,
                    debit: false,
                    amount: 99_999,
                },
            ],
        },
    ];
    let allowed = BTreeSet::from(["1010".to_string(), "1020".to_string()]);
    let oracle = fold_scoped_period_activity(
        &ref_entries,
        &BTreeSet::from(["FY2026-P03".to_string()]),
        &allowed,
        false,
    );

    let tb = &certified.report.trial_balance;
    assert!(tb.activity);
    assert_eq!(tb.rows.len(), oracle.rows.len());
    for (actual, expected) in tb.rows.iter().zip(&oracle.rows) {
        assert_eq!(actual.code, expected.account);
        assert_eq!(actual.unit_id, expected.unit_id);
        assert_eq!(actual.debits, expected.debits);
        assert_eq!(actual.credits, expected.credits);
        assert_eq!(actual.debits_pending, expected.debits_pending);
        assert_eq!(actual.credits_pending, expected.credits_pending);
    }
    assert_eq!(tb.unit_totals, oracle.unit_totals);
    assert_eq!(tb.pending_unit_totals, oracle.pending_unit_totals);

    // Whole-entry visibility under ordinary Read: ONLY `e-inside` is observable!
    // Mixed-scope entries (`e-mixed`, `e-pending-open`) expose NO entry identity
    // and NO sibling account (`4000`).
    assert_eq!(certified.report.observable_entries.len(), 1);
    assert_eq!(certified.report.observable_entries[0].entry, inside_vid);
    assert_eq!(
        certified.report.observable_entries[0].entry_digest,
        inside_digest
    );
    assert!(!certified.report.observable_entries[0].partially_visible);

    // Inspect raw canonical certificate bytes: zero leakage of mixed-scope
    // entry identity, digest, or sibling account `4000` (vid or code)!
    let cert_bytes = certified.certificate.canonical_bytes().unwrap();
    assert_eq!(
        ScopedPeriodActivityCertificate::decode(&cert_bytes).unwrap(),
        certified.certificate
    );
    let sibling_vid = h.acc("4000");
    for forbidden in [
        mixed_vid.0.to_le_bytes().as_slice(),
        mixed_digest.as_slice(),
        pending_open_vid.0.to_le_bytes().as_slice(),
        pending_open_digest.as_slice(),
        sibling_vid.0.to_le_bytes().as_slice(),
        b"4000".as_slice(),
        b"Revenue".as_slice(),
    ] {
        assert!(
            !contains_subslice(&cert_bytes, forbidden),
            "scoped certificate bytes must never disclose mixed-scope entry or sibling account"
        );
    }

    // Explicit `partial_view` authority observes mixed-scope entries marked
    // `partially_visible = true` with ONLY their visible legs (still zero sibling 4000).
    let partial_cap = h.issue_subtree_token(
        OTHER_AUDITOR,
        Profile::Human,
        &["read", "partial_view"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (Some(settled_at), false),
    );
    let partial_report = h
        .book
        .scoped_period_activity(
            &h.cx(),
            OTHER_AUDITOR,
            &partial_cap,
            &periods,
            Some(settled_at),
        )
        .unwrap()
        .unwrap();
    assert_eq!(partial_report.trial_balance, certified.report.trial_balance);
    assert_eq!(partial_report.observable_entries.len(), 3);
    let mixed_obs = partial_report
        .observable_entries
        .iter()
        .find(|e| e.entry == mixed_vid)
        .expect("mixed entry visible under explicit partial_view");
    assert!(mixed_obs.partially_visible);
    assert_eq!(mixed_obs.visible_legs.len(), 2);
    assert!(
        mixed_obs
            .visible_legs
            .iter()
            .all(|leg| leg.account_code == "1010" || leg.account_code == "1020")
    );

    // Retain the scoped certificate and verify exact idempotent retry + reload.
    let retained_1 = h
        .runtime
        .block_on(h.book.retain_scoped_period_activity(
            &h.cx(),
            AUDITOR,
            &ordinary_cap,
            &certified.certificate,
        ))
        .unwrap()
        .unwrap();
    let retained_2 = h
        .runtime
        .block_on(h.book.retain_scoped_period_activity(
            &h.cx(),
            AUDITOR,
            &ordinary_cap,
            &certified.certificate,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(retained_1, retained_2);
    let reloaded = h
        .book
        .read_scoped_period_activity(&h.cx(), AUDITOR, &ordinary_cap, &retained_1.digest)
        .unwrap()
        .unwrap();
    assert_eq!(reloaded, certified.certificate);

    // Verification succeeds against the matching reach (both same subtree token
    // and matching independent expectation).
    let replayed = h
        .book
        .replay_scoped_period_activity(
            &h.cx(),
            AUDITOR,
            &ordinary_cap,
            &certified.certificate,
            Some(&ScopedPeriodActivityExpectation {
                periods: vec!["FY2026-P03".into()],
                account_roots: vec!["1000".into()],
            }),
        )
        .unwrap()
        .unwrap();
    assert_eq!(replayed.trial_balance, certified.report.trial_balance);

    // Verification REFUSES against a different reach:
    // (a) different subtree root (`4000` token)
    let rev_cap = h.issue_subtree_token(
        VId(44),
        Profile::Human,
        &["read"],
        &["4000"],
        Some(&["FY2026-P03"]),
        (None, false),
    );
    assert!(
        h.book
            .replay_scoped_period_activity(&h.cx(), VId(44), &rev_cap, &certified.certificate, None)
            .unwrap()
            .is_err(),
        "different subtree token must be refused"
    );
    // (b) narrower leaf token (`1010` only, not `1000`)
    let narrow_cap = h.issue_subtree_token(
        VId(45),
        Profile::Human,
        &["read"],
        &["1010"],
        Some(&["FY2026-P03"]),
        (None, false),
    );
    assert!(
        h.book
            .replay_scoped_period_activity(
                &h.cx(),
                VId(45),
                &narrow_cap,
                &certified.certificate,
                None,
            )
            .unwrap()
            .is_err(),
        "narrower subtree token must be refused"
    );
    // (c) mismatched independent expectation (wrong account_roots or wrong period)
    assert!(
        h.book
            .replay_scoped_period_activity(
                &h.cx(),
                OWNER,
                &owner_cap(&["read"]),
                &certified.certificate,
                Some(&ScopedPeriodActivityExpectation {
                    periods: vec!["FY2026-P03".into()],
                    account_roots: vec!["1010".into()],
                }),
            )
            .unwrap()
            .is_err(),
        "expectation with different account_roots must be refused"
    );
    assert!(
        h.book
            .replay_scoped_period_activity(
                &h.cx(),
                OWNER,
                &owner_cap(&["read"]),
                &certified.certificate,
                Some(&ScopedPeriodActivityExpectation {
                    periods: vec!["FY2026-P04".into()],
                    account_roots: vec!["1000".into()],
                }),
            )
            .unwrap()
            .is_err(),
        "expectation with different periods must be refused"
    );
    // (d) tampered scope_commitment refuses container validation
    let mut tampered = certified.certificate.clone();
    tampered.scope_commitment[0] ^= 0xFF;
    assert!(
        h.book
            .replay_scoped_period_activity(&h.cx(), AUDITOR, &ordinary_cap, &tampered, None)
            .unwrap()
            .is_err(),
        "tampered scope_commitment must be refused"
    );

    // (e) Certification requires Produce and refuses an explicit dry-run
    // caveat. Agent metadata production uses the canonical Agent profile.
    let agent_read_only = h.issue_subtree_token(
        VId(46),
        Profile::Agent,
        &["read"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (None, false),
    );
    let agent_ro_err = h
        .book
        .certify_scoped_period_activity(&h.cx(), VId(46), &agent_read_only, &periods, None)
        .unwrap()
        .unwrap_err();
    assert_eq!(agent_ro_err.code, "FA-REF-011");

    let dry_run_cap = h.issue_subtree_token(
        VId(47),
        Profile::Human,
        &["read", "produce"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (None, true),
    );
    let dry_err = h
        .book
        .certify_scoped_period_activity(&h.cx(), VId(47), &dry_run_cap, &periods, None)
        .unwrap()
        .unwrap_err();
    assert_eq!(dry_err.code, "FA-REF-011");

    // The capability codec rejects an explicit dry-run tag on the Agent
    // profile before such a capability can reach the scoped read path.
    let mut redundant_agent_caveat = dry_run_cap.canonical_bytes().unwrap();
    let profile_offset = size_of::<u16>() + size_of::<u128>();
    assert_eq!(redundant_agent_caveat[profile_offset], Profile::Human.tag());
    redundant_agent_caveat[profile_offset] = Profile::Agent.tag();
    assert!(matches!(
        Capability::decode(&redundant_agent_caveat),
        Err(CapabilityError::BadRequiresDryRun)
    ));

    let agent_producer = h.issue_subtree_token(
        VId(51),
        Profile::Agent,
        &["read", "produce"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (Some(settled_at), false),
    );
    let agent_certified = h
        .book
        .certify_scoped_period_activity(
            &h.cx(),
            VId(51),
            &agent_producer,
            &periods,
            Some(settled_at),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        agent_certified.report.trial_balance,
        certified.report.trial_balance
    );

    // (f) Out-of-scope period request refuses BEFORE loading any leg or entry.
    let out_period_err = h
        .book
        .scoped_period_activity(
            &h.cx(),
            AUDITOR,
            &ordinary_cap,
            &["FY2026-P04".into()],
            Some(settled_at),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(out_period_err.code, "FA-REF-011");
    assert!(out_period_err.message.contains("`periods`"));

    // (g) A `known_at_most`-pinned token refuses HEAD (`known_at: None`) before
    // resolving HEAD to a sequence (no HEAD oracle).
    let head_err = h
        .book
        .scoped_period_activity(&h.cx(), AUDITOR, &ordinary_cap, &periods, None)
        .unwrap()
        .unwrap_err();
    assert_eq!(head_err.code, "FA-REF-011");
    assert!(head_err.message.contains("`known_at`"));

    // (h) `read_scoped_period_activity` enforces account-subtree, period, and
    // temporal caveats against the retained certificate's bound scope.
    assert!(
        h.book
            .read_scoped_period_activity(&h.cx(), VId(44), &rev_cap, &retained_1.digest)
            .unwrap()
            .is_err(),
        "different-subtree token must not read retained scoped certificate"
    );
    let p04_cap = h.issue_subtree_token(
        VId(48),
        Profile::Human,
        &["read"],
        &["1000"],
        Some(&["FY2026-P04"]),
        (None, false),
    );
    let p04_read_err = h
        .book
        .read_scoped_period_activity(&h.cx(), VId(48), &p04_cap, &retained_1.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!(p04_read_err.code, "FA-REF-011");

    let head = h.book.head(&h.cx()).unwrap();
    let period_refusal = h
        .book
        .scoped_period_activity(
            &h.cx(),
            VId(48),
            &p04_cap,
            &periods,
            Some(CommitSeq(head.0 + 1)),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(period_refusal.code, "FA-REF-011");
    assert!(period_refusal.message.contains("`periods`"));
    let earlier_pin_cap = h.issue_subtree_token(
        VId(49),
        Profile::Human,
        &["read"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (Some(CommitSeq(settled_at.0 - 1)), false),
    );
    let earlier_read_err = h
        .book
        .read_scoped_period_activity(&h.cx(), VId(49), &earlier_pin_cap, &retained_1.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!(earlier_read_err.code, "FA-REF-011");

    // Explicit recorded and period caveats refuse before replay validates the
    // report or resolves its chart.
    let head_before_replays = h.book.head(&h.cx()).unwrap();
    let mut damaged_output = certified.certificate.clone();
    damaged_output.output_digest[0] ^= 0xFF;
    for (actor, token, caveat) in [
        (VId(49), &earlier_pin_cap, "`known_at`"),
        (VId(48), &p04_cap, "`periods`"),
    ] {
        for certificate in [&certified.certificate, &damaged_output] {
            let refused = h
                .book
                .replay_scoped_period_activity(&h.cx(), actor, token, certificate, None)
                .unwrap()
                .unwrap_err();
            assert_eq!(refused.code, "FA-REF-011");
            assert!(refused.message.contains(caveat));
        }
    }
    assert_eq!(h.book.head(&h.cx()).unwrap(), head_before_replays);
}

#[test]
fn scoped_period_activity_preserves_promoted_summary_historical_postings() {
    let mut h = ScopedHarness::new();
    let usd = h.usd;

    // Post historical activity to leaf `1010` before it is promoted to summary.
    h.post(
        ymd(3, 5),
        b"e-before-promote",
        &[
            ("1010", Side::Debit, usd, 30_000),
            ("4000", Side::Credit, usd, 30_000),
        ],
    );
    // Promote `1010` from leaf to summary on 2026-03-10, then open child leaf `1011`.
    let cx = h.cx();
    h.runtime
        .block_on(h.book.promote_to_summary(
            &cx,
            "1010",
            ymd(3, 10),
            OWNER,
            ymd(3, 10),
            b"promote-1010",
            &owner_cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.open_account(
            &cx,
            &AccountSpec {
                code: "1011".into(),
                name: "Operating Cash Checking".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: Some("1010".into()),
                limit: None,
            },
            ymd(3, 11),
            None,
            OWNER,
            ymd(3, 11),
            b"open-1011",
            &owner_cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    // Post to the new child leaf `1011` and an unrelated account outside `1010`.
    h.post(
        ymd(3, 15),
        b"e-child-leaf",
        &[
            ("1011", Side::Debit, usd, 45_000),
            ("4000", Side::Credit, usd, 45_000),
        ],
    );
    h.post(
        ymd(3, 16),
        b"e-outside",
        &[
            ("5000", Side::Debit, usd, 12_000),
            ("2000", Side::Credit, usd, 12_000),
        ],
    );

    let head = h.book.head(&h.cx()).unwrap();
    let cap = h.issue_subtree_token(
        AUDITOR,
        Profile::Human,
        &["read", "produce"],
        &["1010"],
        Some(&["FY2026-P03"]),
        (Some(head), false),
    );
    let periods = vec!["FY2026-P03".to_string()];
    let certified = h
        .book
        .certify_scoped_period_activity(&h.cx(), AUDITOR, &cap, &periods, Some(head))
        .unwrap()
        .unwrap();

    // Must decode ONLY the 2 entries touching `1010` / `1011`, never `e-outside`!
    assert_eq!(certified.report.work.entries_decoded, 2);
    // Both historical postings on promoted summary `1010` and new postings on `1011` must appear.
    let rows: Vec<(&str, i128, i128)> = certified
        .report
        .trial_balance
        .rows
        .iter()
        .map(|r| (r.code.as_str(), r.debits, r.credits))
        .collect();
    assert_eq!(rows, vec![("1010", 30_000, 0), ("1011", 45_000, 0)]);
    assert_eq!(
        certified.report.trial_balance.unit_totals.get(&usd.0),
        Some(&(75_000, 0))
    );
    // Replays cleanly at the bound chart epoch.
    let replayed = h
        .book
        .replay_scoped_period_activity(&h.cx(), AUDITOR, &cap, &certified.certificate, None)
        .unwrap()
        .unwrap();
    assert_eq!(replayed.trial_balance, certified.report.trial_balance);
}

#[test]
fn scoped_period_activity_folds_posting_resolution_legs_and_releases_pending_hold() {
    let mut h = ScopedHarness::new();
    let usd = h.usd;

    // 1. Hold a mixed-scope pending reservation ($400.00 Debit 1010, Credit 4000),
    //    then resolve it with `Disposition::Posts` (partial posted sub-vector $250.00).
    let held = h.post_pending(
        ymd(3, 12),
        b"e-pending-to-post",
        &[
            ("1010", Side::Debit, usd, 40_000),
            ("4000", Side::Credit, usd, 40_000),
        ],
    );
    let posted_legs = vec![
        LegPayload::simple(Side::Debit, h.acc("1010"), Amount::new(usd, 25_000)),
        LegPayload::simple(Side::Credit, h.acc("4000"), Amount::new(usd, 25_000)),
    ];
    let cx = h.cx();
    let resolve_post = EntryPayload {
        schema_minor: 0,
        book_id: h.book.context().book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::RESOLUTION,
        effective_date: ymd(3, 14),
        document_date: None,
        description: h.book.seal_text(&cx, "Post resolved hold").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&posted_legs).unwrap(),
        legs: posted_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"e-resolve-post".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x44; 32]),
            intent_kind: 1,
        },
        principal_ref: OWNER,
        session_ref: None,
        evidence: h.evidence.clone(),
        supersession: Vec::new(),
        pending: Some(Pending {
            timeout_ns: None,
            resolution_of: Some(fa_model::EntryRef {
                vid: held.0,
                entry_digest: held.1,
            }),
            disposition: Some(Disposition::Posts {
                source_ordinals: vec![0, 1],
            }),
        }),
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    };
    h.runtime
        .block_on(h.book.post(
            &cx,
            PostRequest {
                proposal: resolve_post,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: owner_cap(&["post", "hold"]),
            },
        ))
        .unwrap()
        .unwrap();

    // 2. Also keep one still-outstanding pending hold inside the subtree ($100.00).
    h.post_pending(
        ymd(3, 16),
        b"e-pending-open",
        &[
            ("1020", Side::Debit, usd, 10_000),
            ("4000", Side::Credit, usd, 10_000),
        ],
    );

    let head = h.book.head(&h.cx()).unwrap();
    let cap = h.issue_subtree_token(
        AUDITOR,
        Profile::Human,
        &["read", "produce"],
        &["1000"],
        Some(&["FY2026-P03"]),
        (Some(head), false),
    );
    let periods = vec!["FY2026-P03".to_string()];
    let certified = h
        .book
        .certify_scoped_period_activity(&h.cx(), AUDITOR, &cap, &periods, Some(head))
        .unwrap()
        .unwrap();

    // Compare against whole-book period activity projected onto subtree `1000` (`1010`, `1020`).
    let whole = h
        .book
        .period_activity(&h.cx(), &periods, Some(head))
        .unwrap();
    let expected_rows: Vec<_> = whole
        .rows
        .into_iter()
        .filter(|r| r.code == "1010" || r.code == "1020")
        .collect();
    assert_eq!(certified.report.trial_balance.rows, expected_rows);
    assert_eq!(
        certified.report.trial_balance.unit_totals.get(&usd.0),
        Some(&(25_000, 0))
    );
    assert_eq!(
        certified
            .report
            .trial_balance
            .pending_unit_totals
            .get(&usd.0),
        Some(&(10_000, 0))
    );
    // Mixed-scope entries remain unobservable under ordinary Read (zero entry disclosure).
    assert!(certified.report.observable_entries.is_empty());

    let replayed = h
        .book
        .replay_scoped_period_activity(&h.cx(), AUDITOR, &cap, &certified.certificate, None)
        .unwrap()
        .unwrap();
    assert_eq!(replayed.trial_balance, certified.report.trial_balance);
}
