//! Shared in-memory substrate harness and legacy bootstrap fixtures used across
//! the split `fa-journal` Genesis integration test binaries (`fa-r8zg.5`).
#![allow(dead_code, unused_imports)]

pub(crate) use asupersync::runtime::{Runtime, RuntimeBuilder};
pub(crate) use asupersync::{Budget, Cx};
pub(crate) use fa_journal::evidence::{
    Document, DocumentAdded, EvidenceAttached, Storage, SupplementalEvidence, add_document,
    add_document_external, attach_evidence, document_record, document_vid, fetch_document,
    read_document, supplements_of,
};
pub(crate) use fa_journal::post::read_entry;
pub(crate) use fa_journal::rows::{
    applied, book_root, edge_id, leg_vid, resolution_vid, reversal_vid, scalar_props,
};
pub(crate) use fa_journal::*;
pub(crate) use fa_model::symbols::{property, relation};
pub(crate) use fa_model::{
    ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
    EvidenceRef, Id128, LegPayload, Oid, Pending, SealKey, Settlement, Supersession,
    SupersessionKind, SymbolTable, account_vid, entry_vid, period_vid,
};
pub(crate) use fa_money::{Amount, Side, UnitId, UnitRegistry};
pub(crate) use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState, PeriodTransition};
pub(crate) use fgdb::{Database, DatabaseKeys, MemVfs};
pub(crate) use fgdb_types::context::PurposeContexts;
pub(crate) use fgdb_types::ids::DatabaseSecurityNamespaceId;
pub(crate) use fgdb_types::{CanonicalScalar, VId};

#[path = "../support/signed_approval.rs"]
pub(crate) mod signed_approval;

pub(crate) const PRINCIPAL: VId = VId(7);

/// Registry tags (`evidence_policy.toml`) the evidence tests name.
pub(crate) const INVOICE: u8 = 1;
pub(crate) const RECEIPT: u8 = 3;
pub(crate) const HUMAN_UPLOAD: u8 = 3;
pub(crate) const AGENT_UPLOAD: u8 = 4;
pub(crate) const ROLE_SOURCE: u8 = 1;
pub(crate) const REVIEWER: VId = VId(8);
pub(crate) const OTHER_REVIEWER: VId = VId(9);
/// The Human approver of a hold's release (not its preparer).
pub(crate) const RELEASE_APPROVER: VId = VId(71);
/// `evidence_policy.toml` kind tag of a bank statement (contract 1 governs it).
pub(crate) const BANK_STATEMENT: u8 = 5;
pub(crate) const AGENT: VId = VId(31);
pub(crate) const APPROVER: VId = VId(70);

pub(crate) struct Harness {
    pub(crate) runtime: Runtime,
    pub(crate) root: Cx,
    pub(crate) db: Database<MemVfs>,
    pub(crate) legacy_storage: Option<(MemVfs, DatabaseKeys)>,
    pub(crate) book: BookContext,
    pub(crate) usd: UnitId,
    pub(crate) cash: VId,
    pub(crate) rent: VId,
    pub(crate) assets: VId,
    pub(crate) receivable: VId,
    pub(crate) revenue: VId,
    pub(crate) march: String,
    pub(crate) april: String,
    /// A real source document recorded at setup; every proposal cites it
    /// (FA-INV-05 `evidence-minimum`).
    pub(crate) evidence: Vec<EvidenceRef>,
}

impl Harness {
    pub(crate) fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    pub(crate) fn day(&self) -> DateDay {
        DateDay::from_ymd(2026, 3, 15).unwrap()
    }

    pub(crate) fn proposal(
        &self,
        legs: Vec<LegPayload>,
        key: &[u8],
        class: EntryClass,
    ) -> EntryPayload {
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        EntryPayload {
            schema_minor: 0,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: self.day(),
            document_date: None,
            description: Erasable::seal(
                &"March rent".to_string(),
                None,
                &self.book.seal_key,
                [1; 32],
                [2; 24],
            ),
            effective_period: None,
            legs,
            control: None,
            unit_totals,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub(crate) fn rent_legs(&self, cents: i128) -> Vec<LegPayload> {
        vec![
            LegPayload::simple(Side::Debit, self.rent, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, cents)),
        ]
    }

    pub(crate) fn reversal_of(&self, target: EntryRef, cents: i128, key: &[u8]) -> EntryPayload {
        let legs = vec![
            LegPayload::simple(Side::Credit, self.rent, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Debit, self.cash, Amount::new(self.usd, cents)),
        ];
        let mut p = self.proposal(legs, key, EntryClass::REVERSAL);
        p.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        p
    }

    /// A hold: the legs are reserved, never posted (plan §5.4).
    pub(crate) fn pending(&self, legs: Vec<LegPayload>, key: &[u8]) -> EntryPayload {
        let mut p = self.proposal(legs, key, EntryClass::PENDING);
        p.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        });
        p
    }

    /// `Resolution(Posts)`: the posted sub-vector with its source ordinals.
    pub(crate) fn resolution_posts(
        &self,
        target: EntryRef,
        legs: Vec<LegPayload>,
        source_ordinals: Vec<u16>,
        key: &[u8],
    ) -> EntryPayload {
        let mut p = self.proposal(legs, key, EntryClass::RESOLUTION);
        p.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(target),
            disposition: Some(Disposition::Posts { source_ordinals }),
        });
        p
    }

    /// `Resolution(Voids)`: no legs, the `ReservationRelease` control.
    pub(crate) fn resolution_voids(&self, target: EntryRef, key: &[u8]) -> EntryPayload {
        let mut p = self.proposal(Vec::new(), key, EntryClass::RESOLUTION);
        p.control = Some(ControlPayload::ReservationRelease);
        p.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(target),
            disposition: Some(Disposition::Voids),
        });
        p
    }

    /// An invoice: Dr receivable / Cr revenue.
    pub(crate) fn invoice(&self, cents: i128, key: &[u8]) -> EntryPayload {
        let legs = vec![
            LegPayload::simple(Side::Debit, self.receivable, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Credit, self.revenue, Amount::new(self.usd, cents)),
        ];
        self.proposal(legs, key, EntryClass::ORIGINAL)
    }

    /// A receipt: Dr cash / Cr receivable, the credit leg applying `settles`.
    pub(crate) fn receipt(
        &self,
        cents: i128,
        settles: Vec<Settlement>,
        key: &[u8],
    ) -> EntryPayload {
        let mut credit =
            LegPayload::simple(Side::Credit, self.receivable, Amount::new(self.usd, cents));
        credit.settles = settles;
        let legs = vec![
            LegPayload::simple(Side::Debit, self.cash, Amount::new(self.usd, cents)),
            credit,
        ];
        self.proposal(legs, key, EntryClass::ORIGINAL)
    }

    pub(crate) fn applied_to(&self, entry: VId, ordinal: u16) -> i128 {
        applied(
            &self
                .db
                .vertex(leg_vid(entry, ordinal))
                .unwrap()
                .expect("leg row"),
        )
        .unwrap()
        .unwrap_or(0)
    }

    /// The exact side-swap of a posted entry, read back from the book.
    pub(crate) fn reversal_of_entry(&self, target: EntryRef, key: &[u8]) -> EntryPayload {
        let (original, _) = read_entry(&self.db, target.vid)
            .unwrap()
            .expect("target row");
        let legs = original
            .proposal
            .legs
            .iter()
            .map(|l| {
                LegPayload::simple(
                    if l.side == Side::Debit {
                        Side::Credit
                    } else {
                        Side::Debit
                    },
                    l.account_ref,
                    l.amount,
                )
            })
            .collect();
        let mut p = self.proposal(legs, key, EntryClass::REVERSAL);
        p.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        p
    }

    pub(crate) fn request(&self, proposal: EntryPayload, ops: &[&str]) -> PostRequest {
        let holder = proposal.principal_ref;
        PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(holder, ops).expect("registered ops"),
        }
    }

    pub(crate) fn document(&self, kind: u8, grade: u8, bytes: &[u8]) -> Document {
        Document {
            book_id: self.book.book_id,
            kind,
            mime: "text/plain".into(),
            grade,
            retrieved_by: PRINCIPAL,
            bytes: bytes.to_vec(),
        }
    }

    pub(crate) fn add_document(&mut self, doc: &Document) -> Result<DocumentAdded, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { add_document(db, &ctx, book, doc).await })
            .expect("kernel")
    }

    pub(crate) fn post(&mut self, req: PostRequest) -> Result<Posted, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
    }

    pub(crate) fn post_pair(
        &mut self,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Result<(Posted, Posted), Refusal> {
        let ctx = self.ctx();
        self.runtime
            .block_on(fa_journal::post::post_replacement_pair(
                &mut self.db,
                &ctx,
                &self.book,
                reversal,
                replacement,
                None,
            ))
            .expect("kernel")
    }

    pub(crate) fn transition(
        &mut self,
        code: &str,
        t: PeriodTransition,
        key: &[u8],
    ) -> Result<Transitioned, Refusal> {
        let seal_key = self.book.seal_key.clone();
        let description =
            || Erasable::seal(&"period".to_string(), None, &seal_key, [3; 32], [4; 24]);
        let from = self
            .db
            .vertex(period_vid("cal", code))
            .unwrap()
            .map(|row| PeriodRow::decode(&row).unwrap().state);
        let legal = from.and_then(|from| {
            fa_time::period::transition(from, t)
                .ok()
                .map(|to| (from, to))
        });
        let approvals = match (t, legal) {
            (PeriodTransition::Lock | PeriodTransition::Reopen { .. }, Some((from, to))) => {
                let period =
                    fa_journal::policy::calendar_period(&self.book, code).expect("calendar period");
                let digest = transition_proposal(
                    &self.book,
                    &period,
                    from,
                    to,
                    PRINCIPAL,
                    1,
                    key,
                    description(),
                )
                .proposal_digest()
                .expect("digest");
                vec![self.approve_transition(digest)]
            }
            _ => Vec::new(),
        };
        let description = description();
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move {
                transition_period(
                    db,
                    &ctx,
                    book,
                    code,
                    t,
                    PRINCIPAL,
                    1,
                    key,
                    description,
                    &Capability::embedded(PRINCIPAL, &["close", "reopen", "post"]).expect("ops"),
                    &approvals,
                )
                .await
            })
            .expect("kernel")
    }

    /// A Human approver other than the preparer records an approval of `digest`.
    pub(crate) fn approve_transition(&mut self, digest: [u8; 32]) -> fa_model::ApprovalRef {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let req = ApprovalRequest {
            capability: Capability::embedded(VId(70), &["approve"]).expect("approve"),
            approved_proposal_digest: digest,
            role: 0,
        };
        self.runtime
            .block_on(signed_approval::approve(db, &ctx, book, req, None))
            .expect("kernel")
            .expect("approval recorded")
            .approval()
    }

    pub(crate) fn period_state(&self, code: &str) -> PeriodState {
        PeriodRow::decode(
            &self
                .db
                .vertex(period_vid("cal", code))
                .unwrap()
                .expect("period row"),
        )
        .unwrap()
        .state
    }

    /// A raw substrate write outside every kernel law: the corruption an
    /// insider or a storage fault could leave behind.
    pub(crate) fn write_raw(&mut self, batch: fgdb::WriteBatch) {
        let ctx = self.ctx();
        let db = &mut self.db;
        self.runtime
            .block_on(async move { db.write(&ctx.commit(), batch).await })
            .expect("raw write");
    }

    pub(crate) fn post_citing(&mut self, doc: &Document, key: &[u8]) -> Result<Posted, Refusal> {
        let mut p = self.proposal(self.rent_legs(7_000), key, EntryClass::ORIGINAL);
        p.evidence = vec![doc.evidence_ref(ROLE_SOURCE)];
        let req = self.request(p, &["post"]);
        self.post(req)
    }

    pub(crate) fn attach(
        &mut self,
        s: &SupplementalEvidence,
        ops: &[&str],
    ) -> Result<EvidenceAttached, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let cap = Capability::embedded(s.attached_by, ops).expect("registered ops");
        self.runtime
            .block_on(async move { attach_evidence(db, &ctx, book, &cap, s).await })
            .expect("kernel")
    }

    pub(crate) fn review_as(
        &mut self,
        cap: &Capability,
        reviewer: VId,
        document: Oid,
        against: Vec<Oid>,
    ) -> Result<Attested, Refusal> {
        let ctx = self.ctx();
        // A reviewer who registered a key to approve signs its reviews too.
        let signer = signed_approval::current_signer(&self.db, &self.book, reviewer).unwrap();
        let signer = signer
            .as_ref()
            .map(|key| key as &dyn fa_journal::principal_key::PrincipalSigner);
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move {
                record_review(db, &ctx, book, cap, signer, reviewer, document, against).await
            })
            .expect("kernel")
    }

    pub(crate) fn review(
        &mut self,
        reviewer: VId,
        document: Oid,
        against: Vec<Oid>,
    ) -> Result<Attested, Refusal> {
        let cap = Capability::embedded(reviewer, &["approve"]).expect("approve");
        self.review_as(&cap, reviewer, document, against)
    }

    pub(crate) fn statement(&self, text: &str, nonce: u8) -> Erasable<String> {
        Erasable::seal(
            &text.to_string(),
            None,
            &self.book.seal_key,
            [nonce; 32],
            [nonce; 24],
        )
    }

    pub(crate) fn assert_manually(
        &mut self,
        holder: VId,
        proposal: &EntryPayload,
        reason: u16,
        statement: Erasable<String>,
    ) -> Result<Attested, Refusal> {
        let ctx = self.ctx();
        let cap = Capability::embedded(holder, &["post"]).expect("post");
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move {
                record_manual_assertion(db, &ctx, book, &cap, None, proposal, reason, statement)
                    .await
            })
            .expect("kernel")
    }

    /// Write `a` as a stored Attestation with every mirror right, outside
    /// every law: a forged row the kernel would never have recorded.
    pub(crate) fn forge(&mut self, a: &fa_journal::attestation::Attestation) -> VId {
        use fa_journal::attestation::CapabilityBinding;
        use fa_model::symbols::label;
        let vid = a.vid().expect("an identity");
        let binding = CapabilityBinding {
            profile: fa_policy::Profile::Human,
            capability_commitment: [0xf0; 32],
        };
        let mut props = vec![
            (
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(a.canonical_bytes(&binding).unwrap()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(a.signed_digest().unwrap().to_vec()).unwrap(),
            ),
            (
                property::BOOK_ID,
                CanonicalScalar::bytes(a.book_id.0.to_vec()).unwrap(),
            ),
            (
                property::CODE,
                CanonicalScalar::ucs_basic_text(a.claim.name()).unwrap(),
            ),
        ];
        props.sort_by_key(|(k, _)| k.0);
        let mut batch = fgdb::WriteBatch::new(relation::ATTESTS);
        batch.create_vertex(vid, vec![label::ATTESTATION], props);
        self.write_raw(batch);
        vid
    }

    pub(crate) fn transfer(
        &mut self,
        holder: VId,
        document: Oid,
        from: VId,
        to: VId,
    ) -> Result<fa_journal::CustodyMoved, Refusal> {
        let ctx = self.ctx();
        let cap = Capability::embedded(holder, &["post"]).expect("post");
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(
                async move { transfer_custody(db, &ctx, book, &cap, document, from, to).await },
            )
            .expect("kernel")
    }

    pub(crate) fn import(
        &mut self,
        cap: &Capability,
        source: fa_model::IntakeSource,
        key: &[u8],
        documents: Vec<Document>,
    ) -> Result<fa_journal::ImportRecorded, Refusal> {
        let ctx = self.ctx();
        let req = fa_journal::ImportRequest {
            principal: cap.holder(),
            source,
            idempotency_key: key.to_vec(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            description: Erasable::seal(
                &"import run".to_string(),
                None,
                &self.book.seal_key,
                [21; 32],
                [21; 24],
            ),
            documents,
        };
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { import_run(db, &ctx, book, cap, req).await })
            .expect("kernel")
    }

    /// Write a Document vertex outside every law, with every mirror right
    /// and `custody_len` as given (absent: a document with no receipt).
    pub(crate) fn write_document_raw(&mut self, doc: &Document, custody_len: Option<i64>) {
        use fa_model::symbols::label;
        let mut props = vec![
            (
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(doc.canonical_bytes().unwrap()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(doc.doc_commit().to_vec()).unwrap(),
            ),
            (
                property::BOOK_ID,
                CanonicalScalar::bytes(doc.book_id.0.to_vec()).unwrap(),
            ),
            (
                property::CODE,
                CanonicalScalar::ucs_basic_text("Invoice").unwrap(),
            ),
        ];
        if let Some(n) = custody_len {
            props.push((property::CUSTODY_LEN, CanonicalScalar::Int(n)));
        }
        props.sort_by_key(|(k, _)| k.0);
        let mut batch = fgdb::WriteBatch::new(relation::CUSTODY_OF);
        batch.create_vertex(document_vid(&doc.oid()), vec![label::DOCUMENT], props);
        self.write_raw(batch);
    }

    /// Write a custody event outside every law, with every mirror right.
    pub(crate) fn write_event_raw(&mut self, event: &fa_journal::CustodyEvent) {
        use fa_model::symbols::label;
        let vid = fa_journal::custody::custody_vid(event.book_id, &event.document_oid, event.index);
        let mut props = vec![
            (
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(event.canonical_bytes().unwrap()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(event.digest().unwrap().to_vec()).unwrap(),
            ),
            (
                property::BOOK_ID,
                CanonicalScalar::bytes(event.book_id.0.to_vec()).unwrap(),
            ),
        ];
        props.sort_by_key(|(k, _)| k.0);
        let event_label = if event.index == 0 {
            label::IMPORT_RECEIPT
        } else {
            label::CUSTODY_TRANSFER
        };
        let mut batch = fgdb::WriteBatch::new(relation::CUSTODY_OF);
        batch.create_vertex(vid, vec![event_label], props);
        self.write_raw(batch);
    }

    pub(crate) fn set_custody_len(&mut self, oid: &Oid, n: i64) {
        let mut batch = fgdb::WriteBatch::new(relation::CUSTODY_OF);
        batch.set_vertex_property(
            document_vid(oid),
            property::CUSTODY_LEN,
            Some(CanonicalScalar::Int(n)),
        );
        self.write_raw(batch);
    }

    pub(crate) fn add_external_to<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        store: &BlobStore<V>,
        doc: &Document,
    ) -> Result<DocumentAdded, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { add_document_external(db, &ctx, book, store, doc).await })
            .expect("kernel")
    }

    pub(crate) fn fetch_from<V: asupersync::fs::Vfs + Clone>(
        &self,
        store: &BlobStore<V>,
        oid: &Oid,
    ) -> Result<Option<Document>, Refusal> {
        let ctx = self.ctx();
        let db = &self.db;
        self.runtime
            .block_on(async move { fetch_document(db, &ctx, store, oid).await })
            .expect("kernel")
    }

    pub(crate) fn add_external(
        &mut self,
        store: &BlobStore<fgdb::MemVfs>,
        doc: &Document,
    ) -> Result<DocumentAdded, Refusal> {
        self.add_external_to(store, doc)
    }

    pub(crate) fn fetch(
        &self,
        store: &BlobStore<fgdb::MemVfs>,
        oid: &Oid,
    ) -> Result<Option<Document>, Refusal> {
        self.fetch_from(store, oid)
    }

    pub(crate) fn place_hold(
        &mut self,
        cap: &Capability,
        subjects: Vec<VId>,
        authority: Oid,
        key: &[u8],
    ) -> Result<LegalHoldPlaced, Refusal> {
        self.place_reach(cap, HoldReach::Subjects(subjects), authority, key)
    }

    pub(crate) fn place_reach(
        &mut self,
        cap: &Capability,
        reach: HoldReach,
        authority: Oid,
        key: &[u8],
    ) -> Result<LegalHoldPlaced, Refusal> {
        let ctx = self.ctx();
        let req = LegalHoldRequest {
            principal: cap.holder(),
            reach,
            authority,
            effective_date: DateDay::from_ymd(2026, 3, 20).unwrap(),
            idempotency_key: key.to_vec(),
            description: self.statement("legal hold", 61),
        };
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { place_legal_hold(db, &ctx, book, cap, req).await })
            .expect("kernel")
    }

    pub(crate) fn plan_hold_release(&self, hold: VId, key: &[u8]) -> Result<ReleasePlan, Refusal> {
        let cap = Capability::embedded(PRINCIPAL, &["hold"]).expect("hold");
        plan_release(
            &self.db,
            &self.book,
            &cap,
            hold,
            PRINCIPAL,
            DateDay::from_ymd(2026, 3, 25).unwrap(),
            key,
            self.statement("hold release", 62),
        )
        .expect("kernel")
    }

    pub(crate) fn release_hold(
        &mut self,
        plan: &ReleasePlan,
        approvals: &[fa_model::ApprovalRef],
    ) -> Result<LegalHoldReleased, Refusal> {
        let ctx = self.ctx();
        let cap = Capability::embedded(plan.principal_ref, &["hold"]).expect("hold");
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(
                async move { release_legal_hold(db, &ctx, book, &cap, plan, approvals).await },
            )
            .expect("kernel")
    }

    pub(crate) fn approve_digest(
        &mut self,
        approver: VId,
        digest: [u8; 32],
    ) -> Result<fa_model::ApprovalRef, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let req = ApprovalRequest {
            capability: Capability::embedded(approver, &["approve"]).expect("approve"),
            approved_proposal_digest: digest,
            role: 0,
        };
        self.runtime
            .block_on(signed_approval::approve(db, &ctx, book, req, None))
            .expect("kernel")
            .map(|a| a.approval())
    }

    /// The approval an earlier version kept on a book of its own time: the
    /// approval body alone, with no signature. A book without posting-key
    /// coverage predates principal keys and cannot register one until it is
    /// recovered, so its own history is the only source of an approval there.
    /// No current path records one.
    pub(crate) fn historical_approval(
        &mut self,
        approver: VId,
        digest: [u8; 32],
    ) -> fa_model::ApprovalRef {
        self.raw_approval(approver, digest, None)
    }

    /// An approval written past the kernel. It names the key `approver`
    /// registered and carries a signature that key never gave.
    pub(crate) fn forged_approval(
        &mut self,
        approver: VId,
        digest: [u8; 32],
    ) -> fa_model::ApprovalRef {
        let held = fa_journal::principal_key::read_principal_keys(&self.db, &self.book, approver)
            .unwrap()
            .pop()
            .expect("a registered key")
            .key;
        let forged = fa_journal::principal_key::PrincipalSignature {
            scheme: fa_journal::principal_key::SCHEME_ED25519,
            generation: held.generation,
            key_id: held.key_id(),
            bytes: [0; 64],
        };
        self.raw_approval(approver, digest, Some(&forged))
    }

    fn raw_approval(
        &mut self,
        approver: VId,
        digest: [u8; 32],
        signature: Option<&fa_journal::principal_key::PrincipalSignature>,
    ) -> fa_model::ApprovalRef {
        let epoch = fa_journal::policy::security_policy_epoch(&self.db).unwrap();
        let approval = fa_journal::principal_key::Approval::by(
            &Capability::embedded(approver, &["approve"]).expect("approve"),
            Op::Approve,
            self.book.book_id,
            digest,
            epoch,
            0,
        )
        .unwrap()
        .unwrap();
        let vid = fa_journal::policy::approval_vid(self.book.book_id, approver, &digest, epoch);
        let mut props = vec![
            (
                property::FA_PAYLOAD,
                CanonicalScalar::bytes(approval.record_bytes(signature).unwrap()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                CanonicalScalar::bytes(approval.digest().unwrap().to_vec()).unwrap(),
            ),
        ];
        props.sort_by_key(|(key, _)| key.0);
        let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
        batch.create_vertex(vid, vec![fa_model::symbols::label::APPROVAL], props);
        self.write_raw(batch);
        fa_model::ApprovalRef {
            approval_vid: vid,
            approved_digest: digest,
        }
    }

    pub(crate) fn erase(&self, cap: &Capability, subject: VId) -> Refusal {
        fa_journal::evidence::erasure_cut(&self.db, &self.book, cap, subject).expect("kernel")
    }

    /// Revoke `revoked` (plan §14.2) under the issuer's capability.
    pub(crate) fn revoke(&mut self, revoked: &Capability, n: u8) {
        let ctx = self.ctx();
        let req = RevocationRequest {
            capability: Capability::embedded(PRINCIPAL, &["issue_capability"]).expect("issue"),
            revoked: revoked.commitment().expect("commitment"),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            idempotency_key: vec![b'r', n],
            description: self.statement("revocation", n),
        };
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { revoke_capability(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("revoked");
    }

    pub(crate) fn holds_on(&self, subject: VId) -> Vec<VId> {
        active_legal_holds(&self.db, self.book.book_id, subject).expect("kernel")
    }

    pub(crate) fn tick(&mut self, observed_utc_ns: u64, key: &[u8], nonce: u8) -> Ticked {
        let ctx = self.ctx();
        let req = TickRequest {
            observed_utc_ns,
            source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok: true,
            principal_ref: PRINCIPAL,
            capability: Capability::embedded(PRINCIPAL, &["witness"]).expect("witness"),
            idempotency_key: key.to_vec(),
            description: self.statement("tick", nonce),
        };
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { record_tick(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("tick recorded")
    }

    pub(crate) fn sweep_expiry(&mut self) -> Swept {
        let system = fa_journal::rows::system_principal(self.book.book_id);
        let capability = Capability::new(system, Profile::System, &[Op::Post], system)
            .expect("a System capability");
        self.sweep_timed(capability, 8).expect("swept")
    }

    pub(crate) fn sweep_timed(
        &mut self,
        capability: Capability,
        max_batch: usize,
    ) -> Result<Swept, Refusal> {
        let ctx = self.ctx();
        let req = SweepRequest {
            principal_ref: capability.holder(),
            capability,
            max_batch,
        };
        let db = &mut self.db;
        let book = &self.book;
        let mut nonce = 70u8;
        self.runtime
            .block_on(async move {
                let mut describe = |text: &str| {
                    nonce += 1;
                    Ok(Erasable::seal(
                        &text.to_string(),
                        None,
                        &book.seal_key,
                        [nonce; 32],
                        [nonce; 24],
                    ))
                };
                sweep(db, &ctx, book, &req, &mut describe).await
            })
            .expect("kernel")
    }

    pub(crate) fn derive_view(
        &mut self,
        cap: &Capability,
        store: &BlobStore<fgdb::MemVfs>,
        oid: Oid,
    ) -> Result<ViewDerived, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { derive_redacted_view(db, &ctx, book, cap, store, oid).await })
            .expect("kernel")
    }

    pub(crate) fn read_for(
        &mut self,
        cap: &Capability,
        store: &BlobStore<fgdb::MemVfs>,
        oid: Oid,
    ) -> Result<DocumentRead, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { read_document_for(db, &ctx, book, cap, store, oid).await })
            .expect("kernel")
    }

    pub(crate) fn post_plan(
        &mut self,
        request: PostRequest,
    ) -> Result<fa_intents::PostPlan, Refusal> {
        assert!(request.plan_certificate.is_none());
        let intent =
            fa_intents::PostIntent::new(request.proposal, request.approvals).expect("typed intent");
        let ctx = self.ctx();
        plan_post(
            &mut self.db,
            &ctx,
            &self.book,
            request.capability,
            intent,
            None,
        )
        .expect("planning kernel")
    }

    pub(crate) fn publish_plan(
        &mut self,
        plan: fa_intents::PostPlan,
        capability: &Capability,
    ) -> Result<Posted, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let capability = capability.clone();
        self.runtime
            .block_on(async move { commit_plan(db, &ctx, book, capability, plan, None).await })
            .expect("plan commit kernel")
    }

    pub(crate) fn replacement_plan(
        &mut self,
        reversal: PostRequest,
        replacement: PostRequest,
    ) -> Result<fa_intents::ReplacementPlan, Refusal> {
        assert!(reversal.plan_certificate.is_none());
        assert!(replacement.plan_certificate.is_none());
        assert_eq!(
            reversal.capability.commitment().unwrap(),
            replacement.capability.commitment().unwrap()
        );
        let first = fa_intents::PostIntent::new(reversal.proposal, reversal.approvals).unwrap();
        let second =
            fa_intents::PostIntent::new(replacement.proposal, replacement.approvals).unwrap();
        let ctx = self.ctx();
        plan_replacement(
            &mut self.db,
            &ctx,
            &self.book,
            reversal.capability,
            first,
            second,
            None,
        )
        .expect("replacement planning kernel")
    }

    pub(crate) fn publish_replacement_plan(
        &mut self,
        plan: fa_intents::ReplacementPlan,
        capability: &Capability,
    ) -> Result<(Posted, Posted), Refusal> {
        let ctx = self.ctx();
        self.runtime
            .block_on(commit_replacement_plan(
                &mut self.db,
                &ctx,
                &self.book,
                capability.clone(),
                plan,
                None,
            ))
            .expect("replacement plan commit kernel")
    }

    pub(crate) fn planned_rent_correction(&self, target: EntryRef) -> (PostRequest, PostRequest) {
        (
            self.request(
                self.reversal_of_entry(target, b"portable-pair-reversal"),
                &["post"],
            ),
            self.request(
                replacement_proposal(
                    target,
                    self.proposal(
                        self.rent_legs(125),
                        b"portable-pair-replacement",
                        EntryClass::REPLACEMENT,
                    ),
                ),
                &["post"],
            ),
        )
    }

    pub(crate) fn batch(&self, key: &[u8], members: Vec<EntryPayload>) -> fa_intents::PostBatch {
        let intents = members
            .into_iter()
            .map(|p| fa_intents::PostIntent::new(p, Vec::new()).expect("typed intent"))
            .collect();
        fa_intents::PostBatch::new(key.to_vec(), intents).expect("a well-formed batch")
    }

    pub(crate) fn post_batch(
        &mut self,
        batch: fa_intents::PostBatch,
    ) -> Result<fa_journal::BatchPosted, Refusal> {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let capability = Capability::embedded(batch.principal(), &["post"]).unwrap();
        self.runtime
            .block_on(
                async move { fa_journal::post_batch(db, &ctx, book, capability, batch).await },
            )
            .expect("batch kernel")
    }

    /// The reference a batch member's settlement names for an earlier
    /// member: its identity-derived vid and its sealed digest.
    pub(crate) fn member_ref(&self, proposal: &EntryPayload) -> EntryRef {
        let sealed = proposal.clone().seal(Vec::new(), None).expect("seal");
        EntryRef {
            vid: entry_vid(
                self.book.book_id,
                &proposal.principal_ref.0.to_le_bytes(),
                &proposal.idempotency_key,
            ),
            entry_digest: sealed.entry_digest,
        }
    }

    pub(crate) fn planned_batch(
        &mut self,
        batch: fa_intents::PostBatch,
        capability: &Capability,
    ) -> Result<fa_intents::BatchPlan, Refusal> {
        let ctx = self.ctx();
        self.runtime
            .block_on(fa_journal::plan_batch_with_history(
                &mut self.db,
                &ctx,
                &self.book,
                capability.clone(),
                batch,
                None,
            ))
            .expect("batch planning kernel")
    }

    pub(crate) fn publish_batch_plan(
        &mut self,
        plan: fa_intents::BatchPlan,
        capability: &Capability,
    ) -> Result<fa_journal::BatchPosted, Refusal> {
        let ctx = self.ctx();
        self.runtime
            .block_on(fa_journal::commit_batch_plan(
                &mut self.db,
                &ctx,
                &self.book,
                capability.clone(),
                plan,
                None,
            ))
            .expect("batch plan commit kernel")
    }

    pub(crate) fn agent_capability(&self) -> Capability {
        fa_policy::Capability::new(
            AGENT,
            fa_policy::Profile::Agent,
            &[fa_policy::Op::Read, fa_policy::Op::Post],
            PRINCIPAL,
        )
        .expect("an agent may hold post")
    }

    pub(crate) fn approver_capability(&self) -> Capability {
        Capability::embedded(APPROVER, &["approve", "read"]).expect("approve")
    }

    pub(crate) fn draft_request(&self, capability: Capability) -> DraftRequest {
        DraftRequest {
            capability,
            effective_date: self.day(),
            description: self.statement("draft record", 9),
        }
    }

    pub(crate) fn agent_rent(&self, cents: i128, key: &[u8]) -> EntryPayload {
        let mut p = self.proposal(self.rent_legs(cents), key, EntryClass::ORIGINAL);
        p.principal_ref = AGENT;
        p
    }

    pub(crate) fn open_draft(
        &mut self,
        cap: Capability,
        name: &str,
    ) -> Result<DraftRecorded, Refusal> {
        let req = self.draft_request(cap);
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { open_draft(db, &ctx, book, name, req).await })
            .expect("draft kernel")
    }

    pub(crate) fn plan_draft(
        &mut self,
        cap: Capability,
        name: &str,
        proposal: EntryPayload,
    ) -> Result<DraftPlanned, Refusal> {
        let intent = fa_intents::PostIntent::new(proposal, Vec::new()).expect("typed intent");
        let req = self.draft_request(cap);
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { plan_into_draft(db, &ctx, book, name, intent, req).await })
            .expect("draft kernel")
    }

    pub(crate) fn promote(
        &mut self,
        cap: Capability,
        name: &str,
    ) -> Result<DraftPromoted, Refusal> {
        let req = self.draft_request(cap);
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { promote_draft(db, &ctx, book, name, req).await })
            .expect("draft kernel")
    }

    pub(crate) fn discard(
        &mut self,
        cap: Capability,
        name: &str,
    ) -> Result<DraftRecorded, Refusal> {
        let req = self.draft_request(cap);
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { discard_draft(db, &ctx, book, name, req).await })
            .expect("draft kernel")
    }

    pub(crate) fn draft(&self, name: &str) -> DraftView {
        read_draft(&self.db, &self.ctx().query(), &self.book, name)
            .expect("kernel")
            .expect("the draft exists")
    }

    /// Make `code` a summary from `on` (plan §5.6), refused or not.
    pub(crate) fn try_promote(
        &mut self,
        code: &str,
        on: &str,
    ) -> Result<fa_journal::AccountLifecycleRecorded, fa_journal::Refusal> {
        let day = DateDay::parse(on).unwrap();
        let ctx = self.ctx();
        let description = self.statement("Make the account a summary", 94);
        let capability = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
        self.runtime
            .block_on(fa_journal::promote_to_summary(
                &mut self.db,
                &ctx,
                &self.book,
                code,
                day,
                PRINCIPAL,
                day,
                format!("promote:{code}:{on}").as_bytes(),
                description,
                &capability,
            ))
            .expect("kernel")
    }

    /// Close `code` on `on`, recorded on [`Self::day`].
    pub(crate) fn try_close(
        &mut self,
        code: &str,
        on: &str,
    ) -> Result<fa_journal::AccountLifecycleRecorded, fa_journal::Refusal> {
        let closed_on = DateDay::parse(on).unwrap();
        let day = self.day();
        let ctx = self.ctx();
        let description = self.statement("Retire the account", 96);
        let capability = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
        self.runtime
            .block_on(fa_journal::close_account(
                &mut self.db,
                &ctx,
                &self.book,
                code,
                closed_on,
                PRINCIPAL,
                day,
                format!("close:{code}:{on}").as_bytes(),
                description,
                &capability,
            ))
            .expect("kernel")
    }
}

/// The handle and period of a fresh commit; `None` for a recorded outcome.
pub(crate) fn committed(p: &Posted) -> Option<(EntryRef, String)> {
    match p {
        Posted::Committed {
            entry_ref, period, ..
        } => Some((*entry_ref, period.clone())),
        Posted::AlreadyRecorded { .. } => None,
    }
}

pub(crate) fn replacement_proposal(target: EntryRef, mut proposal: EntryPayload) -> EntryPayload {
    proposal.class = EntryClass::REPLACEMENT;
    proposal.supersession = vec![Supersession {
        target,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];
    proposal
}

pub(crate) fn harness() -> Harness {
    harness_with_entities(Vec::new())
}

pub(crate) fn harness_with_entities(entities: Vec<LegalEntitySpec>) -> Harness {
    harness_configured(entities, None, None)
}

pub(crate) fn harness_configured(
    entities: Vec<LegalEntitySpec>,
    time_zone_policy: Option<TimeZonePolicy>,
    cash_limit: Option<BalanceLimit>,
) -> Harness {
    harness_configured_coverage(entities, time_zone_policy, cash_limit, true)
}

pub(crate) fn harness_legacy() -> Harness {
    harness_configured_coverage(Vec::new(), None, None, false)
}

pub(crate) fn harness_configured_coverage(
    entities: Vec<LegalEntitySpec>,
    time_zone_policy: Option<TimeZonePolicy>,
    cash_limit: Option<BalanceLimit>,
    coverage: bool,
) -> Harness {
    harness_with_calendar(
        entities,
        time_zone_policy,
        cash_limit,
        coverage,
        FiscalCalendar::monthly("cal", 1, 1).unwrap(),
        None,
    )
}

pub(crate) fn harness_with_calendar(
    entities: Vec<LegalEntitySpec>,
    time_zone_policy: Option<TimeZonePolicy>,
    cash_limit: Option<BalanceLimit>,
    coverage: bool,
    calendar: FiscalCalendar,
    opening_date: Option<DateDay>,
) -> Harness {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x5a; 32],
        DatabaseSecurityNamespaceId([0x5b; 32]),
        [0x5c; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys.clone()).await })
        .expect("open");
    let mut legacy_storage = None;

    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let book_id = Id128([9; 16]);
    let spec = BookSpec {
        book_id,
        name: "Test Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy,
        entities,
        opening_date,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    if !coverage {
        let coverage_vid = fa_journal::outcome::coverage_vid(book_id);
        let mut rows = db.vertices().unwrap();
        assert_eq!(rows.iter().filter(|row| row.vid == coverage_vid).count(), 1);
        rows.retain(|row| row.vid != coverage_vid);
        rows.sort_by_key(|row| row.birth_ordinal);
        let mut vertices = fgdb::WriteBatch::new(relation::IN_BOOK);
        for row in rows {
            assert!(
                row.labels
                    .iter()
                    .all(|label| *label != fa_model::symbols::label::ENTRY)
            );
            vertices.create_vertex(row.vid, row.labels, scalar_props(&row.props).unwrap());
        }
        let mut edges = std::collections::BTreeMap::new();
        for edge in db.edges_at(db.frontier().unwrap()).unwrap() {
            edges
                .entry(edge.entry.relation)
                .or_insert_with(|| fgdb::WriteBatch::new(edge.entry.relation))
                .add_edge(
                    edge.entry.eid,
                    edge.entry.src,
                    edge.entry.dst,
                    scalar_props(&edge.props).unwrap(),
                );
        }
        let vfs = ctx.commit().with_restriction(MemVfs::new).unwrap();
        let mut legacy = runtime
            .block_on(Database::create_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                keys.clone(),
            ))
            .unwrap();
        let mut txn = legacy.begin(&ctx.txn()).unwrap();
        let mut stages = vec![vertices];
        stages.extend(edges.into_values());
        txn.write_ordered(&mut legacy, stages).unwrap();
        runtime
            .block_on(txn.commit(&mut legacy, &ctx.commit()))
            .unwrap();
        legacy_storage = Some((vfs, keys));
        db = legacy;
    }
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };

    let chart = vec![
        AccountSpec {
            code: "1".into(),
            name: "Assets".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: false,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: Some("1".into()),
            limit: cash_limit,
        },
        AccountSpec {
            code: "6000".into(),
            name: "Rent".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "1200".into(),
            name: "Receivable".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: Some("1".into()),
            limit: None,
        },
        AccountSpec {
            code: "4000".into(),
            name: "Revenue".into(),
            account_type: 4,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    let installed = if coverage {
        runtime
            .block_on(async {
                install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &chart,
                    PRINCIPAL,
                    day,
                    b"chart-1",
                    Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("chart installs")
    } else {
        write_legacy_chart_bootstrap(&runtime, &mut db, &ctx, &book)
    };
    assert_eq!(installed.accounts, 5);
    assert_eq!(
        fa_journal::genesis::list_accounts(&db)
            .unwrap()
            .iter()
            .map(|a| a.code.as_str())
            .collect::<Vec<_>>(),
        vec!["1", "1000", "1200", "4000", "6000"]
    );

    let (_, periods) = if coverage {
        runtime
            .block_on(async {
                create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    PRINCIPAL,
                    fa_model::Erasable::seal(
                        &"periods".to_string(),
                        None,
                        &book.seal_key,
                        [1; 32],
                        [2; 24],
                    ),
                    &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("periods")
            .expect("admitted")
    } else {
        write_legacy_period_bootstrap(&runtime, &mut db, &ctx, &book)
    };
    let march = periods
        .iter()
        .find(|p| {
            p.contains(DateDay::from_ymd(2026, 3, 15).unwrap()) && p.kind == PeriodKind::Normal
        })
        .unwrap()
        .code
        .clone();
    let april = periods
        .iter()
        .find(|p| {
            p.contains(DateDay::from_ymd(2026, 4, 15).unwrap()) && p.kind == PeriodKind::Normal
        })
        .unwrap()
        .code
        .clone();

    let mut h = Harness {
        runtime,
        root,
        db,
        legacy_storage,
        cash: account_vid(book_id, "1000"),
        rent: account_vid(book_id, "6000"),
        assets: account_vid(book_id, "1"),
        receivable: account_vid(book_id, "1200"),
        revenue: account_vid(book_id, "4000"),
        book,
        usd,
        march: march.clone(),
        april,
        evidence: Vec::new(),
    };
    let source = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        b"INVOICE 2026-0315 Test Co: March rent and services (fixture source document)",
    );
    h.add_document(&source)
        .expect("the fixture document is admitted");
    h.evidence = vec![source.evidence_ref(ROLE_SOURCE)];
    if coverage {
        h.transition(&march, PeriodTransition::Open, b"open-march")
            .expect("march opens");
    } else {
        write_legacy_transition(&mut h, &march, PeriodTransition::Open, b"open-march");
    }
    h
}

/// Rehearse `proposal` as the scenario of a case does, in a scratch copy of
/// the journal: the entry it recorded there, or why it was refused.
pub(crate) fn rehearse(
    h: &mut Harness,
    proposal: EntryPayload,
) -> Result<fa_model::Entry, Refusal> {
    use fa_journal::scenario::{Coordinates, MaterializeRefusal, materialize_into};

    let ctx = h.ctx();
    let keys = DatabaseKeys::new(
        [0xa1; 32],
        DatabaseSecurityNamespaceId([0xa2; 32]),
        [0xa3; 32],
    );
    let target = h
        .runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    let request = h.request(proposal, &["post", "read", "restate"]);
    let frontier = h.db.frontier().unwrap();
    let result = h
        .runtime
        .block_on(materialize_into(
            &mut h.db,
            target,
            &ctx,
            &h.book,
            frontier,
            Coordinates::Protected,
            vec![request],
        ))
        .expect("rehearsal kernel");
    assert_eq!(
        h.db.frontier().unwrap(),
        frontier,
        "rehearsal leaves trunk intact"
    );
    match result {
        Ok((target, _, entries)) => {
            assert_eq!(entries.len(), 1);
            Ok(read_entry(&target, entries[0]).unwrap().unwrap().0)
        }
        Err(MaterializeRefusal::Intent(0, refusal)) => Err(refusal),
        Err(other) => panic!("unexpected materialization refusal: {other:?}"),
    }
}

pub(crate) fn settle(target: EntryRef, ordinal: u16, usd: UnitId, cents: i128) -> Settlement {
    Settlement {
        target,
        ordinal,
        amount: Amount::new(usd, cents),
    }
}

pub(crate) fn entry_absent(h: &Harness, key: &[u8]) -> bool {
    let evid = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), key);
    h.db.vertex(evid).unwrap().is_none()
}

pub(crate) fn receipt_event(
    doc: &Document,
    source: fa_model::IntakeSource,
) -> fa_journal::CustodyEvent {
    fa_journal::CustodyEvent {
        book_id: doc.book_id,
        document_oid: doc.oid(),
        index: 0,
        prev_digest: [0; 32],
        body: fa_journal::CustodyBody::Receipt {
            source,
            received_by: doc.retrieved_by,
            digest_at_receipt: doc.doc_commit(),
            run_ref: None,
        },
    }
}

pub(crate) fn blob_store_in<V: asupersync::fs::Vfs + Clone>(
    h: &Harness,
    vfs: V,
    root: &str,
) -> BlobStore<V> {
    let directory = h
        .runtime
        .block_on(fa_journal::blob::DurableDirectory::create(
            &h.ctx().commit(),
            vfs,
            std::path::Path::new(root),
        ))
        .expect("durable store directory");
    BlobStore::open(1, directory).expect("store 1")
}

pub(crate) fn blob_store(h: &Harness, root: &str) -> BlobStore<fgdb::MemVfs> {
    blob_store_in(h, fgdb::MemVfs::new().expect("memvfs"), root)
}

/// A blob store over the substrate's lab VFS, rooted three directories deep.
pub(crate) fn fault_store(
    h: &Harness,
    vfs: &fgdb_sim::vfs::FaultVfs<fgdb::MemVfs>,
) -> BlobStore<fgdb_sim::vfs::FaultVfs<fgdb::MemVfs>> {
    blob_store_in(h, vfs.clone(), "deep/nested/blobs")
}

pub(crate) fn lab_vfs(plan: fgdb_sim::vfs::FaultPlan) -> fgdb_sim::vfs::FaultVfs<fgdb::MemVfs> {
    fgdb_sim::vfs::FaultVfs::new(fgdb::MemVfs::new().expect("memvfs"), plan)
}

pub(crate) fn redacted(read: DocumentRead) -> Option<RedactedView> {
    match read {
        DocumentRead::Redacted(view) => Some(view),
        DocumentRead::Full(_) => None,
    }
}

pub(crate) fn assert_leg_projections(h: &Harness) -> ProjectionVerification {
    let report = verify_projections(&h.db, &h.book, None).expect("projection snapshot");
    assert!(report.is_green(), "{report:?}");
    report
}

pub(crate) fn year_end_close_fixture() -> (Harness, VId) {
    let mut h = harness();
    let ctx = h.ctx();
    let cap = Capability::embedded(PRINCIPAL, &["schema_change", "read", "close"]).unwrap();
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    let spec = AccountSpec {
        code: "3000".into(),
        name: "Retained earnings".into(),
        account_type: fa_model::AccountType::EQUITY.0,
        normal_balance: 1,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let description = Erasable::seal(
        &"Year-end equity destination".to_string(),
        None,
        &h.book.seal_key,
        [51; 32],
        [52; 24],
    );
    let equity = h
        .runtime
        .block_on(open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec,
            day,
            None,
            PRINCIPAL,
            day,
            b"year-close-equity",
            description,
            &cap,
        ))
        .unwrap()
        .unwrap()
        .account_vid;
    let routes = [(h.rent, equity), (h.revenue, equity)].into();
    year_end_close_routes(&mut h, routes, b"close-routes");
    h.transition("FY2026-CLOSE", PeriodTransition::Open, b"open-closing")
        .unwrap();
    let workpaper = h.document(21, HUMAN_UPLOAD, b"Reviewed fiscal-year closing workpaper");
    h.add_document(&workpaper).unwrap();
    h.evidence = vec![workpaper.evidence_ref(ROLE_SOURCE)];
    (h, equity)
}

pub(crate) fn year_end_close_routes(
    h: &mut Harness,
    routes: std::collections::BTreeMap<VId, VId>,
    key: &[u8],
) {
    let ctx = h.ctx();
    let request = fa_journal::chart::ClosingRoutesRequest {
        principal: PRINCIPAL,
        effective_from: DateDay::from_ymd(2026, 1, 1).unwrap(),
        routes,
        idempotency_key: key.to_vec(),
        description: Erasable::seal(
            &"Reviewed closing destinations".to_string(),
            None,
            &h.book.seal_key,
            [53; 32],
            [54; 24],
        ),
    };
    let cap = Capability::embedded(PRINCIPAL, &["schema_change", "read", "close"]).unwrap();
    h.runtime
        .block_on(fa_journal::chart::set_closing_routes(
            &mut h.db, &ctx, &h.book, &cap, request,
        ))
        .unwrap()
        .unwrap();
}

pub(crate) fn year_end_close_prepare(h: &Harness) -> fa_journal::closing::PreparedYearEndClose {
    let cap = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    fa_journal::closing::prepare_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &cap,
        &fa_journal::closing::YearEndCloseRequest {
            fiscal_year: 2026,
            closing_period: "FY2026-CLOSE".into(),
        },
    )
    .unwrap()
    .unwrap()
}

pub(crate) fn year_end_close_proposal(
    h: &Harness,
    prepared: &fa_journal::closing::PreparedYearEndClose,
    key: &[u8],
) -> EntryPayload {
    let mut template = h.proposal(Vec::new(), key, EntryClass::CLOSING);
    template.effective_date = prepared.closing_date();
    template.effective_period = Some(fa_model::PeriodRef {
        calendar: h.book.calendar.id.clone(),
        code: prepared.request().closing_period.clone(),
    });
    prepared.proposal(template).unwrap()
}

pub(crate) fn year_end_close_verify(
    h: &Harness,
    at: Option<fgdb_types::CommitSeq>,
) -> fa_journal::closing::YearEndCloseVerification {
    let cap = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    fa_journal::closing::verify_year_end_close(&h.db, &h.ctx(), &h.book, &cap, 2026, at)
        .unwrap()
        .unwrap()
}

/// Independent debit-minus-credit fold over authoritative journal bytes.
pub(crate) fn year_end_close_net(h: &Harness, account: VId, at: fgdb_types::CommitSeq) -> i128 {
    let (start, end) = h.book.calendar.year_bounds(2026).unwrap();
    let mut net = 0_i128;
    for row in h.db.vertices_at(at).unwrap() {
        if !row.labels.contains(&fa_model::symbols::label::ENTRY) {
            continue;
        }
        let (entry, _) = fa_journal::post::read_entry_at(&h.db, row.vid, at)
            .unwrap()
            .unwrap();
        if entry.proposal.class == EntryClass::PENDING
            || entry.proposal.class.is_control()
            || entry.proposal.effective_date < start
            || entry.proposal.effective_date > end
        {
            continue;
        }
        for leg in &entry.proposal.legs {
            if leg.account_ref == account {
                net = match leg.side {
                    Side::Debit => net.checked_add(leg.amount.mantissa),
                    Side::Credit => net.checked_sub(leg.amount.mantissa),
                }
                .unwrap();
            }
        }
    }
    net
}

pub(crate) fn year_end_close_add_fund(h: &mut Harness, code: &str) -> VId {
    let ctx = h.ctx();
    let description = h.statement("Reviewed fund declaration", 91);
    let spec = fa_journal::dimension::DimensionValueSpec {
        dimension: "fund".into(),
        code: code.into(),
        name: format!("Fund {code}"),
        parent: None,
        valid_from: None,
        valid_to: None,
    };
    h.runtime
        .block_on(fa_journal::dimension::create_dimension_value(
            &mut h.db,
            &ctx,
            &h.book,
            &spec,
            PRINCIPAL,
            format!("closing-fund-{code}").as_bytes(),
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap()
        .value
        .vid
}

pub(crate) fn year_end_close_fund_activity(
    h: &mut Harness,
    fund: Option<VId>,
    side: Side,
    amount: i128,
    key: &[u8],
) {
    let mut legs = h.rent_legs(amount);
    for leg in &mut legs {
        if side == Side::Credit {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        if let Some(fund) = fund {
            leg.dimension_set.push((7, fund));
        }
    }
    h.post(h.request(h.proposal(legs, key, EntryClass::ORIGINAL), &["post"]))
        .unwrap();
}

pub(crate) fn year_end_close_close_fund(h: &mut Harness, code: &str) {
    let ctx = h.ctx();
    let description = h.statement("Close fund after its source activity", 92);
    let spec = fa_journal::dimension::DimensionCloseSpec {
        dimension: "fund".into(),
        code: code.into(),
        closed_on: DateDay::from_ymd(2026, 4, 1).unwrap(),
    };
    h.runtime
        .block_on(fa_journal::dimension::close_dimension_value(
            &mut h.db,
            &ctx,
            &h.book,
            &spec,
            PRINCIPAL,
            format!("closing-fund-close-{code}").as_bytes(),
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
}

pub(crate) fn year_end_close_retire_rent(h: &mut Harness) {
    let ctx = h.ctx();
    let day = DateDay::from_ymd(2026, 6, 1).unwrap();
    let description = h.statement("Retire the zero-balance nominal account", 90);
    let capability = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let recorded = h
        .runtime
        .block_on(fa_journal::close_account(
            &mut h.db,
            &ctx,
            &h.book,
            "6000",
            day,
            PRINCIPAL,
            day,
            b"retire-year-close-rent",
            description,
            &capability,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(recorded.account_vid, h.rent);
}

// ---------------------------------------------------------------------------
// Legacy pre-protocol bootstrap helpers (shared across legacy outcome tests)
// ---------------------------------------------------------------------------

/// The earlier native writer's original Entry/projections, with no common
/// claim. This is used only in a separately constructed legacy genesis.
pub(crate) fn write_legacy_entry(h: &mut Harness, proposal: EntryPayload) -> EntryRef {
    use fa_model::symbols::label;
    use fgdb::WriteBatch;
    let vid = match proposal.class {
        EntryClass::REVERSAL => reversal_vid(proposal.supersession[0].target.vid),
        _ => entry_vid(
            h.book.book_id,
            &proposal.principal_ref.0.to_le_bytes(),
            &proposal.idempotency_key,
        ),
    };
    let entry = proposal.seal(Vec::new(), None).unwrap();
    let mut rows = WriteBatch::new(relation::HAS_LEG);
    rows.create_vertex(
        vid,
        vec![label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    let mut accounts = WriteBatch::new(relation::POSTS_TO);
    let mut units = WriteBatch::new(relation::IN_UNIT);
    for (index, leg) in entry.proposal.legs.iter().enumerate() {
        assert!(leg.dimension_set.is_empty());
        let ordinal = u16::try_from(index).unwrap();
        let lvid = leg_vid(vid, ordinal);
        let mut props =
            fa_model::leg_mirrors(leg, ordinal, entry.proposal.effective_date, &h.book.units)
                .unwrap();
        props.push((
            property::APPLIED,
            fa_journal::rows::mantissa_scalar("legacy applied", 0).unwrap(),
        ));
        rows.create_vertex(lvid, vec![label::LEG], props);
        rows.add_edge(
            edge_id(relation::HAS_LEG, vid, lvid),
            vid,
            lvid,
            vec![(property::ORDINAL, CanonicalScalar::Int(i64::from(ordinal)))],
        );
        accounts.add_edge(
            edge_id(relation::POSTS_TO, lvid, leg.account_ref),
            lvid,
            leg.account_ref,
            vec![],
        );
        let unit = h.book.units.get(leg.amount.unit).unwrap();
        let uvid = fa_model::unit_vid(h.book.book_id, &format!("{}@v{}", unit.code, unit.version));
        units.add_edge(edge_id(relation::IN_UNIT, lvid, uvid), lvid, uvid, vec![]);
    }
    let mut periods = WriteBatch::new(relation::IN_PERIOD);
    let pvid = period_vid(&h.book.calendar.id, &h.march);
    periods.add_edge(edge_id(relation::IN_PERIOD, vid, pvid), vid, pvid, vec![]);
    let mut evidence = WriteBatch::new(relation::EVIDENCED_BY);
    for source in &entry.proposal.evidence {
        let doc = document_vid(&source.document_oid);
        evidence.add_edge(edge_id(relation::EVIDENCED_BY, vid, doc), vid, doc, vec![]);
    }
    let mut supersedes = WriteBatch::new(relation::SUPERSEDES);
    for target in &entry.proposal.supersession {
        supersedes.add_edge(
            edge_id(relation::SUPERSEDES, vid, target.target.vid),
            vid,
            target.target.vid,
            vec![],
        );
    }
    let mut batches = vec![rows, accounts, units, periods];
    if !entry.proposal.evidence.is_empty() {
        batches.push(evidence);
    }
    if !entry.proposal.supersession.is_empty() {
        batches.push(supersedes);
    }
    let cx = h.ctx();
    let mut txn = h.db.begin(&cx.txn()).unwrap();
    txn.write_ordered(&mut h.db, batches).unwrap();
    h.runtime
        .block_on(txn.commit(&mut h.db, &cx.commit()))
        .unwrap();
    entry.entry_ref(vid)
}

/// Copy one original chart publication into a separate legacy fixture, omitting
/// its modern key claim before publication. No committed object is rewritten.
pub(crate) fn legacy_chart_batches(
    producer: &Harness,
    target: VId,
    approvals: Vec<fa_model::ApprovalRef>,
    plan: Option<Oid>,
) -> (Vec<fgdb::WriteBatch>, fa_journal::genesis::ChartInstalled) {
    use fa_model::symbols::label;
    let (entry, sequence) = read_entry(&producer.db, target).unwrap().unwrap();
    let claim = fa_model::intent_outcome_vid(
        producer.book.book_id,
        &entry.proposal.principal_ref.0.to_le_bytes(),
        &entry.proposal.idempotency_key,
    );
    assert!(matches!(
        entry.proposal.control,
        Some(ControlPayload::SchemaChange { kind: 1, .. })
    ));
    let entry = entry.proposal.seal(approvals, plan).unwrap();
    let mut vertices = fgdb::WriteBatch::new(relation::IN_BOOK);
    let mut created = std::collections::BTreeSet::new();
    let mut accounts = 0;
    let mut rows = producer.db.vertices_at(sequence).unwrap();
    rows.sort_by_key(|row| row.birth_ordinal);
    for row in rows {
        if row.created_at != sequence || row.vid == claim {
            continue;
        }
        assert!(
            row.labels
                .iter()
                .all(|kind| matches!(*kind, label::ENTRY | label::ACCOUNT | label::LIMIT_CELL))
        );
        accounts += usize::from(row.labels.contains(&label::ACCOUNT));
        assert!(created.insert(row.vid));
        let props = if row.vid == target {
            fa_model::entry_mirrors(&entry).unwrap()
        } else {
            scalar_props(&row.props).unwrap()
        };
        vertices.create_vertex(row.vid, row.labels, props);
    }
    assert!(created.contains(&target));
    let mut edges = std::collections::BTreeMap::new();
    for edge in producer.db.edges_at(sequence).unwrap() {
        if created.contains(&edge.entry.src) {
            assert!(matches!(
                edge.entry.relation,
                relation::IN_BOOK | relation::CHILD_OF
            ));
            edges
                .entry(edge.entry.relation)
                .or_insert_with(|| fgdb::WriteBatch::new(edge.entry.relation))
                .add_edge(
                    edge.entry.eid,
                    edge.entry.src,
                    edge.entry.dst,
                    scalar_props(&edge.props).unwrap(),
                );
        }
    }
    let mut batches = vec![vertices];
    batches.extend(edges.into_values());
    (
        batches,
        fa_journal::genesis::ChartInstalled {
            recorded_at: sequence,
            control_entry: target,
            accounts,
        },
    )
}

pub(crate) fn publish_legacy_chart(
    runtime: &Runtime,
    db: &mut Database<MemVfs>,
    ctx: &PurposeContexts,
    batches: Vec<fgdb::WriteBatch>,
    mut recorded: fa_journal::genesis::ChartInstalled,
) -> fa_journal::genesis::ChartInstalled {
    let mut txn = db.begin(&ctx.txn()).unwrap();
    txn.write_ordered(db, batches).unwrap();
    recorded.recorded_at = runtime.block_on(txn.commit(db, &ctx.commit())).unwrap();
    recorded
}

pub(crate) fn write_legacy_chart_bootstrap(
    runtime: &Runtime,
    db: &mut Database<MemVfs>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> fa_journal::genesis::ChartInstalled {
    let producer = harness();
    assert_eq!(producer.book.book_id, book.book_id);
    let target = entry_vid(book.book_id, &PRINCIPAL.0.to_le_bytes(), b"chart-1");
    let (batches, recorded) = legacy_chart_batches(&producer, target, Vec::new(), None);
    publish_legacy_chart(runtime, db, ctx, batches, recorded)
}

pub(crate) fn copy_legacy_installation(
    h: &mut Harness,
    producer: &Harness,
    target: VId,
    approvals: Vec<fa_model::ApprovalRef>,
    plan: Option<Oid>,
) -> fa_journal::genesis::ChartInstalled {
    assert_eq!(producer.book.book_id, h.book.book_id);
    let (batches, recorded) = legacy_chart_batches(producer, target, approvals, plan);
    let ctx = h.ctx();
    publish_legacy_chart(&h.runtime, &mut h.db, &ctx, batches, recorded)
}

pub(crate) fn legacy_period_batches(
    producer: &Harness,
    year: i32,
    approvals: Vec<fa_model::ApprovalRef>,
    plan: Option<Oid>,
) -> (Vec<fgdb::WriteBatch>, Vec<fa_time::PeriodDef>) {
    use fa_journal::period_creation::{PeriodCreation, creation_vid};
    use fa_model::symbols::label;
    use fgdb::WriteBatch;
    let target = creation_vid(&producer.book, year);
    let (entry, sequence) = read_entry(&producer.db, target).unwrap().unwrap();
    let claim = fa_model::intent_outcome_vid(
        producer.book.book_id,
        &entry.proposal.principal_ref.0.to_le_bytes(),
        &year.to_le_bytes(),
    );
    let Some(ControlPayload::SchemaChange {
        kind: 13,
        canonical_bytes,
    }) = &entry.proposal.control
    else {
        panic!("period birth control");
    };
    let periods = PeriodCreation::decode(canonical_bytes)
        .unwrap()
        .definitions();
    let entry = entry.proposal.seal(approvals, plan).unwrap();
    let mut vertices = WriteBatch::new(relation::IN_BOOK);
    let mut created = std::collections::BTreeSet::new();
    for row in producer.db.vertices_at(sequence).unwrap() {
        if row.created_at != sequence || row.vid == claim {
            continue;
        }
        assert!(
            row.labels
                .iter()
                .all(|kind| matches!(*kind, label::ENTRY | label::PERIOD | label::LIMIT_CELL))
        );
        assert!(created.insert(row.vid));
        let props = if row.vid == target {
            fa_model::entry_mirrors(&entry).unwrap()
        } else {
            scalar_props(&row.props).unwrap()
        };
        vertices.create_vertex(row.vid, row.labels, props);
    }
    assert!(created.contains(&target));
    let mut edges = WriteBatch::new(relation::IN_BOOK);
    let mut edge_count = 0;
    for edge in producer.db.edges_at(sequence).unwrap() {
        if created.contains(&edge.entry.src) {
            assert_eq!(edge.entry.relation, relation::IN_BOOK);
            assert_eq!(edge.entry.dst, book_root());
            edges.add_edge(
                edge.entry.eid,
                edge.entry.src,
                edge.entry.dst,
                scalar_props(&edge.props).unwrap(),
            );
            edge_count += 1;
        }
    }
    assert_eq!(edge_count, periods.len() + 1);
    (vec![vertices, edges], periods)
}

pub(crate) fn publish_legacy_batches(
    runtime: &Runtime,
    db: &mut Database<MemVfs>,
    ctx: &PurposeContexts,
    batches: Vec<fgdb::WriteBatch>,
) -> fgdb_types::CommitSeq {
    let mut txn = db.begin(&ctx.txn()).unwrap();
    txn.write_ordered(db, batches).unwrap();
    runtime.block_on(txn.commit(db, &ctx.commit())).unwrap()
}

pub(crate) fn write_legacy_period_bootstrap(
    runtime: &Runtime,
    db: &mut Database<MemVfs>,
    ctx: &PurposeContexts,
    book: &BookContext,
) -> (fgdb_types::CommitSeq, Vec<fa_time::PeriodDef>) {
    let producer = harness();
    assert_eq!(producer.book.book_id, book.book_id);
    assert_eq!(producer.book.calendar, book.calendar);
    let (batches, periods) = legacy_period_batches(&producer, 2026, Vec::new(), None);
    let sequence = publish_legacy_batches(runtime, db, ctx, batches);
    assert!(
        db.vertex(fa_model::intent_outcome_vid(
            book.book_id,
            &PRINCIPAL.0.to_le_bytes(),
            &2026_i32.to_le_bytes(),
        ))
        .unwrap()
        .is_none()
    );
    (sequence, periods)
}

/// What `fa verify periods` finds, with the fixture keys' signature check.
pub(crate) fn periods_and_approvals(
    h: &Harness,
    known_at: Option<fgdb_types::CommitSeq>,
) -> (PeriodVerification, ApprovalsJudged) {
    let signatures = &signed_approval::FixtureVerifier;
    verify_periods_and_approvals(&h.db, &h.book, known_at, signatures).unwrap()
}

/// What `fa verify approvals` finds, with the fixture keys' signature check.
pub(crate) fn entry_approvals(
    h: &Harness,
    known_at: Option<fgdb_types::CommitSeq>,
) -> EntryApprovalsVerification {
    let signatures = &signed_approval::FixtureVerifier;
    verify_entry_approvals(&h.db, &h.book, known_at, signatures).unwrap()
}

/// The verifier finds exactly one entry without the approvals it needs:
/// `entry`, of class `class`, because of `reason`. The book before it is green.
pub(crate) fn assert_unapproved(h: &Harness, entry: VId, class: &str, reason: &str) {
    let recorded_at = h.db.vertex(entry).unwrap().unwrap().created_at.0;
    let drift = entry_approvals(h, None).drift;
    let finding = format!(
        "{class} entry {:032x}, recorded at {recorded_at}, is not authorized by the approvals recorded with it: ",
        entry.0
    );
    assert!(
        drift.len() == 1 && drift[0].starts_with(&finding) && drift[0].contains(reason),
        "{reason}: {drift:#?}"
    );
    let before = entry_approvals(h, Some(fgdb_types::CommitSeq(recorded_at - 1)));
    assert!(before.is_green(), "{reason}: {:?}", before.drift);
}

/// An entry written past every kernel law: its row alone, citing the approvals
/// `cite` returns for its proposal digest, whatever they are worth.
pub(crate) fn write_entry_citing(
    h: &mut Harness,
    proposal: EntryPayload,
    cite: impl FnOnce(&mut Harness, [u8; 32]) -> Vec<fa_model::ApprovalRef>,
) -> VId {
    let approvals = cite(h, proposal.proposal_digest().unwrap());
    let vid = entry_vid(
        h.book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let entry = proposal.seal(approvals, None).unwrap();
    let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        vid,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    h.write_raw(batch);
    vid
}

/// The original dedicated control writer, before common outcome claims.
pub(crate) fn write_legacy_transition(
    h: &mut Harness,
    code: &str,
    transition: PeriodTransition,
    key: &[u8],
) -> VId {
    write_transition_raw(h, code, transition, key, None)
}

/// A period transition written past every kernel law, naming `case` as the
/// restatement case it was taken under.
pub(crate) fn write_transition_raw(
    h: &mut Harness,
    code: &str,
    transition: PeriodTransition,
    key: &[u8],
    case: Option<VId>,
) -> VId {
    write_transition_citing(h, code, transition, key, case, |_, _| Vec::new())
}

/// [`write_transition_raw`] citing the approvals `cite` returns for the
/// transition's proposal digest, whatever they are worth.
pub(crate) fn write_transition_citing(
    h: &mut Harness,
    code: &str,
    transition: PeriodTransition,
    key: &[u8],
    case: Option<VId>,
    cite: impl FnOnce(&mut Harness, [u8; 32]) -> Vec<fa_model::ApprovalRef>,
) -> VId {
    let period = fa_journal::policy::calendar_period(&h.book, code).unwrap();
    let pvid = period_vid(&h.book.calendar.id, code);
    let from = PeriodRow::decode(&h.db.vertex(pvid).unwrap().unwrap())
        .unwrap()
        .state;
    let to = fa_time::period::transition(from, transition).unwrap();
    let mut proposal = transition_proposal(
        &h.book,
        &period,
        from,
        to,
        PRINCIPAL,
        1,
        key,
        Erasable::seal(
            &"period".to_string(),
            None,
            &h.book.seal_key,
            [3; 32],
            [4; 24],
        ),
    );
    if let Some(ControlPayload::PeriodTransition { case_ref, .. }) = &mut proposal.control {
        *case_ref = case;
    }
    let approvals = cite(h, proposal.proposal_digest().unwrap());
    let entry = proposal.seal(approvals, None).unwrap();
    let vid = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), key);
    let mut batch = fgdb::WriteBatch::new(relation::IN_PERIOD);
    batch.create_vertex(
        vid,
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&entry).unwrap(),
    );
    batch.compare_and_set_vertex_property(
        pvid,
        property::STATE,
        Some(CanonicalScalar::Int(i64::from(from.tag()))),
        CanonicalScalar::Int(i64::from(to.tag())),
        fgdb::WriteMismatchPolicy::AbortWrite,
    );
    batch.add_edge(edge_id(relation::IN_PERIOD, vid, pvid), vid, pvid, vec![]);
    let cx = h.ctx();
    let mut txn = h.db.begin(&cx.txn()).unwrap();
    txn.write_ordered(&mut h.db, vec![batch]).unwrap();
    h.runtime
        .block_on(txn.commit(&mut h.db, &cx.commit()))
        .unwrap();
    vid
}
