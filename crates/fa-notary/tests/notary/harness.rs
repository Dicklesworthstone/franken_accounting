//! Shared test harness and fixtures for the `fa-notary` integration test binaries.

#![allow(dead_code, unused_imports)]

pub(crate) use asupersync::runtime::{Runtime, RuntimeBuilder};
pub(crate) use asupersync::{Budget, Cx};
pub(crate) use fa_journal::rows::book_root;
pub(crate) use fa_journal::*;
pub(crate) use fa_model::symbols::{label, property, relation};
pub(crate) use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128, LegPayload, Oid, Pending,
    SealKey, SymbolTable, Writer, account_vid,
};
pub(crate) use fa_money::{Amount, Side, UnitId, UnitRegistry};
pub(crate) use fa_notary::checkpoint::checkpoint_vid;
pub(crate) use fa_notary::{
    AccumulatorState, BalanceRequest, BundleRequest, BundleScope, Journal, ProductionReceipt,
    ReceiptBody, ScopeRequest, SigningKey, StoredState, bundle_basis, chain, checkpoint, code,
    latest, prove_balance, prove_consistency, prove_inclusion, prove_prefix, state_oid, state_vid,
    verify_accumulator,
};
pub(crate) use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState, PeriodTransition};
pub(crate) use fa_verify::{RecordCheck, VerifyError};
pub(crate) use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch, WriteMismatchPolicy};
pub(crate) use fgdb_types::context::PurposeContexts;
pub(crate) use fgdb_types::ids::DatabaseSecurityNamespaceId;
pub(crate) use fgdb_types::{CanonicalScalar, CommitSeq, VId};

pub(crate) const PRINCIPAL: VId = VId(7);

pub(crate) struct Harness {
    pub(crate) runtime: Runtime,
    pub(crate) root: Cx,
    pub(crate) db: Database<MemVfs>,
    pub(crate) book: BookContext,
    pub(crate) usd: UnitId,
    pub(crate) cash: VId,
    pub(crate) rent: VId,
    pub(crate) utilities: VId,
    /// A real source document recorded at setup; every posting cites it
    /// (the evidence minimum). Documents are not entries, so not leaves.
    pub(crate) evidence: Vec<EvidenceRef>,
    /// The book's checkpoint signer.
    pub(crate) signer: SigningKey,
}

impl Harness {
    pub(crate) fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    pub(crate) fn post(&mut self, expense: VId, cents: i128, key: &[u8]) -> VId {
        self.post_on(expense, cents, key, 15, EntryClass::ORIGINAL)
    }

    /// Post `Dr expense / Cr cash` effective March `day`; the `Pending`
    /// class posts a hold, which reserves and never posts.
    pub(crate) fn post_on(
        &mut self,
        expense: VId,
        cents: i128,
        key: &[u8],
        day: u8,
        class: EntryClass,
    ) -> VId {
        let legs = vec![
            LegPayload::simple(Side::Debit, expense, Amount::new(self.usd, cents)),
            LegPayload::simple(Side::Credit, self.cash, Amount::new(self.usd, cents)),
        ];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: DateDay::from_ymd(2026, 3, day).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &"expense".to_string(),
                None,
                &self.book.seal_key,
                [1; 32],
                [2; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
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
            pending: (class == EntryClass::PENDING).then_some(Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let req = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("admitted")
            .entry_ref()
            .vid
    }

    pub(crate) fn checkpoint(&mut self) -> StoredState {
        self.checkpointed().stored
    }

    pub(crate) fn checkpointed(&mut self) -> fa_notary::Checkpointed {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let signer = &self.signer;
        self.runtime
            .block_on(async move { checkpoint(db, &ctx, book, signer).await })
            .expect("kernel")
            .expect("checkpoint admitted")
    }

    pub(crate) fn checkpoint_refusal(&mut self) -> Refusal {
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        let signer = &self.signer;
        self.runtime
            .block_on(async move { checkpoint(db, &ctx, book, signer).await })
            .expect("kernel")
            .expect_err("checkpoint refused")
    }

    /// Checkpoint with what `memo` carries. The committed totals root must be
    /// the one a complete reading of the book gives. Returns what the
    /// checkpoint alone read.
    pub(crate) fn totals_checkpoint(
        &mut self,
        memo: &mut fa_notary::CarriedAccumulator,
        k_book: &[u8; 32],
    ) -> op_witness::RawOpCensus {
        let ctx = self.ctx();
        let meter = op_witness::begin();
        let (outcome, _) = self
            .runtime
            .block_on(fa_notary::checkpoint_carried_with_totals_counted(
                &mut self.db,
                &ctx,
                &self.book,
                &self.signer,
                memo,
                k_book,
            ))
            .expect("kernel");
        let census = meter.finish();
        let published = outcome.expect("checkpoint admitted");
        let state = &published.stored.state;
        let journal = Journal::read_with_boundaries(
            &self.db,
            &self.book,
            Some(state.through_seq),
            state.evidence_after,
            state.access_after,
        )
        .expect("kernel")
        .expect("the prefix reads");
        let complete = fa_notary::totals::TotalsIndex::from_journal(
            &self.db,
            &self.book,
            &journal,
            k_book,
            fa_notary::totals::TOTALS_FOLD_VERSION,
        )
        .expect("the complete totals");
        assert_eq!(
            published.checkpoint.checkpoint.body.totals_index_root,
            Some(complete.root()),
            "the carried totals differ from a complete reading"
        );
        census
    }

    pub(crate) fn tick(&mut self, observed_utc_ns: u64, monotonic_ok: bool) -> sweep::Ticked {
        let request = sweep::TickRequest {
            observed_utc_ns,
            source: sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok,
            principal_ref: PRINCIPAL,
            capability: Capability::embedded(PRINCIPAL, &["witness"]).unwrap(),
            idempotency_key: format!("notary-tick-{observed_utc_ns}").into_bytes(),
            description: Erasable::seal(
                &"clock observation".to_string(),
                None,
                &self.book.seal_key,
                [0x71; 32],
                [0x72; 24],
            ),
        };
        let ctx = self.ctx();
        self.runtime
            .block_on(sweep::record_tick(&mut self.db, &ctx, &self.book, request))
            .expect("tick storage")
            .expect("tick admitted")
    }

    /// Independent oracle from the certified graph query used by the original
    /// checkpoint producer, including when the delta window is unavailable.
    pub(crate) fn certified_chain_at(&self, through: CommitSeq) -> [u8; 32] {
        let params = fgdb_gql::GqlParameters::new()
            .with_uint64("at", through.0)
            .unwrap();
        let (_, certificate) = self
            .db
            .execute_certified(
                &self.ctx().query(),
                "MATCH (n:Entry) FOR SYSTEM_TIME AS OF SEQ $at RETURN COUNT(*) AS c",
                &params,
                self.book.symbols.clone(),
                fgdb_gql::GqlQueryPolicy::new(1 << 24, 1, 1 << 26, 1 << 20),
            )
            .unwrap();
        certificate.snapshot_identity.0
    }

    /// Publish a first state and a correctly signed checkpoint atomically,
    /// choosing its time reference explicitly. This constructs genuine legacy
    /// bytes, or an originally published invalid reference, without rewriting
    /// a modern checkpoint or weakening the producer's admission.
    pub(crate) fn plant_first_checkpoint(
        &mut self,
        through: CommitSeq,
        time_evidence_oid: Option<Oid>,
    ) -> fa_notary::Checkpointed {
        assert!(latest(&self.db, None).unwrap().is_none());
        let journal = Journal::read(
            &self.db,
            &self.book,
            Some(through),
            Some(fa_notary::state::FIRST_COMMIT),
        )
        .unwrap()
        .unwrap();
        self.plant_checkpoint(journal, None, time_evidence_oid)
    }

    /// Deliberately bypass native checkpoint admission, retaining real
    /// payloads, signatures and publication coordinates. This can construct
    /// both historical coverage versions and an insider's invalid successor.
    pub(crate) fn plant_checkpoint(
        &mut self,
        journal: Journal,
        previous: Option<Oid>,
        time_evidence_oid: Option<Oid>,
    ) -> fa_notary::Checkpointed {
        let ctx = self.ctx();
        let through = journal.through_seq;
        let state = AccumulatorState::of_journal(&journal, previous);
        let payload = state.canonical_bytes().unwrap();
        let oid = state_oid(&payload);
        let vid = state_vid(&oid);
        let signed = fa_notary::TransparencyCheckpoint::sign(
            fa_notary::checkpoint::CheckpointBody {
                statement: journal.statement(),
                state_oid: oid,
                scope_index_root: fa_notary::ScopeIndex::of(&journal).root(),
                substrate_chain_commitment: self.certified_chain_at(through),
                witness_policy_oid: None,
                time_evidence_oid,
                totals_index_root: None,
            },
            &[&self.signer],
        )
        .unwrap();
        let checkpoint_bytes = signed.canonical_bytes().unwrap();
        let checkpoint_oid = fa_notary::checkpoint::checkpoint_oid(&checkpoint_bytes);
        let checkpoint_vid = checkpoint_vid(&oid);
        let scalar = |bytes: Vec<u8>| CanonicalScalar::bytes(bytes).unwrap();
        let mut states = WriteBatch::new(relation::DERIVED_FROM);
        states.create_vertex(
            vid,
            vec![label::ACCUMULATOR_STATE],
            vec![
                (property::FA_PAYLOAD, scalar(payload.clone())),
                (property::FA_DIGEST, scalar(oid.0.to_vec())),
            ],
        );
        states.compare_and_set_vertex_property(
            book_root(),
            property::ACCUMULATOR_HEAD,
            previous.map(|oid| scalar(oid.0.to_vec())),
            scalar(oid.0.to_vec()),
            WriteMismatchPolicy::AbortWrite,
        );
        let mut checkpoints = WriteBatch::new(relation::CHECKPOINTS);
        checkpoints.create_vertex(
            checkpoint_vid,
            vec![label::TRANSPARENCY_CHECKPOINT],
            vec![
                (property::FA_PAYLOAD, scalar(checkpoint_bytes.clone())),
                (property::FA_DIGEST, scalar(checkpoint_oid.0.to_vec())),
            ],
        );
        checkpoints.add_edge(
            fa_journal::rows::edge_id(relation::CHECKPOINTS, checkpoint_vid, vid),
            checkpoint_vid,
            vid,
            vec![],
        );
        let mut txn = self.db.begin(&ctx.txn()).unwrap();
        txn.write_ordered(&mut self.db, vec![states, checkpoints])
            .unwrap();
        let recorded_at = self
            .runtime
            .block_on(txn.commit(&mut self.db, &ctx.commit()))
            .unwrap();
        fa_notary::Checkpointed {
            stored: StoredState {
                oid,
                vid,
                recorded_at,
                state,
                bytes: payload,
            },
            checkpoint: fa_notary::StoredCheckpoint {
                oid: checkpoint_oid,
                vid: checkpoint_vid,
                checkpoint: signed,
                bytes: checkpoint_bytes,
            },
            leaf_kinds: journal.leaf_kinds(),
            totals_omitted: None,
        }
    }

    /// Write `state` as a vertex and move the head pointer to it from
    /// `head` with the notary's own CAS — what an insider with raw store
    /// access could do. Returns its oid and the planting commit.
    pub(crate) fn plant_state(
        &mut self,
        state: &AccumulatorState,
        head: Option<Oid>,
    ) -> (Oid, CommitSeq) {
        let bytes = state.canonical_bytes().unwrap();
        let oid = state_oid(&bytes);
        let scalar = |b: Vec<u8>| CanonicalScalar::bytes(b).unwrap();
        let mut batch = WriteBatch::new(relation::DERIVED_FROM);
        batch.create_vertex(
            state_vid(&oid),
            vec![label::ACCUMULATOR_STATE],
            vec![
                (property::FA_PAYLOAD, scalar(bytes)),
                (property::FA_DIGEST, scalar(oid.0.to_vec())),
            ],
        );
        batch.compare_and_set_vertex_property(
            book_root(),
            property::ACCUMULATOR_HEAD,
            head.map(|o| scalar(o.0.to_vec())),
            scalar(oid.0.to_vec()),
            WriteMismatchPolicy::AbortWrite,
        );
        self.write_raw(batch);
        (oid, self.db.frontier().unwrap())
    }

    pub(crate) fn write_raw(&mut self, batch: WriteBatch) {
        let ctx = self.ctx();
        self.runtime
            .block_on(async { self.db.write(&ctx.commit(), batch).await })
            .expect("plant a raw write in the real substrate");
    }

    /// Record another source document; its citation in `role`.
    pub(crate) fn document(&mut self, bytes: &[u8], role: u8) -> EvidenceRef {
        let doc = Document {
            book_id: self.book.book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: bytes.to_vec(),
        };
        let ctx = self.ctx();
        let db = &mut self.db;
        let book = &self.book;
        self.runtime
            .block_on(async { add_document(db, &ctx, book, &doc).await })
            .expect("kernel")
            .expect("the document is admitted");
        doc.evidence_ref(role)
    }

    pub(crate) fn bundle(
        &self,
        state: &StoredState,
        request: &BundleRequest,
    ) -> Result<fa_notary::Bundle, Refusal> {
        let (journal, checkpoint) =
            bundle_basis(&self.db, &self.ctx(), &self.book, state, &self.signer)
                .expect("kernel")?;
        // The facade reads each cited document as its capability may see it
        // (`read_document_for`, fa crate tests); these fixtures' documents
        // are inline and ungoverned, so the format tests read them whole.
        let mut documents = std::collections::BTreeMap::new();
        for oid in fa_notary::bundle::cited_documents(&journal, request).expect("kernel")? {
            let doc = read_document(&self.db, &oid)
                .expect("kernel")?
                .expect("a cited document is held");
            documents.insert(oid, DocumentRead::Full(doc));
        }
        let runs = fa_notary::migration_balance::bundle_run_bodies(&self.db, &journal, request)
            .expect("kernel")?;
        let cited = fa_notary::bundle::cited_approvals(&journal, request).expect("kernel")?;
        let approvals =
            fa_journal::policy::approval_records(&self.db, &cited).expect("approval records");
        fa_notary::bundle::assemble_with_runs(
            &journal,
            &checkpoint,
            request,
            &documents,
            &runs,
            &approvals,
        )
        .expect("kernel")
    }

    pub(crate) fn receipt(&self, bundle: &fa_notary::Bundle, at: CommitSeq) -> Vec<u8> {
        ProductionReceipt::sign(
            ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: PRINCIPAL,
                produced_at_seq: at,
                capability_commitment: [0xcc; 32],
                time_evidence_oid: None,
            },
            &self.signer,
        )
        .unwrap()
        .canonical_bytes()
        .unwrap()
    }
}

pub(crate) fn harness() -> Harness {
    harness_with(None)
}

/// The fixture book, optionally with an opening date (plan §7.2): periods
/// created before it are born Historical.
pub(crate) fn harness_with(opening_date: Option<DateDay>) -> Harness {
    harness_with_vfs(opening_date, None)
}

pub(crate) fn harness_keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x6a; 32],
        DatabaseSecurityNamespaceId([0x6b; 32]),
        [0x6c; 32],
    )
}

pub(crate) fn harness_with_vfs(opening_date: Option<DateDay>, vfs: Option<MemVfs>) -> Harness {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let mut db = match vfs {
        None => runtime
            .block_on(Database::open_memory(&ctx.commit(), harness_keys()))
            .expect("open"),
        Some(vfs) => runtime
            .block_on(Database::create_with_vfs(
                &ctx.commit(),
                vfs.clone(),
                vfs.database_dir(),
                harness_keys(),
            ))
            .expect("create reopenable book"),
    };
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([8; 16]);
    let spec = BookSpec {
        book_id,
        name: "Notary Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let account = |code: &str, name: &str, account_type: u8| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    };
    let chart = vec![
        account("1000", "Cash", 1),
        account("6000", "Rent", 5),
        account("7000", "Utilities", 5),
    ];
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PRINCIPAL,
                day,
                b"chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("installs");
    let (_, periods) = runtime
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
    let march = periods
        .iter()
        .find(|p| {
            p.contains(DateDay::from_ymd(2026, 3, 15).unwrap()) && p.kind == PeriodKind::Normal
        })
        .unwrap()
        .code
        .clone();
    runtime
        .block_on(async {
            transition_period(
                &mut db,
                &ctx,
                &book,
                &march,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open",
                Erasable::seal(&"open".to_string(), None, &book.seal_key, [3; 32], [4; 24]),
                &Capability::embedded(PRINCIPAL, &["close"]).expect("close"),
                &[],
            )
            .await
        })
        .expect("kernel")
        .expect("opens");
    let source = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (notary fixture source document)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &source).await })
        .expect("kernel")
        .expect("the fixture document is admitted");
    Harness {
        evidence: vec![source.evidence_ref(1)],
        runtime,
        root,
        db,
        cash: account_vid(book_id, "1000"),
        rent: account_vid(book_id, "6000"),
        utilities: account_vid(book_id, "7000"),
        book,
        usd,
        signer: SigningKey::from_seed(&[0x5a; 32]),
    }
}

/// What an outsider does with a state's bytes: verify them on their own and
/// take the checkpoint they commit.
pub(crate) fn outsider_checkpoint(stored: &StoredState) -> fa_verify::Checkpoint {
    let state = fa_verify::verify_state(&stored.bytes).expect("the state verifies on its own");
    assert_eq!(state.oid, stored.oid.0, "the outsider derives the same oid");
    assert_eq!(state.signatures, fa_verify::Signatures::Unsigned);
    assert_eq!(
        state.prev_state_oid,
        stored.state.prev_state_oid.map(|o| o.0)
    );
    state.checkpoint
}

pub(crate) fn statement_bytes(s: &AccumulatorState) -> Vec<u8> {
    let mut w = Writer::new();
    s.statement().encode(&mut w);
    w.finish().unwrap()
}

pub(crate) fn seal_text(h: &Harness, text: &str) -> Erasable<String> {
    Erasable::seal(&text.to_string(), None, &h.book.seal_key, [5; 32], [6; 24])
}

/// What an outsider does with a checkpoint's bytes and the book's public
/// key.
pub(crate) fn signed_checkpoint(
    h: &Harness,
    c: &fa_notary::Checkpointed,
) -> fa_verify::SignedCheckpoint {
    fa_verify::verify_checkpoint(&c.checkpoint.bytes, &[h.signer.public_key()])
        .expect("the book's key signed the checkpoint")
}

pub(crate) fn day(d: u8) -> i32 {
    DateDay::from_ymd(2026, 3, d).unwrap().0
}

/// Postings citing one document, then two (a second document joins the
/// citation list), a hold, and a later rent, published as one state:
/// `[rent on the 3rd, utilities on the 9th, hold on the 12th, rent on the 20th]`.
pub(crate) fn bundle_book() -> (Harness, fa_notary::Checkpointed, [VId; 4]) {
    let mut h = harness();
    let rent_3 = h.post_on(h.rent, 120_000, b"b-rent-3", 3, EntryClass::ORIGINAL);
    let lease = h.document(b"LEASE (a second source document)", 2);
    h.evidence.push(lease);
    h.evidence.sort();
    let utilities = h.post_on(h.utilities, 4_500, b"b-util", 9, EntryClass::ORIGINAL);
    let hold = h.post_on(h.utilities, 700, b"b-hold", 12, EntryClass::PENDING);
    let rent_20 = h.post_on(h.rent, 60_000, b"b-rent-20", 20, EntryClass::ORIGINAL);
    let c = h.checkpointed();
    (h, c, [rent_3, utilities, hold, rent_20])
}

pub(crate) fn balance(account: VId, unit: UnitId, through: Option<i32>) -> BalanceRequest {
    BalanceRequest {
        account,
        unit: unit.0,
        effective_through: through,
    }
}

/// `(check, subject, reason)` of every check that did not pass, with
/// `unrun:` marking the ones that did not run.
pub(crate) fn not_passed(report: &fa_verify::BundleReport) -> Vec<(&'static str, String, String)> {
    report
        .checks
        .iter()
        .filter_map(|c| match &c.grade {
            fa_verify::Grade::Pass => None,
            fa_verify::Grade::Fail(why) => Some((c.check, c.subject.clone(), why.clone())),
            fa_verify::Grade::Unrun(why) => {
                Some((c.check, c.subject.clone(), format!("unrun: {why}")))
            }
        })
        .collect()
}

pub(crate) fn names(failed: &[(&'static str, String, String)]) -> Vec<&'static str> {
    failed.iter().map(|f| f.0).collect()
}
