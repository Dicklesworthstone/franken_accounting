//! Shared differential kernel harness, fixture setup, posting, and oracle helpers.

use super::*;

#[path = "../../../fa-journal/tests/support/signed_approval.rs"]
pub(super) mod signed_approval;

pub(super) fn maintain(k: &mut Kernel, period: &str) -> fa_registers::Advance {
    let ctx = k.ctx();
    let result = k
        .runtime
        .block_on(fa_registers::advance(&mut k.db, &ctx, &k.book, period))
        .expect("advance registers");
    assert_eq!(result.fold, fold_period(&k.db, &k.book, period).unwrap());
    assert!(
        fa_registers::verify_period(&k.db, &k.book, period)
            .unwrap()
            .is_green()
    );
    result
}

pub(super) fn maintenance_intent(class: &str, date: DateDay, amount: i128, key: &str) -> Intent {
    let unit = UnitRegistry::with_defaults().lookup("USD").unwrap().0;
    Intent {
        class: class.into(),
        date,
        discriminator: None,
        legs: if amount == 0 {
            Vec::new()
        } else {
            vec![
                Leg {
                    side: fa_reference::Side::Debit,
                    account: "6000".into(),
                    unit,
                    entity: None,
                    mantissa: amount,
                },
                Leg {
                    side: fa_reference::Side::Credit,
                    account: "1000".into(),
                    unit,
                    entity: None,
                    mantissa: amount,
                },
            ]
        },
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

pub(super) fn maintained_matches_oracle(
    maintained: &fa_registers::Advance,
    oracle: &Oracle,
    book: Id128,
) {
    for (cells, expected) in [
        (&maintained.fold.cells, oracle.fold(&maintained.period)),
        (
            &maintained.fold.pending,
            oracle.pending_fold(&maintained.period),
        ),
    ] {
        assert_eq!(cells.len(), expected.len());
        for ((code, unit), expected) in expected {
            let cell = cells
                .iter()
                .find(|cell| {
                    cell.key.account == account_vid(book, &code) && cell.key.unit_id == unit
                })
                .expect("oracle cell exists in maintained result");
            assert_eq!(
                (cell.debits, cell.credits, cell.entry_count),
                (
                    expected.debits.to_i128().unwrap(),
                    expected.credits.to_i128().unwrap(),
                    expected.entry_count
                )
            );
        }
    }
}

/// xorshift64*: deterministic, dependency-free.
pub(super) struct Rng(pub(super) u64);
impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(super) fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

pub(super) struct Kernel {
    pub(super) runtime: Runtime,
    pub(super) root: Cx,
    pub(super) db: Database<MemVfs>,
    pub(super) book: BookContext,
    /// A real source document recorded at setup; every generated intent cites
    /// it (FA-INV-05 evidence-minimum). The oracle does not model evidence, so
    /// every generated intent satisfies the minimum by construction.
    pub(super) evidence: Vec<EvidenceRef>,
    /// An AgentUpload document recorded at setup: cited alone it is
    /// self-sourced, so the planted evidence negatives reach FA-REF-086.
    pub(super) agent_evidence: EvidenceRef,
}

impl Kernel {
    pub(super) fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }
}

pub(super) const ACCOUNTS: &[(&str, u8, bool)] = &[
    ("1000", 1, true),
    ("6000", 5, true),
    ("4000", 4, true),
    ("1200", 1, true),
    ("1", 1, false),
];

/// One chart row: code, type, leaf, normal side (0 debit, 1 credit), limit.
pub(super) type ChartRow = (&'static str, u8, bool, u8, Option<BalanceLimit>);

pub(super) fn setup() -> (Kernel, Oracle, Vec<String>) {
    let chart: Vec<ChartRow> = ACCOUNTS
        .iter()
        .map(|(code, ty, leaf)| (*code, *ty, *leaf, 0, None))
        .collect();
    setup_with(&chart)
}

/// Lifetime cash and period expense cells without tighter amount limits
/// than their existing i128 representation. Neither reservation direction
/// is silently exempt from the native cell/refold comparison.
pub(super) fn setup_reservation_limits() -> (Kernel, Oracle, Vec<String>) {
    let rows: Vec<ChartRow> = ACCOUNTS
        .iter()
        .map(|(code, ty, leaf)| {
            let scope = match *code {
                "1000" => Some(LimitScope::Lifetime),
                "6000" => Some(LimitScope::Period),
                _ => None,
            };
            let limit = scope.map(|scope| BalanceLimit {
                lower: None,
                upper: Some(i128::MAX),
                scope,
            });
            (*code, *ty, *leaf, 0, limit)
        })
        .collect();
    setup_with(&rows)
}

pub(super) fn setup_with(rows: &[ChartRow]) -> (Kernel, Oracle, Vec<String>) {
    let (k, oracle, periods, _) = setup_store(rows);
    (k, oracle, periods)
}

pub(super) fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x7a; 32],
        DatabaseSecurityNamespaceId([0x7b; 32]),
        [0x7c; 32],
    )
}

/// [`setup_with`], also returning the in-memory filesystem the store lives
/// on, so a test can drop the handle (a crash) and reopen what committed.
pub(super) fn setup_store(rows: &[ChartRow]) -> (Kernel, Oracle, Vec<String>, MemVfs) {
    setup_entities(rows, &[])
}

/// [`setup_store`] for a book declaring `entities` (plan §4.1
/// `Book.entities`); the oracle is told the same declaration.
pub(super) fn setup_entities(
    rows: &[ChartRow],
    entities: &[&str],
) -> (Kernel, Oracle, Vec<String>, MemVfs) {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    // Database::open_memory, with the filesystem kept.
    let vfs = MemVfs::new().expect("memory filesystem");
    let dir = vfs.database_dir();
    let mut db = runtime
        .block_on(async {
            Database::create_with_vfs(&ctx.commit(), vfs.clone(), dir, db_keys()).await
        })
        .expect("open");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0xd; 16]);
    let spec = BookSpec {
        book_id,
        name: "Diff Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        // Declared: the scheduled-reversal tests need ticks to become dates.
        time_zone_policy: Some(TimeZonePolicy::Utc),
        entities: entities
            .iter()
            .map(|code| LegalEntitySpec {
                code: (*code).into(),
                name: format!("{code} entity"),
                functional_unit: usd,
            })
            .collect(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar: calendar.clone(),
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let chart: Vec<AccountSpec> = rows
        .iter()
        .map(|(code, ty, leaf, normal, limit)| AccountSpec {
            code: (*code).into(),
            name: (*code).into(),
            account_type: *ty,
            normal_balance: *normal,
            is_leaf: *leaf,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: *limit,
        })
        .collect();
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
    let normal: Vec<String> = periods
        .iter()
        .filter(|p| p.kind == PeriodKind::Normal)
        .map(|p| p.code.clone())
        .collect();
    let source = Document {
        book_id: book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (differential fixture source document)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &source).await })
        .expect("kernel")
        .expect("the fixture document is admitted");
    let evidence = vec![source.evidence_ref(1)];
    let agent_upload = Document {
        book_id: book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 4,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (agent upload, differential fixture)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &agent_upload).await })
        .expect("kernel")
        .expect("the agent's document is admitted");
    let agent_evidence = agent_upload.evidence_ref(1);

    let mut oracle = Oracle::new(calendar);
    oracle.declare_entities(entities);
    for (code, _, leaf, normal, limit) in rows {
        oracle.add_account(Account {
            code: (*code).into(),
            is_leaf: *leaf,
            unit: Some(usd.0),
        });
        if let Some(l) = limit {
            oracle.set_limit(
                code,
                Limit {
                    normal: if *normal == 0 {
                        fa_reference::Side::Debit
                    } else {
                        fa_reference::Side::Credit
                    },
                    lower: l.lower,
                    upper: l.upper,
                    per_period: l.scope == LimitScope::Period,
                },
            );
        }
    }
    oracle.create_periods(2026);
    (
        Kernel {
            runtime,
            root,
            db,
            book,
            evidence,
            agent_evidence,
        },
        oracle,
        normal,
        vfs,
    )
}

pub(super) fn to_kernel_legs(book_id: Id128, usd: UnitId, legs: &[Leg]) -> Vec<LegPayload> {
    legs.iter()
        .map(|l| {
            let mut leg = LegPayload::simple(
                if l.side == fa_reference::Side::Debit {
                    Side::Debit
                } else {
                    Side::Credit
                },
                account_vid(book_id, &l.account),
                Amount::new(usd, l.mantissa),
            );
            // The legal entity rides in the leg's dimension_set (plan §5.2).
            if let Some(e) = &l.entity {
                leg.dimension_set = vec![(
                    fa_model::LEGAL_ENTITY_DIMENSION,
                    fa_model::entity_value_vid(book_id, e),
                )];
            }
            leg
        })
        .collect()
}

pub(super) fn kernel_post(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<Posted, Refusal> {
    kernel_post_raw(k, intent, usd, refs).expect("kernel")
}

/// `kernel_post` with the intent citing `evidence` instead of the fixture
/// document (the planted evidence negatives, fa-lp6).
pub(super) fn kernel_post_citing(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    evidence: Vec<EvidenceRef>,
) -> Result<Posted, Refusal> {
    let saved = std::mem::replace(&mut k.evidence, evidence);
    let out = kernel_post(k, intent, usd, refs);
    k.evidence = saved;
    out
}

pub(super) fn kernel_post_raw(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<Result<Posted, Refusal>, KernelError> {
    let req = kernel_request(k, intent, usd, refs);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
}

/// A balancing post (plan §5.5) of the same request the oracle receives.
pub(super) fn kernel_post_balancing(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    leg: u16,
) -> Result<Balanced, Refusal> {
    let req = kernel_request(k, intent, usd, refs);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post_balancing(db, &ctx, book, req, leg, None).await })
        .expect("kernel")
}

/// The kernel request for an oracle intent.
pub(super) fn kernel_request(
    k: &Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> PostRequest {
    let mut legs = to_kernel_legs(k.book.book_id, usd, &intent.legs);
    for s in &intent.settles {
        legs[s.leg].settles.push(Settlement {
            target: refs[s.target],
            ordinal: u16::try_from(s.ordinal).expect("small ordinal"),
            amount: Amount::new(usd, s.mantissa),
        });
    }
    let unit_totals =
        EntryPayload::fold_unit_totals(&legs).expect("no overflow in generated amounts");
    let pending = match (intent.class.as_str(), &intent.resolves) {
        ("Pending", _) => Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        }),
        (_, Some(r)) => Some(Pending {
            timeout_ns: None,
            resolution_of: Some(refs[r.target]),
            disposition: Some(match &r.posts {
                Some(ordinals) => Disposition::Posts {
                    source_ordinals: ordinals.clone(),
                },
                None => Disposition::Voids,
            }),
        }),
        _ => None,
    };
    let control = match &pending {
        Some(Pending {
            disposition: Some(Disposition::Voids),
            ..
        }) => Some(ControlPayload::ReservationRelease),
        _ => None,
    };
    let supersession = intent
        .reverses
        .map(|i| {
            vec![Supersession {
                target: refs[i],
                kind: SupersessionKind::Reverses,
                reason_code: intent.supersession_reason,
            }]
        })
        .unwrap_or_default();
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: k.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::from_name(&intent.class).expect("registered class"),
        effective_date: intent.date,
        document_date: None,
        // Constant on purpose: the retry comparison covers it, and the oracle
        // does not model descriptions.
        description: Erasable::seal(
            &"generated".to_string(),
            None,
            &k.book.seal_key,
            [1; 32],
            [2; 24],
        ),
        effective_period: intent.discriminator.as_ref().map(|c| PeriodRef {
            calendar: "cal".into(),
            code: c.clone(),
        }),
        legs,
        control,
        unit_totals,
        base_totals: None,
        idempotency_key: intent.key.clone(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: k.evidence.clone(),
        supersession,
        pending,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let ops: Vec<&str> = intent.ops.iter().map(String::as_str).collect();
    PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(PRINCIPAL, &ops).expect("registered ops"),
    }
}

/// The date the generated revocations, activations and drafts carry. A
/// period transition carries none: its period dates it (fa-87r).
pub(super) fn control_day() -> DateDay {
    DateDay::from_ymd(2026, 1, 1).unwrap()
}

/// The effective date the kernel journaled on control entry `vid`.
pub(super) fn journaled_date(k: &Kernel, vid: VId) -> DateDay {
    fa_journal::post::read_entry(&k.db, vid)
        .expect("read")
        .expect("control entry")
        .0
        .proposal
        .effective_date
}

pub(super) fn period_description(k: &Kernel) -> Erasable<String> {
    Erasable::seal(
        &"period".to_string(),
        None,
        &k.book.seal_key,
        [3; 32],
        [4; 24],
    )
}

/// The digest of the PeriodControl proposal `kernel_transition_under`
/// commits at `step`, so an approver can bind it.
pub(super) fn period_digest(
    k: &Kernel,
    code: &str,
    from: PeriodState,
    to: PeriodState,
    step: u64,
) -> [u8; 32] {
    transition_proposal(
        &k.book,
        &fa_journal::policy::calendar_period(&k.book, code).expect("calendar period"),
        from,
        to,
        PRINCIPAL,
        1,
        format!("t-{step}").as_bytes(),
        period_description(k),
    )
    .proposal_digest()
    .expect("digest")
}

/// Record an approval of `digest` under `capability`.
pub(super) fn kernel_approve_as(
    k: &mut Kernel,
    capability: Capability,
    digest: [u8; 32],
) -> fa_model::ApprovalRef {
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let req = ApprovalRequest {
        capability,
        approved_proposal_digest: digest,
        role: 0,
    };
    k.runtime
        .block_on(signed_approval::approve(db, &ctx, book, req, None))
        .expect("kernel")
        .expect("approval recorded")
        .approval()
}

/// A second Human (principal 70, never the preparer) approves `digest`.
pub(super) fn kernel_approve(k: &mut Kernel, digest: [u8; 32]) -> fa_model::ApprovalRef {
    kernel_approve_as(
        k,
        Capability::embedded(VId(70), &["approve"]).expect("approve"),
        digest,
    )
}

/// Journal the revocation of `revoked` by an issuer holding `issue_capability`.
pub(super) fn kernel_revoke(k: &mut Kernel, revoked: &Capability, step: u64) {
    let req = RevocationRequest {
        capability: Capability::embedded(VId(90), &["issue_capability"]).expect("issuer"),
        revoked: revoked.commitment().expect("commitment"),
        effective_date: control_day(),
        idempotency_key: format!("revoke-{step}").into_bytes(),
        description: Erasable::seal(
            &"revoke".to_string(),
            None,
            &k.book.seal_key,
            [5; 32],
            [6; 24],
        ),
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let done = k
        .runtime
        .block_on(async move { revoke_capability(db, &ctx, book, req).await })
        .expect("kernel")
        .expect("revoked");
    assert!(!done.already_recorded, "step {step}: a fresh token");
}

/// A dual-controlled activation of the embedded policy: the security policy
/// epoch advances, so every earlier approval is stale.
pub(super) fn kernel_activate(k: &mut Kernel, step: u64) {
    let key = format!("activate-{step}");
    let proposal = activation_proposal(
        &k.book,
        PRINCIPAL,
        fa_journal::policy::steward().expect("policy").policy_oid,
        control_day(),
        key.as_bytes(),
        Erasable::seal(
            &"activate".to_string(),
            None,
            &k.book.seal_key,
            [7; 32],
            [8; 24],
        ),
    );
    let digest = proposal.proposal_digest().expect("digest");
    let approvals = vec![
        kernel_approve_as(
            k,
            Capability::embedded(VId(71), &["approve"]).expect("approve"),
            digest,
        ),
        kernel_approve_as(
            k,
            Capability::embedded(VId(72), &["approve"]).expect("approve"),
            digest,
        ),
    ];
    let req = ActivationRequest {
        proposal,
        capability: Capability::embedded(PRINCIPAL, &["post", "rule_change"]).expect("controller"),
        approvals,
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { activate_policy(db, &ctx, book, req).await })
        .expect("kernel")
        .expect("activated");
}

/// One transition by `PRINCIPAL` giving `reason` under `capability`, citing
/// `approvals`.
pub(super) fn kernel_transition_under(
    k: &mut Kernel,
    code: &str,
    t: PeriodTransition,
    step: u64,
    reason: u16,
    capability: &Capability,
    approvals: &[fa_model::ApprovalRef],
) -> Result<Transitioned, Refusal> {
    let key = format!("t-{step}");
    let description = period_description(k);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move {
            transition_period(
                db,
                &ctx,
                book,
                code,
                t,
                PRINCIPAL,
                reason,
                key.as_bytes(),
                description,
                capability,
                approvals,
            )
            .await
        })
        .expect("kernel")
}

/// The approvals a transition keyed by `step` needs. Lock and Reopen are
/// dual-controlled (sod_policy.toml, fa-llx): a second Human approves exactly
/// the proposal the transition will commit, so the random walk keeps
/// exercising Locked periods. The case-bound reopens still refuse, in both
/// engines.
pub(super) fn transition_approvals(
    k: &mut Kernel,
    code: &str,
    t: PeriodTransition,
    step: u64,
) -> Vec<fa_model::ApprovalRef> {
    let from =
        k.db.vertex(fa_model::period_vid(&k.book.calendar.id, code))
            .expect("read")
            .map(|row| PeriodRow::decode(&row).expect("period row").state);
    match (from, t) {
        (Some(from), PeriodTransition::Lock | PeriodTransition::Reopen { .. }) => {
            match fa_time::period::transition(from, t) {
                Ok(to) => {
                    let digest = period_digest(k, code, from, to, step);
                    vec![kernel_approve(k, digest)]
                }
                Err(_) => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

pub(super) fn kernel_transition(
    k: &mut Kernel,
    code: &str,
    t: PeriodTransition,
    step: u64,
) -> Result<Transitioned, Refusal> {
    let approvals = transition_approvals(k, code, t, step);
    kernel_transition_under(
        k,
        code,
        t,
        step,
        1,
        &Capability::embedded(PRINCIPAL, &["close", "reopen", "post"]).expect("ops"),
        &approvals,
    )
}

pub(super) fn splitmix(i: u64) -> u64 {
    let mut z = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) | 1
}

/// The chart code of account vertex `vid`.
pub(super) fn account_code(k: &Kernel, vid: VId) -> String {
    ACCOUNTS
        .iter()
        .map(|(c, ..)| *c)
        .find(|c| account_vid(k.book.book_id, c) == vid)
        .expect("a chart account")
        .to_string()
}

/// Every register cell (posted and pending) of every period, and every open
/// item, agree between the engine and the reference.
pub(super) fn assert_registers_agree(
    k: &Kernel,
    oracle: &Oracle,
    periods: &[String],
    refs: &[EntryRef],
    what: &str,
) {
    type Cells = BTreeMap<(String, u32), (i128, i128, u64)>;
    for code in periods {
        let fold = fold_period(&k.db, &k.book, code).unwrap();
        for (kernel, model) in [
            (&fold.cells, oracle.fold(code)),
            (&fold.pending, oracle.pending_fold(code)),
        ] {
            let kernel: Cells = kernel
                .iter()
                .map(|c| {
                    (
                        (account_code(k, c.key.account), c.key.unit_id),
                        (c.debits, c.credits, c.entry_count),
                    )
                })
                .collect();
            let model: Cells = model
                .into_iter()
                .map(|(key, c)| {
                    let wide = |v: &Int| v.to_i128().expect("a register in range");
                    (key, (wide(&c.debits), wide(&c.credits), c.entry_count))
                })
                .collect();
            assert_eq!(kernel, model, "{what}: {code} registers");
        }
    }
    let kernel: BTreeMap<(usize, usize), (i128, i128, i128)> =
        open_items(&k.db, &k.book, None, None)
            .unwrap()
            .iter()
            .map(|item| {
                let index = refs
                    .iter()
                    .position(|r| r.vid == item.entry)
                    .expect("an open item of a posted entry");
                (
                    (index, usize::from(item.ordinal)),
                    (item.original, item.applied, item.applied_out),
                )
            })
            .collect();
    assert_eq!(kernel, oracle.open_items(), "{what}: open items");
}

/// Two legs of one amount.
pub(super) fn two_legs(usd: UnitId, debit: &str, credit: &str, mantissa: i128) -> Vec<Leg> {
    [
        (fa_reference::Side::Debit, debit),
        (fa_reference::Side::Credit, credit),
    ]
    .into_iter()
    .map(|(side, account)| Leg {
        side,
        account: account.into(),
        unit: usd.0,
        entity: None,
        mantissa,
    })
    .collect()
}

pub(super) fn race_intent(
    class: &str,
    date: DateDay,
    legs: Vec<Leg>,
    key: Vec<u8>,
    ops: &[&str],
) -> Intent {
    Intent {
        class: class.into(),
        date,
        discriminator: None,
        legs,
        key,
        ops: ops.iter().map(|o| (*o).to_string()).collect(),
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

/// The exact side-swap of posted entry `target`.
pub(super) fn reversal_of(oracle: &Oracle, target: usize, date: DateDay, key: Vec<u8>) -> Intent {
    let legs = oracle
        .entry(target)
        .expect("a posted entry")
        .legs
        .iter()
        .map(|l| Leg {
            side: l.side.flipped(),
            ..l.clone()
        })
        .collect();
    Intent {
        reverses: Some(target),
        ..race_intent("Reversal", date, legs, key, &["post"])
    }
}

/// A resolution of hold `target`: posting all of it, or voiding it.
pub(super) fn resolution_of(
    oracle: &Oracle,
    target: usize,
    posts: bool,
    date: DateDay,
    key: Vec<u8>,
) -> Intent {
    let hold = oracle.entry(target).expect("a posted hold");
    let (legs, ordinals) = if posts {
        let ordinals = (0..hold.legs.len())
            .map(|o| u16::try_from(o).expect("small ordinal"))
            .collect();
        (hold.legs.clone(), Some(ordinals))
    } else {
        (Vec::new(), None)
    };
    Intent {
        resolves: Some(Resolve {
            target,
            posts: ordinals,
        }),
        ..race_intent("Resolution", date, legs, key, &["post"])
    }
}

/// `f` with the kernel citing `cite`, when given, instead of the fixture
/// source document.
pub(super) fn citing<T>(
    k: &mut Kernel,
    cite: Option<EvidenceRef>,
    f: impl FnOnce(&mut Kernel) -> T,
) -> T {
    let saved = cite.map(|e| std::mem::replace(&mut k.evidence, vec![e]));
    let out = f(k);
    if let Some(saved) = saved {
        k.evidence = saved;
    }
    out
}

pub(super) fn create_year(k: &mut Kernel, oracle: &mut Oracle, year: i32) -> CommitSeq {
    let ctx = k.ctx();
    let (seq, _) = k
        .runtime
        .block_on(async {
            create_periods(
                &mut k.db,
                &ctx,
                &k.book,
                year,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &k.book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("create real period definitions")
        .expect("admitted");
    oracle.create_periods(year);
    seq
}

pub(super) fn open_period(k: &mut Kernel, oracle: &mut Oracle, code: &str, step: u64) {
    let transition =
        kernel_transition(k, code, PeriodTransition::Open, step).expect("open real period");
    let expected = oracle
        .transition(code, PeriodTransition::Open)
        .expect("open oracle period");
    assert_eq!((transition.from, transition.to), expected);
}

/// A description sealed under fresh salt and nonce, so no nonce is ever
/// reused under the book key with a different plaintext.
pub(super) fn fresh_seal(key: &SealKey, text: &str) -> Erasable<String> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .to_le_bytes();
    let mut salt = [0x5e; 32];
    salt[..8].copy_from_slice(&n);
    let mut nonce = [0x6f; 24];
    nonce[..8].copy_from_slice(&n);
    Erasable::seal(&text.to_string(), None, key, salt, nonce)
}

/// A balancing post on the kernel without unwrapping its refusal.
pub(super) fn kernel_post_balancing_raw(
    k: &mut Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
    leg: u16,
) -> Result<(Posted, Option<i128>), Refusal> {
    kernel_post_balancing(k, intent, usd, refs, leg).map(|b| (b.posted, Some(b.moved)))
}

/// The kernel's verdict on an atomic batch of oracle intents (fa-nl7).
/// `refs` maps oracle journal indices to kernel entries, and already holds
/// the predicted refs of earlier members a member may settle.
pub(super) fn kernel_batch(
    k: &mut Kernel,
    key: &str,
    members: &[Intent],
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<BatchPosted, Refusal> {
    let intents = members
        .iter()
        .map(|m| {
            let req = kernel_request(k, m, usd, refs);
            PostIntent::new(req.proposal, req.approvals).expect("typed intent")
        })
        .collect();
    let batch = PostBatch::new(key.as_bytes().to_vec(), intents).expect("batch shape");
    let capability = kernel_request(k, &members[0], usd, refs).capability;
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post_batch(db, &ctx, book, capability, batch).await })
        .expect("batch kernel")
}

/// The ref the kernel derives for an intent before it commits: the key's
/// identity and the sealed digest.
pub(super) fn predicted_ref(
    k: &Kernel,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> EntryRef {
    let req = kernel_request(k, intent, usd, refs);
    let sealed = req.proposal.clone().seal(Vec::new(), None).expect("seal");
    EntryRef {
        vid: fa_model::entry_vid(k.book.book_id, &PRINCIPAL.0.to_le_bytes(), &intent.key),
        entry_digest: sealed.entry_digest,
    }
}
