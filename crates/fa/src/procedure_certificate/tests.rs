use super::*;
use crate::signed_approval::ApproveWithKeyAsync;
use crate::{BookKeys, Entropy, ReportArtifact, ReportArtifactFamily};
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, Posted, UnitPolicy};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, LegPayload, Oid, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_time::{FiscalCalendar, PeriodTransition};
use fgdb::MemVfs;
use std::collections::BTreeSet;
use std::path::Path;

const PRINCIPAL: VId = VId(73);
fn day(n: u8) -> DateDay {
    DateDay::from_ymd(2026, 1, n).unwrap()
}
fn cap(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).unwrap()
}
struct Fixture {
    runtime: Runtime,
    root: Cx,
    book: AsyncBook<MemVfs>,
    vfs: MemVfs,
    unit: UnitId,
    evidence: Vec<EvidenceRef>,
    next: u8,
}
impl Fixture {
    fn new(seed: u8) -> Self {
        Self::with_entities(seed, Vec::new())
    }
    fn with_entities(seed: u8, entities: Vec<fa_journal::genesis::LegalEntitySpec>) -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let unit = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
        let book_id = Id128([seed; 16]);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("procedures"),
                BookKeys::for_development(seed),
                BookSpec {
                    book_id,
                    name: "Certified procedure fixture".into(),
                    base_unit: unit,
                    calendar: FiscalCalendar::monthly("procedure", 1, 0).unwrap(),
                    time_zone_policy: None,
                    entities,
                    opening_date: None,
                },
                Entropy::deterministic(u64::from(seed)),
            ))
            .unwrap();
        let accounts: Vec<_> = [
            ("1000", AccountType::ASSET),
            ("1010", AccountType::ASSET),
            ("1020", AccountType::ASSET),
            ("3000", AccountType::EQUITY),
            ("6000", AccountType::EXPENSE),
        ]
        .into_iter()
        .map(|(code, kind)| AccountSpec {
            code: code.into(),
            name: code.into(),
            account_type: kind.0,
            normal_balance: u8::from(kind == AccountType::EQUITY),
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        })
        .collect();
        runtime
            .block_on(book.install_chart(
                &cx,
                &accounts,
                PRINCIPAL,
                day(1),
                b"chart",
                &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.create_periods(
                &cx,
                2026,
                fgdb_types::VId(1),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        runtime
            .block_on(book.transition_period(
                &cx,
                "FY2026-P01",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open",
                &cap(&["close"]),
            ))
            .unwrap()
            .unwrap();
        let source = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Actual evidence for replay tests".to_vec(),
        };
        runtime
            .block_on(book.add_document(&cx, &source))
            .unwrap()
            .unwrap();
        Self {
            runtime,
            root,
            book,
            vfs,
            unit,
            evidence: vec![source.evidence_ref(1)],
            next: 1,
        }
    }
    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }
    fn id(&self, code: &str) -> VId {
        account_vid(self.book.context().book_id, code)
    }
    /// Journal one account role (bead fa-kxc4).
    fn assign_role(&mut self, code: &str, role: &str) {
        let cx = self.cx();
        let spec = crate::account_role::AccountRoleSpec {
            account: self.id(code),
            role: role.into(),
            assigned: true,
        };
        let recorded = self
            .runtime
            .block_on(self.book.record_account_role(
                &cx,
                &spec,
                PRINCIPAL,
                format!("role:{code}:{role}").as_bytes(),
                &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        assert!(!recorded.already_recorded);
    }
    /// A role on one of this fixture's Asset leaves for every role a
    /// role-selected procedure requires (fa-kxc4), so each one runs.
    fn assign_procedure_roles(&mut self) {
        for (code, role) in [
            ("1020", "suspense"),
            ("1010", "intercompany"),
            ("1000", "receivable"),
            ("1020", "fixed_asset"),
            ("1010", "inventory"),
            ("1000", "cash"),
            ("1010", "cash"),
            ("1020", "cash"),
            ("6000", "payroll"),
        ] {
            self.assign_role(code, role);
        }
    }
    fn head(&self) -> CommitSeq {
        self.book.head(&self.cx()).unwrap()
    }
    fn post(
        &mut self,
        date: u8,
        from: &str,
        to: &str,
        amount: i128,
        approve: bool,
    ) -> (VId, Option<VId>) {
        self.post_for_entity(date, from, to, amount, approve, None)
    }
    fn post_for_entity(
        &mut self,
        date: u8,
        from: &str,
        to: &str,
        amount: i128,
        approve: bool,
        entity: Option<&str>,
    ) -> (VId, Option<VId>) {
        let cx = self.cx();
        self.next += 1;
        let mut legs = vec![
            LegPayload::simple(Side::Credit, self.id(from), Amount::new(self.unit, amount)),
            LegPayload::simple(Side::Debit, self.id(to), Amount::new(self.unit, amount)),
        ];
        if let Some(code) = entity {
            let value = fa_model::entity_value_vid(self.book.context().book_id, code);
            for leg in &mut legs {
                leg.dimension_set
                    .push((fa_model::LEGAL_ENTITY_DIMENSION, value));
            }
        }
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day(date),
            document_date: None,
            description: self.book.seal_text(&cx, "Replay source transfer").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: vec![self.next],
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
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        let approvals = if approve {
            let approved = self
                .runtime
                .block_on(self.book.approve_with_key(
                    &cx,
                    Capability::embedded(VId(74), &["approve"]).unwrap(),
                    proposal.proposal_digest().unwrap(),
                ))
                .unwrap()
                .unwrap();
            vec![match approved {
                fa_journal::Approved::Recorded { approval, .. }
                | fa_journal::Approved::AlreadyRecorded { approval, .. } => approval,
            }]
        } else {
            Vec::new()
        };
        let approval = approvals.first().map(|a| a.approval_vid);
        let posted = self
            .runtime
            .block_on(self.book.post(
                &cx,
                PostRequest {
                    proposal,
                    approvals,
                    plan_certificate: None,
                    capability: cap(&["post"]),
                },
            ))
            .unwrap()
            .unwrap();
        assert!(
            matches!(posted, Posted::Committed { .. }),
            "expected a fresh posting, got {posted:?}"
        );
        (posted.entry_ref().vid, approval)
    }
    fn request(&self, id: &str, source: VId) -> ProcedureRequest {
        let row = fa_lantern::bind(id).unwrap();
        let mut req = ProcedureRequest::new(
            id,
            catalog::Inputs {
                account: row
                    .inputs
                    .iter()
                    .any(|i| i.name == "account")
                    .then(|| self.id("1000")),
                source: row
                    .inputs
                    .iter()
                    .any(|i| i.name == "source")
                    .then_some(source),
            },
        )
        .unwrap();
        req.known_at = Some(self.head());
        req.effective_through = Some(day(31));
        req
    }
    fn certify(&self, request: &ProcedureRequest) -> CertifiedProcedure {
        self.book
            .certify_procedure(&self.cx(), PRINCIPAL, &cap(&["read", "produce"]), request)
            .unwrap()
            .unwrap()
    }
}

#[test]
fn every_supported_procedure_has_a_native_replayable_certificate_and_does_not_write() {
    let mut f = Fixture::new(81);
    let (source, _) = f.post(1, "3000", "1000", 100, true);
    f.post(2, "1000", "1010", 80, false);
    f.post(3, "1010", "1020", 60, false);
    f.post(4, "1020", "6000", 10, false);
    let before = f.head();
    let mut certificates = Vec::new();
    assert_eq!(CERTIFIABLE_PROCEDURES.len(), 26);
    for &(id, version) in CERTIFIABLE_PROCEDURES {
        let row = fa_lantern::bind_version(id, version).unwrap();
        let mut request = f.request(&row.id, source);
        request.version = Some(version);
        if version == 1 && matches!(id, "jet.round_amounts" | "jet.period_end_timing") {
            request.effective_through = None;
        }
        let certified = f.certify(&request);
        assert_eq!(certified.report.version, version);
        let bytes = certified.certificate.canonical_bytes().unwrap();
        let decoded = ProcedureCertificate::decode(&bytes).unwrap();
        assert_eq!(decoded.report(), &certified.report);
        assert_eq!(decoded, certified.certificate);
        assert_eq!(bytes, decoded.canonical_bytes().unwrap());
        assert_eq!(f.head(), before, "certification published {}", row.id);
        certificates.push(decoded);
    }
    f.post(1, "3000", "1000", 300, false);
    let after = f.head();
    assert!(after > before);
    for certificate in certificates {
        let bytes = certificate.canonical_bytes().unwrap();
        let replayed = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certificate)
            .unwrap()
            .unwrap();
        assert_eq!(replayed, certificate.report);
        let artifact = ReportArtifact::decode(&bytes).unwrap();
        assert_eq!(artifact.family(), ReportArtifactFamily::Procedure);
        let replayed = f
            .book
            .replay_report_artifact(
                &f.cx(),
                PRINCIPAL,
                &cap(&["read"]),
                &bytes,
                Some(certificate.digest()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(replayed.output, certificate.output);
        assert_eq!(replayed.known_at, before);
        assert_eq!(f.head(), after, "replay wrote metadata");
        println!(
            "procedure={} findings={} native_inputs={} immutable=true",
            certificate.report.procedure,
            certificate.report.findings.len(),
            certificate.source.inputs.len() + 1
        );
    }
}

#[test]
fn partitioned_graph_procedures_certify_and_replay_only_their_scoped_version() {
    let mut f = Fixture::new(93);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    f.post(2, "1000", "1010", 90, false);
    let before = f.head();
    for (id, version) in [
        ("graph.communities", 3),
        ("graph.related_party_exposure", 2),
        ("graph.shell_signature", 2),
    ] {
        assert_eq!(fa_lantern::bind(id).unwrap().version, version);
        assert!(extended::supported(id, version));
        assert!(!extended::supported(id, 1));
        let certified = f.certify(&f.request(id, source));
        assert_eq!(certified.report.version, version);
        assert_eq!(certified.report.coordinate.known_at, before);
        assert!(certified.report.findings.iter().all(|finding| {
            finding.version == version && finding.narrative.contains("implicit book entity")
        }));
        if id == "graph.communities" {
            assert!(!certified.report.findings.is_empty());
            assert!(
                certified
                    .report
                    .findings
                    .iter()
                    .all(|finding| { finding.narrative.contains(&format!("unit {},", f.unit.0)) })
            );
        }
        let certificate =
            ProcedureCertificate::decode(&certified.certificate.canonical_bytes().unwrap())
                .unwrap();
        assert_eq!(certificate.supplemental_inputs().len(), extended::COUNT);
        let replayed = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certificate)
            .unwrap()
            .unwrap();
        assert_eq!(replayed, certified.report);
        for old_version in 1..version {
            let mut wrong_version = certificate.clone();
            wrong_version.report.version = old_version;
            assert!(
                wrong_version.request().is_err(),
                "{id} v{old_version} must not replay as v{version}"
            );
        }
        assert_eq!(f.head(), before, "certification and replay never publish");
    }
}

#[test]
fn new_catalog_rows_cannot_silently_omit_their_additional_native_inputs() {
    let mut f = Fixture::new(89);
    f.assign_procedure_roles();
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    for row in catalog::registered()
        .unwrap()
        .into_iter()
        .filter(|r| !supported(&r.id, r.version))
    {
        let before = f.head();
        let req = f.request(&row.id, source);
        let result = f
            .book
            .certify_procedure(
                &f.cx(),
                PRINCIPAL,
                &cap(&["read", "produce", "reconcile"]),
                &req,
            )
            .unwrap();
        if bank::supported(&row.id, row.version) {
            let mut certificate = result.unwrap().certificate;
            assert_eq!(certificate.format(), BANK_PROCEDURE_CERTIFICATE_FORMAT);
            assert_eq!(certificate.supplemental_inputs().len(), bank::COUNT);
            certificate.extended_inputs.clear();
            assert!(certificate.body().is_err(), "bank inputs cannot be erased");
        } else if extended::supported(&row.id, row.version) {
            let mut certificate = result.unwrap().certificate;
            assert_eq!(certificate.supplemental_inputs().len(), extended::COUNT);
            certificate.extended_inputs.clear();
            assert!(
                certificate.body().is_err(),
                "a v1 downgrade cannot erase {} inputs",
                row.id
            );
        } else {
            assert!(
                result.is_err(),
                "unaudited new procedures must remain refused"
            );
        }
        assert_eq!(f.head(), before);
    }
    assert!(!supported("future.unaudited", 1) && !extended::supported("future.unaudited", 1));
}

#[test]
fn all_four_network_paths_survive_the_full_certificate_round_trip() {
    let mut f = Fixture::new(82);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    f.post(2, "1000", "1010", 80, false);
    f.post(3, "1010", "1020", 60, false);
    f.post(4, "1020", "6000", 10, false);
    for id in [
        "trace.network_fifo",
        "trace.network_lifo",
        "trace.network_libr",
        "trace.network_pro_rata",
    ] {
        let c = f.certify(&f.request(id, source)).certificate;
        let replayed = f
            .book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &c)
            .unwrap()
            .unwrap();
        assert_eq!(
            replayed
                .findings
                .iter()
                .map(|f| f.statistic.value)
                .sum::<i128>(),
            100
        );
        let spent = replayed
            .findings
            .iter()
            .find(|f| f.statistic.name == "spent_mantissa")
            .unwrap();
        assert_eq!(spent.statistic.value, 10);
        assert_eq!(spent.cites.len(), 14);
        for cite in &spent.cites {
            assert!(
                cite.resolves(&f.book.db, f.book.context(), c.known_at())
                    .unwrap()
            );
        }
    }
}

#[test]
fn intact_rehashed_false_output_is_not_mistaken_for_a_successful_replay() {
    let mut f = Fixture::new(83);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    let mut c = f
        .certify(&f.request("trace.network_fifo", source))
        .certificate;
    c.report.findings[0].statistic.value += 1;
    let mut w = Writer::new();
    w.str(&c.report.procedure)
        .u16(c.report.version)
        .fixed(&c.report.parameters_digest)
        .fixed(&c.report.inputs_digest);
    c.report.coordinate.encode(&mut w);
    w.list(&c.report.findings, |w, f| f.encode(w));
    c.report.findings_digest = raw_digest(fa_lantern::FINDINGS_DIGEST_DOMAIN, &w.finish().unwrap());
    c.output = encode_run(&c.report).unwrap();
    c.digest = domain_digest(CERTIFICATE_DOMAIN, &[&c.body().unwrap()]);
    let intact = ProcedureCertificate::decode(&c.canonical_bytes().unwrap())
        .expect("public hashes repaired; integrity is not historical validity");
    let refusal = f
        .book
        .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &intact)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, exit::VERIFICATION);
    assert!(refusal.message.contains("does not replay"));
    let refusal = f
        .book
        .procedure_certificate_status(&f.cx(), PRINCIPAL, &cap(&["read"]), &intact)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, exit::VERIFICATION);
    assert!(
        refusal.message.contains("does not replay"),
        "freshness cannot bless a self-consistent fabricated historical result"
    );
}

#[test]
fn authority_and_full_scope_are_current_not_inherited_from_the_saved_producer() {
    let mut f = Fixture::new(84);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    let req = f.request("trace.network_fifo", source);
    let c = f.certify(&req).certificate;
    let bytes = c.canonical_bytes().unwrap();
    assert!(
        f.book
            .certify_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &req)
            .unwrap()
            .is_err()
    );
    for cap in [
        cap(&["post"]),
        cap(&["read"]).expiring_at(f.head()),
        cap(&["read"]).for_accounts(&["1000"]).unwrap(),
        cap(&["read"]).for_books(&[Id128([255; 16])]).unwrap(),
    ] {
        let r = f
            .book
            .replay_report_artifact(&f.cx(), PRINCIPAL, &cap, b"bad", None)
            .unwrap()
            .unwrap_err();
        assert_ne!(
            r.code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "authority precedes decoder"
        );
        let mut damaged = c.clone();
        damaged.output.push(0);
        let r = f
            .book
            .procedure_certificate_status(&f.cx(), PRINCIPAL, &cap, &damaged)
            .unwrap()
            .unwrap_err();
        assert_ne!(
            r.code,
            crate::certificate::code::CERTIFICATE_INVALID,
            "current scope precedes freshness and its historical validation"
        );
    }
    assert!(
        f.book
            .replay_procedure(&f.cx(), VId(99), &cap(&["read"]), &c)
            .unwrap()
            .is_err()
    );
    assert!(
        f.book
            .replay_report_artifact(&f.cx(), PRINCIPAL, &cap(&["read"]), &bytes, Some(&[0; 32]))
            .unwrap()
            .is_err()
    );
    let other = Fixture::new(85);
    assert!(
        other
            .book
            .replay_procedure(&other.cx(), PRINCIPAL, &cap(&["read"]), &c)
            .unwrap()
            .is_err()
    );
}

#[test]
fn truncation_unknown_format_wrong_epoch_and_mixed_native_snapshots_are_refused() {
    let mut f = Fixture::new(86);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    let c = f
        .certify(&f.request("trace.network_fifo", source))
        .certificate;
    let bytes = c.canonical_bytes().unwrap();
    for end in [0, 1, 8, 30, bytes.len() / 2, bytes.len() - 1] {
        assert!(ProcedureCertificate::decode(&bytes[..end]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(ProcedureCertificate::decode(&trailing).is_err());
    let mut bad = bytes;
    bad[4] ^= 1;
    assert!(ProcedureCertificate::decode(&bad).is_err());
    let mut changed = c.clone();
    changed.registry[0] ^= 1;
    changed.digest = domain_digest(CERTIFICATE_DOMAIN, &[&changed.body().unwrap()]);
    let intact = ProcedureCertificate::decode(&changed.canonical_bytes().unwrap()).unwrap();
    assert!(
        f.book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &intact)
            .unwrap()
            .is_err()
    );
    f.post(2, "1000", "1010", 10, false);
    let later = f
        .certify(&f.request("trace.network_fifo", source))
        .certificate;
    let mut mixed = c;
    mixed.approvals = later.approvals;
    assert!(
        mixed.body().is_err(),
        "never mix native input snapshots even after repairing outer hashes"
    );
}

#[test]
fn every_procedure_approval_citation_binds_the_proposal_and_its_recorded_prefix() {
    let mut f = Fixture::new(87);
    let (source, approval) = f.post(1, "3000", "1000", 100, true);
    let vid = approval.expect("recorded approval");
    let cx = f.cx();
    let db = &f.book.db;
    let mut snapshot = Snapshot::read(db, &cx.query(), f.book.context(), None, None).unwrap();
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.vid == source)
        .unwrap()
        .clone();
    let birth = db.vertex_at(vid, f.head()).unwrap().unwrap().created_at;

    // Several uses of one authenticated approval can share its storage read.
    snapshot.entries = vec![entry.clone(), entry];
    let reads = fa_journal::op_witness::begin();
    unchanged_approvals(db, &snapshot).unwrap().unwrap();
    let head_reads = reads.finish().point_reads;

    snapshot.entries[1].entry.approvals[0].approved_digest[0] ^= 1;
    let refusal = unchanged_approvals(db, &snapshot).unwrap().unwrap_err();
    assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    snapshot.entries[1].entry.approvals[0].approved_digest[0] ^= 1;

    // The approval is already visible at its creating publication.
    snapshot.entries[1].recorded_at = birth;
    unchanged_approvals(db, &snapshot).unwrap().unwrap();
    snapshot.entries[1].recorded_at = CommitSeq(birth.0.checked_sub(1).unwrap());
    for _ in 0..2 {
        let refusal = unchanged_approvals(db, &snapshot).unwrap().unwrap_err();
        assert_eq!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
        snapshot.entries.reverse();
    }
    assert_eq!(head_reads, 1);
}

#[test]
fn rewriting_an_approval_outside_the_entry_accumulator_blocks_historical_replay() {
    let mut f = Fixture::new(87);
    let (source, approval) = f.post(1, "3000", "1000", 100, true);
    let certificate = f
        .certify(&f.request("jet.self_approved", source))
        .certificate;
    assert!(certificate.report.findings.is_empty());
    let approval = approval.expect("a real recorded approval");
    // The kernel correctly refuses self-approval. Use an admitted independent
    // review: even a no-finding JET run must bind the actual Approval record.
    assert!(
        f.book
            .db
            .vertex_at(approval, certificate.known_at())
            .unwrap()
            .expect("retained independent approval")
            .labels
            .contains(&label::APPROVAL)
    );
    assert!(
        f.book
            .replay_procedure(&f.cx(), PRINCIPAL, &cap(&["read"]), &certificate)
            .unwrap()
            .is_ok(),
        "baseline replay before rewriting the approval"
    );
    let mut batch = fgdb::WriteBatch::new(fa_model::symbols::relation::SUPERSEDES);
    batch.set_vertex_property(
        approval,
        property::FA_DIGEST,
        Some(fgdb_types::CanonicalScalar::bytes(vec![0; 32]).unwrap()),
    );
    let cx = f.cx();
    f.runtime
        .block_on(f.book.db.write(&cx.commit(), batch))
        .unwrap();
    // Native historical replay alone still sees the old row. The additional
    // immutable-approval check must reject a current-head rewrite nonetheless.
    let refusal = f
        .book
        .replay_procedure(&cx, PRINCIPAL, &cap(&["read"]), &certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, exit::VERIFICATION);
    assert!(refusal.message.contains("approval"));
}

#[test]
fn revocation_after_certification_cannot_be_undone_by_a_historical_selector() {
    let mut f = Fixture::new(88);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    let certificate = f
        .certify(&f.request("trace.network_fifo", source))
        .certificate;
    let reader = cap(&["read"]);
    let cx = f.cx();
    let revoked = reader.commitment().unwrap();
    f.runtime
        .block_on(f.book.revoke_capability(
            &cx,
            cap(&["issue_capability"]),
            revoked,
            day(2),
            b"revoke-analytic-reader",
            "Revoke this reader",
        ))
        .unwrap()
        .unwrap();
    let refusal = f
        .book
        .replay_procedure(&cx, PRINCIPAL, &reader, &certificate)
        .unwrap()
        .unwrap_err();
    assert_ne!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert!(refusal.message.to_lowercase().contains("revok"));
    let refusal = f
        .book
        .procedure_certificate_status(&cx, PRINCIPAL, &reader, &certificate)
        .unwrap()
        .unwrap_err();
    assert_ne!(refusal.code, crate::certificate::code::CERTIFICATE_INVALID);
    assert!(refusal.message.to_lowercase().contains("revok"));
}

#[test]
fn procedure_status_is_current_after_retention_and_changed_after_a_backdated_post() {
    let mut f = Fixture::new(104);
    let (source, _) = f.post(1, "3000", "1000", 100_000, false);
    let certified = f.certify(&f.request("jet.round_amounts", source));
    assert_eq!(certified.report.findings.len(), 1);
    let cx = f.cx();
    let certificate = &certified.certificate;
    let original_at = f.head();
    assert_eq!(
        f.book
            .procedure_certificate_status(&cx, PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap(),
        ProcedureCertificateStatus::Current {
            checked_at: original_at
        }
    );
    let bytes = certificate.canonical_bytes().unwrap();
    f.runtime
        .block_on(f.book.retain_report_artifact(
            &cx,
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &bytes,
            Some(certificate.digest()),
        ))
        .unwrap()
        .unwrap();
    let retained_at = f.head();
    assert!(retained_at > original_at);
    let after_retention = f.certify(&f.request("jet.round_amounts", source));
    assert_ne!(
        after_retention.report.inputs_digest,
        certified.report.inputs_digest
    );
    assert_ne!(
        after_retention.report.findings_digest,
        certified.report.findings_digest
    );
    assert_eq!(
        f.book
            .procedure_certificate_status(&cx, PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap(),
        ProcedureCertificateStatus::Current {
            checked_at: retained_at
        },
        "the two frontier-bound digests alone do not change the analytic result"
    );
    assert_eq!(
        f.head(),
        retained_at,
        "checking freshness publishes nothing"
    );

    f.post(1, "3000", "1000", 200_000, false);
    let head = f.head();
    let status = f
        .book
        .procedure_certificate_status(&cx, PRINCIPAL, &cap(&["read"]), certificate)
        .unwrap()
        .unwrap();
    let ProcedureCertificateStatus::Changed {
        checked_at,
        current,
    } = status
    else {
        panic!("the new round posting must change the certified run");
    };
    assert_eq!(checked_at, head);
    assert_eq!(current.coordinate.known_at, head);
    assert_eq!(current.findings.len(), 2);
    assert!(current.population > certified.report.population);
    assert_ne!(current.decision_card, certified.report.decision_card);
    assert!(
        encode_run(&current).is_ok(),
        "current commitments remain intact"
    );
    assert_eq!(
        f.book
            .replay_procedure(&cx, PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap(),
        certified.report,
        "Changed is not a claim that the historical result stopped replaying"
    );
    assert_eq!(f.head(), head);
}

#[test]
fn procedure_status_keeps_population_evidence_outside_the_effective_cutoff() {
    let mut f = Fixture::new(105);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    let mut request = f.request("aging.open_items", source);
    request.effective_through = Some(day(10));
    let certified = f.certify(&request);
    f.post(20, "3000", "1000", 70, false);
    let head = f.head();
    let status = f
        .book
        .procedure_certificate_status(&f.cx(), PRINCIPAL, &cap(&["read"]), &certified.certificate)
        .unwrap()
        .unwrap();
    let ProcedureCertificateStatus::Changed {
        checked_at,
        current,
    } = status
    else {
        panic!("population and decision evidence are part of freshness");
    };
    assert_eq!(checked_at, head);
    assert_eq!(current.coordinate.effective_through, Some(day(10)));
    assert_eq!(current.findings, certified.report.findings);
    assert_eq!(current.work, certified.report.work);
    assert!(current.population > certified.report.population);
    assert_ne!(current.decision_card, certified.report.decision_card);
    assert_eq!(f.head(), head);
}

#[test]
fn incomplete_or_misspecified_runs_never_receive_a_certificate() {
    let mut f = Fixture::new(90);
    let (source, _) = f.post(1, "3000", "1000", 100, false);
    f.post(2, "1000", "1010", 80, false);
    let before = f.head();
    let capability = cap(&["read", "produce"]);
    for id in [
        "trace.network_fifo",
        "trace.network_lifo",
        "trace.network_libr",
        "trace.network_pro_rata",
    ] {
        let mut request = f.request(id, source);
        request.parameters = request.parameters.set("max_hops", 1).unwrap();
        let error = f
            .book
            .certify_procedure(&f.cx(), PRINCIPAL, &capability, &request)
            .expect_err("a partial bounded computation cannot be a CertifiedProcedure");
        assert!(
            matches!(error, BookError::Lantern(fa_lantern::LanternError::Parameter { name, .. }) if name == "max_hops")
        );
        assert_eq!(f.head(), before);
        request.parameters = Params::defaults(id).unwrap();
        request.inputs.source = None;
        assert!(
            f.book
                .certify_procedure(&f.cx(), PRINCIPAL, &capability, &request)
                .unwrap()
                .is_err(),
            "required source handle: {id}"
        );
        assert_eq!(f.head(), before);
    }
    let mut request = f.request("jet.round_amounts", source);
    request.inputs.account = Some(f.id("1000"));
    assert!(
        f.book
            .certify_procedure(&f.cx(), PRINCIPAL, &capability, &request)
            .unwrap()
            .is_err(),
        "an undeclared handle cannot silently change scope"
    );
    request.inputs = catalog::Inputs::default();
    request.parameters = Params::defaults("jet.thin_descriptions").unwrap();
    assert!(
        matches!(f.book.certify_procedure(&f.cx(), PRINCIPAL, &capability, &request),
        Err(BookError::Lantern(fa_lantern::LanternError::Parameter { name, .. })) if name == "params")
    );
    assert_eq!(f.head(), before);
}

#[path = "tests/extended.rs"]
mod input_cases;

#[path = "tests/bank.rs"]
mod bank_cases;

#[path = "tests/kiting.rs"]
mod kiting_cases;

#[path = "tests/offline.rs"]
mod offline;

#[path = "tests/intercompany.rs"]
mod intercompany;
