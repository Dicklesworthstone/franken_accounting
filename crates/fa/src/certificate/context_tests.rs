//! Genuine native genesis fixtures distinguish an older supported symbol
//! table from a newer book whose mutable mirror impersonates that table.
#![cfg(test)]

mod functional;

use std::path::Path;

use asupersync::fs::{UnixVfs, Vfs};
use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::blob::DurableDirectory;
use fa_journal::policy::{ActivationRequest, activate_policy, activation_proposal};
use fa_journal::rows::{book_root, bytes, prop, scalar_bytes, scalar_props};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, UnitPolicy};
use fa_model::symbols::{SYMBOLS_DIGEST_DOMAIN, label, property, relation};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, SymbolTable,
    account_vid,
};
use fa_money::{Amount, Side, UnitRegistry};
use fa_policy::Capability;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb::{Database, MemVfs, ReadError, WriteBatch};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::signed_approval::ApproveWithKeyAsync;
use crate::{AsyncBook, BookError, BookKeys, CertifiedReport, Entropy, ReportOutput};

const BOOK: Id128 = Id128([0xd4; 16]);
const PRINCIPAL: VId = VId(54);
const PERIOD: &str = "FY2026-P01";
const SEED: u8 = 212;

fn cap(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).unwrap()
}

fn day() -> DateDay {
    DateDay::from_ymd(2026, 1, 15).unwrap()
}

fn spec() -> BookSpec {
    BookSpec {
        book_id: BOOK,
        name: "Retained symbol compatibility".into(),
        base_unit: UnitRegistry::embedded().unwrap().lookup("USD").unwrap(),
        calendar: FiscalCalendar::monthly("symbol-context", 1, 1).unwrap(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    }
}

fn registry_digest(registry: &fa_registry::Symbols) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(SYMBOLS_DIGEST_DOMAIN);
    h.update(&registry.canonical_bytes());
    h.finalize().0
}

fn prefix_digest(ceiling: u64) -> [u8; 32] {
    let mut registry = fa_registry::Symbols::embedded().unwrap();
    registry.labels.retain(|_, id| *id <= ceiling);
    registry_digest(&registry)
}

/// Create a separate persisted database whose first native transaction has
/// the historical digest. All other genesis bytes come from the real native
/// constructor. This never rewrites a newer Book to manufacture old ancestry.
fn born_with<V: Vfs + Clone>(
    runtime: &Runtime,
    cx: &PurposeContexts,
    vfs: V,
    directory: &Path,
    symbols_digest: [u8; 32],
) -> AsyncBook<V> {
    let template = runtime
        .block_on(AsyncBook::create_with_vfs(
            cx,
            vfs.clone(),
            &directory.with_extension("template"),
            BookKeys::for_development(SEED),
            spec(),
            Entropy::deterministic(u64::from(SEED)),
        ))
        .unwrap();
    let at = template.head(cx).unwrap();
    // The real genesis rows: Book, Units and the outcome-coverage root
    // (fa-nl7), so the older-symbol book still admits new postings.
    let mut rows = template.db.vertices_at(at).unwrap();
    rows.sort_by_key(|row| row.birth_ordinal);
    let edges = template.db.edges_at(at).unwrap();
    assert!(rows.iter().all(|row| {
        row.labels.as_slice() == [label::BOOK]
            || row.labels.as_slice() == [label::UNIT]
            || row.labels.as_slice() == [label::INTENT_OUTCOME]
    }));
    let mut genesis = WriteBatch::new(relation::IN_BOOK);
    for row in rows {
        let mut props = scalar_props(&row.props).unwrap();
        if row.vid == book_root() {
            let (_, value) = props
                .iter_mut()
                .find(|(key, _)| *key == property::SYMBOLS_DIGEST)
                .unwrap();
            *value = scalar_bytes("original symbols", symbols_digest.to_vec()).unwrap();
        }
        genesis.create_vertex(row.vid, row.labels, props);
    }
    for edge in edges {
        assert_eq!(edge.entry.relation, relation::IN_BOOK);
        genesis.add_edge(
            edge.entry.eid,
            edge.entry.src,
            edge.entry.dst,
            scalar_props(&edge.props).unwrap(),
        );
    }
    let commit = cx.commit();
    let durable_directory = runtime
        .block_on(DurableDirectory::create(&commit, vfs.clone(), directory))
        .unwrap();
    runtime
        .block_on(durable_directory.child(&commit, "blobs"))
        .unwrap();
    let mut db = runtime
        .block_on(Database::create_with_vfs(
            &commit,
            vfs.clone(),
            durable_directory.path().join("store"),
            BookKeys::for_development(SEED).inner,
        ))
        .unwrap();
    let born = runtime.block_on(db.write(&commit, genesis)).unwrap();
    assert_eq!(born, CommitSeq(1));
    let native = db.vertex_at(book_root(), born).unwrap().unwrap();
    assert_eq!(
        bytes(&native, property::SYMBOLS_DIGEST, "birth digest").unwrap(),
        symbols_digest,
    );
    drop(db);
    drop(template);
    // The facade takes the caller's namespace path, not MemVfs's resolved
    // private host path used by the native database and its writer lease.
    runtime
        .block_on(AsyncBook::open_with_vfs(
            cx,
            vfs,
            directory,
            BookKeys::for_development(SEED),
            Entropy::deterministic(u64::from(SEED) + 1),
        ))
        .unwrap()
}

struct Harness {
    runtime: Runtime,
    root: Cx,
    book: AsyncBook<MemVfs>,
}

impl Harness {
    fn new(digest: [u8; 32]) -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let book = born_with(&runtime, &cx, vfs, Path::new("symbol-book"), digest);
        Self {
            runtime,
            root,
            book,
        }
    }

    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    fn head(&self) -> CommitSeq {
        self.book.head(&self.cx()).unwrap()
    }

    fn certificate(&mut self, at: Option<CommitSeq>) -> Result<CertifiedReport, BookError> {
        let cx = self.cx();
        // Reopening leaves retained native history outside the read window.
        // Use the same admitted preparation seam as a production report host.
        self.runtime
            .block_on(
                self.book
                    .prepare_report_history(&cx, PRINCIPAL, &cap(&["read"]), at),
            )?
            .unwrap();
        self.book
            .certify_report(&cx, super::TrialBalanceSelection::AsOf(day()).into(), at)
            .map(|result| result.unwrap())
    }

    /// What `fa doctor` says of the symbol table, once history is loaded.
    fn knows_symbols(&self) -> bool {
        let at = self.head();
        self.book
            .query(&self.cx(), |db, book| {
                super::knows_symbol_table_at(db, book, at)
            })
            .unwrap()
    }

    fn populate(&mut self) {
        let cx = self.cx();
        populate(&self.runtime, &cx, &mut self.book);
    }

    fn change_digest(&mut self, value: CanonicalScalar) {
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        batch.set_vertex_property(book_root(), property::SYMBOLS_DIGEST, Some(value));
        let cx = self.cx();
        self.runtime
            .block_on(self.book.db.write(&cx.commit(), batch))
            .unwrap();
    }
}

fn populate<V: Vfs + Clone>(runtime: &Runtime, cx: &PurposeContexts, book: &mut AsyncBook<V>) {
    let accounts: Vec<_> = [
        ("1000", AccountType::ASSET, 0),
        ("4000", AccountType::REVENUE, 1),
    ]
    .into_iter()
    .map(|(code, kind, normal_balance)| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type: kind.0,
        normal_balance,
        is_leaf: true,
        unit_policy: UnitPolicy::AnyCurrency,
        parent_code: None,
        limit: None,
    })
    .collect();
    runtime
        .block_on(book.install_chart(
            cx,
            &accounts,
            PRINCIPAL,
            day(),
            b"symbol-chart",
            &cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(book.create_periods(cx, 2026, PRINCIPAL, &cap(&["schema_change"])))
        .unwrap()
        .unwrap();
    runtime
        .block_on(book.transition_period(
            cx,
            PERIOD,
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"symbol-open",
            &cap(&["close"]),
        ))
        .unwrap()
        .unwrap();
    let source = Document {
        book_id: BOOK,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"Original source for the symbol-upgrade report".to_vec(),
    };
    runtime
        .block_on(book.add_document(cx, &source))
        .unwrap()
        .unwrap();
    let usd = book.context().units.lookup("USD").unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(BOOK, "1000"),
            Amount::new(usd, 12_550),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(BOOK, "4000"),
            Amount::new(usd, 12_550),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day(),
        document_date: None,
        description: book
            .seal_text(cx, "Revenue with a retained source")
            .unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"symbol-post".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0xd5; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: vec![source.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    runtime
        .block_on(book.post(
            cx,
            PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(&["post"]),
            },
        ))
        .unwrap()
        .unwrap();
}

#[test]
fn migration_fragment_closure_is_exact_and_legacy_prefixes_remain_replayable() {
    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    h.populate();
    let legacy = h.certificate(None).unwrap();
    assert_eq!(legacy.certificate.inputs.len(), super::INPUTS.len());

    // Isolate the source-closure boundary with a storage record. The native
    // large-run tests separately exercise authenticated run/fragment identity.
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        VId(0xf63),
        vec![label::MIGRATION_RUN_FRAGMENT],
        vec![
            (
                property::FA_PAYLOAD,
                scalar_bytes("fragment", vec![1; 4096]).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("fragment digest", vec![2; 32]).unwrap(),
            ),
            (
                property::BOOK_ID,
                scalar_bytes("fragment book", BOOK.0.to_vec()).unwrap(),
            ),
        ],
    );
    let cx = h.cx();
    h.runtime
        .block_on(h.book.db.write(&cx.commit(), batch))
        .unwrap();
    let certified = h.certificate(None).unwrap();
    assert_eq!(certified.certificate.inputs.len(), super::INPUTS.len() + 1);
    assert_eq!(
        certified.certificate.inputs.last().unwrap().statement,
        super::migration_fragment_statement(certified.certificate.known_at)
    );
    let decoded =
        super::ReportCertificate::decode(&certified.certificate.canonical_bytes().unwrap())
            .unwrap();
    assert_eq!(
        h.book.replay_report(&h.cx(), &decoded).unwrap().unwrap(),
        certified.report
    );

    // Re-sealing the outer digest cannot turn an omitted source snapshot into
    // the original inline-only profile at a prefix that already has fragments.
    let mut missing = decoded.clone();
    missing.inputs.pop();
    let missing = missing.resealed_under(missing.registry_digest);
    assert!(super::ReportCertificate::decode(&missing.canonical_bytes().unwrap()).is_ok());
    let before_missing = h.head();
    let refusal = h
        .book
        .replay_report(&h.cx(), &missing)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, super::code::CERTIFICATE_INVALID);
    assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    assert_eq!(
        refusal.message,
        "native input closure omits canonical entry or migration storage at the certified prefix"
    );
    assert_eq!(h.head(), before_missing, "refused replay must not publish");

    for changed in ["query", "snapshot", "duplicate"] {
        let mut malformed = decoded.clone();
        match changed {
            "query" => {
                malformed.inputs.last_mut().unwrap().statement =
                    super::statements(malformed.known_at, &malformed.selection)[0].clone()
            }
            "snapshot" => malformed.inputs.last_mut().unwrap().plan.snapshot_seq = CommitSeq(0),
            _ => malformed
                .inputs
                .push(malformed.inputs.last().unwrap().clone()),
        }
        let malformed = malformed.resealed_under(malformed.registry_digest);
        assert!(
            super::ReportCertificate::decode(&malformed.canonical_bytes().unwrap()).is_err(),
            "{changed}"
        );
    }
    // A later storage layout never changes an older certificate's source set.
    assert_eq!(
        h.book
            .replay_report(&h.cx(), &legacy.certificate)
            .unwrap()
            .unwrap(),
        legacy.report
    );
}

#[test]
fn native_label_prefix_birth_can_issue_new_certificates_without_weakening_old_closures() {
    for ceiling in [43, 44, 46] {
        let mut h = Harness::new(prefix_digest(ceiling));
        h.populate();
        let head = h.head();
        let certified = h.certificate(None).unwrap();
        assert!(h.knows_symbols());
        let ReportOutput::TrialBalance(report) = &certified.report else {
            panic!("trial balance selection returned another report");
        };
        assert_eq!(report.rows.len(), 2);
        assert_eq!(
            report
                .rows
                .iter()
                .find(|row| row.code == "1000")
                .unwrap()
                .debits,
            12_550
        );
        assert_eq!(
            h.book
                .replay_report(&h.cx(), &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report,
        );
        let older_closure = certified.certificate.resealed_under([0x35; 32]);
        let refusal = h
            .book
            .replay_report(&h.cx(), &older_closure)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, super::code::CERTIFICATE_REGISTRY_UNAVAILABLE);
        assert_eq!(refusal.exit, fa_journal::exit::ENVIRONMENT);
        assert_eq!(h.head(), head);
    }
}

#[test]
fn a_current_book_cannot_impersonate_an_older_symbol_birth() {
    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    h.populate();
    let before = h.head();
    let original = h.certificate(Some(before)).unwrap();
    h.change_digest(scalar_bytes("forged prefix", prefix_digest(43).to_vec()).unwrap());
    let damaged = h.head();
    assert!(
        h.certificate(None)
            .unwrap_err()
            .to_string()
            .contains("context differs")
    );
    assert!(!h.knows_symbols(), "doctor must not accept it either");
    assert_eq!(h.certificate(Some(before)).unwrap().report, original.report);
    assert_eq!(h.head(), damaged);
}

#[test]
fn an_older_book_needs_literal_unchanged_label_property_and_relation_bindings() {
    let current = fa_registry::Symbols::embedded().unwrap();
    let mut gap_filled = current.clone();
    gap_filled.labels.insert("UnknownLegacyLabel".into(), 32);
    let mut non_prefix = current.clone();
    non_prefix.labels.remove("UsageCell");
    let mut property_changed = current.clone();
    property_changed.properties.insert("amount".into(), 69);
    let mut relation_changed = current;
    relation_changed.relations.insert("POSTS_TO".into(), 38);
    for digest in [
        [0xa7; 32],
        registry_digest(&gap_filled),
        registry_digest(&non_prefix),
        registry_digest(&property_changed),
        registry_digest(&relation_changed),
    ] {
        let mut h = Harness::new(digest);
        let before = h.head();
        assert!(
            h.certificate(None)
                .unwrap_err()
                .to_string()
                .contains("context differs")
        );
        assert!(!h.knows_symbols());
        assert_eq!(h.head(), before);
    }
}

#[test]
fn legal_tick_and_policy_updates_do_not_rewrite_the_original_symbol_evidence() {
    let mut h = Harness::new(prefix_digest(43));
    h.populate();
    let original_at = h.head();
    let original = h.certificate(Some(original_at)).unwrap();
    let cx = h.cx();
    h.runtime
        .block_on(
            h.book
                .record_tick(&cx, 1_768_435_200_000_000_000, true, &cap(&["witness"])),
        )
        .unwrap()
        .unwrap();
    let context = h.book.context().clone();
    let proposal = activation_proposal(
        &context,
        PRINCIPAL,
        fa_journal::policy::steward().unwrap().policy_oid,
        day(),
        b"symbol-policy",
        h.book
            .seal_text(&cx, "Activate the retained security policy")
            .unwrap(),
    );
    let digest = proposal.proposal_digest().unwrap();
    let mut approvals = Vec::new();
    for reviewer in [VId(55), VId(56)] {
        let approved = h
            .runtime
            .block_on(h.book.approve_with_key(
                &cx,
                Capability::embedded(reviewer, &["approve"]).unwrap(),
                digest,
            ))
            .unwrap()
            .unwrap();
        approvals.push(approved.approval());
    }
    h.runtime
        .block_on(activate_policy(
            &mut h.book.db,
            &cx,
            &context,
            ActivationRequest {
                proposal,
                capability: cap(&["post", "rule_change"]),
                approvals,
            },
        ))
        .unwrap()
        .unwrap();
    let selected = h.book.db.vertex_at(book_root(), h.head()).unwrap().unwrap();
    assert!(selected.created_at > CommitSeq(1));
    assert!(prop(&selected, property::LATEST_TICK).is_some());
    assert_eq!(
        prop(&selected, property::SECURITY_POLICY_EPOCH),
        Some(&CanonicalScalar::Int(1))
    );
    h.certificate(None).unwrap();
    assert_eq!(
        h.book
            .replay_report(&cx, &original.certificate)
            .unwrap()
            .unwrap(),
        original.report
    );

    h.change_digest(CanonicalScalar::Int(0));
    let head = h.head();
    h.runtime
        .block_on(
            h.book
                .prepare_report_history(&cx, PRINCIPAL, &cap(&["read"]), Some(original_at)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        h.certificate(Some(original_at)).unwrap().report,
        original.report
    );
    assert!(h.certificate(None).is_err());
    assert_eq!(h.head(), head);
}

#[test]
fn reopened_functional_certificate_requires_authenticated_entry_births_even_at_head() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
    let directory = Path::new("functional-certificate-births");
    let mut book = runtime
        .block_on(AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            directory,
            BookKeys::for_development(SEED),
            spec(),
            Entropy::deterministic(u64::from(SEED)),
        ))
        .unwrap();
    populate(&runtime, &cx, &mut book);
    let at = book.head(&cx).unwrap();
    let selection = crate::ReportSelection::FunctionalTrialBalance(
        super::TrialBalanceSelection::Activity(vec![PERIOD.into()]),
    );
    let reference = book
        .certify_report(&cx, selection.clone(), Some(at))
        .unwrap()
        .unwrap();
    runtime.block_on(book.db.compact(&cx.commit())).unwrap();
    drop(book);
    let mut book = runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            vfs,
            directory,
            BookKeys::for_development(SEED),
            Entropy::deterministic(u64::from(SEED) + 2),
        ))
        .unwrap();
    let root_before = book.db.partition_root().unwrap();
    let cold = book
        .certify_report(&cx, selection.clone(), Some(at))
        .unwrap()
        .unwrap_err();
    assert_eq!(cold.code, fa_journal::refusal::code::REPLAY_UNSUPPORTED);
    assert_eq!(cold.exit, fa_journal::exit::FOUNDATION);
    let producer = cap(&["read", "produce"]);
    for denied in [
        cap(&["read"]),
        cap(&["produce"]),
        producer.clone().for_accounts(&["1000"]).unwrap(),
        producer.clone().for_periods(&[PERIOD]).unwrap(),
        producer.clone().known_at_most(CommitSeq(at.0 - 1)),
        producer.clone().expiring_at(at),
    ] {
        let refusal = runtime
            .block_on(book.certify_report_with_history(
                &cx,
                PRINCIPAL,
                &denied,
                selection.clone(),
                Some(at),
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.exit, fa_journal::exit::SAFETY);
        assert!(matches!(
            book.db.delta_since(CommitSeq(0)),
            Err(ReadError::DeltaCursorRetired { retained_after, frontier, .. })
                if retained_after == at && frontier == at
        ));
    }
    let certified = runtime
        .block_on(book.certify_report_with_history(&cx, PRINCIPAL, &producer, selection, None))
        .unwrap()
        .unwrap();
    assert!(book.db.delta_since(CommitSeq(0)).is_ok());
    assert_eq!(certified.report, reference.report);
    assert_eq!(
        certified.certificate.canonical_bytes().unwrap(),
        reference.certificate.canonical_bytes().unwrap()
    );
    assert_eq!(book.head(&cx).unwrap(), at);
    assert_eq!(book.db.partition_root().unwrap(), root_before);
}

#[test]
fn checkpointed_prefix_books_load_genesis_only_after_current_whole_book_admission() {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for (original_digest, forge_current) in [
        (prefix_digest(43), false),
        (SymbolTable::compiled().digest().0, false),
        (prefix_digest(43), true),
    ] {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let directory = std::env::temp_dir().join(format!(
            "fa-symbol-history-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        let mut book = born_with(&runtime, &cx, UnixVfs, &directory, original_digest);
        populate(&runtime, &cx, &mut book);
        let original_at = book.head(&cx).unwrap();
        if forge_current {
            let mut change = WriteBatch::new(relation::IN_BOOK);
            change.set_vertex_property(
                book_root(),
                property::SYMBOLS_DIGEST,
                Some(
                    scalar_bytes(
                        "forged current symbols",
                        SymbolTable::compiled().digest().0.to_vec(),
                    )
                    .unwrap(),
                ),
            );
            runtime
                .block_on(book.db.write(&cx.commit(), change))
                .unwrap();
        }
        let selected = forge_current.then_some(original_at);
        let at = book.head(&cx).unwrap();
        runtime.block_on(book.db.compact(&cx.commit())).unwrap();
        drop(book);
        let mut book = runtime
            .block_on(AsyncBook::open_with_vfs(
                &cx,
                UnixVfs,
                &directory,
                BookKeys::for_development(SEED),
                Entropy::deterministic(u64::from(SEED) + 2),
            ))
            .unwrap();
        let storage_root = book.db.partition_root().unwrap();
        assert!(matches!(
            book.db.delta_since(CommitSeq(0)),
            Err(ReadError::DeltaCursorRetired { .. })
        ));
        for denied in [
            cap(&[]),
            cap(&["verify"]),
            Capability::embedded(VId(55), &["read"]).unwrap(),
            cap(&["read"]).for_books(&[Id128([0xff; 16])]).unwrap(),
            cap(&["read"]).for_accounts(&["1000"]).unwrap(),
            cap(&["read"]).for_periods(&[PERIOD]).unwrap(),
            cap(&["read"]).expiring_at(at),
        ] {
            let refusal = runtime
                .block_on(book.prepare_report_history(&cx, PRINCIPAL, &denied, selected))
                .unwrap()
                .unwrap_err();
            assert_eq!(refusal.exit, fa_journal::exit::SAFETY);
            assert!(matches!(
                book.db.delta_since(CommitSeq(0)),
                Err(ReadError::DeltaCursorRetired { .. })
            ));
            assert_eq!(book.db.partition_root().unwrap(), storage_root);
        }
        runtime
            .block_on(book.prepare_report_history(&cx, PRINCIPAL, &cap(&["read"]), selected))
            .unwrap()
            .unwrap();
        if original_digest == SymbolTable::compiled().digest().0 && selected.is_none() {
            assert!(
                matches!(
                    book.db.delta_since(CommitSeq(0)),
                    Err(ReadError::DeltaCursorRetired { .. })
                ),
                "current compiled HEAD preparation must remain a no-op"
            );
        } else {
            assert!(book.db.delta_since(CommitSeq(0)).is_ok());
        }
        let certified = book
            .certify_report(
                &cx,
                super::TrialBalanceSelection::AsOf(day()).into(),
                selected,
            )
            .unwrap()
            .unwrap();
        assert_eq!(certified.certificate.known_at, selected.unwrap_or(at));
        assert_eq!(
            book.replay_report(&cx, &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report
        );
        assert_eq!(book.head(&cx).unwrap(), at);
        assert_eq!(book.db.partition_root().unwrap(), storage_root);
    }
}

#[test]
fn statement_status_accepts_later_dimension_constraint_control() {
    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    h.populate();
    let cx = h.cx();
    let certified = h
        .book
        .certify_report(
            &cx,
            crate::ReportSelection::Statement(Box::new(crate::StatementSelection {
                definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
                periods: vec![PERIOD.into()],
                comparative: Vec::new(),
            })),
            None,
        )
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.create_dimension_value(
            &cx,
            &fa_journal::dimension::DimensionValueSpec {
                dimension: "department".into(),
                code: "ENG".into(),
                name: "Engineering".into(),
                parent: None,
                valid_from: None,
                valid_to: None,
            },
            PRINCIPAL,
            b"statement-status-dim-val",
            &cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.record_dimension_constraint(
            &cx,
            &fa_journal::dimension::DimensionConstraintSpec {
                dimension: "department".into(),
                account: account_vid(BOOK, "1000"),
                allowed: Some(vec!["ENG".into()]),
                forbidden: Vec::new(),
            },
            PRINCIPAL,
            b"statement-status-dim-constraint",
            &cap(&["schema_change"]),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        h.book
            .certificate_status(&cx, &certified.certificate)
            .unwrap()
            .unwrap(),
        super::CertificateStatus::Current {
            checked_at: h.head()
        }
    );
}

#[test]
fn accounts_added_later_supersede_a_statement_unless_their_rows_are_forged() {
    // Two accounts are opened after the statement is certified, and the first
    // is closed again. A row changed behind the journal's back is found both
    // for the account that a control rewrote and for the untouched one.
    for (forged, finding) in [
        (
            "1100",
            "account `1100` differs from its immutable declaration",
        ),
        ("1200", "does not bind account `1200`"),
    ] {
        let mut h = Harness::new(SymbolTable::compiled().digest().0);
        h.populate();
        let cx = h.cx();
        let schema = cap(&["schema_change"]);
        let certified = h
            .book
            .certify_report(
                &cx,
                crate::ReportSelection::Statement(Box::new(crate::StatementSelection {
                    definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
                    periods: vec![PERIOD.into()],
                    comparative: Vec::new(),
                })),
                None,
            )
            .unwrap()
            .unwrap();
        let mut opened = Vec::new();
        for code in ["1100", "1200"] {
            let account = AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            };
            let recorded = h
                .runtime
                .block_on(h.book.open_account(
                    &cx,
                    &account,
                    day(),
                    None,
                    PRINCIPAL,
                    day(),
                    code.as_bytes(),
                    &schema,
                ))
                .unwrap()
                .unwrap();
            opened.push(recorded.control_entry);
        }
        h.runtime
            .block_on(h.book.close_account(
                &cx,
                "1100",
                DateDay::from_ymd(2026, 1, 20).unwrap(),
                PRINCIPAL,
                day(),
                b"close-1100",
                &schema,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(
            h.book
                .certificate_status(&cx, &certified.certificate)
                .unwrap()
                .unwrap(),
            super::CertificateStatus::SupersededBy {
                checked_at: h.head(),
                later_entries: opened,
                cases: Vec::new(),
            }
        );

        let mut batch = WriteBatch::new(relation::IN_BOOK);
        batch.set_vertex_property(
            account_vid(BOOK, forged),
            property::NAME,
            Some(fa_journal::rows::scalar_text("forged name", "Forged").unwrap()),
        );
        h.runtime
            .block_on(h.book.db.write(&cx.commit(), batch))
            .unwrap();
        let answer = match h.book.certificate_status(&cx, &certified.certificate) {
            Ok(Ok(status)) => panic!("{forged}: {status:?}"),
            Ok(Err(refusal)) => refusal.message,
            Err(error) => error.to_string(),
        };
        assert!(answer.contains(finding), "{forged}: {answer}");
    }
}

#[test]
fn certified_read_row_and_record_budgets_refuse_at_exact_boundaries_and_never_exit_five() {
    use fgdb::QueryResult;
    use fgdb_gql::{GqlParameters, GqlQueryPolicy};

    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    h.populate();
    let cx = h.cx();
    let at = h.head();
    let selection: super::ReportSelection = super::TrialBalanceSelection::AsOf(day()).into();

    let context = h.book.context().clone();

    // Measure the exact largest native input row count for this book/selector.
    let mut largest_stmt = String::new();
    let mut max_rows = 0u64;
    for stmt in super::statements(at, &selection) {
        let (result, _) = h
            .book
            .db
            .execute_certified(
                &cx.query(),
                &stmt,
                &GqlParameters::new(),
                context.symbols.clone(),
                super::certified_read_policy(),
            )
            .unwrap();
        let QueryResult::Rows { rows, .. } = result else {
            panic!("expected rows from certified source query");
        };
        let count = rows.len() as u64;
        if count > max_rows {
            max_rows = count;
            largest_stmt = stmt;
        }
    }
    assert!(
        max_rows >= 2,
        "populated fixture must produce >= 2 rows on its largest source query, got {max_rows}"
    );

    let baseline = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        selection.clone(),
        Some(at),
        None,
        super::certified_read_policy(),
    )
    .unwrap()
    .unwrap();

    // cap - 1 usage (1 row of headroom: policy allows max_rows + 1): admitted.
    let admitted_below = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        selection.clone(),
        Some(at),
        None,
        GqlQueryPolicy::new(
            super::CERTIFIED_READ_MAX_RECORDS,
            max_rows + 1,
            super::CERTIFIED_READ_MAX_WORK_UNITS,
            super::CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
        ),
    )
    .unwrap()
    .expect("max_rows within cap - 1 headroom must admit");
    assert_eq!(
        admitted_below.certificate.output_digest,
        baseline.certificate.output_digest
    );

    // Exact cap (policy allows exactly max_rows): admitted.
    let admitted_exact = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        selection.clone(),
        Some(at),
        None,
        GqlQueryPolicy::new(
            super::CERTIFIED_READ_MAX_RECORDS,
            max_rows,
            super::CERTIFIED_READ_MAX_WORK_UNITS,
            super::CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
        ),
    )
    .unwrap()
    .expect("exact max_rows == cap boundary must admit");
    assert_eq!(
        admitted_exact.certificate.output_digest,
        baseline.certificate.output_digest
    );

    // cap + 1 rows over budget (policy allows max_rows - 1): typed FA-REF-188 refusal, exit 3 (never 5).
    let row_refusal = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        selection.clone(),
        Some(at),
        None,
        GqlQueryPolicy::new(
            super::CERTIFIED_READ_MAX_RECORDS,
            max_rows - 1,
            super::CERTIFIED_READ_MAX_WORK_UNITS,
            super::CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
        ),
    )
    .expect("row-budget overflow must return a typed refusal, not BookError")
    .expect_err("max_rows > row cap must refuse");
    assert_eq!(row_refusal.code, crate::query::code::QUERY_PROFILE);
    assert_eq!(row_refusal.exit, fa_journal::exit::REFUSAL);
    assert_ne!(row_refusal.exit, fa_journal::exit::FOUNDATION);
    assert!(
        row_refusal.fix.contains("CERTIFIED_READ_MAX_ROWS")
            && row_refusal.fix.contains("narrow the report scope"),
        "fix must name limit and scope-narrowing alternative: {}",
        row_refusal.fix
    );

    // Snapshot-record budget overflow: typed FA-REF-188 refusal, exit 3 (never 5).
    let record_refusal = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        selection,
        Some(at),
        None,
        GqlQueryPolicy::new(
            1,
            super::CERTIFIED_READ_MAX_ROWS,
            super::CERTIFIED_READ_MAX_WORK_UNITS,
            super::CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
        ),
    )
    .expect("snapshot-record overflow must return a typed refusal, not BookError")
    .expect_err("snapshot_records = 1 must refuse populated book");
    assert_eq!(record_refusal.code, crate::query::code::QUERY_PROFILE);
    assert_eq!(record_refusal.exit, fa_journal::exit::REFUSAL);

    // BookError::CertifiedRead wrapper over a real native budget error also classifies
    // to FA-REF-188 / exit 3 (never exit 5).
    let raw_budget_err = h
        .book
        .db
        .execute_certified(
            &cx.query(),
            &largest_stmt,
            &GqlParameters::new(),
            context.symbols.clone(),
            GqlQueryPolicy::new(
                super::CERTIFIED_READ_MAX_RECORDS,
                max_rows - 1,
                super::CERTIFIED_READ_MAX_WORK_UNITS,
                super::CERTIFIED_READ_MAX_SCRATCH_ENTRIES,
            ),
        )
        .expect_err("tight row cap must error in fgdb");
    let wrapped = BookError::CertifiedRead(raw_budget_err);
    assert_eq!(wrapped.exit(), fa_journal::exit::REFUSAL);
    let wrapped_refusal = wrapped
        .refusal()
        .expect("BookError::CertifiedRead budget overflow must expose catalog refusal");
    assert_eq!(wrapped_refusal.code, crate::query::code::QUERY_PROFILE);
    assert_eq!(wrapped_refusal.exit, fa_journal::exit::REFUSAL);

    // Planted negative control: genuine storage/read failures stay exit 5 (FOUNDATION)
    // and are never misclassified as capacity refusals.
    let genuine_read =
        BookError::CertifiedRead(fgdb::QueryError::Read(ReadError::DeltaCursorRetired {
            asked: CommitSeq(0),
            retained_after: CommitSeq(1),
            frontier: CommitSeq(2),
        }));
    assert_eq!(genuine_read.exit(), fa_journal::exit::FOUNDATION);
    assert!(genuine_read.refusal().is_none());
}

#[test]
fn substrate_row_storage_and_txn_budget_errors_return_catalog_refusals_never_exit_five() {
    use fgdb::{WriteError, WriteTxnError};

    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    let cx = h.cx();

    // Trigger a genuine substrate single-row VertexStorageAdmission error (> 16 KiB).
    let mut oversized = WriteBatch::new(relation::IN_BOOK);
    oversized.create_vertex(
        VId(0x9001),
        vec![label::DOCUMENT],
        vec![(
            property::FA_PAYLOAD,
            CanonicalScalar::Bytes(fgdb_types::BoundedBytes::new(vec![0x5a; 20_000]).unwrap()),
        )],
    );
    let storage_err = h
        .runtime
        .block_on(h.book.db.write(&cx.commit(), oversized))
        .expect_err("20 KiB inline vertex row must fail substrate row storage admission");
    assert!(
        matches!(storage_err, WriteError::VertexStorageAdmission { .. }),
        "expected VertexStorageAdmission, got {storage_err:?}"
    );
    let direct_err = BookError::Kernel(fa_journal::KernelError::Write(storage_err));
    assert_eq!(direct_err.exit(), fa_journal::exit::USAGE);
    let direct_refusal = direct_err
        .refusal()
        .expect("VertexStorageAdmission must map to catalog refusal");
    assert_eq!(direct_refusal.code, fa_journal::refusal::code::STRUCTURE);
    assert_eq!(direct_refusal.exit, fa_journal::exit::USAGE);
    assert!(direct_refusal.message.contains("single-row storage limit"));

    // Transaction budget limits map to FA-REF-201 (exit 3), never exit 5 —
    // including when wrapped inside `RegisterError::Kernel` or `LanternError`.
    let txn_cases = [
        WriteTxnError::SavepointLimit { limit: 8 },
        WriteTxnError::OrderedWriteBudgetExceeded {
            limit: 100,
            required: 101,
        },
    ];
    for case in txn_cases {
        let direct = BookError::Kernel(fa_journal::KernelError::Txn(case));
        assert_eq!(direct.exit(), fa_journal::exit::REFUSAL);
        let refusal = direct
            .refusal()
            .expect("substrate txn budget limit must return catalog refusal");
        assert_eq!(refusal.code, fa_journal::refusal::code::BATCH_BYTE_BUDGET);
        assert_eq!(refusal.exit, fa_journal::exit::REFUSAL);
    }

    // Nested RegisterError / LanternError wrappers must preserve typed capacity
    // refusals and usage exits instead of leaking exit 5 (FOUNDATION).
    let nested_budget_cases = [
        BookError::Registers(fa_registers::RegisterError::Kernel(
            fa_journal::KernelError::Txn(WriteTxnError::SavepointLimit { limit: 4 }),
        )),
        BookError::Lantern(fa_lantern::LanternError::Kernel(
            fa_journal::KernelError::Txn(WriteTxnError::OrderedWriteBudgetExceeded {
                limit: 10,
                required: 11,
            }),
        )),
        BookError::Lantern(fa_lantern::LanternError::Register(
            fa_registers::RegisterError::Kernel(fa_journal::KernelError::Txn(
                WriteTxnError::SavepointLimit { limit: 4 },
            )),
        )),
    ];
    for nested in nested_budget_cases {
        assert_eq!(nested.exit(), fa_journal::exit::REFUSAL);
        let refusal = nested
            .refusal()
            .expect("nested substrate budget limit must return catalog refusal");
        assert_eq!(refusal.code, fa_journal::refusal::code::BATCH_BYTE_BUDGET);
        assert_eq!(refusal.exit, fa_journal::exit::REFUSAL);
    }

    let lantern_reg_capacity = BookError::Lantern(fa_lantern::LanternError::Register(
        fa_registers::RegisterError::Capacity(Box::new(fa_registers::RegisterCapacity {
            account: VId(1),
            unit_id: 1,
            functional: false,
            pending: false,
            side: fa_money::Side::Debit,
            periods: vec!["2026-01".into()],
            effective_through: None,
            by_entity: false,
            entity: None,
            source: fa_model::EntryRef {
                vid: VId(2),
                entry_digest: [0x11; 32],
            },
            recorded_at: CommitSeq(3),
            known_at: CommitSeq(4),
            accumulated: i128::MAX,
            incoming: 1,
        })),
    ));
    assert_eq!(lantern_reg_capacity.exit(), fa_journal::exit::REFUSAL);
    let cap_refusal = lantern_reg_capacity
        .refusal()
        .expect("Lantern-wrapped RegisterError::Capacity must return catalog refusal");
    assert_eq!(cap_refusal.code, fa_registers::REGISTER_CAPACITY);
    assert_eq!(cap_refusal.exit, fa_journal::exit::REFUSAL);

    let lantern_invalid_sel = BookError::Lantern(fa_lantern::LanternError::Register(
        fa_registers::RegisterError::InvalidSelection("bad period".into()),
    ));
    assert_eq!(lantern_invalid_sel.exit(), fa_journal::exit::USAGE);

    // RegisterError::Write capacity limits, PendingHoldLimit, Overflow, and StaleFold
    // must classify cleanly (never exit 5) both directly and nested inside Lantern.
    let mut oversized_reg = WriteBatch::new(relation::IN_BOOK);
    oversized_reg.create_vertex(
        VId(0xDEAD_BEEF_0002),
        vec![label::REGISTER],
        vec![(
            property::FA_PAYLOAD,
            CanonicalScalar::Bytes(fgdb_types::BoundedBytes::new(vec![0x5b; 20_000]).unwrap()),
        )],
    );
    let reg_storage_err = h
        .runtime
        .block_on(h.book.db.write(&cx.commit(), oversized_reg))
        .expect_err("20 KiB inline register vertex must fail substrate row storage admission");
    for (err, expected_code, expected_exit) in [
        (
            BookError::Registers(fa_registers::RegisterError::Write(reg_storage_err)),
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE,
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Write(WriteError::RootCapacity(Box::new(
                    fgdb::RootCapacityExceeded {
                        blocks: 10,
                        added_blocks: 1,
                        max_blocks: 10,
                        patches: 0,
                        added_patches: 0,
                        max_patches: 16,
                    },
                ))),
            )),
            fa_journal::refusal::code::BATCH_BYTE_BUDGET,
            fa_journal::exit::REFUSAL,
        ),
        (
            BookError::Registers(fa_registers::RegisterError::PendingHoldLimit {
                period: "FY2026-P03".into(),
                count: fa_model::limits::MAX_BATCH_ENTRIES + 1,
            }),
            fa_journal::refusal::code::REGISTER_CAPACITY,
            fa_journal::exit::REFUSAL,
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::PendingHoldLimit {
                    period: "FY2026-P03".into(),
                    count: fa_model::limits::MAX_BATCH_ENTRIES + 1,
                },
            )),
            fa_journal::refusal::code::REGISTER_CAPACITY,
            fa_journal::exit::REFUSAL,
        ),
    ] {
        assert_eq!(err.exit(), expected_exit, "{err}");
        let refusal = err
            .refusal()
            .unwrap_or_else(|| panic!("expected typed refusal for {err}"));
        assert_eq!(refusal.code, expected_code);
        assert_eq!(refusal.exit, expected_exit);
        assert!(!refusal.fix.is_empty());
        assert_eq!(err.fix_hint().as_deref(), Some(refusal.fix.as_str()));
    }
    for (err, expected_exit, expected_hint) in [
        (
            BookError::NoBook,
            fa_journal::exit::ENVIRONMENT,
            "fa book create",
        ),
        (
            BookError::KeyFile("missing key file".into()),
            fa_journal::exit::ENVIRONMENT,
            "--keys",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::Overflow),
            fa_journal::exit::REFUSAL,
            "i128",
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::Overflow,
            )),
            fa_journal::exit::REFUSAL,
            "i128",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::StaleFold),
            fa_journal::exit::CONFLICT,
            "--known-at",
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Register(
                fa_registers::RegisterError::StaleFold,
            )),
            fa_journal::exit::CONFLICT,
            "--known-at",
        ),
        (
            BookError::Registers(fa_registers::RegisterError::InvalidSelection(
                "unknown period".into(),
            )),
            fa_journal::exit::USAGE,
            "fa period list",
        ),
        (
            BookError::Lantern(fa_lantern::LanternError::Unregistered {
                procedure: "nope.proc".into(),
            }),
            fa_journal::exit::USAGE,
            "fa procedure list",
        ),
    ] {
        assert_eq!(err.exit(), expected_exit, "{err}");
        let hint = err
            .fix_hint()
            .unwrap_or_else(|| panic!("expected actionable fix_hint for {err}"));
        assert!(
            hint.contains(expected_hint),
            "expected `{expected_hint}` in fix_hint `{hint}` for {err}"
        );
    }

    // Planted negative controls: genuine corruption or empty-batch errors stay exit 5
    // with no fabricated fix hint across direct, Registers, and Lantern wrappers.
    for genuine in [
        BookError::Kernel(fa_journal::KernelError::Corrupt("damaged row".into())),
        BookError::Kernel(fa_journal::KernelError::Write(WriteError::EmptyBatch)),
        BookError::Registers(fa_registers::RegisterError::Write(WriteError::EmptyBatch)),
        BookError::Registers(fa_registers::RegisterError::Kernel(
            fa_journal::KernelError::Corrupt("damaged register row".into()),
        )),
        BookError::Lantern(fa_lantern::LanternError::Kernel(
            fa_journal::KernelError::Corrupt("damaged lantern row".into()),
        )),
        BookError::Lantern(fa_lantern::LanternError::Register(
            fa_registers::RegisterError::Kernel(fa_journal::KernelError::Corrupt(
                "damaged nested row".into(),
            )),
        )),
    ] {
        assert_eq!(genuine.exit(), fa_journal::exit::FOUNDATION);
        assert!(genuine.refusal().is_none());
        assert!(
            genuine.fix_hint().is_none(),
            "must not fabricate fix for {genuine}"
        );
    }
}

#[test]
fn query_and_replay_preserve_cancellation_and_nested_read_errors_without_false_tamper_or_profile_refusal()
 {
    use fgdb::{GqlError, NativeReadClass, QueryError, ReplayRefusal};
    use fgdb_gql::{
        GqlBudgetDimension, GqlBudgetExceeded, GqlParameters, GqlQueryError, GraphAggregateError,
        GraphSetExecutionError,
    };

    let mut h = Harness::new(SymbolTable::compiled().digest().0);
    h.populate();
    let cx = h.cx();
    let at = h.head();
    let context = h.book.context().clone();

    let cancelled_root = h.runtime.request_cx_with_budget(Budget::INFINITE);
    cancelled_root.set_cancel_requested(true);
    let cancelled = PurposeContexts::narrow_runtime_root(&cancelled_root);

    let cancel_err = || {
        cancelled
            .query()
            .checkpoint()
            .expect_err("cancelled query context must return Cancel")
    };

    // Direct and Refused-wrapped GqlQueryError::Interrupted must classify as
    // BookError::Context, never FA-REF-188 (user query syntax refusal).
    let direct_cancel = crate::query::classify_query_error(
        "MATCH (a:Account) RETURN a.code",
        QueryError::Pattern(GqlQueryError::Interrupted(cancel_err())),
    );
    assert!(
        matches!(direct_cancel, Err(BookError::Context(_))),
        "expected BookError::Context for direct Interrupted, got {direct_cancel:?}"
    );
    let refused_cancel = crate::query::classify_query_error(
        "MATCH (a:Account) RETURN a.code",
        QueryError::Refused {
            facade: NativeReadClass::TemporalPattern,
            source: Box::new(QueryError::Set(GqlQueryError::Interrupted(cancel_err()))),
        },
    );
    assert!(
        matches!(refused_cancel, Err(BookError::Context(_))),
        "expected BookError::Context for Refused-wrapped Interrupted, got {refused_cancel:?}"
    );

    // Nested ReadError through Aggregate -> InputRelation -> Source and
    // Set -> Aggregate -> Source must propagate as BookError::CertifiedRead(Read),
    // never FA-REF-188.
    let nested_agg_read = crate::query::classify_query_error(
        "MATCH (a:Account) RETURN COUNT(*) AS c",
        QueryError::Aggregate(GqlQueryError::Source(GraphAggregateError::InputRelation(
            GraphSetExecutionError::Source(GqlError::Read(ReadError::BeyondFrontier {
                asked: CommitSeq(9),
                frontier: CommitSeq(2),
            })),
        ))),
    );
    assert!(
        matches!(
            nested_agg_read,
            Err(BookError::CertifiedRead(QueryError::Read(
                ReadError::BeyondFrontier {
                    asked: CommitSeq(9),
                    frontier: CommitSeq(2),
                }
            )))
        ),
        "expected BookError::CertifiedRead(Read) for nested Aggregate ReadError, got {nested_agg_read:?}"
    );
    let nested_set_read = crate::query::classify_query_error(
        "MATCH (a:Account) RETURN a.code",
        QueryError::Set(GqlQueryError::Source(GraphSetExecutionError::Aggregate(
            Box::new(GraphAggregateError::Source(GqlError::Read(
                ReadError::BeyondFrontier {
                    asked: CommitSeq(12),
                    frontier: CommitSeq(2),
                },
            ))),
        ))),
    );
    assert!(
        matches!(
            nested_set_read,
            Err(BookError::CertifiedRead(QueryError::Read(
                ReadError::BeyondFrontier {
                    asked: CommitSeq(12),
                    frontier: CommitSeq(2),
                }
            )))
        ),
        "expected BookError::CertifiedRead(Read) for nested Set ReadError, got {nested_set_read:?}"
    );

    // Planted negative control: genuine row-budget overflow stays a typed FA-REF-188 refusal.
    let budget_refusal = crate::query::classify_query_error(
        "MATCH (a:Account) RETURN a.code",
        QueryError::Pattern(GqlQueryError::Rows(GqlBudgetExceeded {
            dimension: GqlBudgetDimension::ResultRows,
            limit: 10,
            observed: 11,
        })),
    )
    .expect("row budget overflow must stay a typed query refusal");
    assert_eq!(budget_refusal.code, crate::query::code::QUERY_PROFILE);
    assert_eq!(budget_refusal.exit, fa_journal::exit::REFUSAL);

    // Live book end-to-end: cancellation during certified native read, native
    // query, report replay, and query replay must surface BookError::Context
    // instead of FA-REF-188 or false FA-REF-150 (exit 8) tamper alerts.
    let statement = "MATCH (a:Account) RETURN a.code ORDER BY a.code";
    let query_cert = h
        .book
        .certify_query(&cx, PRINCIPAL, &cap(&["read", "produce"]), statement)
        .unwrap()
        .unwrap();
    let tb_cert = super::certify_selected_with_policy(
        &h.book.db,
        &cx,
        &context,
        super::TrialBalanceSelection::AsOf(day()).into(),
        Some(at),
        None,
        super::certified_read_policy(),
    )
    .unwrap()
    .unwrap();

    // Baseline positive: uncancelled replays succeed.
    assert_eq!(
        h.book
            .replay_query(&cx, PRINCIPAL, &cap(&["read"]), &query_cert.certificate)
            .unwrap()
            .unwrap(),
        query_cert.rows,
    );
    assert!(
        super::replay_report(&h.book.db, &cx, &context, &tb_cert.certificate)
            .unwrap()
            .is_ok()
    );

    let cancelled_bounded = super::execute_certified_bounded(
        &h.book.db,
        &cancelled.query(),
        &context,
        &format!(
            "MATCH (n:Account) FOR SYSTEM_TIME AS OF SEQ {} RETURN n ORDER BY n",
            at.0
        ),
        super::certified_read_policy(),
    );
    assert!(
        matches!(cancelled_bounded, Err(BookError::Context(_))),
        "cancelled execute_certified_bounded must return BookError::Context, got {cancelled_bounded:?}"
    );

    let fa_query::Selection::Native(native) = fa_query::rewrite(statement).unwrap().selection
    else {
        panic!("expected native query selection");
    };
    let cancelled_query =
        h.book
            .query_native_for(&cancelled, PRINCIPAL, &cap(&["read"]), &native, at, None);
    assert!(
        matches!(cancelled_query, Err(BookError::Context(_))),
        "cancelled query_native_for must return BookError::Context, got {cancelled_query:?}"
    );

    let cancelled_native_replay = super::replay_native(
        &h.book.db,
        &cancelled.query(),
        query_cert.certificate.native(),
        &GqlParameters::new(),
        context.symbols.clone(),
        super::certified_read_policy(),
    );
    assert!(
        matches!(cancelled_native_replay, Err(BookError::Context(_))),
        "cancelled replay_native must return BookError::Context, got {cancelled_native_replay:?}"
    );

    let cancelled_report_replay =
        super::replay_report(&h.book.db, &cancelled, &context, &tb_cert.certificate);
    assert!(
        matches!(cancelled_report_replay, Err(BookError::Context(_))),
        "cancelled replay_report must return BookError::Context, never FA-REF-150 tamper, got {cancelled_report_replay:?}"
    );

    let cancelled_query_replay = h.book.replay_query(
        &cancelled,
        PRINCIPAL,
        &cap(&["read"]),
        &query_cert.certificate,
    );
    assert!(
        matches!(cancelled_query_replay, Err(BookError::Context(_))),
        "cancelled replay_query must return BookError::Context, never FA-REF-150 tamper, got {cancelled_query_replay:?}"
    );

    // Planted negative tamper control (uncancelled): corrupted native result
    // digest still triggers ReplayRefusal::ResultMismatch (not swallowed).
    let mut tampered = query_cert.certificate.native().clone();
    tampered.result_digest.0[0] ^= 0xff;
    let tamper_outcome = super::replay_native(
        &h.book.db,
        &cx.query(),
        &tampered,
        &GqlParameters::new(),
        context.symbols.clone(),
        super::certified_read_policy(),
    )
    .expect("uncancelled tampered replay must return Ok(Err(ReplayRefusal))");
    assert!(
        matches!(tamper_outcome, Err(ReplayRefusal::ResultMismatch { .. })),
        "expected ReplayRefusal::ResultMismatch on tampered digest, got {tamper_outcome:?}"
    );
}

#[test]
fn thirteen_unit_genesis_book_replays_and_exports_after_add_unit_and_version_unit() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
    let directory = Path::new("legacy-13-unit-book");

    // Materialize a genuine 13-unit genesis book matching UnitRegistry::with_defaults().
    let legacy_units = UnitRegistry::with_defaults();
    assert_eq!(legacy_units.len(), 13);
    let legacy_digest = fa_model::unit::unit_table_digest(&legacy_units).unwrap();
    let template = runtime
        .block_on(AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            &directory.with_extension("template"),
            BookKeys::for_development(SEED),
            spec(),
            Entropy::deterministic(u64::from(SEED)),
        ))
        .unwrap();
    let at = template.head(&cx).unwrap();
    let mut rows = template.db.vertices_at(at).unwrap();
    rows.sort_by_key(|row| row.birth_ordinal);
    let edges = template.db.edges_at(at).unwrap();
    let mut kept = std::collections::BTreeSet::new();
    let mut genesis = WriteBatch::new(relation::IN_BOOK);
    for row in rows {
        if row.labels.as_slice() == [label::UNIT] {
            let unit_id = fa_journal::rows::int(&row, property::UNIT_ID, "unit id").unwrap();
            if unit_id >= 13 {
                continue;
            }
        }
        let mut props = scalar_props(&row.props).unwrap();
        if row.vid == book_root() {
            let (_, value) = props
                .iter_mut()
                .find(|(key, _)| *key == property::UNIT_TABLE_DIGEST)
                .unwrap();
            *value = scalar_bytes("legacy genesis units", legacy_digest.to_vec()).unwrap();
        }
        kept.insert(row.vid);
        genesis.create_vertex(row.vid, row.labels, props);
    }
    for edge in edges {
        if kept.contains(&edge.entry.src) && kept.contains(&edge.entry.dst) {
            genesis.add_edge(
                edge.entry.eid,
                edge.entry.src,
                edge.entry.dst,
                scalar_props(&edge.props).unwrap(),
            );
        }
    }
    let commit = cx.commit();
    let durable = runtime
        .block_on(DurableDirectory::create(&commit, vfs.clone(), directory))
        .unwrap();
    runtime.block_on(durable.child(&commit, "blobs")).unwrap();
    let mut db = runtime
        .block_on(Database::create_with_vfs(
            &commit,
            vfs.clone(),
            durable.path().join("store"),
            BookKeys::for_development(SEED).inner,
        ))
        .unwrap();
    assert_eq!(
        runtime.block_on(db.write(&commit, genesis)).unwrap(),
        CommitSeq(1)
    );
    drop(db);
    drop(template);
    let book = runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            vfs,
            directory,
            BookKeys::for_development(SEED),
            Entropy::deterministic(u64::from(SEED) + 1),
        ))
        .unwrap();
    assert_eq!(book.context().units.len(), 13);
    assert!(super::uses_original_units(&book.context().units));

    let mut h = Harness {
        runtime,
        root,
        book,
    };
    h.populate();
    let cx = h.cx();
    let before = h.head();
    let produce_cap = cap(&["read", "produce"]);
    let schema_cap = cap(&["read", "schema_change"]);

    let tb_cert = h
        .book
        .certify_report(
            &cx,
            super::TrialBalanceSelection::AsOf(day()).into(),
            Some(before),
        )
        .unwrap()
        .unwrap();
    let bs_cert = h
        .book
        .certify_report(
            &cx,
            crate::ReportSelection::Statement(Box::new(crate::StatementSelection {
                definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
                periods: vec![PERIOD.into()],
                comparative: Vec::new(),
            })),
            Some(before),
        )
        .unwrap()
        .unwrap();
    let saved_tb = h
        .runtime
        .block_on(
            h.book
                .retain_certificate(&cx, PRINCIPAL, &produce_cap, &tb_cert.certificate),
        )
        .unwrap()
        .unwrap();
    let saved_bs = h
        .runtime
        .block_on(
            h.book
                .retain_certificate(&cx, PRINCIPAL, &produce_cap, &bs_cert.certificate),
        )
        .unwrap()
        .unwrap();

    // Adding a unit flips book.units.len() from 13 to 14, flipping
    // uses_original_units from true to false at HEAD.
    let added = h
        .runtime
        .block_on(h.book.add_unit(
            &cx,
            &fa_journal::AddUnitRequest {
                code: "XAU".into(),
                scale: 6,
                kind: fa_money::UnitKind::Commodity,
                rounding_default: fa_money::RoundingLaw::HalfEven,
            },
            PRINCIPAL,
            b"legacy-13-add-xau",
            None,
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(h.book.context().units.len(), 14);
    assert!(!super::uses_original_units(&h.book.context().units));

    let versioned = h
        .runtime
        .block_on(h.book.version_unit(
            &cx,
            &fa_journal::VersionUnitRequest {
                code: "USD".into(),
                new_scale: 4,
                effective_from: DateDay::from_ymd(2026, 4, 1).unwrap(),
                rounding_default: None,
                law: fa_model::ScaleConversionLaw::ExactPowerOfTen,
            },
            PRINCIPAL,
            b"legacy-13-version-usd",
            None,
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(h.book.context().units.len(), 15);

    // Read back and replay both pre-evolution certificates, plus export their
    // offline registries: both must resolve the original 13-unit genesis epoch.
    let expected_genesis_units = fa_registry::toml::parse(super::GENESIS_UNITS_SOURCE)
        .unwrap()
        .canonical_bytes();
    for (digest, original) in [(saved_tb.digest, &tb_cert), (saved_bs.digest, &bs_cert)] {
        let loaded = h
            .runtime
            .block_on(h.book.read_certificate(&cx, &digest))
            .unwrap()
            .unwrap();
        assert_eq!(
            loaded.canonical_bytes().unwrap(),
            original.certificate.canonical_bytes().unwrap()
        );
        assert_eq!(
            h.book.replay_report(&cx, &loaded).unwrap().unwrap(),
            original.report
        );
        let offline =
            super::offline_report_registries_at(&h.book.db, &cx.query(), h.book.context(), &loaded)
                .unwrap()
                .unwrap();
        let (_, units_doc) = offline
            .iter()
            .find(|(name, _)| name == "units")
            .expect("offline registries must include units");
        assert_eq!(units_doc, &expected_genesis_units);
    }

    let head = h.head();
    assert_eq!(
        h.book
            .certificate_status(&cx, &tb_cert.certificate)
            .unwrap()
            .unwrap(),
        super::CertificateStatus::Current { checked_at: head }
    );
    assert_eq!(
        h.book
            .certificate_status(&cx, &bs_cert.certificate)
            .unwrap()
            .unwrap(),
        super::CertificateStatus::SupersededBy {
            checked_at: head,
            later_entries: vec![added.control_entry, versioned.control_entry],
            cases: Vec::new(),
        }
    );
}
