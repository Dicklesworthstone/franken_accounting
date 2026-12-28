//! Real native rehearsal, signed complete-prefix transport, and independent
//! conditional mathematics. The verifier never opens the producer's book.

use super::*;
use crate::signed_approval::ApproveWithKey;
use crate::{BookKeys, Entropy, ProducedBundle, scenario_math_request};
use fa_journal::scenario::ScenarioPeriodRule;
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, ScenarioFork, UnitPolicy};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, LegPayload, Oid, account_vid};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_notary::scenario::{ScenarioDocument, assemble};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fa_verify::scenario_report::{
    ScenarioExpectation, VerifiedScenarioMath, verify_scenario_math_expected,
};

const BOOK: Id128 = Id128([0x6a; 16]);
const PRINCIPAL: VId = VId(106);
const NAME: &str = "but-for-additive-revenue";
const JAN: &str = "FY2026-P01";

fn day(month: u8, date: u8) -> DateDay {
    DateDay::from_ymd(2026, month, date).unwrap()
}
fn cap(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).unwrap()
}
/// The fixture book's parameters in `base_unit`.
fn spec(base_unit: UnitId) -> BookSpec {
    BookSpec {
        book_id: BOOK,
        name: "Conditional scenario mathematics".into(),
        base_unit,
        calendar: FiscalCalendar::monthly("scenario-math", 1, 0).unwrap(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    }
}

struct Fixture {
    book: Book,
    usd: UnitId,
    eur: UnitId,
    share: UnitId,
    evidence: Document,
    assumption: Document,
}
impl Fixture {
    fn new() -> Self {
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let share = units.lookup("SHARE").unwrap();
        let mut book = Book::create_memory(
            BookKeys::for_development(0x6a),
            spec(usd),
            Entropy::deterministic(106),
        )
        .unwrap();
        let accounts: Vec<_> = [("1000", 1), ("4000", 4), ("6000", 5)]
            .into_iter()
            .map(|(code, kind)| AccountSpec {
                code: code.into(),
                name: format!("Account {code}"),
                account_type: kind,
                normal_balance: u8::from(kind == 4),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyUnit,
                parent_code: None,
                limit: None,
            })
            .collect();
        book.install_chart(
            &accounts,
            PRINCIPAL,
            day(1, 1),
            b"chart",
            &cap(&["schema_change"]),
        )
        .unwrap()
        .unwrap();
        book.create_periods(2026, PRINCIPAL, &cap(&["schema_change"]))
            .unwrap()
            .unwrap();
        for (period, key) in [(JAN, b"jan".as_slice()), ("FY2026-P02", b"feb".as_slice())] {
            book.transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                key,
                &cap(&["close"]),
            )
            .unwrap()
            .unwrap();
        }
        let evidence = Document {
            book_id: BOOK,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Retained source invoice for conditional assumed entries".to_vec(),
        };
        let assumption = Document {
            book_id: BOOK,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Explicit but-for premise: additional sales and associated expense".to_vec(),
        };
        book.add_document(&evidence).unwrap().unwrap();
        book.add_document(&assumption).unwrap().unwrap();
        let mut f = Self {
            book,
            usd,
            eur,
            share,
            evidence,
            assumption,
        };
        f.post("source-sale", day(1, 5), "1000", "4000", 1000);
        f.post("source-cost", day(1, 6), "6000", "1000", 200);
        f
    }

    fn proposal(
        &self,
        key: &str,
        effective: DateDay,
        debit: &str,
        credit: &str,
        unit: UnitId,
        value: i128,
    ) -> EntryPayload {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(BOOK, debit),
                Amount::new(unit, value),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(BOOK, credit),
                Amount::new(unit, value),
            ),
        ];
        EntryPayload {
            schema_minor: 0,
            book_id: BOOK,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: effective,
            document_date: None,
            description: self.book.seal_text("Native scenario math fixture").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x6a; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![self.evidence.evidence_ref(1)],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
    }

    fn post(&mut self, key: &str, date: DateDay, debit: &str, credit: &str, amount: i128) {
        let proposal = self.proposal(key, date, debit, credit, self.usd, amount);
        self.book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(&["post"]),
            })
            .unwrap()
            .unwrap();
    }

    fn open(&mut self) {
        self.open_as(NAME, ScenarioPeriodRule::AsRecorded);
    }

    fn open_as(&mut self, name: &str, rule: ScenarioPeriodRule) {
        self.book
            .open_scenario_with_rule(
                cap(&["post"]),
                name,
                ScenarioFork {
                    at: None,
                    from: Some(day(1, 10)),
                    assumptions: vec![self.assumption.oid()],
                },
                rule,
                day(1, 10),
                "Explicit additive assumptions",
            )
            .unwrap()
            .unwrap();
    }

    fn plan(
        &mut self,
        key: &str,
        date: DateDay,
        debit: &str,
        credit: &str,
        unit: UnitId,
        value: i128,
    ) {
        let proposal = self.proposal(key, date, debit, credit, unit, value);
        self.assume(proposal);
    }

    fn assume(&mut self, proposal: EntryPayload) {
        let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
        self.book
            .run_in_scenario(cap(&["post"]), NAME, intent)
            .unwrap()
            .unwrap();
    }

    fn certify(&mut self, activity: bool) -> CertifiedScenarioDiff {
        self.certify_named(NAME, activity)
    }

    fn certify_named(&mut self, name: &str, activity: bool) -> CertifiedScenarioDiff {
        self.book
            .certify_scenario_diff(
                PRINCIPAL,
                &cap(&["read", "produce"]),
                name,
                &[JAN.to_string()],
                activity,
            )
            .unwrap()
            .unwrap()
    }

    fn produce(&mut self, certificate: &ScenarioDiffCertificate) -> ProducedBundle {
        self.book
            .checkpoint(PRINCIPAL, &cap(&["read", "produce", "witness"]))
            .unwrap()
            .unwrap();
        self.book
            .produce_scenario_math_bundle(PRINCIPAL, &cap(&["read", "produce"]), None, certificate)
            .unwrap()
            .unwrap()
            .unwrap()
    }
}

fn question(report: &ScenarioDiff) -> ScenarioExpectation {
    let bytes = scenario_math_request(BOOK, report).unwrap();
    let expected = ScenarioExpectation::decode(&bytes).unwrap();
    assert_eq!(expected.encode().unwrap(), bytes);
    expected
}

fn verify(
    produced: &ProducedBundle,
    key: [u8; 32],
    expected: &ScenarioExpectation,
    pin: &[u8; 32],
) -> VerifiedScenarioMath {
    verify_scenario_math_expected(
        &produced.bundle.bytes,
        &[key],
        None,
        Some(&produced.receipt),
        expected,
        Some(pin),
    )
    .unwrap()
}

#[test]
fn scenario_scratch_preserves_human_agent_and_system_sod_identity() {
    use fa_policy::{Op, OperatorKind, Party, Profile};

    let f = Fixture::new();
    let human = cap(&["read", "post", "post_closed", "restate"]);
    let agent_operator = cap(&["read", "post", "post_closed"])
        .with_operator_kind(OperatorKind::Agent)
        .unwrap();
    let agent_profile =
        Capability::new(PRINCIPAL, Profile::Agent, &[Op::Read, Op::Post], PRINCIPAL).unwrap();
    let system = Capability::new(
        PRINCIPAL,
        Profile::System,
        &[Op::Read, Op::Post, Op::PostClosed, Op::Restate],
        PRINCIPAL,
    )
    .unwrap();
    let intent = fa_intents::PostIntent::new(
        f.proposal("profile", day(1, 10), "1000", "4000", f.usd, 100),
        Vec::new(),
    )
    .unwrap();
    for planner in [human, agent_operator, agent_profile, system] {
        let request = crate::scenario::scratch_request(intent.clone(), &planner)
            .unwrap()
            .unwrap();
        assert_eq!(
            Party::for_capability(PRINCIPAL, &request.capability),
            Party::for_capability(PRINCIPAL, &planner),
            "scratch preparation must retain the profile the SoD evaluator uses"
        );
        assert_eq!(request.capability.operator_kind(), planner.operator_kind());
        assert!(request.capability.ops().is_subset(planner.ops()));
        assert_eq!(
            request.capability.profile(),
            if planner.profile() == Profile::Agent {
                Profile::Human
            } else {
                planner.profile()
            },
            "only source-trunk confinement is relaxed inside the isolated scratch store"
        );
    }
}

#[test]
fn closed_period_scenario_reversal_keeps_agent_preparer_approval_requirement() {
    let mut f = Fixture::new();
    let source_vid = fa_model::entry_vid(BOOK, &PRINCIPAL.0.to_le_bytes(), b"source-sale");
    let (source, _) = f
        .book
        .read_entry(&cap(&["read"]), source_vid)
        .unwrap()
        .unwrap()
        .unwrap();
    let source_ref = fa_model::EntryRef {
        vid: source_vid,
        entry_digest: source.entry_digest,
    };
    let mut proposal = source.proposal.clone();
    proposal.class = EntryClass::REVERSAL;
    proposal.effective_date = day(1, 15);
    proposal.idempotency_key = b"assumed-reversal".to_vec();
    proposal.supersession = vec![fa_model::Supersession {
        target: source_ref,
        kind: fa_model::SupersessionKind::Reverses,
        reason_code: 1,
    }];
    for leg in &mut proposal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let approval = f
        .book
        .approve_with_key(
            Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap(),
            proposal.proposal_digest().unwrap(),
        )
        .unwrap()
        .unwrap()
        .approval();
    f.book
        .transition_period(
            JAN,
            PeriodTransition::Close,
            PRINCIPAL,
            1,
            b"closed-for-scenario",
            &cap(&["close"]),
        )
        .unwrap()
        .unwrap();
    let fork_at = f.book.head(&cap(&["read"])).unwrap().unwrap();
    let human = cap(&["post", "post_closed"]);
    let agent = human
        .clone()
        .with_operator_kind(fa_policy::OperatorKind::Agent)
        .unwrap();
    assert_eq!(agent.sod_profile(), fa_policy::Profile::Agent);
    let original_fold = f.book.fold_period(&cap(&["read"]), JAN).unwrap().unwrap();
    for (name, planner) in [("human-reversal", human.clone()), (NAME, agent.clone())] {
        f.book
            .open_scenario(
                planner,
                name,
                ScenarioFork {
                    at: Some(fork_at),
                    from: Some(day(1, 10)),
                    assumptions: vec![f.assumption.oid()],
                },
                day(1, 10),
                "Assume the source receipt is reversed",
            )
            .unwrap()
            .unwrap();
    }
    let without_approval = fa_intents::PostIntent::new(proposal.clone(), Vec::new()).unwrap();
    let before = f.book.head(&cap(&["read"])).unwrap().unwrap();
    let refused = f
        .book
        .run_in_scenario(agent.clone(), NAME, without_approval.clone())
        .unwrap()
        .expect_err("scratch rehearsal must not turn an AI preparer into a Human");
    assert_eq!(refused.code, "FA-REF-008", "{refused:?}");
    assert_eq!(f.book.head(&cap(&["read"])).unwrap().unwrap(), before);
    assert!(
        f.book
            .scenario(&cap(&["read"]), NAME)
            .unwrap()
            .unwrap()
            .unwrap()
            .intents
            .is_empty()
    );
    assert_eq!(
        f.book
            .fold_period(&cap(&["read"]), JAN)
            .unwrap()
            .unwrap()
            .cells,
        original_fold.cells
    );

    // The registered Closed reversal rule permits a Human's own posting,
    // while an AI-prepared posting needs the independent Human approval.
    let human_run = f
        .book
        .run_in_scenario(human, "human-reversal", without_approval)
        .unwrap()
        .unwrap();
    assert!(human_run.rehearsed.is_some());
    let approved_intent = fa_intents::PostIntent::new(proposal, vec![approval]).unwrap();
    let agent_run = f
        .book
        .run_in_scenario(agent.clone(), NAME, approved_intent.clone())
        .unwrap()
        .unwrap();
    assert!(agent_run.rehearsed.is_some());
    assert_eq!(
        f.book
            .fold_period(&cap(&["read"]), JAN)
            .unwrap()
            .unwrap()
            .cells,
        original_fold.cells
    );
    let certified = f.certify(false);
    let replayed = f
        .book
        .replay_scenario_diff(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &certified.certificate,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        output_bytes(&replayed).unwrap(),
        output_bytes(&certified.report).unwrap()
    );
    let before_retry = f.book.head(&cap(&["read"])).unwrap().unwrap();
    let retry = f
        .book
        .run_in_scenario(agent, NAME, approved_intent)
        .unwrap()
        .unwrap();
    assert!(retry.recorded.already_recorded);
    assert!(retry.rehearsed.is_none());
    assert_eq!(
        retry.recorded.control_entry,
        agent_run.recorded.control_entry
    );
    assert_eq!(f.book.head(&cap(&["read"])).unwrap().unwrap(), before_retry);
}

#[test]
fn signed_scenario_checks_declared_planner_scope_even_outside_report_period() {
    let mut f = Fixture::new();
    f.open();
    let planner = cap(&["post"])
        .for_books(&[BOOK])
        .unwrap()
        .for_classes(&[EntryClass::ORIGINAL, EntryClass::SCENARIO_CONTROL])
        .unwrap();
    let commitment = planner.commitment().unwrap();
    let proposal = f.proposal("feb-assumption", day(2, 5), "6000", "1000", f.usd, 40);
    let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
    f.book
        .run_in_scenario(planner, NAME, intent)
        .unwrap()
        .unwrap();
    let certified = f.certify(true);
    let expected = question(&certified.report);
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    drop(f);
    let verified = verify(&produced, key, &expected, certified.certificate.digest());
    assert!(verified.rows.is_empty());
    assert_eq!(verified.planner_declarations.len(), 1);
    let declaration = &verified.planner_declarations[0];
    assert_eq!(declaration.capability_commitment, commitment);
    assert_eq!(declaration.fork_period_state, "Open");
    assert_eq!(declaration.checked_effect_scopes, ["books", "classes"]);
    assert_eq!(verified.historical_admission, "not_judged");
}

#[test]
fn signed_additive_scenario_replays_all_gross_columns_units_and_pinned_plans_without_book() {
    let mut f = Fixture::new();
    f.open();
    f.plan("assumed-sale", day(1, 15), "1000", "4000", f.usd, 500);
    f.plan("assumed-cost", day(1, 16), "6000", "1000", f.usd, 120);
    f.plan("outside-january", day(2, 5), "6000", "1000", f.usd, 40);
    f.plan("assumed-shares", day(1, 17), "1000", "4000", f.share, 60);
    let certified = f.certify(false);
    let expected = question(&certified.report);
    let source_bytes = certified.certificate.canonical_bytes().unwrap();
    // Later trunk postings and later scenario plans do not enter this question.
    f.post("later-trunk", day(1, 18), "1000", "4000", 999);
    f.plan("later-plan", day(1, 19), "1000", "4000", f.usd, 9);
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    let usd = f.usd.0;
    let share = f.share.0;
    drop(f);
    let replay = verify(&produced, key, &expected, certified.certificate.digest());
    assert_eq!(replay.output, certified.certificate.output());
    assert_eq!(
        certified.certificate.canonical_bytes().unwrap(),
        source_bytes
    );
    assert_eq!(replay.checked_intents, 4);
    let declarations = &replay.planner_declarations;
    assert_eq!(declarations.len(), 4);
    assert!(
        declarations
            .windows(2)
            .all(|pair| pair[0].recorded_at < pair[1].recorded_at)
    );
    for (declaration, record) in declarations.iter().zip(certified.certificate.intents()) {
        assert_eq!(declaration.plan_record, record.0);
        assert_eq!(declaration.holder, PRINCIPAL.0);
        assert_eq!(
            declaration.capability_commitment,
            cap(&["post"]).commitment().unwrap()
        );
    }
    assert_eq!(replay.checked_documents, 2);
    assert_eq!(replay.rows.len(), 5);
    let cash = replay
        .rows
        .iter()
        .find(|row| row.code == "1000" && row.unit == usd)
        .unwrap();
    assert_eq!(
        (
            cash.trunk_debits,
            cash.trunk_credits,
            cash.scenario_debits,
            cash.scenario_credits,
            cash.delta
        ),
        (1000, 200, 1500, 320, 380)
    );
    let costs = replay.rows.iter().find(|row| row.code == "6000").unwrap();
    assert_eq!(
        (costs.trunk_debits, costs.scenario_debits, costs.delta),
        (200, 320, 120)
    );
    assert_eq!(
        replay
            .rows
            .iter()
            .filter(|row| row.unit == share)
            .map(|row| row.delta)
            .sum::<i128>(),
        0
    );
    assert!(replay.rows.iter().all(|row| row.trunk_debits_pending == 0
        && row.trunk_credits_pending == 0
        && row.scenario_debits_pending == 0
        && row.scenario_credits_pending == 0
        && row.pending_delta == 0));
    assert_eq!(replay.scope, "conditional_additive_scenario_math");
    assert_eq!(replay.historical_admission, "not_judged");
    assert_eq!(replay.native_marker_membership, "not_judged");
    assert!(replay.receipt.is_some());
    assert!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            None,
            &expected,
            Some(certified.certificate.digest())
        )
        .is_ok()
    );
    assert!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[],
            None,
            Some(&produced.receipt),
            &expected,
            Some(certified.certificate.digest())
        )
        .is_err()
    );
    assert_eq!(
        verify_scenario_math_expected(&produced.bundle.bytes, &[key], None, None, &expected, None)
            .unwrap_err()
            .predicate,
        "scenario_input_authority"
    );
}

/// A scenario bundle with values in the book's currency, taken apart.
struct ValuedParts {
    certificate: Vec<u8>,
    trunk: Vec<u8>,
    map: Vec<u8>,
    documents: Vec<ScenarioDocument>,
    registries: Vec<(String, Vec<u8>)>,
    book_spec: Vec<u8>,
}
fn valued_parts(bundle: &[u8]) -> ValuedParts {
    let mut r = Reader::new(bundle);
    assert_eq!(
        r.bytes(64, "format").unwrap(),
        fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT
    );
    assert_eq!(
        r.str(64, "method").unwrap(),
        fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD
    );
    let certificate = r.bytes(64 * 1024 * 1024, "certificate").unwrap().to_vec();
    let trunk = r.bytes(64 * 1024 * 1024, "trunk").unwrap().to_vec();
    let map = r.bytes(64 * 1024 * 1024, "map").unwrap().to_vec();
    let documents = r
        .list(65_536, "documents", |r| {
            Ok(ScenarioDocument {
                oid: Oid(r.fixed("oid")?),
                kind: r.u8("kind")?,
                bytes: r.bytes(64 * 1024 * 1024, "bytes")?.to_vec(),
            })
        })
        .unwrap();
    let registries = r
        .list(8, "registries", |r| {
            Ok((
                r.str(64, "registry.name")?.to_owned(),
                r.bytes(1024 * 1024, "registry.canonical")?.to_vec(),
            ))
        })
        .unwrap();
    let book_spec = r.bytes(64 * 1024, "book_spec").unwrap().to_vec();
    r.finish().unwrap();
    ValuedParts {
        certificate,
        trunk,
        map,
        documents,
        registries,
        book_spec,
    }
}
impl ValuedParts {
    fn bundle(&self) -> Vec<u8> {
        fa_notary::scenario::assemble_valued(
            &self.certificate,
            &self.trunk,
            &self.map,
            &self.documents,
            &self.registries,
            &self.book_spec,
        )
        .unwrap()
        .bytes
    }
}

/// A Rate of 1.1 dollars per euro for `date`, retained in the book.
fn retain_rate(f: &mut Fixture, date: DateDay) -> Oid {
    let rate = crate::FxRateDocument::new(
        crate::FxRateTerms {
            base_unit: f.usd,
            quote_unit: f.eur,
            rate_num: 11,
            rate_den: 10,
            rounding: fa_money::RoundingLaw::HalfEven,
        },
        date,
        1_767_571_200_000_000_000,
        crate::FxRatePurpose::SpotClose,
        "fixture quote at 1.1 USD per EUR",
    )
    .unwrap();
    f.book
        .upload_fx_rate(&cap(&["read", "post"]), &rate)
        .unwrap()
        .unwrap()
        .oid
}

/// fa-9wvf: a but-for sale of 60.00 euros, valued at 66.00 dollars from a
/// Rate the book received before the fork, is verified without the book.
/// Each value is recomputed from the Rate the bundle carries; the diff stays
/// per native unit. A value one cent off, a Rate received after the fork and
/// a Rate of another day cannot be signed by an honest book; those are
/// planted directly in `fa-verify`
/// (`a_wrong_or_missing_rate_of_an_assumed_entry_is_refused`).
#[test]
fn a_scenario_with_foreign_money_verifies_offline_with_its_rate() {
    let mut f = Fixture::new();
    let rate = retain_rate(&mut f, day(1, 17));
    let sale = f.proposal("assumed-eur", day(1, 17), "1000", "4000", f.eur, 6000);
    let sale = f
        .book
        .value_fx_proposal(
            &cap(&["read", "post"]),
            sale,
            crate::FxLawId::SpotClose,
            &[rate],
        )
        .unwrap()
        .unwrap();
    let base = sale.base_totals.clone().unwrap();
    assert_eq!((base.debits, base.credits), (6600, 6600));
    f.open();
    f.plan("assumed-usd", day(1, 15), "1000", "4000", f.usd, 500);
    f.assume(sale);
    let certified = f.certify(false);
    let request = f
        .book
        .scenario_math_request_for_diff(&cap(&["read"]), &certified.report)
        .unwrap()
        .unwrap();
    let expected = ScenarioExpectation::decode(&request).unwrap();
    assert_eq!(expected.encode().unwrap(), request);
    assert_eq!(
        expected.method,
        crate::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD
    );
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    let (usd, eur) = (f.usd, f.eur);
    drop(f);
    let pin = certified.certificate.digest();

    let replay = verify(&produced, key, &expected, pin);
    assert_eq!(replay.output, certified.certificate.output());
    assert_eq!(replay.checked_intents, 2);
    // The evidence, the assumption and the Rate.
    assert_eq!(replay.checked_documents, 3);
    let valuation = replay.valuation.as_ref().unwrap();
    assert_eq!(valuation.base_unit, usd.0);
    assert_eq!(valuation.entries.len(), 1);
    let value = &valuation.entries[0];
    assert_eq!(
        (value.ordinal, value.law, value.debits, value.credits),
        (1, "SpotClose", 6600, 6600)
    );
    assert_eq!(value.rates, [rate.0]);
    assert_eq!(value.plan_record, certified.certificate.intents()[1].0);
    let euros = replay
        .rows
        .iter()
        .find(|row| row.code == "1000" && row.unit == eur.0)
        .unwrap();
    assert_eq!(
        (euros.trunk_debits, euros.scenario_debits, euros.delta),
        (0, 6000, 6000)
    );
    let parts = valued_parts(&produced.bundle.bytes);
    assert_eq!(parts.book_spec, spec(usd).canonical_bytes().unwrap());
    assert_eq!(parts.bundle(), produced.bundle.bytes);
    assert!(
        parts
            .documents
            .iter()
            .any(|document| document.oid == rate && document.kind == 11)
    );

    let refused = |bundle: &[u8], question: &ScenarioExpectation| {
        verify_scenario_math_expected(bundle, &[key], None, None, question, Some(pin))
            .unwrap_err()
            .predicate
    };
    // The question of a scenario without values.
    let mut plain = expected.clone();
    plain.method = crate::NATIVE_ORIGINAL_ADDITIVE_METHOD.into();
    assert_eq!(refused(&produced.bundle.bytes, &plain), "scenario_profile");
    // Without the Rate, or with another Rate's bytes in its place.
    let mut without = valued_parts(&produced.bundle.bytes);
    without.documents.retain(|document| document.oid != rate);
    assert_eq!(refused(&without.bundle(), &expected), "scenario_documents");
    let mut swapped = valued_parts(&produced.bundle.bytes);
    let at = swapped
        .documents
        .iter()
        .position(|document| document.oid == rate)
        .unwrap();
    let last = swapped.documents[at].bytes.len() - 1;
    swapped.documents[at].bytes[last] ^= 1;
    assert_eq!(refused(&swapped.bundle(), &expected), "scenario_documents");
    // The euro as the book's currency, or another scale for the euro.
    let mut forged = valued_parts(&produced.bundle.bytes);
    forged.book_spec = spec(eur).canonical_bytes().unwrap();
    assert_eq!(refused(&forged.bundle(), &expected), "functional_valuation");
    let mut forged = valued_parts(&produced.bundle.bytes);
    let units = forged
        .registries
        .iter()
        .position(|(name, _)| name == "units")
        .unwrap();
    forged.registries[units].1.push(b'\n');
    assert_eq!(refused(&forged.bundle(), &expected), "registry_closure");
}

/// Foreign money and dimension tags together are not bundled yet (fa-9wvf);
/// the refusal names native replay and the scenario an outsider can check.
#[test]
fn a_foreign_scenario_with_dimension_tags_says_why_it_cannot_be_bundled() {
    let mut f = Fixture::new();
    let ops = f
        .book
        .create_dimension_value(
            &crate::dimension::DimensionValueSpec {
                dimension: "cost_center".into(),
                code: "OPS".into(),
                name: "Operations".into(),
                parent: None,
                valid_from: None,
                valid_to: None,
            },
            PRINCIPAL,
            b"dim-ops",
            &cap(&["schema_change"]),
        )
        .unwrap()
        .unwrap()
        .value
        .vid;
    let rate = retain_rate(&mut f, day(1, 17));
    let mut sale = f.proposal("assumed-eur", day(1, 17), "1000", "4000", f.eur, 6000);
    sale.legs[0].dimension_set = vec![(2, ops)];
    let sale = f
        .book
        .value_fx_proposal(
            &cap(&["read", "post"]),
            sale,
            crate::FxLawId::SpotClose,
            &[rate],
        )
        .unwrap()
        .unwrap();
    f.open();
    f.assume(sale);
    let certified = f.certify(false);
    let request = f
        .book
        .scenario_math_request_for_diff(&cap(&["read"]), &certified.report)
        .unwrap()
        .unwrap_err();
    assert!(request.message.contains("not both together"), "{request:?}");
    f.book
        .checkpoint(PRINCIPAL, &cap(&["read", "produce", "witness"]))
        .unwrap()
        .unwrap();
    let refusal = f
        .book
        .produce_scenario_math_bundle(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &certified.certificate,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_notary::code::SCOPE_UNSUPPORTED);
    assert!(
        refusal
            .message
            .contains("assumes an entry in another currency and tags legs with dimensions"),
        "{refusal:?}"
    );
    let replay = format!(
        "fa replay C:{} --json",
        crate::certificate::hex(certified.certificate.digest())
    );
    assert!(refusal.fix.contains(&replay), "{refusal:?}");
    assert_eq!(
        f.book
            .replay_scenario_diff(PRINCIPAL, &cap(&["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
}

/// fa-9wvf: a scenario without foreign money keeps the method, the question
/// and the bytes of `native-original-additive:v1`. The layout is written here
/// on its own, not with the producer's encoder.
#[test]
fn a_scenario_without_foreign_money_keeps_its_bundle_bytes() {
    let mut f = Fixture::new();
    f.open();
    f.plan("assumed-sale", day(1, 15), "1000", "4000", f.usd, 500);
    f.plan("assumed-shares", day(1, 17), "1000", "4000", f.share, 60);
    let certified = f.certify(false);
    let request = f
        .book
        .scenario_math_request_for_diff(&cap(&["read"]), &certified.report)
        .unwrap()
        .unwrap();
    assert_eq!(
        request,
        scenario_math_request(BOOK, &certified.report).unwrap()
    );
    let expected = question(&certified.report);
    assert_eq!(expected.method, crate::NATIVE_ORIGINAL_ADDITIVE_METHOD);
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    drop(f);
    let replay = verify(&produced, key, &expected, certified.certificate.digest());
    assert!(replay.valuation.is_none());
    let parts = parts(&produced.bundle.bytes);
    let mut w = Writer::new();
    w.bytes(fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT)
        .str(fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_METHOD)
        .bytes(&parts.certificate)
        .bytes(&parts.trunk)
        .bytes(&parts.map)
        .list(&parts.documents, |w, document| {
            w.fixed(&document.oid.0)
                .u8(document.kind)
                .bytes(&document.bytes);
        });
    assert_eq!(w.finish().unwrap(), produced.bundle.bytes);
}

#[test]
fn atomic_scenario_group_replays_and_verifies_complete_assumptions_offline() {
    let mut f = Fixture::new();
    f.open();
    let before = f
        .book
        .fold_period(&cap(&["read"]), JAN)
        .unwrap()
        .unwrap()
        .cells;
    let members = [
        f.proposal("group-sale", day(1, 15), "1000", "4000", f.usd, 500),
        f.proposal("group-cost", day(1, 15), "6000", "1000", f.usd, 120),
    ]
    .into_iter()
    .map(|proposal| fa_intents::PostIntent::new(proposal, Vec::new()).unwrap())
    .collect();
    let batch = fa_intents::PostBatch::new(b"atomic-sale".to_vec(), members).unwrap();
    let run = f
        .book
        .run_batch_in_scenario(cap(&["post"]), NAME, batch.clone())
        .unwrap()
        .unwrap();
    assert_eq!(run.ordinal, 1);
    assert_eq!(run.rehearsed.len(), 2);
    assert!(!run.recorded.already_recorded);
    assert_eq!(
        f.book
            .fold_period(&cap(&["read"]), JAN)
            .unwrap()
            .unwrap()
            .cells,
        before
    );
    let view = f
        .book
        .scenario(&cap(&["read"]), NAME)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(view.intents.len(), 2);
    assert!(view.intents.iter().all(|member| {
        member.record == run.recorded.control_entry
            && member.recorded_at == run.recorded.recorded_at
    }));
    assert_eq!(
        view.intents[0].intent.proposal().idempotency_key,
        b"group-sale"
    );
    assert_eq!(
        view.intents[1].intent.proposal().idempotency_key,
        b"group-cost"
    );
    let certified = f.certify(false);
    assert_eq!(
        certified.certificate.intents(),
        &[run.recorded.control_entry, run.recorded.control_entry]
    );
    let expected = question(&certified.report);
    f.plan("later-scenario-sale", day(1, 16), "1000", "4000", f.usd, 99);
    f.post("later-trunk-sale", day(1, 16), "1000", "4000", 999);
    let head = f.book.head(&cap(&["read"])).unwrap().unwrap();
    let retry = f
        .book
        .run_batch_in_scenario(cap(&["post"]), NAME, batch)
        .unwrap()
        .unwrap();
    assert!(retry.recorded.already_recorded);
    assert!(retry.rehearsed.is_empty());
    assert_eq!(retry.ordinal, 1);
    assert_eq!(retry.recorded.control_entry, run.recorded.control_entry);
    assert_eq!(f.book.head(&cap(&["read"])).unwrap().unwrap(), head);
    let replayed = f
        .book
        .replay_scenario_diff(PRINCIPAL, &cap(&["read"]), &certified.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(
        output_bytes(&replayed).unwrap(),
        certified.certificate.output()
    );
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    drop(f);
    let verified = verify(&produced, key, &expected, certified.certificate.digest());
    assert_eq!(verified.output, certified.certificate.output());
    assert_eq!(verified.checked_intents, 2);
    assert_eq!(verified.planner_declarations.len(), 2);
    assert!(verified.planner_declarations.iter().all(|declaration| {
        declaration.plan_record == run.recorded.control_entry.0
            && declaration.recorded_at == run.recorded.recorded_at.0
    }));
    let cash = verified.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!(
        (
            cash.trunk_debits,
            cash.trunk_credits,
            cash.scenario_debits,
            cash.scenario_credits,
            cash.delta,
        ),
        (1000, 200, 1500, 320, 380)
    );
    assert_eq!(verified.historical_admission, "not_judged");
    assert_eq!(verified.native_marker_membership, "not_judged");
}

#[test]
fn portable_scenario_prefix_cannot_split_repeat_or_reorder_an_atomic_record() {
    let mut f = Fixture::new();
    f.open();
    let members = [
        f.proposal("group-sale", day(1, 12), "1000", "4000", f.usd, 30),
        f.proposal("group-cost", day(1, 13), "6000", "1000", f.usd, 7),
    ]
    .into_iter()
    .map(|proposal| fa_intents::PostIntent::new(proposal, Vec::new()).unwrap())
    .collect();
    f.book
        .run_batch_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostBatch::new(b"atomic-prefix".to_vec(), members).unwrap(),
        )
        .unwrap()
        .unwrap();
    f.plan("later-singleton", day(1, 14), "1000", "4000", f.usd, 11);
    let certified = f.certify(true);
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    let expected = question(&certified.report);
    assert_eq!(
        verify(&produced, key, &expected, certified.certificate.digest()).checked_intents,
        3
    );
    let mut partial = certified.certificate.clone();
    partial.intents.truncate(1);
    partial.digest = domain_digest(DIGEST_DOMAIN, &[&partial.body().unwrap()]);
    assert!(
        f.book
            .replay_scenario_diff(PRINCIPAL, &cap(&["read"]), &partial)
            .unwrap()
            .is_err()
    );
    assert!(
        f.book
            .produce_scenario_math_bundle(PRINCIPAL, &cap(&["read", "produce"]), None, &partial,)
            .unwrap()
            .is_err()
    );
    drop(f);
    let reject = |body: &Parts, pin: &[u8; 32]| {
        // Select the attacker's new certificate and question deliberately:
        // authenticated journal grouping, not only input pinning, must reject.
        let certificate = ScenarioDiffCertificate::decode(&body.certificate).unwrap();
        let mut selected = expected.clone();
        selected.intents = certificate.intents.len() as u64;
        let ids: Vec<[u8; 16]> = certificate
            .intents
            .iter()
            .map(|record| record.0.to_le_bytes())
            .collect();
        let refs: Vec<&[u8]> = ids.iter().map(<[u8; 16]>::as_slice).collect();
        selected.intents_digest = domain_digest(b"fa:scenario-intents:v1", &refs);
        verify_scenario_math_expected(&body.bundle(), &[key], None, None, &selected, Some(pin))
            .unwrap_err()
    };
    let mut split = parts(&produced.bundle.bytes);
    let pin = split.reseal(|certificate| certificate.intents.truncate(1));
    assert_eq!(reject(&split, &pin).predicate, "scenario_intents");
    let mut omitted = parts(&produced.bundle.bytes);
    let pin = omitted.reseal(|certificate| {
        certificate.intents.remove(1);
    });
    assert_eq!(reject(&omitted, &pin).predicate, "scenario_intents");
    let mut repeated = parts(&produced.bundle.bytes);
    let pin = repeated.reseal(|certificate| {
        certificate.intents.insert(0, certificate.intents[0]);
    });
    assert_eq!(reject(&repeated, &pin).predicate, "scenario_intents");
    let mut reordered = parts(&produced.bundle.bytes);
    let pin = reordered.reseal(|certificate| certificate.intents.rotate_right(1));
    assert_eq!(reject(&reordered, &pin).predicate, "scenario_intents");
    let mut repeated_singleton = parts(&produced.bundle.bytes);
    let pin = repeated_singleton.reseal(|certificate| {
        certificate.intents.push(certificate.intents[2]);
    });
    assert_eq!(
        reject(&repeated_singleton, &pin).predicate,
        "scenario_intents"
    );
}

struct Parts {
    certificate: Vec<u8>,
    trunk: Vec<u8>,
    map: Vec<u8>,
    documents: Vec<ScenarioDocument>,
}
fn parts(bundle: &[u8]) -> Parts {
    let mut r = Reader::new(bundle);
    assert_eq!(
        r.bytes(64, "format").unwrap(),
        fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT
    );
    assert_eq!(
        r.str(64, "method").unwrap(),
        fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_METHOD
    );
    let certificate = r.bytes(64 * 1024 * 1024, "certificate").unwrap().to_vec();
    let trunk = r.bytes(64 * 1024 * 1024, "trunk").unwrap().to_vec();
    let map = r.bytes(64 * 1024 * 1024, "map").unwrap().to_vec();
    let documents = r
        .list(65_536, "documents", |r| {
            Ok(ScenarioDocument {
                oid: Oid(r.fixed("oid")?),
                kind: r.u8("kind")?,
                bytes: r.bytes(64 * 1024 * 1024, "bytes")?.to_vec(),
            })
        })
        .unwrap();
    r.finish().unwrap();
    Parts {
        certificate,
        trunk,
        map,
        documents,
    }
}
impl Parts {
    fn bundle(&self) -> Vec<u8> {
        assemble(&self.certificate, &self.trunk, &self.map, &self.documents)
            .unwrap()
            .bytes
    }
    fn reseal(&mut self, mutate: impl FnOnce(&mut ScenarioDiffCertificate)) -> [u8; 32] {
        let mut certificate = ScenarioDiffCertificate::decode(&self.certificate).unwrap();
        mutate(&mut certificate);
        certificate.digest = domain_digest(DIGEST_DOMAIN, &[&certificate.body().unwrap()]);
        self.certificate = certificate.canonical_bytes().unwrap();
        certificate.digest
    }
}

#[test]
fn resealed_scenario_cannot_change_order_omit_a_plan_or_forge_output_and_documents() {
    let mut f = Fixture::new();
    f.open();
    f.plan("first", day(1, 12), "1000", "4000", f.usd, 30);
    f.plan("second", day(1, 13), "6000", "1000", f.usd, 7);
    f.plan("third", day(1, 14), "1000", "4000", f.usd, 11);
    let certified = f.certify(true);
    let expected = question(&certified.report);
    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    let intent = f.book.scenario_internal(NAME).unwrap().unwrap().intents[0]
        .intent
        .canonical_bytes()
        .unwrap();
    drop(f);
    assert_eq!(
        verify(&produced, key, &expected, certified.certificate.digest()).checked_intents,
        3
    );
    let reject = |body: &Parts, pin: &[u8; 32]| {
        // Deliberately choose the forged certificate and question here, so
        // these negatives exercise journal/semantic replay beyond pin checks.
        let certificate = ScenarioDiffCertificate::decode(&body.certificate).unwrap();
        let mut selected = expected.clone();
        selected.intents = certificate.intents.len() as u64;
        let records: Vec<[u8; 16]> = certificate
            .intents
            .iter()
            .map(|record| record.0.to_le_bytes())
            .collect();
        let parts: Vec<&[u8]> = records.iter().map(<[u8; 16]>::as_slice).collect();
        selected.intents_digest = domain_digest(b"fa:scenario-intents:v1", &parts);
        verify_scenario_math_expected(&body.bundle(), &[key], None, None, &selected, Some(pin))
            .unwrap_err()
    };
    let mut forged = parts(&produced.bundle.bytes);
    let pin = forged.reseal(|certificate| certificate.intents.swap(0, 1));
    assert_eq!(reject(&forged, &pin).predicate, "scenario_intents");
    let mut forged = parts(&produced.bundle.bytes);
    let pin = forged.reseal(|certificate| {
        certificate.intents.remove(1);
    });
    assert_eq!(reject(&forged, &pin).predicate, "scenario_intents");
    let mut forged = parts(&produced.bundle.bytes);
    let pin = forged.reseal(|certificate| {
        let last = certificate.output.len() - 1;
        certificate.output[last] ^= 1;
    });
    assert_eq!(reject(&forged, &pin).predicate, "scenario_recomputation");
    let mut forged = parts(&produced.bundle.bytes);
    let pin = forged.reseal(|certificate| certificate.seq_map_digest = [0; 32]);
    assert_eq!(reject(&forged, &pin).predicate, "scenario_seq_map");
    let mut forged = parts(&produced.bundle.bytes);
    forged.documents[0].bytes[0] ^= 1;
    assert_eq!(
        reject(&forged, certified.certificate.digest()).predicate,
        "scenario_documents"
    );
    let mut forged = parts(&produced.bundle.bytes);
    forged.documents[0].kind ^= 1;
    assert_eq!(
        reject(&forged, certified.certificate.digest()).predicate,
        "scenario_documents"
    );
    let mut forged = parts(&produced.bundle.bytes);
    forged.documents.pop();
    assert_eq!(
        reject(&forged, certified.certificate.digest()).predicate,
        "scenario_documents"
    );
    let mut forged = parts(&produced.bundle.bytes);
    let at = forged
        .trunk
        .windows(intent.len())
        .position(|bytes| bytes == intent)
        .unwrap();
    forged.trunk[at + intent.len() - 1] ^= 1;
    assert_eq!(
        reject(&forged, certified.certificate.digest()).predicate,
        "record_derivation"
    );
    let mut wrong = expected.clone();
    wrong.activity = false;
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &wrong,
            Some(certified.certificate.digest())
        )
        .unwrap_err()
        .predicate,
        "scenario_request"
    );
    let mut wrong = expected.clone();
    wrong.from = Some(day(1, 11).0);
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &wrong,
            Some(certified.certificate.digest())
        )
        .unwrap_err()
        .predicate,
        "scenario_request"
    );
    let mut wrong = expected;
    wrong.method = "unrestricted-native-replay:v1".into();
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &wrong,
            Some(certified.certificate.digest())
        )
        .unwrap_err()
        .predicate,
        "scenario_request"
    );
}

/// A but-for sale in a month the ledger had closed (`fa-r8zg.39`). The rule
/// and the recorded states stand under the signature. The verifier replays
/// both, and refuses a question or a certificate that is silent about them.
#[test]
fn the_declared_period_rule_is_signed_and_checked_offline() {
    let mut f = Fixture::new();
    for (period, to, key) in [
        (JAN, PeriodTransition::Close, b"close-jan".as_slice()),
        (
            "FY2026-P02",
            PeriodTransition::SoftClose,
            b"soft-close-feb".as_slice(),
        ),
    ] {
        f.book
            .transition_period(period, to, PRINCIPAL, 1, key, &cap(&["close"]))
            .unwrap()
            .unwrap();
    }
    f.open_as(NAME, ScenarioPeriodRule::OpenForScenario);
    f.plan("performed", day(1, 20), "1000", "4000", f.usd, 250);
    // Two entries of one intent, in the soft-closed month.
    let members = [
        f.proposal("continued", day(2, 3), "1000", "4000", f.usd, 40),
        f.proposal("its-cost", day(2, 3), "6000", "1000", f.usd, 15),
    ]
    .into_iter()
    .map(|proposal| fa_intents::PostIntent::new(proposal, Vec::new()).unwrap())
    .collect();
    f.book
        .run_batch_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostBatch::new(b"february".to_vec(), members).unwrap(),
        )
        .unwrap()
        .unwrap();
    // The rule opens what was closed, never a month nobody has opened yet.
    let early = f.proposal("too-early", day(3, 3), "1000", "4000", f.usd, 5);
    let refused = f
        .book
        .run_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostIntent::new(early, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-010", "{refused:?}");

    let certified = f.certify(false);
    let expected = question(&certified.report);
    assert_eq!(expected.period_rule(), "open-for-scenario");
    let notice = certified.report.period_rule_notice().unwrap();
    let movement = f.certify(true);
    // A second scenario of the same book keeps the recorded states.
    f.open_as("kept", ScenarioPeriodRule::AsRecorded);
    let kept = f.certify_named("kept", false);
    let asked_kept = question(&kept.report);
    assert_eq!(asked_kept.period_rule(), "as-recorded");
    // What the ledger does with its periods after the fork is not reported.
    f.book
        .transition_period(
            "FY2026-P02",
            PeriodTransition::Close,
            PRINCIPAL,
            1,
            b"close-feb",
            &cap(&["close"]),
        )
        .unwrap()
        .unwrap();
    let produced = f.produce(&certified.certificate);
    let produced_movement = f.produce(&movement.certificate);
    let produced_kept = f.produce(&kept.certificate);
    let key = f.book.checkpoint_public_key();
    drop(f);

    let verified = verify(&produced, key, &expected, certified.certificate.digest());
    assert_eq!(verified.output, output_bytes(&certified.report).unwrap());
    assert_eq!(verified.period_rule_notice().unwrap(), notice);
    assert!(
        notice.starts_with("Periods from 2026-01-10 are treated as open in this scenario"),
        "{notice}"
    );
    assert_eq!(
        verified.recorded_period_states[..3],
        [
            (JAN.to_string(), "Closed"),
            ("FY2026-P02".to_string(), "SoftClosed"),
            ("FY2026-P03".to_string(), "Future"),
        ]
    );
    let planned_into: Vec<_> = verified
        .planner_declarations
        .iter()
        .map(|declaration| declaration.fork_period_state)
        .collect();
    assert_eq!(planned_into, ["Closed", "SoftClosed", "SoftClosed"]);
    let moved = verify(
        &produced_movement,
        key,
        &question(&movement.report),
        movement.certificate.digest(),
    );
    assert_eq!(
        moved.recorded_period_states,
        verified.recorded_period_states
    );
    for report in [&verified, &moved] {
        let changed: Vec<_> = report
            .rows
            .iter()
            .map(|row| (row.code.as_str(), row.delta))
            .collect();
        assert_eq!(changed, [("1000", 250), ("4000", -250)]);
    }
    let plain = verify(&produced_kept, key, &asked_kept, kept.certificate.digest());
    assert_eq!(plain.period_rule_notice(), None);
    assert!(plain.recorded_period_states.is_empty());

    // The recipient's question must name the rule the scenario was run under.
    let refuse = |bundle: &ProducedBundle, asked: &ScenarioExpectation, pin: &[u8; 32]| {
        verify_scenario_math_expected(
            &bundle.bundle.bytes,
            &[key],
            None,
            Some(&bundle.receipt),
            asked,
            Some(pin),
        )
        .unwrap_err()
    };
    let mut silent = expected.clone();
    silent.periods_opened = false;
    let error = refuse(&produced, &silent, certified.certificate.digest());
    assert_eq!(error.predicate, "scenario_request");
    assert!(error.detail.contains("does not say so"), "{error}");
    let mut opened = asked_kept;
    opened.periods_opened = true;
    let error = refuse(&produced_kept, &opened, kept.certificate.digest());
    assert_eq!(error.predicate, "scenario_request");
    assert!(
        error.detail.contains("keeps their recorded states"),
        "{error}"
    );

    // Nor can a new seal change a recorded state or drop the rule.
    let forge = |output: Vec<u8>| {
        let mut forged = parts(&produced.bundle.bytes);
        let pin = forged.reseal(|certificate| certificate.output = output);
        verify_scenario_math_expected(&forged.bundle(), &[key], None, None, &expected, Some(&pin))
            .unwrap_err()
            .predicate
    };
    let mut relabelled = verified.output.clone();
    let at = relabelled
        .windows(6)
        .position(|bytes| bytes == b"Closed")
        .unwrap();
    relabelled[at..at + 6].copy_from_slice(b"Locked");
    assert_eq!(forge(relabelled), "scenario_recomputation");
    let mut dropped = certified.report.clone();
    dropped.period_rule = ScenarioPeriodRule::AsRecorded;
    dropped.recorded_period_states.clear();
    assert_eq!(
        forge(output_bytes(&dropped).unwrap()),
        "scenario_recomputation"
    );
}

#[test]
fn empty_and_outside_period_diffs_still_require_open_assumptions_and_complete_fork() {
    let mut f = Fixture::new();
    f.open();
    let empty = f.certify(false);
    assert!(empty.report.rows.is_empty());
    let expected = question(&empty.report);
    let produced = f.produce(&empty.certificate);
    let key = f.book.checkpoint_public_key();
    let verified = verify(&produced, key, &expected, empty.certificate.digest());
    assert!(verified.rows.is_empty());
    assert_eq!(
        (verified.checked_intents, verified.checked_documents),
        (0, 1)
    );
    assert!(verified.checked_records > 0);
    let mut omitted = parts(&produced.bundle.bytes);
    omitted.documents.clear();
    assert_eq!(
        verify_scenario_math_expected(
            &omitted.bundle(),
            &[key],
            None,
            None,
            &expected,
            Some(empty.certificate.digest())
        )
        .unwrap_err()
        .predicate,
        "scenario_documents"
    );
    f.plan("later-period-only", day(2, 5), "1000", "4000", f.usd, 44);
    let later_stock = f.certify(false);
    let later_stock_question = question(&later_stock.report);
    let outside = f.certify(true);
    let later_question = question(&outside.report);
    let earlier_question = question(&empty.report);
    assert!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &earlier_question,
            None,
        )
        .is_ok()
    );
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &later_stock_question,
            None,
        )
        .unwrap_err()
        .predicate,
        "scenario_request"
    );
    let mut wrong_digest = earlier_question;
    wrong_digest.intents_digest[0] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            Some(&produced.receipt),
            &wrong_digest,
            None,
        )
        .unwrap_err()
        .predicate,
        "scenario_request"
    );
    let produced = f.produce(&outside.certificate);
    let verified = verify(
        &produced,
        key,
        &later_question,
        outside.certificate.digest(),
    );
    assert_eq!(verified.checked_intents, 1);
    assert!(verified.rows.is_empty());
    assert_eq!(verified.checked_documents, 2);
    assert_eq!(
        f.book
            .replay_scenario_diff(PRINCIPAL, &cap(&["read"]), &empty.certificate)
            .unwrap()
            .unwrap(),
        empty.report
    );
}

#[test]
fn offsetting_assumptions_keep_changed_gross_columns_even_when_net_delta_is_zero() {
    let mut f = Fixture::new();
    f.open();
    f.plan("sale", day(1, 12), "1000", "4000", f.usd, 80);
    f.plan("refund", day(1, 13), "4000", "1000", f.usd, 80);
    let certified = f.certify(false);
    let produced = f.produce(&certified.certificate);
    let replay = verify(
        &produced,
        f.book.checkpoint_public_key(),
        &question(&certified.report),
        certified.certificate.digest(),
    );
    assert_eq!(replay.rows.len(), 2);
    assert!(replay.rows.iter().all(|row| row.delta == 0));
    let cash = replay.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!(
        (
            cash.trunk_debits,
            cash.trunk_credits,
            cash.scenario_debits,
            cash.scenario_credits
        ),
        (1000, 200, 1080, 280)
    );
    let revenue = replay.rows.iter().find(|row| row.code == "4000").unwrap();
    assert_eq!(
        (
            revenue.trunk_debits,
            revenue.trunk_credits,
            revenue.scenario_debits,
            revenue.scenario_credits
        ),
        (0, 1000, 80, 1080)
    );
}

#[test]
fn unsupported_assumption_version_and_missing_checkpoint_plan_coverage_refuse() {
    let mut f = Fixture::new();
    f.open();
    f.book
        .checkpoint(PRINCIPAL, &cap(&["read", "produce", "witness"]))
        .unwrap()
        .unwrap();
    f.plan("after-checkpoint", day(1, 12), "1000", "4000", f.usd, 13);
    let certified = f.certify(false);
    let refusal = f
        .book
        .produce_scenario_math_bundle(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &certified.certificate,
        )
        .unwrap()
        .unwrap_err();
    assert!(refusal.message.contains("checkpoint omits"), "{refusal:?}");
    let mut newer = f.proposal("newer-schema", day(1, 13), "1000", "4000", f.usd, 9);
    newer.schema_minor = 2;
    f.book
        .run_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostIntent::new(newer, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();
    let unsupported = f.certify(false);
    let refusal = f
        .book
        .produce_scenario_math_bundle(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &unsupported.certificate,
        )
        .unwrap()
        .unwrap_err();
    assert!(
        refusal.message.contains("outside native-original-additive"),
        "{refusal:?}"
    );
    f.book
        .checkpoint(PRINCIPAL, &cap(&["read", "produce", "witness"]))
        .unwrap()
        .unwrap();
    let trunk = f
        .book
        .produce_report_bundle(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            unsupported.certificate.trunk(),
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let materialized = f
        .book
        .materialize_scenario(&cap(&["read"]), NAME)
        .unwrap()
        .unwrap();
    let mut documents = vec![&f.evidence, &f.assumption]
        .into_iter()
        .map(|document| ScenarioDocument {
            oid: document.oid(),
            kind: document.kind,
            bytes: document.bytes.clone(),
        })
        .collect::<Vec<_>>();
    documents.sort_by_key(|document| document.oid);
    let bundle = assemble(
        &unsupported.certificate.canonical_bytes().unwrap(),
        &trunk.bundle.bytes,
        &materialized.map.canonical_bytes().unwrap(),
        &documents,
    )
    .unwrap();
    assert_eq!(
        verify_scenario_math_expected(
            &bundle.bytes,
            &[f.book.checkpoint_public_key()],
            None,
            None,
            &question(&unsupported.report),
            Some(unsupported.certificate.digest())
        )
        .unwrap_err()
        .predicate,
        "scenario_profile"
    );
}

struct DimensionedParts {
    certificate: Vec<u8>,
    trunk: Vec<u8>,
    map: Vec<u8>,
    documents: Vec<ScenarioDocument>,
    dimension_history: Vec<u8>,
}

fn dimensioned_parts(bundle: &[u8]) -> DimensionedParts {
    let mut r = Reader::new(bundle);
    assert_eq!(
        r.bytes(64, "format").unwrap(),
        fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT
    );
    assert_eq!(
        r.str(64, "method").unwrap(),
        fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
    );
    let certificate = r.bytes(64 * 1024 * 1024, "certificate").unwrap().to_vec();
    let trunk = r.bytes(64 * 1024 * 1024, "trunk").unwrap().to_vec();
    let map = r.bytes(64 * 1024 * 1024, "map").unwrap().to_vec();
    let documents = r
        .list(65_536, "documents", |r| {
            Ok(ScenarioDocument {
                oid: Oid(r.fixed("oid")?),
                kind: r.u8("kind")?,
                bytes: r.bytes(64 * 1024 * 1024, "bytes")?.to_vec(),
            })
        })
        .unwrap();
    let dimension_history = r
        .bytes(64 * 1024 * 1024, "dimension_history")
        .unwrap()
        .to_vec();
    r.finish().unwrap();
    DimensionedParts {
        certificate,
        trunk,
        map,
        documents,
        dimension_history,
    }
}

impl DimensionedParts {
    fn bundle(&self) -> Vec<u8> {
        fa_notary::scenario::assemble_dimensioned(
            &self.certificate,
            &self.trunk,
            &self.map,
            &self.documents,
            &self.dimension_history,
        )
        .unwrap()
        .bytes
    }
}

#[test]
fn portable_scenario_dimensioned_native_diff_rejects_wrong_dimension_history() {
    let mut f = Fixture::new();
    let schema_cap = cap(&["schema_change"]);
    let add_dim = |book: &mut Book,
                   dimension: &str,
                   code: &str,
                   name: &str,
                   parent: Option<&str>,
                   valid_from: Option<DateDay>,
                   valid_to: Option<DateDay>,
                   key: &str| {
        book.create_dimension_value(
            &crate::dimension::DimensionValueSpec {
                dimension: dimension.into(),
                code: code.into(),
                name: name.into(),
                parent: parent.map(str::to_string),
                valid_from,
                valid_to,
            },
            PRINCIPAL,
            key.as_bytes(),
            &schema_cap,
        )
        .unwrap()
        .unwrap()
        .value
        .vid
    };
    let ops_vid = add_dim(
        &mut f.book,
        "cost_center",
        "OPS",
        "Operations",
        None,
        None,
        None,
        "dim-ops",
    );
    let east_vid = add_dim(
        &mut f.book,
        "cost_center",
        "OPS-EAST",
        "East Operations",
        Some("OPS"),
        Some(day(1, 1)),
        Some(day(2, 1)),
        "dim-east",
    );
    let legacy_vid = add_dim(
        &mut f.book,
        "cost_center",
        "OPS-LEGACY",
        "Legacy Operations",
        Some("OPS"),
        Some(day(1, 1)),
        None,
        "dim-legacy",
    );
    let alpha_vid = add_dim(
        &mut f.book,
        "project",
        "ALPHA",
        "Project Alpha",
        None,
        None,
        None,
        "dim-alpha",
    );
    let _beta_vid = add_dim(
        &mut f.book,
        "project",
        "BETA",
        "Project Beta",
        None,
        None,
        None,
        "dim-beta",
    );
    f.book
        .close_dimension_value(
            &crate::dimension::DimensionCloseSpec {
                dimension: "cost_center".into(),
                code: "OPS-LEGACY".into(),
                closed_on: day(1, 10),
            },
            PRINCIPAL,
            b"close-legacy",
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    f.book
        .record_dimension_requirement(
            &crate::dimension::DimensionRequirementSpec {
                dimension: "cost_center".into(),
                account: account_vid(BOOK, "4000"),
                required: true,
            },
            PRINCIPAL,
            b"req-rev-cc",
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    f.book
        .record_dimension_constraint(
            &crate::dimension::DimensionConstraintSpec {
                dimension: "cost_center".into(),
                account: account_vid(BOOK, "4000"),
                allowed: Some(vec!["OPS".into(), "OPS-EAST".into()]),
                forbidden: vec!["OPS-LEGACY".into()],
            },
            PRINCIPAL,
            b"constrain-rev-cc",
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    let party_name = f.book.seal_text("Acme Customer").unwrap();
    f.book
        .create_party(
            &fa_model::PartySpec {
                code: "ACME".into(),
                kind: fa_model::PartyKind::Customer,
                name: party_name,
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            PRINCIPAL,
            day(1, 1),
            b"party-acme",
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    let acme_vid = fa_model::party_value_vid(BOOK, "ACME");

    // Post a dimensioned trunk entry before the fork so prefix associations are
    // non-empty and independently verified at fork_at.
    let mut trunk_dim = f.proposal("trunk-dim", day(1, 8), "1000", "4000", f.usd, 250);
    trunk_dim.legs[0].dimension_set = vec![(2, ops_vid), (fa_model::PARTY_DIMENSION, acme_vid)];
    trunk_dim.legs[1].dimension_set = vec![(2, ops_vid), (4, alpha_vid)];
    f.book
        .post(PostRequest {
            proposal: trunk_dim,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: cap(&["post"]),
        })
        .unwrap()
        .unwrap();

    // Fork at current head (before any post-fork dimension mutations).
    f.open();

    // Plan 1: dimensioned across registered kinds (cost_center, project) + party.
    let mut plan1 = f.proposal("dim-plan-1", day(1, 15), "1000", "4000", f.usd, 500);
    plan1.legs[0].dimension_set = vec![(2, east_vid), (fa_model::PARTY_DIMENSION, acme_vid)];
    plan1.legs[1].dimension_set = vec![(2, east_vid), (4, alpha_vid)];
    f.book
        .run_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostIntent::new(plan1, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();

    // Plan 2: dimensioned debit leg, dimensionless credit leg.
    let mut plan2 = f.proposal("dim-plan-2", day(1, 16), "6000", "1000", f.usd, 120);
    plan2.legs[0].dimension_set = vec![(2, ops_vid)];
    f.book
        .run_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostIntent::new(plan2, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();

    let certified = f.certify(false);
    let question_bytes = f
        .book
        .scenario_math_request_for_diff(&cap(&["read"]), &certified.report)
        .unwrap()
        .unwrap();
    let expected = ScenarioExpectation::decode(&question_bytes).unwrap();
    assert_eq!(
        expected.method,
        crate::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
    );
    assert_eq!(expected.encode().unwrap(), question_bytes);

    // Mutate trunk dimension history AFTER the fork (before checkpoint): add a
    // post-fork cost center and close OPS-EAST on Jan 12 (trunk never tagged
    // OPS-EAST, so trunk close succeeds). Neither change may leak into the
    // historical fork's verified dimension history.
    let _post_fork_vid = add_dim(
        &mut f.book,
        "cost_center",
        "POST-FORK",
        "Post-Fork Cost Center",
        None,
        None,
        None,
        "dim-post-fork",
    );
    f.book
        .close_dimension_value(
            &crate::dimension::DimensionCloseSpec {
                dimension: "cost_center".into(),
                code: "OPS-EAST".into(),
                closed_on: day(1, 12),
            },
            PRINCIPAL,
            b"close-east-after-fork",
            &schema_cap,
        )
        .unwrap()
        .unwrap();

    // Also add a later trunk posting and later scenario Plan after certification.
    let mut later_trunk = f.proposal("later-trunk", day(1, 18), "1000", "4000", f.usd, 777);
    later_trunk.legs[1].dimension_set = vec![(2, ops_vid)];
    f.book
        .post(PostRequest {
            proposal: later_trunk,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: cap(&["post"]),
        })
        .unwrap()
        .unwrap();
    let mut later_plan = f.proposal("later-plan", day(1, 19), "6000", "1000", f.usd, 9);
    later_plan.legs[0].dimension_set = vec![(2, ops_vid)];
    f.book
        .run_in_scenario(
            cap(&["post"]),
            NAME,
            fa_intents::PostIntent::new(later_plan, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();

    let produced = f.produce(&certified.certificate);
    let key = f.book.checkpoint_public_key();
    let usd = f.usd.0;
    let plan_records: Vec<u128> = certified
        .certificate
        .intents()
        .iter()
        .map(|v| v.0)
        .collect();
    drop(f);

    // Positive offline verification with zero access to producer book.
    let replay = verify(&produced, key, &expected, certified.certificate.digest());
    assert_eq!(
        replay.method,
        crate::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
    );
    assert_eq!(replay.output, certified.certificate.output());
    assert_eq!(replay.checked_intents, 2);
    assert_eq!(replay.checked_documents, 2);
    assert!(replay.dimension_history_digest.is_some());
    // 5 pre-fork registered values (OPS, OPS-EAST, OPS-LEGACY, ALPHA, BETA) + 1 party (ACME) = 6;
    // POST-FORK is strictly excluded because it was declared after fork_at.
    assert_eq!(replay.checked_dimension_values, 6);
    // The single dimensioned trunk posting had 2 tagged legs.
    assert_eq!(replay.checked_prefix_dimension_associations, 2);
    // Plan 1 had 2 tagged legs + Plan 2 had 1 tagged leg = 3 verified Plan leg coordinates.
    assert_eq!(replay.plan_dimensions.len(), 3);
    assert_eq!(replay.plan_dimensions[0].plan_record, plan_records[0]);
    assert_eq!(replay.plan_dimensions[0].leg_ordinal, 0);
    assert_eq!(replay.plan_dimensions[0].account_code, "1000");
    assert_eq!(
        replay.plan_dimensions[0]
            .dimensions
            .iter()
            .map(|t| (
                t.dimension_id,
                t.dimension_code.as_str(),
                t.value_vid,
                t.value_code.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            (2, "cost_center", east_vid.0, "OPS-EAST"),
            (12, "party", acme_vid.0, "ACME"),
        ]
    );
    assert_eq!(replay.plan_dimensions[1].plan_record, plan_records[0]);
    assert_eq!(replay.plan_dimensions[1].leg_ordinal, 1);
    assert_eq!(replay.plan_dimensions[1].account_code, "4000");
    assert_eq!(
        replay.plan_dimensions[1]
            .dimensions
            .iter()
            .map(|t| (
                t.dimension_id,
                t.dimension_code.as_str(),
                t.value_vid,
                t.value_code.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            (2, "cost_center", east_vid.0, "OPS-EAST"),
            (4, "project", alpha_vid.0, "ALPHA"),
        ]
    );
    assert_eq!(replay.plan_dimensions[2].plan_record, plan_records[1]);
    assert_eq!(replay.plan_dimensions[2].leg_ordinal, 0);
    assert_eq!(replay.plan_dimensions[2].account_code, "6000");
    assert_eq!(
        replay.plan_dimensions[2]
            .dimensions
            .iter()
            .map(|t| (
                t.dimension_id,
                t.dimension_code.as_str(),
                t.value_vid,
                t.value_code.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(2, "cost_center", ops_vid.0, "OPS")]
    );
    let cash = replay
        .rows
        .iter()
        .find(|row| row.code == "1000" && row.unit == usd)
        .unwrap();
    assert_eq!(
        (
            cash.trunk_debits,
            cash.trunk_credits,
            cash.scenario_debits,
            cash.scenario_credits,
            cash.delta
        ),
        (1250, 200, 1750, 320, 380)
    );
    assert_eq!(replay.scope, "conditional_additive_scenario_math");
    assert_eq!(replay.historical_admission, "not_judged");
    assert_eq!(replay.native_marker_membership, "not_judged");

    // Negative 1: v1 request against dimensioned bundle is refused (method mismatch).
    let v1_question = question(&certified.report);
    assert_eq!(v1_question.method, crate::NATIVE_ORIGINAL_ADDITIVE_METHOD);
    assert_eq!(
        verify_scenario_math_expected(
            &produced.bundle.bytes,
            &[key],
            None,
            None,
            &v1_question,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_profile"
    );

    // Negative 2: forcing a dimensioned scenario through v1 wire assembly is
    // still refused by v1 verification (preserves v1 dimensionless boundary).
    let parsed = dimensioned_parts(&produced.bundle.bytes);
    let forced_v1 = assemble(
        &parsed.certificate,
        &parsed.trunk,
        &parsed.map,
        &parsed.documents,
    )
    .unwrap();
    assert_eq!(
        verify_scenario_math_expected(
            &forced_v1.bytes,
            &[key],
            None,
            None,
            &v1_question,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_profile"
    );

    // Negative 3: missing dimension_history section in dimensioned bundle is refused.
    let mut missing_history = fa_model::Writer::new();
    missing_history
        .bytes(fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT)
        .str(fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD)
        .bytes(&parsed.certificate)
        .bytes(&parsed.trunk)
        .bytes(&parsed.map)
        .list(&parsed.documents, |w, doc| {
            w.fixed(&doc.oid.0).u8(doc.kind).bytes(&doc.bytes);
        });
    assert_eq!(
        verify_scenario_math_expected(
            &missing_history.finish().unwrap(),
            &[key],
            None,
            None,
            &expected,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_dimension_history"
    );

    // Negative 4: substituted / mutated dimension history (wrong VID, wrong
    // window, or altered prefix/plan association) is refused.
    let mut mutated_vid = dimensioned_parts(&produced.bundle.bytes);
    let target_vid = east_vid.0.to_le_bytes();
    let replacement_vid = legacy_vid.0.to_le_bytes();
    let pos = mutated_vid
        .dimension_history
        .windows(16)
        .rposition(|w| w == target_vid)
        .expect("east_vid appears in plan associations");
    mutated_vid.dimension_history[pos..pos + 16].copy_from_slice(&replacement_vid);
    assert_eq!(
        verify_scenario_math_expected(
            &mutated_vid.bundle(),
            &[key],
            None,
            None,
            &expected,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_dimension_history"
    );

    // Negative 5: altered header / empty dimension history is refused.
    let mut bad_header = dimensioned_parts(&produced.bundle.bytes);
    bad_header.dimension_history[0] ^= 1;
    let mut bad_bundle = fa_model::Writer::new();
    bad_bundle
        .bytes(fa_notary::scenario::SCENARIO_MATH_BUNDLE_FORMAT)
        .str(fa_notary::scenario::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD)
        .bytes(&bad_header.certificate)
        .bytes(&bad_header.trunk)
        .bytes(&bad_header.map)
        .list(&bad_header.documents, |w, doc| {
            w.fixed(&doc.oid.0).u8(doc.kind).bytes(&doc.bytes);
        })
        .bytes(&bad_header.dimension_history);
    assert_eq!(
        verify_scenario_math_expected(
            &bad_bundle.finish().unwrap(),
            &[key],
            None,
            None,
            &expected,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_dimension_history"
    );

    // Negative 6: substituted fork_at inside dimension history is refused.
    let mut wrong_fork = dimensioned_parts(&produced.bundle.bytes);
    let fork_offset = fa_notary::scenario::SCENARIO_DIMENSION_HISTORY_FORMAT.len() + 16;
    wrong_fork.dimension_history[fork_offset] ^= 1;
    assert_eq!(
        verify_scenario_math_expected(
            &wrong_fork.bundle(),
            &[key],
            None,
            None,
            &expected,
            Some(certified.certificate.digest()),
        )
        .unwrap_err()
        .predicate,
        "scenario_dimension_history"
    );
}

#[test]
fn legal_entity_dimensioned_scenario_refuses_until_genesis_spec_is_authenticated() {
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(0x6b),
        BookSpec {
            book_id: BOOK,
            name: "Multi-entity scenario refusal".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("scenario-math", 1, 0).unwrap(),
            time_zone_policy: None,
            entities: vec![
                fa_journal::LegalEntitySpec {
                    code: "US".into(),
                    name: "US Corp".into(),
                    functional_unit: usd,
                },
                fa_journal::LegalEntitySpec {
                    code: "EU".into(),
                    name: "EU GmbH".into(),
                    functional_unit: usd,
                },
            ],
            opening_date: None,
        },
        Entropy::deterministic(107),
    )
    .unwrap();
    let accounts: Vec<_> = [("1000", 1), ("4000", 4)]
        .into_iter()
        .map(|(code, kind)| AccountSpec {
            code: code.into(),
            name: format!("Account {code}"),
            account_type: kind,
            normal_balance: u8::from(kind == 4),
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        })
        .collect();
    book.install_chart(
        &accounts,
        PRINCIPAL,
        day(1, 1),
        b"chart",
        &cap(&["schema_change"]),
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, PRINCIPAL, &cap(&["schema_change"]))
        .unwrap()
        .unwrap();
    book.transition_period(
        JAN,
        PeriodTransition::Open,
        PRINCIPAL,
        1,
        b"jan",
        &cap(&["close"]),
    )
    .unwrap()
    .unwrap();
    let evidence = Document {
        book_id: BOOK,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"Multi-entity evidence".to_vec(),
    };
    book.add_document(&evidence).unwrap().unwrap();
    let us = fa_model::entity_value_vid(BOOK, "US");
    let mut legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(BOOK, "1000"),
            Amount::new(usd, 100),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(BOOK, "4000"),
            Amount::new(usd, 100),
        ),
    ];
    for leg in &mut legs {
        leg.dimension_set = vec![(fa_model::LEGAL_ENTITY_DIMENSION, us)];
    }
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: BOOK,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day(1, 15),
        document_date: None,
        description: book.seal_text("Entity plan").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"entity-plan".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x6b; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: vec![evidence.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    };
    book.open_scenario(
        cap(&["post"]),
        NAME,
        ScenarioFork {
            at: None,
            from: Some(day(1, 10)),
            assumptions: vec![evidence.oid()],
        },
        day(1, 10),
        "Entity scenario",
    )
    .unwrap()
    .unwrap();
    book.run_in_scenario(
        cap(&["post"]),
        NAME,
        fa_intents::PostIntent::new(proposal, Vec::new()).unwrap(),
    )
    .unwrap()
    .unwrap();
    let certified = book
        .certify_scenario_diff(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            NAME,
            &[JAN.to_string()],
            false,
        )
        .unwrap()
        .unwrap();
    book.checkpoint(PRINCIPAL, &cap(&["read", "produce", "witness"]))
        .unwrap()
        .unwrap();
    let refusal = book
        .produce_scenario_math_bundle(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            None,
            &certified.certificate,
        )
        .unwrap()
        .unwrap_err();
    assert!(
        refusal.message.contains("legal-entity dimensions"),
        "{refusal:?}"
    );
}
