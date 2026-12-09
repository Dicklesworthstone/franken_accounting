use super::super::{TraceContext, TraceEntryFacts};
use super::*;

fn term(id: &str, account: u128, amount: i128) -> Term {
    Term {
        id: id.into(),
        instrument: None,
        target: (account, 1, None),
        basis: 1,
        date_law: 1,
        from: 10,
        through: 10,
        amount,
        supersedes: None,
    }
}

fn encoded(terms: &[Term]) -> Vec<u8> {
    let mut w = Writer::default();
    w.u16(1).count(terms.len());
    for t in terms {
        w.bytes(t.id.as_bytes());
        if let Some(instrument) = t.instrument {
            w.u8(2).u128(instrument);
        } else {
            w.u8(1);
        }
        w.u128(t.target.0);
        w.u8(u8::from(t.target.2.is_some()));
        if let Some(entity) = t.target.2 {
            w.u128(entity);
        }
        w.u32(t.target.1).u8(t.basis).u8(t.date_law).i32(t.from);
        if t.date_law == 2 {
            w.i32(t.through);
        }
        w.i128(t.amount).u8(u8::from(t.supersedes.is_some()));
        if let Some(prior) = &t.supersedes {
            w.bytes(prior.as_bytes());
        }
    }
    w.buf
}

struct Population {
    entries: Vec<Entry>,
    registry: Registry,
}

impl Population {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            registry: Registry {
                unit_scales: BTreeMap::from([(1, 2), (2, 0)]),
                unit_currencies: BTreeMap::new(),
                account_types: BTreeMap::from([
                    (10, 1),
                    (11, 1),
                    (20, 2),
                    (21, 2),
                    (30, 3),
                    (50, 5),
                ]),
                account_codes: BTreeMap::new(),
                account_roles: BTreeMap::new(),
                leg_parties: BTreeMap::new(),
                entry_facts: BTreeMap::new(),
                trace: Some(TraceContext {
                    valuations: Some(Context {
                        book: [7; 16],
                        accounts: [10, 11, 20, 21, 30, 50]
                            .into_iter()
                            .map(|id| (id, (true, -1)))
                            .collect(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                open_items: None,
                policy_oid: [0; 32],
            },
        }
    }

    fn context(&mut self) -> &mut Context {
        self.registry
            .trace
            .as_mut()
            .unwrap()
            .valuations
            .as_mut()
            .unwrap()
    }

    fn post(&mut self, id: u128, day: i32, entity: Option<u128>, legs: &[(u128, bool, i128)]) {
        self.entries.push(Entry {
            identity: id,
            digest: [0; 32],
            recorded_at: id as u64,
            effective: Some(day),
            class: 1,
            legs: legs.iter().map(|&(_, _, amount)| (1, amount)).collect(),
            leg_accounts: legs
                .iter()
                .map(|&(account, debit, _)| (account, debit))
                .collect(),
            supersession: Vec::new(),
            settlements: Vec::new(),
            period: None,
            transition: None,
        });
        self.registry.trace.as_mut().unwrap().entries.insert(
            id,
            TraceEntryFacts {
                entities: vec![entity.into_iter().collect(); legs.len()],
                evidence: BTreeSet::new(),
            },
        );
    }

    fn declare(&mut self, entry: u128, terms: &[Term], document: u8) -> [u8; 32] {
        let context = self.context();
        let commitment = [document; 32];
        let mut w = Writer::default();
        w.bytes(&context.book).bytes(&commitment);
        let oid = hash_parts(b"fa:oid:document:v1", &[&w.buf]);
        context.receipts.insert(oid, commitment);
        context
            .capture(entry, 1, Some(&encoded(terms)), &[(oid, commitment, 1)])
            .unwrap();
        oid
    }

    fn replay(&self, through: Option<i32>, haircut: u32) -> Result<Option<Replay>, ReportError> {
        replay_if_declared(
            &self.entries.iter().collect::<Vec<_>>(),
            through,
            haircut,
            &self.registry,
        )
    }
}

fn basic() -> Population {
    let mut p = Population::new();
    p.post(1, 1, None, &[(10, true, 100), (20, false, 100)]);
    p.declare(1, &[term("value", 10, -10)], 1);
    p
}

#[test]
fn supersession_keeps_prior_documents_and_replays_signed_delta_absolute_basis_and_haircut() {
    let mut p = Population::new();
    p.post(1, 1, None, &[(10, true, 100), (30, false, 100)]);
    p.post(2, 2, None, &[(50, true, 80), (20, false, 80)]);
    p.post(3, 3, None, &[(50, true, 20), (11, false, 20)]);
    p.post(4, 3, None, &[(50, true, 1), (30, false, 1)]);
    p.post(5, 5, None, &[(50, true, 1), (30, false, 1)]);
    let mut old = term("asset-old", 10, -10);
    old.from = 3;
    old.through = 3;
    let prior_doc = p.declare(4, &[old], 1);
    let mut replacement = term("asset-new", 10, 50);
    replacement.basis = 2;
    replacement.date_law = 2;
    replacement.from = 5;
    replacement.through = 10;
    replacement.supersedes = Some("asset-old".into());
    let current_doc = p.declare(5, &[replacement, term("debt", 20, 20)], 2);
    let (findings, entries, legs, comparisons) = p.replay(Some(10), 1_000).unwrap().unwrap();
    assert_eq!((entries, legs, comparisons), (5, 10, 6));
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.population, 5);
    assert_eq!(finding.severity, 4);
    assert_eq!(
        finding.narrative,
        "unit 1 signed balance-sheet deficit: book_asset_basis=80, asset_basis=30, adjusted_assets=27, book_liabilities=80, total_liabilities=100, insolvency_deficit=73 (haircut_bps=1000; valuations=[asset-new:absolute_signed_basis:window(1970-01-06..=1970-01-11),debt:signed_delta:exact_as_of(1970-01-11)]; technical solvency predicate)"
    );
    let mut documents = vec![prior_doc, current_doc];
    documents.sort_unstable();
    assert_eq!(
        finding.statistic,
        VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            unit: 1,
            entity: None,
            amount: 73,
            scale: 2,
            accounts: vec![10, 11, 20],
            entries: vec![1, 2, 3, 4, 5],
            documents,
            instruments: vec![],
        }
    );
    let citations = finding.citation_order();
    assert_eq!(
        citations.iter().map(|c| c[0]).collect::<Vec<_>>(),
        vec![3, 3, 3, 1, 1, 1, 1, 1, 5, 5]
    );
    p.context().receipts.remove(&prior_doc);
    assert_eq!(
        p.replay(Some(10), 1_000).unwrap_err().predicate,
        "procedure_valuation"
    );
}

#[test]
fn explicit_date_laws_refuse_stale_or_future_inputs_and_include_window_boundaries() {
    let mut p = basic();
    assert!(p.replay(Some(10), 0).is_ok());
    for as_of in [9, 11] {
        assert_eq!(
            p.replay(Some(as_of), 0).unwrap_err().predicate,
            "procedure_valuation"
        );
    }
    assert!(p.replay(None, 0).is_err());
    let t = &mut p.context().terms.get_mut(&1).unwrap()[0];
    t.date_law = 2;
    t.from = 8;
    t.through = 12;
    for as_of in [8, 10, 12] {
        assert!(p.replay(Some(as_of), 0).is_ok());
    }
    for as_of in [7, 13] {
        assert!(p.replay(Some(as_of), 0).is_err());
    }
}

#[test]
fn valuation_never_offsets_other_entities_or_native_units() {
    let mut p = Population::new();
    p.post(1, 1, Some(10), &[(10, true, 100), (20, false, 100)]);
    p.post(2, 1, Some(20), &[(10, true, 500), (30, false, 500)]);
    p.post(3, 1, Some(10), &[(10, true, 500), (30, false, 500)]);
    for leg in &mut p.entries[2].legs {
        leg.0 = 2;
    }
    let mut adjustment = term("entity-ten", 10, -20);
    adjustment.target.2 = Some(10);
    p.declare(1, &[adjustment], 1);
    let (findings, _, _, comparisons) = p.replay(Some(10), 0).unwrap().unwrap();
    assert_eq!(comparisons, 5);
    assert_eq!(findings.len(), 1);
    assert!(matches!(
        findings[0].statistic,
        VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            unit: 1,
            entity: Some(10),
            amount: 20,
            ..
        }
    ));
    p.registry
        .trace
        .as_mut()
        .unwrap()
        .entries
        .get_mut(&2)
        .unwrap()
        .entities[0]
        .clear();
    assert!(p.replay(Some(10), 0).is_err());
}

#[test]
fn sole_entity_is_inherited_but_duplicate_entity_dimensions_are_refused() {
    let mut p = Population::new();
    p.post(1, 1, Some(10), &[(10, true, 100), (20, false, 100)]);
    p.registry
        .trace
        .as_mut()
        .unwrap()
        .entries
        .get_mut(&1)
        .unwrap()
        .entities[0]
        .clear();
    let mut adjustment = term("scoped", 10, -20);
    adjustment.target.2 = Some(10);
    p.declare(1, &[adjustment], 1);
    let (findings, ..) = p.replay(Some(10), 0).unwrap().unwrap();
    assert!(matches!(
        findings[0].statistic,
        VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            entity: Some(10),
            amount: 20,
            ..
        }
    ));
    p.registry
        .trace
        .as_mut()
        .unwrap()
        .entries
        .get_mut(&1)
        .unwrap()
        .entities[0] = vec![10, 10];
    assert!(p.replay(Some(10), 0).is_err());
}

#[test]
fn supersession_refuses_cycles_forks_missing_ids_later_predecessors_and_changed_targets() {
    for case in 0..5 {
        let mut p = Population::new();
        p.post(1, 1, None, &[(10, true, 100), (20, false, 100)]);
        let mut a = term("a", 10, -20);
        let mut b = term("b", 10, -30);
        b.supersedes = Some("a".into());
        match case {
            0 => a.supersedes = Some("b".into()),
            1 => b.supersedes = Some("absent".into()),
            2 => b.target.0 = 20,
            3 => b.target.2 = Some(9),
            _ => b.target.1 = 2,
        }
        p.declare(1, &[a, b], 1);
        assert_eq!(
            p.replay(Some(10), 0).unwrap_err().predicate,
            "procedure_valuation",
            "case {case}"
        );
    }
    let mut p = basic();
    p.post(2, 2, None, &[(50, true, 1), (30, false, 1)]);
    let mut successor = term("successor", 10, -20);
    successor.supersedes = Some("value".into());
    p.declare(2, &[successor.clone()], 2);
    p.entries[0].recorded_at = 3;
    assert!(p.replay(Some(10), 0).is_err());
    p.entries[0].recorded_at = 1;
    p.post(3, 3, None, &[(50, true, 1), (30, false, 1)]);
    successor.id = "fork".into();
    p.declare(3, &[successor], 3);
    assert!(p.replay(Some(10), 0).is_err());
}

#[test]
fn conflicting_or_duplicate_valuations_never_silently_win() {
    let mut p = basic();
    p.post(2, 2, None, &[(50, true, 1), (30, false, 1)]);
    p.declare(2, &[term("another", 10, -30)], 2);
    assert!(p.replay(Some(10), 0).is_err());
    p.context().terms.get_mut(&2).unwrap()[0].id = "value".into();
    assert!(p.replay(Some(10), 0).is_err());
}

#[test]
fn authentic_intake_principal_and_leaf_asset_liability_unit_are_required() {
    for case in 0..9 {
        let mut p = basic();
        let oid = p.context().evidence[&1][0].0;
        match case {
            0 => {
                p.context().receipts.remove(&oid);
            }
            1 => {
                p.context().receipts.insert(oid, [9; 32]);
            }
            2 => {
                p.context().duplicate_receipts.insert(oid);
            }
            3 => {
                p.context().evidence.get_mut(&1).unwrap().clear();
            }
            4 => {
                p.context().authors.insert(1, 0);
            }
            5 => {
                p.context().accounts.insert(10, (false, -1));
            }
            6 => {
                p.context().accounts.insert(10, (true, 2));
            }
            7 => {
                p.registry.account_types.insert(10, 3);
            }
            _ => {
                p.context().book = [9; 16];
            }
        }
        assert_eq!(
            p.replay(Some(10), 0).unwrap_err().predicate,
            "procedure_valuation",
            "case {case}"
        );
    }
}

#[test]
fn signed_and_full_width_values_preserve_contras_and_refuse_every_overflow() {
    let mut p = basic();
    p.context().terms.get_mut(&1).unwrap()[0].basis = 2;
    p.context().terms.get_mut(&1).unwrap()[0].amount = -10;
    let (findings, ..) = p.replay(Some(10), 10_000).unwrap().unwrap();
    assert_eq!(findings[0].statistic.value(), 110);
    p.context().terms.get_mut(&1).unwrap()[0].amount = i128::MIN;
    assert_eq!(
        p.replay(Some(10), 0).unwrap_err().predicate,
        "procedure_arithmetic"
    );
    let mut p = basic();
    for leg in &mut p.entries[0].legs {
        leg.1 = i128::MAX;
    }
    p.context().terms.get_mut(&1).unwrap()[0].amount = 0;
    let (findings, ..) = p.replay(Some(10), 1).unwrap().unwrap();
    assert_eq!(findings[0].statistic.value(), i128::MAX / 10_000 + 1);
    p.context().terms.get_mut(&1).unwrap()[0].amount = 1;
    assert_eq!(
        p.replay(Some(10), 0).unwrap_err().predicate,
        "procedure_arithmetic"
    );
}

#[test]
fn zero_book_balance_target_is_valued_and_absent_live_terms_retain_the_book_basis_method() {
    let mut p = Population::new();
    p.post(1, 1, None, &[(50, true, 1), (30, false, 1)]);
    assert!(p.replay(Some(10), 0).unwrap().is_none());
    p.declare(1, &[term("unbooked-liability", 20, 50)], 1);
    let (findings, entries, legs, comparisons) = p.replay(Some(10), 0).unwrap().unwrap();
    assert_eq!((entries, legs, comparisons), (1, 2, 2));
    assert_eq!(findings[0].statistic.value(), 50);
    assert_eq!(findings[0].population, 1);
    assert!(
        replay_if_declared(&[], Some(10), 0, &p.registry)
            .unwrap()
            .is_none()
    );
}

#[test]
fn canonical_decoder_refuses_unknown_laws_bad_order_and_truncated_instrument_subjects() {
    let base = encoded(&[term("a", 10, -1)]);
    assert!(decode(&base).is_ok());
    for end in 0..base.len() {
        assert!(decode(&base[..end]).is_err());
    }
    let mut bad = base.clone();
    bad.push(0);
    assert!(decode(&bad).is_err());
    let mut bad = base.clone();
    bad[0] = 2;
    assert!(decode(&bad).is_err());
    for terms in [
        vec![],
        vec![term("", 10, 0)],
        vec![term("b", 10, 0), term("a", 10, 0)],
        vec![term("a", 10, 0), term("a", 20, 0)],
    ] {
        assert!(decode(&encoded(&terms)).is_err());
    }
    for change in 0..4 {
        let mut t = term("a", 10, 0);
        match change {
            0 => t.basis = 9,
            1 => t.date_law = 9,
            2 => {
                t.date_law = 2;
                t.through = 9;
            }
            _ => t.supersedes = Some("a".into()),
        }
        assert!(decode(&encoded(&[t])).is_err());
    }
    let mut instrument = base;
    instrument[11] = 2;
    let mut context = Context::default();
    assert!(context.capture(99, 1, Some(&instrument), &[]).is_err());
}

#[test]
fn one_publications_documents_follow_every_distinct_valued_scope() {
    let mut p = Population::new();
    p.post(1, 1, Some(10), &[(10, true, 100), (20, false, 100)]);
    p.post(2, 1, Some(20), &[(10, true, 200), (20, false, 200)]);
    p.post(3, 1, Some(10), &[(10, true, 300), (20, false, 300)]);
    for leg in &mut p.entries[2].legs {
        leg.0 = 2;
    }
    let mut alpha = term("alpha", 10, -10);
    alpha.target.2 = Some(10);
    let mut beta = term("beta", 10, -20);
    beta.target.2 = Some(20);
    let mut foreign = term("foreign", 10, -30);
    foreign.target = (10, 2, Some(10));
    let document = p.declare(1, &[alpha, beta, foreign], 1);
    let (findings, entries, legs, comparisons) = p.replay(Some(10), 0).unwrap().unwrap();
    assert_eq!((entries, legs, comparisons), (3, 6, 9));
    assert_eq!(findings.len(), 3);
    let mut amounts = BTreeMap::new();
    for finding in findings {
        assert_eq!(finding.population, 3);
        let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            unit,
            entity,
            amount,
            documents,
            ..
        } = finding.statistic
        else {
            panic!("account-valued statistic");
        };
        assert_eq!(documents, vec![document]);
        amounts.insert((unit, entity), amount);
    }
    assert_eq!(
        amounts,
        BTreeMap::from([
            ((1, Some(10)), 10),
            ((1, Some(20)), 20),
            ((2, Some(10)), 30)
        ]),
    );
}

fn instrument_body(code: &str, account: u128, unit: u32) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(code.as_bytes())
        .bytes(b"Custody account")
        .u8(8)
        .u32(unit)
        .u128(30)
        .u128(account)
        .count(1)
        .bytes(b"custodian")
        .fixed(&[1; 32])
        .u8(0)
        .fixed(&[7; 24])
        .bytes(&[9; 48]);
    w.buf
}

#[test]
fn instrument_valuations_bind_the_complete_declaration_from_the_original_book() {
    let book = [7; 16];
    let id = crate::report::metadata::framed_identity(b"fa:vid:instrument:v1", &[&book, b"BOND"]);
    let mut p = Population::new();
    p.post(1, 1, None, &[(10, true, 100), (20, false, 100)]);
    let mut valuation = term("bond", 10, -30);
    valuation.instrument = Some(id);
    let doc = p.declare(1, &[valuation], 3);
    let body = instrument_body("BOND", 10, 1);
    p.context()
        .bind_instruments([(book, [0; 16], body.as_slice())].into_iter())
        .unwrap();
    let (rows, entries, legs, comparisons) = p.replay(Some(10), 0).unwrap().unwrap();
    assert_eq!((entries, legs, comparisons), (1, 2, 3));
    let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
        instruments,
        amount,
        documents,
        ..
    } = &rows[0].statistic
    else {
        panic!("expected valued deficit");
    };
    assert_eq!(*amount, 30);
    assert_eq!(documents, &[doc]);
    assert_eq!(instruments, &[id]);
    for (source_book, branch, declaration) in [
        (book, [0; 16], instrument_body("OTHER", 10, 1)),
        (book, [0; 16], instrument_body("BOND", 11, 1)),
        (book, [0; 16], instrument_body("BOND", 10, 2)),
        ([8; 16], [0; 16], body.clone()),
        (book, [8; 16], body.clone()),
    ] {
        assert!(
            p.context()
                .bind_instruments([(source_book, branch, declaration.as_slice())].into_iter())
                .is_err()
        );
    }
    let control = (book, [0; 16], body.as_slice());
    assert!(
        p.context()
            .bind_instruments([control, control].into_iter())
            .is_err()
    );
    assert!(p.context().bind_instruments(std::iter::empty()).is_err());
    for end in 0..body.len() {
        assert!(
            p.context()
                .bind_instruments([(book, [0; 16], &body[..end])].into_iter())
                .is_err()
        );
    }
    let mut trailing = body;
    trailing.push(0);
    assert!(
        p.context()
            .bind_instruments([(book, [0; 16], trailing.as_slice())].into_iter())
            .is_err()
    );
}

#[test]
fn an_instrument_and_its_carrying_account_require_explicit_supersession() {
    let book = [7; 16];
    let id = crate::report::metadata::framed_identity(b"fa:vid:instrument:v1", &[&book, b"BOND"]);
    let mut p = Population::new();
    p.post(1, 1, None, &[(10, true, 100), (20, false, 100)]);
    let mut valuation = term("bond", 10, -20);
    valuation.instrument = Some(id);
    p.declare(1, &[term("account", 10, -5), valuation], 4);
    let body = instrument_body("BOND", 10, 1);
    p.context()
        .bind_instruments([(book, [0; 16], body.as_slice())].into_iter())
        .unwrap();
    assert!(p.replay(Some(10), 0).is_err());
    p.context().terms.get_mut(&1).unwrap()[1].supersedes = Some("account".into());
    let (rows, ..) = p.replay(Some(10), 0).unwrap().unwrap();
    assert_eq!(rows[0].statistic.value(), 20);
    let inputs = p.context().terms.get_mut(&1).unwrap();
    inputs[1].supersedes = None;
    inputs[0].supersedes = Some("bond".into());
    let (rows, ..) = p.replay(Some(10), 0).unwrap().unwrap();
    let VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
        instruments,
        amount,
        ..
    } = &rows[0].statistic
    else {
        panic!("expected superseding account valuation")
    };
    assert_eq!(*amount, 5);
    assert_eq!(
        instruments,
        &[id],
        "a superseded instrument stays in the row's evidence history"
    );
}
