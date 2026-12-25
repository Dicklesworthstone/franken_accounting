#![forbid(unsafe_code)]
//! fa-lantern against the real in-memory substrate: every first-slice
//! procedure finds exactly the anomalies planted in a small corpus and cites
//! only handles that resolve; rankings are deterministic under the witness
//! and a planted order-dependent ranking is not; the projections conserve
//! each entry's credits under the registered allocation law; the folds agree
//! with fa-reference's naive procedures over the same rows; the work
//! counters stay inside the registered bounds; registry binding refuses
//! unregistered or misversioned code. Every planted set is named beside the
//! corpus so the calibration manifest the test prints is auditable.

#[path = "lantern/harness.rs"]
mod harness;
use harness::*;

#[path = "lantern/bank_reconciliation.rs"]
mod bank_reconciliation_tests;

#[path = "lantern/kiting.rs"]
mod kiting_tests;

#[path = "lantern/calibration.rs"]
mod calibration_tests;

#[path = "lantern/naive_differential.rs"]
mod naive_differential;

#[test]
fn procedures_find_the_planted_anomalies_and_cite_only_resolving_handles() {
    let (h, c) = posted_corpus();
    let snapshot = h.snapshot();
    assert_eq!(
        snapshot.entries.iter().filter(|e| e.posts()).count(),
        c.specs.len()
    );
    let march = h.period_code(day(2026, 3, 15));
    assert!(
        snapshot.transitions[&march]
            .iter()
            .any(|t| t.to == fa_time::PeriodState::SoftClosed),
        "the soft close is in the snapshot's transition history"
    );

    let r = h.run(&RoundAmounts::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.round_amounts", &c.round, &h.cited_entries(&r));
    assert_eq!(
        r.findings[0].severity,
        Severity::Medium,
        "both legs are round"
    );
    assert_eq!(r.findings[0].statistic.value, 2);
    assert_eq!(r.findings[0].statistic.population, 2 * c.specs.len() as u64);
    assert_eq!(
        r.findings[0]
            .cites
            .iter()
            .filter(|c| matches!(c, Cite::Leg { .. }))
            .count(),
        2
    );
    assert_eq!(r.claim, fa_registry::procedures::Claim::Statistical);
    assert_eq!(r.evidence, "FA-EVID-L01");

    let r = h.run(&Weekend::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.weekend", &c.weekend, &h.cited_entries(&r));
    assert!(r.findings.iter().all(|f| f.statistic.value == 6));

    let r = h.run(&PeriodEndTiming::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.period_end_timing", &c.period_end, &h.cited_entries(&r));
    assert_eq!(r.findings[0].statistic.value, 1);

    let r = h.run(&PostClosing::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.post_closing", &c.post_closing, &h.cited_entries(&r));
    assert!(r.findings[0].narrative.contains("SoftClosed"));

    let r = h.run(&SelfApproved::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.self_approved", &c.self_approved, &h.cited_entries(&r));
    assert!(
        r.findings.is_empty(),
        "the kernel admits no self-approval to find"
    );

    let r = h.run(&ThinDescriptions::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("jet.thin_descriptions", &c.thin, &h.cited_entries(&r));
    assert_eq!(r.findings[0].statistic.value, 2);

    let r = h.run(&SameSameSame::new().unwrap());
    h.assert_cites_resolve(&r);
    let groups: Vec<Vec<usize>> = r
        .findings
        .iter()
        .map(|f| f.cites.iter().map(|c| h.entry_index(c)).collect())
        .collect();
    println!(
        "calibration procedure=duplicates.same_same_same planted={:?} found={groups:?}",
        c.same_same_same
    );
    assert_eq!(groups, c.same_same_same);

    let r = h.run(&SameSameDifferent::new().unwrap());
    h.assert_cites_resolve(&r);
    let mut pairs: Vec<(usize, usize)> = r.findings.iter().map(|f| h.entry_pair(f)).collect();
    pairs.sort_unstable();
    println!(
        "calibration procedure=duplicates.same_same_different planted={:?} found={pairs:?}",
        c.same_same_different
    );
    assert_eq!(pairs, c.same_same_different);
    assert!(r.findings.iter().all(|f| f.statistic.value == 13));

    let r = h.run(&SequenceGaps::new().unwrap());
    h.assert_cites_resolve(&r);
    let missing: Vec<u64> = r
        .findings
        .iter()
        .map(|f| f.statistic.value as u64)
        .collect();
    println!(
        "calibration procedure=numbers.sequence_gaps planted={:?} found={missing:?}",
        c.sequence_gap_missing
    );
    assert_eq!(missing, c.sequence_gap_missing);
    assert_eq!(h.cited_entries(&r), [5, 6].into());
    assert!(
        !r.findings[0].narrative.contains("INV"),
        "an erasable id never reaches a narrative"
    );

    let r = h.run(&PeriodBoundary::new().unwrap());
    h.assert_cites_resolve(&r);
    calibrate("cutoff.period_boundary", &c.cutoff, &h.cited_entries(&r));
    assert_eq!(
        r.findings[0]
            .cites
            .iter()
            .filter(|c| matches!(c, Cite::Period(_)))
            .count(),
        2
    );
    assert_eq!(r.findings[0].statistic.value, 21);
}

/// fa-waow (plan §15.6 `fa benford --scope expenses`): `account_type`
/// scopes a digit test's population to legs on accounts of one registered
/// type. The scoped counts are the reference oracle's over exactly those
/// accounts' legs; 0 is every account, as version 1 counted; an unregistered
/// tag is refused rather than examining nothing.
#[test]
fn benford_scoped_to_an_account_type_counts_exactly_its_accounts_legs() {
    use fa_lantern::digits::{FirstTwoDigits, SecondDigit};

    let (h, c) = posted_corpus();
    let rows = naive_rows(&h, &c);
    // The harness chart's Expense accounts (type 5): 6000 Rent, 7000 Utilities.
    let expenses: Vec<naive::Row> = rows
        .iter()
        .cloned()
        .map(|mut row| {
            row.legs
                .retain(|leg| leg.account == "6000" || leg.account == "7000");
            row
        })
        .collect();
    let scoped = naive::first_digit_counts_for(&expenses, h.usd.0, true);
    let every: u64 = naive::first_digit_counts_for(&rows, h.usd.0, true)
        .iter()
        .sum();
    let population: u64 = scoped.iter().sum();
    assert!(
        population > 0 && population < every,
        "the corpus debits expense and other accounts: {population} of {every}"
    );
    let with = |account_type: i128| {
        Params::defaults(FirstDigit::ID)
            .unwrap()
            .set("min_population", 1)
            .unwrap()
            .set("account_type", account_type)
            .unwrap()
    };
    let r = h.run(&FirstDigit::with(with(5)));
    assert_eq!(r.version, 2);
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    assert_eq!(f.statistic.name, "mad");
    assert_eq!(f.statistic.population, population);
    assert_eq!(f.statistic.value, naive::benford_mad_1e9(&scoped));
    assert!(
        r.parameters.contains(&("account_type".to_string(), 5)),
        "the scope is a recorded parameter: {:?}",
        r.parameters
    );
    let all = h.run(&FirstDigit::with(with(0)));
    assert_eq!(all.findings[0].statistic.population, every);
    for procedure in [
        Box::new(SecondDigit::with(
            Params::defaults(SecondDigit::ID)
                .unwrap()
                .set("account_type", 5)
                .unwrap(),
        )) as Box<dyn Procedure>,
        Box::new(FirstTwoDigits::with(
            Params::defaults(FirstTwoDigits::ID)
                .unwrap()
                .set("account_type", 5)
                .unwrap(),
        )),
    ] {
        let scoped = h.run(procedure.as_ref());
        assert_eq!(scoped.version, 2, "{}", scoped.procedure);
    }
    // Planted: a tag account_types.toml does not register.
    let refused = run_over(&h.snapshot(), &h.book, &FirstDigit::with(with(9)))
        .expect_err("an unregistered account type is refused");
    assert!(
        matches!(&refused, LanternError::Parameter { name, .. } if name == "account_type"),
        "{refused:?}"
    );
}

#[test]
fn benford_claims_nothing_below_the_minimum_population_and_scores_above_it() {
    let (h, c) = posted_corpus();
    let legs = c.specs.len() as u64;
    let r = h.run(&FirstDigit::new().unwrap());
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].severity, Severity::Info);
    assert_eq!(r.findings[0].statistic.name, "population");
    assert_eq!(r.findings[0].statistic.population, legs);
    assert!(r.findings[0].narrative.contains("no conformity is claimed"));

    let params = Params::defaults(FirstDigit::ID)
        .unwrap()
        .set("min_population", 1)
        .unwrap();
    let r = h.run(&FirstDigit::with(params));
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    assert_eq!(f.statistic.name, "mad");
    assert_eq!(f.statistic.scale, 9);
    assert_eq!(f.statistic.population, legs);
    assert!(
        f.cites.is_empty(),
        "a population statistic cites no single handle"
    );
    assert!(f.narrative.contains("chi-square"));
    // The same counts through the naive oracle give the same MAD.
    let rows = naive_rows(&h, &c);
    let counts = naive::first_digit_counts_for(&rows, h.usd.0, true);
    assert_eq!(counts.iter().sum::<u64>(), legs);
    assert_eq!(f.statistic.value, naive::benford_mad_1e9(&counts));
    assert_eq!(
        fa_lantern::digits::mad_1e9(&counts).unwrap(),
        f.statistic.value
    );
}

/// Every procedure whose registry row omits `effective_through` folds every
/// posting regardless of effective date (fa-9pjp), which is why the CLI
/// refuses a date for it. Over the posted corpus (January to April) its
/// findings must be the same at a January date as with none: a procedure
/// that starts reading the date without declaring it fails here.
#[test]
fn undeclared_procedures_ignore_the_effective_date() {
    use fa_registry::procedures::EffectiveThrough;
    let (h, _) = posted_corpus();
    let dated = Snapshot::read(
        &h.db,
        &h.ctx().query(),
        &h.book,
        None,
        Some(day(2026, 1, 31)),
    )
    .unwrap();
    let undated = Snapshot::read(&h.db, &h.ctx().query(), &h.book, None, None).unwrap();
    let outcome = |id: &str, snapshot: &Snapshot| {
        fa_lantern::catalog::build(id, Params::defaults(id).unwrap(), Default::default())
            .and_then(|p| run_over(snapshot, &h.book, p.as_ref()))
            // The findings digest binds the coordinate, date included, so the
            // findings themselves are compared.
            .map(|run| run.findings)
            .map_err(|e| e.to_string())
    };
    let (mut undeclared, mut declared, mut moved) = (0, 0, Vec::new());
    for row in fa_lantern::catalog::registered().unwrap() {
        match row.effective_through {
            EffectiveThrough::NotTaken => {
                undeclared += 1;
                assert_eq!(
                    outcome(&row.id, &dated),
                    outcome(&row.id, &undated),
                    "{} moves with the effective date: declare effective_through in procedures.toml",
                    row.id
                );
            }
            EffectiveThrough::Optional => {
                declared += 1;
                if outcome(&row.id, &dated) != outcome(&row.id, &undated) {
                    moved.push(row.id.clone());
                }
            }
            EffectiveThrough::Required => declared += 1,
        }
    }
    println!(
        "{undeclared} undeclared procedures ignore the date; {declared} declare it; optional ones that move on this corpus: {moved:?}"
    );
    // The bank cycle's float interval can begin after the selected date.
    assert_eq!(
        fa_lantern::bind(fa_lantern::kiting::Kiting::ID)
            .unwrap()
            .effective_through,
        EffectiveThrough::Optional
    );
    // Native intercompany declarations honor the optional cutoff. The
    // retained version 2 aggregate replay still ignores it.
    let intercompany = fa_lantern::cutoff::ReconIntercompany::ID;
    assert_eq!(
        fa_lantern::bind(intercompany).unwrap().effective_through,
        EffectiveThrough::Optional
    );
    assert_eq!(
        fa_lantern::bind_version(intercompany, 2)
            .unwrap()
            .effective_through,
        EffectiveThrough::NotTaken
    );
    // 28 since jet.weekend_holiday (c897ff9f), which falls back to the
    // effective date when no time tick precedes an entry.
    assert_eq!(declared, 28);
    assert!(undeclared >= 40, "{undeclared}");
    // The comparison can see a date: declared procedures do move with it here.
    assert!(!moved.is_empty(), "the corpus exercises no effective date");
}

#[test]
fn aging_buckets_open_items_to_the_declared_date() {
    let (h, c) = posted_corpus();
    // Ages at 2026-04-30: entry 16 (Jan 8) 112 days, 17 (Feb 20) 69 days,
    // 10 (Mar 5) 56 days.
    let r = h.run(&OpenItemsAging::new().unwrap());
    h.assert_cites_resolve(&r);
    assert!(
        r.inputs.is_empty(),
        "the date is the coordinate, not an input"
    );
    assert_eq!(r.coordinate.effective_through, Some(day(2026, 4, 30)));
    let receivables = h.account("1200");
    let f = r
        .findings
        .iter()
        .find(|f| f.cites.first() == Some(&Cite::Account(receivables)))
        .expect("the receivables account is aged");
    assert_eq!(
        f.severity,
        Severity::High,
        "400.00 of 550.00 is older than 90 days"
    );
    assert_eq!(f.statistic.value, 40_000);
    assert_eq!(f.statistic.name, "open_past_90_days");
    assert!(
        f.narrative
            .contains("..=30: 0, ..=60: 10000, ..=90: 5000, older: 40000"),
        "{}",
        f.narrative
    );
    assert_eq!(
        f.cites.len(),
        2,
        "the account and the one leg older than the last edge"
    );
    // Nothing in the corpus is settled, so every leg is an open item and the
    // oracle for the finding count is the set of (account, side) pairs.
    let sides: BTreeSet<(String, bool)> = c
        .specs
        .iter()
        .flat_map(|s| {
            s.legs
                .iter()
                .map(|(code, side, _)| ((*code).to_string(), *side == Side::Debit))
        })
        .collect();
    assert_eq!(
        r.findings.len(),
        sides.len(),
        "one finding per account and side with an open leg"
    );
    assert!(
        r.findings
            .iter()
            .filter(|f| f.cites.first() != Some(&Cite::Account(receivables)))
            .all(|f| f.severity == Severity::Info
                || f.severity == Severity::Medium
                || f.severity == Severity::High)
    );
    // Bucket edges must ascend.
    let bad = Params::defaults(OpenItemsAging::ID)
        .unwrap()
        .set("bucket_2", 10)
        .unwrap();
    assert!(matches!(
        run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            Some(day(2026, 4, 30)),
            &OpenItemsAging::with(bad)
        ),
        Err(LanternError::Parameter { .. })
    ));
    // Without a declared effective date there is no historical fold to age:
    // the refusal names the coordinate to declare.
    let err = run(
        &h.db,
        &h.ctx().query(),
        &h.book,
        None,
        None,
        &OpenItemsAging::new().unwrap(),
    )
    .expect_err("aging without an effective date is refused");
    assert!(
        matches!(&err, LanternError::Parameter { name, message, .. }
            if name == "effective_through" && message.contains("effective date")),
        "{err:?}"
    );
}

/// A deliberately order-dependent ranking under a registered id: the
/// determinism witness must reject it.
struct OrderDependent {
    params: Params,
}

impl Procedure for OrderDependent {
    fn id(&self) -> &'static str {
        "jet.weekend"
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        work.entry()?;
        let first = snapshot
            .entries
            .iter()
            .find(|e| e.posts())
            .expect("a posting");
        Ok(vec![Finding {
            procedure: "jet.weekend".into(),
            version: 1,
            severity: Severity::Low,
            statistic: Statistic::count("first", 0, 1),
            cites: vec![Cite::Entry(first.vid)],
            narrative: "whichever entry came first".into(),
        }])
    }
}

#[test]
fn rankings_are_deterministic_and_an_order_dependent_ranking_fails_the_witness() {
    let (h, _) = posted_corpus();
    let snapshot = h.snapshot();
    let procedures: Vec<Box<dyn Procedure>> = vec![
        Box::new(RoundAmounts::new().unwrap()),
        Box::new(PeriodEndTiming::new().unwrap()),
        Box::new(PostClosing::new().unwrap()),
        Box::new(Weekend::new().unwrap()),
        Box::new(SelfApproved::new().unwrap()),
        Box::new(ThinDescriptions::new().unwrap()),
        Box::new(SameSameSame::new().unwrap()),
        Box::new(SameSameDifferent::new().unwrap()),
        Box::new(Near::new().unwrap()),
        Box::new(SequenceGaps::new().unwrap()),
        Box::new(RoundAmountDensity::new().unwrap()),
        Box::new(FirstDigit::with(
            Params::defaults(FirstDigit::ID)
                .unwrap()
                .set("min_population", 1)
                .unwrap(),
        )),
        Box::new(PeriodBoundary::new().unwrap()),
        Box::new(OpenItemsAging::new().unwrap()),
        Box::new(RoundTrips::new().unwrap()),
        Box::new(Structuring::new().unwrap()),
        Box::new(Trace::new(Law::Libr, h.account("1020"), h.posted[26].0).unwrap()),
        Box::new(Trace::new(Law::Fifo, h.account("1020"), h.posted[26].0).unwrap()),
        Box::new(Trace::new(Law::Lifo, h.account("1020"), h.posted[26].0).unwrap()),
        Box::new(Trace::new(Law::ProRata, h.account("1020"), h.posted[26].0).unwrap()),
    ];
    for p in &procedures {
        let w = determinism(&snapshot, &h.book, p.as_ref()).expect("witness");
        println!(
            "witness procedure={} digest={:02x?} deterministic={}",
            w.procedure,
            &w.digest[..4],
            w.deterministic()
        );
        assert!(w.deterministic(), "{w:?}");
        // A fresh read of the same coordinate reproduces the digest.
        let again = run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            Some(day(2026, 4, 30)),
            p.as_ref(),
        )
        .unwrap();
        println!("{}", again.log_line());
        assert_eq!(again.findings_digest, w.digest);
        // Work stays inside the registered complexity bound.
        let row = fa_lantern::bind(p.id()).expect("registered row");
        assert!(
            again
                .work
                .within_registered_bound(&row.complexity, &snapshot),
            "{} ({}) exceeded bound: {:?}",
            again.procedure,
            row.complexity,
            again.work
        );
    }
    let planted = OrderDependent {
        params: Params::defaults("jet.weekend").unwrap(),
    };
    let w = determinism(&snapshot, &h.book, &planted).expect("witness runs");
    assert!(w.repeated, "two runs over one order agree");
    assert!(!w.entry_order, "reversing the stream changes the ranking");
    assert!(!w.deterministic());
}

#[test]
fn registry_binding_refuses_unregistered_misversioned_or_foreign_parameters() {
    struct Shape {
        id: &'static str,
        version: u16,
        params: Params,
    }
    impl Procedure for Shape {
        fn id(&self) -> &'static str {
            self.id
        }
        fn version(&self) -> u16 {
            self.version
        }
        fn params(&self) -> &Params {
            &self.params
        }
        fn run(
            &self,
            _: &Snapshot,
            _: &BookContext,
            _: &mut Meter<'_>,
        ) -> Result<Vec<Finding>, LanternError> {
            Ok(Vec::new())
        }
    }
    let (h, _) = posted_corpus();
    let snapshot = h.snapshot();
    let weekend = Params::defaults("jet.weekend").unwrap();
    assert!(matches!(
        run_over(&snapshot, &h.book, &Shape { id: "graph.unregistered_test", version: 1, params: weekend.clone() }),
        Err(LanternError::Unregistered { procedure }) if procedure == "graph.unregistered_test"
    ));
    assert!(matches!(
        run_over(
            &snapshot,
            &h.book,
            &Shape {
                id: "jet.weekend",
                version: 2,
                params: weekend.clone()
            }
        ),
        Err(LanternError::Version {
            code: 2,
            registry: 1,
            ..
        })
    ));
    assert!(matches!(
        run_over(
            &snapshot,
            &h.book,
            &Shape {
                id: "jet.round_amounts",
                version: 1,
                params: weekend
            }
        ),
        Err(LanternError::Parameter { name, .. }) if name == "params"
    ));
    // A legitimate empty run still certifies.
    let ok = run_over(
        &snapshot,
        &h.book,
        &Shape {
            id: "jet.weekend",
            version: 1,
            params: Params::defaults("jet.weekend").unwrap(),
        },
    )
    .unwrap();
    assert!(ok.findings.is_empty());
    assert_eq!(ok.population, snapshot.entries.len() as u64);
}

#[test]
fn projections_conserve_credits_under_the_allocation_law() {
    let mut h = harness();
    let jan = h.period_code(day(2026, 1, 15));
    // 100.00 from Cash to Rent 30.00 and Utilities 70.00: exact shares.
    let mut a = Spec::simple(day(2026, 1, 12), "6000", "1000", 10_000);
    a.legs = vec![
        ("6000", Side::Debit, 3000),
        ("7000", Side::Debit, 7000),
        ("1000", Side::Credit, 10_000),
    ];
    h.post(&a);
    // 0.50 from Cash and 0.50 from Payables to Rent 0.33, Utilities 0.33,
    // Receivables 0.34. Since b6293c20 each credit is allocated by the
    // largest-remainder law against the *remaining* debit capacity, so both
    // margins conserve: every debit receives exactly its amount. (The old
    // independent per-credit split sent 17 + 17 cents into the 33-cent Rent
    // leg.) Which tie gets the odd cent follows account identity, so the
    // assertions below pin the margins and the one-cent bound, not the tie.
    let mut b = Spec::simple(day(2026, 1, 13), "6000", "1000", 100);
    b.legs = vec![
        ("6000", Side::Debit, 33),
        ("7000", Side::Debit, 33),
        ("1200", Side::Debit, 34),
        ("1000", Side::Credit, 50),
        ("2000", Side::Credit, 50),
    ];
    b.review = true;
    h.post(&b);
    let snapshot = h.snapshot();
    let flow = money_flow(&snapshot).unwrap();
    assert_eq!(flow.entries, 2);
    let edge = |from: &str, to: &str| {
        flow.edges
            .iter()
            .find(|e| e.from == h.account(from) && e.to == h.account(to))
            .map(|e| (e.mantissa, e.contributions, e.period.clone()))
    };
    // Entry a's exact shares, plus entry b's share within one cent of the
    // proportional 16.5/16.5/17 (largest remainder), on every pair.
    for (from, to, base, contributions) in [
        ("1000", "6000", 3000, 2),
        ("1000", "7000", 7000, 2),
        ("1000", "1200", 0, 1),
        ("2000", "6000", 0, 1),
        ("2000", "7000", 0, 1),
        ("2000", "1200", 0, 1),
    ] {
        let (mantissa, count, period) = edge(from, to).expect("an edge for every pair");
        assert!(
            (base + 16..=base + 17).contains(&mantissa),
            "{from}->{to}: {mantissa}"
        );
        assert_eq!(
            (count, period.as_str()),
            (contributions, jan.as_str()),
            "{from}->{to}"
        );
    }
    // Both margins conserve exactly: what each account credited, and what
    // each account was debited.
    let margin = |account: &str, outgoing: bool| -> i128 {
        flow.edges
            .iter()
            .filter(|e| {
                if outgoing {
                    e.from == h.account(account)
                } else {
                    e.to == h.account(account)
                }
            })
            .map(|e| e.mantissa)
            .sum()
    };
    assert_eq!(margin("1000", true), 10_000 + 50, "cash credited");
    assert_eq!(margin("2000", true), 50, "payables credited");
    assert_eq!(margin("6000", false), 3000 + 33, "rent debited");
    assert_eq!(margin("7000", false), 7000 + 33, "utilities debited");
    assert_eq!(margin("1200", false), 34, "receivables debited");
    let total: i128 = flow.edges.iter().map(|e| e.mantissa).sum();
    assert_eq!(
        total,
        10_000 + 100,
        "every credit cent lands on one debit account"
    );
    assert_eq!(
        money_flow(&snapshot.with_entries_reversed())
            .unwrap()
            .digest,
        flow.digest
    );

    let p: Preparers = preparers(&snapshot).unwrap();
    assert_eq!(p.rows.len(), 5, "one row per (preparer, account, unit)");
    let rent: &PreparerRow = p
        .rows
        .iter()
        .find(|r| r.account == h.account("6000"))
        .unwrap();
    assert_eq!(
        (rent.principal, rent.debits, rent.credits, rent.entries),
        (PREPARER, 3033, 0, 2)
    );
    assert_eq!(p.approvals.len(), 1);
    let approval: &ApprovalRow = &p.approvals[0];
    assert_eq!(
        (approval.approver, approval.preparer, approval.entries),
        (REVIEWER, PREPARER, 1)
    );

    let d = documents(&snapshot).unwrap();
    assert_eq!(d.entries_without_evidence, 0);
    assert_eq!(d.rows.len(), 1);
    assert_eq!((d.rows[0].role, d.rows[0].entries), (1, 2));
    assert_eq!(d.rows[0].document, h.evidence[0].document_oid.0);
}

/// The corpus as fa-reference's naive procedures see it.
fn naive_rows(h: &Harness, c: &Corpus) -> Vec<naive::Row> {
    c.specs
        .iter()
        .enumerate()
        .map(|(index, s)| naive::Row {
            index,
            date: s.date,
            document_date: s.document_date,
            period: h.period_code(s.date),
            period_start: None,
            period_end: h.period_end(s.date),
            legs: s
                .legs
                .iter()
                .map(|(code, side, cents)| naive::Leg {
                    account: (*code).to_string(),
                    debit: *side == Side::Debit,
                    unit: h.usd.0,
                    scale: 2,
                    mantissa: *cents,
                })
                .collect(),
            preparer: "P7".into(),
            approvers: match (s.self_approve, s.review) {
                (true, _) => vec!["P7".into()],
                (false, true) => vec!["P8".into()],
                _ => Vec::new(),
            },
            description_chars: Some(s.description.chars().count()),
            external_ids: s
                .external_ids
                .iter()
                .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
                .collect(),
            recorded_after_close: s.soft_closed,
            reverses: None,
            replaces: None,
        })
        .collect()
}

#[test]
fn the_folds_agree_with_the_reference_oracle_on_the_same_rows() {
    let (h, c) = posted_corpus();
    let rows = naive_rows(&h, &c);
    let set = |v: Vec<usize>| -> BTreeSet<usize> { v.into_iter().collect() };

    let r = h.run(&RoundAmounts::new().unwrap());
    let naive_round: BTreeMap<usize, usize> = naive::round_amounts(&rows, 3).into_iter().collect();
    let lantern_round: BTreeMap<usize, usize> = r
        .findings
        .iter()
        .map(|f| (h.entry_index(&f.cites[0]), f.statistic.value as usize))
        .collect();
    assert_eq!(lantern_round, naive_round);

    assert_eq!(
        h.cited_entries(&h.run(&Weekend::new().unwrap())),
        set(naive::weekend(&rows))
    );
    assert_eq!(
        h.cited_entries(&h.run(&PeriodEndTiming::new().unwrap())),
        set(naive::period_end_timing(&rows, 3))
    );
    assert_eq!(
        h.cited_entries(&h.run(&PostClosing::new().unwrap())),
        set(naive::post_closing(&rows))
    );
    assert_eq!(
        h.cited_entries(&h.run(&SelfApproved::new().unwrap())),
        set(naive::self_approved(&rows))
    );
    assert_eq!(
        h.cited_entries(&h.run(&ThinDescriptions::new().unwrap())),
        set(naive::thin_descriptions(&rows, 4))
    );
    let r = h.run(&SameSameSame::new().unwrap());
    let groups: Vec<Vec<usize>> = r
        .findings
        .iter()
        .map(|f| f.cites.iter().map(|c| h.entry_index(c)).collect())
        .collect();
    assert_eq!(groups, naive::same_same_same(&rows));
    let r = h.run(&SameSameDifferent::new().unwrap());
    let mut pairs: Vec<(usize, usize)> = r.findings.iter().map(|f| h.entry_pair(f)).collect();
    pairs.sort_unstable();
    assert_eq!(pairs, naive::same_same_different(&rows, 30));
    let r = h.run(&SequenceGaps::new().unwrap());
    let gaps: Vec<u64> = r
        .findings
        .iter()
        .map(|f| f.statistic.value as u64)
        .collect();
    assert_eq!(
        gaps,
        naive::sequence_gaps(&rows)
            .into_iter()
            .map(|(_, m)| m)
            .collect::<Vec<_>>()
    );
    let period_of = |d: DateDay| h.period_code(d);
    assert_eq!(
        h.cited_entries(&h.run(&PeriodBoundary::new().unwrap())),
        set(naive::cutoff(&rows, &period_of))
    );
}

#[test]
fn graph_procedures_find_planted_round_trips_and_structuring_and_agree_with_the_oracle() {
    let (h, c) = posted_corpus();
    let rows = naive_rows(&h, &c);
    let codes = ["1000", "1010", "1200", "2000", "4000", "6000", "7000"];
    let code_of: BTreeMap<VId, &str> = codes.iter().map(|code| (h.account(code), *code)).collect();

    // Round trips: the two planted pairs, the near-period-end one scored High.
    let r = h.run(&RoundTrips::new().unwrap());
    h.assert_cites_resolve(&r);
    let planted: BTreeSet<usize> = c.round_trips.iter().flat_map(|(a, b)| [*a, *b]).collect();
    calibrate("graph.round_trips", &planted, &h.cited_entries(&r));
    let mut pairs: Vec<(usize, usize, Severity)> = r
        .findings
        .iter()
        .map(|f| {
            match f.cites.as_slice() {
                [
                    Cite::Entry(a),
                    Cite::Entry(b),
                    Cite::Account(_),
                    Cite::Account(_),
                ] => Some((h.index_of(*a), h.index_of(*b), f.severity)),
                _ => None,
            }
            .expect("two entries then the two accounts")
        })
        .collect();
    pairs.sort_unstable();
    assert_eq!(
        pairs,
        vec![(18, 19, Severity::Medium), (20, 21, Severity::High)]
    );
    for f in &r.findings {
        assert_eq!(f.statistic.name, "round_trip_mantissa");
        println!("round trip severity={} {}", f.severity.name(), f.narrative);
    }
    assert_eq!(
        pairs.iter().map(|(a, b, _)| (*a, *b)).collect::<Vec<_>>(),
        naive::round_trips(&rows, 5, &|code| code.starts_with('1'))
    );
    // Planted negative: a one-day window admits neither trip.
    let tight = RoundTrips::with(
        Params::defaults(RoundTrips::ID)
            .unwrap()
            .set("window_days", 1)
            .unwrap(),
    );
    assert!(h.run(&tight).findings.is_empty());

    // Structuring: the one planted chain, as the oracle sees it.
    let r = h.run(&Structuring::new().unwrap());
    h.assert_cites_resolve(&r);
    let planted: BTreeSet<usize> = c
        .structuring
        .iter()
        .flat_map(|(_, _, idx)| idx.iter().copied())
        .collect();
    calibrate("graph.structuring", &planted, &h.cited_entries(&r));
    let mut chains: Vec<(String, String, Vec<usize>)> = r
        .findings
        .iter()
        .map(|f| {
            match f.cites.as_slice() {
                [Cite::Account(to), Cite::Account(from), rest @ ..] => Some((
                    code_of[from].to_string(),
                    code_of[to].to_string(),
                    rest.iter().map(|c| h.entry_index(c)).collect::<Vec<_>>(),
                )),
                _ => None,
            }
            .expect("the receiving and paying accounts then the entries")
        })
        .collect();
    chains.sort();
    let expected: Vec<(String, String, Vec<usize>)> = c
        .structuring
        .iter()
        .map(|(from, to, idx)| ((*from).to_string(), (*to).to_string(), idx.clone()))
        .collect();
    assert_eq!(chains, expected);
    assert_eq!(chains, naive::structuring(&rows, 1_000_000, 800_000, 7, 3));
    let f = &r.findings[0];
    assert_eq!(f.statistic.name, "chain_mantissa");
    assert_eq!(f.statistic.value, 950_100 + 970_300 + 990_700);
    assert_eq!(
        f.severity,
        Severity::High,
        "three deposits sum past twice the threshold"
    );
    println!("structuring severity={} {}", f.severity.name(), f.narrative);
    // Planted negatives: a four-deposit minimum finds nothing; an inverted
    // floor is refused before any leg is read.
    let strict = Structuring::with(
        Params::defaults(Structuring::ID)
            .unwrap()
            .set("min_count", 4)
            .unwrap(),
    );
    assert!(h.run(&strict).findings.is_empty());
    let inverted = Structuring::with(
        Params::defaults(Structuring::ID)
            .unwrap()
            .set("floor", 1_000_000)
            .unwrap(),
    );
    assert!(matches!(
        run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            Some(day(2026, 4, 30)),
            &inverted
        ),
        Err(LanternError::Parameter { name, .. }) if name == "floor"
    ));
}

#[test]
fn tracing_laws_follow_the_planted_deposit_and_agree_with_the_oracle() {
    let (h, c) = posted_corpus();
    let rows = naive_rows(&h, &c);
    let (code, source) = c.trace;
    let account = h.account(code);
    let source_vid = h.posted[source].0;
    let claim = day(2026, 4, 30);
    let laws = [
        (Law::Libr, naive::TraceLaw::Libr, 30_000),
        (Law::Fifo, naive::TraceLaw::Fifo, 10_000),
        (Law::Lifo, naive::TraceLaw::Lifo, 0),
        (Law::ProRata, naive::TraceLaw::ProRata, 8_000),
    ];
    for (law, naive_law, expected) in laws {
        let r = h.run(&Trace::new(law, account, source_vid).unwrap());
        h.assert_cites_resolve(&r);
        assert_eq!(r.procedure, law.id());
        assert_eq!(
            r.inputs,
            vec![
                ("account".to_string(), format!("{:032x}", account.0)),
                ("source".to_string(), format!("{:032x}", source_vid.0)),
            ]
        );
        assert_eq!(r.findings.len(), 1, "one finding per run");
        let f = &r.findings[0];
        println!("trace law={} {}", law.name(), f.narrative);
        assert_eq!(f.statistic.name, "traced_mantissa");
        assert_eq!(
            f.statistic.value,
            expected,
            "{}: {}",
            law.name(),
            f.narrative
        );
        assert_eq!(
            f.severity,
            Severity::Info,
            "a tracing result is a computation"
        );
        assert_eq!(f.cites[0], Cite::Account(account));
        assert_eq!(f.cites[1], Cite::Entry(source_vid));
        let mut cited: Vec<usize> = f.cites[2..].iter().map(|c| h.entry_index(c)).collect();
        cited.sort_unstable();
        let (naive_traced, naive_carriers) = naive::trace(&rows, code, source, claim, naive_law);
        assert_eq!(f.statistic.value, naive_traced, "{}", law.name());
        assert_eq!(cited, naive_carriers, "{}", law.name());
    }
    // LIBR cites the withdrawal at which the balance bottomed; FIFO cites
    // both withdrawals; LIFO only the first; pro rata both.
    let cited = |law: Law| -> Vec<usize> {
        let r = h.run(&Trace::new(law, account, source_vid).unwrap());
        let mut v: Vec<usize> = r.findings[0].cites[2..]
            .iter()
            .map(|c| h.entry_index(c))
            .collect();
        v.sort_unstable();
        v
    };
    assert_eq!(cited(Law::Libr), vec![27]);
    assert_eq!(cited(Law::Fifo), vec![27, 29]);
    assert_eq!(cited(Law::Lifo), vec![27]);
    assert_eq!(cited(Law::ProRata), vec![27, 29]);
    // Planted negatives: a source that never deposited into the account, an
    // unregistered intraday order, and a run without an effective date.
    let stranger = h.posted[0].0;
    let err = run(
        &h.db,
        &h.ctx().query(),
        &h.book,
        None,
        Some(claim),
        &Trace::new(Law::Libr, account, stranger).unwrap(),
    )
    .expect_err("a stranger entry is refused");
    assert!(
        matches!(&err, LanternError::Parameter { name, .. } if name == "source"),
        "{err:?}"
    );
    let value_date = Trace::with(
        Law::Fifo,
        Params::defaults(Law::Fifo.id())
            .unwrap()
            .set("intraday_order", 1)
            .unwrap(),
        account,
        source_vid,
    );
    assert!(matches!(
        run(&h.db, &h.ctx().query(), &h.book, None, Some(claim), &value_date),
        Err(LanternError::Parameter { name, .. }) if name == "intraday_order"
    ));
    assert!(matches!(
        run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            None,
            &Trace::new(Law::ProRata, account, source_vid).unwrap()
        ),
        Err(LanternError::Parameter { name, .. }) if name == "effective_through"
    ));
    // Withdrawals-first and deposits-first orderings agree here, since no
    // two movements share a date; the claim date before the second
    // withdrawal changes every law's answer.
    let early = run(
        &h.db,
        &h.ctx().query(),
        &h.book,
        None,
        Some(day(2026, 4, 7)),
        &Trace::new(Law::Fifo, account, source_vid).unwrap(),
    )
    .unwrap();
    assert_eq!(early.findings[0].statistic.value, 30_000);
    assert_eq!(early.coordinate.effective_through, Some(day(2026, 4, 7)));
}

/// fa-jt7p defects 1 and 2, planted: same-day movements follow the recorded
/// (statement) order, never the entry identity hash; and a deposit into an
/// overdrawn account is traceable only above the overdraft. Every law
/// agrees with the oracle on both.
#[test]
fn tracing_follows_recorded_same_day_order_and_repays_an_overdraft_first() {
    let mut h = harness();
    let traced = |h: &Harness, law: Law, account: VId, source: VId, params: Option<Params>| {
        let procedure = match params {
            Some(p) => Trace::with(law, p, account, source),
            None => Trace::new(law, account, source).unwrap(),
        };
        let r = run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            Some(day(2026, 3, 31)),
            &procedure,
        )
        .unwrap();
        println!("trace law={} {}", law.name(), r.findings[0].narrative);
        r.findings[0].statistic.value
    };
    let rows_of = |h: &Harness, specs: &[Spec]| -> Vec<naive::Row> {
        specs
            .iter()
            .enumerate()
            .map(|(index, spec)| naive::Row {
                index,
                date: spec.date,
                document_date: None,
                period: h.period_code(spec.date),
                period_start: None,
                period_end: h.period_end(spec.date),
                legs: spec
                    .legs
                    .iter()
                    .map(|(code, side, cents)| naive::Leg {
                        account: (*code).to_string(),
                        debit: *side == Side::Debit,
                        unit: 0,
                        scale: 2,
                        mantissa: *cents,
                    })
                    .collect(),
                preparer: String::new(),
                approvers: Vec::new(),
                description_chars: Some(0),
                external_ids: Vec::new(),
                recorded_after_close: false,
                reverses: None,
                replaces: None,
            })
            .collect()
    };

    // Same-day order on the trust account: clean opening money, then the
    // tainted deposit S and a withdrawal W recorded after it on one day.
    // Recorded order: S then W, so LIFO draws the deposit first.
    let ordered = vec![
        Spec::simple(day(2026, 3, 2), "1020", "4000", 100_000),
        Spec::simple(day(2026, 3, 9), "1020", "4000", 50_000),
        Spec::simple(day(2026, 3, 9), "6000", "1020", 60_000),
    ];
    let first = h.posted.len();
    for spec in &ordered {
        h.post(spec);
    }
    assert!(
        h.posted[first + 1].1 < h.posted[first + 2].1,
        "S is recorded before W"
    );
    let trust = h.account("1020");
    let source = h.posted[first + 1].0;
    let rows = rows_of(&h, &ordered);
    for (law, naive_law, expected) in [
        (Law::Libr, naive::TraceLaw::Libr, 50_000),
        (Law::Fifo, naive::TraceLaw::Fifo, 50_000),
        (Law::Lifo, naive::TraceLaw::Lifo, 0),
        (Law::ProRata, naive::TraceLaw::ProRata, 30_000),
    ] {
        let value = traced(&h, law, trust, source, None);
        assert_eq!(value, expected, "{}", law.name());
        let (naive_value, _) = naive::trace(&rows, "1020", 1, day(2026, 3, 31), naive_law);
        assert_eq!(value, naive_value, "{} vs the oracle", law.name());
    }
    // WithdrawalsFirst puts W before S on that day: every law then traces
    // the whole deposit.
    for law in [Law::Libr, Law::Fifo, Law::Lifo, Law::ProRata] {
        let params = Params::defaults(law.id())
            .unwrap()
            .set("intraday_order", 2)
            .unwrap();
        assert_eq!(
            traced(&h, law, trust, source, Some(params)),
            50_000,
            "{}",
            law.name()
        );
    }

    // An overdraft on bank B: 100.00 overdrawn, then a 500.00 deposit, then
    // a 1,000.00 deposit and a 700.00 withdrawal. Only 400.00 of the first
    // deposit ever sat in the account.
    let overdrawn = vec![
        Spec::simple(day(2026, 3, 3), "7000", "1010", 10_000),
        Spec::simple(day(2026, 3, 10), "1010", "4000", 50_000),
        Spec::simple(day(2026, 3, 11), "1010", "4000", 100_000),
        Spec::simple(day(2026, 3, 12), "6000", "1010", 70_000),
    ];
    let first = h.posted.len();
    for spec in &overdrawn {
        h.post(spec);
    }
    let bank = h.account("1010");
    let source = h.posted[first + 1].0;
    let rows = rows_of(&h, &overdrawn);
    // After the deposit: 400 tainted. The 1,000 deposit is clean. The 700
    // withdrawal: FIFO takes the 400 tainted then 300 clean; LIFO takes 700
    // clean; pro rata splits 700 by 400:1000 (200 tainted); LIBR's lowest
    // balance after the deposit is 400 + 1000 - 700 = 700, so it keeps 400.
    for (law, naive_law, expected) in [
        (Law::Libr, naive::TraceLaw::Libr, 40_000),
        (Law::Fifo, naive::TraceLaw::Fifo, 0),
        (Law::Lifo, naive::TraceLaw::Lifo, 40_000),
        (Law::ProRata, naive::TraceLaw::ProRata, 20_000),
    ] {
        let value = traced(&h, law, bank, source, None);
        assert_eq!(value, expected, "{}", law.name());
        let (naive_value, _) = naive::trace(&rows, "1010", 1, day(2026, 3, 31), naive_law);
        assert_eq!(value, naive_value, "{} vs the oracle", law.name());
    }
}

#[test]
fn the_catalog_builds_every_registered_procedure_and_refuses_what_it_cannot() {
    let (mut h, _) = posted_corpus();
    let head = h.db.frontier().unwrap();
    let suspense = fa_lantern::catalog::build(
        "jet.suspense_aging",
        Params::defaults("jet.suspense_aging").unwrap(),
        Default::default(),
    )
    .unwrap();
    assert!(matches!(
        run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            None,
            Some(day(2026, 4, 30)),
            suspense.as_ref(),
        ),
        Err(LanternError::RoleUnassigned { procedure, role })
            if procedure == "jet.suspense_aging" && role == "suspense"
    ));
    assert_eq!(h.db.frontier().unwrap(), head);
    // The positive catalog requires each role-selected population. Admit
    // real role controls; do not infer roles from account codes or names.
    for (account, role) in [
        ("1000", "cash"),
        ("1010", "suspense"),
        ("1010", "intercompany"),
        ("1010", "fixed_asset"),
        ("1010", "inventory"),
        ("1200", "receivable"),
        ("2000", "payable"),
        ("2000", "accrued_expense"),
        ("2000", "investor_capital"),
        ("6000", "payroll"),
    ] {
        h.assign_role(account, role);
    }
    let rows = fa_lantern::catalog::registered().unwrap();
    assert_eq!(rows.len(), 72, "every registry row is listed");
    let mut ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), rows.len(), "ids are unique");
    let trust = h.account("1020");
    let source = h.posted[26].0;
    for row in &rows {
        let inputs = fa_lantern::catalog::Inputs {
            account: Some(trust),
            source: Some(source),
        };
        // Every registered row has an implementation in this build.
        let built = fa_lantern::catalog::build(&row.id, Params::defaults(&row.id).unwrap(), inputs)
            .expect("registered rows build");
        assert_eq!(built.id(), row.id, "{}", row.id);
        assert_eq!(built.version(), row.version, "{}", row.id);
        let r = if row.id == fa_lantern::bank_reconciliation::BankStatementDrift::ID {
            let snapshot = bank_reconciliation_tests::snapshot(&h, None, Some(day(2026, 4, 30)));
            run_over(&snapshot, &h.book, built.as_ref())
        } else if row.id == fa_lantern::kiting::Kiting::ID {
            // This catalog corpus has no bank imports/matches. The separate
            // bank-aware source tests exercise populated authenticated input.
            let mut snapshot = h.snapshot();
            snapshot.bank_transfers = Some(Vec::new());
            run_over(&snapshot, &h.book, built.as_ref())
        } else {
            run(
                &h.db,
                &h.ctx().query(),
                &h.book,
                None,
                Some(day(2026, 4, 30)),
                built.as_ref(),
            )
        }
        .expect("every catalog procedure runs with its complete admitted input closure");
        h.assert_cites_resolve(&r);
        println!("catalog procedure={} findings={}", row.id, r.findings.len());
    }
    // A trace without its declared inputs is refused naming the input.
    let err = fa_lantern::catalog::build(
        "trace.libr",
        Params::defaults("trace.libr").unwrap(),
        fa_lantern::catalog::Inputs::default(),
    )
    .err()
    .expect("missing input is refused");
    assert!(
        matches!(&err, LanternError::Parameter { name, .. } if name == "account"),
        "{err:?}"
    );
    // An unregistered id is refused by the registry, not guessed.
    assert!(matches!(
        fa_lantern::catalog::build(
            "graph.unregistered_test",
            Params::defaults("jet.weekend").unwrap(),
            fa_lantern::catalog::Inputs::default()
        ),
        Err(LanternError::Unregistered { .. })
    ));
}

/// fa-vil6 items 1 & 3: supersession netting in tracing, projections, and
/// duplicate detection.
///
/// 1. Tainted deposit 500.00 on day 1, erroneous clean deposit 1,000.00 on
///    day 2, and its Reversal on day 3 (which reverses day 2's entry via
///    `SupersessionKind::Reverses` rather than acting as an independent third-
///    party withdrawal): all four tracing laws keep the full 500.00 tainted
///    balance (not 0), and projections (`money_flow`, `preparers`, `documents`)
///    exclude the reversed pair.
/// 2. An entry corrected via Reversal + Replacement (`SupersessionKind::Replaces`)
///    keeping the same legs is NOT flagged by `SameSameSame` or
///    `SameSameDifferent`, while two independent entries with the same legs ARE
///    flagged.
#[test]
fn supersession_netting_and_correction_lineage_exclusion() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 1, 31));
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let trust = h.account("1020");

    // E1: Tainted deposit 500.00 into Trust (1020) on Jan 2.
    let e1 = make_snapshot_entry(
        &mut h,
        VId(101),
        CommitSeq(10),
        day(2026, 1, 2),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1020", Side::Debit, usd, 50_000),
            ("4000", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    // E2: Erroneous clean deposit 1,000.00 into Trust (1020) on Jan 5.
    let e2 = make_snapshot_entry(
        &mut h,
        VId(102),
        CommitSeq(11),
        day(2026, 1, 5),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1020", Side::Debit, usd, 100_000),
            ("4000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e2_ref = fa_model::EntryRef {
        vid: e2.vid,
        entry_digest: e2.entry.entry_digest,
    };
    // E3: Reversal of E2 on Jan 6 (credits 1020 for 1,000.00). Without
    // supersession netting, FIFO/LIBR would treat E3 as a 1,000.00 withdrawal
    // that drains E1's 500.00 first!
    let e3 = make_snapshot_entry(
        &mut h,
        VId(103),
        CommitSeq(12),
        day(2026, 1, 6),
        &jan,
        EntryClass::REVERSAL,
        vec![
            ("4000", Side::Debit, usd, 100_000),
            ("1020", Side::Credit, usd, 100_000),
        ],
        vec![fa_model::Supersession {
            target: e2_ref,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        None,
        None,
        None,
        Vec::new(),
    );
    // E4: Replacement of E2 on Jan 6 with the same legs on Cash (1000) instead
    // of Trust, plus E5 which replaces E4 on the same legs to test duplicate
    // correction-lineage exclusion.
    let e4 = make_snapshot_entry(
        &mut h,
        VId(104),
        CommitSeq(13),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 25_000),
            ("1000", Side::Credit, usd, 25_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e4_ref = fa_model::EntryRef {
        vid: e4.vid,
        entry_digest: e4.entry.entry_digest,
    };
    let e5 = make_snapshot_entry(
        &mut h,
        VId(105),
        CommitSeq(14),
        day(2026, 1, 10),
        &jan,
        EntryClass::REPLACEMENT,
        vec![
            ("6000", Side::Debit, usd, 25_000),
            ("1000", Side::Credit, usd, 25_000),
        ],
        vec![fa_model::Supersession {
            target: e4_ref,
            kind: SupersessionKind::Replaces,
            reason_code: 1,
        }],
        None,
        None,
        None,
        Vec::new(),
    );
    snapshot.entries = vec![e1, e2, e3, e4, e5];

    let rows = vec![
        naive::Row {
            index: 0,
            date: day(2026, 1, 2),
            document_date: None,
            period: jan.clone(),
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "1020".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 50_000,
                },
                naive::Leg {
                    account: "4000".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 50_000,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        },
        naive::Row {
            index: 1,
            date: day(2026, 1, 5),
            document_date: None,
            period: jan.clone(),
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "1020".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 100_000,
                },
                naive::Leg {
                    account: "4000".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 100_000,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        },
        naive::Row {
            index: 2,
            date: day(2026, 1, 6),
            document_date: None,
            period: jan.clone(),
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "4000".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 100_000,
                },
                naive::Leg {
                    account: "1020".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 100_000,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: Some(1),
            replaces: None,
        },
        naive::Row {
            index: 3,
            date: day(2026, 1, 10),
            document_date: None,
            period: jan.clone(),
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "6000".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 25_000,
                },
                naive::Leg {
                    account: "1000".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 25_000,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        },
        naive::Row {
            index: 4,
            date: day(2026, 1, 10),
            document_date: None,
            period: jan,
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "6000".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 25_000,
                },
                naive::Leg {
                    account: "1000".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: 25_000,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(10),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: Some(3),
        },
    ];

    for (law, naive_law) in [
        (Law::Libr, naive::TraceLaw::Libr),
        (Law::Fifo, naive::TraceLaw::Fifo),
        (Law::Lifo, naive::TraceLaw::Lifo),
        (Law::ProRata, naive::TraceLaw::ProRata),
    ] {
        let r = run_over(
            &snapshot,
            &h.book,
            &Trace::new(law, trust, VId(101)).unwrap(),
        )
        .unwrap();
        assert_eq!(r.findings[0].statistic.value, 50_000, "{}", law.name());
        let (naive_val, _) = naive::trace(&rows, "1020", 0, day(2026, 1, 31), naive_law);
        assert_eq!(r.findings[0].statistic.value, naive_val);
    }

    // Projections fold only live postings (E1 and E5; E2+E3 reversed, E4 replaced).
    let flow = money_flow(&snapshot).unwrap();
    assert_eq!(flow.entries, 2);
    let total: i128 = flow.edges.iter().map(|e| e.mantissa).sum();
    assert_eq!(total, 50_000 + 25_000);

    // Duplicates: E4 and E5 share supersession lineage (E5 replaces E4), so
    // neither SameSameSame nor SameSameDifferent flags them.
    let sss = run_over(&snapshot, &h.book, &SameSameSame::new().unwrap()).unwrap();
    assert!(sss.findings.is_empty());
    assert!(naive::same_same_same(&rows).is_empty());
    let ssd = run_over(&snapshot, &h.book, &SameSameDifferent::new().unwrap()).unwrap();
    assert!(ssd.findings.is_empty());
    assert!(naive::same_same_different(&rows, 30).is_empty());
}

/// fa-vil6 item 2: Benford's first-digit test samples one side (Debit default)
/// of one currency (USD = 840 default) so a two-leg double-entry posting is
/// counted once, never twice, and foreign currencies / share quantities are not
/// pooled into the USD population.
#[test]
fn benford_samples_one_side_and_one_currency_without_double_counting() {
    let mut h = harness();
    let jpy = h.book.units.lookup("JPY").unwrap();
    let shares = h.book.units.lookup("SHARE").unwrap();

    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;

    // 1 USD entry (2 legs: 1 debit, 1 credit), 1 JPY entry (2 legs), 1 SHARE entry (2 legs).
    let e_usd = make_snapshot_entry(
        &mut h,
        VId(201),
        CommitSeq(20),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 12_345),
            ("1000", Side::Credit, usd, 12_345),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e_jpy = make_snapshot_entry(
        &mut h,
        VId(202),
        CommitSeq(21),
        day(2026, 1, 11),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, jpy, 900_000),
            ("1000", Side::Credit, jpy, 900_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e_shares = make_snapshot_entry(
        &mut h,
        VId(203),
        CommitSeq(22),
        day(2026, 1, 12),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, shares, 500),
            ("1000", Side::Credit, shares, 500),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    snapshot.entries = vec![e_usd, e_jpy, e_shares];

    // Default (USD = 840, side = 0 Debit): population is 1 (not 2, not 6).
    let r_usd = run_over(
        &snapshot,
        &h.book,
        &FirstDigit::with(
            Params::defaults(FirstDigit::ID)
                .unwrap()
                .set("min_population", 1)
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(r_usd.findings[0].statistic.population, 1);

    // JPY = 392, side = 1 Credit: population is 1 (the JPY credit leg).
    let r_jpy = run_over(
        &snapshot,
        &h.book,
        &FirstDigit::with(
            Params::defaults(FirstDigit::ID)
                .unwrap()
                .set("min_population", 1)
                .unwrap()
                .set("currency_iso4217", 392)
                .unwrap()
                .set("side", 1)
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(r_jpy.findings[0].statistic.population, 1);
}

#[test]
fn period_boundary_widens_document_day_spans_without_changing_work() {
    let mut h = harness();
    let effective = day(2026, 1, 10);
    assert_eq!(effective.0, 20_463);
    let mut post_document = |date, document| {
        let mut spec = Spec::simple(date, "6000", "1000", 10_000);
        spec.document_date = Some(document);
        h.post(&spec)
    };
    // These are admitted document dates on genuine 2026 postings; their
    // calendar periods need not have stored rows in this book.
    let past = post_document(effective, DateDay(i32::MIN + 1_000));
    let future = post_document(effective, DateDay(i32::MAX - 1_000));
    let ordinary = post_document(day(2026, 1, 11), day(2025, 12, 31));
    let same_period = post_document(day(2026, 1, 12), day(2026, 1, 12));
    let before = h.db.frontier().unwrap();
    let snapshot = h.snapshot();
    let procedure = PeriodBoundary::new().unwrap();
    let result = run_over(&snapshot, &h.book, &procedure).unwrap();
    assert_eq!(result.version, 1);
    assert_eq!(result.findings.len(), 3);
    for (finding, (entry, days)) in result.findings.iter().zip([
        (past, 2_147_503_111),
        (future, 2_147_462_184),
        (ordinary, 11),
    ]) {
        assert_eq!(finding.severity, Severity::Medium);
        assert_eq!(
            finding.statistic,
            Statistic {
                name: "days_between_dates".into(),
                value: days,
                scale: 0,
                population: 4,
            }
        );
        assert_eq!(
            finding.cites,
            vec![Cite::Entry(entry), Cite::Period("FY2026-P01".into())]
        );
    }
    assert!(
        result
            .findings
            .iter()
            .all(|finding| !finding.cites.contains(&Cite::Entry(same_period)))
    );
    assert_eq!(
        result.work,
        fa_lantern::Work {
            entries: 4,
            legs: 0,
            comparisons: 0,
        }
    );
    assert_eq!(
        fa_lantern::run_over_metered(&snapshot, &h.book, &procedure, Some(4), None).unwrap(),
        result
    );
    assert!(matches!(
        fa_lantern::run_over_metered(&snapshot, &h.book, &procedure, Some(3), None),
        Err(LanternError::BudgetExhausted {
            used: 4,
            budget: 3,
            ..
        })
    ));
    h.assert_cites_resolve(&result);
    assert!(
        determinism(&snapshot, &h.book, &procedure)
            .unwrap()
            .deterministic()
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// fa-vil6 item 4: cutoff.period_boundary honors `effective_period` when a
/// document is dated on the civil date shared by a normal year-end period and
/// an adjustment period (`FY2026-A1`).
#[test]
fn cutoff_honors_effective_period_discriminator_in_adjustment_periods() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    // Ensure FY2026-A1 is in the snapshot's period map (created by create_periods(2026)).
    assert!(snapshot.periods.contains_key("FY2026-A1"));
    let usd = h.usd;
    let adj_ref = fa_model::PeriodRef {
        calendar: "cal".into(),
        code: "FY2026-A1".into(),
    };

    // Entry 1: Adjusting entry in FY2026-A1 dated 2026-12-31 with document_date
    // 2026-12-31 -> same period (`FY2026-A1`), NOT a cutoff mismatch!
    let e_same = make_snapshot_entry(
        &mut h,
        VId(301),
        CommitSeq(30),
        day(2026, 12, 31),
        "FY2026-A1",
        EntryClass::ADJUSTING,
        vec![
            ("6000", Side::Debit, usd, 10_000),
            ("2000", Side::Credit, usd, 10_000),
        ],
        Vec::new(),
        Some(adj_ref.clone()),
        Some(day(2026, 12, 31)),
        None,
        Vec::new(),
    );
    // Entry 2: Adjusting entry in FY2026-A1 dated 2026-12-31 with document_date
    // 2026-11-28 (`FY2026-P11`) -> cross-period cutoff finding!
    let e_cross = make_snapshot_entry(
        &mut h,
        VId(302),
        CommitSeq(31),
        day(2026, 12, 31),
        "FY2026-A1",
        EntryClass::ADJUSTING,
        vec![
            ("6000", Side::Debit, usd, 20_000),
            ("2000", Side::Credit, usd, 20_000),
        ],
        Vec::new(),
        Some(adj_ref),
        Some(day(2026, 11, 28)),
        None,
        Vec::new(),
    );
    snapshot.entries = vec![e_same, e_cross];

    let r = run_over(&snapshot, &h.book, &PeriodBoundary::new().unwrap()).unwrap();
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].cites[0], Cite::Entry(VId(302)));
}

/// fa-vil6 item 5: graph.round_trips matches each outbound transfer and each
/// return transfer at most once (earliest unmatched return in the window), and
/// runs in O(L log L).
#[test]
fn round_trips_matches_one_to_one_without_reusing_endpoints() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;

    // 1 outbound transfer (1000 -> 1010 on Jan 10) followed by 2 returns
    // (1010 -> 1000 on Jan 11 and Jan 12) in the same amount.
    let e_out = make_snapshot_entry(
        &mut h,
        VId(401),
        CommitSeq(40),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1010", Side::Debit, usd, 50_000),
            ("1000", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e_ret1 = make_snapshot_entry(
        &mut h,
        VId(402),
        CommitSeq(41),
        day(2026, 1, 11),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 50_000),
            ("1010", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let e_ret2 = make_snapshot_entry(
        &mut h,
        VId(403),
        CommitSeq(42),
        day(2026, 1, 12),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 50_000),
            ("1010", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    snapshot.entries = vec![e_out, e_ret1, e_ret2];

    let r = run_over(&snapshot, &h.book, &RoundTrips::new().unwrap()).unwrap();
    assert_eq!(
        r.findings.len(),
        1,
        "one outbound transfer can be returned at most once"
    );
    assert_eq!(r.findings[0].cites[0], Cite::Entry(VId(401)));
    assert_eq!(r.findings[0].cites[1], Cite::Entry(VId(402)));
}

/// fa-vil6 item 6: jet.self_approved positively detects both a snapshot entry
/// carrying a self-approval vertex and a migrated entry (`EntryOrigin::Migration`)
/// whose `source_entered_by` and `source_approved_by` match.
#[test]
fn self_approved_detects_migrated_and_snapshot_self_approvals() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;

    let alice_entered = h.seal("alice@legacy.example");
    let alice_approved = h.seal("alice@legacy.example");
    let bob_approved = h.seal("bob@legacy.example");
    let mig1_id = h.seal("MIG-1");
    let mig2_id = h.seal("MIG-2");

    // 1. Migrated entry where alice both entered and approved in the source system.
    let e_mig_self = make_snapshot_entry(
        &mut h,
        VId(501),
        CommitSeq(50),
        day(2026, 1, 10),
        &jan,
        EntryClass::MIGRATION,
        vec![
            ("6000", Side::Debit, usd, 10_000),
            ("1000", Side::Credit, usd, 10_000),
        ],
        Vec::new(),
        None,
        None,
        Some(EntryOrigin::Migration {
            run_ref: VId(900),
            source_system: "legacy_erp".into(),
            source_id: mig1_id,
            source_recorded_at_ns: None,
            source_entered_by: Some(alice_entered.clone()),
            source_approved_by: Some(alice_approved),
            batch_oid: Oid([9; 32]),
        }),
        Vec::new(),
    );
    // 2. Migrated entry where alice entered and bob approved (control: clean).
    let e_mig_clean = make_snapshot_entry(
        &mut h,
        VId(502),
        CommitSeq(51),
        day(2026, 1, 11),
        &jan,
        EntryClass::MIGRATION,
        vec![
            ("6000", Side::Debit, usd, 10_000),
            ("1000", Side::Credit, usd, 10_000),
        ],
        Vec::new(),
        None,
        None,
        Some(EntryOrigin::Migration {
            run_ref: VId(900),
            source_system: "legacy_erp".into(),
            source_id: mig2_id,
            source_recorded_at_ns: None,
            source_entered_by: Some(alice_entered),
            source_approved_by: Some(bob_approved),
            batch_oid: Oid([9; 32]),
        }),
        Vec::new(),
    );
    // 3. Snapshot entry whose approval list names its own preparer (PREPARER).
    let e_snap_self = make_snapshot_entry(
        &mut h,
        VId(503),
        CommitSeq(52),
        day(2026, 1, 12),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 10_000),
            ("1000", Side::Credit, usd, 10_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        vec![(VId(901), PREPARER)],
    );
    snapshot.entries = vec![e_mig_self, e_mig_clean, e_snap_self];

    let r = run_over(&snapshot, &h.book, &SelfApproved::new().unwrap()).unwrap();
    let cited: Vec<VId> = r
        .findings
        .iter()
        .map(|f| match &f.cites[0] {
            Cite::Entry(v) => *v,
            other => panic!("expected entry cite, got {other:?}"),
        })
        .collect();
    assert_eq!(cited, vec![VId(501), VId(503)]);
}

/// fa-vil6 item 7: complexity witness across 10^2, 10^3, and 10^4 entry corpora
/// verifies that every procedure's work counters obey its registered asymptotic
/// complexity in `registries/procedures.toml`.
#[test]
fn complexity_witness_holds_across_100_1000_and_10000_entries() {
    let mut h = harness();
    let base = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let desc = h.seal("synthetic scale entry");
    let legs = vec![
        LegPayload::simple(Side::Debit, h.account("1010"), Amount::new(usd, 12_345)),
        LegPayload::simple(Side::Credit, h.account("1000"), Amount::new(usd, 12_345)),
    ];
    let totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    let template_proposal = EntryPayload {
        schema_minor: 0,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day(2026, 1, 15),
        document_date: Some(day(2026, 1, 15)),
        description: desc,
        effective_period: None,
        unit_totals: totals,
        legs,
        control: None,
        base_totals: None,
        idempotency_key: vec![1, 2, 3, 4],
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: PREPARER,
        session_ref: None,
        evidence: h.evidence.clone(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let template_entry = template_proposal.seal(Vec::new(), None).unwrap();

    for scale in [100usize, 1_000, 10_000] {
        let mut snapshot = base.clone();
        snapshot.entries = (0..scale)
            .map(|i| {
                let mut entry = template_entry.clone();
                // Vary amounts and dates so buckets are realistic while keeping
                // construction fast across 10,000 entries.
                let amount = 10_000 + (i as i128 % 97) * 100;
                entry.proposal.effective_date = day(2026, 1, 1 + (i % 28) as u8);
                entry.proposal.legs[0].amount = Amount::new(usd, amount);
                entry.proposal.legs[1].amount = Amount::new(usd, amount);
                fa_lantern::snapshot::SnapshotEntry {
                    vid: VId(10_000 + i as u128),
                    entry,
                    recorded_at: CommitSeq(100 + i as u64),
                    period: jan.clone(),
                    approvals: Vec::new(),
                }
            })
            .collect();

        let procedures: Vec<Box<dyn Procedure>> = vec![
            Box::new(RoundAmounts::new().unwrap()),
            Box::new(PeriodEndTiming::new().unwrap()),
            Box::new(PostClosing::new().unwrap()),
            Box::new(Weekend::new().unwrap()),
            Box::new(SelfApproved::new().unwrap()),
            Box::new(ThinDescriptions::new().unwrap()),
            Box::new(SameSameSame::new().unwrap()),
            Box::new(SameSameDifferent::new().unwrap()),
            Box::new(Near::new().unwrap()),
            Box::new(SequenceGaps::new().unwrap()),
            Box::new(RoundAmountDensity::new().unwrap()),
            Box::new(FirstDigit::new().unwrap()),
            Box::new(PeriodBoundary::new().unwrap()),
            Box::new(RoundTrips::new().unwrap()),
            Box::new(Structuring::new().unwrap()),
            Box::new(Trace::new(Law::Libr, h.account("1010"), VId(10_000)).unwrap()),
        ];

        for p in &procedures {
            let run = run_over(&snapshot, &h.book, p.as_ref()).unwrap();
            let row = fa_lantern::bind(p.id()).unwrap();
            assert!(
                run.work.within_registered_bound(&row.complexity, &snapshot),
                "scale={scale} procedure={} complexity='{}' work={:?}",
                run.procedure,
                row.complexity,
                run.work
            );
        }
    }
}

#[test]
fn fa_gen_labeled_scenario_corpora_calibrate_lantern_procedures() {
    use fa_gen::{GenConfig, ScenarioKind, generate};

    let mut witnessed_anywhere = BTreeSet::new();
    for scenario in ScenarioKind::ALL {
        let corpus = generate(GenConfig::new(scenario, 7));
        let (book, snapshot, posted_vids) = corpus_snapshot(&corpus);

        let procedures: Vec<Box<dyn Procedure>> = vec![
            Box::new(RoundAmounts::new().unwrap()),
            Box::new(PeriodEndTiming::new().unwrap()),
            Box::new(PostClosing::new().unwrap()),
            Box::new(Weekend::new().unwrap()),
            Box::new(SelfApproved::new().unwrap()),
            Box::new(ThinDescriptions::new().unwrap()),
            Box::new(PeriodBoundary::new().unwrap()),
            Box::new(SameSameSame::new().unwrap()),
            Box::new(SameSameDifferent::new().unwrap()),
            Box::new(SequenceGaps::new().unwrap()),
            Box::new(RoundTrips::new().unwrap()),
            Box::new(Structuring::new().unwrap()),
        ];

        for proc in &procedures {
            let res = run_over(&snapshot, &book, proc.as_ref()).unwrap();
            let cited: BTreeSet<usize> = res
                .findings
                .iter()
                .flat_map(|f| f.cites.iter())
                .filter_map(|c| match c {
                    Cite::Entry(vid) => posted_vids.iter().position(|v| v == vid),
                    _ => None,
                })
                .collect();
            let expected = corpus.expected_entries_for_procedure(proc.id());
            if scenario == ScenarioKind::CleanRetailer {
                assert!(
                    res.findings.is_empty(),
                    "clean-retailer must have 0 findings on {}",
                    proc.id()
                );
            } else {
                assert!(
                    expected.is_subset(&cited),
                    "{scenario}/{}: expected planted entries {expected:?} in cited {cited:?}",
                    proc.id()
                );
            }
        }

        // fa-1tvm: every registered procedure's counted work stays inside
        // its registered complexity class on every scenario corpus (plan
        // §11.1, "complexity bound witness-locked"). A procedure this corpus
        // cannot run (a declared input it lacks, or native bank states only
        // the bank-aware entry point supplies) is refused before it reports
        // and is listed here, never passed silently. The tracing procedures
        // declare an account and a source entry by handle: the corpus
        // supplies Operating Cash (1000) and the first entry debiting it.
        let traced = account_vid(book.book_id, "1000");
        let inputs = fa_lantern::catalog::Inputs {
            account: Some(traced),
            source: snapshot
                .entries
                .iter()
                .find(|e| {
                    e.entry
                        .proposal
                        .legs
                        .iter()
                        .any(|l| l.account_ref == traced && l.side == Side::Debit)
                })
                .map(|e| e.vid),
        };
        let mut witnessed = Vec::new();
        let mut not_run = Vec::new();
        for row in fa_lantern::catalog::registered().unwrap() {
            let built = match fa_lantern::catalog::build(
                &row.id,
                Params::defaults(&row.id).unwrap(),
                inputs,
            ) {
                Ok(built) => built,
                Err(LanternError::Parameter { name, .. }) => {
                    not_run.push(format!("{}: {name}", row.id));
                    continue;
                }
                Err(error) => panic!("{scenario}/{}: {error}", row.id),
            };
            match run_over(&snapshot, &book, built.as_ref()) {
                Ok(run) => {
                    assert!(
                        run.work.within_registered_bound(&row.complexity, &snapshot),
                        "{scenario}/{}: work {:?} exceeds its registered class {}",
                        row.id,
                        run.work,
                        row.complexity
                    );
                    witnessed.push(row.id.clone());
                }
                Err(LanternError::Parameter { name, .. }) => {
                    not_run.push(format!("{}: {name}", row.id));
                }
                // fa-kxc4: no account of this corpus holds the role, so the
                // role-selected procedure is refused before it reports.
                Err(LanternError::RoleUnassigned { role, .. }) => {
                    not_run.push(format!("{}: role {role}", row.id));
                }
                Err(error) => panic!("{scenario}/{}: {error}", row.id),
            }
        }
        println!(
            "complexity witnesses {scenario}: {} witnessed; not run: {not_run:?}",
            witnessed.len()
        );
        assert!(
            witnessed.len() >= 30,
            "{scenario}: only {} procedures witnessed; not run: {not_run:?}",
            witnessed.len()
        );
        witnessed_anywhere.extend(witnessed);
    }

    // Plain journal legs do not supply bank statements or matched bank lines.
    // Exercise the same procedure meter on the native drift and posted-cycle
    // fixtures. The cycle fixture supplies paired lines to the Lantern adapter.
    let (drift_book, drift) = bank_reconciliation_tests::drift_work_fixture();
    let (cycle_book, cycle, _) = kiting_tests::fixture();
    for (id, book, snapshot) in [
        (
            fa_lantern::bank_reconciliation::BankStatementDrift::ID,
            &drift_book.book,
            &drift,
        ),
        (fa_lantern::kiting::Kiting::ID, &cycle_book.book, &cycle),
    ] {
        let procedure =
            fa_lantern::catalog::build(id, Params::defaults(id).unwrap(), Default::default())
                .unwrap();
        let run = run_over(snapshot, book, procedure.as_ref()).unwrap();
        assert_eq!(
            run.findings.len(),
            1,
            "{id} must examine the planted bank activity"
        );
        let row = fa_lantern::bind(id).unwrap();
        assert!(
            run.work.within_registered_bound(&row.complexity, snapshot),
            "{id}: {:?}",
            run.work
        );
        witnessed_anywhere.insert(run.procedure);
    }

    // One open USD 12 posting supplies both sides. Only the journaled roles
    // select its accounts. At March 31 its January 1 debit is 89 days old.
    let mut h = harness();
    let entry = h.post(&Spec::simple(day(2026, 1, 1), "1000", "1010", 1_200));
    let cutoff = Some(day(2026, 3, 31));
    let without_roles = Snapshot::read(&h.db, &h.ctx().query(), &h.book, None, cutoff).unwrap();
    h.assign_role("1000", "suspense");
    h.assign_role("1010", "intercompany");
    let snapshot = Snapshot::read(&h.db, &h.ctx().query(), &h.book, None, cutoff).unwrap();
    for (id, role, statistic, value, scale) in [
        ("jet.suspense_aging", "suspense", "age_days", 89, 0),
        (
            "jet.intercompany_unmatched",
            "intercompany",
            "unmatched_mantissa",
            1_200,
            2,
        ),
        (
            "recon.intercompany",
            "intercompany or intercompany_activity",
            "intercompany_undeclared",
            1_200,
            2,
        ),
    ] {
        let procedure =
            fa_lantern::catalog::build(id, Params::defaults(id).unwrap(), Default::default())
                .unwrap();
        assert!(matches!(
            run_over(&without_roles, &h.book, procedure.as_ref()),
            Err(LanternError::RoleUnassigned { role: missing, .. }) if missing == role
        ));
        let run = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap();
        let [finding] = run.findings.as_slice() else {
            panic!("{id} must find the open posting once");
        };
        assert_eq!(
            finding.statistic,
            Statistic {
                name: statistic.into(),
                value,
                scale,
                population: 1
            }
        );
        assert!(finding.cites.contains(&Cite::Entry(entry)), "{id}");
        let row = fa_lantern::bind(id).unwrap();
        assert!(
            run.work.within_registered_bound(&row.complexity, &snapshot),
            "{id}: {:?}",
            run.work
        );
        witnessed_anywhere.insert(run.procedure);
    }
    let registered: BTreeSet<_> = fa_lantern::catalog::registered()
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(
        witnessed_anywhere, registered,
        "every registered procedure must have a complexity witness"
    );
}

/// fa-jt7p defects 4 & 7:
/// - A `duplicates.same_same_same` group larger than `MAX_CITES` (4,096)
///   truncates its citation list to `MAX_CITES` while preserving the full
///   group count in `statistic.value` and passing `Finding::check`.
/// - `jet.thin_descriptions` counts and reports descriptions that cannot be
///   opened under the book's seal key as `unreadable_descriptions` (`Info`),
///   never silently skipping them or misreporting them as thin.
#[test]
fn large_duplicate_group_truncates_cites_to_max_cites_and_unreadable_descriptions_are_counted() {
    let mut h = harness();
    let base = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;

    let template = make_snapshot_entry(
        &mut h,
        VId(50_000),
        CommitSeq(100),
        day(2026, 1, 15),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 10_000),
            ("1000", Side::Credit, usd, 10_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );

    let group_size = fa_lantern::MAX_CITES + 10;
    let mut snapshot = base.clone();
    snapshot.entries = (0..group_size)
        .map(|i| {
            let mut e = template.clone();
            e.vid = VId(50_000 + i as u128);
            e.recorded_at = CommitSeq(100 + i as u64);
            e
        })
        .collect();

    let sss = run_over(&snapshot, &h.book, &SameSameSame::new().unwrap()).expect(
        "a duplicate group larger than MAX_CITES must succeed without overflowing Finding::check",
    );
    assert_eq!(sss.findings.len(), 1);
    assert_eq!(sss.findings[0].statistic.value, group_size as i128);
    assert_eq!(sss.findings[0].cites.len(), fa_lantern::MAX_CITES);
    assert!(
        sss.findings[0]
            .narrative
            .contains("(the first 4096 by entry id cited)")
    );

    // Unreadable description: sealed under a foreign key.
    let mut foreign = template.clone();
    foreign.vid = VId(99_001);
    foreign.recorded_at = CommitSeq(9_001);
    foreign.entry.proposal.description = Erasable::seal(
        &"foreign-sealed description".to_string(),
        None,
        &SealKey([0xEE; 32]),
        [1; 32],
        [2; 24],
    );
    let mut thin_snap = base;
    thin_snap.entries = vec![template, foreign];
    let td = run_over(&thin_snap, &h.book, &ThinDescriptions::new().unwrap()).unwrap();
    assert_eq!(td.findings.len(), 1);
    assert_eq!(td.findings[0].severity, Severity::Info);
    assert_eq!(td.findings[0].statistic.name, "unreadable_descriptions");
    assert_eq!(td.findings[0].statistic.value, 1);
    assert_eq!(td.findings[0].statistic.population, 2);
    assert_eq!(td.findings[0].cites, vec![Cite::Entry(VId(99_001))]);
    assert!(
        td.findings[0]
            .narrative
            .contains("counted as unreadable, not thin")
    );
}

/// fa-jt7p defect 5 & budget exhaustion:
/// - `benford.first_digit` falls back to MAD-only when the eligible leg
///   population exceeds `MAX_POPULATION` (1,000,000), succeeding instead of
///   failing with an overflow error.
/// - `run_over_metered` refuses with `LanternError::BudgetExhausted` and an
///   actionable `fix_hint` at the first charge past the caller's budget
///   (fa-1tvm: mid-run, so `used` is exactly the budget plus one).
#[test]
fn benford_mad_fallback_above_one_million_legs_and_budget_exhaustion_refusal() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;

    // Build 1,001 entries each with 1,000 USD debit legs (+ 1 balancing credit leg)
    // = 1,001,000 eligible debit legs (> MAX_POPULATION = 1,000,000).
    let mut legs = Vec::with_capacity(1_001);
    for d in 0..1_000usize {
        let lead = (d % 9 + 1) as i128;
        legs.push(LegPayload::simple(
            Side::Debit,
            h.account("6000"),
            Amount::new(usd, lead * 100),
        ));
    }
    let total_debit: i128 = legs.iter().map(|l| l.amount.mantissa).sum();
    legs.push(LegPayload::simple(
        Side::Credit,
        h.account("1000"),
        Amount::new(usd, total_debit),
    ));

    let mut proposal = h.proposal(&Spec::simple(day(2026, 1, 15), "6000", "1000", 100));
    proposal.legs = legs;
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let sealed = proposal.seal(Vec::new(), None).unwrap();

    snapshot.entries = (0..1_001usize)
        .map(|i| fa_lantern::snapshot::SnapshotEntry {
            vid: VId(70_000 + i as u128),
            entry: sealed.clone(),
            recorded_at: CommitSeq(200 + i as u64),
            period: jan.clone(),
            approvals: Vec::new(),
        })
        .collect();

    let benford = run_over(&snapshot, &h.book, &FirstDigit::new().unwrap())
        .expect("Benford above 10^6 legs must succeed using MAD-only fallback");
    assert_eq!(benford.findings.len(), 1);
    assert_eq!(benford.findings[0].statistic.name, "mad");
    assert_eq!(benford.findings[0].statistic.population, 1_001_000);
    assert!(
        benford.findings[0]
            .narrative
            .contains("chi-square not computed above 1000000 legs")
    );

    // Budget exhaustion returns LanternError::BudgetExhausted with a fix hint.
    let err = fa_lantern::run_over_metered(
        &snapshot,
        &h.book,
        &FirstDigit::new().unwrap(),
        Some(10),
        None,
    )
    .expect_err("work > budget must be refused");
    assert!(matches!(
        err,
        LanternError::BudgetExhausted {
            ref procedure,
            used,
            budget: 10,
            ..
        } if procedure == "benford.first_digit" && used == 11
    ));
    assert!(
        err.fix_hint()
            .as_deref()
            .is_some_and(|f| f.contains("--effective-through"))
    );
}

/// fa-jt7p defects 6, 8 & 9:
/// `graph.structuring` filters transfers by `currency_iso4217` (default 840 =
/// USD), reports the currency's registered `scale` on `Statistic`, and agrees
/// with `fa_reference::lantern::structuring_for_unit`.
#[test]
fn structuring_respects_currency_iso4217_across_multi_unit_transfers_and_agrees_with_oracle() {
    let mut h = harness();
    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let jpy = h.book.units.lookup("JPY").unwrap();
    let share = h.book.units.lookup("SHARE").unwrap();

    // 3 USD transfers (scale 2), 3 JPY transfers (scale 0), and 3 SHARE transfers
    // all with mantissa 900_000..920_000 in 800_000..1_000_000.
    let mut entries = Vec::new();
    let mut rows = Vec::new();
    for (u_idx, (unit, scale)) in [(usd, 2u32), (jpy, 0), (share, 0)].into_iter().enumerate() {
        for step in 0..3usize {
            let idx = u_idx * 3 + step;
            let d = day(2026, 1, 10 + step as u8);
            let m = 900_000 + (step as i128) * 10_000;
            entries.push(make_snapshot_entry(
                &mut h,
                VId(80_000 + idx as u128),
                CommitSeq(300 + idx as u64),
                d,
                &jan,
                EntryClass::ORIGINAL,
                vec![
                    ("1000", Side::Debit, unit, m),
                    ("4000", Side::Credit, unit, m),
                ],
                Vec::new(),
                None,
                None,
                None,
                Vec::new(),
            ));
            rows.push(naive::Row {
                index: idx,
                date: d,
                document_date: None,
                period: jan.clone(),
                period_start: None,
                period_end: day(2026, 2, 1),
                legs: vec![
                    naive::Leg {
                        account: "1000".into(),
                        debit: true,
                        unit: unit.0,
                        scale,
                        mantissa: m,
                    },
                    naive::Leg {
                        account: "4000".into(),
                        debit: false,
                        unit: unit.0,
                        scale,
                        mantissa: m,
                    },
                ],
                preparer: "P7".into(),
                approvers: Vec::new(),
                description_chars: Some(10),
                external_ids: Vec::new(),
                recorded_after_close: false,
                reverses: None,
                replaces: None,
            });
        }
    }
    snapshot.entries = entries;

    // Default (USD = 840): only the 3 USD entries (80_000..=80_002) are cited, with scale = 2.
    let r_usd = run_over(&snapshot, &h.book, &Structuring::new().unwrap()).unwrap();
    assert_eq!(r_usd.findings.len(), 1);
    assert_eq!(r_usd.findings[0].statistic.scale, 2);
    assert_eq!(
        r_usd.findings[0].cites[2..],
        [
            Cite::Entry(VId(80_000)),
            Cite::Entry(VId(80_001)),
            Cite::Entry(VId(80_002))
        ]
    );
    assert_eq!(
        naive::structuring_for_unit(&rows, Some(usd.0), 1_000_000, 800_000, 7, 3),
        vec![("4000".into(), "1000".into(), vec![0, 1, 2])]
    );

    // JPY (ISO 4217 = 392): only the 3 JPY entries (80_003..=80_005) are cited, with scale = 0.
    let jpy_params = Params::defaults(Structuring::ID)
        .unwrap()
        .set("currency_iso4217", 392)
        .unwrap();
    let r_jpy = run_over(&snapshot, &h.book, &Structuring::with(jpy_params)).unwrap();
    assert_eq!(r_jpy.findings.len(), 1);
    assert_eq!(r_jpy.findings[0].statistic.scale, 0);
    assert_eq!(
        r_jpy.findings[0].cites[2..],
        [
            Cite::Entry(VId(80_003)),
            Cite::Entry(VId(80_004)),
            Cite::Entry(VId(80_005))
        ]
    );
    assert_eq!(
        naive::structuring_for_unit(&rows, Some(jpy.0), 1_000_000, 800_000, 7, 3),
        vec![("4000".into(), "1000".into(), vec![3, 4, 5])]
    );
}

#[test]
fn phase_19_5b_remaining_jet_digit_and_number_procedures_and_oracles() {
    use fa_lantern::digits::{FirstTwoDigits, SecondDigit};
    use fa_lantern::jet::{
        IntercompanyUnmatched, LargeRoundReversals, ManualVsRule, SuspenseAging, UnusualAccounts,
        UnusualPreparers,
    };
    use fa_lantern::numbers::{RelativeSizeFactor, ThresholdSplitting};

    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 2, 28));
    let jan = h.period_code(day(2026, 1, 15));
    let feb = h.period_code(day(2026, 2, 10));
    let usd = h.usd;

    // Install a suspense account (9999) and an intercompany account (IC10) in snapshot.accounts
    let susp_vid = account_vid(h.book.book_id, "9999");
    snapshot.accounts.insert(
        susp_vid,
        fa_journal::rows::AccountRow {
            vid: susp_vid,
            code: "9999".into(),
            name: "Unallocated Suspense Clearing".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );
    let ic_vid = account_vid(h.book.book_id, "IC10");
    snapshot.accounts.insert(
        ic_vid,
        fa_journal::rows::AccountRow {
            vid: ic_vid,
            code: "IC10".into(),
            name: "Intercompany Due From Sub".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );

    let rule_origin = Some(EntryOrigin::Rule {
        rule_version_oid: Oid([5; 32]),
        event_ref: VId(1),
        inputs_digest: [6; 32],
    });

    // 4 common entries on (6000, 1000) prepared by PREPARER with Rule origin
    let mut entries = Vec::new();
    let mut naive_rows = Vec::new();
    for i in 0..4usize {
        let m = match i {
            0 => 1_200,
            1 => 1_500,
            2 => 1_800,
            _ => 25_000, // 25_000 / 1_800 = 13.88x (>= 5.00x RSF!)
        };
        let d = day(2026, 1, 5 + i as u8);
        entries.push(make_snapshot_entry(
            &mut h,
            VId(90_000 + i as u128),
            CommitSeq(400 + i as u64),
            d,
            &jan,
            EntryClass::ORIGINAL,
            vec![
                ("6000", Side::Debit, usd, m),
                ("1000", Side::Credit, usd, m),
            ],
            Vec::new(),
            None,
            Some(d),
            rule_origin.clone(),
            Vec::new(),
        ));
        naive_rows.push(naive::Row {
            index: i,
            date: d,
            document_date: Some(d),
            period: jan.clone(),
            period_start: None,
            period_end: day(2026, 2, 1),
            legs: vec![
                naive::Leg {
                    account: "6000".into(),
                    debit: true,
                    unit: usd.0,
                    scale: 2,
                    mantissa: m,
                },
                naive::Leg {
                    account: "1000".into(),
                    debit: false,
                    unit: usd.0,
                    scale: 2,
                    mantissa: m,
                },
            ],
            preparer: "P7".into(),
            approvers: Vec::new(),
            description_chars: Some(12),
            external_ids: Vec::new(),
            recorded_after_close: false,
            reverses: None,
            replaces: None,
        });
    }

    // Entry 4: Rare account pair (7000, 2000), prepared by REVIEWER on 6000, Manual origin on rule-heavy 6000
    let mut e_rare = make_snapshot_entry(
        &mut h,
        VId(90_004),
        CommitSeq(404),
        day(2026, 1, 12),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 1_100),
            ("2000", Side::Credit, usd, 1_100),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 12)),
        None, // Intent (manual) origin
        Vec::new(),
    );
    e_rare.entry.proposal.principal_ref = REVIEWER;
    entries.push(e_rare);
    naive_rows.push(naive::Row {
        index: 4,
        date: day(2026, 1, 12),
        document_date: Some(day(2026, 1, 12)),
        period: jan.clone(),
        period_start: None,
        period_end: day(2026, 2, 1),
        legs: vec![
            naive::Leg {
                account: "6000".into(),
                debit: true,
                unit: usd.0,
                scale: 2,
                mantissa: 1_100,
            },
            naive::Leg {
                account: "2000".into(),
                debit: false,
                unit: usd.0,
                scale: 2,
                mantissa: 1_100,
            },
        ],
        preparer: "P8".into(),
        approvers: Vec::new(),
        description_chars: Some(12),
        external_ids: Vec::new(),
        recorded_after_close: false,
        reverses: None,
        replaces: None,
    });

    // Entry 5 & 6: Round amount 500_000 ($5,000.00) on Jan 30 reversed on Feb 3 (`jet.large_round_reversals`)
    let e_round = make_snapshot_entry(
        &mut h,
        VId(90_005),
        CommitSeq(405),
        day(2026, 1, 30),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1100", Side::Debit, usd, 500_000),
            ("4000", Side::Credit, usd, 500_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 30)),
        None,
        Vec::new(),
    );
    let e_round_ref = fa_model::EntryRef {
        vid: e_round.vid,
        entry_digest: e_round.entry.entry_digest,
    };
    let e_round_rev = make_snapshot_entry(
        &mut h,
        VId(90_006),
        CommitSeq(406),
        day(2026, 2, 3),
        &feb,
        EntryClass::REVERSAL,
        vec![
            ("4000", Side::Debit, usd, 500_000),
            ("1100", Side::Credit, usd, 500_000),
        ],
        vec![fa_model::Supersession {
            target: e_round_ref,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        None,
        Some(day(2026, 2, 3)),
        None,
        Vec::new(),
    );
    entries.push(e_round);
    entries.push(e_round_rev);

    // Entry 7: Stale suspense posting on 9999 dated Jan 10 (49 days old at Feb 28 > 7 days)
    let mut e_susp = make_snapshot_entry(
        &mut h,
        VId(90_007),
        CommitSeq(407),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 30_000),
            ("4000", Side::Credit, usd, 30_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 10)),
        None,
        Vec::new(),
    );
    e_susp.entry.proposal.legs[0].account_ref = susp_vid;
    entries.push(e_susp);

    // Entry 8: Unmatched intercompany posting on IC10
    let mut e_ic = make_snapshot_entry(
        &mut h,
        VId(90_008),
        CommitSeq(408),
        day(2026, 1, 15),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 75_000),
            ("4000", Side::Credit, usd, 75_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 15)),
        None,
        Vec::new(),
    );
    e_ic.entry.proposal.legs[0].account_ref = ic_vid;
    entries.push(e_ic);

    // Entries 9 & 10: Threshold splitting — two $6,000.00 (600_000) postings on (7000, 1000) within 2 days
    for (k, d) in [(9usize, day(2026, 2, 10)), (10, day(2026, 2, 11))] {
        entries.push(make_snapshot_entry(
            &mut h,
            VId(90_000 + k as u128),
            CommitSeq(400 + k as u64),
            d,
            &feb,
            EntryClass::ORIGINAL,
            vec![
                ("7000", Side::Debit, usd, 600_000),
                ("1000", Side::Credit, usd, 600_000),
            ],
            Vec::new(),
            None,
            Some(d),
            None,
            Vec::new(),
        ));
    }

    snapshot.entries = entries.clone();
    snapshot.fold_roles().unwrap();

    // fa-kxc4, planted: 9999 is named "Unallocated Suspense Clearing" and
    // IC10 "Intercompany Due From Sub", but neither holds a role, so the
    // role-selected procedures refuse rather than guess from the names.
    let planted: [(Box<dyn Procedure>, &str); 2] = [
        (Box::new(SuspenseAging::new().unwrap()), "suspense"),
        (
            Box::new(IntercompanyUnmatched::new().unwrap()),
            "intercompany",
        ),
    ];
    for (procedure, role) in planted {
        let refused = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap_err();
        assert!(
            matches!(&refused, LanternError::RoleUnassigned { role: r, .. } if r == role),
            "{refused:?}"
        );
        assert!(refused.fix_hint().unwrap().contains("fa chart role"));
    }
    // The roles, as the journal records them: real role controls folded
    // from the snapshot's own entries.
    entries.push(role_entry(&h, susp_vid, "suspense", CommitSeq(390)));
    entries.push(role_entry(&h, ic_vid, "intercompany", CommitSeq(391)));
    snapshot.entries = entries;
    snapshot.fold_roles().unwrap();
    assert_eq!(
        snapshot.roles.accounts_with("suspense"),
        BTreeSet::from([susp_vid])
    );

    // 1. jet.unusual_accounts & oracle
    let ua = run_over(&snapshot, &h.book, &UnusualAccounts::new().unwrap()).unwrap();
    assert!(!ua.findings.is_empty());
    assert!(
        witness::determinism(&snapshot, &h.book, &UnusualAccounts::new().unwrap())
            .unwrap()
            .deterministic()
    );
    assert_eq!(naive::unusual_accounts(&naive_rows, 1, 5), vec![4]);
    // Compare the production procedure and the independent oracle over the
    // same five rows, not two unrelated assertions over different populations.
    let mut shared_population = snapshot.clone();
    shared_population.entries.retain(|entry| {
        naive_rows
            .iter()
            .any(|row| entry.vid == VId(90_000 + row.index as u128))
    });
    let shared_result = run_over(
        &shared_population,
        &h.book,
        &UnusualAccounts::new().unwrap(),
    )
    .unwrap();
    let actual: BTreeSet<_> = shared_result
        .findings
        .iter()
        .filter_map(|finding| match finding.cites.first() {
            Some(Cite::Entry(vid)) => usize::try_from(vid.0 - 90_000).ok(),
            _ => None,
        })
        .collect();
    assert_eq!(
        actual,
        naive::unusual_accounts(&naive_rows, 1, 5)
            .into_iter()
            .collect()
    );

    // 2. jet.unusual_preparers
    let up = run_over(&snapshot, &h.book, &UnusualPreparers::new().unwrap()).unwrap();
    assert!(
        up.findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(90_004))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &UnusualPreparers::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 3. jet.manual_vs_rule
    let mvr = run_over(&snapshot, &h.book, &ManualVsRule::new().unwrap()).unwrap();
    assert!(
        mvr.findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(90_004))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &ManualVsRule::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 4. jet.large_round_reversals
    let lrr = run_over(&snapshot, &h.book, &LargeRoundReversals::new().unwrap()).unwrap();
    assert_eq!(lrr.findings.len(), 1);
    assert!(lrr.findings[0].cites.contains(&Cite::Entry(VId(90_005))));
    assert!(lrr.findings[0].cites.contains(&Cite::Entry(VId(90_006))));
    assert!(
        witness::determinism(&snapshot, &h.book, &LargeRoundReversals::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 5. jet.suspense_aging
    let sa = run_over(&snapshot, &h.book, &SuspenseAging::new().unwrap()).unwrap();
    assert_eq!(sa.findings.len(), 1);
    assert!(sa.findings[0].cites.contains(&Cite::Account(susp_vid)));
    assert!(
        witness::determinism(&snapshot, &h.book, &SuspenseAging::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 6. jet.intercompany_unmatched
    let icu = run_over(&snapshot, &h.book, &IntercompanyUnmatched::new().unwrap()).unwrap();
    assert_eq!(icu.findings.len(), 1);
    assert!(icu.findings[0].cites.contains(&Cite::Entry(VId(90_008))));
    assert!(
        witness::determinism(&snapshot, &h.book, &IntercompanyUnmatched::new().unwrap())
            .unwrap()
            .deterministic()
    );
    // An unmatched intercompany net of exactly i128::MIN (two credits of
    // 2^126) is a typed overflow, not a panic in its magnitude.
    let mut extreme = snapshot.clone();
    for (k, vid) in [(1u64, 90_101u128), (2, 90_102)] {
        let mut e = make_snapshot_entry(
            &mut h,
            VId(vid),
            CommitSeq(450 + k),
            day(2026, 2, 20),
            &feb,
            EntryClass::ORIGINAL,
            vec![
                ("1000", Side::Debit, usd, 1i128 << 126),
                ("4000", Side::Credit, usd, 1i128 << 126),
            ],
            Vec::new(),
            None,
            Some(day(2026, 2, 20)),
            None,
            Vec::new(),
        );
        e.entry.proposal.legs[1].account_ref = ic_vid;
        extreme.entries.push(e);
    }
    assert!(matches!(
        run_over(&extreme, &h.book, &IntercompanyUnmatched::new().unwrap()),
        Err(LanternError::Overflow(_))
    ));

    // 7. benford.second_digit & benford.first_two_digits & oracles
    let sd = run_over(
        &snapshot,
        &h.book,
        &SecondDigit::with(
            Params::defaults(SecondDigit::ID)
                .unwrap()
                .set("min_population", 1)
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(sd.findings.len(), 1);
    assert!(
        witness::determinism(&snapshot, &h.book, &SecondDigit::new().unwrap())
            .unwrap()
            .deterministic()
    );
    let naive_sd: u64 = naive::second_digit_counts_for(&naive_rows, Some(usd.0), true)
        .iter()
        .sum();
    assert_eq!(naive_sd, 5);

    let ftd = run_over(
        &snapshot,
        &h.book,
        &FirstTwoDigits::with(
            Params::defaults(FirstTwoDigits::ID)
                .unwrap()
                .set("min_population", 1)
                .unwrap(),
        ),
    )
    .unwrap();
    assert_eq!(ftd.findings.len(), 1);
    assert!(
        witness::determinism(&snapshot, &h.book, &FirstTwoDigits::new().unwrap())
            .unwrap()
            .deterministic()
    );
    let naive_ftd: u64 = naive::first_two_digits_counts_for(&naive_rows, Some(usd.0), true)
        .iter()
        .sum();
    assert_eq!(naive_ftd, 5);

    // 8. numbers.relative_size_factor & oracle
    let rsf = run_over(&snapshot, &h.book, &RelativeSizeFactor::new().unwrap()).unwrap();
    assert!(!rsf.findings.is_empty());
    assert!(
        witness::determinism(&snapshot, &h.book, &RelativeSizeFactor::new().unwrap())
            .unwrap()
            .deterministic()
    );
    let oracle_rsf = naive::relative_size_factor_by_account(&naive_rows, 3, 50_000);
    assert_eq!(oracle_rsf.len(), 1);
    assert_eq!(oracle_rsf[0].0, "6000");

    // 9. numbers.threshold_splitting
    let ts = run_over(&snapshot, &h.book, &ThresholdSplitting::new().unwrap()).unwrap();
    assert_eq!(ts.findings.len(), 1);
    assert!(ts.findings[0].cites.contains(&Cite::Entry(VId(90_009))));
    assert!(ts.findings[0].cites.contains(&Cite::Entry(VId(90_010))));
    assert!(
        witness::determinism(&snapshot, &h.book, &ThresholdSplitting::new().unwrap())
            .unwrap()
            .deterministic()
    );
}

#[test]
fn phase_19_5b_fnx_graph_procedures_with_cgse_witnesses() {
    use fa_lantern::graph::{
        CircularFlows, Communities, Concentration, IdentityResolution, Layering,
        RelatedPartyExposure, ShellSignature,
    };

    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 1, 31));
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let seal_key = h.book.seal_key.clone();
    let seal = |s: &str, tag: u8| {
        Erasable::seal(
            &s.to_string(),
            None,
            &seal_key,
            [tag; 32],
            [tag.wrapping_add(1); 24],
        )
    };

    // Populate REA parties and relationships for graph.related_party_exposure,
    // graph.shell_signature, and graph.identity_resolution
    let p_root = fa_model::party_vid(h.book.book_id, "HOLDCO");
    let p_root_val = fa_model::party_value_vid(h.book.book_id, "HOLDCO");
    let p_aff1 = fa_model::party_vid(h.book.book_id, "AFFIL-1");
    let p_aff1_val = fa_model::party_value_vid(h.book.book_id, "AFFIL-1");
    let p_aff2 = fa_model::party_vid(h.book.book_id, "AFFIL-2");
    let p_aff2_val = fa_model::party_value_vid(h.book.book_id, "AFFIL-2");

    snapshot.rea.parties.insert(
        p_root,
        fa_journal::rea::PartyRow {
            vid: p_root,
            dimension_value_vid: p_root_val,
            code: "HOLDCO".into(),
            kind: fa_model::PartyKind::RelatedEntity,
            name: seal("Parent HoldCo", 1),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
            created_at: CommitSeq(1),
        },
    );
    snapshot.rea.parties.insert(
        p_aff1,
        fa_journal::rea::PartyRow {
            vid: p_aff1,
            dimension_value_vid: p_aff1_val,
            code: "AFFIL-1".into(),
            kind: fa_model::PartyKind::Vendor,
            name: seal("Affiliate One LLC", 2),
            identifiers: vec![("bank_account".into(), seal("IBAN-SHARED-777", 3))],
            external_ids: Vec::new(),
            created_at: CommitSeq(2),
        },
    );
    snapshot.rea.parties.insert(
        p_aff2,
        fa_journal::rea::PartyRow {
            vid: p_aff2,
            dimension_value_vid: p_aff2_val,
            code: "AFFIL-2".into(),
            kind: fa_model::PartyKind::Vendor,
            name: seal("Affiliate Two LLC", 4),
            identifiers: vec![("bank_account".into(), seal("IBAN-SHARED-777", 5))],
            external_ids: Vec::new(),
            created_at: CommitSeq(3),
        },
    );
    snapshot
        .rea
        .relationships
        .push(fa_journal::rea::RelationshipRow {
            eid: fgdb_types::EId(1),
            spec: fa_model::RelationshipSpec {
                from: p_root,
                to: p_aff1,
                kind: fa_model::RelationshipKind::Controls,
                basis: "majority_voting_control".into(),
                valid_from: day(2026, 1, 1),
                valid_to: None,
            },
            recorded_at: CommitSeq(4),
            control_entry: VId(500),
        });

    // Build a 3-cycle (1000 -> 1010 -> 1020 -> 1000) and a 3-hop layering chain
    // (4000 -> 1000 -> 1010 -> 6000), attaching p_aff1_val on the first entry
    let mut e1 = make_snapshot_entry(
        &mut h,
        VId(91_001),
        CommitSeq(501),
        day(2026, 1, 5),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1010", Side::Debit, usd, 100_000),
            ("1000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 5)),
        None,
        Vec::new(),
    );
    e1.entry.proposal.legs[0]
        .dimension_set
        .push((fa_model::PARTY_DIMENSION, p_aff1_val));
    e1.entry.proposal.evidence.clear();
    let mut e2 = make_snapshot_entry(
        &mut h,
        VId(91_002),
        CommitSeq(502),
        day(2026, 1, 6),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1020", Side::Debit, usd, 95_000),
            ("1010", Side::Credit, usd, 95_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 6)),
        None,
        Vec::new(),
    );
    e2.entry.proposal.evidence.clear();
    let mut e3 = make_snapshot_entry(
        &mut h,
        VId(91_003),
        CommitSeq(503),
        day(2026, 1, 7),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 90_000),
            ("1020", Side::Credit, usd, 90_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 7)),
        None,
        Vec::new(),
    );
    e3.entry.proposal.evidence.clear();
    let mut e4 = make_snapshot_entry(
        &mut h,
        VId(91_004),
        CommitSeq(504),
        day(2026, 1, 8),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 85_000),
            ("1020", Side::Credit, usd, 85_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 8)),
        None,
        Vec::new(),
    );
    e4.entry.proposal.evidence.clear();
    snapshot.entries = vec![e1, e2, e3, e4];

    // 1. graph.circular_flows
    let cf = run_over(&snapshot, &h.book, &CircularFlows::new().unwrap()).unwrap();
    assert!(!cf.findings.is_empty());
    assert!(cf.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &CircularFlows::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 2. graph.layering
    let lay = run_over(&snapshot, &h.book, &Layering::new().unwrap()).unwrap();
    assert!(!lay.findings.is_empty());
    assert!(lay.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &Layering::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 3. graph.communities
    let comm = run_over(&snapshot, &h.book, &Communities::new().unwrap()).unwrap();
    // The triangle plus tail is split into Louvain communities whose
    // internal shares miss the threshold. Version 2's whole-component
    // fallback incorrectly reported its unavoidable 100% internal share.
    assert!(comm.findings.is_empty(), "{:?}", comm.findings);
    // The isolated three-cycle is a real positive: all incident volume
    // remains among its three accounts. Keep the other procedures' original
    // four-entry fixture unchanged.
    let mut community_snapshot = snapshot.clone();
    community_snapshot.entries.truncate(3);
    let comm = run_over(&community_snapshot, &h.book, &Communities::new().unwrap()).unwrap();
    assert_eq!(comm.findings.len(), 1);
    assert_eq!(comm.findings[0].version, 3);
    assert_eq!(
        comm.findings[0].statistic,
        Statistic {
            name: "internal_share_bps".into(),
            value: 10_000,
            scale: 0,
            population: 3,
        }
    );
    let mut expected_accounts = [h.account("1000"), h.account("1010"), h.account("1020")];
    expected_accounts.sort();
    let expected_cites: Vec<Cite> = expected_accounts.into_iter().map(Cite::Account).collect();
    assert_eq!(comm.findings[0].cites, expected_cites);
    assert!(comm.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&community_snapshot, &h.book, &Communities::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 4. graph.related_party_exposure
    let rpe = run_over(&snapshot, &h.book, &RelatedPartyExposure::new().unwrap()).unwrap();
    assert_eq!(rpe.findings.len(), 1);
    assert!(rpe.findings[0].cites.contains(&Cite::Entry(VId(91_001))));
    assert!(rpe.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &RelatedPartyExposure::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 5. graph.shell_signature
    let ss = run_over(&snapshot, &h.book, &ShellSignature::new().unwrap()).unwrap();
    assert!(!ss.findings.is_empty());
    assert!(ss.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &ShellSignature::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 6. graph.concentration
    let conc = run_over(&snapshot, &h.book, &Concentration::new().unwrap()).unwrap();
    assert!(!conc.findings.is_empty());
    assert!(conc.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &Concentration::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // 7. graph.identity_resolution
    let ir = run_over(&snapshot, &h.book, &IdentityResolution::new().unwrap()).unwrap();
    assert_eq!(ir.findings.len(), 1);
    assert!(ir.findings[0].cites.contains(&Cite::Principal(p_aff1)));
    assert!(ir.findings[0].cites.contains(&Cite::Principal(p_aff2)));
    assert!(ir.findings[0].narrative.contains("cgse_witness="));
    assert!(
        witness::determinism(&snapshot, &h.book, &IdentityResolution::new().unwrap())
            .unwrap()
            .deterministic()
    );
}

#[test]
fn inventory_aging_preserves_native_thresholds_and_exact_wide_day_severity() {
    use fa_lantern::aging::InventoryAging;

    let mut h = harness();
    let ctx = h.ctx();
    let spec = AccountRoleSpec {
        account: h.account("1000"),
        role: "inventory".into(),
        assigned: true,
    };
    let description = h.seal("native inventory duration control");
    h.runtime
        .block_on(record_account_role(
            &mut h.db,
            &ctx,
            &h.book,
            &spec,
            PREPARER,
            b"inventory-duration-role",
            description,
            &Capability::embedded(PREPARER, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap();
    let entry = h.post(&Spec::simple(day(2026, 1, 1), "1000", "4000", 10_000));
    let before = h.db.frontier().unwrap();
    let snapshot = h.snapshot();
    let procedure = |threshold| {
        InventoryAging::with(
            Params::defaults(InventoryAging::ID)
                .unwrap()
                .set("stale_days", threshold)
                .unwrap(),
        )
    };
    let expected = Statistic {
        name: "stale_inventory_balance".into(),
        value: 10_000,
        scale: 2,
        population: 1,
    };
    // Jan 1 through Apr 30 is 119 civil days. The threshold is strict,
    // while high severity begins at twice the threshold, inclusively.
    for (threshold, severity) in [
        (59, Some(Severity::High)),
        (60, Some(Severity::Medium)),
        (118, Some(Severity::Medium)),
        (119, None),
        (4_294_967_295, None),
    ] {
        let result = run_over(&snapshot, &h.book, &procedure(threshold)).unwrap();
        assert_eq!(result.findings.len(), usize::from(severity.is_some()));
        if let Some(severity) = severity {
            assert_eq!(result.findings[0].severity, severity);
            assert_eq!(result.findings[0].statistic, expected);
            assert!(result.findings[0].narrative.contains("119 day(s)"));
            assert!(
                result.findings[0]
                    .cites
                    .contains(&Cite::Account(h.account("1000")))
            );
            assert!(
                result.findings[0]
                    .cites
                    .contains(&Cite::Leg { entry, ordinal: 0 })
            );
            h.assert_cites_resolve(&result);
        }
    }
    assert!(
        witness::determinism(&snapshot, &h.book, &procedure(60))
            .unwrap()
            .deterministic()
    );

    // Date-only perturbations test the arithmetic domain, not admission of
    // extreme dates or validity of the resulting posting certificate.
    let mut wide = snapshot.clone();
    wide.coordinate.effective_through = Some(DateDay(i32::MAX));
    wide.entries
        .iter_mut()
        .find(|item| item.vid == entry)
        .unwrap()
        .entry
        .proposal
        .effective_date = DateDay(i32::MIN);
    wide.fold_roles().unwrap();
    for (threshold, severity) in [
        (2_147_483_647, Some(Severity::High)),
        (2_147_483_648, Some(Severity::Medium)),
        (4_294_967_294, Some(Severity::Medium)),
        (4_294_967_295, None),
    ] {
        let result = run_over(&wide, &h.book, &procedure(threshold)).unwrap();
        assert_eq!(result.findings.len(), usize::from(severity.is_some()));
        if let Some(severity) = severity {
            assert_eq!(result.findings[0].severity, severity);
            assert_eq!(result.findings[0].statistic, expected);
            assert!(result.findings[0].narrative.contains("4294967295 day(s)"));
        }
    }
    for invalid in [-1, 0, 4_294_967_296] {
        assert!(matches!(
            run_over(&snapshot, &h.book, &procedure(invalid)),
            Err(LanternError::Parameter { name, .. }) if name == "stale_days"
        ));
    }
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn phase_19_5b_reconciliation_completeness_and_audit_procedures() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_lantern::aging::InventoryAging;
    use fa_lantern::cutoff::{
        ConfirmCoverage, ExpenseCapitalization, PartyMasterChanges, PayrollGhost,
        ReconAttestedRegisterCompare, ReconIntercompany, ReconLapping, ReversalPatterns,
        SubsequentEvents, UnrecordedLiabilities,
    };

    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 4, 30));
    let jan = h.period_code(day(2026, 1, 15));
    let feb = h.period_code(day(2026, 2, 10));
    let usd = h.usd;
    let seal_key = h.book.seal_key.clone();
    let seal = |s: &str, tag: u8| {
        Erasable::seal(
            &s.to_string(),
            None,
            &seal_key,
            [tag; 32],
            [tag.wrapping_add(1); 24],
        )
    };

    // Add an intercompany account IC20 and an inventory account 1300
    let ic_vid = account_vid(h.book.book_id, "IC20");
    snapshot.accounts.insert(
        ic_vid,
        fa_journal::rows::AccountRow {
            vid: ic_vid,
            code: "IC20".into(),
            name: "Intercompany Receivable".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );
    let inv_vid = account_vid(h.book.book_id, "1300");
    snapshot.accounts.insert(
        inv_vid,
        fa_journal::rows::AccountRow {
            vid: inv_vid,
            code: "1300".into(),
            name: "Merchandise Inventory".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );
    let capex_vid = account_vid(h.book.book_id, "1500");
    snapshot.accounts.insert(
        capex_vid,
        fa_journal::rows::AccountRow {
            vid: capex_vid,
            code: "1500".into(),
            name: "Network Property & CapEx".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );
    let payroll_vid = account_vid(h.book.book_id, "6300");
    snapshot.accounts.insert(
        payroll_vid,
        fa_journal::rows::AccountRow {
            vid: payroll_vid,
            code: "6300".into(),
            name: "Wages & Salaries Expense".into(),
            account_type: AccountType::EXPENSE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );

    // Parties for lapping & payroll & master changes
    let pa = fa_model::party_vid(h.book.book_id, "CUST-A");
    let pa_val = fa_model::party_value_vid(h.book.book_id, "CUST-A");
    let pb = fa_model::party_vid(h.book.book_id, "CUST-B");
    let pb_val = fa_model::party_value_vid(h.book.book_id, "CUST-B");
    snapshot.rea.parties.insert(
        pa,
        fa_journal::rea::PartyRow {
            vid: pa,
            dimension_value_vid: pa_val,
            code: "CUST-A".into(),
            kind: fa_model::PartyKind::Customer,
            name: seal("Customer A", 10),
            identifiers: vec![("bank".into(), seal("SHARED-BANK-1", 11))],
            external_ids: Vec::new(),
            created_at: CommitSeq(1),
        },
    );
    snapshot.rea.parties.insert(
        pb,
        fa_journal::rea::PartyRow {
            vid: pb,
            dimension_value_vid: pb_val,
            code: "CUST-B".into(),
            kind: fa_model::PartyKind::Customer,
            name: seal("Customer B", 12),
            identifiers: vec![("bank".into(), seal("SHARED-BANK-1", 13))],
            external_ids: Vec::new(),
            created_at: CommitSeq(2),
        },
    );

    // Mark FY2026-P01 as soft-closed for subsequent events review
    snapshot.transitions.insert(
        jan.clone(),
        vec![fa_lantern::Transition {
            recorded_at: CommitSeq(590),
            from: PeriodState::Open,
            to: PeriodState::SoftClosed,
        }],
    );

    // 1. Intercompany imbalance entry on IC20
    let mut e_ic = make_snapshot_entry(
        &mut h,
        VId(92_001),
        CommitSeq(601),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 40_000),
            ("4000", Side::Credit, usd, 40_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 10)),
        None,
        Vec::new(),
    );
    e_ic.entry.proposal.legs[0].account_ref = ic_vid;

    // 2. Lapping triple on AR (1100):
    //    - Jan 10: CUST-A debit 50_000
    //    - Jan 12: CUST-B credit 50_000
    //    - Jan 15: CUST-A credit 50_000
    let mut e_lap1 = make_snapshot_entry(
        &mut h,
        VId(92_002),
        CommitSeq(602),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1200", Side::Debit, usd, 50_000),
            ("4000", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 10)),
        None,
        Vec::new(),
    );
    e_lap1.entry.proposal.legs[0]
        .dimension_set
        .push((fa_model::PARTY_DIMENSION, pa_val));
    let mut e_lap2 = make_snapshot_entry(
        &mut h,
        VId(92_003),
        CommitSeq(603),
        day(2026, 1, 12),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 50_000),
            ("1200", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 12)),
        None,
        Vec::new(),
    );
    e_lap2.entry.proposal.legs[1]
        .dimension_set
        .push((fa_model::PARTY_DIMENSION, pb_val));
    let mut e_lap3 = make_snapshot_entry(
        &mut h,
        VId(92_004),
        CommitSeq(604),
        day(2026, 1, 15),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 50_000),
            ("1200", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 15)),
        None,
        Vec::new(),
    );
    e_lap3.entry.proposal.legs[1]
        .dimension_set
        .push((fa_model::PARTY_DIMENSION, pa_val));

    // 3. Unrecorded liability: effective Feb 10 (FY2026-P02), document_date Jan 25 (FY2026-P01), touches 6000 Expense
    let e_unrec = make_snapshot_entry(
        &mut h,
        VId(92_005),
        CommitSeq(605),
        day(2026, 2, 10),
        &feb,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 120_000),
            ("2000", Side::Credit, usd, 120_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 25)),
        None,
        Vec::new(),
    );

    // 4. Subsequent event + cross-period reversal pattern: Adjusting/Reversal in Feb reversing Jan entry
    let e_jan_orig = make_snapshot_entry(
        &mut h,
        VId(92_011),
        CommitSeq(601),
        day(2026, 1, 28),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1200", Side::Debit, usd, 200_000),
            ("4000", Side::Credit, usd, 200_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 28)),
        None,
        Vec::new(),
    );
    let e_orig_ref = fa_model::EntryRef {
        vid: e_jan_orig.vid,
        entry_digest: e_jan_orig.entry.entry_digest,
    };
    let e_subseq = make_snapshot_entry(
        &mut h,
        VId(92_006),
        CommitSeq(606),
        day(2026, 2, 5),
        &feb,
        EntryClass::REVERSAL,
        vec![
            ("4000", Side::Debit, usd, 200_000),
            ("1200", Side::Credit, usd, 200_000),
        ],
        vec![fa_model::Supersession {
            target: e_orig_ref,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        None,
        Some(day(2026, 2, 5)),
        None,
        Vec::new(),
    );

    // 5. Party master change control entry at CommitSeq(600) for CUST-A
    let upd_bytes = fa_model::PartyIdentifierUpdate {
        party_vid: pa,
        identifiers: vec![("bank".into(), seal("NEW-IBAN", 14))],
    }
    .encode()
    .unwrap();
    let mut e_ctrl = make_snapshot_entry(
        &mut h,
        VId(92_007),
        CommitSeq(600),
        day(2026, 1, 9),
        "",
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 100),
            ("4000", Side::Credit, usd, 100),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    e_ctrl.entry.proposal.class = EntryClass::SCHEMA_CONTROL;
    e_ctrl.entry.proposal.legs.clear();
    e_ctrl.entry.proposal.unit_totals.clear();
    e_ctrl.entry.proposal.control = Some(fa_model::ControlPayload::SchemaChange {
        kind: fa_model::rea::SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
        canonical_bytes: upd_bytes,
    });

    // 6. Payroll ghost entry (weekend payroll disbursement on Saturday Feb 14)
    let mut e_pay = make_snapshot_entry(
        &mut h,
        VId(92_008),
        CommitSeq(608),
        day(2026, 2, 14),
        &feb,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 350_000),
            ("1000", Side::Credit, usd, 350_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 2, 14)),
        None,
        Vec::new(),
    );
    e_pay.entry.proposal.legs[0].account_ref = payroll_vid;
    e_pay.entry.proposal.legs[0]
        .dimension_set
        .push((fa_model::PARTY_DIMENSION, pa_val));

    // 7. Improper expense capitalization: Debit 1500 CapEx, Credit 6000 Expense
    let mut e_capex = make_snapshot_entry(
        &mut h,
        VId(92_009),
        CommitSeq(609),
        day(2026, 1, 20),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 800_000),
            ("6000", Side::Credit, usd, 800_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 20)),
        None,
        Vec::new(),
    );
    e_capex.entry.proposal.legs[0].account_ref = capex_vid;

    // 8. Stale inventory on 1300 dated Jan 2 (118 days without relief by Apr 30 > 90 days)
    let mut e_inv = make_snapshot_entry(
        &mut h,
        VId(92_010),
        CommitSeq(610),
        day(2026, 1, 2),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 250_000),
            ("2000", Side::Credit, usd, 250_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 2)),
        None,
        Vec::new(),
    );
    e_inv.entry.proposal.legs[0].account_ref = inv_vid;

    snapshot.entries = vec![
        e_ic, e_lap1, e_lap2, e_lap3, e_unrec, e_jan_orig, e_subseq, e_ctrl, e_pay, e_capex, e_inv,
    ];
    snapshot.fold_roles().unwrap();
    // fa-kxc4, planted: 1500 "Network Property & CapEx" and 1300 "Merchandise
    // Inventory" hold no role, so the role-selected procedures refuse rather
    // than guess from the names.
    let planted: [Box<dyn Procedure>; 6] = [
        Box::new(ReconLapping::new().unwrap()),
        Box::new(ExpenseCapitalization::new().unwrap()),
        Box::new(InventoryAging::new().unwrap()),
        Box::new(ReconIntercompany::new().unwrap()),
        Box::new(PayrollGhost::new().unwrap()),
        Box::new(ConfirmCoverage::new().unwrap()),
    ];
    for procedure in planted {
        let refused = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap_err();
        assert!(
            matches!(&refused, LanternError::RoleUnassigned { procedure: p, .. } if p == procedure.id()),
            "{refused:?}"
        );
    }
    // The role-selected procedures read roles, from real role controls.
    snapshot.entries.extend([
        role_entry(&h, ic_vid, "intercompany", CommitSeq(399)),
        role_entry(&h, h.account("1200"), "receivable", CommitSeq(398)),
        role_entry(&h, h.account("2000"), "payable", CommitSeq(397)),
        role_entry(&h, capex_vid, "fixed_asset", CommitSeq(396)),
        role_entry(&h, inv_vid, "inventory", CommitSeq(395)),
        role_entry(&h, payroll_vid, "payroll", CommitSeq(394)),
        role_entry(&h, h.account("1000"), "cash", CommitSeq(393)),
        role_entry(&h, h.account("1010"), "cash", CommitSeq(392)),
        role_entry(&h, h.account("1020"), "cash", CommitSeq(391)),
    ]);
    snapshot.fold_roles().unwrap();

    // Add a RegisterEquals attestation on Cash (1000) in FY2026-P01 claiming 999_999 (diverging from fold)
    let reg_claim = RegisterEqualsClaim {
        account: h.account("1000"),
        unit_id: usd.0,
        period: jan.clone(),
        entity: None,
        mantissa: 999_999,
        as_of_effective: day(2026, 1, 31),
        evaluated_known_at: CommitSeq(700),
        fold_digest: [0xAB; 32],
    };
    let cell = reg_claim.cell_digest();
    snapshot.attestations.insert(
        VId(95_001),
        StoredAttestation {
            attestation: Attestation {
                book_id: h.book.book_id,
                claim: AttestationClaim::RegisterEquals(reg_claim),
                subject: Subject::Cell(cell),
                principal: REVIEWER,
                evidence_refs: Vec::new(),
            },
            signed_digest: [0xCD; 32],
            binding: CapabilityBinding {
                profile: Profile::Human,
                capability_commitment: [0xEF; 32],
            },
            signature: None,
        },
    );

    // Run and verify all 10 reconciliation/completeness/audit + inventory aging procedures:
    let r_ic = run_over(&snapshot, &h.book, &ReconIntercompany::new().unwrap()).unwrap();
    assert_eq!(r_ic.findings.len(), 1);
    assert_eq!(r_ic.findings[0].severity, Severity::Critical);
    assert!(
        witness::determinism(&snapshot, &h.book, &ReconIntercompany::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_lap = run_over(&snapshot, &h.book, &ReconLapping::new().unwrap()).unwrap();
    assert_eq!(r_lap.version, 4);
    assert_eq!(r_lap.findings.len(), 1);
    assert_eq!(r_lap.findings[0].version, 4);
    assert_eq!(r_lap.findings[0].severity, Severity::High);
    assert_eq!(
        r_lap.findings[0].statistic,
        Statistic::count("settlement_delay_days", 5, 3)
    );
    let lapping = |window| {
        ReconLapping::with(
            Params::defaults(ReconLapping::ID)
                .unwrap()
                .set("window_days", window)
                .unwrap(),
        )
    };
    for (window, count) in [(2, 0), (3, 1), (4_294_967_295, 1)] {
        let result = run_over(&snapshot, &h.book, &lapping(window)).unwrap();
        assert_eq!(result.findings.len(), count);
        if count == 1 {
            assert_eq!(result.findings, r_lap.findings);
        }
    }
    // This existing hostile snapshot is not a native admission fixture.
    // Keep only the planted wave and role controls, then span all DateDay
    // values to check both window comparisons and the reported delay.
    let mut wide_lap = snapshot.clone();
    wide_lap.coordinate.effective_through = Some(DateDay(i32::MAX));
    wide_lap.entries.retain(|entry| {
        [VId(92_002), VId(92_003), VId(92_004)].contains(&entry.vid)
            || entry.entry.proposal.class == EntryClass::SCHEMA_CONTROL
    });
    for (vid, date) in [
        (VId(92_002), i32::MIN),
        (VId(92_003), 0),
        (VId(92_004), i32::MAX),
    ] {
        wide_lap
            .entries
            .iter_mut()
            .find(|entry| entry.vid == vid)
            .unwrap()
            .entry
            .proposal
            .effective_date = DateDay(date);
    }
    wide_lap.fold_roles().unwrap();
    let retained_lapping = fa_lantern::catalog::build_version(
        ReconLapping::ID,
        2,
        Params::defaults(ReconLapping::ID)
            .unwrap()
            .set("window_days", i128::from(u32::MAX))
            .unwrap(),
        fa_lantern::catalog::Inputs::default(),
    )
    .unwrap();
    assert!(matches!(
        run_over(&wide_lap, &h.book, retained_lapping.as_ref()),
        Err(LanternError::Overflow("lapping day span"))
    ));
    assert!(
        run_over(&wide_lap, &h.book, &lapping(2_147_483_647))
            .unwrap()
            .findings
            .is_empty()
    );
    let wide_result = run_over(&wide_lap, &h.book, &lapping(4_294_967_295)).unwrap();
    assert_eq!(wide_result.findings.len(), 1);
    assert_eq!(wide_result.findings[0].severity, Severity::High);
    assert_eq!(wide_result.findings[0].cites, r_lap.findings[0].cites);
    assert_eq!(
        wide_result.findings[0].statistic,
        Statistic::count("settlement_delay_days", 4_294_967_295, 3)
    );
    for invalid in [-1, 0, 4_294_967_296] {
        assert!(matches!(
            run_over(&snapshot, &h.book, &lapping(invalid)),
            Err(LanternError::Parameter { name, .. }) if name == "window_days"
        ));
    }
    assert!(
        witness::determinism(&snapshot, &h.book, &ReconLapping::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_b2b = run_over(
        &snapshot,
        &h.book,
        &ReconAttestedRegisterCompare::new().unwrap(),
    )
    .unwrap();
    assert_eq!(r_b2b.findings.len(), 1);
    assert_eq!(r_b2b.findings[0].severity, Severity::Critical);
    assert!(
        witness::determinism(
            &snapshot,
            &h.book,
            &ReconAttestedRegisterCompare::new().unwrap(),
        )
        .unwrap()
        .deterministic()
    );

    let r_ul = run_over(&snapshot, &h.book, &UnrecordedLiabilities::new().unwrap()).unwrap();
    assert!(!r_ul.findings.is_empty());
    assert!(
        r_ul.findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(92_005))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &UnrecordedLiabilities::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_sub = run_over(&snapshot, &h.book, &SubsequentEvents::new().unwrap()).unwrap();
    assert!(!r_sub.findings.is_empty());
    assert!(
        r_sub
            .findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(92_006))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &SubsequentEvents::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_pmc = run_over(&snapshot, &h.book, &PartyMasterChanges::new().unwrap()).unwrap();
    assert!(!r_pmc.findings.is_empty());
    assert!(
        r_pmc
            .findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(92_007))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &PartyMasterChanges::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_pg = run_over(&snapshot, &h.book, &PayrollGhost::new().unwrap()).unwrap();
    assert!(!r_pg.findings.is_empty());
    assert!(
        r_pg.findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(92_008))))
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &PayrollGhost::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_cap = run_over(&snapshot, &h.book, &ExpenseCapitalization::new().unwrap()).unwrap();
    assert_eq!(r_cap.findings.len(), 1);
    assert!(r_cap.findings[0].cites.contains(&Cite::Entry(VId(92_009))));
    assert!(
        witness::determinism(&snapshot, &h.book, &ExpenseCapitalization::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_inv = run_over(&snapshot, &h.book, &InventoryAging::new().unwrap()).unwrap();
    assert_eq!(r_inv.findings.len(), 1);
    assert!(r_inv.findings[0].cites.contains(&Cite::Account(inv_vid)));
    assert!(
        witness::determinism(&snapshot, &h.book, &InventoryAging::new().unwrap())
            .unwrap()
            .deterministic()
    );
    // A reversal dated after the as-of day did not exist on it: the stale
    // position on Apr 30 is reported all the same.
    let mut reversed_later = snapshot.clone();
    let stale = reversed_later
        .entries
        .iter()
        .find(|e| e.vid == VId(92_010))
        .unwrap();
    let stale_ref = fa_model::EntryRef {
        vid: stale.vid,
        entry_digest: stale.entry.entry_digest,
    };
    let may = h.period_code(day(2026, 5, 15));
    let mut reversal = make_snapshot_entry(
        &mut h,
        VId(92_099),
        CommitSeq(699),
        day(2026, 5, 15),
        &may,
        EntryClass::REVERSAL,
        vec![
            ("2000", Side::Debit, usd, 250_000),
            ("1000", Side::Credit, usd, 250_000),
        ],
        vec![fa_model::Supersession {
            target: stale_ref,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        None,
        Some(day(2026, 5, 15)),
        None,
        Vec::new(),
    );
    reversal.entry.proposal.legs[1].account_ref = inv_vid;
    reversed_later.entries.push(reversal);
    // The later reversal nets the stale entry out of the whole snapshot's
    // stream, but not out of the stream as of Apr 30.
    let vids = |entries: Vec<&fa_lantern::SnapshotEntry>| -> Vec<VId> {
        entries.iter().map(|e| e.vid).collect()
    };
    let whole = vids(reversed_later.live_postings().unwrap());
    assert!(!whole.contains(&VId(92_010)), "{whole:?}");
    let as_of = vids(
        reversed_later
            .live_postings_through(Some(day(2026, 4, 30)))
            .unwrap(),
    );
    assert!(as_of.contains(&VId(92_010)), "{as_of:?}");
    let later = run_over(&reversed_later, &h.book, &InventoryAging::new().unwrap()).unwrap();
    assert_eq!(later.findings, r_inv.findings);

    let r_rev = run_over(&snapshot, &h.book, &ReversalPatterns::new().unwrap()).unwrap();
    assert_eq!(r_rev.findings.len(), 1);
    assert!(r_rev.findings[0].cites.contains(&Cite::Entry(VId(92_006))));
    assert!(
        witness::determinism(&snapshot, &h.book, &ReversalPatterns::new().unwrap())
            .unwrap()
            .deterministic()
    );

    let r_cc = run_over(&snapshot, &h.book, &ConfirmCoverage::new().unwrap()).unwrap();
    assert!(!r_cc.findings.is_empty());
    assert!(
        witness::determinism(&snapshot, &h.book, &ConfirmCoverage::new().unwrap())
            .unwrap()
            .deterministic()
    );
}

/// A native Replace publishes two successors of one target. A later Replace
/// therefore gives the chain two possible witnesses; the registered entry_vid
/// tie-break must select the least VID independently of snapshot row order.
#[test]
fn reversal_patterns_choose_the_least_native_replacement_successor() {
    use fa_lantern::cutoff::ReversalPatterns;
    use fa_model::{EntryRef, Supersession};

    fn replace(h: &mut Harness, target: VId, cents: i128) -> (EntryRef, EntryRef) {
        let (original, _) = read_entry(&h.db, target).unwrap().unwrap();
        let target = EntryRef {
            vid: target,
            entry_digest: original.entry_digest,
        };
        let spec = Spec::simple(original.proposal.effective_date, "6000", "1000", cents);
        let mut reversal = h.proposal(&spec);
        reversal.class = EntryClass::REVERSAL;
        reversal.legs = original.proposal.legs.clone();
        for leg in &mut reversal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
        reversal.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        let mut replacement = h.proposal(&spec);
        replacement.class = EntryClass::REPLACEMENT;
        replacement.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Replaces,
            reason_code: 1,
        }];
        let request = |proposal| PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: Capability::embedded(PREPARER, &["post"]).unwrap(),
            plan_certificate: None,
        };
        let before = h.db.frontier().unwrap();
        let ctx = h.ctx();
        let (reversal, replacement) = h
            .runtime
            .block_on(fa_journal::post::post_replacement_pair(
                &mut h.db,
                &ctx,
                &h.book,
                request(reversal),
                request(replacement),
                None,
            ))
            .expect("native replacement transaction")
            .expect("both replacement members are admitted");
        assert!(matches!(reversal, Posted::Committed { .. }));
        assert!(matches!(replacement, Posted::Committed { .. }));
        assert_eq!(reversal.recorded_at(), replacement.recorded_at());
        assert_eq!(reversal.recorded_at().0, before.0 + 1);
        assert_eq!(h.db.frontier().unwrap(), reversal.recorded_at());
        h.posted
            .push((reversal.entry_ref().vid, reversal.recorded_at()));
        h.posted
            .push((replacement.entry_ref().vid, replacement.recorded_at()));
        (reversal.entry_ref(), replacement.entry_ref())
    }

    let mut h = harness();
    let baseline_entries = h.snapshot().entries.len();
    let original = h.post(&Spec::simple(day(2026, 3, 15), "6000", "1000", 100));
    let procedure = ReversalPatterns::new().unwrap();
    let (_, corrected) = replace(&mut h, original, 125);
    let single = h.snapshot();
    assert_eq!(single.entries.len(), baseline_entries + 3);
    let negative = run_over(&single, &h.book, &procedure).unwrap();
    assert!(
        negative.findings.is_empty(),
        "one same-period correction is not a reversal chain"
    );

    let (next_reversal, next_replacement) = replace(&mut h, corrected.vid, 150);
    let snapshot = h.snapshot();
    assert_eq!(snapshot.entries.len(), baseline_entries + 5);
    let result = run_over(&snapshot, &h.book, &procedure).unwrap();
    assert_eq!(result.findings.len(), 3);
    let least_successor = next_reversal.vid.min(next_replacement.vid);
    assert_ne!(next_reversal.vid, next_replacement.vid);
    for (entry, cites, length) in [
        (
            corrected.vid,
            vec![
                Cite::Entry(corrected.vid),
                Cite::Entry(original),
                Cite::Entry(least_successor),
            ],
            3,
        ),
        (
            next_reversal.vid,
            vec![Cite::Entry(next_reversal.vid), Cite::Entry(corrected.vid)],
            2,
        ),
        (
            next_replacement.vid,
            vec![
                Cite::Entry(next_replacement.vid),
                Cite::Entry(corrected.vid),
            ],
            2,
        ),
    ] {
        let finding = result
            .findings
            .iter()
            .find(|finding| finding.cites.first() == Some(&Cite::Entry(entry)))
            .expect("each chained correction has one finding");
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.cites, cites);
        assert_eq!(
            finding.statistic,
            Statistic::count(
                "reversal_chain_entries",
                length,
                (baseline_entries + 5) as u64
            )
        );
    }
    h.assert_cites_resolve(&result);
    for mut permuted in [snapshot.with_entries_reversed(), snapshot.clone()] {
        permuted.entries.rotate_left(1);
        let reordered = run_over(&permuted, &h.book, &procedure).unwrap();
        assert_eq!(reordered.findings, result.findings);
        assert_eq!(reordered.findings_digest, result.findings_digest);
        assert_eq!(reordered.work, result.work);
    }
    assert!(
        witness::determinism(&snapshot, &h.book, &procedure)
            .unwrap()
            .deterministic()
    );
    // Charge both successor selection and chain lookup for all four links.
    // Keep these checks after the causal citation and permutation assertions.
    assert_eq!(result.work.entries, (baseline_entries + 5) as u64);
    assert_eq!(result.work.legs, 0);
    assert_eq!(result.work.comparisons, 8);
}

/// H18 (fa-yugf.98): `events.subsequent` treats a prior period as a closed
/// boundary only when its latest recorded transition put it in SoftClosed,
/// Closed or Locked. Version 1 counted every period with any transition, and
/// every period is opened by one, so an Adjusting entry five days after an
/// Open January was reported as a subsequent event.
#[test]
fn events_subsequent_closed_boundary_is_the_latest_transition_never_an_opened_period() {
    use fa_lantern::Transition;
    use fa_lantern::cutoff::SubsequentEvents;

    let mut h = harness();
    let base = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let feb = h.period_code(day(2026, 2, 15));
    let usd = h.usd;
    let adjusting = make_snapshot_entry(
        &mut h,
        VId(93_001),
        CommitSeq(700),
        day(2026, 2, 5),
        &feb,
        EntryClass::ADJUSTING,
        vec![
            ("6000", Side::Debit, usd, 500_000),
            ("1000", Side::Credit, usd, 500_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    let t = |seq: u64, from: PeriodState, to: PeriodState| Transition {
        recorded_at: CommitSeq(seq),
        from,
        to,
    };
    let opened = t(10, PeriodState::Future, PeriodState::Open);
    let soft = t(20, PeriodState::Open, PeriodState::SoftClosed);
    let closed = t(30, PeriodState::SoftClosed, PeriodState::Closed);
    let reopened = t(30, PeriodState::SoftClosed, PeriodState::Open);
    let locked = t(40, PeriodState::Closed, PeriodState::Locked);
    let cases = [
        (
            "opened only (the version-1 false positive)",
            vec![opened],
            false,
        ),
        ("soft-closed", vec![opened, soft], true),
        ("closed", vec![opened, soft, closed], true),
        (
            "soft-closed then reopened",
            vec![opened, soft, reopened],
            false,
        ),
        ("locked", vec![opened, soft, closed, locked], true),
    ];
    for (label, transitions, expected) in cases {
        let mut snapshot = base.clone();
        snapshot.entries.push(adjusting.clone());
        snapshot.transitions.insert(jan.clone(), transitions);
        let run = run_over(&snapshot, &h.book, &SubsequentEvents::new().unwrap()).unwrap();
        let cited = run
            .findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(93_001))));
        assert_eq!(
            cited, expected,
            "January {label}: the Adjusting entry effective 2026-02-05 must be reported iff January is a closed boundary"
        );
        if expected {
            assert!(
                witness::determinism(&snapshot, &h.book, &SubsequentEvents::new().unwrap())
                    .unwrap()
                    .deterministic()
            );
        }
    }
}

#[test]
fn unrecorded_liabilities_uses_period_end_instead_of_document_age() {
    use fa_lantern::cutoff::UnrecordedLiabilities;

    let mut h = harness();
    let base = h.snapshot();
    let usd = h.usd;
    for (document, effective, window, expected_days) in [
        ("2026-01-01", "2026-02-01", 1, Some(1)),
        ("2026-01-01", "2026-02-02", 2, Some(2)),
        ("2026-01-31", "2026-02-03", 2, None),
        ("2026-01-01", "2026-02-28", 28, Some(28)),
        ("2026-01-31", "2026-03-01", 28, None),
        ("2026-01-01", "2026-01-31", 45, None),
        // December need not have a materialized Period row: its calendar
        // definition still supplies the exact year-crossing boundary.
        ("2025-12-01", "2026-01-01", 1, Some(1)),
    ] {
        let document = DateDay::parse(document).unwrap();
        let effective = DateDay::parse(effective).unwrap();
        let period = base.period_code_of(&h.book, effective).unwrap();
        let entry = make_snapshot_entry(
            &mut h,
            VId(93_101),
            CommitSeq(700),
            effective,
            &period,
            EntryClass::ORIGINAL,
            vec![
                ("6000", Side::Debit, usd, 50_000),
                ("1000", Side::Credit, usd, 50_000),
            ],
            Vec::new(),
            None,
            Some(document),
            None,
            Vec::new(),
        );
        let mut snapshot = base.clone();
        snapshot.entries.push(entry);
        let procedure = UnrecordedLiabilities::with(
            Params::defaults(UnrecordedLiabilities::ID)
                .unwrap()
                .set("window_days", window)
                .unwrap(),
        );
        let result = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(result.version, 2);
        assert_eq!(
            result.findings.len(),
            usize::from(expected_days.is_some()),
            "document={document}, effective={effective}, window={window}"
        );
        if let Some(days) = expected_days {
            let finding = &result.findings[0];
            assert!(finding.cites.contains(&Cite::Entry(VId(93_101))));
            assert_eq!(finding.statistic.value, 50_000);
            assert!(
                finding
                    .narrative
                    .contains(&format!("{days} day(s) after prior period end"))
            );
            assert!(
                witness::determinism(&snapshot, &h.book, &procedure)
                    .unwrap()
                    .deterministic()
            );
        }
    }
}

#[test]
fn subsequent_events_include_day_one_and_exclude_the_day_after_the_window() {
    use fa_lantern::Transition;
    use fa_lantern::cutoff::SubsequentEvents;

    let mut h = harness();
    let base = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let procedure = SubsequentEvents::with(
        Params::defaults(SubsequentEvents::ID)
            .unwrap()
            .set("window_days", 2)
            .unwrap(),
    );
    for (effective, expected_days) in [
        (day(2026, 2, 1), Some(1)),
        (day(2026, 2, 2), Some(2)),
        (day(2026, 2, 3), None),
    ] {
        let period = base.period_code_of(&h.book, effective).unwrap();
        let entry = make_snapshot_entry(
            &mut h,
            VId(93_102),
            CommitSeq(700),
            effective,
            &period,
            EntryClass::ADJUSTING,
            vec![
                ("6000", Side::Debit, usd, 500_000),
                ("1000", Side::Credit, usd, 500_000),
            ],
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        );
        for state in [
            PeriodState::Open,
            PeriodState::SoftClosed,
            PeriodState::Locked,
        ] {
            let mut snapshot = base.clone();
            snapshot.entries.push(entry.clone());
            snapshot.transitions.insert(
                jan.clone(),
                vec![Transition {
                    recorded_at: CommitSeq(600),
                    from: PeriodState::Open,
                    to: state,
                }],
            );
            let expected = expected_days.filter(|_| state != PeriodState::Open);
            let result = run_over(&snapshot, &h.book, &procedure).unwrap();
            assert_eq!(result.version, 3);
            assert_eq!(
                result.findings.len(),
                usize::from(expected.is_some()),
                "effective={effective}, prior state={state:?}"
            );
            if let Some(days) = expected {
                assert!(
                    result.findings[0]
                        .cites
                        .contains(&Cite::Period(jan.clone()))
                );
                assert!(
                    result.findings[0]
                        .narrative
                        .contains(&format!("({days} day(s) after prior period {jan})"))
                );
                assert!(
                    witness::determinism(&snapshot, &h.book, &procedure)
                        .unwrap()
                        .deterministic()
                );
            }
        }
    }
}

#[test]
fn subsequent_supersessions_use_the_target_period_end_even_without_a_close() {
    use fa_lantern::cutoff::SubsequentEvents;

    let mut h = harness();
    let base = h.snapshot();
    let usd = h.usd;
    let procedure = SubsequentEvents::with(
        Params::defaults(SubsequentEvents::ID)
            .unwrap()
            .set("window_days", 2)
            .unwrap(),
    );
    for (original_date, reversal_date, expected_days) in [
        ("2026-01-01", "2026-02-01", Some(1)),
        ("2026-01-31", "2026-02-02", Some(2)),
        ("2026-01-01", "2026-02-03", None),
        ("2026-01-01", "2026-01-31", None),
        ("2025-12-01", "2026-01-01", Some(1)),
    ] {
        let original_date = DateDay::parse(original_date).unwrap();
        let reversal_date = DateDay::parse(reversal_date).unwrap();
        let original_period = base.period_code_of(&h.book, original_date).unwrap();
        let reversal_period = base.period_code_of(&h.book, reversal_date).unwrap();
        let original = make_snapshot_entry(
            &mut h,
            VId(93_103),
            CommitSeq(700),
            original_date,
            &original_period,
            EntryClass::ORIGINAL,
            vec![
                ("6000", Side::Debit, usd, 500_000),
                ("1000", Side::Credit, usd, 500_000),
            ],
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        );
        let reversal = make_snapshot_entry(
            &mut h,
            VId(93_104),
            CommitSeq(701),
            reversal_date,
            &reversal_period,
            EntryClass::REVERSAL,
            vec![
                ("1000", Side::Debit, usd, 500_000),
                ("6000", Side::Credit, usd, 500_000),
            ],
            vec![fa_model::Supersession {
                target: fa_model::EntryRef {
                    vid: original.vid,
                    entry_digest: original.entry.entry_digest,
                },
                kind: SupersessionKind::Reverses,
                reason_code: 1,
            }],
            None,
            None,
            None,
            Vec::new(),
        );
        let mut snapshot = base.clone();
        snapshot.entries.extend([original, reversal]);
        let result = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(
            result.findings.len(),
            usize::from(expected_days.is_some()),
            "original={original_date}, reversal={reversal_date}"
        );
        if let Some(days) = expected_days {
            let finding = &result.findings[0];
            assert!(finding.cites.contains(&Cite::Entry(VId(93_103))));
            assert!(finding.cites.contains(&Cite::Entry(VId(93_104))));
            assert!(finding.narrative.contains(&format!(
                "({days} day(s) after prior period {original_period})"
            )));
        }
        // Without a close the corrections are examined, but nothing can have
        // been posted after one: the run says that it covered only a part.
        let coverage = result.coverage.as_ref().unwrap();
        let fa_lantern::CoverageOutcome::PartlyTested { missing, limits } = &coverage.outcome
        else {
            panic!("expected a partly tested run, got {coverage:?}");
        };
        assert!(limits.is_empty());
        let missing: Vec<_> = missing.iter().map(|gap| gap.kind.as_str()).collect();
        assert_eq!(missing, ["period_transitions"]);
        assert!(
            witness::determinism(&snapshot, &h.book, &procedure)
                .unwrap()
                .deterministic()
        );
    }
}

/// Deterministic SplitMix64 generator + greedy shrinker (`fs-propcheck` style,
/// zero floats, no ambient entropy) for `fa-vpk` property and differential suites.
struct PropGen {
    state: u64,
}

impl PropGen {
    const fn from_seed(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn u64_in(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        let span = (hi_inclusive - lo).saturating_add(1);
        if span == 0 {
            self.next_u64()
        } else {
            lo + (self.next_u64() % span)
        }
    }
}

fn shrink_u64(v: u64) -> Vec<u64> {
    if v == 0 {
        return Vec::new();
    }
    let mut out = vec![0];
    let mut cur = v / 2;
    while cur > 0 && v - cur != 0 {
        out.push(v - cur);
        cur /= 2;
    }
    if v > 1 {
        out.push(v - 1);
    }
    out.dedup();
    out
}

fn shrink_vec_u64(xs: &[u64]) -> Vec<Vec<u64>> {
    let mut out = Vec::new();
    for i in 0..xs.len() {
        for cand in shrink_u64(xs[i]) {
            let mut next = xs.to_vec();
            next[i] = cand;
            out.push(next);
        }
    }
    out
}

fn check_property_with_shrinking<T: Clone>(
    base_seed: u64,
    cases: u64,
    mut make: impl FnMut(&mut PropGen) -> T,
    mut shrink: impl FnMut(&T) -> Vec<T>,
    mut check: impl FnMut(&T) -> Result<(), String>,
) -> Result<(), (u64, T, T, usize, String)> {
    for case in 0..cases {
        let case_seed = base_seed.wrapping_add(case.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut g = PropGen::from_seed(case_seed);
        let original = make(&mut g);
        if let Err(mut reason) = check(&original) {
            let mut minimal = original.clone();
            let mut steps = 0usize;
            while steps < 256 {
                let mut improved = false;
                for cand in shrink(&minimal) {
                    if let Err(r) = check(&cand) {
                        minimal = cand;
                        reason = r;
                        steps += 1;
                        improved = true;
                        break;
                    }
                }
                if !improved {
                    break;
                }
            }
            return Err((case_seed, original, minimal, steps, reason));
        }
    }
    Ok(())
}

#[test]
fn statistical_audit_lane_oracles_numpy_sampling_and_propcheck_suites() {
    use fa_lantern::digits::{
        BENFORD_1E9, BENFORD_FIRST_TWO_1E9, BENFORD_SECOND_1E9, FirstTwoDigits, SecondDigit,
        chi_square_1e6, chi_square_table_1e6, expected_counts_1e9, first_digit_expected_counts,
        first_two_digits_expected_counts, ks_1e9, ks_critical_1e9, ks_table_1e9, mad_1e9,
        mad_table_1e9, second_digit_expected_counts,
    };
    use fa_lantern::sample::{
        Pcg64Dxsm, PopulationItem, SamplePopulation, SeedSequence, sample_mus,
        sample_stratified_neyman, sample_uniform,
    };
    use fa_registry::procedures::Claim;

    // 1. Registry claim class check: statistical procedures are registered with Claim::Statistical.
    let registered = fa_lantern::catalog::registered().unwrap();
    for id in [
        "benford.first_digit",
        "benford.second_digit",
        "benford.first_two_digits",
        "numbers.relative_size_factor",
        "numbers.threshold_splitting",
    ] {
        let row = registered
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("missing procedure {id}"));
        assert_eq!(row.claim, Claim::Statistical);
        assert_eq!(row.claim.name(), "statistical");
    }

    // 2. End-to-end Benford procedure runs emit KS + chi-square in certified narratives
    // and match `fa-reference::lantern` naive oracles on the posted corpus.
    let (h, c) = posted_corpus();
    let rows = naive_rows(&h, &c);
    let counts1 = naive::first_digit_counts_for(&rows, h.usd.0, true);
    let r1 = h.run(&FirstDigit::with(
        Params::defaults(FirstDigit::ID)
            .unwrap()
            .set("min_population", 1)
            .unwrap(),
    ));
    assert_eq!(r1.findings.len(), 1);
    assert!(r1.findings[0].narrative.contains("chi-square"));
    assert!(r1.findings[0].narrative.contains("KS "));
    assert_eq!(
        ks_1e9(&counts1).unwrap(),
        naive::naive_ks_table_1e9(&counts1, &BENFORD_1E9)
    );
    assert_eq!(
        ks_table_1e9(&counts1, &BENFORD_1E9).unwrap(),
        naive::naive_ks_table_1e9(&counts1, &BENFORD_1E9)
    );
    assert_eq!(
        chi_square_1e6(&counts1).unwrap(),
        naive::naive_chi_square_table_1e6(&counts1, &BENFORD_1E9)
    );
    assert_eq!(
        chi_square_table_1e6(&counts1, &BENFORD_1E9).unwrap(),
        naive::naive_chi_square_table_1e6(&counts1, &BENFORD_1E9)
    );
    assert_eq!(
        mad_table_1e9(&counts1, &BENFORD_1E9).unwrap(),
        naive::naive_mad_table_1e9(&counts1, &BENFORD_1E9)
    );

    let r2 = h.run(&SecondDigit::with(
        Params::defaults(SecondDigit::ID)
            .unwrap()
            .set("min_population", 1)
            .unwrap(),
    ));
    assert_eq!(r2.findings.len(), 1);
    assert!(r2.findings[0].narrative.contains("KS "));

    let r12 = h.run(&FirstTwoDigits::with(
        Params::defaults(FirstTwoDigits::ID)
            .unwrap()
            .set("min_population", 1)
            .unwrap(),
    ));
    assert_eq!(r12.findings.len(), 1);
    assert!(r12.findings[0].narrative.contains("KS "));

    // 3. Planted-negative test for the greedy shrinker: a property that fails for
    // `n >= 42` shrinks deterministically to the minimal counterexample `42`.
    let planted_err = check_property_with_shrinking(
        0xCAFE_BABE,
        32,
        |g| g.u64_in(100, 10_000),
        |&v| shrink_u64(v),
        |&v| {
            if v >= 42 {
                Err(format!("{v} >= 42"))
            } else {
                Ok(())
            }
        },
    )
    .expect_err("planted property must fail and shrink");
    assert_eq!(planted_err.2, 42);
    assert!(planted_err.3 > 0);

    // 4. Property suite: Benford expected-count conservation and oracle agreement
    // across 9, 10, and 90 buckets.
    check_property_with_shrinking(
        0x2026_1020_0001,
        64,
        |g| g.u64_in(1, 500_000),
        |&n| shrink_u64(n),
        |&n| {
            if n == 0 {
                return Ok(());
            }
            let e1 = first_digit_expected_counts(n).map_err(|e| e.to_string())?;
            if e1.iter().sum::<u64>() != n {
                return Err(format!("9-bucket sum != {n}"));
            }
            if e1.to_vec() != naive::naive_benford_expected_counts(n, &BENFORD_1E9) {
                return Err("9-bucket oracle mismatch".into());
            }
            let e2 = second_digit_expected_counts(n).map_err(|e| e.to_string())?;
            if e2.iter().sum::<u64>() != n {
                return Err(format!("10-bucket sum != {n}"));
            }
            if e2.to_vec() != naive::naive_benford_expected_counts(n, &BENFORD_SECOND_1E9) {
                return Err("10-bucket oracle mismatch".into());
            }
            let e12 = first_two_digits_expected_counts(n).map_err(|e| e.to_string())?;
            if e12.iter().sum::<u64>() != n {
                return Err(format!("90-bucket sum != {n}"));
            }
            if e12.to_vec() != naive::naive_benford_expected_counts(n, &BENFORD_FIRST_TWO_1E9) {
                return Err("90-bucket oracle mismatch".into());
            }
            let _ = expected_counts_1e9(n, &BENFORD_1E9).map_err(|e| e.to_string())?;
            let c10 = ks_critical_1e9(n, 1_000).map_err(|e| e.to_string())?;
            let c05 = ks_critical_1e9(n, 500).map_err(|e| e.to_string())?;
            let c01 = ks_critical_1e9(n, 100).map_err(|e| e.to_string())?;
            if !(c10 <= c05 && c05 <= c01) {
                return Err("KS critical values must increase as alpha decreases".into());
            }
            Ok(())
        },
    )
    .unwrap();

    // 5. Property suite: MAD, chi-square, and KS non-negativity and exact differential
    // agreement with `fa-reference::lantern` across generated 9-bucket histograms.
    check_property_with_shrinking(
        0x2026_1020_0002,
        64,
        |g| (0..9).map(|_| g.u64_in(0, 5_000)).collect::<Vec<u64>>(),
        |xs| shrink_vec_u64(xs),
        |xs| {
            let counts: [u64; 9] = core::array::from_fn(|i| xs[i]);
            let mad = mad_1e9(&counts).map_err(|e| e.to_string())?;
            let chi = chi_square_1e6(&counts).map_err(|e| e.to_string())?;
            let ks = ks_1e9(&counts).map_err(|e| e.to_string())?;
            if mad < 0 || chi < 0 || !(0..=1_000_000_000).contains(&ks) {
                return Err(format!(
                    "out-of-range statistic: mad={mad}, chi={chi}, ks={ks}"
                ));
            }
            if mad != naive::benford_mad_1e9(&counts)
                || mad != naive::naive_mad_table_1e9(&counts, &BENFORD_1E9)
            {
                return Err("MAD oracle mismatch".into());
            }
            if chi != naive::naive_chi_square_table_1e6(&counts, &BENFORD_1E9) {
                return Err("chi-square oracle mismatch".into());
            }
            if ks != naive::naive_ks_table_1e9(&counts, &BENFORD_1E9) {
                return Err("KS oracle mismatch".into());
            }
            Ok(())
        },
    )
    .unwrap();

    // 6. Property suite: `SeedSequence` + `Pcg64Dxsm` jump-ahead (`advance`) and
    // MUS / uniform / stratified sampling invariants across generated seeds.
    check_property_with_shrinking(
        0x2026_1020_0003,
        32,
        |g| (g.next_u64(), g.u64_in(1, 64)),
        |&(seed, steps)| {
            shrink_u64(steps)
                .into_iter()
                .filter(|&s| s >= 1)
                .map(|s| (seed, s))
                .collect()
        },
        |&(seed, steps)| {
            let seq = SeedSequence::from_seed(seed);
            if seq.generate_state_u64(4).len() != 4 {
                return Err("SeedSequence must emit 4 u64 words".into());
            }
            let mut stepped = Pcg64Dxsm::from_seed(seed);
            for _ in 0..steps {
                let _ = stepped.next_u64();
            }
            let mut advanced = Pcg64Dxsm::from_seed(seed);
            advanced.advance(u128::from(steps));
            if stepped.raw_state() != advanced.raw_state() {
                return Err("Pcg64Dxsm::advance diverged from sequential stepping".into());
            }

            let usd = UnitId(1);
            let items: Vec<PopulationItem> = (0..8)
                .map(|idx| PopulationItem {
                    item_id: format!("ITEM-{idx:02}"),
                    reference_vid: VId((idx + 1) as u128),
                    stratum: Some(if idx < 4 { "s1" } else { "s2" }.into()),
                    book_value: Amount::new(usd, ((idx as i128) + 1) * 10_000),
                })
                .collect();
            let pop = SamplePopulation::new("prop-pop", usd, items).map_err(|e| e.to_string())?;
            let mus =
                sample_mus(&pop, seed, Amount::new(usd, 55_000)).map_err(|e| e.to_string())?;
            let raw: Vec<(String, i128)> = pop
                .items
                .iter()
                .map(|i| (i.item_id.clone(), i.book_value.mantissa))
                .collect();
            let oracle_mus = naive::naive_sample_mus(&raw, mus.start_dollar_mantissa, 55_000);
            if mus.certificate.selected_item_ids != oracle_mus {
                return Err("sample_mus diverged from naive_sample_mus".into());
            }
            let uni = sample_uniform(&pop, seed, 4).map_err(|e| e.to_string())?;
            if uni.selected.len() != 4 {
                return Err("sample_uniform selected count mismatch".into());
            }
            let epoch = [0x42; 32];
            let strat =
                sample_stratified_neyman(&pop, seed, 4, "fixture", Some(epoch), epoch, VId(1))
                    .map_err(|e| e.to_string())?;
            if strat.selected.len() != 4 {
                return Err("sample_stratified_neyman selected count mismatch".into());
            }
            Ok(())
        },
    )
    .unwrap();
}

#[test]
fn solvency_balance_sheet_preserves_signed_basis_and_temporal_selection() {
    use fa_lantern::cutoff::SolvencyBalanceSheetTest;

    let mut h = harness();
    let mut funding = Spec::simple(day(2026, 4, 1), "1000", "2000", 10_000);
    funding.legs = vec![
        ("1000", Side::Debit, 10_000),
        ("2000", Side::Credit, 5_000),
        ("4000", Side::Credit, 5_000),
    ];
    h.post(&funding);
    let before_deduction = h.db.frontier().unwrap();
    let deduction = h.post(&Spec::simple(day(2026, 4, 20), "6000", "1010", 8_000));
    let procedure = SolvencyBalanceSheetTest::new().unwrap();
    let mut snapshot = h.snapshot();
    let actual = run_over(&snapshot, &h.book, &procedure).unwrap();
    assert_eq!(actual.findings.len(), 1, "100 - 80 assets against 50 debt");
    assert_eq!(actual.findings[0].statistic.value, 3_000);
    assert!(actual.findings[0].cites.contains(&Cite::Entry(deduction)));
    assert_eq!(
        run(
            &h.db,
            &h.ctx().query(),
            &h.book,
            Some(before_deduction),
            Some(day(2026, 4, 30)),
            &procedure
        )
        .unwrap()
        .findings
        .len(),
        0,
        "a later-recorded deduction cannot change the earlier snapshot"
    );
    snapshot.coordinate.effective_through = Some(day(2026, 4, 15));
    assert!(
        run_over(&snapshot, &h.book, &procedure)
            .unwrap()
            .findings
            .is_empty()
    );
    snapshot.coordinate.effective_through = Some(day(2026, 4, 30));

    let haircut = SolvencyBalanceSheetTest::with(
        Params::defaults(SolvencyBalanceSheetTest::ID)
            .unwrap()
            .set("fair_value_haircut_bps", 5_000)
            .unwrap(),
    );
    assert_eq!(
        run_over(&snapshot, &h.book, &haircut).unwrap().findings[0]
            .statistic
            .value,
        4_000,
        "a 50% haircut applies to the net asset basis of 20, leaving 10 against 50"
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &procedure)
            .unwrap()
            .deterministic()
    );

    // A debit contra-liability reduces the same signed liability basis.
    h.post(&Spec::simple(day(2026, 4, 21), "2000", "4000", 4_000));
    assert!(
        h.run(&procedure).findings.is_empty(),
        "assets 20 exceed net debt 10"
    );
}

#[test]
fn solvency_historical_register_assertion_is_not_current_fair_value() {
    use fa_lantern::cutoff::SolvencyBalanceSheetTest;

    let mut h = harness();
    let mut funding = Spec::simple(day(2026, 4, 1), "1000", "2000", 10_000);
    funding.legs = vec![
        ("1000", Side::Debit, 10_000),
        ("2000", Side::Credit, 5_000),
        ("4000", Side::Credit, 5_000),
    ];
    h.post(&funding);
    let before_spending = h.db.frontier().unwrap();
    let procedure = SolvencyBalanceSheetTest::new().unwrap();
    assert!(h.run(&procedure).findings.is_empty());

    // Evaluate a true historical assertion through the register fold, then
    // record it through the authenticated native recorder after cash moves.
    // It stays true at its original coordinate without valuing today's cash.
    let key = fa_registers::EntityCellKey {
        account: h.account("1000"),
        unit_id: h.usd.0,
        period: "FY2026-P04".into(),
        entity: None,
    };
    let claim = fa_registers::register_equals(&h.db, &h.book, &key, Some(before_spending)).unwrap();
    assert_eq!(claim.amount.mantissa, 10_000);
    assert_eq!(claim.evaluated_known_at, before_spending);
    assert_eq!(claim.as_of_effective, day(2026, 4, 30));
    h.post(&Spec::simple(day(2026, 4, 22), "6000", "1000", 8_000));
    let before_assertion = h.run(&procedure);
    assert_eq!(before_assertion.findings.len(), 1);
    assert_eq!(before_assertion.findings[0].statistic.value, 3_000);
    let ctx = h.ctx();
    let evidence = h.evidence.iter().map(|e| e.document_oid).collect();
    let attested = h
        .runtime
        .block_on(fa_registers::assertion::record_register_equals(
            &mut h.db,
            &ctx,
            &h.book,
            &Capability::embedded(REVIEWER, &["reconcile"]).unwrap(),
            None,
            &claim,
            evidence,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        fa_registers::assertion::assertion_holds(&h.db, &h.book, attested.vid)
            .unwrap()
            .map(|checked| checked.holds),
        Some(true)
    );
    assert!(h.snapshot().attestations.contains_key(&attested.vid));
    assert_eq!(
        h.run(&procedure).findings,
        before_assertion.findings,
        "a valid historical reconciliation assertion cannot value the present balance"
    );
}

#[test]
fn solvency_signed_basis_keeps_units_separate_and_checks_amount_boundaries() {
    use fa_lantern::cutoff::SolvencyBalanceSheetTest;

    let mut h = harness();
    let usd = h.usd;
    let jpy = h.book.units.lookup("JPY").unwrap();
    // These are isolated procedure-input controls, not kernel-admission claims.
    let mut evaluate = |rows: Vec<Vec<(&str, Side, UnitId, i128)>>, haircut| {
        let mut snapshot = h.snapshot();
        snapshot.entries = rows
            .into_iter()
            .enumerate()
            .map(|(i, legs)| {
                make_snapshot_entry(
                    &mut h,
                    VId(90_000 + i as u128),
                    CommitSeq(100 + i as u64),
                    day(2026, 4, 1),
                    "FY2026-P04",
                    EntryClass::ORIGINAL,
                    legs,
                    Vec::new(),
                    None,
                    None,
                    None,
                    Vec::new(),
                )
            })
            .collect();
        let procedure = SolvencyBalanceSheetTest::with(
            Params::defaults(SolvencyBalanceSheetTest::ID)
                .unwrap()
                .set("fair_value_haircut_bps", haircut)
                .unwrap(),
        );
        run_over(&snapshot, &h.book, &procedure)
    };
    let separate = evaluate(
        vec![
            vec![
                ("6000", Side::Debit, usd, 50),
                ("2000", Side::Credit, usd, 50),
            ],
            vec![
                ("1000", Side::Debit, jpy, 100),
                ("4000", Side::Credit, jpy, 100),
            ],
        ],
        0,
    )
    .unwrap();
    assert_eq!(
        separate.findings.len(),
        1,
        "JPY assets cannot settle USD debt"
    );
    assert_eq!(separate.findings[0].statistic.value, 50);
    assert_eq!(separate.findings[0].statistic.scale, 2);
    assert_eq!(separate.findings[0].statistic.population, 1);
    let negative = vec![vec![
        ("6000", Side::Debit, usd, 20),
        ("1010", Side::Credit, usd, 20),
    ]];
    for haircut in [0, 5_000, 10_000] {
        assert_eq!(
            evaluate(negative.clone(), haircut).unwrap().findings[0]
                .statistic
                .value,
            20,
            "a haircut must never improve a negative asset basis"
        );
    }
    let rounded = evaluate(
        vec![vec![
            ("1000", Side::Debit, usd, 3),
            ("2000", Side::Credit, usd, 3),
        ]],
        3_333,
    )
    .unwrap();
    assert_eq!(
        rounded.findings[0].statistic.value, 1,
        "3 * 6667 / 10000 truncates to 2"
    );
    let overflow = evaluate(
        vec![
            vec![
                ("1000", Side::Debit, usd, i128::MAX),
                ("4000", Side::Credit, usd, i128::MAX),
            ],
            vec![
                ("1000", Side::Debit, usd, 1),
                ("4000", Side::Credit, usd, 1),
            ],
        ],
        0,
    );
    assert!(matches!(
        overflow,
        Err(LanternError::Overflow("solvency balance sheet fold"))
    ));
    let deficit_overflow = evaluate(
        vec![
            vec![
                ("6000", Side::Debit, usd, i128::MAX),
                ("1010", Side::Credit, usd, i128::MAX),
            ],
            vec![
                ("6000", Side::Debit, usd, 1),
                ("2000", Side::Credit, usd, 1),
            ],
        ],
        0,
    );
    assert!(matches!(
        deficit_overflow,
        Err(LanternError::Overflow("solvency deficit"))
    ));
    let liability = vec![
        ("6000", Side::Debit, usd, 1),
        ("2000", Side::Credit, usd, 1),
    ];
    let at_cap = evaluate(vec![liability.clone(); fa_lantern::MAX_CITES - 1], 0).unwrap();
    assert_eq!(at_cap.findings[0].cites.len(), fa_lantern::MAX_CITES);
    assert_eq!(at_cap.findings[0].statistic.value, 4_095);
    assert!(matches!(
        evaluate(vec![liability; fa_lantern::MAX_CITES], 0),
        Err(LanternError::Parameter { name, message, .. })
            if name == "scope" && message.contains("no contributing account or entry is omitted")
    ));
}

#[test]
fn fa_y4v_solvency_lookback_ponzi_distribution_and_damages_procedures() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_lantern::cutoff::{
        DamagesAttestedBaseline, DistributionProRata, DistributionRisingTide,
        LookbackFraudulentTransfer, LookbackPreferences, PonziNetInvestment,
        SolvencyBalanceSheetTest, SolvencyCashFlowTest, compute_scenario_but_for_damages,
    };
    use fa_model::{AccountType, EntryClass, account_vid};
    use fa_policy::Profile;

    let mut h = harness();
    let usd = h.usd;
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 4, 30));

    let inv_cap_vid = account_vid(h.book.book_id, "2100");
    snapshot.accounts.insert(
        inv_cap_vid,
        fa_journal::rows::AccountRow {
            vid: inv_cap_vid,
            code: "2100".into(),
            name: "Investor Capital Liability".into(),
            account_type: AccountType::LIABILITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            limit: None,
            created_at: CommitSeq(1),
        },
    );

    let seal_key = h.book.seal_key.clone();
    let seal = move |text: &str, salt: u8| {
        fa_model::Erasable::seal(
            &text.to_string(),
            None,
            &seal_key,
            [salt; 32],
            [salt.wrapping_add(1); 24],
        )
    };

    // Register parties:
    // - VEND-PREF (non-insider vendor with §547(c)(1), (c)(2), and (c)(4) defenses)
    // - INSIDER-P (related party via RELATED_TO edge)
    // - INV-WIN, INV-A, INV-B, INV-C (Ponzi investors)
    let mut add_party = |code: &str, kind: fa_model::PartyKind, salt: u8| -> (VId, VId) {
        let pvid = fa_model::party_vid(h.book.book_id, code);
        let pval = fa_model::party_value_vid(h.book.book_id, code);
        snapshot.rea.parties.insert(
            pvid,
            fa_journal::rea::PartyRow {
                vid: pvid,
                dimension_value_vid: pval,
                code: code.into(),
                kind,
                name: seal(code, salt),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
                created_at: CommitSeq(1),
            },
        );
        (pvid, pval)
    };

    let (_vend_vid, vend_val) = add_party("VEND-PREF", fa_model::PartyKind::Vendor, 21);
    let (insider_vid, insider_val) = add_party("INSIDER-P", fa_model::PartyKind::RelatedEntity, 23);
    let (_win_vid, win_val) = add_party("INV-WIN", fa_model::PartyKind::Counterparty, 25);
    let (_inva_vid, inva_val) = add_party("INV-A", fa_model::PartyKind::Counterparty, 27);
    let (_invb_vid, invb_val) = add_party("INV-B", fa_model::PartyKind::Counterparty, 29);
    let (_invc_vid, invc_val) = add_party("INV-C", fa_model::PartyKind::Counterparty, 31);

    // Active RELATED_TO edge marking INSIDER-P as an insider
    snapshot
        .rea
        .relationships
        .push(fa_journal::rea::RelationshipRow {
            eid: fgdb_types::EId(96_001),
            spec: fa_model::RelationshipSpec {
                from: insider_vid,
                to: insider_vid,
                kind: fa_model::RelationshipKind::RelatedTo,
                basis: "executive_officer_or_director".into(),
                valid_from: day(2025, 1, 1),
                valid_to: None,
            },
            recorded_at: CommitSeq(2),
            control_entry: VId(96_000),
        });

    let jan = h.period_code(day(2026, 1, 15));
    let feb = h.period_code(day(2026, 2, 15));
    let mar = h.period_code(day(2026, 3, 15));
    let apr = h.period_code(day(2026, 4, 15));

    // Helper to attach party dimension to all legs of an entry
    let tag_party = |e: &mut fa_lantern::SnapshotEntry, pval: VId| {
        for leg in &mut e.entry.proposal.legs {
            leg.dimension_set.push((fa_model::PARTY_DIMENSION, pval));
        }
    };

    // --- 1. Ponzi investor flows on 2100 Investor Capital ---
    // INV-WIN: invests 100_000 on Jan 5, withdraws 140_000 on Feb 10 (net winner, clawback = 40_000)
    let mut e_win_in = make_snapshot_entry(
        &mut h,
        VId(97_001),
        CommitSeq(701),
        day(2026, 1, 5),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 100_000),
            ("2000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 5)),
        None,
        Vec::new(),
    );
    e_win_in.entry.proposal.legs[1].account_ref = inv_cap_vid;
    tag_party(&mut e_win_in, win_val);

    let mut e_win_out = make_snapshot_entry(
        &mut h,
        VId(97_002),
        CommitSeq(702),
        day(2026, 2, 10),
        &feb,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 140_000),
            ("1000", Side::Credit, usd, 140_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 2, 10)),
        None,
        Vec::new(),
    );
    e_win_out.entry.proposal.legs[0].account_ref = inv_cap_vid;
    tag_party(&mut e_win_out, win_val);

    // INV-A: invests 100_000 on Jan 6, withdraws 0 (0% pre-receivership recovery)
    let mut e_a_in = make_snapshot_entry(
        &mut h,
        VId(97_003),
        CommitSeq(703),
        day(2026, 1, 6),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 100_000),
            ("2000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 6)),
        None,
        Vec::new(),
    );
    e_a_in.entry.proposal.legs[1].account_ref = inv_cap_vid;
    tag_party(&mut e_a_in, inva_val);

    // INV-B: invests 100_000 on Jan 7, withdraws 50_000 on Feb 12 (50% pre-receivership recovery)
    let mut e_b_in = make_snapshot_entry(
        &mut h,
        VId(97_004),
        CommitSeq(704),
        day(2026, 1, 7),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 100_000),
            ("2000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 7)),
        None,
        Vec::new(),
    );
    e_b_in.entry.proposal.legs[1].account_ref = inv_cap_vid;
    tag_party(&mut e_b_in, invb_val);

    let mut e_b_out = make_snapshot_entry(
        &mut h,
        VId(97_005),
        CommitSeq(705),
        day(2026, 2, 12),
        &feb,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 50_000),
            ("1000", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 2, 12)),
        None,
        Vec::new(),
    );
    e_b_out.entry.proposal.legs[0].account_ref = inv_cap_vid;
    tag_party(&mut e_b_out, invb_val);

    // INV-C: invests 100_000 on Jan 8, withdraws 80_000 on Feb 15 (80% pre-receivership recovery)
    let mut e_c_in = make_snapshot_entry(
        &mut h,
        VId(97_006),
        CommitSeq(706),
        day(2026, 1, 8),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 100_000),
            ("2000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 8)),
        None,
        Vec::new(),
    );
    e_c_in.entry.proposal.legs[1].account_ref = inv_cap_vid;
    tag_party(&mut e_c_in, invc_val);

    let mut e_c_out = make_snapshot_entry(
        &mut h,
        VId(97_007),
        CommitSeq(707),
        day(2026, 2, 15),
        &feb,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 80_000),
            ("1000", Side::Credit, usd, 80_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 2, 15)),
        None,
        Vec::new(),
    );
    e_c_out.entry.proposal.legs[0].account_ref = inv_cap_vid;
    tag_party(&mut e_c_out, invc_val);

    // --- 2. Preference payments & §547(c)(1), (c)(2), (c)(4) defenses for VEND-PREF ---
    // Baseline payment before the 90-day window (Jan 10, doc_date Dec 11 -> 30 days to pay)
    let mut e_pref_base = make_snapshot_entry(
        &mut h,
        VId(97_008),
        CommitSeq(708),
        day(2026, 1, 10),
        &jan,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 25_000),
            ("1000", Side::Credit, usd, 25_000),
        ],
        Vec::new(),
        None,
        Some(day(2025, 12, 11)),
        None,
        Vec::new(),
    );
    tag_party(&mut e_pref_base, vend_val);

    // Preference window [Jan 30, Apr 30]:
    // (a) §547(c)(1) contemporaneous exchange: paid Mar 5, doc_date Mar 2 (3 days <= 5) -> 20_000
    let mut e_pref_c1 = make_snapshot_entry(
        &mut h,
        VId(97_009),
        CommitSeq(709),
        day(2026, 3, 5),
        &mar,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 20_000),
            ("1000", Side::Credit, usd, 20_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 3, 2)),
        None,
        Vec::new(),
    );
    tag_party(&mut e_pref_c1, vend_val);

    // (b) §547(c)(2) ordinary course: paid Mar 20, doc_date Feb 16 (32 days vs 30 baseline, diff 2 <= 15) -> 35_000
    let mut e_pref_c2 = make_snapshot_entry(
        &mut h,
        VId(97_010),
        CommitSeq(710),
        day(2026, 3, 20),
        &mar,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 35_000),
            ("1000", Side::Credit, usd, 35_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 2, 16)),
        None,
        Vec::new(),
    );
    tag_party(&mut e_pref_c2, vend_val);

    // (c) Unprotected late payment: paid Apr 10, doc_date Jan 25 (75 days > 30 + 15) -> 100_000
    let mut e_pref_unprot = make_snapshot_entry(
        &mut h,
        VId(97_011),
        CommitSeq(711),
        day(2026, 4, 10),
        &apr,
        EntryClass::ORIGINAL,
        vec![
            ("2000", Side::Debit, usd, 100_000),
            ("1000", Side::Credit, usd, 100_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 25)),
        None,
        Vec::new(),
    );
    tag_party(&mut e_pref_unprot, vend_val);

    // (d) §547(c)(4) subsequent new value: unpaid credit invoice on Apr 18 after the Apr 10 payment -> 40_000
    let mut e_pref_c4 = make_snapshot_entry(
        &mut h,
        VId(97_012),
        CommitSeq(712),
        day(2026, 4, 18),
        &apr,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 40_000),
            ("2000", Side::Credit, usd, 40_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 4, 18)),
        None,
        Vec::new(),
    );
    tag_party(&mut e_pref_c4, vend_val);

    // --- 3. Insider preference & fraudulent transfer to INSIDER-P ---
    // Uncorroborated round transfer of 50_000 to INSIDER-P on Apr 25 while insolvent (4 badges of fraud)
    let mut e_fraud = make_snapshot_entry(
        &mut h,
        VId(97_013),
        CommitSeq(713),
        day(2026, 4, 25),
        &apr,
        EntryClass::ORIGINAL,
        vec![
            ("6000", Side::Debit, usd, 50_000),
            ("1000", Side::Credit, usd, 50_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 1, 1)),
        None,
        Vec::new(),
    );
    e_fraud.entry.proposal.evidence.clear();
    e_fraud.entry.proposal.description = seal("xfer", 35);
    tag_party(&mut e_fraud, insider_val);

    snapshot.entries = vec![
        e_win_in,
        e_win_out,
        e_a_in,
        e_b_in,
        e_b_out,
        e_c_in,
        e_c_out,
        e_pref_base,
        e_pref_c1,
        e_pref_c2,
        e_pref_unprot,
        e_pref_c4,
        e_fraud,
    ];
    // fa-kxc4: the cash and investor_capital roles the solvency, preference,
    // Ponzi and distribution procedures read, as real role controls (every
    // 10xx Asset was cash in version 1).
    snapshot.entries.extend([
        role_entry(&h, h.account("1000"), "cash", CommitSeq(380)),
        role_entry(&h, h.account("1010"), "cash", CommitSeq(381)),
        role_entry(&h, h.account("1020"), "cash", CommitSeq(382)),
        role_entry(&h, inv_cap_vid, "investor_capital", CommitSeq(383)),
    ]);
    snapshot.fold_roles().unwrap();

    // Add a counterfactual baseline RegisterEquals attestation on Revenue (4000) in Apr claiming 125_000
    let rev_claim = RegisterEqualsClaim {
        account: h.account("4000"),
        unit_id: usd.0,
        period: apr.clone(),
        entity: None,
        mantissa: -125_000,
        as_of_effective: day(2026, 4, 30),
        evaluated_known_at: CommitSeq(720),
        fold_digest: [0x11; 32],
    };
    let rev_cell = rev_claim.cell_digest();
    snapshot.attestations.insert(
        VId(97_500),
        StoredAttestation {
            attestation: Attestation {
                book_id: h.book.book_id,
                claim: AttestationClaim::RegisterEquals(rev_claim),
                subject: Subject::Cell(rev_cell),
                principal: REVIEWER,
                evidence_refs: Vec::new(),
            },
            signed_digest: [0x22; 32],
            binding: CapabilityBinding {
                profile: Profile::Human,
                capability_commitment: [0x33; 32],
            },
            signature: None,
        },
    );

    // 1. Balance-sheet solvency test
    let bs_proc = SolvencyBalanceSheetTest::new().unwrap();
    let r_bs = run_over(&snapshot, &h.book, &bs_proc).unwrap();
    assert_eq!(r_bs.findings.len(), 1);
    assert_eq!(r_bs.findings[0].severity, Severity::Critical);
    assert_eq!(r_bs.findings[0].statistic.name, "insolvency_deficit");
    assert!(
        witness::determinism(&snapshot, &h.book, &bs_proc)
            .unwrap()
            .deterministic()
    );

    // 2. Cash-flow solvency test
    let cf_proc = SolvencyCashFlowTest::new().unwrap();
    let r_cf = run_over(&snapshot, &h.book, &cf_proc).unwrap();
    assert_eq!(r_cf.findings.len(), 1);
    assert_eq!(r_cf.findings[0].severity, Severity::High);
    assert_eq!(r_cf.findings[0].statistic.name, "cash_flow_shortfall");
    assert!(
        witness::determinism(&snapshot, &h.book, &cf_proc)
            .unwrap()
            .deterministic()
    );

    // 3. Avoidable preferences with §547(c)(1), (c)(2), and (c)(4) defenses
    let pref_proc = LookbackPreferences::new().unwrap();
    let r_pref = run_over(&snapshot, &h.book, &pref_proc).unwrap();
    let vend_finding = r_pref
        .findings
        .iter()
        .find(|f| f.narrative.contains("VEND-PREF"))
        .expect("VEND-PREF preference finding");
    // Gross = 20_000 + 35_000 + 100_000 = 155_000; c1 = 20_000; c2 = 35_000; c4 = 40_000 => net = 60_000
    assert_eq!(vend_finding.statistic.value, 60_000);
    assert!(vend_finding.narrative.contains("gross_preference=155000"));
    assert!(vend_finding.narrative.contains("c1_contemporaneous=20000"));
    assert!(vend_finding.narrative.contains("c2_ordinary_course=35000"));
    assert!(vend_finding.narrative.contains("c4_new_value=40000"));
    assert!(
        r_pref
            .findings
            .iter()
            .any(|f| f.narrative.contains("INSIDER-P (insider=true)")),
        "insider transfer flagged with insider=true"
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &pref_proc)
            .unwrap()
            .deterministic()
    );

    // A wide baseline still contains Jan 10's actual 30-day observation.
    // The retained signed cast made MAX become -1, emptied the baseline,
    // and incorrectly removed the 35_000 ordinary-course defense.
    let wide_baseline = Params::defaults(LookbackPreferences::ID)
        .unwrap()
        .set("baseline_days", i128::from(u32::MAX))
        .unwrap();
    let current_baseline = LookbackPreferences::with(wide_baseline.clone());
    let wide_pref = run_over(&snapshot, &h.book, &current_baseline).unwrap();
    assert_eq!(wide_pref.findings, r_pref.findings);
    let retained_baseline = fa_lantern::catalog::build_version(
        LookbackPreferences::ID,
        3,
        wide_baseline,
        fa_lantern::catalog::Inputs::default(),
    )
    .unwrap();
    let retained_pref = run_over(&snapshot, &h.book, retained_baseline.as_ref()).unwrap();
    let retained_vendor = retained_pref
        .findings
        .iter()
        .find(|finding| finding.narrative.contains("VEND-PREF"))
        .expect("retained vendor exposure");
    assert_eq!(retained_vendor.version, 3);
    assert_eq!(retained_vendor.statistic.value, 95_000);
    assert!(retained_vendor.narrative.contains("c2_ordinary_course=0"));

    // 4. Fraudulent transfer lookback (§548 & UVTA)
    let ft_proc = LookbackFraudulentTransfer::new().unwrap();
    let r_ft = run_over(&snapshot, &h.book, &ft_proc).unwrap();
    assert!(
        r_ft.findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(VId(97_013)))
                && f.severity == Severity::Critical
                && f.statistic.value == 50_000)
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &ft_proc)
            .unwrap()
            .deterministic()
    );

    // 5. Ponzi net-investment schedule (Madoff net-equity method)
    let ponzi_proc = PonziNetInvestment::new().unwrap();
    let r_ponzi = run_over(&snapshot, &h.book, &ponzi_proc).unwrap();
    let win_f = r_ponzi
        .findings
        .iter()
        .find(|f| f.narrative.contains("INV-WIN"))
        .expect("INV-WIN finding");
    assert_eq!(win_f.statistic.name, "fictitious_profit_clawback");
    assert_eq!(win_f.statistic.value, 40_000);
    for (code, expected_claim) in [("INV-A", 100_000), ("INV-B", 50_000), ("INV-C", 20_000)] {
        let f = r_ponzi
            .findings
            .iter()
            .find(|f| f.narrative.contains(code))
            .expect(code);
        assert_eq!(f.statistic.name, "net_equity_claim");
        assert_eq!(f.statistic.value, expected_claim);
    }
    assert!(
        witness::determinism(&snapshot, &h.book, &ponzi_proc)
            .unwrap()
            .deterministic()
    );

    // 6. Rising-tide distribution (SEC v. Huber) vs Pro-rata distribution (Cunningham v. Brown)
    // Pool = 70_000 across INV-A (0% recovered), INV-B (50% recovered), INV-C (80% recovered).
    let rt_proc = DistributionRisingTide::with(
        Params::defaults(DistributionRisingTide::ID)
            .unwrap()
            .set("distributable_pool", 70_000)
            .unwrap(),
    );
    let r_rt = run_over(&snapshot, &h.book, &rt_proc).unwrap();
    let rt_by_inv = |code: &str| -> i128 {
        r_rt.findings
            .iter()
            .find(|f| f.narrative.contains(code))
            .expect(code)
            .statistic
            .value
    };
    assert_eq!(rt_by_inv("INV-A"), 60_000);
    assert_eq!(rt_by_inv("INV-B"), 10_000);
    assert_eq!(rt_by_inv("INV-C"), 0);
    assert_eq!(
        rt_by_inv("INV-A") + rt_by_inv("INV-B") + rt_by_inv("INV-C"),
        70_000
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &rt_proc)
            .unwrap()
            .deterministic()
    );

    let pr_proc = DistributionProRata::with(
        Params::defaults(DistributionProRata::ID)
            .unwrap()
            .set("distributable_pool", 70_000)
            .unwrap(),
    );
    let r_pr = run_over(&snapshot, &h.book, &pr_proc).unwrap();
    let pr_by_inv = |code: &str| -> i128 {
        r_pr.findings
            .iter()
            .find(|f| f.narrative.contains(code))
            .expect(code)
            .statistic
            .value
    };
    assert_eq!(pr_by_inv("INV-A"), 41_177);
    assert_eq!(pr_by_inv("INV-B"), 20_588);
    assert_eq!(pr_by_inv("INV-C"), 8_235);
    assert_eq!(
        pr_by_inv("INV-A") + pr_by_inv("INV-B") + pr_by_inv("INV-C"),
        70_000
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &pr_proc)
            .unwrap()
            .deterministic()
    );

    // 6b. The same forensic schedules at 18-decimal-token scale (fa-4aym).
    // Scaling every leg and the pool by F scales each result by F; F = 17 *
    // 10^30 keeps the pro-rata shares exact. The distributions' cross
    // products exceed i128 here, so they run in exact 256-bit intermediates,
    // and the running balances are checked rather than raw sums.
    let factor: i128 = 17 * 10i128.pow(30);
    let mut wide = snapshot.clone();
    for e in &mut wide.entries {
        for leg in &mut e.entry.proposal.legs {
            leg.amount.mantissa *= factor;
        }
    }
    let value_of = |findings: &[Finding], code: &str| -> i128 {
        findings
            .iter()
            .find(|f| f.narrative.contains(code))
            .expect(code)
            .statistic
            .value
    };
    let wide_rt = DistributionRisingTide::with(
        Params::defaults(DistributionRisingTide::ID)
            .unwrap()
            .set("distributable_pool", 70_000 * factor)
            .unwrap(),
    );
    let r_wide = run_over(&wide, &h.book, &wide_rt).unwrap();
    for (code, small) in [("INV-A", 60_000), ("INV-B", 10_000), ("INV-C", 0)] {
        assert_eq!(value_of(&r_wide.findings, code), small * factor, "{code}");
    }
    let wide_pr = DistributionProRata::with(
        Params::defaults(DistributionProRata::ID)
            .unwrap()
            .set("distributable_pool", 70_000 * factor)
            .unwrap(),
    );
    let r_wide = run_over(&wide, &h.book, &wide_pr).unwrap();
    for (code, exact) in [("INV-A", 70), ("INV-B", 35), ("INV-C", 14)] {
        assert_eq!(
            value_of(&r_wide.findings, code),
            exact * 10i128.pow(34),
            "{code}"
        );
    }
    let r_wide = run_over(&wide, &h.book, &ponzi_proc).unwrap();
    assert_eq!(value_of(&r_wide.findings, "INV-WIN"), 40_000 * factor);
    assert_eq!(value_of(&r_wide.findings, "INV-A"), 100_000 * factor);
    let r_wide = run_over(&wide, &h.book, &pref_proc).unwrap();
    assert_eq!(value_of(&r_wide.findings, "VEND-PREF"), 60_000 * factor);
    let r_wide = run_over(&wide, &h.book, &ft_proc).unwrap();
    assert!(r_wide.findings.iter().any(|f| {
        f.cites.contains(&Cite::Entry(VId(97_013))) && f.statistic.value == 50_000 * factor
    }));

    // 7. But-for damages schedule (both single-snapshot and scenario scratch-book comparison)
    let bf_proc = DamagesAttestedBaseline::new().unwrap();
    let r_bf = run_over(&snapshot, &h.book, &bf_proc).unwrap();
    assert_eq!(r_bf.findings.len(), 1);
    assert_eq!(r_bf.findings[0].statistic.name, "attested_baseline_delta");
    assert_eq!(r_bf.findings[0].statistic.value, 125_000);
    assert!(
        witness::determinism(&snapshot, &h.book, &bf_proc)
            .unwrap()
            .deterministic()
    );

    let mut scenario_snap = snapshot.clone();
    let e_counterfactual = make_snapshot_entry(
        &mut h,
        VId(97_999),
        CommitSeq(799),
        day(2026, 4, 28),
        &apr,
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, usd, 125_000),
            ("4000", Side::Credit, usd, 125_000),
        ],
        Vec::new(),
        None,
        Some(day(2026, 4, 28)),
        None,
        Vec::new(),
    );
    scenario_snap.entries.push(e_counterfactual);
    let scenario_findings =
        compute_scenario_but_for_damages(&snapshot, &scenario_snap, &h.book).unwrap();
    assert_eq!(scenario_findings.len(), 2);
    assert!(
        scenario_findings
            .iter()
            .all(|f| f.statistic.value == 125_000)
    );
}

/// fa-doxv: a `ClosingBalance` counts every period through its day. Cash took
/// in 100.00 in January and 7.00 in February, and 107.00 was attested for the
/// end of February at sequence 15. A January entry recorded later moves that
/// balance, though it is in another period than the one the claim closes;
/// February's own movement, attested as before, it leaves alone. A January
/// balance attested before USD was restated to four decimals still compares
/// exactly with a posting in the new precision.
#[test]
fn a_backdated_entry_in_an_earlier_period_drifts_a_closing_claim() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, ClosingBalanceClaim, RegisterEqualsClaim,
        StoredAttestation, Subject,
    };
    use fa_lantern::assertion_drift::AssertionDrift;
    use fa_lantern::cutoff::{
        ConfirmCoverage, DamagesAttestedBaseline, ReconAttestedRegisterCompare,
    };

    let mut h = harness();
    h.assign_role("1000", "cash");
    let mut snapshot = h.snapshot();
    let usd = h.usd;
    let mut entry = |vid: u128, seq: u64, date: DateDay, unit, cents| {
        let period = h.period_code(date);
        make_snapshot_entry(
            &mut h,
            VId(vid),
            CommitSeq(seq),
            date,
            &period,
            EntryClass::ORIGINAL,
            vec![
                ("1000", Side::Debit, unit, cents),
                ("4000", Side::Credit, unit, cents),
            ],
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        )
    };
    snapshot.entries = vec![
        entry(1_001, 10, day(2026, 1, 5), usd, 10_000),
        entry(1_002, 15, day(2026, 2, 3), usd, 700),
        // After the claim's day: never part of it.
        entry(1_003, 16, day(2026, 3, 2), usd, 90_000),
    ];
    let backdated = entry(1_004, 20, day(2026, 1, 20), usd, 5_000);
    let feb = h.period_code(day(2026, 2, 10));
    let cash = h.account("1000");
    let stored = |claim: AttestationClaim, cell: [u8; 32]| StoredAttestation {
        attestation: Attestation {
            book_id: h.book.book_id,
            claim,
            subject: Subject::Cell(cell),
            principal: REVIEWER,
            evidence_refs: Vec::new(),
        },
        signed_digest: [0xCD; 32],
        binding: CapabilityBinding {
            profile: Profile::Human,
            capability_commitment: [0xEF; 32],
        },
        signature: None,
    };
    let closing = |mantissa: i128, date: DateDay, at: u64| {
        let claim = ClosingBalanceClaim {
            account: cash,
            entity: None,
            balance: Amount::new(usd, mantissa),
            as_of_effective: date,
            evaluated_known_at: CommitSeq(at),
            fold_digest: [0xAB; 32],
        };
        let cell = claim.cell_digest();
        stored(AttestationClaim::ClosingBalance(claim), cell)
    };
    let movement = RegisterEqualsClaim {
        account: cash,
        unit_id: usd.0,
        period: feb.clone(),
        entity: None,
        mantissa: 700,
        as_of_effective: day(2026, 2, 28),
        evaluated_known_at: CommitSeq(15),
        fold_digest: [0xAB; 32],
    };
    let cell = movement.cell_digest();
    let february = closing(10_700, day(2026, 2, 28), 15);
    let january = closing(15_000, day(2026, 1, 31), 20);
    let nothing_left = closing(0, day(2026, 1, 31), 20);
    snapshot.attestations = [
        (VId(95_001), february),
        (
            VId(95_002),
            stored(AttestationClaim::RegisterEquals(movement), cell),
        ),
    ]
    .into();

    let procedures: [(Box<dyn Procedure>, &str); 3] = [
        (Box::new(AssertionDrift::new().unwrap()), "assertion_drift"),
        (
            Box::new(ReconAttestedRegisterCompare::new().unwrap()),
            "attested_register_discrepancy",
        ),
        (
            Box::new(DamagesAttestedBaseline::new().unwrap()),
            "attested_baseline_delta",
        ),
    ];
    for (procedure, _) in &procedures {
        let run = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap();
        assert!(run.findings.is_empty(), "{:?}", run.findings);
    }

    snapshot.entries.push(backdated);
    for (procedure, statistic) in &procedures {
        let run = run_over(&snapshot, &h.book, procedure.as_ref()).unwrap();
        let [f] = run.findings.as_slice() else {
            panic!("{statistic}: {:?}", run.findings);
        };
        assert_eq!(
            (f.statistic.name.as_str(), f.statistic.value),
            (*statistic, 5_000)
        );
        assert_eq!(
            f.cites,
            vec![
                Cite::Attestation(VId(95_001)),
                Cite::Account(cash),
                Cite::Period(feb.clone()),
                Cite::Entry(VId(1_004)),
            ],
            "{statistic}"
        );
        assert!(
            f.narrative.contains("at the end of 2026-02-28"),
            "{}",
            f.narrative
        );
        assert!(
            witness::determinism(&snapshot, &h.book, procedure.as_ref())
                .unwrap()
                .deterministic()
        );
    }

    // A reversed January entry: where no attestation states January's cash,
    // damages compares the cell with what was first posted; the attested
    // closing balance replaces that baseline for the account it states. With
    // nothing attested at all that comparison is still made, and the run says
    // that no attested balance was among what it tested
    // (registries/procedure_coverage.toml).
    let reversed = make_snapshot_entry(
        &mut h,
        VId(1_006),
        CommitSeq(20),
        day(2026, 1, 21),
        &snapshot.entries[0].period.clone(),
        EntryClass::REVERSAL,
        vec![
            ("4000", Side::Debit, usd, 10_000),
            ("1000", Side::Credit, usd, 10_000),
        ],
        vec![fa_model::Supersession {
            target: fa_model::EntryRef {
                vid: VId(1_001),
                entry_digest: snapshot.entries[0].entry.entry_digest,
            },
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        None,
        None,
        None,
        Vec::new(),
    );
    let mut undone = snapshot.clone();
    undone.entries = vec![
        snapshot.entries[0].clone(),
        snapshot.entries[1].clone(),
        reversed,
    ];
    let damages = |snapshot: &Snapshot| {
        run_over(snapshot, &h.book, &DamagesAttestedBaseline::new().unwrap()).unwrap()
    };
    let cash_baselines = |snapshot: &Snapshot| {
        damages(snapshot)
            .findings
            .iter()
            .filter(|f| f.cites.contains(&Cite::Account(cash)))
            .count()
    };
    undone.attestations.clear();
    let unattested = damages(&undone);
    let coverage = unattested.coverage.as_ref().unwrap();
    let fa_lantern::CoverageOutcome::PartlyTested { missing, limits } = &coverage.outcome else {
        panic!("expected a partly tested run, got {coverage:?}");
    };
    assert!(limits.is_empty());
    let missing: Vec<_> = missing.iter().map(|gap| gap.kind.as_str()).collect();
    assert_eq!(missing, ["register_attestations"]);
    assert_eq!(cash_baselines(&undone), 1);
    let february_movement = snapshot.attestations[&VId(95_002)].clone();
    undone.attestations = [(VId(95_002), february_movement.clone())].into();
    assert_eq!(cash_baselines(&undone), 1);
    undone.attestations = [
        (VId(95_002), february_movement),
        (VId(95_004), nothing_left),
    ]
    .into();
    assert_eq!(cash_baselines(&undone), 0);

    // Confirmation credit: February's own posting, not January's or March's.
    let mut confirmed = snapshot.clone();
    confirmed.attestations.remove(&VId(95_002));
    let run = run_over(&confirmed, &h.book, &ConfirmCoverage::new().unwrap()).unwrap();
    let f = run
        .findings
        .iter()
        .find(|f| f.cites[0] == Cite::Account(cash))
        .expect("cash is mostly unconfirmed");
    assert!(f.narrative.contains("(700/105700)"), "{}", f.narrative);
    assert!(!f.cites.contains(&Cite::Entry(VId(1_002))), "{:?}", f.cites);

    // USD restated at four decimals: 5.0000 posted into January.
    let mut finer = h.book.units.get(usd).unwrap().clone();
    finer.version = 1;
    finer.scale = 4;
    let finer = h.book.units.register(finer).unwrap();
    let restated = make_snapshot_entry(
        &mut h,
        VId(1_005),
        CommitSeq(30),
        day(2026, 1, 25),
        &snapshot.entries[0].period.clone(),
        EntryClass::ORIGINAL,
        vec![
            ("1000", Side::Debit, finer, 50_000),
            ("4000", Side::Credit, finer, 50_000),
        ],
        Vec::new(),
        None,
        None,
        None,
        Vec::new(),
    );
    snapshot.attestations = [(VId(95_003), january)].into();
    let drift = AssertionDrift::new().unwrap();
    assert!(
        run_over(&snapshot, &h.book, &drift)
            .unwrap()
            .findings
            .is_empty()
    );
    snapshot.entries.push(restated);
    let run = run_over(&snapshot, &h.book, &drift).unwrap();
    assert_eq!(run.findings.len(), 1, "{:?}", run.findings);
    let f = &run.findings[0];
    assert_eq!((f.statistic.value, f.statistic.scale), (50_000, 4));
    assert_eq!(f.cites.last(), Some(&Cite::Entry(VId(1_005))));
}

/// fa-nwgf: `recon.assertion_drift` re-checks every RegisterEquals
/// attestation at the snapshot. Cash in January was attested at 100.00 USD as
/// of sequence 10. A January cash entry recorded later (sequence 20) drifts
/// the cell by 50.00 USD: exactly one finding, citing the Attestation, the
/// account, the period and that entry, never the entry the attestation
/// already counted (sequence 10), a February cash entry, or a later January
/// entry on other accounts. An attestation whose cell still folds to its
/// amount yields nothing; the run is deterministic.
#[test]
fn assertion_drift_cites_the_attestation_and_only_the_later_entries_that_move_its_cell() {
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_lantern::assertion_drift::AssertionDrift;

    let mut h = harness();
    let mut snapshot = h.snapshot();
    let jan = h.period_code(day(2026, 1, 15));
    let feb = h.period_code(day(2026, 2, 10));
    let usd = h.usd;
    let entry = |h: &mut Harness, vid: u128, seq: u64, date: DateDay, period: &str, legs| {
        make_snapshot_entry(
            h,
            VId(vid),
            CommitSeq(seq),
            date,
            period,
            EntryClass::ORIGINAL,
            legs,
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        )
    };
    let counted = entry(
        &mut h,
        1_001,
        10,
        day(2026, 1, 5),
        &jan,
        vec![
            ("1000", Side::Debit, usd, 10_000),
            ("4000", Side::Credit, usd, 10_000),
        ],
    );
    let backdated = entry(
        &mut h,
        1_002,
        20,
        day(2026, 1, 20),
        &jan,
        vec![
            ("1000", Side::Debit, usd, 5_000),
            ("4000", Side::Credit, usd, 5_000),
        ],
    );
    let february = entry(
        &mut h,
        1_003,
        30,
        day(2026, 2, 3),
        &feb,
        vec![
            ("1000", Side::Debit, usd, 700),
            ("4000", Side::Credit, usd, 700),
        ],
    );
    let elsewhere = entry(
        &mut h,
        1_004,
        40,
        day(2026, 1, 25),
        &jan,
        vec![
            ("6000", Side::Debit, usd, 300),
            ("2000", Side::Credit, usd, 300),
        ],
    );
    snapshot.entries = vec![counted, backdated, february, elsewhere];
    let attest = |vid: u128, account: VId, mantissa: i128| {
        let claim = RegisterEqualsClaim {
            account,
            unit_id: usd.0,
            period: jan.clone(),
            entity: None,
            mantissa,
            as_of_effective: day(2026, 1, 31),
            evaluated_known_at: CommitSeq(10),
            fold_digest: [0xAB; 32],
        };
        let cell = claim.cell_digest();
        (
            VId(vid),
            StoredAttestation {
                attestation: Attestation {
                    book_id: h.book.book_id,
                    claim: AttestationClaim::RegisterEquals(claim),
                    subject: Subject::Cell(cell),
                    principal: REVIEWER,
                    evidence_refs: Vec::new(),
                },
                signed_digest: [0xCD; 32],
                binding: CapabilityBinding {
                    profile: Profile::Human,
                    capability_commitment: [0xEF; 32],
                },
                signature: None,
            },
        )
    };
    // Cash attested at 100.00 (it now folds to 150.00); revenue at -150.00,
    // which it still is.
    let (cash_attestation, stored) = attest(95_001, h.account("1000"), 10_000);
    snapshot.attestations.insert(cash_attestation, stored);
    let (revenue_attestation, stored) = attest(95_002, h.account("4000"), -15_000);
    snapshot.attestations.insert(revenue_attestation, stored);

    let run = run_over(&snapshot, &h.book, &AssertionDrift::new().unwrap()).unwrap();
    assert_eq!(run.findings.len(), 1, "{:?}", run.findings);
    let f = &run.findings[0];
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.statistic.name, "assertion_drift");
    assert_eq!(f.statistic.value, 5_000);
    assert_eq!(f.statistic.population, 2);
    assert_eq!(
        f.cites,
        vec![
            Cite::Attestation(cash_attestation),
            Cite::Account(h.account("1000")),
            Cite::Period(jan.clone()),
            Cite::Entry(VId(1_002)),
        ]
    );
    assert!(
        f.narrative.contains("attested 100.00 USD at sequence 10")
            && f.narrative
                .contains("fold at this snapshot is 150.00 USD (drift 50.00 USD)")
            && f.narrative
                .contains("1 entry recorded after the attestation moves the cell"),
        "{}",
        f.narrative
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &AssertionDrift::new().unwrap())
            .unwrap()
            .deterministic()
    );

    // Once the later entry is gone the cell holds again: no finding.
    snapshot.entries.retain(|e| e.vid != VId(1_002));
    let run = run_over(&snapshot, &h.book, &AssertionDrift::new().unwrap()).unwrap();
    assert_eq!(
        run.findings.len(),
        1,
        "revenue now drifts (attested -150.00, folds -100.00)"
    );
    assert_eq!(
        run.findings[0].cites[0],
        Cite::Attestation(revenue_attestation)
    );
}

mod assertion_drift_period_tests {
    use super::*;
    use fa_journal::attestation::{
        Attestation, AttestationClaim, CapabilityBinding, RegisterEqualsClaim, StoredAttestation,
        Subject,
    };
    use fa_lantern::assertion_drift::AssertionDrift;
    use fa_lantern::snapshot::SnapshotEntry;

    fn liability(
        h: &mut Harness,
        id: u128,
        recorded: u64,
        date: DateDay,
        cents: i128,
        reverses: Option<&SnapshotEntry>,
    ) -> SnapshotEntry {
        let period = h.period_code(date);
        let usd = h.usd;
        let (expense_side, liability_side) = if cents > 0 {
            (Side::Debit, Side::Credit)
        } else {
            (Side::Credit, Side::Debit)
        };
        make_snapshot_entry(
            h,
            VId(id),
            CommitSeq(recorded),
            date,
            &period,
            if reverses.is_some() {
                EntryClass::REVERSAL
            } else {
                EntryClass::ORIGINAL
            },
            vec![
                ("6000", expense_side, usd, cents.abs()),
                ("2000", liability_side, usd, cents.abs()),
            ],
            reverses
                .map(|target| fa_model::Supersession {
                    target: fa_model::EntryRef {
                        vid: target.vid,
                        entry_digest: target.entry.entry_digest,
                    },
                    kind: SupersessionKind::Reverses,
                    reason_code: 1,
                })
                .into_iter()
                .collect(),
            None,
            None,
            None,
            Vec::new(),
        )
    }

    fn claim(h: &Harness, date: DateDay, cents: i128) -> RegisterEqualsClaim {
        RegisterEqualsClaim {
            account: h.account("2000"),
            unit_id: h.usd.0,
            period: h.period_code(date),
            entity: None,
            mantissa: cents,
            as_of_effective: date,
            evaluated_known_at: CommitSeq(10),
            fold_digest: [0xAB; 32],
        }
    }

    fn attest(h: &Harness, snapshot: &mut Snapshot, id: u128, claim: RegisterEqualsClaim) {
        let cell = claim.cell_digest();
        snapshot.attestations.insert(
            VId(id),
            StoredAttestation {
                attestation: Attestation {
                    book_id: h.book.book_id,
                    claim: AttestationClaim::RegisterEquals(claim),
                    subject: Subject::Cell(cell),
                    principal: REVIEWER,
                    evidence_refs: Vec::new(),
                },
                signed_digest: [0xCD; 32],
                binding: CapabilityBinding {
                    profile: Profile::Human,
                    capability_commitment: [0xEF; 32],
                },
                signature: None,
            },
        );
    }

    /// The pre-index algorithm: each claim independently walks the posted
    /// stream in VID/leg order. Keep this literal, including its arithmetic
    /// refusal order, so it cannot agree with a broken prefix index by sharing
    /// that index. Counts include the previously uncharged entry scans.
    fn literal_findings(
        snapshot: &Snapshot,
        book: &BookContext,
    ) -> Result<(Vec<Finding>, u64), LanternError> {
        let mut entries: Vec<_> = snapshot.entries.iter().filter(|e| e.posts()).collect();
        entries.sort_by_key(|e| e.vid);
        let entities = &snapshot.declared_entities;
        let implicit = (entities.len() == 1)
            .then(|| entities.values().next().copied())
            .flatten();
        let population = snapshot
            .attestations
            .values()
            .filter(|s| matches!(s.attestation.claim, AttestationClaim::RegisterEquals(_)))
            .count() as u64;
        let mut findings = Vec::new();
        let mut visits = 0;
        for (attestation, stored) in &snapshot.attestations {
            let AttestationClaim::RegisterEquals(claim) = &stored.attestation.claim else {
                continue;
            };
            let entity = claim
                .entity
                .as_ref()
                .map(|code| {
                    entities.get(code).copied().ok_or_else(|| LanternError::Parameter {
                        procedure: AssertionDrift::ID.into(),
                        name: "attestation".into(),
                        message: format!(
                            "attestation {:032x} names entity `{code}`, which this book does not declare",
                            attestation.0
                        ),
                    })
                })
                .transpose()?;
            let mut fold = 0i128;
            let mut later = BTreeSet::new();
            for entry in &entries {
                visits += 1;
                if entry.period != claim.period
                    || entry.entry.proposal.effective_date > claim.as_of_effective
                {
                    continue;
                }
                let mut moved = false;
                for leg in &entry.entry.proposal.legs {
                    visits += 1;
                    if leg.account_ref != claim.account || leg.amount.unit.0 != claim.unit_id {
                        continue;
                    }
                    let leg_entity = leg
                        .dimension_set
                        .iter()
                        .find(|(dimension, _)| *dimension == fa_model::LEGAL_ENTITY_DIMENSION)
                        .filter(|(_, value)| entities.values().any(|declared| declared == value))
                        .map(|(_, value)| *value)
                        .or(implicit);
                    if leg_entity != entity {
                        continue;
                    }
                    let magnitude = i128::try_from(leg.amount.mantissa.unsigned_abs())
                        .map_err(|_| LanternError::Overflow("assertion_drift leg magnitude"))?;
                    let signed = match leg.side {
                        Side::Debit => magnitude,
                        Side::Credit => magnitude
                            .checked_neg()
                            .ok_or(LanternError::Overflow("assertion_drift leg sign"))?,
                    };
                    fold = fold
                        .checked_add(signed)
                        .ok_or(LanternError::Overflow("assertion_drift fold"))?;
                    moved = true;
                }
                if moved && entry.recorded_at > claim.evaluated_known_at {
                    later.insert(entry.vid);
                }
            }
            if fold == claim.mantissa {
                continue;
            }
            let drift = fold
                .checked_sub(claim.mantissa)
                .ok_or(LanternError::Overflow("assertion_drift drift"))?;
            let magnitude = i128::try_from(drift.unsigned_abs())
                .map_err(|_| LanternError::Overflow("assertion_drift drift magnitude"))?;
            let mut cites = vec![
                Cite::Attestation(*attestation),
                Cite::Account(claim.account),
            ];
            if snapshot.periods.contains_key(&claim.period) {
                cites.push(Cite::Period(claim.period.clone()));
            }
            if later.len() > fa_lantern::MAX_CITES - cites.len() {
                return Err(LanternError::Parameter {
                    procedure: AssertionDrift::ID.into(),
                    name: "attestation".into(),
                    message: format!(
                        "attestation {:032x} drifted through {} later entries, more than one finding cites ({}); no entry is omitted and no partial run is returned",
                        attestation.0,
                        later.len(),
                        fa_lantern::MAX_CITES
                    ),
                });
            }
            let cause = if later.is_empty() {
                "no entry recorded after the evaluated prefix moves this cell; this run compares the selected fold and does not re-evaluate the original prefix".to_string()
            } else {
                format!(
                    "{} entr{} recorded after the attestation move{} the cell",
                    later.len(),
                    if later.len() == 1 { "y" } else { "ies" },
                    if later.len() == 1 { "s" } else { "" }
                )
            };
            cites.extend(later.into_iter().map(Cite::Entry));
            let scale = book
                .units
                .get(UnitId(claim.unit_id))
                .ok_or_else(|| KernelError::Corrupt("a leg names an unregistered unit".into()))?
                .scale;
            let shown = |amount| Amount::new(UnitId(claim.unit_id), amount).render(&book.units);
            let code = snapshot
                .accounts
                .get(&claim.account)
                .map_or("?", |a| a.code.as_str());
            findings.push(Finding {
                procedure: AssertionDrift::ID.into(),
                version: 2,
                severity: Severity::Critical,
                statistic: Statistic {
                    name: "assertion_drift".into(),
                    value: magnitude,
                    scale,
                    population: population.max(1),
                },
                cites,
                narrative: format!(
                    "account {code} period {}{}: attested {} at sequence {}; the posted fold at this snapshot is {} (drift {}); {cause}",
                    claim.period,
                    claim.entity.as_ref().map_or_else(String::new, |e| format!(" entity {e}")),
                    shown(claim.mantissa), claim.evaluated_known_at.0, shown(fold), shown(drift)
                ),
            });
        }
        Ok((findings, visits))
    }

    fn compare_with_literal(snapshot: &Snapshot, book: &BookContext) -> fa_lantern::Work {
        let expected = literal_findings(snapshot, book)
            .map(|(findings, _)| findings)
            .map_err(|error| error.to_string());
        let mut meter = Meter::new(AssertionDrift::ID, None, None);
        let actual = AssertionDrift::new()
            .unwrap()
            .run(snapshot, book, &mut meter)
            .map_err(|error| error.to_string());
        assert_eq!(actual, expected);
        assert!(meter.work().within_registered_bound(
            &fa_lantern::bind(AssertionDrift::ID).unwrap().complexity,
            snapshot,
        ));
        meter.work()
    }

    #[test]
    fn a_reversal_in_a_later_period_is_not_assertion_drift() {
        let mut h = harness();
        let mut snapshot = h.snapshot();
        let accrual = liability(&mut h, 94_001, 10, day(2026, 1, 31), 5_000, None);
        let reversal = liability(&mut h, 94_002, 20, day(2026, 2, 1), -5_000, Some(&accrual));
        snapshot.entries = vec![accrual, reversal];
        attest(
            &h,
            &mut snapshot,
            95_101,
            claim(&h, day(2026, 1, 31), -5_000),
        );
        let mut february = claim(&h, day(2026, 2, 28), 5_000);
        february.evaluated_known_at = CommitSeq(20);
        attest(&h, &mut snapshot, 95_102, february);

        let procedure = AssertionDrift::new().unwrap();
        let correct = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(correct.version, 2);
        assert!(correct.findings.is_empty(), "{:?}", correct.findings);

        // The control is not silenced: a zero attestation for February is
        // wrong by the reversal's +50.00, and only that posting explains it.
        attest(&h, &mut snapshot, 95_103, claim(&h, day(2026, 2, 28), 0));
        let wrong = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(wrong.findings.len(), 1, "{:?}", wrong.findings);
        assert_eq!(wrong.findings[0].severity, Severity::Critical);
        assert_eq!(wrong.findings[0].statistic.value, 5_000);
        assert_eq!(
            wrong.findings[0].cites,
            vec![
                Cite::Attestation(VId(95_103)),
                Cite::Account(h.account("2000")),
                Cite::Period(h.period_code(day(2026, 2, 28))),
                Cite::Entry(VId(94_002)),
            ]
        );
        assert!(
            witness::determinism(&snapshot, &h.book, &procedure)
                .unwrap()
                .deterministic()
        );
    }

    #[test]
    fn same_period_reversals_respect_each_claims_effective_cutoff() {
        let mut h = harness();
        let mut snapshot = h.snapshot();
        let accrual = liability(&mut h, 94_011, 10, day(2026, 1, 5), 5_000, None);
        let reversal = liability(&mut h, 94_012, 20, day(2026, 1, 15), -5_000, Some(&accrual));
        let restored = liability(&mut h, 94_013, 30, day(2026, 1, 25), 5_000, Some(&reversal));
        snapshot.entries = vec![accrual, reversal, restored];
        // One recorded snapshot contains all three effects. Each assertion
        // nevertheless observes only the activity through its own as-of day.
        attest(
            &h,
            &mut snapshot,
            95_111,
            claim(&h, day(2026, 1, 10), -5_000),
        );
        attest(&h, &mut snapshot, 95_112, claim(&h, day(2026, 1, 20), 0));
        attest(
            &h,
            &mut snapshot,
            95_113,
            claim(&h, day(2026, 1, 31), -5_000),
        );
        let procedure = AssertionDrift::new().unwrap();
        let correct = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert!(correct.findings.is_empty(), "{:?}", correct.findings);

        // Retaining the pre-reversal amount as a January 20 assertion really
        // does drift. The later reversal-of-reversal must not hide that fact.
        attest(
            &h,
            &mut snapshot,
            95_114,
            claim(&h, day(2026, 1, 20), -5_000),
        );
        let wrong = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(wrong.findings.len(), 1, "{:?}", wrong.findings);
        assert_eq!(wrong.findings[0].statistic.value, 5_000);
        assert_eq!(wrong.findings[0].cites[0], Cite::Attestation(VId(95_114)));
        assert_eq!(
            wrong.findings[0].cites.last(),
            Some(&Cite::Entry(VId(94_012)))
        );
        assert!(!wrong.findings[0].cites.contains(&Cite::Entry(VId(94_013))));
        assert!(
            witness::determinism(&snapshot, &h.book, &procedure)
                .unwrap()
                .deterministic()
        );
    }

    #[test]
    fn gross_assertion_drift_keeps_entity_unit_and_day_boundaries() {
        let mut h = harness();
        let mut snapshot = h.snapshot();
        for account in ["2000", "6000"] {
            snapshot
                .accounts
                .get_mut(&h.account(account))
                .unwrap()
                .unit_policy = UnitPolicy::AnyCurrency;
        }
        let alpha = fa_model::entity_value_vid(h.book.book_id, "ALPHA");
        let beta = fa_model::entity_value_vid(h.book.book_id, "BETA");
        for (code, value, vid) in [("ALPHA", alpha, VId(93_001)), ("BETA", beta, VId(93_002))] {
            snapshot.declared_entities.insert(code.into(), value);
            snapshot.rea.legal_entities.insert(
                vid,
                fa_journal::rea::LegalEntityRow {
                    vid,
                    dimension_value_vid: value,
                    code: code.into(),
                    name: code.into(),
                    jurisdiction: "US".into(),
                    functional_unit: h.usd,
                    formed: None,
                    dissolved: None,
                    external_ids: Vec::new(),
                    created_at: CommitSeq(1),
                },
            );
        }
        let with_entity = |mut e: SnapshotEntry, value: VId, unit: UnitId| {
            let mut proposal = e.entry.proposal;
            for leg in &mut proposal.legs {
                leg.dimension_set = vec![(fa_model::LEGAL_ENTITY_DIMENSION, value)];
                leg.amount.unit = unit;
            }
            proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
            e.entry = proposal.seal(Vec::new(), None).unwrap();
            e
        };
        let usd = h.usd;
        let eur = h.book.units.lookup("EUR").unwrap();
        let accrual = with_entity(
            liability(&mut h, 94_021, 10, day(2026, 1, 5), 5_000, None),
            alpha,
            usd,
        );
        let reversal = with_entity(
            liability(&mut h, 94_022, 20, day(2026, 2, 1), -5_000, Some(&accrual)),
            alpha,
            usd,
        );
        let other_entity = with_entity(
            liability(&mut h, 94_023, 21, day(2026, 1, 10), 700, None),
            beta,
            usd,
        );
        let other_unit = with_entity(
            liability(&mut h, 94_024, 22, day(2026, 1, 10), 900, None),
            alpha,
            eur,
        );
        let after_cutoff = with_entity(
            liability(&mut h, 94_025, 23, day(2026, 1, 25), 300, None),
            alpha,
            usd,
        );
        snapshot.entries = vec![accrual, reversal, other_entity, other_unit, after_cutoff];
        let mut alpha_claim = claim(&h, day(2026, 1, 20), -5_000);
        alpha_claim.entity = Some("ALPHA".into());
        attest(&h, &mut snapshot, 95_121, alpha_claim.clone());
        // None is the unassigned cell, not a wildcard for ALPHA plus BETA.
        attest(&h, &mut snapshot, 95_123, claim(&h, day(2026, 1, 31), 0));
        let procedure = AssertionDrift::new().unwrap();
        let correct = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert!(correct.findings.is_empty(), "{:?}", correct.findings);

        alpha_claim.as_of_effective = day(2026, 1, 31);
        attest(&h, &mut snapshot, 95_122, alpha_claim);
        let wrong = run_over(&snapshot, &h.book, &procedure).unwrap();
        assert_eq!(wrong.findings.len(), 1, "{:?}", wrong.findings);
        assert_eq!(wrong.findings[0].statistic.value, 300);
        assert_eq!(wrong.findings[0].cites[0], Cite::Attestation(VId(95_122)));
        assert_eq!(
            wrong.findings[0].cites.last(),
            Some(&Cite::Entry(VId(94_025)))
        );
        assert_eq!(wrong.findings[0].cites.len(), 4);
        assert!(
            witness::determinism(&snapshot, &h.book, &procedure)
                .unwrap()
                .deterministic()
        );
    }

    #[test]
    fn drift_without_later_recorded_entries_does_not_invent_an_original_prefix_verdict() {
        let mut h = harness();
        let mut snapshot = h.snapshot();
        snapshot.entries = vec![liability(&mut h, 94_031, 10, day(2026, 1, 5), 5_000, None)];
        attest(&h, &mut snapshot, 95_131, claim(&h, day(2026, 1, 31), 0));
        let run = run_over(&snapshot, &h.book, &AssertionDrift::new().unwrap()).unwrap();
        assert_eq!(run.findings.len(), 1);
        let finding = &run.findings[0];
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.statistic.value, 5_000);
        assert_eq!(
            finding.cites.len(),
            3,
            "no later-recorded posting is invented"
        );
        assert!(
            finding
                .narrative
                .contains("does not re-evaluate the original prefix")
        );
        assert!(!finding.narrative.contains("never matched"));
    }

    #[test]
    fn assertion_drift_index_matches_literal_cells_cutoffs_and_recorded_frontiers() {
        let mut h = harness();
        let template = liability(&mut h, 1, 1, day(2026, 1, 1), 1, None);
        let usd = h.usd;
        let eur = h.book.units.lookup("EUR").unwrap();
        let alpha = VId(91_001);
        let beta = VId(91_002);
        for entity_count in 0..=2 {
            let mut snapshot = h.snapshot();
            snapshot.declared_entities.clear();
            for (code, vid) in [("ALPHA", alpha), ("BETA", beta)]
                .into_iter()
                .take(entity_count)
            {
                snapshot.declared_entities.insert(code.into(), vid);
            }
            snapshot.entries.clear();
            // A deliberately earlier report cutoff must not override a
            // RegisterEquals claim's own cutoff in this procedure.
            snapshot.coordinate.effective_through = Some(day(2026, 1, 1));
            for i in 0..97u64 {
                let mut entry = template.clone();
                entry.vid = VId(500_000 + u128::from((i * 37) % 97));
                entry.recorded_at = CommitSeq((i * 11) % 103);
                entry.entry.proposal.effective_date = DateDay(day(2026, 1, 1).0 + (i % 31) as i32);
                if i.is_multiple_of(4) {
                    entry.period = h.period_code(day(2026, 2, 1));
                }
                if i.is_multiple_of(11) {
                    entry.entry.proposal.class = EntryClass::PENDING;
                } else if i.is_multiple_of(13) {
                    entry.entry.proposal.class = EntryClass::REVERSAL;
                }
                for leg in &mut entry.entry.proposal.legs {
                    leg.amount.unit = if i.is_multiple_of(3) { eur } else { usd };
                    leg.amount.mantissa =
                        i128::from(i % 7) * if i.is_multiple_of(5) { -13 } else { 13 };
                    leg.dimension_set = match i % 5 {
                        0 => vec![(fa_model::LEGAL_ENTITY_DIMENSION, alpha)],
                        1 => vec![(fa_model::LEGAL_ENTITY_DIMENSION, beta)],
                        2 => vec![(fa_model::LEGAL_ENTITY_DIMENSION, VId(99_999))],
                        3 => vec![(fa_model::LEGAL_ENTITY_DIMENSION + 1, alpha)],
                        _ => Vec::new(),
                    };
                }
                // Multiple matching legs, including zero/net-zero movement,
                // still cite an entry once, exactly as the literal scan does.
                if i.is_multiple_of(7) {
                    let mut debit = entry.entry.proposal.legs[1].clone();
                    debit.side = Side::Debit;
                    debit.amount.mantissa = 7;
                    let mut credit = debit.clone();
                    credit.side = Side::Credit;
                    entry.entry.proposal.legs.extend([debit, credit]);
                }
                snapshot.entries.push(entry);
            }
            for i in 0..72u128 {
                let mut assertion = claim(&h, day(2026, 1, [5, 15, 31][i as usize % 3]), 0);
                assertion.account = h.account(["2000", "6000", "1000"][i as usize % 3]);
                assertion.unit_id = if i.is_multiple_of(2) { usd.0 } else { eur.0 };
                assertion.evaluated_known_at = CommitSeq([0, 10, 50, u64::MAX][i as usize % 4]);
                if i.is_multiple_of(6) {
                    assertion.period = h.period_code(day(2026, 2, 1));
                }
                if entity_count > 0 && i.is_multiple_of(4) {
                    assertion.entity = Some("ALPHA".into());
                } else if entity_count > 1 && i % 4 == 1 {
                    assertion.entity = Some("BETA".into());
                }
                attest(&h, &mut snapshot, 600_000 + i, assertion);
            }
            for order in 0..3 {
                compare_with_literal(&snapshot, &h.book);
                if order == 0 {
                    snapshot.entries.reverse();
                } else {
                    snapshot.entries.rotate_left(23);
                }
            }
        }
    }

    #[test]
    fn assertion_drift_index_preserves_literal_overflow_and_refusal_order() {
        let mut h = harness();
        let template = liability(&mut h, 1, 20, day(2026, 1, 5), 1, None);
        let posting = |id, amount: i128| {
            let mut entry = template.clone();
            entry.vid = VId(id);
            for leg in &mut entry.entry.proposal.legs {
                let liability = leg.account_ref == h.account("2000");
                leg.side = if (amount >= 0) == liability {
                    Side::Debit
                } else {
                    Side::Credit
                };
                leg.amount.mantissa = amount.checked_abs().unwrap_or(i128::MIN);
            }
            entry
        };
        let mut snapshot = h.snapshot();
        snapshot.entries = vec![posting(3, 1), posting(1, i128::MAX), posting(2, -i128::MAX)];
        attest(&h, &mut snapshot, 95_201, claim(&h, day(2026, 1, 10), 0));
        // Gross exceeds i128, but the VID-ordered fold is MAX, 0, 1: valid.
        compare_with_literal(&snapshot, &h.book);
        snapshot.entries[2].vid = VId(4);
        let error = literal_findings(&snapshot, &h.book).unwrap_err();
        assert!(matches!(
            error,
            LanternError::Overflow("assertion_drift fold")
        ));
        compare_with_literal(&snapshot, &h.book);

        // An invalid magnitude must not overtake an earlier fold overflow,
        // and must not fail an earlier effective prefix or a different cell.
        let mut invalid = posting(5, i128::MIN);
        invalid.entry.proposal.effective_date = day(2026, 1, 25);
        snapshot.entries.push(invalid.clone());
        compare_with_literal(&snapshot, &h.book);
        snapshot.entries = vec![posting(1, 1), invalid.clone()];
        compare_with_literal(&snapshot, &h.book);
        attest(&h, &mut snapshot, 95_201, claim(&h, day(2026, 1, 31), 0));
        let error = literal_findings(&snapshot, &h.book).unwrap_err();
        assert!(matches!(
            error,
            LanternError::Overflow("assertion_drift leg magnitude")
        ));
        compare_with_literal(&snapshot, &h.book);
        invalid.entry.proposal.legs[1].amount.unit = UnitId(u32::MAX);
        snapshot.entries = vec![posting(1, 1), invalid];
        compare_with_literal(&snapshot, &h.book);

        snapshot.entries = vec![posting(1, 1)];
        attest(
            &h,
            &mut snapshot,
            95_201,
            claim(&h, day(2026, 1, 31), i128::MIN),
        );
        assert!(matches!(
            literal_findings(&snapshot, &h.book),
            Err(LanternError::Overflow("assertion_drift drift"))
        ));
        compare_with_literal(&snapshot, &h.book);
        snapshot.entries = vec![posting(1, -1)];
        attest(
            &h,
            &mut snapshot,
            95_201,
            claim(&h, day(2026, 1, 31), i128::MAX),
        );
        assert!(matches!(
            literal_findings(&snapshot, &h.book),
            Err(LanternError::Overflow("assertion_drift drift magnitude"))
        ));
        compare_with_literal(&snapshot, &h.book);
        let mut unknown = claim(&h, day(2026, 1, 31), 0);
        unknown.entity = Some("UNDECLARED".into());
        attest(&h, &mut snapshot, 95_200, unknown);
        assert!(matches!(
            literal_findings(&snapshot, &h.book),
            Err(LanternError::Parameter { .. })
        ));
        compare_with_literal(&snapshot, &h.book);
    }

    fn dense_assertion_snapshot(h: &mut Harness, entries: u64, assertions: u64) -> Snapshot {
        let template = liability(h, 1, 1, day(2026, 1, 5), 1, None);
        let mut snapshot = h.snapshot();
        snapshot.entries.clear();
        snapshot.entries.reserve(entries as usize);
        // Read-path fixtures isolate assertion evaluation from journal write
        // throughput. Every source entry belongs to the same two cells.
        for i in 0..entries {
            let mut entry = template.clone();
            entry.vid = VId(1_000_000 + u128::from(i));
            entry.recorded_at = CommitSeq(i + 1);
            snapshot.entries.push(entry);
        }
        for i in 0..assertions {
            let mut assertion = claim(
                h,
                day(2026, 1, 31),
                -i128::from(entries) + i128::from(i % 2),
            );
            assertion.evaluated_known_at = CommitSeq(entries - 1);
            attest(h, &mut snapshot, 2_000_000 + u128::from(i), assertion);
        }
        snapshot
    }

    #[test]
    fn assertion_drift_index_preserves_complete_citations_and_duplicate_vids() {
        let mut h = harness();
        let mut snapshot = dense_assertion_snapshot(&mut h, 9, 2);
        let mut assertion = claim(&h, day(2026, 1, 31), 0);
        assertion.evaluated_known_at = CommitSeq(0);
        attest(&h, &mut snapshot, 2_000_000, assertion.clone());
        // Duplicate source VIDs are not a canonical snapshot, but the old
        // fold counts both rows and deduplicates their cites. Do not silently
        // turn that behavior into a different sum or an inflated cite count.
        snapshot.entries[1].vid = snapshot.entries[0].vid;
        compare_with_literal(&snapshot, &h.book);

        let n = fa_lantern::MAX_CITES as u64 + 7;
        let mut snapshot = dense_assertion_snapshot(&mut h, n, 0);
        attest(&h, &mut snapshot, 2_000_000, assertion.clone());
        let error = literal_findings(&snapshot, &h.book).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("drifted through {n} later entries"))
        );
        compare_with_literal(&snapshot, &h.book);
        // Exactly the remaining citation capacity succeeds without omissions.
        let overhead = 2 + usize::from(snapshot.periods.contains_key(&assertion.period));
        let available = fa_lantern::MAX_CITES - overhead;
        assertion.evaluated_known_at = CommitSeq(n - available as u64);
        attest(&h, &mut snapshot, 2_000_000, assertion);
        snapshot.entries.reverse();
        let (expected, _) = literal_findings(&snapshot, &h.book).unwrap();
        assert_eq!(expected[0].cites.len(), fa_lantern::MAX_CITES);
        compare_with_literal(&snapshot, &h.book);
    }

    #[test]
    fn assertion_drift_index_visits_hundred_thousand_postings_once() {
        let mut h = harness();
        let procedure = AssertionDrift::new().unwrap();
        let small = dense_assertion_snapshot(&mut h, 512, 256);
        let (expected, literal_visits) = literal_findings(&small, &h.book).unwrap();
        let mut work = Meter::new(AssertionDrift::ID, None, None);
        assert_eq!(procedure.run(&small, &h.book, &mut work).unwrap(), expected);
        assert!(
            literal_visits > 8 * work.work().total(),
            "literal={literal_visits}, indexed={:?}",
            work.work()
        );

        const N: u64 = 100_000;
        const ASSERTIONS: u64 = 2_000;
        let mut snapshot = dense_assertion_snapshot(&mut h, N, 2);
        // Execute the literal oracle over the full source scale for the two
        // representative claims before extending the claim population. Half
        // the claims match; half drift by one and cite only the final entry.
        let (mut oracle, _) = literal_findings(&snapshot, &h.book).unwrap();
        assert_eq!(oracle.len(), 1);
        let mut expected_template = oracle.pop().unwrap();
        expected_template.statistic.population = ASSERTIONS;
        for i in 2..ASSERTIONS {
            let mut assertion = claim(&h, day(2026, 1, 31), -i128::from(N) + i128::from(i % 2));
            assertion.evaluated_known_at = CommitSeq(N - 1);
            attest(&h, &mut snapshot, 2_000_000 + u128::from(i), assertion);
        }
        let mut work = Meter::new(AssertionDrift::ID, Some(100 * N), None);
        let actual = procedure.run(&snapshot, &h.book, &mut work).unwrap();
        let expected: Vec<_> = (1..ASSERTIONS)
            .step_by(2)
            .map(|i| {
                let mut finding = expected_template.clone();
                finding.cites[0] = Cite::Attestation(VId(2_000_000 + u128::from(i)));
                finding
            })
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(work.work().entries, N);
        assert_eq!(work.work().legs, 2 * N);
        assert!(work.work().comparisons < 90 * N, "{:?}", work.work());
        assert!(work.work().within_registered_bound(
            &fa_lantern::bind(AssertionDrift::ID).unwrap().complexity,
            &snapshot,
        ));
    }
}

/// fa-kxc4: the role each role-selected procedure reads in code is exactly
/// what `registries/account_roles.toml` lists as that role's consumers, and
/// each such procedure's registry summary says it selects by role.
#[test]
fn role_populations_are_the_registered_role_consumers() {
    let roles = fa_registry::account_roles::AccountRoles::embedded().expect("account_roles.toml");
    let mut registered: Vec<(String, String)> = roles
        .rows
        .iter()
        .flat_map(|r| r.consumers.iter().map(|c| (c.clone(), r.name.clone())))
        .collect();
    registered.sort();
    let mut code: Vec<(String, String)> = fa_lantern::ROLE_POPULATIONS
        .iter()
        .map(|(p, r)| ((*p).to_string(), (*r).to_string()))
        .collect();
    code.sort();
    assert_eq!(code, registered);
    // These forms explicitly describe account-role membership. Registry prose
    // is part of retained certificate epochs, so validate its meaning without
    // rewriting those epochs to enforce one English word order.
    let describes_role = |summary: &str, role: &str| {
        summary.contains(&format!("`{role}` account role"))
            || summary.starts_with(&format!("Accounts holding the `{role}` role "))
            || summary
                .split(&format!("on accounts holding the `{role}` role"))
                .skip(1)
                .any(|rest| !rest.starts_with(|next: char| next.is_alphanumeric()))
            || summary
                .split_whitespace()
                .zip(summary.split_whitespace().skip(1))
                .any(|(adj, noun)| {
                    adj.strip_suffix("-role") == Some(role)
                        && noun.trim_end_matches(['.', ',', ';']) == "accounts"
                })
    };
    for summary in [
        "Accounts holding the `suspense` account role when assigned.",
        "Accounts holding the `suspense` role with nonzero residuals.",
        "Entries posted to suspense-role accounts.",
        "Legs (crediting cash on accounts holding the `suspense` role; no accrual).",
    ] {
        assert!(describes_role(summary, "suspense"), "{summary}");
    }
    for summary in [
        "Accounts holding the `cash` account role when assigned.",
        "Parties holding the `suspense` role with nonzero residuals.",
        "Accounts guessed from suspense names.",
        "Accounts holding the suspense role with nonzero residuals.",
        "Accounts tagged `suspense` with nonzero residuals.",
        "Accounts holding the `suspense` roleplay flag.",
        "Legs on accounts holding the `suspense` roleplay flag.",
        "Use the `suspense` tag to identify accounts.",
        "Entries posted to non-suspense-role accounts.",
        "Entries posted to suspense-role parties.",
        "Entries posted to suspense-role accounts-payable.",
    ] {
        assert!(!describes_role(summary, "suspense"), "{summary}");
    }
    for (procedure, role) in fa_lantern::ROLE_POPULATIONS {
        let row = fa_lantern::bind(procedure).expect("registered");
        let describes_population =
            if *procedure == fa_lantern::cutoff::ReconIntercompany::ID && row.version == 3 {
                matches!(*role, "intercompany" | "intercompany_activity")
                    && row.summary.contains(
                        "live legs on intercompany or intercompany_activity role accounts",
                    )
                    && row
                        .summary
                        .contains("Declared pairs also enter the population without account roles.")
            } else {
                describes_role(&row.summary, role)
            };
        assert!(describes_population, "{procedure}: {}", row.summary);
    }
}

/// fa-lantern review: graph.layering prunes a start account only when fewer
/// accounts than a chain needs are reachable from it. It used the BFS layer
/// count (the shortest-path depth), so one direct transfer to a later
/// account of the chain hid the whole chain.
#[test]
fn a_direct_transfer_does_not_hide_a_layering_chain() {
    use fa_lantern::graph::Layering;

    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = Some(day(2026, 1, 31));
    let jan = h.period_code(day(2026, 1, 15));
    let usd = h.usd;
    let mut transfer = |vid: u128, seq: u64, date: DateDay, to: &str, from: &str, amount| {
        make_snapshot_entry(
            &mut h,
            VId(vid),
            CommitSeq(seq),
            date,
            &jan,
            EntryClass::ORIGINAL,
            vec![
                (to, Side::Debit, usd, amount),
                (from, Side::Credit, usd, amount),
            ],
            Vec::new(),
            None,
            Some(date),
            None,
            Vec::new(),
        )
    };
    let chain = vec![
        transfer(93_001, 701, day(2026, 1, 5), "1010", "1000", 100_000),
        transfer(93_002, 702, day(2026, 1, 6), "1020", "1010", 95_000),
        transfer(93_003, 703, day(2026, 1, 8), "6000", "1020", 85_000),
    ];
    let shortcut = transfer(93_004, 700, day(2026, 1, 2), "6000", "1000", 1);
    snapshot.entries = chain.clone();
    let alone = run_over(&snapshot, &h.book, &Layering::new().unwrap()).unwrap();
    assert!(!alone.findings.is_empty(), "the chain alone is found");
    snapshot.entries = chain;
    snapshot.entries.push(shortcut);
    let with_shortcut = run_over(&snapshot, &h.book, &Layering::new().unwrap()).unwrap();
    assert!(
        with_shortcut.findings.iter().any(|f| {
            [93_001, 93_002, 93_003]
                .iter()
                .all(|vid| f.cites.contains(&Cite::Entry(VId(*vid))))
        }),
        "{:?}",
        with_shortcut.findings
    );
    assert!(
        witness::determinism(&snapshot, &h.book, &Layering::new().unwrap())
            .unwrap()
            .deterministic()
    );
}

mod party_master_changes_scaling {
    use super::*;
    use fa_lantern::cutoff::PartyMasterChanges;
    use fa_model::rea::SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS;
    use fa_model::{ControlPayload, PartyIdentifierUpdate};

    fn template(h: &mut Harness) -> fa_lantern::SnapshotEntry {
        let date = day(2026, 1, 10);
        let period = h.period_code(date);
        let usd = h.usd;
        make_snapshot_entry(
            h,
            VId(1),
            CommitSeq(1),
            date,
            &period,
            EntryClass::ORIGINAL,
            vec![
                ("6000", Side::Debit, usd, 100),
                ("1000", Side::Credit, usd, 100),
            ],
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        )
    }

    fn update(
        template: &fa_lantern::SnapshotEntry,
        entry: u128,
        recorded: u64,
        party: u128,
    ) -> fa_lantern::SnapshotEntry {
        let mut control = template.clone();
        control.vid = VId(entry);
        control.recorded_at = CommitSeq(recorded);
        control.entry.proposal.class = EntryClass::SCHEMA_CONTROL;
        control.entry.proposal.legs.clear();
        control.entry.proposal.unit_totals.clear();
        control.entry.proposal.control = Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
            canonical_bytes: PartyIdentifierUpdate {
                party_vid: VId(party),
                identifiers: Vec::new(),
            }
            .encode()
            .unwrap(),
        });
        control
    }

    // The original literal leg-by-update join, kept live beside the indexed
    // implementation. Comparing whole findings checks order, duplicate legs,
    // aliases, the population, all citations and the narrative together.
    fn nested_findings(snapshot: &Snapshot, window: u32) -> (Vec<Finding>, u64) {
        let mut updates = Vec::new();
        for e in &snapshot.entries {
            if let Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
                canonical_bytes,
            }) = &e.entry.proposal.control
                && let Ok(upd) = PartyIdentifierUpdate::decode(canonical_bytes)
            {
                let (value, code) = snapshot.rea.parties.get(&upd.party_vid).map_or_else(
                    || (upd.party_vid, format!("{:032x}", upd.party_vid.0)),
                    |party| (party.dimension_value_vid, party.code.clone()),
                );
                updates.push((e.vid, e.recorded_at.0, code, upd.party_vid, value));
            }
        }
        updates.sort_by_key(|(entry, recorded, ..)| (*recorded, *entry));
        if updates.is_empty() {
            return (Vec::new(), 0);
        }
        let mut live = snapshot.live_postings().unwrap();
        live.sort_by_key(|entry| (entry.recorded_at, entry.vid));
        let population = live.len() as u64;
        let mut out = Vec::new();
        let mut comparisons = 0;
        for e in live {
            for leg in &e.entry.proposal.legs {
                for (entry, recorded, code, party, value) in &updates {
                    comparisons += 1;
                    if leg
                        .dimension_set
                        .iter()
                        .any(|(_, v)| v == party || v == value)
                        && e.recorded_at.0 >= *recorded
                        && e.recorded_at.0 - *recorded <= u64::from(window)
                    {
                        let dist = e.recorded_at.0 - *recorded;
                        let mut cites = vec![Cite::Entry(e.vid), Cite::Entry(*entry)];
                        if snapshot.rea.parties.contains_key(party) {
                            cites.push(Cite::Principal(*party));
                        }
                        out.push(Finding {
                            procedure: PartyMasterChanges::ID.into(),
                            version: 1,
                            severity: Severity::High,
                            statistic: Statistic::count(
                                "commits_after_master_change", dist, population,
                            ),
                            cites,
                            narrative: format!(
                                "posting to party {code} recorded {dist} commit(s) after party identifier change"
                            ),
                        });
                    }
                }
            }
        }
        (out, comparisons)
    }

    #[test]
    fn party_master_index_matches_nested_findings_including_aliases_and_time_boundaries() {
        let mut h = harness();
        let template = template(&mut h);
        let mut snapshot = h.snapshot();
        snapshot.entries.clear();
        // Shared aliases, a party identity that is another party's alias,
        // and an identity equal to its own alias all retain literal join law.
        for (party, value, code) in [
            (100, 200, "A"),
            (300, 200, "B"),
            (400, 100, "C"),
            (500, 500, "D"),
        ] {
            snapshot.rea.parties.insert(
                VId(party),
                fa_journal::rea::PartyRow {
                    vid: VId(party),
                    dimension_value_vid: VId(value),
                    code: code.into(),
                    kind: fa_model::PartyKind::Vendor,
                    name: template.entry.proposal.description.clone(),
                    identifiers: Vec::new(),
                    external_ids: Vec::new(),
                    created_at: CommitSeq(1),
                },
            );
        }
        for (entry, recorded, party) in [
            (1010, 10, 300),
            (1009, 10, 100),
            (1008, 9, 400),
            (1007, 0, 100),
            (1006, 1, 500),
            (1005, 10, 900),
            (1004, 60, 100),
            (1003, u64::MAX, 100),
        ] {
            snapshot
                .entries
                .push(update(&template, entry, recorded, party));
        }
        let mut malformed = update(&template, 1020, 10, 100);
        malformed.entry.proposal.control = Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
            canonical_bytes: vec![0xff],
        });
        snapshot.entries.push(malformed);
        let mut other_kind = update(&template, 1021, 10, 100);
        if let Some(ControlPayload::SchemaChange { kind, .. }) =
            &mut other_kind.entry.proposal.control
        {
            *kind = fa_model::rea::SCHEMA_CHANGE_BIND_EXTERNAL_ID;
        }
        snapshot.entries.push(other_kind);
        for (i, recorded) in [0, 9, 10, 11, 35, 36, u64::MAX].into_iter().enumerate() {
            let mut posting = template.clone();
            posting.vid = VId(2000 + i as u128);
            posting.recorded_at = CommitSeq(recorded);
            for leg in &mut posting.entry.proposal.legs {
                leg.dimension_set = vec![
                    (1, VId(100)),
                    (2, VId(200)),
                    (3, VId(200)),
                    (4, VId(500)),
                    (5, VId(900)),
                ];
            }
            snapshot.entries.push(posting);
        }
        // A reversal removes the corresponding posting from this procedure.
        let mut reversal = template.clone();
        reversal.vid = VId(2100);
        reversal.recorded_at = CommitSeq(12);
        reversal.entry.proposal.class = EntryClass::REVERSAL;
        reversal
            .entry
            .proposal
            .supersession
            .push(fa_model::Supersession {
                target: fa_model::EntryRef {
                    vid: VId(2003),
                    entry_digest: template.entry.entry_digest,
                },
                kind: SupersessionKind::Reverses,
                reason_code: 1,
            });
        snapshot.entries.push(reversal);

        for window in [1, 25, u32::MAX] {
            let procedure = PartyMasterChanges::with(
                Params::defaults(PartyMasterChanges::ID)
                    .unwrap()
                    .set("window_commits", i128::from(window))
                    .unwrap(),
            );
            let (expected, _) = nested_findings(&snapshot, window);
            assert!(!expected.is_empty());
            // The two legs produce two findings for each matched update,
            // although both party aliases occur repeatedly on either leg.
            assert_eq!(
                expected
                    .iter()
                    .filter(|f| f
                        .cites
                        .starts_with(&[Cite::Entry(VId(2002)), Cite::Entry(VId(1009))]))
                    .count(),
                2
            );
            assert!(
                expected
                    .iter()
                    .any(|f| f.cites == vec![Cite::Entry(VId(2002)), Cite::Entry(VId(1005))])
            );
            assert!(
                !expected
                    .iter()
                    .any(|f| f.cites.contains(&Cite::Entry(VId(2003))))
            );
            for order in 0..3 {
                let mut work = Meter::new(PartyMasterChanges::ID, None, None);
                assert_eq!(
                    procedure.run(&snapshot, &h.book, &mut work).unwrap(),
                    expected,
                    "window={window} order={order}"
                );
                if order == 0 {
                    snapshot.entries.reverse();
                } else {
                    snapshot.entries.rotate_left(7);
                }
            }
        }
        let invalid = PartyMasterChanges::with(
            Params::defaults(PartyMasterChanges::ID)
                .unwrap()
                .set("window_commits", 0)
                .unwrap(),
        );
        let mut work = Meter::new(PartyMasterChanges::ID, None, None);
        assert!(matches!(
            invalid.run(&snapshot, &h.book, &mut work),
            Err(LanternError::Parameter { .. })
        ));
        assert_eq!(work.work().total(), 0);
    }

    fn sparse_snapshot(h: &mut Harness, n: u64) -> Snapshot {
        let template = template(h);
        let mut snapshot = h.snapshot();
        snapshot.entries.clear();
        snapshot.entries.reserve((2 * n) as usize);
        // Read-path fixtures isolate the join from storage/posting throughput.
        // Each party has one change; most postings name a different party.
        for i in 0..n {
            snapshot.entries.push(update(
                &template,
                1_000_000 + u128::from(i),
                i + 1,
                10_000_000 + u128::from(i),
            ));
            let mut posting = template.clone();
            posting.vid = VId(2_000_000 + u128::from(i));
            posting.recorded_at = CommitSeq(i + 2);
            let party_base = if i % 997 == 0 { 10_000_000 } else { 20_000_000 };
            posting.entry.proposal.legs[0].dimension_set =
                vec![(1, VId(party_base + u128::from(i)))];
            snapshot.entries.push(posting);
        }
        snapshot
    }

    #[test]
    fn party_master_index_handles_hundred_thousand_sparse_postings_and_updates() {
        const N: u64 = 100_000;
        let mut h = harness();
        let procedure = PartyMasterChanges::new().unwrap();
        // A live, modest-size negative control demonstrates that the old
        // join exceeds the same linear budget while reporting identical data.
        let small = sparse_snapshot(&mut h, 256);
        let (expected, old_comparisons) = nested_findings(&small, 25);
        let mut work = Meter::new(PartyMasterChanges::ID, Some(7 * 256), None);
        assert_eq!(procedure.run(&small, &h.book, &mut work).unwrap(), expected);
        assert_eq!(old_comparisons, 2 * 256 * 256);
        assert!(old_comparisons > work.work().total() * 50);

        let snapshot = sparse_snapshot(&mut h, N);
        let mut work = Meter::new(PartyMasterChanges::ID, Some(7 * N), None);
        let actual = procedure.run(&snapshot, &h.book, &mut work).unwrap();
        let expected: Vec<_> = (0..N)
            .step_by(997)
            .map(|i| Finding {
                procedure: PartyMasterChanges::ID.into(),
                version: 1,
                severity: Severity::High,
                statistic: Statistic::count("commits_after_master_change", 1, N),
                cites: vec![
                    Cite::Entry(VId(2_000_000 + u128::from(i))),
                    Cite::Entry(VId(1_000_000 + u128::from(i))),
                ],
                narrative: format!(
                    "posting to party {:032x} recorded 1 commit(s) after party identifier change",
                    10_000_000 + u128::from(i)
                ),
            })
            .collect();
        assert_eq!(actual, expected);
        assert_eq!(work.work().entries, 2 * N);
        assert_eq!(work.work().legs, 2 * N);
        assert!(work.work().comparisons <= 3 * N, "{:?}", work.work());
        assert!(work.work().within_registered_bound(
            &fa_lantern::bind(PartyMasterChanges::ID).unwrap().complexity,
            &snapshot
        ));
    }

    #[test]
    fn party_master_index_bounds_shared_party_history_by_commit_window() {
        const N: u64 = 100_000;
        const PARTY: u128 = 10_000_000;
        let mut h = harness();
        let template = template(&mut h);
        let mut snapshot = h.snapshot();
        snapshot.entries.clear();
        snapshot.entries.reserve((2 * N) as usize);
        // All changes and postings name one party. Indexing party alone is
        // insufficient: the commit window must also avoid a full history scan.
        for i in 0..N {
            snapshot
                .entries
                .push(update(&template, 1_000_000 + u128::from(i), 4 * i, PARTY));
            let mut posting = template.clone();
            posting.vid = VId(2_000_000 + u128::from(i));
            posting.recorded_at = CommitSeq(4 * i + 1);
            posting.entry.proposal.legs[0].dimension_set = vec![(1, VId(PARTY))];
            snapshot.entries.push(posting);
        }
        let procedure = PartyMasterChanges::with(
            Params::defaults(PartyMasterChanges::ID)
                .unwrap()
                .set("window_commits", 1)
                .unwrap(),
        );
        let mut work = Meter::new(PartyMasterChanges::ID, Some(45 * N), None);
        let actual = procedure.run(&snapshot, &h.book, &mut work).unwrap();
        assert_eq!(actual.len(), N as usize);
        for (i, finding) in actual.into_iter().enumerate() {
            assert_eq!(
                finding,
                Finding {
                    procedure: PartyMasterChanges::ID.into(),
                    version: 1,
                    severity: Severity::High,
                    statistic: Statistic::count("commits_after_master_change", 1, N),
                    cites: vec![
                        Cite::Entry(VId(2_000_000 + i as u128)),
                        Cite::Entry(VId(1_000_000 + i as u128)),
                    ],
                    narrative: format!(
                        "posting to party {PARTY:032x} recorded 1 commit(s) after party identifier change"
                    ),
                }
            );
        }
        assert_eq!(work.work().entries, 2 * N);
        assert_eq!(work.work().legs, 2 * N);
        assert!(work.work().comparisons <= 40 * N, "{:?}", work.work());
        assert!(work.work().within_registered_bound(
            &fa_lantern::bind(PartyMasterChanges::ID).unwrap().complexity,
            &snapshot
        ));
    }

    #[test]
    fn party_master_index_preparation_obeys_budget_and_cancellation() {
        struct CancelAtSecondCheck(std::cell::Cell<usize>);
        impl fa_lantern::Cancellation for CancelAtSecondCheck {
            fn cancelled(&self) -> bool {
                self.0.set(self.0.get() + 1);
                self.0.get() >= 2
            }
        }
        let mut h = harness();
        let snapshot = sparse_snapshot(&mut h, 512);
        let procedure = PartyMasterChanges::new().unwrap();
        // The initial entry scan uses exactly one cancellation interval.
        // Both refusals happen at the first index insertion, before any join.
        let mut work = Meter::new(PartyMasterChanges::ID, Some(1024), None);
        assert!(matches!(
            procedure.run(&snapshot, &h.book, &mut work),
            Err(LanternError::BudgetExhausted {
                used: 1025,
                budget: 1024,
                ..
            })
        ));
        assert_eq!(work.work().entries, 1024);
        assert_eq!(work.work().legs, 0);
        assert_eq!(work.work().comparisons, 1);
        let cancel = CancelAtSecondCheck(std::cell::Cell::new(0));
        let mut work = Meter::new(PartyMasterChanges::ID, None, Some(&cancel));
        assert!(matches!(
            procedure.run(&snapshot, &h.book, &mut work),
            Err(LanternError::Cancelled { used: 1025, .. })
        ));
        assert_eq!(work.work().entries, 1024);
        assert_eq!(work.work().legs, 0);
        assert_eq!(work.work().comparisons, 1);
    }
}

#[test]
fn snapshot_read_single_pass_matches_independent_projections_and_preserves_digest() {
    let (h, _) = posted_corpus();
    let cutoff = day(2026, 3, 25);
    let snap_a =
        Snapshot::read(&h.db, &h.ctx().query(), &h.book, None, Some(cutoff)).expect("snapshot a");
    let snap_b = Snapshot::read(
        &h.db,
        &h.ctx().query(),
        &h.book,
        Some(snap_a.coordinate.known_at),
        Some(cutoff),
    )
    .expect("snapshot b");
    assert_eq!(snap_a.inputs_digest, snap_b.inputs_digest);

    let mut expected_entries =
        fa_registers::entries_at(&h.db, &h.book, snap_a.coordinate.known_at).expect("entries_at");
    expected_entries.sort_by_key(|(vid, _, _)| *vid);
    let actual_entries: Vec<_> = snap_a
        .entries
        .iter()
        .map(|e| (e.vid, e.entry.clone(), e.recorded_at))
        .collect();
    assert_eq!(actual_entries, expected_entries);

    let expected_rea = fa_journal::rea::read_rea_at(&h.db, &h.book, snap_a.coordinate.known_at)
        .expect("read_rea_at");
    assert_eq!(snap_a.rea, expected_rea);

    let expected_open_items = fa_registers::open_items::history::open_items_as_of(
        &h.db,
        &h.book,
        None,
        cutoff,
        Some(snap_a.coordinate.known_at),
    )
    .expect("open_items_as_of");
    assert_eq!(snap_a.open_items_as_of, Some(expected_open_items));
}

/// Independent `fa_reference::lantern::Row` projection of a `fa_gen` corpus,
/// indexed by the exact commit order (`!post_after_soft_close` then
/// `post_after_soft_close`) used by `corpus_snapshot`.
struct CorpusOracleModel {
    rows: Vec<naive::Row>,
    rows_through_cutoff: Vec<naive::Row>,
    vid_to_ordinal: BTreeMap<VId, usize>,
    ordinal_to_vid: Vec<VId>,
    vid_to_code: BTreeMap<VId, String>,
    asset_codes: BTreeSet<String>,
    usd: UnitId,
}

fn build_corpus_oracle_model(
    corpus: &fa_gen::GeneratedCorpus,
    book: &BookContext,
    posted_vids: &[VId],
) -> CorpusOracleModel {
    let usd = book.units.lookup("USD").expect("USD registered");
    let closed_periods: BTreeSet<&str> = corpus
        .transitions
        .iter()
        .filter(|t| {
            matches!(
                t.transition,
                PeriodTransition::SoftClose | PeriodTransition::Close | PeriodTransition::Lock
            )
        })
        .map(|t| t.period_code.as_str())
        .collect();
    let normal_period = |date: DateDay| {
        book.calendar
            .periods_for_year(date.year())
            .expect("calendar year")
            .into_iter()
            .find(|p| p.contains(date) && p.kind == PeriodKind::Normal)
            .expect("normal period for effective date")
    };

    let mut posting_order: Vec<usize> = Vec::with_capacity(corpus.entries.len());
    for (idx, ge) in corpus.entries.iter().enumerate() {
        if !ge.post_after_soft_close {
            posting_order.push(idx);
        }
    }
    for (idx, ge) in corpus.entries.iter().enumerate() {
        if ge.post_after_soft_close {
            posting_order.push(idx);
        }
    }

    let mut rows = Vec::with_capacity(posting_order.len());
    let mut vid_to_ordinal = BTreeMap::new();
    let mut ordinal_to_vid = Vec::with_capacity(posting_order.len());
    for (ordinal, corpus_idx) in posting_order.into_iter().enumerate() {
        let ge = &corpus.entries[corpus_idx];
        let vid = posted_vids[corpus_idx];
        vid_to_ordinal.insert(vid, ordinal);
        ordinal_to_vid.push(vid);
        let period = normal_period(ge.effective_date);
        let (preparer, approvers) = if ge.self_approve {
            (
                "preparer@legacy.example".to_string(),
                vec!["preparer@legacy.example".to_string()],
            )
        } else {
            (
                "P7".to_string(),
                if ge.review {
                    vec!["P8".to_string()]
                } else {
                    Vec::new()
                },
            )
        };
        let recorded_after_close =
            ge.post_after_soft_close && closed_periods.contains(period.code.as_str());
        rows.push(naive::Row {
            index: ordinal,
            date: ge.effective_date,
            document_date: ge.document_date,
            period: period.code,
            period_start: Some(period.start),
            period_end: period.end,
            legs: ge
                .legs
                .iter()
                .map(|l| naive::Leg {
                    account: l.account_code.clone(),
                    debit: l.side == Side::Debit,
                    unit: usd.0,
                    scale: 2,
                    mantissa: l.cents,
                })
                .collect(),
            preparer,
            approvers,
            description_chars: Some(ge.description.chars().count()),
            external_ids: ge.external_ids.clone(),
            recorded_after_close,
            reverses: None,
            replaces: None,
        });
    }
    let rows_through_cutoff = rows
        .iter()
        .filter(|r| r.date <= corpus.snapshot_cutoff)
        .cloned()
        .collect();
    let vid_to_code = corpus
        .accounts
        .iter()
        .map(|a| (account_vid(book.book_id, &a.code), a.code.clone()))
        .collect();
    let asset_codes = corpus
        .accounts
        .iter()
        .filter(|a| a.account_type == AccountType::ASSET.0)
        .map(|a| a.code.clone())
        .collect();

    CorpusOracleModel {
        rows,
        rows_through_cutoff,
        vid_to_ordinal,
        ordinal_to_vid,
        vid_to_code,
        asset_codes,
        usd,
    }
}

fn assert_cites_resolve_in_snapshot(snapshot: &Snapshot, run: &ProcedureRun, label: &str) {
    let entry_vids: BTreeSet<VId> = snapshot.entries.iter().map(|e| e.vid).collect();
    for f in &run.findings {
        for c in &f.cites {
            match c {
                Cite::Entry(vid) => assert!(
                    entry_vids.contains(vid),
                    "{label}/{}: unresolved entry citation {vid:?}",
                    run.procedure
                ),
                Cite::Leg { entry, ordinal } => {
                    let found = snapshot
                        .entries
                        .iter()
                        .find(|e| e.vid == *entry)
                        .is_some_and(|e| usize::from(*ordinal) < e.entry.proposal.legs.len());
                    assert!(
                        found,
                        "{label}/{}: unresolved leg citation ({entry:?}, {ordinal})",
                        run.procedure
                    );
                }
                Cite::Account(vid) => assert!(
                    snapshot.accounts.contains_key(vid),
                    "{label}/{}: unresolved account citation {vid:?}",
                    run.procedure
                ),
                Cite::Period(code) => assert!(
                    snapshot.periods.contains_key(code),
                    "{label}/{}: unresolved period citation {code}",
                    run.procedure
                ),
                Cite::Document(oid) => assert!(
                    snapshot.documents.contains_key(oid),
                    "{label}/{}: unresolved document citation {oid:?}",
                    run.procedure
                ),
                Cite::Attestation(vid) => assert!(
                    snapshot.attestations.contains_key(vid),
                    "{label}/{}: unresolved attestation citation {vid:?}",
                    run.procedure
                ),
                Cite::Principal(_) | Cite::Approval(_) => {}
            }
        }
    }
}

/// Multi-seed differential verification of Lantern procedures against
/// `fa_reference::lantern` across every `fa_gen::ScenarioKind` (bead `fa-2ihd`,
/// plan §16.4: "findings for procedures with naive reference forms").
///
/// Exercises seeds `1..=8` across all 7 scenarios (56 generated books).
#[test]
fn multi_seed_generated_corpora_agree_with_reference_lantern_oracles() {
    use fa_gen::{GenConfig, ScenarioKind, generate};
    use fa_lantern::MAX_CITES;
    use fa_lantern::digits::{
        BENFORD_FIRST_TWO_1E9, BENFORD_SECOND_1E9, FirstTwoDigits, SecondDigit,
    };
    use fa_lantern::jet::UnusualAccounts;

    const SEED_COUNT: u64 = 8;
    let seed_count = SEED_COUNT;

    let mut non_empty_hits: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut traced_corpora = 0usize;

    for seed in 1..=seed_count {
        for scenario in ScenarioKind::ALL {
            let label = format!("{scenario}/seed={seed}");
            let corpus = generate(GenConfig::new(scenario, seed));
            let (book, snapshot, posted_vids) = corpus_snapshot(&corpus);
            let model = build_corpus_oracle_model(&corpus, &book, &posted_vids);

            // Sanity: Snapshot::read preserves the commit order used for naive::Row ordinals.
            let mut recorded_ordinals: Vec<(CommitSeq, usize)> = snapshot
                .entries
                .iter()
                .filter_map(|e| {
                    model
                        .vid_to_ordinal
                        .get(&e.vid)
                        .map(|&ord| (e.recorded_at, ord))
                })
                .collect();
            recorded_ordinals.sort_unstable();
            assert_eq!(
                recorded_ordinals
                    .iter()
                    .map(|(_, ord)| *ord)
                    .collect::<Vec<_>>(),
                (0..model.rows.len()).collect::<Vec<_>>(),
                "{label}: commit sequence order must match posting ordinal order"
            );

            let entry_ordinal = |c: &Cite| -> usize {
                match c {
                    Cite::Entry(vid) => model.vid_to_ordinal[vid],
                    other => panic!("{label}: expected Cite::Entry, got {other:?}"),
                }
            };
            let cited_ordinals = |run: &ProcedureRun| -> BTreeSet<usize> {
                run.findings
                    .iter()
                    .flat_map(|f| f.cites.iter())
                    .filter_map(|c| match c {
                        Cite::Entry(vid) => Some(model.vid_to_ordinal[vid]),
                        _ => None,
                    })
                    .collect()
            };
            let run_checked = |proc: &dyn Procedure| -> ProcedureRun {
                let run = run_over(&snapshot, &book, proc)
                    .unwrap_or_else(|err| panic!("{label}/{}: {err}", proc.id()));
                assert_cites_resolve_in_snapshot(&snapshot, &run, &label);
                run
            };

            // 1. jet.round_amounts (effective_through = optional)
            let round_run = run_checked(&RoundAmounts::new().unwrap());
            let actual_round: BTreeMap<usize, usize> = round_run
                .findings
                .iter()
                .map(|f| (entry_ordinal(&f.cites[0]), f.statistic.value as usize))
                .collect();
            let expected_round: BTreeMap<usize, usize> =
                naive::round_amounts(&model.rows_through_cutoff, 3)
                    .into_iter()
                    .collect();
            assert_eq!(actual_round, expected_round, "{label}/jet.round_amounts");
            if !actual_round.is_empty() {
                *non_empty_hits.entry("jet.round_amounts").or_default() += 1;
            }

            // 2. jet.period_end_timing (effective_through = optional)
            let pet_run = run_checked(&PeriodEndTiming::new().unwrap());
            let actual_pet = cited_ordinals(&pet_run);
            let expected_pet: BTreeSet<usize> =
                naive::period_end_timing(&model.rows_through_cutoff, 3)
                    .into_iter()
                    .collect();
            assert_eq!(actual_pet, expected_pet, "{label}/jet.period_end_timing");
            if !actual_pet.is_empty() {
                *non_empty_hits.entry("jet.period_end_timing").or_default() += 1;
            }

            // 3. jet.post_closing
            let pc_run = run_checked(&PostClosing::new().unwrap());
            let actual_pc = cited_ordinals(&pc_run);
            let expected_pc: BTreeSet<usize> =
                naive::post_closing(&model.rows).into_iter().collect();
            assert_eq!(actual_pc, expected_pc, "{label}/jet.post_closing");
            if !actual_pc.is_empty() {
                *non_empty_hits.entry("jet.post_closing").or_default() += 1;
            }

            // 4. jet.weekend
            let wk_run = run_checked(&Weekend::new().unwrap());
            let actual_wk = cited_ordinals(&wk_run);
            let expected_wk: BTreeSet<usize> = naive::weekend(&model.rows).into_iter().collect();
            assert_eq!(actual_wk, expected_wk, "{label}/jet.weekend");
            if !actual_wk.is_empty() {
                *non_empty_hits.entry("jet.weekend").or_default() += 1;
            }

            // 5. jet.self_approved
            let sa_run = run_checked(&SelfApproved::new().unwrap());
            let actual_sa = cited_ordinals(&sa_run);
            let expected_sa: BTreeSet<usize> =
                naive::self_approved(&model.rows).into_iter().collect();
            assert_eq!(actual_sa, expected_sa, "{label}/jet.self_approved");
            if !actual_sa.is_empty() {
                *non_empty_hits.entry("jet.self_approved").or_default() += 1;
            }

            // 6. jet.thin_descriptions
            let td_run = run_checked(&ThinDescriptions::new().unwrap());
            let actual_td = cited_ordinals(&td_run);
            let expected_td: BTreeSet<usize> = naive::thin_descriptions(&model.rows, 4)
                .into_iter()
                .collect();
            assert_eq!(actual_td, expected_td, "{label}/jet.thin_descriptions");
            if !actual_td.is_empty() {
                *non_empty_hits.entry("jet.thin_descriptions").or_default() += 1;
            }

            // 7. jet.unusual_accounts
            let ua_run = run_checked(&UnusualAccounts::new().unwrap());
            let actual_ua = cited_ordinals(&ua_run);
            let expected_ua: BTreeSet<usize> = naive::unusual_accounts(&model.rows, 1, 5)
                .into_iter()
                .collect();
            assert_eq!(actual_ua, expected_ua, "{label}/jet.unusual_accounts");
            if !actual_ua.is_empty() {
                *non_empty_hits.entry("jet.unusual_accounts").or_default() += 1;
            }

            // 8. duplicates.same_same_same
            let sss_run = run_checked(&SameSameSame::new().unwrap());
            let mut actual_sss: Vec<Vec<usize>> = sss_run
                .findings
                .iter()
                .map(|f| {
                    let mut group: Vec<usize> = f.cites.iter().map(entry_ordinal).collect();
                    group.sort_unstable();
                    group
                })
                .collect();
            actual_sss.sort();
            let expected_sss = naive::same_same_same(&model.rows);
            assert_eq!(
                actual_sss, expected_sss,
                "{label}/duplicates.same_same_same"
            );
            if !actual_sss.is_empty() {
                *non_empty_hits
                    .entry("duplicates.same_same_same")
                    .or_default() += 1;
            }

            // 9. duplicates.same_same_different
            let ssd_run = run_checked(&SameSameDifferent::new().unwrap());
            let mut actual_ssd: Vec<(usize, usize)> = ssd_run
                .findings
                .iter()
                .map(|f| {
                    let [Cite::Entry(a), Cite::Entry(b)] = f.cites.as_slice() else {
                        panic!("{label}/same_same_different: expected 2 entries");
                    };
                    let oa = model.vid_to_ordinal[a];
                    let ob = model.vid_to_ordinal[b];
                    (oa.min(ob), oa.max(ob))
                })
                .collect();
            actual_ssd.sort_unstable();
            let expected_ssd = naive::same_same_different(&model.rows, 30);
            assert_eq!(
                actual_ssd, expected_ssd,
                "{label}/duplicates.same_same_different"
            );
            if !actual_ssd.is_empty() {
                *non_empty_hits
                    .entry("duplicates.same_same_different")
                    .or_default() += 1;
            }

            // 10. numbers.sequence_gaps
            let sg_run = run_checked(&SequenceGaps::new().unwrap());
            let actual_sg: Vec<u64> = sg_run
                .findings
                .iter()
                .map(|f| f.statistic.value as u64)
                .collect();
            let expected_sg: Vec<u64> = naive::sequence_gaps(&model.rows)
                .into_iter()
                .map(|(_, missing)| missing)
                .collect();
            assert_eq!(actual_sg, expected_sg, "{label}/numbers.sequence_gaps");
            if !actual_sg.is_empty() {
                *non_empty_hits.entry("numbers.sequence_gaps").or_default() += 1;
            }

            // 11. cutoff.period_boundary
            let pb_run = run_checked(&PeriodBoundary::new().unwrap());
            let actual_pb = cited_ordinals(&pb_run);
            let period_of = |d: DateDay| {
                book.calendar
                    .periods_for_year(d.year())
                    .expect("calendar year")
                    .into_iter()
                    .find(|p| p.contains(d) && p.kind == PeriodKind::Normal)
                    .expect("normal period")
                    .code
            };
            let expected_pb: BTreeSet<usize> =
                naive::cutoff(&model.rows, &period_of).into_iter().collect();
            assert_eq!(actual_pb, expected_pb, "{label}/cutoff.period_boundary");
            if !actual_pb.is_empty() {
                *non_empty_hits.entry("cutoff.period_boundary").or_default() += 1;
            }

            // 12. benford.first_digit (with min_population = 1 to verify exact MAD)
            let fd_proc = FirstDigit::with(
                Params::defaults(FirstDigit::ID)
                    .unwrap()
                    .set("min_population", 1)
                    .unwrap(),
            );
            let fd_run = run_checked(&fd_proc);
            let fd_counts = naive::first_digit_counts_for(&model.rows, model.usd.0, true);
            let fd_pop: u64 = fd_counts.iter().sum();
            assert_eq!(fd_run.findings.len(), 1, "{label}/benford.first_digit");
            assert_eq!(
                fd_run.findings[0].statistic.population, fd_pop,
                "{label}/benford.first_digit pop"
            );
            if fd_pop >= 1 {
                assert_eq!(fd_run.findings[0].statistic.name, "mad");
                assert_eq!(
                    fd_run.findings[0].statistic.value,
                    naive::benford_mad_1e9(&fd_counts),
                    "{label}/benford.first_digit mad"
                );
            }

            // 13. benford.second_digit (with min_population = 1 to verify exact MAD)
            let sd_proc = SecondDigit::with(
                Params::defaults(SecondDigit::ID)
                    .unwrap()
                    .set("min_population", 1)
                    .unwrap(),
            );
            let sd_run = run_checked(&sd_proc);
            let sd_counts = naive::second_digit_counts_for(&model.rows, Some(model.usd.0), true);
            let sd_pop: u64 = sd_counts.iter().sum();
            assert_eq!(sd_run.findings.len(), 1, "{label}/benford.second_digit");
            assert_eq!(
                sd_run.findings[0].statistic.population, sd_pop,
                "{label}/benford.second_digit pop"
            );
            if sd_pop >= 1 {
                assert_eq!(sd_run.findings[0].statistic.name, "mad");
                assert_eq!(
                    sd_run.findings[0].statistic.value,
                    naive::naive_mad_table_1e9(&sd_counts, &BENFORD_SECOND_1E9),
                    "{label}/benford.second_digit mad"
                );
            }

            // 14. benford.first_two_digits (with min_population = 1 to verify exact MAD)
            let ftd_proc = FirstTwoDigits::with(
                Params::defaults(FirstTwoDigits::ID)
                    .unwrap()
                    .set("min_population", 1)
                    .unwrap(),
            );
            let ftd_run = run_checked(&ftd_proc);
            let ftd_counts =
                naive::first_two_digits_counts_for(&model.rows, Some(model.usd.0), true);
            let ftd_pop: u64 = ftd_counts.iter().sum();
            assert_eq!(
                ftd_run.findings.len(),
                1,
                "{label}/benford.first_two_digits"
            );
            assert_eq!(
                ftd_run.findings[0].statistic.population, ftd_pop,
                "{label}/benford.first_two_digits pop"
            );
            if ftd_pop >= 1 {
                assert_eq!(ftd_run.findings[0].statistic.name, "mad");
                assert_eq!(
                    ftd_run.findings[0].statistic.value,
                    naive::naive_mad_table_1e9(&ftd_counts, &BENFORD_FIRST_TWO_1E9),
                    "{label}/benford.first_two_digits mad"
                );
            }

            // 15. graph.round_trips
            let rt_run = run_checked(&RoundTrips::new().unwrap());
            let mut actual_rt: Vec<(usize, usize)> = rt_run
                .findings
                .iter()
                .map(|f| match f.cites.as_slice() {
                    [
                        Cite::Entry(a),
                        Cite::Entry(b),
                        Cite::Account(_),
                        Cite::Account(_),
                    ] => (model.vid_to_ordinal[a], model.vid_to_ordinal[b]),
                    other => panic!("{label}/round_trips: unexpected cites {other:?}"),
                })
                .collect();
            actual_rt.sort_unstable();
            let expected_rt =
                naive::round_trips(&model.rows, 5, &|code| model.asset_codes.contains(code));
            assert_eq!(actual_rt, expected_rt, "{label}/graph.round_trips");
            if !actual_rt.is_empty() {
                *non_empty_hits.entry("graph.round_trips").or_default() += 1;
            }

            // 16. graph.structuring
            let st_run = run_checked(&Structuring::new().unwrap());
            let mut actual_st: Vec<(String, String, Vec<usize>)> = st_run
                .findings
                .iter()
                .map(|f| match f.cites.as_slice() {
                    [Cite::Account(to), Cite::Account(from), rest @ ..] => {
                        let mut idxs: Vec<usize> = rest.iter().map(entry_ordinal).collect();
                        idxs.sort_unstable();
                        (
                            model.vid_to_code[from].clone(),
                            model.vid_to_code[to].clone(),
                            idxs,
                        )
                    }
                    other => panic!("{label}/structuring: unexpected cites {other:?}"),
                })
                .collect();
            actual_st.sort();
            let expected_st = naive::structuring_for_unit(
                &model.rows,
                Some(model.usd.0),
                1_000_000,
                800_000,
                7,
                3,
            );
            assert_eq!(actual_st, expected_st, "{label}/graph.structuring");
            if !actual_st.is_empty() {
                *non_empty_hits.entry("graph.structuring").or_default() += 1;
            }

            // 17-20. trace.{libr,fifo,lifo,pro_rata} x all 3 intraday orders.
            // Choose the debit-normal asset account with the richest commingled
            // activity (preferring >= 2 inflows and >= 1 outflow so opening > 0
            // and all four laws + Hamilton largest-remainder rounding diverge).
            let (traced_code, source_ordinal) = corpus
                .accounts
                .iter()
                .filter(|a| a.account_type == AccountType::ASSET.0 && a.normal_balance == 0)
                .filter_map(|a| {
                    let mut inflows: Vec<(i32, usize)> = Vec::new();
                    let mut max_outflow_day: Option<i32> = None;
                    let mut outflows = 0usize;
                    for r in &model.rows_through_cutoff {
                        let net: i128 = r
                            .legs
                            .iter()
                            .filter(|l| l.account == a.code)
                            .map(|l| {
                                if l.debit {
                                    l.mantissa.abs()
                                } else {
                                    -l.mantissa.abs()
                                }
                            })
                            .sum();
                        if net > 0 {
                            inflows.push((r.date.0, r.index));
                        } else if net < 0 {
                            outflows += 1;
                            max_outflow_day =
                                Some(max_outflow_day.map_or(r.date.0, |d| d.max(r.date.0)));
                        }
                    }
                    inflows.sort_unstable();
                    if inflows.is_empty() {
                        return None;
                    }
                    // Prefer the 2nd inflow that precedes or coincides with a withdrawal;
                    // else 2nd inflow; else 1st inflow.
                    let chosen = max_outflow_day
                        .and_then(|out_day| {
                            inflows
                                .iter()
                                .skip(1)
                                .find(|&&(in_day, _)| in_day <= out_day)
                        })
                        .or_else(|| inflows.get(1))
                        .or_else(|| inflows.first())
                        .copied()?;
                    let rank = (
                        inflows.len() >= 2 && outflows >= 1,
                        outflows >= 1,
                        inflows.len(),
                        outflows,
                    );
                    Some((rank, a.code.as_str(), chosen.1))
                })
                .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(a.1)))
                .map(|(_, code, ord)| (code, ord))
                .unwrap_or_else(|| panic!("{label}: corpus has no debit-normal asset deposit"));
            let traced_vid = account_vid(book.book_id, traced_code);
            let source_vid = model.ordinal_to_vid[source_ordinal];

            for (order_param, naive_order) in [
                (0i128, naive::IntradayOrder::StatementOrdinal),
                (2i128, naive::IntradayOrder::WithdrawalsFirst),
                (3i128, naive::IntradayOrder::DepositsFirst),
            ] {
                let (_, libr_min_carriers) = naive::trace_with_order(
                    &model.rows,
                    traced_code,
                    source_ordinal,
                    corpus.snapshot_cutoff,
                    naive::TraceLaw::Libr,
                    naive_order,
                );
                for (law, naive_law) in [
                    (Law::Libr, naive::TraceLaw::Libr),
                    (Law::Fifo, naive::TraceLaw::Fifo),
                    (Law::Lifo, naive::TraceLaw::Lifo),
                    (Law::ProRata, naive::TraceLaw::ProRata),
                ] {
                    let params = Params::defaults(law.id())
                        .unwrap()
                        .set("intraday_order", order_param)
                        .unwrap();
                    let trace_run = run_checked(&Trace::with(law, params, traced_vid, source_vid));
                    assert_eq!(
                        trace_run.findings.len(),
                        1,
                        "{label}/{}/order={order_param}",
                        law.id()
                    );
                    let f = &trace_run.findings[0];
                    assert_eq!(f.cites[0], Cite::Account(traced_vid));
                    assert_eq!(f.cites[1], Cite::Entry(source_vid));
                    let (expected_traced, expected_carriers) = naive::trace_with_order(
                        &model.rows,
                        traced_code,
                        source_ordinal,
                        corpus.snapshot_cutoff,
                        naive_law,
                        naive_order,
                    );
                    assert_eq!(
                        f.statistic.value,
                        expected_traced,
                        "{label}/{}/order={order_param}: {}",
                        law.id(),
                        f.narrative
                    );

                    // Trace cites carriers U {lowest_balance_entry}, excluding source, capped at MAX_CITES - 2 by VId.
                    let mut expected_cites: BTreeSet<VId> = expected_carriers
                        .into_iter()
                        .chain(libr_min_carriers.iter().copied())
                        .map(|ord| model.ordinal_to_vid[ord])
                        .filter(|vid| *vid != source_vid)
                        .collect();
                    if expected_cites.len() > MAX_CITES - 2 {
                        expected_cites = expected_cites.into_iter().take(MAX_CITES - 2).collect();
                    }
                    let actual_cites: BTreeSet<VId> = f.cites[2..]
                        .iter()
                        .map(|c| match c {
                            Cite::Entry(vid) => *vid,
                            other => {
                                panic!("{label}/{}: expected Cite::Entry, got {other:?}", law.id())
                            }
                        })
                        .collect();
                    assert_eq!(
                        actual_cites,
                        expected_cites,
                        "{label}/{}/order={order_param} citations",
                        law.id()
                    );
                }
            }
            traced_corpora += 1;

            // Determinism witness on seed 1 across every scenario for representative procedures.
            if seed == 1 {
                let representative: Vec<Box<dyn Procedure>> = vec![
                    Box::new(RoundAmounts::new().unwrap()),
                    Box::new(UnusualAccounts::new().unwrap()),
                    Box::new(SameSameSame::new().unwrap()),
                    Box::new(SameSameDifferent::new().unwrap()),
                    Box::new(RoundTrips::new().unwrap()),
                    Box::new(Structuring::new().unwrap()),
                    Box::new(fd_proc),
                    Box::new(Trace::new(Law::ProRata, traced_vid, source_vid).unwrap()),
                ];
                for proc in representative {
                    let w = witness::determinism(&snapshot, &book, proc.as_ref()).unwrap();
                    assert!(
                        w.deterministic(),
                        "{label}/{}: witness reported non-determinism",
                        proc.id()
                    );
                }
            }
        }
    }

    // Non-vacuity guards: every differentially tested detector fired on generated corpora.
    for required in [
        "jet.round_amounts",
        "jet.period_end_timing",
        "jet.post_closing",
        "jet.weekend",
        "jet.self_approved",
        "jet.thin_descriptions",
        "jet.unusual_accounts",
        "duplicates.same_same_same",
        "duplicates.same_same_different",
        "numbers.sequence_gaps",
        "cutoff.period_boundary",
        "graph.round_trips",
        "graph.structuring",
    ] {
        assert!(
            non_empty_hits.get(required).copied().unwrap_or(0) > 0,
            "non-vacuity guard failed: {required} never produced a finding across {seed_count} seeds"
        );
    }
    assert_eq!(
        traced_corpora,
        usize::try_from(seed_count).unwrap() * ScenarioKind::ALL.len(),
        "tracing differential must run on every generated corpus"
    );
}

/// Multi-seed differential verification of all four single-account tracing laws
/// (`trace.libr`, `trace.fifo`, `trace.lifo`, `trace.pro_rata`) across all three
/// intraday orderings (`StatementOrdinal`, `WithdrawalsFirst`, `DepositsFirst`)
/// over commingled deposit/withdrawal histories with odd/prime mantissas,
/// same-day collisions, and overdrafts. Enforces strict non-vacuity: all four
/// laws must diverge into 4 distinct values, intraday orderings must diverge,
/// and `trace.pro_rata` must exercise non-exact Hamilton largest-remainder splits.
#[test]
fn seeded_commingled_tracing_agrees_with_reference_across_laws_and_orders() {
    use fa_lantern::MAX_CITES;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn range(&mut self, lo: i128, hi_inclusive: i128) -> i128 {
            let span = u64::try_from(hi_inclusive - lo + 1).unwrap();
            lo + i128::from(self.next() % span)
        }
    }

    const SEED_COUNT: u64 = 32;
    let seed_count = SEED_COUNT;

    let claim = day(2026, 4, 30);
    let collision_days = [
        day(2026, 1, 5),
        day(2026, 1, 8),
        day(2026, 1, 12),
        day(2026, 1, 15),
        day(2026, 1, 20),
        day(2026, 2, 3),
        day(2026, 2, 10),
        day(2026, 2, 18),
        day(2026, 3, 4),
    ];

    let mut four_way_law_splits = 0usize;
    let mut order_divergences = 0usize;
    let mut non_exact_pro_rata_seeds = 0usize;

    for seed in 1..=seed_count {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut h = harness();
        let mut rows: Vec<naive::Row> = Vec::new();
        let mut posted_vids: Vec<VId> = Vec::new();

        let mut push_move = |date: DateDay, inflow: bool, cents: i128| {
            let (debit, credit) = if inflow {
                ("1000", "4000")
            } else {
                ("6000", "1000")
            };
            let vid = h.post(&Spec::simple(date, debit, credit, cents));
            let index = rows.len();
            posted_vids.push(vid);
            rows.push(naive::Row {
                index,
                date,
                document_date: None,
                period: h.period_code(date),
                period_start: None,
                period_end: h.period_end(date),
                legs: vec![
                    naive::Leg {
                        account: debit.into(),
                        debit: true,
                        unit: h.usd.0,
                        scale: 2,
                        mantissa: cents,
                    },
                    naive::Leg {
                        account: credit.into(),
                        debit: false,
                        unit: h.usd.0,
                        scale: 2,
                        mantissa: cents,
                    },
                ],
                preparer: "P7".into(),
                approvers: Vec::new(),
                description_chars: Some(12),
                external_ids: Vec::new(),
                recorded_after_close: false,
                reverses: None,
                replaces: None,
            });
        };

        // Row 0: clean opening balance (odd amount for non-exact pro-rata denominators).
        let open_amt = rng.range(301, 2_503);
        push_move(day(2026, 1, 2), true, open_amt);
        // Row 1: claimant's tainted deposit on collision_days[0].
        let source_amt = rng.range(701, 3_999);
        push_move(collision_days[0], true, source_amt);

        // Rows 2..=15: interleaved withdrawals and clean inflows across colliding dates.
        for step in 0..14usize {
            let date = collision_days[(step / 2).min(collision_days.len() - 1)];
            let inflow = match step {
                0 => false, // immediate withdrawal on source day to trigger intraday sensitivity
                1 => true,  // later clean deposit so LIFO/FIFO/LIBR/ProRata separate
                2 => false, // withdrawal drawing from commingled layers
                _ => (rng.next() % 10) < 4,
            };
            let amt = rng.range(113, 2_777);
            push_move(date, inflow, amt);
        }

        let snapshot = h.snapshot();
        let cash_vid = h.account("1000");
        let source_vid = posted_vids[1];

        let mut per_order_vectors: BTreeSet<[i128; 4]> = BTreeSet::new();
        for (order_param, naive_order) in [
            (0i128, naive::IntradayOrder::StatementOrdinal),
            (2i128, naive::IntradayOrder::WithdrawalsFirst),
            (3i128, naive::IntradayOrder::DepositsFirst),
        ] {
            let (_, libr_min_carriers) = naive::trace_with_order(
                &rows,
                "1000",
                1,
                claim,
                naive::TraceLaw::Libr,
                naive_order,
            );
            let mut vals = [0i128; 4];
            for (slot, (law, naive_law)) in [
                (Law::Libr, naive::TraceLaw::Libr),
                (Law::Fifo, naive::TraceLaw::Fifo),
                (Law::Lifo, naive::TraceLaw::Lifo),
                (Law::ProRata, naive::TraceLaw::ProRata),
            ]
            .into_iter()
            .enumerate()
            {
                let params = Params::defaults(law.id())
                    .unwrap()
                    .set("intraday_order", order_param)
                    .unwrap();
                let run = run_over(
                    &snapshot,
                    &h.book,
                    &Trace::with(law, params, cash_vid, source_vid),
                )
                .unwrap_or_else(|e| panic!("seed={seed}/{}/order={order_param}: {e}", law.id()));
                assert_cites_resolve_in_snapshot(&snapshot, &run, &format!("seed={seed}"));
                let [f] = run.findings.as_slice() else {
                    panic!("seed={seed}/{}: expected 1 finding", law.id());
                };
                let (expected_traced, expected_carriers) =
                    naive::trace_with_order(&rows, "1000", 1, claim, naive_law, naive_order);
                assert_eq!(
                    f.statistic.value,
                    expected_traced,
                    "seed={seed}/{}/order={order_param}: {}",
                    law.id(),
                    f.narrative
                );
                vals[slot] = f.statistic.value;

                let mut expected_cites: BTreeSet<VId> = expected_carriers
                    .into_iter()
                    .chain(libr_min_carriers.iter().copied())
                    .map(|ord| posted_vids[ord])
                    .filter(|vid| *vid != source_vid)
                    .collect();
                if expected_cites.len() > MAX_CITES - 2 {
                    expected_cites = expected_cites.into_iter().take(MAX_CITES - 2).collect();
                }
                let actual_cites: BTreeSet<VId> = f.cites[2..]
                    .iter()
                    .map(|c| match c {
                        Cite::Entry(vid) => *vid,
                        other => panic!(
                            "seed={seed}/{}: expected Cite::Entry, got {other:?}",
                            law.id()
                        ),
                    })
                    .collect();
                assert_eq!(
                    actual_cites,
                    expected_cites,
                    "seed={seed}/{}/order={order_param} citations",
                    law.id()
                );
            }

            let distinct_laws: BTreeSet<i128> = vals.into_iter().collect();
            if distinct_laws.len() == 4 {
                four_way_law_splits += 1;
            }
            per_order_vectors.insert(vals);
        }
        if per_order_vectors.len() >= 2 {
            order_divergences += 1;
        }

        // Check whether a truncating ProRata (drawn * tainted / pool) would disagree
        // on StatementOrdinal, proving Hamilton largest-remainder was non-vacuously tested.
        let mut t_trunc = source_amt;
        let mut c_trunc = open_amt;
        let mut od_trunc = 0i128;
        for r in &rows[2..] {
            let net: i128 = r
                .legs
                .iter()
                .filter(|l| l.account == "1000")
                .map(|l| if l.debit { l.mantissa } else { -l.mantissa })
                .sum();
            if net > 0 {
                let held = (net - od_trunc).max(0);
                od_trunc = (od_trunc - net).max(0);
                c_trunc += held;
            } else if net < 0 {
                let w = -net;
                let pool = t_trunc + c_trunc;
                let drawn = w.min(pool.max(0));
                od_trunc += w - drawn;
                if drawn > 0 {
                    let t_out = drawn * t_trunc / pool;
                    t_trunc -= t_out;
                    c_trunc -= drawn - t_out;
                }
            }
        }
        let (pr_exact, _) = naive::trace_with_order(
            &rows,
            "1000",
            1,
            claim,
            naive::TraceLaw::ProRata,
            naive::IntradayOrder::StatementOrdinal,
        );
        if pr_exact != t_trunc {
            non_exact_pro_rata_seeds += 1;
        }
    }

    assert!(
        four_way_law_splits > 0,
        "non-vacuity guard: expected all four tracing laws to yield 4 distinct values on at least one seed"
    );
    assert!(
        order_divergences > 0,
        "non-vacuity guard: expected intraday orderings to diverge on at least one seed"
    );
    assert!(
        non_exact_pro_rata_seeds > 0,
        "non-vacuity guard: expected ProRata Hamilton largest-remainder to differ from truncation on at least one seed"
    );
}

/// `fa-m35p` (`jet.weekend_holiday`): verifies holiday tables from
/// `registries/holidays.toml` via `fa-time::BusinessCalendar`, recorded-time
/// `TimeTick` resolution under `TimeZonePolicy` (including non-UTC midnight
/// crossing), `Principal.kind` filtering (`Human` default vs `Agent`),
/// calendar switching, complexity bounds, and invalid parameter refusals.
#[test]
fn jet_weekend_holiday_respects_holiday_table_recorded_ticks_timezone_and_principal_kind() {
    use fa_journal::genesis::TimeZonePolicy;
    use fa_lantern::jet::WeekendHoliday;
    use fa_model::{ControlPayload, EntryClass};
    use fa_policy::{PrincipalKind, PrincipalRecord};

    let mut h = harness();
    let mut snapshot = h.snapshot();
    snapshot.coordinate.effective_through = None;
    snapshot.time_zone_policy = Some(TimeZonePolicy::fixed_offset_minutes(-300).unwrap());

    let human_vid = fa_model::principal_vid("alice-human");
    let agent_vid = fa_model::principal_vid("nightly-agent");
    let human_rec = PrincipalRecord::new(
        h.book.book_id,
        PrincipalKind::Human,
        "alice-human",
        None,
        None,
        None,
        1,
    );
    let agent_rec = PrincipalRecord::new(
        h.book.book_id,
        PrincipalKind::Agent,
        "nightly-agent",
        Some("fa-worker".into()),
        Some("claude-4".into()),
        None,
        1,
    );

    let make_control =
        |h: &mut Harness, vid: u128, seq: u64, class: EntryClass, control: ControlPayload| {
            let mut proposal = h.proposal(&Spec::simple(day(2026, 1, 1), "6000", "1000", 100));
            proposal.class = class;
            proposal.effective_period = None;
            proposal.legs.clear();
            proposal.unit_totals.clear();
            proposal.control = Some(control);
            let entry = proposal.seal(Vec::new(), None).expect("seal control entry");
            fa_lantern::snapshot::SnapshotEntry {
                vid: VId(vid),
                entry,
                recorded_at: CommitSeq(seq),
                period: String::new(),
                approvals: Vec::new(),
            }
        };

    let make_posting = |h: &mut Harness, vid: u128, seq: u64, eff: DateDay, preparer: VId| {
        let period = h.period_code(eff);
        let mut e = make_snapshot_entry(
            h,
            VId(vid),
            CommitSeq(seq),
            eff,
            &period,
            EntryClass::ORIGINAL,
            vec![
                ("6000", Side::Debit, h.usd, 12_500),
                ("1000", Side::Credit, h.usd, 12_500),
            ],
            Vec::new(),
            None,
            None,
            None,
            Vec::new(),
        );
        e.entry.proposal.principal_ref = preparer;
        e
    };

    // Helper: seconds since 1970-01-01 00:00:00 UTC -> nanoseconds.
    let utc_ns = |d: DateDay, hour: u64| -> u64 {
        let days = u64::try_from(d.0).expect("post-epoch date");
        (days * 86_400 + hour * 3_600) * 1_000_000_000
    };

    // Control entries: register Human + Agent principals, and commit TimeTicks:
    // - Seq 10: 2026-07-03 15:00 UTC -> 2026-07-03 10:00 UTC-05 (US Independence Day observed, Friday holiday)
    // - Seq 20: 2026-07-06 02:00 UTC -> 2026-07-05 21:00 UTC-05 (Sunday in UTC-05, Monday in UTC!)
    // - Seq 30: 2026-07-08 15:00 UTC -> 2026-07-08 10:00 UTC-05 (regular Wednesday business day)
    // - Seq 40: 2026-11-26 15:00 UTC -> 2026-11-26 10:00 UTC-05 (US Thanksgiving, Thursday holiday)
    let ctrl_human = make_control(
        &mut h,
        90_001,
        1,
        EntryClass::POLICY_CONTROL,
        ControlPayload::SchemaChange {
            kind: fa_journal::SCHEMA_CHANGE_PRINCIPAL,
            canonical_bytes: human_rec.canonical_bytes().unwrap(),
        },
    );
    let ctrl_agent = make_control(
        &mut h,
        90_002,
        2,
        EntryClass::POLICY_CONTROL,
        ControlPayload::SchemaChange {
            kind: fa_journal::SCHEMA_CHANGE_PRINCIPAL,
            canonical_bytes: agent_rec.canonical_bytes().unwrap(),
        },
    );
    let tick_jul3 = make_control(
        &mut h,
        90_010,
        10,
        EntryClass::TIME_CONTROL,
        ControlPayload::TimeTick {
            observed_utc_ns: utc_ns(day(2026, 7, 3), 15),
            source: 1,
            monotonic_ok: true,
        },
    );
    let tick_sun_west = make_control(
        &mut h,
        90_020,
        20,
        EntryClass::TIME_CONTROL,
        ControlPayload::TimeTick {
            observed_utc_ns: utc_ns(day(2026, 7, 6), 2),
            source: 1,
            monotonic_ok: true,
        },
    );
    let tick_workday = make_control(
        &mut h,
        90_030,
        30,
        EntryClass::TIME_CONTROL,
        ControlPayload::TimeTick {
            observed_utc_ns: utc_ns(day(2026, 7, 8), 15),
            source: 1,
            monotonic_ok: true,
        },
    );
    let tick_thanksgiving = make_control(
        &mut h,
        90_040,
        40,
        EntryClass::TIME_CONTROL,
        ControlPayload::TimeTick {
            observed_utc_ns: utc_ns(day(2026, 11, 26), 15),
            source: 1,
            monotonic_ok: true,
        },
    );

    // Postings (all effective on normal workdays so only recorded_tick reveals the holiday/weekend!):
    let human_holiday = make_posting(&mut h, 91_001, 11, day(2026, 7, 2), human_vid);
    let agent_holiday = make_posting(&mut h, 91_002, 12, day(2026, 7, 2), agent_vid);
    let human_tz_weekend = make_posting(&mut h, 91_003, 21, day(2026, 7, 6), human_vid);
    let human_workday = make_posting(&mut h, 91_004, 31, day(2026, 7, 8), human_vid);
    let human_thanksgiving = make_posting(&mut h, 91_005, 41, day(2026, 11, 25), human_vid);

    let (hh_vid, ah_vid, hw_vid, hwd_vid, ht_vid) = (
        human_holiday.vid,
        agent_holiday.vid,
        human_tz_weekend.vid,
        human_workday.vid,
        human_thanksgiving.vid,
    );
    snapshot.entries = vec![
        ctrl_human,
        ctrl_agent,
        tick_jul3,
        human_holiday,
        agent_holiday,
        tick_sun_west,
        human_tz_weekend,
        tick_workday,
        human_workday,
        tick_thanksgiving,
        human_thanksgiving,
    ];

    // 1. Default params (calendar_id = 1 us_federal, principal_kind = 1 Human):
    //    flags human_holiday (Medium), human_tz_weekend (Low, Sunday in UTC-05),
    //    and human_thanksgiving (Medium); skips agent_holiday and human_workday!
    let default_proc = WeekendHoliday::new().unwrap();
    let run_default = run_over(&snapshot, &h.book, &default_proc).unwrap();
    assert_eq!(run_default.findings.len(), 3, "{:?}", run_default.findings);
    let by_vid: std::collections::BTreeMap<VId, &fa_lantern::Finding> = run_default
        .findings
        .iter()
        .map(|f| match f.cites[0] {
            Cite::Entry(v) => (v, f),
            _ => panic!("expected entry cite"),
        })
        .collect();
    assert_eq!(by_vid[&hh_vid].severity, Severity::Medium);
    assert_eq!(by_vid[&hh_vid].statistic.value, 2);
    assert!(by_vid[&hh_vid].narrative.contains("2026-07-03"));
    assert!(by_vid[&hh_vid].narrative.contains("recorded_tick"));
    assert_eq!(by_vid[&hw_vid].severity, Severity::Low);
    assert_eq!(by_vid[&hw_vid].statistic.value, 1);
    assert!(by_vid[&hw_vid].narrative.contains("2026-07-05"));
    assert_eq!(by_vid[&ht_vid].severity, Severity::Medium);
    assert!(
        !by_vid.contains_key(&ah_vid),
        "Agent skipped by Human default"
    );
    assert!(
        !by_vid.contains_key(&hwd_vid),
        "regular workday not flagged"
    );
    assert!(run_default.work.within_registered_bound(
        &fa_lantern::bind(WeekendHoliday::ID).unwrap().complexity,
        &snapshot,
    ));
    assert!(
        determinism(&snapshot, &h.book, &default_proc)
            .unwrap()
            .deterministic()
    );

    // 2. Switching book time_zone_policy to UTC: 2026-07-06 02:00 UTC is Monday
    //    (not Sunday!), so human_tz_weekend is no longer flagged.
    let mut utc_snap = snapshot.clone();
    utc_snap.time_zone_policy = Some(TimeZonePolicy::Utc);
    let run_utc = run_over(&utc_snap, &h.book, &default_proc).unwrap();
    assert_eq!(run_utc.findings.len(), 2, "{:?}", run_utc.findings);
    assert!(
        !run_utc
            .findings
            .iter()
            .any(|f| f.cites.contains(&Cite::Entry(hw_vid)))
    );

    // 3. Filter principal_kind = 3 (Agent): flags ONLY agent_holiday!
    let agent_proc = WeekendHoliday::with(
        Params::defaults(WeekendHoliday::ID)
            .unwrap()
            .set("principal_kind", 3)
            .unwrap(),
    );
    let run_agent = run_over(&snapshot, &h.book, &agent_proc).unwrap();
    assert_eq!(run_agent.findings.len(), 1);
    assert_eq!(run_agent.findings[0].cites, vec![Cite::Entry(ah_vid)]);
    assert!(run_agent.findings[0].narrative.contains("agent"));

    // 4. Calendar switching: weekends_only (id=0) skips US weekday holidays
    //    (2026-07-03 and 2026-11-26) and flags ONLY the Sunday crossing (hw_vid).
    let wk_proc = WeekendHoliday::with(
        Params::defaults(WeekendHoliday::ID)
            .unwrap()
            .set("calendar_id", 0)
            .unwrap(),
    );
    let run_wk = run_over(&snapshot, &h.book, &wk_proc).unwrap();
    assert_eq!(run_wk.findings.len(), 1, "{:?}", run_wk.findings);
    assert_eq!(run_wk.findings[0].cites, vec![Cite::Entry(hw_vid)]);

    // 5. UK Bank calendar (id=2): neither 2026-07-03 nor 2026-11-26 is a UK holiday.
    let uk_proc = WeekendHoliday::with(
        Params::defaults(WeekendHoliday::ID)
            .unwrap()
            .set("calendar_id", 2)
            .unwrap(),
    );
    let run_uk = run_over(&snapshot, &h.book, &uk_proc).unwrap();
    assert_eq!(run_uk.findings.len(), 1, "{:?}", run_uk.findings);
    assert_eq!(run_uk.findings[0].cites, vec![Cite::Entry(hw_vid)]);

    // 6. Planted negatives: unregistered calendar_id and unknown principal_kind refuse.
    let bad_cal = WeekendHoliday::with(
        Params::defaults(WeekendHoliday::ID)
            .unwrap()
            .set("calendar_id", 99)
            .unwrap(),
    );
    assert!(matches!(
        run_over(&snapshot, &h.book, &bad_cal),
        Err(LanternError::Parameter { ref name, .. }) if name == "calendar_id"
    ));
    let bad_kind = WeekendHoliday::with(
        Params::defaults(WeekendHoliday::ID)
            .unwrap()
            .set("principal_kind", 9)
            .unwrap(),
    );
    assert!(matches!(
        run_over(&snapshot, &h.book, &bad_kind),
        Err(LanternError::Parameter { ref name, .. }) if name == "principal_kind"
    ));
}

/// Acceptance test for `fa-r8zg.42`:
/// Every procedure in `registries/procedures.toml` reports `NotTested` (or the
/// existing `RoleUnassigned` refusal for role-backed procedures when no account
/// holds the role) when its required records are absent, names what is missing
/// and the `fa` command that adds it (never "no findings" or "clean"), and
/// `graph.ponzi_motif` reports `PartlyTested` naming its fixed window and start
/// date.
#[test]
fn every_registered_procedure_reports_not_tested_when_its_records_are_absent() {
    use fa_journal::AccountRoles;
    use fa_journal::genesis::UnitPolicy;
    use fa_journal::rea::PartyRow;
    use fa_journal::rows::AccountRow;
    use fa_lantern::{
        CoverageOutcome, LanternError, Params, ProcedureCoverageReport, ROLE_POPULATIONS, Snapshot,
        catalog, run_over,
    };
    use fa_model::{
        EntryClass, EntryOrigin, EntryPayload, Erasable, Id128, LegPayload, Oid, PARTY_DIMENSION,
        PartyKind, account_vid,
    };
    use fa_money::{Amount, Side};
    use fa_registers::open_items::history::OpenItemSnapshot;
    use fa_time::DateDay;
    use fgdb_types::{CommitSeq, VId};
    use std::collections::BTreeSet;

    let h = harness();
    let day = DateDay::from_ymd(2026, 6, 30).unwrap();
    let base_empty =
        |roles: AccountRoles, accounts: std::collections::BTreeMap<VId, AccountRow>| Snapshot {
            coordinate: fa_lantern::Coordinate {
                book_id: h.book.book_id,
                known_at: CommitSeq(1),
                effective_through: Some(day),
            },
            entries: Vec::new(),
            accounts,
            roles,
            periods: std::collections::BTreeMap::new(),
            transitions: std::collections::BTreeMap::new(),
            open_items_as_of: Some(OpenItemSnapshot {
                book_id: h.book.book_id,
                known_at: CommitSeq(1),
                effective_through: day,
                account: None,
                items: Vec::new(),
            }),
            rea: fa_journal::rea::ReaSnapshot {
                known_at: CommitSeq(1),
                parties: std::collections::BTreeMap::new(),
                instruments: std::collections::BTreeMap::new(),
                legal_entities: std::collections::BTreeMap::new(),
                external_ids: std::collections::BTreeMap::new(),
                relationships: Vec::new(),
                events: std::collections::BTreeMap::new(),
                deposit_profiles: Vec::new(),
            },
            declared_entities: std::collections::BTreeMap::new(),
            attestations: std::collections::BTreeMap::new(),
            documents: std::collections::BTreeMap::new(),
            supplements: std::collections::BTreeMap::new(),
            bank_reconciliations: Some(Vec::new()),
            bank_transfers: Some(Vec::new()),
            time_zone_policy: None,
            inputs_digest: [0u8; 32],
        };

    let registered = catalog::registered().expect("read registered procedures");
    assert_eq!(
        registered.len(),
        72,
        "expected all 72 registered procedures"
    );
    let role_backed: BTreeSet<&str> = ROLE_POPULATIONS.iter().map(|(id, _)| *id).collect();

    // Pass 1: completely empty book (no roles, no records).
    let empty_no_roles = base_empty(AccountRoles::default(), std::collections::BTreeMap::new());
    let mut role_unassigned_count = 0usize;
    let mut not_tested_pass1_count = 0usize;
    for row in &registered {
        let params = Params::defaults(&row.id).expect("default params");
        let inputs = catalog::Inputs {
            account: row
                .inputs
                .iter()
                .any(|i| i.name == "account")
                .then_some(VId(1)),
            source: row
                .inputs
                .iter()
                .any(|i| i.name == "source")
                .then_some(VId(2)),
        };
        let proc_box = catalog::build(&row.id, params, inputs).expect("build procedure");
        match run_over(&empty_no_roles, &h.book, proc_box.as_ref()) {
            Err(LanternError::RoleUnassigned { .. }) => {
                assert!(
                    role_backed.contains(row.id.as_str()),
                    "unexpected RoleUnassigned for non-role procedure {}",
                    row.id
                );
                role_unassigned_count += 1;
            }
            Ok(run) => {
                assert!(
                    run.findings.is_empty(),
                    "{} emitted findings on an empty book",
                    row.id
                );
                let cov = run
                    .coverage
                    .as_ref()
                    .unwrap_or_else(|| panic!("{} missing coverage report", row.id));
                assert!(
                    cov.is_not_tested(),
                    "{} should report NotTested on an empty book, got {:?}",
                    row.id,
                    cov
                );
                let summary = cov.human_summary().expect("NotTested summary");
                assert!(
                    summary.starts_with("Nothing was tested:"),
                    "{} summary must start with 'Nothing was tested:': {summary}",
                    row.id
                );
                assert!(
                    summary.contains("fa "),
                    "{} summary must name an `fa` command: {summary}",
                    row.id
                );
                let lower = summary.to_ascii_lowercase();
                assert!(
                    !lower.contains("no findings") && !lower.contains("clean"),
                    "{} NotTested summary must never say 'no findings' or 'clean': {summary}",
                    row.id
                );
                not_tested_pass1_count += 1;
            }
            Err(other) => panic!(
                "{} returned unexpected error on empty book: {other:?}",
                row.id
            ),
        }
    }
    assert_eq!(
        role_unassigned_count + not_tested_pass1_count,
        registered.len()
    );
    assert!(role_unassigned_count >= 15);

    // Pass 2: all account roles assigned, still zero postings/parties/relationships/bank lines/attestations.
    let usd = h.book.units.lookup("USD").unwrap();
    let mut accounts = std::collections::BTreeMap::new();
    let mut role_entries: Vec<(VId, fa_model::Entry, CommitSeq)> = Vec::new();
    let role_defs = [
        ("1000", "Cash", 1u8, 0u8, "cash"),
        ("1100", "Suspense", 1u8, 0u8, "suspense"),
        ("1200", "Receivable", 1u8, 0u8, "receivable"),
        ("1300", "Inventory", 1u8, 0u8, "inventory"),
        ("1500", "Fixed Asset", 1u8, 0u8, "fixed_asset"),
        ("1600", "Intercompany", 1u8, 0u8, "intercompany"),
        ("2000", "Payable", 2u8, 1u8, "payable"),
        ("2100", "Accrued Expense", 2u8, 1u8, "accrued_expense"),
        ("2200", "Investor Capital", 2u8, 1u8, "investor_capital"),
        ("2300", "Investor Transfer", 2u8, 1u8, "investor_transfer"),
        ("5100", "Payroll", 5u8, 0u8, "payroll"),
        ("4100", "IC Activity", 4u8, 1u8, "intercompany_activity"),
    ];
    for (idx, (code, name, acct_type, normal, role)) in role_defs.iter().enumerate() {
        let vid = account_vid(h.book.book_id, code);
        accounts.insert(
            vid,
            AccountRow {
                vid,
                code: (*code).into(),
                name: (*name).into(),
                account_type: *acct_type,
                normal_balance: *normal,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                created_at: CommitSeq(1),
                limit: None,
            },
        );
        let ctrl_entry = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::SCHEMA_CONTROL,
            effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &(*role).to_string(),
                None,
                &h.book.seal_key,
                [1; 32],
                [1; 24],
            ),
            effective_period: None,
            unit_totals: Vec::new(),
            legs: Vec::new(),
            control: Some(fa_model::ControlPayload::SchemaChange {
                kind: fa_journal::account_role::SCHEMA_CHANGE_ACCOUNT_ROLE,
                canonical_bytes: fa_journal::AccountRoleSpec {
                    account: vid,
                    role: (*role).into(),
                    assigned: true,
                }
                .encode()
                .unwrap(),
            }),
            base_totals: None,
            idempotency_key: format!("role-{role}").into_bytes(),
            origin: EntryOrigin::Control {
                control_kind: fa_model::ControlKind::CHART_INSTALL,
                spec_body_digest: [1; 32],
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
        .seal(Vec::new(), None)
        .unwrap();
        role_entries.push((VId(7000 + idx as u128), ctrl_entry, CommitSeq(1)));
    }
    let roles = AccountRoles::fold(
        role_entries
            .iter()
            .map(|(vid, entry, seq)| (*vid, entry, *seq)),
    )
    .expect("fold account roles");
    let empty_with_roles = base_empty(roles.clone(), accounts.clone());
    for row in &registered {
        let params = Params::defaults(&row.id).expect("default params");
        let inputs = catalog::Inputs {
            account: row
                .inputs
                .iter()
                .any(|i| i.name == "account")
                .then_some(VId(1)),
            source: row
                .inputs
                .iter()
                .any(|i| i.name == "source")
                .then_some(VId(2)),
        };
        let proc_box = catalog::build(&row.id, params, inputs).expect("build procedure");
        let run = run_over(&empty_with_roles, &h.book, proc_box.as_ref())
            .unwrap_or_else(|e| panic!("{} failed with roles assigned: {e:?}", row.id));
        assert!(run.findings.is_empty());
        let cov = run
            .coverage
            .as_ref()
            .unwrap_or_else(|| panic!("{} missing coverage report", row.id));
        assert!(
            cov.is_not_tested(),
            "{} must report NotTested when all roles exist but required records are absent, got {:?}",
            row.id,
            cov
        );
        let summary = cov.human_summary().expect("NotTested summary");
        assert!(summary.starts_with("Nothing was tested:"));
    }

    // Pass 3: specific checks matching the three reality-check defects:
    // (a) graph.related_party_exposure with postings present but 0 relationships -> NotTested
    // (b) graph.kiting with cash role + postings present but 0 bank transfers -> NotTested
    // (c) graph.ponzi_motif with cash + investor_capital + investor party + subscription on 2026-01-04
    //     -> PartlyTested naming "windows of 90 days counted from 2026-01-04 only"
    let mut populated = empty_with_roles;
    let cash_vid = account_vid(h.book.book_id, "1000");
    let cap_vid = account_vid(h.book.book_id, "2200");
    let party_vid = VId(9001);
    let party_dim_vid = VId(9002);
    populated.rea.parties.insert(
        party_vid,
        PartyRow {
            vid: party_vid,
            dimension_value_vid: party_dim_vid,
            code: "INV-1".into(),
            kind: PartyKind::Counterparty,
            name: Erasable::seal(
                &"Investor One".to_string(),
                None,
                &h.book.seal_key,
                [3; 32],
                [3; 24],
            ),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
            created_at: CommitSeq(1),
        },
    );
    let mut dr = LegPayload::simple(Side::Debit, cash_vid, Amount::new(usd, 100_000));
    dr.dimension_set.push((PARTY_DIMENSION, party_dim_vid));
    let mut cr = LegPayload::simple(Side::Credit, cap_vid, Amount::new(usd, 100_000));
    cr.dimension_set.push((PARTY_DIMENSION, party_dim_vid));
    let legs = vec![dr, cr];
    let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    let entry = EntryPayload {
        schema_minor: 0,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 1, 4).unwrap(),
        document_date: None,
        description: Erasable::seal(
            &"Initial subscription".to_string(),
            None,
            &h.book.seal_key,
            [4; 32],
            [4; 24],
        ),
        effective_period: None,
        unit_totals,
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"ponzi-sub-1".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([4; 32]),
            intent_kind: 1,
        },
        principal_ref: VId(7),
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
    .seal(Vec::new(), None)
    .unwrap();
    populated.entries.push(fa_lantern::SnapshotEntry {
        vid: VId(500),
        entry,
        recorded_at: CommitSeq(2),
        period: "FY2026-P01".into(),
        approvals: Vec::new(),
    });

    let rp_proc = catalog::build(
        "graph.related_party_exposure",
        Params::defaults("graph.related_party_exposure").unwrap(),
        catalog::Inputs::default(),
    )
    .unwrap();
    let rp_run = run_over(&populated, &h.book, rp_proc.as_ref()).unwrap();
    let rp_cov = rp_run.coverage.as_ref().unwrap();
    assert!(rp_cov.is_not_tested(), "expected NotTested: {rp_cov:?}");
    let rp_text = rp_cov.human_summary().unwrap();
    assert!(
        rp_text.contains("no OWNS, CONTROLS or RELATED_TO relationship is recorded")
            && rp_text.contains("fa party relate"),
        "unexpected related_party_exposure summary: {rp_text}"
    );

    let kit_proc = catalog::build(
        "graph.kiting",
        Params::defaults("graph.kiting").unwrap(),
        catalog::Inputs::default(),
    )
    .unwrap();
    let kit_run = run_over(&populated, &h.book, kit_proc.as_ref()).unwrap();
    let kit_cov = kit_run.coverage.as_ref().unwrap();
    assert!(kit_cov.is_not_tested(), "expected NotTested: {kit_cov:?}");
    let kit_text = kit_cov.human_summary().unwrap();
    assert!(
        kit_text.contains("bank statement transfer") && kit_text.contains("fa bank import"),
        "unexpected kiting summary: {kit_text}"
    );

    let ponzi_v1_proc = catalog::build_version(
        "graph.ponzi_motif",
        1,
        Params::for_version("graph.ponzi_motif", Some(1)).unwrap(),
        catalog::Inputs::default(),
    )
    .unwrap();
    let ponzi_v1_run = run_over(&populated, &h.book, ponzi_v1_proc.as_ref()).unwrap();
    let ponzi_v1_cov = ponzi_v1_run.coverage.as_ref().unwrap();
    assert!(
        matches!(ponzi_v1_cov.outcome, CoverageOutcome::PartlyTested { .. }),
        "expected PartlyTested for retained PonziMotif v1, got {ponzi_v1_cov:?}"
    );
    let ponzi_v1_text = ponzi_v1_cov.human_summary().unwrap();
    assert!(
        ponzi_v1_text.contains("windows of 90 days counted from 2026-01-04 only"),
        "expected 90-day window and start date in PonziMotif v1 coverage, got: {ponzi_v1_text}"
    );

    let ponzi_proc = catalog::build(
        "graph.ponzi_motif",
        Params::defaults("graph.ponzi_motif").unwrap(),
        catalog::Inputs::default(),
    )
    .unwrap();
    let ponzi_run = run_over(&populated, &h.book, ponzi_proc.as_ref()).unwrap();
    let ponzi_cov = ponzi_run.coverage.as_ref().unwrap();
    assert!(
        matches!(ponzi_cov.outcome, CoverageOutcome::PartlyTested { .. }),
        "expected PartlyTested for default PonziMotif v2, got {ponzi_cov:?}"
    );
    let ponzi_text = ponzi_cov.human_summary().unwrap();
    assert!(
        ponzi_text.contains("sliding scan windows") && ponzi_text.contains("2026-01-04"),
        "expected sliding scan window disclosure in PonziMotif v2 coverage, got: {ponzi_text}"
    );

    // Verify canonical encode/decode round-trip of ProcedureCoverageReport.
    for (procedure, report) in [
        ("graph.related_party_exposure", rp_cov),
        ("graph.kiting", kit_cov),
        ("graph.ponzi_motif", ponzi_cov),
    ] {
        let mut w = fa_model::Writer::new();
        report.encode(&mut w);
        let bytes = w.finish().unwrap();
        let mut r = fa_model::Reader::new(&bytes);
        let decoded = ProcedureCoverageReport::decode(&mut r, procedure).unwrap();
        r.finish().unwrap();
        assert_eq!(&decoded, report);
    }
}

/// Acceptance test for `fa-r8zg.45`: accusing detectors (`payroll.ghost`,
/// `graph.shell_signature`, `graph.ponzi_motif`, `graph.layering`,
/// `graph.related_party_exposure`, `graph.structuring`) agree exactly with
/// their independent naive reference forms across 200 seeded books.
#[test]
fn accusing_detectors_agree_with_their_naive_forms() {
    naive_differential::run_accusing_detectors_differential();
}

/// Acceptance test for `fa-r8zg.45`: court-used solvency, preference, Ponzi,
/// and distribution procedures (`solvency.balance_sheet_test`,
/// `solvency.cash_flow_test`, `ponzi.net_investment`, `distribution.pro_rata`,
/// `distribution.rising_tide`, `lookback.preferences`) agree exactly with
/// their independent naive reference forms across 200 seeded books.
#[test]
fn solvency_and_preference_procedures_agree_with_their_naive_forms() {
    naive_differential::run_solvency_and_preference_differential();
}

/// Acceptance test for `fa-r8zg.45`: reintroducing `payroll.ghost` v2's
/// payee-blind grouping is caught against `naive_payroll_ghost` and shrunk to
/// a <= 4-entry minimal book.
#[test]
fn a_planted_grouping_error_is_caught_and_shrunk() {
    naive_differential::run_planted_grouping_error_discrimination();
}
