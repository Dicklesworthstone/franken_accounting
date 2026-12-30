//! Seeded generated-history campaigns, ddmin shrinking, and coverage verification.

use super::*;

pub(super) fn kernel_and_oracle_agree_on_a_generated_history() {
    generated_history_campaign(0x9E37_79B9_7F4A_7C15, false)
        .assert_minimums("seed 0x9e3779b97f4a7c15");
}

/// Configurable diagnostics and tier-2 shards of the generated-history
/// differential. The separate `multi_seed_campaign_tier1` test always runs
/// its canonical 50-seed cohort, independently of these environment settings.
pub(super) fn kernel_and_oracle_agree_on_generated_histories_across_seeds() {
    run_generated_history_seeds(seed_indices());
}

pub(super) const G1_TIER1_SEED_COUNT: u64 = 50;

/// fa-2ihd / G1-05: the release floor is 50 complete generated histories
/// and 50 serial-equivalence race histories. Environment variables only
/// configure the separate diagnostics; they cannot shorten or shift this
/// acceptance cohort. Each history retains every per-step oracle comparison,
/// coverage obligation, register check and committed-journal replay.
pub(super) fn multi_seed_campaign_tier1() {
    let seeds = 1..G1_TIER1_SEED_COUNT + 1;
    let histories = run_generated_history_seeds(seeds.clone());
    let races = run_serial_equivalence_seeds(seeds);
    let race_count: u32 = races.races.values().map(|c| c.ran).sum();
    assert_eq!(
        race_count, 2_000,
        "every tier-1 seed must execute all 40 serial-equivalence races"
    );
    eprintln!(
        "G1-05 tier1: seed_from=1 seed_count={G1_TIER1_SEED_COUNT} histories={G1_TIER1_SEED_COUNT} steps_per_history=640 race_histories={G1_TIER1_SEED_COUNT} races={race_count} coverage_cells={} serial_replayed={}",
        histories.cells.len(),
        histories.serial_replayed + races.replayed
    );
}

pub(super) fn run_generated_history_seeds(seeds: std::ops::Range<u64>) -> Coverage {
    assert!(seeds.start < seeds.end, "empty generated-history campaign");
    let mut total = Coverage::default();
    for i in seeds.clone() {
        let seed = splitmix(i);
        match std::panic::catch_unwind(|| generated_history_campaign(seed, true)) {
            Ok(coverage) => total.add(&coverage),
            Err(failure) => {
                panic!(
                    "the generated history diverged at seed {seed:#018x} (index {i} of {seeds:?}): {}",
                    panic_text(failure)
                )
            }
        }
    }
    // One seed's luck decides how often each plant fires; across the seeds
    // the campaign must still reach every one of a single seed's minimums.
    eprintln!(
        "fa-2ihd coverage over seed indices {seeds:?}: {} (class, state, outcome) cells: {:?}",
        total.cells.len(),
        total.cells
    );
    total.assert_minimums(&format!("seed indices {seeds:?}"));
    total.assert_coverage(&format!("seed indices {seeds:?}"));
    total
}

/// Delta debugging (Zeller and Hildebrandt's ddmin, complements first) over
/// a failing schedule: a subset of its steps that still `fails`, from which
/// removing any one chunk at the final granularity no longer fails.
pub(super) fn ddmin(
    mut steps: Vec<TraceStep>,
    fails: &dyn Fn(&[TraceStep]) -> bool,
) -> Vec<TraceStep> {
    let mut n = 2usize;
    while steps.len() >= 2 {
        let chunk = steps.len().div_ceil(n);
        // The first chunk whose removal still fails, as its complement.
        let reduced = (0..n).find_map(|i| {
            let start = i * chunk;
            if start >= steps.len() {
                return None;
            }
            let end = (start + chunk).min(steps.len());
            let complement: Vec<TraceStep> = steps[..start]
                .iter()
                .chain(&steps[end..])
                .copied()
                .collect();
            (!complement.is_empty() && fails(&complement)).then_some(complement)
        });
        match reduced {
            Some(complement) => {
                steps = complement;
                n = n.saturating_sub(1).max(2);
            }
            None => {
                if n >= steps.len() {
                    break;
                }
                n = (n * 2).min(steps.len());
            }
        }
    }
    steps
}

/// The panic message of a campaign that failed, or `None` when it passed.
pub(super) fn campaign_failure(
    seed: u64,
    schedule: Schedule<'_>,
    plant: Option<&'static str>,
) -> Option<String> {
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        campaign(seed, schedule, plant, false)
    }));
    run.err().map(|payload| {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default()
    })
}

/// ddmin over a synthetic predicate: the steps it needs, and only those.
pub(super) fn ddmin_keeps_exactly_the_steps_a_failure_needs() {
    let steps: Vec<TraceStep> = (0..100u64)
        .map(|step| TraceStep {
            step,
            state: step,
            plant: None,
        })
        .collect();
    let needed = [3u64, 41, 97];
    let fails = |kept: &[TraceStep]| needed.iter().all(|n| kept.iter().any(|s| s.step == *n));
    let shrunk = ddmin(steps, &fails);
    assert_eq!(
        shrunk.iter().map(|s| s.step).collect::<Vec<_>>(),
        needed.to_vec()
    );
}

/// What one generated history exercised, so that agreement is not vacuous.
#[derive(Debug, Default)]
pub(super) struct Coverage {
    pub(super) evidence_refused: BTreeMap<&'static str, u32>,
    pub(super) posted: u32,
    pub(super) recorded: u32,
    pub(super) posted_holds: u32,
    pub(super) applications_posted: u32,
    pub(super) undone: u32,
    pub(super) resolutions: (u32, u32),
    pub(super) refused: BTreeSet<&'static str>,
    pub(super) explained_legs: usize,
    pub(super) march_cash_history: usize,
    pub(super) open_item_legs: usize,
    pub(super) corruption_planted: u32,
    /// Committed entries and transitions the serial replay re-admitted.
    pub(super) serial_replayed: usize,
    /// The coverage map: (class, period state before the post, outcome)
    /// cells the history hit (fa-2ihd).
    pub(super) cells: BTreeSet<(String, &'static str, &'static str)>,
    /// The steps run, for replay and shrinking (never summed).
    pub(super) trace: Vec<TraceStep>,
}

impl Coverage {
    pub(super) fn add(&mut self, other: &Coverage) {
        for (code, count) in &other.evidence_refused {
            *self.evidence_refused.entry(code).or_insert(0) += count;
        }
        self.posted += other.posted;
        self.recorded += other.recorded;
        self.posted_holds += other.posted_holds;
        self.applications_posted += other.applications_posted;
        self.undone += other.undone;
        self.resolutions.0 += other.resolutions.0;
        self.resolutions.1 += other.resolutions.1;
        self.refused.extend(other.refused.iter().copied());
        self.explained_legs += other.explained_legs;
        self.march_cash_history += other.march_cash_history;
        self.open_item_legs += other.open_item_legs;
        self.corruption_planted += other.corruption_planted;
        self.serial_replayed += other.serial_replayed;
        self.cells.extend(other.cells.iter().cloned());
    }

    pub(super) fn assert_minimums(&self, what: &str) {
        // Every evidence refusal the plants aim at was produced.
        for code in ["FA-REF-080", "FA-REF-081", "FA-REF-082", "FA-REF-086"] {
            assert!(
                self.evidence_refused.get(code).copied().unwrap_or(0) >= 3,
                "{what}: evidence plant {code}: {:?}",
                self.evidence_refused
            );
        }
        // The history exercised every outcome kind.
        assert!(self.posted >= 30, "{what}: posted {}", self.posted);
        assert!(self.recorded >= 3, "{what}: recorded {}", self.recorded);
        assert!(
            self.posted_holds >= 5,
            "{what}: holds {}",
            self.posted_holds
        );
        assert!(
            self.applications_posted >= 5,
            "{what}: applications {}",
            self.applications_posted
        );
        assert!(self.undone >= 1, "{what}: no reversal undid an application");
        assert!(
            self.resolutions.0 >= 3 && self.resolutions.1 >= 3,
            "{what}: resolutions (posts, voids) {:?}",
            self.resolutions
        );
        for must in [
            "FA-REF-001",
            "FA-REF-010",
            "FA-REF-032",
            "FA-REF-051",
            "FA-REF-060",
            "FA-REF-061",
            "FA-REF-062",
            "FA-REF-070",
            "FA-REF-071",
            "FA-REF-072",
            "FA-REF-073",
            "FA-REF-102",
            "FA-REF-160",
        ] {
            assert!(
                self.refused.contains(must),
                "{what}: refusal {must} never exercised: {:?}",
                self.refused
            );
        }
        assert!(
            self.explained_legs > 0,
            "{what}: the history explains no legs"
        );
        assert!(
            self.march_cash_history > 3,
            "{what}: March cash has a history of {}",
            self.march_cash_history
        );
        assert!(self.open_item_legs > 0, "{what}: no open-item leg checked");
        assert!(
            self.corruption_planted >= 1,
            "{what}: no live leg had an application to corrupt"
        );
        assert!(
            self.serial_replayed > self.posted as usize,
            "{what}: the serial replay re-admitted {} of {} posts and their transitions",
            self.serial_replayed,
            self.posted
        );
    }

    /// The coverage map against Appendix C: every (class, state) cell the
    /// matrix admits under an op the generator grants, with no approvals,
    /// posted at least once, and every other cell was refused at least once.
    pub(super) fn assert_coverage(&self, what: &str) {
        let matrix = fa_registry::Admissibility::embedded(
            &fa_registry::EntryClasses::embedded().expect("entry_classes.toml"),
        )
        .expect("admissibility.toml");
        for class in STEERED {
            for state in fa_registry::ALL_STATES {
                let admits = admitting_op(&matrix, class, state).is_some();
                let wanted = |outcome: &str| {
                    if admits {
                        outcome == "posted"
                    } else {
                        outcome.starts_with("FA-REF-")
                    }
                };
                assert!(
                    self.cells
                        .iter()
                        .any(|(c, s, o)| c == class && *s == state.name() && wanted(o)),
                    "{what}: {class} in a {} period never {}; cells: {:?}",
                    state.name(),
                    if admits { "posted" } else { "refused" },
                    self.cells
                );
            }
        }
    }
}

/// The configurable diagnostic and tier-2 campaigns run
/// `FA_DIFFERENTIAL_SEEDS=<n>` seeds (8 by default), starting at
/// `FA_DIFFERENTIAL_SEED_FROM=<k>` (1 by default). Disjoint shards together
/// cover 1..=N, drawing exactly the seeds an unsharded run would draw.
/// Invalid settings fail instead of silently changing the requested cohort.
/// The mandatory tier-1 acceptance test does not consult these settings.
pub(super) fn seed_indices() -> std::ops::Range<u64> {
    let var = |name: &str| match std::env::var(name) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => panic!("{name}: {error}"),
    };
    let from = var("FA_DIFFERENTIAL_SEED_FROM");
    let count = var("FA_DIFFERENTIAL_SEEDS");
    configured_seed_indices(from.as_deref(), count.as_deref())
        .unwrap_or_else(|error| panic!("{error}"))
}

pub(super) fn configured_seed_indices(
    from: Option<&str>,
    count: Option<&str>,
) -> Result<std::ops::Range<u64>, String> {
    let positive = |name: &str, value: Option<&str>, default: u64| {
        let parsed = match value {
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| format!("{name} must be a positive integer, got {value:?}"))?,
            None => default,
        };
        if parsed == 0 {
            return Err(format!("{name} must be greater than zero"));
        }
        Ok(parsed)
    };
    let from = positive("FA_DIFFERENTIAL_SEED_FROM", from, 1)?;
    let count = positive("FA_DIFFERENTIAL_SEEDS", count, 8)?;
    let end = from
        .checked_add(count)
        .ok_or_else(|| format!("differential seed range overflows: start={from}, count={count}"))?;
    Ok(from..end)
}

pub(super) fn differential_seed_configuration_rejects_empty_invalid_and_overflowing_shards() {
    for (from, count) in [
        (Some("0"), None),
        (None, Some("0")),
        (Some(""), None),
        (None, Some("")),
        (Some("-1"), None),
        (None, Some("-1")),
        (Some("seed"), None),
        (None, Some("50.0")),
        (Some("18446744073709551615"), Some("1")),
        (Some("2"), Some("18446744073709551615")),
        (None, Some("18446744073709551616")),
    ] {
        assert!(
            configured_seed_indices(from, count).is_err(),
            "invalid shard was accepted: start={from:?}, count={count:?}"
        );
    }
}

/// One generated history: 640 random steps of posts, holds, resolutions,
/// reversals, replacements, invoices and receipts and period transitions,
/// each compared with the reference oracle, then the registers, open items
/// and planted corruption. Returns what it exercised.
///
/// `steering` aims some draws at unhit Appendix C cells (the multi-seed
/// coverage campaign). Off, the generator draws exactly as it did before
/// steering existed, so the canonical seed's history, its per-seed floors
/// and the shrinker's reproducer stay what they were.
pub(super) fn generated_history_campaign(seed: u64, steering: bool) -> Coverage {
    campaign(seed, Schedule::All, None, steering)
}

/// The classes coverage steering aims at, and the ops it may grant.
const STEERED: [&str; 5] = ["Original", "Adjusting", "Pending", "Reversal", "Resolution"];
const GRANTED: [&str; 3] = ["post", "post_closed", "post_softclosed"];

/// The op a generated post of `class` needs in a period of `state` under
/// Appendix C, when the generator can grant it: `post` where the cell
/// admits, the cell's op where it needs one and no approvals; `None`
/// otherwise.
fn admitting_op(
    matrix: &fa_registry::Admissibility,
    class: &str,
    state: PeriodState,
) -> Option<&'static str> {
    match matrix.decide(class, state)? {
        fa_registry::Decision::Admit => Some("post"),
        fa_registry::Decision::With { op, approvals: 0 } => {
            GRANTED.iter().copied().find(|g| *g == op.as_str())
        }
        _ => None,
    }
}

/// Coverage steering's target: the first admissible (class, state) cell the
/// history has not posted whose state some period is in now, as the class,
/// a day in that period, and the op to grant.
fn unposted_cell(
    matrix: &fa_registry::Admissibility,
    cells: &BTreeSet<(String, &'static str, &'static str)>,
    oracle: &Oracle,
    defs: &[fa_time::period::PeriodDef],
    dates: &[DateDay; 4],
) -> Option<(&'static str, DateDay, &'static str)> {
    STEERED.iter().find_map(|class| {
        dates.iter().find_map(|day| {
            let period = fa_time::period::resolve_period(defs, *day, None).ok()?;
            let state = oracle.period_state(&period.code)?;
            let op = admitting_op(matrix, class, state)?;
            let posted = cells.contains(&((*class).to_string(), state.name(), "posted"));
            (!posted).then_some((*class, *day, op))
        })
    })
}

/// Which steps a campaign runs. `All` is the full 640-step history and
/// records each step in `Coverage::trace`. `Steps` replays chosen steps of
/// such a trace, each from its recorded generator state and with the plant
/// it fired then, so a subset is the same history less the skipped steps:
/// the input the shrinker reduces.
#[derive(Clone, Copy)]
pub(super) enum Schedule<'a> {
    All,
    Steps(&'a [TraceStep]),
}

/// One step of a full run: its index, the generator state it started from,
/// and the deterministic plant it fired (a planted refusal fires at the first
/// step its precondition holds, so a replay fires it only where it fired).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TraceStep {
    pub(super) step: u64,
    pub(super) state: u64,
    pub(super) plant: Option<&'static str>,
}

/// The campaign under `schedule`. `plant` names a refusal code the harness
/// treats as a divergence (`step N: planted divergence`), standing in for a
/// kernel that admits what the oracle refuses, so the shrinker can be
/// exercised without mutating the kernel.
pub(super) fn campaign(
    seed: u64,
    schedule: Schedule<'_>,
    plant: Option<&'static str>,
    steering: bool,
) -> Coverage {
    let (mut k, mut oracle, periods) = setup();
    let usd = k.book.units.lookup("USD").unwrap();
    // The serial replay starts from the book as set up, and replays each
    // committed key under the ops it was posted with.
    let genesis = oracle.clone();
    let since = k.db.frontier().unwrap();
    let mut authority: BTreeMap<Vec<u8>, Vec<String>> = BTreeMap::new();
    let period_defs = k.book.calendar.periods_for_year(2026).unwrap();
    let matrix = fa_registry::Admissibility::embedded(
        &fa_registry::EntryClasses::embedded().expect("entry_classes.toml"),
    )
    .expect("admissibility.toml");
    let mut cells: BTreeSet<(String, &'static str, &'static str)> = BTreeSet::new();
    let mut rng = Rng(seed);
    let dates = [
        DateDay::from_ymd(2026, 2, 10).unwrap(),
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        DateDay::from_ymd(2026, 3, 31).unwrap(),
        DateDay::from_ymd(2026, 4, 2).unwrap(),
    ];
    let classes = [
        "Original",
        "Original",
        "Original",
        "Adjusting",
        "Reversal",
        "Reversal",
        "Replacement",
        "Pending",
        "Pending",
        "Resolution",
        "Resolution",
        "Resolution",
        "Invoice",
        "Invoice",
        "Receipt",
        "Receipt",
        "Receipt",
    ];
    let leaf_codes = ["1000", "6000", "4000"];
    let mut history: Vec<Intent> = Vec::new();
    let mut posted_intents: Vec<Intent> = Vec::new();
    let mut reversed_targets: BTreeSet<usize> = BTreeSet::new();
    // Journal indexes of posted holds, and of holds that have a resolution.
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved_targets: BTreeSet<usize> = BTreeSet::new();
    let mut posted_holds = 0u32;
    let mut posted_resolutions = (0u32, 0u32); // (Posts, Voids)
    // Journal indexes of posted invoices (Dr 1200 / Cr 4000) and counts of
    // posted applications and of reversals that undid one.
    let mut invoices: Vec<usize> = Vec::new();
    // Planted negative: the first Posts resolution against an open hold is
    // deliberately malformed (FA-REF-061), so the shape law is exercised on
    // every seed rather than by luck.
    let mut planted_shape = false;
    // Planted negatives: each of these refusals is produced deterministically
    // at the first step where its precondition holds, then removed; the rest
    // of the history is random. Coverage by construction, not by seed luck.
    let mut needed: BTreeSet<&'static str> = [
        "FA-REF-032",
        "FA-REF-070",
        "FA-REF-071",
        "FA-REF-072",
        "FA-REF-073",
    ]
    .into_iter()
    .collect();
    let mut applications_posted = 0u32;
    let mut undone = 0u32;
    // Kernel handles of posted entries, indexed like the oracle's journal.
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut posted = 0u32;
    let mut recorded = 0u32;
    let mut refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    // Planted evidence negatives (fa-lp6): the documents the evidence oracle
    // holds are the kernel's two fixtures; `ghost` was never recorded.
    let evidence_law = fa_reference::evidence::Law::embedded().expect("evidence registries");
    let held: BTreeMap<u64, fa_reference::evidence::Doc> = [
        (1u64, k.evidence[0], "HumanUpload"),
        (2u64, k.agent_evidence, "AgentUpload"),
    ]
    .into_iter()
    .map(|(id, e, grade)| {
        (
            id,
            fa_reference::evidence::Doc {
                kind: "Invoice".into(),
                grade: grade.into(),
                commit: e.doc_commit,
                uploader: 7,
                custody: fa_reference::evidence::Custody::uploaded(),
            },
        )
    })
    .collect();
    let ghost = Document {
        book_id: k.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"an invoice nobody recorded".to_vec(),
    }
    .evidence_ref(1);
    let mut evidence_refused: BTreeMap<&'static str, u32> = BTreeMap::new();
    let mut evidence_plants = 0u32;

    let steps: Vec<(u64, Option<TraceStep>)> = match schedule {
        Schedule::All => (0..640u64).map(|s| (s, None)).collect(),
        Schedule::Steps(kept) => kept.iter().map(|s| (s.step, Some(*s))).collect(),
    };
    let mut trace: Vec<TraceStep> = Vec::with_capacity(steps.len());
    for (step, replay) in steps {
        if let Some(r) = replay {
            rng.0 = r.state;
        }
        trace.push(TraceStep {
            step,
            state: rng.0,
            plant: None,
        });
        // A full run plants each refusal at the first step its precondition
        // holds (`needed`); a replay plants only where the full run did.
        let wants = |code: &str| match replay {
            None => needed.contains(code),
            Some(r) => r.plant == Some(code),
        };
        let mut fired: Option<&'static str> = None;
        if rng.chance(15) {
            let code = periods[1 + rng.below(3) as usize].clone(); // Feb, Mar, Apr
            // Closed and Locked are absorbing here: Closed/Locked -> Reopen
            // needs a restatement case, and the walk opens none (fa-llx). So
            // only February closes and locks. For March and April the close
            // and lock draws become an approved SoftClosed -> Reopen, so they
            // stay mostly Open and keep taking posts and holds. The draw
            // itself is unchanged.
            let closable = code == periods[1];
            let t = match rng.below(5) {
                0 => PeriodTransition::Open,
                1 => PeriodTransition::SoftClose,
                2 | 3 if !closable => PeriodTransition::Reopen {
                    to: PeriodState::Open,
                },
                2 => PeriodTransition::Close,
                3 => PeriodTransition::Lock,
                _ => PeriodTransition::Reopen {
                    to: PeriodState::Open,
                },
            };
            let kernel = kernel_transition(&mut k, &code, t, step);
            let model = oracle.transition(&code, t);
            match (kernel, model) {
                (Ok(tr), Ok((from, to))) => {
                    assert_eq!(
                        (tr.from, tr.to),
                        (from, to),
                        "step {step}: transition {code} {t:?}"
                    );
                    // fa-87r: both engines date the control by its period.
                    if !tr.already_recorded {
                        assert_eq!(
                            Some(journaled_date(&k, tr.control_entry)),
                            oracle.transition_date(&code, t),
                            "step {step}: transition {code} {t:?} control date"
                        );
                    }
                }
                (Err(r), Err(c)) => {
                    assert_eq!(r.code, c, "step {step}: transition refusal {code} {t:?}")
                }
                (kr, mr) => assert_eq!(
                    format!("kernel {kr:?}"),
                    format!("oracle {mr:?}"),
                    "step {step}: transition {code} {t:?} disagreement"
                ),
            }
            continue;
        }

        let open_now = oracle.open_items();
        let mut planted: Option<Intent> = None;
        let fresh_key = format!("planted-{step}").into_bytes();
        let leg = |side: fa_reference::Side, account: &str, mantissa: i128| Leg {
            side,
            account: account.into(),
            unit: usd.0,
            entity: None,
            mantissa,
        };
        if wants("FA-REF-032")
            && let Some(plain) = posted_intents
                .iter()
                .find(|i| i.reverses.is_none() && i.resolves.is_none() && i.settles.is_empty())
        {
            // Same key, different date: an idempotency conflict.
            let mut again = plain.clone();
            again.date = if again.date == dates[0] {
                dates[1]
            } else {
                dates[0]
            };
            planted = Some(again);
            fired = Some("FA-REF-032");
        } else if wants("FA-REF-073")
            && let Some((i, _)) = invoices
                .iter()
                .filter_map(|i| open_now.get(&(*i, 0)).map(|(_, a, _)| (*i, *a)))
                .find(|(_, applied)| *applied > 0)
        {
            // Reversing an invoice with a live application.
            let original = oracle.entry(i).expect("posted invoice");
            fired = Some("FA-REF-073");
            planted = Some(Intent {
                class: "Reversal".into(),
                date: dates[1],
                discriminator: None,
                legs: original
                    .legs
                    .iter()
                    .map(|l| leg(l.side.flipped(), &l.account, l.mantissa))
                    .collect(),
                key: fresh_key.clone(),
                ops: vec!["post".into(), "post_closed".into()],
                approvals: 0,
                reverses: Some(i),
                supersession_reason: 1,
                resolves: None,
                settles: Vec::new(),
            });
        } else if (wants("FA-REF-072") || wants("FA-REF-071"))
            && let Some((i, open)) = invoices
                .iter()
                .filter_map(|i| open_now.get(&(*i, 0)).map(|(o, a, out)| (*i, o - out - a)))
                .find(|(_, open)| *open > 0)
        {
            // Over the open amount (072) or against the revenue leg (071).
            let (amount, ordinal) = if wants("FA-REF-072") {
                fired = Some("FA-REF-072");
                (open + 1, 0)
            } else {
                fired = Some("FA-REF-071");
                (1, 1)
            };
            planted = Some(Intent {
                class: "Original".into(),
                date: dates[1],
                discriminator: None,
                legs: vec![
                    leg(fa_reference::Side::Debit, "1000", amount),
                    leg(fa_reference::Side::Credit, "1200", amount),
                ],
                key: fresh_key.clone(),
                ops: vec!["post".into(), "post_closed".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: vec![Settle {
                    leg: 1,
                    target: i,
                    ordinal,
                    mantissa: amount,
                }],
            });
        } else if wants("FA-REF-070")
            && let Some(h) = holds.first()
        {
            // A hold is not an open item.
            fired = Some("FA-REF-070");
            planted = Some(Intent {
                class: "Original".into(),
                date: dates[1],
                discriminator: None,
                legs: vec![
                    leg(fa_reference::Side::Debit, "1000", 7),
                    leg(fa_reference::Side::Credit, "1200", 7),
                ],
                key: fresh_key,
                ops: vec!["post".into(), "post_closed".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: vec![Settle {
                    leg: 1,
                    target: *h,
                    ordinal: 1,
                    mantissa: 7,
                }],
            });
        }
        // Retry an earlier intent: identical (expect recorded) or with a
        // different date (expect an idempotency conflict).
        let intent = if let Some(p) = planted {
            p
        } else if !history.is_empty() && rng.chance(12) {
            if rng.chance(50) && !posted_intents.is_empty() {
                // An exact resubmission of something that posted: recorded.
                posted_intents[rng.below(posted_intents.len() as u64) as usize].clone()
            } else {
                // The same key with a different date: a conflict (or the
                // same refusal as before, when the original never posted).
                let mut again = history[rng.below(history.len() as u64) as usize].clone();
                again.date = dates[rng.below(4) as usize];
                again
            }
        } else {
            // Coverage steering (fa-2ihd): now and then the draw aims at an
            // admissible (class, state) cell this history has not posted,
            // dated into a period in that state under the op its Appendix C
            // cell needs.
            let steer = if steering && rng.chance(20) {
                unposted_cell(&matrix, &cells, &oracle, &period_defs, &dates)
            } else {
                None
            };
            let class = match steer {
                Some((class, ..)) => class,
                None => classes[rng.below(classes.len() as u64) as usize],
            };
            // The ops a capability grants: post alone, or with the op a
            // Closed or a SoftClosed period requires.
            let ops: Vec<String> = match steer {
                Some((_, _, "post")) => vec!["post".into()],
                Some((_, _, op)) => vec!["post".into(), op.into()],
                None if rng.chance(35) => vec!["post".into(), "post_closed".into()],
                None if steering && rng.chance(30) => {
                    vec!["post".into(), "post_softclosed".into()]
                }
                None => vec!["post".into()],
            };
            let key = format!("k{step}").into_bytes();
            let mut drawn = if class == "Invoice" {
                let amount = 1_000 + rng.below(90_000) as i128;
                Intent {
                    class: "Original".into(),
                    date: dates[rng.below(4) as usize],
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: "1200".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: "4000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                    ],
                    key,
                    ops,
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            } else if class == "Receipt" && !refs.is_empty() {
                // A receipt applies its credit leg to an open invoice leg:
                // mostly within the open amount, sometimes over it
                // (FA-REF-072), sometimes to the revenue leg (071), sometimes
                // to a non-invoice or a reversed one (070).
                let open_now = oracle.open_items();
                let live_invoices: Vec<(usize, i128)> = invoices
                    .iter()
                    .filter_map(|i| {
                        open_now
                            .get(&(*i, 0))
                            .map(|(orig, applied, out)| (*i, orig - out - applied))
                            .filter(|(_, open)| *open > 0)
                    })
                    .collect();
                let (target, open) = if !live_invoices.is_empty() && rng.chance(85) {
                    live_invoices[rng.below(live_invoices.len() as u64) as usize]
                } else {
                    (rng.below(refs.len() as u64) as usize, 0)
                };
                let amount = if open > 0 && rng.chance(75) {
                    1 + rng.below(open as u64) as i128
                } else {
                    open + 1 + rng.below(5_000) as i128
                };
                let ordinal = if rng.chance(10) { 1 } else { 0 };
                Intent {
                    class: "Original".into(),
                    date: dates[rng.below(4) as usize],
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: "1000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: "1200".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                    ],
                    key,
                    ops,
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: vec![Settle {
                        leg: 1,
                        target,
                        ordinal,
                        mantissa: amount,
                    }],
                }
            } else if class == "Resolution" && !refs.is_empty() {
                // Prefer an unresolved hold, so the resolution law itself is
                // exercised; sometimes a posted non-hold (FA-REF-060) or an
                // already-resolved hold (FA-REF-062).
                let open: Vec<usize> = holds
                    .iter()
                    .copied()
                    .filter(|i| !resolved_targets.contains(i))
                    .collect();
                let shape_due = match replay {
                    None => !planted_shape,
                    Some(r) => r.plant == Some("FA-REF-061"),
                };
                let force_shape = shape_due && !open.is_empty();
                if force_shape {
                    fired = Some("FA-REF-061");
                }
                let target = if force_shape || (!open.is_empty() && rng.chance(80)) {
                    open[rng.below(open.len() as u64) as usize]
                } else {
                    rng.below(refs.len() as u64) as usize
                };
                let original = oracle.entry(target).expect("posted entry");
                let (legs, posts) = if force_shape || rng.chance(50) {
                    // A balanced sub-vector: a total t ≤ T allocated greedily
                    // over the debit legs and over the credit legs, in order.
                    let total: i128 = original
                        .legs
                        .iter()
                        .filter(|l| l.side == fa_reference::Side::Debit)
                        .map(|l| l.mantissa)
                        .sum();
                    let t = 1 + rng.below(total.max(1) as u64) as i128;
                    let mut legs: Vec<Leg> = Vec::new();
                    let mut ordinals: Vec<u16> = Vec::new();
                    let mut remaining = [t, t];
                    for (i, l) in original.legs.iter().enumerate() {
                        let slot = if l.side == fa_reference::Side::Debit {
                            0
                        } else {
                            1
                        };
                        let take = remaining[slot].min(l.mantissa);
                        if take > 0 {
                            remaining[slot] -= take;
                            legs.push(Leg {
                                side: l.side,
                                account: l.account.clone(),
                                unit: l.unit,
                                entity: l.entity.clone(),
                                mantissa: take,
                            });
                            ordinals.push(i as u16);
                        }
                    }
                    if (force_shape || rng.chance(25)) && !legs.is_empty() {
                        // Same amounts (still balanced), different account:
                        // not drawn from the hold (FA-REF-061).
                        legs[0].account = if legs[0].account == "1000" {
                            "6000".into()
                        } else {
                            "1000".into()
                        };
                    }
                    (legs, Some(ordinals))
                } else {
                    (Vec::new(), None)
                };
                Intent {
                    class: class.into(),
                    date: dates[rng.below(4) as usize],
                    discriminator: None,
                    legs,
                    key,
                    ops,
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: Some(Resolve { target, posts }),
                    settles: Vec::new(),
                }
            } else if class == "Reversal" && !refs.is_empty() {
                // Prefer a target nobody has reversed yet, so the reversal
                // law itself (shape, identity) is exercised, not only the
                // already-reversed conflict.
                let unreversed: Vec<usize> = (0..refs.len())
                    .filter(|i| !reversed_targets.contains(i))
                    .collect();
                let target = if !unreversed.is_empty() && rng.chance(80) {
                    unreversed[rng.below(unreversed.len() as u64) as usize]
                } else {
                    rng.below(refs.len() as u64) as usize
                };
                let original = oracle.entry(target).expect("posted entry");
                let mut legs: Vec<Leg> = original
                    .legs
                    .iter()
                    .map(|l| Leg {
                        side: l.side.flipped(),
                        account: l.account.clone(),
                        unit: l.unit,
                        entity: l.entity.clone(),
                        mantissa: l.mantissa,
                    })
                    .collect();
                if rng.chance(15) && !legs.is_empty() {
                    // Same amounts (still balanced), different account: not
                    // the exact side-swap. (A voided hold has no legs; its
                    // "reversal" is refused as a non-posted target.)
                    legs[0].account = if legs[0].account == "1000" {
                        "6000".into()
                    } else {
                        "1000".into()
                    };
                }
                Intent {
                    class: class.into(),
                    date: dates[rng.below(4) as usize],
                    discriminator: None,
                    legs,
                    key,
                    ops,
                    approvals: 0,
                    reverses: Some(target),
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            } else {
                let class = if matches!(class, "Reversal" | "Resolution" | "Receipt") {
                    "Original"
                } else {
                    class
                };
                let n_legs = 2 + rng.below(3) as usize;
                let mut legs = Vec::with_capacity(n_legs);
                for i in 0..n_legs {
                    let account = if rng.chance(4) {
                        "1"
                    } else {
                        leaf_codes[rng.below(3) as usize]
                    };
                    let mantissa = 1 + rng.below(50_000) as i128;
                    let side = if i < n_legs - 1 && rng.chance(50) {
                        fa_reference::Side::Debit
                    } else {
                        fa_reference::Side::Credit
                    };
                    legs.push(Leg {
                        side,
                        account: account.into(),
                        unit: usd.0,
                        entity: None,
                        mantissa,
                    });
                }
                // Balance most of the time by fixing the last leg.
                let debits: i128 = legs[..n_legs - 1]
                    .iter()
                    .filter(|l| l.side == fa_reference::Side::Debit)
                    .map(|l| l.mantissa)
                    .sum();
                let credits: i128 = legs[..n_legs - 1]
                    .iter()
                    .filter(|l| l.side == fa_reference::Side::Credit)
                    .map(|l| l.mantissa)
                    .sum();
                if rng.chance(85) {
                    let last = &mut legs[n_legs - 1];
                    if debits > credits {
                        last.side = fa_reference::Side::Credit;
                        last.mantissa = debits - credits;
                    } else {
                        last.side = fa_reference::Side::Debit;
                        last.mantissa = (credits - debits).max(1);
                    }
                }
                let date = dates[rng.below(4) as usize];
                let discriminator =
                    (date == dates[2] && rng.chance(30)).then(|| "FY2026-A1".to_string());
                Intent {
                    class: class.into(),
                    date,
                    discriminator,
                    legs,
                    key,
                    ops,
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            };
            if let Some((_, day, _)) = steer {
                drawn.date = day;
                drawn.discriminator = None;
            }
            drawn
        };
        history.push(intent.clone());
        if let Some(last) = trace.last_mut() {
            last.plant = fired;
        }

        // The coverage cell: the class, the state its period was in before
        // the post (`None`: no period), and the reference's outcome.
        let state = fa_time::period::resolve_period(
            &period_defs,
            intent.date,
            intent.discriminator.as_deref(),
        )
        .ok()
        .and_then(|p| oracle.period_state(&p.code));
        let kernel = kernel_post(&mut k, &intent, usd, &refs);
        let model = oracle.post(&intent);
        cells.insert((
            intent.class.clone(),
            state.map_or("none", PeriodState::name),
            match &model {
                Verdict::Posted { .. } => "posted",
                Verdict::Recorded { .. } => "recorded",
                Verdict::Refused { code } => code,
            },
        ));
        match (&kernel, &model) {
            (
                Ok(Posted::Committed {
                    period, entry_ref, ..
                }),
                Verdict::Posted { period: p, index },
            ) => {
                assert_eq!(period, p, "step {step}: period");
                assert_eq!(*index, refs.len(), "step {step}: journal index");
                refs.push(*entry_ref);
                authority.insert(intent.key.clone(), intent.ops.clone());
                posted += 1;
                posted_intents.push(intent.clone());
                if let Some(t) = intent.reverses {
                    reversed_targets.insert(t);
                }
                if intent.class == "Pending" {
                    holds.push(*index);
                    posted_holds += 1;
                }
                if intent.class == "Original"
                    && intent.legs.len() == 2
                    && intent.legs[0].account == "1200"
                    && intent.settles.is_empty()
                {
                    invoices.push(*index);
                }
                if !intent.settles.is_empty() {
                    applications_posted += 1;
                }
                if let Some(t) = intent.reverses
                    && oracle.entry(t).is_some_and(|e| !e.settles.is_empty())
                {
                    undone += 1;
                }
                if let Some(r) = &intent.resolves {
                    resolved_targets.insert(r.target);
                    if r.posts.is_some() {
                        posted_resolutions.0 += 1;
                    } else {
                        posted_resolutions.1 += 1;
                    }
                }
            }
            (Ok(Posted::AlreadyRecorded { entry_ref, .. }), Verdict::Recorded { index }) => {
                assert_eq!(*entry_ref, refs[*index], "step {step}: recorded handle");
                recorded += 1;
            }
            (Err(r), Verdict::Refused { code }) => {
                assert_eq!(r.code, *code, "step {step}: refusal code for {intent:?}");
                assert!(
                    plant != Some(*code),
                    "step {step}: planted divergence: {code} on {intent:?}"
                );
                *refused.entry(code).or_insert(0) += 1;
                if *code == "FA-REF-061" {
                    planted_shape = true;
                }
                needed.remove(*code);
            }
            _ => assert_eq!(
                format!("kernel {kernel:?}"),
                format!("oracle {model:?}"),
                "step {step}: disagreement on {intent:?}"
            ),
        }
        let projections = verify_projections(&k.db, &k.book, None).unwrap();
        assert!(
            projections.is_green(),
            "step {step}: leg projections differ from payloads: {projections:?}"
        );
        // Planted evidence negatives (fa-lp6): a committed Original, Adjusting
        // or Pending without applications, copied under a fresh key and
        // citing nothing, only the agent's upload, a document never recorded,
        // or the source under a wrong commitment, reaches the evidence law
        // (step 5b follows the period law the original just passed) and is
        // refused with exactly the evidence oracle's code. Nothing is written,
        // so the history stays in step with the oracle.
        if matches!(
            (&kernel, &model),
            (Ok(Posted::Committed { .. }), Verdict::Posted { .. })
        ) && matches!(intent.class.as_str(), "Original" | "Adjusting" | "Pending")
            && intent.settles.is_empty()
        {
            let mut copy = intent.clone();
            copy.key.extend_from_slice(b"-ev");
            let mut wrong = k.evidence[0];
            wrong.doc_commit = [0; 32];
            let cite = |doc: u64, commit: [u8; 32]| fa_reference::evidence::Citation {
                doc,
                commit,
                role: 1,
            };
            let (evidence, citations) = match evidence_plants % 4 {
                0 => (Vec::new(), Vec::new()),
                1 => (
                    vec![k.agent_evidence],
                    vec![cite(2, k.agent_evidence.doc_commit)],
                ),
                2 => (vec![ghost], vec![cite(99, ghost.doc_commit)]),
                _ => (vec![wrong], vec![cite(1, [0; 32])]),
            };
            let expected = fa_reference::evidence::verdict(
                &evidence_law,
                &copy.class,
                &held,
                &citations,
                &fa_reference::evidence::Attestations::default(),
            )
            .expect("the evidence oracle refuses every plant");
            let r = kernel_post_citing(&mut k, &copy, usd, &refs, evidence)
                .expect_err("an evidence plant was admitted");
            assert_eq!(
                r.code,
                expected,
                "step {step}: evidence plant {} for {copy:?}",
                evidence_plants % 4
            );
            *evidence_refused.entry(expected).or_insert(0) += 1;
            evidence_plants += 1;
        }
    }

    // What the history exercised; the caller asserts the minimums (one
    // seed's, or the sum over many).
    let mut coverage = Coverage {
        evidence_refused,
        posted,
        recorded,
        posted_holds,
        applications_posted,
        undone,
        resolutions: posted_resolutions,
        trace,
        cells,
        ..Coverage::default()
    };
    // FA-REF-102: a registered class this slice does not post. Replacement
    // alone is refused as unpaired (FA-REF-160, fa-giar), so the generated
    // history no longer reaches 102; one deterministic Closing intent keeps
    // it compared, without perturbing the seeded histories above.
    {
        let closing = maintenance_intent(
            "Closing",
            DateDay::from_ymd(2026, 3, 15).unwrap(),
            100,
            "closing-plant",
        );
        let model = oracle.post(&closing);
        let kernel = kernel_post(&mut k, &closing, usd, &refs);
        match (&kernel, &model) {
            (Err(r), Verdict::Refused { code }) => {
                assert_eq!(r.code, *code, "closing plant: {r}");
                *refused.entry(code).or_insert(0) += 1;
            }
            _ => panic!("closing plant: kernel {kernel:?}, oracle {model:?}"),
        }
    }
    coverage.refused = refused.keys().copied().collect();
    assert_eq!(oracle.journal_len() as u32, posted);
    coverage.serial_replayed =
        assert_serial_replay(&k, &genesis, since, &authority, &oracle, &periods);

    // Every register cell of every period agrees, cell by cell, and the
    // kernel's trial balance over all periods nets to zero per unit.
    for code in &periods {
        let kernel_fold = fold_period(&k.db, &k.book, code).unwrap();
        let model_fold = oracle.fold(code);
        assert_eq!(
            kernel_fold.cells.len(),
            model_fold.len(),
            "{code}: cell count"
        );
        for cell in &kernel_fold.cells {
            let account_code = ACCOUNTS
                .iter()
                .map(|(c, ..)| *c)
                .find(|c| account_vid(k.book.book_id, c) == cell.key.account)
                .expect("known account");
            let m = model_fold.get(&(account_code.to_string(), cell.key.unit_id));
            assert!(m.is_some(), "{code}: oracle lacks cell {account_code}");
            let m = m.expect("asserted above");
            assert_eq!(
                m.debits.to_i128(),
                Some(cell.debits),
                "{code}/{account_code} debits"
            );
            assert_eq!(
                m.credits.to_i128(),
                Some(cell.credits),
                "{code}/{account_code} credits"
            );
            assert_eq!(
                m.entry_count, cell.entry_count,
                "{code}/{account_code} entry_count"
            );
        }
    }
    // The pending registers agree too: unresolved holds, keyed on the hold's
    // own period; a resolution in any period releases the full hold once.
    for code in &periods {
        let kernel_fold = fold_period(&k.db, &k.book, code).unwrap();
        let model_pending = oracle.pending_fold(code);
        assert_eq!(
            kernel_fold.pending.len(),
            model_pending.len(),
            "{code}: pending cell count"
        );
        for cell in &kernel_fold.pending {
            let account_code = ACCOUNTS
                .iter()
                .map(|(c, ..)| *c)
                .find(|c| account_vid(k.book.book_id, c) == cell.key.account)
                .expect("known account");
            let m = model_pending.get(&(account_code.to_string(), cell.key.unit_id));
            assert!(
                m.is_some(),
                "{code}: oracle lacks pending cell {account_code}"
            );
            let m = m.expect("asserted above");
            assert_eq!(
                m.debits.to_i128(),
                Some(cell.debits),
                "{code}/{account_code} pending debits"
            );
            assert_eq!(
                m.credits.to_i128(),
                Some(cell.credits),
                "{code}/{account_code} pending credits"
            );
            assert_eq!(
                m.entry_count, cell.entry_count,
                "{code}/{account_code} pending count"
            );
        }
    }
    // `fa explain balance` agrees with the oracle's journal leg by leg, for
    // every (period, leaf account): the posted legs of the period's posting
    // entries, the pending legs of its unresolved holds, and the released
    // legs of its resolved holds — identified by the kernel handle of the
    // oracle's journal index, so the selection is checked against the model,
    // not against the kernel's own fold. Its cells are the fold's cells, and
    // its known-at history ends at them.
    let resolved_holds: BTreeSet<usize> = (0..oracle.journal_len())
        .filter_map(|i| oracle.entry(i).and_then(|e| e.resolves))
        .collect();
    let mut explained_legs = 0usize;
    for code in &periods {
        let fold = fold_period(&k.db, &k.book, code).unwrap();
        for (account, _, is_leaf) in ACCOUNTS {
            let vid = account_vid(k.book.book_id, account);
            let explanation = explain_balance(&k.db, &k.book, vid, code, None);
            if !is_leaf {
                assert!(
                    matches!(&explanation, Err(fa_registers::RegisterError::InvalidSelection(message)) if message.contains("is a summary")),
                    "{code}/{account}: summary accounts require a leaf selection: {explanation:?}"
                );
                continue;
            }
            let ex = explanation.expect("a leaf account has a balance explanation");
            let mut kernel: Vec<(VId, u16, bool, i128, &str)> = ex
                .contributions
                .iter()
                .map(|c| {
                    (
                        c.entry,
                        c.ordinal,
                        c.side == Side::Debit,
                        c.mantissa,
                        c.column.name(),
                    )
                })
                .collect();
            let mut model = Vec::new();
            for (i, handle) in refs.iter().enumerate() {
                let e = oracle.entry(i).expect("journal index");
                if e.period != *code {
                    continue;
                }
                let column = match (e.class.as_str(), resolved_holds.contains(&i)) {
                    ("Pending", true) => "released",
                    ("Pending", false) => "pending",
                    _ => "posted",
                };
                for (ordinal, l) in e.legs.iter().enumerate() {
                    if l.account == *account {
                        model.push((
                            handle.vid,
                            u16::try_from(ordinal).expect("small ordinal"),
                            l.side == fa_reference::Side::Debit,
                            l.mantissa,
                            column,
                        ));
                    }
                }
            }
            kernel.sort();
            model.sort();
            assert_eq!(kernel, model, "{code}/{account}: explained legs");
            explained_legs += kernel.len();
            let own = |cells: &[fa_registers::Cell]| -> Vec<fa_registers::Cell> {
                cells
                    .iter()
                    .filter(|c| c.key.account == vid)
                    .cloned()
                    .collect()
            };
            assert_eq!(ex.cells, own(&fold.cells), "{code}/{account}: cells");
            assert_eq!(ex.pending, own(&fold.pending), "{code}/{account}: pending");
            assert_eq!(ex.fold_digest, fold.fold_digest, "{code}: fold digest");
            let units: BTreeSet<u32> = ex
                .history
                .iter()
                .map(|h| h.unit_id)
                .chain(ex.cells.iter().chain(&ex.pending).map(|c| c.key.unit_id))
                .collect();
            for unit in units {
                let column = |cells: &[fa_registers::Cell]| {
                    cells
                        .iter()
                        .find(|c| c.key.unit_id == unit)
                        .map_or((0, 0), |c| (c.debits, c.credits))
                };
                let last = ex.history.iter().rev().find(|h| h.unit_id == unit);
                assert_eq!(
                    last.map(|h| ((h.debits, h.credits), (h.debits_pending, h.credits_pending))),
                    Some((column(&ex.cells), column(&ex.pending))),
                    "{code}/{account}: the history ends at the cells"
                );
            }
        }
    }
    coverage.explained_legs = explained_legs;
    // The busiest cell's history replays: each point is the explanation as
    // known at that sequence (a fresh read of the journal prefix).
    let cash = account_vid(k.book.book_id, "1000");
    let ex = explain_balance(&k.db, &k.book, cash, &periods[2], None).unwrap();
    coverage.march_cash_history = ex.history.len();
    for h in &ex.history {
        let then = explain_balance(&k.db, &k.book, cash, &periods[2], Some(h.recorded_at)).unwrap();
        let posted = then.cells.iter().find(|c| c.key.unit_id == h.unit_id);
        let pending = then.pending.iter().find(|c| c.key.unit_id == h.unit_id);
        assert_eq!(
            (
                posted.map_or(0, |c| c.debits),
                posted.map_or(0, |c| c.credits),
                pending.map_or(0, |c| c.debits),
                pending.map_or(0, |c| c.credits),
            ),
            (h.debits, h.credits, h.debits_pending, h.credits_pending),
            "March cash as known at {}",
            h.recorded_at.0
        );
    }
    // Open items agree leg by leg (original, applied, open), and the kernel's
    // applied mirrors verify against the fold.
    let kernel_items = open_items(&k.db, &k.book, None, None).unwrap();
    let model_items = oracle.open_items();
    assert_eq!(kernel_items.len(), model_items.len(), "open item count");
    for item in &kernel_items {
        let index = refs
            .iter()
            .position(|r| r.vid == item.entry)
            .expect("kernel open item belongs to a posted entry");
        let model = model_items
            .get(&(index, usize::from(item.ordinal)))
            .copied();
        assert!(
            model.is_some(),
            "oracle lacks open item {index}/{}",
            item.ordinal
        );
        let (original, applied, applied_out) = model.expect("asserted above");
        assert_eq!(item.original, original, "{index}/{} original", item.ordinal);
        assert_eq!(item.applied, applied, "{index}/{} applied", item.ordinal);
        assert_eq!(
            item.applied_out, applied_out,
            "{index}/{} applied_out",
            item.ordinal
        );
        assert_eq!(
            item.open,
            original - applied_out - applied,
            "{index}/{} open",
            item.ordinal
        );
    }
    let verified = verify_open_items(&k.db, &k.book, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    coverage.open_item_legs = verified.legs_checked;

    // Corruption negative: a leg whose applied mirror is removed is drift to
    // the verifier and corruption to the kernel — never an implicit zero
    // that would admit a fresh over-application.
    // A history without an application has nothing to corrupt; the caller
    // requires the plant (one seed's, or at least once over many).
    if let Some(victim) = kernel_items.iter().find(|i| i.applied > 0) {
        coverage.corruption_planted += 1;
        let victim_leg = fa_journal::rows::leg_vid(victim.entry, victim.ordinal);
        {
            let ctx = k.ctx();
            let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
            batch.set_vertex_property(victim_leg, fa_model::symbols::property::APPLIED, None);
            k.runtime
                .block_on(async { k.db.write(&ctx.commit(), batch).await })
                .expect("plant the missing mirror");
        }
        let verified = verify_open_items(&k.db, &k.book, None).unwrap();
        assert!(!verified.is_green(), "{verified:?}");
        assert!(
            verified.drift.iter().any(|d| d.entry == victim.entry
                && d.ordinal == victim.ordinal
                && d.stored.is_none()),
            "{verified:?}"
        );
        let victim_index = refs
            .iter()
            .position(|r| r.vid == victim.entry)
            .expect("victim is a posted entry");
        // The corruption check lives behind the period law, so post into a
        // period both engines agree is Open. The random walk may leave March
        // Closed or Locked, and reopening those is case-bound (fa-llx, fa-oz3),
        // so take May, which the walk never touches, through Open, SoftClose and
        // an approved SoftClosed -> Reopen in both engines.
        let may = periods[4].clone();
        for (n, t) in [
            PeriodTransition::Open,
            PeriodTransition::SoftClose,
            PeriodTransition::Reopen {
                to: PeriodState::Open,
            },
        ]
        .into_iter()
        .enumerate()
        {
            let kernel = kernel_transition(&mut k, &may, t, 9_000 + n as u64);
            let model = oracle.transition(&may, t);
            assert!(
                kernel.is_ok() && model.is_ok(),
                "May {t:?} for the probe: kernel {kernel:?} oracle {model:?}"
            );
        }
        assert_eq!(
            oracle.period_state(&may),
            Some(PeriodState::Open),
            "May must be Open for the corruption probe"
        );
        let receipt = Intent {
            class: "Original".into(),
            date: DateDay::from_ymd(2026, 5, 15).unwrap(),
            discriminator: None,
            legs: vec![
                Leg {
                    side: fa_reference::Side::Debit,
                    account: "1000".into(),
                    unit: usd.0,
                    entity: None,
                    mantissa: 1,
                },
                Leg {
                    side: fa_reference::Side::Credit,
                    account: "1200".into(),
                    unit: usd.0,
                    entity: None,
                    mantissa: 1,
                },
            ],
            key: b"after-corruption".to_vec(),
            ops: vec!["post".into(), "post_closed".into()],
            approvals: 0,
            reverses: None,
            supersession_reason: 1,
            resolves: None,
            settles: vec![Settle {
                leg: 1,
                target: victim_index,
                ordinal: usize::from(victim.ordinal),
                mantissa: 1,
            }],
        };
        let outcome = kernel_post_raw(&mut k, &receipt, usd, &refs);
        assert!(
            matches!(outcome, Err(KernelError::Corrupt(_))),
            "a missing mirror must be corruption, got {outcome:?}"
        );
        // A negative mirror (which would inflate the open amount) and a mirror
        // above the leg's capacity are corruption too, and drift to the verifier.
        for (what, bad) in [("negative", -100i128), ("oversized", i128::MAX / 4)] {
            let ctx = k.ctx();
            let mut batch = WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
            batch.set_vertex_property(
                victim_leg,
                fa_model::symbols::property::APPLIED,
                Some(fa_journal::rows::mantissa_scalar("applied", bad).unwrap()),
            );
            k.runtime
                .block_on(async { k.db.write(&ctx.commit(), batch).await })
                .expect("plant the bad mirror");
            let verified = verify_open_items(&k.db, &k.book, None).unwrap();
            assert!(!verified.is_green(), "{what}: {verified:?}");
            let mut probe = receipt.clone();
            probe.key = format!("after-{what}").into_bytes();
            let outcome = kernel_post_raw(&mut k, &probe, usd, &refs);
            assert!(
                matches!(outcome, Err(KernelError::Corrupt(_))),
                "a {what} mirror must be corruption, got {outcome:?}"
            );
        }
    }
    let tb = trial_balance(&k.db, &k.book, &periods).unwrap();
    assert!(tb.is_balanced(), "{:?}", tb.unit_totals);
    coverage
}
