//! What a certified procedure had to test, recounted from the authenticated
//! journal (`fa-r8zg.42`).
//!
//! A run over a book without the records a procedure needs reports no finding,
//! and so does a run over a clean book. A `fa:procedure-output:v2` therefore
//! ends with the counts of those records. This module says for itself which
//! kinds each portable procedure needs and counts them for itself, so a
//! producer cannot certify that it tested what the book does not hold.

use std::collections::BTreeSet;

use super::{Entry, Registry, ReportError, VerifiedProcedureParameters, failed};
use crate::codec::Writer;

/// A kind of journal record a portable procedure depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerifiedRecordKind {
    Postings,
    EntriesWithDocumentDate,
    PeriodTransitions,
    OpenItems,
    Parties,
    PartyPostings,
    /// Every entry that posts, also one that was reversed or replaced later
    /// and the reversal itself; `Postings` are the entries still in force.
    PostedEntries,
}

impl VerifiedRecordKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Postings => 1,
            Self::EntriesWithDocumentDate => 4,
            Self::PeriodTransitions => 6,
            Self::OpenItems => 7,
            Self::Parties => 8,
            Self::PartyPostings => 9,
            Self::PostedEntries => 16,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Postings => "postings",
            Self::EntriesWithDocumentDate => "entries_with_document_date",
            Self::PeriodTransitions => "period_transitions",
            Self::OpenItems => "open_items",
            Self::Parties => "parties",
            Self::PartyPostings => "party_postings",
            Self::PostedEntries => "posted_entries",
        }
    }
}

/// What the run had to test. Every portable procedure needs at least one
/// record of each kind it depends on and reports no limit of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProcedureCoverage {
    /// Live postings, and every kind the procedure needs, with the number the
    /// run had.
    pub examined: Vec<(VerifiedRecordKind, u64)>,
    /// The needed kinds of which there was no record.
    pub missing: Vec<VerifiedRecordKind>,
    /// Only one branch of the procedure needs what is missing; the others were
    /// tested. Never set when nothing is missing.
    pub rest_was_tested: bool,
}

impl VerifiedProcedureCoverage {
    /// The procedure had nothing to test, and its empty list of findings says
    /// nothing about the book.
    #[must_use]
    pub fn tested_nothing(&self) -> bool {
        !self.missing.is_empty() && !self.rest_was_tested
    }

    #[must_use]
    pub fn outcome(&self) -> &'static str {
        if self.missing.is_empty() {
            "tested"
        } else if self.rest_was_tested {
            "partly_tested"
        } else {
            "not_tested"
        }
    }

    pub(super) fn encode(&self, w: &mut Writer) {
        w.count(self.examined.len());
        for (kind, count) in &self.examined {
            w.u8(kind.tag()).u64(*count);
        }
        w.u8(if self.missing.is_empty() {
            0
        } else if self.rest_was_tested {
            2
        } else {
            1
        });
        w.count(self.missing.len());
        for kind in &self.missing {
            // One record was required and none was there.
            w.u8(kind.tag()).u64(1).u64(0);
        }
        // Limits the algorithm states about itself: no portable one does.
        w.count(0);
    }
}

/// The kind only one branch of the procedure needs. A correction of an earlier
/// period is a subsequent event whether or not that period was closed; any
/// other late entry is one only after a close.
fn needed_by_one_branch(profile: VerifiedProcedureParameters) -> Option<VerifiedRecordKind> {
    matches!(
        profile,
        VerifiedProcedureParameters::SubsequentEvents { .. }
    )
    .then_some(VerifiedRecordKind::PeriodTransitions)
}

/// The kinds without which the procedure tests nothing.
fn needed(profile: VerifiedProcedureParameters) -> &'static [VerifiedRecordKind] {
    use VerifiedProcedureParameters as P;
    use VerifiedRecordKind as K;
    match profile {
        P::PeriodBoundary | P::UnrecordedLiabilities { .. } => &[K::EntriesWithDocumentDate],
        P::PostClosing => &[K::Postings, K::PeriodTransitions],
        // These look at entries that were reversed or replaced, and at the
        // reversals themselves. None of those is still in force.
        P::SubsequentEvents { .. } | P::LargeRoundReversals { .. } | P::ReversalPatterns => {
            &[K::PostedEntries]
        }
        P::OpenItemsAging { .. } => &[K::OpenItems],
        P::PonziNetInvestment { .. } => &[K::Postings, K::Parties],
        P::GraphPartyCircularFlows { .. } | P::GraphPartyLayering { .. } => {
            &[K::Parties, K::PartyPostings]
        }
        P::RoundAmounts { .. }
        | P::PeriodEndTiming { .. }
        | P::Weekend
        | P::SuspenseAging { .. }
        | P::ExpenseCapitalization
        | P::IntercompanyCoverage
        | P::InventoryAging { .. }
        | P::BalanceSheetSolvency { .. }
        | P::CashFlowSolvency { .. }
        | P::UnusualAccounts { .. }
        | P::UnusualPreparers { .. }
        | P::ManualVsRule { .. }
        | P::SameSameSame
        | P::SameSameDifferent { .. }
        | P::RoundAmountDensity { .. }
        | P::RelativeSizeFactor { .. }
        | P::ThresholdSplitting { .. }
        | P::GraphStructuring { .. }
        | P::GraphRoundTrips { .. }
        | P::GraphCircularFlows { .. }
        | P::GraphLayering { .. }
        | P::TraceLibr { .. }
        | P::TraceFifo { .. }
        | P::TraceLifo { .. }
        | P::TraceProRata { .. }
        | P::FirstDigit { .. }
        | P::SecondDigit { .. }
        | P::FirstTwoDigits { .. } => &[K::Postings],
    }
}

/// The live postings of the run, counted while the replay walks them.
#[derive(Default)]
pub(super) struct Observed {
    postings: u64,
    with_document_date: u64,
    with_party: u64,
}

impl Observed {
    pub(super) fn posting(&mut self, entry: &Entry, registry: &Registry) {
        self.postings += 1;
        let dated = entry
            .period
            .as_ref()
            .is_some_and(|period| period.document.is_some());
        self.with_document_date += u64::from(dated);
        let names_a_party = registry
            .trace
            .as_ref()
            .and_then(|trace| trace.paid.as_ref())
            .and_then(|parties| parties.legs.get(&entry.identity))
            .is_some_and(|legs| legs.iter().any(|leg| !leg.is_empty()));
        self.with_party += u64::from(names_a_party);
    }

    pub(super) fn report(
        &self,
        profile: VerifiedProcedureParameters,
        entries: &[Entry],
        registry: &Registry,
    ) -> Result<VerifiedProcedureCoverage, ReportError> {
        let whole = needed(profile);
        let branch = needed_by_one_branch(profile);
        let mut examined = Vec::with_capacity(whole.len() + 2);
        for kind in std::iter::once(VerifiedRecordKind::Postings)
            .chain(whole.iter().copied())
            .chain(branch)
            .collect::<BTreeSet<_>>()
        {
            examined.push((kind, self.count(kind, entries, registry)?));
        }
        let missing: Vec<_> = examined
            .iter()
            .filter(|(kind, count)| *count == 0 && (whole.contains(kind) || branch == Some(*kind)))
            .map(|(kind, _)| *kind)
            .collect();
        let rest_was_tested =
            !missing.is_empty() && missing.iter().all(|kind| branch == Some(*kind));
        Ok(VerifiedProcedureCoverage {
            examined,
            missing,
            rest_was_tested,
        })
    }

    fn count(
        &self,
        kind: VerifiedRecordKind,
        entries: &[Entry],
        registry: &Registry,
    ) -> Result<u64, ReportError> {
        let absent = || {
            failed(
                "procedure_coverage",
                "the records this procedure needs were not reconstructed",
            )
        };
        Ok(match kind {
            VerifiedRecordKind::Postings => self.postings,
            VerifiedRecordKind::EntriesWithDocumentDate => self.with_document_date,
            VerifiedRecordKind::PartyPostings => self.with_party,
            // A pending hold (class 2) posts nothing until it is resolved.
            VerifiedRecordKind::PostedEntries => entries
                .iter()
                .filter(|entry| !entry.legs.is_empty() && entry.class != 2)
                .count() as u64,
            VerifiedRecordKind::PeriodTransitions => entries
                .iter()
                .filter_map(|entry| entry.transition.as_ref())
                // Soft-closed, closed or locked: opening a period is no close.
                .filter(|transition| matches!(transition.to, 2..=4))
                .count() as u64,
            VerifiedRecordKind::OpenItems => {
                registry.open_items.as_ref().ok_or_else(absent)?.len() as u64
            }
            VerifiedRecordKind::Parties => {
                let trace = registry.trace.as_ref().ok_or_else(absent)?;
                match (&trace.investors, &trace.paid) {
                    (Some(investors), _) => investors.codes.len() as u64,
                    (None, Some(parties)) => parties.codes.len() as u64,
                    (None, None) => return Err(absent()),
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::{
        Certificate, DocumentPeriod, EntryPeriod, OUTPUT_FORMAT_V2, PeriodTransition, TraceContext,
        decision_card_v2_uncalibrated, framed_hash, party_graph, ponzi, recompute_prefix_for_test,
        recompute_version, replay,
        tests::{control_entry, sample_registry},
    };
    use super::*;
    use crate::report::open_items::VerifiedOpenItem;

    const BOOK: [u8; 16] = [5; 16];

    fn posting(identity: u128, recorded_at: u64) -> Entry {
        let mut entry = control_entry(identity, 1);
        entry.recorded_at = recorded_at;
        entry.effective = Some(5);
        entry.legs = vec![(1, 100), (1, 100)];
        entry.leg_accounts = vec![(1, true), (2, false)];
        entry.period = Some(EntryPeriod {
            code: "A".into(),
            effective: 5,
            end: 31,
            document: None,
        });
        entry
    }

    fn moved_to(identity: u128, recorded_at: u64, to: u8) -> Entry {
        let mut entry = control_entry(identity, 16);
        entry.recorded_at = recorded_at;
        entry.transition = Some(PeriodTransition {
            period: "A".into(),
            to,
        });
        entry
    }

    /// The bytes after the decision card, written out by hand so that the
    /// format is not checked against its own encoder.
    fn stated(examined: &[(u8, u64)], outcome: u8, missing: &[(u8, u64, u64)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.u8(0); // no threshold document is cited
        w.count(examined.len());
        for (kind, count) in examined {
            w.u8(*kind).u64(*count);
        }
        w.u8(outcome);
        w.count(missing.len());
        for (kind, required, observed) in missing {
            w.u8(*kind).u64(*required).u64(*observed);
        }
        w.count(0);
        w.buf
    }

    fn output(entries: &[Entry], stated: &[u8]) -> Vec<u8> {
        let registry = sample_registry();
        let profile = VerifiedProcedureParameters::PostClosing;
        let (_, prefix) = recompute_prefix_for_test(
            BOOK,
            9,
            1,
            None,
            profile,
            entries.to_vec(),
            &registry,
            OUTPUT_FORMAT_V2,
        )
        .unwrap();
        let card =
            decision_card_v2_uncalibrated(&registry.policy_oid, profile, 1, entries.len() as u64);
        let mut w = Writer { buf: prefix };
        w.bytes(&card)
            .fixed(&framed_hash(b"fa:decision-card:v1", &card));
        w.buf.extend_from_slice(stated);
        w.buf
    }

    fn verify(
        entries: &[Entry],
        output: &[u8],
    ) -> Result<super::super::VerifiedProcedure, ReportError> {
        let request = Certificate {
            source: &[],
            registry_digest: [0; 32],
            output,
            digest: [0; 32],
            parameters: VerifiedProcedureParameters::PostClosing,
            version: 1,
            book: BOOK,
            known_at: 9,
            effective_through: None,
        };
        replay(&request, BOOK, 9, entries.to_vec(), &sample_registry())
            .map(|(verified, _)| verified)
    }

    #[test]
    fn a_run_states_what_it_had_to_test_and_a_forged_statement_is_refused() {
        // The period was closed at 3, and one entry was posted into it at 7.
        let closed = [moved_to(1, 3, 3), posting(2, 1), posting(3, 7)];
        let honest = stated(&[(1, 2), (6, 1)], 0, &[]);
        let verified = verify(&closed, &output(&closed, &honest)).expect("a tested run");
        let coverage = verified.coverage.expect("v2 records its coverage");
        assert_eq!(coverage.outcome(), "tested");
        assert_eq!(
            coverage.examined,
            [
                (VerifiedRecordKind::Postings, 2),
                (VerifiedRecordKind::PeriodTransitions, 1)
            ]
        );
        assert_eq!(verified.findings.len(), 1);

        // The same postings in a period that was only ever opened: nothing can
        // have been posted after a close.
        let open = [moved_to(1, 1, 1), posting(2, 2), posting(3, 7)];
        let honest = stated(&[(1, 2), (6, 0)], 1, &[(6, 1, 0)]);
        let verified = verify(&open, &output(&open, &honest)).expect("a run without a close");
        let coverage = verified.coverage.expect("v2 records its coverage");
        assert!(coverage.tested_nothing());
        assert_eq!(coverage.missing, [VerifiedRecordKind::PeriodTransitions]);
        assert!(verified.findings.is_empty());

        for (what, forged) in [
            ("claims it was tested", stated(&[(1, 2), (6, 0)], 0, &[])),
            ("claims a close", stated(&[(1, 2), (6, 1)], 0, &[])),
            ("drops the gap", stated(&[(1, 2), (6, 0)], 1, &[])),
            ("claims a part", stated(&[(1, 2), (6, 0)], 2, &[(6, 1, 0)])),
            (
                "blames another record",
                stated(&[(1, 2), (6, 0)], 1, &[(1, 1, 0)]),
            ),
            ("leaves out the kind", stated(&[(1, 2)], 1, &[(6, 1, 0)])),
            ("miscounts", stated(&[(1, 3), (6, 0)], 1, &[(6, 1, 0)])),
            ("says nothing", vec![0]),
            ("adds a byte", [honest.as_slice(), &[0]].concat()),
        ] {
            let error = verify(&open, &output(&open, &forged)).expect_err(what);
            assert_eq!(error.predicate, "procedure_coverage", "{what}: {error:?}");
        }
    }

    #[test]
    fn a_certificate_from_before_coverage_verifies_without_one() {
        let entries = [moved_to(1, 1, 1), posting(2, 2)];
        let (_, before) = recompute_version(
            BOOK,
            9,
            1,
            None,
            VerifiedProcedureParameters::PostClosing,
            entries.to_vec(),
            &sample_registry(),
        )
        .unwrap();
        let verified = verify(&entries, &before).expect("the older format still replays");
        assert_eq!(verified.coverage, None);
    }

    fn counted(
        profile: VerifiedProcedureParameters,
        entries: &[Entry],
        registry: &Registry,
    ) -> Result<VerifiedProcedureCoverage, ReportError> {
        let mut observed = Observed::default();
        for entry in entries {
            observed.posting(entry, registry);
        }
        observed.report(profile, entries, registry)
    }

    #[test]
    fn a_fully_reversed_book_is_tested_for_reversals_and_in_part_without_a_close() {
        use VerifiedRecordKind as K;

        // Entry 2 and its reversal: nothing is in force, so the replay hands
        // no live posting to the count. A pending hold posts nothing.
        let mut reversal = posting(3, 3);
        reversal.class = 4;
        let mut hold = posting(4, 4);
        hold.class = 2;
        let entries = [posting(2, 2), reversal, hold];
        let registry = sample_registry();
        let report = |profile, entries: &[Entry]| {
            Observed::default()
                .report(profile, entries, &registry)
                .unwrap()
        };
        let encoded = |coverage: &VerifiedProcedureCoverage| {
            let mut w = Writer::default();
            w.u8(0); // `stated` begins with the absent threshold document
            coverage.encode(&mut w);
            w.buf
        };

        let patterns = report(VerifiedProcedureParameters::ReversalPatterns, &entries);
        assert_eq!(patterns.examined, [(K::Postings, 0), (K::PostedEntries, 2)]);
        assert_eq!(patterns.outcome(), "tested");
        assert_eq!(encoded(&patterns), stated(&[(1, 0), (16, 2)], 0, &[]));

        let subsequent = VerifiedProcedureParameters::SubsequentEvents {
            window_days: 30,
            min_amount: 1,
        };
        let without_close = report(subsequent, &entries);
        assert_eq!(without_close.missing, [K::PeriodTransitions]);
        assert_eq!(without_close.outcome(), "partly_tested");
        assert!(!without_close.tested_nothing());
        assert_eq!(
            encoded(&without_close),
            stated(&[(1, 0), (6, 0), (16, 2)], 2, &[(6, 1, 0)])
        );

        // A close without any posted entry leaves nothing to examine.
        let empty = report(subsequent, &[moved_to(1, 1, 3)]);
        assert_eq!(empty.missing, [K::PostedEntries]);
        assert!(empty.tested_nothing());
        assert_eq!(
            encoded(&empty),
            stated(&[(1, 0), (6, 1), (16, 0)], 1, &[(16, 1, 0)])
        );
        let both = report(subsequent, &[]);
        assert_eq!(both.missing, [K::PeriodTransitions, K::PostedEntries]);
        assert_eq!(both.outcome(), "not_tested");
    }

    #[test]
    fn dated_documents_open_items_and_parties_are_counted_from_the_journal() {
        use VerifiedRecordKind as K;

        // Document dates.
        let mut dated = posting(3, 3);
        dated.period.as_mut().unwrap().document = Some(DocumentPeriod {
            date: 4,
            code: None,
            end: None,
        });
        let boundary = VerifiedProcedureParameters::PeriodBoundary;
        let registry = sample_registry();
        let coverage = counted(boundary, &[posting(2, 2), dated], &registry).unwrap();
        assert_eq!(
            coverage.examined,
            [(K::Postings, 2), (K::EntriesWithDocumentDate, 1)]
        );
        assert!(!coverage.tested_nothing());
        let coverage = counted(boundary, &[posting(2, 2)], &registry).unwrap();
        assert_eq!(coverage.missing, [K::EntriesWithDocumentDate]);

        // Open items: an item counts even when it is settled, and items nobody
        // reconstructed are an error, never a count of zero.
        let aging = VerifiedProcedureParameters::OpenItemsAging {
            edges: [30, 60, 90],
        };
        let mut registry = sample_registry();
        assert_eq!(
            counted(aging, &[posting(2, 2)], &registry)
                .unwrap_err()
                .predicate,
            "procedure_coverage"
        );
        registry.open_items = Some(Vec::new());
        let coverage = counted(aging, &[posting(2, 2)], &registry).unwrap();
        assert_eq!(coverage.examined, [(K::Postings, 1), (K::OpenItems, 0)]);
        assert_eq!(coverage.missing, [K::OpenItems]);
        registry.open_items = Some(vec![VerifiedOpenItem {
            entry: 2,
            ordinal: 0,
            account: 1,
            unit_id: 1,
            debit: true,
            effective_date: 5,
            recorded_at: 2,
            original: 100,
            applied: 100,
            applied_out: 0,
            open: 0,
            applications: Vec::new(),
        }]);
        assert!(
            !counted(aging, &[posting(2, 2)], &registry)
                .unwrap()
                .tested_nothing()
        );

        // Parties: registering them is not enough when no posting names one.
        let flows = VerifiedProcedureParameters::GraphPartyCircularFlows {
            max_hops: 6,
            min_retention_bps: 7000,
            window_days: 14,
        };
        let mut parties = party_graph::Context::default();
        parties.codes = BTreeMap::from([(10, "A".into()), (20, "B".into())]);
        parties.legs = BTreeMap::from([
            (2, vec![Vec::new(), Vec::new()]),
            (3, vec![Vec::new(), vec![10]]),
        ]);
        let mut registry = sample_registry();
        registry.trace = Some(TraceContext {
            paid: Some(parties),
            ..TraceContext::default()
        });
        let coverage = counted(flows, &[posting(2, 2)], &registry).unwrap();
        assert_eq!(coverage.missing, [K::PartyPostings]);
        let coverage = counted(flows, &[posting(2, 2), posting(3, 3)], &registry).unwrap();
        assert_eq!(
            coverage.examined,
            [(K::Postings, 2), (K::Parties, 2), (K::PartyPostings, 1)]
        );
        assert!(!coverage.tested_nothing());

        let investors = VerifiedProcedureParameters::PonziNetInvestment {
            cohort_window_days: 30,
        };
        assert!(
            counted(investors, &[posting(2, 2)], &sample_registry()).is_err(),
            "parties nobody reconstructed are not zero parties"
        );
        let mut registry = sample_registry();
        registry.trace = Some(TraceContext {
            investors: Some(ponzi::Context::default()),
            ..TraceContext::default()
        });
        assert_eq!(
            counted(investors, &[posting(2, 2)], &registry)
                .unwrap()
                .missing,
            [K::Parties]
        );
    }
}
