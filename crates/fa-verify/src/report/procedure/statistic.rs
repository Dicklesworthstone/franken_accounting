//! Verified procedure statistics, citation ordering, and finding records.

use super::*;

/// A supported statistic and the exact citations needed to reproduce it.
/// Counts have scale zero; Benford's MAD and KS use nine decimal places and
/// its chi-square uses six. Timing distances use the authenticated exclusive
/// period end; they are not inferred from the producer's narrative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedProcedureStatistic {
    /// Exact positive original leg, with its declaration coverage still missing.
    IntercompanyUndeclared {
        account: u128,
        ordinal: u16,
        unit: u32,
        amount: i128,
        scale: u8,
        period: Option<String>,
    },
    /// Exact investor principal from actual cash and explicitly posted transfers.
    /// This is a mechanical amount, not a legal entitlement or fraud conclusion.
    InvestorPrincipal {
        party: u128,
        unit: u32,
        net_winner: bool,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
    },
    /// Cash not attributable to any one party's original legs.
    UnresolvedInvestorCash {
        unit: u32,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
    },
    /// Open residuals by inclusive effective-date age band. These amounts
    /// are neither due-date assertions nor nets across debit/credit sides.
    AgedOpenAmount {
        name: String,
        account: u128,
        unit: u32,
        debit: bool,
        totals: [i128; 4],
        items: u64,
        scale: u8,
        legs: Vec<(u128, u16)>,
    },
    RoundLegs {
        ordinals: Vec<u16>,
    },
    /// Full round-leg count and the first at most 4095 chronological leg cites.
    AccountRoundLegs {
        account: u128,
        count: u64,
        legs: Vec<(u128, u16)>,
    },
    /// Full native-unit amount; entry citations start with the selected source.
    TracedAmount {
        account: u128,
        unit: u32,
        mantissa: i128,
        scale: u8,
        entries: Vec<u128>,
    },
    DaysToPeriodEnd {
        period: String,
        days: u32,
    },
    DaysBetweenPeriods {
        effective_period: String,
        document_period: String,
        days: u32,
    },
    UnrecordedLiabilityAmount {
        account: u128,
        unit: u32,
        effective_period: String,
        document_period: String,
        amount: i128,
        scale: u8,
    },
    /// Recording-sequence distance from the period's first qualifying close.
    CommitsAfterClose {
        period: String,
        commits: u64,
    },
    /// ISO weekday of the authenticated document/effective date (6 or 7).
    IsoWeekday {
        iso: u8,
    },
    /// Age of uncleared suspense items; opposing residuals are not settlements.
    SuspenseAge {
        account: u128,
        age: u64,
        entries: Vec<u128>,
    },
    CapitalizedExpense {
        capital_asset: u128,
        cost_accounts: Vec<u128>,
        unit: u32,
        amount: i128,
        scale: u8,
    },
    /// Positive inventory balance with no recent credit relief movement.
    StaleInventory {
        account: u128,
        unit: u32,
        amount: i128,
        scale: u8,
        legs: Vec<(u128, u16)>,
    },
    /// Signed book-basis deficit, not an attested fair value or legal conclusion.
    InsolvencyDeficit {
        unit: u32,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
    },
    /// An independently replayed account-valuation deficit. Evidence binds
    /// recorded intake, not the economic truth of the appraisal.
    ValuedInsolvencyDeficit {
        unit: u32,
        entity: Option<u128>,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
        documents: Vec<[u8; 32]>,
        /// Instrument subjects appearing in the row's active and superseded terms.
        instruments: Vec<u128>,
    },
    /// An as-of book-liability screen, never a contractual maturity conclusion.
    CashFlowShortfall {
        unit: u32,
        entity: Option<u128>,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
    },
    /// Contractual inline installments after exact settlement relief. Document
    /// citations bind recorded intake, without authenticating external content.
    ScheduledCashFlowShortfall {
        unit: u32,
        entity: Option<u128>,
        amount: i128,
        scale: u8,
        accounts: Vec<u128>,
        entries: Vec<u128>,
        documents: Vec<[u8; 32]>,
    },
    /// The rarest undirected debit/credit pair in this entry, counted once
    /// per live posting. A self-pair has only one account citation.
    AccountPairOccurrences {
        first_account: u128,
        second_account: u128,
        count: u64,
    },
    /// Entry-level preparer frequency on the first qualifying account.
    PreparerAccountPostings {
        account: u128,
        count: u64,
    },
    /// Truncated exact rule-origin share in basis points on one account.
    RuleShare {
        account: u128,
        basis_points: i128,
    },
    /// Complete recorded reversal history; citations use numeric identity order.
    DaysToReversal {
        original: u128,
        reversal: u128,
        days: u32,
    },
    /// Correction traversal order: current entry, target, then least successor.
    ReversalChainEntries {
        entries: Vec<u128>,
    },
    /// A material correction linked to an authenticated prior period boundary.
    SubsequentEventAmount {
        unit: u32,
        mantissa: i128,
        scale: u8,
        period: String,
        prior_period: String,
        original: Option<u128>,
    },
    /// Full group size and the first at most 4096 members by numeric identity.
    DuplicateEntries {
        count: u64,
        entries: Vec<u128>,
    },
    /// Nearest eligible later occurrence, in effective/recorded/identity order.
    DaysApart {
        earlier: u128,
        later: u128,
        days: u32,
    },
    /// Exact largest/second-largest positive-debit ratio in basis points.
    /// An account citation is absent when the group uses a party dimension.
    RelativeSizeFactor {
        basis_points: i128,
        largest_entry: u128,
        second_entry: u128,
        account: Option<u128>,
    },
    /// Complete greedy group of sub-threshold postings in one date window.
    SplitTotal {
        mantissa: i128,
        scale: u8,
        entries: Vec<u128>,
    },
    /// Consecutive allocated credit-to-debit transfers in one native unit and
    /// legal entity. Account citations precede distinct chronological entries.
    StructuredTransfers {
        from: u128,
        to: u128,
        unit: u32,
        entity: Option<u128>,
        transfers: u64,
        mantissa: i128,
        scale: u8,
        entries: Vec<u128>,
    },
    /// A matched outward and return transfer from distinct entries, with
    /// identical exact amount, native unit and legal entity.
    RoundTrip {
        outbound: u128,
        returned: u128,
        from: u128,
        to: u128,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// A canonical temporal cycle. Each hop names its original entry and
    /// source account; the following source is its destination, wrapping at
    /// the end. Native citations alternate entry/account in this path order.
    RoundTripCycle {
        hops: Vec<(u128, u128)>,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// A chronological SCC cycle with its exact bottleneck flow. Citations
    /// alternate the original entry and source account for every hop.
    CircularFlow {
        hops: Vec<(u128, u128)>,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// An acyclic chronological pass-through chain, including its final
    /// destination account after the alternating entry/source citations.
    LayeredFlow {
        hops: Vec<(u128, u128)>,
        destination: u128,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// A PAID cycle. Hop nodes are historical Party identities, literal
    /// unknown dimension identities, or zero for the book. An account cite
    /// exists only when a node is also an authenticated chart account.
    PartyCircularFlow {
        hops: Vec<(u128, u128)>,
        account_citations: BTreeSet<u128>,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// A PAID pass-through chain with its final destination node.
    PartyLayeredFlow {
        hops: Vec<(u128, u128)>,
        destination: u128,
        account_citations: BTreeSet<u128>,
        unit: u32,
        entity: Option<u128>,
        mantissa: i128,
        scale: u8,
    },
    /// Below the requested minimum, only the population is scored.
    FirstDigitPopulation {
        counts: [u64; 9],
    },
    /// Chi-square is absent above its original exact-arithmetic population bound.
    FirstDigitMad {
        counts: [u64; 9],
        mad_1e9: u64,
        ks_1e9: u64,
        chi_square_1e6: Option<u64>,
    },
    /// Second-digit (10 buckets) or first-two-digits (90 buckets) population.
    /// The verified parameter profile fixes the bucket meanings and count.
    DigitPopulation {
        counts: Vec<u64>,
    },
    /// Independent digit distribution with continuity-corrected maximum Z.
    DigitMad {
        counts: Vec<u64>,
        mad_1e9: u64,
        ks_1e9: u64,
        chi_square_1e6: Option<u64>,
        max_z_milli: u64,
    },
}

impl VerifiedProcedureStatistic {
    pub(crate) fn name(&self) -> &str {
        match self {
            Self::InvestorPrincipal { net_winner, .. } => {
                if *net_winner {
                    "fictitious_profit_clawback"
                } else {
                    "net_equity_claim"
                }
            }
            Self::UnresolvedInvestorCash { .. } => "unresolved_attribution",
            Self::IntercompanyUndeclared { .. } => "intercompany_undeclared",
            Self::AgedOpenAmount { name, .. } => name,
            Self::RoundLegs { .. } | Self::AccountRoundLegs { .. } => "round_legs",
            Self::DaysToPeriodEnd { .. } => "days_to_period_end",
            Self::DaysBetweenPeriods { .. } => "days_between_dates",
            Self::UnrecordedLiabilityAmount { .. } => "unrecorded_liability_amount",
            Self::TracedAmount { .. } => "traced_mantissa",
            Self::CommitsAfterClose { .. } => "commits_after_close",
            Self::IsoWeekday { .. } => "iso_weekday",
            Self::SuspenseAge { .. } => "age_days",
            Self::CapitalizedExpense { .. } => "capitalized_expense_amount",
            Self::StaleInventory { .. } => "stale_inventory_balance",
            Self::InsolvencyDeficit { .. } | Self::ValuedInsolvencyDeficit { .. } => {
                "insolvency_deficit"
            }
            Self::CashFlowShortfall { .. } | Self::ScheduledCashFlowShortfall { .. } => {
                "cash_flow_shortfall"
            }
            Self::AccountPairOccurrences { .. } => "pair_occurrences",
            Self::PreparerAccountPostings { .. } => "preparer_account_postings",
            Self::RuleShare { .. } => "rule_share_bps",
            Self::DaysToReversal { .. } => "days_to_reversal",
            Self::ReversalChainEntries { .. } => "reversal_chain_entries",
            Self::SubsequentEventAmount { .. } => "subsequent_event_amount",
            Self::DuplicateEntries { .. } => "entries",
            Self::DaysApart { .. } => "days_apart",
            Self::RelativeSizeFactor { .. } => "rsf_bps",
            Self::SplitTotal { .. } => "split_total",
            Self::StructuredTransfers { .. } => "chain_mantissa",
            Self::RoundTrip { .. } | Self::RoundTripCycle { .. } => "round_trip_mantissa",
            Self::CircularFlow { .. } | Self::PartyCircularFlow { .. } => "retained_flow_mantissa",
            Self::LayeredFlow { .. } | Self::PartyLayeredFlow { .. } => "layered_mantissa",
            Self::FirstDigitPopulation { .. } | Self::DigitPopulation { .. } => "population",
            Self::FirstDigitMad { .. } | Self::DigitMad { .. } => "mad",
        }
    }

    pub(crate) fn value(&self) -> i128 {
        match self {
            Self::InvestorPrincipal { amount, .. }
            | Self::IntercompanyUndeclared { amount, .. }
            | Self::UnresolvedInvestorCash { amount, .. }
            | Self::StaleInventory { amount, .. }
            | Self::InsolvencyDeficit { amount, .. }
            | Self::ValuedInsolvencyDeficit { amount, .. }
            | Self::CashFlowShortfall { amount, .. }
            | Self::ScheduledCashFlowShortfall { amount, .. } => *amount,
            Self::AgedOpenAmount { totals, .. } => totals[3],
            Self::RoundLegs { ordinals } => ordinals.len() as i128,
            Self::AccountRoundLegs { count, .. } => i128::from(*count),
            Self::TracedAmount { mantissa, .. } => *mantissa,
            Self::DaysToPeriodEnd { days, .. } => i128::from(*days),
            Self::DaysBetweenPeriods { days, .. } => i128::from(*days),
            Self::UnrecordedLiabilityAmount { amount, .. } => *amount,
            Self::CommitsAfterClose { commits, .. } => i128::from(*commits),
            Self::IsoWeekday { iso } => i128::from(*iso),
            Self::SuspenseAge { age, .. } => i128::from(*age),
            Self::CapitalizedExpense { amount, .. } => *amount,
            Self::AccountPairOccurrences { count, .. } => i128::from(*count),
            Self::PreparerAccountPostings { count, .. } => i128::from(*count),
            Self::RuleShare { basis_points, .. } => *basis_points,
            Self::DaysToReversal { days, .. } => i128::from(*days),
            Self::ReversalChainEntries { entries } => entries.len() as i128,
            Self::SubsequentEventAmount { mantissa, .. } => *mantissa,
            Self::DuplicateEntries { count, .. } => i128::from(*count),
            Self::DaysApart { days, .. } => i128::from(*days),
            Self::RelativeSizeFactor { basis_points, .. } => *basis_points,
            Self::SplitTotal { mantissa, .. } => *mantissa,
            Self::StructuredTransfers { mantissa, .. } => *mantissa,
            Self::RoundTrip { mantissa, .. } | Self::RoundTripCycle { mantissa, .. } => *mantissa,
            Self::CircularFlow { mantissa, .. }
            | Self::LayeredFlow { mantissa, .. }
            | Self::PartyCircularFlow { mantissa, .. }
            | Self::PartyLayeredFlow { mantissa, .. } => *mantissa,
            Self::FirstDigitPopulation { counts } => {
                counts.iter().map(|&count| i128::from(count)).sum()
            }
            Self::DigitPopulation { counts } => counts.iter().map(|&count| i128::from(count)).sum(),
            Self::FirstDigitMad { mad_1e9, .. } | Self::DigitMad { mad_1e9, .. } => {
                i128::from(*mad_1e9)
            }
        }
    }

    pub(crate) fn scale(&self) -> u8 {
        match self {
            Self::FirstDigitMad { .. } | Self::DigitMad { .. } => 9,
            Self::TracedAmount { scale, .. }
            | Self::InvestorPrincipal { scale, .. }
            | Self::UnresolvedInvestorCash { scale, .. }
            | Self::CapitalizedExpense { scale, .. }
            | Self::IntercompanyUndeclared { scale, .. }
            | Self::StaleInventory { scale, .. }
            | Self::InsolvencyDeficit { scale, .. }
            | Self::ValuedInsolvencyDeficit { scale, .. }
            | Self::CashFlowShortfall { scale, .. }
            | Self::ScheduledCashFlowShortfall { scale, .. }
            | Self::SubsequentEventAmount { scale, .. }
            | Self::UnrecordedLiabilityAmount { scale, .. }
            | Self::AgedOpenAmount { scale, .. }
            | Self::SplitTotal { scale, .. }
            | Self::StructuredTransfers { scale, .. }
            | Self::RoundTrip { scale, .. }
            | Self::RoundTripCycle { scale, .. }
            | Self::CircularFlow { scale, .. }
            | Self::LayeredFlow { scale, .. }
            | Self::PartyCircularFlow { scale, .. }
            | Self::PartyLayeredFlow { scale, .. } => *scale,
            _ => 0,
        }
    }
}

pub(super) fn party_citations(
    hops: &[(u128, u128)],
    accounts: &BTreeSet<u128>,
    destination: Option<u128>,
) -> Vec<(u8, u128)> {
    let mut citations = Vec::with_capacity(hops.len() * 2 + 1);
    for &(entry, node) in hops {
        citations.push((1, entry));
        if accounts.contains(&node) {
            citations.push((3, node));
        }
    }
    if let Some(node) = destination.filter(|node| accounts.contains(node)) {
        citations.push((3, node));
    }
    citations
}

/// One independently reproduced finding. An entry citation, when present,
/// precedes the statistic's ordered leg citations or authenticated period cite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProcedureFinding {
    /// The primary entry citation, absent for account or population findings.
    pub entry: Option<u128>,
    /// The registered severity tag: 0 (Info), 1 (Low), 2 (Medium), 3 (High), or 4 (Critical).
    pub severity: u8,
    pub statistic: VerifiedProcedureStatistic,
    pub population: u64,
    pub narrative: String,
}

impl VerifiedProcedureFinding {
    /// Numerical groups can share their first entry, so compare their entire
    /// ordered citation list. Other supported multi-finding profiles have a
    /// distinct first citation; its tag and little-endian identity suffice.
    pub(super) fn citation_order(&self) -> Vec<Vec<u8>> {
        if let VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
            accounts,
            entries,
            documents,
            ..
        }
        | VerifiedProcedureStatistic::ValuedInsolvencyDeficit {
            accounts,
            entries,
            documents,
            ..
        } = &self.statistic
        {
            let mut cites = Vec::new();
            for account in accounts {
                let mut cite = Writer::default();
                cite.u8(3).u128(*account);
                cites.push(cite.buf);
            }
            for entry in entries {
                let mut cite = Writer::default();
                cite.u8(1).u128(*entry);
                cites.push(cite.buf);
            }
            for document in documents {
                let mut cite = Writer::default();
                cite.u8(5).fixed(document);
                cites.push(cite.buf);
            }
            return cites;
        }
        if let VerifiedProcedureStatistic::IntercompanyUndeclared {
            account,
            ordinal,
            period,
            ..
        } = &self.statistic
        {
            let Some(entry) = self.entry else {
                return Vec::new();
            };
            let mut first = Writer::default();
            first.u8(1).u128(entry);
            let mut leg = Writer::default();
            leg.u8(2).u128(entry).u16(*ordinal);
            let mut account_cite = Writer::default();
            account_cite.u8(3).u128(*account);
            let mut cites = vec![first.buf, leg.buf, account_cite.buf];
            if let Some(period) = period {
                let mut cite = Writer::default();
                cite.u8(4).bytes(period.as_bytes());
                cites.push(cite.buf);
            }
            return cites;
        }
        if let VerifiedProcedureStatistic::AgedOpenAmount { account, legs, .. }
        | VerifiedProcedureStatistic::StaleInventory { account, legs, .. } = &self.statistic
        {
            let mut account_cite = vec![3];
            account_cite.extend_from_slice(&account.to_le_bytes());
            let mut cites = vec![account_cite];
            for (entry, ordinal) in legs {
                let mut cite = vec![2];
                cite.extend_from_slice(&entry.to_le_bytes());
                cite.extend_from_slice(&ordinal.to_le_bytes());
                cites.push(cite);
            }
            return cites;
        }
        let citations: Vec<(u8, [u8; 16])> = match &self.statistic {
            VerifiedProcedureStatistic::PartyCircularFlow {
                hops,
                account_citations,
                ..
            } => party_citations(hops, account_citations, None)
                .into_iter()
                .map(|(tag, id)| (tag, id.to_le_bytes()))
                .collect(),
            VerifiedProcedureStatistic::PartyLayeredFlow {
                hops,
                account_citations,
                destination,
                ..
            } => party_citations(hops, account_citations, Some(*destination))
                .into_iter()
                .map(|(tag, id)| (tag, id.to_le_bytes()))
                .collect(),
            VerifiedProcedureStatistic::InvestorPrincipal {
                accounts, entries, ..
            }
            | VerifiedProcedureStatistic::InsolvencyDeficit {
                accounts, entries, ..
            }
            | VerifiedProcedureStatistic::CashFlowShortfall {
                accounts, entries, ..
            } => accounts
                .iter()
                .map(|account| (3, account.to_le_bytes()))
                .chain(entries.iter().map(|entry| (1, entry.to_le_bytes())))
                .collect(),
            VerifiedProcedureStatistic::UnresolvedInvestorCash {
                accounts, entries, ..
            } => entries
                .iter()
                .map(|entry| (1, entry.to_le_bytes()))
                .chain(accounts.iter().map(|account| (3, account.to_le_bytes())))
                .collect(),
            VerifiedProcedureStatistic::SuspenseAge {
                account, entries, ..
            } => {
                let mut citations = vec![(3, account.to_le_bytes())];
                citations.extend(entries.iter().map(|entry| (1, entry.to_le_bytes())));
                citations
            }
            VerifiedProcedureStatistic::CapitalizedExpense {
                capital_asset,
                cost_accounts,
                ..
            } => {
                let mut citations: Vec<_> = self
                    .entry
                    .map(|entry| (1, entry.to_le_bytes()))
                    .into_iter()
                    .collect();
                citations.push((3, capital_asset.to_le_bytes()));
                citations.extend(
                    cost_accounts
                        .iter()
                        .map(|account| (3, account.to_le_bytes())),
                );
                citations
            }
            VerifiedProcedureStatistic::RoundTrip {
                outbound,
                returned,
                from,
                to,
                ..
            } => vec![
                (1, outbound.to_le_bytes()),
                (1, returned.to_le_bytes()),
                (3, from.to_le_bytes()),
                (3, to.to_le_bytes()),
            ],
            VerifiedProcedureStatistic::RoundTripCycle { hops, .. }
            | VerifiedProcedureStatistic::CircularFlow { hops, .. } => hops
                .iter()
                .flat_map(|(entry, account)| [(1, entry.to_le_bytes()), (3, account.to_le_bytes())])
                .collect(),
            VerifiedProcedureStatistic::LayeredFlow {
                hops, destination, ..
            } => {
                let mut citations: Vec<_> = hops
                    .iter()
                    .flat_map(|(entry, account)| {
                        [(1, entry.to_le_bytes()), (3, account.to_le_bytes())]
                    })
                    .collect();
                citations.push((3, destination.to_le_bytes()));
                citations
            }
            VerifiedProcedureStatistic::StructuredTransfers {
                from, to, entries, ..
            } => {
                let mut citations = vec![(3, to.to_le_bytes()), (3, from.to_le_bytes())];
                citations.extend(entries.iter().map(|entry| (1, entry.to_le_bytes())));
                citations
            }
            VerifiedProcedureStatistic::RelativeSizeFactor {
                largest_entry,
                second_entry,
                account,
                ..
            } => {
                let mut citations = vec![(1, largest_entry.to_le_bytes())];
                if largest_entry != second_entry {
                    citations.push((1, second_entry.to_le_bytes()));
                }
                if let Some(account) = account {
                    citations.push((3, account.to_le_bytes()));
                }
                citations
            }
            VerifiedProcedureStatistic::SplitTotal { entries, .. }
            | VerifiedProcedureStatistic::ReversalChainEntries { entries } => entries
                .iter()
                .map(|entry| (1, entry.to_le_bytes()))
                .collect(),
            VerifiedProcedureStatistic::DaysToReversal {
                original, reversal, ..
            } => vec![
                (1, (*original).min(*reversal).to_le_bytes()),
                (1, (*original).max(*reversal).to_le_bytes()),
            ],
            VerifiedProcedureStatistic::AccountRoundLegs { account, .. }
            | VerifiedProcedureStatistic::TracedAmount { account, .. } => {
                vec![(3, account.to_le_bytes())]
            }
            _ => self
                .entry
                .map(|entry| (1, entry.to_le_bytes()))
                .into_iter()
                .collect(),
        };
        citations
            .into_iter()
            .map(|(tag, identity)| {
                let mut cite = vec![tag];
                cite.extend_from_slice(&identity);
                cite
            })
            .collect()
    }
}
