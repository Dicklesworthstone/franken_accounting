//! Independent replay of JET, duplicate, number, graph, tracing and Benford procedures.
//!
//! The complete journal prefix supplies the population; native read witnesses
//! and the producer's findings supply no arithmetic or period metadata. These
//! profiles accept `jet.round_amounts` and `jet.period_end_timing` v1 without an
//! effective-date cutoff, and v2 with an optional inclusive cutoff. Same-day
//! duplicates v1 uses the all-date population and no parameters. Different-date
//! duplicates v1 pairs each posting with its nearest later unrelated occurrence
//! within the inclusive `window_days` parameter. Benford digit profiles v2 select
//! one currency, side and optional account type from the all-date population,
//! with exact fixed-point statistics. Round-amount density v1 compares each
//! account's nonzero legs with the book's rate using exact integer thresholds.
//! Weekend v1 uses the literal document date when present and the effective
//! date otherwise, including dates outside a declared fiscal calendar.
//! Suspense aging v3 reconstructs unsettled items at an optional effective
//! cutoff and uses the account roles declared at the recorded frontier.
//! Capitalization v2 screens live fixed-asset debits against expense and
//! accrued-expense credits using the same historical chart and role controls.
//! Inventory aging v3 uses authenticated inventory roles and credit relief
//! within the selected effective window. Balance-sheet solvency v3 preserves
//! signed contra-account balances and applies a declared haircut per native
//! unit, or independently replays documented valuation schedules with explicit
//! dates, supersession and entity scope. Instrument subjects bind to their
//! journaled REA declaration, carrying account and registered native unit.
//! Cash-flow solvency v6 independently chooses the unscheduled as-of screen
//! or the complete live inline maturity schedule. It preserves entity/unit
//! partitions, installment settlement relief and recorded evidence intake;
//! document contents, external terms truth and legal sufficiency are unjudged.
//! Post-closing v1
//! reconstructs the first journaled close of each period and compares it with
//! each live posting's recording sequence. Unusual-accounts v2 independently
//! counts undirected debit/credit pairs once per live entry against the
//! authenticated chart, including split and reciprocal legs.
//! Preparer rarity and manual-versus-rule v1 count live entry/account incidence
//! from authenticated author and origin metadata. Large-round reversal v1,
//! reversal patterns v2 and subsequent events v3 retain correction history;
//! subsequent events reconstruct the latest close/reopen of each boundary.
//! Relative-size
//! factor and threshold splitting v1 reconstruct party dimensions from original
//! legs and independently reproduce exact ratios and complete greedy windows.
//! Graph structuring v2 independently conserves both original leg margins in
//! every native-unit/legal-entity partition and reconstructs consecutive-gap
//! transfer chains from the complete all-date live posting population.
//! Unrecorded-liability v2 screens live Expense/Liability postings against the
//! authenticated document period's exclusive end, preserving original unit
//! scales and leg-order ties; it does not establish absence of a prior accrual.
//! LIBR v2 requires
//! its account/source handles and effective claim date, and reconstructs one native-unit/entity
//! stream under its declared intraday and replenishment laws. FIFO and LIFO v2
//! independently consume the older clean, source and newer clean money under
//! the same authenticated movement and intraday contract. Pro-rata v2 divides
//! withdrawals under the exact two-share LargestRemainder law. The cutoff selects
//! postings before reversal liveness
//! while the input commitment retains every visible entry at the frontier.
//! Replacement identities require a later authenticated reversal, replacement,
//! or non-migration settlement reference; the ambiguous historical key namespace
//! is never inferred from producer output or an unreferenced payload.
//! It proves the statistical computation and decision-card encoding, not fraud,
//! approval admission, policy activation, or authenticity of source documents.

use std::collections::{BTreeMap, BTreeSet};

use super::{MAX_REPORT_BUNDLE_BYTES, ReportError, failed, text};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};

mod account_screens;
mod aging;
mod balance_screens;
mod benford;
mod benford_digits;
pub(super) mod cash_flow_solvency;
mod correction_history;
mod cutoff;
mod different_dates;
pub(super) mod intercompany;
mod jet;
mod journal_metadata;
mod libr;
mod number_analytics;
mod ordered;
pub(super) mod party_graph;
pub(super) mod ponzi;
mod post_closing;
mod pro_rata;
mod round_density;
mod round_trips;
mod structuring;
mod temporal_graph;
mod unusual_accounts;
pub(super) mod valuation;
pub(super) use post_closing::period_transitions;

const FORMAT: &[u8] = b"fa:procedure-certificate:v1";
const EXTENDED_FORMAT: &[u8] = b"fa:procedure-certificate:v2";
const OUTPUT_FORMAT: &[u8] = b"fa:procedure-output:v1";
const DIGEST_DOMAIN: &[u8] = b"fa:procedure-certificate-digest:v1";
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const MAX_FINDINGS: usize = 100_000;
const MAX_CITES: usize = 4096;

/// The exact supported procedure and its independently checked parameter.
/// This is a verifier result type, not a new certificate wire discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedProcedureParameters {
    RoundAmounts {
        round_power: u32,
    },
    PeriodEndTiming {
        window_days: u32,
    },
    PostClosing,
    /// Literal document date, or effective date when no document date exists.
    Weekend,
    SuspenseAging {
        max_age_days: u32,
    },
    ExpenseCapitalization,
    /// Positive role-selected legs without a native declared reciprocal pair.
    IntercompanyCoverage,
    InventoryAging {
        stale_days: u32,
    },
    /// Signed native book balances, with a declared haircut on positive assets.
    BalanceSheetSolvency {
        fair_value_haircut_bps: u32,
    },
    /// Per-entity cash against live inline maturities or the unscheduled book basis.
    CashFlowSolvency {
        horizon_days: u32,
    },
    /// Posted principal, with cash attribution and explicit v5 transfer law.
    PonziNetInvestment {
        cohort_window_days: u32,
    },
    /// Document and effective dates resolved only from authenticated periods.
    PeriodBoundary,
    UnrecordedLiabilities {
        window_days: u32,
    },
    UnusualAccounts {
        max_pair_count: u32,
        min_population: u32,
    },
    UnusualPreparers {
        max_preparer_count: u32,
        min_account_entries: u32,
    },
    ManualVsRule {
        min_account_entries: u32,
        min_rule_share_bps: u32,
    },
    LargeRoundReversals {
        round_power: u32,
        window_days: u32,
    },
    ReversalPatterns,
    SubsequentEvents {
        min_amount: i128,
        window_days: u32,
    },
    SameSameSame,
    OpenItemsAging {
        edges: [u32; 3],
    },
    SameSameDifferent {
        window_days: u32,
    },
    RoundAmountDensity {
        min_legs: u32,
        round_power: u32,
        z_squared: u32,
    },
    RelativeSizeFactor {
        min_rsf_bps: u32,
        min_subset_size: u32,
    },
    ThresholdSplitting {
        currency_iso4217: u32,
        floor: i128,
        min_count: u32,
        threshold: i128,
        window_days: u32,
    },
    GraphStructuring {
        currency_iso4217: u32,
        floor: i128,
        min_count: u32,
        threshold: i128,
        window_days: u32,
    },
    /// Chronological asset-account pairing at two hops, or bounded canonical
    /// temporal cycles when the requested maximum is three through eight.
    GraphRoundTrips {
        max_hops: u32,
        max_search_steps: u32,
        period_end_days: u32,
        window_days: u32,
    },
    GraphCircularFlows {
        max_hops: u32,
        min_retention_bps: u32,
        window_days: u32,
    },
    GraphLayering {
        min_hops: u32,
        min_passthrough_bps: u32,
        window_days: u32,
    },
    GraphPartyCircularFlows {
        max_hops: u32,
        min_retention_bps: u32,
        window_days: u32,
    },
    GraphPartyLayering {
        min_hops: u32,
        min_passthrough_bps: u32,
        window_days: u32,
    },
    TraceLibr {
        intraday_order: u32,
        replenishment: u32,
        account: u128,
        source: u128,
    },
    TraceFifo {
        intraday_order: u32,
        account: u128,
        source: u128,
    },
    TraceLifo {
        intraday_order: u32,
        account: u128,
        source: u128,
    },
    TraceProRata {
        intraday_order: u32,
        account: u128,
        source: u128,
    },
    FirstDigit {
        account_type: u32,
        currency_iso4217: u32,
        mad_acceptable: u32,
        mad_close: u32,
        mad_marginal: u32,
        min_population: u32,
        side: u32,
    },
    SecondDigit {
        account_type: u32,
        currency_iso4217: u32,
        mad_acceptable: u32,
        mad_close: u32,
        mad_marginal: u32,
        min_population: u32,
        side: u32,
    },
    FirstTwoDigits {
        account_type: u32,
        currency_iso4217: u32,
        mad_acceptable: u32,
        mad_close: u32,
        mad_marginal: u32,
        min_population: u32,
        side: u32,
    },
}

impl VerifiedProcedureParameters {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::RoundAmounts { .. } => "jet.round_amounts",
            Self::PeriodEndTiming { .. } => "jet.period_end_timing",
            Self::PostClosing => "jet.post_closing",
            Self::Weekend => "jet.weekend",
            Self::SuspenseAging { .. } => "jet.suspense_aging",
            Self::ExpenseCapitalization => "expense.capitalization",
            Self::IntercompanyCoverage => "recon.intercompany",
            Self::InventoryAging { .. } => "aging.inventory",
            Self::BalanceSheetSolvency { .. } => "solvency.balance_sheet_test",
            Self::CashFlowSolvency { .. } => "solvency.cash_flow_test",
            Self::PonziNetInvestment { .. } => "ponzi.net_investment",
            Self::PeriodBoundary => "cutoff.period_boundary",
            Self::UnrecordedLiabilities { .. } => "completeness.unrecorded_liabilities",
            Self::UnusualAccounts { .. } => "jet.unusual_accounts",
            Self::UnusualPreparers { .. } => "jet.unusual_preparers",
            Self::ManualVsRule { .. } => "jet.manual_vs_rule",
            Self::LargeRoundReversals { .. } => "jet.large_round_reversals",
            Self::ReversalPatterns => "reversal.patterns",
            Self::SubsequentEvents { .. } => "events.subsequent",
            Self::SameSameSame => "duplicates.same_same_same",
            Self::OpenItemsAging { .. } => "aging.open_items",
            Self::SameSameDifferent { .. } => "duplicates.same_same_different",
            Self::RoundAmountDensity { .. } => "numbers.round_amount_density",
            Self::RelativeSizeFactor { .. } => "numbers.relative_size_factor",
            Self::ThresholdSplitting { .. } => "numbers.threshold_splitting",
            Self::GraphStructuring { .. } => "graph.structuring",
            Self::GraphRoundTrips { .. } => "graph.round_trips",
            Self::GraphCircularFlows { .. } => "graph.circular_flows",
            Self::GraphLayering { .. } => "graph.layering",
            Self::GraphPartyCircularFlows { .. } => "graph.party_circular_flows",
            Self::GraphPartyLayering { .. } => "graph.party_layering",
            Self::TraceLibr { .. } => "trace.libr",
            Self::TraceFifo { .. } => "trace.fifo",
            Self::TraceLifo { .. } => "trace.lifo",
            Self::TraceProRata { .. } => "trace.pro_rata",
            Self::FirstDigit { .. } => "benford.first_digit",
            Self::SecondDigit { .. } => "benford.second_digit",
            Self::FirstTwoDigits { .. } => "benford.first_two_digits",
        }
    }

    pub(crate) fn evidence(self) -> &'static str {
        match self {
            Self::RoundAmounts { .. } => "FA-EVID-L01",
            Self::PeriodEndTiming { .. } => "FA-EVID-L02",
            Self::PostClosing => "FA-EVID-L03",
            Self::Weekend => "FA-EVID-L04",
            Self::SuspenseAging { .. } => "FA-EVID-L28",
            Self::ExpenseCapitalization => "FA-EVID-L48",
            Self::IntercompanyCoverage => "FA-EVID-L41",
            Self::InventoryAging { .. } => "FA-EVID-L49",
            Self::BalanceSheetSolvency { .. } => "FA-EVID-L52",
            Self::CashFlowSolvency { .. } => "FA-EVID-L53",
            Self::PonziNetInvestment { .. } => "FA-EVID-L56",
            Self::PeriodBoundary => "FA-EVID-L11",
            Self::UnrecordedLiabilities { .. } => "FA-EVID-L44",
            Self::UnusualAccounts { .. } => "FA-EVID-L24",
            Self::UnusualPreparers { .. } => "FA-EVID-L25",
            Self::ManualVsRule { .. } => "FA-EVID-L26",
            Self::LargeRoundReversals { .. } => "FA-EVID-L27",
            Self::ReversalPatterns => "FA-EVID-L50",
            Self::SubsequentEvents { .. } => "FA-EVID-L45",
            Self::SameSameSame => "FA-EVID-L07",
            Self::OpenItemsAging { .. } => "FA-EVID-L12",
            Self::SameSameDifferent { .. } => "FA-EVID-L08",
            Self::RoundAmountDensity { .. } => "FA-EVID-L64",
            Self::RelativeSizeFactor { .. } => "FA-EVID-L32",
            Self::ThresholdSplitting { .. } => "FA-EVID-L33",
            Self::GraphStructuring { .. } => "FA-EVID-L14",
            Self::GraphRoundTrips { .. } => "FA-EVID-L13",
            Self::GraphCircularFlows { .. } => "FA-EVID-L34",
            Self::GraphLayering { .. } => "FA-EVID-L35",
            Self::GraphPartyCircularFlows { .. } => "FA-EVID-L67",
            Self::GraphPartyLayering { .. } => "FA-EVID-L66",
            Self::TraceLibr { .. } => "FA-EVID-L15",
            Self::TraceFifo { .. } => "FA-EVID-L16",
            Self::TraceLifo { .. } => "FA-EVID-L17",
            Self::TraceProRata { .. } => "FA-EVID-L18",
            Self::FirstDigit { .. } => "FA-EVID-L10",
            Self::SecondDigit { .. } => "FA-EVID-L30",
            Self::FirstTwoDigits { .. } => "FA-EVID-L31",
        }
    }

    /// Explicit bindings in the native contract's lexical name order.
    pub(crate) fn parameters(self) -> Vec<(&'static str, i128)> {
        let parameters = match self {
            Self::RoundAmounts { round_power } => vec![("round_power", round_power)],
            Self::PonziNetInvestment { cohort_window_days } => {
                vec![("cohort_window_days", cohort_window_days)]
            }
            Self::PeriodEndTiming { window_days }
            | Self::SameSameDifferent { window_days }
            | Self::UnrecordedLiabilities { window_days } => {
                vec![("window_days", window_days)]
            }
            Self::PostClosing
            | Self::Weekend
            | Self::ExpenseCapitalization
            | Self::IntercompanyCoverage
            | Self::PeriodBoundary
            | Self::ReversalPatterns
            | Self::SameSameSame => Vec::new(),
            Self::OpenItemsAging { edges } => vec![
                ("bucket_1", edges[0]),
                ("bucket_2", edges[1]),
                ("bucket_3", edges[2]),
            ],
            Self::SuspenseAging { max_age_days } => vec![("max_age_days", max_age_days)],
            Self::InventoryAging { stale_days } => vec![("stale_days", stale_days)],
            Self::BalanceSheetSolvency {
                fair_value_haircut_bps,
            } => vec![("fair_value_haircut_bps", fair_value_haircut_bps)],
            Self::CashFlowSolvency { horizon_days } => vec![("horizon_days", horizon_days)],
            Self::UnusualAccounts {
                max_pair_count,
                min_population,
            } => vec![
                ("max_pair_count", max_pair_count),
                ("min_population", min_population),
            ],
            Self::UnusualPreparers {
                max_preparer_count,
                min_account_entries,
            } => vec![
                ("max_preparer_count", max_preparer_count),
                ("min_account_entries", min_account_entries),
            ],
            Self::ManualVsRule {
                min_account_entries,
                min_rule_share_bps,
            } => vec![
                ("min_account_entries", min_account_entries),
                ("min_rule_share_bps", min_rule_share_bps),
            ],
            Self::LargeRoundReversals {
                round_power,
                window_days,
            } => vec![("round_power", round_power), ("window_days", window_days)],
            Self::SubsequentEvents {
                min_amount,
                window_days,
            } => {
                return vec![
                    ("min_amount", min_amount),
                    ("window_days", i128::from(window_days)),
                ];
            }
            Self::RoundAmountDensity {
                min_legs,
                round_power,
                z_squared,
            } => vec![
                ("min_legs", min_legs),
                ("round_power", round_power),
                ("z_squared", z_squared),
            ],
            Self::RelativeSizeFactor {
                min_rsf_bps,
                min_subset_size,
            } => vec![
                ("min_rsf_bps", min_rsf_bps),
                ("min_subset_size", min_subset_size),
            ],
            Self::GraphRoundTrips {
                max_hops,
                max_search_steps,
                period_end_days,
                window_days,
            } => vec![
                ("max_hops", max_hops),
                ("max_search_steps", max_search_steps),
                ("period_end_days", period_end_days),
                ("window_days", window_days),
            ],
            Self::GraphCircularFlows {
                max_hops,
                min_retention_bps,
                window_days,
            }
            | Self::GraphPartyCircularFlows {
                max_hops,
                min_retention_bps,
                window_days,
            } => vec![
                ("max_hops", max_hops),
                ("min_retention_bps", min_retention_bps),
                ("window_days", window_days),
            ],
            Self::GraphLayering {
                min_hops,
                min_passthrough_bps,
                window_days,
            }
            | Self::GraphPartyLayering {
                min_hops,
                min_passthrough_bps,
                window_days,
            } => vec![
                ("min_hops", min_hops),
                ("min_passthrough_bps", min_passthrough_bps),
                ("window_days", window_days),
            ],
            Self::ThresholdSplitting {
                currency_iso4217,
                floor,
                min_count,
                threshold,
                window_days,
            }
            | Self::GraphStructuring {
                currency_iso4217,
                floor,
                min_count,
                threshold,
                window_days,
            } => {
                return vec![
                    ("currency_iso4217", i128::from(currency_iso4217)),
                    ("floor", floor),
                    ("min_count", i128::from(min_count)),
                    ("threshold", threshold),
                    ("window_days", i128::from(window_days)),
                ];
            }
            Self::TraceLibr {
                intraday_order,
                replenishment,
                ..
            } => vec![
                ("intraday_order", intraday_order),
                ("replenishment", replenishment),
            ],
            Self::TraceFifo { intraday_order, .. }
            | Self::TraceLifo { intraday_order, .. }
            | Self::TraceProRata { intraday_order, .. } => {
                vec![("intraday_order", intraday_order)]
            }
            Self::FirstDigit {
                account_type,
                currency_iso4217,
                mad_acceptable,
                mad_close,
                mad_marginal,
                min_population,
                side,
            }
            | Self::SecondDigit {
                account_type,
                currency_iso4217,
                mad_acceptable,
                mad_close,
                mad_marginal,
                min_population,
                side,
            }
            | Self::FirstTwoDigits {
                account_type,
                currency_iso4217,
                mad_acceptable,
                mad_close,
                mad_marginal,
                min_population,
                side,
            } => vec![
                ("account_type", account_type),
                ("currency_iso4217", currency_iso4217),
                ("mad_acceptable", mad_acceptable),
                ("mad_close", mad_close),
                ("mad_marginal", mad_marginal),
                ("min_population", min_population),
                ("side", side),
            ],
        };
        parameters
            .into_iter()
            .map(|(name, value)| (name, i128::from(value)))
            .collect()
    }

    /// Exact native input bindings in lexical name order.
    pub(crate) fn inputs(self) -> Vec<(&'static str, String)> {
        if let Self::TraceLibr {
            account, source, ..
        }
        | Self::TraceFifo {
            account, source, ..
        }
        | Self::TraceLifo {
            account, source, ..
        }
        | Self::TraceProRata {
            account, source, ..
        } = self
        {
            vec![
                ("account", format!("{account:032x}")),
                ("source", format!("{source:032x}")),
            ]
        } else {
            Vec::new()
        }
    }

    pub(super) fn input_definitions(self) -> &'static [(&'static str, &'static str)] {
        if self.is_trace() { &libr::INPUTS } else { &[] }
    }

    pub(super) fn parameter_defaults(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::RoundAmounts { .. } => &[("round_power", 3)],
            Self::PonziNetInvestment { .. } => &[("cohort_window_days", 90)],
            Self::PeriodEndTiming { .. } => &[("window_days", 3)],
            Self::SameSameDifferent { .. } => &[("window_days", 30)],
            Self::UnrecordedLiabilities { .. } => &[("window_days", 45)],
            Self::PostClosing
            | Self::Weekend
            | Self::ExpenseCapitalization
            | Self::IntercompanyCoverage
            | Self::PeriodBoundary
            | Self::ReversalPatterns
            | Self::SameSameSame => &[],
            Self::OpenItemsAging { .. } => &aging::DEFAULTS,
            Self::SuspenseAging { .. } => &account_screens::SUSPENSE_DEFAULTS,
            Self::InventoryAging { .. } => &[("stale_days", 90)],
            Self::BalanceSheetSolvency { .. } => &[("fair_value_haircut_bps", 0)],
            Self::CashFlowSolvency { .. } => &[("horizon_days", 30)],
            Self::UnusualAccounts { .. } => &unusual_accounts::DEFAULTS,
            Self::UnusualPreparers { .. } => &jet::PREPARER_DEFAULTS,
            Self::ManualVsRule { .. } => &jet::MANUAL_DEFAULTS,
            Self::LargeRoundReversals { .. } => &jet::REVERSAL_DEFAULTS,
            Self::SubsequentEvents { .. } => &correction_history::SUBSEQUENT_DEFAULTS,
            Self::RoundAmountDensity { .. } => &round_density::DEFAULTS,
            Self::RelativeSizeFactor { .. } => &number_analytics::RSF_DEFAULTS,
            Self::ThresholdSplitting { .. } => &number_analytics::SPLIT_DEFAULTS,
            Self::GraphStructuring { .. } => &structuring::DEFAULTS,
            Self::GraphRoundTrips { .. } => &round_trips::DEFAULTS,
            Self::GraphCircularFlows { .. } | Self::GraphPartyCircularFlows { .. } => {
                &temporal_graph::CIRCULAR_DEFAULTS
            }
            Self::GraphLayering { .. } | Self::GraphPartyLayering { .. } => {
                &temporal_graph::LAYERING_DEFAULTS
            }
            Self::TraceLibr { .. } => &libr::DEFAULTS,
            Self::TraceFifo { .. } | Self::TraceLifo { .. } => &ordered::DEFAULTS,
            Self::TraceProRata { .. } => &pro_rata::DEFAULTS,
            Self::FirstDigit { .. } => &benford::DEFAULTS,
            Self::SecondDigit { .. } => &benford_digits::SECOND_DEFAULTS,
            Self::FirstTwoDigits { .. } => &benford_digits::FIRST_TWO_DEFAULTS,
        }
    }

    pub(super) fn supports_cutoff(self, version: u16) -> bool {
        matches!(self, Self::OpenItemsAging { .. }) && version == 1
            || matches!(
                self,
                Self::SuspenseAging { .. }
                    | Self::InventoryAging { .. }
                    | Self::BalanceSheetSolvency { .. }
                    | Self::IntercompanyCoverage
            ) && version == 3
            || matches!(self, Self::PonziNetInvestment { .. }) && version == 5
            || matches!(self, Self::CashFlowSolvency { .. }) && version == 6
            || version == 2
                && (self.is_trace()
                    || matches!(
                        self,
                        Self::RoundAmounts { .. } | Self::PeriodEndTiming { .. }
                    ))
    }

    pub(crate) fn is_trace(self) -> bool {
        matches!(
            self,
            Self::TraceLibr { .. }
                | Self::TraceFifo { .. }
                | Self::TraceLifo { .. }
                | Self::TraceProRata { .. }
        )
    }

    pub(crate) fn is_benford(self) -> bool {
        matches!(
            self,
            Self::FirstDigit { .. } | Self::SecondDigit { .. } | Self::FirstTwoDigits { .. }
        )
    }

    pub(crate) fn uses_leg_entities(self) -> bool {
        self.is_trace()
            || self.is_temporal_graph()
            || matches!(
                self,
                Self::GraphStructuring { .. }
                    | Self::GraphRoundTrips { .. }
                    | Self::PonziNetInvestment { .. }
                    | Self::CashFlowSolvency { .. }
                    | Self::BalanceSheetSolvency { .. }
            )
    }

    pub(crate) fn is_temporal_graph(self) -> bool {
        matches!(
            self,
            Self::GraphCircularFlows { .. }
                | Self::GraphLayering { .. }
                | Self::GraphPartyCircularFlows { .. }
                | Self::GraphPartyLayering { .. }
        )
    }

    pub(crate) fn is_party_graph(self) -> bool {
        matches!(
            self,
            Self::GraphPartyCircularFlows { .. } | Self::GraphPartyLayering { .. }
        )
    }

    pub(crate) fn is_number_analytics(self) -> bool {
        matches!(
            self,
            Self::RelativeSizeFactor { .. } | Self::ThresholdSplitting { .. }
        )
    }

    pub(crate) fn is_override_jet(self) -> bool {
        matches!(
            self,
            Self::UnusualPreparers { .. }
                | Self::ManualVsRule { .. }
                | Self::LargeRoundReversals { .. }
        )
    }

    pub(crate) fn is_correction_history(self) -> bool {
        matches!(self, Self::ReversalPatterns | Self::SubsequentEvents { .. })
    }

    pub(crate) fn is_account_screen(self) -> bool {
        matches!(
            self,
            Self::SuspenseAging { .. } | Self::ExpenseCapitalization
        )
    }

    pub(crate) fn is_intercompany(self) -> bool {
        matches!(self, Self::IntercompanyCoverage)
    }

    pub(crate) fn is_investor(self) -> bool {
        matches!(self, Self::PonziNetInvestment { .. })
    }

    pub(crate) fn is_balance_screen(self) -> bool {
        matches!(
            self,
            Self::InventoryAging { .. }
                | Self::BalanceSheetSolvency { .. }
                | Self::CashFlowSolvency { .. }
        )
    }

    pub(crate) fn complexity(self) -> &'static str {
        match self {
            Self::RoundAmounts { .. } => "O(legs)",
            Self::PeriodEndTiming { .. } | Self::PeriodBoundary | Self::Weekend => "O(entries)",
            Self::PostClosing => "O(entries + transitions)",
            Self::SubsequentEvents { .. } => {
                "O(entries log entries + legs + periods log periods + entries × periods)"
            }
            Self::OpenItemsAging { .. } => "O(open items)",
            Self::SuspenseAging { .. } => {
                "O((entries + legs + applications) log (entries + legs + applications))"
            }
            Self::UnusualAccounts { .. } => "O(legs log legs + account_pairs log account_pairs)",
            Self::SameSameSame
            | Self::ExpenseCapitalization
            | Self::IntercompanyCoverage
            | Self::InventoryAging { .. }
            | Self::BalanceSheetSolvency { .. }
            | Self::CashFlowSolvency { .. }
            | Self::PonziNetInvestment { .. }
            | Self::UnrecordedLiabilities { .. }
            | Self::SameSameDifferent { .. }
            | Self::UnusualPreparers { .. }
            | Self::ManualVsRule { .. }
            | Self::LargeRoundReversals { .. }
            | Self::ReversalPatterns
            | Self::RoundAmountDensity { .. }
            | Self::RelativeSizeFactor { .. }
            | Self::ThresholdSplitting { .. } => "O(legs log legs)",
            Self::GraphStructuring { .. } => {
                "O(posting_legs log posting_legs + allocation_cells log debit_legs + flow_legs log flow_legs)"
            }
            Self::GraphRoundTrips { .. }
            | Self::GraphCircularFlows { .. }
            | Self::GraphLayering { .. }
            | Self::GraphPartyCircularFlows { .. }
            | Self::GraphPartyLayering { .. } => {
                "O(posting_legs log posting_legs + allocation_cells log debit_legs + flow_legs log flow_legs + max_search_steps * max_hops)"
            }
            Self::FirstDigit { .. } | Self::SecondDigit { .. } | Self::FirstTwoDigits { .. } => {
                "O(legs)"
            }
            Self::TraceLibr { .. }
            | Self::TraceFifo { .. }
            | Self::TraceLifo { .. }
            | Self::TraceProRata { .. } => "O(posting_legs log entities + movements log movements)",
        }
    }
}

pub(super) struct Certificate<'a> {
    pub source: &'a [u8],
    pub registry_digest: [u8; 32],
    pub output: &'a [u8],
    pub digest: [u8; 32],
    pub parameters: VerifiedProcedureParameters,
    pub version: u16,
    book: [u8; 16],
    known_at: u64,
    pub(super) effective_through: Option<i32>,
}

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

fn party_citations(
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
    fn citation_order(&self) -> Vec<Vec<u8>> {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProcedure {
    pub procedure: String,
    pub version: u16,
    pub book_id: [u8; 16],
    pub known_at: u64,
    /// Inclusive effective-date selection, independently applied before
    /// reversal liveness. Controls remain part of the authenticated population.
    pub effective_through: Option<i32>,
    pub parameters: VerifiedProcedureParameters,
    /// Every visible entry, including controls, reservations and reversals.
    pub population: u64,
    /// Registered entry-work charges. Most profiles visit live postings;
    /// correction-history profiles visit the complete recorded population.
    pub live_entries: u64,
    pub live_legs: u64,
    /// Reconstructed native comparison charges, including correction lineage.
    pub comparisons: u64,
    pub findings: Vec<VerifiedProcedureFinding>,
    pub parameters_digest: [u8; 32],
    pub inputs_digest: [u8; 32],
    pub findings_digest: [u8; 32],
    /// Bound to the disclosed SoD policy bytes, not proof of its activation.
    pub policy_oid: [u8; 32],
    pub decision_card: Vec<u8>,
    pub decision_card_digest: [u8; 32],
}

/// A posting's period resolved from authenticated declarations and its
/// canonical period discriminator, never the mutable period projection.
#[derive(Clone)]
pub(super) struct EntryPeriod {
    pub code: String,
    pub effective: i32,
    pub end: i32,
    pub document: Option<DocumentPeriod>,
}

/// The document date is authenticated even when its fiscal year has not been
/// declared. Missing period coverage is refused only for a live posting.
#[derive(Clone)]
pub(super) struct DocumentPeriod {
    pub date: i32,
    pub code: Option<String>,
    pub end: Option<i32>,
}

/// A period transition decoded from its original control payload and checked
/// against the complete historical period state, never a mutable projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeriodTransition {
    pub period: String,
    pub to: u8,
}

/// Authenticated entry facts, selected at the certificate's exact frontier.
#[derive(Clone)]
pub(super) struct Entry {
    pub identity: u128,
    pub digest: [u8; 32],
    pub recorded_at: u64,
    pub effective: Option<i32>,
    pub class: u16,
    pub legs: Vec<(u32, i128)>,
    /// Account and debit/credit identity, in the same original leg order.
    pub leg_accounts: Vec<(u128, bool)>,
    pub supersession: Vec<(u128, [u8; 32], u8)>,
    /// EntryRefs from authenticated application payloads, not output rows.
    pub settlements: Vec<(u128, [u8; 32])>,
    pub period: Option<EntryPeriod>,
    pub transition: Option<PeriodTransition>,
}

/// Original-leg tracing and graph metadata from the complete authenticated source.
#[derive(Clone, Default)]
pub(super) struct TraceContext {
    pub account_normal_balances: BTreeMap<u128, u8>,
    pub entries: BTreeMap<u128, TraceEntryFacts>,
    /// Complete Party declarations and original dimension lists, only for
    /// the investor profile; no identity is taken from a producer finding.
    pub investors: Option<ponzi::Context>,
    /// PAID keeps raw party cardinality and its own dimension binding law.
    pub paid: Option<party_graph::Context>,
    /// Original inline maturity bytes, application legs and recorded intake.
    pub cash_flow: Option<cash_flow_solvency::Context>,
    /// Dated account valuations and their authenticated evidence intake.
    pub valuations: Option<valuation::Context>,
}

#[derive(Clone, Default)]
pub(super) struct TraceEntryFacts {
    /// All legal-entity values per original leg; live replay rejects duplicates.
    pub entities: Vec<Vec<u128>>,
    /// Original evidence OIDs, never inferred from findings or document text.
    pub evidence: BTreeSet<[u8; 32]>,
}

/// Observed principal and source kind from each immutable entry payload.
/// These facts do not assert current authority or prove rule execution.
#[derive(Clone, Copy)]
pub(super) struct EntryFacts {
    pub principal: u128,
    pub origin: u8,
}

pub(super) struct Registry {
    pub unit_scales: BTreeMap<u32, u8>,
    pub unit_currencies: BTreeMap<u32, u16>,
    /// From authenticated historical chart controls, populated after replay.
    pub account_types: BTreeMap<u128, u8>,
    pub account_codes: BTreeMap<u128, String>,
    /// Assignments replayed from immutable controls at the historical frontier.
    pub account_roles: BTreeMap<u128, BTreeSet<String>>,
    /// First party dimension on each original leg, independently decoded from
    /// authenticated payloads. Empty for procedures that do not need parties.
    pub leg_parties: BTreeMap<u128, Vec<Option<u128>>>,
    pub entry_facts: BTreeMap<u128, EntryFacts>,
    pub trace: Option<TraceContext>,
    /// The independently replayed historical residuals for aging, never
    /// native witness rows or producer-supplied bucket totals.
    pub open_items: Option<Vec<super::open_items::VerifiedOpenItem>>,
    pub policy_oid: [u8; 32],
}

fn framed_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    hash_parts(domain, &[&(bytes.len() as u32).to_le_bytes(), bytes])
}

pub(super) fn recognizes(bytes: &[u8]) -> bool {
    bytes.starts_with(&(FORMAT.len() as u32).to_le_bytes())
        && bytes
            .get(4..4 + FORMAT.len())
            .is_some_and(|format| format == FORMAT || format == EXTENDED_FORMAT)
}

pub(super) fn decode(bytes: &[u8]) -> Result<Certificate<'_>, ReportError> {
    if bytes.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "procedure certificate exceeds 64 MiB",
        ));
    }
    let mut r = Reader::new(bytes);
    let format = r.bytes(64, "procedure.format")?;
    if format != FORMAT && format != EXTENDED_FORMAT {
        return Err(failed(
            "supported_report",
            "unsupported procedure certificate format",
        ));
    }
    let source = r.bytes(MAX_REPORT_BUNDLE_BYTES, "procedure.source")?;
    // Retained for native replay only: this witness never establishes approval
    // authority or contributes facts to the independent statistical fold.
    r.bytes(1024 * 1024, "procedure.approval_witness")?;
    let extended = format == EXTENDED_FORMAT;
    if extended {
        // These six native population witnesses remain opaque. The admitted
        // numeric/account-pair/investor profiles use authenticated journal/chart/units,
        // independently reconstructed from source; no REA or attestation fact
        // is taken from these native-only replay witnesses. Investor Party names
        // and identities come from authenticated historical schema records.
        if r.count(6, 4, "procedure.extended_inputs")? != 6 {
            return Err(failed(
                "procedure_profile",
                "extended procedures require six native witnesses",
            ));
        }
        for _ in 0..6 {
            r.bytes(1024 * 1024, "procedure.extended_input")?;
        }
    }
    let registry_digest = r.fixed("procedure.registry")?;
    r.u128("procedure.producer")?;
    r.fixed::<32>("procedure.capability_commitment")?;
    let output = r.bytes(MAX_OUTPUT, "procedure.output")?;
    let digest = r.fixed("procedure.digest")?;
    r.finish("procedure certificate")?;
    if framed_hash(DIGEST_DOMAIN, &bytes[..bytes.len() - 32]) != digest {
        return Err(failed(
            "certificate_digest",
            "procedure certificate commitment differs",
        ));
    }
    let mut question = Reader::new(output);
    if question.bytes(64, "procedure.output_format")? != OUTPUT_FORMAT {
        return Err(failed("procedure_profile", "unsupported procedure output"));
    }
    let id = text(&mut question, 128, "procedure.id")?;
    let (evidence, parameter) = match id {
        "jet.round_amounts" => ("FA-EVID-L01", Some(("round_power", 30))),
        "jet.period_end_timing" => ("FA-EVID-L02", Some(("window_days", u32::MAX))),
        "jet.post_closing" => ("FA-EVID-L03", None),
        "jet.weekend" => ("FA-EVID-L04", None),
        "jet.suspense_aging" => ("FA-EVID-L28", Some(("max_age_days", u32::MAX))),
        "expense.capitalization" => ("FA-EVID-L48", None),
        "recon.intercompany" => ("FA-EVID-L41", None),
        "aging.inventory" => ("FA-EVID-L49", Some(("stale_days", u32::MAX))),
        "solvency.balance_sheet_test" => ("FA-EVID-L52", Some(("fair_value_haircut_bps", 10_000))),
        "solvency.cash_flow_test" => ("FA-EVID-L53", Some(("horizon_days", i32::MAX as u32))),
        "ponzi.net_investment" => ("FA-EVID-L56", Some(("cohort_window_days", u32::MAX))),
        "cutoff.period_boundary" => ("FA-EVID-L11", None),
        "completeness.unrecorded_liabilities" => ("FA-EVID-L44", Some(("window_days", u32::MAX))),
        "jet.unusual_accounts" => ("FA-EVID-L24", None),
        "jet.unusual_preparers" => ("FA-EVID-L25", None),
        "jet.manual_vs_rule" => ("FA-EVID-L26", None),
        "jet.large_round_reversals" => ("FA-EVID-L27", None),
        "reversal.patterns" => ("FA-EVID-L50", None),
        "events.subsequent" => ("FA-EVID-L45", None),
        "duplicates.same_same_same" => ("FA-EVID-L07", None),
        "aging.open_items" => ("FA-EVID-L12", None),
        "duplicates.same_same_different" => ("FA-EVID-L08", Some(("window_days", u32::MAX))),
        "numbers.round_amount_density" => ("FA-EVID-L64", None),
        "numbers.relative_size_factor" => ("FA-EVID-L32", None),
        "numbers.threshold_splitting" => ("FA-EVID-L33", None),
        "graph.structuring" => ("FA-EVID-L14", None),
        "graph.round_trips" => ("FA-EVID-L13", None),
        "graph.circular_flows" => ("FA-EVID-L34", None),
        "graph.layering" => ("FA-EVID-L35", None),
        "graph.party_circular_flows" => ("FA-EVID-L67", None),
        "graph.party_layering" => ("FA-EVID-L66", None),
        "trace.libr" => ("FA-EVID-L15", None),
        "trace.fifo" => ("FA-EVID-L16", None),
        "trace.lifo" => ("FA-EVID-L17", None),
        "trace.pro_rata" => ("FA-EVID-L18", None),
        "benford.first_digit" => ("FA-EVID-L10", None),
        "benford.second_digit" => ("FA-EVID-L30", None),
        "benford.first_two_digits" => ("FA-EVID-L31", None),
        _ => {
            return Err(failed(
                "procedure_profile",
                "supported statistical profiles are JET round-amount/period-end v1/v2, post-closing, weekend and preparer/manual-origin/round-reversal v1, suspense aging v3, inventory aging and signed book-basis or account-valued balance-sheet solvency v3, expense capitalization v2, authenticated-period cutoff v1, unrecorded-liability and unusual-accounts v2, reversal patterns v2, subsequent events v3, open-item aging v1, exact duplicates and density/relative-size/threshold-splitting v1, graph structuring and two-through-eight-hop round trips v2, account and party circular flows v2 and layering v3, Benford digit profiles v2, posted-principal net investment v5, and one-account LIBR/FIFO/LIFO/pro-rata v2",
            ));
        }
    };
    if extended
        != matches!(
            id,
            "benford.second_digit"
                | "benford.first_two_digits"
                | "jet.unusual_accounts"
                | "jet.suspense_aging"
                | "expense.capitalization"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "solvency.cash_flow_test"
                | "recon.intercompany"
                | "jet.unusual_preparers"
                | "jet.manual_vs_rule"
                | "jet.large_round_reversals"
                | "reversal.patterns"
                | "events.subsequent"
                | "numbers.relative_size_factor"
                | "numbers.threshold_splitting"
                | "completeness.unrecorded_liabilities"
                | "graph.circular_flows"
                | "graph.layering"
                | "graph.party_circular_flows"
                | "graph.party_layering"
                | "ponzi.net_investment"
        )
    {
        return Err(failed(
            "procedure_profile",
            "procedure and native certificate format disagree",
        ));
    }
    let version = question.u16("procedure.version")?;
    if !(matches!(version, 1..=3)
        || (id == "ponzi.net_investment" && version == 5)
        || (id == "solvency.cash_flow_test" && version == 6))
        || (id == "ponzi.net_investment" && version != 5)
        || (id == "solvency.cash_flow_test" && version != 6)
        || (matches!(
            id,
            "events.subsequent"
                | "jet.suspense_aging"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "recon.intercompany"
                | "graph.layering"
                | "graph.party_layering"
        ) && version != 3)
        || (!matches!(
            id,
            "events.subsequent"
                | "jet.suspense_aging"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "recon.intercompany"
                | "graph.layering"
                | "graph.party_layering"
        ) && version == 3)
        || (matches!(
            id,
            "jet.post_closing"
                | "jet.weekend"
                | "jet.unusual_preparers"
                | "jet.manual_vs_rule"
                | "jet.large_round_reversals"
                | "cutoff.period_boundary"
                | "aging.open_items"
                | "duplicates.same_same_same"
                | "duplicates.same_same_different"
                | "numbers.round_amount_density"
                | "numbers.relative_size_factor"
                | "numbers.threshold_splitting"
        ) && version != 1)
        || (matches!(
            id,
            "jet.unusual_accounts"
                | "expense.capitalization"
                | "reversal.patterns"
                | "completeness.unrecorded_liabilities"
                | "graph.structuring"
                | "graph.round_trips"
                | "graph.circular_flows"
                | "graph.party_circular_flows"
                | "benford.first_digit"
                | "benford.second_digit"
                | "benford.first_two_digits"
                | "trace.libr"
                | "trace.fifo"
                | "trace.lifo"
                | "trace.pro_rata"
        ) && version != 2)
        || question.u8("procedure.claim")? != 0
        || text(&mut question, 128, "procedure.evidence")? != evidence
    {
        return Err(failed(
            "procedure_profile",
            "procedure version, statistical claim or evidence row differs",
        ));
    }
    let book = question.fixed("procedure.book")?;
    let known_at = question.u64("procedure.known_at")?;
    let effective_through = if question.present("procedure.effective_through")? {
        Some(question.i32("procedure.effective_through")?)
    } else {
        None
    };
    if (version == 1 && id != "aging.open_items"
        || matches!(
            id,
            "benford.first_digit"
                | "benford.second_digit"
                | "benford.first_two_digits"
                | "jet.unusual_accounts"
                | "expense.capitalization"
                | "reversal.patterns"
                | "events.subsequent"
                | "completeness.unrecorded_liabilities"
                | "graph.structuring"
                | "graph.round_trips"
                | "graph.circular_flows"
                | "graph.layering"
                | "graph.party_circular_flows"
                | "graph.party_layering"
        ))
        && effective_through.is_some()
    {
        return Err(failed(
            "procedure_profile",
            "this procedure version does not support an effective-date cutoff",
        ));
    }
    if matches!(
        id,
        "trace.libr" | "trace.fifo" | "trace.lifo" | "trace.pro_rata" | "aging.open_items"
    ) && effective_through.is_none()
    {
        return Err(failed(
            "procedure_profile",
            "tracing and open-item aging require an effective date",
        ));
    }
    let parameters = if id == "aging.open_items" {
        aging::decode(&mut question)?
    } else if id == "trace.libr" {
        libr::decode(&mut question)?
    } else if matches!(id, "trace.fifo" | "trace.lifo") {
        ordered::decode(&mut question, id == "trace.lifo")?
    } else if id == "trace.pro_rata" {
        pro_rata::decode(&mut question)?
    } else if id == "benford.first_digit" {
        benford::decode(&mut question)?
    } else if matches!(id, "benford.second_digit" | "benford.first_two_digits") {
        benford_digits::decode(&mut question, id == "benford.first_two_digits")?
    } else if id == "numbers.round_amount_density" {
        round_density::decode(&mut question)?
    } else if id == "graph.structuring" {
        structuring::decode(&mut question)?
    } else if id == "graph.round_trips" {
        round_trips::decode(&mut question)?
    } else if matches!(
        id,
        "graph.circular_flows"
            | "graph.layering"
            | "graph.party_circular_flows"
            | "graph.party_layering"
    ) {
        temporal_graph::decode(
            &mut question,
            matches!(id, "graph.circular_flows" | "graph.party_circular_flows"),
            matches!(id, "graph.party_circular_flows" | "graph.party_layering"),
        )?
    } else if id == "jet.unusual_accounts" {
        unusual_accounts::decode(&mut question)?
    } else if matches!(
        id,
        "jet.unusual_preparers" | "jet.manual_vs_rule" | "jet.large_round_reversals"
    ) {
        jet::decode(&mut question, id)?
    } else if matches!(id, "reversal.patterns" | "events.subsequent") {
        correction_history::decode(&mut question, id)?
    } else if matches!(
        id,
        "numbers.relative_size_factor" | "numbers.threshold_splitting"
    ) {
        number_analytics::decode(&mut question, id == "numbers.threshold_splitting")?
    } else if let Some((parameter, bound)) = parameter {
        if question.count(1, 20, "procedure.parameters")? != 1
            || text(&mut question, 64, "procedure.parameter")? != parameter
        {
            return Err(failed(
                "procedure_profile",
                format!("{parameter} must be the only procedure parameter"),
            ));
        }
        let value = u32::try_from(question.i128("procedure.parameter_value")?)
            .ok()
            .filter(|value| *value <= bound)
            .ok_or_else(|| {
                failed(
                    "procedure_profile",
                    format!("{parameter} must be in 0..={bound}"),
                )
            })?;
        if id == "jet.round_amounts" {
            VerifiedProcedureParameters::RoundAmounts { round_power: value }
        } else if id == "duplicates.same_same_different" {
            VerifiedProcedureParameters::SameSameDifferent { window_days: value }
        } else if id == "jet.suspense_aging" {
            VerifiedProcedureParameters::SuspenseAging {
                max_age_days: value,
            }
        } else if id == "aging.inventory" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "inventory stale_days must be positive",
                ));
            }
            VerifiedProcedureParameters::InventoryAging { stale_days: value }
        } else if id == "solvency.balance_sheet_test" {
            VerifiedProcedureParameters::BalanceSheetSolvency {
                fair_value_haircut_bps: value,
            }
        } else if id == "solvency.cash_flow_test" {
            if value == 0 {
                return Err(failed("procedure_profile", "horizon_days must be positive"));
            }
            VerifiedProcedureParameters::CashFlowSolvency {
                horizon_days: value,
            }
        } else if id == "completeness.unrecorded_liabilities" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "unrecorded-liability window_days must be positive",
                ));
            }
            VerifiedProcedureParameters::UnrecordedLiabilities { window_days: value }
        } else if id == "ponzi.net_investment" {
            if value == 0 {
                return Err(failed(
                    "procedure_profile",
                    "cohort_window_days must be positive",
                ));
            }
            VerifiedProcedureParameters::PonziNetInvestment {
                cohort_window_days: value,
            }
        } else {
            VerifiedProcedureParameters::PeriodEndTiming { window_days: value }
        }
    } else {
        if question.count(1, 20, "procedure.parameters")? != 0 {
            return Err(failed(
                "procedure_profile",
                "post-closing, weekend, expense capitalization, period-boundary cutoff and exact duplicates take no procedure parameters",
            ));
        }
        if id == "jet.post_closing" {
            VerifiedProcedureParameters::PostClosing
        } else if id == "jet.weekend" {
            VerifiedProcedureParameters::Weekend
        } else if id == "expense.capitalization" {
            VerifiedProcedureParameters::ExpenseCapitalization
        } else if id == "recon.intercompany" {
            VerifiedProcedureParameters::IntercompanyCoverage
        } else if id == "cutoff.period_boundary" {
            VerifiedProcedureParameters::PeriodBoundary
        } else {
            VerifiedProcedureParameters::SameSameSame
        }
    };
    if parameters.is_party_graph() {
        // The party graph profiles refuse every handle at profile admission.
        // Reading the count does not decode or allocate handle payloads.
        if question.u32("procedure.inputs")? != 0 {
            return Err(failed(
                "procedure_profile",
                "procedure input handles are unsupported",
            ));
        }
    } else if !parameters.is_trace() {
        question.count(0, 8, "procedure.inputs")?;
    }
    // All remaining output fields are reconstructed below and compared byte
    // for byte. In particular no claimed count controls an allocation here.
    Ok(Certificate {
        source,
        registry_digest,
        output,
        digest,
        parameters,
        version,
        book,
        known_at,
        effective_through,
    })
}

fn parameters(w: &mut Writer, value: VerifiedProcedureParameters) {
    let parameters = value.parameters();
    w.count(parameters.len());
    for (name, amount) in parameters {
        w.bytes(name.as_bytes()).i128(amount);
    }
}

fn input_handles(w: &mut Writer, value: VerifiedProcedureParameters) {
    let inputs = value.inputs();
    w.count(inputs.len());
    for (name, identity) in inputs {
        w.bytes(name.as_bytes()).bytes(identity.as_bytes());
    }
}

fn cutoff(w: &mut Writer, effective_through: Option<i32>) {
    if let Some(day) = effective_through {
        w.u8(1).i32(day);
    } else {
        w.u8(0);
    }
}

fn coordinate(w: &mut Writer, book: &[u8; 16], known_at: u64, effective_through: Option<i32>) {
    w.fixed(book).u64(known_at);
    cutoff(w, effective_through);
}

fn finding(
    w: &mut Writer,
    value: &VerifiedProcedureFinding,
    profile: VerifiedProcedureParameters,
    version: u16,
) -> Result<(), ReportError> {
    w.bytes(profile.id().as_bytes())
        .u16(version)
        .u8(value.severity)
        .bytes(value.statistic.name().as_bytes())
        .i128(value.statistic.value())
        .u8(value.statistic.scale())
        .u64(value.population);
    match &value.statistic {
        VerifiedProcedureStatistic::IntercompanyUndeclared {
            account,
            ordinal,
            period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "intercompany finding lacks its entry",
                )
            })?;
            w.count(3 + usize::from(period.is_some()))
                .u8(1)
                .u128(entry)
                .u8(2)
                .u128(entry)
                .u16(*ordinal)
                .u8(3)
                .u128(*account);
            if let Some(period) = period {
                w.u8(4).bytes(period.as_bytes());
            }
        }
        VerifiedProcedureStatistic::ScheduledCashFlowShortfall {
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
        } => {
            w.count(accounts.len() + entries.len() + documents.len());
            for account in accounts {
                w.u8(3).u128(*account);
            }
            for entry in entries {
                w.u8(1).u128(*entry);
            }
            for document in documents {
                w.u8(5).fixed(document);
            }
        }
        VerifiedProcedureStatistic::InvestorPrincipal {
            accounts, entries, ..
        }
        | VerifiedProcedureStatistic::InsolvencyDeficit {
            accounts, entries, ..
        }
        | VerifiedProcedureStatistic::CashFlowShortfall {
            accounts, entries, ..
        } => {
            w.count(accounts.len() + entries.len());
            for account in accounts {
                w.u8(3).u128(*account);
            }
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::UnresolvedInvestorCash {
            accounts, entries, ..
        } => {
            w.count(accounts.len() + entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
            for account in accounts {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::RoundLegs { ordinals } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "round-leg finding lacks its entry",
                )
            })?;
            w.count(ordinals.len() + 1).u8(1).u128(entry);
            for ordinal in ordinals {
                w.u8(2).u128(entry).u16(*ordinal);
            }
        }
        VerifiedProcedureStatistic::IsoWeekday { .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "weekday finding lacks its entry")
            })?;
            w.count(1).u8(1).u128(entry);
        }
        VerifiedProcedureStatistic::SuspenseAge {
            account, entries, ..
        } => {
            w.count(entries.len() + 1).u8(3).u128(*account);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::CapitalizedExpense {
            capital_asset,
            cost_accounts,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "capitalization finding lacks its entry",
                )
            })?;
            w.count(cost_accounts.len() + 2)
                .u8(1)
                .u128(entry)
                .u8(3)
                .u128(*capital_asset);
            for account in cost_accounts {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::AccountRoundLegs { account, legs, .. }
        | VerifiedProcedureStatistic::AgedOpenAmount { account, legs, .. }
        | VerifiedProcedureStatistic::StaleInventory { account, legs, .. } => {
            w.count(legs.len() + 1).u8(3).u128(*account);
            for &(entry, ordinal) in legs {
                w.u8(2).u128(entry).u16(ordinal);
            }
        }
        VerifiedProcedureStatistic::TracedAmount {
            account, entries, ..
        } => {
            w.count(entries.len() + 1).u8(3).u128(*account);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::DaysToPeriodEnd { period, .. }
        | VerifiedProcedureStatistic::CommitsAfterClose { period, .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "period finding lacks its entry")
            })?;
            w.count(2).u8(1).u128(entry).u8(4).bytes(period.as_bytes());
        }
        VerifiedProcedureStatistic::DaysBetweenPeriods {
            effective_period,
            document_period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed("procedure_recomputation", "cutoff finding lacks its entry")
            })?;
            w.count(3)
                .u8(1)
                .u128(entry)
                .u8(4)
                .bytes(effective_period.as_bytes())
                .u8(4)
                .bytes(document_period.as_bytes());
        }
        VerifiedProcedureStatistic::UnrecordedLiabilityAmount {
            account,
            effective_period,
            document_period,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "unrecorded-liability finding lacks its entry",
                )
            })?;
            w.count(4)
                .u8(1)
                .u128(entry)
                .u8(3)
                .u128(*account)
                .u8(4)
                .bytes(effective_period.as_bytes())
                .u8(4)
                .bytes(document_period.as_bytes());
        }
        VerifiedProcedureStatistic::AccountPairOccurrences {
            first_account,
            second_account,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "account-pair finding lacks its entry",
                )
            })?;
            w.count(if first_account == second_account {
                2
            } else {
                3
            })
            .u8(1)
            .u128(entry)
            .u8(3)
            .u128(*first_account);
            if first_account != second_account {
                w.u8(3).u128(*second_account);
            }
        }
        VerifiedProcedureStatistic::DuplicateEntries { entries, .. }
        | VerifiedProcedureStatistic::ReversalChainEntries { entries } => {
            w.count(entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::DaysApart { earlier, later, .. } => {
            w.count(2).u8(1).u128(*earlier).u8(1).u128(*later);
        }
        VerifiedProcedureStatistic::PreparerAccountPostings { account, .. }
        | VerifiedProcedureStatistic::RuleShare { account, .. } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "JET account finding lacks its entry",
                )
            })?;
            w.count(2).u8(1).u128(entry).u8(3).u128(*account);
        }
        VerifiedProcedureStatistic::DaysToReversal {
            original, reversal, ..
        } => {
            w.count(2)
                .u8(1)
                .u128((*original).min(*reversal))
                .u8(1)
                .u128((*original).max(*reversal));
        }
        VerifiedProcedureStatistic::SubsequentEventAmount {
            period,
            prior_period,
            original,
            ..
        } => {
            let entry = value.entry.ok_or_else(|| {
                failed(
                    "procedure_recomputation",
                    "subsequent event lacks its entry",
                )
            })?;
            w.count(3 + usize::from(original.is_some()))
                .u8(1)
                .u128(entry)
                .u8(4)
                .bytes(period.as_bytes())
                .u8(4)
                .bytes(prior_period.as_bytes());
            if let Some(original) = original {
                w.u8(1).u128(*original);
            }
        }
        VerifiedProcedureStatistic::RelativeSizeFactor {
            largest_entry,
            second_entry,
            account,
            ..
        } => {
            w.count(
                1 + usize::from(largest_entry != second_entry) + usize::from(account.is_some()),
            )
            .u8(1)
            .u128(*largest_entry);
            if largest_entry != second_entry {
                w.u8(1).u128(*second_entry);
            }
            if let Some(account) = account {
                w.u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::SplitTotal { entries, .. } => {
            w.count(entries.len());
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::StructuredTransfers {
            from, to, entries, ..
        } => {
            w.count(entries.len() + 2).u8(3).u128(*to).u8(3).u128(*from);
            for entry in entries {
                w.u8(1).u128(*entry);
            }
        }
        VerifiedProcedureStatistic::RoundTrip {
            outbound,
            returned,
            from,
            to,
            ..
        } => {
            w.count(4)
                .u8(1)
                .u128(*outbound)
                .u8(1)
                .u128(*returned)
                .u8(3)
                .u128(*from)
                .u8(3)
                .u128(*to);
        }
        VerifiedProcedureStatistic::RoundTripCycle { hops, .. }
        | VerifiedProcedureStatistic::CircularFlow { hops, .. } => {
            w.count(hops.len() * 2);
            for (entry, account) in hops {
                w.u8(1).u128(*entry).u8(3).u128(*account);
            }
        }
        VerifiedProcedureStatistic::LayeredFlow {
            hops, destination, ..
        } => {
            w.count(hops.len() * 2 + 1);
            for (entry, account) in hops {
                w.u8(1).u128(*entry).u8(3).u128(*account);
            }
            w.u8(3).u128(*destination);
        }
        VerifiedProcedureStatistic::PartyCircularFlow {
            hops,
            account_citations,
            ..
        } => {
            let cites = party_citations(hops, account_citations, None);
            w.count(cites.len());
            for (tag, identity) in cites {
                w.u8(tag).u128(identity);
            }
        }
        VerifiedProcedureStatistic::PartyLayeredFlow {
            hops,
            account_citations,
            destination,
            ..
        } => {
            let cites = party_citations(hops, account_citations, Some(*destination));
            w.count(cites.len());
            for (tag, identity) in cites {
                w.u8(tag).u128(identity);
            }
        }
        VerifiedProcedureStatistic::FirstDigitPopulation { .. }
        | VerifiedProcedureStatistic::FirstDigitMad { .. }
        | VerifiedProcedureStatistic::DigitPopulation { .. }
        | VerifiedProcedureStatistic::DigitMad { .. } => {
            w.count(0);
        }
    }
    w.bytes(value.narrative.as_bytes());
    Ok(())
}

fn candidate(w: &mut Writer, action: &[u8], parameter: i128, score: i128) {
    w.bytes(action).i128(parameter).i128(score);
}

fn in_window(entry: &Entry, effective_through: Option<i32>) -> bool {
    !entry.legs.is_empty()
        && entry.class != 2
        && effective_through.is_none_or(|through| {
            entry
                .effective
                .is_some_and(|effective| effective <= through)
        })
}

/// A replacement payload alone admits both the historical key identity and
/// the current target-derived one. A later signed EntryRef fixes the original
/// namespace without trusting the report's claimed input digest. Resolve every
/// replacement in the complete recorded population, even when a date filter or
/// a later reversal removes it from the finding stream.
fn replacement_history(entries: &[Entry]) -> Result<(), ReportError> {
    if !entries
        .iter()
        .any(|entry| entry.class == 5 || entry.supersession.iter().any(|(_, _, kind)| *kind == 2))
    {
        return Ok(());
    }
    let mut identities = BTreeMap::new();
    let mut reversals = BTreeMap::new();
    let mut references = BTreeMap::new();
    for entry in entries {
        if identities.insert(entry.identity, entry).is_some() {
            return Err(failed("procedure_lineage", "duplicate entry identity"));
        }
        if entry.class != 5 && entry.supersession.iter().any(|(_, _, kind)| *kind == 2) {
            return Err(failed(
                "procedure_profile",
                "Replaces requires a Replacement entry",
            ));
        }
        if matches!(entry.class, 4 | 5) {
            for &(target, digest, kind) in &entry.supersession {
                if (entry.class, kind) == (4, 1)
                    && reversals
                        .insert(target, (digest, entry.recorded_at))
                        .is_some()
                {
                    return Err(failed(
                        "procedure_lineage",
                        "entry has more than one reversal",
                    ));
                }
                if matches!((entry.class, kind), (4, 1) | (5, 2)) {
                    references
                        .entry((target, digest))
                        .and_modify(|at: &mut u64| {
                            *at = (*at).max(entry.recorded_at);
                        })
                        .or_insert(entry.recorded_at);
                }
            }
        }
        // Staged migration rows are not identity witnesses. Ordinary source
        // visibility remains governed by the existing migration interpreter.
        if !entry.legs.is_empty() && !matches!(entry.class, 2 | 12) {
            for &target in &entry.settlements {
                references
                    .entry(target)
                    .and_modify(|at: &mut u64| {
                        *at = (*at).max(entry.recorded_at);
                    })
                    .or_insert(entry.recorded_at);
            }
        }
    }
    for entry in entries.iter().filter(|entry| entry.class == 5) {
        let [(target, digest, 2)] = entry.supersession.as_slice() else {
            return Err(failed(
                "procedure_lineage",
                "replacement requires exactly one Replaces target",
            ));
        };
        let expected = hash_parts(b"fa:vid:replacement:v1", &[&target.to_le_bytes()]);
        if entry.identity.to_le_bytes() != expected[..16] {
            return Err(failed(
                "procedure_profile",
                "legacy replacement identities remain unsupported",
            ));
        }
        let original = identities
            .get(target)
            .ok_or_else(|| failed("procedure_lineage", "replacement target is absent"))?;
        if original.digest != *digest
            || original.recorded_at >= entry.recorded_at
            || original.class == 2
            || original.legs.is_empty()
            || entry.legs.is_empty()
            || reversals.get(target) != Some(&(*digest, entry.recorded_at))
        {
            return Err(failed(
                "procedure_lineage",
                "replacement requires its earlier posted target and same-commit paired reversal",
            ));
        }
        if !references
            .get(&(entry.identity, entry.digest))
            .is_some_and(|at| *at > entry.recorded_at)
        {
            return Err(failed(
                "procedure_identity",
                "replacement has no authenticated later reference resolving its original identity",
            ));
        }
    }
    Ok(())
}

/// Independent FADC v1 threshold law. The policy epoch is a disclosed
/// identifier; nothing here claims that its approval rules admitted entries.
fn decision_card(
    policy_oid: &[u8; 32],
    profile: VerifiedProcedureParameters,
    version: u16,
    population: u64,
) -> Vec<u8> {
    let mut state = Writer::default();
    state
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u64(population);
    parameters(&mut state, profile);
    let calibrated = population >= 100;
    let parameters = profile.parameters();
    let power = parameters.first().map_or(0, |(_, value)| *value);
    let mut w = Writer::default();
    w.fixed(b"FADC")
        .u16(1)
        .u8(1)
        .fixed(policy_oid)
        .u8(2)
        .bytes(&state.buf)
        .count(2);
    candidate(&mut w, b"registry_default", 0, 100);
    candidate(
        &mut w,
        b"split_conformal_calibrated",
        power,
        if calibrated { 250 } else { 0 },
    );
    w.count(parameters.len() + 1);
    for (parameter, value) in parameters {
        w.bytes(format!("param.{parameter}").as_bytes())
            .i128(value)
            .u8(0);
    }
    w.bytes(b"population").i128(i128::from(population)).u8(0);
    if calibrated {
        candidate(&mut w, b"split_conformal_calibrated", power, 250);
        w.fixed(&150i64.to_le_bytes()).fixed(&650i64.to_le_bytes());
    } else {
        candidate(&mut w, b"registry_default", 0, 0);
        w.fixed(&(-200i64).to_le_bytes())
            .fixed(&2200i64.to_le_bytes());
    }
    candidate(&mut w, b"registry_default", 0, 0);
    if calibrated {
        w.u8(6).bytes(b"split_conformal_calibrated");
    } else {
        w.u8(3).u64(2400).u64(1500);
    }
    w.buf
}

/// Memoized parity traversal: a long reversal chain is linear work, not a
/// quadratic walk for every entry, and cycles are rejected without recursion.
fn liveness(
    entries: &[Entry],
    effective_through: Option<i32>,
) -> Result<BTreeMap<u128, bool>, ReportError> {
    let selected = |entry: &&Entry| in_window(entry, effective_through);
    let mut identities = BTreeMap::new();
    let mut reversed_by = BTreeMap::new();
    for entry in entries {
        if identities.insert(entry.identity, entry).is_some() {
            return Err(failed("procedure_lineage", "duplicate entry identity"));
        }
    }
    for entry in entries.iter().filter(selected) {
        if entry.class == 4 {
            let [(target, digest, 1)] = entry.supersession.as_slice() else {
                return Err(failed(
                    "procedure_lineage",
                    "reversal requires exactly one Reverses target",
                ));
            };
            let original = identities
                .get(target)
                .ok_or_else(|| failed("procedure_lineage", "reversal target is absent"))?;
            if original.digest != *digest
                || original.recorded_at > entry.recorded_at
                || original.class == 2
                || original.legs.is_empty()
                || reversed_by.insert(*target, entry.identity).is_some()
            {
                return Err(failed(
                    "procedure_lineage",
                    "invalid or duplicate reversal target",
                ));
            }
        }
    }
    let mut live = BTreeMap::new();
    for entry in entries.iter().filter(selected) {
        if live.contains_key(&entry.identity) {
            continue;
        }
        let mut path = Vec::new();
        let mut visiting = BTreeSet::new();
        let mut current = entry.identity;
        let mut parity = loop {
            if let Some(value) = live.get(&current) {
                break *value;
            }
            if !visiting.insert(current) {
                return Err(failed("procedure_lineage", "reversal lineage cycles"));
            }
            path.push(current);
            match reversed_by.get(&current) {
                Some(next) => current = *next,
                None => break true,
            }
        };
        // A previously memoized endpoint was not appended to path; an
        // unvisited terminal was. Toggle once before the former's predecessor.
        if live.contains_key(&current) {
            parity = !parity;
        }
        for identity in path.into_iter().rev() {
            live.insert(identity, parity);
            parity = !parity;
        }
    }
    Ok(live)
}

pub(super) fn replay(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    if request.book != book || request.known_at != known_at {
        return Err(failed(
            "procedure_selection",
            "procedure and native source coordinates differ",
        ));
    }
    let (verified, output) = recompute_version(
        book,
        known_at,
        request.version,
        request.effective_through,
        request.parameters,
        entries,
        registry,
    )?;
    if output != request.output {
        return Err(failed(
            "procedure_recomputation",
            "procedure population, work, findings, citations, digests or decision card differ from independent replay",
        ));
    }
    Ok((verified, output))
}

/// The intercompany profile retains literal declaration and leg metadata
/// independently of the general procedure input commitment.
pub(super) fn replay_intercompany(
    request: &Certificate<'_>,
    book: [u8; 16],
    known_at: u64,
    entries: Vec<Entry>,
    registry: &Registry,
    context: &intercompany::Context,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    if request.book != book
        || request.known_at != known_at
        || !request.parameters.is_intercompany()
        || request.version != 3
    {
        return Err(failed(
            "procedure_selection",
            "intercompany profile or native coordinates differ",
        ));
    }
    let (verified, output) = recompute_with_intercompany(
        book,
        known_at,
        request.version,
        request.effective_through,
        request.parameters,
        entries,
        registry,
        Some(context),
    )?;
    if output != request.output {
        return Err(failed(
            "procedure_recomputation",
            "intercompany population, work, findings, citations or decision card differ from independent replay",
        ));
    }
    Ok((verified, output))
}

/// Reconstruct the duplicate procedure's correction relation from authenticated
/// edges. The component inventory gives the native index's work independently:
/// one visit per input, per edge, per node and per undirected adjacency, plus
/// one DFS visit per node of a single-parent tree. Only non-tree components
/// need the ordered directed searches retained by the v1 work contract.
#[derive(Default)]
struct DuplicateLineage {
    parents: BTreeMap<u128, Vec<u128>>,
    components: BTreeMap<u128, u128>,
    intervals: BTreeMap<u128, (usize, usize)>,
    comparisons: u64,
}

#[derive(Default)]
struct DuplicateGroup {
    members: Vec<u128>,
    trees: BTreeMap<u128, BTreeMap<usize, usize>>,
    graphs: BTreeMap<u128, Vec<u128>>,
}

impl DuplicateLineage {
    fn charge(&mut self, count: u64) -> Result<(), ReportError> {
        self.comparisons = self.comparisons.checked_add(count).ok_or_else(|| {
            failed(
                "procedure_arithmetic",
                "duplicate comparison count overflows",
            )
        })?;
        Ok(())
    }

    fn new(entries: &[Entry]) -> Result<Self, ReportError> {
        let mut result = Self::default();
        let mut children: BTreeMap<u128, Vec<u128>> = BTreeMap::new();
        result.charge(entries.len() as u64)?;
        for entry in entries {
            result.charge(entry.supersession.len() as u64)?;
            for &(target, _, _) in &entry.supersession {
                result
                    .parents
                    .entry(entry.identity)
                    .or_default()
                    .push(target);
                result.parents.entry(target).or_default();
                children.entry(target).or_default().push(entry.identity);
            }
        }
        let identities: Vec<_> = result.parents.keys().copied().collect();
        for start in identities {
            if result.components.contains_key(&start) {
                continue;
            }
            let mut pending = vec![start];
            result.components.insert(start, start);
            let mut members = Vec::new();
            let mut edges = 0usize;
            let mut single_parent = true;
            while let Some(id) = pending.pop() {
                let parents = &result.parents[&id];
                edges += parents.len();
                single_parent &= parents.len() <= 1;
                let neighbors: Vec<_> = parents
                    .iter()
                    .chain(children.get(&id).into_iter().flatten())
                    .copied()
                    .collect();
                result.charge(1 + neighbors.len() as u64)?;
                members.push(id);
                for neighbor in neighbors {
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        result.components.entry(neighbor)
                    {
                        slot.insert(start);
                        pending.push(neighbor);
                    }
                }
            }
            if single_parent && edges == members.len() - 1 {
                let root = members
                    .iter()
                    .copied()
                    .find(|id| result.parents[id].is_empty())
                    .ok_or_else(|| failed("procedure_lineage", "correction tree has no root"))?;
                result.charge(members.len() as u64)?;
                let mut pending = vec![(root, false)];
                let mut clock = 0usize;
                while let Some((id, closing)) = pending.pop() {
                    if closing {
                        result
                            .intervals
                            .get_mut(&id)
                            .ok_or_else(|| {
                                failed("procedure_lineage", "correction interval has no opening")
                            })?
                            .1 = clock;
                    } else {
                        result.intervals.insert(id, (clock, clock));
                        clock += 1;
                        pending.push((id, true));
                        pending.extend(
                            children
                                .get(&id)
                                .into_iter()
                                .flatten()
                                .map(|&child| (child, false)),
                        );
                    }
                }
            }
        }
        Ok(result)
    }

    fn reaches(&mut self, from: u128, to: u128) -> Result<bool, ReportError> {
        let mut pending = vec![from];
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            self.charge(1)?;
            if id == to {
                return Ok(true);
            }
            if seen.insert(id) {
                self.charge(self.parents[&id].len() as u64)?;
                pending.extend(self.parents[&id].iter().copied());
            }
        }
        Ok(false)
    }

    fn select(&mut self, id: u128, group: &mut DuplicateGroup) -> Result<bool, ReportError> {
        let Some(&component) = self.components.get(&id) else {
            return Ok(true);
        };
        if let Some(&(start, end)) = self.intervals.get(&id) {
            self.charge(2)?;
            let accepted = group.trees.entry(component).or_default();
            if accepted
                .range(..=start)
                .next_back()
                .is_some_and(|(_, &end)| end > start)
                || accepted
                    .range(start..)
                    .next()
                    .is_some_and(|(&next, _)| next < end)
            {
                return Ok(false);
            }
            accepted.insert(start, end);
        } else {
            let accepted = group.graphs.entry(component).or_default();
            for &previous in accepted.iter() {
                self.charge(1)?;
                if self.reaches(previous, id)? || self.reaches(id, previous)? {
                    return Ok(false);
                }
            }
            accepted.push(id);
        }
        Ok(true)
    }
}

fn exact_duplicates(
    entries: &[Entry],
    live: &[&Entry],
) -> Result<(Vec<VerifiedProcedureFinding>, u64, u64), ReportError> {
    type Key = (Vec<(u128, u8, u32, i128)>, i32);
    let mut groups: BTreeMap<Key, DuplicateGroup> = BTreeMap::new();
    let mut lineage = DuplicateLineage::new(entries)?;
    let mut leg_count = 0u64;
    for entry in live {
        if entry.legs.len() != entry.leg_accounts.len() {
            return Err(failed(
                "procedure_profile",
                "duplicate leg identities are incomplete",
            ));
        }
        let day = entry.effective.ok_or_else(|| {
            failed(
                "procedure_selection",
                "duplicate posting has no effective date",
            )
        })?;
        let mut legs: Vec<_> = entry
            .legs
            .iter()
            .zip(&entry.leg_accounts)
            .map(|(&(unit, amount), &(account, debit))| (account, u8::from(!debit), unit, amount))
            .collect();
        leg_count = leg_count
            .checked_add(legs.len() as u64)
            .ok_or_else(|| failed("procedure_arithmetic", "duplicate leg count overflows"))?;
        legs.sort_unstable();
        let group = groups.entry((legs, day)).or_default();
        if lineage.select(entry.identity, group)? {
            group.members.push(entry.identity);
        }
    }
    let population = live.len() as u64;
    lineage.charge(population.saturating_mul(u64::from(population.max(1).ilog2())))?;
    let mut findings = Vec::new();
    for mut group in groups
        .into_values()
        .filter(|group| group.members.len() >= 2)
    {
        if findings.len() >= MAX_FINDINGS {
            return Err(failed(
                "bounded_input",
                "duplicate findings exceed the certificate bound",
            ));
        }
        group.members.sort_unstable();
        let count = group.members.len() as u64;
        let suffix = if group.members.len() > MAX_CITES {
            format!(" (the first {MAX_CITES} by entry id cited)")
        } else {
            String::new()
        };
        group.members.truncate(MAX_CITES);
        findings.push(VerifiedProcedureFinding {
            entry: Some(group.members[0]),
            severity: 2,
            statistic: VerifiedProcedureStatistic::DuplicateEntries {
                count,
                entries: group.members,
            },
            population,
            narrative: format!("{count} entries share the same legs and effective date{suffix}"),
        });
    }
    Ok((findings, leg_count, lineage.comparisons))
}

fn recompute_version(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    entries: Vec<Entry>,
    registry: &Registry,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    recompute_with_intercompany(
        book,
        known_at,
        version,
        effective_through,
        profile,
        entries,
        registry,
        None,
    )
}

// Preserve the existing retained-profile test/replay signature while adding its optional source facts.
#[allow(clippy::too_many_arguments)]
fn recompute_with_intercompany(
    book: [u8; 16],
    known_at: u64,
    version: u16,
    effective_through: Option<i32>,
    profile: VerifiedProcedureParameters,
    mut entries: Vec<Entry>,
    registry: &Registry,
    intercompany: Option<&intercompany::Context>,
) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
    replacement_history(&entries)?;
    entries.sort_unstable_by_key(|entry| entry.identity);
    let live = liveness(&entries, effective_through)?;
    // Match native selection: every unreversed in-window replacement hides
    // its target, even if that replacing entry is itself superseded later.
    let replaced: BTreeSet<_> = entries
        .iter()
        .filter(|entry| {
            in_window(entry, effective_through)
                && live.get(&entry.identity).copied().unwrap_or(false)
        })
        .flat_map(|entry| {
            entry
                .supersession
                .iter()
                .filter(|(_, _, kind)| *kind == 2)
                .map(|(target, _, _)| *target)
        })
        .collect();
    let population = entries.len() as u64;
    let mut inputs = Writer::default();
    inputs.u64(known_at);
    cutoff(&mut inputs, effective_through);
    inputs.count(entries.len());
    for entry in &entries {
        inputs
            .u128(entry.identity)
            .fixed(&entry.digest)
            .u64(entry.recorded_at);
    }
    let inputs_digest = hash_parts(b"fa:lantern-inputs:v1", &[&inputs.buf]);
    let mut params = Writer::default();
    params.bytes(profile.id().as_bytes()).u16(version);
    parameters(&mut params, profile);
    input_handles(&mut params, profile);
    let parameters_digest = hash_parts(b"fa:lantern-parameters:v1", &[&params.buf]);
    let factor = match profile {
        VerifiedProcedureParameters::RoundAmounts { round_power } => 10i128
            .checked_pow(round_power)
            .ok_or_else(|| failed("procedure_arithmetic", "round factor overflow"))?,
        VerifiedProcedureParameters::PeriodEndTiming { .. }
        | VerifiedProcedureParameters::PostClosing
        | VerifiedProcedureParameters::Weekend
        | VerifiedProcedureParameters::SuspenseAging { .. }
        | VerifiedProcedureParameters::ExpenseCapitalization
        | VerifiedProcedureParameters::IntercompanyCoverage
        | VerifiedProcedureParameters::InventoryAging { .. }
        | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
        | VerifiedProcedureParameters::CashFlowSolvency { .. }
        | VerifiedProcedureParameters::PonziNetInvestment { .. }
        | VerifiedProcedureParameters::PeriodBoundary
        | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
        | VerifiedProcedureParameters::UnusualAccounts { .. }
        | VerifiedProcedureParameters::UnusualPreparers { .. }
        | VerifiedProcedureParameters::ManualVsRule { .. }
        | VerifiedProcedureParameters::LargeRoundReversals { .. }
        | VerifiedProcedureParameters::ReversalPatterns
        | VerifiedProcedureParameters::SubsequentEvents { .. }
        | VerifiedProcedureParameters::SameSameSame
        | VerifiedProcedureParameters::OpenItemsAging { .. }
        | VerifiedProcedureParameters::SameSameDifferent { .. }
        | VerifiedProcedureParameters::RoundAmountDensity { .. }
        | VerifiedProcedureParameters::RelativeSizeFactor { .. }
        | VerifiedProcedureParameters::ThresholdSplitting { .. }
        | VerifiedProcedureParameters::GraphStructuring { .. }
        | VerifiedProcedureParameters::GraphRoundTrips { .. }
        | VerifiedProcedureParameters::GraphCircularFlows { .. }
        | VerifiedProcedureParameters::GraphLayering { .. }
        | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
        | VerifiedProcedureParameters::GraphPartyLayering { .. }
        | VerifiedProcedureParameters::TraceLibr { .. }
        | VerifiedProcedureParameters::TraceFifo { .. }
        | VerifiedProcedureParameters::TraceLifo { .. }
        | VerifiedProcedureParameters::TraceProRata { .. }
        | VerifiedProcedureParameters::FirstDigit { .. }
        | VerifiedProcedureParameters::SecondDigit { .. }
        | VerifiedProcedureParameters::FirstTwoDigits { .. } => 1,
    };
    let mut live_entries = 0u64;
    let mut live_legs = 0u64;
    let (first_closes, mut comparisons) = if profile == VerifiedProcedureParameters::PostClosing {
        post_closing::first_closes(&entries)?
    } else {
        (BTreeMap::new(), 0)
    };
    let mut grouped_population = Vec::new();
    let mut findings = Vec::new();
    for entry in &entries {
        if entry.legs.is_empty()
            || matches!(entry.class, 2 | 4)
            || !live.get(&entry.identity).copied().unwrap_or(false)
            || replaced.contains(&entry.identity)
        {
            continue;
        }
        live_entries += 1;
        let finding = match profile {
            VerifiedProcedureParameters::RoundAmounts { round_power } => {
                let mut round_legs = Vec::new();
                for (ordinal, (unit, mantissa)) in entry.legs.iter().enumerate() {
                    live_legs += 1;
                    let scale = registry.unit_scales.get(unit).ok_or_else(|| {
                        failed("procedure_units", "posting uses an unregistered unit")
                    })?;
                    let base = 10i128
                        .checked_pow(u32::from(*scale))
                        .and_then(|one| one.checked_mul(factor))
                        .ok_or_else(|| {
                            failed(
                                "procedure_arithmetic",
                                "round base exceeds exact i128 arithmetic",
                            )
                        })?;
                    if *mantissa != 0 && mantissa.checked_rem(base) == Some(0) {
                        round_legs.push(u16::try_from(ordinal).map_err(|_| {
                            failed("bounded_input", "procedure leg ordinal exceeds u16")
                        })?);
                    }
                }
                if round_legs.len() >= MAX_CITES {
                    return Err(failed(
                        "bounded_input",
                        "procedure entry and leg citations exceed 4096",
                    ));
                }
                if round_legs.is_empty() {
                    None
                } else {
                    Some(VerifiedProcedureFinding {
                        entry: Some(entry.identity),
                        severity: if round_legs.len() == entry.legs.len() {
                            2
                        } else {
                            1
                        },
                        narrative: format!(
                            "{} of {} legs are whole multiples of 10^{} units",
                            round_legs.len(),
                            entry.legs.len(),
                            round_power
                        ),
                        statistic: VerifiedProcedureStatistic::RoundLegs {
                            ordinals: round_legs,
                        },
                        population: 0,
                    })
                }
            }
            VerifiedProcedureParameters::PeriodEndTiming { window_days } => {
                let period = entry.period.as_ref().ok_or_else(|| {
                    failed(
                        "procedure_period",
                        "a live posting has no authenticated period",
                    )
                })?;
                // Widen before subtraction: every civil-day value is exact,
                // including periods near either end of the i32 day range.
                let days = i64::from(period.end) - 1 - i64::from(period.effective);
                if days < 0 || days >= i64::from(window_days) {
                    None
                } else {
                    let days = u32::try_from(days).map_err(|_| {
                        failed("procedure_arithmetic", "period-end distance exceeds u32")
                    })?;
                    Some(VerifiedProcedureFinding {
                        entry: Some(entry.identity),
                        severity: 1,
                        statistic: VerifiedProcedureStatistic::DaysToPeriodEnd {
                            period: period.code.clone(),
                            days,
                        },
                        population: 0,
                        narrative: format!(
                            "effective {days} day(s) before the period's last day (window {window_days})"
                        ),
                    })
                }
            }
            VerifiedProcedureParameters::PostClosing => {
                post_closing::finding(entry, &first_closes)?
            }
            VerifiedProcedureParameters::SameSameSame
            | VerifiedProcedureParameters::Weekend
            | VerifiedProcedureParameters::SuspenseAging { .. }
            | VerifiedProcedureParameters::ExpenseCapitalization
            | VerifiedProcedureParameters::IntercompanyCoverage
            | VerifiedProcedureParameters::InventoryAging { .. }
            | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
            | VerifiedProcedureParameters::CashFlowSolvency { .. }
            | VerifiedProcedureParameters::PonziNetInvestment { .. }
            | VerifiedProcedureParameters::PeriodBoundary
            | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
            | VerifiedProcedureParameters::OpenItemsAging { .. }
            | VerifiedProcedureParameters::UnusualAccounts { .. }
            | VerifiedProcedureParameters::UnusualPreparers { .. }
            | VerifiedProcedureParameters::ManualVsRule { .. }
            | VerifiedProcedureParameters::LargeRoundReversals { .. }
            | VerifiedProcedureParameters::ReversalPatterns
            | VerifiedProcedureParameters::SubsequentEvents { .. }
            | VerifiedProcedureParameters::SameSameDifferent { .. }
            | VerifiedProcedureParameters::RoundAmountDensity { .. }
            | VerifiedProcedureParameters::RelativeSizeFactor { .. }
            | VerifiedProcedureParameters::ThresholdSplitting { .. }
            | VerifiedProcedureParameters::GraphStructuring { .. }
            | VerifiedProcedureParameters::GraphRoundTrips { .. }
            | VerifiedProcedureParameters::GraphCircularFlows { .. }
            | VerifiedProcedureParameters::GraphLayering { .. }
            | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
            | VerifiedProcedureParameters::GraphPartyLayering { .. }
            | VerifiedProcedureParameters::TraceLibr { .. }
            | VerifiedProcedureParameters::TraceFifo { .. }
            | VerifiedProcedureParameters::TraceLifo { .. }
            | VerifiedProcedureParameters::TraceProRata { .. }
            | VerifiedProcedureParameters::FirstDigit { .. }
            | VerifiedProcedureParameters::SecondDigit { .. }
            | VerifiedProcedureParameters::FirstTwoDigits { .. } => {
                grouped_population.push(entry);
                None
            }
        };
        if let Some(finding) = finding {
            if findings.len() >= MAX_FINDINGS {
                return Err(failed(
                    "bounded_input",
                    "procedure findings exceed the certificate bound",
                ));
            }
            findings.push(finding);
        }
    }
    if profile == VerifiedProcedureParameters::SameSameSame {
        (findings, live_legs, comparisons) = exact_duplicates(&entries, &grouped_population)?;
    } else if profile == VerifiedProcedureParameters::Weekend {
        findings = journal_metadata::weekend(&grouped_population)?;
    } else if profile.is_intercompany() {
        let context = intercompany.ok_or_else(|| {
            failed(
                "procedure_intercompany",
                "authenticated intercompany context is absent",
            )
        })?;
        (findings, live_entries, live_legs, comparisons) = intercompany::replay(
            &entries,
            &grouped_population,
            effective_through,
            registry,
            context,
        )?;
    } else if profile.is_account_screen() {
        (findings, live_entries, live_legs, comparisons) = account_screens::replay(
            profile,
            &entries,
            &grouped_population,
            effective_through,
            registry,
        )?;
    } else if profile.is_balance_screen() {
        (findings, live_entries, live_legs, comparisons) =
            balance_screens::replay(profile, &grouped_population, effective_through, registry)?;
    } else if let VerifiedProcedureParameters::PonziNetInvestment { cohort_window_days } = profile {
        (findings, live_legs, comparisons) =
            ponzi::replay(&grouped_population, cohort_window_days, registry)?;
    } else if profile == VerifiedProcedureParameters::PeriodBoundary {
        findings = cutoff::replay(&grouped_population)?;
    } else if let VerifiedProcedureParameters::UnrecordedLiabilities { window_days } = profile {
        (findings, live_legs) =
            cutoff::unrecorded_liabilities(&grouped_population, window_days, registry)?;
    } else if matches!(profile, VerifiedProcedureParameters::OpenItemsAging { .. }) {
        (findings, live_legs) = aging::replay(profile, effective_through, registry)?;
        live_entries = 0;
    } else if let VerifiedProcedureParameters::SameSameDifferent { window_days } = profile {
        (findings, live_legs, comparisons) =
            different_dates::replay(&entries, &grouped_population, window_days)?;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::RoundAmountDensity { .. }
    ) {
        (findings, live_legs, comparisons) =
            round_density::replay(profile, &grouped_population, registry)?;
    } else if matches!(profile, VerifiedProcedureParameters::UnusualAccounts { .. }) {
        (findings, live_entries, live_legs, comparisons) =
            unusual_accounts::replay(profile, &grouped_population, registry)?;
    } else if profile.is_override_jet() {
        (findings, live_entries, live_legs, comparisons) =
            jet::replay(profile, &entries, &grouped_population, registry)?;
    } else if profile.is_correction_history() {
        (findings, live_entries, live_legs, comparisons) =
            correction_history::replay(profile, &entries, registry)?;
    } else if profile.is_number_analytics() {
        (findings, live_legs, comparisons) =
            number_analytics::replay(profile, &grouped_population, registry)?;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::GraphStructuring { .. }
    ) {
        (findings, live_legs, comparisons) =
            structuring::replay(profile, &grouped_population, registry)?;
        // This native procedure charges each allocated flow leg and each
        // qualifying transfer, but no separate entry visits.
        live_entries = 0;
    } else if matches!(profile, VerifiedProcedureParameters::GraphRoundTrips { .. }) {
        (findings, live_legs, comparisons) =
            round_trips::replay(profile, &grouped_population, registry)?;
        live_entries = 0;
    } else if profile.is_temporal_graph() {
        (findings, live_legs, comparisons) =
            temporal_graph::replay(profile, &grouped_population, registry)?;
        live_entries = 0;
    } else if matches!(profile, VerifiedProcedureParameters::TraceLibr { .. }) {
        let (finding, legs, compared) =
            libr::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::TraceFifo { .. }
            | VerifiedProcedureParameters::TraceLifo { .. }
    ) {
        let (finding, legs, compared) =
            ordered::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(profile, VerifiedProcedureParameters::TraceProRata { .. }) {
        let (finding, legs, compared) =
            pro_rata::replay(profile, effective_through, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
        comparisons = compared;
    } else if matches!(profile, VerifiedProcedureParameters::FirstDigit { .. }) {
        let (finding, legs) = benford::replay(profile, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
    } else if matches!(
        profile,
        VerifiedProcedureParameters::SecondDigit { .. }
            | VerifiedProcedureParameters::FirstTwoDigits { .. }
    ) {
        let (finding, legs) = benford_digits::replay(profile, &grouped_population, registry)?;
        findings.push(finding);
        live_legs = legs;
    }
    let statistic_population = match profile {
        VerifiedProcedureParameters::RoundAmounts { .. } => Some(live_legs),
        VerifiedProcedureParameters::PeriodEndTiming { .. }
        | VerifiedProcedureParameters::PostClosing
        | VerifiedProcedureParameters::Weekend
        | VerifiedProcedureParameters::SameSameSame
        | VerifiedProcedureParameters::SameSameDifferent { .. } => Some(live_entries),
        VerifiedProcedureParameters::FirstDigit { .. }
        | VerifiedProcedureParameters::SuspenseAging { .. }
        | VerifiedProcedureParameters::ExpenseCapitalization
        | VerifiedProcedureParameters::IntercompanyCoverage
        | VerifiedProcedureParameters::InventoryAging { .. }
        | VerifiedProcedureParameters::BalanceSheetSolvency { .. }
        | VerifiedProcedureParameters::CashFlowSolvency { .. }
        | VerifiedProcedureParameters::PonziNetInvestment { .. }
        | VerifiedProcedureParameters::PeriodBoundary
        | VerifiedProcedureParameters::UnrecordedLiabilities { .. }
        | VerifiedProcedureParameters::SecondDigit { .. }
        | VerifiedProcedureParameters::FirstTwoDigits { .. }
        | VerifiedProcedureParameters::UnusualAccounts { .. }
        | VerifiedProcedureParameters::UnusualPreparers { .. }
        | VerifiedProcedureParameters::ManualVsRule { .. }
        | VerifiedProcedureParameters::LargeRoundReversals { .. }
        | VerifiedProcedureParameters::ReversalPatterns
        | VerifiedProcedureParameters::SubsequentEvents { .. }
        | VerifiedProcedureParameters::RoundAmountDensity { .. }
        | VerifiedProcedureParameters::OpenItemsAging { .. }
        | VerifiedProcedureParameters::RelativeSizeFactor { .. }
        | VerifiedProcedureParameters::ThresholdSplitting { .. }
        | VerifiedProcedureParameters::GraphStructuring { .. }
        | VerifiedProcedureParameters::GraphRoundTrips { .. }
        | VerifiedProcedureParameters::GraphCircularFlows { .. }
        | VerifiedProcedureParameters::GraphLayering { .. }
        | VerifiedProcedureParameters::GraphPartyCircularFlows { .. }
        | VerifiedProcedureParameters::GraphPartyLayering { .. }
        | VerifiedProcedureParameters::TraceLibr { .. }
        | VerifiedProcedureParameters::TraceFifo { .. }
        | VerifiedProcedureParameters::TraceLifo { .. }
        | VerifiedProcedureParameters::TraceProRata { .. } => None,
    };
    if let Some(population) = statistic_population {
        for finding in &mut findings {
            finding.population = population;
        }
    }
    // Materialize ordering keys once: numeric groups may share the first
    // citation, and a complete prefix tie is resolved by the remaining cites.
    let mut keyed: Vec<_> = findings
        .into_iter()
        .map(|finding| (finding.citation_order(), finding))
        .collect();
    keyed.sort_by(|(a_cites, a), (b_cites, b)| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.statistic.value().cmp(&a.statistic.value()))
            .then_with(|| a_cites.cmp(b_cites))
            .then_with(|| a.narrative.cmp(&b.narrative))
    });
    let findings: Vec<_> = keyed.into_iter().map(|(_, finding)| finding).collect();
    let mut encoded_findings = Writer::default();
    encoded_findings.count(findings.len());
    for value in &findings {
        finding(&mut encoded_findings, value, profile, version)?;
        if encoded_findings.buf.len() > MAX_OUTPUT {
            return Err(failed("bounded_input", "procedure findings exceed 32 MiB"));
        }
    }
    let mut finding_inputs = Writer::default();
    finding_inputs
        .bytes(profile.id().as_bytes())
        .u16(version)
        .fixed(&parameters_digest)
        .fixed(&inputs_digest);
    coordinate(&mut finding_inputs, &book, known_at, effective_through);
    let findings_digest = hash_parts(
        b"fa:lantern-findings:v1",
        &[&finding_inputs.buf, &encoded_findings.buf],
    );
    let decision_card = decision_card(&registry.policy_oid, profile, version, population);
    let decision_card_digest = framed_hash(b"fa:decision-card:v1", &decision_card);
    let mut output = Writer::default();
    output
        .bytes(OUTPUT_FORMAT)
        .bytes(profile.id().as_bytes())
        .u16(version)
        .u8(0)
        .bytes(profile.evidence().as_bytes());
    coordinate(&mut output, &book, known_at, effective_through);
    parameters(&mut output, profile);
    input_handles(&mut output, profile);
    output
        .fixed(&parameters_digest)
        .fixed(&inputs_digest)
        .u64(population)
        .u64(live_entries)
        .u64(live_legs)
        .u64(comparisons)
        .fixed(&encoded_findings.buf)
        .fixed(&findings_digest)
        .bytes(&decision_card)
        .fixed(&decision_card_digest);
    Ok((
        VerifiedProcedure {
            procedure: profile.id().into(),
            version,
            book_id: book,
            known_at,
            effective_through,
            parameters: profile,
            population,
            live_entries,
            live_legs,
            comparisons,
            findings,
            parameters_digest,
            inputs_digest,
            findings_digest,
            policy_oid: registry.policy_oid,
            decision_card,
            decision_card_digest,
        },
        output.buf,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUND_THREE: VerifiedProcedureParameters =
        VerifiedProcedureParameters::RoundAmounts { round_power: 3 };
    const ROUND_TWO: VerifiedProcedureParameters =
        VerifiedProcedureParameters::RoundAmounts { round_power: 2 };

    // Literal question framing tests profile admission only; the source and
    // remaining report body still require independent replay before acceptance.
    fn balance_screen_question(
        id: &str,
        evidence: &str,
        version: u16,
        through: Option<i32>,
        parameters: &[(&str, i128)],
        inputs: &[(&str, &str)],
        extended: bool,
    ) -> Vec<u8> {
        let mut output = Writer::default();
        output
            .bytes(b"fa:procedure-output:v1")
            .bytes(id.as_bytes())
            .u16(version)
            .u8(0)
            .bytes(evidence.as_bytes())
            .fixed(&[1; 16])
            .u64(9);
        if let Some(day) = through {
            output.u8(1).i32(day);
        } else {
            output.u8(0);
        }
        output.count(parameters.len());
        for (name, value) in parameters {
            output.bytes(name.as_bytes()).i128(*value);
        }
        output.count(inputs.len());
        for (name, value) in inputs {
            output.bytes(name.as_bytes()).bytes(value.as_bytes());
        }
        let mut certificate = Writer::default();
        certificate
            .bytes(if extended {
                b"fa:procedure-certificate:v2"
            } else {
                b"fa:procedure-certificate:v1"
            })
            .bytes(&[])
            .bytes(&[]);
        if extended {
            certificate.count(6);
            for _ in 0..6 {
                certificate.bytes(&[]);
            }
        }
        certificate
            .fixed(&[2; 32])
            .u128(7)
            .fixed(&[3; 32])
            .bytes(&output.buf);
        let digest = framed_hash(b"fa:procedure-certificate-digest:v1", &certificate.buf);
        certificate.fixed(&digest);
        certificate.buf
    }

    #[test]
    fn cash_flow_questions_bind_v6_cutoff_and_a_checked_positive_horizon() {
        for through in [None, Some(i32::MIN), Some(i32::MAX)] {
            let bytes = balance_screen_question(
                "solvency.cash_flow_test",
                "FA-EVID-L53",
                6,
                through,
                &[("horizon_days", 30)],
                &[],
                true,
            );
            let decoded = decode(&bytes).unwrap();
            assert_eq!(
                decoded.parameters,
                VerifiedProcedureParameters::CashFlowSolvency { horizon_days: 30 }
            );
            assert!(decoded.parameters.supports_cutoff(6));
            assert!(!decoded.parameters.supports_cutoff(5));
        }
        for (version, horizon, extended) in [
            (5, 30, true),
            (7, 30, true),
            (6, 0, true),
            (6, i128::from(i32::MAX) + 1, true),
            (6, 30, false),
        ] {
            let bytes = balance_screen_question(
                "solvency.cash_flow_test",
                "FA-EVID-L53",
                version,
                None,
                &[("horizon_days", horizon)],
                &[],
                extended,
            );
            assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
        }
    }

    #[test]
    fn intercompany_questions_bind_v3_optional_cutoff_and_no_parameters_or_handles() {
        for through in [None, Some(i32::MIN), Some(i32::MAX)] {
            let bytes = balance_screen_question(
                "recon.intercompany",
                "FA-EVID-L41",
                3,
                through,
                &[],
                &[],
                true,
            );
            let decoded = decode(&bytes).unwrap();
            assert_eq!(
                decoded.parameters,
                VerifiedProcedureParameters::IntercompanyCoverage
            );
            assert_eq!(decoded.version, 3);
            assert_eq!(decoded.effective_through, through);
            assert!(decoded.parameters.supports_cutoff(3));
            assert!(!decoded.parameters.supports_cutoff(2));
        }
        for version in [0, 1, 2, 4, 5, u16::MAX] {
            let bytes = balance_screen_question(
                "recon.intercompany",
                "FA-EVID-L41",
                version,
                None,
                &[],
                &[],
                true,
            );
            assert!(decode(&bytes).is_err(), "unsupported version {version}");
        }
        for (evidence, parameters, inputs, extended) in [
            ("FA-EVID-L01", Vec::new(), Vec::new(), true),
            ("FA-EVID-L41", vec![("window_days", 1)], Vec::new(), true),
            (
                "FA-EVID-L41",
                Vec::new(),
                vec![("account", "00000000000000000000000000000001")],
                true,
            ),
            ("FA-EVID-L41", Vec::new(), Vec::new(), false),
        ] {
            let bytes = balance_screen_question(
                "recon.intercompany",
                evidence,
                3,
                Some(10),
                &parameters,
                &inputs,
                extended,
            );
            assert!(decode(&bytes).is_err());
        }
    }

    #[test]
    fn balance_screen_v3_questions_admit_optional_cutoffs_and_parameter_endpoints() {
        for (id, evidence, parameter, values) in [
            (
                "aging.inventory",
                "FA-EVID-L49",
                "stale_days",
                [1, u32::MAX],
            ),
            (
                "solvency.balance_sheet_test",
                "FA-EVID-L52",
                "fair_value_haircut_bps",
                [0, 10_000],
            ),
        ] {
            for value in values {
                for through in [None, Some(i32::MIN), Some(i32::MAX)] {
                    let bytes = balance_screen_question(
                        id,
                        evidence,
                        3,
                        through,
                        &[(parameter, i128::from(value))],
                        &[],
                        true,
                    );
                    let decoded = decode(&bytes).unwrap();
                    let expected = if id == "aging.inventory" {
                        VerifiedProcedureParameters::InventoryAging { stale_days: value }
                    } else {
                        VerifiedProcedureParameters::BalanceSheetSolvency {
                            fair_value_haircut_bps: value,
                        }
                    };
                    assert_eq!(decoded.parameters, expected);
                    assert_eq!(decoded.version, 3);
                    assert_eq!(decoded.effective_through, through);
                    assert!(decoded.parameters.supports_cutoff(3));
                    assert!(!decoded.parameters.supports_cutoff(2));
                }
            }
        }
    }

    #[test]
    fn balance_screen_questions_reject_unsupported_laws_parameters_and_handles() {
        for (id, evidence, parameter, valid, lower, upper) in [
            (
                "aging.inventory",
                "FA-EVID-L49",
                "stale_days",
                90,
                1,
                i128::from(u32::MAX),
            ),
            (
                "solvency.balance_sheet_test",
                "FA-EVID-L52",
                "fair_value_haircut_bps",
                0,
                0,
                10_000,
            ),
        ] {
            for version in [0, 1, 2, 4, 5, u16::MAX] {
                let bytes = balance_screen_question(
                    id,
                    evidence,
                    version,
                    Some(10),
                    &[(parameter, valid)],
                    &[],
                    true,
                );
                assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
            }
            for value in [i128::MIN, lower - 1, upper + 1, i128::MAX] {
                let bytes = balance_screen_question(
                    id,
                    evidence,
                    3,
                    None,
                    &[(parameter, value)],
                    &[],
                    true,
                );
                assert_eq!(decode(&bytes).err().unwrap().predicate, "procedure_profile");
            }
            for bindings in [
                Vec::new(),
                vec![("unregistered_parameter", valid)],
                vec![(parameter, valid), (parameter, valid)],
            ] {
                let bytes = balance_screen_question(id, evidence, 3, None, &bindings, &[], true);
                assert!(decode(&bytes).is_err(), "{id}: {bindings:?}");
            }
            for (claimed_evidence, inputs, extended) in [
                ("FA-EVID-L01", Vec::new(), true),
                (
                    evidence,
                    vec![("account", "00000000000000000000000000000001")],
                    true,
                ),
                (evidence, Vec::new(), false),
            ] {
                let bytes = balance_screen_question(
                    id,
                    claimed_evidence,
                    3,
                    None,
                    &[(parameter, valid)],
                    &inputs,
                    extended,
                );
                assert!(
                    decode(&bytes).is_err(),
                    "{id}: {claimed_evidence}, {inputs:?}, extended={extended}"
                );
            }
        }
    }

    fn registry() -> Registry {
        Registry {
            unit_scales: BTreeMap::from([(1, 2), (2, 0)]),
            unit_currencies: BTreeMap::from([(1, 840), (2, 392)]),
            account_types: BTreeMap::from([(0, 1), (1, 3)]),
            account_codes: BTreeMap::new(),
            account_roles: BTreeMap::new(),
            leg_parties: BTreeMap::new(),
            entry_facts: BTreeMap::new(),
            trace: None,
            open_items: None,
            policy_oid: [7; 32],
        }
    }

    // Retain every v1 arithmetic and negative-control test against the exact
    // legacy wire law while testing the new date selector explicitly below.
    fn recompute(
        book: [u8; 16],
        known_at: u64,
        profile: VerifiedProcedureParameters,
        entries: Vec<Entry>,
        registry: &Registry,
    ) -> Result<(VerifiedProcedure, Vec<u8>), ReportError> {
        recompute_version(book, known_at, 1, None, profile, entries, registry)
    }

    fn entry(identity: u128, class: u16, legs: Vec<(u32, i128)>) -> Entry {
        Entry {
            identity,
            digest: hash_parts(b"test-entry", &[&identity.to_le_bytes()]),
            recorded_at: 1,
            effective: if legs.is_empty() { None } else { Some(0) },
            class,
            leg_accounts: legs
                .iter()
                .enumerate()
                .map(|(i, _)| (i as u128, i % 2 == 0))
                .collect(),
            legs,
            supersession: Vec::new(),
            settlements: Vec::new(),
            period: None,
            transition: None,
        }
    }

    fn population() -> Vec<Entry> {
        vec![
            entry(
                1,
                1,
                vec![(1, 9_007_199_254_800_000), (1, -9_007_199_254_800_000)],
            ),
            entry(256, 1, vec![(2, 1000), (2, 1000)]),
            entry(2, 1, vec![(1, 100_000), (1, 50_001), (1, 49_999)]),
            entry(3, 2, vec![(1, 100_000), (1, 100_000)]),
            entry(4, 1, vec![(1, 0), (1, 0)]),
            entry(5, 17, Vec::new()),
        ]
    }

    #[test]
    fn benford_selects_currency_side_account_type_and_live_whole_unit_magnitudes() {
        let mut definitions = registry();
        definitions.unit_scales.insert(3, 6);
        definitions.account_types.insert(2, 5);
        let mut expense = entry(2, 1, vec![(1, 999), (1, 999)]);
        expense.leg_accounts[0].0 = 2;
        let original = entry(8, 1, vec![(1, 6_000), (1, 6_000)]);
        let mut undo = entry(9, 4, original.legs.clone());
        undo.recorded_at = 2;
        undo.supersession
            .push((original.identity, original.digest, 1));
        let entries = vec![
            entry(1, 1, vec![(1, 100), (1, 200)]),
            expense,
            entry(3, 1, vec![(2, 7), (2, 7)]),
            entry(4, 1, vec![(3, 9_000_000), (3, 9_000_000)]),
            entry(5, 1, vec![(1, 99), (1, 99)]),
            entry(6, 1, vec![(1, i128::MIN), (1, i128::MAX)]),
            entry(7, 2, vec![(1, 5_000), (1, 5_000)]),
            original,
            undo,
            entry(10, 17, Vec::new()),
        ];
        for (account_type, currency_iso4217, side, expected) in [
            (0, 840, 0, [2, 0, 0, 0, 0, 0, 0, 0, 1]),
            (0, 840, 1, [1, 1, 0, 0, 0, 0, 0, 0, 1]),
            (5, 840, 0, [0, 0, 0, 0, 0, 0, 0, 0, 1]),
            (5, 840, 1, [0; 9]),
            (1, 392, 0, [0, 0, 0, 0, 0, 0, 1, 0, 0]),
        ] {
            let parameters = VerifiedProcedureParameters::FirstDigit {
                account_type,
                currency_iso4217,
                side,
                mad_acceptable: 12,
                mad_close: 6,
                mad_marginal: 15,
                min_population: 1,
            };
            let (verified, output) = recompute_version(
                [1; 16],
                3,
                2,
                None,
                parameters,
                entries.clone(),
                &definitions,
            )
            .unwrap();
            assert_eq!(
                (
                    verified.population,
                    verified.live_entries,
                    verified.live_legs,
                    verified.comparisons,
                ),
                (10, 6, 12, 0)
            );
            assert_eq!(verified.findings.len(), 1);
            let finding = &verified.findings[0];
            assert_eq!(finding.entry, None);
            let observed = match finding.statistic {
                VerifiedProcedureStatistic::FirstDigitPopulation { counts }
                | VerifiedProcedureStatistic::FirstDigitMad { counts, .. } => counts,
                _ => panic!("Benford statistic"),
            };
            assert_eq!(observed, expected);
            assert_eq!(finding.population, expected.iter().sum::<u64>());
            let mut reversed = entries.clone();
            reversed.reverse();
            assert_eq!(
                recompute_version([1; 16], 3, 2, None, parameters, reversed, &definitions)
                    .unwrap()
                    .1,
                output
            );
            if (account_type, currency_iso4217, side) == (5, 840, 0) {
                let request = Certificate {
                    source: &[],
                    registry_digest: [0; 32],
                    output: &output,
                    digest: [0; 32],
                    parameters,
                    version: 2,
                    book: [1; 16],
                    known_at: 3,
                    effective_through: None,
                };
                let mut changed = registry();
                changed.unit_scales.insert(3, 6);
                changed.account_types.insert(2, 1);
                assert_eq!(
                    replay(&request, [1; 16], 3, entries.clone(), &changed)
                        .unwrap_err()
                        .predicate,
                    "procedure_recomputation"
                );
                changed.account_types.remove(&2);
                assert_eq!(
                    replay(&request, [1; 16], 3, entries.clone(), &changed)
                        .unwrap_err()
                        .predicate,
                    "account_metadata"
                );
            }
        }
    }

    #[test]
    fn exact_duplicates_require_the_same_accounts_sides_units_amounts_and_date() {
        let first = entry(1, 1, vec![(1, 100), (1, 100)]);
        let mut second = entry(256, 1, first.legs.clone());
        second.legs.reverse();
        second.leg_accounts.reverse();
        let mut different_account = entry(2, 1, first.legs.clone());
        different_account.leg_accounts[0].0 = 99;
        let mut different_side = entry(3, 1, first.legs.clone());
        different_side.leg_accounts[0].1 = false;
        let mut different_day = entry(4, 1, first.legs.clone());
        different_day.effective = Some(1);
        let entries = vec![
            first,
            second,
            different_account,
            different_side,
            different_day,
            entry(5, 1, vec![(2, 100), (2, 100)]),
            entry(6, 1, vec![(1, 101), (1, 101)]),
            entry(7, 2, vec![(1, 100), (1, 100)]),
            entry(8, 17, Vec::new()),
        ];
        let (verified, output) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::SameSameSame,
            entries.clone(),
            &registry(),
        )
        .unwrap();
        assert_eq!(
            (
                verified.population,
                verified.live_entries,
                verified.live_legs,
                verified.comparisons
            ),
            (9, 7, 14, 23)
        );
        assert_eq!(verified.findings.len(), 1);
        assert_eq!(
            verified.findings[0].statistic,
            VerifiedProcedureStatistic::DuplicateEntries {
                count: 2,
                entries: vec![1, 256],
            }
        );
        assert_eq!(verified.findings[0].population, 7);
        assert_eq!(
            verified.findings[0].narrative,
            "2 entries share the same legs and effective date"
        );
        let mut reordered = entries.clone();
        reordered.reverse();
        assert_eq!(
            recompute(
                [1; 16],
                9,
                VerifiedProcedureParameters::SameSameSame,
                reordered,
                &registry()
            )
            .unwrap()
            .1,
            output
        );
        let request = Certificate {
            source: &[],
            registry_digest: [0; 32],
            output: &output,
            digest: [0; 32],
            parameters: VerifiedProcedureParameters::SameSameSame,
            version: 1,
            book: [1; 16],
            known_at: 9,
            effective_through: None,
        };
        let mut omitted = entries.clone();
        omitted.retain(|entry| entry.identity != 256);
        let mut changed = entries;
        changed
            .iter_mut()
            .find(|entry| entry.identity == 256)
            .unwrap()
            .leg_accounts[0]
            .0 = 99;
        for population in [omitted, changed] {
            assert_eq!(
                replay(&request, [1; 16], 9, population, &registry())
                    .unwrap_err()
                    .predicate,
                "procedure_recomputation"
            );
        }
    }

    #[test]
    fn exact_duplicate_lineage_distinguishes_ancestors_from_common_ancestors() {
        let mut root = entry(1, 1, vec![(1, 90), (1, 90)]);
        let mut left = entry(2, 1, vec![(1, 100), (1, 100)]);
        let mut right = entry(3, 1, left.legs.clone());
        let unrelated = entry(4, 1, left.legs.clone());
        left.supersession.push((root.identity, root.digest, 3));
        right.supersession.push((root.identity, root.digest, 3));
        for (same_legs, expected) in [(false, vec![2, 3, 4]), (true, vec![1, 4])] {
            if same_legs {
                root.legs = left.legs.clone();
            }
            let (verified, _) = recompute(
                [1; 16],
                9,
                VerifiedProcedureParameters::SameSameSame,
                vec![root.clone(), left.clone(), right.clone(), unrelated.clone()],
                &registry(),
            )
            .unwrap();
            assert_eq!(
                verified.comparisons, 30,
                "four inputs, two edges, three tree nodes, six selection charges and eight sort charges"
            );
            assert_eq!(verified.findings.len(), 1);
            assert_eq!(
                verified.findings[0].statistic,
                VerifiedProcedureStatistic::DuplicateEntries {
                    count: expected.len() as u64,
                    entries: expected,
                }
            );
            assert_eq!(verified.findings[0].population, 4);
        }
    }

    #[test]
    fn exact_duplicate_multi_parent_lineage_replays_directed_search_and_work() {
        let first = entry(1, 1, vec![(1, 90), (1, 90)]);
        let second = entry(2, 1, vec![(1, 91), (1, 91)]);
        let mut left = entry(3, 1, vec![(1, 100), (1, 100)]);
        left.supersession = vec![(1, first.digest, 3), (2, second.digest, 3)];
        let mut right = entry(4, 1, left.legs.clone());
        right.supersession = left.supersession.clone();
        for (related, comparisons, findings) in [(false, 39, 1), (true, 42, 0)] {
            if related {
                right.supersession.push((left.identity, left.digest, 3));
            }
            let (verified, _) = recompute(
                [1; 16],
                9,
                VerifiedProcedureParameters::SameSameSame,
                vec![first.clone(), second.clone(), left.clone(), right.clone()],
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.comparisons, comparisons);
            assert_eq!(verified.findings.len(), findings);
        }
    }

    #[test]
    fn exact_duplicate_large_groups_keep_full_counts_and_bounded_ordered_citations() {
        let entries: Vec<_> = (1..=4097)
            .map(|id| entry(id, 1, vec![(1, 100), (1, 100)]))
            .collect();
        let (verified, _) = recompute(
            [1; 16],
            9,
            VerifiedProcedureParameters::SameSameSame,
            entries,
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.comparisons, 53_261);
        assert_eq!(verified.findings.len(), 1);
        let VerifiedProcedureStatistic::DuplicateEntries { count, entries } =
            &verified.findings[0].statistic
        else {
            panic!("duplicate finding")
        };
        assert_eq!(*count, 4097);
        assert_eq!(entries, &(1..=4096).collect::<Vec<_>>());
        assert_eq!(
            verified.findings[0].narrative,
            "4097 entries share the same legs and effective date (the first 4096 by entry id cited)"
        );
    }

    #[test]
    fn exact_scale_zero_and_large_amounts_use_live_legs_and_canonical_cite_order() {
        let (verified, output) =
            recompute([1; 16], 9, ROUND_THREE, population(), &registry()).unwrap();
        assert_eq!(
            (
                verified.population,
                verified.live_entries,
                verified.live_legs
            ),
            (6, 4, 9)
        );
        assert_eq!(
            verified
                .findings
                .iter()
                .map(|f| {
                    let VerifiedProcedureStatistic::RoundLegs { ordinals } = &f.statistic else {
                        panic!("round-amount finding")
                    };
                    (
                        f.entry.expect("round-amount entry"),
                        f.severity,
                        ordinals.clone(),
                    )
                })
                .collect::<Vec<_>>(),
            vec![(256, 2, vec![0, 1]), (1, 2, vec![0, 1]), (2, 1, vec![0])]
        );
        assert_eq!(
            verified.findings[2].narrative,
            "1 of 3 legs are whole multiples of 10^3 units"
        );
        let mut reordered = population();
        reordered.reverse();
        assert_eq!(
            recompute([1; 16], 9, ROUND_THREE, reordered, &registry())
                .unwrap()
                .1,
            output
        );
        let request = Certificate {
            source: &[],
            registry_digest: [0; 32],
            output: &output,
            digest: [0; 32],
            book: [1; 16],
            known_at: 9,
            parameters: ROUND_THREE,
            version: 1,
            effective_through: None,
        };
        assert_eq!(
            replay(&request, [1; 16], 9, population(), &registry())
                .unwrap()
                .0,
            verified
        );
        let mut forged = output.clone();
        *forged.last_mut().unwrap() ^= 1;
        let forged = Certificate {
            output: &forged,
            ..request
        };
        assert_eq!(
            replay(&forged, [1; 16], 9, population(), &registry())
                .unwrap_err()
                .predicate,
            "procedure_recomputation"
        );
        assert_eq!(
            replay(&request, [2; 16], 9, population(), &registry())
                .unwrap_err()
                .predicate,
            "procedure_selection"
        );
    }

    #[test]
    fn reversal_chains_restore_by_parity_even_when_identity_order_is_reversed() {
        for length in 0..64 {
            let mut entries = vec![entry(1000, 1, vec![(1, 100_000), (1, 100_000)])];
            for ordinal in 1..=length {
                let previous = entries.last().unwrap();
                let mut reversal = entry(1000 - ordinal, 4, previous.legs.clone());
                reversal
                    .supersession
                    .push((previous.identity, previous.digest, 1));
                entries.push(reversal);
            }
            let (verified, _) = recompute([1; 16], 9, ROUND_THREE, entries, &registry()).unwrap();
            assert_eq!(verified.population, length as u64 + 1);
            assert_eq!(verified.live_entries, u64::from(length % 2 == 0));
            assert_eq!(verified.live_legs, 2 * u64::from(length % 2 == 0));
            assert_eq!(verified.findings.len(), usize::from(length % 2 == 0));
            if let Some(finding) = verified.findings.first() {
                assert_eq!(finding.entry, Some(1000));
            }
        }
    }

    #[test]
    fn invalid_lineage_unknown_units_and_overflow_cannot_produce_a_result() {
        let original = entry(1, 1, vec![(1, 100_000)]);
        let mut first = entry(2, 4, original.legs.clone());
        first
            .supersession
            .push((original.identity, original.digest, 1));
        let mut second = entry(3, 4, original.legs.clone());
        second.supersession = first.supersession.clone();
        assert_eq!(
            liveness(&[original, first, second], None)
                .unwrap_err()
                .predicate,
            "procedure_lineage"
        );

        let mut a = entry(1, 4, vec![(1, 100_000)]);
        let mut b = entry(2, 4, a.legs.clone());
        a.supersession.push((b.identity, b.digest, 1));
        b.supersession.push((a.identity, a.digest, 1));
        assert_eq!(
            liveness(&[a, b], None).unwrap_err().predicate,
            "procedure_lineage"
        );

        let mut replacement = entry(1, 1, vec![(1, 100_000)]);
        replacement.supersession.push((2, [0; 32], 2));
        assert_eq!(
            recompute([1; 16], 9, ROUND_THREE, vec![replacement], &registry())
                .unwrap_err()
                .predicate,
            "procedure_profile"
        );
        let unknown = entry(1, 1, vec![(99, 100_000)]);
        assert_eq!(
            recompute([1; 16], 9, ROUND_THREE, vec![unknown], &registry())
                .unwrap_err()
                .predicate,
            "procedure_units"
        );
        let mut large_scale = registry();
        large_scale.unit_scales.insert(1, 38);
        assert_eq!(
            recompute([1; 16], 9, ROUND_THREE, population(), &large_scale)
                .unwrap_err()
                .predicate,
            "procedure_arithmetic"
        );
        let too_many_cites = entry(1, 1, vec![(1, 100_000); MAX_CITES]);
        assert_eq!(
            recompute([1; 16], 9, ROUND_THREE, vec![too_many_cites], &registry())
                .unwrap_err()
                .predicate,
            "bounded_input"
        );
    }

    #[test]
    fn decision_card_changes_at_the_total_entry_population_threshold() {
        // Controls affect the decision population without creating monetary
        // work or findings. This distinguishes it from the live-leg population.
        let controls = |n| (0..n).map(|id| entry(id, 17, Vec::new())).collect();
        let (small, _) = recompute([1; 16], 9, ROUND_TWO, controls(99), &registry()).unwrap();
        let (large, _) = recompute([1; 16], 9, ROUND_TWO, controls(100), &registry()).unwrap();
        assert_eq!(
            (small.live_entries, large.live_legs, large.findings.len()),
            (0, 0, 0)
        );
        assert_eq!(small.decision_card[small.decision_card.len() - 17], 3);
        assert_eq!(
            &small.decision_card[small.decision_card.len() - 16..small.decision_card.len() - 8],
            &2400u64.to_le_bytes()
        );
        assert_eq!(
            &small.decision_card[small.decision_card.len() - 8..],
            &1500u64.to_le_bytes()
        );
        let action = b"split_conformal_calibrated";
        let suffix = large.decision_card.len() - action.len() - 5;
        assert_eq!(large.decision_card[suffix], 6);
        assert_eq!(&large.decision_card[suffix + 5..], action);
        assert_ne!(small.decision_card_digest, large.decision_card_digest);
    }

    fn timing_entry(identity: u128, effective: i32, end: i32) -> Entry {
        let mut value = entry(identity, 1, vec![(1, 100_000), (1, 100_000)]);
        value.effective = Some(effective);
        value.period = Some(EntryPeriod {
            code: "FY2026-P01".into(),
            effective,
            end,
            document: None,
        });
        value
    }

    fn replacement_population() -> Vec<Entry> {
        let original = timing_entry(1000, 27, 32);
        let mut undo = entry(2, 4, original.legs.clone());
        undo.recorded_at = 2;
        undo.effective = Some(28);
        undo.supersession
            .push((original.identity, original.digest, 1));
        let digest = hash_parts(
            b"fa:vid:replacement:v1",
            &[&original.identity.to_le_bytes()],
        );
        let identity = u128::from_le_bytes(digest[..16].try_into().unwrap());
        let mut corrected = timing_entry(identity, 29, 32);
        corrected.class = 5;
        corrected.recorded_at = 2;
        corrected.legs = vec![(1, 200_000), (1, 200_000)];
        corrected
            .supersession
            .push((original.identity, original.digest, 2));
        let mut payment = timing_entry(3, 30, 32);
        payment.recorded_at = 3;
        payment.legs = vec![(1, 50_000), (1, 50_000)];
        payment
            .settlements
            .push((corrected.identity, corrected.digest));
        vec![original, undo, corrected, payment]
    }

    #[test]
    fn resolved_replacements_use_the_complete_prefix_before_effective_selection() {
        let entries = replacement_population();
        let replacement = entries[2].identity;
        for profile in [
            ROUND_THREE,
            VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
        ] {
            for (through, live_entries) in [(26, 0), (27, 1), (28, 0), (29, 1), (30, 2)] {
                let (verified, _) = recompute_version(
                    [1; 16],
                    3,
                    2,
                    Some(through),
                    profile,
                    entries.clone(),
                    &registry(),
                )
                .unwrap();
                assert_eq!(verified.population, 4);
                assert_eq!(verified.live_entries, live_entries);
                if through == 29 {
                    assert_eq!(verified.findings.len(), 1);
                    assert_eq!(verified.findings[0].entry, Some(replacement));
                }
            }
            let (legacy, _) = recompute([1; 16], 3, profile, entries.clone(), &registry()).unwrap();
            let (current, _) =
                recompute_version([1; 16], 3, 2, None, profile, entries.clone(), &registry())
                    .unwrap();
            assert_eq!(legacy.findings, current.findings);
            assert_eq!(legacy.inputs_digest, current.inputs_digest);
        }
        // The same witness cannot resolve a certificate whose recorded
        // population ended before that payment, whatever its effective cutoff.
        for through in [None, Some(26), Some(29)] {
            assert_eq!(
                recompute_version(
                    [1; 16],
                    2,
                    2,
                    through,
                    ROUND_THREE,
                    entries[..3].to_vec(),
                    &registry(),
                )
                .unwrap_err()
                .predicate,
                "procedure_identity"
            );
        }
    }

    #[test]
    fn replacement_identity_requires_signed_digest_time_namespace_and_paired_lineage() {
        for (variant, predicate) in [
            ("missing pair", "procedure_lineage"),
            ("different commit", "procedure_lineage"),
            ("target digest", "procedure_lineage"),
            ("target time", "procedure_lineage"),
            ("duplicate identity", "procedure_lineage"),
            ("legacy identity", "procedure_profile"),
            ("missing witness", "procedure_identity"),
            ("witness digest", "procedure_identity"),
            ("witness time", "procedure_identity"),
            ("pending witness", "procedure_identity"),
            ("migration witness", "procedure_identity"),
            ("control witness", "procedure_identity"),
        ] {
            let mut entries = replacement_population();
            match variant {
                "missing pair" => {
                    entries.remove(1);
                }
                "different commit" => entries[1].recorded_at = 1,
                "target digest" => entries[2].supersession[0].1[0] ^= 1,
                "target time" => entries[0].recorded_at = 2,
                "duplicate identity" => entries.push(entries[0].clone()),
                "legacy identity" => entries[2].identity ^= 1,
                "missing witness" => {
                    entries.pop();
                }
                "witness digest" => entries[3].settlements[0].1[0] ^= 1,
                "witness time" => entries[3].recorded_at = 2,
                "pending witness" => entries[3].class = 2,
                "migration witness" => entries[3].class = 12,
                "control witness" => entries[3].legs.clear(),
                _ => unreachable!(),
            }
            for through in [None, Some(26), Some(29)] {
                assert_eq!(
                    recompute_version(
                        [1; 16],
                        3,
                        2,
                        through,
                        ROUND_THREE,
                        entries.clone(),
                        &registry(),
                    )
                    .unwrap_err()
                    .predicate,
                    predicate,
                    "{variant} at {through:?}"
                );
            }
        }
    }

    #[test]
    fn replacement_supersession_tracks_reversal_and_restoration_independently() {
        let mut entries = replacement_population();
        entries.pop();
        let original = entries[0].identity;
        let corrected = entries[2].identity;
        for (identity, target, effective) in [(10, 1, 30), (11, 2, 31), (12, 4, 32)] {
            let mut undo = entry(identity, 4, entries[target].legs.clone());
            undo.recorded_at = entries.len() as u64;
            undo.effective = Some(effective);
            undo.supersession
                .push((entries[target].identity, entries[target].digest, 1));
            entries.push(undo);
        }
        for (through, expected) in [
            (28, None),
            (29, Some(corrected)),
            (30, Some(corrected)),
            (31, Some(original)),
            (32, Some(corrected)),
        ] {
            let (verified, _) = recompute_version(
                [1; 16],
                5,
                2,
                Some(through),
                ROUND_THREE,
                entries.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.live_entries, u64::from(expected.is_some()));
            assert_eq!(
                verified
                    .findings
                    .iter()
                    .map(|finding| finding.entry.expect("entry-specific finding"))
                    .collect::<Vec<_>>(),
                expected.into_iter().collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn balance_screen_v3_cutoff_precedes_reversal_parity_and_restores_original_citations() {
        let mut definitions = registry();
        definitions.account_types.insert(1, 2);
        definitions.account_codes.insert(0, "A-stock".into());
        definitions
            .account_roles
            .insert(0, BTreeSet::from(["inventory".into()]));
        let original = entry(1000, 1, vec![(1, 100), (1, 100)]);
        let mut reversed = entry(2, 4, original.legs.clone());
        reversed.recorded_at = 2;
        reversed.effective = Some(20);
        reversed.leg_accounts = vec![(0, false), (1, true)];
        reversed
            .supersession
            .push((original.identity, original.digest, 1));
        let mut restored = entry(3, 4, original.legs.clone());
        restored.recorded_at = 3;
        restored.effective = Some(30);
        restored
            .supersession
            .push((reversed.identity, reversed.digest, 1));
        let entries = vec![
            original,
            reversed,
            restored,
            entry(4, 17, Vec::new()),
            entry(5, 2, vec![(1, 1_000), (1, 1_000)]),
        ];
        for (profile, expected_comparisons, expected_statistic_population) in [
            (
                VerifiedProcedureParameters::InventoryAging { stale_days: 5 },
                1,
                1,
            ),
            (
                VerifiedProcedureParameters::BalanceSheetSolvency {
                    fair_value_haircut_bps: 5_000,
                },
                2,
                2,
            ),
        ] {
            let mut input_digests = BTreeSet::new();
            for (through, expected_live) in [(-1, 0), (10, 1), (20, 0), (30, 1)] {
                let (verified, output) = recompute_version(
                    [1; 16],
                    9,
                    3,
                    Some(through),
                    profile,
                    entries.clone(),
                    &definitions,
                )
                .unwrap();
                assert_eq!(
                    verified.population, 5,
                    "controls, pending entries and future reversals remain in the authenticated source"
                );
                assert_eq!(
                    (
                        verified.live_entries,
                        verified.live_legs,
                        verified.comparisons
                    ),
                    (
                        expected_live,
                        expected_live * 2,
                        expected_live * expected_comparisons
                    )
                );
                assert_eq!(verified.findings.len() as u64, expected_live);
                assert!(input_digests.insert(verified.inputs_digest));
                if let Some(finding) = verified.findings.first() {
                    assert_eq!(finding.population, expected_statistic_population);
                    assert_eq!(finding.entry, None);
                    match profile {
                        VerifiedProcedureParameters::InventoryAging { .. } => {
                            assert_eq!(finding.severity, 3);
                            assert_eq!(
                                finding.statistic,
                                VerifiedProcedureStatistic::StaleInventory {
                                    account: 0,
                                    unit: 1,
                                    amount: 100,
                                    scale: 2,
                                    legs: vec![(1000, 0)],
                                }
                            );
                        }
                        VerifiedProcedureParameters::BalanceSheetSolvency { .. } => {
                            assert_eq!(finding.severity, 4);
                            assert_eq!(
                                finding.statistic,
                                VerifiedProcedureStatistic::InsolvencyDeficit {
                                    unit: 1,
                                    amount: 50,
                                    scale: 2,
                                    accounts: vec![0, 1],
                                    entries: vec![1000],
                                }
                            );
                        }
                        _ => unreachable!(),
                    }
                }
                let request = Certificate {
                    source: &[],
                    registry_digest: [0; 32],
                    output: &output,
                    digest: [0; 32],
                    parameters: profile,
                    version: 3,
                    book: [1; 16],
                    known_at: 9,
                    effective_through: Some(through),
                };
                assert_eq!(
                    replay(&request, [1; 16], 9, entries.clone(), &definitions)
                        .unwrap()
                        .0,
                    verified
                );
                let forged = Certificate {
                    effective_through: Some(through + 1),
                    ..request
                };
                assert_eq!(
                    replay(&forged, [1; 16], 9, entries.clone(), &definitions)
                        .unwrap_err()
                        .predicate,
                    "procedure_recomputation"
                );
            }
        }
    }

    #[test]
    fn v2_cutoff_precedes_reversal_parity_and_retains_undated_population() {
        let original = timing_entry(1000, 28, 31);
        let mut reversed = entry(2, 4, original.legs.clone());
        reversed.effective = Some(29);
        reversed
            .supersession
            .push((original.identity, original.digest, 1));
        let mut restored = entry(3, 4, reversed.legs.clone());
        restored.effective = Some(30);
        restored
            .supersession
            .push((reversed.identity, reversed.digest, 1));
        let entries = vec![original, reversed, restored, entry(4, 17, Vec::new())];
        for profile in [
            ROUND_THREE,
            VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
        ] {
            let mut digests = BTreeSet::new();
            for (through, expected_live) in [(27, 0), (28, 1), (29, 0), (30, 1)] {
                let (verified, output) = recompute_version(
                    [1; 16],
                    9,
                    2,
                    Some(through),
                    profile,
                    entries.clone(),
                    &registry(),
                )
                .unwrap();
                assert_eq!(verified.version, 2);
                assert_eq!(verified.effective_through, Some(through));
                assert_eq!(
                    verified.population, 4,
                    "controls and later-effective entries stay bound"
                );
                assert_eq!(verified.live_entries, expected_live);
                assert_eq!(verified.findings.len() as u64, expected_live);
                assert!(digests.insert(verified.inputs_digest));
                let request = Certificate {
                    source: &[],
                    registry_digest: [0; 32],
                    output: &output,
                    digest: [0; 32],
                    parameters: profile,
                    version: 2,
                    book: [1; 16],
                    known_at: 9,
                    effective_through: Some(through),
                };
                assert_eq!(
                    replay(&request, [1; 16], 9, entries.clone(), &registry())
                        .unwrap()
                        .0,
                    verified
                );
                let forged = Certificate {
                    effective_through: Some(through + 1),
                    ..request
                };
                assert_eq!(
                    replay(&forged, [1; 16], 9, entries.clone(), &registry())
                        .unwrap_err()
                        .predicate,
                    "procedure_recomputation"
                );
            }
            let (legacy, legacy_output) =
                recompute([1; 16], 9, profile, entries.clone(), &registry()).unwrap();
            let (current, current_output) =
                recompute_version([1; 16], 9, 2, None, profile, entries.clone(), &registry())
                    .unwrap();
            assert_eq!(legacy.findings, current.findings);
            assert_eq!(legacy.inputs_digest, current.inputs_digest);
            assert_ne!(legacy.parameters_digest, current.parameters_digest);
            assert_ne!(
                legacy_output, current_output,
                "the new law has its own version"
            );
        }
    }

    #[test]
    fn period_end_uses_the_exclusive_end_and_live_posting_population() {
        let mut pending = timing_entry(5, 30, 31);
        pending.class = 2;
        let entries = vec![
            timing_entry(1, 27, 31),
            timing_entry(2, 28, 31),
            timing_entry(3, 29, 31),
            timing_entry(4, 30, 31),
            pending,
            entry(6, 17, Vec::new()),
        ];
        for (window_days, expected) in [
            (0, vec![]),
            (1, vec![(4, 0)]),
            (3, vec![(2, 2), (3, 1), (4, 0)]),
        ] {
            let (verified, _) = recompute(
                [1; 16],
                9,
                VerifiedProcedureParameters::PeriodEndTiming { window_days },
                entries.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.procedure, "jet.period_end_timing");
            assert_eq!(
                (
                    verified.population,
                    verified.live_entries,
                    verified.live_legs
                ),
                (6, 4, 0)
            );
            let observed: Vec<_> = verified
                .findings
                .iter()
                .map(|finding| {
                    let VerifiedProcedureStatistic::DaysToPeriodEnd { period, days } =
                        &finding.statistic
                    else {
                        panic!("period-end finding")
                    };
                    assert_eq!(period, "FY2026-P01");
                    assert_eq!(finding.severity, 1);
                    assert_eq!(finding.population, 4);
                    (finding.entry.expect("period-end entry"), *days)
                })
                .collect();
            assert_eq!(observed, expected);
        }
    }

    #[test]
    fn period_end_requires_authenticated_periods_and_widens_day_arithmetic() {
        let profile = VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 };
        assert_eq!(
            recompute(
                [1; 16],
                9,
                profile,
                vec![entry(1, 1, vec![(1, 100_000)])],
                &registry(),
            )
            .unwrap_err()
            .predicate,
            "procedure_period"
        );
        let (verified, _) = recompute(
            [1; 16],
            9,
            profile,
            vec![
                timing_entry(1, i32::MIN, i32::MAX),
                timing_entry(2, i32::MIN, i32::MIN + 1),
                timing_entry(3, i32::MAX, i32::MAX),
            ],
            &registry(),
        )
        .unwrap();
        assert_eq!(verified.findings.len(), 1);
        assert_eq!(verified.findings[0].entry, Some(2));
        assert_eq!(verified.findings[0].statistic.value(), 0);
    }

    #[test]
    fn period_end_reversal_chains_restore_the_original_period_observation() {
        let original = timing_entry(1000, 30, 31);
        let mut entries = vec![original];
        for length in 0..16 {
            let (verified, _) = recompute(
                [1; 16],
                9,
                VerifiedProcedureParameters::PeriodEndTiming { window_days: 3 },
                entries.clone(),
                &registry(),
            )
            .unwrap();
            assert_eq!(verified.live_entries, u64::from(length % 2 == 0));
            assert_eq!(verified.live_legs, 0);
            assert_eq!(verified.findings.len(), usize::from(length % 2 == 0));
            let previous = entries.last().unwrap();
            let mut reversal = entry(999 - length, 4, previous.legs.clone());
            reversal
                .supersession
                .push((previous.identity, previous.digest, 1));
            entries.push(reversal);
        }
    }
}
