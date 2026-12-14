//! Supported forensic procedure profiles, parameters, defaults, and complexity classes.

use super::*;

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
        /// Only v6 has no order parameter. Its contractual flows are outflows first.
        same_day_order: Option<crate::solvency::SameDayOrder>,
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
            Self::CashFlowSolvency {
                horizon_days,
                same_day_order,
            } => {
                let mut fields = vec![("horizon_days", horizon_days)];
                if let Some(order) = same_day_order {
                    fields.push((
                        "same_day_order",
                        match order {
                            crate::solvency::SameDayOrder::ConservativeOutflowsFirst => 1,
                            crate::solvency::SameDayOrder::EndOfDayNet => 2,
                        },
                    ));
                }
                fields
            }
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

    pub(in crate::report) fn input_definitions(self) -> &'static [(&'static str, &'static str)] {
        if self.is_trace() { &libr::INPUTS } else { &[] }
    }

    pub(in crate::report) fn parameter_defaults(self) -> &'static [(&'static str, u32)] {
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
            Self::CashFlowSolvency {
                same_day_order: None,
                ..
            } => &[("horizon_days", 30)],
            Self::CashFlowSolvency {
                same_day_order: Some(_),
                ..
            } => &[("horizon_days", 30), ("same_day_order", 1)],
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

    pub(in crate::report) fn supports_cutoff(self, version: u16) -> bool {
        matches!(self, Self::OpenItemsAging { .. }) && version == 1
            || matches!(
                self,
                Self::SuspenseAging { .. }
                    | Self::InventoryAging { .. }
                    | Self::BalanceSheetSolvency { .. }
                    | Self::IntercompanyCoverage
            ) && version == 3
            || matches!(self, Self::PonziNetInvestment { .. }) && version == 5
            || matches!(
                (self, version),
                (
                    Self::CashFlowSolvency {
                        same_day_order: None,
                        ..
                    },
                    6
                ) | (
                    Self::CashFlowSolvency {
                        same_day_order: Some(_),
                        ..
                    },
                    7
                )
            )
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
