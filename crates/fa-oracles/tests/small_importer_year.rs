//! Engine-independent verification of the synthetic small-importer year
//! generator, exact integer oracle, and zero-tolerance monthly tie-out
//! comparator (bead `fa-txgy.6`).
//!
//! Because `registries/workspace_topology.toml` keeps `fa-oracles` strictly
//! engine-independent (`allowlist = ["fa-registry", "fa-reference", "fa-time"]`),
//! these tests verify the independent oracle itself; the full real-engine
//! 12-month workload driving `fa::Book`, `fa-canon`, `fa-journal`, `fa-notary`,
//! and `fa-verify` lives in `crates/fa/tests/small_importer_year.rs`.

use fa_oracles::small_importer_year::{
    DEFAULT_SEED, accounts, allocate_largest_remainder, evaluate_independent_oracle,
    generate_small_importer_year, mul_div_half_even, mul_div_half_even_signed, tie_out_year,
};

#[test]
fn oracle_scenario_is_deterministic_and_conserves_all_units() {
    let s1 = generate_small_importer_year(DEFAULT_SEED);
    let s2 = generate_small_importer_year(DEFAULT_SEED);
    assert_eq!(s1, s2);
    assert_eq!(s1.months.len(), 12);

    let o1 = evaluate_independent_oracle(&s1);
    let o2 = evaluate_independent_oracle(&s2);
    assert_eq!(o1, o2);
    assert_eq!(o1.months.len(), 12);
    assert_eq!(o1.containers.len(), 12);

    // Every container separates customs basis from recognized book carrying value,
    // and every month closes with exact zero-sum trial balances across USD, EUR, and QTY.
    for (idx, container) in o1.containers.iter().enumerate() {
        assert_ne!(
            container.customs_basis_usd,
            container.recognized_purchase_usd,
            "month {} customs basis must differ from book recognition basis",
            idx + 1
        );
        assert!(container.gross_excise_usd > 0);
        assert!(container.excise_credit_usd > 0);
        assert_eq!(
            container.net_excise_usd,
            container.gross_excise_usd - container.excise_credit_usd
        );
    }

    for month in &o1.months {
        let usd_sum: i128 = month.functional_tb.values().sum();
        let eur_sum: i128 = month.eur_tb.values().sum();
        let qty_sum: i128 = month.qty_tb.values().sum();
        assert_eq!(usd_sum, 0);
        assert_eq!(eur_sum, 0);
        assert_eq!(qty_sum, 0);
        // Inventory-in-transit must always clear to zero after container lot capitalization.
        assert_eq!(
            month
                .functional_tb
                .get(accounts::INVENTORY_IN_TRANSIT)
                .copied()
                .unwrap_or(0),
            0
        );
        // Lot open totals must tie exactly to the inventory asset balance in USD and QTY.
        let open_cost_sum: i128 = month.lots.iter().map(|l| l.open_cost).sum();
        let open_qty_sum: i128 = month.lots.iter().map(|l| l.open_qty).sum();
        assert_eq!(
            month
                .functional_tb
                .get(accounts::INVENTORY_LOTS)
                .copied()
                .unwrap_or(0),
            open_cost_sum
        );
        assert_eq!(
            month
                .qty_tb
                .get(accounts::INVENTORY_LOTS)
                .copied()
                .unwrap_or(0),
            open_qty_sum
        );
        // AR and AP aging totals must tie exactly to AR (USD) and Foreign AP (EUR) balances.
        assert_eq!(
            month.ar_aging.total_debits,
            month.functional_tb.get(accounts::AR).copied().unwrap_or(0)
        );
        assert_eq!(
            month.ap_aging.total_credits,
            -month.eur_tb.get(accounts::FOREIGN_AP).copied().unwrap_or(0)
        );
    }

    // Exact self tie-out passes with 0 variances.
    let report = tie_out_year(&o1.months, &o2.months);
    assert!(report.is_exact(), "{:?}", report.variances);
}

#[test]
fn oracle_planted_variance_surfaces_in_its_month_without_absorption() {
    let scenario = generate_small_importer_year(DEFAULT_SEED);
    let oracle = evaluate_independent_oracle(&scenario);
    let mut mutated = oracle.months.clone();

    // Plant a 1-cent variance in month 7's COGS and Inventory balances.
    let m7 = &mut mutated[6];
    *m7.functional_tb.get_mut(accounts::COGS).unwrap() += 1;
    *m7.functional_tb.get_mut(accounts::INVENTORY_LOTS).unwrap() -= 1;

    let report = tie_out_year(&oracle.months, &mutated);
    assert!(!report.is_exact());
    assert_eq!(report.variances.len(), 2);
    assert_eq!(report.variances_in_month(7).len(), 2);
    for other_month in 1u8..=12 {
        if other_month != 7 {
            assert!(report.variances_in_month(other_month).is_empty());
        }
    }
}

#[test]
fn oracle_exact_integer_helpers_obey_half_even_and_largest_remainder() {
    assert_eq!(mul_div_half_even(5, 1, 2), 2); // 2.5 -> 2 (even)
    assert_eq!(mul_div_half_even(7, 1, 2), 4); // 3.5 -> 4 (even)
    assert_eq!(mul_div_half_even(10, 1, 3), 3);
    assert_eq!(mul_div_half_even(20, 1, 3), 7);
    assert_eq!(mul_div_half_even_signed(-5, 1, 2), -2);
    assert_eq!(mul_div_half_even_signed(-7, 1, 2), -4);
    assert_eq!(mul_div_half_even_signed(7, 1, 2), 4);

    // Exact tie-break by lowest index on equal remainders.
    assert_eq!(allocate_largest_remainder(10, &[1, 1, 1]), vec![4, 3, 3]);
    assert_eq!(
        allocate_largest_remainder(100, &[1, 2, 3]),
        vec![17, 33, 50]
    );
}
