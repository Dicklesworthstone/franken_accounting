use super::test_support::*;
use super::*;

#[test]
fn whole_portfolio_equals_single_account_reads_and_includes_empty_leaves() {
    let mut h = Harness::new();
    let invoice = h.post("invoice", "2026-03-01", h.usd, ("ar", "sales"), 100, None);
    h.post(
        "payment",
        "2026-03-15",
        h.usd,
        ("cash", "ar"),
        40,
        Some(invoice),
    );
    h.post(
        "eur",
        "2026-03-01",
        h.eur,
        ("ar", "sales"),
        (1_i128 << 90) + 7,
        None,
    );
    h.post("bill", "2026-03-02", h.usd, ("expense", "ap"), 19, None);
    let at = h.head();
    let report = h.report(&h.request());
    assert_eq!(report.request().known_at, Some(at));
    assert_eq!(report.accounts().len(), 6);
    assert!(report.is_complete_and_reconciled());
    assert!(!report.has_pending_reservations());
    assert!(report.uncovered_accounts().is_empty());
    assert!(
        report
            .accounts()
            .windows(2)
            .all(|pair| pair[0].account().code < pair[1].account().code)
    );
    for account in report.accounts() {
        let single = h
            .book
            .reconcile_effective_date_aging(
                &h.cx(),
                PRINCIPAL,
                &cap(&["read"]),
                &AgingReconciliationRequest {
                    account: account.account().vid,
                    effective_through: report.request().effective_through,
                    known_at: Some(at),
                    buckets: report.request().buckets.clone(),
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(*account, single);
    }
    let idle = report
        .accounts()
        .iter()
        .find(|a| a.account().code == "idle")
        .unwrap();
    assert!(idle.rows().is_empty());
    assert!(idle.is_reconciled());
    assert_eq!(
        h.head(),
        at,
        "the portfolio is a read, not a journal publication"
    );
    assert_eq!(
        report.canonical_bytes().unwrap(),
        h.report(&h.request()).canonical_bytes().unwrap()
    );
}

#[test]
fn selection_order_is_canonical_and_balanced_subsets_never_claim_whole_book_coverage() {
    let h = Harness::new();
    let mut request = h.request();
    request.scope = AgingAccountScope::Selected(vec![h.id("sales"), h.id("ar")]);
    let one = h.report(&request);
    request.scope = AgingAccountScope::Selected(vec![h.id("ar"), h.id("sales")]);
    let two = h.report(&request);
    assert_eq!(one, two);
    assert_eq!(
        one.canonical_bytes().unwrap(),
        two.canonical_bytes().unwrap()
    );
    assert!(one.is_reconciled());
    assert!(!one.is_complete_and_reconciled());
    assert_eq!(one.uncovered_accounts().len(), 4);
    request.scope = AgingAccountScope::Selected(Vec::new());
    let none = h.report(&request);
    assert!(none.accounts().is_empty());
    assert!(none.is_reconciled());
    assert!(!none.is_complete());
    assert_eq!(none.uncovered_accounts().len(), 6);
}

#[test]
fn both_time_coordinates_and_chart_coverage_survive_later_publications_and_reopen() {
    let mut h = Harness::new();
    let invoice = h.post("invoice", "2026-03-01", h.usd, ("ar", "sales"), 100, None);
    let mut request = h.request();
    request.known_at = Some(h.head());
    let original = h.report(&request);
    h.post(
        "later-payment",
        "2026-03-20",
        h.usd,
        ("cash", "ar"),
        40,
        Some(invoice),
    );
    h.add_leaf("new-leaf");
    let h = h.reopen();
    assert_eq!(h.report(&request), original);
    let mut early = h.request();
    early.effective_through = day("2026-03-10");
    let early = h.report(&early);
    let late = h.report(&h.request());
    assert_eq!(early.accounts().len(), 7);
    let ar_net = |p: &AgingPortfolio| {
        p.accounts()
            .iter()
            .find(|a| a.account().code == "ar")
            .unwrap()
            .rows()[0]
            .open_net
    };
    assert_eq!(ar_net(&early), 100);
    assert_eq!(ar_net(&late), 60);
    assert!(early.is_complete_and_reconciled());
    assert!(late.is_complete_and_reconciled());
}

#[test]
fn a_promoted_account_stays_in_the_portfolio_while_it_has_rows() {
    let mut h = Harness::new();
    let invoice = h.post("invoice", "2026-03-01", h.usd, ("ar", "sales"), 100, None);
    h.post("sale", "2026-03-02", h.usd, ("cash", "sales"), 7, None);
    h.promote("ar");
    h.promote("idle");
    let codes = |accounts: &[AgingReconciliation]| {
        accounts
            .iter()
            .map(|a| (a.account().code.clone(), a.account().is_leaf))
            .collect::<Vec<_>>()
    };
    let leaf = |code: &str| (code.to_string(), true);
    let summary = |code: &str| (code.to_string(), false);

    // The whole selection keeps the receivable and drops the unused account.
    let whole = h.report(&h.request());
    assert_eq!(
        codes(whole.accounts()),
        [
            leaf("ap"),
            summary("ar"),
            leaf("cash"),
            leaf("expense"),
            leaf("sales")
        ]
    );
    assert!(whole.is_complete_and_reconciled());
    let receivable = &whole.accounts()[1];
    assert_eq!(receivable.rows()[0].open_net, 100);
    let single = |code: &str| {
        h.book
            .reconcile_effective_date_aging(
                &h.cx(),
                PRINCIPAL,
                &cap(&["read"]),
                &AgingReconciliationRequest {
                    account: h.id(code),
                    effective_through: whole.request().effective_through,
                    known_at: whole.request().known_at,
                    buckets: whole.request().buckets.clone(),
                },
            )
            .unwrap()
    };
    assert_eq!(*receivable, single("ar").unwrap());
    assert!(single("summary").is_err());

    // A selection without it says so; a named one is reported even if empty.
    let select = |codes: &[&str]| {
        h.report(&AgingPortfolioRequest {
            scope: AgingAccountScope::Selected(codes.iter().map(|code| h.id(code)).collect()),
            ..h.request()
        })
    };
    let without = select(&["ap", "cash", "expense", "sales"]);
    assert!(!without.is_complete());
    assert_eq!(without.uncovered_accounts().len(), 1);
    assert_eq!(without.uncovered_accounts()[0].code, "ar");
    let named = select(&["ar", "idle"]);
    assert_eq!(codes(named.accounts()), [summary("ar"), summary("idle")]);
    assert!(named.accounts()[1].rows().is_empty());

    // The reversal of its own entry still belongs to it.
    h.reverse("undo", "2026-03-20", h.usd, ("ar", "sales"), 100, invoice);
    let undone = h.report(&h.request());
    assert!(undone.is_complete_and_reconciled());
    let row = &undone.accounts()[1].rows()[0];
    assert_eq!(
        (row.posted_debits, row.posted_credits, row.open_net),
        (100, 100, 0)
    );
}

#[test]
fn invalid_selection_and_absent_authority_refuse_without_publication() {
    let h = Harness::new();
    let at = h.head();
    for scope in [
        AgingAccountScope::Selected(vec![h.id("ar"), h.id("ar")]),
        AgingAccountScope::Selected(vec![h.id("summary")]),
        AgingAccountScope::Selected(vec![VId(1); MAX_AGING_PORTFOLIO_ACCOUNTS + 1]),
    ] {
        let request = AgingPortfolioRequest {
            scope,
            ..h.request()
        };
        assert!(
            h.book
                .reconcile_aging_portfolio(&h.cx(), PRINCIPAL, &cap(&["read"]), &request)
                .unwrap()
                .is_err()
        );
    }
    let missing = AgingPortfolioRequest {
        scope: AgingAccountScope::Selected(vec![h.id("ar"), VId(999)]),
        ..h.request()
    };
    let refusal = h
        .book
        .reconcile_aging_portfolio(&h.cx(), PRINCIPAL, &cap(&["read"]), &missing)
        .unwrap()
        .expect_err("the book has no such account");
    assert_eq!(
        (refusal.code, refusal.exit),
        (fa_journal::refusal::code::UNKNOWN_ACCOUNT, exit::REFUSAL)
    );
    let request = AgingPortfolioRequest {
        known_at: Some(CommitSeq(at.0 + 1)),
        ..h.request()
    };
    assert!(
        h.book
            .reconcile_aging_portfolio(&h.cx(), PRINCIPAL, &cap(&["read"]), &request)
            .unwrap()
            .is_err()
    );
    let request = AgingPortfolioRequest {
        buckets: AgingBuckets::new((0..129).collect()).unwrap(),
        ..h.request()
    };
    assert!(
        h.book
            .reconcile_aging_portfolio(&h.cx(), PRINCIPAL, &cap(&["read"]), &request)
            .unwrap()
            .is_err()
    );
    assert!(
        h.book
            .reconcile_aging_portfolio(&h.cx(), PRINCIPAL, &cap(&["post"]), &h.request())
            .unwrap()
            .is_err()
    );
    assert!(
        h.book
            .reconcile_aging_portfolio(&h.cx(), VId(99), &cap(&["read"]), &h.request())
            .unwrap()
            .is_err()
    );
    assert_eq!(h.head(), at);
}

#[test]
fn offsetting_account_discrepancies_are_not_cancelled_and_pending_is_separate() {
    let mut h = Harness::new();
    h.post("ar", "2026-03-01", h.usd, ("ar", "sales"), 10, None);
    h.post("cash", "2026-03-01", h.usd, ("cash", "sales"), 10, None);
    let (chart, aging, mut control) = h.sources();
    control
        .rows
        .iter_mut()
        .find(|r| r.account == h.id("ar"))
        .unwrap()
        .debits += 1;
    let cash = control
        .rows
        .iter_mut()
        .find(|r| r.account == h.id("cash"))
        .unwrap();
    cash.debits -= 1;
    cash.debits_pending = 4;
    cash.credits_pending = 4;
    let request = normalize(&h.request(), h.head()).unwrap();
    let ids = selected(&chart, &request.scope).unwrap();
    let report = partition(
        h.book.context().book_id,
        request,
        &chart,
        &ids,
        aging,
        control,
        &h.book.context().units,
    )
    .unwrap()
    .unwrap();
    let differences: Vec<_> = report
        .accounts()
        .iter()
        .flat_map(|a| a.rows())
        .map(|r| r.difference)
        .collect();
    assert_eq!(differences.iter().sum::<i128>(), 0);
    assert_eq!(differences.iter().filter(|n| **n != 0).count(), 2);
    assert!(report.is_complete());
    assert!(!report.is_reconciled());
    assert!(!report.is_complete_and_reconciled());
    assert!(
        report.has_pending_reservations(),
        "opposite reservations must not be netted away"
    );
}

#[test]
fn invalid_rows_in_omitted_accounts_fail_closed() {
    let mut h = Harness::new();
    h.post("invoice", "2026-03-01", h.usd, ("ar", "sales"), 100, None);
    let (chart, aging, control) = h.sources();
    let request = normalize(
        &AgingPortfolioRequest {
            scope: AgingAccountScope::Selected(vec![h.id("idle")]),
            ..h.request()
        },
        h.head(),
    )
    .unwrap();
    let ids = selected(&chart, &request.scope).unwrap();
    let mut duplicate = control.clone();
    duplicate.rows.push(duplicate.rows[0].clone());
    let mut negative = control.clone();
    negative.rows[0].debits = -1;
    let mut unknown = control.clone();
    unknown.rows[0].unit_id = u32::MAX;
    for bad in [duplicate, negative, unknown] {
        assert!(
            partition(
                h.book.context().book_id,
                request.clone(),
                &chart,
                &ids,
                aging.clone(),
                bad,
                &h.book.context().units
            )
            .is_err()
        );
    }
    let mut bad = aging;
    bad.totals.push(bad.totals[0].clone());
    assert!(
        partition(
            h.book.context().book_id,
            request,
            &chart,
            &ids,
            bad,
            control,
            &h.book.context().units
        )
        .is_err()
    );
}

#[test]
fn per_cell_difference_overflow_is_refused_not_wrapped() {
    let mut h = Harness::new();
    h.post("invoice", "2026-03-01", h.usd, ("ar", "sales"), 1, None);
    let (chart, mut aging, mut control) = h.sources();
    let row = control
        .rows
        .iter_mut()
        .find(|r| r.account == h.id("ar"))
        .unwrap();
    row.debits = i128::MAX;
    row.credits = 0;
    let total = aging
        .totals
        .iter_mut()
        .find(|r| r.account == h.id("ar"))
        .unwrap();
    total.amounts.debits = 0;
    total.amounts.credits = i128::MAX;
    let request = normalize(&h.request(), h.head()).unwrap();
    let ids = selected(&chart, &request.scope).unwrap();
    assert!(matches!(
        partition(
            h.book.context().book_id,
            request,
            &chart,
            &ids,
            aging,
            control,
            &h.book.context().units
        ),
        Err(BookError::Registers(RegisterError::Overflow))
    ));
}

#[test]
fn allocation_entries_into_ar_and_ap_reconcile_in_single_account_and_portfolio_aging() {
    let mut h = Harness::new();
    let alloc_ar = h.post_allocation("alloc-ar", "2026-03-05", h.usd, "ar", "sales", 250);
    let alloc_ap = h.post_allocation("alloc-ap", "2026-03-06", h.usd, "expense", "ap", 120);
    // Partially settle the allocated AR open item to verify settlement against
    // an Allocation leg also reconciles cleanly.
    h.post(
        "settle-alloc-ar",
        "2026-03-18",
        h.usd,
        ("cash", "ar"),
        100,
        Some(alloc_ar),
    );
    let _ = alloc_ap;

    let at = h.head();
    let portfolio = h.report(&h.request());
    assert!(portfolio.is_complete_and_reconciled());

    for code in ["ar", "ap", "expense", "sales", "cash"] {
        let single = h
            .book
            .reconcile_effective_date_aging(
                &h.cx(),
                PRINCIPAL,
                &cap(&["read"]),
                &AgingReconciliationRequest {
                    account: h.id(code),
                    effective_through: day("2026-03-31"),
                    known_at: Some(at),
                    buckets: AgingBuckets::thirty_day(),
                },
            )
            .unwrap()
            .unwrap();
        assert!(
            single.is_reconciled(),
            "{code} did not reconcile: {single:?}"
        );
        assert!(
            single.rows().iter().all(|r| r.difference == 0),
            "{code} had nonzero difference: {:?}",
            single.rows()
        );
    }

    let ar_recon = portfolio
        .accounts()
        .iter()
        .find(|a| a.account().code == "ar")
        .unwrap();
    assert_eq!(ar_recon.rows().len(), 1);
    assert_eq!(ar_recon.rows()[0].posted_net, 150);
    assert_eq!(ar_recon.rows()[0].open_net, 150);
    assert_eq!(ar_recon.rows()[0].difference, 0);

    let ap_recon = portfolio
        .accounts()
        .iter()
        .find(|a| a.account().code == "ap")
        .unwrap();
    assert_eq!(ap_recon.rows().len(), 1);
    assert_eq!(ap_recon.rows()[0].posted_net, -120);
    assert_eq!(ap_recon.rows()[0].open_net, -120);
    assert_eq!(ap_recon.rows()[0].difference, 0);
}

#[test]
fn portfolio_row_cap_counts_after_filtering_and_enforces_exact_boundaries() {
    let mut h = Harness::new();
    h.post("ar-inv", "2026-03-01", h.usd, ("ar", "sales"), 100, None);
    h.post("ap-bill", "2026-03-02", h.usd, ("expense", "ap"), 50, None);
    let (chart, base_aging, base_control) = h.sources();
    let ar_id = h.id("ar");
    let ap_id = h.id("ap");
    let request = normalize(
        &AgingPortfolioRequest {
            scope: AgingAccountScope::Selected(vec![ar_id]),
            ..h.request()
        },
        h.head(),
    )
    .unwrap();
    let ids = selected(&chart, &request.scope).unwrap();
    let dummy_app = fa_registers::Application {
        entry: VId(9_999),
        ordinal: 0,
        amount: 1,
        recorded_at: CommitSeq(1),
        live: false,
    };

    // Base detail rows for selected `ar`: 1 control + 1 total + 1 cell + 1 item = 4.
    // Unselected `ap` holding > MAX_AGING_PORTFOLIO_ROWS rows must NOT block `Selected([ar])`.
    let mut unselected_heavy = base_aging.clone();
    let ap_item = unselected_heavy
        .items
        .iter_mut()
        .find(|item| item.item.account == ap_id)
        .expect("ap open item");
    ap_item
        .item
        .applications
        .resize(MAX_AGING_PORTFOLIO_ROWS + 5, dummy_app.clone());
    let report = partition(
        h.book.context().book_id,
        request.clone(),
        &chart,
        &ids,
        unselected_heavy,
        base_control.clone(),
        &h.book.context().units,
    )
    .unwrap()
    .expect("unselected rows above cap must not fail a narrow selection");
    assert_eq!(report.accounts().len(), 1);
    assert_eq!(report.accounts()[0].account().code, "ar");
    assert!(report.is_reconciled());

    // Exact boundary check on selected `ar` at cap-1, cap, and cap+1.
    let base_selected_rows = 4usize;
    for (target_rows, expect_ok) in [
        (MAX_AGING_PORTFOLIO_ROWS - 1, true),
        (MAX_AGING_PORTFOLIO_ROWS, true),
        (MAX_AGING_PORTFOLIO_ROWS + 1, false),
    ] {
        let mut aging = base_aging.clone();
        let ar_item = aging
            .items
            .iter_mut()
            .find(|item| item.item.account == ar_id)
            .expect("ar open item");
        ar_item
            .item
            .applications
            .resize(target_rows - base_selected_rows, dummy_app.clone());
        let outcome = partition(
            h.book.context().book_id,
            request.clone(),
            &chart,
            &ids,
            aging,
            base_control.clone(),
            &h.book.context().units,
        )
        .expect("capacity limit must return typed refusal, never KernelError");
        if expect_ok {
            let report = outcome.unwrap_or_else(|r| {
                panic!("selected detail rows={target_rows} <= cap must be admitted: {r}")
            });
            assert!(report.is_reconciled());
        } else {
            let refusal = outcome
                .expect_err("selected detail rows above MAX_AGING_PORTFOLIO_ROWS must refuse");
            assert_eq!(refusal.code, fa_journal::refusal::code::STRUCTURE);
            assert_eq!(refusal.exit, fa_journal::refusal::exit::USAGE);
            assert!(
                refusal.message.contains("MAX_AGING_PORTFOLIO_ROWS"),
                "{refusal}"
            );
            assert!(
                refusal.fix.contains("AgingAccountScope::Selected"),
                "{refusal}"
            );
        }
    }
}

#[test]
fn portfolio_account_cap_counts_after_filtering_and_enforces_exact_boundaries() {
    let make_row = |id: u128, is_leaf: bool| AccountRow {
        vid: VId(id),
        code: format!("{id:06}"),
        name: format!("Acct {id}"),
        account_type: 1,
        normal_balance: 0,
        is_leaf,
        unit_policy: fa_journal::UnitPolicy::AnyCurrency,
        limit: None,
        created_at: CommitSeq(1),
    };
    // No account of these charts was a posting account before.
    let selected_accounts = |accounts: &BTreeMap<VId, AccountRow>, scope: &AgingAccountScope| {
        super::selected_accounts(accounts, |_| false, scope)
    };

    // 1. A large chart (> MAX_AGING_PORTFOLIO_ACCOUNTS total accounts) must still
    //    admit an explicit AgingAccountScope::Selected up to MAX_AGING_PORTFOLIO_ACCOUNTS,
    //    and refuse Selected at cap+1 or containing a summary/missing account.
    let mut big_chart = BTreeMap::new();
    let leaf_total = MAX_AGING_PORTFOLIO_ACCOUNTS + 50;
    for i in 1..=leaf_total {
        let vid = VId(i as u128);
        big_chart.insert(vid, make_row(vid.0, true));
    }
    let summary_vid = VId(100_000);
    big_chart.insert(summary_vid, make_row(summary_vid.0, false));

    let narrow = selected_accounts(&big_chart, &AgingAccountScope::Selected(vec![VId(1)]))
        .expect("narrow Selected scope must succeed on a >4096-account chart");
    assert_eq!(narrow, BTreeSet::from([VId(1)]));

    let at_cap: Vec<VId> = (1..=MAX_AGING_PORTFOLIO_ACCOUNTS)
        .map(|i| VId(i as u128))
        .collect();
    let selected_cap = selected_accounts(&big_chart, &AgingAccountScope::Selected(at_cap.clone()))
        .expect("Selected at exact cap must succeed");
    assert_eq!(selected_cap.len(), MAX_AGING_PORTFOLIO_ACCOUNTS);

    let mut over_cap = at_cap;
    over_cap.push(VId((MAX_AGING_PORTFOLIO_ACCOUNTS + 1) as u128));
    let over_refusal = selected_accounts(&big_chart, &AgingAccountScope::Selected(over_cap))
        .expect_err("Selected at cap+1 must refuse");
    assert_eq!(over_refusal.code, fa_journal::refusal::code::STRUCTURE);
    assert_eq!(over_refusal.exit, fa_journal::refusal::exit::USAGE);

    // AllPosting on >4096 leaves must refuse with typed guidance naming Selected.
    let all_over = selected_accounts(&big_chart, &AgingAccountScope::AllPosting)
        .expect_err("AllPosting above cap leaves must refuse");
    assert_eq!(all_over.code, fa_journal::refusal::code::STRUCTURE);
    assert_eq!(all_over.exit, fa_journal::refusal::exit::USAGE);
    assert!(
        all_over.message.contains("MAX_AGING_PORTFOLIO_ACCOUNTS"),
        "{all_over}"
    );
    assert!(
        all_over.fix.contains("AgingAccountScope::Selected"),
        "{all_over}"
    );

    // Planted negative controls: summary and unknown accounts remain refused.
    assert!(
        selected_accounts(&big_chart, &AgingAccountScope::Selected(vec![summary_vid])).is_err()
    );
    assert!(
        selected_accounts(&big_chart, &AgingAccountScope::Selected(vec![VId(999_999)])).is_err()
    );

    // 2. AllPosting counts posting leaves after filtering out summary/header accounts:
    //    exact boundaries at cap-1 and cap leaves plus 500 summary accounts must succeed.
    for target_leaves in [
        MAX_AGING_PORTFOLIO_ACCOUNTS - 1,
        MAX_AGING_PORTFOLIO_ACCOUNTS,
    ] {
        let mut mixed_chart = BTreeMap::new();
        for i in 1..=target_leaves {
            let vid = VId(i as u128);
            mixed_chart.insert(vid, make_row(vid.0, true));
        }
        for s in 1..=500usize {
            let vid = VId(200_000 + s as u128);
            mixed_chart.insert(vid, make_row(vid.0, false));
        }
        assert!(mixed_chart.len() > MAX_AGING_PORTFOLIO_ACCOUNTS);
        let chosen = selected_accounts(&mixed_chart, &AgingAccountScope::AllPosting)
            .expect("AllPosting with <= cap leaves and summary headers must succeed");
        assert_eq!(chosen.len(), target_leaves);
    }
}
