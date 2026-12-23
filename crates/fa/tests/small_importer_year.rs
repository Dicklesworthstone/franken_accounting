//! End-to-end synthetic small-importer year workload driving the real
//! FrankenAccounting engine against the independent integer oracle in
//! `fa-oracles::small_importer_year` (bead `fa-txgy.6`).
//!
//! Exercises the full importer workflow across twelve monthly periods:
//! - Containers & lots with seven capitalized landed-cost components (`fa-canon::landed_cost`);
//! - Excise at entry with declared credit entitlements & explicit zero-rate lots
//!   (`fa-canon::excise_at_entry`);
//! - Foreign-currency purchases with distinct customs, prepayment, recognition,
//!   settlement (realized FX), and month-end revaluation (open payables only) bases
//!   (`fa::Book::derive_customs_basis`, `plan_foreign_prepayment`,
//!   `plan_foreign_purchase_recognition`, `prepare_fx_settlement`, `prepare_fx_revaluation`);
//! - Distributor sales invoices with atomic FIFO COGS relief
//!   (`fa::Book::prepare_invoice_with_lot_relief`);
//! - Customer receipts with typed deductions/allowances settling AR open items;
//! - Monthly MT940 bank statement imports, deterministic matching, confirmations,
//!   and bank reconciliations (`fa::Book::import_bank_statement` / `match_bank_statement` /
//!   `confirm_bank_statement_match` / `reconcile_bank_statement`);
//! - Twelve monthly reviewed closes (`CloseRun`) requiring an independent second
//!   approver for period lock;
//! - Year-end witness checkpoint and evidence bundle verified 100% offline with
//!   `fa_verify::verify_bundle`.
//!
//! Note on topology & scale claims: `registries/workspace_topology.toml` keeps
//! `fa-oracles` strictly engine-independent (`allowlist = ["fa-registry",
//! "fa-reference", "fa-time"]`), so the engine-independent generator/oracle lives
//! in `crates/fa-oracles/src/small_importer_year.rs` while this integration suite
//! runs the real engine against it. Any §17 scale claim remains with `fa-0hs4.6`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use fa::bank::{
    BankConfirmationRequest, BankFormat, BankImportRequest, BankMatchRequest,
    BankReconciliationRequest,
};
use fa::close_run::{CloseRunStop, CloseRunTransition};
use fa::{
    AgingBuckets, Book, BookKeys, BundleRequest, BundleScope, Entropy, ForeignPrepaymentRequest,
    ForeignPurchaseRecognitionRequest, FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms,
    FxRevaluationRequest, FxRevaluationRoute, FxRevaluationRoutesRequest, FxSettlementRequest,
    LotDisposalPostRequest, LotPolicy, LotPolicyRequest, PrepaymentApplication,
    ReviewedCloseAction, ReviewedCloseTask, capitalized_lot_acquisition_legs,
};
use fa_canon::excise_at_entry::{
    ExciseAtEntryInputs, ExciseAtEntryRule, ExciseAtEntryRuleSpec, ExciseCreditBasis,
    ExciseCreditEntitlement, ExciseRate, ExciseTreatment, evaluate_excise_at_entry,
};
use fa_canon::landed_cost::{
    LandedCostAllocationSpec, LandedCostBasis, LandedCostComponentKind, LandedCostComponentSpec,
    LandedCostContainer, LandedCostInputs, LandedCostLot, LandedCostRule, LandedCostRuleSpec,
    LandedCostValueSpec, evaluate_landed_cost,
};
use fa_intents::PostIntent;
use fa_journal::refusal::code;
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef, Id128, LegPayload,
    Oid, PeriodRef, Settlement, account_vid,
};
use fa_money::allocation::largest_remainder;
use fa_money::{AccountingRegime, Amount, LotLaw, RoundingLaw, Side, UnitId, UnitRegistry};
use fa_oracles::small_importer_year::{
    AgingSnapshot, DEFAULT_SEED, LotBalanceSnapshot, MonthSnapshot, RationalRate,
    SmallImporterScenario, accounts, evaluate_independent_oracle, generate_small_importer_year,
    tie_out_year,
};
use fa_policy::{Capability, Op, Profile};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

#[path = "support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const ADMIN: VId = VId(301);
const PREPARER: VId = VId(302);
const CLOSER: VId = VId(303);
const SECOND_APPROVER: VId = VId(304);
const WITNESS: VId = VId(305);

fn cap(principal: VId, ops: &[&str]) -> Capability {
    Capability::embedded(principal, ops).unwrap()
}

fn book_head(book: &Book) -> CommitSeq {
    book.head(&Capability::embedded(VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn agent_cap(principal: VId) -> Capability {
    Capability::new(principal, Profile::Agent, &[Op::Read, Op::Post], ADMIN).unwrap()
}

#[derive(Default, Debug)]
struct StepTimings {
    setup: Duration,
    opening: Duration,
    fx_purchases: Duration,
    landed_cost_excise_lots: Duration,
    invoices_cogs_relief: Duration,
    receipts_deductions: Duration,
    supplier_settlements: Duration,
    revaluations: Duration,
    bank_reconciliation: Duration,
    reviewed_closes: Duration,
    tie_out_reads: Duration,
}

struct WorkloadRun {
    book: Book,
    observed_months: Vec<MonthSnapshot>,
    business_entries_posted: usize,
    bank_lines_confirmed: usize,
    closes_completed: usize,
    frontier: CommitSeq,
    timings: StepTimings,
}

#[derive(Clone, Copy, Debug)]
struct PlantedVariance {
    month: u8,
    extra_close_accrual_cents: i128,
}

fn format_cents_unsigned(cents: i128) -> String {
    let mag = cents.unsigned_abs();
    format!("{}.{:02}", mag / 100, mag % 100)
}

fn format_mt940_statement(
    month: u8,
    opening_date: DateDay,
    opening_usd_cents: i128,
    closing_date: DateDay,
    closing_usd_cents: i128,
    lines: &[(DateDay, i128, String)],
) -> Vec<u8> {
    let open_sign = if opening_usd_cents >= 0 { "C" } else { "D" };
    let close_sign = if closing_usd_cents >= 0 { "C" } else { "D" };
    let mut text = format!(
        ":20:IMPORTER-2026-M{month:02}\n:25:USD-OPERATING-1000\n:28C:{month}\n:60F:{open_sign}|{}|USD|{}\n",
        opening_date.render(),
        format_cents_unsigned(opening_usd_cents),
    );
    for (date, signed_cents, reference) in lines {
        let dc = if *signed_cents >= 0 { "C" } else { "D" };
        // Settlement entries built by `prepare_fx_settlement` carry no cash-leg memo,
        // so emit the wire ID in the counterparty column and leave reference blank to
        // match strictly by exact date & amount; opening/receipt legs carry exact memos.
        let (ref_col, cp_col) = if reference.starts_with("WIRE-") {
            ("", reference.as_str())
        } else {
            (reference.as_str(), reference.as_str())
        };
        text.push_str(&format!(
            ":61:{}|{dc}|{}|{ref_col}|Counterparty-{cp_col}\n",
            date.render(),
            format_cents_unsigned(*signed_cents),
        ));
    }
    text.push_str(&format!(
        ":62F:{close_sign}|{}|USD|{}\n",
        closing_date.render(),
        format_cents_unsigned(closing_usd_cents),
    ));
    text.into_bytes()
}

fn build_landed_cost_rule(usd: UnitId) -> LandedCostRule {
    LandedCostRule::compile(LandedCostRuleSpec {
        name: "small_importer_landed_cost".into(),
        version: 1,
        unit: usd,
        inventory_account: accounts::INVENTORY_LOTS.into(),
        lot_dimension: "lot".into(),
        components: vec![
            LandedCostComponentSpec {
                name: "ocean_freight".into(),
                kind: LandedCostComponentKind::OceanFreight,
                clearing_account: accounts::OCEAN_FREIGHT_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "marine_insurance".into(),
                kind: LandedCostComponentKind::Insurance,
                clearing_account: accounts::INSURANCE_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredRate {
                    rounding: RoundingLaw::HalfEven,
                },
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "customs_duty".into(),
                kind: LandedCostComponentKind::Duty,
                clearing_account: accounts::CUSTOMS_DUTY_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredRate {
                    rounding: RoundingLaw::HalfEven,
                },
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "customs_brokerage".into(),
                kind: LandedCostComponentKind::Brokerage,
                clearing_account: accounts::BROKERAGE_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "drayage".into(),
                kind: LandedCostComponentKind::Drayage,
                clearing_account: accounts::DRAYAGE_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "port_fees".into(),
                kind: LandedCostComponentKind::CustomsFees,
                clearing_account: accounts::PORT_FEES_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "warehouse_handling".into(),
                kind: LandedCostComponentKind::Warehousing,
                clearing_account: accounts::WAREHOUSE_HANDLING_CLEARING.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
        ],
    })
    .expect("valid landed-cost rule")
}

fn build_excise_rule(usd: UnitId) -> ExciseAtEntryRule {
    ExciseAtEntryRule::compile(ExciseAtEntryRuleSpec {
        name: "small_importer_excise".into(),
        version: 1,
        unit: usd,
        inventory_account: accounts::INVENTORY_LOTS.into(),
        liability_account: accounts::EXCISE_LIABILITY.into(),
        credit_receivable_account: accounts::EXCISE_CREDIT_RECEIVABLE.into(),
        lot_dimension: "lot".into(),
        treatment: ExciseTreatment::CapitalizeToLot,
        rounding: RoundingLaw::HalfEven,
    })
    .expect("valid excise rule")
}

fn empty_original_template(
    book: &Book,
    principal: VId,
    effective_date: DateDay,
    key: &[u8],
    desc: &str,
    mut evidence: Vec<EvidenceRef>,
) -> EntryPayload {
    evidence.sort();
    evidence.dedup();
    EntryPayload {
        schema_minor: 0,
        book_id: book.context().book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date,
        document_date: None,
        description: book.seal_text(desc).unwrap(),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: None,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x11; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn post_legs(
    book: &mut Book,
    principal: VId,
    effective_date: DateDay,
    key: &[u8],
    desc: &str,
    evidence: Vec<EvidenceRef>,
    legs: Vec<LegPayload>,
    posted_vids: &mut Vec<VId>,
) -> EntryRef {
    let mut proposal =
        empty_original_template(book, principal, effective_date, key, desc, evidence);
    proposal.unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    proposal.legs = legs;
    let posted = book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap(principal, &["read", "post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    let entry_ref = posted.entry_ref();
    posted_vids.push(entry_ref.vid);
    entry_ref
}

#[allow(clippy::too_many_arguments)]
fn upload_rate(
    book: &mut Book,
    usd: UnitId,
    eur: UnitId,
    rate: RationalRate,
    as_of: DateDay,
    purpose: FxRatePurpose,
    source: &str,
    nonce: u64,
) -> (Oid, EvidenceRef) {
    let doc = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: rate.num,
            rate_den: rate.den,
            rounding: RoundingLaw::HalfEven,
        },
        as_of,
        1_700_000_000_000_000_000 + nonce,
        purpose,
        source,
    )
    .unwrap();
    let added = book
        .upload_fx_rate(&cap(ADMIN, &["read", "post"]), &doc)
        .unwrap()
        .unwrap();
    let ev = doc.evidence_ref(book.context().book_id).unwrap();
    assert_eq!(added.oid, ev.document_oid);
    (added.oid, ev)
}

fn add_supporting_doc(book: &mut Book, label: &str) -> EvidenceRef {
    let doc = Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3, // Reviewed
        retrieved_by: ADMIN,
        bytes: label.as_bytes().to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    doc.evidence_ref(1)
}

fn aging_from_report(report: &fa::EffectiveDateAging, account: VId, unit: UnitId) -> AgingSnapshot {
    let mut out = AgingSnapshot::default();
    let expected_bands = AgingBuckets::thirty_day().bands();
    assert_eq!(report.bands, expected_bands);
    for cell in &report.cells {
        if cell.account == account && cell.unit_id == unit.0 {
            out.bands[cell.bucket].debits += cell.amounts.debits;
            out.bands[cell.bucket].credits += cell.amounts.credits;
            out.bands[cell.bucket].item_count += cell.amounts.item_count;
            out.total_debits += cell.amounts.debits;
            out.total_credits += cell.amounts.credits;
            out.total_items += cell.amounts.item_count;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn observe_month_snapshot(
    book: &Book,
    month: u8,
    period_code: &str,
    month_end: DateDay,
    usd: UnitId,
    eur: UnitId,
    qty_unit: UnitId,
    vid_to_code: &BTreeMap<VId, String>,
    lot_code_by_entry: &BTreeMap<VId, String>,
    posted_vids: &[VId],
    bank_lines_usd: Vec<(DateDay, i128, String)>,
) -> MonthSnapshot {
    let read_cap = cap(ADMIN, &["read"]);
    let tb = book
        .balance_as_of(&read_cap, month_end, None)
        .unwrap()
        .unwrap();

    let mut native_usd_tb = BTreeMap::new();
    let mut eur_tb = BTreeMap::new();
    let mut qty_tb = BTreeMap::new();
    for row in &tb.rows {
        let net = row.debits - row.credits;
        if net == 0 {
            continue;
        }
        if row.unit_id == usd.0 {
            native_usd_tb.insert(row.code.clone(), net);
        } else if row.unit_id == eur.0 {
            eur_tb.insert(row.code.clone(), net);
        } else if row.unit_id == qty_unit.0 {
            qty_tb.insert(row.code.clone(), net);
        }
    }

    // Fold exact committed functional USD balances from persisted journal entries
    // (`leg.base_amount` for currency legs, `leg.amount` for USD legs; skipping quantity legs).
    let mut functional_tb: BTreeMap<String, i128> = BTreeMap::new();
    for &vid in posted_vids {
        let Some((entry, _)) = book.read_entry(&read_cap, vid).unwrap().unwrap() else {
            continue;
        };
        if entry.proposal.effective_date > month_end {
            continue;
        }
        for leg in &entry.proposal.legs {
            let base_mantissa = if let Some(b) = leg.base_amount {
                b.mantissa
            } else if leg.amount.unit == usd {
                leg.amount.mantissa
            } else {
                continue;
            };
            let signed = match leg.side {
                Side::Debit => base_mantissa,
                Side::Credit => -base_mantissa,
            };
            let code = vid_to_code
                .get(&leg.account_ref)
                .expect("registered chart account");
            let slot = functional_tb.entry(code.clone()).or_insert(0);
            *slot += signed;
            if *slot == 0 {
                functional_tb.remove(code);
            }
        }
    }

    let book_id = book.context().book_id;
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let lots_report = book
        .lots(
            &read_cap,
            account_vid(book_id, accounts::INVENTORY_LOTS),
            Some(month_end),
            None,
        )
        .unwrap()
        .unwrap();
    let lots: Vec<LotBalanceSnapshot> = lots_report
        .lots
        .iter()
        .map(|lot| LotBalanceSnapshot {
            lot_code: lot_code_by_entry
                .get(&lot.entry)
                .cloned()
                .expect("tracked lot entry"),
            effective_date: lot.effective_date,
            original_qty: lot.original_quantity.mantissa,
            relieved_qty: lot.relieved_quantity.mantissa,
            open_qty: lot.open_quantity.mantissa,
            original_cost: lot.original_cost.mantissa,
            relieved_cost: lot.relieved_cost.mantissa,
            open_cost: lot.open_cost.mantissa,
        })
        .collect();

    let buckets = AgingBuckets::thirty_day();
    let ar_vid = account_vid(book_id, accounts::AR);
    let ap_vid = account_vid(book_id, accounts::FOREIGN_AP);
    let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
    let ar_report = book
        .effective_date_aging(&read_cap, Some(ar_vid), month_end, None, &buckets)
        .unwrap()
        .unwrap();
    let ap_report = book
        .effective_date_aging(&read_cap, Some(ap_vid), month_end, None, &buckets)
        .unwrap()
        .unwrap();

    MonthSnapshot {
        month,
        period_code: period_code.to_owned(),
        month_end,
        native_usd_tb,
        functional_tb,
        eur_tb,
        qty_tb,
        lots,
        ar_aging: aging_from_report(&ar_report, ar_vid, usd),
        ap_aging: aging_from_report(&ap_report, ap_vid, eur),
        bank_lines_usd,
    }
}

fn run_small_importer_workload(
    scenario: &SmallImporterScenario,
    planted: Option<PlantedVariance>,
    verify_second_approver_sod: bool,
) -> WorkloadRun {
    let mut timings = StepTimings::default();
    let t_setup = Instant::now();

    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let eur = units.lookup("EUR").unwrap();
    let qty_unit = units.lookup("SHARE").unwrap();

    let book_id = Id128([0x5a; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5a),
        BookSpec {
            book_id,
            name: "Synthetic Small Importer FY2026".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("importer-fy2026", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(scenario.seed),
    )
    .unwrap();

    let acct = |code: &str, name: &str, kind: AccountType, policy: UnitPolicy| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: kind.0,
        normal_balance: u8::from(matches!(
            kind,
            AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
        )),
        is_leaf: true,
        unit_policy: policy,
        parent_code: None,
        limit: None,
    };

    let chart = vec![
        acct(
            accounts::USD_CASH,
            "USD Cash",
            AccountType::ASSET,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::EUR_CASH,
            "EUR Cash",
            AccountType::ASSET,
            UnitPolicy::Single(eur),
        ),
        acct(
            accounts::AR,
            "Accounts Receivable",
            AccountType::ASSET,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::SUPPLIER_PREPAYMENTS,
            "Supplier Prepayments",
            AccountType::ASSET,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::EXCISE_CREDIT_RECEIVABLE,
            "Excise Credit Receivable",
            AccountType::ASSET,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::INVENTORY_LOTS,
            "Inventory Lots",
            AccountType::ASSET,
            UnitPolicy::AnyUnit,
        ),
        acct(
            accounts::INVENTORY_IN_TRANSIT,
            "Inventory in Transit",
            AccountType::ASSET,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::INVENTORY_QTY_OFFSET,
            "Inventory Qty Offset",
            AccountType::ASSET,
            UnitPolicy::Single(qty_unit),
        ),
        acct(
            accounts::FOREIGN_AP,
            "Foreign Accounts Payable",
            AccountType::LIABILITY,
            UnitPolicy::Single(eur),
        ),
        acct(
            accounts::FOREIGN_AP_VALUATION,
            "Foreign AP Valuation",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::OCEAN_FREIGHT_CLEARING,
            "Ocean Freight Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::INSURANCE_CLEARING,
            "Insurance Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::CUSTOMS_DUTY_CLEARING,
            "Customs Duty Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::BROKERAGE_CLEARING,
            "Brokerage Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::DRAYAGE_CLEARING,
            "Drayage Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::PORT_FEES_CLEARING,
            "Port Fees Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::WAREHOUSE_HANDLING_CLEARING,
            "Warehouse Handling Clearing",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::EXCISE_LIABILITY,
            "Excise Tax Liability",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::ACCRUED_CLOSE_LIABILITIES,
            "Accrued Close Liabilities",
            AccountType::LIABILITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::FX_CONVERSION,
            "FX Conversion Clearing",
            AccountType::LIABILITY,
            UnitPolicy::AnyUnit,
        ),
        acct(
            accounts::PAID_IN_CAPITAL,
            "Paid-In Capital",
            AccountType::EQUITY,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::SALES_REVENUE,
            "Distributor Sales Revenue",
            AccountType::REVENUE,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::SALES_DEDUCTIONS,
            "Sales Deductions",
            AccountType::REVENUE,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::COGS,
            "Cost of Goods Sold",
            AccountType::EXPENSE,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::CLOSE_ACCRUAL_EXPENSE,
            "Monthly Close Accrual",
            AccountType::EXPENSE,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::REALIZED_FX,
            "Realized FX Gain/Loss",
            AccountType::EXPENSE,
            UnitPolicy::Single(usd),
        ),
        acct(
            accounts::UNREALIZED_FX,
            "Unrealized FX Gain/Loss",
            AccountType::EXPENSE,
            UnitPolicy::Single(usd),
        ),
    ];

    let mut vid_to_code = BTreeMap::new();
    for spec in &chart {
        vid_to_code.insert(account_vid(book_id, &spec.code), spec.code.clone());
    }

    let schema = cap(ADMIN, &["read", "schema_change"]);
    book.install_chart(
        &chart,
        ADMIN,
        scenario.opening_date,
        b"importer-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(scenario.year, ADMIN, &schema)
        .unwrap()
        .unwrap();
    // Open all 12 periods up front so monthly closes progress monotonically P01 -> P12.
    for m in &scenario.months {
        book.transition_period(
            &m.period_code,
            PeriodTransition::Open,
            ADMIN,
            1,
            format!("open-{}", m.period_code).as_bytes(),
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    }

    // Install FIFO lot policy on 1400 Inventory Lots.
    let inv_vid = account_vid(book_id, accounts::INVENTORY_LOTS);
    let lot_desc = book.seal_text("FIFO inventory lot policy").unwrap();
    book.set_lot_policy(
        LotPolicyRequest {
            principal: ADMIN,
            policy: LotPolicy {
                account: inv_vid,
                law: LotLaw::Fifo,
                regime: AccountingRegime::UsGaap,
                rounding_law: RoundingLaw::HalfEven,
            },
            effective_date: scenario.opening_date,
            idempotency_key: b"importer-lot-policy".to_vec(),
            description: lot_desc,
            approvals: Vec::new(),
        },
        &schema,
    )
    .unwrap()
    .unwrap();

    // Configure period-end FX revaluation route exclusively for monetary 2010 Foreign AP
    // (non-monetary 1400 Inventory Lots has no route and is never revalued).
    let reval_desc = book
        .seal_text("Monetary foreign AP revaluation route")
        .unwrap();
    book.set_fx_revaluation_routes(
        FxRevaluationRoutesRequest {
            principal: ADMIN,
            effective_from: scenario.opening_date,
            routes: [(
                account_vid(book_id, accounts::FOREIGN_AP),
                FxRevaluationRoute {
                    valuation_account: account_vid(book_id, accounts::FOREIGN_AP_VALUATION),
                    unrealized_account: account_vid(book_id, accounts::UNREALIZED_FX),
                },
            )]
            .into(),
            idempotency_key: b"importer-reval-routes".to_vec(),
            description: reval_desc,
        },
        &schema,
    )
    .unwrap()
    .unwrap();

    let landed_rule = build_landed_cost_rule(usd);
    let excise_rule = build_excise_rule(usd);
    timings.setup = t_setup.elapsed();

    let mut posted_vids: Vec<VId> = Vec::new();
    let mut lot_code_by_entry: BTreeMap<VId, String> = BTreeMap::new();
    let mut ar_entries: BTreeMap<String, (EntryRef, u16)> = BTreeMap::new();
    let mut ap_entries: BTreeMap<String, (EntryRef, u16)> = BTreeMap::new();
    let mut observed_months = Vec::with_capacity(12);
    let mut rate_nonce: u64 = 1;
    let mut bank_lines_confirmed = 0usize;
    let mut closes_completed = 0usize;
    let mut prev_bank_manifest: Option<Oid> = None;
    let mut running_usd_cash: i128 = 0;

    // --- Opening Balances (2026-01-01) ---
    let t_open = Instant::now();
    let opening_doc = add_supporting_doc(&mut book, "FY2026 Opening Capital Charter");
    let mut opening_cash_leg = LegPayload::simple(
        Side::Debit,
        account_vid(book_id, accounts::USD_CASH),
        Amount::new(usd, scenario.opening_usd_cash_cents),
    );
    opening_cash_leg.memo = Some(book.seal_text("OPENING-CAPITAL").unwrap());
    post_legs(
        &mut book,
        ADMIN,
        scenario.opening_date,
        b"opening-usd-capital",
        "Opening USD capital contribution",
        vec![opening_doc],
        vec![
            opening_cash_leg,
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, accounts::PAID_IN_CAPITAL),
                Amount::new(usd, scenario.opening_usd_cash_cents),
            ),
        ],
        &mut posted_vids,
    );
    running_usd_cash += scenario.opening_usd_cash_cents;

    let (open_rate_oid, _open_rate_ev) = upload_rate(
        &mut book,
        usd,
        eur,
        scenario.opening_eur_spot,
        scenario.opening_date,
        FxRatePurpose::SpotClose,
        "Opening EUR Treasury SpotClose",
        rate_nonce,
    );
    rate_nonce += 1;
    let open_eur_usd = fa_oracles::small_importer_year::mul_div_half_even(
        u128::try_from(scenario.opening_eur_cash_cents).unwrap(),
        scenario.opening_eur_spot.num,
        scenario.opening_eur_spot.den,
    );
    let open_eur_usd = i128::try_from(open_eur_usd).unwrap();
    let mut open_eur_tmpl = empty_original_template(
        &book,
        ADMIN,
        scenario.opening_date,
        b"opening-eur-treasury",
        "Opening EUR treasury capital funding",
        vec![opening_doc],
    );
    open_eur_tmpl.legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, accounts::EUR_CASH),
            Amount::new(eur, scenario.opening_eur_cash_cents),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, accounts::FX_CONVERSION),
            Amount::new(eur, scenario.opening_eur_cash_cents),
        ),
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, accounts::FX_CONVERSION),
            Amount::new(usd, open_eur_usd),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, accounts::PAID_IN_CAPITAL),
            Amount::new(usd, open_eur_usd),
        ),
    ];
    open_eur_tmpl.unit_totals = EntryPayload::fold_unit_totals(&open_eur_tmpl.legs).unwrap();
    let valued_open_eur = book
        .value_fx_proposal(
            &cap(ADMIN, &["read", "post"]),
            open_eur_tmpl,
            FxLawId::SpotClose,
            &[open_rate_oid],
        )
        .unwrap()
        .unwrap();
    let open_eur_posted = book
        .post(PostRequest {
            proposal: valued_open_eur,
            approvals: Vec::new(),
            capability: cap(ADMIN, &["read", "post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    posted_vids.push(open_eur_posted.entry_ref().vid);
    timings.opening = t_open.elapsed();

    let post_cap = cap(ADMIN, &["read", "post"]);
    let reconcile_cap = cap(ADMIN, &["read", "post", "reconcile", "privileged"]);
    let closer_cap = cap(
        CLOSER,
        &["read", "close", "approve", "reconcile", "privileged"],
    );
    let closer_producer = cap(CLOSER, &["read", "produce", "reconcile"]);

    for m in &scenario.months {
        let month_opening_cash = if m.month == 1 { 0 } else { running_usd_cash };
        let mut month_bank_lines: Vec<(DateDay, i128, String)> = Vec::new();
        if m.month == 1 {
            month_bank_lines.push((
                scenario.opening_date,
                scenario.opening_usd_cash_cents,
                "OPENING-CAPITAL".into(),
            ));
        }

        // Upload the month's retained FX Rate documents.
        let (prepay_rate_oid, _) = upload_rate(
            &mut book,
            usd,
            eur,
            m.rates.prepay_spot,
            m.rates.prepay_date,
            FxRatePurpose::SpotClose,
            &format!("M{:02} Prepay SpotClose", m.month),
            rate_nonce,
        );
        rate_nonce += 1;
        let (customs_rate_oid, _) = upload_rate(
            &mut book,
            usd,
            eur,
            m.rates.customs_official,
            m.rates.customs_date,
            FxRatePurpose::SpotClose,
            &format!("M{:02} Customs Official Rate", m.month),
            rate_nonce,
        );
        rate_nonce += 1;
        let (recog_rate_oid, _) = upload_rate(
            &mut book,
            usd,
            eur,
            m.rates.recognition_spot,
            m.rates.recognition_date,
            FxRatePurpose::SpotClose,
            &format!("M{:02} Recognition SpotClose", m.month),
            rate_nonce,
        );
        rate_nonce += 1;
        let (settle_rate_oid, _) = upload_rate(
            &mut book,
            usd,
            eur,
            m.rates.settlement_rate,
            m.rates.settlement_date,
            FxRatePurpose::Settlement,
            &format!("M{:02} Settlement Wire Rate", m.month),
            rate_nonce,
        );
        rate_nonce += 1;
        let (close_rate_oid, _) = upload_rate(
            &mut book,
            usd,
            eur,
            m.rates.period_close,
            m.rates.month_end,
            FxRatePurpose::PeriodClose,
            &format!("M{:02} PeriodClose Rate", m.month),
            rate_nonce,
        );
        rate_nonce += 1;

        let container_doc = add_supporting_doc(
            &mut book,
            &format!("Container {} Invoice & BoL", m.container.container_id),
        );

        // --- 1. Foreign Purchase Prepayment (if even month) & Recognition via `fa::Book` ---
        let t_fx = Instant::now();
        let c = &m.container;
        let total_fob_eur = c.lots[0].fob_eur_cents + c.lots[1].fob_eur_cents;
        let customs_basis = book
            .derive_customs_basis(&post_cap, Amount::new(eur, total_fob_eur), customs_rate_oid)
            .unwrap()
            .unwrap();

        let prepayment_app = if let Some((pdate, eur_amt)) = c.prepayment {
            let tmpl = empty_original_template(
                &book,
                ADMIN,
                pdate,
                format!("prepay-m{:02}", m.month).as_bytes(),
                &format!("Foreign supplier prepayment {}", c.container_id),
                vec![container_doc],
            );
            let planned = book
                .plan_foreign_prepayment(
                    &post_cap,
                    tmpl,
                    &ForeignPrepaymentRequest {
                        prepayment_account: account_vid(book_id, accounts::SUPPLIER_PREPAYMENTS),
                        foreign_cash_account: account_vid(book_id, accounts::EUR_CASH),
                        conversion_account: account_vid(book_id, accounts::FX_CONVERSION),
                        foreign_amount: Amount::new(eur, eur_amt),
                        dimensions: vec![],
                    },
                    prepay_rate_oid,
                )
                .unwrap()
                .unwrap();
            let posted = book
                .post(PostRequest {
                    proposal: planned.proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                })
                .unwrap()
                .unwrap();
            posted_vids.push(posted.entry_ref().vid);
            Some(PrepaymentApplication {
                prepayment_entry: posted.entry_ref(),
                prepayment_ordinal: planned.prepayment_leg_ordinal,
                prepayment_account: account_vid(book_id, accounts::SUPPLIER_PREPAYMENTS),
                foreign_covered: Amount::new(eur, eur_amt),
                historical_base: planned.historical_base,
                prepayment_rate_evidence: planned.rate_evidence,
            })
        } else {
            None
        };

        let recog_tmpl = empty_original_template(
            &book,
            ADMIN,
            c.recognition_date,
            format!("recog-m{:02}", m.month).as_bytes(),
            &format!("Foreign purchase recognition {}", c.container_id),
            vec![container_doc],
        );
        let planned_purchase = book
            .plan_foreign_purchase_recognition(
                &post_cap,
                recog_tmpl,
                &ForeignPurchaseRecognitionRequest {
                    lot_account: account_vid(book_id, accounts::INVENTORY_IN_TRANSIT),
                    payable_account: account_vid(book_id, accounts::FOREIGN_AP),
                    conversion_account: account_vid(book_id, accounts::FX_CONVERSION),
                    total_foreign_invoice: Amount::new(eur, total_fob_eur),
                    prepayment: prepayment_app,
                    dimensions: vec![],
                },
                Some(recog_rate_oid),
            )
            .unwrap()
            .unwrap();
        let ap_ord = planned_purchase
            .payable_leg_ordinal
            .expect("unpaid EUR payable");
        let recognized_purchase_usd = planned_purchase.lot_carrying_base;
        assert_ne!(
            customs_basis.customs_value, recognized_purchase_usd,
            "customs basis must never set book carrying value"
        );
        let purchase_posted = book
            .post(PostRequest {
                proposal: planned_purchase.proposal,
                approvals: Vec::new(),
                capability: post_cap.clone(),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap();
        posted_vids.push(purchase_posted.entry_ref().vid);
        ap_entries.insert(c.payable_id.clone(), (purchase_posted.entry_ref(), ap_ord));
        timings.fx_purchases += t_fx.elapsed();

        // --- 2. Landed Cost (7 Components) + Excise at Entry + Lot Capitalization ---
        let t_lc = Instant::now();
        let fob_weights = [
            u128::try_from(c.lots[0].fob_eur_cents).unwrap(),
            u128::try_from(c.lots[1].fob_eur_cents).unwrap(),
        ];
        let lot_purchase_shares = largest_remainder(recognized_purchase_usd, &fob_weights).unwrap();
        let lot_customs_shares =
            largest_remainder(customs_basis.customs_value, &fob_weights).unwrap();

        let container = LandedCostContainer {
            container_id: c.container_id.clone(),
            effective_date: c.recognition_date,
            lots: vec![
                LandedCostLot {
                    lot_code: c.lots[0].lot_code.clone(),
                    quantity: u128::try_from(c.lots[0].quantity).unwrap(),
                    weight: c.lots[0].weight_kg,
                    fob_value: lot_customs_shares[0],
                    inventory_account: None,
                },
                LandedCostLot {
                    lot_code: c.lots[1].lot_code.clone(),
                    quantity: u128::try_from(c.lots[1].quantity).unwrap(),
                    weight: c.lots[1].weight_kg,
                    fob_value: lot_customs_shares[1],
                    inventory_account: None,
                },
            ],
        };

        let lc = &c.landed_costs;
        let lc_doc = container_doc.document_oid;
        let mut lc_inputs = LandedCostInputs::new();
        lc_inputs
            .insert_amount(
                "ocean_freight",
                lc_doc,
                Amount::new(usd, lc.ocean_freight_usd),
            )
            .insert_rate(
                "marine_insurance",
                lc_doc,
                lc.insurance_rate_num,
                lc.insurance_rate_den,
                customs_basis.customs_value,
            )
            .insert_rate(
                "customs_duty",
                lc_doc,
                lc.duty_rate_num,
                lc.duty_rate_den,
                customs_basis.customs_value,
            )
            .insert_amount(
                "customs_brokerage",
                lc_doc,
                Amount::new(usd, lc.brokerage_usd),
            )
            .insert_amount("drayage", lc_doc, Amount::new(usd, lc.drayage_usd))
            .insert_amount("port_fees", lc_doc, Amount::new(usd, lc.port_fees_usd))
            .insert_amount(
                "warehouse_handling",
                lc_doc,
                Amount::new(usd, lc.warehouse_handling_usd),
            );
        let lc_deriv = evaluate_landed_cost(&landed_rule, &container, &lc_inputs).unwrap();

        let excise_doc = add_supporting_doc(
            &mut book,
            &format!("Excise Entry & Credit Entitlement {}", c.container_id),
        );
        let mut ex_inputs = ExciseAtEntryInputs::new();
        for lot in &c.lots {
            if let Some(ex) = lot.excise {
                let ent = if ex.credit_eligible_volume > 0 {
                    Some(ExciseCreditEntitlement {
                        entitlement_document: excise_doc.document_oid,
                        eligible_quantity: ex.credit_eligible_volume,
                        credit: ExciseCreditBasis::Rate(ExciseRate::new(
                            ex.credit_rate_num,
                            ex.credit_rate_den,
                        )),
                    })
                } else {
                    None
                };
                ex_inputs.insert_taxable(
                    lot.lot_code.clone(),
                    ExciseRate::new(ex.rate_num, ex.rate_den),
                    lot.volume_l,
                    excise_doc.document_oid,
                    ent,
                );
            } else {
                ex_inputs.insert_explicit_zero_rate(
                    lot.lot_code.clone(),
                    excise_doc.document_oid,
                    "Explicit zero-rated commodity",
                );
            }
        }
        let ex_deriv = evaluate_excise_at_entry(&excise_rule, &container, &ex_inputs).unwrap();

        // Post recognized excise credit receivable (DR 1380 / CR 2180).
        if ex_deriv.total_credit_receivable.mantissa > 0 {
            post_legs(
                &mut book,
                ADMIN,
                c.recognition_date,
                format!("excise-credit-m{:02}", m.month).as_bytes(),
                &format!("Declared excise credit entitlement {}", c.container_id),
                vec![excise_doc],
                vec![
                    LegPayload::simple(
                        Side::Debit,
                        account_vid(book_id, accounts::EXCISE_CREDIT_RECEIVABLE),
                        ex_deriv.total_credit_receivable,
                    ),
                    LegPayload::simple(
                        Side::Credit,
                        account_vid(book_id, accounts::EXCISE_LIABILITY),
                        ex_deriv.total_credit_receivable,
                    ),
                ],
                &mut posted_vids,
            );
        }

        // Capitalize each lot onto 1400 Inventory Lots (purchase + 7 landed-cost components + net excise).
        for (i, lot) in c.lots.iter().enumerate() {
            let mut clearing_credits: Vec<(VId, Amount)> = lc_deriv
                .components
                .iter()
                .filter_map(|comp| {
                    let share = comp
                        .lot_shares
                        .iter()
                        .find(|s| s.lot_code == lot.lot_code)?
                        .amount;
                    (share.mantissa > 0)
                        .then_some((account_vid(book_id, &comp.clearing_account), share))
                })
                .collect();
            let net_excise = ex_deriv
                .lot_capitalized_totals
                .get(&lot.lot_code)
                .copied()
                .unwrap_or_else(|| Amount::zero(usd));
            if net_excise.mantissa > 0 {
                clearing_credits
                    .push((account_vid(book_id, accounts::EXCISE_LIABILITY), net_excise));
            }
            let lot_legs = capitalized_lot_acquisition_legs(
                inv_vid,
                account_vid(book_id, accounts::INVENTORY_QTY_OFFSET),
                Amount::new(qty_unit, lot.quantity),
                account_vid(book_id, accounts::INVENTORY_IN_TRANSIT),
                lot_purchase_shares[i],
                &clearing_credits,
                &[],
            )
            .unwrap();
            let lot_ref = post_legs(
                &mut book,
                ADMIN,
                c.recognition_date,
                format!("lot-cap-{}", lot.lot_code).as_bytes(),
                &format!("Capitalized lot acquisition {}", lot.lot_code),
                vec![container_doc, excise_doc],
                lot_legs,
                &mut posted_vids,
            );
            lot_code_by_entry.insert(lot_ref.vid, lot.lot_code.clone());
        }
        timings.landed_cost_excise_lots += t_lc.elapsed();

        // --- 3. Distributor Sales Invoices with Atomic FIFO COGS Relief ---
        let t_inv = Instant::now();
        for inv in &m.invoices {
            let inv_doc =
                add_supporting_doc(&mut book, &format!("Sales Invoice {}", inv.invoice_id));
            let mut tmpl = empty_original_template(
                &book,
                ADMIN,
                inv.effective_date,
                format!("inv-{}", inv.invoice_id).as_bytes(),
                &format!("Distributor sales invoice {}", inv.invoice_id),
                vec![inv_doc],
            );
            tmpl.legs = vec![
                LegPayload::simple(
                    Side::Debit,
                    account_vid(book_id, accounts::AR),
                    Amount::new(usd, inv.revenue_usd_cents),
                ),
                LegPayload::simple(
                    Side::Credit,
                    account_vid(book_id, accounts::SALES_REVENUE),
                    Amount::new(usd, inv.revenue_usd_cents),
                ),
            ];
            let prepared = book
                .prepare_invoice_with_lot_relief(
                    &post_cap,
                    &LotDisposalPostRequest {
                        account: inv_vid,
                        quantity_offset_account: account_vid(
                            book_id,
                            accounts::INVENTORY_QTY_OFFSET,
                        ),
                        cost_offset_account: account_vid(book_id, accounts::COGS),
                        quantity: Amount::new(qty_unit, inv.quantity),
                        dimensions: vec![],
                        specific_ids: vec![],
                    },
                    tmpl,
                )
                .unwrap()
                .unwrap();
            let posted = book
                .post(PostRequest {
                    proposal: prepared.into_proposal(),
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                })
                .unwrap()
                .unwrap();
            let entry_ref = posted.entry_ref();
            posted_vids.push(entry_ref.vid);
            // AR debit is leg 0 of the invoice entry.
            ar_entries.insert(inv.invoice_id.clone(), (entry_ref, 0));
        }
        timings.invoices_cogs_relief += t_inv.elapsed();

        // --- 4. Customer Receipts with Typed Deductions ---
        let t_rcpt = Instant::now();
        for rcpt in &m.receipts {
            let rcpt_doc = add_supporting_doc(
                &mut book,
                &format!("Customer Remittance {}", rcpt.receipt_id),
            );
            let (ar_ref, ar_ord) = ar_entries[&rcpt.invoice_id];
            let cash_in = rcpt.gross_ar_usd_cents - rcpt.deduction_usd_cents;
            let mut ar_credit = LegPayload::simple(
                Side::Credit,
                account_vid(book_id, accounts::AR),
                Amount::new(usd, rcpt.gross_ar_usd_cents),
            );
            ar_credit.settles.push(Settlement {
                target: ar_ref,
                ordinal: ar_ord,
                amount: Amount::new(usd, rcpt.gross_ar_usd_cents),
            });
            let mut cash_leg = LegPayload::simple(
                Side::Debit,
                account_vid(book_id, accounts::USD_CASH),
                Amount::new(usd, cash_in),
            );
            cash_leg.memo = Some(book.seal_text(&rcpt.receipt_id).unwrap());
            let mut legs = vec![cash_leg];
            if rcpt.deduction_usd_cents > 0 {
                legs.push(LegPayload::simple(
                    Side::Debit,
                    account_vid(book_id, accounts::SALES_DEDUCTIONS),
                    Amount::new(usd, rcpt.deduction_usd_cents),
                ));
            }
            legs.push(ar_credit);
            post_legs(
                &mut book,
                ADMIN,
                rcpt.effective_date,
                format!("rcpt-{}", rcpt.receipt_id).as_bytes(),
                &format!("Customer receipt {} with deduction", rcpt.receipt_id),
                vec![rcpt_doc],
                legs,
                &mut posted_vids,
            );
            running_usd_cash += cash_in;
            month_bank_lines.push((rcpt.effective_date, cash_in, rcpt.receipt_id.clone()));
        }
        timings.receipts_deductions += t_rcpt.elapsed();

        // --- 5. Foreign Supplier Wire Settlement (Realized FX, Leaves Lots Untouched) ---
        let t_settle = Instant::now();
        if let Some(settle) = &m.settlement {
            let wire_doc = add_supporting_doc(
                &mut book,
                &format!("Supplier Wire Confirmation {}", settle.settlement_id),
            );
            let (ap_ref, ap_ord) = ap_entries[&settle.payable_id];
            let settle_usd = i128::try_from(fa_oracles::small_importer_year::mul_div_half_even(
                u128::try_from(settle.eur_cents).unwrap(),
                m.rates.settlement_rate.num,
                m.rates.settlement_rate.den,
            ))
            .unwrap();
            let tmpl = empty_original_template(
                &book,
                ADMIN,
                settle.effective_date,
                format!("wire-{}", settle.settlement_id).as_bytes(),
                &format!("Supplier FX wire settlement {}", settle.settlement_id),
                vec![wire_doc],
            );
            let prepared = book
                .prepare_fx_settlement(
                    &post_cap,
                    &FxSettlementRequest {
                        target: ap_ref,
                        target_ordinal: ap_ord,
                        amount: Amount::new(eur, settle.eur_cents),
                        settlement_amount: Amount::new(usd, settle_usd),
                        settlement_account: account_vid(book_id, accounts::USD_CASH),
                        conversion_account: account_vid(book_id, accounts::FX_CONVERSION),
                        realized_fx_account: account_vid(book_id, accounts::REALIZED_FX),
                        rate_document: settle_rate_oid,
                    },
                    tmpl,
                )
                .unwrap()
                .unwrap();
            let posted = book
                .post(PostRequest {
                    proposal: prepared.into_proposal(),
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                })
                .unwrap()
                .unwrap();
            posted_vids.push(posted.entry_ref().vid);
            running_usd_cash -= settle_usd;
            month_bank_lines.push((
                settle.effective_date,
                -settle_usd,
                settle.settlement_id.clone(),
            ));
        }
        timings.supplier_settlements += t_settle.elapsed();

        // --- 6. Period-End Revaluation of Open Foreign AP Only ---
        let t_reval = Instant::now();
        let prepared_reval = book
            .prepare_fx_revaluation(
                &FxRevaluationRequest {
                    period: m.period_code.clone(),
                    source_account: account_vid(book_id, accounts::FOREIGN_AP),
                    rate_document: close_rate_oid,
                    entity: None,
                    item_allocation: true,
                },
                &post_cap,
            )
            .unwrap()
            .unwrap();
        if prepared_reval.delta().mantissa != 0 {
            let mut reval_tmpl = empty_original_template(
                &book,
                ADMIN,
                m.month_end,
                format!("reval-m{:02}", m.month).as_bytes(),
                &format!("Period-end FX revaluation {}", m.period_code),
                vec![],
            );
            reval_tmpl.class = EntryClass::REVALUATION;
            reval_tmpl.effective_period = Some(PeriodRef {
                calendar: book.context().calendar.id.clone(),
                code: m.period_code.clone(),
            });
            let reval_proposal = prepared_reval.proposal(reval_tmpl).unwrap();
            let posted = book
                .post(PostRequest {
                    proposal: reval_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                })
                .unwrap()
                .unwrap();
            posted_vids.push(posted.entry_ref().vid);
        }
        timings.revaluations += t_reval.elapsed();

        // --- 7. Monthly MT940 Bank Statement Import, Matching, Confirmation & Reconciliation ---
        let t_bank = Instant::now();
        let stmt_open_date = if m.month == 1 {
            scenario.opening_date
        } else {
            DateDay::from_ymd(scenario.year, m.month, 1).unwrap()
        };
        let mt940_bytes = format_mt940_statement(
            m.month,
            stmt_open_date,
            month_opening_cash,
            m.month_end,
            running_usd_cash,
            &month_bank_lines,
        );
        let imported = book
            .import_bank_statement(
                &reconcile_cap,
                BankImportRequest {
                    account: account_vid(book_id, accounts::USD_CASH),
                    format: BankFormat::Mt940,
                    bytes: mt940_bytes,
                    previous_manifest: prev_bank_manifest,
                    expected_manifest: None,
                },
            )
            .unwrap()
            .unwrap();
        let match_report = book
            .match_bank_statement(
                &reconcile_cap,
                BankMatchRequest {
                    manifest_oid: imported.manifest_oid,
                    known_at: None,
                    date_window_days: 3,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            match_report.closing_difference, 0,
            "month {} bank closing must tie exactly to book USD cash",
            m.month
        );
        assert_eq!(match_report.lines.len(), month_bank_lines.len());
        for (idx, proposal) in match_report.proposals.iter().enumerate() {
            assert!(
                proposal.matched_entry_ordinal.is_some(),
                "month {} bank line {} must match a book cash leg",
                m.month,
                match_report.lines[idx].line_ordinal
            );
            book.confirm_bank_statement_match(
                &reconcile_cap,
                BankConfirmationRequest {
                    manifest_oid: imported.manifest_oid,
                    line_ordinal: match_report.lines[idx].line_ordinal,
                    proposal_digest: proposal.oid().unwrap().0,
                    source_known_at: match_report.known_at,
                    date_window_days: match_report.date_window_days,
                    proposer: proposal.principal,
                },
            )
            .unwrap()
            .unwrap();
            bank_lines_confirmed += 1;
        }
        let evaluated_known_at = book_head(&book);
        book.reconcile_bank_statement(
            &closer_cap,
            BankReconciliationRequest {
                manifest_oid: imported.manifest_oid,
                evaluated_known_at,
            },
        )
        .unwrap()
        .unwrap();
        prev_bank_manifest = Some(imported.manifest_oid);
        timings.bank_reconciliation += t_bank.elapsed();

        // --- 8. Monthly Reviewed Close Run with Distinct Second Approver ---
        let t_close = Instant::now();
        let draft_name = format!("close-accrual-m{:02}", m.month);
        book.open_draft(
            agent_cap(PREPARER),
            &draft_name,
            m.month_end,
            &format!("Month {} close accrual", m.month),
        )
        .unwrap()
        .unwrap();
        let close_doc = add_supporting_doc(
            &mut book,
            &format!("Month {} Close Accrual Schedule", m.month),
        );
        let accrual_cents = match planted {
            Some(p) if p.month == m.month => {
                m.close_accrual_usd_cents + p.extra_close_accrual_cents
            }
            _ => m.close_accrual_usd_cents,
        };
        let mut accrual_proposal = empty_original_template(
            &book,
            PREPARER,
            m.month_end,
            format!("close-accrual-m{:02}", m.month).as_bytes(),
            &format!("Reviewed close accrual {}", m.period_code),
            vec![close_doc],
        );
        accrual_proposal.legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, accounts::CLOSE_ACCRUAL_EXPENSE),
                Amount::new(usd, accrual_cents),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, accounts::ACCRUED_CLOSE_LIABILITIES),
                Amount::new(usd, accrual_cents),
            ),
        ];
        accrual_proposal.unit_totals =
            EntryPayload::fold_unit_totals(&accrual_proposal.legs).unwrap();
        book.plan_into_draft(
            agent_cap(PREPARER),
            &draft_name,
            PostIntent::new(accrual_proposal, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();

        let draft_diff = book
            .certify_draft_diff(CLOSER, &closer_producer, &draft_name, &m.period_code)
            .unwrap()
            .unwrap();
        book.retain_draft_diff(CLOSER, &closer_producer, &draft_diff.certificate)
            .unwrap()
            .unwrap();

        let run_name = format!("close-run-m{:02}", m.month);
        book.start_close_run(
            closer_cap.clone(),
            &run_name,
            &m.period_code,
            vec![
                ReviewedCloseTask {
                    id: "post-accrual".into(),
                    depends_on: Vec::new(),
                    action: ReviewedCloseAction::DraftCertificate(*draft_diff.certificate.digest()),
                },
                ReviewedCloseTask {
                    id: "verify-bank".into(),
                    depends_on: vec!["post-accrual".into()],
                    action: ReviewedCloseAction::VerifyBankReconciliation {
                        manifest_oid: imported.manifest_oid,
                    },
                },
                ReviewedCloseTask {
                    id: "close".into(),
                    depends_on: vec!["verify-bank".into()],
                    action: ReviewedCloseAction::PeriodTransition(PeriodTransition::Close),
                },
            ],
            &format!("Reviewed monthly close {}", m.period_code),
        )
        .unwrap()
        .unwrap();

        // Execute post-accrual + verify-bank, stopping at Close transition review.
        let step1 = book
            .execute_close_run(
                &run_name,
                closer_cap.clone(),
                &format!("Start {} close", m.period_code),
                Some(CloseRunTransition::Review {
                    task: "close".into(),
                    reason_code: 2,
                    idempotency_key: format!("close-m{:02}", m.month).into_bytes(),
                }),
            )
            .unwrap()
            .unwrap();
        assert_eq!(step1.completed.len(), 2);
        // Track the promoted accrual entry VID so our functional fold sees it too.
        let accrual_vid = fa_model::entry_vid(
            book_id,
            &PREPARER.0.to_le_bytes(),
            format!("close-accrual-m{:02}", m.month).as_bytes(),
        );
        assert!(
            book.read_entry(&post_cap, accrual_vid)
                .unwrap()
                .unwrap()
                .is_some(),
            "promoted monthly close accrual entry must exist on trunk"
        );
        posted_vids.push(accrual_vid);
        let Some(CloseRunStop::TransitionReview {
            plan: close_plan, ..
        }) = step1.stop
        else {
            panic!("expected Close review stop in {}", m.period_code);
        };
        let step2 = book
            .execute_close_run(
                &run_name,
                closer_cap.clone(),
                &format!("Confirm {} Close", m.period_code),
                Some(CloseRunTransition::Reviewed {
                    task: "close".into(),
                    plan: close_plan,
                    approvals: Vec::new(),
                }),
            )
            .unwrap()
            .unwrap();
        assert!(step2.run.complete);

        // Lock transition run — requires an INDEPENDENT second approver (SoD).
        let lock_run_name = format!("lock-run-m{:02}", m.month);
        book.start_close_run(
            closer_cap.clone(),
            &lock_run_name,
            &m.period_code,
            vec![ReviewedCloseTask {
                id: "lock".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::Lock),
            }],
            &format!("Reviewed monthly lock {}", m.period_code),
        )
        .unwrap()
        .unwrap();
        let step5 = book
            .execute_close_run(
                &lock_run_name,
                closer_cap.clone(),
                &format!("Review {} Lock", m.period_code),
                Some(CloseRunTransition::Review {
                    task: "lock".into(),
                    reason_code: 3,
                    idempotency_key: format!("lock-m{:02}", m.month).into_bytes(),
                }),
            )
            .unwrap()
            .unwrap();
        let Some(CloseRunStop::TransitionReview {
            plan: lock_plan,
            proposal_digest: lock_digest,
            ..
        }) = step5.stop
        else {
            panic!("expected Lock review stop in {}", m.period_code);
        };

        if verify_second_approver_sod && m.month == 1 {
            // Negative control 1: no approval refuses without advancing frontier.
            let head_before = book_head(&book);
            let no_app = book
                .execute_close_run(
                    &lock_run_name,
                    closer_cap.clone(),
                    "Attempt Lock without second approver",
                    Some(CloseRunTransition::Reviewed {
                        task: "lock".into(),
                        plan: lock_plan.clone(),
                        approvals: Vec::new(),
                    }),
                )
                .unwrap()
                .unwrap();
            assert!(matches!(no_app.stop, Some(CloseRunStop::Refused { .. })));
            assert_eq!(book_head(&book), head_before);

            // Negative control 2: self-approval by CLOSER refuses (SoD requires distinct principal).
            let self_approval = book
                .approve_with_key(cap(CLOSER, &["approve"]), lock_digest)
                .unwrap()
                .unwrap()
                .approval();
            // CLOSER now holds a registered key, so its later bank
            // reconciliations are signed as well.
            book.sign_with_principal_key(signed_approval::signing_key(CLOSER));
            let head_after_self = book_head(&book);
            let self_refused = book
                .execute_close_run(
                    &lock_run_name,
                    closer_cap.clone(),
                    "Attempt Lock with self-approval",
                    Some(CloseRunTransition::Reviewed {
                        task: "lock".into(),
                        plan: lock_plan.clone(),
                        approvals: vec![self_approval],
                    }),
                )
                .unwrap()
                .unwrap();
            assert!(matches!(
                self_refused.stop,
                Some(CloseRunStop::Refused { .. })
            ));
            assert_eq!(book_head(&book), head_after_self);
        }

        // Independent SECOND_APPROVER approves Lock -> completes the monthly reviewed close!
        let second_approval = book
            .approve_with_key(cap(SECOND_APPROVER, &["approve"]), lock_digest)
            .unwrap()
            .unwrap()
            .approval();
        let finished = book
            .execute_close_run(
                &lock_run_name,
                closer_cap.clone(),
                &format!("Independently approved {} Lock", m.period_code),
                Some(CloseRunTransition::Reviewed {
                    task: "lock".into(),
                    plan: lock_plan,
                    approvals: vec![second_approval],
                }),
            )
            .unwrap()
            .unwrap();
        assert!(
            finished.run.complete,
            "month {} reviewed close run must complete",
            m.month
        );
        closes_completed += 1;
        timings.reviewed_closes += t_close.elapsed();

        // --- 9. Observe Month-End Financial Snapshot from the Real Book ---
        let t_read = Instant::now();
        let snapshot = observe_month_snapshot(
            &book,
            m.month,
            &m.period_code,
            m.month_end,
            usd,
            eur,
            qty_unit,
            &vid_to_code,
            &lot_code_by_entry,
            &posted_vids,
            month_bank_lines,
        );
        observed_months.push(snapshot);
        timings.tie_out_reads += t_read.elapsed();
    }

    let frontier = book_head(&book);
    WorkloadRun {
        book,
        observed_months,
        business_entries_posted: posted_vids.len(),
        bank_lines_confirmed,
        closes_completed,
        frontier,
        timings,
    }
}

#[test]
fn every_month_ties_to_the_independent_oracle() {
    let scenario = generate_small_importer_year(DEFAULT_SEED);
    let oracle = evaluate_independent_oracle(&scenario);
    let mut run = run_small_importer_workload(&scenario, None, false);

    assert_eq!(run.closes_completed, 12);
    assert!(run.bank_lines_confirmed >= 20);
    assert_eq!(
        run.business_entries_posted,
        scenario.expected_business_event_count()
    );

    let tie_out = tie_out_year(&oracle.months, &run.observed_months);
    assert!(
        tie_out.is_exact(),
        "small-importer year must tie to independent oracle in all 12 months: {:?}",
        tie_out.variances
    );

    // Every FX-valued entry across the entire 12-month year replays green from its
    // retained Rate documents (`SpotClose`, `SettlementCarryingBasis`, `PeriodEndRevaluation`).
    let fx_ver = run
        .book
        .verify_fx_conversions_with_history(&cap(ADMIN, &["read", "verify"]), None)
        .unwrap()
        .unwrap();
    assert!(
        fx_ver.is_green(),
        "FX verification drift: {:?}",
        fx_ver.drift
    );

    // Log stated entry count, seed, book frontier, and per-step timings (measurement only;
    // any §17 scale claim stays with fa-0hs4.6).
    eprintln!(
        "small_importer_year seed=0x{:016x} business_entries={} bank_lines_confirmed={} frontier={} \
         timings_ms={{setup:{}, opening:{}, fx:{}, lc_excise_lots:{}, invoices_cogs:{}, \
         receipts:{}, settlements:{}, revals:{}, bank:{}, closes:{}, tie_out_reads:{}}}",
        scenario.seed,
        run.business_entries_posted,
        run.bank_lines_confirmed,
        run.frontier.0,
        run.timings.setup.as_millis(),
        run.timings.opening.as_millis(),
        run.timings.fx_purchases.as_millis(),
        run.timings.landed_cost_excise_lots.as_millis(),
        run.timings.invoices_cogs_relief.as_millis(),
        run.timings.receipts_deductions.as_millis(),
        run.timings.supplier_settlements.as_millis(),
        run.timings.revaluations.as_millis(),
        run.timings.bank_reconciliation.as_millis(),
        run.timings.reviewed_closes.as_millis(),
        run.timings.tie_out_reads.as_millis(),
    );
}

#[test]
fn planted_variance_surfaces_in_its_month() {
    let scenario = generate_small_importer_year(DEFAULT_SEED);
    let oracle = evaluate_independent_oracle(&scenario);

    // Plant a 1-cent ($0.01) variance in Month 7's reviewed close accrual inside the real FA book.
    let run = run_small_importer_workload(
        &scenario,
        Some(PlantedVariance {
            month: 7,
            extra_close_accrual_cents: 1,
        }),
        false,
    );

    let tie_out = tie_out_year(&oracle.months, &run.observed_months);
    assert!(
        !tie_out.is_exact(),
        "planted 1-cent variance in month 7 must NOT be absorbed"
    );

    // Months 1..=6 remain completely exact.
    for clean_month in 1u8..=6 {
        assert!(
            tie_out.variances_in_month(clean_month).is_empty(),
            "unexpected variance before planted month 7 (month {clean_month}): {:?}",
            tie_out.variances_in_month(clean_month)
        );
    }

    // Month 7 surfaces the exact 1-cent discrepancy on both 6100 Close Accrual Expense
    // and 2200 Accrued Close Liabilities (in both native USD and functional TB).
    let m7_vars = tie_out.variances_in_month(7);
    assert!(
        m7_vars
            .iter()
            .any(|v| v.key == accounts::CLOSE_ACCRUAL_EXPENSE && v.actual - v.expected == 1),
        "expected +1 cent variance on 6100 in month 7: {m7_vars:?}"
    );
    assert!(
        m7_vars
            .iter()
            .any(|v| v.key == accounts::ACCRUED_CLOSE_LIABILITIES && v.actual - v.expected == -1),
        "expected -1 cent variance on 2200 in month 7: {m7_vars:?}"
    );
}

#[test]
fn twelve_reviewed_closes_complete_with_a_second_approver() {
    let scenario = generate_small_importer_year(DEFAULT_SEED);
    let run = run_small_importer_workload(&scenario, None, true);

    assert_eq!(run.closes_completed, 12);
    // All 12 periods are now locked — attempting a post into any closed/locked month refuses.
    let read_post = cap(ADMIN, &["read", "post"]);
    let doc = Document {
        book_id: run.book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: ADMIN,
        bytes: b"late posting attempt".to_vec(),
    };
    let mut book = run.book;
    book.add_document(&doc).unwrap().unwrap();
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let book_id = book.context().book_id;
    let late_legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, accounts::CLOSE_ACCRUAL_EXPENSE),
            Amount::new(usd, 100),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, accounts::USD_CASH),
            Amount::new(usd, 100),
        ),
    ];
    let mut late = empty_original_template(
        &book,
        ADMIN,
        DateDay::from_ymd(2026, 6, 15).unwrap(),
        b"late-post-into-locked-p06",
        "Illegal post into locked June period",
        vec![doc.evidence_ref(1)],
    );
    late.unit_totals = EntryPayload::fold_unit_totals(&late_legs).unwrap();
    late.legs = late_legs;
    let refusal = book
        .post(PostRequest {
            proposal: late,
            approvals: Vec::new(),
            capability: read_post,
            plan_certificate: None,
        })
        .unwrap()
        .expect_err("posting into locked FY2026-P06 must refuse");
    assert_eq!(refusal.code, code::PERIOD_LAW);
}

#[test]
fn year_end_bundle_verifies_offline() {
    let scenario = generate_small_importer_year(DEFAULT_SEED);
    let mut run = run_small_importer_workload(&scenario, None, false);

    let witness_cap = cap(WITNESS, &["witness", "produce", "read"]);
    let checkpoint = run.book.checkpoint(WITNESS, &witness_cap).unwrap().unwrap();
    let produced = run
        .book
        .produce_bundle(
            WITNESS,
            &witness_cap,
            Some(checkpoint.checkpoint.checkpoint.body.state_oid),
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: true,
            },
        )
        .unwrap()
        .unwrap()
        .expect("year-end checkpoint exists");

    let pubkey = run.book.checkpoint_public_key();
    let bundle_bytes = produced.bundle.bytes.clone();
    let bundle_digest = produced.bundle.digest;
    let receipt = produced.receipt.clone();

    // Drop the book completely so verification is proven 100% offline with zero DB handle.
    drop(run);

    let verified = fa_verify::verify_bundle(&bundle_bytes, &[pubkey], Some(&receipt))
        .expect("year-end bundle must decode offline");
    assert_eq!(verified.digest, bundle_digest);
    assert!(
        verified.summary.entries >= 135 && verified.summary.inline > 0,
        "year-end bundle must carry all year entries and inline supporting documents: {:?}",
        verified.summary
    );
    assert!(
        verified.verified(),
        "every offline predicate in the year-end bundle must pass: {:?}",
        verified.checks
    );

    // Negative control: flipping a single bit in the bundle fails offline verification.
    let mut tampered = bundle_bytes;
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tampered_verdict = fa_verify::verify_bundle(&tampered, &[pubkey], Some(&receipt));
    assert!(
        !tampered_verdict.is_ok_and(|r| r.verified()),
        "tampered bundle bytes must fail offline verification"
    );
}

#[test]
fn facade_invoice_relief_and_fx_purchase_enforce_authority_before_observation() {
    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let eur = units.lookup("EUR").unwrap();
    let qty_unit = units.lookup("SHARE").unwrap();

    let book_id = Id128([0x5b; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5b),
        BookSpec {
            book_id,
            name: "Facade Authority Guard".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("facade-guard", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(91),
    )
    .unwrap();

    let day = DateDay::from_ymd(2026, 3, 10).unwrap();
    let schema = cap(ADMIN, &["read", "schema_change"]);
    let mk = |code: &str, kind: AccountType, policy: UnitPolicy| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type: kind.0,
        normal_balance: u8::from(matches!(
            kind,
            AccountType::LIABILITY | AccountType::REVENUE
        )),
        is_leaf: true,
        unit_policy: policy,
        parent_code: None,
        limit: None,
    };
    book.install_chart(
        &[
            mk("1000", AccountType::ASSET, UnitPolicy::Single(usd)),
            mk("1010", AccountType::ASSET, UnitPolicy::Single(eur)),
            mk("1200", AccountType::ASSET, UnitPolicy::Single(usd)),
            mk("1350", AccountType::ASSET, UnitPolicy::Single(usd)),
            mk("1400", AccountType::ASSET, UnitPolicy::AnyUnit),
            mk("1410", AccountType::ASSET, UnitPolicy::Single(usd)),
            mk("1490", AccountType::ASSET, UnitPolicy::Single(qty_unit)),
            mk("2010", AccountType::LIABILITY, UnitPolicy::Single(eur)),
            mk("2991", AccountType::LIABILITY, UnitPolicy::AnyUnit),
            mk("4000", AccountType::REVENUE, UnitPolicy::Single(usd)),
            mk("5000", AccountType::EXPENSE, UnitPolicy::Single(usd)),
        ],
        ADMIN,
        day,
        b"guard-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, ADMIN, &schema).unwrap().unwrap();
    book.transition_period(
        "FY2026-P03",
        PeriodTransition::Open,
        ADMIN,
        1,
        b"open-p03",
        &cap(ADMIN, &["close"]),
    )
    .unwrap()
    .unwrap();

    let inv_vid = account_vid(book_id, "1400");
    let lot_desc = book.seal_text("FIFO").unwrap();
    book.set_lot_policy(
        LotPolicyRequest {
            principal: ADMIN,
            policy: LotPolicy {
                account: inv_vid,
                law: LotLaw::Fifo,
                regime: AccountingRegime::UsGaap,
                rounding_law: RoundingLaw::HalfEven,
            },
            effective_date: day,
            idempotency_key: b"guard-lot-policy".to_vec(),
            description: lot_desc,
            approvals: Vec::new(),
        },
        &schema,
    )
    .unwrap()
    .unwrap();

    let (rate_oid, _) = upload_rate(
        &mut book,
        usd,
        eur,
        RationalRate::new(112, 100),
        day,
        FxRatePurpose::SpotClose,
        "SpotClose 1.12",
        1,
    );
    let doc = add_supporting_doc(&mut book, "Supporting Invoice");

    // 1. Capability without `read` refuses derive_customs_basis, plan_foreign_prepayment,
    //    plan_foreign_purchase_recognition, and trunk prepare_invoice_with_lot_relief.
    let post_only = cap(PREPARER, &["post"]);
    let read_only = cap(PREPARER, &["read"]);
    assert_eq!(
        book.derive_customs_basis(&post_only, Amount::new(eur, 10_000), rate_oid)
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY
    );
    let prepay_req = ForeignPrepaymentRequest {
        prepayment_account: account_vid(book_id, "1350"),
        foreign_cash_account: account_vid(book_id, "1010"),
        conversion_account: account_vid(book_id, "2991"),
        foreign_amount: Amount::new(eur, 10_000),
        dimensions: vec![],
    };
    let tmpl = empty_original_template(&book, PREPARER, day, b"guard-prepay", "Prepay", vec![doc]);
    assert_eq!(
        book.plan_foreign_prepayment(&read_only, tmpl.clone(), &prepay_req, rate_oid)
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY
    );
    let recog_req = ForeignPurchaseRecognitionRequest {
        lot_account: account_vid(book_id, "1410"),
        payable_account: account_vid(book_id, "2010"),
        conversion_account: account_vid(book_id, "2991"),
        total_foreign_invoice: Amount::new(eur, 10_000),
        prepayment: None,
        dimensions: vec![],
    };
    assert_eq!(
        book.plan_foreign_purchase_recognition(&read_only, tmpl, &recog_req, Some(rate_oid))
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY
    );

    // 2. Draft-confined Agent capability (NO whole-book `read`) can still prepare
    //    sales-invoice COGS relief inside its own draft via `prepare_invoice_with_lot_relief_in_draft`.
    let mut posted = Vec::new();
    let lot_legs = capitalized_lot_acquisition_legs(
        inv_vid,
        account_vid(book_id, "1490"),
        Amount::new(qty_unit, 10),
        account_vid(book_id, "1000"),
        Amount::new(usd, 50_000),
        &[],
        &[],
    )
    .unwrap();
    post_legs(
        &mut book,
        ADMIN,
        day,
        b"guard-lot",
        "Lot",
        vec![doc],
        lot_legs,
        &mut posted,
    );

    let draft_name = "agent-inv-relief";
    let confined = Capability::new(PREPARER, Profile::Agent, &[Op::Post], ADMIN)
        .unwrap()
        .on_branch(fa_model::draft_branch(book_id, draft_name))
        .unwrap()
        .with_ceiling(qty_unit, 10)
        .unwrap()
        .with_ceiling(usd, 100_000)
        .unwrap();
    book.open_draft(confined.clone(), draft_name, day, "Agent draft invoice")
        .unwrap()
        .unwrap();
    let mut inv_tmpl = empty_original_template(
        &book,
        PREPARER,
        day,
        b"guard-draft-inv",
        "Draft Inv",
        vec![doc],
    );
    inv_tmpl.legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "1200"),
            Amount::new(usd, 30_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "4000"),
            Amount::new(usd, 30_000),
        ),
    ];
    let relief_req = LotDisposalPostRequest {
        account: inv_vid,
        quantity_offset_account: account_vid(book_id, "1490"),
        cost_offset_account: account_vid(book_id, "5000"),
        quantity: Amount::new(qty_unit, 4),
        dimensions: vec![],
        specific_ids: vec![],
    };
    // Trunk preparation refuses without `read`.
    assert_eq!(
        book.prepare_invoice_with_lot_relief(&confined, &relief_req, inv_tmpl.clone())
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY
    );
    // Confined draft preparation succeeds and derives exact FIFO COGS ($20,000 for 4/10 units).
    let prepared = book
        .prepare_invoice_with_lot_relief_in_draft(&confined, draft_name, &relief_req, inv_tmpl)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.outcome().total_relieved_cost, 20_000);

    // 3. Amount ceilings on FX purchase planning:
    //    (a) Declared EUR ceiling refuses BEFORE reading a nonexistent Rate OID.
    let eur_capped = Capability::new(PREPARER, Profile::Human, &[Op::Read, Op::Post], ADMIN)
        .unwrap()
        .with_ceiling(eur, 5_000)
        .unwrap();
    let missing_rate_oid = Oid([0xEE; 32]);
    let cap_tmpl = empty_original_template(
        &book,
        PREPARER,
        day,
        b"guard-eur-ceiling",
        "EUR ceiling",
        vec![doc],
    );
    assert_eq!(
        book.plan_foreign_prepayment(&eur_capped, cap_tmpl.clone(), &prepay_req, missing_rate_oid)
            .unwrap()
            .unwrap_err()
            .code,
        fa_policy::denial::code::CEILING
    );
    assert_eq!(
        book.plan_foreign_purchase_recognition(
            &eur_capped,
            cap_tmpl.clone(),
            &recog_req,
            Some(missing_rate_oid),
        )
        .unwrap()
        .unwrap_err()
        .code,
        fa_policy::denial::code::CEILING
    );

    //    (b) Derived USD ceiling refuses AFTER conversion (10_000 EUR @ 1.10 = 11_000 USD > 5_000 USD).
    let (real_rate_oid, _) = upload_rate(
        &mut book,
        usd,
        eur,
        RationalRate::new(110, 100),
        day,
        FxRatePurpose::SpotClose,
        "ecb-guard",
        9001,
    );
    let usd_capped = Capability::new(PREPARER, Profile::Human, &[Op::Read, Op::Post], ADMIN)
        .unwrap()
        .with_ceiling(eur, 50_000)
        .unwrap()
        .with_ceiling(usd, 5_000)
        .unwrap();
    assert_eq!(
        book.plan_foreign_prepayment(&usd_capped, cap_tmpl.clone(), &prepay_req, real_rate_oid)
            .unwrap()
            .unwrap_err()
            .code,
        fa_policy::denial::code::CEILING
    );
    assert_eq!(
        book.plan_foreign_purchase_recognition(
            &usd_capped,
            cap_tmpl,
            &recog_req,
            Some(real_rate_oid),
        )
        .unwrap()
        .unwrap_err()
        .code,
        fa_policy::denial::code::CEILING
    );

    // 4. Confined post-only draft Agent capability (NO whole-book `read`) can plan
    //    foreign prepayments and foreign purchase recognitions into its own draft,
    //    while ceiling denials scrub derived values (no Rate oracle leakage).
    let fx_draft = "agent-fx-purchase";
    let confined_fx = Capability::new(PREPARER, Profile::Agent, &[Op::Post], ADMIN)
        .unwrap()
        .on_branch(fa_model::draft_branch(book_id, fx_draft))
        .unwrap()
        .with_ceiling(eur, 50_000)
        .unwrap()
        .with_ceiling(usd, 100_000)
        .unwrap();
    let confined_fx_usd_capped = Capability::new(PREPARER, Profile::Agent, &[Op::Post], ADMIN)
        .unwrap()
        .on_branch(fa_model::draft_branch(book_id, fx_draft))
        .unwrap()
        .with_ceiling(eur, 50_000)
        .unwrap()
        .with_ceiling(usd, 5_000)
        .unwrap();
    book.open_draft(
        confined_fx.clone(),
        fx_draft,
        day,
        "Agent FX purchase draft",
    )
    .unwrap()
    .unwrap();
    let draft_prepay_tmpl = empty_original_template(
        &book,
        PREPARER,
        day,
        b"guard-draft-fx-prepay",
        "Draft FX Prepay",
        vec![doc],
    );
    let scrubbed_ceiling = book
        .plan_foreign_prepayment_in_draft(
            &confined_fx_usd_capped,
            fx_draft,
            draft_prepay_tmpl.clone(),
            &prepay_req,
            real_rate_oid,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(scrubbed_ceiling.code, fa_policy::denial::code::CEILING);
    assert!(
        !scrubbed_ceiling.message.contains("11000"),
        "confined draft ceiling refusal must not leak derived USD value: {}",
        scrubbed_ceiling.message
    );
    assert_eq!(
        book.plan_foreign_prepayment(
            &confined_fx,
            draft_prepay_tmpl.clone(),
            &prepay_req,
            real_rate_oid,
        )
        .unwrap()
        .unwrap_err()
        .code,
        code::CAPABILITY
    );
    let draft_prepay = book
        .plan_foreign_prepayment_in_draft(
            &confined_fx,
            fx_draft,
            draft_prepay_tmpl,
            &prepay_req,
            real_rate_oid,
        )
        .unwrap()
        .unwrap();
    assert_eq!(draft_prepay.historical_base, Amount::new(usd, 11_000));
    book.plan_into_draft(
        confined_fx.clone(),
        fx_draft,
        PostIntent::new(draft_prepay.proposal, Vec::new()).unwrap(),
    )
    .unwrap()
    .unwrap();

    let draft_recog_tmpl = empty_original_template(
        &book,
        PREPARER,
        day,
        b"guard-draft-fx-recog",
        "Draft FX Recog",
        vec![doc],
    );
    assert_eq!(
        book.plan_foreign_purchase_recognition(
            &confined_fx,
            draft_recog_tmpl.clone(),
            &recog_req,
            Some(real_rate_oid),
        )
        .unwrap()
        .unwrap_err()
        .code,
        code::CAPABILITY
    );
    let draft_recog = book
        .plan_foreign_purchase_recognition_in_draft(
            &confined_fx,
            fx_draft,
            draft_recog_tmpl,
            &recog_req,
            Some(real_rate_oid),
        )
        .unwrap()
        .unwrap();
    assert_eq!(draft_recog.lot_carrying_base, Amount::new(usd, 11_000));
    book.plan_into_draft(
        confined_fx,
        fx_draft,
        PostIntent::new(draft_recog.proposal, Vec::new()).unwrap(),
    )
    .unwrap()
    .unwrap();

    // 5. Tampered/zero prepayment_rate_evidence.doc_commit on a real retained SpotClose Rate
    //    document is refused by Book::plan_foreign_purchase_recognition.
    let human_cap = cap(PREPARER, &["read", "post"]);
    let mut forged_evidence = draft_prepay.rate_evidence;
    forged_evidence.doc_commit = [0u8; 32];
    let forged_req = ForeignPurchaseRecognitionRequest {
        lot_account: account_vid(book_id, "1410"),
        payable_account: account_vid(book_id, "2010"),
        conversion_account: account_vid(book_id, "2991"),
        total_foreign_invoice: Amount::new(eur, 10_000),
        prepayment: Some(PrepaymentApplication {
            prepayment_entry: EntryRef {
                vid: VId(0x9999),
                entry_digest: [0x11; 32],
            },
            prepayment_ordinal: 0,
            prepayment_account: account_vid(book_id, "1350"),
            foreign_covered: Amount::new(eur, 10_000),
            historical_base: Amount::new(usd, 11_000),
            prepayment_rate_evidence: forged_evidence,
        }),
        dimensions: vec![],
    };
    let forged_tmpl = empty_original_template(
        &book,
        PREPARER,
        day,
        b"guard-forged-prepay-commit",
        "Forged prepay rate doc_commit",
        vec![doc],
    );
    let forged_err = book
        .plan_foreign_purchase_recognition(&human_cap, forged_tmpl, &forged_req, None)
        .unwrap()
        .unwrap_err();
    assert_eq!(forged_err.code, code::STRUCTURE);
    assert!(
        forged_err.message.contains("doc_commit"),
        "expected doc_commit mismatch refusal, got: {}",
        forged_err.message
    );
}
