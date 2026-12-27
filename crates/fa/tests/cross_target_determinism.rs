//! Cross-target determinism harness (`fa-9p1c`, plan §1.10, §6.6).
//!
//! Verifies that identical amount arithmetic, all nine rounding laws,
//! allocation laws, FX conversions with base-currency residual absorption,
//! register folds, trial-balance and statement bytes, report certificates,
//! and `.fab` evidence bundles produce identical canonical digests across
//! every supported target (`x86_64`, `aarch64`; little-endian).

#![forbid(unsafe_code)]

use asupersync::{Budget, Cx};
use fa::{
    Book, BookKeys, BundleRequest, BundleScope, Entropy, StatementDefinition, StatementSelection,
    TrialBalanceSelection,
};
use fa_journal::{AccountSpec, BookSpec, Capability, Document, PostRequest, UnitPolicy};
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, Writer, account_vid,
};
use fa_money::allocation::{
    AllocationBracket, AllocationCatalog, AllocationLaw, AllocationMethod, AllocationRequest,
    AllocationTarget, equal_split_residual_first, largest_remainder, pro_rata_residual_to_named,
    waterfall,
};
use fa_money::valuation::{LegValue, value_legs};
use fa_money::{
    Amount, ArithmeticBudget, BudgetLimits, Rate, RoundingLaw, Side, UnitId, UnitRegistry,
};
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn blake3_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&(payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().0
}

fn amount_and_rounding_vector_digest() -> [u8; 32] {
    let mut w = Writer::new();
    let unit = UnitId(1);
    let sample_mantissas: [i128; 12] = [
        i128::MIN + 1,
        -1_000_000_000_000_000_009,
        -999_999,
        -2,
        -1,
        0,
        1,
        2,
        42,
        999_999,
        1_000_000_000_000_000_009,
        i128::MAX - 1,
    ];
    for &a in &sample_mantissas {
        for &b in &sample_mantissas {
            let amt_a = Amount::new(unit, a);
            let amt_b = Amount::new(unit, b);
            match amt_a.checked_add(amt_b) {
                Ok(sum) => {
                    w.u8(1).u32(sum.unit.0).i128(sum.mantissa);
                }
                Err(_) => {
                    w.u8(0);
                }
            }
            match amt_a.checked_sub(amt_b) {
                Ok(diff) => {
                    w.u8(1).u32(diff.unit.0).i128(diff.mantissa);
                }
                Err(_) => {
                    w.u8(0);
                }
            }
        }
    }

    // Exercise all 9 rounding laws across quotients, remainders, denominators, and signs.
    for law in RoundingLaw::ALL {
        w.u16(law.id()).str(law.name());
        for q in [0u128, 1, 2, 3, 7, 10, 99, 10_000, u128::MAX - 1] {
            for d in [1u128, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 97, 100] {
                for r in 0..d.min(16) {
                    for negative in [false, true] {
                        let rounded = law
                            .apply_magnitude(q, r, d, negative)
                            .expect("valid rounding vector");
                        w.u128(rounded);
                    }
                }
            }
        }
    }

    let bytes = w.finish().expect("canonical writer");
    blake3_domain(b"fa:test:cross-target:amount-rounding:v1", &bytes)
}

fn allocation_vector_digest() -> [u8; 32] {
    let mut w = Writer::new();
    let _catalog = AllocationCatalog::embedded().expect("embedded allocation catalog");
    // The v1 vector fixes laws 1 through 5. Additive laws get their own
    // vectors so a new catalog row cannot obscure drift in these bytes.
    for id in 1..=5 {
        let law = AllocationLaw::from_id(id).expect("legacy allocation law");
        w.u16(law.id()).str(law.name());
    }

    let unit = UnitId(1);
    let totals: [i128; 10] = [-1_000_003, -101, -7, -1, 0, 1, 7, 100, 101, 1_000_003];
    let weight_sets: [&[u128]; 6] = [
        &[1, 1, 1],
        &[1, 2, 3],
        &[5, 0, 5],
        &[3, 3, 3, 1],
        &[1, 1, 1, 1, 1, 1, 1],
        &[u128::MAX, u128::MAX, 1],
    ];

    for total in totals {
        let amt = Amount::new(unit, total);
        for weights in weight_sets {
            let lr = largest_remainder(amt, weights).expect("largest_remainder");
            w.u8(1).u32(lr.len() as u32);
            for share in &lr {
                w.i128(share.mantissa);
            }

            let pr = pro_rata_residual_to_named(amt, weights, 0, RoundingLaw::HalfEven)
                .expect("pro_rata_residual_to_named");
            w.u8(2)
                .u32(pr.shares.len() as u32)
                .i128(pr.residual.mantissa);
            for share in &pr.shares {
                w.i128(share.mantissa);
            }
        }

        for count in [1usize, 2, 3, 5, 7, 11] {
            let eq = equal_split_residual_first(amt, count).expect("equal_split_residual_first");
            w.u8(3).u32(eq.len() as u32);
            for share in &eq {
                w.i128(share.mantissa);
            }
        }
    }

    for positive_total in [0i128, 1, 50, 100, 180] {
        let amt = Amount::new(unit, positive_total);
        let caps = [30u128, 50, 100];
        let wf = waterfall(amt, &caps).expect("waterfall");
        w.u8(4).u32(wf.len() as u32);
        for share in &wf {
            w.i128(share.mantissa);
        }
    }

    // Progressive marginal schedules bind both exact shares and their
    // canonical receipts, including signed limits and unoccupied bands.
    for total in [i128::MIN, -25_000, -1, 0, 1, 25_000, i128::MAX] {
        let request = AllocationRequest {
            total: Amount::new(unit, total),
            method: AllocationMethod::Tiered {
                brackets: vec![
                    AllocationBracket {
                        upper_bound: 10_000,
                        weights: vec![9, 1],
                    },
                    AllocationBracket {
                        upper_bound: 20_000,
                        weights: vec![8, 2],
                    },
                    AllocationBracket {
                        upper_bound: u128::MAX,
                        weights: vec![7, 3],
                    },
                ],
            },
            targets: vec![
                AllocationTarget { id: 100, basis: 1 },
                AllocationTarget { id: 101, basis: 1 },
            ],
        };
        w.u8(5)
            .bytes(&request.canonical_bytes().expect("tiered request"))
            .bytes(
                &request
                    .execute()
                    .expect("tiered allocation")
                    .receipt_bytes()
                    .expect("tiered receipt"),
            );
    }

    let bytes = w.finish().expect("canonical writer");
    blake3_domain(b"fa:test:cross-target:allocation:v1", &bytes)
}

fn two_key_allocation_vector_digest() -> [u8; 32] {
    let mut w = Writer::new();
    let law = AllocationLaw::ByUnitsThenValue;
    w.u16(law.id()).str(law.name());
    let unit = UnitId(1);
    for total in [i128::MIN, -10_000, -1, 0, 1, 10_000, i128::MAX] {
        for (quantities, values) in [
            ([1, 1, 1], [10, 30, 30]),
            ([0, 1, 1], [u128::MAX, 2, 1]),
            ([1, 2, 4], [u128::MAX, 0, 1]),
            ([u128::MAX, u128::MAX, 1], [1, 2, 3]),
        ] {
            let request = AllocationRequest {
                total: Amount::new(unit, total),
                method: AllocationMethod::ByUnitsThenValue {
                    values: values.to_vec(),
                },
                targets: [200, 100, 1]
                    .into_iter()
                    .zip(quantities)
                    .map(|(id, basis)| AllocationTarget { id, basis })
                    .collect(),
            };
            let outcome = request.execute().expect("two-key allocation");
            let expected = fa_reference::reports::by_units_then_value(total, &quantities, &values)
                .expect("independent two-key allocation");
            assert!(outcome.shares().iter().all(|share| share.unit == unit));
            assert!(
                outcome
                    .shares()
                    .iter()
                    .map(|share| share.mantissa)
                    .eq(expected),
                "two-key shares differ for {total}, {quantities:?}, {values:?}"
            );
            w.bytes(&request.canonical_bytes().expect("two-key request"))
                .bytes(&outcome.receipt_bytes().expect("two-key receipt"));
        }
    }
    let bytes = w.finish().expect("canonical writer");
    blake3_domain(
        b"fa:test:cross-target:allocation-units-then-value:v1",
        &bytes,
    )
}

fn fx_and_valuation_vector_digest() -> [u8; 32] {
    let cx = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 8192);
    let reg = UnitRegistry::embedded().expect("embedded unit registry");
    let usd = reg.lookup("USD").expect("USD");
    let eur = reg.lookup("EUR").expect("EUR");
    let jpy = reg.lookup("JPY").expect("JPY");

    let mut w = Writer::new();
    let rates = [
        Rate::from_decimal(&mut budget, "0.5").expect("0.5"),
        Rate::from_decimal(&mut budget, "1.0837").expect("1.0837"),
        Rate::from_ratio(&mut budget, "1", "3").expect("1/3"),
        Rate::from_decimal(&mut budget, "0.006712").expect("0.006712"),
    ];

    for (rate_idx, rate) in rates.iter().enumerate() {
        for law in RoundingLaw::ALL {
            // 3-leg balanced EUR entry: Dr 1, Dr 1 / Cr 2 (and scaled variants).
            for scale in [1i128, 3, 7, 101, 10_003] {
                let legs = [
                    LegValue {
                        side: Side::Debit,
                        amount: Amount::new(eur, scale),
                    },
                    LegValue {
                        side: Side::Debit,
                        amount: Amount::new(eur, scale * 2),
                    },
                    LegValue {
                        side: Side::Credit,
                        amount: Amount::new(eur, scale * 3),
                    },
                ];
                let val = value_legs(&mut budget, &legs, usd, rate, law, &reg)
                    .expect("EUR->USD valuation");
                assert_eq!(val.base_debits, val.base_credits);
                w.u16(rate_idx as u16)
                    .u16(law.id())
                    .i128(scale)
                    .i128(val.base_debits.mantissa)
                    .i128(val.base_credits.mantissa);
                match val.residual {
                    Some((ord, res)) => {
                        w.u8(1).u32(ord as u32).i128(res);
                    }
                    None => {
                        w.u8(0);
                    }
                }
                for b in &val.base_amounts {
                    w.u32(b.unit.0).i128(b.mantissa);
                }
            }

            // JPY (scale 0) -> USD (scale 2) conversion.
            let jpy_amt = Amount::new(jpy, 12_345);
            let converted = jpy_amt
                .convert(&mut budget, usd, rate, law, &reg)
                .expect("JPY->USD convert");
            w.u32(converted.unit.0).i128(converted.mantissa);
        }
    }

    let bytes = w.finish().expect("canonical writer");
    blake3_domain(b"fa:test:cross-target:fx-valuation:v1", &bytes)
}

struct BookVectorDigests {
    fold_digest: [u8; 32],
    tb_bytes_digest: [u8; 32],
    tb_cert_digest: [u8; 32],
    bs_bytes_digest: [u8; 32],
    bs_cert_digest: [u8; 32],
    is_bytes_digest: [u8; 32],
    is_cert_digest: [u8; 32],
    bundle_digest: [u8; 32],
}

fn build_fixture_book_vectors() -> BookVectorDigests {
    let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("monthly calendar");
    let units = UnitRegistry::embedded().expect("units");
    let usd = units.lookup("USD").expect("USD");
    let book_id = Id128([0x42; 16]);
    let spec = BookSpec {
        book_id,
        name: "Determinism Corp".into(),
        base_unit: usd,
        calendar,
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5a),
        spec,
        Entropy::deterministic(0xdecafbad),
    )
    .expect("create memory book");

    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).expect("2026-03-15");
    let chart = vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "3000".into(),
            name: "Common Stock".into(),
            account_type: 3,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4000".into(),
            name: "Service Revenue".into(),
            account_type: 4,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6000".into(),
            name: "Rent Expense".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    book.install_chart(
        &chart,
        principal,
        day,
        b"chart-v1",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .expect("install_chart io")
    .expect("install_chart ok");

    let (_, periods) = book
        .create_periods(
            2026,
            principal,
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .expect("create_periods")
        .expect("periods admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .expect("March period")
        .code
        .clone();

    let close_cap = Capability::embedded(principal, &["close"]).expect("close cap");
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open-march",
        &close_cap,
    )
    .expect("transition io")
    .expect("transition ok");

    let doc = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"DETERMINISM-FIXTURE-DOC-2026-03".to_vec(),
    };
    book.add_document(&doc)
        .expect("add_document io")
        .expect("add_document ok");

    let post_cap = Capability::embedded(principal, &["post"]).expect("post cap");
    let postings = [
        (
            "cap-inject",
            "3000",
            "1000",
            500_000i128,
            "Capital contribution",
        ),
        (
            "rev-01",
            "4000",
            "1000",
            250_000i128,
            "March consulting revenue",
        ),
        ("rent-01", "1000", "6000", 90_000i128, "March office rent"),
    ];
    for (idx, (key, credit_code, debit_code, amount, desc)) in postings.iter().enumerate() {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, debit_code),
                Amount::new(usd, *amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, credit_code),
                Amount::new(usd, *amount),
            ),
        ];
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text(desc).expect("seal_text"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).expect("fold_unit_totals"),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([u8::try_from(idx + 1).unwrap(); 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![doc.evidence_ref(1)],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        book.post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: post_cap.clone(),
        })
        .expect("post io")
        .expect("post ok");
    }

    let read_cap = Capability::embedded(principal, &["read"]).expect("read cap");
    let fold = book
        .fold_period(&read_cap, &march)
        .expect("fold_period io")
        .expect("fold_period ok");
    let certified_tb = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Periods(vec![march.clone()]),
            None,
        )
        .expect("certify_trial_balance io")
        .expect("certify_trial_balance ok");
    let tb_bytes = certified_tb
        .report
        .canonical_bytes()
        .expect("tb canonical_bytes");
    let tb_cert_bytes = certified_tb
        .certificate
        .canonical_bytes()
        .expect("tb cert canonical_bytes");

    let bs_sel = StatementSelection {
        definition: StatementDefinition::embedded("balance-sheet").expect("balance-sheet def"),
        periods: vec![march.clone()],
        comparative: Vec::new(),
    };
    let certified_bs = book
        .certify_statement(&read_cap, bs_sel, None)
        .expect("certify_statement bs io")
        .expect("certify_statement bs ok");
    let bs_bytes = certified_bs
        .statement
        .canonical_bytes()
        .expect("bs canonical_bytes");
    let bs_cert_bytes = certified_bs
        .certificate
        .canonical_bytes()
        .expect("bs cert canonical_bytes");

    let is_sel = StatementSelection {
        definition: StatementDefinition::embedded("income-statement")
            .expect("income-statement def"),
        periods: vec![march.clone()],
        comparative: Vec::new(),
    };
    let certified_is = book
        .certify_statement(&read_cap, is_sel, None)
        .expect("certify_statement is io")
        .expect("certify_statement is ok");
    let is_bytes = certified_is
        .statement
        .canonical_bytes()
        .expect("is canonical_bytes");
    let is_cert_bytes = certified_is
        .certificate
        .canonical_bytes()
        .expect("is cert canonical_bytes");

    let witness_cap = Capability::embedded(principal, &["witness", "produce", "read"])
        .expect("witness+produce+read cap");
    let cp = book
        .checkpoint(principal, &witness_cap)
        .expect("checkpoint io")
        .expect("checkpoint ok");
    let produced = book
        .produce_bundle(
            principal,
            &witness_cap,
            Some(cp.checkpoint.checkpoint.body.state_oid),
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: true,
            },
        )
        .expect("produce_bundle io")
        .expect("produce_bundle ok")
        .expect("checkpoint exists");

    let ver = fa_verify::verify_bundle(
        &produced.bundle.bytes,
        &[book.checkpoint_public_key()],
        Some(&produced.receipt),
    )
    .expect("fa-verify bundle verification");
    assert_eq!(ver.digest, produced.bundle.digest);
    let _ = (&tb_cert_bytes, &bs_cert_bytes, &is_cert_bytes);

    BookVectorDigests {
        fold_digest: fold.fold_digest,
        tb_bytes_digest: blake3_domain(b"fa:test:tb-bytes:v1", &tb_bytes),
        tb_cert_digest: certified_tb.certificate.digest,
        bs_bytes_digest: blake3_domain(b"fa:test:bs-bytes:v1", &bs_bytes),
        bs_cert_digest: certified_bs.certificate.digest,
        is_bytes_digest: blake3_domain(b"fa:test:is-bytes:v1", &is_bytes),
        is_cert_digest: certified_is.certificate.digest,
        bundle_digest: produced.bundle.digest,
    }
}

#[test]
fn supported_target_is_little_endian_and_pins_canonical_vector_digests() {
    const {
        assert!(
            cfg!(target_endian = "little"),
            "FrankenAccounting requires a little-endian target"
        );
    }
    assert!(
        matches!(std::env::consts::ARCH, "x86_64" | "aarch64"),
        "expected x86_64 or aarch64 target, found {}",
        std::env::consts::ARCH
    );
    let _ = Budget::INFINITE;

    let amount_rounding = hex32(&amount_and_rounding_vector_digest());
    assert_eq!(AllocationLaw::ALL.len(), 6, "cover each law in a vector");
    let allocation = hex32(&allocation_vector_digest());
    let two_key_allocation = hex32(&two_key_allocation_vector_digest());
    let fx_valuation = hex32(&fx_and_valuation_vector_digest());

    let book_run_1 = build_fixture_book_vectors();
    let book_run_2 = build_fixture_book_vectors();
    assert_eq!(book_run_1.fold_digest, book_run_2.fold_digest);
    assert_eq!(book_run_1.tb_bytes_digest, book_run_2.tb_bytes_digest);
    assert_eq!(book_run_1.tb_cert_digest, book_run_2.tb_cert_digest);
    assert_eq!(book_run_1.bs_bytes_digest, book_run_2.bs_bytes_digest);
    assert_eq!(book_run_1.bs_cert_digest, book_run_2.bs_cert_digest);
    assert_eq!(book_run_1.is_bytes_digest, book_run_2.is_bytes_digest);
    assert_eq!(book_run_1.is_cert_digest, book_run_2.is_cert_digest);
    assert_eq!(book_run_1.bundle_digest, book_run_2.bundle_digest);

    // Expected cross-target digests; qualification requires executing this
    // corpus on both supported architectures, not only the current host.
    assert_eq!(
        amount_rounding,
        "0fc41aafedf010f2eff7bbe9d1a9e090347f6ca459364e84804faa55118eaedc",
        "amount + rounding corpus digest drifted on {}",
        std::env::consts::ARCH
    );
    // Tiered adds its catalog identity and signed request/receipt vectors.
    // An independent unbounded-integer oracle reproduced the prior c909e713
    // corpus, then measured these bytes using the production Writer/BLAKE3.
    // The architecture qualification requirement above remains unchanged.
    assert_eq!(
        allocation,
        "7b8e2abdf02ad1c2da7469ce68f7f7920454c7113bb4d031dc21a6f09683f991",
        "allocation corpus digest drifted on {}",
        std::env::consts::ARCH
    );
    // An independent integer oracle and little-endian encoder supplied the
    // 28 law-6 requests and receipts. The law 1–5 pin above stays fixed.
    assert_eq!(
        two_key_allocation,
        "6e83ed8ea8399c6fc974c56eb03afdd5828bcde82ee98cb5a8e0f4e0f634ead7",
        "two-key allocation corpus digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        fx_valuation,
        "6f641c74cc78e8f16dd2935d6ecd426d331a6c1bc98feaa44a2b0dc89cbb6326",
        "FX + valuation corpus digest drifted on {}",
        std::env::consts::ARCH
    );
    // Every book pin at once: a deliberate format or registry change is then
    // reviewed as one measured set, never discovered one assertion per run.
    // fa-87r: the period law now dates the fixture's March Open control on
    // March 1 (the fixture used to pass March 15). That changes the control
    // entry's digest, so the three certificates and the evidence bundle
    // move; every arithmetic, register-fold and report-byte pin is unchanged.
    // fa-va02 then moved the evidence bundle alone: the book's document
    // receipts are accumulator leaves and its state is schema minor 1 (the
    // evidence boundary), so the signed checkpoint the bundle carries
    // changes; every certificate, fold and report-byte pin is unchanged.
    // fa-6l9 then moved the three certificates and the bundle, measured
    // together: the ProductionControl class, its control kind, two
    // extension tags, the ProductionProfile and BatesRange labels and the
    // next_bates property change the registry closure every certificate
    // binds, and the symbol-table digest the book's genesis records, which
    // the checkpoint's substrate chain commitment covers. The fold and
    // every report-byte pin are unchanged.
    // fa-t8gk narrowed the bound registry closure of report certificates to
    // the 4 registries their folds read (`account_types`, `entry_classes`,
    // `units`, `foundations`; plus `reason_codes` for `ExplainBalance` only),
    // excluding unread post-time/symbol registries (`admissibility`, `limits`,
    // `rounding_laws`, `symbols`, and `reason_codes` on statements). That moves
    // only `tb_cert`, `bs_cert`, and `is_cert` once; the fold, report bytes,
    // and evidence bundle pins are unchanged.
    // fa-wrrw then moved `tb_cert`, `bs_cert` and `is_cert`, measured
    // together: the IssuanceControl class (28) and its control kind (15) are
    // `entry_classes` rows, which every report certificate binds. No symbol
    // changed, so the evidence bundle, the fold and every report-byte pin are
    // unchanged.
    // fa-nl7 (2b72515) then moved `tb_cert`, `bs_cert`, `is_cert` and the
    // bundle, measured together: genesis now births the outcome-coverage root
    // and every posting commit an outcome-claim vertex. Those native rows
    // change the generation root each certificate binds
    // (`NativeResultCertificate::snapshot_identity`) and the substrate chain
    // the bundle's checkpoint commits to. No bound registry and no
    // fa-notary source changed; the fold and every report-byte pin are
    // unchanged.
    // fa-75j4 then moved `tb_cert`, `bs_cert` and `is_cert`, measured
    // together after its slice 5: the CaseControl class (30), its control
    // kind (17) and the kind reserved for fa-zgn (16) are `entry_classes`
    // rows, and slices 2 to 5 extend those rows' comments; every report
    // certificate binds that registry's bytes. The fold, every report-byte
    // pin and the evidence bundle are unchanged.
    // fa-7dw then moved `tb_cert`, `bs_cert`, `is_cert` and the bundle,
    // measured together: the AccessEvent label (symbols id 52) changes the
    // symbol-table digest the book's genesis records, which the generation
    // root each certificate binds and the checkpoint's substrate chain cover.
    // This fixture is owner-only and records no AccessEvent; the fold and
    // every report-byte pin are unchanged.
    // fa-zgn then moved the three certificates and the bundle, measured
    // together on x86_64: the EngagementControl class (29) and its control
    // kind (16, replacing the reservation) are `entry_classes` rows every
    // report certificate binds, and the ProposedAdjustment label (53, the
    // only symbol added) changes the symbol-table digest the book's genesis
    // records, which the generation root each certificate binds and the
    // bundle's checkpoint cover. The fold and every report-byte pin are
    // unchanged.
    // fa-0bi and fa-03s then moved the three certificates and the bundle,
    // measured together on x86_64: the recurring_schedule control kind (18)
    // is an `entry_classes` row every report certificate binds, and the
    // RecurringSchedule (54) and ExternalSubledgerBatch (55) labels change
    // the symbol-table digest the book's genesis records. The fx_laws edits
    // of the same window bind only functional statements, which this
    // fixture does not issue. The fold and every report-byte pin are
    // unchanged.
    // fa-0bi (83efdee3) and fa-03s (0867169a) then add the recurring control
    // kind (18) to entry_classes and labels RecurringSchedule (54) and
    // ExternalSubledgerBatch (55) to symbols. Relative to the previous pin
    // commit 44ba657ec these are the only changes to the four bound report
    // registries and genesis symbols; account_types, units and the actual
    // foundations input (franken-stack.lock) are byte-identical. The unrelated
    // foundation_dependencies conformance-test row is not a report input.
    // The new pins below were measured together on exact e33994e0, x86_64,
    // after both complete fixture executions agreed. Arithmetic, folds and
    // report bytes remain pinned unchanged, as does the planted encoding
    // negative. This does not supply the still-unrun aarch64 qualification.
    // fa-c34 (Canon slices 2 and 3) then moved the three certificates and
    // the bundle, measured together: the rule_activation control kind (19)
    // is an `entry_classes` row every report certificate binds, and the
    // RuleVersion (56) and RuleName (57) labels change the symbol-table
    // digest the book's genesis records. Relative to the previous
    // measurement e33994e0 these are the only changes to the bound report
    // registries and genesis symbols; account_types, units and
    // franken-stack.lock are byte-identical. The new pins were measured on
    // exact 3373039f9, x86_64 (gate cg12, vmi1149989), after both complete
    // fixture executions agreed; the fold and every report-byte pin are
    // unchanged. This does not supply the still-unrun aarch64 qualification.
    // 4df0d52c0 (period and time controls reserve shared outcome keys) then
    // moved the three certificates and the bundle. The fixture's open of March
    // now stages the PeriodControl's common IntentOutcome claim in the same
    // commit, so the substrate snapshot at the unchanged known_at holds one more
    // vertex and the `snapshot_identity` every certified native input binds
    // differs. That is the only field that moved in the trial balance
    // certificate: printed at 4df0d52c0 and at its parent a4070a989, the
    // known_at, registry digest, journal root and leaf count, output and output
    // digest are identical. A bisect over 6a55dfa21..9bcc76114 isolated the
    // trial balance certificate's move to 4df0d52c0; the balance sheet, income
    // statement and bundle pins bind the same native inputs and were
    // re-measured, not bisected. The new pins were measured on exact
    // e83c57d21, x86_64, after both complete fixture executions agreed;
    // the fold and every report-byte pin are unchanged. This does not supply
    // the still-unrun aarch64 qualification.
    // Re-pinned 2026-10-27 (StormyJay, fa-0hs4.2 red sweep): on a76645baf and
    // again on 28867aec4 the fold and every report-byte pin were unchanged,
    // while the tb/bs/is certificate and bundle digests had moved. Since the
    // previous pin (ef4585e7c), three commits changed registries the
    // certificate binds: b3756a5c5 (limits, symbols), 117356e90 (limits) and
    // f60b7172f (limits, symbols). This was not bisected, so a non-registry
    // certificate change in the same window is not excluded. The new pins are
    // the values this test printed on x86_64. They still do not supply the
    // unrun aarch64 qualification.
    // Re-pinned 2026-10-30 (StormyJay, fa-0hs4.2): the tb/bs/is certificate
    // digests and the bundle digest moved; the fold and the tb/bs/is report
    // bytes did not. These values were printed on x86_64 (vmi1153651) at
    // bf330faec, and no later commit up to d2898c2d2 changes a bound registry.
    // Since the previous pin (6ecdc1f63), two commits changed a registry the
    // certificates bind (account_types, admissibility, entry_classes, limits,
    // reason_codes, rounding_laws, symbols, units), both in symbols.toml:
    // 083e1ccde (lots policies) and 23bd97ee1 (acquisition-bound
    // depreciation). The full-scope run on e8c5f1026, which has the first
    // but not the second, printed different certificate digests, as that
    // attribution predicts. Neither parent was run to bisect it. This does
    // not supply the still-unrun aarch64 qualification.
    // Prior tb/bs/is certificate and bundle pins (6ecdc1f63), retained here:
    // 99192ba996d02f03f735c77dccedce7d19c1eff10d4b59f3e4965dcd72addc1e
    // 0e1d3df1844e1721c7b891237646f61dbd5770433d6ffb7f7515471af01cff85
    // 37c257f43f2e1e625da94887325c08ad9605de073b3d15fe3ccfe7b14c6b98c1
    // 2993756cf3a92e2873504e814a6e3f2d4f6024f3372cb80979050740c41741a7
    // Re-pinned 2026-10-29 (StormyJay, fa-0hs4.2): only the bundle digest
    // moved, at c249647dd (fa-0hs4.12). Checkpoint state minor 2 binds access
    // events as accumulator leaves, and the Prefix bundle carries that
    // checkpoint; certificates do not bind it. Measured on x86_64
    // (vmi1153651): 2ff05c4c5 (its parent) prints every prior pin, while
    // c249647dd and df8944f30 print the new bundle digest with the fold,
    // report bytes and tb/bs/is certificates unchanged. This does not supply
    // the still-unrun aarch64 qualification.
    // Prior bundle pin (564d2c052), retained here:
    // 4cda282123726a42fbd17de94fb68c2f74fe5023466c6c417d00d621ed8da0b0
    // Prior tb/bs/is certificate and bundle pins (ef4585e7c), retained here:
    // d5080d0f6aa895594babc1dd1071e132e0b552c284d11843243d60ae951d5608
    // 564f51a70a5d2dcd1662f5b8839da0212de08a9a59aa90de01d868a85892cb27
    // acbf4bd4f2dcae1545a05018d9bcd5fc3f6074ea319bee692b99993cf446da77
    // d04651ce9d377423b5dc000807d818106ef9d457a839f0e2e5f057b8dcccea01
    // Prior tb/bs/is certificate and bundle pins (6a55dfa21), retained here:
    // 87b46764e1ecb79512b9f7bcab837d85af056d8c8d8a65da1856c06e8db229c0
    // 78e5f94d2809bcbeccb95fe722f49c679b11cfc3e9514a830deb00711d89c44c
    // 287809996f6d0d2a2636d4c11afcaab9d2e0a23e8a11b6e9ce934b5e2507da38
    // a1d89b1572938b386ad312791d3761bc51fc78133a474230171ed647102a6f2a
    // Prior tb/bs/is certificate and bundle pins (eeedc189a), retained here:
    // 261fac98b23103fe450443e0d38b6673fbcdac12ce304432733d32754132b622
    // 45d27ea0598a7e3943a90589674d8fea420a2df94473756dbf9f204290d75b20
    // f54864c6ce9e387e5831ee12df35ab990d9b6d0b4314a5b976d81f6a6cd69954
    // dce41781c311c5dc8533ba5b5de91a6a4d481b2d854b6502f332b83498123134
    // Prior tb/bs/is certificate and bundle pins (44ba657ec), retained here:
    // fbe59166052682072c9e58222e958e6a621dffc7d2356342108d19eb103e67ad
    // cf2727ad7174d97f6f4f2ea9de10d2281297b555a1065810ce4c9fde14c7839b
    // 0ad296674b33c56ee993dc03cd380fd82b089919c07641eb7b9d63bbc0290969
    // d2d4b608ae07aff1d772c748c034cf7d62d84f0beafa3cd4198edc8c4dd55e43
    // Requalified 2026-11-01 (fa-0hs4.2): a68f7f007 and counterfactual
    // f698f1739 produce identical eight digests on x86_64. The latter is
    // f6e9ffbd6 plus only principal_key/CloseControl registry inputs, the
    // required CloseControl evidence minimum, and CloseTask=62/DEPENDS_ON=38
    // in both the registry and compiled SymbolTable. No other code, policy,
    // compatibility checker or fixture changes. Registry-only input changes
    // do not reproduce the new genesis/bundle: compiled symbols matter too.
    // Fold and report-byte pins and the planted encoding negative stay intact;
    // aarch64 qualification remains unrun. Prior tb/bs/is/bundle pins:
    // 93b2f39a283086998bed28dc301bb7dbcdd10be664bd4743197f799377a912b7
    // ceaae71727d546c94cfbf40268564ed8d45a28acb96cd7f2ff15cb1232945dc8
    // d2cc69830a2dd653cfe12771324e19b151b5b31adf1d1e5beaa948b9f8fbf5ce
    // f7e4d40e906d4627ef01e5ab929bb6aed740bb6d98b14129800e4bd0b7846f6c
    // Requalified after migration symbols 63–65: clean a68f7f007 measured
    // 5db0/f58e/4a13/1054 for the certificate/bundle fields. Counterfactual
    // abcb8dad1158725d388a6b20ac35eb0a67c78858 adds only those compiled
    // and registered labels and reproduces all eight current39f digests.
    // Fold/report bytes, arithmetic checks and the planted negative remain
    // unchanged. This is x86_64 metadata-input attribution; aarch64 is unrun.
    // Prior tb/bs/is/bundle pins (2fe95), retained here:
    // 5db0d090b7263c9f8e5aa3e15aeaed97a4e662718133f68743fec09500e82389
    // f58eada5afeca2eefe1cafa6cba9df21f2af8a96841761079a09bd77e8ccb281
    // 4a13915ecab963049454f53b4db40f6f357434efd1eb0f44e7fa022fa2840c49
    // 1054c7ea9c960e89ff948efbb5acdb309e4e2433cc8a40fae5c92b6523c7bc1e
    // GOLDEN-CHANGE: EntryFragment=66 extends the canonical symbol inputs.
    // Actual b932d46fa changes only certificate/bundle digests. Its strict
    // inverse b24313f3e omits only that compiled/registered label and restores
    // all eight prior digests: both original tests pass on x86_64. Keep the
    // four fold/report-byte pins, arithmetic checks and encoding negative.
    // See NEGATIVE_EVIDENCE; this does not qualify aarch64.
    // GOLDEN-CHANGE: DimensionConstraint=67 is the next additive input.
    // Actual 32d5ccaf changes only the four certificate/bundle pins below;
    // consistent symbol/registry inverse c117e4cd restores all eight old pins.
    // Prior symbol-66 certificate/bundle pins, preserved for attribution:
    // 8dd34c5f44de5a56a009874b4b93ee69bc6b31d8ebfa2f15c79aeca6be20092a
    // 079114cd721782303f1fed4b3c9d0f31ba527bb0a9ec157e93549a60f91159f9
    // 70ea79baf6cb13c4bbbafb69b46a288eb5bfe78a1da869a24ac8511108047950
    // 8dfb101e216931252cb70a389bead7bdef197f80d48ee2611a6d98f2f20fcd7c
    // GOLDEN-CHANGE: pinned font/ICC foundation inputs change only the three
    // report certificates. Native current e8d7efc3 / inverse ea340046 restore
    // all original pins in the inverse; fold, report bytes and bundle agree.
    // Prior certificate pins (Git blob 087b8ca0b23b44f14ed9744b86c622b576da61d6):
    // b97693911b660e8cbdef3bba1f36e6ecda6287d7c8440846db5b696e97a20553
    // dd2d560e1d8590020b02233e2a7af09c4c50baeb32dc50516c5dc4e0461925f2
    // 829cd908132a4f8e82eda49d854a3983a0fdc516dbd8577961b24730f09541c4
    eprintln!(
        "cross-target book digests on {}: fold {} tb_bytes {} tb_cert {} bs_bytes {} bs_cert {} is_bytes {} is_cert {} bundle {}",
        std::env::consts::ARCH,
        hex32(&book_run_1.fold_digest),
        hex32(&book_run_1.tb_bytes_digest),
        hex32(&book_run_1.tb_cert_digest),
        hex32(&book_run_1.bs_bytes_digest),
        hex32(&book_run_1.bs_cert_digest),
        hex32(&book_run_1.is_bytes_digest),
        hex32(&book_run_1.is_cert_digest),
        hex32(&book_run_1.bundle_digest),
    );
    assert_eq!(
        hex32(&book_run_1.fold_digest),
        "3f81b9886e3ec2f029fccbc72c0c0b41d6da5c0782f7a274e036c1c63b4883c5",
        "register fold digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.tb_bytes_digest),
        "12f6deb377511dca03b37574776c82c4d60f69ed5ebe86115cf0cef0e9f17f39",
        "trial balance canonical bytes digest drifted on {}",
        std::env::consts::ARCH
    );
    // GOLDEN-CHANGE: 59b0bdb0 (fixed to compile in 0c2da333) appended 8
    // resource units (id 13..=20: TON..LCFS_CREDIT) to registries/units.toml.
    // Fresh books created via UnitRegistry::embedded() bind 21 units at
    // genesis (shifting unit_table_digest, bundle, and report_registries_for_book)
    // and Statement::evaluate emits lines for all 21 book units (the 8 new
    // units are all-zero; USD amounts, fold, and tb_bytes are unchanged).
    // Prior fixture blob: 32a5c2c3abe116622a334ad6ada79824d74b151b.
    // Prior cb423209 tb_cert / bs_bytes / bs_cert / is_bytes / is_cert / bundle:
    // b2fe8ceb629d4275339171e19a8e722035355af26c36d53ca0ad96ee4e48aeb5
    // 07056cf31603a110dfc06a047bf9593f962c2c2c776b4ad9144acab766976dd7
    // 45e895783177dd653fe1419965189626e79cbad0dac572276aebc42b0d9ff02a
    // 13ae72509784041793acb4953e665fd241923901c8103d14aa543dabebe67f9e
    // f4749b6a512432da620d940dd090de2da8aecca2d159b19316beefb5237e0516
    // da2b4248297b57f06adddaa4d0bc9f8773a6a338003309fece4aa8201869937f
    // See docs/NEGATIVE_EVIDENCE.md.
    // GOLDEN-CHANGE: between c0f0907e and f2223c9e, four landed schema/bundle
    // evolutions moved only the three report certificate digests and the `.fab`
    // evidence bundle digest while leaving `fold`, `tb_bytes`, `bs_bytes`,
    // `is_bytes`, all four arithmetic/allocation/FX corpus pins, and the
    // planted encoding negative byte-identical:
    //   1. `c7fabeb5` (fa-0hs4.18 Slice 1): expanded `registries/entry_classes.toml`
    //      (+376 lines, hashed by `REPORT_REGISTRIES`).
    //   2. `2ff80477` + `2bbf461c` (fa-0hs4.18 Slices 2-6): durable Entry v2
    //      with undated Book-scoped controls (`SchemaControl`, `PeriodCreation`,
    //      `ChartInstall`, `DocumentReceipt`).
    //   3. `fbe98b2a` (fa-qtfd): `CheckpointBody.witness_policy_oid`.
    //   4. `a43c5c8a`: format 1.3 evidence bundles with per-entry provenance
    //      closures (verified offline by `fa_verify::verify_bundle` above).
    // Prior fixture blob: 29d8a1a8c6de22dbb06e0a9062971c6f6488ebbb.
    // Prior c0f0907e tb_cert / bs_cert / is_cert / bundle:
    // f8839001fa8dee9d21b9bfe6ccf6543da965da060c76dd165f8318cda1b29a61
    // 073caec76f34def0aaf81ab4a162bc4667cd7b7e8d23a4f54f9e3c1538ba96f4
    // d141b5b9c7e0ea232c472236a3144f59342c4cad3819423c68dc612308efb92d
    // 3d8306edbc4ff638ab39a4052a306277f8ba7b08cc33f9f999aca0cf7e0392b5
    // Measured live on x86_64 (`vmi1264463`, `j-30158497307952673`); aarch64
    // cross-target qualification remains separate. See docs/NEGATIVE_EVIDENCE.md.
    // GOLDEN-CHANGE: four changes since f2223c9e moved the three report
    // certificate digests and the `.fab` bundle digest:
    //   1. `6fc8e81db`: the `RuleNoEntry = 68` label in the symbol table that a
    //      book's genesis commits to.
    //   2. fa-r8zg.54: `engagement-draw` in two `sod_rules` rows of
    //      `registries/entry_classes.toml` (hashed by `REPORT_REGISTRIES`).
    //   3. fa-r8zg.4: three foundation revisions in `franken-stack.lock` (hashed
    //      by `REPORT_REGISTRIES`).
    //   4. fa-r8zg.55: a checkpoint commits `totals_index_root`; only the bundle
    //      carries the checkpoint.
    // The same tree with 1 to 3 put back and the totals root switched off
    // computes all previous pins, the bundle's included.
    // Prior fixture blob: 822367d0ea60119e6beb579024dcc55e1f0b7cdd.
    // Prior f2223c9e tb_cert / bs_cert / is_cert / bundle:
    // a363576ef9441e404ab4db3fe925e95b095df04d0d25ffb17b410f4f2b04b535
    // c946f01f030a9fcda35a530aaf114614662f875bb0219b2a9325cca794c09f68
    // 04dca3a73cef17a13cf117bf317eb83dbec261d504360cb687e64e974fc847cf
    // cd6632191d4a7fca9d3f103de84404e4b35257debe62828dd693754f13996b9f
    // Measured on x86_64; aarch64 remains unrun. See docs/NEGATIVE_EVIDENCE.md.
    assert_eq!(
        hex32(&book_run_1.tb_cert_digest),
        "84ac03780bc7c73841659e04cd63956bfbdc4e3e9548f9058806476bb365a7bb",
        "trial balance certificate digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.bs_bytes_digest),
        "3a28105ce44fedb2db736c56120053d33cad2316fe0dd12c2df4ddc1e6e20913",
        "balance sheet canonical bytes digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.bs_cert_digest),
        "147a4f49d4dd813671a32546b86bde145faeef8280f768e50503c8bfb6060526",
        "balance sheet certificate digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.is_bytes_digest),
        "a5997eea701966342620a2d1fd0c58e1baa537d0b137860669be983acdd133ba",
        "income statement canonical bytes digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.is_cert_digest),
        "eb5fc4303156cf45b73c8f5bd3503bb4c9b2ddbba934564386111f5ee2bfcade",
        "income statement certificate digest drifted on {}",
        std::env::consts::ARCH
    );
    assert_eq!(
        hex32(&book_run_1.bundle_digest),
        "23d163d185e5bcad82d2c17d4f615f2e0bec34173735e2673620a626e9afbc3e",
        "evidence bundle (.fab) digest drifted on {}",
        std::env::consts::ARCH
    );
}

/// Planted negative (`fa-9p1c`): a hash encoding that serializes lengths with
/// pointer-width or endian-dependent bytes diverges from the canonical
/// fixed-width LE encoding and is caught by the corpus digest check.
#[test]
fn planted_target_dependent_encoding_diverges_from_canonical_digest() {
    let items: [u64; 3] = [100, 200, 300];

    let mut canonical = Writer::new();
    canonical.u32(items.len() as u32);
    for &item in &items {
        canonical.u64(item);
    }
    let canonical_digest = blake3_domain(
        b"fa:test:encoding:v1",
        &canonical.finish().expect("canonical writer"),
    );

    // Simulate a target-width bug: encoding length as 8-byte usize vs 4-byte u32
    // or big-endian bytes instead of canonical fixed-width LE.
    let mut planted_usize_width = Vec::new();
    planted_usize_width.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for &item in &items {
        planted_usize_width.extend_from_slice(&item.to_le_bytes());
    }
    let planted_usize_digest = blake3_domain(b"fa:test:encoding:v1", &planted_usize_width);

    let mut planted_be = Vec::new();
    planted_be.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for &item in &items {
        planted_be.extend_from_slice(&item.to_be_bytes());
    }
    let planted_be_digest = blake3_domain(b"fa:test:encoding:v1", &planted_be);

    assert_ne!(
        canonical_digest, planted_usize_digest,
        "planted usize-width length encoding must not match canonical u32-prefixed digest"
    );
    assert_ne!(
        canonical_digest, planted_be_digest,
        "planted big-endian encoding must not match canonical little-endian digest"
    );
}
