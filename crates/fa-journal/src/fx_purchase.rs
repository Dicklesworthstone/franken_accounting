//! Foreign-currency purchase bases under ASC 830-20 (bead `fa-txgy.4`).
//!
//! Keeps the four bases of a foreign-currency inventory purchase strictly
//! separate, with every valuation citing its immutable [`FxRateDocument`]:
//! 1. **Customs basis** ([`derive_customs_basis`]): duty-bearing value in the
//!    book's functional unit at a declared official rate on a declared customs
//!    date, consumed exclusively by landed-cost / duty rules. Never posts or
//!    sets a book carrying value.
//! 2. **Prepayment** ([`plan_foreign_prepayment`]): advance consideration paid
//!    in foreign currency recorded as a non-monetary functional-currency asset
//!    at the payment date's `SpotClose` rate, paired through the conversion
//!    account so `verify_fx_conversions` independently recomputes it.
//! 3. **Purchase recognition** ([`plan_foreign_purchase_recognition`]):
//!    measures the prepaid part at the prepayment's historical rate (relieving
//!    the prepayment open item with zero FX gain/loss) and the unpaid payable
//!    part at the recognition date's `SpotClose` rate, landing the inventory
//!    lot in functional currency (non-monetary) and the open payable in foreign
//!    currency (monetary).
//! 4. **Settlement & period-end revaluation**: compose directly with the
//!    kernel's [`crate::carrying::prepare_fx_settlement`] (`SettlementCarryingBasis`
//!    → `FA-INV-01.realized-fx`) and [`crate::revaluation::prepare_fx_revaluation`]
//!    (`PeriodEndRevaluation` on open monetary payables only; lots are never revalued).

use fa_model::{EntryClass, EntryPayload, EntryRef, EvidenceRef, LegPayload, Oid, Settlement};
use fa_money::rate::ArithmeticBudget;
use fa_money::{Amount, RoundingLaw, Side, UnitKind, UnitRegistry};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::fx::{FxLawId, FxRateDocument, FxRatePurpose, value_proposal};
use crate::genesis::{BookSpec, unit_code};
use crate::refusal::{Refusal, code, exit};

fn fx_purchase_refusal(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        detail.into(),
        "plan §5.2, §6.4 / ASC 830-20 (separate customs, recognition, prepayment, settlement and revaluation FX bases)",
        "supply an FxRateDocument matching the book's base_unit and foreign currency with the required purpose and date",
    )
}

/// Pure customs valuation basis derived from a declared official rate on a
/// declared customs date.
///
/// Consumed exclusively by landed-cost / duty rules (`fa-canon::landed_cost`);
/// never used to set a book carrying value for inventory or payables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomsBasis {
    pub foreign_amount: Amount,
    pub customs_value: Amount,
    pub rate_document_oid: Oid,
    pub as_of: DateDay,
    pub rate_num: u128,
    pub rate_den: u128,
    pub rounding: RoundingLaw,
}

/// Derive the duty-bearing customs basis in `spec.base_unit` from a declared
/// official [`FxRateDocument`].
///
/// Refuses any book-unit mismatch, non-foreign amount, or non-positive invoice.
pub fn derive_customs_basis(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    foreign_invoice: Amount,
    customs_rate_doc: &FxRateDocument,
    spec: &BookSpec,
    units: &UnitRegistry,
) -> Result<CustomsBasis, Refusal> {
    if customs_rate_doc.base_unit != spec.base_unit {
        return Err(fx_purchase_refusal(format!(
            "customs rate document base_unit {} does not match book base_unit {}",
            unit_code(units, customs_rate_doc.base_unit),
            unit_code(units, spec.base_unit)
        )));
    }
    if foreign_invoice.unit == spec.base_unit {
        return Err(fx_purchase_refusal(
            "customs FX basis requires a foreign-currency invoice amount, not the book base_unit",
        ));
    }
    if foreign_invoice.unit != customs_rate_doc.quote_unit {
        return Err(fx_purchase_refusal(format!(
            "foreign invoice unit {} does not match customs rate quote_unit {}",
            unit_code(units, foreign_invoice.unit),
            unit_code(units, customs_rate_doc.quote_unit)
        )));
    }
    if foreign_invoice.mantissa <= 0 {
        return Err(fx_purchase_refusal(
            "foreign invoice amount for customs basis must be strictly positive",
        ));
    }
    if units
        .get(foreign_invoice.unit)
        .is_none_or(|u| !matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(fx_purchase_refusal(
            "customs FX basis requires a registered foreign currency unit",
        ));
    }

    let rate = customs_rate_doc.to_rate(budget)?;
    let customs_value = foreign_invoice
        .convert(
            budget,
            spec.base_unit,
            &rate,
            customs_rate_doc.rounding,
            units,
        )
        .map_err(|e| fx_purchase_refusal(e.to_string()))?;
    if customs_value.mantissa <= 0 {
        return Err(fx_purchase_refusal(
            "converted customs basis amount must be strictly positive",
        ));
    }
    let evidence = customs_rate_doc.evidence_ref(spec.book_id)?;
    Ok(CustomsBasis {
        foreign_amount: foreign_invoice,
        customs_value,
        rate_document_oid: evidence.document_oid,
        as_of: customs_rate_doc.as_of,
        rate_num: customs_rate_doc.rate_num,
        rate_den: customs_rate_doc.rate_den,
        rounding: customs_rate_doc.rounding,
    })
}

/// Request to record an advance payment (prepayment) on a foreign-currency purchase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignPrepaymentRequest {
    /// Non-monetary prepayment asset account carried in functional currency (`spec.base_unit`).
    pub prepayment_account: VId,
    /// Foreign-currency cash / wire clearing account credited for the foreign payment.
    pub foreign_cash_account: VId,
    /// Multi-currency FX conversion clearing account (nets to zero in base currency).
    pub conversion_account: VId,
    /// Foreign-currency amount prepaid.
    pub foreign_amount: Amount,
    /// Optional complete dimensions applied to every leg.
    pub dimensions: Vec<(u32, VId)>,
}

/// Planned prepayment entry together with its historical functional carrying value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedForeignPrepayment {
    pub proposal: EntryPayload,
    pub foreign_amount: Amount,
    pub historical_base: Amount,
    /// Zero-based leg ordinal of the `prepayment_account` functional debit open item.
    pub prepayment_leg_ordinal: u16,
    pub rate_evidence: EvidenceRef,
}

/// Plan an advance payment on a foreign-currency purchase at the payment date's
/// `SpotClose` rate.
///
/// The prepayment asset is recorded in `spec.base_unit` (non-monetary under ASC 830-20)
/// and paired through `conversion_account` with the foreign cash outflow so
/// `verify_fx_conversions` independently recomputes the historical base amount
/// from `prepay_rate_doc`.
pub fn plan_foreign_prepayment(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    mut template: EntryPayload,
    request: &ForeignPrepaymentRequest,
    prepay_rate_doc: &FxRateDocument,
    spec: &BookSpec,
    units: &UnitRegistry,
) -> Result<PlannedForeignPrepayment, Refusal> {
    validate_empty_original_template(&template, spec)?;
    validate_spot_rate_for_amount(
        request.foreign_amount,
        prepay_rate_doc,
        template.effective_date,
        spec,
        units,
        "prepayment",
    )?;
    if request.prepayment_account == request.conversion_account
        || request.foreign_cash_account == request.conversion_account
        || request.prepayment_account == request.foreign_cash_account
    {
        return Err(fx_purchase_refusal(
            "prepayment_account, foreign_cash_account, and conversion_account must be distinct",
        ));
    }

    let rate = prepay_rate_doc.to_rate(budget)?;
    let historical_base = request
        .foreign_amount
        .convert(
            budget,
            spec.base_unit,
            &rate,
            prepay_rate_doc.rounding,
            units,
        )
        .map_err(|e| fx_purchase_refusal(e.to_string()))?;
    if historical_base.mantissa <= 0 {
        return Err(fx_purchase_refusal(
            "converted prepayment base amount must be strictly positive",
        ));
    }

    let mut legs = vec![
        LegPayload::simple(Side::Debit, request.prepayment_account, historical_base),
        LegPayload::simple(Side::Credit, request.conversion_account, historical_base),
        LegPayload::simple(
            Side::Debit,
            request.conversion_account,
            request.foreign_amount,
        ),
        LegPayload::simple(
            Side::Credit,
            request.foreign_cash_account,
            request.foreign_amount,
        ),
    ];
    for leg in &mut legs {
        leg.dimension_set = request.dimensions.clone();
    }
    template.legs = legs;

    let proposal = value_proposal(
        budget,
        template,
        spec,
        units,
        FxLawId::SpotClose,
        std::slice::from_ref(prepay_rate_doc),
    )?;
    let rate_evidence = prepay_rate_doc.evidence_ref(spec.book_id)?;
    Ok(PlannedForeignPrepayment {
        proposal,
        foreign_amount: request.foreign_amount,
        historical_base,
        prepayment_leg_ordinal: 0,
        rate_evidence,
    })
}

/// Application of a previously recorded prepayment against a foreign-currency purchase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepaymentApplication {
    /// Committed prepayment entry whose functional debit open item is relieved.
    pub prepayment_entry: EntryRef,
    /// Leg ordinal of the functional prepayment debit on `prepayment_entry`.
    pub prepayment_ordinal: u16,
    /// Non-monetary prepayment asset account being relieved.
    pub prepayment_account: VId,
    /// Foreign-currency invoice amount covered by the prepayment.
    pub foreign_covered: Amount,
    /// Exact functional-currency carrying value recorded at the prepayment's historical rate.
    pub historical_base: Amount,
    /// Citation to the prepayment's immutable `Rate` document for provenance closure.
    pub prepayment_rate_evidence: EvidenceRef,
}

/// Request to recognize a foreign-currency inventory purchase (unpaid, partially
/// prepaid, or fully prepaid) under ASC 830-20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignPurchaseRecognitionRequest {
    /// Non-monetary inventory / lot asset account carried in functional currency (`spec.base_unit`).
    pub lot_account: VId,
    /// Monetary foreign-currency payable account (used when unpaid foreign portion > 0).
    pub payable_account: VId,
    /// Multi-currency FX conversion clearing account (used when unpaid foreign portion > 0).
    pub conversion_account: VId,
    /// Total foreign-currency purchase invoice amount.
    pub total_foreign_invoice: Amount,
    /// Optional prepayment applied at its historical rate.
    pub prepayment: Option<PrepaymentApplication>,
    /// Optional complete dimensions applied to every leg.
    pub dimensions: Vec<(u32, VId)>,
}

/// Planned foreign-currency purchase recognition entry with exact carrying breakdown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedForeignPurchase {
    pub proposal: EntryPayload,
    /// Total functional carrying value debited onto `lot_account`
    /// (`prepaid_base + unpaid_base`).
    pub lot_carrying_base: Amount,
    /// Portion measured at the prepayment's historical rate.
    pub prepaid_base: Amount,
    /// Unpaid foreign portion recognized as a monetary payable.
    pub unpaid_foreign: Amount,
    /// Functional carrying value of the monetary payable at recognition `SpotClose`.
    pub unpaid_base: Amount,
    /// Zero-based leg ordinal of the `payable_account` credit open item, if any.
    pub payable_leg_ordinal: Option<u16>,
}

/// Plan a foreign-currency purchase recognition entry.
///
/// - Any prepaid portion (`request.prepayment`) relieves `prepayment_account`
///   at its exact historical functional carrying value (`historical_base`) and
///   capitalizes that exact amount onto `lot_account`.
/// - Any remaining unpaid foreign portion (`total_foreign_invoice - foreign_covered`)
///   is measured at `recognition_rate_doc` (`SpotClose` on `template.effective_date`),
///   capitalizing `unpaid_base` onto `lot_account` and crediting `payable_account`
///   in foreign currency via `conversion_account`.
/// - Refuses any book-unit mismatch, overpayment exceeding the invoice, or
///   currency mismatch.
pub fn plan_foreign_purchase_recognition(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    mut template: EntryPayload,
    request: &ForeignPurchaseRecognitionRequest,
    recognition_rate_doc: Option<&FxRateDocument>,
    spec: &BookSpec,
    units: &UnitRegistry,
) -> Result<PlannedForeignPurchase, Refusal> {
    validate_empty_original_template(&template, spec)?;
    let foreign_unit = request.total_foreign_invoice.unit;
    if foreign_unit == spec.base_unit {
        return Err(fx_purchase_refusal(
            "foreign purchase recognition requires a foreign currency invoice, not the book base_unit",
        ));
    }
    if request.total_foreign_invoice.mantissa <= 0 {
        return Err(fx_purchase_refusal(
            "total_foreign_invoice must be strictly positive",
        ));
    }
    if units
        .get(foreign_unit)
        .is_none_or(|u| !matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(fx_purchase_refusal(
            "total_foreign_invoice unit must be a registered foreign currency",
        ));
    }
    if request.lot_account == request.payable_account
        || request.lot_account == request.conversion_account
        || request.payable_account == request.conversion_account
    {
        return Err(fx_purchase_refusal(
            "lot_account, payable_account, and conversion_account must be distinct",
        ));
    }

    let mut legs: Vec<LegPayload> = Vec::new();
    let (prepaid_foreign_mantissa, prepaid_base) = if let Some(prepay) = &request.prepayment {
        if prepay.foreign_covered.unit != foreign_unit {
            return Err(fx_purchase_refusal(format!(
                "prepayment foreign_covered unit {} differs from invoice unit {}",
                unit_code(units, prepay.foreign_covered.unit),
                unit_code(units, foreign_unit)
            )));
        }
        if prepay.foreign_covered.mantissa <= 0 {
            return Err(fx_purchase_refusal(
                "prepayment foreign_covered must be strictly positive",
            ));
        }
        if prepay.foreign_covered.mantissa > request.total_foreign_invoice.mantissa {
            return Err(fx_purchase_refusal(
                "prepayment foreign_covered cannot exceed total_foreign_invoice",
            ));
        }
        if prepay.historical_base.unit != spec.base_unit || prepay.historical_base.mantissa <= 0 {
            return Err(fx_purchase_refusal(format!(
                "prepayment historical_base must be strictly positive in book base_unit {}",
                unit_code(units, spec.base_unit)
            )));
        }
        if prepay.prepayment_account == request.lot_account
            || prepay.prepayment_account == request.payable_account
            || prepay.prepayment_account == request.conversion_account
        {
            return Err(fx_purchase_refusal(
                "prepayment_account must be distinct from lot, payable, and conversion accounts",
            ));
        }
        if prepay.prepayment_entry.vid == VId(0)
            || prepay.prepayment_entry.entry_digest == [0u8; 32]
        {
            return Err(fx_purchase_refusal(
                "prepayment_entry must cite a non-zero committed entry vid and entry_digest",
            ));
        }
        if prepay.prepayment_rate_evidence.role != crate::fx::RATE_EVIDENCE_ROLE
            || prepay.prepayment_rate_evidence.document_oid == Oid([0u8; 32])
        {
            return Err(fx_purchase_refusal(
                "prepayment_rate_evidence must cite a non-zero Rate document (role = Rate)",
            ));
        }
        if !template.evidence.contains(&prepay.prepayment_rate_evidence) {
            template.evidence.push(prepay.prepayment_rate_evidence);
        }
        (prepay.foreign_covered.mantissa, prepay.historical_base)
    } else {
        (0, Amount::zero(spec.base_unit))
    };

    let unpaid_mantissa = request
        .total_foreign_invoice
        .mantissa
        .checked_sub(prepaid_foreign_mantissa)
        .ok_or_else(|| fx_purchase_refusal("unpaid foreign invoice underflow"))?;
    let unpaid_foreign = Amount::new(foreign_unit, unpaid_mantissa);

    if unpaid_mantissa == 0 {
        if let Some(rate_doc) = recognition_rate_doc {
            if rate_doc.base_unit != spec.base_unit {
                return Err(fx_purchase_refusal(format!(
                    "recognition rate document base_unit {} does not match book base_unit {}",
                    unit_code(units, rate_doc.base_unit),
                    unit_code(units, spec.base_unit)
                )));
            }
            if rate_doc.quote_unit != foreign_unit {
                return Err(fx_purchase_refusal(format!(
                    "recognition rate document quote_unit {} does not match invoice unit {}",
                    unit_code(units, rate_doc.quote_unit),
                    unit_code(units, foreign_unit)
                )));
            }
        }
        let prepay = request
            .prepayment
            .as_ref()
            .expect("unpaid_mantissa == 0 requires prepayment");
        let lot_prepay =
            LegPayload::simple(Side::Debit, request.lot_account, prepay.historical_base);
        let mut relieve_prepay = LegPayload::simple(
            Side::Credit,
            prepay.prepayment_account,
            prepay.historical_base,
        );
        relieve_prepay.settles.push(Settlement {
            target: prepay.prepayment_entry,
            ordinal: prepay.prepayment_ordinal,
            amount: prepay.historical_base,
        });
        legs.push(lot_prepay);
        legs.push(relieve_prepay);
        for leg in &mut legs {
            leg.dimension_set = request.dimensions.clone();
        }
        template.evidence.sort();
        template.evidence.dedup();
        template.legs = legs;
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs)
            .map_err(|e| fx_purchase_refusal(e.to_string()))?;
        template
            .validate()
            .map_err(|e| fx_purchase_refusal(e.to_string()))?;
        return Ok(PlannedForeignPurchase {
            proposal: template,
            lot_carrying_base: prepaid_base,
            prepaid_base,
            unpaid_foreign,
            unpaid_base: Amount::zero(spec.base_unit),
            payable_leg_ordinal: None,
        });
    }

    let Some(rate_doc) = recognition_rate_doc else {
        return Err(fx_purchase_refusal(
            "recognition_rate_doc (SpotClose) is required for the unpaid foreign-currency purchase portion",
        ));
    };
    validate_spot_rate_for_amount(
        unpaid_foreign,
        rate_doc,
        template.effective_date,
        spec,
        units,
        "purchase recognition",
    )?;
    let rate = rate_doc.to_rate(budget)?;
    let unpaid_base = unpaid_foreign
        .convert(budget, spec.base_unit, &rate, rate_doc.rounding, units)
        .map_err(|e| fx_purchase_refusal(e.to_string()))?;
    if unpaid_base.mantissa <= 0 {
        return Err(fx_purchase_refusal(
            "converted unpaid purchase base amount must be strictly positive",
        ));
    }

    let lot_carrying_base = prepaid_base
        .checked_add(unpaid_base)
        .map_err(|e| fx_purchase_refusal(e.to_string()))?;

    // Emit a single consolidated functional carrying debit onto `lot_account`
    // (`prepaid_base + unpaid_base`) so the entry always carries one base-cost
    // leg per lot partition and composes cleanly with single-cost-leg lot schedules.
    legs.push(LegPayload::simple(
        Side::Debit,
        request.lot_account,
        lot_carrying_base,
    ));
    if let Some(prepay) = &request.prepayment {
        let mut relieve_prepay = LegPayload::simple(
            Side::Credit,
            prepay.prepayment_account,
            prepay.historical_base,
        );
        relieve_prepay.settles.push(Settlement {
            target: prepay.prepayment_entry,
            ordinal: prepay.prepayment_ordinal,
            amount: prepay.historical_base,
        });
        legs.push(relieve_prepay);
    }
    legs.push(LegPayload::simple(
        Side::Credit,
        request.conversion_account,
        unpaid_base,
    ));
    legs.push(LegPayload::simple(
        Side::Debit,
        request.conversion_account,
        unpaid_foreign,
    ));
    let payable_leg_ordinal = u16::try_from(legs.len())
        .map_err(|_| fx_purchase_refusal("payable leg ordinal exceeds u16"))?;
    legs.push(LegPayload::simple(
        Side::Credit,
        request.payable_account,
        unpaid_foreign,
    ));

    for leg in &mut legs {
        leg.dimension_set = request.dimensions.clone();
    }
    template.legs = legs;

    let proposal = value_proposal(
        budget,
        template,
        spec,
        units,
        FxLawId::SpotClose,
        std::slice::from_ref(rate_doc),
    )?;

    Ok(PlannedForeignPurchase {
        proposal,
        lot_carrying_base,
        prepaid_base,
        unpaid_foreign,
        unpaid_base,
        payable_leg_ordinal: Some(payable_leg_ordinal),
    })
}

fn validate_empty_original_template(
    template: &EntryPayload,
    spec: &BookSpec,
) -> Result<(), Refusal> {
    if template.book_id != spec.book_id
        || template.class != EntryClass::ORIGINAL
        || !template.legs.is_empty()
        || !template.unit_totals.is_empty()
        || template.base_totals.is_some()
        || template.control.is_some()
        || template.pending.is_some()
        || !template.supersession.is_empty()
        || !template.extensions.is_empty()
    {
        return Err(fx_purchase_refusal(
            "foreign-currency purchase helper requires an empty Original template matching book_id",
        ));
    }
    Ok(())
}

fn validate_spot_rate_for_amount(
    foreign_amount: Amount,
    rate_doc: &FxRateDocument,
    effective_date: DateDay,
    spec: &BookSpec,
    units: &UnitRegistry,
    context: &str,
) -> Result<(), Refusal> {
    if rate_doc.base_unit != spec.base_unit {
        return Err(fx_purchase_refusal(format!(
            "{context} rate document base_unit {} does not match book base_unit {}",
            unit_code(units, rate_doc.base_unit),
            unit_code(units, spec.base_unit)
        )));
    }
    if rate_doc.purpose != FxRatePurpose::SpotClose {
        return Err(fx_purchase_refusal(format!(
            "{context} requires an FxRateDocument with purpose = SpotClose (got `{}`)",
            rate_doc.purpose.as_str()
        )));
    }
    if rate_doc.as_of != effective_date {
        return Err(fx_purchase_refusal(format!(
            "{context} SpotClose rate document as_of {} does not match entry effective_date {}",
            rate_doc.as_of.render(),
            effective_date.render()
        )));
    }
    if foreign_amount.unit == spec.base_unit || foreign_amount.unit != rate_doc.quote_unit {
        return Err(fx_purchase_refusal(format!(
            "{context} foreign amount unit {} must match rate document quote_unit {} and differ from book base_unit {}",
            unit_code(units, foreign_amount.unit),
            unit_code(units, rate_doc.quote_unit),
            unit_code(units, spec.base_unit)
        )));
    }
    if foreign_amount.mantissa <= 0 {
        return Err(fx_purchase_refusal(format!(
            "{context} foreign amount must be strictly positive"
        )));
    }
    if units
        .get(foreign_amount.unit)
        .is_none_or(|u| !matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(fx_purchase_refusal(format!(
            "{context} requires a registered foreign currency unit"
        )));
    }
    Ok(())
}
