//! CLI surface for importer landed-cost and excise-at-entry Canon rules
//! (`fa-txgy.1`, `fa-txgy.3`, `fa-txgy.5`):
//! - `fa rule landed-cost --from-json <request.json|-> [--dry-run [--plan-out <new-file>] | --draft <name>]`
//!
//! Every rate, fee, taxability declaration, and credit entitlement is supplied
//! explicitly by the caller; FrankenAccounting holds no tariff or excise table
//! and infers no defaults.

use std::collections::BTreeMap;

use fa::Book;
use fa::disposal::capitalized_lot_acquisition_legs;
use fa::rule::{
    CANON_RULE, CombinedContainerDerivation, DerivedLeg, ExciseAtEntryDerivation,
    ExciseAtEntryInputs, ExciseAtEntryRule, ExciseAtEntryRuleSpec, ExciseCreditBasis,
    ExciseCreditEntitlement, ExciseCreditStatus, ExciseRate, ExciseTreatment,
    LandedCostAllocationSpec, LandedCostBacktestReport, LandedCostBasis,
    LandedCostComponentAllocation, LandedCostComponentInput, LandedCostComponentKind,
    LandedCostComponentSpec, LandedCostContainer, LandedCostDerivation, LandedCostInputs,
    LandedCostLot, LandedCostLotShare, LandedCostRule, LandedCostRuleSpec, LandedCostValueInput,
    LandedCostValueSpec, LandedCostVersionBacktest, LotExciseDeclaration, LotExciseOutcome,
    LotTaxability, backtest_container, backtest_container_with_inputs,
    evaluate_container_landed_cost_with_excise, evaluate_excise_at_entry, evaluate_landed_cost,
};
use fa_journal::refusal::{Refusal, exit};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, Id128, Oid, account_vid};
use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitKind, UnitRegistry};
use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, check_post_planning_options, emit_post_plan, hex, parse_json,
    plan_intent_into_draft, registered_unit_code, render_amount, usage,
};
use crate::fx::strict_object;
use crate::json::{Json, obj, s};

pub(super) const LANDED_COST: &str = "fa rule landed-cost --from-json <request.json|-> [--dry-run [--plan-out <new-file>] | --draft <name>]";

const GLOBAL_FLAGS: &[&str] = &[
    "--book", "--keys", "--as", "--via", "--format", "--token", "--grant",
];
const GLOBAL_SWITCHES: &[&str] = &["--json", "--help", "--version", "--no-color", "--yes"];

fn check_options(args: &Args) -> Result<(), Fail> {
    const ALLOWED_FLAGS: &[&str] = &["--from-json", "--draft", "--plan-out"];
    for (flag, values) in &args.flags {
        if !ALLOWED_FLAGS.contains(&flag.as_str()) && !GLOBAL_FLAGS.contains(&flag.as_str()) {
            return Err(usage(
                format!("{flag} is not used by rule landed-cost"),
                LANDED_COST,
            ));
        }
        if values.len() > 1 && flag != "--grant" {
            return Err(usage(
                format!("{flag} must be supplied only once"),
                LANDED_COST,
            ));
        }
    }
    for switch in &args.switches {
        if switch != "--dry-run" && !GLOBAL_SWITCHES.contains(&switch.as_str()) {
            return Err(usage(
                format!("{switch} is not used by rule landed-cost"),
                LANDED_COST,
            ));
        }
    }
    Ok(())
}

fn canon_refusal(message: impl Into<String>) -> Fail {
    Fail::Refusal(Refusal::new(
        CANON_RULE,
        exit::REFUSAL,
        message,
        "plan §10.2 / §6.2 (fa-txgy.1 / fa-txgy.3: declared-input landed-cost and excise rules; no inferred schedules)",
        "supply every declared component input, explicit lot taxability, and registered allocation/rounding law in exact integer/decimal form",
    ))
}

fn req_str<'a>(doc: &'a Json, field: &str, what: &str) -> Result<&'a str, Fail> {
    doc.get(field)
        .and_then(Json::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            usage(
                format!("{what}.{field} must be a non-empty string"),
                LANDED_COST,
            )
        })
}

fn req_u32(doc: &Json, field: &str, what: &str) -> Result<u32, Fail> {
    match doc.get(field) {
        Some(Json::Int(n)) => u32::try_from(*n).ok(),
        _ => None,
    }
    .ok_or_else(|| {
        usage(
            format!("{what}.{field} must be a non-negative u32 integer"),
            LANDED_COST,
        )
    })
}

fn req_u128(doc: &Json, field: &str, what: &str) -> Result<u128, Fail> {
    match doc.get(field) {
        Some(Json::Int(n)) => u128::try_from(*n).ok(),
        Some(Json::Str(text))
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            text.parse::<u128>().ok()
        }
        _ => None,
    }
    .ok_or_else(|| {
        usage(
            format!("{what}.{field} must be a non-negative integer (or decimal integer string)"),
            LANDED_COST,
        )
    })
}

fn parse_unit(
    doc: &Json,
    field: &str,
    what: &str,
    book: &Book,
    effective_date: DateDay,
) -> Result<UnitId, Fail> {
    let code = req_str(doc, field, what)?;
    crate::cli::resolve_unit_on(book, code, effective_date).ok_or_else(|| {
        usage(
            format!("{what}.{field}: unknown unit `{code}`"),
            LANDED_COST,
        )
    })
}

fn parse_rounding(doc: &Json, field: &str, what: &str) -> Result<RoundingLaw, Fail> {
    let name = req_str(doc, field, what)?;
    RoundingLaw::from_name(name).ok_or_else(|| {
        usage(
            format!("{what}.{field}: unknown rounding law `{name}`"),
            LANDED_COST,
        )
    })
}

fn parse_doc_oid(raw: &str, what: &str) -> Result<Oid, Fail> {
    let digits = raw.strip_prefix("D:").ok_or_else(|| {
        usage(
            format!("{what} must be a retained D:<64-hex> document reference"),
            LANDED_COST,
        )
    })?;
    if digits.len() != 64 || !digits.is_ascii() {
        return Err(usage(
            format!("{what} must be 64 hex characters after D:"),
            LANDED_COST,
        ));
    }
    let (chunks, rem) = digits.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || chunks.len() != 32 {
        return Err(usage(
            format!("{what} must be 64 hex characters after D:"),
            LANDED_COST,
        ));
    }
    let mut out = [0_u8; 32];
    for (pair, slot) in chunks.iter().zip(out.iter_mut()) {
        let pair_str = core::str::from_utf8(pair).map_err(|_| {
            usage(
                format!("{what} must be 64 hex characters after D:"),
                LANDED_COST,
            )
        })?;
        *slot = u8::from_str_radix(pair_str, 16).map_err(|_| {
            usage(
                format!("{what} must be 64 hex characters after D:"),
                LANDED_COST,
            )
        })?;
    }
    Ok(Oid(out))
}

fn parse_component_kind(name: &str, what: &str) -> Result<LandedCostComponentKind, Fail> {
    match name {
        "ocean_freight" => Ok(LandedCostComponentKind::OceanFreight),
        "insurance" => Ok(LandedCostComponentKind::Insurance),
        "duty" => Ok(LandedCostComponentKind::Duty),
        "customs_fees" => Ok(LandedCostComponentKind::CustomsFees),
        "brokerage" => Ok(LandedCostComponentKind::Brokerage),
        "drayage" => Ok(LandedCostComponentKind::Drayage),
        "warehousing" => Ok(LandedCostComponentKind::Warehousing),
        other => Err(usage(
            format!(
                "{what}: unknown component kind `{other}`; expected one of ocean_freight, insurance, duty, customs_fees, brokerage, drayage, warehousing"
            ),
            LANDED_COST,
        )),
    }
}

fn parse_basis(name: &str, what: &str) -> Result<LandedCostBasis, Fail> {
    match name {
        "quantity" => Ok(LandedCostBasis::Quantity),
        "weight" => Ok(LandedCostBasis::Weight),
        "value" => Ok(LandedCostBasis::Value),
        other => Err(usage(
            format!("{what}: unknown basis `{other}`; expected quantity, weight, or value"),
            LANDED_COST,
        )),
    }
}

fn parse_value_spec(doc: &Json, what: &str) -> Result<LandedCostValueSpec, Fail> {
    strict_object(doc, &["kind", "rounding"], what, LANDED_COST)?;
    match req_str(doc, "kind", what)? {
        "declared_amount" => {
            if doc
                .get("rounding")
                .is_some_and(|v| !matches!(v, Json::Null))
            {
                return Err(usage(
                    format!("{what}: declared_amount takes no rounding law"),
                    LANDED_COST,
                ));
            }
            Ok(LandedCostValueSpec::DeclaredAmount)
        }
        "declared_rate" => Ok(LandedCostValueSpec::DeclaredRate {
            rounding: parse_rounding(doc, "rounding", what)?,
        }),
        other => Err(usage(
            format!("{what}.kind `{other}` must be declared_amount or declared_rate"),
            LANDED_COST,
        )),
    }
}

fn reject_non_null(doc: &Json, field: &str, what: &str, why: &str) -> Result<(), Fail> {
    if doc.get(field).is_some_and(|v| !matches!(v, Json::Null)) {
        return Err(usage(format!("{what}: {why}"), LANDED_COST));
    }
    Ok(())
}

fn parse_allocation_spec(doc: &Json, what: &str) -> Result<LandedCostAllocationSpec, Fail> {
    strict_object(
        doc,
        &["law", "rounding", "recipient_lot"],
        what,
        LANDED_COST,
    )?;
    match req_str(doc, "law", what)? {
        "LargestRemainder" => {
            reject_non_null(
                doc,
                "rounding",
                what,
                "LargestRemainder takes no rounding law",
            )?;
            reject_non_null(
                doc,
                "recipient_lot",
                what,
                "LargestRemainder takes no recipient_lot",
            )?;
            Ok(LandedCostAllocationSpec::LargestRemainder)
        }
        "ProRataResidualToNamed" => Ok(LandedCostAllocationSpec::ProRataResidualToNamed {
            rounding: parse_rounding(doc, "rounding", what)?,
            recipient_lot: req_str(doc, "recipient_lot", what)?.to_string(),
        }),
        "EqualSplitResidualFirst" => {
            reject_non_null(
                doc,
                "rounding",
                what,
                "EqualSplitResidualFirst takes no rounding law",
            )?;
            reject_non_null(
                doc,
                "recipient_lot",
                what,
                "EqualSplitResidualFirst takes no recipient_lot",
            )?;
            Ok(LandedCostAllocationSpec::EqualSplitResidualFirst)
        }
        "ByUnitsThenValue" => {
            reject_non_null(
                doc,
                "rounding",
                what,
                "ByUnitsThenValue takes no rounding law",
            )?;
            reject_non_null(
                doc,
                "recipient_lot",
                what,
                "ByUnitsThenValue takes no recipient_lot",
            )?;
            Ok(LandedCostAllocationSpec::ByUnitsThenValue)
        }
        other => Err(usage(
            format!(
                "{what}.law `{other}` must be LargestRemainder, ProRataResidualToNamed, EqualSplitResidualFirst, or ByUnitsThenValue"
            ),
            LANDED_COST,
        )),
    }
}

fn parse_landed_cost_rule(
    doc: &Json,
    what: &str,
    book: &Book,
    effective_date: DateDay,
) -> Result<LandedCostRule, Fail> {
    strict_object(
        doc,
        &[
            "name",
            "version",
            "unit",
            "inventory_account",
            "lot_dimension",
            "components",
        ],
        what,
        LANDED_COST,
    )?;
    let name = req_str(doc, "name", what)?.to_string();
    let version = req_u32(doc, "version", what)?;
    let unit = parse_unit(doc, "unit", what, book, effective_date)?;
    let inventory_account = req_str(doc, "inventory_account", what)?.to_string();
    let lot_dimension = req_str(doc, "lot_dimension", what)?.to_string();
    let comps = doc
        .get("components")
        .and_then(Json::as_arr)
        .ok_or_else(|| usage(format!("{what}.components must be an array"), LANDED_COST))?;
    let mut components = Vec::with_capacity(comps.len());
    for (idx, comp) in comps.iter().enumerate() {
        let cwhat = format!("{what}.components[{idx}]");
        strict_object(
            comp,
            &[
                "name",
                "kind",
                "clearing_account",
                "value_spec",
                "basis",
                "allocation",
            ],
            &cwhat,
            LANDED_COST,
        )?;
        let value_doc = comp
            .get("value_spec")
            .ok_or_else(|| usage(format!("{cwhat}.value_spec is required"), LANDED_COST))?;
        let alloc_doc = comp
            .get("allocation")
            .ok_or_else(|| usage(format!("{cwhat}.allocation is required"), LANDED_COST))?;
        components.push(LandedCostComponentSpec {
            name: req_str(comp, "name", &cwhat)?.to_string(),
            kind: parse_component_kind(req_str(comp, "kind", &cwhat)?, &cwhat)?,
            clearing_account: req_str(comp, "clearing_account", &cwhat)?.to_string(),
            value_spec: parse_value_spec(value_doc, &format!("{cwhat}.value_spec"))?,
            basis: parse_basis(req_str(comp, "basis", &cwhat)?, &cwhat)?,
            allocation: parse_allocation_spec(alloc_doc, &format!("{cwhat}.allocation"))?,
        });
    }
    let compiled = LandedCostRule::compile(LandedCostRuleSpec {
        name,
        version,
        unit,
        inventory_account,
        lot_dimension,
        components,
    })
    .map_err(|error| canon_refusal(error.to_string()))?;
    LandedCostRule::decode(compiled.canonical_bytes())
        .map_err(|error| Fail::Internal(format!("landed-cost rule round-trip: {error}")))
}

fn parse_container(doc: &Json, book: &Book) -> Result<LandedCostContainer, Fail> {
    strict_object(
        doc,
        &["container_id", "effective_date", "lots"],
        "container",
        LANDED_COST,
    )?;
    let container_id = req_str(doc, "container_id", "container")?.to_string();
    let effective_date = DateDay::parse(req_str(doc, "effective_date", "container")?)
        .map_err(|error| usage(format!("container.effective_date: {error}"), LANDED_COST))?;
    let raw_lots = doc
        .get("lots")
        .and_then(Json::as_arr)
        .ok_or_else(|| usage("container.lots must be an array", LANDED_COST))?;
    let mut lots = Vec::with_capacity(raw_lots.len());
    for (idx, item) in raw_lots.iter().enumerate() {
        let lwhat = format!("container.lots[{idx}]");
        strict_object(
            item,
            &[
                "lot_code",
                "inventory_account",
                "quantity",
                "weight",
                "fob_value",
            ],
            &lwhat,
            LANDED_COST,
        )?;
        let inventory_account = match item.get("inventory_account") {
            None | Some(Json::Null) => None,
            Some(Json::Str(code)) if !code.is_empty() => Some(code.clone()),
            _ => {
                return Err(usage(
                    format!("{lwhat}.inventory_account must be null or a non-empty account code"),
                    LANDED_COST,
                ));
            }
        };
        let fob_value = fa_journal::parse_amount_on(
            &book.context().units,
            book.unit_cutovers(),
            req_str(item, "fob_value", &lwhat)?,
            effective_date,
        )
        .map_err(|error| usage(format!("{lwhat}.fob_value: {error}"), LANDED_COST))?;
        lots.push(LandedCostLot {
            lot_code: req_str(item, "lot_code", &lwhat)?.to_string(),
            inventory_account,
            quantity: req_u128(item, "quantity", &lwhat)?,
            weight: req_u128(item, "weight", &lwhat)?,
            fob_value,
        });
    }
    Ok(LandedCostContainer {
        container_id,
        effective_date,
        lots,
    })
}

fn parse_landed_cost_inputs(
    doc: &Json,
    what: &str,
    book: &Book,
    effective_date: DateDay,
) -> Result<LandedCostInputs, Fail> {
    let items = doc
        .as_arr()
        .ok_or_else(|| usage(format!("{what} must be an array"), LANDED_COST))?;
    let mut inputs = LandedCostInputs::new();
    for (idx, item) in items.iter().enumerate() {
        let iwhat = format!("{what}[{idx}]");
        strict_object(
            item,
            &[
                "component",
                "source_document",
                "amount",
                "rate_num",
                "rate_den",
                "basis_amount",
            ],
            &iwhat,
            LANDED_COST,
        )?;
        let component = req_str(item, "component", &iwhat)?;
        if inputs.get(component).is_some() {
            return Err(usage(
                format!("{iwhat}: duplicate input for component `{component}`"),
                LANDED_COST,
            ));
        }
        let source_document = parse_doc_oid(
            req_str(item, "source_document", &iwhat)?,
            &format!("{iwhat}.source_document"),
        )?;
        let has_amount = item.get("amount").is_some_and(|v| !matches!(v, Json::Null));
        let has_rate = item
            .get("rate_num")
            .is_some_and(|v| !matches!(v, Json::Null))
            || item
                .get("rate_den")
                .is_some_and(|v| !matches!(v, Json::Null))
            || item
                .get("basis_amount")
                .is_some_and(|v| !matches!(v, Json::Null));
        match (has_amount, has_rate) {
            (true, false) => {
                let amount = fa_journal::parse_amount_on(
                    &book.context().units,
                    book.unit_cutovers(),
                    req_str(item, "amount", &iwhat)?,
                    effective_date,
                )
                .map_err(|error| usage(format!("{iwhat}.amount: {error}"), LANDED_COST))?;
                let parsed = LandedCostComponentInput {
                    source_document,
                    value: LandedCostValueInput::Amount(amount),
                };
                if let LandedCostValueInput::Amount(amt) = parsed.value {
                    inputs.insert_amount(component, parsed.source_document, amt);
                }
            }
            (false, true) => {
                let num = req_u128(item, "rate_num", &iwhat)?;
                let den = req_u128(item, "rate_den", &iwhat)?;
                let basis_amount = fa_journal::parse_amount_on(
                    &book.context().units,
                    book.unit_cutovers(),
                    req_str(item, "basis_amount", &iwhat)?,
                    effective_date,
                )
                .map_err(|error| usage(format!("{iwhat}.basis_amount: {error}"), LANDED_COST))?;
                let parsed = LandedCostComponentInput {
                    source_document,
                    value: LandedCostValueInput::Rate {
                        num,
                        den,
                        basis_amount,
                    },
                };
                if let LandedCostValueInput::Rate {
                    num,
                    den,
                    basis_amount,
                } = parsed.value
                {
                    inputs.insert_rate(component, parsed.source_document, num, den, basis_amount);
                }
            }
            _ => {
                return Err(usage(
                    format!(
                        "{iwhat}: supply either `amount` OR (`rate_num`, `rate_den`, `basis_amount`)"
                    ),
                    LANDED_COST,
                ));
            }
        }
    }
    Ok(inputs)
}

fn parse_excise_rule(
    doc: &Json,
    what: &str,
    book: &Book,
    effective_date: DateDay,
) -> Result<ExciseAtEntryRule, Fail> {
    strict_object(
        doc,
        &[
            "name",
            "version",
            "unit",
            "inventory_account",
            "lot_dimension",
            "liability_account",
            "credit_receivable_account",
            "treatment",
            "expense_account",
            "rounding",
        ],
        what,
        LANDED_COST,
    )?;
    let treatment = match req_str(doc, "treatment", what)? {
        "capitalize" | "capitalize_to_lot" => {
            if doc
                .get("expense_account")
                .is_some_and(|v| !matches!(v, Json::Null))
            {
                return Err(usage(
                    format!("{what}: capitalize treatment takes no expense_account"),
                    LANDED_COST,
                ));
            }
            ExciseTreatment::CapitalizeToLot
        }
        "expense" => ExciseTreatment::Expense {
            expense_account: req_str(doc, "expense_account", what)?.to_string(),
        },
        other => {
            return Err(usage(
                format!("{what}.treatment `{other}` must be capitalize or expense"),
                LANDED_COST,
            ));
        }
    };
    let compiled = ExciseAtEntryRule::compile(ExciseAtEntryRuleSpec {
        name: req_str(doc, "name", what)?.to_string(),
        version: req_u32(doc, "version", what)?,
        unit: parse_unit(doc, "unit", what, book, effective_date)?,
        inventory_account: req_str(doc, "inventory_account", what)?.to_string(),
        lot_dimension: req_str(doc, "lot_dimension", what)?.to_string(),
        liability_account: req_str(doc, "liability_account", what)?.to_string(),
        credit_receivable_account: req_str(doc, "credit_receivable_account", what)?.to_string(),
        treatment,
        rounding: parse_rounding(doc, "rounding", what)?,
    })
    .map_err(|error| canon_refusal(error.to_string()))?;
    ExciseAtEntryRule::decode(compiled.canonical_bytes())
        .map_err(|error| Fail::Internal(format!("excise rule round-trip: {error}")))
}

fn parse_excise_inputs(
    doc: &Json,
    what: &str,
    book: &Book,
    effective_date: DateDay,
) -> Result<ExciseAtEntryInputs, Fail> {
    let items = doc
        .as_arr()
        .ok_or_else(|| usage(format!("{what} must be an array"), LANDED_COST))?;
    let mut inputs = ExciseAtEntryInputs::new();
    for (idx, item) in items.iter().enumerate() {
        let iwhat = format!("{what}[{idx}]");
        strict_object(
            item,
            &["lot_code", "taxability", "entitlement"],
            &iwhat,
            LANDED_COST,
        )?;
        let lot_code = req_str(item, "lot_code", &iwhat)?;
        if inputs.get(lot_code).is_some() {
            return Err(usage(
                format!("{iwhat}: duplicate excise declaration for lot `{lot_code}`"),
                LANDED_COST,
            ));
        }
        let taxability = match item.get("taxability") {
            None | Some(Json::Null) => None,
            Some(tdoc) => {
                let twhat = format!("{iwhat}.taxability");
                strict_object(
                    tdoc,
                    &[
                        "kind",
                        "rate_num",
                        "rate_den",
                        "volume_basis",
                        "source_document",
                        "declaration_note",
                    ],
                    &twhat,
                    LANDED_COST,
                )?;
                let source_document = parse_doc_oid(
                    req_str(tdoc, "source_document", &twhat)?,
                    &format!("{twhat}.source_document"),
                )?;
                match req_str(tdoc, "kind", &twhat)? {
                    "taxable" => {
                        reject_non_null(
                            tdoc,
                            "declaration_note",
                            &twhat,
                            "taxable takes no declaration_note",
                        )?;
                        Some(LotTaxability::Taxable {
                            rate: ExciseRate::new(
                                req_u128(tdoc, "rate_num", &twhat)?,
                                req_u128(tdoc, "rate_den", &twhat)?,
                            ),
                            volume_basis: req_u128(tdoc, "volume_basis", &twhat)?,
                            source_document,
                        })
                    }
                    "explicit_zero_rate" => {
                        reject_non_null(
                            tdoc,
                            "rate_num",
                            &twhat,
                            "explicit_zero_rate takes no rate_num",
                        )?;
                        reject_non_null(
                            tdoc,
                            "rate_den",
                            &twhat,
                            "explicit_zero_rate takes no rate_den",
                        )?;
                        reject_non_null(
                            tdoc,
                            "volume_basis",
                            &twhat,
                            "explicit_zero_rate takes no volume_basis",
                        )?;
                        Some(LotTaxability::ExplicitZeroRate {
                            source_document,
                            declaration_note: req_str(tdoc, "declaration_note", &twhat)?
                                .to_string(),
                        })
                    }
                    other => {
                        return Err(usage(
                            format!("{twhat}.kind `{other}` must be taxable or explicit_zero_rate"),
                            LANDED_COST,
                        ));
                    }
                }
            }
        };
        let entitlement = match item.get("entitlement") {
            None | Some(Json::Null) => None,
            Some(edoc) => {
                let ewhat = format!("{iwhat}.entitlement");
                strict_object(
                    edoc,
                    &[
                        "entitlement_document",
                        "eligible_quantity",
                        "amount",
                        "rate_num",
                        "rate_den",
                    ],
                    &ewhat,
                    LANDED_COST,
                )?;
                let entitlement_document = parse_doc_oid(
                    req_str(edoc, "entitlement_document", &ewhat)?,
                    &format!("{ewhat}.entitlement_document"),
                )?;
                let eligible_quantity = req_u128(edoc, "eligible_quantity", &ewhat)?;
                let has_amount = edoc.get("amount").is_some_and(|v| !matches!(v, Json::Null));
                let has_rate = edoc
                    .get("rate_num")
                    .is_some_and(|v| !matches!(v, Json::Null))
                    || edoc
                        .get("rate_den")
                        .is_some_and(|v| !matches!(v, Json::Null));
                let credit = match (has_amount, has_rate) {
                    (true, false) => ExciseCreditBasis::Amount(
                        fa_journal::parse_amount_on(
                            &book.context().units,
                            book.unit_cutovers(),
                            req_str(edoc, "amount", &ewhat)?,
                            effective_date,
                        )
                        .map_err(|error| usage(format!("{ewhat}.amount: {error}"), LANDED_COST))?,
                    ),
                    (false, true) => ExciseCreditBasis::Rate(ExciseRate::new(
                        req_u128(edoc, "rate_num", &ewhat)?,
                        req_u128(edoc, "rate_den", &ewhat)?,
                    )),
                    _ => {
                        return Err(usage(
                            format!("{ewhat}: supply either `amount` OR (`rate_num`, `rate_den`)"),
                            LANDED_COST,
                        ));
                    }
                };
                Some(ExciseCreditEntitlement {
                    entitlement_document,
                    eligible_quantity,
                    credit,
                })
            }
        };
        inputs.insert_declaration(
            lot_code,
            LotExciseDeclaration {
                taxability,
                entitlement,
            },
        );
    }
    Ok(inputs)
}

fn render_derived_legs(legs: &[DerivedLeg], units: &UnitRegistry) -> Result<Json, Fail> {
    let mut out = Vec::with_capacity(legs.len());
    for leg in legs {
        let side = match leg.side {
            Side::Debit => "debit",
            Side::Credit => "credit",
        };
        let unit = registered_unit_code(leg.amount.unit, units)?;
        let amount = render_amount(leg.amount, units)?;
        let dims: Vec<Json> = leg
            .dims
            .iter()
            .map(|(k, v)| obj(vec![("dimension", s(k)), ("value", s(v))]))
            .collect();
        out.push(obj(vec![
            ("side", s(side)),
            ("account", s(&leg.account)),
            ("unit", s(&unit)),
            ("amount", s(&amount)),
            ("dims", Json::Arr(dims)),
        ]));
    }
    Ok(Json::Arr(out))
}

fn render_lot_shares(shares: &[LandedCostLotShare], units: &UnitRegistry) -> Result<Json, Fail> {
    let mut out = Vec::with_capacity(shares.len());
    for share in shares {
        out.push(obj(vec![
            ("lot_code", s(&share.lot_code)),
            ("account", s(&share.account)),
            ("amount", s(render_amount(share.amount, units)?)),
        ]));
    }
    Ok(Json::Arr(out))
}

fn render_component_allocations(
    components: &[LandedCostComponentAllocation],
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let mut out = Vec::with_capacity(components.len());
    for comp in components {
        out.push(obj(vec![
            ("component_name", s(&comp.component_name)),
            ("kind", s(comp.kind.code())),
            ("source_document", s(hex(&comp.source_document.0))),
            ("clearing_account", s(&comp.clearing_account)),
            (
                "source_amount",
                s(render_amount(comp.source_amount, units)?),
            ),
            ("basis", s(comp.basis.code())),
            ("allocation_law", s(comp.allocation_law.name())),
            ("lot_shares", render_lot_shares(&comp.lot_shares, units)?),
        ]));
    }
    Ok(Json::Arr(out))
}

fn render_lot_totals(
    totals: &BTreeMap<String, Amount>,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let mut out = Vec::with_capacity(totals.len());
    for (lot, amount) in totals {
        out.push(obj(vec![
            ("lot_code", s(lot)),
            ("amount", s(render_amount(*amount, units)?)),
        ]));
    }
    Ok(Json::Arr(out))
}

fn render_landed_cost_derivation(
    derivation: &LandedCostDerivation,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        ("rule_version_oid", s(hex(&derivation.rule_version_oid))),
        ("inputs_digest", s(hex(&derivation.inputs_digest))),
        ("unit", s(registered_unit_code(derivation.unit, units)?)),
        (
            "total_capitalized",
            s(render_amount(derivation.total_capitalized, units)?),
        ),
        (
            "components",
            render_component_allocations(&derivation.components, units)?,
        ),
        (
            "lot_totals",
            render_lot_totals(&derivation.lot_totals, units)?,
        ),
        ("legs", render_derived_legs(&derivation.legs, units)?),
    ]))
}

fn render_excise_lot_outcome(
    outcome: &LotExciseOutcome,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let (credit_status, entitlement_doc, eligible_quantity) = match &outcome.credit_status {
        ExciseCreditStatus::NoDeclaredEntitlementRecord => {
            ("no_declared_entitlement_record", Json::Null, Json::Null)
        }
        ExciseCreditStatus::Recognized {
            entitlement_document,
            eligible_quantity,
            ..
        } => (
            "recognized",
            s(hex(&entitlement_document.0)),
            s(eligible_quantity.to_string()),
        ),
    };
    Ok(obj(vec![
        ("lot_code", s(&outcome.lot_code)),
        ("cost_account", s(&outcome.cost_account)),
        ("is_taxable", Json::Bool(outcome.is_taxable)),
        ("source_document", s(hex(&outcome.source_document.0))),
        ("volume_basis", s(outcome.volume_basis.to_string())),
        (
            "gross_excise",
            s(render_amount(outcome.gross_excise, units)?),
        ),
        (
            "capitalized_amount",
            s(render_amount(outcome.capitalized_amount, units)?),
        ),
        (
            "expensed_amount",
            s(render_amount(outcome.expensed_amount, units)?),
        ),
        (
            "credit_receivable",
            s(render_amount(outcome.credit_receivable, units)?),
        ),
        ("credit_status", s(credit_status)),
        ("entitlement_document", entitlement_doc),
        ("eligible_quantity", eligible_quantity),
    ]))
}

fn render_excise_derivation(
    derivation: &ExciseAtEntryDerivation,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    let mut lots = Vec::with_capacity(derivation.lots.len());
    for outcome in &derivation.lots {
        lots.push(render_excise_lot_outcome(outcome, units)?);
    }
    Ok(obj(vec![
        ("rule_version_oid", s(hex(&derivation.rule_version_oid))),
        ("inputs_digest", s(hex(&derivation.inputs_digest))),
        ("unit", s(registered_unit_code(derivation.unit, units)?)),
        (
            "total_gross_excise",
            s(render_amount(derivation.total_gross_excise, units)?),
        ),
        (
            "total_capitalized",
            s(render_amount(derivation.total_capitalized, units)?),
        ),
        (
            "total_expensed",
            s(render_amount(derivation.total_expensed, units)?),
        ),
        (
            "total_credit_receivable",
            s(render_amount(derivation.total_credit_receivable, units)?),
        ),
        ("lots", Json::Arr(lots)),
        (
            "lot_capitalized_totals",
            render_lot_totals(&derivation.lot_capitalized_totals, units)?,
        ),
        ("legs", render_derived_legs(&derivation.legs, units)?),
    ]))
}

fn render_backtest_version(
    run: &LandedCostVersionBacktest,
    units: &UnitRegistry,
) -> Result<Json, Fail> {
    Ok(obj(vec![
        ("rule_name", s(&run.rule_name)),
        ("rule_version", Json::Int(i128::from(run.rule_version))),
        ("rule_version_oid", s(hex(&run.rule_version_oid))),
        (
            "total_capitalized",
            s(render_amount(run.derivation.total_capitalized, units)?),
        ),
        (
            "lot_totals",
            render_lot_totals(&run.derivation.lot_totals, units)?,
        ),
        (
            "delta_vs_baseline",
            render_lot_totals(&run.delta_vs_baseline, units)?,
        ),
    ]))
}

struct EvaluatedDerivations<'a> {
    landed: Option<&'a LandedCostDerivation>,
    excise: Option<&'a ExciseAtEntryDerivation>,
    combined: Option<&'a CombinedContainerDerivation>,
    landed_rule: Option<&'a LandedCostRule>,
    excise_rule: Option<&'a ExciseAtEntryRule>,
}

fn build_capitalized_proposal(
    book: &mut Book,
    args: &Args,
    principal: fgdb_types::VId,
    container: &LandedCostContainer,
    cap_doc: &Json,
    derivations: &EvaluatedDerivations<'_>,
) -> Result<EntryPayload, Fail> {
    strict_object(
        cap_doc,
        &[
            "lot_code",
            "inventory_account",
            "quantity_offset_account",
            "quantity",
            "purchase_cost_account",
            "purchase_cost",
            "date",
            "key",
            "description",
            "evidence",
            "entity",
            "dimensions",
        ],
        "capitalize",
        LANDED_COST,
    )?;
    let lot_code = req_str(cap_doc, "lot_code", "capitalize")?;
    let lot = container
        .lots
        .iter()
        .find(|lot| lot.lot_code == lot_code)
        .ok_or_else(|| {
            usage(
                format!("capitalize.lot_code `{lot_code}` is not present in container.lots"),
                LANDED_COST,
            )
        })?;
    let cap_inventory_code = req_str(cap_doc, "inventory_account", "capitalize")?;
    if let Some(lrule) = derivations.landed_rule {
        let expected = lot
            .inventory_account
            .as_deref()
            .unwrap_or(lrule.spec().inventory_account.as_str());
        if cap_inventory_code != expected {
            return Err(usage(
                format!(
                    "capitalize.inventory_account `{cap_inventory_code}` does not match lot `{lot_code}` effective inventory account `{expected}`"
                ),
                LANDED_COST,
            ));
        }
    }
    if let Some(erule) = derivations.excise_rule
        && matches!(erule.spec().treatment, ExciseTreatment::CapitalizeToLot)
    {
        let expected = lot
            .inventory_account
            .as_deref()
            .unwrap_or(erule.spec().inventory_account.as_str());
        if cap_inventory_code != expected {
            return Err(usage(
                format!(
                    "capitalize.inventory_account `{cap_inventory_code}` does not match lot `{lot_code}` effective excise inventory account `{expected}`"
                ),
                LANDED_COST,
            ));
        }
    }
    let effective_date = match cap_doc.get("date") {
        None | Some(Json::Null) => container.effective_date,
        Some(Json::Str(text)) if !text.is_empty() => DateDay::parse(text)
            .map_err(|error| usage(format!("capitalize.date: {error}"), LANDED_COST))?,
        _ => {
            return Err(usage("capitalize.date must be YYYY-MM-DD", LANDED_COST));
        }
    };
    let book_id = book.context().book_id;
    let inventory_account = account_vid(book_id, cap_inventory_code);
    let quantity_offset_account = account_vid(
        book_id,
        req_str(cap_doc, "quantity_offset_account", "capitalize")?,
    );
    let quantity = fa_journal::parse_amount_on(
        &book.context().units,
        book.unit_cutovers(),
        req_str(cap_doc, "quantity", "capitalize")?,
        effective_date,
    )
    .map_err(|error| usage(format!("capitalize.quantity: {error}"), LANDED_COST))?;
    if quantity.mantissa <= 0
        || book.context().units.get(quantity.unit).is_none_or(|unit| {
            matches!(unit.kind, UnitKind::Currency { .. }) || unit.allows_single_sided()
        })
    {
        return Err(usage(
            "capitalize.quantity must be strictly positive in a registered balanced noncurrency unit",
            LANDED_COST,
        ));
    }
    let purchase_cost_account = account_vid(
        book_id,
        req_str(cap_doc, "purchase_cost_account", "capitalize")?,
    );
    let purchase_cost = fa_journal::parse_amount_on(
        &book.context().units,
        book.unit_cutovers(),
        req_str(cap_doc, "purchase_cost", "capitalize")?,
        effective_date,
    )
    .map_err(|error| usage(format!("capitalize.purchase_cost: {error}"), LANDED_COST))?;
    let derived_unit = derivations
        .combined
        .map(|c| c.unit)
        .or_else(|| derivations.landed.map(|l| l.unit))
        .or_else(|| derivations.excise.map(|e| e.unit));
    if let Some(expected_unit) = derived_unit
        && purchase_cost.unit != expected_unit
    {
        let got = registered_unit_code(purchase_cost.unit, &book.context().units)?;
        let want = registered_unit_code(expected_unit, &book.context().units)?;
        return Err(usage(
            format!(
                "capitalize.purchase_cost unit `{got}` does not match the landed-cost/excise rule currency `{want}`"
            ),
            LANDED_COST,
        ));
    }
    let key = req_str(cap_doc, "key", "capitalize")?;
    let description = req_str(cap_doc, "description", "capitalize")?;
    let evidence = crate::document::parse_evidence(cap_doc, args, book)?;
    let dimensions = crate::dimension::intent_dimensions(cap_doc, "capitalize", book_id)?;

    // Gather exact derived component + excise capitalized credits for this lot.
    let mut credits: Vec<(fgdb_types::VId, Amount)> = Vec::new();
    let landed_source = derivations
        .combined
        .map(|c| &c.landed_cost)
        .or(derivations.landed);
    if let Some(landed) = landed_source {
        for comp in &landed.components {
            if let Some(share) = comp
                .lot_shares
                .iter()
                .find(|share| share.lot_code == lot_code)
                && share.amount.mantissa > 0
            {
                credits.push((account_vid(book_id, &comp.clearing_account), share.amount));
            }
        }
    }
    let excise_source = derivations
        .combined
        .map(|c| &c.excise)
        .or(derivations.excise);
    let mut extra_excise_legs: Vec<(Side, fgdb_types::VId, Amount)> = Vec::new();
    if let (Some(excise), Some(erule)) = (excise_source, derivations.excise_rule) {
        let liability_account = account_vid(book_id, &erule.spec().liability_account);
        if liability_account == inventory_account {
            return Err(usage(
                "capitalize.inventory_account collides with excise.rule.liability_account",
                LANDED_COST,
            ));
        }
        if liability_account == quantity_offset_account {
            return Err(usage(
                "capitalize.quantity_offset_account collides with excise.rule.liability_account",
                LANDED_COST,
            ));
        }
        let outcome = excise.lots.iter().find(|o| o.lot_code == lot_code);
        match &excise.treatment {
            ExciseTreatment::CapitalizeToLot => {
                if let Some(excise_cap) = excise.lot_capitalized_totals.get(lot_code)
                    && excise_cap.mantissa > 0
                {
                    credits.push((liability_account, *excise_cap));
                }
                if let Some(outcome) = outcome
                    && outcome.credit_receivable.mantissa > 0
                {
                    let credit_account =
                        account_vid(book_id, &erule.spec().credit_receivable_account);
                    if credit_account == inventory_account {
                        return Err(usage(
                            "capitalize.inventory_account collides with excise.rule.credit_receivable_account",
                            LANDED_COST,
                        ));
                    }
                    if credit_account == quantity_offset_account {
                        return Err(usage(
                            "capitalize.quantity_offset_account collides with excise.rule.credit_receivable_account",
                            LANDED_COST,
                        ));
                    }
                    if credit_account == liability_account {
                        return Err(usage(
                            "excise.rule.credit_receivable_account collides with excise.rule.liability_account",
                            LANDED_COST,
                        ));
                    }
                    extra_excise_legs.push((
                        Side::Debit,
                        credit_account,
                        outcome.credit_receivable,
                    ));
                    extra_excise_legs.push((
                        Side::Credit,
                        liability_account,
                        outcome.credit_receivable,
                    ));
                }
            }
            ExciseTreatment::Expense { expense_account } => {
                let expense_account_vid = account_vid(book_id, expense_account);
                if expense_account_vid == inventory_account {
                    return Err(usage(
                        "capitalize.inventory_account collides with excise.rule.expense_account",
                        LANDED_COST,
                    ));
                }
                if expense_account_vid == quantity_offset_account {
                    return Err(usage(
                        "capitalize.quantity_offset_account collides with excise.rule.expense_account",
                        LANDED_COST,
                    ));
                }
                if expense_account_vid == liability_account {
                    return Err(usage(
                        "excise.rule.expense_account collides with excise.rule.liability_account",
                        LANDED_COST,
                    ));
                }
                if let Some(outcome) = outcome
                    && outcome.gross_excise.mantissa > 0
                {
                    if outcome.expensed_amount.mantissa > 0 {
                        extra_excise_legs.push((
                            Side::Debit,
                            expense_account_vid,
                            outcome.expensed_amount,
                        ));
                    }
                    if outcome.credit_receivable.mantissa > 0 {
                        let credit_account =
                            account_vid(book_id, &erule.spec().credit_receivable_account);
                        if credit_account == inventory_account {
                            return Err(usage(
                                "capitalize.inventory_account collides with excise.rule.credit_receivable_account",
                                LANDED_COST,
                            ));
                        }
                        if credit_account == quantity_offset_account {
                            return Err(usage(
                                "capitalize.quantity_offset_account collides with excise.rule.credit_receivable_account",
                                LANDED_COST,
                            ));
                        }
                        if credit_account == liability_account {
                            return Err(usage(
                                "excise.rule.credit_receivable_account collides with excise.rule.liability_account",
                                LANDED_COST,
                            ));
                        }
                        if credit_account == expense_account_vid {
                            return Err(usage(
                                "excise.rule.credit_receivable_account collides with excise.rule.expense_account",
                                LANDED_COST,
                            ));
                        }
                        extra_excise_legs.push((
                            Side::Debit,
                            credit_account,
                            outcome.credit_receivable,
                        ));
                    }
                    extra_excise_legs.push((Side::Credit, liability_account, outcome.gross_excise));
                }
            }
        }
    }

    let mut legs = capitalized_lot_acquisition_legs(
        inventory_account,
        quantity_offset_account,
        quantity,
        purchase_cost_account,
        purchase_cost,
        &credits,
        &dimensions,
    )?;
    for (side, account, amount) in extra_excise_legs {
        let mut leg = fa_model::LegPayload::simple(side, account, amount);
        leg.dimension_set = dimensions.clone();
        legs.push(leg);
    }

    let unit_totals = EntryPayload::fold_unit_totals(&legs)
        .map_err(|error| Fail::Internal(format!("capitalized lot unit totals: {error}")))?;

    Ok(EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date,
        document_date: None,
        description: book.seal_text(description)?,
        effective_period: None,
        unit_totals,
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(fa_model::domain_digest(
                b"fa:intent:v1",
                &[&book_id.0, &principal.0.to_le_bytes(), key.as_bytes()],
            )),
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
    })
}

pub(super) fn run(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_options(args)?;
    if args.positional.len() != 2 {
        return Err(usage(
            "rule landed-cost takes no extra positionals; supply --from-json <file|->",
            LANDED_COST,
        ));
    }
    check_post_planning_options(args)?;
    let draft = args.flag("--draft");
    if let Some(name) = draft {
        if name.is_empty() {
            return Err(usage(
                "--draft requires a non-empty draft name",
                LANDED_COST,
            ));
        }
        if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
            return Err(usage(
                "--draft cannot be combined with --dry-run or --plan-out",
                LANDED_COST,
            ));
        }
    }
    if args.flag_all("--from-json").len() != 1 {
        return Err(usage("supply exactly one --from-json source", LANDED_COST));
    }
    let path = args.require("--from-json", "landed_cost.json (or - for stdin)")?;

    // Doctrine 8: admit authority BEFORE reading the caller's JSON file or stdin,
    // and parse input BEFORE committing an AccessEvent.
    let mut parsed_doc = None;
    let (capability, mut book) = if let Some(draft_name) = draft {
        let capability = ctx.capability(args, &["post"])?;
        let book = ctx.books.open_admitted(args, |book| {
            fa_policy::admit_draft_container(
                &capability,
                capability.holder(),
                fa_policy::Op::Post,
                book.context().book_id,
                fa_model::draft_branch(book.context().book_id, draft_name),
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            book.admit_current(&capability)??;
            let source = ctx.files.read_text(path)?;
            parsed_doc = Some(parse_json(path, &source)?);
            Ok(())
        })?;
        (capability, book)
    } else if args.switch("--dry-run") {
        let who = ctx.principal(args);
        let capability = ctx.capability(args, &["read", "post"])?;
        let book = ctx.books.open_admitted(args, |book| {
            crate::rea::admit_read(book, who, &capability)?;
            fa_policy::require(
                &capability,
                fa_policy::Op::Post,
                "rehearsing a capitalized lot acquisition plan",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let source = ctx.files.read_text(path)?;
            parsed_doc = Some(parse_json(path, &source)?);
            Ok(())
        })?;
        (capability, book)
    } else {
        let who = ctx.principal(args);
        let capability = ctx.capability(args, &["read"])?;
        let book = ctx.books.open_admitted(args, |book| {
            crate::rea::admit_read(book, who, &capability)?;
            let source = ctx.files.read_text(path)?;
            parsed_doc = Some(parse_json(path, &source)?);
            Ok(())
        })?;
        (capability, book)
    };

    let doc = parsed_doc.ok_or_else(|| {
        Fail::Internal("parsed landed-cost JSON is missing after admission".into())
    })?;
    let mode = match doc.get("mode") {
        None | Some(Json::Null) => "evaluate",
        Some(Json::Str(m)) => m.as_str(),
        _ => {
            return Err(usage(
                "landed_cost.mode must be `evaluate` or `backtest`",
                LANDED_COST,
            ));
        }
    };

    match mode {
        "backtest" => {
            if draft.is_some() || args.switch("--dry-run") || args.flag("--plan-out").is_some() {
                return Err(usage(
                    "mode=backtest is a pure comparison and cannot be combined with --draft, --dry-run, or --plan-out",
                    LANDED_COST,
                ));
            }
            strict_object(
                &doc,
                &["mode", "container", "rules", "inputs", "version_inputs"],
                "landed_cost(backtest)",
                LANDED_COST,
            )?;
            let units = &book.context().units;
            let container_doc = doc
                .get("container")
                .ok_or_else(|| usage("landed_cost.container is required", LANDED_COST))?;
            let container = parse_container(container_doc, &book)?;
            let rules_arr = doc
                .get("rules")
                .and_then(Json::as_arr)
                .ok_or_else(|| usage("landed_cost.rules must be an array", LANDED_COST))?;
            let mut compiled_rules = Vec::with_capacity(rules_arr.len());
            for (idx, rdoc) in rules_arr.iter().enumerate() {
                compiled_rules.push(parse_landed_cost_rule(
                    rdoc,
                    &format!("rules[{idx}]"),
                    &book,
                    container.effective_date,
                )?);
            }
            let shared_doc = doc.get("inputs").filter(|v| !matches!(v, Json::Null));
            let per_version_doc = doc
                .get("version_inputs")
                .filter(|v| !matches!(v, Json::Null));
            let report: LandedCostBacktestReport = match (shared_doc, per_version_doc) {
                (Some(inputs_doc), None) => {
                    let shared = parse_landed_cost_inputs(
                        inputs_doc,
                        "inputs",
                        &book,
                        container.effective_date,
                    )?;
                    let rule_refs: Vec<&LandedCostRule> = compiled_rules.iter().collect();
                    backtest_container(&rule_refs, &container, &shared)
                        .map_err(|error| canon_refusal(error.to_string()))?
                }
                (None, Some(v_doc)) => {
                    let v_arr = v_doc.as_arr().ok_or_else(|| {
                        usage(
                            "version_inputs must be an array of input lists",
                            LANDED_COST,
                        )
                    })?;
                    if v_arr.len() != compiled_rules.len() {
                        return Err(usage(
                            "version_inputs length must equal rules length",
                            LANDED_COST,
                        ));
                    }
                    let mut parsed_inputs = Vec::with_capacity(v_arr.len());
                    for (idx, idoc) in v_arr.iter().enumerate() {
                        parsed_inputs.push(parse_landed_cost_inputs(
                            idoc,
                            &format!("version_inputs[{idx}]"),
                            &book,
                            container.effective_date,
                        )?);
                    }
                    let pairs: Vec<(&LandedCostRule, &LandedCostInputs)> =
                        compiled_rules.iter().zip(parsed_inputs.iter()).collect();
                    backtest_container_with_inputs(&pairs, &container)
                        .map_err(|error| canon_refusal(error.to_string()))?
                }
                _ => {
                    return Err(usage(
                        "backtest requires either shared `inputs` OR per-version `version_inputs`",
                        LANDED_COST,
                    ));
                }
            };

            let mut runs_json = Vec::with_capacity(report.runs.len());
            for run in &report.runs {
                runs_json.push(render_backtest_version(run, units)?);
            }
            let unit_code = registered_unit_code(report.unit, units)?;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "rule_landed_cost_backtest",
                vec![
                    ("container_id", s(&report.container_id)),
                    ("effective_date", s(report.effective_date.render())),
                    ("unit", s(&unit_code)),
                    ("versions_count", Json::Int(runs_json.len() as i128)),
                    ("runs", Json::Arr(runs_json)),
                ],
                &format!(
                    "backtested {} landed-cost rule version(s) over container {} ({}, unit {unit_code})",
                    report.runs.len(),
                    report.container_id,
                    report.effective_date.render(),
                ),
            );
            Ok(())
        }
        "evaluate" => {
            strict_object(
                &doc,
                &[
                    "mode",
                    "container",
                    "rule",
                    "inputs",
                    "excise",
                    "capitalize",
                ],
                "landed_cost(evaluate)",
                LANDED_COST,
            )?;
            let units = book.context().units.clone();
            let container_doc = doc
                .get("container")
                .ok_or_else(|| usage("landed_cost.container is required", LANDED_COST))?;
            let container = parse_container(container_doc, &book)?;

            let landed_pair = match doc.get("rule") {
                None | Some(Json::Null) => {
                    reject_non_null(
                        &doc,
                        "inputs",
                        "landed_cost(evaluate)",
                        "inputs requires `rule`",
                    )?;
                    None
                }
                Some(rule_doc) => {
                    let rule =
                        parse_landed_cost_rule(rule_doc, "rule", &book, container.effective_date)?;
                    let inputs_doc = doc.get("inputs").ok_or_else(|| {
                        usage(
                            "landed_cost.inputs is required when `rule` is supplied",
                            LANDED_COST,
                        )
                    })?;
                    let inputs = parse_landed_cost_inputs(
                        inputs_doc,
                        "inputs",
                        &book,
                        container.effective_date,
                    )?;
                    Some((rule, inputs))
                }
            };
            let excise_pair = match doc.get("excise") {
                None | Some(Json::Null) => None,
                Some(ex_doc) => {
                    strict_object(ex_doc, &["rule", "inputs"], "excise", LANDED_COST)?;
                    let rule_doc = ex_doc
                        .get("rule")
                        .ok_or_else(|| usage("excise.rule is required", LANDED_COST))?;
                    let inputs_doc = ex_doc
                        .get("inputs")
                        .ok_or_else(|| usage("excise.inputs is required", LANDED_COST))?;
                    let rule = parse_excise_rule(
                        rule_doc,
                        "excise.rule",
                        &book,
                        container.effective_date,
                    )?;
                    let inputs = parse_excise_inputs(
                        inputs_doc,
                        "excise.inputs",
                        &book,
                        container.effective_date,
                    )?;
                    Some((rule, inputs))
                }
            };

            let (derived_landed, derived_excise, combined): (
                Option<LandedCostDerivation>,
                Option<ExciseAtEntryDerivation>,
                Option<CombinedContainerDerivation>,
            ) = match (&landed_pair, &excise_pair) {
                (Some((lr, li)), Some((er, ei))) => {
                    let comb =
                        evaluate_container_landed_cost_with_excise(lr, li, er, ei, &container)
                            .map_err(|error| canon_refusal(error.to_string()))?;
                    (None, None, Some(comb))
                }
                (Some((lr, li)), None) => {
                    let deriv = evaluate_landed_cost(lr, &container, li)
                        .map_err(|error| canon_refusal(error.to_string()))?;
                    (Some(deriv), None, None)
                }
                (None, Some((er, ei))) => {
                    let deriv = evaluate_excise_at_entry(er, &container, ei)
                        .map_err(|error| canon_refusal(error.to_string()))?;
                    (None, Some(deriv), None)
                }
                (None, None) => {
                    return Err(usage(
                        "supply at least one of `rule` (with `inputs`) or `excise`",
                        LANDED_COST,
                    ));
                }
            };

            let cap_doc = doc.get("capitalize").filter(|v| !matches!(v, Json::Null));
            if (draft.is_some() || args.switch("--dry-run")) && cap_doc.is_none() {
                return Err(usage(
                    "--draft and --dry-run require a `capitalize` block to build the lot acquisition entry",
                    LANDED_COST,
                ));
            }
            let mut capitalized_proposal_digest = Json::Null;
            let mut capitalized_legs = Json::Null;
            if let Some(cap_doc) = cap_doc {
                let derivations = EvaluatedDerivations {
                    landed: derived_landed.as_ref(),
                    excise: derived_excise.as_ref(),
                    combined: combined.as_ref(),
                    landed_rule: landed_pair.as_ref().map(|(rule, _)| rule),
                    excise_rule: excise_pair.as_ref().map(|(rule, _)| rule),
                };
                let proposal = build_capitalized_proposal(
                    &mut book,
                    args,
                    capability.holder(),
                    &container,
                    cap_doc,
                    &derivations,
                )?;
                if let Some(draft_name) = draft {
                    let intent = fa::PostIntent::new(proposal, Vec::new()).map_err(|error| {
                        Fail::Internal(format!("capitalized lot acquisition intent: {error}"))
                    })?;
                    return plan_intent_into_draft(
                        &ctx.out, &mut book, capability, draft_name, intent,
                    );
                }
                if args.switch("--dry-run") {
                    let intent = fa::PostIntent::new(proposal, Vec::new()).map_err(|error| {
                        Fail::Internal(format!("capitalized lot acquisition intent: {error}"))
                    })?;
                    let plan = book.plan(intent, &capability)??;
                    return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
                }
                let digest = proposal.proposal_digest().map_err(|error| {
                    Fail::Internal(format!("capitalized proposal digest: {error}"))
                })?;
                capitalized_proposal_digest = s(hex(&digest));
                let mut rendered_caps = Vec::with_capacity(proposal.legs.len());
                for leg in &proposal.legs {
                    rendered_caps.push(obj(vec![
                        (
                            "side",
                            s(match leg.side {
                                Side::Debit => "debit",
                                Side::Credit => "credit",
                            }),
                        ),
                        ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                        ("unit", s(registered_unit_code(leg.amount.unit, &units)?)),
                        ("amount", s(render_amount(leg.amount, &units)?)),
                    ]));
                }
                capitalized_legs = Json::Arr(rendered_caps);
            }

            let (unit_id, total_cap, landed_json, excise_json, combined_totals, legs_json) =
                if let Some(comb) = &combined {
                    (
                        comb.unit,
                        comb.total_capitalized,
                        render_landed_cost_derivation(&comb.landed_cost, &units)?,
                        render_excise_derivation(&comb.excise, &units)?,
                        render_lot_totals(&comb.combined_lot_capitalized, &units)?,
                        render_derived_legs(&comb.legs, &units)?,
                    )
                } else if let Some(landed) = &derived_landed {
                    (
                        landed.unit,
                        landed.total_capitalized,
                        render_landed_cost_derivation(landed, &units)?,
                        Json::Null,
                        render_lot_totals(&landed.lot_totals, &units)?,
                        render_derived_legs(&landed.legs, &units)?,
                    )
                } else if let Some(excise) = &derived_excise {
                    (
                        excise.unit,
                        excise.total_capitalized,
                        Json::Null,
                        render_excise_derivation(excise, &units)?,
                        render_lot_totals(&excise.lot_capitalized_totals, &units)?,
                        render_derived_legs(&excise.legs, &units)?,
                    )
                } else {
                    return Err(Fail::Internal(
                        "landed-cost evaluation produced no derivation".into(),
                    ));
                };

            let unit_code = registered_unit_code(unit_id, &units)?;
            let total_rendered = render_amount(total_cap, &units)?;
            ctx.out.at_book(&book)?;
            ctx.out.event(
                "rule_landed_cost",
                vec![
                    ("container_id", s(&container.container_id)),
                    ("effective_date", s(container.effective_date.render())),
                    ("unit", s(&unit_code)),
                    ("total_capitalized", s(&total_rendered)),
                    ("combined_lot_capitalized", combined_totals),
                    ("landed_cost", landed_json),
                    ("excise", excise_json),
                    ("legs", legs_json),
                    ("capitalized_proposal_digest", capitalized_proposal_digest),
                    ("capitalized_legs", capitalized_legs),
                ],
                &format!(
                    "derived landed-cost/excise for container {} ({}): total capitalized {total_rendered} (writes nothing)",
                    container.container_id,
                    container.effective_date.render(),
                ),
            );
            Ok(())
        }
        other => Err(usage(
            format!("landed_cost.mode `{other}` must be `evaluate` or `backtest`"),
            LANDED_COST,
        )),
    }
}
