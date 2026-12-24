//! Cash-flow policies, splits, indirect adjustments, GL certificate preflight,
//! and Statement of Changes in Equity roll-forward/diff commands (fa-r8zg.5).

use fa::book::Book;
use fa::{
    AdjustmentCategory, AdjustmentSign, CashFlowActivity, CashFlowAssignment, CashFlowDefinition,
    IndirectCashFlowAdjustment, IndirectCashFlowDefinition, RollForwardRequest,
};
use fa_journal::{Capability, Refusal, exit};
use fa_model::{Id128, account_vid};
use fa_money::Amount;
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::notary;

use super::statement::{expand_statement_selector, reported_range};
use super::{
    Ctx, Fail, Files, GlWindow, Out, ReadSource, admit_direct_certification, admit_whole_book_read,
    hex, known_at_read_flag, parse_gl_units, parse_gl_window, registered_unit_code, render_amount,
    usage, write_new_output_file,
};

fn parse_digest32(text: &str, what: &str) -> Result<[u8; 32], Fail> {
    if text.len() != 64 {
        return Err(usage(
            format!("{what} must be a 64-character hex digest"),
            "pass the entry's 64-hex entry_digest",
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = core::str::from_utf8(chunk).unwrap_or("");
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| {
            usage(
                format!("{what} must be valid hexadecimal"),
                "pass the entry's 64-hex entry_digest",
            )
        })?;
    }
    Ok(out)
}

/// Reject unrecognized policy inputs before deriving or retaining a report.
/// Existing optional defaults remain the responsibility of the typed parsers.
pub(crate) fn validate_cash_flow_policy_fields(doc: &Json, indirect: bool) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                "use the documented direct or indirect cash-flow policy fields",
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    "use the documented direct or indirect cash-flow policy fields",
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "assignments",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "assignments"]
    };
    check(doc, allowed, "cash-flow policy")?;
    for (field, allowed) in [
        (
            "assignments",
            &["entry_digest", "leg_index", "activity"][..],
        ),
        (
            "adjustments",
            &["entry_digest", "leg_index", "category", "sign", "reason"][..],
        ),
    ] {
        let Some(value) = doc.get(field) else {
            continue;
        };
        let Json::Arr(items) = value else {
            return Err(usage(
                format!("cash-flow policy '{field}' must be an array"),
                "provide an array of explicit journal-leg classifications or adjustments",
            ));
        };
        for (index, item) in items.iter().enumerate() {
            check(item, allowed, &format!("{field}[{index}]"))?;
        }
    }
    Ok(())
}

/// Validate the non-cash side of every indirect classification family.
fn validate_indirect_adjustment_fields(doc: &Json) -> Result<(), Fail> {
    let Some(value) = doc.get("adjustments") else {
        return Ok(());
    };
    let Json::Arr(items) = value else {
        return Err(usage(
            "cash-flow policy 'adjustments' must be an array",
            "provide explicit journal-leg adjustments with category, sign and reason",
        ));
    };
    for item in items {
        let Json::Obj(fields) = item else {
            return Err(usage(
                "each indirect adjustment must be a JSON object",
                "provide entry_digest, leg_index, category, sign and reason",
            ));
        };
        for (field, _) in fields {
            if !["entry_digest", "leg_index", "category", "sign", "reason"]
                .contains(&field.as_str())
            {
                return Err(usage(
                    format!("unknown indirect adjustment field '{field}'"),
                    "provide entry_digest, leg_index, category, sign and reason",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_cash_flow_definition(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
) -> Result<CashFlowDefinition, Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "cash-flow policy must be a JSON object",
            r#"{"name":"cash-v1","assignments":[...]}"#,
        ));
    };
    let get = |k: &str| fields.iter().find(|(name, _)| name == k).map(|(_, v)| v);
    let name = match get("name") {
        Some(Json::Str(s)) => s.clone(),
        None => default_name.to_string(),
        _ => {
            return Err(usage(
                "policy `name` must be a string",
                r#"{"name":"cash-v1","assignments":[...]}"#,
            ));
        }
    };
    let cash_accounts: Vec<u128> = match get("cash_accounts") {
        None => default_accounts.iter().map(|v| v.0).collect(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Str(code) = item else {
                    return Err(usage(
                        "cash_accounts entries must be account code strings",
                        r#""cash_accounts":["1000"]"#,
                    ));
                };
                if code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
                    u128::from_str_radix(code, 16).map_err(|_| {
                        usage("invalid 32-hex account vid", r#""cash_accounts":["1000"]"#)
                    })
                } else {
                    Ok(account_vid(book_id, code).0)
                }
            })
            .collect::<Result<_, Fail>>()?,
        _ => {
            return Err(usage(
                "`cash_accounts` must be an array of account codes",
                r#""cash_accounts":["1000"]"#,
            ));
        }
    };
    let assignments = parse_cash_flow_assignments(get("assignments"), "assignment")?;
    Ok(CashFlowDefinition {
        name,
        cash_accounts,
        assignments,
    })
}

fn parse_cash_flow_activity(act: &str) -> Result<CashFlowActivity, Fail> {
    Ok(match act {
        "operating" | "Operating" => CashFlowActivity::Operating,
        "investing" | "Investing" => CashFlowActivity::Investing,
        "financing" | "Financing" => CashFlowActivity::Financing,
        "exchange_effect" | "exchange_effects" | "ExchangeEffect" => {
            CashFlowActivity::ExchangeEffect
        }
        "internal_transfer" | "InternalTransfer" => CashFlowActivity::InternalTransfer,
        other => {
            return Err(usage(
                format!("unknown cash-flow activity `{other}`"),
                "use operating, investing, financing, exchange_effect, or internal_transfer",
            ));
        }
    })
}

/// Whole original cash legs: a direct policy's `assignments` or a rule
/// policy's `overrides` (`what` names one item in messages).
fn parse_cash_flow_assignments(
    value: Option<&Json>,
    what: &str,
) -> Result<Vec<CashFlowAssignment>, Fail> {
    match value {
        None => Ok(Vec::new()),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Obj(af) = item else {
                    return Err(usage(
                        format!("each {what} must be a JSON object"),
                        r#"{"entry_digest":"...","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let aget = |k: &str| af.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Some(Json::Str(digest_hex)) = aget("entry_digest") else {
                    return Err(usage(
                        format!("{what} requires string `entry_digest`"),
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let entry_digest = parse_digest32(digest_hex, &format!("{what}.entry_digest"))?;
                let Some(Json::Int(leg_idx)) = aget("leg_index") else {
                    return Err(usage(
                        format!("{what} requires integer `leg_index`"),
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"activity":"operating"}"#,
                    ));
                };
                let leg_index = u32::try_from(*leg_idx).map_err(|_| {
                    usage(
                        format!("{what} `leg_index` must fit in u32"),
                        r#""leg_index":0"#,
                    )
                })?;
                let Some(Json::Str(act)) = aget("activity") else {
                    return Err(usage(
                        format!("{what} requires string `activity`"),
                        r#""activity":"operating|investing|financing|exchange_effect|internal_transfer""#,
                    ));
                };
                Ok(CashFlowAssignment {
                    entry_digest,
                    leg_index,
                    activity: parse_cash_flow_activity(act)?,
                })
            })
            .collect(),
        _ => Err(usage(
            format!("`{what}s` must be an array"),
            format!(
                r#""{what}s":[{{"entry_digest":"...","leg_index":0,"activity":"operating"}}]"#
            ),
        )),
    }
}

pub(crate) fn cash_flow_activity_name(activity: CashFlowActivity) -> &'static str {
    match activity {
        CashFlowActivity::Operating => "operating",
        CashFlowActivity::Investing => "investing",
        CashFlowActivity::Financing => "financing",
        CashFlowActivity::ExchangeEffect => "exchange_effect",
        CashFlowActivity::InternalTransfer => "internal_transfer",
    }
}

const SPLIT_POLICY_EXAMPLE: &str = r#"{"name":"loan-payments-v1","cash_accounts":["1000"],"splits":[{"entry_digest":"<64-hex>","leg_index":0,"reason":"Principal and interest","portions":[{"activity":"financing","amount":"80.00 USD"},{"activity":"operating","amount":"20.00 USD"}]}]}"#;

/// Keep each supplied unit until the cited native cash leg has been checked.
/// The library's portion type is an i128 in its source leg's unit, so passing
/// only parsed mantissas would silently accept e.g. EUR portions of a USD leg.
type CashFlowSourceUnits = std::collections::BTreeMap<([u8; 32], u32), fa_money::UnitId>;

pub(crate) struct ParsedCashFlowSplits {
    definition: fa::cash_flow_split::CashFlowSplitDefinition,
    leg_units: CashFlowSourceUnits,
}

impl ParsedCashFlowSplits {
    pub(crate) fn bind_to_source(
        self,
        source: &fa::GeneralLedger,
    ) -> Result<fa::cash_flow_split::CashFlowSplitDefinition, Refusal> {
        let source_units = cash_flow_source_units(source)?;
        for (citation, unit) in self.leg_units {
            match source_units.get(&citation) {
                Some(source_unit) if *source_unit == unit => {}
                Some(source_unit) => {
                    return Err(cash_flow_split_source_refusal(format!(
                        "cash split {} leg {} declares unit {}, but its native cash leg has unit {}",
                        hex(&citation.0),
                        citation.1,
                        unit.0,
                        source_unit.0,
                    )));
                }
                None => {
                    return Err(cash_flow_split_source_refusal(format!(
                        "cash split {} leg {} is outside the selected native cash ledger",
                        hex(&citation.0),
                        citation.1,
                    )));
                }
            }
        }
        Ok(self.definition)
    }
}

fn cash_flow_split_source_refusal(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_journal::refusal::code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §12.1 (cash portions preserve each original leg's native unit)",
        "use gl detail at the same account, units, dates and known-at; quote every portion in its cited cash leg's unit and split that exact original amount",
    )
}

fn cash_flow_source_units(source: &fa::GeneralLedger) -> Result<CashFlowSourceUnits, Refusal> {
    source
        .lines()
        .iter()
        .map(|line| {
            let cell = source
                .cells()
                .get(line.cell_index as usize)
                .ok_or_else(|| {
                    cash_flow_split_source_refusal("cash split source leg has no native unit cell")
                })?;
            Ok((
                (line.entry_digest, line.leg_index),
                fa_money::UnitId(cell.unit_id),
            ))
        })
        .collect()
}

/// Every decision with its exact amount in the cash leg's own unit: the whole
/// leg, or the portion its counterpart legs gave to that activity.
pub(crate) fn policy_cash_flow_decisions_json(
    report: &fa::cash_flow_policy::PolicyCashFlow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    use fa::cash_flow_policy::CashFlowDecisionBasis;
    let source = report.report().source();
    let source_units = cash_flow_source_units(source)?;
    let legs: std::collections::BTreeMap<_, _> = source
        .lines()
        .iter()
        .map(|line| {
            (
                (line.entry_digest, line.leg_index),
                line.debits.max(line.credits),
            )
        })
        .collect();
    // A divided report has exactly one decision per portion, in this order.
    let mut portions = report
        .report()
        .divided()
        .into_iter()
        .flat_map(|split| &split.definition().splits)
        .flat_map(|split| &split.portions);
    report
        .decisions()
        .iter()
        .map(|decision| {
            let citation = (decision.entry_digest, decision.leg_index);
            let (Some(unit), Some(whole)) = (source_units.get(&citation), legs.get(&citation))
            else {
                return Err(cash_flow_split_source_refusal(
                    "cash policy decision has no cited native leg",
                )
                .into());
            };
            let amount = portions.next().map_or(*whole, |portion| portion.amount);
            Ok(obj(vec![
                ("entry_digest", s(hex(&decision.entry_digest))),
                ("leg_index", Json::Int(i128::from(decision.leg_index))),
                ("activity", s(cash_flow_activity_name(decision.activity))),
                (
                    "amount",
                    s(render_amount(Amount::new(*unit, amount), units)?),
                ),
                (
                    "basis",
                    s(match decision.basis {
                        CashFlowDecisionBasis::AccountRules => "account_rules",
                        CashFlowDecisionBasis::ExplicitOverride => "override",
                        CashFlowDecisionBasis::InternalTransfer => "internal_transfer",
                        CashFlowDecisionBasis::CounterLegs => "counter_legs",
                    }),
                ),
            ]))
        })
        .collect()
}

/// Split policies are a separate format selected by `splits`. Every nested
/// field is checked so a misspelled classification or amount cannot disappear.
pub(crate) fn validate_cash_flow_split_policy_fields(
    doc: &Json,
    indirect: bool,
) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "splits",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "splits"]
    };
    check(doc, allowed, "cash split policy")?;
    if indirect {
        validate_indirect_adjustment_fields(doc)?;
    }
    let Some(Json::Arr(splits)) = doc.get("splits") else {
        return Err(usage(
            "cash split policy requires an array `splits`",
            SPLIT_POLICY_EXAMPLE,
        ));
    };
    for split in splits {
        check(
            split,
            &["entry_digest", "leg_index", "reason", "portions"],
            "cash split",
        )?;
        let Some(Json::Arr(portions)) = split.get("portions") else {
            return Err(usage(
                "each cash split requires an array `portions`",
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        for portion in portions {
            check(portion, &["activity", "amount"], "cash split portion")?;
        }
    }
    Ok(())
}

pub(crate) fn parse_cash_flow_splits(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
    units: &fa_money::UnitRegistry,
) -> Result<ParsedCashFlowSplits, Fail> {
    use fa::cash_flow_split::{CashFlowLegSplit, CashFlowPortion, CashFlowSplitDefinition};

    validate_cash_flow_split_policy_fields(doc, false)?;
    // Share direct-policy name/account defaults, after the split format has
    // excluded assignments and every other format's fields.
    let base = parse_cash_flow_definition(doc, book_id, default_accounts, default_name)?;
    let Some(Json::Arr(items)) = doc.get("splits") else {
        return Err(usage(
            "cash split policy requires `splits`",
            SPLIT_POLICY_EXAMPLE,
        ));
    };
    if items.len() > fa::MAX_GENERAL_LEDGER_LINES {
        return Err(usage(
            "cash split policy exceeds the native leg bound",
            SPLIT_POLICY_EXAMPLE,
        ));
    }
    let string = |value: &Json, field: &str| -> Result<String, Fail> {
        match value.get(field) {
            Some(Json::Str(text)) if !text.trim().is_empty() => Ok(text.clone()),
            _ => Err(usage(
                format!("cash split `{field}` requires a nonempty string"),
                SPLIT_POLICY_EXAMPLE,
            )),
        }
    };
    let mut splits = Vec::with_capacity(items.len());
    let mut leg_units = std::collections::BTreeMap::new();
    for item in items {
        let entry_digest = parse_digest32(&string(item, "entry_digest")?, "split.entry_digest")?;
        let leg_index = match item.get("leg_index") {
            Some(Json::Int(index)) => u32::try_from(*index)
                .map_err(|_| usage("cash split leg_index must fit in u32", SPLIT_POLICY_EXAMPLE))?,
            _ => {
                return Err(usage(
                    "cash split requires integer leg_index",
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
        };
        let reason = string(item, "reason")?;
        let Some(Json::Arr(values)) = item.get("portions") else {
            return Err(usage(
                "cash split requires `portions`",
                SPLIT_POLICY_EXAMPLE,
            ));
        };
        if values.is_empty()
            || values.len() > fa::cash_flow_split::MAX_CASH_FLOW_SPLIT_PARTS_PER_LEG
        {
            return Err(usage(
                "each cash split needs one to five portions",
                SPLIT_POLICY_EXAMPLE,
            ));
        }
        let mut portions = Vec::with_capacity(values.len());
        let mut leg_unit = None;
        for value in values {
            let text = string(value, "amount")?;
            let amount = Amount::parse(&text, units).map_err(|error| {
                usage(
                    format!("cash split amount `{text}`: {error}"),
                    SPLIT_POLICY_EXAMPLE,
                )
            })?;
            if leg_unit.is_some_and(|unit| unit != amount.unit) {
                return Err(usage(
                    "all portions of one cash leg must declare the same native unit",
                    SPLIT_POLICY_EXAMPLE,
                ));
            }
            leg_unit = Some(amount.unit);
            portions.push(CashFlowPortion {
                activity: parse_cash_flow_activity(&string(value, "activity")?)?,
                amount: amount.mantissa,
            });
        }
        let unit =
            leg_unit.ok_or_else(|| usage("cash split has no amount", SPLIT_POLICY_EXAMPLE))?;
        if leg_units.insert((entry_digest, leg_index), unit).is_some() {
            return Err(usage(
                "cash split repeats an original leg",
                SPLIT_POLICY_EXAMPLE,
            ));
        }
        splits.push(CashFlowLegSplit {
            entry_digest,
            leg_index,
            reason,
            portions,
        });
    }
    let definition = CashFlowSplitDefinition {
        name: base.name,
        cash_accounts: base.cash_accounts,
        splits,
    };
    // The existing definition codec enforces bounded reasons, unique activities
    // and strictly positive amounts before any native read or certificate write.
    definition.canonical_bytes()?;
    Ok(ParsedCashFlowSplits {
        definition,
        leg_units,
    })
}

pub(crate) fn cash_flow_split_rows_json(
    report: &fa::cash_flow_split::SplitCashFlow,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let source_units = cash_flow_source_units(report.source())?;
    report
        .definition()
        .splits
        .iter()
        .map(|split| {
            let unit = *source_units
                .get(&(split.entry_digest, split.leg_index))
                .ok_or_else(|| {
                    cash_flow_split_source_refusal("cash split output has no cited native leg")
                })?;
            let portions = split
                .portions
                .iter()
                .map(|portion| {
                    Ok(obj(vec![
                        ("activity", s(cash_flow_activity_name(portion.activity))),
                        (
                            "amount",
                            s(render_amount(Amount::new(unit, portion.amount), units)?),
                        ),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(obj(vec![
                ("entry_digest", s(hex(&split.entry_digest))),
                ("leg_index", Json::Int(i128::from(split.leg_index))),
                ("reason", s(&split.reason)),
                ("portions", Json::Arr(portions)),
            ]))
        })
        .collect()
}

const RULES_POLICY_EXAMPLE: &str = r#"{"name":"cash-rules-v1","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"}],"overrides":[]}"#;

/// A rule policy (fa-i9yn) is its own format: `account_rules` classify non-cash
/// counterpart accounts and `overrides` fix whole cash legs. An indirect
/// report adds its adjustment inputs while retaining this complete policy.
pub(crate) fn validate_cash_flow_rules_policy_fields(
    doc: &Json,
    indirect: bool,
) -> Result<(), Fail> {
    let check = |value: &Json, allowed: &[&str], context: &str| -> Result<(), Fail> {
        let Json::Obj(fields) = value else {
            return Err(usage(
                format!("{context} must be a JSON object"),
                RULES_POLICY_EXAMPLE,
            ));
        };
        for (field, _) in fields {
            if !allowed.contains(&field.as_str()) {
                return Err(usage(
                    format!("unknown {context} field '{field}'"),
                    RULES_POLICY_EXAMPLE,
                ));
            }
        }
        Ok(())
    };
    let allowed: &[&str] = if indirect {
        &[
            "name",
            "cash_policy",
            "cash_accounts",
            "account_rules",
            "overrides",
            "adjustments",
        ]
    } else {
        &["name", "cash_accounts", "account_rules", "overrides"]
    };
    check(doc, allowed, "cash-flow rule policy")?;
    if indirect {
        validate_indirect_adjustment_fields(doc)?;
    }
    for (field, allowed) in [
        ("account_rules", &["account", "activity"][..]),
        ("overrides", &["entry_digest", "leg_index", "activity"][..]),
    ] {
        let Some(value) = doc.get(field) else {
            continue;
        };
        let Json::Arr(items) = value else {
            return Err(usage(
                format!("cash-flow rule policy '{field}' must be an array"),
                RULES_POLICY_EXAMPLE,
            ));
        };
        for (index, item) in items.iter().enumerate() {
            check(item, allowed, &format!("{field}[{index}]"))?;
        }
    }
    Ok(())
}

pub(crate) fn parse_cash_flow_rules_policy(
    doc: &Json,
    book_id: Id128,
    default_accounts: &[VId],
    default_name: &str,
) -> Result<fa::cash_flow_policy::CashFlowPolicy, Fail> {
    // Name and cash accounts parse exactly as a direct policy's do; the
    // validator has already refused `assignments` in this format.
    let direct = parse_cash_flow_definition(doc, book_id, default_accounts, default_name)?;
    let Some(Json::Arr(items)) = doc.get("account_rules") else {
        return Err(usage(
            "a rule policy requires an `account_rules` array",
            RULES_POLICY_EXAMPLE,
        ));
    };
    let account_rules = items
        .iter()
        .map(|item| {
            let Some(Json::Str(code)) = item.get("account") else {
                return Err(usage(
                    "account rule requires string `account` (a non-cash posting account code)",
                    RULES_POLICY_EXAMPLE,
                ));
            };
            let account_id = if code.len() == 32 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
                u128::from_str_radix(code, 16)
                    .map_err(|_| usage("invalid 32-hex account vid", RULES_POLICY_EXAMPLE))?
            } else {
                account_vid(book_id, code).0
            };
            let Some(Json::Str(activity)) = item.get("activity") else {
                return Err(usage(
                    "account rule requires string `activity`",
                    r#""activity":"operating|investing|financing|exchange_effect""#,
                ));
            };
            Ok(fa::cash_flow_policy::CashFlowAccountRule {
                account_id,
                activity: parse_cash_flow_activity(activity)?,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok(fa::cash_flow_policy::CashFlowPolicy {
        name: direct.name,
        cash_accounts: direct.cash_accounts,
        account_rules,
        overrides: parse_cash_flow_assignments(doc.get("overrides"), "override")?,
    })
}

pub(crate) fn parse_indirect_cash_flow_definition(
    doc: &Json,
    default_name: &str,
) -> Result<(String, IndirectCashFlowDefinition), Fail> {
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "indirect cash-flow policy must be a JSON object",
            r#"{"name":"indirect-v1","assignments":[...],"adjustments":[...]}"#,
        ));
    };
    let get = |k: &str| fields.iter().find(|(name, _)| name == k).map(|(_, v)| v);
    let name = match get("name") {
        Some(Json::Str(s)) => s.clone(),
        None => default_name.to_string(),
        _ => {
            return Err(usage(
                "policy `name` must be a string",
                r#"{"name":"indirect-v1"}"#,
            ));
        }
    };
    let cash_policy = match get("cash_policy") {
        Some(Json::Str(s)) => s.clone(),
        None => name.clone(),
        _ => {
            return Err(usage(
                "policy `cash_policy` must be a string",
                r#"{"cash_policy":"direct-v1"}"#,
            ));
        }
    };
    let adjustments = match get("adjustments") {
        None => Vec::new(),
        Some(Json::Arr(items)) => items
            .iter()
            .map(|item| {
                let Json::Obj(af) = item else {
                    return Err(usage(
                        "each adjustment must be a JSON object",
                        r#"{"entry_digest":"...","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"..."}"#,
                    ));
                };
                let aget = |k: &str| af.iter().find(|(n, _)| n == k).map(|(_, v)| v);
                let Some(Json::Str(digest_hex)) = aget("entry_digest") else {
                    return Err(usage(
                        "adjustment requires string `entry_digest`",
                        r#"{"entry_digest":"<64-hex>","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"..."}"#,
                    ));
                };
                let entry_digest = parse_digest32(digest_hex, "adjustment.entry_digest")?;
                let Some(Json::Int(leg_idx)) = aget("leg_index") else {
                    return Err(usage(
                        "adjustment requires integer `leg_index`",
                        r#""leg_index":0"#,
                    ));
                };
                let leg_index = u32::try_from(*leg_idx).map_err(|_| {
                    usage("adjustment `leg_index` must fit in u32", r#""leg_index":0"#)
                })?;
                let Some(Json::Str(cat)) = aget("category") else {
                    return Err(usage(
                        "adjustment requires string `category`",
                        r#""category":"non_cash|working_capital|non_operating""#,
                    ));
                };
                let category = match cat.as_str() {
                    "non_cash" | "NonCash" => AdjustmentCategory::NonCash,
                    "working_capital" | "WorkingCapital" => AdjustmentCategory::WorkingCapital,
                    "non_operating" | "NonOperating" => AdjustmentCategory::NonOperating,
                    other => {
                        return Err(usage(
                            format!("unknown adjustment category `{other}`"),
                            "use non_cash, working_capital, or non_operating",
                        ));
                    }
                };
                let Some(Json::Str(sgn)) = aget("sign") else {
                    return Err(usage(
                        "adjustment requires string `sign`",
                        r#""sign":"debit_minus_credit|credit_minus_debit""#,
                    ));
                };
                let sign = match sgn.as_str() {
                    "debit_minus_credit" | "DebitMinusCredit" => AdjustmentSign::DebitMinusCredit,
                    "credit_minus_debit" | "CreditMinusDebit" => AdjustmentSign::CreditMinusDebit,
                    other => {
                        return Err(usage(
                            format!("unknown adjustment sign `{other}`"),
                            "use debit_minus_credit or credit_minus_debit",
                        ));
                    }
                };
                let Some(Json::Str(reason)) = aget("reason") else {
                    return Err(usage(
                        "adjustment requires string `reason`",
                        r#""reason":"depreciation expense""#,
                    ));
                };
                Ok(IndirectCashFlowAdjustment {
                    entry_digest,
                    leg_index,
                    category,
                    sign,
                    reason: reason.clone(),
                })
            })
            .collect::<Result<_, Fail>>()?,
        _ => {
            return Err(usage(
                "`adjustments` must be an array",
                r#""adjustments":[...]"#,
            ));
        }
    };
    Ok((
        cash_policy,
        IndirectCashFlowDefinition { name, adjustments },
    ))
}

/// Preserve the selected native classification family. Split amounts retain
/// their supplied currency until checked against the actual historical leg;
/// that read fixes HEAD before the indirect reader observes income or adjustments.
pub(crate) fn parse_indirect_cash_flow_basis(
    doc: &Json,
    book: &impl ReadSource,
    principal: VId,
    capability: &Capability,
    request: &mut RollForwardRequest,
    cash_policy_name: &str,
    source_mismatch: fn(Refusal) -> Fail,
) -> Result<fa::CashFlowBasisDefinition, Fail> {
    let split = doc.get("splits").is_some();
    let rules = doc.get("account_rules").is_some();
    if split {
        validate_cash_flow_split_policy_fields(doc, true)?;
    } else if rules {
        validate_cash_flow_rules_policy_fields(doc, true)?;
    } else {
        validate_cash_flow_policy_fields(doc, true)?;
    }
    let Json::Obj(fields) = doc else {
        return Err(usage(
            "cash-flow policy must be an object",
            "pass a JSON policy",
        ));
    };
    // The full document has already passed its family's strict validator.
    // Reuse the direct parser with only the independent cash-basis fields.
    let mut fields: Vec<_> = fields
        .iter()
        .filter(|(name, _)| !["name", "cash_policy", "adjustments"].contains(&name.as_str()))
        .cloned()
        .collect();
    fields.push(("name".to_string(), s(cash_policy_name)));
    let cash_doc = Json::Obj(fields);
    if split {
        let hist_units = request
            .known_at
            .map(|seq| super::units_at_known_at(book.book(), seq));
        let split_units = hist_units
            .as_deref()
            .unwrap_or(&book.book().context().units);
        let parsed = parse_cash_flow_splits(
            &cash_doc,
            book.book().context().book_id,
            &request.accounts,
            cash_policy_name,
            split_units,
        )?;
        let source = book
            .read_scope(principal, capability)??
            .general_ledger(request)??;
        request.known_at = Some(source.known_at());
        Ok(fa::CashFlowBasisDefinition::Split(
            parsed.bind_to_source(&source).map_err(source_mismatch)?,
        ))
    } else if rules {
        Ok(fa::CashFlowBasisDefinition::Policy(
            parse_cash_flow_rules_policy(
                &cash_doc,
                book.book().context().book_id,
                &request.accounts,
                cash_policy_name,
            )?,
        ))
    } else {
        Ok(fa::CashFlowBasisDefinition::Explicit(
            parse_cash_flow_definition(
                &cash_doc,
                book.book().context().book_id,
                &request.accounts,
                cash_policy_name,
            )?,
        ))
    }
}

/// Admit certification before observing report inputs or an external output
/// path. Retention repeats the native authority checks at publication; this
/// preflight never reserves authority or creates an empty output artifact.
pub(super) fn gl_certificate_preflight(
    book: &Book,
    files: &Files,
    args: &Args,
    capability: &Capability,
) -> Result<(), Fail> {
    admit_direct_certification(
        book,
        capability,
        "certifying and retaining a general-ledger report",
    )?;
    if let Some(path) = args.flag("--certificate-out") {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--certificate-out names a new file; - is not an output file",
                "use --certify to receive the complete certificate as hex on stdout",
            ));
        }
        match std::fs::symlink_metadata(files.resolve(path)) {
            Ok(_) => {
                return Err(usage(
                    format!("certificate output {path} already exists"),
                    "choose a new --certificate-out path; an existing file is never overwritten",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(usage(
                    format!("cannot inspect certificate output {path}: {error}"),
                    "choose a new --certificate-out path in a writable directory",
                ));
            }
        }
    }
    Ok(())
}

const EQUITY_ROLL_FORWARD_EXAMPLE: &str = "fa statement equity-roll-forward (--for FY2026 | --for FY2026-P01 | --from 2026-01-01 --to 2026-12-31) [--as-originally-reported | --as-currently-stated] [--issuance 3100 --distribution 3200] [--certify | --certificate-out <new-file>] --book <dir>";

/// Compare the two original equity reports under a separately chosen question.
/// A role, date or recorded frontier is never inferred from either artifact.
#[allow(clippy::too_many_arguments)]
pub(super) fn statement_equity_diff_from_certificates(
    out: &Out,
    files: &Files,
    args: &Args,
    book: &mut Book,
    principal: VId,
    capability: &Capability,
    before: &fa::EquityRollForwardCertificate,
    after: &fa::EquityRollForwardCertificate,
    certify: bool,
) -> Result<(), Fail> {
    if let Some(flag) = ["--for", "--compare", "--definition"]
        .into_iter()
        .find(|flag| args.flag(flag).is_some())
        .or_else(|| args.switch("--functional").then_some("--functional"))
    {
        return Err(usage(
            format!("{flag} cannot replace the explicit equity comparison request"),
            "select native units, dates, label, known_at, after_known_at and both owner-account roles in --expect JSON with kind equity-roll-forward-diff",
        ));
    }
    if let Some(path) = args.flag("--request-out") {
        if path.is_empty() || path == "-" {
            return Err(usage(
                "--request-out names a new canonical verification-request file",
                "omit --request-out to retain verification_request_hex from the equity_roll_forward_diff event",
            ));
        }
        if args
            .flag("--certificate-out")
            .is_some_and(|other| files.resolve(path) == files.resolve(other))
        {
            return Err(usage(
                "--request-out and --certificate-out must name different new files",
                "keep the independently chosen request separately from the delivered certificate",
            ));
        }
    }
    let expected = notary::equity_diff_expectation(args, book, principal, capability)?;
    let request_bytes = expected.canonical_bytes()?;
    book.prepare_report_history(
        principal,
        capability,
        Some(before.known_at().min(after.known_at())),
    )??;
    out.at_book(book)?;
    let write_request = || -> Result<(), Fail> {
        if let Some(path) = args.flag("--request-out") {
            write_new_output_file(
                files,
                path,
                &request_bytes,
                "equity verification request",
                "--request-out",
            )?;
        }
        Ok(())
    };
    if certify {
        let certified = book.compare_equity_roll_forward_certificates(
            principal, capability, before, after, &expected,
        )??;
        // Both original statements have replayed against the independent
        // request before creating any file or retaining a comparison.
        write_request()?;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        let (bytes, retained) = notary::retain_report_artifact_for(
            book,
            files,
            args,
            &artifact,
            capability,
            fa::ReportArtifactExpectation::EquityRollForwardDiff(&expected),
        )?;
        render_equity_roll_forward_diff(
            out,
            book,
            &certified.report,
            (before.digest(), after.digest()),
            &request_bytes,
            args.flag("--request-out"),
            Some(&hex(certified.certificate.digest())),
        )?;
        let format = std::str::from_utf8(fa::EQUITY_DIFF_OUTPUT_FORMAT)
            .map_err(|error| Fail::Internal(format!("equity comparison output format: {error}")))?;
        notary::emit_report_artifact_for(
            out,
            args,
            &artifact,
            format,
            &bytes,
            &retained,
            &notary::equity_diff_expectation_json(&expected),
        );
        return Ok(());
    }
    let report = book
        .diff_equity_roll_forward_certificates(principal, capability, before, after, &expected)??;
    write_request()?;
    render_equity_roll_forward_diff(
        out,
        book,
        &report,
        (before.digest(), after.digest()),
        &request_bytes,
        args.flag("--request-out"),
        None,
    )
}

/// `fa statement equity-roll-forward` (plan §12.1, bead fa-nzix): the
/// statement of changes in equity over an inclusive effective window at one
/// recorded prefix. It reads like the lead schedule it is built from: the
/// whole recorded prefix is judged before the window projects it.
pub(super) fn statement_equity_roll_forward(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.flag_all("--certificate-out").len() > 1 {
        return Err(usage(
            "--certificate-out may be supplied only once",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    if let Some(flag) = [
        "--compare",
        "--definition",
        "--before",
        "--after",
        "--max-publications",
        "--branch",
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--certificate",
        "--issued-to",
        "--document",
        "--key",
        "--date",
        "--plan",
        "--approval",
        "--as-issued-to",
        "--as-reported-in",
        "--render",
        "--out",
        "--present-in",
        "--rounding",
    ]
    .into_iter()
    .find(|flag| args.flag(flag).is_some())
    .or_else(|| args.switch("--dry-run").then_some("--dry-run"))
    {
        return Err(usage(
            format!(
                "{flag} does not apply to statement equity-roll-forward: select one --for period or inclusive --from/--to dates over every equity, revenue and expense leaf"
            ),
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let periods = args.flag_all("--for");
    if periods.len() > 1
        || periods
            .first()
            .is_some_and(|period| period.trim().is_empty())
    {
        return Err(usage(
            "equity-roll-forward --for takes one selector: a period, a fiscal year, a quarter or a range",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let period = periods.first().copied();
    if period.is_some() && (args.flag("--from").is_some() || args.flag("--to").is_some()) {
        return Err(usage(
            "--for fixes the period's dates; it cannot be combined with --from or --to",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let view = crate::issuance::reported_view(args, EQUITY_ROLL_FORWARD_EXAMPLE)?;
    if view.is_some() && period.is_none() {
        return Err(usage(
            "--as-originally-reported needs --for to name the period whose first issuance or Lock fixes known-at",
            EQUITY_ROLL_FORWARD_EXAMPLE,
        ));
    }
    let who = ctx.principal(args);
    let capability = ctx.capability(
        args,
        if certify {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    let out = &ctx.out;
    let mut resolved_known_at = None;
    let mut admitted_at = None;
    let mut book =
        ctx.books
            .open_admitted_unstamped(args, |book: &mut Book| -> Result<(), Fail> {
                if certify {
                    gl_certificate_preflight(book, &ctx.files, args, &capability)?;
                }
                let scope = book.read_scope(who, &capability)??;
                let (known_at, _) = known_at_read_flag(args, book, out, &capability)?;
                let at = scope.admit_whole_book(known_at)??;
                book.prepare_report_history(who, &capability, known_at)??;
                resolved_known_at = known_at;
                admitted_at = Some(at);
                Ok(())
            })?;
    let mut known_at = resolved_known_at;
    if let Some(at) = admitted_at {
        out.at_prefix(&book, at);
    } else {
        out.at_book(&book)?;
    }
    // A year, a quarter or a range resolves through the book's calendar, as
    // for every other statement (`fa-r8zg.35`).
    let selected = period
        .map(|selector| -> Result<_, Fail> {
            let spec = book.read_scope(who, &capability)??.spec()??;
            let (periods, last) = expand_statement_selector(&spec.calendar, selector)?;
            let last = last.unwrap_or_else(|| selector.to_string());
            Ok((selector, periods, last))
        })
        .transpose()?;
    if let Some(view) = &view {
        // Resolve the period's issuance/Lock only after current whole-book
        // authority, then judge the selected historical prefix again below.
        admit_whole_book_read(
            &book,
            &capability,
            &[],
            "resolving an equity restatement view",
        )?;
        let (selector, periods, last) = selected
            .as_ref()
            .ok_or_else(|| Fail::Internal("equity restatement view lost its period".into()))?;
        known_at = Some(if periods.len() > 1 {
            reported_range(&book, &capability, view, selector, periods, last)?.0
        } else {
            crate::issuance::reported_known_at(&book, &capability, view, last)?
        });
    }
    book.prepare_report_history(who, &capability, known_at)??;
    if let Some(seq) = known_at {
        out.known_at(seq);
    }
    let window = if let Some((selector, periods, _)) = &selected {
        let scope = book.read_scope(who, &capability)??;
        scope.admit_whole_book(known_at)??;
        let mut bounds: Option<(DateDay, DateDay)> = None;
        for period in periods {
            let Some(row) = scope.period_at(period, known_at)?? else {
                let at = match known_at {
                    Some(at) => at,
                    None => book.head(&capability)??,
                };
                return Err(fa_journal::Refusal::unknown_period(period, at).into());
            };
            bounds = Some(bounds.map_or((row.start, row.end), |(from, end)| {
                (from.min(row.start), end.max(row.end))
            }));
        }
        let (from, end) =
            bounds.ok_or_else(|| Fail::Internal(format!("`{selector}` resolved to no period")))?;
        let to = DateDay(
            end.0
                .checked_sub(1)
                .ok_or_else(|| Fail::Internal("equity report period end underflow".into()))?,
        );
        out.effective(format!("between:{from}..{to}"));
        GlWindow {
            units: parse_gl_units(args, &book, &capability, known_at)?,
            from,
            to,
            label: args
                .flag("--label")
                .unwrap_or("equity-roll-forward")
                .to_string(),
        }
    } else {
        parse_gl_window(
            args,
            &book,
            &capability,
            out,
            known_at,
            "equity-roll-forward",
        )?
    };
    let named = |flag: &str| -> Vec<VId> {
        args.flag_all(flag)
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|code| account_vid(book.context().book_id, code))
            .collect()
    };
    let request = fa::EquityRollForwardRequest {
        units: window.units,
        label: window.label,
        effective_from: window.from,
        effective_through: window.to,
        known_at,
        issuance_accounts: named("--issuance"),
        distribution_accounts: named("--distribution"),
    };
    if certify {
        let certified = book.certify_equity_roll_forward(who, &capability, &request)??;
        let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
        let expected = certified.certificate.request();
        let expectation = notary::equity_expectation_json(expected);
        let (bytes, retained) = notary::retain_report_artifact_for(
            &mut book,
            &ctx.files,
            args,
            &artifact,
            &capability,
            fa::ReportArtifactExpectation::EquityRollForward(expected),
        )?;
        render_equity_roll_forward(out, &book, &certified.report, Some(&hex(artifact.digest())))?;
        notary::emit_report_artifact_for(
            out,
            args,
            &artifact,
            fa::EQUITY_REPORT_FORMAT,
            &bytes,
            &retained,
            &expectation,
        );
        Ok(())
    } else {
        let report = book.equity_roll_forward(who, &capability, &request)??;
        render_equity_roll_forward(out, &book, &report, None)
    }
}

/// The Statement of Changes in Equity as `equity_roll_forward`: every unit's
/// reconciliation and every classified equity leg it folded.
pub(crate) fn render_equity_roll_forward(
    out: &Out,
    book: &Book,
    report: &fa::EquityRollForwardReport,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let statement = &report.statement;
    out.known_at(CommitSeq(statement.known_at));
    let units = super::units_at_known_at(book, CommitSeq(statement.known_at));
    let units = units.as_ref();
    let mut human = format!(
        "equity roll-forward `{}` ({}..={})",
        statement.label,
        statement.effective_from.render(),
        statement.effective_through.render()
    );
    let mut unit_rows = Vec::with_capacity(statement.units.len());
    for u in &statement.units {
        let fmt = |m: i128| render_amount(Amount::new(fa_money::UnitId(u.unit_id), m), units);
        human.push_str(&format!(
            "\n  {}: opening as reported {} + prior-period adjustments {} = opening as adjusted {}; + net income {} + issuances {} + distributions {} + other {} = closing {}",
            registered_unit_code(fa_money::UnitId(u.unit_id), units)?,
            fmt(u.opening_total_equity)?,
            fmt(u.prior_period_adjustments)?,
            fmt(u.opening_equity_as_adjusted)?,
            fmt(u.net_income)?,
            fmt(u.issuances)?,
            fmt(u.distributions)?,
            fmt(u.other_equity_movements)?,
            fmt(u.closing_total_equity)?,
        ));
        unit_rows.push(obj(vec![
            (
                "unit",
                s(registered_unit_code(fa_money::UnitId(u.unit_id), units)?),
            ),
            (
                "opening_contributed_equity",
                s(fmt(u.opening_contributed_equity)?),
            ),
            (
                "opening_unclosed_earnings",
                s(fmt(u.opening_unclosed_earnings)?),
            ),
            ("opening_total_equity", s(fmt(u.opening_total_equity)?)),
            (
                "prior_period_adjustments",
                s(fmt(u.prior_period_adjustments)?),
            ),
            (
                "opening_equity_as_adjusted",
                s(fmt(u.opening_equity_as_adjusted)?),
            ),
            ("net_income", s(fmt(u.net_income)?)),
            ("issuances", s(fmt(u.issuances)?)),
            ("distributions", s(fmt(u.distributions)?)),
            ("other_equity_movements", s(fmt(u.other_equity_movements)?)),
            ("closing_transfers_net", s(fmt(u.closing_transfers_net)?)),
            ("net_equity_change", s(fmt(u.net_equity_change)?)),
            (
                "closing_contributed_equity",
                s(fmt(u.closing_contributed_equity)?),
            ),
            (
                "closing_unclosed_earnings",
                s(fmt(u.closing_unclosed_earnings)?),
            ),
            ("closing_total_equity", s(fmt(u.closing_total_equity)?)),
            ("tie_out_residual", s(fmt(u.equity_tie_out_residual)?)),
        ]));
    }
    let movements = equity_movements_json(report, units)?;
    out.event_with_certificate(
        "equity_roll_forward",
        vec![
            ("label", s(&statement.label)),
            ("known_at", Json::Int(i128::from(statement.known_at))),
            ("effective_from", s(statement.effective_from.render())),
            ("effective_through", s(statement.effective_through.render())),
            ("units", Json::Arr(unit_rows)),
            ("movement_count", Json::Int(report.movements.len() as i128)),
            ("movements", Json::Arr(movements)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

/// Every original classified leg keeps its original account code, case and
/// source-period citation on both sides of an equity comparison.
pub(crate) fn equity_movements_json(
    report: &fa::EquityRollForwardReport,
    units: &fa_money::UnitRegistry,
) -> Result<Vec<Json>, Fail> {
    let codes: std::collections::BTreeMap<u128, &str> = report
        .accounts
        .iter()
        .map(|a| (a.id, a.code.as_str()))
        .collect();
    let code = |id: u128| {
        codes
            .get(&id)
            .copied()
            .ok_or_else(|| Fail::Internal("equity roll-forward account missing".into()))
    };
    report
        .movements
        .iter()
        .map(|m| {
            let (side, mantissa) = if m.debits > 0 {
                ("debit", m.debits)
            } else {
                ("credit", m.credits)
            };
            Ok(obj(vec![
                ("entry_digest", s(hex(&m.entry_digest))),
                ("leg_index", Json::Int(i128::from(m.leg_index))),
                ("recorded_at", Json::Int(i128::from(m.recorded_seq))),
                ("effective_date", s(m.effective_day.render())),
                ("class", s(m.class.name().unwrap_or("unknown"))),
                (
                    "kind",
                    s(match m.kind {
                        fa::EquityActivityKind::Issuance => "issuance",
                        fa::EquityActivityKind::Distribution => "distribution",
                        fa::EquityActivityKind::ClosingTransfer => "closing_transfer",
                        fa::EquityActivityKind::OtherEquity => "other_equity",
                        fa::EquityActivityKind::PriorPeriodAdjustment => "prior_period_adjustment",
                    }),
                ),
                (
                    "case",
                    m.case_ordinal
                        .map_or(Json::Null, |ordinal| Json::Int(i128::from(ordinal))),
                ),
                (
                    "relates_to",
                    m.relates_to
                        .as_ref()
                        .map_or(Json::Null, |period| s(&period.code)),
                ),
                ("account", s(code(m.account_id)?)),
                ("side", s(side)),
                (
                    "amount",
                    s(render_amount(
                        Amount::new(fa_money::UnitId(m.unit_id), mantissa),
                        units,
                    )?),
                ),
            ]))
        })
        .collect()
}

/// Shared exact presentation for retained comparisons and a case's read-only
/// Post bridge. This helper supplies no certificate identity or assurance.
pub(crate) fn equity_diff_presentation(
    book: &Book,
    report: &fa::EquityRollForwardDiff,
) -> Result<(Vec<Json>, String), Fail> {
    let before = &report.before().statement;
    let after = &report.after().statement;
    let units = super::units_at_known_at(book, CommitSeq(after.known_at));
    let units = units.as_ref();
    let mut human = format!(
        "equity roll-forward diff `{}` ({}..={}) · {} -> {}",
        after.label,
        after.effective_from.render(),
        after.effective_through.render(),
        before.known_at,
        after.known_at,
    );
    let mut unit_rows = Vec::with_capacity(report.units().len());
    for unit in report.units() {
        let id = fa_money::UnitId(unit.unit_id);
        let code = registered_unit_code(id, units)?;
        human.push_str(&format!("\n  {code}: before | after | delta"));
        let mut lines = Vec::with_capacity(unit.lines.len());
        for line in &unit.lines {
            let original = render_amount(Amount::new(id, line.before), units)?;
            let current = render_amount(Amount::new(id, line.after), units)?;
            let delta = render_amount(Amount::new(id, line.delta), units)?;
            human.push_str(&format!(
                "\n    {}: {original} | {current} | {delta}",
                line.code,
            ));
            lines.push(obj(vec![
                ("code", s(line.code)),
                ("before", s(original)),
                ("after", s(current)),
                ("delta", s(delta)),
            ]));
        }
        unit_rows.push(obj(vec![("unit", s(code)), ("lines", Json::Arr(lines))]));
    }
    Ok((unit_rows, human))
}

pub(crate) fn render_equity_roll_forward_diff(
    out: &Out,
    book: &Book,
    report: &fa::EquityRollForwardDiff,
    sources: (&[u8; 32], &[u8; 32]),
    verification_request: &[u8],
    request_file: Option<&str>,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let before = &report.before().statement;
    let after = &report.after().statement;
    let units = super::units_at_known_at(book, CommitSeq(after.known_at));
    let units = units.as_ref();
    out.known_at(CommitSeq(after.known_at));
    let (unit_rows, mut human) = equity_diff_presentation(book, report)?;
    human.push_str(&format!(
        "\nOriginal sources: {} -> {}",
        hex(sources.0),
        hex(sources.1),
    ));
    if let Some(path) = request_file {
        human.push_str(&format!(
            "\nIndependent verification request: {path}; retain it separately for fa-verify --equity-diff-request."
        ));
    }
    out.event_with_certificate(
        "equity_roll_forward_diff",
        vec![
            ("label", s(&after.label)),
            ("before_known_at", Json::Int(i128::from(before.known_at))),
            ("after_known_at", Json::Int(i128::from(after.known_at))),
            ("effective_from", s(after.effective_from.render())),
            ("effective_through", s(after.effective_through.render())),
            ("before_certificate", s(hex(sources.0))),
            ("after_certificate", s(hex(sources.1))),
            ("units", Json::Arr(unit_rows)),
            (
                "before_movement_count",
                Json::Int(report.before().movements.len() as i128),
            ),
            (
                "after_movement_count",
                Json::Int(report.after().movements.len() as i128),
            ),
            (
                "before_movements",
                Json::Arr(equity_movements_json(report.before(), units)?),
            ),
            (
                "after_movements",
                Json::Arr(equity_movements_json(report.after(), units)?),
            ),
            ("verification_request_hex", s(hex(verification_request))),
            ("request_file", request_file.map_or(Json::Null, s)),
        ],
        &human,
        certificate,
    );
    Ok(())
}

#[cfg(test)]
mod indirect_cash_flow_basis_input_tests {
    use super::*;

    fn policy(text: &str) -> Json {
        crate::json::parse(text).expect("test policy JSON")
    }

    #[test]
    fn indirect_rule_and_split_shapes_retain_adjustment_fields() {
        let rules = policy(
            r#"{"name":"indirect","cash_policy":"cash-rules","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"}],"overrides":[],"adjustments":[]}"#,
        );
        let splits = policy(
            r#"{"name":"indirect","cash_policy":"cash-splits","cash_accounts":["1000"],"splits":[{"entry_digest":"entry","leg_index":2,"reason":"Principal and interest","portions":[{"activity":"financing","amount":"100.00 USD"},{"activity":"operating","amount":"10.00 USD"}]}],"adjustments":[]}"#,
        );
        assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_ok());
        assert!(validate_cash_flow_split_policy_fields(&splits, true).is_ok());
        assert!(validate_cash_flow_rules_policy_fields(&rules, false).is_err());
        assert!(validate_cash_flow_split_policy_fields(&splits, false).is_err());
    }

    #[test]
    fn indirect_cash_classification_families_are_exclusive() {
        for text in [
            r#"{"splits":[],"assignments":[],"adjustments":[]}"#,
            r#"{"splits":[],"account_rules":[],"adjustments":[]}"#,
            r#"{"splits":[],"overrides":[],"adjustments":[]}"#,
        ] {
            assert!(validate_cash_flow_split_policy_fields(&policy(text), true).is_err());
        }
        for text in [
            r#"{"account_rules":[],"assignments":[],"adjustments":[]}"#,
            r#"{"account_rules":[],"splits":[],"adjustments":[]}"#,
        ] {
            assert!(validate_cash_flow_rules_policy_fields(&policy(text), true).is_err());
        }
        assert!(
            validate_cash_flow_policy_fields(
                &policy(r#"{"assignments":[],"overrides":[],"adjustments":[]}"#),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn richer_indirect_bases_reject_malformed_adjustments() {
        for adjustments in [
            r#"[{"entry_digest":"entry","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"Depreciation","amout":"20.00 USD"}]"#,
            r#"[7]"#,
            r#"{}"#,
        ] {
            let rules = policy(&format!(
                r#"{{"account_rules":[],"adjustments":{adjustments}}}"#
            ));
            let splits = policy(&format!(r#"{{"splits":[],"adjustments":{adjustments}}}"#));
            assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_err());
            assert!(validate_cash_flow_split_policy_fields(&splits, true).is_err());
        }
    }

    #[test]
    fn richer_indirect_bases_reject_unknown_nested_classification_fields() {
        let rules = policy(
            r#"{"account_rules":[{"account":"4000","activty":"operating"}],"adjustments":[]}"#,
        );
        let overrides = policy(
            r#"{"account_rules":[],"overrides":[{"entry_digest":"entry","leg_index":0,"activity":"operating","amount":"10.00 USD"}],"adjustments":[]}"#,
        );
        let splits = policy(
            r#"{"splits":[{"entry_digest":"entry","leg_index":0,"reason":"Receipt","portions":[{"activity":"operating","amout":"20.00 USD"}]}],"adjustments":[]}"#,
        );
        assert!(validate_cash_flow_rules_policy_fields(&rules, true).is_err());
        assert!(validate_cash_flow_rules_policy_fields(&overrides, true).is_err());
        assert!(validate_cash_flow_split_policy_fields(&splits, true).is_err());
    }

    #[test]
    fn explicit_indirect_shape_and_object_requirement_remain_strict() {
        let explicit = policy(
            r#"{"name":"indirect","cash_policy":"cash","cash_accounts":["1000"],"assignments":[{"entry_digest":"entry","leg_index":0,"activity":"operating"}],"adjustments":[{"entry_digest":"depreciation","leg_index":0,"category":"non_cash","sign":"debit_minus_credit","reason":"Depreciation"}]}"#,
        );
        assert!(validate_cash_flow_policy_fields(&explicit, true).is_ok());
        for text in ["null", "[]", "42"] {
            let doc = policy(text);
            assert!(validate_cash_flow_policy_fields(&doc, true).is_err());
            assert!(validate_cash_flow_rules_policy_fields(&doc, true).is_err());
            assert!(validate_cash_flow_split_policy_fields(&doc, true).is_err());
        }
    }
}
