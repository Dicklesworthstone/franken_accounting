//! Chapter 03, exactness: fa-money's registered allocation laws through the
//! law-bound request path (`AllocationRequest::execute`), portable
//! allocation receipts and their replay, conversion with the exact quotient
//! the rounding law decides on, invoice tax per line or per invoice,
//! functional-currency valuation with its residual, and straight-line
//! schedules that round the cumulative amount once.

use fa_money::allocation::{
    AllocationBracket, AllocationMethod, AllocationOutcome, AllocationRequest, AllocationTarget,
    MAX_ALLOCATION_TARGETS, pro_rata_residual_to_named,
};
use fa_money::wide::U256;
use fa_money::valuation::LegValue;
use fa_money::{
    Amount, ArithmeticBudget, BudgetLimits, Rate, RoundingLaw, Side, UnitId, UnitRegistry,
};

use crate::json::{Json, Out};
use crate::{R, amount_of, amounts, hex, list_u128, u128_of, units};

pub fn handle(op: &str, req: &Json, out: &mut Out) -> Option<R> {
    Some(match op {
        "exact.allocate" => allocate(req, out),
        "exact.chargeback" => chargeback(req, out),
        "exact.fx" => fx(req, out),
        "exact.invoice" => invoice(req, out),
        "exact.schedule" => schedule(req, out),
        _ => return None,
    })
}

fn law_of(name: Option<&str>) -> Result<RoundingLaw, String> {
    let name = name.unwrap_or("HalfEven");
    RoundingLaw::from_name(name).ok_or_else(|| format!("`{name}` is not a registered rounding law"))
}

fn unit_of(reg: &UnitRegistry, code: &str) -> Result<UnitId, String> {
    reg.lookup(code).ok_or_else(|| format!("unknown unit `{code}`"))
}

fn scale_of(reg: &UnitRegistry, unit: UnitId) -> u32 {
    reg.get(unit).map_or(0, |u| u32::from(u.scale))
}

/// `"<decimal>"` in `unit`, parsed exactly by fa-money (digits beyond the
/// unit's scale are refused, never rounded).
fn parse_in(reg: &UnitRegistry, text: &str, unit: &str) -> Result<Amount, String> {
    Amount::parse(&format!("{} {unit}", text.trim()), reg).map_err(|e| format!("`{text}`: {e:?}"))
}

fn targets(basis: &[u128]) -> Vec<AllocationTarget> {
    basis
        .iter()
        .enumerate()
        .map(|(i, b)| AllocationTarget {
            id: i as u128 + 1,
            basis: *b,
        })
        .collect()
}

fn outcome(out: &mut Out, law: &str, r: Result<AllocationOutcome, String>) {
    out.obj().s("law", law);
    match r {
        Ok(o) => {
            amounts(out, "shares", o.shares());
            if let Some(p) = o.pro_rata() {
                amounts(out, "rounded", &p.rounded_shares);
                out.big("residual", p.residual.mantissa)
                    .n("recipient", p.residual_target as i64)
                    .s("rounding", p.rounding_law.name());
            }
        }
        Err(e) => {
            out.s("error", &e);
        }
    }
    out.end_obj();
}

/// Every registered allocation law over one total, each executed through
/// `AllocationRequest::execute` (which checks the law against the registry
/// catalog and re-proves conservation in 256 bits before returning), and
/// every rounding law applied independently per line (the pro-rata
/// transcript) with fa-money's own final shares.
fn allocate(req: &Json, out: &mut Out) -> R {
    let total = amount_of(req, "total", "unit")?;
    let weights = list_u128(req, "weights")?;
    let n = weights.len();
    let recipient = usize::try_from(req.int("recipient").unwrap_or(0)).map_err(|_| "recipient")?;
    let run = |method: AllocationMethod, basis: Vec<u128>| -> Result<AllocationOutcome, String> {
        AllocationRequest {
            total,
            method,
            targets: targets(&basis),
        }
        .execute()
        .map_err(|e| e.to_string())
    };
    out.arr_at("laws");
    outcome(out, "LargestRemainder", run(AllocationMethod::LargestRemainder, weights.clone()));
    outcome(
        out,
        "ProRataResidualToNamed",
        run(
            AllocationMethod::ProRataResidualToNamed {
                rounding: law_of(req.str("rounding"))?,
                recipient: recipient as u128 + 1,
            },
            weights.clone(),
        ),
    );
    let caps = list_u128(req, "caps")?;
    if caps.len() == n {
        outcome(out, "Waterfall", run(AllocationMethod::Waterfall, caps));
    }
    let mut brackets = Vec::new();
    for b in req.arr("brackets") {
        brackets.push(AllocationBracket {
            upper_bound: u128_of(b.get("upper").ok_or("bracket upper")?, "upper")?,
            weights: b
                .arr("weights")
                .iter()
                .map(|w| u128_of(w, "weight"))
                .collect::<Result<_, _>>()?,
        });
    }
    if !brackets.is_empty() {
        outcome(out, "Tiered", run(AllocationMethod::Tiered { brackets }, vec![1; n]));
    }
    outcome(out, "EqualSplitResidualFirst", run(AllocationMethod::EqualSplitResidualFirst, vec![1; n]));
    let quantities = list_u128(req, "quantities")?;
    let values = list_u128(req, "values")?;
    if quantities.len() == n && values.len() == n {
        outcome(
            out,
            "ByUnitsThenValue",
            run(AllocationMethod::ByUnitsThenValue { values }, quantities),
        );
    }
    out.end_arr();
    out.arr_at("by_law");
    for law in RoundingLaw::ALL {
        out.obj().s("law", law.name());
        match pro_rata_residual_to_named(total, &weights, recipient.min(n.saturating_sub(1)), law) {
            Ok(p) => {
                amounts(out, "rounded", &p.rounded_shares);
                amounts(out, "shares", &p.shares);
                out.big("residual", p.residual.mantissa);
            }
            Err(e) => {
                out.s("error", &e.to_string());
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// A shared-services charge spread over many cost centres by headcount:
/// largest remainder (where each leftover minor unit went), independent
/// per-line rounding (what it leaves unallocated), and the allocation
/// receipt: its canonical bytes, a replay, and two forgeries that keep the
/// total and are refused anyway.
fn chargeback(req: &Json, out: &mut Out) -> R {
    let reg = units();
    let code = req.str("unit").unwrap_or("USD");
    let total = parse_in(&reg, req.str("total").ok_or("chargeback total")?, code)?;
    let heads = list_u128(req, "weights")?;
    let n = heads.len();
    if n == 0 {
        return Err("no cost centres".into());
    }
    let naive_law = law_of(req.str("rounding"))?;
    out.big("total", total.mantissa)
        .n("scale", i64::from(scale_of(&reg, total.unit)))
        .n("max_targets", MAX_ALLOCATION_TARGETS as i64);
    let request = AllocationRequest {
        total,
        method: AllocationMethod::LargestRemainder,
        targets: targets(&heads),
    };
    let lr = request.execute().map_err(|e| e.to_string())?;
    amounts(out, "shares", lr.shares());
    // The floor of every exact share: largest remainder adds one minor unit
    // to the targets with the largest fractional remainders.
    let floor = pro_rata_residual_to_named(total, &heads, 0, RoundingLaw::Floor)
        .map_err(|e| e.to_string())?;
    amounts(out, "floor", &floor.rounded_shares);
    let naive = pro_rata_residual_to_named(total, &heads, 0, naive_law).map_err(|e| e.to_string())?;
    amounts(out, "naive", &naive.rounded_shares);
    out.big("naive_residual", naive.residual.mantissa);
    // Every rounding law's per-line residual, for the summary strip.
    out.arr_at("residuals");
    for law in RoundingLaw::ALL {
        if let Ok(p) = pro_rata_residual_to_named(total, &heads, 0, law) {
            out.obj()
                .s("law", law.name())
                .big("residual", p.residual.mantissa)
                .end_obj();
        }
    }
    out.end_arr();
    // The receipt and its replay.
    let request_bytes = request.canonical_bytes().map_err(|e| e.to_string())?;
    let receipt = lr.receipt_bytes().map_err(|e| e.to_string())?;
    out.n("request_bytes", request_bytes.len() as i64)
        .n("receipt_bytes", receipt.len() as i64)
        .s("receipt_blake3", &hex(&fa_verify::blake3::hash(&receipt)))
        .s("receipt_head", &hex(&receipt[..receipt.len().min(48)]));
    let verdict = |r: Result<AllocationOutcome, fa_money::allocation::AllocationError>| match r {
        Ok(_) => "replayed".to_string(),
        Err(e) => e.to_string(),
    };
    out.s("replay", &verdict(AllocationOutcome::replay_receipt_for(&receipt, &request)));
    // Forgery 1: one minor unit moved between two cost centres in the
    // receipt's share list. The total still foots.
    let from = usize::try_from(req.int("from").unwrap_or(0)).map_err(|_| "from")?.min(n - 1);
    let to = usize::try_from(req.int("to").unwrap_or(1)).map_err(|_| "to")?.min(n - 1);
    let at = |i: usize| 17 + 4 + 4 + request_bytes.len() + 4 + 16 * i;
    let mut forged = receipt.clone();
    let bump = |bytes: &mut [u8], i: usize, by: i128| {
        let range = at(i)..at(i) + 16;
        let mut m = [0u8; 16];
        m.copy_from_slice(&bytes[range.clone()]);
        let v = i128::from_le_bytes(m) + by;
        bytes[range].copy_from_slice(&v.to_le_bytes());
    };
    bump(&mut forged, from, -1);
    bump(&mut forged, to, 1);
    out.s("forged_shares", &verdict(AllocationOutcome::replay_receipt_for(&forged, &request)));
    // Forgery 2: the publisher moved one head between the same two cost
    // centres and published an honest receipt of that request. The
    // recipient replays it against the basis it selected independently.
    let mut moved = heads.clone();
    if moved[from] > 0 {
        moved[from] -= 1;
        moved[to] += 1;
    }
    let substituted = AllocationRequest {
        total,
        method: AllocationMethod::LargestRemainder,
        targets: targets(&moved),
    };
    let substituted_receipt = substituted
        .execute()
        .and_then(|o| o.receipt_bytes())
        .map_err(|e| e.to_string())?;
    out.s(
        "substituted_basis",
        &verdict(AllocationOutcome::replay_receipt_for(&substituted_receipt, &request)),
    );
    Ok(())
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// One conversion under all nine rounding laws (`Amount::convert`: exact
/// rationals under a metered budget), each checked against the oracle's
/// separate arithmetic, with the exact quotient the laws round: `q + r/d`
/// minor units of the target, and its decimal expansion.
fn fx(req: &Json, out: &mut Out) -> R {
    let reg = units();
    let from = amount_of(req, "m", "from")?;
    let to = unit_of(&reg, req.str("to").unwrap_or("USD"))?;
    let num = u128_of(req.get("rate_num").ok_or("rate_num")?, "rate_num")?;
    let den = u128_of(req.get("rate_den").ok_or("rate_den")?, "rate_den")?;
    if den == 0 {
        return Err("a rate's denominator cannot be zero".into());
    }
    let (fs, ts) = (scale_of(&reg, from.unit), scale_of(&reg, to));
    out.n("from_scale", i64::from(fs)).n("to_scale", i64::from(ts));
    // The exact quotient, as Amount::convert forms it: the common power of
    // ten cancelled first.
    let (up, down) = if ts >= fs { (10u128.pow(ts - fs), 1) } else { (1, 10u128.pow(fs - ts)) };
    let mag = from.mantissa.unsigned_abs();
    let n_wide = U256::from_product(mag, num).checked_mul_u128(up).ok_or("quotient overflows")?;
    let d_wide = U256::from_product(den, down);
    let (q, r) = n_wide.checked_div_rem(d_wide).ok_or("zero divisor")?;
    if let (Some(q), Some(r), Some(d)) = (q.to_u128(), r.to_u128(), d_wide.to_u128()) {
        let g = gcd(r, d).max(1);
        out.s("q", &q.to_string())
            .s("r", &(r / g).to_string())
            .s("d", &(d / g).to_string())
            .b("negative", from.mantissa < 0);
        // Long division of the remainder: up to 30 digits past the target's
        // last minor unit.
        let mut digits = String::new();
        let mut rem = U256::from_u128(r);
        for _ in 0..30 {
            if rem.is_zero() {
                break;
            }
            let (dq, dr) = rem
                .checked_mul_u128(10)
                .and_then(|x| x.checked_div_rem(d_wide))
                .ok_or("digit")?;
            digits.push(char::from(b'0' + dq.to_u128().unwrap_or(0) as u8));
            rem = dr;
        }
        out.s("digits", &digits).b("terminates", rem.is_zero());
    }
    let cx = asupersync::Cx::detached_cancel_context();
    out.arr_at("laws");
    for law in RoundingLaw::ALL {
        let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(10_000_000, 0), 8192);
        let rate = Rate::new(&mut budget, num, den).map_err(|e| format!("{e:?}"))?;
        out.obj().s("law", law.name());
        match from.convert(&mut budget, to, &rate, law, &reg) {
            Ok(a) => {
                out.big("m", a.mantissa);
                let oracle = fa_reference::fx::round_convert(
                    from.mantissa.abs(),
                    fs as u8,
                    ts as u8,
                    num,
                    den,
                    law.name(),
                );
                match oracle {
                    Ok(m) if from.mantissa >= 0 => {
                        out.big("oracle", m).b("agree", m == a.mantissa);
                    }
                    _ => {
                        out.null("oracle");
                    }
                }
            }
            Err(e) => {
                out.s("error", &format!("{e:?}"));
            }
        }
        out.end_obj();
    }
    out.end_arr();
    Ok(())
}

/// An invoice's tax two ways: rounded on every line and summed, or rounded
/// once per tax rate on the invoice's net. Then the per-invoice entry's legs,
/// valued into the functional currency by `value_legs`, which absorbs the
/// rounding residual into one designated converted leg instead of adding a
/// leg; beside it, the same legs converted one by one.
fn invoice(req: &Json, out: &mut Out) -> R {
    let reg = units();
    let code = req.str("unit").unwrap_or("JPY");
    let unit = unit_of(&reg, code)?;
    let law = law_of(req.str("law"))?;
    let cx = asupersync::Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&cx, BudgetLimits::uniform(50_000_000, 0), 1 << 16);
    let err = |e: fa_money::AmountError| format!("{e:?}");
    // Tax rates by group, as exact fractions.
    let mut groups: Vec<(String, Rate, u128, u128, String, String)> = Vec::new();
    for g in req.arr("rates") {
        let name = g.str("name").ok_or("rate name")?.to_string();
        let num = u128_of(g.get("num").ok_or("rate num")?, "num")?;
        let den = u128_of(g.get("den").ok_or("rate den")?, "den")?;
        let rate = Rate::new(&mut budget, num, den).map_err(|e| format!("{e:?}"))?;
        // The credit the charge goes to: a tax payable by default, or what the
        // caller names (a service charge is revenue or a staff payable).
        let account = g.str("account").unwrap_or("2300").to_string();
        let label = g.str("label").map_or_else(|| format!("Tax payable {name}"), str::to_string);
        groups.push((name, rate, num, den, account, label));
    }
    let mut lines = Vec::new();
    for l in req.arr("lines") {
        let amount = parse_in(&reg, l.str("amount").ok_or("line amount")?, code)?;
        let group = groups
            .iter()
            .position(|g| Some(g.0.as_str()) == l.str("rate"))
            .ok_or("line names an undeclared tax rate")?;
        lines.push((amount, group));
    }
    out.n("scale", i64::from(scale_of(&reg, unit)));
    // Per line, under the chosen law.
    out.arr_at("lines");
    let mut line_tax = vec![0i128; groups.len()];
    for (amount, g) in &lines {
        let tax = amount.mul_rate(&mut budget, &groups[*g].1, law).map_err(err)?;
        line_tax[*g] += tax.mantissa;
        out.obj().big("net", amount.mantissa).n("group", *g as i64).big("tax", tax.mantissa).end_obj();
    }
    out.end_arr();
    // Per group, once.
    let mut net = vec![0i128; groups.len()];
    for (amount, g) in &lines {
        net[*g] += amount.mantissa;
    }
    let mut invoice_tax = Vec::new();
    out.arr_at("groups");
    for (i, (name, rate, num, den, ..)) in groups.iter().enumerate() {
        let tax = Amount::new(unit, net[i]).mul_rate(&mut budget, rate, law).map_err(err)?;
        invoice_tax.push(tax.mantissa);
        out.obj()
            .s("name", name)
            .s("rate", &format!("{num}/{den}"))
            .big("net", net[i])
            .big("per_line", line_tax[i])
            .big("per_invoice", tax.mantissa)
            .end_obj();
    }
    out.end_arr();
    // Every law, both ways, totals only.
    out.arr_at("by_law");
    for l in RoundingLaw::ALL {
        let (mut per_line, mut per_invoice) = (0i128, 0i128);
        for (amount, g) in &lines {
            per_line += amount.mul_rate(&mut budget, &groups[*g].1, l).map_err(err)?.mantissa;
        }
        for (i, g) in groups.iter().enumerate() {
            per_invoice += Amount::new(unit, net[i]).mul_rate(&mut budget, &g.1, l).map_err(err)?.mantissa;
        }
        out.obj()
            .s("law", l.name())
            .big("per_line", per_line)
            .big("per_invoice", per_invoice)
            .end_obj();
    }
    out.end_arr();
    // The per-invoice entry: Dr receivable gross; Cr revenue and Cr tax per group.
    let gross: i128 = net.iter().sum::<i128>() + invoice_tax.iter().sum::<i128>();
    let mut legs = vec![LegValue {
        side: Side::Debit,
        amount: Amount::new(unit, gross),
    }];
    let mut names = vec![("1200".to_string(), "Receivables".to_string())];
    for (i, g) in groups.iter().enumerate() {
        legs.push(LegValue { side: Side::Credit, amount: Amount::new(unit, net[i]) });
        names.push(("4000".into(), format!("Revenue {}", g.0)));
    }
    for (i, g) in groups.iter().enumerate() {
        legs.push(LegValue { side: Side::Credit, amount: Amount::new(unit, invoice_tax[i]) });
        names.push((g.4.clone(), g.5.clone()));
    }
    let Some(base_code) = req.str("base") else {
        return Ok(());
    };
    let base = unit_of(&reg, base_code)?;
    let fx_law = law_of(req.str("fx_law"))?;
    let num = u128_of(req.get("fx_num").ok_or("fx_num")?, "fx_num")?;
    let den = u128_of(req.get("fx_den").ok_or("fx_den")?, "fx_den")?;
    let rate = Rate::new(&mut budget, num, den).map_err(|e| format!("{e:?}"))?;
    out.n("base_scale", i64::from(scale_of(&reg, base)));
    let valued = fa_money::value_legs(&mut budget, &legs, base, &rate, fx_law, &reg);
    out.arr_at("legs");
    for (i, leg) in legs.iter().enumerate() {
        let alone = leg
            .amount
            .convert(&mut budget, base, &rate, fx_law, &reg)
            .map_err(err)?;
        out.obj()
            .s("account", &names[i].0)
            .s("name", &names[i].1)
            .s("side", if leg.side == Side::Debit { "D" } else { "C" })
            .big("m", leg.amount.mantissa)
            .big("alone", alone.mantissa);
        if let Ok(v) = &valued {
            out.big("base", v.base_amounts[i].mantissa);
        }
        out.end_obj();
    }
    out.end_arr();
    match valued {
        Ok(v) => {
            out.big("base_debits", v.base_debits.mantissa)
                .big("base_credits", v.base_credits.mantissa);
            if let Some((leg, by)) = v.residual {
                out.obj_at("residual").n("leg", leg as i64).big("by", by).end_obj();
            }
        }
        Err(e) => {
            out.s("valuation_refused", &e.to_string());
        }
    }
    Ok(())
}

/// Straight-line depreciation or amortization (plan §10.2): fa-money rounds
/// the cumulative amount through each period once, and each period's charge
/// is the difference, so the schedule ends exactly at cost less salvage.
/// Beside it, the installment rounded on its own and repeated.
fn schedule(req: &Json, out: &mut Out) -> R {
    let reg = units();
    let code = req.str("unit").unwrap_or("USD");
    let cost = parse_in(&reg, req.str("cost").ok_or("cost")?, code)?;
    let salvage = parse_in(&reg, req.str("salvage").unwrap_or("0"), code)?;
    let life = u32::try_from(req.int("life").unwrap_or(12)).map_err(|_| "life")?;
    if life == 0 || life > 600 {
        return Err("a life of 1 to 600 periods".into());
    }
    let law = law_of(req.str("law"))?;
    let err = |e: fa_money::straight_line::StraightLineError| e.to_string();
    out.big("basis", cost.mantissa - salvage.mantissa)
        .n("scale", i64::from(scale_of(&reg, cost.unit)));
    let mut cumulative = Vec::new();
    for k in 0..=life {
        cumulative.push(fa_money::straight_line::cumulative(cost, salvage, k, life, law).map_err(err)?.mantissa);
    }
    out.arr_at("cumulative");
    for c in &cumulative {
        out.item_big(*c);
    }
    out.end_arr();
    // The installment rounded once and repeated: what it books by the end.
    let one = fa_money::straight_line::cumulative(cost, salvage, 1, life, law).map_err(err)?.mantissa;
    out.big("installment", one);
    out.arr_at("by_law");
    for l in RoundingLaw::ALL {
        let first = fa_money::straight_line::cumulative(cost, salvage, 1, life, l).map_err(err)?.mantissa;
        let last = fa_money::straight_line::cumulative(cost, salvage, life, life, l).map_err(err)?.mantissa;
        out.obj()
            .s("law", l.name())
            .big("installment", first)
            .big("repeated", first * i128::from(life))
            .big("cumulative_end", last)
            .end_obj();
    }
    out.end_arr();
    Ok(())
}
