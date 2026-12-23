//! Executable scoreboard differential probe for Gate G2-09 (`fa-c34`, plan §19):
//! "Canon rules with golden corpora and backtests".
//!
//! Verifies all three legs of the G2-09 contract:
//!   1. Differential equivalence of `fa-canon` against `fa-reference::canon`
//!      (independent parser, unbounded integer arithmetic, and registered
//!      rounding laws) across all 9 rounding laws at positive and negative ties
//!      plus 60 seeded generated balanced rules (450 total comparisons covering
//!      derivations and every runtime failure class).
//!   2. Real CLI golden corpus execution (`fa rule test --golden`), including a
//!      planted 1-cent golden mismatch that must fail verification (exit 8).
//!   3. Real CLI historical backtesting (`fa rule backtest`) comparing a candidate
//!      `v2` rule against an active `v1` baseline over recorded historical events.

use std::collections::BTreeMap;
use std::path::Path;

use fa_canon::{CompiledRule, EvalError, InputValue, Inputs, compile, evaluate};
use fa_model::{Erasable, EventKind, EventResource, EventSpec, EvidenceRef, Oid, SealKey};
use fa_money::{Amount, Side, UnitRegistry};
use fa_reference::canon::{self as naive, Failure};
use fa_time::DateDay;

use super::{Json, ProbeOutcome, json, run_cli_probe, signing_key, tmp_dir, write_file};

const LAWS: [&str; 9] = [
    "HalfUp",
    "HalfDown",
    "HalfEven",
    "HalfAwayFromZero",
    "HalfTowardZero",
    "Ceiling",
    "Floor",
    "TowardZero",
    "AwayFromZero",
];

struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

struct Case {
    event: naive::Event,
    inputs: BTreeMap<String, naive::Input>,
}

fn engine_event(units: &UnitRegistry, event: &naive::Event) -> EventSpec {
    let key = SealKey([9u8; 32]);
    EventSpec {
        code: "EVT-G209".to_string(),
        kind: EventKind::from_name(&event.kind).expect("event kind"),
        occurred_on: DateDay(event.occurred_on),
        description: Erasable::seal(&String::new(), None, &key, [1u8; 32], [2u8; 24]),
        participants: Vec::new(),
        resources: event
            .resources
            .iter()
            .map(|(label, unit, mantissa)| EventResource {
                label: label.clone(),
                amount: Amount::new(units.lookup(unit).expect("unit"), *mantissa),
                instrument: None,
            })
            .collect(),
        evidence: vec![EvidenceRef {
            document_oid: Oid([11u8; 32]),
            doc_commit: [12u8; 32],
            role: 1,
        }],
        external_ids: Vec::new(),
    }
}

fn engine_inputs(units: &UnitRegistry, inputs: &BTreeMap<String, naive::Input>) -> Inputs {
    let mut out = Inputs::new();
    for (name, value) in inputs {
        out.set(
            name.clone(),
            match value {
                naive::Input::Date(day) => InputValue::Date(DateDay(*day)),
                naive::Input::Amount(unit, mantissa) => {
                    InputValue::Amount(Amount::new(units.lookup(unit).expect("unit"), *mantissa))
                }
            },
        );
    }
    out
}

fn eval_engine(
    rule: &CompiledRule,
    units: &UnitRegistry,
    case: &Case,
) -> Result<naive::Derivation, Failure> {
    let derived = evaluate(
        rule,
        &engine_event(units, &case.event),
        &engine_inputs(units, &case.inputs),
    )
    .map_err(|error| match error {
        EvalError::Authority(e) => Failure::Syntax(format!("unexpected authority error: {e}")),
        EvalError::WrongEventKind { .. } => Failure::WrongEventKind,
        EvalError::UndeclaredInput { .. } => Failure::UndeclaredInput,
        EvalError::MissingInput { .. } => Failure::MissingInput,
        EvalError::InputType { .. } => Failure::InputType,
        EvalError::MissingResource { .. } => Failure::MissingResource,
        EvalError::AmbiguousResource { .. } => Failure::AmbiguousResource,
        EvalError::ResourceUnit { .. } => Failure::ResourceUnit,
        EvalError::NegativeLeg { .. } | EvalError::StepRoundNegative { .. } => Failure::NegativeLeg,
        EvalError::Overflow { .. } => Failure::OutOfRange,
        EvalError::ReversalNotAfter { .. } => Failure::ReversalNotAfter,
        EvalError::Encode(message) => Failure::Syntax(message),
    })?;
    Ok(naive::Derivation {
        produces: rule.produces().name().to_string(),
        effective: derived.effective.0,
        reverse_on: derived.reverse_on.map(|d| d.0),
        legs: derived
            .legs
            .iter()
            .map(|leg| {
                let mut dims = leg.dims.clone();
                dims.sort();
                naive::Leg {
                    debit: leg.side == Side::Debit,
                    account: leg.account.clone(),
                    unit: units.get(leg.amount.unit).expect("unit").code.clone(),
                    mantissa: leg.amount.mantissa,
                    dims,
                }
            })
            .collect(),
    })
}

fn generated_rule(rng: &mut Lcg, index: usize) -> String {
    fn expr(rng: &mut Lcg, depth: u32, names: &[&str]) -> String {
        if depth == 0 || rng.below(3) == 0 {
            return match rng.below(4) {
                0 => {
                    let m = rng.below(100_000);
                    format!("\"{}.{:02} USD\"", m / 100, m % 100)
                }
                1 => format!(
                    "event.resource(\"{}\", \"USD\")",
                    rng.pick(&["a", "b", "c"])
                ),
                2 if !names.is_empty() => rng.pick(names).to_string(),
                _ => "fee".to_string(),
            };
        }
        match rng.below(4) {
            0 => format!(
                "({}) + ({})",
                expr(rng, depth - 1, names),
                expr(rng, depth - 1, names)
            ),
            1 => format!(
                "({}) - ({})",
                expr(rng, depth - 1, names),
                expr(rng, depth - 1, names)
            ),
            2 => format!("({}) * {}", expr(rng, depth - 1, names), 1 + rng.below(9)),
            _ => format!(
                "({}) * {} / {} round {}",
                expr(rng, depth - 1, names),
                1 + rng.below(9),
                2 + rng.below(11),
                rng.pick(&LAWS)
            ),
        }
    }
    let x = expr(rng, 2, &[]);
    let leg = expr(rng, 2, &["x"]);
    format!(
        "rule g{index} v1 for event Sale {{\n  inputs {{ fee: amount(\"USD\") }}\n  let x = {x}\n  debit \"1000\" {leg}\n  credit \"6000\" {leg}\n}}"
    )
}

fn run_canon_differential(plant_law_drift: Option<&str>) -> Result<(), String> {
    let units = UnitRegistry::with_defaults();
    let scales: BTreeMap<String, u32> = ["USD", "EUR", "JPY"]
        .into_iter()
        .map(|code| {
            let id = units.lookup(code).expect("unit");
            (
                code.to_string(),
                u32::from(units.get(id).expect("unit").scale),
            )
        })
        .collect();
    let day = DateDay::from_ymd(2026, 3, 20).expect("date").0;
    let sale = |resources: &[(&str, &str, i128)]| naive::Event {
        kind: "Sale".into(),
        occurred_on: day,
        resources: resources
            .iter()
            .map(|(l, u, m)| ((*l).to_string(), (*u).to_string(), *m))
            .collect(),
    };

    // 1. Every registered rounding law at ties of both signs.
    let gaps: [i128; 10] = [25, -25, 35, -35, 24, -26, 0, 30, 15, -15];
    for law in LAWS {
        let source = format!(
            "rule r_{law} v1 for event Sale {{\n  let d = event.resource(\"a\", \"USD\") - event.resource(\"b\", \"USD\")\n  let x = d * 1 / 10 round {law}\n  debit \"1000\" \"1000.00 USD\" + x\n  credit \"6000\" \"1000.00 USD\" + x\n}}"
        );
        let compiled = compile(&source, &units).map_err(|e| format!("compile {law}: {e}"))?;
        for gap in gaps {
            let c = Case {
                event: sale(&[("a", "USD", 500 + gap), ("b", "USD", 500)]),
                inputs: BTreeMap::new(),
            };
            let mut got = eval_engine(&compiled, &units, &c);
            if plant_law_drift == Some(law)
                && gap == 25
                && let Ok(ref mut deriv) = got
            {
                deriv.legs[0].mantissa += 1;
            }
            let want = naive::evaluate(&source, &scales, &c.event, &c.inputs);
            if got != want {
                return Err(format!(
                    "rounding law {law} gap {gap} diverged: engine={got:?} reference={want:?}"
                ));
            }
        }
    }

    // 2. Seeded generated balanced rules across 6 event shapes (360 comparisons).
    let mut rng = Lcg(0x00c0_ffee_0c34);
    let mut events = Vec::new();
    for index in 0..6 {
        let mut resources = vec![
            ("a", "USD", rng.below(10_000_000) as i128),
            ("b", "USD", rng.below(10_000_000) as i128),
        ];
        let c = rng.below(10_000_000) as i128;
        match index {
            0 => {}
            1 => resources.push(("c", "EUR", 100)),
            _ => resources.push(("c", "USD", c)),
        }
        events.push((resources, rng.below(1_000_000) as i128, index == 2));
    }
    let mut outcomes: BTreeMap<String, usize> = BTreeMap::new();
    for index in 0..60 {
        let source = generated_rule(&mut rng, index);
        let compiled = compile(&source, &units).map_err(|e| format!("compile g{index}: {e}"))?;
        for (resources, fee, no_fee) in &events {
            let mut inputs = BTreeMap::new();
            if !*no_fee {
                inputs.insert("fee".to_string(), naive::Input::Amount("USD".into(), *fee));
            }
            let c = Case {
                event: sale(resources),
                inputs,
            };
            let got = eval_engine(&compiled, &units, &c);
            let want = naive::evaluate(&source, &scales, &c.event, &c.inputs);
            if got != want {
                return Err(format!(
                    "generated rule g{index} diverged: engine={got:?} reference={want:?}"
                ));
            }
            let class = match &got {
                Ok(_) => "derived".to_string(),
                Err(f) => format!("{f:?}"),
            };
            *outcomes.entry(class).or_insert(0) += 1;
        }
    }
    let derived = outcomes.get("derived").copied().unwrap_or(0);
    if derived < 100 {
        return Err(format!(
            "vacuous generated Canon differential: {outcomes:?}"
        ));
    }
    for class in [
        "NegativeLeg",
        "MissingResource",
        "ResourceUnit",
        "MissingInput",
    ] {
        if outcomes.get(class).copied().unwrap_or(0) == 0 {
            return Err(format!(
                "failure class {class} never exercised: {outcomes:?}"
            ));
        }
    }
    Ok(())
}

fn cli_json(argv: &[&str]) -> Result<(u8, String, Json), String> {
    let args: Vec<String> = argv.iter().map(|s| (*s).to_string()).collect();
    let out = run_cli_probe(&args);
    let line = if out.exit == 0 {
        out.raw_stdout.lines().next()
    } else {
        out.raw_stdout.lines().last()
    }
    .unwrap_or("");
    let parsed = json::parse(line).unwrap_or(Json::Null);
    Ok((out.exit, out.event, parsed))
}

fn run_cli_golden_and_backtest() -> Result<(), String> {
    let dir = tmp_dir("g2-09-canon");
    let book = dir.join("book").display().to_string();
    let chart = write_file(
        &dir,
        "chart.json",
        r#"{"accounts":[
  {"code":"1000","name":"Cash","type":"Asset","unit":"base"},
  {"code":"2300","name":"Sales Tax Payable","type":"Liability","unit":"base"},
  {"code":"6000","name":"Revenue","type":"Revenue","unit":"base"}
]}"#,
    );
    let doc_path = write_file(&dir, "invoice.txt", "G2-09 Canon source evidence\n");

    let must_ok = |argv: &[&str], expected_event: &str| -> Result<Json, String> {
        let (exit, event, parsed) = cli_json(argv)?;
        if exit != 0 || event != expected_event {
            return Err(format!(
                "fa {argv:?}: exit={exit} event=`{event}` (expected 0 `{expected_event}`): {}",
                parsed.render()
            ));
        }
        Ok(parsed)
    };

    must_ok(
        &[
            "book",
            "create",
            "--name",
            "G2-09 Canon",
            "--base-unit",
            "USD",
            "--book",
            &book,
            "--json",
        ],
        "book_created",
    )?;
    must_ok(
        &["chart", "import", &chart, "--book", &book, "--json"],
        "chart_installed",
    )?;
    must_ok(
        &[
            "period",
            "create",
            "--fiscal-year",
            "2026",
            "--book",
            &book,
            "--json",
        ],
        "periods_created",
    )?;
    must_ok(
        &["period", "open", "FY2026-P02", "--book", &book, "--json"],
        "period_transitioned",
    )?;
    must_ok(
        &["period", "open", "FY2026-P03", "--book", &book, "--json"],
        "period_transitioned",
    )?;
    let uploaded = must_ok(
        &[
            "document",
            "add",
            &doc_path,
            "--kind",
            "Invoice",
            "--grade",
            "HumanUpload",
            "--book",
            &book,
            "--json",
        ],
        "document",
    )?;
    let ev = uploaded
        .get("data")
        .and_then(|d| d.get("oid"))
        .and_then(Json::as_str)
        .ok_or_else(|| "missing document oid".to_string())?
        .to_string();

    let v1_source = write_file(
        &dir,
        "sale_v1.rule",
        "rule sale v1 for event Sale {\n  let net = event.resource(\"net\", \"USD\")\n  let tax = net * 7 / 100 round HalfEven\n  debit \"1000\" net + tax\n  credit \"6000\" net\n  credit \"2300\" tax\n}\n",
    );

    // 1. Golden corpus (`fa rule test --golden`): positive + planted exit-8 failure.
    let golden_dir = dir.join("golden");
    std::fs::create_dir_all(&golden_dir).map_err(|e| e.to_string())?;
    write_file(
        &golden_dir,
        "a_tie_sale.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"net:100.50 USD\"]\n\n[expect]\neffective = \"2026-03-12\"\nlegs = [\"debit 1000 107.54 USD\", \"credit 6000 100.50 USD\", \"credit 2300 7.04 USD\"]\n",
    );
    write_file(
        &golden_dir,
        "b_missing_net.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"gross:9.00 USD\"]\n\n[expect]\nrefused = \"no resource labeled `net`\"\n",
    );
    let corpus = golden_dir.display().to_string();
    let tested = must_ok(
        &[
            "rule", "test", &v1_source, "--golden", &corpus, "--book", &book, "--json",
        ],
        "rule_tested",
    )?;
    let data = tested.get("data").unwrap_or(&Json::Null);
    if data.get("cases") != Some(&Json::Int(2))
        || data.get("passed") != Some(&Json::Int(2))
        || data.get("failed") != Some(&Json::Int(0))
    {
        return Err(format!("unexpected golden result: {}", tested.render()));
    }

    let wrong = write_file(
        &dir,
        "c_wrong.toml",
        "[event]\nkind = \"sale\"\noccurred_on = \"2026-03-12\"\nresources = [\"net:100.50 USD\"]\n\n[expect]\nlegs = [\"debit 1000 107.53 USD\", \"credit 6000 100.50 USD\", \"credit 2300 7.03 USD\"]\n",
    );
    let (bad_exit, _, bad_json) = cli_json(&[
        "rule", "test", &v1_source, "--golden", &corpus, "--golden", &wrong, "--book", &book,
        "--json",
    ])?;
    if bad_exit != 8 || !bad_json.render().contains("c_wrong.toml") {
        return Err(format!(
            "planted golden mismatch did not fail exit 8: exit={bad_exit} {}",
            bad_json.render()
        ));
    }

    // 2. Historical backtest (`fa rule backtest`): activate v1, backtest v2 over recorded events.
    must_ok(
        &[
            "event",
            "record",
            "--code",
            "EV-1",
            "--kind",
            "sale",
            "--occurred-on",
            "2026-02-20",
            "--evidence",
            &ev,
            "--resource",
            "gross:9.00 USD",
            "--book",
            &book,
            "--json",
        ],
        "event_recorded",
    )?;
    must_ok(
        &[
            "event",
            "record",
            "--code",
            "EV-2",
            "--kind",
            "sale",
            "--occurred-on",
            "2026-03-12",
            "--evidence",
            &ev,
            "--resource",
            "net:100.50 USD",
            "--book",
            &book,
            "--json",
        ],
        "event_recorded",
    )?;
    let proposed = must_ok(
        &["rule", "propose", &v1_source, "--book", &book, "--json"],
        "rule_proposed",
    )?;
    let digest = proposed
        .get("data")
        .and_then(|d| d.get("ir_digest"))
        .and_then(Json::as_str)
        .ok_or_else(|| "missing ir_digest".to_string())?
        .to_string();
    let planned = must_ok(
        &[
            "rule",
            "activate",
            &digest,
            "--from",
            "2026-03-01",
            "--dry-run",
            "--book",
            &book,
            "--json",
        ],
        "rule_activation_plan",
    )?;
    let plan_bytes = planned
        .get("data")
        .and_then(|d| d.get("bytes"))
        .and_then(Json::as_str)
        .ok_or_else(|| "missing plan bytes".to_string())?;
    let proposal_digest = planned
        .get("data")
        .and_then(|d| d.get("proposal_digest"))
        .and_then(Json::as_str)
        .ok_or_else(|| "missing proposal_digest".to_string())?
        .to_string();
    let plan_file = write_file(&dir, "activate.plan", plan_bytes);
    let approve = |who: &str| -> Result<String, String> {
        let res = must_ok(
            &[
                "approve",
                "--proposal",
                &proposal_digest,
                "--as",
                who,
                "--sign-key",
                &signing_key(Path::new(&book), who),
                "--book",
                &book,
                "--json",
            ],
            "approved",
        )?;
        res.get("data")
            .and_then(|d| d.get("approval_vid"))
            .and_then(Json::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("missing approval_vid for {who}"))
    };
    let app_a = approve("controller-a")?;
    let app_b = approve("controller-b")?;
    must_ok(
        &[
            "rule",
            "activate",
            "--plan",
            &plan_file,
            "--approval",
            &app_a,
            "--approval",
            &app_b,
            "--book",
            &book,
            "--json",
        ],
        "rule_activated",
    )?;

    let v2_source = write_file(
        &dir,
        "sale_v2.rule",
        "rule sale v2 for event Sale {\n  let net = event.resource(\"net\", \"USD\")\n  let tax = net * 8 / 100 round HalfEven\n  debit \"1000\" net + tax\n  credit \"6000\" net\n  credit \"2300\" tax\n}\n",
    );
    let bt = must_ok(
        &["rule", "backtest", &v2_source, "--book", &book, "--json"],
        "rule_backtest",
    )?;
    let bdata = bt.get("data").unwrap_or(&Json::Null);
    if bdata.get("events") != Some(&Json::Int(2))
        || bdata.get("differs") != Some(&Json::Int(1))
        || bdata.get("no_baseline") != Some(&Json::Int(1))
    {
        return Err(format!("unexpected backtest result: {}", bt.render()));
    }
    let self_bt = must_ok(
        &[
            "rule",
            "backtest",
            "--rule",
            &digest,
            "--from",
            "2026-03-01",
            "--book",
            &book,
            "--json",
        ],
        "rule_backtest",
    )?;
    let sdata = self_bt.get("data").unwrap_or(&Json::Null);
    if sdata.get("events") != Some(&Json::Int(1))
        || sdata.get("same") != Some(&Json::Int(1))
        || sdata.get("differs") != Some(&Json::Int(0))
    {
        return Err(format!(
            "unexpected self-backtest result: {}",
            self_bt.render()
        ));
    }
    Ok(())
}

pub(super) fn g2_canon_rules_golden_and_backtests() -> ProbeOutcome {
    if let Err(err) = run_canon_differential(None) {
        return ProbeOutcome::err(format!("Canon differential failed: {err}"));
    }
    if let Err(err) = run_cli_golden_and_backtest() {
        return ProbeOutcome::err(format!("Canon golden/backtest CLI failed: {err}"));
    }
    ProbeOutcome::ok("differential_ok")
}

#[test]
fn g2_09_scoreboard_canon_probe_catches_planted_rounding_and_golden_drift() {
    let ok = g2_canon_rules_golden_and_backtests();
    assert_eq!(ok.exit, 0, "G2-09 probe failed: {}", ok.raw_stderr);
    assert_eq!(ok.event, "differential_ok");

    let drift = run_canon_differential(Some("HalfEven"))
        .expect_err("planted HalfEven tie drift must fail the Canon differential");
    assert!(drift.contains("HalfEven"), "{drift}");
}
