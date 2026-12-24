//! `xtask` — deterministic registry/topology inspection and developer helper binary
//! (plan §18.1–§18.2, beads `fa-ad8d`, `fa-9km9`).

#![forbid(unsafe_code)]

mod api_lint;
mod mutants;
mod reachability;
mod scc_check;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fa_registry::foundations::Ledger;
use fa_registry::invariants::Invariants;
use fa_registry::mutants::{MutantLedger, MutationManifest, TestOutcome};
use fa_registry::procedures::Procedures;
use fa_registry::refusal_catalog::RefusalCatalog;
use fa_registry::scoreboard::Scoreboard;
use fa_registry::topology::Topology;
use fa_registry::unwired_modules::UnwiredModules;
use fa_registry::{EntryClasses, ExitCodes, rounding_laws_embedded, units_embedded};

fn default_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

pub fn render_summary(json: bool) -> Result<String, String> {
    let topo = Topology::embedded().map_err(|e| e.to_string())?;
    let inv = Invariants::embedded().map_err(|e| e.to_string())?;
    let refusals = RefusalCatalog::embedded().map_err(|e| e.to_string())?;
    let classes = EntryClasses::embedded().map_err(|e| e.to_string())?;
    let exits = ExitCodes::embedded().map_err(|e| e.to_string())?;
    let units = units_embedded().map_err(|e| e.to_string())?;
    let rounding = rounding_laws_embedded().map_err(|e| e.to_string())?;
    let procedures = Procedures::embedded().map_err(|e| e.to_string())?;
    let foundations = Ledger::embedded().map_err(|e| e.to_string())?;
    let scoreboard = Scoreboard::embedded().map_err(|e| e.to_string())?;
    let mutants = MutantLedger::embedded().map_err(|e| e.to_string())?;

    let live_crates = topo.crates.iter().filter(|c| !c.planned).count();
    let planned_crates = topo.crates.iter().filter(|c| c.planned).count();
    let live_clauses = inv.clauses.iter().filter(|c| c.is_live()).count();
    let g1_live = inv
        .clauses
        .iter()
        .filter(|c| c.first_gate == "G1" && c.is_live())
        .count();

    if json {
        Ok(format!(
            "{{\"crates_total\":{},\"crates_live\":{},\"crates_planned\":{},\"invariants\":{},\"clauses_total\":{},\"clauses_live\":{},\"gate_g1_live\":{},\"gate_g1_total\":{},\"refusals\":{},\"entry_classes\":{},\"exit_codes\":{},\"units\":{},\"rounding_laws\":{},\"procedures\":{},\"foundations\":{},\"workflow_steps\":{},\"gate_criteria\":{},\"mutants\":{}}}",
            topo.crates.len(),
            live_crates,
            planned_crates,
            inv.invariants.len(),
            inv.clauses.len(),
            live_clauses,
            g1_live,
            inv.gate_g1.len(),
            refusals.rows.len(),
            classes.rows.len(),
            exits.rows.len(),
            units.len(),
            rounding.len(),
            procedures.rows.len(),
            foundations.capabilities.len(),
            scoreboard.steps.len(),
            scoreboard.gate_criteria.len(),
            mutants.mutants.len(),
        ))
    } else {
        Ok(format!(
            "FrankenAccounting Workspace Registry Summary\n  crates:       {} total ({} live, {} planned across {} layers)\n  invariants:   {} invariants, {}/{} clauses live (Gate G1: {}/{})\n  refusals:     {} active ({} reserved)\n  entry_classes: {}\n  exit_codes:   {}\n  units:        {}\n  rounding_laws: {}\n  procedures:   {}\n  foundations:  {}\n  scoreboard:   {} workflow steps, {} gate criteria\n  mutants:      {} named kernel-law mutations",
            topo.crates.len(),
            live_crates,
            planned_crates,
            topo.layers.len(),
            inv.invariants.len(),
            live_clauses,
            inv.clauses.len(),
            g1_live,
            inv.gate_g1.len(),
            refusals.rows.len(),
            refusals.reserved.len(),
            classes.rows.len(),
            exits.rows.len(),
            units.len(),
            rounding.len(),
            procedures.rows.len(),
            foundations.capabilities.len(),
            scoreboard.steps.len(),
            scoreboard.gate_criteria.len(),
            mutants.mutants.len(),
        ))
    }
}

/// Anchor the ledger without executing it: every `find` occurs exactly once
/// in its file. Returns the number of mutants anchored.
pub fn anchor_workspace_mutants(root: &Path) -> Result<usize, String> {
    let ledger = MutantLedger::embedded().map_err(|e| e.to_string())?;
    ledger.verify_against_workspace(|rel| fs::read_to_string(root.join(rel)).ok())?;
    Ok(ledger.mutants.len())
}

/// The mutation lane judged from an execution record: `results` maps each
/// mutant id to the verdict `scripts/mutants_execute.sh --record` wrote.
/// Only a recorded `KILLED` kills; a `SURVIVED`, `UNRUN` or missing record
/// survives, so the lane never credits a kill nobody ran.
pub fn evaluate_workspace_mutants(
    root: &Path,
    results: &BTreeMap<String, String>,
) -> Result<MutationManifest, String> {
    let ledger = MutantLedger::embedded().map_err(|e| e.to_string())?;
    ledger.verify_against_workspace(|rel| fs::read_to_string(root.join(rel)).ok())?;
    ledger.enforce_lane(
        |mutant, _checker| match results.get(&mutant.id).map(String::as_str) {
            Some("KILLED") => TestOutcome::Killed,
            _ => TestOutcome::Survived,
        },
    )
}

/// Parse an execution record: one `<MUT-id> KILLED|SURVIVED|UNRUN` per line
/// (with optional `log_digest=<hex>` / `row_digest=<hex>` bindings).
fn parse_mutant_results(text: &str) -> Result<BTreeMap<String, String>, String> {
    let rows = mutants::parse_results_rows(text)?;
    Ok(rows
        .into_iter()
        .map(|(id, row)| (id, row.verdict))
        .collect())
}

fn run() -> Result<(), String> {
    let mut json = false;
    let mut mode = "summary";
    let mut scc_crate: Option<String> = None;
    let mut fail_on_cycle = false;
    let mut manifest_path: Option<PathBuf> = None;
    let mut results_path: Option<PathBuf> = None;
    let mut artifact_path: Option<PathBuf> = None;
    let mut today: Option<String> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "summary" | "status" => mode = "summary",
            "scoreboard" => mode = "scoreboard",
            "mutants" => mode = "mutants",
            "reachability" => mode = "reachability",
            "api-lint" => mode = "api-lint",
            "scc-check" => mode = "scc-check",
            "--crate" => {
                let c = args
                    .next()
                    .ok_or_else(|| "xtask: --crate requires a workspace crate name".to_string())?;
                scc_crate = Some(c);
            }
            "--fail-on-cycle" => fail_on_cycle = true,
            "--today" => {
                let d = args
                    .next()
                    .ok_or_else(|| "xtask: --today requires a YYYY-MM-DD date".to_string())?;
                if fa_registry::unwired_modules::parse_date(&d).is_none() {
                    return Err(format!("xtask: --today `{d}` is not a YYYY-MM-DD date"));
                }
                today = Some(d);
            }
            "--manifest" => {
                let p = args
                    .next()
                    .ok_or_else(|| "xtask: --manifest requires a file path".to_string())?;
                manifest_path = Some(PathBuf::from(p));
            }
            "--results" => {
                let p = args
                    .next()
                    .ok_or_else(|| "xtask: --results requires a file path".to_string())?;
                results_path = Some(PathBuf::from(p));
            }
            "--artifact" => {
                let p = args
                    .next()
                    .ok_or_else(|| "xtask: --artifact requires a file path".to_string())?;
                artifact_path = Some(PathBuf::from(p));
            }
            "--json" => json = true,
            "-h" | "--help" => {
                println!(
                    "Usage: xtask [summary|scoreboard|mutants|reachability|api-lint|scc-check] [--crate <name>] [--fail-on-cycle] [--manifest <path>] [--results <path>] [--artifact <path>] [--today YYYY-MM-DD] [--json]"
                );
                return Ok(());
            }
            other => return Err(format!("xtask: unknown argument `{other}`")),
        }
    }
    if mode == "scoreboard" {
        let sb = Scoreboard::embedded().map_err(|e| e.to_string())?;
        print!("{}", sb.render_markdown());
        return Ok(());
    }
    if mode == "reachability" {
        return run_reachability(today.unwrap_or_else(reachability::utc_today));
    }
    if mode == "api-lint" {
        let root = default_workspace_root();
        let (scoped, legacy) = api_lint::check_workspace(&root)?;
        println!(
            "xtask api-lint: ok ({scoped} capability-gated Book reads, {legacy} frozen legacy ratchet entries, client socket budget bounded)"
        );
        return Ok(());
    }
    if mode == "scc-check" {
        let root = default_workspace_root();
        let default_targets = ["fa-cli", "fa", "fa-journal", "fa-registers"];
        let selected: Vec<&str> = match &scc_crate {
            Some(c) => vec![c.as_str()],
            None => default_targets.to_vec(),
        };
        let reports = scc_check::analyze_workspace_crates(&root, &selected)?;
        if json {
            let items = reports
                .iter()
                .map(scc_check::CrateSccReport::to_json)
                .collect::<Vec<_>>()
                .join(",");
            println!("{{\"event\":\"scc_check\",\"crates\":[{items}]}}");
        } else {
            for r in &reports {
                println!(
                    "scc-check crate={} modules={} max_loc={} ({}) boundary_edges={} non_trivial_sccs={}",
                    r.crate_name,
                    r.module_count,
                    r.max_module_loc,
                    r.max_module_path,
                    r.boundary_edge_count,
                    r.non_trivial_scc_count()
                );
                for cyc in &r.cycles {
                    println!("  CYCLE: {}", cyc.join(" <-> "));
                }
            }
        }
        if fail_on_cycle {
            scc_check::enforce_acyclic(&reports)?;
        }
        return Ok(());
    }
    if mode == "mutants" {
        let root = default_workspace_root();
        let Some(results_path) = results_path else {
            let anchored = anchor_workspace_mutants(&root)?;
            println!(
                "xtask mutants: {anchored} mutants anchored (each `find` occurs once in its file); none executed: `scripts/mutants_execute.sh --out <new folder>` executes them, `--record` writes kernel_laws.results from that folder, and `xtask mutants --results <file>` judges it"
            );
            return Ok(());
        };
        let record = fs::read_to_string(&results_path)
            .map_err(|e| format!("{}: {e}", results_path.display()))?;
        let companion = artifact_path.or_else(|| {
            let candidate = results_path.with_extension("toml");
            candidate.is_file().then_some(candidate)
        });
        if let Some(ref art_path) = companion {
            let artifact_text =
                fs::read_to_string(art_path).map_err(|e| format!("{}: {e}", art_path.display()))?;
            let ledger = MutantLedger::embedded().map_err(|e| e.to_string())?;
            let report =
                mutants::verify_campaign_record(Some(&root), &ledger, &record, &artifact_text)?;
            if !report.stale_rows.is_empty() {
                return Err(format!(
                    "xtask mutants: stale execution record at {} for changed rows: {}",
                    report.commit,
                    report.stale_rows.join(", ")
                ));
            }
        }
        let manifest = evaluate_workspace_mutants(&root, &parse_mutant_results(&record)?)?;
        let payload = manifest.to_json();
        if let Some(path) = manifest_path {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            fs::write(&path, format!("{payload}\n"))
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        if json {
            println!("{payload}");
        } else {
            println!(
                "xtask mutants: ok ({}/{} killed by execution, 0 survivors)",
                manifest.killed, manifest.total
            );
        }
        return Ok(());
    }
    let out = render_summary(json)?;
    println!("{out}");
    Ok(())
}

/// `xtask reachability`: the report on stdout; every failure, the expiry
/// check against `today` included, as a `FAIL ` line and exit 2 (fa-2ioe).
fn run_reachability(today: String) -> Result<(), String> {
    let root = default_workspace_root();
    let crates = reachability::workspace_crates()?;
    let read = |p: &str| fs::read_to_string(root.join(p)).ok();
    let modules = reachability::analyze(&crates, &read);
    let items = reachability::analyze_items(&crates, &read);
    let registry = UnwiredModules::embedded().map_err(|e| e.to_string())?;
    print!("{}", reachability::render_all(&modules, &items, &registry));
    let mut fails = reachability::check(&modules, &registry, &read, Some(today.as_str()));
    fails.extend(reachability::check_items(
        &items,
        &registry,
        &read,
        Some(today.as_str()),
    ));
    if fails.is_empty() {
        println!("xtask reachability: ok (as of {today})");
        Ok(())
    } else {
        Err(fails
            .iter()
            .map(|f| format!("FAIL {f}"))
            .collect::<Vec<_>>()
            .join("\n"))
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_deterministic_in_text_and_json() {
        let a = render_summary(false).expect("text summary");
        let b = render_summary(false).expect("text summary");
        assert_eq!(a, b);
        assert!(a.contains("Gate G1: 18/18"));
        assert!(a.contains("named kernel-law mutations"));

        let j = render_summary(true).expect("json summary");
        assert!(j.contains("\"gate_g1_live\":18,\"gate_g1_total\":18"));
        assert!(j.contains("\"mutants\":38"));
    }

    #[test]
    fn workspace_mutants_manifest_is_green_and_deterministic() {
        let root = default_workspace_root();
        assert_eq!(anchor_workspace_mutants(&root).expect("anchored"), 38);
        let ids = MutantLedger::embedded().expect("ledger").mutants;
        let all_killed: BTreeMap<String, String> = ids
            .iter()
            .map(|m| (m.id.clone(), "KILLED".to_string()))
            .collect();
        let m1 = evaluate_workspace_mutants(&root, &all_killed).expect("mutants lane");
        let m2 = evaluate_workspace_mutants(&root, &all_killed).expect("mutants lane");
        assert_eq!(m1, m2);
        assert!(m1.is_green());
        assert_eq!(m1.total, 38);
        assert_eq!(m1.killed, 38);
        assert!(m1.survivors.is_empty());
        assert_eq!(m1.to_json(), m2.to_json());
    }

    /// Only a recorded kill kills: a survivor, an unrun mutant and a mutant
    /// with no record each fail the lane by name.
    #[test]
    fn an_execution_record_decides_each_kill() {
        let root = default_workspace_root();
        let ids: Vec<String> = MutantLedger::embedded()
            .expect("ledger")
            .mutants
            .into_iter()
            .map(|m| m.id)
            .collect();
        let record: String = ids.iter().map(|id| format!("{id} KILLED\n")).collect();
        let killed = parse_mutant_results(&record).expect("record");
        assert!(evaluate_workspace_mutants(&root, &killed).is_ok());
        for verdict in ["SURVIVED", "UNRUN", "missing"] {
            let mut results = killed.clone();
            if verdict == "missing" {
                results.remove(&ids[3]);
            } else {
                results.insert(ids[3].clone(), verdict.to_string());
            }
            let err = evaluate_workspace_mutants(&root, &results).expect_err(verdict);
            assert!(err.contains(&ids[3]), "{verdict}: {err}");
        }
        for bad in [
            "MUT-001",
            "MUT-001 KILLED extra",
            "MUT-001 DEAD",
            "MUT-001 KILLED\nMUT-001 KILLED",
        ] {
            assert!(parse_mutant_results(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn scc_check_acyclic_seams_and_cycle_negative_control() {
        let base = std::env::temp_dir().join(format!("fa-xtask-scc-test-{}", std::process::id()));
        // Positive control: strictly acyclic 3-module DAG (`crate -> mid -> leaf`).
        let acyclic_src = base.join("acyclic").join("src");
        fs::create_dir_all(&acyclic_src).expect("create acyclic src");
        fs::write(
            acyclic_src.join("lib.rs"),
            "pub mod mid;\npub mod leaf;\npub fn entry() { crate::mid::call(); }\n",
        )
        .expect("write lib");
        fs::write(
            acyclic_src.join("mid.rs"),
            "pub fn call() { crate::leaf::done(); }\n",
        )
        .expect("write mid");
        fs::write(acyclic_src.join("leaf.rs"), "pub fn done() {}\n").expect("write leaf");

        let ok_report =
            scc_check::analyze_crate_dir("acyclic", &acyclic_src).expect("analyze acyclic");
        assert_eq!(ok_report.module_count, 3);
        assert_eq!(ok_report.non_trivial_scc_count(), 0);
        assert_eq!(ok_report.boundary_edge_count, 2);
        scc_check::enforce_acyclic(std::slice::from_ref(&ok_report)).expect("acyclic DAG passes");
        assert!(ok_report.to_json().contains("\"non_trivial_scc_count\":0"));

        // Planted negative control: mutual cycle `mod_a <-> mod_b` MUST fail naming both modules.
        let cyclic_src = base.join("cyclic").join("src");
        fs::create_dir_all(&cyclic_src).expect("create cyclic src");
        fs::write(
            cyclic_src.join("lib.rs"),
            "pub mod mod_a;\npub mod mod_b;\n",
        )
        .expect("write lib");
        fs::write(
            cyclic_src.join("mod_a.rs"),
            "pub fn a() { crate::mod_b::b(); }\n",
        )
        .expect("write mod_a");
        fs::write(
            cyclic_src.join("mod_b.rs"),
            "pub fn b() { crate::mod_a::a(); }\n",
        )
        .expect("write mod_b");

        let bad_report =
            scc_check::analyze_crate_dir("cyclic", &cyclic_src).expect("analyze cyclic");
        assert_eq!(bad_report.non_trivial_scc_count(), 1);
        assert_eq!(
            bad_report.cycles[0],
            vec!["mod_a".to_string(), "mod_b".to_string()]
        );
        let err = scc_check::enforce_acyclic(&[bad_report]).expect_err("mutual cycle must fail");
        assert!(err.contains("mod_a") && err.contains("mod_b"), "{err}");

        // Live workspace analysis runs cleanly on the target crates.
        let root = default_workspace_root();
        let live = scc_check::analyze_workspace_crates(
            &root,
            &["fa-cli", "fa", "fa-journal", "fa-registers"],
        )
        .expect("analyze live target crates");
        assert_eq!(live.len(), 4);
        assert!(
            live.iter()
                .all(|r| r.module_count >= 1 && r.max_module_loc > 0)
        );
    }
}
