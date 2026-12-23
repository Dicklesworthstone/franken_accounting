#![forbid(unsafe_code)]
//! CLI smoke runner for `fa-fuzz` (`cargo run -p fa-fuzz` or `cargo test -p fa-fuzz`).
//! With `--crash-dir <dir>` each target runs as a catching campaign: the first
//! panic is minimized and written there with its replay command;
//! `--target <name> --replay <file>` reruns one input.

use fa_fuzz::guided::{
    DEFAULT_MAX_RSS_BYTES, FuzzBudget, run_target_guided, write_all_target_run_records,
};
use fa_fuzz::selftest::run_planted_panic_selftest;
use fa_fuzz::targets::verify_plan_coverage;
use fa_fuzz::{
    DORMANT_TARGETS, FuzzTarget, LIVE_TARGETS, run_all_smoke, run_target_campaign, run_target_smoke,
};

/// Ddmin's budget of target runs per crash.
const MINIMIZE_BUDGET: usize = 4096;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn format_crash_json(
    target: &str,
    input_len: usize,
    minimized_len: usize,
    input: &str,
    minimized: &str,
    replay: &str,
) -> String {
    format!(
        "{{\"event\":\"fuzz_crash\",\"target\":\"{}\",\"input_len\":{},\"minimized_len\":{},\"input\":\"{}\",\"minimized\":\"{}\",\"replay\":\"{}\"}}",
        json_escape(target),
        input_len,
        minimized_len,
        json_escape(input),
        json_escape(minimized),
        json_escape(replay),
    )
}

/// Run `targets` as catching campaigns. On the first crash, write the input
/// and its minimized reproducer into `dir` and exit 1 with the replay
/// command.
fn campaign(targets: &[&FuzzTarget], mutations_per_seed: usize, dir: &str, json: bool) {
    let (mut seeds, mut mutated) = (0usize, 0usize);
    for target in targets {
        match run_target_campaign(target, mutations_per_seed, MINIMIZE_BUDGET) {
            Ok((s, m)) => {
                seeds += s;
                mutated += m;
            }
            Err(crash) => {
                let write = |name: String, bytes: &[u8]| {
                    let path = std::path::Path::new(dir).join(name);
                    std::fs::create_dir_all(dir)
                        .and_then(|()| std::fs::write(&path, bytes))
                        .unwrap_or_else(|e| {
                            eprintln!("cannot write {}: {e}", path.display());
                            std::process::exit(2);
                        });
                    path.display().to_string()
                };
                let input = write(format!("{}-input.bin", crash.target), &crash.input);
                let minimized = write(format!("{}-min.bin", crash.target), &crash.minimized);
                let replay = format!(
                    "fa_fuzz_smoke --target {} --replay {minimized}",
                    crash.target
                );
                if json {
                    println!(
                        "{}",
                        format_crash_json(
                            crash.target,
                            crash.input.len(),
                            crash.minimized.len(),
                            &input,
                            &minimized,
                            &replay,
                        )
                    );
                } else {
                    println!(
                        "fa-fuzz-smoke: CRASH target={} input={input} ({} bytes) minimized={minimized} ({} bytes); replay: {replay}",
                        crash.target,
                        crash.input.len(),
                        crash.minimized.len()
                    );
                }
                std::process::exit(1);
            }
        }
    }
    if json {
        println!(
            "{{\"event\":\"fuzz_smoke\",\"status\":\"ok\",\"targets\":{},\"seeds\":{seeds},\"mutated\":{mutated}}}",
            targets.len()
        );
    } else {
        println!(
            "fa-fuzz-smoke: targets={} seeds={seeds} mutated={mutated} status=ok",
            targets.len()
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut mutations_per_seed = 64usize;
    let mut selected_target: Option<String> = None;
    let mut json = false;
    let mut crash_dir: Option<String> = None;
    let mut replay: Option<String> = None;
    let mut guided_mode = false;
    let mut records_dir: Option<String> = None;
    let mut max_execs = 256usize;
    let mut max_seconds = 30u64;
    let mut max_rss_bytes = DEFAULT_MAX_RSS_BYTES;
    let mut run_selftest = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--guided" => guided_mode = true,
            "--selftest" => run_selftest = true,
            "--records-dir" => {
                records_dir = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--records-dir requires a directory");
                    std::process::exit(2);
                }));
                guided_mode = true;
            }
            "--max-execs" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("--max-execs requires a count");
                    std::process::exit(2);
                });
                max_execs = raw.parse().unwrap_or_else(|_| {
                    eprintln!("--max-execs must be a positive integer");
                    std::process::exit(2);
                });
            }
            "--max-seconds" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("--max-seconds requires seconds");
                    std::process::exit(2);
                });
                max_seconds = raw.parse().unwrap_or_else(|_| {
                    eprintln!("--max-seconds must be a positive integer");
                    std::process::exit(2);
                });
            }
            "--max-rss-mb" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("--max-rss-mb requires megabytes");
                    std::process::exit(2);
                });
                let mb: u64 = raw.parse().unwrap_or_else(|_| {
                    eprintln!("--max-rss-mb must be a positive integer");
                    std::process::exit(2);
                });
                max_rss_bytes = mb.saturating_mul(1024 * 1024);
            }
            "--crash-dir" => {
                crash_dir = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--crash-dir requires a directory");
                    std::process::exit(2);
                }));
            }
            "--replay" => {
                replay = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--replay requires an input file");
                    std::process::exit(2);
                }));
            }
            "--mutations" => {
                let raw = args.next().unwrap_or_else(|| {
                    eprintln!("--mutations requires a count");
                    std::process::exit(2);
                });
                mutations_per_seed = raw.parse().unwrap_or_else(|_| {
                    eprintln!("--mutations must be a positive integer");
                    std::process::exit(2);
                });
            }
            "--target" => {
                selected_target = Some(args.next().unwrap_or_else(|| {
                    eprintln!("--target requires a target name");
                    std::process::exit(2);
                }));
            }
            "--list" => {
                for t in LIVE_TARGETS {
                    println!("live\t{}\t{}", t.name, t.description);
                }
                for d in DORMANT_TARGETS {
                    println!(
                        "dormant\t{}\t(activates on {})\t{}",
                        d.name, d.activating_bead, d.description
                    );
                }
                return;
            }
            other => {
                eprintln!(
                    "unknown argument `{other}`; use --target <name>, --mutations <n>, --guided, --records-dir <dir>, --max-execs <n>, --max-seconds <s>, --max-rss-mb <m>, --selftest, --crash-dir <dir>, --replay <file>, --json, or --list"
                );
                std::process::exit(2);
            }
        }
    }

    if run_selftest {
        if let Err(err) = verify_plan_coverage() {
            eprintln!("fa-fuzz-smoke: plan coverage check failed: {err}");
            std::process::exit(1);
        }
        let budget = FuzzBudget {
            max_executions: max_execs.max(1024),
            max_seconds,
            max_rss_bytes,
            max_corpus_entries: 128,
            seed: 0x000f_a77e_2026,
            minimize_budget: MINIMIZE_BUDGET,
        };
        match run_planted_panic_selftest(&budget) {
            Ok(report) => {
                println!(
                    "fa-fuzz-smoke: selftest=ok planted_caught={} clean_execs={}",
                    report.crashes_caught.len(),
                    report.clean_executions
                );
                return;
            }
            Err(err) => {
                eprintln!("fa-fuzz-smoke: selftest FAILED: {err}");
                std::process::exit(1);
            }
        }
    }

    if guided_mode {
        let budget = FuzzBudget {
            max_executions: max_execs,
            max_seconds,
            max_rss_bytes,
            max_corpus_entries: 256,
            seed: 0x000f_a77e_2026,
            minimize_budget: MINIMIZE_BUDGET,
        };
        if let Some(dir) = records_dir {
            let outcomes = write_all_target_run_records(std::path::Path::new(&dir), &budget)
                .unwrap_or_else(|e| {
                    eprintln!("fa-fuzz-smoke: {e}");
                    std::process::exit(1);
                });
            let mut crashed = false;
            for o in &outcomes {
                if json {
                    println!("{}", o.record.to_json_line());
                } else {
                    println!(
                        "fa-fuzz-smoke: target={} edges={}->{} corpus={} execs={} seconds={} status={}",
                        o.record.target,
                        o.record.edges_before,
                        o.record.edges_after,
                        o.record.corpus_size,
                        o.record.executions,
                        o.record.seconds_str(),
                        o.record.status
                    );
                }
                if o.crash.is_some() {
                    crashed = true;
                }
            }
            if crashed {
                std::process::exit(1);
            }
            return;
        }
        let targets: Vec<&FuzzTarget> = match selected_target.as_deref() {
            Some(name) => vec![
                LIVE_TARGETS
                    .iter()
                    .find(|t| t.name == name)
                    .unwrap_or_else(|| {
                        eprintln!("unknown live fuzz target `{name}`");
                        std::process::exit(2);
                    }),
            ],
            None => LIVE_TARGETS.iter().collect(),
        };
        let mut crashed = false;
        for target in targets {
            let o = run_target_guided(target, &budget);
            if json {
                println!("{}", o.record.to_json_line());
            } else {
                println!(
                    "fa-fuzz-smoke: target={} edges={}->{} corpus={} execs={} seconds={} status={}",
                    o.record.target,
                    o.record.edges_before,
                    o.record.edges_after,
                    o.record.corpus_size,
                    o.record.executions,
                    o.record.seconds_str(),
                    o.record.status
                );
            }
            if o.crash.is_some() {
                crashed = true;
            }
        }
        if crashed {
            std::process::exit(1);
        }
        return;
    }

    let live = |name: &str| {
        LIVE_TARGETS
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| {
                eprintln!("unknown live fuzz target `{name}`");
                std::process::exit(2);
            })
    };
    if let Some(file) = replay {
        let Some(name) = selected_target.as_deref() else {
            eprintln!("--replay needs --target <name>");
            std::process::exit(2);
        };
        let target = live(name);
        let bytes = std::fs::read(&file).unwrap_or_else(|e| {
            eprintln!("cannot read {file}: {e}");
            std::process::exit(2);
        });
        // A panic here is the reproduced crash: it exits non-zero with its message.
        (target.run)(&bytes);
        println!(
            "fa-fuzz-smoke: target={} replay={file} ({} bytes) status=ok",
            target.name,
            bytes.len()
        );
        return;
    }
    if let Some(dir) = crash_dir {
        let targets: Vec<&FuzzTarget> = match selected_target.as_deref() {
            Some(name) => vec![live(name)],
            None => LIVE_TARGETS.iter().collect(),
        };
        campaign(&targets, mutations_per_seed, &dir, json);
        return;
    }

    if let Some(name) = selected_target {
        let Some(target) = LIVE_TARGETS.iter().find(|t| t.name == name) else {
            eprintln!("unknown live fuzz target `{name}`");
            std::process::exit(2);
        };
        let (seeds, mutated) = run_target_smoke(target, mutations_per_seed);
        if json {
            println!(
                "{{\"event\":\"fuzz_smoke\",\"status\":\"ok\",\"target\":\"{}\",\"seeds\":{},\"mutated\":{}}}",
                target.name, seeds, mutated
            );
        } else {
            println!(
                "fa-fuzz-smoke: target={} seeds={} mutated={} status=ok",
                target.name, seeds, mutated
            );
        }
    } else {
        let summary = run_all_smoke(mutations_per_seed);
        if json {
            println!(
                "{{\"event\":\"fuzz_smoke\",\"status\":\"ok\",\"targets\":{},\"seeds\":{},\"mutated\":{},\"dormant\":{}}}",
                summary.targets_run,
                summary.corpus_inputs,
                summary.mutated_inputs,
                DORMANT_TARGETS.len()
            );
        } else {
            println!(
                "fa-fuzz-smoke: targets={} seeds={} mutated={} dormant={} status=ok",
                summary.targets_run,
                summary.corpus_inputs,
                summary.mutated_inputs,
                DORMANT_TARGETS.len()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_json_escapes_quotes_backslashes_and_control_chars() {
        let line = format_crash_json(
            "bundle",
            12,
            4,
            "dir\\with\"quote\n/bundle-input.bin",
            "dir\\with\"quote\t/bundle-min.bin",
            "fa_fuzz_smoke --target bundle --replay dir\\with\"quote\t/bundle-min.bin",
        );
        assert!(
            line.contains("\"input\":\"dir\\\\with\\\"quote\\n/bundle-input.bin\""),
            "{line}"
        );
        assert!(
            line.contains("\"minimized\":\"dir\\\\with\\\"quote\\t/bundle-min.bin\""),
            "{line}"
        );
        assert!(!line.contains('\n'), "{line}");
    }
}
