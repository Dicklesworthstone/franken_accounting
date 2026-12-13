//! Workspace-level registry checks: git provenance/freshness, benchmark
//! manifest pins, orphaned integration tests, G0 completeness, artifact
//! producers, live invariant checkers, and open-bead ownership.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use fa_registry::evidence_artifacts::EvidenceArtifacts;
use fa_registry::g0::{ClaimsLintConfig, ProofLanes};
use fa_registry::invariants::{Invariants, Status as InvariantStatus};
use fa_registry::scoreboard::Scoreboard;
use fa_registry::toml::{self, Value};
use fa_registry::unwired_modules::UnwiredModules;

use crate::req_str;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactFreshnessRow {
    pub artifact_id: String,
    pub artifact_commit: String,
    pub head_commit: String,
    pub commits_behind: Option<u64>,
    pub freshness_status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum G0Status {
    Present,
    OwnedBy(String),
    Missing(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G0Row {
    pub path: String,
    pub kind: String,
    pub owner_bead: String,
    pub status: G0Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct G0Report {
    pub total: usize,
    pub present: usize,
    pub owned: usize,
    pub missing: usize,
    pub rows: Vec<G0Row>,
}

pub(crate) fn git_rev_parse_commit(git_root: &Path, rev: &str) -> Result<Option<String>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("rev-parse")
        .arg("--verify")
        .arg("--quiet")
        .arg(format!("{rev}^{{commit}}"))
        .output()
        .map_err(|e| format!("git rev-parse in {}: {e}", git_root.display()))?;
    if !out.status.success() {
        return Ok(None);
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if sha.is_empty() { None } else { Some(sha) })
}

fn git_is_ancestor(git_root: &Path, ancestor: &str, descendant: &str) -> Result<bool, String> {
    let status = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("merge-base")
        .arg("--is-ancestor")
        .arg(ancestor)
        .arg(descendant)
        .status()
        .map_err(|e| format!("git merge-base in {}: {e}", git_root.display()))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(format!(
            "git merge-base --is-ancestor {ancestor} {descendant} failed with status {other:?}"
        )),
    }
}

fn git_commits_behind(
    git_root: &Path,
    from_commit: &str,
    head_commit: &str,
) -> Result<u64, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(git_root)
        .arg("rev-list")
        .arg("--count")
        .arg(format!("{from_commit}..{head_commit}"))
        .output()
        .map_err(|e| format!("git rev-list in {}: {e}", git_root.display()))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-list --count {from_commit}..{head_commit} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("parse git rev-list count: {e}"))
}

/// Verify every `bench/manifests/*.toml` pins `substrate_rev` to the exact
/// `frankengraphdb` revision in `franken-stack.lock`, and validates
/// `incumbent_sha` against live git history unless explicitly marked
/// `incumbent_status = "pending_bootstrap"` with an open owner bead (`fa-r8zg.14`).
pub fn check_bench_manifest_pins(root: &Path) -> Result<usize, String> {
    let open_beads = load_open_beads(root);
    check_bench_manifest_pins_with_beads(root, open_beads.as_ref())
}

pub fn check_bench_manifest_pins_with_beads(
    root: &Path,
    open_beads: Option<&BTreeSet<String>>,
) -> Result<usize, String> {
    let lock_path = root.join("franken-stack.lock");
    let manifests_dir = root.join("bench").join("manifests");
    if !lock_path.is_file() || !manifests_dir.is_dir() {
        return Ok(0);
    }
    let lock_text =
        fs::read_to_string(&lock_path).map_err(|e| format!("{}: {e}", lock_path.display()))?;
    let lock_doc = toml::parse(&lock_text).map_err(|e| format!("franken-stack.lock: {e}"))?;
    let expected_rev = lock_doc
        .arrays
        .get("foundation")
        .and_then(|rows| {
            rows.iter().find_map(|row| {
                let name = row.get("name").and_then(Value::as_str)?;
                if name == "frankengraphdb" {
                    row.get("rev").and_then(Value::as_str).map(str::to_string)
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| {
            "franken-stack.lock: missing [[foundation]] entry for `frankengraphdb` with `rev`"
                .to_string()
        })?;

    let has_git = root.join(".git").exists();
    let mut manifest_paths: Vec<PathBuf> = Vec::new();
    for entry in
        fs::read_dir(&manifests_dir).map_err(|e| format!("{}: {e}", manifests_dir.display()))?
    {
        let entry = entry.map_err(|e| format!("{}: {e}", manifests_dir.display()))?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            manifest_paths.push(path);
        }
    }
    manifest_paths.sort();
    for path in &manifest_paths {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();
        let text = fs::read_to_string(path).map_err(|e| format!("{rel}: {e}"))?;
        let doc = toml::parse(&text).map_err(|e| format!("{rel}: {e}"))?;
        let rev = req_str(&rel, &doc.root, "substrate_rev")?;
        if rev != expected_rev {
            return Err(format!(
                "{rel}: stale substrate_rev `{rev}`; franken-stack.lock pins frankengraphdb at `{expected_rev}`"
            ));
        }
        let incumbent_sha = req_str(&rel, &doc.root, "incumbent_sha")?;
        let incumbent_status = doc
            .root
            .get("incumbent_status")
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| format!("{rel}: `incumbent_status` must be a string"))
            })
            .transpose()?;
        match incumbent_status {
            Some("pending_bootstrap") => {
                let owner = req_str(&rel, &doc.root, "incumbent_owner")?;
                if !owner.starts_with("fa-") {
                    return Err(format!(
                        "{rel}: incumbent_owner `{owner}` must be a valid `fa-*` bead ID"
                    ));
                }
                if let Some(open) = open_beads
                    && !open.contains(owner)
                {
                    return Err(format!(
                        "{rel}: incumbent_status = \"pending_bootstrap\" names closed/unknown owner bead `{owner}`"
                    ));
                }
                if doc.tables.contains_key("baseline") {
                    return Err(format!(
                        "{rel}: manifest with incumbent_status = \"pending_bootstrap\" cannot publish a [baseline] table"
                    ));
                }
            }
            None | Some("pinned") => {
                if !has_git {
                    return Err(format!(
                        "{rel}: incumbent_sha `{incumbent_sha}` cannot be verified without a git repository or explicit incumbent_status = \"pending_bootstrap\""
                    ));
                }
                if git_rev_parse_commit(root, incumbent_sha)?.is_none() {
                    return Err(format!(
                        "{rel}: nonexistent incumbent_sha `{incumbent_sha}` does not resolve in git history (pin a real commit or declare incumbent_status = \"pending_bootstrap\" with incumbent_owner)"
                    ));
                }
            }
            Some(other) => {
                return Err(format!(
                    "{rel}: invalid incumbent_status `{other}` (expected \"pinned\" or \"pending_bootstrap\")"
                ));
            }
        }
    }
    Ok(manifest_paths.len())
}

/// Compute exact commit distance from each registered `evidence_artifacts.toml`
/// row's `git_commit` to `HEAD` (`fa-r8zg.14`). When `max_commits_behind` is
/// `Some(limit)`, fails if any artifact is missing from git history or exceeds
/// `limit` commits behind `HEAD`.
pub fn check_evidence_artifact_freshness(
    root: &Path,
    artifacts: &EvidenceArtifacts,
    max_commits_behind: Option<u64>,
) -> Result<Vec<ArtifactFreshnessRow>, String> {
    if !root.join(".git").exists() {
        if max_commits_behind.is_some() {
            return Err(format!(
                "evidence_artifacts.toml freshness check requires a git repository at {}",
                root.display()
            ));
        }
        return Ok(artifacts
            .artifacts
            .iter()
            .map(|a| ArtifactFreshnessRow {
                artifact_id: a.id.clone(),
                artifact_commit: a.git_commit.clone(),
                head_commit: String::new(),
                commits_behind: None,
                freshness_status: "no_git".to_string(),
            })
            .collect());
    }
    let head = git_rev_parse_commit(root, "HEAD")?
        .ok_or_else(|| format!("unable to resolve HEAD commit in {}", root.display()))?;
    let mut rows = Vec::with_capacity(artifacts.artifacts.len());
    let mut violations = Vec::new();
    for art in &artifacts.artifacts {
        match git_rev_parse_commit(root, &art.git_commit)? {
            None => {
                rows.push(ArtifactFreshnessRow {
                    artifact_id: art.id.clone(),
                    artifact_commit: art.git_commit.clone(),
                    head_commit: head.clone(),
                    commits_behind: None,
                    freshness_status: "missing_commit".to_string(),
                });
                if max_commits_behind.is_some() {
                    violations.push(format!(
                        "{}: git_commit `{}` does not resolve in git history (HEAD={head})",
                        art.id, art.git_commit
                    ));
                }
            }
            Some(resolved) => {
                if !git_is_ancestor(root, &resolved, &head)? {
                    rows.push(ArtifactFreshnessRow {
                        artifact_id: art.id.clone(),
                        artifact_commit: art.git_commit.clone(),
                        head_commit: head.clone(),
                        commits_behind: None,
                        freshness_status: "not_ancestor".to_string(),
                    });
                    if max_commits_behind.is_some() {
                        violations.push(format!(
                            "{}: git_commit `{}` is not an ancestor of HEAD ({head})",
                            art.id, art.git_commit
                        ));
                    }
                    continue;
                }
                let behind = git_commits_behind(root, &resolved, &head)?;
                let status = match max_commits_behind {
                    Some(limit) => {
                        if behind > limit {
                            violations.push(format!(
                                "{}: stale by {behind} commits (max allowed {limit}; artifact_commit={}, HEAD={head})",
                                art.id, art.git_commit
                            ));
                            "stale"
                        } else {
                            "fresh"
                        }
                    }
                    None => {
                        if behind == 0 {
                            "fresh"
                        } else {
                            "stale"
                        }
                    }
                };
                rows.push(ArtifactFreshnessRow {
                    artifact_id: art.id.clone(),
                    artifact_commit: art.git_commit.clone(),
                    head_commit: head.clone(),
                    commits_behind: Some(behind),
                    freshness_status: status.to_string(),
                });
            }
        }
    }
    if !violations.is_empty() {
        return Err(format!(
            "evidence_artifacts.toml release freshness failed:\n  {}",
            violations.join("\n  ")
        ));
    }
    Ok(rows)
}

/// Parse `[package] autotests = false` and `[[test]] path = "..."` (or default
/// `tests/<name>.rs`) from a Cargo.toml manifest without relying on the strict
/// registry TOML subset (Cargo manifests use dotted keys like `edition.workspace`).
fn parse_cargo_test_targets(manifest: &str) -> (bool, BTreeSet<String>) {
    let mut section = String::new();
    let mut autotests_false = false;
    let mut wired = BTreeSet::new();
    let mut pending_name: Option<String> = None;
    let mut pending_path: Option<String> = None;
    let flush =
        |wired: &mut BTreeSet<String>, name: &mut Option<String>, path: &mut Option<String>| {
            if let Some(p) = path.take() {
                wired.insert(p);
            } else if let Some(n) = name.take() {
                wired.insert(format!("tests/{n}.rs"));
            }
            *name = None;
        };
    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if section == "[[test]]" {
                flush(&mut wired, &mut pending_name, &mut pending_path);
            }
            section = line.to_string();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if section == "[package]" && key == "autotests" && val == "false" {
            autotests_false = true;
        } else if section == "[[test]]"
            && let Some(unquoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
        {
            if key == "path" {
                pending_path = Some(unquoted.to_string());
            } else if key == "name" {
                pending_name = Some(unquoted.to_string());
            }
        }
    }
    if section == "[[test]]" {
        flush(&mut wired, &mut pending_name, &mut pending_path);
    }
    (autotests_false, wired)
}

/// Verify that no crate with `autotests = false` leaves top-level `tests/*.rs`
/// integration test files unwired (neither declared in `[[test]]` nor included
/// via `#[path = "..."]` / `mod <name>;` from a wired test target).
pub fn check_no_orphaned_integration_tests(root: &Path) -> Result<usize, String> {
    let mut checked_crates = 0usize;
    for group in ["crates", "tools"] {
        let dir = root.join(group);
        if !dir.is_dir() {
            continue;
        }
        let mut crate_dirs: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir() && p.join("Cargo.toml").is_file())
            .collect();
        crate_dirs.sort();
        for crate_dir in crate_dirs {
            let manifest_path = crate_dir.join("Cargo.toml");
            let manifest_text = fs::read_to_string(&manifest_path)
                .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
            let (autotests_false, wired) = parse_cargo_test_targets(&manifest_text);
            if !autotests_false {
                continue;
            }
            let tests_dir = crate_dir.join("tests");
            if !tests_dir.is_dir() {
                continue;
            }
            checked_crates += 1;
            // Collect files included from any wired test hub via #[path = "..."] or `mod name;`.
            let mut covered = wired.clone();
            for rel_test in &wired {
                let test_file = crate_dir.join(rel_test);
                let Ok(src) = fs::read_to_string(&test_file) else {
                    continue;
                };
                for line in src.lines() {
                    let trimmed = line.trim();
                    if let Some(after) = trimmed.strip_prefix("#[path")
                        && let Some(start) = after.find('"')
                        && let Some(end) = after[start + 1..].find('"')
                    {
                        let target = &after[start + 1..start + 1 + end];
                        covered.insert(format!("tests/{target}"));
                    }
                    let mod_rest = trimmed
                        .strip_prefix("pub mod ")
                        .or_else(|| trimmed.strip_prefix("mod "));
                    if let Some(rest) = mod_rest
                        && let Some(name) = rest.strip_suffix(';')
                    {
                        let name = name.trim();
                        if !name.is_empty()
                            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            covered.insert(format!("tests/{name}.rs"));
                        }
                    }
                }
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(&tests_dir)
                .map_err(|e| format!("{}: {e}", tests_dir.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("rs"))
                .collect();
            entries.sort();
            for entry in entries {
                let Some(fname) = entry.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let rel = format!("tests/{fname}");
                if !covered.contains(&rel) {
                    let display = entry.strip_prefix(root).unwrap_or(&entry).display();
                    return Err(format!(
                        "{display}: orphaned integration test under `autotests = false` — add a `[[test]]` entry in Cargo.toml or include it from consolidated_suite.rs"
                    ));
                }
            }
        }
    }
    Ok(checked_crates)
}

pub(crate) fn load_open_beads(root: &Path) -> Option<BTreeSet<String>> {
    let path = root.join(".beads/issues.jsonl");
    let text = fs::read_to_string(path).ok()?;
    let mut open_ids = BTreeSet::new();
    for line in text.lines() {
        if (line.contains("\"status\":\"open\"") || line.contains("\"status\":\"in_progress\""))
            && let Some(pos) = line.find("\"id\":\"")
        {
            let rest = &line[pos + 6..];
            if let Some(end) = rest.find('"') {
                open_ids.insert(rest[..end].to_string());
            }
        }
    }
    Some(open_ids)
}

pub fn check_g0_report(root: &Path) -> Result<G0Report, String> {
    let reg_dir = root.join("registries");
    let claims_text = fs::read_to_string(reg_dir.join("claims_lint.toml"))
        .map_err(|e| format!("claims_lint.toml: {e}"))?;
    let config = ClaimsLintConfig::parse(&claims_text).map_err(|e| e.to_string())?;
    let open_beads = load_open_beads(root);

    let mut present = 0usize;
    let mut owned = 0usize;
    let mut missing = 0usize;
    let mut rows = Vec::with_capacity(config.g0_registries.len());

    for entry in &config.g0_registries {
        let target = reg_dir.join(&entry.path);
        let exists = match entry.kind.as_str() {
            "file" => target.is_file(),
            "dir" => {
                target.is_dir()
                    && fs::read_dir(&target)
                        .ok()
                        .into_iter()
                        .flatten()
                        .flatten()
                        .any(|f| {
                            f.path()
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|ext| matches!(ext, "toml" | "json" | "jsonl"))
                        })
            }
            _ => false,
        };
        let status = if exists {
            present += 1;
            G0Status::Present
        } else if entry.owner_bead == "fa-szi" {
            missing += 1;
            G0Status::Missing("unowned G0 constitutional registry missing on disk".to_string())
        } else if let Some(ref open) = open_beads
            && !open.contains(&entry.owner_bead)
        {
            missing += 1;
            G0Status::Missing(format!(
                "owner bead `{}` is not open in .beads/issues.jsonl",
                entry.owner_bead
            ))
        } else {
            owned += 1;
            G0Status::OwnedBy(entry.owner_bead.clone())
        };
        rows.push(G0Row {
            path: entry.path.clone(),
            kind: entry.kind.clone(),
            owner_bead: entry.owner_bead.clone(),
            status,
        });
    }

    let report = G0Report {
        total: rows.len(),
        present,
        owned,
        missing,
        rows,
    };
    if report.missing > 0 {
        let first_missing = report
            .rows
            .iter()
            .find_map(|r| match &r.status {
                G0Status::Missing(why) => Some(format!("`{}` ({why})", r.path)),
                _ => None,
            })
            .unwrap_or_default();
        return Err(format!(
            "g0 completeness failed: {} missing registry ({first_missing})",
            report.missing
        ));
    }
    Ok(report)
}

/// The workspace package (under `crates/` or `tools/`) whose `[package]`
/// table is named `name`. Only that table counts: fa-cli's `[[bin]]` is
/// also named `fa`.
fn workspace_package_dir(root: &Path, name: &str) -> Option<PathBuf> {
    let wanted = format!("name = \"{name}\"");
    for parent in ["crates", "tools"] {
        let Ok(entries) = fs::read_dir(root.join(parent)) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(text) = fs::read_to_string(entry.path().join("Cargo.toml")) else {
                continue;
            };
            let package_name = text
                .lines()
                .map(str::trim)
                .skip_while(|l| *l != "[package]")
                .skip(1)
                .take_while(|l| !l.starts_with('['))
                .find(|l| l.starts_with("name ="));
            if package_name == Some(wanted.as_str()) {
                return Some(entry.path());
            }
        }
    }
    None
}

/// Whether any `.rs` file under `dir` contains one of `needles`.
fn defines_text(dir: &Path, needles: &[String]) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            defines_text(&path, needles)
        } else {
            path.extension().and_then(|s| s.to_str()) == Some("rs")
                && fs::read_to_string(&path)
                    .is_ok_and(|text| needles.iter().any(|n| text.contains(n.as_str())))
        }
    })
}

/// Every evidence artifact's `produced_by` names a computation that exists
/// (fa-vtzt): `cargo test -p <package> [--lib | --test <target>] <filter>`
/// where the package is a workspace member, a named test target exists, and
/// the filter's last path segment is a function the package defines. A
/// witness whose producer does not exist was not produced by it.
pub fn check_artifact_producers(
    root: &Path,
    artifacts: &EvidenceArtifacts,
) -> Result<usize, String> {
    for row in &artifacts.artifacts {
        let fail = |why: String| Err(format!("evidence_artifacts.toml {}: {why}", row.id));
        let words: Vec<&str> = row.produced_by.split_whitespace().collect();
        let Some(rest) = words.strip_prefix(&["cargo", "test"]) else {
            return fail(format!(
                "produced_by `{}` is not a `cargo test` command",
                row.produced_by
            ));
        };
        let mut package = None;
        let mut target = None;
        let mut filter = None;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                "-p" | "--package" => {
                    package = rest.get(i + 1).copied();
                    i += 2;
                }
                "--test" => {
                    target = rest.get(i + 1).copied();
                    i += 2;
                }
                "--" => break,
                word if word.starts_with('-') => i += 1,
                word => {
                    filter = Some(word);
                    i += 1;
                }
            }
        }
        let (Some(package), Some(filter)) = (package, filter) else {
            return fail(format!(
                "produced_by `{}` names no `-p <package>` and test",
                row.produced_by
            ));
        };
        let Some(dir) = workspace_package_dir(root, package) else {
            return fail(format!("package `{package}` is not a workspace member"));
        };
        if let Some(target) = target {
            let tests = dir.join("tests");
            if !tests.join(format!("{target}.rs")).is_file()
                && !tests.join(target).join("main.rs").is_file()
            {
                return fail(format!("package `{package}` has no test target `{target}`"));
            }
        }
        // A filter whose modules do not exist matches no test, and cargo
        // reports zero tests run as success: every module segment must be
        // declared, as well as the test function itself.
        let mut segments: Vec<&str> = filter.split("::").collect();
        let name = segments.pop().unwrap_or(filter);
        for module in segments {
            if !defines_text(
                &dir,
                &[format!("mod {module};"), format!("mod {module} {{")],
            ) {
                return fail(format!("package `{package}` declares no module `{module}`"));
            }
        }
        if !defines_text(&dir, &[format!("fn {name}(")]) {
            return fail(format!("package `{package}` defines no test `{name}`"));
        }
    }
    Ok(artifacts.artifacts.len())
}

/// Every `live` clause in `registries/invariants.toml` must name `checkers`
/// and `negatives` that resolve to real `#[test]` functions in workspace
/// crates (`fa-0hs4.4`).
pub fn check_live_invariant_checkers(
    root: &Path,
    invariants: &Invariants,
) -> Result<usize, String> {
    let mut checked = 0usize;
    for clause in &invariants.clauses {
        let InvariantStatus::Live {
            checkers,
            negatives,
            ..
        } = &clause.status
        else {
            continue;
        };
        let clause_id = clause.full_id();
        for (kind, checker) in checkers
            .iter()
            .map(|c| ("checker", c))
            .chain(negatives.iter().map(|c| ("negative", c)))
        {
            if workspace_package_dir(root, &checker.krate).is_none() {
                return Err(format!(
                    "invariants.toml {clause_id}: {kind} `{checker}` names unknown workspace crate `{}`",
                    checker.krate
                ));
            }
            if !checker.resolves_with(|rel| fs::read_to_string(root.join(rel)).ok()) {
                return Err(format!(
                    "invariants.toml {clause_id}: {kind} `{checker}` does not resolve to a #[test] fn in workspace test inventory"
                ));
            }
            checked += 1;
        }
    }
    Ok(checked)
}

/// Every proof and model lane names a formal file that exists (fa-0hs4.4).
/// A dormant lane still names real files: its artifact paths once pointed at
/// a `formal/lean/FaProofs/` tree and TLA+ files that were never written.
pub(crate) fn check_proof_lane_artifacts(root: &Path, lanes: &ProofLanes) -> Result<(), String> {
    let missing: Vec<String> = lanes
        .lanes
        .iter()
        .filter(|lane| !root.join(&lane.artifact_path).is_file())
        .map(|lane| format!("{} -> {}", lane.id, lane.artifact_path))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "proof_lanes.toml: artifact_path names no file: {}",
            missing.join(", ")
        ))
    }
}

/// Every unwired-module owner and every dormant proof/model lane owner must
/// name an `open` or `in_progress` bead in `.beads/issues.jsonl` (fa-0hs4.28).
pub(crate) fn check_open_bead_owners(
    open_beads: &BTreeSet<String>,
    unwired: &UnwiredModules,
    proof_lanes: &ProofLanes,
) -> Result<(), String> {
    for row in unwired.unwired.iter().chain(&unwired.unwired_items) {
        if !open_beads.contains(&row.owner_bead) {
            return Err(format!(
                "unwired_modules.toml: `{}` cites owner_bead `{}` which is not open or in_progress in .beads/issues.jsonl",
                row.path, row.owner_bead
            ));
        }
    }
    for lane in &proof_lanes.lanes {
        if lane.status != "live" && !open_beads.contains(&lane.owning_bead) {
            return Err(format!(
                "proof_lanes.toml: dormant lane `{}` cites owning_bead `{}` which is not open or in_progress in .beads/issues.jsonl",
                lane.id, lane.owning_bead
            ));
        }
    }
    Ok(())
}

/// Every unmet scoreboard gate criterion and governance row must name an
/// `open` or `in_progress` bead in `.beads/issues.jsonl` (fa-0hs4.28).
pub(crate) fn check_scoreboard_open_beads(
    open_beads: &BTreeSet<String>,
    scoreboard: &Scoreboard,
) -> Result<(), String> {
    for crit in &scoreboard.gate_criteria {
        if let Some(bead) = crit.expected.bead()
            && !open_beads.contains(bead)
        {
            return Err(format!(
                "scoreboard.toml: `{}` cites bead `{bead}` which is not open or in_progress in .beads/issues.jsonl",
                crit.id
            ));
        }
    }
    for gov in &scoreboard.governance_rows {
        if let Some(bead) = gov.expected.bead()
            && !open_beads.contains(bead)
        {
            return Err(format!(
                "scoreboard.toml: `{}` cites bead `{bead}` which is not open or in_progress in .beads/issues.jsonl",
                gov.id
            ));
        }
    }
    Ok(())
}
