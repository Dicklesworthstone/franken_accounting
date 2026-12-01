//! Kernel-law mutation campaign artifact verification (`fa-0hs4.15`):
//! parses `evidence/mutation/kernel_laws.toml` + `.results`, verifies that
//! every claimed `KILLED` row carries matching kill-log digests, and detects
//! stale results whenever a `registries/mutants.toml` row changes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use fa_registry::evidence_artifacts::blake3_hex;
use fa_registry::invariants::{Checker, Target};
use fa_registry::mutants::{Mutant, MutantLedger};

fn checker_id(checker: &Checker) -> String {
    match &checker.target {
        Target::Lib => format!("{}::lib::{}", checker.krate, checker.path),
        Target::Test(file) => format!("{}::tests/{file}.rs::{}", checker.krate, checker.path),
    }
}

/// One line of a `.results` file (`<MUT-id> KILLED|SURVIVED|UNRUN [log_digest=<hex>] [row_digest=<hex>]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultRow {
    pub id: String,
    pub verdict: String,
    pub log_digest: Option<String>,
    pub row_digest: Option<String>,
}

/// One `[[mutant.kill]]` record from a committed mutation-campaign TOML artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillRecord {
    pub test: String,
    pub excerpt: String,
    pub remote: String,
    pub log_digest: Option<String>,
}

/// One `[[mutant]]` record from a committed mutation-campaign TOML artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactMutant {
    pub id: String,
    pub verdict: String,
    pub law: String,
    pub file: String,
    pub row_digest: Option<String>,
    pub kills: Vec<KillRecord>,
}

/// Parsed mutation-campaign witness artifact (`evidence/mutation/kernel_laws.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignArtifact {
    pub commit: String,
    pub tree: String,
    pub toolchain: String,
    pub worker: String,
    pub mutants_declared: usize,
    pub killed_declared: usize,
    pub mutants: Vec<ArtifactMutant>,
}

/// Verification summary for a mutation campaign record against the live ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignReport {
    pub commit: String,
    pub total: usize,
    pub killed: usize,
    pub stale_rows: Vec<String>,
}

/// Canonical BLAKE3 hex digest of one `registries/mutants.toml` row so any
/// change to `file`, `find`, `replace`, `law`, or `killed_by` invalidates
/// older execution records.
#[must_use]
pub fn mutant_row_digest(mutant: &Mutant) -> String {
    let mut payload = String::from("fa:mutant-row:v1\n");
    payload.push_str(&mutant.id);
    payload.push('\n');
    payload.push_str(&mutant.file);
    payload.push('\n');
    payload.push_str(&mutant.find);
    payload.push('\n');
    payload.push_str(&mutant.replace);
    payload.push('\n');
    payload.push_str(&mutant.law);
    payload.push('\n');
    for checker in &mutant.killed_by {
        payload.push_str(&checker_id(checker));
        payload.push('\n');
    }
    blake3_hex(payload.as_bytes())
}

/// Canonical BLAKE3 hex digest over the recorded kill excerpts of one mutant.
#[must_use]
pub fn kill_log_digest(kills: &[KillRecord]) -> String {
    let mut payload = String::from("fa:mutant-kill-log:v1\n");
    for kill in kills {
        payload.push_str(&kill.test);
        payload.push('\n');
        payload.push_str(&kill.excerpt);
        payload.push('\n');
        payload.push_str(&kill.remote);
        payload.push('\n');
    }
    blake3_hex(payload.as_bytes())
}

/// Parse an execution `.results` file. Preserves the 2-column format
/// (`MUT-001 KILLED`) and also accepts optional `log_digest=<64-hex>` and
/// `row_digest=<64-hex>` key-value bindings on each line.
pub fn parse_results_rows(text: &str) -> Result<BTreeMap<String, ResultRow>, String> {
    let mut rows = BTreeMap::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 {
            return Err(format!("xtask: results line {}: `{line}`", n + 1));
        }
        let id = fields[0];
        let verdict = fields[1];
        if !matches!(verdict, "KILLED" | "SURVIVED" | "UNRUN") {
            return Err(format!(
                "xtask: results line {}: verdict `{verdict}`",
                n + 1
            ));
        }
        let mut log_digest = None;
        let mut row_digest = None;
        for token in &fields[2..] {
            if let Some(hex) = token.strip_prefix("log_digest=") {
                if !is_hex64(hex) {
                    return Err(format!(
                        "xtask: results line {}: invalid log_digest `{hex}`",
                        n + 1
                    ));
                }
                if log_digest.replace(hex.to_string()).is_some() {
                    return Err(format!(
                        "xtask: results line {}: duplicate log_digest",
                        n + 1
                    ));
                }
            } else if let Some(hex) = token.strip_prefix("row_digest=") {
                if !is_hex64(hex) {
                    return Err(format!(
                        "xtask: results line {}: invalid row_digest `{hex}`",
                        n + 1
                    ));
                }
                if row_digest.replace(hex.to_string()).is_some() {
                    return Err(format!(
                        "xtask: results line {}: duplicate row_digest",
                        n + 1
                    ));
                }
            } else {
                return Err(format!("xtask: results line {}: `{line}`", n + 1));
            }
        }
        let row = ResultRow {
            id: id.to_string(),
            verdict: verdict.to_string(),
            log_digest,
            row_digest,
        };
        if rows.insert(id.to_string(), row).is_some() {
            return Err(format!(
                "xtask: results line {}: `{id}` recorded twice",
                n + 1
            ));
        }
    }
    Ok(rows)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_toml_string(raw: &str, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() < 2 || !trimmed.starts_with('"') || !trimmed.ends_with('"') {
        return Err(format!(
            "mutation artifact line {line_no}: expected quoted string, got `{trimmed}`"
        ));
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(format!(
                        "mutation artifact line {line_no}: unsupported escape `\\{other}`"
                    ));
                }
                None => {
                    return Err(format!(
                        "mutation artifact line {line_no}: trailing backslash"
                    ));
                }
            }
        } else if ch == '"' {
            return Err(format!(
                "mutation artifact line {line_no}: unescaped quote inside string"
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Parse a committed mutation-campaign TOML artifact (`evidence/mutation/kernel_laws.toml`).
pub fn parse_campaign_artifact(text: &str) -> Result<CampaignArtifact, String> {
    enum Section {
        Header,
        Mutant,
        Kill,
    }
    let mut section = Section::Header;
    let mut commit = String::new();
    let mut tree = String::new();
    let mut toolchain = String::new();
    let mut worker = String::new();
    let mut mutants_declared: Option<usize> = None;
    let mut killed_declared: Option<usize> = None;
    let mut mutants: Vec<ArtifactMutant> = Vec::new();
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[mutant]]" {
            mutants.push(ArtifactMutant {
                id: String::new(),
                verdict: String::new(),
                law: String::new(),
                file: String::new(),
                row_digest: None,
                kills: Vec::new(),
            });
            seen_keys.clear();
            section = Section::Mutant;
            continue;
        }
        if line == "[[mutant.kill]]" {
            let Some(current) = mutants.last_mut() else {
                return Err(format!(
                    "mutation artifact line {line_no}: [[mutant.kill]] before [[mutant]]"
                ));
            };
            current.kills.push(KillRecord {
                test: String::new(),
                excerpt: String::new(),
                remote: String::new(),
                log_digest: None,
            });
            seen_keys.clear();
            section = Section::Kill;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!(
                "mutation artifact line {line_no}: expected key = value, got `{line}`"
            ));
        };
        let key = k.trim();
        let val = v.trim();
        if !seen_keys.insert(key) {
            return Err(format!(
                "mutation artifact line {line_no}: duplicate key `{key}` in section"
            ));
        }
        match section {
            Section::Header => match key {
                "commit" => commit = parse_toml_string(val, line_no)?,
                "tree" => tree = parse_toml_string(val, line_no)?,
                "toolchain" => toolchain = parse_toml_string(val, line_no)?,
                "worker" => worker = parse_toml_string(val, line_no)?,
                "mutants" => {
                    mutants_declared = Some(val.parse().map_err(|_| {
                        format!("mutation artifact line {line_no}: invalid integer `{val}`")
                    })?);
                }
                "killed" => {
                    killed_declared = Some(val.parse().map_err(|_| {
                        format!("mutation artifact line {line_no}: invalid integer `{val}`")
                    })?);
                }
                other => {
                    return Err(format!(
                        "mutation artifact line {line_no}: unknown header key `{other}`"
                    ));
                }
            },
            Section::Mutant => {
                let current = mutants
                    .last_mut()
                    .ok_or_else(|| "internal: missing current mutant".to_string())?;
                match key {
                    "id" => current.id = parse_toml_string(val, line_no)?,
                    "verdict" => current.verdict = parse_toml_string(val, line_no)?,
                    "law" => current.law = parse_toml_string(val, line_no)?,
                    "file" => current.file = parse_toml_string(val, line_no)?,
                    "row_digest" => {
                        let hex = parse_toml_string(val, line_no)?;
                        if !is_hex64(&hex) {
                            return Err(format!(
                                "mutation artifact line {line_no}: invalid row_digest `{hex}`"
                            ));
                        }
                        current.row_digest = Some(hex);
                    }
                    other => {
                        return Err(format!(
                            "mutation artifact line {line_no}: unknown mutant key `{other}`"
                        ));
                    }
                }
            }
            Section::Kill => {
                let current = mutants
                    .last_mut()
                    .and_then(|m| m.kills.last_mut())
                    .ok_or_else(|| "internal: missing current kill".to_string())?;
                match key {
                    "test" => current.test = parse_toml_string(val, line_no)?,
                    "excerpt" => current.excerpt = parse_toml_string(val, line_no)?,
                    "remote" => current.remote = parse_toml_string(val, line_no)?,
                    "log_digest" => {
                        let hex = parse_toml_string(val, line_no)?;
                        if !is_hex64(&hex) {
                            return Err(format!(
                                "mutation artifact line {line_no}: invalid kill log_digest `{hex}`"
                            ));
                        }
                        current.log_digest = Some(hex);
                    }
                    other => {
                        return Err(format!(
                            "mutation artifact line {line_no}: unknown kill key `{other}`"
                        ));
                    }
                }
            }
        }
    }

    if commit.is_empty() || tree.is_empty() || toolchain.is_empty() {
        return Err("mutation artifact header must declare commit, tree, and toolchain".into());
    }
    let mutants_declared =
        mutants_declared.ok_or_else(|| "mutation artifact header missing `mutants`".to_string())?;
    let killed_declared =
        killed_declared.ok_or_else(|| "mutation artifact header missing `killed`".to_string())?;
    if mutants_declared != mutants.len() {
        return Err(format!(
            "mutation artifact header declares {mutants_declared} mutants, found {}",
            mutants.len()
        ));
    }

    Ok(CampaignArtifact {
        commit,
        tree,
        toolchain,
        worker,
        mutants_declared,
        killed_declared,
        mutants,
    })
}

/// Verify a `.results` file and its companion campaign TOML artifact against
/// `ledger` (and anchor every mutant against `root` when `check_workspace` is true).
///
/// Refuses:
/// - any mutant whose `results` verdict is not `KILLED`,
/// - any mutant missing from the campaign artifact or lacking a `FAILED` kill excerpt,
/// - any mutant whose `log_digest` does not match the digest of its recorded kill excerpts.
///
/// Reports stale rows in `CampaignReport::stale_rows` whenever a mutant's
/// `file`, `law`, `killed_by` test list, or optional `row_digest` has drifted
/// from the live `ledger`.
pub fn verify_campaign_record(
    root: Option<&Path>,
    ledger: &MutantLedger,
    results_text: &str,
    artifact_text: &str,
) -> Result<CampaignReport, String> {
    if let Some(root) = root {
        ledger.verify_against_workspace(|rel| std::fs::read_to_string(root.join(rel)).ok())?;
    }
    let results = parse_results_rows(results_text)?;
    let artifact = parse_campaign_artifact(artifact_text)?;
    let mut by_id: BTreeMap<&str, &ArtifactMutant> = BTreeMap::new();
    for m in &artifact.mutants {
        if m.id.is_empty() {
            return Err("mutation campaign: artifact contains a [[mutant]] without an id".into());
        }
        if by_id.insert(m.id.as_str(), m).is_some() {
            return Err(format!(
                "mutation campaign: duplicate [[mutant]] record `{}` in artifact",
                m.id
            ));
        }
    }
    let known_ids: BTreeMap<&str, ()> =
        ledger.mutants.iter().map(|m| (m.id.as_str(), ())).collect();
    for id in results.keys() {
        if !known_ids.contains_key(id.as_str()) {
            return Err(format!(
                "mutation campaign: unknown mutant `{id}` in results file"
            ));
        }
    }
    for id in by_id.keys() {
        if !known_ids.contains_key(*id) {
            return Err(format!(
                "mutation campaign: unknown mutant `{id}` in campaign artifact"
            ));
        }
    }

    let mut stale_rows = Vec::new();
    let mut killed = 0usize;

    for mutant in &ledger.mutants {
        let Some(res_row) = results.get(&mutant.id) else {
            return Err(format!(
                "mutation campaign: `{}` has no entry in results file",
                mutant.id
            ));
        };
        if res_row.verdict != "KILLED" {
            return Err(format!(
                "mutation campaign: `{}` verdict is `{}` (must be KILLED)",
                mutant.id, res_row.verdict
            ));
        }
        let Some(art_row) = by_id.get(mutant.id.as_str()) else {
            return Err(format!(
                "mutation campaign: `{}` claimed KILLED in results but absent from artifact",
                mutant.id
            ));
        };
        if art_row.verdict != "KILLED" {
            return Err(format!(
                "mutation campaign: `{}` artifact verdict is `{}` (must be KILLED)",
                mutant.id, art_row.verdict
            ));
        }
        if art_row.kills.is_empty() {
            return Err(format!(
                "mutation campaign: `{}` claims KILLED with zero [[mutant.kill]] excerpts",
                mutant.id
            ));
        }
        for kill in &art_row.kills {
            if kill.test.trim().is_empty() {
                return Err(format!(
                    "mutation campaign: `{}` has a [[mutant.kill]] with an empty test identifier",
                    mutant.id
                ));
            }
            if !kill.excerpt.contains("FAILED") {
                return Err(format!(
                    "mutation campaign: `{}` kill excerpt for `{}` does not show FAILED",
                    mutant.id, kill.test
                ));
            }
            if let Some(claimed_kill_digest) = &kill.log_digest {
                let actual = blake3_hex(kill.excerpt.as_bytes());
                if claimed_kill_digest != &actual {
                    return Err(format!(
                        "mutation campaign: `{}` kill log_digest mismatch for `{}` (claimed {claimed_kill_digest}, actual {actual})",
                        mutant.id, kill.test
                    ));
                }
            }
        }
        if let Some(claimed_digest) = &res_row.log_digest {
            let actual = kill_log_digest(&art_row.kills);
            if claimed_digest != &actual {
                return Err(format!(
                    "mutation campaign: `{}` log_digest mismatch between results and artifact (claimed {claimed_digest}, actual {actual})",
                    mutant.id
                ));
            }
        }

        // Staleness detection against live mutants.toml row.
        let expected_tests: Vec<String> = mutant.killed_by.iter().map(checker_id).collect();
        let recorded_tests: Vec<String> = art_row.kills.iter().map(|k| k.test.clone()).collect();
        let live_row_digest = mutant_row_digest(mutant);
        let mut is_stale = art_row.file != mutant.file
            || art_row.law != mutant.law
            || recorded_tests != expected_tests;
        if let Some(recorded_digest) = &res_row.row_digest
            && recorded_digest != &live_row_digest
        {
            is_stale = true;
        }
        if let Some(recorded_digest) = &art_row.row_digest
            && recorded_digest != &live_row_digest
        {
            is_stale = true;
        }
        if is_stale {
            stale_rows.push(mutant.id.clone());
        }
        killed += 1;
    }

    if killed != artifact.killed_declared {
        return Err(format!(
            "mutation campaign: header declares {} killed, verified {killed}",
            artifact.killed_declared
        ));
    }

    Ok(CampaignReport {
        commit: artifact.commit,
        total: ledger.mutants.len(),
        killed,
        stale_rows,
    })
}

#[cfg(test)]
fn fresh_artifact_for_ledger(ledger: &MutantLedger) -> String {
    let mut out = format!(
        "commit = \"0123456789abcdef0123456789abcdef01234567\"\n\
tree = \"fedcba9876543210fedcba9876543210fedcba98\"\n\
toolchain = \"rustc 1.100.0-nightly\"\n\
worker = \"synthetic\"\n\
mutants = {}\n\
killed = {}\n\n",
        ledger.mutants.len(),
        ledger.mutants.len()
    );
    for m in &ledger.mutants {
        out.push_str(&format!(
            "[[mutant]]\nid = \"{}\"\nverdict = \"KILLED\"\nlaw = \"{}\"\nfile = \"{}\"\nrow_digest = \"{}\"\n",
            m.id,
            m.law,
            m.file,
            mutant_row_digest(m),
        ));
        for checker in &m.killed_by {
            let test = checker_id(checker);
            let excerpt = format!("test {} ... FAILED", checker.path);
            let digest = blake3_hex(excerpt.as_bytes());
            out.push_str(&format!(
                "[[mutant.kill]]\ntest = \"{test}\"\nexcerpt = \"{excerpt}\"\nremote = \"exit=101\"\nlog_digest = \"{digest}\"\n"
            ));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
#[test]
fn results_with_mismatched_log_digest_are_refused() {
    let root = crate::default_workspace_root();
    let ledger = MutantLedger::embedded().expect("mutants.toml");
    let artifact_text = fresh_artifact_for_ledger(&ledger);
    let artifact = parse_campaign_artifact(&artifact_text).expect("parse artifact");

    // Build a results file carrying valid log_digest bindings for every mutant.
    let mut valid_lines = Vec::new();
    for m in &artifact.mutants {
        let digest = kill_log_digest(&m.kills);
        valid_lines.push(format!("{} KILLED log_digest={digest}", m.id));
    }
    let valid_results = valid_lines.join("\n") + "\n";
    let ok_report = verify_campaign_record(Some(&root), &ledger, &valid_results, &artifact_text)
        .expect("matching log digests pass");
    assert_eq!(ok_report.killed, 38);
    assert!(ok_report.stale_rows.is_empty(), "{ok_report:?}");

    // Planted negative 1: flip one hex nibble in MUT-001's results log_digest -> refused.
    let bogus = "0".repeat(64);
    let mut bad_lines = valid_lines.clone();
    bad_lines[0] = format!("{} KILLED log_digest={bogus}", artifact.mutants[0].id);
    let bad_results = bad_lines.join("\n") + "\n";
    let err = verify_campaign_record(None, &ledger, &bad_results, &artifact_text)
        .expect_err("mismatched results log_digest must be refused");
    assert!(err.contains("MUT-001"), "{err}");
    assert!(err.contains("log_digest mismatch"), "{err}");

    // Planted negative 2: tamper with a kill excerpt in the artifact while keeping
    // the original valid results log_digest -> refused (caught on per-kill digest too).
    let tampered_artifact = artifact_text.replacen(
        "test amount::tests::checked_arithmetic_refuses_overflow_and_unit_mixing ... FAILED",
        "test amount::tests::checked_arithmetic_refuses_overflow_and_unit_mixing ... FAILED (tampered)",
        1,
    );
    let err2 = verify_campaign_record(None, &ledger, &valid_results, &tampered_artifact)
        .expect_err("tampered kill excerpt must fail log_digest verification");
    assert!(err2.contains("MUT-001"), "{err2}");
    assert!(err2.contains("log_digest mismatch"), "{err2}");

    // Planted negative 3: strip per-kill log_digest fields and tamper excerpt ->
    // results-level log_digest alone still refuses the tampered artifact.
    let no_kill_digest_tampered: String = tampered_artifact
        .lines()
        .filter(|line| !line.starts_with("log_digest = "))
        .map(|line| format!("{line}\n"))
        .collect();
    let err3 = verify_campaign_record(None, &ledger, &valid_results, &no_kill_digest_tampered)
        .expect_err(
            "results-level log_digest must refuse tampered artifact without per-kill digests",
        );
    assert!(err3.contains("MUT-001"), "{err3}");
    assert!(err3.contains("log_digest mismatch"), "{err3}");

    // Planted negative 4: unknown mutant ID in results file -> refused.
    let extra_results = format!("{valid_results}MUT-999 KILLED\n");
    let err4 = verify_campaign_record(None, &ledger, &extra_results, &artifact_text)
        .expect_err("unknown mutant ID in results must be refused");
    assert!(err4.contains("MUT-999"), "{err4}");
}

#[cfg(test)]
#[test]
fn stale_results_are_reported_for_changed_rows() {
    let ledger = MutantLedger::embedded().expect("mutants.toml");
    let artifact_text = fresh_artifact_for_ledger(&ledger);

    // Stamp every row with its current live row_digest -> 0 stale rows.
    let mut stamped_lines = Vec::new();
    for mutant in &ledger.mutants {
        let rd = mutant_row_digest(mutant);
        stamped_lines.push(format!("{} KILLED row_digest={rd}", mutant.id));
    }
    let stamped_results = stamped_lines.join("\n") + "\n";
    let clean = verify_campaign_record(None, &ledger, &stamped_results, &artifact_text)
        .expect("fresh stamped record verifies");
    assert!(clean.stale_rows.is_empty(), "{clean:?}");

    // Mutate MUT-004's `replace` field in-memory (simulating a changed mutants.toml row).
    let mut changed_ledger = ledger.clone();
    changed_ledger.mutants[3].replace.push_str(" /* changed */");
    let stale_by_digest =
        verify_campaign_record(None, &changed_ledger, &stamped_results, &artifact_text)
            .expect("stale check succeeds and reports stale rows");
    assert_eq!(
        stale_by_digest.stale_rows,
        vec![changed_ledger.mutants[3].id.clone()],
        "changing a row's patch must mark its prior execution record stale"
    );

    // Without explicit row_digest stamps, changing a row's law or killed_by test
    // list still marks that row stale against the campaign artifact metadata.
    let plain_results: String = ledger
        .mutants
        .iter()
        .map(|m| format!("{} KILLED\n", m.id))
        .collect();
    let mut changed_law_ledger = ledger.clone();
    changed_law_ledger.mutants[0].law = "FA-INV-99.changed".into();
    let extra_checker = changed_law_ledger.mutants[0].killed_by[0].clone();
    changed_law_ledger.mutants[1].killed_by.push(extra_checker);
    // Strip row_digest from the artifact so metadata checks are exercised directly.
    let no_digest_artifact: String = artifact_text
        .lines()
        .filter(|line| !line.starts_with("row_digest = "))
        .map(|line| format!("{line}\n"))
        .collect();
    let stale_by_meta = verify_campaign_record(
        None,
        &changed_law_ledger,
        &plain_results,
        &no_digest_artifact,
    )
    .expect("metadata drift reports stale rows");
    assert_eq!(
        stale_by_meta.stale_rows,
        vec!["MUT-001".to_string(), "MUT-002".to_string()]
    );
}

#[cfg(test)]
#[test]
fn committed_kernel_laws_mutation_record_verifies() {
    let root = crate::default_workspace_root();
    let ledger = MutantLedger::embedded().expect("mutants.toml");
    let results_text = std::fs::read_to_string(root.join("evidence/mutation/kernel_laws.results"))
        .expect("read kernel_laws.results");
    let artifact_text = std::fs::read_to_string(root.join("evidence/mutation/kernel_laws.toml"))
        .expect("read kernel_laws.toml");
    let report = verify_campaign_record(Some(&root), &ledger, &results_text, &artifact_text)
        .expect("committed kernel_laws campaign record must parse and anchor cleanly");
    assert_eq!(report.total, 38);
    assert_eq!(report.killed, 38);
    if report.commit == "b953dae5f3c52cf0090a40939000b5f6b2597a7b" {
        // Commit 3894ee8e added a second killed_by test to MUT-032 and MUT-033
        // after b953dae5's campaign artifact was captured, so the staleness
        // detector must report both rows until the campaign is re-executed.
        assert_eq!(
            report.stale_rows,
            vec!["MUT-032".to_string(), "MUT-033".to_string()],
            "expected historical drift on MUT-032 and MUT-033 from commit 3894ee8e"
        );
    } else {
        assert!(
            report.stale_rows.is_empty(),
            "stale rows: {:?}",
            report.stale_rows
        );
    }
}

#[cfg(test)]
#[test]
fn parse_campaign_artifact_refuses_unescaped_quotes_and_duplicate_keys() {
    let base = "\
commit = \"0123456789abcdef0123456789abcdef01234567\"
tree = \"fedcba9876543210fedcba9876543210fedcba98\"
toolchain = \"rustc 1.100.0-nightly\"
worker = \"synthetic\"
mutants = 1
killed = 1

[[mutant]]
id = \"MUT-001\"
verdict = \"KILLED\"
law = \"FA-INV-01\"
file = \"crates/fa-money/src/amount.rs\"
[[mutant.kill]]
test = \"fa-money::lib::t\"
excerpt = \"test t ... FAILED\"
remote = \"exit=101\"
";
    assert!(parse_campaign_artifact(base).is_ok());

    let unescaped = base.replace("worker = \"synthetic\"", "worker = \"syn\" \"thetic\"");
    let err = parse_campaign_artifact(&unescaped).unwrap_err();
    assert!(err.contains("unescaped quote"), "{err}");

    let dup_header = format!("commit = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n{base}");
    let err = parse_campaign_artifact(&dup_header).unwrap_err();
    assert!(err.contains("duplicate key `commit`"), "{err}");

    let dup_verdict = base.replace(
        "verdict = \"KILLED\"",
        "verdict = \"SURVIVED\"\nverdict = \"KILLED\"",
    );
    let err = parse_campaign_artifact(&dup_verdict).unwrap_err();
    assert!(err.contains("duplicate key `verdict`"), "{err}");

    let dup_kill = base.replace(
        "remote = \"exit=101\"",
        "remote = \"exit=0\"\nremote = \"exit=101\"",
    );
    let err = parse_campaign_artifact(&dup_kill).unwrap_err();
    assert!(err.contains("duplicate key `remote`"), "{err}");
}
