//! Tarjan SCC condensation & monolith LOC analyzer (`xtask scc-check`, bead fa-r8zg.5).
//!
//! Computes the internal module dependency graph (`use crate::...`, `use super::...`,
//! and qualified `crate::...` references outside comments, strings, and `#[cfg(test)]`
//! sections) for each selected crate, runs deterministic Tarjan Strongly Connected
//! Components condensation, and reports non-trivial cycles + largest-module LOC metrics.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Summary metrics for one analyzed crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrateSccReport {
    pub crate_name: String,
    pub module_count: usize,
    pub max_module_loc: usize,
    pub max_module_path: String,
    pub boundary_edge_count: usize,
    /// Non-trivial strongly connected components (2 or more mutually dependent modules).
    pub cycles: Vec<Vec<String>>,
}

impl CrateSccReport {
    #[must_use]
    pub fn non_trivial_scc_count(&self) -> usize {
        self.cycles.len()
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let cycles_json = self
            .cycles
            .iter()
            .map(|scc| {
                let members = scc
                    .iter()
                    .map(|m| format!("\"{}\"", escape_json(m)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("[{members}]")
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"crate\":\"{}\",\"module_count\":{},\"max_module_loc\":{},\"max_module_path\":\"{}\",\"non_trivial_scc_count\":{},\"boundary_edge_count\":{},\"cycles\":[{}]}}",
            escape_json(&self.crate_name),
            self.module_count,
            self.max_module_loc,
            escape_json(&self.max_module_path),
            self.non_trivial_scc_count(),
            self.boundary_edge_count,
            cycles_json,
        )
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Analyze internal module dependencies and Tarjan SCCs for `<crate_root>/src`.
pub fn analyze_crate_dir(crate_name: &str, src_dir: &Path) -> Result<CrateSccReport, String> {
    if !src_dir.is_dir() {
        return Err(format!(
            "scc-check: source directory missing for `{crate_name}`: {}",
            src_dir.display()
        ));
    }
    let mut rs_files = Vec::new();
    collect_rs_files(src_dir, &mut rs_files)?;
    rs_files.sort();

    // Map each file to its canonical module path relative to `src/`.
    let mut modules: BTreeMap<String, (PathBuf, usize, String)> = BTreeMap::new();
    for path in rs_files {
        let rel = path
            .strip_prefix(src_dir)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mod_name = module_path_from_rel(rel);
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let loc = text.lines().count();
        modules.insert(mod_name, (path, loc, text));
    }

    let known_modules: BTreeSet<String> = modules.keys().cloned().collect();
    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for name in &known_modules {
        edges.insert(name.clone(), BTreeSet::new());
    }

    let mut max_module_loc = 0usize;
    let mut max_module_path = String::new();
    for (mod_name, (path, loc, text)) in &modules {
        if *loc > max_module_loc
            || (*loc == max_module_loc
                && path.display().to_string().as_str() < max_module_path.as_str())
        {
            max_module_loc = *loc;
            max_module_path = path
                .strip_prefix(src_dir)
                .unwrap_or(path)
                .display()
                .to_string();
        }
        let cleaned = strip_comments_strings_and_cfg_tests(text);
        let targets = extract_module_refs(mod_name, &cleaned, &known_modules);
        if let Some(adj) = edges.get_mut(mod_name) {
            for tgt in targets {
                if tgt != *mod_name {
                    adj.insert(tgt);
                }
            }
        }
    }

    let boundary_edge_count: usize = edges.values().map(BTreeSet::len).sum();
    let cycles = tarjan_non_trivial_sccs(&edges);

    Ok(CrateSccReport {
        crate_name: crate_name.to_string(),
        module_count: modules.len(),
        max_module_loc,
        max_module_path,
        boundary_edge_count,
        cycles,
    })
}

/// Analyze a set of workspace crates under `<root>/crates/<name>/src`.
pub fn analyze_workspace_crates(
    root: &Path,
    crate_names: &[&str],
) -> Result<Vec<CrateSccReport>, String> {
    let mut out = Vec::with_capacity(crate_names.len());
    for name in crate_names {
        let src_dir = root.join("crates").join(name).join("src");
        out.push(analyze_crate_dir(name, &src_dir)?);
    }
    Ok(out)
}

/// Fail if any analyzed crate contains a non-trivial strongly connected component.
pub fn enforce_acyclic(reports: &[CrateSccReport]) -> Result<(), String> {
    let mut failures = Vec::new();
    for report in reports {
        for cycle in &report.cycles {
            failures.push(format!(
                "FAIL scc-check: crate `{}` has cyclic module SCC: [{}]",
                report.crate_name,
                cycle.join(" <-> ")
            ));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn module_path_from_rel(rel: &Path) -> String {
    let mut parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(last) = parts.last_mut() {
        if let Some(stem) = last.strip_suffix(".rs") {
            *last = stem.to_string();
        }
    }
    if matches!(parts.as_slice(), [one] if one == "lib" || one == "main") {
        return "crate".to_string();
    }
    if parts.last().map(String::as_str) == Some("mod") {
        parts.pop();
    }
    if parts.is_empty() {
        "crate".to_string()
    } else {
        parts.join("::")
    }
}

/// Strip line/block comments, string literals, and `#[cfg(test)]` blocks so
/// test-only edges do not pollute production module dependency graphs.
fn strip_comments_strings_and_cfg_tests(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut no_comments = String::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < n && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        no_comments.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'"' {
            no_comments.push(' ');
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        no_comments.push(bytes[i] as char);
        i += 1;
    }

    // Drop `#[cfg(test)]` items (either brace-delimited `mod tests { ... }` or semicolon `mod tests;`).
    let mut out = String::with_capacity(no_comments.len());
    let mut rest = no_comments.as_str();
    while let Some(pos) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + "#[cfg(test)]".len()..];
        let mut idx = 0usize;
        let ab = after.as_bytes();
        let mut brace_depth = 0usize;
        let mut seen_brace = false;
        while idx < ab.len() {
            match ab[idx] {
                b'{' => {
                    seen_brace = true;
                    brace_depth += 1;
                }
                b'}' if seen_brace => {
                    brace_depth = brace_depth.saturating_sub(1);
                    if brace_depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                b';' if !seen_brace => {
                    idx += 1;
                    break;
                }
                _ => {}
            }
            idx += 1;
        }
        rest = &after[idx..];
    }
    out.push_str(rest);
    out
}

fn extract_module_refs(
    current_mod: &str,
    cleaned: &str,
    known_modules: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let parent_parts: Vec<&str> = if current_mod == "crate" {
        Vec::new()
    } else {
        let mut parts: Vec<&str> = current_mod.split("::").collect();
        parts.pop();
        parts
    };

    for prefix in ["crate::", "super::"] {
        let mut search = cleaned;
        while let Some(pos) = search.find(prefix) {
            let preceded_by_ident = pos > 0 && search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                || (pos > 0 && search.as_bytes()[pos - 1] == b'_');
            search = &search[pos + prefix.len()..];
            if preceded_by_ident {
                continue;
            }
            let path_slice: String = search
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            let segments: Vec<&str> = path_slice.split("::").filter(|s| !s.is_empty()).collect();
            if segments.is_empty() {
                continue;
            }
            let base: Vec<&str> = if prefix == "crate::" {
                segments
            } else {
                let mut combined = parent_parts.clone();
                for seg in segments {
                    if seg == "super" {
                        combined.pop();
                    } else {
                        combined.push(seg);
                    }
                }
                combined
            };
            // Longest known module prefix wins (`foo::bar` before `foo`).
            for len in (1..=base.len()).rev() {
                let candidate = base[..len].join("::");
                if known_modules.contains(&candidate) {
                    refs.insert(candidate);
                    break;
                }
            }
        }
    }
    refs
}

/// Deterministic Tarjan SCC algorithm returning every non-trivial SCC (`len >= 2`),
/// with nodes sorted inside each SCC and SCCs sorted lexicographically.
fn tarjan_non_trivial_sccs(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    struct State<'a> {
        edges: &'a BTreeMap<String, BTreeSet<String>>,
        index: usize,
        indices: BTreeMap<String, usize>,
        lowlink: BTreeMap<String, usize>,
        stack: Vec<String>,
        on_stack: BTreeSet<String>,
        sccs: Vec<Vec<String>>,
    }

    fn strongconnect(v: &str, st: &mut State<'_>) {
        let idx = st.index;
        st.index += 1;
        st.indices.insert(v.to_string(), idx);
        st.lowlink.insert(v.to_string(), idx);
        st.stack.push(v.to_string());
        st.on_stack.insert(v.to_string());

        let neighbors: Vec<String> = st
            .edges
            .get(v)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        for w in neighbors {
            if !st.indices.contains_key(&w) {
                strongconnect(&w, st);
                let low_w = st.lowlink[&w];
                if let Some(low_v) = st.lowlink.get_mut(v) {
                    if low_w < *low_v {
                        *low_v = low_w;
                    }
                }
            } else if st.on_stack.contains(&w) {
                let idx_w = st.indices[&w];
                if let Some(low_v) = st.lowlink.get_mut(v) {
                    if idx_w < *low_v {
                        *low_v = idx_w;
                    }
                }
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut component = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                let done = w == v;
                component.push(w);
                if done {
                    break;
                }
            }
            if component.len() >= 2 {
                component.sort();
                st.sccs.push(component);
            }
        }
    }

    let mut state = State {
        edges,
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };

    for node in edges.keys() {
        if !state.indices.contains_key(node) {
            strongconnect(node, &mut state);
        }
    }
    state.sccs.sort();
    state.sccs
}
