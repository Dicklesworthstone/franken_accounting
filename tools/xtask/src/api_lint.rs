//! Embedded API conformance lint (`fa-zc5w`, plan §15.2, doctrine 3 & 8).
//!
//! Enforces three structural invariants on the embedded facade and client:
//!
//! 1. Every `&self` fallible read method on `impl Book` in
//!    `crates/fa/src/book.rs` and its non-test submodules under
//!    `crates/fa/src/book/` must take a `Capability` parameter, except the
//!    frozen legacy list [`LEGACY_UNSCOPED_BOOK_READS`] which can only shrink
//!    as legacy callers migrate (stale allowlist entries fail the lint too).
//! 2. Every context/coordinate read method (`*_at_coordinate`, `*_in`) on
//!    `impl Book` must take BOTH a context (`Cx` or `PurposeContexts`) AND a
//!    `Capability` parameter.
//! 3. `crates/fa-cli/src/client.rs::call` must not construct its socket I/O
//!    request context with `Budget::INFINITE`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// One parsed `pub fn` method extracted from an `impl Book` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookMethod {
    pub name: String,
    pub line: usize,
    pub params: String,
    pub ret: String,
}

impl BookMethod {
    #[must_use]
    pub fn is_immutable_receiver(&self) -> bool {
        let first = self
            .params
            .split(',')
            .next()
            .map(str::trim)
            .unwrap_or_default();
        first == "&self"
            || (first.starts_with('&') && first.ends_with("self") && !first.contains("mut"))
    }

    #[must_use]
    pub fn is_fallible(&self) -> bool {
        self.ret.contains("Result<") || self.ret.contains("Outcome<")
    }

    #[must_use]
    pub fn has_capability_param(&self) -> bool {
        self.params.contains("Capability")
    }

    #[must_use]
    pub fn has_context_param(&self) -> bool {
        self.params.contains("&Cx")
            || self.params.contains(": &asupersync::Cx")
            || self.params.contains("PurposeContexts")
    }
}

/// Pure non-DB helpers / test hooks on `impl Book` that do not read book state
/// or are doc-hidden test probes.
const NON_READ_BOOK_HELPERS: &[&str] = &[
    "attach_book_to_book_tag",
    "inject_vertex_scan_for_test",
    "legal_hold_release_digest",
    "migration_source_proposal",
    "open_migration_proposal",
    "plan_digest",
    "prepare_retention_activation",
    "proportional_post_basis",
    "seal_tag_bytes",
    "seal_text",
];

/// Frozen ratchet list of pre-existing unscoped `&self` fallible methods on
/// `impl Book` (`fa-zc5w`). Adding a new unscoped read fails the lint;
/// removing/migrating an entry without deleting it from this list also fails
/// the lint so the list can only shrink toward zero.
const LEGACY_UNSCOPED_BOOK_READS: &[&str] = &[
    "accounts",
    "calibrate_procedure_threshold",
    "certify_report",
    "certify_report_at_instant",
    "certify_statement",
    "certify_statement_at_instant",
    "certify_trial_balance",
    "certify_trial_balance_at_instant",
    "corroborated_tick_at",
    "documents",
    "draft",
    "drafts",
    "due_date_aging",
    "due_holds",
    "due_reversals",
    "effective_date_aging",
    "explain_balance",
    "explain_entry_evidence",
    "explain_entry_lineage",
    "flow_of_funds_exhibit",
    "fold_period",
    "has_delta_since",
    "head",
    "issued_capabilities",
    "issued_capability",
    "lots",
    "migration_run",
    "migration_tie_out",
    "open_items",
    "open_items_as_of",
    "open_items_report",
    "period_transitions",
    "periods",
    "plan_migration_transition",
    "plan_transition",
    "query_native",
    "rea_snapshot",
    "read_certificate",
    "read_entry",
    "read_event",
    "replay_report",
    "resolve_known_at_instant",
    "run_procedure",
    "search",
    "spec",
    "statement",
    "superseded_by",
    "verify_availability",
    "verify_entities",
    "verify_open_items",
    "verify_projections",
    "verify_registers",
    "verify_registers_each",
    "verify_retention_policies",
    "verify_search",
];

/// Strip comments and string/char literals while preserving line numbers so
/// structural brace matching and signature scanning cannot be fooled by
/// strings or comments.
fn mask_non_code(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut block_comment_depth = 0usize;
    while i < bytes.len() {
        if block_comment_depth > 0 {
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                out.extend_from_slice(b"  ");
                i += 2;
            } else if bytes[i] == b'\n' {
                out.push(b'\n');
                i += 1;
            } else {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        // Line comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        // Block comment
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            out.extend_from_slice(b"  ");
            i += 2;
            continue;
        }
        // Raw string literal r#*"..."#*
        if (bytes[i] == b'r' || (bytes[i] == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'r'))
            && i + 1 < bytes.len()
        {
            let start = i;
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let mut k = j + 1;
                while k < bytes.len() {
                    if bytes[k] == b'"' {
                        let mut m = 0usize;
                        while m < hashes && k + 1 + m < bytes.len() && bytes[k + 1 + m] == b'#' {
                            m += 1;
                        }
                        if m == hashes {
                            k += 1 + hashes;
                            break;
                        }
                    }
                    k += 1;
                }
                for &b in &bytes[start..k] {
                    out.push(if b == b'\n' { b'\n' } else { b' ' });
                }
                i = k;
                continue;
            }
        }
        // Normal string literal "..."
        if bytes[i] == b'"' {
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(b' ');
                    out.push(if bytes[i + 1] == b'\n' { b'\n' } else { b' ' });
                    i += 2;
                    continue;
                }
                let b = bytes[i];
                out.push(if b == b'\n' { b'\n' } else { b' ' });
                i += 1;
                if b == b'"' {
                    break;
                }
            }
            continue;
        }
        // Char literal 'x' or '\n' (avoid lifetimes like &'b self)
        if bytes[i] == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.extend_from_slice(b"   ");
                i += 3;
                continue;
            }
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut k = i + 3;
                while k < bytes.len() && bytes[k] != b'\'' && bytes[k] != b'\n' {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'\'' {
                    out.resize(out.len() + (k + 1 - i), b' ');
                    i = k + 1;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("masked ASCII/UTF-8")
}

fn line_number(src: &str, offset: usize) -> usize {
    1 + src[..offset].bytes().filter(|&b| b == b'\n').count()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Extract every `pub fn` inside every `impl Book { ... }` block of `src`.
#[must_use]
pub fn extract_impl_book_methods(src: &str) -> Vec<BookMethod> {
    let masked = mask_non_code(src);
    let bytes = masked.as_bytes();
    let mut methods = Vec::new();
    let mut search = 0usize;

    while let Some(rel) = masked[search..].find("impl Book") {
        let pos = search + rel;
        let after = pos + "impl Book".len();
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = after < bytes.len() && !is_ident_byte(bytes[after]);
        if !before_ok || !after_ok {
            search = after;
            continue;
        }
        // Ensure this is an inherent `impl Book {` (not `impl Book for ...`).
        let mut cursor = after;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'{' {
            search = after;
            continue;
        }
        let block_open = cursor;
        let mut depth = 0usize;
        let mut block_close = bytes.len();
        let mut i = block_open;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        block_close = i;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        scan_methods_in_block(&masked, block_open + 1, block_close, &mut methods);
        search = block_close.saturating_add(1);
    }

    methods
}

fn scan_methods_in_block(masked: &str, start: usize, end: usize, out: &mut Vec<BookMethod>) {
    let bytes = masked.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ if depth == 0
                && (bytes[i..end].starts_with(b"pub fn ")
                    || bytes[i..end].starts_with(b"pub async fn ")) =>
            {
                let prev_ok = i == start || !is_ident_byte(bytes[i - 1]);
                if !prev_ok {
                    i += 1;
                    continue;
                }
                let fn_start = i;
                let prefix_len = if bytes[i..end].starts_with(b"pub async fn ") {
                    "pub async fn ".len()
                } else {
                    "pub fn ".len()
                };
                let mut p = i + prefix_len;
                while p < end && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                let name_start = p;
                while p < end && is_ident_byte(bytes[p]) {
                    p += 1;
                }
                let name = masked[name_start..p].to_string();
                // Skip optional generic parameter list `<...>` with balanced angle brackets.
                while p < end && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p < end && bytes[p] == b'<' {
                    let mut angles = 0usize;
                    while p < end {
                        match bytes[p] {
                            b'<' => angles += 1,
                            b'>' => {
                                angles -= 1;
                                p += 1;
                                if angles == 0 {
                                    break;
                                }
                                continue;
                            }
                            _ => {}
                        }
                        p += 1;
                    }
                }
                while p < end && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if p >= end || bytes[p] != b'(' {
                    i = p;
                    continue;
                }
                let params_open = p + 1;
                let mut parens = 0usize;
                let mut params_close = end;
                while p < end {
                    match bytes[p] {
                        b'(' => parens += 1,
                        b')' => {
                            parens -= 1;
                            if parens == 0 {
                                params_close = p;
                                p += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    p += 1;
                }
                let params = masked[params_open..params_close].trim().to_string();
                // Collect return type up to `{` or `where`.
                let ret_start = p;
                let mut body_open = end;
                while p < end {
                    if bytes[p] == b'{' {
                        body_open = p;
                        break;
                    }
                    p += 1;
                }
                let ret_raw = masked[ret_start..body_open].trim();
                let ret = ret_raw
                    .find(" where")
                    .or_else(|| ret_raw.find("\nwhere"))
                    .map_or(ret_raw, |idx| &ret_raw[..idx])
                    .trim()
                    .to_string();
                if !name.is_empty() {
                    out.push(BookMethod {
                        name,
                        line: line_number(masked, fn_start),
                        params,
                        ret,
                    });
                }
                i = body_open;
            }
            _ => i += 1,
        }
    }
}

/// Lint `crates/fa/src/book.rs` source directly. Returns every violation.
#[cfg(test)]
#[must_use]
pub fn check_book_source(book_rs: &str, display_path: &str) -> Vec<String> {
    check_book_sources(&[(display_path, book_rs)])
}

/// Lint `impl Book` methods across `crates/fa/src/book.rs` and its non-test
/// submodules. Returns every violation.
#[must_use]
pub fn check_book_sources(sources: &[(&str, &str)]) -> Vec<String> {
    let helpers: BTreeSet<&str> = NON_READ_BOOK_HELPERS.iter().copied().collect();
    let legacy: BTreeSet<&str> = LEGACY_UNSCOPED_BOOK_READS.iter().copied().collect();
    let mut seen_legacy: BTreeSet<&str> = BTreeSet::new();
    let mut violations = Vec::new();
    let mut total_methods = 0usize;

    for &(display_path, book_rs) in sources {
        let methods = extract_impl_book_methods(book_rs);
        total_methods += methods.len();
        for method in &methods {
            // Every context-scoped `*_in` method (except the `AS REPORTED IN` verb
            // `reported_in`) must accept `&Cx` or `&PurposeContexts`, and any `&self`
            // fallible `*_in` read or `*_at_coordinate` read must also accept `Capability`.
            let is_context_in = method.name.ends_with("_in") && method.name != "reported_in";
            if is_context_in || method.name.ends_with("_at_coordinate") {
                if !method.has_context_param() {
                    violations.push(format!(
                        "{display_path}:{}: `Book::{}` must accept a `&Cx` or `&PurposeContexts` parameter",
                        method.line, method.name
                    ));
                }
                if method.is_immutable_receiver()
                    && method.is_fallible()
                    && !method.has_capability_param()
                {
                    violations.push(format!(
                        "{display_path}:{}: `Book::{}` must accept a `Capability` parameter",
                        method.line, method.name
                    ));
                }
                continue;
            }

            if !method.is_immutable_receiver() || !method.is_fallible() {
                continue;
            }
            if helpers.contains(method.name.as_str()) {
                continue;
            }
            if method.has_capability_param() {
                continue;
            }
            if let Some(&entry) = legacy.get(method.name.as_str()) {
                seen_legacy.insert(entry);
                continue;
            }
            violations.push(format!(
                "{display_path}:{}: unscoped `Book::{}` read without a `Capability` parameter (fa-zc5w; take `&Cx` and `&Capability`, or expose through `ReadScope`)",
                method.line, method.name
            ));
        }
    }

    let primary = sources
        .first()
        .map_or("crates/fa/src/book.rs", |(path, _)| *path);
    if total_methods == 0 {
        violations.push(format!(
            "{primary}:1: no `pub fn` methods found in `impl Book`"
        ));
        return violations;
    }

    for stale in legacy.difference(&seen_legacy) {
        violations.push(format!(
            "{primary}:0: stale LEGACY_UNSCOPED_BOOK_READS entry `{stale}` (remove migrated method from ratchet list)"
        ));
    }

    violations
}

fn collect_book_submodule_sources(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name == "tests" {
                continue;
            }
            collect_book_submodule_sources(root, &path, out)?;
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))?;
            out.push((rel, text));
        }
    }
    Ok(())
}

fn collect_book_sources(root: &Path) -> Result<Vec<(String, String)>, String> {
    let book_rel = "crates/fa/src/book.rs".to_string();
    let book_src =
        fs::read_to_string(root.join(&book_rel)).map_err(|e| format!("{book_rel}: {e}"))?;
    let mut sources = vec![(book_rel, book_src)];
    collect_book_submodule_sources(root, &root.join("crates/fa/src/book"), &mut sources)?;
    Ok(sources)
}

/// Lint `crates/fa-cli/src/client.rs` so the live socket `Cx` never uses
/// `Budget::INFINITE`.
#[must_use]
pub fn check_client_source(client_rs: &str, display_path: &str) -> Vec<String> {
    let masked = mask_non_code(client_rs);
    let mut violations = Vec::new();
    for (idx, line) in masked.lines().enumerate() {
        if line.contains("Budget::INFINITE") {
            violations.push(format!(
                "{display_path}:{}: daemon client socket I/O must use a bounded `Budget`, not `Budget::INFINITE` (fa-zc5w)",
                idx + 1
            ));
        }
    }
    violations
}

/// Run the embedded API conformance lint across the workspace.
pub fn check_workspace(root: &Path) -> Result<(usize, usize), String> {
    let book_sources = collect_book_sources(root)?;
    let book_refs: Vec<(&str, &str)> = book_sources
        .iter()
        .map(|(path, src)| (path.as_str(), src.as_str()))
        .collect();
    let client_rel = "crates/fa-cli/src/client.rs";
    let client_src =
        fs::read_to_string(root.join(client_rel)).map_err(|e| format!("{client_rel}: {e}"))?;

    let mut violations = check_book_sources(&book_refs);
    violations.extend(check_client_source(&client_src, client_rel));

    if !violations.is_empty() {
        return Err(violations.join("\n"));
    }

    let scoped = book_sources
        .iter()
        .flat_map(|(_, src)| extract_impl_book_methods(src))
        .filter(|m| m.is_immutable_receiver() && m.is_fallible() && m.has_capability_param())
        .count();
    Ok((scoped, LEGACY_UNSCOPED_BOOK_READS.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn book_reads_require_capability() {
        let root = crate::default_workspace_root();
        let (scoped, legacy) = check_workspace(&root).expect("real workspace must pass api-lint");
        assert!(
            scoped >= 180,
            "expected at least 180 capability-gated Book reads, got {scoped}"
        );
        assert!(
            legacy > 0 && legacy <= 80,
            "expected legacy unscoped Book read ratchet <= 80, got {legacy}"
        );

        // Planted negative 1: a new pub Book read without a Capability parameter MUST fail.
        let book_src =
            fs::read_to_string(root.join("crates/fa/src/book.rs")).expect("read book.rs");
        let injected_unscoped = book_src.replacen(
            "impl Book {",
            "impl Book {\n    pub fn rogue_balance(&self, period: &str) -> Result<TrialBalance, BookError> { unimplemented!() }\n",
            1,
        );
        let errs = check_book_source(&injected_unscoped, "crates/fa/src/book.rs");
        assert!(
            errs.iter()
                .any(|e| e.contains("rogue_balance") && e.contains("Capability")),
            "planted unscoped Book read must fail api_lint: {errs:?}"
        );

        // Planted negative 2: a coordinate read missing `&Cx` MUST fail.
        let injected_no_cx = book_src.replacen(
            "impl Book {",
            "impl Book {\n    pub fn rogue_at_coordinate(&self, capability: &fa_policy::Capability, coord: &Coordinate) -> Outcome<TrialBalance> { unimplemented!() }\n",
            1,
        );
        let errs = check_book_source(&injected_no_cx, "crates/fa/src/book.rs");
        assert!(
            errs.iter()
                .any(|e| e.contains("rogue_at_coordinate") && e.contains("&Cx")),
            "planted coordinate read missing &Cx must fail api_lint: {errs:?}"
        );

        // Planted negative 3: an async pub Book read without Capability MUST fail.
        let injected_async_unscoped = book_src.replacen(
            "impl Book {",
            "impl Book {\n    pub async fn rogue_async_balance(&self, period: &str) -> Result<TrialBalance, BookError> { unimplemented!() }\n",
            1,
        );
        let errs = check_book_source(&injected_async_unscoped, "crates/fa/src/book.rs");
        assert!(
            errs.iter()
                .any(|e| e.contains("rogue_async_balance") && e.contains("Capability")),
            "planted async unscoped Book read must fail api_lint: {errs:?}"
        );

        // Planted negative 4: any `*_in` constructor or read missing `&Cx` or `Capability` MUST fail.
        let injected_in_bad = book_src.replacen(
            "impl Book {",
            "impl Book {\n    pub fn rogue_open_in(dir: &Path) -> Result<Self, BookError> { unimplemented!() }\n    pub fn rogue_read_in(&self, cx: &Cx) -> Outcome<TrialBalance> { unimplemented!() }\n",
            1,
        );
        let in_errs = check_book_source(&injected_in_bad, "crates/fa/src/book.rs");
        assert!(
            in_errs
                .iter()
                .any(|e| e.contains("rogue_open_in") && e.contains("&Cx")),
            "planted *_in constructor missing &Cx must fail api_lint: {in_errs:?}"
        );
        assert!(
            in_errs
                .iter()
                .any(|e| e.contains("rogue_read_in") && e.contains("Capability")),
            "planted *_in read missing Capability must fail api_lint: {in_errs:?}"
        );

        // Planted negative 5: client socket I/O using Budget::INFINITE MUST fail.
        let bad_client =
            "pub fn call() { let cx = runtime.request_cx_with_budget(Budget::INFINITE); }";
        let client_errs = check_client_source(bad_client, "crates/fa-cli/src/client.rs");
        assert!(
            client_errs.iter().any(|e| e.contains("Budget::INFINITE")),
            "planted Budget::INFINITE in client.rs must fail api_lint: {client_errs:?}"
        );

        // Planted negative 6: an unscoped `impl Book` read inside a `crates/fa/src/book/*.rs`
        // submodule MUST fail multi-file api_lint just like one in `book.rs`.
        let book_sources = collect_book_sources(&root).expect("collect book sources");
        let mut with_rogue_submod: Vec<(&str, &str)> = book_sources
            .iter()
            .map(|(path, src)| (path.as_str(), src.as_str()))
            .collect();
        with_rogue_submod.push((
            "crates/fa/src/book/submod.rs",
            "impl Book {\n    pub fn rogue_submod_balance(&self, period: &str) -> Outcome<TrialBalance> { unimplemented!() }\n}\n",
        ));
        let submod_errs = check_book_sources(&with_rogue_submod);
        assert!(
            submod_errs.iter().any(|e| {
                e.contains("crates/fa/src/book/submod.rs")
                    && e.contains("rogue_submod_balance")
                    && e.contains("Capability")
            }),
            "planted unscoped Book read in a book submodule must fail api_lint: {submod_errs:?}"
        );
    }

    #[test]
    fn extract_impl_book_methods_handles_non_ascii_bytes_without_panicking() {
        let src = r#"
impl Book {
    const MARKER: char = '§';
    pub fn scoped_read(&self, cx: &Cx, cap: &Capability) -> Result<(), BookError> {
        let _ = Self::MARKER;
        Ok(())
    }
}
"#;
        let methods = extract_impl_book_methods(src);
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].name, "scoped_read");
        assert!(methods[0].has_context_param());
        assert!(methods[0].has_capability_param());
    }

    #[test]
    fn mask_non_code_handles_escaped_single_quote_char_literal() {
        let src = r#"
impl Book {
    pub fn scoped_before(&self, cx: &Cx, cap: &Capability) -> Result<(), BookError> {
        let _pair = ('\'', '"');
        Ok(())
    }

    pub fn rogue_after_escaped_quote(&self) -> Result<(), BookError> {
        Ok(())
    }
}
"#;
        let errs = check_book_source(src, "crates/fa/src/book.rs");
        assert!(
            errs.iter()
                .any(|e| e.contains("rogue_after_escaped_quote") && e.contains("Capability")),
            "escaped single-quote char literal must not hide later unscoped reads: {errs:?}"
        );
    }
}
