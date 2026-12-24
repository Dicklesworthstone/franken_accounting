//! Every identity the kernel stores an entry at has a registered rule that
//! `fa-verify` implements (fa-r8zg.29).
//!
//! The rows are the `[[stored_identity]]` tables of `object_schemas/entry.toml`
//! (report certificates bind `entry_classes.toml`, so they cannot sit there). The
//! kernel side is read from its source: each call that creates a vertex
//! labelled `ENTRY` must take its identity from a function some row lists.
//! This checks which functions and hash domains are used. The arithmetic is
//! checked by the golden values in `fa-verify`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use fa_registry::toml::{self, Table, Value};
use fa_registry::{ControlPayloads, EntryClasses};

const FILE: &str = "object_schemas/entry.toml";
const VERIFIER: &str = "crates/fa-verify/src/";

struct Rule {
    name: String,
    domain: String,
    kernel: Vec<String>,
    verifier: String,
}

fn string(row: &Table, key: &str, ctx: &str) -> Result<String, String> {
    match row.get(key) {
        Some(Value::Str(value)) if !value.trim().is_empty() => Ok(value.clone()),
        _ => Err(format!("{FILE}: {ctx}: `{key}` must be a non-empty string")),
    }
}

fn strings(row: &Table, key: &str, ctx: &str) -> Result<Vec<String>, String> {
    let bad = || format!("{FILE}: {ctx}: `{key}` must be a non-empty list of strings");
    let Some(Value::Array(values)) = row.get(key) else {
        return Err(bad());
    };
    let values: Vec<String> = values
        .iter()
        .map(|value| match value {
            Value::Str(value) if !value.trim().is_empty() => Ok(value.clone()),
            _ => Err(bad()),
        })
        .collect::<Result<_, _>>()?;
    if values.is_empty() {
        return Err(bad());
    }
    Ok(values)
}

fn rules(
    text: &str,
    classes: &EntryClasses,
    payloads: &ControlPayloads,
) -> Result<Vec<Rule>, String> {
    let doc = toml::parse(text).map_err(|e| format!("{FILE}: {e}"))?;
    let mut rules = Vec::new();
    let mut names = BTreeSet::new();
    let mut domains = BTreeSet::new();
    for row in doc.arrays.get("stored_identity").unwrap_or(&Vec::new()) {
        let name = string(row, "name", "stored_identity")?;
        let ctx = format!("stored_identity `{name}`");
        if row.contains_key("class") {
            let class = string(row, "class", &ctx)?;
            if classes.by_name(&class).is_none() {
                return Err(format!("{FILE}: {ctx}: unregistered class `{class}`"));
            }
        }
        if row.contains_key("control_payload") {
            let payload = string(row, "control_payload", &ctx)?;
            if !payloads.rows.iter().any(|known| known.name == payload) {
                return Err(format!(
                    "{FILE}: {ctx}: unregistered control payload `{payload}`"
                ));
            }
        }
        string(row, "case", &ctx)?;
        strings(row, "inputs", &ctx)?;
        let framing = string(row, "framing", &ctx)?;
        if !matches!(framing.as_str(), "raw" | "framed") {
            return Err(format!(
                "{FILE}: {ctx}: framing `{framing}` is neither `raw` nor `framed`"
            ));
        }
        let domain = string(row, "domain", &ctx)?;
        if !names.insert(name.clone()) || !domains.insert(domain.clone()) {
            return Err(format!("{FILE}: {ctx}: duplicate name or domain"));
        }
        rules.push(Rule {
            kernel: strings(row, "kernel", &ctx)?,
            verifier: string(row, "verifier", &ctx)?,
            name,
            domain,
        });
    }
    if rules.is_empty() {
        return Err(format!("{FILE}: no [[stored_identity]] rows"));
    }
    Ok(rules)
}

/// The index just past the bracket that closes the one at `open`.
fn closed(source: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (at, byte) in source.bytes().enumerate().skip(open) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// The body of every function called `name`: a method name can repeat.
fn bodies<'a>(source: &'a str, name: &str) -> Vec<&'a str> {
    source
        .match_indices(&format!("fn {name}"))
        .filter(|(at, needle)| {
            matches!(source.as_bytes().get(at + needle.len()), Some(b'(' | b'<'))
        })
        .filter_map(|(at, _)| {
            let open = at + source[at..].find('{')?;
            Some(&source[open..closed(source, open)?])
        })
        .collect()
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Every function called in `source` whose name ends in `_vid`.
fn identity_calls(source: &str) -> BTreeSet<String> {
    source
        .match_indices("_vid(")
        .map(|(at, _)| {
            let start = source.as_bytes()[..at]
                .iter()
                .rposition(|byte| !is_word(*byte))
                .map_or(0, |at| at + 1);
            source[start..at + "_vid".len()].to_string()
        })
        .collect()
}

/// The text of a statement from `start` to its semicolon.
fn statement(source: &str, start: usize) -> &str {
    let mut depth = 0isize;
    for (at, byte) in source.bytes().enumerate().skip(start) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b';' if depth == 0 => return &source[start..at],
            _ => {}
        }
    }
    &source[start..]
}

/// One value a name is given.
struct Binding<'a> {
    at: usize,
    /// A `let` hides what the name meant before; a reassignment does not.
    declares: bool,
    value: &'a str,
}

/// Every value `name` is given in `source`: `name = …`, `let name: T = …` and
/// `let (name, …) = …`.
fn bindings<'a>(source: &'a str, name: &str) -> Vec<Binding<'a>> {
    source
        .match_indices(name)
        .filter(|(at, _)| {
            let bytes = source.as_bytes();
            let end = at + name.len();
            !at.checked_sub(1)
                .is_some_and(|before| is_word(bytes[before]) || bytes[before] == b'.')
                && !bytes.get(end).is_some_and(|after| is_word(*after))
        })
        .filter_map(|(at, _)| {
            let rest = &source[at + name.len()..];
            let line = &source[source[..at].rfind('\n').map_or(0, |at| at + 1)..at];
            let line = line.trim_start();
            let equals = rest.find('=')?;
            let between = rest[..equals].trim();
            let plain = between.is_empty() || (between == ": VId" && line.starts_with("let "));
            let tuple = line.starts_with("let (") && between.ends_with(')');
            let assigns = !matches!(rest.as_bytes().get(equals + 1), Some(b'=' | b'>'));
            ((plain || tuple) && assigns).then(|| Binding {
                at,
                declares: line.starts_with("let "),
                value: statement(source, at + name.len() + equals + 1),
            })
        })
        .collect()
}

/// Source with whole-line comments blanked, so prose cannot unbalance the
/// bracket matching, and without its trailing inline test module.
fn production(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    for line in source.lines() {
        if line.starts_with("mod tests {") {
            break;
        }
        if !line.trim_start().starts_with("//") {
            code.push_str(line);
        }
        code.push('\n');
    }
    code
}

/// Where the function around `at` starts.
fn enclosing_function(source: &str, at: usize) -> usize {
    let mut start = 0;
    let mut offset = 0;
    for line in source[..at].split_inclusive('\n') {
        let code = line.trim_start();
        let item = code
            .strip_prefix("pub ")
            .or_else(|| code.strip_prefix("pub(crate) "))
            .or_else(|| code.strip_prefix("pub(super) "))
            .unwrap_or(code);
        if item.starts_with("fn ") {
            start = offset;
        }
        offset += line.len();
    }
    start
}

/// The identity functions of every site in `source` that creates an entry,
/// with the line of each site.
fn entry_writers(source: &str) -> Vec<(usize, BTreeSet<String>)> {
    const CALL: &str = "create_vertex(";
    source
        .match_indices(CALL)
        .filter_map(|(at, _)| {
            let open = at + CALL.len() - 1;
            let arguments = &source[open + 1..closed(source, open)?];
            let labelled = arguments.match_indices("label::ENTRY").any(|(at, label)| {
                !arguments
                    .as_bytes()
                    .get(at + label.len())
                    .is_some_and(|byte| is_word(*byte))
            });
            if !labelled {
                return None;
            }
            let line = source[..at].matches('\n').count() + 1;
            let identity = arguments.split(',').next()?.trim();
            let direct = identity_calls(arguments.split("label::ENTRY").next()?);
            if !direct.is_empty() {
                return Some((line, direct));
            }
            let name = identity.rsplit('.').next()?.trim_start_matches(['&', '*']);
            let bound = bindings(source, name);
            // In its own function, the last `let` above the site and every
            // reassignment after it name it. A parameter or a field has none
            // there, so any binding of that name in the file may be its
            // source, and all must be registered.
            let function = enclosing_function(source, at);
            let mut named: Vec<_> = bound
                .iter()
                .filter(|binding| (function..at).contains(&binding.at))
                .collect();
            if let Some(last) = named.iter().rposition(|binding| binding.declares) {
                named.drain(..last);
            }
            if named.is_empty() {
                named = bound.iter().collect();
            }
            let functions = named
                .iter()
                .flat_map(|binding| identity_calls(binding.value))
                .collect();
            Some((line, functions))
        })
        .collect()
}

fn sources(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, found)?;
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            found.push(path);
        }
    }
    Ok(())
}

/// Check the `[[stored_identity]]` rows in `text` against the sources under
/// `root`. Returns how many entry-writing sites were checked.
pub(crate) fn check_stored_identities(
    root: &Path,
    text: &str,
    classes: &EntryClasses,
    payloads: &ControlPayloads,
) -> Result<usize, String> {
    let rules = rules(text, classes, payloads)?;
    let mut files = BTreeMap::<String, String>::new();
    let mut registered = BTreeMap::<String, BTreeSet<String>>::new();
    for rule in &rules {
        let ctx = format!("{FILE}: stored_identity `{}`", rule.name);
        let mut body = |reference: &str| -> Result<String, String> {
            let (path, function) = reference.split_once("::").ok_or_else(|| {
                format!("{ctx}: `{reference}` is not of the form `path::function`")
            })?;
            if !files.contains_key(path) {
                let source = fs::read_to_string(root.join(path))
                    .map_err(|e| format!("{ctx}: `{path}`: {e}"))?;
                files.insert(path.to_string(), production(&source));
            }
            let found = bodies(&files[path], function).join("\n");
            if found.is_empty() {
                return Err(format!("{ctx}: `{reference}` names no function"));
            }
            Ok(found)
        };
        let literal = format!("b\"{}\"", rule.domain);
        // The first function hashes the domain. The others only call it.
        let origin = rule.kernel[0].rsplit("::").next().unwrap_or_default();
        for (index, reference) in rule.kernel.iter().enumerate() {
            let needle = if index == 0 {
                literal.clone()
            } else {
                format!("{origin}(")
            };
            if !body(reference)?.contains(&needle) {
                return Err(format!(
                    "{ctx}: kernel function `{reference}` does not use `{needle}`"
                ));
            }
            if let Some((path, function)) = reference.split_once("::") {
                registered
                    .entry(function.to_string())
                    .or_default()
                    .insert(path.to_string());
            }
        }
        if !rule.verifier.starts_with(VERIFIER) || !body(&rule.verifier)?.contains(&literal) {
            return Err(format!(
                "{ctx}: fa-verify has no implementation: `{}` does not use `{literal}`",
                rule.verifier
            ));
        }
    }

    let mut kernel = Vec::new();
    let crates = root.join("crates");
    for entry in fs::read_dir(&crates).map_err(|e| format!("{}: {e}", crates.display()))? {
        let path = entry
            .map_err(|e| format!("{}: {e}", crates.display()))?
            .path()
            .join("src");
        if path.is_dir() {
            sources(&path, &mut kernel)?;
        }
    }
    kernel.sort();
    let mut checked = 0;
    for path in kernel {
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let source = production(&source);
        let shown = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
        for (line, functions) in entry_writers(&source) {
            if functions.is_empty() {
                return Err(format!(
                    "{shown}:{line} stores an entry at an identity this check cannot trace; bind it to a call of a `[[stored_identity]]` kernel function"
                ));
            }
            for function in functions {
                // A function defined in the same file hides any other of its name.
                let defined_here = !bodies(&source, &function).is_empty();
                if !registered
                    .get(&function)
                    .is_some_and(|paths| !defined_here || paths.contains(shown.as_ref()))
                {
                    return Err(format!(
                        "{shown}:{line} stores an entry at `{function}`, which has no [[stored_identity]] row in {FILE}; fa-verify would call honest evidence altered"
                    ));
                }
            }
            checked += 1;
        }
    }
    if checked == 0 {
        return Err("no kernel site that stores an entry was found".into());
    }
    Ok(checked)
}
