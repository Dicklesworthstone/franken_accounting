//! Coverage-guided fuzzing loop, deterministic AFL-style edge tracker,
//! bounded execution/time/memory budgets, and per-target run records
//! (plan §16.8, bead `fa-yrhb`).
//!
//! Operates strictly inside `#![forbid(unsafe_code)]` and the closed
//! dependency universe:
//! - Every edge comes exclusively from real control-flow branches, typed
//!   decoder/parser outcomes, normalized static error templates, and decoded
//!   structure shape buckets inside the target — **never** from hashing raw
//!   input bytes. Two distinct malformed inputs that fail at the same parser
//!   check emit the identical edge set.
//! - Coverage-guided search retains inputs that discover at least one new
//!   `(edge_id, hit_bucket)` transition and feeds them back into mutation
//!   (including AFL-style deterministic single-byte sweep on newly discovered
//!   short entries and multi-parent corpus crossover).
//! - An unguided baseline runner shares the exact same PRNG, mutators, seed
//!   corpus, and budget with corpus edge-retention turned off, enabling
//!   apples-to-apples verification that guidance reaches multi-step faults
//!   that random mutation does not.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::time::Instant;

use crate::{Crash, DetRng, FuzzTarget, LIVE_TARGETS, minimize_crash, seeds_for_target};

/// Tool identifier emitted in [`FuzzRunRecord`] artifacts.
pub const TOOL_NAME: &str = "fa-fuzz-guided";

/// Tool version emitted in [`FuzzRunRecord`] artifacts.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default RSS / corpus memory ceiling (256 MiB) for bounded campaigns.
pub const DEFAULT_MAX_RSS_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum input byte length eligible for AFL-style deterministic 1-byte sweep
/// when newly retained in the corpus.
const DET_SWEEP_MAX_LEN: usize = 32;

/// Maximum number of bytes mutated per deterministic sweep step budget share.
const DET_SWEEP_MAX_POS: usize = 16;

/// Mix a 64-bit value using SplitMix64 finalizer (pure deterministic integer).
#[must_use]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// FNV-1a 64-bit hash over a normalized ASCII byte slice.
#[must_use]
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Convert an edge hit count into an AFL-style logarithmic bucket (`1..=8`).
#[must_use]
const fn hit_bucket(hits: u8) -> u8 {
    match hits {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=7 => 4,
        8..=15 => 5,
        16..=31 => 6,
        32..=127 => 7,
        128..=255 => 8,
    }
}

/// Normalize a parser/decoder error message into a static template hash by
/// stripping all input-dependent echoes:
/// - Quoted strings (`"..."`, `'...'`, `` `...` ``) collapse to `""`.
/// - Bracketed byte/token lists (`[...]`) collapse to `[]`.
/// - Hex runs (`0x...` or 6+ hex chars containing a digit) collapse to `#`.
/// - Decimal numbers collapse to `N`.
///
/// This guarantees that two arbitrary garbage inputs failing at the same
/// parser check map to the exact same edge tag, preventing spurious "new edge"
/// inflation from input-echoed diagnostics.
#[must_use]
pub fn normalize_error_template(msg: &str) -> u64 {
    let bytes = msg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len().min(160));
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 160 {
        let b = bytes[i];
        match b {
            b'"' | b'\'' | b'`' => {
                let quote = b;
                out.push(b'"');
                out.push(b'"');
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'[' => {
                out.push(b'[');
                out.push(b']');
                let mut depth = 1usize;
                i += 1;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'[' {
                        depth += 1;
                    } else if bytes[i] == b']' {
                        depth -= 1;
                    }
                    i += 1;
                }
            }
            b'0' if i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') => {
                out.push(b'#');
                i += 2;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
            }
            c if c.is_ascii_digit() => {
                out.push(b'N');
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
            }
            c if c.is_ascii_alphabetic() => {
                let start = i;
                let mut all_hex = true;
                let mut has_digit = false;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    if !bytes[i].is_ascii_hexdigit() {
                        all_hex = false;
                    }
                    if bytes[i].is_ascii_digit() {
                        has_digit = true;
                    }
                    i += 1;
                }
                if all_hex && has_digit && i - start >= 6 {
                    out.push(b'#');
                } else {
                    for &ch in &bytes[start..i] {
                        if out.len() >= 160 {
                            break;
                        }
                        out.push(ch.to_ascii_lowercase());
                    }
                }
            }
            c if c.is_ascii_whitespace() => {
                if out.last().copied() != Some(b' ') {
                    out.push(b' ');
                }
                i += 1;
            }
            c if c.is_ascii_punctuation() => {
                out.push(c);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    fnv1a64(&out)
}

#[derive(Default)]
struct ActiveTrace {
    enabled: bool,
    prev_loc: u64,
    edges: BTreeMap<u64, u8>,
}

thread_local! {
    static TRACE: RefCell<ActiveTrace> = RefCell::new(ActiveTrace::default());
}

/// Execute `f` while capturing AFL-style `(prev_loc >> 1) ^ curr_loc` edges.
/// Returns the set of `(edge_id, hit_bucket)` keys observed during `f`.
pub fn with_edge_trace<F: FnOnce()>(f: F) -> BTreeSet<u64> {
    TRACE.with(|cell| {
        let mut t = cell.borrow_mut();
        t.enabled = true;
        t.prev_loc = 0x9e37_79b9_7f4a_7c15;
        t.edges.clear();
    });
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    TRACE.with(|cell| {
        let mut t = cell.borrow_mut();
        t.enabled = false;
        let mut keys = BTreeSet::new();
        for (&edge, &hits) in &t.edges {
            let bucket = u64::from(hit_bucket(hits));
            keys.insert(mix64(edge ^ (bucket.wrapping_mul(0x9e37_79b9_7f4a_7c15))));
        }
        t.edges.clear();
        keys
    })
}

/// Execute `f` while capturing edges AND preserving whether `f` panicked.
fn trace_with_panic<F: FnOnce()>(f: F) -> (bool, BTreeSet<u64>) {
    TRACE.with(|cell| {
        let mut t = cell.borrow_mut();
        t.enabled = true;
        t.prev_loc = 0x9e37_79b9_7f4a_7c15;
        t.edges.clear();
    });
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err();
    let keys = TRACE.with(|cell| {
        let mut t = cell.borrow_mut();
        t.enabled = false;
        let mut keys = BTreeSet::new();
        for (&edge, &hits) in &t.edges {
            let bucket = u64::from(hit_bucket(hits));
            keys.insert(mix64(edge ^ (bucket.wrapping_mul(0x9e37_79b9_7f4a_7c15))));
        }
        t.edges.clear();
        keys
    });
    (panicked, keys)
}

/// Record a control-flow location transition `(site, tag)` into the active
/// thread-local edge trace (zero-cost no-op outside guided tracing).
#[inline]
pub fn record_loc(site: u32, tag: u64) {
    TRACE.with(|cell| {
        let mut t = cell.borrow_mut();
        if !t.enabled {
            return;
        }
        let loc = mix64((u64::from(site) << 32) ^ tag);
        let edge = (t.prev_loc >> 1) ^ loc;
        t.prev_loc = loc;
        let entry = t.edges.entry(edge).or_insert(0);
        *entry = entry.saturating_add(1);
    });
}

/// Record a boolean branch decision at `site` and return `cond`.
#[inline]
#[must_use]
pub fn record_branch(site: u32, cond: bool) -> bool {
    record_loc(site, u64::from(cond));
    cond
}

/// Record a normalized static error message template at `site`.
#[inline]
pub fn record_err_template(site: u32, msg: &str) {
    record_loc(site, 0x8000_0000_0000_0000 | normalize_error_template(msg));
}

/// Record a `Result` outcome using `Display` formatting on `Err` (normalized
/// to strip input-echoed data).
#[inline]
pub fn record_result<T, E: fmt::Display>(site: u32, res: &Result<T, E>) {
    match res {
        Ok(_) => record_loc(site, 1),
        Err(e) => record_err_template(site, &e.to_string()),
    }
}

/// Record a `Result` outcome using `Debug` formatting on `Err` (preserving
/// enum variant names while stripping input-echoed numbers/quotes/hex).
#[inline]
pub fn record_result_dbg<T, E: fmt::Debug>(site: u32, res: &Result<T, E>) {
    match res {
        Ok(_) => record_loc(site, 1),
        Err(e) => record_err_template(site, &format!("{e:?}")),
    }
}

/// Record an `Option` outcome (`Some` vs `None`).
#[inline]
pub fn record_option<T>(site: u32, opt: &Option<T>) {
    record_loc(site, if opt.is_some() { 1 } else { 0 });
}

/// Record a logarithmically bucketed structural count (`0, 1, 2, 3, 4..7, 8..15, 16+`).
#[inline]
pub fn record_count_bucket(site: u32, count: usize) {
    let bucket: u64 = match count {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 3,
        4..=7 => 4,
        8..=15 => 5,
        _ => 6,
    };
    record_loc(site, 0x4000_0000_0000_0000 | bucket);
}

/// Independently measure the distinct edge count covered by `inputs` when run
/// through `run`, starting from a fresh empty edge map.
#[must_use]
pub fn measure_corpus_edges(run: fn(&[u8]), inputs: &[Vec<u8>]) -> usize {
    let mut covered = BTreeSet::new();
    for input in inputs {
        let edges = with_edge_trace(|| run(input));
        covered.extend(edges);
    }
    covered.len()
}

/// Budgets governing a guided or unguided fuzzing campaign (`fa-yrhb`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzBudget {
    /// Maximum number of target executions (including initial seeds).
    pub max_executions: usize,
    /// Wall-clock time budget in seconds.
    pub max_seconds: u64,
    /// Resident memory / retained corpus byte budget.
    pub max_rss_bytes: u64,
    /// Maximum total entries retained in the corpus.
    pub max_corpus_entries: usize,
    /// Deterministic PRNG seed for reproducible campaigns.
    pub seed: u64,
    /// Target-run budget for crash minimization (`minimize_crash`).
    pub minimize_budget: usize,
}

impl FuzzBudget {
    /// Fast, bounded default suitable for unit/acceptance verification across all 16 targets.
    #[must_use]
    pub const fn for_target_smoke(seed: u64) -> Self {
        Self {
            max_executions: 160,
            max_seconds: 15,
            max_rss_bytes: DEFAULT_MAX_RSS_BYTES,
            max_corpus_entries: 128,
            seed,
            minimize_budget: 2048,
        }
    }
}

/// Per-target fuzzing run record required by `fa-yrhb`:
/// edges covered at start and end, corpus size, executions, elapsed seconds,
/// budget bounds, and tool identity/version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzRunRecord {
    pub target: String,
    pub tool: String,
    pub tool_version: String,
    pub seed_count: usize,
    pub corpus_size: usize,
    pub edges_before: usize,
    pub edges_after: usize,
    pub executions: usize,
    pub elapsed_ms: u64,
    pub max_seconds: u64,
    pub max_rss_bytes: u64,
    pub observed_rss_bytes: Option<u64>,
    pub corpus_bytes: usize,
    pub status: String,
}

impl FuzzRunRecord {
    /// Exact decimal seconds string (`<sec>.<millis>`, zero floating point).
    #[must_use]
    pub fn seconds_str(&self) -> String {
        let secs = self.elapsed_ms / 1000;
        let ms = self.elapsed_ms % 1000;
        format!("{secs}.{ms:03}")
    }

    /// Render this run record as a canonical JSONL event line.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let rss = match self.observed_rss_bytes {
            Some(v) => v.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\"event\":\"fuzz_run_record\",\"target\":\"{}\",\"tool\":\"{}\",\"tool_version\":\"{}\",\"seed_count\":{},\"corpus_size\":{},\"edges_before\":{},\"edges_after\":{},\"executions\":{},\"elapsed_ms\":{},\"seconds\":\"{}\",\"max_seconds\":{},\"max_rss_bytes\":{},\"observed_rss_bytes\":{},\"corpus_bytes\":{},\"status\":\"{}\"}}",
            escape_str(&self.target),
            escape_str(&self.tool),
            escape_str(&self.tool_version),
            self.seed_count,
            self.corpus_size,
            self.edges_before,
            self.edges_after,
            self.executions,
            self.elapsed_ms,
            self.seconds_str(),
            self.max_seconds,
            self.max_rss_bytes,
            rss,
            self.corpus_bytes,
            escape_str(&self.status),
        )
    }

    /// Render this run record as canonical TOML for on-disk retention.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("target = \"{}\"\n", escape_str(&self.target)));
        out.push_str(&format!("tool = \"{}\"\n", escape_str(&self.tool)));
        out.push_str(&format!(
            "tool_version = \"{}\"\n",
            escape_str(&self.tool_version)
        ));
        out.push_str(&format!("seed_count = {}\n", self.seed_count));
        out.push_str(&format!("corpus_size = {}\n", self.corpus_size));
        out.push_str(&format!("edges_before = {}\n", self.edges_before));
        out.push_str(&format!("edges_after = {}\n", self.edges_after));
        out.push_str(&format!("executions = {}\n", self.executions));
        out.push_str(&format!("elapsed_ms = {}\n", self.elapsed_ms));
        out.push_str(&format!("seconds = \"{}\"\n", self.seconds_str()));
        out.push_str(&format!("max_seconds = {}\n", self.max_seconds));
        out.push_str(&format!("max_rss_bytes = {}\n", self.max_rss_bytes));
        if let Some(rss) = self.observed_rss_bytes {
            out.push_str(&format!("observed_rss_bytes = {rss}\n"));
        }
        out.push_str(&format!("corpus_bytes = {}\n", self.corpus_bytes));
        out.push_str(&format!("status = \"{}\"\n", escape_str(&self.status)));
        out
    }

    /// Parse a retained TOML run record and verify every required field is present.
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let doc = fa_registry::toml::parse(text).map_err(|e| format!("run record TOML: {e}"))?;
        let tbl = &doc.root;
        let req_str = |k: &str| -> Result<String, String> {
            match tbl.get(k) {
                Some(fa_registry::toml::Value::Str(s)) if !s.is_empty() => Ok(s.clone()),
                _ => Err(format!("missing or invalid string field `{k}`")),
            }
        };
        let req_u64 = |k: &str| -> Result<u64, String> {
            match tbl.get(k) {
                Some(fa_registry::toml::Value::Int(v)) if *v >= 0 => {
                    u64::try_from(*v).map_err(|_| format!("out-of-range integer `{k}`"))
                }
                _ => Err(format!("missing or invalid integer field `{k}`")),
            }
        };
        let req_usize = |k: &str| -> Result<usize, String> {
            usize::try_from(req_u64(k)?).map_err(|_| format!("out-of-range usize `{k}`"))
        };
        let observed_rss_bytes = match tbl.get("observed_rss_bytes") {
            Some(fa_registry::toml::Value::Int(v)) if *v >= 0 => {
                Some(u64::try_from(*v).map_err(|_| "out-of-range observed_rss_bytes".to_string())?)
            }
            Some(_) => return Err("invalid observed_rss_bytes".to_string()),
            None => None,
        };
        // Validate `seconds` is present and matches `elapsed_ms`.
        let seconds_field = req_str("seconds")?;
        let elapsed_ms = req_u64("elapsed_ms")?;
        let expected_secs = format!("{}.{:03}", elapsed_ms / 1000, elapsed_ms % 1000);
        if seconds_field != expected_secs {
            return Err(format!(
                "seconds `{seconds_field}` does not match elapsed_ms {elapsed_ms} (expected `{expected_secs}`)"
            ));
        }
        let rec = Self {
            target: req_str("target")?,
            tool: req_str("tool")?,
            tool_version: req_str("tool_version")?,
            seed_count: req_usize("seed_count")?,
            corpus_size: req_usize("corpus_size")?,
            edges_before: req_usize("edges_before")?,
            edges_after: req_usize("edges_after")?,
            executions: req_usize("executions")?,
            elapsed_ms,
            max_seconds: req_u64("max_seconds")?,
            max_rss_bytes: req_u64("max_rss_bytes")?,
            observed_rss_bytes,
            corpus_bytes: req_usize("corpus_bytes")?,
            status: req_str("status")?,
        };
        if rec.edges_after < rec.edges_before {
            return Err(format!(
                "edges_after ({}) cannot be less than edges_before ({})",
                rec.edges_after, rec.edges_before
            ));
        }
        if rec.corpus_size < rec.seed_count {
            return Err(format!(
                "corpus_size ({}) cannot be less than seed_count ({})",
                rec.corpus_size, rec.seed_count
            ));
        }
        Ok(rec)
    }
}

/// Complete output of a coverage-guided (or unguided baseline) campaign.
#[derive(Clone, Debug)]
pub struct GuidedOutcome {
    pub record: FuzzRunRecord,
    pub seed_edges: BTreeSet<u64>,
    pub final_edges: BTreeSet<u64>,
    pub retained_corpus: Vec<Vec<u8>>,
    pub crash: Option<Crash>,
}

fn escape_str(s: &str) -> String {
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

/// Read current resident set size in bytes on Linux via `/proc/self/statm`
/// without any `unsafe` FFI; returns `None` on platforms without `/proc`.
#[must_use]
pub fn current_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    resident_pages.checked_mul(4096)
}

/// Mutate `parent` using coverage-guided AFL/libFuzzer operators (including
/// single-byte random replacement, arithmetic +/-1..35, bit/byte flips,
/// boundary values, insert/delete/duplicate, and crossover splice with `other`).
fn mutate_guided(rng: &mut DetRng, parent: &[u8], other: Option<&[u8]>) -> Vec<u8> {
    let mut out = parent.to_vec();
    // 55% single localized mutation (preserves intermediate step progress);
    // 45% havoc stack of 2..=4 mutations.
    let steps = if rng.next_usize(100) < 55 {
        1
    } else {
        2 + rng.next_usize(3)
    };
    for _ in 0..steps {
        let op = rng.next_usize(10);
        match op {
            0 if !out.is_empty() => {
                // Single-byte random replacement (covers all 256 byte values).
                let idx = rng.next_usize(out.len());
                out[idx] = (rng.next_u64() & 0xff) as u8;
            }
            1 if !out.is_empty() => {
                // Single-bit flip.
                let idx = rng.next_usize(out.len());
                let bit = 1u8 << (rng.next_usize(8) as u8);
                out[idx] ^= bit;
            }
            2 if !out.is_empty() => {
                // Small byte arithmetic +/- 1..=35 (AFL arith stage).
                let idx = rng.next_usize(out.len());
                let delta = 1u8 + (rng.next_usize(35) as u8);
                if rng.next_usize(2) == 0 {
                    out[idx] = out[idx].wrapping_add(delta);
                } else {
                    out[idx] = out[idx].wrapping_sub(delta);
                }
            }
            3 if !out.is_empty() => {
                // Interesting byte splice.
                const INTERESTING_U8: &[u8] = &[
                    0x00, 0x01, 0x02, 0x20, 0x7f, 0x80, 0xfe, 0xff, b'\n', b'"', b'<', b'{', b'[',
                ];
                let idx = rng.next_usize(out.len());
                out[idx] = INTERESTING_U8[rng.next_usize(INTERESTING_U8.len())];
            }
            4 if out.len() >= 4 => {
                // Interesting u32 LE boundary splice.
                const INTERESTING_U32: &[u32] = &[
                    0,
                    1,
                    2,
                    16,
                    255,
                    256,
                    4096,
                    65_535,
                    65_536,
                    0x0100_0000,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_fffe,
                    0xffff_ffff,
                ];
                let pos = rng.next_usize(out.len() - 3);
                let val = INTERESTING_U32[rng.next_usize(INTERESTING_U32.len())].to_le_bytes();
                out[pos..pos + 4].copy_from_slice(&val);
            }
            5 if !out.is_empty() => {
                // Truncate.
                let new_len = rng.next_usize(out.len());
                out.truncate(new_len);
            }
            6 if out.len() < 8192 => {
                // Insert 1..=16 bytes.
                let pos = rng.next_usize(out.len() + 1);
                let count = 1 + rng.next_usize(16);
                let fill = (rng.next_u64() & 0xff) as u8;
                out.splice(pos..pos, std::iter::repeat_n(fill, count));
            }
            7 if out.len() >= 2 => {
                // Delete slice.
                let start = rng.next_usize(out.len());
                let max_del = (out.len() - start).min(32);
                let del = 1 + rng.next_usize(max_del);
                out.drain(start..start + del);
            }
            8 if !out.is_empty() && out.len() < 8192 => {
                // Crossover splice with another corpus entry if available, else self-duplicate.
                if let Some(mate) = other
                    && !mate.is_empty()
                {
                    let cut_a = rng.next_usize(out.len() + 1);
                    let cut_b = rng.next_usize(mate.len());
                    out.truncate(cut_a);
                    let tail_len = (mate.len() - cut_b).min(8192usize.saturating_sub(out.len()));
                    out.extend_from_slice(&mate[cut_b..cut_b + tail_len]);
                } else {
                    let start = rng.next_usize(out.len());
                    let len = (1 + rng.next_usize((out.len() - start).min(32)))
                        .min(8192usize.saturating_sub(out.len()));
                    let chunk = out[start..start + len].to_vec();
                    let insert_at = rng.next_usize(out.len() + 1);
                    out.splice(insert_at..insert_at, chunk);
                }
            }
            _ => {
                if out.len() < 8192 {
                    out.push((rng.next_u64() & 0xff) as u8);
                } else if !out.is_empty() {
                    let idx = rng.next_usize(out.len());
                    out[idx] ^= 0xff;
                }
            }
        }
    }
    out
}

/// Core campaign engine parameterized by `coverage_guided: bool`.
fn run_campaign_inner(
    target_name: &'static str,
    run: fn(&[u8]),
    seeds: &[Vec<u8>],
    budget: &FuzzBudget,
    coverage_guided: bool,
) -> GuidedOutcome {
    let start = Instant::now();
    let mut rng = DetRng::new(budget.seed);
    let mut retained_corpus: Vec<Vec<u8>> = if seeds.is_empty() {
        vec![Vec::new()]
    } else {
        seeds.to_vec()
    };
    let seed_count = retained_corpus.len();
    let mut corpus_bytes: usize = retained_corpus.iter().map(Vec::len).sum();
    let mut seen_inputs: BTreeSet<u64> = retained_corpus.iter().map(|s| fnv1a64(s)).collect();

    let mut global_edges: BTreeSet<u64> = BTreeSet::new();
    let mut executions = 0usize;
    let mut crash: Option<Crash> = None;

    // 1. Evaluate initial seed corpus to establish `edges_before`.
    for seed in &retained_corpus {
        executions += 1;
        let (panicked, edges) = trace_with_panic(|| run(seed));
        global_edges.extend(edges);
        if panicked {
            crash = Some(Crash {
                target: target_name,
                input: seed.clone(),
                minimized: minimize_crash(run, seed, budget.minimize_budget)
                    .unwrap_or_else(|| seed.clone()),
            });
            break;
        }
    }
    let seed_edges = global_edges.clone();
    let edges_before = seed_edges.len();

    // Queue of corpus indices awaiting an AFL-style deterministic 1-byte sweep
    // (only for short inputs <= DET_SWEEP_MAX_LEN when coverage_guided = true).
    let mut det_queue: Vec<(usize, usize, u16)> = Vec::new();
    if coverage_guided {
        for (idx, seed) in retained_corpus.iter().enumerate() {
            if !seed.is_empty() && seed.len() <= DET_SWEEP_MAX_LEN {
                det_queue.push((idx, 0, 0));
            }
        }
    }

    // 2. Bounded evolutionary search loop (time, execution, and RSS/memory budgets).
    while crash.is_none() && executions < budget.max_executions {
        if start.elapsed().as_secs() >= budget.max_seconds {
            break;
        }
        if let Some(rss) = current_rss_bytes()
            && rss > budget.max_rss_bytes
        {
            break;
        }
        if u64::try_from(corpus_bytes).unwrap_or(u64::MAX) > budget.max_rss_bytes {
            break;
        }

        let use_det = coverage_guided && !det_queue.is_empty() && executions.is_multiple_of(2);
        let candidate = if use_det {
            // Pop next deterministic (corpus_idx, byte_pos, byte_val) step from the newest entry.
            let last_idx = det_queue.len() - 1;
            let (c_idx, pos, val) = det_queue[last_idx];
            let parent = &retained_corpus[c_idx];
            let max_pos = parent.len().min(DET_SWEEP_MAX_POS);
            if pos >= max_pos {
                det_queue.pop();
                continue;
            }
            let next_val = val + 1;
            if next_val >= 256 {
                if pos + 1 < max_pos {
                    det_queue[last_idx] = (c_idx, pos + 1, 0);
                } else {
                    det_queue.pop();
                }
            } else {
                det_queue[last_idx] = (c_idx, pos, next_val);
            }
            let b = val as u8;
            if parent[pos] == b {
                continue;
            }
            let mut mutated = parent.clone();
            mutated[pos] = b;
            mutated
        } else {
            // Select parent: when guided, favor recently retained entries 65% of the time.
            let pool_len = if coverage_guided {
                retained_corpus.len()
            } else {
                seed_count
            };
            let parent_idx = if coverage_guided && pool_len > seed_count && rng.next_usize(100) < 65
            {
                let recent_window = (pool_len - seed_count).min(8);
                pool_len - 1 - rng.next_usize(recent_window)
            } else {
                rng.next_usize(pool_len)
            };
            let other = if pool_len > 1 {
                Some(retained_corpus[rng.next_usize(pool_len)].as_slice())
            } else {
                None
            };
            mutate_guided(&mut rng, &retained_corpus[parent_idx], other)
        };

        executions += 1;
        let (panicked, edges) = trace_with_panic(|| run(&candidate));
        if panicked {
            global_edges.extend(edges);
            crash = Some(Crash {
                target: target_name,
                input: candidate.clone(),
                minimized: minimize_crash(run, &candidate, budget.minimize_budget)
                    .unwrap_or_else(|| candidate.clone()),
            });
            break;
        }
        let mut discovered_new_edge = false;
        for edge in edges {
            if global_edges.insert(edge) {
                discovered_new_edge = true;
            }
        }
        if coverage_guided
            && discovered_new_edge
            && retained_corpus.len() < budget.max_corpus_entries
        {
            let h = fnv1a64(&candidate);
            if seen_inputs.insert(h) {
                let next_bytes = corpus_bytes.saturating_add(candidate.len());
                if u64::try_from(next_bytes).unwrap_or(u64::MAX) <= budget.max_rss_bytes {
                    let new_idx = retained_corpus.len();
                    let eligible_det =
                        !candidate.is_empty() && candidate.len() <= DET_SWEEP_MAX_LEN;
                    retained_corpus.push(candidate);
                    corpus_bytes = next_bytes;
                    if eligible_det {
                        det_queue.push((new_idx, 0, 0));
                    }
                }
            }
        }
    }

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let edges_after = global_edges.len();
    let status = if crash.is_some() { "crash" } else { "ok" }.to_string();
    let record = FuzzRunRecord {
        target: target_name.to_string(),
        tool: TOOL_NAME.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        seed_count,
        corpus_size: retained_corpus.len(),
        edges_before,
        edges_after,
        executions,
        elapsed_ms,
        max_seconds: budget.max_seconds,
        max_rss_bytes: budget.max_rss_bytes,
        observed_rss_bytes: current_rss_bytes(),
        corpus_bytes,
        status,
    };
    GuidedOutcome {
        record,
        seed_edges,
        final_edges: global_edges,
        retained_corpus,
        crash,
    }
}

/// Run a coverage-guided campaign over `run` starting from `seeds`.
#[must_use]
pub fn run_guided_campaign(
    target_name: &'static str,
    run: fn(&[u8]),
    seeds: &[Vec<u8>],
    budget: &FuzzBudget,
) -> GuidedOutcome {
    run_campaign_inner(target_name, run, seeds, budget, true)
}

/// Run the identical campaign with coverage-guided corpus feedback disabled
/// (mutating strictly from the initial seeds) as the scientific control for
/// `guided_search_reaches_a_planted_fault_that_random_input_does_not`.
#[must_use]
pub fn run_unguided_campaign(
    target_name: &'static str,
    run: fn(&[u8]),
    seeds: &[Vec<u8>],
    budget: &FuzzBudget,
) -> GuidedOutcome {
    run_campaign_inner(target_name, run, seeds, budget, false)
}

/// Run a coverage-guided campaign for a registered [`FuzzTarget`] using its
/// checked-in + golden seed corpus.
#[must_use]
pub fn run_target_guided(target: &FuzzTarget, budget: &FuzzBudget) -> GuidedOutcome {
    let seeds = seeds_for_target(target.name);
    let mut target_budget = budget.clone();
    target_budget.seed = target
        .name
        .bytes()
        .fold(budget.seed ^ 0x517c_c1b7_2722_0a95u64, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u64::from(b))
        });
    run_guided_campaign(target.name, target.run, &seeds, &target_budget)
}

/// Execute coverage-guided campaigns for every registered [`LIVE_TARGETS`]
/// entry and write one TOML run record per target (`<dir>/<target>.toml`)
/// plus a combined `summary.jsonl`.
pub fn write_all_target_run_records(
    records_dir: &Path,
    budget: &FuzzBudget,
) -> Result<Vec<GuidedOutcome>, String> {
    std::fs::create_dir_all(records_dir)
        .map_err(|e| format!("create records dir {}: {e}", records_dir.display()))?;
    let mut outcomes = Vec::with_capacity(LIVE_TARGETS.len());
    let mut jsonl = String::new();
    for target in LIVE_TARGETS {
        let outcome = run_target_guided(target, budget);
        let path = records_dir.join(format!("{}.toml", target.name));
        std::fs::write(&path, outcome.record.to_toml())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        jsonl.push_str(&outcome.record.to_json_line());
        jsonl.push('\n');
        outcomes.push(outcome);
    }
    let summary_path = records_dir.join("summary.jsonl");
    std::fs::write(&summary_path, jsonl)
        .map_err(|e| format!("write {}: {e}", summary_path.display()))?;
    Ok(outcomes)
}

/// Planted multi-step decoder fault (`fa-yrhb` 2026-12-22 requirement 3):
/// a realistic four-stage framed binary header validator behind four
/// independent byte checks (`0x46`, `0x41`, `0x2a`, `0x71`).
///
/// Probability of random mutation from `[0; 8]` satisfying all four byte gates
/// simultaneously is `(1/256)^4 = 1 / 4,294,967,296`, whereas coverage-guided
/// search retains each intermediate stage discovery and reaches the fault
/// deterministically within a few thousand executions.
pub fn planted_multi_step_framed_decoder(bytes: &[u8]) {
    if !record_branch(0x9001, bytes.len() >= 8) {
        return;
    }
    if !record_branch(0x9002, bytes[0] == 0x46) {
        return;
    }
    if !record_branch(0x9003, bytes[1] == 0x41) {
        return;
    }
    if !record_branch(0x9004, bytes[2] == 0x2a) {
        return;
    }
    assert!(
        !record_branch(0x9005, bytes[3] == 0x71),
        "planted multi-step framed decoder fault reached"
    );
}
