//! Independent offline verification of filing tie-out certificates
//! (`fa:filing-tieout-certificate:v1`, plan §12.1, bead `fa-r8zg.47`).
//!
//! Boundary: standard library only (`std`). Shares no parser or codec with
//! `fa-formats` or `fa`. When raw filing bytes are embedded in the certificate
//! or supplied via `--filing`, this module verifies `doc_commit(kind, bytes)`
//! and runs its own small XBRL 2.1 / Inline XBRL / declared-CSV reader to check
//! every claimed fact against the filing's actual bytes. When the certificate
//! omits the filing bytes (`arithmetic_only`), this module explicitly reports
//! that only tie-out arithmetic and mapping coverage were checked.

use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, failed};
use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader, Writer};
use crate::document::doc_commit;

pub const FILING_TIEOUT_CERTIFICATE_FORMAT: &[u8] = b"fa:filing-tieout-certificate:v1";
const CERTIFICATE_DIGEST_DOMAIN: &[u8] = b"fa:filing-tieout-certificate-digest:v1";
const TIEOUT_DIGEST_DOMAIN: &[u8] = b"fa:filing-tieout:v1";

const MAX_FILING_BYTES: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 100_000;
const MAX_RULES: usize = 100_000;
const MAX_FACTS: usize = 100_000;
const MAX_STR: usize = 4096;
const MAX_DIMS: usize = 32;
const MAX_TERMS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilingFormatKind {
    Xbrl21Instance,
    InlineXbrl,
    CsvDeclared,
}

impl FilingFormatKind {
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Xbrl21Instance),
            2 => Some(Self::InlineXbrl),
            3 => Some(Self::CsvDeclared),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xbrl21Instance => "xbrl_21_instance",
            Self::InlineXbrl => "inline_xbrl",
            Self::CsvDeclared => "csv_declared",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TieOutVerificationScope {
    FilingBytesAndArithmetic,
    ArithmeticOnly,
}

impl TieOutVerificationScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FilingBytesAndArithmetic => "filing_bytes_and_arithmetic",
            Self::ArithmeticOnly => "arithmetic_only",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeriodKey {
    Instant(String),
    Duration { start: String, end: String },
    Forever,
}

impl PeriodKey {
    pub fn render(&self) -> String {
        match self {
            Self::Instant(d) => d.clone(),
            Self::Duration { start, end } => format!("{start}..{end}"),
            Self::Forever => "forever".to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decimals {
    Inf,
    Finite(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactDecimal {
    pub mantissa: i128,
    pub scale: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CsvLayout {
    delimiter: char,
    has_header: bool,
    concept_col: usize,
    period_col: usize,
    unit_col: Option<usize>,
    value_col: usize,
    decimals_col: Option<usize>,
    scale_col: Option<usize>,
    sign_col: Option<usize>,
    dimension_cols: Vec<(String, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CertifiedRow {
    row_key: String,
    label: String,
    period: PeriodKey,
    unit_code: String,
    value: ExactDecimal,
    known_at: u64,
    certificate_digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MappingTarget {
    Row { row_key: String, sign: i8 },
    Formula { terms: Vec<(i8, String)> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MappingRule {
    concept: String,
    period: Option<PeriodKey>,
    unit_code: Option<String>,
    dimensions: Vec<(String, String)>,
    target: MappingTarget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FactOutcome {
    Agrees,
    AgreesAfterStatedRounding { decimals: i32, delta: ExactDecimal },
    Differs { delta: ExactDecimal },
    NotMapped,
    NoCertifiedRow { missing_row_keys: Vec<String> },
    NilFact,
    NonNumeric,
}

impl FactOutcome {
    const fn label(&self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::AgreesAfterStatedRounding { .. } => "agrees_after_stated_rounding",
            Self::Differs { .. } => "differs",
            Self::NotMapped => "not_mapped",
            Self::NoCertifiedRow { .. } => "no_certified_row",
            Self::NilFact => "nil_fact",
            Self::NonNumeric => "non_numeric",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClaimedFact {
    concept: String,
    context_ref: String,
    period: Option<PeriodKey>,
    unit_code: Option<String>,
    dimensions: Vec<(String, String)>,
    is_nil: bool,
    filed_value: Option<ExactDecimal>,
    decimals: Option<Decimals>,
    book_value: Option<ExactDecimal>,
    outcome: FactOutcome,
    line: u64,
    column: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnreadableEntry {
    concept: String,
    reason: String,
    line: u64,
    column: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConflictingRepeatEntry {
    concept: String,
    context_ref: String,
    first: ExactDecimal,
    second: ExactDecimal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingTieOutExpectation<'a> {
    pub expected_certificate_digest: Option<[u8; 32]>,
    pub external_filing_bytes: Option<&'a [u8]>,
    pub require_filing_bytes: bool,
}

impl Default for FilingTieOutExpectation<'_> {
    fn default() -> Self {
        Self {
            expected_certificate_digest: None,
            external_filing_bytes: None,
            require_filing_bytes: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFilingTieOut {
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub book_known_ats: Vec<u64>,
    pub filing_document_oid: [u8; 32],
    pub filing_doc_commit: [u8; 32],
    pub format: FilingFormatKind,
    pub verification_scope: TieOutVerificationScope,
    pub filing_bytes_checked: bool,
    pub total_facts: u64,
    pub mapped_facts: u64,
    pub agrees: u64,
    pub agrees_after_rounding: u64,
    pub differs: u64,
    pub not_mapped: u64,
    pub no_certified_row: u64,
    pub missing_filed_rows: u64,
    pub unreadable_facts: u64,
    pub conflicting_repeats: u64,
    pub tieout_digest: [u8; 32],
    pub certificate_digest: [u8; 32],
}

fn read_str(r: &mut Reader<'_>, max: usize, what: &'static str) -> Result<String, ReportError> {
    let bytes = r.bytes(max, what)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| failed("canonical_encoding", format!("`{what}` is not valid UTF-8")))
}

fn read_period(r: &mut Reader<'_>) -> Result<PeriodKey, ReportError> {
    match r.u8("period.kind")? {
        1 => Ok(PeriodKey::Instant(read_str(r, 64, "period.instant")?)),
        2 => Ok(PeriodKey::Duration {
            start: read_str(r, 64, "period.start")?,
            end: read_str(r, 64, "period.end")?,
        }),
        3 => Ok(PeriodKey::Forever),
        tag => Err(failed(
            "canonical_encoding",
            format!("unknown period kind tag {tag}"),
        )),
    }
}

fn read_decimals(r: &mut Reader<'_>) -> Result<Decimals, ReportError> {
    match r.u8("decimals.kind")? {
        0 => Ok(Decimals::Inf),
        1 => Ok(Decimals::Finite(r.i32("decimals.value")?)),
        tag => Err(failed(
            "canonical_encoding",
            format!("unknown decimals tag {tag}"),
        )),
    }
}

fn read_decimal(r: &mut Reader<'_>) -> Result<ExactDecimal, ReportError> {
    let mantissa = r.i128("decimal.mantissa")?;
    let scale = r.u8("decimal.scale")?;
    if scale > 38 {
        return Err(failed(
            "canonical_encoding",
            format!("decimal scale {scale} exceeds 38"),
        ));
    }
    Ok(ExactDecimal { mantissa, scale })
}

fn read_dims(r: &mut Reader<'_>) -> Result<Vec<(String, String)>, ReportError> {
    let count = r.count(MAX_DIMS, 8, "dimensions")?;
    let mut dims = Vec::with_capacity(count);
    for _ in 0..count {
        let axis = read_str(r, MAX_STR, "dim.axis")?;
        let member = read_str(r, MAX_STR, "dim.member")?;
        dims.push((axis, member));
    }
    Ok(dims)
}

fn pow10_i128(exp: u32) -> Result<i128, ReportError> {
    10i128
        .checked_pow(exp)
        .ok_or_else(|| failed("tieout_arithmetic", format!("10^{exp} overflowed i128")))
}

fn align_pair(a: ExactDecimal, b: ExactDecimal) -> Result<(i128, i128, u8), ReportError> {
    let scale = a.scale.max(b.scale);
    let ma = if a.scale == scale || a.mantissa == 0 {
        a.mantissa
    } else {
        a.mantissa
            .checked_mul(pow10_i128(u32::from(scale - a.scale))?)
            .ok_or_else(|| failed("tieout_arithmetic", "aligned filed value overflowed i128"))?
    };
    let mb = if b.scale == scale || b.mantissa == 0 {
        b.mantissa
    } else {
        b.mantissa
            .checked_mul(pow10_i128(u32::from(scale - b.scale))?)
            .ok_or_else(|| failed("tieout_arithmetic", "aligned book value overflowed i128"))?
    };
    Ok((ma, mb, scale))
}

fn values_equal(a: ExactDecimal, b: ExactDecimal) -> Result<bool, ReportError> {
    let (ma, mb, _) = align_pair(a, b)?;
    Ok(ma == mb)
}

/// Compare filed vs book using ONLY the filing's own `decimals` rounding
/// (zero arbitrary tolerance): half-step `0.5 * 10^(-d)` exact integer bound.
fn compare_values(
    filed: ExactDecimal,
    decimals: Decimals,
    book: ExactDecimal,
) -> Result<FactOutcome, ReportError> {
    let (mf, mb, scale) = align_pair(filed, book)?;
    let delta_mantissa = mf
        .checked_sub(mb)
        .ok_or_else(|| failed("tieout_arithmetic", "filed - book overflowed i128"))?;
    if delta_mantissa == 0 {
        return Ok(FactOutcome::Agrees);
    }
    let delta = ExactDecimal {
        mantissa: delta_mantissa,
        scale,
    };
    match decimals {
        Decimals::Inf => Ok(FactOutcome::Differs { delta }),
        Decimals::Finite(d) => {
            // Exact check: |filed - book| * 2 <= 10^(-d) in common scale.
            let abs_delta = delta_mantissa.unsigned_abs();
            let lhs = abs_delta
                .checked_mul(2)
                .ok_or_else(|| failed("tieout_arithmetic", "2 * |delta| overflowed u128"))?;
            let shift = i64::from(scale) - i64::from(d);
            let within = if shift < 0 {
                // 10^(-d) is strictly finer than `scale`: compare 2*|delta|*10^(-shift) <= 1.
                false
            } else if shift > 38 {
                true
            } else {
                let bound = 10u128
                    .checked_pow(shift as u32)
                    .ok_or_else(|| failed("tieout_arithmetic", "decimals bound overflowed u128"))?;
                lhs <= bound
            };
            if within {
                Ok(FactOutcome::AgreesAfterStatedRounding { decimals: d, delta })
            } else {
                Ok(FactOutcome::Differs { delta })
            }
        }
    }
}

fn evaluate_target(
    target: &MappingTarget,
    period: &PeriodKey,
    unit_code: &str,
    row_index: &BTreeMap<(String, PeriodKey, String), &CertifiedRow>,
) -> Result<Result<(ExactDecimal, Vec<(String, PeriodKey, String)>), Vec<String>>, ReportError> {
    let terms: Vec<(i8, &str)> = match target {
        MappingTarget::Row { row_key, sign } => vec![(*sign, row_key.as_str())],
        MappingTarget::Formula { terms } => terms.iter().map(|(s, k)| (*s, k.as_str())).collect(),
    };
    let mut missing = Vec::new();
    let mut resolved = Vec::with_capacity(terms.len());
    let mut covered = Vec::with_capacity(terms.len());
    for (sign, row_key) in terms {
        let key = (row_key.to_owned(), period.clone(), unit_code.to_owned());
        match row_index.get(&key) {
            Some(row) => {
                resolved.push((sign, row.value));
                covered.push(key);
            }
            None => missing.push(row_key.to_owned()),
        }
    }
    if !missing.is_empty() {
        missing.sort();
        missing.dedup();
        return Ok(Err(missing));
    }
    let scale = resolved.iter().map(|(_, v)| v.scale).max().unwrap_or(0);
    let mut acc = 0i128;
    for (sign, v) in resolved {
        let diff = u32::from(scale.saturating_sub(v.scale));
        let scaled = if diff == 0 || v.mantissa == 0 {
            v.mantissa
        } else {
            v.mantissa
                .checked_mul(pow10_i128(diff)?)
                .ok_or_else(|| failed("tieout_arithmetic", "formula alignment overflowed i128"))?
        };
        let signed = if sign < 0 {
            scaled
                .checked_neg()
                .ok_or_else(|| failed("tieout_arithmetic", "formula negation overflowed i128"))?
        } else {
            scaled
        };
        acc = acc
            .checked_add(signed)
            .ok_or_else(|| failed("tieout_arithmetic", "formula sum overflowed i128"))?;
    }
    Ok(Ok((
        ExactDecimal {
            mantissa: acc,
            scale,
        },
        covered,
    )))
}

// =============================================================================
// Independent minimal XBRL 2.1 / Inline XBRL / CSV reader (std only)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedFact {
    concept: String,
    context_ref: String,
    period: Option<PeriodKey>,
    unit_code: Option<String>,
    dimensions: Vec<(String, String)>,
    is_nil: bool,
    value: Option<ExactDecimal>,
    decimals: Option<Decimals>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedFiling {
    format: FilingFormatKind,
    facts: Vec<ParsedFact>,
    unreadable_count: usize,
    conflicting_repeats: Vec<ConflictingRepeatEntry>,
}

fn parse_decimal_text(
    raw: &str,
    scale_attr: Option<i32>,
    negate: bool,
) -> Result<ExactDecimal, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty numeric text".into());
    }
    if matches!(trimmed, "-" | "—" | "–") {
        return Ok(ExactDecimal {
            mantissa: 0,
            scale: 0,
        });
    }
    let mut cleaned = String::with_capacity(trimmed.len());
    let mut parens = false;
    let body = if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
        parens = true;
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    for ch in body.chars() {
        if matches!(ch, ',' | ' ' | '\u{00A0}' | '\t' | '\r' | '\n') {
            continue;
        }
        cleaned.push(ch);
    }
    if cleaned.is_empty() {
        return Err(format!("empty numeric value `{raw}`"));
    }
    let mut negative = negate ^ parens;
    let unsigned = if let Some(rest) = cleaned.strip_prefix('-') {
        negative = !negative;
        rest
    } else if let Some(rest) = cleaned.strip_prefix('+') {
        rest
    } else {
        cleaned.as_str()
    };
    let (int_part, frac_part) = match unsigned.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(format!("multiple decimal points in `{raw}`"));
            }
            (i, f)
        }
        None => (unsigned, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return Err(format!("no digits in `{raw}`"));
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("non-digit characters in `{raw}`"));
    }
    let digits = format!("{int_part}{frac_part}");
    let mut mantissa = digits
        .parse::<i128>()
        .map_err(|_| format!("number `{raw}` overflows i128"))?;
    let mut scale_i32 = i32::try_from(frac_part.len()).map_err(|_| "fraction too long")?;
    if let Some(sc) = scale_attr {
        let net = scale_i32 - sc;
        if net >= 0 {
            scale_i32 = net;
        } else {
            let mult_exp = u32::try_from(-net).map_err(|_| "scale overflow")?;
            let factor = 10i128
                .checked_pow(mult_exp)
                .ok_or_else(|| "scale factor overflowed i128".to_owned())?;
            mantissa = mantissa
                .checked_mul(factor)
                .ok_or_else(|| "scaled value overflowed i128".to_owned())?;
            scale_i32 = 0;
        }
    }
    if scale_i32 > 38 {
        return Err(format!("decimal scale {scale_i32} exceeds 38"));
    }
    if negative && mantissa != 0 {
        mantissa = mantissa
            .checked_neg()
            .ok_or_else(|| "negation overflowed i128".to_owned())?;
    }
    Ok(ExactDecimal {
        mantissa,
        scale: scale_i32 as u8,
    })
}

fn parse_decimals_attr(raw: &str) -> Result<Decimals, String> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("INF") {
        Ok(Decimals::Inf)
    } else {
        t.parse::<i32>()
            .map(Decimals::Finite)
            .map_err(|_| format!("invalid decimals `{raw}`"))
    }
}

fn local_name(tag: &str) -> &str {
    tag.rsplit_once(':').map_or(tag, |(_, local)| local)
}

fn strip_comments_and_pi(xml: &str) -> String {
    let bytes = xml.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = xml[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        if bytes[i..].starts_with(b"<?") {
            if let Some(end) = xml[i + 2..].find("?>") {
                i += 2 + end + 2;
                continue;
            }
            break;
        }
        let ch = xml[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut attrs = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = raw[name_start..i].trim().to_owned();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = decode_xml_entities(&raw[val_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        if !name.is_empty() {
            attrs.insert(name, val);
        }
    }
    attrs
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#160;", " ")
        .replace("&nbsp;", " ")
}

fn strip_tags_excluding_ix_exclude(inner: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    let bytes = inner.as_bytes();
    let mut exclude_depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(rel_end) = inner[i + 1..].find('>') else {
                break;
            };
            let tag_body = inner[i + 1..i + 1 + rel_end].trim();
            i += 1 + rel_end + 1;
            let is_close = tag_body.starts_with('/');
            let is_self = tag_body.ends_with('/');
            let name_src = tag_body.trim_start_matches('/').trim_end_matches('/');
            let name = name_src.split_whitespace().next().unwrap_or("");
            if local_name(name) == "exclude" {
                if is_close {
                    exclude_depth = exclude_depth.saturating_sub(1);
                } else if !is_self {
                    exclude_depth += 1;
                }
            }
            continue;
        }
        let ch = inner[i..].chars().next().unwrap_or('\0');
        if exclude_depth == 0 {
            out.push(ch);
        }
        i += ch.len_utf8();
    }
    decode_xml_entities(&out)
}

fn extract_tag_text(block: &str, wanted_local: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(rel) = block[pos..].find('<') {
        let start = pos + rel;
        let end = block[start + 1..].find('>')? + start + 1;
        let head = block[start + 1..end].trim();
        pos = end + 1;
        if head.starts_with('/') || head.ends_with('/') {
            continue;
        }
        let name = head.split_whitespace().next().unwrap_or("");
        if local_name(name) == wanted_local {
            let close_pat = format!("</{name}>");
            if let Some(close_rel) = block[pos..].find(&close_pat) {
                return Some(decode_xml_entities(block[pos..pos + close_rel].trim()));
            }
        }
    }
    None
}

type ParsedContextMap = BTreeMap<String, (PeriodKey, Vec<(String, String)>)>;
type ParsedUnitMap = BTreeMap<String, String>;

fn parse_contexts_and_units(xml: &str) -> (ParsedContextMap, ParsedUnitMap) {
    let mut contexts = BTreeMap::new();
    let mut units = BTreeMap::new();
    let mut pos = 0;
    while let Some(rel) = xml[pos..].find('<') {
        let start = pos + rel;
        let Some(end_rel) = xml[start + 1..].find('>') else {
            break;
        };
        let end = start + 1 + end_rel;
        let head = xml[start + 1..end].trim();
        pos = end + 1;
        if head.starts_with('/') || head.ends_with('/') {
            continue;
        }
        let mut parts = head.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let local = local_name(tag);
        if local == "context" {
            let attrs = parse_attrs(rest);
            let close_pat = format!("</{tag}>");
            let Some(close_rel) = xml[pos..].find(&close_pat) else {
                continue;
            };
            let body = &xml[pos..pos + close_rel];
            pos += close_rel + close_pat.len();
            if let Some(id) = attrs.get("id") {
                let period = if let Some(inst) = extract_tag_text(body, "instant") {
                    Some(PeriodKey::Instant(inst))
                } else if let (Some(s), Some(e)) = (
                    extract_tag_text(body, "startDate"),
                    extract_tag_text(body, "endDate"),
                ) {
                    Some(PeriodKey::Duration { start: s, end: e })
                } else if body.contains("forever") {
                    Some(PeriodKey::Forever)
                } else {
                    None
                };
                if let Some(period) = period {
                    let mut dims = Vec::new();
                    let mut dpos = 0;
                    while let Some(drel) = body[dpos..].find('<') {
                        let ds = dpos + drel;
                        let Some(de_rel) = body[ds + 1..].find('>') else {
                            break;
                        };
                        let de = ds + 1 + de_rel;
                        let dhead = body[ds + 1..de].trim();
                        dpos = de + 1;
                        if dhead.starts_with('/') || dhead.ends_with('/') {
                            continue;
                        }
                        let mut dp = dhead.splitn(2, char::is_whitespace);
                        let dtag = dp.next().unwrap_or("");
                        let drest = dp.next().unwrap_or("");
                        let dlocal = local_name(dtag);
                        if dlocal == "explicitMember" || dlocal == "typedMember" {
                            let dattrs = parse_attrs(drest);
                            let dclose = format!("</{dtag}>");
                            if let Some(dc_rel) = body[dpos..].find(&dclose) {
                                let dval =
                                    strip_tags_excluding_ix_exclude(&body[dpos..dpos + dc_rel])
                                        .trim()
                                        .to_owned();
                                dpos += dc_rel + dclose.len();
                                if let Some(dim) = dattrs.get("dimension") {
                                    dims.push((dim.clone(), dval));
                                }
                            }
                        }
                    }
                    dims.sort();
                    contexts.insert(id.clone(), (period, dims));
                }
            }
        } else if local == "unit" {
            let attrs = parse_attrs(rest);
            let close_pat = format!("</{tag}>");
            let Some(close_rel) = xml[pos..].find(&close_pat) else {
                continue;
            };
            let body = &xml[pos..pos + close_rel];
            pos += close_rel + close_pat.len();
            if let Some(id) = attrs.get("id") {
                let code = if let (Some(num), Some(den)) = (
                    extract_tag_text(body, "unitNumerator")
                        .and_then(|s| extract_tag_text(&s, "measure")),
                    extract_tag_text(body, "unitDenominator")
                        .and_then(|s| extract_tag_text(&s, "measure")),
                ) {
                    format!("{}/{}", local_name(&num), local_name(&den))
                } else if let Some(m) = extract_tag_text(body, "measure") {
                    local_name(&m).to_owned()
                } else {
                    id.clone()
                };
                units.insert(id.clone(), code);
            }
        }
    }
    (contexts, units)
}

fn check_repeats(facts: &[ParsedFact]) -> Result<Vec<ConflictingRepeatEntry>, ReportError> {
    let mut seen: BTreeMap<(String, String, Option<String>), ExactDecimal> = BTreeMap::new();
    let mut conflicts = Vec::new();
    for fact in facts {
        let Some(val) = fact.value else {
            continue;
        };
        let key = (
            fact.concept.clone(),
            fact.context_ref.clone(),
            fact.unit_code.clone(),
        );
        if let Some(&first) = seen.get(&key) {
            if !values_equal(first, val)? {
                conflicts.push(ConflictingRepeatEntry {
                    concept: fact.concept.clone(),
                    context_ref: fact.context_ref.clone(),
                    first,
                    second: val,
                });
            }
        } else {
            seen.insert(key, val);
        }
    }
    Ok(conflicts)
}

fn parse_xbrl_or_ixbrl(bytes: &[u8]) -> Result<ParsedFiling, ReportError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| failed("filing_bytes_replay", "filing bytes are not UTF-8"))?;
    let clean = strip_comments_and_pi(text);
    let is_inline =
        clean.contains("nonFraction") || clean.contains("<html") || clean.contains(":html");
    let (contexts, units) = parse_contexts_and_units(&clean);
    let mut facts = Vec::new();
    let mut unreadable_count = 0usize;

    let mut pos = 0;
    while let Some(rel) = clean[pos..].find('<') {
        let start = pos + rel;
        let Some(end_rel) = clean[start + 1..].find('>') else {
            break;
        };
        let end = start + 1 + end_rel;
        let head = clean[start + 1..end].trim();
        pos = end + 1;
        if head.starts_with('/') || head.starts_with('!') {
            continue;
        }
        let is_self = head.ends_with('/');
        let trimmed_head = head.trim_end_matches('/').trim();
        let mut parts = trimmed_head.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let local = local_name(tag);

        if is_inline {
            if local != "nonFraction" {
                continue;
            }
            let attrs = parse_attrs(rest);
            let inner = if is_self {
                String::new()
            } else {
                let close_pat = format!("</{tag}>");
                let Some(close_rel) = clean[pos..].find(&close_pat) else {
                    unreadable_count += 1;
                    continue;
                };
                let raw_inner = &clean[pos..pos + close_rel];
                pos += close_rel + close_pat.len();
                strip_tags_excluding_ix_exclude(raw_inner)
            };
            let concept = attrs.get("name").cloned().unwrap_or_default();
            let context_ref = attrs.get("contextRef").cloned().unwrap_or_default();
            let Some((period, dims)) = contexts.get(&context_ref).cloned() else {
                unreadable_count += 1;
                continue;
            };
            let unit_code = match attrs.get("unitRef") {
                Some(u) => match units.get(u) {
                    Some(code) => Some(code.clone()),
                    None => {
                        unreadable_count += 1;
                        continue;
                    }
                },
                None => None,
            };
            let is_nil = attrs
                .get("xsi:nil")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let decimals = match attrs.get("decimals") {
                Some(d) => match parse_decimals_attr(d) {
                    Ok(dec) => Some(dec),
                    Err(_) => {
                        unreadable_count += 1;
                        continue;
                    }
                },
                None => None,
            };
            let scale_attr = match attrs.get("scale") {
                Some(sc) => match sc.trim().parse::<i32>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        unreadable_count += 1;
                        continue;
                    }
                },
                None => None,
            };
            let negate = attrs.get("sign").is_some_and(|s| s.trim() == "-");
            let value = if is_nil {
                None
            } else {
                match parse_decimal_text(&inner, scale_attr, negate) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        unreadable_count += 1;
                        continue;
                    }
                }
            };
            facts.push(ParsedFact {
                concept,
                context_ref,
                period: Some(period),
                unit_code,
                dimensions: dims,
                is_nil,
                value,
                decimals,
            });
        } else {
            // XBRL 2.1 fact: any element with `contextRef` attribute.
            if matches!(
                local,
                "xbrl" | "context" | "unit" | "schemaRef" | "linkbaseRef"
            ) {
                continue;
            }
            let attrs = parse_attrs(rest);
            let Some(context_ref) = attrs.get("contextRef").cloned() else {
                continue;
            };
            let inner = if is_self {
                String::new()
            } else {
                let close_pat = format!("</{tag}>");
                let Some(close_rel) = clean[pos..].find(&close_pat) else {
                    unreadable_count += 1;
                    continue;
                };
                let raw_inner = &clean[pos..pos + close_rel];
                pos += close_rel + close_pat.len();
                decode_xml_entities(raw_inner.trim())
            };
            let Some((period, dims)) = contexts.get(&context_ref).cloned() else {
                unreadable_count += 1;
                continue;
            };
            let unit_code = match attrs.get("unitRef") {
                Some(u) => match units.get(u) {
                    Some(code) => Some(code.clone()),
                    None => {
                        unreadable_count += 1;
                        continue;
                    }
                },
                None => None,
            };
            let is_nil = attrs
                .get("xsi:nil")
                .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
            let decimals = match attrs.get("decimals") {
                Some(d) => match parse_decimals_attr(d) {
                    Ok(dec) => Some(dec),
                    Err(_) => {
                        unreadable_count += 1;
                        continue;
                    }
                },
                None => None,
            };
            let value = if is_nil {
                None
            } else if unit_code.is_some() || decimals.is_some() {
                match parse_decimal_text(&inner, None, false) {
                    Ok(v) => Some(v),
                    Err(_) => {
                        unreadable_count += 1;
                        continue;
                    }
                }
            } else {
                None
            };
            facts.push(ParsedFact {
                concept: tag.to_owned(),
                context_ref,
                period: Some(period),
                unit_code,
                dimensions: dims,
                is_nil,
                value,
                decimals,
            });
        }
    }

    let conflicting_repeats = check_repeats(&facts)?;
    Ok(ParsedFiling {
        format: if is_inline {
            FilingFormatKind::InlineXbrl
        } else {
            FilingFormatKind::Xbrl21Instance
        },
        facts,
        unreadable_count,
        conflicting_repeats,
    })
}

fn parse_csv_line(line: &str, delimiter: char) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == delimiter {
            fields.push(std::mem::take(&mut cur));
        } else if ch == '"' && cur.is_empty() {
            in_quotes = true;
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err("unterminated quoted CSV field".into());
    }
    fields.push(cur);
    Ok(fields)
}

fn parse_csv_filing(bytes: &[u8], layout: &CsvLayout) -> Result<ParsedFiling, ReportError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| failed("filing_bytes_replay", "CSV filing bytes are not UTF-8"))?;
    let mut facts = Vec::new();
    let mut unreadable_count = 0usize;
    for (idx, raw_line) in text.lines().enumerate() {
        if idx == 0 && layout.has_header {
            continue;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Ok(cols) = parse_csv_line(line, layout.delimiter) else {
            unreadable_count += 1;
            continue;
        };
        let get = |col: usize| cols.get(col).map(|s| s.trim()).unwrap_or("");
        let concept = get(layout.concept_col).to_owned();
        let period_str = get(layout.period_col);
        if concept.is_empty() || period_str.is_empty() {
            unreadable_count += 1;
            continue;
        }
        let period = if period_str.eq_ignore_ascii_case("forever") {
            PeriodKey::Forever
        } else if let Some((s, e)) = period_str.split_once("..") {
            PeriodKey::Duration {
                start: s.trim().to_owned(),
                end: e.trim().to_owned(),
            }
        } else {
            PeriodKey::Instant(period_str.to_owned())
        };
        let unit_code = layout.unit_col.and_then(|c| {
            let u = get(c);
            (!u.is_empty()).then(|| u.to_owned())
        });
        let decimals = match layout.decimals_col {
            Some(c) if !get(c).is_empty() => match parse_decimals_attr(get(c)) {
                Ok(d) => Some(d),
                Err(_) => {
                    unreadable_count += 1;
                    continue;
                }
            },
            _ => None,
        };
        let scale_attr = match layout.scale_col {
            Some(c) if !get(c).is_empty() => match get(c).parse::<i32>() {
                Ok(v) => Some(v),
                Err(_) => {
                    unreadable_count += 1;
                    continue;
                }
            },
            _ => None,
        };
        let negate = match layout.sign_col {
            Some(c) if !get(c).is_empty() => match get(c) {
                "-" => true,
                "+" => false,
                _ => {
                    unreadable_count += 1;
                    continue;
                }
            },
            _ => false,
        };
        let val_str = get(layout.value_col);
        let value = match parse_decimal_text(val_str, scale_attr, negate) {
            Ok(v) => Some(v),
            Err(_) => {
                unreadable_count += 1;
                continue;
            }
        };
        let mut dims = Vec::new();
        for (axis, col) in &layout.dimension_cols {
            let member = get(*col);
            if !member.is_empty() {
                dims.push((axis.clone(), member.to_owned()));
            }
        }
        dims.sort();
        facts.push(ParsedFact {
            concept,
            context_ref: format!("csv_row_{}", idx + 1),
            period: Some(period),
            unit_code,
            dimensions: dims,
            is_nil: false,
            value,
            decimals,
        });
    }
    let conflicting_repeats = check_repeats(&facts)?;
    Ok(ParsedFiling {
        format: FilingFormatKind::CsvDeclared,
        facts,
        unreadable_count,
        conflicting_repeats,
    })
}

fn domain_digest(domain: &[u8], part: &[u8]) -> [u8; 32] {
    let len = u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes();
    hash_parts(domain, &[&len, part])
}

fn recompute_tieout_digest(
    format: FilingFormatKind,
    book_known_ats: &[u64],
    counts: [u64; 7],
    facts: &[ClaimedFact],
    missing_rows: &[CertifiedRow],
    unreadable: &[UnreadableEntry],
    conflicts: &[ConflictingRepeatEntry],
) -> [u8; 32] {
    let mut w = Writer::default();
    w.bytes(format.as_str().as_bytes());
    w.count(book_known_ats.len());
    for &seq in book_known_ats {
        w.u64(seq);
    }
    for c in counts {
        w.u64(c);
    }
    w.count(facts.len());
    for r in facts {
        w.bytes(r.concept.as_bytes())
            .bytes(r.context_ref.as_bytes())
            .bytes(r.unit_code.as_deref().unwrap_or("").as_bytes())
            .bytes(r.outcome.label().as_bytes())
            .u64(r.line)
            .u64(r.column);
        match r.filed_value {
            Some(v) => {
                w.u8(1).i128(v.mantissa).u8(v.scale);
            }
            None => {
                w.u8(0);
            }
        }
        match r.book_value {
            Some(v) => {
                w.u8(1).i128(v.mantissa).u8(v.scale);
            }
            None => {
                w.u8(0);
            }
        }
    }
    w.count(missing_rows.len());
    for m in missing_rows {
        w.bytes(m.row_key.as_bytes())
            .bytes(m.period.render().as_bytes())
            .bytes(m.unit_code.as_bytes())
            .i128(m.value.mantissa)
            .u8(m.value.scale)
            .u64(m.known_at)
            .fixed(&m.certificate_digest);
    }
    w.count(unreadable.len());
    for u in unreadable {
        w.bytes(u.concept.as_bytes())
            .bytes(u.reason.as_bytes())
            .u64(u.line)
            .u64(u.column);
    }
    w.count(conflicts.len());
    for c in conflicts {
        w.bytes(c.concept.as_bytes())
            .bytes(c.context_ref.as_bytes())
            .i128(c.first.mantissa)
            .u8(c.first.scale)
            .i128(c.second.mantissa)
            .u8(c.second.scale);
    }
    domain_digest(TIEOUT_DIGEST_DOMAIN, &w.buf)
}

/// Independently decode and verify a canonical `fa:filing-tieout-certificate:v1`.
pub fn verify_filing_tieout_certificate(
    bytes: &[u8],
    expectation: &FilingTieOutExpectation<'_>,
) -> Result<VerifiedFilingTieOut, ReportError> {
    let mut r = Reader::new(bytes);
    let magic = r.fixed::<{ FILING_TIEOUT_CERTIFICATE_FORMAT.len() }>("filing_tieout.magic")?;
    if magic.as_slice() != FILING_TIEOUT_CERTIFICATE_FORMAT {
        return Err(failed(
            "canonical_encoding",
            "not an `fa:filing-tieout-certificate:v1` artifact",
        ));
    }
    let certificate_digest = domain_digest(CERTIFICATE_DIGEST_DOMAIN, bytes);
    if let Some(expected) = expectation.expected_certificate_digest
        && certificate_digest != expected
    {
        return Err(failed(
            "expected_certificate_digest",
            "filing tie-out certificate digest does not match --expect",
        ));
    }

    let book_id = r.fixed::<16>("filing_tieout.book_id")?;
    let branch_id = r.fixed::<16>("filing_tieout.branch_id")?;
    let known_at_count = r.count(MAX_ROWS, 8, "filing_tieout.book_known_ats")?;
    let mut book_known_ats = Vec::with_capacity(known_at_count);
    for _ in 0..known_at_count {
        let seq = r.u64("filing_tieout.known_at")?;
        if book_known_ats.last().is_some_and(|&prev| seq <= prev) {
            return Err(failed(
                "canonical_encoding",
                "book_known_ats must be strictly ascending",
            ));
        }
        book_known_ats.push(seq);
    }

    let filing_document_oid = r.fixed::<32>("filing_tieout.document_oid")?;
    let filing_doc_kind = r.u8("filing_tieout.doc_kind")?;
    let filing_doc_commit = r.fixed::<32>("filing_tieout.doc_commit")?;
    let format_tag = r.u8("filing_tieout.format")?;
    let format = FilingFormatKind::from_tag(format_tag).ok_or_else(|| {
        failed(
            "canonical_encoding",
            format!("unknown filing format tag {format_tag}"),
        )
    })?;
    let scope_tag = r.u8("filing_tieout.scope")?;
    let declared_scope = match scope_tag {
        1 => TieOutVerificationScope::FilingBytesAndArithmetic,
        2 => TieOutVerificationScope::ArithmeticOnly,
        _ => {
            return Err(failed(
                "canonical_encoding",
                format!("unknown verification scope tag {scope_tag}"),
            ));
        }
    };
    let embedded_filing_bytes = if r.present("filing_tieout.embedded_bytes")? {
        Some(r.bytes(MAX_FILING_BYTES, "filing_tieout.bytes")?.to_vec())
    } else {
        None
    };
    if matches!(
        declared_scope,
        TieOutVerificationScope::FilingBytesAndArithmetic
    ) != embedded_filing_bytes.is_some()
    {
        return Err(failed(
            "verification_scope",
            "declared verification scope disagrees with presence of embedded filing bytes",
        ));
    }

    let csv_layout = if r.present("filing_tieout.csv_layout")? {
        let delimiter = r.u8("csv.delimiter")?;
        if delimiter == 0 || !delimiter.is_ascii() {
            return Err(failed(
                "canonical_encoding",
                "CSV delimiter must be non-null ASCII",
            ));
        }
        let has_header = match r.u8("csv.has_header")? {
            0 => false,
            1 => true,
            t => {
                return Err(DecodeError {
                    offset: 0,
                    what: "csv.has_header",
                    reason: crate::codec::Reason::BadTag(t),
                }
                .into());
            }
        };
        let concept_col = r.u32("csv.concept_col")? as usize;
        let period_col = r.u32("csv.period_col")? as usize;
        let unit_col = if r.present("csv.unit_col")? {
            Some(r.u32("csv.unit_col.val")? as usize)
        } else {
            None
        };
        let value_col = r.u32("csv.value_col")? as usize;
        let decimals_col = if r.present("csv.decimals_col")? {
            Some(r.u32("csv.decimals_col.val")? as usize)
        } else {
            None
        };
        let scale_col = if r.present("csv.scale_col")? {
            Some(r.u32("csv.scale_col.val")? as usize)
        } else {
            None
        };
        let sign_col = if r.present("csv.sign_col")? {
            Some(r.u32("csv.sign_col.val")? as usize)
        } else {
            None
        };
        let dcount = r.count(MAX_DIMS, 8, "csv.dimension_cols")?;
        let mut dimension_cols = Vec::with_capacity(dcount);
        for _ in 0..dcount {
            let axis = read_str(&mut r, MAX_STR, "csv.dim.axis")?;
            let col = r.u32("csv.dim.col")? as usize;
            dimension_cols.push((axis, col));
        }
        Some(CsvLayout {
            delimiter: char::from(delimiter),
            has_header,
            concept_col,
            period_col,
            unit_col,
            value_col,
            decimals_col,
            scale_col,
            sign_col,
            dimension_cols,
        })
    } else {
        None
    };

    let row_count = r.count(MAX_ROWS, 40, "filing_tieout.certified_rows")?;
    let mut certified_rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        certified_rows.push(CertifiedRow {
            row_key: read_str(&mut r, MAX_STR, "row.key")?,
            label: read_str(&mut r, MAX_STR, "row.label")?,
            period: read_period(&mut r)?,
            unit_code: read_str(&mut r, 64, "row.unit")?,
            value: read_decimal(&mut r)?,
            known_at: r.u64("row.known_at")?,
            certificate_digest: r.fixed::<32>("row.cert_digest")?,
        });
    }

    let rule_count = r.count(MAX_RULES, 12, "filing_tieout.mapping_rules")?;
    let mut mapping_rules = Vec::with_capacity(rule_count);
    for _ in 0..rule_count {
        let concept = read_str(&mut r, MAX_STR, "rule.concept")?;
        let period = if r.present("rule.period")? {
            Some(read_period(&mut r)?)
        } else {
            None
        };
        let unit_code = if r.present("rule.unit")? {
            Some(read_str(&mut r, 64, "rule.unit.val")?)
        } else {
            None
        };
        let mut dimensions = read_dims(&mut r)?;
        dimensions.sort();
        let target_kind = r.u8("rule.target_kind")?;
        let target = match target_kind {
            1 => {
                let sign = match r.u8("rule.row.sign")? {
                    0 => -1i8,
                    1 => 1i8,
                    t => {
                        return Err(failed(
                            "canonical_encoding",
                            format!("invalid mapping sign tag {t}"),
                        ));
                    }
                };
                let row_key = read_str(&mut r, MAX_STR, "rule.row.key")?;
                MappingTarget::Row { row_key, sign }
            }
            2 => {
                let tcount = r.count(MAX_TERMS, 5, "rule.formula.terms")?;
                if tcount == 0 {
                    return Err(failed("canonical_encoding", "empty formula rule"));
                }
                let mut terms = Vec::with_capacity(tcount);
                for _ in 0..tcount {
                    let sign = match r.u8("rule.term.sign")? {
                        0 => -1i8,
                        1 => 1i8,
                        t => {
                            return Err(failed(
                                "canonical_encoding",
                                format!("invalid formula term sign tag {t}"),
                            ));
                        }
                    };
                    let key = read_str(&mut r, MAX_STR, "rule.term.key")?;
                    terms.push((sign, key));
                }
                MappingTarget::Formula { terms }
            }
            t => {
                return Err(failed(
                    "canonical_encoding",
                    format!("unknown mapping target tag {t}"),
                ));
            }
        };
        mapping_rules.push(MappingRule {
            concept,
            period,
            unit_code,
            dimensions,
            target,
        });
    }

    let fact_count = r.count(MAX_FACTS, 24, "filing_tieout.claimed_facts")?;
    let mut claimed_facts = Vec::with_capacity(fact_count);
    for _ in 0..fact_count {
        let concept = read_str(&mut r, MAX_STR, "fact.concept")?;
        let context_ref = read_str(&mut r, MAX_STR, "fact.context_ref")?;
        let period = if r.present("fact.period")? {
            Some(read_period(&mut r)?)
        } else {
            None
        };
        let unit_code = if r.present("fact.unit")? {
            Some(read_str(&mut r, 64, "fact.unit.val")?)
        } else {
            None
        };
        let mut dimensions = read_dims(&mut r)?;
        dimensions.sort();
        let is_nil = match r.u8("fact.is_nil")? {
            0 => false,
            1 => true,
            t => {
                return Err(failed(
                    "canonical_encoding",
                    format!("invalid fact.is_nil tag {t}"),
                ));
            }
        };
        let filed_value = if r.present("fact.filed_value")? {
            Some(read_decimal(&mut r)?)
        } else {
            None
        };
        let decimals = if r.present("fact.decimals")? {
            Some(read_decimals(&mut r)?)
        } else {
            None
        };
        let book_value = if r.present("fact.book_value")? {
            Some(read_decimal(&mut r)?)
        } else {
            None
        };
        let outcome = match r.u8("fact.outcome")? {
            1 => FactOutcome::Agrees,
            2 => FactOutcome::AgreesAfterStatedRounding {
                decimals: r.i32("fact.outcome.decimals")?,
                delta: read_decimal(&mut r)?,
            },
            3 => FactOutcome::Differs {
                delta: read_decimal(&mut r)?,
            },
            4 => FactOutcome::NotMapped,
            5 => {
                let mcount = r.count(MAX_TERMS, 4, "fact.outcome.missing")?;
                let mut missing = Vec::with_capacity(mcount);
                for _ in 0..mcount {
                    missing.push(read_str(&mut r, MAX_STR, "fact.outcome.missing_key")?);
                }
                FactOutcome::NoCertifiedRow {
                    missing_row_keys: missing,
                }
            }
            6 => FactOutcome::NilFact,
            7 => FactOutcome::NonNumeric,
            t => {
                return Err(failed(
                    "canonical_encoding",
                    format!("unknown fact outcome tag {t}"),
                ));
            }
        };
        let line = r.u64("fact.line")?;
        let column = r.u64("fact.column")?;
        claimed_facts.push(ClaimedFact {
            concept,
            context_ref,
            period,
            unit_code,
            dimensions,
            is_nil,
            filed_value,
            decimals,
            book_value,
            outcome,
            line,
            column,
        });
    }

    let missing_count = r.count(MAX_ROWS, 40, "filing_tieout.missing_filed_rows")?;
    let mut claimed_missing_rows = Vec::with_capacity(missing_count);
    for _ in 0..missing_count {
        claimed_missing_rows.push(CertifiedRow {
            row_key: read_str(&mut r, MAX_STR, "missing.key")?,
            label: read_str(&mut r, MAX_STR, "missing.label")?,
            period: read_period(&mut r)?,
            unit_code: read_str(&mut r, 64, "missing.unit")?,
            value: read_decimal(&mut r)?,
            known_at: r.u64("missing.known_at")?,
            certificate_digest: r.fixed::<32>("missing.cert_digest")?,
        });
    }

    let unreadable_count = r.count(MAX_FACTS, 16, "filing_tieout.unreadable")?;
    let mut claimed_unreadable = Vec::with_capacity(unreadable_count);
    for _ in 0..unreadable_count {
        claimed_unreadable.push(UnreadableEntry {
            concept: read_str(&mut r, MAX_STR, "unreadable.concept")?,
            reason: read_str(&mut r, MAX_STR, "unreadable.reason")?,
            line: r.u64("unreadable.line")?,
            column: r.u64("unreadable.column")?,
        });
    }

    let conflict_count = r.count(MAX_FACTS, 36, "filing_tieout.conflicts")?;
    let mut claimed_conflicts = Vec::with_capacity(conflict_count);
    for _ in 0..conflict_count {
        claimed_conflicts.push(ConflictingRepeatEntry {
            concept: read_str(&mut r, MAX_STR, "conflict.concept")?,
            context_ref: read_str(&mut r, MAX_STR, "conflict.context_ref")?,
            first: read_decimal(&mut r)?,
            second: read_decimal(&mut r)?,
        });
    }

    let claimed_total = r.u64("counts.total_facts")?;
    let claimed_mapped = r.u64("counts.mapped_facts")?;
    let claimed_agrees = r.u64("counts.agrees")?;
    let claimed_agrees_rounding = r.u64("counts.agrees_after_rounding")?;
    let claimed_differs = r.u64("counts.differs")?;
    let claimed_not_mapped = r.u64("counts.not_mapped")?;
    let claimed_no_row = r.u64("counts.no_certified_row")?;
    let claimed_tieout_digest = r.fixed::<32>("filing_tieout.tieout_digest")?;
    r.finish("filing_tieout")?;

    // 1. Verify pinned book sequences against certified rows.
    let mut row_index: BTreeMap<(String, PeriodKey, String), &CertifiedRow> = BTreeMap::new();
    let mut recomputed_known_ats = BTreeSet::new();
    for row in &certified_rows {
        let key = (
            row.row_key.clone(),
            row.period.clone(),
            row.unit_code.clone(),
        );
        if row_index.insert(key, row).is_some() {
            return Err(failed(
                "certified_rows",
                format!("duplicate certified row `{}`", row.row_key),
            ));
        }
        recomputed_known_ats.insert(row.known_at);
    }
    let expected_known_ats: Vec<u64> = recomputed_known_ats.into_iter().collect();
    if book_known_ats != expected_known_ats {
        return Err(failed(
            "book_version_pin",
            format!(
                "pinned book_known_ats {:?} disagrees with certified rows {:?}",
                book_known_ats, expected_known_ats
            ),
        ));
    }

    // 2. Verify filing bytes when embedded or supplied via `--filing`.
    let filing_bytes_opt: Option<&[u8]> = expectation
        .external_filing_bytes
        .or(embedded_filing_bytes.as_deref());
    if expectation.require_filing_bytes && filing_bytes_opt.is_none() {
        return Err(failed(
            "verification_scope",
            "certificate is arithmetic_only and no --filing bytes were supplied",
        ));
    }
    let (verification_scope, filing_bytes_checked) = if let Some(raw_filing) = filing_bytes_opt {
        if let Some(embedded) = embedded_filing_bytes.as_deref()
            && raw_filing != embedded
        {
            return Err(failed(
                "filing_doc_commit",
                "supplied --filing bytes disagree with certificate's embedded filing bytes",
            ));
        }
        let actual_commit = doc_commit(filing_doc_kind, raw_filing);
        if actual_commit != filing_doc_commit {
            return Err(failed(
                "filing_doc_commit",
                "filing bytes do not match certificate's doc_commit",
            ));
        }
        let parsed = match format {
            FilingFormatKind::Xbrl21Instance | FilingFormatKind::InlineXbrl => {
                parse_xbrl_or_ixbrl(raw_filing)?
            }
            FilingFormatKind::CsvDeclared => {
                let layout = csv_layout.as_ref().ok_or_else(|| {
                    failed(
                        "filing_bytes_replay",
                        "csv_declared filing requires csv_layout",
                    )
                })?;
                parse_csv_filing(raw_filing, layout)?
            }
        };
        if parsed.format != format {
            return Err(failed(
                "filing_bytes_replay",
                format!(
                    "parsed filing format {} disagrees with certificate format {}",
                    parsed.format.as_str(),
                    format.as_str()
                ),
            ));
        }
        if parsed.unreadable_count != claimed_unreadable.len() {
            return Err(failed(
                "filing_bytes_replay",
                format!(
                    "filing has {} unreadable fact(s), certificate claims {}",
                    parsed.unreadable_count,
                    claimed_unreadable.len()
                ),
            ));
        }
        if parsed.conflicting_repeats != claimed_conflicts {
            return Err(failed(
                "filing_bytes_replay",
                "parsed conflicting repeats disagree with certificate",
            ));
        }
        if parsed.facts.len() != claimed_facts.len() {
            return Err(failed(
                "filing_bytes_replay",
                format!(
                    "filing has {} fact(s), certificate claims {}",
                    parsed.facts.len(),
                    claimed_facts.len()
                ),
            ));
        }
        for (idx, (pf, cf)) in parsed.facts.iter().zip(claimed_facts.iter()).enumerate() {
            let value_matches = match (pf.value, cf.filed_value) {
                (None, None) => true,
                (Some(a), Some(b)) => values_equal(a, b)?,
                _ => false,
            };
            if pf.concept != cf.concept
                || pf.context_ref != cf.context_ref
                || pf.period != cf.period
                || pf.unit_code != cf.unit_code
                || pf.dimensions != cf.dimensions
                || pf.is_nil != cf.is_nil
                || pf.decimals != cf.decimals
                || !value_matches
            {
                return Err(failed(
                    "filing_bytes_replay",
                    format!(
                        "fact #{idx} (`{}`) in certificate disagrees with actual filing bytes",
                        cf.concept
                    ),
                ));
            }
        }
        (TieOutVerificationScope::FilingBytesAndArithmetic, true)
    } else {
        (TieOutVerificationScope::ArithmeticOnly, false)
    };

    // 3. Independently recompute every fact tie-out outcome and missing certified rows.
    let mut covered_rows: BTreeSet<(String, PeriodKey, String)> = BTreeSet::new();
    let mut total_facts = 0u64;
    let mut mapped_facts = 0u64;
    let mut agrees = 0u64;
    let mut agrees_after_rounding = 0u64;
    let mut differs = 0u64;
    let mut not_mapped = 0u64;
    let mut no_certified_row = 0u64;

    for (idx, fact) in claimed_facts.iter().enumerate() {
        let matched: Vec<&MappingRule> = mapping_rules
            .iter()
            .filter(|rule| {
                if rule.concept != fact.concept {
                    return false;
                }
                if let Some(ref want_period) = rule.period
                    && fact.period.as_ref() != Some(want_period)
                {
                    return false;
                }
                if let Some(ref want_unit) = rule.unit_code
                    && fact.unit_code.as_deref() != Some(want_unit.as_str())
                {
                    return false;
                }
                rule.dimensions == fact.dimensions
            })
            .collect();
        if matched.len() > 1 {
            return Err(failed(
                "tieout_mapping",
                format!(
                    "ambiguous mapping rules for fact #{idx} (`{}`)",
                    fact.concept
                ),
            ));
        }
        let rule = matched.first().copied();

        let (expected_book, expected_outcome) = if fact.is_nil {
            (None, FactOutcome::NilFact)
        } else if let Some(filed_value) = fact.filed_value {
            total_facts += 1;
            if let Some(rule) = rule {
                mapped_facts += 1;
                if let (Some(p), Some(u)) = (&fact.period, fact.unit_code.as_deref()) {
                    match evaluate_target(&rule.target, p, u, &row_index)? {
                        Err(missing_row_keys) => {
                            no_certified_row += 1;
                            (None, FactOutcome::NoCertifiedRow { missing_row_keys })
                        }
                        Ok((book_value, used_keys)) => {
                            for key in used_keys {
                                covered_rows.insert(key);
                            }
                            let decimals = fact.decimals.unwrap_or(Decimals::Inf);
                            let outcome = compare_values(filed_value, decimals, book_value)?;
                            match outcome {
                                FactOutcome::Agrees => agrees += 1,
                                FactOutcome::AgreesAfterStatedRounding { .. } => {
                                    agrees_after_rounding += 1;
                                }
                                FactOutcome::Differs { .. } => differs += 1,
                                _ => {}
                            }
                            (Some(book_value), outcome)
                        }
                    }
                } else {
                    no_certified_row += 1;
                    let missing_row_keys = match &rule.target {
                        MappingTarget::Row { row_key, .. } => vec![row_key.clone()],
                        MappingTarget::Formula { terms } => {
                            terms.iter().map(|(_, k)| k.clone()).collect()
                        }
                    };
                    (None, FactOutcome::NoCertifiedRow { missing_row_keys })
                }
            } else {
                not_mapped += 1;
                (None, FactOutcome::NotMapped)
            }
        } else {
            (None, FactOutcome::NonNumeric)
        };

        if fact.book_value != expected_book || fact.outcome != expected_outcome {
            return Err(failed(
                "tieout_arithmetic",
                format!(
                    "fact #{idx} (`{}`) claimed outcome {:?} (book {:?}), recomputed {:?} (book {:?})",
                    fact.concept, fact.outcome, fact.book_value, expected_outcome, expected_book
                ),
            ));
        }
    }

    let recomputed_missing: Vec<CertifiedRow> = certified_rows
        .iter()
        .filter(|row| {
            !covered_rows.contains(&(
                row.row_key.clone(),
                row.period.clone(),
                row.unit_code.clone(),
            ))
        })
        .cloned()
        .collect();
    if claimed_missing_rows != recomputed_missing {
        return Err(failed(
            "tieout_coverage",
            format!(
                "claimed missing_filed_rows ({}) disagrees with recomputed ({})",
                claimed_missing_rows.len(),
                recomputed_missing.len()
            ),
        ));
    }

    let recomputed_counts = [
        total_facts,
        mapped_facts,
        agrees,
        agrees_after_rounding,
        differs,
        not_mapped,
        no_certified_row,
    ];
    let claimed_counts = [
        claimed_total,
        claimed_mapped,
        claimed_agrees,
        claimed_agrees_rounding,
        claimed_differs,
        claimed_not_mapped,
        claimed_no_row,
    ];
    if claimed_counts != recomputed_counts {
        return Err(failed(
            "tieout_counts",
            format!(
                "claimed counts {:?} disagree with recomputed {:?}",
                claimed_counts, recomputed_counts
            ),
        ));
    }

    let recomputed_digest = recompute_tieout_digest(
        format,
        &book_known_ats,
        recomputed_counts,
        &claimed_facts,
        &claimed_missing_rows,
        &claimed_unreadable,
        &claimed_conflicts,
    );
    if claimed_tieout_digest != recomputed_digest {
        return Err(failed(
            "tieout_digest",
            "claimed tieout_digest does not match recomputed digest",
        ));
    }

    Ok(VerifiedFilingTieOut {
        book_id,
        branch_id,
        book_known_ats,
        filing_document_oid,
        filing_doc_commit,
        format,
        verification_scope,
        filing_bytes_checked,
        total_facts,
        mapped_facts,
        agrees,
        agrees_after_rounding,
        differs,
        not_mapped,
        no_certified_row,
        missing_filed_rows: recomputed_missing.len() as u64,
        unreadable_facts: claimed_unreadable.len() as u64,
        conflicting_repeats: claimed_conflicts.len() as u64,
        tieout_digest: recomputed_digest,
        certificate_digest,
    })
}
