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

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, failed};
use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader, Writer};
use crate::document::doc_commit;

pub const FILING_TIEOUT_CERTIFICATE_FORMAT: &[u8] = b"fa:filing-tieout-certificate:v1";
const CERTIFICATE_DIGEST_DOMAIN: &[u8] = b"fa:filing-tieout-certificate-digest:v1";
const TIEOUT_DIGEST_DOMAIN: &[u8] = b"fa:filing-tieout:v1";

/// The largest filing and fact count the producer reads (`fa-formats`): a
/// certificate it can write must be one this verifier can check.
const MAX_FILING_BYTES: usize = 32 * 1024 * 1024;
const MAX_ROWS: usize = 100_000;
const MAX_RULES: usize = 100_000;
const MAX_FACTS: usize = 262_144;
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
            Self::Xbrl21Instance => "xbrl_2_1",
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilingTieOutExpectation<'a> {
    pub expected_certificate_digest: Option<[u8; 32]>,
    pub external_filing_bytes: Option<&'a [u8]>,
    pub require_filing_bytes: bool,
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

/// A target's value with the certified rows it used, or why it has none.
type TargetValue = Result<(ExactDecimal, Vec<(String, PeriodKey, String)>), Vec<String>>;

fn evaluate_target(
    target: &MappingTarget,
    period: &PeriodKey,
    unit_code: &str,
    row_index: &BTreeMap<(String, PeriodKey, String), &CertifiedRow>,
) -> Result<TargetValue, ReportError> {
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
// Independent XBRL 2.1 / Inline XBRL / declared-CSV reader (std only)
//
// Written apart from the producer's reader in `fa-formats`, from the same
// rules: both have to find the same facts, in the same order and at the same
// places, and to call the same ones unreadable.
// =============================================================================

/// How many inline facts may stand open inside each other. A deeper filing is
/// refused, so that the text kept for open facts stays in proportion to the
/// filing.
const MAX_OPEN_FACTS: usize = 16;

/// Line and byte column, both counted from 1.
type Place = (u64, u64);
type Attribute<'a> = (&'a str, String);
type Dimensions = Vec<(String, String)>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedFact {
    concept: String,
    context_ref: String,
    period: PeriodKey,
    unit_code: Option<String>,
    dimensions: Dimensions,
    is_nil: bool,
    value: Option<ExactDecimal>,
    decimals: Option<Decimals>,
    place: Place,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedFiling {
    format: FilingFormatKind,
    facts: Vec<ParsedFact>,
    /// Concept and place of every fact that cannot be read.
    unreadable: Vec<(String, Place)>,
    conflicting_repeats: Vec<ConflictingRepeatEntry>,
}

fn not_a_filing(detail: impl Into<String>) -> ReportError {
    failed("filing_bytes_replay", detail)
}

/// Where the lines of a text begin.
struct Lines(Vec<usize>);

impl Lines {
    fn new(text: &str) -> Self {
        let after_breaks = text.match_indices('\n').map(|(at, _)| at + 1);
        Self(std::iter::once(0).chain(after_breaks).collect())
    }

    fn place(&self, at: usize) -> Place {
        let line = self.0.partition_point(|&start| start <= at);
        (line as u64, (at - self.0[line - 1] + 1) as u64)
    }
}

/// Prefix and local name of a tag or attribute.
fn split_tag(tag: &str) -> (&str, &str) {
    tag.split_once(':').unwrap_or(("", tag))
}

fn attribute<'a>(attrs: &'a [Attribute<'_>], wanted: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value.trim())
}

/// Replace character references. One that names no character stays as it is
/// written, so that a number around it cannot be read as another number.
fn decode_references(raw: &str) -> Cow<'_, str> {
    if !raw.contains('&') {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((before, reference)) = rest.split_once('&') {
        out.push_str(before);
        let Some((name, after)) = reference.split_once(';') else {
            out.push('&');
            rest = reference;
            break;
        };
        let code = name.strip_prefix('#').and_then(|number| {
            let hex = number.strip_prefix(['x', 'X']);
            hex.map_or_else(|| number.parse(), |hex| u32::from_str_radix(hex, 16))
                .ok()
        });
        let known = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => code.and_then(char::from_u32),
        };
        match known {
            Some(ch) => out.push(ch),
            None => out.extend(["&", name, ";"]),
        }
        rest = after;
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// One step through a filing's markup.
enum Step<'a> {
    Open {
        tag: &'a str,
        attrs: Vec<Attribute<'a>>,
        /// The tag closes itself.
        empty: bool,
        at: usize,
    },
    Close(&'a str),
    Text(Cow<'a, str>),
}

/// A walk through a filing's markup. Comments, processing instructions and
/// declarations are passed over.
struct Markup<'a> {
    text: &'a str,
    at: usize,
    /// Whether an element or a namespace of Inline XBRL has been seen, and the
    /// prefixes bound to that namespace.
    is_inline: bool,
    inline_prefixes: BTreeSet<&'a str>,
}

impl<'a> Markup<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            at: 0,
            is_inline: false,
            inline_prefixes: BTreeSet::from(["ix"]),
        }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    /// What stands before the next `end`; the walk goes on behind it.
    fn through(&mut self, end: &str) -> Result<&'a str, ReportError> {
        let rest = self.rest();
        let length = rest.find(end).ok_or_else(|| {
            not_a_filing(format!(
                "the markup at byte {} is never closed by `{end}`",
                self.at
            ))
        })?;
        self.at += length + end.len();
        Ok(&rest[..length])
    }

    /// What stands before the first character that `ends` accepts; the walk
    /// goes on at that character.
    fn until(&mut self, ends: impl Fn(char) -> bool) -> &'a str {
        let rest = self.rest();
        let length = rest.find(ends).unwrap_or(rest.len());
        self.at += length;
        &rest[..length]
    }

    fn skip_space(&mut self) {
        self.until(|ch| !ch.is_ascii_whitespace());
    }

    fn step(&mut self) -> Result<Option<Step<'a>>, ReportError> {
        loop {
            let rest = self.rest();
            let at = self.at;
            if rest.is_empty() {
                return Ok(None);
            }
            if !rest.starts_with('<') {
                let text = self.until(|ch| ch == '<');
                return Ok(Some(Step::Text(decode_references(text))));
            }
            if rest.starts_with("<!--") {
                self.at += 4;
                self.through("-->")?;
            } else if rest.starts_with("<![CDATA[") {
                self.at += 9;
                return Ok(Some(Step::Text(Cow::Borrowed(self.through("]]>")?))));
            } else if rest.starts_with("<?") {
                self.at += 2;
                self.through("?>")?;
            } else if rest.starts_with("<!") {
                self.at += 2;
                self.through(">")?;
            } else if rest.starts_with("</") {
                self.at += 2;
                self.skip_space();
                let tag = self.until(|ch| ch == '>' || ch.is_ascii_whitespace());
                self.through(">")?;
                return Ok(Some(Step::Close(tag)));
            } else {
                self.at += 1;
                return self.open(at).map(Some);
            }
        }
    }

    /// The rest of an opening tag whose `<` stands at `at`.
    fn open(&mut self, at: usize) -> Result<Step<'a>, ReportError> {
        self.skip_space();
        let tag = self.until(|ch| matches!(ch, '>' | '/') || ch.is_ascii_whitespace());
        if tag.is_empty() {
            return Err(not_a_filing(format!("the tag at byte {at} has no name")));
        }
        let mut attrs = Vec::new();
        let empty = loop {
            self.skip_space();
            let rest = self.rest();
            if rest.is_empty() {
                return Err(not_a_filing(format!("the tag at byte {at} never ends")));
            } else if rest.starts_with("/>") {
                self.at += 2;
                break true;
            } else if rest.starts_with('>') {
                self.at += 1;
                break false;
            } else if rest.starts_with('/') {
                self.at += 1;
                continue;
            }
            let name = self.until(|ch| matches!(ch, '=' | '>' | '/') || ch.is_ascii_whitespace());
            self.skip_space();
            let mut value = "";
            if self.rest().starts_with('=') {
                self.at += 1;
                self.skip_space();
                value = if self.rest().starts_with('"') {
                    self.at += 1;
                    self.through("\"")?
                } else if self.rest().starts_with('\'') {
                    self.at += 1;
                    self.through("'")?
                } else {
                    self.until(|ch| ch == '>' || ch.is_ascii_whitespace())
                };
            }
            if !name.is_empty() {
                attrs.push((name, decode_references(value).into_owned()));
            }
        };

        let (prefix, local) = split_tag(tag);
        self.is_inline |= ["html", "nonFraction", "nonNumeric"]
            .iter()
            .any(|name| local.eq_ignore_ascii_case(name))
            || prefix == "ix" && local.eq_ignore_ascii_case("header");
        for (name, value) in &attrs {
            let bound = match *name {
                "xmlns" => Some(""),
                _ => name.strip_prefix("xmlns:"),
            };
            if let Some(bound) = bound
                && value.contains("inlineXBRL")
            {
                self.is_inline = true;
                self.inline_prefixes.insert(bound);
            }
        }
        Ok(Step::Open {
            tag,
            attrs,
            empty,
            at,
        })
    }

    /// Pass over an element whose opening tag has been read, keeping its text.
    /// `None` when the filing ends before the element does; the flag says
    /// whether it holds other elements.
    fn element(&mut self) -> Result<Option<(String, bool)>, ReportError> {
        let (mut text, mut has_children, mut open) = (String::new(), false, 1usize);
        while open > 0 {
            match self.step()? {
                None => return Ok(None),
                Some(Step::Text(part)) => text.push_str(&part),
                Some(Step::Open { empty, .. }) => {
                    has_children = true;
                    open += usize::from(!empty);
                }
                Some(Step::Close(_)) => open -= 1,
            }
        }
        Ok(Some((text, has_children)))
    }

    /// The period and the dimensions of a `context` whose opening tag has been
    /// read.
    fn context(&mut self) -> Result<(Option<PeriodKey>, Dimensions), ReportError> {
        let (mut instant, mut start, mut end, mut forever) = (None, None, None, false);
        let (mut dimensions, mut axis) = (Vec::new(), None);
        let (mut text, mut open) = (String::new(), 1usize);
        while open > 0
            && let Some(step) = self.step()?
        {
            match step {
                Step::Text(part) => text.push_str(&part),
                Step::Open {
                    tag, attrs, empty, ..
                } => {
                    open += usize::from(!empty);
                    match split_tag(tag).1 {
                        "forever" => forever = true,
                        "instant" | "startDate" | "endDate" => text.clear(),
                        "explicitMember" | "typedMember" => {
                            text.clear();
                            axis = attribute(&attrs, "dimension").map(str::to_owned);
                        }
                        _ => {}
                    }
                }
                Step::Close(tag) => {
                    open -= 1;
                    let said = text.trim();
                    match split_tag(tag).1 {
                        "instant" => instant = Some(said.to_owned()),
                        "startDate" => start = Some(said.to_owned()),
                        "endDate" => end = Some(said.to_owned()),
                        "explicitMember" | "typedMember" => {
                            dimensions.extend(axis.take().map(|axis| (axis, said.to_owned())));
                        }
                        _ => {}
                    }
                }
            }
        }
        dimensions.sort();
        let period = match (instant, start, end) {
            (Some(date), _, _) => Some(PeriodKey::Instant(date)),
            (None, Some(start), Some(end)) => Some(PeriodKey::Duration { start, end }),
            _ => forever.then_some(PeriodKey::Forever),
        };
        Ok((period, dimensions))
    }

    /// The short name of a `unit` whose opening tag has been read: `USD`,
    /// `USD/shares`. `None` when it names no measure.
    fn unit(&mut self) -> Result<Option<String>, ReportError> {
        // Measures of the unit itself, of its numerator, of its denominator.
        let mut measures: [Vec<String>; 3] = Default::default();
        let (mut part, mut text, mut open) = (0usize, String::new(), 1usize);
        while open > 0
            && let Some(step) = self.step()?
        {
            match step {
                Step::Text(more) => text.push_str(&more),
                Step::Open { tag, empty, .. } => {
                    open += usize::from(!empty);
                    match split_tag(tag).1 {
                        "unitNumerator" => part = 1,
                        "unitDenominator" => part = 2,
                        "measure" => text.clear(),
                        _ => {}
                    }
                }
                Step::Close(tag) => {
                    open -= 1;
                    match split_tag(tag).1 {
                        "unitNumerator" | "unitDenominator" => part = 0,
                        "measure" => {
                            let measure = text.trim();
                            if !measure.is_empty() {
                                let short = measure.rsplit_once(':').map_or(measure, |m| m.1);
                                measures[part].push(short.to_owned());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        let [whole, over, under] = measures.map(|names| names.join("*"));
        Ok(if !whole.is_empty() {
            Some(whole)
        } else if !over.is_empty() && !under.is_empty() {
            Some(format!("{over}/{under}"))
        } else {
            None
        })
    }
}

/// Sign, digits and number of digits behind the decimal mark of a number
/// written in figures. Spaces also separate thousands.
fn figures(text: &str, mark: char, separator: char) -> Option<(bool, i128, i32)> {
    let (minus, body) = match text.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        Some(inner) => (true, inner),
        None => match text.strip_prefix(['-', '\u{2212}']) {
            Some(rest) => (true, rest),
            None => (false, text.strip_prefix('+').unwrap_or(text)),
        },
    };
    let (mut number, mut digits, mut behind) = (0i128, 0usize, None);
    for ch in body.chars() {
        if let Some(digit) = ch.to_digit(10) {
            number = number.checked_mul(10)?.checked_add(i128::from(digit))?;
            digits += 1;
            behind = behind.map(|count: i32| count.saturating_add(1));
        } else if ch == mark {
            if behind.replace(0).is_some() {
                return None;
            }
        } else if ch != separator && !ch.is_whitespace() {
            return None;
        }
    }
    (digits > 0).then(|| (minus, number, behind.unwrap_or(0)))
}

/// A whole number in English words, `None` when the words are not one number.
fn in_words(text: &str) -> Option<u64> {
    const ONES: [&str; 19] = [
        "one",
        "two",
        "three",
        "four",
        "five",
        "six",
        "seven",
        "eight",
        "nine",
        "ten",
        "eleven",
        "twelve",
        "thirteen",
        "fourteen",
        "fifteen",
        "sixteen",
        "seventeen",
        "eighteen",
        "nineteen",
    ];
    const TENS: [&str; 8] = [
        "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety",
    ];
    fn position(names: &[&str], word: &str) -> Option<u64> {
        let at = names.iter().position(|name| *name == word)?;
        u64::try_from(at).ok()
    }
    fn below_hundred(words: &[&str]) -> Option<u64> {
        let ones = |word: &str| position(&ONES, word).map(|at| at + 1);
        let tens = |word: &str| position(&TENS, word).map(|at| (at + 2) * 10);
        match words {
            [word] => ones(word).or_else(|| tens(word)),
            [ten, one] => Some(tens(ten)? + ones(one).filter(|value| *value < 10)?),
            _ => None,
        }
    }
    /// `twelve hundred` is one group too.
    fn group(words: &[&str]) -> Option<u64> {
        match words.iter().position(|word| *word == "hundred") {
            None => below_hundred(words),
            Some(at) => {
                let hundreds = below_hundred(&words[..at])? * 100;
                match &words[at + 1..] {
                    [] => Some(hundreds),
                    rest => Some(hundreds + below_hundred(rest)?),
                }
            }
        }
    }

    let lower = text.to_lowercase();
    let words: Vec<&str> = lower
        .split(|ch: char| ch.is_whitespace() || matches!(ch, ',' | '-' | '\u{2011}'))
        .filter(|word| !word.is_empty() && *word != "and")
        .collect();
    if let ["no" | "none" | "zero"] = words[..] {
        return Some(0);
    }
    let (mut total, mut rest) = (0, words.as_slice());
    for (name, size) in [
        ("trillion", 1_000_000_000_000),
        ("billion", 1_000_000_000),
        ("million", 1_000_000),
        ("thousand", 1_000),
    ] {
        if let Some(at) = rest.iter().position(|word| *word == name) {
            total += group(&rest[..at])? * size;
            rest = &rest[at + 1..];
        }
    }
    if rest.is_empty() {
        (total > 0).then_some(total)
    } else {
        Some(total + group(rest)?)
    }
}

/// The exact number a fact states: its text under the named number format,
/// times `10^scale`, negated by a `-` sign. `None` when the text is not such a
/// number or the format is not one this reader knows.
fn read_number(
    text: &str,
    scale: i32,
    sign: Option<&str>,
    format: Option<&str>,
) -> Option<ExactDecimal> {
    let negate = match sign {
        None | Some("") => false,
        Some("-") => true,
        Some(_) => return None,
    };
    let text = text.trim();
    // The transformation registries spell one format `numdotdecimal` and
    // `num-dot-decimal`.
    let format = split_tag(format.unwrap_or("")).1.to_ascii_lowercase();
    let (minus, number, behind) = match format.replace('-', "").as_str() {
        "" | "numdotdecimal" | "numdotdecimalin" | "numcommadot" | "numspacedot" => {
            figures(text, '.', ',')?
        }
        "numcommadecimal" | "numcomma" | "numdotcomma" | "numspacecomma" => {
            figures(text, ',', '.')?
        }
        "fixedzero" => (false, 0, 0),
        "zerodash" | "numdash" if ["-", "\u{2013}", "\u{2014}", "\u{2212}"].contains(&text) => {
            (false, 0, 0)
        }
        "numwordsen" => (false, i128::from(in_words(text)?), 0),
        _ => return None,
    };
    let number = if minus != negate {
        number.checked_neg()?
    } else {
        number
    };
    let shift = scale - behind;
    if shift < 0 {
        let scale = u8::try_from(-shift).ok().filter(|places| *places <= 30)?;
        return Some(ExactDecimal {
            mantissa: number,
            scale,
        });
    }
    let mantissa = if number == 0 {
        0
    } else {
        number.checked_mul(10i128.checked_pow(shift.unsigned_abs())?)?
    };
    Some(ExactDecimal { mantissa, scale: 0 })
}

fn read_scale(raw: Option<&str>) -> Option<i32> {
    match raw {
        None | Some("") => Some(0),
        Some(text) => text.parse().ok().filter(|scale| (-18..=18).contains(scale)),
    }
}

fn read_accuracy(raw: &str) -> Option<Decimals> {
    if raw == "INF" {
        return Some(Decimals::Inf);
    }
    let place = raw.parse().ok()?;
    (-30..=30)
        .contains(&place)
        .then_some(Decimals::Finite(place))
}

/// Can both be one exact number, each rounded to the place it states? Numbers
/// stated to the same place have to be equal.
fn restates(
    (a, a_place): (ExactDecimal, Decimals),
    (b, b_place): (ExactDecimal, Decimals),
) -> Result<bool, ReportError> {
    let (a, b, scale) = align_pair(a, b)?;
    if a == b || a_place == b_place {
        return Ok(a == b);
    }
    // Rounding moves a number by at most half a step of its place, so the two
    // may stand half of both steps apart. Counted in units of the common
    // scale, a step finer than that unit cannot bridge a whole one.
    let step = |place| match place {
        Decimals::Inf => 0,
        Decimals::Finite(place) => match u32::try_from(i32::from(scale) - place) {
            Ok(zeros) => 10u128.checked_pow(zeros).unwrap_or(u128::MAX),
            Err(_) => 0,
        },
    };
    let twice_apart = a.abs_diff(b).saturating_mul(2);
    Ok(twice_apart <= step(a_place).saturating_add(step(b_place)))
}

/// The facts whose number contradicts an earlier one for the same concept,
/// context and unit. The first number at every stated place is kept to compare
/// with; one that contradicts is not.
fn contradictions(facts: &[ParsedFact]) -> Result<Vec<ConflictingRepeatEntry>, ReportError> {
    let mut stated: BTreeMap<_, Vec<(ExactDecimal, Decimals)>> = BTreeMap::new();
    let mut found = Vec::new();
    'facts: for fact in facts {
        let Some(value) = fact.value else {
            continue;
        };
        let place = fact.decimals.unwrap_or(Decimals::Inf);
        let earlier = stated
            .entry((&fact.concept, &fact.context_ref, &fact.unit_code))
            .or_default();
        for &first in earlier.iter() {
            if !restates(first, (value, place))? {
                found.push(ConflictingRepeatEntry {
                    concept: fact.concept.clone(),
                    context_ref: fact.context_ref.clone(),
                    first: first.0,
                    second: value,
                });
                continue 'facts;
            }
        }
        if earlier.iter().all(|&(_, kept)| kept != place) {
            earlier.push((value, place));
        }
    }
    Ok(found)
}

/// A fact element before its number is read.
struct WrittenFact {
    concept: String,
    context_ref: Option<String>,
    unit_ref: Option<String>,
    decimals: Option<String>,
    scale: Option<String>,
    sign: Option<String>,
    format: Option<String>,
    is_nil: bool,
    /// An element for numbers only, whatever its attributes say.
    is_numeric: bool,
    /// It holds a numerator and a denominator instead of one number.
    is_fraction: bool,
    text: String,
    at: usize,
}

impl WrittenFact {
    fn new(concept: &str, attrs: &[Attribute<'_>], at: usize) -> Self {
        let named = |name| attribute(attrs, name).map(str::to_owned);
        let nil = attrs.iter().find(|(name, _)| split_tag(name).1 == "nil");
        Self {
            concept: concept.to_owned(),
            context_ref: named("contextRef"),
            unit_ref: named("unitRef"),
            decimals: named("decimals"),
            scale: named("scale"),
            sign: named("sign"),
            format: named("format"),
            is_nil: nil.is_some_and(|(_, value)| matches!(value.trim(), "true" | "1")),
            is_numeric: false,
            is_fraction: false,
            text: String::new(),
            at,
        }
    }
}

/// The facts of one XBRL document, in the order in which their elements end.
struct FactReader {
    contexts: BTreeMap<String, (PeriodKey, Dimensions)>,
    units: BTreeMap<String, String>,
    lines: Lines,
    facts: Vec<ParsedFact>,
    unreadable: Vec<(String, Place)>,
}

impl FactReader {
    fn take(&mut self, written: WrittenFact) {
        let place = self.lines.place(written.at);
        match self.read(&written, place) {
            Some(fact) => self.facts.push(fact),
            None => self.unreadable.push((written.concept, place)),
        }
    }

    /// `None` when any part of the fact cannot be read.
    fn read(&self, written: &WrittenFact, place: Place) -> Option<ParsedFact> {
        if written.concept.is_empty() {
            return None;
        }
        let context_ref = written.context_ref.as_deref()?;
        let (period, dimensions) = self.contexts.get(context_ref)?;
        let unit_code = match &written.unit_ref {
            Some(unit_ref) => Some(self.units.get(unit_ref)?.clone()),
            None => None,
        };
        let scale = read_scale(written.scale.as_deref())?;
        let decimals = match written.decimals.as_deref() {
            Some(raw) => Some(read_accuracy(raw)?),
            None => None,
        };
        let is_number = written.is_numeric || unit_code.is_some() || decimals.is_some();
        let value = if written.is_nil || !is_number {
            None
        } else if written.is_fraction {
            return None;
        } else {
            Some(read_number(
                &written.text,
                scale,
                written.sign.as_deref(),
                written.format.as_deref(),
            )?)
        };
        Some(ParsedFact {
            concept: written.concept.clone(),
            context_ref: context_ref.to_owned(),
            period: period.clone(),
            unit_code,
            dimensions: dimensions.clone(),
            is_nil: written.is_nil,
            value,
            decimals,
            place,
        })
    }

    /// Facts of an Inline XBRL document: elements that may stand inside each
    /// other and inside any other markup. `exclude` hides text from all of
    /// them.
    fn inline_facts(
        &mut self,
        mut markup: Markup<'_>,
        prefixes: &BTreeSet<&str>,
    ) -> Result<(), ReportError> {
        let mut open: Vec<(&str, WrittenFact)> = Vec::new();
        let mut excluded = 0usize;
        while let Some(step) = markup.step()? {
            match step {
                Step::Text(text) => {
                    if excluded == 0 {
                        for (_, written) in &mut open {
                            written.text.push_str(&text);
                        }
                    }
                }
                Step::Open {
                    tag,
                    attrs,
                    empty,
                    at,
                } => {
                    let (prefix, local) = split_tag(tag);
                    let local = local.to_ascii_lowercase();
                    match local.as_str() {
                        _ if !prefixes.contains(prefix) => {}
                        "exclude" => excluded += usize::from(!empty),
                        "fraction" | "nonfraction" | "nonnumeric" => {
                            let concept = attribute(&attrs, "name").unwrap_or("");
                            let written = WrittenFact {
                                is_numeric: local != "nonnumeric",
                                is_fraction: local == "fraction",
                                ..WrittenFact::new(concept, &attrs, at)
                            };
                            if empty {
                                self.take(written);
                            } else if open.len() < MAX_OPEN_FACTS {
                                open.push((tag, written));
                            } else {
                                return Err(not_a_filing(format!(
                                    "the fact at byte {at} stands inside {MAX_OPEN_FACTS} open facts"
                                )));
                            }
                        }
                        _ => {}
                    }
                }
                Step::Close(tag) => {
                    let (prefix, local) = split_tag(tag);
                    if prefixes.contains(prefix) && local.eq_ignore_ascii_case("exclude") {
                        excluded = excluded.saturating_sub(1);
                    } else if let Some(last) = open.iter().rposition(|(name, _)| *name == tag) {
                        let (_, written) = open.remove(last);
                        self.take(written);
                    }
                }
            }
        }
        for (_, written) in open {
            let place = self.lines.place(written.at);
            self.unreadable.push((written.concept, place));
        }
        Ok(())
    }

    /// Facts of an XBRL 2.1 instance: every element with a fact's attributes
    /// outside the elements that describe contexts, units and links.
    fn instance_facts(&mut self, mut markup: Markup<'_>) -> Result<(), ReportError> {
        while let Some(step) = markup.step()? {
            let Step::Open {
                tag,
                attrs,
                empty,
                at,
            } = step
            else {
                continue;
            };
            if matches!(
                split_tag(tag).1,
                "context"
                    | "unit"
                    | "schemaRef"
                    | "linkbaseRef"
                    | "roleRef"
                    | "arcroleRef"
                    | "footnoteLink"
            ) {
                if !empty {
                    markup.element()?;
                }
                continue;
            }
            let mut written = WrittenFact {
                scale: None,
                sign: None,
                format: None,
                ..WrittenFact::new(tag, &attrs, at)
            };
            if written.context_ref.is_none()
                && written.unit_ref.is_none()
                && written.decimals.is_none()
            {
                continue;
            }
            if !empty {
                let Some((text, has_children)) = markup.element()? else {
                    let place = self.lines.place(at);
                    self.unreadable.push((written.concept, place));
                    continue;
                };
                written.text = text;
                written.is_fraction = has_children;
            }
            self.take(written);
        }
        Ok(())
    }
}

fn parse_xbrl_or_ixbrl(text: &str) -> Result<ParsedFiling, ReportError> {
    // Contexts and units may stand behind the facts that name them.
    let mut markup = Markup::new(text);
    let mut reader = FactReader {
        contexts: BTreeMap::new(),
        units: BTreeMap::new(),
        lines: Lines::new(text),
        facts: Vec::new(),
        unreadable: Vec::new(),
    };
    while let Some(step) = markup.step()? {
        let Step::Open {
            tag,
            attrs,
            empty: false,
            ..
        } = step
        else {
            continue;
        };
        let id = attribute(&attrs, "id").unwrap_or("").to_owned();
        match split_tag(tag).1 {
            "context" => {
                let (period, dimensions) = markup.context()?;
                if !id.is_empty() {
                    let period = period.ok_or_else(|| {
                        not_a_filing(format!("context `{id}` of the filing has no period"))
                    })?;
                    reader.contexts.insert(id, (period, dimensions));
                }
            }
            "unit" => {
                let code = markup.unit()?.unwrap_or_else(|| id.clone());
                if !id.is_empty() {
                    reader.units.insert(id, code);
                }
            }
            _ => {}
        }
    }
    let format = if markup.is_inline {
        reader.inline_facts(Markup::new(text), &markup.inline_prefixes)?;
        FilingFormatKind::InlineXbrl
    } else {
        reader.instance_facts(Markup::new(text))?;
        FilingFormatKind::Xbrl21Instance
    };
    Ok(ParsedFiling {
        format,
        conflicting_repeats: contradictions(&reader.facts)?,
        facts: reader.facts,
        unreadable: reader.unreadable,
    })
}

/// The rows of a delimited table that are not blank: where each begins and its
/// fields, or `None` when its quotes do not close as they should. A quoted
/// field may hold line breaks.
fn table_rows(text: &str, delimiter: char) -> Vec<(usize, Option<Vec<String>>)> {
    #[derive(Clone, Copy, PartialEq)]
    enum Field {
        Start,
        Bare,
        Quoted,
        Closed,
    }
    let mut rows = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some(&(row_at, _)) = chars.peek() {
        let (mut fields, mut field, mut sound) = (Vec::new(), String::new(), true);
        let mut state = Field::Start;
        while let Some((_, ch)) = chars.next() {
            match state {
                Field::Quoted if ch != '"' => field.push(ch),
                // Two quotes inside quotes are one that belongs to the text.
                Field::Quoted => match chars.next_if(|&(_, next)| next == '"') {
                    Some(_) => field.push('"'),
                    None => state = Field::Closed,
                },
                _ if ch == delimiter => {
                    fields.push(std::mem::take(&mut field));
                    state = Field::Start;
                }
                _ if ch == '\n' => break,
                _ if ch == '\r' => {
                    chars.next_if(|&(_, next)| next == '\n');
                    break;
                }
                Field::Start if ch == '"' => state = Field::Quoted,
                Field::Closed => {
                    sound &= ch.is_whitespace();
                    field.push(ch);
                }
                Field::Start | Field::Bare => {
                    field.push(ch);
                    state = Field::Bare;
                }
            }
        }
        sound &= state != Field::Quoted;
        fields.push(field);
        let blank = sound && fields.len() == 1 && fields[0].trim().is_empty();
        if !blank {
            rows.push((row_at, sound.then_some(fields)));
        }
    }
    rows
}

/// `YYYY-MM-DD`, `<first day>..<last day>` or `forever`, days that exist only.
fn table_period(text: &str) -> Option<PeriodKey> {
    // Of the dates `cutoff_day` accepts, those in the years 0001 to 9999.
    let is_day = |date: &str| {
        date.len() == 10
            && !date.starts_with('-')
            && !date.starts_with("0000")
            && crate::ads::cutoff_day(date).is_some()
    };
    if text.eq_ignore_ascii_case("forever") {
        return Some(PeriodKey::Forever);
    }
    let Some((start, end)) = text.split_once("..") else {
        return is_day(text).then(|| PeriodKey::Instant(text.to_owned()));
    };
    let (start, end) = (start.trim(), end.trim());
    // Ten digits and dashes sort as the days they name.
    (is_day(start) && is_day(end) && start <= end).then(|| PeriodKey::Duration {
        start: start.to_owned(),
        end: end.to_owned(),
    })
}

/// The fact one table row states, its context still to be named. `None` when
/// any part of it cannot be read.
fn table_fact(fields: &[String], layout: &CsvLayout, place: Place) -> Option<ParsedFact> {
    let cell = |column: usize| fields.get(column).map(|text| text.trim());
    // A declared column has to be there; its cell may be empty.
    let optional = |column: Option<usize>| match column {
        Some(column) => cell(column).map(|text| (!text.is_empty()).then_some(text)),
        None => Some(None),
    };
    let concept = cell(layout.concept_col).filter(|name| !name.is_empty())?;
    let period = table_period(cell(layout.period_col)?)?;
    let text = cell(layout.value_col)?;
    let mut dimensions = Vec::new();
    for (axis, column) in &layout.dimension_cols {
        let member = cell(*column)?;
        if !member.is_empty() {
            dimensions.push((axis.clone(), member.to_owned()));
        }
    }
    dimensions.sort();
    let unit_code = optional(layout.unit_col)?.map(str::to_owned);
    let decimals = match optional(layout.decimals_col)? {
        Some(raw) => Some(read_accuracy(raw)?),
        None => None,
    };
    let scale = read_scale(optional(layout.scale_col)?)?;
    let sign = optional(layout.sign_col)?;
    let is_nil = text.eq_ignore_ascii_case("nil");
    let value = if is_nil {
        None
    } else {
        Some(read_number(text, scale, sign, None)?)
    };
    Some(ParsedFact {
        concept: concept.to_owned(),
        context_ref: String::new(),
        period,
        unit_code,
        dimensions,
        is_nil,
        value,
        decimals,
        place,
    })
}

fn parse_csv_filing(text: &str, layout: &CsvLayout) -> Result<ParsedFiling, ReportError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let lines = Lines::new(text);
    let mut facts = Vec::new();
    let mut unreadable = Vec::new();
    // A table names no contexts: each period with its dimensions is one,
    // numbered in the order of the facts that first use it.
    let mut contexts: BTreeMap<(PeriodKey, Dimensions), String> = BTreeMap::new();
    for (at, fields) in table_rows(text, layout.delimiter)
        .into_iter()
        .skip(usize::from(layout.has_header))
    {
        let place = lines.place(at);
        let fields = fields.unwrap_or_default();
        if let Some(mut fact) = table_fact(&fields, layout, place) {
            let next = contexts.len() + 1;
            fact.context_ref = contexts
                .entry((fact.period.clone(), fact.dimensions.clone()))
                .or_insert_with(|| format!("csv_ctx_{next:06}"))
                .clone();
            facts.push(fact);
        } else {
            let concept = fields
                .get(layout.concept_col)
                .map_or("", |name| name.trim());
            unreadable.push((concept.to_owned(), place));
        }
    }
    Ok(ParsedFiling {
        format: FilingFormatKind::CsvDeclared,
        conflicting_repeats: contradictions(&facts)?,
        facts,
        unreadable,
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
            Some(read_str(&mut r, MAX_STR, "rule.unit.val")?)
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
            Some(read_str(&mut r, MAX_STR, "fact.unit.val")?)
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
        let filing_text = std::str::from_utf8(raw_filing)
            .map_err(|_| failed("filing_bytes_replay", "filing bytes are not UTF-8"))?;
        let parsed = match format {
            FilingFormatKind::Xbrl21Instance | FilingFormatKind::InlineXbrl => {
                parse_xbrl_or_ixbrl(filing_text)?
            }
            FilingFormatKind::CsvDeclared => {
                let layout = csv_layout.as_ref().ok_or_else(|| {
                    failed(
                        "filing_bytes_replay",
                        "csv_declared filing requires csv_layout",
                    )
                })?;
                parse_csv_filing(filing_text, layout)?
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
        if parsed.unreadable.len() != claimed_unreadable.len() {
            return Err(failed(
                "filing_bytes_replay",
                format!(
                    "filing has {} unreadable fact(s), certificate claims {}",
                    parsed.unreadable.len(),
                    claimed_unreadable.len()
                ),
            ));
        }
        for ((concept, place), claimed) in parsed.unreadable.iter().zip(&claimed_unreadable) {
            if *concept != claimed.concept || *place != (claimed.line, claimed.column) {
                return Err(failed(
                    "filing_bytes_replay",
                    format!(
                        "filing has the unreadable fact `{concept}` at line {}, column {}; certificate names `{}` at line {}, column {}",
                        place.0, place.1, claimed.concept, claimed.line, claimed.column
                    ),
                ));
            }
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
            if pf.concept != cf.concept
                || pf.context_ref != cf.context_ref
                || cf.period.as_ref() != Some(&pf.period)
                || pf.unit_code != cf.unit_code
                || pf.dimensions != cf.dimensions
                || pf.is_nil != cf.is_nil
                || pf.decimals != cf.decimals
                || pf.value != cf.filed_value
                || pf.place != (cf.line, cf.column)
            {
                return Err(failed(
                    "filing_bytes_replay",
                    format!(
                        "fact #{idx} (`{}`) in certificate disagrees with the fact `{}` at line {}, column {} of the filing",
                        cf.concept, pf.concept, pf.place.0, pf.place.1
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

#[cfg(test)]
mod tests {
    use super::*;

    fn exact(mantissa: i128, scale: u8) -> ExactDecimal {
        ExactDecimal { mantissa, scale }
    }

    #[test]
    fn a_number_is_read_in_the_format_its_fact_names() {
        for (text, scale, sign, format, expected) in [
            ("1,250.50", 0, None, None, Some((125_050, 2))),
            (" 1 250.5 ", 3, None, None, Some((1_250_500, 0))),
            ("(12)", 6, None, None, Some((-12_000_000, 0))),
            ("(12)", 0, Some("-"), None, Some((12, 0))),
            ("5", -2, None, None, Some((5, 2))),
            ("0.00", 3, Some("-"), None, Some((0, 0))),
            (
                "1.250",
                0,
                None,
                Some("ixt:num-dot-decimal"),
                Some((1_250, 3)),
            ),
            (
                "1.250",
                0,
                None,
                Some("ixt:num-comma-decimal"),
                Some((1_250, 0)),
            ),
            (
                "1.250,5",
                0,
                None,
                Some("ixt:numdotcomma"),
                Some((12_505, 1)),
            ),
            ("no debt", 6, None, Some("ixt:fixed-zero"), Some((0, 0))),
            ("\u{2014}", 3, None, Some("ixt:numdash"), Some((0, 0))),
            (
                "Twenty-five",
                0,
                None,
                Some("ixt-sec:numwordsen"),
                Some((25, 0)),
            ),
            (
                "twelve hundred",
                3,
                None,
                Some("ixt-sec:numwordsen"),
                Some((1_200_000, 0)),
            ),
            (
                "two million three hundred thousand and six",
                0,
                Some("-"),
                Some("ixt-sec:numwordsen"),
                Some((-2_300_006, 0)),
            ),
            ("None", 0, None, Some("ixt-sec:numwordsen"), Some((0, 0))),
            // A dash is a zero only where the format says so.
            ("\u{2014}", 0, None, None, None),
            ("5", 0, None, Some("ixt:numdash"), None),
            ("1.2.3", 0, None, None, None),
            ("12 USD", 0, None, None, None),
            ("", 0, None, None, None),
            ("5", 0, Some("+"), None, None),
            ("5", 0, None, Some("ixt:num-wan"), None),
            ("1", 0, None, Some("ixt-sec:numwordsen"), None),
            ("five five", 0, None, Some("ixt-sec:numwordsen"), None),
            ("twenty ten", 0, None, Some("ixt-sec:numwordsen"), None),
            ("hundred", 0, None, Some("ixt-sec:numwordsen"), None),
            (
                "one thousand two million",
                0,
                None,
                Some("ixt-sec:numwordsen"),
                None,
            ),
            // One digit more than an i128 holds, and one place more than 30.
            (
                "1000000000000000000000000000000000000000",
                0,
                None,
                None,
                None,
            ),
            ("0.0000000000000000000000000000001", 0, None, None, None),
        ] {
            let expected = expected.map(|(mantissa, places)| exact(mantissa, places));
            let read = read_number(text, scale, sign, format);
            assert_eq!(read, expected, "{text:?} as {format:?}");
        }
    }

    #[test]
    fn a_repeat_conflicts_only_when_no_exact_number_explains_both() {
        let conflicts = |stated: &[(i128, Decimals)]| {
            let facts: Vec<ParsedFact> = stated
                .iter()
                .map(|&(number, decimals)| ParsedFact {
                    concept: "a:Debt".into(),
                    context_ref: "now".into(),
                    period: PeriodKey::Forever,
                    unit_code: Some("USD".into()),
                    dimensions: Vec::new(),
                    is_nil: false,
                    value: Some(exact(number, 0)),
                    decimals: Some(decimals),
                    place: (1, 1),
                })
                .collect();
            let found = contradictions(&facts).unwrap();
            found
                .iter()
                .map(|pair| (pair.first.mantissa, pair.second.mantissa))
                .collect::<Vec<_>>()
        };
        let to = Decimals::Finite;
        // Thousands in the table, hundreds of thousands in the text.
        assert!(conflicts(&[(169_674_000, to(-3)), (169_700_000, to(-5))]).is_empty());
        // The same rounding cannot give two numbers.
        let same_place = [(169_674_000, to(-3)), (169_675_000, to(-3))];
        assert_eq!(conflicts(&same_place), [(169_674_000, 169_675_000)]);
        // The ends of a rounding belong to it.
        assert!(conflicts(&[(150, Decimals::Inf), (200, to(-2))]).is_empty());
        let below = [(149, Decimals::Inf), (200, to(-2))];
        assert_eq!(conflicts(&below), [(149, 200)]);
        // 172 agrees with the first number but not with the second.
        let three = [(170, to(-1)), (174, to(0)), (172, Decimals::Inf)];
        assert_eq!(conflicts(&three), [(174, 172)]);
    }

    #[test]
    fn facts_inside_facts_are_read_in_the_order_in_which_they_end() {
        let filing = r#"<html xmlns:i="http://www.xbrl.org/2013/inlineXBRL"><body title="a > b">
<i:nonNumeric name="a:Note" contextRef="now">We owe
<b><i:nonFraction name="a:Debt" contextRef=" now " unitRef="usd" decimals="-3" scale="3" format="ixt:num-comma-decimal">1.250<i:exclude> (1)</i:exclude></i:nonFraction></b>,
<i:nonFraction name="a:Total" contextRef="now" unitRef="usd" decimals="0"><i:nonFraction name="a:Part" contextRef="now" unitRef="usd" decimals="0">7</i:nonFraction>,500</i:nonFraction>
</i:nonNumeric>
<i:nonFraction name="a:Fees" contextRef="now" unitRef="usd" decimals="0" format="ixt:fixed-zero">none</i:nonFraction>
<i:nonFraction name="a:Odd" contextRef="now" unitRef="usd" decimals="0" format="ixt:num-wan">5</i:nonFraction>
<i:fraction name="a:Share" contextRef="now" unitRef="usd"><i:numerator>1</i:numerator><i:denominator>3</i:denominator></i:fraction>
<!-- <i:nonFraction name="a:Hidden" contextRef="now" unitRef="usd" decimals="0">1</i:nonFraction> -->
<i:nonFraction name="a:Open" contextRef="now" unitRef="usd" decimals="0">3
<i:header><i:resources><x:context id="now"><x:period><x:instant>2026-12-31</x:instant></x:period></x:context>
<x:unit id="usd"><x:measure>iso4217:USD</x:measure></x:unit></i:resources></i:header>
</body></html>"#;
        let parsed = parse_xbrl_or_ixbrl(filing).unwrap();
        assert_eq!(parsed.format, FilingFormatKind::InlineXbrl);
        let read: Vec<_> = parsed
            .facts
            .iter()
            .map(|fact| (fact.concept.as_str(), fact.value, fact.place))
            .collect();
        assert_eq!(
            read,
            [
                ("a:Debt", Some(exact(1_250_000, 0)), (3, 4)),
                ("a:Part", Some(exact(7, 0)), (4, 75)),
                ("a:Total", Some(exact(7_500, 0)), (4, 1)),
                ("a:Note", None, (2, 1)),
                ("a:Fees", Some(exact(0, 0)), (6, 1)),
            ]
        );
        assert_eq!(parsed.facts[0].unit_code.as_deref(), Some("USD"));
        assert_eq!(
            parsed.facts[0].period,
            PeriodKey::Instant("2026-12-31".into())
        );
        let unreadable = [("a:Odd", 7), ("a:Share", 8), ("a:Open", 10)];
        assert_eq!(
            parsed.unreadable,
            unreadable.map(|(concept, line)| (concept.to_owned(), (line, 1)))
        );
        // Seventeen facts open at once are refused as a whole.
        let deep = r#"<i:nonNumeric name="a:Note" contextRef="now">"#.repeat(17);
        let deep = filing.replace("We owe", &deep);
        assert!(parse_xbrl_or_ixbrl(&deep).is_err());
    }

    #[test]
    fn a_table_row_is_a_fact_or_is_named_unreadable() {
        let layout = CsvLayout {
            delimiter: ';',
            has_header: true,
            concept_col: 0,
            period_col: 1,
            unit_col: Some(2),
            value_col: 3,
            decimals_col: Some(4),
            scale_col: None,
            sign_col: None,
            dimension_cols: Vec::new(),
        };
        let table = "\u{feff}\n\
            concept;when;unit;amount;decimals\r\n\
            \"a:Cash\";2026-12-31;USD;1,250.50;2\r\n\
            \"a:No\nte\"x;2026-12-31;USD;1;0\r\n\
            \"a:\"\"Q\"\"\";2026-01-01..2026-12-31;;nil;\r\n\
            a:Late;2026-02-30;USD;1;0\r\n\
            a:Short;2026-12-31;USD\r\n\
            a:Cash;2026-12-31;EUR;(7);INF";
        let parsed = parse_csv_filing(table, &layout).unwrap();
        let read: Vec<_> = parsed
            .facts
            .iter()
            .map(|fact| {
                let place = (fact.context_ref.as_str(), fact.place);
                (fact.concept.as_str(), fact.value, place)
            })
            .collect();
        assert_eq!(
            read,
            [
                (
                    "a:Cash",
                    Some(exact(125_050, 2)),
                    ("csv_ctx_000001", (3, 1))
                ),
                ("a:\"Q\"", None, ("csv_ctx_000002", (6, 1))),
                ("a:Cash", Some(exact(-7, 0)), ("csv_ctx_000001", (9, 1))),
            ]
        );
        assert!(parsed.facts[1].is_nil);
        let unreadable = [("", 4), ("a:Late", 7), ("a:Short", 8)];
        assert_eq!(
            parsed.unreadable,
            unreadable.map(|(concept, line)| (concept.to_owned(), (line, 1)))
        );
    }
}
