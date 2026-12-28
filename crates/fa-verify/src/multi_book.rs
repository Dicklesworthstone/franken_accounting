//! Pure-`std` offline verification of translated multi-book consolidation runs,
//! Čech cocycle / CTA conservation, rate-document OID bindings, and exact
//! rational ownership-and-NCI partitions (`fa-r8zg.2`, `allowlist = []`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::blake3::hash_parts;
use crate::codec::{DecodeError, Reader};
use crate::report::GroupCoordinate;

mod plan;
mod sources;

pub const TRANSLATED_MULTI_BOOK_FORMAT: &[u8] = b"fa:translated-multi-book-consolidation:v1";
pub const INTERCOMPANY_CARRY_FORMAT: &[u8] = b"fa:intercompany-translation-carry:v1";

const MAX_MEMBERS: usize = 4_096;
const MAX_LINES: usize = 131_072;
const MAX_GROUP_BYTES: usize = 64 * 1024 * 1024;
const MAX_CARRIES: usize = 65_536;
const MAX_TEXT: usize = 256;
const GROUP_FORMAT: &[u8] = b"fa:multi-book-consolidation-run:v1";
const FINANCIAL_FORMAT: &[u8] = b"fa:consolidation-run:v1";
const TRANSLATION_CERTIFICATE_DOMAIN: &[u8] = b"fa:fx-translation-cert:v1";
/// The run digest `fa consolidate` prints for member books (`run_digest`),
/// which a month's group certificate binds (fa-txeu).
const GROUP_RUN_DOMAIN: &[u8] = b"fa:native-multi-book-consolidation:v1";
/// Statement suffix naming lines that carry a counterparty's recorded
/// amount (`fa-zx30`); the certificate hashes the same bytes last.
const RECORDED_LINES: &[u8] = b"fa:fx-translation-transaction-amounts:v1";

/// Structured offline verification failure with diagnostic coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiBookVerifyError {
    pub predicate: &'static str,
    pub message: String,
    pub coordinates: Box<MultiBookFailureCoordinates>,
}

/// Observed values from the failed check. None means the coordinate was
/// unavailable or unrelated, never a placeholder identity or a zero amount.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiBookFailureCoordinates {
    pub member_id: Option<[u8; 16]>,
    pub pair_id: Option<String>,
    pub rate_oid: Option<[u8; 32]>,
    pub expected_cta_mantissa: Option<i128>,
    pub observed_cta_mantissa: Option<i128>,
    pub input_digest: Option<[u8; 32]>,
    pub run_digest: Option<[u8; 32]>,
}

impl MultiBookVerifyError {
    fn member(mut self, id: [u8; 16]) -> Self {
        self.coordinates.member_id = Some(id);
        self
    }

    fn pair(mut self, key: &str) -> Self {
        self.coordinates.pair_id = Some(key.to_owned());
        self
    }
}

impl fmt::Display for MultiBookVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.message)
    }
}

impl core::error::Error for MultiBookVerifyError {}

impl From<DecodeError> for MultiBookVerifyError {
    fn from(err: DecodeError) -> Self {
        fail("multi_book_decode", err.to_string())
    }
}

fn fail(predicate: &'static str, message: impl Into<String>) -> MultiBookVerifyError {
    MultiBookVerifyError {
        predicate,
        message: message.into(),
        coordinates: Box::default(),
    }
}

fn add(a: i128, b: i128, what: &'static str) -> Result<i128, MultiBookVerifyError> {
    a.checked_add(b)
        .ok_or_else(|| fail("multi_book_arithmetic", format!("{what} overflow")))
}

fn sub(a: i128, b: i128, what: &'static str) -> Result<i128, MultiBookVerifyError> {
    a.checked_sub(b)
        .ok_or_else(|| fail("multi_book_arithmetic", format!("{what} overflow")))
}

/// The optional statement suffix marking lines that carry a counterparty's
/// recorded amount: line index (ascending) and that pair's evidence digest.
fn recorded_lines(
    r: &mut Reader<'_>,
    rest: &[u8],
    line_count: usize,
) -> Result<BTreeMap<usize, [u8; 32]>, MultiBookVerifyError> {
    let mut marked = BTreeMap::new();
    if !rest.starts_with(RECORDED_LINES) {
        return Ok(marked);
    }
    r.fixed::<{ RECORDED_LINES.len() }>("translated.recorded_lines")?;
    let count = r.count(line_count, 40, "translated.recorded_lines.count")?;
    if count == 0 {
        return Err(fail("multi_book_decode", "empty recorded line list"));
    }
    for _ in 0..count {
        let index = r.u64("translated.recorded_line.index")?;
        let evidence = r.fixed::<32>("translated.recorded_line.evidence")?;
        let index = usize::try_from(index)
            .ok()
            .filter(|index| {
                *index < line_count
                    && marked
                        .last_key_value()
                        .is_none_or(|(last, _)| *last < *index)
            })
            .ok_or_else(|| {
                fail(
                    "multi_book_decode",
                    "recorded line index out of range or order",
                )
            })?;
        marked.insert(index, evidence);
    }
    Ok(marked)
}

fn hex16(bytes: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Independent caller expectation pinning digests, rate document commitments,
/// and exact subsidiary ownership partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiBookCocycleExpectation {
    pub expected_run_digest: Option<[u8; 32]>,
    pub expected_source_input_digest: Option<[u8; 32]>,
    pub expected_translation_plan_digest: Option<[u8; 32]>,
    /// Allowed rate document commits per `(entity_id, rate_purpose_tag)`.
    /// When present for a key, every translated line for that entity and rate
    /// purpose MUST carry one of the registered rate commits.
    pub allowed_rate_commits: BTreeMap<([u8; 16], u8), BTreeSet<[u8; 32]>>,
    /// Declared controlling ownership basis points per subsidiary entity.
    /// Verified as an exact partition (`1 <= w_k <= 10_000`, `sum(w_k) <= 10_000`,
    /// `NCI = 10_000 - sum(w_k)`).
    pub ownership_bps_by_subsidiary: BTreeMap<[u8; 16], Vec<u16>>,
}

/// Verified per-member translation & Čech cocycle summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMemberCocycle {
    pub entity_id: [u8; 16],
    pub period: String,
    pub functional_unit: u32,
    pub reporting_unit: u32,
    pub line_count: usize,
    pub rate_pinned_line_count: usize,
    /// Lines carrying a counterparty's recorded amount (`fa-zx30`). With a
    /// plan they are checked against it instead of repriced.
    pub recorded_line_count: usize,
    /// V1 omits an unused closing or average rate. In that case the certificate
    /// can be recomputed only if the caller supplies the missing commitment.
    pub translation_certificate_checked: bool,
    pub total_assets_reporting: i128,
    pub total_liabilities_reporting: i128,
    /// The reporting retained earnings and cumulative CTA the period opened
    /// with: the preceding period's translation carried them, or zero at
    /// translation inception.
    pub prior_retained_earnings_reporting: i128,
    pub prior_cumulative_cta_credit: i128,
    pub ending_retained_earnings_reporting: i128,
    pub delta_cta_credit: i128,
    pub ending_cumulative_cta_credit: i128,
}

/// A group elimination as the run records it, in the reporting unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedElimination {
    pub code: String,
    pub description: String,
    pub legs: Vec<VerifiedEliminationLeg>,
}

/// One leg of an elimination: a member's account, debited or credited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedEliminationLeg {
    pub entity_id: [u8; 16],
    pub account_id: u128,
    pub debits: i128,
    pub credits: i128,
}

/// Verified intercompany carry record carried in a translated multi-book run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIntercompanyCarry {
    pub entity_id: [u8; 16],
    pub pair_key: String,
    pub account_id: u128,
    pub counterparty_entity: [u8; 16],
    pub functional_net: i128,
    pub reporting_net: i128,
}

/// Complete offline verification report for a translated multi-book run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTranslatedMultiBook {
    /// Every line was repriced from the disclosed plan. Its authenticity
    /// still depends on an independent run or plan commitment.
    pub plan_checked: bool,
    /// The verifier recomputed the group eliminations, monetary NCI,
    /// reconciliation and statement bytes from the disclosed member folds
    /// and direct stakes. The original journals are not present.
    pub sources_checked: bool,
    pub run_digest: [u8; 32],
    /// The group run digest recomputed over this run, when the file carries
    /// its other commitments (`fa consolidate --include-group`). Equal to a
    /// month group certificate's run digest, it shows that the certificate's
    /// run consolidated exactly this translated run. Those commitments are
    /// hashed as given, not checked against the run.
    pub group_run_digest: Option<[u8; 32]>,
    pub source_input_digest: [u8; 32],
    pub translation_plan_digest: [u8; 32],
    pub group_bytes_digest: [u8; 32],
    pub group_member_count: usize,
    /// The group's period and reporting unit.
    pub period: String,
    pub reporting_unit: u32,
    pub consolidated_total_equity: i128,
    pub non_controlling_interest_equity: i128,
    /// Each line of the group income statement, by code in statement order,
    /// as its formulas reconciled.
    pub income: Vec<(&'static str, i128)>,
    /// The income statement eliminations, each balanced, in run order. The
    /// minority's share of the income is among them.
    pub income_eliminations: Vec<VerifiedElimination>,
    pub members: Vec<VerifiedMemberCocycle>,
    pub intercompany_carries: Vec<VerifiedIntercompanyCarry>,
    pub ownership_nci_bps: BTreeMap<[u8; 16], u16>,
}

/// Verify exact rational ownership + NCI partition (`sum(w_k) + NCI == 10000/10000`)
/// using pure-`std` integer arithmetic with zero floats.
pub fn verify_ownership_partition_bps(
    ownership_bps_by_subsidiary: &BTreeMap<[u8; 16], Vec<u16>>,
) -> Result<BTreeMap<[u8; 16], u16>, MultiBookVerifyError> {
    let mut nci_by_sub = BTreeMap::new();
    for (&sub, shares) in ownership_bps_by_subsidiary {
        if shares.is_empty() {
            return Err(
                fail("multi_book_ownership_partition", "missing ownership shares").member(sub),
            );
        }
        let mut sum: u32 = 0;
        for &bps in shares {
            if bps == 0 || bps > 10_000 {
                return Err(fail(
                    "multi_book_ownership_partition",
                    format!(
                        "member_id={} ownership share {} bps outside 1..=10000",
                        hex16(&sub),
                        bps
                    ),
                )
                .member(sub));
            }
            sum = sum
                .checked_add(u32::from(bps))
                .ok_or_else(|| fail("multi_book_arithmetic", "ownership bps sum overflow"))?;
            if sum > 10_000 {
                return Err(fail(
                    "multi_book_ownership_partition",
                    format!(
                        "member_id={} controlling ownership sum {} bps exceeds 10000",
                        hex16(&sub),
                        sum
                    ),
                )
                .member(sub));
            }
        }
        let controlling = u16::try_from(sum)
            .map_err(|_| fail("multi_book_ownership_partition", "controlling bps overflow"))?;
        let nci = 10_000u16
            .checked_sub(controlling)
            .ok_or_else(|| fail("multi_book_ownership_partition", "negative NCI complement"))?;
        nci_by_sub.insert(sub, nci);
    }
    Ok(nci_by_sub)
}

fn domain_digest_one(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let len = u32::try_from(payload.len())
        .unwrap_or(u32::MAX)
        .to_le_bytes();
    hash_parts(domain, &[&len, payload])
}

/// `fa consolidate`'s run digest for member books: the translated run's
/// digest, then the specification, group and evidence digest the export
/// carries, each after its little-endian u32 length.
fn native_group_run_digest(run_digest: &[u8; 32], group: &plan::Group<'_>) -> [u8; 32] {
    fn len(part: &[u8]) -> [u8; 4] {
        u32::try_from(part.len()).unwrap_or(u32::MAX).to_le_bytes()
    }
    hash_parts(
        GROUP_RUN_DOMAIN,
        &[
            &len(run_digest),
            run_digest,
            &len(group.spec),
            group.spec,
            &len(group.group),
            group.group,
            &len(&group.evidence),
            &group.evidence,
        ],
    )
}

struct CheckedGroup {
    from: i32,
    entities: BTreeSet<[u8; 16]>,
    equity: i128,
    nci: i128,
    income: Vec<(&'static str, i128)>,
    income_eliminations: Vec<VerifiedElimination>,
}

fn group_error(message: impl Into<String>) -> MultiBookVerifyError {
    fail("multi_book_group", message)
}

struct StockPair<'a> {
    key: &'a str,
    kind: u8,
    // Debits minus credits in the member books, before elimination.
    endpoints: [([u8; 16], u128, i128); 2],
}

// A pair can have both current nominal stock and an opening carried on a
// different account. Authenticated Closing instead emits one split reversal.
// Keep the income interval separate so that it is never counted twice.
#[derive(Default)]
struct CarryReversals {
    stock: Vec<([u8; 16], u128, i128)>,
    income: Vec<([u8; 16], u128, i128)>,
}

impl CarryReversals {
    fn check(
        &self,
        carry: &VerifiedIntercompanyCarry,
        mapped: Option<u128>,
        accounts: &BTreeMap<u128, u8>,
    ) -> Result<(), MultiBookVerifyError> {
        let mismatch = |detail: &str| {
            group_error(format!("carry pair_id={} {detail}", carry.pair_key))
                .member(carry.entity_id)
                .pair(&carry.pair_key)
        };
        let Some(source) = mapped.filter(|id| matches!(accounts.get(id), Some(4 | 5))) else {
            return Err(mismatch("has no mapped revenue or expense account"));
        };
        let mut expected = 0;
        for (stock, rows) in [(true, &self.stock), (false, &self.income)] {
            for &(entity, account, reversed) in rows {
                if entity != carry.entity_id && entity != carry.counterparty_entity {
                    return Err(mismatch("changes the reciprocal entities"));
                }
                if entity == carry.entity_id {
                    if account != source && !(stock && accounts.get(&account) == Some(&3)) {
                        return Err(mismatch("changes the nominal or retained account"));
                    }
                    // With no stock reversal, a fully closed first period
                    // can have a current income reversal only. A zero amount
                    // in both populations emits neither entry.
                    if stock || self.stock.is_empty() {
                        expected = add(expected, reversed, "carry reversal total")?;
                    }
                }
            }
        }
        if expected != carry.reporting_net {
            return Err(mismatch(&format!(
                "expected reporting net {expected} from reversals, observed {}",
                carry.reporting_net
            )));
        }
        Ok(())
    }
}

fn check_eliminations(
    r: &mut Reader<'_>,
    entities: &BTreeSet<[u8; 16]>,
    unit: u32,
    stock: Option<&[StockPair<'_>]>,
    carries: &mut BTreeMap<&str, CarryReversals>,
) -> Result<Vec<VerifiedElimination>, MultiBookVerifyError> {
    let count = r.count(MAX_LINES, 16, "eliminations")?;
    let suffix = format!("-U{unit}");
    if let Some(missing) = stock.and_then(|pairs| pairs.get(count)) {
        return Err(group_error("missing declared stock eliminations").pair(missing.key));
    }
    let mut eliminations = Vec::with_capacity(count);
    for index in 0..count {
        let code = core::str::from_utf8(r.bytes(MAX_TEXT, "elimination.code")?)
            .map_err(|_| group_error("invalid elimination code"))?;
        let description = core::str::from_utf8(r.bytes(1024, "elimination.description")?)
            .map_err(|_| group_error("invalid elimination description"))?;
        if r.u32("elimination.unit")? != unit {
            return Err(group_error(format!("wrong reporting unit for {code}")));
        }
        let mut debits = 0;
        let mut credits = 0;
        let legs = r.count(1_000_000, 68, "elimination.legs")?;
        // V1 puts declared reversals first, in pair-key order. Income has
        // its own interval. It may reverse a pair with zero cumulative stock.
        let pair = stock.and_then(|pairs| pairs.get(index));
        if let Some(pair) = pair {
            if legs != 2 || code != format!("ELIM-IC-DECLARED-{}-U{unit}", pair.key) {
                return Err(group_error(format!(
                    "missing stock reversal for pair_id={}",
                    pair.key
                ))
                .pair(pair.key));
            }
        } else if stock.is_some() && code.starts_with("ELIM-IC-DECLARED-") {
            return Err(group_error(format!("unexpected stock reversal {code}")));
        }
        let key = code
            .strip_prefix("ELIM-IC-DECLARED-")
            .or_else(|| {
                stock.and_then(|_| {
                    code.strip_prefix("ELIM-IC-OPENING-")
                        .or_else(|| code.strip_prefix("ELIM-IC-STOCK-"))
                })
            })
            .and_then(|rest| rest.strip_suffix(&suffix));
        let mut rows = key.and_then(|key| carries.get_mut(key)).map(|pair| {
            if stock.is_some() {
                &mut pair.stock
            } else {
                &mut pair.income
            }
        });
        let mut mismatch = false;
        let mut recorded = Vec::with_capacity(legs);
        for position in 0..legs {
            let entity = r.fixed::<16>("leg.entity")?;
            let account = r.u128("leg.account")?;
            let leg_unit = r.u32("leg.unit")?;
            let debit = r.i128("leg.debits")?;
            let credit = r.i128("leg.credits")?;
            recorded.push(VerifiedEliminationLeg {
                entity_id: entity,
                account_id: account,
                debits: debit,
                credits: credit,
            });
            if !entities.contains(&entity)
                || leg_unit != unit
                || debit < 0
                || credit < 0
                || (debit != 0 && credit != 0)
            {
                let err = group_error(format!("invalid elimination leg for {code}")).member(entity);
                return Err(if let Some(pair) = pair {
                    err.pair(pair.key)
                } else {
                    err
                });
            }
            debits = add(debits, debit, "elimination debits")?;
            credits = add(credits, credit, "elimination credits")?;
            let reversed = sub(credit, debit, "reversing leg")?;
            if let Some(rows) = rows.as_mut() {
                // At most two nominal and two retained legs per pair.
                if rows.len() >= if stock.is_some() { 4 } else { 2 } {
                    return Err(group_error(format!("too many carry legs for {code}")));
                }
                rows.push((entity, account, reversed));
            }
            if let Some(pair) = pair {
                mismatch |= pair.endpoints[position] != (entity, account, reversed);
            }
        }
        if debits != credits {
            let err = group_error(format!(
                "unbalanced elimination {code}: debits={debits} credits={credits}"
            ));
            return Err(if let Some(pair) = pair {
                err.pair(pair.key)
            } else {
                err
            });
        }
        if let Some(pair) = pair
            && mismatch
        {
            return Err(
                group_error(format!("stock reversal differs from pair_id={}", pair.key))
                    .pair(pair.key),
            );
        }
        eliminations.push(VerifiedElimination {
            code: code.to_owned(),
            description: description.to_owned(),
            legs: recorded,
        });
    }
    Ok(eliminations)
}

/// V1 embeds member bindings, reciprocal nets, eliminations and statements.
/// It does not embed the original journal, ownership graph or rate documents.
fn check_group(
    bytes: &[u8],
    period: &[u8],
    through: i32,
    unit: u32,
    carries: &[VerifiedIntercompanyCarry],
    sources: Option<&sources::Sources<'_>>,
) -> Result<CheckedGroup, MultiBookVerifyError> {
    // Only keep the source mappings used by the extension, even on a very
    // large chart. Several pairs may share one nominal account.
    let mut targets = BTreeMap::new();
    let mut reversals = BTreeMap::new();
    for carry in carries {
        targets.insert((carry.entity_id, carry.account_id), None);
        reversals.entry(carry.pair_key.as_str()).or_default();
    }
    let mut outer = Reader::new(bytes);
    if outer.fixed::<{ GROUP_FORMAT.len() }>("group.magic")? != GROUP_FORMAT {
        return Err(group_error("unexpected group format"));
    }
    let _input_digest = outer.fixed::<32>("group.input_digest")?;
    let mut entities = BTreeSet::new();
    let mut previous_book = [0; 16];
    let mut from = None;
    let mut books = BTreeSet::new();
    for _ in 0..outer.count(1024, 112, "group.members")? {
        let entity = outer.fixed::<16>("member.entity")?;
        let start_snapshot = bytes.len() - outer.remaining();
        let book = outer.fixed::<16>("member.book")?;
        let _branch = outer.fixed::<16>("member.branch")?;
        let known_at = outer.u64("member.known_at")?;
        let local_period = core::str::from_utf8(outer.bytes(32, "member.period")?)
            .map_err(|_| group_error("invalid local period"))?;
        let start = outer.i32("member.from")?;
        let end = outer.i32("member.through")?;
        let digest = outer.fixed::<32>("member.source_digest")?;
        let snapshot = &bytes[start_snapshot..bytes.len() - outer.remaining()];
        let version = outer.u64("member.mapping_version")?;
        if entity == [0; 16]
            || !entities.insert(entity)
            || book <= previous_book
            || known_at == 0
            || local_period.trim().is_empty()
            || digest == [0; 32]
            || version == 0
            || start > end
            || end != through
            || from.replace(start).is_some_and(|day| day != start)
        {
            return Err(group_error(format!(
                "invalid member snapshot for member_id={}",
                hex16(&entity)
            ))
            .member(entity));
        }
        previous_book = book;
        books.insert(book);
        let mut previous = None;
        let count = outer.count(1_000_000, 32, "member.mapping")?;
        let original = sources
            .map(|s| s.mapping(entity, snapshot, version, count))
            .transpose()?;
        for _ in 0..count {
            let source = outer.u128("mapping.source")?;
            let target = outer.u128("mapping.target")?;
            if original.is_some_and(|map| map.get(&source) != Some(&target)) {
                return Err(fail(
                    "multi_book_sources",
                    "group mapping differs from source chart",
                )
                .member(entity));
            }
            if let Some(slot) = targets.get_mut(&(entity, source)) {
                *slot = Some(target);
            }
            if previous.replace(source).is_some_and(|last| last >= source) {
                return Err(group_error("unordered or duplicate source-account mapping"));
            }
        }
    }
    let financials = outer.bytes(MAX_GROUP_BYTES, "group.financials")?;
    let mut r = Reader::new(financials);
    outer.finish("group run")?;
    if r.fixed::<{ FINANCIAL_FORMAT.len() }>("financials.magic")? != FINANCIAL_FORMAT {
        return Err(group_error("unexpected consolidation format"));
    }
    let coordinate = GroupCoordinate {
        book: r.fixed::<16>("financials.book")?,
        branch: r.fixed::<16>("financials.branch")?,
        known_at: r.u64("financials.known_at")?,
        period,
        from: from.ok_or_else(|| group_error("empty group"))?,
        through,
        unit,
    };
    if let Some(sources) = sources {
        sources.check_group(&coordinate, entities.len())?;
    }
    if coordinate.book == [0; 16]
        || books.contains(&coordinate.book)
        || coordinate.known_at == 0
        || r.bytes(32, "financials.period")? != period
    {
        return Err(group_error(
            "inconsistent consolidation book, sequence or period",
        ));
    }
    let mut pairs = Vec::<StockPair<'_>>::new();
    for _ in 0..r.count(4096, 106, "financials.pairs")? {
        let key = core::str::from_utf8(r.bytes(64, "pair.key")?)
            .map_err(|_| group_error("invalid pair key"))?;
        let kind = r.u8("pair.kind")?;
        let pair_unit = r.u32("pair.unit")?;
        let a = r.fixed::<16>("pair.entity_a")?;
        let account_a = r.u128("pair.account_a")?;
        let net_a = r.i128("pair.net_a")?;
        let b = r.fixed::<16>("pair.entity_b")?;
        let account_b = r.u128("pair.account_b")?;
        let net_b = r.i128("pair.net_b")?;
        if !matches!(kind, 1 | 2)
            || key.trim().is_empty()
            || pairs.last().is_some_and(|last| last.key >= key)
            || pair_unit != unit
            || a == b
            || account_a == account_b
            || net_a == 0
            || !entities.contains(&a)
            || !entities.contains(&b)
            || net_a.checked_add(net_b) != Some(0)
            || r.present("pair.difference")?
        {
            return Err(group_error(format!(
                "invalid reciprocal pair_id={key} left={net_a} right={net_b}"
            ))
            .pair(key));
        }
        pairs.push(StockPair {
            key,
            kind,
            endpoints: [(a, account_a, net_a), (b, account_b, net_b)],
        });
    }
    check_eliminations(&mut r, &entities, unit, Some(&pairs), &mut reversals)?;
    let income_eliminations = check_eliminations(&mut r, &entities, unit, None, &mut reversals)?;
    if r.u32("financials.equity_rows")? != 1 || r.u32("equity.unit")? != unit {
        return Err(group_error(
            "expected one equity reconciliation in the reporting currency",
        ));
    }
    let parent = r.i128("equity.parent")?;
    let subsidiaries = r.i128("equity.subsidiaries")?;
    let eliminations = r.i128("equity.eliminations")?;
    let nci = r.i128("equity.nci")?;
    let controlling = r.i128("equity.controlling")?;
    let equity = r.i128("equity.total")?;
    if add(
        add(parent, subsidiaries, "member equity")?,
        eliminations,
        "controlling equity",
    )? != controlling
        || add(controlling, nci, "total equity")? != equity
    {
        return Err(group_error(
            "member equity, eliminations, controlling equity and NCI do not reconcile",
        ));
    }
    let (accounts, income) = coordinate
        .check_statements(
            r.bytes(MAX_GROUP_BYTES, "financials.balance")?,
            r.bytes(MAX_GROUP_BYTES, "financials.income")?,
            equity,
        )
        .map_err(|err| group_error(err.to_string()))?;
    r.finish("group financials")?;
    for pair in pairs {
        let kinds = pair.endpoints.map(|(_, id, _)| accounts.get(&id).copied());
        if !matches!(
            (pair.kind, kinds),
            (1, [Some(1), Some(2)] | [Some(2), Some(1)])
                | (2, [Some(4), Some(5)] | [Some(5), Some(4)])
        ) {
            return Err(group_error(format!(
                "pair_id={} does not match reciprocal group accounts",
                pair.key
            ))
            .pair(pair.key));
        }
    }
    for carry in carries {
        if !entities.contains(&carry.counterparty_entity) {
            return Err(group_error("carry names a counterparty outside the group")
                .member(carry.entity_id)
                .pair(&carry.pair_key));
        }
        reversals[carry.pair_key.as_str()].check(
            carry,
            targets[&(carry.entity_id, carry.account_id)],
            &accounts,
        )?;
    }
    if let Some(sources) = sources {
        sources.check_financials(financials, nci, carries)?;
    }
    Ok(CheckedGroup {
        from: coordinate.from,
        entities,
        equity,
        nci,
        income,
        income_eliminations,
    })
}

/// Check a bare run or a run packaged with its canonical translation plan.
/// Pins always refer to the inner run, never the transport wrapper.
pub fn verify_translated_multi_book_cocycle(
    bytes: &[u8],
    expectation: &MultiBookCocycleExpectation,
) -> Result<VerifiedTranslatedMultiBook, MultiBookVerifyError> {
    let evidence = plan::unpack(bytes)?;
    let bytes = evidence.run;
    let run_digest = domain_digest_one(TRANSLATED_MULTI_BOOK_FORMAT, bytes);
    let mut member = None;
    let mut rate = None;
    verify_run(evidence, expectation, run_digest, &mut member, &mut rate).map_err(|mut err| {
        let at = &mut err.coordinates;
        at.run_digest = Some(run_digest);
        at.input_digest = bytes
            .strip_prefix(TRANSLATED_MULTI_BOOK_FORMAT)
            .and_then(|header| header.first_chunk::<32>())
            .copied();
        at.member_id = at.member_id.or(member);
        at.rate_oid = at.rate_oid.or(rate);
        err
    })
}

fn verify_run(
    evidence: plan::Evidence<'_>,
    expectation: &MultiBookCocycleExpectation,
    run_digest: [u8; 32],
    member: &mut Option<[u8; 16]>,
    rate: &mut Option<[u8; 32]>,
) -> Result<VerifiedTranslatedMultiBook, MultiBookVerifyError> {
    let bytes = evidence.run;
    let group_run_digest = evidence
        .group
        .as_ref()
        .map(|group| native_group_run_digest(&run_digest, group));
    if let Some(expected) = expectation.expected_run_digest
        && run_digest != expected
    {
        return Err(fail(
            "multi_book_run_digest",
            format!(
                "run_digest mismatch: expected={} observed={}",
                hex32(&expected),
                hex32(&run_digest)
            ),
        ));
    }

    let mut ownership_nci_bps =
        verify_ownership_partition_bps(&expectation.ownership_bps_by_subsidiary)?;

    let mut r = Reader::new(bytes);
    let prefix = r.fixed::<{ TRANSLATED_MULTI_BOOK_FORMAT.len() }>("translated.format")?;
    if prefix.as_slice() != TRANSLATED_MULTI_BOOK_FORMAT {
        return Err(fail(
            "multi_book_format",
            "unexpected translated multi-book wire header",
        ));
    }
    let source_input_digest = r.fixed::<32>("translated.source_input_digest")?;
    if let Some(expected) = expectation.expected_source_input_digest
        && source_input_digest != expected
    {
        return Err(fail(
            "multi_book_input_digest",
            format!(
                "input_digest mismatch: expected={} observed={} run_digest={}",
                hex32(&expected),
                hex32(&source_input_digest),
                hex32(&run_digest)
            ),
        ));
    }
    let translation_plan_digest = r.fixed::<32>("translated.translation_plan_digest")?;
    if let Some(expected) = expectation.expected_translation_plan_digest
        && translation_plan_digest != expected
    {
        return Err(fail(
            "multi_book_plan_digest",
            format!(
                "translation_plan_digest mismatch: expected={} observed={} run_digest={}",
                hex32(&expected),
                hex32(&translation_plan_digest),
                hex32(&run_digest)
            ),
        ));
    }

    let member_count = r.count(MAX_MEMBERS, 16, "translated.members")?;
    if member_count == 0 {
        return Err(fail("multi_book_members", "missing translated members"));
    }
    let mut plan = evidence
        .plan
        .map(|bytes| plan::Plan::decode(bytes, translation_plan_digest, member_count))
        .transpose()?;
    let mut sources = match (evidence.sources, plan.as_ref()) {
        (Some(body), Some(plan)) => {
            let data = sources::Sources::decode(body, source_input_digest, plan)?;
            for (id, shares) in &expectation.ownership_bps_by_subsidiary {
                if shares.len() != 1 || data.nci.get(id) != ownership_nci_bps.get(id) {
                    return Err(fail(
                        "multi_book_ownership_partition",
                        "expected direct stake differs from source ownership",
                    )
                    .member(*id));
                }
            }
            ownership_nci_bps.clone_from(&data.nci);
            Some(data)
        }
        (Some(_), None) => {
            return Err(fail(
                "multi_book_sources",
                "source evidence requires a plan",
            ));
        }
        (None, _) => None,
    };
    let mut members = Vec::with_capacity(member_count);
    let mut seen_members = BTreeSet::new();
    let mut coordinate = None;
    for _ in 0..member_count {
        let entity_id = r.fixed::<16>("translated.member.entity_id")?;
        *member = Some(entity_id);
        if entity_id == [0; 16] || seen_members.last().is_some_and(|last| *last > entity_id) {
            return Err(fail(
                "multi_book_members",
                "noncanonical translated member identity or order",
            ));
        }
        if !seen_members.insert(entity_id) {
            return Err(fail(
                "multi_book_duplicate_member",
                format!("duplicate translated member_id={}", hex16(&entity_id)),
            ));
        }
        let ending_re_functional_credit =
            r.i128("translated.member.ending_retained_earnings_functional_credit")?;
        let header_start = bytes.len() - r.remaining();
        let period_bytes = r.bytes(MAX_TEXT, "translated.statement.period")?;
        let period = core::str::from_utf8(period_bytes)
            .map_err(|_| fail("multi_book_decode", "non-UTF-8 statement period"))?
            .to_string();
        let period_end = r.i32("translated.statement.period_end")?;
        let functional_unit = r.u32("translated.statement.functional_unit")?;
        let reporting_unit = r.u32("translated.statement.reporting_unit")?;
        let current = (period_bytes, period_end, reporting_unit);
        if functional_unit == reporting_unit
            || period.trim().is_empty()
            || coordinate
                .replace(current)
                .is_some_and(|prior| prior != current)
        {
            return Err(fail(
                "multi_book_coordinate",
                format!(
                    "member_id={} invalid currency or inconsistent group period or reporting unit",
                    hex16(&entity_id)
                ),
            ));
        }
        let header = &bytes[header_start..bytes.len() - r.remaining()];
        let certificate = r.fixed::<32>("translated.statement.certificate_digest")?;

        let lines_start = bytes.len() - r.remaining();
        let line_count = r.count(MAX_LINES, 16, "translated.statement.lines")?;
        let mut assets = 0i128;
        let mut liabilities = 0i128;
        let mut contributed = 0i128;
        let mut revenue = 0i128;
        let mut expense = 0i128;
        let mut dividends = 0i128;
        let mut functional_equity = 0i128;
        let mut functional_debits = 0;
        let mut functional_credits = 0;
        let mut rate_pinned_line_count = 0;
        let mut rates = BTreeMap::new();
        // Plan checks wait for the statement suffix that marks recorded lines.
        let mut priced = Vec::new();
        let mut pricing = plan
            .as_mut()
            .map(|plan| {
                plan.members
                    .get_mut(&entity_id)
                    .ok_or_else(|| fail("multi_book_plan", "missing translated member in plan"))
            })
            .transpose()?;
        if let Some(pricing) = &pricing {
            // Even a quiet period has both Rate documents in the plan.
            for (purpose, commit) in pricing.rates(functional_unit, reporting_unit, period_end)? {
                if expectation
                    .allowed_rate_commits
                    .get(&(entity_id, purpose))
                    .is_some_and(|allowed| !allowed.contains(&commit))
                {
                    *rate = Some(commit);
                    return Err(fail(
                        "multi_book_rate_oid",
                        "plan Rate differs from supplied allowlist",
                    ));
                }
                rates.insert((purpose, None), commit);
            }
        }

        for _ in 0..line_count {
            let account = r.u128("translated.line.account")?;
            let kind_tag = r.u8("translated.line.kind")?;
            let date = r
                .present("translated.line.has_date")?
                .then(|| r.i32("translated.line.date"))
                .transpose()?;
            let side = r.u8("translated.line.side")?;
            let func_unit = r.u32("translated.line.functional_unit")?;
            let func_mantissa = r.i128("translated.line.functional_mantissa")?;
            let rep_unit = r.u32("translated.line.reporting_unit")?;
            let rep_mantissa = r.i128("translated.line.reporting_mantissa")?;
            let rate_commit = r.fixed::<32>("translated.line.rate_doc_commit")?;
            *rate = Some(rate_commit);
            let rate_purpose = r.u8("translated.line.rate_purpose")?;

            // The line kind determines the rate, never the supplied purpose
            // byte. A forged valid tag must not sidestep a caller's rate pin.
            let valid_rate = match (kind_tag, rate_purpose, date) {
                (1 | 2, 2, None) | (4 | 5, 3, None) => true,
                (3 | 6, 1, Some(day)) => day <= period_end,
                _ => false,
            };
            if !valid_rate {
                return Err(fail(
                    "multi_book_decode",
                    format!(
                        "member_id={} invalid rate_purpose {rate_purpose} or date {date:?} for line kind {kind_tag}",
                        hex16(&entity_id)
                    ),
                ));
            }
            if func_mantissa <= 0 || rep_mantissa < 0 {
                return Err(fail(
                    "multi_book_amount",
                    "line amounts must be magnitudes with a positive functional amount",
                ));
            }
            if rates
                .insert((rate_purpose, date), rate_commit)
                .is_some_and(|prior| prior != rate_commit)
            {
                return Err(fail(
                    "multi_book_rate_oid",
                    format!(
                        "member_id={} conflicting rate_oid={} for purpose {rate_purpose} on {date:?}",
                        hex16(&entity_id),
                        hex32(&rate_commit)
                    ),
                ));
            }

            if func_unit != functional_unit || rep_unit != reporting_unit {
                return Err(fail(
                    "multi_book_unit_mismatch",
                    format!(
                        "member_id={} line currency ({func_unit}->{rep_unit}) mismatches statement ({functional_unit}->{reporting_unit})",
                        hex16(&entity_id)
                    ),
                ));
            }
            if let Some(allowed) = expectation
                .allowed_rate_commits
                .get(&(entity_id, rate_purpose))
            {
                if !allowed.contains(&rate_commit) {
                    return Err(fail(
                        "multi_book_rate_oid",
                        format!(
                            "member_id={} rate_purpose={} rate_oid={} is not in the supplied allowlist",
                            hex16(&entity_id),
                            rate_purpose,
                            hex32(&rate_commit)
                        ),
                    ));
                }
                rate_pinned_line_count += 1;
            }
            if pricing.is_some() {
                priced.push(plan::Line {
                    account,
                    kind: kind_tag,
                    date,
                    credit: side == 1,
                    functional: func_mantissa,
                    reporting: rep_mantissa,
                    commit: rate_commit,
                });
            }

            // The only omitted functional trial-balance line is the opening
            // retained earnings credit. Its signed amount is debits - credits.
            if side == 0 {
                functional_debits = add(functional_debits, func_mantissa, "functional debits")?;
            } else {
                functional_credits = add(functional_credits, func_mantissa, "functional credits")?;
            }
            // Functional net assets less contributed capital equal the
            // member's ending earned equity, including prior-period carry.
            if matches!(kind_tag, 1..=3) {
                functional_equity = if side == 0 {
                    add(functional_equity, func_mantissa, "functional equity")?
                } else {
                    sub(functional_equity, func_mantissa, "functional equity")?
                };
            }
            match (kind_tag, side) {
                (1, 0) => assets = add(assets, rep_mantissa, "assets")?,
                (1, 1) => assets = sub(assets, rep_mantissa, "assets")?,
                (2, 1) => liabilities = add(liabilities, rep_mantissa, "liabilities")?,
                (2, 0) => liabilities = sub(liabilities, rep_mantissa, "liabilities")?,
                (3, 1) => contributed = add(contributed, rep_mantissa, "contributed")?,
                (3, 0) => contributed = sub(contributed, rep_mantissa, "contributed")?,
                (4, 1) => revenue = add(revenue, rep_mantissa, "revenue")?,
                (4, 0) => revenue = sub(revenue, rep_mantissa, "revenue")?,
                (5, 0) => expense = add(expense, rep_mantissa, "expense")?,
                (5, 1) => expense = sub(expense, rep_mantissa, "expense")?,
                (6, 0) => dividends = add(dividends, rep_mantissa, "dividends")?,
                (6, 1) => dividends = sub(dividends, rep_mantissa, "dividends")?,
                _ => {
                    return Err(fail(
                        "multi_book_decode",
                        format!(
                            "member_id={} invalid (kind_tag={kind_tag}, side={side})",
                            hex16(&entity_id)
                        ),
                    ));
                }
            }
            *rate = None;
        }
        let lines = &bytes[lines_start..bytes.len() - r.remaining()];
        let total_assets_reporting = r.i128("translated.total_assets")?;
        let total_liabilities_reporting = r.i128("translated.total_liabilities")?;
        let total_contributed_equity_reporting = r.i128("translated.total_contributed")?;
        let total_revenue_reporting = r.i128("translated.total_revenue")?;
        let total_expense_reporting = r.i128("translated.total_expense")?;
        let translated_net_income_reporting = r.i128("translated.net_income")?;
        let total_dividends_reporting = r.i128("translated.total_dividends")?;
        let carry_start = bytes.len() - r.remaining();
        let prior_retained_earnings_reporting = r.i128("translated.prior_re")?;
        let ending_retained_earnings_reporting = r.i128("translated.ending_re")?;
        let prior_cumulative_cta_credit = r.i128("translated.prior_cta")?;
        let opening_net_assets_retranslation = r.i128("translated.opening_retranslation")?;
        let period_net_income_spread = r.i128("translated.ni_spread")?;
        let equity_and_dividend_spread = r.i128("translated.equity_div_spread")?;
        let delta_cta_credit = r.i128("translated.delta_cta")?;
        let ending_cumulative_cta_credit = r.i128("translated.ending_cta")?;
        let carry_end = bytes.len() - r.remaining();
        let marked = recorded_lines(&mut r, &bytes[carry_end..], line_count)?;
        let marks = &bytes[carry_end..bytes.len() - r.remaining()];
        if let Some(pricing) = &mut pricing {
            for (index, line) in priced.iter().enumerate() {
                *rate = Some(line.commit);
                let evidence = marked.get(&index);
                pricing.check_line(line, evidence)?;
                if let Some(data) = &mut sources {
                    data.take_line(entity_id, pricing, line, evidence)?;
                }
            }
            *rate = None;
        }
        if let Some(data) = &sources {
            data.finish_lines(entity_id, functional_unit)?;
        }
        if functional_equity != ending_re_functional_credit {
            return Err(fail(
                "multi_book_functional_equity",
                format!(
                    "member_id={} expected_ending_re={functional_equity} observed={ending_re_functional_credit}",
                    hex16(&entity_id)
                ),
            ));
        }

        if assets != total_assets_reporting
            || liabilities != total_liabilities_reporting
            || contributed != total_contributed_equity_reporting
            || revenue != total_revenue_reporting
            || expense != total_expense_reporting
            || dividends != total_dividends_reporting
        {
            return Err(fail(
                "multi_book_footing",
                format!(
                    "member_id={} reporting line totals do not foot to statement totals",
                    hex16(&entity_id)
                ),
            ));
        }

        let expected_ni = sub(revenue, expense, "net_income")?;
        if expected_ni != translated_net_income_reporting {
            return Err(fail(
                "multi_book_net_income",
                format!(
                    "member_id={} expected_net_income={expected_ni} observed={translated_net_income_reporting}",
                    hex16(&entity_id)
                ),
            ));
        }
        let expected_re = sub(
            add(prior_retained_earnings_reporting, expected_ni, "re_plus_ni")?,
            dividends,
            "ending_re",
        )?;
        if expected_re != ending_retained_earnings_reporting {
            return Err(fail(
                "multi_book_retained_earnings",
                format!(
                    "member_id={} expected_ending_re={expected_re} observed={ending_retained_earnings_reporting}",
                    hex16(&entity_id)
                ),
            ));
        }

        let net_assets = sub(assets, liabilities, "net_assets")?;
        let non_cta_equity = add(contributed, expected_re, "non_cta_equity")?;
        let expected_cta = sub(net_assets, non_cta_equity, "expected_cta")?;
        if expected_cta != ending_cumulative_cta_credit {
            let mut err = fail(
                "multi_book_cocycle_cta",
                format!(
                    "member_id={} expected_cta_mantissa={expected_cta} observed_cta_mantissa={ending_cumulative_cta_credit} input_digest={} run_digest={}",
                    hex16(&entity_id),
                    hex32(&source_input_digest),
                    hex32(&run_digest)
                ),
            );
            err.coordinates.expected_cta_mantissa = Some(expected_cta);
            err.coordinates.observed_cta_mantissa = Some(ending_cumulative_cta_credit);
            return Err(err);
        }

        let expected_delta = sub(
            ending_cumulative_cta_credit,
            prior_cumulative_cta_credit,
            "delta_cta",
        )?;
        let decomposed = add(
            add(
                opening_net_assets_retranslation,
                period_net_income_spread,
                "cta_components",
            )?,
            equity_and_dividend_spread,
            "cta_components",
        )?;
        if delta_cta_credit != expected_delta || delta_cta_credit != decomposed {
            let observed = if expected_delta != delta_cta_credit {
                delta_cta_credit
            } else {
                decomposed
            };
            let mut err = fail(
                "multi_book_cocycle_decomposition",
                format!(
                    "member_id={} expected_cta_mantissa={expected_delta} observed_cta_mantissa={observed} delta={delta_cta_credit} decomposed={decomposed}",
                    hex16(&entity_id)
                ),
            );
            err.coordinates.expected_cta_mantissa = Some(expected_delta);
            err.coordinates.observed_cta_mantissa = Some(observed);
            return Err(err);
        }

        // The FX certificate hashes the canonical header, both rate commits,
        // opening functional RE, reporting RE and CTA schedule, then the lines.
        // Reuse the validated wire slices without copying a second line list.
        let rate_for = |purpose| {
            rates.get(&(purpose, None)).or_else(|| {
                expectation
                    .allowed_rate_commits
                    .get(&(entity_id, purpose))
                    .filter(|allowed| allowed.len() == 1)
                    .and_then(BTreeSet::first)
            })
        };
        let translation_certificate_checked =
            if let (Some(close), Some(average)) = (rate_for(2), rate_for(3)) {
                let opening = sub(functional_debits, functional_credits, "functional opening")?;
                if let Some(pricing) = pricing {
                    pricing.check_carry(
                        [
                            opening,
                            prior_retained_earnings_reporting,
                            prior_cumulative_cta_credit,
                        ],
                        expected_ni,
                        period_net_income_spread,
                        equity_and_dividend_spread,
                    )?;
                    if let Some(data) = &mut sources {
                        data.record_equity(
                            entity_id,
                            pricing,
                            prior_retained_earnings_reporting,
                            expected_ni,
                            ending_cumulative_cta_credit,
                        )?;
                    }
                }
                let carry = &bytes[carry_start..carry_end];
                let computed = hash_parts(
                    TRANSLATION_CERTIFICATE_DOMAIN,
                    &[
                        header,
                        close,
                        average,
                        &opening.to_le_bytes(),
                        carry,
                        lines,
                        marks,
                    ],
                );
                if computed != certificate {
                    return Err(fail(
                        "multi_book_translation_certificate",
                        format!(
                            "member_id={} recomputed certificate={} observed={}",
                            hex16(&entity_id),
                            hex32(&computed),
                            hex32(&certificate)
                        ),
                    ));
                }
                true
            } else {
                false
            };
        members.push(VerifiedMemberCocycle {
            entity_id,
            period,
            functional_unit,
            reporting_unit,
            line_count,
            rate_pinned_line_count,
            recorded_line_count: marked.len(),
            translation_certificate_checked,
            total_assets_reporting,
            total_liabilities_reporting,
            prior_retained_earnings_reporting,
            prior_cumulative_cta_credit,
            ending_retained_earnings_reporting,
            delta_cta_credit,
            ending_cumulative_cta_credit,
        });
        *member = None;
    }

    for (entity, purpose) in expectation.allowed_rate_commits.keys() {
        if !seen_members.contains(entity) || !(1..=3).contains(purpose) {
            return Err(fail(
                "multi_book_rate_oid",
                format!(
                    "rate expectation has no translated member or applicable purpose: member_id={} rate_purpose={purpose}",
                    hex16(entity)
                ),
            ).member(*entity));
        }
    }
    let group_bytes = r.bytes(MAX_GROUP_BYTES, "translated.group_bytes")?;
    let (period, through, unit) =
        coordinate.ok_or_else(|| group_error("missing group coordinate"))?;
    let group_bytes_digest = hash_parts(b"fa:multi-book-group-bytes:v1", &[group_bytes]);

    let mut intercompany_carries = Vec::new();
    if r.remaining() > 0 {
        let carry_header =
            r.fixed::<{ INTERCOMPANY_CARRY_FORMAT.len() }>("translated.carry_format")?;
        if carry_header.as_slice() != INTERCOMPANY_CARRY_FORMAT {
            return Err(fail(
                "multi_book_carry_format",
                "unexpected intercompany translation carry header",
            ));
        }
        let carry_member_count = r.count(MAX_MEMBERS, 16, "translated.carry_members")?;
        if carry_member_count == 0 {
            return Err(group_error("empty carry extension"));
        }
        let mut previous = None;
        for _ in 0..carry_member_count {
            let entity_id = r.fixed::<16>("translated.carry.entity_id")?;
            *member = Some(entity_id);
            let row_count = r.count(MAX_CARRIES, 16, "translated.carry.rows")?;
            if !seen_members.contains(&entity_id)
                || row_count == 0
                || previous
                    .replace(entity_id)
                    .is_some_and(|last| last >= entity_id)
            {
                return Err(group_error(
                    "missing, duplicate or unordered translation carry member",
                ));
            }
            let mut previous_key = None;
            for _ in 0..row_count {
                let key_bytes = r.bytes(MAX_TEXT, "translated.carry.pair_key")?;
                let pair_key = core::str::from_utf8(key_bytes)
                    .map_err(|_| fail("multi_book_decode", "non-UTF-8 intercompany pair_key"))?
                    .to_string();
                let account_id = r.u128("translated.carry.account_id")?;
                let counterparty_entity = r.fixed::<16>("translated.carry.counterparty")?;
                if pair_key.trim().is_empty()
                    || pair_key.len() > 64
                    || previous_key
                        .replace(key_bytes)
                        .is_some_and(|last| last >= key_bytes)
                    || entity_id == counterparty_entity
                {
                    return Err(group_error(format!(
                        "invalid intercompany carry pair_id={pair_key}"
                    ))
                    .pair(&pair_key));
                }
                let functional_net = r.i128("translated.carry.functional_net")?;
                let reporting_net = r.i128("translated.carry.reporting_net")?;
                intercompany_carries.push(VerifiedIntercompanyCarry {
                    entity_id,
                    pair_key,
                    account_id,
                    counterparty_entity,
                    functional_net,
                    reporting_net,
                });
            }
            *member = None;
        }
    }
    r.finish("translated multi-book run")?;
    let group = check_group(
        group_bytes,
        period,
        through,
        unit,
        &intercompany_carries,
        sources.as_ref(),
    )?;
    if let Some(plan) = &plan {
        plan.finish(&members, group.from, through)?;
    }
    if let Some(id) = seen_members
        .iter()
        .chain(ownership_nci_bps.keys())
        .find(|id| !group.entities.contains(*id))
    {
        return Err(
            group_error("translation or ownership names a member outside the group").member(*id),
        );
    }

    Ok(VerifiedTranslatedMultiBook {
        plan_checked: plan.is_some(),
        sources_checked: sources.is_some(),
        run_digest,
        group_run_digest,
        source_input_digest,
        translation_plan_digest,
        group_bytes_digest,
        group_member_count: group.entities.len(),
        // Every member's statement period was read as UTF-8.
        period: String::from_utf8_lossy(period).into_owned(),
        reporting_unit: unit,
        consolidated_total_equity: group.equity,
        non_controlling_interest_equity: group.nci,
        income: group.income,
        income_eliminations: group.income_eliminations,
        members,
        intercompany_carries,
        ownership_nci_bps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Writer;

    fn group_fixture(entity: [u8; 16]) -> Vec<u8> {
        let at = GroupCoordinate {
            book: [0x99; 16],
            branch: [0; 16],
            known_at: 12,
            period: b"FY2026-P01",
            from: 20_454,
            through: 20_484,
            unit: 1,
        };
        let mut group = Writer::default();
        group.fixed(GROUP_FORMAT).fixed(&[0x55; 32]).count(2);
        for (member, book) in [([1; 16], [11; 16]), (entity, [12; 16])] {
            group
                .fixed(&member)
                .fixed(&book)
                .fixed(&at.branch)
                .u64(10)
                .bytes(at.period)
                .i32(at.from)
                .i32(at.through)
                .fixed(&[0x66; 32])
                .u64(1)
                .count(1)
                .u128(9)
                .u128(9);
        }
        let mut run = Writer::default();
        run.fixed(FINANCIAL_FORMAT)
            .fixed(&at.book)
            .fixed(&at.branch)
            .u64(at.known_at)
            .bytes(at.period)
            .count(1)
            .bytes(b"service")
            .u8(2)
            .u32(1)
            .fixed(&[1; 16])
            .u128(8)
            .i128(-720)
            .fixed(&entity)
            .u128(9)
            .i128(720)
            .u8(0);
        for _ in 0..2 {
            run.count(1)
                .bytes(b"ELIM-IC-DECLARED-service-U1")
                .bytes(b"service")
                .u32(1)
                .count(2)
                .fixed(&[1; 16])
                .u128(8)
                .u32(1)
                .i128(720)
                .i128(0)
                .fixed(&entity)
                .u128(9)
                .u32(1)
                .i128(0)
                .i128(720);
        }
        run.count(1)
            .u32(1)
            .i128(10_000)
            .i128(9_000)
            .i128(-7_200)
            .i128(1_800)
            .i128(11_800)
            .i128(13_600)
            .bytes(&at.fixture_statement(
                false,
                &[
                    15_100, 1_500, 12_160, 2_880, 1_440, 1_440, 13_600, 15_100, 0,
                ],
            ))
            .bytes(&at.fixture_statement(true, &[2_880, 1_440, 1_440]));
        group.bytes(&run.buf);
        group.buf
    }

    #[allow(clippy::too_many_arguments)]
    fn build_translated_wire(
        source_input_digest: [u8; 32],
        plan_digest: [u8; 32],
        entity_id: [u8; 16],
        rev_rep: i128,
        exp_rep: i128,
        hist_rate_commit: [u8; 32],
        ending_cta: i128,
        prior_re: i128,
    ) -> Vec<u8> {
        let closing_commit = [0x31u8; 32];
        let avg_commit = [0x32u8; 32];
        let assets = 10_500i128;
        let liab = 1_500i128;
        let contrib = 7_000i128;
        let ni = rev_rep - exp_rep;
        let ending_re = prior_re + ni;
        let delta_cta = ending_cta;
        let ni_spread = 60i128;
        let eq_spread = 500i128;
        let open_retrans = delta_cta - ni_spread - eq_spread;

        let mut w = Writer::default();
        w.fixed(TRANSLATED_MULTI_BOOK_FORMAT)
            .fixed(&source_input_digest)
            .fixed(&plan_digest)
            .count(1);
        // Member 0
        w.fixed(&entity_id)
            .i128(2_000)
            .bytes(b"FY2026-P01")
            .i32(20_484)
            .u32(2) // CAD
            .u32(1) // USD
            // Independent b3sum over the baseline FX certificate preimage.
            // Mutations retain this commitment even without a run digest pin.
            .fixed(&[
                115, 92, 248, 172, 174, 49, 165, 44, 91, 89, 66, 80, 128, 125, 72, 172, 114, 131,
                12, 53, 91, 4, 11, 244, 185, 142, 70, 195, 58, 31, 103, 22,
            ]);
        // 5 lines: Asset, Liability, ContributedEquity, Revenue, Expense
        w.count(5);
        // Asset (tag=1, no date, Debit=0)
        w.u128(1)
            .u8(1)
            .u8(0)
            .u8(0)
            .u32(2)
            .i128(14_000)
            .u32(1)
            .i128(assets)
            .fixed(&closing_commit)
            .u8(2);
        // Liability (tag=2, no date, Credit=1)
        w.u128(3)
            .u8(2)
            .u8(0)
            .u8(1)
            .u32(2)
            .i128(2_000)
            .u32(1)
            .i128(liab)
            .fixed(&closing_commit)
            .u8(2);
        // ContributedEquity (tag=3, has date=1, Credit=1)
        w.u128(4)
            .u8(3)
            .u8(1)
            .i32(20_454)
            .u8(1)
            .u32(2)
            .i128(10_000)
            .u32(1)
            .i128(contrib)
            .fixed(&hist_rate_commit)
            .u8(1);
        // Revenue (tag=4, no date, Credit=1)
        w.u128(8)
            .u8(4)
            .u8(0)
            .u8(1)
            .u32(2)
            .i128(5_000)
            .u32(1)
            .i128(rev_rep)
            .fixed(&avg_commit)
            .u8(3);
        // Expense (tag=5, no date, Debit=0)
        w.u128(9)
            .u8(5)
            .u8(0)
            .u8(0)
            .u32(2)
            .i128(3_000)
            .u32(1)
            .i128(exp_rep)
            .fixed(&avg_commit)
            .u8(3);
        // 15 totals
        for v in [
            assets,
            liab,
            contrib,
            rev_rep,
            exp_rep,
            ni,
            0i128, // dividends
            prior_re,
            ending_re,
            0i128, // prior CTA
            open_retrans,
            ni_spread,
            eq_spread,
            delta_cta,
            ending_cta,
        ] {
            w.i128(v);
        }
        // Group bytes payload
        w.bytes(&group_fixture(entity_id));
        w.buf
    }

    #[test]
    fn cli_distinguishes_computed_identifiers_from_checked_pins() {
        let bytes = build_translated_wire(
            [0x11; 32], [0x22; 32], [2; 16], 3_600, 2_160, [0x33; 32], 560, 0,
        );
        let verify = |extra: &[&str]| {
            let args = ["multi-book", "group.bin", "--json"]
                .into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            crate::cli::run(&args, &|path| {
                assert_eq!(path, "group.bin");
                Ok(bytes.clone())
            })
        };
        let no_pins = verify(&[]);
        assert_eq!(no_pins.exit, 0, "{}", no_pins.stdout);
        let stripped = verify(&["--require-plan"]);
        assert_eq!(stripped.exit, 8, "{}", stripped.stdout);
        assert!(stripped.stdout.contains("multi_book_plan_required"));
        for field in [
            r#""plan_checked":false"#,
            r#""repriced_line_count":0"#,
            r#""run_digest_pinned":false"#,
            r#""source_input_digest_pinned":false"#,
            r#""translation_plan_digest_pinned":false"#,
            r#""journal_replayed":false"#,
            r#""ownership_source":"none""#,
            r#""translation_certificate_checked":true"#,
            r#""rate_pinned_line_count":0"#,
        ] {
            assert!(no_pins.stdout.contains(field), "{}", no_pins.stdout);
        }
        let digest = domain_digest_one(TRANSLATED_MULTI_BOOK_FORMAT, &bytes);
        let checked = verify(&[
            "--expect-run-digest",
            &hex32(&digest),
            "--expect-input-digest",
            &hex32(&[0x11; 32]),
            "--ownership",
            &format!("{}:8000", hex16(&[2; 16])),
            "--allow-rate",
            &format!("{}:2:{}", hex16(&[2; 16]), hex32(&[49; 32])),
        ]);
        assert_eq!(checked.exit, 0, "{}", checked.stdout);
        for field in [
            r#""run_digest_pinned":true"#,
            r#""source_input_digest_pinned":true"#,
            r#""translation_plan_digest_pinned":false"#,
            r#""ownership_source":"caller-supplied""#,
            r#""nci_bps":2000"#,
            r#""rate_pinned_line_count":2"#,
        ] {
            assert!(checked.stdout.contains(field), "{}", checked.stdout);
        }
        let wrong = verify(&["--expect-plan-digest", &hex32(&[0x23; 32])]);
        assert_eq!(wrong.exit, 8, "{}", wrong.stdout);
        assert!(
            wrong
                .stdout
                .contains(r#""predicate":"multi_book_plan_digest""#)
        );
        let settlement = format!("{}:4:{}", hex16(&[2; 16]), hex32(&[0x33; 32]));
        assert_eq!(verify(&["--allow-rate", &settlement]).exit, 2);
        let wrong = verify(&[
            "--allow-rate",
            &format!("{}:1:{}", hex16(&[2; 16]), hex32(&[0xfe; 32])),
        ]);
        assert_eq!(wrong.exit, 8);
        for (key, expected) in [
            ("member_id", hex16(&[2; 16])),
            ("rate_oid", hex32(&[0x33; 32])),
            ("run_digest", hex32(&digest)),
            ("input_digest", hex32(&[0x11; 32])),
        ] {
            assert!(
                wrong.stdout.contains(&format!(r#""{key}":"{expected}""#)),
                "{}",
                wrong.stdout
            );
        }
        assert!(wrong.stdout.contains(r#""pair_id":null"#));

        let cta =
            build_translated_wire([17; 32], [34; 32], [2; 16], 3600, 2160, [51; 32], 560, 100);
        let args = ["multi-book", "group.bin", "--json"].map(str::to_owned);
        let wrong = crate::cli::run(&args, &|_| Ok(cta.clone()));
        assert_eq!(wrong.exit, 8);
        assert!(wrong.stdout.contains(r#""expected_cta_mantissa":"460""#));
        assert!(wrong.stdout.contains(r#""observed_cta_mantissa":"560""#));
        assert!(wrong.stdout.contains(r#""rate_oid":null"#));
        let truncated = crate::cli::run(&args, &|_| Ok(vec![0]));
        assert_eq!(truncated.exit, 8);
        assert!(truncated.stdout.contains(r#""input_digest":null"#));
        assert!(truncated.stdout.contains(r#""member_id":null"#));
    }

    /// Acceptance test for `fa-r8zg.2`: pure-`std` offline translated multi-book
    /// Čech cocycle verification plus all four planted negative controls:
    /// 1. zero-net-effect perturbation (revenue +200, expense +200 -> identical net income & equity);
    /// 2. wrong historical rate document OID;
    /// 3. 1-bps ownership partition defect;
    /// 4. caller-asserted opening retained-earnings mismatch / CTA drift.
    #[test]
    fn translated_cocycle_and_zero_net_tamper_controls() {
        let entity = [0x02u8; 16];
        let src_digest = [0x11u8; 32];
        let plan_digest = [0x22u8; 32];
        let hist_commit = [0x33u8; 32];
        // Assets(10500) - Liab(1500) = 9000; Contrib(7000) + EndingRE(1440) = 8440; CTA = 560.
        let valid_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            hist_commit,
            560,
            0,
        );
        let run_digest = domain_digest_one(TRANSLATED_MULTI_BOOK_FORMAT, &valid_bytes);

        let mut allowed_rates = BTreeMap::new();
        allowed_rates.insert((entity, 2u8), BTreeSet::from([[0x31u8; 32]]));
        allowed_rates.insert((entity, 3u8), BTreeSet::from([[0x32u8; 32]]));
        allowed_rates.insert((entity, 1u8), BTreeSet::from([hist_commit]));

        let mut ownership = BTreeMap::new();
        ownership.insert(entity, vec![8_000u16]);

        let expect = MultiBookCocycleExpectation {
            expected_run_digest: Some(run_digest),
            expected_source_input_digest: Some(src_digest),
            expected_translation_plan_digest: Some(plan_digest),
            allowed_rate_commits: allowed_rates,
            ownership_bps_by_subsidiary: ownership,
        };

        // Positive control.
        let verified = verify_translated_multi_book_cocycle(&valid_bytes, &expect)
            .expect("valid translated multi-book cocycle bundle must verify");
        assert_eq!(verified.members.len(), 1);
        assert!(verified.members[0].translation_certificate_checked);
        assert_eq!(verified.members[0].rate_pinned_line_count, 5);
        assert_eq!(verified.members[0].ending_cumulative_cta_credit, 560);
        assert_eq!(verified.ownership_nci_bps[&entity], 2_000);

        // Negative control 1: zero-net-effect perturbation (revenue +200, expense +200;
        // net income stays 1440 and ending equity stays 9000, yet digest MUST fail).
        let zero_net_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_800,
            2_360,
            hist_commit,
            560,
            0,
        );
        let err = verify_translated_multi_book_cocycle(&zero_net_bytes, &expect)
            .expect_err("zero-net-effect perturbation must fail run_digest commitment");
        assert_eq!(err.predicate, "multi_book_run_digest");
        let unpinned = MultiBookCocycleExpectation::default();
        let err = verify_translated_multi_book_cocycle(&zero_net_bytes, &unpinned)
            .expect_err("the original FX certificate still binds both gross flows");
        assert_eq!(err.predicate, "multi_book_translation_certificate");
        let mut swapped = valid_bytes.clone();
        let cert_start = TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4 + 16 + 16 + 4 + 10 + 12;
        assert_eq!(swapped[cert_start], 115);
        swapped[cert_start] ^= 1;
        let err = verify_translated_multi_book_cocycle(&swapped, &unpinned)
            .expect_err("a substituted FX certificate must fail without external pins");
        assert_eq!(err.predicate, "multi_book_translation_certificate");

        // Negative control 2: wrong historical rate document OID.
        let wrong_rate_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            [0xfe; 32],
            560,
            0,
        );
        let expect_open_digest = MultiBookCocycleExpectation {
            expected_run_digest: None,
            ..expect.clone()
        };
        let err = verify_translated_multi_book_cocycle(&wrong_rate_bytes, &expect_open_digest)
            .expect_err("wrong historical rate OID must fail");
        assert_eq!(err.predicate, "multi_book_rate_oid");
        assert!(err.message.contains("rate_oid="), "{}", err.message);

        // Negative control 3: 1-bps ownership partition defect (8000 + 2001 = 10001 bps).
        let mut bad_own = expect.clone();
        bad_own
            .ownership_bps_by_subsidiary
            .insert(entity, vec![8_000, 2_001]);
        let err = verify_translated_multi_book_cocycle(&valid_bytes, &bad_own)
            .expect_err("1-bps ownership partition defect must fail");
        assert_eq!(err.predicate, "multi_book_ownership_partition");
        assert_eq!(err.coordinates.member_id, Some(entity));
        assert!(verify_ownership_partition_bps(&BTreeMap::from([(entity, vec![])])).is_err());

        // Negative control 4: perturbed opening retained earnings without recomputing CTA
        // breaks exact CTA balance-sheet closure (caught offline even without digest check!).
        let bad_opening_bytes = build_translated_wire(
            src_digest,
            plan_digest,
            entity,
            3_600,
            2_160,
            hist_commit,
            560,
            100,
        );
        let err = verify_translated_multi_book_cocycle(&bad_opening_bytes, &expect_open_digest)
            .expect_err("perturbed opening retained earnings must break cocycle CTA closure");
        assert_eq!(err.predicate, "multi_book_cocycle_cta");
        assert!(
            err.message.contains("expected_cta_mantissa=460")
                && err.message.contains("observed_cta_mantissa=560"),
            "{}",
            err.message
        );

        // Negative control 5: invalid rate_purpose tag (e.g. 99) cannot bypass
        // allowed_rate_commits when digest pinning is disabled.
        let mut bad_purpose_bytes = valid_bytes.clone();
        let pos = bad_purpose_bytes
            .windows(33)
            .position(|w| w[..32] == hist_commit && w[32] == 1)
            .expect("hist_commit + SpotClose tag 1 present on wire");
        bad_purpose_bytes[pos + 32] = 99;
        let err = verify_translated_multi_book_cocycle(&bad_purpose_bytes, &expect_open_digest)
            .expect_err("out-of-range rate_purpose tag must be refused");
        assert_eq!(err.predicate, "multi_book_decode");
        bad_purpose_bytes[pos + 32] = 4;
        let err = verify_translated_multi_book_cocycle(&bad_purpose_bytes, &expect_open_digest)
            .expect_err("a valid Settlement tag cannot bypass historical rate checks");
        assert_eq!(err.predicate, "multi_book_decode");
    }

    // Build the five-line example with real canonical rate payloads. Seal
    // the certificate *after* changing any amounts: a bare structural check
    // must still pass the negative controls below.
    fn priced_example(shift: i128, quiet: bool) -> (Vec<u8>, Vec<u8>) {
        let rate = |num, den, date, purpose| {
            let mut w = Writer::default();
            w.fixed(b"FA-FX-RATE\0")
                .u16(1)
                .u32(1)
                .u32(2)
                .u128(num)
                .u128(den)
                .u16(3)
                .i32(date)
                .u64(1)
                .u8(purpose)
                .bytes(b"test");
            w.buf
        };
        let close = rate(3, 4, 20_484, 2);
        let avg = rate(18, 25, 20_484, 3);
        let spot = rate(7, 10, 20_454, 1);
        let commit = |bytes: &[u8]| crate::document::doc_commit(11, bytes);
        let mut p = Writer::default();
        let domain = b"fa:multi-book-translation-plan:v1";
        p.fixed(domain).fixed(&crate::report::law_oid(5)).count(2);
        for (id, code, iso) in [(1, b"USD", 840), (2, b"CAD", 124)] {
            p.u32(id).bytes(code).u8(2).u16(0).u16(iso).u16(3);
        }
        let opening = if quiet { 2000i128 } else { 0 };
        p.count(1)
            .fixed(&[2; 16])
            .u128(5)
            .u128(6)
            .u8(0)
            .fixed(&[8; 32])
            .i128(opening)
            .i128(if quiet { 1440 } else { 0 })
            .i128(0)
            .count(1)
            .u128(4)
            .i32(20_454)
            .i128(-10_000)
            .u8(0)
            .bytes(&close)
            .bytes(&avg)
            .count(1)
            .bytes(&spot);
        let mut run = build_translated_wire(
            [17; 32],
            domain_digest_one(domain, &p.buf),
            [2; 16],
            3600 + shift,
            2160 + shift,
            commit(&spot),
            560,
            0,
        );
        let header = TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4 + 16 + 16;
        let cert = header + 4 + 10 + 12;
        let lines = cert + 32;
        let first = lines + 4;
        for start in [first, first + 92] {
            run[start + 59..start + 91].copy_from_slice(&commit(&close));
        }
        let flow = first + 3 * 92 + 4;
        let totals = if quiet {
            let mut q = Writer::default();
            q.fixed(&run[..lines]).count(3).fixed(&run[first..flow]);
            for v in [
                10500, 1500, 7000, 0, 0, 0, 0, 1440, 1440, 0, 60, 0, 500, 560, 560,
            ] {
                q.i128(v);
            }
            q.bytes(&group_fixture([2; 16]));
            run = q.buf;
            flow
        } else {
            for start in [flow, flow + 92] {
                run[start + 59..start + 91].copy_from_slice(&commit(&avg));
            }
            flow + 184
        };
        let seal = hash_parts(
            TRANSLATION_CERTIFICATE_DOMAIN,
            &[
                &run[header..cert],
                &commit(&close),
                &commit(&avg),
                &opening.to_le_bytes(),
                &run[totals + 7 * 16..totals + 15 * 16],
                &run[lines..totals],
            ],
        );
        run[cert..lines].copy_from_slice(&seal);
        (run, p.buf)
    }

    fn package(run: &[u8], plan: &[u8]) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(b"fa:translated-multi-book-evidence:v1")
            .bytes(run)
            .bytes(plan);
        w.buf
    }

    /// What `fa consolidate --include-group` writes around an export.
    fn with_group(inner: &[u8], spec: &[u8], group: &[u8], evidence: [u8; 32]) -> Vec<u8> {
        let mut w = Writer::default();
        w.fixed(b"fa:translated-multi-book-group:v1")
            .bytes(spec)
            .bytes(group)
            .fixed(&evidence)
            .bytes(inner);
        w.buf
    }

    #[test]
    fn a_group_run_preimage_wraps_any_export_and_is_hashed_with_its_lengths() {
        let verify =
            |bytes: &[u8]| verify_translated_multi_book_cocycle(bytes, &Default::default());
        let (run, plan) = priced_example(0, false);
        let bare = verify(&run).unwrap();
        assert_eq!(bare.group_run_digest, None);
        let wrapped = verify(&with_group(&run, b"spec", b"group", [5; 32])).unwrap();
        let digest = wrapped.group_run_digest.expect("the preimage is carried");
        assert_eq!(wrapped.run_digest, bare.run_digest);
        assert_eq!(wrapped.members, bare.members);
        // The same preimage around a package: the plan is still checked, and
        // the digest is the same, because it covers the translated run only.
        let packaged = verify(&with_group(
            &package(&run, &plan),
            b"spec",
            b"group",
            [5; 32],
        ))
        .unwrap();
        assert!(packaged.plan_checked && !wrapped.plan_checked);
        assert_eq!(packaged.group_run_digest, Some(digest));
        // Each commitment moves the digest, and the lengths keep a byte from
        // moving between the specification and the group unnoticed.
        for (spec, group, evidence) in [
            (&b"spec"[..], &b"grouq"[..], [5; 32]),
            (&b"spec"[..], &b"group"[..], [6; 32]),
            (&b"specg"[..], &b"roup"[..], [5; 32]),
            (&b""[..], &b"specgroup"[..], [5; 32]),
        ] {
            let other = verify(&with_group(&run, spec, group, evidence)).unwrap();
            assert_ne!(other.group_run_digest, Some(digest), "{spec:?} {group:?}");
        }
        let (other_run, _) = priced_example(1, false);
        let moved = verify(&with_group(&other_run, b"spec", b"group", [5; 32])).unwrap();
        assert_ne!(moved.group_run_digest, Some(digest));
        // Strict framing: cut, trailing and nested preimages are refused.
        let whole = with_group(&run, b"spec", b"group", [5; 32]);
        assert!(verify(&whole[..whole.len() - 1]).is_err());
        let mut trailing = whole.clone();
        trailing.push(0);
        assert!(verify(&trailing).is_err());
        let nested = verify(&with_group(&whole, b"spec", b"group", [5; 32])).unwrap_err();
        assert_eq!(nested.predicate, "multi_book_group_preimage");

        // The CLI pin: a match passes and says it was pinned; another digest,
        // or a file without the preimage, fails with its own predicate.
        let cli = |bytes: &[u8], extra: &[&str]| {
            let args = ["multi-book", "g.bin", "--json"]
                .into_iter()
                .chain(extra.iter().copied())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            crate::cli::run(&args, &|_| Ok(bytes.to_vec()))
        };
        let unpinned = cli(&whole, &[]);
        assert_eq!(unpinned.exit, 0, "{}", unpinned.stdout);
        for field in [
            format!(r#""group_run_digest":"{}""#, hex32(&digest)),
            r#""group_run_digest_pinned":false"#.to_owned(),
        ] {
            assert!(unpinned.stdout.contains(&field), "{}", unpinned.stdout);
        }
        let pinned = cli(&whole, &["--expect-group-run", &hex32(&digest)]);
        assert_eq!(pinned.exit, 0, "{}", pinned.stdout);
        assert!(pinned.stdout.contains(r#""group_run_digest_pinned":true"#));
        let mut other = digest;
        other[0] ^= 1;
        let wrong = cli(&whole, &["--expect-group-run", &hex32(&other)]);
        assert_eq!(wrong.exit, 8, "{}", wrong.stdout);
        assert!(wrong.stdout.contains("multi_book_group_run_digest"));
        let missing = cli(&run, &["--expect-group-run", &hex32(&digest)]);
        assert_eq!(missing.exit, 8, "{}", missing.stdout);
        assert!(missing.stdout.contains("multi_book_group_run_required"));
        assert!(missing.stdout.contains("--include-group"));
        let bare_cli = cli(&run, &[]);
        assert!(bare_cli.stdout.contains(r#""group_run_digest":null"#));
    }

    #[test]
    fn repricing_detects_resealed_offsetting_errors_and_binds_unused_rates() {
        let verify =
            |bytes: &[u8]| verify_translated_multi_book_cocycle(bytes, &Default::default());
        let (run, plan) = priced_example(0, false);
        let checked = verify(&package(&run, &plan)).unwrap();
        assert!(checked.plan_checked && checked.members[0].translation_certificate_checked);
        assert_eq!(checked.run_digest, verify(&run).unwrap().run_digest);
        let (altered, same_plan) = priced_example(1, false);
        assert_eq!(same_plan, plan);
        assert_eq!(verify(&altered).unwrap().members, checked.members);
        let bad = package(&altered, &plan);
        let err = verify(&bad).unwrap_err();
        assert_eq!(err.predicate, "multi_book_repricing");
        assert_eq!(err.coordinates.member_id, Some([2; 16]));
        assert!(err.coordinates.rate_oid.is_some());
        let failure = crate::cli::run(
            &["multi-book".into(), "bad".into(), "--json".into()],
            &|_| Ok(bad.clone()),
        );
        assert_eq!(failure.exit, 8);
        assert!(failure.stdout.contains("multi_book_repricing"));

        let (quiet, quiet_plan) = priced_example(0, true);
        assert!(!verify(&quiet).unwrap().members[0].translation_certificate_checked);
        let full = package(&quiet, &quiet_plan);
        assert!(verify(&full).unwrap().members[0].translation_certificate_checked);
        let mut wrong = MultiBookCocycleExpectation::default();
        wrong
            .allowed_rate_commits
            .insert(([2; 16], 3), BTreeSet::from([[7; 32]]));
        assert_eq!(
            verify_translated_multi_book_cocycle(&full, &wrong)
                .unwrap_err()
                .predicate,
            "multi_book_rate_oid"
        );
        assert_eq!(
            verify(&package(&run, &quiet_plan)).unwrap_err().predicate,
            "multi_book_plan_digest"
        );
        assert!(verify(&full[..full.len() - 1]).is_err());
        let mut trailing = full;
        trailing.push(0);
        assert!(verify(&trailing).is_err());
    }

    #[test]
    fn changed_plan_preimages_must_agree_with_the_statement_even_after_resealing() {
        let (run, plan) = priced_example(0, false);
        let reject = |altered: Vec<u8>, predicate| {
            let mut resealed = run.clone();
            let at = TRANSLATED_MULTI_BOOK_FORMAT.len() + 32;
            let digest = domain_digest_one(b"fa:multi-book-translation-plan:v1", &altered);
            resealed[at..at + 32].copy_from_slice(&digest);
            let error = verify_translated_multi_book_cocycle(
                &package(&resealed, &altered),
                &Default::default(),
            )
            .unwrap_err();
            assert_eq!(error.predicate, predicate, "{error}");
            assert_eq!(error.coordinates.member_id, Some([2; 16]));
            error
        };
        let find = |needle: &[u8]| {
            plan.windows(needle.len())
                .position(|b| b == needle)
                .unwrap()
        };
        let mut bad = plan.clone();
        bad[find(&[8; 32]) + 32] = 1;
        reject(bad, "multi_book_plan");
        let mut bad = plan.clone();
        bad[find(b"CAD") + 3] = 3;
        reject(bad, "multi_book_repricing");
        let close = find(b"FA-FX-RATE\0");
        for offset in [
            13, // base currency
            21, // zero numerator
            55, // wrong closing day
            67, // incorrect purpose
        ] {
            let mut bad = plan.clone();
            bad[close + offset] ^= if offset == 21 { 3 } else { 1 };
            let expected = if offset == 21 {
                "multi_book_plan_rate"
            } else {
                "multi_book_plan"
            };
            reject(bad, expected);
        }
        let mut bad = plan.clone();
        // A different but well-formed historical source with the same price.
        *bad.last_mut().unwrap() = b'x';
        let err = reject(bad, "multi_book_rate_oid");
        assert!(err.coordinates.rate_oid.is_some());
    }

    #[test]
    fn quiet_period_needs_the_unused_average_commit_to_check_the_certificate() {
        let entity = [2; 16];
        let active =
            build_translated_wire([17; 32], [34; 32], entity, 3600, 2160, [51; 32], 560, 0);
        // Keep the same closing balances. All retained earnings now come
        // from the opening. There are no revenue or expense lines.
        let cert = TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4 + 16 + 16 + 4 + 10 + 12;
        let first_line = cert + 32 + 4;
        let mut quiet = Writer::default();
        quiet
            .fixed(&active[..cert])
            .fixed(&[
                162, 41, 123, 40, 104, 242, 64, 157, 193, 243, 221, 64, 229, 139, 192, 130, 148,
                238, 55, 61, 166, 139, 0, 229, 29, 20, 56, 229, 6, 13, 233, 164,
            ])
            .count(3)
            .fixed(&active[first_line..first_line + 3 * 92 + 4]);
        for v in [
            10500, 1500, 7000, 0, 0, 0, 0, 1440, 1440, 0, 560, 0, 0, 560, 560,
        ] {
            quiet.i128(v);
        }
        quiet.bytes(&group_fixture(entity));
        let mut expected = MultiBookCocycleExpectation::default();
        let check =
            |e: &MultiBookCocycleExpectation| verify_translated_multi_book_cocycle(&quiet.buf, e);
        assert!(!check(&expected).unwrap().members[0].translation_certificate_checked);
        expected
            .allowed_rate_commits
            .insert((entity, 3), BTreeSet::from([[50; 32]]));
        let checked = check(&expected).unwrap();
        assert!(checked.members[0].translation_certificate_checked);
        assert_eq!(checked.members[0].rate_pinned_line_count, 0);
        expected
            .allowed_rate_commits
            .insert((entity, 3), BTreeSet::from([[99; 32]]));
        assert_eq!(
            check(&expected).unwrap_err().predicate,
            "multi_book_translation_certificate"
        );
    }

    /// The priced example with its CAD 5,000 revenue line carrying an amount
    /// the counterparty recorded (`fa-zx30`): `line` USD cents on the
    /// statement, `row` in the plan. Every commitment covers the result.
    fn recorded_example(line: i128, row: i128) -> (Vec<u8>, Vec<u8>) {
        let (seed, mut plan) = priced_example(0, false);
        let evidence = [0x5a; 32];
        let mut rows = Writer::default();
        rows.fixed(b"fa:intercompany-transaction-amounts:v1")
            .count(1)
            .fixed(&[2; 16])
            .count(1)
            .bytes(b"sale")
            .u8(2)
            .i128(0)
            .i128(-row)
            .fixed(&evidence);
        plan.extend_from_slice(&rows.buf);
        let header = TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4 + 16 + 16;
        let cert = header + 4 + 10 + 12;
        let lines = cert + 32;
        let first = lines + 4;
        let flow = first + 3 * 92 + 4;
        let totals = flow + 184;
        let commit = |at: usize| -> [u8; 32] { seed[at..at + 32].try_into().unwrap() };
        let (close, average, spot) = (
            commit(first + 59),
            commit(flow + 59),
            commit(first + 184 + 63),
        );
        // Net assets 9,000 less capital 7,000 less income; income at the
        // closing rate is 1,500. No opening net assets.
        let income = line - 2160;
        let mut run = build_translated_wire(
            [17; 32],
            domain_digest_one(b"fa:multi-book-translation-plan:v1", &plan),
            [2; 16],
            line,
            2160,
            spot,
            2000 - income,
            0,
        );
        for start in [first, first + 92] {
            run[start + 59..start + 91].copy_from_slice(&close);
        }
        for start in [flow, flow + 92] {
            run[start + 59..start + 91].copy_from_slice(&average);
        }
        run[totals + 160..totals + 176].copy_from_slice(&0i128.to_le_bytes());
        run[totals + 176..totals + 192].copy_from_slice(&(1500 - income).to_le_bytes());
        let end = totals + 15 * 16;
        let mut marks = Writer::default();
        marks.fixed(RECORDED_LINES).count(1).u64(3).fixed(&evidence);
        let mut sealed = run[..end].to_vec();
        sealed.extend_from_slice(&marks.buf);
        sealed.extend_from_slice(&run[end..]);
        let seal = hash_parts(
            TRANSLATION_CERTIFICATE_DOMAIN,
            &[
                &sealed[header..cert],
                &close,
                &average,
                &0i128.to_le_bytes(),
                &sealed[totals + 7 * 16..end],
                &sealed[lines..totals],
                &marks.buf,
            ],
        );
        sealed[cert..lines].copy_from_slice(&seal);
        (sealed, plan)
    }

    #[test]
    fn a_group_sale_at_its_own_rate_is_rechecked_offline_and_one_cent_is_caught() {
        let verify =
            |bytes: &[u8]| verify_translated_multi_book_cocycle(bytes, &Default::default());
        // CAD 5,000 at the 0.72 average would be 3,600; the reporting-currency
        // counterparty recorded 3,650. The CTA takes the difference.
        let (run, plan) = recorded_example(3650, 3650);
        let checked = verify(&package(&run, &plan)).unwrap();
        assert!(checked.plan_checked);
        let member = &checked.members[0];
        assert!(member.translation_certificate_checked);
        assert_eq!(member.recorded_line_count, 1);
        assert_eq!(member.ending_cumulative_cta_credit, 510);
        // The bare run's certificate binds which line carries the amount.
        assert!(verify(&run).unwrap().members[0].translation_certificate_checked);
        let mut moved = run.clone();
        let at = moved
            .windows(RECORDED_LINES.len())
            .position(|w| w == RECORDED_LINES)
            .unwrap()
            + RECORDED_LINES.len()
            + 4;
        assert_eq!(moved[at], 3);
        moved[at] = 4;
        assert_eq!(
            verify(&moved).unwrap_err().predicate,
            "multi_book_translation_certificate"
        );
        // One cent between the plan and the statement.
        let (run, plan) = recorded_example(3650, 3651);
        let error = verify(&package(&run, &plan)).unwrap_err();
        assert_eq!(error.predicate, "multi_book_repricing", "{error}");
        assert!(
            error
                .message
                .contains("expected reporting magnitude 3651, observed 3650"),
            "{error}"
        );
        // A recorded amount on a line of another kind is refused.
        let (run, mut plan) = recorded_example(3650, 3650);
        let kind = plan.len() - 32 - 16 - 16 - 1;
        assert_eq!(plan[kind], 2);
        plan[kind] = 1;
        let mut resealed = run.clone();
        let slot = TRANSLATED_MULTI_BOOK_FORMAT.len() + 32;
        resealed[slot..slot + 32].copy_from_slice(&domain_digest_one(
            b"fa:multi-book-translation-plan:v1",
            &plan,
        ));
        assert_eq!(
            verify(&package(&resealed, &plan)).unwrap_err().predicate,
            "multi_book_recorded_amount"
        );
    }

    #[test]
    fn unpinned_run_checks_member_bindings_reciprocal_pairs_and_statement_arithmetic() {
        let bytes =
            build_translated_wire([17; 32], [34; 32], [2; 16], 3600, 2160, [51; 32], 560, 0);
        let unpinned = MultiBookCocycleExpectation::default();
        let group = verify_translated_multi_book_cocycle(&bytes, &unpinned).unwrap();
        assert_eq!(group.group_member_count, 2);
        assert_eq!(group.non_controlling_interest_equity, 1800);
        assert_eq!(group.consolidated_total_equity, 13600);
        let offset = |needle: &[u8]| {
            bytes
                .windows(needle.len())
                .position(|w| w == needle)
                .unwrap()
        };
        for (at, predicate, message) in [
            (
                TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4,
                "multi_book_group",
                "outside the group",
            ),
            (
                TRANSLATED_MULTI_BOOK_FORMAT.len() + 64 + 4 + 16,
                "multi_book_functional_equity",
                "expected_ending_re",
            ),
            (
                offset(&(-720i128).to_le_bytes()),
                "multi_book_group",
                "pair_id=service",
            ),
            (
                offset(b"ELIM-IC-DECLARED-service-U1")
                    + b"ELIM-IC-DECLARED-service-U1".len()
                    + 4
                    + 7
                    + 4
                    + 4
                    + 16
                    + 16
                    + 4,
                "multi_book_group",
                "unbalanced elimination",
            ),
            (offset(&1800i128.to_le_bytes()), "multi_book_group", "NCI"),
            (
                offset(b"FA-STATEMENT\0") + 17,
                "multi_book_group",
                "coordinate",
            ),
            (
                bytes
                    .windows(16)
                    .rposition(|w| w == 1440i128.to_le_bytes())
                    .unwrap(),
                "multi_book_group",
                "net_income",
            ),
            (
                offset(b"Service revenue"),
                "multi_book_group",
                "income mapping differs",
            ),
        ] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            let err = verify_translated_multi_book_cocycle(&changed, &unpinned).unwrap_err();
            assert_eq!(err.predicate, predicate, "{err}");
            assert!(err.message.contains(message), "{err}");
        }
        // Gross totals and both reversals still balance if the claimed pair
        // class changes, or a bogus account replaces every occurrence.
        let pair_tag = offset(b"service") + b"service".len();
        let mut reclassified = bytes.clone();
        assert_eq!(reclassified[pair_tag], 2);
        reclassified[pair_tag] = 1;
        let err = verify_translated_multi_book_cocycle(&reclassified, &unpinned).unwrap_err();
        assert!(err.message.contains("reciprocal group accounts"), "{err}");
        let mut unmapped = bytes.clone();
        let reversal = b"ELIM-IC-DECLARED-service-U1";
        let mut changes = vec![pair_tag + 1 + 4 + 16];
        changes.extend(
            bytes
                .windows(reversal.len())
                .enumerate()
                .filter(|(_, w)| *w == reversal)
                .map(|(at, _)| at + reversal.len() + 4 + 7 + 4 + 4 + 16),
        );
        assert_eq!(changes.len(), 3);
        for at in changes {
            assert_eq!(unmapped[at..at + 16], 8u128.to_le_bytes());
            unmapped[at] = 77;
        }
        let err = verify_translated_multi_book_cocycle(&unmapped, &unpinned).unwrap_err();
        assert!(err.message.contains("reciprocal group accounts"), "{err}");
        // A balanced change to both legs used to pass without a digest pin.
        let code = b"ELIM-IC-DECLARED-service-U1";
        let first_debit = offset(code) + code.len() + 4 + 7 + 4 + 4 + 16 + 16 + 4;
        let mut balanced = bytes.clone();
        for start in [first_debit, first_debit + 68 + 16] {
            assert_eq!(balanced[start..start + 16], 720i128.to_le_bytes());
            balanced[start..start + 16].copy_from_slice(&721i128.to_le_bytes());
        }
        let err = verify_translated_multi_book_cocycle(&balanced, &unpinned).unwrap_err();
        assert_eq!(err.predicate, "multi_book_group");
        assert_eq!(err.coordinates.pair_id.as_deref(), Some("service"));
        assert_eq!(err.coordinates.member_id, None);
        assert_eq!(err.coordinates.rate_oid, None);
        let args = ["multi-book", "paired.bin", "--json"].map(str::to_owned);
        let failed = crate::cli::run(&args, &|_| Ok(balanced.clone()));
        assert_eq!(failed.exit, 8);
        assert!(failed.stdout.contains(r#""pair_id":"service""#));
        assert!(
            err.message
                .contains("stock reversal differs from pair_id=service")
        );
        let mut unknown = unpinned.clone();
        unknown
            .allowed_rate_commits
            .insert(([3; 16], 1), BTreeSet::from([[51; 32]]));
        assert_eq!(
            verify_translated_multi_book_cocycle(&bytes, &unknown)
                .unwrap_err()
                .predicate,
            "multi_book_rate_oid"
        );
        let mut extension = Writer::default();
        extension
            .fixed(&bytes)
            .fixed(INTERCOMPANY_CARRY_FORMAT)
            .count(1)
            .fixed(&[2; 16])
            .count(1)
            .bytes(b"service")
            .u128(9)
            .fixed(&[1; 16])
            .i128(1000)
            .i128(720);
        let checked = verify_translated_multi_book_cocycle(&extension.buf, &unpinned).unwrap();
        assert_eq!(checked.intercompany_carries[0].reporting_net, 720);
        for (distance, reason) in [
            (16, "expected reporting net 720"),
            (64, "no mapped revenue or expense"),
        ] {
            let mut forged = extension.buf.clone();
            let at = forged.len() - distance;
            forged[at] ^= 1;
            let err = verify_translated_multi_book_cocycle(&forged, &unpinned).unwrap_err();
            assert_eq!(err.coordinates.member_id, Some([2; 16]));
            assert_eq!(err.coordinates.pair_id.as_deref(), Some("service"));
            assert!(err.message.contains(reason), "{err}");
        }
        let peer = extension.buf.len() - 48;
        extension.buf[peer..peer + 16].fill(2);
        assert!(
            verify_translated_multi_book_cocycle(&extension.buf, &unpinned)
                .unwrap_err()
                .message
                .contains("pair_id=service")
        );
    }
}
