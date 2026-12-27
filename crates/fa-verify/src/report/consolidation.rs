//! Independent one-book consolidation from a complete authenticated journal.
//!
//! Roles, valid-time ownership, and reviewed acquisition-date allocations are
//! replayed from schema controls, while legal-entity declarations are explicit
//! Book parameters. Eliminations and noncontrolling interests are derived here;
//! no producer-supplied elimination or statement amount is used as an input.
//! Cross-book translation and inventory-profit elimination are outside this
//! method. In a single-parent ownership tree, each subsidiary's controlling
//! earnings and reserves flow to its parent before that parent's noncontrolling
//! share is calculated.

mod declared;
mod math;
pub(super) mod statements;

pub use declared::{ConsolidationPair, ConsolidationPairKind};

use super::{Certificate, ReportError, failed, functional, metadata, statement, text};
use crate::blake3::hash_parts;
use crate::codec::{Reader, Writer};
use crate::envelope::{LeafEnvelope, Leg, proposal_leg_details};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const OUTPUT_FORMAT: &[u8] = b"fa:consolidation:v1";
pub(super) const FUNCTIONAL_OUTPUT_FORMAT: &[u8] = b"fa:functional-consolidation:v1";
/// A range and its comparative (fa-zynl); a month keeps v1.
pub(super) const RANGE_OUTPUT_FORMAT: &[u8] = b"fa:consolidation:v2";
pub(super) const FUNCTIONAL_RANGE_OUTPUT_FORMAT: &[u8] = b"fa:functional-consolidation:v2";
const RUN_FORMAT: &[u8] = b"fa:consolidation-run:v1";
const PARAMETERS_SOURCE: &str =
    "certificate-bound-report-parameters; genesis-registration-not-proved";
const ROLE_FORMAT: &[u8] = b"fa:account-role:v1";
const ALLOCATION_FORMAT: &[u8] = b"fa:acquisition-allocation:v1";
const ROLES: &[&str] = &[
    "contributed_capital",
    "dividends",
    "intercompany",
    "intercompany_activity",
    "investment_in_subsidiary",
    "noncontrolling_interest",
    "noncontrolling_interest_income",
];

type Entity = [u8; 16];
type Balances = BTreeMap<(Entity, u128, u32), (i128, i128)>;
type Totals = BTreeMap<(u128, u32), (i128, i128)>;

/// Only these chart fields enter the v1 calculation and statement encoding.
/// A disclosed cross-book chart has no journal lifecycle or policy records.
#[derive(Clone, Copy)]
pub(crate) struct GroupAccount<'a> {
    pub code: &'a str,
    pub name: &'a str,
    pub account_type: u8,
    pub is_leaf: bool,
}

trait Chart {
    fn ids(&self) -> impl Iterator<Item = u128>;
    fn account(&self, id: u128) -> Result<GroupAccount<'_>, ReportError>;
}

impl Chart for metadata::Schema {
    fn ids(&self) -> impl Iterator<Item = u128> {
        self.accounts.keys().copied()
    }

    fn account(&self, id: u128) -> Result<GroupAccount<'_>, ReportError> {
        let account = self
            .accounts
            .get(&id)
            .ok_or_else(|| invalid("unknown group account"))?;
        Ok(GroupAccount {
            code: &account.code,
            name: &account.name,
            account_type: account.account_type,
            is_leaf: account.is_leaf,
        })
    }
}

impl Chart for BTreeMap<u128, GroupAccount<'_>> {
    fn ids(&self) -> impl Iterator<Item = u128> {
        self.keys().copied()
    }

    fn account(&self, id: u128) -> Result<GroupAccount<'_>, ReportError> {
        self.get(&id)
            .copied()
            .ok_or_else(|| invalid("unknown mapped account"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationMember {
    pub code: String,
    pub name: String,
    pub parent: Option<String>,
    pub ownership_bps: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationLeg {
    pub entity_id: Entity,
    pub account_id: u128,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationElimination {
    pub code: String,
    pub description: String,
    pub unit_id: u32,
    pub legs: Vec<ConsolidationLeg>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationEquity {
    pub unit_id: u32,
    pub parent_total_equity: i128,
    pub subsidiaries_total_equity: i128,
    pub equity_eliminations: i128,
    pub non_controlling_interest_equity: i128,
    pub controlling_interest_equity: i128,
    pub consolidated_total_equity: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedConsolidation {
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub known_at: u64,
    pub period: String,
    pub effective_through: i32,
    /// None means native units; Some identifies retained functional amounts.
    pub base_unit: Option<u32>,
    pub rounding_law: &'static str,
    pub members: Vec<ConsolidationMember>,
    /// Source-derived pairs for v14/v15; legacy v6/v7 retain an empty list.
    pub matched_pairs: Vec<ConsolidationPair>,
    pub eliminations: Vec<ConsolidationElimination>,
    pub income_eliminations: Vec<ConsolidationElimination>,
    pub equity_reconciliations: Vec<ConsolidationEquity>,
    pub balance_sheet: statement::VerifiedStatement,
    pub income_statement: statement::VerifiedStatement,
    pub run_digest: [u8; 32],
    pub book_parameters_source: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AcquisitionComponent {
    entity_id: Entity,
    account_id: u128,
    side: u8,
    mantissa: i128,
    label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AcquisitionAllocation {
    parent: Entity,
    subsidiary: Entity,
    acquisition_date: i32,
    unit_id: u32,
    ownership_bps: u16,
    consideration_mantissa: i128,
    historical_equity_mantissa: i128,
    goodwill_account_id: Option<u128>,
    goodwill_mantissa: i128,
    components: Vec<AcquisitionComponent>,
    evidence_oid: [u8; 32],
}

struct Ownership {
    parent: Entity,
    subsidiary: Entity,
    bps: u16,
    investment: u128,
    capital: Vec<u128>,
    nci: Option<u128>,
    nci_income: Option<u128>,
    acquisition_allocation: Option<AcquisitionAllocation>,
}

fn invalid(why: impl Into<String>) -> ReportError {
    failed("consolidation_recomputation", why)
}
fn add(left: i128, right: i128) -> Result<i128, ReportError> {
    left.checked_add(right)
        .ok_or_else(|| invalid("consolidation amount overflow"))
}
fn subtract(left: i128, right: i128) -> Result<i128, ReportError> {
    left.checked_sub(right)
        .ok_or_else(|| invalid("consolidation amount overflow"))
}
fn negate(value: i128) -> Result<i128, ReportError> {
    value
        .checked_neg()
        .ok_or_else(|| invalid("consolidation amount cannot be negated"))
}
fn framed_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut bytes = Writer::default();
    for part in parts {
        bytes.bytes(part);
    }
    hash_parts(domain, &[&bytes.buf])
}
fn legal_entity(book: &[u8; 16], code: &str) -> Entity {
    let digest = framed_hash(b"fa:vid:legal-entity:v1", &[book, code.as_bytes()]);
    u128::from_le_bytes(digest[..16].try_into().expect("sixteen bytes")).to_be_bytes()
}
fn entity_hex(entity: &Entity) -> String {
    format!("{:032x}", u128::from_be_bytes(*entity))
}
fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let remainder = a % b;
        a = b;
        b = remainder;
    }
    a
}

struct History {
    parents: BTreeMap<String, (String, u16)>,
    roles: BTreeMap<String, Vec<u128>>,
    allocations: BTreeMap<(Entity, Entity, u32), AcquisitionAllocation>,
}

#[allow(clippy::too_many_arguments)]
fn controls(
    book: &[u8; 16],
    members: &BTreeMap<String, Entity>,
    range_from: Option<i32>,
    through: i32,
    role_types: &BTreeMap<String, Vec<u8>>,
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
) -> Result<History, ReportError> {
    let codes: BTreeMap<_, _> = members
        .iter()
        .map(|(code, entity)| (u128::from_be_bytes(*entity), code.as_str()))
        .collect();
    if codes.len() != members.len() {
        return Err(invalid("legal-entity identities collide"));
    }
    // Same-publication controls are ordered by their intrinsic Entry identity.
    let mut ordered: Vec<_> = infos.iter().collect();
    ordered.sort_by_key(|(index, info)| (envelopes[**index].commit_seq, info.identity));
    let mut latest = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let mut relationships = BTreeSet::new();
    let mut allocations = BTreeMap::new();
    for (_, info) in ordered {
        let Some((kind, raw)) = info.schema else {
            continue;
        };
        let mut r = Reader::new(raw);
        if kind == 16 {
            if r.fixed::<{ ROLE_FORMAT.len() }>("consolidation.role_format")?
                .as_slice()
                != ROLE_FORMAT
            {
                return Err(invalid("unsupported account-role control"));
            }
            let account = r.u128("consolidation.role_account")?;
            let role = text(&mut r, 64, "consolidation.role_name")?.to_string();
            let assigned = r.present("consolidation.role_assigned")?;
            r.finish("consolidation role control")?;
            if !schema.accounts.contains_key(&account) || !role_types.contains_key(&role) {
                return Err(invalid("role control names an unknown account or role"));
            }
            latest.insert((role, account), assigned);
        } else if kind == 9 {
            let from = r.u128("consolidation.relationship_from")?;
            let to = r.u128("consolidation.relationship_to")?;
            let tag = r.u8("consolidation.relationship_kind")?;
            let fraction = match tag {
                1 => {
                    let numerator = r.i128("consolidation.ownership_numerator")?;
                    let denominator = r.u128("consolidation.ownership_denominator")?;
                    if numerator <= 0
                        || denominator == 0
                        || numerator as u128 > denominator
                        || gcd(numerator as u128, denominator) != 1
                    {
                        return Err(invalid("ownership must be a reduced fraction in (0, 1]"));
                    }
                    Some((numerator as u128, denominator))
                }
                2 | 3 => None,
                _ => return Err(invalid("unknown relationship kind")),
            };
            let basis = text(&mut r, 64, "consolidation.relationship_basis")?.to_string();
            let start = r.i32("consolidation.relationship_from_date")?;
            let end = r
                .present("consolidation.relationship_to_date")?
                .then(|| r.i32("consolidation.relationship_to_date"))
                .transpose()?;
            r.finish("consolidation relationship control")?;
            if from == to {
                return Err(invalid("ownership or relationship contains a self-cycle"));
            }
            if basis.is_empty() || end.is_some_and(|end| end <= start) {
                return Err(invalid("invalid relationship basis or validity interval"));
            }
            if !relationships.insert((tag, from, to, basis, start)) {
                return Err(invalid("duplicate relationship identity"));
            }
            let Some((numerator, denominator)) = fraction else {
                continue;
            };
            // A range is consolidated under the ownership of its last day,
            // which must hold on each of its days (fa-zynl).
            if let Some(first) = range_from
                && codes.contains_key(&from)
                && codes.contains_key(&to)
                && [Some(start), end]
                    .into_iter()
                    .flatten()
                    .any(|day| day > first && day <= through)
            {
                return Err(invalid(
                    "a group stake starts or ends inside the consolidated range",
                ));
            }
            if start > through || end.is_some_and(|end| through >= end) {
                continue;
            }
            let (Some(owner), Some(owned)) = (codes.get(&from), codes.get(&to)) else {
                // External owners and other parties do not become group members.
                continue;
            };
            if 10_000 % denominator != 0 {
                return Err(invalid(
                    "ownership is not an integral number of basis points",
                ));
            }
            let bps = numerator * (10_000 / denominator);
            let bps = u16::try_from(bps).map_err(|_| invalid("ownership basis points overflow"))?;
            if !(1..=10_000).contains(&bps)
                || parents
                    .insert((*owned).to_string(), ((*owner).to_string(), bps))
                    .is_some()
            {
                return Err(invalid(
                    "a subsidiary requires exactly one active group parent",
                ));
            }
        } else if kind == 28 {
            if r.fixed::<{ ALLOCATION_FORMAT.len() }>("consolidation.allocation_format")?
                .as_slice()
                != ALLOCATION_FORMAT
            {
                return Err(invalid("unsupported acquisition-allocation control"));
            }
            let parent = r.fixed::<16>("consolidation.allocation_parent")?;
            let subsidiary = r.fixed::<16>("consolidation.allocation_subsidiary")?;
            let acquisition_date = r.i32("consolidation.allocation_date")?;
            let unit_id = r.u32("consolidation.allocation_unit")?;
            let ownership_bps = r.u16("consolidation.allocation_bps")?;
            let consideration_mantissa = r.i128("consolidation.allocation_consideration")?;
            let historical_equity_mantissa =
                r.i128("consolidation.allocation_historical_equity")?;
            let goodwill_account_id = r
                .present("consolidation.allocation_has_goodwill_account")?
                .then(|| r.u128("consolidation.allocation_goodwill_account"))
                .transpose()?;
            let goodwill_mantissa = r.i128("consolidation.allocation_goodwill")?;
            let evidence_oid = r.fixed::<32>("consolidation.allocation_evidence_oid")?;
            let count = r.count(256, 53, "consolidation.allocation_components")?;
            let mut components = Vec::with_capacity(count);
            for _ in 0..count {
                let entity_id = r.fixed::<16>("consolidation.allocation_comp_entity")?;
                let account_id = r.u128("consolidation.allocation_comp_account")?;
                let side = r.u8("consolidation.allocation_comp_side")?;
                let mantissa = r.i128("consolidation.allocation_comp_mantissa")?;
                let label = text(&mut r, 256, "consolidation.allocation_comp_label")?.to_string();
                components.push(AcquisitionComponent {
                    entity_id,
                    account_id,
                    side,
                    mantissa,
                    label,
                });
            }
            r.finish("consolidation acquisition-allocation control")?;
            if parent == subsidiary
                || !(1..=10_000).contains(&ownership_bps)
                || consideration_mantissa <= 0
                || historical_equity_mantissa <= 0
                || goodwill_mantissa < 0
                || (goodwill_mantissa > 0 && goodwill_account_id.is_none())
                || evidence_oid == [0; 32]
            {
                return Err(invalid("invalid acquisition-allocation control bounds"));
            }
            if !info.evidence.iter().any(|(oid, _, _)| oid == &evidence_oid) {
                return Err(invalid(
                    "acquisition-allocation control does not bind its cited evidence OID",
                ));
            }
            if acquisition_date <= through {
                allocations.insert(
                    (parent, subsidiary, unit_id),
                    AcquisitionAllocation {
                        parent,
                        subsidiary,
                        acquisition_date,
                        unit_id,
                        ownership_bps,
                        consideration_mantissa,
                        historical_equity_mantissa,
                        goodwill_account_id,
                        goodwill_mantissa,
                        components,
                        evidence_oid,
                    },
                );
            }
        }
    }
    for start in parents.keys() {
        let mut seen = BTreeSet::new();
        let mut cursor = start;
        while let Some((parent, _)) = parents.get(cursor) {
            if !seen.insert(cursor) {
                return Err(invalid("ownership contains a cycle"));
            }
            cursor = parent;
        }
    }
    let mut roles: BTreeMap<String, Vec<u128>> = BTreeMap::new();
    for ((role, account), assigned) in latest {
        if !assigned || !ROLES.contains(&role.as_str()) {
            continue;
        }
        let metadata = &schema.accounts[&account];
        if !metadata.is_leaf || !role_types[&role].contains(&metadata.account_type) {
            return Err(invalid(format!(
                "active {role} role requires an admitted posting account"
            )));
        }
        roles.entry(role).or_default().push(account);
    }
    // Membership is derived from this book's own declared entity codes.
    if members
        .iter()
        .any(|(code, id)| *id != legal_entity(book, code))
    {
        return Err(invalid(
            "group member identity differs from the declared book",
        ));
    }
    Ok(History {
        parents,
        roles,
        allocations,
    })
}

fn role<'a>(history: &'a History, name: &str) -> &'a [u128] {
    history.roles.get(name).map_or(&[], Vec::as_slice)
}
fn single_role(history: &History, name: &str, needed: bool) -> Result<Option<u128>, ReportError> {
    match role(history, name) {
        [] if !needed => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(invalid(format!(
            "consolidation needs one unambiguous {name} account"
        ))),
    }
}

fn ownership(
    history: &History,
    members: &BTreeMap<String, Entity>,
    stock: &Balances,
    functional_base_unit: Option<u32>,
) -> Result<Vec<Ownership>, ReportError> {
    let partial = history.parents.values().any(|(_, bps)| *bps < 10_000);
    let nci = single_role(history, "noncontrolling_interest", partial)?;
    let nci_income = single_role(history, "noncontrolling_interest_income", partial)?;
    let capital = role(history, "contributed_capital");
    let investments = role(history, "investment_in_subsidiary");
    if !history.parents.is_empty() && (capital.is_empty() || investments.is_empty()) {
        return Err(invalid(
            "subsidiaries require capital and investment account roles",
        ));
    }
    let investment_accounts: BTreeSet<_> = investments.iter().copied().collect();
    let mut carried: BTreeMap<Entity, BTreeSet<u128>> = BTreeMap::new();
    for (&(entity, account, _), &(debits, credits)) in stock {
        if debits != credits && investment_accounts.contains(&account) {
            carried.entry(entity).or_default().insert(account);
        }
    }
    let mut links = Vec::with_capacity(history.parents.len());
    for (subsidiary, (parent, bps)) in &history.parents {
        let parent = members[parent];
        let sub_entity = members[subsidiary];
        let investment = match carried.get(&parent) {
            None => investments[0],
            Some(accounts) if accounts.len() == 1 => *accounts.first().expect("one account"),
            _ => return Err(invalid("one parent carries several investment accounts")),
        };
        let matching_allocs: Vec<_> = history
            .allocations
            .iter()
            .filter(|((p, s, _), _)| *p == parent && *s == sub_entity)
            .map(|(_, alloc)| alloc)
            .collect();
        let acquisition_allocation = match matching_allocs.as_slice() {
            [] => None,
            [alloc] => {
                if alloc.ownership_bps != *bps {
                    return Err(invalid(
                        "acquisition allocation ownership_bps disagrees with active OWNS stake",
                    ));
                }
                if let Some(base_unit) = functional_base_unit
                    && alloc.unit_id != base_unit
                {
                    return Err(invalid(
                        "acquisition allocation unit disagrees with functional base unit",
                    ));
                }
                Some((*alloc).clone())
            }
            _ => {
                return Err(invalid(
                    "ownership link has active acquisition allocations across multiple units",
                ));
            }
        };
        links.push(Ownership {
            parent,
            subsidiary: sub_entity,
            bps: *bps,
            investment,
            capital: capital.to_vec(),
            nci,
            nci_income,
            acquisition_allocation,
        });
    }
    links.sort_by_key(|link| (link.parent, link.subsidiary));
    Ok(links)
}

fn add_balance(
    balances: &mut Balances,
    key: (Entity, u128, u32),
    debit: bool,
    amount: i128,
) -> Result<(), ReportError> {
    if amount < 0 {
        return Err(invalid("negative source amount"));
    }
    let cell = balances.entry(key).or_default();
    if debit {
        cell.0 = add(cell.0, amount)?;
    } else {
        cell.1 = add(cell.1, amount)?;
    }
    if balances.len() > 2_000_000 {
        return Err(failed(
            "bounded_input",
            "consolidation source exceeds two million cells",
        ));
    }
    Ok(())
}

/// The periods one replayed group column folds, under its label. A month
/// is its own code alone; a range column (fa-zynl) also needs one ownership
/// on each of its days, and returns its run in the month's native encoding
/// for [`replay_range`] to frame.
#[derive(Clone, Copy)]
pub(super) struct Column<'a> {
    pub(super) label: &'a str,
    pub(super) periods: &'a [String],
    pub(super) range: bool,
}

impl Column<'_> {
    /// One period under its own code. As the producer's
    /// `ConsolidationSpan::is_month`, such a column of a range certificate
    /// keeps the month's ownership rule: the last day's, with no check of
    /// the days before it.
    fn is_month(&self) -> bool {
        matches!(self.periods, [only] if only == self.label)
    }
}

/// Replay each column of a range certificate and frame them as
/// `fa:consolidation:v2` (or `fa:functional-consolidation:v2`): each
/// column's periods, then its native run.
#[allow(clippy::too_many_arguments)]
pub(super) fn replay_range(
    cert: &Certificate<'_>,
    columns: &[Column<'_>],
    units: &[u32],
    role_types: &BTreeMap<String, Vec<u8>>,
    book_bytes: &[u8],
    valuation: Option<&functional::ConsolidationAmounts>,
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    visible_migrations: &BTreeSet<u64>,
) -> Result<(Vec<VerifiedConsolidation>, Vec<u8>), ReportError> {
    let mut reports = Vec::new();
    let mut runs = Vec::new();
    for column in columns {
        if !column.range {
            return Err(invalid("a range certificate replays range columns"));
        }
        let (report, run) = replay(
            cert,
            *column,
            units,
            role_types,
            book_bytes,
            valuation,
            schema,
            envelopes,
            records,
            legs,
            infos,
            visible_migrations,
        )?;
        reports.push(report);
        runs.push(run);
    }
    let mut output = Writer::default();
    match reports.first().and_then(|report| report.base_unit) {
        Some(base) if cert.functional => {
            output
                .fixed(FUNCTIONAL_RANGE_OUTPUT_FORMAT)
                .u32(base)
                .bytes(b"retained-base-amounts");
        }
        None if !cert.functional => {
            output.fixed(RANGE_OUTPUT_FORMAT);
        }
        _ => {
            return Err(invalid(
                "a range's valuation basis differs from its certificate",
            ));
        }
    }
    output.count(columns.len());
    for (column, run) in columns.iter().zip(&runs) {
        output.count(column.periods.len());
        for period in column.periods {
            output.bytes(period.as_bytes());
        }
        output.bytes(run);
    }
    if output.buf.len() > super::MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "consolidated output exceeds 64 MiB",
        ));
    }
    Ok((reports, output.buf))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn replay(
    cert: &Certificate<'_>,
    column: Column<'_>,
    units: &[u32],
    role_types: &BTreeMap<String, Vec<u8>>,
    book_bytes: &[u8],
    valuation: Option<&functional::ConsolidationAmounts>,
    schema: &metadata::Schema,
    envelopes: &[LeafEnvelope],
    records: &[(usize, &[u8])],
    legs: &[Vec<Leg>],
    infos: &BTreeMap<usize, metadata::EntryInfo<'_>>,
    visible_migrations: &BTreeSet<u64>,
) -> Result<(VerifiedConsolidation, Vec<u8>), ReportError> {
    let functional_amounts = valuation.map(|valuation| &valuation.by_entry);
    if cert.branch != [0; 16] || cert.functional != functional_amounts.is_some() {
        return Err(invalid(
            "consolidation requires trunk and its exact valuation basis",
        ));
    }
    if units.is_empty() || units.len() > 4096 || !units.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(invalid(
            "consolidation requires the canonical complete unit universe",
        ));
    }
    let spec = functional::BookParameters::read_with_time_policy(
        book_bytes,
        &cert.book,
        cert.time_selection.is_some(),
    )?;
    if spec.entities.len() < 2
        || spec.entities.len() != spec.entity_names.len()
        || !schema.calendar_matches(&spec.calendar)
        || !units.contains(&spec.base)
    {
        return Err(invalid(
            "Book parameters do not describe a supported multi-entity book",
        ));
    }
    let members: BTreeMap<_, _> = spec
        .entity_names
        .keys()
        .map(|code| (code.clone(), legal_entity(&cert.book, code)))
        .collect();
    if spec
        .entities
        .values()
        .any(|code| !members.contains_key(code))
    {
        return Err(invalid("entity names and dimension identities disagree"));
    }
    let period = column.label;
    let (from, through) = schema.bounds(column.periods)?;
    let selected_units = if cert.functional {
        vec![spec.base]
    } else {
        units.to_vec()
    };
    let unit_set: BTreeSet<_> = units.iter().copied().collect();
    let mut identities = BTreeMap::new();
    for (&index, info) in infos {
        let envelope = envelopes
            .get(index)
            .ok_or_else(|| invalid("source envelope is absent"))?;
        if envelope.commit_seq > cert.known_at {
            return Err(invalid(
                "consolidation source extends beyond its certificate",
            ));
        }
        if envelope.class == 12 && !visible_migrations.contains(&(index as u64)) {
            continue;
        }
        for identity in info.identities() {
            if identities
                .insert(identity, index)
                .is_some_and(|previous| previous != index)
            {
                return Err(invalid("duplicate source identity"));
            }
        }
    }
    let history = controls(
        &cert.book,
        &members,
        (column.range && !column.is_month()).then_some(from),
        through,
        role_types,
        schema,
        envelopes,
        infos,
    )?;
    let declared = if matches!(
        cert.selection,
        super::Selection::DeclaredConsolidation(_) | super::Selection::ConsolidationRange(_)
    ) {
        declared::fold(
            &spec,
            &members,
            schema,
            column.periods,
            through,
            functional_amounts,
            envelopes,
            records,
            legs,
            infos,
            &identities,
        )?
    } else {
        declared::Population::default()
    };
    let mut stock = Balances::new();
    let mut activity = Balances::new();
    let (mut stock_sources, mut activity_sources) = (Vec::new(), Vec::new());
    let mut lineage = statement::Lineage::default();
    let mut ordered: Vec<_> = infos.iter().collect();
    ordered.sort_by_key(|(index, info)| (envelopes[**index].commit_seq, info.identity));
    for (&index, info) in ordered {
        let envelope = &envelopes[index];
        let source_legs = legs
            .get(index)
            .ok_or_else(|| invalid("source legs are absent"))?;
        if source_legs.is_empty()
            || envelope.class == 2
            || envelope.class == 12 && !visible_migrations.contains(&(index as u64))
        {
            continue;
        }
        let day = envelope
            .effective_day
            .ok_or_else(|| invalid("monetary source has no effective date"))?;
        if day > through {
            continue;
        }
        let (length, record) = records
            .get(index)
            .ok_or_else(|| invalid("source record is absent"))?;
        let proposal = record
            .get(..*length)
            .ok_or_else(|| invalid("source proposal length differs"))?;
        let details = proposal_leg_details(proposal)?;
        if details.len() != source_legs.len() {
            return Err(invalid("source dimensions and legs differ"));
        }
        let valued = functional_amounts
            .map(|amounts| {
                amounts
                    .get(&index)
                    .filter(|values| values.len() == source_legs.len())
                    .ok_or_else(|| invalid("independently checked functional source is absent"))
            })
            .transpose()?;
        let in_period = column.periods.contains(&schema.entry_period(info, day)?);
        let original = if in_period {
            statement::origin(index, envelopes, infos, &identities, &mut lineage)?
        } else {
            index
        };
        let include_income = in_period && envelope.class != 8 && envelopes[original].class != 8;
        if include_income && envelopes[original].class == 12 {
            let original_day = envelopes[original]
                .effective_day
                .ok_or_else(|| invalid("migration source has no date"))?;
            let original_period = schema.entry_period(&infos[&original], original_day)?;
            if schema.period_kind(&original_period)? == 3 {
                return Err(invalid(
                    "a migrated Closing-period source does not retain its original accounting class",
                ));
            }
        }
        stock_sources.push(index);
        if include_income {
            activity_sources.push(index);
        }
        let mut entry_totals: BTreeMap<(Entity, u32), (i128, i128)> = BTreeMap::new();
        for (ordinal, (leg, detail)) in source_legs.iter().zip(&details).enumerate() {
            let account = schema
                .accounts
                .get(&leg.account)
                .ok_or_else(|| invalid("source names an undeclared account"))?;
            if !account.is_leaf || !unit_set.contains(&leg.unit) {
                return Err(invalid(
                    "source names a summary account or unregistered unit",
                ));
            }
            let value = detail
                .dimensions
                .iter()
                .find(|(kind, _)| *kind == 1)
                .map(|(_, value)| value)
                .ok_or_else(|| invalid("multi-entity source has no legal-entity dimension"))?;
            let code = spec
                .entities
                .get(value)
                .ok_or_else(|| invalid("source names an undeclared legal entity"))?;
            let entity = members[code];
            let (unit, amount) = match valued.map(|values| values[ordinal]) {
                Some(Some(amount)) => (spec.base, amount),
                // Hours or shares are not money: a functional group report
                // leaves them out. Foreign money without its value is
                // admitted below, for the balances and for the period apart.
                Some(None) => continue,
                None => (leg.unit, leg.mantissa),
            };
            if amount < 0 {
                return Err(invalid("source has a negative amount"));
            }
            add_balance(&mut stock, (entity, leg.account, unit), leg.debit, amount)?;
            if include_income {
                add_balance(
                    &mut activity,
                    (entity, leg.account, unit),
                    leg.debit,
                    amount,
                )?;
            }
            if account.account_type <= 5 {
                let total = entry_totals.entry((entity, unit)).or_default();
                if leg.debit {
                    total.0 = add(total.0, amount)?;
                } else {
                    total.1 = add(total.1, amount)?;
                }
            }
        }
        if entry_totals
            .values()
            .any(|(debits, credits)| debits != credits)
        {
            return Err(invalid(
                "source entry fails monetary balance by legal entity and unit",
            ));
        }
    }
    if let Some(valuation) = valuation {
        valuation.unvalued.admit(stock_sources)?;
        valuation.unvalued.admit(activity_sources)?;
    }
    let links = ownership(
        &history,
        &members,
        &stock,
        cert.functional.then_some(spec.base),
    )?;
    // Bound the product of independently bounded inputs before deriving any
    // ownership allocations. A small book with many zero-valued units and
    // capital-role accounts must not create an unbounded verification loop.
    let work = selected_units
        .len()
        .checked_mul(links.len())
        .and_then(|value| {
            value.checked_mul(
                role(&history, "contributed_capital")
                    .len()
                    .saturating_add(8),
            )
        });
    if work.is_none_or(|work| work > 2_000_000) {
        return Err(failed(
            "bounded_input",
            "consolidation ownership expansion exceeds two million terms",
        ));
    }
    let intercompany: BTreeSet<_> = role(&history, "intercompany")
        .iter()
        .chain(role(&history, "intercompany_activity"))
        .copied()
        .collect();
    let mut calculated = math::derive(
        schema,
        &selected_units,
        &members,
        &links,
        &intercompany,
        &stock,
        &activity,
        &declared.stock,
        &declared.income,
    )?;
    let at = (&cert.book, &cert.branch, cert.known_at);
    let (balance_sheet, bs_bytes) = statements::build(
        statements::Fold::Stock,
        at,
        period,
        column.periods,
        from,
        through,
        &selected_units,
        schema,
        &calculated.stock,
    )?;
    let (income_statement, is_bytes) = statements::build(
        statements::Fold::Activity,
        at,
        period,
        column.periods,
        from,
        through,
        &selected_units,
        schema,
        &calculated.activity,
    )?;
    for equity in &mut calculated.equity {
        let actual = balance_sheet
            .lines
            .iter()
            .find(|line| line.code == "total_equity" && line.unit == equity.unit_id)
            .and_then(|line| line.amounts.first())
            .copied()
            .ok_or_else(|| invalid("consolidated balance sheet omits total equity"))?;
        if actual != equity.consolidated_total_equity {
            return Err(invalid(
                "consolidated equity does not reconcile to its member and elimination sources",
            ));
        }
        equity.controlling_interest_equity =
            subtract(actual, equity.non_controlling_interest_equity)?;
    }
    let run = run_bytes(
        at,
        period,
        &declared.stock,
        &calculated,
        &bs_bytes,
        &is_bytes,
    )?;
    let report = VerifiedConsolidation {
        book_id: cert.book,
        branch_id: cert.branch,
        known_at: cert.known_at,
        period: period.to_string(),
        effective_through: through,
        base_unit: cert.functional.then_some(spec.base),
        rounding_law: "HalfEven",
        members: spec
            .entity_names
            .into_iter()
            .map(|(code, name)| {
                let (parent, ownership_bps) = history
                    .parents
                    .get(&code)
                    .map_or((None, None), |(parent, bps)| {
                        (Some(parent.clone()), Some(*bps))
                    });
                ConsolidationMember {
                    code,
                    name,
                    parent,
                    ownership_bps,
                }
            })
            .collect(),
        matched_pairs: declared.stock,
        eliminations: calculated.eliminations,
        income_eliminations: calculated.income_eliminations,
        equity_reconciliations: calculated.equity,
        balance_sheet,
        income_statement,
        run_digest: framed_hash(RUN_FORMAT, &[&run]),
        book_parameters_source: PARAMETERS_SOURCE,
    };
    let mut output = Writer::default();
    output
        .fixed(OUTPUT_FORMAT)
        .bytes(period.as_bytes())
        .u64(cert.known_at)
        .i32(through)
        .count(report.members.len());
    for member in &report.members {
        output
            .bytes(member.code.as_bytes())
            .bytes(member.name.as_bytes())
            .u8(u8::from(member.parent.is_some()));
        if let Some(parent) = &member.parent {
            output.bytes(parent.as_bytes());
        }
        output.u8(u8::from(member.ownership_bps.is_some()));
        if let Some(bps) = member.ownership_bps {
            output.u16(bps);
        }
    }
    output.bytes(b"HalfEven").bytes(&run);
    // A range column keeps the native run; replay_range frames the columns.
    if cert.functional && !column.range {
        let mut wrapper = Writer::default();
        wrapper
            .fixed(FUNCTIONAL_OUTPUT_FORMAT)
            .u32(spec.base)
            .bytes(b"retained-base-amounts")
            .bytes(&output.buf);
        output = wrapper;
    }
    if output.buf.len() > super::MAX_REPORT_BUNDLE_BYTES {
        return Err(failed(
            "bounded_input",
            "consolidated output exceeds 64 MiB",
        ));
    }
    Ok((report, output.buf))
}

fn run_bytes(
    (book, branch, known_at): (&Entity, &Entity, u64),
    period: &str,
    pairs: &[ConsolidationPair],
    calculated: &math::Calculation,
    balance_sheet: &[u8],
    income_statement: &[u8],
) -> Result<Vec<u8>, ReportError> {
    let mut w = Writer::default();
    w.fixed(RUN_FORMAT)
        .fixed(book)
        .fixed(branch)
        .u64(known_at)
        .bytes(period.as_bytes())
        .count(pairs.len());
    for pair in pairs {
        w.bytes(pair.pair_key.as_bytes())
            .u8(pair.kind.tag())
            .u32(pair.unit_id)
            .fixed(&pair.entity_a)
            .u128(pair.account_a)
            .i128(pair.entity_a_net)
            .fixed(&pair.entity_b)
            .u128(pair.account_b)
            .i128(pair.entity_b_net);
        if let Some((diff_acct, diff_delta)) = pair.difference_leg {
            w.u8(1).u128(diff_acct).i128(diff_delta);
        } else {
            w.u8(0);
        }
    }
    for entries in [&calculated.eliminations, &calculated.income_eliminations] {
        w.count(entries.len());
        for entry in entries {
            w.bytes(entry.code.as_bytes())
                .bytes(entry.description.as_bytes())
                .u32(entry.unit_id)
                .count(entry.legs.len());
            for leg in &entry.legs {
                w.fixed(&leg.entity_id)
                    .u128(leg.account_id)
                    .u32(leg.unit_id)
                    .i128(leg.debits)
                    .i128(leg.credits);
            }
            if w.buf.len() > super::MAX_REPORT_BUNDLE_BYTES {
                return Err(failed(
                    "bounded_input",
                    "consolidation eliminations exceed 64 MiB",
                ));
            }
        }
    }
    w.count(calculated.equity.len());
    for equity in &calculated.equity {
        w.u32(equity.unit_id)
            .i128(equity.parent_total_equity)
            .i128(equity.subsidiaries_total_equity)
            .i128(equity.equity_eliminations)
            .i128(equity.non_controlling_interest_equity)
            .i128(equity.controlling_interest_equity)
            .i128(equity.consolidated_total_equity);
    }
    w.bytes(balance_sheet).bytes(income_statement);
    Ok(w.buf)
}

/// Reporting-currency inputs independently reconstructed from the source
/// packet. No amounts from the claimed group output enter this calculation.
#[derive(Default)]
pub(crate) struct GroupInputs<'a> {
    pub accounts: BTreeMap<u128, GroupAccount<'a>>,
    pub stock_pairs: Vec<ConsolidationPair>,
    pub income_pairs: Vec<ConsolidationPair>,
    stock: Balances,
    activity: Balances,
    ownership: Vec<Ownership>,
    openings: Vec<ConsolidationElimination>,
    closed: Vec<ConsolidationElimination>,
}

impl GroupInputs<'_> {
    pub(crate) fn owner(
        &mut self,
        parent: Entity,
        subsidiary: Entity,
        bps: u16,
        investment: u128,
        capital: Vec<u128>,
        [nci, nci_income]: [Option<u128>; 2],
    ) {
        self.ownership.push(Ownership {
            parent,
            subsidiary,
            bps,
            investment,
            capital,
            nci,
            nci_income,
            // Native translated runs disallow acquisition allocations.
            acquisition_allocation: None,
        });
    }

    pub(crate) fn record(
        &mut self,
        activity: bool,
        entity: Entity,
        account: u128,
        unit: u32,
        [debits, credits]: [i128; 2],
    ) -> Result<(), ReportError> {
        if !self.accounts.account(account)?.is_leaf {
            return Err(invalid("mapped contribution requires a leaf account"));
        }
        let balances = if activity {
            &mut self.activity
        } else {
            &mut self.stock
        };
        let key = (entity, account, unit);
        add_balance(balances, key, true, debits)?;
        add_balance(balances, key, false, credits)
    }

    pub(crate) fn record_net(
        &mut self,
        activity: bool,
        entity: Entity,
        account: u128,
        unit: u32,
        net: i128,
    ) -> Result<(), ReportError> {
        if net == 0 {
            return Ok(());
        }
        let gross = if net < 0 { [0, negate(net)?] } else { [net, 0] };
        self.record(activity, entity, account, unit, gross)
    }

    /// A carried income pair may reverse across both nominal and retained
    /// accounts. It must have zero aggregate impact on group equity.
    pub(crate) fn reverse_carry(
        &mut self,
        key: &str,
        unit: u32,
        opening: Option<[u128; 2]>,
        portions: &[(Entity, u128, i128)],
    ) -> Result<(), ReportError> {
        let mut legs = Vec::new();
        for &(entity, account, net) in portions {
            let target = self.accounts.account(account)?;
            if !target.is_leaf || !matches!(target.account_type, 3..=5) {
                return Err(invalid(
                    "carried income requires a nominal or retained account",
                ));
            }
            math::reversing(&mut legs, entity, account, unit, net)?;
        }
        if legs.is_empty() {
            return Ok(());
        }
        let (entries, code, description) = match opening {
            Some([a, b]) => (
                &mut self.openings,
                format!("ELIM-IC-OPENING-{key}-U{unit}"),
                format!(
                    "Prior income from reciprocal pair {key} (source accounts {a:032x}/{b:032x}) at its retained reporting-currency carrying amounts"
                ),
            ),
            None => (
                &mut self.closed,
                format!("ELIM-IC-STOCK-{key}-U{unit}"),
                format!(
                    "Complete reciprocal income-pair stock {key} at its nominal and retained carrying accounts"
                ),
            ),
        };
        entries.push(math::balanced(ConsolidationElimination {
            code,
            description,
            unit_id: unit,
            legs,
        })?);
        Ok(())
    }

    pub(crate) fn verify_financials(
        &self,
        coordinate: &statements::GroupCoordinate<'_>,
        entities: impl Iterator<Item = Entity>,
        claimed: &[u8],
        nci: i128,
    ) -> Result<(), ReportError> {
        let members = entities.map(|id| (entity_hex(&id), id)).collect();
        let units = [coordinate.unit];
        let mut calculated = math::derive(
            &self.accounts,
            &units,
            &members,
            &self.ownership,
            &BTreeSet::new(),
            &self.stock,
            &self.activity,
            &self.stock_pairs,
            &self.income_pairs,
        )?;
        let [equity] = calculated.equity.as_slice() else {
            return Err(invalid("expected one reporting currency"));
        };
        let expected_nci = equity.non_controlling_interest_equity;
        if expected_nci != nci {
            return Err(invalid(format!(
                "NCI equity expected {expected_nci}, observed {nci}"
            )));
        }
        // NCI is attributed from member balances before the reciprocal
        // reversals. These balanced stock-only legs cannot affect income.
        let extra = self.openings.iter().chain(&self.closed);
        for entry in extra.clone() {
            math::apply(&mut calculated.stock, entry)?;
        }
        let index = self.stock_pairs.len();
        calculated.eliminations.splice(index..index, extra.cloned());
        let period =
            std::str::from_utf8(coordinate.period).map_err(|_| invalid("invalid group period"))?;
        let at = (&coordinate.book, &coordinate.branch, coordinate.known_at);
        let statement = |fold, totals| {
            statements::build(
                fold,
                at,
                period,
                &[period.to_string()],
                coordinate.from,
                coordinate.through,
                &units,
                &self.accounts,
                totals,
            )
            .map(|(_, bytes)| bytes)
        };
        let balance = statement(statements::Fold::Stock, &calculated.stock)?;
        let income = statement(
            statements::Fold::ProjectedIncome(&self.activity),
            &calculated.activity,
        )?;
        let expected = run_bytes(
            at,
            period,
            &self.stock_pairs,
            &calculated,
            &balance,
            &income,
        )?;
        if expected != claimed {
            let offset = expected
                .iter()
                .zip(claimed)
                .take_while(|(a, b)| a == b)
                .count();
            let section = if offset >= expected.len() - income.len() {
                "income statement"
            } else if offset >= expected.len() - income.len() - 4 - balance.len() {
                "balance sheet"
            } else {
                "pair, elimination or equity reconciliation"
            };
            return Err(invalid(format!(
                "{section} differs from member folds at financial byte {offset}"
            )));
        }
        Ok(())
    }
}
