//! Independently check the original member folds committed before translation.
//! These are computation inputs. Their provenance still needs trusted pins.

use super::{
    GroupCoordinate, MAX_GROUP_BYTES, MAX_LINES, MultiBookVerifyError as Error,
    VerifiedIntercompanyCarry, add, domain_digest_one, fail, plan, sub,
    verify_ownership_partition_bps,
};
use crate::report::{
    ConsolidationPair, ConsolidationPairKind, GroupAccount, GroupInputs, ReportError,
};
use crate::{blake3::hash_parts, codec::Reader};
use std::collections::{BTreeMap, BTreeSet};

const INPUT: &[u8] = b"fa:multi-book-consolidation-input:v1";
const ADJUSTMENTS: &[u8] = b"fa:multi-book-group-adjustments:v1";
const ADJUSTED: &[u8] = b"fa:multi-book-adjusted-input:v1";
const CLOSING: &[u8] = b"fa:multi-book-income-closing-source:v1";
const CTA: &[u8] = b"fa:multi-book-cta-report-account:v1";
/// Input suffix naming pair parts on FX valuation accounts (`fa-zx30`).
const VALUATION: &[u8] = b"fa:multi-book-intercompany-valuation:v1";
const MAX_ACCOUNTS: usize = 1_000_000;
type Entity = [u8; 16];
type Chart = BTreeMap<u128, u8>;
type Balances = BTreeMap<u128, [i128; 2]>;

fn invalid(message: impl Into<String>) -> Error {
    fail("multi_book_sources", message)
}

fn text<'a>(r: &mut Reader<'a>, limit: usize) -> Result<&'a str, Error> {
    std::str::from_utf8(r.bytes(limit, "source.text")?).map_err(|_| invalid("invalid source text"))
}

fn computation(e: ReportError) -> Error {
    fail("multi_book_group_replay", e.to_string())
}

fn chart<'a>(r: &mut Reader<'a>, mut inputs: Option<&mut GroupInputs<'a>>) -> Result<Chart, Error> {
    let mut result = Chart::new();
    let mut codes = BTreeSet::new();
    for _ in 0..r.count(MAX_ACCOUNTS, 26, "source.chart")? {
        let id = r.u128("source.account")?;
        let code = text(r, 64)?;
        let name = text(r, 1024)?;
        let kind = r.u8("source.kind")?;
        let leaf = r.present("source.leaf")?;
        if code.trim().is_empty()
            || !codes.insert(code)
            || !(1..=8).contains(&kind)
            || result.last_key_value().is_some_and(|(last, _)| *last >= id)
        {
            return Err(invalid("invalid or unordered chart"));
        }
        result.insert(id, if leaf { kind } else { 0 });
        if let Some(inputs) = &mut inputs {
            inputs.accounts.insert(
                id,
                GroupAccount {
                    code,
                    name,
                    account_type: kind,
                    is_leaf: leaf,
                },
            );
        }
    }
    Ok(result)
}

fn balances(
    r: &mut Reader<'_>,
    accounts: &Chart,
    unit: u32,
    mapping: Option<&BTreeMap<u128, u128>>,
    stock: bool,
) -> Result<Balances, Error> {
    let mut rows = Balances::new();
    // Gross turnover across a million accounts can exceed one u128. The
    // carry count is bounded by the row count, regardless of unit scale.
    let mut totals = [(0u128, 0usize); 2];
    for _ in 0..r.count(MAX_ACCOUNTS, 52, "source.balances")? {
        let id = r.u128("source.account")?;
        let currency = r.u32("source.unit")?;
        let gross = [r.i128("source.debit")?, r.i128("source.credit")?];
        let kind = accounts.get(&id).copied().unwrap_or_default();
        if kind == 0
            || currency != unit
            || gross.iter().any(|v| *v < 0)
            || rows.last_key_value().is_some_and(|(last, _)| *last >= id)
            || (gross != [0, 0] && mapping.is_some_and(|map| !map.contains_key(&id)))
        {
            return Err(invalid(format!("invalid balance for account {id}")));
        }
        if stock && kind <= 5 {
            for ((low, high), amount) in totals.iter_mut().zip(gross) {
                let (sum, carry) = low.overflowing_add(amount.unsigned_abs());
                *low = sum;
                *high += usize::from(carry);
            }
        }
        rows.insert(id, gross);
    }
    if totals[0] != totals[1] {
        return Err(invalid("member stock does not balance"));
    }
    Ok(rows)
}

// Consume each endpoint before translating the residual. A net alone is
// insufficient because rounding happens separately for each contribution.
fn consume(rows: &mut Balances, account: u128, amount: i128) -> Result<(), Error> {
    if amount != 0 {
        let bucket = &mut rows.entry(account).or_default()[usize::from(amount < 0)];
        *bucket = bucket
            .checked_sub(
                amount
                    .checked_abs()
                    .ok_or_else(|| invalid("invalid contribution"))?,
            )
            .filter(|left| *left >= 0)
            .ok_or_else(|| invalid(format!("insufficient gross balance for account {account}")))?;
    }
    Ok(())
}

/// A line carrying a counterparty's recorded amount: account, kind,
/// functional and reporting nets, and that pair's evidence digest.
type RecordedLine = (u128, u8, i128, i128, [u8; 32]);

#[derive(Default)]
struct Lines {
    ordinary: BTreeMap<(u128, u8, i128), usize>,
    recorded: BTreeSet<RecordedLine>,
}

impl Lines {
    fn expect(&mut self, id: u128, kind: u8, amount: i128) -> Result<(), Error> {
        if amount != 0 {
            if self.ordinary.len() >= MAX_LINES {
                return Err(invalid("too many distinct functional contributions"));
            }
            *self.ordinary.entry((id, kind, amount)).or_default() += 1;
        }
        Ok(())
    }

    fn expect_recorded(&mut self, line: RecordedLine) -> Result<(), Error> {
        // Evidence is unique per pair, so one pair adds at most one line.
        if !self.recorded.insert(line) {
            return Err(invalid("repeated recorded pair line"));
        }
        Ok(())
    }

    fn take_recorded(&mut self, line: RecordedLine) -> Result<(), Error> {
        if !self.recorded.remove(&line) {
            return Err(fail(
                "multi_book_recorded_amount",
                format!(
                    "account {} line is not the recorded line of the pair its evidence names",
                    line.0
                ),
            ));
        }
        Ok(())
    }

    fn take(&mut self, account: u128, kind: u8, amount: i128) -> Result<(), Error> {
        let key = (account, kind, amount);
        let count = self.ordinary.get_mut(&key).ok_or_else(|| {
            invalid(format!(
                "functional contribution differs for account {account}"
            ))
        })?;
        *count -= 1;
        if *count == 0 {
            self.ordinary.remove(&key);
        }
        Ok(())
    }
}

struct Endpoint {
    account: u128,
    peer: Entity,
    kind: u8,
    income: i128,
    stock: i128,
    closing: Option<(u128, i128)>,
    /// FX valuation account, stock and income, included in the totals.
    valuation: Option<(u128, i128, i128)>,
}

struct Position {
    source: u128,
    nominal: i128,
    carried: (u128, i128),
    activity: i128,
    /// Translated activity of the item and of its valuation part, each on
    /// its own source account.
    activity_parts: [i128; 2],
    ending: Option<VerifiedIntercompanyCarry>,
}

impl Endpoint {
    /// Account, stock and income of each source account's part: the item,
    /// then its FX valuation part.
    fn parts(&self) -> Result<Vec<(u128, i128, i128)>, Error> {
        let Some((account, stock, income)) = self.valuation else {
            return Ok(vec![(self.account, self.stock, self.income)]);
        };
        Ok(vec![
            (
                self.account,
                sub(self.stock, stock, "pair item stock")?,
                sub(self.income, income, "pair item income")?,
            ),
            (account, stock, income),
        ])
    }

    /// The FX valuation part converted at the closing rate, as its own
    /// statement line is: stock and income, zero without one.
    fn valuation_reporting(&self, plan: &plan::Member) -> Result<(i128, i128), Error> {
        let Some((_, stock, income)) = self.valuation else {
            return Ok((0, 0));
        };
        Ok((
            plan.convert_pair(stock, false)?,
            plan.convert_pair(income, false)?,
        ))
    }

    fn position(
        &self,
        key: &str,
        entity: Entity,
        mapping: &BTreeMap<u128, u128>,
        pricing: Option<&plan::Member>,
        prior: bool,
        attributed: bool,
    ) -> Result<Position, Error> {
        let target = |local| {
            mapping
                .get(&local)
                .copied()
                .ok_or_else(|| invalid("missing pair mapping"))
        };
        let source = target(self.account)?;
        let mut position = Position {
            source,
            nominal: self.stock,
            carried: (source, 0),
            activity: self.income,
            activity_parts: [self.income, 0],
            ending: None,
        };
        let Some(plan) = pricing else {
            if let Some((retained, amount)) = self.closing {
                position.carried = (target(retained)?, amount);
            } else if prior && !attributed {
                position.nominal = self.income;
                position.carried.1 = sub(self.stock, self.income, "domestic prior income")?;
            }
            return Ok(position);
        };
        let recorded = plan.recorded.get(key);
        if self.kind <= 2 {
            if let Some(row) = recorded {
                // The item's own line takes the plan's row; a valuation part
                // is converted on its own line, as without a row.
                let (stock, income) = self.valuation_reporting(plan)?;
                position.nominal = add(row.stock, stock, "recorded pair stock")?;
                position.activity = add(row.income, income, "recorded pair activity")?;
                position.activity_parts = [row.income, income];
                return Ok(position);
            }
            // Each part is converted on its own, as its statement line is.
            let mut nominal = 0;
            let mut parts = [0; 2];
            for (slot, (_, stock, income)) in parts.iter_mut().zip(self.parts()?) {
                nominal = add(
                    nominal,
                    plan.convert_pair(stock, false)?,
                    "translated pair stock",
                )?;
                *slot = plan.convert_pair(income, false)?;
            }
            position.nominal = nominal;
            position.activity = add(parts[0], parts[1], "translated pair activity")?;
            position.activity_parts = parts;
            return Ok(position);
        }
        if plan.closed && self.stock != 0 {
            return Err(invalid("closed income pair retains nominal stock"));
        }
        let opening = plan.openings.get(key);
        let functional = if let Some((_, closed)) = self.closing {
            sub(
                add(self.stock, closed, "closed pair stock")?,
                self.income,
                "prior closed income",
            )?
        } else if plan.closed {
            if attributed || opening.is_some() {
                return Err(invalid("closed carried pair lacks its Closing allocation"));
            }
            0
        } else {
            sub(self.stock, self.income, "prior unclosed income")?
        };
        if opening.map_or(0, |row| row.functional_net) != functional
            || opening.is_some_and(|row| {
                row.account_id != self.account || row.counterparty_entity != self.peer
            })
        {
            return Err(invalid(
                "pair identity or opening functional amount differs from source",
            ));
        }
        let prior_reporting = opening.map_or(0, |row| row.reporting_net);
        let current = match recorded {
            Some(row) => row.income,
            None => plan.convert_pair(self.income, true)?,
        };
        position.activity_parts = [current, 0];
        let ending = add(prior_reporting, current, "pair closing carry")?;
        position.activity = current;
        position.nominal = if plan.closed { 0 } else { current };
        let carried = if attributed && plan.closed {
            ending
        } else {
            prior_reporting
        };
        if carried != 0 {
            position.carried = (target(plan.retained)?, carried);
        }
        position.ending = Some(VerifiedIntercompanyCarry {
            entity_id: entity,
            pair_key: key.into(),
            account_id: self.account,
            counterparty_entity: self.peer,
            functional_net: add(functional, self.income, "functional pair carry")?,
            reporting_net: ending,
        });
        Ok(position)
    }
}

struct Member<'a> {
    snapshot: &'a [u8],
    digest: [u8; 32],
    version: u64,
    book: Entity,
    accounts: Chart,
    mapping: BTreeMap<u128, u128>,
    unit: u32,
    lines: Lines,
    /// Gross stock and activity before the endpoints consume them; after
    /// `settle`, stock keeps only equity accounts.
    stock: Balances,
    income: Balances,
    pairs: BTreeMap<&'a str, Endpoint>,
}

pub(super) struct Sources<'a> {
    coordinate: GroupCoordinate<'a>,
    members: BTreeMap<Entity, Member<'a>>,
    pub nci: BTreeMap<Entity, u16>,
    inputs: GroupInputs<'a>,
    carries: BTreeMap<(Entity, &'a str), VerifiedIntercompanyCarry>,
}

fn coordinate<'a>(r: &mut Reader<'a>, unit: Option<u32>) -> Result<GroupCoordinate<'a>, Error> {
    Ok(GroupCoordinate {
        book: r.fixed("source.book")?,
        branch: r.fixed("source.branch")?,
        known_at: r.u64("source.known_at")?,
        period: r.bytes(32, "source.period")?,
        from: r.i32("source.from")?,
        through: r.i32("source.through")?,
        unit: match unit {
            Some(unit) => unit,
            None => r.u32("source.reporting_unit")?,
        },
    })
}

fn same_coordinate(a: &GroupCoordinate<'_>, b: &GroupCoordinate<'_>) -> bool {
    a.book == b.book
        && a.branch == b.branch
        && a.known_at == b.known_at
        && a.period == b.period
        && a.from == b.from
        && a.through == b.through
        && a.unit == b.unit
}

fn cta_account(book: &Entity, entity: &Entity, target: u128) -> u128 {
    let len = 16_u32.to_le_bytes();
    let hash = hash_parts(
        CTA,
        &[&len, book, &len, entity, &len, &target.to_be_bytes()],
    );
    let mut id = [0; 16];
    id.copy_from_slice(&hash[..16]);
    u128::from_be_bytes(id)
}

impl<'a> Member<'a> {
    fn read(
        r: &mut Reader<'a>,
        body: &'a [u8],
        entity: Entity,
        (group, inputs): (&Chart, &mut GroupInputs<'a>),
        coordinate_group: &GroupCoordinate<'_>,
        pricing: Option<&plan::Member>,
        previous: &mut Entity,
    ) -> Result<Self, Error> {
        let start = body.len() - r.remaining();
        let at = coordinate(r, Some(coordinate_group.unit))?;
        let digest = r.fixed("source.digest")?;
        let snapshot = &body[start..body.len() - r.remaining()];
        let unit = r.u32("source.functional_unit")?;
        if at.book <= *previous
            || at.from != coordinate_group.from
            || at.through != coordinate_group.through
            || pricing.is_some() != (unit != coordinate_group.unit)
        {
            return Err(invalid(
                "member interval, order or translation coverage differs",
            ));
        }
        *previous = at.book;
        let accounts = chart(r, None)?;
        let version = r.u64("source.mapping_version")?;
        let mut mapping = BTreeMap::new();
        for _ in 0..r.count(MAX_ACCOUNTS, 32, "source.mapping")? {
            let id = r.u128("source.local")?;
            let target = r.u128("source.target")?;
            if !accounts
                .get(&id)
                .is_some_and(|k| *k != 0 && Some(k) == group.get(&target))
                || mapping
                    .last_key_value()
                    .is_some_and(|(last, _)| *last >= id)
            {
                return Err(invalid("source mapping changes account kind or order"));
            }
            mapping.insert(id, target);
        }
        let stock = balances(r, &accounts, unit, Some(&mapping), true)?;
        let income = balances(r, &accounts, unit, Some(&mapping), false)?;
        if pricing.is_none() {
            // Reporting-currency members contribute their complete gross
            // folds, before the endpoint coverage checks consume any rows.
            for (activity, rows) in [(false, &stock), (true, &income)] {
                for (local, &gross) in rows {
                    if let Some(&account) = mapping.get(local) {
                        inputs
                            .record(activity, entity, account, unit, gross)
                            .map_err(computation)?;
                    }
                }
            }
        }
        if pricing.is_some_and(|p| p.closed)
            && stock
                .iter()
                .any(|(id, gross)| matches!(accounts.get(id), Some(4 | 5)) && gross[0] != gross[1])
        {
            return Err(invalid("nonzero nominal stock after full Closing"));
        }
        let mut pairs = BTreeMap::new();
        for _ in 0..r.count(4096, 69, "source.pairs")? {
            let key = text(r, 64)?;
            let tag = r.u8("source.pair_kind")?;
            let id = r.u128("source.pair_account")?;
            let peer = r.fixed("source.counterparty")?;
            let balance = r.i128("source.stock_net")?;
            let activity = r.i128("source.income_net")?;
            let kind = accounts.get(&id).copied().unwrap_or_default();
            if key.is_empty()
                || key.trim() != key
                || key.contains('\0')
                || pairs.last_key_value().is_some_and(|(last, _)| *last >= key)
                || !mapping.contains_key(&id)
                || peer == entity
                || !matches!((tag, kind), (1, 1 | 2) | (2, 4 | 5))
            {
                return Err(invalid("invalid source endpoint").pair(key));
            }
            pairs.insert(
                key,
                Endpoint {
                    account: id,
                    peer,
                    kind,
                    income: activity,
                    stock: balance,
                    closing: None,
                    valuation: None,
                },
            );
        }
        Ok(Self {
            snapshot,
            digest,
            version,
            book: at.book,
            accounts,
            mapping,
            unit,
            lines: Lines::default(),
            stock,
            income,
            pairs,
        })
    }

    /// Attach a pair's FX valuation part: a separate account of the item's
    /// type, mapped to the same group account.
    fn value(&mut self, key: &str, part: (u128, i128, i128)) -> Result<(), Error> {
        let (account, stock, income) = part;
        let endpoint = self
            .pairs
            .get_mut(key)
            .ok_or_else(|| invalid("valuation part of an unknown pair").pair(key))?;
        let target = self.mapping.get(&endpoint.account);
        if !matches!(endpoint.kind, 1 | 2)
            || endpoint.valuation.is_some()
            || account == endpoint.account
            || self.accounts.get(&account) != Some(&endpoint.kind)
            || self.mapping.get(&account) != target
            || stock == i128::MIN
            || income == i128::MIN
        {
            return Err(invalid("invalid pair valuation part").pair(key));
        }
        endpoint.valuation = Some(part);
        Ok(())
    }

    /// Consume each endpoint part, then the historical layers, and expect
    /// one functional line per part and per remaining account.
    fn settle(
        &mut self,
        entity: Entity,
        group: &Chart,
        pricing: Option<&plan::Member>,
    ) -> Result<(), Error> {
        if let Some(plan) = pricing
            && let Some(key) = plan
                .recorded
                .keys()
                .find(|key| !self.pairs.contains_key(key.as_str()))
        {
            return Err(invalid("recorded amount for a pair this member does not hold").pair(key));
        }
        for (&key, endpoint) in &self.pairs {
            let tag = if endpoint.kind <= 2 { 1 } else { 2 };
            let recorded = pricing.and_then(|plan| plan.recorded.get(key));
            if recorded.is_some_and(|row| row.tag != tag) {
                return Err(invalid("recorded amount of another kind").pair(key));
            }
            // The item's own line carries the recorded amount; a valuation
            // line (only a receivable or payable has one) is converted like
            // any other line.
            for (part, (account, stock, activity)) in endpoint.parts()?.into_iter().enumerate() {
                let recorded = if part == 0 { recorded } else { None };
                consume(&mut self.stock, account, stock).map_err(|e| e.pair(key))?;
                consume(&mut self.income, account, activity).map_err(|e| e.pair(key))?;
                if pricing.is_none() {
                    continue;
                }
                let functional = if tag == 1 { stock } else { activity };
                match recorded {
                    Some(row) if functional != 0 || row.line_amount() != 0 => {
                        self.lines.expect_recorded((
                            account,
                            endpoint.kind,
                            functional,
                            row.line_amount(),
                            row.evidence,
                        ))?;
                    }
                    Some(_) => {}
                    None => self.lines.expect(account, endpoint.kind, functional)?,
                }
            }
        }
        if let Some(plan) = pricing {
            let cta = cta_account(&self.book, &entity, plan.cta);
            if self.accounts.get(&plan.retained) != Some(&3)
                || group.get(&plan.cta) != Some(&3)
                || self.accounts.contains_key(&cta)
                || self.mapping.values().any(|target| *target == plan.cta)
            {
                return Err(invalid("invalid retained earnings or CTA mapping"));
            }
            self.mapping.insert(cta, plan.cta);
            // Tie every historical layer to gross source stock. The plan
            // separately checks how many lots should appear in this period.
            for (id, net) in plan.equity_lots() {
                if self.accounts.get(&id) != Some(&3) {
                    return Err(invalid("historical layer outside equity"));
                }
                consume(&mut self.stock, id, net)?;
            }
            for (&id, &kind) in &self.accounts {
                let gross = self.stock.get(&id).copied().unwrap_or_default();
                let activity = self.income.get(&id).copied().unwrap_or_default();
                match kind {
                    1 | 2 => self.lines.expect(id, kind, gross[0] - gross[1])?,
                    4 | 5 => self.lines.expect(id, kind, activity[0] - activity[1])?,
                    3 if id != plan.retained && gross != [0, 0] => {
                        return Err(invalid("incomplete historical coverage of equity stock"));
                    }
                    6..=8 if gross[0] != gross[1] || activity[0] != activity[1] => {
                        return Err(invalid("nonmonetary balance in translation"));
                    }
                    _ => {}
                }
            }
        }
        let accounts = &self.accounts;
        self.stock.retain(|id, _| accounts.get(id) == Some(&3));
        Ok(())
    }
}

fn ownership(
    r: &mut Reader<'_>,
    group: &Chart,
    members: &BTreeMap<Entity, Member<'_>>,
    reserved: &mut BTreeSet<u128>,
    inputs: &mut GroupInputs<'_>,
) -> Result<BTreeMap<Entity, u16>, Error> {
    let mut shares = BTreeMap::new();
    let mut parents = BTreeMap::new();
    let mut capital = BTreeSet::new();
    let mut minority = BTreeSet::new();
    let mut previous = None;
    for _ in 0..r.count(members.len(), 58, "source.ownership")? {
        let parent = r.fixed::<16>("source.parent")?;
        let child = r.fixed::<16>("source.child")?;
        let stake = r.u16("source.share")?;
        let investment = r.u128("source.investment")?;
        if !members.contains_key(&parent)
            || !members.contains_key(&child)
            || previous
                .replace((parent, child))
                .is_some_and(|p| p >= (parent, child))
            || parents.insert(child, parent).is_some()
            || group.get(&investment) != Some(&1)
        {
            return Err(invalid("invalid ownership edge or investment account").member(child));
        }
        reserved.insert(investment);
        shares.insert(child, vec![stake]);
        let mut last = None;
        let count = r.count(group.len(), 16, "source.equity")?;
        if count == 0 {
            return Err(invalid("missing subsidiary capital").member(child));
        }
        let mut accounts = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.u128("source.capital")?;
            if last.replace(id).is_some_and(|p| p >= id) || group.get(&id) != Some(&3) {
                return Err(invalid("invalid equity assignment").member(child));
            }
            capital.insert(id);
            accounts.push(id);
        }
        let mut roles = [None; 2];
        for (role, kind) in roles.iter_mut().zip([3, 5]) {
            if r.present("source.nci")? {
                let id = r.u128("source.nci_account")?;
                if group.get(&id) != Some(&kind) {
                    return Err(invalid("invalid NCI account").member(child));
                }
                minority.insert(id);
                *role = Some(id);
            }
        }
        // The native consolidation rule and the independent allocation
        // engine both use registered law 3 (HalfEven).
        if r.u16("source.rounding")? != 3 {
            return Err(invalid("native ownership requires HalfEven").member(child));
        }
        inputs.owner(parent, child, stake, investment, accounts, roles);
    }
    if !capital.is_disjoint(&minority) {
        return Err(invalid("subsidiary capital overlaps NCI equity"));
    }
    reserved.extend(capital);
    reserved.extend(minority);
    for mut node in parents.keys() {
        for _ in 0..parents.len() {
            let Some(parent) = parents.get(node) else {
                break;
            };
            node = parent;
        }
        if parents.contains_key(node) {
            return Err(invalid("ownership cycle").member(*node));
        }
    }
    verify_ownership_partition_bps(&shares)
}

impl<'a> Sources<'a> {
    pub(super) fn decode(
        bytes: &'a [u8],
        expected: [u8; 32],
        plan: &plan::Plan,
    ) -> Result<Self, Error> {
        let mut packet = Reader::new(bytes);
        let body = packet.bytes(MAX_GROUP_BYTES, "source.input")?;
        let adjustments = packet.bytes(MAX_GROUP_BYTES, "source.adjustments")?;
        let closing = packet.bytes(MAX_GROUP_BYTES, "source.closing")?;
        packet.finish("source evidence")?;
        let mut digest = domain_digest_one(INPUT, body);
        if !adjustments.is_empty() {
            let len =
                u32::try_from(adjustments.len()).map_err(|_| invalid("oversized adjustments"))?;
            digest = hash_parts(
                ADJUSTED,
                &[
                    &32u32.to_le_bytes(),
                    &digest,
                    &len.to_le_bytes(),
                    adjustments,
                ],
            );
        }
        if !closing.is_empty() {
            if !closing.starts_with(&digest) {
                return Err(invalid("Closing is bound to a different source prefix"));
            }
            digest = domain_digest_one(CLOSING, closing);
        }
        if digest != expected {
            return Err(fail(
                "multi_book_input_digest",
                "original member inputs differ from run commitment",
            ));
        }
        let body = body
            .strip_prefix(INPUT)
            .ok_or_else(|| invalid("invalid source format"))?;
        let mut r = Reader::new(body);
        let coordinate = coordinate(&mut r, None)?;
        let mut inputs = GroupInputs::default();
        let group = chart(&mut r, Some(&mut inputs))?;
        let mut members = BTreeMap::new();
        let mut previous = [0; 16];
        let mut endpoints = 0;
        for _ in 0..r.count(1024, 128, "source.members")? {
            let entity = r.fixed::<16>("source.entity")?;
            let member = Member::read(
                &mut r,
                body,
                entity,
                (&group, &mut inputs),
                &coordinate,
                plan.members.get(&entity),
                &mut previous,
            )
            .map_err(|e| e.member(entity))?;
            endpoints += member.pairs.len();
            if endpoints > 8192 || members.insert(entity, member).is_some() {
                return Err(invalid("duplicate member or excessive source pairs").member(entity));
            }
        }
        let mut reserved = BTreeSet::new();
        let mut pair_counts = BTreeMap::new();
        for (entity, member) in &members {
            for (&key, endpoint) in &member.pairs {
                reserved.insert(member.mapping[&endpoint.account]);
                let other = members.get(&endpoint.peer).and_then(|m| m.pairs.get(key));
                let count = pair_counts.entry(key).or_insert(0usize);
                *count += 1;
                if *count > 2
                    || !other.is_some_and(|p| {
                        p.peer == *entity
                            && matches!((p.kind, endpoint.kind), (1, 2) | (2, 1) | (4, 5) | (5, 4))
                    })
                {
                    return Err(invalid("missing or inconsistent reciprocal endpoint")
                        .member(*entity)
                        .pair(key));
                }
            }
        }
        let nci = ownership(&mut r, &group, &members, &mut reserved, &mut inputs)?;
        if body[body.len() - r.remaining()..].starts_with(VALUATION) {
            r.fixed::<{ VALUATION.len() }>("source.valuation")?;
            let count = r.count(endpoints, 69, "source.valuation.parts")?;
            if count == 0 {
                return Err(invalid("empty valuation part list"));
            }
            let mut last = None;
            for _ in 0..count {
                let entity = r.fixed::<16>("valuation.entity")?;
                let key = text(&mut r, 64)?;
                let part = (
                    r.u128("valuation.account")?,
                    r.i128("valuation.stock")?,
                    r.i128("valuation.income")?,
                );
                let member = members
                    .get_mut(&entity)
                    .ok_or_else(|| invalid("valuation part of an unknown member"))?;
                // Parts follow the members' book order, then pair keys.
                if last
                    .replace((member.book, key))
                    .is_some_and(|prior| prior >= (member.book, key))
                {
                    return Err(invalid("unordered valuation parts").member(entity));
                }
                member.value(key, part).map_err(|e| e.member(entity))?;
            }
        }
        for (&entity, member) in &mut members {
            member
                .settle(entity, &group, plan.members.get(&entity))
                .map_err(|e| e.member(entity))?;
        }
        for (id, pricing) in &plan.members {
            let retained = members
                .get(id)
                .and_then(|m| m.mapping.get(&pricing.retained))
                .ok_or_else(|| invalid("missing retained earnings mapping").member(*id))?;
            if reserved.contains(retained) || reserved.contains(&pricing.cta) {
                return Err(
                    invalid("retained earnings or CTA overlaps an elimination account").member(*id),
                );
            }
        }
        reserved.extend(plan.members.values().map(|m| m.cta));
        r.finish("original member inputs")?;
        let mut sources = Self {
            coordinate,
            members,
            nci,
            inputs,
            carries: BTreeMap::new(),
        };
        if !adjustments.is_empty() {
            sources.adjustments(adjustments, &group, &reserved)?;
        }
        if !closing.is_empty() {
            sources.closing(&closing[32..], &group, &reserved, plan)?;
        }
        sources.replay_pairs(plan)?;
        Ok(sources)
    }

    fn adjustments(
        &mut self,
        bytes: &[u8],
        group: &Chart,
        reserved: &BTreeSet<u128>,
    ) -> Result<(), Error> {
        let body = bytes
            .strip_prefix(ADJUSTMENTS)
            .ok_or_else(|| invalid("invalid adjustment format"))?;
        let mut r = Reader::new(body);
        let at = coordinate(&mut r, Some(self.coordinate.unit))?;
        if !same_coordinate(&at, &self.coordinate)
            || r.fixed::<32>("adjustments.digest")? == [0; 32]
        {
            return Err(invalid("adjustments do not belong to this group prefix"));
        }
        let mut prior = None;
        for _ in 0..r.count(self.members.len(), 24, "adjustments.members")? {
            let id = r.fixed::<16>("adjustments.entity")?;
            if !self.members.contains_key(&id) || prior.replace(id).is_some_and(|p| p >= id) {
                return Err(invalid("invalid adjustment member").member(id));
            }
            // A second entity must not conceal an unbalanced adjustment.
            let stock = balances(&mut r, group, at.unit, None, true)?;
            let income = balances(&mut r, group, at.unit, None, false)?;
            if stock
                .iter()
                .any(|(account, gross)| *gross != [0, 0] && reserved.contains(account))
            {
                return Err(invalid("adjustment uses a derived account").member(id));
            }
            for (&account, &gross) in &stock {
                self.inputs
                    .record(false, id, account, at.unit, gross)
                    .map_err(computation)?;
            }
            for (account, [debit, credit]) in income {
                let [d, c] = stock.get(&account).copied().unwrap_or_default();
                if debit > d || credit > c {
                    return Err(invalid("adjustment activity exceeds gross stock").member(id));
                }
                self.inputs
                    .record(true, id, account, at.unit, [debit, credit])
                    .map_err(computation)?;
            }
        }
        r.finish("group adjustments")?;
        Ok(())
    }

    fn closing(
        &mut self,
        bytes: &[u8],
        group: &Chart,
        reserved: &BTreeSet<u128>,
        plan: &plan::Plan,
    ) -> Result<(), Error> {
        let mut r = Reader::new(bytes);
        let count = r.count(self.members.len(), 53, "closing.members")?;
        if count == 0 {
            return Err(invalid("empty Closing extension"));
        }
        let mut previous = None;
        for _ in 0..count {
            let id = r.fixed::<16>("closing.entity")?;
            let member = self
                .members
                .get_mut(&id)
                .ok_or_else(|| invalid("unknown Closing member"))?;
            if previous.replace(id).is_some_and(|p| p >= id)
                || r.fixed::<32>("closing.source")? != member.digest
            {
                return Err(invalid("Closing member source mismatch").member(id));
            }
            let closed = r.present("closing.current")?;
            let pricing = plan.members.get(&id);
            if closed && pricing.is_some_and(|p| !p.closed) {
                return Err(invalid("Closing contradicts translation plan").member(id));
            }
            let mut prior = None;
            for _ in 0..r.count(member.pairs.len(), 84, "closing.pairs")? {
                let key = text(&mut r, 64)?;
                let account = r.u128("closing.source_account")?;
                let peer = r.fixed::<16>("closing.peer")?;
                let retained = r.u128("closing.retained")?;
                let amount = r.i128("closing.net")?;
                let current = r.i128("closing.current_net")?;
                let p = member
                    .pairs
                    .get_mut(key)
                    .ok_or_else(|| invalid("unknown Closing endpoint").member(id).pair(key))?;
                if prior.replace(key).is_some_and(|p| p >= key)
                    || (!closed && current != 0)
                    || current == i128::MIN
                    || !member.mapping.get(&retained).is_some_and(|target| {
                        group.get(target) == Some(&3) && !reserved.contains(target)
                    })
                    || p.account != account
                    || p.peer != peer
                    || !matches!(p.kind, 4 | 5)
                    || p.stock.checked_add(amount).is_none()
                    || pricing.is_some_and(|plan| {
                        retained != plan.retained
                            || current != if plan.closed { p.income } else { 0 }
                    })
                {
                    return Err(invalid("Closing endpoint mismatch").member(id).pair(key));
                }
                p.closing = Some((retained, amount));
                consume(&mut member.stock, retained, amount).map_err(|e| e.member(id).pair(key))?;
            }
        }
        r.finish("Closing allocations")?;
        Ok(())
    }

    fn replay_pairs(&mut self, plan: &plan::Plan) -> Result<(), Error> {
        let unit = self.coordinate.unit;
        for (id, pricing) in &plan.members {
            for key in pricing.openings.keys() {
                if !self
                    .members
                    .get(id)
                    .and_then(|m| m.pairs.get(key.as_str()))
                    .is_some_and(|p| matches!(p.kind, 4 | 5))
                {
                    return Err(invalid("opening has no source income pair")
                        .member(*id)
                        .pair(key));
                }
            }
        }
        // Keys are unique and reciprocal, validated on input. Orient each
        // pair by entity (not by book), in canonical key order.
        let mut keys = BTreeMap::new();
        for (&id, member) in &self.members {
            for (&key, p) in &member.pairs {
                if id < p.peer {
                    keys.insert(key, [id, p.peer]);
                }
            }
        }
        for (key, ids @ [a, b]) in keys {
            let pricing = ids.map(|id| plan.members.get(&id));
            let prior = pricing
                .iter()
                .flatten()
                .any(|p| p.openings.contains_key(key));
            let endpoints = ids.map(|id| &self.members[&id].pairs[key]);
            let attributed = endpoints.iter().any(|p| p.closing.is_some());
            let [left, right] = [0, 1].map(|i| {
                let id = ids[i];
                endpoints[i]
                    .position(
                        key,
                        id,
                        &self.members[&id].mapping,
                        pricing[i],
                        prior,
                        attributed,
                    )
                    .map_err(|e| e.member(id).pair(key))
            });
            let (left, right) = (left?, right?);
            // A recorded side takes minus what the reporting-currency
            // member's own input holds for this pair, stock and income: its
            // own line the plan's row, its valuation line (if any) a
            // conversion at the closing rate.
            for i in 0..2 {
                let peer = endpoints[1 - i];
                let Some((pricing_i, row)) =
                    pricing[i].and_then(|p| p.recorded.get(key).map(|row| (p, row)))
                else {
                    continue;
                };
                let (stock, income) = endpoints[i]
                    .valuation_reporting(pricing_i)
                    .map_err(|e| e.member(ids[i]).pair(key))?;
                let total = (row.stock.checked_add(stock), row.income.checked_add(income));
                if pricing[1 - i].is_some()
                    || total
                        .0
                        .is_none_or(|total| peer.stock.checked_neg() != Some(total))
                    || total
                        .1
                        .is_none_or(|total| peer.income.checked_neg() != Some(total))
                {
                    return Err(fail(
                        "multi_book_recorded_amount",
                        "recorded amounts differ from the reporting-currency counterparty's input",
                    )
                    .member(ids[i])
                    .pair(key));
                }
            }
            let flow = matches!(endpoints[0].kind, 4 | 5);
            let pair = ConsolidationPair {
                pair_key: key.to_owned(),
                kind: if flow {
                    ConsolidationPairKind::RevenueExpense
                } else {
                    ConsolidationPairKind::ReceivablePayable
                },
                unit_id: unit,
                entity_a: a,
                account_a: left.source,
                entity_a_net: left.nominal,
                entity_b: b,
                account_b: right.source,
                entity_b_net: right.nominal,
                difference_leg: None,
            };
            if left.activity.checked_add(right.activity) != Some(0)
                || (!attributed && left.nominal.checked_add(right.nominal) != Some(0))
            {
                return Err(invalid("reporting pair amounts are not reciprocal").pair(key));
            }
            if flow && left.activity != 0 {
                self.inputs.income_pairs.push(ConsolidationPair {
                    entity_a_net: left.activity,
                    entity_b_net: right.activity,
                    ..pair.clone()
                });
            }
            if !attributed && left.nominal != 0 {
                self.inputs.stock_pairs.push(pair);
            }
            let mut portions = Vec::new();
            for (id, position) in [(a, left), (b, right)] {
                // A translated receivable/payable has a separately priced
                // activity component outside the revenue/expense projection.
                if !flow && plan.members.contains_key(&id) {
                    for net in position.activity_parts {
                        self.inputs
                            .record_net(true, id, position.source, unit, net)
                            .map_err(|e| computation(e).member(id).pair(key))?;
                    }
                }
                if attributed {
                    portions.push((id, position.source, position.nominal));
                }
                let (account, net) = position.carried;
                if net != 0 {
                    portions.push((id, account, net));
                }
                if let Some(ending) = position.ending {
                    self.carries.insert((id, key), ending);
                }
            }
            if !portions.is_empty() {
                let opening = (!attributed).then(|| {
                    ids.map(|id| {
                        let member = &self.members[&id];
                        member.mapping[&member.pairs[key].account]
                    })
                });
                self.inputs
                    .reverse_carry(key, unit, opening, &portions)
                    .map_err(|e| computation(e).pair(key))?;
            }
        }
        Ok(())
    }

    pub(super) fn take_line(
        &mut self,
        id: Entity,
        pricing: &plan::Member,
        line: &plan::Line,
        marked: Option<&[u8; 32]>,
    ) -> Result<(), Error> {
        let member = self
            .members
            .get_mut(&id)
            .ok_or_else(|| invalid("unknown translated member"))?;
        let signed = |amount: i128| if line.credit { -amount } else { amount };
        if let Some(evidence) = marked {
            member
                .lines
                .take_recorded((
                    line.account,
                    line.kind,
                    signed(line.functional),
                    signed(line.reporting),
                    *evidence,
                ))
                .map_err(|e| e.member(id))?;
        } else if !matches!(line.kind, 3 | 6) {
            member
                .lines
                .take(line.account, line.kind, signed(line.functional))
                .map_err(|e| e.member(id))?;
        }
        let target = *member
            .mapping
            .get(&line.account)
            .ok_or_else(|| invalid("unmapped translated account").member(id))?;
        let gross = if line.credit {
            [0, line.reporting]
        } else {
            [line.reporting, 0]
        };
        if matches!(line.kind, 4 | 5) {
            self.inputs
                .record(true, id, target, self.coordinate.unit, gross)
                .map_err(computation)?;
            if pricing.closed {
                return Ok(());
            }
        }
        self.inputs
            .record(false, id, target, self.coordinate.unit, gross)
            .map_err(computation)
    }

    pub(super) fn record_equity(
        &mut self,
        id: Entity,
        pricing: &plan::Member,
        opening: i128,
        income: i128,
        cta: i128,
    ) -> Result<(), Error> {
        let retained = if pricing.closed {
            add(opening, income, "closed income")?
        } else {
            opening
        };
        let member = self
            .members
            .get(&id)
            .ok_or_else(|| invalid("unknown equity member"))?;
        let unit = self.coordinate.unit;
        let target = member.mapping[&pricing.retained];
        // A retained debit from one pair must not hide a carried credit
        // from another. Reconstruct each gross portion before the residual.
        let mut residual = sub(0, retained, "retained earnings sign")?;
        for (&key, endpoint) in &member.pairs {
            if !matches!(endpoint.kind, 4 | 5) {
                continue;
            }
            let net = if pricing.closed && endpoint.closing.is_some() {
                self.carries[&(id, key)].reporting_net
            } else {
                pricing.openings.get(key).map_or(0, |row| row.reporting_net)
            };
            if net != 0 {
                self.inputs
                    .record_net(false, id, target, unit, net)
                    .map_err(|e| computation(e).member(id).pair(key))?;
                residual = sub(residual, net, "retained earnings residual")?;
            }
        }
        for (account, net) in [(target, residual), (pricing.cta, sub(0, cta, "CTA sign")?)] {
            self.inputs
                .record_net(false, id, account, unit, net)
                .map_err(|e| computation(e).member(id))?;
        }
        Ok(())
    }

    pub(super) fn check_financials(
        &self,
        claimed: &[u8],
        nci: i128,
        carries: &[VerifiedIntercompanyCarry],
    ) -> Result<(), Error> {
        if self.carries.len() != carries.len() {
            return Err(invalid(
                "carry population differs from translated income sources",
            ));
        }
        for row in carries {
            if self.carries.get(&(row.entity_id, row.pair_key.as_str())) != Some(row) {
                return Err(
                    invalid("ending carry differs from opening plus translated income")
                        .member(row.entity_id)
                        .pair(&row.pair_key),
                );
            }
        }
        self.inputs
            .verify_financials(&self.coordinate, self.members.keys().copied(), claimed, nci)
            .map_err(computation)
    }

    pub(super) fn finish_lines(&self, id: Entity, unit: u32) -> Result<(), Error> {
        let member = self
            .members
            .get(&id)
            .ok_or_else(|| invalid("missing translated member"))?;
        if member.unit != unit
            || unit == self.coordinate.unit
            || !member.lines.ordinary.is_empty()
            || !member.lines.recorded.is_empty()
        {
            return Err(
                invalid("incomplete functional line coverage or wrong currency").member(id),
            );
        }
        Ok(())
    }

    pub(super) fn mapping(
        &self,
        id: Entity,
        snapshot: &[u8],
        version: u64,
        count: usize,
    ) -> Result<&BTreeMap<u128, u128>, Error> {
        let member = self
            .members
            .get(&id)
            .ok_or_else(|| invalid("unexpected group member").member(id))?;
        if member.snapshot != snapshot || member.version != version || member.mapping.len() != count
        {
            return Err(invalid("snapshot or mapping differs from original inputs").member(id));
        }
        Ok(&member.mapping)
    }

    pub(super) fn check_group(&self, at: &GroupCoordinate<'_>, count: usize) -> Result<(), Error> {
        if !same_coordinate(&self.coordinate, at) || self.members.len() != count {
            return Err(invalid(
                "group coordinate or member population differs from inputs",
            ));
        }
        Ok(())
    }
}
