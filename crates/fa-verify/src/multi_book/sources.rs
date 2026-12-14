//! Independently check the original member folds committed before translation.
//! These are computation inputs. Their provenance still needs trusted pins.

use super::{
    GroupCoordinate, MAX_GROUP_BYTES, MAX_LINES, MultiBookVerifyError as Error, domain_digest_one,
    fail, plan, verify_ownership_partition_bps,
};
use crate::{blake3::hash_parts, codec::Reader};
use std::collections::{BTreeMap, BTreeSet};

const INPUT: &[u8] = b"fa:multi-book-consolidation-input:v1";
const ADJUSTMENTS: &[u8] = b"fa:multi-book-group-adjustments:v1";
const ADJUSTED: &[u8] = b"fa:multi-book-adjusted-input:v1";
const CLOSING: &[u8] = b"fa:multi-book-income-closing-source:v1";
const CTA: &[u8] = b"fa:multi-book-cta-report-account:v1";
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

fn chart(r: &mut Reader<'_>) -> Result<Chart, Error> {
    let mut result = Chart::new();
    for _ in 0..r.count(MAX_ACCOUNTS, 26, "source.chart")? {
        let id = r.u128("source.account")?;
        let code = text(r, 64)?;
        text(r, 1024)?;
        let kind = r.u8("source.kind")?;
        let leaf = r.present("source.leaf")?;
        if code.trim().is_empty()
            || !(1..=8).contains(&kind)
            || result.last_key_value().is_some_and(|(last, _)| *last >= id)
        {
            return Err(invalid("invalid or unordered chart"));
        }
        result.insert(id, if leaf { kind } else { 0 });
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

#[derive(Default)]
struct Lines {
    ordinary: BTreeMap<(u128, u8, i128), usize>,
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
}

struct Member<'a> {
    snapshot: &'a [u8],
    digest: [u8; 32],
    version: u64,
    mapping: BTreeMap<u128, u128>,
    unit: u32,
    lines: Lines,
    equity: Balances,
    pairs: BTreeMap<&'a str, Endpoint>,
}

pub(super) struct Sources<'a> {
    coordinate: GroupCoordinate<'a>,
    members: BTreeMap<Entity, Member<'a>>,
    pub nci: BTreeMap<Entity, u16>,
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
        group: &Chart,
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
        let accounts = chart(r)?;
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
        let mut stock = balances(r, &accounts, unit, Some(&mapping), true)?;
        let mut income = balances(r, &accounts, unit, Some(&mapping), false)?;
        if pricing.is_some_and(|p| p.closed)
            && stock
                .iter()
                .any(|(id, gross)| matches!(accounts.get(id), Some(4 | 5)) && gross[0] != gross[1])
        {
            return Err(invalid("nonzero nominal stock after full Closing"));
        }
        let mut lines = Lines::default();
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
            consume(&mut stock, id, balance).map_err(|e| e.pair(key))?;
            consume(&mut income, id, activity).map_err(|e| e.pair(key))?;
            if pricing.is_some() {
                lines.expect(id, kind, if tag == 1 { balance } else { activity })?;
            }
            pairs.insert(
                key,
                Endpoint {
                    account: id,
                    peer,
                    kind,
                    income: activity,
                    stock: balance,
                },
            );
        }
        if let Some(plan) = pricing {
            let cta = cta_account(&at.book, &entity, plan.cta);
            if accounts.get(&plan.retained) != Some(&3)
                || group.get(&plan.cta) != Some(&3)
                || accounts.contains_key(&cta)
                || mapping.values().any(|target| *target == plan.cta)
            {
                return Err(invalid("invalid retained earnings or CTA mapping"));
            }
            mapping.insert(cta, plan.cta);
            // Tie every historical layer to gross source stock. The plan
            // separately checks how many lots should appear in this period.
            for (id, net) in plan.equity_lots() {
                if accounts.get(&id) != Some(&3) {
                    return Err(invalid("historical layer outside equity"));
                }
                consume(&mut stock, id, net)?;
            }
            for (&id, &kind) in &accounts {
                let gross = stock.get(&id).copied().unwrap_or_default();
                let activity = income.get(&id).copied().unwrap_or_default();
                match kind {
                    1 | 2 => lines.expect(id, kind, gross[0] - gross[1])?,
                    4 | 5 => lines.expect(id, kind, activity[0] - activity[1])?,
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
        stock.retain(|id, _| accounts.get(id) == Some(&3));
        Ok(Self {
            snapshot,
            digest,
            version,
            mapping,
            unit,
            lines,
            equity: stock,
            pairs,
        })
    }
}

fn ownership(
    r: &mut Reader<'_>,
    group: &Chart,
    members: &BTreeMap<Entity, Member<'_>>,
    reserved: &mut BTreeSet<u128>,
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
        for _ in 0..count {
            let id = r.u128("source.capital")?;
            if last.replace(id).is_some_and(|p| p >= id) || group.get(&id) != Some(&3) {
                return Err(invalid("invalid equity assignment").member(child));
            }
            capital.insert(id);
        }
        for kind in [3, 5] {
            if r.present("source.nci")? {
                let id = r.u128("source.nci_account")?;
                if group.get(&id) != Some(&kind) {
                    return Err(invalid("invalid NCI account").member(child));
                }
                minority.insert(id);
            }
        }
        if !(1..=9).contains(&r.u16("source.rounding")?) {
            return Err(invalid("invalid ownership rounding law").member(child));
        }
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
        let group = chart(&mut r)?;
        let mut members = BTreeMap::new();
        let mut previous = [0; 16];
        let mut endpoints = 0;
        for _ in 0..r.count(1024, 128, "source.members")? {
            let entity = r.fixed::<16>("source.entity")?;
            let member = Member::read(
                &mut r,
                body,
                entity,
                &group,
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
        let mut reserved: BTreeSet<_> = plan.members.values().map(|m| m.cta).collect();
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
        let nci = ownership(&mut r, &group, &members, &mut reserved)?;
        r.finish("original member inputs")?;
        let mut sources = Self {
            coordinate,
            members,
            nci,
        };
        if !adjustments.is_empty() {
            sources.adjustments(adjustments, &group, &reserved)?;
        }
        if !closing.is_empty() {
            sources.closing(&closing[32..], &group, &reserved, plan)?;
        }
        Ok(sources)
    }

    fn adjustments(
        &self,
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
            for (account, [debit, credit]) in income {
                let [d, c] = stock.get(&account).copied().unwrap_or_default();
                if debit > d || credit > c {
                    return Err(invalid("adjustment activity exceeds gross stock").member(id));
                }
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
                if prior.replace(key).is_some_and(|p| p >= key)
                    || (!closed && current != 0)
                    || current == i128::MIN
                    || !member.mapping.get(&retained).is_some_and(|target| {
                        group.get(target) == Some(&3) && !reserved.contains(target)
                    })
                    || !member.pairs.get(key).is_some_and(|p| {
                        p.account == account
                            && p.peer == peer
                            && matches!(p.kind, 4 | 5)
                            && p.stock.checked_add(amount).is_some()
                            && pricing.is_none_or(|plan| {
                                retained == plan.retained
                                    && current == if plan.closed { p.income } else { 0 }
                            })
                    })
                {
                    return Err(invalid("Closing endpoint mismatch").member(id).pair(key));
                }
                consume(&mut member.equity, retained, amount)
                    .map_err(|e| e.member(id).pair(key))?;
            }
        }
        r.finish("Closing allocations")?;
        Ok(())
    }

    pub(super) fn take_line(
        &mut self,
        id: Entity,
        account: u128,
        kind: u8,
        net: i128,
    ) -> Result<(), Error> {
        self.members
            .get_mut(&id)
            .ok_or_else(|| invalid("unknown translated member"))?
            .lines
            .take(account, kind, net)
            .map_err(|e| e.member(id))
    }

    pub(super) fn finish_lines(&self, id: Entity, unit: u32) -> Result<(), Error> {
        let member = self
            .members
            .get(&id)
            .ok_or_else(|| invalid("missing translated member"))?;
        if member.unit != unit || unit == self.coordinate.unit || !member.lines.ordinary.is_empty()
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
