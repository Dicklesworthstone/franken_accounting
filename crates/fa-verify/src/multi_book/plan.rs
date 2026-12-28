//! Digest-bound translation inputs. The plan supplies exact Rate terms and
//! scales, not proof that a particular journal authorized those inputs.

use super::{
    INTERCOMPANY_CARRY_FORMAT, MAX_GROUP_BYTES, MAX_LINES, MAX_MEMBERS, MultiBookVerifyError,
    VerifiedIntercompanyCarry, VerifiedMemberCocycle, add, domain_digest_one, fail, sub,
};
use crate::codec::Reader;
use crate::report::{RateTerms, convert_magnitude, law_oid, rate_terms};
use std::collections::{BTreeMap, BTreeSet};

const PACKAGE: &[u8] = b"fa:translated-multi-book-evidence:v1";
const SOURCES: &[u8] = b"fa:translated-multi-book-sources:v1";
/// `fa consolidate --include-group` (fa-txeu): the group run digest's other
/// commitments around any of the files above.
const GROUP: &[u8] = b"fa:translated-multi-book-group:v1";
const FORMAT: &[u8] = b"fa:multi-book-translation-plan:v1";
const MOVEMENTS: &[u8] = b"fa:equity-translation-movement-dates:v1";
/// Pair amounts a reporting-currency counterparty recorded (`fa-zx30`).
const RECORDED: &[u8] = b"fa:intercompany-transaction-amounts:v1";
const MAX_LAYERS: usize = 65_536;
type Error = MultiBookVerifyError;
type Entity = [u8; 16];

fn invalid(message: &'static str) -> Error {
    fail("multi_book_plan", message)
}

pub(super) struct Evidence<'a> {
    pub run: &'a [u8],
    pub plan: Option<&'a [u8]>,
    pub sources: Option<&'a [u8]>,
    pub group: Option<Group<'a>>,
}

/// What `fa consolidate`'s group run digest commits to besides the translated
/// run. They are hashed as given: nothing here checks them against the run.
pub(super) struct Group<'a> {
    pub spec: &'a [u8],
    pub group: &'a [u8],
    pub evidence: [u8; 32],
}

pub(super) fn unpack(bytes: &[u8]) -> Result<Evidence<'_>, Error> {
    let Some(body) = bytes.strip_prefix(GROUP) else {
        return unpack_run(bytes);
    };
    if bytes.len() > MAX_GROUP_BYTES {
        return Err(invalid("translation package exceeds 64 MiB"));
    }
    let mut r = Reader::new(body);
    let spec = r.bytes(MAX_GROUP_BYTES, "group.spec")?;
    let group = r.bytes(MAX_GROUP_BYTES, "group.group")?;
    let evidence = r.fixed::<32>("group.evidence")?;
    let run = r.bytes(MAX_GROUP_BYTES, "group.run")?;
    r.finish("group run preimage")?;
    if run.starts_with(GROUP) {
        return Err(fail(
            "multi_book_group_preimage",
            "a group run preimage wraps another",
        ));
    }
    Ok(Evidence {
        group: Some(Group {
            spec,
            group,
            evidence,
        }),
        ..unpack_run(run)?
    })
}

fn unpack_run(bytes: &[u8]) -> Result<Evidence<'_>, Error> {
    let with_sources = bytes.starts_with(SOURCES);
    let Some(body) = bytes.strip_prefix(if with_sources { SOURCES } else { PACKAGE }) else {
        return Ok(Evidence {
            run: bytes,
            plan: None,
            sources: None,
            group: None,
        });
    };
    if bytes.len() > MAX_GROUP_BYTES {
        return Err(invalid("translation package exceeds 64 MiB"));
    }
    let mut r = Reader::new(body);
    let run = r.bytes(MAX_GROUP_BYTES, "evidence.run")?;
    let plan = r.bytes(MAX_GROUP_BYTES, "evidence.plan")?;
    let sources = with_sources
        .then(|| r.bytes(MAX_GROUP_BYTES, "evidence.sources"))
        .transpose()?;
    r.finish("translation evidence")?;
    Ok(Evidence {
        run,
        plan: Some(plan),
        sources,
        group: None,
    })
}

struct Unit<'a> {
    code: &'a str,
    scale: u8,
    iso: u16,
}

fn units<'a>(r: &mut Reader<'a>) -> Result<BTreeMap<u32, Unit<'a>>, Error> {
    let mut units = BTreeMap::new();
    let mut codes = BTreeSet::new();
    for _ in 0..r.count(MAX_MEMBERS + 1, 16, "plan.currencies")? {
        let id = r.u32("unit.id")?;
        let code = std::str::from_utf8(r.bytes(64, "unit.code")?)
            .map_err(|_| invalid("invalid currency code"))?;
        let scale = r.u8("unit.scale")?;
        let version = r.u16("unit.version")?;
        let iso = r.u16("unit.iso")?;
        let rounding = r.u16("unit.rounding")?;
        if units.last_key_value().is_some_and(|(last, _)| *last >= id)
            || code.is_empty()
            || code.trim() != code
            || code.contains(' ')
            || code.contains("@v")
            || !codes.insert((code, version))
            || scale > 38
            || !(1..=9).contains(&rounding)
        {
            return Err(invalid("invalid or unordered plan currency"));
        }
        units.insert(id, Unit { code, scale, iso });
    }
    Ok(units)
}

struct Rate {
    commit: [u8; 32],
    terms: RateTerms,
}

impl Rate {
    fn decode(bytes: &[u8], purpose: u8) -> Result<Self, Error> {
        let terms = rate_terms(bytes).map_err(|e| fail("multi_book_plan_rate", e.to_string()))?;
        if terms.purpose != purpose {
            return Err(invalid("Rate purpose differs from its plan slot"));
        }
        Ok(Self {
            commit: crate::document::doc_commit(11, bytes),
            terms,
        })
    }
}

// One key can have several identical lots. Different activity dates are
// encoded by a sparse extension, so keep multiplicities until the group
// period start (in the nested financial run) has been authenticated.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Layer {
    account: u128,
    historical: i32,
    dividend: bool,
    net: i128,
}

impl Layer {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let account = r.u128("layer.account")?;
        let historical = r.i32("layer.historical")?;
        let net = r.i128("layer.net")?;
        let dividend = r.present("layer.dividend")?;
        if net == 0 || net == i128::MIN {
            return Err(invalid("invalid historical layer amount"));
        }
        Ok(Self {
            account,
            historical,
            dividend,
            net,
        })
    }
}

#[derive(Default)]
struct Lots {
    count: usize,
    movements: Vec<i32>,
    observed: usize,
    spread: i128,
}

/// The reporting amounts a pair takes from its counterparty's journal, signed
/// debit-positive. Tag 1 is a receivable/payable pair (its line carries
/// `stock`), tag 2 a revenue/expense pair (its line carries `income`).
pub(super) struct Recorded {
    pub tag: u8,
    pub stock: i128,
    pub income: i128,
    pub evidence: [u8; 32],
}

impl Recorded {
    pub(super) fn line_amount(&self) -> i128 {
        if self.tag == 1 {
            self.stock
        } else {
            self.income
        }
    }
}

pub(super) struct Member {
    pub retained: u128,
    pub cta: u128,
    pub closed: bool,
    pub openings: BTreeMap<String, VerifiedIntercompanyCarry>,
    pub recorded: BTreeMap<String, Recorded>,
    /// Evidence digest -> pair key, and whether a statement line used it.
    marked: BTreeMap<[u8; 32], (String, bool)>,
    opening: [i128; 3],
    layers: BTreeMap<Layer, Lots>,
    closing: Rate,
    average: Rate,
    history: BTreeMap<i32, Rate>,
    quote_scale: u8,
    base_scale: u8,
    same_code: bool,
    revenue_at_close: i128,
    expense_at_close: i128,
    equity_spread: i128,
}

fn bounded(total: &mut usize, count: usize) -> Result<(), Error> {
    *total += count;
    if *total > MAX_LINES {
        return Err(invalid("translation plan exceeds its record bound"));
    }
    Ok(())
}

impl Member {
    fn decode(
        r: &mut Reader<'_>,
        currencies: &BTreeMap<u32, Unit<'_>>,
        total: &mut usize,
    ) -> Result<Self, Error> {
        let retained = r.u128("plan.retained_account")?;
        let cta = r.u128("plan.cta_account")?;
        let closed = r.present("plan.closed")?;
        if r.fixed::<32>("plan.opening_source")? == [0; 32] {
            return Err(invalid("missing opening source digest"));
        }
        let opening = [
            r.i128("plan.functional_re")?,
            r.i128("plan.reporting_re")?,
            r.i128("plan.cta")?,
        ];
        let mut layers = BTreeMap::<Layer, Lots>::new();
        let count = r.count(MAX_LAYERS, 37, "plan.layers")?;
        bounded(total, count + 2)?;
        for _ in 0..count {
            let key = Layer::read(r)?;
            if key.account == retained
                || layers.last_key_value().is_some_and(|(last, _)| *last > key)
            {
                return Err(invalid("invalid historical layer account or order"));
            }
            layers.entry(key).or_default().count += 1;
        }
        let closing = Rate::decode(r.bytes(4096, "plan.close")?, 2)?;
        let average = Rate::decode(r.bytes(4096, "plan.average")?, 3)?;
        let count = r.count(MAX_LAYERS, 4, "plan.history")?;
        bounded(total, count)?;
        let mut history = BTreeMap::new();
        let mut previous = None;
        for _ in 0..count {
            let bytes = r.bytes(4096, "plan.spot")?;
            let rate = Rate::decode(bytes, 1)?;
            if previous.replace(bytes).is_some_and(|p| p >= bytes)
                || history.insert(rate.terms.date, rate).is_some()
            {
                return Err(invalid("duplicate or unordered historical Rate"));
            }
        }
        let base = currencies
            .get(&closing.terms.base)
            .ok_or_else(|| invalid("missing base currency"))?;
        let quote = currencies
            .get(&closing.terms.quote)
            .ok_or_else(|| invalid("missing quote currency"))?;
        let same_code = base.code == quote.code;
        for rate in [&closing, &average].into_iter().chain(history.values()) {
            let t = &rate.terms;
            if t.base != closing.terms.base
                || t.quote != closing.terms.quote
                || (same_code && (base.iso != quote.iso || t.numerator != t.denominator))
            {
                return Err(invalid(
                    "inconsistent translation currency pair or version change",
                ));
            }
        }
        if layers
            .keys()
            .any(|key| !history.contains_key(&key.historical))
        {
            return Err(invalid(
                "missing historical Rate for an equity or dividend layer",
            ));
        }
        Ok(Self {
            retained,
            cta,
            closed,
            openings: BTreeMap::new(),
            recorded: BTreeMap::new(),
            marked: BTreeMap::new(),
            opening,
            layers,
            closing,
            average,
            history,
            quote_scale: quote.scale,
            base_scale: base.scale,
            same_code,
            revenue_at_close: 0,
            expense_at_close: 0,
            equity_spread: 0,
        })
    }

    pub(super) fn rates(
        &self,
        quote: u32,
        base: u32,
        end: i32,
    ) -> Result<[(u8, [u8; 32]); 2], Error> {
        let close = &self.closing.terms;
        if close.base != base
            || close.quote != quote
            || close.date != end
            || self.average.terms.date != end
        {
            return Err(invalid(
                "statement currencies or period end differ from plan Rates",
            ));
        }
        Ok([(2, self.closing.commit), (3, self.average.commit)])
    }

    fn convert(&self, amount: i128, rate: &Rate) -> Result<i128, Error> {
        let t = &rate.terms;
        if self.same_code
            && self.quote_scale > self.base_scale
            && amount % 10i128.pow(u32::from(self.quote_scale - self.base_scale)) != 0
        {
            return Err(invalid("inexact same-currency scale conversion"));
        }
        convert_magnitude(
            amount,
            self.quote_scale,
            self.base_scale,
            t.numerator,
            t.denominator,
            t.rounding,
        )
        .map_err(|e| fail("multi_book_arithmetic", e.to_string()))
    }

    pub(super) fn convert_pair(&self, value: i128, income: bool) -> Result<i128, Error> {
        let rate = if income { &self.average } else { &self.closing };
        let magnitude = value
            .checked_abs()
            .ok_or_else(|| invalid("pair magnitude overflow"))?;
        let result = self.convert(magnitude, rate)?;
        Ok(if value < 0 { -result } else { result })
    }

    /// `marked` names the counterparty evidence the statement attaches to
    /// this line; such a line carries that pair's recorded amount instead of
    /// a conversion.
    pub(super) fn check_line(
        &mut self,
        line: &Line,
        marked: Option<&[u8; 32]>,
    ) -> Result<(), Error> {
        let selected = match line.kind {
            1 | 2 => &self.closing,
            4 | 5 => &self.average,
            _ => line
                .date
                .and_then(|date| self.history.get(&date))
                .ok_or_else(|| invalid("no SpotClose Rate on line date"))?,
        };
        if line.commit != selected.commit {
            return Err(fail(
                "multi_book_rate_oid",
                "line commitment differs from the selected plan Rate",
            ));
        }
        let converted = self.convert(line.functional, selected)?;
        let expected = match marked {
            None => converted,
            Some(evidence) => self.take_recorded(line, evidence)?,
        };
        if expected != line.reporting {
            return Err(fail(
                "multi_book_repricing",
                format!(
                    "account={} expected reporting magnitude {expected}, observed {}",
                    line.account, line.reporting
                ),
            ));
        }
        if matches!(line.kind, 1 | 2) {
            return Ok(());
        }
        let close = self.convert(line.functional, &self.closing)?;
        if let Some(historical) = line.date {
            let key = Layer {
                account: line.account,
                historical,
                dividend: line.kind == 6,
                net: if line.credit {
                    -line.functional
                } else {
                    line.functional
                },
            };
            let lots = self
                .layers
                .get_mut(&key)
                .ok_or_else(|| invalid("historical line absent from plan"))?;
            lots.observed += 1;
            // A dividend debit has the opposite effect of a capital credit.
            lots.spread = if line.credit {
                close - expected
            } else {
                expected - close
            };
        } else {
            let total = if line.kind == 4 {
                &mut self.revenue_at_close
            } else {
                &mut self.expense_at_close
            };
            *total = if line.credit == (line.kind == 4) {
                add(*total, close, "income at close")?
            } else {
                sub(*total, close, "income at close")?
            };
        }
        Ok(())
    }

    /// The recorded amount a marked line must carry, as a magnitude. Each
    /// recorded pair marks at most one line, of its own kind and side.
    fn take_recorded(&mut self, line: &Line, evidence: &[u8; 32]) -> Result<i128, Error> {
        let (key, used) = self.marked.get_mut(evidence).ok_or_else(|| {
            invalid("statement line names counterparty evidence absent from plan")
        })?;
        let row = &self.recorded[key.as_str()];
        let amount = row.line_amount();
        let tag = match line.kind {
            1 | 2 => 1,
            4 | 5 => 2,
            _ => 0,
        };
        if *used || tag != row.tag || amount == 0 || (amount < 0) != line.credit {
            return Err(fail(
                "multi_book_recorded_amount",
                format!(
                    "account={} line does not match the recorded amount of pair {key}",
                    line.account
                ),
            ));
        }
        *used = true;
        amount
            .checked_abs()
            .ok_or_else(|| invalid("recorded amount overflow"))
    }

    /// A recorded pair without a line must have had nothing to carry.
    fn check_recorded(&self) -> Result<(), Error> {
        for (key, used) in self.marked.values() {
            if !used && self.recorded[key.as_str()].line_amount() != 0 {
                return Err(fail(
                    "multi_book_recorded_amount",
                    format!("pair {key} has a recorded amount but no statement line carries it"),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_carry(
        &mut self,
        opening: [i128; 3],
        income: i128,
        income_spread: i128,
        equity_spread: i128,
    ) -> Result<(), Error> {
        if opening != self.opening {
            return Err(invalid("opening retained earnings or CTA differ from plan"));
        }
        let at_close = sub(
            self.revenue_at_close,
            self.expense_at_close,
            "income at close",
        )?;
        if sub(at_close, income, "income spread")? != income_spread {
            return Err(invalid("closing versus average income spread differs"));
        }
        self.equity_spread = equity_spread;
        Ok(())
    }

    /// Gross stock includes every historical dividend, including distributions
    /// already reflected in opening retained earnings.
    pub(super) fn equity_lots(&self) -> impl Iterator<Item = (u128, i128)> {
        self.layers
            .iter()
            .flat_map(|(layer, lots)| std::iter::repeat_n((layer.account, layer.net), lots.count))
    }

    fn check_layers(&self, from: i32, through: i32) -> Result<(), Error> {
        let mut capital = 0;
        let mut dividends = 0;
        for (key, lots) in &self.layers {
            if key.historical > through || lots.movements.iter().any(|&d| d > through) {
                return Err(invalid("equity layer dated after period end"));
            }
            let mut current = lots.movements.iter().filter(|&&d| d >= from).count();
            if key.historical >= from {
                current += lots.count - lots.movements.len();
            }
            if lots.observed != if key.dividend { current } else { lots.count } {
                return Err(invalid("historical line population differs from plan"));
            }
            let total = if key.dividend {
                &mut dividends
            } else {
                &mut capital
            };
            for _ in 0..current {
                *total = add(*total, lots.spread, "current equity spread")?;
            }
        }
        if add(capital, dividends, "capital and dividend spreads")? != self.equity_spread {
            return Err(invalid(
                "closing versus historical equity and dividend spread differs",
            ));
        }
        Ok(())
    }
}

pub(super) struct Line {
    pub account: u128,
    pub kind: u8,
    pub date: Option<i32>,
    pub credit: bool,
    pub functional: i128,
    pub reporting: i128,
    pub commit: [u8; 32],
}

pub(super) struct Plan {
    pub members: BTreeMap<Entity, Member>,
    units: BTreeSet<u32>,
}

impl Plan {
    pub(super) fn decode(bytes: &[u8], digest: [u8; 32], count: usize) -> Result<Self, Error> {
        if domain_digest_one(FORMAT, bytes) != digest {
            return Err(fail(
                "multi_book_plan_digest",
                "disclosed plan differs from run commitment",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.fixed::<{ FORMAT.len() }>("plan.format")? != FORMAT
            || r.fixed::<32>("plan.law")? != law_oid(5)
        {
            return Err(invalid("expected a v1 TranslationCurrentRate plan"));
        }
        let currencies = units(&mut r)?;
        if r.count(MAX_MEMBERS, 16, "plan.members")? != count {
            return Err(invalid("plan member count differs from run"));
        }
        let mut members = BTreeMap::new();
        let mut total = 0;
        for _ in 0..count {
            let id = r.fixed::<16>("plan.entity")?;
            if members
                .last_key_value()
                .is_some_and(|(last, _)| *last >= id)
            {
                return Err(invalid("duplicate or unordered plan member").member(id));
            }
            let member =
                Member::decode(&mut r, &currencies, &mut total).map_err(|e| e.member(id))?;
            members.insert(id, member);
        }
        // Each extension occurs at most once and in this order. Prior
        // intercompany balances are input commitments, not journal proofs.
        for tag in [INTERCOMPANY_CARRY_FORMAT, MOVEMENTS, RECORDED] {
            if !bytes[bytes.len() - r.remaining()..].starts_with(tag) {
                continue;
            }
            let movement = tag == MOVEMENTS;
            if movement {
                r.fixed::<{ MOVEMENTS.len() }>("plan.movements")?;
            } else if tag == RECORDED {
                r.fixed::<{ RECORDED.len() }>("plan.recorded")?;
            } else {
                r.fixed::<{ INTERCOMPANY_CARRY_FORMAT.len() }>("plan.openings")?;
            }
            let n = r.count(count, 20, "plan.extension_members")?;
            if n == 0 {
                return Err(invalid("empty plan extension"));
            }
            let mut last = None;
            for _ in 0..n {
                let id = r.fixed::<16>("extension.entity")?;
                let member = members
                    .get_mut(&id)
                    .ok_or_else(|| invalid("unknown extension member").member(id))?;
                if last.replace(id).is_some_and(|p| p >= id) {
                    return Err(invalid("unordered extension members").member(id));
                }
                if movement {
                    read_movements(&mut r, member).map_err(|e| e.member(id))?;
                } else if tag == RECORDED {
                    read_recorded(&mut r, &mut total, member).map_err(|e| e.member(id))?;
                } else {
                    read_openings(&mut r, id, &mut total, member).map_err(|e| e.member(id))?;
                }
            }
        }
        r.finish("translation plan")?;
        Ok(Self {
            members,
            units: currencies.into_keys().collect(),
        })
    }

    pub(super) fn finish(
        &self,
        members: &[VerifiedMemberCocycle],
        from: i32,
        through: i32,
    ) -> Result<(), Error> {
        let mut used = BTreeSet::new();
        for member in members {
            used.extend([member.functional_unit, member.reporting_unit]);
            let plan = &self.members[&member.entity_id];
            plan.check_layers(from, through)
                .and_then(|()| plan.check_recorded())
                .map_err(|e| e.member(member.entity_id))?;
        }
        if self.units != used {
            return Err(invalid("plan currency inventory differs from run"));
        }
        Ok(())
    }
}

fn read_movements(r: &mut Reader<'_>, member: &mut Member) -> Result<(), Error> {
    let count = r.count(MAX_LAYERS, 41, "movements.layers")?;
    if count == 0 {
        return Err(invalid("empty movement list"));
    }
    let mut last = None;
    for _ in 0..count {
        let key = Layer::read(r)?;
        let day = r.i32("movement.day")?;
        let lots = member
            .layers
            .get_mut(&key)
            .ok_or_else(|| invalid("movement without layer"))?;
        if day == key.historical
            || lots.movements.len() >= lots.count
            || last.replace((key, day)).is_some_and(|p| p > (key, day))
        {
            return Err(invalid("invalid movement date, order or multiplicity"));
        }
        lots.movements.push(day);
    }
    Ok(())
}

fn read_recorded(r: &mut Reader<'_>, total: &mut usize, member: &mut Member) -> Result<(), Error> {
    let count = r.count(4096, 70, "recorded.rows")?;
    if count == 0 {
        return Err(invalid("empty recorded amount list"));
    }
    bounded(total, count)?;
    for _ in 0..count {
        let key = std::str::from_utf8(r.bytes(64, "recorded.key")?)
            .map_err(|_| invalid("invalid recorded pair key"))?;
        let row = Recorded {
            tag: r.u8("recorded.kind")?,
            stock: r.i128("recorded.stock")?,
            income: r.i128("recorded.income")?,
            evidence: r.fixed("recorded.evidence")?,
        };
        if key.is_empty()
            || key.trim() != key
            || key.contains('\0')
            || !matches!(row.tag, 1 | 2)
            || row.line_amount() == i128::MIN
            || member
                .recorded
                .last_key_value()
                .is_some_and(|(last, _)| last.as_str() >= key)
            || member
                .marked
                .insert(row.evidence, (key.to_owned(), false))
                .is_some()
        {
            return Err(invalid("invalid, unordered or repeated recorded amount"));
        }
        member.recorded.insert(key.to_owned(), row);
    }
    Ok(())
}

fn read_openings(
    r: &mut Reader<'_>,
    entity: Entity,
    total: &mut usize,
    member: &mut Member,
) -> Result<(), Error> {
    let count = r.count(4096, 69, "opening.rows")?;
    if count == 0 {
        return Err(invalid("empty intercompany opening list"));
    }
    bounded(total, count)?;
    let mut last = None;
    for _ in 0..count {
        let key = std::str::from_utf8(r.bytes(64, "opening.key")?)
            .map_err(|_| invalid("invalid opening key"))?;
        let account_id = r.u128("opening.account")?;
        let other = r.fixed::<16>("opening.counterparty")?;
        let functional_net = r.i128("opening.functional")?;
        let reporting_net = r.i128("opening.reporting")?;
        if key.is_empty()
            || key.trim() != key
            || key.contains('\0')
            || other == entity
            || last.replace(key).is_some_and(|p| p >= key)
        {
            return Err(invalid("invalid intercompany opening").pair(key));
        }
        member.openings.insert(
            key.to_owned(),
            VerifiedIntercompanyCarry {
                entity_id: entity,
                pair_key: key.to_owned(),
                account_id,
                counterparty_entity: other,
                functional_net,
                reporting_net,
            },
        );
    }
    Ok(())
}
