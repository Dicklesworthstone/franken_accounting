//! Consolidation of a multi-entity book (plan §12.3, FA-INV-13).
//!
//! A book that declares several legal entities sharing its functional unit
//! is a group: every leg names its entity and the balance law holds per
//! `(unit, legal_entity)`. Its members are those entities, its ownership
//! graph is the journaled `OWNS` edges between them active on the period's
//! last day. Immutable intercompany declarations identify the exact reciprocal
//! contributions to eliminate, including multiple pairs sharing an account.
//! Account roles (`registries/account_roles.toml` rows listing `consolidate`)
//! identify ownership accounts and any remaining intercompany balance; declared
//! contributions are removed before those residual roles are eliminated.
//! Each member's posted stock through that day is the input to
//! fa-statements' Concordat, which derives every elimination, the
//! noncontrolling interest and the consolidated statements, and proves
//! consolidated equity against the members' equity, the eliminations and the
//! NCI. Nothing is posted: the run is a deterministic read whose digest is a
//! function of the journal prefix, so the same prefix reruns to the same
//! bytes. Single-parent ownership forests include partly owned intermediates:
//! only each child's controlling earnings and reserves flow up to its parent,
//! with exact minority residuals at every registered rounding boundary.
//! [`multi_book`] supplies the shared engine for independently pinned books,
//! local chart mappings, current-rate translation and CTA. Its callers supply
//! authenticated source folds; journal admission and promotion of the derived
//! eliminations remain separate governed operations.

pub mod multi_book;
pub mod native_multi_book;

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_concordat::{
    AcquisitionAllocationComponent, AcquisitionAllocationSpec, ConcordatError, ConsolidationInput,
    EntityMemberInput, IncomeInput, IntercompanyPairKind, MatchedIntercompanyPair, OwnershipSpec,
    consolidate, consolidate_declared,
};
pub use fa_concordat::{
    AdjustmentLayerLeg, BOOK_TO_BOOK_BRIDGE_FORMAT, BookKind, BookToBookBridge,
    BookToBookBridgeRow, BookToBookInput, BookToBookReasonCode, BridgeExplanation,
    ConsolidatedEquityReconciliation, ConsolidationRun, EliminationEntry, EliminationLeg,
    reconcile_book_to_book,
};
use fa_journal::KernelError;
use fa_journal::genesis::{BookContext, BookSpec, UnitPolicy};
use fa_journal::refusal::{Refusal, exit};
use fa_journal::rows::{AccountRow, PeriodRow, bytes};
use fa_model::symbols::{label, property};
use fa_model::{
    EntryClass, EntryOrigin, Id128, LEGAL_ENTITY_DIMENSION, RelationshipKind, SupersessionKind,
    Writer, entity_value_vid, legal_entity_vid, period_vid,
};
use fa_money::UnitId;
use fa_money::rounding::RoundingLaw;
use fa_policy::Capability;
use fa_statements::{Account, AccountBalance};
use fa_time::DateDay;
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::{AsyncBook, BookError, Outcome};

mod portable_parent;
pub use portable_parent::PortableParentBundle;

pub const CONSOLIDATION_REFUSED: &str = "FA-REF-194";

/// The account roles a consolidation reads. fa-cli holds this list to the
/// role registry rows that name the `consolidate` verb.
pub const CONSOLIDATION_ROLES: &[&str] = &[
    "contributed_capital",
    "dividends",
    "intercompany",
    "intercompany_activity",
    "investment_in_subsidiary",
    "noncontrolling_interest",
    "noncontrolling_interest_income",
];

/// The registered law that splits a subsidiary's capital and post-acquisition
/// equity between the controlling and the noncontrolling interest.
pub const CONSOLIDATION_ROUNDING: RoundingLaw = RoundingLaw::HalfEven;

const CITE: &str = "plan §12.3, FA-INV-13 (consolidation: eliminations from the ownership graph and intercompany accounts, NCI, consolidated equity reconciliation)";

/// One legal entity of the group and how it is owned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMember {
    pub code: String,
    pub name: String,
    /// The group entity owning it on the period's last day, if any.
    pub parent: Option<String>,
    /// That parent's stake in basis points.
    pub ownership_bps: Option<u16>,
}

/// A consolidation run over one period of a multi-entity book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consolidation {
    pub period: String,
    pub known_at: CommitSeq,
    pub effective_through: DateDay,
    /// Ordered by code.
    pub members: Vec<GroupMember>,
    pub rounding_law: RoundingLaw,
    pub run: ConsolidationRun,
    /// `ConsolidationRun::digest`: equal prefixes give equal digests.
    pub run_digest: [u8; 32],
    /// Concordat's entity ids by member code, to render legs.
    pub entity_codes: BTreeMap<Id128, String>,
    /// Every account of the chart at `known_at`: id → (code, name).
    pub accounts: BTreeMap<u128, (String, String)>,
}

/// A group report in the historical book's shared functional currency.
/// Amounts are the journal's independently verified retained valuations;
/// this report neither selects new rates nor translates another book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionalConsolidation {
    pub base_unit: UnitId,
    pub group: Consolidation,
}

impl FunctionalConsolidation {
    /// Bind the valuation posture and functional unit separately from the
    /// native consolidation output, whose existing encoding is unchanged.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(crate::certificate::FUNCTIONAL_CONSOLIDATION_OUTPUT_FORMAT.as_bytes())
            .u32(self.base_unit.0)
            .str("retained-base-amounts")
            .bytes(&self.group.canonical_bytes()?);
        w.finish()
    }

    pub(crate) fn set_known_at(&mut self, known_at: CommitSeq) {
        self.group.set_known_at(known_at);
    }
}

/// The periods one column of a group report folds (fa-zynl): a fiscal year,
/// a quarter or an explicit range, named as it was asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationSpan {
    /// The selector as it was asked for (`FY2025`, `FY2025-Q1`): the column's
    /// name, and the run's `period`.
    pub label: String,
    /// The periods its income statement folds, sorted and without repeats.
    pub periods: Vec<String>,
}

impl ConsolidationSpan {
    /// One period alone, as `--period` asks for it.
    #[must_use]
    pub fn month(period: &str) -> Self {
        Self {
            label: period.to_string(),
            periods: vec![period.to_string()],
        }
    }

    /// Whether this is one period under its own code, which keeps the
    /// month's report and certificate.
    #[must_use]
    pub fn is_month(&self) -> bool {
        matches!(self.periods.as_slice(), [only] if *only == self.label)
    }
}

/// The question of a group report over a range: its range and, if asked
/// for, the range it is compared with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationRangeSelection {
    pub current: ConsolidationSpan,
    pub comparative: Option<ConsolidationSpan>,
}

impl ConsolidationRangeSelection {
    fn spans(&self) -> impl Iterator<Item = &ConsolidationSpan> {
        std::iter::once(&self.current).chain(&self.comparative)
    }

    pub(crate) fn is_canonical(&self) -> bool {
        self.spans().all(|span| {
            !span.label.is_empty()
                && span.label.len() <= 128
                && !span.periods.is_empty()
                && span.periods.len() <= MAX_RANGE_PERIODS
                && span
                    .periods
                    .iter()
                    .all(|period| !period.is_empty() && period.len() <= 128)
                && span.periods.windows(2).all(|pair| pair[0] < pair[1])
        })
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        let span = |w: &mut Writer, column: &ConsolidationSpan| {
            w.str(&column.label).list(&column.periods, |w, period| {
                w.str(period);
            });
        };
        span(w, &self.current);
        w.opt(self.comparative.as_ref(), span);
    }

    pub(crate) fn read(r: &mut fa_model::Reader<'_>) -> Result<Self, fa_model::DecodeError> {
        fn span(r: &mut fa_model::Reader<'_>) -> Result<ConsolidationSpan, fa_model::DecodeError> {
            let label = r.str(128, "consolidation range label")?.to_string();
            let periods = r.list(MAX_RANGE_PERIODS, "consolidation range periods", |r| {
                Ok(r.str(128, "consolidation range period")?.to_string())
            })?;
            Ok(ConsolidationSpan { label, periods })
        }
        let current = span(r)?;
        let comparative = r.opt("consolidation comparative range", span)?;
        let selection = Self {
            current,
            comparative,
        };
        if !selection.is_canonical() {
            return Err(r.invalid("canonical consolidation range"));
        }
        Ok(selection)
    }
}

/// The most periods one range column folds: ten years of thirteen periods
/// and their adjustments.
pub const MAX_RANGE_PERIODS: usize = 240;

/// One column of a group report over a range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupColumn {
    /// The periods its income statement folds; `group.period` is the label.
    pub periods: Vec<String>,
    pub group: Consolidation,
}

/// A group report over a range of periods and, if asked for, the range it
/// is compared with (fa-zynl). Each column is its own run: revenue,
/// expenses, their eliminations and the minority's share are taken over
/// the column's days, the balance sheet is the stock on its last day, and
/// the ownership is the one of that day, which must hold for the whole
/// range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsolidationRange {
    /// The shared functional unit of a functional report; `None` in native
    /// units.
    pub base_unit: Option<UnitId>,
    pub current: GroupColumn,
    pub comparative: Option<GroupColumn>,
}

impl ConsolidationRange {
    pub fn columns(&self) -> impl Iterator<Item = &GroupColumn> {
        std::iter::once(&self.current).chain(&self.comparative)
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.current.group.known_at
    }

    /// The last day either column reads.
    #[must_use]
    pub fn effective_through(&self) -> DateDay {
        self.columns()
            .map(|column| column.group.effective_through)
            .max()
            .unwrap_or(self.current.group.effective_through)
    }

    /// The certified output (`fa:consolidation:v2`, or
    /// `fa:functional-consolidation:v2` with the functional unit): each
    /// column's periods and its run in the month's `fa:consolidation:v1`
    /// encoding, under the range's label. A month keeps its v1 output.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut columns = Vec::new();
        for column in self.columns() {
            columns.push((&column.periods, column.group.canonical_bytes()?));
        }
        let mut w = Writer::new();
        match self.base_unit {
            Some(unit) => {
                w.fixed(
                    crate::certificate::FUNCTIONAL_CONSOLIDATION_RANGE_OUTPUT_FORMAT.as_bytes(),
                )
                .u32(unit.0)
                .str("retained-base-amounts");
            }
            None => {
                w.fixed(crate::certificate::CONSOLIDATION_RANGE_OUTPUT_FORMAT.as_bytes());
            }
        }
        w.list(&columns, |w, (periods, run)| {
            w.list(periods, |w, period| {
                w.str(period);
            })
            .bytes(run);
        });
        w.finish()
    }

    pub(crate) fn set_known_at(&mut self, known_at: CommitSeq) {
        self.current.group.set_known_at(known_at);
        if let Some(comparative) = &mut self.comparative {
            comparative.group.set_known_at(known_at);
        }
    }
}

fn refusal(why: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(CONSOLIDATION_REFUSED, exit::REFUSAL, why, CITE, fix)
}

fn entity_id(book: &BookContext, code: &str) -> Id128 {
    Id128(legal_entity_vid(book.book_id, code).0.to_be_bytes())
}

fn assign_fix(role: &str) -> String {
    format!(
        "assign the role to its account (fa chart role <account> {role}); fa chart roles shows what each role means and which accounts hold it"
    )
}

/// Concordat's refusal in the book's words: entity and account ids become
/// their codes, and the fix names what to check.
fn concordat_refusal(
    error: &ConcordatError,
    entities: &BTreeMap<Id128, String>,
    accounts: &BTreeMap<u128, (String, String)>,
    units: &fa_money::UnitRegistry,
) -> Refusal {
    let entity = |id: &Id128| entities.get(id).cloned().unwrap_or_else(|| id.to_hex());
    let account = |id: u128| {
        accounts
            .get(&id)
            .map_or_else(|| format!("{id:032x}"), |(code, _)| code.clone())
    };
    let money = |unit: u32, mantissa: i128| {
        fa_money::Amount::new(fa_money::UnitId(unit), mantissa).render(units)
    };
    let why = match error {
        ConcordatError::UnmatchedIntercompanyGroup {
            unit_id,
            residual,
            nets,
        } => format!(
            "the group's intercompany accounts are {} out of balance (debits minus credits): {}",
            money(*unit_id, *residual),
            nets.iter()
                .map(|(e, a, net)| format!(
                    "{} carries {} on {}",
                    entity(e),
                    money(*unit_id, *net),
                    account(*a)
                ))
                .collect::<Vec<_>>()
                .join("; ")
        ),
        ConcordatError::InvestmentEquityMismatch {
            parent_entity,
            investment_account_id,
            subsidiaries,
            unit_id,
            investment_balance,
            expected_controlling_equity,
        } => format!(
            "{} carries {} on investment account {}, but its share of the contributed capital of {} is {}",
            entity(parent_entity),
            money(*unit_id, *investment_balance),
            account(*investment_account_id),
            subsidiaries
                .iter()
                .map(&entity)
                .collect::<Vec<_>>()
                .join(", "),
            money(*unit_id, *expected_controlling_equity)
        ),
        other => {
            let mut why = other.to_string();
            for (id, code) in entities {
                why = why.replace(&id.to_hex(), code);
            }
            for (id, (code, _)) in accounts {
                why = why.replace(&format!("{id:032x}"), code);
            }
            why
        }
    };
    let fix = match error {
        ConcordatError::UnmatchedIntercompanyGroup { .. } => {
            "every intercompany balance and charge needs its counterparty's side in the same unit: post the missing side under the counterparty's legal_entity, or correct the one recorded on the wrong account (fa tb shows each account); a sale into inventory leaves unrealized profit, which consolidation does not eliminate yet (fa-76hy)"
        }
        ConcordatError::InvestmentEquityMismatch { .. } => {
            "a parent's investment at cost equals its share of each subsidiary's contributed capital, or an immutable reviewed acquisition allocation (`fa entity acquisition-allocation`) reconciles consideration, historical capital, identifiable fair-value components, and goodwill: check the OWNS stake (fa party ownership), investment_in_subsidiary and contributed_capital roles, or record the acquisition allocation with reviewed evidence"
        }
        _ => {
            "correct the named roles, ownership or balances and run the consolidation again; nothing is posted to balance it"
        }
    };
    refusal(why, fix)
}

/// The OWNS stake as whole basis points, refusing one that is not.
fn stake_bps(num: i128, den: u128, owner: &str, owned: &str) -> Result<u16, Refusal> {
    let bps = u128::try_from(num)
        .ok()
        .and_then(|n| n.checked_mul(10_000))
        .filter(|scaled| scaled % den == 0)
        .map(|scaled| scaled / den)
        .and_then(|bps| u16::try_from(bps).ok())
        .filter(|bps| (1..=10_000).contains(bps));
    bps.ok_or_else(|| {
        refusal(
            format!(
                "{owner} owns {num}/{den} of {owned}, which is not a whole number of basis points"
            ),
            "record the stake as a fraction of 10000 (fa party relate <owner> <owned> --kind owns --pct <bps>/10000); NCI is computed in basis points",
        )
    })
}

pub(crate) fn consolidate_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Outcome<Consolidation> {
    Ok(consolidate_at_basis(
        db,
        book,
        &ConsolidationSpan::month(period),
        at,
        false,
        false,
    )?
    .map(|(_, group)| group))
}

pub(crate) fn consolidate_functional_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Outcome<FunctionalConsolidation> {
    Ok(
        consolidate_at_basis(db, book, &ConsolidationSpan::month(period), at, true, false)?
            .map(|(base_unit, group)| FunctionalConsolidation { base_unit, group }),
    )
}

pub(crate) fn declared_consolidation_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Outcome<Consolidation> {
    Ok(
        consolidate_at_basis(db, book, &ConsolidationSpan::month(period), at, false, true)?
            .map(|(_, group)| group),
    )
}

pub(crate) fn declared_functional_consolidation_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    period: &str,
    at: CommitSeq,
) -> Outcome<FunctionalConsolidation> {
    Ok(
        consolidate_at_basis(db, book, &ConsolidationSpan::month(period), at, true, true)?
            .map(|(base_unit, group)| FunctionalConsolidation { base_unit, group }),
    )
}

/// A declared group report over a range and its comparative (fa-zynl),
/// each column its own run at the same prefix.
pub(crate) fn declared_consolidation_range_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    selection: &ConsolidationRangeSelection,
    at: CommitSeq,
    functional: bool,
) -> Outcome<ConsolidationRange> {
    let mut columns = Vec::new();
    let mut base_unit = None;
    for span in selection.spans() {
        match consolidate_at_basis(db, book, span, at, functional, true)? {
            Ok((unit, group)) => {
                base_unit = Some(unit);
                columns.push(GroupColumn {
                    periods: span.periods.clone(),
                    group,
                });
            }
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    let mut columns = columns.into_iter();
    let current = columns
        .next()
        .ok_or_else(|| KernelError::Corrupt("a consolidation range has no column".into()))?;
    Ok(Ok(ConsolidationRange {
        base_unit: base_unit.filter(|_| functional),
        current,
        comparative: columns.next(),
    }))
}

fn invalid_pair_history(message: impl Into<String>) -> BookError {
    KernelError::Corrupt(format!(
        "consolidation intercompany declaration history: {}",
        message.into()
    ))
    .into()
}

fn pair_extension_bytes(proposal: &fa_model::EntryPayload) -> Option<&[u8]> {
    proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
        .map(|(_, bytes)| bytes.as_slice())
}

fn paired_entity(
    leg: &fa_model::LegPayload,
    entities: &BTreeMap<VId, Id128>,
) -> Result<Id128, BookError> {
    let mut declared = leg
        .dimension_set
        .iter()
        .filter(|(kind, _)| *kind == LEGAL_ENTITY_DIMENSION)
        .map(|(_, value)| value);
    match (declared.next(), declared.next()) {
        (Some(value), None) => entities
            .get(value)
            .copied()
            .ok_or_else(|| invalid_pair_history("paired leg names an undeclared entity")),
        _ => Err(invalid_pair_history(
            "paired leg requires exactly one legal entity",
        )),
    }
}

fn accumulate_pair(
    selected: &mut BTreeMap<String, MatchedIntercompanyPair>,
    pair: &MatchedIntercompanyPair,
) -> Result<(), BookError> {
    let accumulated =
        selected
            .entry(pair.pair_code.clone())
            .or_insert_with(|| MatchedIntercompanyPair {
                entity_a_net: 0,
                entity_b_net: 0,
                difference_leg: None,
                ..pair.clone()
            });
    if accumulated.kind != pair.kind
        || accumulated.unit_id != pair.unit_id
        || accumulated.entity_a != pair.entity_a
        || accumulated.account_a != pair.account_a
        || accumulated.entity_b != pair.entity_b
        || accumulated.account_b != pair.account_b
    {
        return Err(invalid_pair_history(
            "an immutable pair key changed its endpoints or accounting category",
        ));
    }
    accumulated.entity_a_net = accumulated
        .entity_a_net
        .checked_add(pair.entity_a_net)
        .ok_or_else(|| invalid_pair_history("declared pair stock overflow"))?;
    accumulated.entity_b_net = accumulated
        .entity_b_net
        .checked_add(pair.entity_b_net)
        .ok_or_else(|| invalid_pair_history("declared pair stock overflow"))?;
    accumulated.difference_leg = match (accumulated.difference_leg, pair.difference_leg) {
        (None, None) => None,
        (None, Some((acct, delta))) => (delta != 0).then_some((acct, delta)),
        (Some(existing), None) => Some(existing),
        (Some((a_acct, a_delta)), Some((b_acct, b_delta))) => {
            if a_acct != b_acct {
                return Err(invalid_pair_history(
                    "an immutable pair key changed its difference account",
                ));
            }
            let sum = a_delta
                .checked_add(b_delta)
                .ok_or_else(|| invalid_pair_history("declared pair difference overflow"))?;
            (sum != 0).then_some((a_acct, sum))
        }
    };
    Ok(())
}

/// Derive each pair's contribution from its original immutable leg ordinals.
/// Validate the whole retained declaration history before selecting amounts:
/// reversing a pair never frees its key, and a later-effective reversal does
/// not erase an earlier stock. Income includes the actual period's reversal
/// movement even when its cumulative pair balance is zero.
#[allow(clippy::too_many_arguments)]
fn declared_pair_inputs<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    spec: &BookSpec,
    chart: &[Account],
    periods: &[String],
    through: DateDay,
    at: CommitSeq,
    functional: bool,
) -> Outcome<(Vec<MatchedIntercompanyPair>, Vec<MatchedIntercompanyPair>)> {
    let entries = fa_registers::entries_at(db, book, at).map_err(BookError::from)?;
    let by_vid: BTreeMap<_, _> = entries
        .iter()
        .map(|(vid, entry, recorded)| (*vid, (entry, *recorded)))
        .collect();
    if by_vid.len() != entries.len() {
        return Err(invalid_pair_history("duplicate entry identity"));
    }
    let entities: BTreeMap<_, _> = spec
        .entities
        .iter()
        .map(|entity| {
            (
                entity_value_vid(book.book_id, &entity.code),
                entity_id(book, &entity.code),
            )
        })
        .collect();
    let accounts: BTreeMap<_, _> = chart.iter().map(|account| (account.id, account)).collect();
    let mut reversed_by = BTreeMap::new();
    for (vid, entry, _) in &entries {
        if entry.proposal.class == EntryClass::REVERSAL {
            for supersession in &entry.proposal.supersession {
                if supersession.kind == SupersessionKind::Reverses
                    && reversed_by.insert(supersession.target.vid, *vid).is_some()
                {
                    return Err(invalid_pair_history("an entry is reversed more than once"));
                }
            }
        }
    }
    let mut liveness = fa_registers::open_items::ReversalLiveness::new(&reversed_by);
    let mut keys = BTreeSet::new();
    let mut stock = BTreeMap::new();
    let mut income = BTreeMap::new();
    for (vid, entry, recorded_at) in &entries {
        // Cycle detection does not select rows; both monetary sides of each
        // reversal still contribute under their own effective coordinates.
        liveness.is_live(*vid).map_err(BookError::from)?;
        let proposal = &entry.proposal;
        let pairs = proposal
            .intercompany_pairs()
            .map_err(|error| invalid_pair_history(error.to_string()))?;
        if proposal.class == EntryClass::REVERSAL {
            let [supersession] = proposal.supersession.as_slice() else {
                return Err(invalid_pair_history(
                    "a reversal requires one immutable target",
                ));
            };
            if supersession.kind != SupersessionKind::Reverses {
                return Err(invalid_pair_history("a reversal must reverse its target"));
            }
            let (target, target_at) = by_vid
                .get(&supersession.target.vid)
                .ok_or_else(|| invalid_pair_history("reversal target is absent"))?;
            if (pairs.is_some() || pair_extension_bytes(&target.proposal).is_some())
                && (supersession.target.vid == *vid
                    || target_at > recorded_at
                    || target.entry_digest != supersession.target.entry_digest
                    || pair_extension_bytes(&target.proposal) != pair_extension_bytes(proposal)
                    || target.proposal.legs.len() != proposal.legs.len()
                    || target
                        .proposal
                        .legs
                        .iter()
                        .zip(&proposal.legs)
                        .any(|(a, b)| {
                            a.account_ref != b.account_ref
                                || a.amount != b.amount
                                || a.base_amount != b.base_amount
                                || a.dimension_set != b.dimension_set
                                || a.side.flipped() != b.side
                        }))
            {
                return Err(invalid_pair_history(
                    "pair reversal is not its immutable target's exact side-swap",
                ));
            }
        }
        let Some(pairs) = pairs else {
            continue;
        };
        pairs
            .validate_shape(proposal.legs.len())
            .map_err(|error| invalid_pair_history(error.to_string()))?;
        let fx_valued = proposal.base_totals.is_some();
        if proposal.schema_minor < fa_model::entry::INTERCOMPANY_PAIRS_SCHEMA_MINOR
            || !matches!(
                proposal.class,
                EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
            )
            || (proposal.class != EntryClass::REVERSAL
                && !matches!(&proposal.origin, EntryOrigin::Intent { .. }))
            || proposal.legs.iter().any(|leg| leg.amount.mantissa < 0)
            || (!fx_valued
                && proposal
                    .legs
                    .iter()
                    .any(|leg| leg.amount.unit != spec.base_unit || leg.base_amount.is_some()))
            || (fx_valued
                && proposal.legs.iter().any(|leg| {
                    leg.base_amount
                        .is_none_or(|b| b.unit != spec.base_unit || b.mantissa < 0)
                }))
        {
            return Err(invalid_pair_history("unsupported native pair proposal"));
        }
        let mut totals: BTreeMap<Id128, (i128, i128)> = BTreeMap::new();
        for leg in &proposal.legs {
            let total = totals.entry(paired_entity(leg, &entities)?).or_default();
            let slot = match leg.side {
                fa_money::Side::Debit => &mut total.0,
                fa_money::Side::Credit => &mut total.1,
            };
            let valued_mantissa = if fx_valued {
                leg.base_amount
                    .expect("validated FX leg base_amount")
                    .mantissa
            } else {
                leg.amount.mantissa
            };
            *slot = slot
                .checked_add(valued_mantissa)
                .ok_or_else(|| invalid_pair_history("paired entry entity amount overflow"))?;
        }
        if totals.values().any(|(debits, credits)| debits != credits) {
            return Err(invalid_pair_history(
                "paired entry does not balance per entity",
            ));
        }
        let signed_mantissa = |side: fa_money::Side, mantissa: i128| match side {
            fa_money::Side::Debit => Ok(mantissa),
            fa_money::Side::Credit => mantissa
                .checked_neg()
                .ok_or_else(|| invalid_pair_history("paired amount cannot be negated")),
        };
        for pair in pairs.pairs {
            let left = &proposal.legs[usize::from(pair.left_leg)];
            let right = &proposal.legs[usize::from(pair.right_leg)];
            let entity_a = paired_entity(left, &entities)?;
            let entity_b = paired_entity(right, &entities)?;
            if left.amount.mantissa <= 0
                || right.amount.mantissa <= 0
                || left.side == right.side
                || left.account_ref == right.account_ref
                || entity_a == entity_b
                || (proposal.class != EntryClass::REVERSAL && !keys.insert(pair.pair_key.clone()))
            {
                return Err(invalid_pair_history(
                    "pair requires one unused key and reciprocal legs on distinct entities and accounts",
                ));
            }
            let (left_functional, right_functional, diff_info) = if fx_valued {
                let left_base = left.base_amount.expect("validated FX base_amount");
                let right_base = right.base_amount.expect("validated FX base_amount");
                if left_base.mantissa <= 0 || right_base.mantissa <= 0 {
                    return Err(invalid_pair_history(
                        "FX-valued pair legs require positive base-unit valuations",
                    ));
                }
                let a_net = signed_mantissa(left.side, left_base.mantissa)?;
                let b_net = signed_mantissa(right.side, right_base.mantissa)?;
                let net_base = a_net
                    .checked_add(b_net)
                    .ok_or_else(|| invalid_pair_history("FX pair base sum overflow"))?;
                let diff_leg = match (net_base == 0, pair.difference_leg) {
                    (true, None) => None,
                    (false, Some(diff_ord)) => {
                        let diff = &proposal.legs[usize::from(diff_ord)];
                        let diff_entity = paired_entity(diff, &entities)?;
                        if (diff_entity != entity_a && diff_entity != entity_b)
                            || diff.account_ref == left.account_ref
                            || diff.account_ref == right.account_ref
                            || diff.amount.unit != spec.base_unit
                            || diff.amount.mantissa <= 0
                            || diff.base_amount != Some(diff.amount)
                        {
                            return Err(invalid_pair_history(
                                "FX intercompany difference_leg does not satisfy kernel shape",
                            ));
                        }
                        let diff_signed = signed_mantissa(diff.side, diff.amount.mantissa)?;
                        if net_base.checked_add(diff_signed) != Some(0) {
                            return Err(invalid_pair_history(
                                "FX intercompany difference_leg does not absorb the exact base difference",
                            ));
                        }
                        Some((diff.account_ref.0, net_base))
                    }
                    _ => {
                        return Err(invalid_pair_history(
                            "FX-valued pair requires difference_leg iff base-unit difference is non-zero",
                        ));
                    }
                };
                (a_net, b_net, diff_leg)
            } else {
                if left.amount != right.amount || pair.difference_leg.is_some() {
                    return Err(invalid_pair_history(
                        "pure base-unit pair requires equal positive amounts without a difference_leg",
                    ));
                }
                (
                    signed_mantissa(left.side, left.amount.mantissa)?,
                    signed_mantissa(right.side, right.amount.mantissa)?,
                    None,
                )
            };
            // A future-effective declaration cannot change an earlier stock
            // or its income. Still validate its immutable key and history above.
            if proposal.effective_date > through {
                continue;
            }
            if !functional
                && (fx_valued
                    || left.amount.unit != spec.base_unit
                    || right.amount.unit != spec.base_unit
                    || pair.difference_leg.is_some())
            {
                return Ok(Err(refusal(
                    format!(
                        "declared intercompany pair `{}` is FX-valued ({} / {}); native-unit consolidation cannot eliminate legs across currencies",
                        pair.pair_key,
                        book.units
                            .get(left.amount.unit)
                            .map_or("?", |u| u.code.as_str()),
                        book.units
                            .get(right.amount.unit)
                            .map_or("?", |u| u.code.as_str()),
                    ),
                    "rerun consolidation in functional currency with `--functional` (fa consolidate --period <PERIOD> --functional)",
                )));
            }
            let account_type = |id| {
                accounts
                    .get(&id)
                    .filter(|account| account.is_leaf)
                    .map(|account| account.account_type)
                    .ok_or_else(|| invalid_pair_history("paired account is absent or not a leaf"))
            };
            let kinds = (
                account_type(left.account_ref.0)?,
                account_type(right.account_ref.0)?,
            );
            let kind = match kinds {
                (1, 2) | (2, 1) => IntercompanyPairKind::ReciprocalReceivablePayable,
                (4, 5) | (5, 4) => IntercompanyPairKind::ReciprocalRevenueExpense,
                _ => {
                    return Ok(Err(refusal(
                        format!(
                            "declared pair `{}` does not pair reciprocal Asset/Liability or Revenue/Expense accounts",
                            pair.pair_key
                        ),
                        "declare reciprocal asset/liability or revenue/expense pairs separately; inventory-profit, capital and cross-category elimination require an explicit accounting law",
                    )));
                }
            };
            if let Some((diff_acct, _)) = diff_info {
                account_type(diff_acct)?;
            }
            let contribution = MatchedIntercompanyPair {
                pair_code: pair.pair_key,
                kind,
                unit_id: spec.base_unit.0,
                entity_a,
                account_a: left.account_ref.0,
                entity_a_net: left_functional,
                entity_b,
                account_b: right.account_ref.0,
                entity_b_net: right_functional,
                difference_leg: diff_info,
            };
            accumulate_pair(&mut stock, &contribution)?;
            if kind == IntercompanyPairKind::ReciprocalRevenueExpense
                && periods
                    .contains(&fa_registers::entry_period(book, entry).map_err(BookError::from)?)
            {
                accumulate_pair(&mut income, &contribution)?;
            }
        }
    }
    Ok(Ok((
        stock.into_values().collect(),
        income.into_values().collect(),
    )))
}

fn consolidate_at_basis<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    span: &ConsolidationSpan,
    at: CommitSeq,
    functional: bool,
    declared: bool,
) -> Outcome<(UnitId, Consolidation)> {
    let historical = crate::certificate::context_at(db, book, at)?;
    let book = historical.book();
    let spec = fa_journal::genesis::read_book_spec_at(db, at)?.ok_or(BookError::NoBook)?;
    if functional && let Err(refusal) = spec.validate_functional_units(&book.units) {
        return Ok(Err(refusal));
    }
    if spec.entities.len() < 2 {
        return Ok(Err(refusal(
            format!(
                "this book declares {} legal entit{}; a consolidation needs a group of two or more",
                spec.entities.len(),
                if spec.entities.len() == 1 { "y" } else { "ies" }
            ),
            "consolidate a book created with one --entity per group member (fa book create --entity CODE:Name ...), or, when each company keeps a book of its own, consolidate those books with fa consolidate --period <code> --input <members.json>",
        )));
    }
    // A month folds its own days; a range, the first to the last day of its
    // periods.
    let period = span.label.as_str();
    let periods = span.periods.as_slice();
    let mut first = None;
    let mut last = None;
    for code in periods {
        let Some(row) = db
            .vertex_at(period_vid(&book.calendar.id, code), at)
            .map_err(KernelError::from)?
            .filter(|row| row.labels.contains(&label::PERIOD))
        else {
            return Ok(Err(fa_journal::Refusal::unknown_period(code, at)));
        };
        let row = PeriodRow::decode(&row)?;
        let end = DateDay(
            row.end
                .0
                .checked_sub(1)
                .ok_or_else(|| KernelError::Corrupt("period end underflow".into()))?,
        );
        first = Some(first.map_or(row.start, |day: DateDay| day.min(row.start)));
        last = Some(last.map_or(end, |day: DateDay| day.max(end)));
    }
    let (Some(effective_from), Some(through)) = (first, last) else {
        return Err(KernelError::Corrupt("a consolidation column has no period".into()).into());
    };

    // The chart at the prefix.
    let mut chart = Vec::new();
    let mut accounts = BTreeMap::new();
    for row in fa_journal::op_witness::vertices_at(db, at).map_err(KernelError::from)? {
        if !row.labels.contains(&label::ACCOUNT) {
            continue;
        }
        if bytes(&row, property::BOOK_ID, "consolidation account book")? != book.book_id.0 {
            return Err(KernelError::Corrupt(
                "consolidation account belongs to another book".into(),
            )
            .into());
        }
        let account = AccountRow::decode(&row)?;
        accounts.insert(account.vid.0, (account.code.clone(), account.name.clone()));
        chart.push(Account {
            id: account.vid.0,
            code: account.code,
            name: account.name,
            account_type: account.account_type,
            is_leaf: account.is_leaf,
        });
    }
    chart.sort_by(|a, b| a.code.cmp(&b.code).then(a.id.cmp(&b.id)));

    // The ownership graph on the period's last day, between group entities.
    let codes: BTreeMap<VId, String> = spec
        .entities
        .iter()
        .map(|e| (legal_entity_vid(book.book_id, &e.code), e.code.clone()))
        .collect();
    let rea = fa_journal::rea::read_rea_at(db, book, at)?;
    let mut owners: BTreeMap<String, Vec<(String, u16)>> = BTreeMap::new();
    for edge in &rea.relationships {
        let RelationshipKind::Owns { pct } = edge.spec.kind else {
            continue;
        };
        // A range is reported under the ownership of its last day, which
        // must then hold on each of its days: a stake that starts or ends
        // inside it would put another owner's share in the range's income.
        if !span.is_month()
            && codes.contains_key(&edge.spec.from)
            && codes.contains_key(&edge.spec.to)
            && let Some(day) = [Some(edge.spec.valid_from), edge.spec.valid_to]
                .into_iter()
                .flatten()
                .find(|day| *day > effective_from && *day <= through)
        {
            return Ok(Err(refusal(
                format!(
                    "{}'s stake in {} changes on {} inside {period} ({} to {}); a range is consolidated under one ownership",
                    codes[&edge.spec.from],
                    codes[&edge.spec.to],
                    day.render(),
                    effective_from.render(),
                    through.render()
                ),
                format!(
                    "consolidate the periods before and after {} separately (fa consolidate --for <first>..<last>), or each month (fa consolidate --period <code>)",
                    day.render()
                ),
            )));
        }
        if !edge.spec.is_active_on(through) {
            continue;
        }
        let (Some(owner), Some(owned)) = (codes.get(&edge.spec.from), codes.get(&edge.spec.to))
        else {
            continue;
        };
        let bps = match stake_bps(pct.num(), pct.den(), owner, owned) {
            Ok(bps) => bps,
            Err(refusal) => return Ok(Err(refusal)),
        };
        owners
            .entry(owned.clone())
            .or_default()
            .push((owner.clone(), bps));
    }
    let mut parent_of: BTreeMap<String, (String, u16)> = BTreeMap::new();
    for (owned, list) in &owners {
        match list.as_slice() {
            [(owner, bps)] => {
                parent_of.insert(owned.clone(), (owner.clone(), *bps));
            }
            _ => {
                return Ok(Err(refusal(
                    format!(
                        "{owned} is owned by several group entities on {}: {}",
                        through.render(),
                        list.iter()
                            .map(|(o, bps)| format!("{o} ({bps} bps)"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    "consolidation follows one group parent per subsidiary; end the other OWNS edges (fa party relate ... --valid-to) or consolidate them separately (fa-76hy)",
                )));
            }
        }
    }
    for start in parent_of.keys() {
        let mut seen = BTreeSet::from([start.as_str()]);
        let mut cursor = start.as_str();
        while let Some((parent, _)) = parent_of.get(cursor) {
            if !seen.insert(parent.as_str()) {
                return Ok(Err(refusal(
                    format!("the group's OWNS edges form a cycle through {start}"),
                    "end the OWNS edge that closes the cycle (fa party ownership shows each stake)",
                )));
            }
            cursor = parent.as_str();
        }
    }
    // The accounts each role names.
    let roles = fa_journal::account_roles_at(db, book, at)?;
    let role = |name: &str| -> Vec<u128> {
        roles
            .accounts_with(name)
            .into_iter()
            .map(|vid| vid.0)
            .collect()
    };
    let capital = role("contributed_capital");
    let investments = role("investment_in_subsidiary");
    let single = |name: &str, needed: bool| -> Result<Option<u128>, Refusal> {
        match role(name).as_slice() {
            [] if needed => Err(refusal(
                format!(
                    "a partly owned subsidiary needs a `{name}` account, and none holds the role"
                ),
                assign_fix(name),
            )),
            [] => Ok(None),
            [only] => Ok(Some(*only)),
            many => Err(refusal(
                format!(
                    "{} accounts hold the `{name}` role ({}); consolidation reads one",
                    many.len(),
                    many.iter()
                        .map(|id| accounts.get(id).map_or("?", |(code, _)| code.as_str()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                format!(
                    "remove the role from all but one (fa chart role <account> {name} --remove); fa chart roles lists the holders"
                ),
            )),
        }
    };
    let partial = parent_of.values().any(|(_, bps)| *bps < 10_000);
    let (nci, nci_income) = match (
        single("noncontrolling_interest", partial),
        single("noncontrolling_interest_income", partial),
    ) {
        (Ok(nci), Ok(income)) => (nci, income),
        (Err(refusal), _) | (_, Err(refusal)) => return Ok(Err(refusal)),
    };
    if !parent_of.is_empty() {
        for (needed, name) in [
            (&capital, "contributed_capital"),
            (&investments, "investment_in_subsidiary"),
        ] {
            if needed.is_empty() {
                return Ok(Err(refusal(
                    format!("the group has subsidiaries, and no account holds the `{name}` role"),
                    assign_fix(name),
                )));
            }
        }
    }
    let mut intercompany = role("intercompany");
    intercompany.extend(role("intercompany_activity"));

    // The quantities (hours, shares) that the balance sheet and the income
    // statement leave out, in that order. Only a functional group has any.
    let mut left_out = [BTreeMap::new(), BTreeMap::new()];

    // Each member's posted stock through the period's last day.
    let stock = if functional {
        let stock = fa_registers::fold_functional_stock(db, book, through, Some(at))
            .map_err(BookError::from)?;
        if stock.base_unit != spec.base_unit {
            return Err(KernelError::Corrupt(
                "functional group stock differs from the historical book's base unit".into(),
            )
            .into());
        }
        left_out[0] = stock.excluded_quantity_units;
        fa_registers::entity::EntityStock {
            known_at: stock.known_at,
            through: stock.effective_through,
            cells: stock
                .cells
                .into_iter()
                .map(|cell| fa_registers::entity::EntityBalance {
                    entity: cell.key.entity,
                    account: cell.key.account,
                    unit_id: cell.key.unit_id,
                    debits: cell.debits,
                    credits: cell.credits,
                })
                .collect(),
        }
    } else {
        fa_registers::stock_by_entity(db, book, through, Some(at)).map_err(BookError::from)?
    };
    let mut balances: BTreeMap<String, Vec<AccountBalance>> = spec
        .entities
        .iter()
        .map(|e| (e.code.clone(), Vec::new()))
        .collect();
    let mut summed: BTreeMap<(u128, u32), (i128, i128)> = BTreeMap::new();
    for cell in &stock.cells {
        let Some(list) = cell.entity.as_ref().and_then(|code| balances.get_mut(code)) else {
            return Err(KernelError::Corrupt(format!(
                "a posted leg on account {:032x} names no declared legal entity in a multi-entity book",
                cell.account.0
            ))
            .into());
        };
        list.push(AccountBalance {
            account_id: cell.account.0,
            unit_id: cell.unit_id,
            debits: cell.debits,
            credits: cell.credits,
        });
        let slot = summed.entry((cell.account.0, cell.unit_id)).or_default();
        slot.0 = slot
            .0
            .checked_add(cell.debits)
            .ok_or(fa_registers::RegisterError::Overflow)
            .map_err(BookError::from)?;
        slot.1 = slot
            .1
            .checked_add(cell.credits)
            .ok_or(fa_registers::RegisterError::Overflow)
            .map_err(BookError::from)?;
    }
    // Native entity stock is checked against the independent native book
    // fold. Functional stock already checks each entry's balance by entity;
    // every one of its posted cells is assigned to exactly one member above.
    if !functional {
        let whole =
            fa_registers::balance_as_of(db, book, through, Some(at)).map_err(BookError::from)?;
        let plain: BTreeMap<(u128, u32), (i128, i128)> = whole
            .rows
            .iter()
            .filter(|r| r.debits != 0 || r.credits != 0)
            .map(|r| ((r.account.0, r.unit_id), (r.debits, r.credits)))
            .collect();
        summed.retain(|_, (d, c)| *d != 0 || *c != 0);
        if summed != plain {
            return Err(KernelError::Corrupt(
                "the members' stock does not sum to the book's posted stock".into(),
            )
            .into());
        }
    }

    // Each member's activity in the period, outside the classes the income
    // statement excludes (Closing entries and their reversals), as `fa
    // statement income-statement` folds it.
    let income_definition = fa_statements::StatementDefinition::embedded("income-statement")
        .map_err(|e| KernelError::Corrupt(format!("embedded income statement: {e}")))?;
    let excluded = income_definition.excluded_classes();
    let activity = if functional && let [only] = periods {
        let activity = fa_registers::fold_period_functional_excluding_classes(
            db,
            book,
            only,
            Some(at),
            excluded,
        )
        .map_err(BookError::from)?;
        if activity.base_unit != spec.base_unit {
            return Err(KernelError::Corrupt(
                "functional group activity differs from the historical book's base unit".into(),
            )
            .into());
        }
        left_out[1] = activity.excluded_quantity_units;
        fa_registers::entity::EntityActivity {
            known_at: activity.known_at,
            periods: vec![activity.period],
            cells: activity
                .cells
                .into_iter()
                .map(|cell| fa_registers::entity::EntityBalance {
                    entity: cell.key.entity,
                    account: cell.key.account,
                    unit_id: cell.key.unit_id,
                    debits: cell.debits,
                    credits: cell.credits,
                })
                .collect(),
        }
    } else if functional {
        // A range: each period's verified functional activity, summed by
        // member, account and unit.
        let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
        let folds = fa_registers::fold_periods_functional_excluding_classes(
            db,
            book,
            &codes,
            Some(at),
            excluded,
        )
        .map_err(BookError::from)?;
        let overflow = || BookError::from(fa_registers::RegisterError::Overflow);
        let mut known_at = None;
        let mut sums: BTreeMap<(Option<String>, VId, u32), (i128, i128)> = BTreeMap::new();
        for fold in folds {
            if fold.base_unit != spec.base_unit {
                return Err(KernelError::Corrupt(
                    "functional group activity differs from the historical book's base unit".into(),
                )
                .into());
            }
            if known_at
                .replace(fold.known_at)
                .is_some_and(|seen| seen != fold.known_at)
            {
                return Err(KernelError::Corrupt(
                    "functional group periods were read at different prefixes".into(),
                )
                .into());
            }
            for (unit, legs) in fold.excluded_quantity_units {
                let total = left_out[1].entry(unit).or_default();
                *total = total.checked_add(legs).ok_or_else(overflow)?;
            }
            for cell in fold.cells {
                let slot = sums
                    .entry((cell.key.entity, cell.key.account, cell.key.unit_id))
                    .or_default();
                slot.0 = slot.0.checked_add(cell.debits).ok_or_else(overflow)?;
                slot.1 = slot.1.checked_add(cell.credits).ok_or_else(overflow)?;
            }
        }
        fa_registers::entity::EntityActivity {
            known_at: known_at.ok_or_else(|| {
                KernelError::Corrupt("a functional group range has no period".into())
            })?,
            periods: periods.to_vec(),
            cells: sums
                .into_iter()
                .map(|((entity, account, unit_id), (debits, credits))| {
                    fa_registers::entity::EntityBalance {
                        entity,
                        account,
                        unit_id,
                        debits,
                        credits,
                    }
                })
                .collect(),
        }
    } else {
        fa_registers::period_activity_by_entity(db, book, periods, Some(at), excluded)
            .map_err(BookError::from)?
    };
    let mut activity_of: BTreeMap<String, Vec<AccountBalance>> = spec
        .entities
        .iter()
        .map(|e| (e.code.clone(), Vec::new()))
        .collect();
    let mut summed: BTreeMap<(u128, u32), (i128, i128)> = BTreeMap::new();
    for cell in &activity.cells {
        let Some(list) = cell
            .entity
            .as_ref()
            .and_then(|code| activity_of.get_mut(code))
        else {
            return Err(KernelError::Corrupt(format!(
                "a posted leg on account {:032x} names no declared legal entity in a multi-entity book",
                cell.account.0
            ))
            .into());
        };
        list.push(AccountBalance {
            account_id: cell.account.0,
            unit_id: cell.unit_id,
            debits: cell.debits,
            credits: cell.credits,
        });
        let slot = summed.entry((cell.account.0, cell.unit_id)).or_default();
        slot.0 = slot
            .0
            .checked_add(cell.debits)
            .ok_or(fa_registers::RegisterError::Overflow)
            .map_err(BookError::from)?;
        slot.1 = slot
            .1
            .checked_add(cell.credits)
            .ok_or(fa_registers::RegisterError::Overflow)
            .map_err(BookError::from)?;
    }
    if !functional {
        let whole =
            fa_registers::period_activity_excluding_classes(db, book, periods, Some(at), excluded)
                .map_err(BookError::from)?;
        let plain: BTreeMap<(u128, u32), (i128, i128)> = whole
            .rows
            .iter()
            .filter(|r| r.debits != 0 || r.credits != 0)
            .map(|r| ((r.account.0, r.unit_id), (r.debits, r.credits)))
            .collect();
        summed.retain(|_, (d, c)| *d != 0 || *c != 0);
        if summed != plain {
            return Err(KernelError::Corrupt(
                "the members' activity does not sum to the book's posted activity".into(),
            )
            .into());
        }
    }

    let entity_codes: BTreeMap<Id128, String> = spec
        .entities
        .iter()
        .map(|e| (entity_id(book, &e.code), e.code.clone()))
        .collect();
    let active_allocations = fa_journal::active_allocations_by_link(db, book, at, through)?;
    let mut ownership = Vec::new();
    for (owned, (parent, bps)) in &parent_of {
        let parent_net = |account: u128| {
            balances[parent]
                .iter()
                .filter(|b| b.account_id == account)
                .any(|b| b.debits != b.credits)
        };
        let carried: Vec<u128> = investments
            .iter()
            .copied()
            .filter(|a| parent_net(*a))
            .collect();
        let investment = match carried.as_slice() {
            [] | [_] => carried.first().copied().unwrap_or(investments[0]),
            many => {
                return Ok(Err(refusal(
                    format!(
                        "{parent} carries investments on {} investment_in_subsidiary accounts ({}); consolidation reads one per parent",
                        many.len(),
                        many.iter()
                            .map(|id| accounts.get(id).map_or("?", |(code, _)| code.as_str()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    "carry a parent's investments in its subsidiaries on one investment_in_subsidiary account (fa-76hy)",
                )));
            }
        };
        let parent_id = entity_id(book, parent);
        let owned_id = entity_id(book, owned);
        let matching_allocs: Vec<_> = active_allocations
            .iter()
            .filter(|((p, s, _), _)| *p == parent_id && *s == owned_id)
            .map(|(_, ctrl)| ctrl)
            .collect();
        let acquisition_allocation = match matching_allocs.as_slice() {
            [] => None,
            [ctrl] => {
                if ctrl.spec.ownership_bps != *bps {
                    return Ok(Err(refusal(
                        format!(
                            "acquisition allocation for {parent} -> {owned} binds {} bps, but active OWNS stake on {} is {} bps",
                            ctrl.spec.ownership_bps,
                            through.render(),
                            bps
                        ),
                        "record a matching reviewed acquisition allocation for the active OWNS stake before certifying",
                    )));
                }
                if functional && ctrl.spec.unit_id != spec.base_unit.0 {
                    return Ok(Err(refusal(
                        format!(
                            "acquisition allocation for {parent} -> {owned} uses unit {}, not functional base unit {}",
                            ctrl.spec.unit_id, spec.base_unit.0
                        ),
                        "record the acquisition allocation in the book's functional base unit",
                    )));
                }
                Some(AcquisitionAllocationSpec {
                    unit_id: ctrl.spec.unit_id,
                    consideration_mantissa: ctrl.spec.consideration_mantissa,
                    historical_equity_mantissa: ctrl.spec.historical_equity_mantissa,
                    goodwill_account_id: ctrl.spec.goodwill_account_id,
                    goodwill_mantissa: ctrl.spec.goodwill_mantissa,
                    components: ctrl
                        .spec
                        .components
                        .iter()
                        .map(|c| AcquisitionAllocationComponent {
                            entity_id: c.entity_id,
                            account_id: c.account_id,
                            side: c.side,
                            mantissa: c.mantissa,
                            label: c.label.clone(),
                        })
                        .collect(),
                    evidence_oid: ctrl.spec.evidence_oid,
                })
            }
            many => {
                return Ok(Err(refusal(
                    format!(
                        "{parent} -> {owned} has {} active acquisition allocations across different units; consolidation supports one unit per ownership link",
                        many.len()
                    ),
                    "record acquisition allocation in the link's single reporting unit",
                )));
            }
        };
        ownership.push(OwnershipSpec {
            parent_entity: parent_id,
            subsidiary_entity: owned_id,
            ownership_bps: *bps,
            investment_account_id: investment,
            subsidiary_equity_account_ids: capital.clone(),
            nci_equity_account_id: nci,
            nci_income_account_id: nci_income,
            rounding_law: CONSOLIDATION_ROUNDING,
            acquisition_allocation,
        });
    }
    let declared_inputs = if declared {
        match declared_pair_inputs(db, book, &spec, &chart, periods, through, at, functional)? {
            Ok(inputs) => Some(inputs),
            Err(refusal) => return Ok(Err(refusal)),
        }
    } else {
        None
    };
    let input = ConsolidationInput {
        consolidation_book_id: book.book_id,
        branch_id: Id128::TRUNK,
        known_at: at.0,
        period: period.to_string(),
        effective_through: through,
        accounts: chart,
        units: if functional {
            vec![spec.base_unit.0]
        } else {
            book.units.iter().map(|(id, _)| id.0).collect()
        },
        members: spec
            .entities
            .iter()
            .map(|e| EntityMemberInput {
                entity_id: entity_id(book, &e.code),
                book_id: book.book_id,
                known_at: at.0,
                balances: balances.remove(&e.code).unwrap_or_default(),
            })
            .collect(),
        intercompany_pairs: Vec::new(),
        intercompany_accounts: intercompany,
        ownership,
        income: IncomeInput {
            periods: activity.periods,
            effective_from,
            members: spec
                .entities
                .iter()
                .map(|e| EntityMemberInput {
                    entity_id: entity_id(book, &e.code),
                    book_id: book.book_id,
                    known_at: at.0,
                    balances: activity_of.remove(&e.code).unwrap_or_default(),
                })
                .collect(),
        },
    };
    let evaluated = match declared_inputs {
        Some((stock, income)) => consolidate_declared(&input, &stock, &income),
        None => consolidate(&input),
    };
    let mut run = match evaluated {
        Ok(run) => run,
        Err(error) => {
            return Ok(Err(concordat_refusal(
                &error,
                &entity_codes,
                &accounts,
                &book.units,
            )));
        }
    };
    if functional {
        let [stock, activity] = left_out;
        for (statement, quantities) in [
            (&mut run.balance_sheet, stock),
            (&mut run.income_statement, activity),
        ] {
            let column = statement
                .columns
                .first()
                .map(|column| column.label.clone())
                .unwrap_or_default();
            statement.excluded_quantity_units =
                Some(crate::statements::excluded_from(&column, quantities).collect());
        }
    }
    let run_digest = run
        .digest()
        .map_err(|e| KernelError::Corrupt(format!("consolidation run encoding: {e}")))?
        .0;
    let mut members: Vec<GroupMember> = spec
        .entities
        .iter()
        .map(|e| GroupMember {
            code: e.code.clone(),
            name: e.name.clone(),
            parent: parent_of.get(&e.code).map(|(p, _)| p.clone()),
            ownership_bps: parent_of.get(&e.code).map(|(_, bps)| *bps),
        })
        .collect();
    members.sort_by(|a, b| a.code.cmp(&b.code));
    Ok(Ok((
        spec.base_unit,
        Consolidation {
            period: period.to_string(),
            known_at: at,
            effective_through: through,
            members,
            rounding_law: CONSOLIDATION_ROUNDING,
            run,
            run_digest,
            entity_codes,
            accounts,
        },
    )))
}

impl Consolidation {
    /// The certified output (`fa:consolidation:v1`): the period, the prefix,
    /// the members and how each is owned, the rounding law, and the run's own
    /// canonical bytes. `run_digest` is a digest of the latter, not a part.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(crate::certificate::CONSOLIDATION_OUTPUT_FORMAT.as_bytes())
            .str(&self.period)
            .u64(self.known_at.0)
            .i32(self.effective_through.0)
            .list(&self.members, |w, member| {
                w.str(&member.code)
                    .str(&member.name)
                    .opt(member.parent.as_ref(), |w, parent| {
                        w.str(parent);
                    })
                    .opt(member.ownership_bps.as_ref(), |w, bps| {
                        w.u16(*bps);
                    });
            })
            .str(self.rounding_law.name())
            .bytes(&self.run.canonical_bytes()?);
        w.finish()
    }

    /// Restamp the prefix the run was read at, so that certificate status can
    /// compare a run recomputed at the head with the certified one.
    pub(crate) fn set_known_at(&mut self, known_at: CommitSeq) {
        self.known_at = known_at;
        self.run.known_at = known_at.0;
        self.run.balance_sheet.known_at = known_at.0;
        self.run.income_statement.known_at = known_at.0;
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Consolidate the book's legal entities for `period` at `known_at` (the
    /// head when `None`), under current whole-book read authority: a token
    /// carrying any scope caveat is refused before anything is read.
    pub fn consolidation(
        &self,
        cx: &PurposeContexts,
        period: &str,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<Consolidation> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            declared_consolidation_at(db, book, period, at)
        })
    }

    /// Consolidate the group's retained functional carrying values after
    /// verifying their rate documents and registered valuation laws. Current
    /// whole-book Read authority is checked before history is loaded and again
    /// before returning the report. No posting or rate selection occurs.
    pub async fn functional_consolidation(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<FunctionalConsolidation> {
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let result = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            if let Err(refusal) = crate::certificate::verify_functional_sources(db, cx, book, at)? {
                return Ok(Err(refusal));
            }
            declared_functional_consolidation_at(db, book, period, at)
        })?;
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify a functional consolidation with the native Rate projection,
    /// retained source history and exact group output. Read and Produce
    /// authority precede history loading; the report never changes the book.
    pub async fn certify_functional_consolidation(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        known_at: Option<CommitSeq>,
    ) -> Outcome<crate::CertifiedReport> {
        self.certify_report_with_history(
            cx,
            principal,
            capability,
            crate::ReportSelection::DeclaredFunctionalConsolidation {
                period: period.to_string(),
            },
            known_at,
        )
        .await
    }

    /// Bind the original TimeEvidence observations as well as the resolved
    /// group report and its functional-currency valuation sources.
    pub async fn certify_functional_consolidation_at_instant(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        period: &str,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        if let Err(refusal) = self
            .prepare_functional_report(cx, principal, capability, None, true)
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = self.certify_report_at_instant(
            cx,
            crate::ReportSelection::DeclaredFunctionalConsolidation {
                period: period.to_string(),
            },
            requested_utc_ns,
        )?;
        if let Err(refusal) = self.admit_functional_report(cx, principal, capability, None, true)? {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// A declared group report over a range and its comparative (fa-zynl),
    /// under the authority one period needs: whole-book Read in native
    /// units; in the functional unit also the verified valuation sources,
    /// with Read checked again before the report is returned.
    pub async fn consolidation_range(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        selection: &ConsolidationRangeSelection,
        functional: bool,
        known_at: Option<CommitSeq>,
    ) -> Outcome<ConsolidationRange> {
        if !functional {
            return self.query(cx, |db, book| {
                let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                    Ok(at) => at,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                declared_consolidation_range_at(db, book, selection, at, false)
            });
        }
        let at = match self
            .prepare_functional_report(cx, principal, capability, known_at, false)
            .await?
        {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let result = self.query(cx, |db, book| {
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            if let Err(refusal) = crate::certificate::verify_functional_sources(db, cx, book, at)? {
                return Ok(Err(refusal));
            }
            declared_consolidation_range_at(db, book, selection, at, true)
        })?;
        if let Err(refusal) =
            self.admit_functional_report(cx, principal, capability, Some(at), false)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Certify a functional group report over a range at a retained clock
    /// instant, as [`Self::certify_functional_consolidation_at_instant`]
    /// does for one period.
    pub async fn certify_functional_consolidation_range_at_instant(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        selection: &ConsolidationRangeSelection,
        requested_utc_ns: u64,
    ) -> Outcome<crate::CertifiedReport> {
        if let Err(refusal) = self
            .prepare_functional_report(cx, principal, capability, None, true)
            .await?
        {
            return Ok(Err(refusal));
        }
        let result = self.certify_report_at_instant(
            cx,
            crate::ReportSelection::DeclaredFunctionalConsolidationRange(Box::new(
                selection.clone(),
            )),
            requested_utc_ns,
        )?;
        if let Err(refusal) = self.admit_functional_report(cx, principal, capability, None, true)? {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Anchor this book as an `AdjustmentLayer` (tax, statutory, or management)
    /// referencing `parent_book_id` at committed sequence `parent_known_at`
    /// (plan §12.2, bead `fa-259c`). Re-anchoring to a higher `parent_known_at`
    /// propagates a parent restatement; switching `parent_book_id` or regressing
    /// `parent_known_at` is refused.
    pub async fn anchor_adjustment_layer(
        &mut self,
        cx: &PurposeContexts,
        capability: &Capability,
        parent_book_id: Id128,
        parent_known_at: CommitSeq,
    ) -> Outcome<AdjustmentLayerAnchored> {
        cx.commit().checkpoint().map_err(BookError::Context)?;
        let description = self.seal_text(cx, "Anchor adjustment-layer parent")?;
        let recorded = match fa_journal::adjustment_layer::record_anchor(
            &mut self.db,
            cx,
            &self.context,
            capability,
            parent_book_id,
            parent_known_at,
            description,
        )
        .await?
        {
            Ok(recorded) => recorded,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(AdjustmentLayerAnchored {
            document_oid: recorded.control.anchor.document_oid()?,
            doc_commit: recorded.control.anchor.document_commit()?,
            parent_book_id,
            parent_known_at,
            recorded_at: recorded.control.recorded_at,
            already_recorded: recorded.already_recorded,
        }))
    }

    /// Read this book's [`BookKind`] (`Primary` or `AdjustmentLayer`) as known
    /// at `known_at` (`HEAD` when `None`).
    pub fn book_kind_at(
        &self,
        cx: &PurposeContexts,
        known_at: Option<CommitSeq>,
        capability: &Capability,
    ) -> Outcome<BookKind> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            Ok(Ok(book_kind_at_db(db, book, at)?))
        })
    }

    /// Attach a sealed Schedule M-1/M-3 / statutory / management reason-code
    /// and rule-version tag (`fa.book_to_book`) to an adjustment entry proposal
    /// before planning or posting it in an `AdjustmentLayer` book (plan §12.2).
    pub fn attach_book_to_book_tag(
        &self,
        cx: &PurposeContexts,
        proposal: &mut fa_model::EntryPayload,
        reason_code: BookToBookReasonCode,
        rule_version_oid: fa_model::Oid,
    ) -> Result<(), BookError> {
        let bytes = encode_book_to_book_tag(reason_code, rule_version_oid)
            .map_err(|e| KernelError::Model(e.into()))?;
        let sealed = self.seal_tag_bytes(cx, bytes)?;
        proposal.tags.retain(|t| t.key != BOOK_TO_BOOK_TAG_KEY);
        proposal.tags.push(fa_model::Tag {
            key: BOOK_TO_BOOK_TAG_KEY.to_string(),
            value: sealed,
        });
        proposal.tags.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(())
    }

    /// Replay a parent stock certificate against this book's retained history
    /// under current whole-book Read authority. The resulting opaque source
    /// binds the native book, prefix, rows and complete unit definitions.
    /// Decoding an externally supplied certificate alone cannot create one.
    /// The selected prefix must be a primary book: a native certificate for
    /// an adjustment layer contains only that layer's own journal, so using it
    /// as another layer's parent would silently omit inherited stock.
    pub fn replay_parent_trial_balance(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        certificate: &crate::ReportCertificate,
    ) -> Outcome<ReplayedParentTrialBalance> {
        self.query(cx, |db, book| {
            let at = match crate::subledger::admitted_at(
                db,
                book,
                capability,
                Some(certificate.known_at),
            )? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let report = match crate::certificate::replay(db, cx, book, certificate)? {
                Ok(report) => report,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if report.activity {
                return Ok(Err(refusal_book_to_book(
                    "a parent source must be cumulative stock, not period activity",
                    "select a native cumulative trial balance or an as-of stock certificate",
                )));
            }
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            if matches!(
                book_kind_at_db(db, book, at)?,
                BookKind::AdjustmentLayer { .. }
            ) {
                return Ok(Err(refusal_book_to_book(
                    "an adjustment-layer parent cannot supply complete stock through its own native trial-balance certificate: inherited parent balances would be omitted",
                    "replay the complete ancestor chain and compose this layer with replay_layered_parent_trial_balance, or use a primary parent book",
                )));
            }
            Ok(Ok(ReplayedParentTrialBalance {
                book_id: book.book_id,
                known_at: at,
                source_digest: replayed_stock_digest(certificate, &report, &book.units, None)?,
                ancestry: vec![(book.book_id, at)],
                report,
                units: book.units.clone(),
            }))
        })
    }

    /// Compose this layer's replayed native stock with its complete immediate
    /// parent's stock. Every link retains its own historical prefix and native
    /// certificate identity; a native certificate is never reinterpreted as
    /// including another book's entries. The result may itself serve as a
    /// parent without dropping inherited posted or pending amounts. Current
    /// whole-book Read and Reconcile authority precede source observation;
    /// each composition also verifies the layer's reason-code closure.
    pub fn replay_layered_parent_trial_balance(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        certificate: &crate::ReportCertificate,
        parent: &ReplayedParentTrialBalance,
    ) -> Outcome<ReplayedParentTrialBalance> {
        self.query(cx, |db, book| {
            if let Err(denial) =
                fa_policy::require(capability, fa_policy::Op::Reconcile, "layered parent stock")
            {
                return Ok(Err(fa_journal::policy::refusal(&denial)));
            }
            let at = match crate::subledger::admitted_at(
                db,
                book,
                capability,
                Some(certificate.known_at),
            )? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = parent.admit_child(book.book_id) {
                return Ok(Err(refusal));
            }
            let own = match crate::certificate::replay(db, cx, book, certificate)? {
                Ok(report) => report,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let Some(through) = own.effective_through.filter(|_| !own.activity) else {
                return Ok(Err(refusal_book_to_book(
                    "a layered parent source must be cumulative stock, not period activity",
                    "select native cumulative trial balances with the same civil cutoff in every book",
                )));
            };
            let historical = crate::certificate::context_at(db, book, at)?;
            let book = historical.book();
            let Some(anchor) = fa_journal::adjustment_layer::anchor_at(db, book, at)? else {
                return Ok(Err(refusal_book_to_book(
                    "the selected book prefix is not an adjustment layer",
                    "replay a primary book without a parent, or select a prefix after its authorized layer activation",
                )));
            };
            let (_, report) = match reconcile_book_to_book_at(
                db,
                book,
                at,
                parent.book_id,
                parent.known_at,
                &parent.report,
                Some(&parent.units),
                None,
                Some(through),
                Some(&own),
            )? {
                Ok(composed) => composed,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let source_digest = replayed_stock_digest(
                certificate,
                &report,
                &book.units,
                Some((parent.source_digest, anchor.entry)),
            )?;
            let mut ancestry = parent.ancestry.clone();
            ancestry.push((book.book_id, at));
            Ok(Ok(ReplayedParentTrialBalance {
                book_id: book.book_id,
                known_at: at,
                report,
                units: book.units.clone(),
                source_digest,
                ancestry,
            }))
        })
    }

    /// Reconcile a parent source already replayed against its actual native
    /// book. Every unit used by either book must have the same complete
    /// definition in both registries before their mantissas are combined.
    /// Same-code accounts must preserve the parent's account type and admit
    /// its units; an implicit code match is not a chart reclassification.
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_book_to_book_from_parent(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        parent: &ReplayedParentTrialBalance,
        period: Option<&str>,
        as_of: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<BookToBookReconciliation> {
        self.query(cx, |db, book| {
            if let Err(denial) =
                fa_policy::require(capability, fa_policy::Op::Reconcile, "book-to-book bridge")
            {
                return Ok(Err(fa_journal::policy::refusal(&denial)));
            }
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if let Err(refusal) = parent.admit_child(book.book_id) {
                return Ok(Err(refusal));
            }
            reconcile_book_to_book_at(
                db,
                book,
                at,
                parent.book_id,
                parent.known_at,
                &parent.report,
                Some(&parent.units),
                period,
                as_of,
                None,
            )
            .map(|result| result.map(|(reconciliation, _)| reconciliation))
        })
    }

    /// Arithmetic reconciliation over caller-supplied parent rows. The caller
    /// must independently establish their source and normalize their units;
    /// this compatibility helper cannot authenticate a bare trial balance.
    /// Use [`Self::reconcile_book_to_book_from_parent`] for native source replay
    /// and unit-identity validation (`recon.book_to_book`, plan §12.2).
    #[allow(clippy::too_many_arguments)]
    pub fn reconcile_book_to_book(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        parent_book_id: Id128,
        parent_known_at: CommitSeq,
        parent_tb: &fa_registers::TrialBalance,
        period: Option<&str>,
        as_of: Option<DateDay>,
        known_at: Option<CommitSeq>,
    ) -> Outcome<BookToBookReconciliation> {
        self.query(cx, |db, book| {
            if let Err(denial) =
                fa_policy::require(capability, fa_policy::Op::Reconcile, "book-to-book bridge")
            {
                return Ok(Err(fa_journal::policy::refusal(&denial)));
            }
            let at = match crate::subledger::admitted_at(db, book, capability, known_at)? {
                Ok(at) => at,
                Err(refusal) => return Ok(Err(refusal)),
            };
            reconcile_book_to_book_at(
                db,
                book,
                at,
                parent_book_id,
                parent_known_at,
                parent_tb,
                None,
                period,
                as_of,
                None,
            )
            .map(|result| result.map(|(reconciliation, _)| reconciliation))
        })
    }
}

pub use fa_journal::adjustment_layer::{
    DOCUMENT_KIND as ADJUSTMENT_LAYER_DOCUMENT_KIND, DOMAIN as ADJUSTMENT_LAYER_ANCHOR_DOMAIN,
    MIME as ADJUSTMENT_LAYER_MIME,
};
pub const BOOK_TO_BOOK_TAG_KEY: &str = "fa.book_to_book";
pub const BOOK_TO_BOOK_TAG_DOMAIN: &[u8] = b"fa:book-to-book-tag:v1";

const BOOK_TO_BOOK_CITE: &str =
    "plan §12.2, FA-INV-13 (multi-book adjustment layers and book-to-book reconciliation bridges)";

/// Receipt from anchoring a book as an `AdjustmentLayer` (plan §12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdjustmentLayerAnchored {
    pub document_oid: fa_model::Oid,
    pub doc_commit: [u8; 32],
    pub parent_book_id: Id128,
    pub parent_known_at: CommitSeq,
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
}

/// A parent stock source replayed against its actual retained native book.
/// Private fields prevent a decoded external envelope or arbitrary rows from
/// masquerading as native replay. This is an in-process source, not a portable
/// signed proof; importing such a proof requires a separate trusted verifier.
#[derive(Clone, Debug)]
pub struct ReplayedParentTrialBalance {
    book_id: Id128,
    known_at: CommitSeq,
    report: fa_registers::TrialBalance,
    units: fa_money::UnitRegistry,
    source_digest: [u8; 32],
    ancestry: Vec<(Id128, CommitSeq)>,
}

impl ReplayedParentTrialBalance {
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.book_id
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.known_at
    }

    /// Complete stock, including every replayed ancestor. All four gross
    /// columns are retained; this is not a net-only bridge projection.
    #[must_use]
    pub fn trial_balance(&self) -> &fa_registers::TrialBalance {
        &self.report
    }

    /// Recursive commitment to native certificates, activated parent links,
    /// unit definitions and composed output. This in-process replay identity
    /// is not a portable proof or a signature.
    #[must_use]
    pub fn source_digest(&self) -> [u8; 32] {
        self.source_digest
    }

    /// Complete primary-to-self chain, with each book's independent prefix.
    #[must_use]
    pub fn ancestry(&self) -> &[(Id128, CommitSeq)] {
        &self.ancestry
    }

    fn admit_child(&self, book: Id128) -> Result<(), Refusal> {
        if self.ancestry.iter().any(|(id, _)| *id == book) {
            return Err(refusal_book_to_book(
                "an adjustment-layer parent chain cannot repeat a book",
                "supply an acyclic chain from a primary book through each immediate parent",
            ));
        }
        Ok(())
    }
}

fn replayed_stock_digest(
    certificate: &crate::ReportCertificate,
    report: &fa_registers::TrialBalance,
    units: &fa_money::UnitRegistry,
    parent: Option<([u8; 32], fa_model::EntryRef)>,
) -> Result<[u8; 32], BookError> {
    let encoded = |error: fa_model::EncodeError| KernelError::Model(error.into());
    let mut writer = Writer::new();
    writer
        .fixed(&certificate.digest)
        .fixed(&fa_model::unit::unit_table_digest(units).map_err(encoded)?)
        .bytes(&report.canonical_bytes().map_err(encoded)?)
        .opt(parent.as_ref(), |writer, (source, anchor)| {
            writer.fixed(source);
            anchor.encode(writer);
        });
    Ok(fa_model::domain_digest(
        b"fa:replayed-parent-stock:v1",
        &[&writer.finish().map_err(encoded)?],
    ))
}

/// Deterministic book-to-book arithmetic and explanation closure.
/// Parent source and unit identity are established by the native
/// `reconcile_book_to_book_from_parent` entry point; the raw-row compatibility
/// helper leaves those premises with its caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookToBookReconciliation {
    pub effective_through: DateDay,
    pub period: Option<String>,
    pub bridge: BookToBookBridge,
    pub bridge_digest: fa_model::Oid,
    pub unit_codes: BTreeMap<u32, String>,
}

fn refusal_book_to_book(why: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        CONSOLIDATION_REFUSED,
        exit::REFUSAL,
        why,
        BOOK_TO_BOOK_CITE,
        fix,
    )
}

pub fn encode_book_to_book_tag(
    reason_code: BookToBookReasonCode,
    rule_version_oid: fa_model::Oid,
) -> Result<Vec<u8>, fa_model::EncodeError> {
    let mut w = Writer::new();
    w.fixed(BOOK_TO_BOOK_TAG_DOMAIN)
        .str(reason_code.as_str())
        .fixed(&rule_version_oid.0);
    w.finish()
}

pub fn decode_book_to_book_tag(
    bytes: &[u8],
) -> Result<(BookToBookReasonCode, fa_model::Oid), fa_model::DecodeError> {
    let mut r = fa_model::Reader::new(bytes);
    let magic = r.fixed::<{ BOOK_TO_BOOK_TAG_DOMAIN.len() }>("book_to_book_tag.magic")?;
    if magic != BOOK_TO_BOOK_TAG_DOMAIN {
        return Err(r.invalid("book-to-book tag header"));
    }
    let code_str = r.str(64, "book_to_book_tag.reason_code")?;
    let Some(reason_code) = BookToBookReasonCode::parse(code_str) else {
        return Err(r.invalid("book-to-book reason code"));
    };
    let rule_version_oid = fa_model::Oid(r.fixed::<32>("book_to_book_tag.rule_version_oid")?);
    r.finish()?;
    Ok((reason_code, rule_version_oid))
}

pub(crate) fn book_kind_at_db<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<BookKind, BookError> {
    Ok(
        fa_journal::adjustment_layer::anchor_at(db, book, at)?.map_or(
            BookKind::Primary,
            |control| BookKind::AdjustmentLayer {
                parent_book_id: control.anchor.parent_book_id,
                parent_known_at: control.anchor.parent_known_at.0,
            },
        ),
    )
}

#[allow(clippy::too_many_arguments)]
fn reconcile_book_to_book_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    parent_book_id: Id128,
    parent_known_at: CommitSeq,
    parent_tb: &fa_registers::TrialBalance,
    parent_units: Option<&fa_money::UnitRegistry>,
    period: Option<&str>,
    as_of: Option<DateDay>,
    replayed_own: Option<&fa_registers::TrialBalance>,
) -> Outcome<(BookToBookReconciliation, fa_registers::TrialBalance)> {
    let historical = crate::certificate::context_at(db, book, at)?;
    let book = historical.book();
    let (through, resolved_period) = match (period, as_of) {
        (Some(p), None) => {
            let Some(period_row) = db
                .vertex_at(period_vid(&book.calendar.id, p), at)
                .map_err(KernelError::from)?
                .filter(|row| row.labels.contains(&label::PERIOD))
            else {
                return Ok(Err(fa_journal::Refusal::unknown_period(p, at)));
            };
            let period_row = PeriodRow::decode(&period_row)?;
            let day = DateDay(
                period_row
                    .end
                    .0
                    .checked_sub(1)
                    .ok_or_else(|| KernelError::Corrupt("period end underflow".into()))?,
            );
            (day, Some(p.to_string()))
        }
        (None, Some(day)) => (day, None),
        _ => {
            return Ok(Err(refusal_book_to_book(
                "book-to-book reconciliation requires exactly one of --period or --as-of",
                "pass --period <code> or --as-of YYYY-MM-DD",
            )));
        }
    };
    if parent_tb.activity {
        return Ok(Err(refusal_book_to_book(
            "parent trial balance is period activity rather than cumulative stock",
            "certify or read a cumulative stock trial balance (omit --activity) for the parent book",
        )));
    }
    if parent_tb.known_at != parent_known_at {
        return Ok(Err(refusal_book_to_book(
            format!(
                "parent trial balance known-at {} differs from supplied parent known-at {}",
                parent_tb.known_at.0, parent_known_at.0
            ),
            "supply the exact parent known-at that produced the parent trial balance",
        )));
    }
    if parent_tb.effective_through != Some(through) {
        return Ok(Err(refusal_book_to_book(
            format!(
                "parent trial balance cutoff ({}) does not match layered cutoff {}",
                parent_tb
                    .effective_through
                    .map_or_else(|| "none".into(), |d| d.render()),
                through.render()
            ),
            "select the same period or --as-of cutoff date in both the parent book and the adjustment-layer book",
        )));
    }

    let layered_kind = book_kind_at_db(db, book, at)?;
    let mut chart = Vec::new();
    let mut accounts_by_code: BTreeMap<String, AccountRow> = BTreeMap::new();
    let mut vid_to_meta: BTreeMap<u128, (String, String)> = BTreeMap::new();
    for row in fa_journal::op_witness::vertices_at(db, at).map_err(KernelError::from)? {
        if !row.labels.contains(&label::ACCOUNT) {
            continue;
        }
        if bytes(&row, property::BOOK_ID, "book-to-book account book")? != book.book_id.0 {
            return Err(KernelError::Corrupt(
                "book-to-book account belongs to another book".into(),
            )
            .into());
        }
        let account = AccountRow::decode(&row)?;
        vid_to_meta.insert(account.vid.0, (account.code.clone(), account.name.clone()));
        chart.push(Account {
            id: account.vid.0,
            code: account.code.clone(),
            name: account.name.clone(),
            account_type: account.account_type,
            is_leaf: account.is_leaf,
        });
        accounts_by_code.insert(account.code.clone(), account);
    }
    chart.sort_by(|a, b| a.code.cmp(&b.code).then(a.id.cmp(&b.id)));

    let mut units_set: BTreeSet<u32> = BTreeSet::new();
    let mut unit_codes: BTreeMap<u32, String> = BTreeMap::new();
    for (unit_id, unit) in book.units.iter() {
        units_set.insert(unit_id.0);
        unit_codes.insert(unit_id.0, unit.code.clone());
    }

    let mut parent_cells: BTreeMap<(u128, u32), [i128; 4]> = BTreeMap::new();
    for row in &parent_tb.rows {
        let columns = stock_columns(row);
        if columns == [0; 4] {
            continue;
        }
        if columns.iter().any(|value| *value < 0) {
            return Ok(Err(refusal_book_to_book(
                "parent gross posted and pending amounts must be nonnegative",
                "replay the parent's native stock certificate instead of supplying signed gross columns",
            )));
        }
        let Some(layered_account) = accounts_by_code.get(&row.code) else {
            return Ok(Err(refusal_book_to_book(
                format!(
                    "parent book carries non-zero balance on account `{}`, which is absent from the adjustment-layer book's chart",
                    row.code
                ),
                format!(
                    "open the matching account `{}` in the adjustment-layer book: fa chart open <account.json> --opened YYYY-MM-DD",
                    row.code
                ),
            )));
        };
        // The current bridge has no declared chart-mapping law. A shared code
        // therefore preserves classification, rather than silently presenting
        // a parent's asset as income without a reason-coded reclassification.
        if layered_account.account_type != row.account_type.0 {
            return Ok(Err(refusal_book_to_book(
                format!(
                    "parent account `{}` has type {}, but its same-code adjustment-layer account has type {}",
                    row.code,
                    row.account_type.name().unwrap_or("unregistered"),
                    fa_model::AccountType(layered_account.account_type)
                        .name()
                        .unwrap_or("unregistered"),
                ),
                "use a layer chart with matching account types; record basis reclassifications as reason-coded adjustment entries instead of reusing a code for a different type",
            )));
        }
        let Some(unit) = book.units.get(UnitId(row.unit_id)) else {
            return Ok(Err(refusal_book_to_book(
                format!(
                    "parent trial balance references unit id {} absent from the adjustment-layer book",
                    row.unit_id
                ),
                "ensure the adjustment-layer book declares every unit used by its parent book",
            )));
        };
        // Apply the same Single / AnyCurrency / AnyUnit admission as native
        // postings. Inherited balances cannot bypass the layer's account law.
        let admits_unit = match layered_account.unit_policy {
            UnitPolicy::Single(allowed) => allowed.0 == row.unit_id,
            UnitPolicy::AnyCurrency => {
                matches!(unit.kind, fa_money::UnitKind::Currency { .. })
            }
            UnitPolicy::AnyUnit => true,
        };
        if !admits_unit {
            return Ok(Err(refusal_book_to_book(
                format!(
                    "parent account `{}` carries {}, which the same-code adjustment-layer account's unit policy does not admit",
                    row.code, unit.code,
                ),
                "use a layer chart whose matching accounts admit every inherited native unit; a bridge does not convert foreign currency or quantity balances into the layer's functional currency",
            )));
        }
        let slot = parent_cells
            .entry((layered_account.vid.0, row.unit_id))
            .or_default();
        add_stock_columns(slot, columns)?;
    }

    let layered_own = match replayed_own {
        Some(report) => std::borrow::Cow::Borrowed(report),
        None => std::borrow::Cow::Owned(
            fa_registers::balance_as_of(db, book, through, Some(at)).map_err(BookError::from)?,
        ),
    };
    if layered_own.known_at != at
        || layered_own.activity
        || layered_own.effective_through != Some(through)
    {
        return Err(KernelError::Corrupt(
            "replayed adjustment-layer stock has a different coordinate".into(),
        )
        .into());
    }
    if let Some(parent_units) = parent_units
        && let Err(refusal) =
            validate_bridge_units(parent_tb, &layered_own, parent_units, &book.units)
    {
        return Ok(Err(refusal));
    }
    let mut layered_cells = parent_cells.clone();
    for row in &layered_own.rows {
        let columns = stock_columns(row);
        if columns == [0; 4] {
            continue;
        }
        units_set.insert(row.unit_id);
        let slot = layered_cells
            .entry((row.account.0, row.unit_id))
            .or_default();
        add_stock_columns(slot, columns)?;
    }

    // A bridge explains posted net changes, but an inherited stock source
    // must retain gross history and reservations as separate measures. Build
    // it from the original columns, never by expanding a net bridge row.
    let layered_stock = combined_stock(&chart, &layered_cells, &layered_own)?;

    let parent_balances: Vec<AccountBalance> = parent_cells
        .iter()
        .map(
            |(&(account_id, unit_id), &[debits, credits, _, _])| AccountBalance {
                account_id,
                unit_id,
                debits,
                credits,
            },
        )
        .collect();
    let layered_balances: Vec<AccountBalance> = layered_cells
        .iter()
        .map(
            |(&(account_id, unit_id), &[debits, credits, _, _])| AccountBalance {
                account_id,
                unit_id,
                debits,
                credits,
            },
        )
        .collect();

    // Use the register fold's immutable, migration-visible prefix. A Pending
    // reservation has no posted effect; a Resolution(Posts) contributes its
    // own sub-vector and reason tag, not its hold or the released remainder.
    // Voids, Expires and other controls have no legs. Reversals contribute
    // their opposite-side legs at their own effective and recorded dates.
    // Untagged posted entries still change layered_balances without adding
    // an AdjustmentLayerLeg, producing UnexplainedBookDifference.
    let mut adjustments = Vec::new();
    for (vid, entry, _) in fa_registers::entries_at(db, book, at)? {
        if entry.proposal.legs.is_empty()
            || entry.proposal.class == fa_model::EntryClass::PENDING
            || entry.proposal.effective_date > through
        {
            continue;
        }
        let Some(tag) = entry
            .proposal
            .tags
            .iter()
            .find(|t| t.key == BOOK_TO_BOOK_TAG_KEY)
        else {
            continue;
        };
        let tag_val = tag
            .value
            .open(&book.seal_key, 256)
            .map_err(|e| KernelError::Corrupt(format!("open fa.book_to_book tag: {e}")))?;
        let fa_model::TagValue::Bytes(raw) = tag_val else {
            return Err(KernelError::Corrupt("fa.book_to_book tag must carry bytes".into()).into());
        };
        let (reason_code, rule_version_oid) = decode_book_to_book_tag(&raw)
            .map_err(|e| KernelError::Corrupt(format!("decode fa.book_to_book tag: {e}")))?;
        for leg in &entry.proposal.legs {
            let (debits, credits) = match leg.side {
                fa_money::Side::Debit => (leg.amount.mantissa, 0),
                fa_money::Side::Credit => (0, leg.amount.mantissa),
            };
            adjustments.push(AdjustmentLayerLeg {
                entry_id: vid.0,
                rule_version_oid,
                reason_code,
                account_id: leg.account_ref.0,
                unit_id: leg.amount.unit.0,
                debits,
                credits,
            });
        }
    }

    let input = BookToBookInput {
        parent_book_id,
        parent_known_at: parent_known_at.0,
        layered_book_id: book.book_id,
        layered_kind,
        layered_known_at: at.0,
        accounts: chart,
        units: units_set.into_iter().collect(),
        parent_balances,
        layered_balances,
        adjustments,
    };
    let bridge = match reconcile_book_to_book(&input) {
        Ok(bridge) => bridge,
        Err(err) => {
            let fix = match &err {
                ConcordatError::ParentBookMismatch { .. } => {
                    "anchor the layered book to its parent book first (`fa recon anchor --parent-book <dir> ...`)"
                }
                ConcordatError::ParentBookRestated { .. } => {
                    "propagate any required tax/statutory adjustment into the layered book, then advance its anchor (`fa recon anchor --parent-book <dir>`)"
                }
                ConcordatError::UnexplainedBookDifference { .. } => {
                    "every adjustment entry in a layered book must carry a Schedule M-1/M-3 or statutory reason code (`fa recon post --reason-code <code> ...`); reverse the unattributed entry and repost via `fa recon post`"
                }
                _ => {
                    "correct the adjustment-layer inputs or accounts and rerun `fa recon book-to-book`"
                }
            };
            return Ok(Err(concordat_book_to_book_refusal(
                &err,
                &vid_to_meta,
                &book.units,
                fix,
            )));
        }
    };
    let encoded = bridge
        .canonical_bytes()
        .map_err(|e| KernelError::Model(e.into()))?;
    if !encoded.starts_with(BOOK_TO_BOOK_BRIDGE_FORMAT) {
        return Err(
            KernelError::Corrupt("book-to-book bridge canonical header mismatch".into()).into(),
        );
    }
    let decoded = BookToBookBridge::decode(&encoded)
        .map_err(|e| KernelError::Corrupt(format!("book-to-book bridge decode drift: {e}")))?;
    if decoded != bridge {
        return Err(KernelError::Corrupt(
            "book-to-book bridge canonical round-trip drifted".into(),
        )
        .into());
    }
    let bridge_digest = bridge.digest().map_err(|e| KernelError::Model(e.into()))?;
    Ok(Ok((
        BookToBookReconciliation {
            effective_through: through,
            period: resolved_period,
            bridge,
            bridge_digest,
            unit_codes,
        },
        layered_stock,
    )))
}

fn stock_columns(row: &fa_registers::TbRow) -> [i128; 4] {
    [
        row.debits,
        row.credits,
        row.debits_pending,
        row.credits_pending,
    ]
}

fn add_stock_columns(into: &mut [i128; 4], from: [i128; 4]) -> Result<(), BookError> {
    for (sum, amount) in into.iter_mut().zip(from) {
        *sum = sum
            .checked_add(amount)
            .ok_or(fa_registers::RegisterError::Overflow)?;
    }
    Ok(())
}

fn combined_stock(
    chart: &[Account],
    cells: &BTreeMap<(u128, u32), [i128; 4]>,
    own: &fa_registers::TrialBalance,
) -> Result<fa_registers::TrialBalance, BookError> {
    let accounts: BTreeMap<_, _> = chart.iter().map(|account| (account.id, account)).collect();
    let mut rows = Vec::with_capacity(cells.len());
    let mut totals: BTreeMap<u32, [i128; 4]> = BTreeMap::new();
    for (&(account, unit_id), &columns) in cells {
        let meta = accounts.get(&account).ok_or_else(|| {
            KernelError::Corrupt("combined stock names an absent layer account".into())
        })?;
        let account_type = fa_model::AccountType(meta.account_type);
        if !account_type.is_memo() {
            add_stock_columns(totals.entry(unit_id).or_default(), columns)?;
        }
        let [debits, credits, debits_pending, credits_pending] = columns;
        rows.push(fa_registers::TbRow {
            account: VId(account),
            code: meta.code.clone(),
            name: meta.name.clone(),
            account_type,
            unit_id,
            debits,
            credits,
            debits_pending,
            credits_pending,
        });
    }
    rows.sort_by(|left, right| {
        left.code
            .cmp(&right.code)
            .then(left.unit_id.cmp(&right.unit_id))
    });
    Ok(fa_registers::TrialBalance {
        periods: own.periods.clone(),
        known_at: own.known_at,
        effective_through: own.effective_through,
        activity: false,
        rows,
        unit_totals: totals
            .iter()
            .map(|(&unit, &[debits, credits, _, _])| (unit, (debits, credits)))
            .collect(),
        pending_unit_totals: totals
            .into_iter()
            .map(|(unit, [_, _, debits, credits])| (unit, (debits, credits)))
            .collect(),
    })
}

fn concordat_book_to_book_refusal(
    error: &ConcordatError,
    accounts: &BTreeMap<u128, (String, String)>,
    units: &fa_money::UnitRegistry,
    fix: &str,
) -> Refusal {
    let why = match error {
        ConcordatError::UnexplainedBookDifference {
            account_code,
            unit_id,
            parent_net,
            adjustments_net,
            layered_net,
            residual,
        } => {
            let fmt_amt =
                |m: i128| fa_money::Amount::new(fa_money::UnitId(*unit_id), m).render(units);
            format!(
                "unexplained book-to-book difference on account `{account_code}`: parent ({}) + reason-coded adjustments ({}) != layered ({}), residual = {}",
                fmt_amt(*parent_net),
                fmt_amt(*adjustments_net),
                fmt_amt(*layered_net),
                fmt_amt(*residual),
            )
        }
        other => {
            let mut msg = other.to_string();
            for (id, (code, _)) in accounts {
                msg = msg.replace(&format!("{id:032x}"), code);
            }
            msg
        }
    };
    refusal_book_to_book(why, fix)
}

/// UnitId is local to a registry epoch, not a cross-book identity. Check the
/// union of both stocks: a layer-only adjustment can introduce an alias even
/// when the parent's selected stock has no amount in that numeric unit.
fn validate_bridge_units(
    parent: &fa_registers::TrialBalance,
    layer: &fa_registers::TrialBalance,
    parent_units: &fa_money::UnitRegistry,
    layer_units: &fa_money::UnitRegistry,
) -> Result<(), Refusal> {
    let used: BTreeSet<_> = parent
        .rows
        .iter()
        .chain(&layer.rows)
        .filter(|row| stock_columns(row) != [0; 4])
        .map(|row| UnitId(row.unit_id))
        .collect();
    for id in used {
        let (Some(parent_unit), Some(layer_unit)) = (parent_units.get(id), layer_units.get(id))
        else {
            return Err(refusal_book_to_book(
                format!(
                    "used unit id {} is not declared in both parent and adjustment-layer registries",
                    id.0
                ),
                "use matching declared unit definitions in both books before combining their balances",
            ));
        };
        if parent_unit != layer_unit {
            return Err(refusal_book_to_book(
                format!(
                    "used unit id {} has different definitions: parent {} at scale {}, layer {} at scale {}; unit kind and rounding law must also agree",
                    id.0,
                    parent_unit.spelling(),
                    parent_unit.scale,
                    layer_unit.spelling(),
                    layer_unit.scale,
                ),
                "match unit code, scale, version, kind and rounding law; currency translation requires an explicit conversion rather than reusing a numeric unit id",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod parent_unit_tests {
    use super::*;
    use fa_money::{Unit, UnitKind, UnitRegistry};

    fn unit(code: &str, scale: u8) -> Unit {
        Unit {
            code: code.into(),
            scale,
            version: 0,
            kind: UnitKind::Currency {
                iso4217: match code {
                    "EUR" => 978,
                    "JPY" => 392,
                    _ => 840,
                },
            },
            rounding_default: RoundingLaw::HalfEven,
        }
    }

    fn registry(units: impl IntoIterator<Item = Unit>) -> UnitRegistry {
        let mut registry = UnitRegistry::empty();
        for unit in units {
            registry.register(unit).unwrap();
        }
        registry
    }

    fn stock(unit: Option<u32>) -> fa_registers::TrialBalance {
        fa_registers::TrialBalance {
            periods: Vec::new(),
            known_at: CommitSeq(1),
            effective_through: Some(DateDay(0)),
            activity: false,
            rows: unit
                .into_iter()
                .map(|unit_id| fa_registers::TbRow {
                    account: VId(1),
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: fa_model::AccountType::ASSET,
                    unit_id,
                    debits: 100,
                    credits: 0,
                    debits_pending: 0,
                    credits_pending: 0,
                })
                .collect(),
            unit_totals: BTreeMap::new(),
            pending_unit_totals: BTreeMap::new(),
        }
    }

    #[test]
    fn same_numeric_unit_requires_the_complete_definition_in_both_books() {
        let usd = unit("USD", 2);
        let parent = registry([usd.clone()]);
        assert!(validate_bridge_units(&stock(Some(0)), &stock(None), &parent, &parent).is_ok());
        let mut other_version = usd.clone();
        other_version.version = 1;
        let mut other_kind = usd.clone();
        other_kind.kind = UnitKind::Count;
        let mut other_iso = usd.clone();
        other_iso.kind = UnitKind::Currency { iso4217: 978 };
        let mut other_rounding = usd;
        other_rounding.rounding_default = RoundingLaw::TowardZero;
        for different in [
            unit("EUR", 2),
            unit("USD", 4),
            other_version,
            other_kind,
            other_iso,
            other_rounding,
        ] {
            let layer = registry([different]);
            assert!(validate_bridge_units(&stock(Some(0)), &stock(None), &parent, &layer).is_err());
            assert!(
                validate_bridge_units(&stock(None), &stock(Some(0)), &parent, &layer).is_err(),
                "a unit used only by the layer must still have a shared meaning"
            );
            let mut pending = stock(Some(0));
            pending.rows[0].debits = 0;
            pending.rows[0].debits_pending = 100;
            assert!(
                validate_bridge_units(&pending, &stock(None), &parent, &layer).is_err(),
                "pending-only inherited stock still binds the complete unit definition"
            );
            assert!(
                validate_bridge_units(&stock(None), &pending, &parent, &layer).is_err(),
                "a pending-only layer reservation cannot introduce a numeric unit alias"
            );
        }
    }

    #[test]
    fn composed_stock_rejects_gross_cell_and_unit_total_overflow() {
        let chart = [
            Account {
                id: 1,
                code: "1000".into(),
                name: "First account".into(),
                account_type: fa_model::AccountType::ASSET.0,
                is_leaf: true,
            },
            Account {
                id: 2,
                code: "2000".into(),
                name: "Second account".into(),
                account_type: fa_model::AccountType::LIABILITY.0,
                is_leaf: true,
            },
        ];
        for column in 0..4 {
            let mut maximum = [0; 4];
            maximum[column] = i128::MAX;
            let mut one = [0; 4];
            one[column] = 1;
            let overflow = add_stock_columns(&mut maximum, one).unwrap_err();
            assert!(matches!(
                overflow,
                BookError::Registers(fa_registers::RegisterError::Overflow)
            ));

            let cells = BTreeMap::from([((1, 0), maximum), ((2, 0), one)]);
            let overflow = combined_stock(&chart, &cells, &stock(None)).unwrap_err();
            assert!(
                matches!(
                    overflow,
                    BookError::Registers(fa_registers::RegisterError::Overflow)
                ),
                "representable rows cannot overflow the separate posted or pending totals"
            );
        }
    }

    #[test]
    fn layer_only_units_are_checked_while_unused_registry_differences_are_irrelevant() {
        let parent = registry([unit("USD", 2), unit("EUR", 2)]);
        let layer = registry([unit("USD", 2), unit("JPY", 0)]);
        assert!(validate_bridge_units(&stock(Some(0)), &stock(None), &parent, &layer).is_ok());
        assert!(validate_bridge_units(&stock(Some(0)), &stock(Some(1)), &parent, &layer).is_err());
        let parent_without_second = registry([unit("USD", 2)]);
        assert!(
            validate_bridge_units(
                &stock(None),
                &stock(Some(1)),
                &parent_without_second,
                &layer
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod fx_intercompany_helpers {
    use crate::{Book, BookKeys, Entropy};
    use fa_journal::{AccountSpec, BookSpec, PostRequest, UnitPolicy};
    use fa_model::{
        AccountType, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef, Id128,
        IntercompanyPair, IntercompanyPairs, LEGAL_ENTITY_DIMENSION, LegPayload, Oid, Supersession,
        SupersessionKind, account_vid, entity_value_vid,
    };
    use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitRegistry};
    use fa_policy::Capability;
    use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
    use fgdb_types::VId;

    pub(super) const PRINCIPAL: VId = VId(0x91);

    pub(super) fn cap(ops: &[&str]) -> Capability {
        Capability::embedded(PRINCIPAL, ops).unwrap()
    }

    pub(super) struct FxGroup {
        pub(super) book: Book,
        pub(super) usd: UnitId,
        pub(super) eur: UnitId,
        pub(super) evidence: EvidenceRef,
        pub(super) rate_mar: Oid,
        pub(super) rate_apr: Oid,
    }

    impl FxGroup {
        pub(super) fn new(seed: u8) -> Self {
            let units = UnitRegistry::embedded().unwrap();
            let usd = units.lookup("USD").unwrap();
            let eur = units.lookup("EUR").unwrap();
            let book_id = Id128([seed; 16]);
            let spec = BookSpec {
                book_id,
                name: "FX Intercompany Group".into(),
                base_unit: usd,
                calendar: FiscalCalendar::monthly("fx-ic-cal", 1, 1).unwrap(),
                time_zone_policy: None,
                entities: ["P", "S"]
                    .into_iter()
                    .map(|code| fa_journal::genesis::LegalEntitySpec {
                        code: code.into(),
                        name: code.into(),
                        functional_unit: usd,
                    })
                    .collect(),
                opening_date: None,
            };
            let mut book = Book::create_memory(
                BookKeys::for_development(seed),
                spec,
                Entropy::deterministic(u64::from(seed)),
            )
            .unwrap();
            let schema = cap(&["read", "schema_change"]);
            let accounts: Vec<_> = [
                ("1000", "Cash", AccountType::ASSET),
                ("1200", "Receivables", AccountType::ASSET),
                ("3000", "Capital", AccountType::EQUITY),
                ("4000", "Revenue", AccountType::REVENUE),
                ("6000", "Expense", AccountType::EXPENSE),
                ("7100", "IC FX Difference", AccountType::EXPENSE),
            ]
            .into_iter()
            .map(|(code, name, kind)| AccountSpec {
                code: code.into(),
                name: name.into(),
                account_type: kind.0,
                normal_balance: u8::from(matches!(
                    kind,
                    AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
                )),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
            book.install_chart(
                &accounts,
                PRINCIPAL,
                DateDay::from_ymd(2026, 3, 1).unwrap(),
                b"fx-ic-chart",
                &schema,
            )
            .unwrap()
            .unwrap();
            book.record_account_role(
                &crate::account_role::AccountRoleSpec {
                    account: account_vid(book_id, "7100"),
                    role: "intercompany_difference".into(),
                    assigned: true,
                },
                PRINCIPAL,
                b"role-ic-diff",
                &schema,
            )
            .unwrap()
            .unwrap();
            book.create_periods(2026, PRINCIPAL, &schema)
                .unwrap()
                .unwrap();
            let closer = cap(&["close"]);
            for (period, key) in [
                ("FY2026-P03", b"open-mar".as_slice()),
                ("FY2026-P04", b"open-apr".as_slice()),
            ] {
                book.transition_period(period, PeriodTransition::Open, PRINCIPAL, 1, key, &closer)
                    .unwrap()
                    .unwrap();
            }
            let poster = cap(&["read", "post"]);
            let doc = book
                .upload_document(
                    &poster,
                    fa_journal::UploadRequest {
                        kind: 21,
                        mime: "text/plain".into(),
                        bytes: b"Reviewed FX intercompany support".to_vec(),
                        asserted_grade: None,
                    },
                )
                .unwrap()
                .unwrap();
            let evidence = EvidenceRef {
                document_oid: doc.oid,
                doc_commit: doc.doc_commit,
                role: 1,
            };
            let upload_rate = |book: &mut Book, day: DateDay, label: &str| {
                let rate = crate::FxRateDocument::new(
                    crate::FxRateTerms {
                        base_unit: usd,
                        quote_unit: eur,
                        rate_num: 11,
                        rate_den: 10,
                        rounding: RoundingLaw::HalfEven,
                    },
                    day,
                    1_772_668_800_000_000_000,
                    crate::FxRatePurpose::SpotClose,
                    label,
                )
                .unwrap();
                book.upload_fx_rate(&poster, &rate).unwrap().unwrap().oid
            };
            let rate_mar = upload_rate(&mut book, DateDay::from_ymd(2026, 3, 15).unwrap(), "mar");
            let rate_apr = upload_rate(&mut book, DateDay::from_ymd(2026, 4, 10).unwrap(), "apr");
            Self {
                book,
                usd,
                eur,
                evidence,
                rate_mar,
                rate_apr,
            }
        }

        pub(super) fn leg(
            &self,
            side: Side,
            code: &str,
            unit: UnitId,
            mantissa: i128,
            entity: &str,
        ) -> LegPayload {
            let book_id = self.book.context().book_id;
            let mut leg = LegPayload::simple(
                side,
                account_vid(book_id, code),
                Amount::new(unit, mantissa),
            );
            leg.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, entity))];
            leg
        }

        pub(super) fn post_entry(
            &mut self,
            key: &str,
            day: DateDay,
            legs: Vec<LegPayload>,
            rate: Option<Oid>,
            pair: Option<IntercompanyPair>,
        ) -> crate::Outcome<fa_journal::Posted> {
            let book_id = self.book.context().book_id;
            let mut proposal = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description: self.book.seal_text(key).unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.as_bytes().to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: self.evidence.document_oid,
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![self.evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let poster = cap(&["read", "post"]);
            if let Some(rate_oid) = rate {
                proposal = self
                    .book
                    .value_fx_proposal(&poster, proposal, crate::FxLawId::SpotClose, &[rate_oid])
                    .unwrap()
                    .unwrap();
            }
            if let Some(pair) = pair {
                proposal
                    .set_intercompany_pairs(&IntercompanyPairs { pairs: vec![pair] })
                    .unwrap();
            }
            self.book.post(PostRequest {
                proposal,
                capability: poster,
                approvals: Vec::new(),
                plan_certificate: None,
            })
        }

        pub(super) fn reverse_entry(&mut self, target: EntryRef, key: &str, day: DateDay) {
            let poster = cap(&["read", "post"]);
            let reader = cap(&["read"]);
            let (orig, _) = self
                .book
                .read_entry(&reader, target.vid)
                .unwrap()
                .unwrap()
                .unwrap();
            let mut rev_legs = orig.proposal.legs.clone();
            for leg in &mut rev_legs {
                leg.side = leg.side.flipped();
            }
            let proposal = EntryPayload {
                schema_minor: orig.proposal.schema_minor,
                book_id: orig.proposal.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::REVERSAL,
                effective_date: day,
                document_date: None,
                description: self.book.seal_text(key).unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&rev_legs).unwrap(),
                legs: rev_legs,
                control: None,
                base_totals: orig.proposal.base_totals.clone(),
                idempotency_key: key.as_bytes().to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: self.evidence.document_oid,
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: orig.proposal.evidence.clone(),
                supersession: vec![Supersession {
                    target,
                    kind: SupersessionKind::Reverses,
                    reason_code: 1,
                }],
                pending: None,
                external_ids: Vec::new(),
                extensions: orig.proposal.extensions.clone(),
                tags: Vec::new(),
            };
            self.book
                .post(PostRequest {
                    proposal,
                    capability: poster,
                    approvals: Vec::new(),
                    plan_certificate: None,
                })
                .unwrap()
                .unwrap();
        }
    }
}

#[cfg(test)]
#[test]
fn fx_valued_pair_eliminates_at_functional_amounts_with_difference_leg() {
    use fa_model::{IntercompanyPair, account_vid};
    use fa_money::Side;
    use fa_time::DateDay;
    use fx_intercompany_helpers::{FxGroup, PRINCIPAL, cap};

    let assert_zero_line = |stmt: &fa_statements::Statement, code: &str| {
        let matched: Vec<_> = stmt.lines.iter().filter(|l| l.code == code).collect();
        assert!(!matched.is_empty(), "missing statement line `{code}`");
        assert!(
            matched.iter().all(|l| l.amounts.iter().all(|&a| a == 0)),
            "expected zero on `{code}`, got {matched:?}"
        );
    };

    let mut g = FxGroup::new(0x41);
    let mar = DateDay::from_ymd(2026, 3, 15).unwrap();
    let reader = cap(&["read"]);
    let ic_diff = account_vid(g.book.context().book_id, "7100").0;

    // Seed capital so both entities carry cash.
    g.post_entry(
        "cap-seed",
        mar,
        vec![
            g.leg(Side::Debit, "1000", g.usd, 100_000, "P"),
            g.leg(Side::Credit, "3000", g.usd, 100_000, "P"),
            g.leg(Side::Debit, "1000", g.usd, 100_000, "S"),
            g.leg(Side::Credit, "3000", g.usd, 100_000, "S"),
        ],
        None,
        None,
    )
    .unwrap()
    .unwrap();

    // 1. Exact FX match (100.00 EUR @ 1.10 = 110.00 USD vs 110.00 USD, no difference_leg).
    let exact_ref = g
        .post_entry(
            "fx-exact",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 11_000, "S"),
                g.leg(Side::Credit, "1000", g.usd, 11_000, "S"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-exact".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            }),
        )
        .unwrap()
        .unwrap()
        .entry_ref();

    // Native consolidation refuses with a typed refusal naming the pair and --functional (never Corrupt).
    let native_err = g
        .book
        .consolidation("FY2026-P03", None, &reader)
        .expect("native consolidation must return typed refusal, never Corrupt")
        .expect_err("native consolidation must refuse FX pair");
    assert_eq!(native_err.code, CONSOLIDATION_REFUSED);
    assert!(native_err.message.contains("fx-exact"), "{native_err:?}");
    assert!(native_err.fix.contains("--functional"), "{native_err:?}");

    // Functional consolidation eliminates exact FX match cleanly.
    let fc1 = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P03", None)
        .unwrap()
        .unwrap();
    assert_eq!(fc1.group.run.matched_pairs.len(), 1);
    assert_eq!(fc1.group.run.matched_pairs[0].difference_leg, None);
    assert!(fc1.group.run.eliminations.iter().all(|e| e.is_balanced()));
    assert_zero_line(&fc1.group.run.balance_sheet, "balance_check");
    assert_zero_line(&fc1.group.run.income_statement, "net_income");

    // 2. FX match with gain difference_leg (+2.00 USD credit on 7100).
    let gain_ref = g
        .post_entry(
            "fx-gain",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 11_200, "S"),
                g.leg(Side::Credit, "1000", g.usd, 11_000, "S"),
                g.leg(Side::Credit, "7100", g.usd, 200, "S"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-gain".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            }),
        )
        .unwrap()
        .unwrap()
        .entry_ref();

    // 3. FX match with loss difference_leg (+2.00 USD debit on 7100).
    let loss_ref = g
        .post_entry(
            "fx-loss",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 10_800, "S"),
                g.leg(Side::Debit, "7100", g.usd, 200, "S"),
                g.leg(Side::Credit, "1000", g.usd, 11_000, "S"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-loss".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(3),
            }),
        )
        .unwrap()
        .unwrap()
        .entry_ref();

    let fc3 = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P03", None)
        .unwrap()
        .unwrap();
    assert_eq!(fc3.group.run.matched_pairs.len(), 3);
    let by_key: BTreeMap<_, _> = fc3
        .group
        .run
        .matched_pairs
        .iter()
        .map(|p| (p.pair_code.as_str(), p))
        .collect();
    assert_eq!(by_key["fx-exact"].difference_leg, None);
    assert_eq!(by_key["fx-gain"].difference_leg, Some((ic_diff, 200)));
    assert_eq!(by_key["fx-loss"].difference_leg, Some((ic_diff, -200)));
    assert!(fc3.group.run.eliminations.iter().all(|e| e.is_balanced()));
    assert!(
        fc3.group
            .run
            .income_eliminations
            .iter()
            .all(|e| e.is_balanced())
    );
    assert_zero_line(&fc3.group.run.balance_sheet, "balance_check");
    assert_zero_line(&fc3.group.run.income_statement, "net_income");

    // 4. Planted negatives: 1-cent wrong difference_leg, reused pair key, same entity.
    let one_cent_wrong = g
        .post_entry(
            "fx-one-cent-wrong",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 11_200, "S"),
                g.leg(Side::Credit, "1000", g.usd, 11_001, "S"),
                g.leg(Side::Credit, "7100", g.usd, 199, "S"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-bad-diff".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: Some(4),
            }),
        )
        .unwrap();
    assert!(
        one_cent_wrong.is_err(),
        "1-cent wrong difference_leg must refuse"
    );

    let reused_key = g
        .post_entry(
            "fx-reused-key",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 11_000, "S"),
                g.leg(Side::Credit, "1000", g.usd, 11_000, "S"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-gain".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            }),
        )
        .unwrap();
    assert!(reused_key.is_err(), "reused pair_key must refuse");

    let same_entity = g
        .post_entry(
            "fx-same-entity",
            mar,
            vec![
                g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
                g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
                g.leg(Side::Debit, "6000", g.usd, 11_000, "P"),
                g.leg(Side::Credit, "1000", g.usd, 11_000, "P"),
            ],
            Some(g.rate_mar),
            Some(IntercompanyPair {
                pair_key: "fx-wrong-entity".into(),
                left_leg: 1,
                right_leg: 2,
                difference_leg: None,
            }),
        )
        .unwrap();
    assert!(same_entity.is_err(), "same entity pair must refuse");

    // 5. Reversing each pair cancels all three pairs cleanly to zero.
    g.reverse_entry(exact_ref, "rev-exact", mar);
    g.reverse_entry(gain_ref, "rev-gain", mar);
    g.reverse_entry(loss_ref, "rev-loss", mar);
    let fc_after_rev = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P03", None)
        .unwrap()
        .unwrap();
    assert!(
        fc_after_rev.group.run.matched_pairs.is_empty(),
        "reversed pairs must cancel out: {:?}",
        fc_after_rev.group.run.matched_pairs
    );
    assert!(fc_after_rev.group.run.eliminations.is_empty());
    assert_zero_line(&fc_after_rev.group.run.balance_sheet, "balance_check");
}

#[cfg(test)]
#[test]
fn future_effective_pair_does_not_affect_earlier_period() {
    use fa_model::IntercompanyPair;
    use fa_money::Side;
    use fa_time::DateDay;
    use fx_intercompany_helpers::{FxGroup, PRINCIPAL, cap};

    let mut g = FxGroup::new(0x42);
    let mar = DateDay::from_ymd(2026, 3, 10).unwrap();
    let apr = DateDay::from_ymd(2026, 4, 10).unwrap();
    let reader = cap(&["read"]);

    // March USD trade only.
    g.post_entry(
        "mar-usd",
        mar,
        vec![
            g.leg(Side::Debit, "1000", g.usd, 50_000, "P"),
            g.leg(Side::Credit, "3000", g.usd, 50_000, "P"),
            g.leg(Side::Debit, "1000", g.usd, 25_000, "S"),
            g.leg(Side::Credit, "3000", g.usd, 25_000, "S"),
        ],
        None,
        None,
    )
    .unwrap()
    .unwrap();

    let mar_native_before = g
        .book
        .consolidation("FY2026-P03", None, &reader)
        .unwrap()
        .unwrap();
    let mar_func_before = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P03", None)
        .unwrap()
        .unwrap();

    // Post an April FX-valued intercompany pair with a difference_leg.
    g.post_entry(
        "apr-fx-pair",
        apr,
        vec![
            g.leg(Side::Debit, "1200", g.eur, 10_000, "P"),
            g.leg(Side::Credit, "4000", g.eur, 10_000, "P"),
            g.leg(Side::Debit, "6000", g.usd, 11_200, "S"),
            g.leg(Side::Credit, "1000", g.usd, 11_000, "S"),
            g.leg(Side::Credit, "7100", g.usd, 200, "S"),
        ],
        Some(g.rate_apr),
        Some(IntercompanyPair {
            pair_key: "apr-fx-ic".into(),
            left_leg: 1,
            right_leg: 2,
            difference_leg: Some(4),
        }),
    )
    .unwrap()
    .unwrap();

    // Earlier period FY2026-P03 stays consolidatable in BOTH native and functional modes
    // with identical statements and zero eliminations.
    let mar_native_after = g
        .book
        .consolidation("FY2026-P03", None, &reader)
        .unwrap()
        .unwrap();
    let mar_func_after = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P03", None)
        .unwrap()
        .unwrap();
    assert_eq!(
        mar_native_after.run.matched_pairs,
        mar_native_before.run.matched_pairs
    );
    assert_eq!(
        mar_native_after.run.eliminations,
        mar_native_before.run.eliminations
    );
    assert_eq!(
        mar_native_after.run.balance_sheet.lines,
        mar_native_before.run.balance_sheet.lines
    );
    assert_eq!(
        mar_func_after.group.run.matched_pairs,
        mar_func_before.group.run.matched_pairs
    );
    assert_eq!(
        mar_func_after.group.run.balance_sheet.lines,
        mar_func_before.group.run.balance_sheet.lines
    );

    // April functional consolidates cleanly; April native refuses with --functional hint.
    let apr_func = g
        .book
        .functional_consolidation(PRINCIPAL, &reader, "FY2026-P04", None)
        .unwrap()
        .unwrap();
    assert_eq!(apr_func.group.run.matched_pairs.len(), 1);
    assert_eq!(apr_func.group.run.matched_pairs[0].pair_code, "apr-fx-ic");
    assert!(
        apr_func
            .group
            .run
            .eliminations
            .iter()
            .all(|e| e.is_balanced())
    );

    let apr_native = g
        .book
        .consolidation("FY2026-P04", None, &reader)
        .expect("native consolidation must refuse cleanly, not return Corrupt")
        .expect_err("native April consolidation must refuse FX pair");
    assert_eq!(apr_native.code, CONSOLIDATION_REFUSED);
    assert!(apr_native.message.contains("apr-fx-ic"));
    assert!(apr_native.fix.contains("--functional"));
}
