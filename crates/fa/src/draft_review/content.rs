//! What a reviewer reads before approving planned entries (plan §15.2, bead
//! fa-r8zg.43): every leg with its account, party, amount and memo, the
//! evidence behind it, what the dry run would warn about, and what the
//! reviewer in particular has to look at. A draft, a scenario and a saved
//! approval review all show this one content.
//!
//! A leg is shown exactly when the reader's own capability reaches it, by the
//! rule posting uses ([`fa_policy::reach_for_legs`]). A leg it does not reach
//! is counted and nothing else about it is read or returned: its account name
//! is not looked up, and no flag mentions its amount.
//!
//! Nothing here turns a failed read into an empty answer. A value that cannot
//! be read is an error or a refusal; text that was erased says so.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::refusal::code;
use fa_journal::rows::{AccountRow, prop, proposal_vid, text};
use fa_journal::{KernelError, Refusal, exit};
use fa_model::symbols::{label, property};
use fa_model::{EntryClass, EntryPayload, Erasable, EraseError, Id128, LegPayload, Oid, SealKey};
use fa_money::{Amount, Side, UnitId};
use fa_policy::{AccountScope, Capability, Observes, Reach};
use fa_registry::evidence_policy::{EvidencePolicy, Requirement};
use fa_time::{DateDay, PeriodDef};
use fgdb::Database;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::plan_warnings::{WarningSubject, proposal_warnings};
use crate::{AsyncBook, Book, BookError, DraftDiff, Outcome, PlanWarnings};

/// A sealed text as this reader sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewedText {
    Shown(String),
    /// The book's key no longer opens it: its subject was erased.
    Erased,
    /// The entry holds legs this reader's capability does not reach.
    Withheld,
}

/// One dimension value a leg carries, with its code in the book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedDimension {
    pub dimension: u32,
    pub value: VId,
    /// `None` when the book holds no such value; posting would refuse it.
    pub code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedLeg {
    /// Its position in the entry, counting the hidden legs too.
    pub ordinal: usize,
    pub account: VId,
    pub code: String,
    pub name: String,
    pub side: Side,
    pub amount: Amount,
    /// In ascending dimension id; the party is dimension `PARTY_DIMENSION`.
    pub dimensions: Vec<ReviewedDimension>,
    pub memo: Option<ReviewedText>,
}

/// A document a planned entry cites, with its role by tag
/// (`evidence_policy.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedDocument {
    pub oid: Oid,
    pub role: u8,
    /// `None` while the book does not hold the document. A plan may record
    /// it in the same commit as the entry, as an allocation records its
    /// driver; any other posting that cites it is refused (FA-INV-05).
    pub recorded: Option<RecordedDocument>,
}

/// A cited document as the book recorded it: kind and grade by tag
/// (`evidence_policy.toml`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedDocument {
    pub kind: u8,
    pub grade: u8,
    pub mime: String,
}

/// Something this reviewer has to look at in one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewAttention {
    /// The reviewer prepared this entry, so someone else must approve it.
    PreparedByReviewer,
    /// It cites fewer documents of a kind that counts than its class asks for.
    BelowEvidenceMinimum { cited: usize, needed: usize },
    /// A shown leg is above the reviewer's ceiling for its unit.
    AboveCeiling { leg: usize, ceiling: Amount },
    /// The reviewer's ceilings name other units only.
    UnitWithoutCeiling { leg: usize, unit: UnitId },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedEntry {
    pub class: EntryClass,
    pub effective_date: DateDay,
    /// `None` when the date resolves to no single period of the calendar.
    pub period: Option<String>,
    /// Does the reader reach all of the entry: every leg, and the period it
    /// asks to be reversed in? Only then may the rest of what it says be
    /// shown, such as the entry it reverses or the reservation it voids.
    pub whole: bool,
    /// The date the entry asks to be reversed on, by a later entry. Also
    /// `None` for a reader who does not reach the whole entry.
    pub reverse_on: Option<DateDay>,
    pub preparer: VId,
    /// The legs this reader reaches, in entry order.
    pub legs: Vec<ReviewedLeg>,
    pub hidden_legs: usize,
    pub description: ReviewedText,
    /// In citation order; `None` when this reader may not see evidence.
    pub documents: Option<Vec<ReviewedDocument>>,
    pub attention: Vec<ReviewAttention>,
    /// The dry-run warnings, for the entries they were asked for.
    pub warnings: Option<PlanWarnings>,
}

/// What promoting a draft would do to the balances now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DraftEffects {
    /// One exact comparison per period the draft posts into, in calendar
    /// order: the closing balances now, and after the whole draft. Later
    /// periods carry the same changes forward and are not listed.
    Periods(Vec<DraftDiff>),
    /// The draft no longer applies to today's book; promoting it would be
    /// refused with this.
    NoLongerApplies(Refusal),
    /// The draft could not be rehearsed for another reason, so neither its
    /// effect nor whether it still applies is known.
    NotRehearsed(Refusal),
}

/// Whether `capability` may see the documents behind an entry: it reads the
/// whole book and no redaction contract narrows it.
#[must_use]
pub fn evidence_visible(capability: &Capability) -> bool {
    capability.redaction().is_none() && reads_whole_book(capability)
}

fn reads_whole_book(capability: &Capability) -> bool {
    fa_policy::reach(capability, &Reach::whole_book(true), None).is_ok()
}

fn corrupt(message: String) -> BookError {
    KernelError::Corrupt(message).into()
}

fn open_text(
    field: &Erasable<String>,
    key: &SealKey,
    max_bytes: usize,
) -> Result<ReviewedText, BookError> {
    match field.open(key, max_bytes) {
        Ok(text) => Ok(ReviewedText::Shown(text)),
        Err(EraseError::Sealed) => Ok(ReviewedText::Erased),
        Err(error) => Err(corrupt(format!("a planned entry's text: {error}"))),
    }
}

/// The period `proposal` posts into, from the calendar alone.
fn period_of(book: &BookContext, proposal: &EntryPayload) -> Option<PeriodDef> {
    let named = proposal.effective_period.as_ref().map(|p| p.code.as_str());
    period_on(book, proposal.effective_date, named)
}

fn period_on(book: &BookContext, day: DateDay, named: Option<&str>) -> Option<PeriodDef> {
    let year = book.calendar.fiscal_year_of(day).ok()?;
    let periods = book.calendar.periods_for_year(year).ok()?;
    fa_time::resolve_period(&periods, day, named).ok().cloned()
}

/// `documents` is `None` for a reader who may not see what the entry cites,
/// whom their number would tell something.
fn attention(
    proposal: &EntryPayload,
    shown: &[ReviewedLeg],
    capability: &Capability,
    policy: &EvidencePolicy,
    documents: Option<&[ReviewedDocument]>,
) -> Vec<ReviewAttention> {
    let mut out = Vec::new();
    if proposal.principal_ref == capability.holder() {
        out.push(ReviewAttention::PreparedByReviewer);
    }
    if let Some(documents) = documents
        && let Some(minimum) = proposal.class.name().and_then(|name| policy.minimum(name))
        && minimum.requirement == Requirement::Documents
    {
        let needed = usize::from(minimum.min_documents);
        // One the book does not hold yet has no kind to judge it by.
        let cited = documents
            .iter()
            .filter(|document| {
                document
                    .recorded
                    .as_ref()
                    .is_none_or(|recorded| minimum.kinds.admits(recorded.kind))
            })
            .map(|document| document.oid)
            .collect::<BTreeSet<_>>()
            .len();
        if cited < needed {
            out.push(ReviewAttention::BelowEvidenceMinimum { cited, needed });
        }
    }
    let ceilings = capability.ceilings();
    if !ceilings.is_empty() {
        for leg in shown {
            match ceilings.get(&leg.amount.unit) {
                None => out.push(ReviewAttention::UnitWithoutCeiling {
                    leg: leg.ordinal,
                    unit: leg.amount.unit,
                }),
                Some(ceiling) if leg.amount.mantissa.unsigned_abs() > ceiling.unsigned_abs() => {
                    out.push(ReviewAttention::AboveCeiling {
                        leg: leg.ordinal,
                        ceiling: Amount::new(leg.amount.unit, *ceiling),
                    });
                }
                Some(_) => {}
            }
        }
    }
    out
}

/// Names looked up while one review is built, each vertex read once.
struct Names<'a, V: Vfs + Clone> {
    db: &'a Database<V>,
    at: CommitSeq,
    accounts: BTreeMap<VId, (String, String)>,
    values: BTreeMap<VId, Option<String>>,
}

impl<V: Vfs + Clone> Names<'_, V> {
    /// `None`: the book holds no such account.
    fn account(&mut self, vid: VId) -> Result<Option<(String, String)>, BookError> {
        if let Some(found) = self.accounts.get(&vid) {
            return Ok(Some(found.clone()));
        }
        let Some(row) = self
            .db
            .vertex_at(vid, self.at)
            .map_err(KernelError::from)?
            .filter(|row| row.labels.contains(&label::ACCOUNT))
        else {
            return Ok(None);
        };
        let account = AccountRow::decode(&row)?;
        let named = (account.code, account.name);
        self.accounts.insert(vid, named.clone());
        Ok(Some(named))
    }

    fn value(&mut self, vid: VId) -> Result<Option<String>, BookError> {
        if let Some(found) = self.values.get(&vid) {
            return Ok(found.clone());
        }
        let row = self
            .db
            .vertex_at(vid, self.at)
            .map_err(KernelError::from)?
            .filter(|row| row.labels.contains(&label::DIMENSION_VALUE));
        let code = match row {
            None => None,
            // Party and legal-entity values hold their code as a property, the
            // registered kinds in their payload.
            Some(row) if prop(&row, property::CODE).is_some() => {
                Some(text(&row, property::CODE, "dimension value code")?)
            }
            Some(row) => {
                fa_journal::dimension::DimensionValueRow::decode(&row)?.map(|value| value.spec.code)
            }
        };
        self.values.insert(vid, code.clone());
        Ok(code)
    }

    fn leg(&mut self, ordinal: usize, leg: &LegPayload, key: &SealKey) -> Outcome<ReviewedLeg> {
        // A supplied review can name anything; posting refuses it the same way.
        let Some((code, name)) = self.account(leg.account_ref)? else {
            return Ok(Err(Refusal::new(
                code::UNKNOWN_ACCOUNT,
                exit::REFUSAL,
                format!("leg {ordinal} names an account this book does not have"),
                "plan §4.3",
                "fa chart list --json to find the account, or fa chart import to add it",
            )
            .at("leg", ordinal)));
        };
        let mut dimensions = Vec::with_capacity(leg.dimension_set.len());
        for (dimension, value) in &leg.dimension_set {
            dimensions.push(ReviewedDimension {
                dimension: *dimension,
                value: *value,
                code: self.value(*value)?,
            });
        }
        let memo = leg
            .memo
            .as_ref()
            .map(|memo| open_text(memo, key, fa_model::limits::MAX_MEMO_BYTES))
            .transpose()?;
        Ok(Ok(ReviewedLeg {
            ordinal,
            account: leg.account_ref,
            code,
            name,
            side: leg.side,
            amount: leg.amount,
            dimensions,
            memo,
        }))
    }
}

/// The reader's reach over planned entries on one branch.
struct Reader<'a> {
    capability: &'a Capability,
    accounts: Option<AccountScope>,
    branch: Id128,
}

impl Reader<'_> {
    /// Does the capability reach these legs of `proposal` on each of `days`,
    /// given with its period?
    fn reaches(
        &self,
        book: &BookContext,
        proposal: &EntryPayload,
        days: &[(DateDay, Option<&str>)],
        legs: &[LegPayload],
    ) -> bool {
        // An entry without legs, such as one that voids a reservation, names
        // no account or dimension that a token confined to some could reach.
        if legs.is_empty()
            && (self.capability.accounts().is_some()
                || self.capability.entities().is_some()
                || self.capability.dimensions().is_some())
        {
            return false;
        }
        // A date in no single period names none, so a token with any caveat
        // over the book, which cannot be judged for it, does not reach it.
        let periods: Option<Vec<&str>> = days.iter().map(|(_, period)| *period).collect();
        let Some(periods) = periods else {
            return reads_whole_book(self.capability)
                && fa_policy::require_class(self.capability, Some(proposal.class)).is_ok();
        };
        let accounts: Vec<VId> = legs.iter().map(|leg| leg.account_ref).collect();
        let dimensions: Vec<&[(u32, VId)]> = legs
            .iter()
            .map(|leg| leg.dimension_set.as_slice())
            .collect();
        fa_policy::reach_for_legs(
            self.capability,
            &Reach {
                branch: Some(self.branch),
                observes: Observes::Head,
                periods: Some(&periods),
                through: days.iter().map(|(day, _)| *day).max(),
                accounts: Some(&accounts),
            },
            self.accounts.as_ref(),
            proposal.class,
            book.book_id,
            &dimensions,
        )
        .is_ok()
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Review `proposals`, the planned entries of `branch` in promotion order,
    /// as `capability` may see them. The caller has already been admitted to
    /// the container that holds them; `capability` must hold `read`, because
    /// account names, dimension codes and documents come from the book.
    /// Dry-run warnings compare an entry with
    /// the others of the same plan as well as with the book, and are computed
    /// for the entries in `warn` only: each one reads the entries near its date.
    pub fn review_entries(
        &self,
        cx: &PurposeContexts,
        capability: &Capability,
        branch: Id128,
        proposals: &[&EntryPayload],
        warn: Range<usize>,
    ) -> Outcome<Vec<ReviewedEntry>> {
        if let Err(denial) =
            fa_policy::require(capability, fa_policy::Op::Read, "reviewing planned entries")
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.query(cx, |db, book| {
            let current = match fa_journal::policy::current_at(db, book, capability)? {
                Ok(current) => current,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let at = current.at();
            let reader = Reader {
                capability,
                accounts: fa_journal::policy::account_scope_at(db, book, &current, at)?,
                branch,
            };
            let policy = EvidencePolicy::shared_embedded()
                .map_err(|e| corrupt(format!("evidence_policy.toml: {e}")))?;
            let whole_book = reads_whole_book(capability);
            let show_documents = evidence_visible(capability);
            let peers: Vec<(VId, &EntryPayload)> = proposals
                .iter()
                .map(|&planned| {
                    let vid = proposal_vid(planned)
                        .ok_or_else(|| corrupt("a planned correction names no target".into()))?;
                    Ok((vid, planned))
                })
                .collect::<Result<_, BookError>>()?;
            let mut names = Names {
                db,
                at,
                accounts: BTreeMap::new(),
                values: BTreeMap::new(),
            };
            let mut out = Vec::with_capacity(proposals.len());
            for (index, &proposal) in proposals.iter().enumerate() {
                let period = period_of(book, proposal).map(|period| period.code);
                let reverse_on = fa_journal::schedule::auto_reverse(proposal)
                    .map_err(|why| corrupt(format!("a planned entry's reversal date: {why}")))?
                    .map(|(day, _)| day);
                let reversal =
                    reverse_on.map(|day| (day, period_on(book, day, None).map(|p| p.code)));
                let mut days = vec![(proposal.effective_date, period.as_deref())];
                days.extend(
                    reversal
                        .as_ref()
                        .map(|(day, period)| (*day, period.as_deref())),
                );
                let whole = reader.reaches(book, proposal, &days, &proposal.legs);
                let mut legs = Vec::new();
                for (ordinal, leg) in proposal.legs.iter().enumerate() {
                    if whole
                        || reader.reaches(book, proposal, &days[..1], std::slice::from_ref(leg))
                    {
                        match names.leg(ordinal, leg, &book.seal_key)? {
                            Ok(leg) => legs.push(leg),
                            Err(refusal) => return Ok(Err(refusal)),
                        }
                    }
                }
                let description = if whole {
                    open_text(
                        &proposal.description,
                        &book.seal_key,
                        fa_model::limits::MAX_DESCRIPTION_BYTES,
                    )?
                } else {
                    ReviewedText::Withheld
                };
                let documents = if show_documents {
                    let mut cited = Vec::with_capacity(proposal.evidence.len());
                    for reference in &proposal.evidence {
                        let oid = reference.document_oid;
                        let recorded =
                            fa_journal::evidence::document_record(db, &oid)?.map(|document| {
                                RecordedDocument {
                                    kind: document.kind,
                                    grade: document.grade,
                                    mime: document.mime,
                                }
                            });
                        cited.push(ReviewedDocument {
                            oid,
                            role: reference.role,
                            recorded,
                        });
                    }
                    Some(cited)
                } else {
                    None
                };
                let warnings = match &period {
                    Some(period) if warn.contains(&index) && whole => {
                        let subject = WarningSubject {
                            proposal,
                            period,
                            at,
                            peers: &peers,
                        };
                        Some(self.with_met_entries(|met| {
                            proposal_warnings(db, book, &subject, capability, whole_book, met)
                        })?)
                    }
                    _ => None,
                };
                out.push(ReviewedEntry {
                    class: proposal.class,
                    effective_date: proposal.effective_date,
                    whole,
                    reverse_on: reverse_on.filter(|_| whole),
                    preparer: proposal.principal_ref,
                    hidden_legs: proposal.legs.len() - legs.len(),
                    attention: attention(proposal, &legs, capability, policy, documents.as_deref()),
                    legs,
                    description,
                    documents,
                    warnings,
                    period,
                });
            }
            Ok(Ok(out))
        })
    }
}

impl Book {
    /// What promoting the open draft `name` would do to the closing balances
    /// of every period it posts into. The whole draft is rehearsed once, as
    /// one atomic batch on a scratch replay of the book, so an entry in an
    /// earlier period also moves the later ones, and reservations stay apart
    /// from posted amounts. Trunk and the draft are left as they are.
    ///
    /// Needs a whole-book reader. A refusal of the reader is the outer one,
    /// and so is one that reports a damaged book or that the draft is gone:
    /// neither may read as a statement about the draft's content.
    pub fn draft_effects(&mut self, capability: &Capability, name: &str) -> Outcome<DraftEffects> {
        let principal = capability.holder();
        if let Err(refusal) = super::authorize(self, principal, capability, None, false)? {
            return Ok(Err(refusal));
        }
        let known_at = match self.head(capability)? {
            Ok(head) => head,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (scratch, rehearsal) =
            match self.rehearse_draft_at(principal, capability, name, known_at)? {
                Ok(rehearsed) => rehearsed,
                Err(refusal) if crate::rehearsal_status::changed_by_current_refusal(&refusal) => {
                    return Ok(Ok(DraftEffects::NoLongerApplies(refusal)));
                }
                Err(refusal)
                    if refusal.code == code::DRAFT_UNKNOWN
                        || matches!(refusal.exit, exit::FOUNDATION | exit::VERIFICATION) =>
                {
                    return Ok(Err(refusal));
                }
                Err(refusal) => return Ok(Ok(DraftEffects::NotRehearsed(refusal))),
            };
        let mut periods = BTreeSet::new();
        for planned in &rehearsal.view.intents {
            let proposal = planned.intent.proposal();
            let Some(period) = period_of(self.context(), proposal) else {
                return Err(corrupt(format!(
                    "a rehearsed entry's date {} resolves to no period",
                    proposal.effective_date.render()
                )));
            };
            periods.insert((period.start, period.ordinal, period.code));
        }
        let mut diffs = Vec::with_capacity(periods.len());
        for (_, _, period) in periods {
            let selected = std::slice::from_ref(&period);
            let trunk = self.trial_balance_at_internal(selected, Some(known_at))?;
            let draft = scratch.trial_balance_at_internal(selected, None)?;
            match super::assemble(&rehearsal, &trunk, &draft, &period) {
                Ok(diff) => diffs.push(diff),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        Ok(Ok(DraftEffects::Periods(diffs)))
    }
}
