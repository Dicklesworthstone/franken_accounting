//! A bank match that a draft's owner proposes: the recorded cash that they say
//! explains lines of a statement in the book, and why.
//!
//! An agent may not write to trunk, so this is where it proposes. The record
//! is a Plan that posts nothing. It holds ids and amounts alone; its sealed
//! description is the reason, and the words of the bank and of the ledger
//! stay where they are. A second person confirms it from trunk, where the
//! kernel reads every line and leg again. Discarding the draft withdraws what
//! nobody has confirmed; promoting it changes nothing here.

use super::*;
use crate::bank::{BankLegPart, MAX_SELECTED_BANK_ITEMS, ProposedTerms};
use fa_model::Oid;
use fa_money::UnitId;

const VERSION: u16 = 10;

struct Record {
    /// To anything selected: the release of a claim, or a reversal. The same
    /// selection is one record until a match that holds any of it is undone or
    /// an entry of it is reversed, and a new one after that.
    latest_change: CommitSeq,
    terms: ProposedTerms,
}

fn damaged() -> KernelError {
    KernelError::Corrupt("a draft's bank match proposal differs from its original record".into())
}

impl Record {
    fn discriminator(&self) -> Vec<u8> {
        let mut key = self.terms.digest.to_vec();
        key.extend_from_slice(&self.latest_change.0.to_le_bytes());
        key
    }

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(VERSION)
            .u64(self.latest_change.0)
            .fixed(&self.terms.digest)
            .fixed(&self.terms.bank_import.0)
            .u32(self.terms.unit.0)
            .list(&self.terms.lines, |w, (line, amount)| {
                w.fixed(&line.0).i128(*amount);
            })
            .list(&self.terms.legs, |w, (entry, ordinal, part)| {
                entry.encode(w);
                w.u16(*ordinal).i128(part.leg).i128(part.taken);
            });
        Ok(w.finish()?)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, fa_model::DecodeError> {
        Ok(Self {
            latest_change: CommitSeq(r.u64("bank_match.latest_change")?),
            terms: ProposedTerms {
                digest: r.fixed("bank_match.digest")?,
                bank_import: Oid(r.fixed("bank_match.bank_import")?),
                unit: UnitId(r.u32("bank_match.unit")?),
                lines: r.list(MAX_SELECTED_BANK_ITEMS, "bank_match.lines", |r| {
                    let line = Oid(r.fixed("bank_match.line")?);
                    Ok((line, r.i128("bank_match.line_amount")?))
                })?,
                legs: r.list(MAX_SELECTED_BANK_ITEMS, "bank_match.legs", |r| {
                    let entry = EntryRef::decode(r)?;
                    let ordinal = r.u16("bank_match.leg_ordinal")?;
                    let leg = r.i128("bank_match.leg_amount")?;
                    let taken = r.i128("bank_match.taken")?;
                    Ok((entry, ordinal, BankLegPart { leg, taken }))
                })?,
            },
        })
    }

    fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        if r.u16("bank_match.version").map_err(decode)? != VERSION {
            return Err(damaged());
        }
        let record = Self::read(&mut r).map_err(decode)?;
        r.finish().map_err(decode)?;
        if !record.terms.adds_up() {
            return Err(damaged());
        }
        Ok(record)
    }
}

pub(super) fn is_record(bytes: &[u8]) -> bool {
    bytes.starts_with(&VERSION.to_le_bytes())
}

pub(super) fn decode_record(bytes: &[u8]) -> Result<batch::DecodedPlanRecord, KernelError> {
    Ok(batch::DecodedPlanRecord {
        kind: Kind::PlanBankMatch,
        discriminator: Record::decode(bytes)?.discriminator(),
        members: Vec::new(),
        automatic_event: None,
        balance_source: None,
        fx_close_source: None,
    })
}

fn payload(entry: &Entry) -> Option<&[u8]> {
    match entry.proposal.extensions.as_slice() {
        [(fa_model::entry::DRAFT_INTENT_EXTENSION, bytes)] if is_record(bytes) => Some(bytes),
        _ => None,
    }
}

/// Whether `entry` has the form of such a record.
pub(crate) fn holds(entry: &Entry) -> bool {
    payload(entry).is_some()
}

/// What `entry` proposes, why, and the draft it does so in; `None` for an
/// entry of another form.
pub(crate) fn recorded<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &VertexRow,
    entry: &Entry,
    at: CommitSeq,
) -> Result<Option<(ProposedTerms, String, DraftBody)>, KernelError> {
    let Some(bytes) = payload(entry) else {
        return Ok(None);
    };
    let Some(ControlPayload::LifecycleTransition { object_ref, .. }) = &entry.proposal.control
    else {
        return Err(damaged());
    };
    let body = draft_row_body(&db.vertex_at(*object_ref, at)?.ok_or_else(damaged)?)?;
    let origin = EntryOrigin::Control {
        control_kind: ControlKind::DRAFT_TRANSITION,
        spec_body_digest: body.digest()?,
    };
    if entry.proposal.book_id != book.book_id
        || entry.proposal.principal_ref != body.owner
        || entry.proposal.origin != origin
        || !crate::entry_storage::mirrors_match(row, entry)?
        || !crate::outcome::verify_control_recorded_at(db, row, entry, at)?
    {
        return Err(damaged());
    }
    let reason = entry
        .proposal
        .description
        .open(&book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
        .map_err(|_| damaged())?;
    Ok(Some((Record::decode(bytes)?.terms, reason, body)))
}

/// Whether the draft `name` was discarded, as `read` finds it. Its owner or a
/// reviewer then took back what it proposes.
pub(crate) fn withdrawn(
    book: &BookContext,
    name: &str,
    read: impl FnOnce(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<bool, KernelError> {
    let row = read(draft_vid(book.book_id, name))?.ok_or_else(damaged)?;
    let state = DraftState::from_scalar(prop(&row, property::STATE)).ok_or_else(damaged)?;
    Ok(state == DraftState::Discarded)
}

/// The holder's own open draft, its records checked against their history.
pub(crate) async fn open_for<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<DraftView> {
    let view = match bank::admit_input(db, ctx, book, capability, name)? {
        Ok(view) => view,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let checked = verify_plan_history(db, ctx, book, &view).await?;
    Ok(checked.map(|_| view))
}

/// Append a reviewed proposal to the draft that `view` read. One that it
/// holds already is returned, also where `taken` says why nobody could
/// confirm it now.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn append<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    view: &DraftView,
    req: DraftRequest,
    terms: ProposedTerms,
    latest_change: CommitSeq,
    taken: Option<Refusal>,
) -> Outcome<DraftRecorded> {
    let record = Record {
        latest_change,
        terms,
    };
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::PlanBankMatch,
        view.body.owner,
        &record.discriminator(),
        &req,
        Vec::new(),
        vec![(fa_model::entry::DRAFT_INTENT_EXTENSION, record.encode()?)],
    )?;
    proposal.validate()?;
    let vid = record_vid(book, &proposal);
    let mut held = view.bank_proposals.iter();
    if let Some(prior) = held.find(|prior| prior.entry_ref.vid == vid) {
        return Ok(Ok(DraftRecorded {
            draft: view.vid,
            control_entry: vid,
            recorded_at: prior.recorded_at,
            already_recorded: true,
        }));
    }
    if let Some(refusal) = taken {
        return Ok(Err(refusal));
    }
    if view.held() >= fa_model::limits::MAX_BATCH_ENTRIES {
        return Ok(Err(usage(
            "the draft has reached its review bound",
            "open a separate draft",
        )));
    }
    let head = db.frontier()?;
    append_plan_record(db, ctx, book, &req.capability, view, proposal, Some(head)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(entry: u128, leg: i128, taken: i128) -> (EntryRef, u16, BankLegPart) {
        let entry_ref = EntryRef {
            vid: VId(entry),
            entry_digest: [7; 32],
        };
        (entry_ref, 1, BankLegPart { leg, taken })
    }

    fn record(lines: &[(u8, i128)], legs: Vec<(EntryRef, u16, BankLegPart)>) -> Record {
        Record {
            latest_change: CommitSeq(41),
            terms: ProposedTerms {
                digest: [3; 32],
                bank_import: Oid([4; 32]),
                unit: UnitId(840),
                lines: lines
                    .iter()
                    .map(|(id, sum)| (Oid([*id; 32]), *sum))
                    .collect(),
                legs,
            },
        }
    }

    #[test]
    fn a_proposal_round_trips_and_only_in_whole() {
        let stated = record(
            &[(1, 9750)],
            vec![leg(10, 10_000, 10_000), leg(11, -250, -250)],
        );
        let bytes = stated.encode().unwrap();
        assert!(is_record(&bytes));
        let read = Record::decode(&bytes).unwrap();
        assert_eq!(read.terms, stated.terms);
        assert_eq!(read.latest_change, stated.latest_change);
        assert_eq!(read.discriminator(), stated.discriminator());

        let decoded = batch::decode_plan_record(&bytes).unwrap();
        assert!(matches!(decoded.kind, Kind::PlanBankMatch));
        assert!(decoded.members.is_empty());
        assert_eq!(decoded.discriminator, stated.discriminator());

        for end in 0..bytes.len() {
            assert!(Record::decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Record::decode(&trailing).is_err());
        let mut other = bytes;
        other[0] = 9;
        assert!(Record::decode(&other).is_err());
    }

    #[test]
    fn a_later_change_makes_the_same_selection_a_new_record() {
        let first = record(&[(1, 5)], vec![leg(10, 5, 5)]);
        let mut again = record(&[(1, 5)], vec![leg(10, 5, 5)]);
        again.latest_change = CommitSeq(42);
        assert_ne!(first.discriminator(), again.discriminator());
    }

    #[test]
    fn a_record_that_does_not_add_up_is_no_proposal() {
        let sound = [
            record(&[(1, 5)], vec![leg(10, 8, 5)]),
            record(&[(1, -3), (2, -2)], vec![leg(10, -6, -5)]),
        ];
        for stated in sound {
            assert!(Record::decode(&stated.encode().unwrap()).is_ok());
        }
        let too_many = vec![leg(10, 1, 1); MAX_SELECTED_BANK_ITEMS + 1];
        let total = too_many.len() as i128;
        let unsound = [
            record(&[(1, 5)], vec![leg(10, 5, 4)]),
            record(&[(1, 5)], vec![leg(10, 4, 5)]),
            record(&[(1, 5)], vec![leg(10, -5, 5)]),
            record(&[(1, 0)], vec![leg(10, 5, 0)]),
            record(&[(1, 5), (2, 5)], vec![leg(10, 5, 5), leg(11, 5, 5)]),
            record(&[(1, 5), (2, -2)], vec![leg(10, 3, 3)]),
            record(
                &[(1, i128::MAX)],
                vec![leg(10, i128::MAX, i128::MAX), leg(11, 1, 1)],
            ),
            record(&[(1, 5)], Vec::new()),
            record(&[], vec![leg(10, 5, 5)]),
            record(&[(1, total)], too_many),
        ];
        for (index, stated) in unsound.into_iter().enumerate() {
            assert!(
                Record::decode(&stated.encode().unwrap()).is_err(),
                "case {index}"
            );
        }
    }
}
