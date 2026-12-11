//! Reproducible, reviewable stock movements from authenticated native runs.
//! Workpaper verification regenerates these bytes, never decodes a document
//! into a trusted opening. No document or caller can supply monetary legs.

use fa_model::{Id128, Oid, Writer, domain_digest};
use fa_money::UnitId;
use fa_statements::concordat::EliminationEntry;
use fa_statements::concordat::elimination_journal::elimination_journal_from_runs;
use fgdb_types::CommitSeq;

use super::{MemberBinding, NativeMultiBookConsolidation, encoding, refused};
use crate::{BookError, Outcome};

const BASIS: &[u8] = b"fa:native-elimination-basis:v1";
const JOURNAL: &[u8] = b"fa:native-elimination-journal:v1";

fn header(
    unit: UnitId,
    input: Oid,
    run: Oid,
    members: &[MemberBinding],
) -> Result<Vec<u8>, BookError> {
    let mut w = Writer::new();
    w.u32(unit.0).fixed(&input.0).fixed(&run.0);
    MemberBinding::write_vector(&mut w, members);
    w.finish().map_err(encoding)
}

// Only the native adapter creates this commitment. Bind the exact fields
// consumed below, including both statements and the complete stock population.
pub(super) fn basis(
    unit: UnitId,
    input: Oid,
    run: Oid,
    members: &[MemberBinding],
    group: &[u8],
) -> Result<Oid, BookError> {
    Ok(Oid(domain_digest(
        BASIS,
        &[&header(unit, input, run, members)?, group],
    )))
}

/// A stock movement workpaper for one pinned native run. No monetary post
/// or authority to post is conveyed by its digest or by an independent review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeEliminationJournal {
    book_id: Id128,
    known_at: CommitSeq,
    previous: Option<Oid>,
    current: Oid,
    entries: Vec<EliminationEntry>,
    bytes: Vec<u8>,
}

impl NativeEliminationJournal {
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.book_id
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.known_at
    }

    #[must_use]
    pub fn previous_run_digest(&self) -> Option<Oid> {
        self.previous
    }

    #[must_use]
    pub fn run_digest(&self) -> Oid {
        self.current
    }

    #[must_use]
    pub fn entries(&self) -> &[EliminationEntry] {
        &self.entries
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn digest(&self) -> Oid {
        Oid(domain_digest(JOURNAL, &[&self.bytes]))
    }
}

impl NativeMultiBookConsolidation {
    fn write_elimination_source(&self, w: &mut Writer) -> Outcome<()> {
        let header = header(
            self.base_unit,
            self.input_digest,
            self.run_digest,
            &self.members,
        )?;
        let group = self.group.canonical_bytes().map_err(encoding)?;
        if self.elimination_basis != Oid(domain_digest(BASIS, &[&header, &group])) {
            return Ok(Err(refused(
                "the elimination source differs from its native computation; replay the original member and group prefixes",
            )));
        }
        w.bytes(&header).bytes(&group);
        Ok(Ok(()))
    }

    /// Derive a first journal, an adjacent period's movement, or the correction
    /// between two versions of a period. Both sides must be native reports.
    /// Replaying an identical stock produces an empty, source-bound journal.
    pub fn elimination_journal(
        &self,
        previous: Option<&Self>,
    ) -> Outcome<NativeEliminationJournal> {
        let mut w = Writer::new();
        w.fixed(JOURNAL).bool(previous.is_some());
        if let Some(before) = previous
            && let Err(refusal) = before.write_elimination_source(&mut w)?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.write_elimination_source(&mut w)? {
            return Ok(Err(refusal));
        }
        if let Some(before) = previous
            && let Err(refusal) = self.validate_acquisition_history(before)
        {
            return Ok(Err(refusal));
        }
        // Do not mix two valid reports whose translation histories differ.
        // A revision reuses the same opening. A successor must carry this
        // exact prior group run, even if another run has equal closing totals.
        for (book, carry) in &self.translation_carries {
            let expected = match previous {
                None => None,
                Some(before) if before.group.period == self.group.period => before
                    .translation_carries
                    .get(book)
                    .and_then(|prior| prior.opening_run),
                Some(before) => Some(before.run_digest),
            };
            if carry.opening_run != expected {
                return Ok(Err(refused(
                    "the elimination predecessor and the authenticated translation opening disagree; replay the same native history",
                )));
            }
        }
        let entries = match elimination_journal_from_runs(
            previous.map(|before| (before.members.as_slice(), &before.group.run)),
            (&self.members, &self.group.run),
        ) {
            Ok(entries) => entries,
            Err(error) => return Ok(Err(refused(error.to_string()))),
        };
        EliminationEntry::write_list(&mut w, &entries);
        Ok(Ok(NativeEliminationJournal {
            book_id: self.group.run.consolidation_book_id,
            known_at: self.group.known_at,
            previous: previous.map(|before| before.run_digest),
            current: self.run_digest,
            entries,
            bytes: w.finish().map_err(encoding)?,
        }))
    }
}
