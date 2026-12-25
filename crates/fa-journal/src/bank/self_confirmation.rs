//! A book's permission for one person to confirm their own bank matches.
//!
//! A match that a person selected needs a second person. A book that one
//! person keeps has none, so its keeper may record once, with a reason, that
//! they confirm alone, and may take that back. A match confirmed that way
//! names the setting it rests on, and a reconciliation counts it apart.
//!
//! The settings of a book are a chain of immutable controls, each stored at
//! the slot of its generation; each one reverses the one before it, and the
//! last is in force. A confirmation reads the chain up to its first empty
//! slot, so a setting recorded at the same time conflicts with it.

use asupersync::fs::Vfs;
use fa_model::reader_closure;
use fa_model::symbols::{label, relation};
use fa_model::{
    ControlPayload, DecodeError, EncodeError, Entry, EntryClass, Erasable, Id128, Reader, Writer,
    entry_mirrors,
};
use fa_policy::{Capability, Profile};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::lifecycle::{MAX_BANK_REASON_BYTES, is_reason};
use super::publish;
use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};

/// `SchemaChange.kind` of a self-confirmation setting.
pub const SCHEMA_CHANGE_BANK_SELF_CONFIRMATION: u16 =
    reader_closure::SCHEMA_CHANGE_BANK_SELF_CONFIRMATION;

const FORMAT: &[u8; 28] = b"fa:bank-self-confirmation:v1";
const MAX_SETTINGS: u32 = 64;
const CITE: &str = "plan §5.7 (a selected bank match has two people, or a recorded reason why not)";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankSelfConfirmation {
    /// Its place in the book's chain of settings, from 0.
    pub generation: u32,
    pub allowed: bool,
    pub reason: String,
}

impl BankSelfConfirmation {
    fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(FORMAT)
            .u32(self.generation)
            .bool(self.allowed)
            .str(&self.reason);
        w.finish()
    }

    /// The setting `bytes` state, refused unless they are its one encoding.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.fixed::<{ FORMAT.len() }>("bank_self_confirmation.format")? != *FORMAT {
            return Err(r.invalid("bank_self_confirmation.format"));
        }
        let setting = Self {
            generation: r.u32("bank_self_confirmation.generation")?,
            allowed: r.bool("bank_self_confirmation.allowed")?,
            reason: r
                .str(MAX_BANK_REASON_BYTES, "bank_self_confirmation.reason")?
                .to_string(),
        };
        if setting.generation >= MAX_SETTINGS || !is_reason(&setting.reason) {
            return Err(r.invalid("bank_self_confirmation"));
        }
        r.finish()?;
        Ok(setting)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankSelfConfirmationRecorded {
    pub setting: BankSelfConfirmation,
    pub entry: VId,
    pub set_by: VId,
    pub recorded_at: CommitSeq,
    /// True when nothing was written: an exact retry, or a setting that is
    /// already in force.
    pub already_recorded: bool,
}

struct Stored {
    recorded: BankSelfConfirmationRecorded,
    idempotency_key: Vec<u8>,
}

fn self_confirmation_slot_vid(book: Id128, generation: u32) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:bank-self-confirmation:v1");
    h.update(&book.0);
    h.update(&generation.to_le_bytes());
    let digest = h.finalize();
    let mut low = [0; 16];
    low.copy_from_slice(&digest.0[..16]);
    VId(u128::from_le_bytes(low))
}

/// The setting `entry` records, if it is one and `vid` is its slot.
pub(crate) fn setting_of(entry: &Entry, vid: VId) -> Option<BankSelfConfirmation> {
    let proposal = &entry.proposal;
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_BANK_SELF_CONFIRMATION,
        canonical_bytes,
    }) = &proposal.control
    else {
        return None;
    };
    let setting = BankSelfConfirmation::decode(canonical_bytes).ok()?;
    (proposal.class == EntryClass::SCHEMA_CONTROL
        && proposal.branch_id == Id128::TRUNK
        && proposal.extensions.is_empty()
        && entry.approvals.is_empty()
        && entry.plan_certificate.is_none()
        && vid == self_confirmation_slot_vid(proposal.book_id, setting.generation))
    .then_some(setting)
}

/// The book's settings as `read` finds them at `at`, first to last.
fn chain<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Vec<Stored>, KernelError> {
    let mut settings: Vec<Stored> = Vec::new();
    for generation in 0..MAX_SETTINGS {
        let Some(row) = read(self_confirmation_slot_vid(book.book_id, generation))? else {
            break;
        };
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        let allowed_before = settings
            .last()
            .is_some_and(|stored| stored.recorded.setting.allowed);
        let setting = setting_of(&entry, row.vid).filter(|setting| {
            row.labels.as_slice() == [label::ENTRY] && setting.allowed != allowed_before
        });
        let Some(setting) = setting else {
            return Err(damaged(row.vid));
        };
        if !crate::entry_storage::mirrors_match(&row, &entry)?
            || !crate::outcome::verify_bank_self_confirmation_at(db, &row, &entry, at)?
        {
            return Err(damaged(row.vid));
        }
        settings.push(Stored {
            recorded: BankSelfConfirmationRecorded {
                setting,
                entry: row.vid,
                set_by: entry.proposal.principal_ref,
                recorded_at: row.created_at,
                already_recorded: true,
            },
            idempotency_key: entry.proposal.idempotency_key,
        });
    }
    Ok(settings)
}

fn damaged(vid: VId) -> KernelError {
    KernelError::Corrupt(format!(
        "bank self-confirmation setting {:032x} differs from its original publication",
        vid.0
    ))
}

/// The setting that lets `confirmer` confirm alone, if the book has one in
/// force as `read` finds it at `at`. It is the one that they recorded
/// themselves: anybody else has its author for a second person.
pub(super) fn in_force<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    confirmer: VId,
    read: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<VId>, KernelError> {
    let settings = chain(db, book, at, read)?;
    Ok(settings
        .last()
        .map(|stored| &stored.recorded)
        .filter(|latest| latest.setting.allowed && latest.set_by == confirmer)
        .map(|latest| latest.entry))
}

/// Every setting of the book recorded by `at`, first to last; the last is in
/// force. The caller has admitted reading the book's controls.
pub fn bank_self_confirmations_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<BankSelfConfirmationRecorded>, KernelError> {
    let settings = chain(db, book, at, |vid| Ok(db.vertex_at(vid, at)?))?;
    Ok(settings.into_iter().map(|stored| stored.recorded).collect())
}

/// Let the holder select and confirm this book's bank matches alone, or stop
/// letting whoever may. One Human holding whole-book schema authority decides:
/// the setting is for a book that has nobody else, so it is refused while it
/// names another person. A setting that is already in force writes nothing.
#[allow(clippy::too_many_arguments)]
pub async fn record_bank_self_confirmation<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    allowed: bool,
    reason: String,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<BankSelfConfirmationRecorded> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let holder = capability.holder();
    if let Some(refusal) = admit_schema_change(db, book, holder, capability)? {
        return Ok(Err(refusal));
    }
    if capability.sod_profile() != Profile::Human {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            "only a person may decide that a book's bank matches need no second person",
            CITE,
            "ask the person who keeps this book to record the setting under their own capability",
        )));
    }
    if !is_reason(&reason) {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "this setting needs a reason a reviewer can weigh",
            CITE,
            format!("state it with `--reason <text>`, in 1 to {MAX_BANK_REASON_BYTES} bytes"),
        )));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let mut txn = db.begin(&cx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    crate::policy::epoch_witness(&txn, db)?;
    let settings = chain(db, book, txn.basis(), |vid| Ok(txn.vertex(db, vid)?))?;
    let retried = settings
        .iter()
        .find(|stored| stored.recorded.set_by == holder && stored.idempotency_key == key);
    if let Some(stored) = retried {
        txn.abort();
        let setting = &stored.recorded.setting;
        if setting.allowed != allowed || setting.reason != reason {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Ok(Ok(stored.recorded.clone()));
    }
    let latest = settings.last().map(|stored| &stored.recorded);
    if latest.is_some_and(|latest| latest.setting.allowed) == allowed {
        txn.abort();
        if allowed && latest.is_some_and(|latest| latest.set_by != holder) {
            return Ok(Err(Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "another person already confirms this book's bank matches alone, so the two of you can confirm each other's",
                CITE,
                "confirm each other's matches; if they no longer keep this book, take their setting back first with `fa bank self-confirmation --allow false --reason <who keeps it now>`",
            )));
        }
        return Ok(latest.cloned().ok_or_else(|| {
            Refusal::new(
                code::STRUCTURE,
                exit::USAGE,
                "this book never let one person confirm their own bank matches, so there is nothing to take back",
                CITE,
                "leave it as it is; a selected match already needs a second person",
            )
        }));
    }
    let generation = u32::try_from(settings.len()).unwrap_or(MAX_SETTINGS);
    if generation >= MAX_SETTINGS {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("a book changes this setting at most {MAX_SETTINGS} times"),
            CITE,
            "have a second person confirm the matches of this book",
        )));
    }
    let slot = self_confirmation_slot_vid(book.book_id, generation);
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, holder, key, slot)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    let setting = BankSelfConfirmation {
        generation,
        allowed,
        reason,
    };
    let proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_BANK_SELF_CONFIRMATION,
        setting.encode()?,
        holder,
        DateDay(0),
        key,
        description,
    );
    let outcome = crate::outcome::entry_outcome_vid(&proposal);
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(&txn, db, book, outcome)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let entry = proposal.seal(Vec::new(), None)?;
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(slot, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_bank_self_confirmation(&mut batch, &entry, slot)?;
    if let Err(error) = txn.write(db, batch) {
        txn.abort();
        return Err(error.into());
    }
    Ok(publish(db, cx, txn, capability)
        .await?
        .map(|recorded_at| BankSelfConfirmationRecorded {
            setting,
            entry: slot,
            set_by: holder,
            recorded_at,
            already_recorded: false,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_has_one_encoding_and_a_reason() {
        let setting = BankSelfConfirmation {
            generation: 3,
            allowed: true,
            reason: "the owner keeps this book alone".into(),
        };
        let bytes = setting.encode().unwrap();
        assert_eq!(BankSelfConfirmation::decode(&bytes).unwrap(), setting);

        let refused = |bytes: &[u8]| assert!(BankSelfConfirmation::decode(bytes).is_err());
        refused(&bytes[..bytes.len() - 1]);
        refused(&[bytes.as_slice(), &[0]].concat());
        refused(&[b"fa:bank-self-confirmation:v2", &bytes[FORMAT.len()..]].concat());
        for (generation, reason) in [(3, " "), (MAX_SETTINGS, "the owner keeps this book alone")] {
            let setting = BankSelfConfirmation {
                generation,
                allowed: true,
                reason: reason.into(),
            };
            refused(&setting.encode().unwrap());
        }
    }

    #[test]
    fn a_setting_has_its_own_slot_per_book_and_generation() {
        let slot = self_confirmation_slot_vid;
        assert_eq!(slot(Id128([1; 16]), 0), slot(Id128([1; 16]), 0));
        assert_ne!(slot(Id128([1; 16]), 0), slot(Id128([1; 16]), 1));
        assert_ne!(slot(Id128([1; 16]), 0), slot(Id128([2; 16]), 0));
    }
}
