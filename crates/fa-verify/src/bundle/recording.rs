//! The records an FRE 902(11) certification states facts from, in an evidence
//! bundle of format 1.6 (plan §13.4, bead fa-r8zg.46).
//!
//! ```text
//! section        = list(withheld document_oid [32]), strictly ascending
//!                ‖ list(recording leaf)
//! recording leaf = leaf_index u64 ‖ bytes(LeafEnvelope) ‖ list([32] accumulator path)
//!                ‖ proposal_len u32 ‖ bytes(record), strictly ascending by leaf_index
//! custody vid    = the first 16 bytes, little-endian, of
//!                  BLAKE3("fa:vid:custody:v1" ‖ each of book, document_oid, index u32
//!                  as u32 len ‖ bytes)
//! ```
//!
//! A withheld document is one the producer withholds in full; an entry that
//! cites it is counted in a certification and not described. A leaf is a clock
//! record (`TimeTick`), a principal's registration, a `ManualAssertion` on an
//! entry, or a custody event of a cited document. A clock record or
//! registration that is an entry of the bundle is read there and not repeated.
//!
//! What passes:
//! - every withheld document is cited by an accounting entry of the bundle,
//!   which includes neither its bytes nor its custody events;
//! - every leaf is included under the checkpoint, its record rebuilds its
//!   envelope, it is one of the four kinds, and it is no entry of the bundle;
//! - every document's custody chain starts at its receipt, has no gap, and is
//!   linked by digest;
//! - a cited document's receipt commits to the bytes the entry cites.
//!
//! A clock record its source's monotonic clock did not corroborate bounds
//! nothing: the journal takes no time from it either.
//!
//! No claim: that a privilege covers a withheld document, or that the bundle
//! carries every such record. The journal may hold
//! a clock record nearer to an entry, a newer registration, another assertion
//! or a later custody event, and nothing here would show it. That rests on
//! the producer's signed receipt. A bundle of the whole prefix does carry
//! every clock record and registration, as entries, and the check then says
//! how many assertions and custody events the prefix holds.

use std::collections::{BTreeMap, BTreeSet};

use super::{BundleCheck, CHECKPOINT_UNRUN, Grade, Item, SCOPE_UNRUN, check};
use crate::blake3::hex;
use crate::checkpoint::SignedCheckpoint;
use crate::codec::{DecodeError, Reader, Reason};
use crate::envelope::{
    KIND_ATTESTATION, KIND_CUSTODY_TRANSFER, KIND_ENTRY, KIND_IMPORT_RECEIPT, LeafEnvelope,
    MAX_RECORD_BYTES, RecordError, RecordingSource, check_record, entry_approvals,
    entry_closure_facts, recording_source, skip_erasable,
};
use crate::principal_keys::framed;
use crate::production::{
    ClockTickInput, CustodyEventInput, EntryFactInput, MigrationInput, PrincipalKind,
    RecordingFacts,
};
use crate::proof::{MAX_ENVELOPE_BYTES, VerifyError, read_path, within};
use crate::report::{extract_entry_id, principal_metadata};
use crate::tree::{Digest, leaf_hash, root_from_inclusion};

const CUSTODY_VID_DOMAIN: &[u8] = b"fa:vid:custody:v1";
const MAX_RECORDING_LEAVES: usize = 1 << 24;
const MAX_WITHHELD_DOCUMENTS: usize = 1 << 24;
/// The `ManualAssertion` claim, also the class of its envelope.
const CLAIM_MANUAL_ASSERTION: u8 = 8;
const CLASS_POLICY_CONTROL: u16 = 18;
const CLASS_TIME_CONTROL: u16 = 19;
const CONTROL_SCHEMA_CHANGE: u8 = 1;
const CONTROL_TIME_TICK: u8 = 4;
const SCHEMA_CHANGE_PRINCIPAL: u16 = 29;
const ORIGIN_MIGRATION: u8 = 2;

/// A record outside the bundle's entries, included under the checkpoint.
pub(super) struct RecordingLeaf<'a> {
    leaf_index: u64,
    envelope: &'a [u8],
    path: Vec<Digest>,
    proposal_len: usize,
    record: &'a [u8],
}

/// What format 1.6 adds to 1.5's sections.
pub(super) struct RecordingSection<'a> {
    /// The documents withheld in full that the bundle's entries cite.
    pub(super) withheld: BTreeSet<Digest>,
    pub(super) leaves: Vec<RecordingLeaf<'a>>,
}

impl<'a> RecordingSection<'a> {
    pub(super) fn read(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        let n = r.count(MAX_WITHHELD_DOCUMENTS, 32, "bundle.withheld_documents")?;
        let mut withheld: BTreeSet<Digest> = BTreeSet::new();
        for _ in 0..n {
            let document: Digest = r.fixed("bundle.withheld_document")?;
            if withheld.last().is_some_and(|last| *last >= document) {
                return Err(r.error("bundle.withheld_documents", Reason::Unsorted));
            }
            withheld.insert(document);
        }
        Ok(Self {
            withheld,
            leaves: read_recording_leaves(r)?,
        })
    }
}

/// The recording leaves of a 1.6 bundle, strictly ascending by leaf index.
fn read_recording_leaves<'a>(r: &mut Reader<'a>) -> Result<Vec<RecordingLeaf<'a>>, DecodeError> {
    let n = r.count(
        MAX_RECORDING_LEAVES,
        8 + 4 + 4 + 4 + 4,
        "bundle.recording_leaves",
    )?;
    let mut out: Vec<RecordingLeaf<'a>> = Vec::with_capacity(n);
    for _ in 0..n {
        let leaf_index = r.u64("recording_leaf.leaf_index")?;
        if out.last().is_some_and(|prev| prev.leaf_index >= leaf_index) {
            return Err(r.error("bundle.recording_leaves", Reason::Unsorted));
        }
        out.push(RecordingLeaf {
            leaf_index,
            envelope: r.bytes(MAX_ENVELOPE_BYTES, "recording_leaf.envelope")?,
            path: read_path(r)?,
            proposal_len: usize::try_from(r.u32("recording_leaf.proposal_len")?)
                .unwrap_or(usize::MAX),
            record: r.bytes(MAX_RECORD_BYTES, "recording_leaf.record")?,
        });
    }
    Ok(out)
}

/// How many assertions and custody events a whole journal prefix holds.
#[derive(Clone, Copy)]
pub(super) struct PrefixRecords {
    assertions: usize,
    custody_events: usize,
}

impl PrefixRecords {
    pub(super) fn count(envelopes: &[LeafEnvelope]) -> Self {
        let count =
            |wanted: fn(&LeafEnvelope) -> bool| envelopes.iter().filter(|e| wanted(e)).count();
        Self {
            assertions: count(|e| {
                e.kind == KIND_ATTESTATION && e.class == u16::from(CLAIM_MANUAL_ASSERTION)
            }),
            custody_events: count(|e| {
                matches!(e.kind, KIND_IMPORT_RECEIPT | KIND_CUSTODY_TRANSFER)
            }),
        }
    }
}

/// One event of a document's custody chain.
struct CustodyLink {
    index: u32,
    prev_digest: Digest,
    digest: Digest,
    /// What a receipt says the document's bytes commit to.
    received: Option<Digest>,
    event: CustodyEventInput,
}

/// What the recording records say, before it is joined to the entries.
#[derive(Default)]
struct Records {
    ticks: Vec<ClockTickInput>,
    /// Each principal's newest registration: generation, leaf and kind.
    principals: BTreeMap<u128, (u32, u64, PrincipalKind)>,
    /// The reason codes of the assertions on each proposal, in leaf order.
    assertions: BTreeMap<Digest, Vec<u16>>,
    custody: BTreeMap<Digest, Vec<CustodyLink>>,
}

impl Records {
    /// Take the clock record or registration a control entry holds. `false`
    /// when it holds neither.
    fn take_control(
        &mut self,
        leaf_index: u64,
        envelope: &LeafEnvelope,
        source: &RecordingSource<'_>,
    ) -> Result<bool, String> {
        let Some(control) = source.control else {
            return Ok(false);
        };
        let malformed = |e: DecodeError| format!("leaf {leaf_index}: {e}");
        let mut r = Reader::new(control);
        match (r.u8("control.tag").map_err(malformed)?, envelope.class) {
            (CONTROL_TIME_TICK, CLASS_TIME_CONTROL) => {
                let observed_utc_ns = r.u64("control.observed_utc_ns").map_err(malformed)?;
                r.u8("control.source").map_err(malformed)?;
                if r.present("control.monotonic_ok").map_err(malformed)? {
                    self.ticks.push(ClockTickInput {
                        leaf_index,
                        commit_seq: envelope.commit_seq,
                        observed_utc_ns,
                    });
                }
                Ok(true)
            }
            (CONTROL_SCHEMA_CHANGE, CLASS_POLICY_CONTROL) => {
                if r.u16("control.kind").map_err(malformed)? != SCHEMA_CHANGE_PRINCIPAL {
                    return Ok(false);
                }
                let body = r
                    .bytes(MAX_RECORD_BYTES, "control.canonical_bytes")
                    .map_err(malformed)?;
                let registered = principal_metadata(envelope, body, source.origin)
                    .map_err(|e| format!("leaf {leaf_index}: {e}"))?;
                let kind = match registered.kind {
                    1 => PrincipalKind::Person,
                    2 => PrincipalKind::System,
                    _ => PrincipalKind::Agent,
                };
                let newest = self.principals.entry(registered.principal).or_insert((
                    registered.generation,
                    leaf_index,
                    kind,
                ));
                if (newest.0, newest.1) < (registered.generation, leaf_index) {
                    *newest = (registered.generation, leaf_index, kind);
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Take one recording leaf whose record rebuilt its envelope.
    fn take_leaf(
        &mut self,
        leaf: &RecordingLeaf<'_>,
        envelope: &LeafEnvelope,
    ) -> Result<(), String> {
        let index = leaf.leaf_index;
        let malformed = |e: DecodeError| format!("leaf {index}: {e}");
        let body = leaf.record.get(..leaf.proposal_len).unwrap_or_default();
        let taken = match envelope.kind {
            KIND_ENTRY => {
                let source = recording_source(body).map_err(malformed)?;
                self.take_control(index, envelope, &source)?
            }
            KIND_ATTESTATION if envelope.class == u16::from(CLAIM_MANUAL_ASSERTION) => {
                let (proposal, reason) = manual_assertion(body).map_err(malformed)?;
                self.assertions.entry(proposal).or_default().push(reason);
                true
            }
            KIND_IMPORT_RECEIPT | KIND_CUSTODY_TRANSFER => {
                let link = custody_link(index, envelope, body).map_err(malformed)?;
                self.custody
                    .entry(link.event.document_oid)
                    .or_default()
                    .push(link);
                true
            }
            _ => false,
        };
        if taken {
            Ok(())
        } else {
            Err(format!(
                "leaf {index} is neither a clock record, a principal registration, a manual assertion nor a custody event"
            ))
        }
    }

    /// Every document's chain starts at its receipt and has no gap. The
    /// leaves were taken in ascending order.
    fn check_custody(&self) -> Result<(), String> {
        for (document, links) in &self.custody {
            let mut before: Option<&CustodyLink> = None;
            for (link, place) in links.iter().zip(0u32..) {
                if link.index != place {
                    return Err(format!(
                        "the custody chain of document {} has event {} where event {place} belongs",
                        hex(document),
                        link.index
                    ));
                }
                if before.is_some_and(|before| before.digest != link.prev_digest) {
                    return Err(format!(
                        "custody event {place} of document {} does not follow the event before it",
                        hex(document)
                    ));
                }
                before = Some(link);
            }
        }
        Ok(())
    }
}

/// The proposal a `ManualAssertion` attestation is about, and its reason
/// code. [`check_record`] admitted the body: the claim has a proposal, and
/// only one, as its subject.
fn manual_assertion(body: &[u8]) -> Result<(Digest, u16), DecodeError> {
    let mut r = Reader::new(body);
    r.u16("attestation.version")?;
    r.fixed::<16>("attestation.book_id")?;
    r.u8("attestation.claim")?;
    let reason = r.u16("attestation.reason_code")?;
    skip_erasable(&mut r, "attestation.statement")?;
    r.count(1, 33, "attestation.subject_refs")?;
    r.u8("attestation.subject")?;
    Ok((r.fixed("attestation.subject")?, reason))
}

fn custody_link(
    leaf_index: u64,
    envelope: &LeafEnvelope,
    body: &[u8],
) -> Result<CustodyLink, DecodeError> {
    let mut r = Reader::new(body);
    r.u16("custody.version")?;
    let book: [u8; 16] = r.fixed("custody.book_id")?;
    let document_oid: Digest = r.fixed("custody.document_oid")?;
    let index = r.u32("custody.index")?;
    let prev_digest = r.fixed("custody.prev_digest")?;
    r.u8("custody.body")?;
    let (kind, detail, received) = if envelope.kind == KIND_IMPORT_RECEIPT {
        let source = match r.u8("intake.tag")? {
            1 => format!("uploaded by {:032x}", r.u128("intake.principal")?),
            2 => {
                let name = field(&mut r, "intake.name")?;
                format!(
                    "fetched by connector {name} {}",
                    field(&mut r, "intake.version")?
                )
            }
            3 => format!(
                "from e-mail message {}",
                field(&mut r, "intake.message_id")?
            ),
            4 => format!("scanned on {}", field(&mut r, "intake.device")?),
            t => return Err(r.error("intake.tag", Reason::BadTag(t))),
        };
        let received_by = r.u128("custody.received_by")?;
        (
            "ImportReceipt",
            format!("{source}, received by {received_by:032x}"),
            Some(r.fixed("custody.digest_at_receipt")?),
        )
    } else {
        let from = r.u128("custody.from")?;
        let to = r.u128("custody.to")?;
        (
            "CustodyTransfer",
            format!("from {from:032x} to {to:032x}"),
            None,
        )
    };
    let vid = framed(
        CUSTODY_VID_DOMAIN,
        &[&book, &document_oid, &index.to_le_bytes()],
    );
    let mut low = [0; 16];
    low.copy_from_slice(&vid[..16]);
    Ok(CustodyLink {
        index,
        prev_digest,
        digest: envelope.record_digest,
        received,
        event: CustodyEventInput {
            leaf_index,
            event_vid: u128::from_le_bytes(low),
            document_oid,
            commit_seq: envelope.commit_seq,
            kind,
            detail,
        },
    })
}

/// A text field of a record [`check_record`] admitted, so it is UTF-8.
fn field(r: &mut Reader<'_>, what: &'static str) -> Result<String, DecodeError> {
    Ok(String::from_utf8_lossy(r.bytes(MAX_RECORD_BYTES, what)?).into_owned())
}

/// The legacy system and claimed recording time of a migrated entry.
fn migration(origin: &[u8]) -> Result<Option<MigrationInput>, DecodeError> {
    let mut r = Reader::new(origin);
    if r.u8("origin.tag")? != ORIGIN_MIGRATION {
        return Ok(None);
    }
    r.u128("origin.run_ref")?;
    let source_system = field(&mut r, "origin.source_system")?;
    skip_erasable(&mut r, "origin.source_id")?;
    let claimed_recorded_at_ns = if r.present("origin.source_recorded_at")? {
        Some(r.i64("origin.source_recorded_at")?)
    } else {
        None
    };
    Ok(Some(MigrationInput {
        source_system,
        claimed_recorded_at_ns,
    }))
}

/// Judge the recording section, and return what it and the bundle's entries
/// say when it passes.
pub(super) fn recording_check(
    signed: Option<&SignedCheckpoint>,
    scoped: Option<&BTreeMap<u64, LeafEnvelope>>,
    prefix: Option<PrefixRecords>,
    entries: &[Item<'_>],
    record_passed: &BTreeMap<u64, bool>,
    section: &RecordingSection<'_>,
) -> (BundleCheck, Option<RecordingFacts>) {
    let judged = match (signed, scoped) {
        (None, _) => Err(Grade::Unrun(CHECKPOINT_UNRUN.to_string())),
        (Some(_), None) => Err(Grade::Unrun(SCOPE_UNRUN.to_string())),
        (Some(_), Some(_))
            if !entries
                .iter()
                .all(|item| record_passed.get(&item.leaf_index) == Some(&true)) =>
        {
            Err(Grade::Unrun(
                "not every entry's record verified".to_string(),
            ))
        }
        (Some(signed), Some(scoped)) => {
            read_facts(signed, scoped, entries, section).map_err(Grade::Fail)
        }
    };
    let mut subject = format!(
        "{} records beside the entries, that say when, by whom and from what the entries were recorded; the journal may hold more",
        section.leaves.len()
    );
    if !section.withheld.is_empty() {
        subject.push_str(&format!(
            "; {} cited documents are named as withheld in full, without their bytes and custody events",
            section.withheld.len()
        ));
    }
    let (grade, facts) = match judged {
        Ok(facts) => {
            let held: BTreeSet<&Digest> = facts
                .custody_events
                .iter()
                .map(|event| &event.document_oid)
                .collect();
            let without: BTreeSet<&Digest> = facts
                .entries
                .iter()
                .flat_map(|entry| &entry.cited_document_oids)
                .filter(|document| !held.contains(document))
                .filter(|document| !facts.withheld_documents.contains(*document))
                .collect();
            if !without.is_empty() {
                subject.push_str(&format!(
                    "; {} other cited documents have no custody event here",
                    without.len()
                ));
            }
            (Grade::Pass, Some(facts))
        }
        Err(grade) => (grade, None),
    };
    if let Some(prefix) = prefix {
        subject.push_str(&format!(
            "; the journal prefix holds {} manual assertions and {} custody events in all",
            prefix.assertions, prefix.custody_events
        ));
    }
    (
        check("recording_records", "inclusion", subject, grade),
        facts,
    )
}

/// Why the record of a leaf does not pass.
fn unreadable(leaf_index: u64) -> impl FnOnce(RecordError) -> String {
    move |e| format!("leaf {leaf_index}: {}", VerifyError::Record(e))
}

fn read_facts(
    signed: &SignedCheckpoint,
    scoped: &BTreeMap<u64, LeafEnvelope>,
    items: &[Item<'_>],
    section: &RecordingSection<'_>,
) -> Result<RecordingFacts, String> {
    let cp = &signed.checkpoint;
    let mut records = Records::default();

    // The bundle's own clock records and registrations, and its accounting
    // entries with their origins.
    let mut accounting = Vec::new();
    for item in items {
        let index = item.leaf_index;
        let envelope = scoped
            .get(&index)
            .ok_or_else(|| format!("leaf {index} has no authenticated envelope"))?;
        let proposal = item.record.get(..item.proposal_len).unwrap_or_default();
        let source = recording_source(proposal).map_err(|e| format!("leaf {index}: {e}"))?;
        if source.control.is_some() {
            records.take_control(index, envelope, &source)?;
        } else {
            accounting.push((item, envelope, proposal, source.origin));
        }
    }

    for leaf in &section.leaves {
        let index = leaf.leaf_index;
        if scoped.contains_key(&index) {
            return Err(format!("leaf {index} is an entry of the bundle"));
        }
        let envelope =
            LeafEnvelope::decode(leaf.envelope).map_err(|e| format!("leaf {index}: {e}"))?;
        within(&envelope, cp).map_err(|e| format!("leaf {index}: {e}"))?;
        if root_from_inclusion(index, cp.leaf_count, &leaf_hash(leaf.envelope), &leaf.path)
            != Some(cp.root)
        {
            return Err(format!(
                "leaf {index} is not included under the checkpoint's root"
            ));
        }
        check_record(&envelope, leaf.record, leaf.proposal_len).map_err(unreadable(index))?;
        records.take_leaf(leaf, &envelope)?;
    }
    records.check_custody()?;

    let mut facts = RecordingFacts::default();
    // The withheld documents no entry was found to cite yet.
    let mut uncited = section.withheld.clone();
    for (item, envelope, proposal, origin) in accounting {
        let index = item.leaf_index;
        let provenance =
            entry_closure_facts(item.record, item.proposal_len).map_err(unreadable(index))?;
        let (proposal_digest, _) =
            entry_approvals(item.record, item.proposal_len).map_err(unreadable(index))?;
        let included: BTreeSet<&Digest> = item
            .stubs
            .iter()
            .filter(|stub| stub.inline.is_some())
            .map(|stub| &stub.doc_commit)
            .collect();
        for (document, commit, _) in &provenance.evidence {
            if section.withheld.contains(document) {
                uncited.remove(document);
                let carried = if included.contains(commit) {
                    Some("its bytes")
                } else if records.custody.contains_key(document) {
                    Some("its custody events")
                } else {
                    None
                };
                if let Some(carried) = carried {
                    return Err(format!(
                        "the bundle names document {} as withheld in full and carries {carried}",
                        hex(document)
                    ));
                }
            }
            if let Some(received) = records
                .custody
                .get(document)
                .and_then(|links| links.first()?.received)
                && received != *commit
            {
                return Err(format!(
                    "leaf {index} cites document {} with another commitment than its import receipt",
                    hex(document)
                ));
            }
        }
        facts.entries.push(EntryFactInput {
            leaf_index: index,
            entry_vid: extract_entry_id(proposal, envelope).ok(),
            recorded_seq: envelope.commit_seq,
            effective_day: envelope.effective_day,
            principal_vid: provenance.principal_ref,
            session_vid: provenance.session_ref,
            assertion_reasons: records
                .assertions
                .get(&proposal_digest)
                .cloned()
                .unwrap_or_default(),
            migration: migration(origin).map_err(|e| format!("leaf {index}: {e}"))?,
            cited_document_oids: provenance
                .evidence
                .iter()
                .map(|(document, _, _)| *document)
                .collect(),
        });
    }
    if let Some(document) = uncited.first() {
        return Err(format!(
            "the bundle names document {} as withheld, and none of its accounting entries cites it",
            hex(document)
        ));
    }
    facts.withheld_documents.clone_from(&section.withheld);
    // Entries and leaves were read one after the other; both ascend.
    records.ticks.sort_by_key(|tick| tick.leaf_index);
    facts.clock_ticks = records.ticks;
    facts.principal_kinds = records
        .principals
        .into_iter()
        .map(|(principal, (_, _, kind))| (principal, kind))
        .collect();
    facts.custody_events = records
        .custody
        .into_values()
        .flatten()
        .map(|link| link.event)
        .collect();
    facts.custody_events.sort_by_key(|event| event.leaf_index);
    Ok(facts)
}
