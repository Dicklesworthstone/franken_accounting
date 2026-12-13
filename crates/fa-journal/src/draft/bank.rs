//! A bank source is a non-monetary Plan. The manifest commits the parser,
//! ledger destination and ordered line identities. Only this draft owns the
//! sealed source. No Document, ImportRun, confirmation or cash leg is staged.

use super::*;
use crate::evidence::{doc_commit, document_oid};
use crate::import::{BankFormat, BankImportManifest};
use fa_model::Oid;
use fa_registry::evidence_policy::EvidencePolicy;

pub(super) const VERSION: u16 = 9;
/// V9 header plus the subject-free Erasable<String> framing, salt and tag.
pub const MAX_XML_BYTES: usize =
    fa_model::limits::MAX_EXTENSION_BYTES - (2 + 32 + 32 + 16 + 1 + 61 + 52);

struct Source {
    manifest: Oid,
    statement: Oid,
    instrument: VId,
    grade: u8,
    xml: Erasable<String>,
}

fn corrupt_source() -> KernelError {
    KernelError::Corrupt("draft bank source differs from its sealed identity".into())
}

fn policy() -> Result<(EvidencePolicy, u8), KernelError> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let kind = policy
        .kind_by_name("BankStatement")
        .ok_or_else(corrupt_source)?
        .tag;
    Ok((policy, kind))
}

impl Source {
    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(VERSION)
            .fixed(&self.manifest.0)
            .fixed(&self.statement.0)
            .u128(self.instrument.0)
            .u8(self.grade);
        self.xml.encode(&mut w);
        Ok(w.finish()?)
    }

    fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        if r.u16("bank.version").map_err(decode)? != VERSION {
            return Err(corrupt_source());
        }
        let source = Self {
            manifest: Oid(r.fixed("bank.manifest").map_err(decode)?),
            statement: Oid(r.fixed("bank.statement").map_err(decode)?),
            instrument: VId(r.u128("bank.instrument").map_err(decode)?),
            grade: r.u8("bank.grade").map_err(decode)?,
            xml: Erasable::decode(&mut r, MAX_XML_BYTES).map_err(decode)?,
        };
        r.finish().map_err(decode)?;
        if source.xml.subject_ref().is_some() || source.encode()? != bytes {
            return Err(corrupt_source());
        }
        Ok(source)
    }

    fn open(&self, book: &BookContext, kind: u8) -> Result<Vec<u8>, KernelError> {
        let bytes = self
            .xml
            .open(&book.seal_key, MAX_XML_BYTES)
            .map_err(|_| corrupt_source())?
            .into_bytes();
        if document_oid(book.book_id, &doc_commit(kind, &bytes)) != self.statement {
            return Err(corrupt_source());
        }
        Ok(bytes)
    }
}

pub(super) fn decode_record(bytes: &[u8]) -> Result<batch::DecodedPlanRecord, KernelError> {
    let source = Source::decode(bytes)?;
    Ok(batch::DecodedPlanRecord {
        kind: Kind::PlanBank,
        discriminator: source.manifest.0.to_vec(),
        members: Vec::new(),
        automatic_event: None,
        balance_source: None,
        fx_close_source: None,
    })
}

/// Admit the caller and open container before a host opens an input stream.
pub fn admit_input<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    name: &str,
) -> Outcome<DraftView> {
    if let Err(r) = crate::bank::admit_bank_match_history(db, book, capability, None)? {
        return Ok(Err(r));
    }
    let view = match owned_draft(db, ctx, book, capability, name)? {
        Ok(view) => view,
        Err(r) => return Ok(Err(r)),
    };
    if view.state != DraftState::Open {
        return Ok(Err(not_open(&view.body, view.state, Some(capability))));
    }
    if correction::is_correction(&view) {
        return Ok(Err(correction::dedicated()));
    }
    Ok(Ok(view))
}

fn retained<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    view: &DraftView,
    manifest: Oid,
    at: CommitSeq,
) -> Result<Option<(DraftSourceRecord, Source)>, KernelError> {
    let key = record_key(Kind::PlanBank, view.vid, &manifest.0);
    let vid = entry_vid(view.body.book_id, &view.body.owner.0.to_le_bytes(), &key);
    let Some(record) = view.bank_sources.iter().find(|r| r.entry_ref.vid == vid) else {
        return Ok(None);
    };
    let source = load_source(db, record, at)?;
    if source.manifest != manifest {
        return Err(corrupt_source());
    }
    Ok(Some((record.clone(), source)))
}

fn load_source<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    record: &DraftSourceRecord,
    at: CommitSeq,
) -> Result<Source, KernelError> {
    let vid = record.entry_ref.vid;
    let row = db.vertex_at(vid, at)?.ok_or_else(corrupt_source)?;
    let entry = crate::entry_storage::decode_at(db, &row, at)?;
    let [(fa_model::entry::DRAFT_INTENT_EXTENSION, bytes)] = entry.proposal.extensions.as_slice()
    else {
        return Err(corrupt_source());
    };
    if entry.entry_ref(vid) != record.entry_ref {
        return Err(corrupt_source());
    }
    Source::decode(bytes)
}

/// Require full disclosure before resolving even the ledger selector.
pub fn admit_disclosure(capability: &Capability) -> Outcome<()> {
    let (_, kind) = policy()?;
    if crate::redaction::contracts()?
        .for_kind(kind)
        .is_none_or(|contract| !capability.reveals_contract(contract.id))
    {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            "reading a sealed draft statement requires full bank source disclosure",
            "plan §9.6 (draft custody preserves the BankStatement redaction contract)",
            "use an authorized full-source reviewer or supply your own bytes for a separate preview",
        )));
    }
    Ok(Ok(()))
}

fn admitted_view<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &DraftRehearsalRequest,
) -> Outcome<DraftView> {
    if let Err(r) = admit_disclosure(capability)? {
        return Ok(Err(r));
    }
    if let Err(r) =
        crate::bank::admit_bank_match_history(db, book, capability, Some(request.known_at))?
    {
        return Ok(Err(r));
    }
    if let Err(r) = check_name(&request.name) {
        return Ok(Err(r));
    }
    Ok(rehearsal::capture_members(db, ctx, book, request)?.map(|(_, view)| view))
}

/// Recover an unambiguous selector from authenticated controls, without
/// decrypting any statement. Never choose by recency or consult Docket.
pub fn unique_source<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &DraftRehearsalRequest,
    instrument: Option<VId>,
) -> Outcome<(VId, Oid)> {
    let view = match admitted_view(db, ctx, book, capability, request)? {
        Ok(view) => view,
        Err(r) => return Ok(Err(r)),
    };
    // Keep only selectors, never the sealed payloads. Draft membership is
    // bounded by MAX_BATCH_ENTRIES and ordered by recording sequence.
    let mut matches = Vec::new();
    for record in &view.bank_sources {
        ctx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let source = load_source(db, record, request.known_at)?;
        if instrument.is_some_and(|vid| vid != source.instrument) {
            continue;
        }
        matches.push((source.instrument, source.manifest));
    }
    match matches.as_slice() {
        [] => {
            return Ok(Err(usage(
                "no sealed statement matches this open draft at the selected prefix",
                "check the draft, instrument and prefix, or seal a statement with bank import --draft and --instrument",
            )));
        }
        [only] => return Ok(Ok(*only)),
        _ => {}
    }

    // Explicit replay requires both selectors. Offer one field at a time
    // so a caller cannot pair one bank's code with another bank's receipt.
    let message = "more than one sealed statement matches this draft selection";
    let refusal = if instrument.is_some() {
        let pins = matches
            .into_iter()
            .map(|(_, oid)| format!("draft:{}", crate::evidence::hex(&oid.0)))
            .collect();
        usage(message, "use --import draft:<manifest_oid> with one of the values in --json refusal.fix.or_field_change.one_of")
            .or_field_change("import", pins)
    } else {
        let mut codes = std::collections::BTreeSet::new();
        let banks: std::collections::BTreeSet<_> = matches.iter().map(|(vid, _)| *vid).collect();
        for vid in banks {
            ctx.query()
                .checkpoint()
                .map_err(WriteTxnError::Interrupted)?;
            let row = db
                .vertex_at(vid, request.known_at)?
                .ok_or_else(corrupt_source)?;
            let code = crate::rows::text(&row, property::CODE, "instrument.code")?;
            if !row.labels.contains(&label::INSTRUMENT)
                || fa_model::instrument_vid(book.book_id, &code) != vid
            {
                return Err(corrupt_source());
            }
            codes.insert(code);
        }
        usage(message, "narrow by --instrument using --json refusal.fix.or_field_change.one_of, then select --import draft:<manifest_oid> if needed")
            .or_field_change("instrument", codes.into_iter().collect())
    };
    Ok(Err(refusal.at("known_at", request.known_at.0)))
}

/// Replay requires full BankStatement disclosure even for the original uploader.
/// Look up only the selected draft's authenticated membership at this prefix.
pub fn read<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: &DraftRehearsalRequest,
    instrument: VId,
    manifest: Oid,
) -> Outcome<(DraftSourceRecord, Vec<u8>)> {
    let view = match admitted_view(db, ctx, book, capability, request)? {
        Ok(view) => view,
        Err(r) => return Ok(Err(r)),
    };
    let Some((record, source)) = retained(db, &view, manifest, request.known_at)?
        .filter(|(_, source)| source.instrument == instrument)
    else {
        return Ok(Err(usage(
            "the selected open draft has no such statement for this instrument at this prefix",
            "use the draft, instrument and manifest from bank_draft_imported",
        )));
    };
    let (policy, kind) = policy()?;
    if !policy
        .grade_by_tag(source.grade)
        .is_some_and(|grade| matches!(grade.name.as_str(), "HumanUpload" | "AgentUpload"))
    {
        return Err(corrupt_source());
    }
    Ok(Ok((record, source.open(book, kind)?)))
}

/// A retry compares the submitted material, never two randomized seals.
pub async fn append<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: DraftRequest,
    name: &str,
    input: BankInput<'_>,
) -> Outcome<DraftRecorded> {
    let view = match admit_input(db, ctx, book, &req.capability, name)? {
        Ok(view) => view,
        Err(r) => return Ok(Err(r)),
    };
    if let Err(r) = verify_plan_history(db, ctx, book, &view).await? {
        return Ok(Err(r));
    }
    let BankInput {
        instrument,
        manifest,
        xml,
    } = input;
    let (policy, kind) = policy()?;
    let at = db.frontier()?;
    let inventory = crate::read_rea_at(db, book, at)?;
    let mut banks = inventory.instruments.values().filter(|bank| {
        bank.kind == fa_model::InstrumentKind::BankAccount
            && bank.mirrors_account == manifest.account
            && bank.unit == manifest.unit
    });
    if manifest.book_id != book.book_id
        || manifest.format != BankFormat::Camt053
        || manifest.predecessor.is_some()
        || manifest.csv_layout.is_some()
        || req.effective_date != manifest.statement_date
        || banks.next().map(|bank| bank.vid) != Some(instrument)
        || banks.next().is_some()
        || !xml.fits(MAX_XML_BYTES)
        || xml.subject_ref().is_some()
        || document_oid(book.book_id, &manifest.statement_commit) != manifest.statement_oid
        || BankImportManifest::decode(&manifest.canonical_bytes()?).map_err(decode)? != *manifest
    {
        return Ok(Err(usage(
            "invalid draft bank interpretation",
            "use a bounded CAMT.053 statement and one registered bank instrument",
        )));
    }
    let source = Source {
        instrument,
        manifest: manifest.document_oid()?,
        statement: manifest.statement_oid,
        grade: crate::upload::upload_grade(&policy, req.capability.sod_profile())?,
        xml,
    };
    let submitted = source.open(book, kind)?;
    if let Some((record, old)) = retained(db, &view, source.manifest, at)? {
        if old.instrument != instrument
            || old.grade != source.grade
            || old.open(book, kind)? != submitted
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Ok(Ok(DraftRecorded {
            draft: view.vid,
            control_entry: record.entry_ref.vid,
            recorded_at: record.recorded_at,
            already_recorded: true,
        }));
    }
    if view.bank_sources.len() + view.intents.len() >= fa_model::limits::MAX_BATCH_ENTRIES {
        return Ok(Err(usage(
            "the draft has reached its review bound",
            "open a separate draft",
        )));
    }
    let proposal = record_proposal(
        book,
        &view.body,
        Kind::PlanBank,
        view.body.owner,
        &source.manifest.0,
        &req,
        Vec::new(),
        vec![(fa_model::entry::DRAFT_INTENT_EXTENSION, source.encode()?)],
    )?;
    proposal.validate()?;
    let vid = record_vid(book, &proposal);
    match append_plan_record(db, ctx, book, &req.capability, &view, proposal, Some(at)).await {
        Err(KernelError::Txn(WriteTxnError::Write(fgdb::WriteError::VertexStorageAdmission {
            vid: failed,
            ..
        }))) if failed == vid => Ok(Err(usage(
            "the complete sealed statement exceeds native DraftControl storage",
            "use a supplied preview or a separate authorized import of the original file",
        ))),
        result => result,
    }
}

pub struct BankInput<'a> {
    pub instrument: VId,
    pub manifest: &'a BankImportManifest,
    pub xml: Erasable<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bank_plan_binds_a_sealed_source_without_posting_members() {
        let key = fa_model::SealKey([19; 32]);
        let text = "statement with private content".to_owned();
        let source = Source {
            manifest: Oid([11; 32]),
            statement: Oid([12; 32]),
            instrument: VId(17),
            grade: 4,
            xml: Erasable::seal(&text, None, &key, [3; 32], [9; 24]),
        };
        let bytes = source.encode().unwrap();
        assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
        let decoded = decode_plan_record(&bytes).unwrap();
        assert!(matches!(decoded.kind, Kind::PlanBank));
        assert!(decoded.members.is_empty());
        assert_eq!(decoded.discriminator, source.manifest.0);
        let reopened = Source::decode(&bytes).unwrap();
        assert_eq!(reopened.xml.open(&key, MAX_XML_BYTES).unwrap(), text);
        assert_eq!(reopened.statement, source.statement);
        assert_eq!(reopened.instrument, source.instrument);
        assert_eq!(reopened.grade, source.grade);
        for end in 0..bytes.len() {
            assert!(decode_plan_record(&bytes[..end]).is_err());
        }
        let mut changed = bytes.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            Source::decode(&changed)
                .unwrap()
                .xml
                .open(&key, MAX_XML_BYTES)
                .is_err()
        );
        changed.push(0);
        assert!(decode_plan_record(&changed).is_err());
        let full = Source {
            xml: Erasable::seal(&"a".repeat(MAX_XML_BYTES), None, &key, [4; 32], [8; 24]),
            ..source
        }
        .encode()
        .unwrap();
        assert_eq!(full.len(), fa_model::limits::MAX_EXTENSION_BYTES);
        assert!(decode_plan_record(&full).is_ok());
    }
}
