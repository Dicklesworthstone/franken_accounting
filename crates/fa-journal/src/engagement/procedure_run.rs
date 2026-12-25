//! Procedure runs in an engagement's index (plan §11.12, bead fa-r8zg.42).
//!
//! A run that found nothing leaves no finding, so the engagement holds the
//! run itself: a File record whose one proof ref is the run's certificate,
//! which the book retains, with extension 49. The record repeats what the
//! certificate says about coverage. A run with nothing to test is no result,
//! and the documentation is not completed on it until a File record of the
//! same certificate gives a registered `untested_procedure` reason. That can
//! be the first record of the run or a later one.

use fa_model::entry::ENGAGEMENT_PROCEDURE_RUN_EXTENSION;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Entry, EntryClass, Reader, TypedRef, Writer, domain_digest, engagement_vid,
    entry_mirrors, entry_vid, report_certificate_vid,
};
use fa_registry::reason_codes::ReasonCodes;
use fgdb::{Database, WriteBatch, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use super::{
    EngagementRequest, EngagementState, Kind, admit, already_filed, check_engagement,
    conflict_with, decode, engagement_row, fcw, record_key, record_proposal, recorded_or_conflict,
    records_into, unknown, usage, witness_record,
};
use crate::evidence::hex;
use crate::genesis::BookContext;
use crate::policy::capability_witness;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads as _, edge_id, prop};

/// Canonical bytes of a filed run (extension 49): `u16 version ‖ [32]
/// certificate ‖ str procedure ‖ u16 procedure version ‖ u8 outcome`.
const PROCEDURE_RUN_VERSION: u16 = 1;
/// A procedure id's bound, in bytes.
const MAX_PROCEDURE_BYTES: usize = 128;
/// The reasons for resting on a run that had nothing to test.
pub(super) const REASON_SCOPE: &str = "untested_procedure";
const DOMAIN: &[u8] = b"fa:engagement-procedure-run:v1";
/// How many runs one refusal names.
const NAMED_RUNS: usize = 8;

/// Whether a run had anything to test, as its certificate states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcedureRunOutcome {
    /// The certificate was issued before runs stated their coverage. Nothing
    /// is inferred from it.
    NotRecorded,
    Tested,
    NotTested,
    PartlyTested,
}

impl ProcedureRunOutcome {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::NotRecorded => "not_recorded",
            Self::Tested => "tested",
            Self::NotTested => "not_tested",
            Self::PartlyTested => "partly_tested",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::NotRecorded => 0,
            Self::Tested => 1,
            Self::NotTested => 2,
            Self::PartlyTested => 3,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            0 => Self::NotRecorded,
            1 => Self::Tested,
            2 => Self::NotTested,
            3 => Self::PartlyTested,
            _ => return None,
        })
    }
}

/// A procedure run as its retained certificate states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngagementProcedureRun {
    /// The certificate's digest, under which the book retains it.
    pub certificate: [u8; 32],
    pub procedure: String,
    pub version: u16,
    pub outcome: ProcedureRunOutcome,
}

impl EngagementProcedureRun {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(41 + self.procedure.len());
        w.u16(PROCEDURE_RUN_VERSION)
            .fixed(&self.certificate)
            .str(&self.procedure)
            .u16(self.version)
            .u8(self.outcome.tag());
        Ok(w.finish()?)
    }

    /// Decode and validate a filed run; refuses an unknown version, a field
    /// out of its domain, and trailing bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(raw);
        if r.u16("procedure_run.version").map_err(decode)? != PROCEDURE_RUN_VERSION {
            return Err(KernelError::Corrupt(
                "unsupported engagement procedure run version".into(),
            ));
        }
        let certificate = r.fixed("procedure_run.certificate").map_err(decode)?;
        let procedure = r
            .str(MAX_PROCEDURE_BYTES, "procedure_run.procedure")
            .map_err(decode)?
            .to_string();
        let version = r.u16("procedure_run.procedure_version").map_err(decode)?;
        let tag = r.u8("procedure_run.outcome").map_err(decode)?;
        let outcome = ProcedureRunOutcome::from_tag(tag)
            .ok_or_else(|| KernelError::Corrupt(format!("procedure run outcome {tag}")))?;
        r.finish().map_err(decode)?;
        let run = Self {
            certificate,
            procedure,
            version,
            outcome,
        };
        run.check()
            .map_err(|why| KernelError::Corrupt(format!("engagement procedure run: {why}")))?;
        Ok(run)
    }

    fn check(&self) -> Result<(), String> {
        if self.procedure.is_empty() || self.procedure.len() > MAX_PROCEDURE_BYTES {
            return Err(format!("a procedure id is 1..={MAX_PROCEDURE_BYTES} bytes"));
        }
        if self.version == 0 {
            return Err("procedure versions start at 1".into());
        }
        Ok(())
    }
}

/// A procedure run in the engagement's index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureRunInIndex {
    pub run: EngagementProcedureRun,
    pub record: VId,
    pub filed_at: CommitSeq,
    pub filed_by: VId,
    pub added_after_completion: bool,
    /// Why the engagement rests on a run that had nothing to test.
    pub reason: Option<UntestedReason>,
}

/// A registered `untested_procedure` reason, and the File record that gives
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UntestedReason {
    pub code: u16,
    pub record: VId,
    pub recorded_at: CommitSeq,
    pub recorded_by: VId,
}

/// A recorded File of a procedure run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureRunFiled {
    pub engagement: VId,
    pub run: EngagementProcedureRun,
    /// The reason this record gives.
    pub reason_code: Option<u16>,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    /// Filed after the documentation completion (AS 1215.16).
    pub added_after_completion: bool,
    /// The same filing was already journaled: nothing written.
    pub already_recorded: bool,
}

/// Whether an engagement record files a procedure run.
pub(super) fn files_a_run(entry: &Entry) -> bool {
    entry
        .proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == ENGAGEMENT_PROCEDURE_RUN_EXTENSION)
}

/// The run an engagement record files and the reason code it gives (0 for
/// none); `None` when the record is of another kind.
fn filed_run(
    entry: &Entry,
    record: VId,
) -> Result<Option<(EngagementProcedureRun, u16)>, KernelError> {
    if !files_a_run(entry) {
        return Ok(None);
    }
    let disagrees = || {
        KernelError::Corrupt(format!(
            "File record {:032x} disagrees with the procedure run it files",
            record.0
        ))
    };
    let [(_, body)] = entry.proposal.extensions.as_slice() else {
        return Err(disagrees());
    };
    let run = EngagementProcedureRun::decode(body)?;
    let certificate = report_certificate_vid(entry.proposal.book_id, &run.certificate);
    match &entry.proposal.control {
        Some(ControlPayload::LifecycleTransition {
            proof_refs,
            reason_code,
            ..
        }) if proof_refs.as_slice() == [TypedRef::Vertex(certificate)]
            && (*reason_code == 0 || run.outcome == ProcedureRunOutcome::NotTested) =>
        {
            Ok(Some((run, *reason_code)))
        }
        _ => Err(disagrees()),
    }
}

/// Enter one engagement record in the index of procedure runs, if it files
/// one.
pub(super) fn enter(
    index: &mut Vec<ProcedureRunInIndex>,
    entry: &Entry,
    record: VId,
    recorded_at: CommitSeq,
    added_after_completion: bool,
) -> Result<(), KernelError> {
    let Some((run, code)) = filed_run(entry, record)? else {
        return Ok(());
    };
    let filed_by = entry.proposal.principal_ref;
    let reason = (code != 0).then_some(UntestedReason {
        code,
        record,
        recorded_at,
        recorded_by: filed_by,
    });
    match index
        .iter_mut()
        .find(|held| held.run.certificate == run.certificate)
    {
        None => index.push(ProcedureRunInIndex {
            run,
            record,
            filed_at: recorded_at,
            filed_by,
            added_after_completion,
            reason,
        }),
        Some(held) if held.run == run && held.reason.is_none() && reason.is_some() => {
            held.reason = reason;
        }
        Some(_) => {
            return Err(KernelError::Corrupt(format!(
                "File record {:032x} files a procedure run a second time",
                record.0
            )));
        }
    }
    Ok(())
}

/// Whether the engagement rests on this run without having tested anything
/// or said why.
pub(super) fn stands_unexplained(held: &ProcedureRunInIndex) -> bool {
    held.run.outcome == ProcedureRunOutcome::NotTested && held.reason.is_none()
}

/// The runs of `engagement` that stand unexplained at the head.
pub(super) fn unexplained<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    engagement: VId,
) -> Result<Vec<EngagementProcedureRun>, KernelError> {
    let mut index = Vec::new();
    for (record, entry, recorded_at, _, _) in records_into(db, engagement, db.frontier()?)? {
        enter(&mut index, &entry, record, recorded_at, false)?;
    }
    Ok(index
        .into_iter()
        .filter(stands_unexplained)
        .map(|held| held.run)
        .collect())
}

/// Completed documentation cannot rest on `runs`, which tested nothing and
/// give no reason.
pub(super) fn reason_missing(
    engagement: &str,
    runs: &[EngagementProcedureRun],
) -> Result<Refusal, KernelError> {
    let Some(first) = runs.first() else {
        return Err(KernelError::Corrupt(
            "a refusal over untested procedures names none".into(),
        ));
    };
    let mut named: Vec<String> = runs
        .iter()
        .take(NAMED_RUNS)
        .map(|run| format!("`{}` (C:{})", run.procedure, hex(&run.certificate)))
        .collect();
    if runs.len() > NAMED_RUNS {
        named.push(format!("{} more", runs.len() - NAMED_RUNS));
    }
    let names: Vec<String> = registered()?
        .rows
        .into_iter()
        .filter(|reason| reason.scope == REASON_SCOPE)
        .map(|reason| reason.name)
        .collect();
    Ok(Refusal::new(
        code::DOCUMENTATION_COMPLETION,
        exit::REFUSAL,
        format!(
            "engagement `{engagement}` holds procedure runs that had nothing to test, with no recorded reason: {}",
            named.join(", ")
        ),
        "plan §11.12 (a procedure with nothing to test is no result; documentation is completed on it only with a registered reason)",
        format!(
            "`fa engagement file {engagement} --certificate C:{} --reason <reason>` records why it stands, once for each run; the reasons are {}",
            hex(&first.certificate),
            names.join(", ")
        ),
    )
    .at("engagement", engagement)
    .or_field_change("reason", names))
}

fn registered() -> Result<ReasonCodes, KernelError> {
    ReasonCodes::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))
}

/// File `run` in `engagement`'s index (plan §11.12): one commit journaling a
/// File record whose one proof ref is the run's certificate, and its
/// `IN_CASE` edge to the engagement. The caller reads `run` from the
/// certificate; this transaction witnesses that the book retains it.
///
/// A certificate has one record without a reason and one with a reason, or
/// only the latter, whoever files them. Their identities derive from it, so
/// the same filing retried is the same record. `reason_code` belongs to a
/// run that had nothing to test, and after the documentation completion such
/// a run is filed only with one.
pub async fn file_procedure_run<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    engagement: &str,
    run: EngagementProcedureRun,
    reason_code: Option<u16>,
    req: EngagementRequest,
) -> Outcome<ProcedureRunFiled> {
    const FIX: &str = "fa engagement file <id> --certificate C:<oid> [--reason <reason>]";
    if let Err(why) = check_engagement(engagement).and_then(|()| run.check()) {
        return Ok(Err(usage(why, FIX)));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::File)? {
        return Ok(Err(r));
    }
    if let Some(given) = reason_code {
        if run.outcome != ProcedureRunOutcome::NotTested {
            return Ok(Err(usage(
                format!(
                    "a reason explains a run that had nothing to test; the coverage of `{}` is {}",
                    run.procedure,
                    run.outcome.name()
                ),
                "file this certificate without --reason",
            )));
        }
        let reasons = registered()?;
        if reasons.get(REASON_SCOPE, given).is_none() {
            return Ok(Err(usage(
                format!("reason {given} is not a registered {REASON_SCOPE} reason"),
                &format!("give one of: {}", reasons.listing(REASON_SCOPE)),
            )));
        }
    }
    let vid = engagement_vid(book.book_id, engagement);
    let certificate = report_certificate_vid(book.book_id, &run.certificate);
    let body = run.canonical_bytes()?;
    let reason = reason_code.unwrap_or(0);
    // As for a finding: the caller's key binds the content, and the stored
    // key derives from the subject.
    let spec_digest = domain_digest(
        DOMAIN,
        &[
            b"spec",
            &vid.0.to_le_bytes(),
            &body,
            &reason.to_le_bytes(),
            &req.idempotency_key,
        ],
    );
    let role: &[u8] = if reason == 0 { b"run" } else { b"reason" };
    let req = EngagementRequest {
        idempotency_key: domain_digest(DOMAIN, &[b"key", role, &run.certificate]).to_vec(),
        ..req
    };
    let subject = format!(
        "{} `{}` (C:{})",
        if reason == 0 {
            "the run of"
        } else {
            "a reason for the run of"
        },
        run.procedure,
        hex(&run.certificate)
    );
    let key = record_key(Kind::File, vid, &req.idempotency_key);
    let evid = entry_vid(book.book_id, &req.capability.holder().0.to_le_bytes(), &key);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let recorded =
        match witness_record(&mut txn, db, ctx, book, req.capability.holder(), &key, evid).await? {
            Ok(recorded) => recorded,
            Err(refused) => {
                txn.abort();
                return Ok(Err(refused));
            }
        };
    if engagement_row(&txn, db, vid)?.is_none() {
        txn.abort();
        return Ok(Err(unknown(engagement)));
    }
    let read_state = txn.vertex_scalar(db, vid, property::STATE)?;
    let Some(state) = EngagementState::from_scalar(read_state.as_ref()) else {
        txn.abort();
        return Err(KernelError::Corrupt(format!(
            "engagement {:032x} state mirror",
            vid.0
        )));
    };
    let record_in = |state: EngagementState| {
        record_proposal(
            book,
            Kind::File,
            state,
            vid,
            spec_digest,
            &req,
            vec![TypedRef::Vertex(certificate)],
            reason,
            Some((ENGAGEMENT_PROCEDURE_RUN_EXTENSION, body.clone())),
        )
    };
    let filed = |state: EngagementState, recorded_at: CommitSeq, already_recorded: bool| {
        ProcedureRunFiled {
            engagement: vid,
            run: run.clone(),
            reason_code,
            control_entry: evid,
            recorded_at,
            added_after_completion: state == EngagementState::DocumentationComplete,
            already_recorded,
        }
    };
    if let Some(stored) = recorded {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&stored, EntryClass::ENGAGEMENT_CONTROL) {
            return Ok(Err(conflict_with(&stored)));
        }
        let entry = crate::entry_storage::decode_at(db, &stored, db.frontier()?)?;
        let stored_state = match &entry.proposal.control {
            Some(ControlPayload::LifecycleTransition { from, .. }) => {
                EngagementState::from_tag(*from)
            }
            _ => None,
        };
        let Some(stored_state) = stored_state else {
            return Ok(Err(conflict_with(&stored)));
        };
        return Ok(already_filed(
            recorded_or_conflict(db, book, &stored, &record_in(stored_state))?,
            engagement,
            &subject,
            &stored,
        )
        .map(|recorded_at| filed(stored_state, recorded_at, true)));
    }
    let retained = txn.vertex(db, certificate)?.is_some_and(|row| {
        row.labels.contains(&label::CERTIFICATE)
            && matches!(
                prop(&row, property::FA_DIGEST),
                Some(CanonicalScalar::Bytes(digest)) if digest.as_slice() == run.certificate
            )
    });
    if !retained {
        txn.abort();
        return Ok(Err(usage(
            format!(
                "this book retains no certificate C:{}",
                hex(&run.certificate)
            ),
            "`fa procedure run <procedure> --certify` retains one and prints its oid",
        )));
    }
    for (record, entry, recorded_at, _, _) in records_into(db, vid, db.frontier()?)? {
        let Some((held, held_reason)) = filed_run(&entry, record)? else {
            continue;
        };
        if held.certificate == run.certificate && (reason == 0 || held_reason != 0) {
            txn.abort();
            return Ok(Err(usage(
                format!(
                    "{subject} is already in engagement `{engagement}`'s index (record {:032x}, at {})",
                    record.0, recorded_at.0
                ),
                "file each run once, and one reason for it; `fa engagement show <id> --json` lists the index",
            )));
        }
    }
    if state == EngagementState::DocumentationComplete
        && run.outcome == ProcedureRunOutcome::NotTested
        && reason == 0
    {
        txn.abort();
        return Ok(Err(reason_missing(engagement, std::slice::from_ref(&run))?));
    }
    let record = record_in(state);
    if record.validate().is_err() {
        txn.abort();
        return Ok(Err(usage(
            "the File record is not a valid EngagementControl entry",
            FIX,
        )));
    }
    let entry = record.clone().seal(Vec::new(), None)?;
    let mut batch = WriteBatch::new(relation::IN_CASE);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.add_edge(edge_id(relation::IN_CASE, evid, vid), evid, vid, vec![]);
    if let Err(e) = txn.write(db, batch) {
        txn.abort();
        return Err(e.into());
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(filed(state, seq, false))),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(fcw(&detail)))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(evid)? {
            Some(stored) => Ok(already_filed(
                recorded_or_conflict(db, book, &stored, &record)?,
                engagement,
                &subject,
                &stored,
            )
            .map(|recorded_at| filed(state, recorded_at, true))),
            None => Ok(Err(fcw("the procedure run was filed concurrently"))),
        },
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(outcome: ProcedureRunOutcome) -> EngagementProcedureRun {
        EngagementProcedureRun {
            certificate: [7; 32],
            procedure: "bank.kiting".into(),
            version: 2,
            outcome,
        }
    }

    #[test]
    fn a_filed_run_round_trips_and_refuses_bytes_outside_its_domain() {
        for outcome in [
            ProcedureRunOutcome::NotRecorded,
            ProcedureRunOutcome::Tested,
            ProcedureRunOutcome::NotTested,
            ProcedureRunOutcome::PartlyTested,
        ] {
            let run = run(outcome);
            let bytes = run.canonical_bytes().expect("encode");
            assert_eq!(EngagementProcedureRun::decode(&bytes).expect("decode"), run);
            for cut in 0..bytes.len() {
                assert!(
                    EngagementProcedureRun::decode(&bytes[..cut]).is_err(),
                    "{cut}"
                );
            }
        }
        let good = run(ProcedureRunOutcome::Tested)
            .canonical_bytes()
            .expect("encode");
        let last = good.len() - 1;
        for (what, position, value) in [
            ("an unknown outcome", last, 4),
            ("a procedure version of zero", last - 2, 0),
            ("an unknown format version", 0, 2),
        ] {
            let mut bytes = good.clone();
            bytes[position] = value;
            assert!(EngagementProcedureRun::decode(&bytes).is_err(), "{what}");
        }
        let mut longer = good;
        longer.push(0);
        assert!(EngagementProcedureRun::decode(&longer).is_err());
    }

    #[test]
    fn the_refusal_names_every_run_and_the_registered_reasons() {
        let refusal = reason_missing("FY26", &[run(ProcedureRunOutcome::NotTested)])
            .expect("registered reasons");
        assert_eq!(refusal.code, code::DOCUMENTATION_COMPLETION);
        assert!(refusal.message.contains("`bank.kiting` (C:0707"));
        assert!(
            refusal
                .fix
                .ends_with("NotApplicable, RecordsUnavailable, TestedOtherwise"),
            "{}",
            refusal.fix
        );
        assert!(reason_missing("FY26", &[]).is_err());
    }
}
