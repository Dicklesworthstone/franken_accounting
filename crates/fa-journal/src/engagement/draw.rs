//! Recorded audit samples (bead fa-r8zg.54). An `EngagementControl` Draw
//! record journals what a sample is drawn from, how, and a commitment to its
//! seed before any of its items can be known: the seed used comes from the
//! stated seed, the auditor's secret and the chain commitment at the record's
//! own sequence. Every draw stays on the record, so the evaluation of one
//! can count them all, including the ones whose items were never revealed.

use fa_model::symbols::{label, property, relation};
use fa_model::{Reader, TypedRef, Writer, domain_digest, engagement_vid, entry_mirrors, entry_vid};
use fa_money::{Amount, UnitId};
use fa_time::DateDay;
use fgdb::{Database, WriteBatch, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{
    EngagementRequest, EngagementState, Kind, admit, check_engagement, conflict_with, decode,
    engagement_row, fcw, record_key, record_proposal, recorded_or_conflict, records_into, unknown,
    usage, witness_record,
};
use crate::genesis::BookContext;
use crate::policy::capability_witness;
use crate::refusal::{KernelError, Outcome, Refusal};
use crate::rows::{AccountRow, ScalarReads, edge_id};

/// Canonical bytes of a draw (extension 50): `u16 version ‖ str engagement ‖
/// u128 account ‖ opt i32 as_of ‖ u64 population sequence ‖ [32] population
/// digest ‖ u8 method ‖ [32] seed commitment ‖ u32 confidence ‖ u32 max
/// tainting ‖ u32 unit ‖ i128 limit ‖ opt (i128 tolerable ‖ i128 expected)`.
pub const DRAW_VERSION: u16 = 1;
const DRAW_DOMAIN: &[u8] = b"fa:sample-draw:v1";
/// The largest error per unit of book value an auditor may state for a
/// population. Each step of it costs about as many items again.
pub const MAX_STATED_TAINTING: u32 = 1_000;
/// The confidence levels the evaluations have factors for, in basis points.
pub const DRAW_CONFIDENCES: [u32; 3] = [9_000, 9_500, 9_900];

/// How a recorded sample selects its items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrawMethod {
    /// Monetary-unit sampling at a fixed interval, evaluated once by the
    /// Stringer bound on the whole selection.
    Mus,
    /// Units of book value drawn one at a time with replacement and evaluated
    /// by betting: the auditor may stop or go on after any item.
    Sequential,
}

impl DrawMethod {
    #[must_use]
    pub fn tag(self) -> u8 {
        match self {
            Self::Mus => 1,
            Self::Sequential => 2,
        }
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Mus => "mus",
            Self::Sequential => "sequential",
        }
    }

    #[must_use]
    pub fn from_tag(tag: u8) -> Option<Self> {
        [Self::Mus, Self::Sequential]
            .into_iter()
            .find(|m| m.tag() == tag)
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Mus, Self::Sequential]
            .into_iter()
            .find(|m| m.name() == name)
    }
}

/// The sample one Draw record journals. It names the population (account,
/// as-of day, the sequence it was read at and its digest), the method and
/// its parameters, and a commitment to the seed; never the seed itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleDraw {
    pub engagement: String,
    pub account: VId,
    /// The day the population's open items are taken at; `None` for the
    /// open items at the population's sequence.
    pub as_of: Option<DateDay>,
    /// The sequence at which the population was read.
    pub population_seq: CommitSeq,
    pub population_digest: [u8; 32],
    pub method: DrawMethod,
    /// `H("fa:sample-seed-commit:v1", stated seed, secret)`.
    pub seed_commitment: [u8; 32],
    pub confidence_bps: u32,
    /// The largest error per unit of book value the auditor states for the
    /// population; 1 means no item is wrong by more than its book value.
    pub max_tainting: u32,
    /// MUS: the sampling interval used. Sequential: the tolerable
    /// misstatement the test tries to reject.
    pub limit: Amount,
    /// An MUS interval planned from a tolerable and an expected
    /// misstatement: both, in the limit's unit.
    pub planned: Option<(i128, i128)>,
}

impl SampleDraw {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::with_capacity(200 + self.engagement.len());
        w.u16(DRAW_VERSION)
            .str(&self.engagement)
            .u128(self.account.0)
            .opt(self.as_of.as_ref(), |w, day| {
                w.i32(day.0);
            })
            .u64(self.population_seq.0)
            .fixed(&self.population_digest)
            .u8(self.method.tag())
            .fixed(&self.seed_commitment)
            .u32(self.confidence_bps)
            .u32(self.max_tainting)
            .u32(self.limit.unit.0)
            .i128(self.limit.mantissa)
            .opt(self.planned.as_ref(), |w, (tolerable, expected)| {
                w.i128(*tolerable).i128(*expected);
            });
        Ok(w.finish()?)
    }

    /// Decode and check a draw; refuses an unknown version or method, a
    /// field out of its domain, and trailing bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(raw);
        if r.u16("draw.version").map_err(decode)? != DRAW_VERSION {
            return Err(KernelError::Corrupt(
                "unsupported sample draw version".into(),
            ));
        }
        let engagement = r
            .str(super::MAX_ENGAGEMENT_BYTES, "draw.engagement")
            .map_err(decode)?
            .to_string();
        let account = VId(r.u128("draw.account").map_err(decode)?);
        let as_of = r
            .opt("draw.as_of", |r| Ok(DateDay(r.i32("draw.as_of")?)))
            .map_err(decode)?;
        let population_seq = CommitSeq(r.u64("draw.population_seq").map_err(decode)?);
        let population_digest = r.fixed("draw.population_digest").map_err(decode)?;
        let tag = r.u8("draw.method").map_err(decode)?;
        let method = DrawMethod::from_tag(tag)
            .ok_or_else(|| KernelError::Corrupt(format!("sample draw method {tag}")))?;
        let seed_commitment = r.fixed("draw.seed_commitment").map_err(decode)?;
        let confidence_bps = r.u32("draw.confidence").map_err(decode)?;
        let max_tainting = r.u32("draw.max_tainting").map_err(decode)?;
        let unit = UnitId(r.u32("draw.unit").map_err(decode)?);
        let limit = Amount::new(unit, r.i128("draw.limit").map_err(decode)?);
        let planned = r
            .opt("draw.planned", |r| {
                Ok((r.i128("draw.tolerable")?, r.i128("draw.expected")?))
            })
            .map_err(decode)?;
        r.finish().map_err(decode)?;
        let draw = Self {
            engagement,
            account,
            as_of,
            population_seq,
            population_digest,
            method,
            seed_commitment,
            confidence_bps,
            max_tainting,
            limit,
            planned,
        };
        draw.check()
            .map_err(|why| KernelError::Corrupt(format!("sample draw: {why}")))?;
        Ok(draw)
    }

    /// The field domains a draw must satisfy, as one sentence.
    pub fn check(&self) -> Result<(), String> {
        check_engagement(&self.engagement)?;
        if self.population_seq.0 == 0 {
            return Err("a sample's population is read at a recorded sequence, from 1".into());
        }
        if !DRAW_CONFIDENCES.contains(&self.confidence_bps) {
            return Err("a sample's confidence is 90, 95 or 99 percent".into());
        }
        if !(1..=MAX_STATED_TAINTING).contains(&self.max_tainting) {
            return Err(format!(
                "the stated largest error per unit of book value is 1..={MAX_STATED_TAINTING}"
            ));
        }
        if self.limit.mantissa <= 0 {
            return Err(match self.method {
                DrawMethod::Mus => "an MUS sampling interval is positive".into(),
                DrawMethod::Sequential => {
                    "a sequential sample's tolerable misstatement is positive".into()
                }
            });
        }
        match (self.method, self.planned) {
            (DrawMethod::Sequential, Some(_)) => Err(
                "a sequential sample states its tolerable misstatement, not a planned interval"
                    .into(),
            ),
            (DrawMethod::Mus, Some((tolerable, expected)))
                if tolerable <= 0 || expected < 0 || expected >= tolerable =>
            {
                Err("a planned interval needs 0 <= expected < tolerable".into())
            }
            _ => Ok(()),
        }
    }

    pub fn digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(DRAW_DOMAIN, &[&self.canonical_bytes()?]))
    }
}

/// A draw as the journal states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawView {
    pub draw: SampleDraw,
    /// Its place among the engagement's draws, from 1, in journal order.
    pub number: u32,
    pub record: VId,
    pub recorded_at: CommitSeq,
    pub recorded_by: VId,
    /// The Draw record's own (control) date.
    pub recorded_on: DateDay,
    pub added_after_completion: bool,
}

/// A recorded Draw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawRecorded {
    pub engagement: VId,
    pub draw: SampleDraw,
    /// Its place among the engagement's draws, from 1, in journal order.
    pub number: u32,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub added_after_completion: bool,
    /// The same Draw was already journaled (FA-INV-09): nothing written.
    pub already_recorded: bool,
}

/// The draw a Draw record journals, checked against the record that carries
/// it: its engagement's, naming its account. `None` for any other record.
pub(super) fn draw_of(
    entry: &fa_model::Entry,
    engagement: &str,
    record: VId,
) -> Result<Option<SampleDraw>, KernelError> {
    let p = &entry.proposal;
    if !p
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::SAMPLE_DRAW_EXTENSION)
    {
        return Ok(None);
    }
    let ([(_, body)], Some(fa_model::ControlPayload::LifecycleTransition { proof_refs, .. })) =
        (p.extensions.as_slice(), &p.control)
    else {
        return Err(KernelError::Corrupt(format!(
            "Draw record {:032x} carries other extensions",
            record.0
        )));
    };
    let draw = SampleDraw::decode(body)?;
    if draw.engagement != engagement || proof_refs.as_slice() != [TypedRef::Vertex(draw.account)] {
        return Err(KernelError::Corrupt(format!(
            "Draw record {:032x} names another engagement or account than its sample",
            record.0
        )));
    }
    Ok(Some(draw))
}

/// The number of the draw `record` among `engagement`'s draws at `at`.
fn number_of<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    engagement: VId,
    name: &str,
    record: VId,
    at: CommitSeq,
) -> Result<u32, KernelError> {
    let mut number = 0u32;
    for (vid, entry, _, _, _) in records_into(db, engagement, at)? {
        if draw_of(&entry, name, vid)?.is_some() {
            number = number
                .checked_add(1)
                .ok_or_else(|| KernelError::Corrupt("draw count overflows".into()))?;
            if vid == record {
                return Ok(number);
            }
        }
    }
    Err(KernelError::Corrupt(format!(
        "Draw record {:032x} is not among engagement `{name}`'s draws",
        record.0
    )))
}

/// Journal `draw` in its engagement (bead fa-r8zg.54), under produce: one
/// commit with the Draw record and its `IN_CASE` edge. The engagement and
/// the sampled account must exist, the population must have been read at or
/// before the head, and the limit's unit must be one the account admits. A
/// draw after the documentation completion is marked as added after it.
/// Draws are never blocked: a second draw has good reasons, and it is
/// counted when any of them is evaluated.
pub async fn record_draw<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    draw: SampleDraw,
    req: EngagementRequest,
) -> Outcome<DrawRecorded> {
    const FIX: &str = "fa engagement draw <id> --account <code> --method mus|sequential --seed <u64> --secret <file> (--interval \"<amount> <UNIT>\" | --tolerable \"<amount> <UNIT>\" [--expected \"<amount> <UNIT>\"]) --confidence 90|95|99 [--max-tainting <n>]";
    if let Err(why) = draw.check() {
        return Ok(Err(usage(why, FIX)));
    }
    if let Err(r) = admit(db, book, &req.capability, Kind::Draw)? {
        return Ok(Err(r));
    }
    let vid = engagement_vid(book.book_id, &draw.engagement);
    let key = record_key(Kind::Draw, vid, &req.idempotency_key);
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
        return Ok(Err(unknown(&draw.engagement)));
    }
    let basis = txn.basis();
    let account = match txn.vertex(db, draw.account)? {
        Some(row) if row.labels.contains(&label::ACCOUNT) => AccountRow::decode(&row)?,
        _ => {
            txn.abort();
            return Ok(Err(Refusal::unknown_account(draw.account, basis)));
        }
    };
    if !crate::post::admits_unit(book, &account, draw.limit.unit) {
        txn.abort();
        return Ok(Err(usage(
            format!(
                "{} holds no {}, the unit of the sample's limit",
                account.shown(),
                book.unit_code(draw.limit.unit)
            ),
            "state the interval or the tolerable misstatement in a unit the account holds",
        )));
    }
    if draw.population_seq > basis {
        txn.abort();
        return Ok(Err(usage(
            format!(
                "the sample's population is read at sequence {}, after the head {}",
                draw.population_seq.0, basis.0
            ),
            "read the population at or before the head",
        )));
    }
    // A point read of the state: a completion that commits first makes this
    // a first-committer conflict, so the record says which side it is on.
    let read_state = txn.vertex_scalar(db, vid, property::STATE)?;
    let Some(state) = EngagementState::from_scalar(read_state.as_ref()) else {
        txn.abort();
        return Err(KernelError::Corrupt(format!(
            "engagement {:032x} state mirror",
            vid.0
        )));
    };
    let record_in = |state: EngagementState| -> Result<_, KernelError> {
        Ok(record_proposal(
            book,
            Kind::Draw,
            state,
            vid,
            draw.digest()?,
            &req,
            vec![TypedRef::Vertex(draw.account)],
            0,
            Some((
                fa_model::entry::SAMPLE_DRAW_EXTENSION,
                draw.canonical_bytes()?,
            )),
        ))
    };
    let recorded_view = |db: &Database<V>, recorded_at: CommitSeq, added: bool| {
        Ok::<_, KernelError>(DrawRecorded {
            engagement: vid,
            number: number_of(db, vid, &draw.engagement, evid, db.frontier()?)?,
            draw: draw.clone(),
            control_entry: evid,
            recorded_at,
            added_after_completion: added,
            already_recorded: true,
        })
    };
    if let Some(stored) = recorded {
        txn.abort();
        let stored_state = match crate::entry_storage::decode_at(db, &stored, db.frontier()?) {
            Ok(entry) => match &entry.proposal.control {
                Some(fa_model::ControlPayload::LifecycleTransition { from, .. }) => {
                    EngagementState::from_tag(*from)
                }
                _ => None,
            },
            Err(_) => None,
        };
        let Some(stored_state) = stored_state else {
            return Ok(Err(conflict_with(&stored)));
        };
        let record = record_in(stored_state)?;
        return match recorded_or_conflict(db, book, &stored, &record)? {
            Ok(recorded_at) => Ok(Ok(recorded_view(
                db,
                recorded_at,
                stored_state == EngagementState::DocumentationComplete,
            )?)),
            Err(refusal) => Ok(Err(refusal)),
        };
    }
    let record = record_in(state)?;
    if record.validate().is_err() {
        txn.abort();
        return Ok(Err(usage(
            "the Draw record is not a valid EngagementControl entry",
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
    let added_after_completion = state == EngagementState::DocumentationComplete;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => {
            let mut done = recorded_view(db, seq, added_after_completion)?;
            done.already_recorded = false;
            Ok(Ok(done))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(fcw(&detail)))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(evid)? {
            Some(stored) => match recorded_or_conflict(db, book, &stored, &record)? {
                Ok(recorded_at) => Ok(Ok(recorded_view(db, recorded_at, added_after_completion)?)),
                Err(refusal) => Ok(Err(refusal)),
            },
            None => Ok(Err(fcw("the draw was recorded concurrently"))),
        },
        Err(e) => Err(e.into()),
    }
}

/// The substrate's chain commitment at `at`: the Chronicle marker identity
/// of that commit, which a draw's seed depends on. A reopened book has
/// retired its delta window; only the commit at `at` is read back then
/// (`marker_at` reads the first batch after `at - 1`), not the whole history.
pub async fn chain_commitment_at<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    at: CommitSeq,
) -> Outcome<[u8; 32]> {
    if let Some(marker) = crate::rows::marker_at_if_retained(db, at)? {
        return Ok(Ok(marker.marker_oid.0));
    }
    let since = CommitSeq(at.0.saturating_sub(1));
    if let Err(error) = db.ensure_delta_window(&ctx.commit(), since).await {
        return Ok(Err(Refusal::new(
            crate::refusal::code::REPLAY_UNSUPPORTED,
            crate::refusal::exit::FOUNDATION,
            format!(
                "the commit at sequence {} that a draw's seed depends on is not readable: {error:?}",
                at.0
            ),
            "plan §11.12 (a recorded draw is re-derived from the commit that recorded it)",
            "restore the book's retained commit history, then retry",
        )));
    }
    match crate::rows::marker_at(db, at)? {
        Some(marker) => Ok(Ok(marker.marker_oid.0)),
        None => Err(KernelError::Corrupt(format!(
            "no commit marker at sequence {}",
            at.0
        ))),
    }
}
