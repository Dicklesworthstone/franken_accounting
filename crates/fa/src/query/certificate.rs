//! Query certificates (plan §15.5 and §13.6, bead fa-5c1). `fa query
//! --certify` retains a statement's exact result so that `fa replay`
//! reproduces it byte for byte (FA-INV-11).
//!
//! A certificate binds four things:
//! - the profile statement, as written;
//! - the substrate's `NativeResultCertificate` for each native read the
//!   profile compiled (one in v1, both per-row accounting stages in v2);
//! - a source `ReportCertificate`: the whole-book stock trial balance at the
//!   same sequence, which binds the chart, calendar, periods, units and
//!   journal prefix the read saw;
//! - the canonical result ([`QueryRows::canonical_bytes`]).
//!
//! Replay replays the source and compiles the statement again; the profile
//! must still emit exactly the certified native statements. In v2 it also
//! replays the source rows and folds historical open items or complete
//! lineage components to regenerate every named continuation parameter. The
//! complete parameter transcript must match its commitment before the second
//! native read is replayed. The recomputed result must equal the certified
//! bytes. A digest alone is never a replay.
//!
//! Producing one needs current whole-book read and produce authority, and
//! replaying one needs whole-book read. Neither writes; retention is the
//! certificate store's. Both versions bind a recorded sequence: a statement
//! selected by an instant is certified at the sequence it resolves to.

use asupersync::fs::Vfs;
use fa_journal::genesis::BookContext;
use fa_journal::rows::PeriodRow;
use fa_journal::{KernelError, Refusal, exit};
use fa_model::symbols::label;
use fa_model::{DecodeError, EncodeError, Id128, Reader, Writer, domain_digest};
use fa_policy::{Capability, Op};
use fa_query::{KnownAt, Native, Selection};
use fa_time::DateDay;
use fgdb::{Database, NativeResultCertificate};
use fgdb_gql::GqlParameters;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{
    ExecutedQuery, QUERY_OUTPUT_FORMAT, QueryRows, budget, code, execute, period_bounds, pipeline,
    profile_refusal, result_of,
};
use crate::{
    AsyncBook, BookError, Outcome, ReportCertificate, ReportSelection, TrialBalanceSelection,
};

pub const QUERY_CERTIFICATE_FORMAT: &[u8] = b"fa:query-certificate:v1";
pub const QUERY_CERTIFICATE_FORMAT_V2: &[u8] = b"fa:query-certificate:v2";
const DIGEST_DOMAIN: &[u8] = b"fa:query-certificate-digest:v1";
const DIGEST_DOMAIN_V2: &[u8] = b"fa:query-certificate-digest:v2";
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_NATIVE_BYTES: usize = 1024 * 1024;

/// A sealed query certificate. Decoding checks its framing, digest and
/// that the statement still compiles to the certified native read, NOT its
/// historical validity: only replay establishes that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryCertificate {
    source: ReportCertificate,
    statement: String,
    native: NativeResultCertificate,
    pipeline: Option<pipeline::Evidence>,
    output: Vec<u8>,
    digest: [u8; 32],
}

/// A query's result together with the certificate that replays it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedQuery {
    pub rows: QueryRows,
    pub certificate: QueryCertificate,
}

/// Whether the certified statement still answers the same at the head.
/// `Changed` carries the present result for inspection only; it is not a
/// new certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryCertificateStatus {
    Current {
        checked_at: CommitSeq,
    },
    Changed {
        checked_at: CommitSeq,
        current: Box<QueryRows>,
    },
}

fn invalid(why: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        why,
        "plan §15.5 / §13.6 (a query replays its native reads, derived inputs and exact result)",
        "recreate the certificate with fa query --certify on the original book; keep its source trial balance and every native read certificate",
    )
}

fn encoding(error: EncodeError) -> BookError {
    KernelError::Model(error.into()).into()
}

/// The native read `statement` compiles to, and its `FOR PERIOD` code, as a
/// certificate at `known_at` binds them.
fn compiled(statement: &str, known_at: CommitSeq) -> Result<(Native, Option<String>), Refusal> {
    let profiled = fa_query::rewrite(statement).map_err(|r| {
        invalid(format!(
            "the certified statement no longer compiles: {}",
            r.message
        ))
    })?;
    if profiled.branch.is_some() {
        return Err(invalid(
            "a query certificate binds trunk, not a scenario or draft materialization",
        ));
    }
    match profiled.known_at {
        KnownAt::Head => {}
        KnownAt::Seq(seq) if seq == known_at.0 => {}
        KnownAt::Seq(seq) => {
            return Err(invalid(format!(
                "the statement selects AS KNOWN AT {seq}, but the certificate is at {}",
                known_at.0
            )));
        }
        KnownAt::Instant(_) => {
            return Err(invalid(
                "a query certificate binds a recorded sequence, not an instant",
            ));
        }
        KnownAt::Reported(_) => {
            return Err(invalid(
                "a query certificate binds a recorded sequence, not a restatement view",
            ));
        }
    }
    match profiled.selection {
        Selection::Native(native) => Ok((native, profiled.period)),
        Selection::TrialBalance
        | Selection::ExplainBalance { .. }
        | Selection::Statement { .. }
        | Selection::OpenItems { .. } => Err(invalid(
            "a CALL is certified as the report it runs (fa tb, fa explain balance, fa statement or fa open-items --certify), not as a query",
        )),
        Selection::AccessLog { .. } => Err(invalid(
            "CALL fa.access_log is certified as an access-log report (fa access log --certify), not as a generic query",
        )),
        Selection::Procedure { .. } => Err(invalid(
            "a procedure CALL is recorded with fa finding record, not certified as a query",
        )),
    }
}

/// The last day of the book's calendar at `seq`: the whole-book stock
/// trial balance is taken as of it.
fn last_day<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    seq: CommitSeq,
) -> Result<Option<DateDay>, BookError> {
    let mut last = None;
    for row in fa_journal::op_witness::vertices_at(db, seq).map_err(KernelError::from)? {
        if !row.labels.contains(&label::PERIOD) {
            continue;
        }
        let period = PeriodRow::decode(&row)?;
        if period.calendar_id != book.calendar.id {
            continue;
        }
        // Periods are half-open: [start, end).
        let day = period
            .end
            .0
            .checked_sub(1)
            .map(DateDay)
            .ok_or_else(|| KernelError::Corrupt("period.period_end".into()))?;
        last = last.max(Some(day));
    }
    Ok(last)
}

fn output_tagged(output: &[u8]) -> bool {
    Reader::new(output)
        .bytes(64, "query output format")
        .is_ok_and(|tag| tag == QUERY_OUTPUT_FORMAT)
}

impl QueryCertificate {
    /// Ordinary reads retain their original v1 encoding. A two-stage
    /// accounting pipeline is v2; no v1 certificate is re-encoded as v2.
    #[must_use]
    pub fn format(&self) -> &'static [u8] {
        if self.pipeline.is_some() {
            QUERY_CERTIFICATE_FORMAT_V2
        } else {
            QUERY_CERTIFICATE_FORMAT
        }
    }

    fn digest_domain(&self) -> &'static [u8] {
        if self.pipeline.is_some() {
            DIGEST_DOMAIN_V2
        } else {
            DIGEST_DOMAIN
        }
    }

    #[must_use]
    pub fn source_certificate(&self) -> &ReportCertificate {
        &self.source
    }

    /// The profile statement, as written.
    #[must_use]
    pub fn statement(&self) -> &str {
        &self.statement
    }

    /// The final native read: the only read in v1, the continuation in v2.
    #[must_use]
    pub fn native(&self) -> &NativeResultCertificate {
        &self.native
    }

    /// The source native read of an accounting pipeline, absent for v1.
    #[must_use]
    pub fn pipeline_source(&self) -> Option<&NativeResultCertificate> {
        self.pipeline.as_ref().map(|evidence| &evidence.source)
    }

    /// Commitment to the complete named, typed continuation parameter
    /// transcript, regenerated from the historical journal on every replay.
    #[must_use]
    pub fn parameters_digest(&self) -> Option<&[u8; 32]> {
        self.pipeline
            .as_ref()
            .map(|evidence| &evidence.parameters_digest)
    }

    #[must_use]
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.source.known_at
    }

    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.source.book_id
    }

    /// The statement's `FOR PERIOD` code.
    pub fn period(&self) -> Result<Option<String>, Refusal> {
        compiled(&self.statement, self.known_at()).map(|(_, period)| period)
    }

    fn body_bytes(&self) -> Result<Vec<u8>, Refusal> {
        if self.output.len() > MAX_CERTIFICATE_BYTES || !output_tagged(&self.output) {
            return Err(invalid("unsupported or oversized query output"));
        }
        if self.source.branch_id != Id128::TRUNK
            || self.source.time_selection.is_some()
            || !matches!(
                &self.source.selection,
                ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(_))
            )
        {
            return Err(invalid(
                "a query needs a sequence-selected trunk stock trial-balance source",
            ));
        }
        let (native, _) = compiled(&self.statement, self.known_at())?;
        let source_native = match (pipeline::Procedure::of(&native), &self.pipeline) {
            (None, None) => &self.native,
            (Some(procedure), Some(evidence)) => {
                if self.native.statement != procedure.statement(self.known_at().0)
                    || self.native.plan.snapshot_seq != self.known_at()
                    || self.native.database_identity != evidence.source.database_identity
                    || self.native.snapshot_identity != evidence.source.snapshot_identity
                {
                    return Err(invalid(
                        "the pipeline continuation is not the compiled second stage at the source snapshot",
                    ));
                }
                &evidence.source
            }
            _ => {
                return Err(invalid(
                    "a pipeline needs exactly two native stages in a v2 query certificate; v1 holds exactly one ordinary read",
                ));
            }
        };
        // A period range's native read binds its days, which a replay checks
        // against the book's periods at the certified sequence.
        let compiles = if native.period_range() {
            native
                .bound_period_range(&source_native.statement, self.known_at().0)
                .is_some()
        } else {
            source_native.statement == native.statement(self.known_at().0)
        };
        if source_native.plan.snapshot_seq != self.known_at() || !compiles {
            return Err(invalid(
                "the native read is not the one the statement compiles to at the certified sequence",
            ));
        }
        let source = self
            .source
            .canonical_bytes()
            .map_err(|e| invalid(e.to_string()))?;
        // A ReportCertificate's public fields can be changed by an embedding
        // and its encoder is not validation: decode checks its closure.
        ReportCertificate::decode(&source)?;
        let native = self.native.canonical_bytes();
        if native.len() > MAX_NATIVE_BYTES {
            return Err(invalid("the native read certificate exceeds 1 MiB"));
        }
        let pipeline_source = self
            .pipeline
            .as_ref()
            .map(|evidence| evidence.source.canonical_bytes());
        if pipeline_source
            .as_ref()
            .is_some_and(|source| source.len() > MAX_NATIVE_BYTES)
        {
            return Err(invalid("the pipeline source certificate exceeds 1 MiB"));
        }
        let size = [
            4,
            self.format().len(),
            4,
            source.len(),
            4,
            self.statement.len(),
            pipeline_source
                .as_ref()
                .map_or(0, |source| 4 + source.len() + 32),
            4,
            native.len(),
            4,
            self.output.len(),
            32,
        ]
        .into_iter()
        .try_fold(0usize, |total, part| total.checked_add(part))
        .ok_or_else(|| invalid("query certificate length overflow"))?;
        if size > MAX_CERTIFICATE_BYTES {
            return Err(invalid("query certificate exceeds the 64 MiB format limit"));
        }
        let mut w = Writer::with_capacity(size);
        w.bytes(self.format()).bytes(&source).str(&self.statement);
        if let Some((source, evidence)) = pipeline_source.as_ref().zip(self.pipeline.as_ref()) {
            w.bytes(source).fixed(&evidence.parameters_digest);
        }
        w.bytes(&native).bytes(&self.output);
        w.finish().map_err(|e| invalid(e.to_string()))
    }

    fn seal(
        source: ReportCertificate,
        statement: String,
        native: NativeResultCertificate,
        pipeline: Option<pipeline::Evidence>,
        output: Vec<u8>,
    ) -> Result<Self, Refusal> {
        let mut value = Self {
            source,
            statement,
            native,
            pipeline,
            output,
            digest: [0; 32],
        };
        value.digest = domain_digest(value.digest_domain(), &[&value.body_bytes()?]);
        Ok(value)
    }

    /// Canonical, bounded portable bytes. This checks framing and content
    /// integrity; only replay checks the retained history and the result.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut body = self.body_bytes()?;
        if domain_digest(self.digest_domain(), &[&body]) != self.digest {
            return Err(invalid("query certificate content digest does not match"));
        }
        body.extend_from_slice(&self.digest);
        Ok(body)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_CERTIFICATE_BYTES {
            return Err(invalid("query certificate exceeds the 64 MiB format limit"));
        }
        let read = || -> Result<Self, Refusal> {
            let malformed =
                |error: DecodeError| invalid(format!("malformed query certificate: {error}"));
            let mut r = Reader::new(bytes);
            let format = r.bytes(64, "query certificate format").map_err(malformed)?;
            if format != QUERY_CERTIFICATE_FORMAT && format != QUERY_CERTIFICATE_FORMAT_V2 {
                return Err(invalid("unsupported query certificate format"));
            }
            let source = ReportCertificate::decode(
                r.bytes(MAX_CERTIFICATE_BYTES, "source certificate")
                    .map_err(malformed)?,
            )?;
            let statement = r
                .str(fa_query::MAX_STATEMENT_BYTES, "query statement")
                .map_err(malformed)?
                .to_string();
            let pipeline = if format == QUERY_CERTIFICATE_FORMAT_V2 {
                let source = NativeResultCertificate::decode(
                    r.bytes(MAX_NATIVE_BYTES, "pipeline source read certificate")
                        .map_err(malformed)?,
                )
                .map_err(|error| {
                    invalid(format!("malformed pipeline source certificate: {error}"))
                })?;
                let parameters_digest = r
                    .fixed("pipeline parameter commitment")
                    .map_err(malformed)?;
                Some(pipeline::Evidence {
                    source,
                    parameters_digest,
                })
            } else {
                None
            };
            let native = NativeResultCertificate::decode(
                r.bytes(MAX_NATIVE_BYTES, "native read certificate")
                    .map_err(malformed)?,
            )
            .map_err(|error| invalid(format!("malformed native read certificate: {error}")))?;
            let output = r
                .bytes(MAX_CERTIFICATE_BYTES, "query output")
                .map_err(malformed)?
                .to_vec();
            let digest = r.fixed("query certificate digest").map_err(malformed)?;
            r.finish().map_err(malformed)?;
            Ok(Self {
                source,
                statement,
                native,
                pipeline,
                output,
                digest,
            })
        };
        let value = read()?;
        // Besides the digest, refuse any alternate encoding.
        if value.canonical_bytes()?.as_slice() != bytes {
            return Err(invalid("noncanonical query certificate encoding"));
        }
        Ok(value)
    }
}

pub(super) fn authorize<V: Vfs + Clone, B: Vfs + Clone>(
    book: &AsyncBook<V, B>,
    cx: &PurposeContexts,
    principal: VId,
    capability: &Capability,
    observes: fa_policy::Observes,
    produce: bool,
) -> Outcome<()> {
    let mut reach = fa_policy::Reach::whole_book(true);
    reach.observes = observes;
    let admitted = fa_policy::admit_read(capability, principal, book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &reach, None))
        .and_then(|()| {
            if produce {
                fa_policy::require(capability, Op::Produce, "certifying a query")
            } else {
                Ok(())
            }
        });
    if let Err(denial) = admitted {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    book.query(cx, |db, context| {
        let head = db.frontier().map_err(KernelError::from)?;
        if let Err(denial) = fa_policy::current(capability, head) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        Ok(fa_journal::policy::capability_admitted(
            db, context, capability,
        )?)
    })
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Run `statement` and certify exactly the result it returned. The
    /// statement's own selector picks the sequence (the head when it names
    /// none); an instant is refused, naming the sequence to certify at. An
    /// explicit sequence may be within a known-at ceiling, but no other
    /// scoped graph predicate is inferred from the statement. Authority is
    /// still checked at the current head before either historical read.
    pub fn certify_query(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        statement: &str,
    ) -> Outcome<CertifiedQuery> {
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context().book_id) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        let profiled = match fa_query::rewrite(statement) {
            Ok(profiled) => profiled,
            Err(refusal) => return Ok(Err(profile_refusal(&refusal))),
        };
        if profiled.branch.is_some() {
            return Ok(Err(Refusal::new(
                code::QUERY_PROFILE,
                exit::REFUSAL,
                "a query certificate binds trunk, not a scenario or draft materialization",
                super::CITE,
                "run the branch query without --certify; certify the committed trunk query separately",
            )));
        }
        let Selection::Native(native) = profiled.selection else {
            return Ok(Err(Refusal::new(
                code::QUERY_PROFILE,
                exit::REFUSAL,
                "a CALL is certified as the report it runs",
                super::CITE,
                "fa query \"CALL fa.trial_balance FOR PERIOD '<code>'\" --certify, which is fa tb --certify (likewise fa explain balance, fa statement and fa open-items)",
            )));
        };
        let requested = match profiled.known_at {
            KnownAt::Head => None,
            KnownAt::Seq(seq) => Some(CommitSeq(seq)),
            KnownAt::Instant(_) => {
                return Ok(Err(Refusal::new(
                    code::QUERY_PROFILE,
                    exit::REFUSAL,
                    "a query certificate binds a recorded sequence; this one is selected by an instant",
                    super::CITE,
                    "run the statement once to read the sequence its instant resolves to, then certify it AS KNOWN AT <that sequence>",
                )));
            }
            KnownAt::Reported(_) => {
                return Ok(Err(Refusal::new(
                    code::QUERY_PROFILE,
                    exit::REFUSAL,
                    "a query certificate binds a recorded sequence; this one is selected by a restatement view",
                    super::CITE,
                    "run the statement once to read the sequence its period was reported at, then certify it AS KNOWN AT <that sequence>",
                )));
            }
        };
        // Compilation and selector validation are pure. Only after they
        // establish the complete read coordinate may current authority touch
        // the book and admit the historical source and native reads.
        let observes = requested.map_or(fa_policy::Observes::Head, fa_policy::Observes::At);
        if let Err(refusal) = authorize(self, cx, principal, capability, observes, true)? {
            return Ok(Err(refusal));
        }
        let (seq, day) = self.query(cx, |db, book| {
            let seq = fa_registers::resolve_known_at(db, requested)?;
            Ok((seq, last_day(db, book, seq)?))
        })?;
        let Some(day) = day else {
            return Ok(Err(invalid(format!(
                "the book holds no period at {}, so there is no trial balance to bind",
                seq.0
            ))));
        };
        let source =
            match self.certify_trial_balance(cx, TrialBalanceSelection::AsOf(day), Some(seq))? {
                Ok(source) => source.certificate,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let ExecutedQuery {
            rows,
            native: native_certificate,
            pipeline,
        } = match self.query(cx, |db, book| {
            execute(
                db,
                &cx.query(),
                book,
                &native,
                seq,
                profiled.period.as_deref(),
            )
        })? {
            Ok(executed) => executed,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if source.known_at != seq {
            return Ok(Err(invalid(
                "the source trial balance and the native read are at different sequences",
            )));
        }
        let output = rows.canonical_bytes().map_err(encoding)?;
        let certificate = match QueryCertificate::seal(
            source,
            statement.to_string(),
            native_certificate,
            pipeline,
            output,
        ) {
            Ok(certificate) => certificate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(CertifiedQuery { rows, certificate }))
    }

    /// Replay the source trial balance, then each native read against the
    /// retained snapshot, regenerating a pipeline's parameters from the
    /// historical journal. The recomputed result must equal the
    /// certified bytes. A later write never moves it; current authority
    /// cannot be taken from the certificate. A known-at ceiling may cover
    /// this supplied certificate's exact sequence. Looking up a retained
    /// generic artifact or comparing status is a separate current-head read.
    pub fn replay_query(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &QueryCertificate,
    ) -> Outcome<QueryRows> {
        if let Err(refusal) = authorize(
            self,
            cx,
            principal,
            capability,
            fa_policy::Observes::At(certificate.known_at()),
            false,
        )? {
            return Ok(Err(refusal));
        }
        if certificate.book_id() != self.context().book_id {
            return Ok(Err(invalid(
                "the query certificate belongs to another book",
            )));
        }
        if let Err(refusal) = certificate.canonical_bytes() {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self.replay_trial_balance(cx, &certificate.source)? {
            return Ok(Err(refusal));
        }
        let (native, period) = match compiled(&certificate.statement, certificate.known_at()) {
            Ok(compiled) => compiled,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let seq = certificate.known_at();
        let replayed = self.query(cx, |db, book| {
            // A period range replays bound with the days it spans at the
            // certified sequence, which its native read must carry.
            let mut native = native.clone();
            let source_native = certificate
                .pipeline_source()
                .unwrap_or(&certificate.native);
            if let Some(code) = period.as_deref() {
                match period_bounds(db, book, code, seq)? {
                    Err(refusal) => {
                        return Ok(Err(invalid(format!(
                            "the certified period does not replay: {}",
                            refusal.message
                        ))));
                    }
                    Ok((start, end)) if native.period_range() => {
                        if native.bound_period_range(&source_native.statement, seq.0)
                            != Some((start.0, end.0))
                        {
                            return Ok(Err(invalid(format!(
                                "the native read binds other days than the period range `{code}` spans at {}",
                                seq.0
                            ))));
                        }
                        native = native.bind_period_range(start.0, end.0);
                    }
                    Ok(_) => {}
                }
            }
            if let Some(evidence) = &certificate.pipeline {
                return Ok(pipeline::replay(
                    db,
                    &cx.query(),
                    book,
                    &native,
                    seq,
                    evidence,
                    &certificate.native,
                )?
                .map_err(|refusal| invalid(format!(
                    "the certified pipeline does not replay: {}",
                    refusal.message
                ))));
            }
            let result = match crate::certificate::replay_native(
                db,
                &cx.query(),
                &certificate.native,
                &GqlParameters::new(),
                book.symbols.clone(),
                budget(&native),
            )? {
                Ok(result) => result,
                Err(error) => {
                    return Ok(Err(invalid(format!(
                        "the native read does not replay: {error}"
                    ))));
                }
            };
            Ok(
                result_of(&native, book, seq, result, &certificate.native).map_err(|refusal| {
                    invalid(format!(
                        "the replayed rows do not fold: {}",
                        refusal.message
                    ))
                }),
            )
        })?;
        let rows = match replayed {
            Ok(rows) => rows,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let output = rows.canonical_bytes().map_err(encoding)?;
        if output != certificate.output {
            let first = output
                .iter()
                .zip(&certificate.output)
                .position(|(a, b)| a != b)
                .unwrap_or(output.len().min(certificate.output.len()));
            return Ok(Err(invalid(format!(
                "the replayed result differs from the certified output at canonical byte {first}"
            ))));
        }
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(rows))
    }

    /// Replay first, then run the same statement at the head and compare
    /// its columns and rows. Only the sequence (and so the native text and
    /// the substrate's digest) may differ for `Current`.
    pub fn query_certificate_status(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &QueryCertificate,
    ) -> Outcome<QueryCertificateStatus> {
        // Status compares with today's data, unlike replay. Reject a pinned
        // reader before replaying even the historical half of that comparison.
        if let Err(refusal) = authorize(
            self,
            cx,
            principal,
            capability,
            fa_policy::Observes::Head,
            false,
        )? {
            return Ok(Err(refusal));
        }
        let original = match self.replay_query(cx, principal, capability, certificate)? {
            Ok(rows) => rows,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let (native, period) = match compiled(&certificate.statement, certificate.known_at()) {
            Ok(compiled) => compiled,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let current = match self.query(cx, |db, book| {
            let head = db.frontier().map_err(KernelError::from)?;
            execute(db, &cx.query(), book, &native, head, period.as_deref())
        })? {
            Ok(executed) => executed.rows,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let checked_at = current.known_at;
        let unchanged = current.columns == original.columns && current.rows == original.rows;
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(if unchanged {
            QueryCertificateStatus::Current { checked_at }
        } else {
            QueryCertificateStatus::Changed {
                checked_at,
                current: Box::new(current),
            }
        }))
    }
}

#[cfg(test)]
mod pipeline_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_and_foreign_containers_are_refused() {
        for bytes in [vec![], vec![0], vec![255; 32]] {
            assert!(QueryCertificate::decode(&bytes).is_err());
        }
        let mut w = Writer::new();
        w.bytes(b"fa:summary-certificate:v1");
        let foreign = w.finish().expect("encodes");
        let refusal = QueryCertificate::decode(&foreign).expect_err("a foreign format");
        assert!(refusal.message.contains("unsupported"), "{refusal:?}");
        let mut w = Writer::new();
        w.bytes(QUERY_CERTIFICATE_FORMAT).u32(u32::MAX);
        assert!(QueryCertificate::decode(&w.finish().expect("encodes")).is_err());
    }

    #[test]
    fn the_statement_must_compile_to_the_certified_coordinate() {
        let at = CommitSeq(7);
        let text = "MATCH (a:Account) RETURN a.code";
        assert!(compiled(text, at).is_ok());
        assert!(compiled(&format!("{text} AS KNOWN AT 7"), at).is_ok());
        let other = compiled(&format!("{text} AS KNOWN AT 6"), at).expect_err("another sequence");
        assert!(other.message.contains("AS KNOWN AT 6"), "{other:?}");
        assert!(compiled(&format!("{text} AS KNOWN AT '2026-03-01T00:00:00Z'"), at).is_err());
        assert!(compiled("CALL fa.trial_balance", at).is_err());
        assert!(compiled("MATCH (l:Leg) RETURN SUM(l.amount)", at).is_err());
        assert_eq!(
            compiled(
                "MATCH (l:Leg) RETURN COUNT(*) AS legs FOR PERIOD 'FY2026-P03'",
                at
            )
            .expect("compiles")
            .1
            .as_deref(),
            Some("FY2026-P03")
        );
    }
}
