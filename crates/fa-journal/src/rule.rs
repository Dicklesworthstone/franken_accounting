//! Canon rule versions in the journal (plan §10.3, §10.6, bead fa-c34).
//!
//! `fa rule propose` journals a rule version: one immutable schema control
//! whose canonical body is the rule's source and the IR the kernel compiled
//! it to against the book's units, and, in the same transaction, the
//! `RuleVersion` vertex that carries that body. The vertex is addressed by
//! the IR's digest, so a version is its content: proposing the same IR
//! again writes nothing, and a reader that decodes a stored IR to another
//! digest has found corruption, never a different rule. Proposing needs
//! `rule_change`; it activates nothing, and no entry derives from a version
//! until an activation names it. New proposals reserve the same successful-
//! intent key as postings and batches, atomically with the source and IR.
//! Exact retries authenticate their original Entry and outcome claim; an
//! already retained IR under a fresh unused key remains a read-only lookup.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_canon::{
    AuthorityError, CanonError, CompiledRule, Derivation, EvalError, InputType, RuleAuthority,
};
use fa_model::limits::{MAX_DESCRIPTION_BYTES, MAX_IDEMPOTENCY_KEY_BYTES};
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload,
    EntryRef, Erasable, Id128, LegPayload, Oid, Reader, TypedRef, Writer, account_vid,
    dimension_kind, dimension_value_vid, domain_digest, entry_mirrors, entry_vid, rule_name_vid,
    rule_version_vid,
};
use fa_money::{RoundingLaw, UnitId, UnitKind};
use fa_policy::{Capability, Intent, Op, Party, Reach};
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::chart::{AccountEffectivity, schema_control_proposal};
use crate::dimension::DimensionValueSpec;
use crate::genesis::{BookContext, UnitPolicy};
use crate::object::{self, ObjectKind};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{
    AccountRow, ScalarReads, book_root, bytes, edge_id, scalar_bytes, scalar_text, text,
};

pub const SCHEMA_CHANGE_RULE_VERSION: u16 = 20;
const FORMAT: &[u8] = b"fa:rule-version:v1";
const MAX_IR_BYTES: usize = 4 * 1024 * 1024;
// Every admitted version also appears in its immutable SchemaChange control.
const MAX_RULE_VERSION_BYTES: usize = fa_model::limits::MAX_SCHEMA_CHANGE_BYTES;
const MAX_TEXT_BYTES: usize = 1024;
/// A name keeps the reason of each of its withdrawals in one stored row, and
/// the engine stores no row above 16 KiB.
const MAX_WITHDRAWAL_REASON_BYTES: usize = 256;

const CITE: &str = "plan §10.3 (Canon: a total, statically typed rule language whose units, laws and balance are checked before it runs)";
const EVAL_CITE: &str = "plan §10.3 (a rule that cannot be evaluated fails closed with a typed error instead of posting a guess)";

fn corrupt(message: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("rule version: {}", message.into()))
}

/// The refusal for a source the checker rejects, at the line and column it
/// names (FA-REF-196).
#[must_use]
pub fn rule_refusal(error: &CanonError) -> Refusal {
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        format!(
            "the rule is refused at line {}, column {}: {}",
            error.line, error.column, error.message
        ),
        CITE,
        "revise the rule at that line and column, then run fa rule check <file> again",
    )
    .at("rule", format!("{}:{}", error.line, error.column))
}

/// `error` in the book's unit codes and amounts: the rule engine knows a unit
/// only by its number.
fn evaluation_words(book: &BookContext, error: &EvalError) -> String {
    match error {
        EvalError::ResourceUnit {
            label,
            expected,
            found,
        } => format!(
            "resource `{label}` is in {}, and the rule reads it as {}",
            book.unit_code(*found),
            book.unit_code(*expected)
        ),
        EvalError::InputType {
            name,
            expected: InputType::Amount(unit),
        } => format!("input `{name}` is an amount in {}", book.unit_code(*unit)),
        EvalError::NegativeLeg { account, amount } => format!(
            "the leg on {account} evaluates to {}; a leg is never negative, so the rule must be revised for this event",
            book.shown(amount.unit, amount.mantissa)
        ),
        EvalError::Authority(AuthorityError::NonPositiveLeg {
            leg,
            account,
            amount,
        }) => format!(
            "leg {leg} on {account} is {}; the rule's authority admits only positive legs",
            book.shown(amount.unit, amount.mantissa)
        ),
        EvalError::Authority(AuthorityError::OutsideScope {
            leg,
            account,
            side,
            unit,
        }) => format!(
            "leg {leg} ({side:?} {account} in {}) has no authority grant in the rule for its exact account, side, unit and dimension set",
            book.unit_code(*unit)
        ),
        EvalError::Authority(AuthorityError::CeilingExceeded {
            account,
            requested,
            ceiling,
            ..
        }) => format!(
            "the rule's authority on {account} permits at most {}, but its legs there total {}; splitting them does not raise the ceiling",
            book.shown(ceiling.unit, ceiling.mantissa),
            book.shown(ceiling.unit, *requested)
        ),
        other => other.to_string(),
    }
}

/// The refusal for an evaluation that cannot be computed over an event
/// (FA-REF-196).
#[must_use]
pub fn evaluation_refusal(
    book: &BookContext,
    rule: &CompiledRule,
    event: &str,
    error: &EvalError,
) -> Refusal {
    let fix = match error {
        EvalError::WrongEventKind { rule, .. } => {
            format!("evaluate the rule over a {} event (fa event list)", rule.name())
        }
        EvalError::MissingResource { .. } | EvalError::AmbiguousResource { .. } => {
            "evaluate an event that carries each resource the rule reads exactly once (fa event show <code>), or revise the rule".to_string()
        }
        EvalError::ResourceUnit { .. } => {
            "read the resource in the unit the event records it in, or evaluate another event"
                .to_string()
        }
        EvalError::MissingInput { name } => format!("supply --input {name}=<value>"),
        EvalError::UndeclaredInput { name } => {
            format!("drop --input {name}, or declare it in the rule's inputs block")
        }
        EvalError::InputType { name, .. } => {
            format!("supply --input {name}=<value> in the declared type")
        }
        EvalError::ReversalNotAfter { .. } => {
            "supply a reversal date after the effective date, or revise the rule's reverses".to_string()
        }
        EvalError::Overflow { .. }
        | EvalError::StepRoundNegative { .. }
        | EvalError::NegativeLeg { .. }
        | EvalError::Encode(_) => {
            "revise the rule so every leg is a non-negative amount within range for this event"
                .to_string()
        }
        EvalError::Authority(_) => {
            "review the rule's declared authority and the event amounts; changing an authority grant creates a new rule version that requires activation under dual control"
                .to_string()
        }
    };
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        format!(
            "rule {} v{} cannot be evaluated over event {event}: {}",
            rule.name(),
            rule.version(),
            evaluation_words(book, error)
        ),
        EVAL_CITE,
        fix,
    )
    .at("event", event)
}

/// A rule version's canonical body: the source as proposed and the IR the
/// kernel compiled it to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleVersionSpec {
    pub source: String,
    pub ir: Vec<u8>,
}

impl RuleVersionSpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(FORMAT).str(&self.source).bytes(&self.ir);
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        if r.fixed::<{ FORMAT.len() }>("rule version format")
            .map_err(bad)?
            .as_slice()
            != FORMAT
        {
            return Err(corrupt("unknown rule version encoding"));
        }
        let source = r
            .str(fa_canon::MAX_SOURCE_BYTES, "rule source")
            .map_err(bad)?
            .to_string();
        let ir = r.bytes(MAX_IR_BYTES, "rule ir").map_err(bad)?.to_vec();
        r.finish().map_err(bad)?;
        Ok(Self { source, ir })
    }
}

/// A rule version as the book holds it: its body and the rule its IR
/// decodes to, whose digest is the version's address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleVersionRow {
    pub vid: VId,
    pub spec: RuleVersionSpec,
    pub rule: CompiledRule,
    pub created_at: CommitSeq,
}

impl RuleVersionRow {
    /// Decode a self-contained inline `RuleVersion` row; `None` for any other
    /// vertex. Native readers use `read_at` or `read_staged` to authenticate
    /// its storage and resolve transaction-local fragments as well. The IR is
    /// decoded through Canon's validation and balance proof against the
    /// book's units, and must address this very vertex.
    pub fn decode(row: &VertexRow, book: &BookContext) -> Result<Option<Self>, KernelError> {
        if !row.labels.contains(&label::RULE_VERSION) {
            return Ok(None);
        }
        Self::decode_payload(
            row,
            book,
            &bytes(row, property::FA_PAYLOAD, "rule version payload")?,
        )
    }

    fn decode_payload(
        row: &VertexRow,
        book: &BookContext,
        encoded: &[u8],
    ) -> Result<Option<Self>, KernelError> {
        let spec = RuleVersionSpec::decode(encoded)?;
        let rule = CompiledRule::decode(&spec.ir, &book.units)
            .map_err(|e| corrupt(format!("{:032x}: {e}", row.vid.0)))?;
        rule.check_source(&spec.source, &book.units)
            .map_err(|e| corrupt(format!("{:032x}: stored source: {e}", row.vid.0)))?;
        if rule_version_vid(book.book_id, &rule.ir_digest()) != row.vid {
            return Err(corrupt(format!(
                "{:032x}: its IR digests to another version",
                row.vid.0
            )));
        }
        if text(row, property::NAME, "rule version name")? != rule.name() {
            return Err(corrupt("the name mirror differs from the retained rule"));
        }
        Ok(Some(Self {
            vid: row.vid,
            spec,
            rule,
            created_at: row.created_at,
        }))
    }

    fn original<V: Vfs + Clone>(
        db: &Database<V>,
        row: &VertexRow,
        book: &BookContext,
        at: CommitSeq,
    ) -> Result<(), KernelError> {
        if row.labels.as_slice() != [label::RULE_VERSION]
            || row.props.len() != 3
            || row.created_at > at
            || row.retired_at.is_some_and(|retired| retired <= at)
            || bytes(row, property::BOOK_ID, "rule version book")? != book.book_id.0
        {
            return Err(corrupt("root identity, book or selected birth differs"));
        }
        let before = row
            .created_at
            .0
            .checked_sub(1)
            .map(CommitSeq)
            .ok_or_else(|| corrupt("root has no creating publication"))?;
        if db.vertex_at(row.vid, before)?.is_some()
            || db
                .vertex_at(row.vid, row.created_at)?
                .map(|birth| birth.seen_at(at))
                != Some(row.clone().seen_at(at))
        {
            return Err(corrupt("root differs from its immutable birth"));
        }
        Ok(())
    }

    /// Read one rule at an already admitted historical coordinate. Original
    /// inline bodies keep their bytes; chunked bodies authenticate every
    /// fragment's content, book and birth before recompilation.
    pub fn read_at<V: Vfs + Clone>(
        db: &Database<V>,
        row: &VertexRow,
        book: &BookContext,
        at: CommitSeq,
    ) -> Result<Option<Self>, KernelError> {
        if !row.labels.contains(&label::RULE_VERSION) {
            return Ok(None);
        }
        Self::original(db, row, book, at)?;
        let encoded = object::read_bounded(
            db,
            book.book_id,
            row,
            label::RULE_VERSION,
            ObjectKind::RuleVersion,
            at,
            MAX_RULE_VERSION_BYTES,
        )?;
        Self::decode_payload(row, book, &encoded)
    }

    /// Activation, chart changes and derived posting witness every fragment
    /// in the caller's transaction, so a concurrent mutation cannot change
    /// the version between its admission and publication.
    pub(crate) fn read_staged<V: Vfs + Clone>(
        txn: &fgdb::WriteTxn,
        db: &Database<V>,
        row: &VertexRow,
        book: &BookContext,
    ) -> Result<Option<Self>, KernelError> {
        if !row.labels.contains(&label::RULE_VERSION) {
            return Ok(None);
        }
        Self::original(db, row, book, txn.basis())?;
        let encoded = object::read_staged_bounded(
            txn,
            db,
            book.book_id,
            row,
            label::RULE_VERSION,
            ObjectKind::RuleVersion,
            MAX_RULE_VERSION_BYTES,
        )?;
        Self::decode_payload(row, book, &encoded)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleVersionRecorded {
    pub version: RuleVersionRow,
    /// The control entry this key recorded; `None` when another proposal
    /// had already recorded the same IR, so this one wrote nothing.
    pub control_entry: Option<VId>,
    /// True when nothing was written: an identical retry of the same key, or
    /// a version whose IR the book already holds.
    pub already_recorded: bool,
}

/// The sealed control `propose_rule_version` journals for `spec`: one
/// book-scoped SchemaControl with no legs, under the idempotency `key`.
pub fn rule_version_control(
    book: &BookContext,
    spec: &RuleVersionSpec,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
) -> Result<(EntryPayload, Entry), KernelError> {
    let proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_RULE_VERSION,
        spec.encode()?,
        principal,
        DateDay(0),
        key,
        description,
    );
    let entry = proposal.clone().seal(Vec::new(), None)?;
    Ok((proposal, entry))
}

/// Every rule version the book holds at `at`, by rule name then version
/// then address.
pub fn rule_versions_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<RuleVersionRow>, KernelError> {
    if at > db.frontier()? {
        return Err(corrupt("known-at is beyond the book head"));
    }
    let mut versions = Vec::new();
    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db.vertex_at(vid, at)? else {
            continue;
        };
        if let Some(version) = RuleVersionRow::read_at(db, &row, book, at)? {
            versions.push(version);
        }
    }
    versions.sort_by(|a, b| {
        (a.rule.name(), a.rule.version(), a.rule.ir_digest()).cmp(&(
            b.rule.name(),
            b.rule.version(),
            b.rule.ir_digest(),
        ))
    });
    Ok(versions)
}

/// The rule version addressed by `ir_digest` at `at`, if the book holds it.
pub fn rule_version_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    ir_digest: &[u8; 32],
    at: CommitSeq,
) -> Result<Option<RuleVersionRow>, KernelError> {
    if at > db.frontier()? {
        return Err(corrupt("known-at is beyond the book head"));
    }
    match db.vertex_at(rule_version_vid(book.book_id, ir_digest), at)? {
        Some(row) => RuleVersionRow::read_at(db, &row, book, at),
        None => Ok(None),
    }
}

/// Admit `capability` to propose an immutable rule version before anything
/// is observed: whole-book `rule_change` authority for the journaled
/// `SchemaControl`, current at the head. Activation has its own
/// `PolicyControl` admission in [`admit_rule_activation`].
pub fn admit_rule_change<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
) -> Result<Option<Refusal>, KernelError> {
    if let Err(d) = fa_policy::admit_within_class(
        capability,
        &Intent {
            principal,
            trunk: true,
            op: Op::RuleChange,
            book: book.book_id,
            legs: &[],
        },
        &Reach::whole_book(true),
        None,
        EntryClass::SCHEMA_CONTROL,
    ) {
        return Ok(Some(crate::policy::refusal(&d)));
    }
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Some(refusal));
    }
    Ok(None)
}

/// Journal a rule version under current whole-book `rule_change` authority
/// (plan §10.6). The kernel compiles `source` against the book's units
/// itself, so a stored IR is always the compiler's output for its source;
/// a source the compiler refuses is FA-REF-196. A retry of the same key,
/// or a source whose IR the book already holds, writes nothing.
#[allow(clippy::too_many_arguments)]
pub async fn propose_rule_version<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    source: &str,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<RuleVersionRecorded> {
    if let Some(refusal) = admit_rule_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    let rule = match fa_canon::compile(source, &book.units) {
        Ok(rule) => rule,
        Err(error) => return Ok(Err(rule_refusal(&error))),
    };
    let spec = RuleVersionSpec {
        source: source.to_string(),
        ir: rule.ir().to_vec(),
    };
    let (proposal, entry) = rule_version_control(book, &spec, principal, key, description)?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let version_vid = rule_version_vid(book.book_id, &rule.ir_digest());
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    let recorded = match crate::outcome::witness_control_record(
        &mut txn,
        db,
        ctx,
        book,
        principal,
        key,
        evid,
        proposal.class,
    )
    .await?
    {
        Ok(recorded) => recorded,
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    };
    if let Some(row) = recorded {
        let version_row = txn.vertex(db, version_vid)?;
        txn.abort();
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records different content",
                "FA-INV-09",
                "retry the original rule version or use a new key",
            )));
        }
        if stored.proposal_digest != entry.proposal_digest {
            match (
                stored.proposal.semantic_digest(&book.seal_key),
                proposal.semantic_digest(&book.seal_key),
            ) {
                (Ok(a), Ok(b)) if a == b => {}
                (Ok(_), Ok(_)) => {
                    return Ok(Err(Refusal::new(
                        code::IDEMPOTENCY_CONFLICT,
                        exit::CONFLICT,
                        "this idempotency key already records different content",
                        "FA-INV-09",
                        "retry the original rule version or use a new key",
                    )));
                }
                (Err(fa_model::EntryError::Sealed(_)), _)
                | (_, Err(fa_model::EntryError::Sealed(_))) => {
                    return Ok(Err(Refusal::new(
                        code::EQUIVALENCE_UNVERIFIABLE,
                        exit::CONFLICT,
                        "the recorded rule version has erased fields; equivalence with a re-sealed retry cannot be verified",
                        "plan §4.9 (erased fields are never claimed equal)",
                        "replay the byte-identical proposal or use a new key",
                    )));
                }
                (Err(e), _) | (_, Err(e)) => return Err(e.into()),
            }
        }
        let Some(row) = version_row else {
            return Err(corrupt(
                "a recorded proposal's rule version vertex is missing",
            ));
        };
        let Some(version) = RuleVersionRow::read_at(db, &row, book, db.frontier()?)? else {
            return Err(corrupt(
                "a recorded proposal names a vertex that is not a rule version",
            ));
        };
        return Ok(Ok(RuleVersionRecorded {
            version,
            control_entry: Some(evid),
            already_recorded: true,
        }));
    }
    if let Some(row) = txn.vertex(db, version_vid)? {
        txn.abort();
        let Some(version) = RuleVersionRow::read_at(db, &row, book, db.frontier()?)? else {
            return Err(corrupt("a rule version address names another vertex"));
        };
        return Ok(Ok(RuleVersionRecorded {
            version,
            control_entry: None,
            already_recorded: true,
        }));
    }
    let root = book_root();
    let encoded = spec.encode()?;
    let mut props = vec![
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (property::NAME, scalar_text("name", rule.name())?),
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "rule_version._fa_payload",
                object::payload(ObjectKind::RuleVersion, &encoded)?,
            )?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_book, &entry, evid)?;
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    in_book.create_vertex(version_vid, vec![label::RULE_VERSION], props);
    object::stage(
        &ctx.query(),
        &mut in_book,
        book.book_id,
        version_vid,
        label::RULE_VERSION,
        ObjectKind::RuleVersion,
        &encoded,
    )?;
    in_book.add_edge(
        edge_id(relation::IN_BOOK, version_vid, root),
        version_vid,
        root,
        vec![],
    );
    if let Err(error) = txn.write_ordered(db, vec![in_book]) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(RuleVersionRecorded {
            version: RuleVersionRow {
                vid: version_vid,
                spec,
                rule,
                created_at: recorded_at,
            },
            control_entry: Some(evid),
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a rule version witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a concurrent proposal of the same rule version collided on its address",
            "FA-INV-09",
            "fa rule list shows the recorded version; retry its original key",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Decode a rule version's control body, as chart replay does to skip it.
pub(crate) fn validate_control(canonical_bytes: &[u8]) -> Result<(), KernelError> {
    RuleVersionSpec::decode(canonical_bytes).map(|_| ())
}

// ---- Activation (plan §10.3, §10.6; Appendix C PolicyControl) ----------

/// The plan file of a rule activation: `"fa:rule-activate" ‖ u16 version ‖
/// [32] ir_digest ‖ str name ‖ u128 principal ‖ i32 effective_from ‖ bytes
/// key ‖ erasable description` (v1), or with an optional inclusive
/// `effective_until` end date appended (v2, bead fa-r8zg.37), or with an
/// optional end date and the encoded bindings the activation displaces
/// appended (v3, bead fa-w0nf).
pub const RULE_ACTIVATION_PLAN_DOMAIN: &[u8; 16] = b"fa:rule-activate";
/// The plan file of a rule withdrawal; its v2 appends the encoded bindings
/// the withdrawal displaces (bead fa-w0nf).
pub const RULE_WITHDRAWAL_PLAN_DOMAIN: &[u8; 16] = b"fa:rule-withdraw";
const ACTIVATION_PLAN_VERSION: u16 = 1;
const ACTIVATION_PLAN_VERSION_V2: u16 = 2;
const ACTIVATION_PLAN_VERSION_V3: u16 = 3;
const WITHDRAWAL_PLAN_VERSION: u16 = 1;
const WITHDRAWAL_PLAN_VERSION_V2: u16 = 2;
const ACTIVATION_KEY_DOMAIN: &[u8] = b"fa:rule-activation-key:v1";
const ACTIVATION_RANGE_DIGEST_DOMAIN: &[u8] = b"fa:rule-activation-range:v2";
const ACTIVATION_DISPLACING_DOMAIN: &[u8] = b"fa:rule-activation-displacing:v1";
const WITHDRAWAL_KEY_DOMAIN: &[u8] = b"fa:rule-withdrawal-key:v1";
const WITHDRAWAL_BODY_DOMAIN: &[u8] = b"fa:rule-withdrawal-body:v1";
const WITHDRAWAL_DISPLACING_DOMAIN: &[u8] = b"fa:rule-withdrawal-displacing:v1";
const BINDING_DIGEST_DOMAIN: &[u8] = b"fa:rule-binding-digest:v1";
const BINDINGS_DIGEST_DOMAIN: &[u8] = b"fa:rule-bindings-digest:v1";
const BINDINGS_FORMAT: &[u8] = b"fa:rule-bindings:v1";
const BINDINGS_FORMAT_V2: &[u8] = b"fa:rule-bindings:v2";
const MAX_BINDINGS: usize = 4096;
/// A plan carries at most the timeline a name can have, which is one stored
/// row, and the engine stores no row above 16 KiB.
const MAX_DISPLACED_BYTES: usize = 16 * 1024;
/// The `LifecycleTransition` state an activation journals on its version.
pub(crate) const ACTIVATED: u8 = 1;
/// The `LifecycleTransition` state a withdrawal journals on the version it
/// takes out of force.
pub(crate) const WITHDRAWN: u8 = 2;

/// One chronological entry on a rule name's binding timeline: either an
/// activation of `ir_digest` from `effective_from` (optionally through
/// `effective_until`, inclusive), or an explicit withdrawal from
/// `effective_from` (`withdrawn == true`, `ir_digest == [0; 32]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleBinding {
    pub effective_from: DateDay,
    pub effective_until: Option<DateDay>,
    pub ir_digest: [u8; 32],
    pub withdrawn: bool,
    pub withdrawal_reason: Option<String>,
}

/// A rule name's bindings, strictly ascending by date: on any date the
/// version in force is the last binding effective on or before it, provided
/// that binding is neither a withdrawal nor expired past its inclusive
/// `effective_until`. Before the first binding there is none. The `RuleName`
/// vertex carries them, a projection of the name's activation and withdrawal
/// controls in recorded order: a change displaces every binding that would
/// begin on or after its own date (bead fa-w0nf), so on any date the change
/// recorded last among those effective by then decides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleBindings(pub Vec<RuleBinding>);

impl RuleBindings {
    /// The bindings that begin before `day`, and those a change from `day`
    /// displaces.
    fn split_at_day(&self, day: DateDay) -> (&[RuleBinding], &[RuleBinding]) {
        self.0.split_at(
            self.0
                .partition_point(|binding| binding.effective_from < day),
        )
    }

    /// The bindings a change from `day` displaces: every one that would begin
    /// on or after it.
    #[must_use]
    pub fn displaced_from(&self, day: DateDay) -> &[RuleBinding] {
        self.split_at_day(day).1
    }

    /// The timeline once `change` is recorded.
    fn changed_by(&self, change: RuleBinding) -> Self {
        let mut bindings = self.split_at_day(change.effective_from).0.to_vec();
        bindings.push(change);
        Self(bindings)
    }

    /// The version in force on `day`, if any.
    #[must_use]
    pub fn in_force(&self, day: DateDay) -> Option<[u8; 32]> {
        self.activation_covering(day)
            .map(|binding| binding.ir_digest)
    }

    /// The activation that puts a version in force on `day`, if any.
    fn activation_covering(&self, day: DateDay) -> Option<&RuleBinding> {
        self.0
            .iter()
            .rev()
            .find(|binding| binding.effective_from <= day)
            .filter(|binding| {
                !binding.withdrawn && binding.effective_until.is_none_or(|until| day <= until)
            })
    }

    /// Why an activated name has no version in force on `day`: the version
    /// that left force before it, and how ("withdrawn from <date> (reason:
    /// <text>)" or "ended on <date>"). `None` when a version is in force on
    /// `day`, or none was activated by then.
    #[must_use]
    pub fn lapsed(&self, day: DateDay) -> Option<([u8; 32], String)> {
        let started = self.0.get(
            ..self
                .0
                .partition_point(|binding| binding.effective_from <= day),
        )?;
        let at = started.iter().rposition(|binding| !binding.withdrawn)?;
        let left = started.get(at)?;
        // Only the first withdrawal after it took it out of force; another one
        // found the name out of force already, and so did one after its end.
        let withdrawal = started.get(at.saturating_add(1));
        if let Some(until) = left.effective_until
            && day > until
            && withdrawal.is_none_or(|withdrawal| withdrawal.effective_from > until)
        {
            return Some((left.ir_digest, format!("ended on {}", until.render())));
        }
        let withdrawal = withdrawal?;
        let reason = withdrawal
            .withdrawal_reason
            .as_deref()
            .unwrap_or("unspecified");
        Some((
            left.ir_digest,
            format!(
                "withdrawn from {} (reason: {reason})",
                withdrawal.effective_from.render()
            ),
        ))
    }

    /// Every non-withdrawn activation binding that remains in force on at
    /// least one date `>= day` (respecting both superseding activations /
    /// withdrawals and inclusive `effective_until` end dates).
    #[must_use]
    pub fn active_on_or_after(&self, day: DateDay) -> Vec<&RuleBinding> {
        let mut live = Vec::new();
        for (i, binding) in self.0.iter().enumerate() {
            if binding.withdrawn {
                continue;
            }
            if self
                .0
                .get(i + 1)
                .is_some_and(|next| next.effective_from <= day)
            {
                continue;
            }
            if binding.effective_until.is_some_and(|until| until < day) {
                continue;
            }
            live.push(binding);
        }
        live
    }

    fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let needs_v2 = self
            .0
            .iter()
            .any(|b| b.effective_until.is_some() || b.withdrawn || b.withdrawal_reason.is_some());
        let mut w = Writer::new();
        if !needs_v2 {
            w.fixed(BINDINGS_FORMAT).list(&self.0, |w, binding| {
                w.i32(binding.effective_from.0).fixed(&binding.ir_digest);
            });
        } else {
            w.fixed(BINDINGS_FORMAT_V2).list(&self.0, |w, binding| {
                w.i32(binding.effective_from.0)
                    .u8(u8::from(binding.withdrawn))
                    .fixed(&binding.ir_digest);
                w.opt(binding.effective_until.as_ref(), |w, until| {
                    w.i32(until.0);
                });
                w.opt(binding.withdrawal_reason.as_ref(), |w, reason| {
                    w.str(reason);
                });
            });
        }
        w.finish()
    }

    fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        let magic = r
            .fixed::<{ BINDINGS_FORMAT.len() }>("rule bindings format")
            .map_err(bad)?;
        let bindings = if magic.as_slice() == BINDINGS_FORMAT {
            r.list(MAX_BINDINGS, "rule bindings", |r| {
                Ok(RuleBinding {
                    effective_from: DateDay(r.i32("rule binding date")?),
                    effective_until: None,
                    ir_digest: r.fixed("rule binding version")?,
                    withdrawn: false,
                    withdrawal_reason: None,
                })
            })
            .map_err(bad)?
        } else if magic.as_slice() == BINDINGS_FORMAT_V2 {
            r.list(MAX_BINDINGS, "rule bindings", |r| {
                let effective_from = DateDay(r.i32("rule binding date")?);
                let withdrawn = match r.u8("rule binding withdrawn")? {
                    0 => false,
                    1 => true,
                    tag => return Err(r.bad_tag("rule binding withdrawn", tag)),
                };
                let ir_digest = r.fixed("rule binding version")?;
                let effective_until = r.opt("rule binding effective_until", |r| {
                    Ok(DateDay(r.i32("rule binding effective_until")?))
                })?;
                let withdrawal_reason = r.opt("rule binding withdrawal_reason", |r| {
                    Ok(r.str(MAX_TEXT_BYTES, "rule binding withdrawal_reason")?
                        .to_string())
                })?;
                Ok(RuleBinding {
                    effective_from,
                    effective_until,
                    ir_digest,
                    withdrawn,
                    withdrawal_reason,
                })
            })
            .map_err(bad)?
        } else {
            return Err(corrupt("unknown rule bindings encoding"));
        };
        r.finish().map_err(bad)?;
        if bindings
            .windows(2)
            .any(|pair| pair[0].effective_from >= pair[1].effective_from)
        {
            return Err(corrupt("rule bindings are not strictly ascending by date"));
        }
        for b in &bindings {
            if b.withdrawn {
                if b.ir_digest != [0; 32] || b.effective_until.is_some() {
                    return Err(corrupt("malformed rule withdrawal binding"));
                }
            } else if b.effective_until.is_some_and(|u| u < b.effective_from)
                || b.withdrawal_reason.is_some()
            {
                return Err(corrupt("malformed rule activation binding"));
            }
        }
        Ok(Self(bindings))
    }
}

/// A rule name as the book holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleNameRow {
    pub vid: VId,
    pub name: String,
    pub bindings: RuleBindings,
}

impl RuleNameRow {
    /// Decode a `RuleName` vertex; `None` for any other vertex.
    pub fn decode(row: &VertexRow) -> Result<Option<Self>, KernelError> {
        if !row.labels.contains(&label::RULE_NAME) {
            return Ok(None);
        }
        Ok(Some(Self {
            vid: row.vid,
            name: text(row, property::NAME, "rule name")?,
            bindings: RuleBindings::decode(&bytes(row, property::FA_PAYLOAD, "rule bindings")?)?,
        }))
    }
}

/// Every rule name with an activation at `at`, by name.
pub fn rule_names_at<V: Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<Vec<RuleNameRow>, KernelError> {
    if at > db.frontier()? {
        return Err(corrupt("known-at is beyond the book head"));
    }
    let mut names = Vec::new();
    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db.vertex_at(vid, at)? else {
            continue;
        };
        if let Some(name) = RuleNameRow::decode(&row)? {
            names.push(name);
        }
    }
    names.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(names)
}

/// The rule name `name` at `at` and the record that last changed it; `None`
/// before its first activation.
pub fn rule_name_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    at: CommitSeq,
) -> Result<Option<(RuleNameRow, CommitSeq)>, KernelError> {
    let Some(row) = db.vertex_at(rule_name_vid(book.book_id, name), at)? else {
        return Ok(None);
    };
    let found = RuleNameRow::decode(&row)?
        .filter(|found| found.name == name)
        .ok_or_else(|| corrupt("a rule name address holds another vertex"))?;
    Ok(Some((found, row.created_at)))
}

/// What [`verify_rule_timelines`] rebuilt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleTimelineVerification {
    pub names: usize,
    pub changes: usize,
}

/// Rebuild every rule name's timeline from the activations and withdrawals
/// recorded up to `at`, and prove each stored timeline equals the rebuilt one,
/// at `at` and at the record of every change (FA-INV-04). A change's control
/// binds what it says and what it displaces by digest, so a stored timeline
/// that says anything else differs. Nothing but a change writes a timeline:
/// one written at any other record is found even when a later write put the
/// right one back.
pub fn verify_rule_timelines<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    at: CommitSeq,
) -> Result<RuleTimelineVerification, KernelError> {
    let mut stored: BTreeMap<String, (RuleBindings, CommitSeq)> = BTreeMap::new();
    let mut controls = Vec::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if let Some(name) = RuleNameRow::decode(&row)? {
            if name.vid != rule_name_vid(book.book_id, &name.name) {
                return Err(corrupt("a rule name is stored at another name's address"));
            }
            stored.insert(name.name, (name.bindings, row.created_at));
        } else if crate::entry_storage::has_class_mirror(&row, EntryClass::POLICY_CONTROL)
            && let Some((entry, recorded)) = crate::post::read_entry_at(db, row.vid, at)?
            && let EntryOrigin::Control {
                control_kind: ControlKind::RULE_ACTIVATION,
                spec_body_digest,
            } = entry.proposal.origin
        {
            controls.push((recorded, row.vid, entry, spec_body_digest));
        }
    }
    controls.sort_by_key(|(recorded, vid, ..)| (*recorded, *vid));

    let mut names: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let mut rebuilt: BTreeMap<String, (RuleBindings, Option<CommitSeq>)> = BTreeMap::new();
    for (recorded, vid, entry, body) in &controls {
        cx.query()
            .checkpoint()
            .map_err(WriteTxnError::Interrupted)?;
        let (version, _, to) = crate::outcome::rule_version_transition(entry)
            .ok_or_else(|| corrupt(format!("rule change {:032x} changes no rule", vid.0)))?;
        let name = match names.get(&version) {
            Some(name) => name.clone(),
            None => {
                let name = rule_version_at(db, book, &version, *recorded)?
                    .ok_or_else(|| corrupt("a rule change names a version the book does not hold"))?
                    .rule
                    .name()
                    .to_string();
                names.insert(version, name.clone());
                name
            }
        };
        let stored_at = |at: CommitSeq| -> Result<(RuleBindings, Option<CommitSeq>), KernelError> {
            Ok(rule_name_at(db, book, &name, at)?
                .map(|(row, written)| (row.bindings, Some(written)))
                .unwrap_or_default())
        };
        let (timeline, last_change) = rebuilt.entry(name.clone()).or_default();
        let (_, before) = stored_at(CommitSeq(recorded.0.saturating_sub(1)))?;
        if before != *last_change {
            return Err(unrecorded_write(&name, before));
        }
        *last_change = Some(*recorded);
        let (written, _) = stored_at(*recorded)?;
        let day = entry.proposal.effective_date;
        // The control names its day, its version and which of the two changes
        // it is. A withdrawal's reason and an activation's end date stand only
        // in the binding it wrote, and its body digest vouches for them.
        let change = written.0.last().filter(|change| {
            change.effective_from == day
                && change.withdrawn == (to == WITHDRAWN)
                && (change.withdrawn || change.ir_digest == version)
                && change_digest(&name, &version, change, timeline.displaced_from(day)) == *body
        });
        let Some(change) = change else {
            return Err(corrupt(format!(
                "rule {name}: record {} changed its timeline from {}, and the timeline stored with it does not say what that change says",
                recorded.0,
                day.render()
            )));
        };
        *timeline = timeline.changed_by(change.clone());
        if *timeline != written {
            return Err(timeline_difference(&name, *recorded, &written, timeline));
        }
    }
    for name in stored.keys().chain(rebuilt.keys()) {
        let none = RuleBindings::default();
        let (says, written) = stored
            .get(name)
            .map_or((&none, None), |(bindings, written)| {
                (bindings, Some(*written))
            });
        let (gives, last_change) = rebuilt
            .get(name)
            .map_or((&none, None), |(bindings, last)| (bindings, *last));
        if says != gives {
            return Err(timeline_difference(name, at, says, gives));
        }
        if written != last_change {
            return Err(unrecorded_write(name, written));
        }
    }
    Ok(RuleTimelineVerification {
        names: rebuilt.len(),
        changes: controls.len(),
    })
}

/// A timeline of `name` that no recorded change wrote: last written at
/// `written`, or gone.
fn unrecorded_write(name: &str, written: Option<CommitSeq>) -> KernelError {
    corrupt(match written {
        Some(at) => format!(
            "rule {name}: its timeline was written at record {}, and no activation or withdrawal of the rule was recorded there",
            at.0
        ),
        None => format!("rule {name}: its timeline is gone, and its recorded changes are not"),
    })
}

/// The first point where the timeline stored for `name` at `at` differs from
/// the one its recorded changes give.
fn timeline_difference(
    name: &str,
    at: CommitSeq,
    stored: &RuleBindings,
    rebuilt: &RuleBindings,
) -> KernelError {
    let first = stored
        .0
        .iter()
        .zip(&rebuilt.0)
        .take_while(|(says, gives)| says == gives)
        .count();
    let describe = |bindings: &RuleBindings| match bindings.0.get(first) {
        None => "nothing more".to_string(),
        Some(binding) if binding.withdrawn => {
            format!("withdrawn from {}", binding.effective_from.render())
        }
        Some(binding) => format!(
            "version {} from {}{}",
            crate::evidence::hex(&binding.ir_digest),
            binding.effective_from.render(),
            binding
                .effective_until
                .map_or_else(String::new, |until| format!(" through {}", until.render()))
        ),
    };
    corrupt(format!(
        "rule {name}: at record {} its stored timeline differs from its recorded activations and withdrawals; after {first} equal change(s) it says {}, and they give {}",
        at.0,
        describe(stored),
        describe(rebuilt)
    ))
}

/// The complete rule population selected for one automatic event derivation.
/// Versions are ordered by rule name. Every matching active version belongs
/// to the group, including versions with explicit inputs; no member is skipped.
/// The one exception is a version whose run over this event is on record as
/// producing no entry: it has nothing to post and is listed apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomaticRuleSelection {
    pub event: crate::rea::EventRow,
    pub versions: Vec<RuleVersionRow>,
    pub without_entry: Vec<(RuleVersionRow, RuleNoEntryRow)>,
    /// Rules that read this kind of event and left force before its date, in
    /// rule-name order. They post nothing for it.
    pub lapsed: Vec<LapsedRule>,
}

/// A rule name that was in force before a date and is not on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LapsedRule {
    pub name: String,
    /// The version that left force.
    pub ir_digest: [u8; 32],
    /// "withdrawn from <date> (reason: <text>)" or "ended on <date>".
    pub how: String,
}

/// Explicit inputs scoped by active rule name for one automatic event group.
/// Each selected rule receives exactly its declared inputs. Unselected names,
/// undeclared inputs and missing or mistyped values refuse the whole group.
pub type RuleBatchInputs = BTreeMap<String, fa_canon::Inputs>;

/// Stable member identity shared by selected and automatic rule derivation.
/// Preserve the CLI v1 domain and 64-byte hexadecimal key: adopting a complete
/// group must not create a second identity for an already derived member.
pub fn default_derivation_key(
    rule: &CompiledRule,
    event: VId,
    inputs: &fa_canon::Inputs,
) -> Result<String, EvalError> {
    let encoded = fa_canon::encode_inputs(rule, inputs)?;
    let inputs_digest = domain_digest(fa_canon::CANON_INPUTS_DOMAIN, &[&encoded]);
    Ok(crate::evidence::hex(&domain_digest(
        b"fa-cli:rule-derive-key:v1",
        &[&rule.ir_digest(), &event.0.to_le_bytes(), &inputs_digest],
    )))
}

fn draft_automatic_refusal() -> Refusal {
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        "the selected event cannot produce a complete admitted automatic rule group",
        "plan §10.2 / §10.3 / §15.2 (complete automatic derivation discloses only admitted effects)",
        "ask an authorized reviewer to verify the event, active rules and their input requirements",
    )
}

fn redact_draft_automatic_error(error: KernelError) -> KernelError {
    match error {
        KernelError::Corrupt(_) => KernelError::Corrupt(
            "the selected event or automatic rule sources failed integrity validation".into(),
        ),
        other => other,
    }
}

/// Read only the named Event projection. The complete REA population is not
/// part of a confined source grant. Canon reproduction witnesses this same
/// immutable source when the retained group is planned and promoted.
fn automatic_draft_event_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    event: VId,
    at: CommitSeq,
) -> Outcome<fa_model::EventSpec> {
    if at > db.frontier()? {
        return Ok(Err(draft_automatic_refusal()));
    }
    let Some(row) = db.vertex_at(event, at)? else {
        return Ok(Err(draft_automatic_refusal()));
    };
    if !row.labels.contains(&label::EVENT) {
        return Ok(Err(draft_automatic_refusal()));
    }
    let event_spec =
        fa_model::EventSpec::decode(&bytes(&row, property::FA_PAYLOAD, "event payload")?)
            .map_err(|_| corrupt("automatic event payload"))?;
    let digest = event_spec
        .event_digest()
        .map_err(|_| corrupt("automatic event digest"))?;
    if fa_model::event_vid(book.book_id, &event_spec.code) != event
        || bytes(&row, property::BOOK_ID, "event book")? != book.book_id.0
        || bytes(&row, property::FA_DIGEST, "event digest")? != digest
    {
        return Err(corrupt("automatic event identity or digest"));
    }
    Ok(Ok(event_spec))
}

/// Prepare a complete group with caller-supplied inputs inside the same private
/// draft source boundary. Input declarations and unmatched names remain private;
/// only a fully reproduced and admitted group can leave this boundary.
pub fn prepare_automatic_rules_with_inputs_in_draft<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    admission: &crate::draft::DraftSourceAdmission,
    event: VId,
    supplied: &RuleBatchInputs,
    description: Erasable<String>,
) -> Outcome<fa_intents::PostBatch> {
    let at = match admission.recheck(db, book)? {
        Ok(at) => at,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let source = match automatic_draft_event_at(db, book, event, at)
        .map_err(redact_draft_automatic_error)?
    {
        Ok(source) => source,
        Err(_) => return Ok(Err(draft_automatic_refusal())),
    };
    let versions = match automatic_versions_for_event_at(db, book, &source, at)
        .map_err(redact_draft_automatic_error)?
    {
        Ok((versions, _, _)) => versions,
        Err(_) => return Ok(Err(draft_automatic_refusal())),
    };
    if validate_automatic_inputs(book, &versions, &source.code, supplied).is_err() {
        return Ok(Err(draft_automatic_refusal()));
    }
    let declared = crate::genesis::read_book_spec(db)
        .map_err(redact_draft_automatic_error)?
        .ok_or_else(|| redact_draft_automatic_error(corrupt("the book root has no spec")))?;
    let Ok(entity) = crate::entity::event_posting_entity(&declared, &source) else {
        return Ok(Err(draft_automatic_refusal()));
    };
    let empty = fa_canon::Inputs::new();
    let mut members = Vec::with_capacity(versions.len());
    let mut key_material = Vec::new();
    for version in &versions {
        let rule = &version.rule;
        let inputs = supplied.get(rule.name()).unwrap_or(&empty);
        let derived = fa_canon::encode_inputs(rule, inputs)
            .and_then(|bytes| Ok((bytes, fa_canon::evaluate(rule, &source, inputs)?)));
        let (inputs_bytes, derivation) = match derived {
            Ok(derived) => derived,
            Err(_) => return Ok(Err(draft_automatic_refusal())),
        };
        let Some(binding_row) = db.vertex_at(rule_name_vid(book.book_id, rule.name()), at)? else {
            return Ok(Err(draft_automatic_refusal()));
        };
        let Some(binding) =
            RuleNameRow::decode(&binding_row).map_err(redact_draft_automatic_error)?
        else {
            return Err(redact_draft_automatic_error(corrupt("automatic rule name")));
        };
        if binding.name != rule.name() {
            return Err(redact_draft_automatic_error(corrupt(
                "automatic rule binding",
            )));
        }
        if binding.bindings.in_force(derivation.effective) != Some(rule.ir_digest()) {
            return Ok(Err(draft_automatic_refusal()));
        }
        let key = match default_derivation_key(rule, event, inputs) {
            Ok(key) => key,
            Err(_) => return Ok(Err(draft_automatic_refusal())),
        };
        let proposal = match rule_derived_proposal(
            book,
            &RuleDerivation {
                rule,
                event,
                entity,
                inputs: &inputs_bytes,
                derivation: &derivation,
                evidence: &source.evidence,
            },
            admission.capability().holder(),
            key.as_bytes(),
            description.clone(),
        ) {
            Ok(proposal) => proposal,
            Err(_) => return Ok(Err(draft_automatic_refusal())),
        };
        if let Err(refusal) = admission
            .admit_derived_proposal(db, book, &proposal)
            .map_err(redact_draft_automatic_error)?
        {
            return Ok(Err(refusal));
        }
        let member = match fa_intents::PostIntent::rule_derived(proposal, Vec::new()) {
            Ok(member) => member,
            Err(_) => return Ok(Err(draft_automatic_refusal())),
        };
        key_material.extend_from_slice(&rule.ir_digest());
        key_material.extend_from_slice(key.as_bytes());
        members.push(member);
    }
    let key = crate::evidence::hex(&domain_digest(
        b"fa:automatic-rule-batch-key:v1",
        &[&event.0.to_le_bytes(), &key_material],
    ));
    Ok(
        fa_intents::PostBatch::automatic_rules(event, key.into_bytes(), members)
            .map_err(|_| draft_automatic_refusal()),
    )
}

/// Re-select a retained group's complete population only inside a native draft
/// replay. The private admission proves the branch; callers authorize every
/// retained member before this source observation. Unconfined planners retain
/// ordinary whole-book Read/Post source admission.
pub(crate) fn automatic_rules_for_draft_replay<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    event: VId,
    at: CommitSeq,
    admission: crate::post::Admission,
) -> Outcome<Vec<RuleVersionRow>> {
    if !admission.admits_confined_draft_sources(capability) {
        return Ok(
            complete_automatic_rules_at(db, book, capability, event, at)?
                .map(|selection| selection.versions),
        );
    }
    let Some(branch) = capability.branch() else {
        return Ok(Err(draft_automatic_refusal()));
    };
    if let Err(denial) = fa_policy::admit_draft_container(
        capability,
        capability.holder(),
        Op::Post,
        book.book_id,
        branch,
    ) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let source = match automatic_draft_event_at(db, book, event, at)
        .map_err(redact_draft_automatic_error)?
    {
        Ok(source) => source,
        Err(_) => return Ok(Err(draft_automatic_refusal())),
    };
    Ok(automatic_versions_for_event_at(db, book, &source, at)
        .map_err(redact_draft_automatic_error)?
        .map(|(versions, _, _)| versions)
        .map_err(|_| draft_automatic_refusal()))
}

/// Admit the catalog and event observation before reading either. Planning
/// remains available to Agent profiles; the batch's publication admission,
/// not this source reader, decides whether the caller may write trunk.
pub(crate) fn authorize_automatic_rules<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<()> {
    let reach = Reach {
        branch: Some(Id128::TRUNK),
        observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
        periods: None,
        through: None,
        accounts: None,
    };
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| {
            fa_policy::require(capability, Op::Post, "preparing automatic rule derivation")
        })
        .and_then(|()| fa_policy::reach(capability, &reach, None))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// Select every activated rule matching a retained event at one committed
/// prefix. The version in force is selected on the event's occurred-on date.
/// Native posting independently reproduces each rule and checks its activation
/// on the resulting entry's effective date.
///
/// This convenience selector preserves input-free automatic derivation.
/// Call automatic_rules_with_inputs_at to supply inputs for the complete set.
/// An empty population or one exceeding the atomic batch bound always refuses.
pub fn automatic_rules_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    event: VId,
    at: CommitSeq,
) -> Outcome<AutomaticRuleSelection> {
    let selected = match complete_automatic_rules_at(db, book, capability, event, at)? {
        Ok(selected) => selected,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Some(version) = selected
        .versions
        .iter()
        .find(|version| !version.rule.inputs().is_empty())
    {
        return Ok(Err(derivation_refusal(
            format!(
                "automatic derivation of event {} includes rule {} v{}, which requires explicit inputs; no rule was selected for posting",
                selected.event.spec.code,
                version.rule.name(),
                version.rule.version(),
            ),
            "supply each matching rule's inputs using --input <rule-name>.<input>=<value>, or select one rule explicitly with --rule <ir-digest>",
        )));
    }
    Ok(Ok(selected))
}

/// Select the complete active population and validate every caller-supplied
/// input against its selected rule before preparing any member. Rule names are
/// exact scopes: values for unselected rules never disappear silently.
pub fn automatic_rules_with_inputs_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    event: VId,
    supplied: &RuleBatchInputs,
    at: CommitSeq,
) -> Outcome<AutomaticRuleSelection> {
    let selected = match complete_automatic_rules_at(db, book, capability, event, at)? {
        Ok(selected) => selected,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // A retry supplies the inputs of the recorded runs too. The same inputs
    // are that run; others would ask for a derivation this group cannot hold.
    let mut remaining = supplied.clone();
    for (version, run) in &selected.without_entry {
        let rule = &version.rule;
        let Some(inputs) = remaining.remove(rule.name()) else {
            continue;
        };
        if fa_canon::encode_inputs(rule, &inputs).ok().as_ref() != Some(&run.spec.inputs) {
            return Ok(Err(derivation_refusal(
                format!(
                    "rule {} v{} already ran over event {} with other inputs and produced no entry (sequence {})",
                    rule.name(),
                    rule.version(),
                    selected.event.spec.code,
                    run.recorded_at.0
                ),
                "omit that rule's inputs, or derive it alone with --rule <ir-digest> and the new inputs",
            )));
        }
    }
    if let Err(refusal) = validate_automatic_inputs(
        book,
        &selected.versions,
        &selected.event.spec.code,
        &remaining,
    ) {
        return Ok(Err(refusal));
    }
    Ok(Ok(selected))
}

fn validate_automatic_inputs(
    book: &BookContext,
    versions: &[RuleVersionRow],
    event: &str,
    supplied: &RuleBatchInputs,
) -> Result<(), Refusal> {
    for name in supplied.keys() {
        if !versions
            .iter()
            .any(|version| version.rule.name() == name.as_str())
        {
            return Err(derivation_refusal(
                format!(
                    "automatic derivation of event {event} has inputs for unselected rule {name}"
                ),
                "supply inputs only for the complete active matching selection; use --input <rule-name>.<input>=<value>",
            ));
        }
    }
    let empty = fa_canon::Inputs::new();
    for version in versions {
        let rule = &version.rule;
        let inputs = supplied.get(rule.name()).unwrap_or(&empty);
        if let Err(error) = fa_canon::encode_inputs(rule, inputs) {
            return Err(Refusal::new(
                code::CANON_RULE,
                exit::REFUSAL,
                format!(
                    "rule {} v{} cannot be evaluated over event {event}: {}",
                    rule.name(),
                    rule.version(),
                    evaluation_words(book, &error)
                ),
                EVAL_CITE,
                "supply each declared input once using --input <rule-name>.<input>=<value> in its declared type; omit unknown rules and input names",
            )
            .at("event", event));
        }
    }
    Ok(())
}

/// Re-select the full population when every retained member has already passed
/// native input decoding, reproduction and authority validation. Completeness
/// never depends on whether a rule needs caller-supplied inputs.
pub(crate) fn complete_automatic_rules_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    event: VId,
    at: CommitSeq,
) -> Outcome<AutomaticRuleSelection> {
    if let Err(refusal) = authorize_automatic_rules(db, book, capability, Some(at))? {
        return Ok(Err(refusal));
    }
    if at > db.frontier()? {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "automatic rule selection is beyond the retained book frontier",
            "plan §10.2 / §10.4 (one retained event and rule-catalog prefix)",
            "prepare the automatic rule derivation at the current book frontier",
        )));
    }
    let mut rea = crate::rea::read_rea_at(db, book, at)?;
    let Some(event_row) = rea.events.remove(&event) else {
        return Ok(Err(derivation_refusal(
            format!(
                "event {:032x} is not recorded in this book at {}",
                event.0, at.0
            ),
            "fa event list names the recorded events",
        )));
    };
    let (versions, without_entry, lapsed) =
        match automatic_versions_for_event_at(db, book, &event_row.spec, at)? {
            Ok(selected) => selected,
            Err(refusal) => return Ok(Err(refusal)),
        };
    Ok(Ok(AutomaticRuleSelection {
        event: event_row,
        versions,
        without_entry,
        lapsed,
    }))
}

/// The versions to post for an event, those on record as having run over it
/// without producing an entry, and the rules no longer in force on its date.
type AutomaticVersions = (
    Vec<RuleVersionRow>,
    Vec<(RuleVersionRow, RuleNoEntryRow)>,
    Vec<LapsedRule>,
);

/// One selection law for ordinary automatic batches and confined groups.
/// Every active name is considered; source grants alter disclosure, never
/// the completeness or population-bound rules. Input admission is separate.
fn automatic_versions_for_event_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    event: &fa_model::EventSpec,
    at: CommitSeq,
) -> Outcome<AutomaticVersions> {
    let event_vid = fa_model::event_vid(book.book_id, &event.code);
    let mut versions = Vec::new();
    let mut without_entry = Vec::new();
    let mut lapsed = Vec::new();
    for name in rule_names_at(db, at)? {
        if name.vid != rule_name_vid(book.book_id, &name.name) {
            return Err(corrupt("an automatic rule name has another name's address"));
        }
        let Some(digest) = name.bindings.in_force(event.occurred_on) else {
            if let Some((left, how)) = name.bindings.lapsed(event.occurred_on)
                && let Some(version) = rule_version_at(db, book, &left, at)?
                && version.rule.event() == event.kind
            {
                lapsed.push(LapsedRule {
                    name: name.name,
                    ir_digest: left,
                    how,
                });
            }
            continue;
        };
        let Some(version) = rule_version_at(db, book, &digest, at)? else {
            return Err(corrupt(format!(
                "rule {} binds a version the book does not hold at {}",
                name.name, at.0,
            )));
        };
        if version.rule.name() != name.name {
            return Err(corrupt("a rule name binds another name's version"));
        }
        if version.rule.event() != event.kind {
            continue;
        }
        if let Some(run) = rule_no_entry_at(db, book, event_vid, &digest, at)? {
            without_entry.push((version, run));
            continue;
        }
        versions.push(version);
        if versions.len() > fa_model::limits::MAX_BATCH_ENTRIES {
            return Ok(Err(derivation_refusal(
                "the complete automatic rule selection exceeds the registered atomic batch limit"
                    .into(),
                "review the active rule population; use explicit single-rule derivations when it cannot fit one atomic batch",
            )));
        }
    }
    if versions.is_empty() && without_entry.is_empty() {
        if !lapsed.is_empty() {
            let left: Vec<String> = lapsed
                .iter()
                .map(|rule| format!("rule `{}` {}", rule.name, rule.how))
                .collect();
            return Ok(Err(derivation_refusal(
                format!(
                    "no rule in force for event {} ({}) on {}: {}",
                    event.code,
                    event.kind.name(),
                    event.occurred_on.render(),
                    left.join("; "),
                ),
                "fa rule list shows withdrawn and active rules; activate a rule version from an effective date on or before the event date",
            )));
        }
        return Ok(Err(derivation_refusal(
            format!(
                "no rule in force: no activated rule matches event {} on {}",
                event.code,
                event.occurred_on.render(),
            ),
            "fa rule list shows activated rules; activate a rule matching this event kind and date before automatic derivation",
        )));
    }
    Ok(Ok((versions, without_entry, lapsed)))
}

/// Identifies `bindings`: every one with all it says, in order.
fn bindings_digest(bindings: &[RuleBinding]) -> [u8; 32] {
    let each: Vec<[u8; 32]> = bindings
        .iter()
        .map(|binding| {
            let until = binding.effective_until.map(|day| day.0.to_le_bytes());
            domain_digest(
                BINDING_DIGEST_DOMAIN,
                &[
                    &binding.effective_from.0.to_le_bytes(),
                    until.as_ref().map_or(&[][..], |day| day.as_slice()),
                    &binding.ir_digest,
                    &[u8::from(binding.withdrawn)],
                    binding
                        .withdrawal_reason
                        .as_deref()
                        .unwrap_or_default()
                        .as_bytes(),
                ],
            )
        })
        .collect();
    let parts: Vec<&[u8]> = each.iter().map(|digest| digest.as_slice()).collect();
    domain_digest(BINDINGS_DIGEST_DOMAIN, &parts)
}

/// The body digest of the control that records `change` for the rule `name`,
/// taking back `displaced`: what approvals bind of a change beyond the
/// control's own fields. `version` is the one it activates or takes out of
/// force. An open-ended activation that displaces nothing is its version.
fn change_digest(
    name: &str,
    version: &[u8; 32],
    change: &RuleBinding,
    displaced: &[RuleBinding],
) -> [u8; 32] {
    let from = change.effective_from.0.to_le_bytes();
    let until = change.effective_until.map(|day| day.0.to_le_bytes());
    let until = until.as_ref().map(|day| day.as_slice());
    let taken_back = bindings_digest(displaced);
    if change.withdrawn {
        let reason = change
            .withdrawal_reason
            .as_deref()
            .unwrap_or_default()
            .as_bytes();
        return if displaced.is_empty() {
            domain_digest(
                WITHDRAWAL_BODY_DOMAIN,
                &[name.as_bytes(), version, &from, reason],
            )
        } else {
            domain_digest(
                WITHDRAWAL_DISPLACING_DOMAIN,
                &[name.as_bytes(), version, &from, reason, &taken_back],
            )
        };
    }
    match until {
        None if displaced.is_empty() => *version,
        Some(until) if displaced.is_empty() => {
            domain_digest(ACTIVATION_RANGE_DIGEST_DOMAIN, &[version, &from, until])
        }
        until => domain_digest(
            ACTIVATION_DISPLACING_DOMAIN,
            &[version, &from, until.unwrap_or_default(), &taken_back],
        ),
    }
}

/// A planned activation: what [`activate_rule_version`] rebuilds its
/// proposal from, with the description sealed once. Approvers bind
/// [`RuleActivationPlan::proposal_digest`], and with it the bindings the
/// activation takes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleActivationPlan {
    pub ir_digest: [u8; 32],
    pub rule_name: String,
    pub principal_ref: VId,
    pub effective_from: DateDay,
    pub effective_until: Option<DateDay>,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    /// The name's bindings from `effective_from` on, which this activation
    /// takes back (bead fa-w0nf).
    pub displaces: RuleBindings,
}

impl RuleActivationPlan {
    /// What the activation adds to the name's timeline.
    fn binding(&self) -> RuleBinding {
        RuleBinding {
            effective_from: self.effective_from,
            effective_until: self.effective_until,
            ir_digest: self.ir_digest,
            withdrawn: false,
            withdrawal_reason: None,
        }
    }

    /// The `PolicyControl` proposal this plan commits: a `LifecycleTransition`
    /// on the version's vertex, effective from the activation date. With an
    /// inclusive `effective_until` end date, or bindings it displaces, the
    /// proposal's origin body digest binds those too, so approvals cover them,
    /// and the version is cited as its proof.
    pub fn proposal(&self, book: &BookContext) -> EntryPayload {
        let spec_body_digest = change_digest(
            &self.rule_name,
            &self.ir_digest,
            &self.binding(),
            &self.displaces.0,
        );
        let proof_refs = if spec_body_digest == self.ir_digest {
            Vec::new()
        } else {
            vec![TypedRef::Object(Oid(self.ir_digest))]
        };
        EntryPayload {
            schema_minor: fa_model::entry::EXTENSIONS_MINOR,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::POLICY_CONTROL,
            effective_date: self.effective_from,
            document_date: None,
            description: self.description.clone(),
            effective_period: None,
            legs: Vec::new(),
            control: Some(ControlPayload::LifecycleTransition {
                object_ref: rule_version_vid(book.book_id, &self.ir_digest),
                from: 0,
                to: ACTIVATED,
                proof_refs,
                reason_code: 0,
            }),
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: domain_digest(ACTIVATION_KEY_DOMAIN, &[&self.idempotency_key])
                .to_vec(),
            origin: EntryOrigin::Control {
                control_kind: ControlKind::RULE_ACTIVATION,
                spec_body_digest,
            },
            principal_ref: self.principal_ref,
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    /// The digest an approval of this plan binds.
    pub fn proposal_digest(&self, book: &BookContext) -> Result<[u8; 32], KernelError> {
        Ok(self.proposal(book).proposal_digest()?)
    }

    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        let displaces = !self.displaces.0.is_empty();
        let version = if displaces {
            ACTIVATION_PLAN_VERSION_V3
        } else if self.effective_until.is_some() {
            ACTIVATION_PLAN_VERSION_V2
        } else {
            ACTIVATION_PLAN_VERSION
        };
        w.fixed(RULE_ACTIVATION_PLAN_DOMAIN)
            .u16(version)
            .fixed(&self.ir_digest)
            .str(&self.rule_name)
            .u128(self.principal_ref.0)
            .i32(self.effective_from.0)
            .bytes(&self.idempotency_key);
        self.description.encode(&mut w);
        if displaces {
            w.opt(self.effective_until.as_ref(), |w, until| {
                w.i32(until.0);
            })
            .bytes(&self.displaces.encode()?);
        } else if let Some(until) = self.effective_until {
            w.i32(until.0);
        }
        Ok(w.finish()?)
    }

    /// Decode a plan; refuses another format, an unknown version and
    /// trailing bytes.
    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        let domain: [u8; 16] = r.fixed("rule activation plan domain").map_err(bad)?;
        if domain != *RULE_ACTIVATION_PLAN_DOMAIN {
            return Err(corrupt("not a rule activation plan"));
        }
        let version = r.u16("rule activation plan version").map_err(bad)?;
        if ![
            ACTIVATION_PLAN_VERSION,
            ACTIVATION_PLAN_VERSION_V2,
            ACTIVATION_PLAN_VERSION_V3,
        ]
        .contains(&version)
        {
            return Err(corrupt("unknown rule activation plan version"));
        }
        let ir_digest = r.fixed("rule activation version").map_err(bad)?;
        let rule_name = r
            .str(MAX_TEXT_BYTES, "rule activation name")
            .map_err(bad)?
            .to_string();
        let principal_ref = VId(r.u128("rule activation principal").map_err(bad)?);
        let effective_from = DateDay(r.i32("rule activation date").map_err(bad)?);
        let idempotency_key = r
            .bytes(MAX_IDEMPOTENCY_KEY_BYTES, "rule activation key")
            .map_err(bad)?
            .to_vec();
        let description = Erasable::decode(&mut r, MAX_DESCRIPTION_BYTES).map_err(bad)?;
        let (effective_until, displaces) = match version {
            ACTIVATION_PLAN_VERSION_V3 => {
                let until = r
                    .opt("rule activation effective_until", |r| {
                        Ok(DateDay(r.i32("rule activation effective_until")?))
                    })
                    .map_err(bad)?;
                (until, displaced_bindings(&mut r, effective_from)?)
            }
            ACTIVATION_PLAN_VERSION_V2 => (
                Some(DateDay(
                    r.i32("rule activation effective_until").map_err(bad)?,
                )),
                RuleBindings::default(),
            ),
            _ => (None, RuleBindings::default()),
        };
        r.finish().map_err(bad)?;
        Ok(Self {
            ir_digest,
            rule_name,
            principal_ref,
            effective_from,
            effective_until,
            idempotency_key,
            description,
            displaces,
        })
    }
}

/// The bindings a plan's change from `from` displaces, as its last field: at
/// least one, since a plan that displaces none has the format without them,
/// and none before the change.
fn displaced_bindings(r: &mut Reader<'_>, from: DateDay) -> Result<RuleBindings, KernelError> {
    let displaces = RuleBindings::decode(
        r.bytes(MAX_DISPLACED_BYTES, "displaced rule bindings")
            .map_err(|error| corrupt(error.to_string()))?,
    )?;
    if displaces.0.is_empty() || displaces.displaced_from(from).len() != displaces.0.len() {
        return Err(corrupt(
            "a rule plan names bindings its change does not displace",
        ));
    }
    Ok(displaces)
}

/// A planned rule withdrawal (bead fa-r8zg.37): takes `rule_name` out of force
/// from `effective_from` under the same two-approver `PolicyControl` gate as
/// activation. Already-posted entries retain their immutable rule provenance.
/// Approvals bind `ir_digest`, the version the withdrawal takes out of force,
/// and the bindings it takes back; a name whose timeline moved since is
/// planned again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleWithdrawalPlan {
    pub rule_name: String,
    /// The version in force on `effective_from`; when none is, the first one
    /// that would have come into force later.
    pub ir_digest: [u8; 32],
    pub principal_ref: VId,
    pub effective_from: DateDay,
    pub reason: String,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    /// The name's bindings from `effective_from` on, which this withdrawal
    /// takes back (bead fa-w0nf).
    pub displaces: RuleBindings,
}

impl RuleWithdrawalPlan {
    /// What the withdrawal adds to the name's timeline.
    fn binding(&self) -> RuleBinding {
        RuleBinding {
            effective_from: self.effective_from,
            effective_until: None,
            ir_digest: [0; 32],
            withdrawn: true,
            withdrawal_reason: Some(self.reason.clone()),
        }
    }

    fn body_digest(&self) -> [u8; 32] {
        change_digest(
            &self.rule_name,
            &self.ir_digest,
            &self.binding(),
            &self.displaces.0,
        )
    }

    /// The `PolicyControl` proposal this plan commits: the cited version's
    /// `ACTIVATED -> WITHDRAWN` transition, effective from the withdrawal
    /// date, whose body digest binds the name, version, date, reason and
    /// displaced bindings.
    pub fn proposal(&self, book: &BookContext) -> EntryPayload {
        EntryPayload {
            schema_minor: fa_model::entry::EXTENSIONS_MINOR,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::POLICY_CONTROL,
            effective_date: self.effective_from,
            document_date: None,
            description: self.description.clone(),
            effective_period: None,
            legs: Vec::new(),
            control: Some(ControlPayload::LifecycleTransition {
                object_ref: rule_version_vid(book.book_id, &self.ir_digest),
                from: ACTIVATED,
                to: WITHDRAWN,
                proof_refs: vec![TypedRef::Object(Oid(self.ir_digest))],
                reason_code: 0,
            }),
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: domain_digest(WITHDRAWAL_KEY_DOMAIN, &[&self.idempotency_key])
                .to_vec(),
            origin: EntryOrigin::Control {
                control_kind: ControlKind::RULE_ACTIVATION,
                spec_body_digest: self.body_digest(),
            },
            principal_ref: self.principal_ref,
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub fn proposal_digest(&self, book: &BookContext) -> Result<[u8; 32], KernelError> {
        Ok(self.proposal(book).proposal_digest()?)
    }

    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        let displaces = !self.displaces.0.is_empty();
        w.fixed(RULE_WITHDRAWAL_PLAN_DOMAIN)
            .u16(if displaces {
                WITHDRAWAL_PLAN_VERSION_V2
            } else {
                WITHDRAWAL_PLAN_VERSION
            })
            .str(&self.rule_name)
            .fixed(&self.ir_digest)
            .u128(self.principal_ref.0)
            .i32(self.effective_from.0)
            .str(&self.reason)
            .bytes(&self.idempotency_key);
        self.description.encode(&mut w);
        if displaces {
            w.bytes(&self.displaces.encode()?);
        }
        Ok(w.finish()?)
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad = |error: fa_model::DecodeError| corrupt(error.to_string());
        let domain: [u8; 16] = r.fixed("rule withdrawal plan domain").map_err(bad)?;
        if domain != *RULE_WITHDRAWAL_PLAN_DOMAIN {
            return Err(corrupt("not a rule withdrawal plan"));
        }
        let version = r.u16("rule withdrawal plan version").map_err(bad)?;
        if ![WITHDRAWAL_PLAN_VERSION, WITHDRAWAL_PLAN_VERSION_V2].contains(&version) {
            return Err(corrupt("unknown rule withdrawal plan version"));
        }
        let mut plan = Self {
            rule_name: r
                .str(MAX_TEXT_BYTES, "rule withdrawal name")
                .map_err(bad)?
                .to_string(),
            ir_digest: r.fixed("rule withdrawal version").map_err(bad)?,
            principal_ref: VId(r.u128("rule withdrawal principal").map_err(bad)?),
            effective_from: DateDay(r.i32("rule withdrawal date").map_err(bad)?),
            reason: r
                .str(MAX_TEXT_BYTES, "rule withdrawal reason")
                .map_err(bad)?
                .to_string(),
            idempotency_key: r
                .bytes(MAX_IDEMPOTENCY_KEY_BYTES, "rule withdrawal key")
                .map_err(bad)?
                .to_vec(),
            description: Erasable::decode(&mut r, MAX_DESCRIPTION_BYTES).map_err(bad)?,
            displaces: RuleBindings::default(),
        };
        if version == WITHDRAWAL_PLAN_VERSION_V2 {
            plan.displaces = displaced_bindings(&mut r, plan.effective_from)?;
        }
        r.finish().map_err(bad)?;
        Ok(plan)
    }
}

/// A journaled withdrawal, and whether this commit found it already recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleWithdrawn {
    pub rule_name: String,
    pub binding: RuleBinding,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub approvals: usize,
    pub already_recorded: bool,
}

/// A journaled activation, and whether this commit found it already
/// recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleActivated {
    pub rule_name: String,
    pub binding: RuleBinding,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub approvals: usize,
    pub already_recorded: bool,
}

const CHANGE_CITE: &str = "plan §10.3 (a rule is activated and withdrawn from a date by a PolicyControl entry; a change takes back the later-dated changes recorded before it, except an activation that already produced something)";

fn activation_refusal(message: String) -> Refusal {
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        message,
        CHANGE_CITE,
        "fa rule list shows each name's activations and withdrawals; plan the change for another date or another version",
    )
}

/// Whether activating `ir_digest` for a name with `bindings` from `from`
/// (optionally through `until`, inclusive) changes anything: `until >= from`,
/// and a version already in force on `from` is not activated again unless
/// that takes back a later change (whereas a previously withdrawn or expired
/// version may be activated again). [`displacement_refusal`] judges what it
/// takes back.
fn binding_refusal(
    bindings: &RuleBindings,
    name: &str,
    from: DateDay,
    until: Option<DateDay>,
    ir_digest: &[u8; 32],
) -> Option<Refusal> {
    if let Some(end) = until
        && end < from
    {
        return Some(activation_refusal(format!(
            "rule {name}: --until {} must be on or after --from {}",
            end.render(),
            from.render()
        )));
    }
    let standing = match bindings.split_at_day(from) {
        ([.., last], [])
            if !last.withdrawn
                && last.ir_digest == *ir_digest
                && last.effective_until.is_none_or(|end| from <= end) =>
        {
            last
        }
        (_, [same])
            if !same.withdrawn
                && same.ir_digest == *ir_digest
                && (same.effective_from, same.effective_until) == (from, until) =>
        {
            same
        }
        _ => return None,
    };
    Some(activation_refusal(format!(
        "rule {name} is already in force at this version from {}",
        standing.effective_from.render()
    )))
}

/// The version a withdrawal of `name` from `from` takes out of force, or why
/// there is none: the one in force on `from`, and when none is, the first one
/// that would have come into force later. [`displacement_refusal`] judges
/// what it takes back.
fn withdrawable(
    bindings: &RuleBindings,
    name: &str,
    from: DateDay,
    reason: &str,
) -> Result<[u8; 32], Refusal> {
    if reason.trim().is_empty() || reason.len() > MAX_WITHDRAWAL_REASON_BYTES {
        return Err(activation_refusal(format!(
            "rule {name}: withdrawal requires a non-empty reason (at most {MAX_WITHDRAWAL_REASON_BYTES} bytes)"
        )));
    }
    if bindings.0.is_empty() {
        return Err(activation_refusal(format!(
            "rule {name} has never been activated; nothing to withdraw"
        )));
    }
    if let Some(version) = bindings.in_force(from) {
        return Ok(version);
    }
    let later = bindings.displaced_from(from);
    if let Some(next) = later.iter().find(|binding| !binding.withdrawn) {
        return Ok(next.ir_digest);
    }
    Err(activation_refusal(match bindings.lapsed(from) {
        Some((_, how)) => {
            format!(
                "rule {name} is already out of force on {}: {how}",
                from.render()
            )
        }
        None => format!(
            "rule {name} has no version in force on or after {}; nothing to withdraw",
            from.render()
        ),
    }))
}

/// The timelines `name` has had up to `at`, newest first, each with the record
/// that wrote it.
fn timelines_to<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    at: CommitSeq,
) -> Result<Vec<(RuleBindings, CommitSeq)>, KernelError> {
    let mut found = Vec::new();
    let mut before = Some(at);
    while let Some(at) = before
        && let Some((row, written)) = rule_name_at(db, book, name, at)?
    {
        found.push((row.bindings, written));
        before = written.0.checked_sub(1).map(CommitSeq);
    }
    Ok(found)
}

/// The activations of `version` that covered `day` at some time since the
/// record `since`, among a name's `timelines` (newest first). What the version
/// did for that day, recorded at `since`, has its place on the timeline while
/// one of them is there. It may have been cut short, but the timeline goes on
/// saying when the version began.
fn activations_since<'a>(
    timelines: &'a [(RuleBindings, CommitSeq)],
    version: &[u8; 32],
    day: DateDay,
    since: CommitSeq,
) -> Vec<&'a RuleBinding> {
    let mut covering = Vec::new();
    for (timeline, written) in timelines {
        covering.extend(
            timeline
                .activation_covering(day)
                .filter(|activation| activation.ir_digest == *version),
        );
        if *written <= since {
            break;
        }
    }
    covering
}

/// What a displaced version already did for one event.
struct Derived {
    /// The start of the first displaced activation it has its place under.
    under: DateDay,
    /// The date the version had to be in force on.
    day: DateDay,
    version: [u8; 32],
    event: String,
    /// `None` for a run on record that produced no entry.
    entry: Option<VId>,
}

/// Whether the kernel's own reversal has ended the accrual at `vid` as of `at`.
fn swept_at<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    use crate::outcome::document_claim::is_scheduled_reversal;
    let reversal = crate::post::read_entry_at(db, crate::rows::reversal_vid(vid), at)?;
    Ok(reversal.is_some_and(|(entry, _)| is_scheduled_reversal(&entry.proposal)))
}

/// Whether the entry at `vid`, which a rule derived, is still on the books as
/// of `at`: it stands, or only the kernel's own reversal of an accrual ended
/// its effect. That reversal says nothing against the accrual.
fn derivation_stands<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<bool, KernelError> {
    Ok(swept_at(db, vid, at)? || crate::outcome::document_claim::stands_at(db, vid, at)?)
}

/// The last reversal in the row that begins with `vid` as of `at`: its own, the
/// one of that, and so on; `vid` itself while nothing reverses it. An entry has
/// one reversal, so whoever takes `vid` back has to reverse this one.
fn last_reversal_at<V: Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
    at: CommitSeq,
) -> Result<VId, KernelError> {
    let mut last = vid;
    loop {
        let next = crate::rows::reversal_vid(last);
        if !db
            .vertex_at(next, at)?
            .is_some_and(|row| row.labels.contains(&label::ENTRY))
        {
            return Ok(last);
        }
        last = next;
    }
}

/// Why `change` cannot take back what it displaces on the timeline `bindings`
/// of `name` (bead fa-w0nf): an activation it would erase has already derived
/// an entry that still stands, or has run without one. Such an activation can
/// be cut short, as any later change does, but the timeline goes on saying
/// when it began. A reversed entry counts no more. An entry never counts
/// against an activation that did not cover its date while it was recorded
/// (`activations_since`), nor while another one that did stays, nor when the
/// change itself keeps its version in force on its date.
///
/// Reads the book only when a displaced binding put a version in force. The
/// caller holds the book from this reading to its commit, so nothing is
/// derived in between.
fn displacement_refusal<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    name: &str,
    bindings: &RuleBindings,
    change: &RuleBinding,
    at: CommitSeq,
) -> Result<Option<Refusal>, KernelError> {
    let from = change.effective_from;
    let displaced = bindings.displaced_from(from);
    let versions: BTreeSet<[u8; 32]> = displaced
        .iter()
        .filter(|binding| !binding.withdrawn)
        .map(|binding| binding.ir_digest)
        .collect();
    if versions.is_empty() {
        return Ok(None);
    }
    let timelines = timelines_to(db, book, name, at)?;
    let after = bindings.changed_by(change.clone());
    let erased = |version: &[u8; 32], day: DateDay, recorded: CommitSeq| {
        if after.in_force(day) == Some(*version) {
            return None;
        }
        let covering = activations_since(&timelines, version, day, recorded);
        if covering.iter().any(|kept| after.0.contains(kept)) {
            return None;
        }
        covering
            .into_iter()
            .filter(|activation| displaced.contains(activation))
            .map(|activation| activation.effective_from)
            .min()
    };
    let event_at = |vid: VId| -> Result<fa_model::EventSpec, KernelError> {
        let row = db
            .vertex_at(vid, at)?
            .filter(|row| row.labels.contains(&label::EVENT))
            .ok_or_else(|| corrupt("a derivation cites an event the book does not hold"))?;
        let payload = bytes(&row, property::FA_PAYLOAD, "event._fa_payload")?;
        fa_model::EventSpec::decode(&payload).map_err(|e| corrupt(format!("event payload: {e}")))
    };
    let mut found = Vec::new();
    for version in &versions {
        let vid = rule_version_vid(book.book_id, version);
        for entry_vid in db.in_neighbours_at(vid, relation::GENERATED_BY, at)? {
            let Some((entry, recorded)) = crate::post::read_entry_at(db, entry_vid, at)? else {
                continue;
            };
            let proposal = &entry.proposal;
            let EntryOrigin::Rule { event_ref, .. } = proposal.origin else {
                continue;
            };
            let Some(under) = erased(version, proposal.effective_date, recorded) else {
                continue;
            };
            if proposal.branch_id != Id128::TRUNK || !derivation_stands(db, entry_vid, at)? {
                continue;
            }
            found.push(Derived {
                under,
                day: proposal.effective_date,
                version: *version,
                event: event_at(event_ref)?.code,
                entry: Some(entry_vid),
            });
        }
    }
    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db
            .vertex_at(vid, at)?
            .filter(|row| row.labels.contains(&label::RULE_NO_ENTRY))
        else {
            continue;
        };
        let run = RuleNoEntryRow::decode(&row, book)?.spec;
        if !versions.contains(&run.ir_digest) {
            continue;
        }
        let version = rule_version_at(db, book, &run.ir_digest, at)?
            .ok_or_else(|| corrupt("a recorded run names a version the book does not hold"))?;
        let event = event_at(run.event)?;
        let day = fa_canon::decode_inputs(&version.rule, &run.inputs)
            .and_then(|inputs| fa_canon::evaluate(&version.rule, &event, &inputs))
            .map_err(|error| corrupt(format!("a recorded run without an entry: {error}")))?
            .effective;
        if let Some(under) = erased(&run.ir_digest, day, row.created_at) {
            found.push(Derived {
                under,
                day,
                version: run.ir_digest,
                event: event.code,
                entry: None,
            });
        }
    }
    // The latest of these activations decides the first lawful date, so the
    // refusal names the first thing done under that one.
    let others = found.len().saturating_sub(1);
    let Some(named) = found.into_iter().min_by(|a, b| {
        b.under
            .cmp(&a.under)
            .then_with(|| (a.day, &a.event, a.entry).cmp(&(b.day, &b.event, b.entry)))
    }) else {
        return Ok(None);
    };
    let lawful = named
        .under
        .succ()
        .map_err(|error| corrupt(format!("the day after a rule's activation: {error:?}")))?;
    // From that day on the change may have nothing left to do: the version may
    // have ended by then, or be the one the change activates.
    let useful = if change.withdrawn {
        let reason = change.withdrawal_reason.as_deref().unwrap_or_default();
        withdrawable(bindings, name, lawful, reason).is_ok()
    } else {
        let until = change.effective_until;
        binding_refusal(bindings, name, lawful, until, &change.ir_digest).is_none()
    };
    let (first, or_later) = if useful {
        let lawful = lawful.render();
        (
            format!("; the first date this change can take effect from is {lawful}"),
            format!("plan the change from {lawful} or a later date; "),
        )
    } else {
        (String::new(), String::new())
    };
    let did = match named.entry {
        Some(entry) => format!("derived entry {:032x}", entry.0),
        None => "run without an entry".into(),
    };
    let more = match others {
        0 => String::new(),
        others => format!(" (and {others} more)"),
    };
    Ok(Some(Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        format!(
            "rule {name}: a change from {} would take back version {}, activated from {}, which has already {did} for event {} on {}{more}{first}",
            from.render(),
            crate::evidence::hex(&named.version),
            named.under.render(),
            named.event,
            named.day.render(),
        ),
        CHANGE_CITE,
        match named.entry {
            // The kernel has given the accrual its one reversal already.
            Some(entry) if swept_at(db, entry, at)? => format!(
                "{or_later}`fa entry show {:032x}` shows the entry; its scheduled reversal is posted and does not free the activation",
                entry.0
            ),
            Some(entry) => {
                let last = last_reversal_at(db, entry, at)?;
                let reverse_first = if last == entry {
                    "if it is wrong, reverse it first".into()
                } else {
                    format!(
                        "its reversal was undone by entry {:032x}; if the first entry is wrong, reverse that one first",
                        last.0
                    )
                };
                format!(
                    "{or_later}`fa entry show {:032x}` shows the entry, and {reverse_first} and plan the change again",
                    entry.0
                )
            }
            None => {
                format!("{or_later}`fa rule list` shows the rule's activations and withdrawals")
            }
        },
    )))
}

fn displaces_otherwise(name: &str, from: DateDay) -> String {
    format!(
        "rule {name}: what this change would take back from {} on is not what its plan and approvals name",
        from.render()
    )
}

/// The refusal for a plan whose approvers saw another timeline than the one
/// the name has now.
fn timeline_moved(message: String) -> Refusal {
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        message,
        CHANGE_CITE,
        "the rule has changed since this plan was made: plan the same change again, read what it takes back now, and have the new plan approved",
    )
}

fn account_admits_unit(book: &BookContext, account: &AccountRow, unit: UnitId) -> bool {
    match account.unit_policy {
        UnitPolicy::AnyUnit => true,
        UnitPolicy::Single(allowed) => allowed == unit,
        UnitPolicy::AnyCurrency => book
            .units
            .get(unit)
            .is_some_and(|u| matches!(u.kind, UnitKind::Currency { .. })),
    }
}

fn unit_label(book: &BookContext, id: UnitId) -> String {
    book.units
        .get(id)
        .map_or_else(|| format!("unit#{}", id.0), |u| u.code.clone())
}

/// Why the account `code` cannot take a leg in each of `units` on every day
/// from `day` through `last` (`None`: without end): it is missing, a summary
/// account, not open all that time, or does not accept a unit.
fn account_problems(
    read_vertex: &mut impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
    book: &BookContext,
    code: &str,
    units: &BTreeSet<UnitId>,
    day: DateDay,
    last: Option<DateDay>,
) -> Result<Vec<String>, KernelError> {
    let row = read_vertex(account_vid(book.book_id, code))?
        .filter(|row| row.labels.contains(&label::ACCOUNT));
    let Some(row) = row else {
        return Ok(vec![format!(
            "account `{code}` does not exist in this book"
        )]);
    };
    let mut problems = Vec::new();
    let account = AccountRow::decode(&row)?;
    if !account.is_leaf {
        problems.push(format!(
            "account `{code}` ({}) is a summary account, not a posting leaf",
            account.name
        ));
    }
    let open = AccountEffectivity::decode_from_row(&row)?;
    if !open.is_effective_at(day) {
        problems.push(format!(
            "account `{code}` ({}) is not open on {} (opened: {}, closed: {})",
            account.name,
            day.render(),
            open.opened
                .map_or_else(|| "no date".to_string(), DateDay::render),
            open.closed
                .map_or_else(|| "no date".to_string(), DateDay::render),
        ));
    } else if let Some(closed) = open.closed
        && last.is_none_or(|last| last >= closed)
    {
        problems.push(format!(
            "account `{code}` ({}) is closed from {}, and the rule would stay in force after that",
            account.name,
            closed.render(),
        ));
    }
    for &unit in units {
        if !account_admits_unit(book, &account, unit) {
            let expected = match account.unit_policy {
                UnitPolicy::Single(u) => format!("only {}", unit_label(book, u)),
                UnitPolicy::AnyCurrency => "currency units only".into(),
                UnitPolicy::AnyUnit => "any unit".into(),
            };
            problems.push(format!(
                "account `{code}` does not accept unit `{}` (policy: {expected})",
                unit_label(book, unit)
            ));
        }
    }
    Ok(problems)
}

/// Verify every static dependency of `rule` against the book for an
/// activation `from` a day through `until` (`None`: without end), collecting
/// ALL problems at once (bead fa-r8zg.37): accounts (existence, posting leaf,
/// open all that time, unit policy), units (registered in `book.units`, and
/// the version in use all that time), dimensions (registered kind, existing
/// value, valid on `from`), and rounding laws (registered).
///
/// An account closes, and a unit gets a new version, only when no live rule
/// names it from then on (plan §10.3). An activation that reaches past such a
/// date would undo that check, so it asks the same question the other way
/// round (bead fa-w0nf).
///
/// When called inside a `WriteTxn` with `|vid| txn.vertex(db, vid)`, every
/// referenced account, unit and dimension-value vertex becomes a point-read
/// witness so a concurrent `close_account` triggers a First-Committer-Wins
/// conflict.
fn validate_rule_dependencies(
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
    book: &BookContext,
    rule: &CompiledRule,
    effective_from: DateDay,
    until: Option<DateDay>,
) -> Result<Option<Refusal>, KernelError> {
    let deps = rule.dependencies();
    let mut problems: Vec<String> = Vec::new();

    // 1. Registered units.
    for unit_spelling in &deps.units {
        if book.units.lookup(unit_spelling).is_none() {
            problems.push(format!(
                "unit `{unit_spelling}` is not registered in this book"
            ));
        }
    }

    let mut posted = BTreeSet::new();
    for (index, leg) in rule.legs().iter().enumerate() {
        if !posted.insert(leg.unit) {
            continue;
        }
        // One date decides each end: the first day for a version not in use
        // yet, the last for one that a newer version replaces.
        for day in [effective_from, until.unwrap_or(DateDay(i32::MAX))] {
            let refusal = crate::unit_evolution::check_unit_cutover_with(
                book,
                leg.unit,
                index,
                day,
                &mut read_vertex,
            )?;
            if let Some(refusal) = refusal {
                problems.push(refusal.message);
                break;
            }
        }
    }

    // Build per-account unit requirements from legs and declared authority grants.
    let mut account_units: BTreeMap<&str, BTreeSet<UnitId>> = BTreeMap::new();
    for leg in rule.legs() {
        account_units
            .entry(leg.account.as_str())
            .or_default()
            .insert(leg.unit);
    }
    if let RuleAuthority::Declared(grants) = rule.authority() {
        for grant in grants {
            account_units
                .entry(grant.account.as_str())
                .or_default()
                .insert(grant.ceiling.unit);
        }
    }

    // 2. Accounts: exist, posting leaf, open while in force, accept each unit.
    let no_units = BTreeSet::new();
    for code_str in &deps.accounts {
        problems.extend(account_problems(
            &mut read_vertex,
            book,
            code_str,
            account_units.get(code_str.as_str()).unwrap_or(&no_units),
            effective_from,
            until,
        )?);
    }

    // 3. Dimension kinds and values: registered kind, existing value, valid on effective_from.
    for (dim_name, val_code) in &deps.dimensions {
        let Some(kind) = dimension_kind(dim_name) else {
            problems.push(format!(
                "dimension `{dim_name}` (value `{val_code}`) is not a registered dimension kind"
            ));
            continue;
        };
        let vid = dimension_value_vid(book.book_id, kind.code, val_code);
        let Some(row) = read_vertex(vid)? else {
            problems.push(format!(
                "dimension value `{dim_name}={val_code}` does not exist in this book"
            ));
            continue;
        };
        if !row.labels.contains(&label::DIMENSION_VALUE) {
            problems.push(format!(
                "dimension value `{dim_name}={val_code}` does not exist in this book"
            ));
            continue;
        }
        let spec = DimensionValueSpec::decode(&bytes(
            &row,
            property::FA_PAYLOAD,
            "dimension_value.payload",
        )?)?;
        if spec.dimension != kind.code || spec.code != *val_code {
            return Err(corrupt("dimension value vertex differs from its address"));
        }
        if spec.valid_from.is_some_and(|from| effective_from < from)
            || spec.valid_to.is_some_and(|to| effective_from >= to)
        {
            problems.push(format!(
                "dimension value `{dim_name}={val_code}` is not effective on {} (valid_from: {:?}, valid_to: {:?})",
                effective_from.render(),
                spec.valid_from.map(DateDay::render),
                spec.valid_to.map(DateDay::render),
            ));
        }
    }

    // 4. Registered rounding laws.
    for law_name in &deps.laws {
        if !RoundingLaw::ALL.iter().any(|l| l.name() == law_name) {
            problems.push(format!(
                "rounding law `{law_name}` is not in the registered rounding laws"
            ));
        }
    }

    if problems.is_empty() {
        return Ok(None);
    }
    Ok(Some(Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        format!(
            "rule `{}` v{} cannot activate on {} ({} dependency problem(s)): {}",
            rule.name(),
            rule.version(),
            effective_from.render(),
            problems.len(),
            problems.join("; ")
        ),
        "plan §10.3 (every account, unit, dimension and law a rule names must exist and be admissible before activation)",
        "create or open the missing accounts/dimensions/units (fa chart open, fa dimension add), end the activation before an account closes or a unit changes (--until), or propose a revised rule version",
    )))
}

/// A rule has no way to name a rate yet, so every entry it derived in foreign
/// money would be refused (fa-r8zg.32). It is refused before it is in force.
/// The book's own currency is fixed at its creation.
fn refuse_foreign_legs<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    rule: &CompiledRule,
) -> Outcome<()> {
    let base_unit = crate::genesis::read_book_spec(db)?
        .ok_or_else(|| corrupt("the book root has no spec"))?
        .base_unit;
    Ok(crate::fx::refuse_foreign_money(
        rule.legs().iter().map(|leg| leg.unit),
        crate::fx::Unvalued::DERIVED,
        base_unit,
        &book.units,
    ))
}

/// Authority before any read (doctrine 8): the `PolicyControl`
/// `ActivateRule` row's preparer op, held by the acting principal for this
/// book and current at the head.
pub fn admit_rule_activation<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    let op = crate::policy::steward()?
        .transition_op("PolicyControl", "ActivateRule")
        .ok_or_else(|| {
            KernelError::Corrupt(
                "sod_policy.toml registers no PolicyControl ActivateRule rule; the activation is refused, never unconstrained".into(),
            )
        })?;
    if let Err(d) = fa_policy::admit_class(
        capability,
        &Intent {
            principal: capability.holder(),
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(crate::policy::refusal(&d)));
    }
    if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(()))
}

/// Plan activating the version `ir_digest` from `effective_from` under
/// `capability`: admitted first, then the version, its name's bindings, and
/// all rule dependencies are read at the head. Nothing is written; the commit
/// rechecks everything under point-read witnesses.
pub fn plan_rule_activation<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    ir_digest: &[u8; 32],
    effective_from: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Outcome<RuleActivationPlan> {
    plan_rule_activation_until(
        db,
        book,
        capability,
        ir_digest,
        effective_from,
        None,
        idempotency_key,
        description,
    )
}

/// Plan activating `ir_digest` over `[effective_from, effective_until]`
/// (inclusive when `effective_until` is `Some`, bead fa-r8zg.37).
#[allow(clippy::too_many_arguments)]
pub fn plan_rule_activation_until<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    ir_digest: &[u8; 32],
    effective_from: DateDay,
    effective_until: Option<DateDay>,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Outcome<RuleActivationPlan> {
    if let Err(r) = admit_rule_activation(db, book, capability)? {
        return Ok(Err(r));
    }
    if idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(activation_refusal(format!(
            "an idempotency key is at most {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
        ))));
    }
    let head = db.frontier()?;
    let Some(version) = rule_version_at(db, book, ir_digest, head)? else {
        return Ok(Err(unknown_version(ir_digest)));
    };
    let name = version.rule.name().to_string();
    let bindings = rule_name_at(db, book, &name, head)?
        .map(|(row, _)| row.bindings)
        .unwrap_or_default();
    if let Some(refusal) =
        binding_refusal(&bindings, &name, effective_from, effective_until, ir_digest)
    {
        return Ok(Err(refusal));
    }
    let plan = RuleActivationPlan {
        ir_digest: *ir_digest,
        rule_name: name,
        principal_ref: capability.holder(),
        effective_from,
        effective_until,
        idempotency_key: idempotency_key.to_vec(),
        description,
        displaces: RuleBindings(bindings.displaced_from(effective_from).to_vec()),
    };
    if let Some(refusal) =
        displacement_refusal(db, book, &plan.rule_name, &bindings, &plan.binding(), head)?
    {
        return Ok(Err(refusal));
    }
    if let Some(refusal) = validate_rule_dependencies(
        |vid| db.vertex(vid).map_err(Into::into),
        book,
        &version.rule,
        effective_from,
        effective_until,
    )? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = refuse_foreign_legs(db, book, &version.rule)? {
        return Ok(Err(refusal));
    }
    if plan.proposal(book).validate().is_err() {
        return Ok(Err(activation_refusal(
            "the planned activation is not a valid PolicyControl entry".into(),
        )));
    }
    Ok(Ok(plan))
}

/// Plan withdrawing `rule_name` from `effective_from` with a recorded `reason`
/// (bead fa-r8zg.37). Requires the same two approvals as activation.
#[allow(clippy::too_many_arguments)]
pub fn plan_rule_withdrawal<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    rule_name: &str,
    effective_from: DateDay,
    reason: &str,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Outcome<RuleWithdrawalPlan> {
    if let Err(r) = admit_rule_activation(db, book, capability)? {
        return Ok(Err(r));
    }
    if idempotency_key.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(activation_refusal(format!(
            "an idempotency key is at most {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
        ))));
    }
    let head = db.frontier()?;
    let bindings = rule_name_at(db, book, rule_name, head)?
        .map(|(row, _)| row.bindings)
        .unwrap_or_default();
    let ir_digest = match withdrawable(&bindings, rule_name, effective_from, reason) {
        Ok(version) => version,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let plan = RuleWithdrawalPlan {
        rule_name: rule_name.to_string(),
        ir_digest,
        principal_ref: capability.holder(),
        effective_from,
        reason: reason.to_string(),
        idempotency_key: idempotency_key.to_vec(),
        description,
        displaces: RuleBindings(bindings.displaced_from(effective_from).to_vec()),
    };
    if let Some(refusal) =
        displacement_refusal(db, book, rule_name, &bindings, &plan.binding(), head)?
    {
        return Ok(Err(refusal));
    }
    if plan.proposal(book).validate().is_err() {
        return Ok(Err(activation_refusal(
            "the planned withdrawal is not a valid PolicyControl entry".into(),
        )));
    }
    Ok(Ok(plan))
}

/// The refusal for an address the book holds no rule version at.
#[must_use]
pub fn unknown_version(ir_digest: &[u8; 32]) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!(
            "this book holds no rule version {}",
            crate::evidence::hex(ir_digest)
        ),
        "plan §10.6 (a rule is proposed as a version before it is activated)",
        "fa rule list names the versions; fa rule propose <file> journals one",
    )
}

/// Commit `plan` under `capability` and the cited `approvals`: one commit of
/// the `PolicyControl` record and the rule name's bindings, compare-and-set
/// from the value this transaction witnessed. The plan's principal must be
/// the capability's holder; the version must be this book's and still the
/// plan's rule; the bindings the activation displaces must be exactly the
/// plan's, and none of them used since; and the approvals must satisfy the
/// `rule-activate` SoD rule over exactly the plan's proposal. The same plan
/// committed again returns the recorded activation.
pub async fn activate_rule_version<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    plan: RuleActivationPlan,
    approvals: Vec<ApprovalRef>,
) -> Outcome<RuleActivated> {
    if let Err(r) = admit_rule_activation(db, book, capability)? {
        return Ok(Err(r));
    }
    let principal = capability.holder();
    if plan.principal_ref != principal {
        return Ok(Err(activation_refusal(format!(
            "the plan was prepared by principal {:032x}, not by the committing principal {:032x}; plan the activation as the principal who commits it",
            plan.principal_ref.0, principal.0
        ))));
    }
    let proposal = plan.proposal(book);
    if proposal.validate().is_err() {
        return Ok(Err(activation_refusal(
            "the planned activation is not a valid PolicyControl entry".into(),
        )));
    }
    let proposal_digest = proposal.proposal_digest()?;
    let evid = entry_vid(
        book.book_id,
        &principal.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let binding = plan.binding();
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        principal,
        &proposal.idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        let recorded_at = row.created_at;
        if stored.proposal_digest != proposal_digest
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "this activation's identity holds different content; the recorded entry is {:032x}",
                    row.vid.0
                ),
                "FA-INV-09",
                "commit the identical plan to get its recorded outcome, or plan the activation under a new --key",
            )));
        }
        // The proposal binds the immutable IR digest, not the plan's redundant
        // rule name. Authenticate that name against the version visible when
        // this activation published, independently of today's name bindings.
        let Some(version) = rule_version_at(db, book, &plan.ir_digest, recorded_at)? else {
            return Ok(Err(crate::outcome::key_conflict()));
        };
        if version.rule.name() != plan.rule_name {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        return Ok(Ok(RuleActivated {
            rule_name: version.rule.name().to_string(),
            binding,
            control_entry: evid,
            recorded_at,
            approvals: stored.approvals.len(),
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let version_vid = rule_version_vid(book.book_id, &plan.ir_digest);
    let version = match txn.vertex(db, version_vid)? {
        Some(row) => RuleVersionRow::read_staged(&txn, db, &row, book)?,
        None => None,
    };
    let Some(version) = version else {
        txn.abort();
        return Ok(Err(unknown_version(&plan.ir_digest)));
    };
    if version.rule.name() != plan.rule_name {
        txn.abort();
        return Ok(Err(activation_refusal(format!(
            "version {} is rule {}, not {}",
            crate::evidence::hex(&plan.ir_digest),
            version.rule.name(),
            plan.rule_name
        ))));
    }
    let name_vid = rule_name_vid(book.book_id, &plan.rule_name);
    let name_row = txn.vertex(db, name_vid)?;
    let witnessed = txn.vertex_scalar(db, name_vid, property::FA_PAYLOAD)?;
    let bindings = match &name_row {
        Some(row) => {
            RuleNameRow::decode(row)?
                .ok_or_else(|| corrupt("a rule name address holds another vertex"))?
                .bindings
        }
        None => RuleBindings::default(),
    };
    if let Some(refusal) = binding_refusal(
        &bindings,
        &plan.rule_name,
        plan.effective_from,
        plan.effective_until,
        &plan.ir_digest,
    ) {
        txn.abort();
        return Ok(Err(refusal));
    }
    if bindings.displaced_from(plan.effective_from) != plan.displaces.0 {
        txn.abort();
        return Ok(Err(timeline_moved(displaces_otherwise(
            &plan.rule_name,
            plan.effective_from,
        ))));
    }
    if let Some(refusal) =
        displacement_refusal(db, book, &plan.rule_name, &bindings, &binding, txn.basis())?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(refusal) = validate_rule_dependencies(
        |vid| txn.vertex(db, vid).map_err(Into::into),
        book,
        &version.rule,
        plan.effective_from,
        plan.effective_until,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(refusal) = refuse_foreign_legs(db, book, &version.rule)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let key = fa_policy::sod::control_key("PolicyControl", None, "ActivateRule");
    let preparer = Party::for_capability(principal, capability);
    if let Err(r) = crate::policy::authorize_approvals(
        &txn,
        db,
        book,
        &approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let cited = approvals.len();
    let entry = proposal.seal(approvals, None)?;
    let bindings = bindings.changed_by(binding.clone());
    let encoded = scalar_bytes("rule_name._fa_payload", bindings.encode()?)?;
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    if name_row.is_some() {
        in_book.compare_and_set_vertex_property(
            name_vid,
            property::FA_PAYLOAD,
            witnessed,
            encoded,
            WriteMismatchPolicy::AbortWrite,
        );
    } else {
        let mut props = vec![
            (
                property::BOOK_ID,
                scalar_bytes("book_id", book.book_id.0.to_vec())?,
            ),
            (property::NAME, scalar_text("name", &plan.rule_name)?),
            (property::FA_PAYLOAD, encoded),
        ];
        props.sort_by_key(|(k, _)| k.0);
        in_book.create_vertex(name_vid, vec![label::RULE_NAME], props);
        in_book.add_edge(
            edge_id(relation::IN_BOOK, name_vid, book_root()),
            name_vid,
            book_root(),
            vec![],
        );
    }
    if let Err(error) = txn.write(db, in_book) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(RuleActivated {
            rule_name: plan.rule_name,
            binding,
            control_entry: evid,
            recorded_at,
            approvals: cited,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a rule activation witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "plan the activation again against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the rule name binding changed concurrently before activation commit",
                "FG-LAW-FCW-01",
                "plan the activation again against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a concurrent activation collided on its identity",
            "FA-INV-09",
            "commit the identical plan again to get its recorded outcome",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Commit a planned withdrawal under `capability` and two approvals (bead
/// fa-r8zg.37): journals the `PolicyControl` withdrawal record and CAS-updates
/// the `RuleName` vertex's bindings timeline so dates on or after
/// `plan.effective_from` have no version in force until an activation recorded
/// after it. The bindings it displaces must be exactly the plan's, and none of
/// them used since.
pub async fn withdraw_rule_name<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    plan: RuleWithdrawalPlan,
    approvals: Vec<ApprovalRef>,
) -> Outcome<RuleWithdrawn> {
    if let Err(r) = admit_rule_activation(db, book, capability)? {
        return Ok(Err(r));
    }
    let principal = capability.holder();
    if plan.principal_ref != principal {
        return Ok(Err(activation_refusal(format!(
            "the withdrawal plan was prepared by principal {:032x}, not by the committing principal {:032x}; plan the withdrawal as the principal who commits it",
            plan.principal_ref.0, principal.0
        ))));
    }
    let proposal = plan.proposal(book);
    if proposal.validate().is_err() {
        return Ok(Err(activation_refusal(
            "the planned withdrawal is not a valid PolicyControl entry".into(),
        )));
    }
    let proposal_digest = proposal.proposal_digest()?;
    let evid = entry_vid(
        book.book_id,
        &principal.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    let binding = plan.binding();
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        principal,
        &proposal.idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        let recorded_at = row.created_at;
        if stored.proposal_digest != proposal_digest
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "this withdrawal's identity holds different content; the recorded entry is {:032x}",
                    row.vid.0
                ),
                "FA-INV-09",
                "commit the identical plan to get its recorded outcome, or plan the withdrawal under a new --key",
            )));
        }
        return Ok(Ok(RuleWithdrawn {
            rule_name: plan.rule_name,
            binding,
            control_entry: evid,
            recorded_at,
            approvals: stored.approvals.len(),
            already_recorded: true,
        }));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let name_vid = rule_name_vid(book.book_id, &plan.rule_name);
    let Some(name_row) = txn.vertex(db, name_vid)? else {
        txn.abort();
        return Ok(Err(activation_refusal(format!(
            "rule {} has never been activated; nothing to withdraw",
            plan.rule_name
        ))));
    };
    let witnessed = txn.vertex_scalar(db, name_vid, property::FA_PAYLOAD)?;
    let bindings = RuleNameRow::decode(&name_row)?
        .ok_or_else(|| corrupt("a rule name address holds another vertex"))?
        .bindings;
    match withdrawable(
        &bindings,
        &plan.rule_name,
        plan.effective_from,
        &plan.reason,
    ) {
        Ok(version) if version == plan.ir_digest => {}
        Ok(version) => {
            txn.abort();
            return Ok(Err(timeline_moved(format!(
                "a withdrawal of rule {} from {} now takes version {} out of force, but this plan and its approvals withdraw version {}",
                plan.rule_name,
                plan.effective_from.render(),
                crate::evidence::hex(&version),
                crate::evidence::hex(&plan.ir_digest),
            ))));
        }
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    }
    if bindings.displaced_from(plan.effective_from) != plan.displaces.0 {
        txn.abort();
        return Ok(Err(timeline_moved(displaces_otherwise(
            &plan.rule_name,
            plan.effective_from,
        ))));
    }
    if let Some(refusal) =
        displacement_refusal(db, book, &plan.rule_name, &bindings, &binding, txn.basis())?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    let key = fa_policy::sod::control_key("PolicyControl", None, "ActivateRule");
    let preparer = Party::for_capability(principal, capability);
    if let Err(r) = crate::policy::authorize_approvals(
        &txn,
        db,
        book,
        &approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let cited = approvals.len();
    let entry = proposal.seal(approvals, None)?;
    let bindings = bindings.changed_by(binding.clone());
    let encoded = scalar_bytes("rule_name._fa_payload", bindings.encode()?)?;
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    in_book.compare_and_set_vertex_property(
        name_vid,
        property::FA_PAYLOAD,
        witnessed,
        encoded,
        WriteMismatchPolicy::AbortWrite,
    );
    if let Err(error) = txn.write(db, in_book) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(RuleWithdrawn {
            rule_name: plan.rule_name,
            binding,
            control_entry: evid,
            recorded_at,
            approvals: cited,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a rule withdrawal witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "plan the withdrawal again against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the rule name binding changed concurrently before withdrawal commit",
                "FG-LAW-FCW-01",
                "plan the withdrawal again against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a concurrent withdrawal collided on its identity",
            "FA-INV-09",
            "commit the identical plan again to get its recorded outcome",
        ))),
        Err(error) => Err(error.into()),
    }
}

// ---- Rule-derived entries (plan §10.3; FA-INV-05 rule-reproduction) -----

const DERIVATION_CITE: &str = "plan §10.3, FA-INV-05 rule-reproduction (an entry records which version derived it from which event and inputs; re-running the version reproduces it)";

fn derivation_refusal(message: String, fix: &str) -> Refusal {
    Refusal::new(
        code::CANON_RULE,
        exit::REFUSAL,
        message,
        DERIVATION_CITE,
        fix,
    )
}

/// The legs `derivation` posts in this book for the legal entity `entity`
/// ([`crate::entity::event_posting_entity`]): each account by its code, each
/// dimension tag as its registered dimension id and the value's identity,
/// ascending by dimension id. The kernel judges the accounts and values as
/// for any posting.
pub fn derived_legs(
    book: &BookContext,
    derivation: &Derivation,
    entity: Option<VId>,
) -> Result<Vec<LegPayload>, Refusal> {
    let mut legs = Vec::with_capacity(derivation.legs.len());
    for leg in &derivation.legs {
        let mut dimension_set = Vec::with_capacity(leg.dims.len() + 1);
        dimension_set.extend(entity.map(|value| (fa_model::LEGAL_ENTITY_DIMENSION, value)));
        for (dimension, code) in &leg.dims {
            let Some(kind) = fa_model::dimension_kind(dimension) else {
                return Err(derivation_refusal(
                    format!("the rule tags `{dimension}`, which is not a registered dimension"),
                    "revise the rule's dims",
                ));
            };
            dimension_set.push((
                kind.id,
                fa_model::dimension_value_vid(book.book_id, kind.code, code),
            ));
        }
        dimension_set.sort_by_key(|(id, _)| *id);
        legs.push(LegPayload {
            side: leg.side,
            account_ref: fa_model::account_vid(book.book_id, &leg.account),
            amount: leg.amount,
            base_amount: None,
            dimension_set,
            memo: None,
            settles: Vec::new(),
        });
    }
    Ok(legs)
}

/// What a rule-derived entry asserts: the version, the event, the inputs'
/// canonical bytes and the derivation they give.
pub struct RuleDerivation<'a> {
    pub rule: &'a CompiledRule,
    pub event: VId,
    /// The company the event names, for which every leg posts
    /// ([`crate::entity::event_posting_entity`]). The rule's text names none,
    /// so one rule serves every company of a book.
    pub entity: Option<VId>,
    pub inputs: &'a [u8],
    pub derivation: &'a Derivation,
    /// The cited event's evidence, which the entry carries as its own.
    pub evidence: &'a [fa_model::EvidenceRef],
}

/// The proposal a rule derivation posts, in the class the rule produces
/// (Original or Adjusting): the derived legs at the derivation's effective
/// date, its origin naming the version, event and inputs digest, and the
/// inputs themselves in extension 32 so the kernel can re-run it. Its
/// evidence is the cited event's. It claims the event for the rule's name,
/// so the event is derived once under it (bead fa-r8zg.38).
pub fn rule_derived_proposal(
    book: &BookContext,
    derived: &RuleDerivation<'_>,
    principal: VId,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> Result<EntryPayload, Refusal> {
    // Derivation is a public value and may have been assembled by an embedded
    // caller. Enforce the immutable grant here as well as in evaluation and
    // commit-time reproduction; constructing a proposal is not a way around
    // the rule's account, dimension, unit or aggregate-cell ceiling.
    fa_canon::validate_authority(derived.rule, derived.derivation).map_err(|error| {
        evaluation_refusal(
            book,
            derived.rule,
            &format!("{:032x}", derived.event.0),
            &error,
        )
    })?;
    if derived.derivation.legs.is_empty() {
        return Err(derivation_refusal(
            format!(
                "every leg of rule {} v{} comes to zero for event {:032x}, so there is no entry to post",
                derived.rule.name(),
                derived.rule.version(),
                derived.event.0
            ),
            "fa rule derive --event <event>, without --dry-run or --draft, records that the rule ran and produced no entry",
        ));
    }
    let legs = derived_legs(book, derived.derivation, derived.entity)?;
    let unit_totals = EntryPayload::fold_unit_totals(&legs).map_err(|e| {
        derivation_refusal(
            format!("the derived legs do not fold: {e}"),
            "revise the rule",
        )
    })?;
    let claim = derivation_claim(
        book,
        derived.rule,
        derived.event,
        fa_model::DocumentPlaceAction::Plain,
    );
    let extensions =
        derived_extensions(derived.derivation, derived.inputs, &claim).map_err(|error| {
            derivation_refusal(
                format!("the entry cannot name the rule and event it derives: {error}"),
                "fa rule derive --event <event>",
            )
        })?;
    Ok(EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: derived.rule.produces().entry_class(),
        effective_date: derived.derivation.effective,
        document_date: None,
        description,
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Rule {
            rule_version_oid: Oid(derived.rule.ir_digest()),
            event_ref: derived.event,
            inputs_digest: derived.derivation.inputs_digest,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: {
            let mut evidence = derived.evidence.to_vec();
            evidence.sort_unstable();
            evidence.dedup();
            evidence
        },
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    })
}

/// What a derived entry is the entry of: this event under this rule's name,
/// whichever version ran, so a second derivation is refused like a second
/// entry of one bill.
fn derivation_claim(
    book: &BookContext,
    rule: &CompiledRule,
    event: VId,
    place: fa_model::DocumentPlaceAction,
) -> fa_model::DocumentClaimExtension {
    fa_model::DocumentClaimExtension {
        identity: fa_model::DocumentIdentity::RuleDerivation {
            event,
            rule: rule_name_vid(book.book_id, rule.name()),
        },
        action: place,
        duplicate_reason: None,
    }
}

/// The extensions a derivation determines, in tag order: the reversal an
/// Adjusting rule schedules (`fa:auto-reverse:v1`, exact negation), the
/// recorded inputs (extension 32), and the rule and event the entry is for
/// (extension 48).
fn derived_extensions(
    derivation: &Derivation,
    inputs: &[u8],
    claim: &fa_model::DocumentClaimExtension,
) -> Result<Vec<(u16, Vec<u8>)>, fa_model::EncodeError> {
    let mut extensions = Vec::new();
    if let Some(reverse_on) = derivation.reverse_on {
        extensions.push((
            fa_model::entry::AUTO_REVERSE_EXTENSION,
            crate::schedule::auto_reverse_bytes(reverse_on, crate::schedule::RULE_EXACT_NEGATION),
        ));
    }
    extensions.push((fa_model::entry::RULE_INPUTS_EXTENSION, inputs.to_vec()));
    extensions.push((fa_model::entry::DOCUMENT_CLAIM_EXTENSION, claim.encode()?));
    Ok(extensions)
}

/// The version `digest` and its name's bindings, both witnessed by `txn`.
fn witnessed_version<V: Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    digest: &[u8; 32],
) -> Outcome<(RuleVersionRow, RuleBindings)> {
    let version = match txn.vertex(db, rule_version_vid(book.book_id, digest))? {
        Some(row) => RuleVersionRow::read_staged(txn, db, &row, book)?,
        None => None,
    };
    let Some(version) = version else {
        return Ok(Err(derivation_refusal(
            format!(
                "the entry names rule version {}, which this book does not hold",
                crate::evidence::hex(digest)
            ),
            "derive entries with fa rule derive from a proposed and activated version",
        )));
    };
    let bindings = match txn.vertex(db, rule_name_vid(book.book_id, version.rule.name()))? {
        Some(row) => {
            RuleNameRow::decode(&row)?
                .ok_or_else(|| corrupt("a rule name address holds another vertex"))?
                .bindings
        }
        None => RuleBindings::default(),
    };
    Ok(Ok((version, bindings)))
}

/// Refuse unless `rule` is the version its name has in force on `day`.
fn require_in_force(
    rule: &CompiledRule,
    bindings: &RuleBindings,
    day: DateDay,
) -> Result<(), Refusal> {
    let digest = rule.ir_digest();
    if bindings.in_force(day) == Some(digest) {
        return Ok(());
    }
    let (name, version, day_text) = (rule.name(), crate::evidence::hex(&digest), day.render());
    Err(derivation_refusal(
        match bindings.lapsed(day) {
            Some((_, how)) => format!(
                "no rule in force: rule {name} {how}; cannot post version {version} on {day_text}"
            ),
            None => format!(
                "no rule in force: rule {name} is not in force at version {version} on {day_text}"
            ),
        },
        "fa rule list shows the version in force on each date; activate the version (fa rule activate) or derive with the one in force",
    ))
}

/// The recorded event at `event`, witnessed by `txn`.
fn witnessed_event<V: Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    event: VId,
) -> Outcome<fa_model::EventSpec> {
    match txn.vertex(db, event)? {
        Some(row) if row.labels.contains(&label::EVENT) => {
            let payload = bytes(&row, property::FA_PAYLOAD, "event._fa_payload")?;
            Ok(Ok(fa_model::EventSpec::decode(&payload)
                .map_err(|e| corrupt(format!("event payload: {e}")))?))
        }
        _ => Ok(Err(derivation_refusal(
            format!("the cited event {:032x} is not in this book", event.0),
            "fa event list names the recorded events",
        ))),
    }
}

// ---- A run without an entry (plan §10.3; bead fa-r8zg.37) ---------------

/// The `SchemaChange` subkind of a rule version's run over an event whose
/// legs all came to zero. A full discount is a normal event with no entry.
pub const SCHEMA_CHANGE_RULE_NO_ENTRY: u16 = 34;
const NO_ENTRY_FORMAT: &[u8] = b"fa:rule-no-entry:v1";

/// What re-runs a derivation that produced no entry: the event, the version
/// and the rule's canonical inputs, as a derived entry's origin and
/// extension 32 keep them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleNoEntrySpec {
    pub event: VId,
    pub ir_digest: [u8; 32],
    pub inputs: Vec<u8>,
}

impl RuleNoEntrySpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(NO_ENTRY_FORMAT)
            .u128(self.event.0)
            .fixed(&self.ir_digest)
            .bytes(&self.inputs);
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let bad = |error: fa_model::DecodeError| corrupt(format!("run without an entry: {error}"));
        let mut r = Reader::new(encoded);
        if r.fixed::<{ NO_ENTRY_FORMAT.len() }>("run format")
            .map_err(bad)?
            .as_slice()
            != NO_ENTRY_FORMAT
        {
            return Err(corrupt("unknown encoding of a run without an entry"));
        }
        let spec = Self {
            event: VId(r.u128("run event").map_err(bad)?),
            ir_digest: r.fixed::<32>("run rule version").map_err(bad)?,
            inputs: r
                .bytes(MAX_RULE_VERSION_BYTES, "run inputs")
                .map_err(bad)?
                .to_vec(),
        };
        r.finish().map_err(bad)?;
        Ok(spec)
    }
}

/// A recorded run without an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleNoEntryRow {
    pub spec: RuleNoEntrySpec,
    pub recorded_at: CommitSeq,
}

impl RuleNoEntryRow {
    fn decode(row: &VertexRow, book: &BookContext) -> Result<Self, KernelError> {
        let payload = bytes(row, property::FA_PAYLOAD, "rule_no_entry._fa_payload")?;
        let spec = RuleNoEntrySpec::decode(&payload)?;
        if row.labels.as_slice() != [label::RULE_NO_ENTRY]
            || bytes(row, property::BOOK_ID, "rule_no_entry.book_id")? != book.book_id.0
            || fa_model::rule_no_entry_vid(book.book_id, spec.event, &spec.ir_digest) != row.vid
        {
            return Err(corrupt(
                "a run without an entry has another run's label, book or address",
            ));
        }
        Ok(Self {
            spec,
            recorded_at: row.created_at,
        })
    }
}

/// The run of `ir_digest` over `event` that produced no entry, if one is
/// recorded at `at`.
pub fn rule_no_entry_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    event: VId,
    ir_digest: &[u8; 32],
    at: CommitSeq,
) -> Result<Option<RuleNoEntryRow>, KernelError> {
    db.vertex_at(
        fa_model::rule_no_entry_vid(book.book_id, event, ir_digest),
        at,
    )?
    .map(|row| RuleNoEntryRow::decode(&row, book))
    .transpose()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleNoEntryRecorded {
    pub recorded_at: CommitSeq,
    /// True when the run was already on record and nothing was written.
    pub already_recorded: bool,
}

/// Record that a rule version ran over an event and produced no entry, under
/// the authority a derived posting needs. The kernel re-runs the version over
/// the witnessed event: it must be in force on the derivation's effective
/// date and every leg must come to zero. One version is recorded at most once
/// per event; the same run again writes nothing, whoever asks.
pub async fn record_rule_no_entry<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    spec: &RuleNoEntrySpec,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<RuleNoEntryRecorded> {
    let principal = capability.holder();
    if let Err(refusal) = authorize_automatic_rules(db, book, capability, None)? {
        return Ok(Err(refusal));
    }
    if let Err(denial) = fa_policy::admit_within_class(
        capability,
        &Intent {
            principal,
            trunk: true,
            op: Op::Post,
            book: book.book_id,
            legs: &[],
        },
        &Reach::whole_book(true),
        None,
        EntryClass::SCHEMA_CONTROL,
    ) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    let run_vid = fa_model::rule_no_entry_vid(book.book_id, spec.event, &spec.ir_digest);
    if let Some(row) = txn.vertex(db, run_vid)? {
        txn.abort();
        let recorded = RuleNoEntryRow::decode(&row, book)?;
        if recorded.spec != *spec {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "rule version {} already ran over event {:032x} with other inputs and produced no entry (sequence {})",
                    crate::evidence::hex(&spec.ir_digest),
                    spec.event.0,
                    recorded.recorded_at.0
                ),
                "FA-INV-09",
                "the recorded run stands; derive again only with inputs that produce an entry",
            )));
        }
        return Ok(Ok(RuleNoEntryRecorded {
            recorded_at: recorded.recorded_at,
            already_recorded: true,
        }));
    }
    if let Err(refusal) = reproduces_no_entry(&txn, db, book, spec)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let encoded = spec.encode()?;
    let entry = schema_control_proposal(
        book,
        SCHEMA_CHANGE_RULE_NO_ENTRY,
        encoded.clone(),
        principal,
        DateDay(0),
        key,
        description,
    )
    .seal(Vec::new(), None)?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    match crate::outcome::witness_control_record(
        &mut txn,
        db,
        ctx,
        book,
        principal,
        key,
        evid,
        EntryClass::SCHEMA_CONTROL,
    )
    .await?
    {
        Ok(None) => {}
        // The run is not on record, so this key recorded something else.
        Ok(Some(_)) => {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records different content",
                "FA-INV-09",
                "use a new key for this derivation",
            )));
        }
        Err(refusal) => {
            txn.abort();
            return Ok(Err(refusal));
        }
    }
    let mut props = vec![
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (
            property::FA_PAYLOAD,
            scalar_bytes("rule_no_entry._fa_payload", encoded)?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(
        evid,
        vec![label::ENTRY],
        crate::entry_storage::stored_mirrors(&entry)?,
    );
    crate::entry_storage::stage(&ctx.query(), &mut in_book, &entry, evid)?;
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    in_book.create_vertex(run_vid, vec![label::RULE_NO_ENTRY], props);
    in_book.add_edge(
        edge_id(relation::IN_BOOK, run_vid, book_root()),
        run_vid,
        book_root(),
        vec![],
    );
    if let Err(error) = txn.write_ordered(db, vec![in_book]) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(RuleNoEntryRecorded {
            recorded_at,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a rule derivation witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "derive again against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "a concurrent derivation recorded the same run",
            "FA-INV-09",
            "derive again to get its recorded outcome",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// An event has one derived entry per rule name, or a record that there is
/// none. `live` is the entry that stands for it now, if any.
fn has_no_entry(event: &str, rule: &CompiledRule, live: Option<EntryRef>) -> Result<(), Refusal> {
    let Some(entry) = live else {
        return Ok(());
    };
    Err(Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!(
            "rule {} already has entry {:032x} for event {event}, so a run that comes to zero cannot stand beside it",
            rule.name(),
            entry.vid.0
        ),
        DERIVATION_CITE,
        format!(
            "`fa entry show {:032x}` shows it. If the event should have no entry, reverse that one, then derive again",
            entry.vid.0
        ),
    ))
}

/// Refuse unless a run of `rule` over `event` that comes to zero on `day`
/// could be recorded at `at`: the version is in force and no entry of its name
/// stands for the event. Planning asks this before it promises such a run;
/// [`record_rule_no_entry`] asks again inside its transaction.
pub fn admits_no_entry_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    rule: &CompiledRule,
    event: &crate::rea::EventRow,
    day: DateDay,
    at: CommitSeq,
) -> Outcome<()> {
    let bindings = match db.vertex_at(rule_name_vid(book.book_id, rule.name()), at)? {
        Some(row) => {
            RuleNameRow::decode(&row)?
                .ok_or_else(|| corrupt("a rule name address holds another vertex"))?
                .bindings
        }
        None => RuleBindings::default(),
    };
    if let Err(refusal) = require_in_force(rule, &bindings, day) {
        return Ok(Err(refusal));
    }
    let claim = derivation_claim(book, rule, event.vid, fa_model::DocumentPlaceAction::Plain);
    let live = crate::outcome::document_claim::read_claim_state(db, book, &claim.identity, at)?
        .and_then(|state| state.live_entries().first().copied());
    Ok(has_no_entry(&event.spec.code, rule, live))
}

/// Re-run `spec` over its witnessed sources and refuse unless the version is
/// in force, every leg comes to zero, and no entry of the rule stands for the
/// event.
fn reproduces_no_entry<V: Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    spec: &RuleNoEntrySpec,
) -> Outcome<()> {
    let (version, bindings) = match witnessed_version(txn, db, book, &spec.ir_digest)? {
        Ok(found) => found,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let event = match witnessed_event(txn, db, spec.event)? {
        Ok(event) => event,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let rule = &version.rule;
    let derivation = match fa_canon::decode_inputs(rule, &spec.inputs)
        .and_then(|inputs| fa_canon::evaluate(rule, &event, &inputs))
    {
        Ok(derivation) => derivation,
        Err(error) => return Ok(Err(evaluation_refusal(book, rule, &event.code, &error))),
    };
    if let Err(refusal) = require_in_force(rule, &bindings, derivation.effective) {
        return Ok(Err(refusal));
    }
    if !derivation.legs.is_empty() {
        return Ok(Err(derivation_refusal(
            format!(
                "rule {} v{} derives {} legs from event {}, so its run has an entry",
                rule.name(),
                rule.version(),
                derivation.legs.len(),
                event.code
            ),
            "post the entry with fa rule derive",
        )));
    }
    let claim = derivation_claim(book, rule, spec.event, fa_model::DocumentPlaceAction::Plain);
    let live = crate::outcome::document_claim::live_entries_in_txn(txn, db, book, &claim.identity)?;
    Ok(has_no_entry(&event.code, rule, live.first().copied()))
}

/// Why `derived`, recorded at `recorded`, cannot stand again by reversing
/// `reversal`, which holds it reversed: a rule derived it, and its activation
/// has been taken back since (bead fa-w0nf). A change may take an activation
/// back once its entries are reversed; an entry that came back afterwards would
/// have no place on its name's timeline. An activation that was only cut short
/// is still there, as for an entry that was never reversed.
pub(crate) fn revival_refusal<V: Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    derived: &EntryPayload,
    recorded: CommitSeq,
    reversal: VId,
) -> Result<Option<Refusal>, KernelError> {
    let EntryOrigin::Rule {
        rule_version_oid,
        event_ref,
        ..
    } = &derived.origin
    else {
        return Ok(None);
    };
    let (version, bindings) = match witnessed_version(txn, db, book, &rule_version_oid.0)? {
        Ok(found) => found,
        Err(refusal) => return Ok(Some(refusal)),
    };
    let day = derived.effective_date;
    let Err(refusal) = require_in_force(&version.rule, &bindings, day) else {
        return Ok(None);
    };
    let timelines = timelines_to(db, book, version.rule.name(), txn.basis())?;
    if activations_since(&timelines, &rule_version_oid.0, day, recorded)
        .iter()
        .any(|activation| bindings.0.contains(activation))
    {
        return Ok(None);
    }
    let event = match witnessed_event(txn, db, *event_ref)? {
        Ok(event) => event,
        Err(refusal) => return Ok(Some(refusal)),
    };
    let in_force = match bindings.in_force(day) {
        Some(digest) => match witnessed_version(txn, db, book, &digest)? {
            Ok((now, _)) => Some((digest, now)),
            Err(refusal) => return Ok(Some(refusal)),
        },
        None => None,
    };
    let fix = match in_force {
        // A later version of the name may read another kind of event.
        Some((digest, now)) if now.rule.event() == event.kind => {
            let mut command = format!(
                "fa rule derive --rule {} --event {:032x} --after-reversal {:032x}",
                crate::evidence::hex(&digest),
                event_ref.0,
                reversal.0
            );
            for input in now.rule.inputs() {
                command.push_str(&format!(" --input {}=<value>", input.name));
            }
            format!(
                "leave the entry reversed; `{command}` derives the event again under the version in force on {}",
                day.render()
            )
        }
        _ => format!(
            "leave the entry reversed; `fa rule list` shows the rule's activations and withdrawals, and none puts a version for {} events in force on {}. The event can be derived again once one does",
            event.kind.name(),
            day.render()
        ),
    };
    Ok(Some(derivation_refusal(
        format!(
            "this reversal would make the entry for event {} stand again, and the activation it was derived under has been taken back since: {}",
            event.code, refusal.message
        ),
        &fix,
    )))
}

/// FA-INV-05 `rule-reproduction`, judged inside the posting transaction:
/// the entry is admitted only when its rule version is this book's and in
/// force (by its name's witnessed bindings) on the entry's effective date,
/// and re-running it over the witnessed cited event with the recorded
/// inputs reproduces everything a derivation determines: the legs, the
/// effective date and the class, the cited event's evidence, the reversal an
/// Adjusting rule schedules, and nothing a rule does not derive (no other
/// extension, supersession, pending block,
/// control, document date, period override, base totals, external ids or
/// tags). Only the description, key and author are the poster's.
pub(crate) fn verify_rule_origin<V: Vfs + Clone>(
    txn: &fgdb::WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    proposal: &EntryPayload,
) -> Outcome<()> {
    let EntryOrigin::Rule {
        rule_version_oid,
        event_ref,
        inputs_digest,
    } = &proposal.origin
    else {
        return Ok(Ok(()));
    };
    let digest = rule_version_oid.0;
    let (version, bindings) = match witnessed_version(txn, db, book, &digest)? {
        Ok(found) => found,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let rule = &version.rule;
    if let Err(refusal) = require_in_force(rule, &bindings, proposal.effective_date) {
        return Ok(Err(refusal));
    }
    let event = match witnessed_event(txn, db, *event_ref)? {
        Ok(event) => event,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let Some((_, recorded)) = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::RULE_INPUTS_EXTENSION)
    else {
        return Ok(Err(derivation_refusal(
            "a rule-derived entry records its inputs (extension 32)".into(),
            "derive entries with fa rule derive",
        )));
    };
    if domain_digest(fa_canon::CANON_INPUTS_DOMAIN, &[recorded]) != *inputs_digest {
        return Ok(Err(derivation_refusal(
            "the recorded inputs do not digest to the entry's inputs_digest".into(),
            "derive entries with fa rule derive",
        )));
    }
    let derivation = fa_canon::decode_inputs(rule, recorded)
        .and_then(|inputs| fa_canon::evaluate(rule, &event, &inputs));
    let derivation = match derivation {
        Ok(derivation) => derivation,
        Err(error) => return Ok(Err(evaluation_refusal(book, rule, &event.code, &error))),
    };
    // The kernel's own account checks know only leg numbers and addresses.
    // Here the rule and its account codes are at hand, so the refusal names
    // them, all at once (bead fa-r8zg.37).
    let mut accounts: BTreeMap<&str, BTreeSet<UnitId>> = BTreeMap::new();
    for leg in &derivation.legs {
        accounts
            .entry(leg.account.as_str())
            .or_default()
            .insert(leg.amount.unit);
    }
    let mut problems = Vec::new();
    for (code, units) in &accounts {
        problems.extend(account_problems(
            &mut |vid| Ok(txn.vertex(db, vid)?),
            book,
            code,
            units,
            derivation.effective,
            Some(derivation.effective),
        )?);
    }
    if !problems.is_empty() {
        return Ok(Err(derivation_refusal(
            format!(
                "rule {} v{} cannot post event {} on {}: {}",
                rule.name(),
                rule.version(),
                event.code,
                derivation.effective.render(),
                problems.join("; ")
            ),
            "open or add the account (fa chart open, fa chart import), or activate a revised rule version (fa rule propose, fa rule activate)",
        )));
    }
    // A book's companies are declared in its immutable genesis spec.
    let declared =
        crate::genesis::read_book_spec(db)?.ok_or_else(|| corrupt("the book root has no spec"))?;
    let expected = match crate::entity::event_posting_entity(&declared, &event)
        .and_then(|entity| derived_legs(book, &derivation, entity))
    {
        Ok(legs) => legs,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if derivation.effective != proposal.effective_date || expected != proposal.legs {
        return Ok(Err(derivation_refusal(
            format!(
                "the entry's legs or effective date are not what rule {} v{} ({}) derives from event {} with its recorded inputs",
                rule.name(),
                rule.version(),
                crate::evidence::hex(&digest),
                event.code
            ),
            "derive the entry with fa rule derive, which posts exactly the rule's legs",
        )));
    }
    if proposal.class != rule.produces().entry_class() {
        return Ok(Err(derivation_refusal(
            format!(
                "rule {} v{} produces {} entries, and this entry is another class",
                rule.name(),
                rule.version(),
                rule.produces().name()
            ),
            "derive the entry with fa rule derive, which posts the class the rule produces",
        )));
    }
    // The place is the caller's to choose, and the place law judges it. What
    // the entry is for is the derivation's: this event under this rule.
    let claimed = proposal.document_claim()?;
    let place = claimed
        .as_ref()
        .map_or(fa_model::DocumentPlaceAction::Plain, |claim| claim.action);
    let claim = derivation_claim(book, rule, *event_ref, place);
    if claimed.as_ref() != Some(&claim) {
        return Ok(Err(derivation_refusal(
            format!(
                "the entry does not say that it is what rule {} derives from event {}",
                rule.name(),
                event.code
            ),
            "derive the entry with fa rule derive, which records both",
        )));
    }
    let mut evidence = event.evidence.clone();
    evidence.sort_unstable();
    evidence.dedup();
    let carried: Vec<&str> = [
        (
            proposal.evidence != evidence,
            "evidence other than the cited event's",
        ),
        (
            proposal.extensions
                != derived_extensions(&derivation, recorded, &claim)
                    .map_err(|error| corrupt(format!("a rule derivation's claim: {error}")))?,
            "an extension besides its inputs, the event it derives and the reversal it schedules",
        ),
        (!proposal.supersession.is_empty(), "supersession"),
        (proposal.pending.is_some(), "a pending block"),
        (proposal.control.is_some(), "a control"),
        (proposal.document_date.is_some(), "a document date"),
        (proposal.effective_period.is_some(), "a period override"),
        (proposal.base_totals.is_some(), "base totals"),
        (!proposal.external_ids.is_empty(), "external ids"),
        (!proposal.tags.is_empty(), "tags"),
    ]
    .into_iter()
    .filter_map(|(carries, what)| carries.then_some(what))
    .collect();
    if !carried.is_empty() {
        return Ok(Err(derivation_refusal(
            format!(
                "rule {} v{} does not derive {}, which this entry carries",
                rule.name(),
                rule.version(),
                carried.join(", ")
            ),
            "derive the entry with fa rule derive, which posts exactly what the rule derives",
        )));
    }
    Ok(Ok(()))
}
