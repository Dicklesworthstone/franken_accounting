//! Steward at the kernel boundary (plan §5.1 steps 1/5, §14, FA-INV-10).
//!
//! The kernel calls *down* into `fa-policy`, the laws layer, and supplies
//! only what the laws cannot observe themselves: the admission point (the
//! book head on the single-writer handle, read just before the transaction
//! opens), the book's **security policy epoch** read as a point witness
//! inside the transaction, and the approvals a transcript cites, each one a
//! point read. Every decision is fa-policy's; this module maps a
//! [`Denial`] onto the refusal envelope one-to-one.
//!
//! **Current-policy witness.** The epoch is the `security_policy_epoch`
//! property of the book root vertex (absent = 0, the policy this build
//! embeds). A post point-reads it exactly as it reads its period's `state`;
//! [`activate_policy`] moves it by compare-and-set. So a policy activation
//! that commits between a post's read and its commit makes the post a
//! first-committer-wins conflict, never a post admitted under superseded
//! policy; and an approval recorded under an earlier epoch is refused as
//! stale, never silently honoured.
//!
//! **Revocation is journaled.** [`revoke_capability`] commits a
//! PolicyControl entry carrying `ControlPayload::CapabilityEvent { Revoke }`
//! at an identity derived from the revoked capability's commitment. The
//! kernel's [`capability_witness`] point-reads every issuance and revocation
//! identity in the complete, bounded authority path: present means revoked,
//! and an absent revocation read witnesses a concurrent revocation.
//! Every Steward-checked write (post, transitions, approvals, activations,
//! revocations, ticks, sweeps, attestations, attached evidence) takes it
//! right after its transaction opens, before any other read; a write that
//! reads the head before its transaction also checks it there first
//! ([`capability_admitted`]).
//!
//! **Scope caveats are compiled, never filtered.** fa-policy judges what an
//! act reaches ([`fa_policy::reach`]); the kernel supplies only the
//! `accounts` caveat compiled for this book ([`account_scope`], read from
//! the caveat's own roots downward) and a period's dates from the calendar
//! ([`calendar_period`], no read). Acts on the whole book refuse a scoped
//! token; a post and a period transition name what they reach.
//!
//! **Approvals are objects.** [`record_approval`] writes an `Approval`
//! vertex (`fa:approval:v1`) whose identity derives from (book, approver,
//! approved proposal digest, epoch); a transcript's `ApprovalRef` must name
//! one, bind this proposal's digest, and pass SoD. A fabricated reference
//! is a refusal, not a count.
//!
//! **An approval counts only if its approver signed it** (plan §14.5,
//! fa-z46b). A principal name is whatever the caller types, so two names are
//! not two approvers: recording refuses a principal with no registered key,
//! and `witness_approvals` refuses every cited approval that does not carry
//! a signature bound to the key valid when it was recorded. Records an earlier
//! version admitted unsigned stay readable, and an operation they already
//! authorized still replays its recorded outcome; nothing new may cite them,
//! and `judge_recorded_approvals` counts them when it judges a recorded
//! entry again.
//! Distinct keys show distinct key files, not distinct people: one person can
//! register two.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use fa_model::limits::MAX_ISSUANCE_LINEAGE;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload, Erasable, Id128,
    Oid, PeriodRef, account_vid, entry_mirrors, entry_vid,
};
use fa_policy::principal_key::{KeyError, SCHEME_ED25519};
use fa_policy::sod::{AuthorityGraph, AuthorityVertex, SodBypassViolation, SodGraphProof};
use fa_policy::{
    AccountScope, Approval, Approver, Capability, CapabilityError, Denial, Intent, Op, Party,
    PrincipalSignature, Reach, SignatureVerifier, Steward,
};
use fa_registry::sod_policy::SodKey;
use fa_time::{DateDay, PeriodDef};
use fgdb::{Database, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_crypto::Hasher;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{ScalarReads, book_root, prop, same_props, scalar_bytes};

/// The kernel's refusal for a policy denial: code, exit, message, cite and
/// fix exactly as fa-policy decided them.
#[must_use]
pub fn refusal(d: &Denial) -> Refusal {
    let r = Refusal::new(d.code(), d.exit(), d.message(), d.cite(), d.fix());
    match d {
        Denial::MissingOp { op, .. } => {
            r.rerun_with(vec!["--grant".to_string(), op.name().to_string()])
        }
        Denial::CeilingExceeded { leg, .. } | Denial::UnboundedUnit { leg, .. } => {
            r.at("leg", *leg)
        }
        _ => r,
    }
}

/// [`refusal`], with a ceiling denial's amounts as the book writes them
/// ("501.00 USD", not a mantissa and a unit number). Every caller that
/// judges leg amounts uses this one; fa-policy itself has no unit names.
#[must_use]
pub fn refusal_in(book: &BookContext, d: &Denial) -> Refusal {
    let mut r = refusal(d);
    match d {
        Denial::CeilingExceeded {
            leg,
            unit,
            mantissa,
            ceiling,
        } => {
            let amount = book.shown(*unit, *mantissa);
            let ceiling = book.shown(*unit, *ceiling);
            r.message =
                format!("leg {leg} is {amount}, above this capability's ceiling of {ceiling}");
            r.fix = format!(
                "split the work so that each leg is at most {ceiling}, or have a principal with a higher ceiling post it"
            );
            r.at("amount", amount).at("ceiling", ceiling)
        }
        Denial::UnboundedUnit { leg, unit } => {
            let code = book.unit_code(*unit);
            r.message = format!(
                "leg {leg} is in {code}, and this capability has amount ceilings but none for {code}"
            );
            r.fix = format!("obtain a capability whose ceilings include {code}");
            r.at("unit", code)
        }
        _ => r,
    }
}

/// The embedded policy, parsed and cross-checked once per process.
pub fn steward() -> Result<&'static Steward, KernelError> {
    static STEWARD: OnceLock<Result<Steward, String>> = OnceLock::new();
    STEWARD
        .get_or_init(|| Steward::embedded().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| KernelError::Corrupt(format!("embedded policy: {e}")))
}

fn capability_error(e: CapabilityError) -> KernelError {
    match e {
        CapabilityError::Encode(e) => KernelError::Model(e.into()),
        CapabilityError::Decode(e) => KernelError::Model(e.into()),
        other => KernelError::Corrupt(format!("capability: {other}")),
    }
}

/// `vid(Approval) = H("fa:vid:approval:v1" ‖ book ‖ approver ‖ digest ‖ epoch)`:
/// one approval per approver per proposal per policy epoch, by identity.
#[must_use]
pub fn approval_vid(book: Id128, approver: VId, approved_digest: &[u8; 32], epoch: u64) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:approval:v1");
    h.update(&book.0);
    h.update(&approver.0.to_le_bytes());
    h.update(approved_digest);
    h.update(&epoch.to_le_bytes());
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// The stored record (`_fa_payload`) of each approval in `vids`, read at
/// head: an approval is immutable, so its record is the one every entry
/// citing it cited. A vid that is not an approval is corruption, since only
/// committed entries' citations are passed here.
pub fn approval_records<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vids: &[VId],
) -> Result<std::collections::BTreeMap<VId, Vec<u8>>, KernelError> {
    let mut out = std::collections::BTreeMap::new();
    for vid in vids {
        let row = db
            .vertex(*vid)?
            .filter(|row| row.labels.contains(&label::APPROVAL))
            .ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "cited approval {:032x} is not an approval vertex",
                    vid.0
                ))
            })?;
        if !crate::outcome::original(db, &row)? {
            return Err(KernelError::Corrupt(format!(
                "approval {:032x} is not its immutable creation record",
                vid.0
            )));
        }
        let Some(CanonicalScalar::Bytes(bytes)) = prop(&row, property::FA_PAYLOAD) else {
            return Err(KernelError::Corrupt(format!(
                "approval {:032x} carries no _fa_payload bytes",
                vid.0
            )));
        };
        out.insert(*vid, bytes.as_slice().to_vec());
    }
    Ok(out)
}

fn epoch_from(scalar: Option<&CanonicalScalar>) -> Result<u64, KernelError> {
    match scalar {
        None => Ok(0),
        Some(CanonicalScalar::Int(n)) => u64::try_from(*n)
            .map_err(|_| KernelError::Corrupt(format!("security_policy_epoch {n} is negative"))),
        Some(other) => Err(KernelError::Corrupt(format!(
            "security_policy_epoch: expected Int, found {other:?}"
        ))),
    }
}

/// The security policy epoch as a point witness of `txn` (plan §14.2
/// `current-policy`): a concurrent activation invalidates the transaction.
pub fn epoch_witness<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
) -> Result<u64, KernelError> {
    let scalar = txn.vertex_scalar(db, book_root(), property::SECURITY_POLICY_EPOCH)?;
    epoch_from(scalar.as_ref())
}

/// The security policy epoch at the book head (outside a transaction).
pub fn security_policy_epoch<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
) -> Result<u64, KernelError> {
    let row = db
        .vertex(book_root())?
        .ok_or_else(|| KernelError::Corrupt("no book root".into()))?;
    epoch_from(prop(&row, property::SECURITY_POLICY_EPOCH))
}

/// The epoch an immutable control outcome observed at its own publication.
pub(crate) fn security_policy_epoch_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    at: CommitSeq,
) -> Result<u64, KernelError> {
    let row = db
        .vertex_at(book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("no book root at the recorded publication".into()))?;
    epoch_from(prop(&row, property::SECURITY_POLICY_EPOCH))
}

/// Witness every cited approval inside `txn` and evaluate SoD for `key`.
/// Each `ApprovalRef` must bind `proposal_digest`, name a recorded approval
/// of this book whose identity matches its content, and have been recorded
/// under `epoch`; then the rule (or the default) decides. Runs on every
/// post, so an approval attached where none is required is still checked.
#[allow(clippy::too_many_arguments)]
pub fn authorize_approvals<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    epoch: u64,
    key: &SodKey,
    matrix_approvals: u8,
    preparer: Party,
) -> Outcome<()> {
    authorize_approvals_in(
        txn,
        db,
        book,
        approvals,
        proposal_digest,
        epoch,
        key,
        matrix_approvals,
        preparer,
        None,
    )
}

/// [`authorize_approvals`] for work in a case: `case_preparers` are the
/// principals who prepared any entry in it, so a rule's `case_preparer`
/// exclusion is decided (`None` keeps it undecidable: fail closed). A rule
/// naming `session_lineage` is decided over each approval's
/// [`authority_lineage`], read in `txn`.
#[allow(clippy::too_many_arguments)]
pub fn authorize_approvals_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    epoch: u64,
    key: &SodKey,
    matrix_approvals: u8,
    preparer: Party,
    case_preparers: Option<&std::collections::BTreeSet<VId>>,
) -> Outcome<()> {
    authorize_approvals_scoped_in(
        txn,
        db,
        book,
        approvals,
        proposal_digest,
        None,
        None,
        epoch,
        key,
        matrix_approvals,
        preparer,
        case_preparers,
    )
}

/// [`authorize_approvals_in`] with explicit Appendix A `effects_digest` and
/// `target_coordinate` binding checks. Both optional dimensions are checked
/// symmetrically: a scoped approval cannot authorize an unscoped trunk commit,
/// and a legacy unscoped approval cannot authorize an effects- or branch-bound
/// commit.
#[allow(clippy::too_many_arguments)]
pub fn authorize_approvals_scoped_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    expected_effects: Option<&[u8; 32]>,
    expected_target: Option<Id128>,
    epoch: u64,
    key: &SodKey,
    matrix_approvals: u8,
    preparer: Party,
    case_preparers: Option<&std::collections::BTreeSet<VId>>,
) -> Outcome<()> {
    authorize_approvals_target(
        txn,
        db,
        book,
        approvals,
        proposal_digest,
        expected_effects,
        expected_target,
        epoch,
        key,
        matrix_approvals,
        preparer,
        case_preparers,
        ApprovalTarget::Class(EntryClass::from_name(&key.class)),
    )
}

/// Consume approvals of this exact entry, rechecking every retained scope and
/// amount bound against its complete payload. Controls and aggregate manifests
/// keep the whole-book admission of [`authorize_approvals`]; their digest alone
/// cannot establish an ordinary posting's accounts or effective period.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authorize_entry_approvals<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal: &EntryPayload,
    epoch: u64,
    key: &SodKey,
    matrix_approvals: u8,
    preparer: Party,
) -> Outcome<()> {
    authorize_approvals_target(
        txn,
        db,
        book,
        approvals,
        &proposal.proposal_digest()?,
        None,
        Some(proposal.branch_id),
        epoch,
        key,
        matrix_approvals,
        preparer,
        None,
        ApprovalTarget::Entry(proposal),
    )
}

/// Where the records behind an approval are read: in the transaction that
/// relies on it, every read a point witness, or in the book as it stood at a
/// recorded sequence, to judge a recorded approval again.
#[derive(Clone, Copy)]
pub(crate) enum ApprovalReads<'a> {
    Txn(&'a WriteTxn),
    At(CommitSeq),
}

impl ApprovalReads<'_> {
    fn vertex<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &Database<V>,
        vid: VId,
    ) -> Result<Option<fgdb::VertexRow>, KernelError> {
        Ok(match self {
            Self::Txn(txn) => txn.vertex(db, vid)?,
            Self::At(at) => db.vertex_at(vid, at)?,
        })
    }
}

#[derive(Clone, Copy)]
enum ApprovalTarget<'a> {
    /// A control or an aggregate whose complete reach is not established by
    /// an ordinary monetary payload. Class-only authority remains decidable.
    Class(Option<EntryClass>),
    Entry(&'a EntryPayload),
}

impl ApprovalTarget<'_> {
    fn class(self) -> Option<EntryClass> {
        match self {
            Self::Class(class) => class,
            Self::Entry(proposal) => Some(proposal.class),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn authorize_approvals_target<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    expected_effects: Option<&[u8; 32]>,
    expected_target: Option<Id128>,
    epoch: u64,
    key: &SodKey,
    matrix_approvals: u8,
    preparer: Party,
    case_preparers: Option<&std::collections::BTreeSet<VId>>,
    target: ApprovalTarget<'_>,
) -> Outcome<()> {
    let steward = steward()?;
    let witnessed = match witness_approvals(
        ApprovalReads::Txn(txn),
        db,
        book,
        approvals,
        proposal_digest,
        expected_effects,
        expected_target,
        epoch,
        target,
    )? {
        Ok(read) => read,
        Err(r) => return Ok(Err(r)),
    };
    let mut lineages = None;
    if steward.excludes(key, "session_lineage") {
        lineages = approval_lineages(ApprovalReads::Txn(txn), db, book, &witnessed.commitments)?;
    }
    let model_families = if steward.excludes(key, "model_family") {
        principal_model_families(
            ApprovalReads::Txn(txn),
            db,
            book,
            preparer,
            &witnessed.approvers,
        )?
    } else {
        None
    };
    let witnesses = fa_policy::Witnessed {
        case_preparers,
        lineages: lineages.as_deref(),
        model_families: model_families
            .as_ref()
            .map(|families| (&families.preparer, families.approvers.as_slice())),
    };
    if let Err(denial) = steward.segregate_in(
        key,
        matrix_approvals,
        preparer,
        &witnessed.approvers,
        witnesses,
    ) {
        return Ok(Err(refusal(&denial)));
    }
    let excluded = case_preparers.filter(|_| steward.excludes(key, "case_preparer"));
    let (rule, req) = steward.sod.requirement(key);
    if let Err(r) = prove_sod_authority_graph(
        book.book_id,
        rule,
        req,
        matrix_approvals,
        preparer,
        approvals,
        &witnessed.approvers,
        proposal_digest,
        Op::Post,
    ) {
        return Ok(Err(r));
    }
    authorize_signing_keys(
        ApprovalReads::Txn(txn),
        db,
        book,
        &witnessed.signers,
        rule,
        std::iter::once(preparer.principal).chain(
            excluded
                .into_iter()
                .flat_map(|principals| principals.iter().copied()),
        ),
    )
}

/// A recorded entry and the approvals it stands on, to be judged again.
pub(crate) struct RecordedApprovals<'a> {
    /// When the entry was recorded.
    pub recorded_at: CommitSeq,
    pub preparer: VId,
    pub approvals: &'a [ApprovalRef],
    /// What each approval must bind: the entry's own proposal, or the
    /// manifest of the case it belongs to.
    pub approved_digest: &'a [u8; 32],
    pub key: &'a SodKey,
    /// How many approvals are asked for besides the rule: by
    /// `admissibility.toml`, or by the change of an account's limit.
    pub matrix_approvals: u8,
    /// How many it takes, besides the rule, if an agent prepared the entry.
    /// `None` for one that the book's own principal prepared: no agent did.
    pub agent_approvals: Option<u8>,
    /// The principals who prepared an entry of the case it was taken under.
    pub case_preparers: Option<&'a BTreeSet<VId>>,
    /// The posting the approvals name themselves, so an approver's limits are
    /// judged over its legs and dates. `None` for a control or a manifest.
    pub posting: Option<&'a EntryPayload>,
    /// The posting rule that also holds a case's approvers to
    /// `session_lineage` ([`authorize_lineage`]).
    pub lineage_rule: Option<&'a str>,
}

/// How many recorded approvals were judged again, and of how many the journal
/// alone does not show everything. No count is a fault.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApprovalsJudged {
    pub checked: usize,
    /// They carry no signature: they name an approver, and nothing shows that
    /// this principal approved. No commit accepts one now.
    pub unsigned: usize,
    /// Their approver's capability was never journaled, only its commitment.
    /// That it held `approve`, and under which limits, is the approval's word.
    pub unissued: usize,
    /// Entries, not approvals: their approvals are enough if a person prepared
    /// them, and not shown to be enough if an agent did. The journal records
    /// who prepared an entry, not whether that was as a person or an agent.
    pub preparer_unknown: usize,
}

impl ApprovalsJudged {
    /// Add what another entry's approvals showed.
    pub(crate) fn add(&mut self, other: Self) {
        self.checked += other.checked;
        self.unsigned += other.unsigned;
        self.unissued += other.unissued;
        self.preparer_unknown += other.preparer_unknown;
    }
}

/// Judge the approvals a recorded entry stands on as its commit did (plan
/// §14.3): the same checks over the book as it stood just before the entry
/// was recorded, under the rule `sod_policy.toml` names for it. No approval
/// may have been removed or rewritten since, up to `known_at`.
///
/// - A commit relies on what was checked when the approval and its approver's
///   keys were recorded. A record written past the kernel was never checked,
///   so `signatures` computes the approval's signature and the registration of
///   the key that gave it here.
/// - An approval by a principal without a key, or under a capability that was
///   not journaled, is counted, not refused: books hold them from before both
///   were kept. A principal with a key could never leave the signature out.
/// - The profile the preparer acted under is not recorded, so the rule is
///   evaluated for a person and for an agent. What fails for a person is
///   refused; what fails only for an agent is counted.
/// - A rule that names an exclusion not decided here is refused, never passed.
///
/// An entry that cites no approval, and whose rule and matrix cell ask for
/// none of anyone, has nothing to judge.
pub(crate) fn judge_recorded_approvals<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    recorded: &RecordedApprovals<'_>,
    known_at: CommitSeq,
    signatures: &dyn SignatureVerifier,
) -> Outcome<ApprovalsJudged> {
    let steward = steward()?;
    let (rule, asked) = steward.sod.requirement(recorded.key);
    let of_an_agent = recorded
        .agent_approvals
        .map_or(0, |needed| needed.max(asked.agent_prepared_human_approvers));
    if recorded.approvals.is_empty()
        && recorded.matrix_approvals == 0
        && asked.approvers == 0
        && of_an_agent == 0
    {
        return Ok(Ok(ApprovalsJudged::default()));
    }
    let Some(before) = recorded.recorded_at.0.checked_sub(1).map(CommitSeq) else {
        return Err(KernelError::Corrupt(
            "an entry was recorded before the book".into(),
        ));
    };
    for (index, cited) in recorded.approvals.iter().enumerate() {
        match db.vertex_at(cited.approval_vid, known_at)? {
            Some(row) if crate::outcome::original(db, &row)? => {}
            Some(_) => return Ok(Err(rewritten_approval(cited.approval_vid))),
            None => {
                return Ok(Err(refusal(&Denial::UnknownApproval {
                    index,
                    approval: cited.approval_vid,
                })));
            }
        }
    }
    let reads = ApprovalReads::At(before);
    let witnessed = match witness_approvals(
        reads,
        db,
        book,
        recorded.approvals,
        recorded.approved_digest,
        None,
        recorded.posting.map(|proposal| proposal.branch_id),
        security_policy_epoch_at(db, before)?,
        recorded.posting.map_or_else(
            || ApprovalTarget::Class(EntryClass::from_name(&recorded.key.class)),
            ApprovalTarget::Entry,
        ),
    )? {
        Ok(read) => read,
        Err(r) => return Ok(Err(r)),
    };
    let mut judged = ApprovalsJudged {
        checked: recorded.approvals.len(),
        ..ApprovalsJudged::default()
    };
    for cited in recorded.approvals {
        let row = reads.vertex(db, cited.approval_vid)?.ok_or_else(|| {
            KernelError::Corrupt(format!(
                "approval {:032x} cannot be read a second time",
                cited.approval_vid.0
            ))
        })?;
        let record = crate::rows::bytes(&row, property::FA_PAYLOAD, "approval _fa_payload")?;
        let (approval, signature) =
            Approval::decode_record(&record).map_err(|e| KernelError::Model(e.into()))?;
        let issued = issuance_vid(book.book_id, &approval.capability_commitment);
        if reads.vertex(db, issued)?.is_none() {
            judged.unissued += 1;
        }
        let digest = approval
            .digest()
            .map_err(|e| KernelError::Model(e.into()))?;
        let keys =
            crate::principal_key::chain(db, book, approval.principal, |vid| reads.vertex(db, vid))?;
        let keyed = keys.iter().any(|held| held.recorded_at <= row.created_at);
        let given = match signature {
            None if keyed => Err(KeyError::Unsigned),
            None => {
                judged.unsigned += 1;
                Ok(())
            }
            Some(signed) => {
                crate::principal_key::check_approval_signature(&keys, &signed, &digest, signatures)
            }
        };
        if let Err(error) = given {
            return Ok(Err(crate::principal_key::key_refusal(&error, true)));
        }
    }
    let lineages =
        if steward.excludes(recorded.key, "session_lineage") || recorded.lineage_rule.is_some() {
            approval_lineages(reads, db, book, &witnessed.commitments)?
        } else {
            None
        };
    let person = Party {
        principal: recorded.preparer,
        profile: fa_policy::Profile::Human,
    };
    let model_families = if steward.excludes(recorded.key, "model_family") {
        principal_model_families(reads, db, book, person, &witnessed.approvers)?
    } else {
        None
    };
    let witnesses = fa_policy::Witnessed {
        case_preparers: recorded.case_preparers,
        lineages: lineages.as_deref(),
        model_families: model_families
            .as_ref()
            .map(|families| (&families.preparer, families.approvers.as_slice())),
    };
    if let Err(denial) = steward.segregate_in(
        recorded.key,
        recorded.matrix_approvals,
        person,
        &witnessed.approvers,
        witnesses,
    ) {
        return Ok(Err(refusal(&denial)));
    }
    if let Some(needed) = recorded.agent_approvals {
        // An agent answers for its model family. Without a registered one,
        // nothing shows that it is not also an approver's.
        let family_unknown = model_families.as_ref().is_some_and(|families| {
            families.preparer.is_none() && families.approvers.iter().any(Option::is_some)
        });
        let agent = Party {
            profile: fa_policy::Profile::Agent,
            ..person
        };
        if family_unknown
            || steward
                .segregate_in(
                    recorded.key,
                    recorded.matrix_approvals.max(needed),
                    agent,
                    &witnessed.approvers,
                    witnesses,
                )
                .is_err()
        {
            judged.preparer_unknown = 1;
        }
    }
    if let Some(rule) = recorded.lineage_rule
        && let Err(denial) = fa_policy::sod::shared_lineage(
            rule,
            recorded.preparer,
            &witnessed.approvers,
            recorded.case_preparers,
            lineages.as_deref().unwrap_or_default(),
        )
    {
        return Ok(Err(refusal(&denial)));
    }
    let excluded = recorded
        .case_preparers
        .filter(|_| steward.excludes(recorded.key, "case_preparer"));
    if let Err(r) = authorize_signing_keys(
        reads,
        db,
        book,
        &witnessed.signers,
        rule,
        std::iter::once(recorded.preparer).chain(excluded.into_iter().flatten().copied()),
    )? {
        return Ok(Err(r));
    }
    Ok(Ok(judged))
}

#[allow(clippy::too_many_arguments)]
fn prove_sod_authority_graph(
    book_id: Id128,
    rule: &str,
    req: &fa_registry::sod_policy::SodRequirement,
    matrix_approvals: u8,
    preparer: Party,
    approvals: &[ApprovalRef],
    approvers: &[Approver],
    proposal_digest: &[u8; 32],
    target_op: Op,
) -> Result<Option<SodGraphProof>, Refusal> {
    let required_approvals = usize::from(matrix_approvals.max(req.approvers)).max(
        if preparer.profile == fa_policy::Profile::Agent {
            usize::from(req.agent_prepared_human_approvers)
        } else {
            0
        },
    );
    if required_approvals == 0 && approvals.is_empty() {
        return Ok(None);
    }
    let mut graph = AuthorityGraph::new();
    let source = graph.add_vertex(AuthorityVertex::Principal {
        vid: preparer.principal,
        profile: preparer.profile,
    });
    let cap_digest = fa_model::domain_digest(
        b"fa.sod.cap.v1",
        &[
            &book_id.0,
            &preparer.principal.0.to_le_bytes(),
            proposal_digest,
        ],
    );
    let mut cap_id = [0_u8; 16];
    cap_id.copy_from_slice(&cap_digest[..16]);
    let cap_vid = graph.add_vertex(AuthorityVertex::CapabilityNode {
        id: Id128(cap_id),
        holder: preparer.principal,
        profile: preparer.profile,
        ops: BTreeSet::from([target_op]),
    });
    graph.add_edge(source, cap_vid);

    let effect_digest =
        fa_model::domain_digest(b"fa.sod.effect.v1", &[&book_id.0, proposal_digest]);
    let mut effect_bytes = [0_u8; 16];
    effect_bytes.copy_from_slice(&effect_digest[..16]);
    let effect_vid = VId(u128::from_le_bytes(effect_bytes));
    let target = graph.add_vertex(AuthorityVertex::TargetEffect {
        effect_vid,
        op: target_op,
        proposal_digest: *proposal_digest,
    });

    let mut cursor = cap_vid;
    for (cited, approver) in approvals.iter().zip(approvers.iter()) {
        let gate_vid = graph.add_vertex(AuthorityVertex::ApprovalGate {
            approval_vid: cited.approval_vid,
            approver: approver.principal,
            profile: approver.profile,
            op: approver.op,
            proposal_digest: cited.approved_digest,
        });
        graph.add_edge(cursor, gate_vid);
        cursor = gate_vid;
    }
    graph.add_edge(cursor, target);

    let required_gates = required_approvals.max(1);
    match graph.prove_sod(source, target, required_gates, required_gates) {
        Ok(proof) => Ok(Some(proof)),
        Err(violation) => Err(sod_graph_refusal(rule, &violation)),
    }
}

fn sod_graph_refusal(rule: &str, violation: &SodBypassViolation) -> Refusal {
    let cite = format!("sod_policy.toml#{rule}");
    let fix = "supply independent Human `approve` approvals bound to this exact proposal digest"
        .to_string();
    match violation {
        SodBypassViolation::MissingEndpoint { endpoint } => Refusal::new(
            "FA-REF-008",
            exit::SAFETY,
            format!("authority graph missing SoD endpoint {:032x}", endpoint.0),
            cite,
            fix,
        ),
        SodBypassViolation::UnreachableTarget { source, target } => Refusal::new(
            "FA-REF-008",
            exit::SAFETY,
            format!(
                "authority graph target {:032x} is unreachable from principal {:032x}",
                target.0, source.0
            ),
            cite,
            fix,
        ),
        SodBypassViolation::BypassPath {
            source,
            target,
            bypass_path,
        } => Refusal::new(
            "FA-REF-008",
            exit::SAFETY,
            format!(
                "authority path of length {} from {:032x} to {:032x} bypasses admissible Human approval gates",
                bypass_path.len(),
                source.0,
                target.0
            ),
            cite,
            fix,
        ),
        SodBypassViolation::InsufficientDominatingApprovals {
            required,
            dominating,
        } => Refusal::new(
            code::APPROVALS,
            exit::SAFETY,
            format!(
                "authority graph requires {required} dominating Human approvals, found {}",
                dominating.len()
            ),
            cite,
            fix,
        ),
        SodBypassViolation::InsufficientDistinctHumanApprovers {
            required,
            approvers,
        } => Refusal::new(
            code::APPROVALS,
            exit::SAFETY,
            format!(
                "authority graph requires {required} distinct Human approvers, found {}",
                approvers.len()
            ),
            cite,
            fix,
        ),
    }
}

/// `session_lineage` alone over `approvals` under the posting rule `rule`
/// (plan §14.3): a case's Approve holds its approvers to the exclusion its
/// entries' rule names, so a pairing the case's Post would refuse is
/// refused before the case is Approved. `preparer` is the principal
/// recording the transition and `case_preparers` the case's planners; the
/// Post checks the poster again.
#[allow(clippy::too_many_arguments)]
pub fn authorize_lineage<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    epoch: u64,
    rule: &str,
    preparer: VId,
    case_preparers: &BTreeSet<VId>,
) -> Outcome<()> {
    let witnessed = match witness_approvals(
        ApprovalReads::Txn(txn),
        db,
        book,
        approvals,
        proposal_digest,
        None,
        None,
        epoch,
        ApprovalTarget::Class(None),
    )? {
        Ok(read) => read,
        Err(r) => return Ok(Err(r)),
    };
    let lineages = approval_lineages(ApprovalReads::Txn(txn), db, book, &witnessed.commitments)?
        .unwrap_or_default();
    if let Err(denial) = fa_policy::sod::shared_lineage(
        rule,
        preparer,
        &witnessed.approvers,
        Some(case_preparers),
        &lineages,
    ) {
        return Ok(Err(refusal(&denial)));
    }
    authorize_signing_keys(
        ApprovalReads::Txn(txn),
        db,
        book,
        &witnessed.signers,
        rule,
        std::iter::once(preparer).chain(case_preparers.iter().copied()),
    )
}

/// Preserve both the principal and the cryptographic identity of every
/// approval. In a transaction the three lists are parallel, one element per
/// cited approval: an approval without a signer identity is refused, never
/// listed. Judging a recorded control again, an unsigned approval stays among
/// the approvers and names no signer.
struct WitnessedApprovals {
    approvers: Vec<Approver>,
    commitments: Vec<[u8; 32]>,
    signers: Vec<(VId, BTreeSet<[u8; 32]>)>,
}

/// Every key the approver ever registered, once the approval's own is shown
/// to be the key valid when it was recorded, not the key current when it is
/// consumed. Later rotation neither invalidates a valid approval nor hides
/// an earlier key from the independence check. Native registration and
/// approval creation verify the signatures through the injected verifier;
/// consumption requires unchanged creation rows and checks their retained
/// scheme/generation/key binding. It does not independently re-run Ed25519
/// verification (owned above this layer); [`judge_recorded_approvals`] does.
fn approver_keys<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    approval: &Approval,
    signed: &PrincipalSignature,
    recorded_at: CommitSeq,
) -> Outcome<BTreeSet<[u8; 32]>> {
    let keys =
        crate::principal_key::chain(db, book, approval.principal, |vid| reads.vertex(db, vid))?;
    let at_recording = keys
        .iter()
        .rfind(|generation| generation.recorded_at <= recorded_at);
    if let Some(key) = at_recording
        && crate::principal_key::retirement_at(db, key, |vid| reads.vertex(db, vid))?
            .is_some_and(|seq| seq <= recorded_at)
    {
        return Ok(Err(crate::principal_key::key_refusal(
            &KeyError::Retired,
            true,
        )));
    }
    let valid = match at_recording {
        None => Err(KeyError::NoKey),
        Some(current) => {
            let scheme = signed.scheme;
            let generation = signed.generation;
            let expected_generation = current.key.generation;
            let signer_id = signed.key_id;
            let expected_id = current.key.key_id();
            let mut mismatch_bits = 0u8;
            for (lhs, rhs) in signer_id.iter().zip(expected_id.iter()) {
                mismatch_bits |= lhs ^ rhs;
            }
            let diff = u64::from(generation ^ expected_generation) | u64::from(mismatch_bits);
            match (scheme, diff) {
                (SCHEME_ED25519, 0) => Ok(()),
                (SCHEME_ED25519, _) => Err(KeyError::NotCurrent {
                    generation,
                    current: expected_generation,
                }),
                _ => Err(KeyError::Scheme(scheme)),
            }
        }
    };
    Ok(valid
        .map(|()| keys.iter().map(|held| held.key.key_id()).collect())
        .map_err(|error| crate::principal_key::key_refusal(&error, true)))
}

/// Resolve the policy's excluded preparers to their journaled public keys.
/// All registered generations remain evidence of shared key possession:
/// rotating a preparer's key cannot make an alias's old key independent.
/// In a transaction every key-chain point read is a witness, and
/// [`witness_approvals`] yields one signer per cited approval, so this runs
/// whenever an approval is cited; with none there is no signer to compare and
/// no preparer key is read.
pub(crate) fn authorize_signing_keys<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    signers: &[(VId, BTreeSet<[u8; 32]>)],
    rule: &str,
    preparers: impl Iterator<Item = VId>,
) -> Outcome<()> {
    if signers.is_empty() {
        return Ok(Ok(()));
    }
    let mut excluded = BTreeMap::new();
    for principal in preparers.collect::<BTreeSet<_>>() {
        for generation in
            crate::principal_key::chain(db, book, principal, |vid| reads.vertex(db, vid))?
        {
            excluded.entry(generation.key.key_id()).or_insert(principal);
        }
    }
    Ok(
        fa_policy::sod::independent_signing_keys(rule, signers, &excluded)
            .map_err(|denial| refusal(&denial)),
    )
}

/// Each approval's [`authority_lineage`], in order, read through `reads`;
/// `None` when any chain is not read to its end.
fn approval_lineages<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    commitments: &[[u8; 32]],
) -> Result<Option<Vec<BTreeSet<VId>>>, KernelError> {
    let mut read = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        match lineage_through(reads, db, book, commitment)? {
            Some(lineage) => read.push(lineage),
            None => return Ok(None),
        }
    }
    Ok(Some(read))
}

struct PrincipalFamilies {
    preparer: Option<String>,
    approvers: Vec<Option<String>>,
}

/// Read the preparer's and every approver's declared `model_family` from
/// their journaled `Principal` metadata chains through `reads` (plan §14.3,
/// fa-651f). An Agent profile requires an actual family, even when the
/// principal is registered under a kind that permits omitting it.
fn principal_model_families<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    preparer: Party,
    approvers: &[Approver],
) -> Result<Option<PrincipalFamilies>, KernelError> {
    let resolve = |principal: VId,
                   profile: fa_policy::Profile|
     -> Result<Option<Option<String>>, KernelError> {
        let registered = match reads {
            ApprovalReads::Txn(txn) => {
                crate::principal::current_principal_in(txn, db, book, principal)?
            }
            ApprovalReads::At(at) => {
                crate::principal::current_principal_at(db, book, principal, at)?
            }
        };
        let family = registered.and_then(|registered| registered.record.model_family);
        if profile == fa_policy::Profile::Agent && family.is_none() {
            return Ok(None);
        }
        Ok(Some(family))
    };
    let Some(prep_family) = resolve(preparer.principal, preparer.profile)? else {
        return Ok(None);
    };
    let mut approver_families = Vec::with_capacity(approvers.len());
    for approver in approvers {
        let Some(family) = resolve(approver.principal, approver.profile)? else {
            return Ok(None);
        };
        approver_families.push(family);
    }
    Ok(Some(PrincipalFamilies {
        preparer: prep_family,
        approvers: approver_families,
    }))
}

fn rewritten_approval(vid: VId) -> Refusal {
    Refusal::new(
        code::APPROVAL_SIGNATURE,
        exit::SAFETY,
        format!(
            "approval {:032x} is not its immutable creation record; its body, signature or recording sequence was rewritten",
            vid.0
        ),
        "plan §14.2 (recorded approval authority) and §14.5 (non-repudiation)",
        "restore the book from verified immutable history; do not rewrite or re-sign a retained approval in place",
    )
}

/// A cited approval that carries no signature. Its immutable record occupies
/// the one slot of its approver, proposal and epoch, so the way forward is a
/// fresh proposal digest, not a second approval of the same one.
fn unsigned_approval(vid: VId) -> Refusal {
    Refusal::new(
        code::APPROVAL_SIGNATURE,
        exit::SAFETY,
        format!(
            "approval {:032x} is unsigned, so it does not show who approved and authorizes nothing new",
            vid.0
        ),
        "plan §14.3 and §14.5 (an approval counts only with its approver's signature; fa-z46b)",
        "plan the operation again under a new idempotency key and have each approver sign the new proposal digest with --sign-key; an approver with no key first runs fa principal key new --out <new key file> and fa principal key add --sign-key <new key file> --as <approver>. The unsigned approval stays in history",
    )
}

/// Witness every cited approval through `reads`: each binds `proposal_digest`
/// (and optional `expected_effects` / `expected_target`), names a recorded
/// approval of this book whose identity matches its content, was recorded
/// under `epoch`, and is signed by the key its principal had registered at
/// that point. Returns the approvers, their retained capability commitments
/// and their signing-key identities, one of each per approval.
///
/// An unsigned approval names no signer, whether or not its principal had a
/// key, so a transaction refuses it even though an earlier version recorded
/// it. Read again in a recorded control, it stays an approval without signer.
#[allow(clippy::too_many_arguments)]
fn witness_approvals<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    approvals: &[ApprovalRef],
    proposal_digest: &[u8; 32],
    expected_effects: Option<&[u8; 32]>,
    expected_target: Option<Id128>,
    epoch: u64,
    target: ApprovalTarget<'_>,
) -> Outcome<WitnessedApprovals> {
    let mut witnessed: Vec<Approver> = Vec::with_capacity(approvals.len());
    let mut commitments: Vec<[u8; 32]> = Vec::with_capacity(approvals.len());
    let mut signers = Vec::with_capacity(approvals.len());
    for (index, cited) in approvals.iter().enumerate() {
        if &cited.approved_digest != proposal_digest {
            return Ok(Err(refusal(&Denial::ApprovalBinding { index })));
        }
        let unknown = Denial::UnknownApproval {
            index,
            approval: cited.approval_vid,
        };
        let Some(row) = reads.vertex(db, cited.approval_vid)? else {
            return Ok(Err(refusal(&unknown)));
        };
        if !row.labels.contains(&label::APPROVAL) {
            return Ok(Err(refusal(&unknown)));
        }
        let (approval, signature) = match prop(&row, property::FA_PAYLOAD) {
            Some(CanonicalScalar::Bytes(b)) => {
                Approval::decode_record(b.as_slice()).map_err(|e| KernelError::Model(e.into()))?
            }
            other => {
                return Err(KernelError::Corrupt(format!(
                    "approval _fa_payload: {other:?}"
                )));
            }
        };
        let derived = approval_vid(
            approval.book_id,
            approval.principal,
            &approval.approved_proposal_digest,
            approval.security_policy_epoch,
        );
        if derived != cited.approval_vid {
            return Err(KernelError::Corrupt(format!(
                "approval {:032x} does not carry the identity its content derives",
                cited.approval_vid.0
            )));
        }
        if let Err(d) = approval.check_binding_scope(
            index,
            &cited.approved_digest,
            proposal_digest,
            expected_effects,
            expected_target,
            book.book_id,
            epoch,
        ) {
            return Ok(Err(refusal(&d)));
        }
        // A native row's created_at advances on every rewrite. Only an
        // unchanged creation row may supply the approval's recording time
        // or the signature/body whose admission was already verified.
        if !crate::outcome::original(db, &row)? {
            return Ok(Err(rewritten_approval(cited.approval_vid)));
        }
        // An approval recorded under an issued capability keeps every
        // immutable scope and amount restriction, even when the approval
        // predates payload-aware recording. Only the actual posting payload
        // establishes a narrowed monetary reach; an aggregate digest does not.
        // Do not reapply current expiry/revocation: those do not unwind a
        // previously recorded approval (plan §14.2).
        let issued_vid = issuance_vid(book.book_id, &approval.capability_commitment);
        let issued = reads.vertex(db, issued_vid)?;
        if issued.is_none() && db.vertex_at(issued_vid, row.created_at)?.is_some() {
            return Ok(Err(Refusal::new(
                code::CAPABILITY,
                exit::SAFETY,
                "the approval's retained capability issuance has disappeared",
                "plan §14.2 (immutable recorded approval authority)",
                "restore the book from verified history; a missing issuance cannot turn a scoped approval into an unscoped legacy approval",
            )));
        }
        if let Some(issued) = issued {
            if issued.created_at > row.created_at || !crate::outcome::original(db, &issued)? {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    "the approval's capability issuance is not an unchanged record present when it was approved",
                    "plan §14.2 (recorded approval authority)",
                    "obtain a new approval under an unchanged capability issued before the approval",
                )));
            }
            let (capability, _) =
                issued_here(&issued, book.book_id, &approval.capability_commitment)?;
            let mut expected = match Approval::by(
                &capability,
                Op::Approve,
                book.book_id,
                *proposal_digest,
                epoch,
                approval.role,
            )
            .map_err(capability_error)?
            {
                Ok(expected) => expected,
                Err(denial) => return Ok(Err(refusal(&denial))),
            };
            expected.effects_digest = approval.effects_digest;
            expected.target_coordinate = approval.target_coordinate;
            if approval != expected {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    "the approval's principal, profile or operation disagrees with its retained capability",
                    "plan §14.2 (capability-bound approval authority)",
                    "obtain an approval from the holder and profile of the retained approval capability",
                )));
            }
            if let Err(refused) = approval_base(book, &capability, target, expected_target) {
                return Ok(Err(refused));
            }
            let accounts =
                approval_accounts(ApprovalReads::At(row.created_at), db, book, &capability)?;
            if let Err(denial) = approval_reach(
                book,
                &capability,
                target,
                expected_target,
                accounts.as_ref(),
            ) {
                return Ok(Err(refusal(&denial)));
            }
        }
        // Legacy embedded approvals retained only the commitment, not a
        // capability body. Their historical caveats cannot be recovered;
        // keep those records compatible. New scoped/amount-bound approvals
        // require retained issuance so every such approval can be checked.
        match (&signature, reads) {
            (Some(signed), _) => {
                match approver_keys(reads, db, book, &approval, signed, row.created_at)? {
                    Ok(keys) => signers.push((approval.principal, keys)),
                    Err(refused) => return Ok(Err(refused)),
                }
            }
            (None, ApprovalReads::Txn(_)) => {
                return Ok(Err(unsigned_approval(cited.approval_vid)));
            }
            (None, ApprovalReads::At(_)) => {}
        }
        witnessed.push(Approver::from(&approval));
        commitments.push(approval.capability_commitment);
    }
    Ok(Ok(WitnessedApprovals {
        approvers: witnessed,
        commitments,
        signers,
    }))
}

/// These caveats require an actual monetary payload. A digest or a control's
/// class establishes neither the accounts/dimensions reached nor the approved amount.
fn approval_payload_caveat(capability: &Capability) -> Option<&'static str> {
    if capability.accounts().is_some() {
        Some("accounts")
    } else if capability.entities().is_some() {
        Some("entities")
    } else if capability.dimensions().is_some() {
        Some("dimensions")
    } else if capability.periods().is_some() {
        Some("periods")
    } else if capability.effective_bound().is_some() {
        Some("effective")
    } else if !capability.ceilings().is_empty() {
        Some("amount")
    } else {
        None
    }
}

fn approval_issuance_caveat(capability: &Capability) -> Option<&'static str> {
    capability
        .classes()
        .map(|_| "classes")
        .or_else(|| capability.branch().map(|_| "branch"))
        .or_else(|| approval_payload_caveat(capability))
}

fn approval_issuance_missing(caveat: &'static str) -> Refusal {
    refusal(&Denial::OutOfScope {
        caveat,
        value: "an approval whose scoped capability has no retained issuance body".into(),
    })
}

/// All checks that need no book observation. The target principal is the
/// preparer, not the approver: approval authority belongs to the capability's
/// holder, while its amount ceiling judges every leg of the work it approves.
fn approval_base(
    book: &BookContext,
    capability: &Capability,
    target: ApprovalTarget<'_>,
    target_coordinate: Option<Id128>,
) -> Result<(), Refusal> {
    let mut legs = Vec::new();
    if let ApprovalTarget::Entry(proposal) = target {
        if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
            return Err(Refusal::new(
                code::COORDINATE,
                exit::USAGE,
                "the approved proposal must name this book's trunk target",
                "plan Appendix A Approval (one intended book and target coordinate)",
                "approve the canonical trunk proposal in the book it names",
            ));
        }
        legs.extend(
            proposal
                .legs
                .iter()
                .map(|leg| (leg.amount.unit, leg.amount.mantissa)),
        );
    }
    fa_policy::admit_base(
        capability,
        &Intent {
            principal: capability.holder(),
            trunk: true,
            op: Op::Approve,
            book: book.book_id,
            legs: &legs,
        },
    )
    .and_then(|()| fa_policy::require_class(capability, target.class()))
    .map_err(|denial| refusal_in(book, &denial))?;
    if let Some(caveat) = approval_payload_caveat(capability) {
        let supported = match target {
            ApprovalTarget::Entry(proposal) => {
                matches!(proposal.class, EntryClass::ORIGINAL | EntryClass::ADJUSTING)
                    && matches!(proposal.origin, EntryOrigin::Intent { .. })
                    && proposal.control.is_none()
                    && proposal.pending.is_none()
                    && proposal.supersession.is_empty()
                    && proposal.extensions.is_empty()
                    && proposal.legs.iter().all(|leg| leg.settles.is_empty())
            }
            ApprovalTarget::Class(_) => false,
        };
        if !supported {
            return Err(refusal(&Denial::OutOfScope {
                caveat,
                value: "an approval without a complete ordinary Original/Adjusting payload; scoped approvals cannot cover controls, schedules, settlements, supersession or unclassified effects".into(),
            }));
        }
        if let ApprovalTarget::Entry(proposal) = target {
            proposal.validate_for_write().map_err(|error| {
                crate::post::proposal_write_refusal(
                    error,
                    "Appendix A fa:entry:v1 (the complete canonical approval target)",
                    "correct the proposal and obtain a new canonical review",
                )
            })?;
        }
    }
    // Judge coordinates known from the request before reading current
    // issuance or even the capability's own chart roots. The complete reach
    // is still checked after compiling those roots and again at consumption.
    let expected_branch = target_coordinate.unwrap_or(Id128::TRUNK);
    if let Some(branch) = capability.branch()
        && branch != expected_branch
    {
        return Err(refusal(&Denial::OutOfScope {
            caveat: "branch",
            value: format!("branch {}", expected_branch.to_hex()),
        }));
    }
    if let Some(pin) = capability.known_at_pin() {
        return Err(refusal(&Denial::OutOfScope {
            caveat: "known_at",
            value: format!(
                "an act at the book head (the token is pinned at known-at <= {})",
                pin.0
            ),
        }));
    }
    if let ApprovalTarget::Entry(proposal) = target {
        if let Some(periods) = capability.periods() {
            let period = resolved_period(
                book,
                proposal.effective_date,
                proposal
                    .effective_period
                    .as_ref()
                    .map(|period| period.code.as_str()),
            );
            if period
                .as_ref()
                .is_none_or(|period| !periods.contains(period))
            {
                return Err(refusal(&Denial::OutOfScope {
                    caveat: "periods",
                    value: period.map_or_else(
                        || "a proposal whose effective period cannot be established".into(),
                        |period| format!("period `{period}`"),
                    ),
                }));
            }
        }
        if let Some(bound) = capability.effective_bound()
            && proposal.effective_date > bound
        {
            return Err(refusal(&Denial::OutOfScope {
                caveat: "effective",
                value: format!(
                    "effective date {} (the token reaches effective <= {})",
                    proposal.effective_date.render(),
                    bound.render()
                ),
            }));
        }
        let leg_dims: Vec<&[(u32, VId)]> = proposal
            .legs
            .iter()
            .map(|leg| leg.dimension_set.as_slice())
            .collect();
        fa_policy::require_entities_and_dimensions(capability, book.book_id, Some(&leg_dims))
            .map_err(|denial| refusal(&denial))?;
    }
    Ok(())
}

fn approval_reach(
    book: &BookContext,
    capability: &Capability,
    target: ApprovalTarget<'_>,
    target_coordinate: Option<Id128>,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    let reach = Reach {
        branch: Some(target_coordinate.unwrap_or(Id128::TRUNK)),
        ..Reach::whole_book(true)
    };
    match target {
        ApprovalTarget::Entry(proposal) if approval_payload_caveat(capability).is_some() => {
            payload_reach(capability, book, proposal, accounts)
        }
        _ => match target.class() {
            Some(class) => fa_policy::reach_class(capability, &reach, None, class),
            None => fa_policy::reach(capability, &reach, None),
        },
    }
}

/// Compile only the retained authority's own account roots inside a native
/// transaction. Creation first proves that authority current and witnesses
/// descendant reads against a concurrent chart change. Consumption uses the
/// chart at the immutable approval's recording sequence, so a later chart
/// expansion cannot retroactively grant reach. It does not reapply later
/// revocation or expiry.
fn approval_accounts<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Result<Option<AccountScope>, KernelError> {
    let Some(roots) = capability.accounts() else {
        return Ok(None);
    };
    let mut members = BTreeSet::new();
    let mut pending: Vec<VId> = roots
        .iter()
        .map(|code| account_vid(book.book_id, code))
        .collect();
    while let Some(vid) = pending.pop() {
        if members.insert(vid) {
            pending.extend(match reads {
                ApprovalReads::At(at) => db.in_neighbours_at(vid, relation::CHILD_OF, at)?,
                ApprovalReads::Txn(txn) => txn.in_neighbours(db, vid, relation::CHILD_OF)?,
            });
        }
    }
    Ok(Some(AccountScope::compiled(members)))
}

/// Check approval authority without publishing or inspecting a signing key.
/// A complete ordinary payload establishes account, period, date and amount
/// scope; an opaque digest retains whole-book reach. Narrowed approvals require
/// their issued capability body so consumption can independently repeat the
/// scope checks. The recording transaction rechecks all of these predicates.
pub fn admit_approval<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    proposal: Option<&EntryPayload>,
) -> Outcome<()> {
    admit_approval_scoped(db, book, capability, proposal, None)
}

/// [`admit_approval`] for an approval targeting an explicit Appendix A branch
/// coordinate (`None` targets trunk).
pub fn admit_approval_scoped<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    proposal: Option<&EntryPayload>,
    target_coordinate: Option<Id128>,
) -> Outcome<()> {
    let target = proposal.map_or(ApprovalTarget::Class(None), ApprovalTarget::Entry);
    if let Err(refused) = approval_base(book, capability, target, target_coordinate) {
        return Ok(Err(refused));
    }
    let current = match current_at(db, book, capability)? {
        Ok(current) => current,
        Err(refused) => return Ok(Err(refused)),
    };
    if let Some(caveat) = approval_issuance_caveat(capability) {
        let commitment = capability.commitment().map_err(capability_error)?;
        let Some(issued) = db.vertex(issuance_vid(book.book_id, &commitment))? else {
            return Ok(Err(approval_issuance_missing(caveat)));
        };
        issued_here(&issued, book.book_id, &commitment)?;
    }
    let accounts = account_scope(db, book, &current)?;
    Ok(approval_reach(
        book,
        capability,
        target,
        target_coordinate,
        accounts.as_ref(),
    )
    .map_err(|denial| refusal(&denial)))
}

/// Record one approval over a proposal digest.
#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    /// The approver's capability; it must hold `approve`.
    pub capability: Capability,
    /// The `proposal_digest` of the entry being approved.
    pub approved_proposal_digest: [u8; 32],
    pub role: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Approved {
    Recorded {
        approval: ApprovalRef,
        security_policy_epoch: u64,
        recorded_at: CommitSeq,
    },
    /// The identical approval already exists; nothing was written.
    AlreadyRecorded {
        approval: ApprovalRef,
        recorded_at: CommitSeq,
    },
}

impl Approved {
    #[must_use]
    pub fn approval(&self) -> ApprovalRef {
        match self {
            Self::Recorded { approval, .. } | Self::AlreadyRecorded { approval, .. } => *approval,
        }
    }

    #[must_use]
    pub fn recorded_at(&self) -> CommitSeq {
        match self {
            Self::Recorded { recorded_at, .. } | Self::AlreadyRecorded { recorded_at, .. } => {
                *recorded_at
            }
        }
    }
}

/// Submit an approval without a signature. It is admitted like
/// [`record_signed_approval`] and then always refused (FA-REF-205): with no
/// registered key the refusal says how to register one, with a key it asks
/// for that key's signature (plan §14.5, fa-z46b). It exists so a caller that
/// holds no key learns which of the two applies; it never records.
pub async fn record_approval<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
) -> Outcome<Approved> {
    record_signed_approval(db, ctx, book, req, None).await
}

/// An approver's signature over its approval and the verifier that checks
/// it (plan §14.5, fa-kae).
#[derive(Clone, Copy, Debug)]
pub struct SignedBy {
    pub signature: PrincipalSignature,
    pub verifier: &'static dyn SignatureVerifier,
}

/// Record an approval (plan Appendix A `Approval`): admitted from the
/// capability alone (it holds `approve`, which no Agent or System profile
/// can), current at the admission point, bound to the epoch witnessed in
/// the same transaction. One commit on success.
///
/// The approver signs (plan §14.5 non-repudiation, fa-kae, fa-z46b). Its key
/// chain is read with point witnesses in the approval's transaction, and
/// `signed` must be its current key's Ed25519 signature over the approval's
/// digest; the record keeps it beside the unchanged body. A principal with no
/// registered key, or no signature, is refused. A concurrent rotation
/// invalidates the approval.
pub async fn record_signed_approval<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    signed: Option<SignedBy>,
) -> Outcome<Approved> {
    record_scoped_approval(db, ctx, book, req, None, None, signed).await
}

/// [`record_signed_approval`] with explicit Appendix A `effects_digest` and/or
/// `target_coordinate` binding (v3 body when either is `Some`, the v1 body
/// when both are `None`). The principal-key signature covers the scoped v3
/// approval digest.
#[allow(clippy::too_many_arguments)]
pub async fn record_scoped_approval<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    effects_digest: Option<[u8; 32]>,
    target_coordinate: Option<Id128>,
    signed: Option<SignedBy>,
) -> Outcome<Approved> {
    record_approval_with_target(
        db,
        ctx,
        book,
        req,
        signed,
        None,
        effects_digest,
        target_coordinate,
    )
    .await
}

/// [`record_approval`] of a complete canonical proposal: admitted like
/// [`record_signed_approval_for`], then always refused for want of a
/// signature.
pub async fn record_approval_for<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    proposal: &EntryPayload,
    role: u16,
) -> Outcome<Approved> {
    record_signed_approval_for(db, ctx, book, capability, proposal, role, None).await
}

/// Record a signed approval of a complete canonical proposal. The digest and
/// class are derived together from `proposal`; no caller-supplied class
/// can stand in for the bytes being approved. An ordinary Original/Adjusting
/// posting also establishes its account, period, effective-date and per-leg
/// amount reach. Nonlocal and control effects remain whole-book approvals.
/// The approver's signature is required as in [`record_signed_approval`].
///
/// A scoped or amount-bound capability must have its canonical body retained
/// in this book's issuance journal, so consumption independently enforces its
/// restrictions without changing the Approval wire format.
pub async fn record_signed_approval_for<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: Capability,
    proposal: &EntryPayload,
    role: u16,
    signed: Option<SignedBy>,
) -> Outcome<Approved> {
    if proposal.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the approved proposal names another book",
            "plan Appendix A Approval (the approval and proposal belong to one book)",
            "approve the canonical proposal in the book it names",
        )));
    }
    let approved_proposal_digest = proposal.proposal_digest()?;
    record_approval_with_target(
        db,
        ctx,
        book,
        ApprovalRequest {
            capability,
            approved_proposal_digest,
            role,
        },
        signed,
        Some(proposal),
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn record_approval_with_target<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ApprovalRequest,
    signed: Option<SignedBy>,
    proposal: Option<&EntryPayload>,
    effects_digest: Option<[u8; 32]>,
    target_coordinate: Option<Id128>,
) -> Outcome<Approved> {
    if let Err(refused) =
        admit_approval_scoped(db, book, &req.capability, proposal, target_coordinate)?
    {
        return Ok(Err(refused));
    }
    let target = proposal.map_or(ApprovalTarget::Class(None), ApprovalTarget::Entry);
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(caveat) = approval_issuance_caveat(&req.capability) {
        let commitment = req.capability.commitment().map_err(capability_error)?;
        let Some(issued) = txn.vertex(db, issuance_vid(book.book_id, &commitment))? else {
            txn.abort();
            return Ok(Err(approval_issuance_missing(caveat)));
        };
        issued_here(&issued, book.book_id, &commitment)?;
    }
    let accounts = approval_accounts(ApprovalReads::Txn(&txn), db, book, &req.capability)?;
    if let Err(denial) = approval_reach(
        book,
        &req.capability,
        target,
        target_coordinate,
        accounts.as_ref(),
    ) {
        txn.abort();
        return Ok(Err(refusal(&denial)));
    }
    let epoch = epoch_witness(&txn, db)?;
    let mut approval = match Approval::by(
        &req.capability,
        Op::Approve,
        book.book_id,
        req.approved_proposal_digest,
        epoch,
        req.role,
    )
    .map_err(capability_error)?
    {
        Ok(a) => a,
        Err(d) => {
            txn.abort();
            return Ok(Err(refusal(&d)));
        }
    };
    if let Some(effects) = effects_digest {
        approval = approval.with_effects_digest(effects);
    }
    if let Some(coord) = target_coordinate {
        approval = approval.with_target_coordinate(coord);
    }
    let digest = approval
        .digest()
        .map_err(|e| KernelError::Model(e.into()))?;
    let keys =
        crate::principal_key::chain(db, book, approval.principal, |vid| Ok(txn.vertex(db, vid)?))?;
    if let Some(key) = keys.last()
        && crate::principal_key::retirement_at(db, key, |vid| Ok(txn.vertex(db, vid)?))?.is_some()
    {
        txn.abort();
        return Ok(Err(crate::principal_key::key_refusal(
            &KeyError::Retired,
            true,
        )));
    }
    let signature_check = match (keys.last(), &signed) {
        (None, _) => Err(KeyError::NoKey),
        (Some(_), None) => Err(KeyError::Unsigned),
        (Some(current), Some(signed)) => signed.signature.check(
            &digest,
            current.key.generation,
            &current.key.public_key,
            signed.verifier,
        ),
    };
    if let Err(error) = signature_check {
        txn.abort();
        return Ok(Err(crate::principal_key::key_refusal(&error, true)));
    }
    let bytes = approval
        .record_bytes(signed.as_ref().map(|s| &s.signature))
        .map_err(|e| KernelError::Model(e.into()))?;
    let vid = approval_vid(
        book.book_id,
        approval.principal,
        &approval.approved_proposal_digest,
        epoch,
    );
    let handle = ApprovalRef {
        approval_vid: vid,
        approved_digest: approval.approved_proposal_digest,
    };
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        return Ok(match prop(&row, property::FA_PAYLOAD) {
            Some(CanonicalScalar::Bytes(b)) if b.as_slice() == bytes.as_slice() => {
                if crate::outcome::original(db, &row)? {
                    Ok(Approved::AlreadyRecorded {
                        approval: handle,
                        recorded_at: row.created_at,
                    })
                } else {
                    Err(rewritten_approval(vid))
                }
            }
            // An earlier version recorded this slot unsigned. The record is
            // immutable, so signing the same proposal again cannot repair it.
            Some(CanonicalScalar::Bytes(b))
                if Approval::decode_record(b.as_slice())
                    .map_err(|e| KernelError::Model(e.into()))?
                    .1
                    .is_none() =>
            {
                Err(if crate::outcome::original(db, &row)? {
                    unsigned_approval(vid)
                } else {
                    rewritten_approval(vid)
                })
            }
            _ => Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "approval {:032x} already exists for this approver, proposal and epoch with different content",
                    vid.0
                ),
                "plan Appendix A Approval (one per approver, proposal and policy epoch)",
                "cite the existing approval; re-approving under a different capability or role needs a new policy epoch",
            )),
        });
    }
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("approval.payload", bytes)?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("approval.digest", digest.to_vec())?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    batch.create_vertex(vid, vec![label::APPROVAL], props);
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(Approved::Recorded {
            approval: handle,
            security_policy_epoch: epoch,
            recorded_at: seq,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a concurrent commit invalidated this approval's witness: {detail}"),
                "FG-LAW-FCW-01 (first committer wins)",
                "the security policy moved; approve again under the current epoch",
            )))
        }
        Err(e) => Err(e.into()),
    }
}

/// The one `effective_to` this subset accepts. The security policy is
/// selected by known-at (the epoch a commit witnesses), not by effective
/// date: an activation governs every commit after it, whatever date the
/// entry carries. A bounded interval would claim a date scoping the kernel
/// does not enforce, so it is refused rather than recorded and ignored.
pub const OPEN_END: DateDay = DateDay(i32::MAX);

/// The `PolicyControl` proposal that activates `policy_oid` from
/// `effective_from` onward, `[effective_from, OPEN_END)`, the one interval
/// this subset accepts. Approvers approve its `proposal_digest()` before
/// [`activate_policy`] commits it.
#[must_use]
pub fn activation_proposal(
    book: &BookContext,
    principal: VId,
    policy_oid: [u8; 32],
    effective_from: DateDay,
    idempotency_key: &[u8],
    description: Erasable<String>,
) -> EntryPayload {
    EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date: effective_from,
        document_date: None,
        description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::PolicyActivation {
            policy_oid: Oid(policy_oid),
            effective_from,
            effective_to: OPEN_END,
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: idempotency_key.to_vec(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::POLICY_ACTIVATION,
            spec_body_digest: policy_oid,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

#[derive(Clone, Debug)]
pub struct ActivationRequest {
    pub proposal: EntryPayload,
    pub capability: Capability,
    pub approvals: Vec<ApprovalRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyActivated {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub recorded_at: CommitSeq,
    pub control_entry: VId,
    /// The same activation was already recorded (FA-INV-09): this is that
    /// outcome, nothing was written, and its approvals were not re-judged
    /// (they were judged at its own commit, under the epoch it then moved).
    pub already_recorded: bool,
}

/// The recorded outcome of the activation at `row`: its epochs are read
/// from the book root as of the activation's own commit, which is the
/// commit that moved the epoch to `to_epoch`.
fn recorded_activation<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    row: &fgdb::VertexRow,
) -> Result<PolicyActivated, KernelError> {
    let root = db
        .vertex_at(book_root(), row.created_at)?
        .ok_or_else(|| KernelError::Corrupt("no book root at the activation's commit".into()))?;
    let to_epoch = epoch_from(prop(&root, property::SECURITY_POLICY_EPOCH))?;
    let from_epoch = to_epoch.checked_sub(1).ok_or_else(|| {
        KernelError::Corrupt(format!(
            "activation {:032x} is recorded but the epoch at its commit is 0",
            row.vid.0
        ))
    })?;
    Ok(PolicyActivated {
        from_epoch,
        to_epoch,
        recorded_at: row.created_at,
        control_entry: row.vid,
        already_recorded: true,
    })
}

/// An existing row at the activation's identity (plan §4.9, FA-INV-09):
/// the recorded outcome when the proposal is the same — byte for byte, or
/// semantically equal under the book key (an erasable description re-sealed
/// with fresh salt is the same request) — and a conflict otherwise.
fn recorded_or_conflict<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &fgdb::VertexRow,
    proposal: &EntryPayload,
    proposal_digest: &[u8; 32],
    approvals: &[ApprovalRef],
) -> Outcome<PolicyActivated> {
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "idempotency key reused with different content; the recorded entry is {:032x}",
                row.vid.0
            ),
            "plan §4.9 (identity is derived from the key; content is bound by proposal_digest)",
            "resubmit the identical activation to get the recorded outcome, or use a new idempotency key",
        )
    };
    if !crate::entry_storage::has_class_mirror(row, EntryClass::POLICY_CONTROL) {
        return Ok(Err(conflict()));
    }
    let stored = crate::entry_storage::decode_at(db, row, db.frontier()?)?;
    if stored.proposal.class != EntryClass::POLICY_CONTROL || stored.approvals != approvals {
        return Ok(Err(conflict()));
    }
    if !crate::outcome::verify_control_recorded(db, row, &stored)? {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    if &stored.proposal_digest == proposal_digest {
        return recorded_activation(db, row).map(Ok);
    }
    match (
        stored.proposal.semantic_digest(&book.seal_key),
        proposal.semantic_digest(&book.seal_key),
    ) {
        (Ok(a), Ok(b)) if a == b => recorded_activation(db, row).map(Ok),
        (Ok(_), Ok(_)) => Ok(Err(conflict())),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                format!(
                    "an activation with this identity exists ({:032x}) but a sealed field cannot be opened, so equivalence cannot be verified",
                    row.vid.0
                ),
                "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                "resubmit the exact prepared bytes to get the recorded outcome, or use a new idempotency key",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}

/// Activate a security policy: one commit journaling the `PolicyControl`
/// entry (legs = [], `ControlPayload::PolicyActivation`) and moving the
/// book's `security_policy_epoch` by compare-and-set from the value this
/// transaction witnessed. Refused before any read: a malformed proposal, an
/// interval other than `[effective_date, OPEN_END)`, a policy digest this
/// build does not enforce, a capability that is not the preparer's,
/// lacks `rule_change`, or has expired. Then the identity: the same
/// activation again is its recorded outcome. Then authority at commit: the
/// `policy-activate` SoD row (two Human approvers who are not the preparer,
/// recorded under the current epoch).
pub async fn activate_policy<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: ActivationRequest,
) -> Outcome<PolicyActivated> {
    let proposal = &req.proposal;
    let activation = match (&proposal.control, proposal.validate()) {
        (
            Some(ControlPayload::PolicyActivation {
                policy_oid,
                effective_from,
                effective_to,
            }),
            Ok(()),
        ) if proposal.class == EntryClass::POLICY_CONTROL => {
            Some((policy_oid.0, *effective_from, *effective_to))
        }
        _ => None,
    };
    let Some((policy_oid, effective_from, effective_to)) = activation else {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a policy activation is a valid PolicyControl entry carrying a PolicyActivation payload",
            "Appendix A ControlPayload::PolicyActivation",
            "build the proposal with fa_journal::activation_proposal",
        )));
    };
    if proposal.base_totals.is_some() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a policy activation carries base_totals but has no legs to value",
            "plan §5.2 (functional-currency valuations belong to monetary legs)",
            "remove base_totals; build the control with fa_journal::activation_proposal",
        )));
    }
    if effective_from != proposal.effective_date || effective_to != OPEN_END {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "this slice activates a policy from its own effective date onward: effective_from must equal effective_date ({}) and effective_to must be OPEN_END",
                proposal.effective_date.render()
            ),
            "plan §14.2 (policy is selected by known-at, the security_policy_epoch a commit witnesses, not by effective date)",
            "build the proposal with fa_journal::activation_proposal; date-scoped policy versions land with loaded, versioned policies",
        )));
    }
    if proposal.book_id != book.book_id || proposal.branch_id != Id128::TRUNK {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            "the activation names another book or a branch",
            "plan §2.2",
            "activate on this book's trunk",
        )));
    }
    // Admission before any read: the policy is the one this build enforces,
    // and the capability is the preparer's, current, and holds the SoD
    // row's preparer op.
    let steward = steward()?;
    if let Err(d) = steward.check_activation(&policy_oid) {
        return Ok(Err(refusal(&d)));
    }
    let key = fa_policy::sod::control_key("PolicyControl", None, "Activate");
    let Some(op) = steward.preparer_op(&key) else {
        return Err(KernelError::Corrupt(
            "sod_policy.toml has no policy-activate rule".into(),
        ));
    };
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(refusal(&d)));
    }
    let at = db.frontier()?;
    if let Err(d) = fa_policy::current(&req.capability, at) {
        return Ok(Err(refusal(&d)));
    }
    if let Err(r) = capability_admitted(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    // Authenticate recovered legacy-key coverage and original retry rows
    // after current whole-book authority has been admitted.
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let proposal_digest = proposal.proposal_digest()?;
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let evid = entry_vid(
        book.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    if let Err(r) = crate::outcome::witness_named_key(
        &txn,
        db,
        book.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        evid,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        return recorded_or_conflict(db, book, &row, proposal, &proposal_digest, &req.approvals);
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    // The witnessed scalar is the compare-and-set's expectation (absent on
    // a book that never activated a policy).
    let witnessed = txn.vertex_scalar(db, book_root(), property::SECURITY_POLICY_EPOCH)?;
    let epoch = epoch_from(witnessed.as_ref())?;
    let preparer = Party::for_capability(proposal.principal_ref, &req.capability);
    if let Err(r) = authorize_approvals(
        &txn,
        db,
        book,
        &req.approvals,
        &proposal_digest,
        epoch,
        &key,
        0,
        preparer,
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let next_epoch = epoch
        .checked_add(1)
        .ok_or_else(|| KernelError::Corrupt("security_policy_epoch overflow".into()))?;
    let next = i64::try_from(next_epoch)
        .map(CanonicalScalar::Int)
        .map_err(|_| KernelError::Corrupt("security_policy_epoch exceeds i64".into()))?;
    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    batch.compare_and_set_vertex_property(
        book_root(),
        property::SECURITY_POLICY_EPOCH,
        witnessed,
        next,
        WriteMismatchPolicy::AbortWrite,
    );
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(PolicyActivated {
            from_epoch: epoch,
            to_epoch: next_epoch,
            recorded_at: seq,
            control_entry: evid,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a concurrent commit invalidated this activation's witness: {detail}"),
                "FG-LAW-FCW-01 (first committer wins)",
                "re-read the policy epoch, re-approve under it, and retry",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the security policy epoch moved under this activation",
                "plan §14.2 (policy changes are serialized through the epoch)",
                "re-read the policy epoch, re-approve under it, and retry",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(evid)? {
            // Lost the identity race: the recorded outcome if it is the same
            // activation, a conflict if it is not.
            Some(row) => {
                recorded_or_conflict(db, book, &row, proposal, &proposal_digest, &req.approvals)
            }
            None => {
                if db
                    .vertex(crate::outcome::entry_outcome_vid(proposal))?
                    .is_some()
                {
                    Ok(Err(crate::outcome::key_conflict()))
                } else {
                    Err(KernelError::Corrupt(
                        "identity spent but no live row".into(),
                    ))
                }
            }
        },
        Err(e) => Err(e.into()),
    }
}

/// `vid(revocation of C) = H("fa:vid:capability-revocation:v1" ‖ book ‖
/// commitment(C))`: one revocation per capability by identity, found by a
/// point read.
#[must_use]
pub fn revocation_vid(book: Id128, commitment: &[u8; 32]) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:capability-revocation:v1");
    h.update(&book.0);
    h.update(commitment);
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// A complete authority path, including the unissued embedded/launch root
/// when its commitment is recorded. A retained legacy issuance may instead
/// end at its own explicitly unlinked origin. No partial path authorizes an
/// operation or makes an issued token appear unrevoked.
struct IssuanceAncestry {
    commitments: Vec<[u8; 32]>,
    issuers: BTreeSet<VId>,
    issued_depth: usize,
}

fn incomplete_issuance_lineage(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::CAPABILITY_NOT_ISSUED,
        exit::SAFETY,
        message,
        "plan §14.2 / registries/limits.toml max_issuance_lineage (every issuance ancestor must be validated)",
        format!(
            "ask a current steward to issue a capability within {MAX_ISSUANCE_LINEAGE} journaled issuances of its root (`fa capability issue`); inspect `fa capability list --json` and retain any inconsistent authority history",
        ),
    )
}

/// Walk issuance identities through the caller's read boundary. Passing
/// `txn.vertex` makes every link, including an absent root, a point witness;
/// ordinary admission and status use exactly the same validation. The final
/// root lookup is necessary even at the bound: absence is a completed path,
/// another issuance is a refusal rather than a truncated success.
fn issuance_ancestry(
    book: Id128,
    commitment: &[u8; 32],
    require_issuance: bool,
    mut read: impl FnMut(VId) -> Result<Option<fgdb::VertexRow>, KernelError>,
) -> Outcome<IssuanceAncestry> {
    let mut ancestry = IssuanceAncestry {
        commitments: Vec::new(),
        issuers: BTreeSet::new(),
        issued_depth: 0,
    };
    let mut seen = BTreeSet::new();
    let mut at = *commitment;
    let mut expected_holder = None;
    loop {
        if !seen.insert(at) {
            return Ok(Err(incomplete_issuance_lineage(
                "the capability's issuance lineage is cyclic; its authority cannot be established",
            )));
        }
        ancestry.commitments.push(at);
        let Some(row) = read(issuance_vid(book, &at))? else {
            if require_issuance && ancestry.issued_depth == 0 {
                return Ok(Err(incomplete_issuance_lineage(
                    "this holder-bound capability was never issued in this book",
                )));
            }
            return Ok(Ok(ancestry));
        };
        if ancestry.issued_depth == MAX_ISSUANCE_LINEAGE {
            return Ok(Err(incomplete_issuance_lineage(format!(
                "the capability exceeds max_issuance_lineage={MAX_ISSUANCE_LINEAGE}; an unchecked ancestor cannot authorize it",
            ))));
        }
        let (issued, parent) = issued_here(&row, book, &at)?;
        if expected_holder.is_some_and(|holder| issued.holder() != holder) {
            return Err(KernelError::Corrupt(
                "an issuance names a parent capability held by another principal".into(),
            ));
        }
        ancestry.issued_depth += 1;
        ancestry.issuers.insert(issued.issuer());
        expected_holder = Some(issued.issuer());
        match parent {
            Some(parent) => at = parent,
            None => return Ok(Ok(ancestry)),
        }
    }
}

fn admits_child_issuance(ancestry: &IssuanceAncestry) -> Result<(), Refusal> {
    if ancestry.issued_depth >= MAX_ISSUANCE_LINEAGE {
        Err(incomplete_issuance_lineage(format!(
            "issuing another capability would exceed max_issuance_lineage={MAX_ISSUANCE_LINEAGE}",
        )))
    } else {
        Ok(())
    }
}

/// The authority lineage of the capability `commitment` names (plan §14.3
/// `session_lineage`, §14.5): every principal who issued it, directly or
/// through earlier issuances, read from its journaled issuance rows as
/// point witnesses of `txn`. An issuance entry's principal is its issuer
/// (the kernel admits an issuance only when the issued body names the
/// issuing principal), and its control origin names the issuer's own
/// commitment, the next row up. A capability with no issuance row (an
/// embedded or launch capability) ends the walk. `None` when the chain
/// does not end within `MAX_ISSUANCE_LINEAGE` rows or returns to a
/// commitment it passed, so the exclusion stays undecided (fail closed).
pub fn authority_lineage<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    commitment: &[u8; 32],
) -> Result<Option<BTreeSet<VId>>, KernelError> {
    lineage_through(ApprovalReads::Txn(txn), db, book, commitment)
}

/// [`authority_lineage`] read through `reads`.
fn lineage_through<V: asupersync::fs::Vfs + Clone>(
    reads: ApprovalReads<'_>,
    db: &Database<V>,
    book: &BookContext,
    commitment: &[u8; 32],
) -> Result<Option<BTreeSet<VId>>, KernelError> {
    match issuance_ancestry(book.book_id, commitment, false, |vid| reads.vertex(db, vid))? {
        Ok(ancestry) => Ok(Some(ancestry.issuers)),
        // This API's fail-closed contract is an undecided exclusion, not
        // an empty lineage. Corrupt retained rows still propagate above.
        Err(_) => Ok(None),
    }
}

fn admitted_issuance_ancestry(
    book: Id128,
    capability: &Capability,
    at: CommitSeq,
    mut read: impl FnMut(VId) -> Result<Option<fgdb::VertexRow>, KernelError>,
) -> Outcome<IssuanceAncestry> {
    let commitment = capability.commitment().map_err(capability_error)?;
    let required = capability.possession().is_some() || !capability.daily_totals().is_empty();
    let ancestry = match issuance_ancestry(book, &commitment, required, &mut read)? {
        Ok(ancestry) => ancestry,
        Err(refusal) => return Ok(Err(refusal)),
    };
    for ancestor in &ancestry.commitments {
        if let Err(refusal) = not_revoked(read(revocation_vid(book, ancestor))?) {
            return Ok(Err(refusal));
        }
    }
    if !capability.daily_totals().is_empty() {
        let root = capability.daily_root().unwrap_or(commitment);
        let row = read(issuance_vid(book, &root))?;
        if let Err(refusal) = daily_root_current(row.as_ref(), book, capability, &root, at)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = not_revoked(read(revocation_vid(book, &root))?) {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(ancestry))
}

/// Admit an ordinary control write, then point-witness its current
/// authority. Control proposals and approval digests are not authenticated
/// posting rehearsal certificates, so a `requires_dry_run` capability
/// cannot publish them through this path. Keeping the check here also
/// covers façade controls that stage their own transactions.
///
/// A revocation committed after the authority read makes the transaction
/// a first-committer-wins conflict (plan §14.2).
pub fn capability_witness<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(refusal(&denial)));
    }
    capability_authority_witness(txn, db, book, capability)
}

/// Point-witness authority without deciding whether a write may publish.
/// The posting pipeline verifies its rehearsal prerequisite separately;
/// read-only reviews and control preparations defer publication admission.
/// Prepared publishers must check their bound capability before committing.
/// Ordinary control writers must use [`capability_witness`].
pub(crate) fn capability_authority_witness<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    Ok(
        admitted_issuance_ancestry(book.book_id, capability, txn.basis(), |vid| {
            Ok(txn.vertex(db, vid)?)
        })?
        .map(|_| ()),
    )
}

/// The capability is not revoked at the admission point (the head this
/// single-writer handle opens its transaction on), for a write that reads
/// the head before its transaction does (the sweeps' candidate scans): a
/// revoked token is refused before it observes anything, not even whether
/// work is due. The write still takes [`capability_witness`] inside its
/// transaction, the read a concurrent revocation invalidates.
pub fn capability_admitted<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    Ok(
        admitted_issuance_ancestry(book.book_id, capability, db.frontier()?, |vid| {
            Ok(db.vertex(vid)?)
        })?
        .map(|_| ()),
    )
}

/// A daily quota cannot acquire authority by naming another root, or keep
/// operating after that root expires. Revocation is point-witnessed by the
/// caller as well as the presented issuance's own revocation.
fn daily_root_current(
    row: Option<&fgdb::VertexRow>,
    book: Id128,
    capability: &Capability,
    root: &[u8; 32],
    at: CommitSeq,
) -> Outcome<()> {
    let Some(row) = row else {
        return Ok(Err(crate::usage::not_issued(
            "the daily spending root issuance is missing",
        )));
    };
    let (original, _) = crate::usage::issued_capability(row, book, root)?;
    if original.daily_root().is_some()
        || original.daily_totals().is_empty()
        || capability.daily_totals().iter().any(|(unit, max)| {
            original
                .daily_totals()
                .get(unit)
                .is_none_or(|bound| max > bound)
        })
    {
        return Ok(Err(crate::usage::mismatch(
            "daily spending lineage does not attenuate an original issued quota",
        )));
    }
    if let Err(denial) = fa_policy::current(&original, at) {
        return Ok(Err(refusal(&denial)));
    }
    Ok(Ok(()))
}

/// A capability that is current at the head: not expired at the admission
/// point and not revoked there. Only [`current_at`] makes one, and
/// [`account_scope`] requires it, so the chart is never read for a token
/// that is expired or revoked now (WhiteCreek 3559): such a token gets its
/// expiry or revocation refusal whichever accounts it names.
#[derive(Clone, Copy, Debug)]
pub struct Current<'c> {
    capability: &'c Capability,
    at: CommitSeq,
}

impl<'c> Current<'c> {
    #[must_use]
    pub fn capability(&self) -> &'c Capability {
        self.capability
    }

    /// The head the capability was found current at.
    #[must_use]
    pub fn at(&self) -> CommitSeq {
        self.at
    }
}

/// The capability is current at the head this single-writer handle
/// observes (plan §14.2): its declared expiry bound is above the head
/// (fa-policy), its complete issuance ancestry is valid, and no revocation
/// names it or an ancestor there. A write still takes
/// [`capability_witness`] inside its transaction for first-committer-wins.
pub fn current_at<'c, V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &'c Capability,
) -> Outcome<Current<'c>> {
    current_for_book(db, book.book_id, capability)
}

fn current_for_book<'c, V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: Id128,
    capability: &'c Capability,
) -> Outcome<Current<'c>> {
    let at = db.frontier()?;
    if let Err(d) = fa_policy::current(capability, at) {
        return Ok(Err(refusal(&d)));
    }
    if let Err(r) = admitted_issuance_ancestry(book, capability, at, |vid| Ok(db.vertex(vid)?))? {
        return Ok(Err(r));
    }
    Ok(Ok(Current { capability, at }))
}

/// Compile the capability's `accounts` caveat for this book (plan §14.2):
/// each root code's account vid and its `CHILD_OF` descendants at the
/// [`Current`] validation frontier, walked from the roots downward, so the
/// compile reads only accounts inside the scope and observes nothing the
/// caveat does not already name. It takes a [`Current`] proof: a token
/// expired or revoked now never reaches the chart. `None` when the capability
/// carries no `accounts` caveat. A root the chart lacks contributes only its
/// own vid, which names no account, so every act on a real account is refused
/// under it.
pub fn account_scope<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    current: &Current<'_>,
) -> Result<Option<AccountScope>, KernelError> {
    account_scope_at(db, book, current, current.at())
}

/// Compile the capability's `accounts` caveat for this book at recorded prefix
/// `at` (plan §14.2, bead fa-0x0.1): walks `CHILD_OF` strictly downward from
/// the caveat's own roots at `at`, observing no account outside the scope.
pub fn account_scope_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    current: &Current<'_>,
    at: CommitSeq,
) -> Result<Option<AccountScope>, KernelError> {
    let Some(roots) = current.capability.accounts() else {
        return Ok(None);
    };
    let mut members = BTreeSet::new();
    let mut pending: Vec<VId> = roots
        .iter()
        .map(|code| account_vid(book.book_id, code))
        .collect();
    while let Some(vid) = pending.pop() {
        if members.insert(vid) {
            pending.extend(db.in_neighbours_at(vid, relation::CHILD_OF, at)?);
        }
    }
    Ok(Some(AccountScope::compiled(members)))
}

/// The period `code` names in this book's calendar, computed from the
/// calendar alone (codes are `FY{year}-…`, plan §7.3), so a `periods` or
/// `effective` caveat is judged before the period row is read. `None` when
/// the code names no period of the calendar.
#[must_use]
pub fn calendar_period(book: &BookContext, code: &str) -> Option<PeriodDef> {
    let (year, _) = code.strip_prefix("FY")?.rsplit_once('-')?;
    let year = year.parse::<i32>().ok()?;
    book.calendar
        .periods_for_year(year)
        .ok()?
        .into_iter()
        .find(|p| p.code == code)
}

/// The period `day` resolves to in this book's calendar (with an explicit
/// `hint` for a date shared with a special period), from the calendar alone;
/// `None` when it resolves to no single period.
pub(crate) fn resolved_period(
    book: &BookContext,
    day: DateDay,
    hint: Option<&str>,
) -> Option<String> {
    let fy = book.calendar.fiscal_year_of(day).ok()?;
    let periods = book.calendar.periods_for_year(fy).ok()?;
    fa_time::resolve_period(&periods, day, hint)
        .ok()
        .map(|p| p.code.clone())
}

/// The scope caveats admit the effects a posting proposal's payload alone
/// determines (plan §14.2, CobaltGull 3570): its legs' accounts, the period
/// its date resolves to and that date, and, for an Adjusting with
/// `auto_reverse_on`, the scheduled reversal's period and date — the System
/// mints that reversal later under the scope admitted now. A date that
/// resolves to no single period reaches none here; the pipeline refuses it
/// before anything is written. The targets a commit releases, applies to or
/// undoes are judged inside its transaction by
/// [`entry_in_scope_by_metadata`].
pub fn payload_reach(
    capability: &Capability,
    book: &BookContext,
    proposal: &EntryPayload,
    accounts: Option<&AccountScope>,
) -> Result<(), Denial> {
    payload_reach_in_branch(capability, book, proposal, accounts, proposal.branch_id)
}

/// The draft protocol supplies a validated logical branch while keeping the
/// exact reviewed trunk proposal unchanged. All other callers use the actual
/// payload branch through `payload_reach`.
pub(crate) fn payload_reach_in_branch(
    capability: &Capability,
    book: &BookContext,
    proposal: &EntryPayload,
    accounts: Option<&AccountScope>,
    branch: Id128,
) -> Result<(), Denial> {
    fa_policy::require_class(capability, Some(proposal.class))?;
    let legs: Vec<VId> = proposal.legs.iter().map(|l| l.account_ref).collect();
    let mut periods: Vec<String> = resolved_period(
        book,
        proposal.effective_date,
        proposal.effective_period.as_ref().map(|p| p.code.as_str()),
    )
    .into_iter()
    .collect();
    let mut through = proposal.effective_date;
    if let Ok(Some((reverse_on, _))) = crate::schedule::auto_reverse(proposal) {
        periods.extend(resolved_period(book, reverse_on, None));
        through = through.max(reverse_on);
    }
    let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
    let leg_dims: Vec<&[(u32, VId)]> = proposal
        .legs
        .iter()
        .map(|l| l.dimension_set.as_slice())
        .collect();
    fa_policy::reach_for_legs(
        capability,
        &Reach {
            branch: Some(branch),
            observes: fa_policy::Observes::Head,
            periods: Some(&codes),
            through: Some(through),
            accounts: Some(&legs),
        },
        accounts,
        proposal.class,
        book.book_id,
        &leg_dims,
    )
}

/// Validate a control publication against the canonical scope/class contract
/// in `registries/entry_classes.toml` (`[[control_payload]]`, `fa-0hs4.18`).
///
/// Enforces:
/// - the discriminant is registered and supported (`ErasureCut` refuses);
/// - `class` is registered and listed in the discriminant's `allowed_classes`;
/// - `Book`-scoped controls refuse any posting date or `effective_period`;
/// - `Period`-scoped controls require a posting date (and `PeriodTransition`
///   requires its named `effective_period`);
/// - `DispositionDependent` controls (`ReservationRelease`) delegate posting
///   date / period judgment to the disposition and authenticated Pending target.
pub fn validate_control_scope(
    class: EntryClass,
    control: &ControlPayload,
    posting_date: Option<DateDay>,
    effective_period: Option<&PeriodRef>,
) -> Result<fa_registry::ControlScope, Refusal> {
    let classes = fa_registry::EntryClasses::embedded().map_err(|e| {
        Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!("embedded entry_classes.toml failed to load: {e}"),
            "registries/entry_classes.toml",
            "rebuild with valid embedded registries",
        )
    })?;
    let payloads = fa_registry::ControlPayloads::embedded(&classes).map_err(|e| {
        Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!("embedded control_payload registry failed to load: {e}"),
            "registries/entry_classes.toml",
            "rebuild with valid embedded registries",
        )
    })?;
    let Some(row) = payloads.by_tag(control.tag()) else {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!(
                "control payload `{}` (tag {}) is not registered",
                control.variant_name(),
                control.tag()
            ),
            "registries/entry_classes.toml ([[control_payload]])",
            "register the control discriminant before publishing it",
        ));
    };
    if !row.supported {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!(
                "control payload `{}` (tag {}) is not supported by this build",
                row.name, row.tag
            ),
            "registries/entry_classes.toml ([[control_payload]].supported)",
            "use a supported control payload",
        ));
    }
    let Some(class_name) = class.name() else {
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!("entry class tag {} is not registered", class.0),
            "registries/entry_classes.toml",
            "use a registered control entry class",
        ));
    };
    if !row
        .allowed_classes
        .iter()
        .any(|allowed| allowed == class_name)
    {
        return Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "control payload `{}` is not permitted under entry class `{class_name}` (allowed: {})",
                row.name,
                row.allowed_classes.join(", ")
            ),
            "registries/entry_classes.toml ([[control_payload]].allowed_classes)",
            "publish the control under one of its registered entry classes",
        ));
    }
    match row.scope {
        fa_registry::ControlScope::Book => {
            if posting_date.is_some() {
                return Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    format!(
                        "Book-scoped control `{}` (`{class_name}`) must not carry a posting date",
                        row.name
                    ),
                    "plan §7.1, registries/entry_classes.toml (scope = book)",
                    "omit the posting date when publishing a Book-scoped control",
                ));
            }
            if effective_period.is_some() {
                return Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    format!(
                        "Book-scoped control `{}` (`{class_name}`) must not carry an effective_period",
                        row.name
                    ),
                    "plan §7.1, registries/entry_classes.toml (scope = book)",
                    "omit effective_period when publishing a Book-scoped control",
                ));
            }
        }
        fa_registry::ControlScope::Period => {
            if posting_date.is_none() {
                return Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    format!(
                        "Period-scoped control `{}` (`{class_name}`) requires a posting date",
                        row.name
                    ),
                    "plan §7.1, registries/entry_classes.toml (scope = period)",
                    "supply the period's registered effective date",
                ));
            }
            if matches!(control, ControlPayload::PeriodTransition { .. })
                && effective_period.is_none()
            {
                return Err(Refusal::new(
                    code::STRUCTURE,
                    exit::USAGE,
                    "PeriodTransition requires its named effective_period",
                    "plan §7.1, §7.3 (PeriodTransition resolves against its named period)",
                    "name the target period in effective_period",
                ));
            }
        }
        fa_registry::ControlScope::DispositionDependent => {}
    }
    Ok(row.scope)
}

/// Whether the entry at `vid` lies wholly inside the capability's scope,
/// decided from its metadata alone (WhiteCreek 3575/3582): the ENTRY label,
/// the class and `_fa_effective_day` mirrors and each leg vertex's `account_ref`
/// mirror, each a projection point read of `txn` that copies only the
/// selected label or scalar and is a witness of the transaction. The
/// payload is never loaded, so an entry outside the scope is never
/// decoded; a caller decodes only an entry this admits. `false` for an
/// absent vertex or one that is not an entry. The period is resolved from
/// the date alone: a date shared with a special period (which only the
/// payload's `effective_period` names) fails closed under a `periods`
/// caveat. The act's own branch and `known_at` were judged at admission.
pub fn entry_in_scope_by_metadata<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
    accounts: Option<&AccountScope>,
    vid: VId,
) -> Result<bool, KernelError> {
    if txn.vertex_has_label(db, vid, label::ENTRY)? != Some(true) {
        return Ok(false);
    }
    // Only a class caveat needs this mirror to judge visibility. Other scope
    // guards must still exclude an entry with an unreadable payload (or an
    // absent class mirror) without observing or validating that payload.
    let class = if capability.classes().is_some() {
        let class = match txn.vertex_scalar(db, vid, property::CLASS)? {
            Some(CanonicalScalar::Int(tag)) => u16::try_from(tag)
                .ok()
                .map(EntryClass)
                .filter(|class| class.name().is_some())
                .ok_or_else(|| KernelError::Corrupt(format!("entry class mirror: {tag}")))?,
            other => {
                return Err(KernelError::Corrupt(format!(
                    "entry class mirror: {other:?}"
                )));
            }
        };
        if fa_policy::require_class(capability, Some(class)).is_err() {
            return Ok(false);
        }
        Some(class)
    } else {
        None
    };
    let day = match txn.vertex_scalar(db, vid, property::FA_EFFECTIVE_DAY)? {
        Some(CanonicalScalar::Int(d)) => {
            Some(DateDay(i32::try_from(d).map_err(|_| {
                KernelError::Corrupt(format!("entry _fa_effective_day {d}"))
            })?))
        }
        None => {
            // An undated Book-scoped control intentionally omits `_fa_effective_day`
            // (plan §7.1, `fa-0hs4.18`). Verify the class mirror actually names a
            // registered Book-scoped control before admitting without a day; any
            // Period-scoped entry missing its mirror remains corrupt.
            let mirror_class = match class {
                Some(class) => class,
                None => match txn.vertex_scalar(db, vid, property::CLASS)? {
                    Some(CanonicalScalar::Int(tag)) => u16::try_from(tag)
                        .ok()
                        .map(EntryClass)
                        .filter(|c| c.name().is_some())
                        .ok_or_else(|| {
                            KernelError::Corrupt(format!("entry class mirror: {tag}"))
                        })?,
                    other => {
                        return Err(KernelError::Corrupt(format!(
                            "entry class mirror: {other:?}"
                        )));
                    }
                },
            };
            if !mirror_class.is_book_scoped_control() {
                return Err(KernelError::Corrupt(
                    "entry _fa_effective_day mirror: None".into(),
                ));
            }
            // Undated Book-scoped controls never satisfy account, entity,
            // dimension, period, or effective-date posting caveats; they
            // require whole-book (or class-only) read authority.
            return Ok(capability.accounts().is_none()
                && capability.entities().is_none()
                && capability.dimensions().is_none()
                && capability.periods().is_none()
                && capability.effective_bound().is_none());
        }
        other => {
            return Err(KernelError::Corrupt(format!(
                "entry _fa_effective_day mirror: {other:?}"
            )));
        }
    };
    let day = day.expect("returned early for undated Book-scoped controls");
    let need_dims = capability.entities().is_some() || capability.dimensions().is_some();
    let mut legs: Vec<VId> = Vec::new();
    let mut leg_for_targets: Vec<Vec<(Option<u32>, VId)>> = Vec::new();
    for ordinal in 0..=u16::MAX {
        let leg = crate::rows::leg_vid(vid, ordinal);
        match txn.vertex_scalar(db, leg, property::ACCOUNT_REF)? {
            None => break,
            Some(CanonicalScalar::Bytes(b)) => {
                let raw: [u8; 16] = b.as_slice().try_into().map_err(|_| {
                    KernelError::Corrupt(format!("leg {ordinal} account_ref mirror width"))
                })?;
                legs.push(VId(u128::from_le_bytes(raw)));
                if need_dims {
                    leg_for_targets.push(leg_for_metadata(txn, db, leg)?);
                }
            }
            Some(other) => {
                return Err(KernelError::Corrupt(format!(
                    "leg {ordinal} account_ref mirror: {other:?}"
                )));
            }
        }
    }
    let for_slices: Vec<&[(Option<u32>, VId)]> =
        leg_for_targets.iter().map(Vec::as_slice).collect();
    Ok(footprint_in_scope(
        capability,
        accounts,
        book,
        &legs,
        &for_slices,
        day,
        class,
    ))
}

/// Metadata-only `relation::FOR` targets for one leg vertex: returns each
/// target's `(property::DIMENSION_ID, target_vid)` without decoding any
/// entry payload (`fa-0x0`).
fn leg_for_metadata<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    leg: VId,
) -> Result<Vec<(Option<u32>, VId)>, KernelError> {
    let mut targets = Vec::new();
    for target in txn.neighbours(db, leg, relation::FOR)? {
        let dim_id = match txn.vertex_scalar(db, target, property::DIMENSION_ID)? {
            Some(CanonicalScalar::Int(id)) => u32::try_from(id).ok(),
            _ => None,
        };
        targets.push((dim_id, target));
    }
    Ok(targets)
}

/// The class, accounts, entities, dimensions, period and effective-date caveats
/// admit an entry with these legs on `day`, its period resolved from the date
/// alone. Branch and `known_at` are the act's own and were judged at its
/// admission, so they pass here.
fn footprint_in_scope(
    capability: &Capability,
    accounts: Option<&AccountScope>,
    book: &BookContext,
    legs: &[VId],
    leg_for_targets: &[&[(Option<u32>, VId)]],
    day: DateDay,
    class: Option<EntryClass>,
) -> bool {
    if (capability.accounts().is_some()
        || capability.entities().is_some()
        || capability.dimensions().is_some())
        && legs.is_empty()
    {
        return false;
    }
    // A date a special period shares with a normal one names no period
    // without the payload's `effective_period`, which no mirror carries yet
    // (CobaltGull 3618/3622): out of scope under a `periods` caveat.
    if capability.periods().is_some() && shared_date(book, day) {
        return false;
    }
    let period = resolved_period(book, day, None);
    if period.is_none() && capability.periods().is_some() {
        return false;
    }
    let codes: Vec<&str> = period.iter().map(String::as_str).collect();
    let reach = Reach {
        branch: capability.branch().or(Some(Id128::TRUNK)),
        observes: capability
            .known_at_pin()
            .map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
        periods: Some(&codes),
        through: Some(day),
        accounts: Some(legs),
    };
    fa_policy::reach_for_metadata_legs(
        capability,
        &reach,
        accounts,
        class,
        book.book_id,
        leg_for_targets,
    )
    .is_ok()
}

/// More than one period of the calendar contains `day`: a special period
/// (opening, adjustment, closing) shares it with a normal one, so the date
/// alone does not name the entry's period. An unresolvable year counts as
/// shared (fail closed).
fn shared_date(book: &BookContext, day: DateDay) -> bool {
    let Ok(fy) = book.calendar.fiscal_year_of(day) else {
        return true;
    };
    let Ok(periods) = book.calendar.periods_for_year(fy) else {
        return true;
    };
    periods.iter().filter(|p| p.contains(day)).count() > 1
}

/// Reads admitted under one capability (plan §14.2): the kernel core every
/// read surface shares (the facade's `ReadScope`, the async book, fa-query
/// and fa-mcp). [`admit_reads`] binds it to the database's journaled book
/// identity. Scope judgments are pure: a period's dates come from the
/// calendar. [`Self::read_entry`] additionally re-admits current authority
/// before reading its target, so retaining or cloning this value cannot
/// preserve a capability after expiry or revocation.
#[derive(Clone, Debug)]
pub struct ReadAuthority {
    book: Id128,
    capability: Capability,
}

/// Read admission uses the immutable genesis payload to check the actual
/// database's book identity, not just a caller-supplied context. This is a
/// logical book binding; database copies retaining the same identity are
/// still the same book. Current authority is checked before this metadata
/// read and before any entry payload is observed.
fn current_read<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: Id128,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(r) = current_for_book(db, book, capability)? {
        return Ok(Err(r));
    }
    let spec = crate::genesis::read_book_spec(db)?.ok_or_else(|| {
        KernelError::Corrupt("read authority requires a journaled book genesis".into())
    })?;
    if spec.book_id != book {
        return Ok(Err(refusal(&Denial::OutOfScope {
            caveat: "books",
            value: "a database other than the admitted book".into(),
        })));
    }
    Ok(Ok(()))
}

/// Read one whole entry at the current trunk head under a scoped capability
/// (plan §14.2). An absent, excluded or canonically corrupt entry has the same
/// answer, `None`; entries are never returned with individual legs removed.
/// Holder, operation, book, current issuance ancestry, revocation and expiry
/// are checked before observing the target. Account descendants are compiled
/// only after that admission, and period membership uses the journaled calendar.
///
/// The current substrate's scalar-only projections belong to a transaction
/// at HEAD. Consequently a `known_at` pin or a non-trunk branch refuses this
/// operation; historical scoped reads must not silently fall back to HEAD.
/// The transaction stages nothing and is explicitly aborted on every result.
/// Storage failures and interruption remain errors; canonical target failures
/// never disclose existence, even when damaged mirrors permitted decoding.
/// Whole-book reads continue to require [`admit_reads`].
pub fn read_entry_scoped_at_head<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
    vid: VId,
) -> Outcome<Option<(Entry, CommitSeq)>> {
    Ok(
        read_selected_entry_at_head(db, ctx, book, principal, capability, EntryRead::Vid(vid))?
            .map(|selected| selected.map(|(_, entry, at)| (entry, at))),
    )
}

enum EntryRead<'a> {
    Vid(VId),
    PostingKey(VId, &'a [u8]),
}

/// Recover a committed monetary entry under the reader's current authority.
/// The posting principal is a namespace selector. Its privilege is never used.
/// A batch key, an invisible entry or a missing claim for a target-derived
/// legacy posting all leave the publication outcome unknown.
pub fn lookup_posted_entry_at_head<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    reader: VId,
    capability: &Capability,
    posting_principal: VId,
    key: &[u8],
) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
    read_selected_entry_at_head(
        db,
        ctx,
        book,
        reader,
        capability,
        EntryRead::PostingKey(posting_principal, key),
    )
}

fn read_selected_entry_at_head<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
    selector: EntryRead<'_>,
) -> Outcome<Option<(VId, Entry, CommitSeq)>> {
    if let Err(d) = fa_policy::admit_read(capability, principal, book.book_id) {
        return Ok(Err(refusal(&d)));
    }
    if capability
        .branch()
        .is_some_and(|branch| branch != Id128::TRUNK)
    {
        return Ok(Err(refusal(&Denial::OutOfScope {
            caveat: "branch",
            value: "a scoped entry read at the trunk head".into(),
        })));
    }
    if capability.known_at_pin().is_some() {
        return Ok(Err(refusal(&Denial::OutOfScope {
            caveat: "known_at",
            value:
                "a scoped entry read at HEAD (historical scalar-only visibility is not available)"
                    .into(),
        })));
    }
    let query = ctx.query();
    query.checkpoint().map_err(WriteTxnError::Interrupted)?;
    let admitted = query.with_restriction(|| -> Outcome<_> {
        let current = match current_for_book(db, book.book_id, capability)? {
            Ok(current) => current,
            Err(r) => return Ok(Err(r)),
        };
        let spec = crate::genesis::read_book_spec(db)?.ok_or_else(|| {
            KernelError::Corrupt("read authority requires a journaled book genesis".into())
        })?;
        if spec.book_id != book.book_id {
            return Ok(Err(refusal(&Denial::OutOfScope {
                caveat: "books",
                value: "a database other than the admitted book".into(),
            })));
        }
        // BookContext is public. A caller's same-id calendar must not be
        // able to relabel an excluded date into an admitted period.
        let mut canonical_book = book.clone();
        canonical_book.calendar = spec.calendar;
        let accounts = account_scope(db, &canonical_book, &current)?;
        Ok(Ok((canonical_book, accounts)))
    })?;
    let (book, accounts) = match admitted {
        Ok(admitted) => admitted,
        Err(r) => return Ok(Err(r)),
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    let result = query.with_restriction(|| -> Result<_, KernelError> {
        query.checkpoint().map_err(WriteTxnError::Interrupted)?;
        let (vid, has_claim) = match selector {
            EntryRead::Vid(vid) => (vid, false),
            EntryRead::PostingKey(poster, key) => {
                if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
                    return Ok(None);
                }
                let scope = poster.0.to_le_bytes();
                let outcome = fa_model::intent_outcome_vid(book.book_id, &scope, key);
                match txn.vertex_has_label(db, outcome, label::INTENT_OUTCOME)? {
                    // A legacy normal-key entry can predate the common claim.
                    None => (entry_vid(book.book_id, &scope, key), false),
                    Some(false) => return Ok(None),
                    Some(true) => {
                        // Read only the scalar target, as in witness_named_key.
                        // Leave the claim and batch member payloads unopened.
                        let Some(CanonicalScalar::Bytes(bytes)) =
                            txn.vertex_scalar(db, outcome, property::TARGET_REF)?
                        else {
                            return Ok(None);
                        };
                        let Ok(target) = <[u8; 16]>::try_from(bytes.as_slice()) else {
                            return Ok(None);
                        };
                        (VId(u128::from_le_bytes(target)), true)
                    }
                }
            }
        };
        let Some(footprint) = scoped_entry_metadata(&txn, db, &query, &book, capability, vid)?
        else {
            return Ok(None);
        };
        if (capability.accounts().is_some()
            || capability.entities().is_some()
            || capability.dimensions().is_some())
            && footprint.legs.is_empty()
        {
            // A book control has no account/entity/dimension footprint to confine.
            return Ok(None);
        }
        let for_slices: Vec<&[(Option<u32>, VId)]> = footprint
            .leg_for_targets
            .iter()
            .map(Vec::as_slice)
            .collect();
        if let Some(day) = footprint.day {
            if !footprint_in_scope(
                capability,
                accounts.as_ref(),
                &book,
                &footprint.legs,
                &for_slices,
                day,
                Some(footprint.class),
            ) {
                return Ok(None);
            }
        } else if capability.accounts().is_some()
            || capability.entities().is_some()
            || capability.dimensions().is_some()
            || capability.periods().is_some()
            || capability.effective_bound().is_some()
            || !capability.admits_class(footprint.class)
        {
            return Ok(None);
        }

        // Only the admitted scalar footprint may reach payload bytes. Do not
        // treat projections as authoritative: compare the complete canonical
        // object before returning it, including trailing legs a damaged index
        // could have omitted and a class or date mirror made more permissive.
        let Some(row) = txn.vertex(db, vid)? else {
            return Ok(None);
        };
        let Some(entry) =
            scoped_entry_or_absent(crate::entry_storage::decode_at(db, &row, txn.basis()))?
        else {
            return Ok(None);
        };
        let p = &entry.proposal;
        if p.book_id != book.book_id
            || p.branch_id != Id128::TRUNK
            || p.class != footprint.class
            || p.legs.len() != footprint.legs.len()
            || !p
                .legs
                .iter()
                .zip(&footprint.legs)
                .all(|(leg, account)| leg.account_ref == *account)
            || scoped_entry_or_absent(crate::entry_storage::mirrors_match(&row, &entry))?
                != Some(true)
        {
            return Ok(None);
        }
        let period = footprint.day.and_then(|day| {
            resolved_period(
                &book,
                day,
                p.effective_period.as_ref().map(|p| p.code.as_str()),
            )
        });
        if capability.periods().is_some() && period.is_none() {
            return Ok(None);
        }
        let codes: Vec<&str> = period.iter().map(String::as_str).collect();
        let canonical_leg_dims: Vec<&[(u32, VId)]> = p
            .legs
            .iter()
            .map(|leg| leg.dimension_set.as_slice())
            .collect();
        if fa_policy::reach_for_legs(
            capability,
            &Reach {
                branch: Some(p.branch_id),
                observes: fa_policy::Observes::Head,
                periods: footprint.day.map(|_| codes.as_slice()),
                through: footprint.day,
                accounts: Some(&footprint.legs),
            },
            accounts.as_ref(),
            p.class,
            book.book_id,
            &canonical_leg_dims,
        )
        .is_err()
        {
            return Ok(None);
        }
        if let EntryRead::PostingKey(poster, key) = selector {
            // Validate the claim only after the entire target passes read scope.
            let normal_key = matches!(
                p.class,
                EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::PENDING
            );
            let target_key = matches!(
                p.class,
                EntryClass::RESOLUTION | EntryClass::REVERSAL | EntryClass::REPLACEMENT
            );
            if !(normal_key || (target_key && has_claim))
                || p.principal_ref != poster
                || p.idempotency_key.as_slice() != key
                || !crate::outcome::original(db, &row)?
            {
                return Ok(None);
            }
            // Rebuilt legacy claims also prove their original source marker.
            // A point read cannot load unrelated transactions for a scoped
            // reader when the required native history window has retired.
            let verified = match crate::outcome::verify_recorded(db, &query, &book, &row, &entry) {
                Err(KernelError::Read(fgdb::ReadError::DeltaCursorRetired { .. })) => {
                    return Ok(None);
                }
                other => scoped_entry_or_absent(other)?,
            };
            if verified != Some(true) {
                return Ok(None);
            }
        }
        Ok(Some((vid, entry, row.created_at)))
    });
    txn.abort();
    Ok(Ok(result?))
}

/// Scalar mirrors may be forged to look permissive, so a scoped reader
/// must not distinguish canonical target corruption from absence. Keep this
/// classification local to target decoding and mirror validation: authority,
/// storage and cancellation failures must retain their ordinary errors.
fn scoped_entry_or_absent<T>(result: Result<T, KernelError>) -> Result<Option<T>, KernelError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(
            KernelError::Corrupt(_)
            | KernelError::Model(_)
            | KernelError::Mirror(_)
            | KernelError::Scalar(_),
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

struct ScopedEntryMetadata {
    class: EntryClass,
    day: Option<DateDay>,
    legs: Vec<VId>,
    leg_for_targets: Vec<Vec<(Option<u32>, VId)>>,
}

/// No full entry or leg rows are loaded here. Missing or malformed selection
/// metadata fails closed as absence rather than revealing target corruption.
fn scoped_entry_metadata<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    query: &fgdb_types::QueryCx,
    book: &BookContext,
    capability: &Capability,
    vid: VId,
) -> Result<Option<ScopedEntryMetadata>, KernelError> {
    if txn.vertex_has_label(db, vid, label::ENTRY)? != Some(true) {
        return Ok(None);
    }
    if !matches!(txn.vertex_scalar(db, vid, property::BOOK_ID)?,
        Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice() == book.book_id.0)
    {
        return Ok(None);
    }
    let Some(CanonicalScalar::Int(tag)) = txn.vertex_scalar(db, vid, property::CLASS)? else {
        return Ok(None);
    };
    let Some(class) = u16::try_from(tag)
        .ok()
        .map(EntryClass)
        .filter(|class| class.name().is_some())
    else {
        return Ok(None);
    };
    if fa_policy::require_class(capability, Some(class)).is_err() {
        return Ok(None);
    }
    let day = match txn.vertex_scalar(db, vid, property::FA_EFFECTIVE_DAY)? {
        Some(CanonicalScalar::Int(day)) => match i32::try_from(day) {
            Ok(day) => Some(DateDay(day)),
            Err(_) => return Ok(None),
        },
        // Any registered Book-scoped control class may omit `_fa_effective_day`
        // under scope-aware v2 (and v1 PeriodCreation). The canonical mirror check
        // distinguishes lawful undated controls from a damaged dated entry.
        None if class.is_book_scoped_control() => None,
        _ => return Ok(None),
    };
    let linked = txn.neighbours(db, vid, relation::HAS_LEG)?;
    if linked.len() > fa_model::limits::MAX_LEGS_PER_ENTRY {
        return Ok(None);
    }
    type LinkedLegSlot = (VId, Vec<(Option<u32>, VId)>);
    let need_dims = capability.entities().is_some() || capability.dimensions().is_some();
    let mut ordered: Vec<Option<LinkedLegSlot>> = vec![None; linked.len()];
    for leg in linked {
        query.checkpoint().map_err(WriteTxnError::Interrupted)?;
        if txn.vertex_has_label(db, leg, label::LEG)? != Some(true) {
            return Ok(None);
        }
        let Some(CanonicalScalar::Int(ordinal)) = txn.vertex_scalar(db, leg, property::ORDINAL)?
        else {
            return Ok(None);
        };
        let Ok(ordinal) = u16::try_from(ordinal) else {
            return Ok(None);
        };
        if crate::rows::leg_vid(vid, ordinal) != leg {
            return Ok(None);
        }
        let Some(slot) = ordered.get_mut(usize::from(ordinal)) else {
            return Ok(None);
        };
        if slot.is_some() {
            return Ok(None);
        }
        let Some(CanonicalScalar::Bytes(bytes)) =
            txn.vertex_scalar(db, leg, property::ACCOUNT_REF)?
        else {
            return Ok(None);
        };
        let Ok(raw) = <[u8; 16]>::try_from(bytes.as_slice()) else {
            return Ok(None);
        };
        let for_targets = if need_dims {
            leg_for_metadata(txn, db, leg)?
        } else {
            Vec::new()
        };
        *slot = Some((VId(u128::from_le_bytes(raw)), for_targets));
    }
    // A missing trailing edge must not hide a surviving leg vertex. A
    // completely erased projection is additionally caught by the canonical
    // leg-count comparison before any entry can be returned.
    let Ok(next_ordinal) = u16::try_from(ordered.len()) else {
        return Ok(None);
    };
    let next = crate::rows::leg_vid(vid, next_ordinal);
    if txn.vertex_has_label(db, next, label::LEG)? == Some(true)
        || txn
            .vertex_scalar(db, next, property::ACCOUNT_REF)?
            .is_some()
    {
        return Ok(None);
    }
    let Some(pairs) = ordered.into_iter().collect::<Option<Vec<_>>>() else {
        return Ok(None);
    };
    let (legs, leg_for_targets) = if need_dims {
        pairs.into_iter().unzip()
    } else {
        (pairs.into_iter().map(|(acc, _)| acc).collect(), Vec::new())
    };
    Ok(Some(ScopedEntryMetadata {
        class,
        day,
        legs,
        leg_for_targets,
    }))
}

/// Admit `principal`'s reads of this book under `capability`: the pure
/// checks first (the holder, `read`, the `books` caveat), then expiry and
/// revocation at the head. Historical selectors never resurrect authority:
/// a token expired or revoked now reads nothing, whatever `known_at` a read
/// would select. An `accounts` caveat is refused here until whole-entry
/// visibility lands (an entry may cross the scope), never filtered.
pub fn admit_reads<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
) -> Outcome<ReadAuthority> {
    if let Err(d) = fa_policy::admit_read(capability, principal, book.book_id) {
        return Ok(Err(refusal(&d)));
    }
    for caveat in ["accounts", "entities", "dimensions"] {
        if let Some(covers) = capability.scope_in_words(caveat) {
            let mut r = refusal(&Denial::OutOfScope {
                caveat,
                value: "this read, which covers the whole book and is never filtered down".into(),
            });
            r.fix = format!(
                "ask the book's steward for a capability without that scope (this one covers {covers})"
            );
            return Ok(Err(r));
        }
    }
    if let Err(r) = current_read(db, book.book_id, capability)? {
        return Ok(Err(r));
    }
    Ok(Ok(ReadAuthority {
        book: book.book_id,
        capability: capability.clone(),
    }))
}

/// Admit `principal`'s account-subtree read of this book under `capability`
/// (plan §14.2, bead fa-0x0.1): checks holder, `read`, `books`, expiry and
/// revocation at current head without refusing an `accounts` caveat. Only
/// operations that project the authorized account reach before loading
/// payloads (such as scoped period activity) may use this admission; every
/// whole-book and unscoped read keeps [`admit_reads`]. Entity and dimension
/// caveats still refuse before observation because period-activity projections
/// scope by account subtree alone.
pub fn admit_account_scoped_reads<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    principal: VId,
    capability: &Capability,
) -> Outcome<ReadAuthority> {
    if let Err(d) = fa_policy::admit_read(capability, principal, book.book_id) {
        return Ok(Err(refusal(&d)));
    }
    if capability.entities().is_some() {
        return Ok(Err(refusal(&Denial::OutOfScope {
            caveat: "entities",
            value: "account-subtree period activity does not project legal-entity scope; refused before observation".into(),
        })));
    }
    if capability.dimensions().is_some() {
        return Ok(Err(refusal(&Denial::OutOfScope {
            caveat: "dimensions",
            value: "account-subtree period activity does not project dimension scope; refused before observation".into(),
        })));
    }
    if let Err(r) = current_read(db, book.book_id, capability)? {
        return Ok(Err(r));
    }
    Ok(Ok(ReadAuthority {
        book: book.book_id,
        capability: capability.clone(),
    }))
}

impl ReadAuthority {
    /// The capability these reads are admitted under.
    #[must_use]
    pub fn capability(&self) -> &Capability {
        &self.capability
    }

    /// The entry `vid` as recorded at frontier `seq`. The entry's period is
    /// known only once it is read, so a `periods` or `effective` caveat
    /// refuses the read before it; a `known_at` pin refuses a frontier past
    /// it. The read itself goes through the snapshot at `seq`
    /// ([`crate::post::read_entry_at`]), so an entry recorded later is
    /// never loaded or decoded: to this token it is no entry at all.
    /// Expiry, issuance ancestry and revocation are rechecked at the current
    /// head before loading that historical payload, on the same book this
    /// authority was admitted for.
    pub fn read_entry<V: asupersync::fs::Vfs + Clone>(
        &self,
        db: &Database<V>,
        vid: VId,
        seq: CommitSeq,
    ) -> Outcome<Option<(Entry, CommitSeq)>> {
        if let Err(r) = self.reach(seq, None, None) {
            return Ok(Err(r));
        }
        if let Err(r) = current_read(db, self.book, &self.capability)? {
            return Ok(Err(r));
        }
        Ok(Ok(crate::post::read_entry_at(db, vid, seq)?))
    }

    /// A read of exactly the periods `codes` (their activity, or one
    /// account's explanation in one of them) at `seq`, through the latest
    /// of their last days.
    pub fn periods(
        &self,
        book: &BookContext,
        seq: CommitSeq,
        codes: &[&str],
    ) -> Result<(), Refusal> {
        self.reach(seq, Some(codes), last_day(book, codes))
    }

    /// A stock read through the latest of `codes` (a trial balance): stock
    /// runs from inception, so it reaches every earlier period and a
    /// `periods` caveat refuses it; an `effective` caveat bounds its last day.
    pub fn stock_through(
        &self,
        book: &BookContext,
        seq: CommitSeq,
        codes: &[&str],
    ) -> Result<(), Refusal> {
        self.reach(seq, None, last_day(book, codes))
    }

    /// A stock read as of civil `day` (every period that starts by then).
    pub fn as_of(&self, seq: CommitSeq, day: DateDay) -> Result<(), Refusal> {
        self.reach(seq, None, Some(day))
    }

    /// A read of the whole book at `seq` (every period and effective date,
    /// such as open items): a `periods` or `effective` caveat refuses it.
    pub fn whole_book(&self, seq: CommitSeq) -> Result<(), Refusal> {
        self.reach(seq, None, None)
    }

    /// A scoped period-activity read of `codes` at `seq` over an explicitly
    /// projected `accounts` reach (bead fa-0x0.1): verifies `known_at_most`,
    /// `periods`, `effective_through`, and `accounts` together before any leg
    /// or entry payload is loaded.
    pub fn scoped_periods(
        &self,
        book: &BookContext,
        seq: CommitSeq,
        codes: &[&str],
        scope: &AccountScope,
        accounts: &[VId],
    ) -> Result<(), Refusal> {
        fa_policy::reach(
            &self.capability,
            &Reach {
                branch: Some(Id128::TRUNK),
                observes: fa_policy::Observes::At(seq),
                periods: Some(codes),
                through: last_day(book, codes),
                accounts: Some(accounts),
            },
            Some(scope),
        )
        .map_err(|d| refusal(&d))
    }

    fn reach(
        &self,
        seq: CommitSeq,
        periods: Option<&[&str]>,
        through: Option<DateDay>,
    ) -> Result<(), Refusal> {
        fa_policy::reach(
            &self.capability,
            &Reach {
                branch: Some(Id128::TRUNK),
                observes: fa_policy::Observes::At(seq),
                periods,
                through,
                accounts: None,
            },
            None,
        )
        .map_err(|d| refusal(&d))
    }
}

/// The latest last day of the periods `codes` names, from the calendar
/// alone; `None` when a code names no period of the calendar.
fn last_day(book: &BookContext, codes: &[&str]) -> Option<DateDay> {
    let mut through: Option<DateDay> = None;
    for code in codes {
        let last = calendar_period(book, code)?.last_day();
        through = Some(through.map_or(last, |d| d.max(last)));
    }
    through
}

/// A revocation row read at the capability's identity means revoked.
fn not_revoked(row: Option<fgdb::VertexRow>) -> Result<(), Refusal> {
    match row {
        Some(row) => Err(refusal(&Denial::Revoked {
            revoked_at: row.created_at,
        })),
        None => Ok(()),
    }
}

/// `ControlPayload::CapabilityEvent.kind` for a revocation (Issue = 0,
/// Revoke = 1, Attenuate = 2; plan Appendix A).
pub const CAPABILITY_EVENT_REVOKE: u8 = 1;

/// Revoke a capability by its commitment.
#[derive(Clone, Debug)]
pub struct RevocationRequest {
    /// The revoker's capability: it must hold `issue_capability` (which no
    /// Agent- or System-profile capability can).
    pub capability: Capability,
    /// The commitment of the capability being revoked.
    pub revoked: [u8; 32],
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revoked {
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    /// The capability was already revoked; nothing was written.
    pub already_recorded: bool,
}

/// Authenticate a target-derived capability result before treating it as a
/// no-op. A different scoped key may observe the existing target result; an
/// original-key retry must also preserve its semantic request. Modern results
/// retain the common-key claim published atomically with the target event.
fn recorded_capability_event<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    row: &fgdb::VertexRow,
    requested: &Entry,
) -> Outcome<CommitSeq> {
    let proposal = &requested.proposal;
    let Some(ControlPayload::CapabilityEvent {
        kind, commitment, ..
    }) = &proposal.control
    else {
        return Err(KernelError::Corrupt(
            "capability retry is not a capability event".into(),
        ));
    };
    let expected_vid = match *kind {
        CAPABILITY_EVENT_ISSUE => issuance_vid(book.book_id, commitment),
        CAPABILITY_EVENT_REVOKE => revocation_vid(book.book_id, commitment),
        _ => {
            return Err(KernelError::Corrupt(
                "capability retry has an unsupported event kind".into(),
            ));
        }
    };
    let conflict = || {
        Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "the recorded capability event at {:032x} does not authenticate this request",
                row.vid.0,
            ),
            "plan §5.9 / §14.2 (original journaled capability results and semantic retries)",
            "retain the original event and retry its exact request; inspect a conflicting or rewritten capability record before proceeding",
        )
    };
    let (stored, _) = crate::post::entry_of(row)?;
    if row.vid != expected_vid
        || row.labels != vec![label::ENTRY]
        || !same_props(&row.props, &entry_mirrors(&stored)?)
        || stored.proposal.book_id != book.book_id
        || stored.proposal.branch_id != Id128::TRUNK
        || stored.proposal.class != EntryClass::POLICY_CONTROL
        || stored.proposal.control != proposal.control
        || stored.approvals != requested.approvals
        || (*kind == CAPABILITY_EVENT_REVOKE && !stored.approvals.is_empty())
        || !stored
            .approvals
            .iter()
            .all(|a| a.approved_digest == stored.proposal_digest)
        || stored.plan_certificate.is_some()
    {
        return Ok(Err(conflict()));
    }
    let origin_matches = match (&stored.proposal.origin, *kind) {
        (
            EntryOrigin::Control {
                control_kind,
                spec_body_digest,
            },
            CAPABILITY_EVENT_REVOKE,
        ) => {
            *control_kind == fa_model::ControlKind::CAPABILITY_REVOCATION
                && spec_body_digest == commitment
                && stored.proposal.extensions.is_empty()
        }
        (
            EntryOrigin::Control {
                control_kind,
                spec_body_digest,
            },
            CAPABILITY_EVENT_ISSUE,
        ) if *control_kind == fa_model::ControlKind::CAPABILITY_ISSUANCE
            && *spec_body_digest != [0; 32] =>
        {
            let (issued, _) = crate::usage::issued_capability(row, book.book_id, commitment)?;
            issued.issuer() == stored.proposal.principal_ref
        }
        _ => false,
    };
    if !origin_matches || !crate::outcome::verify_capability_recorded(db, row, &stored)? {
        return Ok(Err(conflict()));
    }
    // A modern claim authenticates the complete original issuance, including
    // the issuing capability's commitment. A pre-claim legacy row has no such
    // witness: its issuer origin must match the currently admitted request,
    // even when a different scoped key only observes the existing target.
    // Merely requiring a nonzero origin would bless a forged issuer digest.
    if *kind == CAPABILITY_EVENT_ISSUE
        && stored.proposal.origin != proposal.origin
        && db
            .vertex(crate::outcome::entry_outcome_vid(&stored.proposal))?
            .is_none()
    {
        return Ok(Err(conflict()));
    }
    if stored.proposal.principal_ref != proposal.principal_ref
        || stored.proposal.idempotency_key != proposal.idempotency_key
        || stored.proposal_digest == requested.proposal_digest
    {
        return Ok(Ok(row.created_at));
    }
    match (
        stored.proposal.semantic_digest(&book.seal_key),
        proposal.semantic_digest(&book.seal_key),
    ) {
        (Ok(a), Ok(b)) if a == b => Ok(Ok(row.created_at)),
        (Ok(_), Ok(_)) => Ok(Err(conflict())),
        (Err(fa_model::EntryError::Sealed(_)), _) | (_, Err(fa_model::EntryError::Sealed(_))) => {
            Ok(Err(Refusal::new(
                code::EQUIVALENCE_UNVERIFIABLE,
                exit::CONFLICT,
                "the original capability event exists but a sealed field cannot be opened to compare this retry",
                "plan §8.5 (no plaintext equivalence over destroyed secrets)",
                "resubmit the original prepared request bytes",
            )))
        }
        (Err(e), _) | (_, Err(e)) => Err(e.into()),
    }
}

/// Admit the caller's scoped key independently of a capability's target
/// identity. In particular, a fresh key cannot observe an existing target
/// when that key already belongs to a posting, batch or another control.
pub(crate) fn capability_key_witness<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    proposal: &EntryPayload,
    target: VId,
) -> Outcome<()> {
    if let Err(r) = crate::outcome::witness_named_key(
        txn,
        db,
        proposal.book_id,
        proposal.principal_ref,
        &proposal.idempotency_key,
        target,
    )? {
        return Ok(Err(r));
    }
    // Pre-protocol normal-key entries are their own immutable reservation.
    // This point witness also makes a prepared posting lose to a control
    // that reserves the shared claim first, and vice versa.
    let normal = entry_vid(
        proposal.book_id,
        &proposal.principal_ref.0.to_le_bytes(),
        &proposal.idempotency_key,
    );
    if normal != target && txn.vertex_has_label(db, normal, label::ENTRY)?.is_some() {
        return Ok(Err(crate::outcome::key_conflict()));
    }
    Ok(Ok(()))
}

/// Journal a revocation (plan §14.2: "issuance and revocation are journaled
/// control entries"): a PolicyControl entry carrying a `CapabilityEvent`
/// with `kind = Revoke`, at [`revocation_vid`], in one commit. A revocation
/// carries no caveats, so its `caveats_digest` is zero. The revoked token is
/// refused by every later Steward-checked write; recorded approvals it made
/// stay in history (plan §14.2) but no longer authorize anything new.
pub async fn revoke_capability<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: RevocationRequest,
) -> Outcome<Revoked> {
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: req.capability.holder(),
            trunk: true,
            op: Op::IssueCapability,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(refusal(&d)));
    }
    if let Err(r) = current_at(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date: req.effective_date,
        document_date: None,
        description: req.description,
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::CapabilityEvent {
            commitment: req.revoked,
            kind: CAPABILITY_EVENT_REVOKE,
            caveats_digest: [0; 32],
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: req.idempotency_key,
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::CAPABILITY_REVOCATION,
            spec_body_digest: req.revoked,
        },
        principal_ref: req.capability.holder(),
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    if proposal.validate().is_err() {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "the revocation is not a valid PolicyControl entry (a non-empty idempotency key is required)",
            "Appendix A ControlPayload::CapabilityEvent",
            "supply a non-empty idempotency key",
        )));
    }
    let vid = revocation_vid(book.book_id, &req.revoked);
    let entry = proposal.seal(Vec::new(), None)?;
    if let Err(r) = capability_admitted(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    if let Err(r) = capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Err(r) = capability_key_witness(&txn, db, &entry.proposal, vid)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        return Ok(
            recorded_capability_event(db, book, &row, &entry)?.map(|recorded_at| Revoked {
                control_entry: vid,
                recorded_at,
                already_recorded: true,
            }),
        );
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&entry.proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = epoch_witness(&txn, db)?;
    let sod_key = fa_policy::sod::control_key("PolicyControl", None, "RevokeCapability");
    let preparer = Party::for_capability(req.capability.holder(), &req.capability);
    if let Err(r) = authorize_approvals_target(
        &txn,
        db,
        book,
        &[],
        &entry.proposal_digest,
        None,
        None,
        epoch,
        &sod_key,
        0,
        preparer,
        None,
        ApprovalTarget::Class(Some(EntryClass::POLICY_CONTROL)),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_capability_control(&mut batch, &entry, vid)?;
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(Revoked {
            control_entry: vid,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a concurrent commit invalidated this revocation's witness: {detail}"),
                "FG-LAW-FCW-01 (first committer wins)",
                "retry; if the capability is already revoked the retry says so",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(vid)? {
            Some(row) => Ok(recorded_capability_event(db, book, &row, &entry)?.map(
                |recorded_at| Revoked {
                    control_entry: vid,
                    recorded_at,
                    already_recorded: true,
                },
            )),
            // The common key can lose to a different target even while
            // this target's own identity remains unused.
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

/// `ControlPayload::CapabilityEvent.kind` for an issuance (plan Appendix A).
pub const CAPABILITY_EVENT_ISSUE: u8 = 0;

/// `vid(issuance of C) = H("fa:vid:capability-issuance:v1" ‖ book ‖
/// commitment(C))`: one issuance per capability by identity, found by a
/// point read (plan §14.2, bead fa-v62).
#[must_use]
pub fn issuance_vid(book: Id128, commitment: &[u8; 32]) -> VId {
    let mut h = Hasher::new();
    h.update(b"fa:vid:capability-issuance:v1");
    h.update(&book.0);
    h.update(commitment);
    let d = h.finalize();
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d.0[..16]);
    VId(u128::from_le_bytes(lo))
}

/// A holder-bound capability is admitted only when this book journaled its
/// issuance: its immutable payload, public mirrors, capability body and
/// issuer all agree (plan §14.2). A malformed retained row is corruption,
/// never an absent parent that terminates an otherwise valid chain.
/// Pre-lineage issuances used a zero or self commitment in `origin`; those
/// explicitly unlinked legacy roots remain readable without inventing an
/// ancestor they never recorded.
fn issued_here(
    row: &fgdb::VertexRow,
    book: Id128,
    commitment: &[u8; 32],
) -> Result<(Capability, Option<[u8; 32]>), KernelError> {
    let (capability, _) = crate::usage::issued_capability(row, book, commitment)?;
    let (entry, _) = crate::post::entry_of(row)?;
    let parent = match entry.proposal.origin {
        EntryOrigin::Control {
            control_kind: fa_model::ControlKind::CAPABILITY_ISSUANCE,
            spec_body_digest,
        } => spec_body_digest,
        _ => {
            return Err(KernelError::Corrupt(
                "a capability issuance has no issuance origin".into(),
            ));
        }
    };
    if row.labels.as_slice() != [label::ENTRY]
        || !same_props(&row.props, &entry_mirrors(&entry)?)
        || entry.proposal.principal_ref != capability.issuer()
        || !entry
            .approvals
            .iter()
            .all(|a| a.approved_digest == entry.proposal_digest)
        || entry.plan_certificate.is_some()
    {
        return Err(KernelError::Corrupt(
            "a capability issuance's issuer, mirrors or acceptance envelope disagrees".into(),
        ));
    }
    let parent = (parent != *commitment && parent != [0; 32]).then_some(parent);
    Ok((capability, parent))
}

/// Issue a capability (plan §14.2).
#[derive(Clone, Debug)]
pub struct IssuanceRequest {
    /// The issuer's capability: it must hold `issue_capability` (which no
    /// Agent- or System-profile capability can).
    pub capability: Capability,
    /// The capability being issued: holder-bound, naming the issuer.
    pub issued: Capability,
    pub effective_date: DateDay,
    pub idempotency_key: Vec<u8>,
    pub description: Erasable<String>,
    /// Independent approvals binding this issuance's [`Self::proposal_digest`];
    /// required by `sod_policy.toml` (`IssueCapabilityRestate`, dual control +
    /// `session_lineage`) whenever the issued capability holds `Op::Restate`.
    pub approvals: Vec<ApprovalRef>,
}

impl IssuanceRequest {
    /// The canonical `proposal_digest` approvers bind before [`issue_capability`]
    /// commits this request (plan §14.2–§14.3).
    pub fn proposal_digest(&self, book: &BookContext) -> Outcome<[u8; 32]> {
        match issuance_proposal_parts(book, self)? {
            Ok((proposal, _)) => Ok(Ok(proposal.proposal_digest()?)),
            Err(refusal) => Ok(Err(refusal)),
        }
    }
}

fn issuance_proposal_parts(
    book: &BookContext,
    req: &IssuanceRequest,
) -> Outcome<(EntryPayload, [u8; 32])> {
    let usage = |message: &str| {
        Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            message.to_string(),
            "plan §14.2, Appendix A ControlPayload::CapabilityEvent",
            "issue a holder-bound capability that names the issuing principal as its issuer",
        )))
    };
    if req.issued.issuer() != req.capability.holder() {
        return usage("the issued capability must name the issuing principal as its issuer");
    }
    if req.issued.possession().is_none() {
        return usage("an issued capability is holder-bound: it carries a possession digest");
    }
    if let Some(r) = grant_refusal(&req.capability, &req.issued) {
        return Ok(Err(r));
    }
    let body = req.issued.canonical_bytes().map_err(capability_error)?;
    let commitment = req.issued.commitment().map_err(capability_error)?;
    let issuer_commitment = req.capability.commitment().map_err(capability_error)?;
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::POLICY_CONTROL,
        effective_date: req.effective_date,
        document_date: None,
        description: req.description.clone(),
        effective_period: None,
        legs: Vec::new(),
        control: Some(ControlPayload::CapabilityEvent {
            commitment,
            kind: CAPABILITY_EVENT_ISSUE,
            caveats_digest: fa_model::domain_digest(b"fa:capability-body:v1", &[&body]),
        }),
        unit_totals: Vec::new(),
        base_totals: None,
        idempotency_key: req.idempotency_key.clone(),
        origin: EntryOrigin::Control {
            control_kind: fa_model::ControlKind::CAPABILITY_ISSUANCE,
            spec_body_digest: issuer_commitment,
        },
        principal_ref: req.capability.holder(),
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: vec![(fa_model::entry::CAPABILITY_BODY_EXTENSION, body)],
        tags: Vec::new(),
    };
    if proposal.validate().is_err() {
        return usage(
            "the issuance is not a valid PolicyControl entry (a non-empty idempotency key is required)",
        );
    }
    Ok(Ok((proposal, commitment)))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub control_entry: VId,
    /// The issued capability's commitment, the identity of its grant.
    pub commitment: [u8; 32],
    pub recorded_at: CommitSeq,
    /// This exact capability was already issued; nothing was written.
    pub already_recorded: bool,
}

/// Grants only what the issuer holds (plan §14.2: caveats are conjunctive
/// and attenuable only). An issued capability holds no op the issuer lacks,
/// no unit beyond the issuer's ceilings and no larger ceiling, no book
/// beyond the issuer's books, keeps the issuer's redaction caveat, and
/// expires no later than the issuer.
fn grant_refusal(issuer: &Capability, issued: &Capability) -> Option<Refusal> {
    let widen = |what: String| {
        Some(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            format!("the issued capability would widen the issuer's authority: {what}"),
            "plan §14.2 (caveats are conjunctive and attenuable only)",
            "issue only ops, units, ceilings, books, a redaction caveat and an expiry within the issuing capability",
        ))
    };
    if issued.profile() == fa_policy::Profile::Agent
        && let Some(op) = issued
            .ops()
            .iter()
            .find(|op| !fa_policy::ProfileTemplate::Agent.ops_ceiling().contains(op))
    {
        return widen(format!(
            "it grants `{op}` to an Agent capability beyond ProfileTemplate::Agent's ceiling"
        ));
    }
    if let Some(op) = issued.ops().iter().find(|op| !issuer.holds(**op)) {
        return widen(format!("it grants `{op}`, which the issuer does not hold"));
    }
    if !issuer.ceilings().is_empty() {
        for (unit, max) in issued.ceilings() {
            match issuer.ceilings().get(unit) {
                Some(bound) if max <= bound => {}
                _ => {
                    return widen(format!(
                        "its ceiling on unit {} exceeds the issuer's",
                        unit.0
                    ));
                }
            }
        }
        if issued.ceilings().is_empty() {
            return widen("it carries no ceiling where the issuer is bounded".to_string());
        }
    }
    if issuer.daily_totals().is_empty() {
        if issued.daily_root().is_some() {
            return widen(
                "an unbounded issuer cannot attach a grant to someone else's daily spending root"
                    .to_string(),
            );
        }
    } else {
        if issued.daily_totals().is_empty() {
            return widen("it drops the issuer's cumulative daily limit".to_string());
        }
        for (unit, max) in issued.daily_totals() {
            if issuer
                .daily_totals()
                .get(unit)
                .is_none_or(|bound| max > bound)
            {
                return widen(format!(
                    "its daily limit on unit {} exceeds the issuer's bounded units or amount",
                    unit.0
                ));
            }
        }
        let root = match issuer.daily_root() {
            Some(root) => root,
            None => match issuer.commitment() {
                Ok(root) => root,
                Err(_) => {
                    return widen(
                        "the issuer's daily spending commitment is not canonical".to_string(),
                    );
                }
            },
        };
        if issued.daily_root() != Some(root) {
            return widen("it drops or changes the shared daily spending root".to_string());
        }
    }
    if let Some(books) = issuer.books() {
        match issued.books() {
            Some(own) if own.is_subset(books) => {}
            _ => return widen("it reaches a book the issuer cannot".to_string()),
        }
    }
    // Issuance is a whole-book act on trunk, so admission already refuses an
    // issuer carrying an accounts, periods, effective or known-at caveat, or
    // a branch caveat naming another branch. A trunk-confined issuer is
    // admitted, so its confinement is kept here, as is a redaction caveat,
    // which does not limit reach.
    if let Some(branch) = issuer.branch()
        && issued.branch() != Some(branch)
    {
        return widen(format!(
            "it drops the issuer's branch = {} caveat",
            branch.to_hex()
        ));
    }
    if let Some(contract) = issuer.redaction()
        && issued.redaction() != Some(contract)
    {
        return widen(format!(
            "it drops the issuer's redaction = {contract} caveat"
        ));
    }
    if let Some(bound) = issuer.expires_at()
        && issued.expires_at().is_none_or(|at| at > bound)
    {
        return widen(format!(
            "it outlives the issuer's expiry at sequence {}",
            bound.0
        ));
    }
    if issuer.operator_kind() == fa_policy::OperatorKind::Agent
        && issued.operator_kind() != fa_policy::OperatorKind::Agent
    {
        return widen("it escalates an AI operator capability to Human".to_string());
    }
    if issuer.requires_dry_run() && !issued.requires_dry_run() {
        return widen("it drops the issuer's requires_dry_run caveat".to_string());
    }
    if let Some(classes) = issuer.classes() {
        match issued.classes() {
            Some(own) if own.is_subset(classes) => {}
            _ => return widen("it admits an EntryClass the issuer cannot".to_string()),
        }
    }
    if let Some(entities) = issuer.entities() {
        match issued.entities() {
            Some(own) if own.is_subset(entities) => {}
            _ => return widen("it admits a legal entity the issuer cannot".to_string()),
        }
    }
    if let Some(dimensions) = issuer.dimensions() {
        let narrowed = issued.dimensions().is_some_and(|own| {
            dimensions.iter().all(|(dim, allowed)| {
                own.get(dim)
                    .is_some_and(|own_vals| own_vals.is_subset(allowed))
            })
        });
        if !narrowed {
            return widen("it admits a dimension value the issuer cannot".to_string());
        }
    }
    None
}

/// Journal an issuance (plan §14.2): a PolicyControl entry carrying a
/// `CapabilityEvent { kind: Issue }` for the issued commitment, with the
/// issued capability's canonical bytes as extension `fa:capability-body:v1`,
/// at [`issuance_vid`], in one commit. The kernel admits the holder-bound
/// token only against this row.
pub async fn issue_capability<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: IssuanceRequest,
) -> Outcome<Issued> {
    if let Err(d) = fa_policy::admit_class(
        &req.capability,
        &Intent {
            principal: req.capability.holder(),
            trunk: true,
            op: Op::IssueCapability,
            book: book.book_id,
            legs: &[],
        },
        EntryClass::POLICY_CONTROL,
    ) {
        return Ok(Err(refusal(&d)));
    }
    // Issuance witnesses ancestry directly, rather than going through the
    // ordinary control-write witness. Enforce the same rehearsal rule
    // before observing or extending that authority chain.
    if let Err(denial) = fa_policy::admit_direct_write(&req.capability) {
        return Ok(Err(refusal(&denial)));
    }
    if let Err(r) = current_at(db, book, &req.capability)? {
        return Ok(Err(r));
    }
    let (proposal, commitment) = match issuance_proposal_parts(book, &req)? {
        Ok(parts) => parts,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let vid = issuance_vid(book.book_id, &commitment);
    let entry = proposal.seal(req.approvals.clone(), None)?;
    let ancestry =
        match admitted_issuance_ancestry(book.book_id, &req.capability, db.frontier()?, |vid| {
            Ok(db.vertex(vid)?)
        })? {
            Ok(ancestry) => ancestry,
            Err(refusal) => return Ok(Err(refusal)),
        };
    if let Err(refusal) = admits_child_issuance(&ancestry) {
        return Ok(Err(refusal));
    }
    if let Err(r) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(r));
    }
    let txn_cx = ctx.txn();
    let mut txn = db.begin(&txn_cx)?;
    let ancestry =
        match admitted_issuance_ancestry(book.book_id, &req.capability, txn.basis(), |vid| {
            Ok(txn.vertex(db, vid)?)
        })? {
            Ok(ancestry) => ancestry,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        };
    if let Err(refusal) = admits_child_issuance(&ancestry) {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(r) = capability_key_witness(&txn, db, &entry.proposal, vid)? {
        txn.abort();
        return Ok(Err(r));
    }
    if let Some(row) = txn.vertex(db, vid)? {
        txn.abort();
        return Ok(
            recorded_capability_event(db, book, &row, &entry)?.map(|recorded_at| Issued {
                control_entry: vid,
                commitment,
                recorded_at,
                already_recorded: true,
            }),
        );
    }
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&entry.proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let epoch = epoch_witness(&txn, db)?;
    let transition = if req.issued.holds(Op::Restate) {
        "IssueCapabilityRestate"
    } else {
        "IssueCapability"
    };
    let sod_key = fa_policy::sod::control_key("PolicyControl", None, transition);
    let preparer = Party::for_capability(req.capability.holder(), &req.capability);
    if let Err(r) = authorize_approvals_target(
        &txn,
        db,
        book,
        &req.approvals,
        &entry.proposal_digest,
        None,
        None,
        epoch,
        &sod_key,
        0,
        preparer,
        None,
        ApprovalTarget::Class(Some(EntryClass::POLICY_CONTROL)),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(vid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_capability_control(&mut batch, &entry, vid)?;
    txn.write(db, batch)?;
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(Issued {
            control_entry: vid,
            commitment,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a concurrent commit invalidated this issuance's witness: {detail}"),
                "FG-LAW-FCW-01 (first committer wins)",
                "retry; if the capability is already issued the retry says so",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => match db.vertex(vid)? {
            Some(row) => Ok(recorded_capability_event(db, book, &row, &entry)?.map(
                |recorded_at| Issued {
                    control_entry: vid,
                    commitment,
                    recorded_at,
                    already_recorded: true,
                },
            )),
            None => Ok(Err(crate::outcome::key_conflict())),
        },
        Err(e) => Err(e.into()),
    }
}

/// One issued capability as the journal records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCapability {
    pub capability: Capability,
    pub commitment: [u8; 32],
    pub control_entry: VId,
    pub issued_at: CommitSeq,
    /// The sequence that revoked it, if any.
    pub revoked_at: Option<CommitSeq>,
}

/// The capability issued at `commitment`, decoded from its journaled body
/// (never from a presenter), with its revocation state.
pub fn read_issued<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    commitment: &[u8; 32],
) -> Result<Option<IssuedCapability>, KernelError> {
    let vid = issuance_vid(book.book_id, commitment);
    let Some(row) = db.vertex(vid)? else {
        return Ok(None);
    };
    let (entry, issued_at) = crate::post::entry_of(&row)?;
    let Some((_, body)) = entry
        .proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::CAPABILITY_BODY_EXTENSION)
    else {
        return Err(KernelError::Corrupt(
            "a capability issuance without its body".into(),
        ));
    };
    let capability = Capability::decode(body).map_err(capability_error)?;
    if &capability.commitment().map_err(capability_error)? != commitment {
        return Err(KernelError::Corrupt(
            "a capability issuance body does not match its commitment".into(),
        ));
    }
    let ancestry = issuance_ancestry(book.book_id, commitment, true, |vid| Ok(db.vertex(vid)?))?
        .map_err(|refusal| KernelError::Corrupt(refusal.message))?;
    let mut revoked_at: Option<CommitSeq> = None;
    for ancestor in &ancestry.commitments {
        if let Some(rev) = db.vertex(revocation_vid(book.book_id, ancestor))? {
            revoked_at = Some(revoked_at.map_or(rev.created_at, |cur| cur.min(rev.created_at)));
        }
    }
    Ok(Some(IssuedCapability {
        capability,
        commitment: *commitment,
        control_entry: vid,
        issued_at,
        revoked_at,
    }))
}

/// Every capability issued in this book, in issuance order. A scan of the
/// journal's PolicyControl issuances (a slice-1 read; plan §14.2).
pub fn list_issued<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
) -> Result<Vec<IssuedCapability>, KernelError> {
    let mut out = Vec::new();
    let seq = db.frontier()?;
    for row in crate::op_witness::vertices_at(db, seq)? {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let Ok(entry) = crate::entry_storage::decode_at(db, &row, seq) else {
            continue;
        };
        if let Some(ControlPayload::CapabilityEvent {
            kind: CAPABILITY_EVENT_ISSUE,
            commitment,
            ..
        }) = entry.proposal.control
            && row.vid == issuance_vid(book.book_id, &commitment)
            && let Some(issued) = read_issued(db, book, &commitment)?
        {
            out.push(issued);
        }
    }
    out.sort_by_key(|i| (i.issued_at, i.control_entry));
    Ok(out)
}

#[cfg(test)]
mod graph_refusal_tests {
    use super::*;

    #[test]
    fn every_authority_graph_refusal_uses_the_registered_safety_exit() {
        let source = VId(1);
        let target = VId(2);
        let cases = [
            (
                SodBypassViolation::MissingEndpoint { endpoint: source },
                "FA-REF-008",
            ),
            (
                SodBypassViolation::UnreachableTarget { source, target },
                "FA-REF-008",
            ),
            (
                SodBypassViolation::BypassPath {
                    source,
                    target,
                    bypass_path: vec![source, target],
                },
                "FA-REF-008",
            ),
            (
                SodBypassViolation::InsufficientDominatingApprovals {
                    required: 2,
                    dominating: vec![VId(3)],
                },
                code::APPROVALS,
            ),
            (
                SodBypassViolation::InsufficientDistinctHumanApprovers {
                    required: 2,
                    approvers: vec![VId(4)],
                },
                code::APPROVALS,
            ),
        ];
        let catalog = fa_registry::refusal_catalog::RefusalCatalog::embedded().unwrap();
        for (violation, expected_code) in cases {
            let refusal = sod_graph_refusal("Posting", &violation);
            let registered = catalog
                .rows
                .iter()
                .find(|row| row.code == expected_code)
                .expect("registered authority refusal");
            assert_eq!(refusal.code, expected_code, "{violation:?}");
            assert_eq!(refusal.exit, exit::SAFETY, "{violation:?}");
            assert_eq!(refusal.exit, registered.exit, "{violation:?}");
            assert_eq!(refusal.cite, "sod_policy.toml#Posting");
            assert!(refusal.fix.contains("independent Human"));
        }
    }
}
