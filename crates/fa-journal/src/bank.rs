//! Attributable, immutable confirmations of exact bank-line/cash-leg matches.
//!
//! A confirmation is a recorded fact, not an assertion that a statement or
//! account is fully reconciled. The source is an already retained bank import;
//! the facade replays its parser and proposal, and this boundary independently
//! checks the committed line against the exact immutable cash leg. A Human
//! principal with current `read`, `reconcile` and `privileged` authority confirms
//! it. No amount, Entry payload, balance register, or reconciliation-through date
//! is changed.
//!
//! Each confirmation claims a source line and an actual cash leg in one
//! transaction. An immutable Unmatch releases those claims in the history fold;
//! later confirmations use independent line and cash-leg generations. Original
//! v1.0 records, claims and source edges remain unchanged.
//!
//! Statement accounts include deposit Assets and credit-card or credit-line
//! Liabilities. The existing cash-leg and cash-balance wire names retain their
//! signed debit-minus-credit meaning for both; debt is negative and a payment
//! increases the balance. No chart normal side flips the source's signs.

use asupersync::fs::Vfs;
use fa_model::symbols::{label, relation};
use fa_model::{AccountType, EntryRef, Id128, Oid, domain_digest};
use fa_policy::{Capability, DecisionCard, Op, Profile, Reach};
use fgdb::{Database, WriteBatch, WriteTxn, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::evidence::{Document, document_vid, hex};
use crate::genesis::BookContext;
use crate::import::{BankImportManifest, BankImportWitness};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{AccountRow, book_root, edge_id, leg_vid, reversal_vid};

mod lifecycle;
mod reconciliation;
mod selection;
mod self_confirmation;
mod verify;
mod wire;

/// Frozen canonical storage and authority contract for native confirmations.
pub const SCHEMA_REGISTRY: &str =
    include_str!("../../../registries/object_schemas/bank_match.toml");

pub use crate::attestation::{ReconciledClaim, SelectedMatchCounts};
pub use lifecycle::{
    BankMatchHistory, BankUnmatch, BankUnmatchRecorded, BankUnmatchRequest, MAX_BANK_REASON_BYTES,
    UNMATCH_SCHEMA_REGISTRY, admit_bank_match_history, bank_match_history, unmatch_bank_match,
};
pub(crate) use reconciliation::active_reconciliation_locks;
pub(crate) use reconciliation::states_at as reconciliation_states_at;
pub(crate) use reconciliation::verify_history_at as verify_reconciliation_history_at;
pub use reconciliation::{
    BankOutstandingItem, BankOutstandingLeg, BankReconciliationLock, BankReconciliationPreparation,
    BankReconciliationRecorded, BankReconciliationRequest, BankReconciliationState,
    BankReconciliationStatus, MAX_BANK_OUTSTANDING_ITEMS, PreparedBankReconciliation,
    ReconciliationHistory, bank_reconciliation_status, extend_reconciliation_history,
    matched_statements, prepare_bank_reconciliation, prepare_bank_reconciliation_with_outstanding,
    read_bank_reconciliation_states, reconcile_bank_statement,
    reconcile_bank_statement_with_outstanding, verify_bank_reconciliation_history,
    witness_reconciliation_locks,
};
pub(crate) use selection::ProposedTerms;
pub use selection::{
    BANK_PROPOSAL_MIME, BankProposal, BankProposalLeg, BankProposalRecorded, BankProposalRequest,
    BankSelectionRequest, confirm_bank_proposal, draft_bank_proposals, open_bank_proposals,
    propose_bank_match, propose_bank_match_in_draft, read_bank_proposal,
};
pub(crate) use self_confirmation::setting_of as self_confirmation_setting_of;
pub use self_confirmation::{
    BankSelfConfirmation, BankSelfConfirmationRecorded, SCHEMA_CHANGE_BANK_SELF_CONFIRMATION,
    bank_self_confirmations_at, record_bank_self_confirmation,
};
pub use wire::{
    BankLegPart, BankMatchConfirmation, BankMatchDecision, BankMatchedLeg, ExactBankMatch,
    MAX_SELECTED_BANK_ITEMS, SelectedBankLeg, SelectedBankMatch,
};
use wire::{BankLine, Decided, claim_props, match_props};

/// The rule a refusal names when the confirmer is not one a match admits.
const CONFIRMER_RULE: &str = "bank_match_confirmer";

/// Whether an account's chart shape admits bank-statement reconciliation.
///
/// Debit-normal Asset leaves hold deposits; credit-normal Liability leaves
/// hold card or credit-line debt. Both retain the same signed statement law:
/// balances are debits minus credits, so a liability owed is negative, a
/// charge decreases the balance and a payment increases it. Normal balance
/// never flips a retained source amount or a journal leg's direction.
///
/// This is only the chart-shape check. Callers also admit current authority,
/// the Account label and the statement's exact registered currency.
#[must_use]
pub fn admits_statement_account(account: &AccountRow) -> bool {
    account.is_leaf
        && ((account.account_type == AccountType::ASSET.0 && account.normal_balance == 0)
            || (account.account_type == AccountType::LIABILITY.0 && account.normal_balance == 1))
}

/// Exact reference to one immutable native confirmation or correction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BankDecisionRef {
    pub vid: VId,
    pub digest: [u8; 32],
}

/// Independent resource histories permit a released cash leg to move to a new
/// line and a released line to select another cash leg. Generation zero keeps
/// the resource identities already published by v1.0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankMatchLineage {
    pub line_generation: u64,
    pub leg_generation: u64,
    pub previous_line_unmatch: Option<BankDecisionRef>,
    pub previous_leg_unmatch: Option<BankDecisionRef>,
}

/// A previously replayed exact proposal. `line` must be the complete retained
/// line document, not caller-entered monetary fields. The opaque import witness
/// was captured from the actual native ImportRun and its complete closure.
#[derive(Clone, Debug)]
pub struct BankMatchRequest {
    pub import: BankImportWitness,
    /// Complete predecessor chain in descending statement order, excluding
    /// `import`, ending at an explicitly unlinked manifest.
    pub predecessors: Vec<BankImportWitness>,
    /// Complete committed line closure in the manifest's original order.
    /// This prevents omitted competing lines from manufacturing uniqueness.
    pub lines: Vec<Document>,
    pub line: Document,
    pub entry_ref: EntryRef,
    /// The ordinal in the immutable Entry, never the report's candidate index.
    pub leg_ordinal: u16,
    pub source_known_at: CommitSeq,
    pub date_window_days: u32,
    pub candidate_ordinal: u64,
    /// Principal bound in the selected proposal bytes. This is not a claim
    /// that a separately authenticated preparation event was retained.
    pub proposer: VId,
    pub proposal_digest: [u8; 32],
    pub decision_card: DecisionCard,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BankMatchRecorded {
    pub match_vid: VId,
    pub match_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    pub already_recorded: bool,
    pub confirmation: BankMatchConfirmation,
}

/// The line identity is independent of parser choice, account remapping,
/// uploader, confirmer, proposal digest, and idempotency keys.
#[must_use]
pub fn bank_match_vid(book: Id128, statement: Oid, line_ordinal: u32) -> VId {
    short_id(domain_digest(
        b"fa:vid:bank-match:v1",
        &[&book.0, &statement.0, &line_ordinal.to_le_bytes()],
    ))
}

/// A cash leg cannot be consumed by two lines or statements. Its Entry digest
/// is deliberately not an identity input: a damaged rewritten Entry cannot
/// obtain an unspent identity by changing the digest.
#[must_use]
pub fn bank_matched_leg_vid(book: Id128, entry: VId, ordinal: u16) -> VId {
    short_id(domain_digest(
        b"fa:vid:bank-matched-leg:v1",
        &[&book.0, &entry.0.to_le_bytes(), &ordinal.to_le_bytes()],
    ))
}

fn match_generation_vid(book: Id128, statement: Oid, ordinal: u32, generation: u64) -> VId {
    if generation == 0 {
        return bank_match_vid(book, statement, ordinal);
    }
    short_id(domain_digest(
        b"fa:vid:bank-match-generation:v1",
        &[
            &book.0,
            &statement.0,
            &ordinal.to_le_bytes(),
            &generation.to_le_bytes(),
        ],
    ))
}

fn leg_generation_vid(book: Id128, entry: VId, ordinal: u16, generation: u64) -> VId {
    if generation == 0 {
        return bank_matched_leg_vid(book, entry, ordinal);
    }
    short_id(domain_digest(
        b"fa:vid:bank-matched-leg-generation:v1",
        &[
            &book.0,
            &entry.0.to_le_bytes(),
            &ordinal.to_le_bytes(),
            &generation.to_le_bytes(),
        ],
    ))
}

fn short_id(digest: [u8; 32]) -> VId {
    let mut short = [0; 16];
    short.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(short))
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::BANK_MATCH,
        exit::REFUSAL,
        message,
        "plan §5.7 / §9.5 (confirmed exact retained bank line and immutable cash leg)",
        "replay the retained statement at its explicit source sequence and confirm the exact proposal; explicitly unmatch an active decision before reviewing a new confirmation; residuals and account reconciliation require separate supported operations",
    )
}

fn drift(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::BANK_MATCH_DRIFT,
        exit::VERIFICATION,
        message,
        "FA-INV-02; FA-INV-04; plan §5.7 (a confirmation and its source bindings are immutable native facts)",
        "preserve the store and investigate the original match, ImportRun, source documents and cash Entry; never reuse a damaged line or leg claim",
    )
}

fn conflict(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        message,
        "plan §5.7 (one active immutable match per statement line and cash leg)",
        "use the originally recorded confirmation, or explicitly unmatch it and review a fresh source prefix; another parser, principal or proposal cannot replace an active decision",
    )
}

fn checkpoint(cx: &PurposeContexts) -> Result<(), KernelError> {
    cx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    Ok(())
}

/// Current native admission precedes history, source metadata and journal
/// observation. This operation reaches the whole retained source closure.
pub fn admit_bank_match<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
        .and_then(|()| fa_policy::require(capability, Op::Reconcile, "confirming bank matches"))
        .and_then(|()| {
            fa_policy::require(
                capability,
                Op::Privileged,
                "replaying complete bank statement evidence",
            )
        })
        .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
    {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    Ok(crate::policy::current_at(db, book, capability)?.map(|_| ()))
}

fn admit_confirmation<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Outcome<()> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let profile = capability.sod_profile();
    if profile != Profile::Human {
        return Ok(Err(crate::policy::refusal(
            &fa_policy::Denial::ApproverProfile {
                rule: CONFIRMER_RULE.into(),
                approver: capability.holder(),
                profile,
                allowed: vec!["Human".into()],
            },
        )));
    }
    Ok(Ok(()))
}

/// Publish exactly one immutable line/leg confirmation and its strong source
/// references. An exact retry returns the original approver, sequence and
/// digest, even if a different authorized holder retries it later.
pub async fn confirm_bank_match<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankMatchRequest,
) -> Outcome<BankMatchRecorded> {
    if let Err(refusal) = admit_confirmation(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let preparation = match prepare_bank_match(db, cx, book, capability, request)? {
        Ok(preparation) => preparation,
        Err(refusal) => return Ok(Err(refusal)),
    };
    match preparation {
        BankMatchPreparation::AlreadyRecorded(recorded) => Ok(Ok(*recorded)),
        BankMatchPreparation::Ready(prepared) => prepared.commit(db, cx).await,
    }
}

/// A carried native transaction for first-committer-wins confirmation. This
/// synchronous entrypoint requires resident retained history; ordinary callers
/// use `confirm_bank_match`, which hydrates it after current admission.
pub enum BankMatchPreparation {
    AlreadyRecorded(Box<BankMatchRecorded>),
    Ready(Box<PreparedBankMatch>),
}

pub struct PreparedBankMatch {
    txn: WriteTxn,
    confirmation: BankMatchConfirmation,
    capability: Capability,
}

impl PreparedBankMatch {
    /// Recheck expiry at publication without refreshing the original source,
    /// claim, policy or revocation witnesses.
    pub async fn commit<V: Vfs + Clone>(
        self: Box<Self>,
        db: &mut Database<V>,
        cx: &PurposeContexts,
    ) -> Outcome<BankMatchRecorded> {
        let Self {
            txn,
            confirmation,
            capability,
        } = *self;
        let recorded_at = match publish(db, cx, txn, &capability).await? {
            Ok(recorded_at) => recorded_at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(confirmation.recorded(recorded_at, false)?))
    }
}

/// Commit staged confirmations while the capability is still current. The
/// transaction keeps every witness its preparation took.
async fn publish<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    mut txn: WriteTxn,
    capability: &Capability,
) -> Outcome<CommitSeq> {
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &cx.commit()).await {
        Ok(recorded_at) => Ok(Ok(recorded_at)),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a bank confirmation witness changed before publication: {detail}"),
                "FG-LAW-FCW-01 (current authority, source and unique line/leg claims)",
                "retry the complete original confirmation under current authority",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. }
            | fgdb::WriteError::IdentitySpent { .. }
            | fgdb::WriteError::CompareAndSetMismatch(_),
        )) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "a bank confirmation claim or witness changed concurrently before publication",
            "FG-LAW-FCW-01 (current authority, source and unique line/leg claims)",
            "retry the complete original confirmation under current authority",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// Stage confirmations as one publication: each with its claims, its edges to
/// what it cites, and one edge from the bank line to every leg it matches.
/// Each identity is read as absent first, so a concurrent claim conflicts.
fn stage<V: Vfs + Clone>(
    db: &mut Database<V>,
    txn: &mut WriteTxn,
    confirmations: &[BankMatchConfirmation],
) -> Outcome<()> {
    let mut batch = WriteBatch::new(relation::MATCHES);
    let mut references = WriteBatch::new(relation::CITES);
    let mut membership = WriteBatch::new(relation::IN_BOOK);
    for confirmation in confirmations {
        let vid = confirmation.vid();
        let source = document_vid(&confirmation.line_document_oid);
        batch.create_vertex(vid, vec![label::BANK_MATCH], match_props(confirmation)?);
        for target in confirmation.source_vertices() {
            references.add_edge(edge_id(relation::CITES, vid, target), vid, target, vec![]);
        }
        let mut created = vec![vid];
        for leg in confirmation.legs() {
            let claim = confirmation.leg_claim_vid(&leg);
            batch.create_vertex(
                claim,
                vec![label::BANK_MATCHED_LEG],
                claim_props(confirmation, &leg)?,
            );
            batch.add_edge(
                confirmation.match_edge_id(&leg),
                source,
                leg_vid(leg.entry_ref.vid, leg.leg_ordinal),
                wire::match_edge_props(confirmation)?,
            );
            references.add_edge(edge_id(relation::CITES, claim, vid), claim, vid, vec![]);
            created.push(claim);
        }
        for vid in created {
            if txn.vertex(db, vid)?.is_some() {
                return Ok(Err(drift(
                    "the next line or cash-leg generation already exists; no claim can be reset",
                )));
            }
            membership.add_edge(
                edge_id(relation::IN_BOOK, vid, book_root()),
                vid,
                book_root(),
                vec![],
            );
        }
    }
    // All relation partitions form one staging operation and publication.
    match txn.write_ordered(db, vec![batch, references, membership]) {
        Ok(()) => Ok(Ok(())),
        Err(WriteTxnError::Write(fgdb::WriteError::IdentitySpent { .. })) => Ok(Err(drift(
            "a retired native line or cash-leg identity cannot be reused for confirmation",
        ))),
        Err(error) => Err(error.into()),
    }
}

/// The line `document` holds, if it is the one `manifest` committed there.
fn retained_line(manifest: &BankImportManifest, document: &Document) -> Result<BankLine, Refusal> {
    let line = BankLine::decode(&document.bytes)
        .map_err(|error| invalid(format!("invalid retained bank line: {error}")))?;
    let committed = line
        .line_ordinal
        .checked_sub(1)
        .and_then(|ordinal| usize::try_from(ordinal).ok())
        .and_then(|ordinal| manifest.line_oids.get(ordinal));
    if line.statement_oid != manifest.statement_oid
        || line.statement_seq != manifest.sequence_number
        || line.amount.unit != manifest.unit
        || committed != Some(&document.oid())
    {
        return Err(invalid(
            "the selected line differs from its retained bank manifest",
        ));
    }
    Ok(line)
}

/// Witness the import that holds the confirmed lines and every statement
/// before it, back to the one that names no predecessor.
fn retained_sources<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    txn: &WriteTxn,
    import: &BankImportWitness,
    predecessors: &[BankImportWitness],
) -> Outcome<()> {
    if let Err(refusal) = import.retain(txn, db, book.book_id)? {
        return Ok(Err(refusal));
    }
    if predecessors.len() > fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH {
        return Ok(Err(invalid(
            "bank confirmation predecessor history exceeds its registered bound",
        )));
    }
    let mut previous = import.manifest();
    for witness in predecessors {
        checkpoint(cx)?;
        if let Err(refusal) = previous.verify_predecessor(witness) {
            return Ok(Err(refusal));
        }
        if witness.receipt().recorded_at >= import.receipt().recorded_at {
            return Ok(Err(invalid(
                "a bank confirmation predecessor was not published before this import",
            )));
        }
        if let Err(refusal) = witness.retain(txn, db, book.book_id)? {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = verify::import_birth(db, cx, book, witness)? {
            return Ok(Err(refusal));
        }
        previous = witness.manifest();
    }
    if previous.predecessor.is_some() {
        return Ok(Err(invalid(
            "the complete retained bank predecessor history is required for confirmation",
        )));
    }
    verify::import_birth(db, cx, book, import)
}

/// When the book reversed a cash entry, if it did. The transaction then also
/// conflicts with a reversal that is not there yet.
fn reversed_at<V: Vfs + Clone>(
    db: &Database<V>,
    cx: &PurposeContexts,
    txn: &WriteTxn,
    entry: VId,
    head: CommitSeq,
) -> Outcome<Option<CommitSeq>> {
    let reversal = reversal_vid(entry);
    if let Some(row) = txn.vertex(db, reversal)? {
        let born = verify::native_birth(db, cx, &row, label::ENTRY)?;
        return Ok(born.map(|()| Some(row.created_at)));
    }
    if verify::was_created(db, cx, reversal, head)? {
        return Ok(Err(drift(
            "a previously published cash reversal is absent; absence cannot revive bank-match eligibility",
        )));
    }
    Ok(Ok(None))
}

fn next_exact_lineage(
    state: &BankMatchHistory,
    line: &BankLine,
    request: &BankMatchRequest,
) -> Result<BankMatchLineage, Refusal> {
    let claims = lifecycle::ClaimState::of(state)?;
    let at = request.source_known_at;
    let (line_generation, previous_line_unmatch) =
        claims.next_line(line.statement_oid, line.line_ordinal, at)?;
    let (leg_generation, previous_leg_unmatch) =
        claims.next_leg(request.entry_ref.vid, request.leg_ordinal, None, at)?;
    Ok(BankMatchLineage {
        line_generation,
        leg_generation,
        previous_line_unmatch,
        previous_leg_unmatch,
    })
}

pub fn prepare_bank_match<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    request: BankMatchRequest,
) -> Outcome<BankMatchPreparation> {
    if let Err(refusal) = admit_confirmation(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    let manifest = request.import.manifest();
    let line = match retained_line(manifest, &request.line) {
        Ok(line) => line,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let head = db.frontier()?;
    if request.source_known_at > head
        || request.source_known_at < request.import.receipt().recorded_at
        || request.date_window_days > i32::MAX as u32
        || manifest.book_id != book.book_id
    {
        return Ok(Err(invalid(
            "the source sequence, date window or book differs from the retained bank import",
        )));
    }
    if let Err(refusal) = wire::validate_proposal(&request, &line)? {
        return Ok(Err(refusal));
    }
    let mut txn = db.begin(&cx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    let state = match lifecycle::history_at(db, cx, book, head)? {
        Ok(state) => state,
        Err(refusal) => return Ok(Err(refusal)),
    };
    // An exact retry remains the original fact, even after an explicit release
    // and a later generation, and even under another authorized Human holder.
    if let Some(prior) = state.confirmations.iter().find(|recorded| {
        recorded.confirmation.statement_oid == line.statement_oid
            && recorded.confirmation.line_ordinal == line.line_ordinal
            && recorded.confirmation.same_request(&request, &line)
    }) {
        let Some(row) = txn.vertex(db, prior.match_vid)? else {
            return Ok(Err(drift(
                "an immutable confirmation disappeared during retry",
            )));
        };
        let mut recorded =
            match verify::read_record(db, cx, book, &row, head, Some(request.import.manifest()))? {
                Ok(recorded) => recorded,
                Err(refusal) => return Ok(Err(refusal)),
            };
        txn.abort();
        recorded.already_recorded = true;
        return Ok(Ok(BankMatchPreparation::AlreadyRecorded(Box::new(
            recorded,
        ))));
    }
    let lineage = match next_exact_lineage(&state, &line, &request) {
        Ok(lineage) => lineage,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let releases = lineage
        .previous_line_unmatch
        .into_iter()
        .chain(lineage.previous_leg_unmatch)
        .collect();
    if let Err(refusal) = lifecycle::witness_releases(db, &txn, &releases)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) =
        retained_sources(db, cx, book, &txn, &request.import, &request.predecessors)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(refusal) = verify::line_document(db, &txn, book, &request.line)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let entry =
        match verify::source_entry(db, cx, book, request.entry_ref, request.source_known_at)? {
            Ok(entry) => entry,
            Err(refusal) => return Ok(Err(refusal)),
        };
    let account = request.import.manifest().account;
    if let Err(refusal) =
        verify::current_entry(db, &txn, book, &entry, account, request.leg_ordinal)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    // Equal words do not say that the bank moved money which the book has
    // taken back. A returned deposit did move, so a person may still say so.
    let undone = match reversed_at(db, cx, &txn, request.entry_ref.vid, head)? {
        Ok(None) => None,
        Ok(Some(_)) => Some(Refusal {
            fix: format!(
                "match the entry that replaced it; or, if the bank did move this money, as with a deposit it later returned, propose the match with the reason: `fa bank match --import {} --grant privileged --json` prints the command",
                hex(&request.import.manifest_oid().0),
            ),
            ..invalid(format!(
                "cash entry {:032x} was reversed, so its words alone cannot match it to a bank line",
                request.entry_ref.vid.0,
            ))
        }),
        Err(refusal) => Some(refusal),
    };
    if let Some(refusal) = undone {
        txn.abort();
        return Ok(Err(refusal));
    }
    if let Err(refusal) = verify::exact_cash_leg(book, &entry, &request, &line)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let source_state = if request.source_known_at == head {
        state
    } else {
        match lifecycle::history_at(db, cx, book, request.source_known_at)? {
            Ok(state) => state,
            Err(refusal) => return Ok(Err(refusal)),
        }
    };
    if let Err(refusal) =
        verify::unique_selection(db, &txn, cx, book, &request, &line, &source_state)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    let decided = Decided {
        source_known_at: request.source_known_at,
        proposer: request.proposer,
        proposal_digest: request.proposal_digest,
        decision: BankMatchDecision::Exact(Box::new(ExactBankMatch {
            entry_ref: request.entry_ref,
            leg_ordinal: request.leg_ordinal,
            date_window_days: request.date_window_days,
            candidate_ordinal: request.candidate_ordinal,
            decision_card: request.decision_card,
            lineage: Some(lineage),
        })),
    };
    let confirmation = BankMatchConfirmation::new(
        book,
        capability,
        epoch,
        &request.import,
        request.line.oid(),
        &line,
        decided,
    )?;
    if let Err(refusal) = stage(db, &mut txn, std::slice::from_ref(&confirmation))? {
        txn.abort();
        return Ok(Err(refusal));
    }
    Ok(Ok(BankMatchPreparation::Ready(Box::new(
        PreparedBankMatch {
            txn,
            confirmation,
            capability: capability.clone(),
        },
    ))))
}

/// Read the original confirmation fact at an explicit prefix. Current
/// authority always wins over the historical selector. This neither promises
/// that a later correction is reconciled nor computes a complete inventory.
pub async fn read_bank_match<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    match_vid: VId,
    known_at: Option<CommitSeq>,
    manifest: Option<&BankImportManifest>,
) -> Outcome<Option<BankMatchRecorded>> {
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    let at = known_at.unwrap_or(db.frontier()?);
    if let Err(refusal) = lifecycle::history_at(db, cx, book, at)? {
        return Ok(Err(refusal));
    }
    let Some(row) = db.vertex_at(match_vid, at)? else {
        if verify::was_created(db, cx, match_vid, at)? {
            return Ok(Err(drift(
                "a previously created bank confirmation is absent",
            )));
        }
        return Ok(Ok(None));
    };
    Ok(verify::read_record(db, cx, book, &row, at, manifest)?.map(Some))
}

/// Authenticate selected confirmation records and their original sources at
/// one prefix. The complete immutable match/unmatch history is replayed once
/// for the batch, including generations subsequently released.
pub async fn verify_bank_match_sources<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
    requests: &[(&BankMatchRecorded, &BankImportManifest)],
) -> Outcome<()> {
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_bank_match_history(db, book, capability, Some(at))? {
        return Ok(Err(refusal));
    }
    if requests.is_empty() {
        return Ok(Ok(()));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let history = match lifecycle::history_at(db, cx, book, at)? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let by_vid: std::collections::BTreeMap<_, _> = history
        .confirmations
        .iter()
        .map(|recorded| (recorded.match_vid, recorded))
        .collect();
    for &(expected, manifest) in requests {
        checkpoint(cx)?;
        let Some(&recorded) = by_vid.get(&expected.match_vid) else {
            return Ok(Err(drift(
                "a selected bank confirmation is absent at the reviewed prefix",
            )));
        };
        // The retry indicator describes the caller's last operation.
        if recorded.recorded_at != expected.recorded_at
            || recorded.match_digest != expected.match_digest
            || recorded.confirmation != expected.confirmation
        {
            return Ok(Err(drift(
                "a selected bank confirmation differs from its recorded history",
            )));
        }
        if let Err(refusal) =
            verify::verify_record_sources(db, cx, book, &recorded.confirmation, at, Some(manifest))?
        {
            return Ok(Err(refusal));
        }
    }
    Ok(Ok(()))
}

/// For a supplied statement, authenticate occupancy using the same history
/// available to a reconciliation reader and validate every active cash leg.
/// This never opens a retained statement. An actual source comparison still
/// requires governed replay and `verify_bank_match_sources`.
pub async fn bank_preview_occupancy<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
) -> Outcome<Vec<BankMatchRecorded>> {
    let history = match bank_match_history(db, cx, book, capability, Some(at), None).await? {
        Ok(history) => history,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if let Err(refusal) = verify::verify_active_entries(db, cx, book, &history)? {
        return Ok(Err(refusal));
    }
    Ok(Ok(history.active))
}

/// The complete immutable occupied-line/cash-leg set at a fixed prefix.
/// Native births, canonical pair bindings, strong edge projections and cash
/// Entry visibility are checked before any pair is returned. Missing or
/// relabelled claims fail closed, including when both claim vertices were
/// removed. This is an occupied-pair fact reader; to verify each original
/// complete source closure, pass its retained manifest to read_bank_match.
/// External manifests do not make an already claimed cash leg available.
pub async fn read_bank_match_claims<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Outcome<Vec<BankMatchRecorded>> {
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    checkpoint(cx)?;
    if let Err(refusal) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = admit_bank_match(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let head = db.frontier()?;
    let at = known_at.unwrap_or(head);
    if at > head {
        return Ok(Err(invalid(
            "the occupied-pair coordinate is beyond the native book frontier",
        )));
    }
    verify::claims_at(db, cx, book, at)
}

#[cfg(test)]
mod account_tests {
    use super::*;
    use crate::genesis::UnitPolicy;
    use fa_money::UnitId;

    #[test]
    fn statement_accounts_preserve_their_declared_asset_or_liability_normal_side() {
        for (account_type, normal_balance, is_leaf, admitted) in [
            (AccountType::ASSET.0, 0, true, true),
            (AccountType::LIABILITY.0, 1, true, true),
            (AccountType::ASSET.0, 1, true, false),
            (AccountType::LIABILITY.0, 0, true, false),
            (AccountType::ASSET.0, 0, false, false),
            (AccountType::LIABILITY.0, 1, false, false),
            (AccountType::EXPENSE.0, 0, true, false),
            (AccountType::REVENUE.0, 1, true, false),
            (AccountType::EQUITY.0, 1, true, false),
            (AccountType::LIABILITY.0, 2, true, false),
            (u8::MAX, 1, true, false),
        ] {
            let account = AccountRow {
                vid: VId(1),
                code: "statement".into(),
                name: "Statement account".into(),
                account_type,
                normal_balance,
                is_leaf,
                unit_policy: UnitPolicy::Single(UnitId(1)),
                limit: None,
                created_at: CommitSeq(1),
            };
            assert_eq!(
                admits_statement_account(&account),
                admitted,
                "type={account_type}, normal={normal_balance}, leaf={is_leaf}"
            );
        }
    }
}
