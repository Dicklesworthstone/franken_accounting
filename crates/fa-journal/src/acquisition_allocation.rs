//! Immutable reviewed acquisition-date purchase price allocations
//! (`SchemaChange` `kind = 28`, plan §12.3, bead `fa-consolidation-acquisition-allocation-7jbc`).
//!
//! When a parent acquires a consolidated subsidiary at a consideration that
//! differs from its controlling share of the subsidiary's historical
//! contributed capital, consolidation requires an immutable, evidence-bound,
//! reviewed acquisition allocation control recorded at or before the
//! consolidation period's end date. The control carries no ledger legs:
//! consolidation derives balanced elimination entries from the active control
//! and verifies every bound amount against live ledger balances before issuing
//! a certificate.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, relation};
use fa_model::{
    ControlKind, ControlPayload, EntryClass, EntryOrigin, EntryRef, Erasable, EvidenceRef, Id128,
    Oid, Reader, Writer, entry_mirrors, entry_vid, legal_entity_vid,
};
use fa_money::UnitId;
use fa_policy::Capability;
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::DateDay;
use fgdb::{Database, WriteBatch, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::evidence::document_vid;
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::same_props;

pub const SCHEMA_CHANGE_ACQUISITION_ALLOCATION: u16 = 28;
pub const DOMAIN: &[u8] = b"fa:acquisition-allocation:v1";
pub const MAX_ALLOCATION_COMPONENTS: usize = 256;
pub const MAX_COMPONENT_LABEL_BYTES: usize = 256;
const CITE: &str = "plan §12.3, FA-INV-13 (acquisition-date consolidation allocations)";

/// One identifiable fair-value or pre-acquisition allocation component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionComponent {
    pub entity_id: Id128,
    pub account_id: u128,
    /// `0` = Debit, `1` = Credit.
    pub side: u8,
    /// Strictly positive exact integer mantissa.
    pub mantissa: i128,
    pub label: String,
}

/// Canonical payload of `SchemaChange` `kind = 28`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocationSpec {
    pub parent_entity: Id128,
    pub subsidiary_entity: Id128,
    pub acquisition_date: DateDay,
    pub unit_id: u32,
    /// Controlling stake in basis points (`1..=10_000`).
    pub ownership_bps: u16,
    /// Parent's purchase consideration carried on `investment_in_subsidiary` (`> 0`).
    pub consideration_mantissa: i128,
    /// Subsidiary's pre-acquisition contributed capital eliminated (`> 0`).
    pub historical_equity_mantissa: i128,
    /// Goodwill Asset leaf account (required when `goodwill_mantissa > 0`).
    pub goodwill_account_id: Option<u128>,
    /// Recognized goodwill (`>= 0`; `0` for no-goodwill purchase price mismatches).
    pub goodwill_mantissa: i128,
    pub components: Vec<AcquisitionComponent>,
    /// Retained reviewed evidence document OID.
    pub evidence_oid: Oid,
}

/// One admitted acquisition allocation control at a recorded prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocationControl {
    pub spec: AcquisitionAllocationSpec,
    pub entry: EntryRef,
    pub recorded_at: CommitSeq,
}

/// Result of recording an acquisition allocation control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcquisitionAllocationRecorded {
    pub control: AcquisitionAllocationControl,
    pub already_recorded: bool,
}

fn corrupt(message: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("acquisition allocation: {}", message.into()))
}

fn refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new("FA-REF-194", exit::REFUSAL, message, CITE, fix)
}

/// Exact HalfEven(amount * bps / 10_000) without overflowing intermediate products,
/// matching `fa_concordat` and `fa_verify::report::consolidation::math`.
pub fn half_even_bps_share(amount: i128, bps: u16) -> Result<i128, Refusal> {
    if !(1..=10_000).contains(&bps) {
        return Err(refusal(
            format!("ownership_bps {bps} must be in 1..=10000"),
            "supply an exact basis-point stake in 1..=10000",
        ));
    }
    let mag = amount.unsigned_abs();
    let bps_u = u128::from(bps);
    let whole = (mag / 10_000)
        .checked_mul(bps_u)
        .ok_or_else(|| refusal("controlling share overflow", "check acquisition amounts"))?;
    let tail = (mag % 10_000) * bps_u;
    let mut rounded = whole
        .checked_add(tail / 10_000)
        .ok_or_else(|| refusal("controlling share overflow", "check acquisition amounts"))?;
    let rem = tail % 10_000;
    if rem > 5_000 || (rem == 5_000 && !rounded.is_multiple_of(2)) {
        rounded = rounded
            .checked_add(1)
            .ok_or_else(|| refusal("controlling share overflow", "check acquisition amounts"))?;
    }
    let signed = i128::try_from(rounded)
        .map_err(|_| refusal("controlling share overflow", "check acquisition amounts"))?;
    if amount < 0 {
        signed
            .checked_neg()
            .ok_or_else(|| refusal("controlling share overflow", "check acquisition amounts"))
    } else {
        Ok(signed)
    }
}

impl AcquisitionAllocationSpec {
    /// Canonical deterministic ordering of components so wire bytes and digests
    /// are invariant to caller array order.
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        let mut copy = self.clone();
        copy.components.sort_by(|a, b| {
            a.entity_id
                .cmp(&b.entity_id)
                .then(a.account_id.cmp(&b.account_id))
                .then(a.side.cmp(&b.side))
                .then(a.label.cmp(&b.label))
                .then(a.mantissa.cmp(&b.mantissa))
        });
        copy
    }

    /// Validate structural bounds and the exact double-entry acquisition equation:
    /// `components_net_debit + goodwill_mantissa == consideration_mantissa - controlling_share(historical_equity, ownership_bps)`.
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.parent_entity == self.subsidiary_entity {
            return Err(refusal(
                "parent_entity and subsidiary_entity must be distinct legal entities",
                "name the acquiring parent and acquired subsidiary separately",
            ));
        }
        if !(1..=10_000).contains(&self.ownership_bps) {
            return Err(refusal(
                format!("ownership_bps {} must be in 1..=10000", self.ownership_bps),
                "supply controlling ownership in whole basis points (1..=10000)",
            ));
        }
        if self.consideration_mantissa <= 0 || self.historical_equity_mantissa <= 0 {
            return Err(refusal(
                "consideration_mantissa and historical_equity_mantissa must both be strictly positive",
                "supply exact positive purchase consideration and pre-acquisition contributed capital",
            ));
        }
        if self.goodwill_mantissa < 0 {
            return Err(refusal(
                format!(
                    "goodwill_mantissa {} cannot be negative; record bargain-purchase components explicitly",
                    self.goodwill_mantissa
                ),
                "set goodwill to 0 or a positive amount and record any bargain-purchase or fair-value credits in components",
            ));
        }
        if self.goodwill_mantissa > 0 && self.goodwill_account_id.is_none() {
            return Err(refusal(
                "positive goodwill requires goodwill_account_id",
                "name an active Asset leaf account for goodwill",
            ));
        }
        if self.evidence_oid == Oid([0; 32]) {
            return Err(refusal(
                "acquisition allocation must cite a retained reviewed evidence document OID",
                "add the acquisition workpaper or purchase-price allocation document via `fa document add` and pass its OID",
            ));
        }
        if self.components.len() > MAX_ALLOCATION_COMPONENTS {
            return Err(refusal(
                format!(
                    "acquisition allocation has {} components (limit {MAX_ALLOCATION_COMPONENTS})",
                    self.components.len()
                ),
                "consolidate line items to at most 256 identifiable allocation components",
            ));
        }
        let mut seen = BTreeSet::new();
        let mut net_debit = 0i128;
        for (idx, comp) in self.components.iter().enumerate() {
            if !matches!(comp.side, 0 | 1) {
                return Err(refusal(
                    format!(
                        "component[{idx}] has invalid side {} (expected 0=debit, 1=credit)",
                        comp.side
                    ),
                    "specify side debit or credit for every allocation component",
                ));
            }
            if comp.mantissa <= 0 {
                return Err(refusal(
                    format!(
                        "component[{idx}] (`{}`) must have a strictly positive amount",
                        comp.label
                    ),
                    "use positive amounts with side debit or credit",
                ));
            }
            if comp.label.trim().is_empty() || comp.label.len() > MAX_COMPONENT_LABEL_BYTES {
                return Err(refusal(
                    format!("component[{idx}] label must be 1..={MAX_COMPONENT_LABEL_BYTES} bytes"),
                    "provide a concise non-empty description for every allocation component",
                ));
            }
            if comp.entity_id != self.parent_entity && comp.entity_id != self.subsidiary_entity {
                return Err(refusal(
                    format!(
                        "component[{idx}] (`{}`) targets an entity outside this parent/subsidiary link",
                        comp.label
                    ),
                    "target either the acquiring parent or the acquired subsidiary",
                ));
            }
            if self.goodwill_account_id == Some(comp.account_id) {
                return Err(refusal(
                    format!(
                        "component[{idx}] (`{}`) cannot reuse the goodwill account",
                        comp.label
                    ),
                    "record goodwill in goodwill_mantissa and identifiable adjustments on separate accounts",
                ));
            }
            if !seen.insert((
                comp.entity_id,
                comp.account_id,
                comp.side,
                comp.label.as_str(),
            )) {
                return Err(refusal(
                    format!(
                        "duplicate acquisition allocation component `{}` on the same entity, account and side",
                        comp.label
                    ),
                    "combine or distinctly label each identifiable allocation component",
                ));
            }
            let signed = if comp.side == 0 {
                comp.mantissa
            } else {
                comp.mantissa.checked_neg().ok_or_else(|| {
                    refusal("component amount overflow", "check component amounts")
                })?
            };
            net_debit = net_debit
                .checked_add(signed)
                .ok_or_else(|| refusal("component sum overflow", "check component amounts"))?;
        }
        let controlling = half_even_bps_share(self.historical_equity_mantissa, self.ownership_bps)?;
        let excess = self
            .consideration_mantissa
            .checked_sub(controlling)
            .ok_or_else(|| refusal("acquisition excess overflow", "check acquisition amounts"))?;
        let allocated = net_debit
            .checked_add(self.goodwill_mantissa)
            .ok_or_else(|| {
                refusal(
                    "acquisition allocated total overflow",
                    "check acquisition amounts",
                )
            })?;
        if allocated != excess {
            return Err(refusal(
                format!(
                    "acquisition allocation does not balance: consideration {} - controlling share {} = {}, but components net debit {} + goodwill {} = {}",
                    self.consideration_mantissa,
                    controlling,
                    excess,
                    net_debit,
                    self.goodwill_mantissa,
                    allocated
                ),
                "reconcile identifiable components and goodwill so components_net_debit + goodwill == consideration - controlling_share(historical_equity, ownership_bps)",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let canonical = self.canonicalized();
        let mut w = Writer::new();
        w.fixed(DOMAIN)
            .fixed(&canonical.parent_entity.0)
            .fixed(&canonical.subsidiary_entity.0)
            .i32(canonical.acquisition_date.0)
            .u32(canonical.unit_id)
            .u16(canonical.ownership_bps)
            .i128(canonical.consideration_mantissa)
            .i128(canonical.historical_equity_mantissa)
            .opt(canonical.goodwill_account_id.as_ref(), |w, acct| {
                w.u128(*acct);
            })
            .i128(canonical.goodwill_mantissa)
            .fixed(&canonical.evidence_oid.0)
            .list(&canonical.components, |w, comp| {
                w.fixed(&comp.entity_id.0)
                    .u128(comp.account_id)
                    .u8(comp.side)
                    .i128(comp.mantissa)
                    .str(&comp.label);
            });
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let bad = |e: fa_model::DecodeError| corrupt(e.to_string());
        if r.fixed::<{ DOMAIN.len() }>("allocation.domain")
            .map_err(bad)?
            .as_slice()
            != DOMAIN
        {
            return Err(corrupt("unknown acquisition allocation domain"));
        }
        let parent_entity = Id128(r.fixed::<16>("allocation.parent").map_err(bad)?);
        let subsidiary_entity = Id128(r.fixed::<16>("allocation.subsidiary").map_err(bad)?);
        let acquisition_date = DateDay(r.i32("allocation.date").map_err(bad)?);
        let unit_id = r.u32("allocation.unit").map_err(bad)?;
        let ownership_bps = r.u16("allocation.ownership_bps").map_err(bad)?;
        let consideration_mantissa = r.i128("allocation.consideration").map_err(bad)?;
        let historical_equity_mantissa = r.i128("allocation.historical_equity").map_err(bad)?;
        let goodwill_account_id = r
            .opt("allocation.goodwill_account", |r| {
                r.u128("allocation.gw_id")
            })
            .map_err(bad)?;
        let goodwill_mantissa = r.i128("allocation.goodwill").map_err(bad)?;
        let evidence_oid = Oid(r.fixed::<32>("allocation.evidence_oid").map_err(bad)?);
        let count = r
            .count(MAX_ALLOCATION_COMPONENTS, "allocation.components")
            .map_err(bad)?;
        let mut components = Vec::with_capacity(count);
        for _ in 0..count {
            let entity_id = Id128(r.fixed::<16>("component.entity").map_err(bad)?);
            let account_id = r.u128("component.account").map_err(bad)?;
            let side = r.u8("component.side").map_err(bad)?;
            let mantissa = r.i128("component.mantissa").map_err(bad)?;
            let label = r
                .str(MAX_COMPONENT_LABEL_BYTES, "component.label")
                .map_err(bad)?
                .to_string();
            components.push(AcquisitionComponent {
                entity_id,
                account_id,
                side,
                mantissa,
                label,
            });
        }
        r.finish().map_err(bad)?;
        let spec = Self {
            parent_entity,
            subsidiary_entity,
            acquisition_date,
            unit_id,
            ownership_bps,
            consideration_mantissa,
            historical_equity_mantissa,
            goodwill_account_id,
            goodwill_mantissa,
            components,
            evidence_oid,
        };
        spec.validate().map_err(|r| corrupt(r.message))?;
        Ok(spec)
    }
}

/// Fold every admitted acquisition allocation control at recorded prefix `at`,
/// verifying control integrity, retained document existence, and reviewed
/// provenance (human-uploaded/authoritative or independently reviewed).
pub fn acquisition_allocations_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<AcquisitionAllocationControl>, KernelError> {
    if at > db.frontier()? {
        return Err(corrupt("known-at is beyond the book head"));
    }
    let policy = EvidencePolicy::embedded().map_err(|e| corrupt(e.to_string()))?;
    let mut controls = Vec::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACQUISITION_ALLOCATION,
            canonical_bytes,
        }) = &entry.proposal.control
        else {
            continue;
        };
        let spec = AcquisitionAllocationSpec::decode(canonical_bytes)?;
        if entry.proposal.book_id != book.book_id
            || entry.proposal.class != EntryClass::SCHEMA_CONTROL
            || entry.proposal.branch_id != Id128::TRUNK
            || !entry.proposal.legs.is_empty()
            || entry.plan_certificate.is_some()
            || !matches!(
                entry.proposal.origin,
                EntryOrigin::Control {
                    control_kind: ControlKind::CHART_INSTALL,
                    ..
                }
            )
            || row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&entry)?)
            || db
                .vertex_at(
                    crate::outcome::entry_outcome_vid(&entry.proposal),
                    row.created_at,
                )?
                .is_none()
            || !crate::outcome::verify_control_recorded(db, &row, &entry)?
        {
            return Err(corrupt(
                "acquisition allocation control or its atomic claim does not verify",
            ));
        }
        let doc_row = db
            .vertex_at(document_vid(&spec.evidence_oid), row.created_at)?
            .ok_or_else(|| corrupt("acquisition allocation evidence document is absent"))?;
        let doc = crate::evidence::verify_row(&doc_row, &policy).map_err(corrupt)?;
        if doc.book_id != book.book_id
            || !entry
                .proposal
                .evidence
                .iter()
                .any(|ev| ev.document_oid == spec.evidence_oid && ev.doc_commit == doc.doc_commit)
        {
            return Err(corrupt(
                "acquisition allocation control does not bind its retained evidence commitment",
            ));
        }
        if crate::evidence::self_sourced(&policy, doc.grade) {
            let rev_vid = crate::attestation::review_vid(book.book_id, &spec.evidence_oid);
            let rev_row = db.vertex_at(rev_vid, row.created_at)?.ok_or_else(|| {
                corrupt("acquisition allocation self-sourced evidence lacks independent review")
            })?;
            let stored = crate::attestation::verify_attestation_row(&rev_row).map_err(corrupt)?;
            if stored.attestation.book_id != book.book_id
                || stored.attestation.subject
                    != crate::attestation::Subject::Document(spec.evidence_oid)
                || !matches!(
                    stored.attestation.claim,
                    crate::AttestationClaim::Reviewed { .. }
                )
                || stored.attestation.principal == doc.retrieved_by
            {
                return Err(corrupt(
                    "acquisition allocation self-sourced evidence review does not verify",
                ));
            }
        }
        controls.push(AcquisitionAllocationControl {
            spec,
            entry: entry.entry_ref(row.vid),
            recorded_at: row.created_at,
        });
    }
    controls.sort_by_key(|c| (c.recorded_at, c.entry.vid));
    Ok(controls)
}

/// Active acquisition allocations as of `effective_through` keyed by
/// `(parent_entity, subsidiary_entity, unit_id)`: the latest admitted control
/// whose `acquisition_date <= effective_through` governs that link and unit.
pub fn active_allocations_by_link<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
    effective_through: DateDay,
) -> Result<BTreeMap<(Id128, Id128, u32), AcquisitionAllocationControl>, KernelError> {
    let mut active = BTreeMap::new();
    for ctrl in acquisition_allocations_at(db, book, at)? {
        if ctrl.spec.acquisition_date <= effective_through {
            active.insert(
                (
                    ctrl.spec.parent_entity,
                    ctrl.spec.subsidiary_entity,
                    ctrl.spec.unit_id,
                ),
                ctrl,
            );
        }
    }
    Ok(active)
}

/// Journal an immutable reviewed acquisition-date allocation control.
///
/// Requires `schema_change` direct-write authority (Human profile), valid group
/// legal entities and active chart leaves, exact double-entry reconciliation,
/// and a retained reviewed evidence document (`!grade.self_sourced` or an
/// independent `Reviewed` attestation).
#[allow(clippy::too_many_arguments)]
pub async fn record_acquisition_allocation<V: Vfs + Clone>(
    db: &mut Database<V>,
    cx: &PurposeContexts,
    book: &BookContext,
    spec: &AcquisitionAllocationSpec,
    principal: VId,
    idempotency_key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<AcquisitionAllocationRecorded> {
    if let Err(denial) = fa_policy::admit_direct_write(capability) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if idempotency_key.is_empty() || idempotency_key.len() > 256 {
        return Ok(Err(refusal(
            "acquisition allocation idempotency key must be 1..=256 bytes",
            "supply a non-empty --key",
        )));
    }
    let canonical = spec.canonicalized();
    if let Err(r) = canonical.validate() {
        return Ok(Err(r));
    }
    if book.units.get(UnitId(canonical.unit_id)).is_none() {
        return Ok(Err(refusal(
            format!("unit {} is not registered in this book", canonical.unit_id),
            "use a unit registered in the book's unit table",
        )));
    }
    if let Err(r) = crate::scratch::ensure_history(db, cx).await? {
        return Ok(Err(r));
    }
    let head = db.frontier()?;
    let book_spec = crate::genesis::read_book_spec_at(db, head)?
        .ok_or_else(|| corrupt("book specification missing"))?;
    let entity_ids: BTreeSet<Id128> = book_spec
        .entities
        .iter()
        .map(|e| Id128(legal_entity_vid(book.book_id, &e.code).0.to_be_bytes()))
        .collect();
    if !entity_ids.contains(&canonical.parent_entity)
        || !entity_ids.contains(&canonical.subsidiary_entity)
    {
        return Ok(Err(refusal(
            "acquisition allocation parent_entity and subsidiary_entity must be declared legal entities of this book",
            "declare group legal entities with `fa book create --entity CODE:Name ...`",
        )));
    }
    let chart = crate::chart::read_at(db, book, head)?;
    if let Some(gw_acct) = canonical.goodwill_account_id {
        let Some(acct) = chart.accounts().get(&VId(gw_acct)) else {
            return Ok(Err(refusal(
                format!(
                    "goodwill account {:032x} does not exist in the chart",
                    gw_acct
                ),
                "name an active Asset leaf account on the book's chart",
            )));
        };
        if !acct.is_leaf || acct.account_type != 1 {
            return Ok(Err(refusal(
                format!(
                    "goodwill account `{}` must be a leaf Asset account",
                    acct.code
                ),
                "select a leaf Asset account for goodwill",
            )));
        }
    }
    for comp in &canonical.components {
        let Some(acct) = chart.accounts().get(&VId(comp.account_id)) else {
            return Ok(Err(refusal(
                format!(
                    "component `{}` references unknown account {:032x}",
                    comp.label, comp.account_id
                ),
                "name active leaf accounts on the book's chart",
            )));
        };
        if !acct.is_leaf {
            return Ok(Err(refusal(
                format!(
                    "component `{}` account `{}` must be a leaf account",
                    comp.label, acct.code
                ),
                "select a leaf account for every allocation component",
            )));
        }
    }

    let bytes = canonical.encode()?;
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), idempotency_key);
    let evidence_policy = EvidencePolicy::embedded().map_err(|e| corrupt(e.to_string()))?;

    // Check idempotent retry before opening WriteTxn.
    if let Some(existing_row) = db.vertex_at(evid, head)? {
        let existing = crate::entry_storage::decode_at(db, &existing_row, head)?;
        if let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACQUISITION_ALLOCATION,
            canonical_bytes,
        }) = &existing.proposal.control
            && canonical_bytes == &bytes
        {
            return Ok(Ok(AcquisitionAllocationRecorded {
                control: AcquisitionAllocationControl {
                    spec: canonical,
                    entry: existing.entry_ref(evid),
                    recorded_at: existing_row.created_at,
                },
                already_recorded: true,
            }));
        }
        return Ok(Err(crate::outcome::key_conflict()));
    }

    let mut txn = db.begin(&cx.txn())?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(r) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, principal, idempotency_key, evid)?
    {
        txn.abort();
        return Ok(Err(r));
    }
    if txn.vertex(db, evid)?.is_some() {
        txn.abort();
        return Ok(Err(crate::outcome::key_conflict()));
    }

    // Resolve and authenticate the cited evidence document inside the WriteTxn.
    let Some(doc_row) = txn.vertex(db, document_vid(&canonical.evidence_oid))? else {
        txn.abort();
        return Ok(Err(refusal(
            format!(
                "acquisition allocation cites missing evidence document {}",
                crate::evidence::hex(&canonical.evidence_oid.0)
            ),
            "record the supporting acquisition document first with `fa document add`",
        )));
    };
    let doc = match crate::evidence::verify_row(&doc_row, &evidence_policy) {
        Ok(d) if d.book_id == book.book_id => d,
        Ok(_) => {
            txn.abort();
            return Ok(Err(refusal(
                "acquisition allocation evidence document belongs to another book",
                "cite a document retained in this book",
            )));
        }
        Err(err) => {
            txn.abort();
            return Err(corrupt(err));
        }
    };
    let evidence_refs = vec![EvidenceRef {
        document_oid: canonical.evidence_oid,
        doc_commit: doc.doc_commit,
        role: 2, // Support
    }];
    let cited_docs =
        match crate::evidence::resolve_documents(&txn, db, &evidence_policy, &evidence_refs)? {
            Ok(docs) => docs,
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        };
    for c in &cited_docs {
        let is_self_sourced = evidence_policy
            .grade_by_tag(c.grade)
            .is_some_and(|g| g.self_sourced);
        if is_self_sourced {
            let review = match crate::attestation::witness_review(&txn, db, book.book_id, &c.oid)? {
                Ok(r) => r,
                Err(r) => {
                    txn.abort();
                    return Ok(Err(r));
                }
            };
            match review {
                Some(r) if r.reviewer == c.uploader => {
                    txn.abort();
                    return Ok(Err(crate::attestation::self_review_refusal(
                        &c.oid, r.reviewer,
                    )));
                }
                Some(_) => {}
                None => {
                    txn.abort();
                    return Ok(Err(Refusal::new(
                        code::SELF_SOURCED,
                        exit::REFUSAL,
                        format!(
                            "acquisition allocation cites self-sourced document {} which has not been reviewed by a distinct principal",
                            crate::evidence::hex(&c.oid.0)
                        ),
                        "plan §9.3, §12.3 (acquisition allocation evidence must be human-uploaded/authoritative or independently reviewed)",
                        "record a Reviewed attestation over the document from a distinct principal with `approve`, or cite a HumanUpload document",
                    )));
                }
            }
        }
    }

    let mut proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_ACQUISITION_ALLOCATION,
        bytes,
        principal,
        canonical.acquisition_date,
        idempotency_key,
        description,
    );
    proposal.evidence = evidence_refs;
    if let Err(r) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(r));
    }
    let entry = proposal.seal(Vec::new(), None)?;
    let mut batch = WriteBatch::new(relation::EVIDENCED_BY);
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    batch.add_edge(
        crate::rows::edge_id(relation::EVIDENCED_BY, evid, doc_row.vid),
        evid,
        doc_row.vid,
        vec![],
    );
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    if let Err(error) = txn.write(db, batch) {
        txn.abort();
        return Err(error.into());
    }
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &cx.commit()).await {
        Ok(recorded_at) => Ok(Ok(AcquisitionAllocationRecorded {
            control: AcquisitionAllocationControl {
                spec: canonical,
                entry: entry.entry_ref(evid),
                recorded_at,
            },
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("acquisition allocation witness changed: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(crate::outcome::key_conflict())),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrip_and_balance_equation_controls() {
        let p = Id128([1; 16]);
        let s = Id128([2; 16]);
        let valid = AcquisitionAllocationSpec {
            parent_entity: p,
            subsidiary_entity: s,
            acquisition_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            unit_id: 1,
            ownership_bps: 10_000,
            consideration_mantissa: 1_655_800,
            historical_equity_mantissa: 808_800,
            goodwill_account_id: None,
            goodwill_mantissa: 0,
            components: vec![
                AcquisitionComponent {
                    entity_id: s,
                    account_id: 1600,
                    side: 0,
                    mantissa: 1_050_000,
                    label: "PP&E step-up".into(),
                },
                AcquisitionComponent {
                    entity_id: s,
                    account_id: 2400,
                    side: 1,
                    mantissa: 203_000,
                    label: "Deferred tax liability".into(),
                },
            ],
            evidence_oid: Oid([0x77; 32]),
        };
        let bytes = valid.encode().unwrap();
        assert_eq!(
            AcquisitionAllocationSpec::decode(&bytes).unwrap(),
            valid.canonicalized()
        );

        // 1-cent imbalance is refused.
        let mut unbalanced = valid.clone();
        unbalanced.consideration_mantissa += 1;
        assert!(unbalanced.validate().is_err());

        // Negative goodwill is refused.
        let mut neg_gw = valid.clone();
        neg_gw.goodwill_mantissa = -1;
        assert!(neg_gw.validate().is_err());

        // Zero evidence OID is refused.
        let mut no_ev = valid;
        no_ev.evidence_oid = Oid([0; 32]);
        assert!(no_ev.validate().is_err());
    }
}
