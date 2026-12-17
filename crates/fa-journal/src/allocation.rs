//! Evidence-bound native allocation posting (plan §6.3; fa-joq).
//!
//! A fixed, explicit amount is redistributed from one source account across
//! caller-ordered destination cells in one unit. Version 1 shares the source
//! dimensions across target accounts; version 2 binds each account and its
//! exact dimensions separately, permitting cost-center or project transfers.
//! The source side is explicit. Negative pro-rata corrections swap the target
//! side; zero shares remain in the basis but do not create zero-valued legs.
//! This is not a fold-derived balance sweep, FX valuation, settlement or Canon.
//!
//! The basis is an ordinary Workpaper document. Its exact canonical bytes,
//! law digest and basis digest also ride extension 5 of an entry at minor 1,
//! a tag the entry model registers (a writer never claims a minor it does not
//! know, fa-hoi5). Every leg inherits that binding through its containing
//! proposal. This module interprets the extension in full. Older kernels
//! still refuse the Allocation class.
//! The native posting pipeline checks the computed legs before staging and
//! resolves the exact driver citation in its ordinary evidence transaction.

use std::collections::BTreeMap;

use asupersync::fs::Vfs;
use fa_model::limits::{MAX_DIMENSIONS_PER_LEG, MAX_EXTENSION_BYTES};
use fa_model::symbols::label;
use fa_model::{
    ControlPayload, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128, LegPayload, Reader,
    Writer, domain_digest, period_vid,
};
use fa_money::allocation::{
    AllocationCatalog, AllocationOutcome, AllocationRequest, MAX_ALLOCATION_REQUEST_BYTES,
};
use fa_money::{Amount, Side, UnitId};
use fa_policy::{Capability, Reach};
use fgdb::{Database, WriteTxn};
use fgdb_types::context::QueryCx;
use fgdb_types::{CommitSeq, VId};

use crate::evidence::{doc_commit, document_oid};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};

pub use fa_model::entry::ALLOCATION_EXTENSION;
pub const ALLOCATION_SCHEMA_MINOR: u16 = fa_model::entry::EXTENSIONS_MINOR;
pub const ALLOCATION_DOCUMENT_KIND: u8 = 21; // Workpaper
pub const ALLOCATION_EVIDENCE_ROLE: u8 = 1; // Source
/// This posting format also has to fit the existing 64 KiB extension bound.
pub const MAX_POSTING_TARGETS: usize = 1024;
/// Bound selected posted contributions retained in the source witness.
pub const MAX_BALANCE_ALLOCATION_CONTRIBUTIONS: usize = 65_536;
pub(crate) const MAX_SOURCE_PERIOD_BYTES: usize = 256;
const BASIS_MAGIC: &[u8; 15] = b"FA-ALLOC-BASIS\0";
const RECORD_MAGIC: &[u8; 14] = b"FA-ALLOC-POST\0";

/// The source selector for a journal-derived allocation.
pub struct BalanceSourceSelector<'a> {
    pub account: VId,
    pub period: &'a str,
    pub unit: UnitId,
    pub dimensions: &'a [(u32, VId)],
}

/// Independently retained source expectation. The exact reviewed proposal
/// supplies the account, unit, dimensions, side and amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceSource {
    pub period: String,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceSourceObservation {
    pub digest: [u8; 32],
    pub debits: i128,
    pub credits: i128,
    pub contributions: usize,
}

struct SourceLeg {
    entry: VId,
    entry_digest: [u8; 32],
    ordinal: u16,
    recorded_at: CommitSeq,
    migration: Option<VId>,
    side: Side,
    mantissa: i128,
}

impl BalanceSourceObservation {
    pub fn net(&self) -> Result<i128, KernelError> {
        self.debits
            .checked_sub(self.credits)
            .ok_or_else(balance_overflow)
    }
}

fn balance_overflow() -> KernelError {
    KernelError::Corrupt("allocation source balance exceeds i128".into())
}

fn source_witness_error(error: fa_model::EncodeError) -> KernelError {
    KernelError::Corrupt(format!(
        "allocation source witness encoding failed: {error}"
    ))
}

/// Fold the posted source from the authoritative journal at a fixed prefix.
/// Drafts and standalone reviews use the same witness format. The historical
/// sequence of a migrated leg's contribution is its run's finalization.
pub fn observe_balance_source<V: Vfs + Clone>(
    db: &Database<V>,
    query: &QueryCx,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
    source: BalanceSourceSelector<'_>,
) -> Outcome<BalanceSourceObservation> {
    observe_balance_source_with_cap(
        db,
        query,
        book,
        capability,
        at,
        source,
        MAX_BALANCE_ALLOCATION_CONTRIBUTIONS,
    )
}

fn observe_balance_source_with_cap<V: Vfs + Clone>(
    db: &Database<V>,
    query: &QueryCx,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
    source: BalanceSourceSelector<'_>,
    max_contributions: usize,
) -> Outcome<BalanceSourceObservation> {
    query
        .checkpoint()
        .map_err(fgdb::WriteTxnError::Interrupted)?;
    query.with_restriction(|| {
        if let Err(denial) = fa_policy::admit_read(capability, capability.holder(), book.book_id)
            .and_then(|()| fa_policy::reach(capability, &Reach::whole_book(true), None))
        {
            return Ok(Err(crate::policy::refusal(&denial)));
        }
        if let Err(refusal) = crate::policy::current_at(db, book, capability)? {
            return Ok(Err(refusal));
        }
        if source.period.is_empty()
            || source.period.len() > MAX_SOURCE_PERIOD_BYTES
            || book.units.get(source.unit).is_none()
        {
            return Ok(Err(structure("invalid allocation source period or unit")));
        }
        if let Err(refusal) = validate_dimensions(source.dimensions) {
            return Ok(Err(refusal));
        }
        let Some(period) = db
            .vertex_at(period_vid(&book.calendar.id, source.period), at)?
            .filter(|row| row.labels.contains(&label::PERIOD))
        else {
            return Ok(Err(structure(
                "the allocation source period does not exist at this prefix",
            )));
        };
        crate::rows::PeriodRow::decode(&period)?;
        let Some(account) = db
            .vertex_at(source.account, at)?
            .filter(|row| row.labels.contains(&label::ACCOUNT))
        else {
            return Ok(Err(structure(
                "the allocation source account does not exist at this prefix",
            )));
        };
        if !crate::rows::AccountRow::decode(&account)?.is_leaf {
            return Ok(Err(structure(
                "the allocation source must be a leaf account",
            )));
        }

        let mut legs = Vec::new();
        let mut runs = BTreeMap::new();
        let mut activations = BTreeMap::new();
        let mut unselected_migrations: BTreeMap<VId, CommitSeq> = BTreeMap::new();
        let mut unselected_nonpositive = false;
        for row in crate::op_witness::vertices_at(db, at)? {
            query
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            if !row.labels.contains(&label::ENTRY) {
                continue;
            }
            let entry = crate::entry_storage::decode_at(db, &row, at)?;
            if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
                return Err(KernelError::Corrupt(
                    "allocation source entry has a foreign coordinate".into(),
                ));
            }
            if !crate::migration::visible_at(db, &entry, at, &mut runs)? {
                continue;
            }
            if let Some(ControlPayload::MigrationControl {
                run_ref,
                kind: crate::migration::kind::FINALIZE,
                ..
            }) = &entry.proposal.control
                && activations.insert(*run_ref, row.created_at).is_some()
            {
                return Err(KernelError::Corrupt(
                    "duplicate migration finalization".into(),
                ));
            }
            if entry.proposal.class == EntryClass::PENDING
                || !entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.account_ref == source.account && leg.amount.unit == source.unit)
            {
                continue;
            }
            let period = crate::policy::resolved_period(
                book,
                entry.proposal.effective_date,
                entry
                    .proposal
                    .effective_period
                    .as_ref()
                    .map(|p| p.code.as_str()),
            )
            .ok_or_else(|| {
                KernelError::Corrupt("allocation source entry has an invalid period".into())
            })?;
            if period != source.period {
                continue;
            }
            let migration = match &entry.proposal.origin {
                EntryOrigin::Migration { run_ref, .. } => Some(*run_ref),
                _ => None,
            };
            // The contribution bound limits retained witness data for the
            // selected dimension slice after filtering; unselected legs on
            // other dimensions still undergo structural/corruption checks.
            for (ordinal, leg) in entry.proposal.legs.iter().enumerate() {
                query
                    .checkpoint()
                    .map_err(fgdb::WriteTxnError::Interrupted)?;
                if leg.account_ref != source.account || leg.amount.unit != source.unit {
                    continue;
                }
                let ordinal = u16::try_from(ordinal).map_err(|_| {
                    KernelError::Corrupt("allocation source leg ordinal exceeds u16".into())
                })?;
                if leg.dimension_set != source.dimensions {
                    if let Some(run_ref) = migration {
                        unselected_migrations
                            .entry(run_ref)
                            .and_modify(|seen| *seen = (*seen).max(row.created_at))
                            .or_insert(row.created_at);
                    }
                    if leg.amount.mantissa <= 0 {
                        unselected_nonpositive = true;
                    }
                    continue;
                }
                if legs.len() == max_contributions {
                    return Ok(Err(Refusal::new(
                        code::STRUCTURE,
                        exit::USAGE,
                        format!(
                            "allocation: selected source exceeds the contribution bound ({max_contributions})"
                        ),
                        "plan §6.3, fa:balance-allocation-source:v1",
                        "select a smaller source period or narrower dimension set so selected contributions stay within MAX_BALANCE_ALLOCATION_CONTRIBUTIONS",
                    )));
                }
                legs.push(SourceLeg {
                    entry: row.vid,
                    entry_digest: entry.entry_digest,
                    ordinal,
                    recorded_at: row.created_at,
                    migration,
                    side: leg.side,
                    mantissa: leg.amount.mantissa,
                });
            }
        }
        for (run_ref, max_recorded_at) in unselected_migrations {
            query
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            if activations
                .get(&run_ref)
                .copied()
                .filter(|seq| *seq > max_recorded_at)
                .is_none()
            {
                return Err(KernelError::Corrupt(
                    "visible migration chunk lacks a later finalization".into(),
                ));
            }
        }
        if unselected_nonpositive {
            return Err(KernelError::Corrupt(
                "allocation source has a nonpositive leg".into(),
            ));
        }
        legs.sort_unstable_by_key(|leg| (leg.recorded_at, leg.entry, leg.ordinal));
        let mut witnesses = Writer::new();
        witnesses
            .fixed(&book.book_id.0)
            .u128(source.account.0)
            .str(source.period)
            .u32(source.unit.0)
            .list(source.dimensions, |w, (dimension, value)| {
                w.u32(*dimension).u128(value.0);
            });
        let (mut debits, mut credits) = (0_i128, 0_i128);
        let mut contributions = 0_usize;
        for leg in legs {
            query
                .checkpoint()
                .map_err(fgdb::WriteTxnError::Interrupted)?;
            let visible_at = match leg.migration {
                Some(run_ref) => activations
                    .get(&run_ref)
                    .copied()
                    .filter(|seq| *seq > leg.recorded_at)
                    .ok_or_else(|| {
                        KernelError::Corrupt(
                            "visible migration chunk lacks a later finalization".into(),
                        )
                    })?,
                None => leg.recorded_at,
            };
            if leg.mantissa <= 0 {
                return Err(KernelError::Corrupt(
                    "allocation source has a nonpositive leg".into(),
                ));
            }
            contributions += 1;
            let sum = match leg.side {
                Side::Debit => &mut debits,
                Side::Credit => &mut credits,
            };
            *sum = sum.checked_add(leg.mantissa).ok_or_else(balance_overflow)?;
            witnesses
                .u128(leg.entry.0)
                .fixed(&leg.entry_digest)
                .u16(leg.ordinal)
                .u64(leg.recorded_at.0)
                .u64(visible_at.0)
                .u8(side_tag(leg.side))
                .i128(leg.mantissa);
        }
        witnesses
            .u64(contributions as u64)
            .i128(debits)
            .i128(credits);
        let bytes = witnesses.finish().map_err(source_witness_error)?;
        Ok(Ok(BalanceSourceObservation {
            digest: domain_digest(b"fa:balance-allocation-source:v1", &[&bytes]),
            debits,
            credits,
            contributions,
        }))
    })
}

pub(crate) fn validate_balance_source<V: Vfs + Clone>(
    db: &Database<V>,
    query: &QueryCx,
    book: &BookContext,
    capability: &Capability,
    at: CommitSeq,
    proposal: &EntryPayload,
    source: &BalanceSource,
) -> Outcome<()> {
    let basis = match admit(proposal) {
        Ok(Some(basis)) => basis,
        Ok(None) => {
            return Err(KernelError::Corrupt(
                "balance source on a non-allocation draft member".into(),
            ));
        }
        Err(refusal) => return Ok(Err(refusal)),
    };
    let observed = match observe_balance_source(
        db,
        query,
        book,
        capability,
        at,
        BalanceSourceSelector {
            account: basis.source,
            period: &source.period,
            unit: basis.request.total.unit,
            dimensions: &basis.dimensions,
        },
    )? {
        Ok(observed) => observed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let reviewed_net = match basis.source_side {
        Side::Debit => basis
            .request
            .total
            .mantissa
            .checked_neg()
            .ok_or_else(balance_overflow)?,
        Side::Credit => basis.request.total.mantissa,
    };
    if observed.digest != source.digest || observed.net()? != reviewed_net {
        return Ok(Err(Refusal::new(
            code::PLAN_INVALIDATED,
            exit::CONFLICT,
            "the allocation source or reviewed instruction has changed",
            "plan §5.3 / §6.3 / §10.4 (exact source observations and reviewed proposal)",
            "prepare and review the allocation again, then stage it in a new draft",
        )));
    }
    Ok(Ok(()))
}

/// One exact destination cell. Its identity is stable across allocation
/// amounts and laws, but changes with either its account or its dimensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationTargetCell {
    pub account: VId,
    pub dimensions: Vec<(u32, VId)>,
}

impl AllocationTargetCell {
    /// The v2 arithmetic target identity, not an account or object-store VId.
    pub fn identity(&self) -> Result<u128, Refusal> {
        validate_dimensions(&self.dimensions)?;
        let mut w = Writer::new();
        w.u128(self.account.0)
            .list(&self.dimensions, |w, (dimension, value)| {
                w.u32(*dimension).u128(value.0);
            });
        let bytes = w.finish().map_err(structure)?;
        let digest = domain_digest(b"fa:allocation-target:v2", &[&bytes]);
        let mut identity = [0_u8; 16];
        identity.copy_from_slice(&digest[..16]);
        Ok(u128::from_le_bytes(identity))
    }
}

/// The source dimensions are explicit. An empty `target_cells` preserves the
/// v1 format: arithmetic target identities are account VIds and all targets
/// inherit the source dimensions. Otherwise each ordered request target binds
/// its corresponding exact cell by `AllocationTargetCell::identity` (v2).
/// No account, amount, side or driver is inferred from a current balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocationPosting {
    pub source: VId,
    pub source_side: Side,
    pub dimensions: Vec<(u32, VId)>,
    pub request: AllocationRequest,
    pub target_cells: Vec<AllocationTargetCell>,
}

impl AllocationPosting {
    fn version(&self) -> u16 {
        if self.target_cells.is_empty() { 1 } else { 2 }
    }

    fn basis_domain(&self) -> &'static [u8] {
        if self.target_cells.is_empty() {
            b"fa:allocation-basis:v1"
        } else {
            b"fa:allocation-basis:v2"
        }
    }

    fn validate_shape(&self) -> Result<(), Refusal> {
        self.request
            .validate_shape(&AllocationCatalog::embedded().map_err(structure)?)
            .map_err(structure)?;
        if self.request.total.mantissa <= 0 || self.request.targets.len() > MAX_POSTING_TARGETS {
            return Err(structure(
                "posting requires a positive explicit total and at most 1024 targets",
            ));
        }
        validate_dimensions(&self.dimensions)?;
        if self.target_cells.is_empty() {
            if self
                .request
                .targets
                .iter()
                .any(|target| target.id == self.source.0)
            {
                return Err(structure(
                    "an allocation target cannot be its source account",
                ));
            }
        } else {
            if self.target_cells.len() != self.request.targets.len() {
                return Err(structure(
                    "each allocation target requires exactly one destination cell",
                ));
            }
            for (target, cell) in self.request.targets.iter().zip(&self.target_cells) {
                if cell.account == self.source && cell.dimensions == self.dimensions {
                    return Err(structure(
                        "an allocation target cannot be its exact source cell",
                    ));
                }
                if target.id != cell.identity()? {
                    return Err(structure(
                        "allocation target identity does not bind its destination cell",
                    ));
                }
            }
            // Request validation requires distinct target identities. Equal
            // full cells have equal identities, so duplicate cells also refuse.
        }
        Ok(())
    }

    /// Resolve a caller-ordered target without interpreting its v2 identity as
    /// an account VId. Structural validation remains a separate admission.
    pub fn target_cell(&self, index: usize) -> Result<AllocationTargetCell, Refusal> {
        let target = self
            .request
            .targets
            .get(index)
            .ok_or_else(|| structure("allocation target index is out of bounds"))?;
        if self.target_cells.is_empty() {
            Ok(AllocationTargetCell {
                account: VId(target.id),
                dimensions: self.dimensions.clone(),
            })
        } else {
            self.target_cells
                .get(index)
                .cloned()
                .ok_or_else(|| structure("allocation target has no destination cell"))
        }
    }

    /// Exact driver-document bytes. The caller imports these as a Workpaper
    /// with its actual uploader/grade; this does not invent provenance or I/O.
    pub fn basis_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.validate_shape()?;
        let request = self.request.canonical_bytes().map_err(structure)?;
        let mut w = Writer::new();
        w.fixed(BASIS_MAGIC)
            .u16(self.version())
            .u128(self.source.0)
            .u8(side_tag(self.source_side))
            .list(&self.dimensions, |w, (dimension, value)| {
                w.u32(*dimension).u128(value.0);
            })
            .bytes(&request);
        if !self.target_cells.is_empty() {
            w.list(&self.target_cells, |w, cell| {
                w.u128(cell.account.0)
                    .list(&cell.dimensions, |w, (dimension, value)| {
                        w.u32(*dimension).u128(value.0);
                    });
            });
        }
        let bytes = w.finish().map_err(structure)?;
        // The record adds its magic/version, length, and two digests.
        if bytes
            .len()
            .checked_add(84)
            .is_none_or(|len| len > MAX_EXTENSION_BYTES)
        {
            return Err(structure(
                "allocation basis exceeds the entry extension bound",
            ));
        }
        Ok(bytes)
    }

    pub fn basis_digest(&self) -> Result<[u8; 32], Refusal> {
        Ok(domain_digest(self.basis_domain(), &[&self.basis_bytes()?]))
    }

    /// A registry identity, not a claim that a native object store holds it.
    /// Changing an executable law requires a new version and hence a new digest.
    pub fn law_digest(&self) -> [u8; 32] {
        let law = self.request.method.law();
        domain_digest(
            b"fa:allocation-law:v1",
            &[&law.id().to_le_bytes(), &law.version().to_le_bytes()],
        )
    }

    pub fn driver_evidence(&self, book: Id128) -> Result<EvidenceRef, Refusal> {
        let commitment = doc_commit(ALLOCATION_DOCUMENT_KIND, &self.basis_bytes()?);
        Ok(EvidenceRef {
            document_oid: document_oid(book, &commitment),
            doc_commit: commitment,
            role: ALLOCATION_EVIDENCE_ROLE,
        })
    }

    /// Decode the exact bounded v1 or v2 driver. Parsing establishes internal
    /// consistency, not provenance, account legality or posting permission.
    pub fn decode_basis(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_EXTENSION_BYTES {
            return Err(structure("allocation basis exceeds its byte bound"));
        }
        let mut r = Reader::new(bytes);
        if r.fixed::<15>("allocation.basis.magic").map_err(structure)? != *BASIS_MAGIC {
            return Err(structure("unsupported allocation basis format"));
        }
        let version = r.u16("allocation.basis.version").map_err(structure)?;
        if !matches!(version, 1 | 2) {
            return Err(structure("unsupported allocation basis format"));
        }
        let source = VId(r.u128("allocation.source").map_err(structure)?);
        let source_side = match r.u8("allocation.source_side").map_err(structure)? {
            0 => Side::Debit,
            1 => Side::Credit,
            _ => return Err(structure("unknown allocation source side")),
        };
        let dimensions = r
            .list(MAX_DIMENSIONS_PER_LEG, "allocation.dimensions", |r| {
                Ok((
                    r.u32("allocation.dimension")?,
                    VId(r.u128("allocation.dimension_value")?),
                ))
            })
            .map_err(structure)?;
        let request = AllocationRequest::decode(
            r.bytes(MAX_ALLOCATION_REQUEST_BYTES, "allocation.request")
                .map_err(structure)?,
        )
        .map_err(structure)?;
        let target_cells = if version == 2 {
            r.list(MAX_POSTING_TARGETS, "allocation.target_cells", |r| {
                let account = VId(r.u128("allocation.target_cell.account")?);
                let dimensions = r.list(
                    MAX_DIMENSIONS_PER_LEG,
                    "allocation.target_cell.dimensions",
                    |r| {
                        Ok((
                            r.u32("allocation.target_cell.dimension")?,
                            VId(r.u128("allocation.target_cell.dimension_value")?),
                        ))
                    },
                )?;
                Ok(AllocationTargetCell {
                    account,
                    dimensions,
                })
            })
            .map_err(structure)?
        } else {
            Vec::new()
        };
        r.finish().map_err(structure)?;
        let basis = Self {
            source,
            source_side,
            dimensions,
            request,
            target_cells,
        };
        if basis.basis_bytes()?.as_slice() != bytes {
            return Err(structure("allocation basis is not canonical"));
        }
        Ok(basis)
    }

    fn record_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let basis = self.basis_bytes()?;
        let mut w = Writer::new();
        w.fixed(RECORD_MAGIC)
            .u16(self.version())
            .bytes(&basis)
            .fixed(&self.law_digest())
            .fixed(&domain_digest(self.basis_domain(), &[&basis]));
        let bytes = w.finish().map_err(structure)?;
        if bytes.len() > MAX_EXTENSION_BYTES {
            return Err(structure(
                "allocation record exceeds the entry extension bound",
            ));
        }
        Ok(bytes)
    }

    fn decode_record(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_EXTENSION_BYTES {
            return Err(structure(
                "allocation record exceeds the entry extension bound",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.fixed::<14>("allocation.record.magic")
            .map_err(structure)?
            != *RECORD_MAGIC
        {
            return Err(structure("unsupported allocation record format"));
        }
        let version = r.u16("allocation.record.version").map_err(structure)?;
        if !matches!(version, 1 | 2) {
            return Err(structure("unsupported allocation record format"));
        }
        let basis = Self::decode_basis(
            r.bytes(MAX_EXTENSION_BYTES, "allocation.basis")
                .map_err(structure)?,
        )?;
        let law_digest = r.fixed::<32>("allocation.law_digest").map_err(structure)?;
        let basis_digest = r
            .fixed::<32>("allocation.basis_digest")
            .map_err(structure)?;
        r.finish().map_err(structure)?;
        if version != basis.version()
            || law_digest != basis.law_digest()
            || basis_digest != basis.basis_digest()?
        {
            return Err(structure(
                "allocation law or basis digest does not recompute",
            ));
        }
        Ok(basis)
    }

    fn legs(&self, outcome: &AllocationOutcome) -> Result<Vec<LegPayload>, Refusal> {
        if outcome.request() != &self.request {
            return Err(structure(
                "the allocation outcome belongs to a different request",
            ));
        }
        let mut legs = Vec::new();
        legs.try_reserve_exact(self.request.targets.len() + 1)
            .map_err(structure)?;
        let mut source = LegPayload::simple(self.source_side, self.source, self.request.total);
        source.dimension_set = self.dimensions.clone();
        legs.push(source);
        for (index, share) in outcome.shares().iter().enumerate() {
            if share.mantissa == 0 {
                continue;
            }
            let magnitude = i128::try_from(share.mantissa.unsigned_abs()).map_err(structure)?;
            let side = if share.mantissa < 0 {
                self.source_side
            } else {
                opposite(self.source_side)
            };
            let cell = self.target_cell(index)?;
            let mut leg =
                LegPayload::simple(side, cell.account, Amount::new(share.unit, magnitude));
            leg.dimension_set = cell.dimensions;
            legs.push(leg);
        }
        Ok(legs)
    }

    /// Fill an explicitly Allocation-class, empty-leg proposal. Coordinates,
    /// principal, evidence, sealed description, and other caller metadata are
    /// preserved. Existing effects are refused rather than silently replaced.
    /// The caller must already cite the exact imported driver Workpaper.
    pub fn proposal(&self, mut template: EntryPayload) -> Result<EntryPayload, Refusal> {
        if template.class != EntryClass::ALLOCATION
            || !matches!(&template.origin, EntryOrigin::Intent { .. })
            || template.schema_minor > ALLOCATION_SCHEMA_MINOR
            || !template.legs.is_empty()
            || !template.unit_totals.is_empty()
            || !template.extensions.is_empty()
            || template.control.is_some()
            || template.base_totals.is_some()
            || template.pending.is_some()
            || !template.supersession.is_empty()
        {
            return Err(structure(
                "use an Allocation Intent template with no existing legs, totals, extensions or lifecycle effects",
            ));
        }
        self.validate_shape()?;
        self.check_driver(&template)?;
        let outcome = self.request.execute().map_err(structure)?;
        template.legs = self.legs(&outcome)?;
        template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(structure)?;
        template.schema_minor = ALLOCATION_SCHEMA_MINOR;
        template.extensions = vec![(ALLOCATION_EXTENSION, self.record_bytes()?)];
        template.validate().map_err(structure)?;
        Ok(template)
    }

    fn check_driver(&self, proposal: &EntryPayload) -> Result<(), Refusal> {
        let expected = self.driver_evidence(proposal.book_id)?;
        if !proposal.evidence.contains(&expected) {
            return Err(Refusal::new(
                code::EVIDENCE_COMMIT,
                exit::REFUSAL,
                "allocation does not cite the exact canonical driver Workpaper as Source evidence",
                "plan §6.3, FA-INV-05 (allocation driver commitment)",
                "import AllocationPosting::basis_bytes as a Workpaper, cite driver_evidence(book_id), and build a fresh proposal",
            ));
        }
        Ok(())
    }
}

/// Enforce this extension on every public posting path, not just the typed
/// constructor. An unknown/corrupted body cannot be made valid by repairing
/// its outer entry digest or balancing its totals. This does no storage reads.
pub(crate) fn admit(proposal: &EntryPayload) -> Result<Option<AllocationPosting>, Refusal> {
    let record = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == ALLOCATION_EXTENSION);
    if proposal.class != EntryClass::ALLOCATION {
        return if record.is_some() {
            Err(structure(
                "allocation provenance belongs only on Allocation entries",
            ))
        } else {
            Ok(None)
        };
    }
    let Some((_, bytes)) = record else {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            "an Allocation without its registered computation basis is not admitted",
            "plan §6.3 (recompute the registered law and driver basis)",
            "construct the proposal with AllocationPosting::proposal; raw balanced legs are insufficient",
        ));
    };
    if proposal.schema_minor != ALLOCATION_SCHEMA_MINOR || proposal.extensions.len() != 1 {
        return Err(structure(
            "allocation requires exactly its minor-1 computation extension",
        ));
    }
    let basis = AllocationPosting::decode_record(bytes)?;
    basis.check_driver(proposal)?;
    let outcome = basis.request.execute().map_err(structure)?;
    if proposal.legs != basis.legs(&outcome)? {
        return Err(structure(
            "allocation legs do not exactly reproduce the registered law and basis",
        ));
    }
    Ok(Some(basis))
}

/// Every declared destination, including one receiving zero, must satisfy the
/// ordinary account, subledger and dimension laws. Scope is checked before
/// reading any declared target, so a zero share cannot bypass authorization.
pub(crate) fn admit_target_scope(
    book: &BookContext,
    basis: &AllocationPosting,
    proposal: &EntryPayload,
    capability: &fa_policy::Capability,
    scope: Option<&fa_policy::AccountScope>,
    branch: Id128,
) -> Result<EntryPayload, Refusal> {
    let mut declared = proposal.clone();
    declared.legs.clear();
    for index in 0..basis.request.targets.len() {
        let cell = basis.target_cell(index)?;
        // A positive placeholder invokes per-leg legality only; it is never
        // balanced, published, checked against limits or treated as an effect.
        let mut leg = LegPayload::simple(
            opposite(basis.source_side),
            cell.account,
            Amount::new(basis.request.total.unit, 1),
        );
        leg.dimension_set = cell.dimensions;
        declared.legs.push(leg);
    }
    crate::policy::payload_reach_in_branch(capability, book, &declared, scope, branch)
        .map_err(|denial| crate::policy::refusal(&denial))?;
    Ok(declared)
}

/// Check account and dimension legality for every admitted destination.
#[allow(clippy::too_many_arguments)]
pub(crate) fn witness_targets<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    basis: &AllocationPosting,
    proposal: &EntryPayload,
    capability: &fa_policy::Capability,
    scope: Option<&fa_policy::AccountScope>,
    branch: Id128,
) -> Outcome<()> {
    let declared = match admit_target_scope(book, basis, proposal, capability, scope, branch) {
        Ok(declared) => declared,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let spec = crate::genesis::read_book_spec(db)?
        .ok_or_else(|| KernelError::Corrupt("no book spec on the root".into()))?;
    match crate::entity::leg_entities(&spec, &declared.legs) {
        Ok(_) => {}
        Err(crate::entity::LegEntityError::Refused(refusal)) => return Ok(Err(refusal)),
        Err(crate::entity::LegEntityError::OtherDimension) => {
            return Ok(Err(structure(
                "allocation target names an unregistered dimension",
            )));
        }
    }
    match crate::post::admit_accounts(
        db,
        book,
        proposal.class,
        proposal.effective_date,
        &declared.legs,
        |vid| Ok(txn.vertex(db, vid)?),
    )? {
        Ok(_) => Ok(Ok(())),
        Err(refusal) => Ok(Err(refusal)),
    }
}

fn validate_dimensions(dimensions: &[(u32, VId)]) -> Result<(), Refusal> {
    if dimensions.len() > MAX_DIMENSIONS_PER_LEG
        || dimensions.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(structure(
            "dimensions must be distinct and ordered by dimension id",
        ));
    }
    Ok(())
}

fn side_tag(side: Side) -> u8 {
    match side {
        Side::Debit => 0,
        Side::Credit => 1,
    }
}
fn opposite(side: Side) -> Side {
    match side {
        Side::Debit => Side::Credit,
        Side::Credit => Side::Debit,
    }
}
fn structure(error: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!("allocation: {error}"),
        "plan §6.3, fa:allocation-posting:v1/v2",
        "correct the explicit source, native total, ordered targets, dimensions and registered law; rebuild the driver and proposal",
    )
}

#[cfg(test)]
mod cell_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
#[test]
fn source_witness_encoding_failure_is_corruption_not_a_refusal() {
    let error = source_witness_error(fa_model::EncodeError::LengthOverflow);
    match error {
        KernelError::Corrupt(message) => assert_eq!(
            message,
            "allocation source witness encoding failed: a length does not fit the u32 prefix"
        ),
        other => panic!("unexpected source witness error: {other:?}"),
    }
}
