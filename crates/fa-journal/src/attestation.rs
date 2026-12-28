//! Attestations (plan §9.2–§9.4, Appendix A `Attestation`): a principal's
//! statement about objects, journaled, immutable, content-addressed.
//!
//! Two claims are implemented, the two the evidence law reads:
//! - **`Reviewed { against }`** (§9.3): a reviewer attests a document. A
//!   self-sourced document (`AgentUpload`, `Generated`) counts toward an
//!   entry's evidence minimum only once a principal other than the one who
//!   uploaded it has recorded this attestation over it. The reviewer must
//!   hold `approve` (an approver's attestation: no Agent or System profile
//!   can hold it) and must not be the uploader (SoD by identity).
//! - **`ManualAssertion { reason_code, statement }`** (§9.2): the preparer
//!   asserts that no document exists, with a reason from
//!   `reason_codes.toml` and a sealed statement of the particulars. It
//!   satisfies the minimum, in place of a document, only for the classes
//!   whose `evidence_policy.toml` row says `manual_assertion = true`.
//!
//! - **`ClosingBalance`** (§9.4, tag 12, fa-doxv): a balance assertion — an
//!   account's balance at the end of a day, over every posting effective on
//!   or before it, bound to the fold digest at the sequence it was evaluated
//!   at, with the evidence it rests on (a bank statement) in `evidence_refs`.
//!   Its subject is the cell (a digest of the cell key, not a vertex). The
//!   attester holds `reconcile`; the analytics layer (fa-registers) refolds
//!   the claim before it is committed, and re-verifies a stored one by refold
//!   wherever it is relied on.
//! - **`RegisterEquals`** (§9.4, tag 4, fa-g21 part 2): the same for one
//!   period's movement — the net of that period's own postings, which is the
//!   balance only where nothing was posted before the period.
//!
//! - **`Reconciled`** (§5.7 / §9.4): a statement close, evaluated natively
//!   from cumulative posted cash and active immutable bank matches. Tag 3
//!   retains the exact-balance profile; tag 11 additionally binds explicitly
//!   selected outstanding cash legs and their source-derived signed amounts.
//!   Its publication and historical verification live in [`crate::bank`].
//!
//! - **`Confirmed { by_party, balance, as_of }`** (§11.12, AS 2310): the
//!   auditor states what a party confirmed, over the confirmation response
//!   (a `Confirmation` document); the attester holds `produce`. Whether it
//!   is audit-grade is an engagement's judgment: its firm principal received
//!   the document ([`confirmation_received_by`]).
//! - **`Represented { claims, as_of }`** (§11.12, AS 2805, tag 9):
//!   management's representations over the letter (a `Representation`
//!   document), each claim sealed; the attester holds `approve`.
//!
//! The other Appendix A claims (`Prepared`, `Examined`, `Custom`) keep
//! their tags (1, 6, 7) and are not representable in this build: no
//! constructor exists, and a stored payload carrying one does not decode.
//!
//! **Identities are derived, so the kernel reads them as point witnesses.**
//! A ManualAssertion's subject is the entry's `proposal_digest`; the
//! proposal cannot cite an attestation over its own digest, so instead
//! `vid = H("fa:vid:attestation-manual:v1" ‖ book ‖ proposal_digest)` (one
//! per proposal; only the preparer can record it). A Reviewed attestation is
//! `vid = H("fa:vid:attestation-review:v1" ‖ book ‖ document_oid)` (one per
//! document). Inside the posting transaction the kernel point-reads both
//! exactly as it reads a cited document, so an attestation counts iff it
//! was recorded before the post's snapshot, and stages `ATTESTS`
//! ManualAssertion → Entry beside the entry. A Reviewed attestation's
//! `ATTESTS` edge to its document is written when it is recorded.
//!
//! **Signatures (plan §14.5, bead fa-kae).** The stored payload carries,
//! after `signed_digest` and outside it exactly where Appendix A's
//! `signature` goes, the capability binding the kernel admitted it under:
//! the scheme, the profile and the capability's commitment. Scheme 0 is
//! that binding alone. A principal that registered a signing key
//! ([`crate::principal_key`]) attests only under scheme 1: the binding, then
//! the key generation, its `key_id` and its Ed25519 signature of
//! [`fa_policy::principal_key::attestation_message`] of `signed_digest`.
//! The kernel reads the principal's key chain inside the attestation's
//! transaction, so a concurrent rotation conflicts. A principal without a
//! key attests under scheme 0, as before.
//!
//! Interim postures, stated rather than hidden:
//! - **One subject, no `evidence_refs`.** `subject_refs` is written as a
//!   list (of exactly one in this subset) and `evidence_refs` as an empty
//!   list, so the v1 bytes already carry Appendix A's field set; a decoder
//!   refuses any other shape until a claim needs it.
//! - **The Human-profile check is a named hook** ([`human_reviewer`]): this
//!   build checks the reviewer's capability (it holds `approve`) and the
//!   identity inequality; principals carry no registered profile until
//!   fa-llx ships them.

use fa_model::symbols::{label, property, relation};
use fa_model::{
    DecodeError, EntryPayload, Erasable, Id128, Oid, Reader, SealKey, Writer, domain_digest,
};
use fa_money::{Amount, UnitId};
use fa_policy::principal_key::SCHEME_ED25519;
use fa_policy::{Capability, Op, PrincipalSignature, PrincipalSigner, Profile};
use fa_registry::evidence_policy::{EvidencePolicy, Requirement};
use fa_registry::reason_codes::ReasonCodes;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteTxn};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::evidence::{document_vid, drift, hex, verify_row};
use crate::genesis::BookContext;
use crate::import::BankImportManifest;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{edge_id, prop, scalar_bytes, scalar_text};

/// Domain of `signed_digest` (Appendix A).
pub const ATTESTATION_DOMAIN: &[u8] = b"fa:attestation:v1";
const ATTESTATION_VERSION: u16 = 1;
/// The authentication trailer's scheme: the admitting capability's binding.
const SCHEME_CAPABILITY: u8 = 0;
/// The binding and the attesting principal's Ed25519 signature.
const SCHEME_CAPABILITY_SIGNED: u8 = 1;
/// The trailer after `signed_digest`: scheme, profile, commitment.
const BINDING_TRAILER: usize = 1 + 1 + 32;
/// Scheme 1's addition: generation, key id, signature.
const SIGNATURE_TRAILER: usize = 4 + 32 + 64;
/// The `reason_codes.toml` scope a ManualAssertion's reason belongs to.
pub const MANUAL_ASSERTION_SCOPE: &str = "manual_assertion";

/// `AttestationClaim` tags, in Appendix A's order; 8 is §9.2's
/// ManualAssertion, 9 §11.12's Represented, and 10 §13.2's ExhibitMarked.
/// [`claim::REVIEWED`], [`claim::RECONCILED`], [`claim::REGISTER_EQUALS`],
/// [`claim::CONFIRMED`], [`claim::MANUAL_ASSERTION`], [`claim::REPRESENTED`],
/// [`claim::EXHIBIT_MARKED`], [`claim::RECONCILED_OUTSTANDING`],
/// [`claim::CLOSING_BALANCE`] and [`claim::RECONCILED_SELECTED`] are
/// implemented.
pub mod claim {
    pub const PREPARED: u8 = 1;
    pub const REVIEWED: u8 = 2;
    pub const RECONCILED: u8 = 3;
    pub const REGISTER_EQUALS: u8 = 4;
    pub const CONFIRMED: u8 = 5;
    pub const EXAMINED: u8 = 6;
    pub const CUSTOM: u8 = 7;
    pub const MANUAL_ASSERTION: u8 = 8;
    pub const REPRESENTED: u8 = 9;
    pub const EXHIBIT_MARKED: u8 = 10;
    /// The additive, explicitly selected outstanding-items statement close.
    /// Empty selections retain the original `RECONCILED` bytes and digest.
    pub const RECONCILED_OUTSTANDING: u8 = 11;
    /// An account's balance at a day. `REGISTER_EQUALS` states one period's
    /// movement; its bytes and meaning are unchanged.
    pub const CLOSING_BALANCE: u8 = 12;
    /// A statement close where a person selected at least one of the matches.
    /// It says how many. A close without one keeps its bytes under
    /// `RECONCILED` or `RECONCILED_OUTSTANDING`.
    pub const RECONCILED_SELECTED: u8 = 13;

    /// Whether a claim with this tag closes a bank statement.
    #[must_use]
    pub const fn closes_statement(tag: u8) -> bool {
        matches!(
            tag,
            RECONCILED | RECONCILED_OUTSTANDING | RECONCILED_SELECTED
        )
    }
}

/// The claims one management representation may carry.
pub const MAX_REPRESENTATION_CLAIMS: usize = 64;
/// An exhibit label's bound, in bytes (Appendix A `ExhibitMark`).
pub const MAX_EXHIBIT_LABEL_BYTES: usize = 64;

pub(crate) fn valid_exhibit_claim(matter: &str, label: &str) -> bool {
    !matter.is_empty()
        && matter.len() <= crate::production::MAX_MATTER_BYTES
        && matter.trim() == matter
        && !matter.chars().any(char::is_control)
        && !label.is_empty()
        && label.len() <= MAX_EXHIBIT_LABEL_BYTES
        && label.trim() == label
        && label.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Subject tags of `subject_refs`.
const SUBJECT_DOCUMENT: u8 = 1;
const SUBJECT_PROPOSAL: u8 = 2;
const SUBJECT_CELL: u8 = 3;

/// Cumulative cash closing against one retained statement. Unlike a
/// `RegisterEquals` period movement, this claim binds all posted cash effective
/// through `manifest.statement_date`, and every active confirmation used to
/// account for the statement's lines. Any outstanding adjustment binds exact
/// native cash-leg references. Values are derived by the native bank recorder,
/// never accepted as caller-entered monetary truth.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledClaim {
    pub manifest_oid: Oid,
    pub manifest: BankImportManifest,
    /// Complete retained interpretations, newest predecessor first. Their
    /// publication coordinates are bound by the preceding manifest's link.
    pub predecessors: Vec<BankImportManifest>,
    pub import_run: VId,
    pub import_receipt_hash: [u8; 32],
    pub import_recorded_at: CommitSeq,
    pub evaluated_known_at: CommitSeq,
    pub cash_balance: i128,
    pub cash_fold_digest: [u8; 32],
    /// Sorted strictly by immutable native identity and digest.
    pub matches: Vec<crate::bank::BankDecisionRef>,
    /// Explicit native cash legs excluded from the statement balance, sorted
    /// strictly by `(entry VID, leg ordinal)`. Amounts are derived from their
    /// immutable sources at `evaluated_known_at`, in debit sign.
    pub outstanding: Vec<crate::bank::BankOutstandingItem>,
    /// How many of `matches` a person selected.
    pub selected: SelectedMatchCounts,
}

/// The matches of a statement close that rest on a person's selection instead
/// of the matcher's exact law.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectedMatchCounts {
    pub selected: u32,
    /// Those of them that one person both proposed and confirmed, under the
    /// book's setting for that.
    pub self_confirmed: u32,
}

impl ReconciledClaim {
    /// Exact signed sum of the selected, original-prefix cash contributions.
    #[must_use]
    pub fn outstanding_amount(&self) -> Option<i128> {
        self.outstanding
            .iter()
            .try_fold(0_i128, |sum, item| sum.checked_add(item.signed_amount))
    }

    /// Book cash with only the explicitly selected outstanding legs removed.
    #[must_use]
    pub fn adjusted_cash_balance(&self) -> Option<i128> {
        self.cash_balance.checked_sub(self.outstanding_amount()?)
    }

    fn tag(&self) -> u8 {
        if self.selected.selected > 0 {
            claim::RECONCILED_SELECTED
        } else if self.outstanding.is_empty() {
            claim::RECONCILED
        } else {
            claim::RECONCILED_OUTSTANDING
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), KernelError> {
        let predecessor_bytes = self
            .predecessors
            .iter()
            .map(BankImportManifest::canonical_bytes)
            .collect::<Result<Vec<_>, _>>()?;
        w.fixed(&self.manifest_oid.0)
            .bytes(&self.manifest.canonical_bytes()?)
            .list(&predecessor_bytes, |w, bytes| {
                w.bytes(bytes);
            })
            .u128(self.import_run.0)
            .fixed(&self.import_receipt_hash)
            .u64(self.import_recorded_at.0)
            .u64(self.evaluated_known_at.0)
            .i128(self.cash_balance)
            .fixed(&self.cash_fold_digest)
            .list(&self.matches, |w, reference| {
                w.u128(reference.vid.0).fixed(&reference.digest);
            });
        let tag = self.tag();
        if tag != claim::RECONCILED {
            w.list(&self.outstanding, |w, item| {
                w.u128(item.entry_ref.vid.0)
                    .fixed(&item.entry_ref.entry_digest)
                    .u16(item.leg_ordinal)
                    .i128(item.signed_amount);
            });
        }
        if tag == claim::RECONCILED_SELECTED {
            w.u32(self.selected.selected)
                .u32(self.selected.self_confirmed);
        }
        Ok(())
    }

    /// The body of a claim whose tag satisfies [`claim::closes_statement`].
    fn decode(r: &mut Reader<'_>, tag: u8) -> Result<Self, DecodeError> {
        let claim = Self {
            manifest_oid: Oid(r.fixed("reconciled.manifest_oid")?),
            manifest: BankImportManifest::decode(
                r.bytes(fa_model::limits::MAX_ENTRY_BYTES, "reconciled.manifest")?,
            )?,
            predecessors: r.list(
                fa_model::limits::MAX_BANK_PREDECESSOR_DEPTH,
                "reconciled.predecessors",
                |r| {
                    BankImportManifest::decode(
                        r.bytes(fa_model::limits::MAX_ENTRY_BYTES, "reconciled.predecessor")?,
                    )
                },
            )?,
            import_run: VId(r.u128("reconciled.import_run")?),
            import_receipt_hash: r.fixed("reconciled.import_receipt_hash")?,
            import_recorded_at: CommitSeq(r.u64("reconciled.import_recorded_at")?),
            evaluated_known_at: CommitSeq(r.u64("reconciled.evaluated_known_at")?),
            cash_balance: r.i128("reconciled.cash_balance")?,
            cash_fold_digest: r.fixed("reconciled.cash_fold_digest")?,
            matches: r.list(
                fa_model::limits::MAX_IMPORT_DOCUMENTS - 2,
                "reconciled.matches",
                |r| {
                    Ok(crate::bank::BankDecisionRef {
                        vid: VId(r.u128("reconciled.match.vid")?),
                        digest: r.fixed("reconciled.match.digest")?,
                    })
                },
            )?,
            outstanding: if tag == claim::RECONCILED {
                Vec::new()
            } else {
                r.list(
                    fa_model::limits::MAX_BANK_OUTSTANDING_ITEMS,
                    "reconciled.outstanding",
                    |r| {
                        Ok(crate::bank::BankOutstandingItem {
                            entry_ref: fa_model::EntryRef {
                                vid: VId(r.u128("reconciled.outstanding.entry_vid")?),
                                entry_digest: r.fixed("reconciled.outstanding.entry_digest")?,
                            },
                            leg_ordinal: r.u16("reconciled.outstanding.leg_ordinal")?,
                            signed_amount: r.i128("reconciled.outstanding.signed_amount")?,
                        })
                    },
                )?
            },
            selected: if tag == claim::RECONCILED_SELECTED {
                SelectedMatchCounts {
                    selected: r.u32("reconciled.selected")?,
                    self_confirmed: r.u32("reconciled.self_confirmed")?,
                }
            } else {
                SelectedMatchCounts::default()
            },
        };
        if claim.import_recorded_at.0 == 0
            || claim.import_recorded_at > claim.evaluated_known_at
            || claim.adjusted_cash_balance() != Some(claim.manifest.closing_balance)
            || claim.matches.len() != claim.manifest.line_oids.len()
            || !claim.matches.windows(2).all(|pair| pair[0] < pair[1])
            // One claim has one encoding: the tag it was read under is its own.
            || claim.tag() != tag
            || claim.selected.self_confirmed > claim.selected.selected
            || claim.selected.selected as usize > claim.matches.len()
            || claim
                .outstanding
                .iter()
                .any(|item| item.signed_amount == 0 || item.signed_amount == i128::MIN)
            || !claim.outstanding.windows(2).all(|pair| {
                (pair[0].entry_ref.vid, pair[0].leg_ordinal)
                    < (pair[1].entry_ref.vid, pair[1].leg_ordinal)
            })
        {
            return Err(r.invalid("reconciled.exact_close"));
        }
        Ok(claim)
    }
}

/// A `RegisterEquals` claim's bytes (GrayPike's field table, fa-bvx 3221):
/// the per-entity cell, its posted net in debit sign (the unit is the
/// cell's), the last day of the cell's period, the sequence it was
/// evaluated at, and the fold digest it is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterEqualsClaim {
    pub account: VId,
    pub unit_id: u32,
    /// The period's code (at most `max_period_ref_bytes`).
    pub period: String,
    /// The legal entity's code (at most `max_period_ref_bytes`); `None` in
    /// a book that declares none.
    pub entity: Option<String>,
    pub mantissa: i128,
    pub as_of_effective: DateDay,
    pub evaluated_known_at: CommitSeq,
    pub fold_digest: [u8; 32],
}

impl RegisterEqualsClaim {
    /// `H("fa:register-cell:v1" ‖ account ‖ unit ‖ period ‖ entity)`: the
    /// claim's subject.
    #[must_use]
    pub fn cell_digest(&self) -> [u8; 32] {
        domain_digest(
            b"fa:register-cell:v1",
            &[
                &self.account.0.to_le_bytes(),
                &self.unit_id.to_le_bytes(),
                self.period.as_bytes(),
                &entity_bytes(self.entity.as_deref()),
            ],
        )
    }

    /// The period and entity codes are 1..=`max_period_ref_bytes` bytes.
    #[must_use]
    pub fn within_bounds(&self) -> bool {
        let ok = |s: &str| !s.is_empty() && s.len() <= fa_model::limits::MAX_PERIOD_REF_BYTES;
        ok(&self.period) && self.entity.as_deref().is_none_or(ok)
    }

    fn encode(&self, w: &mut Writer) {
        w.u128(self.account.0).u32(self.unit_id).str(&self.period);
        match &self.entity {
            None => {
                w.u8(0);
            }
            Some(e) => {
                w.u8(1).str(e);
            }
        }
        w.i128(self.mantissa)
            .i32(self.as_of_effective.0)
            .u64(self.evaluated_known_at.0)
            .fixed(&self.fold_digest);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let max = fa_model::limits::MAX_PERIOD_REF_BYTES;
        let account = VId(r.u128("register_equals.account")?);
        let unit_id = r.u32("register_equals.unit_id")?;
        let period = r.str(max, "register_equals.period")?.to_string();
        let entity = match r.u8("register_equals.entity")? {
            0 => None,
            1 => Some(r.str(max, "register_equals.entity")?.to_string()),
            t => return Err(r.bad_tag("register_equals.entity", t)),
        };
        let claim = Self {
            account,
            unit_id,
            period,
            entity,
            mantissa: r.i128("register_equals.mantissa")?,
            as_of_effective: DateDay(r.i32("register_equals.as_of_effective")?),
            evaluated_known_at: CommitSeq(r.u64("register_equals.evaluated_known_at")?),
            fold_digest: r.fixed("register_equals.fold_digest")?,
        };
        if !claim.within_bounds() {
            return Err(r.invalid("register_equals.bounds"));
        }
        Ok(claim)
    }
}

/// A `ClosingBalance` claim (fa-doxv): the balance of one account, in one
/// unit, for one legal entity, at the end of a day: debits minus credits of
/// every posting effective on or before it, whichever period it fell in.
/// `fa tb --period` shows the same net for the period's last day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosingBalanceClaim {
    pub account: VId,
    /// The legal entity's code (at most `max_period_ref_bytes`); `None` in a
    /// book that declares none.
    pub entity: Option<String>,
    pub balance: Amount,
    pub as_of_effective: DateDay,
    pub evaluated_known_at: CommitSeq,
    /// Digest of the whole stock fold the balance was read from.
    pub fold_digest: [u8; 32],
}

impl ClosingBalanceClaim {
    /// `H("fa:closing-balance-cell:v1" ‖ account ‖ unit ‖ entity ‖ day)`: the
    /// claim's subject.
    #[must_use]
    pub fn cell_digest(&self) -> [u8; 32] {
        domain_digest(
            b"fa:closing-balance-cell:v1",
            &[
                &self.account.0.to_le_bytes(),
                &self.balance.unit.0.to_le_bytes(),
                &entity_bytes(self.entity.as_deref()),
                &self.as_of_effective.0.to_le_bytes(),
            ],
        )
    }

    /// The entity's code is 1..=`max_period_ref_bytes` bytes.
    #[must_use]
    pub fn within_bounds(&self) -> bool {
        self.entity
            .as_deref()
            .is_none_or(|e| !e.is_empty() && e.len() <= fa_model::limits::MAX_PERIOD_REF_BYTES)
    }

    /// `u128 account ‖ u32 unit ‖ u8 has_entity [‖ str entity] ‖ i128 mantissa
    /// ‖ i32 as_of ‖ u64 evaluated_known_at ‖ fold_digest`.
    fn encode(&self, w: &mut Writer) {
        w.u128(self.account.0).u32(self.balance.unit.0);
        match &self.entity {
            None => {
                w.u8(0);
            }
            Some(e) => {
                w.u8(1).str(e);
            }
        }
        w.i128(self.balance.mantissa)
            .i32(self.as_of_effective.0)
            .u64(self.evaluated_known_at.0)
            .fixed(&self.fold_digest);
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let account = VId(r.u128("closing_balance.account")?);
        let unit = UnitId(r.u32("closing_balance.unit_id")?);
        let entity = match r.u8("closing_balance.entity")? {
            0 => None,
            1 => Some(
                r.str(
                    fa_model::limits::MAX_PERIOD_REF_BYTES,
                    "closing_balance.entity",
                )?
                .to_string(),
            ),
            t => return Err(r.bad_tag("closing_balance.entity", t)),
        };
        let claim = Self {
            account,
            entity,
            balance: Amount::new(unit, r.i128("closing_balance.mantissa")?),
            as_of_effective: DateDay(r.i32("closing_balance.as_of_effective")?),
            evaluated_known_at: CommitSeq(r.u64("closing_balance.evaluated_known_at")?),
            fold_digest: r.fixed("closing_balance.fold_digest")?,
        };
        if !claim.within_bounds() {
            return Err(r.invalid("closing_balance.bounds"));
        }
        Ok(claim)
    }
}

/// An optional entity code as a cell digest binds it: `0`, or `1` then its
/// bytes.
fn entity_bytes(entity: Option<&str>) -> Vec<u8> {
    match entity {
        None => vec![0],
        Some(e) => {
            let mut v = vec![1];
            v.extend_from_slice(e.as_bytes());
            v
        }
    }
}

/// What an attestation claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationClaim {
    /// "I reviewed this document against these": `against` names the
    /// documents compared, strictly ascending; it may be empty (the
    /// comparison was with an original the book does not hold).
    Reviewed { against: Vec<Oid> },
    /// "No document exists because …": a registered reason and the
    /// preparer's statement of the particulars, sealed under the book key.
    ManualAssertion {
        reason_code: u16,
        statement: Erasable<String>,
    },
    /// "This period moved this register cell by this amount, as known at this
    /// sequence" (§9.4).
    RegisterEquals(RegisterEqualsClaim),
    /// "This account's balance at the end of this day is this amount, as known
    /// at this sequence" (§9.4, fa-doxv).
    ClosingBalance(ClosingBalanceClaim),
    /// "Every statement line is confirmed and cumulative cash equals its close."
    Reconciled(Box<ReconciledClaim>),
    /// "This party confirmed this balance as of this date" (plan §11.12,
    /// AS 2310): the confirmation response document is the subject. Whether
    /// it is audit-grade depends on who received the document, which the
    /// engagement that relies on it judges.
    Confirmed {
        by_party: VId,
        balance: Amount,
        as_of: DateDay,
    },
    /// "Management represents these claims as of this date" (plan §11.12,
    /// AS 2805): the representation letter is the subject; each claim is
    /// sealed under the book key, like a ManualAssertion's statement.
    Represented {
        claims: Vec<Erasable<String>>,
        as_of: DateDay,
    },
    /// "This document is marked as exhibit `label` in `matter`" (plan §13.2,
    /// Appendix A `ExhibitMark`, Appendix B `MarkExhibit`).
    ExhibitMarked { matter: String, label: String },
}

impl AttestationClaim {
    #[must_use]
    pub fn tag(&self) -> u8 {
        match self {
            Self::Reviewed { .. } => claim::REVIEWED,
            Self::ManualAssertion { .. } => claim::MANUAL_ASSERTION,
            Self::RegisterEquals(_) => claim::REGISTER_EQUALS,
            Self::ClosingBalance(_) => claim::CLOSING_BALANCE,
            Self::Reconciled(c) => c.tag(),
            Self::Confirmed { .. } => claim::CONFIRMED,
            Self::Represented { .. } => claim::REPRESENTED,
            Self::ExhibitMarked { .. } => claim::EXHIBIT_MARKED,
        }
    }

    /// The claim's name, mirrored on the vertex as `code`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Reviewed { .. } => "Reviewed",
            Self::ManualAssertion { .. } => "ManualAssertion",
            Self::RegisterEquals(_) => "RegisterEquals",
            Self::ClosingBalance(_) => "ClosingBalance",
            Self::Reconciled(_) => "Reconciled",
            Self::Confirmed { .. } => "Confirmed",
            Self::Represented { .. } => "Represented",
            Self::ExhibitMarked { .. } => "ExhibitMarked",
        }
    }
}

/// The object an attestation is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    /// A document this book holds (a Reviewed attestation's subject).
    Document(Oid),
    /// An entry's `proposal_digest` (a ManualAssertion's subject).
    Proposal([u8; 32]),
    /// A register cell's digest (a RegisterEquals' or ClosingBalance's
    /// subject).
    Cell([u8; 32]),
}

/// An attestation's signed content (`signed_digest` covers exactly this).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub book_id: Id128,
    pub claim: AttestationClaim,
    pub subject: Subject,
    /// The attesting principal.
    pub principal: VId,
    /// The documents the claim rests on, strictly ascending; non-empty only
    /// for `RegisterEquals`, `ClosingBalance` (their bank statement) and
    /// `Reconciled` in this build.
    pub evidence_refs: Vec<Oid>,
}

/// The binding the kernel admitted an attestation under, stored where
/// Appendix A's signature goes (outside `signed_digest`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityBinding {
    pub profile: Profile,
    pub capability_commitment: [u8; 32],
}

/// A stored attestation, decoded and verified against its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredAttestation {
    pub attestation: Attestation,
    pub signed_digest: [u8; 32],
    pub binding: CapabilityBinding,
    /// Scheme 1: the attesting principal's signature, made when the kernel
    /// recorded the attestation by a signer holding the key current at that
    /// commit. The decoder reads it without verifying it.
    pub signature: Option<PrincipalSignature>,
}

fn vid_of(domain: &[u8], book: Id128, key: &[u8; 32]) -> VId {
    let d = domain_digest(domain, &[&book.0, key]);
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// `vid(Reviewed) = H("fa:vid:attestation-review:v1" ‖ book ‖ document_oid)`:
/// one review per document, which the posting kernel point-reads.
#[must_use]
pub fn review_vid(book: Id128, document: &Oid) -> VId {
    vid_of(b"fa:vid:attestation-review:v1", book, &document.0)
}

/// `vid(Confirmed) = H("fa:vid:attestation-confirmed:v1" ‖ book ‖
/// document_oid)`: one confirmation per confirmation response document.
#[must_use]
pub fn confirmed_vid(book: Id128, document: &Oid) -> VId {
    vid_of(b"fa:vid:attestation-confirmed:v1", book, &document.0)
}

/// `vid(Represented) = H("fa:vid:attestation-represented:v1" ‖ book ‖
/// document_oid)`: one representation per representation letter.
#[must_use]
pub fn represented_vid(book: Id128, document: &Oid) -> VId {
    vid_of(b"fa:vid:attestation-represented:v1", book, &document.0)
}

/// `vid(ManualAssertion) = H("fa:vid:attestation-manual:v1" ‖ book ‖
/// proposal_digest)`: one assertion per proposal, which the posting kernel
/// point-reads.
#[must_use]
pub fn manual_assertion_vid(book: Id128, proposal_digest: &[u8; 32]) -> VId {
    vid_of(b"fa:vid:attestation-manual:v1", book, proposal_digest)
}

/// `vid(RegisterEquals) = H("fa:vid:attestation-register:v1" ‖ book ‖ cell
/// ‖ u64 evaluated_known_at ‖ u128 principal)`: one claim per attester per
/// cell per sequence.
#[must_use]
pub fn register_equals_vid(
    book: Id128,
    cell: &[u8; 32],
    known_at: CommitSeq,
    principal: VId,
) -> VId {
    let d = domain_digest(
        b"fa:vid:attestation-register:v1",
        &[
            &book.0,
            cell,
            &known_at.0.to_le_bytes(),
            &principal.0.to_le_bytes(),
        ],
    );
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&d[..16]);
    VId(u128::from_le_bytes(lo))
}

/// One exact statement-close claim per principal, retained interpretation and
/// evaluated native prefix. Retry identity is independent of later activity.
#[must_use]
pub fn reconciled_vid(book: Id128, manifest: Oid, known_at: CommitSeq, principal: VId) -> VId {
    let digest = domain_digest(
        b"fa:vid:attestation-reconciled:v1",
        &[
            &book.0,
            &manifest.0,
            &known_at.0.to_le_bytes(),
            &principal.0.to_le_bytes(),
        ],
    );
    let mut short = [0; 16];
    short.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(short))
}

/// `vid(ExhibitMarked) = H("fa:vid:attestation-exhibit:v1" ‖ book ‖ matter ‖ label)`:
/// one exhibit mark per `(matter, label)` in the book.
#[must_use]
pub fn exhibit_mark_vid(book: Id128, matter: &str, label: &str) -> VId {
    let digest = domain_digest(
        b"fa:vid:attestation-exhibit:v1",
        &[&book.0, matter.as_bytes(), label.as_bytes()],
    );
    let mut short = [0; 16];
    short.copy_from_slice(&digest[..16]);
    VId(u128::from_le_bytes(short))
}

impl Attestation {
    /// The derived identity: the claim and its subject decide it.
    #[must_use]
    pub fn vid(&self) -> Option<VId> {
        match (&self.claim, &self.subject) {
            (AttestationClaim::Reviewed { .. }, Subject::Document(oid)) => {
                Some(review_vid(self.book_id, oid))
            }
            (AttestationClaim::ManualAssertion { .. }, Subject::Proposal(d)) => {
                Some(manual_assertion_vid(self.book_id, d))
            }
            (AttestationClaim::Confirmed { .. }, Subject::Document(oid)) => {
                Some(confirmed_vid(self.book_id, oid))
            }
            (AttestationClaim::Represented { .. }, Subject::Document(oid)) => {
                Some(represented_vid(self.book_id, oid))
            }
            (AttestationClaim::ExhibitMarked { matter, label }, Subject::Document(_))
                if valid_exhibit_claim(matter, label) =>
            {
                Some(exhibit_mark_vid(self.book_id, matter, label))
            }
            (AttestationClaim::RegisterEquals(c), Subject::Cell(d)) if *d == c.cell_digest() => {
                Some(register_equals_vid(
                    self.book_id,
                    d,
                    c.evaluated_known_at,
                    self.principal,
                ))
            }
            (AttestationClaim::ClosingBalance(c), Subject::Cell(d)) if *d == c.cell_digest() => {
                Some(register_equals_vid(
                    self.book_id,
                    d,
                    c.evaluated_known_at,
                    self.principal,
                ))
            }
            (AttestationClaim::Reconciled(c), Subject::Document(oid))
                if *oid == c.manifest_oid && c.manifest.book_id == self.book_id =>
            {
                Some(reconciled_vid(
                    self.book_id,
                    *oid,
                    c.evaluated_known_at,
                    self.principal,
                ))
            }
            _ => None,
        }
    }

    /// `u16 version ‖ id128 book ‖ claim ‖ list(subject_refs) ‖ u128
    /// principal ‖ list(evidence_refs)`.
    fn body(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.u16(ATTESTATION_VERSION)
            .fixed(&self.book_id.0)
            .u8(self.claim.tag());
        match &self.claim {
            AttestationClaim::Reviewed { against } => {
                w.list(against, |w, o| {
                    w.fixed(&o.0);
                });
            }
            AttestationClaim::ManualAssertion {
                reason_code,
                statement,
            } => {
                w.u16(*reason_code);
                statement.encode(&mut w);
            }
            AttestationClaim::RegisterEquals(c) => c.encode(&mut w),
            AttestationClaim::ClosingBalance(c) => c.encode(&mut w),
            AttestationClaim::Reconciled(c) => c.encode(&mut w)?,
            // `u128 by_party ‖ u32 unit ‖ i128 mantissa ‖ i32 as_of`.
            AttestationClaim::Confirmed {
                by_party,
                balance,
                as_of,
            } => {
                w.u128(by_party.0)
                    .u32(balance.unit.0)
                    .i128(balance.mantissa)
                    .i32(as_of.0);
            }
            // `list(erasable claim) ‖ i32 as_of`.
            AttestationClaim::Represented { claims, as_of } => {
                w.list(claims, |w, c| {
                    c.encode(w);
                });
                w.i32(as_of.0);
            }
            // `str matter ‖ str label`.
            AttestationClaim::ExhibitMarked { matter, label } => {
                w.str(matter).str(label);
            }
        }
        w.list(&[self.subject], |w, s| match s {
            Subject::Document(oid) => {
                w.u8(SUBJECT_DOCUMENT).fixed(&oid.0);
            }
            Subject::Proposal(d) => {
                w.u8(SUBJECT_PROPOSAL).fixed(d);
            }
            Subject::Cell(d) => {
                w.u8(SUBJECT_CELL).fixed(d);
            }
        })
        .u128(self.principal.0);
        w.list(&self.evidence_refs, |w, o| {
            w.fixed(&o.0);
        });
        w.finish().map_err(|e| KernelError::Model(e.into()))
    }

    /// `signed_digest = BLAKE3("fa:attestation:v1" ‖ body)`.
    pub fn signed_digest(&self) -> Result<[u8; 32], KernelError> {
        Ok(domain_digest(ATTESTATION_DOMAIN, &[&self.body()?]))
    }

    /// `body ‖ signed_digest ‖ u8 scheme 0 ‖ u8 profile ‖ [32] capability
    /// commitment`: the stored payload of an unsigned attestation.
    pub fn canonical_bytes(&self, binding: &CapabilityBinding) -> Result<Vec<u8>, KernelError> {
        self.stored_bytes(binding, None)
    }

    /// The stored payload: scheme 0 as [`Self::canonical_bytes`], or, with
    /// `signature`, scheme 1, which appends `u32 generation ‖ [32] key_id ‖
    /// [64] signature`.
    pub fn stored_bytes(
        &self,
        binding: &CapabilityBinding,
        signature: Option<&PrincipalSignature>,
    ) -> Result<Vec<u8>, KernelError> {
        let mut bytes = self.body()?;
        bytes.extend_from_slice(&self.signed_digest()?);
        bytes.push(if signature.is_some() {
            SCHEME_CAPABILITY_SIGNED
        } else {
            SCHEME_CAPABILITY
        });
        bytes.push(binding.profile.tag());
        bytes.extend_from_slice(&binding.capability_commitment);
        if let Some(s) = signature {
            if s.scheme != SCHEME_ED25519 {
                return Err(KernelError::Corrupt(format!(
                    "an attestation signature of scheme {} (only Ed25519, 1, is stored)",
                    s.scheme
                )));
            }
            bytes.extend_from_slice(&s.generation.to_le_bytes());
            bytes.extend_from_slice(&s.key_id);
            bytes.extend_from_slice(&s.bytes);
        }
        Ok(bytes)
    }
}

impl StoredAttestation {
    /// The payload this decodes from.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, KernelError> {
        self.attestation
            .stored_bytes(&self.binding, self.signature.as_ref())
    }

    /// The length of the trailer after `signed_digest`: the binding, and
    /// under scheme 1 the signature.
    #[must_use]
    pub fn trailer_len(&self) -> usize {
        BINDING_TRAILER
            + if self.signature.is_some() {
                SIGNATURE_TRAILER
            } else {
                0
            }
    }

    /// Decode and verify: the trailing digest is the body's, and the claim
    /// and subject are a pair this build records.
    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        if bytes.len() > fa_model::limits::MAX_ENTRY_BYTES {
            return Err(KernelError::Corrupt(
                "attestation exceeds its payload bound".into(),
            ));
        }
        type Decoded = (
            Attestation,
            [u8; 32],
            CapabilityBinding,
            Option<PrincipalSignature>,
        );
        let mut r = Reader::new(bytes);
        let (attestation, signed_digest, binding, signature) =
            (|| -> Result<Decoded, DecodeError> {
                if r.u16("attestation.version")? != ATTESTATION_VERSION {
                    return Err(r.invalid("attestation.version"));
                }
                let book_id = Id128(r.fixed("attestation.book_id")?);
                let tag = r.u8("attestation.claim")?;
                let claim = match tag {
                    claim::REVIEWED => {
                        let against = r.list(
                            fa_model::limits::MAX_EVIDENCE_PER_ENTRY,
                            "attestation.against",
                            |r| Ok(Oid(r.fixed("attestation.against")?)),
                        )?;
                        if !against.windows(2).all(|w| w[0] < w[1]) {
                            return Err(r.unsorted("attestation.against"));
                        }
                        AttestationClaim::Reviewed { against }
                    }
                    claim::MANUAL_ASSERTION => AttestationClaim::ManualAssertion {
                        reason_code: r.u16("attestation.reason_code")?,
                        statement: Erasable::decode(
                            &mut r,
                            fa_model::limits::MAX_DESCRIPTION_BYTES,
                        )?,
                    },
                    claim::REGISTER_EQUALS => {
                        AttestationClaim::RegisterEquals(RegisterEqualsClaim::decode(&mut r)?)
                    }
                    claim::CLOSING_BALANCE => {
                        AttestationClaim::ClosingBalance(ClosingBalanceClaim::decode(&mut r)?)
                    }
                    tag if claim::closes_statement(tag) => AttestationClaim::Reconciled(Box::new(
                        ReconciledClaim::decode(&mut r, tag)?,
                    )),
                    claim::CONFIRMED => AttestationClaim::Confirmed {
                        by_party: VId(r.u128("confirmed.by_party")?),
                        balance: Amount::new(
                            UnitId(r.u32("confirmed.unit")?),
                            r.i128("confirmed.mantissa")?,
                        ),
                        as_of: DateDay(r.i32("confirmed.as_of")?),
                    },
                    claim::REPRESENTED => {
                        let claims =
                            r.list(MAX_REPRESENTATION_CLAIMS, "represented.claims", |r| {
                                Erasable::decode(r, fa_model::limits::MAX_DESCRIPTION_BYTES)
                            })?;
                        if claims.is_empty() {
                            return Err(r.invalid("represented.claims"));
                        }
                        AttestationClaim::Represented {
                            claims,
                            as_of: DateDay(r.i32("represented.as_of")?),
                        }
                    }
                    claim::EXHIBIT_MARKED => {
                        let matter = r
                            .str(crate::production::MAX_MATTER_BYTES, "exhibit_marked.matter")?
                            .to_string();
                        let label = r
                            .str(MAX_EXHIBIT_LABEL_BYTES, "exhibit_marked.label")?
                            .to_string();
                        if !valid_exhibit_claim(&matter, &label) {
                            return Err(r.invalid("exhibit_marked"));
                        }
                        AttestationClaim::ExhibitMarked { matter, label }
                    }
                    // Prepared, Examined, Custom: not in this build.
                    t => return Err(r.bad_tag("attestation.claim", t)),
                };
                let subjects = r.list(1, "attestation.subject_refs", |r| {
                    match r.u8("attestation.subject")? {
                        SUBJECT_DOCUMENT => {
                            Ok(Subject::Document(Oid(r.fixed("attestation.subject")?)))
                        }
                        SUBJECT_PROPOSAL => Ok(Subject::Proposal(r.fixed("attestation.subject")?)),
                        SUBJECT_CELL => Ok(Subject::Cell(r.fixed("attestation.subject")?)),
                        t => Err(r.bad_tag("attestation.subject", t)),
                    }
                })?;
                let [subject] = subjects.as_slice() else {
                    return Err(r.invalid("attestation.subject_refs"));
                };
                let principal = VId(r.u128("attestation.principal")?);
                // RegisterEquals, ClosingBalance and Reconciled retain document
                // evidence; for the other implemented claims a count above 0
                // is refused.
                let evidence_refs = if matches!(
                    claim,
                    AttestationClaim::RegisterEquals(_)
                        | AttestationClaim::ClosingBalance(_)
                        | AttestationClaim::Reconciled(_)
                ) {
                    let refs = r.list(
                        fa_model::limits::MAX_EVIDENCE_PER_ENTRY,
                        "attestation.evidence_refs",
                        |r| Ok(Oid(r.fixed("attestation.evidence_ref")?)),
                    )?;
                    if !refs.windows(2).all(|w| w[0] < w[1]) {
                        return Err(r.unsorted("attestation.evidence_refs"));
                    }
                    refs
                } else {
                    r.count(0, "attestation.evidence_refs")?;
                    Vec::new()
                };
                let signed_digest: [u8; 32] = r.fixed("attestation.signed_digest")?;
                let scheme = r.u8("attestation.scheme")?;
                if scheme != SCHEME_CAPABILITY && scheme != SCHEME_CAPABILITY_SIGNED {
                    return Err(r.invalid("attestation.scheme"));
                }
                let profile_tag = r.u8("attestation.profile")?;
                let profile = Profile::from_tag(profile_tag)
                    .ok_or_else(|| r.bad_tag("attestation.profile", profile_tag))?;
                let capability_commitment = r.fixed("attestation.capability")?;
                let signature = if scheme == SCHEME_CAPABILITY_SIGNED {
                    Some(PrincipalSignature {
                        scheme: SCHEME_ED25519,
                        generation: r.u32("attestation.signature.generation")?,
                        key_id: r.fixed("attestation.signature.key_id")?,
                        bytes: r.fixed("attestation.signature.bytes")?,
                    })
                } else {
                    None
                };
                r.finish()?;
                Ok((
                    Attestation {
                        book_id,
                        claim,
                        subject: *subject,
                        principal,
                        evidence_refs,
                    },
                    signed_digest,
                    CapabilityBinding {
                        profile,
                        capability_commitment,
                    },
                    signature,
                ))
            })()
            .map_err(|e| KernelError::Model(e.into()))?;
        if attestation.vid().is_none() {
            return Err(KernelError::Corrupt(format!(
                "attestation {}: a {} claim cannot have this subject",
                hex(&signed_digest),
                attestation.claim.name()
            )));
        }
        if attestation.signed_digest()? != signed_digest {
            return Err(KernelError::Corrupt(format!(
                "attestation {}: the payload does not hash to its signed_digest",
                hex(&signed_digest)
            )));
        }
        if let (AttestationClaim::Reviewed { against }, Subject::Document(doc)) =
            (&attestation.claim, attestation.subject)
            && against.contains(&doc)
        {
            return Err(KernelError::Corrupt(format!(
                "attestation {}: a Reviewed claim cannot compare a document against itself",
                hex(&signed_digest)
            )));
        }
        if let AttestationClaim::Reconciled(claim) = &attestation.claim {
            let mut expected = vec![claim.manifest_oid, claim.manifest.statement_oid];
            expected.sort();
            if binding.profile != Profile::Human
                || claim.manifest.document_oid()? != claim.manifest_oid
                || attestation.evidence_refs != expected
            {
                return Err(KernelError::Corrupt(
                    "a Reconciled attestation lacks its exact source or Human capability binding"
                        .into(),
                ));
            }
        }
        Ok(Self {
            attestation,
            signed_digest,
            binding,
            signature,
        })
    }
}

/// The refusal for a stored attestation the kernel would never have
/// recorded (exit 8): it does not verify, its mirrors disagree with its
/// payload, or it breaks a law its recording enforces.
fn attestation_drift(vid: VId, why: &str) -> Refusal {
    Refusal::new(
        code::ATTESTATION_DRIFT,
        exit::VERIFICATION,
        format!("attestation {:032x}: {why}", vid.0),
        "FA-INV-04 (a mirror is never more authoritative than the payload), FA-INV-05 (the closure verifies)",
        "preserve the store and report the drift; nothing that relies on this attestation is admitted until it is explained",
    )
}

/// Check a stored Attestation row against itself: the payload decodes and
/// hashes to its digest, the vertex is the one its claim and subject derive,
/// and every mirror equals what the payload says.
pub(crate) fn verify_attestation_row(row: &VertexRow) -> Result<StoredAttestation, String> {
    if !row.labels.contains(&label::ATTESTATION) {
        return Err("the vertex is not labeled Attestation".into());
    }
    let Some(CanonicalScalar::Bytes(payload)) = prop(row, property::FA_PAYLOAD) else {
        return Err("the vertex carries no attestation payload".into());
    };
    let stored = StoredAttestation::decode(payload.as_slice())
        .map_err(|e| format!("the payload does not verify: {e}"))?;
    let a = &stored.attestation;
    if a.vid() != Some(row.vid) {
        return Err("the payload is not the attestation this vertex's identity names".into());
    }
    match prop(row, property::FA_DIGEST) {
        Some(CanonicalScalar::Bytes(b)) if b.as_slice() == stored.signed_digest.as_slice() => {}
        _ => return Err("the digest mirror differs from the payload's signed_digest".into()),
    }
    match prop(row, property::CODE) {
        Some(CanonicalScalar::Text(t)) if t.as_bytes() == a.claim.name().as_bytes() => {}
        _ => {
            return Err(format!(
                "the claim mirror differs from the payload's claim `{}`",
                a.claim.name()
            ));
        }
    }
    match prop(row, property::BOOK_ID) {
        Some(CanonicalScalar::Bytes(b)) if b.as_slice() == a.book_id.0.as_slice() => {}
        _ => return Err("the book_id mirror differs from the payload's book".into()),
    }
    Ok(stored)
}

/// The attestation at `vid`, verified, with the sequence that recorded it.
pub fn read_attestation<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    vid: VId,
) -> Result<Option<(StoredAttestation, CommitSeq)>, KernelError> {
    let Some(row) = db.vertex(vid)? else {
        return Ok(None);
    };
    match verify_attestation_row(&row) {
        Ok(stored) => Ok(Some((stored, row.created_at))),
        Err(why) => Err(KernelError::Corrupt(format!(
            "{} attestation {:032x}: {why}",
            code::ATTESTATION_DRIFT,
            vid.0
        ))),
    }
}

/// A Reviewed attestation the posting kernel relied on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Review {
    /// The attestation's vertex.
    pub attestation: VId,
    pub reviewer: VId,
}

/// Inside `txn`: the Reviewed attestation over `document`, read as a point
/// witness and verified, or `None` when there is none.
pub fn witness_review<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: Id128,
    document: &Oid,
) -> Outcome<Option<Review>> {
    let vid = review_vid(book, document);
    let Some(row) = txn.vertex(db, vid)? else {
        return Ok(Ok(None));
    };
    match verify_attestation_row(&row) {
        Ok(StoredAttestation { attestation, .. }) => {
            if attestation.book_id != book
                || attestation.subject != Subject::Document(*document)
                || !matches!(attestation.claim, AttestationClaim::Reviewed { .. })
            {
                return Ok(Err(attestation_drift(
                    vid,
                    "another claim, book, or subject sits at a Reviewed attestation's identity",
                )));
            }
            Ok(Ok(Some(Review {
                attestation: vid,
                reviewer: attestation.principal,
            })))
        }
        Err(why) => Ok(Err(attestation_drift(vid, &why))),
    }
}

/// A ManualAssertion the posting kernel relied on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assertion {
    /// The attestation's vertex.
    pub attestation: VId,
    pub reason_code: u16,
}

/// Inside `txn`: the ManualAssertion over `proposal`'s digest, read as a
/// point witness and verified, or `None` when there is none. One whose
/// principal is not the proposal's preparer is drift: recording refuses it.
pub fn witness_manual_assertion<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    proposal: &EntryPayload,
    proposal_digest: &[u8; 32],
) -> Outcome<Option<Assertion>> {
    let vid = manual_assertion_vid(proposal.book_id, proposal_digest);
    let Some(row) = txn.vertex(db, vid)? else {
        return Ok(Ok(None));
    };
    let stored = match verify_attestation_row(&row) {
        Ok(stored) => stored,
        Err(why) => return Ok(Err(attestation_drift(vid, &why))),
    };
    if stored.attestation.book_id != proposal.book_id
        || stored.attestation.subject != Subject::Proposal(*proposal_digest)
    {
        return Ok(Err(attestation_drift(
            vid,
            "the assertion's book or subject does not match the proposal",
        )));
    }
    if stored.attestation.principal != proposal.principal_ref {
        return Ok(Err(attestation_drift(
            vid,
            "the assertion's principal is not the proposal's preparer",
        )));
    }
    match stored.attestation.claim {
        AttestationClaim::ManualAssertion { reason_code, .. } => Ok(Ok(Some(Assertion {
            attestation: vid,
            reason_code,
        }))),
        AttestationClaim::Reviewed { .. }
        | AttestationClaim::RegisterEquals(_)
        | AttestationClaim::ClosingBalance(_)
        | AttestationClaim::Reconciled(_)
        | AttestationClaim::Confirmed { .. }
        | AttestationClaim::Represented { .. }
        | AttestationClaim::ExhibitMarked { .. } => Ok(Err(attestation_drift(
            vid,
            "another claim sits at a ManualAssertion's identity",
        ))),
    }
}

/// The outcome of recording an attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    pub vid: VId,
    pub signed_digest: [u8; 32],
    pub recorded_at: CommitSeq,
    /// The same attestation was already recorded; nothing was written.
    pub already_recorded: bool,
}

fn subject_refusal(message: String, fix: &str) -> Refusal {
    Refusal::new(
        code::ATTESTATION_SUBJECT,
        exit::REFUSAL,
        message,
        "plan §9.2–§9.3 (a Reviewed attestation names documents the book holds; a ManualAssertion stands in for a document only where evidence_policy.toml allows it)",
        fix,
    )
}

/// The refusal for an unregistered ManualAssertion reason (exit 2).
#[must_use]
pub fn reason_refusal(reasons: &ReasonCodes, reason_code: u16) -> Refusal {
    Refusal::new(
        code::REASON_CODE,
        exit::USAGE,
        format!("reason code {reason_code} is not a registered ManualAssertion reason"),
        "registries/reason_codes.toml (scope manual_assertion); plan §9.2",
        format!(
            "use a registered reason: {}; the statement carries the particulars",
            reasons.listing(MANUAL_ASSERTION_SCOPE)
        ),
    )
}

/// The refusal for a reviewer who uploaded the document (exit 7, SoD).
#[must_use]
pub fn self_review_refusal(document: &Oid, principal: VId) -> Refusal {
    Refusal::new(
        code::SELF_REVIEW,
        exit::SAFETY,
        format!(
            "principal {:032x} uploaded document {} and cannot review it",
            principal.0,
            hex(&document.0)
        ),
        "plan §9.3 (self-sourced evidence counts once an approver other than the uploader reviews it); FA-INV-10 (segregation of duties)",
        "have a principal other than the uploader, holding `approve`, record the Reviewed attestation",
    )
}

/// **The Human-profile hook (fa-llx).** Plan §9.3 requires the reviewer to
/// be an approver, and §14.4 makes approval human authority. This build
/// checks what it can before any read: the capability is the reviewer's,
/// it is not an Agent's on trunk, and it holds `approve` — which no Agent or
/// System profile can hold (`Profile::forbidden_ops`), so only a Human
/// capability passes. What it cannot check yet is the *principal's*
/// registered profile: principals carry none until fa-llx ships them, and
/// the embedded posture self-issues Human capabilities. When they land, this
/// function also reads the reviewer's registered profile and refuses one
/// that is not Human; identity inequality with the uploader is checked in
/// the recording transaction either way.
fn human_reviewer(
    capability: &Capability,
    reviewer: VId,
    book: &BookContext,
) -> Result<(), Refusal> {
    fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal: reviewer,
            trunk: true,
            op: Op::Approve,
            book: book.book_id,
            legs: &[],
        },
    )
    .map_err(|d| crate::policy::refusal(&d))
}

/// The capability binding stored with an attestation.
pub(crate) fn binding(capability: &Capability) -> Result<CapabilityBinding, KernelError> {
    Ok(CapabilityBinding {
        profile: capability.sod_profile(),
        capability_commitment: capability
            .commitment()
            .map_err(|e| KernelError::Corrupt(format!("capability: {e}")))?,
    })
}

/// Whether a stored attestation states what `ours` states: the same signed
/// digest, or — for a ManualAssertion re-sealed on a retry — the same
/// principal, subject and reason with a statement that opens, under the book
/// key, to the same text.
fn same_statement(stored: &Attestation, ours: &Attestation, key: &SealKey) -> bool {
    if stored.book_id != ours.book_id
        || stored.principal != ours.principal
        || stored.subject != ours.subject
        || stored.evidence_refs != ours.evidence_refs
    {
        return false;
    }
    match (&stored.claim, &ours.claim) {
        (
            AttestationClaim::ManualAssertion {
                reason_code: a,
                statement: s,
            },
            AttestationClaim::ManualAssertion {
                reason_code: b,
                statement: t,
            },
        ) => {
            let max = fa_model::limits::MAX_DESCRIPTION_BYTES;
            a == b
                && matches!(
                    (s.open(key, max), t.open(key, max)),
                    (Ok(x), Ok(y)) if x == y
                )
        }
        (
            AttestationClaim::Represented {
                claims: a,
                as_of: x,
            },
            AttestationClaim::Represented {
                claims: b,
                as_of: y,
            },
        ) => {
            let max = fa_model::limits::MAX_DESCRIPTION_BYTES;
            x == y
                && a.len() == b.len()
                && a.iter().zip(b).all(|(s, t)| {
                    matches!((s.open(key, max), t.open(key, max)), (Ok(p), Ok(q)) if p == q)
                })
        }
        (stored, ours) => stored == ours,
    }
}

/// Record `attestation` in `txn` (whose reads already happened): the
/// recorded outcome if its identity holds the same statement, a conflict if
/// it holds another, else one Attestation vertex plus `edges`.
async fn commit_attestation<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    txn: WriteTxn,
    attestation: &Attestation,
    by: &Attester<'_>,
    attests: Option<VId>,
) -> Outcome<Attested> {
    commit_attestation_in_case(db, ctx, book, txn, attestation, by, attests, None).await
}

/// Who records an attestation: the capability binding the kernel admits it
/// under and, for a principal with a registered signing key, the signer
/// holding that key (supplied by the client, never by fad).
pub(crate) struct Attester<'a> {
    pub binding: CapabilityBinding,
    pub signer: Option<&'a dyn PrincipalSigner>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn commit_attestation_in_case<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    mut txn: WriteTxn,
    attestation: &Attestation,
    by: &Attester<'_>,
    attests: Option<VId>,
    in_case: Option<VId>,
) -> Outcome<Attested> {
    let vid = identity(attestation)?;
    let signed_digest = attestation.signed_digest()?;
    match stage_attestation(db, book, &mut txn, attestation, by, attests, in_case) {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(row))) => {
            txn.abort();
            return recorded_or_conflict(&row, attestation, &book.seal_key);
        }
        Ok(Err(refusal)) => {
            txn.abort();
            return Ok(Err(refusal));
        }
        Err(error) => {
            txn.abort();
            return Err(error);
        }
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(seq) => Ok(Ok(Attested {
            vid,
            signed_digest,
            recorded_at: seq,
            already_recorded: false,
        })),
        Err(fgdb::WriteTxnError::Write(fgdb::WriteError::AlreadyLive { .. })) => {
            match db.vertex(vid)? {
                Some(row) => recorded_or_conflict(&row, attestation, &book.seal_key),
                None => Err(KernelError::Corrupt(
                    "an attestation reported live is absent".into(),
                )),
            }
        }
        Err(fgdb::WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins {
            detail, ..
        })) => Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            format!("a concurrent commit invalidated a witness this attestation read: {detail}"),
            "FG-LAW-FCW-01 (first committer wins)",
            "retry the attestation",
        ))),
        Err(e) => Err(e.into()),
    }
}

fn identity(attestation: &Attestation) -> Result<VId, KernelError> {
    attestation
        .vid()
        .ok_or_else(|| KernelError::Corrupt("an attestation without an identity".into()))
}

/// Stage `attestation` in `txn`: one Attestation vertex plus `edges`. Nothing
/// is staged when its identity is taken; the row that holds it is returned.
fn stage_attestation<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    book: &BookContext,
    txn: &mut WriteTxn,
    attestation: &Attestation,
    by: &Attester<'_>,
    attests: Option<VId>,
    in_case: Option<VId>,
) -> Outcome<Option<VertexRow>> {
    let vid = identity(attestation)?;
    let signed_digest = attestation.signed_digest()?;
    if let Some(row) = txn.vertex(db, vid)? {
        return Ok(Ok(Some(row)));
    }
    // The principal's key chain is read in this transaction: a concurrent
    // rotation conflicts (first committer wins).
    let signature = match crate::principal_key::attestation_signature(
        db,
        book,
        attestation.principal,
        &signed_digest,
        by.signer,
        |v| Ok(txn.vertex(db, v)?),
    )? {
        Ok(signature) => signature,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes(
                "_fa_payload",
                attestation.stored_bytes(&by.binding, signature.as_ref())?,
            )?,
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("_fa_digest", signed_digest.to_vec())?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (
            property::CODE,
            scalar_text("code", attestation.claim.name())?,
        ),
    ];
    props.sort_by_key(|(k, _)| k.0);
    let mut batch = WriteBatch::new(relation::ATTESTS);
    batch.create_vertex(vid, vec![label::ATTESTATION], props);
    if let Some(target) = attests {
        batch.add_edge(edge_id(relation::ATTESTS, vid, target), vid, target, vec![]);
    }
    if let Some(case_vid) = in_case {
        let mut case_batch = WriteBatch::new(relation::IN_CASE);
        case_batch.add_edge(
            edge_id(relation::IN_CASE, vid, case_vid),
            vid,
            case_vid,
            vec![],
        );
        txn.write_ordered(db, vec![batch, case_batch])?;
    } else {
        txn.write(db, batch)?;
    }
    Ok(Ok(None))
}

fn recorded_or_conflict(row: &VertexRow, ours: &Attestation, key: &SealKey) -> Outcome<Attested> {
    let stored = match verify_attestation_row(row) {
        Ok(stored) => stored,
        Err(why) => return Ok(Err(attestation_drift(row.vid, &why))),
    };
    if stored.signed_digest == ours.signed_digest()?
        || same_statement(&stored.attestation, ours, key)
    {
        return Ok(Ok(Attested {
            vid: row.vid,
            signed_digest: stored.signed_digest,
            recorded_at: row.created_at,
            already_recorded: true,
        }));
    }
    if let (AttestationClaim::ExhibitMarked { matter, label }, Subject::Document(oid)) =
        (&stored.attestation.claim, &stored.attestation.subject)
    {
        return Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            format!(
                "exhibit label `{label}` is already in use in matter `{matter}`, for another document (recorded at sequence {})",
                row.created_at.0
            ),
            "plan Appendix A Attestation (immutable; a matter's exhibit label marks one document)",
            "mark this document with a label the matter does not use yet: fa exhibit mark <document> --label <new-label> --matter <matter>; `fa production show <matter>` lists the labels in use",
        )
        .at("label", label.clone())
        .at("matter", matter.clone())
        .at("document", hex(&oid.0))));
    }
    let what = match (&stored.attestation.claim, &stored.attestation.subject) {
        (_, Subject::Document(oid)) => format!(
            "document {} already carries a {} attestation by principal {:032x}",
            hex(&oid.0),
            stored.attestation.claim.name(),
            stored.attestation.principal.0
        ),
        (_, Subject::Proposal(d)) => format!(
            "proposal {} already carries a ManualAssertion with a different statement",
            hex(d)
        ),
        (_, Subject::Cell(d)) => format!(
            "register cell {} already carries this principal's {} at this sequence with different content",
            hex(d),
            stored.attestation.claim.name()
        ),
    };
    Ok(Err(Refusal::new(
        code::IDEMPOTENCY_CONFLICT,
        exit::CONFLICT,
        format!("{what} (recorded at sequence {})", row.created_at.0),
        "plan Appendix A Attestation (immutable; one Reviewed per document and one ManualAssertion per proposal in this build)",
        "the recorded attestation stands; rely on it, or prepare a new proposal (a new idempotency key) to assert over",
    )))
}

/// Record a `Reviewed { against }` attestation over `document` by
/// `reviewer` (plan §9.3). Before any read: `against` is strictly ascending
/// and does not name the subject, and the capability passes the
/// [`human_reviewer`] hook and is current at the admission point. Then, in
/// one transaction: the subject and every `against` document are documents
/// this book holds, read as witnesses and verified (FA-REF-110 if absent,
/// FA-REF-085 if drifted); the reviewer is not the subject's uploader
/// (FA-REF-111); and one Attestation vertex with `ATTESTS → Document` is
/// written. Recording the same review again is the recorded outcome.
#[allow(clippy::too_many_arguments)]
pub async fn record_review<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    reviewer: VId,
    document: Oid,
    against: Vec<Oid>,
) -> Outcome<Attested> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if against.len() > fa_model::limits::MAX_EVIDENCE_PER_ENTRY
        || !against.windows(2).all(|w| w[0] < w[1])
        || against.contains(&document)
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "`against` lists at most max_evidence_per_entry documents, strictly ascending, other than the one reviewed",
            "Appendix A AttestationClaim::Reviewed { against }",
            "list each compared document once, sorted, and not the reviewed document itself",
        )));
    }
    if let Err(r) = human_reviewer(capability, reviewer, book) {
        return Ok(Err(r));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    let attestation = Attestation {
        book_id: book.book_id,
        claim: AttestationClaim::Reviewed {
            against: against.clone(),
        },
        subject: Subject::Document(document),
        principal: reviewer,
        evidence_refs: Vec::new(),
    };

    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    // Not revoked (plan §14.2): the first read, before the subject.
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    let dvid = document_vid(&document);
    let subject = match held_document(&txn, db, &policy, &document)? {
        Ok(Some(doc)) => doc,
        Ok(None) => {
            txn.abort();
            return Ok(Err(subject_refusal(
                format!(
                    "the review names document {} which this book does not hold",
                    hex(&document.0)
                ),
                "record the document with `fa document add <file> --json` and review the oid it prints",
            )));
        }
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    };
    if subject.retrieved_by == reviewer {
        txn.abort();
        return Ok(Err(self_review_refusal(&document, reviewer)));
    }
    for (i, oid) in against.iter().enumerate() {
        match held_document(&txn, db, &policy, oid)? {
            Ok(Some(_)) => {}
            Ok(None) => {
                txn.abort();
                return Ok(Err(subject_refusal(
                    format!(
                        "against[{i}] names document {} which this book does not hold",
                        hex(&oid.0)
                    ),
                    "record each compared document with `fa document add <file> --json` first, or leave it out of `against`",
                )));
            }
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        }
    }
    commit_attestation(db, ctx, book, txn, &attestation, &by, Some(dvid)).await
}

/// Record a `Confirmed { by_party, balance, as_of }` attestation over the
/// confirmation response `document` (plan §11.12, AS 2310) by `principal`:
/// what the party confirmed, as the auditor states it. Before any read: the
/// capability admits a trunk `produce` (an Agent records none) and is
/// current, and the balance is in a unit this book registers. Then, in one
/// transaction: the document is one this book holds, verified; `by_party`
/// is a party of this book; one Attestation vertex with `ATTESTS →
/// Document`. Whether the confirmation is audit-grade is judged by the
/// engagement that relies on it, from who received the document
/// ([`confirmation_received_by`]).
#[allow(clippy::too_many_arguments)]
pub async fn record_confirmation<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    principal: VId,
    document: Oid,
    by_party: VId,
    balance: Amount,
    as_of: DateDay,
) -> Outcome<Attested> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if let Err(d) = fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal,
            trunk: true,
            op: Op::Produce,
            book: book.book_id,
            legs: &[],
        },
    ) {
        return Ok(Err(crate::policy::refusal(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    if book.units.get(balance.unit).is_none() {
        return Ok(Err(Refusal::new(
            code::UNIT_UNREGISTERED,
            exit::REFUSAL,
            format!(
                "the confirmed balance's unit id {} is not registered in this book",
                balance.unit.0
            ),
            "plan §4.4 (amounts are mantissas at a registered unit's scale)",
            "state the balance in a unit registered in registries/units.toml",
        )));
    }
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    let attestation = Attestation {
        book_id: book.book_id,
        claim: AttestationClaim::Confirmed {
            by_party,
            balance,
            as_of,
        },
        subject: Subject::Document(document),
        principal,
        evidence_refs: Vec::new(),
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    match held_document(&txn, db, &policy, &document)? {
        Ok(Some(doc)) if of_kind(&policy, &doc, "Confirmation") => {}
        Ok(Some(_)) => {
            txn.abort();
            return Ok(Err(subject_refusal(
                format!(
                    "document {} is not a Confirmation document",
                    hex(&document.0)
                ),
                "attest the confirmation response itself, recorded with `fa document add <file> --kind Confirmation --json`",
            )));
        }
        Ok(None) => {
            txn.abort();
            return Ok(Err(subject_refusal(
                format!(
                    "the confirmation names document {} which this book does not hold",
                    hex(&document.0)
                ),
                "record the confirmation response with `fa document add <file> --kind Confirmation --json` and attest the oid it prints",
            )));
        }
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    }
    let is_party = txn
        .vertex(db, by_party)?
        .is_some_and(|row| row.labels.contains(&label::PARTY));
    if !is_party {
        txn.abort();
        return Ok(Err(subject_refusal(
            format!(
                "the confirming party {:032x} is not a party of this book",
                by_party.0
            ),
            "record the party first (`fa party add <party.json>`)",
        )));
    }
    commit_attestation(
        db,
        ctx,
        book,
        txn,
        &attestation,
        &by,
        Some(document_vid(&document)),
    )
    .await
}

/// Record a `Represented { claims, as_of }` attestation over the
/// representation letter `document` (plan §11.12, AS 2805) by `principal`,
/// management. Before any read: one to [`MAX_REPRESENTATION_CLAIMS`]
/// claims, each opening under the book key to text that is not blank; the
/// capability passes the [`human_reviewer`] hook (it holds `approve`, which
/// no Agent holds) and is current. Then, in one transaction: the document
/// is one this book holds, verified, and one Attestation vertex with
/// `ATTESTS → Document`.
#[allow(clippy::too_many_arguments)]
pub async fn record_representation<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    principal: VId,
    document: Oid,
    claims: Vec<Erasable<String>>,
    as_of: DateDay,
) -> Outcome<Attested> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if let Err(r) = human_reviewer(capability, principal, book) {
        return Ok(Err(r));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    let max = fa_model::limits::MAX_DESCRIPTION_BYTES;
    let readable = claims.iter().all(|c| {
        c.open(&book.seal_key, max)
            .is_ok_and(|text| !text.trim().is_empty())
    });
    if claims.is_empty() || claims.len() > MAX_REPRESENTATION_CLAIMS || !readable {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "a representation carries 1..={MAX_REPRESENTATION_CLAIMS} claims, each a statement that is not blank"
            ),
            "plan §11.12 AttestationClaim::Represented { claims[], as_of }",
            "state each representation with its own --claim <text>",
        )));
    }
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    let attestation = Attestation {
        book_id: book.book_id,
        claim: AttestationClaim::Represented { claims, as_of },
        subject: Subject::Document(document),
        principal,
        evidence_refs: Vec::new(),
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    match held_document(&txn, db, &policy, &document)? {
        Ok(Some(doc)) if of_kind(&policy, &doc, "Representation") => {}
        Ok(Some(_)) => {
            txn.abort();
            return Ok(Err(subject_refusal(
                format!(
                    "document {} is not a Representation document",
                    hex(&document.0)
                ),
                "attest the representation letter itself, recorded with `fa document add <file> --kind Representation --json`",
            )));
        }
        Ok(None) => {
            txn.abort();
            return Ok(Err(subject_refusal(
                format!(
                    "the representation names document {} which this book does not hold",
                    hex(&document.0)
                ),
                "record the representation letter with `fa document add <file> --kind Representation --json` and attest the oid it prints",
            )));
        }
        Err(r) => {
            txn.abort();
            return Ok(Err(r));
        }
    }
    commit_attestation(
        db,
        ctx,
        book,
        txn,
        &attestation,
        &by,
        Some(document_vid(&document)),
    )
    .await
}

/// The principal that received `document`, from its custody receipt (event
/// 0), if the book holds it. A confirmation is audit-grade for an engagement
/// only when its firm principal received it (AS 2310: the auditor controls
/// the confirmation process).
pub fn confirmation_received_by<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    document: &Oid,
) -> Result<Option<VId>, KernelError> {
    Ok(crate::custody::custody_chain(db, document)?
        .first()
        .and_then(|(event, _)| match &event.body {
            crate::custody::CustodyBody::Receipt { received_by, .. } if event.index == 0 => {
                Some(*received_by)
            }
            _ => None,
        }))
}

/// Whether `doc` is of the registered document kind `kind`.
fn of_kind(policy: &EvidencePolicy, doc: &crate::evidence::DocumentRecord, kind: &str) -> bool {
    policy.kind_by_name(kind).is_some_and(|k| k.tag == doc.kind)
}

/// A document this book holds, read in `txn` and verified, or `None`.
fn held_document<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    policy: &EvidencePolicy,
    oid: &Oid,
) -> Outcome<Option<crate::evidence::DocumentRecord>> {
    let Some(row) = txn.vertex(db, document_vid(oid))? else {
        return Ok(Ok(None));
    };
    match verify_row(&row, policy) {
        Ok(doc) if doc.oid() == *oid => Ok(Ok(Some(doc))),
        Ok(_) => Ok(Err(drift(oid, "the vertex holds another document"))),
        Err(why) => Ok(Err(drift(oid, &why))),
    }
}

/// Record the preparer's `ManualAssertion` over `proposal` (plan §9.2): no
/// document exists, for `reason_code`, as `statement` describes. Before any
/// read: the statement opens under the book key and is not blank; the
/// proposal is this book's; the capability is the preparer's own (an Agent
/// never writes trunk) and holds `post`; the reason is registered
/// (FA-REF-112); the class's evidence row admits an assertion (FA-REF-110);
/// the capability is current. Then one Attestation vertex at the
/// proposal's derived identity. Posting the proposal afterwards relies on
/// it, inside the posting transaction.
#[allow(clippy::too_many_arguments)]
pub async fn record_manual_assertion<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    proposal: &EntryPayload,
    reason_code: u16,
    statement: Erasable<String>,
) -> Outcome<Attested> {
    let (attestation, txn) = match admit_manual_assertion(
        db,
        ctx,
        book,
        capability,
        proposal,
        reason_code,
        statement,
    )? {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    commit_attestation(db, ctx, book, txn, &attestation, &by, None).await
}

/// [`record_manual_assertion`] as far as its staged row: the transaction holds
/// the assertion for a plan of `proposal` to read. The caller releases it;
/// nothing is recorded. `None` when the book already holds the assertion:
/// recording it again writes nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_manual_assertion<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    proposal: &EntryPayload,
    reason_code: u16,
    statement: Erasable<String>,
) -> Outcome<Option<WriteTxn>> {
    let (attestation, mut txn) = match admit_manual_assertion(
        db,
        ctx,
        book,
        capability,
        proposal,
        reason_code,
        statement,
    )? {
        Ok(admitted) => admitted,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    match stage_attestation(db, book, &mut txn, &attestation, &by, None, None)? {
        Ok(None) => Ok(Ok(Some(txn))),
        Ok(Some(_)) => {
            txn.abort();
            Ok(Ok(None))
        }
        Err(refusal) => {
            txn.abort();
            Ok(Err(refusal))
        }
    }
}

/// What [`record_manual_assertion`] checks before it writes: the assertion it
/// may record, and the transaction that witnessed the capability.
fn admit_manual_assertion<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    proposal: &EntryPayload,
    reason_code: u16,
    statement: Erasable<String>,
) -> Outcome<(Attestation, WriteTxn)> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let reasons = ReasonCodes::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    // Authorization precedes observation: the assertion is the preparer's,
    // made under the capability that will post the proposal, and runs before
    // opening the statement under the book's seal key or disclosing book_id.
    if let Err(d) = fa_policy::admit_class(
        capability,
        &fa_policy::Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op: Op::Post,
            book: book.book_id,
            legs: &[],
        },
        proposal.class,
    ) {
        return Ok(Err(crate::policy::refusal(&d)));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    let readable = statement
        .open(&book.seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
        .is_ok_and(|s| !s.trim().is_empty());
    if !readable {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a ManualAssertion's statement must be non-blank text sealed under this book's key",
            "plan §9.2 (\"no document exists because …\": the statement carries the particulars)",
            "state the particulars (who, what, when, why there is no document) and seal them with the book key",
        )));
    }
    if proposal.book_id != book.book_id {
        return Ok(Err(Refusal::new(
            code::COORDINATE,
            exit::USAGE,
            format!(
                "the proposal names book {} but this book is {}",
                proposal.book_id.to_hex(),
                book.book_id.to_hex()
            ),
            "plan §2.2 (an object belongs to exactly one book)",
            "set book_id to this book's id (fa book info --json)",
        )));
    }
    if reasons.get(MANUAL_ASSERTION_SCOPE, reason_code).is_none() {
        return Ok(Err(reason_refusal(&reasons, reason_code)));
    }
    let class_name = proposal.class.name().unwrap_or("?");
    let admits = policy
        .minimum(class_name)
        .is_some_and(|m| m.requirement == Requirement::Documents && m.manual_assertion);
    if !admits {
        return Ok(Err(subject_refusal(
            format!("class `{class_name}` does not admit a ManualAssertion in place of a document"),
            "cite a document recorded with `fa document add <file> --json`; never fabricate one",
        )));
    }
    let attestation = Attestation {
        book_id: book.book_id,
        claim: AttestationClaim::ManualAssertion {
            reason_code,
            statement,
        },
        subject: Subject::Proposal(proposal.proposal_digest()?),
        principal: proposal.principal_ref,
        evidence_refs: Vec::new(),
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    Ok(Ok((attestation, txn)))
}

/// Authority for a balance assertion (plan §9.4): the capability is its
/// holder's own, not an Agent's on trunk, and holds `reconcile`. Decided
/// from the capability alone, before any read; the analytics layer calls it
/// before it refolds the claim.
pub fn admit_reconciler(capability: &Capability, book: Id128) -> Result<(), Refusal> {
    fa_policy::admit(
        capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: Op::Reconcile,
            book,
            legs: &[],
        },
    )
    .map_err(|d| crate::policy::refusal(&d))
}

/// Commit a `RegisterEquals` attestation by the capability's holder over
/// `claim`, resting on `evidence` (documents this book holds, strictly
/// ascending). The value is the analytics layer's to verify: fa-registers'
/// `record_register_equals` refolds the claim at its own sequence before it
/// calls this, and `assertion_holds` re-verifies a stored claim by refold.
/// Here: structure, authority ([`admit_reconciler`], current at the
/// admission point), every evidence document held and verifying (FA-REF-110
/// / FA-REF-085), then the claim's identity — the same claim again is its
/// recorded outcome, different content under it is FA-REF-032.
pub async fn commit_register_equals<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    claim: RegisterEqualsClaim,
    evidence: Vec<Oid>,
) -> Outcome<Attested> {
    if !claim.within_bounds() || !citable(&evidence) {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a RegisterEquals names a period and entity of 1..=max_period_ref_bytes and its evidence once each, strictly ascending",
            "Appendix A AttestationClaim::RegisterEquals; plan §9.4",
            "fix the named field",
        )));
    }
    let cell = claim.cell_digest();
    let claim = AttestationClaim::RegisterEquals(claim);
    commit_cell_claim(db, ctx, book, capability, signer, claim, cell, evidence).await
}

/// Commit a `ClosingBalance` attestation, as [`commit_register_equals`]
/// commits a `RegisterEquals`: fa-registers' `record_closing_balance` refolds
/// the claim before it calls this.
pub async fn commit_closing_balance<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    claim: ClosingBalanceClaim,
    evidence: Vec<Oid>,
) -> Outcome<Attested> {
    if !claim.within_bounds() || !citable(&evidence) {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a ClosingBalance names an entity of 1..=max_period_ref_bytes and its evidence once each, strictly ascending",
            "Appendix A AttestationClaim::ClosingBalance; plan §9.4",
            "fix the named field",
        )));
    }
    let cell = claim.cell_digest();
    let claim = AttestationClaim::ClosingBalance(claim);
    commit_cell_claim(db, ctx, book, capability, signer, claim, cell, evidence).await
}

/// Whether `evidence` names at most the registered number of documents, once
/// each, strictly ascending.
fn citable(evidence: &[Oid]) -> bool {
    evidence.len() <= fa_model::limits::MAX_EVIDENCE_PER_ENTRY
        && evidence.windows(2).all(|w| w[0] < w[1])
}

#[allow(clippy::too_many_arguments)]
async fn commit_cell_claim<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn PrincipalSigner>,
    claim: AttestationClaim,
    cell: [u8; 32],
    evidence: Vec<Oid>,
) -> Outcome<Attested> {
    let policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    if let Err(r) = admit_reconciler(capability, book.book_id) {
        return Ok(Err(r));
    }
    if let Err(r) = crate::policy::current_at(db, book, capability)? {
        return Ok(Err(r));
    }
    let by = Attester {
        binding: binding(capability)?,
        signer,
    };
    let attestation = Attestation {
        book_id: book.book_id,
        claim,
        subject: Subject::Cell(cell),
        principal: capability.holder(),
        evidence_refs: evidence.clone(),
    };
    let txn_cx = ctx.txn();
    let txn = db.begin(&txn_cx)?;
    if let Err(r) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(r));
    }
    for (i, oid) in evidence.iter().enumerate() {
        match held_document(&txn, db, &policy, oid)? {
            Ok(Some(_)) => {}
            Ok(None) => {
                txn.abort();
                return Ok(Err(subject_refusal(
                    format!(
                        "evidence[{i}] names document {} which this book does not hold",
                        hex(&oid.0)
                    ),
                    "record the statement with `fa document add <file> --json` first and cite the oid it prints",
                )));
            }
            Err(r) => {
                txn.abort();
                return Ok(Err(r));
            }
        }
    }
    commit_attestation(db, ctx, book, txn, &attestation, &by, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn statement(text: &str, salt: u8) -> Erasable<String> {
        Erasable::seal(
            &text.to_string(),
            None,
            &SealKey([0x11; 32]),
            [salt; 32],
            [salt; 24],
        )
    }

    fn binding() -> CapabilityBinding {
        CapabilityBinding {
            profile: Profile::Human,
            capability_commitment: [0xc0; 32],
        }
    }

    #[test]
    fn both_claims_round_trip_and_the_digest_binds_every_signed_byte() {
        let review = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::Reviewed {
                against: vec![Oid([1; 32]), Oid([2; 32])],
            },
            subject: Subject::Document(Oid([9; 32])),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let manual = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::ManualAssertion {
                reason_code: 3,
                statement: statement("an oral agreement with the landlord", 4),
            },
            subject: Subject::Proposal([7; 32]),
            principal: VId(7),
            evidence_refs: Vec::new(),
        };
        for a in [&review, &manual] {
            let bytes = a.canonical_bytes(&binding()).unwrap();
            let stored = StoredAttestation::decode(&bytes).unwrap();
            assert_eq!(&stored.attestation, a);
            assert_eq!(stored.binding, binding());
            // Every signed byte is bound by the digest; the trailer (scheme,
            // profile, commitment: 34 bytes) is outside it, like a signature.
            let signed = bytes.len() - 32 - 34;
            for i in 0..signed {
                let mut t = bytes.clone();
                t[i] ^= 0x01;
                assert!(StoredAttestation::decode(&t).is_err(), "byte {i}");
            }
            assert!(StoredAttestation::decode(&bytes[..bytes.len() - 1]).is_err());
        }
        assert_ne!(review.vid(), manual.vid());
        assert_eq!(
            review.vid(),
            Some(review_vid(Id128([5; 16]), &Oid([9; 32])))
        );
        // A claim with the other claim's subject has no identity and does not decode.
        let crossed = Attestation {
            subject: Subject::Proposal([7; 32]),
            ..review.clone()
        };
        assert_eq!(crossed.vid(), None);
        assert!(StoredAttestation::decode(&crossed.canonical_bytes(&binding()).unwrap()).is_err());
    }

    /// Scheme 1 (fa-kae): the binding then the principal's signature, outside
    /// the digest. It round-trips with its signature, re-encodes to the same
    /// bytes, and is refused cut short, with a scheme byte that disagrees
    /// with its length, or with a signature scheme other than Ed25519.
    #[test]
    fn a_signed_attestation_round_trips_with_its_signature_outside_the_digest() {
        let review = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::Reviewed {
                against: vec![Oid([1; 32])],
            },
            subject: Subject::Document(Oid([9; 32])),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let signature = PrincipalSignature {
            scheme: SCHEME_ED25519,
            generation: 2,
            key_id: [0x5a; 32],
            bytes: [0xa5; 64],
        };
        let unsigned = review.canonical_bytes(&binding()).unwrap();
        let signed = review.stored_bytes(&binding(), Some(&signature)).unwrap();
        assert_eq!(signed.len(), unsigned.len() + SIGNATURE_TRAILER);
        assert_eq!(
            signed[..unsigned.len() - BINDING_TRAILER],
            unsigned[..unsigned.len() - BINDING_TRAILER],
            "the body and signed_digest are the unsigned attestation's"
        );
        let stored = StoredAttestation::decode(&signed).unwrap();
        assert_eq!(stored.attestation, review);
        assert_eq!(stored.signature, Some(signature));
        assert_eq!(stored.trailer_len(), BINDING_TRAILER + SIGNATURE_TRAILER);
        assert_eq!(stored.canonical_bytes().unwrap(), signed);
        let plain = StoredAttestation::decode(&unsigned).unwrap();
        assert_eq!(plain.signature, None);
        assert_eq!(plain.trailer_len(), BINDING_TRAILER);

        assert!(StoredAttestation::decode(&signed[..signed.len() - 1]).is_err());
        let scheme_at = unsigned.len() - BINDING_TRAILER;
        let mut zero_with_signature = signed.clone();
        zero_with_signature[scheme_at] = SCHEME_CAPABILITY;
        assert!(StoredAttestation::decode(&zero_with_signature).is_err());
        let mut one_without = unsigned.clone();
        one_without[scheme_at] = SCHEME_CAPABILITY_SIGNED;
        assert!(StoredAttestation::decode(&one_without).is_err());
        let other = PrincipalSignature {
            scheme: 2,
            ..signature
        };
        assert!(review.stored_bytes(&binding(), Some(&other)).is_err());
    }

    /// Confirmed and Represented round-trip, bind every signed byte, take
    /// their own identities over the same document, and refuse a subject
    /// that is not a document or a representation without claims.
    #[test]
    fn confirmations_and_representations_round_trip_with_their_own_identities() {
        let book = Id128([5; 16]);
        let letter = Oid([9; 32]);
        let confirmed = Attestation {
            book_id: book,
            claim: AttestationClaim::Confirmed {
                by_party: VId(77),
                balance: Amount::new(UnitId(1), -1_234_567),
                as_of: DateDay(20_600),
            },
            subject: Subject::Document(letter),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let represented = Attestation {
            book_id: book,
            claim: AttestationClaim::Represented {
                claims: vec![
                    statement("all transactions are recorded", 2),
                    statement("no fraud involving management is known", 3),
                ],
                as_of: DateDay(20_610),
            },
            subject: Subject::Document(letter),
            principal: VId(6),
            evidence_refs: Vec::new(),
        };
        for a in [&confirmed, &represented] {
            let bytes = a.canonical_bytes(&binding()).unwrap();
            let stored = StoredAttestation::decode(&bytes).unwrap();
            assert_eq!(&stored.attestation, a, "{}", a.claim.name());
            let signed = bytes.len() - 32 - 34;
            for i in 0..signed {
                let mut t = bytes.clone();
                t[i] ^= 0x01;
                assert!(StoredAttestation::decode(&t).is_err(), "byte {i}");
            }
        }
        assert_eq!(confirmed.vid(), Some(confirmed_vid(book, &letter)));
        assert_eq!(represented.vid(), Some(represented_vid(book, &letter)));
        let review = review_vid(book, &letter);
        assert_ne!(confirmed.vid(), Some(review));
        assert_ne!(represented.vid(), Some(review));
        assert_ne!(confirmed.vid(), represented.vid());
        let crossed = Attestation {
            subject: Subject::Proposal([7; 32]),
            ..confirmed.clone()
        };
        assert_eq!(crossed.vid(), None);
        assert!(StoredAttestation::decode(&crossed.canonical_bytes(&binding()).unwrap()).is_err());
        let empty = Attestation {
            claim: AttestationClaim::Represented {
                claims: Vec::new(),
                as_of: DateDay(20_610),
            },
            ..represented.clone()
        };
        assert!(StoredAttestation::decode(&empty.canonical_bytes(&binding()).unwrap()).is_err());
        // A representation re-sealed on a retry is the same statement; one
        // claim changed is not.
        let key = SealKey([0x11; 32]);
        let resealed = Attestation {
            claim: AttestationClaim::Represented {
                claims: vec![
                    statement("all transactions are recorded", 4),
                    statement("no fraud involving management is known", 5),
                ],
                as_of: DateDay(20_610),
            },
            ..represented.clone()
        };
        assert_ne!(
            resealed.signed_digest().unwrap(),
            represented.signed_digest().unwrap()
        );
        assert!(same_statement(&represented, &resealed, &key));
        let changed = Attestation {
            claim: AttestationClaim::Represented {
                claims: vec![
                    statement("all transactions are recorded", 4),
                    statement("fraud is known", 5),
                ],
                as_of: DateDay(20_610),
            },
            ..represented.clone()
        };
        assert!(!same_statement(&represented, &changed, &key));
    }

    /// Fixed vectors for both derived identities, computed by an independent
    /// single-chunk BLAKE3 written from the specification (checked against
    /// the published vectors for "" and "abc"), never by this code: a change
    /// to a domain, a part, its length prefix, or the truncation fails here.
    #[test]
    fn derived_identities_match_fixed_vectors() {
        assert_eq!(
            review_vid(Id128([5; 16]), &Oid([9; 32])),
            VId(0x1e76_2740_d45e_7b7f_cea0_8e91_3347_fbc0)
        );
        assert_eq!(
            manual_assertion_vid(Id128([5; 16]), &[7; 32]),
            VId(0xe6c5_8dbc_ed33_9374_f6b8_d767_41e8_9916)
        );
        // The two domains never collide on the same 32 bytes.
        assert_ne!(
            review_vid(Id128([5; 16]), &Oid([7; 32])),
            manual_assertion_vid(Id128([5; 16]), &[7; 32])
        );
    }

    #[test]
    fn unimplemented_claims_and_unsorted_against_do_not_decode() {
        let review = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::Reviewed {
                against: vec![Oid([1; 32])],
            },
            subject: Subject::Document(Oid([9; 32])),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let bytes = review.canonical_bytes(&binding()).unwrap();
        // The claim tag sits after the version (2) and the book (16).
        for tag in [
            claim::PREPARED,
            claim::RECONCILED,
            claim::REGISTER_EQUALS,
            claim::EXAMINED,
            claim::CUSTOM,
            11,
        ] {
            let mut t = bytes.clone();
            t[18] = tag;
            assert!(StoredAttestation::decode(&t).is_err(), "claim tag {tag}");
        }
        let exhibit = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::ExhibitMarked {
                matter: "SEC-2026-0042".into(),
                label: "Px-12".into(),
            },
            subject: Subject::Document(Oid([9; 32])),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let ex_bytes = exhibit.canonical_bytes(&binding()).unwrap();
        let ex_stored = StoredAttestation::decode(&ex_bytes).unwrap();
        assert_eq!(ex_stored.attestation, exhibit);
        assert_eq!(
            exhibit.vid(),
            Some(exhibit_mark_vid(Id128([5; 16]), "SEC-2026-0042", "Px-12"))
        );
        let unsorted = Attestation {
            claim: AttestationClaim::Reviewed {
                against: vec![Oid([2; 32]), Oid([1; 32])],
            },
            ..review
        };
        assert!(StoredAttestation::decode(&unsorted.canonical_bytes(&binding()).unwrap()).is_err());
    }

    #[test]
    fn a_resealed_statement_is_the_same_assertion_and_a_different_one_is_not() {
        let key = SealKey([0x11; 32]);
        let base = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::ManualAssertion {
                reason_code: 1,
                statement: statement("bank fee shown only on the statement", 1),
            },
            subject: Subject::Proposal([7; 32]),
            principal: VId(7),
            evidence_refs: Vec::new(),
        };
        let resealed = Attestation {
            claim: AttestationClaim::ManualAssertion {
                reason_code: 1,
                statement: statement("bank fee shown only on the statement", 2),
            },
            ..base.clone()
        };
        assert_ne!(
            base.signed_digest().unwrap(),
            resealed.signed_digest().unwrap()
        );
        assert!(same_statement(&base, &resealed, &key));
        let other_text = Attestation {
            claim: AttestationClaim::ManualAssertion {
                reason_code: 1,
                statement: statement("a different statement", 3),
            },
            ..base.clone()
        };
        assert!(!same_statement(&base, &other_text, &key));
        let other_reason = Attestation {
            claim: AttestationClaim::ManualAssertion {
                reason_code: 2,
                statement: statement("bank fee shown only on the statement", 2),
            },
            ..base.clone()
        };
        assert!(!same_statement(&base, &other_reason, &key));
        // Under a key that cannot open them, equivalence is never claimed.
        assert!(!same_statement(&base, &resealed, &SealKey([0x22; 32])));
    }

    fn register_claim(entity: Option<&str>) -> RegisterEqualsClaim {
        RegisterEqualsClaim {
            account: VId(42),
            unit_id: 1,
            period: "FY2026-P03".into(),
            entity: entity.map(str::to_string),
            mantissa: -150_000,
            as_of_effective: DateDay(20_543),
            evaluated_known_at: CommitSeq(9),
            fold_digest: [0x0f; 32],
        }
    }

    /// Fixed vectors from an independent BLAKE3 written from the
    /// specification (never from this code).
    #[test]
    fn register_cells_and_identities_match_fixed_vectors() {
        let us = register_claim(Some("US"));
        assert_eq!(
            hex(&us.cell_digest()),
            "329bf6b07163f9616f2ff4dbcf2ffe84c49cebfce39d242d9bcd44bbbfd983e1"
        );
        assert_eq!(
            hex(&register_claim(None).cell_digest()),
            "40f0ba0b79b681ac8b26032a63226bf907e9ff3453b7e57cd71f1454c3856462"
        );
        assert_eq!(
            register_equals_vid(Id128([5; 16]), &us.cell_digest(), CommitSeq(9), VId(8)),
            VId(0xdd56_1253_49ba_a52c_70e4_52ee_f692_194e)
        );
        // Another attester, another sequence: another claim.
        let cell = us.cell_digest();
        let a = register_equals_vid(Id128([5; 16]), &cell, CommitSeq(9), VId(8));
        assert_ne!(
            a,
            register_equals_vid(Id128([5; 16]), &cell, CommitSeq(9), VId(9))
        );
        assert_ne!(
            a,
            register_equals_vid(Id128([5; 16]), &cell, CommitSeq(10), VId(8))
        );
    }

    #[test]
    fn a_register_claim_round_trips_with_its_evidence_and_binds_every_byte() {
        let claim = register_claim(Some("US"));
        let a = Attestation {
            book_id: Id128([5; 16]),
            subject: Subject::Cell(claim.cell_digest()),
            claim: AttestationClaim::RegisterEquals(claim.clone()),
            principal: VId(8),
            evidence_refs: vec![Oid([1; 32]), Oid([2; 32])],
        };
        let bytes = a.canonical_bytes(&binding()).unwrap();
        let stored = StoredAttestation::decode(&bytes).unwrap();
        assert_eq!(stored.attestation, a);
        assert_eq!(
            a.vid(),
            Some(register_equals_vid(
                Id128([5; 16]),
                &claim.cell_digest(),
                CommitSeq(9),
                VId(8)
            ))
        );
        let signed = bytes.len() - 32 - 34;
        for i in 0..signed {
            let mut t = bytes.clone();
            t[i] ^= 0x01;
            assert!(StoredAttestation::decode(&t).is_err(), "byte {i}");
        }
        // A cell subject that is not the claim's own cell has no identity.
        let wrong_cell = Attestation {
            subject: Subject::Cell([0xaa; 32]),
            ..a.clone()
        };
        assert_eq!(wrong_cell.vid(), None);
        assert!(
            StoredAttestation::decode(&wrong_cell.canonical_bytes(&binding()).unwrap()).is_err()
        );
        // Unsorted evidence never decodes.
        let unsorted = Attestation {
            evidence_refs: vec![Oid([2; 32]), Oid([1; 32])],
            ..a.clone()
        };
        assert!(StoredAttestation::decode(&unsorted.canonical_bytes(&binding()).unwrap()).is_err());
        // Only a RegisterEquals rests on documents: a Reviewed with evidence
        // never decodes.
        let review = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::Reviewed {
                against: Vec::new(),
            },
            subject: Subject::Document(Oid([9; 32])),
            principal: VId(8),
            evidence_refs: vec![Oid([1; 32])],
        };
        assert!(StoredAttestation::decode(&review.canonical_bytes(&binding()).unwrap()).is_err());
        // Bounds: an empty or oversized period is out of bounds.
        assert!(
            !RegisterEqualsClaim {
                period: String::new(),
                ..claim.clone()
            }
            .within_bounds()
        );
        assert!(
            !RegisterEqualsClaim {
                entity: Some("x".repeat(33)),
                ..claim
            }
            .within_bounds()
        );
    }

    fn closing_claim(entity: Option<&str>) -> ClosingBalanceClaim {
        ClosingBalanceClaim {
            account: VId(42),
            entity: entity.map(str::to_string),
            balance: Amount::new(UnitId(1), -150_000),
            as_of_effective: DateDay(20_543),
            evaluated_known_at: CommitSeq(9),
            fold_digest: [0x0f; 32],
        }
    }

    /// Fixed vectors from the `b3sum` program over hand-framed bytes (never
    /// from this code); fa-verify pins the same cells.
    #[test]
    fn closing_balance_cells_and_identities_match_fixed_vectors() {
        for (entity, cell, vid) in [
            (
                Some("US"),
                "95fbcb4c72ba08b54d3ca274bffef1c3a9ff5d4b83f5c255f5e419b4ddda30c4",
                0x1cab_e5cb_b066_3a9b_7740_6489_fd08_09a8,
            ),
            (
                None,
                "77e9bea597b5181b2ea54206018627942781f76aaf1aebf4b31010cb65ba49bd",
                0xcaa7_da64_e224_8784_bd0c_ee87_c9ea_265d,
            ),
        ] {
            let claim = closing_claim(entity);
            assert_eq!(hex(&claim.cell_digest()), cell);
            let a = Attestation {
                book_id: Id128([5; 16]),
                subject: Subject::Cell(claim.cell_digest()),
                claim: AttestationClaim::ClosingBalance(claim),
                principal: VId(8),
                evidence_refs: Vec::new(),
            };
            assert_eq!(a.vid(), Some(VId(vid)), "{entity:?}");
        }
        // A closing balance and a period's movement never share a cell.
        assert_ne!(
            closing_claim(Some("US")).cell_digest(),
            register_claim(Some("US")).cell_digest()
        );
    }

    #[test]
    fn a_closing_claim_round_trips_and_binds_every_byte_day_and_entity() {
        for entity in [Some("US"), None] {
            let claim = closing_claim(entity);
            let a = Attestation {
                book_id: Id128([5; 16]),
                subject: Subject::Cell(claim.cell_digest()),
                claim: AttestationClaim::ClosingBalance(claim.clone()),
                principal: VId(8),
                evidence_refs: vec![Oid([1; 32]), Oid([2; 32])],
            };
            let bytes = a.canonical_bytes(&binding()).unwrap();
            assert_eq!(StoredAttestation::decode(&bytes).unwrap().attestation, a);
            let signed = bytes.len() - 32 - 34;
            for i in 0..signed {
                let mut t = bytes.clone();
                t[i] ^= 0x01;
                assert!(StoredAttestation::decode(&t).is_err(), "byte {i}");
            }
            // The subject is the claim's own account, unit, entity and day.
            for other in [
                ClosingBalanceClaim {
                    as_of_effective: DateDay(20_542),
                    ..claim.clone()
                },
                ClosingBalanceClaim {
                    entity: Some("DE".into()),
                    ..claim.clone()
                },
                ClosingBalanceClaim {
                    account: VId(43),
                    ..claim.clone()
                },
                ClosingBalanceClaim {
                    balance: Amount::new(UnitId(2), -150_000),
                    ..claim.clone()
                },
            ] {
                let moved = Attestation {
                    claim: AttestationClaim::ClosingBalance(other),
                    ..a.clone()
                };
                assert_eq!(moved.vid(), None);
                let bytes = moved.canonical_bytes(&binding()).unwrap();
                assert!(StoredAttestation::decode(&bytes).is_err());
            }
        }
        for entity in [String::new(), "x".repeat(33)] {
            let claim = closing_claim(Some(&entity));
            assert!(!claim.within_bounds());
            let a = Attestation {
                book_id: Id128([5; 16]),
                subject: Subject::Cell(claim.cell_digest()),
                claim: AttestationClaim::ClosingBalance(claim),
                principal: VId(8),
                evidence_refs: Vec::new(),
            };
            let bytes = a.canonical_bytes(&binding()).unwrap();
            assert!(StoredAttestation::decode(&bytes).is_err(), "{entity:?}");
        }
    }

    #[test]
    fn same_statement_rejects_different_evidence_refs_or_book_id() {
        let key = SealKey([0x11; 32]);
        let claim = register_claim(Some("US"));
        let base = Attestation {
            book_id: Id128([5; 16]),
            subject: Subject::Cell(claim.cell_digest()),
            claim: AttestationClaim::RegisterEquals(claim),
            principal: VId(8),
            evidence_refs: vec![Oid([1; 32])],
        };
        assert!(same_statement(&base, &base, &key));
        let other_evidence = Attestation {
            evidence_refs: vec![Oid([2; 32])],
            ..base.clone()
        };
        assert!(
            !same_statement(&base, &other_evidence, &key),
            "different evidence_refs must be a conflict, not an idempotent match"
        );
        let other_book = Attestation {
            book_id: Id128([6; 16]),
            ..base.clone()
        };
        assert!(!same_statement(&base, &other_book, &key));
    }

    #[test]
    fn decode_rejects_out_of_bounds_register_equals_and_self_referencing_review() {
        let claim = register_claim(Some("US"));
        for bad_claim in [
            RegisterEqualsClaim {
                period: String::new(),
                ..claim.clone()
            },
            RegisterEqualsClaim {
                entity: Some(String::new()),
                ..claim
            },
        ] {
            let a = Attestation {
                book_id: Id128([5; 16]),
                subject: Subject::Cell(bad_claim.cell_digest()),
                claim: AttestationClaim::RegisterEquals(bad_claim),
                principal: VId(8),
                evidence_refs: vec![Oid([1; 32])],
            };
            let bytes = a.canonical_bytes(&binding()).unwrap();
            assert!(
                StoredAttestation::decode(&bytes).is_err(),
                "out-of-bounds RegisterEquals must fail decode"
            );
        }

        let doc = Oid([9; 32]);
        let self_review = Attestation {
            book_id: Id128([5; 16]),
            claim: AttestationClaim::Reviewed {
                against: vec![Oid([1; 32]), doc],
            },
            subject: Subject::Document(doc),
            principal: VId(8),
            evidence_refs: Vec::new(),
        };
        let bytes = self_review.canonical_bytes(&binding()).unwrap();
        assert!(
            StoredAttestation::decode(&bytes).is_err(),
            "self-referencing Reviewed must fail decode"
        );
    }
}
