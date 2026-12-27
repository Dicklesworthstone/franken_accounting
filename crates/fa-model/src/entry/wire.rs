//! Canonical wire constants, entry classifications, legs, origins, and tags
//! for [`super::EntryPayload`] (`fa-r8zg.5`).

use core::fmt;

use fa_money::{Amount, Side, UnitId};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::canon::{DecodeError, EncodeError, Reader, Writer, strictly_ascending};
use crate::erasable::{Canonical, Erasable, EraseError, SealKey};
use crate::ids::{EntryRef, Oid, PeriodRef};
use crate::limits::*;

pub const SCHEMA_MAJOR: u16 = 1;
/// Durable scope-aware entry format major (`fa-0hs4.18`): positional
/// `effective_date` is encoded as `opt(DateDay)` on the wire so Book-scoped
/// controls carry neither a posting date nor an `effective_period`, while
/// Period-scoped entries require a posting date. Historical major-1 entries
/// retain their exact wire bytes and digests without reinterpreting legacy
/// Book-control dates as proven historical applicability.
pub const SCHEMA_MAJOR_SCOPE_AWARE: u16 = 2;
/// The highest additive minor this reader understands in full. Minor 0 is
/// the original layout; minor 1 appends the extension block, and minor 2
/// admits the named proportional-post basis, and minor 3 admits the
/// prior-period-adjustment source period. Minor 4 admits allocated FX carrying
/// values and their exact settlement releases; minor 5 admits law-bound lot
/// disposal and its recorded-version account policy; minor 6 admits
/// source-bound finite asset charges and their exact reversals. Minor 7 binds
/// case disclosures to their immutable Post and retained statement comparisons.
/// Minor 8 admits the immutable reviewed CloseRun task graph. Minor 9 binds
/// explicit base-unit receipt/payment differences to their complete legs.
/// Minor 10 binds explicit net-cash differences on source-bound FX settlements.
/// Minor 11 retains approved, versioned cash-flow classification policy bodies.
/// Minor 12 binds atomic native intercompany pairs to their complete entry.
/// A writer may emit any minor ≤ this; bytes at a higher minor decode with
/// their unknown extension tags preserved and skipped.
pub const SCHEMA_MINOR: u16 = 12;
/// The first minor whose layout carries the trailing extension block.
pub const EXTENSIONS_MINOR: u16 = 1;
pub const PROPOSAL_DIGEST_DOMAIN: &[u8] = b"fa:entry-proposal:v1";
pub const ENTRY_DIGEST_DOMAIN: &[u8] = b"fa:entry:v1";
pub const SEMANTIC_DIGEST_DOMAIN: &[u8] = b"fa:entry-semantic:v1";
/// Extension tag 1, `fa:balancing:v1` (plan §5.5): the balancing request of
/// a two-leg entry — `leg: u16 LE ‖ requested mantissa: i128 LE` (18 bytes).
/// The legs carry the amount that moved; the identity of the post binds this
/// request (fa-journal `limit::post_balancing`).
pub const BALANCING_EXTENSION: u16 = 1;
/// Extension tag 2, `fa:auto-reverse:v1` (plan §7.6, Appendix B `Accrue` /
/// `Defer`): an `Adjusting` entry's scheduled reversal —
/// `reverse_on: i32 LE (DateDay) ‖ rule: u8` (5 bytes; rule 1 = exact
/// negation). The proposal digest covers it, so the original approvals bind
/// the date and the rule (fa-journal `schedule`).
pub const AUTO_REVERSE_EXTENSION: u16 = 2;
/// Extension tag 3, `fa:effective-date-basis:v1` (plan §7.7): how a
/// kernel-minted entry's effective date was derived from an instant —
/// `policy: u8 ‖ tick_ref: u128 LE` (17 bytes; policy 1 = Utc). Only the
/// kernel records it, on scheduled reversals.
pub const DATE_BASIS_EXTENSION: u16 = 3;
/// Extension tag 4, `fa:legal-hold-scope:v1` (plan §8.5; fa-txf): a
/// `HoldControl` entry's scope beside its `HoldEvent`, which carries only the
/// scope's digest. On a Place: `0u8 ‖ list(u128 subject)`, strictly
/// ascending, or, for a book-scope Place, `2u8 ‖ u64 through` (every entry,
/// document and party recorded at or before `through`; fa-k07b). On a
/// Release: `1u8 ‖ u128 hold`, the Place it releases.
pub const LEGAL_HOLD_SCOPE_EXTENSION: u16 = 4;
/// Extension tag 5, `fa:allocation-posting:v1` (plan §6.3; fa-joq): an
/// `Allocation` entry's computation binding — the driver basis's canonical
/// bytes, law digest and basis digest
/// (`registries/object_schemas/allocation.toml`). fa-journal `allocation`
/// interprets it in full. Format v2 binds an ordered destination account and
/// dimension map; v1 retains its original shared-dimension encoding.
pub const ALLOCATION_EXTENSION: u16 = 5;
/// Extension tag 6, `fa:event-ref:v1` (plan §4.1 `Event`, §4.5, FA-INV-05,
/// bead `fa-f3bo`): binds an `EntryProposal` to a committed REA `Event`
/// vertex — `event_vid: u128 LE ‖ event_digest: [u8; 32]` (48 bytes).
pub const EVENT_REF_EXTENSION: u16 = 6;
/// Extension tag 7, `fa:capability-body:v1` (plan §14.2, bead fa-v62): the
/// canonical bytes of the capability a `PolicyControl` issuance journals.
/// Its `CapabilityEvent.commitment` is the commitment of exactly these bytes,
/// so the kernel derives an issued token's caveats from the journal, never
/// from the presenter.
pub const CAPABILITY_BODY_EXTENSION: u16 = 7;
/// Extension tag 8, `fa:draft-body:v1` (plan §15.2, Appendix A `DraftSet`,
/// bead fa-s7x): a draft's immutable body on its `DraftControl` Open
/// record — `u16 version ‖ book_id[16] ‖ str name ‖ u128 owner_principal`.
pub const DRAFT_BODY_EXTENSION: u16 = 8;
/// Extension tag 9, `fa:draft-intent` (bead fa-s7x): one planned intent
/// on a draft's `DraftControl` Plan record — `u16 version ‖ bytes
/// post_intent ‖ bytes capability`: the intent's canonical bytes and the
/// planner's capability, which its promotion replays. Version 2 appends the
/// exact resolved Entry digest `[32]` reviewed in ordered draft rehearsal;
/// version 3 also appends `bytes resolved_entry`, preserving the original
/// target for dependent retries after discard or availability drift. Empty
/// resolved bytes denote the Entry exactly sealed from the retained proposal
/// and approvals (no plan certificate), verified against the retained digest.
/// Version 4 retains an atomic batch as `u16 4 | bytes batch_key | list(bytes
/// v3_member)`: one ordered group of reviewed intents under one capability.
/// Every member is appended by the same control publication; promotion still
/// replays the complete draft in order. Version 5 retains a dedicated atomic
/// correction as `u16 5 | bytes v3_reversal | bytes v3_replacement`: the same
/// target and planner, exact reviewed entries, and native paired publication.
/// Versions 1--4 keep their original encoding.
pub const DRAFT_INTENT_EXTENSION: u16 = 9;
/// Extension tag 10, `fa:scenario-body:v1` (plan §15.2, Appendix B
/// `ForkScenario`, bead fa-k07b): a scenario's immutable body on its
/// `ScenarioControl` Open record — `u16 version ‖ book_id[16] ‖ str name ‖
/// u128 owner_principal ‖ u64 fork_at ‖ u8 has_from ‖ [i32 from_day]`.
pub const SCENARIO_BODY_EXTENSION: u16 = 10;
/// Extension tag 11, `fa:scenario-intent:v1` (bead fa-k07b): one
/// counterfactual intent on a scenario's `ScenarioControl` Plan record —
/// `u16 version ‖ bytes post_intent ‖ bytes capability`. It never posts to
/// trunk; every materialization posts it into a scratch replay.
pub const SCENARIO_INTENT_EXTENSION: u16 = 11;
/// Extension tag 12, the intrinsic YearEndClose v1 source and routing basis.
/// The kernel recomputes its complete fold on every Closing admission.
pub const YEAR_END_CLOSE_EXTENSION: u16 = 12;
/// Extension tag 13, `fa:production-profile:v1` (plan §13.2, Appendix A
/// `ProductionProfile`, bead fa-6l9): a matter's immutable production
/// profile on its `ProductionControl` Open record — `u16 version ‖
/// book_id[16] ‖ str matter ‖ str bates_prefix ‖ u64 first_bates ‖ u8
/// load_file_format ‖ opt oid protective_order`.
pub const PRODUCTION_PROFILE_EXTENSION: u16 = 13;
/// Extension tag 14, `fa:production-bates:v1` (bead fa-6l9): the Bates ranges
/// one `ProductionControl` Produce record assigns in its matter — `u16
/// version ‖ str matter ‖ list(oid document ‖ [32] doc_commit ‖ u64 start ‖
/// u64 end ‖ u8 designation)`, in production order.
pub const PRODUCTION_BATES_EXTENSION: u16 = 14;
/// Extension tag 15, `fa:statement-issuance:v1` (plan §12.5, Appendix A
/// `StatementIssuance`, bead fa-wrrw): what one `IssuanceControl` record
/// says left the entity — `u16 version ‖ book_id[16] ‖ str period ‖ [32]
/// definition_digest ‖ str definition_name ‖ u32 definition_version ‖ [32]
/// certificate ‖ u64 certified_at ‖ u8 issued_to ‖ opt oid document`.
pub const STATEMENT_ISSUANCE_EXTENSION: u16 = 15;
/// Extension tag 16, the complete source and route basis for intrinsic
/// period-end FX revaluation. New native admissions reproduce this basis.
pub const FX_REVALUATION_EXTENSION: u16 = 16;
/// Extension tag 17, `fa:engagement:v1` (plan §11.12, Appendix A
/// `Engagement`, bead fa-zgn): an engagement's immutable profile on its
/// `EngagementControl` Open record — `u16 version ‖ book_id[16] ‖ str
/// engagement ‖ u8 kind ‖ u128 firm_principal ‖ list(str period) ‖ u32 unit
/// ‖ i128 overall ‖ i128 performance ‖ i128 clearly_trivial ‖ opt i32
/// report_release_day ‖ [32] capability_commitment`.
pub const ENGAGEMENT_PROFILE_EXTENSION: u16 = 17;
/// Extension tag 18, `fa:proposed-adjustment:v1` (bead fa-zgn): the draft
/// correcting entry one `EngagementControl` Propose record journals — `u16
/// version ‖ str engagement ‖ u32 ordinal ‖ i32 effective_day ‖ list(u8
/// side ‖ u128 account ‖ u32 unit ‖ i128 mantissa)`, balanced per unit; its
/// description rides the record's sealed description. It never posts.
pub const PROPOSED_ADJUSTMENT_EXTENSION: u16 = 18;
/// Extension tag 19, `fa:restatement-case:v1` (plan §8.3, Appendix A
/// `RestatementCase`, bead fa-75j4): a case's immutable body on its
/// `CaseControl` Open record — `u16 version ‖ book_id[16] ‖ u32 ordinal ‖
/// u8 kind ‖ list(str period) ‖ opt oid narrative ‖ opt (i32 day ‖ oid
/// authority)`.
pub const RESTATEMENT_CASE_EXTENSION: u16 = 19;
/// Extension tag 20, `fa:case-determination:v1` (bead fa-75j4): the
/// determination a `CaseControl` Determine record journals — `u16 version
/// ‖ i32 day ‖ oid authority`.
pub const CASE_DETERMINATION_EXTENSION: u16 = 20;
/// Extension tag 21, `fa:case-rehearsal:v1` (bead fa-75j4): the rehearsal a
/// `CaseControl` Rehearse record journals — `u16 version ‖ str scenario ‖
/// [32] certificate ‖ u64 fork_at ‖ list(str period) ‖ list(u128 plan)`:
/// the scenario the correction was rehearsed on, the digest of its retained
/// diff certificate, the trunk sequence it forked at, the periods the diff
/// covers and the scenario's Plan records it covers, in planning order.
pub const CASE_REHEARSAL_EXTENSION: u16 = 21;
/// Extension tag 22, `fa:case-approval:v1` (bead fa-75j4): the effect
/// manifest a `CaseControl` Approve record's approvals bind — `u16 version
/// ‖ u128 case ‖ [32] body digest ‖ [32] rehearsal digest ‖ list(u128 plan ‖
/// [32] intent digest ‖ u128 planner)`.
pub const CASE_APPROVAL_EXTENSION: u16 = 22;
/// Extension tag 23, `fa:case-member:v1` (bead fa-75j4): on a posting entry
/// a restatement case posts, the case and the Plan record it derives from —
/// `u16 version ‖ u32 case ordinal ‖ u128 plan record`. Only the kernel's
/// derivation of an Approved case's manifest entry carries it.
pub const CASE_MEMBER_EXTENSION: u16 = 23;
/// Extension tag 24, `fa:case-posted:v1` (bead fa-75j4): the entries a
/// `CaseControl` Post record names — `u16 version ‖ list(u128 plan ‖ u128
/// entry ‖ [32] entry digest)`, in manifest order.
pub const CASE_POSTED_EXTENSION: u16 = 24;
/// Extension tag 25, `fa:case-disclosure:v1|v2` (beads fa-75j4, fa-0hs4.7): on a
/// `CaseControl` Disclose record, the Disclosure document the case is
/// disclosed in and the Reviewed attestation over it — `u16 version ‖
/// [32] document oid ‖ u128 attestation`. Version 2 appends the committed Post
/// entry/sequence and a bounded sorted list of statement comparison digests.
pub const CASE_DISCLOSURE_EXTENSION: u16 = 25;
pub const CASE_DISCLOSURE_SCHEMA_MINOR: u16 = 7;
/// Extension tag 26, `fa:documentation-completion:v1` (plan §11.12, AS
/// 1215.15, bead fa-zgn): on an `EngagementControl` Complete record, the
/// report release date and the documentation completion date — `u16
/// version ‖ i32 report_release_day ‖ i32 completion_day`.
pub const DOCUMENTATION_COMPLETION_EXTENSION: u16 = 26;
/// Extension tag 27, `fa:prior-period-error:v1` (plan §8.2, §11.12, bead
/// fa-zgn): an `Adjusting` entry that corrects an immaterial prior-period
/// error in the current period, without a case, and the earlier period the
/// error belongs to — `u16 version ‖ str calendar ‖ str period code`. The
/// proposal digest covers it; the summary of uncorrected misstatements
/// counts the entry's effect on current-period income (SAB 108 rollover).
pub const PRIOR_PERIOD_ERROR_EXTENSION: u16 = 27;
/// Extension tag 28, `fa:engagement-carry-forward:v1|v2` (plan §11.12, SAB 108,
/// bead fa-zgn): on an `EngagementControl` CarryForward record, the prior
/// engagement whose uncorrected misstatements carry into this one, and the
/// auditor's statement of which of them reversed through this period's
/// income and which an out-of-period correction here corrected — `u16
/// version ‖ u128 prior engagement ‖ list(u32 turned-around ordinal) ‖
/// list(u32 corrected ordinal)`, each list strictly ascending, disjoint.
/// Version 2 appends turned-around and corrected lists of `u128 originating
/// engagement ‖ u32 original ordinal` for inherited items. Bare ordinals
/// continue to address only the immediate prior's own proposals; qualified
/// sources are disjoint from each other and from those bare aliases.
pub const ENGAGEMENT_CARRY_FORWARD_EXTENSION: u16 = 28;

/// Extension tag 29, the approved fixed template and execution capability of a
/// monthly recurring schedule (plan §7.6). The whole body is approval-bound.
pub const RECURRING_SCHEDULE_EXTENSION: u16 = 29;
/// Extension tag 30, the complete canonical external-detail Workpaper whose
/// gross account/unit/dimension/side fold this Original summary posts.
pub const EXTERNAL_SUBLEDGER_EXTENSION: u16 = 30;
/// Extension tag 31, a kernel-minted recurring occurrence: version, schedule,
/// zero-based occurrence index and the committed TimeEvidence tick.
pub const RECURRING_OCCURRENCE_EXTENSION: u16 = 31;
/// `fa:rule-inputs:v1`: a rule-derived entry's inputs in Canon's canonical
/// bytes (`fa_canon::encode_inputs`), so its derivation can be re-run
/// (plan §10.3, FA-INV-05 `rule-reproduction`).
pub const RULE_INPUTS_EXTENSION: u16 = 32;
/// Extension tag 33, `fa:obligation-maturity:v1|v2` (plan §11.6, beads
/// fa-5dpd / fa-0hs4.13): when an entry's open items fall due. Version 1
/// admits credit obligations only; version 2 also admits debit receivables
/// ([`crate::obligation::InlineObligationTerms`]). Both are validated against
/// the legs by [`crate::obligation::validate_terms`].
pub const OBLIGATION_MATURITY_EXTENSION: u16 = 33;
/// Extension tag 34, `fa:valuation-adjustment:v1` (plan §11.6, bead fa-8j3g):
/// explicit dated valuation inputs this entry carries
/// ([`crate::valuation::InlineValuationTerms`]); validated by
/// [`crate::valuation::validate_terms`].
pub const VALUATION_ADJUSTMENT_EXTENSION: u16 = 34;

/// Extension 35, `fa:proportional-post:v1`: the exact named law and rate
/// of a Resolution(Posts), recomputed against its authenticated hold.
pub const PROPORTIONAL_POST_EXTENSION: u16 = 35;
pub const PROPORTIONAL_POST_SCHEMA_MINOR: u16 = 2;

/// Extension 36, `fa:prior-period-adjustment:v1`: the historical period
/// whose error a case corrects through opening retained earnings. The
/// marker also rides an Original/Adjusting scenario template, so the
/// rehearsal and the case's approved derivation bind the same period.
pub const PRIOR_PERIOD_ADJUSTMENT_EXTENSION: u16 = 36;
/// Extension 37 retains the historical-cost and allocated valuation relief
/// of each source-bound FX settlement component, including exact reversals.
pub const FX_SETTLEMENT_VALUATION_EXTENSION: u16 = 37;
pub const FX_ITEM_CARRYING_SCHEMA_MINOR: u16 = 4;
/// Source-bound disposal under the account's journaled lot policy (plan §6.5).
pub const LOT_DISPOSAL_EXTENSION: u16 = 38;
pub const LOT_DISPOSAL_SCHEMA_MINOR: u16 = 5;
/// Source-bound cumulative depreciation or amortization under an immutable
/// acquisition schedule. Only Adjusting charges and exact Reversals carry it.
pub const ASSET_CHARGE_EXTENSION: u16 = 39;
pub const ASSET_CHARGE_SCHEMA_MINOR: u16 = 6;
/// Extension tag 40, the bounded immutable `fa:close-run:v1` definition on
/// a CloseControl Open record. Native task effects are separate controls.
pub const CLOSE_RUN_EXTENSION: u16 = 40;
pub const CLOSE_RUN_SCHEMA_MINOR: u16 = 8;
/// Extension 41 binds the explicit cash, applying and reason-typed difference
/// legs of a base-unit receipt/payment; exact reversals preserve the marker.
pub const APPLICATION_TERMS_EXTENSION: u16 = 41;
pub const APPLICATION_TERMS_SCHEMA_MINOR: u16 = 9;
/// Extension 42 opts affected source-bound FX settlement components into the
/// version-2 complete net-cash and explicit difference-pair profile.
pub const FX_SETTLEMENT_TERMS_EXTENSION: u16 = 42;
pub const FX_SETTLEMENT_TERMS_SCHEMA_MINOR: u16 = 10;
/// Immutable, reviewed cash-flow classification on its own PolicyControl.
pub const CASH_FLOW_POLICY: u16 = 43;
pub const CASH_FLOW_POLICY_MINOR: u16 = 11;
/// Complete reciprocal base-unit leg pairs, published atomically in one entry.
pub const INTERCOMPANY_PAIRS_EXTENSION: u16 = 44;
pub const INTERCOMPANY_PAIRS_SCHEMA_MINOR: u16 = 12;
/// Extension 45 (`fa:fx-carrying-transfer:v1`): binds a foreign-currency
/// Reclassification (`CarryingTransfer`, FX law 12) to its source leg,
/// carrying basis, prefix `known_at`, and exact native/functional amounts moved
/// and remaining (`fa-r8zg.27`).
pub const FX_CARRYING_TRANSFER_EXTENSION: u16 = 45;
/// Extension 46 (`fa:asset-disposal:v1`): binds a fixed-asset disposal (full,
/// partial, scrap, or trade-in) or its exact Reversal to its immutable schedule
/// and journal-derived derecognition/gain-loss amounts (`fa-r8zg.40`).
pub const ASSET_DISPOSAL_EXTENSION: u16 = 46;
/// Extension 47 (`fa:asset-impairment:v1`): binds a fixed-asset impairment
/// write-down or IFRS impairment reversal (or its exact Reversal) to its
/// immutable schedule, reporting framework, and memo document (`fa-r8zg.40`).
pub const ASSET_IMPAIRMENT_EXTENSION: u16 = 47;
/// Extension 48 (`fa:document-claim:v1`): binds a numbered document identity or
/// `(event, rule_name)` derivation to its place action and optional
/// `--allow-duplicate` reason (`fa-r8zg.38`).
pub const DOCUMENT_CLAIM_EXTENSION: u16 = 48;
/// Extension 49 (`fa:engagement-procedure-run:v1`): a forensic procedure's
/// retained certificate in an engagement's index, and whether the run had
/// anything to test (`fa-r8zg.42`).
pub const ENGAGEMENT_PROCEDURE_RUN_EXTENSION: u16 = 49;
/// Extension tag 50, `fa:sample-draw:v1` (bead fa-r8zg.54): the audit
/// sample one `EngagementControl` Draw record journals before any of its
/// items is shown, its parameters fixed and its seed committed to — `u16
/// version ‖ str engagement ‖ u128 account ‖ opt i32 as_of ‖ u64 population
/// sequence ‖ [32] population digest ‖ u8 method ‖ [32] seed commitment ‖
/// u32 confidence ‖ u32 max tainting ‖ u32 unit ‖ i128 limit ‖ opt (i128
/// tolerable ‖ i128 expected)`. Neither the stated seed nor the auditor's secret is in it.
pub const SAMPLE_DRAW_EXTENSION: u16 = 50;
pub const PRIOR_PERIOD_ADJUSTMENT_SCHEMA_MINOR: u16 = 3;

const FX_CARRYING_TRANSFER_FORMAT: &[u8] = b"fa:fx-carrying-transfer:v1";

/// Source-bound carrying-transfer basis embedded on extension 45 of a
/// foreign-currency `Reclassification` (`CarryingTransfer`, FX law 12; `fa-r8zg.27`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxCarryingTransferBasis {
    pub source_entry: EntryRef,
    pub source_ordinal: u16,
    pub known_at: u64,
    pub basis_digest: [u8; 32],
    pub source_remaining_native: i128,
    pub source_remaining_base: i128,
    pub moved_native: i128,
    /// Historical functional cost moved between the foreign-currency accounts
    /// (carried on legs 0 and 1).
    pub moved_historical_base: i128,
    /// Signed accumulated valuation adjustment moved between the source and
    /// destination FX revaluation routes' valuation accounts (carried on legs
    /// 2 and 3 when non-zero).
    pub moved_valuation_base: i128,
    /// Total functional carrying value moved (`moved_historical_base + moved_valuation_base`).
    pub moved_base: i128,
    pub remaining_after_native: i128,
    pub remaining_after_base: i128,
    /// Source FX revaluation route valuation account (present iff `moved_valuation_base != 0`).
    pub source_valuation_account: Option<VId>,
    /// Destination FX revaluation route valuation account (present iff `moved_valuation_base != 0`).
    pub destination_valuation_account: Option<VId>,
}

impl FxCarryingTransferBasis {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(FX_CARRYING_TRANSFER_FORMAT);
        self.source_entry.encode(&mut w);
        w.u16(self.source_ordinal)
            .u64(self.known_at)
            .fixed(&self.basis_digest)
            .fixed(&self.source_remaining_native.to_le_bytes())
            .fixed(&self.source_remaining_base.to_le_bytes())
            .fixed(&self.moved_native.to_le_bytes())
            .fixed(&self.moved_historical_base.to_le_bytes())
            .fixed(&self.moved_valuation_base.to_le_bytes())
            .fixed(&self.moved_base.to_le_bytes())
            .fixed(&self.remaining_after_native.to_le_bytes())
            .fixed(&self.remaining_after_base.to_le_bytes())
            .opt(self.source_valuation_account.as_ref(), |w, vid| {
                w.u128(vid.0);
            })
            .opt(self.destination_valuation_account.as_ref(), |w, vid| {
                w.u128(vid.0);
            });
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.fixed::<{ FX_CARRYING_TRANSFER_FORMAT.len() }>("fx_carrying_transfer.format")?
            .as_slice()
            != FX_CARRYING_TRANSFER_FORMAT
        {
            return Err(r.invalid("fx_carrying_transfer.format"));
        }
        let source_entry = EntryRef::decode(&mut r)?;
        let source_ordinal = r.u16("fx_carrying_transfer.source_ordinal")?;
        let known_at = r.u64("fx_carrying_transfer.known_at")?;
        let basis_digest = r.fixed::<32>("fx_carrying_transfer.basis_digest")?;
        let source_remaining_native =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.source_remaining_native")?);
        let source_remaining_base =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.source_remaining_base")?);
        let moved_native = i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.moved_native")?);
        let moved_historical_base =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.moved_historical_base")?);
        let moved_valuation_base =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.moved_valuation_base")?);
        let moved_base = i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.moved_base")?);
        let remaining_after_native =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.remaining_after_native")?);
        let remaining_after_base =
            i128::from_le_bytes(r.fixed::<16>("fx_carrying_transfer.remaining_after_base")?);
        let source_valuation_account =
            r.opt("fx_carrying_transfer.source_valuation_account", |r| {
                r.u128("fx_carrying_transfer.source_valuation_account")
                    .map(VId)
            })?;
        let destination_valuation_account =
            r.opt("fx_carrying_transfer.destination_valuation_account", |r| {
                r.u128("fx_carrying_transfer.destination_valuation_account")
                    .map(VId)
            })?;
        let has_val_routes =
            source_valuation_account.is_some() && destination_valuation_account.is_some();
        let no_val_routes =
            source_valuation_account.is_none() && destination_valuation_account.is_none();
        if source_remaining_native <= 0
            || source_remaining_base < 0
            || moved_native <= 0
            || moved_native > source_remaining_native
            || moved_historical_base < 0
            || moved_historical_base.checked_add(moved_valuation_base) != Some(moved_base)
            || moved_base < 0
            || moved_base > source_remaining_base
            || remaining_after_native != source_remaining_native - moved_native
            || remaining_after_base != source_remaining_base - moved_base
            || (moved_valuation_base == 0 && !no_val_routes)
            || (moved_valuation_base != 0 && !has_val_routes)
        {
            return Err(r.invalid("fx_carrying_transfer.bounds"));
        }
        r.finish()?;
        Ok(Self {
            source_entry,
            source_ordinal,
            known_at,
            basis_digest,
            source_remaining_native,
            source_remaining_base,
            moved_native,
            moved_historical_base,
            moved_valuation_base,
            moved_base,
            remaining_after_native,
            remaining_after_base,
            source_valuation_account,
            destination_valuation_account,
        })
    }
}

/// The immutable source-period claim of a prior-period adjustment.
/// Accounting admission checks the period, case and retained-earnings
/// accounts; this codec checks only its bounded, versioned representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorPeriodAdjustment {
    pub relates_to: PeriodRef,
}

impl PriorPeriodAdjustment {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(1);
        self.relates_to.encode(&mut w);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.u16("prior_period_adjustment.version")? != 1 {
            return Err(r.invalid("prior_period_adjustment.version"));
        }
        let relates_to = PeriodRef::decode(&mut r)?;
        if relates_to.calendar.is_empty() || relates_to.code.is_empty() {
            return Err(r.invalid("prior_period_adjustment.relates_to"));
        }
        r.finish()?;
        Ok(Self { relates_to })
    }
}

/// Extension tags this reader understands. A payload at a higher
/// `schema_minor` may carry others; they are preserved and skipped.
pub const KNOWN_EXTENSION_TAGS: &[u16] = &[
    BALANCING_EXTENSION,
    AUTO_REVERSE_EXTENSION,
    DATE_BASIS_EXTENSION,
    LEGAL_HOLD_SCOPE_EXTENSION,
    ALLOCATION_EXTENSION,
    EVENT_REF_EXTENSION,
    CAPABILITY_BODY_EXTENSION,
    DRAFT_BODY_EXTENSION,
    DRAFT_INTENT_EXTENSION,
    SCENARIO_BODY_EXTENSION,
    SCENARIO_INTENT_EXTENSION,
    YEAR_END_CLOSE_EXTENSION,
    PRODUCTION_PROFILE_EXTENSION,
    PRODUCTION_BATES_EXTENSION,
    STATEMENT_ISSUANCE_EXTENSION,
    FX_REVALUATION_EXTENSION,
    FX_SETTLEMENT_VALUATION_EXTENSION,
    ENGAGEMENT_PROFILE_EXTENSION,
    PROPOSED_ADJUSTMENT_EXTENSION,
    RESTATEMENT_CASE_EXTENSION,
    CASE_DETERMINATION_EXTENSION,
    CASE_REHEARSAL_EXTENSION,
    CASE_APPROVAL_EXTENSION,
    CASE_MEMBER_EXTENSION,
    CASE_POSTED_EXTENSION,
    CASE_DISCLOSURE_EXTENSION,
    DOCUMENTATION_COMPLETION_EXTENSION,
    PRIOR_PERIOD_ERROR_EXTENSION,
    ENGAGEMENT_CARRY_FORWARD_EXTENSION,
    RECURRING_SCHEDULE_EXTENSION,
    EXTERNAL_SUBLEDGER_EXTENSION,
    RECURRING_OCCURRENCE_EXTENSION,
    RULE_INPUTS_EXTENSION,
    OBLIGATION_MATURITY_EXTENSION,
    VALUATION_ADJUSTMENT_EXTENSION,
    PROPORTIONAL_POST_EXTENSION,
    PRIOR_PERIOD_ADJUSTMENT_EXTENSION,
    LOT_DISPOSAL_EXTENSION,
    ASSET_CHARGE_EXTENSION,
    CLOSE_RUN_EXTENSION,
    APPLICATION_TERMS_EXTENSION,
    FX_SETTLEMENT_TERMS_EXTENSION,
    CASH_FLOW_POLICY,
    INTERCOMPANY_PAIRS_EXTENSION,
    FX_CARRYING_TRANSFER_EXTENSION,
    ASSET_DISPOSAL_EXTENSION,
    ASSET_IMPAIRMENT_EXTENSION,
    DOCUMENT_CLAIM_EXTENSION,
    ENGAGEMENT_PROCEDURE_RUN_EXTENSION,
    SAMPLE_DRAW_EXTENSION,
];

// ---------------------------------------------------------------------------
// Entry classes (registries/entry_classes.toml, compiled)
// ---------------------------------------------------------------------------

/// Whether an entry operates at Book scope (undated control record) or Period
/// scope (monetary posting or period-scoped transition; plan §7.1, `fa-0hs4.18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntryScope {
    Book,
    Period,
}

/// A registered entry class tag. The constants mirror
/// `registries/entry_classes.toml`; `code_classes_match_registry` is the gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryClass(pub u16);

impl EntryClass {
    pub const ORIGINAL: Self = Self(1);
    pub const PENDING: Self = Self(2);
    pub const RESOLUTION: Self = Self(3);
    pub const REVERSAL: Self = Self(4);
    pub const REPLACEMENT: Self = Self(5);
    pub const RECLASSIFICATION: Self = Self(6);
    pub const ADJUSTING: Self = Self(7);
    pub const CLOSING: Self = Self(8);
    pub const ALLOCATION: Self = Self(9);
    pub const REVALUATION: Self = Self(10);
    pub const ELIMINATION: Self = Self(11);
    pub const MIGRATION: Self = Self(12);
    pub const REVISION: Self = Self(13);
    pub const RESTATEMENT: Self = Self(14);
    pub const PRIOR_PERIOD_ADJUSTMENT: Self = Self(15);
    pub const PERIOD_CONTROL: Self = Self(16);
    pub const SCHEMA_CONTROL: Self = Self(17);
    pub const POLICY_CONTROL: Self = Self(18);
    pub const TIME_CONTROL: Self = Self(19);
    pub const SWEEP_CONTROL: Self = Self(20);
    pub const SCHEDULE_CONTROL: Self = Self(21);
    /// A `MigrationRun`'s lifecycle (plan §8.6): Open, Finalize, Abandon.
    pub const MIGRATION_CONTROL: Self = Self(22);
    /// An `ImportRun` receipt (plan §9.3): book-scoped, undated.
    pub const IMPORT_CONTROL: Self = Self(23);
    /// A legal hold or its release (plan §8.5): book-scoped, undated.
    pub const HOLD_CONTROL: Self = Self(24);
    /// A `DraftSet`'s lifecycle (plan §15.2): Open, Plan, Promote, Discard.
    /// Book-scoped, undated; nothing in a draft is a trunk entry.
    pub const DRAFT_CONTROL: Self = Self(25);
    /// A `Scenario`'s lifecycle (plan §15.2, bead fa-k07b): Open, Plan,
    /// Discard. Book-scoped, undated; a scenario never posts to trunk.
    pub const SCENARIO_CONTROL: Self = Self(26);
    /// A matter's litigation production (plan §13.2, bead fa-6l9): Open (its
    /// `ProductionProfile`), Produce (the Bates ranges a production assigns).
    /// Book-scoped, undated; a Bates number is never reassigned.
    pub const PRODUCTION_CONTROL: Self = Self(27);
    /// A statement package leaving the entity (plan §12.5, bead fa-wrrw):
    /// one `StatementIssuance` per record. Book-scoped, undated; an issuance
    /// is never withdrawn, and the first one per period is what `AS
    /// ORIGINALLY REPORTED` reads.
    pub const ISSUANCE_CONTROL: Self = Self(28);
    /// An audit engagement's mechanics (plan §11.12, bead fa-zgn): Open (its
    /// `Engagement` with stated materiality parameters), Propose (a draft
    /// correcting entry), Book (the committed entry that corrects it), Pass
    /// (left uncorrected, with its reason). Book-scoped, undated; nothing
    /// in it alters a committed amount.
    pub const ENGAGEMENT_CONTROL: Self = Self(29);
    /// A `RestatementCase`'s life cycle (plan §8.3, bead fa-75j4): Open,
    /// Determine, and the later Rehearse, Approve, Post, Disclose, Close.
    /// Book-scoped, undated; the case makes a material correction legal.
    pub const CASE_CONTROL: Self = Self(30);
    /// A close run and its task completion history (plan §7.5).
    /// Book-scoped, undated; native posting and period controls carry effects.
    pub const CLOSE_CONTROL: Self = Self(31);

    /// `(tag, name, is_control)` for every registered class.
    pub const ALL: &[(u16, &str, bool)] = &[
        (1, "Original", false),
        (2, "Pending", false),
        (3, "Resolution", false),
        (4, "Reversal", false),
        (5, "Replacement", false),
        (6, "Reclassification", false),
        (7, "Adjusting", false),
        (8, "Closing", false),
        (9, "Allocation", false),
        (10, "Revaluation", false),
        (11, "Elimination", false),
        (12, "Migration", false),
        (13, "Revision", false),
        (14, "Restatement", false),
        (15, "PriorPeriodAdjustment", false),
        (16, "PeriodControl", true),
        (17, "SchemaControl", true),
        (18, "PolicyControl", true),
        (19, "TimeControl", true),
        (20, "SweepControl", true),
        (21, "ScheduleControl", true),
        (22, "MigrationControl", true),
        (23, "ImportControl", true),
        (24, "HoldControl", true),
        (25, "DraftControl", true),
        (26, "ScenarioControl", true),
        (27, "ProductionControl", true),
        (28, "IssuanceControl", true),
        (29, "EngagementControl", true),
        (30, "CaseControl", true),
        (31, "CloseControl", true),
    ];

    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        Self::ALL
            .iter()
            .find(|(t, _, _)| *t == self.0)
            .map(|(_, n, _)| *n)
    }

    #[must_use]
    pub fn is_registered(self) -> bool {
        self.name().is_some()
    }

    #[must_use]
    pub fn is_control(self) -> bool {
        Self::ALL.iter().any(|(t, _, c)| *t == self.0 && *c)
    }

    /// Whether posted legs of this class carry open-item balances (plan §5.7;
    /// cross-checked against `registries/entry_classes.toml` by
    /// `code_classes_match_registry`).
    ///
    /// Control classes, `Pending` holds (which reserve without posting), and
    /// `Reversal` entries (which negate their target rather than opening a
    /// new item) do not carry open items; all other registered posting
    /// classes do when they carry legs.
    #[must_use]
    pub fn carries_open_items(self) -> bool {
        self.is_registered()
            && !self.is_control()
            && !matches!(self, Self::PENDING | Self::REVERSAL)
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(_, n, _)| *n == name)
            .map(|(t, _, _)| Self(*t))
    }

    /// Registered scope for control classes (`Period` for `PeriodControl`,
    /// `Book` for all other registered control classes, `None` for posting or
    /// unregistered classes; plan §7.1, `fa-0hs4.18`).
    #[must_use]
    pub fn control_scope(self) -> Option<fa_registry::ControlScope> {
        if !self.is_control() {
            return None;
        }
        if self == Self::PERIOD_CONTROL {
            Some(fa_registry::ControlScope::Period)
        } else {
            Some(fa_registry::ControlScope::Book)
        }
    }

    /// Whether this class is a registered Book-scoped control class.
    #[must_use]
    pub fn is_book_scoped_control(self) -> bool {
        self.control_scope() == Some(fa_registry::ControlScope::Book)
    }
}

// ---------------------------------------------------------------------------
// Control kinds (the [[control_kind]] table of registries/entry_classes.toml)
// ---------------------------------------------------------------------------

/// A registered `EntryOrigin::Control.control_kind`: the act that minted a
/// control record (fa-g23). The constants mirror the `[[control_kind]]` rows
/// of `registries/entry_classes.toml` (`code_control_kinds_match_registry`
/// is the gate). The id is private: outside this crate a kind exists only
/// as a registered constant, an origin naming an unregistered id does not
/// decode, and `entry_mirrors` refuses to stage a record whose kind mints
/// another class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ControlKind(u16);

impl ControlKind {
    pub const CHART_INSTALL: Self = Self(1);
    pub const PERIOD_TRANSITION: Self = Self(2);
    pub const POLICY_ACTIVATION: Self = Self(3);
    pub const TIME_TICK: Self = Self(4);
    pub const SCHEDULE_CANCEL: Self = Self(5);
    pub const IMPORT_RUN: Self = Self(6);
    pub const LEGAL_HOLD: Self = Self(7);
    pub const CAPABILITY_REVOCATION: Self = Self(8);
    pub const MIGRATION_RUN: Self = Self(9);
    pub const CAPABILITY_ISSUANCE: Self = Self(10);
    pub const DRAFT_TRANSITION: Self = Self(11);
    pub const SCENARIO_TRANSITION: Self = Self(12);
    pub const PERIOD_CREATION: Self = Self(13);
    pub const PRODUCTION_TRANSITION: Self = Self(14);
    pub const STATEMENT_ISSUANCE: Self = Self(15);
    pub const ENGAGEMENT_TRANSITION: Self = Self(16);
    pub const CASE_TRANSITION: Self = Self(17);
    pub const RECURRING_SCHEDULE: Self = Self(18);
    /// A Canon rule version activated from a date (plan §10.3, fa-c34).
    pub const RULE_ACTIVATION: Self = Self(19);
    /// One generation of a principal's signing-key chain (plan §14.5,
    /// fa-kae).
    pub const PRINCIPAL_KEY: Self = Self(20);
    pub const CLOSE_TRANSITION: Self = Self(21);

    /// Every registered kind: `(kind, name, the control class it mints)`.
    pub const ALL: &'static [(Self, &'static str, EntryClass)] = &[
        (
            Self::CHART_INSTALL,
            "chart_install",
            EntryClass::SCHEMA_CONTROL,
        ),
        (
            Self::PERIOD_TRANSITION,
            "period_transition",
            EntryClass::PERIOD_CONTROL,
        ),
        (
            Self::POLICY_ACTIVATION,
            "policy_activation",
            EntryClass::POLICY_CONTROL,
        ),
        (Self::TIME_TICK, "time_tick", EntryClass::TIME_CONTROL),
        (
            Self::SCHEDULE_CANCEL,
            "schedule_cancel",
            EntryClass::SCHEDULE_CONTROL,
        ),
        (Self::IMPORT_RUN, "import_run", EntryClass::IMPORT_CONTROL),
        (Self::LEGAL_HOLD, "legal_hold", EntryClass::HOLD_CONTROL),
        (
            Self::CAPABILITY_REVOCATION,
            "capability_revocation",
            EntryClass::POLICY_CONTROL,
        ),
        (
            Self::MIGRATION_RUN,
            "migration_run",
            EntryClass::MIGRATION_CONTROL,
        ),
        (
            Self::CAPABILITY_ISSUANCE,
            "capability_issuance",
            EntryClass::POLICY_CONTROL,
        ),
        (
            Self::DRAFT_TRANSITION,
            "draft_transition",
            EntryClass::DRAFT_CONTROL,
        ),
        (
            Self::SCENARIO_TRANSITION,
            "scenario_transition",
            EntryClass::SCENARIO_CONTROL,
        ),
        (
            Self::PERIOD_CREATION,
            "period_creation",
            EntryClass::SCHEMA_CONTROL,
        ),
        (
            Self::PRODUCTION_TRANSITION,
            "production_transition",
            EntryClass::PRODUCTION_CONTROL,
        ),
        (
            Self::STATEMENT_ISSUANCE,
            "statement_issuance",
            EntryClass::ISSUANCE_CONTROL,
        ),
        (
            Self::ENGAGEMENT_TRANSITION,
            "engagement_transition",
            EntryClass::ENGAGEMENT_CONTROL,
        ),
        (
            Self::CASE_TRANSITION,
            "case_transition",
            EntryClass::CASE_CONTROL,
        ),
        (
            Self::RECURRING_SCHEDULE,
            "recurring_schedule",
            EntryClass::SCHEDULE_CONTROL,
        ),
        (
            Self::RULE_ACTIVATION,
            "rule_activation",
            EntryClass::POLICY_CONTROL,
        ),
        (
            Self::PRINCIPAL_KEY,
            "principal_key",
            EntryClass::POLICY_CONTROL,
        ),
        (
            Self::CLOSE_TRANSITION,
            "close_transition",
            EntryClass::CLOSE_CONTROL,
        ),
    ];

    /// The registered kind with this id, if any.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(k, _, _)| k.0 == id)
            .map(|(k, _, _)| *k)
    }

    #[must_use]
    pub fn id(self) -> u16 {
        self.0
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(k, _, _)| *k == self)
            .map_or("", |(_, n, _)| *n)
    }

    /// The control class this kind mints.
    #[must_use]
    pub fn class(self) -> Option<EntryClass> {
        Self::ALL
            .iter()
            .find(|(k, _, _)| *k == self)
            .map(|(_, _, c)| *c)
    }

    /// Registered Book/Period scope of this control kind (`fa-0hs4.18`).
    #[must_use]
    pub fn scope(self) -> fa_registry::ControlScope {
        match self.class().and_then(EntryClass::control_scope) {
            Some(scope) => scope,
            None => fa_registry::ControlScope::Book,
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryError {
    Decode(DecodeError),
    Encode(EncodeError),
    /// A structural rule the payload violates; `what` names the field and `why` the rule.
    Invalid {
        what: &'static str,
        why: &'static str,
    },
    /// `unit_totals` does not equal the fold over the legs.
    TotalsMismatch,
    /// A sum of leg mantissas overflowed `i128`.
    Overflow,
    /// A stored digest does not match its recomputation.
    DigestMismatch {
        which: &'static str,
    },
    /// The encoded payload exceeds `max_entry_bytes`.
    TooLarge {
        bytes: usize,
        max: usize,
    },
    /// A sealed field could not be opened for the semantic transcript.
    Sealed(EraseError),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "{e}"),
            Self::Encode(e) => write!(f, "{e}"),
            Self::Invalid { what, why } => write!(f, "`{what}`: {why}"),
            Self::TotalsMismatch => write!(f, "unit_totals do not equal the fold over the legs"),
            Self::Overflow => write!(f, "a sum of leg amounts overflowed"),
            Self::DigestMismatch { which } => write!(f, "{which} does not match its recomputation"),
            Self::TooLarge { bytes, max } => {
                write!(f, "payload is {bytes} bytes; max_entry_bytes is {max}")
            }
            Self::Sealed(e) => write!(f, "sealed field: {e}"),
        }
    }
}

impl core::error::Error for EntryError {}

impl From<DecodeError> for EntryError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for EntryError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

pub(super) fn invalid(what: &'static str, why: &'static str) -> EntryError {
    EntryError::Invalid { what, why }
}

// ---------------------------------------------------------------------------
// Encoding sinks: the wire form, or the private semantic transcript
// ---------------------------------------------------------------------------

/// How erasable fields are written. `Wire` writes their committed bytes;
/// `Plain` opens each one under `key` and writes the plaintext instead,
/// recording the first failure. `Plain` output exists only in memory.
pub(super) enum Sink<'a> {
    Wire,
    Plain {
        key: &'a SealKey,
        failed: Option<EraseError>,
    },
}

impl Sink<'_> {
    pub(super) fn erasable<T: Canonical>(&mut self, w: &mut Writer, e: &Erasable<T>, max: usize) {
        match self {
            Self::Wire => e.encode(w),
            Self::Plain { key, failed } => match e.open(key, max) {
                Ok(v) => {
                    // The subject context is part of the meaning: the same
                    // plaintext under two subjects is two different requests.
                    w.u8(1).opt(e.subject_ref().as_ref(), |w, s| {
                        w.u128(s.0);
                    });
                    v.write_canonical(w);
                }
                Err(err) => {
                    if failed.is_none() {
                        *failed = Some(err);
                    }
                }
            },
        }
    }

    /// The document claim in `bytes` with its reasons opened: a repeated
    /// command seals the same words afresh and must still be the same
    /// request. `None` on the wire and for every other extension, whose bytes
    /// say all there is.
    pub(super) fn opened_claim(&mut self, tag: u16, bytes: &[u8]) -> Option<Vec<u8>> {
        if tag != DOCUMENT_CLAIM_EXTENSION || matches!(self, Self::Wire) {
            return None;
        }
        crate::DocumentClaimExtension::decode(bytes)
            .ok()?
            .write(|w, reason| {
                self.erasable(w, reason, crate::document_claim::MAX_DOCUMENT_REASON_BYTES);
            })
            .ok()
    }
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

pub(super) fn encode_amount(w: &mut Writer, a: &Amount) {
    w.u32(a.unit.0).i128(a.mantissa);
}

pub(super) fn decode_amount(r: &mut Reader<'_>) -> Result<Amount, DecodeError> {
    Ok(Amount::new(
        UnitId(r.u32("amount.unit")?),
        r.i128("amount.mantissa")?,
    ))
}

pub(super) fn encode_oid(w: &mut Writer, o: &Oid) {
    w.fixed(&o.0);
}

pub(super) fn decode_oid(r: &mut Reader<'_>, what: &'static str) -> Result<Oid, DecodeError> {
    Ok(Oid(r.fixed(what)?))
}

pub(super) fn encode_day(w: &mut Writer, d: &DateDay) {
    w.i32(d.0);
}

pub(super) fn decode_day(r: &mut Reader<'_>, what: &'static str) -> Result<DateDay, DecodeError> {
    Ok(DateDay(r.i32(what)?))
}

/// A settlement application target (plan §5.3 `settles`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settlement {
    pub target: EntryRef,
    pub ordinal: u16,
    pub amount: Amount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegPayload {
    pub side: Side,
    pub account_ref: VId,
    pub amount: Amount,
    pub base_amount: Option<Amount>,
    /// Sorted strictly by dimension id.
    pub dimension_set: Vec<(u32, VId)>,
    pub memo: Option<Erasable<String>>,
    pub settles: Vec<Settlement>,
}

impl LegPayload {
    #[must_use]
    pub fn simple(side: Side, account_ref: VId, amount: Amount) -> Self {
        Self {
            side,
            account_ref,
            amount,
            base_amount: None,
            dimension_set: Vec::new(),
            memo: None,
            settles: Vec::new(),
        }
    }

    pub(super) fn encode(&self, w: &mut Writer, sink: &mut Sink<'_>) {
        w.u8(match self.side {
            Side::Debit => 0,
            Side::Credit => 1,
        })
        .u128(self.account_ref.0);
        encode_amount(w, &self.amount);
        w.opt(self.base_amount.as_ref(), encode_amount)
            .list(&self.dimension_set, |w, (d, v)| {
                w.u32(*d).u128(v.0);
            });
        match &self.memo {
            None => {
                w.u8(0);
            }
            Some(m) => {
                w.u8(1);
                sink.erasable(w, m, MAX_MEMO_BYTES);
            }
        }
        w.list(&self.settles, |w, s| {
            s.target.encode(w);
            w.u16(s.ordinal);
            encode_amount(w, &s.amount);
        });
    }

    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let side = match r.u8("leg.side")? {
            0 => Side::Debit,
            1 => Side::Credit,
            t => return Err(r.bad_tag("leg.side", t)),
        };
        let account_ref = VId(r.u128("leg.account_ref")?);
        let amount = decode_amount(r)?;
        let base_amount = r.opt("leg.base_amount", decode_amount)?;
        let dimension_set = r.list(MAX_DIMENSIONS_PER_LEG, "leg.dimension_set", |r| {
            Ok((r.u32("dimension.id")?, VId(r.u128("dimension.value")?)))
        })?;
        if !strictly_ascending(&dimension_set, |(d, _)| *d) {
            return Err(r.unsorted("leg.dimension_set"));
        }
        let memo = r.opt("leg.memo", |r| Erasable::decode(r, MAX_MEMO_BYTES))?;
        let settles = r.list(MAX_SETTLES_PER_LEG, "leg.settles", |r| {
            Ok(Settlement {
                target: EntryRef::decode(r)?,
                ordinal: r.u16("settles.ordinal")?,
                amount: decode_amount(r)?,
            })
        })?;
        Ok(Self {
            side,
            account_ref,
            amount,
            base_amount,
            dimension_set,
            memo,
            settles,
        })
    }

    pub(super) fn validate(&self) -> Result<(), EntryError> {
        // Plan §4.4: a leg moves a positive amount. A negative one is the
        // other side; a zero one moves nothing and is never a journaled fact.
        if self.amount.mantissa <= 0 {
            return Err(invalid(
                "leg.amount",
                "a leg mantissa is positive: swap the side instead of a negative amount, and drop a zero leg",
            ));
        }
        if self.base_amount.is_some_and(|b| b.mantissa < 0) {
            return Err(invalid(
                "leg.base_amount",
                "a base mantissa is non-negative",
            ));
        }
        if self.dimension_set.len() > MAX_DIMENSIONS_PER_LEG
            || !strictly_ascending(&self.dimension_set, |(d, _)| *d)
        {
            return Err(invalid(
                "leg.dimension_set",
                "must be strictly ascending by dimension id and within max_dimensions_per_leg",
            ));
        }
        if self.settles.len() > MAX_SETTLES_PER_LEG {
            return Err(invalid("leg.settles", "exceeds max_settles_per_leg"));
        }
        if self.settles.iter().any(|s| s.amount.mantissa < 0) {
            return Err(invalid(
                "leg.settles",
                "a settlement amount is non-negative",
            ));
        }
        if self.memo.as_ref().is_some_and(|m| !m.fits(MAX_MEMO_BYTES)) {
            return Err(invalid("leg.memo", "exceeds max_memo_bytes"));
        }
        Ok(())
    }
}

/// Per-unit sums over the legs (redundant, verified).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitTotal {
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Residual {
    pub leg_ordinal: u16,
    pub amount: Amount,
}

/// Functional-currency totals under the entry's FX law (plan §5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseTotals {
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
    pub fx_law_oid: Oid,
    /// Sorted.
    pub rate_doc_oids: Vec<Oid>,
    pub residual: Option<Residual>,
}

/// Where the entry came from. The dry-run plan certificate is *not* here: it
/// is computed over `proposal_digest` and therefore binds in the envelope.
// The Migration variant carries three sealed fields; payloads are decoded
// once and held by value, so the size difference is not worth a Box.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryOrigin {
    Intent {
        intent_oid: Oid,
        intent_kind: u16,
    },
    Rule {
        rule_version_oid: Oid,
        event_ref: VId,
        inputs_digest: [u8; 32],
    },
    Migration {
        run_ref: VId,
        source_system: String,
        source_id: Erasable<String>,
        source_recorded_at_ns: Option<i64>,
        source_entered_by: Option<Erasable<String>>,
        source_approved_by: Option<Erasable<String>>,
        batch_oid: Oid,
    },
    Control {
        control_kind: ControlKind,
        spec_body_digest: [u8; 32],
    },
    Sweep {
        sweep_kind: u8,
        tick_evidence_oid: Oid,
    },
    /// A scheduled effect (plan §7.6): the schedule it executes and what
    /// triggered it. Tag 5, additive: authorship travels through the
    /// schedule's lineage, never through the minted entry's principal.
    Schedule {
        schedule_ref: VId,
        trigger: ScheduleTrigger,
    },
}

/// What triggered a scheduled effect (plan §7.6 rules (a) and (b)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScheduleTrigger {
    /// The first sweep tick whose civil date reached the scheduled date.
    Sweep { tick_ref: VId },
    /// The `Open` transition of the scheduled date's period.
    OpenPeriod { transition_ref: VId },
}

impl EntryOrigin {
    pub(super) fn encode(&self, w: &mut Writer, sink: &mut Sink<'_>) {
        match self {
            Self::Intent {
                intent_oid,
                intent_kind,
            } => {
                w.u8(0);
                encode_oid(w, intent_oid);
                w.u16(*intent_kind);
            }
            Self::Rule {
                rule_version_oid,
                event_ref,
                inputs_digest,
            } => {
                w.u8(1);
                encode_oid(w, rule_version_oid);
                w.u128(event_ref.0).fixed(inputs_digest);
            }
            Self::Migration {
                run_ref,
                source_system,
                source_id,
                source_recorded_at_ns,
                source_entered_by,
                source_approved_by,
                batch_oid,
            } => {
                w.u8(2).u128(run_ref.0).str(source_system);
                sink.erasable(w, source_id, MAX_EXTERNAL_ID_BYTES);
                w.opt(source_recorded_at_ns.as_ref(), |w, v| {
                    w.i64(*v);
                });
                for field in [source_entered_by, source_approved_by] {
                    match field {
                        None => {
                            w.u8(0);
                        }
                        Some(e) => {
                            w.u8(1);
                            sink.erasable(w, e, MAX_EXTERNAL_ID_BYTES);
                        }
                    }
                }
                encode_oid(w, batch_oid);
            }
            Self::Control {
                control_kind,
                spec_body_digest,
            } => {
                w.u8(3).u16(control_kind.id()).fixed(spec_body_digest);
            }
            Self::Sweep {
                sweep_kind,
                tick_evidence_oid,
            } => {
                w.u8(4).u8(*sweep_kind);
                encode_oid(w, tick_evidence_oid);
            }
            Self::Schedule {
                schedule_ref,
                trigger,
            } => {
                w.u8(5).u128(schedule_ref.0);
                match trigger {
                    ScheduleTrigger::Sweep { tick_ref } => {
                        w.u8(0).u128(tick_ref.0);
                    }
                    ScheduleTrigger::OpenPeriod { transition_ref } => {
                        w.u8(1).u128(transition_ref.0);
                    }
                }
            }
        }
    }

    pub(super) fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8("origin.tag")? {
            0 => Self::Intent {
                intent_oid: decode_oid(r, "origin.intent_oid")?,
                intent_kind: r.u16("origin.intent_kind")?,
            },
            1 => Self::Rule {
                rule_version_oid: decode_oid(r, "origin.rule_version_oid")?,
                event_ref: VId(r.u128("origin.event_ref")?),
                inputs_digest: r.fixed("origin.inputs_digest")?,
            },
            2 => Self::Migration {
                run_ref: VId(r.u128("origin.run_ref")?),
                source_system: r.str(MAX_SYSTEM_BYTES, "origin.source_system")?.to_string(),
                source_id: Erasable::decode(r, MAX_EXTERNAL_ID_BYTES)?,
                source_recorded_at_ns: r.opt("origin.source_recorded_at", |r| {
                    r.i64("origin.source_recorded_at")
                })?,
                source_entered_by: r.opt("origin.source_entered_by", |r| {
                    Erasable::decode(r, MAX_EXTERNAL_ID_BYTES)
                })?,
                source_approved_by: r.opt("origin.source_approved_by", |r| {
                    Erasable::decode(r, MAX_EXTERNAL_ID_BYTES)
                })?,
                batch_oid: decode_oid(r, "origin.batch_oid")?,
            },
            3 => Self::Control {
                control_kind: {
                    let id = r.u16("origin.control_kind")?;
                    ControlKind::from_id(id).ok_or_else(|| r.invalid("origin.control_kind"))?
                },
                spec_body_digest: r.fixed("origin.spec_body_digest")?,
            },
            4 => Self::Sweep {
                sweep_kind: r.u8("origin.sweep_kind")?,
                tick_evidence_oid: decode_oid(r, "origin.tick_evidence_oid")?,
            },
            5 => Self::Schedule {
                schedule_ref: VId(r.u128("origin.schedule_ref")?),
                trigger: match r.u8("origin.trigger")? {
                    0 => ScheduleTrigger::Sweep {
                        tick_ref: VId(r.u128("origin.tick_ref")?),
                    },
                    1 => ScheduleTrigger::OpenPeriod {
                        transition_ref: VId(r.u128("origin.transition_ref")?),
                    },
                    t => return Err(r.bad_tag("origin.trigger", t)),
                },
            },
            t => return Err(r.bad_tag("origin.tag", t)),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// The posted sub-vector is `Entry.legs`; `source_ordinals` is parallel to
    /// it and names, strictly ascending, the original pending leg each posted
    /// leg draws down (plan §5.4).
    Posts {
        source_ordinals: Vec<u16>,
    },
    Voids,
    Expires {
        at_tick: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub timeout_ns: Option<u64>,
    pub resolution_of: Option<EntryRef>,
    pub disposition: Option<Disposition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupersessionKind {
    Reverses = 1,
    Replaces = 2,
    Reclassifies = 3,
    Revises = 4,
    Restates = 5,
    Resolves = 6,
}

impl SupersessionKind {
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Reverses,
            2 => Self::Replaces,
            3 => Self::Reclassifies,
            4 => Self::Revises,
            5 => Self::Restates,
            6 => Self::Resolves,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Supersession {
    pub target: EntryRef,
    pub kind: SupersessionKind,
    pub reason_code: u16,
}

/// A provenance-closure head: a document with its public commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EvidenceRef {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub role: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalId {
    pub system: String,
    pub id: Erasable<String>,
}

/// The storable scalar subset a tag may hold, under FrankenAccounting's own
/// codec so the durable format never tracks the substrate's scalar encoding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TagValue {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Canonical for TagValue {
    fn write_canonical(&self, w: &mut Writer) {
        match self {
            Self::Null => {
                w.u8(0);
            }
            Self::Bool(b) => {
                w.u8(1).bool(*b);
            }
            Self::Int(i) => {
                w.u8(2).i64(*i);
            }
            Self::Text(s) => {
                w.u8(3).str(s);
            }
            Self::Bytes(b) => {
                w.u8(4).bytes(b);
            }
        }
    }

    fn read_canonical(r: &mut Reader<'_>, max: usize) -> Result<Self, DecodeError> {
        Ok(match r.u8("tag.kind")? {
            0 => Self::Null,
            1 => Self::Bool(r.bool("tag.bool")?),
            2 => Self::Int(r.i64("tag.int")?),
            3 => Self::Text(r.str(max.min(MAX_TAG_TEXT_BYTES), "tag.text")?.to_string()),
            4 => Self::Bytes(r.bytes(max.min(MAX_TAG_BYTES_VALUE), "tag.bytes")?.to_vec()),
            t => return Err(r.bad_tag("tag.kind", t)),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    pub key: String,
    pub value: Erasable<TagValue>,
}
