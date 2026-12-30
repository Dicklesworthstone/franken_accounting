//! Multi-currency FX valuation, rate documents, period-end revaluation, and
//! realized FX settlement (plan §5.2, §5.3, §6.4; bead `fa-s3c`;
//! `FA-INV-01.base`, `FA-INV-01.base-residual`, `FA-INV-01.realized-fx`).
//!
//! Every FX conversion names a registered law from `registries/fx_laws.toml`.
//! Laws that apply a quote cite content-addressed `Rate` documents (`kind = 11`,
//! `role = 3`) in the entry's provenance closure. The posting kernel recomputes the
//! functional-currency (`base_unit`) valuation inside the posting transaction
//! that witnesses the rate documents:
//! - Under `SpotClose` and `PeriodAverage`, each legal entity's legs are
//!   valued via [`fa_money::value_legs`] and any rounding residual is
//!   absorbed into the largest converted leg on the deficient side within
//!   that entity, within the law's exact bound (`FA-INV-01.base`,
//!   `FA-INV-01.base-residual`).
//! - Under `PeriodEndRevaluation`, a `Revaluation` entry adjusts functional
//!   carrying value at period close citing a `PeriodClose` rate document.
//! - Under `SettlementCarryingBasis`, realized FX on settlement posts through
//!   paired conversion account legs whose functional-currency (`base_amount`)
//!   debits and credits net to zero (`FA-INV-01.realized-fx`).
//! - Under `SettlementSpotCarrying`, same-unit foreign cash and all other
//!   legs are independently valued from current Settlement quotes without
//!   residual absorption. Each foreign application must reproduce its
//!   journal-derived RemainingCarryingValue relief at commit.
//! - Under `YearEndCloseCarrying`, closing transfers exact recorded native and
//!   functional balances to equity. Its saved source prefix supplies the
//!   carrying amounts; it introduces no rate or conversion residual.
//! - `TranslationCurrentRate` and `RemeasurementTemporal` remain readable in
//!   retained history, but their caller-input calculators do not establish a
//!   native posting basis. Fresh claims are refused until the kernel can
//!   reproduce their complete source populations and cumulative adjustments.

use std::collections::BTreeMap;

use asupersync::Cx;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    BaseTotals, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef,
    FxCarryingTransferBasis, Id128, LegPayload, Oid, Reader, Residual, Supersession,
    SupersessionKind, Writer, domain_digest,
};
use fa_money::rate::{ArithmeticBudget, BudgetLimits};
use fa_money::valuation::{LegValue, ValuationError, value_legs};
use fa_money::{Amount, Rate, RoundingLaw, Side, UnitId, UnitRegistry};
use fa_registry::FxLaws;
use fa_time::{DateDay, PeriodDef};
use fgdb::{Database, VertexRow, WriteTxn};
use fgdb_types::{CommitSeq, VId};

use crate::evidence::{Document, DocumentRecord, Storage, doc_commit, document_oid, document_vid};
use crate::genesis::{BookSpec, unit_code};
use crate::refusal::{Outcome, Refusal, code, exit};

/// Registered `Document.kind` tag for `Rate` (`registries/evidence_policy.toml`).
pub const RATE_DOCUMENT_KIND: u8 = 11;
/// Registered `EvidenceRef.role` tag for `Rate` (`registries/evidence_policy.toml`).
pub const RATE_EVIDENCE_ROLE: u8 = 3;
/// Canonical wire header for `FxRateDocument` payloads.
pub const RATE_DOC_MAGIC: &[u8; 11] = b"FA-FX-RATE\0";
/// Current schema version for `FxRateDocument`.
pub const RATE_DOC_VERSION: u16 = 1;
/// Maximum byte length of `FxRateDocument::source`.
pub const MAX_RATE_SOURCE_BYTES: usize = 128;

const FX_LAW_DOMAIN: &[u8] = b"fa:fx-law:v1";

/// Closed identifier for the registered FX laws (`registries/fx_laws.toml`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FxLawId {
    SpotClose = 1,
    PeriodEndRevaluation = 2,
    PeriodAverage = 3,
    SettlementCarryingBasis = 4,
    TranslationCurrentRate = 5,
    RemeasurementTemporal = 6,
    YearEndCloseCarrying = 8,
    PeriodEndItemRevaluation = 9,
    SettlementAllocatedCarrying = 10,
    SettlementSpotCarrying = 11,
    CarryingTransfer = 12,
}

impl FxLawId {
    pub const ALL: [Self; 11] = [
        Self::SpotClose,
        Self::PeriodEndRevaluation,
        Self::PeriodAverage,
        Self::SettlementCarryingBasis,
        Self::TranslationCurrentRate,
        Self::RemeasurementTemporal,
        Self::YearEndCloseCarrying,
        Self::PeriodEndItemRevaluation,
        Self::SettlementAllocatedCarrying,
        Self::SettlementSpotCarrying,
        Self::CarryingTransfer,
    ];

    #[must_use]
    pub const fn id(self) -> u16 {
        self as u16
    }

    #[must_use]
    pub const fn version(self) -> u16 {
        1
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SpotClose => "SpotClose",
            Self::PeriodEndRevaluation => "PeriodEndRevaluation",
            Self::PeriodAverage => "PeriodAverage",
            Self::SettlementCarryingBasis => "SettlementCarryingBasis",
            Self::TranslationCurrentRate => "TranslationCurrentRate",
            Self::RemeasurementTemporal => "RemeasurementTemporal",
            Self::YearEndCloseCarrying => "YearEndCloseCarrying",
            Self::PeriodEndItemRevaluation => "PeriodEndItemRevaluation",
            Self::SettlementAllocatedCarrying => "SettlementAllocatedCarrying",
            Self::SettlementSpotCarrying => "SettlementSpotCarrying",
            Self::CarryingTransfer => "CarryingTransfer",
        }
    }

    /// The quote purpose, or `None` when the law transfers recorded carrying
    /// amounts without applying a new rate.
    #[must_use]
    pub const fn required_purpose(self) -> Option<FxRatePurpose> {
        match self {
            Self::SpotClose => Some(FxRatePurpose::SpotClose),
            Self::PeriodEndRevaluation
            | Self::PeriodEndItemRevaluation
            | Self::TranslationCurrentRate
            | Self::RemeasurementTemporal => Some(FxRatePurpose::PeriodClose),
            Self::PeriodAverage => Some(FxRatePurpose::PeriodAverage),
            Self::SettlementCarryingBasis
            | Self::SettlementAllocatedCarrying
            | Self::SettlementSpotCarrying => Some(FxRatePurpose::Settlement),
            Self::YearEndCloseCarrying | Self::CarryingTransfer => None,
        }
    }

    #[must_use]
    pub fn oid(self) -> Oid {
        fx_law_oid(self, self.version())
    }

    #[must_use]
    pub fn from_oid(oid: &Oid) -> Option<Self> {
        Self::ALL.into_iter().find(|law| law.oid() == *oid)
    }
}

/// Deterministic `Oid` for a registered `(FxLawId, version)` pair.
#[must_use]
pub fn fx_law_oid(law: FxLawId, version: u16) -> Oid {
    Oid(domain_digest(
        FX_LAW_DOMAIN,
        &[&law.id().to_le_bytes(), &version.to_le_bytes()],
    ))
}

/// Whether `oid` names a registered FX law in `registries/fx_laws.toml`.
#[must_use]
pub fn is_registered_fx_law_oid(oid: &Oid) -> bool {
    FxLawId::from_oid(oid).is_some()
}

/// Registered rate-document purpose (`registries/fx_laws.toml`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FxRatePurpose {
    SpotClose = 1,
    PeriodClose = 2,
    PeriodAverage = 3,
    Settlement = 4,
}

impl FxRatePurpose {
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        Some(match tag {
            1 => Self::SpotClose,
            2 => Self::PeriodClose,
            3 => Self::PeriodAverage,
            4 => Self::Settlement,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpotClose => "spot_close",
            Self::PeriodClose => "period_close",
            Self::PeriodAverage => "period_average",
            Self::Settlement => "settlement",
        }
    }
}

/// Exact conversion terms, separate from when and where a rate was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxRateTerms {
    pub base_unit: UnitId,
    pub quote_unit: UnitId,
    pub rate_num: u128,
    pub rate_den: u128,
    pub rounding: RoundingLaw,
}

/// Canonical content-addressed `Rate` document payload (plan §6.4).
///
/// Expresses the exact rational conversion rate `rate_num / rate_den` in
/// `base_unit` per `quote_unit` (foreign unit), reduced by `gcd(rate_num, rate_den) == 1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxRateDocument {
    pub base_unit: UnitId,
    pub quote_unit: UnitId,
    pub rate_num: u128,
    pub rate_den: u128,
    pub rounding: RoundingLaw,
    pub as_of: DateDay,
    pub retrieved_at_ns: u64,
    pub purpose: FxRatePurpose,
    pub source: String,
}

impl FxRateDocument {
    /// Construct a canonical `FxRateDocument`, reducing `(rate_num, rate_den)` to lowest terms.
    pub fn new(
        terms: FxRateTerms,
        as_of: DateDay,
        retrieved_at_ns: u64,
        purpose: FxRatePurpose,
        source: impl Into<String>,
    ) -> Result<Self, Refusal> {
        let FxRateTerms {
            base_unit,
            quote_unit,
            rate_num,
            rate_den,
            rounding,
        } = terms;
        let source = source.into();
        if base_unit == quote_unit {
            return Err(fx_structure(
                "FxRateDocument base_unit and quote_unit must be distinct currencies",
            ));
        }
        if rate_num == 0 || rate_den == 0 {
            return Err(fx_structure(
                "FxRateDocument rate numerator and denominator must both be positive",
            ));
        }
        if source.trim().is_empty() || source.len() > MAX_RATE_SOURCE_BYTES {
            let mut refusal = fx_structure(format!(
                "FxRateDocument source has {} bytes; it takes 1 to {MAX_RATE_SOURCE_BYTES} and may not be blank",
                source.len()
            ));
            refusal.fix = "name in the rate's source who published it and for which day, in fewer words; keep a longer explanation in a document of its own".into();
            return Err(refusal);
        }
        let g = gcd_u128(rate_num, rate_den);
        Ok(Self {
            base_unit,
            quote_unit,
            rate_num: rate_num / g,
            rate_den: rate_den / g,
            rounding,
            as_of,
            retrieved_at_ns,
            purpose,
            source,
        })
    }

    /// Encode canonical bytes for storage in a `Document` of `kind = RATE_DOCUMENT_KIND`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        if self.base_unit == self.quote_unit
            || self.rate_num == 0
            || self.rate_den == 0
            || gcd_u128(self.rate_num, self.rate_den) != 1
            || self.source.trim().is_empty()
            || self.source.len() > MAX_RATE_SOURCE_BYTES
        {
            return Err(fx_structure(
                "FxRateDocument fields are not in canonical reduced form",
            ));
        }
        let mut w = Writer::new();
        w.fixed(RATE_DOC_MAGIC)
            .u16(RATE_DOC_VERSION)
            .u32(self.base_unit.0)
            .u32(self.quote_unit.0)
            .u128(self.rate_num)
            .u128(self.rate_den)
            .u16(self.rounding.id())
            .i32(self.as_of.0)
            .u64(self.retrieved_at_ns)
            .u8(self.purpose.tag())
            .str(&self.source);
        w.finish().map_err(fx_structure)
    }

    /// Decode and verify canonical `FxRateDocument` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut r = Reader::new(bytes);
        if r.fixed::<11>("fx_rate.magic").map_err(fx_structure)? != *RATE_DOC_MAGIC
            || r.u16("fx_rate.version").map_err(fx_structure)? != RATE_DOC_VERSION
        {
            return Err(fx_structure("unsupported FxRateDocument header or version"));
        }
        let base_unit = UnitId(r.u32("fx_rate.base_unit").map_err(fx_structure)?);
        let quote_unit = UnitId(r.u32("fx_rate.quote_unit").map_err(fx_structure)?);
        let rate_num = r.u128("fx_rate.rate_num").map_err(fx_structure)?;
        let rate_den = r.u128("fx_rate.rate_den").map_err(fx_structure)?;
        let rounding_id = r.u16("fx_rate.rounding").map_err(fx_structure)?;
        let rounding = RoundingLaw::from_id(rounding_id)
            .ok_or_else(|| fx_structure("unregistered rounding law id in FxRateDocument"))?;
        let as_of = DateDay(r.i32("fx_rate.as_of").map_err(fx_structure)?);
        let retrieved_at_ns = r.u64("fx_rate.retrieved_at_ns").map_err(fx_structure)?;
        let purpose_tag = r.u8("fx_rate.purpose").map_err(fx_structure)?;
        let purpose = FxRatePurpose::from_tag(purpose_tag)
            .ok_or_else(|| fx_structure("unregistered purpose tag in FxRateDocument"))?;
        let source = r
            .str(MAX_RATE_SOURCE_BYTES, "fx_rate.source")
            .map_err(fx_structure)?
            .to_string();
        r.finish().map_err(fx_structure)?;
        if base_unit == quote_unit
            || rate_num == 0
            || rate_den == 0
            || gcd_u128(rate_num, rate_den) != 1
            || source.trim().is_empty()
        {
            return Err(fx_structure("non-canonical FxRateDocument payload"));
        }
        let doc = Self {
            base_unit,
            quote_unit,
            rate_num,
            rate_den,
            rounding,
            as_of,
            retrieved_at_ns,
            purpose,
            source,
        };
        if doc.canonical_bytes()?.as_slice() != bytes {
            return Err(fx_structure(
                "FxRateDocument bytes do not round-trip canonically",
            ));
        }
        Ok(doc)
    }

    /// Build a journalable [`Document`] (`kind = RATE_DOCUMENT_KIND`) for this rate document.
    pub fn document(
        &self,
        book_id: Id128,
        retrieved_by: VId,
        grade: u8,
    ) -> Result<Document, Refusal> {
        Ok(Document {
            book_id,
            kind: RATE_DOCUMENT_KIND,
            mime: "application/vnd.franken.fx-rate.v1".to_string(),
            grade,
            retrieved_by,
            bytes: self.canonical_bytes()?,
        })
    }

    /// Public document commitment (`doc_commit`) for this rate document.
    pub fn doc_commit(&self) -> Result<[u8; 32], Refusal> {
        Ok(doc_commit(RATE_DOCUMENT_KIND, &self.canonical_bytes()?))
    }

    /// Book-scoped `Oid` for this rate document.
    pub fn oid(&self, book_id: Id128) -> Result<Oid, Refusal> {
        Ok(document_oid(book_id, &self.doc_commit()?))
    }

    /// `EvidenceRef` with `role = RATE_EVIDENCE_ROLE` for citing this rate document on an entry.
    pub fn evidence_ref(&self, book_id: Id128) -> Result<EvidenceRef, Refusal> {
        let commitment = self.doc_commit()?;
        Ok(EvidenceRef {
            document_oid: document_oid(book_id, &commitment),
            doc_commit: commitment,
            role: RATE_EVIDENCE_ROLE,
        })
    }

    /// Materialize the exact [`Rate`] under `budget`.
    pub fn to_rate(&self, budget: &mut ArithmeticBudget<'_, impl Sized>) -> Result<Rate, Refusal> {
        Rate::new(budget, self.rate_num, self.rate_den).map_err(fx_structure)
    }
}

/// Value a multi-currency proposal's legs into `spec.base_unit` under `law`
/// (`SpotClose`, `PeriodAverage` or `SettlementSpotCarrying`) using `rate_docs`, populating
/// `leg.base_amount`, `proposal.base_totals`, and `proposal.evidence`.
///
/// In a multi-entity book, valuation runs per legal entity so that any
/// rounding residual is absorbed strictly within its legal entity
/// (`FA-INV-01.base`, `FA-INV-01.base-residual`).
pub fn value_proposal(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    mut proposal: EntryPayload,
    spec: &BookSpec,
    units: &UnitRegistry,
    law: FxLawId,
    rate_docs: &[FxRateDocument],
) -> Result<EntryPayload, Refusal> {
    if !matches!(
        law,
        FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::SettlementSpotCarrying
    ) {
        return Err(fx_structure(
            "value_proposal supports SpotClose, PeriodAverage and SettlementSpotCarrying; use the source-bound planners for other laws",
        ));
    }
    if rate_docs.is_empty() {
        return Err(fx_structure(
            "FX valuation requires at least one FxRateDocument",
        ));
    }
    let leg_entities = crate::entity::leg_entities(spec, &proposal.legs).map_err(|e| match e {
        crate::entity::LegEntityError::OtherDimension => {
            fx_structure("unsupported non-entity dimension on leg")
        }
        crate::entity::LegEntityError::Refused(r) => r,
    })?;

    let computed = compute_entity_valuations(
        budget,
        &proposal.legs,
        &leg_entities,
        spec.base_unit,
        proposal.effective_date,
        units,
        law,
        rate_docs,
    )?;
    if law == FxLawId::SettlementSpotCarrying && computed.residual.is_some() {
        return Err(fx_structure(
            "SettlementSpotCarrying permits no residual absorption; use an explicit conversion route",
        ));
    }

    for (leg, base_amt) in proposal.legs.iter_mut().zip(computed.base_amounts) {
        leg.base_amount = base_amt;
    }

    let mut rate_doc_oids = Vec::with_capacity(rate_docs.len());
    for doc in rate_docs {
        let ev = doc.evidence_ref(proposal.book_id)?;
        rate_doc_oids.push(ev.document_oid);
        if !proposal.evidence.contains(&ev) {
            proposal.evidence.push(ev);
        }
    }
    proposal.evidence.sort();
    proposal.evidence.dedup();
    rate_doc_oids.sort();
    rate_doc_oids.dedup();

    proposal.base_totals = Some(BaseTotals {
        unit_id: spec.base_unit.0,
        debits: computed.total_debits,
        credits: computed.total_credits,
        fx_law_oid: law.oid(),
        rate_doc_oids,
        residual: computed.residual,
    });
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).map_err(fx_structure)?;
    proposal.validate().map_err(fx_structure)?;
    Ok(proposal)
}

/// Plan a `Revaluation` entry (`EntryClass::REVALUATION`) under
/// [`FxLawId::PeriodEndRevaluation`] (plan §5.2, §6.4).
///
/// Revalues `foreign_balance` (positive magnitude on `balance_side` in
/// `close_rate_doc.quote_unit`) at `close_rate_doc` into `close_rate_doc.base_unit`
/// and posts the functional-currency carrying adjustment `(revalued_base - carrying_base_balance)`
/// between `revaluation_account` (valuation adjustment / multi-currency account)
/// and `unrealized_fx_account`, citing `close_rate_doc`.
#[allow(clippy::too_many_arguments)]
pub fn plan_revaluation(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    mut template: EntryPayload,
    revaluation_account: VId,
    balance_side: Side,
    foreign_balance: Amount,
    carrying_base_balance: Amount,
    unrealized_fx_account: VId,
    close_rate_doc: &FxRateDocument,
    dimensions: Vec<(u32, VId)>,
    units: &UnitRegistry,
) -> Result<EntryPayload, Refusal> {
    if template.class != EntryClass::REVALUATION
        || !template.legs.is_empty()
        || template.base_totals.is_some()
    {
        return Err(fx_structure(
            "plan_revaluation requires a Revaluation template with empty legs and no base_totals",
        ));
    }
    if close_rate_doc.purpose != FxRatePurpose::PeriodClose {
        return Err(fx_structure(
            "PeriodEndRevaluation requires an FxRateDocument with purpose = PeriodClose",
        ));
    }
    if close_rate_doc.as_of != template.effective_date {
        return Err(fx_structure(
            "PeriodEndRevaluation requires rate document as_of == entry effective_date",
        ));
    }
    if foreign_balance.unit != close_rate_doc.quote_unit || foreign_balance.mantissa <= 0 {
        return Err(fx_structure(
            "foreign_balance must be a positive amount in close_rate_doc.quote_unit",
        ));
    }
    if carrying_base_balance.unit != close_rate_doc.base_unit || carrying_base_balance.mantissa <= 0
    {
        return Err(fx_structure(
            "carrying_base_balance must be a positive amount in close_rate_doc.base_unit",
        ));
    }
    let rate = close_rate_doc.to_rate(budget)?;
    let revalued = foreign_balance
        .convert(
            budget,
            close_rate_doc.base_unit,
            &rate,
            close_rate_doc.rounding,
            units,
        )
        .map_err(fx_structure)?;
    let delta = revalued
        .mantissa
        .checked_sub(carrying_base_balance.mantissa)
        .ok_or_else(|| fx_structure("revaluation delta overflow"))?;
    if delta == 0 {
        return Err(fx_structure(
            "revalued functional amount equals carrying basis; zero-delta revaluation posts no entry",
        ));
    }
    let adj_mag = delta.abs();
    let adj_amt = Amount::new(close_rate_doc.base_unit, adj_mag);
    let (reval_leg_side, unrealized_side) = if delta > 0 {
        (balance_side, opposite(balance_side))
    } else {
        (opposite(balance_side), balance_side)
    };

    let mut leg0 = LegPayload::simple(reval_leg_side, revaluation_account, adj_amt);
    leg0.base_amount = Some(adj_amt);
    leg0.dimension_set = dimensions.clone();

    let mut leg1 = LegPayload::simple(unrealized_side, unrealized_fx_account, adj_amt);
    leg1.base_amount = Some(adj_amt);
    leg1.dimension_set = dimensions;

    let ev = close_rate_doc.evidence_ref(template.book_id)?;
    if !template.evidence.contains(&ev) {
        template.evidence.push(ev);
    }
    template.evidence.sort();
    template.evidence.dedup();

    template.legs = vec![leg0, leg1];
    template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(fx_structure)?;
    template.base_totals = Some(BaseTotals {
        unit_id: close_rate_doc.base_unit.0,
        debits: adj_mag,
        credits: adj_mag,
        fx_law_oid: FxLawId::PeriodEndRevaluation.oid(),
        rate_doc_oids: vec![ev.document_oid],
        residual: None,
    });
    template.validate().map_err(fx_structure)?;
    Ok(template)
}

/// Plan a realized FX settlement entry under [`FxLawId::SettlementCarryingBasis`]
/// using paired conversion account postings (`FA-INV-01.realized-fx`, plan §5.2).
///
/// The entry relieves `foreign_amount` on `settled_account` (on `settled_side`,
/// e.g. `Side::Credit` to relieve a debit AR open item) at its `carrying_base_amount`,
/// posts the settlement consideration `settlement_base` on `settlement_account`
/// and any realized FX gain/loss on `realized_fx_account`. Each of these is
/// followed by its own equal and opposite leg on `conversion_account`, which
/// therefore nets to zero in functional currency. A settlement with a realized
/// difference has six legs, one without has four:
/// `Cr AR EUR 1,000 / Dr Conversion EUR 1,000; Dr Cash USD 1,100 / Cr Conversion
/// USD 1,100; Cr RealizedFxGain USD 50 / Dr Conversion USD 50`.
#[allow(clippy::too_many_arguments)]
pub fn plan_realized_fx_settlement(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    mut template: EntryPayload,
    settled_account: VId,
    settled_side: Side,
    foreign_amount: Amount,
    carrying_base_amount: Amount,
    settlement_account: VId,
    conversion_account: VId,
    realized_fx_account: VId,
    settlement_rate_doc: &FxRateDocument,
    dimensions: Vec<(u32, VId)>,
    units: &UnitRegistry,
) -> Result<EntryPayload, Refusal> {
    if !template.legs.is_empty() || template.base_totals.is_some() {
        return Err(fx_structure(
            "plan_realized_fx_settlement requires a template with empty legs and no base_totals",
        ));
    }
    if settlement_rate_doc.purpose != FxRatePurpose::Settlement {
        return Err(fx_structure(
            "SettlementCarryingBasis requires an FxRateDocument with purpose = Settlement",
        ));
    }
    if foreign_amount.unit != settlement_rate_doc.quote_unit || foreign_amount.mantissa <= 0 {
        return Err(fx_structure(
            "foreign_amount must be a positive amount in settlement_rate_doc.quote_unit",
        ));
    }
    let base_unit = settlement_rate_doc.base_unit;
    if carrying_base_amount.unit != base_unit || carrying_base_amount.mantissa < 0 {
        return Err(fx_structure(
            "carrying_base_amount must be a nonnegative amount in settlement_rate_doc.base_unit",
        ));
    }
    if settled_account == conversion_account
        || settlement_account == conversion_account
        || realized_fx_account == conversion_account
    {
        return Err(fx_structure(
            "conversion_account must be distinct from settled, settlement, and realized FX accounts",
        ));
    }

    let rate = settlement_rate_doc.to_rate(budget)?;
    let settlement_base = foreign_amount
        .convert(
            budget,
            base_unit,
            &rate,
            settlement_rate_doc.rounding,
            units,
        )
        .map_err(fx_structure)?;
    if settlement_base.mantissa <= 0 {
        return Err(fx_structure(
            "converted settlement_base amount must be positive",
        ));
    }

    let opp_side = opposite(settled_side);
    let leg = |side: Side, account: VId, amount: Amount, base: Amount| {
        let mut leg = LegPayload::simple(side, account, amount);
        leg.base_amount = Some(base);
        leg.dimension_set = dimensions.clone();
        leg
    };

    // 1. Relieve the foreign item and take it onto the conversion account,
    // both at the carrying functional basis. A relief that rounds to zero
    // stays recorded on these two legs.
    let mut legs = vec![
        leg(
            settled_side,
            settled_account,
            foreign_amount,
            carrying_base_amount,
        ),
        leg(
            opp_side,
            conversion_account,
            foreign_amount,
            carrying_base_amount,
        ),
    ];
    // Every functional-currency effect is followed by its own equal and
    // opposite leg on the conversion account.
    let mut push_pair = |side: Side, account: VId, amount: Amount| {
        legs.push(leg(side, account, amount, amount));
        legs.push(leg(opposite(side), conversion_account, amount, amount));
    };

    // 2. The settlement consideration in base_unit.
    push_pair(opp_side, settlement_account, settlement_base);

    // 3. The realized gain or loss, when the consideration differs from the
    // carrying basis. Receiving more than a receivable carries (or paying
    // more than a payable carries) falls on the settled item's own side.
    let diff = settlement_base
        .mantissa
        .checked_sub(carrying_base_amount.mantissa)
        .ok_or_else(|| fx_structure("realized FX difference overflow"))?;
    if diff != 0 {
        let magnitude = diff
            .checked_abs()
            .ok_or_else(|| fx_structure("realized FX magnitude overflow"))?;
        push_pair(
            if diff > 0 { settled_side } else { opp_side },
            realized_fx_account,
            Amount::new(base_unit, magnitude),
        );
    }

    let mut base_debits = 0i128;
    let mut base_credits = 0i128;
    for leg in &legs {
        let b = leg.base_amount.expect("all legs have base_amount");
        match leg.side {
            Side::Debit => {
                base_debits = base_debits
                    .checked_add(b.mantissa)
                    .ok_or_else(|| fx_structure("base_debits overflow"))?;
            }
            Side::Credit => {
                base_credits = base_credits
                    .checked_add(b.mantissa)
                    .ok_or_else(|| fx_structure("base_credits overflow"))?;
            }
        }
    }

    let ev = settlement_rate_doc.evidence_ref(template.book_id)?;
    if !template.evidence.contains(&ev) {
        template.evidence.push(ev);
    }
    template.evidence.sort();
    template.evidence.dedup();

    template.legs = legs;
    template.unit_totals = EntryPayload::fold_unit_totals(&template.legs).map_err(fx_structure)?;
    template.base_totals = Some(BaseTotals {
        unit_id: base_unit.0,
        debits: base_debits,
        credits: base_credits,
        fx_law_oid: FxLawId::SettlementCarryingBasis.oid(),
        rate_doc_oids: vec![ev.document_oid],
        residual: None,
    });
    template.validate().map_err(fx_structure)?;
    Ok(template)
}

/// Validated FX claim extracted at step 1d of `prepare_post`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FxClaim {
    pub law: FxLawId,
    pub rate_doc_oids: Vec<Oid>,
}

/// Admit a new FX effect after exact recorded-outcome recognition. A
/// registered law and balanced base amounts do not prove a translation or
/// remeasurement of the journal's complete source population. Keep this
/// restriction outside structural decoding and historical verification.
///
/// An exact Reversal introduces no new valuation: the posting pipeline
/// independently witnesses its ancestry and preserves the original claim.
pub(crate) fn admit_fresh_claim(proposal: &EntryPayload, claim: &FxClaim) -> Result<(), Refusal> {
    if proposal.class != EntryClass::REVERSAL
        && matches!(
            claim.law,
            FxLawId::TranslationCurrentRate | FxLawId::RemeasurementTemporal
        )
    {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            format!(
                "{} has no source-bound native posting law; caller-supplied balanced adjustments cannot establish its translation or remeasurement",
                claim.law.name(),
            ),
            "plan §12.4 (journal-derived translation, remeasurement and cumulative adjustments)",
            "retain the read-only calculation; native posting requires a kernel-derived translation or remeasurement basis, not a different entry class or a caller-supplied revaluation extension",
        ));
    }
    Ok(())
}

/// The unit `id`, if it is another currency than the book's own. Shares,
/// commodities and hours are quantities: they carry no value.
fn foreign_money(id: UnitId, base_unit: UnitId, units: &UnitRegistry) -> Option<&fa_money::Unit> {
    units
        .get(id)
        .filter(|unit| id != base_unit && matches!(unit.kind, fa_money::UnitKind::Currency { .. }))
}

/// Shares, hours, goods and other quantities: not money, so no rate values
/// them and a valued entry leaves them without a value (fa-grdf).
fn is_quantity(kind: fa_money::UnitKind) -> bool {
    crate::unvalued::unit_functional_role(kind) == crate::unvalued::FunctionalUnitRole::Quantity
}

/// The first leg in foreign money, with its unit.
fn foreign_money_leg<'a>(
    proposal: &EntryPayload,
    base_unit: UnitId,
    units: &'a UnitRegistry,
) -> Option<(usize, &'a fa_money::Unit)> {
    proposal.legs.iter().enumerate().find_map(|(ordinal, leg)| {
        foreign_money(leg.amount.unit, base_unit, units).map(|unit| (ordinal, unit))
    })
}

/// What an entry with unvalued foreign money is, for the way out its refusal
/// names.
#[derive(Clone, Copy)]
pub(crate) enum Unvalued {
    /// An entry whose author can name the rate.
    Entered,
    /// A Revision or Restatement: its rate must be on record before the
    /// scenario of its case is forked.
    InCase,
    /// Built by something that has no way to name a rate yet.
    Built(&'static str),
    /// A prior-period adjustment, which no valuation law admits yet.
    PriorPeriodAdjustment,
}

impl Unvalued {
    fn of(proposal: &EntryPayload) -> Self {
        use fa_model::entry as extension;
        match (&proposal.origin, proposal.class) {
            (EntryOrigin::Rule { .. }, _) => return Self::DERIVED,
            (EntryOrigin::Schedule { .. }, _) => return Self::RECURRING,
            (_, EntryClass::ALLOCATION) => return Self::Built("an allocation"),
            (_, EntryClass::RESTATEMENT | EntryClass::REVISION) => return Self::InCase,
            (_, EntryClass::PRIOR_PERIOD_ADJUSTMENT) => return Self::PriorPeriodAdjustment,
            _ => {}
        }
        // The asset commands need no row: they take the book's own currency only.
        let carries = |tag: u16| proposal.extensions.iter().any(|(found, _)| *found == tag);
        if carries(extension::EXTERNAL_SUBLEDGER_EXTENSION) {
            Self::Built("a subledger summary")
        } else if carries(extension::LOT_DISPOSAL_EXTENSION) {
            Self::Built("a lot disposal")
        } else {
            Self::Entered
        }
    }

    pub(crate) const DERIVED: Self = Self::Built("an entry derived by a rule");
    pub(crate) const RECURRING: Self = Self::Built("a recurring entry");
}

/// Foreign money enters the journal with its value in the book's own currency
/// (plan §5.2). Without it no functional report and no year-end close can read
/// the entry, and the month may be closed by then (fa-r8zg.32), so a fresh
/// entry is refused here, after exact recorded-outcome recognition: a repeat
/// of an entry recorded without a value still returns it.
///
/// A Reversal is an exact side swap, so it cancels its target at any rate. A
/// Migration records history whose rates the old system may not have kept. The
/// Resolution of a hold that was recorded without a value (`hold`) posts what
/// the hold reserved. A Reclassification has its own refusal
/// ([`admit_fresh_reclassification`]).
pub(crate) fn admit_fresh_unvalued(
    proposal: &EntryPayload,
    hold: Option<&EntryPayload>,
    base_unit: UnitId,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    if proposal.base_totals.is_some()
        || matches!(
            proposal.class,
            EntryClass::REVERSAL | EntryClass::MIGRATION | EntryClass::RECLASSIFICATION
        )
        || hold.is_some_and(|hold| hold.base_totals.is_none())
    {
        return Ok(());
    }
    let legs = proposal.legs.iter().map(|leg| leg.amount.unit);
    refuse_foreign_money(legs, Unvalued::of(proposal), base_unit, units)
}

/// The same refusal before a person reviews `proposal`: their approval would
/// bind amounts that can never be recorded. Only the posting knows whether a
/// Resolution releases a hold recorded without a value, so it decides that one.
pub fn admit_reviewed_unvalued(
    proposal: &EntryPayload,
    base_unit: UnitId,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    if proposal.class == EntryClass::RESOLUTION {
        return Ok(());
    }
    admit_fresh_unvalued(proposal, None, base_unit, units)
}

/// Refuse the first of the legs' units that is foreign money.
pub(crate) fn refuse_foreign_money(
    legs: impl IntoIterator<Item = UnitId>,
    entry: Unvalued,
    base_unit: UnitId,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    const RATE: &str = "retain the day's rate with `fa fx rate add --from-json <rate.json>`";
    const FX: &str = r#""fx":{"law":"SpotClose","rates":["D:<oid>"]}"#;
    let Some((leg, unit)) = legs
        .into_iter()
        .enumerate()
        .find_map(|(leg, id)| foreign_money(id, base_unit, units).map(|unit| (leg, unit)))
    else {
        return Ok(());
    };
    let own = units
        .get(base_unit)
        .map_or_else(|| "its own currency".into(), fa_money::Unit::spelling);
    let foreign = unit.spelling();
    let no_way = |built: &str| {
        format!(
            "leg {leg} is in {foreign}, and the book keeps its value in {own}: {built} does not take foreign amounts yet, because it cannot name the rate"
        )
    };
    let no_value =
        format!("leg {leg} is in {foreign} and carries no value in {own}, the book's currency");
    let (message, fix) = match entry {
        Unvalued::Entered => (
            no_value,
            format!(
                "{RATE}, then enter the amounts again with it: `--fx-rate D:<oid>` on `fa invoice` and `fa bill`, or {FX} in the entry's intent (`--intent <entry.json>`)"
            ),
        ),
        Unvalued::InCase => (
            no_value,
            format!(
                "retain the rate of the day this entry takes, which is the corrected entry's day unless the intent names another, with `fa fx rate add --from-json <rate.json>`; after that fork the case's scenario with `fa scenario fork <name>`, because a scenario knows the books as of its fork, and enter the amounts there with `fa scenario run <name> --intent <entry.json>` and {FX}"
            ),
        ),
        Unvalued::Built(built) => (
            no_way(built),
            format!(
                "enter the {foreign} amounts as an entry of their own: {RATE}, then `fa post --intent <entry.json>` with {FX}"
            ),
        ),
        Unvalued::PriorPeriodAdjustment => (
            no_way("a prior-period adjustment"),
            format!(
                "correct the books on a day of an open period: retain the rate of that day with `fa fx rate add --from-json <rate.json>`, then `fa replace <entry> --reason <name> --effective <YYYY-MM-DD> --intent <corrected.json>` records an entry of this book again, and `fa post --intent <entry.json>` records what was never entered or corrects an imported entry; the new entry takes the same day as `effective_date` and {FX}"
            ),
        ),
    };
    Err(Refusal::new(
        code::FOREIGN_UNVALUED,
        exit::REFUSAL,
        message,
        "plan §5.2 (every monetary leg in another currency carries its value in the book's own currency, computed from a retained rate)",
        fix,
    )
    .at("leg", leg)
    .at("unit", foreign)
    .at("base_unit", own))
}

/// Foreign-currency Reclassification requires the registered `CarryingTransfer`
/// law (`FX law 12`) and its source-bound `fa:fx-carrying-transfer:v1`
/// extension (`fa-r8zg.27`). Moving native foreign amounts alone or attempting
/// to attach a quote-based FX law to a Reclassification is refused.
///
/// Called only after exact recorded-outcome recognition. Historical payloads
/// and their retries keep their original meaning; base-currency amounts need
/// no FX law, and nonmonetary quantities are outside this currency constraint.
pub(crate) fn admit_fresh_reclassification(
    proposal: &EntryPayload,
    base_unit: UnitId,
    units: &UnitRegistry,
) -> Result<(), Refusal> {
    if let Some((_, unit)) = foreign_money_leg(proposal, base_unit, units) {
        let uses_carrying_transfer = proposal
            .base_totals
            .as_ref()
            .is_some_and(|bt| bt.fx_law_oid == FxLawId::CarryingTransfer.oid());
        let has_transfer_ext = proposal
            .extensions
            .iter()
            .any(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION);
        if !uses_carrying_transfer || !has_transfer_ext {
            return Err(Refusal::new(
                code::CLASS_NOT_IMPLEMENTED,
                exit::REFUSAL,
                format!(
                    "foreign-currency Reclassification for {} requires the registered CarryingTransfer law (id 12) and its source-bound carrying-transfer basis extension",
                    unit.spelling(),
                ),
                "plan §5.2, §6.4, §8.2 (foreign reclassification transfers functional carrying value under CarryingTransfer; fa-r8zg.27)",
                "move it with `fa reclass <entry> --from <account> --to <account> --amount <amount> --reason <reason>`, which takes the source leg's carrying value along without a new rate",
            ));
        }
    }
    Ok(())
}

/// Step 1d of `prepare_post`: structural and entity-level balance checks on
/// `proposal.base_totals` and `leg.base_amount` before beginning a transaction.
pub(crate) fn admit_structure(
    proposal: &EntryPayload,
    spec: &BookSpec,
    leg_entities: &[Option<String>],
    units: &UnitRegistry,
) -> Result<Option<FxClaim>, Refusal> {
    let transfer_extension = proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION);
    let transfer_law = proposal
        .base_totals
        .as_ref()
        .is_some_and(|total| total.fx_law_oid == FxLawId::CarryingTransfer.oid());
    if transfer_extension != transfer_law {
        return Err(fx_structure(
            "CarryingTransfer and its source-bound fa:fx-carrying-transfer:v1 extension are required together",
        ));
    }
    let release_extension = proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION);
    let release_law = proposal
        .base_totals
        .as_ref()
        .is_some_and(|total| total.fx_law_oid == FxLawId::SettlementAllocatedCarrying.oid());
    if release_extension != release_law {
        return Err(fx_structure(
            "SettlementAllocatedCarrying and its immutable valuation-release extension are required together",
        ));
    }
    if proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION)
        && proposal.base_totals.as_ref().is_none_or(|totals| {
            totals.fx_law_oid != FxLawId::SettlementCarryingBasis.oid()
                && totals.fx_law_oid != FxLawId::SettlementAllocatedCarrying.oid()
        })
    {
        return Err(fx_structure(
            "explicit FX settlement terms require their source-bound carrying or allocated-carrying law",
        ));
    }
    let item_basis = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::FX_REVALUATION_EXTENSION)
        .map(|(_, raw)| fa_model::FxRevaluationBasis::decode(raw))
        .transpose()
        .map_err(fx_structure)?
        .is_some_and(|basis| basis.item_allocation.is_some());
    let item_law = proposal
        .base_totals
        .as_ref()
        .is_some_and(|total| total.fx_law_oid == FxLawId::PeriodEndItemRevaluation.oid());
    // The exact Reversal of an item revaluation inherits its target's law and
    // allocation (fa-pen1). The basis stays on the target and is never copied,
    // so no reader takes the Reversal for a second revaluation.
    if proposal.class == EntryClass::REVERSAL {
        if item_basis {
            return Err(fx_structure(
                "a Reversal inherits its target's item-allocation basis and does not repeat it",
            ));
        }
    } else if item_basis != item_law {
        return Err(fx_structure(
            "PeriodEndItemRevaluation and its immutable item-allocation basis are required together",
        ));
    }
    let Some(bt) = &proposal.base_totals else {
        if proposal.class == EntryClass::REVALUATION {
            return Err(not_implemented("Revaluation"));
        }
        if proposal.legs.iter().any(|l| l.base_amount.is_some()) {
            return Err(not_implemented("leg.base_amount"));
        }
        return Ok(None);
    };

    // Preserve exact FA-REF-102 behavior for unvalued base_totals or unregistered fx_law_oid.
    if !is_registered_fx_law_oid(&bt.fx_law_oid) {
        return Err(not_implemented("base_totals"));
    }
    let Some(law) = FxLawId::from_oid(&bt.fx_law_oid) else {
        return Err(not_implemented("base_totals"));
    };
    if proposal.legs.iter().all(|l| l.base_amount.is_none()) {
        return Err(not_implemented("base_totals"));
    }

    // Verify embedded FxLaws registry agrees with FxLawId.
    let classes = fa_registry::EntryClasses::embedded().map_err(fx_structure)?;
    let registry = FxLaws::embedded(&classes).map_err(fx_structure)?;
    if !registry
        .laws
        .iter()
        .any(|r| r.id == law.id() && r.version == law.version())
    {
        return Err(not_implemented("base_totals"));
    }

    if proposal.class == EntryClass::REVALUATION
        && !matches!(
            law,
            FxLawId::PeriodEndRevaluation
                | FxLawId::PeriodEndItemRevaluation
                | FxLawId::TranslationCurrentRate
                | FxLawId::RemeasurementTemporal
        )
    {
        return Err(fx_structure(
            "a Revaluation entry must use PeriodEndRevaluation, TranslationCurrentRate, or RemeasurementTemporal",
        ));
    }
    if matches!(
        law,
        FxLawId::PeriodEndRevaluation | FxLawId::PeriodEndItemRevaluation
    ) && proposal.class != EntryClass::REVALUATION
        && !(law == FxLawId::PeriodEndItemRevaluation && proposal.class == EntryClass::REVERSAL)
    {
        return Err(fx_structure(
            "FxLawId::PeriodEndRevaluation is only admissible on a Revaluation entry",
        ));
    }
    // An item revaluation's law is read at schema minor 4 or later, as the
    // independent verifier reads it; its exact Reversal keeps no extension
    // that would raise the minor, so it is held to the same rule (fa-pen1).
    if law == FxLawId::PeriodEndItemRevaluation
        && proposal.schema_minor < fa_model::entry::FX_ITEM_CARRYING_SCHEMA_MINOR
    {
        return Err(fx_structure(
            "PeriodEndItemRevaluation and its exact Reversal require schema minor 4 or later",
        ));
    }
    if law == FxLawId::YearEndCloseCarrying
        && !matches!(proposal.class, EntryClass::CLOSING | EntryClass::REVERSAL)
    {
        return Err(fx_structure(
            "YearEndCloseCarrying is only admissible on a Closing or its exact Reversal",
        ));
    }
    if law == FxLawId::CarryingTransfer
        && !matches!(
            proposal.class,
            EntryClass::RECLASSIFICATION | EntryClass::REVERSAL
        )
    {
        return Err(fx_structure(
            "CarryingTransfer is only admissible on a Reclassification or its exact Reversal",
        ));
    }

    if bt.unit_id != spec.base_unit.0 {
        return Err(fx_structure(format!(
            "base_totals.unit_id ({}) must equal the book's base_unit ({})",
            bt.unit_id, spec.base_unit.0
        )));
    }
    if law == FxLawId::YearEndCloseCarrying {
        if !bt.rate_doc_oids.is_empty() || bt.residual.is_some() {
            return Err(fx_structure(
                "YearEndCloseCarrying transfers recorded balances without Rate documents or a conversion residual",
            ));
        }
    } else if law == FxLawId::CarryingTransfer {
        if !bt.rate_doc_oids.is_empty()
            || bt.residual.is_some()
            || proposal
                .evidence
                .iter()
                .any(|e| e.role == RATE_EVIDENCE_ROLE)
        {
            return Err(fx_structure(
                "CarryingTransfer transfers recorded carrying value without Rate documents or a conversion residual",
            ));
        }
    } else if bt.rate_doc_oids.is_empty() {
        return Err(fx_structure(
            "base_totals.rate_doc_oids must cite at least one Rate document",
        ));
    }

    // Every rate_doc_oid in base_totals must be cited in proposal.evidence with role = RATE_EVIDENCE_ROLE.
    for oid in &bt.rate_doc_oids {
        let cited = proposal
            .evidence
            .iter()
            .any(|e| e.document_oid == *oid && e.role == RATE_EVIDENCE_ROLE);
        if !cited {
            return Err(Refusal::new(
                code::EVIDENCE_COMMIT,
                exit::REFUSAL,
                format!(
                    "base_totals rate document {} is not cited in entry.evidence with role Rate (3)",
                    crate::evidence::hex(&oid.0)
                ),
                "plan §5.2, §6.4, FA-INV-05 (rate documents in provenance closure)",
                "cite every rate_doc_oid in entry.evidence with role = Rate (3)",
            ));
        }
    }

    // Every money leg carries its base amount, and base-unit legs stay at par.
    // A source-bound application may round to zero functional relief while
    // retaining a strictly positive foreign native amount. Its complete
    // shape and journal-derived relief are checked separately.
    let mut sum_debits = 0i128;
    let mut sum_credits = 0i128;
    let mut by_entity: BTreeMap<Option<String>, (i128, i128)> = BTreeMap::new();

    for (idx, (leg, entity)) in proposal.legs.iter().zip(leg_entities).enumerate() {
        // A quantity is not money: it carries no value and stays out of the
        // totals. Only a law that values an entry from its rates takes one;
        // the others carry recorded money alone (fa-grdf).
        if leg.amount.unit != spec.base_unit
            && let Some(unit) = units
                .get(leg.amount.unit)
                .filter(|unit| is_quantity(unit.kind))
        {
            let quantity = unit.spelling();
            if leg.base_amount.is_some() {
                return Err(fx_structure(format!(
                    "leg {idx} is in {quantity}, a quantity, and carries a value in the book's currency: no rate values a quantity, so its legs carry none"
                )));
            }
            if !matches!(
                law,
                FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::SettlementSpotCarrying
            ) {
                return Err(fx_structure(format!(
                    "leg {idx} is in {quantity}, a quantity, and FX law {} carries recorded money only: record what moves in {quantity} in an entry of its own",
                    law.name()
                )));
            }
            continue;
        }
        let Some(base_amt) = leg.base_amount else {
            return Err(fx_structure(format!(
                "leg {idx} is missing base_amount while base_totals is present"
            )));
        };
        let zero_relief = matches!(
            law,
            FxLawId::SettlementCarryingBasis
                | FxLawId::SettlementAllocatedCarrying
                | FxLawId::SettlementSpotCarrying
                | FxLawId::YearEndCloseCarrying
                | FxLawId::CarryingTransfer
        ) && leg.amount.unit != spec.base_unit
            && base_amt.mantissa == 0;
        if base_amt.unit != spec.base_unit
            || base_amt.mantissa < 0
            || (base_amt.mantissa == 0 && !zero_relief)
        {
            return Err(fx_structure(format!(
                "leg {idx} base_amount must be positive in the book's base_unit, except for recorded zero foreign carrying relief"
            )));
        }
        if leg.amount.unit == spec.base_unit && base_amt != leg.amount {
            return Err(Refusal::new(
                code::UNBALANCED,
                exit::REFUSAL,
                format!(
                    "leg {idx} is already in base_unit ({}) so its base_amount must equal its native amount at par",
                    unit_code(units, spec.base_unit)
                ),
                "plan §5.2, FA-INV-01.base (base-unit legs retain their 1:1 par amount)",
                "set leg.base_amount equal to leg.amount for legs in the book's base_unit",
            ));
        }
        let slot = by_entity.entry(entity.clone()).or_insert((0, 0));
        match leg.side {
            Side::Debit => {
                sum_debits = sum_debits
                    .checked_add(base_amt.mantissa)
                    .ok_or_else(|| fx_structure("base_amount debit sum overflow"))?;
                slot.0 = slot
                    .0
                    .checked_add(base_amt.mantissa)
                    .ok_or_else(|| fx_structure("entity base_amount debit sum overflow"))?;
            }
            Side::Credit => {
                sum_credits = sum_credits
                    .checked_add(base_amt.mantissa)
                    .ok_or_else(|| fx_structure("base_amount credit sum overflow"))?;
                slot.1 = slot
                    .1
                    .checked_add(base_amt.mantissa)
                    .ok_or_else(|| fx_structure("entity base_amount credit sum overflow"))?;
            }
        }
    }

    if bt.debits != sum_debits || bt.credits != sum_credits {
        return Err(fx_structure(
            "base_totals debits/credits do not match the sum of leg.base_amount across the entry",
        ));
    }
    let show = |m: i128| {
        if units.get(spec.base_unit).is_some() {
            Amount::new(spec.base_unit, m).render(units)
        } else {
            format!("{m}")
        }
    };
    if bt.debits != bt.credits {
        return Err(Refusal::new(
            code::UNBALANCED,
            exit::REFUSAL,
            format!(
                "base_totals debits {} != credits {} under FX law {}",
                show(bt.debits),
                show(bt.credits),
                law.name()
            ),
            "FA-INV-01 (`base`: base debits equal base credits under the named FX law)",
            "value the entry's legs under the registered FX law so base debits equal base credits",
        ));
    }

    for (entity, (ed, ec)) in &by_entity {
        if ed != ec {
            let entity_label = entity.as_deref().unwrap_or("<default>");
            return Err(Refusal::new(
                code::UNBALANCED,
                exit::REFUSAL,
                format!(
                    "entity `{entity_label}` base debits {} != base credits {} under FX law {}",
                    show(*ed),
                    show(*ec),
                    law.name()
                ),
                "FA-INV-01 (`base`: base debits equal base credits per legal entity in multi-entity books)",
                "value each legal entity's legs so base amounts balance within every legal entity",
            ));
        }
    }

    if let Some(res) = bt.residual {
        let idx = usize::from(res.leg_ordinal);
        if res.amount.unit != spec.base_unit || res.amount.mantissa <= 0 {
            return Err(fx_structure(
                "base_totals.residual.amount must be a positive amount in the book's base_unit",
            ));
        }
        let Some(target_leg) = proposal.legs.get(idx) else {
            return Err(fx_structure(format!(
                "base_totals.residual.leg_ordinal {idx} is out of bounds for {} legs",
                proposal.legs.len()
            )));
        };
        if target_leg.base_amount.is_none() {
            return Err(fx_structure(format!(
                "base_totals.residual targets leg {idx}, a quantity, which carries no value in the book's currency"
            )));
        }
        if target_leg.amount.unit == spec.base_unit {
            return Err(Refusal::new(
                code::UNBALANCED,
                exit::REFUSAL,
                format!(
                    "base_totals.residual targets leg {idx}, which is already in base_unit and cannot absorb a conversion residual"
                ),
                "FA-INV-01 (`base-residual`: only converted foreign-currency legs may absorb a valuation residual)",
                "absorb the valuation residual on the largest converted foreign-currency leg on the deficient side",
            ));
        }
    }

    Ok(Some(FxClaim {
        law,
        rate_doc_oids: bt.rate_doc_oids.clone(),
    }))
}

/// Verify the FX claim inside the posting transaction that witnesses the
/// cited `Rate` documents (`FA-INV-01.base`, `FA-INV-01.base-residual`,
/// `FA-INV-01.realized-fx`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    spec: &BookSpec,
    period: &PeriodDef,
    units: &UnitRegistry,
    leg_entities: &[Option<String>],
    proposal: &EntryPayload,
    claim: &FxClaim,
    inherited_origin: Option<(&EntryPayload, &PeriodDef)>,
) -> Outcome<()> {
    // Only fresh postings reach this transaction check: prepare_post returns
    // exact recorded outcomes first. Keep current law admission here, outside
    // pure valuation and historical folds, so immutable history is unchanged.
    verify_claim(
        &mut |vid: VId| -> Result<Option<VertexRow>, crate::KernelError> {
            Ok(txn.vertex(db, vid)?)
        },
        spec,
        period,
        units,
        leg_entities,
        proposal,
        claim,
        inherited_origin,
        true,
    )
}

/// The FX claim of `proposal` against its cited `Rate` documents, each read
/// through `read`: a point read of the posting transaction, or of a recorded
/// snapshot when history is verified. `live` admits the law as a new posting
/// would (its registry row live and admitting the class); history is judged
/// under the row its entry named, whatever its status now.
#[allow(clippy::too_many_arguments)]
fn verify_claim(
    read: &mut dyn FnMut(VId) -> Result<Option<VertexRow>, crate::KernelError>,
    spec: &BookSpec,
    period: &PeriodDef,
    units: &UnitRegistry,
    leg_entities: &[Option<String>],
    proposal: &EntryPayload,
    claim: &FxClaim,
    inherited_origin: Option<(&EntryPayload, &PeriodDef)>,
    live: bool,
) -> Outcome<()> {
    // A Reversal's context is supplied only by post.rs after it has witnessed
    // and verified every exact side-swap back to the original valued entry.
    // Replay that original calculation, including its date, period, sides and
    // residual assignment. The current reversal was separately balanced and
    // must preserve those exact base amounts, law and Rate commitments.
    let (valuation, valuation_period) = inherited_origin.unwrap_or((proposal, period));
    let classes = fa_registry::EntryClasses::embedded()
        .map_err(|error| crate::KernelError::Corrupt(error.to_string()))?;
    let registry = FxLaws::embedded(&classes)
        .map_err(|error| crate::KernelError::Corrupt(error.to_string()))?;
    let Some(law) = registry.laws.iter().find(|law| {
        law.id == claim.law.id()
            && law.version == claim.law.version()
            && (!live || law.status == "live")
    }) else {
        return Ok(Err(fx_structure(format!(
            "FX law {} version {} is not {}",
            claim.law.name(),
            claim.law.version(),
            if live {
                "live for a new posting"
            } else {
                "registered"
            }
        ))));
    };
    let class = proposal.class.name().unwrap_or("unregistered");
    // The item law's row admits only Revaluation, and retained closures pin
    // it. Its exact Reversal inherits the origin's row and is admitted only
    // while fx_laws.toml carries the `[item_revaluation_reversal]` profile
    // (fa-pen1), the same profile the independent verifier requires.
    let item_undo = registry.item_revaluation_reversal
        && claim.law == FxLawId::PeriodEndItemRevaluation
        && proposal.class == EntryClass::REVERSAL
        && inherited_origin.is_some();
    if live && !item_undo && !law.admitted_classes.iter().any(|allowed| allowed == class) {
        return Ok(Err(fx_structure(format!(
            "FX law {} version {} does not admit entry class {class} for a new posting",
            claim.law.name(),
            claim.law.version(),
        ))));
    }
    let rounding_law = matches!(
        claim.law,
        FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::SettlementSpotCarrying
    )
    .then_some(law.rounding_law.as_str());
    let average_as_of = if claim.law == FxLawId::PeriodAverage {
        Some(valuation_period.end.pred()?)
    } else {
        None
    };
    let mut rate_docs = Vec::with_capacity(claim.rate_doc_oids.len());
    for oid in &claim.rate_doc_oids {
        let vid = document_vid(oid);
        let Some(row) = read(vid)? else {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_UNKNOWN,
                exit::REFUSAL,
                format!(
                    "rate document {} is not held by this book",
                    crate::evidence::hex(&oid.0)
                ),
                "FA-INV-05 (rate documents must exist in the book)",
                "add the Rate document before posting the FX-valued entry",
            )));
        };
        if !row.labels.contains(&label::DOCUMENT) {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_UNKNOWN,
                exit::REFUSAL,
                format!(
                    "rate document {} is not a Document vertex",
                    crate::evidence::hex(&oid.0)
                ),
                "FA-INV-05",
                "add the Rate document via add_document",
            )));
        }
        let payload = crate::rows::bytes(&row, property::FA_PAYLOAD, "document.payload")?;
        let record = DocumentRecord::decode(&payload)?;
        let citation = proposal
            .evidence
            .iter()
            .find(|evidence| evidence.document_oid == *oid && evidence.role == RATE_EVIDENCE_ROLE);
        if record.book_id != spec.book_id
            || record.oid() != *oid
            || row.vid != vid
            || document_vid(&record.oid()) != row.vid
            || citation.is_none_or(|evidence| evidence.doc_commit != record.doc_commit)
            || proposal.evidence.iter().any(|evidence| {
                evidence.document_oid == *oid
                    && evidence.role == RATE_EVIDENCE_ROLE
                    && evidence.doc_commit != record.doc_commit
            })
            || crate::rows::bytes(&row, property::FA_DIGEST, "rate document digest")?
                != record.doc_commit
            || crate::rows::bytes(&row, property::BOOK_ID, "rate document book")? != spec.book_id.0
            || crate::rows::text(&row, property::CODE, "rate document kind")? != "Rate"
        {
            return Ok(Err(Refusal::new(
                code::EVIDENCE_COMMIT,
                exit::REFUSAL,
                format!(
                    "rate document {} differs from its content identity, book, mirrors or Rate citation",
                    crate::evidence::hex(&oid.0)
                ),
                "FA-INV-05 (Rate identity and commitment are bound to the recorded valuation)",
                "restore the exact immutable Rate document and citation used for the valuation",
            )));
        }
        if record.kind != RATE_DOCUMENT_KIND {
            return Ok(Err(fx_structure(format!(
                "cited rate document {} has kind {}, expected Rate ({RATE_DOCUMENT_KIND})",
                crate::evidence::hex(&oid.0),
                record.kind
            ))));
        }
        let Storage::Inline(bytes) = &record.storage else {
            return Ok(Err(fx_structure(format!(
                "cited rate document {} must be stored inline",
                crate::evidence::hex(&oid.0)
            ))));
        };
        let decoded = match FxRateDocument::decode(bytes) {
            Ok(d) => d,
            Err(r) => return Ok(Err(r)),
        };
        if decoded.base_unit != spec.base_unit {
            return Ok(Err(fx_structure(format!(
                "rate document {} has base_unit {}, expected book base_unit {}",
                crate::evidence::hex(&oid.0),
                unit_code(units, decoded.base_unit),
                unit_code(units, spec.base_unit)
            ))));
        }
        let purpose_ok = match claim.law {
            FxLawId::TranslationCurrentRate | FxLawId::RemeasurementTemporal => matches!(
                decoded.purpose,
                FxRatePurpose::PeriodClose
                    | FxRatePurpose::PeriodAverage
                    | FxRatePurpose::SpotClose
            ),
            other => Some(decoded.purpose) == other.required_purpose(),
        };
        if !purpose_ok {
            return Ok(Err(fx_structure(format!(
                "rate document {} has purpose `{}`, which is not admissible under FX law {}",
                crate::evidence::hex(&oid.0),
                decoded.purpose.as_str(),
                claim.law.name(),
            ))));
        }
        if let Some(expected) = rounding_law
            && decoded.rounding.name() != expected
        {
            return Ok(Err(fx_structure(format!(
                "rate document {} uses {} rounding; FX law {} requires {expected}",
                crate::evidence::hex(&oid.0),
                decoded.rounding.name(),
                claim.law.name(),
            ))));
        }
        if let Some(expected) = average_as_of
            && decoded.as_of != expected
        {
            return Ok(Err(fx_structure(format!(
                "PeriodAverage rate document {} as_of {} must equal posting period {}'s last included day {}",
                crate::evidence::hex(&oid.0),
                decoded.as_of.render(),
                valuation_period.code,
                expected.render(),
            ))));
        }
        rate_docs.push(decoded);
    }

    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    match claim.law {
        FxLawId::SpotClose | FxLawId::PeriodAverage | FxLawId::SettlementSpotCarrying => {
            if claim.law == FxLawId::SettlementSpotCarrying
                && proposal
                    .base_totals
                    .as_ref()
                    .is_some_and(|totals| totals.residual.is_some())
            {
                return Ok(Err(fx_structure(
                    "SettlementSpotCarrying permits no residual absorption",
                )));
            }
            let computed = match compute_entity_valuations(
                &mut budget,
                &valuation.legs,
                leg_entities,
                spec.base_unit,
                valuation.effective_date,
                units,
                claim.law,
                &rate_docs,
            ) {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            let bt = proposal.base_totals.as_ref().expect("checked in admit");
            for (idx, (leg, expected_base)) in
                proposal.legs.iter().zip(&computed.base_amounts).enumerate()
            {
                if leg.base_amount != *expected_base {
                    return Ok(Err(Refusal::new(
                        code::UNBALANCED,
                        exit::REFUSAL,
                        format!(
                            "leg {idx} base_amount {:?} does not equal recomputed valuation {} under {}",
                            leg.base_amount,
                            expected_base.map_or_else(
                                || "none (a quantity carries no value)".into(),
                                |base| base.render(units)
                            ),
                            claim.law.name()
                        ),
                        "FA-INV-01 (`base` and `base-residual`: kernel recomputes leg valuations and residual absorption from the cited Rate documents)",
                        "recompute the proposal's leg.base_amount and base_totals using value_proposal",
                    )));
                }
            }
            if bt.residual != computed.residual
                || bt.debits != computed.total_debits
                || bt.credits != computed.total_credits
            {
                return Ok(Err(Refusal::new(
                    code::UNBALANCED,
                    exit::REFUSAL,
                    format!(
                        "base_totals (debits={}, credits={}, residual={:?}) does not match recomputed valuation (debits={}, credits={}, residual={:?})",
                        bt.debits,
                        bt.credits,
                        bt.residual,
                        computed.total_debits,
                        computed.total_credits,
                        computed.residual
                    ),
                    "FA-INV-01 (`base-residual`: each representable valuation adjustment is recorded and absorbed within its entity, within the law's exact bound)",
                    "record the exact residual ordinal and amount computed by the FX law",
                )));
            }
        }
        FxLawId::PeriodEndRevaluation | FxLawId::PeriodEndItemRevaluation => {
            let bt = proposal.base_totals.as_ref().expect("checked in admit");
            if bt.residual.is_some() {
                return Ok(Err(fx_structure(
                    "PeriodEndRevaluation entries carry no base_totals.residual",
                )));
            }
            // An exact Reversal keeps its origin's closing date and quote.
            if rate_docs
                .iter()
                .any(|d| d.as_of != valuation.effective_date)
            {
                return Ok(Err(fx_structure(
                    "PeriodEndRevaluation requires rate document as_of == entry effective_date",
                )));
            }
            if proposal
                .legs
                .iter()
                .any(|l| l.amount.unit != spec.base_unit || l.base_amount != Some(l.amount))
            {
                return Ok(Err(fx_structure(
                    "PeriodEndRevaluation legs must state the functional-currency carrying adjustment in base_unit",
                )));
            }
        }
        FxLawId::TranslationCurrentRate | FxLawId::RemeasurementTemporal => {
            // Only retained claims and their exact inherited reversals reach
            // this structural check. A reversal keeps the source date and
            // quote; it never requests a new translation on its own date.
            let bt = valuation.base_totals.as_ref().expect("checked in admit");
            if bt.residual.is_some() {
                return Ok(Err(fx_structure(format!(
                    "{} entries carry no base_totals.residual",
                    claim.law.name()
                ))));
            }
            if !rate_docs.iter().any(|d| {
                d.purpose == FxRatePurpose::PeriodClose && d.as_of == valuation.effective_date
            }) {
                return Ok(Err(fx_structure(format!(
                    "{} requires a PeriodClose rate document with as_of == entry effective_date",
                    claim.law.name()
                ))));
            }
            if valuation
                .legs
                .iter()
                .any(|l| l.amount.unit != spec.base_unit || l.base_amount != Some(l.amount))
            {
                return Ok(Err(fx_structure(format!(
                    "{} legs must state the translated/remeasured adjustment in base_unit",
                    claim.law.name()
                ))));
            }
        }
        FxLawId::SettlementCarryingBasis => {
            if let Err(r) = verify_realized_fx_settlement(
                &mut budget,
                valuation,
                spec,
                units,
                leg_entities,
                &rate_docs,
            ) {
                return Ok(Err(r));
            }
        }
        FxLawId::SettlementAllocatedCarrying => {
            if let Err(r) = crate::carrying::verify_allocated_fx_structure(
                &mut budget,
                valuation,
                spec,
                units,
                leg_entities,
                &rate_docs,
            ) {
                return Ok(Err(r));
            }
        }
        FxLawId::YearEndCloseCarrying => {
            // Closing's owner reproduces its saved source basis and the
            // precommit balances. A reversal reaches this point only with
            // an independently witnessed exact ancestry back to that close.
            // The separate target-class and period gates still decide if
            // it may publish; Closing currently corrects by incremental reclose.
            // No rate is invented to represent a transfer of carrying value.
            if valuation.class != EntryClass::CLOSING
                || !valuation
                    .extensions
                    .iter()
                    .any(|(tag, _)| *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION)
                || !claim.rate_doc_oids.is_empty()
                || valuation
                    .base_totals
                    .as_ref()
                    .is_none_or(|totals| totals.residual.is_some())
            {
                return Ok(Err(fx_structure(
                    "YearEndCloseCarrying requires a source-bound Closing or its exact inherited Reversal",
                )));
            }
        }
        FxLawId::CarryingTransfer => {
            let Some((_, raw)) = valuation
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION)
            else {
                return Ok(Err(fx_structure(
                    "CarryingTransfer requires its fa:fx-carrying-transfer:v1 extension",
                )));
            };
            let basis = match FxCarryingTransferBasis::decode(raw) {
                Ok(b) => b,
                Err(e) => {
                    return Ok(Err(fx_structure(format!(
                        "malformed CarryingTransfer basis extension: {e}"
                    ))));
                }
            };
            if valuation.class != EntryClass::RECLASSIFICATION
                || !claim.rate_doc_oids.is_empty()
                || valuation
                    .base_totals
                    .as_ref()
                    .is_none_or(|totals| totals.residual.is_some())
            {
                return Ok(Err(fx_structure(
                    "CarryingTransfer requires a source-bound Reclassification or its exact inherited Reversal without Rate documents or residuals",
                )));
            }
            let expected_len = if basis.moved_valuation_base == 0 {
                2
            } else {
                4
            };
            if valuation.legs.len() != expected_len {
                return Ok(Err(fx_structure(
                    "CarryingTransfer leg count disagrees with whether valuation adjustment is moved",
                )));
            }
            if valuation.legs[..2].iter().any(|leg| {
                leg.base_amount.is_none_or(|b| {
                    b.unit != spec.base_unit || b.mantissa != basis.moved_historical_base
                })
            }) {
                return Ok(Err(fx_structure(
                    "CarryingTransfer foreign leg base_amount must equal basis.moved_historical_base",
                )));
            }
            if basis.moved_valuation_base != 0 {
                let Some(val_mag) = basis.moved_valuation_base.checked_abs() else {
                    return Ok(Err(fx_structure(
                        "CarryingTransfer valuation magnitude overflow",
                    )));
                };
                if valuation.legs[2..4].iter().any(|leg| {
                    leg.amount.unit != spec.base_unit
                        || leg.amount.mantissa != val_mag
                        || leg.base_amount != Some(leg.amount)
                }) {
                    return Ok(Err(fx_structure(
                        "CarryingTransfer valuation legs must equal |moved_valuation_base| in base_unit",
                    )));
                }
            }
        }
    }

    Ok(Ok(()))
}

/// One FX-valued entry whose recorded valuation does not recompute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxConversionDrift {
    pub entry: VId,
    pub recorded_at: CommitSeq,
    /// The FX law its base_totals name (`unregistered` when none does).
    pub law: String,
    pub problem: String,
}

/// `fa verify fx-conversion`: every FX-valued entry recorded at or before
/// `known_at`, recomputed (plan §6.4, §15.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxConversionVerification {
    pub known_at: CommitSeq,
    /// Valued entries checked, by FX law name.
    pub checked: BTreeMap<String, u64>,
    /// Entries whose valuation does not recompute, in recording order.
    pub drift: Vec<FxConversionDrift>,
}

impl FxConversionVerification {
    #[must_use]
    pub fn is_green(&self) -> bool {
        self.drift.is_empty()
    }
}

/// Recompute the functional valuation of every FX-valued entry recorded at
/// or before `at` (FA-INV-01 `base`, `base-residual`, `realized-fx`): its
/// structure and per-entity balance, then its legs, totals and residual from
/// the Rate documents it cites, read at `at`, under the registered law row it
/// names (live or not now: history keeps the law it was posted under). A
/// Reversal of a SpotClose or PeriodAverage valuation must be the exact
/// side-swap of the entry it reverses, which is checked on its own row.
/// Book interpretation also comes from `at`; current authority admission
/// remains the caller's responsibility. Read-only.
pub fn verify_fx_conversions<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &fgdb_types::context::PurposeContexts,
    book: &crate::genesis::BookContext,
    at: CommitSeq,
) -> Result<FxConversionVerification, crate::KernelError> {
    let spec = book_spec_at(db, book, at)?;
    let mut out = FxConversionVerification {
        known_at: at,
        checked: BTreeMap::new(),
        drift: Vec::new(),
    };
    // An item audit covers every allocation of its account, so one verdict
    // answers for each of them.
    let mut item_audits: BTreeMap<VId, Result<(), String>> = BTreeMap::new();
    for row in crate::op_witness::vertices_at(db, at)? {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, &row, at)?;
        let proposal = &entry.proposal;
        if proposal.base_totals.is_none() && proposal.legs.iter().all(|l| l.base_amount.is_none()) {
            continue;
        }
        let law = proposal
            .base_totals
            .as_ref()
            .and_then(|bt| FxLawId::from_oid(&bt.fx_law_oid))
            .map_or("unregistered", FxLawId::name)
            .to_string();
        *out.checked.entry(law.clone()).or_default() += 1;
        let mut verification = verify_recorded(db, &spec, &book.units, at, proposal)?;
        if verification.is_ok() && crate::carrying::is_source_bound(proposal) {
            verification = crate::carrying::validate_recorded_post(
                db,
                cx,
                book,
                &entry,
                row.vid,
                row.created_at,
            )?
            .map_err(|refusal| refusal.message);
        }
        if verification.is_ok() && crate::carrying::is_carrying_transfer(proposal) {
            verification = verify_recorded_carrying_transfer(
                db,
                cx,
                book,
                spec.base_unit,
                proposal,
                row.created_at,
            )?
            .map_err(|refusal| refusal.message);
        }
        if verification.is_ok()
            && let Some((_, raw)) = proposal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::FX_REVALUATION_EXTENSION)
        {
            let basis = fa_model::FxRevaluationBasis::decode(raw)
                .map_err(|error| crate::KernelError::Corrupt(error.to_string()))?;
            if basis.item_allocation.is_some() {
                let source = basis.source_account;
                verification = match item_audits.get(&source) {
                    Some(verdict) => verdict.clone(),
                    None => {
                        let verdict = cx
                            .query()
                            .with_restriction(|| {
                                crate::revaluation::verify_item_history(db, cx, book, source, at)
                            })?
                            .map_err(|refusal| refusal.message);
                        item_audits.insert(source, verdict.clone());
                        verdict
                    }
                };
            }
        }
        if verification.is_ok()
            && proposal.class == EntryClass::CLOSING
            && proposal
                .base_totals
                .as_ref()
                .is_some_and(|totals| totals.fx_law_oid == FxLawId::YearEndCloseCarrying.oid())
            && !crate::closing::verify_recorded_carrying(
                db,
                cx,
                book,
                entry.entry_ref(row.vid),
                row.created_at,
            )?
        {
            verification = Err(
                "year-end close carrying amounts do not reproduce the saved source prefix and precommit balances"
                    .into(),
            );
        }
        if let Err(problem) = verification {
            out.drift.push(FxConversionDrift {
                entry: row.vid,
                recorded_at: row.created_at,
                law,
                problem,
            });
        }
    }
    out.drift.sort_by_key(|d| (d.recorded_at, d.entry.0));
    Ok(out)
}

/// FX interpretation and carrying relief share the selected historical root.
/// A later root cannot reinterpret a previously recorded valuation.
pub(crate) fn book_spec_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &crate::genesis::BookContext,
    at: CommitSeq,
) -> Result<BookSpec, crate::KernelError> {
    let root = db
        .vertex_at(crate::rows::book_root(), at)?
        .filter(|row| row.labels.contains(&label::BOOK))
        .ok_or_else(|| {
            crate::KernelError::Corrupt("FX book does not exist at the selected prefix".into())
        })?;
    let spec = BookSpec::decode(&crate::rows::bytes(
        &root,
        fa_model::symbols::property::FA_PAYLOAD,
        "FX book payload",
    )?)?;
    if spec.book_id != book.book_id || spec.calendar != book.calendar {
        return Err(crate::KernelError::Corrupt(
            "FX book context disagrees with the selected root".into(),
        ));
    }
    Ok(spec)
}

/// One recorded valued entry: `Err` names why its valuation does not
/// recompute.
fn verify_recorded<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    spec: &BookSpec,
    units: &UnitRegistry,
    at: CommitSeq,
    proposal: &EntryPayload,
) -> Result<Result<(), String>, crate::KernelError> {
    let leg_entities = match crate::entity::leg_entities(spec, &proposal.legs) {
        Ok(entities) => entities,
        Err(crate::entity::LegEntityError::Refused(r)) => return Ok(Err(r.message)),
        Err(crate::entity::LegEntityError::OtherDimension) => {
            return Ok(Err(
                "a leg carries a dimension other than the legal entity".into()
            ));
        }
    };
    let claim = match admit_structure(proposal, spec, &leg_entities, units) {
        Ok(Some(claim)) => claim,
        Ok(None) => return Ok(Err("base amounts without a registered FX claim".into())),
        Err(r) => return Ok(Err(r.message)),
    };
    let mut read =
        |vid: VId| -> Result<Option<VertexRow>, crate::KernelError> { Ok(db.vertex_at(vid, at)?) };
    if proposal.class == EntryClass::REVERSAL
        && matches!(
            claim.law,
            FxLawId::SpotClose
                | FxLawId::PeriodAverage
                | FxLawId::TranslationCurrentRate
                | FxLawId::RemeasurementTemporal
                | FxLawId::SettlementCarryingBasis
                | FxLawId::SettlementAllocatedCarrying
                | FxLawId::SettlementSpotCarrying
                | FxLawId::YearEndCloseCarrying
                | FxLawId::CarryingTransfer
                | FxLawId::PeriodEndItemRevaluation
        )
    {
        let Some(target) = proposal
            .supersession
            .iter()
            .find(|s| s.kind == SupersessionKind::Reverses)
            .map(|s| s.target)
        else {
            return Ok(Err("a valued Reversal names no entry it reverses".into()));
        };
        let Some(row) = read(target.vid)? else {
            return Ok(Err(format!(
                "the reversed entry {:032x} is not recorded",
                target.vid.0
            )));
        };
        let original = crate::entry_storage::decode_at(db, &row, at)?;
        if original.entry_ref(row.vid) != target
            || original.proposal.book_id != proposal.book_id
            || original.proposal.branch_id != proposal.branch_id
        {
            return Ok(Err(
                "a valued Reversal's target handle, book or branch differs from its recorded target"
                    .into(),
            ));
        }
        return Ok(
            if crate::post::exact_side_swap(&original.proposal, proposal) {
                Ok(())
            } else {
                Err(format!(
                    "not the exact side-swap of entry {:032x}: a reversal preserves the original valuation",
                    target.vid.0
                ))
            },
        );
    }
    let period = match entry_period(spec, proposal) {
        Ok(period) => period,
        Err(why) => return Ok(Err(why)),
    };
    Ok(
        match verify_claim(
            &mut read,
            spec,
            &period,
            units,
            &leg_entities,
            proposal,
            &claim,
            None,
            false,
        )? {
            Ok(()) => Ok(()),
            Err(r) => Err(r.message),
        },
    )
}

/// The period an entry was posted in, from the calendar declared at genesis
/// and its `effective_period` discriminator.
fn entry_period(spec: &BookSpec, proposal: &EntryPayload) -> Result<PeriodDef, String> {
    let date = proposal.effective_date;
    let periods = spec
        .calendar
        .fiscal_year_of(date)
        .and_then(|fy| spec.calendar.periods_for_year(fy))
        .map_err(|e| format!("effective date {}: {e}", date.render()))?;
    fa_time::resolve_period(
        &periods,
        date,
        proposal.effective_period.as_ref().map(|p| p.code.as_str()),
    )
    .cloned()
    .map_err(|e| format!("effective date {}: {e:?}", date.render()))
}

struct ComputedValuation {
    /// Each leg's value in the book's currency, or `None` for a quantity
    /// (shares, hours, goods), which carries none (fa-grdf).
    base_amounts: Vec<Option<Amount>>,
    total_debits: i128,
    total_credits: i128,
    residual: Option<Residual>,
}

#[allow(clippy::too_many_arguments)]
fn compute_entity_valuations(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    legs: &[LegPayload],
    leg_entities: &[Option<String>],
    base_unit: UnitId,
    effective_date: DateDay,
    units: &UnitRegistry,
    law: FxLawId,
    rate_docs: &[FxRateDocument],
) -> Result<ComputedValuation, Refusal> {
    let mut by_quote: BTreeMap<UnitId, &FxRateDocument> = BTreeMap::new();
    for doc in rate_docs {
        if doc.base_unit != base_unit {
            return Err(fx_structure(format!(
                "rate document base_unit {} does not match book base_unit {}",
                unit_code(units, doc.base_unit),
                unit_code(units, base_unit)
            )));
        }
        if Some(doc.purpose) != law.required_purpose() {
            return Err(fx_structure(format!(
                "rate document purpose `{}` does not match law `{}`",
                doc.purpose.as_str(),
                law.name()
            )));
        }
        if matches!(law, FxLawId::SpotClose | FxLawId::SettlementSpotCarrying)
            && doc.as_of != effective_date
        {
            return Err(fx_structure(format!(
                "SpotClose rate document as_of {} does not match entry effective_date {}",
                doc.as_of.render(),
                effective_date.render()
            )));
        }
        if units
            .get(doc.quote_unit)
            .is_some_and(|unit| is_quantity(unit.kind))
        {
            return Err(fx_structure(format!(
                "rate document quotes {}, a quantity: a price of shares, hours or goods is not an exchange rate, and a quantity carries no value in the book's currency",
                unit_code(units, doc.quote_unit)
            )));
        }
        if by_quote.insert(doc.quote_unit, doc).is_some() {
            return Err(fx_structure(format!(
                "multiple rate documents supplied for quote_unit {}",
                unit_code(units, doc.quote_unit)
            )));
        }
    }

    // Partition leg indices by (entity, foreign_unit) so each entity's foreign currency is
    // valued independently by `fa_money::value_legs`, preserving within-entity residual absorption.
    let mut entity_groups: BTreeMap<Option<String>, Vec<usize>> = BTreeMap::new();
    for (idx, entity) in leg_entities.iter().enumerate() {
        entity_groups.entry(entity.clone()).or_default().push(idx);
    }

    let mut base_amounts = vec![None; legs.len()];
    let mut total_debits = 0i128;
    let mut total_credits = 0i128;
    let mut recorded_residual: Option<Residual> = None;

    for (_entity, indices) in entity_groups {
        // Group indices within this entity by foreign currency (base_unit legs
        // stay at par, and a quantity carries no value).
        let mut foreign_units: BTreeMap<UnitId, Vec<usize>> = BTreeMap::new();
        for &idx in &indices {
            let u = legs[idx].amount.unit;
            if u != base_unit && units.get(u).is_some_and(|unit| is_quantity(unit.kind)) {
                continue;
            }
            if u == base_unit {
                base_amounts[idx] = Some(legs[idx].amount);
                match legs[idx].side {
                    Side::Debit => {
                        total_debits = total_debits
                            .checked_add(legs[idx].amount.mantissa)
                            .ok_or_else(|| fx_structure("base debit overflow"))?;
                    }
                    Side::Credit => {
                        total_credits = total_credits
                            .checked_add(legs[idx].amount.mantissa)
                            .ok_or_else(|| fx_structure("base credit overflow"))?;
                    }
                }
            } else {
                foreign_units.entry(u).or_default().push(idx);
            }
        }

        for (f_unit, f_indices) in foreign_units {
            let Some(&doc) = by_quote.get(&f_unit) else {
                return Err(fx_structure(format!(
                    "no FxRateDocument supplied for foreign unit {}",
                    unit_code(units, f_unit)
                )));
            };
            let rate = doc.to_rate(budget)?;
            let sub_legs: Vec<LegValue> = f_indices
                .iter()
                .map(|&i| LegValue {
                    side: legs[i].side,
                    amount: legs[i].amount,
                })
                .collect();
            let val = value_legs(budget, &sub_legs, base_unit, &rate, doc.rounding, units)
                .map_err(valuation_refusal)?;
            for (&orig_idx, &b_amt) in f_indices.iter().zip(&val.base_amounts) {
                base_amounts[orig_idx] = Some(b_amt);
            }
            total_debits = total_debits
                .checked_add(val.base_debits.mantissa)
                .ok_or_else(|| fx_structure("base debit overflow"))?;
            total_credits = total_credits
                .checked_add(val.base_credits.mantissa)
                .ok_or_else(|| fx_structure("base credit overflow"))?;

            if let Some((sub_target, adj)) = val.residual {
                if recorded_residual.is_some() {
                    return Err(Refusal::new(
                        code::UNBALANCED,
                        exit::REFUSAL,
                        "multiple entity/unit partitions produced non-zero FX rounding residuals in a single entry, which a single BaseTotals.residual cannot represent",
                        "FA-INV-01 (`base-residual`: each representable valuation adjustment is recorded and absorbed within its entity)",
                        "split the multi-entity FX entry into one entry per entity so each residual is recorded in its own BaseTotals",
                    ));
                }
                let orig_ordinal = u16::try_from(f_indices[sub_target])
                    .map_err(|_| fx_structure("leg ordinal exceeds u16"))?;
                recorded_residual = Some(Residual {
                    leg_ordinal: orig_ordinal,
                    amount: Amount::new(base_unit, adj),
                });
            }
        }
    }

    Ok(ComputedValuation {
        base_amounts,
        total_debits,
        total_credits,
        residual: recorded_residual,
    })
}

pub(crate) fn verify_realized_fx_settlement(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    proposal: &EntryPayload,
    spec: &BookSpec,
    units: &UnitRegistry,
    leg_entities: &[Option<String>],
    rate_docs: &[FxRateDocument],
) -> Result<(), Refusal> {
    let marked = proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_TERMS_EXTENSION);
    let ranges = if marked
        || proposal
            .legs
            .iter()
            .filter(|leg| !leg.settles.is_empty())
            .count()
            > 1
    {
        crate::carrying::settlement_ranges(proposal)?
    } else {
        std::iter::once(0..proposal.legs.len()).collect()
    };
    let terms = crate::carrying::differences::bound_terms(proposal, &ranges)?;
    for range in ranges {
        verify_realized_fx_component(
            budget,
            proposal,
            spec,
            units,
            leg_entities,
            rate_docs,
            (
                terms
                    .as_ref()
                    .and_then(|terms| terms.component(range.start)),
                range,
            ),
        )?;
    }
    Ok(())
}

fn verify_realized_fx_component(
    budget: &mut ArithmeticBudget<'_, impl Sized>,
    proposal: &EntryPayload,
    spec: &BookSpec,
    units: &UnitRegistry,
    leg_entities: &[Option<String>],
    rate_docs: &[FxRateDocument],
    (terms, range): (
        Option<&fa_model::FxSettlementComponent>,
        core::ops::Range<usize>,
    ),
) -> Result<(), Refusal> {
    let leg_entities = leg_entities
        .get(range.clone())
        .ok_or_else(|| fx_structure("FX component entity closure is incomplete"))?;
    if leg_entities
        .first()
        .is_some_and(|first| leg_entities.iter().any(|entity| entity != first))
    {
        return Err(fx_structure(
            "each FX component must balance within its own legal entity",
        ));
    }
    let start = range.start;
    let legs = &proposal.legs[range];
    let bt = proposal.base_totals.as_ref().expect("checked in admit");
    if bt.residual.is_some() {
        return Err(fx_structure(
            "SettlementCarryingBasis entries use explicit realized FX legs, not base_totals.residual",
        ));
    }
    let [rate_doc] = rate_docs else {
        return Err(fx_structure(
            "SettlementCarryingBasis requires exactly one Settlement FxRateDocument",
        ));
    };
    if rate_doc.as_of > proposal.effective_date || rate_doc.rounding != RoundingLaw::HalfEven {
        return Err(fx_structure(
            "SettlementCarryingBasis requires HalfEven and a rate document as_of no later than the entry's effective_date",
        ));
    }
    let source = legs
        .first()
        .ok_or_else(|| fx_structure("FX settlement source is absent"))?;
    if rate_doc.purpose != FxRatePurpose::Settlement
        || rate_doc.base_unit != spec.base_unit
        || source.amount.unit != rate_doc.quote_unit
    {
        return Err(fx_structure(
            "an FX settlement uses the retained Settlement quote for its exact foreign/base unit pair",
        ));
    }
    let historical = source
        .base_amount
        .ok_or_else(|| fx_structure("FX source relief is absent"))?;
    if historical.unit != spec.base_unit {
        return Err(fx_structure(
            "FX source relief has the wrong functional base unit",
        ));
    }
    let rate = rate_doc.to_rate(budget)?;
    let quoted = source
        .amount
        .convert(budget, spec.base_unit, &rate, RoundingLaw::HalfEven, units)
        .map_err(fx_structure)?;
    crate::carrying::differences::check_component(legs, start, terms, historical, quoted)
}

fn valuation_refusal(err: ValuationError) -> Refusal {
    match err {
        ValuationError::ResidualTooLarge { residual, bound } => Refusal::new(
            code::UNBALANCED,
            exit::REFUSAL,
            format!("FX valuation residual {residual} exceeds law bound {bound}"),
            "FA-INV-01 (`base-residual`: each representable valuation adjustment is within the law's exact bound)",
            "use a registered rounding law and rate document whose per-leg conversions stay within the residual bound",
        ),
        other => Refusal::new(
            code::UNBALANCED,
            exit::REFUSAL,
            format!("FX valuation refused: {other}"),
            "plan §5.2, FA-INV-01 (`base`, `base-residual`)",
            "ensure native legs balance per unit and entity before valuing into base_unit",
        ),
    }
}

fn not_implemented(what: &str) -> Refusal {
    Refusal::new(
        code::CLASS_NOT_IMPLEMENTED,
        exit::REFUSAL,
        format!("`{what}` is not implemented in this kernel slice"),
        "plan §5, §19 (workstream W2/W3)",
        "omit the field or wait for the slice that enforces its law (fa-p7r for FX, fa-bvx for dimensions, fa-cvi for supersession)",
    )
}

fn fx_structure(why: impl core::fmt::Display) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        format!("fx: {why}"),
        "plan §5.2, §6.4, registries/fx_laws.toml",
        "supply canonical FxRateDocument evidence and base_totals matching the registered FX law",
    )
}

const fn opposite(side: Side) -> Side {
    match side {
        Side::Debit => Side::Credit,
        Side::Credit => Side::Debit,
    }
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_model::{EntryOrigin, Erasable, SealKey};
    use fa_time::FiscalCalendar;

    fn carrying_close(base: i128) -> (BookSpec, UnitRegistry, EntryPayload) {
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let spec = BookSpec {
            book_id: Id128([35; 16]),
            name: "Exact carrying transfer".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("carrying-close", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let legs = [(Side::Debit, VId(1)), (Side::Credit, VId(2))]
            .into_iter()
            .map(|(side, account)| {
                let mut leg = LegPayload::simple(side, account, Amount::new(eur, 100));
                leg.base_amount = Some(Amount::new(usd, base));
                leg
            })
            .collect::<Vec<_>>();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id: spec.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::CLOSING,
            effective_date: DateDay::from_ymd(2026, 12, 31).unwrap(),
            document_date: None,
            description: Erasable::seal(
                &"Carry retained values".to_string(),
                None,
                &SealKey([36; 32]),
                [37; 32],
                [38; 24],
            ),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: Some(BaseTotals {
                unit_id: usd.0,
                debits: base,
                credits: base,
                fx_law_oid: FxLawId::YearEndCloseCarrying.oid(),
                rate_doc_oids: Vec::new(),
                residual: None,
            }),
            idempotency_key: b"carrying-close".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([39; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        (spec, units, proposal)
    }

    /// A rate whose source is blank or too long is refused with its length and
    /// with what to write, not with advice on `base_totals` (fa-b0em).
    #[test]
    fn a_rate_with_a_long_source_says_how_long_it_is() {
        let units = UnitRegistry::embedded().unwrap();
        let rate = |source: &str| {
            FxRateDocument::new(
                FxRateTerms {
                    base_unit: units.lookup("USD").unwrap(),
                    quote_unit: units.lookup("EUR").unwrap(),
                    rate_num: 118,
                    rate_den: 100,
                    rounding: RoundingLaw::HalfEven,
                },
                DateDay(20_000),
                1,
                FxRatePurpose::PeriodClose,
                source,
            )
        };
        assert!(rate(&"r".repeat(MAX_RATE_SOURCE_BYTES)).is_ok());
        for (source, length) in [
            ("r".repeat(MAX_RATE_SOURCE_BYTES + 1), "has 129 bytes"),
            ("  ".to_string(), "has 2 bytes"),
            (String::new(), "has 0 bytes"),
        ] {
            let refusal = rate(&source).unwrap_err();
            assert_eq!(refusal.code, code::STRUCTURE);
            assert!(refusal.message.contains(length), "{}", refusal.message);
            assert!(refusal.fix.contains("who published it"), "{}", refusal.fix);
        }
    }

    /// The way out names what the kernel takes for this entry, so that nobody
    /// is sent on to the next refusal: a hold is not replaced, an imported
    /// entry is on a later day (fa-ir9f), and an entry that was already taken
    /// back cannot be. Shares in the entry change nothing: the rate values its
    /// money, and they carry no value (fa-grdf).
    #[test]
    fn the_way_out_of_an_unvalued_entry_is_one_the_kernel_takes() {
        use crate::unvalued::{UnvaluedReading, unvalued_refusal};

        const REPLACE: &str = "`fa replace ";
        let (spec, units, mut sale) = carrying_close(110);
        let eur = units.get(units.lookup("EUR").unwrap()).unwrap();
        let share = units.lookup("SHARE").unwrap();
        sale.class = EntryClass::ORIGINAL;
        sale.base_totals = None;
        for leg in &mut sale.legs {
            leg.base_amount = None;
        }
        let through = sale.effective_date;
        let mut entry = sale.seal(Vec::new(), None).unwrap();
        let money = entry.proposal.legs.clone();
        let mut with_shares = money.clone();
        with_shares.extend(
            [(Side::Debit, VId(1)), (Side::Credit, VId(2))]
                .map(|(side, account)| LegPayload::simple(side, account, Amount::new(share, 7))),
        );

        for reading in [
            UnvaluedReading::Report,
            UnvaluedReading::YearEndClose { fiscal_year: 2026 },
            UnvaluedReading::Revaluation { through },
        ] {
            let mut fix = |class, legs: &[LegPayload], opposite| {
                entry.proposal.class = class;
                entry.proposal.legs = legs.to_vec();
                let named = (VId(3), &entry);
                let context = (spec.base_unit, &units);
                let refused = unvalued_refusal(reading, named, (0, eur), context, opposite);
                assert_eq!(refused.code, code::FOREIGN_UNVALUED);
                refused.fix
            };
            for (class, way) in [
                (EntryClass::ORIGINAL, REPLACE),
                (EntryClass::PENDING, "`fa resolve --intent "),
                (EntryClass::MIGRATION, REPLACE),
            ] {
                let alone = fix(class, &money, None);
                assert!(alone.contains(way), "{alone}");
                assert_eq!(alone.contains(REPLACE), way == REPLACE, "{alone}");
                assert!(!alone.contains("SHARE"), "{alone}");
                let mixed = fix(class, &with_shares, None);
                assert_eq!(mixed, alone, "shares change nothing: {mixed}");
            }
            // The month of an imported entry never opens again.
            let imported = fix(EntryClass::MIGRATION, &money, None);
            assert!(
                imported.contains(" --reason <name> --effective <YYYY-MM-DD> --intent "),
                "{imported}"
            );
            // Its one reversal is recorded, and the reading does not cover it.
            let split = fix(EntryClass::ORIGINAL, &money, Some(VId(4)));
            let way = match reading {
                UnvaluedReading::Report => "choose a range that covers both",
                UnvaluedReading::YearEndClose { .. } => "keep the books in a new book",
                UnvaluedReading::Revaluation { .. } => "for a later period, which covers both",
            };
            assert!(split.contains(way) && !split.contains(REPLACE), "{split}");
        }

        let refused = |legs: &[LegPayload], entry| {
            let moved = legs.iter().map(|leg| leg.amount.unit);
            refuse_foreign_money(moved, entry, spec.base_unit, &units)
                .unwrap_err()
                .fix
        };
        let mut correcting = entry.proposal.clone();
        for class in [EntryClass::REVISION, EntryClass::RESTATEMENT] {
            correcting.class = class;
            let way = refused(&money, Unvalued::of(&correcting));
            // The scenario sees a rate only if it was retained before the fork.
            let [rate, fork, run] = [
                "`fa fx rate add ",
                "`fa scenario fork ",
                "`fa scenario run ",
            ]
            .map(|step| way.find(step).unwrap());
            assert!(rate < fork && fork < run, "{way}");
        }
        let prior = Unvalued::PriorPeriodAdjustment;
        for legs in [&money, &with_shares] {
            assert_eq!(
                refused(legs, Unvalued::Entered),
                refused(&money, Unvalued::Entered)
            );
            let correction = refused(legs, prior);
            assert!(!correction.contains("SHARE"), "{correction}");
            // An imported entry has no reversal, and a forgotten one no target.
            for step in [
                REPLACE,
                "`fa post --intent ",
                "the same day as `effective_date`",
            ] {
                assert!(correction.contains(step), "{correction}");
            }
        }
    }

    /// fa-r8zg.32: which fresh entry needs a value, by its class and the kind
    /// of its unit.
    #[test]
    fn only_fresh_entries_in_foreign_money_need_a_value() {
        use EntryClass as C;

        let (spec, units, valued) = carrying_close(110);
        let mut entry = valued.clone();
        entry.base_totals = None;
        for leg in &mut entry.legs {
            leg.base_amount = None;
        }
        let mut admitted = |class, unit: &str, hold: Option<&EntryPayload>| {
            entry.class = class;
            let unit = units.lookup(unit).unwrap();
            for leg in &mut entry.legs {
                leg.amount.unit = unit;
            }
            match admit_fresh_unvalued(&entry, hold, spec.base_unit, &units) {
                Ok(()) => true,
                Err(refused) => {
                    assert_eq!(refused.code, code::FOREIGN_UNVALUED);
                    false
                }
            }
        };
        // An exact side swap, history, and a class with a refusal of its own.
        let exempt = [C::REVERSAL, C::MIGRATION, C::RECLASSIFICATION];
        for class in [
            C::ORIGINAL,
            C::PENDING,
            C::RESOLUTION,
            C::REVERSAL,
            C::REPLACEMENT,
            C::RECLASSIFICATION,
            C::ADJUSTING,
            C::CLOSING,
            C::ALLOCATION,
            C::REVALUATION,
            C::ELIMINATION,
            C::MIGRATION,
            C::REVISION,
            C::RESTATEMENT,
            C::PRIOR_PERIOD_ADJUSTMENT,
        ] {
            for (unit, needs_value) in [
                ("USD", false),
                ("EUR", true),
                ("JPY", true),
                ("BTC", false),
                ("SHARE", false),
                ("HOUR", false),
                ("EACH", false),
            ] {
                assert_eq!(
                    admitted(class, unit, None),
                    !needs_value || exempt.contains(&class),
                    "{class:?} in {unit}"
                );
            }
        }
        // What a hold without a value reserved can be posted; a hold with one
        // is posted with one.
        let mut hold = valued.clone();
        assert!(!admitted(C::RESOLUTION, "EUR", Some(&hold)));
        hold.base_totals = None;
        assert!(admitted(C::RESOLUTION, "EUR", Some(&hold)));
        assert!(admit_fresh_unvalued(&valued, None, spec.base_unit, &units).is_ok());
    }

    #[test]
    fn carrying_close_law_admits_exact_and_zero_foreign_carrying_without_quotes() {
        assert_eq!(FxLawId::YearEndCloseCarrying.id(), 8);
        assert_eq!(FxLawId::YearEndCloseCarrying.required_purpose(), None);
        assert_eq!(
            FxLawId::from_oid(&FxLawId::YearEndCloseCarrying.oid()),
            Some(FxLawId::YearEndCloseCarrying),
        );
        for base in [0, 137] {
            let (spec, units, mut proposal) = carrying_close(base);
            for class in [EntryClass::CLOSING, EntryClass::REVERSAL] {
                proposal.class = class;
                let claim = admit_structure(&proposal, &spec, &[None, None], &units)
                    .unwrap()
                    .unwrap();
                assert_eq!(claim.law, FxLawId::YearEndCloseCarrying);
                assert!(claim.rate_doc_oids.is_empty());
            }
        }
    }

    #[test]
    fn carrying_close_law_refuses_quotes_residuals_classes_and_changed_base_par() {
        let (spec, units, proposal) = carrying_close(137);
        let refused = |bad: &EntryPayload| {
            assert!(admit_structure(bad, &spec, &[None, None], &units).is_err());
        };
        let mut quoted = proposal.clone();
        quoted.base_totals.as_mut().unwrap().rate_doc_oids = vec![Oid([9; 32])];
        refused(&quoted);
        let mut residual = proposal.clone();
        residual.base_totals.as_mut().unwrap().residual = Some(Residual {
            leg_ordinal: 0,
            amount: Amount::new(spec.base_unit, 1),
        });
        refused(&residual);
        for class in [
            EntryClass::ORIGINAL,
            EntryClass::ADJUSTING,
            EntryClass::REVALUATION,
        ] {
            let mut bad = proposal.clone();
            bad.class = class;
            refused(&bad);
        }
        let mut unvalued = proposal.clone();
        unvalued.legs[0].base_amount = None;
        refused(&unvalued);
        let mut unbalanced = proposal.clone();
        unbalanced.legs[0].base_amount.as_mut().unwrap().mantissa += 1;
        refused(&unbalanced);
        let mut nonpar = proposal;
        for leg in &mut nonpar.legs {
            leg.amount.unit = spec.base_unit;
        }
        refused(&nonpar);
        let (spec, units, mut zero) = carrying_close(0);
        for leg in &mut zero.legs {
            leg.amount.unit = spec.base_unit;
        }
        assert!(admit_structure(&zero, &spec, &[None, None], &units).is_err());

        // An out-of-bounds residual leg ordinal must be refused structurally rather than panicking.
        let (spec, units, mut oob) = carrying_close(137);
        oob.class = EntryClass::ORIGINAL;
        let rate_oid = Oid([0x44; 32]);
        oob.evidence.push(EvidenceRef {
            document_oid: rate_oid,
            doc_commit: [0x55; 32],
            role: RATE_EVIDENCE_ROLE,
        });
        let bt = oob.base_totals.as_mut().unwrap();
        bt.fx_law_oid = FxLawId::SpotClose.oid();
        bt.rate_doc_oids = vec![rate_oid];
        bt.residual = Some(Residual {
            leg_ordinal: 99,
            amount: Amount::new(spec.base_unit, 1),
        });
        let err = admit_structure(&oob, &spec, &[None, None], &units).unwrap_err();
        assert_eq!(err.code, code::STRUCTURE);
    }
}

// =============================================================================
// CarryingTransfer foreign-currency reclassification (plan §5.2, §6.4, §8.2;
// bead `fa-r8zg.27`)
// =============================================================================

/// Journal-derived remaining native and functional carrying state of one
/// foreign-currency source leg at a fixed committed prefix (`fa-r8zg.27`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarryingTransferSourceState {
    pub source_entry: EntryRef,
    pub source_ordinal: u16,
    pub source_account: VId,
    pub source_side: Side,
    pub source_dimensions: Vec<(u32, VId)>,
    pub foreign_unit: UnitId,
    pub base_unit: UnitId,
    pub known_at: CommitSeq,
    pub original_native: i128,
    pub historical_base: i128,
    pub valuation_adjustment: i128,
    pub remaining_native: i128,
    pub remaining_base: i128,
    pub valuation_route: Option<crate::chart::FxRevaluationRoute>,
    pub latest_effective_date: DateDay,
    pub basis_digest: [u8; 32],
}

/// Prepared foreign-currency `Reclassification` proposal under `CarryingTransfer`
/// (`FX law 12`) together with its exact source-bound basis (`fa-r8zg.27`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarryingTransferPlan {
    pub source: CarryingTransferSourceState,
    pub basis: FxCarryingTransferBasis,
    pub proposal: EntryPayload,
}

impl CarryingTransferPlan {
    /// Structured audit log line (source leg, native and functional amounts
    /// moved and remaining, law id, basis digest, `known_at`) per `fa-r8zg.27`.
    #[must_use]
    pub fn log_line(&self, units: &UnitRegistry) -> String {
        let fmt = |u: UnitId, m: i128| {
            if units.get(u).is_some() {
                Amount::new(u, m).render(units)
            } else {
                m.to_string()
            }
        };
        format!(
            "carrying_transfer source={:032x}:{} moved_native={} moved_hist={} moved_val={} moved_base={} rem_native={} rem_base={} law_id={} basis_digest={} known_at={}",
            self.basis.source_entry.vid.0,
            self.basis.source_ordinal,
            fmt(self.source.foreign_unit, self.basis.moved_native),
            fmt(self.source.base_unit, self.basis.moved_historical_base),
            fmt(self.source.base_unit, self.basis.moved_valuation_base),
            fmt(self.source.base_unit, self.basis.moved_base),
            fmt(self.source.foreign_unit, self.basis.remaining_after_native),
            fmt(self.source.base_unit, self.basis.remaining_after_base),
            FxLawId::CarryingTransfer.id(),
            crate::evidence::hex(&self.basis.basis_digest),
            self.basis.known_at,
        )
    }
}

/// Derive the canonical extension-33 (`OBLIGATION_MATURITY_EXTENSION`) bytes
/// carried onto leg ordinal `1` (the destination item) of a `CarryingTransfer`,
/// relieving `prior_relief` FIFO and taking `moved_native` FIFO across sorted
/// installments (`fa-r8zg.27`).
fn carried_maturity_terms_bytes(
    src_proposal: &EntryPayload,
    source_ordinal: u16,
    prior_relief: i128,
    moved_native: i128,
    dest_legs: &[LegPayload],
) -> Result<Option<Vec<u8>>, Refusal> {
    use fa_model::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

    let Some((_, raw)) = src_proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::OBLIGATION_MATURITY_EXTENSION)
    else {
        return Ok(None);
    };
    let terms = InlineObligationTerms::decode_list(raw).map_err(|e| {
        Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!("source entry carries malformed obligation maturity terms: {e}"),
            "plan §8.2, §11.6 (CarryingTransfer preserves valid maturity terms; fa-r8zg.27)",
            "inspect the source entry's maturity terms before reclassifying",
        )
    })?;
    let Some(src_term) = terms.into_iter().find(|t| t.ordinal == source_ordinal) else {
        return Ok(None);
    };

    let dest_term = match src_term.status {
        ObligationStatus::MissingMaturity => InlineObligationTerms {
            ordinal: 1,
            status: ObligationStatus::MissingMaturity,
            installments: Vec::new(),
        },
        ObligationStatus::Disputed { reason_code } if src_term.installments.is_empty() => {
            InlineObligationTerms {
                ordinal: 1,
                status: ObligationStatus::Disputed { reason_code },
                installments: Vec::new(),
            }
        }
        status => {
            let mut sorted = src_term.installments;
            sorted.sort();
            let mut skip = prior_relief;
            let mut take = moved_native;
            let mut moved_installments = Vec::new();
            for inst in sorted {
                let relieved = skip.min(inst.amount);
                skip -= relieved;
                let avail = inst.amount - relieved;
                if avail == 0 {
                    continue;
                }
                if take == 0 {
                    break;
                }
                let slice = take.min(avail);
                take -= slice;
                moved_installments.push(ObligationInstallment {
                    due_date: inst.due_date,
                    amount: slice,
                });
            }
            if take != 0 || moved_installments.is_empty() {
                return Err(Refusal::new(
                    code::RECLASSIFICATION_SHAPE,
                    exit::REFUSAL,
                    format!(
                        "source leg maturity installments do not cover moved_native ({moved_native}) after prior relief ({prior_relief})"
                    ),
                    "plan §8.2, §11.6 (CarryingTransfer splits contractual installments FIFO; fa-r8zg.27)",
                    "inspect the source leg's maturity schedule and prior applications",
                ));
            }
            InlineObligationTerms {
                ordinal: 1,
                status,
                installments: moved_installments,
            }
        }
    };

    let bytes =
        InlineObligationTerms::encode_list_for_legs(&[dest_term], dest_legs).map_err(|e| {
            Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                format!("failed to encode carried maturity terms: {e}"),
                "plan §8.2, §11.6 (CarryingTransfer maturity extension encoding; fa-r8zg.27)",
                "check the source entry's maturity schedule",
            )
        })?;
    Ok(Some(bytes))
}

/// Compute the exact remaining native and functional carrying value of
/// `(source_entry, source_ordinal)` at committed prefix `at` by delegating
/// directly to [`crate::carrying::open_item_carrying_at`] so all carrying laws
/// (Law 4, 9, 10, 11, 12) share one recorded-effect fold (`fa-r8zg.27`).
///
/// Requires an installed caller `Cx` (e.g., inside `query` context). Prefer
/// [`carrying_transfer_source_state_at_with_cx`] when a [`fgdb_types::context::PurposeContexts`]
/// is directly in scope.
pub fn carrying_transfer_source_state_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &crate::genesis::BookContext,
    source_entry: EntryRef,
    source_ordinal: u16,
    at: CommitSeq,
) -> Outcome<CarryingTransferSourceState> {
    let current = asupersync::Cx::current().ok_or_else(|| {
        crate::KernelError::Corrupt(
            "carrying-transfer source evaluation requires an installed caller context".into(),
        )
    })?;
    let cx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&current);
    carrying_transfer_source_state_at_with_cx(db, &cx, book, source_entry, source_ordinal, at)
}

/// Explicit-context variant of [`carrying_transfer_source_state_at`].
pub fn carrying_transfer_source_state_at_with_cx<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &fgdb_types::context::PurposeContexts,
    book: &crate::genesis::BookContext,
    source_entry: EntryRef,
    source_ordinal: u16,
    at: CommitSeq,
) -> Outcome<CarryingTransferSourceState> {
    let item = match crate::carrying::open_item_carrying_at(
        db,
        cx,
        book,
        source_entry,
        source_ordinal,
        at,
    )? {
        Ok(item) => item,
        Err(mut r) => {
            if r.code == code::SETTLE_SHAPE {
                r.code = code::RECLASSIFICATION_SHAPE;
            }
            return Ok(Err(r));
        }
    };
    let foreign_unit = item.original_native.unit;
    if !book
        .units
        .get(foreign_unit)
        .is_some_and(|u| matches!(u.kind, fa_money::UnitKind::Currency { .. }))
    {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer applies only to foreign-currency legs, not unit {}",
                foreign_unit.0
            ),
            "plan §5.2, §8.2 (CarryingTransfer is for foreign currencies; base currency uses native Reclassification and commodities/shares use lot laws)",
            "use native Reclassification for base-currency legs or lot laws for non-currency quantities",
        )));
    }
    Ok(Ok(CarryingTransferSourceState {
        source_entry,
        source_ordinal,
        source_account: item.account,
        source_side: item.side,
        source_dimensions: item.dimensions,
        foreign_unit,
        base_unit: item.original_base.unit,
        known_at: item.known_at,
        original_native: item.original_native.mantissa,
        historical_base: item.historical_open_base.mantissa,
        valuation_adjustment: item.valuation_open_base.mantissa,
        remaining_native: item.open_native.mantissa,
        remaining_base: item.open_base.mantissa,
        valuation_route: item.valuation_route,
        latest_effective_date: item.latest_effective_date,
        basis_digest: item.carrying_source_digest,
    }))
}

/// Build a source-bound foreign-currency `Reclassification` proposal under
/// `FxLawId::CarryingTransfer` (`id = 12`) using `crate::carrying::remaining_carrying_relief`
/// (`RemainingCarryingValue`, `HalfEven`; `fa-r8zg.27`).
///
/// Emits 2 foreign legs when `moved_valuation_base == 0`, or 4 legs (2 foreign
/// historical legs + 2 base-currency valuation-account transfer legs) when a
/// non-zero item-allocated valuation adjustment moves with the item. Also
/// carries any extension-33 due-date maturity terms (FIFO-split on partial
/// moves) onto the destination leg (ordinal 1).
#[allow(clippy::too_many_arguments)]
pub fn prepare_foreign_reclassification<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &crate::genesis::BookContext,
    source_entry: EntryRef,
    source_ordinal: u16,
    to_account: VId,
    to_dimensions: Option<Vec<(u32, VId)>>,
    moved_native: i128,
    effective_date: DateDay,
    principal: VId,
    idempotency_key: &[u8],
    description: fa_model::Erasable<String>,
    reason_code: u16,
    evidence: Vec<EvidenceRef>,
) -> Outcome<CarryingTransferPlan> {
    let at = db.frontier()?;
    let source =
        match carrying_transfer_source_state_at(db, book, source_entry, source_ordinal, at)? {
            Ok(s) => s,
            Err(r) => return Ok(Err(r)),
        };
    if moved_native <= 0 || moved_native > source.remaining_native {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "requested native move {moved_native} exceeds remaining {} on source {:032x}:{}",
                source.remaining_native, source_entry.vid.0, source_ordinal
            ),
            "plan §8.2 (CarryingTransfer remaining balance; fa-r8zg.27)",
            "move a positive amount up to the source leg's remaining native balance",
        )));
    }
    if effective_date < source.latest_effective_date {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "foreign reclassification effective date {effective_date} precedes source carrying history date {}",
                source.latest_effective_date
            ),
            "plan §8.2 (CarryingTransfer effective date cannot precede earlier carrying effects; fa-r8zg.27)",
            "choose an effective date on or after the source item's latest revaluation or application date",
        )));
    }
    let dest_dims = to_dimensions.unwrap_or_else(|| source.source_dimensions.clone());
    if to_account == source.source_account && dest_dims == source.source_dimensions {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            "foreign reclassification destination account and dimensions must differ from the source leg",
            "plan §8.2 (Reclassifies moves balance to another account or dimension)",
            "specify a different destination account or dimension set",
        )));
    }
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    let moved_hist_amt = match crate::carrying::remaining_carrying_relief(
        &mut budget,
        Amount::new(source.foreign_unit, source.remaining_native),
        Amount::new(source.base_unit, source.historical_base),
        Amount::new(source.foreign_unit, moved_native),
    ) {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let moved_base_amt = if source.valuation_adjustment == 0 {
        moved_hist_amt
    } else {
        match crate::carrying::remaining_carrying_relief(
            &mut budget,
            Amount::new(source.foreign_unit, source.remaining_native),
            Amount::new(source.base_unit, source.remaining_base),
            Amount::new(source.foreign_unit, moved_native),
        ) {
            Ok(a) => a,
            Err(r) => return Ok(Err(r)),
        }
    };
    let moved_historical_base = moved_hist_amt.mantissa;
    let moved_base = moved_base_amt.mantissa;
    let moved_valuation_base = moved_base
        .checked_sub(moved_historical_base)
        .ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer valuation split overflow".into())
        })?;

    let (source_valuation_account, destination_valuation_account) = if moved_valuation_base != 0 {
        let routes = crate::chart::fx_revaluation_routes_at(db, book, effective_date, at)?;
        let Some(routes) = routes else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                format!(
                    "moving non-zero FX valuation adjustment ({}) requires active FX revaluation routes for both source and destination accounts, but no route map applies on {effective_date}",
                    Amount::new(source.base_unit, moved_valuation_base).render(&book.units)
                ),
                "plan §5.2, §8.2 (CarryingTransfer transfers valuation adjustment between dedicated route valuation accounts; fa-r8zg.27)",
                "install FX revaluation routes covering both source and destination accounts before reclassifying a revalued open item",
            )));
        };
        let Some(src_route) = routes.routes.get(&source.source_account).copied() else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                format!(
                    "source account {:032x} lacks an active FX revaluation route on {effective_date} for non-zero valuation adjustment",
                    source.source_account.0
                ),
                "plan §5.2, §8.2 (CarryingTransfer source valuation route; fa-r8zg.27)",
                "ensure the source account has an active FX revaluation route",
            )));
        };
        if source
            .valuation_route
            .is_some_and(|prior| prior.valuation_account != src_route.valuation_account)
        {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                "source account FX revaluation route disagrees with the item's retained valuation route",
                "plan §5.2, §8.2 (CarryingTransfer route consistency; fa-r8zg.27)",
                "preserve the source account's dedicated valuation account route",
            )));
        }
        let Some(dst_route) = routes.routes.get(&to_account).copied() else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                format!(
                    "destination account {:032x} has no active FX revaluation route on {effective_date}; moving non-zero valuation adjustment ({}) requires a destination valuation route",
                    to_account.0,
                    Amount::new(source.base_unit, moved_valuation_base).render(&book.units)
                ),
                "plan §5.2, §8.2 (CarryingTransfer cannot move a revalued item's valuation adjustment without a destination route; fa-r8zg.27)",
                "register an FX revaluation route (valuation_account and unrealized_account) for the destination account before reclassifying",
            )));
        };
        (
            Some(src_route.valuation_account),
            Some(dst_route.valuation_account),
        )
    } else {
        (None, None)
    };

    let basis = FxCarryingTransferBasis {
        source_entry,
        source_ordinal,
        known_at: at.0,
        basis_digest: source.basis_digest,
        source_remaining_native: source.remaining_native,
        source_remaining_base: source.remaining_base,
        moved_native,
        moved_historical_base,
        moved_valuation_base,
        moved_base,
        remaining_after_native: source.remaining_native - moved_native,
        remaining_after_base: source.remaining_base - moved_base,
        source_valuation_account,
        destination_valuation_account,
    };
    let basis_bytes = basis
        .encode()
        .map_err(|e| crate::KernelError::Corrupt(format!("encode CarryingTransfer basis: {e}")))?;

    let opposite = source.source_side.flipped();
    let mut release_leg = LegPayload::simple(
        opposite,
        source.source_account,
        Amount::new(source.foreign_unit, moved_native),
    );
    release_leg.base_amount = Some(moved_hist_amt);
    release_leg.dimension_set = source.source_dimensions.clone();

    let mut dest_leg = LegPayload::simple(
        source.source_side,
        to_account,
        Amount::new(source.foreign_unit, moved_native),
    );
    dest_leg.base_amount = Some(moved_hist_amt);
    dest_leg.dimension_set = dest_dims.clone();

    let mut legs = vec![release_leg, dest_leg];
    let mut base_gross = moved_historical_base;
    if let (Some(src_val), Some(dst_val)) =
        (source_valuation_account, destination_valuation_account)
    {
        let val_mag = moved_valuation_base.checked_abs().ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer valuation magnitude overflow".into())
        })?;
        let val_amt = Amount::new(source.base_unit, val_mag);
        let est_side = if moved_valuation_base > 0 {
            source.source_side
        } else {
            opposite
        };
        let mut val_release = LegPayload::simple(est_side.flipped(), src_val, val_amt);
        val_release.base_amount = Some(val_amt);
        val_release.dimension_set = source.source_dimensions.clone();

        let mut val_dest = LegPayload::simple(est_side, dst_val, val_amt);
        val_dest.base_amount = Some(val_amt);
        val_dest.dimension_set = dest_dims;

        legs.push(val_release);
        legs.push(val_dest);
        base_gross = base_gross.checked_add(val_mag).ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer base_totals overflow".into())
        })?;
    }

    let (src_entry_full, _) =
        crate::post::read_entry_at(db, source_entry.vid, at)?.ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer source entry disappeared".into())
        })?;
    let prior_relief = source
        .original_native
        .checked_sub(source.remaining_native)
        .ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer prior relief overflow".into())
        })?;
    let maturity_ext = match carried_maturity_terms_bytes(
        &src_entry_full.proposal,
        source_ordinal,
        prior_relief,
        moved_native,
        &legs,
    ) {
        Ok(bytes) => bytes,
        Err(r) => return Ok(Err(r)),
    };

    let mut extensions = Vec::with_capacity(2);
    if let Some(mbytes) = maturity_ext {
        extensions.push((fa_model::entry::OBLIGATION_MATURITY_EXTENSION, mbytes));
    }
    extensions.push((fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION, basis_bytes));

    let unit_totals = EntryPayload::fold_unit_totals(&legs)
        .map_err(|e| crate::KernelError::Corrupt(format!("CarryingTransfer unit_totals: {e:?}")))?;
    let mut ev = evidence;
    ev.sort();
    ev.dedup();
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::RECLASSIFICATION,
        effective_date,
        document_date: Some(effective_date),
        description,
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: Some(BaseTotals {
            unit_id: source.base_unit.0,
            debits: base_gross,
            credits: base_gross,
            fx_law_oid: FxLawId::CarryingTransfer.oid(),
            rate_doc_oids: Vec::new(),
            residual: None,
        }),
        idempotency_key: idempotency_key.to_vec(),
        origin: fa_model::EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(b"fa:intent:v1", &[idempotency_key])),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: ev,
        supersession: vec![Supersession {
            target: source_entry,
            kind: SupersessionKind::Reclassifies,
            reason_code,
        }],
        pending: None,
        external_ids: Vec::new(),
        extensions,
        tags: Vec::new(),
    };
    Ok(Ok(CarryingTransferPlan {
        source,
        basis,
        proposal,
    }))
}

/// Transactional verification of a fresh foreign-currency `Reclassification`
/// under `FxLawId::CarryingTransfer` (`fa-r8zg.27`):
/// - Rejects stale basis / stale prefix with `FA-REF-030` (`CONFLICT`);
/// - Rejects caller-typed functional amounts that diverge from exact
///   `RemainingCarryingValue` (`HalfEven`) historical and valuation splits;
/// - Verifies 2-leg shape when `moved_valuation_base == 0` and 4-leg shape
///   with active source & destination FX revaluation routes when non-zero;
/// - Verifies carried due-date maturity terms (extension 33);
/// - Rejects any cited `Rate` document or conversion residual.
pub(crate) fn verify_carrying_transfer_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    cx: &fgdb_types::context::PurposeContexts,
    book: &crate::genesis::BookContext,
    base_unit: UnitId,
    target: EntryRef,
    proposal: &EntryPayload,
) -> Outcome<()> {
    // Witness source SUPERSEDES in-edges so concurrent transfers/settlements conflict under FCW.
    let _ = txn.in_neighbours(db, target.vid, relation::SUPERSEDES)?;
    verify_carrying_transfer_at_prefix(db, cx, book, base_unit, target, proposal, txn.basis())
}

/// Verify a recorded `CarryingTransfer` entry against its live source carrying
/// state at the exact prefix `CommitSeq(recorded_at.0 - 1)` preceding its commit
/// (`fa verify fx-conversion`).
fn verify_recorded_carrying_transfer<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &fgdb_types::context::PurposeContexts,
    book: &crate::genesis::BookContext,
    base_unit: UnitId,
    proposal: &EntryPayload,
    recorded_at: CommitSeq,
) -> Outcome<()> {
    let Some(pre_seq) = recorded_at.0.checked_sub(1).filter(|&s| s > 0) else {
        return Ok(Err(fx_structure(
            "recorded CarryingTransfer lacks a preceding commit prefix",
        )));
    };
    let [sup] = proposal.supersession.as_slice() else {
        return Ok(Err(fx_structure(
            "recorded CarryingTransfer must cite exactly one Reclassifies target",
        )));
    };
    if sup.kind != SupersessionKind::Reclassifies {
        return Ok(Err(fx_structure(
            "recorded CarryingTransfer supersession must have kind Reclassifies",
        )));
    }
    verify_carrying_transfer_at_prefix(
        db,
        cx,
        book,
        base_unit,
        sup.target,
        proposal,
        CommitSeq(pre_seq),
    )
}

fn verify_carrying_transfer_at_prefix<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    cx: &fgdb_types::context::PurposeContexts,
    book: &crate::genesis::BookContext,
    base_unit: UnitId,
    target: EntryRef,
    proposal: &EntryPayload,
    prefix: CommitSeq,
) -> Outcome<()> {
    let Some((_, raw)) = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION)
    else {
        return Ok(Err(fx_structure(
            "CarryingTransfer Reclassification is missing its fa:fx-carrying-transfer:v1 basis extension",
        )));
    };
    let basis = match FxCarryingTransferBasis::decode(raw) {
        Ok(b) => b,
        Err(e) => {
            return Ok(Err(fx_structure(format!(
                "invalid fa:fx-carrying-transfer:v1 extension: {e}"
            ))));
        }
    };
    if basis.source_entry != target {
        return Ok(Err(fx_structure(
            "CarryingTransfer basis source_entry does not match supersession Reclassifies target",
        )));
    }
    if basis.known_at > prefix.0 {
        return Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            format!(
                "CarryingTransfer basis known_at {} is ahead of transaction frontier {}",
                basis.known_at, prefix.0
            ),
            "plan §8.2 (CarryingTransfer source prefix binding; fa-r8zg.27)",
            "re-plan the foreign reclassification against the current frontier",
        )));
    }
    let live = match carrying_transfer_source_state_at_with_cx(
        db,
        cx,
        book,
        target,
        basis.source_ordinal,
        prefix,
    )? {
        Ok(s) => s,
        Err(r) => return Ok(Err(r)),
    };
    if live.basis_digest != basis.basis_digest
        || live.remaining_native != basis.source_remaining_native
        || live.remaining_base != basis.source_remaining_base
    {
        return Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            format!(
                "stale CarryingTransfer basis (prepared at known_at={}, live frontier={}): source remaining carrying state changed",
                basis.known_at, prefix.0
            ),
            "plan §8.2 (CarryingTransfer stale basis conflicts; fa-r8zg.27)",
            "re-plan the foreign reclassification against the current frontier",
        )));
    }
    if proposal.effective_date < live.latest_effective_date {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer effective date {} precedes source carrying history date {}",
                proposal.effective_date, live.latest_effective_date
            ),
            "plan §8.2 (CarryingTransfer effective date ordering; fa-r8zg.27)",
            "choose an effective date on or after the source item's latest revaluation or application date",
        )));
    }
    if basis.moved_native <= 0 || basis.moved_native > live.remaining_native {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer moved_native {} is outside live remaining range 1..={}",
                basis.moved_native, live.remaining_native
            ),
            "plan §8.2 (CarryingTransfer remaining balance; fa-r8zg.27)",
            "move a positive amount up to the remaining native balance",
        )));
    }

    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    let expected_hist = match crate::carrying::remaining_carrying_relief(
        &mut budget,
        Amount::new(live.foreign_unit, live.remaining_native),
        Amount::new(base_unit, live.historical_base),
        Amount::new(live.foreign_unit, basis.moved_native),
    ) {
        Ok(a) => a,
        Err(r) => return Ok(Err(r)),
    };
    let expected_total = if live.valuation_adjustment == 0 {
        expected_hist
    } else {
        match crate::carrying::remaining_carrying_relief(
            &mut budget,
            Amount::new(live.foreign_unit, live.remaining_native),
            Amount::new(base_unit, live.remaining_base),
            Amount::new(live.foreign_unit, basis.moved_native),
        ) {
            Ok(a) => a,
            Err(r) => return Ok(Err(r)),
        }
    };
    let expected_val = expected_total
        .mantissa
        .checked_sub(expected_hist.mantissa)
        .ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer valuation split overflow".into())
        })?;
    if basis.moved_historical_base != expected_hist.mantissa
        || basis.moved_valuation_base != expected_val
        || basis.moved_base != expected_total.mantissa
    {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "caller-typed functional amount does not equal CarryingTransfer RemainingCarryingValue relief (historical={}, valuation={}, total={})",
                expected_hist.render(&book.units),
                Amount::new(base_unit, expected_val).render(&book.units),
                expected_total.render(&book.units),
            ),
            "plan §5.2, §6.4, §8.2 (CarryingTransfer rejects caller-typed functional amounts; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification so functional relief follows RemainingCarryingValue (HalfEven)",
        )));
    }

    let expected_legs = if expected_val == 0 { 2 } else { 4 };
    if proposal.legs.len() != expected_legs {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer Reclassification requires exactly {expected_legs} legs, found {}",
                proposal.legs.len()
            ),
            "plan §8.2 (CarryingTransfer 2-leg / 4-leg shape; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification",
        )));
    }
    let expected_native = Amount::new(live.foreign_unit, basis.moved_native);
    let rel_leg = &proposal.legs[0];
    let dst_leg = &proposal.legs[1];
    if !rel_leg.settles.is_empty()
        || !dst_leg.settles.is_empty()
        || rel_leg.amount != expected_native
        || dst_leg.amount != expected_native
        || rel_leg.account_ref != live.source_account
        || rel_leg.side != live.source_side.flipped()
        || rel_leg.dimension_set != live.source_dimensions
        || dst_leg.side != live.source_side
        || (dst_leg.account_ref == live.source_account
            && dst_leg.dimension_set == live.source_dimensions)
    {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            "CarryingTransfer legs[0..2] must relieve the source leg and open a distinct destination with exact moved_native and no settlements",
            "plan §8.2 (CarryingTransfer source relief and destination shape; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification",
        )));
    }
    if rel_leg.base_amount != Some(expected_hist) || dst_leg.base_amount != Some(expected_hist) {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer foreign legs base_amount must equal exact historical carrying relief ({})",
                expected_hist.render(&book.units)
            ),
            "plan §5.2, §6.4, §8.2 (CarryingTransfer historical base split; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification",
        )));
    }

    let mut expected_gross = expected_hist.mantissa;
    if expected_val != 0 {
        let Some(routes) =
            crate::chart::fx_revaluation_routes_at(db, book, proposal.effective_date, prefix)?
        else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                "CarryingTransfer with non-zero valuation adjustment requires active FX revaluation routes",
                "plan §5.2, §8.2 (CarryingTransfer valuation route enforcement; fa-r8zg.27)",
                "install active FX revaluation routes covering source and destination accounts",
            )));
        };
        let Some(src_route) = routes.routes.get(&live.source_account).copied() else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                "source account lacks an active FX revaluation route for non-zero valuation transfer",
                "plan §5.2, §8.2 (CarryingTransfer source valuation route; fa-r8zg.27)",
                "ensure the source account has an active FX revaluation route",
            )));
        };
        let Some(dst_route) = routes.routes.get(&dst_leg.account_ref).copied() else {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                format!(
                    "destination account {:032x} lacks an active FX revaluation route required to receive non-zero valuation adjustment",
                    dst_leg.account_ref.0
                ),
                "plan §5.2, §8.2 (CarryingTransfer destination valuation route; fa-r8zg.27)",
                "register an FX revaluation route for the destination account before reclassifying",
            )));
        };
        let val_mag = expected_val.checked_abs().ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer valuation magnitude overflow".into())
        })?;
        let val_amt = Amount::new(base_unit, val_mag);
        let est_side = if expected_val > 0 {
            live.source_side
        } else {
            live.source_side.flipped()
        };
        let val_rel = &proposal.legs[2];
        let val_dst = &proposal.legs[3];
        if basis.source_valuation_account != Some(src_route.valuation_account)
            || basis.destination_valuation_account != Some(dst_route.valuation_account)
            || !val_rel.settles.is_empty()
            || !val_dst.settles.is_empty()
            || val_rel.account_ref != src_route.valuation_account
            || val_rel.side != est_side.flipped()
            || val_rel.amount != val_amt
            || val_rel.base_amount != Some(val_amt)
            || val_rel.dimension_set != live.source_dimensions
            || val_dst.account_ref != dst_route.valuation_account
            || val_dst.side != est_side
            || val_dst.amount != val_amt
            || val_dst.base_amount != Some(val_amt)
            || val_dst.dimension_set != dst_leg.dimension_set
        {
            return Ok(Err(Refusal::new(
                code::RECLASSIFICATION_SHAPE,
                exit::REFUSAL,
                "CarryingTransfer valuation legs[2..4] must move exact valuation adjustment from source route to destination route",
                "plan §5.2, §8.2 (CarryingTransfer valuation leg conservation; fa-r8zg.27)",
                "recompute the foreign reclassification with prepare_foreign_reclassification",
            )));
        }
        expected_gross = expected_gross.checked_add(val_mag).ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer base_totals overflow".into())
        })?;
    }

    if proposal
        .base_totals
        .as_ref()
        .is_none_or(|bt| bt.debits != expected_gross || bt.credits != expected_gross)
    {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            format!(
                "CarryingTransfer BaseTotals must equal exact functional total ({})",
                Amount::new(base_unit, expected_gross).render(&book.units)
            ),
            "plan §5.2, §6.4, §8.2 (CarryingTransfer BaseTotals conservation; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification",
        )));
    }

    // Verify carried extension-33 due-date maturity terms match source leg's schedule.
    let (src_entry_full, _) =
        crate::post::read_entry_at(db, target.vid, prefix)?.ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer target entry missing".into())
        })?;
    let prior_relief = live
        .original_native
        .checked_sub(live.remaining_native)
        .ok_or_else(|| {
            crate::KernelError::Corrupt("CarryingTransfer prior relief overflow".into())
        })?;
    let expected_maturity = match carried_maturity_terms_bytes(
        &src_entry_full.proposal,
        basis.source_ordinal,
        prior_relief,
        basis.moved_native,
        &proposal.legs,
    ) {
        Ok(bytes) => bytes,
        Err(r) => return Ok(Err(r)),
    };
    let actual_maturity = proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::OBLIGATION_MATURITY_EXTENSION)
        .map(|(_, b)| b.as_slice());
    if actual_maturity != expected_maturity.as_deref() {
        return Ok(Err(Refusal::new(
            code::RECLASSIFICATION_SHAPE,
            exit::REFUSAL,
            "CarryingTransfer maturity terms (extension 33) must carry the source leg's FIFO remaining due-date schedule onto leg 1",
            "plan §8.2, §11.6 (CarryingTransfer due-date preservation; fa-r8zg.27)",
            "recompute the foreign reclassification with prepare_foreign_reclassification",
        )));
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod carrying_transfer_test_harness {
    use super::*;
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{AccountType, Erasable, PeriodRef, SealKey, SymbolTable, account_vid};
    use fa_policy::Capability;
    use fa_time::{FiscalCalendar, PeriodTransition};
    use fgdb::DatabaseKeys;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::chart::{FxRevaluationRoute, FxRevaluationRoutesRequest, set_fx_revaluation_routes};
    use crate::genesis::{AccountSpec, BookContext, UnitPolicy};
    use crate::post::{PostRequest, Posted, post};
    use crate::revaluation::{FxRevaluationRequest, prepare_fx_revaluation};

    pub const OPERATOR: VId = VId(801);

    pub struct FxReclassHarness {
        pub runtime: asupersync::runtime::Runtime,
        pub ctx: PurposeContexts,
        pub db: Database<fgdb::MemVfs>,
        pub book: BookContext,
        pub spec: BookSpec,
        pub usd: UnitId,
        pub eur: UnitId,
        pub ar_wrong: VId,
        pub ar_right: VId,
        pub ar_val: VId,
        pub ar_right_val: VId,
        pub rev_eur: VId,
        pub fx_unrealized: VId,
        pub cash_usd: VId,
        pub fx_conv: VId,
        pub fx_realized: VId,
        pub cap: Capability,
        pub doc_ref: EvidenceRef,
        pub day_post: DateDay,
        pub day_reval: DateDay,
        pub day_reclass: DateDay,
    }

    impl FxReclassHarness {
        pub fn new(seed: u8) -> Self {
            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [seed; 32],
                DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
                [seed.wrapping_add(2); 32],
            );
            let mut db = runtime
                .block_on(Database::open_memory(&ctx.commit(), keys))
                .unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let eur = units.lookup("EUR").unwrap();
            let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
            let symbols = SymbolTable::compiled();
            let opening = DateDay::from_ymd(2026, 1, 1).unwrap();
            let spec = BookSpec {
                book_id: Id128([seed.wrapping_add(3); 16]),
                name: "fx-carrying-transfer-test".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: Some(opening),
            };
            runtime
                .block_on(crate::genesis::create_book(
                    &mut db, &ctx, &spec, &units, &symbols,
                ))
                .unwrap();
            let book = BookContext {
                book_id: spec.book_id,
                calendar,
                units,
                seal_key: SealKey([seed.wrapping_add(4); 32]),
                symbols,
            };
            let cap = Capability::embedded(OPERATOR, &["read", "post", "schema_change", "close"])
                .unwrap();
            let accounts = vec![
                AccountSpec {
                    code: "1000".into(),
                    name: "Cash USD".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1090".into(),
                    name: "FX Conversion".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::AnyCurrency,
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1200".into(),
                    name: "AR EUR Wrong".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(eur),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1205".into(),
                    name: "AR EUR Valuation Allowance".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1210".into(),
                    name: "AR EUR Right".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(eur),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "1215".into(),
                    name: "AR EUR Right Valuation Allowance".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "4000".into(),
                    name: "Revenue EUR".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::AnyCurrency,
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "7100".into(),
                    name: "Unrealized FX".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "7200".into(),
                    name: "Realized FX".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
            ];
            let chart_desc = Erasable::seal(
                &"install chart".to_string(),
                None,
                &book.seal_key,
                [seed; 32],
                [seed; 24],
            );
            runtime
                .block_on(crate::genesis::install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &accounts,
                    OPERATOR,
                    opening,
                    b"fx-reclass:chart",
                    chart_desc,
                    &cap,
                ))
                .unwrap()
                .unwrap();
            let pdesc = Erasable::seal(
                &"create periods".to_string(),
                None,
                &book.seal_key,
                [seed.wrapping_add(5); 32],
                [seed.wrapping_add(5); 24],
            );
            runtime
                .block_on(crate::period_creation::create_periods(
                    &mut db, &ctx, &book, 2026, OPERATOR, pdesc, &cap,
                ))
                .unwrap()
                .unwrap();
            for pcode in ["FY2026-P01", "FY2026-P02"] {
                let d = Erasable::seal(
                    &format!("open {pcode}"),
                    None,
                    &book.seal_key,
                    [seed.wrapping_add(6); 32],
                    [seed.wrapping_add(6); 24],
                );
                runtime
                    .block_on(crate::period::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        pcode,
                        PeriodTransition::Open,
                        OPERATOR,
                        1,
                        format!("open:{pcode}").as_bytes(),
                        d,
                        &cap,
                        &[],
                    ))
                    .unwrap()
                    .unwrap();
            }
            let doc = Document {
                book_id: book.book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: OPERATOR,
                bytes: format!("fx-reclass-invoice-{seed}").into_bytes(),
            };
            runtime
                .block_on(crate::evidence::add_document(&mut db, &ctx, &book, &doc))
                .unwrap()
                .unwrap();
            let doc_ref = doc.evidence_ref(1);
            let ar_wrong = account_vid(book.book_id, "1200");
            let ar_right = account_vid(book.book_id, "1210");
            let ar_val = account_vid(book.book_id, "1205");
            let ar_right_val = account_vid(book.book_id, "1215");
            let rev_eur = account_vid(book.book_id, "4000");
            let fx_unrealized = account_vid(book.book_id, "7100");
            let cash_usd = account_vid(book.book_id, "1000");
            let fx_conv = account_vid(book.book_id, "1090");
            let fx_realized = account_vid(book.book_id, "7200");
            Self {
                runtime,
                ctx,
                db,
                book,
                spec,
                usd,
                eur,
                ar_wrong,
                ar_right,
                ar_val,
                ar_right_val,
                rev_eur,
                fx_unrealized,
                cash_usd,
                fx_conv,
                fx_realized,
                cap,
                doc_ref,
                day_post: DateDay::from_ymd(2026, 1, 10).unwrap(),
                day_reval: DateDay::from_ymd(2026, 1, 31).unwrap(),
                day_reclass: DateDay::from_ymd(2026, 2, 5).unwrap(),
            }
        }

        pub fn seal(&self, text: &str, nonce: u8) -> Erasable<String> {
            Erasable::seal(
                &text.to_string(),
                None,
                &self.book.seal_key,
                [nonce; 32],
                [nonce; 24],
            )
        }

        pub fn add_rate(
            &mut self,
            num: u128,
            den: u128,
            as_of: DateDay,
            purpose: FxRatePurpose,
        ) -> FxRateDocument {
            let rate = FxRateDocument::new(
                FxRateTerms {
                    base_unit: self.usd,
                    quote_unit: self.eur,
                    rate_num: num,
                    rate_den: den,
                    rounding: RoundingLaw::HalfEven,
                },
                as_of,
                1_000,
                purpose,
                "ecb-test-feed",
            )
            .unwrap();
            let doc = rate.document(self.book.book_id, OPERATOR, 3).unwrap();
            self.runtime
                .block_on(crate::evidence::add_document(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    &doc,
                ))
                .unwrap()
                .unwrap();
            rate
        }

        pub fn post_eur_invoice(
            &mut self,
            eur_mantissa: i128,
            rate_num: u128,
            rate_den: u128,
            key: &[u8],
            nonce: u8,
        ) -> (EntryRef, FxRateDocument) {
            let rate = self.add_rate(rate_num, rate_den, self.day_post, FxRatePurpose::SpotClose);
            let legs = vec![
                LegPayload::simple(
                    Side::Debit,
                    self.ar_wrong,
                    Amount::new(self.eur, eur_mantissa),
                ),
                LegPayload::simple(
                    Side::Credit,
                    self.rev_eur,
                    Amount::new(self.eur, eur_mantissa),
                ),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            let raw = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: self.day_post,
                document_date: Some(self.day_post),
                description: self.seal("EUR invoice", nonce),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: fa_model::EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(b"fa:intent:v1", &[key])),
                    intent_kind: 1,
                },
                principal_ref: OPERATOR,
                session_ref: None,
                evidence: vec![self.doc_ref],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let stripped = Cx::detached_cancel_context();
            let mut budget =
                ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
            let valued = value_proposal(
                &mut budget,
                raw,
                &self.spec,
                &self.book.units,
                FxLawId::SpotClose,
                std::slice::from_ref(&rate),
            )
            .unwrap();
            let posted = self.commit_proposal(valued).unwrap();
            (posted.entry_ref(), rate)
        }

        pub fn install_source_only_reval_route(&mut self, nonce: u8) {
            let mut routes = BTreeMap::new();
            routes.insert(
                self.ar_wrong,
                FxRevaluationRoute {
                    valuation_account: self.ar_val,
                    unrealized_account: self.fx_unrealized,
                },
            );
            let req = FxRevaluationRoutesRequest {
                principal: OPERATOR,
                effective_from: DateDay::from_ymd(2026, 1, 1).unwrap(),
                routes,
                idempotency_key: format!("fx-routes-src:{nonce}").into_bytes(),
                description: self.seal("install source-only FX revaluation route", nonce),
            };
            self.runtime
                .block_on(set_fx_revaluation_routes(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    &self.cap,
                    req,
                ))
                .unwrap()
                .unwrap();
        }

        pub fn install_reval_route(&mut self, nonce: u8) {
            let mut routes = BTreeMap::new();
            routes.insert(
                self.ar_wrong,
                FxRevaluationRoute {
                    valuation_account: self.ar_val,
                    unrealized_account: self.fx_unrealized,
                },
            );
            routes.insert(
                self.ar_right,
                FxRevaluationRoute {
                    valuation_account: self.ar_right_val,
                    unrealized_account: self.fx_unrealized,
                },
            );
            let req = FxRevaluationRoutesRequest {
                principal: OPERATOR,
                effective_from: DateDay::from_ymd(2026, 1, 1).unwrap(),
                routes,
                idempotency_key: format!("fx-routes:{nonce}").into_bytes(),
                description: self.seal("install FX revaluation routes", nonce),
            };
            self.runtime
                .block_on(set_fx_revaluation_routes(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    &self.cap,
                    req,
                ))
                .unwrap()
                .unwrap();
        }

        pub fn post_revaluation(
            &mut self,
            rate_num: u128,
            rate_den: u128,
            item_allocation: bool,
            key: &[u8],
            nonce: u8,
        ) {
            self.post_revaluation_on(
                self.ar_wrong,
                "FY2026-P01",
                self.day_reval,
                rate_num,
                rate_den,
                item_allocation,
                key,
                nonce,
            );
        }

        #[allow(clippy::too_many_arguments)]
        pub fn post_revaluation_on(
            &mut self,
            source_account: VId,
            period: &str,
            day: DateDay,
            rate_num: u128,
            rate_den: u128,
            item_allocation: bool,
            key: &[u8],
            nonce: u8,
        ) {
            let rate = self.add_rate(rate_num, rate_den, day, FxRatePurpose::PeriodClose);
            let rate_ev = rate.evidence_ref(self.book.book_id).unwrap();
            let req = FxRevaluationRequest {
                period: period.into(),
                source_account,
                rate_document: rate_ev.document_oid,
                entity: None,
                item_allocation,
            };
            let stripped = Cx::detached_cancel_context();
            let mut budget =
                ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
            let prep = prepare_fx_revaluation(
                &self.db,
                &self.ctx,
                &self.book,
                &self.cap,
                &req,
                &mut budget,
            )
            .unwrap()
            .unwrap();
            let tmpl = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::REVALUATION,
                effective_date: day,
                document_date: Some(day),
                description: self.seal("month-end FX revaluation", nonce),
                effective_period: Some(PeriodRef {
                    calendar: self.book.calendar.id.clone(),
                    code: period.into(),
                }),
                legs: Vec::new(),
                control: None,
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: fa_model::EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(b"fa:intent:v1", &[key])),
                    intent_kind: 1,
                },
                principal_ref: OPERATOR,
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let proposal = prep.proposal(tmpl).unwrap();
            self.commit_proposal(proposal).unwrap();
        }

        /// Direct journal fold of net `(native, functional_base)` signed balances
        /// (`Debit - Credit`) for `(account, unit)` at the current frontier.
        pub fn account_net_native_and_base(&self, account: VId, unit: UnitId) -> (i128, i128) {
            let at = self.db.frontier().unwrap();
            let mut native = 0i128;
            let mut base = 0i128;
            for row in crate::op_witness::vertices_at(&self.db, at).unwrap() {
                if !row.labels.contains(&label::ENTRY) {
                    continue;
                }
                let entry = crate::entry_storage::decode_at(&self.db, &row, at).unwrap();
                if entry.proposal.book_id != self.book.book_id
                    || entry.proposal.branch_id != Id128::TRUNK
                    || entry.proposal.class.is_control()
                    || entry.proposal.class == EntryClass::PENDING
                {
                    continue;
                }
                for leg in &entry.proposal.legs {
                    if leg.account_ref != account || leg.amount.unit != unit {
                        continue;
                    }
                    let sign = if leg.side == Side::Debit { 1 } else { -1 };
                    native += sign * leg.amount.mantissa;
                    if let Some(b) = leg.base_amount {
                        base += sign * b.mantissa;
                    }
                }
            }
            (native, base)
        }

        #[allow(clippy::too_many_arguments)]
        pub fn post_settlement(
            &mut self,
            target: EntryRef,
            target_ordinal: u16,
            eur_mantissa: i128,
            usd_cash: i128,
            rate_num: u128,
            rate_den: u128,
            day: DateDay,
            key: &[u8],
            nonce: u8,
        ) -> Result<Posted, Refusal> {
            let rate = self.add_rate(rate_num, rate_den, day, FxRatePurpose::Settlement);
            let rate_ev = rate.evidence_ref(self.book.book_id).unwrap();
            let req = crate::carrying::FxSettlementRequest {
                target,
                target_ordinal,
                amount: Amount::new(self.eur, eur_mantissa),
                settlement_amount: Amount::new(self.usd, usd_cash),
                settlement_account: self.cash_usd,
                conversion_account: self.fx_conv,
                realized_fx_account: self.fx_realized,
                rate_document: rate_ev.document_oid,
            };
            let tmpl = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: Some(day),
                description: self.seal("FX settlement", nonce),
                effective_period: None,
                legs: Vec::new(),
                control: None,
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: fa_model::EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(b"fa:intent:v1", &[key])),
                    intent_kind: 1,
                },
                principal_ref: OPERATOR,
                session_ref: None,
                evidence: vec![self.doc_ref],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let stripped = Cx::detached_cancel_context();
            let mut budget =
                ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
            let prep = crate::carrying::prepare_fx_settlement(
                &self.db,
                &self.ctx,
                &self.book,
                &self.cap,
                &req,
                tmpl,
                &mut budget,
            )
            .unwrap()?;
            self.commit_proposal(prep.into_proposal())
        }

        pub fn commit_proposal(&mut self, proposal: EntryPayload) -> Result<Posted, Refusal> {
            self.runtime
                .block_on(post(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    PostRequest {
                        proposal,
                        approvals: Vec::new(),
                        capability: self.cap.clone(),
                        plan_certificate: None,
                    },
                ))
                .unwrap()
        }
    }
}

/// Acceptance test for `fa-r8zg.27`: full foreign-currency reclassification
/// under `CarryingTransfer` transfers exact remaining carrying value including
/// retained revaluation adjustments, emits no FX gain/loss, and refuses
/// caller-typed functional amounts, attached rate documents, and stale prefixes.
#[cfg(test)]
#[test]
fn foreign_reclassification_transfers_remaining_carrying_value_exactly() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(71);
    h.install_reval_route(70);
    // 100.00 EUR receivable posted at 1.10 USD/EUR (= 110.00 USD) to wrong account `1200`.
    let (src_ref, spot_rate) = h.post_eur_invoice(10_000, 11, 10, b"inv:eur:100", 72);
    // Month-end item-allocated revaluation raises carrying value by +8.00 USD (to 118.00 USD at 1.18).
    h.post_revaluation(59, 50, true, b"reval:p01", 73);

    // Prepare full foreign reclassification from `1200` (wrong) to `1210` (right).
    let plan = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                10_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:full",
                h.seal("reclass EUR AR to correct account", 74),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(plan.basis.source_remaining_native, 10_000);
    assert_eq!(plan.basis.source_remaining_base, 11_800);
    assert_eq!(plan.basis.moved_native, 10_000);
    assert_eq!(plan.basis.moved_historical_base, 11_000);
    assert_eq!(plan.basis.moved_valuation_base, 800);
    assert_eq!(plan.basis.moved_base, 11_800);
    assert_eq!(plan.basis.source_valuation_account, Some(h.ar_val));
    assert_eq!(
        plan.basis.destination_valuation_account,
        Some(h.ar_right_val)
    );
    assert_eq!(plan.proposal.legs.len(), 4);
    assert_eq!(plan.basis.remaining_after_native, 0);
    assert_eq!(plan.basis.remaining_after_base, 0);
    assert!(plan.log_line(&h.book.units).contains("law_id=12"));

    // Planted negative 1: caller-typed functional amount (105.00 USD instead of 110.00 USD historical) is refused!
    let mut forged_amt = plan.proposal.clone();
    for leg in &mut forged_amt.legs[..2] {
        leg.base_amount = Some(Amount::new(h.usd, 10_500));
    }
    forged_amt.base_totals.as_mut().unwrap().debits = 11_300;
    forged_amt.base_totals.as_mut().unwrap().credits = 11_300;
    forged_amt.idempotency_key = b"reclass:forged-amt".to_vec();
    assert!(h.commit_proposal(forged_amt).is_err());

    // Planted negative 2: attaching a Rate document to CarryingTransfer is refused!
    let mut with_rate = plan.proposal.clone();
    let rate_ev = spot_rate.evidence_ref(h.book.book_id).unwrap();
    with_rate.evidence.push(rate_ev);
    with_rate.evidence.sort();
    with_rate.base_totals.as_mut().unwrap().rate_doc_oids = vec![rate_ev.document_oid];
    with_rate.idempotency_key = b"reclass:with-rate".to_vec();
    assert!(h.commit_proposal(with_rate).is_err());

    // Planted negative 3: stale prefix conflicts after an intervening partial transfer!
    let partial_first = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                4_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:part1",
                h.seal("first 40 EUR", 75),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(partial_first.basis.moved_base, 4_720);
    h.commit_proposal(partial_first.proposal).unwrap();

    // Now the earlier `plan` (prepared before `part1`) has a stale prefix -> MUST CONFLICT!
    let stale_err = h.commit_proposal(plan.proposal).unwrap_err();
    assert_eq!(stale_err.code, code::CONFLICT);
    assert_eq!(stale_err.exit, exit::CONFLICT);

    // Re-planning against the fresh frontier transfers the exact remaining 60.00 EUR / 70.80 USD!
    let partial_second = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                6_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:part2",
                h.seal("remaining 60 EUR", 76),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(partial_second.basis.moved_native, 6_000);
    assert_eq!(partial_second.basis.moved_base, 7_080);
    assert_eq!(partial_second.basis.remaining_after_base, 0);
    h.commit_proposal(partial_second.proposal).unwrap();

    // Final source state has 0 native and 0 carrying base remaining!
    let final_state = carrying_transfer_source_state_at_with_cx(
        &h.db,
        &h.ctx,
        &h.book,
        src_ref,
        0,
        h.db.frontier().unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(final_state.remaining_native, 0);
    assert_eq!(final_state.remaining_base, 0);
}

/// Acceptance test for `fa-r8zg.27`: any partition of partial foreign-currency
/// reclassifications conserves both native and functional carrying amounts
/// exactly, with the final step always taking the exact remainder.
#[cfg(test)]
#[test]
fn partial_foreign_reclassifications_sum_to_the_source_carrying_value() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    /// Nonce seed, euro cents, rate, optional revaluation rate, split.
    type Case<'a> = (u8, i128, u128, u128, Option<(u128, u128)>, &'a [i128]);
    let cases: &[Case<'_>] = &[
        // Ugly prime-ratio split: 100.00 EUR at 1.0001 (= 100.01 USD), split 33.33 + 33.33 + 33.34.
        (81, 10_000, 10_001, 10_000, None, &[3_333, 3_333, 3_334]),
        // Four-way prime split with post-revaluation carrying value: 100.00 EUR at 1.13 (= 113.00) -> 117.37 USD.
        (
            86,
            10_000,
            113,
            100,
            Some((11_737, 10_000)),
            &[700, 1_300, 1_900, 6_100],
        ),
        // Five uneven small slices including 1-cent move: 10.00 EUR at 1.073 (= 10.73 USD).
        (91, 1_000, 1_073, 1_000, None, &[1, 299, 300, 199, 201]),
    ];

    for &(seed, orig_eur, r_num, r_den, reval_rate, splits) in cases {
        let mut h = FxReclassHarness::new(seed);
        if reval_rate.is_some() {
            h.install_reval_route(seed.wrapping_add(1));
        }
        let (src_ref, _) = h.post_eur_invoice(orig_eur, r_num, r_den, b"inv:prop", seed + 2);
        if let Some((rn, rd)) = reval_rate {
            h.post_revaluation(rn, rd, true, b"reval:prop", seed + 3);
        }
        let initial = carrying_transfer_source_state_at_with_cx(
            &h.db,
            &h.ctx,
            &h.book,
            src_ref,
            0,
            h.db.frontier().unwrap(),
        )
        .unwrap()
        .unwrap();
        let expected_total_base = initial.remaining_base;
        let mut sum_native = 0i128;
        let mut sum_base = 0i128;

        for (step_idx, &chunk) in splits.iter().enumerate() {
            let key = format!("part:{seed}:{step_idx}");
            let plan = h
                .ctx
                .query()
                .with_restriction(|| {
                    prepare_foreign_reclassification(
                        &h.db,
                        &h.book,
                        src_ref,
                        0,
                        h.ar_right,
                        None,
                        chunk,
                        h.day_reclass,
                        OPERATOR,
                        key.as_bytes(),
                        h.seal(&key, seed.wrapping_add(10 + step_idx as u8)),
                        1,
                        vec![h.doc_ref],
                    )
                })
                .unwrap()
                .unwrap();
            sum_native += plan.basis.moved_native;
            sum_base += plan.basis.moved_base;
            h.commit_proposal(plan.proposal).unwrap();
        }

        assert_eq!(
            sum_native, orig_eur,
            "native conservation failed on seed {seed}"
        );
        assert_eq!(
            sum_base, expected_total_base,
            "functional carrying conservation failed on seed {seed}"
        );
        let after = carrying_transfer_source_state_at_with_cx(
            &h.db,
            &h.ctx,
            &h.book,
            src_ref,
            0,
            h.db.frontier().unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(after.remaining_native, 0);
        assert_eq!(after.remaining_base, 0);
    }
}

#[cfg(test)]
#[test]
fn carrying_transfer_refuses_tampered_native_amount_and_bad_leg_shape() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(96);
    let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:native-check", 97);
    let plan = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                5_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:half",
                h.seal("move 50 EUR", 98),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();

    // Tamper legs' native EUR from 50.00 to 100.00 while leaving basis.moved_native=50.00 and moved_base=55.00 USD.
    let mut bad_native = plan.proposal.clone();
    for leg in &mut bad_native.legs {
        leg.amount = Amount::new(h.eur, 10_000);
    }
    bad_native.unit_totals = EntryPayload::fold_unit_totals(&bad_native.legs).unwrap();
    bad_native.idempotency_key = b"reclass:bad-native".to_vec();
    let err = h
        .commit_proposal(bad_native)
        .expect_err("leg native amount diverging from basis.moved_native must be refused");
    assert_eq!(err.code, code::RECLASSIFICATION_SHAPE);
}

#[cfg(test)]
#[test]
fn carrying_transfer_after_law10_settlement_computes_exact_remaining_carrying_base() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(101);
    h.install_reval_route(102);
    // 100.00 EUR @ 1.00 USD = 100.00 USD historical.
    let (src_ref, _) = h.post_eur_invoice(10_000, 1, 1, b"inv:law10", 103);
    // Law 9 item-allocated revaluation at 1.10 -> 110.00 USD carrying (+10.00 USD valuation).
    h.post_revaluation(11, 10, true, b"reval:law9", 104);
    // Law 10 settlement of 46.00 EUR at 1.20 USD/EUR (cash 55.20 USD):
    // historical relief = 46.00 USD, total carrying relief = round_half_even(110.00 * 46 / 100) = 50.60 USD,
    // valuation relief = 4.60 USD -> remaining carrying MUST be 59.40 USD (5_940), NOT 64.00 USD!
    h.post_settlement(
        src_ref,
        0,
        4_600,
        5_520,
        6,
        5,
        DateDay::from_ymd(2026, 2, 2).unwrap(),
        b"settle:law10",
        105,
    )
    .expect("Law 10 settlement must succeed");

    let state = carrying_transfer_source_state_at_with_cx(
        &h.db,
        &h.ctx,
        &h.book,
        src_ref,
        0,
        h.db.frontier().unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(state.remaining_native, 5_400);
    assert_eq!(state.remaining_base, 5_940);
    assert_eq!(state.valuation_adjustment, 540);

    let plan = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                5_400,
                h.day_reclass,
                OPERATOR,
                b"reclass:after-law10",
                h.seal("move remaining 54 EUR", 106),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(plan.basis.moved_native, 5_400);
    assert_eq!(plan.basis.moved_base, 5_940);
    h.commit_proposal(plan.proposal).unwrap();
}

#[cfg(test)]
#[test]
fn carrying_transfer_refuses_aggregate_law2_revaluation_on_route_valuation_account() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(111);
    h.install_reval_route(112);
    let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:law2", 113);
    // Aggregate Law 2 revaluation posts to the dedicated valuation account `1205`, NOT `1200`.
    h.post_revaluation(59, 50, false, b"reval:law2-agg", 114);

    let err = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                10_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:after-law2",
                h.seal("must refuse aggregate reval", 115),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .expect_err(
            "aggregate Law 2 revaluation on route valuation account must block CarryingTransfer",
        );
    assert_eq!(err.code, code::RECLASSIFICATION_SHAPE);
    assert!(
        err.message.contains("aggregate") || err.message.contains("per-item"),
        "{err}"
    );
}

#[cfg(test)]
#[test]
fn transferred_foreign_item_cannot_be_settled_at_its_old_account() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(121);
    let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:transfer-settle", 122);

    // Transfer 60.00 EUR of the 100.00 EUR invoice from `1200` to `1210`.
    let part = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                6_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:60",
                h.seal("move 60 EUR to 1210", 123),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    h.commit_proposal(part.proposal).unwrap();

    // Settling 50.00 EUR at old account `1200` exceeds remaining 40.00 EUR -> MUST be refused!
    let over_err = h
        .post_settlement(
            src_ref,
            0,
            5_000,
            6_000,
            6,
            5,
            DateDay::from_ymd(2026, 2, 6).unwrap(),
            b"settle:over-after-part",
            124,
        )
        .expect_err("settling 50 EUR after 60 EUR was transferred must be refused");
    assert!(
        over_err.code == code::OVER_APPLICATION || over_err.code == code::SETTLE_SHAPE,
        "{over_err}"
    );

    // Settling the remaining 40.00 EUR at old account `1200` succeeds cleanly.
    h.post_settlement(
        src_ref,
        0,
        4_000,
        4_800,
        6,
        5,
        DateDay::from_ymd(2026, 2, 6).unwrap(),
        b"settle:remaining-40",
        125,
    )
    .expect("settling remaining 40 EUR at 1200 must succeed");

    // Second invoice: transfer 100% (100.00 EUR) to `1210`, then attempt a raw `post()`
    // settlement against the old `1200` leg directly (bypassing prepare_fx_settlement).
    let (src2, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:full-transfer", 126);
    let full = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src2,
                0,
                h.ar_right,
                None,
                10_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:full-100",
                h.seal("move all 100 EUR", 127),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    h.commit_proposal(full.proposal).unwrap();

    // Build a direct settlement leg targeting `src2:0` and submit straight to `post()`.
    let rate = h.add_rate(
        6,
        5,
        DateDay::from_ymd(2026, 2, 7).unwrap(),
        FxRatePurpose::Settlement,
    );
    let rate_ev = rate.evidence_ref(h.book.book_id).unwrap();
    let raw_legs = vec![
        LegPayload {
            base_amount: Some(Amount::new(h.usd, 110)),
            settles: vec![fa_model::Settlement {
                target: src2,
                ordinal: 0,
                amount: Amount::new(h.eur, 100),
            }],
            ..LegPayload::simple(Side::Credit, h.ar_wrong, Amount::new(h.eur, 100))
        },
        LegPayload {
            base_amount: Some(Amount::new(h.usd, 110)),
            ..LegPayload::simple(Side::Debit, h.fx_conv, Amount::new(h.eur, 100))
        },
        LegPayload {
            base_amount: Some(Amount::new(h.usd, 120)),
            ..LegPayload::simple(Side::Debit, h.cash_usd, Amount::new(h.usd, 120))
        },
        LegPayload {
            base_amount: Some(Amount::new(h.usd, 110)),
            ..LegPayload::simple(Side::Credit, h.fx_conv, Amount::new(h.usd, 110))
        },
        LegPayload {
            base_amount: Some(Amount::new(h.usd, 10)),
            ..LegPayload::simple(Side::Credit, h.fx_realized, Amount::new(h.usd, 10))
        },
    ];
    let unit_totals = EntryPayload::fold_unit_totals(&raw_legs).unwrap();
    let mut ev = vec![h.doc_ref, rate_ev];
    ev.sort();
    let raw_prop = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 2, 7).unwrap(),
        document_date: Some(DateDay::from_ymd(2026, 2, 7).unwrap()),
        description: h.seal("attempt settle fully transferred leg", 128),
        effective_period: None,
        legs: raw_legs,
        control: None,
        unit_totals,
        base_totals: Some(BaseTotals {
            unit_id: h.usd.0,
            debits: 230,
            credits: 230,
            fx_law_oid: FxLawId::SettlementCarryingBasis.oid(),
            rate_doc_oids: vec![rate_ev.document_oid],
            residual: None,
        }),
        idempotency_key: b"settle:raw-after-full-transfer".to_vec(),
        origin: fa_model::EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(
                b"fa:intent:v1",
                &[b"settle:raw-after-full-transfer"],
            )),
            intent_kind: 1,
        },
        principal_ref: OPERATOR,
        session_ref: None,
        evidence: ev,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let head = h.db.frontier().unwrap();
    let raw_err = h
        .commit_proposal(raw_prop)
        .expect_err("direct post() settlement on fully transferred item MUST be refused");
    // The carrying law finds nothing left to relieve before the open-item
    // check (FA-REF-072) is reached.
    assert_eq!(raw_err.code, code::SETTLE_SHAPE, "{raw_err}");
    assert!(
        raw_err
            .message
            .contains("no greater than the remaining native amount"),
        "{raw_err}"
    );
    assert_eq!(h.db.frontier().unwrap(), head, "a refusal writes nothing");
}

#[cfg(test)]
#[test]
fn carrying_transfer_moves_valuation_to_destination_route_and_refuses_missing_dest_route() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    // 1. Missing destination route when valuation != 0 MUST refuse naming missing route.
    {
        let mut h = FxReclassHarness::new(131);
        h.install_source_only_reval_route(132);
        let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:missing-dst-route", 133);
        h.post_revaluation(59, 50, true, b"reval:missing-dst-route", 134);
        let err = h
            .ctx
            .query()
            .with_restriction(|| {
                prepare_foreign_reclassification(
                    &h.db,
                    &h.book,
                    src_ref,
                    0,
                    h.ar_right,
                    None,
                    10_000,
                    h.day_reclass,
                    OPERATOR,
                    b"reclass:no-dst-route",
                    h.seal("must refuse missing destination route", 135),
                    1,
                    vec![h.doc_ref],
                )
            })
            .unwrap()
            .expect_err("moving non-zero valuation without destination route must be refused");
        assert_eq!(err.code, code::RECLASSIFICATION_SHAPE);
        assert!(
            err.message.contains("destination account") && err.message.contains("route"),
            "{err}"
        );
    }

    // 2. With both routes installed, full move leaves 1200 at (0 EUR, 0 USD), 1205 at 0 USD,
    // 1210 at (100 EUR, 110 USD), and 1215 at +8 USD.
    {
        let mut h = FxReclassHarness::new(136);
        h.install_reval_route(137);
        let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:per-acct-bal", 138);
        h.post_revaluation(59, 50, true, b"reval:per-acct-bal", 139);
        let plan = h
            .ctx
            .query()
            .with_restriction(|| {
                prepare_foreign_reclassification(
                    &h.db,
                    &h.book,
                    src_ref,
                    0,
                    h.ar_right,
                    None,
                    10_000,
                    h.day_reclass,
                    OPERATOR,
                    b"reclass:per-acct-bal",
                    h.seal("move 100 EUR + 8 USD valuation", 140),
                    1,
                    vec![h.doc_ref],
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(plan.proposal.legs.len(), 4);
        h.commit_proposal(plan.proposal).unwrap();

        assert_eq!(h.account_net_native_and_base(h.ar_wrong, h.eur), (0, 0));
        assert_eq!(h.account_net_native_and_base(h.ar_val, h.usd), (0, 0));
        assert_eq!(
            h.account_net_native_and_base(h.ar_right, h.eur),
            (10_000, 11_000)
        );
        assert_eq!(
            h.account_net_native_and_base(h.ar_right_val, h.usd),
            (800, 800)
        );
    }
}

#[cfg(test)]
#[test]
fn carrying_transfer_allows_subsequent_item_revaluation_on_both_accounts_and_law10_settlement() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(141);
    h.install_reval_route(142);
    // 100.00 EUR @ 1.10 -> 110.00 USD on 1200; Jan 31 Law 9 reval @ 1.18 -> +8.00 USD on 1205.
    let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:reval-both", 143);
    h.post_revaluation(59, 50, true, b"reval:p01", 144);

    // Partial transfer of 40.00 EUR (44.00 USD hist + 3.20 USD val = 47.20 USD) to 1210/1215.
    let part = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                4_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:part-40",
                h.seal("move 40 EUR to 1210", 145),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(part.basis.moved_historical_base, 4_400);
    assert_eq!(part.basis.moved_valuation_base, 320);
    let transfer_ref = h.commit_proposal(part.proposal).unwrap().entry_ref();

    // Feb 28: second Law 9 item revaluation at 1.25 MUST succeed on BOTH 1200 (60 EUR) and 1210 (40 EUR)!
    let feb28 = DateDay::from_ymd(2026, 2, 28).unwrap();
    h.post_revaluation_on(
        h.ar_wrong,
        "FY2026-P02",
        feb28,
        5,
        4,
        true,
        b"reval:p02:1200",
        146,
    );
    h.post_revaluation_on(
        h.ar_right,
        "FY2026-P02",
        feb28,
        5,
        4,
        true,
        b"reval:p02:1210",
        147,
    );

    // 1200 now holds 60 EUR @ 1.25 = 75.00 USD (66.00 hist + 9.00 val on 1205).
    // 1210 now holds 40 EUR @ 1.25 = 50.00 USD (44.00 hist + 6.00 val on 1215).
    assert_eq!(
        h.account_net_native_and_base(h.ar_wrong, h.eur),
        (6_000, 6_600)
    );
    assert_eq!(h.account_net_native_and_base(h.ar_val, h.usd), (900, 900));
    assert_eq!(
        h.account_net_native_and_base(h.ar_right, h.eur),
        (4_000, 4_400)
    );
    assert_eq!(
        h.account_net_native_and_base(h.ar_right_val, h.usd),
        (600, 600)
    );

    // Settle destination item `(transfer_ref, 1)` (40.00 EUR) at 1.30 (cash 52.00 USD) under Law 10:
    // releases 44.00 from 1210 and 6.00 from 1215, leaving both at 0!
    h.post_settlement(
        transfer_ref,
        1,
        4_000,
        5_200,
        13,
        10,
        feb28,
        b"settle:dest-law10",
        148,
    )
    .expect("Law 10 settlement on transferred destination item must succeed");
    assert_eq!(h.account_net_native_and_base(h.ar_right, h.eur), (0, 0));
    assert_eq!(h.account_net_native_and_base(h.ar_right_val, h.usd), (0, 0));
}

#[cfg(test)]
#[test]
fn carrying_transfer_uses_recorded_effects_after_settlement_reversal_counterexample() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    // Counterexample from ProudPond (#55503):
    // 3 minor EUR at base 100 (rate 100/3).
    // Settle 1 EUR -> relief 33 (remaining 2 EUR, 67 base).
    // Settle 1 EUR -> relief 34 (remaining 1 EUR, 33 base).
    // Reverse first settlement -> ledger holds 100 - 33 - 34 + 33 = 66 (NOT 67!).
    let mut h = FxReclassHarness::new(151);
    let (src_ref, _) = h.post_eur_invoice(3, 100, 3, b"inv:3eur-100usd", 152);

    let s1_day = DateDay::from_ymd(2026, 1, 15).unwrap();
    let s1 = h
        .post_settlement(src_ref, 0, 1, 33, 33, 1, s1_day, b"settle:first-1", 153)
        .expect("first 1-minor settlement");
    let s2_day = DateDay::from_ymd(2026, 1, 20).unwrap();
    let _s2 = h
        .post_settlement(src_ref, 0, 1, 34, 34, 1, s2_day, b"settle:second-1", 154)
        .expect("second 1-minor settlement");

    // Reverse the first settlement (restoring its recorded 33 relief, leaving 34 relief from s2).
    let (s1_entry, _) =
        crate::post::read_entry_at(&h.db, s1.entry_ref().vid, h.db.frontier().unwrap())
            .unwrap()
            .unwrap();
    let mut rev_s1 = s1_entry.proposal.clone();
    rev_s1.class = EntryClass::REVERSAL;
    rev_s1.effective_date = DateDay::from_ymd(2026, 1, 25).unwrap();
    rev_s1.document_date = Some(rev_s1.effective_date);
    rev_s1.idempotency_key = b"rev:first-1".to_vec();
    rev_s1.supersession = vec![Supersession {
        target: s1.entry_ref(),
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    // Undoing the application follows from the target; it is never re-entered.
    for leg in &mut rev_s1.legs {
        leg.side = leg.side.flipped();
        leg.settles.clear();
    }
    rev_s1.unit_totals = EntryPayload::fold_unit_totals(&rev_s1.legs).unwrap();
    h.commit_proposal(rev_s1).unwrap();

    let state = carrying_transfer_source_state_at_with_cx(
        &h.db,
        &h.ctx,
        &h.book,
        src_ref,
        0,
        h.db.frontier().unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(state.remaining_native, 2);
    assert_eq!(
        state.remaining_base, 66,
        "recorded-effect fold must give 100 - 33 - 34 + 33 = 66, never 67"
    );

    let plan = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                2,
                h.day_reclass,
                OPERATOR,
                b"reclass:exact-66",
                h.seal("move remaining 2 minor EUR at exact 66", 155),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(plan.basis.moved_base, 66);
    h.commit_proposal(plan.proposal).unwrap();
    assert_eq!(h.account_net_native_and_base(h.ar_wrong, h.eur), (0, 0));
    assert_eq!(h.account_net_native_and_base(h.ar_right, h.eur), (2, 66));
}

#[cfg(test)]
#[test]
fn carrying_transfer_preserves_and_fifo_splits_due_date_maturity_terms() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};
    use fa_model::obligation::{InlineObligationTerms, ObligationInstallment, ObligationStatus};

    let mut h = FxReclassHarness::new(161);
    let rate = h.add_rate(11, 10, h.day_post, FxRatePurpose::SpotClose);
    let due1 = DateDay::from_ymd(2026, 1, 31).unwrap();
    let due2 = DateDay::from_ymd(2026, 2, 28).unwrap();
    let legs = vec![
        LegPayload::simple(Side::Debit, h.ar_wrong, Amount::new(h.eur, 10_000)),
        LegPayload::simple(Side::Credit, h.rev_eur, Amount::new(h.eur, 10_000)),
    ];
    let terms_ext = InlineObligationTerms::to_extension_for_legs(
        &[InlineObligationTerms {
            ordinal: 0,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: due1,
                    amount: 5_000,
                },
                ObligationInstallment {
                    due_date: due2,
                    amount: 5_000,
                },
            ],
        }],
        &legs,
    )
    .unwrap();
    let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    let raw = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: h.day_post,
        document_date: Some(h.day_post),
        description: h.seal("EUR invoice with 2 due dates", 162),
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: b"inv:due-dates".to_vec(),
        origin: fa_model::EntryOrigin::Intent {
            intent_oid: Oid(domain_digest(b"fa:intent:v1", &[b"inv:due-dates"])),
            intent_kind: 1,
        },
        principal_ref: OPERATOR,
        session_ref: None,
        evidence: vec![h.doc_ref],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: vec![terms_ext],
        tags: Vec::new(),
    };
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);
    let valued = value_proposal(
        &mut budget,
        raw,
        &h.spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate),
    )
    .unwrap();
    let src_ref = h.commit_proposal(valued).unwrap().entry_ref();

    // Partial transfer of 40.00 EUR -> leg 1 receives [due1: 40.00].
    let p1 = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                4_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:due-40",
                h.seal("move 40 EUR with due1", 163),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    let (_, ext1) = p1
        .proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::OBLIGATION_MATURITY_EXTENSION)
        .expect("partial transfer must carry extension 33 maturity terms");
    let decoded1 = InlineObligationTerms::decode_list(ext1).unwrap();
    assert_eq!(
        decoded1,
        vec![InlineObligationTerms {
            ordinal: 1,
            status: ObligationStatus::Contractual,
            installments: vec![ObligationInstallment {
                due_date: due1,
                amount: 4_000,
            }],
        }]
    );

    // Dropping extension 33 before posting MUST be refused!
    let mut stripped_due = p1.proposal.clone();
    stripped_due
        .extensions
        .retain(|(tag, _)| *tag != fa_model::entry::OBLIGATION_MATURITY_EXTENSION);
    stripped_due.idempotency_key = b"reclass:drop-due".to_vec();
    let drop_err = h
        .commit_proposal(stripped_due)
        .expect_err("dropping source due dates on CarryingTransfer must be refused");
    assert_eq!(drop_err.code, code::RECLASSIFICATION_SHAPE);

    h.commit_proposal(p1.proposal).unwrap();

    // Second transfer of remaining 60.00 EUR -> leg 1 receives [due1: 10.00, due2: 50.00].
    let p2 = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                6_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:due-60",
                h.seal("move remaining 60 EUR with due1+due2", 164),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    let (_, ext2) = p2
        .proposal
        .extensions
        .iter()
        .find(|(tag, _)| *tag == fa_model::entry::OBLIGATION_MATURITY_EXTENSION)
        .expect("second transfer must carry remaining maturity terms");
    let decoded2 = InlineObligationTerms::decode_list(ext2).unwrap();
    assert_eq!(
        decoded2,
        vec![InlineObligationTerms {
            ordinal: 1,
            status: ObligationStatus::Contractual,
            installments: vec![
                ObligationInstallment {
                    due_date: due1,
                    amount: 1_000,
                },
                ObligationInstallment {
                    due_date: due2,
                    amount: 5_000,
                },
            ],
        }]
    );
    h.commit_proposal(p2.proposal).unwrap();
}

#[cfg(test)]
#[test]
fn carrying_transfer_requires_read_authority_and_verify_fx_conversions_catches_forged_basis() {
    use carrying_transfer_test_harness::{FxReclassHarness, OPERATOR};

    let mut h = FxReclassHarness::new(171);
    let (src_ref, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:auth-verify", 172);

    // 1. ProudPond #55510 item 5: a post-only token submitting a CarryingTransfer
    //    (even with a forged carrying amount) MUST be refused with DENIED BEFORE
    //    carrying_transfer_source_state_at runs, disclosing zero live carrying amounts.
    let plan = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src_ref,
                0,
                h.ar_right,
                None,
                10_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:post-only",
                h.seal("post-only attempt", 173),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    let mut forged = plan.proposal.clone();
    for leg in &mut forged.legs {
        leg.base_amount = Some(Amount::new(h.usd, 100));
    }
    if let Some(bt) = forged.base_totals.as_mut() {
        bt.debits = 100;
        bt.credits = 100;
    }
    let post_only = fa_policy::Capability::embedded(OPERATOR, &["post"]).unwrap();
    let denied = h
        .runtime
        .block_on(crate::post::post(
            &mut h.db,
            &h.ctx,
            &h.book,
            crate::post::PostRequest {
                proposal: forged,
                approvals: Vec::new(),
                capability: post_only,
                plan_certificate: None,
            },
        ))
        .unwrap()
        .expect_err("post-only token must be refused on CarryingTransfer");
    assert_eq!(denied.code, code::CAPABILITY, "{denied}");
    assert!(
        !denied.message.contains("11000") && !denied.message.contains("110.00"),
        "denied refusal must not disclose live carrying value: {denied}"
    );

    // 2. ProudPond #55510 item 6: an honest CarryingTransfer passes verify_fx_conversions,
    //    and a directly planted CarryingTransfer with self-consistent legs + forged basis
    //    (basis claims 1.00 USD while source carries 110.00 USD) is caught by verify_fx_conversions!
    h.commit_proposal(plan.proposal.clone()).unwrap();
    let head = h.db.frontier().unwrap();
    let clean = verify_fx_conversions(&h.db, &h.ctx, &h.book, head).unwrap();
    assert!(
        clean.drift.is_empty(),
        "honest CarryingTransfer must pass verify_fx_conversions: {:?}",
        clean.drift
    );

    // Build a second fresh invoice and tamper a committed CarryingTransfer vertex payload
    // so legs and extension 45 agree on 100 cents while the source actually carries 11_000 cents.
    let (src2, _) = h.post_eur_invoice(10_000, 11, 10, b"inv:tamper-verify", 174);
    let plan2 = h
        .ctx
        .query()
        .with_restriction(|| {
            prepare_foreign_reclassification(
                &h.db,
                &h.book,
                src2,
                0,
                h.ar_right,
                None,
                10_000,
                h.day_reclass,
                OPERATOR,
                b"reclass:tamper-target",
                h.seal("honest before tamper", 175),
                1,
                vec![h.doc_ref],
            )
        })
        .unwrap()
        .unwrap();
    let mut bad_prop = plan2.proposal.clone();
    let mut bad_basis = plan2.basis.clone();
    bad_basis.source_remaining_base = 100;
    bad_basis.moved_base = 100;
    bad_basis.moved_historical_base = 100;
    bad_prop
        .extensions
        .retain(|(tag, _)| *tag != fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION);
    bad_prop.extensions.push((
        fa_model::entry::FX_CARRYING_TRANSFER_EXTENSION,
        bad_basis.encode().unwrap(),
    ));
    bad_prop.extensions.sort_by_key(|(tag, _)| *tag);
    for leg in &mut bad_prop.legs {
        leg.base_amount = Some(Amount::new(h.usd, 100));
    }
    if let Some(bt) = bad_prop.base_totals.as_mut() {
        bt.debits = 100;
        bt.credits = 100;
    }
    // Inject directly into storage to simulate a forged recorded entry whose
    // own legs and extension are internally consistent (would fool verify_recorded alone).
    let bad_entry = bad_prop.seal(Vec::new(), None).unwrap();
    let bad_vid = fa_model::entry_vid(
        h.book.book_id,
        &OPERATOR.0.to_le_bytes(),
        b"reclass:tamper-target",
    );
    let mut txn = h.db.begin(&h.ctx.txn()).unwrap();
    let mut batch = fgdb::WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    let mirrors = crate::entry_storage::stored_mirrors(&bad_entry).unwrap();
    batch.create_vertex(bad_vid, vec![label::ENTRY], mirrors);
    crate::entry_storage::stage(&h.ctx.query(), &mut batch, &bad_entry, bad_vid).unwrap();
    txn.write(&mut h.db, batch).unwrap();
    h.runtime
        .block_on(txn.commit(&mut h.db, &h.ctx.commit()))
        .unwrap();

    let after_tamper =
        verify_fx_conversions(&h.db, &h.ctx, &h.book, h.db.frontier().unwrap()).unwrap();
    assert!(
        after_tamper.drift.iter().any(|d| d.entry == bad_vid),
        "verify_fx_conversions must catch forged CarryingTransfer basis against source prefix: {:?}",
        after_tamper.drift
    );
}
