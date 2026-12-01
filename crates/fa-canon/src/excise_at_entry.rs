//! Excise at entry as a declared input to the landed-cost rule family (bead `fa-txgy.3`).
//!
//! Pure, total, laws-layer Canon rules for excise taxes paid at customs entry:
//! - The caller explicitly declares every lot's taxability (`Taxable` with exact
//!   rational rate, volume basis, and source document `Oid`, or `ExplicitZeroRate`
//!   with source document and declaration note). A missing or omitted taxability
//!   declaration always refuses; zero-rate lots are never inferred.
//! - The active rule version states whether net excise is capitalized onto the
//!   lot (`ExciseTreatment::CapitalizeToLot`) or expensed (`ExciseTreatment::Expense`).
//! - A credit or refund receivable is recognized strictly when the caller supplies
//!   a declared [`ExciseCreditEntitlement`] record for that quantity (`<= volume_basis`,
//!   with nonzero document `Oid`). With no record, the receivable amount is zero
//!   and the derivation explicitly reports [`ExciseCreditStatus::NoDeclaredEntitlementRecord`].
//! - FrankenAccounting stores no excise schedule, applies no default rate, and
//!   decides no taxability question.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fa_model::{DecodeError, EncodeError, Oid, Reader, Writer, domain_digest};
use fa_money::{Amount, RoundingLaw, Side, UnitId};
use fa_time::DateDay;

use crate::landed_cost::{
    LandedCostContainer, LandedCostDerivation, LandedCostError, LandedCostInputs, LandedCostRule,
    compute_exact_rate_amount, evaluate_landed_cost,
};
use crate::{DerivedLeg, Produces};

/// `rule_version_oid = BLAKE3("fa:canon-excise-at-entry-rule:v1" ‖ len(bytes) ‖ bytes)`.
pub const CANON_EXCISE_RULE_DOMAIN: &[u8] = b"fa:canon-excise-at-entry-rule:v1";
/// `inputs_digest = BLAKE3("fa:canon-excise-at-entry-inputs:v1" ‖ len(bytes) ‖ bytes)`.
pub const CANON_EXCISE_INPUTS_DOMAIN: &[u8] = b"fa:canon-excise-at-entry-inputs:v1";

const RULE_MAGIC: [u8; 8] = *b"FAEXCIS\0";
const RULE_FORMAT_VERSION: u16 = 1;
const MAX_LOTS: usize = fa_money::allocation::MAX_ALLOCATION_TARGETS;
const MAX_TEXT: usize = 256;

/// How the active excise rule version posts net excise borne by the importer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExciseTreatment {
    /// Capitalize net excise onto each lot's inventory asset account.
    CapitalizeToLot,
    /// Expense net excise to a declared expense account rather than capitalizing.
    Expense { expense_account: String },
}

/// Uncompiled excise-at-entry Canon rule specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExciseAtEntryRuleSpec {
    pub name: String,
    pub version: u32,
    pub unit: UnitId,
    /// Default inventory asset account debited when `treatment == CapitalizeToLot`.
    pub inventory_account: String,
    /// Dimension key carrying the lot code on lot-attributed legs.
    pub lot_dimension: String,
    /// Liability/customs clearing account credited for gross excise paid at entry.
    pub liability_account: String,
    /// Asset account debited for a recognized credit or refund receivable.
    pub credit_receivable_account: String,
    pub treatment: ExciseTreatment,
    /// Registered rounding law applied to exact `rate * volume_basis` calculations.
    pub rounding: RoundingLaw,
}

/// Content-addressed, validated excise-at-entry Canon rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExciseAtEntryRule {
    spec: ExciseAtEntryRuleSpec,
    canonical_bytes: Vec<u8>,
    rule_version_oid: [u8; 32],
}

impl ExciseAtEntryRule {
    /// Validate `spec`, encode canonical bytes, and derive `rule_version_oid`.
    pub fn compile(spec: ExciseAtEntryRuleSpec) -> Result<Self, ExciseAtEntryError> {
        validate_rule_spec(&spec)?;
        let canonical_bytes = encode_rule_spec(&spec)?;
        let rule_version_oid = domain_digest(CANON_EXCISE_RULE_DOMAIN, &[&canonical_bytes]);
        Ok(Self {
            spec,
            canonical_bytes,
            rule_version_oid,
        })
    }

    /// Decode canonical rule bytes back through validation and refuse non-canonical encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExciseAtEntryError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.fixed::<8>("excise.magic")?;
        if magic != RULE_MAGIC {
            return Err(ExciseAtEntryError::InvalidRule(
                "excise rule bytes have an unknown magic header".into(),
            ));
        }
        let format_version = reader.u16("excise.format_version")?;
        if format_version != RULE_FORMAT_VERSION {
            return Err(ExciseAtEntryError::InvalidRule(format!(
                "unsupported excise rule format version {format_version}"
            )));
        }
        let name = reader.str(MAX_TEXT, "excise.name")?.to_owned();
        let version = reader.u32("excise.version")?;
        let unit = UnitId(reader.u32("excise.unit")?);
        let inventory_account = reader.str(MAX_TEXT, "excise.inventory_account")?.to_owned();
        let lot_dimension = reader.str(MAX_TEXT, "excise.lot_dimension")?.to_owned();
        let liability_account = reader.str(MAX_TEXT, "excise.liability_account")?.to_owned();
        let credit_receivable_account = reader
            .str(MAX_TEXT, "excise.credit_receivable_account")?
            .to_owned();
        let treatment = match reader.u8("excise.treatment")? {
            1 => ExciseTreatment::CapitalizeToLot,
            2 => {
                let expense_account = reader.str(MAX_TEXT, "excise.expense_account")?.to_owned();
                ExciseTreatment::Expense { expense_account }
            }
            other => {
                return Err(ExciseAtEntryError::InvalidRule(format!(
                    "unknown excise treatment tag {other}"
                )));
            }
        };
        let rounding_id = reader.u16("excise.rounding")?;
        let rounding = RoundingLaw::from_id(rounding_id).ok_or_else(|| {
            ExciseAtEntryError::InvalidRule(format!("unknown rounding law id {rounding_id}"))
        })?;
        reader.finish()?;

        let compiled = Self::compile(ExciseAtEntryRuleSpec {
            name,
            version,
            unit,
            inventory_account,
            lot_dimension,
            liability_account,
            credit_receivable_account,
            treatment,
            rounding,
        })?;
        if compiled.canonical_bytes != bytes {
            return Err(ExciseAtEntryError::InvalidRule(
                "excise rule bytes are not canonical".into(),
            ));
        }
        Ok(compiled)
    }

    #[must_use]
    pub fn spec(&self) -> &ExciseAtEntryRuleSpec {
        &self.spec
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    #[must_use]
    pub fn rule_version_oid(&self) -> [u8; 32] {
        self.rule_version_oid
    }

    #[must_use]
    pub const fn produces(&self) -> Produces {
        Produces::Original
    }
}

/// Exact rational excise rate expressed in `unit` minor units per unit of volume basis:
/// `gross_excise = round(volume_basis * numerator / denominator)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExciseRate {
    pub numerator: u128,
    pub denominator: u128,
}

impl ExciseRate {
    /// Construct a rational excise rate (`numerator` minor units per `denominator` volume units).
    #[must_use]
    pub const fn new(numerator: u128, denominator: u128) -> Self {
        Self {
            numerator,
            denominator,
        }
    }
}

/// Caller's explicit taxability declaration for a single lot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LotTaxability {
    /// Lot is subject to excise at the declared exact rate over the declared volume basis.
    Taxable {
        rate: ExciseRate,
        /// Physical/statutory volume basis in integer units (e.g., proof gallons,
        /// hectoliters, liters, kilograms — caller owns the unit convention).
        volume_basis: u128,
        /// Retained source document evidencing the entry and declared rate/volume.
        source_document: Oid,
    },
    /// Lot is explicitly declared zero-rate (exempt, bonded, or 0% statutory rate).
    /// Posts no excise leg; never inferred from omission.
    ExplicitZeroRate {
        /// Retained source document evidencing the explicit zero-rate determination.
        source_document: Oid,
        /// Human-readable citation for the zero-rate declaration.
        declaration_note: String,
    },
}

/// Basis for calculating an excise credit or refund receivable from an entitlement record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExciseCreditBasis {
    /// Exact declared credit/refund amount in the rule's unit.
    Amount(Amount),
    /// Exact rational credit rate (`numerator / denominator` minor units per eligible unit).
    Rate(ExciseRate),
}

/// Caller-supplied entitlement record authorizing recognition of a credit/refund receivable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExciseCreditEntitlement {
    /// Retained entitlement document evidencing the legal right to the credit/refund.
    pub entitlement_document: Oid,
    /// Quantity covered by the entitlement record (must satisfy `0 < eligible_quantity <= volume_basis`).
    pub eligible_quantity: u128,
    pub credit: ExciseCreditBasis,
}

/// Complete declared excise input for one inventory lot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotExciseDeclaration {
    /// Mandatory explicit taxability declaration. `None` always refuses.
    pub taxability: Option<LotTaxability>,
    /// Optional declared credit/refund entitlement record. `None` recognizes zero receivable.
    pub entitlement: Option<ExciseCreditEntitlement>,
}

/// Complete caller-supplied excise declarations for a container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExciseAtEntryInputs {
    lots: BTreeMap<String, LotExciseDeclaration>,
}

impl ExciseAtEntryInputs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare a taxable lot with explicit rate, volume basis, source document,
    /// and optional credit/refund entitlement record.
    pub fn insert_taxable(
        &mut self,
        lot_code: impl Into<String>,
        rate: ExciseRate,
        volume_basis: u128,
        source_document: Oid,
        entitlement: Option<ExciseCreditEntitlement>,
    ) -> &mut Self {
        self.lots.insert(
            lot_code.into(),
            LotExciseDeclaration {
                taxability: Some(LotTaxability::Taxable {
                    rate,
                    volume_basis,
                    source_document,
                }),
                entitlement,
            },
        );
        self
    }

    /// Explicitly declare a zero-rate lot (never inferred from omission).
    pub fn insert_explicit_zero_rate(
        &mut self,
        lot_code: impl Into<String>,
        source_document: Oid,
        declaration_note: impl Into<String>,
    ) -> &mut Self {
        self.lots.insert(
            lot_code.into(),
            LotExciseDeclaration {
                taxability: Some(LotTaxability::ExplicitZeroRate {
                    source_document,
                    declaration_note: declaration_note.into(),
                }),
                entitlement: None,
            },
        );
        self
    }

    /// Insert a raw [`LotExciseDeclaration`] (including `taxability: None` for negative checks).
    pub fn insert_declaration(
        &mut self,
        lot_code: impl Into<String>,
        declaration: LotExciseDeclaration,
    ) -> &mut Self {
        self.lots.insert(lot_code.into(), declaration);
        self
    }

    #[must_use]
    pub fn get(&self, lot_code: &str) -> Option<&LotExciseDeclaration> {
        self.lots.get(lot_code)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lots.is_empty()
    }
}

/// Explicit statement of whether a credit/refund receivable was recognized on a lot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExciseCreditStatus {
    /// No entitlement record was supplied; credit receivable is explicitly zero.
    NoDeclaredEntitlementRecord,
    /// A declared entitlement record authorized recognition of `amount` for `eligible_quantity`.
    Recognized {
        entitlement_document: Oid,
        eligible_quantity: u128,
        amount: Amount,
    },
}

/// Per-lot excise computation outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotExciseOutcome {
    pub lot_code: String,
    /// Target debit account for net excise (lot inventory account or rule expense account).
    pub cost_account: String,
    pub is_taxable: bool,
    pub source_document: Oid,
    pub volume_basis: u128,
    pub gross_excise: Amount,
    pub capitalized_amount: Amount,
    pub expensed_amount: Amount,
    pub credit_receivable: Amount,
    pub credit_status: ExciseCreditStatus,
}

/// Deterministic derivation of excise-at-entry postings for a container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExciseAtEntryDerivation {
    pub rule_version_oid: [u8; 32],
    pub inputs_digest: [u8; 32],
    pub container_id: String,
    pub effective_date: DateDay,
    pub unit: UnitId,
    pub treatment: ExciseTreatment,
    pub lots: Vec<LotExciseOutcome>,
    /// Capitalized excise per lot (zero for expensed or explicit zero-rate lots).
    pub lot_capitalized_totals: BTreeMap<String, Amount>,
    pub total_gross_excise: Amount,
    pub total_capitalized: Amount,
    pub total_expensed: Amount,
    pub total_credit_receivable: Amount,
    pub legs: Vec<DerivedLeg>,
}

/// Combined container derivation joining landed-cost components and excise at entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombinedContainerDerivation {
    pub container_id: String,
    pub effective_date: DateDay,
    pub unit: UnitId,
    pub landed_cost: LandedCostDerivation,
    pub excise: ExciseAtEntryDerivation,
    /// Total capitalized cost per lot (`landed_cost.lot_totals[lot] + excise.lot_capitalized_totals[lot]`).
    pub combined_lot_capitalized: BTreeMap<String, Amount>,
    pub total_capitalized: Amount,
    pub legs: Vec<DerivedLeg>,
}

/// Typed refusals for excise-at-entry compilation and evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExciseAtEntryError {
    InvalidRule(String),
    InvalidContainer(String),
    MissingTaxabilityDeclaration {
        lot_code: String,
    },
    UndeclaredLotInput {
        lot_code: String,
    },
    MissingEvidence {
        lot_code: String,
        what: &'static str,
    },
    InvalidRate {
        lot_code: String,
        detail: String,
    },
    InvalidVolumeBasis {
        lot_code: String,
        detail: String,
    },
    InvalidZeroRateDeclaration {
        lot_code: String,
        detail: String,
    },
    InvalidEntitlement {
        lot_code: String,
        detail: String,
    },
    WrongUnit {
        at: String,
        expected: UnitId,
        found: UnitId,
    },
    NonPositiveAmount {
        at: String,
        amount: Amount,
    },
    Overflow {
        at: String,
    },
    BalanceMismatch {
        at: String,
        expected: Amount,
        observed: Amount,
    },
    Encode(String),
    Decode(String),
}

impl fmt::Display for ExciseAtEntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRule(msg) => write!(f, "invalid excise-at-entry rule: {msg}"),
            Self::InvalidContainer(msg) => write!(f, "invalid container for excise rule: {msg}"),
            Self::MissingTaxabilityDeclaration { lot_code } => write!(
                f,
                "missing taxability declaration for lot `{lot_code}`: FA stores no excise schedule and never infers zero-rate status; declare Taxable (rate, volume_basis, source_document) or ExplicitZeroRate"
            ),
            Self::UndeclaredLotInput { lot_code } => write!(
                f,
                "excise declaration supplied for unknown lot `{lot_code}` absent from container"
            ),
            Self::MissingEvidence { lot_code, what } => write!(
                f,
                "lot `{lot_code}` is missing a retained non-zero {what} document Oid"
            ),
            Self::InvalidRate { lot_code, detail } => {
                write!(f, "lot `{lot_code}` has invalid excise rate: {detail}")
            }
            Self::InvalidVolumeBasis { lot_code, detail } => {
                write!(f, "lot `{lot_code}` has invalid volume basis: {detail}")
            }
            Self::InvalidZeroRateDeclaration { lot_code, detail } => write!(
                f,
                "lot `{lot_code}` has invalid explicit zero-rate declaration: {detail}"
            ),
            Self::InvalidEntitlement { lot_code, detail } => write!(
                f,
                "lot `{lot_code}` has invalid excise credit/refund entitlement: {detail}"
            ),
            Self::WrongUnit {
                at,
                expected,
                found,
            } => write!(
                f,
                "wrong unit at {at}: expected UnitId({}), found UnitId({})",
                expected.0, found.0
            ),
            Self::NonPositiveAmount { at, amount } => write!(
                f,
                "amount at {at} must be strictly positive (got {})",
                amount.mantissa
            ),
            Self::Overflow { at } => write!(f, "checked integer overflow at {at}"),
            Self::BalanceMismatch {
                at,
                expected,
                observed,
            } => write!(
                f,
                "exact conservation mismatch at {at}: expected {}, observed {}",
                expected.mantissa, observed.mantissa
            ),
            Self::Encode(msg) => write!(f, "excise canonical encode error: {msg}"),
            Self::Decode(msg) => write!(f, "excise canonical decode error: {msg}"),
        }
    }
}

impl core::error::Error for ExciseAtEntryError {}

impl From<EncodeError> for ExciseAtEntryError {
    fn from(err: EncodeError) -> Self {
        Self::Encode(err.to_string())
    }
}

impl From<DecodeError> for ExciseAtEntryError {
    fn from(err: DecodeError) -> Self {
        Self::Decode(err.to_string())
    }
}

/// Errors returned by [`evaluate_container_landed_cost_with_excise`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CombinedContainerError {
    LandedCost(LandedCostError),
    Excise(ExciseAtEntryError),
    UnitMismatch {
        landed_cost_unit: UnitId,
        excise_unit: UnitId,
    },
    IncompatibleRules {
        detail: String,
    },
    Overflow {
        at: String,
    },
}

impl fmt::Display for CombinedContainerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LandedCost(err) => write!(f, "{err}"),
            Self::Excise(err) => write!(f, "{err}"),
            Self::UnitMismatch {
                landed_cost_unit,
                excise_unit,
            } => write!(
                f,
                "landed-cost rule unit UnitId({}) differs from excise rule unit UnitId({})",
                landed_cost_unit.0, excise_unit.0
            ),
            Self::IncompatibleRules { detail } => {
                write!(f, "incompatible landed-cost and excise rules: {detail}")
            }
            Self::Overflow { at } => write!(f, "checked integer overflow at {at}"),
        }
    }
}

impl core::error::Error for CombinedContainerError {}

impl From<LandedCostError> for CombinedContainerError {
    fn from(err: LandedCostError) -> Self {
        Self::LandedCost(err)
    }
}

impl From<ExciseAtEntryError> for CombinedContainerError {
    fn from(err: ExciseAtEntryError) -> Self {
        Self::Excise(err)
    }
}

fn validate_nonblank(value: &str, field: &str) -> Result<(), ExciseAtEntryError> {
    if value.trim().is_empty() || value.trim() != value || value.len() > MAX_TEXT {
        return Err(ExciseAtEntryError::InvalidRule(format!(
            "{field} must be 1..={MAX_TEXT} bytes without surrounding whitespace"
        )));
    }
    Ok(())
}

fn validate_rule_spec(spec: &ExciseAtEntryRuleSpec) -> Result<(), ExciseAtEntryError> {
    validate_nonblank(&spec.name, "rule name")?;
    if spec.version == 0 {
        return Err(ExciseAtEntryError::InvalidRule(
            "rule version must be >= 1".into(),
        ));
    }
    validate_nonblank(&spec.inventory_account, "inventory_account")?;
    validate_nonblank(&spec.lot_dimension, "lot_dimension")?;
    validate_nonblank(&spec.liability_account, "liability_account")?;
    validate_nonblank(&spec.credit_receivable_account, "credit_receivable_account")?;

    if spec.liability_account == spec.inventory_account {
        return Err(ExciseAtEntryError::InvalidRule(
            "liability_account must differ from inventory_account".into(),
        ));
    }
    if spec.liability_account == spec.credit_receivable_account {
        return Err(ExciseAtEntryError::InvalidRule(
            "liability_account must differ from credit_receivable_account".into(),
        ));
    }
    if spec.inventory_account == spec.credit_receivable_account {
        return Err(ExciseAtEntryError::InvalidRule(
            "inventory_account must differ from credit_receivable_account".into(),
        ));
    }
    if let ExciseTreatment::Expense { expense_account } = &spec.treatment {
        validate_nonblank(expense_account, "expense_account")?;
        if expense_account == &spec.inventory_account {
            return Err(ExciseAtEntryError::InvalidRule(
                "expense_account must differ from inventory_account".into(),
            ));
        }
        if expense_account == &spec.liability_account {
            return Err(ExciseAtEntryError::InvalidRule(
                "expense_account must differ from liability_account".into(),
            ));
        }
        if expense_account == &spec.credit_receivable_account {
            return Err(ExciseAtEntryError::InvalidRule(
                "expense_account must differ from credit_receivable_account".into(),
            ));
        }
    }
    Ok(())
}

fn encode_rule_spec(spec: &ExciseAtEntryRuleSpec) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.fixed(&RULE_MAGIC)
        .u16(RULE_FORMAT_VERSION)
        .str(&spec.name)
        .u32(spec.version)
        .u32(spec.unit.0)
        .str(&spec.inventory_account)
        .str(&spec.lot_dimension)
        .str(&spec.liability_account)
        .str(&spec.credit_receivable_account);
    match &spec.treatment {
        ExciseTreatment::CapitalizeToLot => {
            w.u8(1);
        }
        ExciseTreatment::Expense { expense_account } => {
            w.u8(2).str(expense_account);
        }
    }
    w.u16(spec.rounding.id());
    w.finish()
}

fn encode_excise_inputs(
    rule: &ExciseAtEntryRule,
    container: &LandedCostContainer,
    inputs: &ExciseAtEntryInputs,
) -> Result<Vec<u8>, ExciseAtEntryError> {
    let mut w = Writer::new();
    let container_lot_count =
        u32::try_from(container.lots.len()).map_err(|_| ExciseAtEntryError::Overflow {
            at: "excise container lot count".into(),
        })?;
    let lot_count = u32::try_from(inputs.lots.len()).map_err(|_| ExciseAtEntryError::Overflow {
        at: "excise inputs lot count".into(),
    })?;
    w.fixed(&rule.rule_version_oid)
        .str(&container.container_id)
        .i32(container.effective_date.0)
        .u32(container_lot_count);
    for lot in &container.lots {
        w.str(&lot.lot_code)
            .u128(lot.quantity)
            .u128(lot.weight)
            .u32(lot.fob_value.unit.0)
            .i128(lot.fob_value.mantissa);
        match &lot.inventory_account {
            None => {
                w.u8(0);
            }
            Some(acct) => {
                w.u8(1).str(acct);
            }
        }
    }
    w.u32(lot_count);
    for (lot_code, decl) in &inputs.lots {
        w.str(lot_code);
        match &decl.taxability {
            None => {
                w.u8(0);
            }
            Some(LotTaxability::Taxable {
                rate,
                volume_basis,
                source_document,
            }) => {
                w.u8(1)
                    .u128(rate.numerator)
                    .u128(rate.denominator)
                    .u128(*volume_basis)
                    .fixed(&source_document.0);
            }
            Some(LotTaxability::ExplicitZeroRate {
                source_document,
                declaration_note,
            }) => {
                w.u8(2).fixed(&source_document.0).str(declaration_note);
            }
        }
        match &decl.entitlement {
            None => {
                w.u8(0);
            }
            Some(ent) => {
                w.u8(1)
                    .fixed(&ent.entitlement_document.0)
                    .u128(ent.eligible_quantity);
                match ent.credit {
                    ExciseCreditBasis::Amount(amount) => {
                        w.u8(1).u32(amount.unit.0).i128(amount.mantissa);
                    }
                    ExciseCreditBasis::Rate(rate) => {
                        w.u8(2).u128(rate.numerator).u128(rate.denominator);
                    }
                }
            }
        }
    }
    Ok(w.finish()?)
}

fn validate_container(
    rule: &ExciseAtEntryRule,
    container: &LandedCostContainer,
) -> Result<(), ExciseAtEntryError> {
    if container.container_id.trim().is_empty()
        || container.container_id.trim() != container.container_id
        || container.container_id.len() > MAX_TEXT
    {
        return Err(ExciseAtEntryError::InvalidContainer(
            "container_id must be nonblank without surrounding whitespace".into(),
        ));
    }
    if container.lots.is_empty() || container.lots.len() > MAX_LOTS {
        return Err(ExciseAtEntryError::InvalidContainer(format!(
            "container must contain 1..={MAX_LOTS} lots"
        )));
    }
    let mut seen_lots = BTreeSet::new();
    for lot in &container.lots {
        if lot.lot_code.trim().is_empty()
            || lot.lot_code.trim() != lot.lot_code
            || lot.lot_code.len() > MAX_TEXT
        {
            return Err(ExciseAtEntryError::InvalidContainer(
                "lot_code must be nonblank without surrounding whitespace".into(),
            ));
        }
        if !seen_lots.insert(lot.lot_code.as_str()) {
            return Err(ExciseAtEntryError::InvalidContainer(format!(
                "duplicate lot_code `{}` in container `{}`",
                lot.lot_code, container.container_id
            )));
        }
        if let Some(acct) = &lot.inventory_account {
            if acct.trim().is_empty() || acct.trim() != acct || acct.len() > MAX_TEXT {
                return Err(ExciseAtEntryError::InvalidContainer(format!(
                    "lot `{}` inventory_account override is blank or malformed",
                    lot.lot_code
                )));
            }
            if acct == &rule.spec.liability_account || acct == &rule.spec.credit_receivable_account
            {
                return Err(ExciseAtEntryError::InvalidContainer(format!(
                    "lot `{}` inventory_account `{acct}` collides with excise liability or credit receivable account",
                    lot.lot_code
                )));
            }
            if let ExciseTreatment::Expense { expense_account } = &rule.spec.treatment
                && acct == expense_account
            {
                return Err(ExciseAtEntryError::InvalidContainer(format!(
                    "lot `{}` inventory_account `{acct}` collides with excise expense_account",
                    lot.lot_code
                )));
            }
        }
        if lot.fob_value.unit != rule.spec.unit {
            return Err(ExciseAtEntryError::WrongUnit {
                at: format!("lot `{}` fob_value", lot.lot_code),
                expected: rule.spec.unit,
                found: lot.fob_value.unit,
            });
        }
        if lot.fob_value.mantissa < 0 {
            return Err(ExciseAtEntryError::InvalidContainer(format!(
                "lot `{}` fob_value must be non-negative",
                lot.lot_code
            )));
        }
    }
    Ok(())
}

/// Evaluate an [`ExciseAtEntryRule`] over every lot in `container` using caller-supplied
/// taxability, volume, rate, and optional credit/refund entitlement declarations.
pub fn evaluate_excise_at_entry(
    rule: &ExciseAtEntryRule,
    container: &LandedCostContainer,
    inputs: &ExciseAtEntryInputs,
) -> Result<ExciseAtEntryDerivation, ExciseAtEntryError> {
    validate_container(rule, container)?;
    let unit = rule.spec.unit;

    let container_lots: BTreeSet<&str> = container
        .lots
        .iter()
        .map(|lot| lot.lot_code.as_str())
        .collect();
    for supplied_lot in inputs.lots.keys() {
        if !container_lots.contains(supplied_lot.as_str()) {
            return Err(ExciseAtEntryError::UndeclaredLotInput {
                lot_code: supplied_lot.clone(),
            });
        }
    }

    let input_bytes = encode_excise_inputs(rule, container, inputs)?;
    let inputs_digest = domain_digest(CANON_EXCISE_INPUTS_DOMAIN, &[&input_bytes]);

    let mut outcomes = Vec::with_capacity(container.lots.len());
    let mut lot_capitalized_totals: BTreeMap<String, Amount> = BTreeMap::new();
    let mut legs = Vec::new();
    let mut total_gross_excise = Amount::zero(unit);
    let mut total_capitalized = Amount::zero(unit);
    let mut total_expensed = Amount::zero(unit);
    let mut total_credit_receivable = Amount::zero(unit);
    let mut total_debits = Amount::zero(unit);
    let mut total_credits = Amount::zero(unit);

    for lot in &container.lots {
        let Some(declaration) = inputs.lots.get(&lot.lot_code) else {
            return Err(ExciseAtEntryError::MissingTaxabilityDeclaration {
                lot_code: lot.lot_code.clone(),
            });
        };
        let Some(taxability) = &declaration.taxability else {
            return Err(ExciseAtEntryError::MissingTaxabilityDeclaration {
                lot_code: lot.lot_code.clone(),
            });
        };

        let cost_account = match &rule.spec.treatment {
            ExciseTreatment::CapitalizeToLot => lot
                .inventory_account
                .clone()
                .unwrap_or_else(|| rule.spec.inventory_account.clone()),
            ExciseTreatment::Expense { expense_account } => expense_account.clone(),
        };

        let lot_dims = vec![(rule.spec.lot_dimension.clone(), lot.lot_code.clone())];

        match taxability {
            LotTaxability::ExplicitZeroRate {
                source_document,
                declaration_note,
            } => {
                if *source_document == Oid([0u8; 32]) {
                    return Err(ExciseAtEntryError::MissingEvidence {
                        lot_code: lot.lot_code.clone(),
                        what: "zero-rate source",
                    });
                }
                if declaration_note.trim().is_empty()
                    || declaration_note.trim() != declaration_note
                    || declaration_note.len() > MAX_TEXT
                {
                    return Err(ExciseAtEntryError::InvalidZeroRateDeclaration {
                        lot_code: lot.lot_code.clone(),
                        detail: format!(
                            "declaration_note must be 1..={MAX_TEXT} bytes without surrounding whitespace"
                        ),
                    });
                }
                if declaration.entitlement.is_some() {
                    return Err(ExciseAtEntryError::InvalidEntitlement {
                        lot_code: lot.lot_code.clone(),
                        detail: "cannot recognize a credit/refund receivable on an explicit zero-rate lot".into(),
                    });
                }
                lot_capitalized_totals.insert(lot.lot_code.clone(), Amount::zero(unit));
                outcomes.push(LotExciseOutcome {
                    lot_code: lot.lot_code.clone(),
                    cost_account,
                    is_taxable: false,
                    source_document: *source_document,
                    volume_basis: 0,
                    gross_excise: Amount::zero(unit),
                    capitalized_amount: Amount::zero(unit),
                    expensed_amount: Amount::zero(unit),
                    credit_receivable: Amount::zero(unit),
                    credit_status: ExciseCreditStatus::NoDeclaredEntitlementRecord,
                });
            }
            LotTaxability::Taxable {
                rate,
                volume_basis,
                source_document,
            } => {
                if *source_document == Oid([0u8; 32]) {
                    return Err(ExciseAtEntryError::MissingEvidence {
                        lot_code: lot.lot_code.clone(),
                        what: "excise entry source",
                    });
                }
                if rate.denominator == 0 {
                    return Err(ExciseAtEntryError::InvalidRate {
                        lot_code: lot.lot_code.clone(),
                        detail: "excise rate denominator cannot be zero".into(),
                    });
                }
                if rate.numerator == 0 {
                    return Err(ExciseAtEntryError::InvalidRate {
                        lot_code: lot.lot_code.clone(),
                        detail: "taxable excise rate numerator must be positive; declare ExplicitZeroRate for a zero-rate lot".into(),
                    });
                }
                if *volume_basis == 0 {
                    return Err(ExciseAtEntryError::InvalidVolumeBasis {
                        lot_code: lot.lot_code.clone(),
                        detail: "taxable lot volume_basis must be positive".into(),
                    });
                }

                let gross_excise = compute_exact_rate_amount(
                    *volume_basis,
                    rate.numerator,
                    rate.denominator,
                    rule.spec.rounding,
                    unit,
                )
                .map_err(|stage| ExciseAtEntryError::Overflow {
                    at: format!("lot `{}` excise {stage}", lot.lot_code),
                })?;
                if gross_excise.mantissa <= 0 {
                    return Err(ExciseAtEntryError::NonPositiveAmount {
                        at: format!("lot `{}` rounded gross excise", lot.lot_code),
                        amount: gross_excise,
                    });
                }

                let (credit_receivable, credit_status) = match declaration.entitlement {
                    None => (
                        Amount::zero(unit),
                        ExciseCreditStatus::NoDeclaredEntitlementRecord,
                    ),
                    Some(entitlement) => {
                        if entitlement.entitlement_document == Oid([0u8; 32]) {
                            return Err(ExciseAtEntryError::MissingEvidence {
                                lot_code: lot.lot_code.clone(),
                                what: "excise credit entitlement",
                            });
                        }
                        if entitlement.eligible_quantity == 0 {
                            return Err(ExciseAtEntryError::InvalidEntitlement {
                                lot_code: lot.lot_code.clone(),
                                detail: "eligible_quantity must be positive".into(),
                            });
                        }
                        if entitlement.eligible_quantity > *volume_basis {
                            return Err(ExciseAtEntryError::InvalidEntitlement {
                                lot_code: lot.lot_code.clone(),
                                detail: format!(
                                    "eligible_quantity ({}) exceeds declared volume_basis ({})",
                                    entitlement.eligible_quantity, volume_basis
                                ),
                            });
                        }
                        let credit_amount = match entitlement.credit {
                            ExciseCreditBasis::Amount(amount) => {
                                if amount.unit != unit {
                                    return Err(ExciseAtEntryError::WrongUnit {
                                        at: format!("lot `{}` credit entitlement", lot.lot_code),
                                        expected: unit,
                                        found: amount.unit,
                                    });
                                }
                                if amount.mantissa <= 0 {
                                    return Err(ExciseAtEntryError::NonPositiveAmount {
                                        at: format!("lot `{}` credit entitlement", lot.lot_code),
                                        amount,
                                    });
                                }
                                amount
                            }
                            ExciseCreditBasis::Rate(credit_rate) => {
                                if credit_rate.denominator == 0 || credit_rate.numerator == 0 {
                                    return Err(ExciseAtEntryError::InvalidEntitlement {
                                        lot_code: lot.lot_code.clone(),
                                        detail:
                                            "credit rate numerator and denominator must be positive"
                                                .into(),
                                    });
                                }
                                let computed = compute_exact_rate_amount(
                                    entitlement.eligible_quantity,
                                    credit_rate.numerator,
                                    credit_rate.denominator,
                                    rule.spec.rounding,
                                    unit,
                                )
                                .map_err(|stage| {
                                    ExciseAtEntryError::Overflow {
                                        at: format!("lot `{}` credit {stage}", lot.lot_code),
                                    }
                                })?;
                                if computed.mantissa <= 0 {
                                    return Err(ExciseAtEntryError::NonPositiveAmount {
                                        at: format!(
                                            "lot `{}` rounded credit receivable",
                                            lot.lot_code
                                        ),
                                        amount: computed,
                                    });
                                }
                                computed
                            }
                        };
                        if credit_amount.mantissa > gross_excise.mantissa {
                            return Err(ExciseAtEntryError::InvalidEntitlement {
                                lot_code: lot.lot_code.clone(),
                                detail: format!(
                                    "credit receivable ({}) cannot exceed gross excise ({})",
                                    credit_amount.mantissa, gross_excise.mantissa
                                ),
                            });
                        }
                        (
                            credit_amount,
                            ExciseCreditStatus::Recognized {
                                entitlement_document: entitlement.entitlement_document,
                                eligible_quantity: entitlement.eligible_quantity,
                                amount: credit_amount,
                            },
                        )
                    }
                };

                let net_cost = gross_excise.checked_sub(credit_receivable).map_err(|_| {
                    ExciseAtEntryError::Overflow {
                        at: format!("lot `{}` net excise", lot.lot_code),
                    }
                })?;

                let (capitalized_amount, expensed_amount) = match rule.spec.treatment {
                    ExciseTreatment::CapitalizeToLot => (net_cost, Amount::zero(unit)),
                    ExciseTreatment::Expense { .. } => (Amount::zero(unit), net_cost),
                };

                if net_cost.mantissa > 0 {
                    legs.push(DerivedLeg {
                        side: Side::Debit,
                        account: cost_account.clone(),
                        amount: net_cost,
                        dims: lot_dims.clone(),
                    });
                    total_debits = total_debits.checked_add(net_cost).map_err(|_| {
                        ExciseAtEntryError::Overflow {
                            at: format!("lot `{}` excise debit total", lot.lot_code),
                        }
                    })?;
                }
                if credit_receivable.mantissa > 0 {
                    legs.push(DerivedLeg {
                        side: Side::Debit,
                        account: rule.spec.credit_receivable_account.clone(),
                        amount: credit_receivable,
                        dims: lot_dims.clone(),
                    });
                    total_debits = total_debits.checked_add(credit_receivable).map_err(|_| {
                        ExciseAtEntryError::Overflow {
                            at: format!("lot `{}` credit receivable debit total", lot.lot_code),
                        }
                    })?;
                }
                legs.push(DerivedLeg {
                    side: Side::Credit,
                    account: rule.spec.liability_account.clone(),
                    amount: gross_excise,
                    dims: lot_dims,
                });
                total_credits = total_credits.checked_add(gross_excise).map_err(|_| {
                    ExciseAtEntryError::Overflow {
                        at: format!("lot `{}` excise credit total", lot.lot_code),
                    }
                })?;

                total_gross_excise =
                    total_gross_excise.checked_add(gross_excise).map_err(|_| {
                        ExciseAtEntryError::Overflow {
                            at: "container total gross excise".into(),
                        }
                    })?;
                total_capitalized =
                    total_capitalized
                        .checked_add(capitalized_amount)
                        .map_err(|_| ExciseAtEntryError::Overflow {
                            at: "container total capitalized excise".into(),
                        })?;
                total_expensed = total_expensed.checked_add(expensed_amount).map_err(|_| {
                    ExciseAtEntryError::Overflow {
                        at: "container total expensed excise".into(),
                    }
                })?;
                total_credit_receivable = total_credit_receivable
                    .checked_add(credit_receivable)
                    .map_err(|_| ExciseAtEntryError::Overflow {
                        at: "container total excise credit receivable".into(),
                    })?;

                lot_capitalized_totals.insert(lot.lot_code.clone(), capitalized_amount);
                outcomes.push(LotExciseOutcome {
                    lot_code: lot.lot_code.clone(),
                    cost_account,
                    is_taxable: true,
                    source_document: *source_document,
                    volume_basis: *volume_basis,
                    gross_excise,
                    capitalized_amount,
                    expensed_amount,
                    credit_receivable,
                    credit_status,
                });
            }
        }
    }

    if total_debits != total_credits || total_credits != total_gross_excise {
        return Err(ExciseAtEntryError::BalanceMismatch {
            at: format!("container `{}` excise balance", container.container_id),
            expected: total_gross_excise,
            observed: total_debits,
        });
    }

    Ok(ExciseAtEntryDerivation {
        rule_version_oid: rule.rule_version_oid,
        inputs_digest,
        container_id: container.container_id.clone(),
        effective_date: container.effective_date,
        unit,
        treatment: rule.spec.treatment.clone(),
        lots: outcomes,
        lot_capitalized_totals,
        total_gross_excise,
        total_capitalized,
        total_expensed,
        total_credit_receivable,
        legs,
    })
}

/// Evaluate both the landed-cost components rule and the excise-at-entry rule
/// against the same container, producing combined per-lot capitalized totals
/// and a balanced merged leg set.
pub fn evaluate_container_landed_cost_with_excise(
    landed_rule: &LandedCostRule,
    landed_inputs: &LandedCostInputs,
    excise_rule: &ExciseAtEntryRule,
    excise_inputs: &ExciseAtEntryInputs,
    container: &LandedCostContainer,
) -> Result<CombinedContainerDerivation, CombinedContainerError> {
    if landed_rule.spec().unit != excise_rule.spec().unit {
        return Err(CombinedContainerError::UnitMismatch {
            landed_cost_unit: landed_rule.spec().unit,
            excise_unit: excise_rule.spec().unit,
        });
    }
    if landed_rule.spec().lot_dimension != excise_rule.spec().lot_dimension {
        return Err(CombinedContainerError::IncompatibleRules {
            detail: format!(
                "landed-cost lot_dimension `{}` differs from excise lot_dimension `{}`",
                landed_rule.spec().lot_dimension,
                excise_rule.spec().lot_dimension,
            ),
        });
    }
    let unit = landed_rule.spec().unit;
    let landed_cost = evaluate_landed_cost(landed_rule, container, landed_inputs)?;
    let excise = evaluate_excise_at_entry(excise_rule, container, excise_inputs)?;

    let excise_spec = excise_rule.spec();
    let landed_spec = landed_rule.spec();
    for component in &landed_spec.components {
        if component.clearing_account == excise_spec.credit_receivable_account {
            return Err(CombinedContainerError::IncompatibleRules {
                detail: format!(
                    "landed-cost component `{}` clearing_account `{}` collides with excise credit_receivable_account",
                    component.name, component.clearing_account
                ),
            });
        }
        if let ExciseTreatment::Expense { expense_account } = &excise_spec.treatment
            && component.clearing_account == *expense_account
        {
            return Err(CombinedContainerError::IncompatibleRules {
                detail: format!(
                    "landed-cost component `{}` clearing_account `{}` collides with excise expense_account",
                    component.name, component.clearing_account
                ),
            });
        }
    }
    for lot in &container.lots {
        let lc_inv = lot
            .inventory_account
            .as_deref()
            .unwrap_or(landed_spec.inventory_account.as_str());
        let ex_inv = lot
            .inventory_account
            .as_deref()
            .unwrap_or(excise_spec.inventory_account.as_str());
        if matches!(excise_spec.treatment, ExciseTreatment::CapitalizeToLot) && lc_inv != ex_inv {
            return Err(CombinedContainerError::IncompatibleRules {
                detail: format!(
                    "lot `{}` landed-cost inventory account `{lc_inv}` differs from capitalizing excise inventory account `{ex_inv}`",
                    lot.lot_code
                ),
            });
        }
        if lc_inv == excise_spec.liability_account
            || lc_inv == excise_spec.credit_receivable_account
        {
            return Err(CombinedContainerError::IncompatibleRules {
                detail: format!(
                    "lot `{}` landed-cost inventory account `{lc_inv}` collides with excise liability or credit receivable account",
                    lot.lot_code
                ),
            });
        }
        if let ExciseTreatment::Expense { expense_account } = &excise_spec.treatment
            && lc_inv == expense_account.as_str()
        {
            return Err(CombinedContainerError::IncompatibleRules {
                detail: format!(
                    "lot `{}` landed-cost inventory account `{lc_inv}` collides with excise expense_account",
                    lot.lot_code
                ),
            });
        }
    }

    let mut combined_lot_capitalized = BTreeMap::new();
    let mut total_capitalized = Amount::zero(unit);
    for lot in &container.lots {
        let lc = landed_cost
            .lot_totals
            .get(&lot.lot_code)
            .copied()
            .unwrap_or(Amount::zero(unit));
        let ex = excise
            .lot_capitalized_totals
            .get(&lot.lot_code)
            .copied()
            .unwrap_or(Amount::zero(unit));
        let sum = lc
            .checked_add(ex)
            .map_err(|_| CombinedContainerError::Overflow {
                at: format!("combined capitalized cost for lot `{}`", lot.lot_code),
            })?;
        total_capitalized =
            total_capitalized
                .checked_add(sum)
                .map_err(|_| CombinedContainerError::Overflow {
                    at: "combined container total capitalized".into(),
                })?;
        combined_lot_capitalized.insert(lot.lot_code.clone(), sum);
    }

    let mut legs = Vec::with_capacity(
        landed_cost
            .legs
            .len()
            .checked_add(excise.legs.len())
            .ok_or_else(|| CombinedContainerError::Overflow {
                at: "combined leg count".into(),
            })?,
    );
    legs.extend(landed_cost.legs.iter().cloned());
    legs.extend(excise.legs.iter().cloned());

    Ok(CombinedContainerDerivation {
        container_id: container.container_id.clone(),
        effective_date: container.effective_date,
        unit,
        landed_cost,
        excise,
        combined_lot_capitalized,
        total_capitalized,
        legs,
    })
}

#[cfg(test)]
fn synthetic_excise_container(unit: UnitId) -> LandedCostContainer {
    use crate::landed_cost::LandedCostLot;

    LandedCostContainer {
        container_id: "CONT-2026-EXCISE-01".into(),
        effective_date: DateDay::parse("2026-03-18").unwrap(),
        lots: vec![
            LandedCostLot {
                lot_code: "LOT-SPIRITS".into(),
                inventory_account: None,
                quantity: 1_000,
                weight: 1_500,
                fob_value: Amount::new(unit, 1_500_000),
            },
            LandedCostLot {
                lot_code: "LOT-WINE".into(),
                inventory_account: None,
                quantity: 500,
                weight: 750,
                fob_value: Amount::new(unit, 500_000),
            },
            LandedCostLot {
                lot_code: "LOT-NONALC".into(),
                inventory_account: None,
                quantity: 300,
                weight: 450,
                fob_value: Amount::new(unit, 200_000),
            },
        ],
    }
}

#[cfg(test)]
fn capitalize_rule(unit: UnitId) -> ExciseAtEntryRule {
    ExciseAtEntryRule::compile(ExciseAtEntryRuleSpec {
        name: "importer_excise_at_entry".into(),
        version: 1,
        unit,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        liability_account: "2180".into(),
        credit_receivable_account: "1285".into(),
        treatment: ExciseTreatment::CapitalizeToLot,
        rounding: RoundingLaw::HalfEven,
    })
    .expect("compile capitalize excise rule")
}

#[cfg(test)]
fn expense_rule(unit: UnitId) -> ExciseAtEntryRule {
    ExciseAtEntryRule::compile(ExciseAtEntryRuleSpec {
        name: "importer_excise_at_entry".into(),
        version: 2,
        unit,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        liability_account: "2180".into(),
        credit_receivable_account: "1285".into(),
        treatment: ExciseTreatment::Expense {
            expense_account: "5180".into(),
        },
        rounding: RoundingLaw::HalfEven,
    })
    .expect("compile expense excise rule")
}

#[cfg(test)]
#[test]
fn declared_rate_and_volume_capitalize_exactly_onto_the_lot() {
    use crate::landed_cost::{
        LandedCostAllocationSpec, LandedCostBasis, LandedCostComponentKind,
        LandedCostComponentSpec, LandedCostRuleSpec, LandedCostValueSpec,
    };

    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let cap_rule = capitalize_rule(usd);
    let exp_rule = expense_rule(usd);

    // Canonical rule encoding round-trips and yields distinct OIDs per treatment version.
    let decoded_cap = ExciseAtEntryRule::decode(cap_rule.canonical_bytes()).expect("decode cap");
    assert_eq!(decoded_cap, cap_rule);
    let decoded_exp = ExciseAtEntryRule::decode(exp_rule.canonical_bytes()).expect("decode exp");
    assert_eq!(decoded_exp, exp_rule);
    assert_ne!(cap_rule.rule_version_oid(), exp_rule.rule_version_oid());

    // Exact rational rates declared by the caller (zero rate tables inside FA):
    // - LOT-SPIRITS: volume_basis = 270 proof units, rate = 1350 / 1 cents ($13.50/unit) -> $3,645.00 (364_500 cents)
    // - LOT-WINE: volume_basis = 107 wine units, rate = 107 / 1 cents ($1.07/unit) -> $114.49 (11_449 cents)
    // - LOT-NONALC: explicit zero-rate declaration -> $0.00
    let mut inputs = ExciseAtEntryInputs::new();
    inputs
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            270,
            Oid([0xA1; 32]),
            None,
        )
        .insert_taxable(
            "LOT-WINE",
            ExciseRate::new(107, 1),
            107,
            Oid([0xA2; 32]),
            None,
        )
        .insert_explicit_zero_rate(
            "LOT-NONALC",
            Oid([0xA3; 32]),
            "Non-excisable goods declaration",
        );

    let cap_out = evaluate_excise_at_entry(&cap_rule, &container, &inputs).expect("cap eval");
    assert_eq!(
        cap_out.lot_capitalized_totals["LOT-SPIRITS"],
        Amount::new(usd, 364_500)
    );
    assert_eq!(
        cap_out.lot_capitalized_totals["LOT-WINE"],
        Amount::new(usd, 11_449)
    );
    assert_eq!(
        cap_out.lot_capitalized_totals["LOT-NONALC"],
        Amount::zero(usd)
    );
    assert_eq!(cap_out.total_gross_excise, Amount::new(usd, 375_949));
    assert_eq!(cap_out.total_capitalized, Amount::new(usd, 375_949));
    assert_eq!(cap_out.total_expensed, Amount::zero(usd));
    assert_eq!(cap_out.total_credit_receivable, Amount::zero(usd));

    // Verify legs debit inventory account 1400 with lot dimension and balance against 2180.
    let mut dr = 0i128;
    let mut cr = 0i128;
    for leg in &cap_out.legs {
        match leg.side {
            Side::Debit => {
                assert_eq!(leg.account, "1400");
                dr = dr.checked_add(leg.amount.mantissa).unwrap();
            }
            Side::Credit => {
                assert_eq!(leg.account, "2180");
                cr = cr.checked_add(leg.amount.mantissa).unwrap();
            }
        }
    }
    assert_eq!(dr, 375_949);
    assert_eq!(cr, 375_949);

    // Same declared inputs under v2 (Expense treatment) expense the exact same amount
    // instead of capitalizing onto inventory lots.
    let exp_out = evaluate_excise_at_entry(&exp_rule, &container, &inputs).expect("exp eval");
    assert_eq!(exp_out.total_gross_excise, Amount::new(usd, 375_949));
    assert_eq!(exp_out.total_capitalized, Amount::zero(usd));
    assert_eq!(exp_out.total_expensed, Amount::new(usd, 375_949));
    assert_eq!(
        exp_out.lot_capitalized_totals["LOT-SPIRITS"],
        Amount::zero(usd)
    );
    assert!(
        exp_out
            .legs
            .iter()
            .filter(|l| l.side == Side::Debit)
            .all(|l| l.account == "5180")
    );

    // Combined evaluation integrates landed-cost freight + capitalized excise per lot.
    let lc_rule = LandedCostRule::compile(LandedCostRuleSpec {
        name: "importer_lc".into(),
        version: 1,
        unit: usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![LandedCostComponentSpec {
            name: "ocean_freight".into(),
            kind: LandedCostComponentKind::OceanFreight,
            clearing_account: "2110".into(),
            value_spec: LandedCostValueSpec::DeclaredAmount,
            basis: LandedCostBasis::Weight,
            allocation: LandedCostAllocationSpec::LargestRemainder,
        }],
    })
    .unwrap();
    let mut lc_inputs = LandedCostInputs::new();
    lc_inputs.insert_amount("ocean_freight", Oid([0xB1; 32]), Amount::new(usd, 270_000));

    let combined = evaluate_container_landed_cost_with_excise(
        &lc_rule, &lc_inputs, &cap_rule, &inputs, &container,
    )
    .expect("combined");
    // Ocean freight weight split [1500, 750, 450] / 2700 of 270_000 = [150_000, 75_000, 45_000].
    assert_eq!(
        combined.combined_lot_capitalized["LOT-SPIRITS"],
        Amount::new(usd, 150_000_i128.checked_add(364_500).unwrap())
    );
    assert_eq!(
        combined.combined_lot_capitalized["LOT-WINE"],
        Amount::new(usd, 75_000_i128.checked_add(11_449).unwrap())
    );
    assert_eq!(
        combined.combined_lot_capitalized["LOT-NONALC"],
        Amount::new(usd, 45_000)
    );
    assert_eq!(
        combined.total_capitalized,
        Amount::new(usd, 270_000_i128.checked_add(375_949).unwrap())
    );
}

#[cfg(test)]
#[test]
fn explicit_zero_rate_lot_posts_no_excise_leg() {
    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let rule = capitalize_rule(usd);

    // Every lot explicitly declared zero-rate -> zero legs posted at all.
    let mut all_zero = ExciseAtEntryInputs::new();
    all_zero
        .insert_explicit_zero_rate("LOT-SPIRITS", Oid([0xC1; 32]), "Bonded warehouse transfer")
        .insert_explicit_zero_rate("LOT-WINE", Oid([0xC2; 32]), "Export-only zero-rate bond")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0xC3; 32]), "Non-excisable product");

    let zero_out = evaluate_excise_at_entry(&rule, &container, &all_zero).expect("all zero eval");
    assert!(
        zero_out.legs.is_empty(),
        "explicit zero-rate lots must post no excise legs"
    );
    assert_eq!(zero_out.total_gross_excise, Amount::zero(usd));
    assert_eq!(zero_out.total_capitalized, Amount::zero(usd));
    assert_eq!(zero_out.total_credit_receivable, Amount::zero(usd));
    assert!(zero_out.lots.iter().all(|o| !o.is_taxable));

    // Mixed container: taxable lots post legs; the explicit zero-rate lot posts none.
    let mut mixed = ExciseAtEntryInputs::new();
    mixed
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_000, 1),
            50,
            Oid([0xD1; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0xD2; 32]), "Explicit 0% declaration")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0xD3; 32]), "Explicit 0% declaration");
    let mixed_out = evaluate_excise_at_entry(&rule, &container, &mixed).expect("mixed eval");
    assert_eq!(
        mixed_out.legs.len(),
        2,
        "only LOT-SPIRITS should emit DR/CR legs"
    );
    assert!(mixed_out.legs.iter().all(|leg| {
        leg.dims
            .iter()
            .any(|(k, v)| k == "lot" && v == "LOT-SPIRITS")
    }));

    // Claiming a credit entitlement on an explicit zero-rate lot refuses.
    let mut bad_zero = ExciseAtEntryInputs::new();
    bad_zero
        .insert_declaration(
            "LOT-SPIRITS",
            LotExciseDeclaration {
                taxability: Some(LotTaxability::ExplicitZeroRate {
                    source_document: Oid([0xE1; 32]),
                    declaration_note: "Zero rate".into(),
                }),
                entitlement: Some(ExciseCreditEntitlement {
                    entitlement_document: Oid([0xE2; 32]),
                    eligible_quantity: 10,
                    credit: ExciseCreditBasis::Amount(Amount::new(usd, 500)),
                }),
            },
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0xE3; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0xE4; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &bad_zero),
        Err(ExciseAtEntryError::InvalidEntitlement { .. })
    ));
}

#[cfg(test)]
#[test]
fn credit_receivable_requires_a_declared_entitlement_record() {
    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let rule = capitalize_rule(usd);

    // 1. Without a declared entitlement record, credit receivable is explicitly zero
    //    and no receivable leg is posted.
    let mut without_record = ExciseAtEntryInputs::new();
    without_record
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x31; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x32; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x33; 32]), "Zero rate");

    let no_credit =
        evaluate_excise_at_entry(&rule, &container, &without_record).expect("without entitlement");
    let spirits_no_credit = &no_credit.lots[0];
    assert_eq!(spirits_no_credit.credit_receivable, Amount::zero(usd));
    assert_eq!(
        spirits_no_credit.credit_status,
        ExciseCreditStatus::NoDeclaredEntitlementRecord
    );
    assert_eq!(
        spirits_no_credit.capitalized_amount,
        Amount::new(usd, 135_000)
    );
    assert!(
        no_credit
            .legs
            .iter()
            .all(|l| l.account != rule.spec().credit_receivable_account),
        "no receivable leg may post without a declared entitlement record"
    );

    // 2. With a declared entitlement record (e.g., 40 of 100 units at $2.50/unit = $100.00 credit),
    //    the receivable posts to 1285, net excise ($1,250.00) capitalizes onto 1400,
    //    and both balance against gross excise liability ($1,350.00) on 2180.
    let entitlement_doc = Oid([0x44; 32]);
    let mut with_record = ExciseAtEntryInputs::new();
    with_record
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x31; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: entitlement_doc,
                eligible_quantity: 40,
                credit: ExciseCreditBasis::Rate(ExciseRate::new(250, 1)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x32; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x33; 32]), "Zero rate");

    let credited =
        evaluate_excise_at_entry(&rule, &container, &with_record).expect("with entitlement");
    let spirits_credited = &credited.lots[0];
    assert_eq!(spirits_credited.gross_excise, Amount::new(usd, 135_000));
    assert_eq!(spirits_credited.credit_receivable, Amount::new(usd, 10_000));
    assert_eq!(
        spirits_credited.capitalized_amount,
        Amount::new(usd, 125_000)
    );
    assert_eq!(
        spirits_credited.credit_status,
        ExciseCreditStatus::Recognized {
            entitlement_document: entitlement_doc,
            eligible_quantity: 40,
            amount: Amount::new(usd, 10_000),
        }
    );
    assert_eq!(credited.total_credit_receivable, Amount::new(usd, 10_000));
    assert_eq!(credited.total_capitalized, Amount::new(usd, 125_000));
    assert_eq!(credited.legs.len(), 3);
    assert!(credited.legs.iter().any(|l| {
        l.side == Side::Debit && l.account == "1285" && l.amount == Amount::new(usd, 10_000)
    }));
    assert!(credited.legs.iter().any(|l| {
        l.side == Side::Debit && l.account == "1400" && l.amount == Amount::new(usd, 125_000)
    }));
    assert!(credited.legs.iter().any(|l| {
        l.side == Side::Credit && l.account == "2180" && l.amount == Amount::new(usd, 135_000)
    }));

    // 3. Negative controls on entitlement records:
    //    (a) zero document Oid refuses;
    let mut missing_doc = ExciseAtEntryInputs::new();
    missing_doc
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x31; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: Oid([0u8; 32]),
                eligible_quantity: 40,
                credit: ExciseCreditBasis::Amount(Amount::new(usd, 10_000)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x32; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x33; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &missing_doc),
        Err(ExciseAtEntryError::MissingEvidence { .. })
    ));

    //    (b) eligible_quantity exceeding declared volume_basis refuses;
    let mut excess_qty = ExciseAtEntryInputs::new();
    excess_qty
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x31; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: entitlement_doc,
                eligible_quantity: 101,
                credit: ExciseCreditBasis::Amount(Amount::new(usd, 10_000)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x32; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x33; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &excess_qty),
        Err(ExciseAtEntryError::InvalidEntitlement { .. })
    ));

    //    (c) credit amount exceeding gross excise refuses.
    let mut excess_credit = ExciseAtEntryInputs::new();
    excess_credit
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x31; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: entitlement_doc,
                eligible_quantity: 100,
                credit: ExciseCreditBasis::Amount(Amount::new(usd, 135_001)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x32; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x33; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &excess_credit),
        Err(ExciseAtEntryError::InvalidEntitlement { .. })
    ));
}

#[cfg(test)]
#[test]
fn missing_taxability_declaration_refuses() {
    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let rule = capitalize_rule(usd);

    // 1. Omitting a lot altogether refuses (zero-rate is never inferred).
    let mut omitted = ExciseAtEntryInputs::new();
    omitted
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x51; 32]),
            None,
        )
        .insert_taxable(
            "LOT-WINE",
            ExciseRate::new(107, 1),
            50,
            Oid([0x52; 32]),
            None,
        );
    let err_omitted =
        evaluate_excise_at_entry(&rule, &container, &omitted).expect_err("omitted lot must refuse");
    assert!(matches!(
        err_omitted,
        ExciseAtEntryError::MissingTaxabilityDeclaration { ref lot_code } if lot_code == "LOT-NONALC"
    ));

    // 2. Providing a lot entry with `taxability: None` refuses explicitly.
    let mut explicit_none = omitted.clone();
    explicit_none.insert_declaration(
        "LOT-NONALC",
        LotExciseDeclaration {
            taxability: None,
            entitlement: None,
        },
    );
    let err_none = evaluate_excise_at_entry(&rule, &container, &explicit_none)
        .expect_err("taxability: None must refuse");
    assert!(matches!(
        err_none,
        ExciseAtEntryError::MissingTaxabilityDeclaration { ref lot_code } if lot_code == "LOT-NONALC"
    ));

    // 3. Taxable lot with zero rate numerator refuses instead of silently treating as zero-rate.
    let mut zero_num = ExciseAtEntryInputs::new();
    zero_num
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(0, 1),
            100,
            Oid([0x51; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x52; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x53; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &zero_num),
        Err(ExciseAtEntryError::InvalidRate { .. })
    ));

    // 4. Taxable lot with zero volume basis refuses.
    let mut zero_vol = ExciseAtEntryInputs::new();
    zero_vol
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            0,
            Oid([0x51; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x52; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x53; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &zero_vol),
        Err(ExciseAtEntryError::InvalidVolumeBasis { .. })
    ));

    // 5. Taxable lot with missing source document Oid refuses.
    let mut zero_doc = ExciseAtEntryInputs::new();
    zero_doc
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0u8; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x52; 32]), "Zero rate")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x53; 32]), "Zero rate");
    assert!(matches!(
        evaluate_excise_at_entry(&rule, &container, &zero_doc),
        Err(ExciseAtEntryError::MissingEvidence { .. })
    ));

    // 6. Decode negative controls on ExciseAtEntryRule.
    let canonical = rule.canonical_bytes().to_vec();
    assert!(ExciseAtEntryRule::decode(&canonical[..canonical.len() - 1]).is_err());
    let mut trailing = canonical.clone();
    trailing.push(0x00);
    assert!(ExciseAtEntryRule::decode(&trailing).is_err());
    let mut bad_magic = canonical;
    bad_magic[0] ^= 0xFF;
    assert!(ExciseAtEntryRule::decode(&bad_magic).is_err());
}

#[cfg(test)]
#[test]
fn credit_and_expense_edge_cases_preserve_exact_balance() {
    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let cap_rule = capitalize_rule(usd);
    let exp_rule = expense_rule(usd);
    let ent_doc = Oid([0x61; 32]);

    // 1. 100%-credit entitlement (credit == gross_excise, net_cost == 0):
    //    emits ONLY DR credit_receivable / CR liability (zero inventory/expense leg).
    let mut full_credit_inputs = ExciseAtEntryInputs::new();
    full_credit_inputs
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x62; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: ent_doc,
                eligible_quantity: 100,
                credit: ExciseCreditBasis::Rate(ExciseRate::new(1_350, 1)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x63; 32]), "Zero-rated")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x64; 32]), "Non-excise");

    let full_out = evaluate_excise_at_entry(&cap_rule, &container, &full_credit_inputs)
        .expect("100% credit entitlement");
    assert_eq!(full_out.total_gross_excise, Amount::new(usd, 135_000));
    assert_eq!(full_out.total_credit_receivable, Amount::new(usd, 135_000));
    assert_eq!(full_out.total_capitalized, Amount::zero(usd));
    assert_eq!(full_out.legs.len(), 2);
    assert_eq!(full_out.legs[0].side, Side::Debit);
    assert_eq!(full_out.legs[0].account, "1285");
    assert_eq!(full_out.legs[0].amount, Amount::new(usd, 135_000));
    assert_eq!(full_out.legs[1].side, Side::Credit);
    assert_eq!(full_out.legs[1].account, "2180");
    assert_eq!(full_out.legs[1].amount, Amount::new(usd, 135_000));

    // 2. Expense treatment combined with a partial declared credit entitlement:
    //    DR expense (net) + DR credit_receivable == CR liability; capitalized == 0.
    let mut partial_credit_inputs = ExciseAtEntryInputs::new();
    partial_credit_inputs
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x65; 32]),
            Some(ExciseCreditEntitlement {
                entitlement_document: ent_doc,
                eligible_quantity: 40,
                credit: ExciseCreditBasis::Rate(ExciseRate::new(1_080, 1)),
            }),
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x66; 32]), "Zero-rated")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x67; 32]), "Non-excise");

    let exp_out = evaluate_excise_at_entry(&exp_rule, &container, &partial_credit_inputs)
        .expect("expense with credit entitlement");
    assert_eq!(exp_out.total_gross_excise, Amount::new(usd, 135_000));
    assert_eq!(exp_out.total_credit_receivable, Amount::new(usd, 43_200));
    assert_eq!(exp_out.total_expensed, Amount::new(usd, 91_800));
    assert_eq!(exp_out.total_capitalized, Amount::zero(usd));
    assert_eq!(exp_out.legs.len(), 3);
    assert!(
        exp_out
            .legs
            .iter()
            .any(|l| l.side == Side::Debit && l.account == "5180" && l.amount.mantissa == 91_800)
    );
    assert!(
        exp_out
            .legs
            .iter()
            .any(|l| l.side == Side::Debit && l.account == "1285" && l.amount.mantissa == 43_200)
    );

    // 3. inputs_digest cryptographically binds rule_version_oid and container metadata.
    let cap_out = evaluate_excise_at_entry(&cap_rule, &container, &partial_credit_inputs).unwrap();
    assert_ne!(cap_out.inputs_digest, exp_out.inputs_digest);
    let mut changed_container = container.clone();
    changed_container.lots[0].weight += 1;
    let changed_out =
        evaluate_excise_at_entry(&cap_rule, &changed_container, &partial_credit_inputs).unwrap();
    assert_ne!(cap_out.inputs_digest, changed_out.inputs_digest);

    // 4. Negative fob_value refuses consistently with landed_cost::validate_container.
    let mut bad_container = container;
    bad_container.lots[0].fob_value = Amount::new(usd, -1);
    assert!(matches!(
        evaluate_excise_at_entry(&cap_rule, &bad_container, &partial_credit_inputs),
        Err(ExciseAtEntryError::InvalidContainer(_))
    ));
}

#[cfg(test)]
#[test]
fn combined_landed_cost_and_excise_refuses_incompatible_accounts_and_dimensions() {
    use crate::landed_cost::{
        LandedCostAllocationSpec, LandedCostBasis, LandedCostComponentKind,
        LandedCostComponentSpec, LandedCostInputs, LandedCostRule, LandedCostRuleSpec,
        LandedCostValueSpec,
    };

    let usd = UnitId(1);
    let container = synthetic_excise_container(usd);
    let mut lc_inputs = LandedCostInputs::new();
    lc_inputs.insert_amount("ocean_freight", Oid([0xB1; 32]), Amount::new(usd, 270_000));
    let mut ex_inputs = ExciseAtEntryInputs::new();
    ex_inputs
        .insert_taxable(
            "LOT-SPIRITS",
            ExciseRate::new(1_350, 1),
            100,
            Oid([0x71; 32]),
            None,
        )
        .insert_explicit_zero_rate("LOT-WINE", Oid([0x72; 32]), "Zero-rated")
        .insert_explicit_zero_rate("LOT-NONALC", Oid([0x73; 32]), "Non-excise");

    let make_lc = |inv: &str, dim: &str, clearing: &str| {
        LandedCostRule::compile(LandedCostRuleSpec {
            name: "lc_cross_check".into(),
            version: 1,
            unit: usd,
            inventory_account: inv.into(),
            lot_dimension: dim.into(),
            components: vec![LandedCostComponentSpec {
                name: "ocean_freight".into(),
                kind: LandedCostComponentKind::OceanFreight,
                clearing_account: clearing.into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            }],
        })
        .unwrap()
    };

    // 1. Mismatched lot_dimension refuses.
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("1400", "sku", "2110"),
        &lc_inputs,
        &capitalize_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("lot_dimension")),
        "unexpected error: {err:?}"
    );

    // 2. Disagreeing inventory_account under CapitalizeToLot refuses even without capitalize block.
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("1405", "lot", "2110"),
        &lc_inputs,
        &capitalize_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("differs from capitalizing excise inventory account")),
        "unexpected error: {err:?}"
    );

    // 3. Landed-cost inventory_account colliding with excise liability or expense_account refuses.
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("2180", "lot", "2110"),
        &lc_inputs,
        &expense_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("excise liability or credit receivable")),
        "unexpected error: {err:?}"
    );
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("5180", "lot", "2110"),
        &lc_inputs,
        &expense_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("excise expense_account")),
        "unexpected error: {err:?}"
    );

    // 4. Landed-cost inventory_account colliding with excise credit_receivable_account refuses.
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("1285", "lot", "2110"),
        &lc_inputs,
        &expense_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("excise liability or credit receivable")),
        "unexpected error: {err:?}"
    );

    // 5. Landed-cost clearing_account colliding with excise credit_receivable or expense_account refuses.
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("1400", "lot", "1285"),
        &lc_inputs,
        &expense_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("collides with excise credit_receivable_account")),
        "unexpected error: {err:?}"
    );
    let err = evaluate_container_landed_cost_with_excise(
        &make_lc("1400", "lot", "5180"),
        &lc_inputs,
        &expense_rule(usd),
        &ex_inputs,
        &container,
    )
    .unwrap_err();
    assert!(
        matches!(err, CombinedContainerError::IncompatibleRules { ref detail } if detail.contains("collides with excise expense_account")),
        "unexpected error: {err:?}"
    );

    // 6. Expense rule with expense_account == inventory_account refuses at compile time.
    let err = ExciseAtEntryRule::compile(ExciseAtEntryRuleSpec {
        name: "bad_expense_collision".into(),
        version: 1,
        unit: usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        liability_account: "2180".into(),
        credit_receivable_account: "1285".into(),
        treatment: ExciseTreatment::Expense {
            expense_account: "1400".into(),
        },
        rounding: RoundingLaw::HalfEven,
    })
    .unwrap_err();
    assert!(
        matches!(err, ExciseAtEntryError::InvalidRule(ref msg) if msg.contains("expense_account must differ from inventory_account")),
        "unexpected error: {err:?}"
    );
}
