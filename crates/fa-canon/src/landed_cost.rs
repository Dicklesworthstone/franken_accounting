//! Landed-cost Canon rule family onto inventory lots (bead `fa-txgy.1`).
//!
//! An intent-bound, pure, total Canon rule family that capitalizes landed-cost
//! components onto inventory lots:
//! - ocean freight (`OceanFreight`)
//! - insurance (`Insurance`)
//! - duty (`Duty`)
//! - customs fees (`CustomsFees`)
//! - brokerage (`Brokerage`)
//! - drayage (`Drayage`)
//! - warehousing (`Warehousing`)
//!
//! Constitutional guarantees:
//! - Pure laws-layer evaluation: no clock, no storage, no entropy, no floats.
//! - Every rate and amount is a declared caller input carried with its source
//!   document `Oid`. FrankenAccounting stores no tariff, duty, or fee schedule
//!   and applies no default; any missing input, missing evidence, or ambiguous
//!   basis is refused with a typed [`LandedCostError`].
//! - Allocation delegates exclusively to the registered allocation laws in
//!   `fa_money::allocation` (`fa-joq`), preserving exact per-component
//!   conservation (`Σ lot_shares == source_amount`) and full rounding
//!   transcripts when a residual-to-named law is selected.
//! - Content-addressed canonical bytes (`fa:canon-landed-cost-rule:v1`) bind
//!   rule versions to `rule_version_oid` so a container can be deterministically
//!   backtested across rule versions.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fa_model::{DecodeError, EncodeError, Oid, Reader, Writer, domain_digest};
use fa_money::allocation::{
    AllocationCatalog, AllocationError, AllocationLaw, AllocationMethod, AllocationRequest,
    AllocationTarget, ProRataAllocation,
};
use fa_money::wide::U256;
use fa_money::{Amount, RoundingLaw, Side, UnitId};
use fa_time::DateDay;

use crate::{DerivedLeg, Produces};

/// `rule_version_oid = BLAKE3("fa:canon-landed-cost-rule:v1" ‖ len(bytes) ‖ bytes)`.
pub const CANON_LANDED_COST_RULE_DOMAIN: &[u8] = b"fa:canon-landed-cost-rule:v1";
/// `inputs_digest = BLAKE3("fa:canon-landed-cost-inputs:v1" ‖ len(bytes) ‖ bytes)`.
pub const CANON_LANDED_COST_INPUTS_DOMAIN: &[u8] = b"fa:canon-landed-cost-inputs:v1";

const RULE_MAGIC: [u8; 8] = *b"FALCOST\0";
const RULE_FORMAT_VERSION: u16 = 1;
const MAX_COMPONENTS: usize = 64;
const MAX_LOTS: usize = fa_money::allocation::MAX_ALLOCATION_TARGETS;
const MAX_TEXT: usize = 256;

/// The seven landed-cost components supported by the landed-cost rule family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LandedCostComponentKind {
    OceanFreight,
    Insurance,
    Duty,
    CustomsFees,
    Brokerage,
    Drayage,
    Warehousing,
}

impl LandedCostComponentKind {
    pub const ALL: [Self; 7] = [
        Self::OceanFreight,
        Self::Insurance,
        Self::Duty,
        Self::CustomsFees,
        Self::Brokerage,
        Self::Drayage,
        Self::Warehousing,
    ];

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::OceanFreight => 1,
            Self::Insurance => 2,
            Self::Duty => 3,
            Self::CustomsFees => 4,
            Self::Brokerage => 5,
            Self::Drayage => 6,
            Self::Warehousing => 7,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::OceanFreight),
            2 => Some(Self::Insurance),
            3 => Some(Self::Duty),
            4 => Some(Self::CustomsFees),
            5 => Some(Self::Brokerage),
            6 => Some(Self::Drayage),
            7 => Some(Self::Warehousing),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::OceanFreight => "ocean_freight",
            Self::Insurance => "insurance",
            Self::Duty => "duty",
            Self::CustomsFees => "customs_fees",
            Self::Brokerage => "brokerage",
            Self::Drayage => "drayage",
            Self::Warehousing => "warehousing",
        }
    }
}

/// The lot metric driving proportional landed-cost allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LandedCostBasis {
    Quantity,
    Weight,
    Value,
}

impl LandedCostBasis {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Quantity => 1,
            Self::Weight => 2,
            Self::Value => 3,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Quantity),
            2 => Some(Self::Weight),
            3 => Some(Self::Value),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Quantity => "quantity",
            Self::Weight => "weight",
            Self::Value => "value",
        }
    }
}

/// How a component's exact capitalized total is declared by the caller.
/// No rate table or default amount exists anywhere in this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandedCostValueSpec {
    /// Caller supplies an exact `Amount` in the rule's unit.
    DeclaredAmount,
    /// Caller supplies an exact positive rational rate `num / den` and an
    /// explicit basis `Amount`; the product is rounded under `rounding`.
    DeclaredRate { rounding: RoundingLaw },
}

/// Registered `fa-joq` allocation law bound to a landed-cost component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LandedCostAllocationSpec {
    /// Hamilton largest-remainder method over the component's declared basis.
    LargestRemainder,
    /// Independent per-lot rounding under `rounding`, assigning the exact
    /// signed rounding residual to the lot named by `recipient_lot`.
    ProRataResidualToNamed {
        rounding: RoundingLaw,
        recipient_lot: String,
    },
    /// Equal split across lots with the entire residual assigned to the first
    /// lot in container order.
    EqualSplitResidualFirst,
    /// Hamilton shares by lot quantity, resolving equal fractional remainders
    /// by lot FOB value descending, then lot order.
    ByUnitsThenValue,
}

impl LandedCostAllocationSpec {
    #[must_use]
    pub const fn law(&self) -> AllocationLaw {
        match self {
            Self::LargestRemainder => AllocationLaw::LargestRemainder,
            Self::ProRataResidualToNamed { .. } => AllocationLaw::ProRataResidualToNamed,
            Self::EqualSplitResidualFirst => AllocationLaw::EqualSplitResidualFirst,
            Self::ByUnitsThenValue => AllocationLaw::ByUnitsThenValue,
        }
    }
}

/// Declaration of one landed-cost component inside a [`LandedCostRuleSpec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostComponentSpec {
    /// Unique stable component key used to bind caller inputs (e.g. `"ocean_freight"`).
    pub name: String,
    pub kind: LandedCostComponentKind,
    /// Liability/clearing account credited for the component's full source amount.
    pub clearing_account: String,
    pub value_spec: LandedCostValueSpec,
    pub basis: LandedCostBasis,
    pub allocation: LandedCostAllocationSpec,
}

/// Uncompiled landed-cost rule specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostRuleSpec {
    pub name: String,
    pub version: u32,
    pub unit: UnitId,
    /// Default inventory asset account debited for capitalized lot shares.
    pub inventory_account: String,
    /// Dimension tag carrying the lot code on every capitalized inventory leg.
    pub lot_dimension: String,
    pub components: Vec<LandedCostComponentSpec>,
}

/// Content-addressed, validated landed-cost Canon rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostRule {
    spec: LandedCostRuleSpec,
    canonical_bytes: Vec<u8>,
    rule_version_oid: [u8; 32],
}

impl LandedCostRule {
    /// Validate `spec`, encode canonical bytes, and derive `rule_version_oid`.
    pub fn compile(spec: LandedCostRuleSpec) -> Result<Self, LandedCostError> {
        validate_rule_spec(&spec)?;
        let canonical_bytes = encode_rule_spec(&spec)?;
        let rule_version_oid = domain_digest(CANON_LANDED_COST_RULE_DOMAIN, &[&canonical_bytes]);
        Ok(Self {
            spec,
            canonical_bytes,
            rule_version_oid,
        })
    }

    /// Decode canonical rule bytes back through the same validation gate and
    /// refuse non-canonical encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, LandedCostError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.fixed::<8>("landed_cost.magic")?;
        if magic != RULE_MAGIC {
            return Err(LandedCostError::InvalidRule(
                "landed-cost rule bytes have an unknown magic header".into(),
            ));
        }
        let format_version = reader.u16("landed_cost.format_version")?;
        if format_version != RULE_FORMAT_VERSION {
            return Err(LandedCostError::InvalidRule(format!(
                "unsupported landed-cost rule format version {format_version}"
            )));
        }
        let name = reader.str(MAX_TEXT, "landed_cost.name")?.to_owned();
        let version = reader.u32("landed_cost.version")?;
        let unit = UnitId(reader.u32("landed_cost.unit")?);
        let inventory_account = reader
            .str(MAX_TEXT, "landed_cost.inventory_account")?
            .to_owned();
        let lot_dimension = reader
            .str(MAX_TEXT, "landed_cost.lot_dimension")?
            .to_owned();
        let count = reader.count(MAX_COMPONENTS, "landed_cost.components")?;
        let mut components = Vec::with_capacity(count);
        for _ in 0..count {
            let comp_name = reader
                .str(MAX_TEXT, "landed_cost.component.name")?
                .to_owned();
            let kind_tag = reader.u8("landed_cost.component.kind")?;
            let kind = LandedCostComponentKind::from_tag(kind_tag).ok_or_else(|| {
                LandedCostError::InvalidRule(format!("unknown component kind tag {kind_tag}"))
            })?;
            let clearing_account = reader
                .str(MAX_TEXT, "landed_cost.component.clearing")?
                .to_owned();
            let value_spec = match reader.u8("landed_cost.component.value_spec")? {
                1 => LandedCostValueSpec::DeclaredAmount,
                2 => {
                    let law_id = reader.u16("landed_cost.component.rate_rounding")?;
                    let rounding = RoundingLaw::from_id(law_id).ok_or_else(|| {
                        LandedCostError::InvalidRule(format!(
                            "unknown rate rounding law id {law_id}"
                        ))
                    })?;
                    LandedCostValueSpec::DeclaredRate { rounding }
                }
                other => {
                    return Err(LandedCostError::InvalidRule(format!(
                        "unknown value spec tag {other}"
                    )));
                }
            };
            let basis_tag = reader.u8("landed_cost.component.basis")?;
            let basis = LandedCostBasis::from_tag(basis_tag).ok_or_else(|| {
                LandedCostError::InvalidRule(format!("unknown basis tag {basis_tag}"))
            })?;
            let allocation = match reader.u8("landed_cost.component.allocation")? {
                1 => LandedCostAllocationSpec::LargestRemainder,
                2 => {
                    let law_id = reader.u16("landed_cost.component.pro_rata_rounding")?;
                    let rounding = RoundingLaw::from_id(law_id).ok_or_else(|| {
                        LandedCostError::InvalidRule(format!(
                            "unknown pro-rata rounding law id {law_id}"
                        ))
                    })?;
                    let recipient_lot = reader
                        .str(MAX_TEXT, "landed_cost.component.recipient_lot")?
                        .to_owned();
                    LandedCostAllocationSpec::ProRataResidualToNamed {
                        rounding,
                        recipient_lot,
                    }
                }
                3 => LandedCostAllocationSpec::EqualSplitResidualFirst,
                4 => LandedCostAllocationSpec::ByUnitsThenValue,
                other => {
                    return Err(LandedCostError::InvalidRule(format!(
                        "unknown allocation spec tag {other}"
                    )));
                }
            };
            components.push(LandedCostComponentSpec {
                name: comp_name,
                kind,
                clearing_account,
                value_spec,
                basis,
                allocation,
            });
        }
        reader.finish()?;
        let spec = LandedCostRuleSpec {
            name,
            version,
            unit,
            inventory_account,
            lot_dimension,
            components,
        };
        let compiled = Self::compile(spec)?;
        if compiled.canonical_bytes != bytes {
            return Err(LandedCostError::InvalidRule(
                "landed-cost rule bytes are not canonical".into(),
            ));
        }
        Ok(compiled)
    }

    #[must_use]
    pub fn spec(&self) -> &LandedCostRuleSpec {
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

    /// Landed-cost capitalization produces Original entries on the inventory lot.
    #[must_use]
    pub const fn produces(&self) -> Produces {
        Produces::Original
    }
}

/// One inventory lot inside an inbound shipment/container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostLot {
    /// Stable lot identifier (e.g. `"LOT-2026-001"`).
    pub lot_code: String,
    /// Optional per-lot inventory account override; uses the rule's
    /// `inventory_account` when `None`.
    pub inventory_account: Option<String>,
    /// Declared integer unit quantity for `Quantity` / `ByUnitsThenValue` basis.
    pub quantity: u128,
    /// Declared integer weight (caller's uniform unit, e.g. grams) for `Weight` basis.
    pub weight: u128,
    /// Declared exact FOB/customs value for `Value` / `ByUnitsThenValue` basis.
    pub fob_value: Amount,
}

/// A synthetic or real inbound container of lots being capitalized together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostContainer {
    pub container_id: String,
    pub effective_date: DateDay,
    pub lots: Vec<LandedCostLot>,
}

/// Caller-supplied value for one landed-cost component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandedCostValueInput {
    /// Exact total amount on the component's source document.
    Amount(Amount),
    /// Exact declared rational rate (`num / den`) applied to an explicit basis
    /// amount (for example, ad-valorem duty or marine insurance).
    Rate {
        num: u128,
        den: u128,
        basis_amount: Amount,
    },
}

/// Declared caller input for one landed-cost component, bound to its evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LandedCostComponentInput {
    /// Retained source document `Oid` (invoice, bill of lading, entry summary).
    pub source_document: Oid,
    pub value: LandedCostValueInput,
}

/// Complete declared caller inputs for a landed-cost rule evaluation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LandedCostInputs {
    components: BTreeMap<String, LandedCostComponentInput>,
}

impl LandedCostInputs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_amount(
        &mut self,
        component: impl Into<String>,
        source_document: Oid,
        amount: Amount,
    ) -> &mut Self {
        self.components.insert(
            component.into(),
            LandedCostComponentInput {
                source_document,
                value: LandedCostValueInput::Amount(amount),
            },
        );
        self
    }

    pub fn insert_rate(
        &mut self,
        component: impl Into<String>,
        source_document: Oid,
        num: u128,
        den: u128,
        basis_amount: Amount,
    ) -> &mut Self {
        self.components.insert(
            component.into(),
            LandedCostComponentInput {
                source_document,
                value: LandedCostValueInput::Rate {
                    num,
                    den,
                    basis_amount,
                },
            },
        );
        self
    }

    #[must_use]
    pub fn get(&self, component: &str) -> Option<&LandedCostComponentInput> {
        self.components.get(component)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.components.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.components.is_empty()
    }
}

/// One lot's exact allocated share of a single landed-cost component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostLotShare {
    pub lot_code: String,
    pub account: String,
    pub amount: Amount,
}

/// Allocation transcript for one landed-cost component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostComponentAllocation {
    pub component_name: String,
    pub kind: LandedCostComponentKind,
    pub source_document: Oid,
    pub clearing_account: String,
    pub source_amount: Amount,
    pub basis: LandedCostBasis,
    pub allocation_law: AllocationLaw,
    pub pro_rata_transcript: Option<ProRataAllocation>,
    pub lot_shares: Vec<LandedCostLotShare>,
}

/// Complete deterministic landed-cost capitalization derivation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostDerivation {
    pub rule_version_oid: [u8; 32],
    pub inputs_digest: [u8; 32],
    pub container_id: String,
    pub effective_date: DateDay,
    pub unit: UnitId,
    pub components: Vec<LandedCostComponentAllocation>,
    pub lot_totals: BTreeMap<String, Amount>,
    pub total_capitalized: Amount,
    pub legs: Vec<DerivedLeg>,
}

/// One rule version's result inside a container backtest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostVersionBacktest {
    pub rule_name: String,
    pub rule_version: u32,
    pub rule_version_oid: [u8; 32],
    pub derivation: LandedCostDerivation,
    /// Per-lot difference relative to the baseline (first) rule version.
    /// Exact conservation requires `Σ delta_vs_baseline == 0`.
    pub delta_vs_baseline: BTreeMap<String, Amount>,
}

/// Replayable comparison of a synthetic container across multiple rule versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandedCostBacktestReport {
    pub container_id: String,
    pub effective_date: DateDay,
    pub unit: UnitId,
    pub runs: Vec<LandedCostVersionBacktest>,
}

/// Typed refusals for landed-cost rule compilation, evaluation, and backtesting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LandedCostError {
    InvalidRule(String),
    InvalidContainer(String),
    MissingInput {
        component: String,
        kind: LandedCostComponentKind,
    },
    UndeclaredInput {
        component: String,
    },
    MissingEvidence {
        component: String,
    },
    InputKindMismatch {
        component: String,
        expected: &'static str,
        found: &'static str,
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
    InvalidRate {
        component: String,
        detail: String,
    },
    UnknownRecipientLot {
        component: String,
        recipient_lot: String,
    },
    NegativeAllocatedShare {
        component: String,
        lot_code: String,
        amount: Amount,
    },
    Allocation {
        component: String,
        detail: String,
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

impl fmt::Display for LandedCostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRule(msg) => write!(f, "invalid landed-cost rule: {msg}"),
            Self::InvalidContainer(msg) => write!(f, "invalid landed-cost container: {msg}"),
            Self::MissingInput { component, kind } => write!(
                f,
                "missing declared landed-cost input `{component}` ({}): FA stores no rate table and applies no default; supply the exact amount or rate with its source document",
                kind.code()
            ),
            Self::UndeclaredInput { component } => write!(
                f,
                "undeclared landed-cost input `{component}`: a rule consumes only components it declares"
            ),
            Self::MissingEvidence { component } => write!(
                f,
                "landed-cost component `{component}` requires a nonzero retained source document Oid"
            ),
            Self::InputKindMismatch {
                component,
                expected,
                found,
            } => write!(
                f,
                "landed-cost input `{component}` expects {expected}, got {found}"
            ),
            Self::WrongUnit {
                at,
                expected,
                found,
            } => write!(
                f,
                "landed-cost {at} is in unit #{}, expected unit #{}",
                found.0, expected.0
            ),
            Self::NonPositiveAmount { at, amount } => write!(
                f,
                "landed-cost {at} must be positive, got {} minor units",
                amount.mantissa
            ),
            Self::InvalidRate { component, detail } => {
                write!(f, "landed-cost rate for `{component}` is invalid: {detail}")
            }
            Self::UnknownRecipientLot {
                component,
                recipient_lot,
            } => write!(
                f,
                "landed-cost component `{component}` names residual recipient lot `{recipient_lot}`, which is absent from the container"
            ),
            Self::NegativeAllocatedShare {
                component,
                lot_code,
                amount,
            } => write!(
                f,
                "landed-cost component `{component}` allocated {} minor units to lot `{lot_code}`; capitalized lot legs cannot be negative",
                amount.mantissa
            ),
            Self::Allocation { component, detail } => write!(
                f,
                "landed-cost allocation failed for `{component}`: {detail}"
            ),
            Self::Overflow { at } => write!(
                f,
                "landed-cost exact arithmetic overflow at {at}; nothing is clamped"
            ),
            Self::BalanceMismatch {
                at,
                expected,
                observed,
            } => write!(
                f,
                "landed-cost conservation check failed at {at}: expected {}, observed {}",
                expected.mantissa, observed.mantissa
            ),
            Self::Encode(msg) => write!(f, "landed-cost canonical encoding failed: {msg}"),
            Self::Decode(msg) => write!(f, "landed-cost canonical decoding failed: {msg}"),
        }
    }
}

impl core::error::Error for LandedCostError {}

impl From<EncodeError> for LandedCostError {
    fn from(error: EncodeError) -> Self {
        Self::Encode(error.to_string())
    }
}

impl From<DecodeError> for LandedCostError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error.to_string())
    }
}

fn validate_nonblank(value: &str, label: &str) -> Result<(), LandedCostError> {
    if value.trim().is_empty() || value.trim() != value || value.len() > MAX_TEXT {
        return Err(LandedCostError::InvalidRule(format!(
            "{label} must be nonblank without surrounding whitespace and at most {MAX_TEXT} bytes"
        )));
    }
    Ok(())
}

fn validate_rule_spec(spec: &LandedCostRuleSpec) -> Result<(), LandedCostError> {
    validate_nonblank(&spec.name, "rule name")?;
    if spec.version == 0 {
        return Err(LandedCostError::InvalidRule(
            "rule version must be >= 1".into(),
        ));
    }
    validate_nonblank(&spec.inventory_account, "inventory_account")?;
    validate_nonblank(&spec.lot_dimension, "lot_dimension")?;
    if spec.components.is_empty() || spec.components.len() > MAX_COMPONENTS {
        return Err(LandedCostError::InvalidRule(format!(
            "rule must declare 1..={MAX_COMPONENTS} landed-cost components"
        )));
    }
    let mut names = BTreeSet::new();
    for component in &spec.components {
        validate_nonblank(&component.name, "component name")?;
        if !names.insert(component.name.as_str()) {
            return Err(LandedCostError::InvalidRule(format!(
                "duplicate landed-cost component name `{}`",
                component.name
            )));
        }
        validate_nonblank(&component.clearing_account, "component clearing_account")?;
        if component.clearing_account == spec.inventory_account {
            return Err(LandedCostError::InvalidRule(format!(
                "component `{}` clearing_account `{}` must differ from inventory_account",
                component.name, component.clearing_account
            )));
        }
        if let LandedCostAllocationSpec::ProRataResidualToNamed { recipient_lot, .. } =
            &component.allocation
        {
            validate_nonblank(recipient_lot, "pro-rata recipient_lot")?;
        }
        if matches!(
            component.allocation,
            LandedCostAllocationSpec::ByUnitsThenValue
        ) && component.basis != LandedCostBasis::Quantity
        {
            return Err(LandedCostError::InvalidRule(format!(
                "component `{}` uses ByUnitsThenValue, which requires Quantity as its primary basis",
                component.name
            )));
        }
    }
    Ok(())
}

fn encode_rule_spec(spec: &LandedCostRuleSpec) -> Result<Vec<u8>, LandedCostError> {
    let mut writer = Writer::new();
    writer
        .fixed(&RULE_MAGIC)
        .u16(RULE_FORMAT_VERSION)
        .str(&spec.name)
        .u32(spec.version)
        .u32(spec.unit.0)
        .str(&spec.inventory_account)
        .str(&spec.lot_dimension)
        .u32(
            u32::try_from(spec.components.len()).map_err(|_| LandedCostError::Overflow {
                at: "rule.components.len".into(),
            })?,
        );
    for component in &spec.components {
        writer
            .str(&component.name)
            .u8(component.kind.tag())
            .str(&component.clearing_account);
        match component.value_spec {
            LandedCostValueSpec::DeclaredAmount => {
                writer.u8(1);
            }
            LandedCostValueSpec::DeclaredRate { rounding } => {
                writer.u8(2).u16(rounding.id());
            }
        }
        writer.u8(component.basis.tag());
        match &component.allocation {
            LandedCostAllocationSpec::LargestRemainder => {
                writer.u8(1);
            }
            LandedCostAllocationSpec::ProRataResidualToNamed {
                rounding,
                recipient_lot,
            } => {
                writer.u8(2).u16(rounding.id()).str(recipient_lot);
            }
            LandedCostAllocationSpec::EqualSplitResidualFirst => {
                writer.u8(3);
            }
            LandedCostAllocationSpec::ByUnitsThenValue => {
                writer.u8(4);
            }
        }
    }
    Ok(writer.finish()?)
}

fn encode_evaluation_inputs(
    rule: &LandedCostRule,
    container: &LandedCostContainer,
    inputs: &LandedCostInputs,
) -> Result<Vec<u8>, LandedCostError> {
    let mut writer = Writer::new();
    writer
        .fixed(&rule.rule_version_oid)
        .str(&container.container_id)
        .i32(container.effective_date.0)
        .u32(
            u32::try_from(container.lots.len()).map_err(|_| LandedCostError::Overflow {
                at: "container.lots.len".into(),
            })?,
        );
    for lot in &container.lots {
        writer
            .str(&lot.lot_code)
            .str(lot.inventory_account.as_deref().unwrap_or(""))
            .u128(lot.quantity)
            .u128(lot.weight)
            .u32(lot.fob_value.unit.0)
            .i128(lot.fob_value.mantissa);
    }
    writer.u32(u32::try_from(rule.spec.components.len()).map_err(|_| {
        LandedCostError::Overflow {
            at: "inputs.components.len".into(),
        }
    })?);
    for component in &rule.spec.components {
        let input = inputs.components.get(&component.name).ok_or_else(|| {
            LandedCostError::MissingInput {
                component: component.name.clone(),
                kind: component.kind,
            }
        })?;
        writer.str(&component.name).fixed(&input.source_document.0);
        match input.value {
            LandedCostValueInput::Amount(amount) => {
                writer.u8(1).u32(amount.unit.0).i128(amount.mantissa);
            }
            LandedCostValueInput::Rate {
                num,
                den,
                basis_amount,
            } => {
                writer
                    .u8(2)
                    .u128(num)
                    .u128(den)
                    .u32(basis_amount.unit.0)
                    .i128(basis_amount.mantissa);
            }
        }
    }
    Ok(writer.finish()?)
}

/// Compute `round(basis_magnitude * num / den)` using exact 256-bit unsigned
/// arithmetic under a registered [`RoundingLaw`].
pub(crate) fn compute_exact_rate_amount(
    basis_magnitude: u128,
    num: u128,
    den: u128,
    rounding: RoundingLaw,
    unit: UnitId,
) -> Result<Amount, &'static str> {
    if den == 0 {
        return Err("rate division");
    }
    let product = U256::from_product(basis_magnitude, num);
    let (quotient, remainder) = product
        .checked_div_rem(U256::from_u128(den))
        .ok_or("rate division")?;
    let q = quotient.to_u128().ok_or("rate quotient")?;
    let r = remainder.to_u128().ok_or("rate remainder")?;
    let rounded = rounding
        .apply_magnitude(q, r, den, false)
        .ok_or("rate rounding")?;
    let mantissa = i128::try_from(rounded).map_err(|_| "rounded mantissa")?;
    Ok(Amount::new(unit, mantissa))
}

fn resolve_component_amount(
    unit: UnitId,
    component: &LandedCostComponentSpec,
    input: &LandedCostComponentInput,
) -> Result<Amount, LandedCostError> {
    if input.source_document == Oid([0u8; 32]) {
        return Err(LandedCostError::MissingEvidence {
            component: component.name.clone(),
        });
    }
    match (component.value_spec, input.value) {
        (LandedCostValueSpec::DeclaredAmount, LandedCostValueInput::Amount(amount)) => {
            if amount.unit != unit {
                return Err(LandedCostError::WrongUnit {
                    at: format!("component `{}`", component.name),
                    expected: unit,
                    found: amount.unit,
                });
            }
            if amount.mantissa <= 0 {
                return Err(LandedCostError::NonPositiveAmount {
                    at: format!("component `{}`", component.name),
                    amount,
                });
            }
            Ok(amount)
        }
        (LandedCostValueSpec::DeclaredAmount, LandedCostValueInput::Rate { .. }) => {
            Err(LandedCostError::InputKindMismatch {
                component: component.name.clone(),
                expected: "DeclaredAmount",
                found: "Rate",
            })
        }
        (LandedCostValueSpec::DeclaredRate { .. }, LandedCostValueInput::Amount(_)) => {
            Err(LandedCostError::InputKindMismatch {
                component: component.name.clone(),
                expected: "DeclaredRate",
                found: "Amount",
            })
        }
        (
            LandedCostValueSpec::DeclaredRate { rounding },
            LandedCostValueInput::Rate {
                num,
                den,
                basis_amount,
            },
        ) => {
            if den == 0 {
                return Err(LandedCostError::InvalidRate {
                    component: component.name.clone(),
                    detail: "rate denominator cannot be zero".into(),
                });
            }
            if num == 0 {
                return Err(LandedCostError::InvalidRate {
                    component: component.name.clone(),
                    detail: "rate numerator must be positive".into(),
                });
            }
            if basis_amount.unit != unit {
                return Err(LandedCostError::WrongUnit {
                    at: format!("component `{}` rate basis", component.name),
                    expected: unit,
                    found: basis_amount.unit,
                });
            }
            if basis_amount.mantissa <= 0 {
                return Err(LandedCostError::NonPositiveAmount {
                    at: format!("component `{}` rate basis", component.name),
                    amount: basis_amount,
                });
            }
            let result = compute_exact_rate_amount(
                basis_amount.mantissa.unsigned_abs(),
                num,
                den,
                rounding,
                unit,
            )
            .map_err(|stage| LandedCostError::Overflow {
                at: format!("component `{}` {stage}", component.name),
            })?;
            if result.mantissa <= 0 {
                return Err(LandedCostError::NonPositiveAmount {
                    at: format!("component `{}` rounded amount", component.name),
                    amount: result,
                });
            }
            Ok(result)
        }
    }
}

fn validate_container(
    rule: &LandedCostRule,
    container: &LandedCostContainer,
) -> Result<(), LandedCostError> {
    if container.container_id.trim().is_empty()
        || container.container_id.trim() != container.container_id
        || container.container_id.len() > MAX_TEXT
    {
        return Err(LandedCostError::InvalidContainer(
            "container_id must be nonblank without surrounding whitespace".into(),
        ));
    }
    if container.lots.is_empty() || container.lots.len() > MAX_LOTS {
        return Err(LandedCostError::InvalidContainer(format!(
            "container must contain 1..={MAX_LOTS} lots"
        )));
    }
    let mut seen_lots = BTreeSet::new();
    for lot in &container.lots {
        if lot.lot_code.trim().is_empty()
            || lot.lot_code.trim() != lot.lot_code
            || lot.lot_code.len() > MAX_TEXT
        {
            return Err(LandedCostError::InvalidContainer(
                "lot_code must be nonblank without surrounding whitespace".into(),
            ));
        }
        if !seen_lots.insert(lot.lot_code.as_str()) {
            return Err(LandedCostError::InvalidContainer(format!(
                "duplicate lot_code `{}` in container `{}`",
                lot.lot_code, container.container_id
            )));
        }
        if let Some(acct) = &lot.inventory_account {
            if acct.trim().is_empty() || acct.trim() != acct || acct.len() > MAX_TEXT {
                return Err(LandedCostError::InvalidContainer(format!(
                    "lot `{}` inventory_account override is blank or malformed",
                    lot.lot_code
                )));
            }
            if let Some(component) = rule
                .spec
                .components
                .iter()
                .find(|component| component.clearing_account == *acct)
            {
                return Err(LandedCostError::InvalidContainer(format!(
                    "lot `{}` inventory_account `{acct}` collides with component `{}` clearing_account",
                    lot.lot_code, component.name
                )));
            }
        }
        if lot.fob_value.unit != rule.spec.unit {
            return Err(LandedCostError::WrongUnit {
                at: format!("lot `{}` fob_value", lot.lot_code),
                expected: rule.spec.unit,
                found: lot.fob_value.unit,
            });
        }
        if lot.fob_value.mantissa < 0 {
            return Err(LandedCostError::InvalidContainer(format!(
                "lot `{}` fob_value cannot be negative ({})",
                lot.lot_code, lot.fob_value.mantissa
            )));
        }
    }
    Ok(())
}

fn lot_basis_weight(lot: &LandedCostLot, basis: LandedCostBasis) -> u128 {
    match basis {
        LandedCostBasis::Quantity => lot.quantity,
        LandedCostBasis::Weight => lot.weight,
        LandedCostBasis::Value => lot.fob_value.mantissa.unsigned_abs(),
    }
}

/// Evaluate a validated [`LandedCostRule`] against an inbound container and
/// caller-supplied component inputs.
///
/// Every declared component must be supplied with its retained source document
/// `Oid`, no undeclared inputs are permitted, every allocation goes through
/// `fa_money::allocation`, and exact debit/credit balance plus exact per-component
/// conservation are verified before returning.
pub fn evaluate_landed_cost(
    rule: &LandedCostRule,
    container: &LandedCostContainer,
    inputs: &LandedCostInputs,
) -> Result<LandedCostDerivation, LandedCostError> {
    validate_container(rule, container)?;
    let declared_names: BTreeSet<&str> = rule
        .spec
        .components
        .iter()
        .map(|component| component.name.as_str())
        .collect();
    for supplied_name in inputs.components.keys() {
        if !declared_names.contains(supplied_name.as_str()) {
            return Err(LandedCostError::UndeclaredInput {
                component: supplied_name.clone(),
            });
        }
    }
    for component in &rule.spec.components {
        if !inputs.components.contains_key(&component.name) {
            return Err(LandedCostError::MissingInput {
                component: component.name.clone(),
                kind: component.kind,
            });
        }
    }

    let catalog = AllocationCatalog::embedded().map_err(|error| LandedCostError::Allocation {
        component: rule.spec.name.clone(),
        detail: error.to_string(),
    })?;
    let input_bytes = encode_evaluation_inputs(rule, container, inputs)?;
    let inputs_digest = domain_digest(CANON_LANDED_COST_INPUTS_DOMAIN, &[&input_bytes]);

    let unit = rule.spec.unit;
    let mut component_allocations = Vec::with_capacity(rule.spec.components.len());
    let mut lot_totals: BTreeMap<String, Amount> = container
        .lots
        .iter()
        .map(|lot| (lot.lot_code.clone(), Amount::zero(unit)))
        .collect();
    let mut legs = Vec::new();
    let mut total_capitalized = Amount::zero(unit);
    let mut total_debits = Amount::zero(unit);
    let mut total_credits = Amount::zero(unit);

    for component in &rule.spec.components {
        let input = &inputs.components[&component.name];
        let source_amount = resolve_component_amount(unit, component, input)?;

        let (method, targets): (AllocationMethod, Vec<AllocationTarget>) =
            match &component.allocation {
                LandedCostAllocationSpec::LargestRemainder => {
                    let targets = container
                        .lots
                        .iter()
                        .enumerate()
                        .map(|(idx, lot)| {
                            Ok(AllocationTarget {
                                id: u128::try_from(idx).map_err(|_| LandedCostError::Overflow {
                                    at: format!("component `{}` lot id", component.name),
                                })?,
                                basis: lot_basis_weight(lot, component.basis),
                            })
                        })
                        .collect::<Result<Vec<_>, LandedCostError>>()?;
                    (AllocationMethod::LargestRemainder, targets)
                }
                LandedCostAllocationSpec::ProRataResidualToNamed {
                    rounding,
                    recipient_lot,
                } => {
                    let recipient_idx = container
                        .lots
                        .iter()
                        .position(|lot| lot.lot_code == *recipient_lot)
                        .ok_or_else(|| LandedCostError::UnknownRecipientLot {
                            component: component.name.clone(),
                            recipient_lot: recipient_lot.clone(),
                        })?;
                    let recipient =
                        u128::try_from(recipient_idx).map_err(|_| LandedCostError::Overflow {
                            at: format!("component `{}` recipient id", component.name),
                        })?;
                    let targets = container
                        .lots
                        .iter()
                        .enumerate()
                        .map(|(idx, lot)| {
                            Ok(AllocationTarget {
                                id: u128::try_from(idx).map_err(|_| LandedCostError::Overflow {
                                    at: format!("component `{}` lot id", component.name),
                                })?,
                                basis: lot_basis_weight(lot, component.basis),
                            })
                        })
                        .collect::<Result<Vec<_>, LandedCostError>>()?;
                    (
                        AllocationMethod::ProRataResidualToNamed {
                            rounding: *rounding,
                            recipient,
                        },
                        targets,
                    )
                }
                LandedCostAllocationSpec::EqualSplitResidualFirst => {
                    let targets = container
                        .lots
                        .iter()
                        .enumerate()
                        .map(|(idx, _)| {
                            Ok(AllocationTarget {
                                id: u128::try_from(idx).map_err(|_| LandedCostError::Overflow {
                                    at: format!("component `{}` lot id", component.name),
                                })?,
                                basis: 1,
                            })
                        })
                        .collect::<Result<Vec<_>, LandedCostError>>()?;
                    (AllocationMethod::EqualSplitResidualFirst, targets)
                }
                LandedCostAllocationSpec::ByUnitsThenValue => {
                    let values = container
                        .lots
                        .iter()
                        .map(|lot| lot.fob_value.mantissa.unsigned_abs())
                        .collect();
                    let targets = container
                        .lots
                        .iter()
                        .enumerate()
                        .map(|(idx, lot)| {
                            Ok(AllocationTarget {
                                id: u128::try_from(idx).map_err(|_| LandedCostError::Overflow {
                                    at: format!("component `{}` lot id", component.name),
                                })?,
                                basis: lot.quantity,
                            })
                        })
                        .collect::<Result<Vec<_>, LandedCostError>>()?;
                    (AllocationMethod::ByUnitsThenValue { values }, targets)
                }
            };

        let request = AllocationRequest {
            total: source_amount,
            method,
            targets,
        };
        let outcome = request
            .execute_with(&catalog)
            .map_err(|error: AllocationError| LandedCostError::Allocation {
                component: component.name.clone(),
                detail: error.to_string(),
            })?;

        let mut lot_shares = Vec::with_capacity(container.lots.len());
        let mut component_sum = Amount::zero(unit);
        for (lot, &share) in container.lots.iter().zip(outcome.shares()) {
            if share.mantissa < 0 {
                return Err(LandedCostError::NegativeAllocatedShare {
                    component: component.name.clone(),
                    lot_code: lot.lot_code.clone(),
                    amount: share,
                });
            }
            component_sum =
                component_sum
                    .checked_add(share)
                    .map_err(|_| LandedCostError::Overflow {
                        at: format!("component `{}` lot share sum", component.name),
                    })?;
            let account = lot
                .inventory_account
                .clone()
                .unwrap_or_else(|| rule.spec.inventory_account.clone());
            lot_shares.push(LandedCostLotShare {
                lot_code: lot.lot_code.clone(),
                account: account.clone(),
                amount: share,
            });
            let slot = lot_totals.get_mut(&lot.lot_code).ok_or_else(|| {
                LandedCostError::InvalidContainer("missing lot total slot".into())
            })?;
            *slot = slot
                .checked_add(share)
                .map_err(|_| LandedCostError::Overflow {
                    at: format!("lot `{}` total", lot.lot_code),
                })?;
            if share.mantissa > 0 {
                total_debits =
                    total_debits
                        .checked_add(share)
                        .map_err(|_| LandedCostError::Overflow {
                            at: format!("entry debit total on lot `{}`", lot.lot_code),
                        })?;
                legs.push(DerivedLeg {
                    side: Side::Debit,
                    account,
                    amount: share,
                    dims: vec![(rule.spec.lot_dimension.clone(), lot.lot_code.clone())],
                });
            }
        }
        if component_sum != source_amount {
            return Err(LandedCostError::BalanceMismatch {
                at: format!("component `{}`", component.name),
                expected: source_amount,
                observed: component_sum,
            });
        }

        total_credits =
            total_credits
                .checked_add(source_amount)
                .map_err(|_| LandedCostError::Overflow {
                    at: format!("entry credit total on `{}`", component.name),
                })?;
        legs.push(DerivedLeg {
            side: Side::Credit,
            account: component.clearing_account.clone(),
            amount: source_amount,
            dims: Vec::new(),
        });
        total_capitalized = total_capitalized.checked_add(source_amount).map_err(|_| {
            LandedCostError::Overflow {
                at: format!("total capitalized through `{}`", component.name),
            }
        })?;

        component_allocations.push(LandedCostComponentAllocation {
            component_name: component.name.clone(),
            kind: component.kind,
            source_document: input.source_document,
            clearing_account: component.clearing_account.clone(),
            source_amount,
            basis: component.basis,
            allocation_law: component.allocation.law(),
            pro_rata_transcript: outcome.pro_rata().cloned(),
            lot_shares,
        });
    }

    if total_debits != total_credits || total_debits != total_capitalized {
        return Err(LandedCostError::BalanceMismatch {
            at: format!("container `{}`", container.container_id),
            expected: total_credits,
            observed: total_debits,
        });
    }

    Ok(LandedCostDerivation {
        rule_version_oid: rule.rule_version_oid,
        inputs_digest,
        container_id: container.container_id.clone(),
        effective_date: container.effective_date,
        unit,
        components: component_allocations,
        lot_totals,
        total_capitalized,
        legs,
    })
}

/// Replay one synthetic or historical container across an ordered list of rule
/// versions using the same declared inputs, checking exact conservation and
/// recording per-lot deltas against the first (baseline) version.
pub fn backtest_container(
    rules: &[&LandedCostRule],
    container: &LandedCostContainer,
    inputs: &LandedCostInputs,
) -> Result<LandedCostBacktestReport, LandedCostError> {
    let pairs: Vec<(&LandedCostRule, &LandedCostInputs)> =
        rules.iter().map(|rule| (*rule, inputs)).collect();
    backtest_container_with_inputs(&pairs, container)
}

/// Replay one synthetic or historical container across an ordered list of
/// `(rule_version, declared_inputs)` pairs — supporting backtests across rule
/// upgrades that add or change declared components — checking exact per-lot
/// delta conservation (`sum(delta_vs_baseline) == total_capitalized - baseline_total`)
/// on every run.
pub fn backtest_container_with_inputs(
    runs_spec: &[(&LandedCostRule, &LandedCostInputs)],
    container: &LandedCostContainer,
) -> Result<LandedCostBacktestReport, LandedCostError> {
    let Some((first_rule, _)) = runs_spec.first() else {
        return Err(LandedCostError::InvalidRule(
            "backtest requires at least one landed-cost rule version".into(),
        ));
    };
    let unit = first_rule.spec.unit;
    for (rule, _) in runs_spec {
        if rule.spec.unit != unit {
            return Err(LandedCostError::WrongUnit {
                at: format!("backtest rule `{}@v{}`", rule.spec.name, rule.spec.version),
                expected: unit,
                found: rule.spec.unit,
            });
        }
    }

    let mut runs = Vec::with_capacity(runs_spec.len());
    let mut baseline_totals: Option<(Amount, BTreeMap<String, Amount>)> = None;

    for (rule, inputs) in runs_spec {
        let derivation = evaluate_landed_cost(rule, container, inputs)?;
        let mut delta_vs_baseline = BTreeMap::new();
        match &baseline_totals {
            None => {
                for lot_code in derivation.lot_totals.keys() {
                    delta_vs_baseline.insert(lot_code.clone(), Amount::zero(unit));
                }
                baseline_totals =
                    Some((derivation.total_capitalized, derivation.lot_totals.clone()));
            }
            Some((baseline_total, base)) => {
                let mut delta_sum = Amount::zero(unit);
                for (lot_code, &amount) in &derivation.lot_totals {
                    let base_amount = base.get(lot_code).copied().unwrap_or(Amount::zero(unit));
                    let delta =
                        amount
                            .checked_sub(base_amount)
                            .map_err(|_| LandedCostError::Overflow {
                                at: format!("backtest delta on lot `{lot_code}`"),
                            })?;
                    delta_sum =
                        delta_sum
                            .checked_add(delta)
                            .map_err(|_| LandedCostError::Overflow {
                                at: format!("backtest delta sum on lot `{lot_code}`"),
                            })?;
                    delta_vs_baseline.insert(lot_code.clone(), delta);
                }
                let expected_delta_sum = derivation
                    .total_capitalized
                    .checked_sub(*baseline_total)
                    .map_err(|_| LandedCostError::Overflow {
                        at: format!(
                            "backtest total capitalized delta for `{}@v{}`",
                            rule.spec.name, rule.spec.version
                        ),
                    })?;
                if delta_sum != expected_delta_sum {
                    return Err(LandedCostError::BalanceMismatch {
                        at: format!(
                            "backtest delta conservation for `{}@v{}`",
                            rule.spec.name, rule.spec.version
                        ),
                        expected: expected_delta_sum,
                        observed: delta_sum,
                    });
                }
            }
        }
        runs.push(LandedCostVersionBacktest {
            rule_name: rule.spec.name.clone(),
            rule_version: rule.spec.version,
            rule_version_oid: rule.rule_version_oid,
            derivation,
            delta_vs_baseline,
        });
    }

    Ok(LandedCostBacktestReport {
        container_id: container.container_id.clone(),
        effective_date: container.effective_date,
        unit,
        runs,
    })
}

#[cfg(test)]
fn synthetic_container(unit: UnitId) -> LandedCostContainer {
    LandedCostContainer {
        container_id: "CONT-2026-SYNTH-01".into(),
        effective_date: DateDay::parse("2026-04-15").unwrap(),
        lots: vec![
            LandedCostLot {
                lot_code: "LOT-A".into(),
                inventory_account: None,
                quantity: 100,
                weight: 1_250,
                fob_value: Amount::new(unit, 100_000), // $1,000.00
            },
            LandedCostLot {
                lot_code: "LOT-B".into(),
                inventory_account: None,
                quantity: 100,
                weight: 2_500,
                fob_value: Amount::new(unit, 200_000), // $2,000.00
            },
            LandedCostLot {
                lot_code: "LOT-C".into(),
                inventory_account: None,
                quantity: 100,
                weight: 1_250,
                fob_value: Amount::new(unit, 300_000), // $3,000.00
            },
        ],
    }
}

#[cfg(test)]
fn full_seven_component_rule(
    version: u32,
    unit: UnitId,
    ocean_alloc: LandedCostAllocationSpec,
    brokerage_alloc: LandedCostAllocationSpec,
) -> LandedCostRule {
    LandedCostRule::compile(LandedCostRuleSpec {
        name: "importer-landed-cost".into(),
        version,
        unit,
        inventory_account: "1300".into(),
        lot_dimension: "lot".into(),
        components: vec![
            LandedCostComponentSpec {
                name: "ocean_freight".into(),
                kind: LandedCostComponentKind::OceanFreight,
                clearing_account: "2110".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: ocean_alloc,
            },
            LandedCostComponentSpec {
                name: "insurance".into(),
                kind: LandedCostComponentKind::Insurance,
                clearing_account: "2120".into(),
                value_spec: LandedCostValueSpec::DeclaredRate {
                    rounding: RoundingLaw::HalfEven,
                },
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "duty".into(),
                kind: LandedCostComponentKind::Duty,
                clearing_account: "2130".into(),
                value_spec: LandedCostValueSpec::DeclaredRate {
                    rounding: RoundingLaw::HalfUp,
                },
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "customs_fees".into(),
                kind: LandedCostComponentKind::CustomsFees,
                clearing_account: "2140".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Value,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "brokerage".into(),
                kind: LandedCostComponentKind::Brokerage,
                clearing_account: "2150".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: brokerage_alloc,
            },
            LandedCostComponentSpec {
                name: "drayage".into(),
                kind: LandedCostComponentKind::Drayage,
                clearing_account: "2160".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Weight,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "warehousing".into(),
                kind: LandedCostComponentKind::Warehousing,
                clearing_account: "2170".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation: LandedCostAllocationSpec::ByUnitsThenValue,
            },
        ],
    })
    .expect("compile seven-component landed-cost rule")
}

#[cfg(test)]
fn full_seven_component_inputs(unit: UnitId) -> LandedCostInputs {
    let mut inputs = LandedCostInputs::new();
    // All seven landed-cost components with distinct retained evidence OIDs
    // and non-divisible amounts to exercise exact rounding and residuals.
    inputs.insert_amount("ocean_freight", Oid([0x11; 32]), Amount::new(unit, 100_001));
    // Marine insurance: 0.75% (75 / 10_000) on $6,000.00 FOB = $45.00 exactly.
    inputs.insert_rate(
        "insurance",
        Oid([0x22; 32]),
        75,
        10_000,
        Amount::new(unit, 600_000),
    );
    // Customs duty: 437 / 10_000 on $6,000.03 to force exact HalfUp rounding:
    // 600_003 * 437 = 262_201_311 -> / 10_000 = 26_220 rem 1_311 -> 26_220 ($262.20).
    inputs.insert_rate(
        "duty",
        Oid([0x33; 32]),
        437,
        10_000,
        Amount::new(unit, 600_003),
    );
    inputs.insert_amount("customs_fees", Oid([0x44; 32]), Amount::new(unit, 12_503));
    inputs.insert_amount("brokerage", Oid([0x55; 32]), Amount::new(unit, 10_001));
    inputs.insert_amount("drayage", Oid([0x66; 32]), Amount::new(unit, 35_007));
    inputs.insert_amount("warehousing", Oid([0x77; 32]), Amount::new(unit, 20_002));
    inputs
}

#[cfg(test)]
#[test]
fn capitalized_components_sum_exactly_to_the_source_documents() {
    let usd = UnitId(1);
    let container = synthetic_container(usd);
    let rule = full_seven_component_rule(
        1,
        usd,
        LandedCostAllocationSpec::LargestRemainder,
        LandedCostAllocationSpec::LargestRemainder,
    );
    // Canonical bytes round-trip cleanly and reproduce the exact rule_version_oid.
    let decoded = LandedCostRule::decode(rule.canonical_bytes()).expect("decode canonical rule");
    assert_eq!(decoded, rule);

    let inputs = full_seven_component_inputs(usd);
    let derivation = evaluate_landed_cost(&rule, &container, &inputs).expect("evaluate");

    assert_eq!(derivation.components.len(), 7);
    let mut expected_grand_total = Amount::zero(usd);
    for comp in &derivation.components {
        let share_sum = Amount::sum(usd, comp.lot_shares.iter().map(|s| s.amount)).unwrap();
        assert_eq!(
            share_sum, comp.source_amount,
            "component {} shares must sum exactly to source document amount",
            comp.component_name
        );
        expected_grand_total = expected_grand_total
            .checked_add(comp.source_amount)
            .unwrap();
    }
    assert_eq!(derivation.total_capitalized, expected_grand_total);
    let lot_sum = Amount::sum(usd, derivation.lot_totals.values().copied()).unwrap();
    assert_eq!(lot_sum, expected_grand_total);

    // Every derived entry balances debits == credits == total_capitalized.
    let debits = Amount::sum(
        usd,
        derivation
            .legs
            .iter()
            .filter(|l| l.side == Side::Debit)
            .map(|l| l.amount),
    )
    .unwrap();
    let credits = Amount::sum(
        usd,
        derivation
            .legs
            .iter()
            .filter(|l| l.side == Side::Credit)
            .map(|l| l.amount),
    )
    .unwrap();
    assert_eq!(debits, credits);
    assert_eq!(debits, expected_grand_total);

    // Verify exact rate-derived components match wide exact arithmetic:
    // insurance = 600_000 * 75 / 10_000 = 4_500 ($45.00)
    // duty = round_half_up(600_003 * 437 / 10_000) = 26_220 ($262.20)
    assert_eq!(
        derivation.components[1].source_amount,
        Amount::new(usd, 4_500)
    );
    assert_eq!(
        derivation.components[2].source_amount,
        Amount::new(usd, 26_220)
    );
    assert_eq!(derivation.components[1].source_document, Oid([0x22; 32]));
    assert_eq!(derivation.components[2].source_document, Oid([0x33; 32]));
}

#[cfg(test)]
#[test]
fn allocation_residual_follows_the_declared_law() {
    let usd = UnitId(1);
    let container = synthetic_container(usd);
    // 3 equal-quantity lots (100, 100, 100) with distinct FOB values ($1,000, $2,000, $3,000)
    // splitting $1.00 (100 cents) and $0.02 (2 cents):
    // - LargestRemainder (equal weights): [34, 33, 33] for 100; [1, 1, 0] for 2 (lowest index ties)
    // - ProRataResidualToNamed(HalfEven, LOT-C): rounded [33, 33, 33], residual +1 -> [33, 33, 34]
    // - EqualSplitResidualFirst: [34, 33, 33] for 100; [2, 0, 0] for 2 (entire residual to first)
    // - ByUnitsThenValue: equal quantity remainders break by highest FOB value -> [33, 33, 34] for 100, [0, 1, 1] for 2!
    let make_rule = |allocation: LandedCostAllocationSpec| {
        LandedCostRule::compile(LandedCostRuleSpec {
            name: "residual-law-check".into(),
            version: 1,
            unit: usd,
            inventory_account: "1300".into(),
            lot_dimension: "lot".into(),
            components: vec![LandedCostComponentSpec {
                name: "brokerage".into(),
                kind: LandedCostComponentKind::Brokerage,
                clearing_account: "2150".into(),
                value_spec: LandedCostValueSpec::DeclaredAmount,
                basis: LandedCostBasis::Quantity,
                allocation,
            }],
        })
        .unwrap()
    };

    let mut two_cents = LandedCostInputs::new();
    two_cents.insert_amount("brokerage", Oid([0xAA; 32]), Amount::new(usd, 2));
    let mut one_dollar = LandedCostInputs::new();
    one_dollar.insert_amount("brokerage", Oid([0xBB; 32]), Amount::new(usd, 100));

    let shares_of = |rule: &LandedCostRule, inputs: &LandedCostInputs| -> Vec<i128> {
        let d = evaluate_landed_cost(rule, &container, inputs).unwrap();
        d.components[0]
            .lot_shares
            .iter()
            .map(|s| s.amount.mantissa)
            .collect()
    };

    let lr = make_rule(LandedCostAllocationSpec::LargestRemainder);
    assert_eq!(shares_of(&lr, &two_cents), vec![1, 1, 0]);
    assert_eq!(shares_of(&lr, &one_dollar), vec![34, 33, 33]);

    let named = make_rule(LandedCostAllocationSpec::ProRataResidualToNamed {
        rounding: RoundingLaw::HalfEven,
        recipient_lot: "LOT-C".into(),
    });
    let named_deriv = evaluate_landed_cost(&named, &container, &one_dollar).unwrap();
    assert_eq!(
        named_deriv.components[0]
            .lot_shares
            .iter()
            .map(|s| s.amount.mantissa)
            .collect::<Vec<_>>(),
        vec![33, 33, 34]
    );
    let transcript = named_deriv.components[0]
        .pro_rata_transcript
        .as_ref()
        .expect("pro-rata transcript retained");
    assert_eq!(transcript.residual, Amount::new(usd, 1));
    assert_eq!(transcript.residual_target, 2);

    let eq_first = make_rule(LandedCostAllocationSpec::EqualSplitResidualFirst);
    assert_eq!(shares_of(&eq_first, &two_cents), vec![2, 0, 0]);
    assert_eq!(shares_of(&eq_first, &one_dollar), vec![34, 33, 33]);

    let units_then_val = make_rule(LandedCostAllocationSpec::ByUnitsThenValue);
    assert_eq!(shares_of(&units_then_val, &two_cents), vec![0, 1, 1]);
    assert_eq!(shares_of(&units_then_val, &one_dollar), vec![33, 33, 34]);

    // Coarse Ceiling on 1 cent split 3 ways yields a negative share (-1) on
    // the residual recipient; Canon must refuse rather than post a negative leg.
    let coarse = make_rule(LandedCostAllocationSpec::ProRataResidualToNamed {
        rounding: RoundingLaw::Ceiling,
        recipient_lot: "LOT-A".into(),
    });
    let mut one_cent = LandedCostInputs::new();
    one_cent.insert_amount("brokerage", Oid([0xCC; 32]), Amount::new(usd, 1));
    assert!(matches!(
        evaluate_landed_cost(&coarse, &container, &one_cent),
        Err(LandedCostError::NegativeAllocatedShare { .. })
    ));
}

#[cfg(test)]
#[test]
fn missing_rate_or_amount_refuses_with_no_default() {
    let usd = UnitId(1);
    let eur = UnitId(2);
    let container = synthetic_container(usd);
    let rule = full_seven_component_rule(
        1,
        usd,
        LandedCostAllocationSpec::LargestRemainder,
        LandedCostAllocationSpec::LargestRemainder,
    );

    // 1. Missing declared amount component refuses with MissingInput (zero defaults).
    let mut missing_amount = full_seven_component_inputs(usd);
    missing_amount.components.remove("ocean_freight");
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &missing_amount),
        Err(LandedCostError::MissingInput {
            ref component,
            kind: LandedCostComponentKind::OceanFreight,
        }) if component == "ocean_freight"
    ));

    // 2. Missing declared rate component refuses with MissingInput (no rate table).
    let mut missing_rate = full_seven_component_inputs(usd);
    missing_rate.components.remove("duty");
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &missing_rate),
        Err(LandedCostError::MissingInput {
            ref component,
            kind: LandedCostComponentKind::Duty,
        }) if component == "duty"
    ));

    // 3. Zero-OID evidence is refused.
    let mut zero_evidence = full_seven_component_inputs(usd);
    zero_evidence.insert_amount("brokerage", Oid([0u8; 32]), Amount::new(usd, 5_000));
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &zero_evidence),
        Err(LandedCostError::MissingEvidence { ref component }) if component == "brokerage"
    ));

    // 4. Supplying an Amount where rule expects a DeclaredRate refuses.
    let mut kind_mismatch = full_seven_component_inputs(usd);
    kind_mismatch.insert_amount("duty", Oid([0x33; 32]), Amount::new(usd, 26_220));
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &kind_mismatch),
        Err(LandedCostError::InputKindMismatch { ref component, .. }) if component == "duty"
    ));

    // 5. Zero rate denominator or zero numerator refuses.
    let mut zero_den = full_seven_component_inputs(usd);
    zero_den.insert_rate("duty", Oid([0x33; 32]), 437, 0, Amount::new(usd, 600_000));
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &zero_den),
        Err(LandedCostError::InvalidRate { ref component, .. }) if component == "duty"
    ));
    let mut zero_num = full_seven_component_inputs(usd);
    zero_num.insert_rate(
        "duty",
        Oid([0x33; 32]),
        0,
        10_000,
        Amount::new(usd, 600_000),
    );
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &zero_num),
        Err(LandedCostError::InvalidRate { ref component, .. }) if component == "duty"
    ));

    // 6. Wrong currency unit or undeclared extra component refuses.
    let mut wrong_unit = full_seven_component_inputs(usd);
    wrong_unit.insert_amount("drayage", Oid([0x66; 32]), Amount::new(eur, 35_007));
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &wrong_unit),
        Err(LandedCostError::WrongUnit { .. })
    ));
    let mut extra_input = full_seven_component_inputs(usd);
    extra_input.insert_amount("demurrage", Oid([0x88; 32]), Amount::new(usd, 1_000));
    assert!(matches!(
        evaluate_landed_cost(&rule, &container, &extra_input),
        Err(LandedCostError::UndeclaredInput { ref component }) if component == "demurrage"
    ));
}

#[cfg(test)]
#[test]
fn backtest_reproduces_a_synthetic_container_across_rule_versions() {
    let usd = UnitId(1);
    let container = synthetic_container(usd);
    let inputs = full_seven_component_inputs(usd);

    // v1: LargestRemainder on ocean freight (weight) and brokerage (quantity).
    let v1 = full_seven_component_rule(
        1,
        usd,
        LandedCostAllocationSpec::LargestRemainder,
        LandedCostAllocationSpec::LargestRemainder,
    );
    // v2: ProRataResidualToNamed(HalfEven, LOT-C) on ocean freight and EqualSplitResidualFirst on brokerage.
    let v2 = full_seven_component_rule(
        2,
        usd,
        LandedCostAllocationSpec::ProRataResidualToNamed {
            rounding: RoundingLaw::HalfEven,
            recipient_lot: "LOT-C".into(),
        },
        LandedCostAllocationSpec::EqualSplitResidualFirst,
    );
    // v3: ByUnitsThenValue on brokerage (breaks equal-quantity remainder toward highest FOB lot LOT-C).
    let v3 = full_seven_component_rule(
        3,
        usd,
        LandedCostAllocationSpec::LargestRemainder,
        LandedCostAllocationSpec::ByUnitsThenValue,
    );

    // Distinct rule versions have distinct content addresses.
    assert_ne!(v1.rule_version_oid(), v2.rule_version_oid());
    assert_ne!(v1.rule_version_oid(), v3.rule_version_oid());
    assert_ne!(v2.rule_version_oid(), v3.rule_version_oid());

    let report_a = backtest_container(&[&v1, &v2, &v3], &container, &inputs).expect("backtest");
    let report_b = backtest_container(&[&v1, &v2, &v3], &container, &inputs).expect("replay");
    assert_eq!(report_a, report_b, "backtest must replay bit-for-bit");
    assert_eq!(report_a.runs.len(), 3);

    // Every version conserves the exact same grand total capitalized across the container.
    let baseline_total = report_a.runs[0].derivation.total_capitalized;
    for run in &report_a.runs {
        assert_eq!(run.derivation.total_capitalized, baseline_total);
        let delta_sum = Amount::sum(usd, run.delta_vs_baseline.values().copied()).unwrap();
        assert_eq!(
            delta_sum,
            Amount::zero(usd),
            "per-lot deltas across rule versions must sum to zero"
        );
    }

    // Exact per-lot shifts across rule versions:
    // - ocean_freight ($1,000.01 over weights [1250, 2500, 1250]):
    //   v1 LargestRemainder -> [25000, 50001, 25000] (LOT-B has 2/4 remainder)
    //   v2 ProRataResidualToNamed(HalfEven, LOT-C) -> [25000, 50000, 25001]
    //   delta = [0, -1, +1].
    // - brokerage ($100.01 over quantities [100, 100, 100]):
    //   v1 LargestRemainder -> [3334, 3334, 3333]
    //   v2 EqualSplitResidualFirst -> [3335, 3333, 3333] -> delta = [+1, -1, 0]
    //   v3 ByUnitsThenValue -> [3333, 3334, 3334] -> delta = [-1, 0, +1].
    // Combined v2 - v1 = [+1, -2, +1]; combined v3 - v1 = [-1, 0, +1].
    assert_eq!(
        report_a.runs[1].delta_vs_baseline["LOT-A"],
        Amount::new(usd, 1)
    );
    assert_eq!(
        report_a.runs[1].delta_vs_baseline["LOT-B"],
        Amount::new(usd, -2)
    );
    assert_eq!(
        report_a.runs[1].delta_vs_baseline["LOT-C"],
        Amount::new(usd, 1)
    );
    assert_eq!(
        report_a.runs[2].delta_vs_baseline["LOT-A"],
        Amount::new(usd, -1)
    );
    assert_eq!(
        report_a.runs[2].delta_vs_baseline["LOT-B"],
        Amount::new(usd, 0)
    );
    assert_eq!(
        report_a.runs[2].delta_vs_baseline["LOT-C"],
        Amount::new(usd, 1)
    );
}

#[test]
fn landed_cost_rule_decode_and_edge_refusals() {
    let usd = UnitId(1);
    let rule = full_seven_component_rule(
        1,
        usd,
        LandedCostAllocationSpec::LargestRemainder,
        LandedCostAllocationSpec::LargestRemainder,
    );
    let canonical = rule.canonical_bytes().to_vec();

    // 1. Truncated payload refuses.
    assert!(LandedCostRule::decode(&canonical[..canonical.len() - 1]).is_err());
    // 2. Trailing garbage byte refuses.
    let mut with_trailing = canonical.clone();
    with_trailing.push(0x00);
    assert!(LandedCostRule::decode(&with_trailing).is_err());
    // 3. Corrupted domain/magic refuses.
    let mut bad_magic = canonical.clone();
    bad_magic[0] ^= 0xFF;
    assert!(LandedCostRule::decode(&bad_magic).is_err());

    // 4. Zero basis total (all lots weight == 0) refuses cleanly.
    let mut zero_weight = synthetic_container(usd);
    for lot in &mut zero_weight.lots {
        lot.weight = 0;
    }
    let inputs = full_seven_component_inputs(usd);
    assert!(matches!(
        evaluate_landed_cost(&rule, &zero_weight, &inputs),
        Err(LandedCostError::Allocation { .. })
    ));

    // 5. ProRataResidualToNamed pointing to a lot absent from the container refuses.
    let bad_recipient = full_seven_component_rule(
        2,
        usd,
        LandedCostAllocationSpec::ProRataResidualToNamed {
            rounding: RoundingLaw::HalfEven,
            recipient_lot: "LOT-NONEXISTENT".into(),
        },
        LandedCostAllocationSpec::LargestRemainder,
    );
    let container = synthetic_container(usd);
    assert!(matches!(
        evaluate_landed_cost(&bad_recipient, &container, &inputs),
        Err(LandedCostError::UnknownRecipientLot { .. })
    ));

    // 6. backtest_container_with_inputs supports additive rule upgrades where
    //    total_capitalized changes and delta sums equal total_capitalized - baseline_total.
    let v1_single = LandedCostRule::compile(LandedCostRuleSpec {
        name: "evolving_rule".into(),
        version: 1,
        unit: usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![LandedCostComponentSpec {
            name: "ocean_freight".into(),
            kind: LandedCostComponentKind::OceanFreight,
            clearing_account: "2110".into(),
            basis: LandedCostBasis::Weight,
            value_spec: LandedCostValueSpec::DeclaredAmount,
            allocation: LandedCostAllocationSpec::LargestRemainder,
        }],
    })
    .unwrap();
    let mut v1_inputs = LandedCostInputs::new();
    v1_inputs.insert_amount("ocean_freight", Oid([0x11; 32]), Amount::new(usd, 100_000));

    let v2_two = LandedCostRule::compile(LandedCostRuleSpec {
        name: "evolving_rule".into(),
        version: 2,
        unit: usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![
            LandedCostComponentSpec {
                name: "ocean_freight".into(),
                kind: LandedCostComponentKind::OceanFreight,
                clearing_account: "2110".into(),
                basis: LandedCostBasis::Weight,
                value_spec: LandedCostValueSpec::DeclaredAmount,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
            LandedCostComponentSpec {
                name: "insurance".into(),
                kind: LandedCostComponentKind::Insurance,
                clearing_account: "2120".into(),
                basis: LandedCostBasis::Value,
                value_spec: LandedCostValueSpec::DeclaredAmount,
                allocation: LandedCostAllocationSpec::LargestRemainder,
            },
        ],
    })
    .unwrap();
    let mut v2_inputs = v1_inputs.clone();
    v2_inputs.insert_amount("insurance", Oid([0x22; 32]), Amount::new(usd, 30_000));

    let report = backtest_container_with_inputs(
        &[(&v1_single, &v1_inputs), (&v2_two, &v2_inputs)],
        &container,
    )
    .expect("additive backtest");
    assert_eq!(report.runs.len(), 2);
    let delta_sum = Amount::sum(usd, report.runs[1].delta_vs_baseline.values().copied()).unwrap();
    assert_eq!(delta_sum, Amount::new(usd, 30_000));
}

#[test]
fn lot_inventory_account_override_colliding_with_clearing_account_refuses() {
    let usd = UnitId(1);
    let rule = LandedCostRule::compile(LandedCostRuleSpec {
        name: "lc_override_collision".into(),
        version: 1,
        unit: usd,
        inventory_account: "1400".into(),
        lot_dimension: "lot".into(),
        components: vec![LandedCostComponentSpec {
            name: "ocean_freight".into(),
            kind: LandedCostComponentKind::OceanFreight,
            clearing_account: "2110".into(),
            basis: LandedCostBasis::Weight,
            value_spec: LandedCostValueSpec::DeclaredAmount,
            allocation: LandedCostAllocationSpec::LargestRemainder,
        }],
    })
    .unwrap();
    let container = LandedCostContainer {
        container_id: "CONT-COLLIDE".into(),
        effective_date: DateDay::parse("2026-03-10").unwrap(),
        lots: vec![LandedCostLot {
            lot_code: "LOT-A".into(),
            inventory_account: Some("2110".into()),
            quantity: 100,
            weight: 100,
            fob_value: Amount::new(usd, 100_000),
        }],
    };
    let mut inputs = LandedCostInputs::new();
    inputs.insert_amount("ocean_freight", Oid([0x11; 32]), Amount::new(usd, 10_000));
    let err = evaluate_landed_cost(&rule, &container, &inputs).unwrap_err();
    assert!(
        matches!(err, LandedCostError::InvalidContainer(ref msg) if msg.contains("collides with component `ocean_freight` clearing_account")),
        "unexpected error: {err:?}"
    );

    // Default inventory_account colliding with a component clearing_account is refused at compile time.
    let err = LandedCostRule::compile(LandedCostRuleSpec {
        name: "lc_default_collision".into(),
        version: 1,
        unit: usd,
        inventory_account: "2110".into(),
        lot_dimension: "lot".into(),
        components: vec![LandedCostComponentSpec {
            name: "ocean_freight".into(),
            kind: LandedCostComponentKind::OceanFreight,
            clearing_account: "2110".into(),
            basis: LandedCostBasis::Weight,
            value_spec: LandedCostValueSpec::DeclaredAmount,
            allocation: LandedCostAllocationSpec::LargestRemainder,
        }],
    })
    .unwrap_err();
    assert!(
        matches!(err, LandedCostError::InvalidRule(ref msg) if msg.contains("must differ from inventory_account")),
        "unexpected error: {err:?}"
    );
}
