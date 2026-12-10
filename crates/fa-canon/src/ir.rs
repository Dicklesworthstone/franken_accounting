//! The typed IR a rule compiles to, its canonical bytes and its content
//! address. Lets are numbered slots, so renaming one, or reformatting the
//! source, leaves the address unchanged; every unit is spelled with its code,
//! version and scale, so the address does not depend on one book's unit ids.
//!
//! [`CompiledRule::seal`] is the one way to make a rule: it validates the
//! IR's structure, re-runs the balance proof over the IR and derives the
//! dependency set from it. [`CompiledRule::decode`] reads canonical bytes
//! back (a journaled rule version) through the same gate and refuses bytes
//! that are not exactly what the IR encodes to, so a stored rule is never
//! trusted for what it claims to be.

use core::{cmp::Ordering, fmt};
use std::collections::{BTreeMap, BTreeSet};

use crate::proof::{self, Unproven};
use fa_model::{
    DecodeError, EncodeError, EntryClass, EventKind, Reader, Writer, dimension_kind, domain_digest,
};
use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitRegistry};

/// `rule_version_oid = BLAKE3("fa:canon-ir:v1" ‖ len(ir) ‖ ir)`.
pub const CANON_IR_DOMAIN: &[u8] = b"fa:canon-ir:v1";
/// `inputs_digest = BLAKE3("fa:canon-inputs:v1" ‖ len(inputs) ‖ inputs)`.
pub const CANON_INPUTS_DOMAIN: &[u8] = b"fa:canon-inputs:v1";

/// Bounds on what a decoded IR may hold. A compiled rule is within them by
/// the parser's own bounds and by [`validate`], which holds every text to
/// [`MAX_TEXT`], so every IR a rule compiles to decodes.
const MAX_NODE_DEPTH: u32 = 256;
const MAX_SLOTS: usize = 512;
pub(crate) const MAX_LEGS: usize = 512;
pub(crate) const MAX_AUTHORITY_GRANTS: usize = MAX_LEGS;
const MAX_INPUTS: usize = 64;
const MAX_DIMS: usize = 16;
const MAX_TEXT: usize = 1024;

// Additive IR extension: the legacy body is byte-for-byte unchanged. An old
// reader rejects its trailing bytes; a new one accepts only this version and
// complete canonical grants, never an unknown extension as unbounded authority.
const AUTHORITY_EXTENSION_MAGIC: [u8; 8] = *b"FARAUTH\0";
const AUTHORITY_EXTENSION_VERSION: u16 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputType {
    Date,
    Amount(UnitId),
}

/// One declared input: the only way a value outside the event, such as
/// "today" or a fee, reaches a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputDecl {
    pub name: String,
    pub ty: InputType,
}

/// An amount expression. Every node has one unit, fixed by the checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Literal {
        unit: UnitId,
        mantissa: i128,
    },
    Resource {
        label: String,
        unit: UnitId,
    },
    /// A declared amount input, by its index in [`CompiledRule::inputs`].
    Input(u32),
    /// An earlier let, by its index in [`CompiledRule::slots`].
    Slot(u32),
    Add(Box<Node>, Box<Node>),
    Sub(Box<Node>, Box<Node>),
    /// `operand × num ÷ den`, with `num/den` in lowest terms and not 1/1.
    /// `law` is `None` exactly when `den == 1`, so the product is exact.
    Scale {
        operand: Box<Node>,
        num: u128,
        den: u128,
        law: Option<RoundingLaw>,
    },
    /// Round a nonnegative operand to an integral billing step (`step >= 1`),
    /// enforcing a minimum `min` rounded up to the next step, under `law`.
    StepRound {
        operand: Box<Node>,
        step: u128,
        min: u128,
        law: RoundingLaw,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DateSource {
    Occurred,
    /// A declared date input, by its index in [`CompiledRule::inputs`].
    Input(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegTemplate {
    pub side: Side,
    pub account: String,
    pub unit: UnitId,
    pub amount: Node,
    /// `(dimension code, value code)`, ascending by the dimension's id.
    pub dims: Vec<(String, String)>,
}

/// An exact directional output cell and its maximum gross amount per rule
/// evaluation. The ceiling is shared by every generated leg in this cell,
/// including repeated legs: splitting a posting does not multiply its grant.
/// Dimensions are the complete set, ascending by registered dimension id;
/// an empty set grants only an untagged cell, never every dimension value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityGrant {
    pub side: Side,
    pub account: String,
    pub ceiling: Amount,
    pub dims: Vec<(String, String)>,
}

/// The rule's own output authority (plan §5.1), independently of its caller.
/// A declared grant is bound into the IR digest and therefore the journaled
/// rule version and its activation. It never confers a capability on a caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleAuthority {
    /// Historical rule sources and IR without a declaration. This is an
    /// explicit absence of a rule-specific ceiling, not an authenticated
    /// scope grant; the caller's current capability must still admit the legs.
    LegacyUnbounded,
    /// Unique grants sorted by side, account, canonical unit and dimensions.
    Declared(Vec<AuthorityGrant>),
}

/// What a rule may reference: the static dependency set (plan §10.3) a chart
/// or registry change is checked against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dependencies {
    pub accounts: BTreeSet<String>,
    pub units: BTreeSet<String>,
    pub laws: BTreeSet<String>,
    /// `(label, unit)` event resources the rule reads.
    pub resources: BTreeSet<(String, String)>,
    /// `(dimension, value code)` tags the rule writes.
    pub dimensions: BTreeSet<(String, String)>,
}

/// A unit as the IR spells it: independent of any one registry's ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnitRef {
    pub code: String,
    pub version: u16,
    pub scale: u8,
}

impl UnitRef {
    pub(crate) fn spelling(&self) -> String {
        if self.version == 0 {
            self.code.clone()
        } else {
            format!("{}@v{}", self.code, self.version)
        }
    }
}

/// An IR the gate refuses: structurally invalid, not proven balanced, or
/// (decoded) not canonical or naming a unit this book does not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrError(pub String);

impl fmt::Display for IrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for IrError {}

impl From<DecodeError> for IrError {
    fn from(e: DecodeError) -> Self {
        Self(format!("the IR bytes do not decode: {e}"))
    }
}

/// The entry class a rule's derivations post: its rule family (plan §10.2).
/// Original unless the rule says `produces Adjusting`. The adjusting family
/// (accruals, deferrals, depreciation) posts Adjusting entries, which the
/// admissibility matrix admits into a soft-closed period, where an Original
/// is refused. The other derived classes need their own laws (allocation,
/// FX revaluation, consolidation) and are not bound to rules yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Produces {
    Original,
    Adjusting,
}

impl Produces {
    pub const ALL: &[Self] = &[Self::Original, Self::Adjusting];

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Original => 1,
            Self::Adjusting => 2,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Original),
            2 => Some(Self::Adjusting),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Original => "Original",
            Self::Adjusting => "Adjusting",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|class| class.name() == name)
    }

    #[must_use]
    pub const fn entry_class(self) -> EntryClass {
        match self {
            Self::Original => EntryClass::ORIGINAL,
            Self::Adjusting => EntryClass::ADJUSTING,
        }
    }
}

/// A rule before it is sealed: the IR alone.
pub(crate) struct Parts {
    pub name: String,
    pub version: u32,
    pub event: EventKind,
    pub produces: Produces,
    pub authority: RuleAuthority,
    pub inputs: Vec<InputDecl>,
    pub slots: Vec<Node>,
    pub legs: Vec<LegTemplate>,
    pub effective: DateSource,
    /// When the entry reverses (an Adjusting rule's `reverses`).
    pub reverses: Option<DateSource>,
    pub units: BTreeMap<UnitId, UnitRef>,
}

/// A checked rule: the typed IR, its canonical bytes and content address,
/// and its dependency set. Only [`CompiledRule::seal`] builds one, so the
/// bytes, the address and the proof always describe the IR beside them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledRule {
    name: String,
    version: u32,
    event: EventKind,
    produces: Produces,
    authority: RuleAuthority,
    inputs: Vec<InputDecl>,
    slots: Vec<Node>,
    legs: Vec<LegTemplate>,
    effective: DateSource,
    reverses: Option<DateSource>,
    units: BTreeMap<UnitId, UnitRef>,
    dependencies: Dependencies,
    ir: Vec<u8>,
    ir_digest: [u8; 32],
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while let Some(r) = a.checked_rem(b) {
        a = b;
        b = r;
    }
    a
}

pub(crate) fn reduce(num: u128, den: u128) -> (u128, u128) {
    let divisor = gcd(num, den);
    (
        num.checked_div(divisor).unwrap_or(num),
        den.checked_div(divisor).unwrap_or(den),
    )
}

/// The unit of `node`, checking it is well formed on the way.
fn node_unit(
    node: &Node,
    parts: &Parts,
    slot_units: &[UnitId],
    depth: u32,
) -> Result<UnitId, IrError> {
    if depth > MAX_NODE_DEPTH {
        return Err(IrError(format!(
            "an expression nests deeper than {MAX_NODE_DEPTH}"
        )));
    }
    let known = |unit: &UnitId| {
        if parts.units.contains_key(unit) {
            Ok(*unit)
        } else {
            Err(IrError(format!(
                "unit #{} is not in the rule's unit table",
                unit.0
            )))
        }
    };
    match node {
        Node::Literal { unit, .. } => known(unit),
        Node::Resource { label, unit } => {
            if label.is_empty() {
                return Err(IrError("a resource label is empty".into()));
            }
            bounded("a resource label", label)?;
            known(unit)
        }
        Node::Input(index) => match parts.inputs.get(*index as usize).map(|i| &i.ty) {
            Some(InputType::Amount(unit)) => known(unit),
            _ => Err(IrError(format!(
                "input #{index} is not a declared amount input"
            ))),
        },
        Node::Slot(index) => slot_units
            .get(*index as usize)
            .copied()
            .ok_or_else(|| IrError(format!("let #{index} is not an earlier let"))),
        Node::Add(left, right) | Node::Sub(left, right) => {
            let next = depth.saturating_add(1);
            let l = node_unit(left, parts, slot_units, next)?;
            let r = node_unit(right, parts, slot_units, next)?;
            if l == r {
                Ok(l)
            } else {
                Err(IrError("an addition or subtraction mixes units".into()))
            }
        }
        Node::Scale {
            operand,
            num,
            den,
            law,
        } => {
            if *num == 0
                || *den == 0
                || reduce(*num, *den) != (*num, *den)
                || (*num, *den) == (1, 1)
            {
                return Err(IrError(format!(
                    "a scale {num}/{den} is not a nonzero ratio in lowest terms"
                )));
            }
            if law.is_none() != (*den == 1) {
                return Err(IrError(
                    "a scale names a rounding law exactly when it divides".into(),
                ));
            }
            node_unit(operand, parts, slot_units, depth.saturating_add(1))
        }
        Node::StepRound { operand, step, .. } => {
            if *step == 0 {
                return Err(IrError("a step_round billing step must be nonzero".into()));
            }
            node_unit(operand, parts, slot_units, depth.saturating_add(1))
        }
    }
}

fn well_formed_code(text: &str) -> bool {
    !text.is_empty() && text.trim() == text
}

/// The decoder reads no text longer than [`MAX_TEXT`] bytes back, so a
/// longer one is refused here rather than journaled undecodable.
fn bounded(what: &str, text: &str) -> Result<(), IrError> {
    if text.len() > MAX_TEXT {
        return Err(IrError(format!(
            "{what} is {} bytes; a rule's name, input names, resource labels, account codes and dimension codes are at most {MAX_TEXT} bytes",
            text.len()
        )));
    }
    Ok(())
}

/// Sort grants without depending on the unit ids assigned by one book.
pub(crate) fn compare_grants(
    left: &AuthorityGrant,
    right: &AuthorityGrant,
    units: &BTreeMap<UnitId, UnitRef>,
) -> Ordering {
    let l = &units[&left.ceiling.unit];
    let r = &units[&right.ceiling.unit];
    (
        side_tag(left.side),
        left.account.as_str(),
        l.code.as_str(),
        l.version,
        l.scale,
        &left.dims,
    )
        .cmp(&(
            side_tag(right.side),
            right.account.as_str(),
            r.code.as_str(),
            r.version,
            r.scale,
            &right.dims,
        ))
}

fn validate_grants(parts: &Parts) -> Result<(), IrError> {
    let RuleAuthority::Declared(grants) = &parts.authority else {
        return Ok(());
    };
    if grants.is_empty() || grants.len() > MAX_AUTHORITY_GRANTS {
        return Err(IrError(format!(
            "a declared rule authority has 1..={MAX_AUTHORITY_GRANTS} grants"
        )));
    }
    for grant in grants {
        if !well_formed_code(&grant.account) {
            return Err(IrError(
                "an authority grant names its account code without spaces around it".into(),
            ));
        }
        bounded("an authority account code", &grant.account)?;
        if grant.ceiling.mantissa <= 0 || !parts.units.contains_key(&grant.ceiling.unit) {
            return Err(IrError(
                "an authority ceiling is a positive exact amount in a registered unit".into(),
            ));
        }
        if grant.dims.len() > MAX_DIMS {
            return Err(IrError(format!(
                "an authority grant has at most {MAX_DIMS} dimensions"
            )));
        }
        let mut last = None;
        for (dimension, code) in &grant.dims {
            let Some(kind) = dimension_kind(dimension) else {
                return Err(IrError(format!(
                    "`{dimension}` is not a registered authority dimension"
                )));
            };
            if !well_formed_code(code) {
                return Err(IrError(format!(
                    "the authority {dimension} tag names no value code"
                )));
            }
            bounded("an authority dimension code", code)?;
            if last.is_some_and(|id| id >= kind.id) {
                return Err(IrError(
                    "an authority grant's dimensions are not unique and ascending by dimension"
                        .into(),
                ));
            }
            last = Some(kind.id);
        }
    }
    if !grants
        .windows(2)
        .all(|pair| compare_grants(&pair[0], &pair[1], &parts.units) == Ordering::Less)
    {
        return Err(IrError(
            "authority grants must be unique and ascending by side, account, canonical unit and dimensions"
                .into(),
        ));
    }
    for leg in &parts.legs {
        if !grants.iter().any(|grant| {
            grant.side == leg.side
                && grant.account == leg.account
                && grant.ceiling.unit == leg.unit
                && grant.dims == leg.dims
        }) {
            return Err(IrError(format!(
                "the {:?} leg on {} has no authority grant for its exact unit and dimension set",
                leg.side, leg.account
            )));
        }
    }
    Ok(())
}

/// The structural law every IR obeys, compiled or decoded.
fn validate(parts: &Parts) -> Result<(), IrError> {
    if parts.name.is_empty() || parts.version == 0 {
        return Err(IrError(
            "a rule has a name and a version of at least 1".into(),
        ));
    }
    bounded("the rule name", &parts.name)?;
    let mut names = BTreeSet::new();
    for input in &parts.inputs {
        bounded("an input name", &input.name)?;
        if input.name.is_empty() || !names.insert(input.name.as_str()) {
            return Err(IrError(format!(
                "input `{}` is empty or declared twice",
                input.name
            )));
        }
        if let InputType::Amount(unit) = &input.ty
            && !parts.units.contains_key(unit)
        {
            return Err(IrError(format!(
                "input `{}` names an unknown unit",
                input.name
            )));
        }
    }
    let mut slot_units = Vec::with_capacity(parts.slots.len());
    for node in &parts.slots {
        slot_units.push(node_unit(node, parts, &slot_units, 0)?);
    }
    if !parts.legs.iter().any(|l| l.side == Side::Debit)
        || !parts.legs.iter().any(|l| l.side == Side::Credit)
    {
        return Err(IrError(
            "a rule derives at least one debit and one credit".into(),
        ));
    }
    for leg in &parts.legs {
        if !well_formed_code(&leg.account) {
            return Err(IrError(
                "a leg names its account code without spaces around it".into(),
            ));
        }
        bounded("an account code", &leg.account)?;
        if node_unit(&leg.amount, parts, &slot_units, 0)? != leg.unit {
            return Err(IrError(format!(
                "the leg on {} is not in its declared unit",
                leg.account
            )));
        }
        let mut last = None;
        for (dimension, code) in &leg.dims {
            let Some(kind) = dimension_kind(dimension) else {
                return Err(IrError(format!(
                    "`{dimension}` is not a registered dimension"
                )));
            };
            if !well_formed_code(code) {
                return Err(IrError(format!("the {dimension} tag names no value code")));
            }
            bounded("a dimension code", code)?;
            if last.is_some_and(|id| id >= kind.id) {
                return Err(IrError(
                    "a leg's dimension tags are not unique and ascending by dimension".into(),
                ));
            }
            last = Some(kind.id);
        }
    }
    validate_grants(parts)?;
    for date in std::iter::once(parts.effective).chain(parts.reverses) {
        if let DateSource::Input(index) = date
            && parts.inputs.get(index as usize).map(|i| &i.ty) != Some(&InputType::Date)
        {
            return Err(IrError(format!(
                "input #{index} is not a declared date input"
            )));
        }
    }
    if parts.reverses.is_some() && parts.produces != Produces::Adjusting {
        return Err(IrError(
            "only an Adjusting rule schedules its entry's reversal".into(),
        ));
    }
    Ok(())
}

fn collect(node: &Node, parts: &Parts, deps: &mut Dependencies) {
    match node {
        Node::Literal { .. } | Node::Input(_) | Node::Slot(_) => {}
        Node::Resource { label, unit } => {
            if let Some(unit) = parts.units.get(unit) {
                deps.resources.insert((label.clone(), unit.spelling()));
            }
        }
        Node::Add(left, right) | Node::Sub(left, right) => {
            collect(left, parts, deps);
            collect(right, parts, deps);
        }
        Node::Scale { operand, law, .. } => {
            if let Some(law) = law {
                deps.laws.insert(law.name().to_string());
            }
            collect(operand, parts, deps);
        }
        Node::StepRound { operand, law, .. } => {
            deps.laws.insert(law.name().to_string());
            collect(operand, parts, deps);
        }
    }
}

fn dependencies(parts: &Parts) -> Dependencies {
    let mut deps = Dependencies {
        units: parts.units.values().map(UnitRef::spelling).collect(),
        ..Dependencies::default()
    };
    for node in &parts.slots {
        collect(node, parts, &mut deps);
    }
    for leg in &parts.legs {
        deps.accounts.insert(leg.account.clone());
        deps.dimensions.extend(leg.dims.iter().cloned());
        collect(&leg.amount, parts, &mut deps);
    }
    if let RuleAuthority::Declared(grants) = &parts.authority {
        for grant in grants {
            deps.accounts.insert(grant.account.clone());
            deps.dimensions.extend(grant.dims.iter().cloned());
        }
    }
    deps
}

impl CompiledRule {
    /// Validate, prove and encode `parts`: the one constructor.
    pub(crate) fn seal(parts: Parts) -> Result<Self, IrError> {
        validate(&parts)?;
        match proof::prove(&parts) {
            Ok(()) => {}
            Err(Unproven::Unbalanced { unit, residual }) => {
                return Err(IrError(format!(
                    "the rule does not balance in {unit}: debits minus credits is {residual}; every rule proves its debits equal its credits per unit, and Canon never adds a residual leg"
                )));
            }
            Err(Unproven::Overflow) => {
                return Err(IrError(
                    "the rule's balance coefficients leave the i128 range".into(),
                ));
            }
        }
        let dependencies = dependencies(&parts);
        let ir = encode(&parts).map_err(|e| IrError(format!("the IR does not encode: {e}")))?;
        let ir_digest = domain_digest(CANON_IR_DOMAIN, &[&ir]);
        let Parts {
            name,
            version,
            event,
            produces,
            authority,
            inputs,
            slots,
            legs,
            effective,
            reverses,
            units,
        } = parts;
        Ok(Self {
            name,
            version,
            event,
            produces,
            authority,
            inputs,
            slots,
            legs,
            effective,
            reverses,
            units,
            dependencies,
            ir,
            ir_digest,
        })
    }

    /// Read canonical `fa:canon-ir:v1` bytes against this book's units,
    /// through the same validation and balance proof as a compiled rule.
    /// Bytes that are not exactly the encoding of what they decode to are
    /// refused, so a stored version's address is the digest of what runs.
    pub fn decode(ir: &[u8], units: &UnitRegistry) -> Result<Self, IrError> {
        let rule = Self::seal(read(ir, units)?)?;
        if rule.ir != ir {
            return Err(IrError(
                "the IR bytes are not canonical: they do not re-encode to themselves".into(),
            ));
        }
        Ok(rule)
    }

    /// Check that retained source describes this exact executable IR,
    /// including its rule authority. Interpret unversioned unit names under
    /// the IR's historical bindings: adding a newer version to the book must
    /// not reinterpret a previously compiled rule's source.
    ///
    /// Every retained unit must still exist at its exact version and scale in
    /// `units`. The temporary registry contains only those bound versions;
    /// compilation still performs all syntax, type, authority and balance
    /// checks. Source formatting and local let names may differ because they
    /// do not change canonical IR. Missing or changed authority is a mismatch,
    /// including removal of the entire optional authority extension.
    pub fn check_source(&self, source: &str, units: &UnitRegistry) -> Result<(), IrError> {
        let mut historical = UnitRegistry::empty();
        for reference in self.units.values() {
            let spelling = format!("{}@v{}", reference.code, reference.version);
            let unit = units
                .lookup(&spelling)
                .and_then(|id| units.get(id))
                .ok_or_else(|| {
                    IrError(format!(
                        "the rule's historical unit {spelling} is not registered in this book"
                    ))
                })?;
            if unit.scale != reference.scale {
                return Err(IrError(format!(
                    "the rule's historical unit {spelling} has another scale in this book"
                )));
            }
            historical.register(unit.clone()).map_err(|error| {
                IrError(format!("the rule's historical units are invalid: {error}"))
            })?;
        }
        let compiled = crate::check::compile(source, &historical).map_err(|error| {
            IrError(format!(
                "the retained rule source does not compile: {error}"
            ))
        })?;
        if compiled.ir() != self.ir() {
            return Err(IrError(
                "the retained rule source does not reproduce its canonical IR and authority".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    #[must_use]
    pub fn event(&self) -> EventKind {
        self.event
    }

    /// The entry class this rule's derivations post.
    #[must_use]
    pub fn produces(&self) -> Produces {
        self.produces
    }

    /// The declared output grant or the explicit legacy unbounded posture.
    #[must_use]
    pub fn authority(&self) -> &RuleAuthority {
        &self.authority
    }

    #[must_use]
    pub fn inputs(&self) -> &[InputDecl] {
        &self.inputs
    }

    #[must_use]
    pub fn slots(&self) -> &[Node] {
        &self.slots
    }

    #[must_use]
    pub fn legs(&self) -> &[LegTemplate] {
        &self.legs
    }

    #[must_use]
    pub fn effective(&self) -> DateSource {
        self.effective
    }

    /// When an Adjusting rule's entry reverses, if it says.
    #[must_use]
    pub fn reverses(&self) -> Option<DateSource> {
        self.reverses
    }

    #[must_use]
    pub fn dependencies(&self) -> &Dependencies {
        &self.dependencies
    }

    /// The canonical `fa:canon-ir:v1` bytes.
    #[must_use]
    pub fn ir(&self) -> &[u8] {
        &self.ir
    }

    /// The content address a `RuleVersion` journals and a rule-derived
    /// entry's origin names.
    #[must_use]
    pub fn ir_digest(&self) -> [u8; 32] {
        self.ir_digest
    }

    pub(crate) fn unit(&self, id: UnitId) -> &UnitRef {
        &self.units[&id]
    }
}

pub(crate) fn side_tag(side: Side) -> u8 {
    match side {
        Side::Debit => 1,
        Side::Credit => 2,
    }
}

pub(crate) fn write_unit(w: &mut Writer, unit: &UnitRef) {
    w.str(&unit.code).u16(unit.version).u8(unit.scale);
}

fn write_node(w: &mut Writer, node: &Node, units: &BTreeMap<UnitId, UnitRef>) {
    match node {
        Node::Literal { unit, mantissa } => {
            w.u8(1);
            write_unit(w, &units[unit]);
            w.i128(*mantissa);
        }
        Node::Resource { label, unit } => {
            w.u8(2).str(label);
            write_unit(w, &units[unit]);
        }
        Node::Input(index) => {
            w.u8(3).u32(*index);
        }
        Node::Slot(index) => {
            w.u8(4).u32(*index);
        }
        Node::Add(left, right) | Node::Sub(left, right) => {
            w.u8(if matches!(node, Node::Add(..)) { 5 } else { 6 });
            write_node(w, left, units);
            write_node(w, right, units);
        }
        Node::Scale {
            operand,
            num,
            den,
            law,
        } => {
            w.u8(7);
            write_node(w, operand, units);
            w.u128(*num).u128(*den).u16(law.map_or(0, RoundingLaw::id));
        }
        Node::StepRound {
            operand,
            step,
            min,
            law,
        } => {
            w.u8(8);
            write_node(w, operand, units);
            w.u128(*step).u128(*min).u16(law.id());
        }
    }
}

fn encode(parts: &Parts) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.str(&parts.name)
        .u32(parts.version)
        .u8(parts.event.tag())
        .u8(parts.produces.tag());
    w.list(&parts.inputs, |w, input| {
        w.str(&input.name);
        match &input.ty {
            InputType::Date => {
                w.u8(1);
            }
            InputType::Amount(unit) => {
                w.u8(2);
                write_unit(w, &parts.units[unit]);
            }
        }
    });
    w.list(&parts.slots, |w, node| write_node(w, node, &parts.units));
    w.list(&parts.legs, |w, leg| {
        w.u8(side_tag(leg.side)).str(&leg.account);
        write_node(w, &leg.amount, &parts.units);
        w.list(&leg.dims, |w, (dimension, code)| {
            w.str(dimension).str(code);
        });
    });
    match parts.effective {
        DateSource::Occurred => {
            w.u8(0);
        }
        DateSource::Input(index) => {
            w.u8(1).u32(index);
        }
    }
    match parts.reverses {
        None => {
            w.u8(0);
        }
        Some(DateSource::Occurred) => {
            w.u8(1);
        }
        Some(DateSource::Input(index)) => {
            w.u8(2).u32(index);
        }
    }
    if let RuleAuthority::Declared(grants) = &parts.authority {
        w.fixed(&AUTHORITY_EXTENSION_MAGIC)
            .u16(AUTHORITY_EXTENSION_VERSION);
        w.list(grants, |w, grant| {
            w.u8(side_tag(grant.side)).str(&grant.account);
            write_unit(w, &parts.units[&grant.ceiling.unit]);
            w.i128(grant.ceiling.mantissa);
            w.list(&grant.dims, |w, (dimension, code)| {
                w.str(dimension).str(code);
            });
        });
    }
    w.finish()
}

/// Reads a unit reference and resolves it to exactly that unit version in
/// `registry`, at the scale the IR spells.
fn read_unit(
    r: &mut Reader<'_>,
    registry: &UnitRegistry,
    units: &mut BTreeMap<UnitId, UnitRef>,
) -> Result<UnitId, IrError> {
    let unit = UnitRef {
        code: r.str(64, "rule.unit.code")?.to_string(),
        version: r.u16("rule.unit.version")?,
        scale: r.u8("rule.unit.scale")?,
    };
    let id = registry
        .lookup(&format!("{}@v{}", unit.code, unit.version))
        .ok_or_else(|| {
            IrError(format!(
                "unit {} is not registered in this book",
                unit.spelling()
            ))
        })?;
    if registry.get(id).map(|u| u.scale) != Some(unit.scale) {
        return Err(IrError(format!(
            "unit {} has another scale in this book than the rule spells",
            unit.spelling()
        )));
    }
    units.insert(id, unit);
    Ok(id)
}

fn read_node(
    r: &mut Reader<'_>,
    registry: &UnitRegistry,
    units: &mut BTreeMap<UnitId, UnitRef>,
    depth: u32,
) -> Result<Node, IrError> {
    if depth > MAX_NODE_DEPTH {
        return Err(IrError(format!(
            "an expression nests deeper than {MAX_NODE_DEPTH}"
        )));
    }
    let next = depth.saturating_add(1);
    Ok(match r.u8("rule.node")? {
        1 => {
            let unit = read_unit(r, registry, units)?;
            Node::Literal {
                unit,
                mantissa: r.i128("rule.node.mantissa")?,
            }
        }
        2 => {
            let label = r.str(MAX_TEXT, "rule.node.label")?.to_string();
            Node::Resource {
                label,
                unit: read_unit(r, registry, units)?,
            }
        }
        3 => Node::Input(r.u32("rule.node.input")?),
        4 => Node::Slot(r.u32("rule.node.slot")?),
        tag @ (5 | 6) => {
            let left = Box::new(read_node(r, registry, units, next)?);
            let right = Box::new(read_node(r, registry, units, next)?);
            if tag == 5 {
                Node::Add(left, right)
            } else {
                Node::Sub(left, right)
            }
        }
        7 => {
            let operand = Box::new(read_node(r, registry, units, next)?);
            let num = r.u128("rule.node.num")?;
            let den = r.u128("rule.node.den")?;
            let law = match r.u16("rule.node.law")? {
                0 => None,
                id => Some(
                    RoundingLaw::from_id(id)
                        .ok_or_else(|| IrError(format!("rounding law #{id} is not registered")))?,
                ),
            };
            Node::Scale {
                operand,
                num,
                den,
                law,
            }
        }
        8 => {
            let operand = Box::new(read_node(r, registry, units, next)?);
            let step = r.u128("rule.node.step")?;
            let min = r.u128("rule.node.min")?;
            let id = r.u16("rule.node.law")?;
            let law = RoundingLaw::from_id(id)
                .ok_or_else(|| IrError(format!("rounding law #{id} is not registered")))?;
            Node::StepRound {
                operand,
                step,
                min,
                law,
            }
        }
        tag => return Err(r.bad_tag("rule.node", tag).into()),
    })
}

fn read(ir: &[u8], registry: &UnitRegistry) -> Result<Parts, IrError> {
    let mut r = Reader::new(ir);
    let mut units = BTreeMap::new();
    let name = r.str(MAX_TEXT, "rule.name")?.to_string();
    let version = r.u32("rule.version")?;
    let tag = r.u8("rule.event")?;
    let event = EventKind::from_tag(tag).ok_or_else(|| r.bad_tag("rule.event", tag))?;
    let tag = r.u8("rule.produces")?;
    let produces = Produces::from_tag(tag).ok_or_else(|| r.bad_tag("rule.produces", tag))?;
    let mut inputs = Vec::new();
    for _ in 0..r.count(MAX_INPUTS, "rule.inputs")? {
        let name = r.str(MAX_TEXT, "rule.input.name")?.to_string();
        let ty = match r.u8("rule.input.type")? {
            1 => InputType::Date,
            2 => InputType::Amount(read_unit(&mut r, registry, &mut units)?),
            tag => return Err(r.bad_tag("rule.input.type", tag).into()),
        };
        inputs.push(InputDecl { name, ty });
    }
    let mut slots = Vec::new();
    for _ in 0..r.count(MAX_SLOTS, "rule.slots")? {
        slots.push(read_node(&mut r, registry, &mut units, 0)?);
    }
    let mut raw_legs = Vec::new();
    for _ in 0..r.count(MAX_LEGS, "rule.legs")? {
        let side = match r.u8("rule.leg.side")? {
            1 => Side::Debit,
            2 => Side::Credit,
            tag => return Err(r.bad_tag("rule.leg.side", tag).into()),
        };
        let account = r.str(MAX_TEXT, "rule.leg.account")?.to_string();
        let amount = read_node(&mut r, registry, &mut units, 0)?;
        let mut dims = Vec::new();
        for _ in 0..r.count(MAX_DIMS, "rule.leg.dims")? {
            let dimension = r.str(MAX_TEXT, "rule.leg.dimension")?.to_string();
            let code = r.str(MAX_TEXT, "rule.leg.dimension_code")?.to_string();
            dims.push((dimension, code));
        }
        raw_legs.push((side, account, amount, dims));
    }
    let effective = match r.u8("rule.effective")? {
        0 => DateSource::Occurred,
        1 => DateSource::Input(r.u32("rule.effective.input")?),
        tag => return Err(r.bad_tag("rule.effective", tag).into()),
    };
    let reverses = match r.u8("rule.reverses")? {
        0 => None,
        1 => Some(DateSource::Occurred),
        2 => Some(DateSource::Input(r.u32("rule.reverses.input")?)),
        tag => return Err(r.bad_tag("rule.reverses", tag).into()),
    };
    let authority = if r.remaining() == 0 {
        RuleAuthority::LegacyUnbounded
    } else {
        if r.fixed::<8>("rule.authority.magic")? != AUTHORITY_EXTENSION_MAGIC {
            return Err(IrError("unknown Canon IR extension".into()));
        }
        if r.u16("rule.authority.version")? != AUTHORITY_EXTENSION_VERSION {
            return Err(IrError(
                "unsupported RuleAuthority extension version".into(),
            ));
        }
        let mut grants = Vec::new();
        for _ in 0..r.count(MAX_AUTHORITY_GRANTS, "rule.authority.grants")? {
            let side = match r.u8("rule.authority.side")? {
                1 => Side::Debit,
                2 => Side::Credit,
                tag => return Err(r.bad_tag("rule.authority.side", tag).into()),
            };
            let account = r.str(MAX_TEXT, "rule.authority.account")?.to_string();
            let unit = read_unit(&mut r, registry, &mut units)?;
            let ceiling = Amount::new(unit, r.i128("rule.authority.ceiling")?);
            let mut dims = Vec::new();
            for _ in 0..r.count(MAX_DIMS, "rule.authority.dimensions")? {
                let dimension = r.str(MAX_TEXT, "rule.authority.dimension")?.to_string();
                let code = r
                    .str(MAX_TEXT, "rule.authority.dimension_code")?
                    .to_string();
                dims.push((dimension, code));
            }
            grants.push(AuthorityGrant {
                side,
                account,
                ceiling,
                dims,
            });
        }
        RuleAuthority::Declared(grants)
    };
    r.finish()?;
    let mut parts = Parts {
        name,
        version,
        event,
        produces,
        authority,
        inputs,
        slots,
        legs: Vec::new(),
        effective,
        reverses,
        units,
    };
    // A leg's unit is its amount's; validation re-checks it.
    let mut slot_units = Vec::with_capacity(parts.slots.len());
    for node in &parts.slots {
        slot_units.push(node_unit(node, &parts, &slot_units, 0)?);
    }
    for (side, account, amount, dims) in raw_legs {
        let unit = node_unit(&amount, &parts, &slot_units, 0)?;
        parts.legs.push(LegTemplate {
            side,
            account,
            unit,
            amount,
            dims,
        });
    }
    Ok(parts)
}
