//! `registries/entry_classes.toml` — closed registry of entry classes,
//! control kinds (`fa-g23`), and per-discriminant control scope, authority,
//! SoD, applicability, and extract-selection rules (plan §§4.2, 7.1, 8.1,
//! Appendix A; `fa-0hs4.18`).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::sod_policy::SodPolicy;
use crate::toml::{Table, Value};
use crate::{ENTRY_CLASSES, RegistryError, invalid, load, req_int, req_str};

const R: &str = "entry_classes.toml";

// ---------------------------------------------------------------------------
// Entry classes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClassKind {
    Posting,
    Control,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryClass {
    pub tag: u16,
    pub name: String,
    pub kind: ClassKind,
    pub supersession: String,
    pub carries_open_items: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryClasses {
    pub rows: Vec<EntryClass>,
}

impl EntryClasses {
    pub(crate) fn embedded_ref() -> Result<&'static Self, RegistryError> {
        static CACHE: OnceLock<Result<EntryClasses, RegistryError>> = OnceLock::new();
        CACHE
            .get_or_init(|| Self::parse(ENTRY_CLASSES))
            .as_ref()
            .map_err(Clone::clone)
    }

    pub fn embedded() -> Result<Self, RegistryError> {
        Self::embedded_ref().cloned()
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        let mut rows = Vec::new();
        for t in doc.arrays.get("class").unwrap_or(&Vec::new()) {
            let tag = req_int(R, t, "tag")?;
            let name = req_str(R, t, "name")?.to_string();
            let kind = match req_str(R, t, "kind")? {
                "posting" => ClassKind::Posting,
                "control" => ClassKind::Control,
                other => return Err(invalid(R, format!("unknown class kind `{other}`"))),
            };
            let carries_open_items = match kind {
                ClassKind::Posting => t
                    .get("carries_open_items")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        invalid(
                            R,
                            format!(
                                "posting class `{name}` must declare boolean `carries_open_items`"
                            ),
                        )
                    })?,
                ClassKind::Control => {
                    if t.get("carries_open_items").and_then(Value::as_bool) == Some(true) {
                        return Err(invalid(
                            R,
                            format!("control class `{name}` cannot carry open items"),
                        ));
                    }
                    false
                }
            };
            rows.push(EntryClass {
                tag: u16::try_from(tag)
                    .map_err(|_| invalid(R, format!("tag {tag} out of range")))?,
                name,
                kind,
                supersession: req_str(R, t, "supersession")?.to_string(),
                carries_open_items,
            });
        }
        let mut tags = BTreeSet::new();
        let mut names = BTreeSet::new();
        for r in &rows {
            if !tags.insert(r.tag) {
                return Err(invalid(R, format!("duplicate tag {}", r.tag)));
            }
            if !names.insert(r.name.clone()) {
                return Err(invalid(R, format!("duplicate class `{}`", r.name)));
            }
        }
        Ok(Self { rows })
    }

    pub fn by_name(&self, name: &str) -> Option<&EntryClass> {
        self.rows.iter().find(|r| r.name == name)
    }

    pub fn by_tag(&self, tag: u16) -> Option<&EntryClass> {
        self.rows.iter().find(|r| r.tag == tag)
    }

    pub fn posting(&self) -> impl Iterator<Item = &EntryClass> {
        self.rows.iter().filter(|r| r.kind == ClassKind::Posting)
    }
}

// ---------------------------------------------------------------------------
// Scope-aware control contract enums (plan §7.1, §8.1, fa-0hs4.18)
// ---------------------------------------------------------------------------

/// Whether a control discriminant resolves against a posting period, applies at
/// book scope without a posting date, or depends on a `Resolution` disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlScope {
    Book,
    Period,
    DispositionDependent,
}

impl ControlScope {
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        match s {
            "book" => Ok(Self::Book),
            "period" => Ok(Self::Period),
            "disposition_dependent" => Ok(Self::DispositionDependent),
            other => Err(invalid(R, format!("unknown control scope `{other}`"))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Book => "book",
            Self::Period => "period",
            Self::DispositionDependent => "disposition_dependent",
        }
    }
}

/// Structural leg/disposition arity law for a `ControlPayload` discriminant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlArity {
    /// Control class entry: zero legs, no pending block.
    ControlZeroLegs,
    /// `Resolution(Voids | Expires)`: zero legs, authenticated `Pending` target.
    ResolutionReleaseZeroLegs,
}

impl ControlArity {
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        match s {
            "control_zero_legs" => Ok(Self::ControlZeroLegs),
            "resolution_release_zero_legs" => Ok(Self::ResolutionReleaseZeroLegs),
            other => Err(invalid(R, format!("unknown control arity `{other}`"))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlZeroLegs => "control_zero_legs",
            Self::ResolutionReleaseZeroLegs => "resolution_release_zero_legs",
        }
    }
}

/// Closed vocabulary of historical control-state applicability rules (plan §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlApplicability {
    PeriodStateMachine,
    KnownAtPrefixState,
    PayloadEffectiveInterval,
    ObjectLifecycleLineage,
    MonotonicTickSequence,
    SweepCursorEpoch,
    ScheduleLineageCancellation,
    CapabilityAuthorityChain,
    HoldScopeLineage,
    MigrationRunVisibility,
    PendingTargetPeriodLaw,
    UnsupportedRefused,
}

impl ControlApplicability {
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        match s {
            "period_state_machine" => Ok(Self::PeriodStateMachine),
            "known_at_prefix_state" => Ok(Self::KnownAtPrefixState),
            "payload_effective_interval" => Ok(Self::PayloadEffectiveInterval),
            "object_lifecycle_lineage" => Ok(Self::ObjectLifecycleLineage),
            "monotonic_tick_sequence" => Ok(Self::MonotonicTickSequence),
            "sweep_cursor_epoch" => Ok(Self::SweepCursorEpoch),
            "schedule_lineage_cancellation" => Ok(Self::ScheduleLineageCancellation),
            "capability_authority_chain" => Ok(Self::CapabilityAuthorityChain),
            "hold_scope_lineage" => Ok(Self::HoldScopeLineage),
            "migration_run_visibility" => Ok(Self::MigrationRunVisibility),
            "pending_target_period_law" => Ok(Self::PendingTargetPeriodLaw),
            "unsupported_refused" => Ok(Self::UnsupportedRefused),
            other => Err(invalid(
                R,
                format!("unknown control applicability rule `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeriodStateMachine => "period_state_machine",
            Self::KnownAtPrefixState => "known_at_prefix_state",
            Self::PayloadEffectiveInterval => "payload_effective_interval",
            Self::ObjectLifecycleLineage => "object_lifecycle_lineage",
            Self::MonotonicTickSequence => "monotonic_tick_sequence",
            Self::SweepCursorEpoch => "sweep_cursor_epoch",
            Self::ScheduleLineageCancellation => "schedule_lineage_cancellation",
            Self::CapabilityAuthorityChain => "capability_authority_chain",
            Self::HoldScopeLineage => "hold_scope_lineage",
            Self::MigrationRunVisibility => "migration_run_visibility",
            Self::PendingTargetPeriodLaw => "pending_target_period_law",
            Self::UnsupportedRefused => "unsupported_refused",
        }
    }
}

/// Closed vocabulary of extract-row selection rules distinct from required
/// historical control/evidence closure (plan §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControlExtractRule {
    PeriodOrControlExtract,
    AllTimeOrExplicitControl,
    PostingPeriodFilter,
    UnsupportedRefused,
}

impl ControlExtractRule {
    pub fn parse(s: &str) -> Result<Self, RegistryError> {
        match s {
            "period_or_control_extract" => Ok(Self::PeriodOrControlExtract),
            "all_time_or_explicit_control" => Ok(Self::AllTimeOrExplicitControl),
            "posting_period_filter" => Ok(Self::PostingPeriodFilter),
            "unsupported_refused" => Ok(Self::UnsupportedRefused),
            other => Err(invalid(
                R,
                format!("unknown control extract rule `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeriodOrControlExtract => "period_or_control_extract",
            Self::AllTimeOrExplicitControl => "all_time_or_explicit_control",
            Self::PostingPeriodFilter => "posting_period_filter",
            Self::UnsupportedRefused => "unsupported_refused",
        }
    }
}

fn req_bool(t: &Table, key: &str, ctx: &str) -> Result<bool, RegistryError> {
    t.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(R, format!("{ctx}: missing boolean `{key}`")))
}

fn req_str_list(t: &Table, key: &str, ctx: &str) -> Result<Vec<String>, RegistryError> {
    let items = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(R, format!("{ctx}: missing array `{key}`")))?;
    let mut out = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for item in items {
        let s = item
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                invalid(
                    R,
                    format!("{ctx}: `{key}` contains non-string or empty item"),
                )
            })?;
        if !seen.insert(s) {
            return Err(invalid(R, format!("{ctx}: duplicate `{s}` in `{key}`")));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_nonempty_str(t: &Table, key: &str, ctx: &str) -> Result<Option<String>, RegistryError> {
    match t.get(key) {
        None => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| invalid(R, format!("{ctx}: `{key}` must be a non-empty string")))?;
            Ok(Some(s.to_string()))
        }
    }
}

fn validate_live_checker_syntax(live_checker: &str, ctx: &str) -> Result<(), RegistryError> {
    let Some((file, symbol)) = live_checker.split_once("::") else {
        return Err(invalid(
            R,
            format!("{ctx}: `live_checker` must be `<path>.rs::<symbol>`, got `{live_checker}`"),
        ));
    };
    if !file.starts_with("crates/") || !file.ends_with(".rs") || symbol.trim().is_empty() {
        return Err(invalid(
            R,
            format!("{ctx}: malformed `live_checker` `{live_checker}`"),
        ));
    }
    Ok(())
}

fn validate_sod_and_support(
    ctx: &str,
    supported: bool,
    sod_rules: &[String],
    sod_absence_reason: Option<&str>,
    applicability: ControlApplicability,
    extract_rule: ControlExtractRule,
) -> Result<(), RegistryError> {
    // Distinguish a missing SoD rule from an explicit, reviewed intentional absence.
    match (sod_rules.is_empty(), sod_absence_reason) {
        (true, None) => {
            return Err(invalid(
                R,
                format!(
                    "{ctx}: empty `sod_rules` without explicit `sod_absence_reason` (missing rule is distinct from intentional absence)"
                ),
            ));
        }
        (false, Some(_)) => {
            return Err(invalid(
                R,
                format!("{ctx}: `sod_absence_reason` is forbidden when `sod_rules` is non-empty"),
            ));
        }
        _ => {}
    }
    if supported {
        if applicability == ControlApplicability::UnsupportedRefused
            || extract_rule == ControlExtractRule::UnsupportedRefused
        {
            return Err(invalid(
                R,
                format!(
                    "{ctx}: supported control cannot declare `unsupported_refused` applicability or extract_rule"
                ),
            ));
        }
    } else {
        if applicability != ControlApplicability::UnsupportedRefused
            || extract_rule != ControlExtractRule::UnsupportedRefused
        {
            return Err(invalid(
                R,
                format!(
                    "{ctx}: unsupported control must declare `unsupported_refused` for both `applicability` and `extract_rule`"
                ),
            ));
        }
        if !sod_rules.is_empty() {
            return Err(invalid(
                R,
                format!("{ctx}: unsupported control cannot declare active `sod_rules`"),
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Control kinds (fa-g23, fa-0hs4.18)
// ---------------------------------------------------------------------------

/// One registered `EntryOrigin::Control.control_kind`: the act that mints a
/// control record of `class`, together with its scope, authority, SoD,
/// applicability, extract-selection, support posture, and live checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlKindRow {
    pub id: u16,
    pub name: String,
    pub class: String,
    pub minted_by: String,
    pub scope: ControlScope,
    pub payloads: Vec<String>,
    pub required_ops: Vec<String>,
    pub sod_rules: Vec<String>,
    pub sod_absence_reason: Option<String>,
    pub applicability: ControlApplicability,
    pub extract_rule: ControlExtractRule,
    pub supported: bool,
    pub live_checker: String,
}

/// An id held for a control class that has not landed yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedControlKind {
    pub id: u16,
    pub name: String,
    pub holder: String,
}

/// The `[[control_kind]]` table of `entry_classes.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlKinds {
    pub rows: Vec<ControlKindRow>,
    pub reserved: Vec<ReservedControlKind>,
}

impl ControlKinds {
    pub fn embedded(classes: &EntryClasses) -> Result<Self, RegistryError> {
        if EntryClasses::embedded_ref().is_ok_and(|embedded| embedded == classes) {
            static CACHE: OnceLock<Result<ControlKinds, RegistryError>> = OnceLock::new();
            return CACHE
                .get_or_init(|| Self::parse(EntryClasses::embedded_ref()?, ENTRY_CLASSES))
                .clone();
        }
        Self::parse(classes, ENTRY_CLASSES)
    }

    /// The laws: ids (rows and reservations together) are unique and dense
    /// from 1; names are unique; every row names a registered control class,
    /// its minting code, its scope, allowed payloads, required ops, SoD rules
    /// (or explicit intentional absence), applicability, extract rule, support
    /// posture, and live checker.
    pub fn parse(classes: &EntryClasses, text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        let id_of = |t: &Table| -> Result<u16, RegistryError> {
            let id = req_int(R, t, "id")?;
            u16::try_from(id).map_err(|_| invalid(R, format!("control kind id {id} out of range")))
        };
        let mut rows = Vec::new();
        for t in doc.arrays.get("control_kind").unwrap_or(&Vec::new()) {
            let id = id_of(t)?;
            let name = req_str(R, t, "name")?.to_string();
            let ctx = format!("control_kind `{name}`");
            let class = req_str(R, t, "class")?.to_string();
            let minted_by = req_str(R, t, "minted_by")?.to_string();
            match classes.by_name(&class) {
                Some(c) if c.kind == ClassKind::Control => {}
                Some(_) => {
                    return Err(invalid(
                        R,
                        format!("control kind `{name}` names `{class}`, a posting class"),
                    ));
                }
                None => {
                    return Err(invalid(
                        R,
                        format!("control kind `{name}` names unregistered class `{class}`"),
                    ));
                }
            }
            if minted_by.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("control kind `{name}` names no minting code"),
                ));
            }
            let scope = ControlScope::parse(req_str(R, t, "scope")?)?;
            match (class.as_str(), scope) {
                ("PeriodControl", ControlScope::Period) => {}
                ("PeriodControl", other) => {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: PeriodControl requires scope `period`, got `{}`",
                            other.as_str()
                        ),
                    ));
                }
                (_, ControlScope::Book) => {}
                (_, other) => {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: `{class}` is a Book-scoped control, cannot declare scope `{}`",
                            other.as_str()
                        ),
                    ));
                }
            }
            let payloads = req_str_list(t, "payloads", &ctx)?;
            if payloads.is_empty() {
                return Err(invalid(R, format!("{ctx}: `payloads` must be non-empty")));
            }
            let required_ops = req_str_list(t, "required_ops", &ctx)?;
            if required_ops.is_empty() {
                return Err(invalid(
                    R,
                    format!("{ctx}: `required_ops` must be non-empty"),
                ));
            }
            let sod_rules = req_str_list(t, "sod_rules", &ctx)?;
            let sod_absence_reason = opt_nonempty_str(t, "sod_absence_reason", &ctx)?;
            let applicability = ControlApplicability::parse(req_str(R, t, "applicability")?)?;
            let extract_rule = ControlExtractRule::parse(req_str(R, t, "extract_rule")?)?;
            let supported = req_bool(t, "supported", &ctx)?;
            let live_checker = req_str(R, t, "live_checker")?.to_string();
            validate_live_checker_syntax(&live_checker, &ctx)?;
            validate_sod_and_support(
                &ctx,
                supported,
                &sod_rules,
                sod_absence_reason.as_deref(),
                applicability,
                extract_rule,
            )?;
            rows.push(ControlKindRow {
                id,
                name,
                class,
                minted_by,
                scope,
                payloads,
                required_ops,
                sod_rules,
                sod_absence_reason,
                applicability,
                extract_rule,
                supported,
                live_checker,
            });
        }
        let mut reserved = Vec::new();
        for t in doc
            .arrays
            .get("reserved_control_kind")
            .unwrap_or(&Vec::new())
        {
            reserved.push(ReservedControlKind {
                id: id_of(t)?,
                name: req_str(R, t, "name")?.to_string(),
                holder: req_str(R, t, "holder")?.to_string(),
            });
        }
        if rows.is_empty() {
            return Err(invalid(R, "no control kinds"));
        }
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for (id, name) in rows
            .iter()
            .map(|r| (r.id, r.name.as_str()))
            .chain(reserved.iter().map(|r| (r.id, r.name.as_str())))
        {
            if !ids.insert(id) {
                return Err(invalid(R, format!("duplicate control kind id {id}")));
            }
            if !names.insert(name) {
                return Err(invalid(R, format!("duplicate control kind `{name}`")));
            }
        }
        if let Some((missing, _)) = (1u16..).zip(&ids).find(|(want, got)| want != *got) {
            return Err(invalid(
                R,
                format!("control kind ids are not dense from 1: {missing} is missing"),
            ));
        }
        Ok(Self { rows, reserved })
    }

    /// Cross-check every control kind against `ControlPayloads`, `SodPolicy`,
    /// and the closed capability-op vocabulary.
    pub fn validate_cross_refs(
        &self,
        payloads: &ControlPayloads,
        sod: &SodPolicy,
        registered_ops: &[&str],
    ) -> Result<(), RegistryError> {
        for row in &self.rows {
            let ctx = format!("control_kind `{}`", row.name);
            for op in &row.required_ops {
                if !registered_ops.contains(&op.as_str()) {
                    return Err(invalid(R, format!("{ctx}: unknown required_op `{op}`")));
                }
            }
            for payload_name in &row.payloads {
                let Some(payload) = payloads.by_name(payload_name) else {
                    return Err(invalid(
                        R,
                        format!("{ctx}: unregistered control payload `{payload_name}`"),
                    ));
                };
                if row.supported && !payload.supported {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: supported kind cannot reference unsupported payload `{payload_name}`"
                        ),
                    ));
                }
                if payload.scope != row.scope {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: scope `{}` disagrees with payload `{payload_name}` scope `{}`",
                            row.scope.as_str(),
                            payload.scope.as_str()
                        ),
                    ));
                }
                if !payload.allowed_classes.iter().any(|c| c == &row.class) {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: class `{}` is not in payload `{payload_name}` allowed_classes",
                            row.class
                        ),
                    ));
                }
            }
            for rule_name in &row.sod_rules {
                let Some(rule) = sod.rules.iter().find(|r| &r.name == rule_name) else {
                    return Err(invalid(
                        R,
                        format!("{ctx}: unknown sod_policy rule `{rule_name}`"),
                    ));
                };
                if rule.key.class != row.class {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: sod_policy rule `{rule_name}` governs `{}`, not `{}`",
                            rule.key.class, row.class
                        ),
                    ));
                }
                if let Some(op) = &rule.preparer_op
                    && !row.required_ops.iter().any(|req| req == op)
                {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: sod_policy rule `{rule_name}` requires op `{op}`, absent from `required_ops`"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn by_id(&self, id: u16) -> Option<&ControlKindRow> {
        self.rows.iter().find(|r| r.id == id)
    }

    pub fn by_name(&self, name: &str) -> Option<&ControlKindRow> {
        self.rows.iter().find(|r| r.name == name)
    }
}

// ---------------------------------------------------------------------------
// Control payload discriminants (plan §§4.2, 7.1, 8.1, Appendix A; fa-0hs4.18)
// ---------------------------------------------------------------------------

/// One registered `fa_model::ControlPayload` wire discriminant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPayloadRow {
    pub tag: u8,
    pub name: String,
    pub supported: bool,
    pub scope: ControlScope,
    pub allowed_classes: Vec<String>,
    pub arity: ControlArity,
    pub required_ops: Vec<String>,
    pub sod_rules: Vec<String>,
    pub sod_absence_reason: Option<String>,
    pub applicability: ControlApplicability,
    pub extract_rule: ControlExtractRule,
    pub live_checker: String,
}

/// A permanently reserved wire tag in `ControlPayload` (e.g. tag 12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedControlPayload {
    pub tag: u8,
    pub name: String,
    pub reason: String,
}

/// The `[[control_payload]]` and `[[reserved_control_payload]]` tables of
/// `entry_classes.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ControlPayloads {
    pub rows: Vec<ControlPayloadRow>,
    pub reserved: Vec<ReservedControlPayload>,
}

impl ControlPayloads {
    pub fn embedded(classes: &EntryClasses) -> Result<Self, RegistryError> {
        if EntryClasses::embedded_ref().is_ok_and(|embedded| embedded == classes) {
            static CACHE: OnceLock<Result<ControlPayloads, RegistryError>> = OnceLock::new();
            return CACHE
                .get_or_init(|| Self::parse(EntryClasses::embedded_ref()?, ENTRY_CLASSES))
                .clone();
        }
        Self::parse(classes, ENTRY_CLASSES)
    }

    /// Parse and validate all `[[control_payload]]` and
    /// `[[reserved_control_payload]]` rows. Tags across rows and reservations
    /// must be unique and dense from `0` through the maximum tag.
    pub fn parse(classes: &EntryClasses, text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        let tag_of = |t: &Table| -> Result<u8, RegistryError> {
            let tag = req_int(R, t, "tag")?;
            u8::try_from(tag)
                .map_err(|_| invalid(R, format!("control payload tag {tag} out of range")))
        };
        let mut rows = Vec::new();
        for t in doc.arrays.get("control_payload").unwrap_or(&Vec::new()) {
            let tag = tag_of(t)?;
            let name = req_str(R, t, "name")?.to_string();
            let ctx = format!("control_payload `{name}` (tag {tag})");
            let supported = req_bool(t, "supported", &ctx)?;
            let scope = ControlScope::parse(req_str(R, t, "scope")?)?;
            let allowed_classes = req_str_list(t, "allowed_classes", &ctx)?;
            if allowed_classes.is_empty() {
                return Err(invalid(
                    R,
                    format!("{ctx}: `allowed_classes` must be non-empty"),
                ));
            }
            let arity = ControlArity::parse(req_str(R, t, "arity")?)?;
            for class_name in &allowed_classes {
                let Some(class) = classes.by_name(class_name) else {
                    return Err(invalid(
                        R,
                        format!("{ctx}: unregistered class `{class_name}`"),
                    ));
                };
                match arity {
                    ControlArity::ControlZeroLegs => {
                        if class.kind != ClassKind::Control {
                            return Err(invalid(
                                R,
                                format!(
                                    "{ctx}: `control_zero_legs` allows only control classes, not `{class_name}`"
                                ),
                            ));
                        }
                    }
                    ControlArity::ResolutionReleaseZeroLegs => {
                        if class_name != "Resolution" {
                            return Err(invalid(
                                R,
                                format!(
                                    "{ctx}: `resolution_release_zero_legs` allows only `Resolution`, not `{class_name}`"
                                ),
                            ));
                        }
                    }
                }
            }
            match (scope, arity) {
                (ControlScope::Period, ControlArity::ControlZeroLegs) => {
                    if allowed_classes != ["PeriodControl"] {
                        return Err(invalid(
                            R,
                            format!(
                                "{ctx}: Period-scoped control payload must govern only `PeriodControl`"
                            ),
                        ));
                    }
                }
                (ControlScope::Book, ControlArity::ControlZeroLegs) => {
                    if allowed_classes.iter().any(|c| c == "PeriodControl") {
                        return Err(invalid(
                            R,
                            format!(
                                "{ctx}: Book-scoped control payload cannot include `PeriodControl`"
                            ),
                        ));
                    }
                }
                (ControlScope::DispositionDependent, ControlArity::ResolutionReleaseZeroLegs) => {
                    if allowed_classes != ["Resolution"] {
                        return Err(invalid(
                            R,
                            format!(
                                "{ctx}: disposition-dependent release must govern only `Resolution`"
                            ),
                        ));
                    }
                }
                (s, a) => {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: incompatible scope `{}` and arity `{}`",
                            s.as_str(),
                            a.as_str()
                        ),
                    ));
                }
            }
            let required_ops = req_str_list(t, "required_ops", &ctx)?;
            if required_ops.is_empty() {
                return Err(invalid(
                    R,
                    format!("{ctx}: `required_ops` must be non-empty"),
                ));
            }
            let sod_rules = req_str_list(t, "sod_rules", &ctx)?;
            let sod_absence_reason = opt_nonempty_str(t, "sod_absence_reason", &ctx)?;
            let applicability = ControlApplicability::parse(req_str(R, t, "applicability")?)?;
            let extract_rule = ControlExtractRule::parse(req_str(R, t, "extract_rule")?)?;
            let live_checker = req_str(R, t, "live_checker")?.to_string();
            validate_live_checker_syntax(&live_checker, &ctx)?;
            validate_sod_and_support(
                &ctx,
                supported,
                &sod_rules,
                sod_absence_reason.as_deref(),
                applicability,
                extract_rule,
            )?;
            rows.push(ControlPayloadRow {
                tag,
                name,
                supported,
                scope,
                allowed_classes,
                arity,
                required_ops,
                sod_rules,
                sod_absence_reason,
                applicability,
                extract_rule,
                live_checker,
            });
        }
        let mut reserved = Vec::new();
        for t in doc
            .arrays
            .get("reserved_control_payload")
            .unwrap_or(&Vec::new())
        {
            let tag = tag_of(t)?;
            let name = req_str(R, t, "name")?.to_string();
            let reason = req_str(R, t, "reason")?.to_string();
            if reason.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("reserved_control_payload `{name}` requires a non-empty `reason`"),
                ));
            }
            reserved.push(ReservedControlPayload { tag, name, reason });
        }
        if rows.is_empty() {
            return Err(invalid(R, "no control_payload rows"));
        }
        let mut tags = BTreeSet::new();
        let mut names = BTreeSet::new();
        for (tag, name) in rows
            .iter()
            .map(|r| (r.tag, r.name.as_str()))
            .chain(reserved.iter().map(|r| (r.tag, r.name.as_str())))
        {
            if !tags.insert(tag) {
                return Err(invalid(R, format!("duplicate control payload tag {tag}")));
            }
            if !names.insert(name) {
                return Err(invalid(R, format!("duplicate control payload `{name}`")));
            }
        }
        if let Some((missing, _)) = (0u8..).zip(&tags).find(|(want, got)| want != *got) {
            return Err(invalid(
                R,
                format!("control payload tags are not dense from 0: {missing} is missing"),
            ));
        }
        Ok(Self { rows, reserved })
    }

    /// Cross-check every control payload against `SodPolicy` and
    /// `registered_ops`, and verify that every control-class rule in
    /// `sod_policy.toml` is owned by at least one control payload.
    pub fn validate_cross_refs(
        &self,
        classes: &EntryClasses,
        sod: &SodPolicy,
        registered_ops: &[&str],
    ) -> Result<(), RegistryError> {
        let mut covered_sod_rules = BTreeSet::new();
        for row in &self.rows {
            let ctx = format!("control_payload `{}`", row.name);
            for op in &row.required_ops {
                if !registered_ops.contains(&op.as_str()) {
                    return Err(invalid(R, format!("{ctx}: unknown required_op `{op}`")));
                }
            }
            for rule_name in &row.sod_rules {
                let Some(rule) = sod.rules.iter().find(|r| &r.name == rule_name) else {
                    return Err(invalid(
                        R,
                        format!("{ctx}: unknown sod_policy rule `{rule_name}`"),
                    ));
                };
                if !row.allowed_classes.iter().any(|c| c == &rule.key.class) {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: sod_policy rule `{rule_name}` governs `{}`, not in `allowed_classes`",
                            rule.key.class
                        ),
                    ));
                }
                if let Some(op) = &rule.preparer_op
                    && !row.required_ops.iter().any(|req| req == op)
                {
                    return Err(invalid(
                        R,
                        format!(
                            "{ctx}: sod_policy rule `{rule_name}` requires op `{op}`, absent from `required_ops`"
                        ),
                    ));
                }
                covered_sod_rules.insert(rule_name.as_str());
            }
        }
        for rule in &sod.rules {
            if classes
                .by_name(&rule.key.class)
                .is_some_and(|c| c.kind == ClassKind::Control)
                && !covered_sod_rules.contains(rule.name.as_str())
            {
                return Err(invalid(
                    R,
                    format!(
                        "control sod_policy rule `{}` ({}) is not assigned to any `[[control_payload]]`",
                        rule.name, rule.key.class
                    ),
                ));
            }
        }
        Ok(())
    }

    pub fn by_tag(&self, tag: u8) -> Option<&ControlPayloadRow> {
        self.rows.iter().find(|r| r.tag == tag)
    }

    pub fn by_name(&self, name: &str) -> Option<&ControlPayloadRow> {
        self.rows.iter().find(|r| r.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Admissibility, CapabilityCaveats};

    #[test]
    fn every_control_discriminant_has_one_scope_authority_and_applicability_rule() {
        let classes = EntryClasses::embedded().expect("entry_classes.toml");
        let matrix = Admissibility::embedded(&classes).expect("admissibility.toml");
        let sod = SodPolicy::embedded(&classes, &matrix).expect("sod_policy.toml");
        let caveats = CapabilityCaveats::embedded().expect("capability_caveats.toml");
        let ops: Vec<&str> = caveats.ops.iter().map(|o| o.name.as_str()).collect();

        let kinds = ControlKinds::embedded(&classes).expect("control kinds");
        let payloads = ControlPayloads::embedded(&classes).expect("control payloads");
        payloads
            .validate_cross_refs(&classes, &sod, &ops)
            .expect("payload cross-refs");
        kinds
            .validate_cross_refs(&payloads, &sod, &ops)
            .expect("control kind cross-refs");

        // All 13 ControlPayload discriminants (0..=11, 13) + reserved tag 12.
        assert_eq!(payloads.rows.len(), 13);
        assert_eq!(payloads.reserved.len(), 1);
        assert_eq!(payloads.reserved[0].tag, 12);

        let pt = payloads.by_name("PeriodTransition").expect("tag 0");
        assert_eq!(pt.tag, 0);
        assert!(pt.supported);
        assert_eq!(pt.scope, ControlScope::Period);
        assert_eq!(pt.allowed_classes, ["PeriodControl"]);
        assert_eq!(pt.applicability, ControlApplicability::PeriodStateMachine);
        assert_eq!(pt.extract_rule, ControlExtractRule::PeriodOrControlExtract);

        let erasure = payloads.by_name("ErasureCut").expect("tag 9");
        assert_eq!(erasure.tag, 9);
        assert!(!erasure.supported);
        assert_eq!(erasure.scope, ControlScope::Book);
        assert!(erasure.sod_rules.is_empty());
        assert_eq!(
            erasure.sod_absence_reason.as_deref(),
            Some("unsupported_registered_absence_r_erase")
        );
        assert_eq!(
            erasure.applicability,
            ControlApplicability::UnsupportedRefused
        );
        assert_eq!(erasure.extract_rule, ControlExtractRule::UnsupportedRefused);

        let release = payloads.by_name("ReservationRelease").expect("tag 11");
        assert_eq!(release.tag, 11);
        assert!(release.supported);
        assert_eq!(release.scope, ControlScope::DispositionDependent);
        assert_eq!(release.arity, ControlArity::ResolutionReleaseZeroLegs);
        assert_eq!(release.allowed_classes, ["Resolution"]);
        assert!(release.sod_rules.is_empty());
        assert_eq!(
            release.sod_absence_reason.as_deref(),
            Some("admissibility_matrix_disposition_release")
        );
        assert_eq!(
            release.applicability,
            ControlApplicability::PendingTargetPeriodLaw
        );
        assert_eq!(
            release.extract_rule,
            ControlExtractRule::PostingPeriodFilter
        );

        let principal_key = kinds.by_name("principal_key").expect("kind 20");
        assert_eq!(principal_key.scope, ControlScope::Book);
        assert!(principal_key.sod_rules.is_empty());
        assert_eq!(
            principal_key.sod_absence_reason.as_deref(),
            Some("principal_key_proof_of_possession_and_chain_endorsement")
        );

        // Planted negatives: missing vs intentional absence, unsupported claims,
        // dense tag gaps, scope violations, and cross-ref failures must all fail.
        for (mutated, expected_substr) in [
            (
                ENTRY_CLASSES.replacen(
                    "sod_absence_reason = \"principal_key_proof_of_possession_and_chain_endorsement\"\n",
                    "",
                    1,
                ),
                "empty `sod_rules` without explicit `sod_absence_reason`",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "sod_rules = [\"time-tick\"]\n",
                    "sod_rules = [\"time-tick\"]\nsod_absence_reason = \"bogus\"\n",
                    1,
                ),
                "`sod_absence_reason` is forbidden when `sod_rules` is non-empty",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "name = \"period_transition\"\nclass = \"PeriodControl\"\nminted_by = \"fa-journal period::transition_proposal\"\nscope = \"period\"",
                    "name = \"period_transition\"\nclass = \"PeriodControl\"\nminted_by = \"fa-journal period::transition_proposal\"\nscope = \"book\"",
                    1,
                ),
                "PeriodControl requires scope `period`",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "name = \"time_tick\"\nclass = \"TimeControl\"\nminted_by = \"fa-journal sweep::tick_proposal\"\nscope = \"book\"",
                    "name = \"time_tick\"\nclass = \"TimeControl\"\nminted_by = \"fa-journal sweep::tick_proposal\"\nscope = \"period\"",
                    1,
                ),
                "is a Book-scoped control",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "live_checker = \"crates/fa-journal/src/sweep.rs::record_tick\"",
                    "live_checker = \"sweep::record_tick\"",
                    1,
                ),
                "malformed `live_checker` `sweep::record_tick`",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "live_checker = \"crates/fa-journal/src/sweep.rs::record_tick\"",
                    "live_checker = \"record_tick\"",
                    1,
                ),
                "`live_checker` must be `<path>.rs::<symbol>`",
            ),
        ] {
            let err = ControlKinds::parse(&classes, &mutated)
                .expect_err(expected_substr)
                .to_string();
            assert!(err.contains(expected_substr), "{expected_substr}: {err}");
        }

        for (mutated, expected_substr) in [
            (
                ENTRY_CLASSES.replacen(
                    "name = \"ErasureCut\"\nsupported = false\nscope = \"book\"\nallowed_classes = [\"PolicyControl\"]\narity = \"control_zero_legs\"\nrequired_ops = [\"erase\"]\nsod_rules = []\nsod_absence_reason = \"unsupported_registered_absence_r_erase\"\napplicability = \"unsupported_refused\"",
                    "name = \"ErasureCut\"\nsupported = false\nscope = \"book\"\nallowed_classes = [\"PolicyControl\"]\narity = \"control_zero_legs\"\nrequired_ops = [\"erase\"]\nsod_rules = []\nsod_absence_reason = \"unsupported_registered_absence_r_erase\"\napplicability = \"known_at_prefix_state\"",
                    1,
                ),
                "unsupported control must declare `unsupported_refused`",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "name = \"ImportRun\"\nsupported = true\nscope = \"book\"\nallowed_classes = [\"ImportControl\"]\narity = \"control_zero_legs\"\nrequired_ops = [\"post\"]\nsod_rules = [\"import-run\"]\napplicability = \"known_at_prefix_state\"",
                    "name = \"ImportRun\"\nsupported = true\nscope = \"book\"\nallowed_classes = [\"ImportControl\"]\narity = \"control_zero_legs\"\nrequired_ops = [\"post\"]\nsod_rules = [\"import-run\"]\napplicability = \"unsupported_refused\"",
                    1,
                ),
                "supported control cannot declare `unsupported_refused`",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "[[reserved_control_payload]]\ntag = 12\nname = \"reserved_tag_12\"\nreason = \"wire tag skipped before ImportRun (tag 13); permanently reserved for canonical wire stability\"\n",
                    "",
                    1,
                ),
                "not dense from 0: 12 is missing",
            ),
            (
                ENTRY_CLASSES.replacen(
                    "sod_absence_reason = \"admissibility_matrix_disposition_release\"\n",
                    "",
                    1,
                ),
                "empty `sod_rules` without explicit `sod_absence_reason`",
            ),
        ] {
            let err = ControlPayloads::parse(&classes, &mutated)
                .expect_err(expected_substr)
                .to_string();
            assert!(err.contains(expected_substr), "{expected_substr}: {err}");
        }

        // Cross-reference negatives: referencing an unsupported payload, an
        // unknown op, or dropping a control sod_policy rule from payloads.
        let mut bad_kinds = kinds.clone();
        bad_kinds.rows[2].payloads.push("ErasureCut".to_string());
        let err = bad_kinds
            .validate_cross_refs(&payloads, &sod, &ops)
            .expect_err("supported kind referencing unsupported payload")
            .to_string();
        assert!(err.contains("unsupported payload `ErasureCut`"), "{err}");

        let mut bad_op = payloads.clone();
        bad_op.rows[0].required_ops.push("invented_op".to_string());
        let err = bad_op
            .validate_cross_refs(&classes, &sod, &ops)
            .expect_err("unknown op")
            .to_string();
        assert!(err.contains("unknown required_op `invented_op`"), "{err}");

        let mut uncovered_sod = payloads.clone();
        let time_tick_payload = uncovered_sod
            .rows
            .iter_mut()
            .find(|r| r.name == "TimeTick")
            .expect("TimeTick");
        time_tick_payload.sod_rules.clear();
        time_tick_payload.sod_absence_reason = Some("planted_omission".to_string());
        let err = uncovered_sod
            .validate_cross_refs(&classes, &sod, &ops)
            .expect_err("uncovered control sod rule")
            .to_string();
        assert!(err.contains("control sod_policy rule `time-tick`"), "{err}");
    }
}
