//! `lot_laws.toml`, `conversion_laws.toml`, and `supersession_kinds.toml`
//! G0 registries.

use std::collections::BTreeSet;

use super::{
    CONVERSION_LAWS_TOML, LOT_LAWS_TOML, SUPERSESSION_KINDS_TOML, opt_str_field, req_bool,
    req_str_vec,
};
use crate::{RegistryError, invalid, load, req_int, req_str};

// ---------------------------------------------------------------------------
// lot_laws.toml (plan §6.5, §0.4 decision 5; bead fa-2ly)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotLawRow {
    pub id: u16,
    pub version: u16,
    pub name: String,
    pub ordering: String,
    pub cost_method: String,
    pub rounding_law: String,
    pub admitted_regimes: Vec<String>,
    pub refused_regimes: Vec<String>,
    pub refusal_citation: Option<String>,
    pub citation: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfrsRuleRow {
    pub id: String,
    pub domain: String,
    pub rule: String,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LotLaws {
    pub laws: Vec<LotLawRow>,
    pub ifrs_rules: Vec<IfrsRuleRow>,
}

impl LotLaws {
    pub fn embedded() -> Result<Self, RegistryError> {
        static CACHE: std::sync::OnceLock<Result<LotLaws, RegistryError>> =
            std::sync::OnceLock::new();
        CACHE.get_or_init(|| Self::parse(LOT_LAWS_TOML)).clone()
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        const R: &str = "lot_laws.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }
        let rounding_laws: BTreeSet<String> = crate::rounding_laws_embedded()?
            .into_iter()
            .map(|r| r.name)
            .collect();
        let allowed_regimes: BTreeSet<&str> = BTreeSet::from(["US-GAAP", "US-TAX", "IFRS"]);

        let mut laws = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        for t in doc.arrays.get("law").into_iter().flatten() {
            let id = u16::try_from(req_int(R, t, "id")?)
                .map_err(|_| invalid(R, "law id out of u16 range"))?;
            let version = u16::try_from(req_int(R, t, "version")?)
                .map_err(|_| invalid(R, "law version out of u16 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            if id == 0 || version == 0 || !seen_ids.insert(id) {
                return Err(invalid(
                    R,
                    format!("duplicate or zero lot law id/version ({id}, v{version})"),
                ));
            }
            if !seen_names.insert(name.clone()) {
                return Err(invalid(R, format!("duplicate lot law `{name}`")));
            }
            let ordering = req_str(R, t, "ordering")?.to_string();
            let cost_method = req_str(R, t, "cost_method")?.to_string();
            if !matches!(
                cost_method.as_str(),
                "lot_proportional" | "pooled_weighted_average"
            ) {
                return Err(invalid(
                    R,
                    format!("{name}: unknown cost_method `{cost_method}`"),
                ));
            }
            let rounding_law = req_str(R, t, "rounding_law")?.to_string();
            if !rounding_laws.contains(&rounding_law) {
                return Err(invalid(
                    R,
                    format!("{name}: unregistered rounding_law `{rounding_law}`"),
                ));
            }
            let admitted_regimes = req_str_vec(R, t, "admitted_regimes")?;
            let refused_regimes = req_str_vec(R, t, "refused_regimes")?;
            if admitted_regimes.is_empty() {
                return Err(invalid(
                    R,
                    format!("{name}: admitted_regimes must not be empty"),
                ));
            }
            for r in admitted_regimes.iter().chain(&refused_regimes) {
                if !allowed_regimes.contains(r.as_str()) {
                    return Err(invalid(R, format!("{name}: unknown regime `{r}`")));
                }
            }
            for r in &admitted_regimes {
                if refused_regimes.contains(r) {
                    return Err(invalid(
                        R,
                        format!("{name}: regime `{r}` is both admitted and refused"),
                    ));
                }
            }
            let refusal_citation = opt_str_field(R, t, "refusal_citation")?;
            if !refused_regimes.is_empty() && refusal_citation.is_none() {
                return Err(invalid(
                    R,
                    format!("{name}: refused_regimes requires `refusal_citation`"),
                ));
            }
            if name == "LIFO" {
                if !refused_regimes.iter().any(|r| r == "IFRS") {
                    return Err(invalid(R, "LIFO must refuse regime `IFRS` per IAS 2.25"));
                }
                if !refusal_citation
                    .as_deref()
                    .is_some_and(|c| c.contains("IAS 2.25"))
                {
                    return Err(invalid(R, "LIFO refusal_citation must cite IAS 2.25"));
                }
            }
            laws.push(LotLawRow {
                id,
                version,
                name,
                ordering,
                cost_method,
                rounding_law,
                admitted_regimes,
                refused_regimes,
                refusal_citation,
                citation: req_str(R, t, "citation")?.to_string(),
            });
        }
        for required in ["FIFO", "LIFO", "SpecificId", "WeightedAverage"] {
            if !seen_names.contains(required) {
                return Err(invalid(R, format!("missing required lot law `{required}`")));
            }
        }

        let mut ifrs_rules = Vec::new();
        let mut seen_ifrs = BTreeSet::new();
        for t in doc.arrays.get("ifrs_rule").into_iter().flatten() {
            let id = req_str(R, t, "id")?.to_string();
            if !seen_ifrs.insert(id.clone()) {
                return Err(invalid(R, format!("duplicate ifrs_rule `{id}`")));
            }
            let status = req_str(R, t, "status")?.to_string();
            if !matches!(status.as_str(), "enforced" | "registered") {
                return Err(invalid(
                    R,
                    format!("{id}: status `{status}` must be `enforced` or `registered`"),
                ));
            }
            ifrs_rules.push(IfrsRuleRow {
                id,
                domain: req_str(R, t, "domain")?.to_string(),
                rule: req_str(R, t, "rule")?.to_string(),
                status,
            });
        }
        for required_ifrs in ["IAS-2.25", "IAS-29", "IAS-1.40A", "IAS-21"] {
            if !seen_ifrs.contains(required_ifrs) {
                return Err(invalid(
                    R,
                    format!("missing required §0.4 decision 5 IFRS rule `{required_ifrs}`"),
                ));
            }
        }

        Ok(Self { laws, ifrs_rules })
    }

    pub fn by_name(&self, name: &str) -> Option<&LotLawRow> {
        self.laws.iter().find(|l| l.name == name)
    }
}

// ---------------------------------------------------------------------------
// conversion_laws.toml (plan §6.5; bead fa-2ly)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionLawRow {
    pub id: u16,
    pub version: u16,
    pub name: String,
    pub kind: String,
    pub from_code: String,
    pub from_scale: u8,
    pub to_code: String,
    pub to_scale: u8,
    pub numerator: String,
    pub denominator: String,
    pub rounding_law: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionLaws {
    pub implicit_conversion: String,
    pub rows: Vec<ConversionLawRow>,
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

impl ConversionLaws {
    pub fn embedded() -> Result<Self, RegistryError> {
        static CACHE: std::sync::OnceLock<Result<ConversionLaws, RegistryError>> =
            std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| Self::parse(CONVERSION_LAWS_TOML))
            .clone()
    }

    pub fn parse(text: &str) -> Result<Self, RegistryError> {
        const R: &str = "conversion_laws.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }
        let implicit_conversion = req_str(R, &doc.root, "implicit_conversion")?.to_string();
        if implicit_conversion != "forbidden" {
            return Err(invalid(
                R,
                format!(
                    "implicit_conversion must be `forbidden` (plan §6.5), found `{implicit_conversion}`"
                ),
            ));
        }
        let rounding_laws: BTreeSet<String> = crate::rounding_laws_embedded()?
            .into_iter()
            .map(|r| r.name)
            .collect();

        let mut rows = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        for t in doc.arrays.get("conversion_law").into_iter().flatten() {
            let id = u16::try_from(req_int(R, t, "id")?)
                .map_err(|_| invalid(R, "conversion_law id out of u16 range"))?;
            let version = u16::try_from(req_int(R, t, "version")?)
                .map_err(|_| invalid(R, "conversion_law version out of u16 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            if id == 0 || version == 0 || !seen_ids.insert(id) {
                return Err(invalid(
                    R,
                    format!("duplicate or zero conversion_law id/version ({id}, v{version})"),
                ));
            }
            if !seen_names.insert(name.clone()) {
                return Err(invalid(R, format!("duplicate conversion_law `{name}`")));
            }
            let kind = req_str(R, t, "kind")?.to_string();
            if !matches!(
                kind.as_str(),
                "unit_conversion" | "scale_migration" | "split_adjustment"
            ) {
                return Err(invalid(R, format!("{name}: unknown kind `{kind}`")));
            }
            let from_code = req_str(R, t, "from_code")?.to_string();
            let from_scale = u8::try_from(req_int(R, t, "from_scale")?)
                .map_err(|_| invalid(R, "from_scale out of u8 range"))?;
            let to_code = req_str(R, t, "to_code")?.to_string();
            let to_scale = u8::try_from(req_int(R, t, "to_scale")?)
                .map_err(|_| invalid(R, "to_scale out of u8 range"))?;
            if from_scale > 38 || to_scale > 38 {
                return Err(invalid(R, format!("{name}: scale exceeds 38")));
            }
            let numerator = req_str(R, t, "numerator")?.to_string();
            let denominator = req_str(R, t, "denominator")?.to_string();
            let num: u128 = numerator.parse().map_err(|_| {
                invalid(
                    R,
                    format!("{name}: numerator `{numerator}` is not a positive u128"),
                )
            })?;
            let den: u128 = denominator.parse().map_err(|_| {
                invalid(
                    R,
                    format!("{name}: denominator `{denominator}` is not a positive u128"),
                )
            })?;
            if num == 0 || den == 0 {
                return Err(invalid(
                    R,
                    format!("{name}: numerator and denominator must be positive"),
                ));
            }
            if gcd_u128(num, den) != 1 {
                return Err(invalid(
                    R,
                    format!("{name}: rational factor {num}/{den} is not reduced to coprime terms"),
                ));
            }
            let rounding_law = req_str(R, t, "rounding_law")?.to_string();
            if !rounding_laws.contains(&rounding_law) {
                return Err(invalid(
                    R,
                    format!("{name}: unregistered rounding_law `{rounding_law}`"),
                ));
            }
            rows.push(ConversionLawRow {
                id,
                version,
                name,
                kind,
                from_code,
                from_scale,
                to_code,
                to_scale,
                numerator,
                denominator,
                rounding_law,
            });
        }
        if rows.is_empty() {
            return Err(invalid(R, "expected at least one [[conversion_law]] row"));
        }
        Ok(Self {
            implicit_conversion,
            rows,
        })
    }

    pub fn by_name(&self, name: &str) -> Option<&ConversionLawRow> {
        self.rows.iter().find(|r| r.name == name)
    }

    pub fn for_pair(&self, from_code: &str, to_code: &str) -> Vec<&ConversionLawRow> {
        self.rows
            .iter()
            .filter(|r| r.from_code == from_code && r.to_code == to_code)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// supersession_kinds.toml (plan §8.1, §8.2, FA-INV-08.net-law, FA-INV-08.replacement-paired; bead fa-oz3)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupersessionKindRow {
    pub tag: u8,
    pub name: String,
    pub netting_law: String,
    pub entry_class: String,
    pub requires_reason: bool,
    pub requires_case: bool,
    pub paired_with: String,
    pub statement: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReversalTargetClassRow {
    pub class: String,
    pub reversible: String,
    pub why: String,
    pub corrective_route: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupersessionKinds {
    pub kinds: Vec<SupersessionKindRow>,
    pub target_classes: Vec<ReversalTargetClassRow>,
}

const VALID_NETTING_LAWS: &[&str] = &[
    "negation",
    "paired_replacement",
    "partial_reclassification",
    "delta",
    "two_phase_resolution",
];

const EXPECTED_SUPERSESSION_KINDS: &[(u8, &str)] = &[
    (1, "Reverses"),
    (2, "Replaces"),
    (3, "Reclassifies"),
    (4, "Revises"),
    (5, "Restates"),
    (6, "Resolves"),
];

impl SupersessionKinds {
    pub fn embedded(classes: &crate::EntryClasses) -> Result<Self, RegistryError> {
        if crate::EntryClasses::embedded_ref().is_ok_and(|embedded| embedded == classes) {
            static CACHE: std::sync::OnceLock<Result<SupersessionKinds, RegistryError>> =
                std::sync::OnceLock::new();
            return CACHE
                .get_or_init(|| {
                    Self::parse(
                        SUPERSESSION_KINDS_TOML,
                        crate::EntryClasses::embedded_ref()?,
                    )
                })
                .clone();
        }
        Self::parse(SUPERSESSION_KINDS_TOML, classes)
    }

    pub fn parse(text: &str, classes: &crate::EntryClasses) -> Result<Self, RegistryError> {
        const R: &str = "supersession_kinds.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }

        let mut kinds = Vec::new();
        let mut seen_tags = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        for t in doc
            .arrays
            .get("kind")
            .ok_or_else(|| invalid(R, "missing [[kind]]"))?
        {
            let tag = u8::try_from(req_int(R, t, "tag")?)
                .map_err(|_| invalid(R, "kind tag out of u8 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            let netting_law = req_str(R, t, "netting_law")?.to_string();
            let entry_class = req_str(R, t, "entry_class")?.to_string();
            let requires_reason = req_bool(R, t, "requires_reason")?;
            let requires_case = req_bool(R, t, "requires_case")?;
            let paired_with = req_str(R, t, "paired_with")?.to_string();
            let statement = req_str(R, t, "statement")?.to_string();

            if !seen_tags.insert(tag) {
                return Err(invalid(R, format!("duplicate kind tag {tag}")));
            }
            if !seen_names.insert(name.clone()) {
                return Err(invalid(R, format!("duplicate kind `{name}`")));
            }
            if !VALID_NETTING_LAWS.contains(&netting_law.as_str()) {
                return Err(invalid(
                    R,
                    format!(
                        "FA-INV-08.net-law violation on `{name}`: unknown netting_law `{netting_law}`"
                    ),
                ));
            }
            if classes.by_name(&entry_class).is_none() {
                return Err(invalid(
                    R,
                    format!("`{name}` cites unknown entry_class `{entry_class}`"),
                ));
            }
            if name == "Replaces" {
                if paired_with != "Reverses" || netting_law != "paired_replacement" {
                    return Err(invalid(
                        R,
                        "FA-INV-08.replacement-paired violation: `Replaces` must set `paired_with = \"Reverses\"` and `netting_law = \"paired_replacement\"`",
                    ));
                }
            } else if paired_with != "none" {
                return Err(invalid(
                    R,
                    format!("`{name}` has unexpected paired_with `{paired_with}`"),
                ));
            }
            if matches!(name.as_str(), "Revises" | "Restates") && !requires_case {
                return Err(invalid(
                    R,
                    format!("`{name}` must require a RestatementCase (`requires_case = true`)"),
                ));
            }
            if statement.trim().is_empty() {
                return Err(invalid(R, format!("`{name}` requires non-empty statement")));
            }
            kinds.push(SupersessionKindRow {
                tag,
                name,
                netting_law,
                entry_class,
                requires_reason,
                requires_case,
                paired_with,
                statement,
            });
        }

        if kinds.len() != EXPECTED_SUPERSESSION_KINDS.len() {
            return Err(invalid(
                R,
                format!(
                    "expected {} [[kind]] rows, found {}",
                    EXPECTED_SUPERSESSION_KINDS.len(),
                    kinds.len()
                ),
            ));
        }
        for (expected_tag, expected_name) in EXPECTED_SUPERSESSION_KINDS {
            let Some(k) = kinds.iter().find(|r| r.tag == *expected_tag) else {
                return Err(invalid(
                    R,
                    format!("missing supersession kind tag {expected_tag} (`{expected_name}`)"),
                ));
            };
            if k.name != *expected_name {
                return Err(invalid(
                    R,
                    format!(
                        "tag {expected_tag} must be `{expected_name}`, found `{}`",
                        k.name
                    ),
                ));
            }
        }

        let mut target_classes = Vec::new();
        let mut seen_targets = BTreeSet::new();
        for t in doc
            .arrays
            .get("target_class")
            .ok_or_else(|| invalid(R, "missing [[target_class]]"))?
        {
            let class = req_str(R, t, "class")?.to_string();
            let reversible = req_str(R, t, "reversible")?.to_string();
            let why = req_str(R, t, "why")?.to_string();
            let corrective_route = req_str(R, t, "corrective_route")?.to_string();
            if !seen_targets.insert(class.clone()) {
                return Err(invalid(R, format!("duplicate [[target_class]] `{class}`")));
            }
            if !matches!(
                reversible.as_str(),
                "yes" | "posts_only" | "finalized_run" | "no"
            ) {
                return Err(invalid(
                    R,
                    format!("`{class}`: invalid reversible value `{reversible}`"),
                ));
            }
            let Some(class_def) = classes.by_name(&class) else {
                return Err(invalid(
                    R,
                    format!("[[target_class]] cites unknown entry class `{class}`"),
                ));
            };
            if class_def.kind == crate::ClassKind::Control && reversible != "no" {
                return Err(invalid(
                    R,
                    format!("control class `{class}` cannot be reversible (`{reversible}`)"),
                ));
            }
            if why.trim().is_empty() || corrective_route.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("`{class}` requires non-empty `why` and `corrective_route`"),
                ));
            }
            target_classes.push(ReversalTargetClassRow {
                class,
                reversible,
                why,
                corrective_route,
            });
        }

        for c in &classes.rows {
            if !seen_targets.contains(&c.name) {
                return Err(invalid(
                    R,
                    format!(
                        "missing [[target_class]] row for entry class `{}` (plan §8.2 totality)",
                        c.name
                    ),
                ));
            }
        }

        Ok(Self {
            kinds,
            target_classes,
        })
    }

    pub fn by_name(&self, name: &str) -> Option<&SupersessionKindRow> {
        self.kinds.iter().find(|k| k.name == name)
    }

    pub fn by_tag(&self, tag: u8) -> Option<&SupersessionKindRow> {
        self.kinds.iter().find(|k| k.tag == tag)
    }

    pub fn target_class(&self, class: &str) -> Option<&ReversalTargetClassRow> {
        self.target_classes.iter().find(|r| r.class == class)
    }
}
