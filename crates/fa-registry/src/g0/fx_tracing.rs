//! `tracing_laws.toml` and `fx_laws.toml` G0 registries.

use std::collections::BTreeSet;

use super::{FX_LAWS_TOML, TRACING_LAWS_TOML, req_bool, req_str_vec};
use crate::{RegistryError, invalid, load, req_int, req_str};

// ---------------------------------------------------------------------------
// tracing_laws.toml (plan §11.5, bead fa-j5ng)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracingLawRow {
    pub id: u8,
    pub code: String,
    pub procedure_single: String,
    pub procedure_network: String,
    pub name: String,
    pub citation: String,
    pub presumption: String,
    pub supports_replenishment: bool,
    pub rounding_law: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntradayOrderRow {
    pub tag: u8,
    pub name: String,
    pub status: String,
    pub meaning: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplenishmentModeRow {
    pub tag: u8,
    pub name: String,
    pub status: String,
    pub meaning: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TracingLaws {
    pub laws: Vec<TracingLawRow>,
    pub intraday_orders: Vec<IntradayOrderRow>,
    pub replenishment_modes: Vec<ReplenishmentModeRow>,
}

const EXPECTED_TRACING_LAWS: &[(u8, &str, &str, &str)] = &[
    (1, "libr", "trace.libr", "trace.network_libr"),
    (2, "fifo", "trace.fifo", "trace.network_fifo"),
    (3, "lifo", "trace.lifo", "trace.network_lifo"),
    (4, "pro_rata", "trace.pro_rata", "trace.network_pro_rata"),
    (
        5,
        "restitution_order",
        "trace.restitution_order",
        "trace.restitution_order",
    ),
];

impl TracingLaws {
    pub fn embedded(procedures: &crate::procedures::Procedures) -> Result<Self, RegistryError> {
        Self::parse(TRACING_LAWS_TOML, procedures)
    }

    pub fn parse(
        text: &str,
        procedures: &crate::procedures::Procedures,
    ) -> Result<Self, RegistryError> {
        const R: &str = "tracing_laws.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }

        let mut laws = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        for t in doc
            .arrays
            .get("law")
            .ok_or_else(|| invalid(R, "missing [[law]]"))?
        {
            let id = u8::try_from(req_int(R, t, "id")?)
                .map_err(|_| invalid(R, "law id out of u8 range"))?;
            let code = req_str(R, t, "code")?.to_string();
            let procedure_single = req_str(R, t, "procedure_single")?.to_string();
            let procedure_network = req_str(R, t, "procedure_network")?.to_string();
            let name = req_str(R, t, "name")?.to_string();
            let citation = req_str(R, t, "citation")?.to_string();
            let presumption = req_str(R, t, "presumption")?.to_string();
            let supports_replenishment = req_bool(R, t, "supports_replenishment")?;
            let rounding_law = req_str(R, t, "rounding_law")?.to_string();

            if !seen_ids.insert(id) {
                return Err(invalid(R, format!("duplicate tracing law id `{id}`")));
            }
            if !seen_codes.insert(code.clone()) {
                return Err(invalid(R, format!("duplicate tracing law code `{code}`")));
            }
            if procedures.get(&procedure_single).is_none() {
                return Err(invalid(
                    R,
                    format!(
                        "`{code}`: procedure_single `{procedure_single}` is not registered in procedures.toml"
                    ),
                ));
            }
            if procedures.get(&procedure_network).is_none() {
                return Err(invalid(
                    R,
                    format!(
                        "`{code}`: procedure_network `{procedure_network}` is not registered in procedures.toml"
                    ),
                ));
            }
            if !matches!(
                presumption.as_str(),
                "clean_dissipated_first"
                    | "oldest_drawn_first"
                    | "newest_drawn_first"
                    | "proportional_co_mingled_pool"
                    | "parameterized_by_order"
            ) {
                return Err(invalid(
                    R,
                    format!("`{code}`: unknown presumption `{presumption}`"),
                ));
            }
            if rounding_law != "LargestRemainder" {
                return Err(invalid(
                    R,
                    format!(
                        "`{code}`: rounding_law must be `LargestRemainder` (got `{rounding_law}`)"
                    ),
                ));
            }
            if name.trim().is_empty() || citation.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("`{code}` requires non-empty `name` and `citation`"),
                ));
            }
            laws.push(TracingLawRow {
                id,
                code,
                procedure_single,
                procedure_network,
                name,
                citation,
                presumption,
                supports_replenishment,
                rounding_law,
            });
        }

        if laws.len() != EXPECTED_TRACING_LAWS.len() {
            return Err(invalid(
                R,
                format!(
                    "expected {} [[law]] rows, found {}",
                    EXPECTED_TRACING_LAWS.len(),
                    laws.len()
                ),
            ));
        }
        for (exp_id, exp_code, exp_single, exp_net) in EXPECTED_TRACING_LAWS {
            let Some(row) = laws.iter().find(|r| r.id == *exp_id) else {
                return Err(invalid(
                    R,
                    format!("missing tracing law id {exp_id} (`{exp_code}`)"),
                ));
            };
            if row.code != *exp_code
                || row.procedure_single != *exp_single
                || row.procedure_network != *exp_net
            {
                return Err(invalid(
                    R,
                    format!(
                        "tracing law id {exp_id} must map `{exp_code}` -> ({exp_single}, {exp_net})"
                    ),
                ));
            }
        }

        let mut intraday_orders = Vec::new();
        let mut seen_order_tags = BTreeSet::new();
        let mut seen_order_names = BTreeSet::new();
        for t in doc
            .arrays
            .get("intraday_order")
            .ok_or_else(|| invalid(R, "missing [[intraday_order]]"))?
        {
            let tag = u8::try_from(req_int(R, t, "tag")?)
                .map_err(|_| invalid(R, "intraday_order tag out of u8 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            let status = req_str(R, t, "status")?.to_string();
            let meaning = req_str(R, t, "meaning")?.to_string();
            if !seen_order_tags.insert(tag) {
                return Err(invalid(R, format!("duplicate intraday_order tag `{tag}`")));
            }
            if !seen_order_names.insert(name.clone()) {
                return Err(invalid(
                    R,
                    format!("duplicate intraday_order name `{name}`"),
                ));
            }
            if !matches!(status.as_str(), "live" | "reserved") {
                return Err(invalid(
                    R,
                    format!("intraday_order `{name}`: invalid status `{status}`"),
                ));
            }
            if name.trim().is_empty() || meaning.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("intraday_order tag {tag} requires non-empty name and meaning"),
                ));
            }
            intraday_orders.push(IntradayOrderRow {
                tag,
                name,
                status,
                meaning,
            });
        }
        if intraday_orders.len() != 4 {
            return Err(invalid(
                R,
                format!(
                    "expected 4 [[intraday_order]] rows, found {}",
                    intraday_orders.len()
                ),
            ));
        }

        let mut replenishment_modes = Vec::new();
        let mut seen_rep_tags = BTreeSet::new();
        let mut seen_rep_names = BTreeSet::new();
        for t in doc
            .arrays
            .get("replenishment_mode")
            .ok_or_else(|| invalid(R, "missing [[replenishment_mode]]"))?
        {
            let tag = u8::try_from(req_int(R, t, "tag")?)
                .map_err(|_| invalid(R, "replenishment_mode tag out of u8 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            let status = req_str(R, t, "status")?.to_string();
            let meaning = req_str(R, t, "meaning")?.to_string();
            if !seen_rep_tags.insert(tag) {
                return Err(invalid(
                    R,
                    format!("duplicate replenishment_mode tag `{tag}`"),
                ));
            }
            if !seen_rep_names.insert(name.clone()) {
                return Err(invalid(
                    R,
                    format!("duplicate replenishment_mode name `{name}`"),
                ));
            }
            if !matches!(status.as_str(), "live" | "reserved") {
                return Err(invalid(
                    R,
                    format!("replenishment_mode `{name}`: invalid status `{status}`"),
                ));
            }
            if name.trim().is_empty() || meaning.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("replenishment_mode tag {tag} requires non-empty name and meaning"),
                ));
            }
            replenishment_modes.push(ReplenishmentModeRow {
                tag,
                name,
                status,
                meaning,
            });
        }
        if replenishment_modes.len() != 2 {
            return Err(invalid(
                R,
                format!(
                    "expected 2 [[replenishment_mode]] rows, found {}",
                    replenishment_modes.len()
                ),
            ));
        }

        Ok(Self {
            laws,
            intraday_orders,
            replenishment_modes,
        })
    }

    pub fn by_code(&self, code: &str) -> Option<&TracingLawRow> {
        self.laws.iter().find(|r| r.code == code)
    }
}

// ---------------------------------------------------------------------------
// fx_laws.toml (plan §5.2, §5.7, §6.4; FA-INV-01, FA-INV-04; bead fa-s3c)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxLawRow {
    pub id: u16,
    pub version: u16,
    pub code: String,
    pub name: String,
    pub rate_purpose: String,
    pub date_selector: String,
    pub rounding_law: String,
    pub residual_mode: String,
    pub admitted_classes: Vec<String>,
    pub status: String,
    pub standard_ref: String,
    pub meaning: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationDifferenceKindRow {
    pub tag: u8,
    pub name: String,
    pub requires_conversion_account: bool,
    pub status: String,
    pub meaning: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FxLaws {
    pub ad_hoc_rate_admission: String,
    pub residual_bound_law: String,
    pub realized_fx_mode: String,
    pub laws: Vec<FxLawRow>,
    pub application_difference_kinds: Vec<ApplicationDifferenceKindRow>,
    /// The `[item_revaluation_reversal]` profile is present: the exact
    /// Reversal of a PeriodEndItemRevaluation is admitted while it is the
    /// latest effect on every item it valued (fa-pen1). Law 9's own row stays
    /// Revaluation-only.
    pub item_revaluation_reversal: bool,
}

impl FxLaws {
    pub fn embedded(classes: &crate::EntryClasses) -> Result<Self, RegistryError> {
        if crate::EntryClasses::embedded_ref().is_ok_and(|embedded| embedded == classes) {
            static CACHE: std::sync::OnceLock<Result<FxLaws, RegistryError>> =
                std::sync::OnceLock::new();
            return CACHE
                .get_or_init(|| Self::parse(FX_LAWS_TOML, crate::EntryClasses::embedded_ref()?))
                .clone();
        }
        Self::parse(FX_LAWS_TOML, classes)
    }

    pub fn parse(text: &str, classes: &crate::EntryClasses) -> Result<Self, RegistryError> {
        const R: &str = "fx_laws.toml";
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }
        let ad_hoc_rate_admission = req_str(R, &doc.root, "ad_hoc_rate_admission")?.to_string();
        if ad_hoc_rate_admission != "forbidden" {
            return Err(invalid(
                R,
                format!("ad_hoc_rate_admission must be `forbidden`, got `{ad_hoc_rate_admission}`"),
            ));
        }
        let residual_bound_law = req_str(R, &doc.root, "residual_bound_law")?.to_string();
        if residual_bound_law != "strictly_less_than_one_base_minor_unit_times_foreign_leg_count" {
            return Err(invalid(
                R,
                format!("invalid residual_bound_law `{residual_bound_law}`"),
            ));
        }
        let realized_fx_mode = req_str(R, &doc.root, "realized_fx_mode")?.to_string();
        if realized_fx_mode != "paired_conversion_account" {
            return Err(invalid(
                R,
                format!(
                    "realized_fx_mode must be `paired_conversion_account`, got `{realized_fx_mode}`"
                ),
            ));
        }

        let valid_rounding = [
            "HalfEven",
            "HalfUp",
            "HalfDown",
            "HalfAwayFromZero",
            "Floor",
            "Ceiling",
            "Truncate",
        ];

        let mut laws = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        let mut seen_names = BTreeSet::new();
        for t in doc
            .arrays
            .get("law")
            .ok_or_else(|| invalid(R, "missing [[law]]"))?
        {
            let id = u16::try_from(req_int(R, t, "id")?)
                .map_err(|_| invalid(R, "law id out of u16 range"))?;
            let version = u16::try_from(req_int(R, t, "version")?)
                .map_err(|_| invalid(R, "law version out of u16 range"))?;
            if id == 0 || version == 0 {
                return Err(invalid(R, "law id and version must be positive"));
            }
            let code = req_str(R, t, "code")?.to_string();
            let name = req_str(R, t, "name")?.to_string();
            let rate_purpose = req_str(R, t, "rate_purpose")?.to_string();
            let date_selector = req_str(R, t, "date_selector")?.to_string();
            let rounding_law = req_str(R, t, "rounding_law")?.to_string();
            let residual_mode = req_str(R, t, "residual_mode")?.to_string();
            let admitted_classes = req_str_vec(R, t, "admitted_classes")?;
            let status = req_str(R, t, "status")?.to_string();
            let standard_ref = req_str(R, t, "standard_ref")?.to_string();
            let meaning = req_str(R, t, "meaning")?.to_string();

            if !seen_ids.insert(id) {
                return Err(invalid(R, format!("duplicate law id `{id}`")));
            }
            if !seen_codes.insert(code.clone()) {
                return Err(invalid(R, format!("duplicate law code `{code}`")));
            }
            if !seen_names.insert(name.clone()) {
                return Err(invalid(R, format!("duplicate law name `{name}`")));
            }
            let carrying_close =
                id == 8 || code == "year_end_close_carrying" || name == "YearEndCloseCarrying";
            let carrying_transfer =
                id == 12 || code == "carrying_transfer" || name == "CarryingTransfer";
            for (expected_id, expected_code, expected_name, purpose, selector, allowed) in [
                (
                    9,
                    "period_end_item_revaluation",
                    "PeriodEndItemRevaluation",
                    "PeriodClose",
                    "period_end_date",
                    ["Revaluation"].as_slice(),
                ),
                (
                    10,
                    "settlement_allocated_carrying",
                    "SettlementAllocatedCarrying",
                    "Settlement",
                    "settlement_and_settled_item_dates",
                    ["Original", "Adjusting", "Reversal"].as_slice(),
                ),
                (
                    11,
                    "settlement_spot_carrying",
                    "SettlementSpotCarrying",
                    "Settlement",
                    "entry_effective_date",
                    ["Original", "Adjusting", "Reversal"].as_slice(),
                ),
            ] {
                if !carrying_close
                    && !carrying_transfer
                    && (id == expected_id || code == expected_code || name == expected_name)
                    && (id != expected_id
                        || version != 1
                        || code != expected_code
                        || name != expected_name
                        || rate_purpose != purpose
                        || date_selector != selector
                        || rounding_law != "HalfEven"
                        || residual_mode != "none"
                        || status != "live"
                        || !admitted_classes
                            .iter()
                            .map(String::as_str)
                            .eq(allowed.iter().copied()))
                {
                    return Err(invalid(
                        R,
                        format!(
                            "{expected_name} id {expected_id} version 1 requires its exact source-bound rate, HalfEven, no residual and registered class scope"
                        ),
                    ));
                }
            }
            if carrying_close {
                if id != 8
                    || version != 1
                    || code != "year_end_close_carrying"
                    || name != "YearEndCloseCarrying"
                    || rate_purpose != "None"
                    || date_selector != "fiscal_year_source_prefix"
                    || rounding_law != "None"
                    || residual_mode != "none"
                    || !admitted_classes
                        .iter()
                        .map(String::as_str)
                        .eq(["Closing", "Reversal"])
                {
                    return Err(invalid(
                        R,
                        "YearEndCloseCarrying id 8 version 1 must transfer recorded source balances without a rate, rounding or residual, only on Closing and Reversal",
                    ));
                }
            } else if carrying_transfer {
                if id != 12
                    || version != 1
                    || code != "carrying_transfer"
                    || name != "CarryingTransfer"
                    || rate_purpose != "None"
                    || date_selector != "source_leg_prefix"
                    || rounding_law != "HalfEven"
                    || residual_mode != "none"
                    || status != "live"
                    || !admitted_classes
                        .iter()
                        .map(String::as_str)
                        .eq(["Reclassification", "Reversal"])
                {
                    return Err(invalid(
                        R,
                        "CarryingTransfer id 12 version 1 must transfer source-bound carrying value with HalfEven, no rate or residual, only on Reclassification and Reversal",
                    ));
                }
            } else {
                if !matches!(
                    rate_purpose.as_str(),
                    "SpotClose" | "PeriodClose" | "PeriodAverage" | "Settlement"
                ) {
                    return Err(invalid(
                        R,
                        format!("law `{code}`: invalid rate_purpose `{rate_purpose}`"),
                    ));
                }
                if !matches!(
                    date_selector.as_str(),
                    "entry_effective_date"
                        | "period_end_date"
                        | "settlement_and_settled_item_dates"
                ) {
                    return Err(invalid(
                        R,
                        format!("law `{code}`: invalid date_selector `{date_selector}`"),
                    ));
                }
                if !valid_rounding.contains(&rounding_law.as_str()) {
                    return Err(invalid(
                        R,
                        format!("law `{code}`: unknown rounding_law `{rounding_law}`"),
                    ));
                }
            }
            if !matches!(residual_mode.as_str(), "designated_leg" | "none") {
                return Err(invalid(
                    R,
                    format!("law `{code}`: invalid residual_mode `{residual_mode}`"),
                ));
            }
            if matches!(
                name.as_str(),
                "PeriodEndRevaluation"
                    | "TranslationCurrentRate"
                    | "RemeasurementTemporal"
                    | "RemeasurementIas29Hyperinflation"
            ) && residual_mode != "none"
            {
                return Err(invalid(
                    R,
                    format!("{name} must have residual_mode = `none`"),
                ));
            }
            if admitted_classes.is_empty() {
                return Err(invalid(
                    R,
                    format!("law `{code}` must declare non-empty admitted_classes"),
                ));
            }
            for cls in &admitted_classes {
                let Some(row) = classes.by_name(cls) else {
                    return Err(invalid(
                        R,
                        format!("law `{code}`: unknown entry class `{cls}`"),
                    ));
                };
                if row.kind != crate::ClassKind::Posting {
                    return Err(invalid(
                        R,
                        format!("law `{code}`: control class `{cls}` cannot carry FX valuation"),
                    ));
                }
            }
            if !matches!(status.as_str(), "live" | "reserved") {
                return Err(invalid(
                    R,
                    format!("law `{code}`: invalid status `{status}`"),
                ));
            }
            if standard_ref.trim().is_empty() || meaning.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("law `{code}` requires non-empty standard_ref and meaning"),
                ));
            }
            laws.push(FxLawRow {
                id,
                version,
                code,
                name,
                rate_purpose,
                date_selector,
                rounding_law,
                residual_mode,
                admitted_classes,
                status,
                standard_ref,
                meaning,
            });
        }
        let expected_count = 10
            + usize::from(seen_codes.contains("settlement_spot_carrying"))
            + usize::from(seen_codes.contains("carrying_transfer"));
        if laws.len() != expected_count {
            return Err(invalid(
                R,
                format!(
                    "expected {expected_count} [[law]] rows, found {}",
                    laws.len()
                ),
            ));
        }
        for required_code in [
            "spot_close",
            "period_end_revaluation",
            "period_average",
            "settlement_carrying_basis",
            "translation_current_rate",
            "remeasurement_temporal",
            "remeasurement_ias29_hyperinflation",
            "year_end_close_carrying",
            "period_end_item_revaluation",
            "settlement_allocated_carrying",
        ] {
            if !seen_codes.contains(required_code) {
                return Err(invalid(
                    R,
                    format!("missing required FX law `{required_code}`"),
                ));
            }
        }

        let mut application_difference_kinds = Vec::new();
        let mut seen_diff_tags = BTreeSet::new();
        let mut seen_diff_names = BTreeSet::new();
        for t in doc
            .arrays
            .get("application_difference_kind")
            .ok_or_else(|| invalid(R, "missing [[application_difference_kind]]"))?
        {
            let tag = u8::try_from(req_int(R, t, "tag")?)
                .map_err(|_| invalid(R, "application_difference_kind tag out of u8 range"))?;
            let name = req_str(R, t, "name")?.to_string();
            let requires_conversion_account = req_bool(R, t, "requires_conversion_account")?;
            let status = req_str(R, t, "status")?.to_string();
            let meaning = req_str(R, t, "meaning")?.to_string();
            if !seen_diff_tags.insert(tag) {
                return Err(invalid(
                    R,
                    format!("duplicate application_difference_kind tag `{tag}`"),
                ));
            }
            if !seen_diff_names.insert(name.clone()) {
                return Err(invalid(
                    R,
                    format!("duplicate application_difference_kind name `{name}`"),
                ));
            }
            if name == "RealizedFx" && !requires_conversion_account {
                return Err(invalid(
                    R,
                    "RealizedFx must declare requires_conversion_account = true (FA-INV-01.realized-fx)",
                ));
            }
            if !matches!(status.as_str(), "live" | "reserved") {
                return Err(invalid(
                    R,
                    format!("application_difference_kind `{name}`: invalid status `{status}`"),
                ));
            }
            if meaning.trim().is_empty() {
                return Err(invalid(
                    R,
                    format!("application_difference_kind `{name}` requires non-empty meaning"),
                ));
            }
            application_difference_kinds.push(ApplicationDifferenceKindRow {
                tag,
                name,
                requires_conversion_account,
                status,
                meaning,
            });
        }
        if application_difference_kinds.len() != 5 {
            return Err(invalid(
                R,
                format!(
                    "expected 5 [[application_difference_kind]] rows, found {}",
                    application_difference_kinds.len()
                ),
            ));
        }

        // Only the exact profile is understood; any other content is
        // refused, not reinterpreted, as the independent verifier refuses it.
        let item_revaluation_reversal = match doc.tables.get("item_revaluation_reversal") {
            None => false,
            Some(profile) => {
                if profile.len() != 5
                    || req_int(R, profile, "version")? != 1
                    || req_int(R, profile, "law")? != 9
                    || req_str(R, profile, "class")? != "Reversal"
                    || req_str(R, profile, "scope")? != "latest_item_effect"
                    || req_str(R, profile, "restores")? != "prior_valuation"
                {
                    return Err(invalid(
                        R,
                        "unsupported [item_revaluation_reversal] profile",
                    ));
                }
                if !laws.iter().any(|law| law.id == 9) {
                    return Err(invalid(
                        R,
                        "[item_revaluation_reversal] requires law 9 (PeriodEndItemRevaluation)",
                    ));
                }
                true
            }
        };

        Ok(Self {
            ad_hoc_rate_admission,
            residual_bound_law,
            realized_fx_mode,
            laws,
            application_difference_kinds,
            item_revaluation_reversal,
        })
    }

    pub fn by_id(&self, id: u16, version: u16) -> Option<&FxLawRow> {
        self.laws
            .iter()
            .find(|r| r.id == id && r.version == version)
    }

    pub fn by_code(&self, code: &str) -> Option<&FxLawRow> {
        self.laws.iter().find(|r| r.code == code)
    }

    pub fn by_name(&self, name: &str) -> Option<&FxLawRow> {
        self.laws.iter().find(|r| r.name == name)
    }
}
