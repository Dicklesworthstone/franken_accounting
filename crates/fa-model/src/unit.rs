//! The immutable unit definition persisted at genesis (plan §4.4, fa-k1u).
//! The payload is the runtime definition; scalar properties are checked
//! mirrors. A pre-payload book has no stored kind or rounding-default fact.

use fa_money::{RoundingLaw, Unit, UnitId, UnitKind, UnitRegistry};
use fa_time::DateDay;

use crate::canon::{DecodeError, EncodeError, Reader, Writer};

const MAGIC: &[u8; 4] = b"FAU\0";
pub const UNIT_SCHEMA_MAJOR: u16 = 1;
pub const UNIT_SCHEMA_MINOR: u16 = 0;
pub const MAX_UNIT_CODE_BYTES: usize = 64;

/// `SchemaChange` kind of a journaled unit registration or precision-version
/// evolution control entry (plan §4.4, bead `fa-thp`).
pub const SCHEMA_CHANGE_UNIT_REGISTER: u16 = 32;

const EVOLUTION_MAGIC: &[u8; 4] = b"FAUE";
pub const UNIT_EVOLUTION_SCHEMA_MAJOR: u16 = 1;
pub const UNIT_EVOLUTION_SCHEMA_MINOR: u16 = 0;
const MAX_UNIT_DEF_BYTES: usize = 256;

/// Registered lossless conversion law linking consecutive precision versions of
/// one unit code (plan §4.4, bead `fa-thp`). Economic redenomination is a
/// different unit with a Rate document, never a scale conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ScaleConversionLaw {
    /// Exact multiplication by `10^(to_scale - from_scale)` (`to_scale > from_scale`).
    ExactPowerOfTen,
}

impl ScaleConversionLaw {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ExactPowerOfTen => 1,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::ExactPowerOfTen),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExactPowerOfTen => "ExactPowerOfTen",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ExactPowerOfTen" | "exact_power_of_ten" | "power-of-ten" => {
                Some(Self::ExactPowerOfTen)
            }
            _ => None,
        }
    }

    /// Exact integer scale factor `10^(to_scale - from_scale)` for lossless
    /// precision upgrade (`to_scale > from_scale`, both `<= 38`).
    pub fn factor(self, from_scale: u8, to_scale: u8) -> Option<i128> {
        if to_scale <= from_scale || to_scale > 38 {
            return None;
        }
        10_i128.checked_pow(u32::from(to_scale - from_scale))
    }
}

/// Cutover record linking a new precision version (`USD@v1`) to the version it
/// supersedes (`USD@v0`) starting on `effective_from` under a lossless
/// `ScaleConversionLaw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitVersionCutover {
    pub previous_unit_id: UnitId,
    pub previous_scale: u8,
    pub effective_from: DateDay,
    pub law: ScaleConversionLaw,
}

/// Canonical payload of `ControlPayload::SchemaChange { kind: 32, .. }`
/// registering a new book unit (`supersedes = None`, `version = 0`) or a new
/// precision version (`supersedes = Some(..)`, `version >= 1`) (plan §4.4,
/// bead `fa-thp`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitEvolutionSpec {
    pub definition: UnitDefinition,
    pub supersedes: Option<UnitVersionCutover>,
}

impl UnitEvolutionSpec {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let def_bytes = self.definition.canonical_bytes()?;
        let mut w = Writer::new();
        w.fixed(EVOLUTION_MAGIC)
            .u16(UNIT_EVOLUTION_SCHEMA_MAJOR)
            .u16(UNIT_EVOLUTION_SCHEMA_MINOR)
            .bytes(&def_bytes)
            .opt(self.supersedes.as_ref(), |w, cut| {
                w.u32(cut.previous_unit_id.0)
                    .u8(cut.previous_scale)
                    .i32(cut.effective_from.0)
                    .u8(cut.law.tag());
            });
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.fixed::<4>("unit_evolution.magic")? != *EVOLUTION_MAGIC {
            return Err(r.invalid("unit_evolution.magic"));
        }
        if r.u16("unit_evolution.schema_major")? != UNIT_EVOLUTION_SCHEMA_MAJOR {
            return Err(r.invalid("unit_evolution.schema_major"));
        }
        if r.u16("unit_evolution.schema_minor")? != UNIT_EVOLUTION_SCHEMA_MINOR {
            return Err(r.invalid("unit_evolution.schema_minor"));
        }
        let def_bytes = r.bytes(MAX_UNIT_DEF_BYTES, "unit_evolution.definition")?;
        let definition = UnitDefinition::decode(def_bytes)?;
        let supersedes = r.opt("unit_evolution.supersedes", |r| {
            let previous_unit_id = UnitId(r.u32("unit_evolution.previous_unit_id")?);
            let previous_scale = r.u8("unit_evolution.previous_scale")?;
            let days = r.i32("unit_evolution.effective_from")?;
            let effective_from = DateDay(days);
            let law_tag = r.u8("unit_evolution.law")?;
            let law = ScaleConversionLaw::from_tag(law_tag)
                .ok_or_else(|| r.bad_tag("unit_evolution.law", law_tag))?;
            Ok(UnitVersionCutover {
                previous_unit_id,
                previous_scale,
                effective_from,
                law,
            })
        })?;
        r.finish()?;
        match &supersedes {
            None => {
                if definition.unit.version != 0 {
                    return Err(r.invalid("unit_evolution.version"));
                }
            }
            Some(cut) => {
                if definition.unit.version == 0 {
                    return Err(r.invalid("unit_evolution.version"));
                }
                if cut.previous_unit_id == definition.id {
                    return Err(r.invalid("unit_evolution.previous_unit_id"));
                }
                if cut.previous_scale > 38
                    || cut
                        .law
                        .factor(cut.previous_scale, definition.unit.scale)
                        .is_none()
                {
                    return Err(r.invalid("unit_evolution.scale_conversion"));
                }
            }
        }
        Ok(Self {
            definition,
            supersedes,
        })
    }
}

/// A complete unit version, including the numeric identity amount payloads
/// use. The default law is metadata; no operation rounds implicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitDefinition {
    pub id: UnitId,
    pub unit: Unit,
}

impl UnitDefinition {
    /// FAU\0, major/minor, id, code, unit version, scale, kind, optional
    /// currency code, default rounding law. All integers are little endian.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.fixed(MAGIC)
            .u16(UNIT_SCHEMA_MAJOR)
            .u16(UNIT_SCHEMA_MINOR)
            .u32(self.id.0)
            .str(&self.unit.code)
            .u16(self.unit.version)
            .u8(self.unit.scale);
        let (kind, iso) = match self.unit.kind {
            UnitKind::Currency { iso4217 } => (1, Some(iso4217)),
            UnitKind::Commodity => (2, None),
            UnitKind::Share => (3, None),
            UnitKind::Time => (4, None),
            UnitKind::Count => (5, None),
            UnitKind::Custom => (6, None),
        };
        w.u8(kind)
            .opt(iso.as_ref(), |w, n| {
                w.u16(*n);
            })
            .u16(self.unit.rounding_default.id());
        w.finish()
    }

    /// Unknown versions and unsupported fields are refused, as no additive
    /// default law is registered for this first payload version.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.fixed::<4>("unit.magic")? != *MAGIC {
            return Err(r.invalid("unit.magic"));
        }
        if r.u16("unit.schema_major")? != UNIT_SCHEMA_MAJOR {
            return Err(r.invalid("unit.schema_major"));
        }
        if r.u16("unit.schema_minor")? != UNIT_SCHEMA_MINOR {
            return Err(r.invalid("unit.schema_minor"));
        }
        let id = UnitId(r.u32("unit.id")?);
        let code = r.str(MAX_UNIT_CODE_BYTES, "unit.code")?.to_string();
        if code.is_empty() {
            return Err(r.invalid("unit.code"));
        }
        let version = r.u16("unit.version")?;
        let scale = r.u8("unit.scale")?;
        if scale > 38 {
            return Err(r.invalid("unit.scale"));
        }
        let kind_tag = r.u8("unit.kind")?;
        let iso = r.opt("unit.iso4217", |r| r.u16("unit.iso4217"))?;
        let kind = match (kind_tag, iso) {
            (1, Some(iso4217)) => UnitKind::Currency { iso4217 },
            (2, None) => UnitKind::Commodity,
            (3, None) => UnitKind::Share,
            (4, None) => UnitKind::Time,
            (5, None) => UnitKind::Count,
            (6, None) => UnitKind::Custom,
            (1..=6, _) => return Err(r.invalid("unit.iso4217")),
            (tag, _) => return Err(r.bad_tag("unit.kind", tag)),
        };
        let law_id = r.u16("unit.rounding_default")?;
        let rounding_default =
            RoundingLaw::from_id(law_id).ok_or_else(|| r.invalid("unit.rounding_default"))?;
        r.finish()?;
        Ok(Self {
            id,
            unit: Unit {
                code,
                version,
                scale,
                kind,
                rounding_default,
            },
        })
    }
}

/// The complete ordered table is committed at genesis, so a missing last
/// unit cannot masquerade as a book created with an older registry.
pub fn unit_table_digest(units: &UnitRegistry) -> Result<[u8; 32], EncodeError> {
    let mut w = Writer::new();
    w.u32(u32::try_from(units.len()).map_err(|_| EncodeError::LengthOverflow)?);
    for (id, unit) in units.iter() {
        let bytes = UnitDefinition {
            id,
            unit: unit.clone(),
        }
        .canonical_bytes()?;
        w.bytes(&bytes);
    }
    Ok(crate::domain_digest(b"fa:unit-table:v1", &[&w.finish()?]))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent bytes: USD@v0, id 0, scale 2, Currency/840, HalfEven.
    const USD: &[u8] = &[
        70, 65, 85, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 85, 83, 68, 0, 0, 2, 1, 1, 72, 3, 3, 0,
    ];

    #[test]
    fn unit_payload_matches_independent_golden_bytes_and_every_kind_round_trips() {
        let definition = UnitDefinition {
            id: UnitId(0),
            unit: Unit {
                code: "USD".into(),
                version: 0,
                scale: 2,
                kind: UnitKind::Currency { iso4217: 840 },
                rounding_default: RoundingLaw::HalfEven,
            },
        };
        assert_eq!(definition.canonical_bytes().unwrap(), USD);
        assert_eq!(UnitDefinition::decode(USD).unwrap(), definition);

        for kind in [
            UnitKind::Currency { iso4217: 392 },
            UnitKind::Commodity,
            UnitKind::Share,
            UnitKind::Time,
            UnitKind::Count,
            UnitKind::Custom,
        ] {
            for law in RoundingLaw::ALL {
                let definition = UnitDefinition {
                    id: UnitId(37),
                    unit: Unit {
                        code: "ROUNDTRIP".into(),
                        version: 12,
                        scale: 38,
                        kind,
                        rounding_default: law,
                    },
                };
                let payload = definition.canonical_bytes().unwrap();
                assert_eq!(UnitDefinition::decode(&payload).unwrap(), definition);
            }
        }
    }

    #[test]
    fn unit_payload_refuses_truncation_versions_tags_scales_and_trailing_bytes() {
        for end in 0..USD.len() {
            assert!(UnitDefinition::decode(&USD[..end]).is_err(), "prefix {end}");
        }
        for (offset, value, what) in [
            (0, 0, "unit.magic"),
            (4, 2, "unit.schema_major"),
            (6, 1, "unit.schema_minor"),
            (12, 65, "unit.code"),
            (21, 39, "unit.scale"),
            (22, 2, "unit.iso4217"),
            (22, 255, "unit.kind"),
            (23, 2, "unit.iso4217"),
            (26, 255, "unit.rounding_default"),
        ] {
            let mut damaged = USD.to_vec();
            damaged[offset] = value;
            let error = UnitDefinition::decode(&damaged).unwrap_err();
            assert_eq!(error.what, what, "offset {offset}: {error}");
        }
        let mut trailing = USD.to_vec();
        trailing.push(0);
        assert!(UnitDefinition::decode(&trailing).is_err());
    }

    #[test]
    fn unit_schema_registry_matches_the_live_codec() {
        use fa_registry::toml::Value;
        let schema =
            fa_registry::toml::parse(include_str!("../../../registries/object_schemas/unit.toml"))
                .unwrap();
        assert_eq!(schema.root["magic_hex"].as_str(), Some("46415500"));
        assert_eq!(
            schema.root["major"].as_int(),
            Some(i128::from(UNIT_SCHEMA_MAJOR))
        );
        assert_eq!(
            schema.root["minor"].as_int(),
            Some(i128::from(UNIT_SCHEMA_MINOR))
        );
        assert_eq!(
            schema.root["max_code_bytes"].as_int(),
            Some(MAX_UNIT_CODE_BYTES as i128)
        );
        let fields: Vec<_> = schema.root["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            fields,
            [
                "magic:bytes4",
                "major:u16",
                "minor:u16",
                "id:u32",
                "code:string",
                "version:u16",
                "scale:u8",
                "kind:u8",
                "iso4217:option<u16>",
                "rounding_default:u16",
            ]
        );
    }

    #[test]
    fn unit_evolution_spec_round_trips_and_refuses_malformed_scale_conversions() {
        let add = UnitEvolutionSpec {
            definition: UnitDefinition {
                id: UnitId(13),
                unit: Unit {
                    code: "XAU".into(),
                    version: 0,
                    scale: 6,
                    kind: UnitKind::Commodity,
                    rounding_default: RoundingLaw::HalfEven,
                },
            },
            supersedes: None,
        };
        let add_bytes = add.canonical_bytes().unwrap();
        assert_eq!(UnitEvolutionSpec::decode(&add_bytes).unwrap(), add);

        let version = UnitEvolutionSpec {
            definition: UnitDefinition {
                id: UnitId(14),
                unit: Unit {
                    code: "USD".into(),
                    version: 1,
                    scale: 4,
                    kind: UnitKind::Currency { iso4217: 840 },
                    rounding_default: RoundingLaw::HalfEven,
                },
            },
            supersedes: Some(UnitVersionCutover {
                previous_unit_id: UnitId(0),
                previous_scale: 2,
                effective_from: DateDay::from_ymd(2026, 4, 1).unwrap(),
                law: ScaleConversionLaw::ExactPowerOfTen,
            }),
        };
        let ver_bytes = version.canonical_bytes().unwrap();
        assert_eq!(UnitEvolutionSpec::decode(&ver_bytes).unwrap(), version);
        assert_eq!(ScaleConversionLaw::ExactPowerOfTen.factor(2, 4), Some(100));
        assert_eq!(ScaleConversionLaw::ExactPowerOfTen.factor(2, 2), None);
        assert_eq!(ScaleConversionLaw::ExactPowerOfTen.factor(4, 2), None);
        assert_eq!(
            ScaleConversionLaw::parse("ExactPowerOfTen"),
            Some(ScaleConversionLaw::ExactPowerOfTen)
        );
        assert_eq!(ScaleConversionLaw::parse("2:1"), None);

        // Truncation and trailing bytes refused.
        for end in 0..ver_bytes.len() {
            assert!(UnitEvolutionSpec::decode(&ver_bytes[..end]).is_err());
        }
        let mut trailing = ver_bytes.clone();
        trailing.push(0);
        assert!(UnitEvolutionSpec::decode(&trailing).is_err());

        // Planted negatives: unknown conversion law tag, version 0 with cutover,
        // version >= 1 without cutover, self-supersession, non-increasing scale.
        let mut bad_law = ver_bytes.clone();
        let last = bad_law.len() - 1;
        bad_law[last] = 9;
        assert!(UnitEvolutionSpec::decode(&bad_law).is_err());

        let mut bad_no_cut = version.clone();
        bad_no_cut.supersedes = None;
        assert!(UnitEvolutionSpec::decode(&bad_no_cut.canonical_bytes().unwrap()).is_err());

        let mut bad_v0_cut = version.clone();
        bad_v0_cut.definition.unit.version = 0;
        assert!(UnitEvolutionSpec::decode(&bad_v0_cut.canonical_bytes().unwrap()).is_err());

        let mut bad_self = version.clone();
        bad_self.supersedes.as_mut().unwrap().previous_unit_id = bad_self.definition.id;
        assert!(UnitEvolutionSpec::decode(&bad_self.canonical_bytes().unwrap()).is_err());

        let mut bad_downscale = version;
        bad_downscale.definition.unit.scale = 2;
        assert!(UnitEvolutionSpec::decode(&bad_downscale.canonical_bytes().unwrap()).is_err());
    }
}
