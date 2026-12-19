//! `fa law list|show` and `fa unit list|add|version` (plan §4.4, §6.2–§6.4,
//! Appendix D "Chart and registries"): registered laws and embedded or
//! book-journaled unit versions, plus journaled unit registration and
//! lossless precision-version evolution (`fa-thp`, `fa-waow`).

use fa_journal::{AddUnitRequest, VersionUnitRequest};
use fa_model::ScaleConversionLaw;
use fa_money::{RoundingLaw, Unit, UnitId, UnitKind};
use fa_registry::toml::{self, Table, Value};
use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, usage};
use crate::json::{Json, obj, s};

const LAW_EXAMPLE: &str = "fa law list [--family rounding|allocation|proportional-post|commodity|conversion|fx|lot|tracing] --json; fa law show <name> [--family <family>] --json";
const UNIT_EXAMPLE: &str = "fa unit list [--book <dir>] --json; fa unit add <code> --scale <0..=38> --kind currency|commodity|share|time|count|custom [--iso-code <u16>] --book <dir> --json; fa unit version <code> --scale <0..=38> --effective-from YYYY-MM-DD --book <dir> --json";

/// One registered law: its family, id, name and version, and every other
/// field of its registry row as text, in key order.
struct LawRow {
    family: &'static str,
    id: i128,
    name: String,
    version: Option<i128>,
    attributes: Vec<(String, String)>,
}

fn text(value: &Value) -> String {
    match value {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(items) => items.iter().map(text).collect::<Vec<_>>().join(", "),
    }
}

fn registry_error(what: &str, e: impl std::fmt::Display) -> Fail {
    Fail::Internal(format!("{what}: {e}"))
}

fn law_rows() -> Result<Vec<LawRow>, Fail> {
    let mut out = Vec::new();
    for (family, array, source) in fa_registry::LAW_REGISTRIES {
        let doc = toml::parse(source).map_err(|e| registry_error(family, e))?;
        for row in doc.arrays.get(array).map(Vec::as_slice).unwrap_or_default() {
            out.push(law_row(family, row)?);
        }
    }
    Ok(out)
}

fn law_row(family: &'static str, row: &Table) -> Result<LawRow, Fail> {
    let id = row
        .get("id")
        .and_then(Value::as_int)
        .ok_or_else(|| registry_error(family, "a law row has no integer id"))?;
    let name = row
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| registry_error(family, "a law row has no name"))?
        .to_string();
    let version = row.get("version").and_then(Value::as_int);
    let attributes = row
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "id" | "name" | "version"))
        .map(|(k, v)| (k.clone(), text(v)))
        .collect();
    Ok(LawRow {
        family,
        id,
        name,
        version,
        attributes,
    })
}

fn law_json(row: &LawRow) -> Json {
    obj(vec![
        ("family", s(row.family)),
        ("id", Json::Int(row.id)),
        ("name", s(&row.name)),
        ("version", row.version.map_or(Json::Null, Json::Int)),
        (
            "attributes",
            Json::Arr(
                row.attributes
                    .iter()
                    .map(|(k, v)| obj(vec![("key", s(k)), ("value", s(v))]))
                    .collect(),
            ),
        ),
    ])
}

fn families() -> Vec<&'static str> {
    fa_registry::LAW_REGISTRIES
        .iter()
        .map(|(family, _, _)| *family)
        .collect()
}

fn family(args: &Args) -> Result<Option<&str>, Fail> {
    if args.flag_all("--family").len() > 1 {
        return Err(usage("--family is given once", LAW_EXAMPLE));
    }
    match args.flag("--family") {
        Some(f) if !families().contains(&f) => Err(usage(
            format!("--family `{f}` is not a law family"),
            format!("--family {}", families().join("|")),
        )),
        other => Ok(other),
    }
}

pub(crate) fn law_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("list") if args.positional.len() == 2 => {
            let family = family(args)?;
            let rows: Vec<LawRow> = law_rows()?
                .into_iter()
                .filter(|r| family.is_none_or(|f| r.family == f))
                .collect();
            let human = rows
                .iter()
                .map(|r| format!("{:<10} {:>3} {}", r.family, r.id, r.name))
                .collect::<Vec<_>>()
                .join("\n");
            ctx.out.event(
                "laws",
                vec![("laws", Json::Arr(rows.iter().map(law_json).collect()))],
                &human,
            );
            Ok(())
        }
        Some("show") if args.positional.len() == 3 => {
            let name = args.positional[2].as_str();
            let family = family(args)?;
            let all = law_rows()?;
            let mut found: Vec<&LawRow> = all
                .iter()
                .filter(|r| r.name == name && family.is_none_or(|f| r.family == f))
                .collect();
            match found.len() {
                1 => {
                    let row = found.remove(0);
                    let mut human = format!(
                        "{} law {} (id {}{})",
                        row.family,
                        row.name,
                        row.id,
                        row.version
                            .map_or_else(String::new, |v| format!(", version {v}"))
                    );
                    for (k, v) in &row.attributes {
                        human.push_str(&format!("\n  {k}: {v}"));
                    }
                    ctx.out.event("law", vec![("law", law_json(row))], &human);
                    Ok(())
                }
                0 => {
                    // A name registered in another family is a wrong --family,
                    // not a missing law: say which family holds it.
                    let holders: Vec<&str> = all
                        .iter()
                        .filter(|r| r.name == name)
                        .map(|r| r.family)
                        .collect();
                    if let (Some(asked), Some(holder)) = (family, holders.first()) {
                        return Err(usage(
                            format!(
                                "no {asked} law is named `{name}`; `{name}` is a {} law",
                                holders.join(", ")
                            ),
                            format!("fa law show {name} --family {holder}"),
                        ));
                    }
                    let mut names: Vec<&str> = all
                        .iter()
                        .filter(|r| family.is_none_or(|f| r.family == f))
                        .map(|r| r.name.as_str())
                        .collect();
                    names.sort_unstable();
                    names.dedup();
                    let scope = family.map_or_else(String::new, |f| format!(" {f}"));
                    Err(usage(
                        format!("no registered{scope} law is named `{name}`"),
                        format!(
                            "fa law list{} --json; registered: {}",
                            family.map_or_else(String::new, |f| format!(" --family {f}")),
                            names.join(", ")
                        ),
                    ))
                }
                _ => Err(usage(
                    format!(
                        "`{name}` names a law in several families ({}); name one with --family",
                        found
                            .iter()
                            .map(|r| r.family)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    LAW_EXAMPLE,
                )),
            }
        }
        _ => Err(usage("law needs list, or show <name>", LAW_EXAMPLE)),
    }
}

fn unit_kind_name(kind: UnitKind) -> &'static str {
    match kind {
        UnitKind::Currency { .. } => "currency",
        UnitKind::Commodity => "commodity",
        UnitKind::Share => "share",
        UnitKind::Time => "time",
        UnitKind::Count => "count",
        UnitKind::Custom => "custom",
    }
}

fn unit_iso4217(kind: UnitKind) -> Option<u16> {
    match kind {
        UnitKind::Currency { iso4217 } => Some(iso4217),
        _ => None,
    }
}

fn unit_row_json(id: UnitId, unit: &Unit) -> Json {
    obj(vec![
        ("id", Json::Int(i128::from(id.0))),
        ("code", s(&unit.code)),
        ("version", Json::Int(i128::from(unit.version))),
        ("scale", Json::Int(i128::from(unit.scale))),
        ("kind", s(unit_kind_name(unit.kind))),
        (
            "iso4217",
            unit_iso4217(unit.kind).map_or(Json::Null, |n| Json::Int(i128::from(n))),
        ),
        ("rounding_default", s(unit.rounding_default.name())),
    ])
}

fn parse_unit_scale(args: &Args) -> Result<u8, Fail> {
    let raw = args
        .flag("--scale")
        .ok_or_else(|| usage("--scale is required (0..=38)", UNIT_EXAMPLE))?;
    let scale = raw.parse::<u8>().map_err(|_| {
        usage(
            format!("invalid --scale `{raw}`: must be an integer in 0..=38"),
            UNIT_EXAMPLE,
        )
    })?;
    if scale > 38 {
        return Err(usage(
            format!("--scale {scale} exceeds maximum 38"),
            UNIT_EXAMPLE,
        ));
    }
    Ok(scale)
}

fn parse_unit_kind(args: &Args) -> Result<UnitKind, Fail> {
    let raw = args.flag("--kind").ok_or_else(|| {
        usage(
            "--kind is required (currency|commodity|share|time|count|custom)",
            UNIT_EXAMPLE,
        )
    })?;
    let iso_flag = args.flag("--iso-code");
    match raw {
        "currency" => {
            let iso_str = iso_flag.ok_or_else(|| {
                usage(
                    "--iso-code <u16> is required when --kind currency",
                    UNIT_EXAMPLE,
                )
            })?;
            let iso4217 = iso_str.parse::<u16>().map_err(|_| {
                usage(
                    format!("invalid --iso-code `{iso_str}`: expected numeric ISO 4217 code"),
                    UNIT_EXAMPLE,
                )
            })?;
            Ok(UnitKind::Currency { iso4217 })
        }
        "commodity" | "share" | "time" | "count" | "custom" => {
            if iso_flag.is_some() {
                return Err(usage(
                    format!("--iso-code is only valid with --kind currency, not `{raw}`"),
                    UNIT_EXAMPLE,
                ));
            }
            Ok(match raw {
                "commodity" => UnitKind::Commodity,
                "share" => UnitKind::Share,
                "time" => UnitKind::Time,
                "count" => UnitKind::Count,
                "custom" => UnitKind::Custom,
                _ => unreachable!(),
            })
        }
        other => Err(usage(
            format!(
                "unknown --kind `{other}`; expected currency, commodity, share, time, count or custom"
            ),
            UNIT_EXAMPLE,
        )),
    }
}

fn parse_rounding(args: &Args) -> Result<Option<RoundingLaw>, Fail> {
    let Some(name) = args.flag("--rounding") else {
        return Ok(None);
    };
    RoundingLaw::from_name(name).map(Some).ok_or_else(|| {
        usage(
            format!("unknown rounding law `{name}` (run `fa law list --family rounding --json`)"),
            UNIT_EXAMPLE,
        )
    })
}

pub(crate) fn unit_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("list") => unit_list_cmd(ctx, args),
        Some("add") => unit_add_cmd(ctx, args),
        Some("version") => unit_version_cmd(ctx, args),
        _ => Err(usage(
            "unit needs list, add <code>, or version <code>",
            UNIT_EXAMPLE,
        )),
    }
}

fn unit_list_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 {
        return Err(usage(
            "unit list takes no positional arguments",
            UNIT_EXAMPLE,
        ));
    }
    if args.flag("--book").is_some() || ctx.books.is_held() {
        let who = ctx.principal(args);
        let cap = ctx.capability(args, &["read"])?;
        let book = ctx.books.open_admitted_unstamped(args, |book| {
            book.read_scope(who, &cap)??;
            Ok(())
        })?;
        let state = book.unit_evolution_state(who, &cap)??;
        ctx.out.at_book(&book)?;
        let mut units = Vec::new();
        let mut human = Vec::new();
        for (id, unit) in state.units.iter() {
            human.push(format!(
                "{:>3} {:<10} v{} scale {} {}",
                id.0,
                unit.code,
                unit.version,
                unit.scale,
                unit_kind_name(unit.kind)
            ));
            units.push(unit_row_json(id, unit));
        }
        let mut cutovers = Vec::new();
        for cut in state.cutovers.values() {
            let from_spelling = format!("{}@v{}", cut.previous_code, cut.previous_version);
            let to_spelling = format!("{}@v{}", cut.previous_code, cut.successor_version);
            human.push(format!(
                "cutover {from_spelling} (scale {}) -> {to_spelling} (scale {}) effective {} law {}",
                cut.previous_scale,
                cut.successor_scale,
                cut.effective_from,
                cut.law.name()
            ));
            cutovers.push(obj(vec![
                ("from_unit", s(from_spelling)),
                ("from_scale", Json::Int(i128::from(cut.previous_scale))),
                ("to_unit", s(to_spelling)),
                ("to_scale", Json::Int(i128::from(cut.successor_scale))),
                ("effective_from", s(cut.effective_from.render())),
                ("law", s(cut.law.name())),
                ("control_entry", s(format!("{:032x}", cut.control_entry.0))),
                ("recorded_at", Json::Int(i128::from(cut.recorded_at.0))),
            ]));
        }
        ctx.out.event(
            "units",
            vec![
                ("units", Json::Arr(units)),
                ("cutovers", Json::Arr(cutovers)),
            ],
            &human.join("\n"),
        );
        return Ok(());
    }

    let doc = toml::parse(fa_registry::UNITS_REGISTRY).map_err(|e| registry_error("units", e))?;
    let laws = law_rows()?;
    let rounding_name = |id: i128| {
        laws.iter()
            .find(|r| r.family == "rounding" && r.id == id)
            .map_or_else(|| id.to_string(), |r| r.name.clone())
    };
    let mut units = Vec::new();
    let mut human = Vec::new();
    for row in doc
        .arrays
        .get("unit")
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        let int = |key: &str| row.get(key).and_then(Value::as_int);
        let str_of = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or_default();
        let (Some(id), Some(version), Some(scale)) = (int("id"), int("version"), int("scale"))
        else {
            return Err(registry_error(
                "units",
                "a unit row lacks id, version or scale",
            ));
        };
        let rounding = int("rounding_default").map(rounding_name);
        human.push(format!(
            "{:>3} {:<6} v{version} scale {scale} {}",
            id,
            str_of("code"),
            str_of("kind")
        ));
        units.push(obj(vec![
            ("id", Json::Int(id)),
            ("code", s(str_of("code"))),
            ("version", Json::Int(version)),
            ("scale", Json::Int(scale)),
            ("kind", s(str_of("kind"))),
            ("iso4217", int("iso4217").map_or(Json::Null, Json::Int)),
            ("rounding_default", rounding.map_or(Json::Null, s)),
        ]));
    }
    ctx.out.event(
        "units",
        vec![("units", Json::Arr(units)), ("cutovers", Json::Null)],
        &human.join("\n"),
    );
    Ok(())
}

fn unit_add_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let Some(code) = args.positional.get(2) else {
        return Err(usage("unit add requires <code>", UNIT_EXAMPLE));
    };
    if args.positional.len() != 3 {
        return Err(usage("unexpected argument to unit add", UNIT_EXAMPLE));
    }
    if args.flag("--effective-from").is_some() || args.flag("--law").is_some() {
        return Err(usage(
            "unit add creates a v0 unit and does not accept --effective-from or --law (use `fa unit version` for precision upgrades)",
            UNIT_EXAMPLE,
        ));
    }
    let scale = parse_unit_scale(args)?;
    let kind = parse_unit_kind(args)?;
    let rounding_default = parse_rounding(args)?.unwrap_or(RoundingLaw::HalfEven);
    let key = args.flag("--key").map_or_else(
        || format!("unit-add:{code}@v0:scale={scale}"),
        str::to_string,
    );
    let description = args.flag("--description");
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "schema_change"])?;
    let mut book = ctx.books.open(args)?;
    let req = AddUnitRequest {
        code: code.clone(),
        scale,
        kind,
        rounding_default,
    };
    let recorded = book.add_unit(&req, who, key.as_bytes(), description, &cap)??;
    ctx.out.at_book(&book)?;
    let unit = &recorded.spec.definition.unit;
    let id = recorded.spec.definition.id;
    let human = format!(
        "unit {}@v{} (id {}, scale {}, {}) recorded at {}{}",
        unit.code,
        unit.version,
        id.0,
        unit.scale,
        unit_kind_name(unit.kind),
        recorded.recorded_at.0,
        if recorded.already_recorded {
            " (already recorded)"
        } else {
            ""
        }
    );
    ctx.out.event(
        "unit_registered",
        vec![
            ("unit", unit_row_json(id, unit)),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("unit_table_digest", s(hex(&recorded.unit_table_digest))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &human,
    );
    Ok(())
}

fn unit_version_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let Some(code) = args.positional.get(2) else {
        return Err(usage("unit version requires <code>", UNIT_EXAMPLE));
    };
    if args.positional.len() != 3 {
        return Err(usage("unexpected argument to unit version", UNIT_EXAMPLE));
    }
    if args.flag("--kind").is_some() || args.flag("--iso-code").is_some() {
        return Err(usage(
            "unit version inherits kind and ISO 4217 code from its predecessor; omit --kind and --iso-code",
            UNIT_EXAMPLE,
        ));
    }
    let new_scale = parse_unit_scale(args)?;
    let eff_raw = args.flag("--effective-from").ok_or_else(|| {
        usage(
            "--effective-from YYYY-MM-DD is required for unit version",
            UNIT_EXAMPLE,
        )
    })?;
    let effective_from = DateDay::parse(eff_raw).map_err(|e| {
        usage(
            format!("invalid --effective-from `{eff_raw}`: {e}"),
            UNIT_EXAMPLE,
        )
    })?;
    let law_name = args.flag("--law").unwrap_or("ExactPowerOfTen");
    let law = ScaleConversionLaw::parse(law_name).ok_or_else(|| {
        usage(
            format!(
                "unsupported scale conversion law `{law_name}`; precision versioning admits only `ExactPowerOfTen` (economic redenomination requires a distinct unit and Rate document)"
            ),
            UNIT_EXAMPLE,
        )
    })?;
    let rounding_default = parse_rounding(args)?;
    let key = args.flag("--key").map_or_else(
        || format!("unit-version:{code}:scale={new_scale}:from={effective_from}"),
        str::to_string,
    );
    let description = args.flag("--description");
    let who = ctx.principal(args);
    let cap = ctx.capability(args, &["read", "schema_change"])?;
    let mut book = ctx.books.open(args)?;
    let req = VersionUnitRequest {
        code: code.clone(),
        new_scale,
        effective_from,
        rounding_default,
        law,
    };
    let recorded = book.version_unit(&req, who, key.as_bytes(), description, &cap)??;
    ctx.out.at_book(&book)?;
    let unit = &recorded.spec.definition.unit;
    let id = recorded.spec.definition.id;
    let cut = recorded.spec.supersedes.ok_or_else(|| {
        Fail::Internal("version_unit returned specification without cutover metadata".into())
    })?;
    let from_version = unit.version.saturating_sub(1);
    let from_spelling = format!("{}@v{from_version}", unit.code);
    let to_spelling = format!("{}@v{}", unit.code, unit.version);
    let human = format!(
        "unit {from_spelling} (scale {}) -> {to_spelling} (id {}, scale {}) effective {} law {} recorded at {}{}",
        cut.previous_scale,
        id.0,
        unit.scale,
        cut.effective_from,
        cut.law.name(),
        recorded.recorded_at.0,
        if recorded.already_recorded {
            " (already recorded)"
        } else {
            ""
        }
    );
    ctx.out.event(
        "unit_versioned",
        vec![
            ("unit", unit_row_json(id, unit)),
            (
                "cutover",
                obj(vec![
                    ("from_unit", s(from_spelling)),
                    ("from_scale", Json::Int(i128::from(cut.previous_scale))),
                    ("to_unit", s(to_spelling)),
                    ("to_scale", Json::Int(i128::from(unit.scale))),
                    ("effective_from", s(cut.effective_from.render())),
                    ("law", s(cut.law.name())),
                    (
                        "control_entry",
                        s(format!("{:032x}", recorded.control_entry.0)),
                    ),
                    ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
                ]),
            ),
            (
                "control_entry",
                s(format!("{:032x}", recorded.control_entry.0)),
            ),
            ("recorded_at", Json::Int(i128::from(recorded.recorded_at.0))),
            ("unit_table_digest", s(hex(&recorded.unit_table_digest))),
            ("already_recorded", Json::Bool(recorded.already_recorded)),
        ],
        &human,
    );
    Ok(())
}
