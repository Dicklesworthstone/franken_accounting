//! The native AR/AP wrapper's original registry closure, independently bound
//! alongside the nested stock report's four canonical registry documents.

use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, Value, boolean, document, hash_parts, integer, invalid, rows, string};
use crate::report::native_subledger::Version;

const NAMES: [&str; 6] = [
    "account_types",
    "entry_classes",
    "units",
    "foundations",
    "control_payload",
    "symbols",
];

const DESIGNATION: &str = "fa-journal::subledger::NativeSubledgerSpec; SchemaChange subkind 15";

/// The identities of the vertices and edges the detail and control folds read.
const SYMBOLS: [(&str, i128, &str); 9] = [
    ("label", 3, "Account"),
    ("label", 5, "DimensionValue"),
    ("label", 9, "Entry"),
    ("label", 10, "Leg"),
    ("label", 12, "Party"),
    ("label", 15, "Subledger"),
    ("relation", 3, "FOR"),
    ("relation", 18, "CONTROLS"),
    ("relation", 28, "IN_BOOK"),
];

pub(in crate::report) fn verify(
    inputs: &[(&str, &[u8])],
    native_digest: &[u8; 32],
    version: Version,
    subledger_digest: &[u8; 32],
) -> Result<Vec<u32>, ReportError> {
    if inputs.iter().map(|(name, _)| *name).ne(NAMES) {
        return Err(invalid(
            "native subledger bundles require all six registry documents in exact closure order",
        ));
    }
    let (units, _) = super::verify(&inputs[..4], native_digest, false)?;
    if version == Version::V1 {
        let mut transcript = Vec::new();
        for index in [4, 1, 5] {
            let (name, bytes) = inputs[index];
            transcript.extend_from_slice(name.as_bytes());
            transcript.push(0);
            transcript.extend_from_slice(&hash_parts(b"fa:registry-canonical-digest:v1", &[bytes]));
        }
        if hash_parts(b"fa:native-subledger-registry:v1", &[&transcript]) != *subledger_digest {
            return Err(invalid(
                "control-payload, entry-class or symbol registry differs from the native subledger certificate closure",
            ));
        }
    }
    let control = document(inputs[4].1)?;
    if string(&control.root, "name")? != "ControlPayload"
        || integer(&control.root, "major")? != 1
        || !(0..=1).contains(&integer(&control.root, "minor")?)
        || !boolean(&control.root, "externally_verifiable")?
    {
        return Err(invalid("unsupported control-payload registry version"));
    }
    let Some(Value::Array(tags)) = control.root.get("variant_tags") else {
        return Err(invalid(
            "control-payload registry omits its closed variant tags",
        ));
    };
    let mut names = BTreeMap::new();
    for tag in tags {
        let Value::Text(tag) = tag else {
            return Err(invalid("control-payload variant tags must be text"));
        };
        let Some((number, name)) = tag
            .split_once(':')
            .and_then(|(number, name)| Some((number.parse::<u32>().ok()?, name)))
        else {
            return Err(invalid(
                "a control-payload variant tag must be `<number>:<name>`",
            ));
        };
        if names.insert(number, name).is_some() {
            return Err(invalid("control-payload registry repeats a variant tag"));
        }
    }
    if names.get(&1) != Some(&"SchemaChange") {
        return Err(invalid("control-payload registry omits SchemaChange tag 1"));
    }
    let declarations: Vec<_> = rows(&control, "decision")?.iter()
        .filter(|row| matches!(row.get("field"), Some(Value::Text(field)) if field == "SchemaChange.kind=15"))
        .collect();
    let [declaration] = declarations.as_slice() else {
        return Err(invalid(
            "control-payload registry must identify native subledger kind 15 exactly once",
        ));
    };
    if string(declaration, "code_type")? != DESIGNATION {
        return Err(invalid(
            "unsupported native subledger designation semantics",
        ));
    }

    let symbols = document(inputs[5].1)?;
    if symbols.root.len() != 1 || symbols.named_tables != 0 || symbols.arrays.len() != 3 {
        return Err(invalid(
            "unsupported native subledger symbol registry shape",
        ));
    }
    for table in ["label", "property", "relation"] {
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        for row in rows(&symbols, table)? {
            let id = integer(row, "id")?;
            let name = string(row, "name")?;
            if row.len() != 2
                || id <= 0
                || id > u32::MAX as i128
                || name.is_empty()
                || !ids.insert(id)
                || !names.insert(name)
            {
                return Err(invalid(
                    "symbol registry has invalid or duplicate identifiers",
                ));
            }
        }
    }
    for (table, id, name) in SYMBOLS {
        if !rows(&symbols, table)?.iter().any(|row| {
            matches!(row.get("id"), Some(Value::Int(value)) if *value == id)
                && matches!(row.get("name"), Some(Value::Text(value)) if value == name)
        }) {
            return Err(invalid(
                "native subledger symbols differ from the supported fixed identities",
            ));
        }
    }
    // Every bound row now has the one meaning this verifier supports. Version
    // 2 commits to those rows, so later unrelated rows may travel along.
    if version == Version::V2 && bound_digest() != *subledger_digest {
        return Err(invalid(
            "the native subledger certificate binds other registry rows than its bundle carries",
        ));
    }
    Ok(units)
}

/// Version 2's digest over the rows checked above, as (name, value) pairs.
fn bound_digest() -> [u8; 32] {
    let mut bound = vec![
        ("control_payload.name".to_string(), "ControlPayload"),
        ("control_payload.major".to_string(), "1"),
        ("control_payload.variant.1".to_string(), "1:SchemaChange"),
        (
            "control_payload.SchemaChange.kind=15".to_string(),
            DESIGNATION,
        ),
    ];
    bound.extend(SYMBOLS.map(|(table, id, name)| (format!("symbols.{table}.{id}"), name)));
    let mut transcript = Vec::new();
    for (name, value) in &bound {
        for part in [name.as_bytes(), value.as_bytes()] {
            transcript.extend_from_slice(&(part.len() as u32).to_le_bytes());
            transcript.extend_from_slice(part);
        }
    }
    hash_parts(b"fa:native-subledger-registry:v2", &[&transcript])
}
