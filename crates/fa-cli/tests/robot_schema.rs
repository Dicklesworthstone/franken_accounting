//! The robot-schema fixture pin (plan Appendix D; AGENTS.md "the robot-schema
//! fixture pin"; bead fa-12x): `fa robot-docs schema --json` equals
//! `registries/robot_schema/<v>.jsonl` byte for byte, where `<v>` is the
//! envelope version. A change to any event, shape, or the envelope is a
//! deliberate fixture edit reviewed with it, never a silent drift; a new
//! envelope version gets its own fixture file. `scripts/check.sh` runs this
//! target as its `robot-schema` step.

use std::process::Command;

/// The first pin, at envelope version 1.
const FIXTURE: &str = include_str!("../../../registries/robot_schema/1.jsonl");

#[test]
fn the_robot_schema_is_pinned_byte_for_byte() {
    assert_eq!(
        fa_cli::verbs::ENVELOPE_VERSION,
        1,
        "a new envelope version needs its own fixture file"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_fa"))
        .args(["robot-docs", "schema", "--json"])
        .env_remove("FA_BOOK")
        .output()
        .expect("run fa");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
    assert_eq!(stdout.lines().count(), 1, "one robot line");
    let drift = stdout
        .bytes()
        .zip(FIXTURE.bytes())
        .position(|(a, b)| a != b)
        .or_else(|| (stdout.len() != FIXTURE.len()).then(|| stdout.len().min(FIXTURE.len())));
    // Up to 60 bytes either side of `at`, widened to character boundaries.
    let around = |text: &str, at: usize| -> String {
        let mut from = at.saturating_sub(60).min(text.len());
        while !text.is_char_boundary(from) {
            from -= 1;
        }
        let mut to = (at + 60).min(text.len());
        while !text.is_char_boundary(to) {
            to += 1;
        }
        text.get(from..to).unwrap_or_default().to_string()
    };
    if drift.is_some() {
        // The binary's whole line, so the drift can be reviewed against the
        // registry change that caused it (the fixture is edited with it).
        println!("----- fa robot-docs schema --json (binary) -----\n{stdout}----- end -----");
    }
    assert!(
        drift.is_none(),
        "registries/robot_schema/1.jsonl drifts from `fa robot-docs schema --json` at byte {}:\n  binary:  …{}…\n  fixture: …{}…\nEdit the registry and the fixture together (the change is part of the contract).",
        drift.unwrap_or_default(),
        around(&stdout, drift.unwrap_or_default()),
        around(FIXTURE, drift.unwrap_or_default()),
    );
}

/// The pin is the robot line itself: the Appendix D envelope with the
/// schema under `data`, about no book.
#[test]
fn the_fixture_is_one_appendix_d_robot_line() {
    let reg = fa_cli::verbs::registry().expect("verbs.toml");
    let line = FIXTURE.strip_suffix('\n').unwrap_or(FIXTURE);
    assert!(!line.contains('\n'), "exactly one line");
    assert_eq!(reg.check_line(line), Ok("robot_schema"));
    assert!(line.contains(r#""book":null"#) && line.contains(r#""v":1"#));
}

mod robot_schema_contract {
    use super::{Command, FIXTURE};
    use fa_cli::json::{self, Json};
    use fa_cli::verbs::{Schema, registry};

    fn rows<'a>(line: &'a Json, key: &str) -> &'a [Json] {
        line.get("data")
            .and_then(|data| data.get(key))
            .and_then(Json::as_arr)
            .expect("schema inventory")
    }

    // The envelope permits arrays of schema descriptions. Check their contents
    // independently, including order, field types, optionality and all emitters.
    fn check(rows: &[Json], schemas: &[Schema], events: bool) -> Result<(), String> {
        let reg = registry().expect("verbs.toml");
        for (i, schema) in schemas.iter().enumerate() {
            let name = &schema.name;
            let row = rows.get(i).ok_or_else(|| format!("missing {name}"))?;
            if row.get("name").and_then(Json::as_str) != Some(name.as_str()) {
                return Err(format!("expected {name} at {i}"));
            }
            let fields = row.get("fields").and_then(Json::as_arr).unwrap_or_default();
            if fields.len() != schema.fields.len() {
                return Err(format!("{name} field count"));
            }
            for (field, expected) in fields.iter().zip(&schema.fields) {
                if field.get("name").and_then(Json::as_str) != Some(expected.name.as_str())
                    || field.get("type").and_then(Json::as_str) != Some(expected.type_text.as_str())
                {
                    return Err(format!("{name}.{}", expected.name));
                }
            }
            if events {
                let verbs = reg.emitters(name).into_iter().map(|v| Json::Str(v.into()));
                if row.get("verbs") != Some(&Json::Arr(verbs.collect()))
                    || row.get("book") != Some(&Json::Bool(schema.book))
                {
                    return Err(format!("{name} emitters or scope"));
                }
            }
        }
        if rows.len() != schemas.len() {
            return Err("unexpected schema row".into());
        }
        Ok(())
    }

    #[test]
    fn close_and_acquisition_outputs_match_the_discovered_schema() {
        let reg = registry().expect("verbs.toml");
        let pin = json::parse(FIXTURE).unwrap();
        check(rows(&pin, "events"), &reg.events, true).unwrap();
        check(rows(&pin, "shapes"), &reg.shapes, false).unwrap();
        // Compare per-event discovery with the complete contract. The closing
        // and acquisition integration suites check the populated event streams.
        for (verb, event) in [
            ("entity", "acquisition_allocation_recorded"),
            ("entity", "acquisition_allocations"),
            ("close", "completed_close_statements"),
            ("close", "statement"),
            ("close", "custom_statement"),
            ("close", "functional_custom_statement"),
        ] {
            assert!(reg.emitters(event).contains(&verb), "{verb} -> {event}");
            let out = Command::new(env!("CARGO_BIN_EXE_fa"))
                .args(["robot-docs", "schema", event, "--json"])
                .env_remove("FA_BOOK")
                .output()
                .unwrap();
            assert!(out.status.success(), "{event}: {out:?}");
            let line = String::from_utf8(out.stdout).unwrap();
            assert_eq!(reg.check_line(line.trim_end()), Ok("robot_schema"));
            let found = json::parse(&line).unwrap();
            let expected = reg.event(event).unwrap();
            check(rows(&found, "events"), std::slice::from_ref(expected), true).unwrap();
            let nested: Vec<_> = reg.closure(&[expected]).into_iter().cloned().collect();
            check(rows(&found, "shapes"), &nested, false).unwrap();
        }
    }

    #[test]
    fn rejects_missing_nested_shape_or_emitting_verb() {
        let reg = registry().expect("verbs.toml");
        let pin = json::parse(FIXTURE).unwrap();
        for (kind, name, from, to, diagnostic) in [
            ("events", "statement", r#""close","#, "", "emitters"),
            (
                "events",
                "acquisition_allocations",
                r#"["entity"]"#,
                r#"["entity","close"]"#,
                "emitters",
            ),
            (
                "shapes",
                "completed_close_statement",
                r#""hex?""#,
                r#""hex""#,
                "transmittal_document",
            ),
            (
                "events",
                "acquisition_allocations",
                r#"{"name":"known_at","type":"seq"},"#,
                "",
                "field count",
            ),
        ] {
            let mut altered = rows(&pin, kind).to_vec();
            let row = altered
                .iter_mut()
                .find(|r| r.get("name").and_then(Json::as_str) == Some(name))
                .unwrap();
            let original = row.render();
            assert_eq!(original.matches(from).count(), 1, "{name}");
            *row = json::parse(&original.replacen(from, to, 1)).unwrap();
            let events = kind == "events";
            let schemas = if events { &reg.events } else { &reg.shapes };
            let error = check(&altered, schemas, events).unwrap_err();
            assert!(
                error.contains(name) && error.contains(diagnostic),
                "{error}"
            );
        }
        for (kind, name) in [
            ("events", "completed_close_statements"),
            ("shapes", "acquisition_allocation_summary"),
        ] {
            let mut altered = rows(&pin, kind).to_vec();
            altered.retain(|r| r.get("name").and_then(Json::as_str) != Some(name));
            let events = kind == "events";
            let schemas = if events { &reg.events } else { &reg.shapes };
            assert!(check(&altered, schemas, events).unwrap_err().contains(name));
        }
    }
}
