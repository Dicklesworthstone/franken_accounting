//! Progress / no-dead-ends registry (`registries/known_dead_ends.toml`,
//! bead `fa-r8zg.49`).
//!
//! Enforces that:
//! - every required task declares its `known_good_steps` and `max_steps` bound;
//! - every `[[final_by_design]]` state cites its constitutional `plan_section`;
//! - every `[[known_dead_end]]` names a valid task, a live `owner_bead`, and an
//!   unexpired ISO `YYYY-MM-DD` `expires_on` date;
//! - any newly discovered dead end not registered here fails the gate.

use std::collections::BTreeSet;

use crate::toml::{self, Table, Value};

pub const KNOWN_DEAD_ENDS_TOML: &str = include_str!("../../../registries/known_dead_ends.toml");
const FILE: &str = "known_dead_ends.toml";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredTaskRow {
    pub id: String,
    pub known_good_steps: u64,
    pub max_steps: u64,
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalByDesignRow {
    pub id: String,
    pub task: String,
    pub state_description: String,
    pub plan_section: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDeadEndRow {
    pub id: String,
    pub task: String,
    pub accepted_state: String,
    /// The shape of `crates/fa-cli/tests/operability/dead_ends.txt` that shows
    /// it; none when every book does.
    pub shape: Option<String>,
    pub owner_bead: String,
    pub expires_on: String,
    pub reproduction_summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownDeadEndsRegistry {
    pub required_tasks: Vec<RequiredTaskRow>,
    pub final_by_design: Vec<FinalByDesignRow>,
    pub known_dead_ends: Vec<KnownDeadEndRow>,
}

/// Parse and strictly validate an ISO `YYYY-MM-DD` civil calendar date.
pub fn validate_iso_date(s: &str) -> Result<(u32, u32, u32), String> {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("invalid ISO date `{s}` (expected YYYY-MM-DD)"));
    }
    let y: u32 = s[0..4]
        .parse()
        .map_err(|_| format!("invalid year in ISO date `{s}`"))?;
    let m: u32 = s[5..7]
        .parse()
        .map_err(|_| format!("invalid month in ISO date `{s}`"))?;
    let d: u32 = s[8..10]
        .parse()
        .map_err(|_| format!("invalid day in ISO date `{s}`"))?;
    if !(2020..=2100).contains(&y) || !(1..=12).contains(&m) {
        return Err(format!("out-of-range ISO date `{s}`"));
    }
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if d == 0 || d > max_day {
        return Err(format!("invalid calendar day in ISO date `{s}`"));
    }
    Ok((y, m, d))
}

fn req_str(row: &Table, context: &str, key: &str) -> Result<String, String> {
    let val = row
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{FILE}: {context} missing non-empty string `{key}`"))?;
    Ok(val.to_string())
}

fn req_pos_u64(row: &Table, context: &str, key: &str) -> Result<u64, String> {
    let raw = row
        .get(key)
        .and_then(Value::as_int)
        .ok_or_else(|| format!("{FILE}: {context} missing integer `{key}`"))?;
    if raw <= 0 {
        return Err(format!(
            "{FILE}: {context} `{key}` must be positive (got {raw})"
        ));
    }
    Ok(raw as u64)
}

impl KnownDeadEndsRegistry {
    pub fn embedded() -> Result<Self, String> {
        Self::parse(KNOWN_DEAD_ENDS_TOML)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let doc = toml::parse(text).map_err(|e| format!("{FILE}: {e}"))?;
        let schema = doc
            .root
            .get("schema_version")
            .and_then(Value::as_int)
            .ok_or_else(|| format!("{FILE}: missing integer `schema_version`"))?;
        if schema != 1 {
            return Err(format!(
                "{FILE}: unsupported schema_version {schema} (expected 1)"
            ));
        }

        let task_tables = doc
            .arrays
            .get("required_task")
            .ok_or_else(|| format!("{FILE}: missing [[required_task]] tables"))?;
        if task_tables.is_empty() {
            return Err(format!("{FILE}: [[required_task]] must not be empty"));
        }
        let mut required_tasks = Vec::with_capacity(task_tables.len());
        let mut task_ids = BTreeSet::new();
        for row in task_tables {
            let id = req_str(row, "[[required_task]]", "id")?;
            if !task_ids.insert(id.clone()) {
                return Err(format!("{FILE}: duplicate required_task id `{id}`"));
            }
            let ctx = format!("required_task `{id}`");
            let known_good_steps = req_pos_u64(row, &ctx, "known_good_steps")?;
            let max_steps = req_pos_u64(row, &ctx, "max_steps")?;
            if max_steps < known_good_steps {
                return Err(format!(
                    "{FILE}: {ctx} max_steps ({max_steps}) < known_good_steps ({known_good_steps})"
                ));
            }
            let description = req_str(row, &ctx, "description")?;
            required_tasks.push(RequiredTaskRow {
                id,
                known_good_steps,
                max_steps,
                description,
            });
        }

        let mut final_by_design = Vec::new();
        let mut final_ids = BTreeSet::new();
        if let Some(final_tables) = doc.arrays.get("final_by_design") {
            for row in final_tables {
                let id = req_str(row, "[[final_by_design]]", "id")?;
                if !final_ids.insert(id.clone()) {
                    return Err(format!("{FILE}: duplicate final_by_design id `{id}`"));
                }
                let ctx = format!("final_by_design `{id}`");
                let task = req_str(row, &ctx, "task")?;
                if !task_ids.contains(&task) {
                    return Err(format!(
                        "{FILE}: {ctx} references unknown required_task `{task}`"
                    ));
                }
                let state_description = req_str(row, &ctx, "state_description")?;
                let plan_section = req_str(row, &ctx, "plan_section")?;
                final_by_design.push(FinalByDesignRow {
                    id,
                    task,
                    state_description,
                    plan_section,
                });
            }
        }

        let mut known_dead_ends = Vec::new();
        let mut dead_end_ids = BTreeSet::new();
        if let Some(de_tables) = doc.arrays.get("known_dead_end") {
            for row in de_tables {
                let id = req_str(row, "[[known_dead_end]]", "id")?;
                if !dead_end_ids.insert(id.clone()) {
                    return Err(format!("{FILE}: duplicate known_dead_end id `{id}`"));
                }
                if final_ids.contains(&id) {
                    return Err(format!(
                        "{FILE}: id `{id}` cannot appear in both final_by_design and known_dead_end"
                    ));
                }
                let ctx = format!("known_dead_end `{id}`");
                let task = req_str(row, &ctx, "task")?;
                if !task_ids.contains(&task) {
                    return Err(format!(
                        "{FILE}: {ctx} references unknown required_task `{task}`"
                    ));
                }
                let accepted_state = req_str(row, &ctx, "accepted_state")?;
                let shape = match row.get("shape") {
                    Some(_) => Some(req_str(row, &ctx, "shape")?),
                    None => None,
                };
                let owner_bead = req_str(row, &ctx, "owner_bead")?;
                let expires_on = req_str(row, &ctx, "expires_on")?;
                validate_iso_date(&expires_on)
                    .map_err(|e| format!("{FILE}: {ctx} `expires_on`: {e}"))?;
                let reproduction_summary = req_str(row, &ctx, "reproduction_summary")?;
                known_dead_ends.push(KnownDeadEndRow {
                    id,
                    task,
                    accepted_state,
                    shape,
                    owner_bead,
                    expires_on,
                    reproduction_summary,
                });
            }
        }

        Ok(Self {
            required_tasks,
            final_by_design,
            known_dead_ends,
        })
    }

    /// Validate that every `[[known_dead_end]]` has an unexpired `expires_on`
    /// date relative to `today_ymd` (`expires_on >= today_ymd`) and, when
    /// `open_beads` is supplied, cites a live (`open` or `in_progress`) bead.
    pub fn validate(
        &self,
        today_ymd: &str,
        open_beads: Option<&BTreeSet<String>>,
    ) -> Result<(), String> {
        let today =
            validate_iso_date(today_ymd).map_err(|e| format!("{FILE}: validation date: {e}"))?;
        for row in &self.known_dead_ends {
            let exp = validate_iso_date(&row.expires_on)
                .map_err(|e| format!("{FILE}: known_dead_end `{}`: {e}", row.id))?;
            if exp < today {
                return Err(format!(
                    "{FILE}: known_dead_end `{}` (owner `{}`) expired on {} (today is {today_ymd})",
                    row.id, row.owner_bead, row.expires_on
                ));
            }
            if let Some(open) = open_beads
                && !open.contains(&row.owner_bead)
            {
                return Err(format!(
                    "{FILE}: known_dead_end `{}` cites owner_bead `{}` which is not open or in_progress in .beads/issues.jsonl",
                    row.id, row.owner_bead
                ));
            }
        }
        Ok(())
    }

    /// Fail closed if any discovered dead end id is neither registered in
    /// `known_dead_ends` nor declared `final_by_design`.
    pub fn check_discovered_dead_ends(&self, discovered: &[&str]) -> Result<(), String> {
        let allowed: BTreeSet<&str> = self
            .known_dead_ends
            .iter()
            .map(|r| r.id.as_str())
            .chain(self.final_by_design.iter().map(|r| r.id.as_str()))
            .collect();
        let unknown: Vec<&str> = discovered
            .iter()
            .copied()
            .filter(|id| !allowed.contains(id))
            .collect();
        if !unknown.is_empty() {
            return Err(format!(
                "{FILE}: unregistered dead end(s) discovered: {}",
                unknown.join(", ")
            ));
        }
        Ok(())
    }
}
