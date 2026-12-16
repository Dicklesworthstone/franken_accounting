//! `registries/holidays.toml`: explicit business-day holiday tables
//! (plan §7.2, §11.2; beads `fa-94qd`, `fa-m35p`).
//!
//! Holiday tables are explicit civil-date data, never host locale or implicit
//! observance rules. Consumed by `fa-lantern`'s `jet.weekend_holiday` procedure
//! via [`fa_time::BusinessCalendar`].

use std::collections::BTreeSet;

use fa_time::{BusinessCalendar, DateDay, Weekday};

use crate::toml::{Table, Value};
use crate::{RegistryError, invalid, load, req_int, req_str};

const HOLIDAYS: &str = include_str!("../../../registries/holidays.toml");
const R: &str = "holidays.toml";

/// One registered business-day calendar with explicit working weekdays and
/// observed holiday dates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolidayCalendarRow {
    pub id: u32,
    pub code: String,
    pub name: String,
    pub working_days: Vec<Weekday>,
    pub holidays: Vec<DateDay>,
}

impl HolidayCalendarRow {
    /// Materialize this registered row as an [`fa_time::BusinessCalendar`].
    pub fn to_business_calendar(&self) -> Result<BusinessCalendar, RegistryError> {
        BusinessCalendar::new(&self.working_days, self.holidays.clone())
            .map_err(|e| invalid(R, format!("calendar `{}` ({}): {e}", self.code, self.id)))
    }
}

/// The embedded `registries/holidays.toml` registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolidayCalendars {
    pub rows: Vec<HolidayCalendarRow>,
}

fn str_array(t: &Table, key: &str) -> Result<Vec<String>, RegistryError> {
    let arr = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(R, format!("missing array `{key}`")))?;
    arr.iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| invalid(R, format!("`{key}` contains non-string")))
        })
        .collect()
}

fn parse_weekday(token: &str) -> Result<Weekday, RegistryError> {
    match token {
        "Mon" | "Monday" => Ok(Weekday::Monday),
        "Tue" | "Tuesday" => Ok(Weekday::Tuesday),
        "Wed" | "Wednesday" => Ok(Weekday::Wednesday),
        "Thu" | "Thursday" => Ok(Weekday::Thursday),
        "Fri" | "Friday" => Ok(Weekday::Friday),
        "Sat" | "Saturday" => Ok(Weekday::Saturday),
        "Sun" | "Sunday" => Ok(Weekday::Sunday),
        other => Err(invalid(R, format!("unknown weekday token `{other}`"))),
    }
}

impl HolidayCalendars {
    pub fn embedded() -> Result<Self, RegistryError> {
        Self::from_text(HOLIDAYS)
    }

    pub fn from_text(text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        let version = doc
            .root
            .get("schema_version")
            .and_then(crate::toml::Value::as_int)
            .ok_or_else(|| invalid(R, "missing `schema_version`"))?;
        if version != 1 {
            return Err(invalid(R, format!("unsupported schema_version {version}")));
        }
        let tables = doc
            .arrays
            .get("calendar")
            .ok_or_else(|| invalid(R, "missing [[calendar]] rows"))?;
        let mut seen_ids = BTreeSet::new();
        let mut seen_codes = BTreeSet::new();
        let mut rows = Vec::with_capacity(tables.len());
        for t in tables {
            let id_raw = req_int(R, t, "id")?;
            let id = u32::try_from(id_raw)
                .map_err(|_| invalid(R, format!("calendar id out of u32 range: {id_raw}")))?;
            let code = req_str(R, t, "code")?.to_string();
            let name = req_str(R, t, "name")?.to_string();
            if code.is_empty() || name.is_empty() {
                return Err(invalid(R, format!("calendar {id}: empty code or name")));
            }
            if !seen_ids.insert(id) {
                return Err(invalid(R, format!("duplicate calendar id {id}")));
            }
            if !seen_codes.insert(code.clone()) {
                return Err(invalid(R, format!("duplicate calendar code `{code}`")));
            }
            let working_tokens = str_array(t, "working_days")?;
            let mut working_days = Vec::with_capacity(working_tokens.len());
            for tok in &working_tokens {
                working_days.push(parse_weekday(tok)?);
            }
            if working_days.is_empty() {
                return Err(invalid(
                    R,
                    format!("calendar `{code}` ({id}) must declare at least one working weekday"),
                ));
            }
            let holiday_tokens = str_array(t, "holidays")?;
            let mut holidays = Vec::with_capacity(holiday_tokens.len());
            let mut seen_dates = BTreeSet::new();
            for tok in &holiday_tokens {
                let day = DateDay::parse(tok).map_err(|e| {
                    invalid(R, format!("calendar `{code}` ({id}) holiday `{tok}`: {e}"))
                })?;
                if !seen_dates.insert(day) {
                    return Err(invalid(
                        R,
                        format!("calendar `{code}` ({id}) lists duplicate holiday `{tok}`"),
                    ));
                }
                holidays.push(day);
            }
            let row = HolidayCalendarRow {
                id,
                code,
                name,
                working_days,
                holidays,
            };
            // Verify the row constructs a valid BusinessCalendar.
            let _ = row.to_business_calendar()?;
            rows.push(row);
        }
        if rows.is_empty() {
            return Err(invalid(R, "at least one [[calendar]] row is required"));
        }
        Ok(Self { rows })
    }

    #[must_use]
    pub fn by_id(&self, id: u32) -> Option<&HolidayCalendarRow> {
        self.rows.iter().find(|r| r.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_holiday_calendars_parse_and_classify_known_dates() {
        let calendars = HolidayCalendars::embedded().expect("holidays.toml parses");
        assert!(calendars.rows.len() >= 3);
        let us = calendars
            .by_id(1)
            .expect("us_federal calendar")
            .to_business_calendar()
            .expect("valid us_federal business calendar");
        assert_eq!(calendars.by_id(1).unwrap().code, "us_federal");
        // Friday 2026-07-03 is observed Independence Day (non-business day).
        assert!(!us.is_business_day(DateDay::from_ymd(2026, 7, 3).unwrap()));
        // Thursday 2026-11-26 is US Thanksgiving (non-business day).
        assert!(!us.is_business_day(DateDay::from_ymd(2026, 11, 26).unwrap()));
        // Regular Wednesday 2026-07-08 is a business day.
        assert!(us.is_business_day(DateDay::from_ymd(2026, 7, 8).unwrap()));

        // weekends_only treats 2026-11-26 (Thursday) as a business day.
        let wk = calendars
            .by_id(0)
            .expect("weekends_only calendar")
            .to_business_calendar()
            .expect("valid weekends_only calendar");
        assert!(wk.is_business_day(DateDay::from_ymd(2026, 11, 26).unwrap()));
        assert!(!wk.is_business_day(DateDay::from_ymd(2026, 7, 4).unwrap()));
    }

    #[test]
    fn malformed_holiday_tables_are_refused() {
        let bad_date = r#"schema_version = 1
[[calendar]]
id = 1
code = "bad"
name = "Bad"
working_days = ["Mon"]
holidays = ["2026-02-30"]
"#;
        assert!(HolidayCalendars::from_text(bad_date).is_err());

        let dup_date = r#"schema_version = 1
[[calendar]]
id = 1
code = "dup"
name = "Dup"
working_days = ["Mon"]
holidays = ["2026-01-01", "2026-01-01"]
"#;
        assert!(HolidayCalendars::from_text(dup_date).is_err());

        let empty_week = r#"schema_version = 1
[[calendar]]
id = 1
code = "empty"
name = "Empty"
working_days = []
holidays = []
"#;
        assert!(HolidayCalendars::from_text(empty_week).is_err());
    }
}
