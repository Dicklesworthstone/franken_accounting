//! Read reach under a capability's scope caveats (plan §14.2, doctrine 8):
//! the literal model of which reads the `periods`, `effective` and
//! `known_at` caveats admit, decided from the request alone before anything
//! is read.
//!
//! A read reaches a recorded frontier, a set of periods (`None`: every
//! period) and the last effective day it runs through (`None`: unbounded,
//! or not known before the read). Each caveat the scope carries must cover
//! its dimension, judged in the kernel's order (the known-at pin, then
//! periods, then effective), and the first that does not names the refusal.
//! What a report reaches follows from what it folds:
//! - a stock balance (a trial balance, a stock statement column) runs from
//!   inception through the latest selected period's last day, so it reaches
//!   every period;
//! - activity (a period's activity, an activity statement column, one
//!   account's explanation) reaches exactly its periods, through the latest
//!   of their last days;
//! - a stock as of a civil day reaches every period, through that day;
//! - open items, an entry, its lineage or its evidence reach the whole book.
//!
//! A period code the calendar does not have bounds nothing, so an
//! `effective` caveat refuses it; a `periods` caveat refuses it unless it
//! names it.

use std::collections::{BTreeMap, BTreeSet};

use fa_time::DateDay;

/// A capability's read-scope caveats in plain values; `None` is no caveat.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub periods: Option<BTreeSet<String>>,
    pub effective_through: Option<DateDay>,
    pub known_at_most: Option<u64>,
}

/// What a read folds, by period code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// A stock balance through the latest of these periods.
    Stock(Vec<String>),
    /// The activity of exactly these periods.
    Activity(Vec<String>),
    /// A stock balance as of a civil day.
    AsOf(DateDay),
    /// Every period and effective date.
    WholeBook,
}

/// Whether `scope` admits `read` at recorded frontier `at`; `last_day`
/// names each period's last civil day (`None`: not a period of the
/// calendar). A refusal names the caveat that does not cover the read.
pub fn judge(
    scope: &Scope,
    read: &Read,
    at: u64,
    last_day: impl Fn(&str) -> Option<DateDay>,
) -> Result<(), &'static str> {
    if scope.known_at_most.is_some_and(|pin| at > pin) {
        return Err("known_at");
    }
    let latest = |codes: &[String]| -> Option<DateDay> {
        let mut through: Option<DateDay> = None;
        for code in codes {
            let day = last_day(code)?;
            through = Some(through.map_or(day, |seen| seen.max(day)));
        }
        through
    };
    let (periods, through) = match read {
        Read::Stock(codes) => (None, latest(codes)),
        Read::Activity(codes) => (Some(codes.as_slice()), latest(codes)),
        Read::AsOf(day) => (None, Some(*day)),
        Read::WholeBook => (None, None),
    };
    if let Some(held) = &scope.periods {
        let Some(codes) = periods else {
            return Err("periods");
        };
        if codes.iter().any(|code| !held.contains(code)) {
            return Err("periods");
        }
    }
    if let Some(bound) = scope.effective_through {
        match through {
            Some(day) if day <= bound => {}
            _ => return Err("effective"),
        }
    }
    Ok(())
}

/// Complete plain-data read-scope caveats for whole-entry visibility at HEAD
/// and whole-book read admission (plan §14.2, `FA-INV-10.whole-entry`,
/// `fa-0x0`), covering all seven scope dimensions without engine or substrate
/// types. `None` means no caveat on that dimension.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryScope {
    /// Expanded set of authorized account codes (all descendants of the
    /// capability's `accounts` roots at the admitted chart epoch).
    pub accounts: Option<BTreeSet<String>>,
    /// Authorized legal entity codes (caveat tag 14).
    pub entities: Option<BTreeSet<String>>,
    /// Required dimension-code -> authorized value-codes map (caveat tag 15).
    /// Conjunctive across dimension keys; every leg must carry every required
    /// dimension with an admitted value.
    pub dimensions: Option<BTreeMap<String, BTreeSet<String>>>,
    /// Authorized period codes (caveat tag 4).
    pub periods: Option<BTreeSet<String>>,
    /// Upper bound on effective civil day (caveat tag 5).
    pub effective_through: Option<DateDay>,
    /// Upper bound on recorded `CommitSeq` (caveat tag 6).
    pub known_at_most: Option<u64>,
    /// Authorized entry class names (caveat tag 13).
    pub classes: Option<BTreeSet<String>>,
}

/// Plain-data footprint of one entry leg for the whole-entry visibility oracle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFootprintLeg {
    pub account: String,
    pub entity: Option<String>,
    pub dimensions: BTreeMap<String, String>,
}

/// Plain-data footprint of one committed entry for the whole-entry visibility
/// oracle (`FA-INV-10.whole-entry`). Undated book-scoped controls have
/// `period = None`, `effective_date = None`, and empty `legs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryFootprint {
    pub class: String,
    pub period: Option<String>,
    pub effective_date: Option<DateDay>,
    pub legs: Vec<EntryFootprintLeg>,
}

/// Whole-book read admission (`admit_reads`, doctrine 8): any leg-level scope
/// caveat (`accounts`, `entities`, `dimensions`) refuses a whole-book read
/// before storage observation, naming the first blocking caveat in kernel
/// order (`accounts`, then `entities`, then `dimensions`).
pub fn admit_whole_book_read(scope: &EntryScope) -> Result<(), &'static str> {
    if scope.accounts.is_some() {
        return Err("accounts");
    }
    if scope.entities.is_some() {
        return Err("entities");
    }
    if scope.dimensions.is_some() {
        return Err("dimensions");
    }
    Ok(())
}

/// Whole-entry visibility oracle at the trunk HEAD (`read_entry_scoped_at_head`,
/// plan §14.2, `FA-INV-10.whole-entry`):
/// - a `known_at` pin refuses HEAD reads before storage observation
///   (`Err("known_at")`);
/// - otherwise an entry is visible (`Ok(true)`) iff its class, period,
///   effective date, and **every** leg's account, legal entity, and required
///   dimensions lie inside the scope;
/// - an undated book-scoped control (`legs.is_empty()` / `effective_date = None`)
///   is invisible whenever any leg-scoped or temporal caveat is present.
pub fn entry_visible_at_head(
    scope: &EntryScope,
    entry: &EntryFootprint,
) -> Result<bool, &'static str> {
    if scope.known_at_most.is_some() {
        return Err("known_at");
    }
    if let Some(allowed_classes) = &scope.classes
        && !allowed_classes.contains(&entry.class)
    {
        return Ok(false);
    }
    if let Some(allowed_periods) = &scope.periods {
        let Some(period) = &entry.period else {
            return Ok(false);
        };
        if !allowed_periods.contains(period) {
            return Ok(false);
        }
    }
    if let Some(bound) = scope.effective_through {
        let Some(day) = entry.effective_date else {
            return Ok(false);
        };
        if day > bound {
            return Ok(false);
        }
    }
    let has_leg_scope =
        scope.accounts.is_some() || scope.entities.is_some() || scope.dimensions.is_some();
    if has_leg_scope {
        if entry.legs.is_empty() {
            return Ok(false);
        }
        for leg in &entry.legs {
            if let Some(allowed_accounts) = &scope.accounts
                && !allowed_accounts.contains(&leg.account)
            {
                return Ok(false);
            }
            if let Some(allowed_entities) = &scope.entities {
                let Some(entity) = &leg.entity else {
                    return Ok(false);
                };
                if !allowed_entities.contains(entity) {
                    return Ok(false);
                }
            }
            if let Some(required_dims) = &scope.dimensions {
                for (dim, allowed_vals) in required_dims {
                    let Some(val) = leg.dimensions.get(dim) else {
                        return Ok(false);
                    };
                    if !allowed_vals.contains(val) {
                        return Ok(false);
                    }
                }
            }
        }
    }
    Ok(true)
}

/// One plain leg input for the reference scoped period-activity fold
/// (plan §14.2, FA-INV-10.whole-entry, bead fa-0x0.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedLeg {
    pub account: String,
    pub unit_id: u32,
    pub debit: bool,
    pub amount: i128,
}

/// One plain entry input for the reference scoped period-activity fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedEntry {
    pub id: String,
    pub period: String,
    pub pending: bool,
    pub resolved: bool,
    pub legs: Vec<ScopedLeg>,
}

/// One folded `(account, unit_id)` row in the reference scoped period-activity
/// output. Contains only accounts inside the authorized subtree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedActivityRow {
    pub account: String,
    pub unit_id: u32,
    pub debits: i128,
    pub credits: i128,
    pub debits_pending: i128,
    pub credits_pending: i128,
}

/// One observable entry under whole-entry visibility (plan §14.2).
/// Mixed-scope entries appear here ONLY when `allow_partial_view` is true, and
/// even then carry only their in-scope legs (never sibling accounts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedEntryObservation {
    pub id: String,
    pub partially_visible: bool,
    pub visible_legs: Vec<ScopedLeg>,
}

/// Complete output of the reference scoped period-activity fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedActivityOracle {
    pub rows: Vec<ScopedActivityRow>,
    pub unit_totals: BTreeMap<u32, (i128, i128)>,
    pub pending_unit_totals: BTreeMap<u32, (i128, i128)>,
    pub observable_entries: Vec<ScopedEntryObservation>,
}

/// Reference scoped period-activity fold (plan §14.2, FA-INV-10.whole-entry):
/// - folds ONLY legs whose account is in `allowed_accounts` for entries in
///   `selected_periods` (skipping resolved pending holds);
/// - includes in-scope legs of mixed-scope entries in account totals (a balance
///   cannot exclude legs that exist);
/// - keeps mixed-scope entries unobservable under ordinary `Read`
///   (`allow_partial_view = false`), exposing neither their identity nor any
///   sibling account; under `allow_partial_view = true`, exposes only the
///   in-scope legs marked `partially_visible = true`.
#[must_use]
pub fn fold_scoped_period_activity(
    entries: &[ScopedEntry],
    selected_periods: &BTreeSet<String>,
    allowed_accounts: &BTreeSet<String>,
    allow_partial_view: bool,
) -> ScopedActivityOracle {
    let mut sums: BTreeMap<(String, u32), [i128; 4]> = BTreeMap::new();
    let mut observable_entries = Vec::new();
    for entry in entries {
        if entry.legs.is_empty()
            || (entry.pending && entry.resolved)
            || !selected_periods.contains(&entry.period)
        {
            continue;
        }
        let visible_legs: Vec<ScopedLeg> = entry
            .legs
            .iter()
            .filter(|leg| allowed_accounts.contains(&leg.account))
            .cloned()
            .collect();
        if visible_legs.is_empty() {
            continue;
        }
        let partially_visible = visible_legs.len() < entry.legs.len();
        for leg in &visible_legs {
            let cell = sums
                .entry((leg.account.clone(), leg.unit_id))
                .or_insert([0; 4]);
            let slot = match (entry.pending, leg.debit) {
                (false, true) => 0,
                (false, false) => 1,
                (true, true) => 2,
                (true, false) => 3,
            };
            cell[slot] = cell[slot]
                .checked_add(leg.amount)
                .expect("reference scoped activity mantissa overflow");
        }
        if !partially_visible || allow_partial_view {
            observable_entries.push(ScopedEntryObservation {
                id: entry.id.clone(),
                partially_visible,
                visible_legs,
            });
        }
    }
    let mut rows = Vec::with_capacity(sums.len());
    let mut unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    let mut pending_unit_totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
    for ((account, unit_id), [debits, credits, debits_pending, credits_pending]) in sums {
        let t = unit_totals.entry(unit_id).or_insert((0, 0));
        t.0 = t.0.checked_add(debits).expect("reference debit total");
        t.1 = t.1.checked_add(credits).expect("reference credit total");
        let p = pending_unit_totals.entry(unit_id).or_insert((0, 0));
        p.0 =
            p.0.checked_add(debits_pending)
                .expect("reference pending debit total");
        p.1 =
            p.1.checked_add(credits_pending)
                .expect("reference pending credit total");
        rows.push(ScopedActivityRow {
            account,
            unit_id,
            debits,
            credits,
            debits_pending,
            credits_pending,
        });
    }
    ScopedActivityOracle {
        rows,
        unit_totals,
        pending_unit_totals,
        observable_entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(list: &[&str]) -> Vec<String> {
        list.iter().map(|c| (*c).to_string()).collect()
    }

    /// March and April of 2026, by their last days.
    fn last_day(code: &str) -> Option<DateDay> {
        match code {
            "P03" => DateDay::parse("2026-03-31").ok(),
            "P04" => DateDay::parse("2026-04-30").ok(),
            _ => None,
        }
    }

    #[test]
    fn each_caveat_refuses_what_it_does_not_cover_and_admits_the_rest() {
        let march = Scope {
            periods: Some(["P03".to_string()].into_iter().collect()),
            ..Scope::default()
        };
        let through = Scope {
            effective_through: DateDay::parse("2026-03-31").ok(),
            ..Scope::default()
        };
        let pinned = Scope {
            known_at_most: Some(5),
            ..Scope::default()
        };
        let march_day = DateDay::parse("2026-03-20").unwrap();
        for (scope, read, at, verdict) in [
            (&march, Read::Activity(codes(&["P03"])), 9, Ok(())),
            (
                &march,
                Read::Activity(codes(&["P03", "P04"])),
                9,
                Err("periods"),
            ),
            (&march, Read::Stock(codes(&["P03"])), 9, Err("periods")),
            (&march, Read::AsOf(march_day), 9, Err("periods")),
            (&march, Read::WholeBook, 9, Err("periods")),
            (&through, Read::Stock(codes(&["P03"])), 9, Ok(())),
            (&through, Read::Stock(codes(&["P04"])), 9, Err("effective")),
            (
                &through,
                Read::Activity(codes(&["P99"])),
                9,
                Err("effective"),
            ),
            (&through, Read::AsOf(march_day), 9, Ok(())),
            (&through, Read::WholeBook, 9, Err("effective")),
            (&pinned, Read::WholeBook, 5, Ok(())),
            (&pinned, Read::Stock(codes(&["P04"])), 6, Err("known_at")),
            (&Scope::default(), Read::WholeBook, 9, Ok(())),
        ] {
            assert_eq!(
                judge(scope, &read, at, last_day),
                verdict,
                "{scope:?} {read:?}"
            );
        }
    }

    #[test]
    fn reference_scoped_fold_includes_visible_legs_and_hides_mixed_entry_identity_without_partial_view()
     {
        let entries = vec![
            ScopedEntry {
                id: "e-inside".into(),
                period: "P03".into(),
                pending: false,
                resolved: false,
                legs: vec![
                    ScopedLeg {
                        account: "1010".into(),
                        unit_id: 1,
                        debit: true,
                        amount: 500,
                    },
                    ScopedLeg {
                        account: "1020".into(),
                        unit_id: 1,
                        debit: false,
                        amount: 500,
                    },
                ],
            },
            ScopedEntry {
                id: "e-mixed".into(),
                period: "P03".into(),
                pending: false,
                resolved: false,
                legs: vec![
                    ScopedLeg {
                        account: "1010".into(),
                        unit_id: 1,
                        debit: true,
                        amount: 700,
                    },
                    ScopedLeg {
                        account: "4000".into(),
                        unit_id: 1,
                        debit: false,
                        amount: 700,
                    },
                ],
            },
            ScopedEntry {
                id: "e-outside".into(),
                period: "P03".into(),
                pending: false,
                resolved: false,
                legs: vec![
                    ScopedLeg {
                        account: "2000".into(),
                        unit_id: 1,
                        debit: true,
                        amount: 900,
                    },
                    ScopedLeg {
                        account: "5000".into(),
                        unit_id: 1,
                        debit: false,
                        amount: 900,
                    },
                ],
            },
        ];
        let periods = BTreeSet::from(["P03".to_string()]);
        let allowed = BTreeSet::from(["1010".to_string(), "1020".to_string()]);

        let ordinary = fold_scoped_period_activity(&entries, &periods, &allowed, false);
        assert_eq!(ordinary.rows.len(), 2);
        assert_eq!(ordinary.rows[0].account, "1010");
        assert_eq!(ordinary.rows[0].debits, 1200);
        assert_eq!(ordinary.rows[1].account, "1020");
        assert_eq!(ordinary.rows[1].credits, 500);
        assert_eq!(ordinary.observable_entries.len(), 1);
        assert_eq!(ordinary.observable_entries[0].id, "e-inside");
        assert!(!ordinary.observable_entries[0].partially_visible);

        let partial = fold_scoped_period_activity(&entries, &periods, &allowed, true);
        assert_eq!(partial.rows, ordinary.rows);
        assert_eq!(partial.observable_entries.len(), 2);
        assert_eq!(partial.observable_entries[1].id, "e-mixed");
        assert!(partial.observable_entries[1].partially_visible);
        assert_eq!(partial.observable_entries[1].visible_legs.len(), 1);
        assert_eq!(
            partial.observable_entries[1].visible_legs[0].account,
            "1010"
        );
    }

    #[test]
    fn whole_entry_visibility_and_whole_book_admission_enforce_every_caveat() {
        let leg = |account: &str, entity: Option<&str>, dims: &[(&str, &str)]| EntryFootprintLeg {
            account: account.into(),
            entity: entity.map(Into::into),
            dimensions: dims
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
        };
        let pure_us_eng = EntryFootprint {
            class: "Original".into(),
            period: Some("FY2026-P03".into()),
            effective_date: DateDay::parse("2026-03-15").ok(),
            legs: vec![
                leg(
                    "6110",
                    Some("US"),
                    &[("cost_center", "ENG"), ("project", "ALPHA")],
                ),
                leg(
                    "6120",
                    Some("US"),
                    &[("cost_center", "ENG"), ("project", "ALPHA")],
                ),
            ],
        };
        let mixed_entity = EntryFootprint {
            class: "Original".into(),
            period: Some("FY2026-P03".into()),
            effective_date: DateDay::parse("2026-03-15").ok(),
            legs: vec![
                leg("6110", Some("US"), &[("cost_center", "ENG")]),
                leg("6120", Some("EU"), &[("cost_center", "ENG")]),
            ],
        };
        let missing_dim = EntryFootprint {
            class: "Original".into(),
            period: Some("FY2026-P03".into()),
            effective_date: DateDay::parse("2026-03-15").ok(),
            legs: vec![leg("6110", Some("US"), &[]), leg("6120", Some("US"), &[])],
        };
        let book_control = EntryFootprint {
            class: "SchemaControl".into(),
            period: None,
            effective_date: None,
            legs: Vec::new(),
        };

        let us_eng = EntryScope {
            accounts: Some(
                ["6100", "6110", "6120"]
                    .into_iter()
                    .map(Into::into)
                    .collect(),
            ),
            entities: Some(["US".into()].into_iter().collect()),
            dimensions: Some(BTreeMap::from([(
                "cost_center".into(),
                BTreeSet::from(["ENG".into()]),
            )])),
            periods: Some(["FY2026-P03".into()].into_iter().collect()),
            effective_through: DateDay::parse("2026-03-31").ok(),
            classes: Some(["Original".into()].into_iter().collect()),
            known_at_most: None,
        };
        assert_eq!(admit_whole_book_read(&us_eng), Err("accounts"));
        assert_eq!(
            admit_whole_book_read(&EntryScope {
                entities: Some(["US".into()].into_iter().collect()),
                ..EntryScope::default()
            }),
            Err("entities")
        );
        assert_eq!(
            admit_whole_book_read(&EntryScope {
                dimensions: Some(BTreeMap::from([(
                    "cost_center".into(),
                    BTreeSet::from(["ENG".into()]),
                )])),
                ..EntryScope::default()
            }),
            Err("dimensions")
        );
        assert_eq!(admit_whole_book_read(&EntryScope::default()), Ok(()));

        assert_eq!(entry_visible_at_head(&us_eng, &pure_us_eng), Ok(true));
        assert_eq!(entry_visible_at_head(&us_eng, &mixed_entity), Ok(false));
        assert_eq!(entry_visible_at_head(&us_eng, &missing_dim), Ok(false));
        assert_eq!(entry_visible_at_head(&us_eng, &book_control), Ok(false));

        let pinned = EntryScope {
            known_at_most: Some(5),
            ..us_eng.clone()
        };
        assert_eq!(
            entry_visible_at_head(&pinned, &pure_us_eng),
            Err("known_at")
        );

        let class_only_original = EntryScope {
            classes: Some(["Original".into()].into_iter().collect()),
            ..EntryScope::default()
        };
        assert_eq!(
            entry_visible_at_head(&class_only_original, &book_control),
            Ok(false)
        );
        let class_only_schema = EntryScope {
            classes: Some(["SchemaControl".into()].into_iter().collect()),
            ..EntryScope::default()
        };
        assert_eq!(
            entry_visible_at_head(&class_only_schema, &book_control),
            Ok(true)
        );
    }
}
