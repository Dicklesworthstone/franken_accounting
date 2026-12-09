//! Recipient-supplied display units for the monetary rows of an audit extract.

use std::collections::{BTreeMap, BTreeSet};

use super::{Extracted, Units};

/// The unit IDs, case-sensitive codes and decimal scales the recipient expects.
/// Both export formats identify a unit by its code, so a selected code has one
/// version (ID and scale). Definitions for unused units are permitted.
#[derive(Debug)]
pub struct UnitDefinitions {
    by_code: BTreeMap<String, (u32, u8)>,
    turnover: Option<BTreeMap<String, (u128, u128)>>,
}

impl UnitDefinitions {
    /// Build a one-to-one table. Scales are native decimal scales, 0 through 38.
    pub fn new(definitions: impl IntoIterator<Item = (u32, String, u8)>) -> Result<Self, String> {
        let mut ids = BTreeSet::new();
        let mut by_code = BTreeMap::new();
        for (id, code, scale) in definitions {
            if code.is_empty() || code.len() > 64 || code.chars().any(char::is_control) {
                return Err(
                    "a unit definition requires a code of 1 to 64 bytes without control characters"
                        .into(),
                );
            }
            if scale > 38 {
                return Err(format!(
                    "unit {code} has scale {scale}, outside 0 through 38"
                ));
            }
            if !ids.insert(id) || by_code.insert(code, (id, scale)).is_some() {
                return Err("each unit definition needs a distinct code and ID".into());
            }
        }
        if by_code.is_empty() {
            return Err("supply at least one unit definition".into());
        }
        Ok(Self {
            by_code,
            turnover: None,
        })
    }

    /// Require independent gross debit and credit totals in minor units. Every
    /// currency in the selected balance scope needs a control. A control for
    /// an unused currency passes only when both expected totals are zero.
    pub fn with_turnover(
        mut self,
        controls: impl IntoIterator<Item = (String, u128, u128)>,
    ) -> Result<Self, String> {
        let mut expected = BTreeMap::new();
        for (code, debits, credits) in controls {
            if !self.by_code.contains_key(&code) {
                return Err(format!(
                    "turnover control for {code:?} requires a unit definition"
                ));
            }
            if expected.insert(code.clone(), (debits, credits)).is_some() {
                return Err(format!("duplicate turnover control for {code:?}"));
            }
        }
        if expected.is_empty() {
            return Err("supply at least one turnover control".into());
        }
        self.turnover = Some(expected);
        Ok(self)
    }

    pub(super) fn check_turnover(
        &self,
        entries: &[Extracted],
        account: Option<&str>,
    ) -> Result<Option<Vec<UnitTurnover>>, String> {
        let Some(expected) = &self.turnover else {
            return Ok(None);
        };
        let mut totals: BTreeMap<&str, (u128, u128)> = expected
            .keys()
            .map(|code| (code.as_str(), (0, 0)))
            .collect();
        for row in entries.iter().flat_map(|entry| &entry.rows) {
            if account.is_some_and(|code| code != row.account) {
                continue;
            }
            let (debits, credits) = totals.get_mut(row.unit.as_str()).ok_or_else(|| {
                format!(
                    "selected unit {:?} has no recipient turnover control",
                    row.unit
                )
            })?;
            let side = if row.debit { debits } else { credits };
            let amount = u128::try_from(row.mantissa)
                .map_err(|_| "turnover row has a negative amount".to_string())?;
            *side = side.checked_add(amount).ok_or_else(|| {
                format!("gross turnover for {} exceeds the exact range", row.unit)
            })?;
        }
        let mut checked = Vec::with_capacity(totals.len());
        for (code, (debits, credits)) in totals {
            let (expected_debits, expected_credits) = expected[code];
            if (debits, credits) != (expected_debits, expected_credits) {
                return Err(format!(
                    "{code} turnover in minor units is {debits} debit and {credits} credit; expected {expected_debits} debit and {expected_credits} credit"
                ));
            }
            let (unit_id, scale) = self.by_code[code];
            checked.push(UnitTurnover {
                code: code.to_owned(),
                unit_id,
                scale,
                debits,
                credits,
            });
        }
        Ok(Some(checked))
    }

    pub(super) fn resolve(&self, entries: &[Extracted]) -> Result<Units, String> {
        let mut units = Units::default();
        for entry in entries {
            for row in &entry.rows {
                let (id, scale) = self.by_code.get(&row.unit).ok_or_else(|| {
                    format!(
                        "entry {} names unit {:?} without a recipient definition",
                        entry.journal_id, row.unit
                    )
                })?;
                if row.scale != u32::from(*scale) {
                    return Err(format!(
                        "entry {} shows unit {} at scale {}, but the recipient specified {scale}",
                        entry.journal_id, row.unit, row.scale
                    ));
                }
                if let std::collections::btree_map::Entry::Vacant(slot) = units.by_id.entry(*id) {
                    slot.insert(row.unit.clone());
                    units.by_code.insert(row.unit.clone(), *id);
                }
            }
        }
        Ok(units)
    }
}

/// Gross postings in the verified balance scope, checked against the recipient's control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitTurnover {
    /// Recipient-defined unit code and authenticated posting unit where present.
    pub code: String,
    /// Native ID in the recipient's unit definition.
    pub unit_id: u32,
    /// Number of decimal places in this unit.
    pub scale: u8,
    /// Sum of debit amounts in minor units.
    pub debits: u128,
    /// Sum of credit amounts in minor units.
    pub credits: u128,
}
