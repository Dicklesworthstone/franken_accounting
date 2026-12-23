//! `registries/account_roles.toml`: what an account is for, independently of
//! its code and name (bead fa-kxc4). The kernel refuses a role assignment the
//! registry does not admit, and Lantern selects populations by role.

use std::collections::BTreeSet;

use crate::procedures::{Claim, Procedures};
use crate::toml::Value;
use crate::{RegistryError, account_types_embedded, invalid, load, req_int, req_str};

const ACCOUNT_ROLES: &str = include_str!("../../../registries/account_roles.toml");
const R: &str = "account_roles.toml";

/// The longest role name the canonical role control carries.
pub const MAX_ROLE_NAME: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRole {
    pub name: String,
    /// Account type names (`account_types.toml`) the role admits.
    pub account_types: Vec<String>,
    pub meaning: String,
    /// Procedures that select a population by this role.
    pub consumers: Vec<String>,
    /// Verbs (`verbs.toml`) that read accounts by this role outside Lantern.
    pub verbs: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRoles {
    pub rows: Vec<AccountRole>,
}

fn strings(t: &crate::toml::Table, key: &str, role: &str) -> Result<Vec<String>, RegistryError> {
    let values = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(R, format!("role `{role}`: `{key}` must be an array")))?;
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        let text = value
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| invalid(R, format!("role `{role}`: `{key}` holds a non-string")))?;
        out.push(text.to_string());
    }
    Ok(out)
}

impl AccountRoles {
    pub fn embedded() -> Result<Self, RegistryError> {
        static CACHE: std::sync::OnceLock<Result<AccountRoles, RegistryError>> =
            std::sync::OnceLock::new();
        CACHE.get_or_init(|| Self::from_text(ACCOUNT_ROLES)).clone()
    }

    pub fn from_text(text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }
        let types: BTreeSet<String> = account_types_embedded()?
            .into_iter()
            .map(|row| row.name)
            .collect();
        let procedures = Procedures::embedded()?;
        let empty = Vec::new();
        let mut names = BTreeSet::new();
        let mut rows = Vec::new();
        for t in doc.arrays.get("role").unwrap_or(&empty) {
            let name = req_str(R, t, "name")?.to_string();
            if name.len() > MAX_ROLE_NAME
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                || !name.starts_with(|c: char| c.is_ascii_lowercase())
            {
                return Err(invalid(
                    R,
                    format!(
                        "role `{name}`: a name is lowercase snake_case of at most {MAX_ROLE_NAME} bytes"
                    ),
                ));
            }
            if !names.insert(name.clone()) {
                return Err(invalid(R, format!("role `{name}` is listed twice")));
            }
            let account_types = strings(t, "account_types", &name)?;
            if account_types.is_empty() {
                return Err(invalid(R, format!("role `{name}` admits no account type")));
            }
            for ty in &account_types {
                if !types.contains(ty) {
                    return Err(invalid(
                        R,
                        format!("role `{name}`: `{ty}` is not in account_types.toml"),
                    ));
                }
            }
            let meaning = req_str(R, t, "meaning")?.to_string();
            let consumers = strings(t, "consumers", &name)?;
            let verbs = if t.get("verbs").is_some() {
                strings(t, "verbs", &name)?
            } else {
                Vec::new()
            };
            if consumers.is_empty() && verbs.is_empty() {
                return Err(invalid(
                    R,
                    format!(
                        "role `{name}` has no consumer: list a role once a procedure or verb selects by it"
                    ),
                ));
            }
            for id in &consumers {
                match procedures.get(id) {
                    None => {
                        return Err(invalid(
                            R,
                            format!("role `{name}`: consumer `{id}` is not in procedures.toml"),
                        ));
                    }
                    // A role-selected population is whatever accounts hold
                    // the role by registered assignment; nothing proves it
                    // complete. A finding over it is statistical evidence,
                    // never an invariant (doctrine 12, fa-kxc4).
                    Some(procedure) if procedure.claim == Claim::Invariant => {
                        return Err(invalid(
                            R,
                            format!(
                                "role `{name}`: consumer `{id}` claims `invariant` over a role-selected population; a finding over a registered selection is statistical"
                            ),
                        ));
                    }
                    Some(_) => {}
                }
            }
            rows.push(AccountRole {
                name,
                account_types,
                meaning,
                consumers,
                verbs,
            });
        }
        if rows.is_empty() {
            return Err(invalid(R, "no roles"));
        }
        Ok(Self { rows })
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&AccountRole> {
        self.rows.iter().find(|r| r.name == name)
    }

    /// The registered role names, for refusal text.
    #[must_use]
    pub fn listing(&self) -> String {
        self.rows
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl AccountRole {
    /// Whether the role admits an account of the named type.
    #[must_use]
    pub fn admits(&self, account_type: &str) -> bool {
        self.account_types.iter().any(|t| t == account_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_roles_load_with_their_types_and_consumers() {
        let roles = AccountRoles::embedded().expect("account_roles.toml");
        let suspense = roles.get("suspense").expect("suspense");
        assert!(suspense.admits("Asset") && suspense.admits("Liability"));
        assert!(!suspense.admits("Revenue"));
        assert_eq!(suspense.consumers, vec!["jet.suspense_aging"]);
        assert!(roles.get("intercompany").is_some());
        assert!(
            roles.get("revenue").is_none(),
            "a role is listed once consumed"
        );
        assert_eq!(
            roles.listing(),
            "suspense, intercompany, receivable, payable, fixed_asset, accrued_expense, inventory, cash, investor_capital, investor_transfer, payroll, intercompany_activity, investment_in_subsidiary, contributed_capital, noncontrolling_interest, noncontrolling_interest_income, retained_earnings, dividends, intercompany_difference, receivable_allowance, accumulated_depreciation, other_current_asset, tax_payable, current_debt, other_current_liability, debt, other_income, cost_of_sales, interest_expense, income_tax_expense"
        );
        assert!(roles.get("payable").is_some_and(|r| !r.admits("Asset")));
        assert_eq!(
            roles.get("cash").expect("cash").consumers,
            [
                "confirm.coverage",
                "solvency.cash_flow_test",
                "lookback.preferences",
                "ponzi.net_investment",
                "graph.ponzi_motif",
                "distribution.rising_tide",
                "distribution.pro_rata",
                "graph.kiting",
            ]
        );
        // A role a verb reads outside Lantern lists the verb, not a procedure.
        let nci = roles
            .get("noncontrolling_interest_income")
            .expect("nci income");
        assert!(nci.consumers.is_empty() && nci.verbs == vec!["consolidate", "export", "verify"]);
        assert!(nci.admits("Expense") && !nci.admits("Equity"));
        assert_eq!(
            roles.get("intercompany").map(|r| r.verbs.clone()),
            Some(vec!["consolidate".to_string()])
        );
        assert!(roles.get("suspense").is_some_and(|r| r.verbs.is_empty()));
        let retained = roles.get("retained_earnings").expect("retained earnings");
        assert!(retained.admits("Equity") && !retained.admits("Revenue"));
        assert_eq!(retained.verbs, vec!["case"]);
        let dividends = roles.get("dividends").expect("dividends");
        assert!(dividends.admits("Equity"));
        assert!(!dividends.admits("Revenue") && !dividends.admits("Expense"));
        assert!(dividends.consumers.is_empty() && dividends.verbs == vec!["consolidate"]);
    }

    #[test]
    fn investor_transfer_is_an_explicit_clearing_role_only_for_net_investment() {
        let roles = AccountRoles::embedded().expect("account_roles.toml");
        let transfer = roles.get("investor_transfer").expect("investor transfer");
        assert_eq!(transfer.account_types, ["Asset", "Liability"]);
        assert_eq!(transfer.consumers, ["ponzi.net_investment"]);
        assert!(transfer.verbs.is_empty());
        for account_type in account_types_embedded().unwrap() {
            assert_eq!(
                transfer.admits(&account_type.name),
                matches!(account_type.name.as_str(), "Asset" | "Liability"),
                "transfer clearing must not classify {} as principal or cash",
                account_type.name
            );
        }
        assert!(
            roles
                .get("cash")
                .unwrap()
                .consumers
                .contains(&"distribution.rising_tide".into())
                && roles
                    .get("investor_capital")
                    .unwrap()
                    .consumers
                    .contains(&"distribution.pro_rata".into()),
            "the distribution procedures retain their existing cash/capital populations"
        );
    }

    #[test]
    fn planted_rows_are_refused_with_the_reason() {
        let row = |body: &str| format!("schema_version = 1\n\n[[role]]\n{body}\n");
        let base =
            "account_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = [\"jet.suspense_aging\"]";
        let cases = [
            (row(&format!("name = \"Cash\"\n{base}")), "snake_case"),
            (
                row(
                    "name = \"a\"\naccount_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = [\"recon.assertion_drift\"]",
                ),
                "claims `invariant` over a role-selected population",
            ),
            (
                row(
                    "name = \"a\"\naccount_types = [\"Assets\"]\nmeaning = \"m\"\nconsumers = [\"jet.suspense_aging\"]",
                ),
                "not in account_types.toml",
            ),
            (
                row(
                    "name = \"a\"\naccount_types = []\nmeaning = \"m\"\nconsumers = [\"jet.suspense_aging\"]",
                ),
                "admits no account type",
            ),
            (
                row("name = \"a\"\naccount_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = []"),
                "has no consumer",
            ),
            (
                row(
                    "name = \"a\"\naccount_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = []\nverbs = []",
                ),
                "has no consumer",
            ),
            (
                row(
                    "name = \"a\"\naccount_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = []\nverbs = [\"\"]",
                ),
                "holds a non-string",
            ),
            (
                row(
                    "name = \"a\"\naccount_types = [\"Asset\"]\nmeaning = \"m\"\nconsumers = [\"jet.nope\"]",
                ),
                "not in procedures.toml",
            ),
            (
                format!(
                    "{}\n[[role]]\nname = \"a\"\n{base}\n",
                    row(&format!("name = \"a\"\n{base}"))
                ),
                "listed twice",
            ),
        ];
        for (text, expected) in cases {
            let error = AccountRoles::from_text(&text)
                .expect_err(expected)
                .to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
