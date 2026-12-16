//! `registries/disclosure_policies.toml`: registered privilege-safe scenario
//! disclosure policies (plan §9.6, §13.2–§13.3, §15.2; bead `fa-aqt6`).

use std::collections::BTreeSet;

use crate::toml::{Table, Value};
use crate::{RegistryError, invalid, load, req_int, req_str};

const DISCLOSURE_POLICIES: &str = include_str!("../../../registries/disclosure_policies.toml");
const R: &str = "disclosure_policies.toml";

/// Domain tag prefixed before a policy's canonical bytes when computing its
/// BLAKE3 policy digest.
pub const POLICY_DIGEST_DOMAIN: &[u8] = b"fa:disclosure-policy:v1";

/// Registered scenario mathematical methods eligible for disclosure policies.
pub const REGISTERED_METHODS: [&str; 2] = [
    "native-original-additive:v1",
    "native-original-additive-dimensioned:v1",
];

/// Registered claim strengths for scenario disclosure packages.
///
/// `conditional_arithmetic` is the only claim permitted when any premise
/// (trunk prefix, entry description, planner metadata, or document bytes) is
/// withheld. Stronger claims (`full_prefix_replay`, `native_replay`) are
/// recognized on input so they can be refused with a targeted explanation when
/// paired with a redacting policy.
pub const CLAIM_CONDITIONAL_ARITHMETIC: &str = "conditional_arithmetic";
pub const REGISTERED_CLAIMS: [&str; 1] = [CLAIM_CONDITIONAL_ARITHMETIC];

/// One registered privilege-safe disclosure policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosurePolicy {
    pub id: u16,
    pub name: String,
    pub version: u16,
    pub supported_methods: Vec<String>,
    pub allowed_claims: Vec<String>,
    pub withhold_trunk_prefix: bool,
    pub withhold_entry_descriptions: bool,
    pub withhold_planner_metadata: bool,
    pub default_withhold_chunk_zero: bool,
    pub withhold_all_document_bytes: bool,
    pub meaning: String,
}

impl DisclosurePolicy {
    /// Whether this policy permits `method`.
    #[must_use]
    pub fn supports_method(&self, method: &str) -> bool {
        self.supported_methods.iter().any(|m| m == method)
    }

    /// Whether this policy permits `claim`.
    #[must_use]
    pub fn allows_claim(&self, claim: &str) -> bool {
        self.allowed_claims.iter().any(|c| c == claim)
    }

    /// Whether this policy withholds any premise needed for full-prefix replay.
    #[must_use]
    pub const fn withholds_any_premise(&self) -> bool {
        self.withhold_trunk_prefix
            || self.withhold_entry_descriptions
            || self.withhold_planner_metadata
            || self.default_withhold_chunk_zero
            || self.withhold_all_document_bytes
    }

    /// Canonical, versioned little-endian bytes for policy commitment hashing.
    /// Independently mirrored in `fa-verify` without linking `fa-registry`.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let push_bytes = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(
                &u32::try_from(bytes.len())
                    .expect("policy field fits u32")
                    .to_le_bytes(),
            );
            buf.extend_from_slice(bytes);
        };
        push_bytes(&mut out, POLICY_DIGEST_DOMAIN);
        out.extend_from_slice(&self.id.to_le_bytes());
        push_bytes(&mut out, self.name.as_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(self.supported_methods.len())
                .expect("method count fits u32")
                .to_le_bytes(),
        );
        for method in &self.supported_methods {
            push_bytes(&mut out, method.as_bytes());
        }
        out.extend_from_slice(
            &u32::try_from(self.allowed_claims.len())
                .expect("claim count fits u32")
                .to_le_bytes(),
        );
        for claim in &self.allowed_claims {
            push_bytes(&mut out, claim.as_bytes());
        }
        out.push(u8::from(self.withhold_trunk_prefix));
        out.push(u8::from(self.withhold_entry_descriptions));
        out.push(u8::from(self.withhold_planner_metadata));
        out.push(u8::from(self.default_withhold_chunk_zero));
        out.push(u8::from(self.withhold_all_document_bytes));
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosurePolicies {
    pub policies: Vec<DisclosurePolicy>,
}

fn req_bool(t: &Table, key: &str, what: &str) -> Result<bool, RegistryError> {
    t.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| invalid(R, format!("{what}: missing bool `{key}`")))
}

fn string_list(t: &Table, key: &str, what: &str) -> Result<Vec<String>, RegistryError> {
    let items = t
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(R, format!("{what}: missing array `{key}`")))?;
    if items.is_empty() {
        return Err(invalid(R, format!("{what}: `{key}` must be non-empty")));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item
            .as_str()
            .ok_or_else(|| invalid(R, format!("{what}: `{key}` contains a non-string")))?;
        if s.is_empty() || !seen.insert(s.to_string()) {
            return Err(invalid(
                R,
                format!("{what}: `{key}` contains an empty or duplicate entry `{s}`"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

impl DisclosurePolicies {
    pub fn embedded() -> Result<Self, RegistryError> {
        static CACHE: std::sync::OnceLock<Result<DisclosurePolicies, RegistryError>> =
            std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| Self::from_text(DISCLOSURE_POLICIES))
            .clone()
    }

    pub fn from_text(text: &str) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        if req_int(R, &doc.root, "schema_version")? != 1 {
            return Err(invalid(R, "schema_version must be 1"));
        }
        let empty = Vec::new();
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut policies = Vec::new();
        for t in doc.arrays.get("policy").unwrap_or(&empty) {
            let raw_id = req_int(R, t, "id")?;
            let id = u16::try_from(raw_id)
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| invalid(R, format!("policy id {raw_id} is not in 1..=65535")))?;
            let what = format!("policy {id}");
            if !ids.insert(id) {
                return Err(invalid(R, format!("{what} is listed twice")));
            }
            let name = req_str(R, t, "name")?.to_string();
            if name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                || !names.insert(name.clone())
            {
                return Err(invalid(
                    R,
                    format!("{what}: invalid or duplicate name `{name}`"),
                ));
            }
            let raw_ver = req_int(R, t, "version")?;
            let version = u16::try_from(raw_ver)
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| invalid(R, format!("{what}: version {raw_ver} must be >= 1")))?;
            let supported_methods = string_list(t, "supported_methods", &what)?;
            for method in &supported_methods {
                if !REGISTERED_METHODS.contains(&method.as_str()) {
                    return Err(invalid(
                        R,
                        format!("{what}: unknown scenario method `{method}`"),
                    ));
                }
            }
            let allowed_claims = string_list(t, "allowed_claims", &what)?;
            for claim in &allowed_claims {
                if !REGISTERED_CLAIMS.contains(&claim.as_str()) {
                    return Err(invalid(
                        R,
                        format!("{what}: unknown or disallowed claim `{claim}`"),
                    ));
                }
            }
            let withhold_trunk_prefix = req_bool(t, "withhold_trunk_prefix", &what)?;
            let withhold_entry_descriptions = req_bool(t, "withhold_entry_descriptions", &what)?;
            let withhold_planner_metadata = req_bool(t, "withhold_planner_metadata", &what)?;
            let default_withhold_chunk_zero = req_bool(t, "default_withhold_chunk_zero", &what)?;
            let withhold_all_document_bytes = req_bool(t, "withhold_all_document_bytes", &what)?;
            if withhold_all_document_bytes && !default_withhold_chunk_zero {
                return Err(invalid(
                    R,
                    format!(
                        "{what}: withhold_all_document_bytes requires default_withhold_chunk_zero = true"
                    ),
                ));
            }
            if !withhold_trunk_prefix {
                return Err(invalid(
                    R,
                    format!(
                        "{what}: scenario disclosure policies must withhold the private whole-book trunk prefix"
                    ),
                ));
            }
            let meaning = req_str(R, t, "meaning")?.to_string();
            if meaning.trim().is_empty() {
                return Err(invalid(R, format!("{what}: meaning is required")));
            }
            policies.push(DisclosurePolicy {
                id,
                name,
                version,
                supported_methods,
                allowed_claims,
                withhold_trunk_prefix,
                withhold_entry_descriptions,
                withhold_planner_metadata,
                default_withhold_chunk_zero,
                withhold_all_document_bytes,
                meaning,
            });
        }
        if policies.is_empty() {
            return Err(invalid(R, "at least one disclosure policy is registered"));
        }
        Ok(Self { policies })
    }

    #[must_use]
    pub fn by_name(&self, name: &str) -> Option<&DisclosurePolicy> {
        self.policies.iter().find(|p| p.name == name)
    }

    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.policies.iter().map(|p| p.name.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_disclosure_policies_load_and_enforce_method_and_claim_bounds() {
        let reg = DisclosurePolicies::embedded().expect("disclosure_policies.toml");
        let v1 = reg.by_name("privileged-v1").expect("privileged-v1");
        assert_eq!(v1.version, 1);
        assert!(v1.supports_method("native-original-additive:v1"));
        assert!(!v1.supports_method("native-original-additive-dimensioned:v1"));
        assert!(v1.allows_claim(CLAIM_CONDITIONAL_ARITHMETIC));
        assert!(!v1.allows_claim("native_replay"));

        let v2 = reg.by_name("privileged-v2").expect("privileged-v2");
        assert_eq!(v2.version, 2);
        assert!(v2.supports_method("native-original-additive:v1"));
        assert!(v2.supports_method("native-original-additive-dimensioned:v1"));
        assert!(v2.withholds_any_premise());
        assert_ne!(v1.canonical_bytes(), v2.canonical_bytes());

        let strict = reg
            .by_name("privileged-commit-only-v2")
            .expect("privileged-commit-only-v2");
        assert!(strict.withhold_all_document_bytes);
    }

    #[test]
    fn malformed_disclosure_policy_tables_are_refused() {
        let good = DISCLOSURE_POLICIES;
        for (what, text, expect) in [
            (
                "unknown method",
                good.replacen("native-original-additive:v1", "bogus-method:v9", 1),
                "unknown scenario method",
            ),
            (
                "stronger claim on redacting policy",
                good.replacen("conditional_arithmetic", "native_replay", 1),
                "unknown or disallowed claim",
            ),
            (
                "whole-book trunk prefix not withheld",
                good.replacen(
                    "withhold_trunk_prefix = true",
                    "withhold_trunk_prefix = false",
                    1,
                ),
                "must withhold the private whole-book trunk prefix",
            ),
            (
                "zero policy id",
                good.replacen("id = 1\n", "id = 0\n", 1),
                "not in 1..=65535",
            ),
        ] {
            let err = DisclosurePolicies::from_text(&text)
                .expect_err(what)
                .to_string();
            assert!(err.contains(expect), "{what}: got `{err}`");
        }
    }
}
