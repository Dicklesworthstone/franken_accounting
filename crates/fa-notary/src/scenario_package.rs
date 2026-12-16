//! Privilege-safe counterfactual scenario packages (`fa:scenario-package:v1`,
//! `fa:scenario-package-request:v1`, `fa:scenario-privilege-manifest:v1`;
//! plan §9.6, §13.2–§13.3, §15.2; bead `fa-aqt6`).
//!
//! Joins a registered disclosure policy (`disclosure_policies.toml`) with a
//! conditional scenario mathematical method without shipping a private
//! whole-book trunk prefix. Every assumption document and cited evidence
//! document ships only as a verified `RedactedView` or a commitment-only stub;
//! entry descriptions and private planner metadata are replaced by opaque
//! commitments; and every withheld field is bound into both the secret-free
//! `PrivilegeManifest` and the recipient's independently retained
//! `ScenarioPackageRequest`.
//!
//! Honest claim boundary: this package establishes `conditional_arithmetic`
//! over producer-committed affected trunk baseline rows, checkpoint-included
//! scenario Open/Plan envelopes, and verified redacted/committed evidence. It
//! NEVER claims full-prefix replay, native admission, historical authorization,
//! or economic truth.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::{Refusal, exit};
use fa_model::{Id128, Oid, Reader, Writer};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::Bundle;
use crate::scenario::{
    NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD, NATIVE_ORIGINAL_ADDITIVE_METHOD,
};

pub const SCENARIO_PACKAGE_FORMAT: &[u8] = b"fa:scenario-package:v1";
pub const SCENARIO_PACKAGE_DIGEST_DOMAIN: &[u8] = b"fa:scenario-package:v1";
pub const SCENARIO_PACKAGE_REQUEST_FORMAT: &[u8] = b"fa:scenario-package-request:v1";
pub const SCENARIO_PACKAGE_REQUEST_DIGEST_DOMAIN: &[u8] = b"fa:scenario-package-request:v1";
pub const SCENARIO_PRIVILEGE_MANIFEST_FORMAT: &[u8] = b"fa:scenario-privilege-manifest:v1";
pub const SCENARIO_PRIVILEGE_MANIFEST_DIGEST_DOMAIN: &[u8] = b"fa:scenario-privilege-manifest:v1";
pub const SCENARIO_DIFF_REPORT_DIGEST_DOMAIN: &[u8] = b"fa:scenario-diff:v1";
pub const WITHHELD_DESCRIPTION_DOMAIN: &[u8] = b"fa:scenario-withheld-description:v1";
pub const WITHHELD_AGGREGATE_DOMAIN: &[u8] = b"fa:scenario-withheld-aggregate:v1";

pub const CLAIM_CONDITIONAL_ARITHMETIC: &str = "conditional_arithmetic";

pub const CONTROL_ROLE_OPEN: u8 = 1;
pub const CONTROL_ROLE_PLAN: u8 = 2;

pub const DISCLOSURE_TAG_REDACTED_VIEW: u8 = 1;
pub const DISCLOSURE_TAG_WITHHELD_COMMITMENT_ONLY: u8 = 2;

pub const MAX_SCENARIO_PACKAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SCENARIO_PACKAGE_REQUEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SCENARIO_PACKAGE_DOCUMENTS: usize = 4096;
pub const MAX_SCENARIO_PACKAGE_PLANS: usize = 4096;
pub const MAX_SCENARIO_PACKAGE_WITHHELD: usize = 8192;
pub const MAX_SCENARIO_PACKAGE_ROWS: usize = 65_536;
pub const MAX_SCENARIO_PACKAGE_CHUNKS: usize = 16_384;

fn refused(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        message,
        "plan §9.6 / §13.2–§13.3 / §15.2 (privilege-safe scenario disclosure package; bead fa-aqt6)",
        "select a registered disclosure policy (--redaction privileged-v2), a compatible scenario method, and explicit --claim conditional-arithmetic",
    )
}

pub fn hash_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(payload);
    h.finalize().0
}

pub fn aggregate_withheld_commitment(label: &str, items: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(WITHHELD_AGGREGATE_DOMAIN);
    h.update(
        &u32::try_from(label.len())
            .expect("label fits u32")
            .to_le_bytes(),
    );
    h.update(label.as_bytes());
    h.update(
        &u32::try_from(items.len())
            .expect("count fits u32")
            .to_le_bytes(),
    );
    for item in items {
        h.update(item);
    }
    h.finalize().0
}

pub fn withheld_description_commitment(raw_description_bytes: &[u8]) -> [u8; 32] {
    hash_domain(WITHHELD_DESCRIPTION_DOMAIN, raw_description_bytes)
}

pub fn report_output_digest(report_bytes: &[u8]) -> [u8; 32] {
    hash_domain(SCENARIO_DIFF_REPORT_DIGEST_DOMAIN, report_bytes)
}

fn supported_method(method: &str) -> bool {
    method == NATIVE_ORIGINAL_ADDITIVE_METHOD
        || method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
}

fn valid_ascii_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"' && b != b'\\')
}

/// One secret-free entry in the privilege manifest and recipient request
/// binding an exact withheld field or redacted document view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldFieldPin {
    /// Closed kind: `trunk_prefix`, `entry_descriptions`, `planner_metadata`,
    /// `document_chunks`, or `document_full`.
    pub field_kind: String,
    /// Opaque target locator (`book`, `scenario:plans`, or 64-hex document oid).
    pub target: String,
    /// Secret-free policy/contract basis (e.g. `policy:privileged-v2`,
    /// `redaction_contract:1`, `withheld_in_full`).
    pub basis: String,
    /// Opaque commitment: checkpoint oid, aggregate withheld digest,
    /// `view_commit`, or `doc_commit`.
    pub commitment: [u8; 32],
    /// Strictly ascending withheld 4 KiB chunk indexes (empty for non-document fields).
    pub withheld_chunks: Vec<u64>,
    /// Total 4 KiB chunk count for document fields (`0` for non-document fields).
    pub total_chunks: u64,
}

impl WithheldFieldPin {
    #[must_use]
    pub fn sort_key(&self) -> (&str, &str, &str) {
        (
            self.field_kind.as_str(),
            self.target.as_str(),
            self.basis.as_str(),
        )
    }

    pub fn validate(&self) -> Result<(), Refusal> {
        let valid_kind = matches!(
            self.field_kind.as_str(),
            "trunk_prefix"
                | "entry_descriptions"
                | "planner_metadata"
                | "document_chunks"
                | "document_full"
        );
        if !valid_kind
            || !valid_ascii_id(&self.target, 128)
            || !valid_ascii_id(&self.basis, 128)
            || self.withheld_chunks.len() > MAX_SCENARIO_PACKAGE_CHUNKS
            || self.withheld_chunks.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(refused("noncanonical withheld field pin"));
        }
        let is_doc = matches!(
            self.field_kind.as_str(),
            "document_chunks" | "document_full"
        );
        if is_doc {
            if self.total_chunks == 0
                || self.withheld_chunks.is_empty()
                || self.withheld_chunks.iter().any(|&i| i >= self.total_chunks)
            {
                return Err(refused(
                    "document withheld pin requires nonzero total_chunks and in-range withheld chunk indexes",
                ));
            }
        } else if self.total_chunks != 0 || !self.withheld_chunks.is_empty() {
            return Err(refused(
                "non-document withheld pin must carry zero chunk bounds",
            ));
        }
        Ok(())
    }

    fn write_to(&self, w: &mut Writer) {
        w.str(&self.field_kind)
            .str(&self.target)
            .str(&self.basis)
            .fixed(&self.commitment)
            .list(&self.withheld_chunks, |w, idx| {
                w.u64(*idx);
            })
            .u64(self.total_chunks);
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self, Refusal> {
        let pin = Self {
            field_kind: r
                .str(64, "withheld.field_kind")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            target: r
                .str(128, "withheld.target")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            basis: r
                .str(128, "withheld.basis")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            commitment: r
                .fixed("withheld.commitment")
                .map_err(|e| refused(e.to_string()))?,
            withheld_chunks: r
                .list(MAX_SCENARIO_PACKAGE_CHUNKS, "withheld.chunks", |r| {
                    r.u64("withheld.chunk")
                })
                .map_err(|e| refused(e.to_string()))?,
            total_chunks: r
                .u64("withheld.total_chunks")
                .map_err(|e| refused(e.to_string()))?,
        };
        pin.validate()?;
        Ok(pin)
    }
}

fn validate_withheld_list(list: &[WithheldFieldPin]) -> Result<(), Refusal> {
    if list.is_empty() || list.len() > MAX_SCENARIO_PACKAGE_WITHHELD {
        return Err(refused(
            "privilege-safe scenario package requires a nonempty bounded withheld-field list",
        ));
    }
    for pin in list {
        pin.validate()?;
    }
    if list.windows(2).any(|w| w[0].sort_key() >= w[1].sort_key()) {
        return Err(refused(
            "withheld-field pins must be distinct and strictly sorted",
        ));
    }
    Ok(())
}

/// Secret-free privilege manifest embedded in a scenario package and optionally
/// written for recipient inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeManifest {
    pub policy_name: String,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub recipient_id: String,
    pub scope: String,
    pub claim: String,
    pub withheld_fields: Vec<WithheldFieldPin>,
}

impl PrivilegeManifest {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !valid_ascii_id(&self.policy_name, 64)
            || self.policy_version == 0
            || !valid_ascii_id(&self.recipient_id, 128)
            || !self.scope.starts_with("scenario:")
            || self.scope.len() <= "scenario:".len()
            || self.scope.len() > 140
            || self.claim != CLAIM_CONDITIONAL_ARITHMETIC
        {
            return Err(refused("noncanonical privilege manifest header"));
        }
        validate_withheld_list(&self.withheld_fields)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Refusal> {
        self.validate()?;
        let mut w = Writer::new();
        w.bytes(SCENARIO_PRIVILEGE_MANIFEST_FORMAT)
            .str(&self.policy_name)
            .u16(self.policy_version)
            .fixed(&self.policy_digest)
            .str(&self.recipient_id)
            .str(&self.scope)
            .str(&self.claim)
            .list(&self.withheld_fields, |w, pin| pin.write_to(w));
        w.finish().map_err(|e| refused(e.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_SCENARIO_PACKAGE_REQUEST_BYTES {
            return Err(refused("privilege manifest exceeds size bound"));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "manifest.format")
            .map_err(|e| refused(e.to_string()))?
            != SCENARIO_PRIVILEGE_MANIFEST_FORMAT
        {
            return Err(refused("unknown privilege manifest format"));
        }
        let manifest = Self {
            policy_name: r
                .str(64, "manifest.policy_name")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            policy_version: r
                .u16("manifest.policy_version")
                .map_err(|e| refused(e.to_string()))?,
            policy_digest: r
                .fixed("manifest.policy_digest")
                .map_err(|e| refused(e.to_string()))?,
            recipient_id: r
                .str(128, "manifest.recipient_id")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            scope: r
                .str(140, "manifest.scope")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            claim: r
                .str(64, "manifest.claim")
                .map_err(|e| refused(e.to_string()))?
                .to_string(),
            withheld_fields: r
                .list(MAX_SCENARIO_PACKAGE_WITHHELD, "manifest.withheld", |r| {
                    // Decode inside inner error adapter.
                    Ok(WithheldFieldPin {
                        field_kind: r.str(64, "withheld.field_kind")?.to_string(),
                        target: r.str(128, "withheld.target")?.to_string(),
                        basis: r.str(128, "withheld.basis")?.to_string(),
                        commitment: r.fixed("withheld.commitment")?,
                        withheld_chunks: r.list(
                            MAX_SCENARIO_PACKAGE_CHUNKS,
                            "withheld.chunks",
                            |r| r.u64("withheld.chunk"),
                        )?,
                        total_chunks: r.u64("withheld.total_chunks")?,
                    })
                })
                .map_err(|e| refused(e.to_string()))?,
        };
        r.finish().map_err(|e| refused(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn digest(&self) -> Result<[u8; 32], Refusal> {
        Ok(hash_domain(
            SCENARIO_PRIVILEGE_MANIFEST_DIGEST_DOMAIN,
            &self.encode()?,
        ))
    }
}

/// Independently retained recipient request pinning every expected scope,
/// policy, commitment, assumption, schedule output digest, and withheld field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackageRequest {
    pub recipient_id: String,
    pub scope: String,
    pub method: String,
    pub claim: String,
    pub policy_name: String,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub book_id: Id128,
    pub scenario_vid: VId,
    pub scenario_name: String,
    pub fork_at: u64,
    pub from: Option<i32>,
    pub periods: Vec<String>,
    /// `(period_code, start_day_inclusive, end_day_exclusive)` aligned 1-to-1
    /// with `periods` so the offline verifier can recompute both stock
    /// (`!activity`, effective_date < max end_day) and activity (`activity`,
    /// period in `periods`) without shipping a private whole-book prefix.
    pub period_windows: Vec<(String, i32, i32)>,
    pub activity: bool,
    pub trunk_certificate_digest: [u8; 32],
    pub scenario_certificate_digest: [u8; 32],
    pub scenario_body_digest: [u8; 32],
    pub intents_count: u64,
    pub intents_digest: [u8; 32],
    /// `(document_oid, doc_commit)` pairs, strictly ascending by `oid`.
    pub assumptions: Vec<(Oid, [u8; 32])>,
    /// `BLAKE3("fa:scenario-diff:v1" || canonical_report_bytes)`.
    pub expected_report_digest: [u8; 32],
    /// Every withheld field bound to this recipient request.
    pub expected_withheld_fields: Vec<WithheldFieldPin>,
}

impl ScenarioPackageRequest {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !valid_ascii_id(&self.recipient_id, 128)
            || !supported_method(&self.method)
            || self.claim != CLAIM_CONDITIONAL_ARITHMETIC
            || !valid_ascii_id(&self.policy_name, 64)
            || self.policy_version == 0
            || self.scenario_name.is_empty()
            || self.scenario_name.len() > 128
            || self.scope != format!("scenario:{}", self.scenario_name)
            || self.fork_at == 0
            || self.periods.is_empty()
            || self.periods.len() > 4096
            || self.periods.iter().any(|p| p.is_empty() || p.len() > 128)
            || self.periods.windows(2).any(|w| w[0] >= w[1])
            || self.intents_count > MAX_SCENARIO_PACKAGE_PLANS as u64
            || self.assumptions.len() > 256
            || self.assumptions.windows(2).any(|w| w[0].0 >= w[1].0)
        {
            return Err(refused("noncanonical scenario package request"));
        }
        validate_withheld_list(&self.expected_withheld_fields)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Refusal> {
        self.validate()?;
        let mut w = Writer::new();
        w.bytes(SCENARIO_PACKAGE_REQUEST_FORMAT)
            .str(&self.recipient_id)
            .str(&self.scope)
            .str(&self.method)
            .str(&self.claim)
            .str(&self.policy_name)
            .u16(self.policy_version)
            .fixed(&self.policy_digest)
            .fixed(&self.book_id.0)
            .u128(self.scenario_vid.0)
            .str(&self.scenario_name)
            .u64(self.fork_at)
            .opt(self.from.as_ref(), |w, day| {
                w.i32(*day);
            })
            .list(&self.periods, |w, p| {
                w.str(p);
            })
            .list(&self.period_windows, |w, (code, start, end)| {
                w.str(code).i32(*start).i32(*end);
            })
            .bool(self.activity)
            .fixed(&self.trunk_certificate_digest)
            .fixed(&self.scenario_certificate_digest)
            .fixed(&self.scenario_body_digest)
            .u64(self.intents_count)
            .fixed(&self.intents_digest)
            .list(&self.assumptions, |w, (oid, commit)| {
                w.fixed(&oid.0).fixed(commit);
            })
            .fixed(&self.expected_report_digest)
            .list(&self.expected_withheld_fields, |w, pin| pin.write_to(w));
        let bytes = w.finish().map_err(|e| refused(e.to_string()))?;
        if bytes.len() > MAX_SCENARIO_PACKAGE_REQUEST_BYTES {
            return Err(refused("scenario package request exceeds size bound"));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_SCENARIO_PACKAGE_REQUEST_BYTES {
            return Err(refused("scenario package request exceeds size bound"));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "request.format")
            .map_err(|e| refused(e.to_string()))?
            != SCENARIO_PACKAGE_REQUEST_FORMAT
        {
            return Err(refused("unknown scenario package request format"));
        }
        let recipient_id = r
            .str(128, "request.recipient_id")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let scope = r
            .str(140, "request.scope")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let method = r
            .str(64, "request.method")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let claim = r
            .str(64, "request.claim")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let policy_name = r
            .str(64, "request.policy_name")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let policy_version = r
            .u16("request.policy_version")
            .map_err(|e| refused(e.to_string()))?;
        let policy_digest = r
            .fixed("request.policy_digest")
            .map_err(|e| refused(e.to_string()))?;
        let book_id = Id128(
            r.fixed("request.book_id")
                .map_err(|e| refused(e.to_string()))?,
        );
        let scenario_vid = VId(r
            .u128("request.scenario_vid")
            .map_err(|e| refused(e.to_string()))?);
        let scenario_name = r
            .str(128, "request.scenario_name")
            .map_err(|e| refused(e.to_string()))?
            .to_string();
        let fork_at = r
            .u64("request.fork_at")
            .map_err(|e| refused(e.to_string()))?;
        let from = r
            .opt("request.from", |r| r.i32("request.from.day"))
            .map_err(|e| refused(e.to_string()))?;
        let periods = r
            .list(4096, "request.periods", |r| {
                Ok(r.str(128, "request.period")?.to_string())
            })
            .map_err(|e| refused(e.to_string()))?;
        let activity = r
            .bool("request.activity")
            .map_err(|e| refused(e.to_string()))?;
        let trunk_certificate_digest = r
            .fixed("request.trunk_certificate_digest")
            .map_err(|e| refused(e.to_string()))?;
        let scenario_certificate_digest = r
            .fixed("request.scenario_certificate_digest")
            .map_err(|e| refused(e.to_string()))?;
        let scenario_body_digest = r
            .fixed("request.scenario_body_digest")
            .map_err(|e| refused(e.to_string()))?;
        let intents_count = r
            .u64("request.intents_count")
            .map_err(|e| refused(e.to_string()))?;
        let intents_digest = r
            .fixed("request.intents_digest")
            .map_err(|e| refused(e.to_string()))?;
        let assumptions = r
            .list(256, "request.assumptions", |r| {
                Ok((
                    Oid(r.fixed("request.assumption.oid")?),
                    r.fixed("request.assumption.commit")?,
                ))
            })
            .map_err(|e| refused(e.to_string()))?;
        let expected_report_digest = r
            .fixed("request.expected_report_digest")
            .map_err(|e| refused(e.to_string()))?;
        let withheld_count = r
            .u32("request.withheld.len")
            .map_err(|e| refused(e.to_string()))? as usize;
        if withheld_count > MAX_SCENARIO_PACKAGE_WITHHELD {
            return Err(refused("request withheld-field count exceeds bound"));
        }
        let mut expected_withheld_fields = Vec::with_capacity(withheld_count);
        for _ in 0..withheld_count {
            expected_withheld_fields.push(WithheldFieldPin::read_from(&mut r)?);
        }
        r.finish().map_err(|e| refused(e.to_string()))?;
        let req = Self {
            recipient_id,
            scope,
            method,
            claim,
            policy_name,
            policy_version,
            policy_digest,
            book_id,
            scenario_vid,
            scenario_name,
            fork_at,
            from,
            periods,
            activity,
            trunk_certificate_digest,
            scenario_certificate_digest,
            scenario_body_digest,
            intents_count,
            intents_digest,
            assumptions,
            expected_report_digest,
            expected_withheld_fields,
        };
        req.validate()?;
        Ok(req)
    }

    pub fn digest(&self) -> Result<[u8; 32], Refusal> {
        Ok(hash_domain(
            SCENARIO_PACKAGE_REQUEST_DIGEST_DOMAIN,
            &self.encode()?,
        ))
    }
}

/// Individual accumulator inclusion proof for one scenario control leaf
/// (`Open` or selected `Plan`) — authenticates membership under the signed
/// checkpoint without shipping any private sibling records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioControlInclusion {
    pub role: u8,
    pub record_vid: VId,
    pub leaf_index: u64,
    pub commit_seq: u64,
    pub envelope_bytes: Vec<u8>,
    pub merkle_path: Vec<[u8; 32]>,
}

/// Producer-committed trunk baseline row for one affected `(account, unit)` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineRow {
    pub account: VId,
    pub code: String,
    pub name: String,
    pub unit: u32,
    pub trunk_debits: i128,
    pub trunk_credits: i128,
    pub trunk_debits_pending: i128,
    pub trunk_credits_pending: i128,
}

/// One exact leg of a hypothetical scenario Plan (no private memos).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedPlanLeg {
    pub account: VId,
    pub code: String,
    pub name: String,
    /// `0` = Debit, `1` = Credit.
    pub side: u8,
    pub unit: u32,
    pub mantissa: i128,
    /// Strictly ascending `(dimension_id, value_vid)` pairs.
    pub dimensions: Vec<(u32, VId)>,
}

/// One preserved evidence citation on a redacted scenario Plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedEvidenceCitation {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub role: u8,
}

/// One redacted hypothetical scenario Plan: preserves exact arithmetic,
/// accounts, period, and evidence citations while replacing description text
/// and private planner metadata with opaque commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactedScenarioPlan {
    pub plan_record: VId,
    pub recorded_at: u64,
    pub effective_date: i32,
    pub period: String,
    pub entry_identity: VId,
    pub description_commitment: [u8; 32],
    pub planner_commitment: [u8; 32],
    pub legs: Vec<RedactedPlanLeg>,
    pub evidence_citations: Vec<RedactedEvidenceCitation>,
}

/// How an assumption or cited evidence document is disclosed inside the package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageDocumentDisclosure {
    /// Verified `fa:redacted-view:v1` canonical bytes withholding privileged chunks.
    RedactedView {
        contract_id: u16,
        view_bytes: Vec<u8>,
    },
    /// Commitment-only stub carrying zero document bytes.
    WithheldCommitmentOnly {
        size: u64,
        chunk_root: [u8; 32],
        total_chunks: u64,
    },
}

/// One document entry in the privilege-safe scenario package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackageDocument {
    pub oid: Oid,
    pub kind: u8,
    pub doc_commit: [u8; 32],
    pub disclosure: PackageDocumentDisclosure,
}

/// Complete privilege-safe counterfactual scenario package (`fa:scenario-package:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackage {
    pub recipient_id: String,
    pub scope: String,
    pub method: String,
    pub claim: String,
    pub policy_name: String,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub book_id: Id128,
    pub scenario_vid: VId,
    pub scenario_name: String,
    pub fork_at: u64,
    pub from: Option<i32>,
    pub periods: Vec<String>,
    /// `(period_code, start_day_inclusive, end_day_exclusive)` aligned 1-to-1
    /// with `periods` so the offline verifier can recompute both stock
    /// (`!activity`, effective_date < max end_day) and activity (`activity`,
    /// period in `periods`) without shipping a private whole-book prefix.
    pub period_windows: Vec<(String, i32, i32)>,
    pub activity: bool,
    pub trunk_certificate_digest: [u8; 32],
    pub scenario_certificate_digest: [u8; 32],
    pub scenario_body_digest: [u8; 32],
    pub intents_count: u64,
    pub intents_digest: [u8; 32],
    pub seq_map_digest: [u8; 32],
    pub scenario_head: u64,
    pub checkpoint_bytes: Vec<u8>,
    pub control_inclusions: Vec<ScenarioControlInclusion>,
    pub baseline_rows: Vec<BaselineRow>,
    pub plans: Vec<RedactedScenarioPlan>,
    pub documents: Vec<ScenarioPackageDocument>,
    pub privilege_manifest: PrivilegeManifest,
    pub report_bytes: Vec<u8>,
}

impl ScenarioPackage {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !valid_ascii_id(&self.recipient_id, 128)
            || !supported_method(&self.method)
            || self.claim != CLAIM_CONDITIONAL_ARITHMETIC
            || !valid_ascii_id(&self.policy_name, 64)
            || self.policy_version == 0
            || self.scenario_name.is_empty()
            || self.scenario_name.len() > 128
            || self.scope != format!("scenario:{}", self.scenario_name)
            || self.fork_at == 0
            || self.periods.is_empty()
            || self.periods.len() > 4096
            || self.periods.iter().any(|p| p.is_empty() || p.len() > 128)
            || self.periods.windows(2).any(|w| w[0] >= w[1])
            || self.period_windows.len() != self.periods.len()
            || self
                .period_windows
                .iter()
                .zip(&self.periods)
                .any(|((code, start, end), p)| code != p || start >= end)
            || self.plans.len() > MAX_SCENARIO_PACKAGE_PLANS
            || self.plans.len() as u64 != self.intents_count
            || self.baseline_rows.len() > MAX_SCENARIO_PACKAGE_ROWS
            || self.documents.len() > MAX_SCENARIO_PACKAGE_DOCUMENTS
            || self.checkpoint_bytes.is_empty()
            || self.control_inclusions.is_empty()
            || self.report_bytes.is_empty()
        {
            return Err(refused("noncanonical scenario package header or bounds"));
        }
        self.privilege_manifest.validate()?;
        if self.privilege_manifest.policy_name != self.policy_name
            || self.privilege_manifest.policy_version != self.policy_version
            || self.privilege_manifest.policy_digest != self.policy_digest
            || self.privilege_manifest.recipient_id != self.recipient_id
            || self.privilege_manifest.scope != self.scope
            || self.privilege_manifest.claim != self.claim
        {
            return Err(refused(
                "privilege manifest header disagrees with scenario package header",
            ));
        }
        if self.control_inclusions[0].role != CONTROL_ROLE_OPEN {
            return Err(refused(
                "scenario package control inclusions must begin with the Scenario Open record",
            ));
        }
        if self
            .control_inclusions
            .windows(2)
            .any(|w| w[0].leaf_index >= w[1].leaf_index)
            || self
                .control_inclusions
                .iter()
                .skip(1)
                .any(|c| c.role != CONTROL_ROLE_PLAN)
        {
            return Err(refused(
                "scenario package control inclusions must have strictly ascending leaf indexes and valid roles",
            ));
        }
        if self
            .baseline_rows
            .windows(2)
            .any(|w| (&w[0].code, w[0].unit, w[0].account) >= (&w[1].code, w[1].unit, w[1].account))
        {
            return Err(refused(
                "scenario package baseline rows must be distinct and strictly ascending",
            ));
        }
        let dimensioned = self.method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
        let mut seen_identities = BTreeSet::new();
        for plan in &self.plans {
            if plan.legs.len() < 2
                || plan.period.is_empty()
                || plan.period.len() > 128
                || !seen_identities.insert(plan.entry_identity)
            {
                return Err(refused(
                    "redacted scenario plan requires >=2 legs, a period, and a unique entry identity",
                ));
            }
            let mut totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
            for leg in &plan.legs {
                if leg.side > 1
                    || leg.mantissa <= 0
                    || leg.code.is_empty()
                    || leg.code.len() > 128
                    || leg.name.is_empty()
                    || leg.name.len() > 256
                    || (!dimensioned && !leg.dimensions.is_empty())
                    || leg.dimensions.windows(2).any(|w| w[0].0 >= w[1].0)
                {
                    return Err(refused("noncanonical redacted scenario plan leg"));
                }
                let entry = totals.entry(leg.unit).or_insert((0, 0));
                if leg.side == 0 {
                    entry.0 = entry
                        .0
                        .checked_add(leg.mantissa)
                        .ok_or_else(|| refused("plan debit sum overflow"))?;
                } else {
                    entry.1 = entry
                        .1
                        .checked_add(leg.mantissa)
                        .ok_or_else(|| refused("plan credit sum overflow"))?;
                }
            }
            if totals.values().any(|(d, c)| d != c) {
                return Err(refused("redacted scenario plan is unbalanced"));
            }
            if plan.evidence_citations.windows(2).any(|w| {
                (w[0].document_oid, w[0].role, w[0].doc_commit)
                    >= (w[1].document_oid, w[1].role, w[1].doc_commit)
            }) {
                return Err(refused(
                    "plan evidence citations must be distinct and strictly ascending",
                ));
            }
        }
        if self.documents.windows(2).any(|w| w[0].oid >= w[1].oid) {
            return Err(refused(
                "scenario package documents must be distinct and strictly ascending by oid",
            ));
        }
        Ok(())
    }

    pub fn assemble(&self) -> Result<Bundle, Refusal> {
        self.validate()?;
        let manifest_bytes = self.privilege_manifest.encode()?;
        let mut w = Writer::new();
        w.bytes(SCENARIO_PACKAGE_FORMAT)
            .str(&self.recipient_id)
            .str(&self.scope)
            .str(&self.method)
            .str(&self.claim)
            .str(&self.policy_name)
            .u16(self.policy_version)
            .fixed(&self.policy_digest)
            .fixed(&self.book_id.0)
            .u128(self.scenario_vid.0)
            .str(&self.scenario_name)
            .u64(self.fork_at)
            .opt(self.from.as_ref(), |w, day| {
                w.i32(*day);
            })
            .list(&self.periods, |w, p| {
                w.str(p);
            })
            .list(&self.period_windows, |w, (code, start, end)| {
                w.str(code).i32(*start).i32(*end);
            })
            .bool(self.activity)
            .fixed(&self.trunk_certificate_digest)
            .fixed(&self.scenario_certificate_digest)
            .fixed(&self.scenario_body_digest)
            .u64(self.intents_count)
            .fixed(&self.intents_digest)
            .fixed(&self.seq_map_digest)
            .u64(self.scenario_head)
            .bytes(&self.checkpoint_bytes)
            .list(&self.control_inclusions, |w, inc| {
                w.u8(inc.role)
                    .u128(inc.record_vid.0)
                    .u64(inc.leaf_index)
                    .u64(inc.commit_seq)
                    .bytes(&inc.envelope_bytes)
                    .list(&inc.merkle_path, |w, hash| {
                        w.fixed(hash);
                    });
            })
            .list(&self.baseline_rows, |w, row| {
                w.u128(row.account.0)
                    .str(&row.code)
                    .str(&row.name)
                    .u32(row.unit)
                    .i128(row.trunk_debits)
                    .i128(row.trunk_credits)
                    .i128(row.trunk_debits_pending)
                    .i128(row.trunk_credits_pending);
            })
            .list(&self.plans, |w, plan| {
                w.u128(plan.plan_record.0)
                    .u64(plan.recorded_at)
                    .i32(plan.effective_date)
                    .str(&plan.period)
                    .u128(plan.entry_identity.0)
                    .fixed(&plan.description_commitment)
                    .fixed(&plan.planner_commitment)
                    .list(&plan.legs, |w, leg| {
                        w.u128(leg.account.0)
                            .str(&leg.code)
                            .str(&leg.name)
                            .u8(leg.side)
                            .u32(leg.unit)
                            .i128(leg.mantissa)
                            .list(&leg.dimensions, |w, &(dim_id, val)| {
                                w.u32(dim_id).u128(val.0);
                            });
                    })
                    .list(&plan.evidence_citations, |w, cite| {
                        w.fixed(&cite.document_oid.0)
                            .fixed(&cite.doc_commit)
                            .u8(cite.role);
                    });
            })
            .list(&self.documents, |w, doc| {
                w.fixed(&doc.oid.0).u8(doc.kind).fixed(&doc.doc_commit);
                match &doc.disclosure {
                    PackageDocumentDisclosure::RedactedView {
                        contract_id,
                        view_bytes,
                    } => {
                        w.u8(DISCLOSURE_TAG_REDACTED_VIEW)
                            .u16(*contract_id)
                            .bytes(view_bytes);
                    }
                    PackageDocumentDisclosure::WithheldCommitmentOnly {
                        size,
                        chunk_root,
                        total_chunks,
                    } => {
                        w.u8(DISCLOSURE_TAG_WITHHELD_COMMITMENT_ONLY)
                            .u64(*size)
                            .fixed(chunk_root)
                            .u64(*total_chunks);
                    }
                }
            })
            .bytes(&manifest_bytes)
            .bytes(&self.report_bytes);
        let bytes = w.finish().map_err(|e| refused(e.to_string()))?;
        if bytes.len() > MAX_SCENARIO_PACKAGE_BYTES {
            return Err(refused("privilege-safe scenario package exceeds 64 MiB"));
        }
        let digest = hash_domain(SCENARIO_PACKAGE_DIGEST_DOMAIN, &bytes);
        Ok(Bundle { bytes, digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pin(kind: &str, target: &str) -> WithheldFieldPin {
        let is_doc = matches!(kind, "document_chunks" | "document_full");
        WithheldFieldPin {
            field_kind: kind.into(),
            target: target.into(),
            basis: "policy:privileged-v2".into(),
            commitment: [7; 32],
            withheld_chunks: if is_doc { vec![0] } else { Vec::new() },
            total_chunks: if is_doc { 2 } else { 0 },
        }
    }

    #[test]
    fn request_and_manifest_roundtrip_and_reject_tamper() {
        let mut withheld = vec![
            sample_pin("document_chunks", &"aa".repeat(32)),
            sample_pin("entry_descriptions", "scenario:plans"),
            sample_pin("planner_metadata", "scenario:plans"),
            sample_pin("trunk_prefix", "book"),
        ];
        withheld.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let manifest = PrivilegeManifest {
            policy_name: "privileged-v2".into(),
            policy_version: 2,
            policy_digest: [3; 32],
            recipient_id: "opposing-counsel-1".into(),
            scope: "scenario:but-for-breach".into(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            withheld_fields: withheld.clone(),
        };
        let m_bytes = manifest.encode().expect("encode manifest");
        assert_eq!(PrivilegeManifest::decode(&m_bytes).unwrap(), manifest);

        let req = ScenarioPackageRequest {
            recipient_id: "opposing-counsel-1".into(),
            scope: "scenario:but-for-breach".into(),
            method: NATIVE_ORIGINAL_ADDITIVE_METHOD.into(),
            claim: CLAIM_CONDITIONAL_ARITHMETIC.into(),
            policy_name: "privileged-v2".into(),
            policy_version: 2,
            policy_digest: [3; 32],
            book_id: Id128([1; 16]),
            scenario_vid: VId(42),
            scenario_name: "but-for-breach".into(),
            fork_at: 9,
            from: Some(20_513),
            periods: vec!["FY2026-P03".into()],
            activity: false,
            trunk_certificate_digest: [4; 32],
            scenario_certificate_digest: [5; 32],
            scenario_body_digest: [6; 32],
            intents_count: 1,
            intents_digest: [8; 32],
            assumptions: vec![(Oid([0xaa; 32]), [0xbb; 32])],
            expected_report_digest: [9; 32],
            expected_withheld_fields: withheld,
        };
        let bytes = req.encode().expect("encode request");
        assert_eq!(ScenarioPackageRequest::decode(&bytes).unwrap(), req);

        // Mutating claim away from conditional_arithmetic refuses.
        let mut stronger = req.clone();
        stronger.claim = "native_replay".into();
        assert!(stronger.encode().is_err());

        // Trailing byte refuses.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(ScenarioPackageRequest::decode(&trailing).is_err());
    }
}
