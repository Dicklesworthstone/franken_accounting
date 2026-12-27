//! Standalone, dependency-free verification of privilege-safe counterfactual
//! scenario packages (`fa:scenario-package:v1`, `fa:scenario-package-request:v1`,
//! `fa:scenario-privilege-manifest:v1`; plan §9.6, §13.2–§13.3, §15.2; bead
//! `fa-aqt6`).
//!
//! No producer crate, source book, network, or private key is used here. The
//! recipient independently supplies `--package-request <file>` and trusted
//! checkpoint `--key`(s); a digest inside the untrusted bundle can never select
//! the recipient's expected request.
//!
//! Honest claim boundary: passing verification establishes
//! `conditional_arithmetic` over producer-committed affected trunk baseline
//! rows, checkpoint-included scenario Open/Plan envelopes, and verified
//! redacted/committed documents. It NEVER asserts full-prefix replay, native
//! admission, historical authorization, or economic truth.

use std::collections::{BTreeMap, BTreeSet};

use crate::blake3::hash_parts;
use crate::bundle::{ReceiptFacts, receipt_grade};
use crate::checkpoint::{SignedCheckpoint, verify_checkpoint};
use crate::codec::{Reader, Writer};
use crate::document::{DOC_CHUNK_BYTES, DOC_DOMAIN, DOC_LEAF_DOMAIN, DOC_NODE_DOMAIN, commit_of};
use crate::envelope::{KIND_ENTRY, LeafEnvelope};
use crate::proof::Checkpoint;
use crate::report::ReportError;
use crate::tree::{leaf_hash, root_from_inclusion};

fn failed(predicate: &'static str, detail: impl Into<String>) -> ReportError {
    ReportError {
        predicate,
        detail: detail.into(),
    }
}

fn text<'a>(r: &mut Reader<'a>, max: usize, field: &'static str) -> Result<&'a str, ReportError> {
    core::str::from_utf8(r.bytes(max, field)?)
        .map_err(|_| failed("canonical_encoding", format!("{field} is not UTF-8")))
}

pub const SCENARIO_PACKAGE_FORMAT: &[u8] = b"fa:scenario-package:v1";
pub const SCENARIO_PACKAGE_DIGEST_DOMAIN: &[u8] = b"fa:scenario-package:v1";
pub const SCENARIO_PACKAGE_REQUEST_FORMAT: &[u8] = b"fa:scenario-package-request:v1";
pub const SCENARIO_PACKAGE_REQUEST_DIGEST_DOMAIN: &[u8] = b"fa:scenario-package-request:v1";
pub const SCENARIO_PRIVILEGE_MANIFEST_FORMAT: &[u8] = b"fa:scenario-privilege-manifest:v1";
pub const SCENARIO_PRIVILEGE_MANIFEST_DIGEST_DOMAIN: &[u8] = b"fa:scenario-privilege-manifest:v1";
pub const SCENARIO_DIFF_REPORT_DIGEST_DOMAIN: &[u8] = b"fa:scenario-diff:v1";
pub const POLICY_DIGEST_DOMAIN: &[u8] = b"fa:disclosure-policy:v1";
pub const WITHHELD_AGGREGATE_DOMAIN: &[u8] = b"fa:scenario-withheld-aggregate:v1";
pub const DOCUMENT_OID_DOMAIN: &[u8] = b"fa:oid:document:v1";
pub const REDACTED_VIEW_DOMAIN: &[u8] = b"fa:redacted-view:v1";

pub const NATIVE_ORIGINAL_ADDITIVE_METHOD: &str = "native-original-additive:v1";
pub const NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD: &str =
    "native-original-additive-dimensioned:v1";
pub const CLAIM_CONDITIONAL_ARITHMETIC: &str = "conditional_arithmetic";

const CONTROL_ROLE_OPEN: u8 = 1;
const CONTROL_ROLE_PLAN: u8 = 2;
const DISCLOSURE_TAG_REDACTED_VIEW: u8 = 1;
const DISCLOSURE_TAG_WITHHELD_COMMITMENT_ONLY: u8 = 2;

pub const MAX_SCENARIO_PACKAGE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SCENARIO_PACKAGE_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_DOCUMENTS: usize = 4096;
const MAX_PLANS: usize = 4096;
const MAX_WITHHELD: usize = 8192;
const MAX_ROWS: usize = 65_536;
const MAX_CHUNKS: usize = 16_384;
const MAX_VIEW_CHUNKS: usize = 64 * 1024 * 1024 / DOC_CHUNK_BYTES;

/// Independent mirror of `registries/disclosure_policies.toml` so `fa-verify`
/// checks policy digests and method/claim compatibility without linking any
/// producer crate.
struct RegisteredPolicy {
    id: u16,
    name: &'static str,
    version: u16,
    supported_methods: &'static [&'static str],
    allowed_claims: &'static [&'static str],
    withhold_trunk_prefix: bool,
    withhold_entry_descriptions: bool,
    withhold_planner_metadata: bool,
    default_withhold_chunk_zero: bool,
    withhold_all_document_bytes: bool,
}

const REGISTERED_POLICIES: [RegisteredPolicy; 3] = [
    RegisteredPolicy {
        id: 1,
        name: "privileged-v1",
        version: 1,
        supported_methods: &[NATIVE_ORIGINAL_ADDITIVE_METHOD],
        allowed_claims: &[CLAIM_CONDITIONAL_ARITHMETIC],
        withhold_trunk_prefix: true,
        withhold_entry_descriptions: true,
        withhold_planner_metadata: true,
        default_withhold_chunk_zero: true,
        withhold_all_document_bytes: false,
    },
    RegisteredPolicy {
        id: 2,
        name: "privileged-v2",
        version: 2,
        supported_methods: &[
            NATIVE_ORIGINAL_ADDITIVE_METHOD,
            NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD,
        ],
        allowed_claims: &[CLAIM_CONDITIONAL_ARITHMETIC],
        withhold_trunk_prefix: true,
        withhold_entry_descriptions: true,
        withhold_planner_metadata: true,
        default_withhold_chunk_zero: true,
        withhold_all_document_bytes: false,
    },
    RegisteredPolicy {
        id: 3,
        name: "privileged-commit-only-v2",
        version: 2,
        supported_methods: &[
            NATIVE_ORIGINAL_ADDITIVE_METHOD,
            NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD,
        ],
        allowed_claims: &[CLAIM_CONDITIONAL_ARITHMETIC],
        withhold_trunk_prefix: true,
        withhold_entry_descriptions: true,
        withhold_planner_metadata: true,
        default_withhold_chunk_zero: true,
        withhold_all_document_bytes: true,
    },
];

impl RegisteredPolicy {
    fn digest(&self) -> [u8; 32] {
        let mut out = Vec::new();
        let push = |buf: &mut Vec<u8>, bytes: &[u8]| {
            buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            buf.extend_from_slice(bytes);
        };
        push(&mut out, POLICY_DIGEST_DOMAIN);
        out.extend_from_slice(&self.id.to_le_bytes());
        push(&mut out, self.name.as_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.supported_methods.len() as u32).to_le_bytes());
        for m in self.supported_methods {
            push(&mut out, m.as_bytes());
        }
        out.extend_from_slice(&(self.allowed_claims.len() as u32).to_le_bytes());
        for c in self.allowed_claims {
            push(&mut out, c.as_bytes());
        }
        out.push(u8::from(self.withhold_trunk_prefix));
        out.push(u8::from(self.withhold_entry_descriptions));
        out.push(u8::from(self.withhold_planner_metadata));
        out.push(u8::from(self.default_withhold_chunk_zero));
        out.push(u8::from(self.withhold_all_document_bytes));
        hash_parts(POLICY_DIGEST_DOMAIN, &[&out])
    }
}

fn lookup_policy(name: &str, version: u16) -> Option<&'static RegisteredPolicy> {
    REGISTERED_POLICIES
        .iter()
        .find(|p| p.name == name && p.version == version)
}

fn document_oid(book: &[u8; 16], commit: &[u8; 32]) -> [u8; 32] {
    hash_parts(
        DOCUMENT_OID_DOMAIN,
        &[&16u32.to_le_bytes(), book, &32u32.to_le_bytes(), commit],
    )
}

fn aggregate_withheld_commitment(label: &str, items: &[[u8; 32]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(8 + label.len() + items.len() * 32);
    buf.extend_from_slice(&(label.len() as u32).to_le_bytes());
    buf.extend_from_slice(label.as_bytes());
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        buf.extend_from_slice(item);
    }
    hash_parts(WITHHELD_AGGREGATE_DOMAIN, &[&buf])
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn valid_ascii_id(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"' && b != b'\\')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldFieldPin {
    pub field_kind: String,
    pub target: String,
    pub basis: String,
    pub commitment: [u8; 32],
    pub withheld_chunks: Vec<u64>,
    pub total_chunks: u64,
}

impl WithheldFieldPin {
    fn sort_key(&self) -> (&str, &str, &str) {
        (
            self.field_kind.as_str(),
            self.target.as_str(),
            self.basis.as_str(),
        )
    }

    fn validate(&self) -> Result<(), ReportError> {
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
            || self.withheld_chunks.len() > MAX_CHUNKS
            || self.withheld_chunks.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(failed(
                "privilege_manifest",
                "noncanonical withheld field pin",
            ));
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
                return Err(failed(
                    "privilege_manifest",
                    "document withheld pin has invalid chunk bounds",
                ));
            }
        } else if self.total_chunks != 0 || !self.withheld_chunks.is_empty() {
            return Err(failed(
                "privilege_manifest",
                "non-document withheld pin has non-zero chunk metadata",
            ));
        }
        Ok(())
    }

    fn write_to(&self, w: &mut Writer) {
        w.bytes(self.field_kind.as_bytes())
            .bytes(self.target.as_bytes())
            .bytes(self.basis.as_bytes())
            .fixed(&self.commitment)
            .count(self.withheld_chunks.len());
        for idx in &self.withheld_chunks {
            w.u64(*idx);
        }
        w.u64(self.total_chunks);
    }

    fn read_from(r: &mut Reader<'_>) -> Result<Self, ReportError> {
        let field_kind = text(r, 64, "withheld.field_kind")?.to_string();
        let target = text(r, 128, "withheld.target")?.to_string();
        let basis = text(r, 128, "withheld.basis")?.to_string();
        let commitment = r.fixed("withheld.commitment")?;
        let n = r.count(MAX_CHUNKS, 8, "withheld.chunks")?;
        let mut withheld_chunks = Vec::with_capacity(n);
        for _ in 0..n {
            withheld_chunks.push(r.u64("withheld.chunk")?);
        }
        let total_chunks = r.u64("withheld.total_chunks")?;
        let pin = Self {
            field_kind,
            target,
            basis,
            commitment,
            withheld_chunks,
            total_chunks,
        };
        pin.validate()?;
        Ok(pin)
    }
}

fn validate_withheld_list(list: &[WithheldFieldPin]) -> Result<(), ReportError> {
    if list.is_empty() || list.len() > MAX_WITHHELD {
        return Err(failed(
            "privilege_manifest",
            "privilege manifest withheld-field list is empty or out of bounds",
        ));
    }
    for pin in list {
        pin.validate()?;
    }
    if list.windows(2).any(|w| w[0].sort_key() >= w[1].sort_key()) {
        return Err(failed(
            "privilege_manifest",
            "withheld-field pins are not strictly ascending",
        ));
    }
    Ok(())
}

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
    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > MAX_SCENARIO_PACKAGE_REQUEST_BYTES {
            return Err(failed(
                "privilege_manifest",
                "privilege manifest exceeds size bound",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "manifest.format")? != SCENARIO_PRIVILEGE_MANIFEST_FORMAT {
            return Err(failed(
                "privilege_manifest",
                "unknown privilege manifest format",
            ));
        }
        let policy_name = text(&mut r, 64, "manifest.policy_name")?.to_string();
        let policy_version = r.u16("manifest.policy_version")?;
        let policy_digest = r.fixed("manifest.policy_digest")?;
        let recipient_id = text(&mut r, 128, "manifest.recipient_id")?.to_string();
        let scope = text(&mut r, 140, "manifest.scope")?.to_string();
        let claim = text(&mut r, 64, "manifest.claim")?.to_string();
        let n = r.count(MAX_WITHHELD, 48, "manifest.withheld")?;
        let mut withheld_fields = Vec::with_capacity(n);
        for _ in 0..n {
            withheld_fields.push(WithheldFieldPin::read_from(&mut r)?);
        }
        r.finish("privilege manifest")?;
        validate_withheld_list(&withheld_fields)?;
        Ok(Self {
            policy_name,
            policy_version,
            policy_digest,
            recipient_id,
            scope,
            claim,
            withheld_fields,
        })
    }
}

/// Independently retained recipient request pinning scope, policy, method,
/// claim, commitments, assumptions, schedule output digest, and withheld fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackageRequest {
    pub recipient_id: String,
    pub scope: String,
    pub method: String,
    pub claim: String,
    pub policy_name: String,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub book_id: [u8; 16],
    pub scenario_vid: u128,
    pub scenario_name: String,
    pub fork_at: u64,
    pub from: Option<i32>,
    pub periods: Vec<String>,
    pub activity: bool,
    pub trunk_certificate_digest: [u8; 32],
    pub scenario_certificate_digest: [u8; 32],
    pub scenario_body_digest: [u8; 32],
    pub intents_count: u64,
    pub intents_digest: [u8; 32],
    pub assumptions: Vec<([u8; 32], [u8; 32])>,
    pub expected_report_digest: [u8; 32],
    pub expected_withheld_fields: Vec<WithheldFieldPin>,
}

impl ScenarioPackageRequest {
    pub fn validate(&self) -> Result<(), ReportError> {
        let supported = self.method == NATIVE_ORIGINAL_ADDITIVE_METHOD
            || self.method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
        if !valid_ascii_id(&self.recipient_id, 128)
            || !supported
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
            || self.intents_count > MAX_PLANS as u64
            || self.assumptions.len() > 256
            || self.assumptions.windows(2).any(|w| w[0].0 >= w[1].0)
        {
            return Err(failed(
                "scenario_package_request",
                "unsupported method, claim, or noncanonical scenario package request",
            ));
        }
        validate_withheld_list(&self.expected_withheld_fields)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ReportError> {
        self.validate()?;
        let mut w = Writer::default();
        w.bytes(SCENARIO_PACKAGE_REQUEST_FORMAT)
            .bytes(self.recipient_id.as_bytes())
            .bytes(self.scope.as_bytes())
            .bytes(self.method.as_bytes())
            .bytes(self.claim.as_bytes())
            .bytes(self.policy_name.as_bytes())
            .u16(self.policy_version)
            .fixed(&self.policy_digest)
            .fixed(&self.book_id)
            .u128(self.scenario_vid)
            .bytes(self.scenario_name.as_bytes())
            .u64(self.fork_at)
            .u8(u8::from(self.from.is_some()));
        if let Some(day) = self.from {
            w.i32(day);
        }
        w.count(self.periods.len());
        for p in &self.periods {
            w.bytes(p.as_bytes());
        }
        w.u8(u8::from(self.activity))
            .fixed(&self.trunk_certificate_digest)
            .fixed(&self.scenario_certificate_digest)
            .fixed(&self.scenario_body_digest)
            .u64(self.intents_count)
            .fixed(&self.intents_digest)
            .count(self.assumptions.len());
        for (oid, commit) in &self.assumptions {
            w.fixed(oid).fixed(commit);
        }
        w.fixed(&self.expected_report_digest)
            .count(self.expected_withheld_fields.len());
        for pin in &self.expected_withheld_fields {
            pin.write_to(&mut w);
        }
        Ok(w.buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > MAX_SCENARIO_PACKAGE_REQUEST_BYTES {
            return Err(failed(
                "scenario_package_request",
                "scenario package request exceeds size bound",
            ));
        }
        let mut r = Reader::new(bytes);
        if r.bytes(64, "request.format")? != SCENARIO_PACKAGE_REQUEST_FORMAT {
            return Err(failed(
                "scenario_package_request",
                "unknown scenario package request format",
            ));
        }
        let recipient_id = text(&mut r, 128, "request.recipient_id")?.to_string();
        let scope = text(&mut r, 140, "request.scope")?.to_string();
        let method = text(&mut r, 64, "request.method")?.to_string();
        let claim = text(&mut r, 64, "request.claim")?.to_string();
        let policy_name = text(&mut r, 64, "request.policy_name")?.to_string();
        let policy_version = r.u16("request.policy_version")?;
        let policy_digest = r.fixed("request.policy_digest")?;
        let book_id = r.fixed("request.book_id")?;
        let scenario_vid = r.u128("request.scenario_vid")?;
        let scenario_name = text(&mut r, 128, "request.scenario_name")?.to_string();
        let fork_at = r.u64("request.fork_at")?;
        let from = if r.present("request.from")? {
            Some(r.i32("request.from.day")?)
        } else {
            None
        };
        let n_periods = r.count(4096, 4, "request.periods")?;
        let mut periods = Vec::with_capacity(n_periods);
        for _ in 0..n_periods {
            periods.push(text(&mut r, 128, "request.period")?.to_string());
        }
        let activity = r.present("request.activity")?;
        let trunk_certificate_digest = r.fixed("request.trunk_certificate_digest")?;
        let scenario_certificate_digest = r.fixed("request.scenario_certificate_digest")?;
        let scenario_body_digest = r.fixed("request.scenario_body_digest")?;
        let intents_count = r.u64("request.intents_count")?;
        let intents_digest = r.fixed("request.intents_digest")?;
        let n_assumptions = r.count(256, 64, "request.assumptions")?;
        let mut assumptions = Vec::with_capacity(n_assumptions);
        for _ in 0..n_assumptions {
            let oid = r.fixed("request.assumption.oid")?;
            let commit = r.fixed("request.assumption.commit")?;
            assumptions.push((oid, commit));
        }
        let expected_report_digest = r.fixed("request.expected_report_digest")?;
        let n_withheld = r.count(MAX_WITHHELD, 48, "request.withheld")?;
        let mut expected_withheld_fields = Vec::with_capacity(n_withheld);
        for _ in 0..n_withheld {
            expected_withheld_fields.push(WithheldFieldPin::read_from(&mut r)?);
        }
        r.finish("scenario package request")?;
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

    pub fn digest(&self) -> Result<[u8; 32], ReportError> {
        Ok(hash_parts(
            SCENARIO_PACKAGE_REQUEST_DIGEST_DOMAIN,
            &[&self.encode()?],
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPackageRow {
    pub account: u128,
    pub code: String,
    pub name: String,
    pub unit: u32,
    pub trunk_debits: i128,
    pub trunk_credits: i128,
    pub scenario_debits: i128,
    pub scenario_credits: i128,
    pub delta: i128,
    pub trunk_debits_pending: i128,
    pub trunk_credits_pending: i128,
    pub scenario_debits_pending: i128,
    pub scenario_credits_pending: i128,
    pub pending_delta: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScenarioPackage {
    pub scope: String,
    pub method: &'static str,
    pub claim: &'static str,
    pub policy_name: &'static str,
    pub policy_version: u16,
    pub policy_digest: [u8; 32],
    pub recipient_id: String,
    pub request_digest: [u8; 32],
    pub package_digest: [u8; 32],
    pub report_digest: [u8; 32],
    pub scenario_certificate_digest: [u8; 32],
    pub trunk_certificate_digest: [u8; 32],
    pub privilege_manifest_digest: [u8; 32],
    pub checkpoint: SignedCheckpoint,
    pub receipt: Option<ReceiptFacts>,
    pub checked_inclusions: usize,
    pub checked_plans: usize,
    pub checked_documents: usize,
    pub withheld_count: usize,
    pub rows: Vec<ScenarioPackageRow>,
    pub output: Vec<u8>,
    /// The package leaves the journal and the scenario's body out, so it
    /// cannot show whether the scenario treated closed periods as open.
    pub period_rule: &'static str,
    pub trunk_baseline_attestation: &'static str,
    pub historical_admission: &'static str,
    pub native_marker_membership: &'static str,
    pub economic_truth: &'static str,
}

struct ParsedInclusion<'a> {
    role: u8,
    record_vid: u128,
    leaf_index: u64,
    commit_seq: u64,
    envelope_bytes: &'a [u8],
    merkle_path: Vec<[u8; 32]>,
}

struct ParsedBaseline {
    account: u128,
    code: String,
    name: String,
    unit: u32,
    trunk_debits: i128,
    trunk_credits: i128,
    trunk_debits_pending: i128,
    trunk_credits_pending: i128,
}

struct ParsedLeg {
    account: u128,
    code: String,
    name: String,
    side: u8,
    unit: u32,
    mantissa: i128,
    dimensions: Vec<(u32, u128)>,
}

struct ParsedCitation {
    document_oid: [u8; 32],
    doc_commit: [u8; 32],
    role: u8,
}

fn read_plan_citations(r: &mut Reader<'_>) -> Result<Vec<ParsedCitation>, ReportError> {
    let count = r.count(256, 65, "plan.citations")?;
    let mut citations = Vec::with_capacity(count);
    for _ in 0..count {
        citations.push(ParsedCitation {
            document_oid: r.fixed("cite.oid")?,
            doc_commit: r.fixed("cite.commit")?,
            role: r.u8("cite.role")?,
        });
    }
    // One document can serve several roles. Check the producer's canonical
    // order before the document closure collapses those roles to one OID.
    if citations.windows(2).any(|w| {
        (w[0].document_oid, w[0].role, w[0].doc_commit)
            >= (w[1].document_oid, w[1].role, w[1].doc_commit)
    }) {
        return Err(failed(
            "scenario_documents",
            "plan evidence citations are not distinct and strictly ascending",
        ));
    }
    if citations.iter().any(|cite| cite.role == 0) {
        return Err(failed(
            "scenario_documents",
            "plan evidence citation carries an invalid zero role",
        ));
    }
    Ok(citations)
}

struct ParsedPlan {
    plan_record: u128,
    recorded_at: u64,
    effective_date: i32,
    period: String,
    entry_identity: u128,
    description_commitment: [u8; 32],
    planner_commitment: [u8; 32],
    legs: Vec<ParsedLeg>,
    evidence_citations: Vec<ParsedCitation>,
}

enum ParsedDisclosure<'a> {
    RedactedView {
        contract_id: u16,
        view_bytes: &'a [u8],
    },
    WithheldCommitmentOnly {
        size: u64,
        chunk_root: [u8; 32],
        total_chunks: u64,
    },
}

struct ParsedDocument<'a> {
    oid: [u8; 32],
    kind: u8,
    doc_commit: [u8; 32],
    disclosure: ParsedDisclosure<'a>,
}

fn verify_redacted_view_bytes(
    view_bytes: &[u8],
    expected_oid: &[u8; 32],
    expected_contract: u16,
    expected_kind: u8,
    expected_commit: &[u8; 32],
    require_chunk_zero_withheld: bool,
) -> Result<([u8; 32], Vec<u64>, u64), ReportError> {
    let mut r = Reader::new(view_bytes);
    if r.u16("view.version")? != 1 {
        return Err(failed(
            "redaction_view",
            "unsupported redacted-view version",
        ));
    }
    let original: [u8; 32] = r.fixed("view.original")?;
    let contract = r.u16("view.contract")?;
    let kind = r.u8("view.kind")?;
    let size = r.u64("view.size")?;
    let doc_commit: [u8; 32] = r.fixed("view.doc_commit")?;
    if original != *expected_oid
        || contract != expected_contract
        || kind != expected_kind
        || doc_commit != *expected_commit
    {
        return Err(failed(
            "redaction_view",
            "redacted view metadata disagrees with document identity or commitment",
        ));
    }
    if size > (MAX_VIEW_CHUNKS * DOC_CHUNK_BYTES) as u64 {
        return Err(failed("redaction_view", "redacted view size exceeds bound"));
    }
    let expected_chunks = (size as usize).div_ceil(DOC_CHUNK_BYTES).max(1);
    let count = r.count(MAX_VIEW_CHUNKS, 5, "view.chunks")?;
    if count != expected_chunks {
        return Err(failed(
            "redaction_view",
            "redacted view chunk count disagrees with document length",
        ));
    }
    let mut leaves = Vec::with_capacity(count);
    let mut withheld_chunks = Vec::new();
    for i in 0..count {
        let index = i as u64;
        let digest = match r.u8("view.chunk")? {
            0 => {
                let chunk = r.bytes(DOC_CHUNK_BYTES, "view.chunk.bytes")?;
                let want = (size as usize)
                    .saturating_sub(i * DOC_CHUNK_BYTES)
                    .min(DOC_CHUNK_BYTES);
                if chunk.len() != want {
                    return Err(failed(
                        "redaction_view",
                        "disclosed chunk length disagrees with document shape",
                    ));
                }
                hash_parts(
                    DOC_LEAF_DOMAIN,
                    &[
                        &index.to_le_bytes(),
                        &(chunk.len() as u64).to_le_bytes(),
                        chunk,
                    ],
                )
            }
            1 => {
                withheld_chunks.push(index);
                r.fixed("view.chunk.leaf")?
            }
            _ => {
                return Err(failed("redaction_view", "invalid redacted-view chunk tag"));
            }
        };
        leaves.push(digest);
    }
    r.finish("redacted view")?;
    if require_chunk_zero_withheld && !withheld_chunks.contains(&0) {
        return Err(failed(
            "redaction_policy",
            "disclosed chunk 0 violates the declared privilege redaction policy",
        ));
    }
    let mut width = leaves.len();
    while width > 1 {
        for (out, left) in (0..width).step_by(2).enumerate() {
            let digest = if left + 1 < width {
                hash_parts(DOC_NODE_DOMAIN, &[&leaves[left], &leaves[left + 1]])
            } else {
                leaves[left]
            };
            leaves[out] = digest;
        }
        width = width.div_ceil(2);
    }
    if hash_parts(DOC_DOMAIN, &[&[kind], &size.to_le_bytes(), &leaves[0]]) != doc_commit {
        return Err(failed(
            "redaction_view",
            "redacted view does not rebuild the document commitment",
        ));
    }
    let view_len = u32::try_from(view_bytes.len())
        .map_err(|_| failed("redaction_view", "redacted view exceeds u32 length"))?;
    let view_commit = hash_parts(REDACTED_VIEW_DOMAIN, &[&view_len.to_le_bytes(), view_bytes]);
    Ok((view_commit, withheld_chunks, count as u64))
}

fn arithmetic() -> ReportError {
    failed(
        "exact_arithmetic",
        "scenario gross column or signed difference overflow",
    )
}

/// Independently verify a privilege-safe scenario package against a
/// recipient-owned `ScenarioPackageRequest` and trusted checkpoint key(s).
///
/// Neither `expected` nor `expected_request_digest` may be obtained from the
/// untrusted package.
pub fn verify_scenario_package_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &ScenarioPackageRequest,
    expected_request_digest: Option<&[u8; 32]>,
    expected_pin: Option<&[u8; 32]>,
) -> Result<VerifiedScenarioPackage, ReportError> {
    expected.validate()?;
    let request_digest = expected.digest()?;
    if expected_request_digest.is_some_and(|pin| *pin != request_digest) {
        return Err(failed(
            "recipient_request_pin",
            "decoded scenario package request differs from --expect-request",
        ));
    }
    let policy =
        lookup_policy(&expected.policy_name, expected.policy_version).ok_or_else(|| {
            failed(
                "disclosure_policy",
                "unregistered disclosure policy name or version in scenario package request",
            )
        })?;
    let expected_policy_digest = policy.digest();
    if expected.policy_digest != expected_policy_digest {
        return Err(failed(
            "disclosure_policy",
            "request policy_digest disagrees with the registered disclosure policy definition",
        ));
    }
    if !policy.supported_methods.contains(&expected.method.as_str()) {
        return Err(failed(
            "disclosure_policy",
            "disclosure policy does not permit the requested scenario method",
        ));
    }
    if !policy.allowed_claims.contains(&expected.claim.as_str()) {
        return Err(failed(
            "disclosure_policy",
            "disclosure policy does not permit the requested claim strength",
        ));
    }

    if bundle.len() > MAX_SCENARIO_PACKAGE_BYTES {
        return Err(failed(
            "scenario_package",
            "scenario package exceeds 64 MiB bound",
        ));
    }

    let mut r = Reader::new(bundle);
    if r.bytes(64, "package.format")? != SCENARIO_PACKAGE_FORMAT {
        return Err(failed(
            "scenario_package",
            "input is not a fa:scenario-package:v1 privilege-safe scenario package",
        ));
    }
    let recipient_id = text(&mut r, 128, "package.recipient_id")?.to_string();
    let scope = text(&mut r, 140, "package.scope")?.to_string();
    let method_str = text(&mut r, 64, "package.method")?;
    let claim_str = text(&mut r, 64, "package.claim")?;
    let policy_name_str = text(&mut r, 64, "package.policy_name")?;
    let policy_version = r.u16("package.policy_version")?;
    let policy_digest: [u8; 32] = r.fixed("package.policy_digest")?;
    let book_id: [u8; 16] = r.fixed("package.book_id")?;
    let scenario_vid = r.u128("package.scenario_vid")?;
    let scenario_name = text(&mut r, 128, "package.scenario_name")?.to_string();
    let fork_at = r.u64("package.fork_at")?;
    let from = if r.present("package.from")? {
        Some(r.i32("package.from.day")?)
    } else {
        None
    };
    let n_periods = r.count(4096, 4, "package.periods")?;
    let mut periods = Vec::with_capacity(n_periods);
    for _ in 0..n_periods {
        periods.push(text(&mut r, 128, "package.period")?.to_string());
    }
    let n_windows = r.count(4096, 12, "package.period_windows")?;
    let mut period_windows = Vec::with_capacity(n_windows);
    for _ in 0..n_windows {
        let code = text(&mut r, 128, "package.window.code")?.to_string();
        let start = r.i32("package.window.start")?;
        let end = r.i32("package.window.end")?;
        if start >= end {
            return Err(failed("scenario_package", "invalid period window bounds"));
        }
        period_windows.push((code, start, end));
    }
    let activity = r.present("package.activity")?;
    let trunk_certificate_digest: [u8; 32] = r.fixed("package.trunk_certificate_digest")?;
    let scenario_certificate_digest: [u8; 32] = r.fixed("package.scenario_certificate_digest")?;
    let scenario_body_digest: [u8; 32] = r.fixed("package.scenario_body_digest")?;
    let intents_count = r.u64("package.intents_count")?;
    let intents_digest: [u8; 32] = r.fixed("package.intents_digest")?;
    let seq_map_digest: [u8; 32] = r.fixed("package.seq_map_digest")?;
    let scenario_head = r.u64("package.scenario_head")?;
    let checkpoint_bytes = r.bytes(1024 * 1024, "package.checkpoint")?;

    let n_inc = r.count(MAX_PLANS + 1, 37, "package.inclusions")?;
    let mut inclusions = Vec::with_capacity(n_inc);
    for _ in 0..n_inc {
        let role = r.u8("inclusion.role")?;
        let record_vid = r.u128("inclusion.record_vid")?;
        let leaf_index = r.u64("inclusion.leaf_index")?;
        let commit_seq = r.u64("inclusion.commit_seq")?;
        let envelope_bytes = r.bytes(64 * 1024, "inclusion.envelope")?;
        let n_path = r.count(128, 32, "inclusion.path")?;
        let mut merkle_path = Vec::with_capacity(n_path);
        for _ in 0..n_path {
            merkle_path.push(r.fixed("inclusion.path.hash")?);
        }
        inclusions.push(ParsedInclusion {
            role,
            record_vid,
            leaf_index,
            commit_seq,
            envelope_bytes,
            merkle_path,
        });
    }

    let n_base = r.count(MAX_ROWS, 84, "package.baseline")?;
    let mut baseline_rows = Vec::with_capacity(n_base);
    for _ in 0..n_base {
        baseline_rows.push(ParsedBaseline {
            account: r.u128("baseline.account")?,
            code: text(&mut r, 128, "baseline.code")?.to_string(),
            name: text(&mut r, 256, "baseline.name")?.to_string(),
            unit: r.u32("baseline.unit")?,
            trunk_debits: r.i128("baseline.trunk_debits")?,
            trunk_credits: r.i128("baseline.trunk_credits")?,
            trunk_debits_pending: r.i128("baseline.trunk_debits_pending")?,
            trunk_credits_pending: r.i128("baseline.trunk_credits_pending")?,
        });
    }

    let n_plans = r.count(MAX_PLANS, 100, "package.plans")?;
    let mut plans = Vec::with_capacity(n_plans);
    for _ in 0..n_plans {
        let plan_record = r.u128("plan.record")?;
        let recorded_at = r.u64("plan.recorded_at")?;
        let effective_date = r.i32("plan.effective_date")?;
        let period = text(&mut r, 128, "plan.period")?.to_string();
        let entry_identity = r.u128("plan.entry_identity")?;
        let description_commitment: [u8; 32] = r.fixed("plan.description_commitment")?;
        let planner_commitment: [u8; 32] = r.fixed("plan.planner_commitment")?;
        let n_legs = r.count(4096, 40, "plan.legs")?;
        let mut legs = Vec::with_capacity(n_legs);
        for _ in 0..n_legs {
            let account = r.u128("leg.account")?;
            let code = text(&mut r, 128, "leg.code")?.to_string();
            let name = text(&mut r, 256, "leg.name")?.to_string();
            let side = r.u8("leg.side")?;
            let unit = r.u32("leg.unit")?;
            let mantissa = r.i128("leg.mantissa")?;
            let n_dims = r.count(64, 20, "leg.dimensions")?;
            let mut dimensions = Vec::with_capacity(n_dims);
            for _ in 0..n_dims {
                dimensions.push((r.u32("leg.dim.id")?, r.u128("leg.dim.val")?));
            }
            legs.push(ParsedLeg {
                account,
                code,
                name,
                side,
                unit,
                mantissa,
                dimensions,
            });
        }
        let evidence_citations = read_plan_citations(&mut r)?;
        plans.push(ParsedPlan {
            plan_record,
            recorded_at,
            effective_date,
            period,
            entry_identity,
            description_commitment,
            planner_commitment,
            legs,
            evidence_citations,
        });
    }

    let n_docs = r.count(MAX_DOCUMENTS, 66, "package.documents")?;
    let mut documents = Vec::with_capacity(n_docs);
    for _ in 0..n_docs {
        let oid: [u8; 32] = r.fixed("doc.oid")?;
        let kind = r.u8("doc.kind")?;
        let doc_commit: [u8; 32] = r.fixed("doc.commit")?;
        let disclosure = match r.u8("doc.disclosure_tag")? {
            DISCLOSURE_TAG_REDACTED_VIEW => ParsedDisclosure::RedactedView {
                contract_id: r.u16("doc.contract_id")?,
                view_bytes: r.bytes(MAX_SCENARIO_PACKAGE_BYTES, "doc.view_bytes")?,
            },
            DISCLOSURE_TAG_WITHHELD_COMMITMENT_ONLY => ParsedDisclosure::WithheldCommitmentOnly {
                size: r.u64("doc.size")?,
                chunk_root: r.fixed("doc.chunk_root")?,
                total_chunks: r.u64("doc.total_chunks")?,
            },
            _ => {
                return Err(failed(
                    "scenario_package",
                    "unknown document disclosure tag",
                ));
            }
        };
        documents.push(ParsedDocument {
            oid,
            kind,
            doc_commit,
            disclosure,
        });
    }

    let manifest_bytes = r.bytes(MAX_SCENARIO_PACKAGE_REQUEST_BYTES, "package.manifest")?;
    let report_bytes = r.bytes(MAX_SCENARIO_PACKAGE_BYTES, "package.report_bytes")?;
    r.finish("scenario package")?;

    // Authenticate outer bundle digest & receipt/pin BEFORE accepting any fields.
    let package_digest = hash_parts(SCENARIO_PACKAGE_DIGEST_DOMAIN, &[bundle]);
    if let Some(pin) = expected_pin
        && *pin != package_digest
        && *pin != scenario_certificate_digest
    {
        return Err(failed(
            "recipient_pin",
            "package and scenario certificate digests differ from --expect pin",
        ));
    }
    let verified_receipt = receipt
        .map(|raw| {
            receipt_grade(raw, &package_digest, trusted_keys)
                .map_err(|detail| failed("production_receipt", detail))
        })
        .transpose()?;
    if verified_receipt.is_none() && expected_pin.is_none() {
        return Err(failed(
            "scenario_input_authority",
            "privilege-safe scenario package requires a signed --receipt or independent --expect pin",
        ));
    }

    // Authenticate signed TransparencyCheckpoint against recipient's trusted keys.
    let signed_checkpoint = verify_checkpoint(checkpoint_bytes, trusted_keys)
        .map_err(|e| failed("signed_checkpoint", e.to_string()))?;
    if expected_checkpoint.is_some_and(|want| want != &signed_checkpoint.checkpoint) {
        return Err(failed(
            "signed_checkpoint",
            "package checkpoint differs from --checkpoint pin",
        ));
    }
    if signed_checkpoint.checkpoint.book_id != expected.book_id
        || signed_checkpoint.checkpoint.branch_id != [0; 16]
    {
        return Err(failed(
            "signed_checkpoint",
            "package checkpoint belongs to a different book or non-trunk branch",
        ));
    }

    // Check EVERY bound header field against the recipient's independent request.
    if recipient_id != expected.recipient_id
        || scope != expected.scope
        || method_str != expected.method
        || claim_str != expected.claim
        || policy_name_str != expected.policy_name
        || policy_version != expected.policy_version
        || policy_digest != expected_policy_digest
        || book_id != expected.book_id
        || scenario_vid != expected.scenario_vid
        || scenario_name != expected.scenario_name
        || fork_at != expected.fork_at
        || from != expected.from
        || periods != expected.periods
        || activity != expected.activity
        || trunk_certificate_digest != expected.trunk_certificate_digest
        || scenario_certificate_digest != expected.scenario_certificate_digest
        || scenario_body_digest != expected.scenario_body_digest
        || intents_count != expected.intents_count
        || intents_digest != expected.intents_digest
        || plans.len() as u64 != expected.intents_count
    {
        return Err(failed(
            "scenario_package_request",
            "delivered scenario package disagrees with the recipient's independently retained request",
        ));
    }
    if period_windows.len() != periods.len()
        || period_windows
            .iter()
            .zip(&periods)
            .any(|((code, _, _), p)| code != p)
    {
        return Err(failed(
            "scenario_package",
            "period windows are not aligned with the requested periods",
        ));
    }

    // Check secret-free privilege manifest and exact match against request withheld pins.
    let manifest = PrivilegeManifest::decode(manifest_bytes)?;
    let privilege_manifest_digest =
        hash_parts(SCENARIO_PRIVILEGE_MANIFEST_DIGEST_DOMAIN, &[manifest_bytes]);
    if manifest.policy_name != expected.policy_name
        || manifest.policy_version != expected.policy_version
        || manifest.policy_digest != expected_policy_digest
        || manifest.recipient_id != expected.recipient_id
        || manifest.scope != expected.scope
        || manifest.claim != expected.claim
        || manifest.withheld_fields != expected.expected_withheld_fields
    {
        return Err(failed(
            "privilege_manifest",
            "privilege manifest disagrees with the recipient's expected policy, recipient, claim, or withheld fields",
        ));
    }

    // Verify individual Merkle inclusion proofs for Scenario Open + selected Plan controls.
    if inclusions.is_empty() || inclusions[0].role != CONTROL_ROLE_OPEN {
        return Err(failed(
            "scenario_inclusions",
            "package must prove inclusion of the Scenario Open record",
        ));
    }
    let cp = &signed_checkpoint.checkpoint;
    let mut verified_plan_records: BTreeMap<u128, u64> = BTreeMap::new();
    for (idx, inc) in inclusions.iter().enumerate() {
        if idx > 0
            && (inc.role != CONTROL_ROLE_PLAN || inc.leaf_index <= inclusions[idx - 1].leaf_index)
        {
            return Err(failed(
                "scenario_inclusions",
                "scenario control inclusions must be ordered with valid roles",
            ));
        }
        let env = LeafEnvelope::decode(inc.envelope_bytes)
            .map_err(|e| failed("scenario_inclusions", e.to_string()))?;
        if env.kind != KIND_ENTRY
            || env.commit_seq != inc.commit_seq
            || env.commit_seq > cp.through_seq
        {
            return Err(failed(
                "scenario_inclusions",
                "control inclusion envelope violates checkpoint sequence or entry kind",
            ));
        }
        let leaf = leaf_hash(inc.envelope_bytes);
        let root = root_from_inclusion(inc.leaf_index, cp.leaf_count, &leaf, &inc.merkle_path)
            .ok_or_else(|| {
                failed(
                    "scenario_inclusions",
                    "invalid Merkle inclusion path length or leaf index",
                )
            })?;
        if root != cp.root {
            return Err(failed(
                "scenario_inclusions",
                "scenario control inclusion proof does not match signed checkpoint root",
            ));
        }
        if inc.role == CONTROL_ROLE_PLAN {
            verified_plan_records.insert(inc.record_vid, inc.commit_seq);
        }
    }

    // Verify documents: ascending oids, authentic book-scoped oid derivation,
    // verified RedactedView / commitment-only proofs, and exact privilege-manifest binding.
    if documents.windows(2).any(|w| w[0].oid >= w[1].oid) {
        return Err(failed(
            "scenario_documents",
            "scenario package documents are not strictly ascending",
        ));
    }
    let mut doc_map: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    let mut observed_pins: Vec<WithheldFieldPin> = Vec::new();
    for doc in &documents {
        if document_oid(&book_id, &doc.doc_commit) != doc.oid {
            return Err(failed(
                "scenario_documents",
                "document oid does not match book-scoped commitment derivation",
            ));
        }
        let pin = match &doc.disclosure {
            ParsedDisclosure::RedactedView {
                contract_id,
                view_bytes,
            } => {
                if policy.withhold_all_document_bytes {
                    return Err(failed(
                        "redaction_policy",
                        "commitment-only disclosure policy forbids disclosed document chunks",
                    ));
                }
                let (view_commit, withheld_chunks, total_chunks) = verify_redacted_view_bytes(
                    view_bytes,
                    &doc.oid,
                    *contract_id,
                    doc.kind,
                    &doc.doc_commit,
                    policy.default_withhold_chunk_zero,
                )?;
                WithheldFieldPin {
                    field_kind: "document_chunks".into(),
                    target: hex_of(&doc.oid),
                    basis: format!("policy:{}:contract:{contract_id}", policy.name),
                    commitment: view_commit,
                    withheld_chunks,
                    total_chunks,
                }
            }
            ParsedDisclosure::WithheldCommitmentOnly {
                size,
                chunk_root,
                total_chunks,
            } => {
                let want_chunks = (*size).div_ceil(DOC_CHUNK_BYTES as u64).max(1);
                if *total_chunks != want_chunks
                    || *total_chunks > MAX_CHUNKS as u64
                    || commit_of(doc.kind, *size, chunk_root) != doc.doc_commit
                {
                    return Err(failed(
                        "scenario_documents",
                        "commitment-only document stub fails doc_commit recomputation",
                    ));
                }
                WithheldFieldPin {
                    field_kind: "document_full".into(),
                    target: hex_of(&doc.oid),
                    basis: format!("withheld_in_full:{}", policy.name),
                    commitment: doc.doc_commit,
                    withheld_chunks: (0..*total_chunks).collect(),
                    total_chunks: *total_chunks,
                }
            }
        };
        doc_map.insert(doc.oid, doc.doc_commit);
        observed_pins.push(pin);
    }

    // Verify every assumption and cited document is present with exact commitment,
    // and no extraneous documents exist in the closure.
    let mut required_docs: BTreeMap<[u8; 32], [u8; 32]> = BTreeMap::new();
    for (oid, commit) in &expected.assumptions {
        required_docs.insert(*oid, *commit);
    }

    let dimensioned = expected.method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
    let mut seen_identities = BTreeSet::new();
    let mut desc_commitments = Vec::with_capacity(plans.len());
    let mut planner_commitments = Vec::with_capacity(plans.len());

    for plan in &plans {
        let Some(&verified_seq) = verified_plan_records.get(&plan.plan_record) else {
            return Err(failed(
                "scenario_inclusions",
                "scenario Plan lacks a verified checkpoint inclusion proof",
            ));
        };
        if verified_seq != plan.recorded_at {
            return Err(failed(
                "scenario_inclusions",
                "scenario Plan recorded_at disagrees with its authenticated inclusion envelope",
            ));
        }
        if plan.legs.len() < 2 || !seen_identities.insert(plan.entry_identity) {
            return Err(failed(
                "scenario_plans",
                "redacted scenario Plan has fewer than 2 legs or duplicate entry identity",
            ));
        }
        if let Some(start_from) = expected.from
            && plan.effective_date < start_from
        {
            return Err(failed(
                "scenario_plans",
                "scenario Plan effective date precedes scenario --from date",
            ));
        }
        let mut totals: BTreeMap<u32, (i128, i128)> = BTreeMap::new();
        for leg in &plan.legs {
            if leg.side > 1
                || leg.mantissa <= 0
                || (!dimensioned && !leg.dimensions.is_empty())
                || leg.dimensions.windows(2).any(|w| w[0].0 >= w[1].0)
            {
                return Err(failed(
                    "scenario_plans",
                    "noncanonical redacted Plan leg or dimension constraint violation",
                ));
            }
            let cell = totals.entry(leg.unit).or_insert((0, 0));
            if leg.side == 0 {
                cell.0 = cell.0.checked_add(leg.mantissa).ok_or_else(arithmetic)?;
            } else {
                cell.1 = cell.1.checked_add(leg.mantissa).ok_or_else(arithmetic)?;
            }
        }
        if totals.values().any(|(d, c)| d != c) {
            return Err(failed(
                "scenario_plans",
                "redacted scenario Plan is unbalanced",
            ));
        }
        for cite in &plan.evidence_citations {
            if let Some(prev) = required_docs.insert(cite.document_oid, cite.doc_commit)
                && prev != cite.doc_commit
            {
                return Err(failed(
                    "scenario_documents",
                    "conflicting doc_commit for cited document",
                ));
            }
        }
        desc_commitments.push(plan.description_commitment);
        planner_commitments.push(plan.planner_commitment);
    }

    if doc_map != required_docs {
        return Err(failed(
            "scenario_documents",
            "package document closure differs from the exact assumption and citation set",
        ));
    }

    // Reconstruct the full canonical withheld-field pin set and verify exact equality
    // with the privilege manifest and independently supplied recipient request.
    observed_pins.push(WithheldFieldPin {
        field_kind: "trunk_prefix".into(),
        target: "book".into(),
        basis: format!("policy:{}", policy.name),
        commitment: signed_checkpoint.oid,
        withheld_chunks: Vec::new(),
        total_chunks: 0,
    });
    observed_pins.push(WithheldFieldPin {
        field_kind: "entry_descriptions".into(),
        target: "scenario:plans".into(),
        basis: format!("policy:{}", policy.name),
        commitment: aggregate_withheld_commitment("entry_descriptions", &desc_commitments),
        withheld_chunks: Vec::new(),
        total_chunks: 0,
    });
    observed_pins.push(WithheldFieldPin {
        field_kind: "planner_metadata".into(),
        target: "scenario:plans".into(),
        basis: format!("policy:{}", policy.name),
        commitment: aggregate_withheld_commitment("planner_metadata", &planner_commitments),
        withheld_chunks: Vec::new(),
        total_chunks: 0,
    });
    observed_pins.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    if observed_pins != manifest.withheld_fields {
        return Err(failed(
            "privilege_manifest",
            "independently derived withheld commitments disagree with the privilege manifest",
        ));
    }

    // Independently recompute the canonical fa:scenario-diff:v1 schedule bytes
    // from affected baseline rows + redacted Plan legs and verify exact equality.
    if baseline_rows
        .windows(2)
        .any(|w| (&w[0].code, w[0].unit, w[0].account) >= (&w[1].code, w[1].unit, w[1].account))
    {
        return Err(failed(
            "scenario_baseline",
            "baseline rows are not distinct and strictly ascending",
        ));
    }
    let cutoff = if expected.activity {
        None
    } else {
        period_windows
            .iter()
            .map(|(_, _, end)| end.checked_sub(1).ok_or_else(arithmetic))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .max()
    };
    let mut account_meta: BTreeMap<u128, (String, String)> = BTreeMap::new();
    let mut before: BTreeMap<(u128, u32), [i128; 4]> = BTreeMap::new();
    for b in &baseline_rows {
        account_meta.insert(b.account, (b.code.clone(), b.name.clone()));
        before.insert(
            (b.account, b.unit),
            [
                b.trunk_debits,
                b.trunk_credits,
                b.trunk_debits_pending,
                b.trunk_credits_pending,
            ],
        );
    }
    let mut after = before.clone();
    for plan in &plans {
        let selected = cutoff.map_or_else(
            || expected.periods.binary_search(&plan.period).is_ok(),
            |through| plan.effective_date <= through,
        );
        for leg in &plan.legs {
            if let Some((code, name)) = account_meta.get(&leg.account) {
                if code != &leg.code || name != &leg.name {
                    return Err(failed(
                        "scenario_accounts",
                        "conflicting account metadata across baseline and Plan legs",
                    ));
                }
            } else {
                account_meta.insert(leg.account, (leg.code.clone(), leg.name.clone()));
            }
            if selected {
                let cell = after.entry((leg.account, leg.unit)).or_insert([0; 4]);
                let col = usize::from(leg.side != 0);
                cell[col] = cell[col].checked_add(leg.mantissa).ok_or_else(arithmetic)?;
            }
        }
    }
    let mut rows = Vec::new();
    for ((account, unit), values) in after {
        let original = before.get(&(account, unit)).copied().unwrap_or([0; 4]);
        if values == original {
            continue;
        }
        let (code, name) = account_meta[&account].clone();
        let delta = values[0]
            .checked_sub(values[1])
            .and_then(|net| {
                original[0]
                    .checked_sub(original[1])
                    .and_then(|old| net.checked_sub(old))
            })
            .ok_or_else(arithmetic)?;
        rows.push(ScenarioPackageRow {
            account,
            code,
            name,
            unit,
            trunk_debits: original[0],
            trunk_credits: original[1],
            scenario_debits: values[0],
            scenario_credits: values[1],
            delta,
            trunk_debits_pending: original[2],
            trunk_credits_pending: original[3],
            scenario_debits_pending: values[2],
            scenario_credits_pending: values[3],
            pending_delta: 0,
        });
    }
    rows.sort_by(|a, b| (&a.code, a.unit, a.account).cmp(&(&b.code, b.unit, b.account)));

    let mut out = Writer::default();
    out.bytes(b"fa:scenario-diff:v1")
        .bytes(expected.scenario_name.as_bytes())
        .u128(expected.scenario_vid)
        .fixed(&expected.scenario_body_digest)
        .fixed(&expected.intents_digest)
        .u64(expected.intents_count)
        .u64(expected.fork_at)
        .u8(u8::from(expected.from.is_some()));
    if let Some(day) = expected.from {
        out.i32(day);
    }
    out.count(expected.assumptions.len());
    for (oid, _) in &expected.assumptions {
        out.fixed(oid);
    }
    out.count(expected.periods.len());
    for p in &expected.periods {
        out.bytes(p.as_bytes());
    }
    out.u8(u8::from(expected.activity))
        .fixed(&seq_map_digest)
        .u64(scenario_head)
        .count(rows.len());
    for row in &rows {
        out.u128(row.account)
            .bytes(row.code.as_bytes())
            .bytes(row.name.as_bytes())
            .u32(row.unit)
            .i128(row.trunk_debits)
            .i128(row.trunk_credits)
            .i128(row.scenario_debits)
            .i128(row.scenario_credits)
            .i128(row.delta)
            .i128(row.trunk_debits_pending)
            .i128(row.trunk_credits_pending)
            .i128(row.scenario_debits_pending)
            .i128(row.scenario_credits_pending)
            .i128(row.pending_delta);
    }
    let recomputed = out.buf;
    if recomputed != report_bytes {
        return Err(failed(
            "scenario_recomputation",
            "recomputed conditional schedule bytes differ from the delivered schedule output",
        ));
    }
    let report_digest = hash_parts(SCENARIO_DIFF_REPORT_DIGEST_DOMAIN, &[&recomputed]);
    if report_digest != expected.expected_report_digest {
        return Err(failed(
            "scenario_recomputation",
            "recomputed schedule digest differs from the recipient's expected_report_digest",
        ));
    }

    let method_static = if dimensioned {
        NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
    } else {
        NATIVE_ORIGINAL_ADDITIVE_METHOD
    };

    Ok(VerifiedScenarioPackage {
        scope,
        method: method_static,
        claim: CLAIM_CONDITIONAL_ARITHMETIC,
        policy_name: policy.name,
        policy_version: policy.version,
        policy_digest: expected_policy_digest,
        recipient_id,
        request_digest,
        package_digest,
        report_digest,
        scenario_certificate_digest,
        trunk_certificate_digest,
        privilege_manifest_digest,
        checkpoint: signed_checkpoint,
        receipt: verified_receipt,
        checked_inclusions: inclusions.len(),
        checked_plans: plans.len(),
        checked_documents: documents.len(),
        withheld_count: manifest.withheld_fields.len(),
        rows,
        output: recomputed,
        period_rule: "not_judged",
        trunk_baseline_attestation: "producer_committed_subset_not_full_prefix_refold",
        historical_admission: "not_judged",
        native_marker_membership: "not_judged",
        economic_truth: "not_judged",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn citation_bytes(rows: &[(u8, u8)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(rows.len());
        for &(document, role) in rows {
            w.fixed(&[document; 32]).fixed(&[42; 32]).u8(role);
        }
        w.buf
    }

    #[test]
    fn scenario_plan_citations_preserve_distinct_roles_per_document() {
        let bytes = citation_bytes(&[(1, 1), (1, 2), (2, 1)]);
        let mut reader = Reader::new(&bytes);
        let citations = read_plan_citations(&mut reader).expect("canonical citations");
        reader
            .finish("citations")
            .expect("all citation bytes consumed");
        assert_eq!(citations.len(), 3);
        assert_eq!(citations[0].document_oid, [1; 32]);
        assert_eq!(citations[1].doc_commit, [42; 32]);
        assert_eq!((citations[0].role, citations[1].role), (1, 2));
        assert_eq!(citations[2].document_oid, [2; 32]);
    }

    #[test]
    fn scenario_plan_citations_reject_repeats_and_reversed_roles_or_documents() {
        for rows in [
            [(1, 1), (1, 1)],
            [(1, 2), (1, 1)],
            [(2, 1), (1, 2)],
            [(1, 1), (2, 0)],
        ] {
            let bytes = citation_bytes(&rows);
            assert!(
                matches!(
                    read_plan_citations(&mut Reader::new(&bytes)),
                    Err(ReportError {
                        predicate: "scenario_documents",
                        ..
                    })
                ),
                "accepted noncanonical citations {rows:?} or returned the wrong predicate"
            );
        }
    }
}
