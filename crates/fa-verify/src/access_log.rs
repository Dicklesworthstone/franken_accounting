//! Offline extraction of recorded pre-disclosure access attempts (plan §9.7).
//!
//! The recipient supplies the sequence interval, optional principal ID, and
//! trusted signing keys. The signed checkpoint authenticates both the full
//! prefix and the canonical state's access-coverage boundary. Every prefix
//! payload is independently checked before filtering, including records that
//! will not appear in the result. Only native complete-prefix v2 is admitted.
//! A portable access-log proof carries those same three components in one
//! bounded transport. Its verifier additionally requires the recipient's book
//! and branch, with an optional exact signed-checkpoint identity pin.
//!
//! This proves a complete extract of recorded attempts in `(after, through]`,
//! not successful delivery, human identity, object-level access, current
//! authorization, or economic truth. It neither creates a retained report
//! artifact nor establishes coverage before the state's declared boundary.

use std::fmt;

use crate::blake3::hash_parts;
use crate::checkpoint::{SignedCheckpoint, verify_checkpoint};
use crate::codec::Reader;
use crate::envelope::{ACCESS_EVENT_DIGEST_DOMAIN, KIND_ACCESS_EVENT, MAX_RECORD_BYTES, access};
use crate::principal_keys::{framed, same_digest};
use crate::proof::production::derivation::{
    MAX_PREFIX_PROOF_BYTES, PREFIX_FORMAT_V2, verify_prefix_with_records,
};
use crate::state::verify_state;

pub const SCOPE_ACCESS_LOG: &str = "access_log_complete";
/// Wire: bytes(format), bytes(state), bytes(signed checkpoint), bytes(prefix v2).
pub const ACCESS_LOG_PROOF_FORMAT: &[u8] = b"fa:access-log-proof:v1";
/// Wire: bytes(format), bytes(portable v1 proof), bytes(retained certificate).
pub const PACKAGED_ACCESS_LOG_FORMAT: &[u8] = b"fa:access-log-package:v1";
/// Includes every component and its framing, not just the largest field.
pub const MAX_ACCESS_PROOF_BYTES: usize = MAX_PREFIX_PROOF_BYTES;
pub const MAX_ACCESS_STATE_BYTES: usize = 4096;
pub const MAX_ACCESS_CHECKPOINT_BYTES: usize = 128 * 1024;
pub const MAX_ACCESS_TRUSTED_KEYS: usize = 64;
const CERTIFICATE_FORMAT: &[u8] = b"fa:access-log-certificate:v1";
const CERTIFICATE_DIGEST_DOMAIN: &[u8] = b"fa:access-log-certificate-digest:v1";
const OUTPUT_FORMAT: &[u8] = b"fa:access-log:v1";
const MAX_NATIVE_CERTIFICATE_BYTES: usize = 1024 * 1024;

/// Recipient-owned selection by journal recording sequence, not observed time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessLogRequest {
    /// Exclusive lower bound, at or after authenticated access coverage.
    pub after_seq: u64,
    /// Inclusive upper bound, at or before the signed checkpoint.
    pub through_seq: u64,
    /// The recorded principal ID. Display names are not identity selectors.
    pub principal: Option<u128>,
}

/// Independently selected source identity. Trusted keys may sign several
/// books or branches; accepting a signature does not select the recipient's
/// source. The optional pin names the exact signed checkpoint's OID, including
/// its signatures, rather than the canonical state or an unsigned statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessLogExpectation {
    pub book_id: [u8; 16],
    pub branch_id: [u8; 16],
    pub checkpoint_oid: Option<[u8; 32]>,
}

/// A fully authenticated access-attempt payload at its journal position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAccessEvent {
    pub recorded_at: u64,
    pub within_commit_ordinal: u32,
    pub record_digest: [u8; 32],
    pub principal: u128,
    pub principal_name: String,
    pub capability_commitment: [u8; 32],
    pub ops: Vec<String>,
    pub command: String,
    pub request_digest: [u8; 32],
    pub observed_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAccessLog {
    pub scope: &'static str,
    pub checkpoint: SignedCheckpoint,
    pub access_after_seq: u64,
    pub request: AccessLogRequest,
    /// Every prefix record was checked, including excluded records.
    pub checked_records: usize,
    /// Complete selected attempts, ordered by sequence and within-commit ordinal.
    pub events: Vec<VerifiedAccessEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessLogError {
    pub predicate: &'static str,
    pub detail: String,
}

impl fmt::Display for AccessLogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.detail)
    }
}

impl std::error::Error for AccessLogError {}

fn error(predicate: &'static str, detail: impl ToString) -> AccessLogError {
    AccessLogError {
        predicate,
        detail: detail.to_string(),
    }
}

/// Authenticate the existing canonical state, signed checkpoint, and native
/// v2 full prefix, then answer exactly the recipient's bounded selection.
/// No input supplies its own trust anchor or changes the recipient's scope.
/// This compatibility API reports the signed source identity. Use
/// [`verify_access_log_expected`] to require a particular book and branch.
pub fn verify_access_log(
    prefix: &[u8],
    state: &[u8],
    signed_checkpoint: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
) -> Result<VerifiedAccessLog, AccessLogError> {
    verify_components(
        prefix,
        state,
        signed_checkpoint,
        trusted_keys,
        request,
        None,
    )
}

/// The three-component API with a recipient-owned book, branch and optional
/// exact signed-checkpoint pin. Source expectations are checked after the
/// signatures and before decoding any state or prefix payload.
pub fn verify_access_log_expected(
    prefix: &[u8],
    state: &[u8],
    signed_checkpoint: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
    expected: &AccessLogExpectation,
) -> Result<VerifiedAccessLog, AccessLogError> {
    verify_components(
        prefix,
        state,
        signed_checkpoint,
        trusted_keys,
        request,
        Some(expected),
    )
}

/// Verify one portable proof without a source book or separately supplied
/// components. The transport supplies neither a trust key nor a selection.
/// Aggregate and per-component bounds are checked before any component is
/// allocated or decoded; the decoder borrows the original input throughout.
pub fn verify_access_log_proof(
    proof: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
    expected: &AccessLogExpectation,
) -> Result<VerifiedAccessLog, AccessLogError> {
    if proof.len() > MAX_ACCESS_PROOF_BYTES {
        return Err(error(
            "access.bounds",
            "complete access-log proof exceeds 64 MiB including framing",
        ));
    }
    let mut r = Reader::new(proof);
    let format = r
        .bytes(64, "access.proof.format")
        .map_err(|e| error("access.proof", e))?;
    if format != ACCESS_LOG_PROOF_FORMAT {
        return Err(error("access.proof", "unsupported access-log proof format"));
    }
    let state = r
        .bytes(MAX_ACCESS_STATE_BYTES, "access.proof.state")
        .map_err(|e| error("access.proof", e))?;
    let checkpoint = r
        .bytes(MAX_ACCESS_CHECKPOINT_BYTES, "access.proof.checkpoint")
        .map_err(|e| error("access.proof", e))?;
    let prefix = r
        .bytes(MAX_PREFIX_PROOF_BYTES, "access.proof.prefix")
        .map_err(|e| error("access.proof", e))?;
    r.finish("complete access-log proof")
        .map_err(|e| error("access.proof", e))?;
    verify_access_log_expected(prefix, state, checkpoint, trusted_keys, request, expected)
}

/// Verify a pinned retained report's exact output against a signed portable
/// proof. Book, branch, interval, reader and certificate digest are supplied
/// by the recipient. The two native receipts are framed within the retained
/// certificate. The signed journal independently authenticates its output.
pub fn verify_access_log_certificate_output(
    proof: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
    expected: &AccessLogExpectation,
    certificate: &[u8],
    expected_certificate_digest: &[u8; 32],
) -> Result<VerifiedAccessLog, AccessLogError> {
    let output = pinned_certificate_output(certificate, expected_certificate_digest)?;
    let log = verify_access_log_proof(proof, trusted_keys, request, expected)?;
    check_certificate_output(output, &log)?;
    Ok(log)
}

/// Verify both parts of a packaged access-log export under an independent
/// checkpoint trust policy and the recipient's retained certificate digest.
pub fn verify_packaged_access_log(
    package: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
    expected: &AccessLogExpectation,
    expected_certificate_digest: &[u8; 32],
) -> Result<VerifiedAccessLog, AccessLogError> {
    if package.len() > MAX_ACCESS_PROOF_BYTES {
        return Err(error("access.bounds", "access-log package exceeds 64 MiB"));
    }
    let malformed = |e: crate::codec::DecodeError| error("access.package", e);
    let mut reader = Reader::new(package);
    if reader.bytes(64, "package format").map_err(malformed)? != PACKAGED_ACCESS_LOG_FORMAT {
        return Err(error(
            "access.package",
            "unsupported access-log package format",
        ));
    }
    let proof = reader
        .bytes(MAX_ACCESS_PROOF_BYTES, "package portable proof")
        .map_err(malformed)?;
    let certificate = reader
        .bytes(MAX_ACCESS_PROOF_BYTES, "package retained certificate")
        .map_err(malformed)?;
    reader.finish("access-log package").map_err(malformed)?;
    verify_access_log_certificate_output(
        proof,
        trusted_keys,
        request,
        expected,
        certificate,
        expected_certificate_digest,
    )
}

fn digest_of_body(domain: &[u8], body: &[u8]) -> [u8; 32] {
    // Both retained certificate bodies and access rows are bounded below 2^32.
    hash_parts(domain, &[&(body.len() as u32).to_le_bytes(), body])
}

fn pinned_certificate_output<'a>(
    certificate: &'a [u8],
    expected: &[u8; 32],
) -> Result<&'a [u8], AccessLogError> {
    if certificate.len() > MAX_ACCESS_PROOF_BYTES {
        return Err(error("access.certificate", "certificate exceeds 64 MiB"));
    }
    let (body, digest) = certificate
        .split_last_chunk::<32>()
        .ok_or_else(|| error("access.certificate", "certificate digest is missing"))?;
    if !same_digest(digest, expected) {
        return Err(error(
            "access.certificate_pin",
            "certificate differs from the recipient's digest pin",
        ));
    }
    if !same_digest(&digest_of_body(CERTIFICATE_DIGEST_DOMAIN, body), expected) {
        return Err(error(
            "access.certificate",
            "certificate digest does not match its body",
        ));
    }
    let malformed = |e: crate::codec::DecodeError| error("access.certificate", e);
    let mut r = Reader::new(body);
    if r.bytes(64, "certificate format").map_err(malformed)? != CERTIFICATE_FORMAT {
        return Err(error(
            "access.certificate",
            "expected a retained access-log certificate",
        ));
    }
    let source = r
        .bytes(MAX_ACCESS_PROOF_BYTES, "source report certificate")
        .map_err(malformed)?;
    let native = r
        .bytes(MAX_NATIVE_CERTIFICATE_BYTES, "native access receipt")
        .map_err(malformed)?;
    if source.is_empty() || native.is_empty() {
        return Err(error(
            "access.certificate",
            "retained native receipts are missing",
        ));
    }
    r.fixed::<32>("capability commitment").map_err(malformed)?;
    let output = r
        .bytes(MAX_ACCESS_PROOF_BYTES, "access report output")
        .map_err(malformed)?;
    r.finish("retained access-log certificate")
        .map_err(malformed)?;
    Ok(output)
}

fn vertex_id(domain: &[u8], parts: &[&[u8]]) -> u128 {
    let digest = framed(domain, parts);
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    u128::from_le_bytes(id)
}

fn check_certificate_output(output: &[u8], log: &VerifiedAccessLog) -> Result<(), AccessLogError> {
    let malformed = |e: crate::codec::DecodeError| error("access.certificate", e);
    let mut r = Reader::new(output);
    if r.bytes(64, "report format").map_err(malformed)? != OUTPUT_FORMAT {
        return Err(error("access.certificate", "expected v1 access-log output"));
    }
    let book: [u8; 16] = r.fixed("report book").map_err(malformed)?;
    let known_at = r.u64("report known-at").map_err(malformed)?;
    let since = r.u64("report since").map_err(malformed)?;
    let through = if r.present("report through present").map_err(malformed)? {
        r.u64("report through").map_err(malformed)?
    } else {
        known_at
    };
    let reader = if r.present("report reader present").map_err(malformed)? {
        let name = r.bytes(256, "report reader name").map_err(malformed)?;
        if name.is_empty() || std::str::from_utf8(name).is_err() {
            return Err(error("access.certificate", "invalid report reader name"));
        }
        Some(vertex_id(b"fa:vid:principal:v1", &[name]))
    } else {
        None
    };
    if book != log.checkpoint.checkpoint.book_id
        || log.checkpoint.checkpoint.branch_id != [0; 16]
        || since != log.request.after_seq
        || known_at != log.request.through_seq
        || through != known_at
        || reader != log.request.principal
    {
        return Err(error(
            "access.certificate_selection",
            "report book, branch, interval or reader differs from the verified selection",
        ));
    }
    let different_rows = || {
        error(
            "access.certificate_rows",
            "retained output differs from the independently selected journal records",
        )
    };
    let count = r
        .count(output.len() / 60, 60, "report events")
        .map_err(malformed)?;
    if count != log.events.len() {
        return Err(different_rows());
    }
    // Retained reports order rows by recorded sequence and vertex identity.
    let mut expected_rows: Vec<_> = log
        .events
        .iter()
        .map(|event| {
            let vid = vertex_id(b"fa:vid:access-event:v1", &[&book, &event.record_digest]);
            (event.recorded_at, vid, event.record_digest)
        })
        .collect();
    expected_rows.sort_unstable();
    if expected_rows
        .windows(2)
        .any(|pair| (pair[0].0, pair[0].1) == (pair[1].0, pair[1].1))
    {
        return Err(different_rows());
    }
    for (expected_at, expected_vid, expected_digest) in expected_rows {
        let vid = r.u128("report event vertex").map_err(malformed)?;
        let digest = r.fixed("report event digest").map_err(malformed)?;
        let at = r.u64("report event sequence").map_err(malformed)?;
        let payload = r
            .bytes(MAX_RECORD_BYTES, "report event payload")
            .map_err(malformed)?;
        if (at, vid) != (expected_at, expected_vid)
            || !same_digest(&digest, &expected_digest)
            || !same_digest(
                &digest_of_body(ACCESS_EVENT_DIGEST_DOMAIN, payload),
                &digest,
            )
        {
            return Err(different_rows());
        }
    }
    r.finish("access-log report output").map_err(malformed)?;
    Ok(())
}

fn verify_components(
    prefix: &[u8],
    state: &[u8],
    signed_checkpoint: &[u8],
    trusted_keys: &[[u8; 32]],
    request: &AccessLogRequest,
    expected: Option<&AccessLogExpectation>,
) -> Result<VerifiedAccessLog, AccessLogError> {
    if request.after_seq > request.through_seq {
        return Err(error("access.selection", "after_seq exceeds through_seq"));
    }
    for (bytes, max, label) in [
        (prefix, MAX_PREFIX_PROOF_BYTES, "prefix"),
        (state, MAX_ACCESS_STATE_BYTES, "state"),
        (signed_checkpoint, MAX_ACCESS_CHECKPOINT_BYTES, "checkpoint"),
    ] {
        if bytes.len() > max {
            return Err(error(
                "access.bounds",
                format!("{label} exceeds {max} bytes"),
            ));
        }
    }
    if trusted_keys.is_empty() || trusted_keys.len() > MAX_ACCESS_TRUSTED_KEYS {
        return Err(error(
            "access.trust",
            "supply 1..=64 recipient-trusted signing keys",
        ));
    }
    let tag = Reader::new(prefix)
        .bytes(64, "proof.format")
        .map_err(|e| error("access.prefix", e))?;
    if tag != PREFIX_FORMAT_V2 {
        return Err(error(
            "access.prefix",
            "access logs require native complete-prefix v2 with every payload",
        ));
    }
    let checkpoint = verify_checkpoint(signed_checkpoint, trusted_keys)
        .map_err(|e| error("access.checkpoint", e))?;
    if let Some(expected) = expected {
        if checkpoint.checkpoint.book_id != expected.book_id
            || checkpoint.checkpoint.branch_id != expected.branch_id
        {
            return Err(error(
                "access.identity",
                "signed book and branch differ from the recipient's selected source",
            ));
        }
        if expected
            .checkpoint_oid
            .is_some_and(|oid| oid != checkpoint.oid)
        {
            return Err(error(
                "access.checkpoint_pin",
                "signed checkpoint differs from the recipient's exact checkpoint pin",
            ));
        }
    }
    extract(prefix, state, checkpoint, request)
}

// Private: the public entry point always verifies signatures over raw bytes.
fn extract(
    prefix: &[u8],
    state_bytes: &[u8],
    checkpoint: SignedCheckpoint,
    request: &AccessLogRequest,
) -> Result<VerifiedAccessLog, AccessLogError> {
    let state = verify_state(state_bytes).map_err(|e| error("access.state", e))?;
    if state.oid != checkpoint.state_oid || state.checkpoint != checkpoint.checkpoint {
        return Err(error(
            "access.state_binding",
            "state identity and checkpoint coordinates must match the signed checkpoint",
        ));
    }
    let access_after_seq = state.access_after_seq.ok_or_else(|| {
        error(
            "access.coverage",
            "state does not authenticate access-event coverage",
        )
    })?;
    if request.after_seq < access_after_seq {
        return Err(error(
            "access.coverage",
            "requested history starts before authenticated access coverage",
        ));
    }
    if request.after_seq > request.through_seq
        || request.through_seq > checkpoint.checkpoint.through_seq
    {
        return Err(error(
            "access.selection",
            "request must satisfy after_seq <= through_seq <= signed through_seq",
        ));
    }
    let verified = verify_prefix_with_records(prefix, &checkpoint.checkpoint)
        .map_err(|e| error("access.prefix", e))?;
    // Re-read the same immutable, fully verified bytes without retaining a
    // second copy of every payload. Bounds match the verified prefix exactly.
    let mut r = Reader::new(prefix);
    r.bytes(64, "proof.format")
        .map_err(|e| error("access.prefix", e))?;
    r.fixed::<80>("proof.checkpoint")
        .map_err(|e| error("access.prefix", e))?;
    let count = r
        .count(verified.envelopes.len(), 4, "prefix.envelopes")
        .map_err(|e| error("access.prefix", e))?;
    for _ in 0..count {
        r.bytes(MAX_RECORD_BYTES, "prefix.envelope")
            .map_err(|e| error("access.prefix", e))?;
    }
    r.count(verified.envelopes.len(), 16, "prefix.records")
        .map_err(|e| error("access.prefix", e))?;
    let mut events = Vec::new();
    for envelope in &verified.envelopes {
        r.u64("prefix.record.leaf_index")
            .map_err(|e| error("access.prefix", e))?;
        r.u32("prefix.record.proposal_len")
            .map_err(|e| error("access.prefix", e))?;
        let payload = r
            .bytes(MAX_RECORD_BYTES, "prefix.record.payload")
            .map_err(|e| error("access.prefix", e))?;
        if envelope.kind != KIND_ACCESS_EVENT {
            continue;
        }
        if envelope.commit_seq <= access_after_seq {
            return Err(error(
                "access.coverage",
                "access leaf precedes the state's exclusive coverage boundary",
            ));
        }
        let fields =
            access::fields(payload, envelope.commit_seq).map_err(|e| error("access.payload", e))?;
        if envelope.commit_seq <= request.after_seq
            || envelope.commit_seq > request.through_seq
            || request
                .principal
                .is_some_and(|principal| principal != fields.principal)
        {
            continue;
        }
        events.push(VerifiedAccessEvent {
            recorded_at: envelope.commit_seq,
            within_commit_ordinal: envelope.within_commit_ordinal,
            record_digest: envelope.record_digest,
            principal: fields.principal,
            principal_name: fields.principal_name.to_string(),
            capability_commitment: fields.capability_commitment,
            ops: fields.ops.into_iter().map(str::to_string).collect(),
            command: fields.command.to_string(),
            request_digest: fields.request_digest,
            observed_at: fields.observed_at,
        });
    }
    r.finish("complete access prefix")
        .map_err(|e| error("access.prefix", e))?;
    Ok(VerifiedAccessLog {
        scope: SCOPE_ACCESS_LOG,
        checkpoint,
        access_after_seq,
        request: *request,
        checked_records: verified.envelopes.len(),
        events,
    })
}
