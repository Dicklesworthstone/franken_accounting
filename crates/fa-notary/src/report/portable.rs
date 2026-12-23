//! Cryptographic authentication of portable `fa:report-bundle:v1` packages for
//! in-process consumers (such as adjustment-layer reconciliation over an
//! authenticated portable parent, plan §12.2 / §13.3, bead fa-259c.1).
//!
//! This module authenticates the bundle container, Ed25519 checkpoint and
//! optional production receipt signatures against caller-supplied trust anchors
//! (never keys taken from the bundle), the complete Merkle prefix proof, every
//! leaf's canonical record-to-envelope derivation, and every carried migration
//! run body and source manifest. Accounting interpretation, chart/period
//! reconstruction, unit registry verification and report recomputation stay in
//! `fa`.

use std::collections::BTreeMap;

use fa_journal::migration::{RunBody, SourceManifest, kind as migration_kind};
use fa_journal::refusal::{Refusal, exit};
use fa_model::{ControlKind, ControlPayload, EntryClass, EntryOrigin, Reader};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::bundle::ProductionReceipt;
use crate::checkpoint::{TransparencyCheckpoint, signer_key_id};
use crate::journal::{Leaf, LeafEnvelope, PREFIX_FORMAT, Record};
use crate::report::{MAX_REPORT_BUNDLE_BYTES, REPORT_BUNDLE_FORMAT};
use crate::sign::ed25519::{check_public_key, verify as ed25519_verify};
use crate::sign::scheme::ED25519;
use crate::tree::{Digest, Tree, leaf_hash};
use crate::{Statement, code};

const MAX_CHECKPOINT_BYTES: usize = 1024 * 1024;
const MAX_RECORDS: usize = 1 << 20;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const MAX_REGISTRY_BYTES: usize = 1024 * 1024;
const MAX_REGISTRIES: usize = 8;
const CITE: &str = "plan §12.2, §13.2–13.3, FA-INV-13/14 (authenticated portable report bundle)";

/// An independently supplied parent checkpoint anchor: either the 80-byte raw
/// [`Statement`] emitted by `fa proof checkpoint` or a full signed
/// [`TransparencyCheckpoint`] emitted by `fa proof signed-checkpoint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedCheckpoint {
    Statement(Statement),
    Signed(Box<TransparencyCheckpoint>),
}

impl ExpectedCheckpoint {
    /// Decode an independently supplied checkpoint anchor.
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_CHECKPOINT_BYTES {
            return Err(verification_refusal(
                "expected checkpoint exceeds 1 MiB limit",
                "supply a canonical TransparencyCheckpoint (`fa proof signed-checkpoint`) or 80-byte Statement (`fa proof checkpoint`)",
            ));
        }
        if bytes.len() == 80 {
            Statement::decode(bytes)
                .map(Self::Statement)
                .map_err(|error| {
                    verification_refusal(
                        format!("malformed expected checkpoint statement: {error}"),
                        "supply the exact bytes from `fa proof checkpoint` or `fa proof signed-checkpoint`",
                    )
                })
        } else {
            TransparencyCheckpoint::decode(bytes)
                .map(|cp| Self::Signed(Box::new(cp)))
                .map_err(|error| {
                    verification_refusal(
                        format!("malformed expected signed checkpoint: {error}"),
                        "supply the exact bytes from `fa proof signed-checkpoint` or the 80-byte `fa proof checkpoint`",
                    )
                })
        }
    }
}

/// One leaf in the authenticated prefix with its decoded canonical record.
#[derive(Clone, Debug)]
pub struct AuthenticatedLeaf {
    pub index: usize,
    pub envelope: LeafEnvelope,
    pub proposal_len: usize,
    pub record: Record,
}

/// A cryptographically authenticated `fa:report-bundle:v1` container (`major`
/// 1 or 2) whose checkpoint signature(s), optional receipt, Merkle prefix root,
/// every leaf's record-to-envelope derivation, and carried migration witnesses
/// have all been verified against caller-supplied trust anchors.
#[derive(Clone, Debug)]
pub struct AuthenticatedPortableReport {
    pub major: u16,
    pub minor: u16,
    pub bundle_digest: Digest,
    pub certificate_bytes: Vec<u8>,
    pub checkpoint: TransparencyCheckpoint,
    pub checkpoint_digest: Digest,
    pub receipt: Option<ProductionReceipt>,
    pub leaves: Vec<AuthenticatedLeaf>,
    pub migration_bodies: BTreeMap<usize, RunBody>,
    pub source_manifests: BTreeMap<usize, SourceManifest>,
    pub registries: Vec<(String, Vec<u8>)>,
}

fn verification_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::CHECKPOINT_INVALID,
        exit::VERIFICATION,
        message,
        CITE,
        fix,
    )
}

fn bundle_digest(bundle: &[u8]) -> Digest {
    let mut hasher = Hasher::new();
    hasher.update(REPORT_BUNDLE_FORMAT);
    hasher.update(bundle);
    hasher.finalize().0
}

fn admit_trusted_keys(trusted_keys: &[[u8; 32]]) -> Result<BTreeMap<[u8; 32], [u8; 32]>, Refusal> {
    if trusted_keys.is_empty() {
        return Err(verification_refusal(
            "at least one independently trusted parent public key is required",
            "supply the parent book's checkpoint public key out of band (--parent-key <64-hex>)",
        ));
    }
    let mut by_id = BTreeMap::new();
    for key in trusted_keys {
        check_public_key(key).map_err(|reason| {
            verification_refusal(
                format!("trusted parent public key cannot be admitted: {reason}"),
                "supply a validly generated 32-byte Ed25519 checkpoint public key from the parent book",
            )
        })?;
        by_id.insert(signer_key_id(key), *key);
    }
    Ok(by_id)
}

fn verify_checkpoint_signatures(
    checkpoint: &TransparencyCheckpoint,
    trusted_by_id: &BTreeMap<[u8; 32], [u8; 32]>,
    what: &str,
) -> Result<Digest, Refusal> {
    let body_digest = checkpoint.body.digest().map_err(|error| {
        verification_refusal(
            format!("{what} body cannot be encoded: {error}"),
            "export a fresh signed checkpoint from the parent book",
        )
    })?;
    let message = checkpoint.body.signed_message().map_err(|error| {
        verification_refusal(
            format!("{what} signed message cannot be encoded: {error}"),
            "export a fresh signed checkpoint from the parent book",
        )
    })?;
    let mut verified = 0usize;
    for item in &checkpoint.signatures {
        let Some(public_key) = trusted_by_id.get(&item.signer_key_id) else {
            continue;
        };
        if item.scheme != ED25519 {
            return Err(verification_refusal(
                format!(
                    "{what} signature by a trusted key uses unregistered scheme {}",
                    item.scheme
                ),
                "use Ed25519 (scheme 1) checkpoints produced by FrankenAccounting",
            ));
        }
        let Ok(sig_bytes) = <[u8; 64]>::try_from(item.bytes.as_slice()) else {
            return Err(verification_refusal(
                format!(
                    "{what} signature by a trusted key is {} bytes, expected 64",
                    item.bytes.len()
                ),
                "supply an unmodified signed checkpoint produced by the parent book",
            ));
        };
        ed25519_verify(public_key, &message, &sig_bytes).map_err(|reason| {
            verification_refusal(
                format!("{what} signature by a trusted key does not verify: {reason}"),
                "verify that the bundle and checkpoint were signed by the parent book's trusted key without modification",
            )
        })?;
        verified += 1;
    }
    if verified == 0 {
        return Err(verification_refusal(
            format!("{what} carries no signature by any independently trusted parent key"),
            "supply the parent book's checkpoint public key (--parent-key <64-hex>); self-signed or untrusted bundles are refused",
        ));
    }
    Ok(body_digest)
}

fn verify_receipt(
    raw: &[u8],
    expected_bundle_digest: &Digest,
    trusted_by_id: &BTreeMap<[u8; 32], [u8; 32]>,
) -> Result<ProductionReceipt, Refusal> {
    if raw.len() > MAX_CHECKPOINT_BYTES {
        return Err(verification_refusal(
            "production receipt exceeds 1 MiB limit",
            "supply the unmodified detached receipt emitted by `fa bundle produce`",
        ));
    }
    let receipt = ProductionReceipt::decode(raw).map_err(|error| {
        verification_refusal(
            format!("malformed production receipt: {error}"),
            "supply the exact detached receipt emitted by `fa bundle produce`",
        )
    })?;
    if receipt.body.bundle_digest != *expected_bundle_digest {
        return Err(verification_refusal(
            "production receipt does not bind this report bundle's digest",
            "supply the detached receipt produced together with this exact parent report bundle",
        ));
    }
    if receipt.scheme != ED25519 {
        return Err(verification_refusal(
            format!(
                "production receipt uses unregistered signature scheme {}",
                receipt.scheme
            ),
            "use an Ed25519 production receipt produced by FrankenAccounting",
        ));
    }
    let Some(public_key) = trusted_by_id.get(&receipt.signer_key_id) else {
        return Err(verification_refusal(
            "production receipt was not signed by any independently trusted parent key",
            "supply the parent book's checkpoint public key (--parent-key <64-hex>); receipts signed by untrusted keys are refused",
        ));
    };
    let Ok(sig_bytes) = <[u8; 64]>::try_from(receipt.signature.as_slice()) else {
        return Err(verification_refusal(
            format!(
                "production receipt signature is {} bytes, expected 64",
                receipt.signature.len()
            ),
            "supply the unmodified detached receipt emitted by `fa bundle produce`",
        ));
    };
    let message = receipt.body.signed_message().map_err(|error| {
        verification_refusal(
            format!("production receipt signed message cannot be encoded: {error}"),
            "supply a canonical production receipt emitted by `fa bundle produce`",
        )
    })?;
    ed25519_verify(public_key, &message, &sig_bytes).map_err(|reason| {
        verification_refusal(
            format!("production receipt signature does not verify: {reason}"),
            "supply an unmodified detached receipt signed by the parent book's trusted key",
        )
    })?;
    Ok(receipt)
}

/// Authenticate a portable `fa:report-bundle:v1` (`major` 1 or 2, `minor` 0 or 1)
/// against independently trusted Ed25519 public keys, an optional expected
/// checkpoint anchor, and an optional detached [`ProductionReceipt`].
pub fn authenticate_report_bundle(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&ExpectedCheckpoint>,
    receipt: Option<&[u8]>,
) -> Result<AuthenticatedPortableReport, Refusal> {
    let trusted_by_id = admit_trusted_keys(trusted_keys)?;
    if bundle.len() > MAX_REPORT_BUNDLE_BYTES {
        return Err(verification_refusal(
            "portable parent report bundle exceeds 64 MiB limit",
            "produce a bounded native trial-balance report bundle from the parent book",
        ));
    }

    let mut r = Reader::new(bundle);
    let decode_err = |error: fa_model::DecodeError| {
        verification_refusal(
            format!("malformed portable report bundle: {error}"),
            "produce a native trial-balance report bundle with `fa bundle produce --certificate <cert>` in the parent book",
        )
    };
    if r.bytes(64, "report_bundle.format").map_err(decode_err)? != REPORT_BUNDLE_FORMAT {
        return Err(verification_refusal(
            "unsupported portable report bundle domain",
            "supply a `fa:report-bundle:v1` report bundle produced by `fa bundle produce --certificate <cert>`",
        ));
    }
    let major = r.u16("report_bundle.major").map_err(decode_err)?;
    let minor = r.u16("report_bundle.minor").map_err(decode_err)?;
    if !matches!(major, 1 | 2) || minor > 1 {
        return Err(verification_refusal(
            format!(
                "unsupported portable parent report bundle version {major}.{minor}; expected native version 1.x or 2.x"
            ),
            "produce a native cumulative stock trial-balance report bundle from the parent book",
        ));
    }
    let certificate_bytes = r
        .bytes(MAX_REPORT_BUNDLE_BYTES, "report_bundle.certificate")
        .map_err(decode_err)?
        .to_vec();
    let checkpoint_bytes = r
        .bytes(MAX_CHECKPOINT_BYTES, "report_bundle.checkpoint")
        .map_err(decode_err)?;
    let prefix_bytes = r
        .bytes(MAX_REPORT_BUNDLE_BYTES, "report_bundle.prefix")
        .map_err(decode_err)?;
    let raw_records = r
        .list(MAX_RECORDS, "report_bundle.records", |r| {
            let proposal_len = r.u32("record.proposal_len")? as usize;
            let payload = r.bytes(MAX_RECORD_BYTES, "record.payload")?.to_vec();
            Ok((proposal_len, payload))
        })
        .map_err(decode_err)?;
    let raw_migrations = r
        .list(raw_records.len(), "report_bundle.migrations", |r| {
            let open_index = r.u64("migration.open_index")?;
            let body = r.bytes(MAX_RECORD_BYTES, "migration.body")?.to_vec();
            Ok((open_index, body))
        })
        .map_err(decode_err)?;
    let raw_manifests = if minor == 1 {
        let manifests = r
            .list(raw_records.len(), "report_bundle.source_manifests", |r| {
                let bind_index = r.u64("migration_source.bind_index")?;
                let manifest = r
                    .bytes(MAX_RECORD_BYTES, "migration_source.manifest")?
                    .to_vec();
                Ok((bind_index, manifest))
            })
            .map_err(decode_err)?;
        if manifests.is_empty() {
            return Err(verification_refusal(
                "report bundle minor 1 requires at least one migration source manifest",
                "supply a canonical report bundle produced by `fa bundle produce --certificate <cert>`",
            ));
        }
        manifests
    } else {
        Vec::new()
    };
    let registries = if major == 2 {
        r.list(MAX_REGISTRIES, "report_bundle.registries", |r| {
            let name = r.str(64, "registry.name")?.to_string();
            let canonical = r.bytes(MAX_REGISTRY_BYTES, "registry.canonical")?.to_vec();
            Ok((name, canonical))
        })
        .map_err(decode_err)?
    } else {
        Vec::new()
    };
    r.finish().map_err(decode_err)?;

    let digest = bundle_digest(bundle);
    let checkpoint = TransparencyCheckpoint::decode(checkpoint_bytes).map_err(|error| {
        verification_refusal(
            format!("malformed bundle checkpoint: {error}"),
            "supply an unmodified report bundle produced by the parent book",
        )
    })?;
    let checkpoint_digest =
        verify_checkpoint_signatures(&checkpoint, &trusted_by_id, "bundle checkpoint")?;

    if let Some(expected) = expected_checkpoint {
        match expected {
            ExpectedCheckpoint::Statement(statement) => {
                if checkpoint.body.statement != *statement {
                    return Err(verification_refusal(
                        "bundle checkpoint statement does not match the independently expected parent checkpoint",
                        "supply the report bundle produced against the expected parent checkpoint",
                    ));
                }
            }
            ExpectedCheckpoint::Signed(expected_signed) => {
                verify_checkpoint_signatures(
                    expected_signed,
                    &trusted_by_id,
                    "expected checkpoint",
                )?;
                if checkpoint.body != expected_signed.body {
                    return Err(verification_refusal(
                        "bundle checkpoint does not match the independently expected signed parent checkpoint",
                        "supply the report bundle produced against the expected parent checkpoint",
                    ));
                }
            }
        }
    }

    let verified_receipt = receipt
        .map(|raw| verify_receipt(raw, &digest, &trusted_by_id))
        .transpose()?;

    // Authenticate the complete Merkle prefix proof against checkpoint.body.statement.
    let statement = checkpoint.body.statement;
    let mut pr = Reader::new(prefix_bytes);
    let prefix_err = |error: fa_model::DecodeError| {
        verification_refusal(
            format!("malformed accumulator prefix proof: {error}"),
            "supply an unmodified report bundle produced by the parent book",
        )
    };
    if pr.bytes(64, "prefix.format").map_err(prefix_err)? != PREFIX_FORMAT {
        return Err(verification_refusal(
            "bundle prefix proof does not carry `fa:acc-prefix-proof:v1`",
            "supply a complete-prefix report bundle produced by `fa bundle produce --certificate <cert>`",
        ));
    }
    let embedded_statement = Statement::read(&mut pr).map_err(prefix_err)?;
    if embedded_statement != statement {
        return Err(verification_refusal(
            "prefix proof statement disagrees with the signed checkpoint statement",
            "supply an unmodified report bundle whose prefix matches its signed checkpoint",
        ));
    }
    let raw_envelopes = pr
        .list(MAX_RECORDS, "prefix.envelopes", |r| {
            Ok(r.bytes(MAX_RECORD_BYTES, "prefix.envelope")?.to_vec())
        })
        .map_err(prefix_err)?;
    pr.finish().map_err(prefix_err)?;

    if raw_envelopes.len() as u64 != statement.leaf_count
        || raw_envelopes.len() != raw_records.len()
    {
        return Err(verification_refusal(
            format!(
                "bundle prefix leaf count ({}) or record count ({}) disagrees with signed checkpoint leaf_count ({})",
                raw_envelopes.len(),
                raw_records.len(),
                statement.leaf_count
            ),
            "every leaf of the signed checkpoint prefix must carry its envelope and canonical payload",
        ));
    }

    let mut tree = Tree::new();
    let mut previous_position = None;
    let mut leaves = Vec::with_capacity(raw_envelopes.len());
    for (index, (envelope_bytes, (proposal_len, payload))) in
        raw_envelopes.into_iter().zip(raw_records).enumerate()
    {
        let hash = leaf_hash(&envelope_bytes);
        tree.push(hash);
        let envelope = LeafEnvelope::decode(&envelope_bytes).map_err(|error| {
            verification_refusal(
                format!("malformed prefix leaf envelope {index}: {error}"),
                "supply an unmodified report bundle produced by the parent book",
            )
        })?;
        let position = (envelope.commit_seq, envelope.within_commit_ordinal);
        if envelope.book_id != statement.book_id
            || envelope.branch_id != statement.branch_id
            || envelope.commit_seq > statement.through_seq
            || previous_position.is_some_and(|before| before >= position)
        {
            return Err(verification_refusal(
                format!("prefix leaf {index} violates checkpoint coordinate or commit ordering"),
                "supply a canonical prefix proof produced from the parent book's accumulator",
            ));
        }
        previous_position = Some(position);
        let leaf = Leaf {
            vid: VId(0),
            envelope: envelope.clone(),
            envelope_bytes,
            hash,
            payload,
            proposal_len,
        };
        let record = leaf
            .authenticated_record()
            .map_err(|error| {
                verification_refusal(
                    format!("prefix leaf {index} failed canonical record decoding: {error}"),
                    "supply an unmodified report bundle whose payloads match their envelopes",
                )
            })?
            .ok_or_else(|| {
                verification_refusal(
                    format!(
                        "prefix leaf {index} disagrees with its canonical record-to-envelope derivation"
                    ),
                    "supply an unmodified report bundle whose payloads reproduce every signed leaf envelope",
                )
            })?;
        leaves.push(AuthenticatedLeaf {
            index,
            envelope,
            proposal_len,
            record,
        });
    }
    if tree.root() != statement.root {
        return Err(verification_refusal(
            "prefix envelopes do not reproduce the signed checkpoint's Merkle root",
            "supply an unmodified report bundle whose prefix matches its signed checkpoint",
        ));
    }

    let mut migration_bodies = BTreeMap::new();
    let mut previous_open: Option<u64> = None;
    for (open_index, body_bytes) in raw_migrations {
        if previous_open.is_some_and(|prev| prev >= open_index) {
            return Err(verification_refusal(
                "migration body indices must be strictly ascending",
                "supply a canonical report bundle produced by `fa bundle produce --certificate <cert>`",
            ));
        }
        previous_open = Some(open_index);
        let idx = usize::try_from(open_index).map_err(|_| {
            verification_refusal(
                "migration open leaf index exceeds platform bounds",
                "supply a canonical report bundle",
            )
        })?;
        let leaf = leaves.get(idx).ok_or_else(|| {
            verification_refusal(
                format!("migration open leaf index {open_index} is outside the prefix"),
                "supply a canonical report bundle",
            )
        })?;
        let Record::Entry(entry) = &leaf.record else {
            return Err(verification_refusal(
                format!("migration open leaf {open_index} is not an Entry"),
                "supply a canonical report bundle",
            ));
        };
        let Some(ControlPayload::MigrationControl {
            run_ref,
            kind: migration_kind::OPEN,
            tie_out_digest,
        }) = &entry.proposal.control
        else {
            return Err(verification_refusal(
                format!("migration open leaf {open_index} is not a MigrationControl::Open"),
                "supply a canonical report bundle",
            ));
        };
        if entry.proposal.class != EntryClass::MIGRATION_CONTROL || !entry.proposal.legs.is_empty()
        {
            return Err(verification_refusal(
                format!("migration open leaf {open_index} does not have MigrationControl class"),
                "supply a canonical report bundle",
            ));
        }
        if !matches!(
            entry.proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::MIGRATION_RUN,
                spec_body_digest,
            } if spec_body_digest == *tie_out_digest
        ) {
            return Err(verification_refusal(
                format!(
                    "migration open leaf {open_index} does not carry a matching MIGRATION_RUN control origin"
                ),
                "supply a canonical report bundle",
            ));
        }
        let body = RunBody::decode(&body_bytes).map_err(|error| {
            verification_refusal(
                format!("malformed migration run body at leaf {open_index}: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        let canonical = body.canonical_bytes().map_err(|error| {
            verification_refusal(
                format!("migration run body at leaf {open_index} cannot re-encode: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        let body_digest = body.digest().map_err(|error| {
            verification_refusal(
                format!("migration run body digest at leaf {open_index} failed: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        if canonical != body_bytes
            || body.book_id != statement.book_id
            || body.vid() != *run_ref
            || body_digest != *tie_out_digest
            || leaf.envelope.effective_day != Some(body.opening_date.0)
        {
            return Err(verification_refusal(
                format!(
                    "migration run body at leaf {open_index} does not match its authenticated Open control"
                ),
                "supply an unmodified report bundle whose migration bodies match their Open controls",
            ));
        }
        migration_bodies.insert(idx, body);
    }

    let mut source_manifests = BTreeMap::new();
    let mut previous_bind: Option<u64> = None;
    for (bind_index, manifest_bytes) in raw_manifests {
        if previous_bind.is_some_and(|prev| prev >= bind_index) {
            return Err(verification_refusal(
                "migration source manifest indices must be strictly ascending",
                "supply a canonical report bundle",
            ));
        }
        previous_bind = Some(bind_index);
        let idx = usize::try_from(bind_index).map_err(|_| {
            verification_refusal(
                "migration bind leaf index exceeds platform bounds",
                "supply a canonical report bundle",
            )
        })?;
        let leaf = leaves.get(idx).ok_or_else(|| {
            verification_refusal(
                format!("migration bind leaf index {bind_index} is outside the prefix"),
                "supply a canonical report bundle",
            )
        })?;
        let Record::Entry(entry) = &leaf.record else {
            return Err(verification_refusal(
                format!("migration bind leaf {bind_index} is not an Entry"),
                "supply a canonical report bundle",
            ));
        };
        let Some(ControlPayload::MigrationControl {
            run_ref,
            kind: migration_kind::BIND_SOURCE,
            tie_out_digest,
        }) = &entry.proposal.control
        else {
            return Err(verification_refusal(
                format!("migration bind leaf {bind_index} is not a MigrationControl::BindSource"),
                "supply a canonical report bundle",
            ));
        };
        if entry.proposal.class != EntryClass::MIGRATION_CONTROL || !entry.proposal.legs.is_empty()
        {
            return Err(verification_refusal(
                format!("migration bind leaf {bind_index} does not have MigrationControl class"),
                "supply a canonical report bundle",
            ));
        }
        let manifest = SourceManifest::decode(&manifest_bytes).map_err(|error| {
            verification_refusal(
                format!("malformed migration source manifest at leaf {bind_index}: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        let canonical = manifest.canonical_bytes().map_err(|error| {
            verification_refusal(
                format!("migration source manifest at leaf {bind_index} cannot re-encode: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        let manifest_digest = manifest.digest().map_err(|error| {
            verification_refusal(
                format!("migration source manifest digest at leaf {bind_index} failed: {error}"),
                "supply an unmodified report bundle",
            )
        })?;
        if !matches!(
            entry.proposal.origin,
            EntryOrigin::Control {
                control_kind: ControlKind::MIGRATION_RUN,
                spec_body_digest,
            } if spec_body_digest == manifest.run_body_digest
        ) || canonical != manifest_bytes
            || manifest.book_id != statement.book_id
            || manifest.run_ref != *run_ref
            || manifest_digest != *tie_out_digest
        {
            return Err(verification_refusal(
                format!(
                    "migration source manifest at leaf {bind_index} does not match its authenticated BindSource control"
                ),
                "supply an unmodified report bundle whose source manifests match their BindSource controls",
            ));
        }
        source_manifests.insert(idx, manifest);
    }

    Ok(AuthenticatedPortableReport {
        major,
        minor,
        bundle_digest: digest,
        certificate_bytes,
        checkpoint,
        checkpoint_digest,
        receipt: verified_receipt,
        leaves,
        migration_bodies,
        source_manifests,
        registries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::ReceiptBody;
    use crate::checkpoint::{CheckpointBody, checkpoint_oid, checkpoint_vid};
    use crate::journal::Journal;
    use crate::report::assemble;
    use crate::sign::SigningKey;
    use crate::state::StoredCheckpoint;
    use fa_model::{
        ControlKind, EntryOrigin, EntryPayload, Erasable, Id128, Oid, SealKey, Writer,
        domain_digest,
    };
    use fa_time::DateDay;
    use fgdb_types::CommitSeq;

    fn sample_journal_and_bundle(
        signer: &SigningKey,
    ) -> (Vec<u8>, Vec<u8>, StoredCheckpoint, [u8; 32]) {
        let book = Id128([0x41; 16]);
        let schema_body = b"fa:test-schema".to_vec();
        let entry = EntryPayload {
            schema_minor: fa_model::entry::EXTENSIONS_MINOR,
            book_id: book,
            branch_id: Id128::TRUNK,
            class: EntryClass::SCHEMA_CONTROL,
            effective_date: DateDay(0),
            document_date: None,
            description: Erasable::seal(
                &"test schema".to_string(),
                None,
                &SealKey([0x42; 32]),
                [1; 32],
                [2; 24],
            ),
            effective_period: None,
            legs: Vec::new(),
            control: Some(ControlPayload::SchemaChange {
                kind: 1,
                canonical_bytes: schema_body.clone(),
            }),
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: b"schema-1".to_vec(),
            origin: EntryOrigin::Control {
                control_kind: ControlKind::CHART_INSTALL,
                spec_body_digest: domain_digest(b"fa:test-spec", &[&schema_body]),
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
        .seal(Vec::new(), None)
        .expect("entry");
        let journal =
            Journal::from_records(book, CommitSeq(2), vec![(VId(1), entry, CommitSeq(2))])
                .expect("journal");
        let body = CheckpointBody {
            statement: journal.statement(),
            state_oid: Oid([0x11; 32]),
            scope_index_root: [0x22; 32],
            substrate_chain_commitment: [0x33; 32],
            witness_policy_oid: None,
            time_evidence_oid: None,
            totals_index_root: None,
        };
        let checkpoint = TransparencyCheckpoint::sign(body, &[signer]).expect("sign checkpoint");
        let cp_bytes = checkpoint.canonical_bytes().expect("cp bytes");
        let stored = StoredCheckpoint {
            oid: checkpoint_oid(&cp_bytes),
            vid: checkpoint_vid(&checkpoint.body.state_oid),
            checkpoint,
            bytes: cp_bytes,
        };
        let mut cert_w = Writer::new();
        cert_w
            .fixed(b"fa:report-certificate:v1")
            .str("fa-fold-over-prefix")
            .str("embedded-owner")
            .str("fa:trial-balance:v1")
            .fixed(&book.0)
            .fixed(&Id128::TRUNK.0)
            .u64(2)
            .u8(1)
            .i32(0);
        let cert_bytes = cert_w.finish().expect("cert");
        let bodies = BTreeMap::new();
        let bundle = assemble(&journal, &stored, &cert_bytes, CommitSeq(2), &bodies)
            .expect("assemble io")
            .expect("assemble ok");
        let receipt = ProductionReceipt::sign(
            ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: VId(7),
                produced_at_seq: CommitSeq(2),
                capability_commitment: [0x55; 32],
                time_evidence_oid: None,
            },
            signer,
        )
        .expect("sign receipt")
        .canonical_bytes()
        .expect("receipt bytes");
        (bundle.bytes, receipt, stored, signer.public_key())
    }

    #[test]
    fn authenticates_valid_portable_bundle_and_refuses_untrusted_or_tampered_packages() {
        let trusted = SigningKey::from_seed(&[0x21; 32]);
        let attacker = SigningKey::from_seed(&[0x99; 32]);
        let (bundle, receipt, stored, pubkey) = sample_journal_and_bundle(&trusted);

        // Valid with independent public key, receipt, and both checkpoint anchor encodings.
        let stmt_expected = {
            let mut w = Writer::new();
            stored.checkpoint.body.statement.encode(&mut w);
            ExpectedCheckpoint::decode(&w.finish().unwrap()).unwrap()
        };
        let signed_expected = ExpectedCheckpoint::decode(&stored.bytes).unwrap();
        let ok =
            authenticate_report_bundle(&bundle, &[pubkey], Some(&stmt_expected), Some(&receipt))
                .expect("valid bundle + statement anchor + receipt");
        assert_eq!(ok.major, 1);
        assert_eq!(ok.minor, 0);
        assert_eq!(ok.leaves.len(), 1);
        assert!(ok.receipt.is_some());

        authenticate_report_bundle(&bundle, &[pubkey], Some(&signed_expected), Some(&receipt))
            .expect("valid bundle + signed checkpoint anchor + receipt");

        // Self-signed bundle (attacker signs both checkpoint & receipt, trusted key is `pubkey`) MUST fail.
        let (self_signed_bundle, self_signed_receipt, _, _) = sample_journal_and_bundle(&attacker);
        let err = authenticate_report_bundle(
            &self_signed_bundle,
            &[pubkey],
            None,
            Some(&self_signed_receipt),
        )
        .unwrap_err();
        assert!(
            err.message
                .contains("no signature by any independently trusted"),
            "{err:?}"
        );

        // Empty trust anchor list MUST fail.
        assert!(authenticate_report_bundle(&bundle, &[], None, Some(&receipt)).is_err());

        // Small-order identity public key (32 zero bytes -> invalid/small-order Ed25519 key) MUST fail.
        assert!(authenticate_report_bundle(&bundle, &[[0u8; 32]], None, Some(&receipt)).is_err());

        // Tampered receipt signature MUST fail.
        let mut bad_receipt = receipt.clone();
        let last = bad_receipt.len() - 1;
        bad_receipt[last] ^= 0xff;
        assert!(authenticate_report_bundle(&bundle, &[pubkey], None, Some(&bad_receipt)).is_err());

        // Mismatched expected checkpoint statement MUST fail.
        let mut wrong_stmt = stored.checkpoint.body.statement;
        wrong_stmt.through_seq = CommitSeq(999);
        assert!(
            authenticate_report_bundle(
                &bundle,
                &[pubkey],
                Some(&ExpectedCheckpoint::Statement(wrong_stmt)),
                Some(&receipt),
            )
            .is_err()
        );

        // Tampered bundle byte MUST fail (either decode, receipt digest, Merkle root, or signature).
        let mut tampered = bundle.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(authenticate_report_bundle(&tampered, &[pubkey], None, Some(&receipt)).is_err());
    }

    #[test]
    fn migration_open_control_authenticates_origin_digest_and_opening_date() {
        let signer = SigningKey::from_seed(&[0x31; 32]);
        let book = Id128([0x41; 16]);
        let body = RunBody {
            book_id: book,
            run_key: "run-1".into(),
            source_system: "legacy".into(),
            mode: fa_journal::migration::RunMode::OpeningOnly,
            trial_balance: Oid([0x77; 32]),
            opening_date: DateDay(20_000),
            lines: Vec::new(),
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let body_bytes = body.canonical_bytes().unwrap();
        let body_digest = body.digest().unwrap();
        let run_ref = body.vid();

        let make_bundle = |spec_digest: [u8; 32], effective_day: i32| -> Vec<u8> {
            let entry = EntryPayload {
                schema_minor: fa_model::entry::EXTENSIONS_MINOR,
                book_id: book,
                branch_id: Id128::TRUNK,
                class: EntryClass::MIGRATION_CONTROL,
                effective_date: DateDay(effective_day),
                document_date: None,
                description: Erasable::seal(
                    &"open run".to_string(),
                    None,
                    &SealKey([0x42; 32]),
                    [1; 32],
                    [2; 24],
                ),
                effective_period: None,
                legs: Vec::new(),
                control: Some(ControlPayload::MigrationControl {
                    run_ref,
                    kind: migration_kind::OPEN,
                    tie_out_digest: body_digest,
                }),
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: b"open-1".to_vec(),
                origin: EntryOrigin::Control {
                    control_kind: ControlKind::MIGRATION_RUN,
                    spec_body_digest: spec_digest,
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap();
            let journal =
                Journal::from_records(book, CommitSeq(2), vec![(VId(1), entry, CommitSeq(2))])
                    .unwrap();
            let cp = TransparencyCheckpoint::sign(
                CheckpointBody {
                    statement: journal.statement(),
                    state_oid: Oid([0x11; 32]),
                    scope_index_root: [0x22; 32],
                    substrate_chain_commitment: [0x33; 32],
                    witness_policy_oid: None,
                    time_evidence_oid: None,
                    totals_index_root: None,
                },
                &[&signer],
            )
            .unwrap();
            let cp_bytes = cp.canonical_bytes().unwrap();
            let prefix_bytes = journal.prefix_proof().unwrap();
            let leaf = &journal.leaves[0];
            let mut w = Writer::new();
            w.bytes(REPORT_BUNDLE_FORMAT)
                .u16(1)
                .u16(0)
                .bytes(b"synthetic-cert")
                .bytes(&cp_bytes)
                .bytes(&prefix_bytes)
                .list(&[leaf], |w, l| {
                    w.u32(u32::try_from(l.proposal_len).unwrap())
                        .bytes(&l.payload);
                })
                .list(&[(0u64, body_bytes.as_slice())], |w, (idx, bytes)| {
                    w.u64(*idx).bytes(bytes);
                });
            w.finish().unwrap()
        };

        // Positive control: matching spec_body_digest and opening_date succeeds.
        let valid = make_bundle(body_digest, 20_000);
        let auth = authenticate_report_bundle(&valid, &[signer.public_key()], None, None)
            .expect("matching Open control authenticates");
        assert_eq!(auth.migration_bodies.get(&0), Some(&body));

        // Mismatched spec_body_digest in EntryOrigin::Control MUST fail.
        let mut wrong_digest = body_digest;
        wrong_digest[0] ^= 1;
        let bad_origin = make_bundle(wrong_digest, 20_000);
        assert!(
            authenticate_report_bundle(&bad_origin, &[signer.public_key()], None, None).is_err()
        );

        // Mismatched opening_date vs effective_day MUST fail.
        let bad_date = make_bundle(body_digest, 20_001);
        assert!(authenticate_report_bundle(&bad_date, &[signer.public_key()], None, None).is_err());

        // `assemble` must enforce the same Open control origin, book_id, and
        // opening_date invariants rather than emitting an unauthenticable bundle.
        let mut cert_w = Writer::new();
        cert_w
            .fixed(b"fa:report-certificate:v1")
            .str("fa-fold-over-prefix")
            .str("embedded-owner")
            .str("fa:trial-balance:v1")
            .fixed(&book.0)
            .fixed(&Id128::TRUNK.0)
            .u64(2)
            .u8(1)
            .i32(0);
        let cert_bytes = cert_w.finish().unwrap();
        let try_assemble = |spec_digest: [u8; 32], effective_day: i32, run_body: &RunBody| {
            let entry = EntryPayload {
                schema_minor: fa_model::entry::EXTENSIONS_MINOR,
                book_id: book,
                branch_id: Id128::TRUNK,
                class: EntryClass::MIGRATION_CONTROL,
                effective_date: DateDay(effective_day),
                document_date: None,
                description: Erasable::seal(
                    &"open run".to_string(),
                    None,
                    &SealKey([0x42; 32]),
                    [1; 32],
                    [2; 24],
                ),
                effective_period: None,
                legs: Vec::new(),
                control: Some(ControlPayload::MigrationControl {
                    run_ref: run_body.vid(),
                    kind: migration_kind::OPEN,
                    tie_out_digest: run_body.digest().unwrap(),
                }),
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: b"open-1".to_vec(),
                origin: EntryOrigin::Control {
                    control_kind: ControlKind::MIGRATION_RUN,
                    spec_body_digest: spec_digest,
                },
                principal_ref: VId(7),
                session_ref: None,
                evidence: Vec::new(),
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                tags: Vec::new(),
                extensions: Vec::new(),
            }
            .seal(Vec::new(), None)
            .unwrap();
            let journal =
                Journal::from_records(book, CommitSeq(2), vec![(VId(1), entry, CommitSeq(2))])
                    .unwrap();
            let cp = TransparencyCheckpoint::sign(
                CheckpointBody {
                    statement: journal.statement(),
                    state_oid: Oid([0x11; 32]),
                    scope_index_root: [0x22; 32],
                    substrate_chain_commitment: [0x33; 32],
                    witness_policy_oid: None,
                    time_evidence_oid: None,
                    totals_index_root: None,
                },
                &[&signer],
            )
            .unwrap();
            let cp_bytes = cp.canonical_bytes().unwrap();
            let stored = StoredCheckpoint {
                oid: checkpoint_oid(&cp_bytes),
                vid: checkpoint_vid(&cp.body.state_oid),
                checkpoint: cp,
                bytes: cp_bytes,
            };
            let mut bodies = BTreeMap::new();
            bodies.insert(run_body.vid(), run_body.clone());
            assemble(&journal, &stored, &cert_bytes, CommitSeq(2), &bodies).unwrap()
        };

        assert!(try_assemble(body_digest, 20_000, &body).is_ok());
        assert!(try_assemble(wrong_digest, 20_000, &body).is_err());
        assert!(try_assemble(body_digest, 20_001, &body).is_err());
        let mut wrong_book_body = body.clone();
        wrong_book_body.book_id = Id128([0x42; 16]);
        let wrong_book_digest = wrong_book_body.digest().unwrap();
        assert!(try_assemble(wrong_book_digest, 20_000, &wrong_book_body).is_err());
    }
}
