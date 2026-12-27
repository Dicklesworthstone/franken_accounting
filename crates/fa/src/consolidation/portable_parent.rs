//! Authenticated portable parent trial-balance verification for multi-book
//! adjustment layers (plan §12.2 / §13.3, FA-INV-13/14, bead fa-259c.1).
//!
//! Converts a signed portable `fa:report-bundle:v1` native cumulative stock
//! trial balance — checked against caller-supplied trust anchors independent of
//! the bundle — into the opaque [`ReplayedParentTrialBalance`] consumed by
//! [`crate::Book::reconcile_book_to_book_from_parent`].
//!
//! Nothing in this module touches the parent book's directory or trusts
//! unauthenticated fields from the bundle:
//! - The checkpoint signature(s) and optional production receipt are verified
//!   strictly under caller-supplied Ed25519 public keys (`trusted_keys`).
//! - Either a trusted [`fa_notary::ProductionReceipt`] or an independently
//!   supplied `expected_certificate` digest is required so the certificate's
//!   `registry_digest` (and therefore the parent's unit definitions) is
//!   authenticated alongside the checkpointed journal prefix.
//! - Every leaf in the signed checkpoint prefix is checked against its
//!   canonical record-to-envelope derivation and Merkle root.
//! - The parent's historical chart, fiscal periods, migration visibility, and
//!   pending resolutions are reconstructed from the authenticated entries at
//!   `<= certificate.known_at`, and the trial balance is independently refolded
//!   and matched byte-for-byte against `certificate.output`.
//! - Any adjustment-layer anchor (`SchemaChange` kind 26) in the parent prefix
//!   refuses, preserving the primary-parent guarantee.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::adjustment_layer::SCHEMA_CHANGE_ADJUSTMENT_LAYER;
use fa_journal::migration::{RunBody, RunMode, SourceManifest, kind as migration_kind};
use fa_journal::period_creation::PeriodCreation;
use fa_journal::refusal::{Refusal, exit};
use fa_model::{
    AccountType, ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin, Id128, Reader,
    Writer, account_vid, entry_vid, migration_entry_vid,
};
use fa_money::rounding::RoundingLaw;
use fa_money::{BalancePolicy, Side, Unit, UnitKind, UnitRegistry};
use fa_notary::journal::Record;
use fa_notary::report::portable::{
    AuthenticatedLeaf, ExpectedCheckpoint, authenticate_report_bundle,
};
use fa_notary::tree::{Tree, leaf_hash};
use fa_registers::{TbRow, TrialBalance};
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use super::{CONSOLIDATION_REFUSED, ReplayedParentTrialBalance, refusal_book_to_book};
use crate::{ReportCertificate, ReportSelection, TrialBalanceSelection};

const CITE: &str = "plan §12.2, §13.3, FA-INV-13/14 (authenticated portable parent trial balance)";
const MAX_ROWS: usize = 1 << 20;
const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
const REGISTRY_DOC_MAGIC: &[u8] = b"fa:registry-document:v1";
const MAX_REGISTRY_DOC_BYTES: usize = 1024 * 1024;

/// Inputs required to verify an authenticated portable parent stock report
/// without accessing the parent book directory.
#[derive(Clone, Copy, Debug)]
pub struct PortableParentBundle<'a> {
    /// Canonical `fa:report-bundle:v1` bytes emitted by `fa bundle produce`.
    pub bundle: &'a [u8],
    /// Independently trusted Ed25519 checkpoint public keys of the parent book.
    /// Never extracted from `bundle`.
    pub trusted_keys: &'a [[u8; 32]],
    /// Optional independently pinned parent checkpoint (`fa proof checkpoint`
    /// 80-byte statement or `fa proof signed-checkpoint` signed bytes).
    pub expected_checkpoint: Option<&'a [u8]>,
    /// Optional detached `ProductionReceipt` bytes signed by a key in
    /// `trusted_keys`. At least one of `receipt` or `expected_certificate` is
    /// required.
    pub receipt: Option<&'a [u8]>,
    /// Optional independently pinned 32-byte digest of the parent's
    /// `ReportCertificate`. At least one of `receipt` or `expected_certificate`
    /// is required.
    pub expected_certificate: Option<&'a [u8; 32]>,
}

fn verify_refusal(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        CONSOLIDATION_REFUSED,
        exit::VERIFICATION,
        message,
        CITE,
        fix,
    )
}

#[derive(Clone, Debug)]
struct ChartAccount {
    code: String,
    name: String,
    account_type: AccountType,
    is_leaf: bool,
}

#[derive(Default)]
struct ReconstructedSchema {
    accounts: BTreeMap<VId, ChartAccount>,
    calendar: Option<String>,
    periods: BTreeMap<String, (DateDay, DateDay)>,
}

impl ReconstructedSchema {
    fn apply(&mut self, kind: u16, bytes: &[u8], book_id: Id128) -> Result<(), Refusal> {
        let mut r = Reader::new(bytes);
        let bad = |error: fa_model::DecodeError| {
            verify_refusal(
                format!("malformed parent schema control kind {kind}: {error}"),
                "produce a valid native trial-balance report bundle from an uncorrupted primary parent book",
            )
        };
        match kind {
            1 => {
                let count = r.count(MAX_ROWS, "chart.accounts").map_err(bad)?;
                let mut codes = BTreeSet::new();
                for _ in 0..count {
                    let (account, _parent) = read_account_decl(&mut r, bytes.len())?;
                    if !codes.insert(account.code.clone()) {
                        return Err(verify_refusal(
                            "duplicate account code in parent chart installation",
                            "produce a bundle from a valid parent book",
                        ));
                    }
                    let vid = account_vid(book_id, &account.code);
                    if self.accounts.insert(vid, account).is_some() {
                        return Err(verify_refusal(
                            "parent account code declared more than once",
                            "produce a bundle from a valid parent book",
                        ));
                    }
                }
                if r.remaining() != 0 {
                    let limits = r.count(codes.len(), "chart.limits").map_err(bad)?;
                    let mut limited = BTreeSet::new();
                    for _ in 0..limits {
                        let code = r.str(64, "chart.limit_account").map_err(bad)?;
                        if !codes.contains(code) || !limited.insert(code.to_string()) {
                            return Err(verify_refusal(
                                "invalid parent chart balance limit account",
                                "produce a bundle from a valid parent book",
                            ));
                        }
                        let lower = r
                            .opt("limit.lower", |r| r.i128("limit.lower"))
                            .map_err(bad)?;
                        let upper = r
                            .opt("limit.upper", |r| r.i128("limit.upper"))
                            .map_err(bad)?;
                        if (lower.is_none() && upper.is_none())
                            || matches!((lower, upper), (Some(l), Some(u)) if l > u)
                        {
                            return Err(verify_refusal(
                                "invalid parent chart balance limit bounds",
                                "produce a bundle from a valid parent book",
                            ));
                        }
                    }
                    if r.remaining() != 0 {
                        let period_limits =
                            r.count(limited.len(), "chart.period_limits").map_err(bad)?;
                        let mut seen = BTreeSet::new();
                        for _ in 0..period_limits {
                            let code = r.str(64, "chart.period_limit_account").map_err(bad)?;
                            if !limited.contains(code) || !seen.insert(code.to_string()) {
                                return Err(verify_refusal(
                                    "invalid parent chart period limit account",
                                    "produce a bundle from a valid parent book",
                                ));
                            }
                        }
                    }
                }
                r.finish().map_err(bad)?;
            }
            2 => {
                let (account, _parent) = read_account_decl(&mut r, bytes.len())?;
                if r.bool("account.has_limit").map_err(bad)? {
                    let lower = r
                        .opt("limit.lower", |r| r.i128("limit.lower"))
                        .map_err(bad)?;
                    let upper = r
                        .opt("limit.upper", |r| r.i128("limit.upper"))
                        .map_err(bad)?;
                    let scope = r.u8("limit.scope").map_err(bad)?;
                    if (lower.is_none() && upper.is_none())
                        || matches!((lower, upper), (Some(l), Some(u)) if l > u)
                        || scope > 1
                    {
                        return Err(verify_refusal(
                            "invalid parent account balance limit",
                            "produce a bundle from a valid parent book",
                        ));
                    }
                }
                let opened = r.i32("account.opened").map_err(bad)?;
                let closed = r
                    .opt("account.closed", |r| r.i32("account.closed"))
                    .map_err(bad)?;
                if closed.is_some_and(|c| c <= opened) {
                    return Err(verify_refusal(
                        "empty parent account effectivity window",
                        "produce a bundle from a valid parent book",
                    ));
                }
                r.finish().map_err(bad)?;
                let vid = account_vid(book_id, &account.code);
                if self.accounts.insert(vid, account).is_some() {
                    return Err(verify_refusal(
                        "parent account code declared more than once",
                        "produce a bundle from a valid parent book",
                    ));
                }
            }
            3 | 4 => {
                let code = r.str(64, "account.code").map_err(bad)?;
                let _day = r.i32("account.lifecycle_date").map_err(bad)?;
                r.finish().map_err(bad)?;
                let vid = account_vid(book_id, code);
                let Some(account) = self.accounts.get_mut(&vid) else {
                    return Err(verify_refusal(
                        format!("parent account `{code}` lifecycle precedes its declaration"),
                        "produce a bundle from a valid parent book",
                    ));
                };
                if kind == 4 {
                    if !account.is_leaf {
                        return Err(verify_refusal(
                            format!("parent account `{code}` is already a summary account"),
                            "produce a bundle from a valid parent book",
                        ));
                    }
                    account.is_leaf = false;
                }
            }
            13 => {
                let creation = PeriodCreation::decode(bytes).map_err(|error| {
                    verify_refusal(
                        format!("malformed parent period creation control: {error}"),
                        "produce a bundle from a valid parent book",
                    )
                })?;
                if creation.calendar.is_empty()
                    || self
                        .calendar
                        .as_deref()
                        .is_some_and(|cal| cal != creation.calendar)
                {
                    return Err(verify_refusal(
                        "parent period controls name different or empty calendars",
                        "produce a bundle from a valid parent book",
                    ));
                }
                self.calendar = Some(creation.calendar);
                for (period, _state) in creation.periods {
                    if period.code.is_empty() || period.start >= period.end {
                        return Err(verify_refusal(
                            "invalid parent period bounds",
                            "produce a bundle from a valid parent book",
                        ));
                    }
                    if self
                        .periods
                        .insert(period.code, (period.start, period.end))
                        .is_some()
                    {
                        return Err(verify_refusal(
                            "duplicate parent period declaration",
                            "produce a bundle from a valid parent book",
                        ));
                    }
                }
            }
            SCHEMA_CHANGE_ADJUSTMENT_LAYER => {
                return Err(refusal_book_to_book(
                    "an adjustment-layer parent cannot supply complete stock through its own portable native trial-balance bundle: inherited parent balances would be omitted",
                    "export a portable native trial-balance bundle from a primary parent book",
                ));
            }
            // Other registered schema control kinds do not mutate immutable
            // account labels/types or fiscal period boundaries. Kind 24
            // (principal key registration) belongs solely to PolicyControl.
            // 33 is an account limit, 34 a rule run without an entry, 35 the
            // bank self-confirmation setting, 36 a corrected account side,
            // which this reader does not keep.
            5..=12 | 14..=23 | 25 | 28 | 33..=36 => {}
            other => {
                return Err(verify_refusal(
                    format!("unsupported parent schema control kind {other}"),
                    "use a verifier executable that supports this parent book's schema controls",
                ));
            }
        }
        Ok(())
    }
}

fn read_account_decl(
    r: &mut Reader<'_>,
    max_name: usize,
) -> Result<(ChartAccount, Option<String>), Refusal> {
    let bad = |error: fa_model::DecodeError| {
        verify_refusal(
            format!("malformed parent account declaration: {error}"),
            "produce a bundle from a valid parent book",
        )
    };
    let code = r.str(64, "account.code").map_err(bad)?.to_string();
    let name = r
        .str(max_name.min(MAX_RECORD_BYTES), "account.name")
        .map_err(bad)?
        .to_string();
    let account_type_tag = r.u8("account.type").map_err(bad)?;
    let normal = r.u8("account.normal_balance").map_err(bad)?;
    let is_leaf = r.bool("account.is_leaf").map_err(bad)?;
    let unit_policy = r.i64("account.unit_policy").map_err(bad)?;
    let parent = r
        .opt("account.parent", |r| {
            Ok(r.str(64, "account.parent_code")?.to_string())
        })
        .map_err(bad)?;
    let account_type = AccountType(account_type_tag);
    if account_type.name().is_none() {
        return Err(verify_refusal(
            format!("parent account `{code}` has unregistered account type {account_type_tag}"),
            "produce a bundle from a valid parent book",
        ));
    }
    if code.is_empty() || normal > 1 || unit_policy < -2 || unit_policy > i64::from(u32::MAX) {
        return Err(verify_refusal(
            format!("parent account `{code}` has invalid metadata"),
            "produce a bundle from a valid parent book",
        ));
    }
    Ok((
        ChartAccount {
            code,
            name,
            account_type,
            is_leaf,
        },
        parent,
    ))
}

struct MigrationBinding {
    index: usize,
    commit_seq: CommitSeq,
    manifest_digest: [u8; 32],
    evidence: Vec<fa_model::EvidenceRef>,
}

struct MigrationRunState {
    open_index: usize,
    open_seq: CommitSeq,
    open_day: DateDay,
    body_digest: [u8; 32],
    binding: Option<MigrationBinding>,
    terminal: Option<(usize, CommitSeq, u8, [u8; 32])>,
    chunks: Vec<(usize, CommitSeq, VId, [u8; 32], DateDay)>,
}

fn reconstruct_visible_migrations(
    book_id: Id128,
    known_at: CommitSeq,
    leaves: &[AuthenticatedLeaf],
    migration_bodies: &BTreeMap<usize, RunBody>,
    source_manifests: &BTreeMap<usize, SourceManifest>,
    cert: &ReportCertificate,
) -> Result<BTreeSet<usize>, Refusal> {
    let mut runs: BTreeMap<VId, MigrationRunState> = BTreeMap::new();

    for leaf in leaves {
        if !leaf.envelope.is_entry() || leaf.envelope.commit_seq > known_at {
            continue;
        }
        let Record::Entry(entry) = &leaf.record else {
            continue;
        };
        let p = &entry.proposal;
        if let EntryOrigin::Migration { run_ref, .. } = &p.origin {
            if p.class != EntryClass::MIGRATION || p.control.is_some() {
                return Err(verify_refusal(
                    format!(
                        "parent migration leaf {} has inconsistent class, origin, or control",
                        leaf.index
                    ),
                    "produce a bundle from a valid parent book",
                ));
            }
            let Some(run) = runs.get_mut(run_ref) else {
                return Err(verify_refusal(
                    format!("parent migration leaf {} names an unopened run", leaf.index),
                    "produce a bundle from a valid parent book",
                ));
            };
            if run.terminal.is_some() || leaf.index <= run.open_index {
                return Err(verify_refusal(
                    format!(
                        "parent migration leaf {} lies outside its run's staging window",
                        leaf.index
                    ),
                    "produce a bundle from a valid parent book",
                ));
            }
            let vid = migration_entry_vid(book_id, *run_ref, &p.idempotency_key);
            run.chunks.push((
                leaf.index,
                leaf.envelope.commit_seq,
                vid,
                entry.proposal_digest,
                p.effective_date,
            ));
            continue;
        }
        if p.class == EntryClass::MIGRATION {
            return Err(verify_refusal(
                format!(
                    "parent leaf {} has Migration class without Migration origin",
                    leaf.index
                ),
                "produce a bundle from a valid parent book",
            ));
        }
        if p.class != EntryClass::MIGRATION_CONTROL {
            continue;
        }
        let Some(ControlPayload::MigrationControl {
            run_ref,
            kind,
            tie_out_digest,
        }) = &p.control
        else {
            return Err(verify_refusal(
                format!(
                    "parent MigrationControl leaf {} lacks MigrationControl payload",
                    leaf.index
                ),
                "produce a bundle from a valid parent book",
            ));
        };
        let EntryOrigin::Control {
            control_kind: ControlKind::MIGRATION_RUN,
            spec_body_digest,
        } = &p.origin
        else {
            return Err(verify_refusal(
                format!(
                    "parent MigrationControl leaf {} has inconsistent control origin",
                    leaf.index
                ),
                "produce a bundle from a valid parent book",
            ));
        };
        if !p.legs.is_empty() {
            return Err(verify_refusal(
                format!(
                    "parent MigrationControl leaf {} carries monetary legs",
                    leaf.index
                ),
                "produce a bundle from a valid parent book",
            ));
        }
        match *kind {
            migration_kind::OPEN => {
                if runs.contains_key(run_ref) || spec_body_digest != tie_out_digest {
                    return Err(verify_refusal(
                        format!(
                            "duplicate or inconsistent migration Open at leaf {}",
                            leaf.index
                        ),
                        "produce a bundle from a valid parent book",
                    ));
                }
                runs.insert(
                    *run_ref,
                    MigrationRunState {
                        open_index: leaf.index,
                        open_seq: leaf.envelope.commit_seq,
                        open_day: p.effective_date,
                        body_digest: *tie_out_digest,
                        binding: None,
                        terminal: None,
                        chunks: Vec::new(),
                    },
                );
            }
            migration_kind::BIND_SOURCE => {
                let Some(run) = runs.get_mut(run_ref) else {
                    return Err(verify_refusal(
                        format!(
                            "parent BindSource leaf {} names an unopened run",
                            leaf.index
                        ),
                        "produce a bundle from a valid parent book",
                    ));
                };
                if run.binding.is_some()
                    || run.terminal.is_some()
                    || !run.chunks.is_empty()
                    || leaf.envelope.commit_seq <= run.open_seq
                    || *spec_body_digest != run.body_digest
                    || p.effective_date != run.open_day
                {
                    return Err(verify_refusal(
                        format!("invalid or late parent BindSource at leaf {}", leaf.index),
                        "produce a bundle from a valid parent book",
                    ));
                }
                run.binding = Some(MigrationBinding {
                    index: leaf.index,
                    commit_seq: leaf.envelope.commit_seq,
                    manifest_digest: *tie_out_digest,
                    evidence: p.evidence.clone(),
                });
            }
            migration_kind::FINALIZE | migration_kind::ABANDON => {
                let Some(run) = runs.get_mut(run_ref) else {
                    return Err(verify_refusal(
                        format!(
                            "parent migration terminal leaf {} names an unopened run",
                            leaf.index
                        ),
                        "produce a bundle from a valid parent book",
                    ));
                };
                if run.terminal.is_some() || *spec_body_digest != run.body_digest {
                    return Err(verify_refusal(
                        format!(
                            "duplicate or inconsistent migration termination at leaf {}",
                            leaf.index
                        ),
                        "produce a bundle from a valid parent book",
                    ));
                }
                run.terminal = Some((leaf.index, leaf.envelope.commit_seq, *kind, *tie_out_digest));
            }
            other => {
                return Err(verify_refusal(
                    format!("unsupported parent migration control kind {other}"),
                    "produce a bundle from a valid parent book",
                ));
            }
        }
    }

    // Only runs with staged chunks <= known_at require carried RunBody and
    // SourceManifest witnesses (matching fa-notary::report::run_bodies and
    // fa-verify::migration_balance). No extra witnesses are permitted.
    let mut expected_bodies = BTreeSet::new();
    let mut expected_manifests = BTreeSet::new();
    for run in runs.values() {
        if run.chunks.is_empty() {
            continue;
        }
        expected_bodies.insert(run.open_index);
        if let Some(binding) = &run.binding {
            expected_manifests.insert(binding.index);
        }
    }
    let carried_bodies: BTreeSet<usize> = migration_bodies.keys().copied().collect();
    let carried_manifests: BTreeSet<usize> = source_manifests.keys().copied().collect();
    if carried_bodies != expected_bodies || carried_manifests != expected_manifests {
        return Err(verify_refusal(
            "parent bundle migration bodies or source manifests do not match the exact set of chunk-bearing migration runs at known_at",
            "produce a canonical parent report bundle via `fa bundle produce --certificate <cert>`",
        ));
    }

    let source_bound = runs.values().any(|run| run.binding.is_some());
    let cert_has_source_storage = cert
        .inputs
        .iter()
        .any(|input| input.statement.contains("MATCH (n:MigrationSource) "))
        && cert.inputs.iter().any(|input| {
            input
                .statement
                .contains("MATCH (n:MigrationSourceFragment) ")
        });
    if source_bound != cert_has_source_storage {
        return Err(verify_refusal(
            "parent certificate source-storage attestations disagree with BindSource controls in the prefix",
            "produce a canonical parent report bundle via `fa bundle produce --certificate <cert>`",
        ));
    }

    let mut visible = BTreeSet::new();
    for (&run_ref, run) in &runs {
        if run.chunks.is_empty() {
            continue;
        }
        let Some(body) = migration_bodies.get(&run.open_index) else {
            return Err(verify_refusal(
                format!(
                    "parent bundle omits authenticated migration RunBody for Open leaf {}",
                    run.open_index
                ),
                "produce a canonical parent report bundle via `fa bundle produce --certificate <cert>`",
            ));
        };
        if body.vid() != run_ref || body.opening_date != run.open_day {
            return Err(verify_refusal(
                format!(
                    "parent migration RunBody disagrees with Open leaf {}",
                    run.open_index
                ),
                "produce a bundle from a valid parent book",
            ));
        }

        if let Some(binding) = &run.binding {
            let Some(manifest) = source_manifests.get(&binding.index) else {
                return Err(verify_refusal(
                    format!(
                        "parent bundle omits authenticated SourceManifest for BindSource leaf {}",
                        binding.index
                    ),
                    "produce a canonical parent report bundle via `fa bundle produce --certificate <cert>`",
                ));
            };
            if manifest.problem().is_some()
                || manifest.source_oid == manifest.package_oid
                || manifest.run_ref != run_ref
                || manifest.run_body_digest != run.body_digest
            {
                return Err(verify_refusal(
                    format!(
                        "parent SourceManifest at leaf {} is invalid or does not match its run",
                        binding.index
                    ),
                    "produce a bundle from a valid parent book",
                ));
            }
            let mut declared_evidence = vec![
                fa_model::EvidenceRef {
                    document_oid: manifest.source_oid,
                    doc_commit: manifest.source_commit,
                    role: 1,
                },
                fa_model::EvidenceRef {
                    document_oid: manifest.package_oid,
                    doc_commit: manifest.package_commit,
                    role: 1,
                },
            ];
            declared_evidence.sort();
            declared_evidence.dedup();
            let mut actual_evidence = binding.evidence.clone();
            actual_evidence.sort();
            actual_evidence.dedup();
            if declared_evidence != actual_evidence {
                return Err(verify_refusal(
                    format!(
                        "parent SourceManifest at leaf {} disagrees with BindSource evidence refs",
                        binding.index
                    ),
                    "produce a bundle from a valid parent book",
                ));
            }

            let manifest_members: BTreeMap<VId, [u8; 32]> = manifest
                .chunks
                .iter()
                .map(|c| (c.entry_vid, c.proposal_digest))
                .collect();
            let mut seen = BTreeSet::new();
            let mut actual = Vec::with_capacity(run.chunks.len());
            for &(index, seq, vid, proposal_digest, _) in &run.chunks {
                if index <= binding.index
                    || seq <= binding.commit_seq
                    || manifest_members.get(&vid) != Some(&proposal_digest)
                    || !seen.insert(vid)
                {
                    return Err(verify_refusal(
                        format!(
                            "parent bound migration chunk at leaf {index} violates its authenticated SourceManifest"
                        ),
                        "produce a bundle from an uncorrupted parent book",
                    ));
                }
                if let Some((_, terminal_seq, _, _)) = run.terminal
                    && seq >= terminal_seq
                {
                    return Err(verify_refusal(
                        format!(
                            "parent bound migration chunk at leaf {index} is not strictly before termination"
                        ),
                        "produce a bundle from an uncorrupted parent book",
                    ));
                }
                actual.push((seq, vid, proposal_digest));
            }
            if let Some((_, _, terminal_kind, terminal_digest)) = run.terminal {
                if terminal_kind == migration_kind::FINALIZE && seen.len() != manifest_members.len()
                {
                    return Err(verify_refusal(
                        "finalized source-bound parent migration chunks are incomplete relative to its SourceManifest",
                        "produce a bundle from an uncorrupted parent book",
                    ));
                }
                actual.sort_unstable_by_key(|(seq, vid, _)| (*seq, *vid));
                let mut list_writer = Writer::new();
                list_writer.list(&actual, |w, (_, vid, dig)| {
                    w.u128(vid.0).fixed(dig);
                });
                let list_bytes = list_writer.finish().map_err(|error| {
                    verify_refusal(
                        format!("parent migration tie-out encoding failed: {error}"),
                        "produce a bundle from a valid parent book",
                    )
                })?;
                let expected_tie_out = fa_model::domain_digest(
                    fa_journal::migration::SOURCE_TIE_OUT_DOMAIN,
                    &[&run.body_digest, &binding.manifest_digest, &list_bytes],
                );
                if terminal_digest != expected_tie_out {
                    return Err(verify_refusal(
                        "source-bound parent migration termination tie-out digest does not match its authenticated chunks",
                        "produce a bundle from an uncorrupted parent book",
                    ));
                }
            }
        }

        let finalized = run
            .terminal
            .is_some_and(|(_, _, state, _)| state == migration_kind::FINALIZE);
        if !finalized {
            continue;
        }
        for &(index, _, _, _, effective_date) in &run.chunks {
            if body.mode != RunMode::FullDetail
                || body.sole_opening_source
                || effective_date >= body.opening_date
            {
                visible.insert(index);
            }
        }
    }
    Ok(visible)
}

fn entry_identities(book_id: Id128, entry: &Entry) -> (VId, Option<VId>) {
    let p = &entry.proposal;
    let key_vid = entry_vid(
        book_id,
        &p.principal_ref.0.to_le_bytes(),
        &p.idempotency_key,
    );
    let primary = match p.class {
        EntryClass::MIGRATION => match &p.origin {
            EntryOrigin::Migration { run_ref, .. } => {
                migration_entry_vid(book_id, *run_ref, &p.idempotency_key)
            }
            _ => key_vid,
        },
        _ => key_vid,
    };
    (primary, (primary != key_vid).then_some(key_vid))
}

fn authenticate_major2_units(
    registries: &[(String, Vec<u8>)],
    expected_registry_digest: &[u8; 32],
) -> Result<UnitRegistry, Refusal> {
    const EXPECTED_NAMES: [&str; 4] = ["account_types", "entry_classes", "units", "foundations"];
    if registries.len() != EXPECTED_NAMES.len()
        || registries
            .iter()
            .map(|(name, _)| name.as_str())
            .ne(EXPECTED_NAMES)
    {
        return Err(verify_refusal(
            "version-2 portable parent bundle must carry the exact four-document registry closure (account_types, entry_classes, units, foundations)",
            "produce a standard native trial-balance report bundle from the parent book",
        ));
    }
    let mut closure = Hasher::new();
    closure.update(b"fa:report-registry-closure:v2");
    for (name, bytes) in registries {
        let mut leaf = Hasher::new();
        leaf.update(b"fa:registry-canonical-digest:v1");
        leaf.update(bytes);
        let leaf_digest = leaf.finalize().0;
        closure.update(name.as_bytes());
        closure.update(&[0]);
        closure.update(&leaf_digest);
    }
    if closure.finalize().0 != *expected_registry_digest {
        return Err(verify_refusal(
            "version-2 portable parent bundle registries do not reproduce certificate.registry_digest",
            "supply an unmodified bundle whose registries match the certified report's closure",
        ));
    }
    parse_canonical_units_document(&registries[2].1)
}

#[derive(Debug)]
enum RegVal {
    Text(String),
    Int(i128),
    Bool,
    Array,
}

type RegTable = BTreeMap<String, RegVal>;

struct RegCursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> RegCursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| {
                verify_refusal(
                    "truncated canonical units registry document",
                    "supply an unmodified report bundle",
                )
            })?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn count(&mut self, max: usize, min_bytes: usize) -> Result<usize, Refusal> {
        let raw: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| verify_refusal("invalid registry count", "supply a valid bundle"))?;
        let n = usize::try_from(u64::from_le_bytes(raw))
            .map_err(|_| verify_refusal("registry length overflow", "supply a valid bundle"))?;
        if n > max || n > (self.bytes.len() - self.at) / min_bytes.max(1) {
            return Err(verify_refusal(
                "registry length exceeds input or interpretation bound",
                "supply a valid bundle",
            ));
        }
        Ok(n)
    }

    fn text(&mut self) -> Result<String, Refusal> {
        let n = self.count(MAX_REGISTRY_DOC_BYTES, 1)?;
        std::str::from_utf8(self.take(n)?)
            .map(str::to_string)
            .map_err(|_| {
                verify_refusal(
                    "canonical units registry contains non-UTF-8 text",
                    "supply a valid bundle",
                )
            })
    }

    fn value(&mut self, depth: u8) -> Result<RegVal, Refusal> {
        if depth > 8 {
            return Err(verify_refusal(
                "canonical units registry nesting exceeds bound",
                "supply a valid bundle",
            ));
        }
        match self.take(1)?[0] {
            1 => Ok(RegVal::Text(self.text()?)),
            2 => {
                let raw: [u8; 16] = self.take(16)?.try_into().map_err(|_| {
                    verify_refusal("invalid registry integer", "supply a valid bundle")
                })?;
                Ok(RegVal::Int(i128::from_le_bytes(raw)))
            }
            3 => match self.take(1)?[0] {
                0 | 1 => Ok(RegVal::Bool),
                _ => Err(verify_refusal(
                    "noncanonical registry boolean",
                    "supply a valid bundle",
                )),
            },
            4 => {
                let n = self.count(65_536, 1)?;
                for _ in 0..n {
                    let _ = self.value(depth + 1)?;
                }
                Ok(RegVal::Array)
            }
            _ => Err(verify_refusal(
                "unsupported canonical registry value tag",
                "supply a valid bundle",
            )),
        }
    }

    fn table(&mut self) -> Result<RegTable, Refusal> {
        let n = self.count(256, 9)?;
        let mut table = RegTable::new();
        let mut prev: Option<String> = None;
        for _ in 0..n {
            let key = self.text()?;
            if key.is_empty() || prev.as_deref().is_some_and(|p| p >= key.as_str()) {
                return Err(verify_refusal(
                    "canonical registry keys must be nonempty and strictly ascending",
                    "supply a valid bundle",
                ));
            }
            prev = Some(key.clone());
            let val = self.value(0)?;
            table.insert(key, val);
        }
        Ok(table)
    }
}

fn parse_canonical_units_document(bytes: &[u8]) -> Result<UnitRegistry, Refusal> {
    if bytes.len() > MAX_REGISTRY_DOC_BYTES {
        return Err(verify_refusal(
            "canonical units registry exceeds 1 MiB",
            "supply a valid bundle",
        ));
    }
    let mut c = RegCursor { bytes, at: 0 };
    if c.take(REGISTRY_DOC_MAGIC.len())? != REGISTRY_DOC_MAGIC {
        return Err(verify_refusal(
            "unknown canonical units registry header",
            "supply a valid bundle",
        ));
    }
    let root = c.table()?;
    if !matches!(root.get("schema_version"), Some(RegVal::Int(1))) || root.len() != 1 {
        return Err(verify_refusal(
            "unsupported units registry schema_version",
            "supply a valid bundle",
        ));
    }
    let named_tables = c.count(256, 16)?;
    if named_tables != 0 {
        return Err(verify_refusal(
            "unexpected named tables in units registry",
            "supply a valid bundle",
        ));
    }
    let array_count = c.count(256, 16)?;
    if array_count != 1 {
        return Err(verify_refusal(
            "units registry must contain exactly the `unit` array",
            "supply a valid bundle",
        ));
    }
    let array_name = c.text()?;
    if array_name != "unit" {
        return Err(verify_refusal(
            format!("unexpected array `{array_name}` in units registry"),
            "supply a valid bundle",
        ));
    }
    let row_count = c.count(4096, 8)?;
    if row_count == 0 {
        return Err(verify_refusal(
            "units registry contains no unit definitions",
            "supply a valid bundle",
        ));
    }
    let mut rows = Vec::with_capacity(row_count);
    for _ in 0..row_count {
        rows.push(c.table()?);
    }
    if c.at != bytes.len() {
        return Err(verify_refusal(
            "trailing bytes in canonical units registry",
            "supply a valid bundle",
        ));
    }

    fn get_int(row: &RegTable, key: &str) -> Result<i128, Refusal> {
        match row.get(key) {
            Some(RegVal::Int(v)) => Ok(*v),
            _ => Err(verify_refusal(
                format!("units registry field `{key}` must be an integer"),
                "supply a valid bundle",
            )),
        }
    }
    fn get_str<'a>(row: &'a RegTable, key: &str) -> Result<&'a str, Refusal> {
        match row.get(key) {
            Some(RegVal::Text(s)) => Ok(s.as_str()),
            _ => Err(verify_refusal(
                format!("units registry field `{key}` must be text"),
                "supply a valid bundle",
            )),
        }
    }

    let mut registry = UnitRegistry::empty();
    for row in rows {
        let id = u32::try_from(get_int(&row, "id")?)
            .map_err(|_| verify_refusal("unit id out of u32 range", "supply a valid bundle"))?;
        let code = get_str(&row, "code")?.to_string();
        let scale = u8::try_from(get_int(&row, "scale")?)
            .map_err(|_| verify_refusal("unit scale out of u8 range", "supply a valid bundle"))?;
        let version = u16::try_from(get_int(&row, "version")?).map_err(|_| {
            verify_refusal("unit version out of u16 range", "supply a valid bundle")
        })?;
        let kind_str = get_str(&row, "kind")?;
        let kind = match kind_str {
            "currency" => {
                let iso = u16::try_from(get_int(&row, "iso4217")?).map_err(|_| {
                    verify_refusal(
                        "currency unit lacks valid iso4217 code",
                        "supply a valid bundle",
                    )
                })?;
                UnitKind::Currency { iso4217: iso }
            }
            "commodity" => UnitKind::Commodity,
            "share" => UnitKind::Share,
            "time" => UnitKind::Time,
            "count" => UnitKind::Count,
            "custom" => UnitKind::Custom,
            other => {
                return Err(verify_refusal(
                    format!("unknown unit kind `{other}` in parent units registry"),
                    "supply a valid bundle",
                ));
            }
        };
        let expected_policy = match kind.balance_policy() {
            BalancePolicy::Balanced => "balanced",
            BalancePolicy::SingleSided => "single_sided",
        };
        if get_str(&row, "balance_policy")? != expected_policy {
            return Err(verify_refusal(
                format!("parent unit `{code}` declares unexpected balance_policy"),
                "supply a valid bundle",
            ));
        }
        let rounding_id = u16::try_from(get_int(&row, "rounding_default")?).map_err(|_| {
            verify_refusal(
                "parent unit rounding_default out of u16 range",
                "supply a valid bundle",
            )
        })?;
        let rounding_default = RoundingLaw::from_id(rounding_id).ok_or_else(|| {
            verify_refusal(
                format!("parent unit `{code}` names non-executable rounding law {rounding_id}"),
                "supply a valid bundle",
            )
        })?;
        let assigned = registry
            .register(Unit {
                code: code.clone(),
                scale,
                version,
                kind,
                rounding_default,
            })
            .map_err(|error| {
                verify_refusal(
                    format!("parent unit `{code}` cannot be registered: {error}"),
                    "supply a valid bundle",
                )
            })?;
        if assigned.0 != id {
            return Err(verify_refusal(
                format!(
                    "parent unit `{code}` declared id {id} differs from canonical sequential id {}",
                    assigned.0
                ),
                "supply a valid bundle",
            ));
        }
    }
    Ok(registry)
}

fn portable_stock_digest(
    bundle_digest: &[u8; 32],
    certificate_digest: &[u8; 32],
    checkpoint_digest: &[u8; 32],
    units: &UnitRegistry,
    report_bytes: &[u8],
) -> Result<[u8; 32], Refusal> {
    let unit_digest = fa_model::unit::unit_table_digest(units).map_err(|error| {
        verify_refusal(
            format!("parent unit table digest failed: {error}"),
            "supply a valid parent bundle",
        )
    })?;
    let mut w = Writer::new();
    w.fixed(bundle_digest)
        .fixed(certificate_digest)
        .fixed(checkpoint_digest)
        .fixed(&unit_digest)
        .bytes(report_bytes);
    let encoded = w.finish().map_err(|error| {
        verify_refusal(
            format!("portable parent source digest encoding failed: {error}"),
            "supply a valid parent bundle",
        )
    })?;
    Ok(fa_model::domain_digest(
        b"fa:portable-parent-stock:v1",
        &[&encoded],
    ))
}

impl ReplayedParentTrialBalance {
    /// Authenticate a portable signed parent `fa:report-bundle:v1` native
    /// cumulative stock trial balance against independently supplied trust
    /// anchors, independently refold its historical chart, periods, migration
    /// visibility, pending resolutions and trial-balance output from the
    /// checkpointed journal prefix, and return the opaque
    /// [`ReplayedParentTrialBalance`] accepted by
    /// [`crate::Book::reconcile_book_to_book_from_parent`].
    pub fn verify_portable_parent(input: &PortableParentBundle<'_>) -> Result<Self, Refusal> {
        if input.receipt.is_none() && input.expected_certificate.is_none() {
            return Err(verify_refusal(
                "portable parent reconciliation requires a detached production receipt (--parent-receipt) or an independently pinned parent certificate digest (--parent-expect) in addition to --parent-key",
                "supply the detached receipt emitted alongside the bundle by `fa bundle produce` (--parent-receipt) or the independently retained parent certificate digest (--parent-expect), because a checkpoint authenticates the journal prefix but not the certificate's unit-registry closure",
            ));
        }

        let expected_checkpoint = input
            .expected_checkpoint
            .map(ExpectedCheckpoint::decode)
            .transpose()?;

        let auth = authenticate_report_bundle(
            input.bundle,
            input.trusted_keys,
            expected_checkpoint.as_ref(),
            input.receipt,
        )?;

        let cert = ReportCertificate::decode(&auth.certificate_bytes)?;
        if let Some(expected_digest) = input.expected_certificate
            && cert.digest != *expected_digest
        {
            return Err(verify_refusal(
                "portable parent bundle carries a different report certificate than the independently expected digest",
                "supply the bundle produced for the expected parent trial-balance certificate",
            ));
        }

        let stmt = auth.checkpoint.body.statement;
        if cert.branch_id != Id128::TRUNK || stmt.branch_id != Id128::TRUNK {
            return Err(verify_refusal(
                "portable parent trial balance must come from trunk, not a counterfactual branch",
                "certify and export the parent trial balance on trunk",
            ));
        }
        if cert.time_selection.is_some() {
            return Err(verify_refusal(
                "portable parent trial balance must be sequence-selected, not instant-selected",
                "certify the parent trial balance at its fixed recorded commit sequence (`--as-known-at <seq>`)",
            ));
        }
        if cert.book_id != stmt.book_id || cert.known_at > stmt.through_seq {
            return Err(verify_refusal(
                "parent certificate book_id or known_at lies outside its signed checkpoint prefix",
                "produce the parent bundle against a checkpoint of the same book covering the certificate's known_at",
            ));
        }

        let tb_selection = match &cert.selection {
            ReportSelection::TrialBalance(
                sel @ (TrialBalanceSelection::AsOf(_) | TrialBalanceSelection::Periods(_)),
            ) => sel,
            ReportSelection::TrialBalance(TrialBalanceSelection::Activity(_)) => {
                return Err(refusal_book_to_book(
                    "a parent source must be cumulative stock, not period activity",
                    "certify a cumulative stock trial balance (omit --activity) in the parent book",
                ));
            }
            _ => {
                return Err(refusal_book_to_book(
                    "portable parent bundle must carry a native cumulative stock trial-balance certificate",
                    "certify `fa tb --as-of YYYY-MM-DD --certify` or `fa tb --period <code> --certify` in the parent book and export it with `fa bundle produce --certificate <cert>`",
                ));
            }
        };

        // Step 1: Verify the entries-only historical prefix root & leaf count
        // bound by `cert.journal_root` and `cert.journal_leaves`.
        let mut entry_tree = Tree::new();
        let mut last_seq = None;
        let mut ordinal = 0u32;
        let mut entry_count = 0u64;
        let mut by_digest: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        let mut schema = ReconstructedSchema::default();

        for leaf in &auth.leaves {
            if !leaf.envelope.is_entry() || leaf.envelope.commit_seq > cert.known_at {
                continue;
            }
            if last_seq != Some(leaf.envelope.commit_seq) {
                ordinal = 0;
                last_seq = Some(leaf.envelope.commit_seq);
            }
            let mut historical = leaf.envelope.clone();
            historical.within_commit_ordinal = ordinal;
            ordinal = ordinal.checked_add(1).ok_or_else(|| {
                verify_refusal(
                    "parent entry within-commit ordinal overflow",
                    "produce a bundle from a valid parent book",
                )
            })?;
            let historical_bytes = historical.canonical_bytes().map_err(|error| {
                verify_refusal(
                    format!("parent historical envelope encode failed: {error}"),
                    "produce a bundle from a valid parent book",
                )
            })?;
            entry_tree.push(leaf_hash(&historical_bytes));
            entry_count = entry_count.checked_add(1).ok_or_else(|| {
                verify_refusal("parent entry count overflow", "supply a valid bundle")
            })?;

            let Record::Entry(entry) = &leaf.record else {
                return Err(verify_refusal(
                    format!(
                        "parent entry leaf {} did not decode as an Entry",
                        leaf.index
                    ),
                    "supply a valid parent bundle",
                ));
            };
            if by_digest.insert(entry.entry_digest, leaf.index).is_some() {
                return Err(verify_refusal(
                    "duplicate entry digest in parent journal prefix",
                    "supply a bundle from an uncorrupted parent book",
                ));
            }
            if let Some(ControlPayload::SchemaChange {
                kind,
                canonical_bytes,
            }) = &entry.proposal.control
            {
                use fa_journal::principal_key::{
                    SCHEMA_CHANGE_PRINCIPAL_KEY, SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
                };
                let key_control = match *kind {
                    SCHEMA_CHANGE_PRINCIPAL_KEY => Some(
                        fa_policy::PrincipalKey::decode(canonical_bytes)
                            .map(|key| (key.book_id, key.principal, key.key_id())),
                    ),
                    SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT => Some(
                        fa_policy::principal_key::PrincipalKeyRetirement::decode(canonical_bytes)
                            .map(|key| (key.book_id, key.principal, key.key_id)),
                    ),
                    _ => None,
                };
                if let Some(key) = key_control {
                    let (book_id, principal, key_id) = key.map_err(|error| {
                        verify_refusal(
                            format!(
                                "malformed parent principal-key control at leaf {}: {error}",
                                leaf.index
                            ),
                            "supply a bundle from a valid parent book",
                        )
                    })?;
                    if entry.proposal.class != EntryClass::POLICY_CONTROL
                        || entry.proposal.branch_id != Id128::TRUNK
                        || entry.proposal.effective_period.is_some()
                        || !entry.proposal.legs.is_empty()
                        || !entry.proposal.unit_totals.is_empty()
                        || entry.proposal.base_totals.is_some()
                        || book_id != cert.book_id
                        || principal != entry.proposal.principal_ref
                        || !matches!(
                            entry.proposal.origin,
                            EntryOrigin::Control {
                                control_kind: ControlKind::PRINCIPAL_KEY,
                                spec_body_digest,
                            } if spec_body_digest == key_id
                        )
                    {
                        return Err(verify_refusal(
                            format!(
                                "parent principal-key control at leaf {} has an inconsistent class, branch, monetary shape, book, principal, or origin",
                                leaf.index
                            ),
                            "supply a bundle from a valid parent book",
                        ));
                    }
                } else if entry.proposal.class != EntryClass::SCHEMA_CONTROL {
                    return Err(verify_refusal(
                        "parent schema payload appears outside SchemaControl",
                        "supply a bundle from a valid parent book",
                    ));
                } else {
                    schema.apply(*kind, canonical_bytes, cert.book_id)?;
                }
            } else if entry.proposal.class == EntryClass::SCHEMA_CONTROL {
                return Err(verify_refusal(
                    format!(
                        "parent SchemaControl leaf {} lacks a SchemaChange payload",
                        leaf.index
                    ),
                    "supply a bundle from a valid parent book",
                ));
            }
        }
        if entry_count != cert.journal_leaves || entry_tree.root() != cert.journal_root {
            return Err(verify_refusal(
                "authenticated parent entries at known_at do not reproduce the certificate's journal_root and journal_leaves",
                "supply an unmodified parent report bundle whose certificate matches its signed prefix",
            ));
        }

        // Step 2: Reconstruct visible migrations at `<= cert.known_at`.
        let visible_migrations = reconstruct_visible_migrations(
            cert.book_id,
            cert.known_at,
            &auth.leaves,
            &auth.migration_bodies,
            &auth.source_manifests,
            &cert,
        )?;

        // Step 3: Reconstruct pending resolutions at `<= cert.known_at`.
        let mut resolved = BTreeSet::new();
        for leaf in &auth.leaves {
            if !leaf.envelope.is_entry()
                || leaf.envelope.commit_seq > cert.known_at
                || leaf.envelope.class != EntryClass::RESOLUTION
            {
                continue;
            }
            let Record::Entry(entry) = &leaf.record else {
                continue;
            };
            let Some(target) = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|p| p.resolution_of)
            else {
                return Err(verify_refusal(
                    format!(
                        "parent Resolution leaf {} lacks a pending resolution_of target",
                        leaf.index
                    ),
                    "supply a bundle from a valid parent book",
                ));
            };
            let Some(&target_index) = by_digest.get(&target.entry_digest) else {
                return Err(verify_refusal(
                    format!(
                        "parent Resolution leaf {} references missing pending entry",
                        leaf.index
                    ),
                    "supply a bundle from a valid parent book",
                ));
            };
            let target_leaf = &auth.leaves[target_index];
            let Record::Entry(target_entry) = &target_leaf.record else {
                return Err(verify_refusal(
                    "parent pending resolution target is not an Entry",
                    "supply a valid bundle",
                ));
            };
            let (id_primary, id_legacy) = entry_identities(cert.book_id, target_entry);
            let id_matches = target.vid == id_primary || id_legacy == Some(target.vid);
            if target_leaf.envelope.class != EntryClass::PENDING
                || target_leaf.envelope.commit_seq > leaf.envelope.commit_seq
                || !id_matches
                || !resolved.insert(target_index)
            {
                return Err(verify_refusal(
                    format!(
                        "invalid or duplicate parent pending resolution at leaf {}",
                        leaf.index
                    ),
                    "supply a bundle from a valid parent book",
                ));
            }
        }

        // Step 4: Resolve cutoff and period list from reconstructed periods.
        let (periods, through) = match tb_selection {
            TrialBalanceSelection::AsOf(day) => (
                schema
                    .periods
                    .iter()
                    .filter(|(_, (start, _))| *start <= *day)
                    .map(|(code, _)| code.clone())
                    .collect(),
                *day,
            ),
            TrialBalanceSelection::Periods(codes) => {
                if schema.periods.is_empty() {
                    return Err(verify_refusal(
                        "parent period trial balance requires authenticated period-birth controls in the prefix",
                        "produce a bundle from a valid parent book with declared periods",
                    ));
                }
                if codes.is_empty() {
                    return Err(verify_refusal(
                        "parent certificate period selection is empty",
                        "certify a valid period or as-of stock trial balance in the parent book",
                    ));
                }
                let mut max_through: Option<DateDay> = None;
                for code in codes {
                    let Some(&(_start, end)) = schema.periods.get(code) else {
                        return Err(verify_refusal(
                            format!(
                                "parent certificate selects period `{code}` absent from the authenticated parent journal"
                            ),
                            "certify a period declared in the parent book at or before known_at",
                        ));
                    };
                    let cutoff = DateDay(end.0.checked_sub(1).ok_or_else(|| {
                        verify_refusal("parent period end underflow", "supply a valid bundle")
                    })?);
                    max_through = Some(match max_through {
                        Some(prev) => prev.max(cutoff),
                        None => cutoff,
                    });
                }
                let cutoff = max_through.ok_or_else(|| {
                    verify_refusal("empty parent period selection", "supply a valid bundle")
                })?;
                (codes.clone(), cutoff)
            }
            TrialBalanceSelection::Activity(_) => unreachable!("rejected above"),
        };

        // Step 5: Independently refold exact posted + pending gross columns.
        let mut sums: BTreeMap<(VId, u32), [i128; 4]> = BTreeMap::new();
        for leaf in &auth.leaves {
            if !leaf.envelope.is_entry() || leaf.envelope.commit_seq > cert.known_at {
                continue;
            }
            let Record::Entry(entry) = &leaf.record else {
                continue;
            };
            let p = &entry.proposal;
            if p.legs.is_empty()
                || (p.class == EntryClass::PENDING && resolved.contains(&leaf.index))
                || (p.class == EntryClass::MIGRATION && !visible_migrations.contains(&leaf.index))
            {
                continue;
            }
            let Some(effective_day) = leaf.envelope.effective_day else {
                return Err(verify_refusal(
                    format!(
                        "monetary parent leaf {} carries no effective date",
                        leaf.index
                    ),
                    "supply a bundle from a valid parent book",
                ));
            };
            if effective_day > through.0 {
                continue;
            }
            for leg in &p.legs {
                if leg.amount.mantissa < 0 {
                    return Err(verify_refusal(
                        format!("parent leaf {} carries a negative leg mantissa", leaf.index),
                        "supply a bundle from a valid parent book",
                    ));
                }
                let cols = sums
                    .entry((leg.account_ref, leg.amount.unit.0))
                    .or_insert([0; 4]);
                let col_idx = match (p.class == EntryClass::PENDING, leg.side) {
                    (false, Side::Debit) => 0,
                    (false, Side::Credit) => 1,
                    (true, Side::Debit) => 2,
                    (true, Side::Credit) => 3,
                };
                cols[col_idx] =
                    cols[col_idx]
                        .checked_add(leg.amount.mantissa)
                        .ok_or_else(|| {
                            verify_refusal(
                                "parent trial balance column overflowed i128",
                                "supply a valid parent bundle",
                            )
                        })?;
            }
        }

        let mut rows = Vec::with_capacity(sums.len());
        let mut totals: BTreeMap<u32, [i128; 4]> = BTreeMap::new();
        for ((account_vid, unit_id), values) in sums {
            let Some(meta) = schema.accounts.get(&account_vid) else {
                return Err(verify_refusal(
                    format!(
                        "parent account {:032x} has no authenticated chart declaration in the prefix",
                        account_vid.0
                    ),
                    "supply a bundle from a valid parent book",
                ));
            };
            if !meta.account_type.is_memo() {
                let t = totals.entry(unit_id).or_insert([0; 4]);
                for i in 0..4 {
                    t[i] = t[i].checked_add(values[i]).ok_or_else(|| {
                        verify_refusal(
                            "parent trial balance unit total overflowed i128",
                            "supply a valid parent bundle",
                        )
                    })?;
                }
            }
            rows.push(TbRow {
                account: account_vid,
                code: meta.code.clone(),
                name: meta.name.clone(),
                account_type: meta.account_type,
                unit_id,
                debits: values[0],
                credits: values[1],
                debits_pending: values[2],
                credits_pending: values[3],
            });
        }
        rows.sort_by(|a, b| a.code.cmp(&b.code).then(a.unit_id.cmp(&b.unit_id)));

        let report = TrialBalance {
            periods,
            known_at: cert.known_at,
            effective_through: Some(through),
            activity: false,
            rows,
            unit_totals: totals
                .iter()
                .map(|(&unit, &[d, c, _, _])| (unit, (d, c)))
                .collect(),
            pending_unit_totals: totals
                .into_iter()
                .map(|(unit, [_, _, dp, cp])| (unit, (dp, cp)))
                .collect(),
        };
        if !report.is_balanced() {
            return Err(verify_refusal(
                "recomputed parent trial balance does not balance in every unit",
                "supply an unmodified bundle from a balanced parent book",
            ));
        }

        let report_bytes = report.canonical_bytes().map_err(|error| {
            verify_refusal(
                format!("recomputed parent trial balance failed canonical encoding: {error}"),
                "supply a valid parent bundle",
            )
        })?;
        if report_bytes != cert.output {
            return Err(verify_refusal(
                "parent certificate output differs from independent recomputation over the authenticated journal prefix",
                "supply an unmodified parent report bundle produced by `fa bundle produce --certificate <cert>`",
            ));
        }
        let mut out_hasher = Hasher::new();
        out_hasher.update(b"fa:report-output:v1");
        out_hasher.update(&report_bytes);
        if out_hasher.finalize().0 != cert.output_digest {
            return Err(verify_refusal(
                "parent certificate output_digest does not match recomputed trial balance",
                "supply an unmodified parent report bundle",
            ));
        }

        // Step 6: Authenticate the parent's unit registry closure.
        let parent_units = if auth.major == 1 {
            let expected_closure = crate::certificate::registry_digest(&cert.selection)?;
            if cert.registry_digest != expected_closure {
                return Err(verify_refusal(
                    "parent certificate registry closure differs from this executable's registered unit definitions",
                    "produce the parent bundle under matching unit registries or supply a version-2 bundle carrying the authenticated registry closure",
                ));
            }
            UnitRegistry::embedded().map_err(|error| {
                verify_refusal(
                    format!("embedded unit registry could not be loaded: {error}"),
                    "rebuild with valid embedded registries",
                )
            })?
        } else {
            authenticate_major2_units(&auth.registries, &cert.registry_digest)?
        };

        for row in &report.rows {
            if parent_units.get(fa_money::UnitId(row.unit_id)).is_none() {
                return Err(verify_refusal(
                    format!(
                        "parent trial balance uses unit id {} absent from its authenticated unit registry",
                        row.unit_id
                    ),
                    "supply a parent bundle whose unit registry declares every unit present in its trial balance",
                ));
            }
        }

        let source_digest = portable_stock_digest(
            &auth.bundle_digest,
            &cert.digest,
            &auth.checkpoint_digest,
            &parent_units,
            &report_bytes,
        )?;

        Ok(Self {
            book_id: cert.book_id,
            known_at: cert.known_at,
            report,
            units: parent_units,
            source_digest,
            ancestry: vec![(cert.book_id, cert.known_at)],
        })
    }
}
