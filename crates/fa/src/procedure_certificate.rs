//! Portable certificates for registered Lantern computations (plan §11.1/13.6).
//!
//! A native report certificate binds the complete journal/chart/calendar/unit
//! closure; a supplementary native Approval read binds the inputs used by JET.
//! V2 also binds REA populations and independently immutable attestations.
//! The outer certificate fixes the exact procedure, parameters, handles, recorded
//! frontier, effective cutoff, decision card and ordered findings. Decoding is an
//! integrity check, NOT a replay, signature, or independent completeness proof.
//! Current whole-book read/produce authority admits creation; current whole-book
//! read authority admits replay. Saved principal/commitment fields grant nothing.

mod bank;
mod extended;
mod kiting;
pub use extended::EXTENDED_CERTIFIABLE_PROCEDURES;

use crate::{AsyncBook, BookError, Outcome, ReportCertificate, ReportSelection};
use asupersync::fs::Vfs;
use fa_journal::{KernelError, Refusal, exit};
use fa_lantern::{
    Cite, Coordinate, Finding, Params, ProcedureRun, Severity, Snapshot, Statistic, Work, catalog,
};
use fa_model::symbols::{label, property};
use fa_model::{DecodeError, Id128, Reader, Writer, domain_digest};
use fa_policy::{Capability, Op};
use fa_registry::procedures::Claim;
use fa_time::DateDay;
use fgdb::{Database, NativeResultCertificate};
use fgdb_crypto::Hasher;
use fgdb_gql::{GqlParameters, GqlQueryPolicy};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};
use std::collections::BTreeMap;

pub const PROCEDURE_CERTIFICATE_FORMAT: &[u8] = b"fa:procedure-certificate:v1";
pub const EXTENDED_PROCEDURE_CERTIFICATE_FORMAT: &[u8] = extended::FORMAT;
pub const BANK_PROCEDURE_CERTIFICATE_FORMAT: &[u8] = bank::FORMAT;
pub const KITING_PROCEDURE_CERTIFICATE_FORMAT: &[u8] = kiting::FORMAT;
/// A run certified before runs stated what they tested. Still replayed, never
/// written.
pub const PROCEDURE_OUTPUT_FORMAT: &[u8] = b"fa:procedure-output:v1";
/// V1's fields, then the threshold card the run cited (if any), then its
/// coverage: the records it had and whether it tested the book.
pub const PROCEDURE_OUTPUT_FORMAT_V2: &[u8] = b"fa:procedure-output:v2";
pub const MAX_PROCEDURE_CERTIFICATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const MAX_NATIVE: usize = 1024 * 1024;
const MAX_FINDINGS: usize = 100_000;
const CERTIFICATE_DOMAIN: &[u8] = b"fa:procedure-certificate-digest:v1";

/// Output-input closures audited for this certificate format. New catalog
/// procedures or semantic versions need their additional native inputs covered
/// before they can be certified here. This does not restrict ordinary runs.
pub const CERTIFIABLE_PROCEDURES: &[(&str, u16)] = &[
    ("jet.round_amounts", 1),
    ("jet.round_amounts", 2),
    ("jet.period_end_timing", 1),
    ("jet.period_end_timing", 2),
    ("jet.post_closing", 1),
    ("jet.weekend", 1),
    ("jet.self_approved", 1),
    ("jet.thin_descriptions", 1),
    ("duplicates.same_same_same", 1),
    ("duplicates.same_same_different", 1),
    // Reads what jet.thin_descriptions and the exact duplicate procedures
    // read: live postings' legs, descriptions and supersession lineage.
    ("duplicates.near", 1),
    ("numbers.sequence_gaps", 1),
    // Reads what jet.round_amounts reads: live postings' legs and units.
    ("numbers.round_amount_density", 1),
    ("benford.first_digit", 2),
    ("cutoff.period_boundary", 1),
    ("aging.open_items", 1),
    ("graph.round_trips", 2),
    ("graph.structuring", 2),
    ("trace.libr", 2),
    ("trace.fifo", 2),
    ("trace.lifo", 2),
    ("trace.pro_rata", 2),
    ("trace.network_fifo", 1),
    ("trace.network_lifo", 1),
    ("trace.network_libr", 1),
    ("trace.network_pro_rata", 1),
];

fn supported(id: &str, version: u16) -> bool {
    CERTIFIABLE_PROCEDURES.contains(&(id, version))
}

// This identity was registered with the original native input closure.
// Framing remains readable; request() still requires its original algorithm.
const RETAINED_ORIGINAL_CLOSURES: &[(&str, u16)] = &[("benford.first_digit", 1)];

/// Registered defaults are explicit data, not reselected when a certificate is
/// replayed. Callers can narrow/replace `parameters` with Params::set before use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureRequest {
    pub procedure: String,
    /// Pin a retained semantic version. `None` selects the current registry
    /// version; replay always supplies the certificate's original version.
    pub version: Option<u16>,
    pub parameters: Params,
    pub inputs: catalog::Inputs,
    pub known_at: Option<CommitSeq>,
    pub effective_through: Option<DateDay>,
    /// The run's work budget (fa-1tvm): the procedure stops at the first
    /// charge past it and the run is refused. `None` runs unbudgeted.
    pub budget: Option<u64>,
}

impl ProcedureRequest {
    pub fn new(procedure: &str, inputs: catalog::Inputs) -> Result<Self, fa_lantern::LanternError> {
        Ok(Self {
            procedure: procedure.into(),
            version: None,
            parameters: Params::defaults(procedure)?,
            inputs,
            known_at: None,
            effective_through: None,
            budget: None,
        })
    }

    fn build(&self) -> Result<Box<dyn fa_lantern::Procedure>, fa_lantern::LanternError> {
        match self.version {
            Some(version) => catalog::build_version(
                &self.procedure,
                version,
                self.parameters.clone(),
                self.inputs,
            ),
            None => catalog::build(&self.procedure, self.parameters.clone(), self.inputs),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureCertificate {
    source: ReportCertificate,
    approvals: NativeResultCertificate,
    extended_inputs: Vec<NativeResultCertificate>,
    registry: [u8; 32],
    producer: VId,
    capability_commitment: [u8; 32],
    report: ProcedureRun,
    threshold_card: Option<(u8, fa_lantern::RetainedThresholdCard)>,
    output: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedProcedure {
    pub report: ProcedureRun,
    /// Derived from the certified snapshot. A verifier can independently
    /// rebuild this detail without changing the v1 certificate format.
    pub detail: fa_lantern::ProcedureDetail,
    pub certificate: ProcedureCertificate,
}

/// Whether the original procedure still returns the same analytical result and
/// decision evidence at the head, after its historical certificate replays.
///
/// This is deliberately conservative: population, work, findings, citations and
/// the complete decision card must still agree. A posting beyond a procedure's
/// effective cutoff can change its population or decision evidence even when
/// the selected findings do not change. Only the recorded frontier and its
/// input/finding commitments may differ for `Current`.
///
/// `Changed` carries the present run for inspection, not a new certificate or a
/// claim that the historical result is invalid. Neither outcome grants current
/// authority or authenticates an outsider's disclosure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcedureCertificateStatus {
    Current {
        checked_at: CommitSeq,
    },
    Changed {
        checked_at: CommitSeq,
        current: Box<ProcedureRun>,
    },
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        message,
        "plan §11.1/13.6; FA-INV-11 (native analytic inputs and exact output must replay)",
        "retain the complete procedure certificate and original book; replay with its registry/foundation versions and current whole-book read authority",
    )
}
fn offline_unsupported(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_notary::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        message,
        "plan §11.1/13.3 (independent procedure replay requires its complete supported input and policy closure)",
        "select a supported standalone procedure profile with its original canonical registry closure, or replay this selection in its original book; period-boundary cutoff v1 and unrecorded-liability v2 require declared document periods at their original known-at and no effective cutoff; the latter requires positive window_days; open-item aging v1 requires a cutoff and three ascending bucket edges, tracing v2 requires a claim date and canonical account/source handles, JET round-amount/period-end v2 permits an optional cutoff, and graph round-trips v2 requires max_hops in 2..=8 and no cutoff",
    )
}

/// The signed payload of a historical Replacement does not identify its own
/// native vertex namespace. Only a later authenticated EntryRef can resolve
/// that ambiguity independently. Inspect the entire original recorded prefix,
/// before an effective cutoff removes any of its monetary rows.
pub(crate) fn check_offline_population(
    journal: &fa_notary::Journal,
    known_at: CommitSeq,
) -> fa_journal::refusal::Outcome<()> {
    use fa_model::{EntryClass, SupersessionKind};

    let unsupported = |message| {
        Refusal::new(
            fa_notary::code::SCOPE_UNSUPPORTED,
            exit::REFUSAL,
            message,
            "plan §8.2/11.1/13.3 (every corrected procedure input must preserve its authenticated identity and paired lineage)",
            "replay this retained procedure in its original book; portable replay requires an existing later authenticated reference to each canonical replacement within the certificate's original known-at prefix",
        )
    };
    if !journal.leaves.iter().any(|leaf| {
        leaf.envelope.is_entry()
            && leaf.envelope.commit_seq <= known_at
            && leaf.envelope.class == EntryClass::REPLACEMENT
    }) {
        return Ok(Ok(()));
    }
    let mut entries = BTreeMap::new();
    let mut replacements = BTreeMap::new();
    let mut reversals = BTreeMap::new();
    let mut references = BTreeMap::new();
    for leaf in journal
        .leaves
        .iter()
        .filter(|leaf| leaf.envelope.is_entry() && leaf.envelope.commit_seq <= known_at)
    {
        let fa_notary::Record::Entry(entry) = leaf.record()? else {
            continue;
        };
        let proposal = &entry.proposal;
        let at = leaf.envelope.commit_seq;
        let posted = proposal.class != EntryClass::PENDING && !proposal.legs.is_empty();
        if entries
            .insert(leaf.vid, (entry.entry_digest, at, posted))
            .is_some()
        {
            return Ok(Err(unsupported(
                "procedure population has duplicate entry identities",
            )));
        }
        if proposal.class == EntryClass::REPLACEMENT {
            let [supersession] = proposal.supersession.as_slice() else {
                return Ok(Err(unsupported(
                    "replacement requires one authenticated Replaces target",
                )));
            };
            if supersession.kind != SupersessionKind::Replaces
                || leaf.vid != fa_journal::rows::replacement_vid(supersession.target.vid)
                || !posted
            {
                return Ok(Err(unsupported(
                    "portable procedure replay does not support legacy or malformed replacement identities",
                )));
            }
            replacements.insert(leaf.vid, (entry.entry_digest, at, supersession.target));
        }
        for supersession in &proposal.supersession {
            if proposal.class == EntryClass::REVERSAL
                && supersession.kind == SupersessionKind::Reverses
                && reversals
                    .insert(
                        supersession.target.vid,
                        (supersession.target.entry_digest, at),
                    )
                    .is_some()
            {
                return Ok(Err(unsupported(
                    "procedure population has more than one reversal for an entry",
                )));
            }
            if matches!(
                (proposal.class, supersession.kind),
                (EntryClass::REVERSAL, SupersessionKind::Reverses)
                    | (EntryClass::REPLACEMENT, SupersessionKind::Replaces)
            ) {
                references
                    .entry((supersession.target.vid, supersession.target.entry_digest))
                    .and_modify(|latest: &mut CommitSeq| *latest = (*latest).max(at))
                    .or_insert(at);
            }
        }
        // Unactivated migration rows cannot resolve another row's identity.
        // Ordinary source visibility still follows the migration interpreter.
        if posted && proposal.class != EntryClass::MIGRATION {
            for settlement in proposal.legs.iter().flat_map(|leg| &leg.settles) {
                references
                    .entry((settlement.target.vid, settlement.target.entry_digest))
                    .and_modify(|latest: &mut CommitSeq| *latest = (*latest).max(at))
                    .or_insert(at);
            }
        }
    }
    for (identity, (digest, at, target)) in replacements {
        if !entries
            .get(&target.vid)
            .is_some_and(|(digest, target_at, posted)| {
                *digest == target.entry_digest && *target_at < at && *posted
            })
            || reversals.get(&target.vid) != Some(&(target.entry_digest, at))
        {
            return Ok(Err(unsupported(
                "replacement requires its earlier posted target and same-commit paired reversal",
            )));
        }
        if !references
            .get(&(identity, digest))
            .is_some_and(|latest| *latest > at)
        {
            return Ok(Err(unsupported(
                "replacement has no authenticated later reference resolving its original identity",
            )));
        }
    }
    Ok(Ok(()))
}

fn encode_error(e: fa_model::EncodeError) -> Refusal {
    invalid(format!("procedure encoding: {e}"))
}
fn decode_error(e: DecodeError) -> Refusal {
    invalid(format!("procedure decoding: {e}"))
}
fn lantern_error(e: fa_lantern::LanternError) -> Refusal {
    invalid(format!("procedure: {e}"))
}

/// The registries a procedure certificate binds, in commitment order.
const PROCEDURE_REGISTRIES: &[(&str, &str)] = &[
    (
        "procedures",
        include_str!("../../../registries/procedures.toml"),
    ),
    ("foundations", include_str!("../../../franken-stack.lock")),
];

// Immutable git blob 3e9fb0ca, immediately before the relation-index upgrade.
// Both previous source changes below predate that upgrade but postdate kiting.
const RETAINED_FOUNDATIONS: &str = include_str!("procedure_certificate/foundations-b323bd17.lock");

fn published_foundations() -> [&'static str; 3] {
    static PREVIOUS: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    let (original, fastmcp) = PREVIOUS.get_or_init(|| {
        let fastmcp = RETAINED_FOUNDATIONS.replace(
            "rev = \"9fd3a317ab1ca9225559e130a4ef7bd907fbe3be\"",
            "rev = \"bd1ad68a3a06e0a0ed6ee4a9bc76d85dc9e67e2e\"",
        );
        let original = fastmcp.replace(
            concat!(
                "source = \"git+https://github.com/Dicklesworthstone/fastmcp_rust\"\n",
                "rev = \"1fd4b6c4f874ae05b8d34ecb5a334fe22d28dad6\"\n",
                "version = \"=0.12.0\"\n",
            ),
            concat!(
                "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
                "version = \"=0.12.0\"\n",
                "checksum = \"f87848d809e71ed158b932460660079f91fb2a358a4204c77f5d8b10307cba2f\"\n",
            ),
        );
        (original, fastmcp)
    });
    [original, fastmcp, RETAINED_FOUNDATIONS]
}

// The immutable lock of cb423209, in force from 2026-11-23 until the security
// backports of the three pinned foundations (fa-r8zg.4). Six inventories
// issued on it stay readable: the catalog with payroll.ghost v3 and
// graph.ponzi_motif v2, the catalog before those two with and without
// jet.weekend_holiday, cash-flow v6, intercompany v2, and portable JET v1.
// A first wording of graph.ponzi_motif v2 (5b933794 to 4ab29fb0) was never
// published and is not kept. Every older profile kept the original foundation,
// so `published_foundations` does not include this one.
const RETAINED_RELATION_INDEX_FOUNDATION: &str =
    include_str!("procedure_certificate/foundations-1f854205.lock");

/// Whether `registry` binds `procedures` to the 1f854205 foundation. Callers
/// ask for the six inventories issued on it, and for payroll.ghost v3 beside
/// graph.ponzi_motif v1, which no build shipped.
fn issued_on_relation_index(registry: &[u8; 32], procedures: &[u8]) -> Result<bool, Refusal> {
    static LEAF: std::sync::OnceLock<Result<[u8; 32], Refusal>> = std::sync::OnceLock::new();
    let foundation = LEAF
        .get_or_init(|| {
            crate::certificate::canonical_registry_digest(
                "foundations",
                RETAINED_RELATION_INDEX_FOUNDATION,
            )
        })
        .as_ref()
        .map_err(Clone::clone)?;
    let procedures = raw_digest(b"fa:registry-canonical-digest:v1", procedures);
    Ok(registry == &closure_from_leaves(&procedures, foundation))
}

/// The v2 closure over each registry's canonical content, so a comment or
/// layout edit never refuses a retained procedure certificate (bead fa-t8gk).
fn registry_digest() -> Result<[u8; 32], Refusal> {
    crate::certificate::canonical_closure(b"fa:procedure-registry:v2", PROCEDURE_REGISTRIES)
}

/// Superseding `graph.ponzi_motif` v1 with v2 (fa-m35p) does not rewrite any
/// previously published registry epoch. Restore the exact pre-v2 registry so
/// retained `graph.ponzi_motif@1` certificates and all prior epochs replay verbatim.
fn pre_ponzi_motif_registry_text() -> Result<&'static str, Refusal> {
    static TEXT: std::sync::OnceLock<Result<String, Refusal>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        fa_registry::procedures::ponzi_motif_v1_registry_text(PROCEDURE_REGISTRIES[0].1)
            .map_err(|error| invalid(format!("retained raw graph.ponzi_motif registry: {error}")))
    })
    .as_deref()
    .map_err(Clone::clone)
}

fn pre_ponzi_motif_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    fa_registry::toml::parse(pre_ponzi_motif_registry_text()?)
        .map_err(|error| invalid(format!("pre-ponzi-motif procedure registry: {error}")))
}

fn ponzi_motif_v1_registry_digest() -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(
        &pre_ponzi_motif_registry_document()?.canonical_bytes(),
        PROCEDURE_REGISTRIES[1].1,
    )
}

/// Superseding `payroll.ghost` v2 with v3 (fa-r8zg.41) does not rewrite any
/// previously published registry epoch. Restore the exact pre-v3 registry so
/// retained `payroll.ghost@2` certificates and all prior epochs replay verbatim.
fn pre_payroll_ghost_registry_text() -> Result<&'static str, Refusal> {
    static TEXT: std::sync::OnceLock<Result<String, Refusal>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        fa_registry::procedures::payroll_ghost_v2_registry_text(pre_ponzi_motif_registry_text()?)
            .map_err(|error| invalid(format!("retained raw payroll.ghost registry: {error}")))
    })
    .as_deref()
    .map_err(Clone::clone)
}

fn pre_payroll_ghost_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    fa_registry::toml::parse(pre_payroll_ghost_registry_text()?)
        .map_err(|error| invalid(format!("pre-payroll-ghost procedure registry: {error}")))
}

fn payroll_ghost_v2_registry_digest() -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(
        &pre_payroll_ghost_registry_document()?.canonical_bytes(),
        PROCEDURE_REGISTRIES[1].1,
    )
}

/// Adding `jet.weekend_holiday` does not rewrite any previously published
/// registry epoch. The explicit suffix boundary retains the exact prior
/// raw-text and canonical closures (including solvency v7 / intercompany v3 /
/// graph.kiting).
fn pre_weekend_holiday_registry_text() -> Result<&'static str, Refusal> {
    const BOUNDARY: &str = "# jet.weekend_holiday v1 registry epoch begins here; preserve the preceding raw closure.\n";
    let text = pre_payroll_ghost_registry_text()?;
    if text.matches(BOUNDARY).count() != 1 {
        return Err(invalid(
            "the pre-weekend-holiday procedure registry is unavailable",
        ));
    }
    text.split_once(BOUNDARY)
        // c897ff9f appended a blank separator before the marker. Only that
        // newline belongs to the new epoch. The old file's final LF is signed.
        .and_then(|(prefix, _)| prefix.strip_suffix('\n'))
        .ok_or_else(|| invalid("the pre-weekend-holiday procedure registry is unavailable"))
}

fn pre_weekend_holiday_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    fa_registry::toml::parse(pre_weekend_holiday_registry_text()?)
        .map_err(|error| invalid(format!("pre-weekend-holiday procedure registry: {error}")))
}

fn pre_weekend_holiday_registry_digest() -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(
        &pre_weekend_holiday_registry_document()?.canonical_bytes(),
        PROCEDURE_REGISTRIES[1].1,
    )
}

/// The last published one-parameter cash-flow registry already included
/// intercompany v3. Retain it for every procedure, not just solvency.
fn pre_order_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    let document = fa_registry::toml::parse(pre_weekend_holiday_registry_text()?)
        .map_err(|error| invalid(format!("procedure registry: {error}")))?;
    fa_registry::procedures::solvency_v6_document(document)
        .map_err(|error| invalid(format!("retained cash flow registry: {error}")))
}

fn pre_order_registry_text() -> Result<&'static str, Refusal> {
    static TEXT: std::sync::OnceLock<Result<String, Refusal>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        fa_registry::procedures::solvency_v6_registry_text(pre_weekend_holiday_registry_text()?)
            .map_err(|error| invalid(format!("retained raw cash flow registry: {error}")))
    })
    .as_deref()
    .map_err(Clone::clone)
}

fn solvency_v6_registry_digest() -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(
        &pre_order_registry_document()?.canonical_bytes(),
        PROCEDURE_REGISTRIES[1].1,
    )
}

/// Preserve the preceding full registry, including kiting. This
/// exact inverse also precedes every older epoch reconstruction: changing one
/// row must not silently rewrite certificates for unrelated procedures.
fn pre_intercompany_registry_document() -> Result<Vec<u8>, Refusal> {
    fa_registry::procedures::intercompany_v2_document(pre_order_registry_document()?)
        .map(|document| document.canonical_bytes())
        .map_err(|error| invalid(format!("retained intercompany registry: {error}")))
}

fn pre_intercompany_registry_text() -> Result<&'static str, Refusal> {
    static TEXT: std::sync::OnceLock<Result<String, Refusal>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        fa_registry::procedures::intercompany_v2_registry_text(pre_order_registry_text()?)
            .map_err(|error| invalid(format!("retained raw intercompany registry: {error}")))
    })
    .as_ref()
    .map(String::as_str)
    .map_err(Clone::clone)
}

fn intercompany_v2_registry_digest() -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(
        &pre_intercompany_registry_document()?,
        PROCEDURE_REGISTRIES[1].1,
    )
}

/// The canonical path reads the current prefix and independently restores its
/// old intercompany row. It does not depend on the strict raw-text inverse.
fn pre_kiting_current_registry_text() -> Result<&'static str, Refusal> {
    const BOUNDARY: &str =
        "# graph.kiting v1 registry epoch begins here; preserve the preceding raw closure.\n";
    let text = pre_payroll_ghost_registry_text()?;
    if text.matches(BOUNDARY).count() != 1 {
        return Err(invalid("the pre-kiting procedure registry is unavailable"));
    }
    text.split_once(BOUNDARY)
        .map(|(previous, _)| previous)
        .ok_or_else(|| invalid("the pre-kiting procedure registry is unavailable"))
}

/// Adding a procedure does not rewrite any previously published registry
/// epoch. The explicit suffix boundary retains even the old raw-text bytes.
fn pre_kiting_registry_text() -> Result<&'static str, Refusal> {
    const BOUNDARY: &str =
        "# graph.kiting v1 registry epoch begins here; preserve the preceding raw closure.\n";
    let text = pre_intercompany_registry_text()?;
    if text.matches(BOUNDARY).count() != 1 {
        return Err(invalid("the pre-kiting procedure registry is unavailable"));
    }
    text.split_once(BOUNDARY)
        .map(|(previous, _)| previous)
        .ok_or_else(|| invalid("the pre-kiting procedure registry is unavailable"))
}

fn pre_kiting_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    let document = fa_registry::toml::parse(pre_kiting_current_registry_text()?)
        .map_err(|error| invalid(format!("pre-kiting procedure registry: {error}")))?;
    fa_registry::procedures::solvency_v6_document(document)
        .and_then(fa_registry::procedures::intercompany_v2_document)
        .map_err(|error| invalid(format!("retained intercompany registry: {error}")))
}

fn retained_registry_document() -> Result<Vec<u8>, Refusal> {
    let jet =
        fa_registry::procedures::legacy_v1_document_from_text(pre_kiting_current_registry_text()?)
            .and_then(fa_registry::procedures::solvency_v6_document)
            .and_then(fa_registry::procedures::intercompany_v2_document)
            .and_then(fa_registry::procedures::solvency_v5_document)
            .and_then(fa_registry::procedures::lapping_v2_document)
            .map_err(|error| invalid(format!("retained JET registry: {error}")))?;
    let layering = fa_registry::procedures::layering_v2_document(jet)
        .map_err(|error| invalid(format!("retained layering registry: {error}")))?;
    fa_registry::procedures::suspense_v2_document(layering)
        .and_then(fa_registry::procedures::legacy_lookback_document)
        .map(|document| document.canonical_bytes())
        .map_err(|error| invalid(format!("published procedure registry: {error}")))
}

/// Exact canonical closure immediately before the two JET window laws became
/// v2. Other rows and the foundation remain bound, including for certificates
/// of unchanged procedures retained across this registry revision.
#[cfg(test)]
fn retained_registry_digest() -> Result<[u8; 32], Refusal> {
    registry_digest_with_procedures(retained_registry_document()?)
}

fn registry_digest_with_procedures(procedures: Vec<u8>) -> Result<[u8; 32], Refusal> {
    canonical_procedure_closure(&procedures, published_foundations()[0])
}

fn canonical_procedure_closure(procedures: &[u8], foundations: &str) -> Result<[u8; 32], Refusal> {
    let foundations = fa_registry::toml::parse(foundations)
        .map_err(|error| invalid(format!("foundation registry: {error}")))?
        .canonical_bytes();
    Ok(procedure_document_closure(procedures, &foundations))
}

fn procedure_document_closure(procedures: &[u8], foundations: &[u8]) -> [u8; 32] {
    closure_from_leaves(
        &raw_digest(b"fa:registry-canonical-digest:v1", procedures),
        &raw_digest(b"fa:registry-canonical-digest:v1", foundations),
    )
}

fn closure_from_leaves(procedures: &[u8; 32], foundations: &[u8; 32]) -> [u8; 32] {
    let mut closure = Hasher::new();
    closure.update(b"fa:procedure-registry:v2");
    for (name, leaf) in [("procedures", procedures), ("foundations", foundations)] {
        closure.update(name.as_bytes());
        closure.update(&[0]);
        closure.update(leaf);
    }
    closure.finalize().0
}

fn current_jet_v1_digest() -> Result<[u8; 32], Refusal> {
    // Fresh portable v1 runs and their nested report share this build's
    // foundation. Certificates issued on the prior pin keep their own closure.
    static CLOSURE: std::sync::OnceLock<Result<[u8; 32], Refusal>> = std::sync::OnceLock::new();
    CLOSURE
        .get_or_init(|| {
            canonical_procedure_closure(&retained_registry_document()?, PROCEDURE_REGISTRIES[1].1)
        })
        .clone()
}

/// Whether `registry` is the portable JET v1 inventory on this build's
/// foundation or on 1f854205, which certifies those two procedures only.
fn binds_portable_jet_v1(registry: &[u8; 32]) -> Result<bool, Refusal> {
    static RETAINED: std::sync::OnceLock<Result<[u8; 32], Refusal>> = std::sync::OnceLock::new();
    let retained = RETAINED
        .get_or_init(|| {
            canonical_procedure_closure(
                &retained_registry_document()?,
                RETAINED_RELATION_INDEX_FOUNDATION,
            )
        })
        .as_ref()
        .map_err(Clone::clone)?;
    Ok(registry == retained || registry == &current_jet_v1_digest()?)
}

fn portable_jet_v1(procedure: &str, version: u16) -> bool {
    version == 1 && matches!(procedure, "jet.round_amounts" | "jet.period_end_timing")
}

fn published_canonical(registry: &[u8; 32], procedures: &[u8]) -> Result<bool, Refusal> {
    // The historical locks are immutable. Parse and hash them once, even
    // when replay tries several different procedure documents.
    static LEAVES: std::sync::OnceLock<Result<[[u8; 32]; 3], Refusal>> = std::sync::OnceLock::new();
    let leaves = LEAVES
        .get_or_init(|| {
            let [original, fastmcp, rates] = published_foundations();
            let leaf = |text| crate::certificate::canonical_registry_digest("foundations", text);
            Ok([leaf(original)?, leaf(fastmcp)?, leaf(rates)?])
        })
        .as_ref()
        .map_err(Clone::clone)?;
    let procedures = raw_digest(b"fa:registry-canonical-digest:v1", procedures);
    Ok(leaves
        .iter()
        .any(|leaf| registry == &closure_from_leaves(&procedures, leaf)))
}

fn raw_procedure_closure(procedures: &str, foundations: &str) -> [u8; 32] {
    domain_digest(
        b"fa:procedure-registry:v1",
        &[procedures.as_bytes(), foundations.as_bytes()],
    )
}

fn current_procedure_document() -> Result<Vec<u8>, Refusal> {
    fa_registry::toml::parse(PROCEDURE_REGISTRIES[0].1)
        .map(|document| document.canonical_bytes())
        .map_err(|error| invalid(format!("procedure registry: {error}")))
}

/// The full catalog with graph.ponzi_motif v2.
fn declares_ponzi_motif_v2(registry: &[u8; 32]) -> Result<bool, Refusal> {
    Ok(registry == &registry_digest()?
        || issued_on_relation_index(registry, &current_procedure_document()?)?)
}

/// The full catalog with payroll.ghost v3 (before or after graph.ponzi_motif v2).
fn declares_payroll_ghost_v3(registry: &[u8; 32]) -> Result<bool, Refusal> {
    if declares_ponzi_motif_v2(registry)? {
        return Ok(true);
    }
    let before_ponzi_motif = pre_ponzi_motif_registry_document()?.canonical_bytes();
    Ok(registry == &ponzi_motif_v1_registry_digest()?
        || issued_on_relation_index(registry, &before_ponzi_motif)?
        || published_canonical(registry, &before_ponzi_motif)?)
}

/// The full catalog with cash-flow v7, before or after jet.weekend_holiday / payroll.ghost v3.
fn declares_solvency_v7(registry: &[u8; 32]) -> Result<bool, Refusal> {
    if declares_payroll_ghost_v3(registry)? {
        return Ok(true);
    }
    let before_payroll_ghost = pre_payroll_ghost_registry_document()?.canonical_bytes();
    let before_weekend_holiday = pre_weekend_holiday_registry_document()?.canonical_bytes();
    Ok(registry == &payroll_ghost_v2_registry_digest()?
        || issued_on_relation_index(registry, &before_payroll_ghost)?
        || published_canonical(registry, &before_payroll_ghost)?
        || registry == &pre_weekend_holiday_registry_digest()?
        || issued_on_relation_index(registry, &before_weekend_holiday)?
        || published_canonical(registry, &before_weekend_holiday)?)
}

fn declares_intercompany_v3(registry: &[u8; 32]) -> Result<bool, Refusal> {
    if declares_solvency_v7(registry)? {
        return Ok(true);
    }
    let before_order = pre_order_registry_document()?.canonical_bytes();
    Ok(registry == &solvency_v6_registry_digest()?
        || issued_on_relation_index(registry, &before_order)?
        || published_canonical(registry, &before_order)?
        || registry
            == &raw_procedure_closure(pre_order_registry_text()?, published_foundations()[0]))
}

fn declares_kiting(registry: &[u8; 32]) -> Result<bool, Refusal> {
    if declares_intercompany_v3(registry)? {
        return Ok(true);
    }
    let before_intercompany = pre_intercompany_registry_document()?;
    Ok(registry == &intercompany_v2_registry_digest()?
        || issued_on_relation_index(registry, &before_intercompany)?
        || published_canonical(registry, &before_intercompany)?
        || registry
            == &raw_procedure_closure(
                pre_intercompany_registry_text()?,
                published_foundations()[0],
            ))
}

fn registry_digest_for_run(procedure: &str, version: u16) -> Result<[u8; 32], Refusal> {
    if portable_jet_v1(procedure, version) {
        current_jet_v1_digest()
    } else if version == 2 && matches!(procedure, "graph.layering" | "graph.party_layering") {
        registry_digest_with_procedures(layering_v2_registry_document(false)?)
    } else if matches!(
        (procedure, version),
        ("lookback.preferences", 3) | ("lookback.fraudulent_transfer", 1)
    ) {
        registry_digest_with_procedures(legacy_lookback_registry_document()?)
    } else if procedure == "recon.lapping" && version == 2 {
        registry_digest_with_procedures(pre_lapping_registry_document()?.canonical_bytes())
    } else if procedure == "recon.lapping" && version == 3 {
        registry_digest_with_procedures(pre_lapping_metering_registry_document()?.canonical_bytes())
    } else if procedure == "solvency.cash_flow_test" && version == 5 {
        registry_digest_with_procedures(pre_solvency_registry_document()?.canonical_bytes())
    } else if procedure == "solvency.cash_flow_test" && version == 6 {
        solvency_v6_registry_digest()
    } else if procedure == "recon.intercompany" && version == 2 {
        intercompany_v2_registry_digest()
    } else if procedure == "payroll.ghost" && version == 2 {
        payroll_ghost_v2_registry_digest()
    } else if procedure == "graph.ponzi_motif" && version == 1 {
        ponzi_motif_v1_registry_digest()
    } else {
        registry_digest()
    }
}

fn layering_v2_registry_document(legacy_jet: bool) -> Result<Vec<u8>, Refusal> {
    let document = if legacy_jet {
        fa_registry::procedures::legacy_v1_document_from_text(pre_kiting_current_registry_text()?)
            .and_then(fa_registry::procedures::solvency_v6_document)
            .and_then(fa_registry::procedures::intercompany_v2_document)
            .map_err(|error| invalid(format!("retained JET/layering registry: {error}")))?
    } else {
        pre_kiting_registry_document()?
    };
    fa_registry::procedures::solvency_v5_document(document)
        .and_then(fa_registry::procedures::lapping_v2_document)
        .and_then(fa_registry::procedures::layering_v2_document)
        .and_then(fa_registry::procedures::legacy_lookback_document)
        .map(|document| document.canonical_bytes())
        .map_err(|error| invalid(format!("retained layering registry: {error}")))
}

fn legacy_lookback_registry_document() -> Result<Vec<u8>, Refusal> {
    let document = pre_lapping_registry_document()?;
    fa_registry::procedures::legacy_lookback_document(document)
        .map(|document| document.canonical_bytes())
        .map_err(|error| invalid(format!("retained lookback registry: {error}")))
}

fn legacy_lookback_registry_text() -> Result<String, Refusal> {
    fa_registry::procedures::legacy_lookback_registry_text(&pre_lapping_registry_text()?)
        .map_err(|error| invalid(format!("retained raw lookback registry: {error}")))
}

fn pre_lapping_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    let document = pre_solvency_registry_document()?;
    fa_registry::procedures::lapping_v2_document(document)
        .map_err(|error| invalid(format!("retained lapping registry: {error}")))
}

fn pre_lapping_registry_text() -> Result<String, Refusal> {
    fa_registry::procedures::lapping_v2_registry_text(&pre_solvency_registry_text()?)
        .map_err(|error| invalid(format!("retained raw lapping registry: {error}")))
}

/// Version 3's full-width arithmetic with its original certified work counters.
fn pre_lapping_metering_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    let document = pre_solvency_registry_document()?;
    fa_registry::procedures::lapping_v3_document(document)
        .map_err(|error| invalid(format!("retained lapping v3 registry: {error}")))
}

fn pre_lapping_metering_registry_text() -> Result<String, Refusal> {
    fa_registry::procedures::lapping_v3_registry_text(&pre_solvency_registry_text()?)
        .map_err(|error| invalid(format!("retained raw lapping v3 registry: {error}")))
}

fn pre_solvency_registry_document() -> Result<fa_registry::toml::Document, Refusal> {
    let document = pre_kiting_registry_document()?;
    fa_registry::procedures::solvency_v5_document(document)
        .map_err(|error| invalid(format!("retained cash-flow solvency registry: {error}")))
}

fn pre_solvency_registry_text() -> Result<String, Refusal> {
    fa_registry::procedures::solvency_v5_registry_text(pre_kiting_registry_text()?)
        .map_err(|error| invalid(format!("retained raw cash-flow solvency registry: {error}")))
}

/// The v1 raw-text closure, accepted only from certificates retained before
/// fa-t8gk; new certificates never carry it.
#[cfg(test)]
fn legacy_registry_digest() -> [u8; 32] {
    let sources: Vec<&[u8]> = PROCEDURE_REGISTRIES
        .iter()
        .map(|(_, text)| text.as_bytes())
        .collect();
    domain_digest(b"fa:procedure-registry:v1", &sources)
}

/// Preserve the existing raw-text compatibility path across this exact
/// semantic revision. The inverse is restricted to the two complete row
/// prefixes we changed; unknown layouts or versions are never guessed.
fn retained_legacy_registry_text() -> Result<String, Refusal> {
    let lookback = legacy_lookback_registry_text()?;
    let previous = fa_registry::procedures::layering_v2_registry_text(&lookback)
        .map_err(|error| invalid(format!("retained layering registry: {error}")))?;
    let jet = retained_jet_registry_text(&previous)?;
    fa_registry::procedures::suspense_v2_registry_text(&jet)
        .map_err(|error| invalid(format!("published raw procedure registry: {error}")))
}

#[cfg(test)]
fn retained_legacy_registry_digest() -> Result<[u8; 32], Refusal> {
    Ok(raw_procedure_closure(
        &retained_legacy_registry_text()?,
        published_foundations()[0],
    ))
}

fn retained_jet_registry_text(text: &str) -> Result<String, Refusal> {
    let mut procedures = text.to_string();
    for id in ["jet.round_amounts", "jet.period_end_timing"] {
        let current = format!(
            "[[procedure]]\nid = \"{id}\"\nversion = 2\neffective_through = \"optional\"\n"
        );
        if procedures.matches(&current).count() != 1 {
            return Err(invalid(
                "the original raw-text procedure registry is unavailable",
            ));
        }
        let previous = format!("[[procedure]]\nid = \"{id}\"\nversion = 1\n");
        procedures = procedures.replacen(&current, &previous, 1);
    }
    let reconstructed = fa_registry::toml::parse(&procedures)
        .map_err(|error| invalid(format!("retained raw procedure registry: {error}")))?
        .canonical_bytes();
    let expected = fa_registry::procedures::legacy_v1_document_from_text(text)
        .map_err(|error| invalid(format!("retained procedure registry: {error}")))?
        .canonical_bytes();
    if reconstructed != expected {
        return Err(invalid(
            "the retained raw and canonical procedure registries disagree",
        ));
    }
    Ok(procedures)
}

// Epoch order: JET, layering, suspense, preferences, fraudulent transfer,
// lapping, cash-flow solvency.
type ProcedureEpochVersions = (u16, u16, u16, u16, u16, u16, u16);

/// Only these audited pairs of procedure and foundation documents are executable, with
/// algorithm identities checked separately. Mixed epochs are never inferred.
fn registry_versions(registry: &[u8; 32]) -> Result<Option<ProcedureEpochVersions>, Refusal> {
    if declares_solvency_v7(registry)? {
        return Ok(Some((2, 3, 3, 4, 2, 4, 7)));
    }
    if declares_kiting(registry)? {
        return Ok(Some((2, 3, 3, 4, 2, 4, 6)));
    }
    if binds_portable_jet_v1(registry)? {
        return Ok(Some((1, 2, 2, 3, 1, 2, 5)));
    }
    let epochs = [
        (2, 3, 3, 4, 2, 4, 6),
        (2, 3, 3, 4, 2, 4, 5),
        (2, 3, 3, 4, 2, 3, 5),
        (2, 3, 3, 4, 2, 2, 5),
        (2, 3, 3, 3, 1, 2, 5),
        (2, 2, 3, 3, 1, 2, 5),
        (1, 2, 3, 3, 1, 2, 5),
        (1, 2, 2, 3, 1, 2, 5),
    ];
    for (jet, layering, suspense, preference, fraud, lapping, solvency) in epochs {
        let canonical = if solvency == 6 {
            pre_kiting_registry_document()?.canonical_bytes()
        } else if lapping == 4 {
            pre_solvency_registry_document()?.canonical_bytes()
        } else if lapping == 3 {
            pre_lapping_metering_registry_document()?.canonical_bytes()
        } else if preference == 4 {
            pre_lapping_registry_document()?.canonical_bytes()
        } else if suspense == 2 {
            retained_registry_document()?
        } else if layering == 3 {
            legacy_lookback_registry_document()?
        } else {
            layering_v2_registry_document(jet == 1)?
        };
        // The two intervening binaries issued six retained canonical
        // profiles via registry_digest_for_run. Neither produced the complete
        // pre-kiting inventory nor the older JET-v1/layering-v2/suspense-v3 pair.
        let matches = if solvency == 6 || jet == 1 && suspense == 3 {
            registry == &registry_digest_with_procedures(canonical)?
        } else {
            published_canonical(registry, &canonical)?
        };
        if matches {
            return Ok(Some((
                jet, layering, suspense, preference, fraud, lapping, solvency,
            )));
        }
    }
    // Canonical epochs do not depend on the stricter raw-text layout inverse.
    for (jet, layering, suspense, preference, fraud, lapping, solvency) in epochs {
        let raw = if solvency == 6 {
            pre_kiting_registry_text()?.to_owned()
        } else if lapping == 4 {
            pre_solvency_registry_text()?
        } else if lapping == 3 {
            pre_lapping_metering_registry_text()?
        } else if preference == 4 {
            pre_lapping_registry_text()?
        } else if suspense == 2 {
            retained_legacy_registry_text()?
        } else {
            let text = legacy_lookback_registry_text()?;
            let text = if layering == 2 {
                fa_registry::procedures::layering_v2_registry_text(&text)
                    .map_err(|error| invalid(format!("retained layering registry: {error}")))?
            } else {
                text
            };
            if jet == 1 {
                retained_jet_registry_text(&text)?
            } else {
                text
            }
        };
        if registry == &raw_procedure_closure(&raw, published_foundations()[0]) {
            return Ok(Some((
                jet, layering, suspense, preference, fraud, lapping, solvency,
            )));
        }
    }
    Ok(None)
}

fn canonical_registry_document(registry: &[u8; 32]) -> Result<Option<Vec<u8>>, Refusal> {
    let current = current_procedure_document()?;
    if registry == &registry_digest()? || issued_on_relation_index(registry, &current)? {
        return Ok(Some(current));
    }
    let before_ponzi_motif = pre_ponzi_motif_registry_document()?.canonical_bytes();
    if registry == &ponzi_motif_v1_registry_digest()?
        || issued_on_relation_index(registry, &before_ponzi_motif)?
        || published_canonical(registry, &before_ponzi_motif)?
    {
        return Ok(Some(before_ponzi_motif));
    }
    let before_payroll_ghost = pre_payroll_ghost_registry_document()?.canonical_bytes();
    if registry == &payroll_ghost_v2_registry_digest()?
        || issued_on_relation_index(registry, &before_payroll_ghost)?
        || published_canonical(registry, &before_payroll_ghost)?
    {
        return Ok(Some(before_payroll_ghost));
    }
    let before_weekend_holiday = pre_weekend_holiday_registry_document()?.canonical_bytes();
    if registry == &pre_weekend_holiday_registry_digest()?
        || issued_on_relation_index(registry, &before_weekend_holiday)?
        || published_canonical(registry, &before_weekend_holiday)?
    {
        return Ok(Some(before_weekend_holiday));
    }
    let before_order = pre_order_registry_document()?.canonical_bytes();
    if registry == &solvency_v6_registry_digest()?
        || issued_on_relation_index(registry, &before_order)?
        || published_canonical(registry, &before_order)?
    {
        return Ok(Some(before_order));
    }
    let intercompany = pre_intercompany_registry_document()?;
    if registry == &intercompany_v2_registry_digest()?
        || issued_on_relation_index(registry, &intercompany)?
        || published_canonical(registry, &intercompany)?
    {
        return Ok(Some(intercompany));
    }
    let previous = pre_kiting_registry_document()?.canonical_bytes();
    if registry == &canonical_procedure_closure(&previous, published_foundations()[0])? {
        return Ok(Some(previous));
    }
    let solvency = pre_solvency_registry_document()?.canonical_bytes();
    if published_canonical(registry, &solvency)? {
        return Ok(Some(solvency));
    }
    let metering = pre_lapping_metering_registry_document()?.canonical_bytes();
    if published_canonical(registry, &metering)? {
        return Ok(Some(metering));
    }
    let lapping = pre_lapping_registry_document()?.canonical_bytes();
    if published_canonical(registry, &lapping)? {
        return Ok(Some(lapping));
    }
    let lookback = legacy_lookback_registry_document()?;
    if published_canonical(registry, &lookback)? {
        return Ok(Some(lookback));
    }
    let jet = retained_registry_document()?;
    if published_canonical(registry, &jet)? || binds_portable_jet_v1(registry)? {
        return Ok(Some(jet));
    }
    for legacy_jet in [false, true] {
        let document = layering_v2_registry_document(legacy_jet)?;
        let matches = if legacy_jet {
            registry == &canonical_procedure_closure(&document, published_foundations()[0])?
        } else {
            published_canonical(registry, &document)?
        };
        if matches {
            return Ok(Some(document));
        }
    }
    Ok(None)
}
fn approval_statement(at: CommitSeq) -> String {
    format!(
        "MATCH (n:Approval) FOR SYSTEM_TIME AS OF SEQ {} RETURN n,n._fa_payload,n._fa_digest ORDER BY n",
        at.0
    )
}
fn policy() -> GqlQueryPolicy {
    crate::certificate::certified_read_policy()
}
fn raw_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(bytes);
    h.finalize().0
}

fn check_run(run: &ProcedureRun) -> Result<(), Refusal> {
    if run.procedure.is_empty()
        || run.procedure.len() > 128
        || run.version == 0
        || run.evidence.len() > 128
        || run.parameters.len() > 128
        || run.inputs.len() > 16
        || run.findings.len() > MAX_FINDINGS
    {
        return Err(invalid("procedure record exceeds its field bounds"));
    }
    for values in [
        run.parameters
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        run.inputs.iter().map(|(k, _)| k.as_str()).collect(),
    ] {
        if values.iter().any(|k| k.is_empty() || k.len() > 128)
            || values.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(invalid(
                "procedure parameter/input names must be unique and ordered",
            ));
        }
    }
    if run.inputs.iter().any(|(_, v)| v.len() > 256) {
        return Err(invalid("oversized procedure handle"));
    }
    let mut w = Writer::new();
    w.str(&run.procedure).u16(run.version);
    w.list(&run.parameters, |w, (k, v)| {
        w.str(k).i128(*v);
    });
    w.list(&run.inputs, |w, (k, v)| {
        w.str(k).str(v);
    });
    if raw_digest(
        fa_lantern::PARAMETERS_DIGEST_DOMAIN,
        &w.finish().map_err(encode_error)?,
    ) != run.parameters_digest
    {
        return Err(invalid(
            "procedure parameters/handles do not match their digest",
        ));
    }
    let mut previous: Option<(Severity, i128, Vec<Vec<u8>>, &str)> = None;
    let mut finding_bytes = 0usize;
    for finding in &run.findings {
        if finding.procedure != run.procedure
            || finding.version != run.version
            || finding.cites.len() > fa_lantern::MAX_CITES
            || finding.narrative.len() > fa_lantern::MAX_NARRATIVE_BYTES
            || finding.statistic.name.len() > 128
        {
            return Err(invalid(
                "finding identity or field bounds disagree with the run",
            ));
        }
        // Check aggregate size before encoding all findings into a single buffer.
        let bytes = fa_lantern::finding_bytes(finding).map_err(lantern_error)?;
        finding_bytes = finding_bytes
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("finding size overflow"))?;
        if finding_bytes > MAX_OUTPUT {
            return Err(invalid("procedure findings exceed the output bound"));
        }
        let cites = finding
            .cites
            .iter()
            .map(Cite::canonical_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(encode_error)?;
        let current = (
            finding.severity,
            finding.statistic.value,
            cites,
            finding.narrative.as_str(),
        );
        if let Some(prior) = &previous {
            let order = current
                .0
                .cmp(&prior.0)
                .then(current.1.cmp(&prior.1))
                .then_with(|| prior.2.cmp(&current.2))
                .then_with(|| prior.3.cmp(current.3));
            if order.is_gt() {
                return Err(invalid("findings are not in canonical ranking order"));
            }
        }
        previous = Some(current);
    }
    let mut w = Writer::new();
    w.str(&run.procedure)
        .u16(run.version)
        .fixed(&run.parameters_digest)
        .fixed(&run.inputs_digest);
    run.coordinate.encode(&mut w);
    w.list(&run.findings, |w, f| f.encode(w));
    if raw_digest(
        fa_lantern::FINDINGS_DIGEST_DOMAIN,
        &w.finish().map_err(encode_error)?,
    ) != run.findings_digest
    {
        return Err(invalid("procedure findings do not match their digest"));
    }
    if run.decision_card.digest().map_err(encode_error)? != run.decision_card_digest {
        return Err(invalid("procedure decision card digest differs"));
    }
    if !run.findings.is_empty()
        && run
            .coverage
            .as_ref()
            .is_some_and(fa_lantern::ProcedureCoverageReport::is_not_tested)
    {
        return Err(invalid(
            "a procedure run that tested nothing cannot report a finding",
        ));
    }
    Ok(())
}

#[cfg(test)]
fn encode_run(run: &ProcedureRun) -> Result<Vec<u8>, Refusal> {
    encode_run_with_card(run, None)
}

fn encode_run_with_card(
    run: &ProcedureRun,
    threshold_card: Option<(u8, &fa_lantern::RetainedThresholdCard)>,
) -> Result<Vec<u8>, Refusal> {
    check_run(run)?;
    if run.coverage.is_none() && threshold_card.is_some() {
        return Err(invalid(
            "a run that cites a threshold card must state its coverage",
        ));
    }
    let mut w = Writer::new();
    let format = if run.coverage.is_some() {
        PROCEDURE_OUTPUT_FORMAT_V2
    } else {
        PROCEDURE_OUTPUT_FORMAT
    };
    w.bytes(format)
        .str(&run.procedure)
        .u16(run.version)
        .u8(match run.claim {
            Claim::Statistical => 0,
            Claim::Invariant => 1,
        })
        .str(&run.evidence);
    run.coordinate.encode(&mut w);
    w.list(&run.parameters, |w, (k, v)| {
        w.str(k).i128(*v);
    });
    w.list(&run.inputs, |w, (k, v)| {
        w.str(k).str(v);
    });
    w.fixed(&run.parameters_digest)
        .fixed(&run.inputs_digest)
        .u64(run.population)
        .u64(run.work.entries)
        .u64(run.work.legs)
        .u64(run.work.comparisons);
    w.list(&run.findings, |w, f| f.encode(w));
    w.fixed(&run.findings_digest)
        .bytes(&run.decision_card.canonical_bytes().map_err(encode_error)?)
        .fixed(&run.decision_card_digest);
    if let Some(coverage) = &run.coverage {
        match threshold_card {
            Some((doc_kind, card)) => {
                w.u8(1)
                    .u8(doc_kind)
                    .bytes(&card.canonical_bytes().map_err(encode_error)?);
            }
            None => {
                w.u8(0);
            }
        }
        coverage.encode(&mut w);
    }
    let bytes = w.finish().map_err(encode_error)?;
    if bytes.len() > MAX_OUTPUT {
        return Err(invalid("procedure output exceeds 32 MiB"));
    }
    Ok(bytes)
}

#[cfg(test)]
fn decode_run(bytes: &[u8]) -> Result<ProcedureRun, Refusal> {
    decode_run_with_card(bytes).map(|(run, _)| run)
}

fn decode_run_with_card(
    bytes: &[u8],
) -> Result<
    (
        ProcedureRun,
        Option<(u8, fa_lantern::RetainedThresholdCard)>,
    ),
    Refusal,
> {
    if bytes.len() > MAX_OUTPUT {
        return Err(invalid("procedure output exceeds 32 MiB"));
    }
    let read = || -> Result<(ProcedureRun, Option<(u8, fa_lantern::RetainedThresholdCard)>), DecodeError> {
        let mut r = Reader::new(bytes);
        let output_format = r.bytes(64, "procedure output format")?;
        let output_v2 = if output_format == PROCEDURE_OUTPUT_FORMAT {
            false
        } else if output_format == PROCEDURE_OUTPUT_FORMAT_V2 {
            true
        } else {
            return Err(r.invalid("procedure output format"));
        };
        let procedure = r.str(128, "procedure")?.to_string();
        let version = r.u16("procedure version")?;
        let claim = match r.u8("claim")? {
            0 => Claim::Statistical,
            1 => Claim::Invariant,
            t => return Err(r.bad_tag("claim", t)),
        };
        let evidence = r.str(128, "evidence")?.to_string();
        let coordinate = Coordinate {
            book_id: Id128(r.fixed("book")?),
            known_at: CommitSeq(r.u64("known-at")?),
            effective_through: r.opt("effective cutoff", |r| Ok(DateDay(r.i32("day")?)))?,
        };
        let parameters = r.list(128, "parameters", |r| {
            Ok((r.str(128, "parameter")?.to_string(), r.i128("value")?))
        })?;
        let inputs = r.list(16, "inputs", |r| {
            Ok((
                r.str(128, "input")?.to_string(),
                r.str(256, "handle")?.to_string(),
            ))
        })?;
        let parameters_digest = r.fixed("parameter digest")?;
        let inputs_digest = r.fixed("inputs digest")?;
        let population = r.u64("population")?;
        let work = Work {
            entries: r.u64("work entries")?,
            legs: r.u64("work legs")?,
            comparisons: r.u64("work comparisons")?,
        };
        let findings = r.list(MAX_FINDINGS, "findings", |r| {
            let procedure = r.str(128, "finding procedure")?.to_string();
            let version = r.u16("finding version")?;
            let tag = r.u8("severity")?;
            let severity = Severity::from_tag(tag).ok_or_else(|| r.bad_tag("severity", tag))?;
            let statistic = Statistic {
                name: r.str(128, "statistic name")?.to_string(),
                value: r.i128("statistic value")?,
                scale: r.u8("scale")?,
                population: r.u64("statistic population")?,
            };
            let cites = r.list(fa_lantern::MAX_CITES, "citations", Cite::decode)?;
            let narrative = r
                .str(fa_lantern::MAX_NARRATIVE_BYTES, "narrative")?
                .to_string();
            Ok(Finding {
                procedure,
                version,
                severity,
                statistic,
                cites,
                narrative,
            })
        })?;
        let findings_digest = r.fixed("findings digest")?;
        let decision_card = fa_policy::DecisionCard::decode(r.bytes(MAX_NATIVE, "decision card")?)?;
        let decision_card_digest = r.fixed("decision digest")?;
        let (threshold_card, coverage) = if output_v2 {
            let card = r.opt("threshold card presence", |r| {
                let doc_kind = r.u8("threshold card kind")?;
                let card_bytes = r.bytes(MAX_OUTPUT, "threshold card")?;
                Ok((
                    doc_kind,
                    fa_lantern::RetainedThresholdCard::decode(card_bytes)?,
                ))
            })?;
            let coverage = fa_lantern::ProcedureCoverageReport::decode(&mut r, &procedure)?;
            (card, Some(coverage))
        } else {
            (None, None)
        };
        r.finish()?;
        // The measured precision and recall belong to one version at its
        // default parameters, so the status is derived from what this run used.
        let calibration = fa_lantern::CalibrationStatus::for_procedure_with_params(
            &procedure,
            version,
            &parameters,
            None,
        );
        Ok((
            ProcedureRun {
                procedure,
                version,
                claim,
                evidence,
                coordinate,
                parameters,
                inputs,
                parameters_digest,
                inputs_digest,
                population,
                work,
                findings,
                findings_digest,
                decision_card,
                decision_card_digest,
                coverage,
                calibration,
            },
            threshold_card,
        ))
    };
    let (mut run, threshold_card) = read().map_err(decode_error)?;
    if let Some((_, ref card)) = threshold_card {
        card.validate_conformal_integrity()
            .map_err(|e| invalid(format!("threshold card integrity: {e}")))?;
        let cited = card.to_cited().map_err(lantern_error)?;
        if run.decision_card.version != fa_policy::DECISION_CARD_VERSION_V2
            || run.decision_card.cited_threshold_card != Some(cited.card_digest)
        {
            return Err(invalid(
                "calibrated procedure output requires an FADC v2 decision card citing the same threshold card digest",
            ));
        }
        if run.decision_card.chosen.action == fa_policy::CALIBRATED_ACTION_NAME {
            run.calibration = fa_lantern::CalibrationStatus::for_procedure_with_params(
                &run.procedure,
                run.version,
                &run.parameters,
                Some(&cited),
            );
        }
    }
    if encode_run_with_card(
        &run,
        threshold_card.as_ref().map(|(kind, card)| (*kind, card)),
    )?
    .as_slice()
        != bytes
    {
        return Err(invalid("noncanonical procedure output"));
    }
    Ok((run, threshold_card))
}

/// Whether `run` had anything to test, as it states itself. A run from a
/// certificate issued before runs stated it says nothing, and nothing is
/// inferred.
#[must_use]
pub fn coverage_outcome(run: &ProcedureRun) -> fa_journal::ProcedureRunOutcome {
    use fa_journal::ProcedureRunOutcome as Outcome;
    use fa_lantern::CoverageOutcome;
    match run.coverage.as_ref().map(|coverage| &coverage.outcome) {
        None => Outcome::NotRecorded,
        Some(CoverageOutcome::Tested) => Outcome::Tested,
        Some(CoverageOutcome::NotTested { .. }) => Outcome::NotTested,
        Some(CoverageOutcome::PartlyTested { .. }) => Outcome::PartlyTested,
    }
}

impl ProcedureCertificate {
    /// Bind instrument-valued terms to the original recorded REA declarations.
    /// This checks every term in the prefix, including effective-cutoff
    /// exclusions. Declarations can occur in any order within that frontier.
    pub(crate) fn check_offline_source_profile(
        &self,
        journal: &fa_notary::Journal,
    ) -> fa_journal::refusal::Outcome<()> {
        use fa_model::rea::SCHEMA_CHANGE_CREATE_INSTRUMENT;
        use fa_model::valuation::{InlineValuationTerms, ValuationSubject};

        if self.report.procedure != "solvency.balance_sheet_test" {
            return Ok(Ok(()));
        }
        let mut required = BTreeMap::new();
        let mut declaration_leaves = Vec::new();
        for leaf in journal
            .leaves
            .iter()
            .filter(|leaf| leaf.envelope.is_entry() && leaf.envelope.commit_seq <= self.known_at())
        {
            let fa_notary::Record::Entry(entry) = leaf.record()? else {
                continue;
            };
            if matches!(
                &entry.proposal.control,
                Some(fa_model::ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_CREATE_INSTRUMENT,
                    ..
                })
            ) {
                declaration_leaves.push(leaf);
            }
            for (_, bytes) in entry
                .proposal
                .extensions
                .iter()
                .filter(|(tag, _)| *tag == fa_model::entry::VALUATION_ADJUSTMENT_EXTENSION)
            {
                for term in
                    InlineValuationTerms::decode_list(bytes).map_err(fa_model::EntryError::from)?
                {
                    if let ValuationSubject::Instrument {
                        instrument,
                        carrying_account,
                    } = term.subject
                    {
                        let expected = (carrying_account, term.unit);
                        if required
                            .insert(instrument, expected)
                            .is_some_and(|prior| prior != expected)
                        {
                            return Ok(Err(offline_unsupported(
                                "inline instrument valuations specify conflicting carrying accounts or units",
                            )));
                        }
                    }
                }
            }
        }
        if required.is_empty() {
            return Ok(Ok(()));
        }
        let mut found = std::collections::BTreeSet::new();
        for leaf in declaration_leaves {
            let fa_notary::Record::Entry(entry) = leaf.record()? else {
                continue;
            };
            let proposal = &entry.proposal;
            let Some(fa_model::ControlPayload::SchemaChange {
                canonical_bytes, ..
            }) = &proposal.control
            else {
                continue;
            };
            if proposal.class != fa_model::EntryClass::SCHEMA_CONTROL
                || proposal.branch_id != Id128::TRUNK
                || proposal.book_id != self.book_id()
            {
                return Ok(Err(offline_unsupported(
                    "instrument declaration is outside the original trunk schema",
                )));
            }
            let spec = fa_model::InstrumentSpec::decode(canonical_bytes)
                .map_err(fa_model::EntryError::from)?;
            let instrument = fa_model::instrument_vid(self.book_id(), &spec.code);
            if let Some(expected) = required.get(&instrument)
                && (*expected != (spec.mirrors_account, spec.unit) || !found.insert(instrument))
            {
                return Ok(Err(offline_unsupported(
                    "inline instrument valuation requires a unique original CreateInstrument with its carrying account and unit",
                )));
            }
        }
        if required.len() != found.len() {
            return Ok(Err(offline_unsupported(
                "inline instrument valuation lacks its original book-scoped CreateInstrument declaration",
            )));
        }
        Ok(Ok(()))
    }

    /// Independent replay accepts the producer transport's bounded profiles.
    /// Native replay continues to support the wider catalog and legacy hashes.
    pub(crate) fn check_offline_profile(&self) -> Result<(), Refusal> {
        let parameters: Vec<_> = self
            .report
            .parameters
            .iter()
            .map(|(name, value)| (name.as_str(), *value))
            .collect();
        let inputs: Vec<_> = self
            .report
            .inputs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let evidence = fa_notary::report::offline_procedure_profile(
            &self.report.procedure,
            self.report.version,
            self.report.coordinate.effective_through.map(|day| day.0),
            &parameters,
            &inputs,
        );
        let format = if matches!(
            self.report.procedure.as_str(),
            "benford.second_digit"
                | "benford.first_two_digits"
                | "jet.unusual_accounts"
                | "jet.suspense_aging"
                | "aging.inventory"
                | "solvency.balance_sheet_test"
                | "solvency.cash_flow_test"
                | "recon.intercompany"
                | "expense.capitalization"
                | "jet.unusual_preparers"
                | "jet.manual_vs_rule"
                | "jet.large_round_reversals"
                | "reversal.patterns"
                | "events.subsequent"
                | "numbers.relative_size_factor"
                | "numbers.threshold_splitting"
                | "completeness.unrecorded_liabilities"
                | "graph.circular_flows"
                | "graph.layering"
                | "graph.party_circular_flows"
                | "graph.party_layering"
                | "ponzi.net_investment"
        ) {
            EXTENDED_PROCEDURE_CERTIFICATE_FORMAT
        } else {
            PROCEDURE_CERTIFICATE_FORMAT
        };
        if self.format() != format
            || self.report.claim != Claim::Statistical
            || evidence != Some(self.report.evidence.as_str())
        {
            return Err(offline_unsupported(
                "portable profiles are JET round-amount/period-end v1/v2, post-closing, weekend and preparer/manual-origin/round-reversal v1, suspense and inventory aging v3, signed book-basis or account-valued balance-sheet solvency and declared native intercompany coverage v3, expense capitalization v2, period-boundary cutoff v1 and unrecorded-liability v2 with declared document periods, unusual-accounts v2, reversal patterns v2, subsequent events v3, open-item aging v1, exact duplicates and density/relative-size/threshold-splitting v1, graph structuring and two-through-eight-hop round trips v2, account and party circular flows v2 and layering v3, Benford digit profiles v2, posted-principal net investment v5, and LIBR/FIFO/LIFO/pro-rata v2 with their complete parameter inventories; round-amount/period-end v2, suspense and inventory aging v3, signed book-basis or account-valued balance-sheet solvency and intercompany coverage v3 and net investment v5 permit an optional cutoff, aging v1 requires a cutoff, and tracing v2 requires a claim date and canonical account/source handles",
            ));
        }
        let jet = matches!(
            self.report.procedure.as_str(),
            "jet.round_amounts" | "jet.period_end_timing"
        );
        if binds_portable_jet_v1(&self.registry)?
            && !portable_jet_v1(&self.report.procedure, self.report.version)
            || canonical_registry_document(&self.registry)?.is_none()
            || self.report.procedure == "recon.intercompany"
                && !declares_intercompany_v3(&self.registry)?
            || !registry_versions(&self.registry)?
                .is_some_and(|versions| !jet || versions.0 == self.report.version)
        {
            return Err(offline_unsupported(
                "portable procedures require their version's original canonical procedure registry closure; legacy raw-text commitments cannot be substituted",
            ));
        }
        Ok(())
    }

    /// Extend the original native registry closure without substituting a
    /// newer foundation. The policy document lets an independent verifier
    /// derive the policy OID used by the complete decision-card transcript.
    pub(crate) fn offline_registry_documents(
        &self,
        mut native: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        self.check_offline_profile()?;
        let expected = ["account_types", "entry_classes", "units", "foundations"];
        if native.iter().map(|(name, _)| name.as_str()).ne(expected) {
            return Err(offline_unsupported(
                "portable procedures require their complete original four-document native registry closure",
            ));
        }
        let canonical = |name: &str, text: &str| {
            fa_registry::toml::parse(text)
                .map(|document| document.canonical_bytes())
                .map_err(|error| {
                    invalid(format!("embedded registry {name} does not parse: {error}"))
                })
        };
        let procedures = canonical_registry_document(&self.registry)?.ok_or_else(|| {
            offline_unsupported("portable procedure registry content is unavailable")
        })?;
        if procedure_document_closure(&procedures, &native[3].1) != self.registry {
            return Err(offline_unsupported(
                "the native source and procedure certificate require different foundation registries",
            ));
        }
        native.push(("procedures".into(), procedures));
        native.push((
            "sod_policy".into(),
            canonical(
                "sod_policy",
                include_str!("../../../registries/sod_policy.toml"),
            )?,
        ));
        Ok(native)
    }

    #[must_use]
    pub fn source_certificate(&self) -> &ReportCertificate {
        &self.source
    }
    #[must_use]
    pub fn report(&self) -> &ProcedureRun {
        &self.report
    }
    #[must_use]
    pub fn output(&self) -> &[u8] {
        &self.output
    }
    #[must_use]
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
    #[must_use]
    pub fn producer(&self) -> VId {
        self.producer
    }
    #[must_use]
    pub fn capability_commitment(&self) -> &[u8; 32] {
        &self.capability_commitment
    }
    /// Original procedures use v1. Extended procedures carry six additional
    /// native population witnesses and use v2. Bank drift uses its complete v3
    /// native populations and relations. Kiting additionally binds source
    /// custody in v4; no earlier format is auto-upgraded.
    #[must_use]
    pub fn format(&self) -> &'static [u8] {
        if kiting::supported(&self.report.procedure, self.report.version) {
            kiting::FORMAT
        } else if bank::supported(&self.report.procedure, self.report.version) {
            bank::FORMAT
        } else if self.extended_inputs.is_empty() {
            PROCEDURE_CERTIFICATE_FORMAT
        } else {
            extended::FORMAT
        }
    }
    #[must_use]
    pub fn supplemental_inputs(&self) -> &[NativeResultCertificate] {
        &self.extended_inputs
    }
    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.source.known_at
    }
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.source.book_id
    }

    fn body(&self) -> Result<Vec<u8>, Refusal> {
        if self.source.branch_id != Id128::TRUNK
            || self.source.time_selection.is_some()
            || self.source.selection != (ReportSelection::OpenItems { account: None })
            || self.report.coordinate.book_id != self.source.book_id
            || self.report.coordinate.known_at != self.source.known_at
        {
            return Err(invalid(
                "procedure and complete native source coordinates disagree",
            ));
        }
        if kiting::supported(&self.report.procedure, self.report.version) {
            kiting::validate(self)?;
        } else if bank::supported(&self.report.procedure, self.report.version) {
            bank::validate(self)?;
        } else {
            extended::validate(self)?;
        }
        let source = self.source.canonical_bytes().map_err(encode_error)?;
        ReportCertificate::decode(&source)?;
        let native = self.approvals.canonical_bytes();
        let basis = self
            .source
            .inputs
            .first()
            .ok_or_else(|| invalid("missing native source"))?;
        if native.len() > MAX_NATIVE
            || self.approvals.statement != approval_statement(self.known_at())
            || self.approvals.plan.snapshot_seq != self.known_at()
            || self.approvals.snapshot_identity != basis.snapshot_identity
            || self.approvals.database_identity != basis.database_identity
        {
            return Err(invalid(
                "approval read is not the same certified native snapshot",
            ));
        }
        if encode_run_with_card(
            &self.report,
            self.threshold_card
                .as_ref()
                .map(|(kind, card)| (*kind, card)),
        )? != self.output
        {
            return Err(invalid("procedure output record differs"));
        }
        let supplementary = if self.extended_inputs.is_empty() {
            0
        } else {
            4 + self
                .extended_inputs
                .iter()
                .map(|input| 4 + input.canonical_bytes().len())
                .sum::<usize>()
        };
        let total = source
            .len()
            .checked_add(native.len())
            .and_then(|n| n.checked_add(self.output.len()))
            .and_then(|n| {
                n.checked_add(4 + self.format().len() + 4 * 3 + 32 * 3 + 16 + supplementary)
            })
            .ok_or_else(|| invalid("procedure certificate length overflow"))?;
        if total > MAX_PROCEDURE_CERTIFICATE_BYTES {
            return Err(invalid("procedure certificate exceeds 64 MiB"));
        }
        let mut w = Writer::with_capacity(total);
        w.bytes(self.format()).bytes(&source).bytes(&native);
        if !self.extended_inputs.is_empty() {
            w.list(&self.extended_inputs, |w, input| {
                w.bytes(&input.canonical_bytes());
            });
        }
        w.fixed(&self.registry)
            .u128(self.producer.0)
            .fixed(&self.capability_commitment)
            .bytes(&self.output);
        w.finish().map_err(encode_error)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut bytes = self.body()?;
        if domain_digest(CERTIFICATE_DOMAIN, &[&bytes]) != self.digest {
            return Err(invalid("procedure certificate digest differs"));
        }
        bytes.extend_from_slice(&self.digest);
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() > MAX_PROCEDURE_CERTIFICATE_BYTES {
            return Err(invalid("procedure certificate exceeds 64 MiB"));
        }
        let mut r = Reader::new(bytes);
        let format = r
            .bytes(64, "procedure certificate format")
            .map_err(decode_error)?;
        if format != PROCEDURE_CERTIFICATE_FORMAT
            && format != extended::FORMAT
            && format != bank::FORMAT
            && format != kiting::FORMAT
        {
            return Err(invalid("unsupported procedure certificate version"));
        }
        let source = ReportCertificate::decode(
            r.bytes(MAX_PROCEDURE_CERTIFICATE_BYTES, "native source")
                .map_err(decode_error)?,
        )?;
        let approvals = NativeResultCertificate::decode(
            r.bytes(MAX_NATIVE, "approval source")
                .map_err(decode_error)?,
        )
        .map_err(|_| invalid("malformed native approval source"))?;
        let mut extended_inputs = Vec::new();
        if format == extended::FORMAT || format == bank::FORMAT || format == kiting::FORMAT {
            let required = if format == kiting::FORMAT {
                kiting::COUNT
            } else if format == bank::FORMAT {
                bank::COUNT
            } else {
                extended::COUNT
            };
            let count = r
                .count(required, "extended native inputs")
                .map_err(decode_error)?;
            if count != required {
                return Err(invalid("incomplete extended native input closure"));
            }
            for _ in 0..count {
                extended_inputs.push(
                    NativeResultCertificate::decode(
                        r.bytes(MAX_NATIVE, "extended native source")
                            .map_err(decode_error)?,
                    )
                    .map_err(|_| invalid("malformed extended native input"))?,
                );
            }
        }
        let registry = r.fixed("registry").map_err(decode_error)?;
        let producer = VId(r.u128("producer").map_err(decode_error)?);
        let capability_commitment = r.fixed("capability commitment").map_err(decode_error)?;
        let output = r
            .bytes(MAX_OUTPUT, "procedure output")
            .map_err(decode_error)?
            .to_vec();
        let (report, threshold_card) = decode_run_with_card(&output)?;
        let digest = r.fixed("certificate digest").map_err(decode_error)?;
        r.finish().map_err(decode_error)?;
        let certificate = Self {
            source,
            approvals,
            extended_inputs,
            registry,
            producer,
            capability_commitment,
            report,
            threshold_card,
            output,
            digest,
        };
        if certificate.canonical_bytes()?.as_slice() != bytes {
            return Err(invalid("noncanonical procedure certificate"));
        }
        Ok(certificate)
    }
    /// Run the certified procedure over `snapshot` under the rule its output
    /// was written by, so that like is compared with like: a run certified
    /// before coverage was recorded is not held to its record requirements.
    fn rerun(
        &self,
        snapshot: &Snapshot,
        book: &fa_journal::BookContext,
        procedure: &dyn fa_lantern::Procedure,
        cx: &PurposeContexts,
    ) -> Result<(ProcedureRun, fa_lantern::ProcedureDetail), fa_lantern::LanternError> {
        if self.report.coverage.is_none() {
            return fa_lantern::replay_without_coverage(
                snapshot,
                book,
                procedure,
                Some(&cx.query()),
            );
        }
        fa_lantern::run_over_with_threshold_card(
            snapshot,
            book,
            procedure,
            None,
            Some(&cx.query()),
            self.threshold_card.as_ref().map(|(_, card)| card),
        )
    }
    fn request(&self) -> Result<ProcedureRequest, Refusal> {
        if !supported(&self.report.procedure, self.report.version)
            && !RETAINED_ORIGINAL_CLOSURES
                .contains(&(self.report.procedure.as_str(), self.report.version))
            && !extended::has_retained_closure(&self.report.procedure, self.report.version)
            && !bank::supported(&self.report.procedure, self.report.version)
            && !kiting::supported(&self.report.procedure, self.report.version)
        {
            return Err(invalid(
                "this procedure version has no complete registered native certificate closure",
            ));
        }
        let current = registry_digest()?;
        if binds_portable_jet_v1(&self.registry)?
            && !portable_jet_v1(&self.report.procedure, self.report.version)
        {
            return Err(invalid(
                "this foundation-bound JET v1 profile does not certify the requested procedure",
            ));
        }
        if self.report.procedure == kiting::PROCEDURE && !declares_kiting(&self.registry)? {
            return Err(invalid(
                "the retained procedure registry does not declare graph.kiting",
            ));
        }
        let Some((
            jet_version,
            layering_version,
            suspense_version,
            preference_version,
            fraud_version,
            lapping_version,
            solvency_version,
        )) = registry_versions(&self.registry)?
        else {
            return Err(crate::certificate::registry_unavailable(
                "procedure certificate",
                &self.registry,
                &current,
                PROCEDURE_REGISTRIES,
            ));
        };
        let declared_version = match self.report.procedure.as_str() {
            "jet.round_amounts" | "jet.period_end_timing" => Some(jet_version),
            "graph.layering" | "graph.party_layering" => Some(layering_version),
            "jet.suspense_aging" => Some(suspense_version),
            "lookback.preferences" => Some(preference_version),
            "lookback.fraudulent_transfer" => Some(fraud_version),
            "recon.lapping" => Some(lapping_version),
            "solvency.cash_flow_test" => Some(solvency_version),
            "recon.intercompany" => Some(if declares_intercompany_v3(&self.registry)? {
                3
            } else {
                2
            }),
            "payroll.ghost" => Some(if declares_payroll_ghost_v3(&self.registry)? {
                3
            } else {
                2
            }),
            "graph.ponzi_motif" => Some(if declares_ponzi_motif_v2(&self.registry)? {
                2
            } else {
                1
            }),
            _ => None,
        };
        if declared_version.is_some_and(|version| version != self.report.version) {
            return Err(invalid(
                "procedure registry does not declare this algorithm version",
            ));
        }
        // Preserve the certificate identity refusal for a retired algorithm
        // before resolving the selected version's parameter defaults.
        let row = fa_lantern::bind_version(&self.report.procedure, self.report.version).map_err(
            |error| match error {
                fa_lantern::LanternError::Version { .. } => {
                    invalid("procedure identity, claim, evidence or full parameter set has changed")
                }
                other => lantern_error(other),
            },
        )?;
        let mut request = ProcedureRequest {
            procedure: self.report.procedure.clone(),
            version: Some(row.version),
            parameters: Params::for_version(&self.report.procedure, Some(row.version))
                .map_err(lantern_error)?,
            inputs: catalog::Inputs::default(),
            known_at: Some(self.known_at()),
            effective_through: self.report.coordinate.effective_through,
            budget: None,
        };
        if row.version != self.report.version
            || row.claim != self.report.claim
            || row.evidence != self.report.evidence
            || request
                .parameters
                .values()
                .iter()
                .map(|(k, _)| k)
                .collect::<Vec<_>>()
                != self
                    .report
                    .parameters
                    .iter()
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>()
        {
            return Err(invalid(
                "procedure identity, claim, evidence or full parameter set has changed",
            ));
        }
        for (name, value) in &self.report.parameters {
            request.parameters = request
                .parameters
                .set(name, *value)
                .map_err(lantern_error)?;
        }
        for (name, value) in &self.report.inputs {
            if value.len() != 32
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(invalid("noncanonical procedure handle"));
            }
            let id = VId(u128::from_str_radix(value, 16).map_err(|_| invalid("procedure handle"))?);
            match name.as_str() {
                "account" => request.inputs.account = Some(id),
                "source" => request.inputs.source = Some(id),
                _ => return Err(invalid("unsupported procedure input")),
            }
        }
        let built = request.build().map_err(lantern_error)?;
        if built.inputs() != self.report.inputs {
            return Err(invalid("procedure declared handles differ"));
        }
        Ok(request)
    }
}

fn authorize<V: Vfs + Clone, B: Vfs + Clone>(
    book: &AsyncBook<V, B>,
    cx: &PurposeContexts,
    principal: VId,
    capability: &Capability,
    produce: bool,
    procedure: &str,
) -> Outcome<()> {
    let reconcile = matches!(procedure, bank::PROCEDURE | kiting::PROCEDURE);
    if let Err(denial) = fa_policy::admit_read(capability, principal, book.context().book_id)
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| {
            if reconcile {
                fa_policy::require(
                    capability,
                    Op::Reconcile,
                    "reading bank reconciliation procedures",
                )
            } else {
                Ok(())
            }
        })
        .and_then(|()| {
            if procedure == kiting::PROCEDURE {
                fa_policy::require(
                    capability,
                    Op::Privileged,
                    "replaying complete bank statement evidence for graph.kiting",
                )
            } else {
                Ok(())
            }
        })
        .and_then(|()| {
            if produce {
                fa_policy::require(capability, Op::Produce, "certifying a procedure")
            } else {
                Ok(())
            }
        })
    {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    book.query(cx, |db, context| {
        let head = db.frontier().map_err(KernelError::from)?;
        if let Err(denial) = fa_policy::current(capability, head) {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        Ok(fa_journal::policy::capability_admitted(
            db, context, capability,
        )?)
    })
}

/// Approval objects are immutable, outside the posting Entry accumulator.
/// Each visible version must already exist at its earliest cited entry,
/// bind every citation to the same proposal and remain unchanged at HEAD.
fn unchanged_approvals<V: Vfs + Clone>(db: &Database<V>, snapshot: &Snapshot) -> Outcome<()> {
    use fa_journal::rows::bytes;
    let head = db.frontier().map_err(KernelError::from)?;
    let mut bindings = BTreeMap::new();
    for entry in &snapshot.entries {
        for cited in &entry.entry.approvals {
            let (digest, first_use) = bindings
                .entry(cited.approval_vid)
                .or_insert((cited.approved_digest, entry.recorded_at));
            if *digest != cited.approved_digest {
                return Ok(Err(invalid(
                    "entries disagree on a cited approval's proposal digest",
                )));
            }
            *first_use = (*first_use).min(entry.recorded_at);
        }
    }
    for (vid, (approved_digest, first_use)) in bindings {
        let Some(old) = fa_journal::op_witness::vertex_at(db, vid, snapshot.coordinate.known_at)
            .map_err(KernelError::from)?
        else {
            return Ok(Err(invalid("historical procedure approval is missing")));
        };
        let old_payload = bytes(&old, property::FA_PAYLOAD, "approval payload")?;
        let old_digest = bytes(&old, property::FA_DIGEST, "approval digest")?;
        let approval = fa_policy::Approval::decode(&old_payload)
            .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
        let digest = approval
            .digest()
            .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
        if !old.labels.contains(&label::APPROVAL)
            || old.created_at > first_use
            || approval.book_id != snapshot.coordinate.book_id
            || old_digest.as_slice() != digest
            || approval.approved_proposal_digest != approved_digest
            || fa_journal::policy::approval_vid(
                approval.book_id,
                approval.principal,
                &approval.approved_proposal_digest,
                approval.security_policy_epoch,
            ) != vid
        {
            return Ok(Err(invalid(
                "a procedure approval was rebound or rewritten",
            )));
        }
        if snapshot.coordinate.known_at != head {
            match fa_journal::op_witness::vertex_at(db, vid, head).map_err(KernelError::from)? {
                None => return Ok(Err(invalid("procedure approval was retired"))),
                Some(now) if now != old => {
                    return Ok(Err(invalid(
                        "a procedure approval was rebound or rewritten",
                    )));
                }
                Some(_) => {}
            }
        }
    }
    Ok(Ok(()))
}

/// Authenticate that a cited split-conformal [`fa_lantern::RetainedThresholdCard`]
/// was retained in this book as a document at or before `known_at` via its
/// immutable `ImportReceipt` (custody index 0; `fa-r8zg.20` item 5).
fn verify_threshold_card_retained<V: Vfs + Clone>(
    db: &Database<V>,
    book: &fa_journal::BookContext,
    known_at: CommitSeq,
    doc_kind: u8,
    card: &fa_lantern::RetainedThresholdCard,
) -> Outcome<()> {
    let card_bytes = card
        .canonical_bytes()
        .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
    let commitment = fa_journal::evidence::doc_commit(doc_kind, &card_bytes);
    let oid = fa_journal::evidence::document_oid(book.book_id, &commitment);
    let intake_vid = fa_journal::custody::custody_vid(book.book_id, &oid, 0);
    let Some(row) =
        fa_journal::op_witness::vertex_at(db, intake_vid, known_at).map_err(KernelError::from)?
    else {
        return Ok(Err(invalid(
            "cited threshold card has no retained ImportReceipt at known-at",
        )));
    };
    let payload = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "threshold card receipt")?;
    let digest =
        fa_journal::rows::bytes(&row, property::FA_DIGEST, "threshold card receipt digest")?;
    let event = fa_journal::custody::CustodyEvent::decode(&payload).map_err(BookError::Kernel)?;
    let event_digest = event.digest().map_err(BookError::Kernel)?;
    if !row.labels.contains(&label::IMPORT_RECEIPT)
        || digest.as_slice() != event_digest
        || event.book_id != book.book_id
        || event.document_oid != oid
        || event.index != 0
        || !matches!(
            event.body,
            fa_journal::custody::CustodyBody::Receipt {
                digest_at_receipt,
                ..
            } if digest_at_receipt == commitment
        )
    {
        return Ok(Err(invalid(
            "cited threshold card intake receipt does not match its document commitment",
        )));
    }
    Ok(Ok(()))
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Bound native cutoff export to the calendar facts actually disclosed in
    /// the original prefix. Native replay may generate an undeclared year from
    /// BookSpec; this portable format does not authenticate that generator.
    pub(crate) fn check_offline_procedure_periods(
        &self,
        cx: &PurposeContexts,
        certificate: &ProcedureCertificate,
        journal: &fa_notary::Journal,
    ) -> Outcome<()> {
        let unrecorded = certificate.report.procedure == "completeness.unrecorded_liabilities";
        if certificate.report.procedure != "cutoff.period_boundary" && !unrecorded {
            return Ok(Ok(()));
        }
        self.query(cx, |db, book| {
            use fa_journal::period_creation::{PeriodCreation, SCHEMA_CHANGE_CREATE_PERIODS};
            use fa_model::ControlPayload;
            use fa_time::PeriodKind;

            let known_at = certificate.known_at();
            let snapshot = Snapshot::read(db, &cx.query(), book, Some(known_at), None)?;
            let mut declared = BTreeMap::new();
            for leaf in journal.leaves.iter().filter(|leaf| {
                leaf.envelope.is_entry() && leaf.envelope.commit_seq <= known_at
            }) {
                let fa_notary::Record::Entry(entry) = leaf.record()? else {
                    continue;
                };
                let Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_CREATE_PERIODS,
                    canonical_bytes,
                }) = &entry.proposal.control
                else {
                    continue;
                };
                let creation = PeriodCreation::decode(canonical_bytes)?;
                if creation.calendar != book.calendar.id {
                    return Ok(Err(offline_unsupported(
                        "cutoff period declaration names a different calendar",
                    )));
                }
                for (period, _) in creation.periods {
                    if period.fiscal_year != creation.fiscal_year
                        || declared.insert(period.code.clone(), period).is_some()
                    {
                        return Ok(Err(offline_unsupported(
                            "cutoff period declarations are duplicated or cross fiscal years",
                        )));
                    }
                }
            }
            for entry in snapshot.live_postings()? {
                let proposal = &entry.entry.proposal;
                let Some(date) = proposal.document_date else {
                    continue;
                };
                // This screen never resolves contemporaneous or future
                // documents, so their undeclared years are not dependencies.
                if unrecorded && date >= proposal.effective_date {
                    continue;
                }
                let normal = snapshot.document_period_of(book, date, None)?;
                let missing = || {
                    Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        exit::REFUSAL,
                        format!(
                            "cutoff document date {date} requires authenticated period {} at known-at {}",
                            normal.code, known_at.0
                        ),
                        "plan §7.3/11.1/13.3 (document-period resolution must use authenticated declarations at the original frontier)",
                        format!(
                            "run fa period create --fiscal-year {} for this book, then create a fresh {} certificate at the updated known-at; later declarations cannot repair this historical certificate, which remains replayable in its original book",
                            normal.fiscal_year, certificate.report.procedure
                        ),
                    )
                };
                let mut covering = declared.values().filter(|period| {
                    matches!(period.kind, PeriodKind::Normal | PeriodKind::Historical)
                        && period.contains(date)
                });
                let Some(covered) = covering.next() else {
                    return Ok(Err(missing()));
                };
                if covering.next().is_some()
                    || covered.code != normal.code
                    || covered.fiscal_year != normal.fiscal_year
                    || covered.start != normal.start
                    || covered.end != normal.end
                {
                    return Ok(Err(offline_unsupported(
                        "cutoff document date has ambiguous or inconsistent authenticated normal periods",
                    )));
                }
                let expected = snapshot.document_period_of(
                    book,
                    date,
                    proposal.effective_period.as_ref().map(|period| period.code.as_str()),
                )?;
                let Some(actual) = declared.get(&expected.code) else {
                    return Ok(Err(missing()));
                };
                if actual.fiscal_year != covered.fiscal_year
                    || actual.fiscal_year != expected.fiscal_year
                    || actual.start != expected.start
                    || actual.end != expected.end
                    || !actual.contains(date)
                    || (actual.kind != expected.kind
                        && !(actual.kind == PeriodKind::Historical
                            && expected.kind == PeriodKind::Normal))
                {
                    return Ok(Err(offline_unsupported(
                        "cutoff document-period discriminator differs from its authenticated fiscal year or date interval",
                    )));
                }
            }
            Ok(Ok(()))
        })
    }

    /// Hydrate the native history needed by a procedure only after current
    /// admission. Bank drift needs the original birth and correction history
    /// even when its output selects HEAD. No accounting record is published.
    pub async fn prepare_procedure_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        procedure: &str,
        produce: bool,
    ) -> Outcome<()> {
        let reconcile = matches!(procedure, bank::PROCEDURE | kiting::PROCEDURE);
        if let Err(refusal) = authorize(self, cx, principal, capability, produce, procedure)? {
            return Ok(Err(refusal));
        }
        if reconcile
            && let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await?
        {
            return Ok(Err(refusal));
        }
        authorize(self, cx, principal, capability, produce, procedure)
    }

    /// Run with explicit current authority and admitted history hydration.
    /// Unlike certification, execution requires no Produce grant. The original
    /// capability-free runner cannot manufacture native bank reconciliation
    /// inputs and continues to refuse that procedure.
    pub async fn run_procedure_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
    ) -> Outcome<ProcedureRun> {
        self.run_procedure_with_history_and_threshold_card(cx, principal, capability, request, None)
            .await
    }

    /// Like [`Self::run_procedure_with_history`], optionally citing a retained
    /// split-conformal [`fa_lantern::RetainedThresholdCard`] (`fa-r8zg.20`).
    pub async fn run_procedure_with_history_and_threshold_card(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
        threshold_card: Option<&fa_lantern::RetainedThresholdCard>,
    ) -> Outcome<ProcedureRun> {
        if let Err(refusal) = self
            .prepare_procedure_history(cx, principal, capability, &request.procedure, false)
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, request.known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        let built = match request.build() {
            Ok(procedure) => procedure,
            Err(error) => return Ok(Err(lantern_error(error))),
        };
        let row = fa_lantern::bind_version(built.id(), built.version())?;
        for (name, present) in [
            ("account", request.inputs.account.is_some()),
            ("source", request.inputs.source.is_some()),
        ] {
            if present != row.inputs.iter().any(|input| input.name == name) {
                return Ok(Err(invalid(
                    "procedure handles must exactly match its declared inputs",
                )));
            }
        }
        let reconcile = request.procedure == bank::PROCEDURE;
        let prepared = if request.procedure == kiting::PROCEDURE {
            match self
                .prepare_kiting_inputs(cx, capability, request.known_at)
                .await?
            {
                Ok(inputs) => Some(inputs),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        let known_at = prepared
            .as_ref()
            .map(crate::bank::PreparedBankTransfers::known_at)
            .or(request.known_at);
        let result = self.query(cx, |db, book| {
            let mut snapshot =
                Snapshot::read(db, &cx.query(), book, known_at, request.effective_through)?;
            if reconcile
                && let Err(refusal) = bank::populate(db, cx, book, capability, &mut snapshot)?
            {
                return Ok(Err(refusal));
            }
            if request.procedure == kiting::PROCEDURE
                && let Err(refusal) = kiting::populate(prepared.as_ref(), &mut snapshot)
            {
                return Ok(Err(refusal));
            }
            let (run, _) = fa_lantern::run_over_with_threshold_card(
                &snapshot,
                book,
                built.as_ref(),
                request.budget,
                Some(&cx.query()),
                threshold_card,
            )?;
            Ok(Ok(run))
        })?;
        if let Err(refusal) = authorize(self, cx, principal, capability, false, &request.procedure)?
        {
            return Ok(Err(refusal));
        }
        Ok(result)
    }

    /// Create a certificate from a cold or resident book. Read, Reconcile for
    /// bank inputs, and Produce all precede native history hydration.
    pub async fn certify_procedure_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
    ) -> Outcome<CertifiedProcedure> {
        self.certify_procedure_with_history_and_threshold_card(
            cx, principal, capability, request, None,
        )
        .await
    }

    /// Like [`Self::certify_procedure_with_history`], optionally binding a
    /// retained split-conformal [`fa_lantern::RetainedThresholdCard`] in
    /// `fa:procedure-output:v2` (`fa-r8zg.20` item 5).
    pub async fn certify_procedure_with_history_and_threshold_card(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
        threshold_card: Option<(u8, &fa_lantern::RetainedThresholdCard)>,
    ) -> Outcome<CertifiedProcedure> {
        if let Err(refusal) = self
            .prepare_procedure_history(cx, principal, capability, &request.procedure, true)
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, request.known_at)
            .await?
        {
            return Ok(Err(refusal));
        }
        if request.procedure == kiting::PROCEDURE {
            let prepared = match self
                .prepare_kiting_inputs(cx, capability, request.known_at)
                .await?
            {
                Ok(inputs) => inputs,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let mut pinned = request.clone();
            pinned.known_at = Some(prepared.known_at());
            self.certify_procedure_prepared(
                cx,
                principal,
                capability,
                &pinned,
                Some(&prepared),
                threshold_card,
            )
        } else {
            self.certify_procedure_prepared(
                cx,
                principal,
                capability,
                request,
                None,
                threshold_card,
            )
        }
    }

    /// Replay the saved coordinate after loading authenticated native history.
    /// Saved producer fields never supply current Reconcile authority.
    pub async fn replay_procedure_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
    ) -> Outcome<ProcedureRun> {
        if let Err(refusal) = self
            .prepare_procedure_history(
                cx,
                principal,
                capability,
                &certificate.report.procedure,
                false,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, Some(certificate.known_at()))
            .await?
        {
            return Ok(Err(refusal));
        }
        let prepared = if certificate.report.procedure == kiting::PROCEDURE {
            match self
                .prepare_kiting_inputs(cx, capability, Some(certificate.known_at()))
                .await?
            {
                Ok(inputs) => Some(inputs),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        Ok(self
            .replay_procedure_prepared(cx, principal, capability, certificate, prepared.as_ref())?
            .map(|(report, _)| report))
    }

    /// Check freshness from a cold or resident book. Current Read and any bank
    /// Reconcile authority precede history hydration; saved producer fields
    /// supply neither. The retained certificate is replayed before reading the
    /// current result, and no accounting record or certificate is published.
    pub async fn procedure_certificate_status_with_history(
        &mut self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
    ) -> Outcome<ProcedureCertificateStatus> {
        if let Err(refusal) = self
            .prepare_procedure_history(
                cx,
                principal,
                capability,
                &certificate.report.procedure,
                false,
            )
            .await?
        {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = self
            .prepare_report_history(cx, principal, capability, Some(certificate.known_at()))
            .await?
        {
            return Ok(Err(refusal));
        }
        let (original_sources, current_sources) =
            if certificate.report.procedure == kiting::PROCEDURE {
                let original = match self
                    .prepare_kiting_inputs(cx, capability, Some(certificate.known_at()))
                    .await?
                {
                    Ok(inputs) => inputs,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let current = match self.prepare_kiting_inputs(cx, capability, None).await? {
                    Ok(inputs) => inputs,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                (Some(original), Some(current))
            } else {
                (None, None)
            };
        self.procedure_certificate_status_prepared(
            cx,
            principal,
            capability,
            certificate,
            original_sources.as_ref(),
            current_sources.as_ref(),
        )
    }

    /// Replay the complete historical run, then execute its exact registered
    /// method, parameters, handles and effective cutoff at one current head.
    /// Read is sufficient; bank procedures additionally require Reconcile.
    /// Kiting's original-source replay also requires Privileged and uses the
    /// mutable `with_history` entrypoint.
    ///
    /// Unlike monetary report freshness, this compares the run itself rather
    /// than attributing changes to later posting entries: parties, approvals,
    /// attestations and bank decisions can also change analytical results.
    pub fn procedure_certificate_status(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
    ) -> Outcome<ProcedureCertificateStatus> {
        self.procedure_certificate_status_prepared(
            cx,
            principal,
            capability,
            certificate,
            None,
            None,
        )
    }

    fn procedure_certificate_status_prepared(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
        original_sources: Option<&crate::bank::PreparedBankTransfers>,
        current_sources: Option<&crate::bank::PreparedBankTransfers>,
    ) -> Outcome<ProcedureCertificateStatus> {
        let original = match self.replay_procedure_prepared(
            cx,
            principal,
            capability,
            certificate,
            original_sources,
        )? {
            Ok((report, _)) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let request = match certificate.request() {
            Ok(request) => request,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let built = request.build()?;
        let bank_procedure = request.procedure == bank::PROCEDURE;
        let result = self.query(cx, |db, book| {
            let known_at = current_sources.map(crate::bank::PreparedBankTransfers::known_at);
            let mut snapshot =
                Snapshot::read(db, &cx.query(), book, known_at, request.effective_through)?;
            if bank_procedure
                && let Err(refusal) = bank::populate(db, cx, book, capability, &mut snapshot)?
            {
                return Ok(Err(refusal));
            }
            if request.procedure == kiting::PROCEDURE
                && let Err(refusal) = kiting::populate(current_sources, &mut snapshot)
            {
                return Ok(Err(refusal));
            }
            if extended::supported(&original.procedure, original.version)
                && let Err(refusal) = extended::unchanged_attestations(db, cx, &snapshot)?
            {
                return Ok(Err(refusal));
            }
            if let Err(refusal) = unchanged_approvals(db, &snapshot)? {
                return Ok(Err(refusal));
            }
            let (report, _) = certificate.rerun(&snapshot, book, built.as_ref(), cx)?;
            Ok(Ok(report))
        })?;
        if let Err(refusal) = authorize(self, cx, principal, capability, false, &request.procedure)?
        {
            return Ok(Err(refusal));
        }
        let current = match result {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        cx.query().checkpoint().map_err(BookError::Context)?;
        let checked_at = current.coordinate.known_at;
        // Both commitments include the recorded frontier, so a certificate
        // retention alone changes them. Historical replay above has already
        // authenticated the original inputs. Compare every other run field,
        // including the whole-snapshot population and policy evidence; never
        // replace the returned current run's own commitments with old ones.
        let mut normalized = current.clone();
        normalized.coordinate.known_at = original.coordinate.known_at;
        normalized.inputs_digest = original.inputs_digest;
        normalized.findings_digest = original.findings_digest;
        if original.decision_card.version == fa_policy::DECISION_CARD_VERSION_V1 {
            let policy_oid = fa_policy::Steward::embedded()
                .map_err(|e| BookError::Kernel(KernelError::Corrupt(e.to_string())))?
                .policy_oid;
            let v1_card = fa_policy::decide_lantern_threshold_v1(
                Some(policy_oid),
                policy_oid,
                &normalized.procedure,
                normalized.version,
                &normalized.parameters,
                normalized.population,
            );
            normalized.decision_card_digest = v1_card
                .digest()
                .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
            normalized.decision_card = v1_card;
        }
        // The run hash also includes its coordinate. Compare the complete
        // paired bank sources independently before normalizing that hash, so
        // even a zero-finding run detects later changes to its bank population.
        let sources_unchanged = match (original_sources, current_sources) {
            (Some(original), Some(current)) => original.same_sources(current),
            (None, None) => true,
            _ => false,
        };
        let unchanged = sources_unchanged && normalized == original;
        cx.query().checkpoint().map_err(BookError::Context)?;
        Ok(Ok(if unchanged {
            ProcedureCertificateStatus::Current { checked_at }
        } else {
            ProcedureCertificateStatus::Changed {
                checked_at,
                current: Box::new(current),
            }
        }))
    }

    /// Compute and certify a catalog procedure without publishing any record.
    /// Canonical bytes can be saved by the host and replayed after restarting.
    pub fn certify_procedure(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
    ) -> Outcome<CertifiedProcedure> {
        self.certify_procedure_prepared(cx, principal, capability, request, None, None)
    }

    /// Certify a catalog procedure citing a retained split-conformal
    /// [`fa_lantern::RetainedThresholdCard`] (`fa:procedure-output:v2`, `fa-r8zg.20`).
    pub fn certify_procedure_with_threshold_card(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
        threshold_card: (u8, &fa_lantern::RetainedThresholdCard),
    ) -> Outcome<CertifiedProcedure> {
        self.certify_procedure_prepared(
            cx,
            principal,
            capability,
            request,
            None,
            Some(threshold_card),
        )
    }

    fn certify_procedure_prepared(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &ProcedureRequest,
        prepared: Option<&crate::bank::PreparedBankTransfers>,
        threshold_card: Option<(u8, &fa_lantern::RetainedThresholdCard)>,
    ) -> Outcome<CertifiedProcedure> {
        let bank_procedure = request.procedure == bank::PROCEDURE;
        let kiting_procedure = request.procedure == kiting::PROCEDURE;
        if let Err(r) = authorize(self, cx, principal, capability, true, &request.procedure)? {
            return Ok(Err(r));
        }
        if kiting_procedure && prepared.is_none() {
            return Ok(Err(kiting::missing_sources()));
        }
        let built = match request.build() {
            Ok(p) => p,
            Err(e) => return Ok(Err(lantern_error(e))),
        };
        let row = fa_lantern::bind_version(built.id(), built.version())?;
        if !supported(&row.id, row.version)
            && !extended::supported(&row.id, row.version)
            && !bank::supported(&row.id, row.version)
            && !kiting::supported(&row.id, row.version)
        {
            return Ok(Err(invalid(
                "this procedure version has no complete registered native certificate closure; ordinary procedure execution is unchanged",
            )));
        }
        for (name, present) in [
            ("account", request.inputs.account.is_some()),
            ("source", request.inputs.source.is_some()),
        ] {
            if present != row.inputs.iter().any(|i| i.name == name) {
                return Ok(Err(invalid(
                    "procedure handles must exactly match its declared inputs",
                )));
            }
        }
        let result = self.query(cx, |db, book| {
            let source = match crate::certificate::certify_report(
                db,
                cx,
                book,
                ReportSelection::OpenItems { account: None },
                request.known_at,
            )? {
                Ok(s) => s.certificate,
                Err(r) => return Ok(Err(r)),
            };
            let approvals = match crate::certificate::execute_certified_bounded(
                db,
                &cx.query(),
                book,
                &approval_statement(source.known_at),
                policy(),
            )? {
                Ok(approvals) => approvals,
                Err(r) => return Ok(Err(r)),
            };
            let extended_inputs = if kiting_procedure {
                match kiting::capture(db, cx, book, source.known_at)? {
                    Ok(inputs) => inputs,
                    Err(r) => return Ok(Err(r)),
                }
            } else if bank_procedure {
                match bank::capture(db, cx, book, source.known_at)? {
                    Ok(inputs) => inputs,
                    Err(r) => return Ok(Err(r)),
                }
            } else if extended::supported(&row.id, row.version) {
                match extended::capture(db, cx, book, source.known_at)? {
                    Ok(inputs) => inputs,
                    Err(r) => return Ok(Err(r)),
                }
            } else {
                Vec::new()
            };
            let mut snapshot = Snapshot::read(
                db,
                &cx.query(),
                book,
                Some(source.known_at),
                request.effective_through,
            )?;
            if bank_procedure
                && let Err(r) = bank::populate(db, cx, book, capability, &mut snapshot)?
            {
                return Ok(Err(r));
            }
            if kiting_procedure && let Err(r) = kiting::populate(prepared, &mut snapshot) {
                return Ok(Err(r));
            }
            if extended::supported(&row.id, row.version)
                && let Err(r) = extended::unchanged_attestations(db, cx, &snapshot)?
            {
                return Ok(Err(r));
            }
            if let Err(r) = unchanged_approvals(db, &snapshot)? {
                return Ok(Err(r));
            }
            if let Some((doc_kind, card)) = threshold_card
                && let Err(r) =
                    verify_threshold_card_retained(db, book, source.known_at, doc_kind, card)?
            {
                return Ok(Err(r));
            }
            let (report, detail) = fa_lantern::run_over_with_threshold_card(
                &snapshot,
                book,
                built.as_ref(),
                request.budget,
                Some(&cx.query()),
                threshold_card.map(|(_, card)| card),
            )?;
            let output = match encode_run_with_card(&report, threshold_card) {
                Ok(b) => b,
                Err(r) => return Ok(Err(r)),
            };
            let registry = match registry_digest_for_run(&report.procedure, report.version) {
                Ok(closure) => closure,
                Err(r) => return Ok(Err(r)),
            };
            let mut certificate = ProcedureCertificate {
                source,
                approvals,
                extended_inputs,
                registry,
                producer: principal,
                capability_commitment: capability
                    .commitment()
                    .map_err(|e| BookError::Kernel(KernelError::Corrupt(e.to_string())))?,
                report: report.clone(),
                threshold_card: threshold_card.map(|(kind, card)| (kind, card.clone())),
                output,
                digest: [0; 32],
            };
            let body = match certificate.body() {
                Ok(b) => b,
                Err(r) => return Ok(Err(r)),
            };
            certificate.digest = domain_digest(CERTIFICATE_DOMAIN, &[&body]);
            Ok(Ok(CertifiedProcedure {
                report,
                detail,
                certificate,
            }))
        })?;
        if let Err(r) = authorize(self, cx, principal, capability, true, &request.procedure)? {
            return Ok(Err(r));
        }
        Ok(result)
    }

    /// Replay the fixed native inputs, the extra approval closure and the exact
    /// algorithm/output. A later legitimate post cannot move the saved basis.
    pub fn replay_procedure(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
    ) -> Outcome<ProcedureRun> {
        Ok(self
            .replay_procedure_prepared(cx, principal, capability, certificate, None)?
            .map(|(report, _)| report))
    }

    pub(crate) fn replay_procedure_prepared(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &ProcedureCertificate,
        prepared: Option<&crate::bank::PreparedBankTransfers>,
    ) -> Outcome<(ProcedureRun, fa_lantern::ProcedureDetail)> {
        let bank_procedure = certificate.report.procedure == bank::PROCEDURE;
        let kiting_procedure = certificate.report.procedure == kiting::PROCEDURE;
        if let Err(r) = authorize(
            self,
            cx,
            principal,
            capability,
            false,
            &certificate.report.procedure,
        )? {
            return Ok(Err(r));
        }
        if kiting_procedure && prepared.is_none() {
            return Ok(Err(kiting::missing_sources()));
        }
        if certificate.book_id() != self.context().book_id {
            return Ok(Err(invalid(
                "procedure certificate belongs to another book",
            )));
        }
        if let Err(r) = certificate.canonical_bytes() {
            return Ok(Err(r));
        }
        let request = match certificate.request() {
            Ok(r) => r,
            Err(r) => return Ok(Err(r)),
        };
        let built = request.build()?;
        let result = self.query(cx, |db, book| {
            if let Err(r) = crate::certificate::replay_report(db, cx, book, &certificate.source)? {
                return Ok(Err(r));
            }
            if let Err(e) = crate::certificate::replay_native(
                db,
                &cx.query(),
                &certificate.approvals,
                &GqlParameters::new(),
                book.symbols.clone(),
                policy(),
            )? {
                return Ok(Err(invalid(format!(
                    "native approval read does not replay: {e}"
                ))));
            }
            if let Err(r) = extended::replay(db, cx, book, certificate)? {
                return Ok(Err(r));
            }
            let mut snapshot = Snapshot::read(
                db,
                &cx.query(),
                book,
                Some(certificate.known_at()),
                request.effective_through,
            )?;
            if bank_procedure
                && let Err(r) = bank::populate(db, cx, book, capability, &mut snapshot)?
            {
                return Ok(Err(r));
            }
            if kiting_procedure && let Err(r) = kiting::populate(prepared, &mut snapshot) {
                return Ok(Err(r));
            }
            if extended::supported(&certificate.report.procedure, certificate.report.version)
                && let Err(r) = extended::unchanged_attestations(db, cx, &snapshot)?
            {
                return Ok(Err(r));
            }
            if let Err(r) = unchanged_approvals(db, &snapshot)? {
                return Ok(Err(r));
            }
            if let Some((doc_kind, ref card)) = certificate.threshold_card
                && let Err(r) = verify_threshold_card_retained(
                    db,
                    book,
                    certificate.known_at(),
                    doc_kind,
                    card,
                )?
            {
                return Ok(Err(r));
            }
            // A replay re-executes the certified run under the caller's
            // cancellation; its work is the certificate's, never budgeted.
            let (mut report, detail) = match certificate.rerun(&snapshot, book, built.as_ref(), cx)
            {
                Ok(report) => report,
                // These parameters, role requirements and the threshold card
                // came from the retained artifact, not a new request. A domain
                // violation is a verification failure even when checked only
                // in run().
                Err(
                    error @ (fa_lantern::LanternError::Parameter { .. }
                    | fa_lantern::LanternError::RoleUnassigned { .. }
                    | fa_lantern::LanternError::CalibrationOverlap { .. }),
                ) => {
                    return Ok(Err(lantern_error(error)));
                }
                Err(error) => return Err(error.into()),
            };
            if certificate.report.decision_card.version == fa_policy::DECISION_CARD_VERSION_V1 {
                // Historical FADC v1 certificates replay byte-for-byte under the
                // retained v1 decision-card encoder (fa-r8zg.20 item 3).
                let policy_oid = fa_policy::Steward::embedded()
                    .map_err(|e| BookError::Kernel(KernelError::Corrupt(e.to_string())))?
                    .policy_oid;
                let v1_card = fa_policy::decide_lantern_threshold_v1(
                    Some(policy_oid),
                    policy_oid,
                    &report.procedure,
                    report.version,
                    &report.parameters,
                    report.population,
                );
                report.decision_card_digest = v1_card
                    .digest()
                    .map_err(|e| BookError::Kernel(KernelError::Model(e.into())))?;
                report.decision_card = v1_card;
            }
            let actual = match encode_run_with_card(
                &report,
                certificate
                    .threshold_card
                    .as_ref()
                    .map(|(kind, card)| (*kind, card)),
            ) {
                Ok(b) => b,
                Err(r) => return Ok(Err(r)),
            };
            if actual != certificate.output {
                return Ok(Err(invalid(
                    "procedure output, decision card or work transcript does not replay exactly",
                )));
            }
            Ok(Ok((report, detail)))
        })?;
        if let Err(r) = authorize(
            self,
            cx,
            principal,
            capability,
            false,
            &certificate.report.procedure,
        )? {
            return Ok(Err(r));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
