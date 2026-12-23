//! Plan §16.8 reader-to-target registry and coverage verification (`fa-yrhb`).
//!
//! Every reader and decoder named in plan §16.8 — every `fa-formats` reader
//! (`camt`, `BAI2`, `OFX`, `MT940`, CSV layouts, Beancount/Ledger text, ADS,
//! SAF-T, XBRL instance), the Canon parser and IR decoder, the bundle decoder,
//! the certificate decoder, the robot-mode request parsers, and the MCP
//! argument normalizers — must be mapped to a live target in [`LIVE_TARGETS`]
//! with a checked-in seed corpus.

use crate::{DORMANT_TARGETS, FuzzTarget, LIVE_TARGETS, corpus_dir, seeds_for_target};

/// Mapping from a plan §16.8 reader/decoder category to its live fuzz target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanReaderMapping {
    pub plan_section: &'static str,
    pub reader_name: &'static str,
    pub target_name: &'static str,
    pub reads_outside_input: bool,
}

/// Complete registry of plan §16.8 readers and workspace byte decoders.
pub const PLAN_16_8_READERS: &[PlanReaderMapping] = &[
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats ISO 20022 camt.053 / camt.052 bank reader",
        target_name: "legacy_gl_formats",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats BAI2 bank reader",
        target_name: "legacy_gl_formats",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats OFX/QBO bank reader",
        target_name: "legacy_gl_formats",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats SWIFT MT940 bank reader",
        target_name: "legacy_gl_formats",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats CSV layouts (bank CSV, declared CSV layouts, legacy GL CSV/IIF)",
        target_name: "legacy_gl_formats",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats Beancount / Ledger (hledger) text readers",
        target_name: "interop_readers",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats ADS package reader and fa-verify ADS verifier",
        target_name: "ads_extract",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats SAF-T XML reader",
        target_name: "interop_readers",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "fa-formats XBRL instance / taxonomy / linkbase readers",
        target_name: "interop_readers",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Canon rule parser and canonical IR decoder",
        target_name: "canon_source",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Bundle (.fab) container and receipt decoder",
        target_name: "bundle",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Canonical report/plan/diff certificate decoder",
        target_name: "certificate",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Robot-mode daemon wire frame and request/response parsers",
        target_name: "daemon_wire",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "CLI argv tokenizer and flag parser",
        target_name: "cli_args",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "MCP JSON argument normalizers and mistake detectors",
        target_name: "mcp_args",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Journal Entry wire codec",
        target_name: "entry_codec",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Workspace model/journal/plan/review payload decoders",
        target_name: "payload_decoders",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Notary accumulator state, checkpoint, and receipt decoders",
        target_name: "notary_state_and_proofs",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Dependency-free fa-verify proof, bundle, redaction, and disclosure inputs",
        target_name: "fa_verify_inputs",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Embedded registry TOML parser and schema loaders",
        target_name: "registry_toml",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "Chart-of-accounts JSON importer",
        target_name: "chart_import_json",
        reads_outside_input: true,
    },
    PlanReaderMapping {
        plan_section: "§16.8",
        reader_name: "FrankenAccounting GQL profile rewriter",
        target_name: "gql_profile",
        reads_outside_input: true,
    },
];

/// Verify that every reader in `readers` maps to a live target in `live`, that
/// every live target is accounted for, and that no dormant targets remain.
pub fn verify_plan_coverage_against(
    readers: &[PlanReaderMapping],
    live: &[FuzzTarget],
) -> Result<usize, String> {
    if !DORMANT_TARGETS.is_empty() {
        return Err(format!(
            "{} dormant fuzz targets remain unactivated",
            DORMANT_TARGETS.len()
        ));
    }
    for mapping in readers {
        if !live.iter().any(|t| t.name == mapping.target_name) {
            return Err(format!(
                "plan {} reader `{}` references missing live fuzz target `{}`",
                mapping.plan_section, mapping.reader_name, mapping.target_name
            ));
        }
    }
    for target in live {
        if !readers.iter().any(|m| m.target_name == target.name) {
            return Err(format!(
                "live fuzz target `{}` is missing from PLAN_16_8_READERS",
                target.name
            ));
        }
    }
    Ok(readers.len())
}

/// Verify the workspace's [`PLAN_16_8_READERS`] table against [`LIVE_TARGETS`]
/// and confirm every live target has checked-in seed files on disk.
pub fn verify_plan_coverage() -> Result<usize, String> {
    let count = verify_plan_coverage_against(PLAN_16_8_READERS, LIVE_TARGETS)?;
    for target in LIVE_TARGETS {
        let dir = corpus_dir(target.name);
        if !dir.is_dir() {
            return Err(format!(
                "missing checked-in corpus directory for `{}` at {}",
                target.name,
                dir.display()
            ));
        }
        let disk_seeds = std::fs::read_dir(&dir)
            .map_err(|e| format!("read corpus dir {}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .filter(|e| e.path().is_file())
            .count();
        if disk_seeds == 0 {
            return Err(format!(
                "corpus directory {} for `{}` contains no seed files",
                dir.display(),
                target.name
            ));
        }
        if seeds_for_target(target.name).is_empty() {
            return Err(format!(
                "seeds_for_target(`{}`) returned zero seeds",
                target.name
            ));
        }
    }
    Ok(count)
}

#[cfg(test)]
#[test]
fn every_plan_reader_has_target() {
    let covered = verify_plan_coverage().expect("every §16.8 reader has a live target and corpus");
    assert_eq!(covered, PLAN_16_8_READERS.len());
    assert_eq!(LIVE_TARGETS.len(), 16);
    assert!(DORMANT_TARGETS.is_empty());

    // Planted negative: dropping one live target must fail coverage verification.
    let reduced = &LIVE_TARGETS[1..];
    let err = verify_plan_coverage_against(PLAN_16_8_READERS, reduced)
        .expect_err("dropping a live target must fail §16.8 coverage verification");
    assert!(err.contains(LIVE_TARGETS[0].name), "{err}");
}
