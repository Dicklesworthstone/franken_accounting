//! Procedure coverage accounting and pre-run record checks (`fa-r8zg.42`).
//!
//! Every Lantern run records what record kinds were present/examined in the
//! snapshot and one of three outcomes:
//! - [`CoverageOutcome::Tested`]: every declared requirement was met and no
//!   structural window/signal limit was reported.
//! - [`CoverageOutcome::NotTested`]: one or more required record kinds were
//!   absent (or below `min_count`), naming what was missing and the exact `fa`
//!   command that records it. The run has no findings and never prints "no
//!   findings" or "clean".
//! - [`CoverageOutcome::PartlyTested`]: the procedure ran over real records,
//!   but the records of one branch are absent (subsequent events without any
//!   closed period still examine corrections of an earlier period), or the
//!   algorithm states a limit of its own (fixed-stride Ponzi windows counted
//!   from the earliest subscription date, an optional signal without facts).

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::attestation::AttestationClaim;
use fa_journal::genesis::BookContext;
use fa_model::limits::MAX_EXTERNAL_ID_BYTES;
use fa_model::rea::SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS;
use fa_model::{ControlPayload, DecodeError, PARTY_DIMENSION, Reader, Writer};
use fa_registry::RegistryError;
use fa_registry::procedure_coverage::{CoverageMode, ProcedureCoverage, RecordKind};
use fa_registry::procedures::{EffectiveThrough, Procedure as ProcedureRow};
use fa_time::PeriodState;

use crate::numbers::split_sequence;
use crate::{LanternError, Snapshot, SnapshotEntry};

/// One unmet record requirement that prevented a procedure from testing the book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingRequirement {
    pub kind: RecordKind,
    pub required: u64,
    pub observed: u64,
    pub message: String,
    pub add_command: String,
}

/// Whether a procedure genuinely tested the book, tested nothing, or tested with
/// explicit structural limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageOutcome {
    Tested,
    /// `missing` is never empty.
    NotTested {
        missing: Vec<MissingRequirement>,
    },
    /// One of the two lists is not empty: `missing` names a kind of record one
    /// branch needed, `limits` what the algorithm itself left out.
    PartlyTested {
        missing: Vec<MissingRequirement>,
        limits: Vec<String>,
    },
}

/// Coverage facts recorded alongside every live [`crate::ProcedureRun`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureCoverageReport {
    /// Available/examined record counts by kind at the run's coordinate.
    pub examined: BTreeMap<RecordKind, u64>,
    pub outcome: CoverageOutcome,
}

impl ProcedureCoverageReport {
    #[must_use]
    pub fn is_tested(&self) -> bool {
        !self.is_not_tested()
    }

    #[must_use]
    pub fn is_not_tested(&self) -> bool {
        matches!(self.outcome, CoverageOutcome::NotTested { .. })
    }

    #[must_use]
    pub fn is_partly_tested(&self) -> bool {
        matches!(self.outcome, CoverageOutcome::PartlyTested { .. })
    }

    /// Stable machine label for JSON/NDJSON events and working papers.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self.outcome {
            CoverageOutcome::Tested => "tested",
            CoverageOutcome::NotTested { .. } => "not_tested",
            CoverageOutcome::PartlyTested { .. } => "partly_tested",
        }
    }

    /// Human-readable coverage line. For `NotTested`, always begins with
    /// `"Nothing was tested:"` and names the `fa` command(s) that add the
    /// missing data; never prints `"no findings"` or `"clean"`.
    #[must_use]
    pub fn human_summary(&self) -> Option<String> {
        match &self.outcome {
            CoverageOutcome::Tested => None,
            CoverageOutcome::NotTested { missing } => {
                let reasons: Vec<&str> = missing.iter().map(|m| m.message.as_str()).collect();
                let mut cmds: Vec<&str> = Vec::new();
                for m in missing {
                    if !cmds.contains(&m.add_command.as_str()) {
                        cmds.push(m.add_command.as_str());
                    }
                }
                Some(format!(
                    "Nothing was tested: {}. Add the missing records with: {}",
                    reasons.join("; "),
                    cmds.join(" ; ")
                ))
            }
            CoverageOutcome::PartlyTested { missing, limits } => {
                let reasons: Vec<&str> = missing
                    .iter()
                    .map(|m| m.message.as_str())
                    .chain(limits.iter().map(String::as_str))
                    .collect();
                Some(format!("Partly tested: {}", reasons.join("; ")))
            }
        }
    }

    /// The canonical bytes inside a certificate (`fa:procedure-output:v2`).
    ///
    /// Only facts are certified: record kinds, how many were required and
    /// present, and the limits the algorithm stated. A gap's wording and the
    /// command that fills it stay in `procedure_coverage.toml` and are read
    /// back from there, so rewording them never breaks the replay of an issued
    /// certificate.
    pub fn encode(&self, w: &mut Writer) {
        let pairs: Vec<(RecordKind, u64)> = self.examined.iter().map(|(&k, &v)| (k, v)).collect();
        w.list(&pairs, |w, (k, v)| {
            w.u8(k.tag()).u64(*v);
        });
        let (tag, missing, limits): (u8, &[MissingRequirement], &[String]) = match &self.outcome {
            CoverageOutcome::Tested => (0, &[], &[]),
            CoverageOutcome::NotTested { missing } => (1, missing, &[]),
            CoverageOutcome::PartlyTested { missing, limits } => (2, missing, limits),
        };
        w.u8(tag);
        w.list(missing, |w, m| {
            w.u8(m.kind.tag()).u64(m.required).u64(m.observed);
        });
        w.list(limits, |w, s| {
            w.str(s);
        });
    }

    /// Read the coverage of a run of `procedure`, whose registered wording
    /// describes each gap.
    pub fn decode(r: &mut Reader<'_>, procedure: &str) -> Result<Self, DecodeError> {
        let pairs = r.list(64, "coverage examined", |r| {
            let tag = r.u8("record kind tag")?;
            let kind =
                RecordKind::from_tag(tag).ok_or_else(|| r.invalid("coverage record kind tag"))?;
            let count = r.u64("record count")?;
            Ok((kind, count))
        })?;
        let mut examined = BTreeMap::new();
        for (k, v) in pairs {
            if examined.insert(k, v).is_some() {
                return Err(r.invalid("duplicate coverage record kind"));
            }
        }
        let tag = r.u8("coverage outcome tag")?;
        let gaps = r.list(64, "missing requirements", |r| {
            let tag = r.u8("missing record kind tag")?;
            let kind =
                RecordKind::from_tag(tag).ok_or_else(|| r.invalid("missing record kind tag"))?;
            let required = r.u64("required count")?;
            let observed = r.u64("observed count")?;
            if observed >= required || examined.get(&kind).copied() != Some(observed) {
                return Err(r.invalid("a missing record kind contradicts the examined counts"));
            }
            Ok((kind, required, observed))
        })?;
        if gaps.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
            return Err(r.invalid("missing record kinds are not in canonical order"));
        }
        let limits = r.list(64, "coverage limits", |r| {
            Ok(r.str(1024, "coverage limit")?.to_string())
        })?;
        let outcome = match (tag, gaps.is_empty(), limits.is_empty()) {
            (0, true, true) => CoverageOutcome::Tested,
            (1, false, true) => CoverageOutcome::NotTested {
                missing: described(procedure, gaps).map_err(|_| r.invalid("coverage registry"))?,
            },
            (2, no_gaps, no_limits) if !(no_gaps && no_limits) => CoverageOutcome::PartlyTested {
                missing: described(procedure, gaps).map_err(|_| r.invalid("coverage registry"))?,
                limits,
            },
            _ => return Err(r.invalid("coverage outcome")),
        };
        Ok(Self { examined, outcome })
    }
}

/// Add today's registered wording to certified gaps. A kind this build no
/// longer requires is still named: the replay, not the reader, decides whether
/// the certificate holds.
fn described(
    procedure: &str,
    gaps: Vec<(RecordKind, u64, u64)>,
) -> Result<Vec<MissingRequirement>, RegistryError> {
    if gaps.is_empty() {
        return Ok(Vec::new());
    }
    let registry = ProcedureCoverage::embedded()?;
    let requirements = registry
        .get(procedure)
        .map_or(&[][..], |row| row.requirements.as_slice());
    Ok(gaps
        .into_iter()
        .map(|(kind, required, observed)| {
            let (message, add_command) = requirements
                .iter()
                .find(|requirement| requirement.kind == kind)
                .map_or_else(
                    || {
                        (
                            format!("too few records of kind {}", kind.as_str()),
                            "fa procedure list".to_string(),
                        )
                    },
                    |requirement| (requirement.missing.clone(), requirement.add_command.clone()),
                );
            MissingRequirement {
                kind,
                required,
                observed,
                message,
                add_command,
            }
        })
        .collect())
}

/// Check authority gates, mandatory effective-date folds, and required account
/// roles BEFORE checking record counts so existing refusal contracts
/// (`RoleUnassigned`, missing bank authorization, missing `effective_through`)
/// remain unchanged.
pub fn check_preconditions_before_coverage(
    procedure_id: &str,
    version: u16,
    snapshot: &Snapshot,
) -> Result<(), LanternError> {
    match procedure_id {
        "recon.bank_statement_drift" if snapshot.bank_reconciliations.is_none() => {
            return Err(LanternError::Parameter {
                procedure: procedure_id.into(),
                name: "bank_reconciliations".into(),
                message: "the complete native statement-close history has not been admitted and evaluated at this snapshot; use the bank-aware procedure entry point with current Read and Reconcile authority".into(),
            });
        }
        "graph.kiting" => {
            snapshot.required_role(procedure_id, "cash")?;
            if snapshot.bank_transfers.is_none() {
                return Err(LanternError::Parameter {
                    procedure: procedure_id.into(),
                    name: "native_bank_transfers".into(),
                    message: "graph.kiting requires native bank statement transfers authenticated at this snapshot; run through the bank-aware Book/CLI entry point".into(),
                });
            }
        }
        "aging.open_items" if snapshot.open_items_as_of.is_none() => {
            return Err(LanternError::Parameter {
                procedure: procedure_id.into(),
                name: "effective_through".into(),
                message: "aging is a historical fold: read the snapshot with an effective date (the coordinate's effective_through)".into(),
            });
        }
        "jet.suspense_aging" => {
            snapshot.role_population(procedure_id)?;
        }
        "jet.intercompany_unmatched" => {
            snapshot.role_population(procedure_id)?;
        }
        "recon.intercompany" => {
            if version == 2 {
                if snapshot.roles.accounts_with("intercompany").is_empty() {
                    return Err(LanternError::RoleUnassigned {
                        procedure: procedure_id.into(),
                        role: "intercompany".into(),
                    });
                }
            } else {
                let roles_present = ["intercompany", "intercompany_activity"]
                    .into_iter()
                    .any(|role| !snapshot.roles.accounts_with(role).is_empty());
                let has_declared_pairs = snapshot.entries.iter().any(|e| {
                    e.entry
                        .proposal
                        .extensions
                        .iter()
                        .any(|(tag, _)| *tag == fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION)
                });
                if !roles_present && !has_declared_pairs {
                    return Err(LanternError::RoleUnassigned {
                        procedure: procedure_id.into(),
                        role: "intercompany or intercompany_activity".into(),
                    });
                }
            }
        }
        "recon.lapping"
        | "confirm.coverage"
        | "aging.inventory"
        | "payroll.ghost"
        | "lookback.preferences" => {
            snapshot.role_population(procedure_id)?;
        }
        "expense.capitalization" => {
            snapshot.required_role(procedure_id, "fixed_asset")?;
        }
        "solvency.cash_flow_test"
        | "ponzi.net_investment"
        | "graph.ponzi_motif"
        | "distribution.rising_tide"
        | "distribution.pro_rata" => {
            snapshot.required_role(procedure_id, "cash")?;
        }
        _ => {}
    }
    Ok(())
}

/// Count every registered [`RecordKind`] present in `snapshot` at its coordinate.
pub fn count_record_kinds(
    snapshot: &Snapshot,
    book: &BookContext,
    use_effective_through: bool,
) -> Result<BTreeMap<RecordKind, u64>, LanternError> {
    let through = use_effective_through
        .then_some(snapshot.coordinate.effective_through)
        .flatten();
    let live: Vec<&SnapshotEntry> = if through.is_some() {
        snapshot.live_postings_through(through)?
    } else {
        snapshot.live_postings()?
    };

    let mut entries_with_approvals = 0u64;
    let mut entries_with_documents = 0u64;
    let mut entries_with_document_date = 0u64;
    let mut external_ids = 0u64;
    let mut party_postings = 0u64;

    for e in &live {
        if !e.approvals.is_empty()
            || matches!(
                &e.entry.proposal.origin,
                fa_model::EntryOrigin::Migration {
                    source_approved_by: Some(_),
                    ..
                }
            )
        {
            entries_with_approvals += 1;
        }
        let has_supplements = snapshot
            .supplements
            .get(&e.vid)
            .is_some_and(|list| list.iter().any(|s| !s.documents.is_empty()));
        if !e.entry.proposal.evidence.is_empty() || has_supplements {
            entries_with_documents += 1;
        }
        if e.entry.proposal.document_date.is_some() {
            entries_with_document_date += 1;
        }
        if e.entry.proposal.external_ids.iter().any(|ext| {
            ext.id
                .open(&book.seal_key, MAX_EXTERNAL_ID_BYTES)
                .ok()
                .and_then(|opened| split_sequence(&opened).map(|_| ()))
                .is_some()
        }) {
            external_ids += 1;
        }
        if e.entry.proposal.legs.iter().any(|leg| {
            leg.dimension_set
                .iter()
                .any(|(dim, _)| *dim == PARTY_DIMENSION)
        }) {
            party_postings += 1;
        }
    }

    let mut period_transitions = 0u64;
    for transitions in snapshot.transitions.values() {
        for t in transitions {
            if matches!(
                t.to,
                PeriodState::SoftClosed | PeriodState::Closed | PeriodState::Locked
            ) {
                period_transitions += 1;
            }
        }
    }

    let mut party_master_updates = 0u64;
    for e in &snapshot.entries {
        if matches!(
            &e.entry.proposal.control,
            Some(ControlPayload::SchemaChange {
                kind: SCHEMA_CHANGE_UPDATE_PARTY_IDENTIFIERS,
                ..
            })
        ) {
            party_master_updates += 1;
        }
    }

    // A balance assertion counts in either form: a ClosingBalance (the
    // balance at the end of a day, fa-doxv) or a RegisterEquals (what one
    // period moved a cell by).
    let mut register_attestations = 0u64;
    for att in snapshot.attestations.values() {
        let as_of = match &att.attestation.claim {
            AttestationClaim::RegisterEquals(claim) => claim.as_of_effective,
            AttestationClaim::ClosingBalance(claim) => claim.as_of_effective,
            _ => continue,
        };
        if through.is_none_or(|day| as_of <= day) {
            register_attestations += 1;
        }
    }

    let open_items = snapshot
        .open_items_as_of
        .as_ref()
        .map_or(0, |fold| fold.items.len() as u64);
    let bank_reconciliations = snapshot
        .bank_reconciliations
        .as_ref()
        .map_or(0, |v| v.len() as u64);
    let bank_transfers = snapshot
        .bank_transfers
        .as_ref()
        .map_or(0, |v| v.len() as u64);

    let mut counts = BTreeMap::new();
    counts.insert(RecordKind::Postings, live.len() as u64);
    counts.insert(
        RecordKind::PostedEntries,
        snapshot
            .entries
            .iter()
            .filter(|e| {
                e.posts() && through.is_none_or(|day| e.entry.proposal.effective_date <= day)
            })
            .count() as u64,
    );
    counts.insert(RecordKind::EntriesWithApprovals, entries_with_approvals);
    counts.insert(RecordKind::EntriesWithDocuments, entries_with_documents);
    counts.insert(
        RecordKind::EntriesWithDocumentDate,
        entries_with_document_date,
    );
    counts.insert(RecordKind::ExternalIds, external_ids);
    counts.insert(RecordKind::PeriodTransitions, period_transitions);
    counts.insert(RecordKind::OpenItems, open_items);
    counts.insert(RecordKind::Parties, snapshot.rea.parties.len() as u64);
    counts.insert(RecordKind::PartyPostings, party_postings);
    counts.insert(
        RecordKind::Relationships,
        snapshot.rea.relationships.len() as u64,
    );
    counts.insert(RecordKind::PartyMasterUpdates, party_master_updates);
    counts.insert(RecordKind::RegisterAttestations, register_attestations);
    counts.insert(
        RecordKind::Instruments,
        snapshot.rea.instruments.len() as u64,
    );
    counts.insert(RecordKind::BankReconciliations, bank_reconciliations);
    counts.insert(RecordKind::BankTransfers, bank_transfers);
    Ok(counts)
}

/// Evaluate a procedure's declared record requirements from
/// `registries/procedure_coverage.toml` against `snapshot`.
pub fn evaluate_coverage(
    row: &ProcedureRow,
    snapshot: &Snapshot,
    book: &BookContext,
) -> Result<ProcedureCoverageReport, LanternError> {
    let registry = ProcedureCoverage::embedded()?;
    let cov_row = registry
        .get(&row.id)
        .ok_or_else(|| LanternError::Parameter {
            procedure: row.id.clone(),
            name: "procedure_coverage".into(),
            message: format!(
                "procedure `{}` has no declared coverage requirements in procedure_coverage.toml",
                row.id
            ),
        })?;

    let use_effective_through = !matches!(row.effective_through, EffectiveThrough::NotTaken);
    let all_counts = count_record_kinds(snapshot, book, use_effective_through)?;

    let mut examined = BTreeMap::new();
    let mut relevant_kinds: BTreeSet<RecordKind> = BTreeSet::new();
    relevant_kinds.insert(RecordKind::Postings);
    for req in &cov_row.requirements {
        relevant_kinds.insert(req.kind);
    }
    for kind in relevant_kinds {
        if let Some(&count) = all_counts.get(&kind) {
            examined.insert(kind, count);
        }
    }

    let mut unmet: Vec<MissingRequirement> = Vec::new();
    let mut met_count = 0usize;
    // Under mode `all`, a gap that is not confined to one branch leaves
    // nothing tested.
    let mut whole_gap = false;
    for req in &cov_row.requirements {
        let observed = all_counts.get(&req.kind).copied().unwrap_or(0);
        if observed < req.min_count {
            whole_gap |= !req.branch;
            unmet.push(MissingRequirement {
                kind: req.kind,
                required: req.min_count,
                observed,
                message: req.missing.clone(),
                add_command: req.add_command.clone(),
            });
        } else {
            met_count += 1;
        }
    }
    // Certified in one order, whatever order the registry declares.
    unmet.sort_by_key(|gap| gap.kind);

    let nothing_tested = match cov_row.mode {
        CoverageMode::All => whole_gap,
        CoverageMode::Any => met_count == 0,
    };
    let outcome = if nothing_tested {
        CoverageOutcome::NotTested { missing: unmet }
    } else if unmet.is_empty() {
        CoverageOutcome::Tested
    } else {
        CoverageOutcome::PartlyTested {
            missing: unmet,
            limits: Vec::new(),
        }
    };

    Ok(ProcedureCoverageReport { examined, outcome })
}
