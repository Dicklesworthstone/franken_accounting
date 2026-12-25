//! `registries/procedure_coverage.toml`: declared record-kind requirements for
//! every Lantern procedure (bead `fa-r8zg.42`).
//!
//! Kept in a separate registry file from `procedures.toml` so previously issued
//! procedure certificates (which bind `procedures.toml` through
//! `PROCEDURE_REGISTRIES`) replay bit-for-bit unchanged.

use std::collections::{BTreeMap, BTreeSet};

use crate::procedures::Procedures;
use crate::{RegistryError, invalid, load, req_int, req_str};

pub const PROCEDURE_COVERAGE_TOML: &str =
    include_str!("../../../registries/procedure_coverage.toml");
const R: &str = "procedure_coverage.toml";

/// Record kind a procedure inspects in a [`fa_lantern::Snapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    Postings,
    EntriesWithApprovals,
    EntriesWithDocuments,
    EntriesWithDocumentDate,
    ExternalIds,
    PeriodTransitions,
    OpenItems,
    Parties,
    PartyPostings,
    Relationships,
    PartyMasterUpdates,
    RegisterAttestations,
    Instruments,
    BankReconciliations,
    BankTransfers,
    /// Every entry that posts, also one that was reversed or replaced later
    /// and the reversal itself. `Postings` counts only what is still in force,
    /// which is no measure for a procedure that looks for reversals.
    PostedEntries,
}

impl RecordKind {
    pub const ALL: &[Self] = &[
        Self::Postings,
        Self::EntriesWithApprovals,
        Self::EntriesWithDocuments,
        Self::EntriesWithDocumentDate,
        Self::ExternalIds,
        Self::PeriodTransitions,
        Self::OpenItems,
        Self::Parties,
        Self::PartyPostings,
        Self::Relationships,
        Self::PartyMasterUpdates,
        Self::RegisterAttestations,
        Self::Instruments,
        Self::BankReconciliations,
        Self::BankTransfers,
        Self::PostedEntries,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postings => "postings",
            Self::EntriesWithApprovals => "entries_with_approvals",
            Self::EntriesWithDocuments => "entries_with_documents",
            Self::EntriesWithDocumentDate => "entries_with_document_date",
            Self::ExternalIds => "external_ids",
            Self::PeriodTransitions => "period_transitions",
            Self::OpenItems => "open_items",
            Self::Parties => "parties",
            Self::PartyPostings => "party_postings",
            Self::Relationships => "relationships",
            Self::PartyMasterUpdates => "party_master_updates",
            Self::RegisterAttestations => "register_attestations",
            Self::Instruments => "instruments",
            Self::BankReconciliations => "bank_reconciliations",
            Self::BankTransfers => "bank_transfers",
            Self::PostedEntries => "posted_entries",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "postings" => Some(Self::Postings),
            "entries_with_approvals" => Some(Self::EntriesWithApprovals),
            "entries_with_documents" => Some(Self::EntriesWithDocuments),
            "entries_with_document_date" => Some(Self::EntriesWithDocumentDate),
            "external_ids" => Some(Self::ExternalIds),
            "period_transitions" => Some(Self::PeriodTransitions),
            "open_items" => Some(Self::OpenItems),
            "parties" => Some(Self::Parties),
            "party_postings" => Some(Self::PartyPostings),
            "relationships" => Some(Self::Relationships),
            "party_master_updates" => Some(Self::PartyMasterUpdates),
            "register_attestations" => Some(Self::RegisterAttestations),
            "instruments" => Some(Self::Instruments),
            "bank_reconciliations" => Some(Self::BankReconciliations),
            "bank_transfers" => Some(Self::BankTransfers),
            "posted_entries" => Some(Self::PostedEntries),
            _ => None,
        }
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Postings => 1,
            Self::EntriesWithApprovals => 2,
            Self::EntriesWithDocuments => 3,
            Self::EntriesWithDocumentDate => 4,
            Self::ExternalIds => 5,
            Self::PeriodTransitions => 6,
            Self::OpenItems => 7,
            Self::Parties => 8,
            Self::PartyPostings => 9,
            Self::Relationships => 10,
            Self::PartyMasterUpdates => 11,
            Self::RegisterAttestations => 12,
            Self::Instruments => 13,
            Self::BankReconciliations => 14,
            Self::BankTransfers => 15,
            Self::PostedEntries => 16,
        }
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Postings),
            2 => Some(Self::EntriesWithApprovals),
            3 => Some(Self::EntriesWithDocuments),
            4 => Some(Self::EntriesWithDocumentDate),
            5 => Some(Self::ExternalIds),
            6 => Some(Self::PeriodTransitions),
            7 => Some(Self::OpenItems),
            8 => Some(Self::Parties),
            9 => Some(Self::PartyPostings),
            10 => Some(Self::Relationships),
            11 => Some(Self::PartyMasterUpdates),
            12 => Some(Self::RegisterAttestations),
            13 => Some(Self::Instruments),
            14 => Some(Self::BankReconciliations),
            15 => Some(Self::BankTransfers),
            16 => Some(Self::PostedEntries),
            _ => None,
        }
    }
}

/// How multiple requirements for one procedure combine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoverageMode {
    /// Every declared requirement must meet its `min_count`.
    #[default]
    All,
    /// At least one declared requirement must meet its `min_count`.
    Any,
}

impl CoverageMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Any => "any",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordRequirement {
    pub kind: RecordKind,
    pub min_count: u64,
    pub missing: String,
    pub add_command: String,
    /// Only one branch of the procedure needs these records. Without them the
    /// rest is still tested, so the run is partly tested. Mode `all` only.
    pub branch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureCoverageRow {
    pub procedure: String,
    pub mode: CoverageMode,
    pub requirements: Vec<RecordRequirement>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcedureCoverage {
    pub rows: Vec<ProcedureCoverageRow>,
}

impl ProcedureCoverage {
    pub fn embedded() -> Result<Self, RegistryError> {
        let procedures = Procedures::embedded()?;
        Self::from_text(PROCEDURE_COVERAGE_TOML, &procedures)
    }

    pub fn from_text(text: &str, procedures: &Procedures) -> Result<Self, RegistryError> {
        let doc = load(R, text)?;
        let schema = req_int(R, &doc.root, "schema_version")?;
        if schema != 1 {
            return Err(invalid(
                R,
                format!("unsupported schema_version {schema} (expected 1)"),
            ));
        }

        let registered: BTreeSet<&str> = procedures.rows.iter().map(|p| p.id.as_str()).collect();
        let coverage_tables = doc
            .arrays
            .get("coverage")
            .ok_or_else(|| invalid(R, "missing [[coverage]] tables"))?;
        let req_tables = doc
            .arrays
            .get("requirement")
            .ok_or_else(|| invalid(R, "missing [[requirement]] tables"))?;

        let mut rows_by_proc: BTreeMap<String, ProcedureCoverageRow> = BTreeMap::new();
        let mut order: Vec<String> = Vec::with_capacity(coverage_tables.len());
        for table in coverage_tables {
            let procedure = req_str(R, table, "procedure")?.to_string();
            if !registered.contains(procedure.as_str()) {
                return Err(invalid(
                    R,
                    format!("coverage row names unknown procedure `{procedure}`"),
                ));
            }
            if rows_by_proc.contains_key(&procedure) {
                return Err(invalid(
                    R,
                    format!("duplicate [[coverage]] row for procedure `{procedure}`"),
                ));
            }
            let mode = match table.get("mode") {
                None => CoverageMode::All,
                Some(v) => match v.as_str() {
                    Some("all") => CoverageMode::All,
                    Some("any") => CoverageMode::Any,
                    _ => {
                        return Err(invalid(
                            R,
                            format!(
                                "procedure `{procedure}` has invalid mode (expected \"all\" or \"any\")"
                            ),
                        ));
                    }
                },
            };
            order.push(procedure.clone());
            rows_by_proc.insert(
                procedure.clone(),
                ProcedureCoverageRow {
                    procedure,
                    mode,
                    requirements: Vec::new(),
                },
            );
        }

        let mut seen_kind_per_proc: BTreeSet<(String, RecordKind)> = BTreeSet::new();
        for table in req_tables {
            let procedure = req_str(R, table, "procedure")?.to_string();
            let Some(row) = rows_by_proc.get_mut(&procedure) else {
                return Err(invalid(
                    R,
                    format!("[[requirement]] names undeclared procedure `{procedure}`"),
                ));
            };
            let kind_str = req_str(R, table, "kind")?;
            let kind = RecordKind::parse(kind_str).ok_or_else(|| {
                invalid(
                    R,
                    format!("procedure `{procedure}` names unknown record kind `{kind_str}`"),
                )
            })?;
            if !seen_kind_per_proc.insert((procedure.clone(), kind)) {
                return Err(invalid(
                    R,
                    format!(
                        "procedure `{procedure}` repeats record kind `{}`",
                        kind.as_str()
                    ),
                ));
            }
            let min_raw = req_int(R, table, "min_count")?;
            let min_count = u64::try_from(min_raw)
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| {
                    invalid(
                        R,
                        format!(
                            "procedure `{procedure}` requirement `{}` must have min_count >= 1",
                            kind.as_str()
                        ),
                    )
                })?;
            let missing = req_str(R, table, "missing")?.trim().to_string();
            if missing.is_empty() {
                return Err(invalid(
                    R,
                    format!(
                        "procedure `{procedure}` requirement `{}` has empty missing message",
                        kind.as_str()
                    ),
                ));
            }
            let add_command = req_str(R, table, "add_command")?.trim().to_string();
            if !add_command.starts_with("fa ") {
                return Err(invalid(
                    R,
                    format!(
                        "procedure `{procedure}` requirement `{}` add_command must name an `fa ...` command",
                        kind.as_str()
                    ),
                ));
            }
            let branch = match table.get("branch") {
                None => false,
                Some(value) => value.as_bool().ok_or_else(|| {
                    invalid(
                        R,
                        format!(
                            "procedure `{procedure}` requirement `{}` has a branch that is not true or false",
                            kind.as_str()
                        ),
                    )
                })?,
            };
            if branch && row.mode == CoverageMode::Any {
                return Err(invalid(
                    R,
                    format!(
                        "procedure `{procedure}` requirement `{}` is a branch, but under mode \"any\" every requirement already is one",
                        kind.as_str()
                    ),
                ));
            }
            row.requirements.push(RecordRequirement {
                kind,
                min_count,
                missing,
                add_command,
                branch,
            });
        }

        for proc_id in &registered {
            let Some(row) = rows_by_proc.get(*proc_id) else {
                return Err(invalid(
                    R,
                    format!("registered procedure `{proc_id}` has no [[coverage]] declaration"),
                ));
            };
            if row.requirements.is_empty() {
                return Err(invalid(
                    R,
                    format!(
                        "registered procedure `{proc_id}` declares no [[requirement]] record kinds"
                    ),
                ));
            }
            if row
                .requirements
                .iter()
                .all(|requirement| requirement.branch)
            {
                return Err(invalid(
                    R,
                    format!(
                        "registered procedure `{proc_id}` declares only branch requirements: a run over an empty book would count as partly tested"
                    ),
                ));
            }
        }

        let mut rows = Vec::with_capacity(order.len());
        for proc_id in order {
            if let Some(row) = rows_by_proc.remove(&proc_id) {
                rows.push(row);
            }
        }

        Ok(Self { rows })
    }

    #[must_use]
    pub fn get(&self, procedure: &str) -> Option<&ProcedureCoverageRow> {
        self.rows.iter().find(|r| r.procedure == procedure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_procedure_coverage_covers_every_registered_procedure() {
        let procedures = Procedures::embedded().expect("parse procedures.toml");
        let coverage = ProcedureCoverage::embedded().expect("parse procedure_coverage.toml");
        assert_eq!(coverage.rows.len(), procedures.rows.len());
        for p in &procedures.rows {
            let row = coverage
                .get(&p.id)
                .unwrap_or_else(|| panic!("missing coverage row for {}", p.id));
            assert!(
                !row.requirements.is_empty(),
                "procedure {} has no requirements",
                p.id
            );
        }
    }

    #[test]
    fn removing_a_procedure_coverage_declaration_fails_by_name() {
        let procedures = Procedures::embedded().expect("parse procedures.toml");
        let needle = "[[coverage]]\nprocedure = \"graph.kiting\"\n";
        let start = PROCEDURE_COVERAGE_TOML
            .find(needle)
            .expect("graph.kiting row present");
        let rest = &PROCEDURE_COVERAGE_TOML[start + needle.len()..];
        let end = rest
            .find("\n[[coverage]]")
            .map_or(PROCEDURE_COVERAGE_TOML.len(), |i| start + needle.len() + i);
        let stripped = format!(
            "{}{}",
            &PROCEDURE_COVERAGE_TOML[..start],
            &PROCEDURE_COVERAGE_TOML[end..]
        );
        let err = ProcedureCoverage::from_text(&stripped, &procedures)
            .expect_err("missing coverage row must be refused");
        assert!(
            err.to_string().contains("graph.kiting"),
            "error must name missing procedure: {err}"
        );
    }

    #[test]
    fn a_branch_requirement_never_stands_alone_or_under_mode_any() {
        let procedures = Procedures::embedded().expect("parse procedures.toml");
        let coverage = ProcedureCoverage::embedded().expect("parse procedure_coverage.toml");
        let subsequent = coverage.get("events.subsequent").expect("registered");
        let declared: Vec<(RecordKind, bool)> = subsequent
            .requirements
            .iter()
            .map(|requirement| (requirement.kind, requirement.branch))
            .collect();
        assert_eq!(
            declared,
            [
                (RecordKind::PostedEntries, false),
                (RecordKind::PeriodTransitions, true)
            ]
        );

        let refused = |from: &str, to: &str| {
            assert_eq!(PROCEDURE_COVERAGE_TOML.matches(from).count(), 1, "{from}");
            ProcedureCoverage::from_text(&PROCEDURE_COVERAGE_TOML.replace(from, to), &procedures)
                .expect_err(to)
                .to_string()
        };
        let requirement = "procedure = \"reversal.patterns\"\nkind = \"posted_entries\"\n";
        let alone = refused(requirement, &format!("{requirement}branch = true\n"));
        assert!(alone.contains("only branch requirements"), "{alone}");
        let unreadable = refused(requirement, &format!("{requirement}branch = \"yes\"\n"));
        assert!(unreadable.contains("not true or false"), "{unreadable}");
        let any = refused(
            "[[coverage]]\nprocedure = \"events.subsequent\"\n",
            "[[coverage]]\nprocedure = \"events.subsequent\"\nmode = \"any\"\n",
        );
        assert!(any.contains("mode \"any\""), "{any}");
    }

    #[test]
    fn record_kind_round_trips_tags_and_names() {
        for &kind in RecordKind::ALL {
            assert_eq!(RecordKind::parse(kind.as_str()), Some(kind));
            assert_eq!(RecordKind::from_tag(kind.tag()), Some(kind));
        }
        assert_eq!(RecordKind::from_tag(0), None);
        assert_eq!(RecordKind::parse("nonexistent"), None);
    }
}
