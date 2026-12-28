//! Litigation production tooling: projections over journaled [`fa_journal::ProductionProfile`]
//! and [`fa_journal::BatesRange`] vertices, privilege logs, and FRE 902(13)/(14) technical
//! certification packages (plan §11.8, §13.2–§13.4, Appendix A; beads `fa-6l9`, `fa-9ccl`).
//!
//! All litigation production metadata lives in the journal (`fa_journal::production`
//! and `fa_journal::attestation`) outside the immutable `Document` payload so
//! `doc_commit` never changes when a document is Bates-stamped, designated under
//! a protective order, or marked as an exhibit in one or more matters.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::attestation::{AttestationClaim, Subject};
use fa_journal::custody::CustodyBody;
use fa_journal::{DocumentRead, KernelError, Produced, ProductionView, RedactedView};
use fa_model::{
    ControlPayload, DecodeError, EncodeError, Entry, EntryClass, EntryOrigin, IntakeSource, Oid,
    Reader, Writer,
};
use fa_time::DateDay;
use fgdb_crypto::Hasher;
use fgdb_types::{CommitSeq, VId};

use crate::bundle::{Bundle, ProductionReceipt};
use crate::journal::{Journal, Record};
use crate::state::StoredCheckpoint;

pub const PRIVILEGE_LOG_DOMAIN: &[u8] = b"fa:privilege-log:v1";
pub const FRE_902_11_DOMAIN: &[u8] = b"fa:fre-902-11:v1";
pub const FRE_902_11_COUNTS_FORMAT: &[u8] = b"fa:fre-902-11-counts:v1";
pub const FRE_902_11_COUNTS_DOMAIN: &[u8] = b"fa:fre-902-11-counts:v1";
pub const DEFAULT_LATE_DELAY_DAYS: i64 = 30;
const NANOS_PER_DAY: u64 = 86_400_000_000_000;
pub const MAX_BATES_PREFIX_BYTES: usize = fa_journal::production::MAX_BATES_PREFIX_BYTES;
pub const MAX_MATTER_ID_BYTES: usize = fa_journal::production::MAX_MATTER_BYTES;
pub const MAX_EXHIBIT_LABEL_BYTES: usize = fa_journal::attestation::MAX_EXHIBIT_LABEL_BYTES;

fn hash_domain(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(domain);
    h.update(bytes);
    h.finalize().0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Confidentiality designation under a matter's protective order (Appendix A `ProductionProfile`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfidentialityDesignation {
    None = 0,
    Confidential = 1,
    AttorneysEyesOnly = 2,
    HighlyConfidential = 3,
}

impl ConfidentialityDesignation {
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::None),
            1 => Some(Self::Confidential),
            2 => Some(Self::AttorneysEyesOnly),
            3 => Some(Self::HighlyConfidential),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Confidential => "CONFIDENTIAL",
            Self::AttorneysEyesOnly => "ATTORNEYS' EYES ONLY",
            Self::HighlyConfidential => "HIGHLY CONFIDENTIAL",
        }
    }
}

/// Load-file format selector on a [`fa_journal::ProductionProfile`] (Appendix A `load_file_format: u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadFileFormat {
    ConcordanceDatOpt = 1,
    EdrmXml = 2,
    Both = 3,
}

impl LoadFileFormat {
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::ConcordanceDatOpt),
            2 => Some(Self::EdrmXml),
            3 => Some(Self::Both),
            _ => None,
        }
    }
}

/// Errors returned when validating or projecting litigation production metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProductionError {
    InvalidField(&'static str),
    BatesOverflow,
    Encode(EncodeError),
    Decode(DecodeError),
}

impl core::fmt::Display for ProductionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidField(field) => write!(f, "invalid production field: {field}"),
            Self::BatesOverflow => write!(f, "Bates number overflow"),
            Self::Encode(e) => write!(f, "{e}"),
            Self::Decode(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ProductionError {}

impl From<EncodeError> for ProductionError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<DecodeError> for ProductionError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

/// Contiguous Bates number range assigned to a document in a specific matter (plan §13.2),
/// projected from a journaled [`fa_journal::BatesRange`] and [`fa_journal::ProductionProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatesAssignment {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub matter_id: String,
    pub bates_prefix: String,
    pub start_number: u64,
    pub end_number: u64,
    pub page_count: u64,
    pub designation: ConfidentialityDesignation,
}

impl BatesAssignment {
    /// Project a journaled [`fa_journal::BatesRange`] under its [`fa_journal::ProductionProfile`].
    pub fn from_journaled(
        profile: &fa_journal::ProductionProfile,
        range: &fa_journal::BatesRange,
    ) -> Result<Self, ProductionError> {
        if profile.matter.trim().is_empty() {
            return Err(ProductionError::InvalidField("matter_id"));
        }
        if profile.bates_prefix.trim().is_empty() {
            return Err(ProductionError::InvalidField("bates_prefix"));
        }
        if range.start == 0 {
            return Err(ProductionError::InvalidField("start_number"));
        }
        if range.end < range.start {
            return Err(ProductionError::InvalidField("bates_range"));
        }
        let page_count = range
            .end
            .checked_sub(range.start)
            .and_then(|diff| diff.checked_add(1))
            .ok_or(ProductionError::BatesOverflow)?;
        let designation = ConfidentialityDesignation::from_tag(range.designation)
            .ok_or(ProductionError::InvalidField("designation"))?;
        Ok(Self {
            document_oid: range.document,
            doc_commit: range.doc_commit,
            matter_id: profile.matter.clone(),
            bates_prefix: profile.bates_prefix.clone(),
            start_number: range.start,
            end_number: range.end,
            page_count,
            designation,
        })
    }

    #[must_use]
    pub fn beg_bates(&self) -> String {
        format!("{}-{:08}", self.bates_prefix, self.start_number)
    }

    #[must_use]
    pub fn end_bates(&self) -> String {
        format!("{}-{:08}", self.bates_prefix, self.end_number)
    }

    #[must_use]
    pub fn range_label(&self) -> String {
        format!("{}..={}", self.beg_bates(), self.end_bates())
    }
}

/// Project every [`BatesAssignment`] from a journaled [`Produced`] outcome.
pub fn bates_assignments_from_produced(
    produced: &Produced,
) -> Result<Vec<BatesAssignment>, ProductionError> {
    produced
        .ranges
        .iter()
        .map(|r| BatesAssignment::from_journaled(&produced.profile, &r.range))
        .collect()
}

/// Project every [`BatesAssignment`] from a journaled [`ProductionView`].
pub fn bates_assignments_from_view(
    view: &ProductionView,
) -> Result<Vec<BatesAssignment>, ProductionError> {
    view.ranges
        .iter()
        .map(|r| BatesAssignment::from_journaled(&view.profile, &r.range))
        .collect()
}

/// How a privileged or protected document was treated in the production (plan §13.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivilegeTreatment {
    /// Document withheld in its entirety; only its public commitment and privilege row are disclosed.
    WithheldInFull,
    /// Document produced via a governed [`RedactedView`]; `withheld_chunks` of `total_chunks` were redacted.
    RedactedInPart {
        contract_id: u16,
        withheld_chunks: usize,
        total_chunks: usize,
    },
}

impl PrivilegeTreatment {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::WithheldInFull => "WITHHELD_IN_FULL".to_string(),
            Self::RedactedInPart {
                contract_id,
                withheld_chunks,
                total_chunks,
            } => format!(
                "REDACTED_IN_PART(contract={contract_id}, withheld_chunks={withheld_chunks}/{total_chunks})"
            ),
        }
    }
}

/// Caller-supplied metadata describing the privilege claim on a redacted or withheld document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeMetadata {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub date: DateDay,
    pub author: String,
    pub recipients: Vec<String>,
    pub description: String,
    pub basis: String,
}

/// One row of a matter's privilege log (plan §13.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeLogRow {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub bates_range: Option<String>,
    /// The document's date; `None` (rendered `UNSPECIFIED`) when no privilege
    /// metadata states it, never a made-up day.
    pub date: Option<DateDay>,
    pub author: String,
    pub recipients: Vec<String>,
    pub description: String,
    pub basis: String,
    pub treatment: PrivilegeTreatment,
}

/// Deterministic privilege log generated from a matter's redacted views and
/// withheld documents (plan §13.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeLog {
    pub matter_id: String,
    pub rows: Vec<PrivilegeLogRow>,
}

/// A Markdown table cell: a `|` would end the cell and a line break the row,
/// shifting every later column of the log under another header, and a `<`
/// could open an element that hides the rest of the page.
fn table_cell(text: &str) -> String {
    text.replace('|', "/")
        .replace(['\n', '\r'], " ")
        .replace('<', "&lt;")
}

impl PrivilegeLog {
    /// Build a deterministic privilege log for `matter_id` from the documents
    /// observed during bundle production (`reads`), any documents withheld in
    /// full (`withheld_in_full`), the privilege metadata map (`metadata`), and
    /// the matter's journaled [`BatesAssignment`] projections.
    pub fn build(
        matter_id: impl Into<String>,
        reads: &BTreeMap<Oid, DocumentRead>,
        withheld_in_full: &[Oid],
        metadata: &BTreeMap<Oid, PrivilegeMetadata>,
        assignments: &[BatesAssignment],
    ) -> Result<Self, ProductionError> {
        let matter_id = matter_id.into();
        if matter_id.trim().is_empty() {
            return Err(ProductionError::InvalidField("matter_id"));
        }
        let mut rows = Vec::new();

        for (oid, read) in reads {
            if let DocumentRead::Redacted(view) = read {
                let withheld_chunks = count_withheld_chunks(view);
                if withheld_chunks > 0 {
                    let meta = metadata.get(oid);
                    if let Some(m) = meta
                        && (m.document_oid != *oid || m.doc_commit != view.doc_commit)
                    {
                        return Err(ProductionError::InvalidField(
                            "redacted document PrivilegeMetadata does not match document identity",
                        ));
                    }
                    let bates_range = assignments
                        .iter()
                        .find(|a| a.matter_id == matter_id && &a.document_oid == oid)
                        .map(BatesAssignment::range_label);
                    rows.push(PrivilegeLogRow {
                        document_oid: *oid,
                        doc_commit: view.doc_commit,
                        bates_range,
                        date: meta.map(|m| m.date),
                        author: meta
                            .map_or_else(|| "UNSPECIFIED".to_string(), |m| m.author.clone()),
                        recipients: meta.map_or_else(Vec::new, |m| m.recipients.clone()),
                        description: meta.map_or_else(
                            || format!("Document governed by redaction contract {}", view.contract),
                            |m| m.description.clone(),
                        ),
                        basis: meta.map_or_else(
                            || format!("Redaction contract {}", view.contract),
                            |m| m.basis.clone(),
                        ),
                        treatment: PrivilegeTreatment::RedactedInPart {
                            contract_id: view.contract,
                            withheld_chunks,
                            total_chunks: view.chunks.len(),
                        },
                    });
                }
            }
        }

        let mut sorted_withheld = withheld_in_full.to_vec();
        sorted_withheld.sort();
        sorted_withheld.dedup();
        for oid in sorted_withheld {
            if reads.contains_key(&oid) {
                return Err(ProductionError::InvalidField(
                    "withheld_in_full document was already produced",
                ));
            }
            let Some(meta) = metadata.get(&oid) else {
                return Err(ProductionError::InvalidField(
                    "withheld_in_full document missing PrivilegeMetadata",
                ));
            };
            if meta.document_oid != oid {
                return Err(ProductionError::InvalidField(
                    "withheld_in_full PrivilegeMetadata document_oid mismatch",
                ));
            }
            rows.push(PrivilegeLogRow {
                document_oid: oid,
                doc_commit: meta.doc_commit,
                bates_range: None,
                date: Some(meta.date),
                author: meta.author.clone(),
                recipients: meta.recipients.clone(),
                description: meta.description.clone(),
                basis: meta.basis.clone(),
                treatment: PrivilegeTreatment::WithheldInFull,
            });
        }

        rows.sort_by_key(|r| r.document_oid);
        Ok(Self { matter_id, rows })
    }

    /// Render the privilege log as a deterministic Markdown table.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "# Privilege Log — Matter `{}`\n\n\
             | Document OID | BLAKE3 Commitment | Bates Range | Date | Author | Recipients | Basis | Treatment | Description |\n\
             | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
            self.matter_id
        );
        for row in &self.rows {
            let bates = row.bates_range.as_deref().unwrap_or("WITHHELD");
            let recipients = row.recipients.join("; ");
            out.push_str(&format!(
                "| `{}` | `{}` | {} | {} | {} | {} | {} | {} | {} |\n",
                hex(&row.document_oid.0),
                hex(&row.doc_commit),
                table_cell(bates),
                row.date
                    .map_or_else(|| "UNSPECIFIED".to_string(), |d| d.to_string()),
                table_cell(&row.author),
                table_cell(&recipients),
                table_cell(&row.basis),
                row.treatment.label(),
                table_cell(&row.description),
            ));
        }
        out
    }

    pub fn digest(&self) -> [u8; 32] {
        hash_domain(PRIVILEGE_LOG_DOMAIN, self.to_markdown().as_bytes())
    }
}

fn count_withheld_chunks(view: &RedactedView) -> usize {
    view.chunks
        .iter()
        .filter(|c| matches!(c, fa_journal::ViewChunk::Withheld(_)))
        .count()
}

/// FRE 902(13) / 902(14) technical self-authentication package (plan §13.4).
///
/// States strictly the technical predicates established by the `.fab` bundle,
/// the signed [`ProductionReceipt`], the [`StoredCheckpoint`], and the
/// standalone `fa-verify` verifier. It never states a legal conclusion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fre902Package {
    pub matter_id: String,
    pub book_id_hex: String,
    pub branch_id_hex: String,
    pub through_seq: CommitSeq,
    pub leaf_count: u64,
    pub checkpoint_oid_hex: String,
    pub bundle_digest_hex: String,
    pub signer_key_id_hex: String,
    pub signer_public_key_hex: String,
    pub produced_at_seq: CommitSeq,
    pub document_commitments: Vec<(Oid, u8, [u8; 32], Option<String>)>,
    pub declaration_template_md: String,
    pub verification_procedure_md: String,
    pub adverse_party_notice_template_md: String,
}

impl Fre902Package {
    /// Construct the FRE 902(13)/(14) technical certification package for a
    /// produced `.fab` [`Bundle`], its [`StoredCheckpoint`], its signed
    /// [`ProductionReceipt`], the book's Ed25519 `signer_public_key`, the
    /// matter's [`BatesAssignment`]s, and each produced document's registered
    /// native `kind` byte.
    pub fn generate(
        matter_id: impl Into<String>,
        bundle: &Bundle,
        checkpoint: &StoredCheckpoint,
        receipt: &ProductionReceipt,
        signer_public_key: &[u8; 32],
        assignments: &[BatesAssignment],
        document_kinds: &BTreeMap<Oid, u8>,
    ) -> Result<Self, ProductionError> {
        let matter_id = matter_id.into();
        if matter_id.trim().is_empty() {
            return Err(ProductionError::InvalidField("matter_id"));
        }
        if receipt.body.bundle_digest != bundle.digest {
            return Err(ProductionError::InvalidField(
                "receipt bundle_digest does not match bundle",
            ));
        }
        if crate::checkpoint::signer_key_id(signer_public_key) != receipt.signer_key_id {
            return Err(ProductionError::InvalidField(
                "signer_public_key does not match receipt signer_key_id",
            ));
        }
        if !checkpoint
            .checkpoint
            .signatures
            .iter()
            .any(|s| s.signer_key_id == receipt.signer_key_id)
        {
            return Err(ProductionError::InvalidField(
                "checkpoint is not signed by signer_public_key",
            ));
        }
        let stmt = &checkpoint.checkpoint.body.statement;
        let book_id_hex = hex(&stmt.book_id.0);
        let branch_id_hex = hex(&stmt.branch_id.0);
        let through_seq = stmt.through_seq;
        let leaf_count = stmt.leaf_count;
        let checkpoint_oid_hex = hex(&checkpoint.oid.0);
        let bundle_digest_hex = hex(&bundle.digest);
        let signer_key_id_hex = hex(&receipt.signer_key_id);
        let signer_public_key_hex = hex(signer_public_key);
        let produced_at_seq = receipt.body.produced_at_seq;
        // The accumulator's own domain separators, never restated by hand.
        let leaf_domain = String::from_utf8_lossy(crate::tree::LEAF_DOMAIN);
        let node_domain = String::from_utf8_lossy(crate::tree::NODE_DOMAIN);

        let mut seen_docs = BTreeSet::new();
        let mut document_commitments: Vec<(Oid, u8, [u8; 32], Option<String>)> = assignments
            .iter()
            .map(|a| {
                if a.matter_id != matter_id {
                    return Err(ProductionError::InvalidField(
                        "assignment matter_id does not match matter_id",
                    ));
                }
                if a.bates_prefix.trim().is_empty()
                    || a.start_number == 0
                    || a.end_number < a.start_number
                    || a.end_number
                        .checked_sub(a.start_number)
                        .and_then(|diff| diff.checked_add(1))
                        != Some(a.page_count)
                {
                    return Err(ProductionError::InvalidField("assignment bates range"));
                }
                if !seen_docs.insert(a.document_oid) {
                    return Err(ProductionError::InvalidField(
                        "duplicate bates assignment for document_oid",
                    ));
                }
                let kind = document_kinds
                    .get(&a.document_oid)
                    .copied()
                    .ok_or(ProductionError::InvalidField("document_kind"))?;
                Ok((a.document_oid, kind, a.doc_commit, Some(a.range_label())))
            })
            .collect::<Result<Vec<_>, ProductionError>>()?;
        document_commitments.sort_by_key(|(oid, _, _, _)| *oid);

        let mut doc_table = String::new();
        if document_commitments.is_empty() {
            doc_table.push_str("| *(none)* | *(none)* | *(none)* | *(none)* |\n");
        } else {
            for (oid, kind, commit, bates) in &document_commitments {
                doc_table.push_str(&format!(
                    "| `{}` | `{}` | `{}` | {} |\n",
                    hex(&oid.0),
                    kind,
                    hex(commit),
                    table_cell(bates.as_deref().unwrap_or("UNSTAMPED")),
                ));
            }
        }

        let declaration_template_md = format!(
            "# Technical Declaration for Electronic System Records and Data (FRE 902(13) / 902(14) Template)\n\
             \n\
             > **Notice of Technical Scope (Plan §13.4):** This template states only the cryptographic and\n\
             > computational predicates established by FrankenAccounting (`fa-notary` and `fa-verify`).\n\
             > Mapping these technical predicates to legal admissibility requirements under Federal Rules\n\
             > of Evidence 902(13), 902(14), and 803(6) is reserved to the declarant and legal counsel.\n\
             \n\
             ## 1. Matter and Production Identification\n\
             - **Matter ID:** `{matter_id}`\n\
             - **Book ID:** `{book_id_hex}`\n\
             - **Branch ID:** `{branch_id_hex}`\n\
             - **Accumulator Prefix:** commit sequence `{}` (`{leaf_count}` journal leaves)\n\
             - **Transparency Checkpoint OID:** `{checkpoint_oid_hex}`\n\
             - **Evidence Bundle Digest (`fa:bundle:v1` BLAKE3):** `{bundle_digest_hex}`\n\
             - **Production Admitted at Commit Sequence:** `{}`\n\
             - **Book Signer Key ID:** `{signer_key_id_hex}`\n\
             - **Book Signer Ed25519 Public Key:** `{signer_public_key_hex}`\n\
             \n\
             ## 2. Per-Document BLAKE3 Commitments (`fa:doc:v1`)\n\
             | Document OID | Kind | BLAKE3 Commitment (`doc_commit`) | Matter Bates Range |\n\
             | :--- | :--- | :--- | :--- |\n\
             {doc_table}\n\
             ## 3. Qualified Person Technical Statement (To Be Completed by Declarant)\n\
             1. I, `[NAME AND TITLE OF QUALIFIED PERSON]`, am familiar with the operation of the FrankenAccounting\n\
                system of record that maintains Book `{book_id_hex}`.\n\
             2. Each journal entry in the produced `.fab` bundle is a leaf of an append-only BLAKE3 Merkle\n\
                Mountain Range (`{leaf_domain}` / `{node_domain}`) whose root at commit sequence `{}` is\n\
                signed by Ed25519 key `{signer_public_key_hex}` in Transparency Checkpoint `{checkpoint_oid_hex}`.\n\
             3. Each cited document is bound at intake by its 256-bit BLAKE3 chunk-tree commitment (`fa:doc:v1`),\n\
                listed in section 2. Any single-bit modification to an entry, a balance proof, the scope index,\n\
                or a document carried inside the bundle causes `fa-verify bundle` to reject the bundle with\n\
                exit code `8` (`verification`). A native document file produced beside the bundle is bound by\n\
                the same commitment but is not read by `fa-verify bundle`; it is checked on its own with\n\
                `fa-verify doc-commit`, which exits `8` when the file does not match its commitment.\n\
             \n\
             I declare under penalty of perjury that the foregoing technical facts are true and correct.\n\
             \n\
             Executed on: `[DATE]`  \n\
             Signature: `____________________________________`  \n\
             Printed Name: `[QUALIFIED PERSON NAME]`\n",
            through_seq.0, produced_at_seq.0, through_seq.0,
        );

        let verification_procedure_md = format!(
            "# Independent Offline Hash-Verification Procedure (`fa-verify`)\n\
             \n\
             Any party or examiner can verify the produced `.fab` bundle and `.receipt` file offline\n\
             using the dependency-free `fa-verify` binary without access to the originating database:\n\
             \n\
             1. **Verify the `.fab` bundle and its `.receipt` (the production receipt):**\n\
                ```sh\n\
                fa-verify bundle <bundle.fab> \\\n\
                  --key {signer_public_key_hex} \\\n\
                  --receipt <bundle.receipt> \\\n\
                  --json\n\
                ```\n\
             2. **Expected Technical Predicates Checked by `fa-verify`:**\n\
                - `bundle_digest` equals `{bundle_digest_hex}`.\n\
                - `checkpoint_oid` equals `{checkpoint_oid_hex}`.\n\
                - Ed25519 signature on the `TransparencyCheckpoint` verifies under public key `{signer_public_key_hex}`.\n\
                - Ed25519 signature on the `ProductionReceipt` verifies under public key `{signer_public_key_hex}` and binds `bundle_digest` `{bundle_digest_hex}`.\n\
                - Every in-scope entry payload hashes to its MMR leaf envelope and verifies against the checkpoint root.\n\
                - Every document stub rebuilds its `fa:doc:v1` commitment from `(kind, length, chunk_root)`.\n\
                - Every included balance proof recomputes the exact debit and credit totals from its leaf contributions.\n\
             3. **Native document files produced beside the bundle** are not read by `fa-verify bundle`. Check\n\
                each against its `Kind` byte and commitment in the declaration's section 2:\n\
                ```sh\n\
                fa-verify doc-commit <native file> --kind <kind> --expect <BLAKE3 commitment> --json\n\
                ```\n\
                A file that does not match exits `8`.\n\
             4. **The business-records certification template** (`FRE902_11_CERTIFICATION.md`), when the\n\
                volume has one, is checked by adding `--certification` and its path to the command in step 1.\n\
                `fa-verify` then recomputes its counts, schedule, custody events and list of weaknesses from the\n\
                bundle, and exits `8` when one differs. The template names what that check does not cover.\n"
        );

        let adverse_party_notice_template_md = format!(
            "# Notice of Intent to Offer Certified Electronic Records (FRE 902(13) / 902(14) Notice Template)\n\
             \n\
             - **Matter:** `{matter_id}`\n\
             - **Producing Party:** `[PRODUCING PARTY]`\n\
             - **Receiving Party:** `[ADVERSE PARTY / COUNSEL]`\n\
             - **Evidence Bundle Digest (`fa:bundle:v1`):** `{bundle_digest_hex}`\n\
             - **Checkpoint OID:** `{checkpoint_oid_hex}`\n\
             - **Verification Public Key (Ed25519):** `{signer_public_key_hex}`\n\
             \n\
             Please take notice that `[PRODUCING PARTY]` intends to offer the electronic accounting\n\
             records contained in evidence bundle `{bundle_digest_hex}` (and the accompanying technical\n\
             declaration) into evidence. Copies of the `.fab` bundle, its detached production\n\
             `.receipt`, the discovery load files, and the standalone `fa-verify` verification procedure\n\
             are provided herewith for inspection and independent cryptographic verification.\n"
        );

        Ok(Self {
            matter_id,
            book_id_hex,
            branch_id_hex,
            through_seq,
            leaf_count,
            checkpoint_oid_hex,
            bundle_digest_hex,
            signer_key_id_hex,
            signer_public_key_hex,
            produced_at_seq,
            document_commitments,
            declaration_template_md,
            verification_procedure_md,
            adverse_party_notice_template_md,
        })
    }
}

/// Recorded principal kind resolved from optional `PrincipalRecord` controls in
/// the journal (bead `fa-r8zg.46`). Unregistered principals are explicitly
/// reported as `Unknown` (`"unknown kind"`), never guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordedPrincipalKind {
    Person,
    System,
    Agent,
    Unknown,
}

impl RecordedPrincipalKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::System => "system",
            Self::Agent => "agent",
            Self::Unknown => "unknown kind",
        }
    }

    fn from_policy_kind_str(kind: &str) -> Self {
        match kind {
            "human" => Self::Person,
            "service" => Self::System,
            "agent" => Self::Agent,
            _ => Self::Unknown,
        }
    }
}

/// Optional legal-counsel review record for the FRE 902(11) template wording.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounselReview {
    pub reviewer: String,
    pub reviewed_on: DateDay,
}

/// A journaled `TimeTick`, corroborated by its source's monotonic clock, that
/// bounds when an entry was recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockBound {
    pub tick_vid: VId,
    pub commit_seq: CommitSeq,
    pub observed_utc_ns: u64,
    pub observed_day: DateDay,
}

/// A custody receipt or transfer record associated with a cited document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyReceiptFact {
    pub event_vid: VId,
    pub document_oid: Oid,
    pub commit_seq: CommitSeq,
    pub kind: String,
    pub detail: String,
}

/// Source-document provenance fact supporting Rule 803(6)(A) ("or from
/// information transmitted by someone with knowledge").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceDocumentFact {
    pub document_oid: Oid,
    pub doc_commit: [u8; 32],
    pub grade_tag: Option<u8>,
    pub grade_label: String,
    pub retrieved_by: Option<VId>,
    pub reviewed_by: Vec<VId>,
}

/// Specific weakness a records custodian must see before signing a 902(11)
/// certification (bead `fa-r8zg.46`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WeakItemReason {
    LateRecording {
        delay_days: i64,
    },
    AgentMade,
    ManualAssertion {
        reason_code: u16,
    },
    Migrated {
        source_system: String,
        claimed_recorded_at_ns: Option<i64>,
    },
}

impl WeakItemReason {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::LateRecording { delay_days } => {
                format!("recorded late ({delay_days} days after effective date)")
            }
            Self::AgentMade => "entered by an agent principal".to_string(),
            Self::ManualAssertion { reason_code } => {
                format!("rests on a ManualAssertion (reason code {reason_code})")
            }
            Self::Migrated {
                source_system,
                claimed_recorded_at_ns,
            } => match claimed_recorded_at_ns {
                Some(ns) => format!(
                    "migrated from `{}` (original recording time {ns} ns is claimed only)",
                    table_cell(source_system)
                ),
                None => format!(
                    "migrated from `{}` (original recording time not supplied; claimed migration provenance only)",
                    table_cell(source_system)
                ),
            },
        }
    }
}

/// A flagged entry in the FRE 902(11) weaknesses schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fre90211WeakItem {
    pub entry_vid: VId,
    pub recorded_seq: CommitSeq,
    pub effective_date: Option<DateDay>,
    pub reasons: Vec<WeakItemReason>,
}

/// Recorded facts extracted from the journal for one disclosed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fre90211EntryFact {
    /// The entry's leaf in the journal prefix, by which `fa-verify` finds it
    /// in the bundle.
    pub leaf_index: u64,
    pub entry_vid: VId,
    pub entry_class: EntryClass,
    pub effective_date: Option<DateDay>,
    pub recorded_seq: CommitSeq,
    pub lower_clock_bound: Option<ClockBound>,
    pub upper_clock_bound: Option<ClockBound>,
    pub delay_days: Option<i64>,
    pub principal: VId,
    pub principal_kind: RecordedPrincipalKind,
    pub session: Option<VId>,
    pub source_documents: Vec<SourceDocumentFact>,
    pub weak_reasons: Vec<WeakItemReason>,
}

/// Recomputable summary counts carried by an FRE 902(11) template and checked
/// offline by `fa-verify` (bead `fa-r8zg.46`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fre90211Counts {
    pub total_entries: u64,
    pub disclosed_entries: u64,
    pub privileged_withheld_entries: u64,
    pub delay_before_effective_date: u64,
    pub delay_within_1_day: u64,
    pub delay_2_to_7_days: u64,
    pub delay_8_to_30_days: u64,
    pub delay_over_30_days: u64,
    pub no_clock_evidence: u64,
    pub principal_person: u64,
    pub principal_system: u64,
    pub principal_agent: u64,
    pub principal_unknown_kind: u64,
    pub weak_late_entries: u64,
    pub weak_agent_made_entries: u64,
    pub weak_manual_assertion_entries: u64,
    pub weak_migrated_entries: u64,
    pub custody_receipt_count: u64,
}

impl Fre90211Counts {
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(FRE_902_11_COUNTS_FORMAT)
            .u64(self.total_entries)
            .u64(self.disclosed_entries)
            .u64(self.privileged_withheld_entries)
            .u64(self.delay_before_effective_date)
            .u64(self.delay_within_1_day)
            .u64(self.delay_2_to_7_days)
            .u64(self.delay_8_to_30_days)
            .u64(self.delay_over_30_days)
            .u64(self.no_clock_evidence)
            .u64(self.principal_person)
            .u64(self.principal_system)
            .u64(self.principal_agent)
            .u64(self.principal_unknown_kind)
            .u64(self.weak_late_entries)
            .u64(self.weak_agent_made_entries)
            .u64(self.weak_manual_assertion_entries)
            .u64(self.weak_migrated_entries)
            .u64(self.custody_receipt_count);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if r.bytes(64, "fre902_11_counts.format")? != FRE_902_11_COUNTS_FORMAT {
            return Err(r.invalid("fre902_11_counts.format"));
        }
        let counts = Self {
            total_entries: r.u64("fre902_11_counts.total_entries")?,
            disclosed_entries: r.u64("fre902_11_counts.disclosed_entries")?,
            privileged_withheld_entries: r.u64("fre902_11_counts.privileged_withheld_entries")?,
            delay_before_effective_date: r.u64("fre902_11_counts.delay_before_effective_date")?,
            delay_within_1_day: r.u64("fre902_11_counts.delay_within_1_day")?,
            delay_2_to_7_days: r.u64("fre902_11_counts.delay_2_to_7_days")?,
            delay_8_to_30_days: r.u64("fre902_11_counts.delay_8_to_30_days")?,
            delay_over_30_days: r.u64("fre902_11_counts.delay_over_30_days")?,
            no_clock_evidence: r.u64("fre902_11_counts.no_clock_evidence")?,
            principal_person: r.u64("fre902_11_counts.principal_person")?,
            principal_system: r.u64("fre902_11_counts.principal_system")?,
            principal_agent: r.u64("fre902_11_counts.principal_agent")?,
            principal_unknown_kind: r.u64("fre902_11_counts.principal_unknown_kind")?,
            weak_late_entries: r.u64("fre902_11_counts.weak_late_entries")?,
            weak_agent_made_entries: r.u64("fre902_11_counts.weak_agent_made_entries")?,
            weak_manual_assertion_entries: r
                .u64("fre902_11_counts.weak_manual_assertion_entries")?,
            weak_migrated_entries: r.u64("fre902_11_counts.weak_migrated_entries")?,
            custody_receipt_count: r.u64("fre902_11_counts.custody_receipt_count")?,
        };
        r.finish()?;
        Ok(counts)
    }

    pub fn digest(&self) -> Result<[u8; 32], EncodeError> {
        Ok(hash_domain(FRE_902_11_COUNTS_DOMAIN, &self.encode()?))
    }

    /// Compare two count tables field-by-field, returning all differences.
    #[must_use]
    pub fn diff(&self, other: &Self) -> Vec<String> {
        let mut diffs = Vec::new();
        let mut check = |name: &str, a: u64, b: u64| {
            if a != b {
                diffs.push(format!("{name}: declared {a} != recomputed {b}"));
            }
        };
        check("total_entries", self.total_entries, other.total_entries);
        check(
            "disclosed_entries",
            self.disclosed_entries,
            other.disclosed_entries,
        );
        check(
            "privileged_withheld_entries",
            self.privileged_withheld_entries,
            other.privileged_withheld_entries,
        );
        check(
            "delay_before_effective_date",
            self.delay_before_effective_date,
            other.delay_before_effective_date,
        );
        check(
            "delay_within_1_day",
            self.delay_within_1_day,
            other.delay_within_1_day,
        );
        check(
            "delay_2_to_7_days",
            self.delay_2_to_7_days,
            other.delay_2_to_7_days,
        );
        check(
            "delay_8_to_30_days",
            self.delay_8_to_30_days,
            other.delay_8_to_30_days,
        );
        check(
            "delay_over_30_days",
            self.delay_over_30_days,
            other.delay_over_30_days,
        );
        check(
            "no_clock_evidence",
            self.no_clock_evidence,
            other.no_clock_evidence,
        );
        check(
            "principal_person",
            self.principal_person,
            other.principal_person,
        );
        check(
            "principal_system",
            self.principal_system,
            other.principal_system,
        );
        check(
            "principal_agent",
            self.principal_agent,
            other.principal_agent,
        );
        check(
            "principal_unknown_kind",
            self.principal_unknown_kind,
            other.principal_unknown_kind,
        );
        check(
            "weak_late_entries",
            self.weak_late_entries,
            other.weak_late_entries,
        );
        check(
            "weak_agent_made_entries",
            self.weak_agent_made_entries,
            other.weak_agent_made_entries,
        );
        check(
            "weak_manual_assertion_entries",
            self.weak_manual_assertion_entries,
            other.weak_manual_assertion_entries,
        );
        check(
            "weak_migrated_entries",
            self.weak_migrated_entries,
            other.weak_migrated_entries,
        );
        check(
            "custody_receipt_count",
            self.custody_receipt_count,
            other.custody_receipt_count,
        );
        diffs
    }
}

fn provenance_grade_label(tag: u8) -> &'static str {
    match tag {
        1 => "ThirdPartySigned",
        2 => "Connector",
        3 => "HumanUpload",
        4 => "AgentUpload",
        5 => "Generated",
        _ => "UnknownGrade",
    }
}

fn utc_ns_to_date_day(observed_utc_ns: u64) -> Option<DateDay> {
    let days = observed_utc_ns / NANOS_PER_DAY;
    i32::try_from(days).ok().map(DateDay)
}

/// A clock record with its leaf index.
type ClockLeaf = (usize, ClockBound);

/// The journal records an FRE 902(11) certification states facts from (bead
/// `fa-r8zg.46`), each with its leaf index. The certification and the format
/// 1.6 bundle section both select through this one index, so the bundle
/// carries exactly the records the certification rests on.
pub(crate) struct RecordingFacts {
    /// Every corroborated `TimeTick`, in leaf order. The book's own clock
    /// certificates take no other either.
    ticks: Vec<ClockLeaf>,
    /// Each registered principal's newest generation.
    principals: BTreeMap<VId, (usize, u32, RecordedPrincipalKind)>,
    /// The `ManualAssertion` attestations on each proposal, in leaf order.
    assertions: BTreeMap<[u8; 32], Vec<(usize, u16)>>,
    /// The custody events of each document, in leaf order, its import receipt
    /// first. A document received before the book accumulated evidence records
    /// has no receipt here, so its later events could not be chained to one,
    /// and it is left out.
    custody: BTreeMap<Oid, Vec<(usize, CustodyReceiptFact)>>,
    /// The principals that reviewed each document, ascending.
    reviewers: BTreeMap<Oid, BTreeSet<VId>>,
}

impl RecordingFacts {
    /// Index `journal`, and return its entries beside it so a caller decodes
    /// each leaf once.
    fn of(journal: &Journal) -> Result<(Self, Vec<(usize, Entry)>), KernelError> {
        let mut facts = Self {
            ticks: Vec::new(),
            principals: BTreeMap::new(),
            assertions: BTreeMap::new(),
            custody: BTreeMap::new(),
            reviewers: BTreeMap::new(),
        };
        let mut entries = Vec::new();
        let mut received: BTreeSet<Oid> = BTreeSet::new();
        for (index, leaf) in journal.leaves.iter().enumerate() {
            match leaf.record()? {
                Record::Entry(entry) => {
                    if let Some(ControlPayload::TimeTick {
                        observed_utc_ns,
                        monotonic_ok: true,
                        ..
                    }) = &entry.proposal.control
                        && let Some(observed_day) = utc_ns_to_date_day(*observed_utc_ns)
                    {
                        facts.ticks.push((
                            index,
                            ClockBound {
                                tick_vid: leaf.vid,
                                commit_seq: leaf.envelope.commit_seq,
                                observed_utc_ns: *observed_utc_ns,
                                observed_day,
                            },
                        ));
                    }
                    if let Some(record) = fa_journal::principal::record_of(&entry.proposal)
                        && facts
                            .principals
                            .get(&record.principal)
                            .is_none_or(|(_, newest, _)| record.generation >= *newest)
                    {
                        let kind =
                            RecordedPrincipalKind::from_policy_kind_str(record.kind.as_str());
                        facts
                            .principals
                            .insert(record.principal, (index, record.generation, kind));
                    }
                    entries.push((index, *entry));
                }
                Record::Attestation(stored) => {
                    match (&stored.attestation.claim, stored.attestation.subject) {
                        (
                            AttestationClaim::ManualAssertion { reason_code, .. },
                            Subject::Proposal(digest),
                        ) => facts
                            .assertions
                            .entry(digest)
                            .or_default()
                            .push((index, *reason_code)),
                        (AttestationClaim::Reviewed { .. }, Subject::Document(document)) => {
                            facts
                                .reviewers
                                .entry(document)
                                .or_default()
                                .insert(stored.attestation.principal);
                        }
                        _ => {}
                    }
                }
                Record::Custody(event) => {
                    if event.index == 0 {
                        received.insert(event.document_oid);
                    }
                    let (kind, detail) = custody_text(&event.body);
                    facts.custody.entry(event.document_oid).or_default().push((
                        index,
                        CustodyReceiptFact {
                            event_vid: leaf.vid,
                            document_oid: event.document_oid,
                            commit_seq: leaf.envelope.commit_seq,
                            kind: kind.to_string(),
                            detail,
                        },
                    ));
                }
                Record::Supplement(_) | Record::Access(_) => {}
            }
        }
        facts
            .custody
            .retain(|document, _| received.contains(document));
        Ok((facts, entries))
    }

    /// The last clock record at or before `recorded`, and the first at or
    /// after it. Leaves ascend by commit sequence, so both are found by
    /// bisection.
    fn clock_bounds(&self, recorded: CommitSeq) -> (Option<&ClockLeaf>, Option<&ClockLeaf>) {
        let after = self
            .ticks
            .partition_point(|(_, t)| t.commit_seq <= recorded);
        let upper = self.ticks.partition_point(|(_, t)| t.commit_seq < recorded);
        (
            after.checked_sub(1).and_then(|i| self.ticks.get(i)),
            self.ticks.get(upper),
        )
    }

    /// What a certification of the accounting entries among `in_scope` (leaf
    /// indices) rests on: which of the `withheld` documents they cite, and the
    /// leaves, ascending, less those already in scope. A control entry, and an
    /// entry that cites a withheld document, are not certified and need no
    /// leaf: no custody event of a withheld document is ever among them.
    pub(crate) fn behind(
        journal: &Journal,
        in_scope: &[usize],
        withheld: &BTreeSet<Oid>,
    ) -> Result<(BTreeSet<Oid>, BTreeSet<usize>), KernelError> {
        let (facts, entries) = Self::of(journal)?;
        let in_scope: BTreeSet<usize> = in_scope.iter().copied().collect();
        let mut withheld_cited = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        for (index, entry) in &entries {
            if !in_scope.contains(index) || entry.proposal.control.is_some() {
                continue;
            }
            let evidence = &entry.proposal.evidence;
            let mut cites_withheld = false;
            for cited in evidence {
                if withheld.contains(&cited.document_oid) {
                    withheld_cited.insert(cited.document_oid);
                    cites_withheld = true;
                }
            }
            if cites_withheld {
                continue;
            }
            let Some(leaf) = journal.leaves.get(*index) else {
                continue;
            };
            let (lower, upper) = facts.clock_bounds(leaf.envelope.commit_seq);
            leaves.extend(lower.iter().chain(&upper).map(|(i, _)| *i));
            if let Some((i, _, _)) = facts.principals.get(&entry.proposal.principal_ref) {
                leaves.insert(*i);
            }
            if let Some(assertions) = facts.assertions.get(&entry.proposal_digest) {
                leaves.extend(assertions.iter().map(|(i, _)| *i));
            }
            for cited in evidence {
                if let Some(events) = facts.custody.get(&cited.document_oid) {
                    leaves.extend(events.iter().map(|(i, _)| *i));
                }
            }
        }
        Ok((
            withheld_cited,
            leaves.difference(&in_scope).copied().collect(),
        ))
    }
}

/// A custody event as the certification states it: its kind, and its parties.
fn custody_text(body: &CustodyBody) -> (&'static str, String) {
    match body {
        CustodyBody::Receipt {
            source,
            received_by,
            ..
        } => {
            let from = match source {
                IntakeSource::Upload { principal } => {
                    format!("uploaded by {:032x}", principal.0)
                }
                IntakeSource::Connector { name, version } => {
                    format!("fetched by connector {name} {version}")
                }
                IntakeSource::Email { message_id } => format!("from e-mail message {message_id}"),
                IntakeSource::Scan { device } => format!("scanned on {device}"),
            };
            (
                "ImportReceipt",
                format!("{from}, received by {:032x}", received_by.0),
            )
        }
        CustodyBody::Transfer { from, to } => (
            "CustodyTransfer",
            format!("from {:032x} to {:032x}", from.0, to.0),
        ),
    }
}

/// FRE 902(11) / Rule 803(6) business-records certification template generated
/// directly from journaled facts (plan §13.4, bead `fa-r8zg.46`).
///
/// States recorded facts and explicit weaknesses only; never signs or asserts
/// legal admissibility. All three Rule 803(6) statements are left unsigned for
/// a named custodian to review and execute after legal counsel review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fre90211Certification {
    pub matter_id: String,
    pub book_id_hex: String,
    pub branch_id_hex: String,
    pub through_seq: CommitSeq,
    pub checkpoint_oid_hex: String,
    pub bundle_digest_hex: String,
    pub counts: Fre90211Counts,
    pub entries: Vec<Fre90211EntryFact>,
    pub custody_receipts: Vec<CustodyReceiptFact>,
    pub weak_items: Vec<Fre90211WeakItem>,
    pub counsel_review: Option<CounselReview>,
    pub template_md: String,
    pub counts_digest: [u8; 32],
    pub template_digest: [u8; 32],
}

impl Fre90211Certification {
    /// Build an unsigned FRE 902(11) business-records certification template
    /// from the authenticated `journal` prefix, the produced `bundle`,
    /// `checkpoint`, `receipt` and capability-filtered `reads`.
    ///
    /// It covers the accounting entries among `in_scope_entries`, or every
    /// accounting entry of `journal` when `None`. A control entry records what
    /// happened to the book, not a transaction, and is never covered. An entry
    /// that cites one of `withheld_documents` (withheld in full as privileged)
    /// is counted and left out of the schedule. `bundle` must carry the records
    /// the facts rest on (format 1.6): a page nobody can recompute is not
    /// written.
    #[allow(clippy::too_many_arguments)]
    pub fn generate(
        matter_id: impl Into<String>,
        journal: &Journal,
        in_scope_entries: Option<&BTreeSet<VId>>,
        bundle: &Bundle,
        checkpoint: &StoredCheckpoint,
        receipt: &ProductionReceipt,
        reads: &BTreeMap<Oid, DocumentRead>,
        withheld_documents: &BTreeSet<Oid>,
        counsel_review: Option<CounselReview>,
    ) -> Result<Self, ProductionError> {
        let matter_id = matter_id.into();
        // The page is judged as text and read as Markdown: a `<` could open
        // an element or comment that hides the facts below it, so the
        // verifier takes none, and none is written.
        if matter_id.trim().is_empty() || matter_id.contains('<') {
            return Err(ProductionError::InvalidField("matter_id"));
        }
        if counsel_review
            .as_ref()
            .is_some_and(|review| review.reviewer.contains('<'))
        {
            return Err(ProductionError::InvalidField("counsel_review.reviewer"));
        }
        if receipt.body.bundle_digest != bundle.digest {
            return Err(ProductionError::InvalidField(
                "receipt bundle_digest does not match bundle",
            ));
        }
        if !bundle.carries_recording_facts() {
            return Err(ProductionError::InvalidField(
                "bundle without the records an FRE 902(11) certification rests on",
            ));
        }

        let (facts, journal_entries) = RecordingFacts::of(journal)
            .map_err(|_| ProductionError::InvalidField("journal leaf decode"))?;

        let mut counts = Fre90211Counts::default();
        let mut entries = Vec::new();
        let mut weak_items = Vec::new();
        let mut withheld_cited: BTreeSet<Oid> = BTreeSet::new();
        let mut custody_seen: BTreeSet<Oid> = BTreeSet::new();
        let mut custody_receipts: Vec<(usize, CustodyReceiptFact)> = Vec::new();

        for (leaf_index, entry) in journal_entries {
            let leaf = journal
                .leaves
                .get(leaf_index)
                .ok_or(ProductionError::InvalidField("journal leaf index"))?;
            let (entry_vid, recorded_seq) = (leaf.vid, leaf.envelope.commit_seq);
            if entry.proposal.control.is_some()
                || in_scope_entries.is_some_and(|scope| !scope.contains(&entry_vid))
            {
                continue;
            }
            counts.total_entries += 1;
            let withheld: Vec<Oid> = entry
                .proposal
                .evidence
                .iter()
                .map(|cited| cited.document_oid)
                .filter(|document| withheld_documents.contains(document))
                .collect();
            if !withheld.is_empty() {
                counts.privileged_withheld_entries += 1;
                withheld_cited.extend(withheld);
                continue;
            }
            counts.disclosed_entries += 1;

            let effective_date = leaf.envelope.effective_day.map(DateDay);
            let (lower, upper) = facts.clock_bounds(recorded_seq);
            let lower_clock_bound = lower.map(|(_, tick)| *tick);
            let upper_clock_bound = upper.map(|(_, tick)| *tick);

            let mut weak_reasons = Vec::new();
            let delay_days = match effective_date {
                Some(eff) => {
                    if let Some(upper) = upper_clock_bound {
                        let monotonic_conflict = lower_clock_bound
                            .is_some_and(|lower| lower.observed_day > upper.observed_day);
                        if monotonic_conflict {
                            counts.no_clock_evidence += 1;
                            None
                        } else {
                            let delay = i64::from(upper.observed_day.0) - i64::from(eff.0);
                            if delay < 0 {
                                counts.delay_before_effective_date += 1;
                            } else if delay <= 1 {
                                counts.delay_within_1_day += 1;
                            } else if delay <= 7 {
                                counts.delay_2_to_7_days += 1;
                            } else if delay <= 30 {
                                counts.delay_8_to_30_days += 1;
                            } else {
                                counts.delay_over_30_days += 1;
                                counts.weak_late_entries += 1;
                                weak_reasons
                                    .push(WeakItemReason::LateRecording { delay_days: delay });
                            }
                            Some(delay)
                        }
                    } else if let Some(lower) = lower_clock_bound {
                        let lower_delay = i64::from(lower.observed_day.0) - i64::from(eff.0);
                        if lower_delay > DEFAULT_LATE_DELAY_DAYS {
                            counts.delay_over_30_days += 1;
                            counts.weak_late_entries += 1;
                            weak_reasons.push(WeakItemReason::LateRecording {
                                delay_days: lower_delay,
                            });
                            Some(lower_delay)
                        } else {
                            counts.no_clock_evidence += 1;
                            None
                        }
                    } else {
                        counts.no_clock_evidence += 1;
                        None
                    }
                }
                None => {
                    counts.no_clock_evidence += 1;
                    None
                }
            };

            let principal = entry.proposal.principal_ref;
            let principal_kind = facts
                .principals
                .get(&principal)
                .map_or(RecordedPrincipalKind::Unknown, |(_, _, kind)| *kind);
            match principal_kind {
                RecordedPrincipalKind::Person => counts.principal_person += 1,
                RecordedPrincipalKind::System => counts.principal_system += 1,
                RecordedPrincipalKind::Agent => {
                    counts.principal_agent += 1;
                    counts.weak_agent_made_entries += 1;
                    weak_reasons.push(WeakItemReason::AgentMade);
                }
                RecordedPrincipalKind::Unknown => counts.principal_unknown_kind += 1,
            }

            if let Some(assertions) = facts.assertions.get(&entry.proposal_digest) {
                counts.weak_manual_assertion_entries += 1;
                weak_reasons.extend(assertions.iter().map(|(_, reason_code)| {
                    WeakItemReason::ManualAssertion {
                        reason_code: *reason_code,
                    }
                }));
            }

            if let EntryOrigin::Migration {
                source_system,
                source_recorded_at_ns,
                ..
            } = &entry.proposal.origin
            {
                counts.weak_migrated_entries += 1;
                weak_reasons.push(WeakItemReason::Migrated {
                    source_system: source_system.clone(),
                    claimed_recorded_at_ns: *source_recorded_at_ns,
                });
            }

            let mut source_documents = Vec::new();
            for ev_ref in &entry.proposal.evidence {
                let (grade_tag, grade_label, retrieved_by) = match reads.get(&ev_ref.document_oid) {
                    Some(DocumentRead::Full(doc)) => (
                        Some(doc.grade),
                        provenance_grade_label(doc.grade).to_string(),
                        Some(doc.retrieved_by),
                    ),
                    Some(DocumentRead::Redacted(_)) => (None, "RedactedView".to_string(), None),
                    None => (None, "Unproduced/Withheld".to_string(), None),
                };
                let reviewed_by = facts
                    .reviewers
                    .get(&ev_ref.document_oid)
                    .map(|reviewers| reviewers.iter().copied().collect())
                    .unwrap_or_default();
                source_documents.push(SourceDocumentFact {
                    document_oid: ev_ref.document_oid,
                    doc_commit: ev_ref.doc_commit,
                    grade_tag,
                    grade_label,
                    retrieved_by,
                    reviewed_by,
                });
                if let Some(events) = facts.custody.get(&ev_ref.document_oid)
                    && custody_seen.insert(ev_ref.document_oid)
                {
                    custody_receipts.extend(events.iter().cloned());
                }
            }

            if !weak_reasons.is_empty() {
                weak_items.push(Fre90211WeakItem {
                    entry_vid,
                    recorded_seq,
                    effective_date,
                    reasons: weak_reasons.clone(),
                });
            }

            entries.push(Fre90211EntryFact {
                leaf_index: leaf_index as u64,
                entry_vid,
                entry_class: entry.proposal.class,
                effective_date,
                recorded_seq,
                lower_clock_bound,
                upper_clock_bound,
                delay_days,
                principal,
                principal_kind,
                session: entry.proposal.session_ref,
                source_documents,
                weak_reasons,
            });
        }
        custody_receipts.sort_by_key(|(leaf_index, _)| *leaf_index);
        let custody_receipts: Vec<CustodyReceiptFact> =
            custody_receipts.into_iter().map(|(_, fact)| fact).collect();
        counts.custody_receipt_count = custody_receipts.len() as u64;

        let stmt = &checkpoint.checkpoint.body.statement;
        let book_id_hex = hex(&stmt.book_id.0);
        let branch_id_hex = hex(&stmt.branch_id.0);
        let through_seq = stmt.through_seq;
        let checkpoint_oid_hex = hex(&checkpoint.oid.0);
        let bundle_digest_hex = hex(&bundle.digest);
        let counts_digest = counts
            .digest()
            .map_err(|_| ProductionError::InvalidField("fre902_11_counts encode"))?;
        let counts_digest_hex = hex(&counts_digest);

        let review_banner = match &counsel_review {
            Some(review) => format!(
                "reviewed by {} on {}",
                table_cell(&review.reviewer),
                review.reviewed_on
            ),
            None => "wording not reviewed by counsel".to_string(),
        };

        let mut entries_table = String::new();
        if entries.is_empty() {
            entries_table.push_str(
                "| *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* | *(none)* |\n",
            );
        } else {
            for e in &entries {
                let eff = e
                    .effective_date
                    .map_or_else(|| "UNDATED".to_string(), |d| d.to_string());
                let clock = match (e.lower_clock_bound, e.upper_clock_bound) {
                    (Some(lo), Some(hi)) => format!(
                        "{} (seq {}) .. {} (seq {})",
                        lo.observed_day, lo.commit_seq.0, hi.observed_day, hi.commit_seq.0
                    ),
                    (None, Some(hi)) => format!("<= {} (seq {})", hi.observed_day, hi.commit_seq.0),
                    (Some(lo), None) => format!(">= {} (seq {})", lo.observed_day, lo.commit_seq.0),
                    (None, None) => "no clock evidence".to_string(),
                };
                let delay = e
                    .delay_days
                    .map_or_else(|| "unknown".to_string(), |d| format!("{d}d"));
                let session = e
                    .session
                    .map_or_else(|| "none".to_string(), |s| format!("{:032x}", s.0));
                let docs = if e.source_documents.is_empty() {
                    "*(none)*".to_string()
                } else {
                    e.source_documents
                        .iter()
                        .map(|d| format!("`{}` ({})", hex(&d.document_oid.0), d.grade_label))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                entries_table.push_str(&format!(
                    "| `{}` | `{:032x}` | {} | `{}` | {} | {} | `{:032x}` ({}) | `{}` | {} |\n",
                    e.leaf_index,
                    e.entry_vid.0,
                    eff,
                    e.recorded_seq.0,
                    clock,
                    delay,
                    e.principal.0,
                    e.principal_kind.label(),
                    session,
                    docs,
                ));
            }
        }

        let mut custody_table = String::new();
        if custody_receipts.is_empty() {
            custody_table.push_str("| *(none)* | *(none)* | *(none)* | *(none)* |\n");
        } else {
            for c in &custody_receipts {
                custody_table.push_str(&format!(
                    "| `{:032x}` | `{}` | `{}` | {} ({}) |\n",
                    c.event_vid.0,
                    hex(&c.document_oid.0),
                    c.commit_seq.0,
                    table_cell(&c.kind),
                    table_cell(&c.detail),
                ));
            }
        }

        let mut weak_section = String::new();
        if weak_items.is_empty() {
            weak_section.push_str("- *(no late, agent-made, manual-assertion, or migrated entries detected among disclosed entries)*\n");
        } else {
            for item in &weak_items {
                let eff = item
                    .effective_date
                    .map_or_else(|| "UNDATED".to_string(), |d| d.to_string());
                let reasons = item
                    .reasons
                    .iter()
                    .map(WeakItemReason::describe)
                    .collect::<Vec<_>>()
                    .join("; ");
                weak_section.push_str(&format!(
                    "- Entry `{:032x}` (effective {}, recorded seq `{}`): {}\n",
                    item.entry_vid.0, eff, item.recorded_seq.0, reasons,
                ));
            }
        }

        let privileged_note = if counts.privileged_withheld_entries > 0 {
            let documents: Vec<String> = withheld_cited
                .iter()
                .map(|document| format!("`{}`", hex(&document.0)))
                .collect();
            format!(
                "\n> **Privileged Records Withheld:** `{}` entries cite a document withheld in full and are left out of the schedule above. The Privilege Log lists each such document: {}.\n",
                counts.privileged_withheld_entries,
                documents.join(", "),
            )
        } else {
            String::new()
        };

        // `fa-verify` compares sections 2 to 4 line by line, so they hold
        // nothing but facts, and what a reader must know stands before them.
        let template_md = format!(
            "# Business-Records Certification Template (FRE 902(11) / Rule 803(6))\n\
             \n\
             > **Wording Status:** {review_banner}.\n\
             > **Notice of Scope (Plan §13.4):** This tool states recorded facts only and never signs\n\
             > or asserts legal conclusions. Legal counsel decides admissibility under Federal Rules\n\
             > of Evidence 902(11) and 803(6). Federal Rule of Evidence 902(12) (certified foreign\n\
             > records, which requires a different oath) is out of scope. State business-records rules\n\
             > differ by jurisdiction and are not claimed.\n\
             \n\
             ## 1. Matter and Production Identification\n\
             - **Matter ID:** `{matter_id}`\n\
             - **Book ID:** `{book_id_hex}`\n\
             - **Branch ID:** `{branch_id_hex}`\n\
             - **Journal Prefix Through Sequence:** `{}`\n\
             - **Transparency Checkpoint OID:** `{checkpoint_oid_hex}`\n\
             - **Evidence Bundle Digest (`fa:bundle:v1`):** `{bundle_digest_hex}`\n\
             - **FRE 902(11) Counts Digest (`fa:fre-902-11-counts:v1`):** `{counts_digest_hex}`\n\
             \n\
             `fa-verify bundle`, given the evidence bundle and this file as its `--certification`, recomputes\n\
             sections 2, 3 and 4 from the bundle alone. Only a clock record that its source's monotonic clock\n\
             corroborated counts as clock evidence. A custody event or a manual assertion that was recorded\n\
             before the book accumulated evidence records is not seen: a document received then shows no\n\
             custody event, not even a later one, and an entry whose manual assertion was recorded then is not\n\
             counted as asserted. The check does not cover the matter, the wording, the documents' grades, the\n\
             VID of an entry whose own record does not determine it, or whether a privilege covers a withheld\n\
             document. Text outside sections 2 to 4 is not checked and\n\
             may contradict them. That the journal holds no nearer clock record, newer principal registration,\n\
             further manual assertion or further custody event than the bundle carries rests on the signed\n\
             production receipt.\n\
             \n\
             Text added to this page may hold no angle bracket and no code block, since either could hide\n\
             facts: write an e-mail address without brackets. `fa-verify` refuses a page that holds one.\n\
             \n\
             ## 2. Recorded Fact Counts (Recomputable Offline)\n\
             \n\
             | Metric | Count |\n\
             | :--- | ---: |\n\
             | Total in-scope entries | {} |\n\
             | Disclosed entries | {} |\n\
             | Privileged entries withheld | {} |\n\
             | Recorded before effective date | {} |\n\
             | Recorded within 1 day of effective date | {} |\n\
             | Recorded 2–7 days after effective date | {} |\n\
             | Recorded 8–30 days after effective date | {} |\n\
             | Recorded more than 30 days after effective date | {} |\n\
             | No clock evidence (delay unknown) | {} |\n\
             | Principal kind: person | {} |\n\
             | Principal kind: system | {} |\n\
             | Principal kind: agent | {} |\n\
             | Principal kind: unknown kind | {} |\n\
             | Weak items: late recording (>30 days) | {} |\n\
             | Weak items: agent-made | {} |\n\
             | Weak items: manual assertion | {} |\n\
             | Weak items: migrated (original recording time claimed only) | {} |\n\
             | Custody events of cited documents | {} |\n\
             \n\
             ## 3. Journaled Facts Supporting Rule 803(6)\n\
             ### 3(A). Per-Entry Recording, Clock Bounds, Principal, Session, and Information Sources\n\
             | Leaf | Entry VID | Effective Date | Recorded Seq | Bounding Clock Evidence | Delay | Principal (Kind) | Session | Source Documents & Grades |\n\
             | ---: | :--- | :--- | ---: | :--- | ---: | :--- | :--- | :--- |\n\
             {entries_table}{privileged_note}\n\
             ### 3(B). Custody Events\n\
             | Event VID | Document OID | Commit Seq | Event |\n\
             | :--- | :--- | ---: | :--- |\n\
             {custody_table}\n\
             ## 4. Weaknesses Requiring Custodian and Counsel Review Before Signing\n\
             {weak_section}\n\
             ## 5. Custodian Certification Statements (UNSIGNED — To Be Completed by a Named Person)\n\
             I, `[NAME AND TITLE OF RECORDS CUSTODIAN]`, being the custodian of records (or another\n\
             qualified person) for `[ORGANIZATION]`, am reviewing the facts above and, if accurate\n\
             to my personal knowledge, must independently verify and complete each of the following\n\
             statements required by Federal Rule of Evidence 803(6)(A)–(C) and 902(11):\n\
             \n\
             1. `[ ]` **Rule 803(6)(A) — Made at or near the time by, or from information transmitted by,\n\
                someone with knowledge:** Each record listed above was made at or near the time of the\n\
                event recorded by, or from information transmitted by, someone with knowledge.\n\
             2. `[ ]` **Rule 803(6)(B) — Kept in the course of a regularly conducted activity:** Each\n\
                record was kept in the course of a regularly conducted activity of `[ORGANIZATION]`.\n\
             3. `[ ]` **Rule 803(6)(C) — Regular practice:** Making the record was a regular practice\n\
                of that activity.\n\
             \n\
             Executed on: `[DATE]`  \n\
             Signature: `____________________________________`  \n\
             Printed Name: `[RECORDS CUSTODIAN NAME]`  \n\
             Title: `[TITLE]`\n\
             \n\
             ## 6. Counsel Pre-Trial Checklist (For Counsel — Not Tracked as Done)\n\
             - `[ ]` Give an adverse party reasonable written notice of the intent to offer these\n\
               records under Federal Rule of Evidence 902(11).\n\
             - `[ ]` Make the records and completed written certification available for inspection\n\
               sufficiently in advance of trial.\n\
             - `[ ]` Review section 4 weaknesses (late, agent-made, manual-assertion, and migrated\n\
               entries) with the custodian before signature.\n",
            through_seq.0,
            counts.total_entries,
            counts.disclosed_entries,
            counts.privileged_withheld_entries,
            counts.delay_before_effective_date,
            counts.delay_within_1_day,
            counts.delay_2_to_7_days,
            counts.delay_8_to_30_days,
            counts.delay_over_30_days,
            counts.no_clock_evidence,
            counts.principal_person,
            counts.principal_system,
            counts.principal_agent,
            counts.principal_unknown_kind,
            counts.weak_late_entries,
            counts.weak_agent_made_entries,
            counts.weak_manual_assertion_entries,
            counts.weak_migrated_entries,
            counts.custody_receipt_count,
        );

        let template_digest = hash_domain(FRE_902_11_DOMAIN, template_md.as_bytes());
        Ok(Self {
            matter_id,
            book_id_hex,
            branch_id_hex,
            through_seq,
            checkpoint_oid_hex,
            bundle_digest_hex,
            counts,
            entries,
            custody_receipts,
            weak_items,
            counsel_review,
            template_md,
            counts_digest,
            template_digest,
        })
    }
}

/// Complete output of a matter-scoped litigation production over an authenticated
/// `.fab` bundle and signed receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatterProductionPackage {
    pub matter_id: String,
    pub bundle: Bundle,
    pub receipt: ProductionReceipt,
    pub bates_assignments: Vec<BatesAssignment>,
    pub privilege_log: PrivilegeLog,
    pub fre902: Fre902Package,
}

/// Assemble a [`MatterProductionPackage`] from an already-produced [`Bundle`],
/// its [`StoredCheckpoint`], its signed [`ProductionReceipt`], the capability-filtered
/// `reads` observed during bundle assembly, the journaled [`BatesAssignment`]
/// projections, `withheld_in_full` document OIDs, and `privilege_metadata`.
#[allow(clippy::too_many_arguments)]
pub fn assemble_matter_package(
    matter_id: &str,
    bundle: Bundle,
    checkpoint: &StoredCheckpoint,
    receipt: ProductionReceipt,
    signer_public_key: &[u8; 32],
    reads: &BTreeMap<Oid, DocumentRead>,
    bates_assignments: Vec<BatesAssignment>,
    withheld_in_full: &[Oid],
    privilege_metadata: &BTreeMap<Oid, PrivilegeMetadata>,
) -> Result<MatterProductionPackage, KernelError> {
    let privilege_log = PrivilegeLog::build(
        matter_id,
        reads,
        withheld_in_full,
        privilege_metadata,
        &bates_assignments,
    )
    .map_err(|e| KernelError::Corrupt(e.to_string()))?;

    let mut document_kinds: BTreeMap<Oid, u8> = BTreeMap::new();
    let mut document_commits: BTreeMap<Oid, [u8; 32]> = BTreeMap::new();
    for (oid, read) in reads {
        let (kind, commit) = match read {
            DocumentRead::Full(doc) => (doc.kind, doc.doc_commit()),
            DocumentRead::Redacted(view) => (view.kind, view.doc_commit),
        };
        document_kinds.insert(*oid, kind);
        document_commits.insert(*oid, commit);
    }
    for assignment in &bates_assignments {
        let Some(expected_commit) = document_commits.get(&assignment.document_oid) else {
            return Err(KernelError::Corrupt(
                "bates assignment references a document not present in reads".into(),
            ));
        };
        if assignment.doc_commit != *expected_commit {
            return Err(KernelError::Corrupt(
                "bates assignment doc_commit does not match produced document".into(),
            ));
        }
    }

    let fre902 = Fre902Package::generate(
        matter_id,
        &bundle,
        checkpoint,
        &receipt,
        signer_public_key,
        &bates_assignments,
        &document_kinds,
    )
    .map_err(|e| KernelError::Corrupt(e.to_string()))?;

    Ok(MatterProductionPackage {
        matter_id: matter_id.to_string(),
        bundle,
        receipt,
        bates_assignments,
        privilege_log,
        fre902,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Statement;
    use crate::bundle::ReceiptBody;
    use crate::checkpoint::{CheckpointBody, TransparencyCheckpoint};
    use crate::sign::{CheckpointSigner, SigningKey};
    use fa_journal::{BatesRange, ProductionProfile as JournalProfile, ViewChunk};
    use fa_model::Id128;
    use fgdb_types::VId;

    #[test]
    fn bates_assignment_projects_journaled_profile_and_range() {
        let profile = JournalProfile {
            book_id: Id128([1; 16]),
            matter: "SEC-2026-0042".into(),
            bates_prefix: "ACME-SEC".into(),
            first_bates: 1,
            load_file_format: LoadFileFormat::Both.tag(),
            protective_order: Some(Oid([0x11; 32])),
        };
        let range = BatesRange {
            document: Oid([0x22; 32]),
            doc_commit: [0x99; 32],
            start: 1,
            end: 3,
            designation: ConfidentialityDesignation::Confidential.tag(),
        };
        let assignment = BatesAssignment::from_journaled(&profile, &range).unwrap();
        assert_eq!(assignment.beg_bates(), "ACME-SEC-00000001");
        assert_eq!(assignment.end_bates(), "ACME-SEC-00000003");
        assert_eq!(
            assignment.range_label(),
            "ACME-SEC-00000001..=ACME-SEC-00000003"
        );
        assert_eq!(
            assignment.designation,
            ConfidentialityDesignation::Confidential
        );
    }

    #[test]
    fn privilege_log_and_fre902_package_reflect_redactions_and_technical_predicates() {
        let doc_redacted_oid = Oid([0xAA; 32]);
        let doc_withheld_oid = Oid([0xBB; 32]);

        let view = RedactedView {
            original: doc_redacted_oid,
            doc_commit: [0x11; 32],
            kind: 1,
            size: 8192,
            contract: 1,
            chunks: vec![
                ViewChunk::Disclosed(vec![b'a'; 4096]),
                ViewChunk::Withheld([0x22; 32]),
            ],
        };
        let mut reads = BTreeMap::new();
        reads.insert(doc_redacted_oid, DocumentRead::Redacted(view));

        let mut metadata = BTreeMap::new();
        metadata.insert(
            doc_redacted_oid,
            PrivilegeMetadata {
                document_oid: doc_redacted_oid,
                doc_commit: [0x11; 32],
                date: DateDay::from_ymd(2026, 3, 15).unwrap(),
                author: "Controller <controller@acme.example>".into(),
                recipients: vec!["Outside Counsel <counsel@firm.example>".into()],
                description: "Board packet with legal advice section on chunk 1".into(),
                basis: "Attorney-Client Privilege (Contract 1)".into(),
            },
        );
        metadata.insert(
            doc_withheld_oid,
            PrivilegeMetadata {
                document_oid: doc_withheld_oid,
                doc_commit: [0x33; 32],
                date: DateDay::from_ymd(2026, 3, 20).unwrap(),
                author: "General Counsel <gc@acme.example>".into(),
                recipients: vec!["CFO <cfo@acme.example>".into()],
                description: "Litigation strategy memorandum".into(),
                basis: "Work-Product Doctrine".into(),
            },
        );

        let assignments = vec![BatesAssignment {
            document_oid: doc_redacted_oid,
            doc_commit: [0x11; 32],
            matter_id: "MATTER-SEC".into(),
            bates_prefix: "ACME-SEC".into(),
            start_number: 10,
            end_number: 11,
            page_count: 2,
            designation: ConfidentialityDesignation::Confidential,
        }];

        let key = SigningKey::from_seed(&[7; 32]);
        let statement = Statement {
            book_id: Id128([1; 16]),
            branch_id: Id128([2; 16]),
            through_seq: CommitSeq(50),
            leaf_count: 12,
            root: [3; 32],
        };
        let cp = TransparencyCheckpoint::sign(
            CheckpointBody {
                statement,
                state_oid: Oid([9; 32]),
                scope_index_root: [4; 32],
                substrate_chain_commitment: [5; 32],
                witness_policy_oid: None,
                time_evidence_oid: None,
                totals_index_root: None,
            },
            &[&key as &dyn CheckpointSigner],
        )
        .unwrap();
        let cp_bytes = cp.canonical_bytes().unwrap();
        let stored_cp = StoredCheckpoint {
            vid: VId(900),
            oid: cp.oid().unwrap(),
            checkpoint: cp,
            bytes: cp_bytes,
        };
        let bundle = Bundle {
            bytes: b"synthetic-bundle-bytes".to_vec(),
            digest: [6; 32],
        };
        let receipt = ProductionReceipt::sign(
            ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: VId(42),
                produced_at_seq: CommitSeq(55),
                capability_commitment: [8; 32],
                time_evidence_oid: None,
            },
            &key,
        )
        .unwrap();

        let pkg = assemble_matter_package(
            "MATTER-SEC",
            bundle,
            &stored_cp,
            receipt,
            &key.public_key(),
            &reads,
            assignments,
            &[doc_withheld_oid],
            &metadata,
        )
        .unwrap();

        assert_eq!(pkg.privilege_log.rows.len(), 2);
        assert_eq!(
            pkg.privilege_log.rows[0].treatment,
            PrivilegeTreatment::RedactedInPart {
                contract_id: 1,
                withheld_chunks: 1,
                total_chunks: 2,
            }
        );
        assert_eq!(
            pkg.privilege_log.rows[0].bates_range.as_deref(),
            Some("ACME-SEC-00000010..=ACME-SEC-00000011")
        );
        assert_eq!(
            pkg.privilege_log.rows[1].treatment,
            PrivilegeTreatment::WithheldInFull
        );
        assert_eq!(pkg.privilege_log.rows[1].bates_range, None);

        let md = pkg.privilege_log.to_markdown();
        assert!(md.contains("REDACTED_IN_PART(contract=1, withheld_chunks=1/2)"));
        assert!(md.contains("WITHHELD_IN_FULL"));

        assert!(
            pkg.fre902
                .declaration_template_md
                .contains(&pkg.fre902.bundle_digest_hex)
        );
        assert!(
            pkg.fre902
                .verification_procedure_md
                .contains("fa-verify bundle")
        );
        assert!(
            pkg.fre902
                .adverse_party_notice_template_md
                .contains("MATTER-SEC")
        );

        // The sworn text names the accumulator's real domain separators, and
        // says that native files beside the bundle are checked on their own.
        let declaration = &pkg.fre902.declaration_template_md;
        assert!(
            declaration.contains("`fa:acc-leaf:v1` / `fa:acc-node:v1`"),
            "{declaration}"
        );
        assert!(!declaration.contains("fa:leaf:v1"), "{declaration}");
        assert!(
            declaration.contains("fa-verify doc-commit"),
            "{declaration}"
        );
        assert!(
            declaration.contains(
                "| Document OID | Kind | BLAKE3 Commitment (`doc_commit`) | Matter Bates Range |"
            ),
            "{declaration}"
        );
        assert!(
            declaration.contains(&format!(
                "| `{}` | `1` | `{}` | ACME-SEC-00000010..=ACME-SEC-00000011 |",
                hex(&doc_redacted_oid.0),
                hex(&[0x11; 32])
            )),
            "{declaration}"
        );
        assert!(
            pkg.fre902
                .verification_procedure_md
                .contains("fa-verify doc-commit <native file> --kind <kind> --expect")
        );

        // A `|` or a line break in a cell stays inside its cell.
        let mut log = pkg.privilege_log.clone();
        log.rows[1].description = "Strategy | draft 2\nsee annex".into();
        log.rows[0].bates_range = Some("AB|C00000001..=AB|C00000004".into());
        let md = log.to_markdown();
        let columns = md
            .lines()
            .find(|line| line.starts_with("| Document OID"))
            .unwrap()
            .matches('|')
            .count();
        let rows: Vec<&str> = md.lines().filter(|line| line.starts_with("| `")).collect();
        assert_eq!(rows.len(), log.rows.len(), "{md}");
        for row in rows {
            assert_eq!(row.matches('|').count(), columns, "{row}");
        }
    }

    #[test]
    fn privilege_log_and_fre902_refuse_inconsistent_production_inputs() {
        let doc_a = Oid([0xAA; 32]);
        let doc_b = Oid([0xBB; 32]);
        let full_doc = fa_journal::Document {
            book_id: Id128([1; 16]),
            kind: 1,
            mime: "application/pdf".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"full document".to_vec(),
        };
        let redacted_view = RedactedView {
            original: doc_a,
            doc_commit: [0x11; 32],
            kind: 1,
            size: 8192,
            contract: 1,
            chunks: vec![
                ViewChunk::Disclosed(vec![b'a'; 4096]),
                ViewChunk::Withheld([0x22; 32]),
            ],
        };
        let mut reads = BTreeMap::new();
        reads.insert(doc_a, DocumentRead::Redacted(redacted_view));
        reads.insert(doc_b, DocumentRead::Full(full_doc));

        let mut metadata = BTreeMap::new();
        metadata.insert(
            doc_b,
            PrivilegeMetadata {
                document_oid: doc_b,
                doc_commit: [0x33; 32],
                date: DateDay::from_ymd(2026, 3, 20).unwrap(),
                author: "GC".into(),
                recipients: vec!["CFO".into()],
                description: "memo".into(),
                basis: "Privilege".into(),
            },
        );
        // A document already produced in full cannot be logged as WithheldInFull.
        assert!(matches!(
            PrivilegeLog::build("MATTER-SEC", &reads, &[doc_b], &metadata, &[]),
            Err(ProductionError::InvalidField(_))
        ));

        // Mismatched redacted metadata doc_commit is refused.
        let mut bad_redacted_meta = BTreeMap::new();
        bad_redacted_meta.insert(
            doc_a,
            PrivilegeMetadata {
                document_oid: doc_a,
                doc_commit: [0x99; 32],
                date: DateDay::from_ymd(2026, 3, 15).unwrap(),
                author: "Controller".into(),
                recipients: vec![],
                description: "packet".into(),
                basis: "Privilege".into(),
            },
        );
        assert!(matches!(
            PrivilegeLog::build("MATTER-SEC", &reads, &[], &bad_redacted_meta, &[]),
            Err(ProductionError::InvalidField(_))
        ));

        // Mismatched withheld metadata document_oid is refused.
        let doc_c = Oid([0xCC; 32]);
        let mut bad_withheld_meta = BTreeMap::new();
        bad_withheld_meta.insert(
            doc_c,
            PrivilegeMetadata {
                document_oid: doc_b,
                doc_commit: [0x44; 32],
                date: DateDay::from_ymd(2026, 3, 15).unwrap(),
                author: "GC".into(),
                recipients: vec![],
                description: "memo".into(),
                basis: "Privilege".into(),
            },
        );
        assert!(matches!(
            PrivilegeLog::build("MATTER-SEC", &reads, &[doc_c], &bad_withheld_meta, &[]),
            Err(ProductionError::InvalidField(_))
        ));

        // FRE 902 refuses blank matter, bundle/receipt mismatch, key mismatch,
        // unsigned checkpoint, and cross-matter Bates assignments.
        let key_a = SigningKey::from_seed(&[7; 32]);
        let key_b = SigningKey::from_seed(&[8; 32]);
        let cp_body = CheckpointBody {
            statement: Statement {
                book_id: Id128([1; 16]),
                branch_id: Id128([2; 16]),
                through_seq: CommitSeq(50),
                leaf_count: 12,
                root: [3; 32],
            },
            state_oid: Oid([9; 32]),
            scope_index_root: [4; 32],
            substrate_chain_commitment: [5; 32],
            witness_policy_oid: None,
            time_evidence_oid: None,
            totals_index_root: None,
        };
        let cp_a =
            TransparencyCheckpoint::sign(cp_body.clone(), &[&key_a as &dyn CheckpointSigner])
                .unwrap();
        let stored_cp_a = StoredCheckpoint {
            vid: VId(900),
            oid: cp_a.oid().unwrap(),
            bytes: cp_a.canonical_bytes().unwrap(),
            checkpoint: cp_a,
        };
        let cp_b =
            TransparencyCheckpoint::sign(cp_body, &[&key_b as &dyn CheckpointSigner]).unwrap();
        let stored_cp_b = StoredCheckpoint {
            vid: VId(901),
            oid: cp_b.oid().unwrap(),
            bytes: cp_b.canonical_bytes().unwrap(),
            checkpoint: cp_b,
        };
        let bundle = Bundle {
            bytes: b"bundle".to_vec(),
            digest: [6; 32],
        };
        let receipt = ProductionReceipt::sign(
            ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: VId(42),
                produced_at_seq: CommitSeq(55),
                capability_commitment: [8; 32],
                time_evidence_oid: None,
            },
            &key_a,
        )
        .unwrap();
        let mut kinds = BTreeMap::new();
        kinds.insert(doc_a, 1);
        let other_matter_assignment = vec![BatesAssignment {
            document_oid: doc_a,
            doc_commit: [0x11; 32],
            matter_id: "MATTER-OTHER".into(),
            bates_prefix: "OTHER".into(),
            start_number: 1,
            end_number: 1,
            page_count: 1,
            designation: ConfidentialityDesignation::Confidential,
        }];
        let wrong_bundle = Bundle {
            bytes: b"other".to_vec(),
            digest: [0xEE; 32],
        };

        assert!(
            Fre902Package::generate(
                "   ",
                &bundle,
                &stored_cp_a,
                &receipt,
                &key_a.public_key(),
                &[],
                &kinds,
            )
            .is_err()
        );
        assert!(
            Fre902Package::generate(
                "MATTER-SEC",
                &wrong_bundle,
                &stored_cp_a,
                &receipt,
                &key_a.public_key(),
                &[],
                &kinds,
            )
            .is_err()
        );
        assert!(
            Fre902Package::generate(
                "MATTER-SEC",
                &bundle,
                &stored_cp_a,
                &receipt,
                &key_b.public_key(),
                &[],
                &kinds,
            )
            .is_err()
        );
        assert!(
            Fre902Package::generate(
                "MATTER-SEC",
                &bundle,
                &stored_cp_b,
                &receipt,
                &key_a.public_key(),
                &[],
                &kinds,
            )
            .is_err()
        );
        assert!(
            Fre902Package::generate(
                "MATTER-SEC",
                &bundle,
                &stored_cp_a,
                &receipt,
                &key_a.public_key(),
                &other_matter_assignment,
                &kinds,
            )
            .is_err()
        );

        // Redacted-in-part document cannot also be logged as WithheldInFull.
        let mut redacted_meta = BTreeMap::new();
        redacted_meta.insert(
            doc_a,
            PrivilegeMetadata {
                document_oid: doc_a,
                doc_commit: [0x11; 32],
                date: DateDay::from_ymd(2026, 3, 15).unwrap(),
                author: "Controller".into(),
                recipients: vec![],
                description: "packet".into(),
                basis: "Privilege".into(),
            },
        );
        assert!(matches!(
            PrivilegeLog::build("MATTER-SEC", &reads, &[doc_a], &redacted_meta, &[]),
            Err(ProductionError::InvalidField(_))
        ));

        // Inverted or zero Bates ranges and blank profile identifiers refuse cleanly without panicking.
        let valid_profile = JournalProfile {
            book_id: Id128([1; 16]),
            matter: "MATTER-SEC".into(),
            bates_prefix: "ACME-SEC".into(),
            first_bates: 1,
            load_file_format: LoadFileFormat::Both.tag(),
            protective_order: None,
        };
        let mut bad_range = BatesRange {
            document: doc_a,
            doc_commit: [0x11; 32],
            start: 5,
            end: 3,
            designation: ConfidentialityDesignation::Confidential.tag(),
        };
        assert!(matches!(
            BatesAssignment::from_journaled(&valid_profile, &bad_range),
            Err(ProductionError::InvalidField("bates_range"))
        ));
        bad_range.start = 0;
        bad_range.end = 1;
        assert!(matches!(
            BatesAssignment::from_journaled(&valid_profile, &bad_range),
            Err(ProductionError::InvalidField("start_number"))
        ));
        let mut blank_prefix_profile = valid_profile;
        blank_prefix_profile.bates_prefix = "  ".into();
        bad_range.start = 1;
        assert!(matches!(
            BatesAssignment::from_journaled(&blank_prefix_profile, &bad_range),
            Err(ProductionError::InvalidField("bates_prefix"))
        ));

        // Duplicate document_oid assignments and mismatched doc_commit in assemble_matter_package are refused.
        let valid_assignment = BatesAssignment {
            document_oid: doc_a,
            doc_commit: [0x11; 32],
            matter_id: "MATTER-SEC".into(),
            bates_prefix: "ACME-SEC".into(),
            start_number: 1,
            end_number: 2,
            page_count: 2,
            designation: ConfidentialityDesignation::Confidential,
        };
        assert!(
            Fre902Package::generate(
                "MATTER-SEC",
                &bundle,
                &stored_cp_a,
                &receipt,
                &key_a.public_key(),
                std::slice::from_ref(&valid_assignment),
                &kinds,
            )
            .is_ok()
        );
        assert!(matches!(
            Fre902Package::generate(
                "MATTER-SEC",
                &bundle,
                &stored_cp_a,
                &receipt,
                &key_a.public_key(),
                &[valid_assignment.clone(), valid_assignment.clone()],
                &kinds,
            ),
            Err(ProductionError::InvalidField(
                "duplicate bates assignment for document_oid"
            ))
        ));
        let mut wrong_commit_assignment = valid_assignment;
        wrong_commit_assignment.doc_commit = [0x99; 32];
        assert!(
            assemble_matter_package(
                "MATTER-SEC",
                bundle,
                &stored_cp_a,
                receipt,
                &key_a.public_key(),
                &reads,
                vec![wrong_commit_assignment],
                &[],
                &redacted_meta,
            )
            .is_err()
        );
    }
}
