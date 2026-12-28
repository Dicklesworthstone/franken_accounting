//! Litigation production volumes (plan §13.2, Appendix B `Produce`; bead
//! fa-6l9).
//!
//! A production is two acts, sequenced after every document's read and every
//! privilege claim has been judged: [`Book::produce`] journals the Bates
//! assignment (the kernel's `ProductionControl` Produce record, fa-journal
//! `production`), and the volume is rendered for those ranges under the
//! producing capability's own reads:
//!
//! - the load files the matter's profile names (fa-formats `load_file`):
//!   Concordance DAT and Opticon OPT (`concordance_dat_v1`, `opticon_opt_v1`),
//!   EDRM XML (`edrm_xml_v1`), or both; one record per produced document in
//!   production order;
//! - each document's native bytes at `NATIVES/<BEGBATES><ext>`, when the
//!   capability reads them in full. A document the capability reads only
//!   through its redacted view (plan §9.6) is listed with `REDACTED` and its
//!   contract and ships no bytes;
//! - the privilege log (fa-notary `PrivilegeLog`): one row for each produced
//!   document whose redacted view withholds at least one chunk, and one for
//!   each document withheld in full, with the claim's date, author,
//!   recipients, description and basis. A withheld document is never
//!   produced and burns no Bates number; it must carry its claim. A row
//!   without a claim states no date (`UNSPECIFIED`).
//!
//! Two modes name the documents. [`Book::produce_volume`] produces the
//! documents the caller names; it delivers Concordance DAT/OPT only, since
//! EDRM XML binds a bundle digest. [`Book::produce_bundle_volume`] produces
//! an evidence bundle first (Appendix B `Produce`: "bundle with Bates
//! ranges") and numbers the documents its in-scope entries cite, in journal
//! order; its volume adds the `.fab` bundle, its signed `ProductionReceipt`,
//! EDRM XML when the profile names it, the FRE 902(13)/(14) package
//! (fa-notary `Fre902Package`) over the journaled ranges, and, when asked
//! for, the unsigned FRE 902(11) certification of its entries
//! (`Fre90211Certification`), whose facts the bundle then carries.
//!
//! The volume is a pure function of the journaled ranges, the documents'
//! verified bytes, the claims and (in bundle mode) the bundle: rendering it
//! again yields the same files. No-claim boundary: a privilege row records the
//! producer's claim, not the privilege; the FRE 902 package states technical
//! predicates, and admissibility is counsel's call (§13.4).

use std::collections::{BTreeMap, BTreeSet};

use fa_formats::load_file::{
    self, BatesRange as LoadFileBates, ConfidentialityDesignation,
    LoadFileFormat as FormatsLoadFileFormat, LoadFileRecord,
};
use fa_journal::refusal::{KernelError, Refusal, code, exit};
use fa_journal::{
    Capability, DocumentRead, Produced, ProducedDocument, ProductionProfile, ViewChunk,
};
use fa_model::Oid;
use fa_notary::production::{
    Fre902Package, LoadFileFormat as NotaryLoadFileFormat, MatterProductionPackage, PrivilegeLog,
    PrivilegeLogRow, PrivilegeMetadata, PrivilegeTreatment, assemble_matter_package,
    bates_assignments_from_produced,
};
pub use fa_notary::production::{LoadFileFormat, bates_assignments_from_view};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::redaction_contracts::RedactionContracts;
use fa_time::DateDay;
use fgdb_types::VId;

use crate::{Book, BookError, BundleExtras, CertificationRequest, Outcome, ProducedBundle};

/// The default Opticon volume label.
pub const DEFAULT_VOLUME: &str = "VOL001";

/// One privilege claim's metadata (plan §13.2: date, author, recipients,
/// description, basis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivilegeEntry {
    pub date: DateDay,
    pub author: String,
    pub recipients: Vec<String>,
    pub description: String,
    pub basis: String,
}

/// The privilege claims a production carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivilegeClaims {
    /// Documents withheld in full: held by the book, never produced, each
    /// with an entry in `metadata`.
    pub withheld: Vec<Oid>,
    /// Keyed by document: a withheld document, or a produced document the
    /// capability reads only through a redacted view that withholds bytes.
    pub metadata: BTreeMap<Oid, PrivilegeEntry>,
}

/// What a bundle-scoped production adds to its volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleDelivery {
    /// The evidence bundle and its signed receipt, exactly as
    /// `fa bundle produce` writes them; `fa-verify bundle` checks both.
    pub bundle: ProducedBundle,
    /// The book's checkpoint signing key, the trust anchor `fa-verify`
    /// takes as `--key`.
    pub checkpoint_public_key: [u8; 32],
    /// The FRE 902(13)/(14) technical certification package.
    pub fre902: Fre902Package,
}

/// What one production volume delivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProductionVolume {
    pub matter: String,
    pub volume: String,
    /// One record per produced document, in production order.
    pub records: Vec<LoadFileRecord>,
    /// The Concordance load file (`concordance_dat_v1`), when the profile
    /// delivers DAT/OPT.
    pub dat: Option<String>,
    /// The Opticon page cross-reference (`opticon_opt_v1`), beside the DAT.
    pub opt: Option<String>,
    /// The EDRM XML load file (`edrm_xml_v1`), when the profile delivers it
    /// (bundle mode only: it binds the bundle digest).
    pub edrm: Option<String>,
    /// `(native_path, bytes)` for every document read in full, in record
    /// order.
    pub natives: Vec<(String, Vec<u8>)>,
    /// Rows by document oid.
    pub privilege_log: PrivilegeLog,
    /// Bundle mode only.
    pub bundle: Option<BundleDelivery>,
}

/// The file extension a native keeps, from its registered media type.
fn extension(mime: &str) -> &'static str {
    match mime {
        "application/pdf" => ".pdf",
        "text/plain" => ".txt",
        "text/csv" => ".csv",
        "text/html" => ".html",
        "application/json" => ".json",
        "application/xml" | "text/xml" => ".xml",
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/tiff" => ".tif",
        _ => ".bin",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn format_failure(e: fa_formats::FormatError) -> BookError {
    BookError::Kernel(KernelError::Corrupt(format!("production load file: {e}")))
}

fn format_refusal(error: fa_formats::FormatError) -> Refusal {
    usage(
        format!("production load-file metadata cannot be represented exactly: {error}"),
        "plan §13.2 (lossless load-file metadata; validate before assigning Bates numbers)",
        "inspect `fa production list --json`; use a production profile and exhibit metadata representable by its load-file formats before retrying",
    )
}

fn usage(message: String, cite: &str, fix: &str) -> Refusal {
    Refusal::new(code::STRUCTURE, exit::USAGE, message, cite, fix)
}

/// A valid Opticon volume label, judged before any read.
fn volume_label(volume: &str) -> Result<(), Refusal> {
    if volume.is_empty()
        || volume.len() > 64
        || !volume
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(usage(
            format!("`{volume}` is not an Opticon volume label"),
            "opticon_opt_v1 (a volume label names the delivery: no commas or line breaks)",
            "pass --volume with 1..=64 ASCII letters, digits, '-', '_' or '.', for example VOL001",
        ));
    }
    Ok(())
}

const CERTIFICATION_LAW: &str =
    "plan §13.4 (the FRE 902(11) certification is recomputed from its own bundle)";

impl CertificationRequest {
    /// Judge the names the page prints, from the request alone. The page is
    /// read as Markdown and `fa-verify` takes none whose own text holds a
    /// `<`: it could open a comment that hides the facts.
    pub(crate) fn admit(&self) -> Result<(), Refusal> {
        let printable = |name: &str| {
            !name.trim().is_empty() && !name.contains('<') && !name.chars().any(char::is_control)
        };
        if !printable(&self.matter) {
            return Err(usage(
                format!(
                    "the FRE 902(11) certification cannot name matter `{}`: the name must be one line of text without `<`",
                    self.matter.escape_debug()
                ),
                CERTIFICATION_LAW,
                "produce without --with-recording-facts, or open the matter under another name with `fa production open <matter> --bates-prefix <PREFIX>`",
            ));
        }
        match &self.counsel_review {
            Some(review) if !printable(&review.reviewer) => Err(usage(
                format!(
                    "the FRE 902(11) certification cannot name the reviewer `{}`: the name must be one line of text without `<`",
                    review.reviewer.escape_debug()
                ),
                CERTIFICATION_LAW,
                "give --counsel a name on one line, without `<`",
            )),
            _ => Ok(()),
        }
    }
}

/// A Bates prefix becomes part of each native file's single filename.
fn native_prefix(prefix: &str) -> Result<(), Refusal> {
    if prefix.contains(['/', '\\']) {
        return Err(usage(
            format!("Bates prefix `{prefix}` contains a native-file path separator"),
            "plan §13.2 (production native files stay inside their delivery volume)",
            "use a production profile whose Bates prefix contains neither '/' nor '\\'",
        ));
    }
    Ok(())
}

/// A document-named production delivers Concordance DAT/OPT: EDRM XML binds
/// a bundle digest, which only a bundle-scoped production has.
fn documents_mode_format(profile: &ProductionProfile) -> Result<(), Refusal> {
    if NotaryLoadFileFormat::from_tag(profile.load_file_format)
        != Some(NotaryLoadFileFormat::ConcordanceDatOpt)
    {
        return Err(usage(
            format!(
                "matter `{}` delivers EDRM XML (load-file format {}), which binds the production bundle's digest",
                profile.matter, profile.load_file_format
            ),
            "plan §13.2 (load-file export: DAT/OPT or EDRM XML); Appendix B Produce (a bundle with Bates ranges)",
            "produce the matter's documents through a bundle with `fa produce --matter <matter> --bundle [--account <code> --from <date> --to <date> | --entry <vid>...] --out <new-dir>`",
        ));
    }
    Ok(())
}

fn claim_refusal(message: String) -> Refusal {
    usage(
        message,
        "plan §13.2 (a privilege log lists withheld and redacted documents with date, author, recipients, description and basis)",
        "withhold a document with --withhold <oid> and state its claim in --privilege <file.json>: [{\"document\": <oid>, \"date\": \"YYYY-MM-DD\", \"author\": ..., \"recipients\": [...], \"description\": ..., \"basis\": ...}]; claims name only withheld or redacted documents",
    )
}

/// The claims hold together: every withheld document is one the book holds,
/// is not also produced and states its claim; every claim names a withheld
/// document or a produced one delivered only redacted; every claim names its
/// author, description and basis.
fn check_claims(
    claims: &PrivilegeClaims,
    held: &BTreeSet<Oid>,
    produced: &BTreeSet<Oid>,
    redacted: &BTreeSet<Oid>,
) -> Result<(), Refusal> {
    let withheld: BTreeSet<Oid> = claims.withheld.iter().copied().collect();
    if withheld.len() != claims.withheld.len() {
        return Err(claim_refusal(
            "a production withholds each document once".into(),
        ));
    }
    for oid in &withheld {
        if !held.contains(oid) {
            return Err(Refusal::new(
                code::EVIDENCE_UNKNOWN,
                exit::REFUSAL,
                format!("withheld document {} is not in this book", hex(&oid.0)),
                "plan §13.2 (a privilege log names documents the book holds)",
                "name the oid `fa document list --json` prints for the withheld document",
            ));
        }
        if produced.contains(oid) {
            return Err(claim_refusal(format!(
                "document {} is both produced and withheld",
                hex(&oid.0)
            )));
        }
        if !claims.metadata.contains_key(oid) {
            return Err(claim_refusal(format!(
                "withheld document {} has no privilege claim",
                hex(&oid.0)
            )));
        }
    }
    for (oid, entry) in &claims.metadata {
        if !withheld.contains(oid) && !redacted.contains(oid) {
            return Err(claim_refusal(format!(
                "the privilege claim for {} names a document this production neither withholds nor delivers redacted",
                hex(&oid.0)
            )));
        }
        if entry.author.trim().is_empty()
            || entry.description.trim().is_empty()
            || entry.basis.trim().is_empty()
        {
            return Err(claim_refusal(format!(
                "the privilege claim for {} needs an author, a description and a basis",
                hex(&oid.0)
            )));
        }
    }
    Ok(())
}

/// The number of chunks a redacted view withholds.
fn withheld_chunks(read: &DocumentRead) -> usize {
    match read {
        DocumentRead::Full(_) => 0,
        DocumentRead::Redacted(view) => view
            .chunks
            .iter()
            .filter(|c| matches!(c, ViewChunk::Withheld(_)))
            .count(),
    }
}

fn unknown_matter(matter: &str) -> Refusal {
    Refusal::new(
        code::PRODUCTION_UNKNOWN,
        exit::REFUSAL,
        format!("this book has no production profile for matter `{matter}`"),
        "plan §13.2 (a ProductionProfile governs a matter's productions)",
        "list the book's matters with `fa production list --json`, or open one with `fa production open <matter> --bates-prefix <PREFIX>`",
    )
}

impl Book {
    /// Volume preparation and rendering read the current matter, held
    /// document inventory, and document metadata before producing bytes.
    /// Judge those reads before revealing whether any requested matter exists.
    fn admit_volume_reads(
        &self,
        principal: VId,
        capability: &Capability,
        produce: bool,
    ) -> Outcome<()> {
        if let Err(denial) = fa_policy::admit_read(capability, principal, self.context().book_id)
            .and_then(|()| {
                if produce {
                    fa_policy::require(capability, fa_policy::Op::Produce, "produce")
                        .and_then(|()| fa_policy::admit_direct_write(capability))
                } else {
                    Ok(())
                }
            })
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        {
            return Ok(Err(fa_journal::policy::refusal(&denial)));
        }
        self.admit_current(capability)
    }

    fn held_documents(
        &self,
        capability: &Capability,
    ) -> Outcome<BTreeMap<Oid, fa_journal::evidence::DocumentSummary>> {
        Ok(self
            .documents(capability, None)?
            .map(|rows| rows.into_iter().map(|s| (s.oid, s)).collect()))
    }

    /// The matter's profile and the reads and claims a production of
    /// `documents` rests on, all judged before anything is journaled.
    fn admit_production(
        &mut self,
        capability: &Capability,
        matter: &str,
        documents: &[ProducedDocument],
        claims: &PrivilegeClaims,
        volume: &str,
    ) -> Outcome<ProductionProfile> {
        if let Err(refusal) = self.admit_volume_reads(capability.holder(), capability, true)? {
            return Ok(Err(refusal));
        }
        let Some(view) = self.production_internal(matter)? else {
            return Ok(Err(unknown_matter(matter)));
        };
        if let Err(refusal) = volume_label(volume) {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = native_prefix(&view.profile.bates_prefix) {
            return Ok(Err(refusal));
        }
        let dat_opt = matches!(
            FormatsLoadFileFormat::from_tag(view.profile.load_file_format),
            Some(FormatsLoadFileFormat::ConcordanceDatOpt | FormatsLoadFileFormat::Both)
        );
        let metadata_format = if dat_opt {
            "concordance_dat_v1"
        } else {
            "edrm_xml_v1"
        };
        let policy = EvidencePolicy::embedded()?;
        let contracts = RedactionContracts::embedded()?;
        let held = match self.held_documents(capability)? {
            Ok(held) => held,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut redacted = BTreeSet::new();
        for d in documents {
            let read = match self.read_document_for(capability, &d.document)? {
                Err(refusal) => return Ok(Err(refusal)),
                Ok(read) => read,
            };
            if withheld_chunks(&read) > 0 {
                redacted.insert(d.document);
            }
            let Some(summary) = held.get(&d.document) else {
                return Err(BookError::Kernel(KernelError::Corrupt(format!(
                    "readable production document {} is absent from its inventory",
                    hex(&d.document.0)
                ))));
            };
            let document_kind = policy
                .kind_by_tag(summary.kind)
                .map_or_else(|| summary.kind.to_string(), |kind| kind.name.clone());
            let contract = match &read {
                DocumentRead::Full(_) => None,
                DocumentRead::Redacted(view) => Some(
                    contracts
                        .get(view.contract)
                        .map_or_else(|| view.contract.to_string(), |c| c.name.clone()),
                ),
            };
            let labels: Vec<String> = view
                .exhibits
                .iter()
                .filter(|exhibit| exhibit.document == d.document)
                .map(|exhibit| exhibit.label.clone())
                .collect();
            let representable = (|| {
                if dat_opt {
                    // Other DAT text is generated from these components,
                    // numbers, commitments or fixed path extensions.
                    for (field, value) in [
                        ("matter", view.profile.matter.as_str()),
                        ("Bates prefix", view.profile.bates_prefix.as_str()),
                        ("document kind", document_kind.as_str()),
                        ("MIME type", summary.mime.as_str()),
                    ] {
                        load_file::validate_concordance_field(field, value)?;
                    }
                    load_file::validate_opticon_field("matter", &view.profile.matter)?;
                    load_file::validate_opticon_field("Bates prefix", &view.profile.bates_prefix)?;
                    if let Some(contract) = &contract {
                        load_file::validate_concordance_field("redaction contract", contract)?;
                    }
                    for label in &labels {
                        load_file::validate_concordance_field("exhibit label", label)?;
                    }
                }
                load_file::validate_load_metadata(
                    metadata_format,
                    &hex(&d.document.0),
                    &labels,
                    contract.as_deref(),
                )
            })();
            if let Err(error) = representable {
                return Ok(Err(format_refusal(error)));
            }
        }
        let held = held.into_keys().collect();
        let named = documents.iter().map(|d| d.document).collect();
        if let Err(refusal) = check_claims(claims, &held, &named, &redacted) {
            return Ok(Err(refusal));
        }
        Ok(Ok(view.profile))
    }

    /// Produce `documents` in `matter` and render the volume (plan §13.2):
    /// the `produce` op, the matter's profile, the volume, every document's
    /// read under `capability` and every privilege claim are judged before
    /// the Bates assignment is journaled, so a production that could not be
    /// delivered burns no number. Then [`Book::produce`] journals the
    /// assignment and [`Book::production_volume`] renders it.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_volume(
        &mut self,
        capability: &Capability,
        matter: &str,
        documents: Vec<ProducedDocument>,
        claims: &PrivilegeClaims,
        volume: &str,
        effective_date: DateDay,
        idempotency_key: &[u8],
    ) -> Outcome<(Produced, ProductionVolume)> {
        let profile = match self.admit_production(capability, matter, &documents, claims, volume)? {
            Ok(profile) => profile,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = documents_mode_format(&profile) {
            return Ok(Err(refusal));
        }
        let produced = match self.produce(
            capability.clone(),
            matter,
            documents,
            effective_date,
            idempotency_key,
        )? {
            Ok(produced) => produced,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(self
            .production_volume(capability, &produced, claims, volume)?
            .map(|rendered| (produced, rendered)))
    }

    /// Produce an evidence bundle over `request` (against the recorded state
    /// `state`, the latest when `None`) and number the documents its in-scope
    /// entries cite in `matter`, in journal order, less the withheld ones
    /// (plan §13.2, Appendix B `Produce`). The bundle writes nothing; every
    /// check of [`Book::produce_volume`] runs before the Bates assignment is
    /// journaled. A withheld document's bytes never ride the bundle
    /// (`--inline-documents` with a withheld cited document is refused). The
    /// default key (`None`) is the bundle's digest, a pure function of the
    /// scope and its checkpoint, so the identical production retries
    /// exactly. `Ok(None)`: the book has no such recorded state.
    ///
    /// With `recording_facts` the bundle comes with an unsigned FRE 902(11)
    /// certification of its entries and carries the records that page states
    /// facts from, which changes its digest. `counsel_review` is counsel's
    /// review of the page's wording, and refused without the page.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_bundle_volume(
        &mut self,
        principal: VId,
        capability: &Capability,
        matter: &str,
        state: Option<Oid>,
        request: &fa_notary::BundleRequest,
        claims: &PrivilegeClaims,
        volume: &str,
        recording_facts: bool,
        counsel_review: Option<fa_notary::CounselReview>,
        effective_date: DateDay,
        idempotency_key: Option<&[u8]>,
    ) -> Outcome<Option<(Produced, ProductionVolume)>> {
        if let Err(refusal) = self.admit_volume_reads(principal, capability, true)? {
            return Ok(Err(refusal));
        }
        if self.production_internal(matter)?.is_none() {
            return Ok(Err(unknown_matter(matter)));
        }
        if let Err(refusal) = volume_label(volume) {
            return Ok(Err(refusal));
        }
        let withheld: BTreeSet<Oid> = claims.withheld.iter().copied().collect();
        if counsel_review.is_some() && !recording_facts {
            return Ok(Err(usage(
                "counsel's review is about the FRE 902(11) certification, and this production makes none".into(),
                CERTIFICATION_LAW,
                "add --with-recording-facts to make the certification, or leave out --counsel and --reviewed-on",
            )));
        }
        let extras = BundleExtras {
            certification: recording_facts.then(|| CertificationRequest {
                matter: matter.to_string(),
                withheld: withheld.clone(),
                counsel_review,
            }),
            ..BundleExtras::default()
        };
        let Some(bundle) =
            (match self.produce_bundle_with(principal, capability, state, request, extras)? {
                Ok(bundle) => bundle,
                Err(refusal) => return Ok(Err(refusal)),
            })
        else {
            return Ok(Ok(None));
        };
        if request.inline_documents && bundle.documents.iter().any(|d| withheld.contains(d)) {
            return Ok(Err(claim_refusal(
                "--inline-documents would put a withheld document's bytes in the bundle".into(),
            )));
        }
        let documents: Vec<ProducedDocument> = bundle
            .documents
            .iter()
            .filter(|d| !withheld.contains(d))
            .map(|d| ProducedDocument {
                document: *d,
                pages: None,
                designation: None,
            })
            .collect();
        if documents.is_empty() {
            return Ok(Err(usage(
                "the bundle's in-scope entries cite no document to produce".into(),
                "plan §13.2 (a production numbers the documents it delivers)",
                "widen the bundle's scope, or name documents with `fa produce --matter <matter> --document <oid>...`",
            )));
        }
        if let Err(refusal) =
            self.admit_production(capability, matter, &documents, claims, volume)?
        {
            return Ok(Err(refusal));
        }
        let key = idempotency_key.map_or_else(
            || format!("bundle:{}", hex(&bundle.bundle.digest)).into_bytes(),
            <[u8]>::to_vec,
        );
        let produced =
            match self.produce(capability.clone(), matter, documents, effective_date, &key)? {
                Ok(produced) => produced,
                Err(refusal) => return Ok(Err(refusal)),
            };
        let receipt = fa_notary::ProductionReceipt::decode(&bundle.receipt).map_err(|e| {
            BookError::Kernel(KernelError::Corrupt(format!("production receipt: {e}")))
        })?;
        let checkpoint_public_key = self.checkpoint_public_key();
        let assignments = bates_assignments_from_produced(&produced).map_err(|e| {
            BookError::Kernel(KernelError::Corrupt(format!("Bates assignment: {e}")))
        })?;
        let summaries = match self.held_documents(capability)? {
            Ok(held) => held,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut reads = BTreeMap::new();
        for range in &produced.ranges {
            let read = match self.read_document_for(capability, &range.range.document)? {
                Ok(read) => read,
                Err(refusal) => return Ok(Err(refusal)),
            };
            reads.insert(range.range.document, read);
        }
        let mut privilege_metadata = BTreeMap::new();
        for (oid, claim) in &claims.metadata {
            if let Some(summary) = summaries.get(oid) {
                privilege_metadata.insert(
                    *oid,
                    PrivilegeMetadata {
                        document_oid: *oid,
                        doc_commit: summary.doc_commit,
                        date: claim.date,
                        author: claim.author.clone(),
                        recipients: claim.recipients.clone(),
                        description: claim.description.clone(),
                        basis: claim.basis.clone(),
                    },
                );
            }
        }
        let package: MatterProductionPackage = assemble_matter_package(
            &produced.profile.matter,
            bundle.bundle.clone(),
            &bundle.checkpoint,
            receipt,
            &checkpoint_public_key,
            &reads,
            assignments,
            &claims.withheld,
            &privilege_metadata,
        )
        .map_err(BookError::Kernel)?;
        let delivery = BundleDelivery {
            bundle,
            checkpoint_public_key,
            fre902: package.fre902,
        };
        Ok(self
            .render_volume(capability, &produced, claims, volume, Some(delivery))?
            .map(|rendered| Some((produced, rendered))))
    }

    /// Render the document-named production volume of `produced` (the
    /// outcome of [`Book::produce`] or its recorded retry) under
    /// `capability`'s reads, with `claims` in its privilege log. Refused when
    /// the matter's load-file format needs EDRM XML, when `volume` is not a
    /// valid Opticon volume label, and when the claims do not hold together.
    pub fn production_volume(
        &mut self,
        capability: &Capability,
        produced: &Produced,
        claims: &PrivilegeClaims,
        volume: &str,
    ) -> Outcome<ProductionVolume> {
        if let Err(refusal) = documents_mode_format(&produced.profile) {
            return Ok(Err(refusal));
        }
        self.render_volume(capability, produced, claims, volume, None)
    }

    fn render_volume(
        &mut self,
        capability: &Capability,
        produced: &Produced,
        claims: &PrivilegeClaims,
        volume: &str,
        bundle: Option<BundleDelivery>,
    ) -> Outcome<ProductionVolume> {
        if let Err(refusal) = self.admit_volume_reads(capability.holder(), capability, false)? {
            return Ok(Err(refusal));
        }
        let profile = &produced.profile;
        if let Err(refusal) = volume_label(volume) {
            return Ok(Err(refusal));
        }
        if let Err(refusal) = native_prefix(&profile.bates_prefix) {
            return Ok(Err(refusal));
        }
        let policy = EvidencePolicy::embedded()?;
        let contracts = RedactionContracts::embedded()?;
        let summaries = match self.held_documents(capability)? {
            Ok(held) => held,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let view = self.production_internal(&profile.matter)?;
        let mut records = Vec::with_capacity(produced.ranges.len());
        let mut natives = Vec::new();
        let mut rows = Vec::new();
        let mut redacted = BTreeSet::new();
        for produced_range in &produced.ranges {
            let range = &produced_range.range;
            let Some(summary) = summaries.get(&range.document) else {
                return Err(BookError::Kernel(KernelError::Corrupt(format!(
                    "produced document {} is not in the book's document list",
                    hex(&range.document.0)
                ))));
            };
            if summary.doc_commit != range.doc_commit {
                return Err(BookError::Kernel(KernelError::Corrupt(format!(
                    "produced document {} no longer has the commitment its Bates range names",
                    hex(&range.document.0)
                ))));
            }
            let bates = LoadFileBates::new(
                profile.matter.clone(),
                profile.bates_prefix.clone(),
                range.start,
                range.pages(),
            )
            .map_err(format_failure)?;
            let beg = bates.beg_bates();
            let read = match self.read_document_for(capability, &range.document)? {
                Err(refusal) => return Ok(Err(refusal)),
                Ok(read) => read,
            };
            let withheld = withheld_chunks(&read);
            let (native_path, redaction_contract) = match read {
                DocumentRead::Full(doc) => {
                    let path = format!("NATIVES/{beg}{}", extension(&summary.mime));
                    natives.push((path.clone(), doc.bytes));
                    (path, None)
                }
                DocumentRead::Redacted(view) => {
                    if withheld > 0 {
                        redacted.insert(range.document);
                        let claim = claims.metadata.get(&range.document);
                        rows.push(PrivilegeLogRow {
                            document_oid: range.document,
                            doc_commit: range.doc_commit,
                            bates_range: Some(format!("{}..={}", beg, bates.end_bates())),
                            date: claim.map(|c| c.date),
                            author: claim
                                .map_or_else(|| "UNSPECIFIED".to_string(), |c| c.author.clone()),
                            recipients: claim.map_or_else(Vec::new, |c| c.recipients.clone()),
                            description: claim.map_or_else(
                                || {
                                    format!(
                                        "Document governed by redaction contract {}",
                                        view.contract
                                    )
                                },
                                |c| c.description.clone(),
                            ),
                            basis: claim.map_or_else(
                                || format!("Redaction contract {}", view.contract),
                                |c| c.basis.clone(),
                            ),
                            treatment: PrivilegeTreatment::RedactedInPart {
                                contract_id: view.contract,
                                withheld_chunks: withheld,
                                total_chunks: view.chunks.len(),
                            },
                        });
                    }
                    let contract = contracts
                        .get(view.contract)
                        .map_or_else(|| view.contract.to_string(), |c| c.name.clone());
                    (String::new(), Some(contract))
                }
            };
            let designation =
                ConfidentialityDesignation::from_tag(range.designation).ok_or_else(|| {
                    BookError::Kernel(KernelError::Corrupt(format!(
                        "Bates range designation {} is not registered",
                        range.designation
                    )))
                })?;
            let document_kind = policy
                .kind_by_tag(summary.kind)
                .map_or_else(|| summary.kind.to_string(), |k| k.name.clone());
            let exhibit_labels = view.as_ref().map_or_else(Vec::new, |v| {
                v.exhibits
                    .iter()
                    .filter(|e| e.document == range.document)
                    .map(|e| e.label.clone())
                    .collect()
            });
            records.push(LoadFileRecord {
                doc_id: beg,
                document_oid_hex: hex(&range.document.0),
                doc_commit_hex: hex(&range.doc_commit),
                bates,
                designation,
                document_kind,
                mime_type: summary.mime.clone(),
                byte_length: summary.size,
                redacted: redaction_contract.is_some(),
                redaction_contract,
                exhibit_labels,
                text_path: String::new(),
                native_path,
            });
        }
        let held = summaries.keys().copied().collect();
        let named = produced.ranges.iter().map(|r| r.range.document).collect();
        if let Err(refusal) = check_claims(claims, &held, &named, &redacted) {
            return Ok(Err(refusal));
        }
        for oid in &claims.withheld {
            let (Some(summary), Some(claim)) = (summaries.get(oid), claims.metadata.get(oid))
            else {
                continue;
            };
            rows.push(PrivilegeLogRow {
                document_oid: *oid,
                doc_commit: summary.doc_commit,
                bates_range: None,
                date: Some(claim.date),
                author: claim.author.clone(),
                recipients: claim.recipients.clone(),
                description: claim.description.clone(),
                basis: claim.basis.clone(),
                treatment: PrivilegeTreatment::WithheldInFull,
            });
        }
        rows.sort_by_key(|r| r.document_oid);
        let format = FormatsLoadFileFormat::from_tag(profile.load_file_format);
        let dat_opt = matches!(
            format,
            Some(FormatsLoadFileFormat::ConcordanceDatOpt | FormatsLoadFileFormat::Both)
        );
        let (dat, opt) = if dat_opt {
            let dat_str = load_file::write_concordance_dat(&records).map_err(format_failure)?;
            let round_trip = load_file::parse_concordance_dat(&dat_str).map_err(format_failure)?;
            if round_trip != records {
                return Err(BookError::Kernel(KernelError::Corrupt(
                    "Concordance DAT load file failed lossless round-trip".into(),
                )));
            }
            (
                Some(dat_str),
                Some(load_file::write_opticon_opt(volume, &records).map_err(format_failure)?),
            )
        } else {
            (None, None)
        };
        let edrm = match &bundle {
            Some(delivery)
                if matches!(
                    format,
                    Some(FormatsLoadFileFormat::EdrmXml | FormatsLoadFileFormat::Both)
                ) =>
            {
                Some(
                    load_file::write_edrm_xml(
                        volume,
                        &profile.matter,
                        &hex(&delivery.bundle.bundle.digest),
                        &records,
                    )
                    .map_err(format_failure)?,
                )
            }
            _ => None,
        };
        Ok(Ok(ProductionVolume {
            matter: profile.matter.clone(),
            volume: volume.to_string(),
            records,
            dat,
            opt,
            edrm,
            natives,
            privilege_log: PrivilegeLog {
                matter_id: profile.matter.clone(),
                rows,
            },
            bundle,
        }))
    }
}
