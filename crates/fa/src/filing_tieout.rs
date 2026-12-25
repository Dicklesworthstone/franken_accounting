//! A filed report compared with the books (plan §12.1 `tieout.filing`,
//! fa-r8zg.47).
//!
//! fa-formats reads the filing and does the comparison. This module supplies
//! both sides from one book: the filing is a retained document, and every book
//! amount is an exact line of a statement certificate that replays here first.
//! Nothing is written to the book.
//!
//! A row is named `<statement definition>/<line code>`, for example
//! `balance-sheet/assets`. A stock column becomes an instant and an activity
//! column a duration, both by their civil dates, which is how a filing dates
//! its own facts.

use std::collections::BTreeSet;

use asupersync::fs::Vfs;
use fa_formats::xbrl::{
    CertifiedBookRow, CsvFilingLayout, FilingDocument, FilingFormat, FilingMappingRule,
    FilingPeriod, FilingTieOutCertificateInput, FilingTieOutReport, FilingValue,
    encode_filing_tieout_certificate, read_csv_filing, read_xbrl_filing, tie_out_filing,
};
use fa_journal::rows::PeriodRow;
use fa_journal::{Document, DocumentRead, Refusal, exit, refusal::code};
use fa_model::Oid;
use fa_money::{UnitId, UnitRegistry};
use fa_statements::{Column, Statement};
use fgdb_types::context::PurposeContexts;

use crate::statements::STATEMENT_INVALID;
use crate::{AsyncBook, BookError, Outcome, ReportCertificate, ReportOutput};

const CITE: &str = "plan §12.1 `tieout.filing` (every filed fact against a certified row)";

/// One filing, how its facts map to certified rows, and the certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingTieOutRequest {
    /// The filing as this book retains it.
    pub document: Oid,
    pub mapping: Vec<FilingMappingRule>,
    /// The columns of a filing delivered as a CSV table. `None` reads the
    /// document as XBRL 2.1 or Inline XBRL.
    pub csv_layout: Option<CsvFilingLayout>,
    /// Statement certificates of this book, in any order.
    pub certificates: Vec<ReportCertificate>,
}

/// The comparison with one version of the books: the certificates that do not
/// state any row twice between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingTieOutVersion {
    /// Digests of the certificates compared, by ascending recorded sequence.
    pub certificates: Vec<[u8; 32]>,
    pub report: FilingTieOutReport,
    /// Canonical `fa:filing-tieout-certificate:v1` bytes with the filing inside
    /// (`fa-verify filing-tieout` recomputes the comparison from them).
    pub certificate: Vec<u8>,
    pub certificate_digest: [u8; 32],
}

impl FilingTieOutVersion {
    /// At least one fact was compared, every mapped fact agrees exactly or
    /// after the filing's own rounding, and the filing was read whole. Facts
    /// without a mapping and rows the filing leaves out are reported beside
    /// this and do not change it.
    #[must_use]
    pub fn every_compared_fact_agrees(&self) -> bool {
        self.report.mapped_facts > 0
            && self.report.differs == 0
            && self.report.no_certified_row == 0
            && self.report.unreadable_facts.is_empty()
            && self.report.conflicting_repeats.is_empty()
    }
}

/// A filing compared with every version of the books it was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilingTieOut {
    pub document: Oid,
    pub format: FilingFormat,
    /// Oldest recorded version first.
    pub versions: Vec<FilingTieOutVersion>,
}

struct Source {
    known_at: u64,
    digest: [u8; 32],
    rows: Vec<CertifiedBookRow>,
}

type RowKey = (String, FilingPeriod, String);

fn row_key(row: &CertifiedBookRow) -> RowKey {
    (
        row.row_key.clone(),
        row.period.clone(),
        row.unit_code.clone(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn request_invalid(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(code::STRUCTURE, exit::USAGE, message, CITE, fix)
}

fn unreadable(message: impl Into<String>, fix: impl Into<String>) -> Refusal {
    Refusal::new(STATEMENT_INVALID, exit::REFUSAL, message, CITE, fix)
}

fn read_filing(
    document: &Document,
    layout: Option<&CsvFilingLayout>,
) -> Result<FilingDocument, Refusal> {
    const FIX: &str = "retain the XBRL or Inline XBRL file, or a CSV table whose columns the mapping declares under `csv`";
    if document.bytes.starts_with(b"%PDF-") {
        return Err(unreadable(
            "the filing is a PDF, which carries no facts that can be read exactly",
            FIX,
        ));
    }
    let text = std::str::from_utf8(&document.bytes)
        .map_err(|error| unreadable(format!("the filing is not UTF-8 text: {error}"), FIX))?;
    match layout {
        Some(layout) => read_csv_filing(text, layout),
        None => read_xbrl_filing(text),
    }
    .map_err(|error| unreadable(format!("the filing cannot be read: {error}"), FIX))
}

fn period_of(column: &Column) -> FilingPeriod {
    let end = column.effective_through.render();
    match column.effective_from {
        Some(start) => FilingPeriod::Duration {
            start_date: start.render(),
            end_date: end,
        },
        None => FilingPeriod::Instant { date: end },
    }
}

/// The two neighbouring periods of an activity column between which it leaves
/// days out, if any. Such a column has no single duration a filing could state.
fn days_left_out(column: &Column, periods: &[PeriodRow]) -> Option<(String, String)> {
    column.effective_from?;
    let mut summed: Vec<&PeriodRow> = periods
        .iter()
        .filter(|period| column.periods.contains(&period.code))
        .collect();
    summed.sort_by_key(|period| (period.start, period.end));
    let mut latest = *summed.first()?;
    for &period in &summed {
        if period.start > latest.end {
            return Some((latest.code.clone(), period.code.clone()));
        }
        if period.end > latest.end {
            latest = period;
        }
    }
    None
}

fn statement_of<'a>(
    certificate: &ReportCertificate,
    report: &'a ReportOutput,
) -> Result<&'a Statement, Refusal> {
    match report {
        ReportOutput::Statement(statement)
        | ReportOutput::FunctionalStatement(statement)
        | ReportOutput::RegulatorySchedule(statement) => Ok(statement),
        ReportOutput::CustomStatement(report) => Ok(&report.statement),
        _ => Err(request_invalid(
            format!(
                "certificate C:{} holds {}, not a statement",
                hex(&certificate.digest),
                certificate.output_format()
            ),
            "certify the statements the filing reports: `fa statement balance-sheet --for <period> --certify`, `fa statement income-statement --for <period> --certify`",
        )),
    }
}

/// The exact lines of one replayed statement. A native statement certifies a
/// zero line for every unit the book registers; a unit in which the statement
/// states no amount and the filing states no fact is not something the filing
/// left out, so its lines are not rows of this comparison.
fn certified_rows(
    certificate: &ReportCertificate,
    statement: &Statement,
    units: &UnitRegistry,
    filed_units: &BTreeSet<&str>,
) -> Result<Vec<CertifiedBookRow>, Refusal> {
    let used: BTreeSet<u32> = statement
        .lines
        .iter()
        .filter(|line| line.amounts.iter().any(|amount| *amount != 0))
        .map(|line| line.unit_id)
        .collect();
    let mut rows = Vec::new();
    for line in &statement.lines {
        let unit = units.get(UnitId(line.unit_id)).ok_or_else(|| {
            unreadable(
                format!("a certified line names unregistered unit {}", line.unit_id),
                "check the book with `fa verify book`",
            )
        })?;
        if !used.contains(&line.unit_id) && !filed_units.contains(unit.code.as_str()) {
            continue;
        }
        for (column, amount) in statement.columns.iter().zip(&line.amounts) {
            rows.push(CertifiedBookRow {
                row_key: format!("{}/{}", statement.definition_name, line.code),
                label: line.label.clone(),
                period: period_of(column),
                unit_code: unit.code.clone(),
                value: FilingValue {
                    mantissa: *amount,
                    scale: unit.scale,
                },
                known_at: certificate.known_at.0,
                certificate_digest: certificate.digest,
            });
        }
    }
    Ok(rows)
}

/// Certificates in recorded order, split where one states a row that an
/// earlier one of the same version already states: after a restatement the
/// same line has two amounts, and the filing is compared with each.
fn versions(mut sources: Vec<Source>) -> Result<Vec<Vec<Source>>, Refusal> {
    sources.sort_by_key(|source| (source.known_at, source.digest));
    let mut versions: Vec<(BTreeSet<RowKey>, Vec<Source>)> = Vec::new();
    for source in sources {
        let mut stated = BTreeSet::new();
        for row in &source.rows {
            if !stated.insert(row_key(row)) {
                return Err(request_invalid(
                    format!(
                        "certificate C:{} states row `{}` twice for {} in {}",
                        hex(&source.digest),
                        row.row_key,
                        row.period.render(),
                        row.unit_code
                    ),
                    "certify each column's period once; for a currency whose precision changed, certify the statement with --functional",
                ));
            }
        }
        match versions.last_mut() {
            Some((known, members)) if known.is_disjoint(&stated) => {
                known.extend(stated);
                members.push(source);
            }
            _ => versions.push((stated, vec![source])),
        }
    }
    Ok(versions.into_iter().map(|(_, members)| members).collect())
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Compare a retained filing with statement certificates of this book,
    /// under current whole-book read authority. Every certificate is replayed
    /// first, so a changed or foreign one is refused and never compared.
    pub async fn tie_out_filing(
        &mut self,
        cx: &PurposeContexts,
        capability: &fa_policy::Capability,
        request: &FilingTieOutRequest,
    ) -> Outcome<FilingTieOut> {
        let query = cx.query();
        query.checkpoint().map_err(BookError::Context)?;
        // The document read admits the capability for the whole book at its
        // head, which covers every earlier sequence a certificate names.
        let read = match query
            .with_restriction_async(fa_journal::read_document_for_with(
                &mut self.db,
                cx,
                &self.context,
                capability,
                &fa_policy::Reach::whole_book(true),
                &self.blobs,
                request.document,
                |_| Ok(()),
            ))
            .await?
        {
            Ok(read) => read,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let document = match read {
            DocumentRead::Full(document) => document,
            DocumentRead::Redacted(_) => {
                return Ok(Err(Refusal::new(
                    code::CAPABILITY,
                    exit::SAFETY,
                    "the filing is a privileged document, and this capability sees only its redacted view",
                    "plan §9.6 (a comparison needs the document's verified bytes)",
                    "ask someone who may read privileged documents to run the comparison",
                )));
            }
        };
        let mut named = BTreeSet::new();
        for certificate in &request.certificates {
            if !named.insert(certificate.digest) {
                return Ok(Err(request_invalid(
                    format!("certificate C:{} is named twice", hex(&certificate.digest)),
                    "name each certificate once",
                )));
            }
        }
        let Some(earliest) = request.certificates.iter().map(|c| c.known_at).min() else {
            return Ok(Err(request_invalid(
                "the filing has no certificate to be compared with",
                "certify the statements the filing reports: `fa statement balance-sheet --for <period> --certify`, `fa statement income-statement --for <period> --certify`",
            )));
        };
        let filing = match read_filing(&document, request.csv_layout.as_ref()) {
            Ok(filing) => filing,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Err(refusal) = self
            .prepare_report_history(cx, capability.holder(), capability, Some(earliest))
            .await?
        {
            return Ok(Err(refusal));
        }
        if request
            .certificates
            .iter()
            .any(|certificate| certificate.selection.uses_functional_valuations())
            && let Err(refusal) = fa_journal::scratch::ensure_history(&mut self.db, cx).await?
        {
            return Ok(Err(refusal));
        }

        let filed_units: BTreeSet<&str> = filing
            .facts
            .iter()
            .filter_map(|fact| fact.unit_code.as_deref())
            .collect();
        let mut sources = Vec::with_capacity(request.certificates.len());
        for certificate in &request.certificates {
            let report = match self.replay_report(cx, certificate)? {
                Ok(report) => report,
                Err(refusal) => return Ok(Err(refusal)),
            };
            let statement = match statement_of(certificate, &report) {
                Ok(statement) => statement,
                Err(refusal) => return Ok(Err(refusal)),
            };
            if statement
                .columns
                .iter()
                .any(|column| column.effective_from.is_some() && column.periods.len() > 1)
            {
                let periods = fa_journal::genesis::list_periods_at(&self.db, certificate.known_at)?;
                if let Some((before, after)) = statement
                    .columns
                    .iter()
                    .find_map(|column| days_left_out(column, &periods))
                {
                    return Ok(Err(request_invalid(
                        format!(
                            "certificate C:{} adds up {before} and {after}, which do not follow each other, so no reported period covers exactly its amounts",
                            hex(&certificate.digest)
                        ),
                        "certify one statement for each unbroken period the filing reports",
                    )));
                }
            }
            match certified_rows(certificate, statement, &self.context.units, &filed_units) {
                Ok(rows) => sources.push(Source {
                    known_at: certificate.known_at.0,
                    digest: certificate.digest,
                    rows,
                }),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        let grouped = match versions(sources) {
            Ok(grouped) => grouped,
            Err(refusal) => return Ok(Err(refusal)),
        };

        let mut compared = Vec::with_capacity(grouped.len());
        for members in grouped {
            query.checkpoint().map_err(BookError::Context)?;
            let certificates = members.iter().map(|source| source.digest).collect();
            let rows: Vec<CertifiedBookRow> =
                members.into_iter().flat_map(|source| source.rows).collect();
            let version = tie_out_filing(&filing, &request.mapping, &rows).and_then(|report| {
                let (certificate, certificate_digest) =
                    encode_filing_tieout_certificate(&FilingTieOutCertificateInput {
                        book_id: self.context.book_id.0,
                        branch_id: fa_model::Id128::TRUNK.0,
                        filing_document_oid: request.document.0,
                        filing_doc_kind: document.kind,
                        filing_doc_commit: document.doc_commit(),
                        embedded_filing_bytes: Some(&document.bytes),
                        csv_layout: request.csv_layout.as_ref(),
                        certified_rows: &rows,
                        mapping: &request.mapping,
                        report: &report,
                    })?;
                Ok(FilingTieOutVersion {
                    certificates,
                    report,
                    certificate,
                    certificate_digest,
                })
            });
            match version {
                Ok(version) => compared.push(version),
                Err(error) => {
                    return Ok(Err(request_invalid(
                        format!("the filing cannot be compared: {error}"),
                        "give each filed concept one rule; two rules for one concept must differ in period, unit or dimensions",
                    )));
                }
            }
        }
        Ok(Ok(FilingTieOut {
            document: request.document,
            format: filing.format,
            versions: compared,
        }))
    }
}
