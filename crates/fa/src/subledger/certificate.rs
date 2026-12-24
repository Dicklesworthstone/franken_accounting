//! Retained native AR/AP reconciliations bind the complete immutable journal,
//! independently selected control leaf and every posted/pending party column.
//! Container integrity is distinct from replay against the original book.

use asupersync::fs::Vfs;
use fa_journal::{Refusal, exit};
use fa_model::{DecodeError, Id128, Reader, Writer, domain_digest};
use fa_policy::{Capability, Op};
use fa_registry::toml::{Document, Table, Value, parse};
use fa_time::DateDay;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CommitSeq, VId};

use super::{NativeSubledgerReconciliation, NativeSubledgerSpec, admitted_at};
use crate::{AsyncBook, Outcome, ReportCertificate, ReportSelection, TrialBalanceSelection};

mod status;
#[cfg(test)]
mod tests;

/// The format new certificates have. It binds the registry rows a
/// reconciliation relies on ([`bound_rows`]), so an unrelated new label or
/// control kind leaves a retained certificate replayable (fa-xx1c).
pub const NATIVE_SUBLEDGER_CERTIFICATE_FORMAT: &[u8] = b"fa:native-subledger-certificate:v2";
/// The first format: the same fields, binding the whole content of three
/// registries. Read and replayed, no longer produced.
pub const NATIVE_SUBLEDGER_CERTIFICATE_FORMAT_V1: &[u8] = b"fa:native-subledger-certificate:v1";
pub const MAX_NATIVE_SUBLEDGER_CERTIFICATE_BYTES: usize = 64 * 1024 * 1024;

/// The registry closure of every published version of the three files while
/// version 1 was produced, oldest first (2026-10-27 to 2026-12-16). Each of
/// them states every row of [`bound_rows`] exactly as today, so a version 1
/// certificate over one of them answers the same question. Any other closure
/// is refused. Nothing is added here: version 1 is no longer produced.
const V1_CLOSURES: &[&str] = &[
    "e99428e8d26468da78ef93c6b698fb770bb9ccd54e3897abfb46fc16db800809",
    "7946e25565a4f89c4880df62ab6ba4e7986981c872a15b5a6ce01c1fe57cd5c5",
    "c5c98a87fd1a5e8981c01a1d5c7b4f5aa39533d4aaf9fb773863a155dcac2ed8",
    "d7063d10f549c21b4a6c911e1607bd35df41c1bebabc22c4a2f8eef01d07d1f0",
    "cc8322fe55bb62cc646e3ea75909b213b2e8fa5241506a7af3b0c12375d0c113",
    "301e8a902fa1e1539c3fda487f787884b97af3879508b2025cb3fa39a25aa52a",
    "b2dd5442b713f8502c5adafdd515c41a9a591d534766fc0801157aee73ed4be0",
    "7ab2732395be4751e8de7b0d53cb941c1368f2292aad438e5a16135d7f7a25eb",
    "f70996faf5812cf87323daa7185b606d8b748dc49afa0e7e64c6927c41fba2e3",
    "2dc78cced027a0e681dc3ea4eb2b38b8d24fd4e26159a722838eb477221d7303",
    "208c21d149e9b559f1f7bd28781bfdeace2139ce60a4cf8e55d69a548b129a85",
    "dcb0076128215deb534ffbab31922ccd7c99e7f6f9e36893479a42a6cb0c1c88",
];

/// The digest of [`bound_rows`] in every version [`V1_CLOSURES`] lists. A
/// version 1 certificate states only which files it was made with, so an
/// executable whose own rows differ can't say what the certificate means.
const V1_BOUND_ROWS: &str = "b0faf0c2aa145fb7a04e002474d5284632f8355d189bf7aac22368918a014908";

/// The names of the labels and relations the detail and control folds read.
const BOUND_SYMBOLS: &[(&str, i128)] = &[
    ("label", 3),
    ("label", 5),
    ("label", 9),
    ("label", 10),
    ("label", 12),
    ("label", 15),
    ("relation", 3),
    ("relation", 18),
    ("relation", 28),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn format(self) -> &'static [u8] {
        match self {
            Self::V1 => NATIVE_SUBLEDGER_CERTIFICATE_FORMAT_V1,
            Self::V2 => NATIVE_SUBLEDGER_CERTIFICATE_FORMAT,
        }
    }

    fn digest(self, body: &[u8]) -> [u8; 32] {
        let domain: &[u8] = match self {
            Self::V1 => b"fa:native-subledger-certificate-digest:v1",
            Self::V2 => b"fa:native-subledger-certificate-digest:v2",
        };
        domain_digest(domain, &[body])
    }
}

/// The three registries, in the order version 1 hashes them.
const REGISTRIES: &[(&str, &str)] = &[
    (
        "control_payload",
        include_str!("../../../../registries/object_schemas/control_payload.toml"),
    ),
    (
        "entry_classes",
        include_str!("../../../../registries/entry_classes.toml"),
    ),
    (
        "symbols",
        include_str!("../../../../registries/symbols.toml"),
    ),
];

/// HEAD is accepted only by the producer. Replay requires a separately retained
/// recipient question with a fixed recorded prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSubledgerRequest {
    pub code: String,
    pub control_account: VId,
    pub effective_through: DateDay,
    pub known_at: Option<CommitSeq>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct NativeSubledgerCertificate {
    version: Version,
    source: ReportCertificate,
    request: NativeSubledgerRequest,
    registry: [u8; 32],
    producer: VId,
    capability_commitment: [u8; 32],
    output: Vec<u8>,
    digest: [u8; 32],
}

impl core::fmt::Debug for NativeSubledgerCertificate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeSubledgerCertificate")
            .field("request", &self.request)
            .field("digest", &self.digest)
            .field("output_len", &self.output.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertifiedNativeSubledger {
    pub report: NativeSubledgerReconciliation,
    pub certificate: NativeSubledgerCertificate,
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::certificate::code::CERTIFICATE_INVALID,
        exit::VERIFICATION,
        message,
        "plan §5.6 / §13.6 (native party detail and independent control totals must replay)",
        "retain the original book and complete certificate; supply the recipient's exact subledger code, control leaf, civil cutoff and recorded prefix",
    )
}

fn malformed(error: DecodeError) -> Refusal {
    invalid(format!("malformed native-subledger certificate: {error}"))
}

fn bounded(parts: impl IntoIterator<Item = usize>) -> Result<usize, Refusal> {
    let size = parts
        .into_iter()
        .try_fold(0usize, usize::checked_add)
        .ok_or_else(|| invalid("native-subledger encoding length overflow"))?;
    if size > MAX_NATIVE_SUBLEDGER_CERTIFICATE_BYTES {
        return Err(invalid(
            "complete native-subledger certificate exceeds 64 MiB; nothing was truncated",
        ));
    }
    Ok(size)
}

/// The registry statements a reconciliation relies on, as (name, value) pairs:
/// the designation control's payload and the identities of the vertices and
/// edges its folds read. The entry classes are bound by the nested source.
/// fa-verify reads the same rows from the documents a bundle carries.
fn bound_rows(control_payload: &str, symbols: &str) -> Result<Vec<(String, String)>, Refusal> {
    fn text(row: &Table, key: &str) -> Option<String> {
        row.get(key).and_then(Value::as_str).map(str::to_string)
    }
    fn table<'a>(document: &'a Document, name: &str) -> &'a [Table] {
        document
            .arrays
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
    let read = |name: &str, text: &str| {
        parse(text)
            .map_err(|error| invalid(format!("embedded registry {name} does not parse: {error}")))
    };
    let missing = |what: &str| invalid(format!("the embedded registries do not state {what}"));
    let control = read("control_payload", control_payload)?;
    let symbols = read("symbols", symbols)?;
    let mut rows = vec![
        (
            "control_payload.name".to_string(),
            text(&control.root, "name").ok_or_else(|| missing("control_payload.name"))?,
        ),
        (
            "control_payload.major".to_string(),
            control
                .root
                .get("major")
                .and_then(Value::as_int)
                .ok_or_else(|| missing("control_payload.major"))?
                .to_string(),
        ),
    ];
    // A row that is there without its text is not a row that is absent.
    let one = |found: Vec<Option<String>>, what: String| match found.as_slice() {
        [Some(value)] => Ok((what, value.clone())),
        _ => Err(missing(&format!("{what} exactly once"))),
    };
    rows.push(one(
        control
            .root
            .get("variant_tags")
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .map(Value::as_str)
            .filter(|tag| tag.is_none_or(|tag| tag.starts_with("1:")))
            .map(|tag| tag.map(str::to_string))
            .collect(),
        "control_payload.variant.1".to_string(),
    )?);
    rows.push(one(
        table(&control, "decision")
            .iter()
            .filter(|row| text(row, "field").as_deref() == Some("SchemaChange.kind=15"))
            .map(|row| text(row, "code_type"))
            .collect(),
        "control_payload.SchemaChange.kind=15".to_string(),
    )?);
    for (kind, id) in BOUND_SYMBOLS {
        rows.push(one(
            table(&symbols, kind)
                .iter()
                .filter(|row| row.get("id").and_then(Value::as_int) == Some(*id))
                .map(|row| text(row, "name"))
                .collect(),
            format!("symbols.{kind}.{id}"),
        )?);
    }
    Ok(rows)
}

fn bound_digest(control_payload: &str, symbols: &str) -> Result<[u8; 32], Refusal> {
    let rows = bound_rows(control_payload, symbols)?;
    let parts: Vec<&[u8]> = rows
        .iter()
        .flat_map(|(name, value)| [name.as_bytes(), value.as_bytes()])
        .collect();
    Ok(domain_digest(b"fa:native-subledger-registry:v2", &parts))
}

/// What this executable binds in a new certificate.
fn registry_digest() -> Result<[u8; 32], Refusal> {
    let [(_, control_payload), _, (_, symbols)] = REGISTRIES else {
        return Err(invalid("a native subledger binds exactly three registries"));
    };
    bound_digest(control_payload, symbols)
}

/// Whether an executable that binds `rows` can answer for a version 1
/// certificate over the closure `recorded`.
fn admits_v1(recorded: &[u8; 32], rows: &[u8; 32]) -> bool {
    use crate::certificate::hex;
    V1_CLOSURES.contains(&hex(recorded).as_str()) && hex(rows) == V1_BOUND_ROWS
}

/// Version 1's closure over the registries this executable carries.
fn whole_registry_digest() -> Result<[u8; 32], Refusal> {
    crate::certificate::canonical_closure(b"fa:native-subledger-registry:v1", REGISTRIES)
}

fn normalize(
    request: &NativeSubledgerRequest,
    at: CommitSeq,
) -> Result<NativeSubledgerRequest, Refusal> {
    if request.code.is_empty() || request.code.len() > 64 {
        return Err(invalid(
            "native subledger code must contain 1 through 64 bytes",
        ));
    }
    Ok(NativeSubledgerRequest {
        known_at: Some(at),
        ..request.clone()
    })
}

fn authorize<V: Vfs + Clone, B: Vfs + Clone>(
    book: &AsyncBook<V, B>,
    cx: &PurposeContexts,
    principal: VId,
    capability: &Capability,
    known_at: Option<CommitSeq>,
    produce: bool,
) -> Outcome<CommitSeq> {
    if let Err(denial) = fa_policy::admit_read(capability, principal, book.context().book_id)
        .and_then(|()| {
            if produce {
                fa_policy::require(
                    capability,
                    Op::Produce,
                    "certifying a native subledger reconciliation",
                )
            } else {
                Ok(())
            }
        })
    {
        return Ok(Err(fa_journal::policy::refusal(&denial)));
    }
    book.query(cx, |db, context| {
        admitted_at(db, context, capability, known_at)
    })
}

impl NativeSubledgerCertificate {
    /// Preserve both the original native registry closure and the additional
    /// designation/party identity laws bound by this outer certificate.
    pub(crate) fn offline_registry_documents(
        &self,
        mut native: Vec<(String, Vec<u8>)>,
    ) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        self.validate()?;
        // Version 1 commits to three whole documents, so only those exact
        // documents may travel with it.
        if self.version == Version::V1 {
            let carried = whole_registry_digest()?;
            if self.registry != carried {
                return Err(crate::certificate::registry_unavailable(
                    "version 1 native-subledger certificate",
                    &self.registry,
                    &carried,
                    REGISTRIES,
                ));
            }
        }
        let expected = ["account_types", "entry_classes", "units", "foundations"];
        if native.iter().map(|(name, _)| name.as_str()).ne(expected) {
            return Err(invalid(
                "portable native-subledger reconciliation requires its complete original four-document native registry closure",
            ));
        }
        for (name, text) in REGISTRIES {
            let canonical = fa_registry::toml::parse(text)
                .map_err(|error| {
                    invalid(format!("embedded registry {name} does not parse: {error}"))
                })?
                .canonical_bytes();
            if *name == "entry_classes" {
                // Version 2 leaves the entry classes to the nested source,
                // whose own (possibly archived) document is already here.
                if self.version == Version::V1 && native[1].1 != canonical {
                    return Err(Refusal::new(
                        fa_notary::code::SCOPE_UNSUPPORTED,
                        exit::REFUSAL,
                        "the native source and subledger certificate bind different entry-class registry documents",
                        "plan §5.6 / §13.6 (both original registry closures must be authenticated)",
                        "retain the original source and reconciliation environments; replay locally until their exact shared entry-class registry can be exported without substitution",
                    ));
                }
            } else {
                native.push(((*name).to_string(), canonical));
            }
        }
        Ok(native)
    }

    #[must_use]
    pub fn source_certificate(&self) -> &ReportCertificate {
        &self.source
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
    #[must_use]
    pub fn known_at(&self) -> CommitSeq {
        self.source.known_at
    }
    #[must_use]
    pub fn book_id(&self) -> Id128 {
        self.source.book_id
    }

    pub fn request(&self) -> Result<NativeSubledgerRequest, Refusal> {
        if self.request.known_at != Some(self.known_at())
            || self.source.branch_id != Id128::TRUNK
            || self.source.time_selection.is_some()
            || self.source.selection
                != ReportSelection::TrialBalance(TrialBalanceSelection::AsOf(
                    self.request.effective_through,
                ))
        {
            return Err(invalid(
                "native subledger and control source coordinates disagree",
            ));
        }
        normalize(&self.request, self.known_at())
    }

    fn validate(&self) -> Result<(), Refusal> {
        self.request()?;
        let (known, current) = match self.version {
            Version::V1 => (
                admits_v1(&self.registry, &registry_digest()?),
                whole_registry_digest()?,
            ),
            Version::V2 => {
                let current = registry_digest()?;
                (self.registry == current, current)
            }
        };
        if !known {
            return Err(crate::certificate::registry_unavailable(
                "native-subledger certificate",
                &self.registry,
                &current,
                REGISTRIES,
            ));
        }
        let Some(body) = self
            .output
            .strip_prefix(super::NATIVE_SUBLEDGER_REPORT_FORMAT.as_bytes())
        else {
            return Err(invalid("unsupported native subledger output format"));
        };
        let mut r = Reader::new(body);
        let vid = VId(r.u128("subledger identity").map_err(malformed)?);
        let spec =
            NativeSubledgerSpec::decode(r.bytes(1024, "subledger designation").map_err(malformed)?)
                .map_err(|error| invalid(error.to_string()))?;
        r.u128("subledger declaration").map_err(malformed)?;
        r.fixed::<32>("subledger declaration digest")
            .map_err(malformed)?;
        let declared_at = CommitSeq(r.u64("subledger declaration prefix").map_err(malformed)?);
        let known_at = CommitSeq(r.u64("subledger output prefix").map_err(malformed)?);
        let through = DateDay(r.i32("subledger output cutoff").map_err(malformed)?);
        if vid
            != fa_journal::subledger::native_subledger_vid(
                self.book_id(),
                self.request.control_account,
            )
            || spec.code != self.request.code
            || spec.control_account != self.request.control_account
            || declared_at > self.known_at()
            || known_at != self.known_at()
            || through != self.request.effective_through
        {
            return Err(invalid(
                "native subledger output answers a different accounting question",
            ));
        }
        // Complete rows and declaration/party controls are checked by replay.
        Ok(())
    }

    fn body_bytes(&self) -> Result<Vec<u8>, Refusal> {
        bounded([self.output.len()])?;
        self.validate()?;
        let source = self
            .source
            .canonical_bytes()
            .map_err(|error| invalid(error.to_string()))?;
        ReportCertificate::decode(&source)?;
        let size = bounded([
            4,
            self.version.format().len(),
            4,
            source.len(),
            4,
            self.request.code.len(),
            16,
            4,
            8,
            32,
            16,
            32,
            4,
            self.output.len(),
            32,
        ])?;
        let mut w = Writer::with_capacity(size);
        w.bytes(self.version.format())
            .bytes(&source)
            .str(&self.request.code)
            .u128(self.request.control_account.0)
            .i32(self.request.effective_through.0)
            .u64(self.known_at().0)
            .fixed(&self.registry)
            .u128(self.producer.0)
            .fixed(&self.capability_commitment)
            .bytes(&self.output);
        w.finish().map_err(|error| invalid(error.to_string()))
    }

    fn seal(
        source: ReportCertificate,
        request: NativeSubledgerRequest,
        principal: VId,
        capability: &Capability,
        output: Vec<u8>,
    ) -> Result<Self, Refusal> {
        let mut value = Self {
            version: Version::V2,
            source,
            request,
            registry: registry_digest()?,
            producer: principal,
            capability_commitment: capability
                .commitment()
                .map_err(|error| invalid(error.to_string()))?,
            output,
            digest: [0; 32],
        };
        value.digest = value.version.digest(&value.body_bytes()?);
        Ok(value)
    }

    /// A bounded unsigned container; integrity alone is not an accounting proof.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut body = self.body_bytes()?;
        if self.version.digest(&body) != self.digest {
            return Err(invalid("native-subledger certificate digest mismatch"));
        }
        body.extend_from_slice(&self.digest);
        Ok(body)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        bounded([bytes.len()])?;
        let mut r = Reader::new(bytes);
        let format = r
            .bytes(64, "native subledger certificate format")
            .map_err(malformed)?;
        let Some(version) = [Version::V2, Version::V1]
            .into_iter()
            .find(|version| version.format() == format)
        else {
            return Err(invalid("unsupported native-subledger certificate format"));
        };
        let source = ReportCertificate::decode(
            r.bytes(
                MAX_NATIVE_SUBLEDGER_CERTIFICATE_BYTES,
                "native control source",
            )
            .map_err(malformed)?,
        )?;
        let request = NativeSubledgerRequest {
            code: r.str(64, "subledger code").map_err(malformed)?.into(),
            control_account: VId(r.u128("subledger control").map_err(malformed)?),
            effective_through: DateDay(r.i32("subledger cutoff").map_err(malformed)?),
            known_at: Some(CommitSeq(r.u64("subledger prefix").map_err(malformed)?)),
        };
        let registry = r.fixed("subledger registries").map_err(malformed)?;
        let producer = VId(r.u128("subledger producer").map_err(malformed)?);
        let capability_commitment = r.fixed("subledger capability").map_err(malformed)?;
        let output = r
            .bytes(MAX_NATIVE_SUBLEDGER_CERTIFICATE_BYTES, "subledger output")
            .map_err(malformed)?
            .to_vec();
        let digest = r.fixed("subledger certificate digest").map_err(malformed)?;
        r.finish().map_err(malformed)?;
        let value = Self {
            version,
            source,
            request,
            registry,
            producer,
            capability_commitment,
            output,
            digest,
        };
        if value.canonical_bytes()?.as_slice() != bytes {
            return Err(invalid("noncanonical native-subledger certificate"));
        }
        Ok(value)
    }
}

impl<V: Vfs + Clone, B: Vfs + Clone> AsyncBook<V, B> {
    /// Bind immutable designations, complete party detail and the independently
    /// folded control balance at one prefix. No second posting universe is added.
    pub fn certify_native_subledger(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        request: &NativeSubledgerRequest,
    ) -> Outcome<CertifiedNativeSubledger> {
        let at = match authorize(self, cx, principal, capability, request.known_at, true)? {
            Ok(at) => at,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let request = match normalize(request, at) {
            Ok(request) => request,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let source = match self.query(cx, |db, book| {
            crate::certificate::certify_report(
                db,
                cx,
                book,
                TrialBalanceSelection::AsOf(request.effective_through).into(),
                Some(at),
            )
        })? {
            Ok(source) => source,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // The complete Entry source includes Subledger and REA/Party controls.
        // The detail fold reconstructs them and validates their graph mirrors
        // at the same immutable prefix.
        let report = match self.reconcile_native_subledger(
            cx,
            &request.code,
            request.effective_through,
            Some(at),
            capability,
        )? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if report.subledger.spec.control_account != request.control_account {
            return Ok(Err(invalid(
                "the selected subledger does not designate the requested control leaf",
            )));
        }
        let output = match report.canonical_bytes() {
            Ok(output) => output,
            Err(error) => return Ok(Err(invalid(error.to_string()))),
        };
        let certificate = match NativeSubledgerCertificate::seal(
            source.certificate,
            request,
            principal,
            capability,
            output,
        ) {
            Ok(certificate) => certificate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        Ok(Ok(CertifiedNativeSubledger {
            report,
            certificate,
        }))
    }

    /// Replay original native sources and every party column for an independently
    /// selected fixed question. Repaired checksums cannot waive current authority.
    pub fn replay_native_subledger(
        &self,
        cx: &PurposeContexts,
        principal: VId,
        capability: &Capability,
        certificate: &NativeSubledgerCertificate,
        expected: &NativeSubledgerRequest,
    ) -> Outcome<NativeSubledgerReconciliation> {
        if let Err(refusal) = authorize(self, cx, principal, capability, expected.known_at, false)?
        {
            return Ok(Err(refusal));
        }
        if expected.known_at.is_none() {
            return Ok(Err(invalid(
                "native subledger replay requires a fixed known-at, not HEAD",
            )));
        }
        if let Err(refusal) = certificate.canonical_bytes() {
            return Ok(Err(refusal));
        }
        if expected != &certificate.request {
            return Ok(Err(invalid(
                "native-subledger certificate answers a different recipient question",
            )));
        }
        if let Err(refusal) = self.query(cx, |db, book| {
            crate::certificate::replay_report(db, cx, book, &certificate.source)
        })? {
            return Ok(Err(refusal));
        }
        let report = match self.reconcile_native_subledger(
            cx,
            &expected.code,
            expected.effective_through,
            expected.known_at,
            capability,
        )? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(invalid(refusal.message))),
        };
        let output = match report.canonical_bytes() {
            Ok(output) => output,
            Err(error) => return Ok(Err(invalid(error.to_string()))),
        };
        if output != certificate.output {
            return Ok(Err(invalid(
                "replayed native subledger detail/control output differs from retained bytes",
            )));
        }
        Ok(Ok(report))
    }
}
