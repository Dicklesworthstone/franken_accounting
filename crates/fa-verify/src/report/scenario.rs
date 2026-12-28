//! Conditional additive scenario mathematics, independently of the producer.
//!
//! The complete signed journal proves the fork fold and the exact Open/Plan
//! records. Plans describe assumed effects, never trunk postings. This module
//! checks their bounded native Original arithmetic and every diff byte. It does
//! not reproduce historical permission/SoD admission or prove membership and
//! completeness of nonjournal accounting commits named by the native SeqMap.

mod dimensions;
mod history;
mod planner;
pub(crate) use dimensions::registered_dimension_closing_rules;
pub use dimensions::{VerifiedScenarioDimensionTag, VerifiedScenarioPlanLegDimensions};
pub use planner::ScenarioPlannerDeclaration;

use std::collections::{BTreeMap, BTreeSet};

use super::{ReportError, ReportRow, Selection, failed, text};
use crate::blake3::hash_parts;
use crate::bundle::ReceiptFacts;
use crate::checkpoint::SignedCheckpoint;
use crate::codec::{Reader, Writer};
use crate::envelope::MAX_RECORD_BYTES;
use crate::proof::{Checkpoint, verify_prefix};

pub const SCENARIO_MATH_BUNDLE_FORMAT: &[u8] = b"fa:scenario-math-bundle:v1";
/// The question about a scenario that keeps the recorded period states.
pub const SCENARIO_MATH_REQUEST_FORMAT: &[u8] = b"fa:scenario-math-request:v1";
/// The question about a scenario forked with `--periods open-for-scenario`:
/// every field of v1, then the period rule. A v1 question never means one.
pub const SCENARIO_MATH_REQUEST_FORMAT_PERIOD_RULE: &[u8] = b"fa:scenario-math-request:v2";
/// The rule's tag in the scenario body, the question and the diff output.
const OPEN_FOR_SCENARIO: u8 = 2;
pub const SCENARIO_DIMENSION_HISTORY_FORMAT: &[u8] = b"fa:scenario-dimension-history:v1";
pub const NATIVE_ORIGINAL_ADDITIVE_METHOD: &str = "native-original-additive:v1";
pub const NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD: &str =
    "native-original-additive-dimensioned:v1";
/// A dimensionless scenario that assumes foreign money (fa-9wvf). The bundle
/// adds the trunk certificate's registry closure and the book's parameters,
/// and each assumed value is recomputed from the Rates its entry cites. A
/// scenario without foreign money keeps `native-original-additive:v1`.
pub const NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD: &str = "native-original-additive-valued:v1";
pub const MAX_SCENARIO_MATH_BYTES: usize = 64 * 1024 * 1024;
/// The valued method's parameters travel in the bundle, and nothing signed
/// covers their bytes. What they decide is checked instead: the book id,
/// the calendar against the signed period controls, a registered currency
/// as base, and that base against every signed value. The book's genesis is
/// not proved.
const VALUED_BOOK_PARAMETERS_SOURCE: &str =
    "bundle-carried-parameters; book-calendar-and-base-checked; genesis-registration-not-proved";
const MAX_INTENTS: usize = 8190;
const MAX_DOCUMENTS: usize = 65_536;

/// An independently retained recipient question. Never obtain this value from
/// the untrusted delivery and then present it as the recipient's selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioExpectation {
    pub method: String,
    pub book_id: [u8; 16],
    pub name: String,
    pub fork_at: u64,
    pub from: Option<i32>,
    pub periods: Vec<String>,
    pub activity: bool,
    pub assumptions: Vec<[u8; 32]>,
    /// The exact ordered Plan prefix selected when the question was retained.
    pub intents: u64,
    pub intents_digest: [u8; 32],
    /// The scenario treats periods with a day on or after `from` as open,
    /// whatever state the ledger recorded for them at the fork.
    pub periods_opened: bool,
}

impl ScenarioExpectation {
    /// The rule's name, as `fa scenario fork --periods` takes it.
    #[must_use]
    pub const fn period_rule(&self) -> &'static str {
        if self.periods_opened {
            "open-for-scenario"
        } else {
            "as-recorded"
        }
    }

    /// Whether the scenario may post into a period that was soft-closed,
    /// closed or locked at the fork. `end` is the day after its last.
    fn opens_period(&self, end: i32) -> bool {
        self.periods_opened && self.from.is_some_and(|from| end > from)
    }

    fn validate(&self) -> Result<(), ReportError> {
        let supported_method = self.method == NATIVE_ORIGINAL_ADDITIVE_METHOD
            || self.method == NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
            || self.method == NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD;
        if !supported_method
            || self.name.is_empty()
            || self.name.len() > 128
            || self.fork_at == 0
            || self.periods.is_empty()
            || self.periods.len() > 4096
            || self.periods.iter().any(|p| p.is_empty() || p.len() > 128)
            || self.periods.windows(2).any(|p| p[0] >= p[1])
            || self.assumptions.len() > 256
            || self.assumptions.windows(2).any(|p| p[0] >= p[1])
            || self.intents > MAX_INTENTS as u64
        {
            return Err(failed(
                "scenario_request",
                "unsupported method or noncanonical scenario question",
            ));
        }
        if self.periods_opened && (self.from.is_none() || self.assumptions.is_empty()) {
            return Err(failed(
                "scenario_request",
                "a question about opened periods needs a start date and a document stating the assumption",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ReportError> {
        self.validate()?;
        let mut w = Writer::default();
        w.bytes(if self.periods_opened {
            SCENARIO_MATH_REQUEST_FORMAT_PERIOD_RULE
        } else {
            SCENARIO_MATH_REQUEST_FORMAT
        })
        .bytes(self.method.as_bytes())
        .fixed(&self.book_id)
        .bytes(self.name.as_bytes())
        .u64(self.fork_at)
        .u8(u8::from(self.from.is_some()));
        if let Some(day) = self.from {
            w.i32(day);
        }
        w.count(self.periods.len());
        for period in &self.periods {
            w.bytes(period.as_bytes());
        }
        w.u8(u8::from(self.activity)).count(self.assumptions.len());
        for oid in &self.assumptions {
            w.fixed(oid);
        }
        w.u64(self.intents).fixed(&self.intents_digest);
        if self.periods_opened {
            w.u8(OPEN_FOR_SCENARIO);
        }
        Ok(w.buf)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ReportError> {
        if bytes.len() > 1024 * 1024 {
            return Err(failed(
                "scenario_request",
                "scenario question exceeds 1 MiB",
            ));
        }
        let mut r = Reader::new(bytes);
        let format = r.bytes(64, "request.format")?;
        let periods_opened = format == SCENARIO_MATH_REQUEST_FORMAT_PERIOD_RULE;
        if !periods_opened && format != SCENARIO_MATH_REQUEST_FORMAT {
            return Err(failed(
                "scenario_request",
                "unknown scenario question format",
            ));
        }
        let method = text(&mut r, 64, "request.method")?.to_string();
        let book_id = r.fixed("request.book")?;
        let name = text(&mut r, 128, "request.name")?.to_string();
        let fork_at = r.u64("request.fork")?;
        let from = if r.present("request.from")? {
            Some(r.i32("request.from")?)
        } else {
            None
        };
        let n = r.count(4096, 4, "request.periods")?;
        let mut periods = Vec::with_capacity(n);
        for _ in 0..n {
            periods.push(text(&mut r, 128, "request.period")?.to_string());
        }
        let activity = r.present("request.activity")?;
        let n = r.count(256, 32, "request.assumptions")?;
        let mut assumptions = Vec::with_capacity(n);
        for _ in 0..n {
            assumptions.push(r.fixed("request.assumption")?);
        }
        let intents = r.u64("request.intents")?;
        let intents_digest = r.fixed("request.intents_digest")?;
        if periods_opened && r.u8("request.period_rule")? != OPEN_FOR_SCENARIO {
            return Err(failed(
                "scenario_request",
                "unknown period rule in the scenario question",
            ));
        }
        r.finish("scenario question")?;
        let value = Self {
            method,
            book_id,
            name,
            fork_at,
            from,
            periods,
            activity,
            assumptions,
            intents,
            intents_digest,
            periods_opened,
        };
        value.validate()?;
        Ok(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioMathRow {
    pub account: u128,
    pub code: String,
    pub name: String,
    pub unit: u32,
    pub trunk_debits: i128,
    pub trunk_credits: i128,
    pub scenario_debits: i128,
    pub scenario_credits: i128,
    pub delta: i128,
    pub trunk_debits_pending: i128,
    pub trunk_credits_pending: i128,
    pub scenario_debits_pending: i128,
    pub scenario_credits_pending: i128,
    pub pending_delta: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScenarioMath {
    pub scope: &'static str,
    pub method: &'static str,
    pub expectation: ScenarioExpectation,
    pub bundle_digest: [u8; 32],
    pub certificate_digest: [u8; 32],
    pub checkpoint: SignedCheckpoint,
    pub rows: Vec<ScenarioMathRow>,
    /// For a scenario that opens periods: every period with a day on or after
    /// its start date, in calendar order, and the state the signed journal
    /// recorded for it at the fork. Empty when the recorded states were kept.
    pub recorded_period_states: Vec<(String, &'static str)>,
    /// Independently reconstructed original output bytes: fa:scenario-diff:v1,
    /// or v2 (which adds the rule and the recorded states) for opened periods.
    pub output: Vec<u8>,
    pub checked_records: usize,
    pub checked_intents: usize,
    /// One authenticated static planner declaration per selected Plan, in journal order.
    pub planner_declarations: Vec<ScenarioPlannerDeclaration>,
    pub checked_documents: usize,
    /// Present only for `native-original-additive-dimensioned:v1`: digest of the
    /// verified canonical `fa:scenario-dimension-history:v1` closure at `fork_at`.
    pub dimension_history_digest: Option<[u8; 32]>,
    /// Count of authenticated registered dimension values and parties at `fork_at`.
    pub checked_dimension_values: usize,
    /// Count of verified dimensioned legs in the selected native prefix (`<= fork_at`).
    pub checked_prefix_dimension_associations: usize,
    /// Verified dimensional coordinates for each dimensioned leg of each selected Plan.
    pub plan_dimensions: Vec<VerifiedScenarioPlanLegDimensions>,
    /// Present only for `native-original-additive-valued:v1`: each assumed
    /// value in the book's currency, recomputed from its Rates. The rows stay
    /// gross differences per unit; no difference in the book's currency is
    /// stated.
    pub valuation: Option<VerifiedScenarioValuation>,
    pub receipt: Option<ReceiptFacts>,
    /// Planner capability and Approval/SoD admission remain outside this claim.
    pub historical_admission: &'static str,
    /// Canonical/digest/coordinate consistency is checked; native marker
    /// membership and nonjournal accounting-commit completeness are unjudged.
    pub native_marker_membership: &'static str,
}

impl VerifiedScenarioMath {
    /// What a reader of these rows must know when the scenario posted as if
    /// closed periods were open. The ledger prints the same sentence.
    #[must_use]
    pub fn period_rule_notice(&self) -> Option<String> {
        let from = self
            .expectation
            .from
            .filter(|_| self.expectation.periods_opened)?;
        let states: Vec<String> = self
            .recorded_period_states
            .iter()
            .map(|(code, state)| format!("{code}={state}"))
            .collect();
        let day = crate::bundle::civil(from);
        let mut notice = format!("Periods from {day} are treated as open in this scenario");
        if !states.is_empty() {
            notice.push_str(&format!(" (recorded states: {})", states.join(", ")));
        }
        Some(notice)
    }
}

/// What `native-original-additive-valued:v1` proved about the assumed money
/// (fa-9wvf).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedScenarioValuation {
    /// The book's own currency, as its parameters declare it.
    pub base_unit: u32,
    /// The parameters travel unsigned in the bundle; what they decide is
    /// checked against signed records, and the book's genesis is not proved.
    pub book_parameters_source: &'static str,
    /// Every assumed entry that states a value, in Plan order.
    pub entries: Vec<VerifiedAssumedValue>,
}

/// One assumed entry's value in the book's currency, recomputed from the
/// Rates it cites: their terms, day and purpose, each leg's conversion and
/// rounding, and the residual.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAssumedValue {
    /// Its place among the selected Plans' entries, from 0.
    pub ordinal: usize,
    pub plan_record: u128,
    /// `SpotClose` or `PeriodAverage`.
    pub law: &'static str,
    pub rates: Vec<[u8; 32]>,
    /// Base debits, equal to base credits.
    pub debits: i128,
    pub credits: i128,
}

/// A period state as the ledger names it.
fn state_name(state: u8) -> Result<&'static str, ReportError> {
    Ok(match state {
        0 => "Future",
        1 => "Open",
        2 => "SoftClosed",
        3 => "Closed",
        4 => "Locked",
        _ => return Err(failed("scenario_period", "unknown period state")),
    })
}

struct ScenarioCertificate<'a> {
    trunk: &'a [u8],
    scenario: u128,
    name: &'a str,
    body_digest: [u8; 32],
    intents: Vec<u128>,
    map_digest: [u8; 32],
    head: u64,
    output: &'a [u8],
    digest: [u8; 32],
}

fn framed(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u32).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    hash_parts(domain, &[&bytes])
}

fn intents_digest(intents: &[u128]) -> [u8; 32] {
    let records: Vec<[u8; 16]> = intents.iter().map(|id| id.to_le_bytes()).collect();
    let parts: Vec<&[u8]> = records.iter().map(<[u8; 16]>::as_slice).collect();
    framed(b"fa:scenario-intents:v1", &parts)
}

fn certificate(bytes: &[u8]) -> Result<ScenarioCertificate<'_>, ReportError> {
    let mut r = Reader::new(bytes);
    if r.bytes(64, "scenario.certificate.format")? != b"fa:scenario-diff-certificate:v2" {
        return Err(failed(
            "scenario_profile",
            "portable scenario mathematics requires native certificate v2",
        ));
    }
    let trunk = r.bytes(MAX_SCENARIO_MATH_BYTES, "scenario.trunk")?;
    let scenario = r.u128("scenario.identity")?;
    let name = text(&mut r, 128, "scenario.name")?;
    let body_digest = r.fixed("scenario.body_digest")?;
    let n = r.count(MAX_INTENTS, 16, "scenario.intents")?;
    let mut intents = Vec::with_capacity(n);
    let mut distinct = BTreeSet::new();
    for _ in 0..n {
        let id = r.u128("scenario.plan")?;
        // An atomic Plan repeats its record for each ordered member. The
        // authenticated history below proves the exact complete run length;
        // the same record may never reappear after another group.
        if intents.last().copied() != Some(id) && !distinct.insert(id) {
            return Err(failed(
                "scenario_intents",
                "selected Plan record reappears outside its contiguous group",
            ));
        }
        intents.push(id);
    }
    let map_digest = r.fixed("scenario.map_digest")?;
    let head = r.u64("scenario.head")?;
    r.u128("scenario.producer_provenance")?;
    r.fixed::<32>("scenario.capability_provenance")?;
    let output = r.bytes(MAX_SCENARIO_MATH_BYTES, "scenario.output")?;
    let digest = r.fixed("scenario.digest")?;
    r.finish("scenario certificate")?;
    if framed(
        b"fa:scenario-diff-certificate-digest:v2",
        &[&bytes[..bytes.len() - 32]],
    ) != digest
    {
        return Err(failed(
            "certificate_digest",
            "scenario certificate digest mismatch",
        ));
    }
    Ok(ScenarioCertificate {
        trunk,
        scenario,
        name,
        body_digest,
        intents,
        map_digest,
        head,
        output,
        digest,
    })
}

struct Document<'a> {
    oid: [u8; 32],
    kind: u8,
    bytes: &'a [u8],
}

/// Verify a recipient-selected, conditional additive scenario. A trusted
/// checkpoint authenticates the journal; a valid outer receipt or independently
/// retained scenario certificate pin additionally binds the selected computation.
/// Never derive that pin or `expected` from the untrusted bundle itself.
pub fn verify_scenario_math_expected(
    bundle: &[u8],
    trusted_keys: &[[u8; 32]],
    expected_checkpoint: Option<&Checkpoint>,
    receipt: Option<&[u8]>,
    expected: &ScenarioExpectation,
    expected_certificate: Option<&[u8; 32]>,
) -> Result<VerifiedScenarioMath, ReportError> {
    expected.validate()?;
    if bundle.len() > MAX_SCENARIO_MATH_BYTES {
        return Err(failed(
            "scenario_profile",
            "scenario mathematical closure exceeds 64 MiB",
        ));
    }
    let mut r = Reader::new(bundle);
    let format_ok = r.bytes(64, "scenario_bundle.format")? == SCENARIO_MATH_BUNDLE_FORMAT;
    let bundle_method = text(&mut r, 64, "scenario_bundle.method")?;
    let (method, dimensioned, valued) = match expected.method.as_str() {
        NATIVE_ORIGINAL_ADDITIVE_METHOD => (NATIVE_ORIGINAL_ADDITIVE_METHOD, false, false),
        NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD => {
            (NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD, true, false)
        }
        NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD => {
            (NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD, false, true)
        }
        _ => {
            return Err(failed(
                "scenario_request",
                "unsupported scenario mathematical method",
            ));
        }
    };
    if !format_ok || bundle_method != method {
        return Err(failed(
            "scenario_profile",
            "unsupported transport or recipient method mismatch",
        ));
    }
    let cert = certificate(r.bytes(MAX_SCENARIO_MATH_BYTES, "scenario_bundle.certificate")?)?;
    if cert.intents.len() as u64 != expected.intents
        || intents_digest(&cert.intents) != expected.intents_digest
    {
        return Err(failed(
            "scenario_request",
            "ordered Plan prefix differs from the recipient's exact scenario question",
        ));
    }
    let trunk_bundle = r.bytes(MAX_SCENARIO_MATH_BYTES, "scenario_bundle.trunk")?;
    let map = r.bytes(MAX_SCENARIO_MATH_BYTES, "scenario_bundle.seq_map")?;
    let n = r.count(MAX_DOCUMENTS, 37, "scenario_bundle.documents")?;
    let mut documents = Vec::with_capacity(n);
    for _ in 0..n {
        let oid = r.fixed("document.oid")?;
        if documents
            .last()
            .is_some_and(|previous: &Document<'_>| previous.oid >= oid)
        {
            return Err(failed(
                "scenario_documents",
                "document identities are not strictly ascending",
            ));
        }
        documents.push(Document {
            oid,
            kind: r.u8("document.kind")?,
            bytes: r.bytes(MAX_SCENARIO_MATH_BYTES, "document.bytes")?,
        });
    }
    let dimension_history = if dimensioned {
        Some(
            r.bytes(
                MAX_SCENARIO_MATH_BYTES,
                "scenario_bundle.dimension_history",
            )
            .map_err(|_| {
                failed(
                    "scenario_dimension_history",
                    "dimensioned scenario bundle is missing its canonical dimension history closure",
                )
            })?,
        )
    } else {
        None
    };
    // The valued method's closure: the trunk certificate's own registries,
    // which give each unit's scale, and the book's declared parameters.
    let valuation_inputs = if valued {
        let n = r.count(4, 8, "scenario_bundle.registries")?;
        let mut registries = Vec::with_capacity(n);
        for _ in 0..n {
            registries.push((
                text(&mut r, 64, "registry.name")?,
                r.bytes(1024 * 1024, "registry.canonical")?,
            ));
        }
        let book = r.bytes(
            super::functional::MAX_BOOK_BYTES,
            "scenario_bundle.book_parameters",
        )?;
        Some((registries, book))
    } else {
        None
    };
    r.finish("scenario mathematical bundle")?;
    if expected_certificate.is_some_and(|pin| *pin != cert.digest) {
        return Err(failed(
            "recipient_certificate",
            "scenario certificate differs from the recipient pin",
        ));
    }
    let digest = hash_parts(SCENARIO_MATH_BUNDLE_FORMAT, &[bundle]);
    let receipt = receipt
        .map(|raw| {
            crate::bundle::receipt_grade(raw, &digest, trusted_keys)
                .map_err(|detail| failed("production_receipt", detail))
        })
        .transpose()?;
    if receipt.is_none() && expected_certificate.is_none() {
        return Err(failed(
            "scenario_input_authority",
            "scenario mathematics requires an outer production receipt or independent certificate pin",
        ));
    }
    let source = super::certificate(cert.trunk)?;
    let source_periods = match &source.selection {
        Selection::Periods(periods) if !expected.activity => periods,
        Selection::Activity(periods) if expected.activity => periods,
        _ => {
            return Err(failed(
                "scenario_request",
                "scenario source must ask the recipient's native period question",
            ));
        }
    };
    if source.book != expected.book_id
        || source.known_at != expected.fork_at
        || source_periods != &expected.periods
        || cert.name != expected.name
        || source.branch != [0; 16]
        || source.functional
        || source.dimension.is_some()
        || source.time_selection.is_some()
    {
        return Err(failed(
            "scenario_request",
            "scenario fork, source scope or name differs from the recipient question",
        ));
    }
    // The source pin is trustworthy only after the original outer certificate
    // was selected by the recipient or authenticated by the outer receipt above.
    let baseline = super::verify_report_expected(
        trunk_bundle,
        trusted_keys,
        expected_checkpoint,
        None,
        Some(&source.digest),
    )?;
    let mut input = Reader::new(trunk_bundle);
    if input.bytes(64, "trunk.format")? != super::REPORT_BUNDLE_FORMAT
        || input.u16("trunk.major")? != 1
    {
        return Err(failed(
            "scenario_profile",
            "scenario baseline requires the complete native report transport",
        ));
    }
    let minor = input.u16("trunk.minor")?;
    if minor > 1 || input.bytes(MAX_SCENARIO_MATH_BYTES, "trunk.certificate")? != cert.trunk {
        return Err(failed(
            "scenario_source",
            "nested baseline does not retain the exact scenario trunk certificate",
        ));
    }
    input.bytes(1024 * 1024, "trunk.checkpoint")?;
    let prefix = verify_prefix(
        input.bytes(MAX_SCENARIO_MATH_BYTES, "trunk.prefix")?,
        &baseline.checkpoint.checkpoint,
    )?;
    let n = input.count(super::MAX_ROWS, 8, "trunk.records")?;
    if n != prefix.envelopes.len() {
        return Err(failed(
            "record_completeness",
            "scenario baseline payload count mismatch",
        ));
    }
    let mut records = Vec::with_capacity(n);
    for _ in 0..n {
        records.push((
            input.u32("trunk.proposal_len")? as usize,
            input.bytes(MAX_RECORD_BYTES, "trunk.payload")?,
        ));
    }
    let n = input.count(records.len(), 12, "trunk.migrations")?;
    let mut bodies = Vec::with_capacity(n);
    for _ in 0..n {
        bodies.push((
            input.u64("migration.index")?,
            input.bytes(MAX_RECORD_BYTES, "migration.body")?,
        ));
    }
    if minor == 1 {
        let n = input.count(records.len(), 12, "trunk.source_manifests")?;
        for _ in 0..n {
            input.u64("source.index")?;
            input.bytes(MAX_RECORD_BYTES, "source.manifest")?;
        }
    }
    input.finish("scenario trunk transport")?;
    let historical = super::historical_inputs(&source, &prefix.envelopes, &records, &bodies)?;
    // The scenario can add only Original entries in this method. Its period
    // states therefore stay at the fork, even if trunk closes a period later.
    let mut fork_states = BTreeMap::new();
    for change in super::procedure::period_transitions(
        &source.book,
        &prefix.envelopes,
        &records,
        &historical.infos,
    )?
    .into_values()
    {
        fork_states.insert(change.period, change.to);
    }
    // Opened periods stay open only inside the scenario. What the ledger had
    // recorded for them is replayed here, never taken from the producer.
    let mut recorded_period_states = Vec::new();
    if let Some(from) = expected.from.filter(|_| expected.periods_opened) {
        for (code, born) in historical.schema.periods_from(from) {
            let state = fork_states.get(code).copied().unwrap_or(born);
            recorded_period_states.push((code.to_string(), state_name(state)?));
        }
    }
    let valuation_basis = match valuation_inputs {
        Some((registries, book)) => {
            let registry =
                super::registry::verify_native_units(&registries, &source.registry_digest)?;
            let spec = super::functional::BookParameters::read(book, &expected.book_id)?;
            if !historical.schema.calendar_matches(&spec.calendar)
                || !registry
                    .units
                    .get(&spec.base)
                    .is_some_and(|unit| unit.currency)
            {
                return Err(failed(
                    "functional_book",
                    "declared calendar disagrees with signed period controls or base is not a registered currency",
                ));
            }
            Some((registry, spec))
        }
        None => None,
    };
    let mut planner_declarations = Vec::with_capacity(cert.intents.len());
    let assumed = history::plans(
        &cert,
        expected,
        &prefix.envelopes,
        &records,
        &historical.schema,
        &fork_states,
        &mut planner_declarations,
        dimensioned,
        valued,
    )?;
    history::seq_map(map, &cert, expected, &prefix.envelopes)?;
    history::documents(&documents, expected, &assumed)?;
    let valuation = match &valuation_basis {
        Some((registry, spec)) => {
            let closure: Vec<_> = documents
                .iter()
                .map(|document| (document.oid, document.kind, document.bytes))
                .collect();
            let inputs: Vec<_> = assumed
                .iter()
                .map(|entry| super::functional::AssumedInput {
                    proposal: entry.proposal,
                    legs: &entry.legs,
                    info: &entry.info,
                    day: entry.day,
                    period: &entry.period,
                })
                .collect();
            let values = super::functional::verify_assumed(
                expected.fork_at,
                spec,
                registry,
                &closure,
                &historical.schema,
                &prefix.envelopes,
                &records,
                &inputs,
            )?;
            let entries: Vec<_> = assumed
                .iter()
                .zip(values)
                .enumerate()
                .filter_map(|(ordinal, (entry, value))| {
                    value.map(|value| VerifiedAssumedValue {
                        ordinal,
                        plan_record: entry.plan_record,
                        law: if value.law == 1 {
                            "SpotClose"
                        } else {
                            "PeriodAverage"
                        },
                        rates: value.rates,
                        debits: value.debits,
                        credits: value.credits,
                    })
                })
                .collect();
            // One scenario, one method: without foreign money it is v1.
            if entries.is_empty() {
                return Err(failed(
                    "scenario_profile",
                    "no assumed entry states a value in the book's currency; such a scenario uses native-original-additive:v1",
                ));
            }
            Some(VerifiedScenarioValuation {
                base_unit: spec.base,
                book_parameters_source: VALUED_BOOK_PARAMETERS_SOURCE,
                entries,
            })
        }
        None => None,
    };
    let verified_dimensions = match dimension_history {
        Some(delivered) => Some(dimensions::verify(
            expected,
            &prefix.envelopes,
            &records,
            &historical.schema,
            &historical.infos,
            &assumed,
            delivered,
        )?),
        None => None,
    };
    let (rows, output) = recompute(
        &cert,
        expected,
        &baseline.rows,
        &historical.schema,
        &historical.infos,
        &assumed,
        &recorded_period_states,
    )?;
    if output != cert.output {
        return Err(failed(
            "scenario_recomputation",
            "assumed additive effects, gross differences, stated period states or canonical output differ from independent replay",
        ));
    }
    let (
        dimension_history_digest,
        checked_dimension_values,
        checked_prefix_dimension_associations,
        plan_dimensions,
    ) = match verified_dimensions {
        Some(verified) => (
            Some(verified.digest),
            verified.checked_values,
            verified.checked_prefix_associations,
            verified.plan_dimensions,
        ),
        None => (None, 0, 0, Vec::new()),
    };
    Ok(VerifiedScenarioMath {
        scope: "conditional_additive_scenario_math",
        method,
        expectation: expected.clone(),
        bundle_digest: digest,
        certificate_digest: cert.digest,
        checkpoint: baseline.checkpoint,
        rows,
        recorded_period_states,
        output,
        checked_records: records.len(),
        checked_intents: assumed.len(),
        planner_declarations,
        checked_documents: documents.len(),
        dimension_history_digest,
        checked_dimension_values,
        checked_prefix_dimension_associations,
        plan_dimensions,
        valuation,
        receipt,
        historical_admission: "not_judged",
        native_marker_membership: "not_judged",
    })
}

fn arithmetic() -> ReportError {
    failed(
        "exact_arithmetic",
        "scenario gross column or signed difference overflow",
    )
}

fn recompute(
    cert: &ScenarioCertificate<'_>,
    expected: &ScenarioExpectation,
    baseline: &[ReportRow],
    schema: &super::metadata::Schema,
    historical: &BTreeMap<usize, super::metadata::EntryInfo<'_>>,
    assumed: &[history::AssumedEntry<'_>],
    recorded_period_states: &[(String, &'static str)],
) -> Result<(Vec<ScenarioMathRow>, Vec<u8>), ReportError> {
    let selection = if expected.activity {
        Selection::Activity(expected.periods.clone())
    } else {
        Selection::Periods(expected.periods.clone())
    };
    let (_, cutoff, _) = schema.selection(&selection)?;
    let mut identities: BTreeSet<u128> = historical
        .values()
        .flat_map(|info| info.identities())
        .collect();
    let before: BTreeMap<(u128, u32), [i128; 4]> = baseline
        .iter()
        .map(|row| {
            (
                (row.account, row.unit),
                [
                    row.debits,
                    row.credits,
                    row.debits_pending,
                    row.credits_pending,
                ],
            )
        })
        .collect();
    let mut after = before.clone();
    for assumption in assumed {
        if !identities.insert(assumption.info.identity) {
            return Err(failed(
                "scenario_intents",
                "assumed posting identity is already present at the fork or in an earlier Plan",
            ));
        }
        let selected = cutoff.map_or_else(
            || expected.periods.binary_search(&assumption.period).is_ok(),
            |through| assumption.day <= through,
        );
        for leg in &assumption.legs {
            let account = schema.accounts.get(&leg.account).ok_or_else(|| {
                failed(
                    "scenario_accounts",
                    "assumed posting account is absent from the authenticated fork chart",
                )
            })?;
            if !account.is_leaf
                || account.unit_policy >= 0 && account.unit_policy != i64::from(leg.unit)
            {
                return Err(failed(
                    "scenario_accounts",
                    "assumed posting does not match the fork account's leaf/unit declaration",
                ));
            }
            if selected {
                let cell = after.entry((leg.account, leg.unit)).or_insert([0; 4]);
                let column = usize::from(!leg.debit);
                cell[column] = cell[column]
                    .checked_add(leg.mantissa)
                    .ok_or_else(arithmetic)?;
            }
        }
    }
    let mut rows = Vec::new();
    for ((account, unit), values) in after {
        let original = before.get(&(account, unit)).copied().unwrap_or([0; 4]);
        if values == original {
            continue;
        }
        let metadata = &schema.accounts[&account];
        let delta = values[0]
            .checked_sub(values[1])
            .and_then(|net| {
                original[0]
                    .checked_sub(original[1])
                    .and_then(|old| net.checked_sub(old))
            })
            .ok_or_else(arithmetic)?;
        rows.push(ScenarioMathRow {
            account,
            code: metadata.code.clone(),
            name: metadata.name.clone(),
            unit,
            trunk_debits: original[0],
            trunk_credits: original[1],
            scenario_debits: values[0],
            scenario_credits: values[1],
            delta,
            trunk_debits_pending: original[2],
            trunk_credits_pending: original[3],
            scenario_debits_pending: values[2],
            scenario_credits_pending: values[3],
            pending_delta: 0,
        });
    }
    rows.sort_by(|a, b| (&a.code, a.unit, a.account).cmp(&(&b.code, b.unit, b.account)));
    let mut w = Writer::default();
    let format: &[u8] = if expected.periods_opened {
        b"fa:scenario-diff:v2"
    } else {
        b"fa:scenario-diff:v1"
    };
    w.bytes(format)
        .bytes(expected.name.as_bytes())
        .u128(cert.scenario)
        .fixed(&cert.body_digest)
        .fixed(&intents_digest(&cert.intents))
        .u64(cert.intents.len() as u64)
        .u64(expected.fork_at)
        .u8(u8::from(expected.from.is_some()));
    if let Some(day) = expected.from {
        w.i32(day);
    }
    w.count(expected.assumptions.len());
    for oid in &expected.assumptions {
        w.fixed(oid);
    }
    w.count(expected.periods.len());
    for period in &expected.periods {
        w.bytes(period.as_bytes());
    }
    w.u8(u8::from(expected.activity))
        .fixed(&cert.map_digest)
        .u64(cert.head)
        .count(rows.len());
    for row in &rows {
        w.u128(row.account)
            .bytes(row.code.as_bytes())
            .bytes(row.name.as_bytes())
            .u32(row.unit)
            .i128(row.trunk_debits)
            .i128(row.trunk_credits)
            .i128(row.scenario_debits)
            .i128(row.scenario_credits)
            .i128(row.delta)
            .i128(row.trunk_debits_pending)
            .i128(row.trunk_credits_pending)
            .i128(row.scenario_debits_pending)
            .i128(row.scenario_credits_pending)
            .i128(row.pending_delta);
    }
    if expected.periods_opened {
        w.u8(OPEN_FOR_SCENARIO).count(recorded_period_states.len());
        for (code, state) in recorded_period_states {
            w.bytes(code.as_bytes()).bytes(state.as_bytes());
        }
    }
    Ok((rows, w.buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_about_opened_periods_has_its_own_format_and_states_its_premise() {
        let kept = ScenarioExpectation {
            method: NATIVE_ORIGINAL_ADDITIVE_METHOD.into(),
            book_id: [7; 16],
            name: "but-for".into(),
            fork_at: 12,
            from: Some(10),
            periods: vec!["P1".into()],
            activity: false,
            assumptions: vec![[3; 32]],
            intents: 1,
            intents_digest: [5; 32],
            periods_opened: false,
        };
        let opened = ScenarioExpectation {
            periods_opened: true,
            ..kept.clone()
        };
        let plain = kept.encode().unwrap();
        let marked = opened.encode().unwrap();
        for (question, bytes, format, rule) in [
            (&kept, &plain, SCENARIO_MATH_REQUEST_FORMAT, "as-recorded"),
            (
                &opened,
                &marked,
                SCENARIO_MATH_REQUEST_FORMAT_PERIOD_RULE,
                "open-for-scenario",
            ),
        ] {
            assert!(bytes.windows(format.len()).any(|part| part == format));
            assert_eq!(&ScenarioExpectation::decode(bytes).unwrap(), question);
            assert_eq!(question.period_rule(), rule);
            for end in 0..bytes.len() {
                assert!(
                    ScenarioExpectation::decode(&bytes[..end]).is_err(),
                    "{rule} {end}"
                );
            }
            let mut longer = bytes.clone();
            longer.push(OPEN_FOR_SCENARIO);
            assert!(ScenarioExpectation::decode(&longer).is_err(), "{rule}");
        }
        let mut unknown = marked;
        *unknown.last_mut().unwrap() = 1;
        assert_eq!(
            ScenarioExpectation::decode(&unknown).unwrap_err().predicate,
            "scenario_request"
        );
        // A period that ended the day before the start date stays as it was.
        assert_eq!(
            (opened.opens_period(10), opened.opens_period(11)),
            (false, true)
        );
        assert!(!kept.opens_period(11));
        let mut undated = opened.clone();
        undated.from = None;
        assert_eq!(undated.encode().unwrap_err().predicate, "scenario_request");
        let mut unsupported = opened;
        unsupported.assumptions.clear();
        assert_eq!(
            unsupported.encode().unwrap_err().predicate,
            "scenario_request"
        );
    }

    fn grouped_certificate(records: &[u128]) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(b"fa:scenario-diff-certificate:v2")
            .bytes(b"trunk certificate is checked separately")
            .u128(47)
            .bytes(b"grouped-assumptions")
            .fixed(&[3; 32])
            .count(records.len());
        for record in records {
            w.u128(*record);
        }
        w.fixed(&[5; 32])
            .u64(19)
            .u128(23)
            .fixed(&[7; 32])
            .bytes(b"output is independently recomputed");
        let digest = framed(b"fa:scenario-diff-certificate-digest:v2", &[&w.buf]);
        w.fixed(&digest);
        w.buf
    }

    #[test]
    fn certificate_keeps_group_member_order_and_refuses_noncontiguous_record_reuse() {
        for records in [vec![], vec![9], vec![9, 9, 9], vec![9, 9, 4, 4, 13]] {
            let bytes = grouped_certificate(&records);
            let parsed = certificate(&bytes).unwrap();
            assert_eq!(parsed.intents, records);
            assert_eq!(intents_digest(&parsed.intents), intents_digest(&records));
        }
        for records in [vec![9, 4, 9], vec![9, 9, 4, 4, 9], vec![9, 4, 4, 9, 9]] {
            let bytes = grouped_certificate(&records);
            assert!(certificate(&bytes).is_err(), "{records:?}");
        }
        let bytes = grouped_certificate(&[9, 9, 4, 4]);
        for end in 0..bytes.len() {
            assert!(certificate(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut changed = bytes.clone();
        let end = changed.len() - 1;
        changed[end] ^= 1;
        assert!(certificate(&changed).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(certificate(&trailing).is_err());
    }
}
