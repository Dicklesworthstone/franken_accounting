//! A deliberately narrower outsider claim than native scenario replay. The
//! producer reruns the ordinary native replay, while the portable interpreter
//! independently checks only additive Original mathematics and its exact
//! assumptions. Historical authority and native marker membership are unjudged.

use std::collections::BTreeSet;

use fa_journal::{DocumentRead, Refusal, exit};
use fa_model::{EntryClass, EntryOrigin, Oid};
use fa_notary::scenario::{
    MAX_SCENARIO_DOCUMENTS, MAX_SCENARIO_MATH_BYTES, ScenarioDocument, assemble,
    assemble_dimensioned, assemble_valued,
};
use fa_policy::Capability;
use fgdb_types::{CommitSeq, VId};

use super::{SCENARIO_DIFF_CERTIFICATE_FORMAT, ScenarioDiffCertificate, certificate};
use crate::{Book, BookError, Outcome, ProducedBundle};

/// What lets an outsider recompute a scenario's values in another currency
/// (fa-9wvf): the trunk certificate's registry closure as (name, canonical
/// bytes), then the book's version-2 parameters.
pub(crate) type ValuationClosure = (Vec<(String, Vec<u8>)>, Vec<u8>);

/// Export the recipient's question alongside a native diff, before delivery of
/// its proof, using `native-original-additive:v1`. This is not a claim that the
/// selected intents fit the portable profile; production and verification
/// separately enforce that profile.
pub fn scenario_math_request(
    book_id: fa_model::Id128,
    diff: &super::ScenarioDiff,
) -> Result<Vec<u8>, Refusal> {
    scenario_math_request_for_method(book_id, diff, super::NATIVE_ORIGINAL_ADDITIVE_METHOD)
}

/// Export the recipient's question alongside a native diff for an explicit
/// supported scenario mathematical profile (`native-original-additive:v1`,
/// `native-original-additive-dimensioned:v1` or
/// `native-original-additive-valued:v1`).
pub fn scenario_math_request_for_method(
    book_id: fa_model::Id128,
    diff: &super::ScenarioDiff,
    method: &str,
) -> Result<Vec<u8>, Refusal> {
    let supported = method == super::NATIVE_ORIGINAL_ADDITIVE_METHOD
        || method == super::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD
        || method == super::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD;
    if !supported
        || diff.name.is_empty()
        || diff.name.len() > 128
        || diff.fork_at.0 == 0
        || diff.periods.is_empty()
        || diff.periods.len() > 4096
        || diff.periods.iter().any(|p| p.is_empty() || p.len() > 128)
        || diff.periods.windows(2).any(|p| p[0] >= p[1])
        || diff.assumptions.len() > 256
        || diff.assumptions.windows(2).any(|p| p[0] >= p[1])
        || diff.intents > fa_model::limits::MAX_BATCH_ENTRIES
    {
        return Err(refused(
            "scenario request must name a supported method and canonical, bounded periods and assumptions",
        ));
    }
    // A scenario that opens closed periods asks a different question, so its
    // recipient reads the rule in the question itself. Every other question
    // keeps its v1 bytes.
    let opens = diff.period_rule.opens_periods();
    let format: &[u8] = if opens {
        b"fa:scenario-math-request:v2"
    } else {
        b"fa:scenario-math-request:v1"
    };
    let mut w = fa_model::Writer::new();
    w.bytes(format)
        .str(method)
        .fixed(&book_id.0)
        .str(&diff.name)
        .u64(diff.fork_at.0)
        .opt(diff.from.as_ref(), |w, day| {
            w.i32(day.0);
        })
        .list(&diff.periods, |w, period| {
            w.str(period);
        })
        .bool(diff.activity)
        .list(&diff.assumptions, |w, oid| {
            w.fixed(&oid.0);
        })
        .u64(diff.intents as u64)
        .fixed(&diff.intents_digest);
    if opens {
        w.u8(diff.period_rule.tag());
    }
    w.finish().map_err(|error| refused(error.to_string()))
}

pub(crate) fn refused(message: impl Into<String>) -> Refusal {
    Refusal::new(
        fa_notary::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        message,
        "plan §13.3 / §15.2 (conditional additive scenario mathematics)",
        "use a v2 scenario certificate with native Original PostEntry assumptions (dimensionless for v1, registered/party dimensions at the fork for native-original-additive-dimensioned:v1, or dimensionless entries in another currency valued under SpotClose or PeriodAverage from Rates received by the fork for native-original-additive-valued:v1); retain complete evidence and a checkpoint covering its Open and selected Plans; use native replay for other scenarios",
    )
}

/// A year-end close derived inside a scenario is computed from every income
/// and expense account, which an additive recomputation does not check.
fn closes_a_year(scenario: &str) -> Refusal {
    Refusal::new(
        fa_notary::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        format!(
            "scenario `{scenario}` closes a year again, and a bundle for an outsider can carry only its ordinary entries"
        ),
        "plan §13.3 / §15.2 (conditional additive scenario mathematics)",
        "bundle a certificate made before that close, together with the question written beside it: use the two files you kept, or fork a second scenario with the same entries and no close and write both with `fa scenario diff <name> --period <code> --certificate-out <file> --request-out <file>`; tell the recipient that its extra income is not yet moved to equity",
    )
}

/// The method the selected Plans need. An entry in another currency carries
/// its value in the book's (FA-REF-222), which the valued method recomputes
/// from the entry's Rates (fa-9wvf); a dimension tag needs the dimensioned
/// method. `None`: both at once, which no method proves yet.
fn method_for(selected: &[fa_journal::PlannedIntent]) -> Option<&'static str> {
    let proposals = || selected.iter().map(|planned| planned.intent.proposal());
    let dimensioned = proposals().any(|p| p.legs.iter().any(|leg| !leg.dimension_set.is_empty()));
    let valued = proposals().any(|p| p.base_totals.is_some());
    match (dimensioned, valued) {
        (true, true) => None,
        (true, false) => Some(super::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD),
        (false, true) => Some(super::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD),
        (false, false) => Some(super::NATIVE_ORIGINAL_ADDITIVE_METHOD),
    }
}

/// A scenario whose Plans assume foreign money and tag legs with dimensions.
fn assumes_foreign_money_with_dimensions(
    scenario: &str,
    certificate: Option<&[u8; 32]>,
) -> Refusal {
    let replay = certificate.map_or_else(
        || "fa replay C:<certificate> --json".to_string(),
        |digest| format!("fa replay C:{} --json", crate::certificate::hex(digest)),
    );
    Refusal::new(
        fa_notary::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        format!(
            "scenario `{scenario}` assumes an entry in another currency and tags legs with dimensions, and a bundle for an outsider proves either one, not both together yet"
        ),
        "plan §13.3 / §15.2 (conditional additive scenario mathematics)",
        format!(
            "check the whole scenario inside the book with `{replay}`; for an outsider, fork a second scenario whose entries carry no dimension tags, certify and bundle that one, and tell the recipient what it leaves out"
        ),
    )
}

/// Only this module can construct a value eligible for the private receipt
/// bridge, after native replay and full current-authority disclosure succeed.
pub(crate) struct PreparedScenarioMath {
    produced: ProducedBundle,
}

impl PreparedScenarioMath {
    pub(crate) fn sign(
        mut self,
        principal: VId,
        at: CommitSeq,
        commitment: [u8; 32],
        signer: &fa_notary::SigningKey,
    ) -> Result<ProducedBundle, BookError> {
        self.produced.receipt = fa_notary::ProductionReceipt::sign(
            fa_notary::ReceiptBody {
                bundle_digest: self.produced.bundle.digest,
                producer_principal: principal,
                produced_at_seq: at,
                capability_commitment: commitment,
                time_evidence_oid: self.produced.checkpoint.checkpoint.body.time_evidence_oid,
            },
            signer,
        )
        .map_err(|error| fa_journal::KernelError::Corrupt(error.to_string()))?
        .canonical_bytes()
        .map_err(|error| fa_journal::KernelError::Model(error.into()))?;
        Ok(self.produced)
    }
}

impl Book {
    /// Export the recipient's canonical question for a certified diff,
    /// selecting `native-original-additive:v1` when all selected Plans are
    /// dimensionless and in the book's currency or other units,
    /// `native-original-additive-dimensioned:v1` when any selected Plan leg
    /// carries a dimension tag, and `native-original-additive-valued:v1` when
    /// a dimensionless Plan assumes an entry valued from another currency.
    /// Plans with both are refused.
    pub fn scenario_math_request_for_diff(
        &self,
        capability: &Capability,
        diff: &super::ScenarioDiff,
    ) -> Outcome<Vec<u8>> {
        let view = match self.scenario_for_read(capability, &diff.name)? {
            Ok(view) => view,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if view.intents.len() < diff.intents {
            return Ok(Err(refused("selected scenario Plan prefix is unavailable")));
        }
        let Some(method) = method_for(&view.intents[..diff.intents]) else {
            return Ok(Err(assumes_foreign_money_with_dimensions(&diff.name, None)));
        };
        Ok(scenario_math_request_for_method(
            self.context().book_id,
            diff,
            method,
        ))
    }

    /// Export conditional additive scenario mathematics for an outsider.
    ///
    /// The original certificate is replayed under every native posting law.
    /// Offline verification independently proves the complete trunk fold,
    /// exact journaled Open/Plan prefix, document commitments and resulting
    /// native per-unit gross differences. Hypothetical entries are assumed
    /// effects, never trunk members. Historical planner admission and native
    /// SeqMap marker membership remain explicitly unjudged.
    ///
    /// A dimensionless scenario that assumes foreign money emits
    /// `native-original-additive-valued:v1` (fa-9wvf): the trunk certificate's
    /// registry closure and the book's version-2 parameters travel beside the
    /// Rates its entries cite, and the verifier recomputes each value under
    /// SpotClose or PeriodAverage. Other laws, and foreign money with
    /// dimension tags, are refused.
    /// Dimensionless scenarios without foreign money emit
    /// `native-original-additive:v1` unchanged.
    /// Scenarios whose selected Plans carry registered (`2..=9`) or party
    /// (`12`) dimensions emit `native-original-additive-dimensioned:v1` with
    /// the complete canonical fork dimension definitions and prefix/plan
    /// associations. A checkpoint must cover the Open and selected Plans, even
    /// for an empty diff. Returns None only for an unavailable checkpoint.
    ///
    /// A scenario forked with `--periods open-for-scenario` keeps its method:
    /// the rule stands in the journaled scenario body, in the certified output
    /// and in the recipient's question, and the verifier replays the recorded
    /// period states from the same signed journal (`fa-r8zg.39`).
    pub fn produce_scenario_math_bundle(
        &mut self,
        principal: VId,
        capability: &Capability,
        state: Option<Oid>,
        source: &ScenarioDiffCertificate,
    ) -> Outcome<Option<ProducedBundle>> {
        if let Err(refusal) = certificate::authorize(self, principal, capability, true)? {
            return Ok(Err(refusal));
        }
        if source.format() != SCENARIO_DIFF_CERTIFICATE_FORMAT {
            return Ok(Err(refused(
                "portable scenario mathematics requires the native v2 replay law",
            )));
        }
        let Some(view) = self.scenario_internal(source.name())? else {
            return Ok(Err(refused("the source scenario is absent")));
        };
        let through = source.intents().len();
        if view.intents.len() < through {
            return Ok(Err(refused("selected scenario Plan prefix is unavailable")));
        }
        if through > 0
            && view
                .intents
                .get(through)
                .is_some_and(|next| next.record == view.intents[through - 1].record)
        {
            return Ok(Err(refused(
                "selected scenario prefix splits an atomic Plan record",
            )));
        }
        let Some(method_name) = method_for(&view.intents[..through]) else {
            return Ok(Err(assumes_foreign_money_with_dimensions(
                source.name(),
                Some(source.digest()),
            )));
        };
        let dimensioned = method_name == super::NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD;
        let valued = method_name == super::NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD;
        let mut document_oids: BTreeSet<Oid> = view.assumptions.iter().copied().collect();
        for planned in view.intents.iter().take(through) {
            let p = planned.intent.proposal();
            if p.class == EntryClass::CLOSING && view.body.period_rule.opens_periods() {
                return Ok(Err(closes_a_year(source.name())));
            }
            // Offline, a value is recomputed only under the direct laws;
            // settlements and revaluations are not ordinary additive entries.
            let direct = p.base_totals.as_ref().is_none_or(|base| {
                matches!(
                    crate::FxLawId::from_oid(&base.fx_law_oid),
                    Some(crate::FxLawId::SpotClose | crate::FxLawId::PeriodAverage)
                )
            });
            if p.class != EntryClass::ORIGINAL
                || p.schema_minor > 1
                || !matches!(p.origin, EntryOrigin::Intent { intent_kind: 1, .. })
                || !planned.intent.approvals().is_empty()
                || p.control.is_some()
                || !direct
                || p.pending.is_some()
                || !p.supersession.is_empty()
                || p.has_effect_extension()
                || p.legs.len() < 2
                || p.unit_totals
                    .iter()
                    .any(|total| total.debits != total.credits)
                || p.legs.iter().any(|leg| {
                    (p.base_totals.is_none() && leg.base_amount.is_some())
                        || (!dimensioned && !leg.dimension_set.is_empty())
                        || !leg.settles.is_empty()
                })
            {
                return Ok(Err(refused(format!(
                    "a selected Plan is outside {method_name}"
                ))));
            }
            document_oids.extend(p.evidence.iter().map(|evidence| evidence.document_oid));
            if document_oids.len() > MAX_SCENARIO_DOCUMENTS {
                return Ok(Err(refused(
                    "scenario document closure exceeds its count bound",
                )));
            }
        }
        let dimension_history = if dimensioned {
            let history = match self
                .scenario_dimension_history_at(source.trunk().known_at, &view.intents[..through])?
            {
                Ok(history) => history,
                Err(refusal) => return Ok(Err(refusal)),
            };
            match history.encode() {
                Ok(bytes) => Some(bytes),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        let report = match self.replay_scenario_diff(principal, capability, source)? {
            Ok(report) => report,
            Err(refusal) => return Ok(Err(refusal)),
        };
        // Materialize only the original fork here; the full native replay above
        // already checked the selected intents. This retains the actual map and
        // checks the additive profile's one-publication-per-new-intent premise.
        let fork = match self.materialize(view.clone(), 0)? {
            Ok(fork) => fork,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if fork.map.digest()? != report.seq_map_digest
            || fork.book.head_internal()?.0.checked_add(through as u64)
                != Some(report.scenario_known_at.0)
        {
            return Ok(Err(refused(
                "scenario replay is not additive over distinct new publications",
            )));
        }
        let map = fork.map.canonical_bytes()?;
        let mut produced =
            match self.produce_report_bundle(principal, capability, state, source.trunk())? {
                Ok(Some(produced)) => produced,
                Ok(None) => return Ok(Ok(None)),
                Err(refusal) => return Ok(Err(refusal)),
            };
        let required = view
            .intents
            .iter()
            .take(through)
            .map(|plan| plan.recorded_at)
            .fold(view.opened_at, CommitSeq::max);
        if produced.checkpoint.checkpoint.body.statement.through_seq < required {
            return Ok(Err(refused(
                "checkpoint omits the scenario Open or selected Plan records",
            )));
        }
        let raw = match source.canonical_bytes() {
            Ok(raw) => raw,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut content_bytes = produced
            .bundle
            .bytes
            .len()
            .saturating_add(raw.len())
            .saturating_add(map.len())
            .saturating_add(dimension_history.as_deref().map_or(0, <[u8]>::len))
            .saturating_add(192);
        if content_bytes > MAX_SCENARIO_MATH_BYTES {
            return Ok(Err(refused("scenario mathematical closure exceeds 64 MiB")));
        }
        let mut documents = Vec::with_capacity(document_oids.len());
        for oid in &document_oids {
            match self.read_document_for(capability, oid)? {
                Ok(DocumentRead::Full(document)) => {
                    if document.book_id != self.context().book_id || document.oid() != *oid {
                        return Ok(Err(refused(
                            "scenario document differs from its committed identity",
                        )));
                    }
                    content_bytes = content_bytes
                        .saturating_add(document.bytes.len())
                        .saturating_add(37);
                    if content_bytes > MAX_SCENARIO_MATH_BYTES {
                        return Ok(Err(refused("scenario mathematical closure exceeds 64 MiB")));
                    }
                    documents.push(ScenarioDocument {
                        oid: *oid,
                        kind: document.kind,
                        bytes: document.bytes,
                    });
                }
                Ok(DocumentRead::Redacted(_)) => {
                    return Ok(Err(refused(
                        "conditional scenario mathematics requires full assumption and cited-evidence bytes",
                    )));
                }
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        // The Rates of the assumed values are their entries' evidence, so they
        // are among the documents already; their units' scales and the book's
        // currency travel beside them (fa-9wvf).
        let valuation_closure = if valued {
            match self.scenario_valuation_closure(source.trunk())? {
                Ok(closure) => Some(closure),
                Err(refusal) => return Ok(Err(refusal)),
            }
        } else {
            None
        };
        if let Some((registries, book_spec)) = &valuation_closure {
            content_bytes = registries.iter().fold(
                content_bytes
                    .saturating_add(book_spec.len())
                    .saturating_add(64),
                |sum, (name, bytes)| {
                    sum.saturating_add(name.len())
                        .saturating_add(bytes.len())
                        .saturating_add(8)
                },
            );
            if content_bytes > MAX_SCENARIO_MATH_BYTES {
                return Ok(Err(refused("scenario mathematical closure exceeds 64 MiB")));
            }
        }
        let assembled = match (dimension_history.as_deref(), &valuation_closure) {
            (Some(history_bytes), _) => assemble_dimensioned(
                &raw,
                &produced.bundle.bytes,
                &map,
                &documents,
                history_bytes,
            ),
            (None, Some((registries, book_spec))) => assemble_valued(
                &raw,
                &produced.bundle.bytes,
                &map,
                &documents,
                registries,
                book_spec,
            ),
            (None, None) => assemble(&raw, &produced.bundle.bytes, &map, &documents),
        };
        produced.bundle = match assembled {
            Ok(bundle) => bundle,
            Err(refusal) => return Ok(Err(refusal)),
        };
        produced.documents = document_oids.into_iter().collect();
        self.finish_scenario_math_bundle(principal, capability, PreparedScenarioMath { produced })
            .map(|outcome| outcome.map(Some))
    }
}
