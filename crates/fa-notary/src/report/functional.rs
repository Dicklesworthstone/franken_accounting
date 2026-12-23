//! The authenticated source closure for portable functional reports.
//!
//! The facade replays its original native certificate before calling these
//! helpers. The independent verifier reproduces the valuation and report;
//! these checks prevent exporting an incomplete or unsupported closure.

use std::collections::BTreeMap;

use fa_journal::custody::CustodyBody;
use fa_journal::evidence::Document;
use fa_journal::genesis::BookSpec;
use fa_journal::refusal::Outcome;
use fa_journal::{FxLawId, FxRateDocument};
use fa_model::{EntryOrigin, Oid, Reader};
use fa_money::{UnitKind, UnitRegistry};
use fgdb_types::{CommitSeq, VId};

use crate::{Journal, Record};

use super::refused;

pub const MAX_FUNCTIONAL_RATES: usize = 4096;
pub const MAX_FUNCTIONAL_RATE_BYTES: usize = 4096;
pub const MAX_FUNCTIONAL_BOOK_BYTES: usize = 1024 * 1024;

type RateClaims = BTreeMap<Oid, ([u8; 32], VId)>;

/// Every retained valuation is checked, including entries outside the selected
/// effective period and reversal ancestors. Import receipts must be present in
/// the signed prefix before their first use. An entries-only legacy prefix
/// cannot authenticate this closure and is refused.
fn claims(journal: &Journal, known_at: CommitSeq) -> Outcome<RateClaims> {
    if journal.branch_id != fa_model::Id128::TRUNK || known_at > journal.through_seq {
        return Ok(Err(refused(
            "functional report requires a complete trunk checkpoint prefix",
        )));
    }
    let mut needed: BTreeMap<Oid, ([u8; 32], CommitSeq)> = BTreeMap::new();
    let mut receipts = BTreeMap::new();
    let mut source_bound_closing = false;
    let mut unbound_closing = false;
    for leaf in &journal.leaves {
        if leaf.envelope.commit_seq > known_at {
            continue;
        }
        let Some(record) = leaf.authenticated_record()? else {
            return Ok(Err(refused(
                "functional source record does not match its checkpoint",
            )));
        };
        match record {
            Record::Entry(entry) => {
                let proposal = &entry.proposal;
                let closing = proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::YEAR_END_CLOSE_EXTENSION);
                if proposal.class == fa_model::EntryClass::CLOSING && closing.is_none() {
                    unbound_closing = true;
                }
                if let Some((_, raw)) = closing {
                    source_bound_closing = true;
                    let basis = fa_model::YearEndCloseBasis::decode(raw)
                        .map_err(|error| fa_journal::KernelError::Model(error.into()))?;
                    if proposal.class != fa_model::EntryClass::CLOSING
                        || !(proposal.extensions.len() == 1
                            || proposal.extensions.len() == 2
                                && proposal.extensions[1].0
                                    == fa_model::entry::CASE_MEMBER_EXTENSION)
                        || !matches!(proposal.origin, EntryOrigin::Intent { intent_kind: 1, .. })
                        || proposal.control.is_some()
                        || proposal.pending.is_some()
                        || !proposal.supersession.is_empty()
                        || proposal.legs.iter().any(|leg| !leg.settles.is_empty())
                        || basis.version == 1
                            && (proposal.base_totals.is_some()
                                || proposal.legs.iter().any(|leg| leg.base_amount.is_some()))
                        || matches!(basis.version, 2 | 3)
                            && proposal.base_totals.as_ref().is_none_or(|base| {
                                FxLawId::from_oid(&base.fx_law_oid)
                                    != Some(FxLawId::YearEndCloseCarrying)
                                    || !base.rate_doc_oids.is_empty()
                                    || base.residual.is_some()
                            })
                    {
                        return Ok(Err(refused(
                            "portable Closing requires its intrinsic native v1, retained-carrying v2 or fund-preserving v3 source basis without new rates or residuals",
                        )));
                    }
                }
                if let Some((_, raw)) = proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::FX_REVALUATION_EXTENSION)
                {
                    let basis = fa_model::FxRevaluationBasis::decode(raw)
                        .map_err(|e| fa_journal::KernelError::Model(e.into()))?;
                    let expected_law = if basis.item_allocation.is_some() {
                        FxLawId::PeriodEndItemRevaluation
                    } else {
                        FxLawId::PeriodEndRevaluation
                    };
                    if proposal.class != fa_model::EntryClass::REVALUATION
                        || proposal.base_totals.as_ref().is_none_or(|base| {
                            FxLawId::from_oid(&base.fx_law_oid) != Some(expected_law)
                        })
                    {
                        return Ok(Err(refused(
                            "portable functional revaluation requires its aggregate or complete item-allocation basis under the matching registered law",
                        )));
                    }
                }
                let release = proposal
                    .extensions
                    .iter()
                    .find(|(tag, _)| *tag == fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION);
                if let Some((_, raw)) = release {
                    fa_model::FxSettlementValuationBasis::decode(raw)
                        .map_err(|error| fa_journal::KernelError::Model(error.into()))?;
                    if !matches!(
                        proposal.class,
                        fa_model::EntryClass::ORIGINAL
                            | fa_model::EntryClass::ADJUSTING
                            | fa_model::EntryClass::REVERSAL
                    ) || proposal.base_totals.as_ref().is_none_or(|base| {
                        FxLawId::from_oid(&base.fx_law_oid)
                            != Some(FxLawId::SettlementAllocatedCarrying)
                    }) {
                        return Ok(Err(refused(
                            "portable allocated settlement requires its exact registered law and an Original, Adjusting or exact inherited Reversal",
                        )));
                    }
                }
                let Some(base) = &proposal.base_totals else {
                    continue;
                };
                if FxLawId::from_oid(&base.fx_law_oid) == Some(FxLawId::SettlementAllocatedCarrying)
                    && release.is_none()
                {
                    return Ok(Err(refused(
                        "portable allocated settlement requires its complete immutable valuation-release basis",
                    )));
                }
                if FxLawId::from_oid(&base.fx_law_oid) == Some(FxLawId::PeriodEndItemRevaluation)
                    && proposal.class != fa_model::EntryClass::REVALUATION
                {
                    return Ok(Err(refused(
                        "portable PeriodEndItemRevaluation admits only its source-bound Revaluation class",
                    )));
                }
                if matches!(
                    FxLawId::from_oid(&base.fx_law_oid),
                    Some(FxLawId::PeriodEndRevaluation | FxLawId::PeriodEndItemRevaluation)
                ) && proposal.class != fa_model::EntryClass::REVERSAL
                    && !proposal
                        .extensions
                        .iter()
                        .any(|(tag, _)| *tag == fa_model::entry::FX_REVALUATION_EXTENSION)
                {
                    return Ok(Err(refused(
                        "portable period-end revaluation requires its retained cumulative source basis",
                    )));
                }
                if FxLawId::from_oid(&base.fx_law_oid) == Some(FxLawId::YearEndCloseCarrying) {
                    source_bound_closing = true;
                    if proposal.class != fa_model::EntryClass::REVERSAL
                        && (proposal.class != fa_model::EntryClass::CLOSING || closing.is_none())
                    {
                        return Ok(Err(refused(
                            "portable YearEndCloseCarrying requires its retained intrinsic Closing basis",
                        )));
                    }
                }
                if matches!(proposal.origin, EntryOrigin::Migration { .. })
                    && FxLawId::from_oid(&base.fx_law_oid) != Some(FxLawId::SpotClose)
                {
                    return Ok(Err(refused(
                        "portable Migration valuations require the registered SpotClose law",
                    )));
                }
                if !matches!(
                    FxLawId::from_oid(&base.fx_law_oid),
                    Some(
                        FxLawId::SpotClose
                            | FxLawId::PeriodEndRevaluation
                            | FxLawId::PeriodEndItemRevaluation
                            | FxLawId::PeriodAverage
                            | FxLawId::SettlementCarryingBasis
                            | FxLawId::SettlementAllocatedCarrying
                            | FxLawId::SettlementSpotCarrying
                            | FxLawId::YearEndCloseCarrying
                            | FxLawId::CarryingTransfer
                    )
                ) {
                    return Ok(Err(refused(
                        "portable functional reports support SpotClose, source-bound aggregate and item PeriodEndRevaluation, PeriodAverage, source-bound SettlementCarryingBasis, SettlementAllocatedCarrying and SettlementSpotCarrying, YearEndCloseCarrying and the registered exact inherited reversals",
                    )));
                }
                for oid in &base.rate_doc_oids {
                    let mut citations = proposal
                        .evidence
                        .iter()
                        .filter(|evidence| evidence.document_oid == *oid && evidence.role == 3);
                    let Some(citation) = citations.next() else {
                        return Ok(Err(refused(
                            "a functional rate has no original role-3 citation",
                        )));
                    };
                    if citations.next().is_some() {
                        return Ok(Err(refused("a functional rate has ambiguous commitments")));
                    }
                    if let Some((commitment, first_use)) = needed.get_mut(oid) {
                        if *commitment != citation.doc_commit {
                            return Ok(Err(refused(
                                "a functional rate changes its original commitment",
                            )));
                        }
                        *first_use = (*first_use).min(leaf.envelope.commit_seq);
                    } else {
                        needed.insert(*oid, (citation.doc_commit, leaf.envelope.commit_seq));
                    }
                    if needed.len() > MAX_FUNCTIONAL_RATES {
                        return Ok(Err(refused(
                            "functional rate closure exceeds 4096 documents",
                        )));
                    }
                }
            }
            Record::Custody(event) => {
                if let CustodyBody::Receipt {
                    digest_at_receipt,
                    received_by,
                    ..
                } = event.body
                    && (event.book_id != journal.book_id
                        || event.index != 0
                        || event.prev_digest != [0; 32]
                        || receipts
                            .insert(
                                event.document_oid,
                                (digest_at_receipt, leaf.envelope.commit_seq, received_by),
                            )
                            .is_some())
                {
                    return Ok(Err(refused(
                        "functional source contains an invalid import receipt",
                    )));
                }
            }
            _ => {}
        }
    }
    if source_bound_closing && unbound_closing {
        return Ok(Err(refused(
            "portable source-bound closing requires complete retained provenance for every preceding Closing, including native v1 closes",
        )));
    }
    let mut authenticated = BTreeMap::new();
    for (oid, (commitment, first_use)) in needed {
        let Some((imported, at, received_by)) = receipts.get(&oid) else {
            return Ok(Err(refused(
                "a functional rate lacks an authenticated import receipt at or before its first use",
            )));
        };
        if *imported != commitment || *at > first_use {
            return Ok(Err(refused(
                "a functional rate lacks an authenticated import receipt at or before its first use",
            )));
        }
        authenticated.insert(oid, (commitment, *received_by));
    }
    Ok(Ok(authenticated))
}

/// Return the exact sorted Rate OID closure without reading any Rate body.
/// The caller must authorize and govern each document read before assembly.
pub fn rate_oids(journal: &Journal, known_at: CommitSeq) -> Outcome<Vec<Oid>> {
    Ok(claims(journal, known_at)?.map(|claims| claims.into_keys().collect()))
}

/// Bounded format routing; neither this check nor the carried BookSpec claims
/// to authenticate genesis outside the checkpoint's journal. The recipient's
/// expected certificate and the signed bundle bind the declared book basis.
pub(super) fn certificate(certificate: &[u8], journal: &Journal, known_at: CommitSeq) -> bool {
    let check = || -> Result<bool, fa_model::DecodeError> {
        let mut reader = Reader::new(certificate);
        let (output, selector) = if certificate.starts_with(b"fa:report-certificate:v13") {
            reader.fixed::<{ b"fa:report-certificate:v13".len() }>("functional certificate")?;
            ("fa:functional-dimension-trial-balance:v1", 11)
        } else if certificate.starts_with(b"fa:report-certificate:v12") {
            reader.fixed::<{ b"fa:report-certificate:v12".len() }>("functional certificate")?;
            ("fa:functional-custom-statement:v1", 10)
        } else if certificate.starts_with(b"fa:report-certificate:v10") {
            reader.fixed::<{ b"fa:report-certificate:v10".len() }>("functional certificate")?;
            ("fa:functional-trial-balance:v1", 8)
        } else if certificate.starts_with(b"fa:report-certificate:v5") {
            reader.fixed::<{ b"fa:report-certificate:v5".len() }>("functional certificate")?;
            ("fa:functional-statement:v1", 3)
        } else {
            return Ok(false);
        };
        if reader.str(64, "scope")? != "fa-fold-over-prefix" {
            return Ok(false);
        }
        reader.str(64, "authority")?;
        Ok(reader.str(64, "output")? == output
            && reader.fixed::<16>("book")? == journal.book_id.0
            && reader.fixed::<16>("branch")? == [0; 16]
            && reader.u64("known-at")? == known_at.0
            && reader.u8("selector")? == selector)
    };
    check().unwrap_or(false)
}

/// A two-source functional comparison uses one complete later prefix. The
/// earlier prefix is contained in it; its historical metadata, valuations and
/// exact Rate subset are independently replayed by the report verifier.
/// Routing has a fixed depth and never admits a nested arbitrary report.
pub(super) fn comparison_certificate(bytes: &[u8], journal: &Journal, known_at: CommitSeq) -> bool {
    let check = || -> Result<bool, fa_model::DecodeError> {
        let mut r = Reader::new(bytes);
        let custom = match r.bytes(64, "functional comparison format")? {
            b"fa:functional-statement-diff-certificate:v1" => false,
            b"fa:functional-custom-statement-diff-certificate:v1" => true,
            _ => return Ok(false),
        };
        r.u128("functional comparison producer")?;
        r.fixed::<32>("functional comparison capability")?;
        let before = r.bytes(
            super::MAX_REPORT_BUNDLE_BYTES,
            "functional comparison before",
        )?;
        let after = r.bytes(
            super::MAX_REPORT_BUNDLE_BYTES,
            "functional comparison after",
        )?;
        let format: &[u8] = if custom {
            b"fa:report-certificate:v12"
        } else {
            b"fa:report-certificate:v5"
        };
        let (Some(before_fields), Some(_)) =
            (before.strip_prefix(format), after.strip_prefix(format))
        else {
            return Ok(false);
        };
        let mut earlier = Reader::new(before_fields);
        earlier.str(64, "functional source scope")?;
        earlier.str(64, "functional source authority")?;
        earlier.str(64, "functional source output")?;
        earlier.fixed::<16>("functional source book")?;
        earlier.fixed::<16>("functional source branch")?;
        let before_at = CommitSeq(earlier.u64("functional source frontier")?);
        Ok(before_at <= known_at
            && certificate(before, journal, before_at)
            && certificate(after, journal, known_at))
    };
    bytes.len() <= super::MAX_REPORT_BUNDLE_BYTES && check().unwrap_or(false)
}

/// A publication trace retains every consecutive functional source through its
/// final frontier: v5 for built-in statements, v12 for custom statements. The
/// final complete prefix also contains every earlier source's original Rate
/// receipts and valuations. This bounded format route does not replace full
/// facade replay or independent historical verification.
pub(super) fn trace_certificate(bytes: &[u8], journal: &Journal, known_at: CommitSeq) -> bool {
    let check = || -> Result<bool, fa_model::DecodeError> {
        let mut reader = Reader::new(bytes);
        let source_format: &[u8] = match reader.bytes(64, "functional trace format")? {
            b"fa:functional-statement-trace-certificate:v1" => b"fa:report-certificate:v5",
            b"fa:functional-custom-statement-trace-certificate:v1" => b"fa:report-certificate:v12",
            _ => return Ok(false),
        };
        reader.u128("functional trace producer")?;
        reader.fixed::<32>("functional trace capability")?;
        let count = reader.count(257, "functional trace sources")?;
        if count == 0 {
            return Ok(false);
        }
        let Some(first) = known_at.0.checked_sub((count - 1) as u64) else {
            return Ok(false);
        };
        for offset in 0..count {
            let source = reader.bytes(super::MAX_REPORT_BUNDLE_BYTES, "functional trace source")?;
            if !source.starts_with(source_format)
                || !certificate(source, journal, CommitSeq(first + offset as u64))
            {
                return Ok(false);
            }
        }
        Ok(true)
    };
    bytes.len() <= super::MAX_REPORT_BUNDLE_BYTES && check().unwrap_or(false)
}

pub(super) fn validate(
    journal: &Journal,
    known_at: CommitSeq,
    units: &UnitRegistry,
    book_spec: &[u8],
    rates: &[(Oid, Vec<u8>)],
) -> Outcome<()> {
    if book_spec.len() > MAX_FUNCTIONAL_BOOK_BYTES
        || !book_spec.starts_with(&2u16.to_le_bytes())
        || rates.len() > MAX_FUNCTIONAL_RATES
        || rates
            .iter()
            .any(|(_, bytes)| bytes.len() > MAX_FUNCTIONAL_RATE_BYTES)
    {
        return Ok(Err(refused(
            "functional source exceeds its canonical v3 format bounds",
        )));
    }
    let spec = BookSpec::decode(book_spec)?;
    if spec.book_id != journal.book_id || spec.canonical_bytes()? != book_spec {
        return Ok(Err(refused(
            "functional source requires the exact canonical version-2 BookSpec",
        )));
    }
    // An unvalued foreign entry outside the report's selected dates may be
    // harmless to a local fold, but this portable profile validates the entire
    // retained valuation prefix. Refuse it before emitting unverifiable bytes.
    // Hours, shares and other quantities are not money: they need no value and
    // functional totals leave them out.
    for leaf in &journal.leaves {
        if leaf.envelope.is_entry() && leaf.envelope.commit_seq <= known_at {
            let entry = fa_model::Entry::decode(&leaf.payload)?;
            if entry.proposal.base_totals.is_none()
                && entry.proposal.legs.iter().any(|leg| {
                    leg.amount.unit != spec.base_unit
                        && units
                            .get(leg.amount.unit)
                            .is_none_or(|unit| matches!(unit.kind, UnitKind::Currency { .. }))
                })
            {
                return Ok(Err(refused(
                    "portable functional source contains an unvalued foreign entry",
                )));
            }
        }
    }
    let needed = match claims(journal, known_at)? {
        Ok(needed) => needed,
        Err(refusal) => return Ok(Err(refusal)),
    };
    if rates.iter().map(|(oid, _)| oid).ne(needed.keys()) {
        return Ok(Err(refused(
            "functional source must contain exactly its sorted original Rate documents",
        )));
    }
    for (oid, payload) in rates {
        let document = Document::decode(payload)?;
        let (commitment, received_by) = needed[oid];
        if document.book_id != journal.book_id
            || document.kind != 11
            || document.oid() != *oid
            || document.doc_commit() != commitment
            || document.retrieved_by != received_by
            || document.canonical_bytes()? != *payload
        {
            return Ok(Err(refused(
                "functional Rate payload does not reproduce its authenticated commitment",
            )));
        }
        let rate = match FxRateDocument::decode(&document.bytes) {
            Ok(rate) => rate,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if rate.base_unit != spec.base_unit {
            return Ok(Err(refused(
                "functional Rate base unit differs from the book basis",
            )));
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_journal::custody::CustodyEvent;
    use fa_model::IntakeSource;
    use fa_model::entry::{FX_ITEM_CARRYING_SCHEMA_MINOR, FX_REVALUATION_EXTENSION};
    use fa_model::erasable::SealKey;
    use fa_model::{
        BaseTotals, EntryClass, EntryPayload, EntryRef, Erasable, EvidenceRef,
        FxItemRevaluationBasis, FxRevaluationBasis, FxRevaluationItem, Id128, LegPayload,
        PeriodRef, Supersession, SupersessionKind,
    };
    use fa_money::{Amount, Side, UnitId};
    use fa_time::DateDay;

    const BOOK: Id128 = Id128([3; 16]);
    const RATE: Oid = Oid([4; 32]);
    const COMMITMENT: [u8; 32] = [5; 32];

    fn proposal(allocated: bool, law: FxLawId) -> EntryPayload {
        let amount = Amount::new(UnitId(0), 1);
        let mut legs = vec![
            LegPayload::simple(Side::Debit, VId(2), amount),
            LegPayload::simple(Side::Credit, VId(3), amount),
        ];
        for leg in &mut legs {
            leg.base_amount = Some(amount);
        }
        let basis = FxRevaluationBasis {
            period: "P1".into(),
            closing_date: DateDay(30),
            observed_at: CommitSeq(2),
            source_account: VId(1),
            entity: None,
            routes_entry: VId(8),
            routes_digest: [8; 32],
            rate_document: RATE,
            rate_commit: COMMITMENT,
            source_digest: [9; 32],
            item_allocation: allocated.then(|| FxItemRevaluationBasis {
                allocation_law: 1,
                allocation_version: 1,
                items: vec![FxRevaluationItem {
                    target: EntryRef {
                        vid: VId(10),
                        entry_digest: [10; 32],
                    },
                    ordinal: 0,
                    open_native: Amount::new(UnitId(1), 2),
                    historical_base: Amount::new(UnitId(0), 2),
                    prior_valuation: Amount::new(UnitId(0), 0),
                    target_base: Amount::new(UnitId(0), 3),
                }],
            }),
        };
        EntryPayload {
            schema_minor: FX_ITEM_CARRYING_SCHEMA_MINOR,
            book_id: BOOK,
            branch_id: Id128::TRUNK,
            class: EntryClass::REVALUATION,
            effective_date: DateDay(30),
            document_date: None,
            description: Erasable::seal(
                &"item closing".to_string(),
                None,
                &SealKey([7; 32]),
                [1; 32],
                [2; 24],
            ),
            effective_period: Some(PeriodRef {
                calendar: "cy".into(),
                code: "P1".into(),
            }),
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: Some(BaseTotals {
                unit_id: 0,
                debits: 1,
                credits: 1,
                fx_law_oid: law.oid(),
                rate_doc_oids: vec![RATE],
                residual: None,
            }),
            idempotency_key: b"item-closing".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([6; 32]),
                intent_kind: 1,
            },
            principal_ref: VId(7),
            session_ref: None,
            evidence: vec![EvidenceRef {
                document_oid: RATE,
                doc_commit: COMMITMENT,
                role: 3,
            }],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: vec![(FX_REVALUATION_EXTENSION, basis.canonical_bytes().unwrap())],
        }
    }

    fn journal(proposal: EntryPayload, receipt: bool) -> Journal {
        let mut records = vec![(
            VId(11),
            Record::from(proposal.seal(Vec::new(), None).unwrap()),
            CommitSeq(3),
        )];
        if receipt {
            records.push((
                VId(12),
                Record::Custody(CustodyEvent {
                    book_id: BOOK,
                    document_oid: RATE,
                    index: 0,
                    prev_digest: [0; 32],
                    body: CustodyBody::Receipt {
                        source: IntakeSource::Email {
                            message_id: "closing-quote".into(),
                        },
                        received_by: VId(7),
                        digest_at_receipt: COMMITMENT,
                        run_ref: None,
                    },
                }),
                CommitSeq(2),
            ));
        }
        Journal::from_records_with_evidence(BOOK, CommitSeq(3), Some(CommitSeq(1)), records)
            .unwrap()
    }

    #[test]
    fn aggregate_and_complete_item_revaluation_export_the_authenticated_rate_closure() {
        for (allocated, law) in [
            (false, FxLawId::PeriodEndRevaluation),
            (true, FxLawId::PeriodEndItemRevaluation),
        ] {
            let proposal = proposal(allocated, law);
            assert_eq!(
                rate_oids(&journal(proposal.clone(), true), CommitSeq(3))
                    .unwrap()
                    .unwrap(),
                vec![RATE]
            );
            assert!(
                rate_oids(&journal(proposal, false), CommitSeq(3))
                    .unwrap()
                    .is_err(),
                "an item allocation cannot substitute for the quote's authenticated receipt"
            );
        }
    }

    #[test]
    fn item_revaluation_export_refuses_mismatched_law_missing_basis_and_other_classes() {
        for (allocated, law) in [
            (false, FxLawId::PeriodEndItemRevaluation),
            (true, FxLawId::PeriodEndRevaluation),
            (true, FxLawId::SettlementAllocatedCarrying),
        ] {
            assert!(
                rate_oids(&journal(proposal(allocated, law), true), CommitSeq(3))
                    .unwrap()
                    .is_err()
            );
        }
        for class in [
            EntryClass::REVALUATION,
            EntryClass::ORIGINAL,
            EntryClass::REVERSAL,
        ] {
            let mut proposal = proposal(true, FxLawId::PeriodEndItemRevaluation);
            proposal.extensions.clear();
            proposal.class = class;
            if class == EntryClass::REVERSAL {
                proposal.supersession.push(Supersession {
                    target: EntryRef {
                        vid: VId(10),
                        entry_digest: [10; 32],
                    },
                    kind: SupersessionKind::Reverses,
                    reason_code: 1,
                });
            }
            assert!(
                rate_oids(&journal(proposal, true), CommitSeq(3))
                    .unwrap()
                    .is_err()
            );
        }
        let mut settlement = proposal(false, FxLawId::SettlementAllocatedCarrying);
        settlement.extensions.clear();
        settlement.class = EntryClass::ORIGINAL;
        assert!(
            rate_oids(&journal(settlement, true), CommitSeq(3))
                .unwrap()
                .is_err(),
            "allocated settlement cannot omit its retained valuation-release basis"
        );
    }
    #[test]
    fn allocated_settlement_export_requires_canonical_matching_release_provenance() {
        let release = fa_model::FxSettlementValuationBasis {
            items: vec![fa_model::FxSettlementValuationRelease {
                applying_ordinal: 0,
                source_digest: [13; 32],
                historical_relief: Amount::new(UnitId(0), 1),
                total_relief: Amount::new(UnitId(0), 2),
                valuation_relief: Amount::new(UnitId(0), 1),
                routes_entry: VId(8),
                routes_digest: [8; 32],
                valuation_account: VId(2),
                unrealized_account: VId(3),
            }],
        }
        .canonical_bytes()
        .unwrap();
        for class in [
            EntryClass::ORIGINAL,
            EntryClass::ADJUSTING,
            EntryClass::REVERSAL,
        ] {
            let mut declared = proposal(false, FxLawId::SettlementAllocatedCarrying);
            declared.class = class;
            declared.extensions = vec![(
                fa_model::entry::FX_SETTLEMENT_VALUATION_EXTENSION,
                release.clone(),
            )];
            if class == EntryClass::REVERSAL {
                declared.supersession.push(Supersession {
                    target: EntryRef {
                        vid: VId(10),
                        entry_digest: [10; 32],
                    },
                    kind: SupersessionKind::Reverses,
                    reason_code: 1,
                });
            }
            assert_eq!(
                rate_oids(&journal(declared.clone(), true), CommitSeq(3))
                    .unwrap()
                    .unwrap(),
                vec![RATE]
            );
            assert!(
                rate_oids(&journal(declared.clone(), false), CommitSeq(3))
                    .unwrap()
                    .is_err()
            );
            declared.base_totals.as_mut().unwrap().fx_law_oid =
                FxLawId::SettlementCarryingBasis.oid();
            assert!(
                rate_oids(&journal(declared, true), CommitSeq(3))
                    .unwrap()
                    .is_err(),
                "release provenance cannot be relabeled as ordinary historical-cost settlement"
            );
        }
    }
}
