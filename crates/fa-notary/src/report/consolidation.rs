//! Complete-prefix transport for the existing one-book group reports.
//!
//! Native v6/v14 and functional v7/v15 certificates retain their exact report
//! bytes. The later versions bind declaration-granular intercompany elimination;
//! the earlier versions keep their original account-level computation.
//! The closure adds the historical BookSpec (entity codes/names, calendar and
//! functional unit) and the original role/rounding registries. Journaled OWNS
//! and role controls remain inside the authenticated, payload-complete prefix;
//! no current graph projection is substituted for those historical records.
//! The BookSpec is a declared report basis bound by the expected certificate
//! and signed bundle, not a separate claim of checkpoint membership at genesis.

use crate::migration_balance::MigrationSourceInputs;
use fa_journal::genesis::BookSpec;
use fa_journal::refusal::Outcome;
use fa_model::{EntryClass, Oid, Reader};
use fgdb_types::CommitSeq;

use crate::{Bundle, Journal, StoredCheckpoint};

use super::{
    BookClosure, MAX_FUNCTIONAL_BOOK_BYTES, Supplements, assemble_inner, functional, refused,
};

const NATIVE_REGISTRIES: [&str; 6] = [
    "account_types",
    "entry_classes",
    "units",
    "foundations",
    "account_roles",
    "rounding_laws",
];
const FUNCTIONAL_REGISTRIES: [&str; 7] = [
    "account_types",
    "entry_classes",
    "units",
    "foundations",
    "account_roles",
    "fx_laws",
    "rounding_laws",
];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Profile {
    valued: bool,
    instant_frontier: Option<CommitSeq>,
}

/// Read the valuation and time coordinates of the exact trunk
/// consolidation header. Complete certificate replay precedes assembly; the
/// independent verifier checks its full encoding and recomputes its output.
pub(super) fn profile(
    certificate: &[u8],
    journal: &Journal,
    known_at: CommitSeq,
) -> Option<Profile> {
    if certificate.len() > super::MAX_REPORT_BUNDLE_BYTES {
        return None;
    }
    let read = || -> Result<Option<Profile>, fa_model::DecodeError> {
        let mut reader = Reader::new(certificate);
        let declared = certificate.starts_with(b"fa:report-certificate:v14")
            || certificate.starts_with(b"fa:report-certificate:v15")
            || certificate.starts_with(b"fa:report-certificate:v17")
            || certificate.starts_with(b"fa:report-certificate:v18");
        let format = if declared {
            reader.fixed::<25>("consolidation format")?.to_vec()
        } else {
            reader.fixed::<24>("consolidation format")?.to_vec()
        };
        let (functional, output, selector) = match format.as_slice() {
            b"fa:report-certificate:v6" => (false, "fa:consolidation:v1", 4),
            b"fa:report-certificate:v7" => (true, "fa:functional-consolidation:v1", 5),
            b"fa:report-certificate:v14" => (false, "fa:consolidation:v1", 12),
            b"fa:report-certificate:v15" => (true, "fa:functional-consolidation:v1", 13),
            b"fa:report-certificate:v17" => (false, "fa:consolidation:v2", 14),
            b"fa:report-certificate:v18" => (true, "fa:functional-consolidation:v2", 15),
            _ => return Ok(None),
        };
        if reader.str(64, "scope")? != "fa-fold-over-prefix" {
            return Ok(None);
        }
        reader.str(64, "authority")?;
        if reader.str(64, "output")? != output
            || reader.fixed::<16>("book")? != journal.book_id.0
            || reader.fixed::<16>("branch")? != [0; 16]
            || journal.branch_id != fa_model::Id128::TRUNK
            || reader.u64("known-at")? != known_at.0
            || reader.u8("selector")? != selector
            || reader.str(128, "consolidation period")?.is_empty()
        {
            return Ok(None);
        }
        // A range (v17/v18, fa-zynl) lists its periods after its label, then
        // an optional comparative label and periods.
        if selector >= 14 {
            let periods = |reader: &mut Reader<'_>| {
                reader.list(240, "consolidation range periods", |reader| {
                    reader.str(128, "consolidation range period").map(|_| ())
                })
            };
            periods(&mut reader)?;
            reader.opt("consolidation comparative range", |reader| {
                reader.str(128, "consolidation comparative label")?;
                periods(reader).map(|_| ())
            })?;
        }
        // The optional time selection follows the framed native inputs and report output.
        // Walk their lengths without copying them; the facade already replayed the certificate.
        reader.fixed::<32>("registry digest")?;
        reader.fixed::<32>("journal root")?;
        reader.u64("journal leaves")?;
        let required_inputs = 7 + usize::from(functional);
        let count = reader.count(required_inputs + 4, "native input count")?;
        if count < required_inputs {
            return Ok(None);
        }
        for _ in 0..count {
            reader.bytes(1024 * 1024, "native input")?;
        }
        reader.bytes(super::MAX_REPORT_BUNDLE_BYTES, "report output")?;
        reader.fixed::<32>("output digest")?;
        let time = reader.opt("time selection", fa_journal::InstantSelection::read)?;
        reader.fixed::<32>("certificate digest")?;
        reader.finish()?;
        if time.as_ref().is_some_and(|selection| {
            !selection.is_canonical() || selection.resolution.resolved_seq != known_at.0
        }) {
            return Ok(None);
        }
        Ok(Some(Profile {
            valued: functional,
            instant_frontier: time.map(|selection| CommitSeq(selection.resolution.frontier)),
        }))
    };
    read().ok().flatten()
}

/// Package a replayed one-book consolidation with its exact historical inputs.
/// Native v6/v14 (and the v17 range, fa-zynl) carries six registries and no
/// Rate documents. Functional v7/v15 (and the v18 range) adds
/// the FX registry and every authenticated Rate document its retained values
/// consume. Both use major 3's BookSpec/rate closure; no new certificate format,
/// rewritten output or inferred group membership is introduced.
#[allow(clippy::too_many_arguments)]
pub fn assemble(
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    certificate: &[u8],
    known_at: CommitSeq,
    bodies: &dyn MigrationSourceInputs,
    registries: &[(String, Vec<u8>)],
    book_spec: &[u8],
    rates: &[(Oid, Vec<u8>)],
) -> Outcome<Bundle> {
    let Some(profile) = profile(certificate, journal, known_at) else {
        return Ok(Err(refused(
            "portable consolidation requires this book's trunk v6/v14/v17 native or v7/v15/v18 functional certificate",
        )));
    };
    if let Some(frontier) = profile.instant_frontier {
        if frontier > journal.through_seq {
            return Ok(Err(refused(
                "the checkpoint predates the consolidated report's retained observation frontier",
            )));
        }
        if journal.leaves.iter().any(|leaf| {
            leaf.envelope.is_entry()
                && leaf.envelope.commit_seq <= frontier
                && matches!(
                    leaf.envelope.class,
                    EntryClass::MIGRATION | EntryClass::MIGRATION_CONTROL
                )
        }) {
            return Ok(Err(refused(
                "instant consolidation cannot authenticate migration-genesis admission",
            )));
        }
    }
    let expected = if profile.valued {
        FUNCTIONAL_REGISTRIES.as_slice()
    } else {
        NATIVE_REGISTRIES.as_slice()
    };
    if registries
        .iter()
        .map(|(name, _)| name.as_str())
        .ne(expected.iter().copied())
        || registries
            .iter()
            .any(|(_, bytes)| bytes.len() > 1024 * 1024)
    {
        return Ok(Err(refused(
            "portable consolidation requires its exact account-role and rounding registry closure: six bounded documents for native v6/v14/v17, seven including FX laws for functional v7/v15/v18",
        )));
    }
    if book_spec.len() > MAX_FUNCTIONAL_BOOK_BYTES || !book_spec.starts_with(&2u16.to_le_bytes()) {
        return Ok(Err(refused(
            "portable consolidation requires its bounded historical canonical version-2 BookSpec",
        )));
    }
    let spec = BookSpec::decode(book_spec)?;
    if spec.book_id != journal.book_id
        || spec.canonical_bytes()? != book_spec
        || spec.entities.len() < 2
    {
        return Ok(Err(refused(
            "portable consolidation requires this book's exact declared group of at least two legal entities",
        )));
    }
    if profile.instant_frontier.is_some() && spec.opening_date.is_some() {
        return Ok(Err(refused(
            "instant consolidation cannot authenticate the book's opening-date admission policy",
        )));
    }
    if profile.valued {
        if let Err(refusal) = functional::validate(journal, known_at, book_spec, rates)? {
            return Ok(Err(refusal));
        }
    } else if !rates.is_empty() {
        return Ok(Err(refused(
            "native consolidation carries native amounts and cannot attach a functional Rate closure",
        )));
    }
    assemble_inner(
        journal,
        checkpoint,
        certificate,
        known_at,
        bodies,
        Supplements {
            registries,
            earlier_units: &[],
        },
        Some(BookClosure { book_spec, rates }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_model::{Id128, Writer};

    // These fixtures exercise transport routing only. Complete certificate
    // decoding and financial recomputation belong to the independent verifier.
    fn header(version: u8, output: &str, selector: u8, branch: Id128, period: &str) -> Vec<u8> {
        report(version, output, selector, branch, period, None)
    }

    fn report(
        version: u8,
        output: &str,
        selector: u8,
        branch: Id128,
        period: &str,
        frontier: Option<u64>,
    ) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .fixed(format!("fa:report-certificate:v{version}").as_bytes())
            .str("fa-fold-over-prefix")
            .str("embedded-owner")
            .str(output)
            .fixed(&[3; 16])
            .fixed(&branch.0)
            .u64(9)
            .u8(selector)
            .str(period);
        writer.fixed(&[0; 64]).u64(0);
        let count = if matches!(version, 7 | 15) { 8 } else { 7 };
        writer.u32(count);
        for _ in 0..count {
            writer.bytes(&[]);
        }
        writer.bytes(&[]).fixed(&[0; 32]);
        writer
            .opt(frontier.as_ref(), |w, frontier| {
                // A request between ticks 8 and 10 resolves to sequence 9.
                w.u64(150)
                    .u64(*frontier)
                    .u64(9)
                    .u64(8)
                    .u64(100)
                    .u8(0)
                    .bool(true)
                    .u8(1)
                    .u64(10)
                    .u64(200)
                    .u8(0)
                    .bool(true)
                    .u128(8)
                    .u8(1)
                    .u128(10);
            })
            .fixed(&[0; 32]);
        writer.finish().unwrap()
    }

    #[test]
    fn consolidation_routing_pins_each_legacy_and_declared_version_to_its_own_selector() {
        let journal = Journal::from_records(Id128([3; 16]), CommitSeq(9), Vec::new()).unwrap();
        for (version, selector, functional, output) in [
            (6, 4, false, "fa:consolidation:v1"),
            (7, 5, true, "fa:functional-consolidation:v1"),
            (14, 12, false, "fa:consolidation:v1"),
            (15, 13, true, "fa:functional-consolidation:v1"),
        ] {
            let valid = header(version, output, selector, Id128::TRUNK, "FY2026-P01");
            assert_eq!(
                profile(&valid, &journal, CommitSeq(9)),
                Some(Profile {
                    valued: functional,
                    instant_frontier: None
                })
            );
            for other_selector in [4, 5, 12, 13] {
                if other_selector != selector {
                    assert_eq!(
                        profile(
                            &header(version, output, other_selector, Id128::TRUNK, "FY2026-P01"),
                            &journal,
                            CommitSeq(9),
                        ),
                        None,
                        "version {version} must not borrow selector {other_selector}"
                    );
                }
            }
            for wrong_output in [
                if functional {
                    "fa:consolidation:v1"
                } else {
                    "fa:functional-consolidation:v1"
                },
                "fa:consolidation:v2",
            ] {
                assert_eq!(
                    profile(
                        &header(version, wrong_output, selector, Id128::TRUNK, "FY2026-P01"),
                        &journal,
                        CommitSeq(9),
                    ),
                    None
                );
            }
        }
    }

    #[test]
    fn declared_consolidation_routing_requires_the_exact_book_branch_prefix_and_period() {
        let journal = Journal::from_records(Id128([3; 16]), CommitSeq(9), Vec::new()).unwrap();
        let other_book = Journal::from_records(Id128([4; 16]), CommitSeq(9), Vec::new()).unwrap();
        let mut other_branch = journal.clone();
        other_branch.branch_id = Id128([5; 16]);
        for (version, selector, output) in [
            (14, 12, "fa:consolidation:v1"),
            (15, 13, "fa:functional-consolidation:v1"),
        ] {
            let valid = header(version, output, selector, Id128::TRUNK, "FY2026-P01");
            assert_eq!(profile(&valid, &journal, CommitSeq(8)), None);
            assert_eq!(profile(&valid, &other_book, CommitSeq(9)), None);
            assert_eq!(profile(&valid, &other_branch, CommitSeq(9)), None);
            for malformed in [
                header(version, output, selector, Id128([5; 16]), "FY2026-P01"),
                header(version, output, selector, Id128::TRUNK, ""),
                header(16, output, selector, Id128::TRUNK, "FY2026-P01"),
                valid[..valid.len() - 1].to_vec(),
            ] {
                assert_eq!(profile(&malformed, &journal, CommitSeq(9)), None);
            }
        }
    }

    #[test]
    fn direct_assembly_enforces_the_observation_frontier_and_opening_policy() {
        use crate::checkpoint::{CheckpointBody, checkpoint_oid, checkpoint_vid};
        use crate::{AccumulatorState, ScopeIndex, SigningKey, TransparencyCheckpoint};
        use fa_journal::genesis::LegalEntitySpec;
        use fa_money::UnitId;
        use fa_time::{DateDay, FiscalCalendar};

        // The checkpoint covers both ticks (at sequences 8 and 10), plus
        // sequence 9's financial result. It does not cover frontier 11.
        let journal = Journal::from_records(Id128([3; 16]), CommitSeq(10), vec![]).unwrap();
        let state_oid = AccumulatorState::of_journal(&journal, None).oid().unwrap();
        let checkpoint = TransparencyCheckpoint::sign(
            CheckpointBody {
                statement: journal.statement(),
                state_oid,
                scope_index_root: ScopeIndex::of(&journal).root(),
                substrate_chain_commitment: [1; 32],
                witness_policy_oid: None,
                time_evidence_oid: None,
                totals_index_root: None,
            },
            &[&SigningKey::from_seed(&[1; 32])],
        )
        .unwrap();
        let bytes = checkpoint.canonical_bytes().unwrap();
        let stored = StoredCheckpoint {
            oid: checkpoint_oid(&bytes),
            vid: checkpoint_vid(&state_oid),
            checkpoint,
            bytes,
        };
        let spec = BookSpec {
            book_id: journal.book_id,
            name: "group".into(),
            base_unit: UnitId(1),
            calendar: FiscalCalendar::monthly("fy", 1, 0).unwrap(),
            time_zone_policy: None,
            opening_date: None,
            entities: ["P", "S"]
                .map(|code| LegalEntitySpec {
                    code: code.into(),
                    name: code.into(),
                    functional_unit: UnitId(1),
                })
                .to_vec(),
        };
        for (version, selector, output, names) in [
            (6, 4, "fa:consolidation:v1", NATIVE_REGISTRIES.as_slice()),
            (
                7,
                5,
                "fa:functional-consolidation:v1",
                FUNCTIONAL_REGISTRIES.as_slice(),
            ),
            (14, 12, "fa:consolidation:v1", NATIVE_REGISTRIES.as_slice()),
            (
                15,
                13,
                "fa:functional-consolidation:v1",
                FUNCTIONAL_REGISTRIES.as_slice(),
            ),
        ] {
            let registries = names
                .iter()
                .map(|name| (name.to_string(), vec![]))
                .collect::<Vec<_>>();
            let produce = |frontier, opening_date| {
                let certificate = report(
                    version,
                    output,
                    selector,
                    Id128::TRUNK,
                    "FY2026-P01",
                    frontier,
                );
                let spec = BookSpec {
                    opening_date,
                    ..spec.clone()
                }
                .canonical_bytes()
                .unwrap();
                super::assemble(
                    &journal,
                    &stored,
                    &certificate,
                    CommitSeq(9),
                    &crate::migration_balance::MigrationInputs::default(),
                    &registries,
                    &spec,
                    &[],
                )
                .unwrap()
            };
            let opening = Some(DateDay::from_ymd(2026, 1, 1).unwrap());
            let stale = produce(Some(11), None).unwrap_err();
            assert_eq!(stale.code, crate::code::SCOPE_UNSUPPORTED);
            assert!(stale.message.contains("frontier"));
            let unsupported = produce(Some(10), opening).unwrap_err();
            assert_eq!(unsupported.code, crate::code::SCOPE_UNSUPPORTED);
            assert!(unsupported.message.contains("opening-date"));
            assert!(produce(Some(10), None).is_ok());
            assert!(produce(None, opening).is_ok());
        }
    }
}
