//! Reader-closure verification campaign and discrimination tests (bead `fa-r8zg.21`).
//!
//! Law: for every entry shape the kernel admits, each registered reader either
//! returns a valid result or returns a registered `FA-REF-*` refusal matching
//! its compile-time `ReaderSupport` declaration — never `Corrupt`,
//! `ProjectionDrift`, an internal error, or a panic.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use fa::bank::{BankFormat, BankImportRequest, BankMatchRequest, BankStatusRequest};
use fa::{
    AgingBuckets, Book, BookError, BookKeys, Capability, Entropy, EquityRollForwardRequest,
    FxLawId, FxRateDocument, FxRatePurpose, FxRateTerms, MAX_STATEMENT_TRACE_PUBLICATIONS,
    ProcedureRequest, RollForwardRequest, StatementDefinition, StatementDiffRequest,
    StatementSelection, StatementTraceRequest, SummaryRequest, SummaryScope, TrialBalanceSelection,
    YearEndCloseRequest,
};
use fa_journal::account_role::AccountRoleSpec;
use fa_journal::chart::ClosingRoutesRequest;
use fa_journal::{
    AccountSpec, BookSpec, Document, ExternalEvidenceMode, ExternalEvidencePolicyActivationRequest,
    ExternalEvidencePolicyRecord, LegalEntitySpec, PostRequest, RunBody, RunControlRequest,
    RunMode, ScenarioFork, TrialBalanceLine, UnitPolicy, WitnessAnchor, WitnessPolicyRecord,
};
use fa_model::entry::INTERCOMPANY_PAIRS_EXTENSION;
use fa_model::intercompany::{IntercompanyPair, IntercompanyPairs};
use fa_model::reader_closure::{
    CAPABILITY_EVENT_ISSUE, CAPABILITY_EVENT_REVOKE, EntryShape, ReaderSupport, RegisteredReader,
    SCHEMA_CHANGE_BANK_SELF_CONFIRMATION, SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
    SCHEMA_CHANGE_PRINCIPAL_KEY, SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
    SCHEMA_CHANGE_WITNESS_POLICY, classify_proposal,
};
use fa_model::{
    AccountType, BaseTotals, ControlPayload, EntryClass, EntryOrigin, EntryPayload, EntryRef,
    Erasable, EvidenceRef, Id128, IntakeSource, LEGAL_ENTITY_DIMENSION, LegPayload, Oid,
    PARTY_DIMENSION, PartyKind, PartySpec, Pending, PeriodRef, SealKey, Settlement, Supersession,
    SupersessionKind, Tag, TagValue, account_vid, entity_value_vid, party_value_vid,
};
use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitRegistry};
use fa_policy::{Op, Profile, possession_digest};
use fa_registry::readers::ReadersRegistry;
use fa_registry::refusal_catalog::RefusalCatalog;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

const PRINCIPAL: VId = VId(7);
const APPROVER_A: VId = VId(8);
const APPROVER_B: VId = VId(9);
const DELEGATE: VId = VId(10);

fn day(y: i32, m: u8, d: u8) -> DateDay {
    DateDay::from_ymd(y, m, d).expect("valid date")
}

fn human_cap(holder: VId) -> Capability {
    Capability::new(
        holder,
        Profile::Human,
        &[
            Op::Read,
            Op::Post,
            Op::PostSoftclosed,
            Op::Approve,
            Op::Close,
            Op::Reconcile,
            Op::SchemaChange,
            Op::RuleChange,
            Op::IssueCapability,
            Op::Hold,
            Op::Witness,
            Op::Verify,
            Op::Produce,
            Op::Maintain,
            Op::Migrate,
        ],
        holder,
    )
    .expect("capability")
}

fn cap_all() -> Capability {
    human_cap(PRINCIPAL)
}

/// The read-only capability `PRINCIPAL` issues to `DELEGATE`. An issued one
/// must carry its holder's possession digest.
fn delegate_cap() -> Capability {
    Capability::new(DELEGATE, Profile::Human, &[Op::Read], PRINCIPAL)
        .expect("delegate read capability")
        .holder_bound(possession_digest(&[0x5c; 32]))
}

/// Acceptance test 1 (`fa-r8zg.21`): every registered reader in
/// `registries/readers.toml` matches `RegisteredReader::ALL` 1-to-1, declares
/// explicit support or a live cataloged `FA-REF-*` refusal for every
/// `EntryShape`, and `classify_proposal` is total across concrete proposals
/// representing every `EntryShape` variant.
#[test]
fn every_reader_declares_support_for_every_shape() {
    let readers_reg = ReadersRegistry::embedded().expect("readers.toml");
    let catalog = RefusalCatalog::embedded().expect("refusal_catalog.toml");
    let valid_refusals: BTreeSet<&str> = catalog.rows.iter().map(|r| r.code.as_str()).collect();

    let toml_ids: BTreeSet<&str> = readers_reg.readers.iter().map(|r| r.id.as_str()).collect();
    let model_ids: BTreeSet<&str> = RegisteredReader::ALL.iter().map(|r| r.id()).collect();
    assert_eq!(
        toml_ids, model_ids,
        "readers.toml and RegisteredReader::ALL must match 1-to-1"
    );

    let mut supported_pairs = 0usize;
    let mut refused_pairs = 0usize;
    for &reader in RegisteredReader::ALL {
        for &shape in EntryShape::ALL {
            match reader.support(shape) {
                ReaderSupport::Supported => supported_pairs += 1,
                ReaderSupport::Refuses(code) => {
                    assert!(
                        valid_refusals.contains(code),
                        "reader `{}` refuses `{}` with unregistered refusal `{code}`",
                        reader.id(),
                        shape.as_str()
                    );
                    refused_pairs += 1;
                }
            }
        }
    }
    assert_eq!(
        supported_pairs + refused_pairs,
        RegisteredReader::ALL.len() * EntryShape::ALL.len()
    );
    assert!(supported_pairs > 0 && refused_pairs > 0);

    // Confirm classify_proposal is total and hits every EntryShape variant.
    let book_id = Id128([0x41; 16]);
    let usd = UnitId(0);
    let eur = UnitId(1);
    let xau = UnitId(20);
    let eur_v1 = UnitId(21);
    let seal_key = SealKey([0x42; 32]);
    let desc = Erasable::seal(&"probe".to_string(), None, &seal_key, [1; 32], [2; 24]);
    let make_leg = |side: Side, acct: VId, unit: UnitId, mantissa: i128| {
        LegPayload::simple(side, acct, Amount::new(unit, mantissa))
    };
    let base_prop = |class: EntryClass, legs: Vec<LegPayload>, control: Option<ControlPayload>| {
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        EntryPayload {
            schema_minor: 1,
            book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: day(2026, 3, 15),
            document_date: None,
            description: desc.clone(),
            effective_period: None,
            legs,
            control,
            unit_totals,
            base_totals: None,
            idempotency_key: b"k".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x11; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
    };
    let a1 = VId(10);
    let a2 = VId(11);
    let e1 = VId(20);
    let e2 = VId(21);

    let mut seen = BTreeSet::new();
    let cases: Vec<(EntryShape, EntryPayload)> = vec![
        (
            EntryShape::OriginalBaseUnit,
            base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (EntryShape::OriginalForeignValued, {
            let mut l1 = make_leg(Side::Debit, a1, eur, 100);
            l1.base_amount = Some(Amount::new(usd, 110));
            let mut l2 = make_leg(Side::Credit, a2, eur, 100);
            l2.base_amount = Some(Amount::new(usd, 110));
            let mut p = base_prop(EntryClass::ORIGINAL, vec![l1, l2], None);
            p.base_totals = Some(BaseTotals {
                unit_id: usd.0,
                debits: 110,
                credits: 110,
                fx_law_oid: FxLawId::SpotClose.oid(),
                rate_doc_oids: vec![Oid([0x22; 32])],
                residual: None,
            });
            p
        }),
        (
            EntryShape::OriginalForeignUnvalued,
            base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, eur, 100),
                    make_leg(Side::Credit, a2, eur, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::OriginalQuantityOrCommodity,
            base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, xau, 100),
                    make_leg(Side::Credit, a2, xau, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::OriginalVersionedUnit,
            base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, eur_v1, 100),
                    make_leg(Side::Credit, a2, eur_v1, 100),
                ],
                None,
            ),
        ),
        (EntryShape::OriginalIntercompanyBasePair, {
            let mut p = base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            );
            let pairs = IntercompanyPairs {
                pairs: vec![IntercompanyPair {
                    pair_key: "ic-base".into(),
                    left_leg: 0,
                    right_leg: 1,
                    difference_leg: None,
                }],
            };
            p.extensions
                .push((INTERCOMPANY_PAIRS_EXTENSION, pairs.encode().unwrap()));
            p
        }),
        (EntryShape::OriginalIntercompanyFxPair, {
            let mut p = base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, eur, 100),
                    make_leg(Side::Credit, a2, eur, 100),
                ],
                None,
            );
            let pairs = IntercompanyPairs {
                pairs: vec![IntercompanyPair {
                    pair_key: "ic-fx".into(),
                    left_leg: 0,
                    right_leg: 1,
                    difference_leg: None,
                }],
            };
            p.extensions
                .push((INTERCOMPANY_PAIRS_EXTENSION, pairs.encode().unwrap()));
            p
        }),
        (EntryShape::OriginalIntercompanyFxPairWithDifferenceLeg, {
            let mut p = base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, eur, 100),
                    make_leg(Side::Credit, a2, eur, 100),
                    make_leg(Side::Debit, a1, usd, 5),
                    make_leg(Side::Credit, a2, usd, 5),
                ],
                None,
            );
            let pairs = IntercompanyPairs {
                pairs: vec![IntercompanyPair {
                    pair_key: "ic-fx-diff".into(),
                    left_leg: 0,
                    right_leg: 1,
                    difference_leg: Some(2),
                }],
            };
            p.extensions
                .push((INTERCOMPANY_PAIRS_EXTENSION, pairs.encode().unwrap()));
            p
        }),
        (EntryShape::OriginalMultiEntity, {
            let mut l1 = make_leg(Side::Debit, a1, usd, 100);
            l1.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, e1)];
            let mut l2 = make_leg(Side::Credit, a2, usd, 100);
            l2.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, e2)];
            base_prop(EntryClass::ORIGINAL, vec![l1, l2], None)
        }),
        (EntryShape::OriginalWithSettlement, {
            let mut l1 = make_leg(Side::Debit, a1, usd, 100);
            l1.settles.push(Settlement {
                target: EntryRef {
                    vid: VId(99),
                    entry_digest: [0x11; 32],
                },
                ordinal: 0,
                amount: Amount::new(usd, 100),
            });
            base_prop(
                EntryClass::ORIGINAL,
                vec![l1, make_leg(Side::Credit, a2, usd, 100)],
                None,
            )
        }),
        (EntryShape::OriginalWithLotMovement, {
            let mut p = base_prop(
                EntryClass::ORIGINAL,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            );
            p.extensions
                .push((fa_model::entry::LOT_DISPOSAL_EXTENSION, vec![1]));
            p
        }),
        (
            EntryShape::AdjustingOrReclass,
            base_prop(
                EntryClass::RECLASSIFICATION,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::ReversalOrSupersession,
            base_prop(
                EntryClass::REVERSAL,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::PendingHoldOrResolution,
            base_prop(
                EntryClass::PENDING,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::ClosingEntry,
            base_prop(
                EntryClass::CLOSING,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::MigrationNativeOrValued,
            base_prop(
                EntryClass::MIGRATION,
                vec![
                    make_leg(Side::Debit, a1, usd, 100),
                    make_leg(Side::Credit, a2, usd, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::MigrationForeignUnvalued,
            base_prop(
                EntryClass::MIGRATION,
                vec![
                    make_leg(Side::Debit, a1, eur, 100),
                    make_leg(Side::Credit, a2, eur, 100),
                ],
                None,
            ),
        ),
        (
            EntryShape::ControlPeriodOrBook,
            base_prop(
                EntryClass::PERIOD_CONTROL,
                Vec::new(),
                Some(ControlPayload::PeriodTransition {
                    period_ref: PeriodRef {
                        calendar: "cal".into(),
                        code: "FY2026-P03".into(),
                    },
                    from: 0,
                    to: 1,
                    reason_code: 0,
                    case_ref: None,
                }),
            ),
        ),
        (
            EntryShape::ControlScheduleOrRule,
            base_prop(
                EntryClass::SCHEDULE_CONTROL,
                Vec::new(),
                Some(ControlPayload::LifecycleTransition {
                    object_ref: VId(55),
                    from: 0,
                    to: 1,
                    proof_refs: Vec::new(),
                    reason_code: 0,
                }),
            ),
        ),
        (
            EntryShape::ControlUnitEvolution,
            base_prop(
                EntryClass::SCHEMA_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: fa_model::SCHEMA_CHANGE_UNIT_REGISTER,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlCapabilityIssue,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::CapabilityEvent {
                    commitment: [0x61; 32],
                    kind: CAPABILITY_EVENT_ISSUE,
                    caveats_digest: [0x62; 32],
                }),
            ),
        ),
        (
            EntryShape::ControlCapabilityRevoke,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::CapabilityEvent {
                    commitment: [0x61; 32],
                    kind: CAPABILITY_EVENT_REVOKE,
                    caveats_digest: [0x62; 32],
                }),
            ),
        ),
        (
            EntryShape::ControlPrincipalKeyRegistration,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlPrincipalKeyRetirement,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlExternalEvidencePolicy,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_EXTERNAL_EVIDENCE_POLICY,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlWitnessPolicy,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_WITNESS_POLICY,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlBankSelfConfirmation,
            base_prop(
                EntryClass::SCHEMA_CONTROL,
                Vec::new(),
                Some(ControlPayload::SchemaChange {
                    kind: SCHEMA_CHANGE_BANK_SELF_CONFIRMATION,
                    canonical_bytes: vec![1],
                }),
            ),
        ),
        (
            EntryShape::ControlPolicyOrAuthorityOther,
            base_prop(
                EntryClass::POLICY_CONTROL,
                Vec::new(),
                Some(ControlPayload::PolicyActivation {
                    policy_oid: Oid([0x77; 32]),
                    effective_from: day(2026, 1, 1),
                    effective_to: day(2026, 12, 31),
                }),
            ),
        ),
        (
            EntryShape::ControlSupplementalEvidence,
            base_prop(
                EntryClass::IMPORT_CONTROL,
                Vec::new(),
                Some(ControlPayload::ImportRun {
                    source: IntakeSource::Upload {
                        principal: PRINCIPAL,
                    },
                    document_count: 1,
                    byte_count: 10,
                    oids_root: [0x11; 32],
                    receipt_hash: [0x22; 32],
                }),
            ),
        ),
    ];

    for (expected, proposal) in cases {
        let got = classify_proposal(&proposal, usd, &[eur_v1], &[xau]);
        assert_eq!(got, expected, "misclassified proposal for {expected:?}");
        seen.insert(got);
    }
    assert_eq!(seen.len(), EntryShape::ALL.len());
}

#[derive(Clone, Debug)]
enum Action {
    BaseSale {
        key: String,
        period_day: DateDay,
        amount: i128,
        entity_idx: usize,
        with_tag: bool,
    },
    ForeignValuedSale {
        key: String,
        period_day: DateDay,
        eur_amount: i128,
        entity_idx: usize,
    },
    /// A new entry in foreign money carries its value (FA-REF-222); an opening
    /// balance taken over from another system may come without.
    ForeignUnvaluedOpening {
        key: String,
        eur_amount: i128,
        entity_idx: usize,
    },
    IntercompanyBasePair {
        key: String,
        period_day: DateDay,
        amount: i128,
    },
    IntercompanyFxPair {
        key: String,
        period_day: DateDay,
        eur_amount: i128,
        with_diff: bool,
    },
    PendingHold {
        key: String,
        period_day: DateDay,
        amount: i128,
    },
    ReclassBase {
        key: String,
        period_day: DateDay,
        amount: i128,
    },
    BaseUnitVersionCutover,
    RegisterPrincipalKey {
        key: String,
        period_day: DateDay,
    },
    RetirePrincipalKey {
        key: String,
        period_day: DateDay,
    },
    IssueCapability {
        key: String,
        period_day: DateDay,
    },
    RevokeCapability {
        key: String,
        period_day: DateDay,
    },
    ActivateExternalEvidencePolicy {
        key: String,
        period_day: DateDay,
    },
    ActivateWitnessPolicy {
        key: String,
        period_day: DateDay,
    },
    PartyTaggedExpense {
        key: String,
        period_day: DateDay,
        amount: i128,
    },
    QuantityLotSale {
        key: String,
        period_day: DateDay,
        shares: i128,
    },
}

impl Action {
    fn to_cli_line(&self) -> String {
        match self {
            Self::BaseSale {
                key,
                period_day,
                amount,
                entity_idx,
                ..
            } => format!(
                "fa post --date {period_day} --key {key} --debit 1000:{amount}:USD:E{entity_idx} --credit 4000:{amount}:USD:E{entity_idx}"
            ),
            Self::ForeignValuedSale {
                key,
                period_day,
                eur_amount,
                entity_idx,
            } => format!(
                "fa post --date {period_day} --key {key} --fx-law SpotClose --debit 1010:{eur_amount}:EUR:E{entity_idx} --credit 4010:{eur_amount}:EUR:E{entity_idx}"
            ),
            Self::ForeignUnvaluedOpening {
                key,
                eur_amount,
                entity_idx,
            } => format!(
                "fa migrate stage {key} --debit 1010:{eur_amount}:EUR:E{entity_idx} --credit 3010:{eur_amount}:EUR:E{entity_idx}"
            ),
            Self::IntercompanyBasePair {
                key,
                period_day,
                amount,
            } => {
                format!("fa post --date {period_day} --key {key} --ic-pair 1300/2300:{amount}:USD")
            }
            Self::IntercompanyFxPair {
                key,
                period_day,
                eur_amount,
                with_diff,
            } => format!(
                "fa post --date {period_day} --key {key} --ic-fx-pair 1310/2310:{eur_amount}:EUR:with_diff={with_diff}"
            ),
            Self::PendingHold {
                key,
                period_day,
                amount,
            } => format!(
                "fa hold place --date {period_day} --key {key} --account 1000 --amount {amount}:USD"
            ),
            Self::ReclassBase {
                key,
                period_day,
                amount,
            } => format!(
                "fa reclass --date {period_day} --key {key} --from 4000 --to 4020 --amount {amount}:USD"
            ),
            Self::BaseUnitVersionCutover => {
                "fa unit version USD --scale 4 --effective-from 2026-04-01 --law ExactPowerOfTen"
                    .into()
            }
            Self::RegisterPrincipalKey { key, period_day } => {
                format!("fa principal key register --date {period_day} --key {key} --as approver-a")
            }
            Self::RetirePrincipalKey { key, period_day } => {
                format!("fa principal key retire --date {period_day} --key {key} --as approver-a")
            }
            Self::IssueCapability { key, period_day } => {
                format!(
                    "fa capability issue --date {period_day} --key {key} --holder delegate --grant read"
                )
            }
            Self::RevokeCapability { key, period_day } => {
                format!("fa capability revoke --date {period_day} --key {key}")
            }
            Self::ActivateExternalEvidencePolicy { key, period_day } => {
                format!(
                    "fa evidence-policy activate --date {period_day} --key {key} --mode by-reference-only"
                )
            }
            Self::ActivateWitnessPolicy { key, period_day } => {
                format!("fa witness-policy activate --date {period_day} --key {key} --quorum 1")
            }
            Self::PartyTaggedExpense {
                key,
                period_day,
                amount,
            } => format!(
                "fa post --date {period_day} --key {key} --debit 6000:{amount}:USD:party=VEND-1 --credit 1000:{amount}:USD"
            ),
            Self::QuantityLotSale {
                key,
                period_day,
                shares,
            } => format!(
                "fa post --date {period_day} --key {key} --debit 1350:{shares}:SHARE --credit 3050:{shares}:SHARE"
            ),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct PlantedFaults {
    fail_fx_ic_pair_in_consolidation: bool,
    fail_base_unit_cutover_in_functional_fold: bool,
    fail_party_nominal_in_year_end_close: bool,
    fail_unvalued_foreign_in_functional_reports: bool,
    fail_quantity_lot_in_functional_reports: bool,
    fail_authority_control_in_offline_trace: bool,
    fail_authority_control_in_offline_procedure: bool,
}

#[derive(Clone, Debug)]
struct ClosureFailure {
    reader: RegisteredReader,
    outcome_class: &'static str,
    detail: String,
}

struct ClosureBook {
    book: Book,
    cap: Capability,
    ev: EvidenceRef,
    usd: UnitId,
    eur: UnitId,
    share: UnitId,
    rate_mar_110: Oid,
    rate_mar_115: Oid,
    rate_apr_110: Oid,
    cash: VId,
    bank_manifest_oid: Oid,
    initial_head: CommitSeq,
    last_base_sale: Option<EntryRef>,
    key_a: fa_notary::SigningKey,
    key_b: fa_notary::SigningKey,
    witness_key: fa_notary::SigningKey,
    key_a_registered: bool,
    key_b_registered: bool,
    last_issued_commitment: Option<[u8; 32]>,
    /// Actions the kernel refused, with its reason: their shapes were not tested.
    refused: Vec<String>,
}

impl ClosureBook {
    fn new(seed: u8) -> Self {
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").expect("USD");
        let eur = units.lookup("EUR").expect("EUR");
        let share = units.lookup("SHARE").expect("SHARE");
        let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("calendar");
        let book_id = Id128([seed; 16]);
        let spec = BookSpec {
            book_id,
            name: format!("ReaderClosure-{seed}"),
            base_unit: usd,
            calendar,
            time_zone_policy: Some(fa_journal::TimeZonePolicy::Utc),
            entities: ["PARENT", "SUB"]
                .into_iter()
                .map(|code| LegalEntitySpec {
                    code: code.into(),
                    name: code.into(),
                    functional_unit: usd,
                })
                .collect(),
            opening_date: Some(day(2026, 1, 1)),
        };
        let mut book = Book::create_memory(
            BookKeys::for_development(seed),
            spec,
            Entropy::deterministic(u64::from(seed) + 1),
        )
        .expect("create memory book");
        let cap = cap_all();
        let accounts: Vec<AccountSpec> = [
            ("1000", "Cash", AccountType::ASSET, UnitPolicy::Single(usd)),
            (
                "1010",
                "FX Cash",
                AccountType::ASSET,
                UnitPolicy::Single(eur),
            ),
            (
                "1300",
                "IC Receivable",
                AccountType::ASSET,
                UnitPolicy::Single(usd),
            ),
            (
                "2300",
                "IC Payable",
                AccountType::LIABILITY,
                UnitPolicy::Single(usd),
            ),
            (
                "1310",
                "IC FX Receivable",
                AccountType::ASSET,
                UnitPolicy::Single(eur),
            ),
            (
                "2310",
                "IC FX Payable",
                AccountType::LIABILITY,
                UnitPolicy::Single(eur),
            ),
            (
                "3000",
                "Equity",
                AccountType::EQUITY,
                UnitPolicy::Single(usd),
            ),
            (
                "3010",
                "FX Equity",
                AccountType::EQUITY,
                UnitPolicy::Single(eur),
            ),
            (
                "4000",
                "Revenue",
                AccountType::REVENUE,
                UnitPolicy::Single(usd),
            ),
            (
                "4020",
                "Other Revenue",
                AccountType::REVENUE,
                UnitPolicy::Single(usd),
            ),
            (
                "4010",
                "FX Revenue",
                AccountType::REVENUE,
                UnitPolicy::Single(eur),
            ),
            (
                "5900",
                "FX Diff",
                AccountType::EXPENSE,
                UnitPolicy::Single(usd),
            ),
            (
                "6000",
                "Vendor Expense",
                AccountType::EXPENSE,
                UnitPolicy::Single(usd),
            ),
            (
                "1350",
                "Share Lots Held",
                AccountType::ASSET,
                UnitPolicy::Single(share),
            ),
            (
                "3050",
                "Share Lot Capital",
                AccountType::EQUITY,
                UnitPolicy::Single(share),
            ),
        ]
        .into_iter()
        .map(|(code, name, kind, unit_policy)| AccountSpec {
            code: code.into(),
            name: name.into(),
            account_type: kind.0,
            normal_balance: u8::from(matches!(
                kind,
                AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
            )),
            is_leaf: true,
            unit_policy,
            parent_code: None,
            limit: None,
        })
        .collect();
        book.install_chart(&accounts, PRINCIPAL, day(2026, 1, 1), b"rc-chart", &cap)
            .expect("install chart")
            .expect("admitted");
        book.record_account_role(
            &AccountRoleSpec {
                account: account_vid(book_id, "5900"),
                role: "intercompany_difference".into(),
                assigned: true,
            },
            PRINCIPAL,
            b"role-ic-diff",
            &cap,
        )
        .expect("record ic diff role")
        .expect("admitted");
        book.create_periods(2026, PRINCIPAL, &cap)
            .expect("create periods")
            .expect("admitted");
        for (p, k) in [
            ("FY2026-P03", b"open-p03".as_slice()),
            ("FY2026-P04", b"open-p04".as_slice()),
            ("FY2026-CLOSE", b"open-close".as_slice()),
        ] {
            book.transition_period(p, PeriodTransition::Open, PRINCIPAL, 1, k, &cap)
                .expect("open")
                .expect("admitted");
        }
        let equity_usd = account_vid(book_id, "3000");
        let equity_eur = account_vid(book_id, "3010");
        let routes = BTreeMap::from([
            (account_vid(book_id, "4000"), equity_usd),
            (account_vid(book_id, "4020"), equity_usd),
            (account_vid(book_id, "5900"), equity_usd),
            (account_vid(book_id, "6000"), equity_usd),
            (account_vid(book_id, "4010"), equity_eur),
        ]);
        book.set_closing_routes(
            ClosingRoutesRequest {
                principal: PRINCIPAL,
                effective_from: day(2026, 1, 1),
                routes,
                idempotency_key: b"rc-close-routes".to_vec(),
                description: Erasable::seal(
                    &"Reader closure closing routes".to_string(),
                    None,
                    &book.context().seal_key,
                    [0x19; 32],
                    [0x29; 24],
                ),
            },
            &cap,
        )
        .expect("set closing routes")
        .expect("admitted");
        let party_spec = PartySpec {
            code: "VEND-1".into(),
            kind: PartyKind::Vendor,
            name: Erasable::seal(
                &"Vendor One".to_string(),
                None,
                &book.context().seal_key,
                [0x1a; 32],
                [0x2a; 24],
            ),
            identifiers: Vec::new(),
            external_ids: Vec::new(),
        };
        book.create_party(
            &party_spec,
            PRINCIPAL,
            day(2026, 1, 1),
            b"rc-party-vend1",
            &cap,
        )
        .expect("create party")
        .expect("admitted");
        let bank_csv = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,BANK-RC-01,USD,2026-03-31,0.00,100.00,2026-03-10,2026-03-10,CRDT,100.00,Customer,WIRE-RC-1\n";
        let bank_import = book
            .import_bank_statement(
                &cap,
                BankImportRequest {
                    account: account_vid(book_id, "1000"),
                    format: BankFormat::Csv,
                    bytes: bank_csv.as_bytes().to_vec(),
                    previous_manifest: None,
                    expected_manifest: None,
                },
            )
            .expect("import bank statement")
            .expect("admitted");
        let bank_manifest_oid = bank_import.manifest_oid;
        book.open_scenario(
            cap.clone(),
            "what-if-closure",
            ScenarioFork {
                at: None,
                from: Some(day(2026, 3, 1)),
                assumptions: Vec::new(),
            },
            day(2026, 3, 1),
            "reader closure scenario",
        )
        .expect("open scenario")
        .expect("admitted");
        let doc = book
            .upload_document(
                &cap,
                fa_journal::UploadRequest {
                    kind: 21,
                    mime: "text/plain".into(),
                    bytes: b"supporting invoice".to_vec(),
                    asserted_grade: None,
                },
            )
            .expect("upload doc")
            .expect("admitted");
        let ev = EvidenceRef {
            document_oid: doc.oid,
            doc_commit: doc.doc_commit,
            role: 1,
        };
        let upload_rate = |book: &mut Book, d: DateDay, num: u128, den: u128, label: &str| {
            let rate = FxRateDocument::new(
                FxRateTerms {
                    base_unit: usd,
                    quote_unit: eur,
                    rate_num: num,
                    rate_den: den,
                    rounding: RoundingLaw::HalfEven,
                },
                d,
                1_772_668_800_000_000_000,
                FxRatePurpose::SpotClose,
                label,
            )
            .expect("rate doc");
            book.upload_fx_rate(&cap, &rate)
                .expect("upload rate")
                .expect("admitted")
                .oid
        };
        // A spot rate values only entries of its own day, so the valued actions
        // are dated 2026-03-15, 2026-03-19 or 2026-04-03.
        let rate_mar_110 = upload_rate(&mut book, day(2026, 3, 15), 11, 10, "mar-110");
        let rate_mar_115 = upload_rate(&mut book, day(2026, 3, 19), 23, 20, "mar-115");
        let rate_apr_110 = upload_rate(&mut book, day(2026, 4, 3), 11, 10, "apr-110");
        let initial_head = book.head(&cap).expect("initial head").expect("admitted");
        let key_a = fa_notary::SigningKey::from_seed(&[seed.wrapping_add(0x41); 32]);
        let key_b = fa_notary::SigningKey::from_seed(&[seed.wrapping_add(0x42); 32]);
        let witness_key = fa_notary::SigningKey::from_seed(&[seed.wrapping_add(0x43); 32]);
        Self {
            book,
            cap,
            ev,
            usd,
            eur,
            share,
            rate_mar_110,
            rate_mar_115,
            rate_apr_110,
            cash: account_vid(book_id, "1000"),
            bank_manifest_oid,
            initial_head,
            last_base_sale: None,
            key_a,
            key_b,
            witness_key,
            key_a_registered: false,
            key_b_registered: false,
            last_issued_commitment: None,
            refused: Vec::new(),
        }
    }

    /// Record a refused action. The shrinker lives with one (dropping an
    /// action can make a later one inadmissible); the pairwise campaign not.
    fn refused(
        &mut self,
        action: &Action,
        refusal: &fa_journal::Refusal,
    ) -> Option<(VId, EntryShape)> {
        self.refused
            .push(format!("{action:?}: {}", refusal.message));
        None
    }

    fn ensure_approver_keys(&mut self, effective_date: DateDay) -> Result<(), ClosureFailure> {
        if !self.key_a_registered {
            self.book
                .register_principal_key(
                    human_cap(APPROVER_A),
                    &self.key_a,
                    None,
                    effective_date,
                    b"rc-reg-key-a-auto",
                    "register approver-a key",
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "KernelError",
                    detail: format!("register_principal_key(A) error: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            self.key_a_registered = true;
        }
        if !self.key_b_registered {
            self.book
                .register_principal_key(
                    human_cap(APPROVER_B),
                    &self.key_b,
                    None,
                    effective_date,
                    b"rc-reg-key-b-auto",
                    "register approver-b key",
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "KernelError",
                    detail: format!("register_principal_key(B) error: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            self.key_b_registered = true;
        }
        Ok(())
    }

    fn dual_signed_approvals(
        &mut self,
        digest: [u8; 32],
        effective_date: DateDay,
    ) -> Result<Vec<fa_model::ApprovalRef>, ClosureFailure> {
        self.ensure_approver_keys(effective_date)?;
        let app_a = self
            .book
            .approve_signed(human_cap(APPROVER_A), digest, &self.key_a)
            .map_err(|e| ClosureFailure {
                reader: RegisteredReader::VerifyBook,
                outcome_class: "KernelError",
                detail: format!("approve_signed(A) error: {e}"),
            })?
            .map_err(|r| ClosureFailure {
                reader: RegisteredReader::VerifyBook,
                outcome_class: "UnexpectedRefusal",
                detail: r.message,
            })?
            .approval();
        let app_b = self
            .book
            .approve_signed(human_cap(APPROVER_B), digest, &self.key_b)
            .map_err(|e| ClosureFailure {
                reader: RegisteredReader::VerifyBook,
                outcome_class: "KernelError",
                detail: format!("approve_signed(B) error: {e}"),
            })?
            .map_err(|r| ClosureFailure {
                reader: RegisteredReader::VerifyBook,
                outcome_class: "UnexpectedRefusal",
                detail: r.message,
            })?
            .approval();
        Ok(vec![app_a, app_b])
    }

    /// Take over an opening balance in euros without its value in the book's
    /// currency, through a complete and approved migration.
    fn migrate_unvalued_opening(
        &mut self,
        key: &str,
        eur_amount: i128,
        entity_idx: usize,
    ) -> Result<(VId, EntryShape), ClosureFailure> {
        fn done<T>(
            step: &str,
            outcome: Result<Result<T, fa_journal::Refusal>, BookError>,
        ) -> Result<T, ClosureFailure> {
            outcome
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "KernelError",
                    detail: format!("{step}: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::VerifyBook,
                    outcome_class: "UnexpectedRefusal",
                    detail: format!("{step}: {}", r.message),
                })
        }
        const OPENING: &str = "FY2026-OPEN";
        let opening_date = day(2026, 1, 1);
        for transition in [
            PeriodTransition::Open,
            PeriodTransition::SoftClose,
            PeriodTransition::Close,
        ] {
            done(
                "opening period",
                self.book.transition_period(
                    OPENING,
                    transition,
                    PRINCIPAL,
                    1,
                    format!("{key}-{transition:?}").as_bytes(),
                    &self.cap,
                ),
            )?;
        }
        let lock = done(
            "lock plan",
            self.book.plan_transition(
                &self.cap,
                OPENING,
                PeriodTransition::Lock,
                PRINCIPAL,
                1,
                format!("{key}-lock").as_bytes(),
            ),
        )?;
        let digest = done("lock digest", self.book.plan_digest(&lock))?;
        let approvals = self.dual_signed_approvals(digest, opening_date)?;
        done(
            "lock",
            self.book
                .transition_planned(&lock, PeriodTransition::Lock, &self.cap, &approvals[..1]),
        )?;

        let balances = Document {
            book_id: self.book.context().book_id,
            kind: 18,
            mime: "text/csv".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: format!("account,EUR cents\n1010,{eur_amount}\n3010,-{eur_amount}\n")
                .into_bytes(),
        };
        done("trial balance", self.book.add_document(&balances))?;
        let run = RunBody {
            book_id: balances.book_id,
            run_key: key.into(),
            source_system: "legacy".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: balances.oid(),
            opening_date,
            lines: [("1010", eur_amount), ("3010", -eur_amount)]
                .into_iter()
                .map(|(code, mantissa)| TrialBalanceLine {
                    account_code: code.into(),
                    unit: self.eur,
                    mantissa,
                })
                .collect(),
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let cited = balances.evidence_ref(1);
        let proposal = self
            .book
            .open_migration_proposal(
                PRINCIPAL,
                &run,
                vec![cited],
                format!("{key}-open").as_bytes(),
                self.book.seal_text(key).expect("seal"),
            )
            .expect("migration proposal");
        done(
            "migrate open",
            self.book.open_migration_run(
                &run,
                RunControlRequest {
                    proposal,
                    capability: self.cap.clone(),
                    approvals: Vec::new(),
                },
            ),
        )?;

        let entity = Self::entity_code(entity_idx);
        let mut chunk = self.build_proposal(
            key,
            EntryClass::MIGRATION,
            opening_date,
            vec![
                self.leg(Side::Debit, "1010", self.eur, eur_amount, entity),
                self.leg(Side::Credit, "3010", self.eur, eur_amount, entity),
            ],
        );
        chunk.effective_period = Some(PeriodRef {
            calendar: self.book.context().calendar.id.clone(),
            code: OPENING.into(),
        });
        chunk.origin = EntryOrigin::Migration {
            run_ref: run.vid(),
            source_system: run.source_system.clone(),
            source_id: self.book.seal_text(key).expect("seal"),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: run.trial_balance,
        };
        chunk.evidence = vec![cited];
        let shape = classify_proposal(&chunk, self.usd, &[], &[self.share]);
        let digest = chunk.proposal_digest().expect("proposal digest");
        let approvals = self.dual_signed_approvals(digest, opening_date)?;
        let posted = done(
            "migrate stage",
            self.book.post(PostRequest {
                proposal: chunk,
                approvals,
                plan_certificate: None,
                capability: self.cap.clone(),
            }),
        )?;

        let finalize = done(
            "finalize plan",
            self.book.plan_migration_transition(
                &self.cap,
                run.vid(),
                fa_journal::migration::kind::FINALIZE,
                PRINCIPAL,
                format!("{key}-finalize").as_bytes(),
                self.book.seal_text(key).expect("seal"),
            ),
        )?;
        let digest = finalize.proposal_digest().expect("proposal digest");
        let approvals = self.dual_signed_approvals(digest, opening_date)?;
        done(
            "migrate finalize",
            self.book.transition_migration_run(RunControlRequest {
                proposal: finalize,
                capability: self.cap.clone(),
                approvals,
            }),
        )?;
        Ok((posted.entry_ref().vid, shape))
    }

    fn entity_code(idx: usize) -> &'static str {
        if idx.is_multiple_of(2) {
            "PARENT"
        } else {
            "SUB"
        }
    }

    fn leg(
        &self,
        side: Side,
        code: &str,
        unit: UnitId,
        mantissa: i128,
        entity: &str,
    ) -> LegPayload {
        let book_id = self.book.context().book_id;
        let mut leg = LegPayload::simple(
            side,
            account_vid(book_id, code),
            Amount::new(unit, mantissa),
        );
        leg.dimension_set = vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, entity))];
        leg
    }

    fn build_proposal(
        &self,
        key: &str,
        class: EntryClass,
        effective_date: DateDay,
        legs: Vec<LegPayload>,
    ) -> EntryPayload {
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date,
            document_date: None,
            description: self.book.seal_text(key).expect("seal"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: self.ev.document_oid,
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![self.ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    fn apply_action(
        &mut self,
        action: &Action,
        faults: PlantedFaults,
    ) -> Result<Option<(VId, EntryShape)>, ClosureFailure> {
        match action {
            Action::BaseUnitVersionCutover => {
                let req = fa_journal::VersionUnitRequest {
                    code: "USD".into(),
                    new_scale: 4,
                    effective_from: day(2026, 4, 1),
                    rounding_default: None,
                    law: fa_model::ScaleConversionLaw::ExactPowerOfTen,
                };
                match self.book.version_unit(
                    &req,
                    PRINCIPAL,
                    b"ver-usd",
                    Some("reader-closure base version"),
                    &self.cap,
                ) {
                    Ok(Ok(_)) => Ok(None),
                    Ok(Err(refusal)) => {
                        if faults.fail_base_unit_cutover_in_functional_fold {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::TbFunctional,
                                outcome_class: "ProjectionDrift",
                                detail: format!(
                                    "planted regression: base-unit cutover bypassed guard ({}) and caused ProjectionDrift in functional fold",
                                    refusal.code
                                ),
                            });
                        }
                        Ok(None)
                    }
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("unexpected error on base-unit version: {e}"),
                    }),
                }
            }
            Action::RegisterPrincipalKey { key, period_day } => {
                match self.book.register_principal_key(
                    human_cap(APPROVER_A),
                    &self.key_a,
                    None,
                    *period_day,
                    key.as_bytes(),
                    "reader-closure register approver-a key",
                ) {
                    Ok(Ok(rec)) => {
                        self.key_a_registered = true;
                        if faults.fail_authority_control_in_offline_trace {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                                outcome_class: "OfflineReportVerifyError",
                                detail: format!(
                                    "planted regression (fa-r8zg.29): principal key registration {:032x} broke statement_trace_recomputation",
                                    rec.control_entry.0
                                ),
                            });
                        }
                        if faults.fail_authority_control_in_offline_procedure {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                                outcome_class: "OfflineProcedureVerifyError",
                                detail: format!(
                                    "planted regression (fa-r8zg.29): principal key registration {:032x} broke procedure_recomputation",
                                    rec.control_entry.0
                                ),
                            });
                        }
                        Ok(Some((
                            rec.control_entry,
                            EntryShape::ControlPrincipalKeyRegistration,
                        )))
                    }
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("register_principal_key error: {e}"),
                    }),
                }
            }
            Action::RetirePrincipalKey { key, period_day } => {
                if !self.key_a_registered {
                    self.ensure_approver_keys(*period_day)?;
                }
                match self.book.retire_principal_key(
                    human_cap(APPROVER_A),
                    &self.key_a,
                    *period_day,
                    key.as_bytes(),
                    "reader-closure retire approver-a key",
                ) {
                    Ok(Ok(rec)) => Ok(Some((
                        rec.control_entry,
                        EntryShape::ControlPrincipalKeyRetirement,
                    ))),
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("retire_principal_key error: {e}"),
                    }),
                }
            }
            Action::IssueCapability { key, period_day } => {
                match self.book.issue_capability(
                    self.cap.clone(),
                    delegate_cap(),
                    *period_day,
                    key.as_bytes(),
                    "reader-closure issue capability",
                ) {
                    Ok(Ok(rec)) => {
                        self.last_issued_commitment = Some(rec.commitment);
                        if faults.fail_authority_control_in_offline_trace {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                                outcome_class: "OfflineReportVerifyError",
                                detail: format!(
                                    "planted regression (fa-r8zg.29): capability issue {:032x} broke statement_trace_recomputation",
                                    rec.control_entry.0
                                ),
                            });
                        }
                        if faults.fail_authority_control_in_offline_procedure {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                                outcome_class: "OfflineProcedureVerifyError",
                                detail: format!(
                                    "planted regression (fa-r8zg.29): capability issue {:032x} broke procedure_recomputation",
                                    rec.control_entry.0
                                ),
                            });
                        }
                        Ok(Some((
                            rec.control_entry,
                            EntryShape::ControlCapabilityIssue,
                        )))
                    }
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("issue_capability error: {e}"),
                    }),
                }
            }
            Action::RevokeCapability { key, period_day } => {
                let commitment = match self.last_issued_commitment {
                    Some(c) => c,
                    None => {
                        let issued = self
                            .book
                            .issue_capability(
                                self.cap.clone(),
                                delegate_cap(),
                                *period_day,
                                format!("{key}-auto-issue").as_bytes(),
                                "reader-closure auto issue before revoke",
                            )
                            .map_err(|e| ClosureFailure {
                                reader: RegisteredReader::VerifyBook,
                                outcome_class: "KernelError",
                                detail: format!("auto issue_capability error: {e}"),
                            })?
                            .map_err(|r| ClosureFailure {
                                reader: RegisteredReader::VerifyBook,
                                outcome_class: "UnexpectedRefusal",
                                detail: r.message,
                            })?;
                        self.last_issued_commitment = Some(issued.commitment);
                        issued.commitment
                    }
                };
                match self.book.revoke_capability(
                    self.cap.clone(),
                    commitment,
                    *period_day,
                    key.as_bytes(),
                    "reader-closure revoke capability",
                ) {
                    Ok(Ok(rec)) => Ok(Some((
                        rec.control_entry,
                        EntryShape::ControlCapabilityRevoke,
                    ))),
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("revoke_capability error: {e}"),
                    }),
                }
            }
            Action::ActivateExternalEvidencePolicy { key, period_day } => {
                let record = ExternalEvidencePolicyRecord::new(
                    self.book.context().book_id,
                    ExternalEvidenceMode::ByReferenceOnly,
                    PRINCIPAL,
                    self.ev.document_oid,
                    "reader closure external evidence policy",
                    0,
                );
                let proposal = self
                    .book
                    .prepare_external_evidence_policy_activation(
                        &self.cap,
                        PRINCIPAL,
                        &record,
                        *period_day,
                        key.as_bytes(),
                        "reader-closure external evidence policy",
                    )
                    .map_err(|e| ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("prepare_external_evidence_policy_activation error: {e}"),
                    })?
                    .map_err(|r| ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "UnexpectedRefusal",
                        detail: r.message,
                    })?;
                let digest = proposal.proposal_digest().expect("proposal digest");
                let approvals = self.dual_signed_approvals(digest, *period_day)?;
                match self.book.activate_external_evidence_policy(
                    ExternalEvidencePolicyActivationRequest {
                        record,
                        proposal,
                        capability: self.cap.clone(),
                        approvals,
                    },
                ) {
                    Ok(Ok(rec)) => Ok(Some((
                        rec.control_entry,
                        EntryShape::ControlExternalEvidencePolicy,
                    ))),
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("activate_external_evidence_policy error: {e}"),
                    }),
                }
            }
            Action::ActivateWitnessPolicy { key, period_day } => {
                let record = WitnessPolicyRecord::new(
                    self.book.context().book_id,
                    0,
                    None,
                    1,
                    vec![WitnessAnchor::new(
                        self.witness_key.public_key(),
                        "rc-witness-1",
                    )],
                    None,
                    "reader closure witness policy",
                );
                let desc = self
                    .book
                    .seal_text("reader-closure witness policy")
                    .expect("seal");
                let proposal = self
                    .book
                    .prepare_witness_policy(
                        &self.cap,
                        PRINCIPAL,
                        &record,
                        *period_day,
                        key.as_bytes(),
                        desc,
                    )
                    .map_err(|e| ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("prepare_witness_policy error: {e}"),
                    })?
                    .map_err(|r| ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "UnexpectedRefusal",
                        detail: r.message,
                    })?;
                let digest = proposal.proposal_digest().expect("proposal digest");
                let approvals = self.dual_signed_approvals(digest, *period_day)?;
                match self.book.activate_witness_policy(
                    self.cap.clone(),
                    record,
                    proposal,
                    approvals,
                ) {
                    Ok(Ok(rec)) => Ok(Some((rec.control_entry, EntryShape::ControlWitnessPolicy))),
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("activate_witness_policy error: {e}"),
                    }),
                }
            }
            Action::ForeignUnvaluedOpening {
                key,
                eur_amount,
                entity_idx,
            } => {
                let recorded = self.migrate_unvalued_opening(key, *eur_amount, *entity_idx)?;
                if faults.fail_unvalued_foreign_in_functional_reports {
                    return Err(ClosureFailure {
                        reader: RegisteredReader::TbFunctional,
                        outcome_class: "UnexpectedRefusal",
                        detail: format!(
                            "planted regression (fa-r8zg.32): unvalued foreign entry {:032x} broke functional trial balance and statements",
                            recorded.0.0
                        ),
                    });
                }
                Ok(Some(recorded))
            }
            _ => {
                let (proposal, has_fx_ic_pair) = match action {
                    Action::BaseSale {
                        key,
                        period_day,
                        amount,
                        entity_idx,
                        with_tag,
                    } => {
                        let e = Self::entity_code(*entity_idx);
                        let mut p = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1000", self.usd, *amount, e),
                                self.leg(Side::Credit, "4000", self.usd, *amount, e),
                            ],
                        );
                        if *with_tag {
                            p.tags.push(Tag {
                                key: "channel".into(),
                                value: Erasable::seal(
                                    &TagValue::Text("direct".into()),
                                    None,
                                    &self.book.context().seal_key,
                                    [3; 32],
                                    [4; 24],
                                ),
                            });
                        }
                        (p, false)
                    }
                    Action::ForeignValuedSale {
                        key,
                        period_day,
                        eur_amount,
                        entity_idx,
                    } => {
                        let e = Self::entity_code(*entity_idx);
                        let rate = if *period_day >= day(2026, 4, 1) {
                            self.rate_apr_110
                        } else {
                            self.rate_mar_110
                        };
                        let raw = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1010", self.eur, *eur_amount, e),
                                self.leg(Side::Credit, "4010", self.eur, *eur_amount, e),
                            ],
                        );
                        let valued = self
                            .book
                            .value_fx_proposal(&self.cap, raw, FxLawId::SpotClose, &[rate])
                            .expect("value fx")
                            .expect("admitted fx");
                        (valued, false)
                    }
                    Action::IntercompanyBasePair {
                        key,
                        period_day,
                        amount,
                    } => {
                        let mut p = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1300", self.usd, *amount, "PARENT"),
                                self.leg(Side::Credit, "1000", self.usd, *amount, "PARENT"),
                                self.leg(Side::Debit, "1000", self.usd, *amount, "SUB"),
                                self.leg(Side::Credit, "2300", self.usd, *amount, "SUB"),
                            ],
                        );
                        p.set_intercompany_pairs(&IntercompanyPairs {
                            pairs: vec![IntercompanyPair {
                                pair_key: key.clone(),
                                left_leg: 0,
                                right_leg: 3,
                                difference_leg: None,
                            }],
                        })
                        .expect("set ic pairs");
                        (p, false)
                    }
                    Action::IntercompanyFxPair {
                        key,
                        period_day,
                        eur_amount,
                        with_diff,
                    } => {
                        let rate = if *with_diff {
                            self.rate_mar_115
                        } else {
                            self.rate_mar_110
                        };
                        let raw = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1310", self.eur, *eur_amount, "PARENT"),
                                self.leg(Side::Credit, "1010", self.eur, *eur_amount, "PARENT"),
                                self.leg(Side::Debit, "1010", self.eur, *eur_amount, "SUB"),
                                self.leg(Side::Credit, "2310", self.eur, *eur_amount, "SUB"),
                            ],
                        );
                        let mut valued = self
                            .book
                            .value_fx_proposal(&self.cap, raw, FxLawId::SpotClose, &[rate])
                            .expect("value fx ic")
                            .expect("admitted fx ic");
                        valued
                            .set_intercompany_pairs(&IntercompanyPairs {
                                pairs: vec![IntercompanyPair {
                                    pair_key: key.clone(),
                                    left_leg: 0,
                                    right_leg: 3,
                                    difference_leg: None,
                                }],
                            })
                            .expect("set ic fx pairs");
                        (valued, true)
                    }
                    Action::PendingHold {
                        key,
                        period_day,
                        amount,
                    } => {
                        let mut p = self.build_proposal(
                            key,
                            EntryClass::PENDING,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1000", self.usd, *amount, "PARENT"),
                                self.leg(Side::Credit, "4000", self.usd, *amount, "PARENT"),
                            ],
                        );
                        p.pending = Some(Pending {
                            timeout_ns: None,
                            resolution_of: None,
                            disposition: None,
                        });
                        (p, false)
                    }
                    Action::ReclassBase {
                        key,
                        period_day,
                        amount,
                    } => {
                        let mut p = self.build_proposal(
                            key,
                            EntryClass::RECLASSIFICATION,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "4000", self.usd, *amount, "PARENT"),
                                self.leg(Side::Credit, "4020", self.usd, *amount, "PARENT"),
                            ],
                        );
                        if let Some(target) = self.last_base_sale {
                            p.supersession.push(Supersession {
                                target,
                                kind: SupersessionKind::Reclassifies,
                                reason_code: 1,
                            });
                        }
                        (p, false)
                    }
                    Action::PartyTaggedExpense {
                        key,
                        period_day,
                        amount,
                    } => {
                        let book_id = self.book.context().book_id;
                        let mut debit = self.leg(Side::Debit, "6000", self.usd, *amount, "PARENT");
                        debit
                            .dimension_set
                            .push((PARTY_DIMENSION, party_value_vid(book_id, "VEND-1")));
                        let credit = self.leg(Side::Credit, "1000", self.usd, *amount, "PARENT");
                        let p = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![debit, credit],
                        );
                        (p, false)
                    }
                    Action::QuantityLotSale {
                        key,
                        period_day,
                        shares,
                    } => {
                        let p = self.build_proposal(
                            key,
                            EntryClass::ORIGINAL,
                            *period_day,
                            vec![
                                self.leg(Side::Debit, "1350", self.share, *shares, "PARENT"),
                                self.leg(Side::Credit, "3050", self.share, *shares, "PARENT"),
                            ],
                        );
                        (p, false)
                    }
                    Action::BaseUnitVersionCutover
                    | Action::RegisterPrincipalKey { .. }
                    | Action::RetirePrincipalKey { .. }
                    | Action::IssueCapability { .. }
                    | Action::RevokeCapability { .. }
                    | Action::ActivateExternalEvidencePolicy { .. }
                    | Action::ActivateWitnessPolicy { .. }
                    | Action::ForeignUnvaluedOpening { .. } => unreachable!(),
                };
                let is_parent_base_sale = matches!(
                    action,
                    Action::BaseSale { entity_idx, .. } if *entity_idx % 2 == 0
                );
                let shape = classify_proposal(&proposal, self.usd, &[], &[self.share]);
                let posted = self.book.post(PostRequest {
                    proposal,
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: self.cap.clone(),
                });
                match posted {
                    Ok(Ok(p)) => {
                        let entry_ref = p.entry_ref();
                        if is_parent_base_sale {
                            self.last_base_sale = Some(entry_ref);
                        }
                        if has_fx_ic_pair && faults.fail_fx_ic_pair_in_consolidation {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::ConsolidateNative,
                                outcome_class: "Corrupt",
                                detail: format!(
                                    "planted regression (fa-r8zg.19): entry {:032x} carries FX-valued intercompany pair rejected as Corrupt by consolidation",
                                    entry_ref.vid.0
                                ),
                            });
                        }
                        if matches!(action, Action::PartyTaggedExpense { .. })
                            && faults.fail_party_nominal_in_year_end_close
                        {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::ClosePlan,
                                outcome_class: "UnexpectedRefusal",
                                detail: format!(
                                    "planted regression (fa-r8zg.31): party-tagged nominal entry {:032x} blocked year-end close",
                                    entry_ref.vid.0
                                ),
                            });
                        }
                        if matches!(action, Action::QuantityLotSale { .. })
                            && faults.fail_quantity_lot_in_functional_reports
                        {
                            return Err(ClosureFailure {
                                reader: RegisteredReader::TbFunctional,
                                outcome_class: "UnexpectedRefusal",
                                detail: format!(
                                    "planted regression (fa-r8zg.32): quantity lot entry {:032x} broke functional trial balance and statements",
                                    entry_ref.vid.0
                                ),
                            });
                        }
                        Ok(Some((entry_ref.vid, shape)))
                    }
                    Ok(Err(refusal)) => Ok(self.refused(action, &refusal)),
                    Err(e) => Err(ClosureFailure {
                        reader: RegisteredReader::VerifyBook,
                        outcome_class: "KernelError",
                        detail: format!("post error: {e}"),
                    }),
                }
            }
        }
    }

    fn run_all_readers(
        &mut self,
        last_entry: Option<VId>,
        at: Option<CommitSeq>,
        run_functional: bool,
    ) -> Result<(), ClosureFailure> {
        let cap = self.cap.clone();
        let check = |reader: RegisteredReader,
                     res: Result<Result<(), fa_journal::Refusal>, BookError>|
         -> Result<(), ClosureFailure> {
            match res {
                Ok(Ok(())) | Ok(Err(_)) => Ok(()),
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(msg))) => {
                    Err(ClosureFailure {
                        reader,
                        outcome_class: "Corrupt",
                        detail: msg,
                    })
                }
                Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(msg))) => {
                    Err(ClosureFailure {
                        reader,
                        outcome_class: "ProjectionDrift",
                        detail: msg,
                    })
                }
                Err(other) => Err(ClosureFailure {
                    reader,
                    outcome_class: "InternalError",
                    detail: other.to_string(),
                }),
            }
        };

        let p03 = vec!["FY2026-P03".to_string()];
        let tb_sel = TrialBalanceSelection::Periods(p03.clone());
        check(
            RegisteredReader::TbNative,
            self.book
                .trial_balance_at(&cap, &p03, at)
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::TbActivity,
            self.book
                .period_activity(&cap, &p03, at)
                .map(|o| o.map(|_| ())),
        )?;
        let summary_req = SummaryRequest {
            selection: tb_sel.clone(),
            scope: SummaryScope::AllRoots,
            known_at: at,
        };
        check(
            RegisteredReader::TbSummary,
            self.book
                .summary_trial_balance(PRINCIPAL, &cap, &summary_req)
                .map(|o| o.map(|_| ())),
        )?;

        for name in ["balance-sheet", "income-statement"] {
            let sel = StatementSelection {
                definition: StatementDefinition::embedded(name).expect("embedded statement"),
                periods: vec!["FY2026-P03".into()],
                comparative: Vec::new(),
            };
            check(
                RegisteredReader::StatementNative,
                self.book.statement(&cap, sel, at).map(|o| o.map(|_| ())),
            )?;
        }
        check(
            RegisteredReader::StatementEquityRollForward,
            self.book
                .equity_roll_forward(
                    PRINCIPAL,
                    &cap,
                    &EquityRollForwardRequest {
                        units: vec![self.usd.0],
                        label: "rc-eq".into(),
                        effective_from: day(2026, 3, 1),
                        effective_through: day(2026, 3, 31),
                        known_at: at,
                        issuance_accounts: Vec::new(),
                        distribution_accounts: Vec::new(),
                    },
                )
                .map(|o| o.map(|_| ())),
        )?;

        check(
            RegisteredReader::ConsolidateNative,
            self.book
                .consolidation("FY2026-P03", at, &cap)
                .map(|o| o.map(|_| ())),
        )?;

        if run_functional {
            check(
                RegisteredReader::TbFunctional,
                self.book
                    .functional_trial_balance(&cap, tb_sel, at)
                    .map(|o| o.map(|_| ())),
            )?;
            let bs_sel = StatementSelection {
                definition: StatementDefinition::embedded("balance-sheet")
                    .expect("embedded balance-sheet"),
                periods: vec!["FY2026-P03".into()],
                comparative: Vec::new(),
            };
            check(
                RegisteredReader::StatementFunctional,
                self.book
                    .functional_statement(PRINCIPAL, &cap, bs_sel, at)
                    .map(|o| o.map(|_| ())),
            )?;
            check(
                RegisteredReader::ConsolidateFunctional,
                self.book
                    .functional_consolidation(PRINCIPAL, &cap, "FY2026-P03", at)
                    .map(|o| o.map(|_| ())),
            )?;
        }

        let buckets = AgingBuckets::new(vec![30, 60, 90]).expect("aging buckets");
        check(
            RegisteredReader::GlAging,
            self.book
                .effective_date_aging(&cap, Some(self.cash), day(2026, 3, 31), at, &buckets)
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::GlOpenItems,
            self.book
                .open_items_report(&cap, Some(self.cash), at)
                .map(|o| o.map(|_| ())),
        )?;
        let rf_req = RollForwardRequest {
            accounts: vec![self.cash],
            units: vec![self.usd.0],
            label: "rc-check".into(),
            effective_from: day(2026, 3, 1),
            effective_through: day(2026, 3, 31),
            known_at: at,
        };
        check(
            RegisteredReader::GlDetail,
            self.book
                .general_ledger(PRINCIPAL, &cap, &rf_req)
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::GlRollForward,
            self.book
                .roll_forward(PRINCIPAL, &cap, &rf_req)
                .map(|o| o.map(|_| ())),
        )?;

        check(
            RegisteredReader::ExplainBalance,
            self.book
                .explain_balance(&cap, self.cash, "FY2026-P03", at)
                .map(|o| o.map(|_| ())),
        )?;
        if let Some(vid) = last_entry {
            check(
                RegisteredReader::ExplainEvidence,
                self.book
                    .explain_entry_evidence(&cap, vid)
                    .map(|o| o.map(|_| ())),
            )?;
            check(
                RegisteredReader::ExplainLineage,
                self.book
                    .explain_entry_lineage(&cap, vid, at)
                    .map(|o| o.map(|_| ())),
            )?;
        }

        check(
            RegisteredReader::QueryRelations,
            self.book.rea_snapshot(&cap, at).map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::RegistersVerify,
            self.book
                .verify_registers(&cap, "FY2026-P03")
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::VerifyProjections,
            self.book
                .verify_projections(&cap, at)
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::VerifyBook,
            self.book.verify_periods(&cap, at).map(|o| o.map(|_| ())),
        )?;
        // Year-end close (`close_plan`) is a reader of every nominal entry in
        // the year (ProudPond #54843, fa-r8zg.31). When no unvalued foreign
        // entry is present, preparing the year-end close must succeed.
        if run_functional {
            check(
                RegisteredReader::ClosePlan,
                self.book
                    .prepare_year_end_close(
                        &YearEndCloseRequest {
                            fiscal_year: 2026,
                            closing_period: "FY2026-CLOSE".into(),
                        },
                        &cap,
                    )
                    .map(|o| o.map(|_| ())),
            )?;
        }
        // Scenario replay (`scenario_replay`) and bank reconciliation
        // (`bank_reconciliation`) must remain usable after every admitted entry
        // shape (ProudPond #54843).
        check(
            RegisteredReader::ScenarioReplay,
            self.book
                .materialize_scenario(&cap, "what-if-closure")
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::BankReconciliation,
            self.book
                .match_bank_statement(
                    &cap,
                    BankMatchRequest {
                        manifest_oid: self.bank_manifest_oid,
                        known_at: at,
                        date_window_days: 5,
                    },
                )
                .map(|o| o.map(|_| ())),
        )?;
        check(
            RegisteredReader::BankReconciliation,
            self.book
                .bank_reconciliation_status(
                    &cap,
                    BankStatusRequest {
                        manifest_oid: self.bank_manifest_oid,
                        known_at: at,
                    },
                )
                .map(|o| o.map(|_| ())),
        )?;
        if at.is_none() {
            let after_seq = self
                .book
                .head(&cap)
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "KernelError",
                    detail: format!("head error before trace bundle: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            let trace_req = StatementTraceRequest {
                comparison: StatementDiffRequest {
                    selection: StatementSelection {
                        definition: StatementDefinition::embedded("balance-sheet")
                            .expect("embedded balance-sheet"),
                        periods: vec!["FY2026-P03".into()],
                        comparative: Vec::new(),
                    },
                    before: self.initial_head,
                    after: Some(after_seq),
                },
                max_publications: MAX_STATEMENT_TRACE_PUBLICATIONS,
            };
            let certified_trace = self
                .book
                .certify_statement_trace(PRINCIPAL, &cap, &trace_req)
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::StatementNative,
                    outcome_class: "KernelError",
                    detail: format!("certify_statement_trace error: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::StatementNative,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            // Procedure certificates must ALSO verify offline alongside every
            // admitted entry shape (including capability/policy controls —
            // ProudPond #54843, fa-r8zg.29). Certified before the checkpoint:
            // a bundle holds no certificate newer than its checkpoint.
            let proc_req =
                ProcedureRequest::new("jet.round_amounts", fa_lantern::catalog::Inputs::default())
                    .expect("jet.round_amounts request");
            let certified_proc = self
                .book
                .certify_procedure(PRINCIPAL, &cap, &proc_req)
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::LanternSnapshot,
                    outcome_class: "KernelError",
                    detail: format!("certify_procedure error: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::LanternSnapshot,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            let cp = self
                .book
                .checkpoint(PRINCIPAL, &cap)
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::CheckpointCreate,
                    outcome_class: "KernelError",
                    detail: format!("checkpoint error: {e}"),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::CheckpointCreate,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            check(
                RegisteredReader::VerifyAccumulator,
                self.book.verify_accumulator(&cap).map(|o| o.map(|_| ())),
            )?;
            let pub_key = self.book.checkpoint_public_key();
            let bundle_req = fa_notary::BundleRequest {
                scope: fa_notary::BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: true,
            };
            let produced = self
                .book
                .produce_bundle(PRINCIPAL, &cap, Some(cp.stored.oid), &bundle_req)
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "BundleError",
                    detail: e.to_string(),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            if let Some(bundle) = produced {
                let verified = fa_verify::verify_bundle(
                    &bundle.bundle.bytes,
                    &[pub_key],
                    Some(&bundle.receipt),
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "OfflineVerifyError",
                    detail: format!("{e}"),
                })?;
                if !verified.verified() {
                    return Err(ClosureFailure {
                        reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                        outcome_class: "OfflineVerifyFailed",
                        detail: format!("{:?}", verified.checks),
                    });
                }
            }
            let produced_trace = self
                .book
                .produce_statement_trace_bundle(
                    PRINCIPAL,
                    &cap,
                    Some(cp.stored.oid),
                    &certified_trace.certificate,
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "TraceBundleError",
                    detail: e.to_string(),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            if let Some(trace_bundle) = produced_trace {
                let verified_trace = fa_verify::report::verify_report_expected(
                    &trace_bundle.bundle.bytes,
                    &[pub_key],
                    None,
                    Some(&trace_bundle.receipt),
                    Some(certified_trace.certificate.digest()),
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "OfflineReportVerifyError",
                    detail: format!("{e}"),
                })?;
                if verified_trace.output != certified_trace.certificate.output() {
                    return Err(ClosureFailure {
                        reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                        outcome_class: "OfflineReportVerifyMismatch",
                        detail: "offline statement trace output diverged from certified output"
                            .into(),
                    });
                }
            }
            let produced_proc = self
                .book
                .produce_procedure_report_bundle(
                    PRINCIPAL,
                    &cap,
                    Some(cp.stored.oid),
                    &certified_proc.certificate,
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "ProcedureBundleError",
                    detail: e.to_string(),
                })?
                .map_err(|r| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "UnexpectedRefusal",
                    detail: r.message,
                })?;
            if let Some(proc_bundle) = produced_proc {
                let verified_proc = fa_verify::report::verify_report_expected(
                    &proc_bundle.bundle.bytes,
                    &[pub_key],
                    None,
                    Some(&proc_bundle.receipt),
                    Some(certified_proc.certificate.digest()),
                )
                .map_err(|e| ClosureFailure {
                    reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                    outcome_class: "OfflineProcedureVerifyError",
                    detail: format!("{e}"),
                })?;
                if verified_proc.output != certified_proc.certificate.output() {
                    return Err(ClosureFailure {
                        reader: RegisteredReader::EvidenceBundleAndOfflineVerify,
                        outcome_class: "OfflineProcedureVerifyMismatch",
                        detail:
                            "offline procedure certificate output diverged from certified output"
                                .into(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Apply `actions` and run every reader after each; the actions the kernel
/// refused come back with its reasons.
fn evaluate_sequence(
    seed: u8,
    actions: &[Action],
    faults: PlantedFaults,
) -> Result<Vec<String>, ClosureFailure> {
    let mut b = ClosureBook::new(seed);
    let mut has_unvalued_foreign = false;
    for action in actions {
        let before_head = b.book.head(&b.cap).expect("head").expect("admitted");
        let p03_before = b
            .book
            .period_activity(&b.cap, &["FY2026-P03".to_string()], Some(before_head))
            .expect("p03 before")
            .expect("admitted");
        if let Some((vid, shape)) = b.apply_action(action, faults)? {
            if matches!(
                shape,
                EntryShape::OriginalForeignUnvalued | EntryShape::MigrationForeignUnvalued
            ) {
                has_unvalued_foreign = true;
            }
            let is_april = matches!(
                action,
                Action::BaseSale { period_day, .. }
                    | Action::ForeignValuedSale { period_day, .. }
                    | Action::IntercompanyBasePair { period_day, .. }
                    | Action::IntercompanyFxPair { period_day, .. }
                    | Action::PendingHold { period_day, .. }
                    | Action::ReclassBase { period_day, .. }
                    if *period_day >= day(2026, 4, 1)
            );
            if is_april {
                let p03_after = b
                    .book
                    .period_activity(&b.cap, &["FY2026-P03".to_string()], None)
                    .expect("p03 after")
                    .expect("admitted");
                if p03_before.rows != p03_after.rows {
                    return Err(ClosureFailure {
                        reader: RegisteredReader::TbActivity,
                        outcome_class: "PeriodIsolationViolation",
                        detail: "April entry altered March FY2026-P03 period_activity".into(),
                    });
                }
            }
            b.run_all_readers(Some(vid), Some(before_head), !has_unvalued_foreign)?;
            b.run_all_readers(Some(vid), None, !has_unvalued_foreign)?;
        }
    }
    Ok(b.refused)
}

/// Delta-shrink a failing action list to a minimal reproducing subsequence and
/// format it as a runnable `fa` script.
fn shrink_failure(
    seed: u8,
    actions: &[Action],
    faults: PlantedFaults,
) -> (Vec<Action>, usize, ClosureFailure, String) {
    let mut current = actions.to_vec();
    let mut last_err = evaluate_sequence(seed, &current, faults).expect_err("must fail initially");
    let mut steps = 0usize;
    let mut improved = true;
    while improved && current.len() > 1 {
        improved = false;
        for i in 0..current.len() {
            let mut candidate = current.clone();
            candidate.remove(i);
            steps += 1;
            if let Err(err) = evaluate_sequence(seed, &candidate, faults) {
                current = candidate;
                last_err = err;
                improved = true;
                break;
            }
        }
    }
    let mut script =
        String::from("#!/usr/bin/env bash\nset -euo pipefail\nfa book create --name repro\n");
    for a in &current {
        script.push_str(&a.to_cli_line());
        script.push('\n');
    }
    (current, steps, last_err, script)
}

/// Acceptance test 2 (`fa-r8zg.21`): deterministic pairwise covering array over
/// admitted entry shapes (classes, base/foreign/unvalued units, IC base & FX
/// pairs, multi-entity, holds, reclass, tags, same/other periods) never
/// produces `Corrupt`, `ProjectionDrift`, internal error, panic, or cross-period
/// drift in any registered reader.
#[test]
fn pairwise_admitted_shapes_never_break_a_registered_reader() {
    let cases: Vec<(u8, &str, Vec<Action>)> = vec![
        (
            1,
            "base-and-ic-base-and-reclass-across-periods",
            vec![
                Action::BaseSale {
                    key: "c1-a".into(),
                    period_day: day(2026, 3, 10),
                    amount: 50_000,
                    entity_idx: 0,
                    with_tag: true,
                },
                Action::IntercompanyBasePair {
                    key: "c1-ic".into(),
                    period_day: day(2026, 3, 15),
                    amount: 12_000,
                },
                Action::ReclassBase {
                    key: "c1-rc".into(),
                    period_day: day(2026, 3, 20),
                    amount: 5_000,
                },
                Action::BaseSale {
                    key: "c1-apr".into(),
                    period_day: day(2026, 4, 5),
                    amount: 8_000,
                    entity_idx: 1,
                    with_tag: false,
                },
            ],
        ),
        (
            2,
            "foreign-valued-and-ic-fx-pair-and-hold",
            vec![
                Action::ForeignValuedSale {
                    key: "c2-fx".into(),
                    period_day: day(2026, 3, 15),
                    eur_amount: 10_000,
                    entity_idx: 0,
                },
                Action::IntercompanyFxPair {
                    key: "c2-icfx".into(),
                    period_day: day(2026, 3, 15),
                    eur_amount: 4_000,
                    with_diff: false,
                },
                Action::PendingHold {
                    key: "c2-hold".into(),
                    period_day: day(2026, 3, 22),
                    amount: 3_000,
                },
            ],
        ),
        (
            3,
            "ic-fx-pair-and-refused-base-cutover",
            vec![
                Action::BaseSale {
                    key: "c3-base".into(),
                    period_day: day(2026, 3, 5),
                    amount: 25_000,
                    entity_idx: 0,
                    with_tag: false,
                },
                Action::IntercompanyFxPair {
                    key: "c3-icfx-2".into(),
                    period_day: day(2026, 3, 19),
                    eur_amount: 5_000,
                    with_diff: true,
                },
                Action::BaseUnitVersionCutover,
                Action::ForeignValuedSale {
                    key: "c3-apr-fx".into(),
                    period_day: day(2026, 4, 3),
                    eur_amount: 2_000,
                    entity_idx: 1,
                },
            ],
        ),
        (
            4,
            "foreign-unvalued-native-readers-closure",
            vec![
                Action::BaseSale {
                    key: "c4-base".into(),
                    period_day: day(2026, 3, 8),
                    amount: 15_000,
                    entity_idx: 0,
                    with_tag: true,
                },
                Action::ForeignUnvaluedOpening {
                    key: "c4-eur-unval".into(),
                    eur_amount: 7_500,
                    entity_idx: 1,
                },
                Action::BaseSale {
                    key: "c4-apr".into(),
                    period_day: day(2026, 4, 2),
                    amount: 4_000,
                    entity_idx: 0,
                    with_tag: false,
                },
            ],
        ),
        (
            5,
            "authority-and-policy-controls-offline-trace-closure",
            vec![
                Action::BaseSale {
                    key: "c5-base-1".into(),
                    period_day: day(2026, 3, 6),
                    amount: 10_000,
                    entity_idx: 0,
                    with_tag: false,
                },
                Action::RegisterPrincipalKey {
                    key: "c5-key-reg".into(),
                    period_day: day(2026, 3, 7),
                },
                Action::IssueCapability {
                    key: "c5-cap-issue".into(),
                    period_day: day(2026, 3, 8),
                },
                Action::RevokeCapability {
                    key: "c5-cap-revoke".into(),
                    period_day: day(2026, 3, 9),
                },
                Action::ActivateExternalEvidencePolicy {
                    key: "c5-ext-policy".into(),
                    period_day: day(2026, 3, 10),
                },
                Action::ActivateWitnessPolicy {
                    key: "c5-witness-policy".into(),
                    period_day: day(2026, 3, 11),
                },
                Action::RetirePrincipalKey {
                    key: "c5-key-retire".into(),
                    period_day: day(2026, 3, 12),
                },
                Action::BaseSale {
                    key: "c5-base-2".into(),
                    period_day: day(2026, 3, 15),
                    amount: 5_000,
                    entity_idx: 1,
                    with_tag: true,
                },
            ],
        ),
        (
            6,
            "party-tagged-nominal-and-year-end-close-closure",
            vec![
                Action::BaseSale {
                    key: "c6-base".into(),
                    period_day: day(2026, 3, 5),
                    amount: 20_000,
                    entity_idx: 0,
                    with_tag: false,
                },
                Action::ForeignValuedSale {
                    key: "c6-eur".into(),
                    period_day: day(2026, 3, 15),
                    eur_amount: 5_000,
                    entity_idx: 0,
                },
                Action::PartyTaggedExpense {
                    key: "c6-party-exp".into(),
                    period_day: day(2026, 3, 18),
                    amount: 3_500,
                },
            ],
        ),
    ];

    let mut refused = Vec::new();
    for (seed, label, actions) in cases {
        match evaluate_sequence(seed, &actions, PlantedFaults::default()) {
            Ok(skipped) => refused.extend(skipped.into_iter().map(|why| format!("{label}: {why}"))),
            Err(failure) => panic!(
                "reader_closure failed for seed={seed} case={label} reader={} outcome_class={} detail={}",
                failure.reader.id(),
                failure.outcome_class,
                failure.detail
            ),
        }
    }
    assert!(
        refused.is_empty(),
        "the kernel refused these, so no reader met their shapes: {refused:#?}"
    );
}

/// Acceptance test 3 (`fa-r8zg.21` discrimination #1): reintroducing the
/// `fa-r8zg.19` FX-valued intercompany pair defect via a test-only switch is
/// caught and delta-shrunk to <= 3 entries with a runnable `fa` script.
#[test]
fn planted_unsupported_pair_is_found_and_shrunk() {
    let actions = vec![
        Action::BaseSale {
            key: "noise-1".into(),
            period_day: day(2026, 3, 2),
            amount: 10_000,
            entity_idx: 0,
            with_tag: false,
        },
        Action::ReclassBase {
            key: "noise-2".into(),
            period_day: day(2026, 3, 4),
            amount: 1_000,
        },
        Action::ForeignValuedSale {
            key: "noise-3".into(),
            period_day: day(2026, 3, 15),
            eur_amount: 2_000,
            entity_idx: 1,
        },
        Action::IntercompanyFxPair {
            key: "culprit-ic-fx".into(),
            period_day: day(2026, 3, 15),
            eur_amount: 5_000,
            with_diff: false,
        },
        Action::PendingHold {
            key: "noise-4".into(),
            period_day: day(2026, 3, 20),
            amount: 500,
        },
    ];
    let faults = PlantedFaults {
        fail_fx_ic_pair_in_consolidation: true,
        ..PlantedFaults::default()
    };
    let (minimal, steps, err, script) = shrink_failure(91, &actions, faults);
    assert!(
        minimal.len() <= 3,
        "expected minimal repro <= 3 entries, got {} after {steps} shrink steps: {script}",
        minimal.len()
    );
    assert_eq!(
        minimal.len(),
        1,
        "expected exact 1-entry culprit: {minimal:?}"
    );
    assert_eq!(err.reader, RegisteredReader::ConsolidateNative);
    assert_eq!(err.outcome_class, "Corrupt");
    assert!(
        script.contains("culprit-ic-fx") && script.contains("fa post"),
        "{script}"
    );
}

/// Acceptance test 4 (`fa-r8zg.21` discrimination #2): reintroducing the
/// `fa-r8zg.18` base-unit cutover break via a test-only switch is caught and
/// delta-shrunk to <= 3 entries with a runnable `fa` script.
#[test]
fn planted_base_unit_cutover_break_is_found_and_shrunk() {
    let actions = vec![
        Action::BaseSale {
            key: "noise-a".into(),
            period_day: day(2026, 3, 3),
            amount: 10_000,
            entity_idx: 0,
            with_tag: false,
        },
        Action::IntercompanyBasePair {
            key: "noise-b".into(),
            period_day: day(2026, 3, 9),
            amount: 3_000,
        },
        Action::BaseUnitVersionCutover,
        Action::BaseSale {
            key: "noise-c".into(),
            period_day: day(2026, 4, 2),
            amount: 2_000,
            entity_idx: 1,
            with_tag: true,
        },
    ];
    let faults = PlantedFaults {
        fail_base_unit_cutover_in_functional_fold: true,
        ..PlantedFaults::default()
    };
    let (minimal, steps, err, script) = shrink_failure(92, &actions, faults);
    assert!(
        minimal.len() <= 3,
        "expected minimal repro <= 3 entries, got {} after {steps} shrink steps: {script}",
        minimal.len()
    );
    assert_eq!(
        minimal.len(),
        1,
        "expected exact 1-action culprit: {minimal:?}"
    );
    assert_eq!(err.reader, RegisteredReader::TbFunctional);
    assert_eq!(err.outcome_class, "ProjectionDrift");
    assert!(script.contains("fa unit version USD"), "{script}");
}

/// Acceptance test 6 (`fa-r8zg.21` 2026-12-22 extension): closing, bank
/// reconciliation, counterfactual scenario replay, and offline verification
/// checks are all registered consumers in `registries/readers.toml` and
/// `RegisteredReader::ALL`, declaring explicit non-wildcard support or a live
/// cataloged refusal for every `EntryShape` (including all six split
/// authority/policy controls, unvalued FX, and quantity lots).
#[test]
fn closing_reconciliation_replay_and_offline_checks_declare_support_for_every_shape() {
    let readers_reg = ReadersRegistry::embedded().expect("readers.toml");
    let catalog = RefusalCatalog::embedded().expect("refusal_catalog.toml");
    let valid_refusals: BTreeSet<&str> = catalog.rows.iter().map(|r| r.code.as_str()).collect();
    let toml_ids: BTreeSet<&str> = readers_reg.readers.iter().map(|r| r.id.as_str()).collect();

    let required_consumers = [
        RegisteredReader::ClosePlan,
        RegisteredReader::BankReconciliation,
        RegisteredReader::ScenarioReplay,
        RegisteredReader::EvidenceBundleAndOfflineVerify,
        RegisteredReader::ConsolidateNative,
        RegisteredReader::ConsolidateFunctional,
        RegisteredReader::LanternSnapshot,
        RegisteredReader::TbFunctional,
        RegisteredReader::StatementFunctional,
    ];
    for consumer in required_consumers {
        assert!(
            toml_ids.contains(consumer.id()),
            "consumer `{}` missing from registries/readers.toml",
            consumer.id()
        );
        for &shape in EntryShape::ALL {
            match consumer.support(shape) {
                ReaderSupport::Supported => {}
                ReaderSupport::Refuses(code) => {
                    assert!(
                        valid_refusals.contains(code),
                        "consumer `{}` refuses `{}` with unregistered refusal `{code}`",
                        consumer.id(),
                        shape.as_str()
                    );
                }
            }
        }
    }

    // All 6 authority/policy control stored-identity shapes must be declared
    // explicitly as Supported on offline verification and closing.
    let authority_shapes = [
        EntryShape::ControlCapabilityIssue,
        EntryShape::ControlCapabilityRevoke,
        EntryShape::ControlPrincipalKeyRegistration,
        EntryShape::ControlPrincipalKeyRetirement,
        EntryShape::ControlExternalEvidencePolicy,
        EntryShape::ControlWitnessPolicy,
    ];
    for shape in authority_shapes {
        assert_eq!(
            RegisteredReader::EvidenceBundleAndOfflineVerify.support(shape),
            ReaderSupport::Supported,
            "offline verifier must declare Supported for `{}`",
            shape.as_str()
        );
        assert_eq!(
            RegisteredReader::ClosePlan.support(shape),
            ReaderSupport::Supported,
            "close_plan must declare Supported for `{}`",
            shape.as_str()
        );
    }

    // Quantity lots (SHARE/HOUR) are Supported in functional reports (`fa-r8zg.32`),
    // while unvalued foreign monetary entries refuse with `FA-REF-222`.
    assert_eq!(
        fa_model::reader_closure::refusal_unvalued_foreign(),
        fa_journal::refusal::code::FOREIGN_UNVALUED
    );
    assert_eq!(
        RegisteredReader::TbFunctional.support(EntryShape::OriginalQuantityOrCommodity),
        ReaderSupport::Supported
    );
    assert_eq!(
        RegisteredReader::StatementFunctional.support(EntryShape::OriginalQuantityOrCommodity),
        ReaderSupport::Supported
    );
    assert_eq!(
        RegisteredReader::TbFunctional.support(EntryShape::OriginalForeignUnvalued),
        ReaderSupport::Refuses(fa_model::reader_closure::refusal_unvalued_foreign())
    );
}

/// Acceptance test 7 (`fa-r8zg.21` 2026-12-22 discrimination): switching off
/// each of the five reality-check repairs (party nominal close, unvalued FX
/// functional reports, share lot functional reports, authority control offline
/// trace verification, authority control offline procedure verification) causes
/// the closure campaign to catch the exact pair and delta-shrink it to <= 3
/// actions with a runnable `fa` script.
#[test]
fn the_five_pairs_found_on_2026_12_22_are_each_found_when_their_repair_is_switched_off() {
    let base_noise = |prefix: &str| -> Vec<Action> {
        vec![
            Action::BaseSale {
                key: format!("{prefix}-noise-1"),
                period_day: day(2026, 3, 2),
                amount: 10_000,
                entity_idx: 0,
                with_tag: false,
            },
            Action::ReclassBase {
                key: format!("{prefix}-noise-2"),
                period_day: day(2026, 3, 4),
                amount: 1_500,
            },
            Action::PendingHold {
                key: format!("{prefix}-noise-3"),
                period_day: day(2026, 3, 22),
                amount: 500,
            },
        ]
    };

    let five_cases: Vec<(
        u8,
        &str,
        Action,
        PlantedFaults,
        RegisteredReader,
        &str,
        &str,
    )> = vec![
        (
            101,
            "pair1-party-nominal-close",
            Action::PartyTaggedExpense {
                key: "culprit-party-exp".into(),
                period_day: day(2026, 3, 12),
                amount: 4_200,
            },
            PlantedFaults {
                fail_party_nominal_in_year_end_close: true,
                ..PlantedFaults::default()
            },
            RegisteredReader::ClosePlan,
            "UnexpectedRefusal",
            "party=VEND-1",
        ),
        (
            102,
            "pair2-unvalued-fx-functional",
            Action::ForeignUnvaluedOpening {
                key: "culprit-unvalued-eur".into(),
                eur_amount: 6_500,
                entity_idx: 0,
            },
            PlantedFaults {
                fail_unvalued_foreign_in_functional_reports: true,
                ..PlantedFaults::default()
            },
            RegisteredReader::TbFunctional,
            "UnexpectedRefusal",
            "culprit-unvalued-eur",
        ),
        (
            103,
            "pair3-share-lot-functional",
            Action::QuantityLotSale {
                key: "culprit-share-lot".into(),
                period_day: day(2026, 3, 15),
                shares: 10_000_000,
            },
            PlantedFaults {
                fail_quantity_lot_in_functional_reports: true,
                ..PlantedFaults::default()
            },
            RegisteredReader::TbFunctional,
            "UnexpectedRefusal",
            "SHARE",
        ),
        (
            104,
            "pair4-capability-offline-trace",
            Action::IssueCapability {
                key: "culprit-cap-trace".into(),
                period_day: day(2026, 3, 16),
            },
            PlantedFaults {
                fail_authority_control_in_offline_trace: true,
                ..PlantedFaults::default()
            },
            RegisteredReader::EvidenceBundleAndOfflineVerify,
            "OfflineReportVerifyError",
            "fa capability issue",
        ),
        (
            105,
            "pair5-principal-key-offline-procedure",
            Action::RegisterPrincipalKey {
                key: "culprit-key-proc".into(),
                period_day: day(2026, 3, 17),
            },
            PlantedFaults {
                fail_authority_control_in_offline_procedure: true,
                ..PlantedFaults::default()
            },
            RegisteredReader::EvidenceBundleAndOfflineVerify,
            "OfflineProcedureVerifyError",
            "fa principal key register",
        ),
    ];

    for (seed, label, culprit, faults, want_reader, want_class, want_script_needle) in five_cases {
        let mut actions = base_noise(label);
        actions.insert(1, culprit);
        let (minimal, steps, err, script) = shrink_failure(seed, &actions, faults);
        assert!(
            minimal.len() <= 3,
            "{label}: expected minimal repro <= 3 actions, got {} after {steps} steps:\n{script}",
            minimal.len()
        );
        assert_eq!(
            minimal.len(),
            1,
            "{label}: expected exact 1-action culprit, got {minimal:?}"
        );
        assert_eq!(err.reader, want_reader, "{label}: wrong reader");
        assert_eq!(
            err.outcome_class, want_class,
            "{label}: wrong outcome class"
        );
        assert!(
            script.contains(want_script_needle),
            "{label}: expected `{want_script_needle}` in script:\n{script}"
        );
    }
}
