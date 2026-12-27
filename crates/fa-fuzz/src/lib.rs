#![forbid(unsafe_code)]
//! Fuzz targets, deterministic PRNG mutator, checked-in seed corpus loader,
//! and smoke runner for FrankenAccounting (plan §16.8, bead `fa-tre`).
//!
//! Every live decoder and syntax parser in the workspace has a registered
//! target in [`LIVE_TARGETS`]. Dormant targets for subsystems not yet active
//! are registered in [`DORMANT_TARGETS`] with their activating bead IDs.
//!
//! Invariant under test across every target:
//! - Arbitrary byte sequences never trigger a panic (`unwrap()`, `expect()`,
//!   slice index out of bounds, arithmetic overflow, or `unreachable!()`).
//! - Every successful decode that supports canonical re-encoding satisfies the
//!   decode-encode-decode fixed-point property.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub mod guided;
pub mod selftest;
pub mod targets;

use fa::{
    AgingCertificate, AgingReconciliationCertificate, AllocationReview, BalanceAllocationReview,
    BalanceRequest, Book, BookKeys, BundleRequest, BundleScope, CashFlowCertificate, Entropy,
    IndirectCashFlowCertificate, PlanCertificate, PostIntent, PostPlan, ProofKind, ProofRequest,
    ReportCertificate, RollForwardCertificate, ScenarioDiffCertificate, SettlementGroupReview,
    SettlementReview, StatementDiffCertificate, SummaryCertificate, TrialBalanceSelection,
};
use fa_journal::{
    AccountSpec, BookSpec, Capability, Document, PostRequest, RedactedView, RunBody,
    TransitionPlan, UnitPolicy,
};
use fa_model::{
    Entry, EntryClass, EntryOrigin, EntryPayload, Id128, LegPayload, Oid, UnitDefinition,
    account_vid,
};
use fa_money::{Amount, Side, UnitRegistry};
use fa_notary::{AccumulatorState, ProductionReceipt, Statement, TransparencyCheckpoint};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_registry::sod_policy::SodPolicy;
use fa_registry::topology::Topology;
use fa_registry::{Admissibility, EntryClasses, ExitCodes};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::VId;

/// A registered live fuzz target.
#[derive(Clone, Copy, Debug)]
pub struct FuzzTarget {
    pub name: &'static str,
    pub description: &'static str,
    pub run: fn(&[u8]),
}

/// A dormant fuzz target registered with its activating bead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DormantTarget {
    pub name: &'static str,
    pub activating_bead: &'static str,
    pub description: &'static str,
}

/// Live fuzz targets exercised by `cargo test -p fa-fuzz` and `fa-fuzz-smoke`.
pub const LIVE_TARGETS: &[FuzzTarget] = &[
    FuzzTarget {
        name: "entry_codec",
        description: "Entry::decode and EntryPayload canonical_bytes round-trip fixed-point without panic",
        run: fuzz_entry_codec,
    },
    FuzzTarget {
        name: "payload_decoders",
        description: "Every model, journal, certificate, plan, and review byte decoder without panic",
        run: fuzz_payload_decoders,
    },
    FuzzTarget {
        name: "notary_state_and_proofs",
        description: "AccumulatorState, TransparencyCheckpoint, ProductionReceipt, and envelope decoders without panic",
        run: fuzz_notary_state_and_proofs,
    },
    FuzzTarget {
        name: "fa_verify_inputs",
        description: "Dependency-free fa-verify checkpoint, proof, bundle, redaction, and disclosure verifiers without panic",
        run: fuzz_fa_verify_inputs,
    },
    FuzzTarget {
        name: "registry_toml",
        description: "TOML parser and all embedded registry schema parsers on arbitrary UTF-8/bytes without panic",
        run: fuzz_registry_toml,
    },
    FuzzTarget {
        name: "cli_args",
        description: "CLI argv tokenizer, flag parser, alias expander, and syntax validators without panic",
        run: fuzz_cli_args,
    },
    FuzzTarget {
        name: "chart_import_json",
        description: "Closed-universe JSON parser and chart spec importer without panic",
        run: fuzz_chart_import_json,
    },
    FuzzTarget {
        name: "legacy_gl_formats",
        description: "Legacy GL export readers (QuickBooks IIF/CSV, Xero CSV, NetSuite CSV, Generic GL CSV) and column-map parser without panic",
        run: fuzz_legacy_gl_formats,
    },
    FuzzTarget {
        name: "ads_extract",
        description: "fa-verify ads: arbitrary GL_Detail, Trial_Balance and coordinate-certificate text judged against an authentic complete-prefix bundle, without panic",
        run: fuzz_ads_extract,
    },
    FuzzTarget {
        name: "interop_readers",
        description: "Interop readers on untrusted text: ADS package (each file), SAF-T, CSV GL, Beancount, hledger, NDJSON GL stream, XBRL instance/schema/linkbase and Concordance DAT, without panic",
        run: fuzz_interop_readers,
    },
    FuzzTarget {
        name: "daemon_wire",
        description: "The fad socket wire: length-prefixed frame decoder in arbitrary pieces, canonical-JSON check, fad_request and fad_response decoders, without panic; decoded frames re-encode without loss",
        run: fuzz_daemon_wire,
    },
    FuzzTarget {
        name: "gql_profile",
        description: "The FrankenAccounting GQL profile rewriter (lexer, selectors, amount law, aggregation planner) on arbitrary UTF-8 without panic",
        run: fuzz_gql_profile,
    },
    FuzzTarget {
        name: "canon_source",
        description: "The Canon rule compiler (lexer, parser, unit and rounding-law checker, balance proof, IR encoder) on arbitrary UTF-8 and the IR decoder on arbitrary bytes, without panic; a compiled rule compiles identically again and its IR decodes to itself",
        run: fuzz_canon_source,
    },
    FuzzTarget {
        name: "mcp_args",
        description: "MCP tool JSON argument envelopes, forbidden-argument and host-path gates, CLI argv translation, mistake detectors (including floats), and wire round-trip without panic",
        run: fuzz_mcp_args,
    },
    FuzzTarget {
        name: "bundle",
        description: "Dedicated .fab evidence and report bundle verifier (bundle + detached receipt + checkpoint + report container decoding) without panic",
        run: fuzz_bundle,
    },
    FuzzTarget {
        name: "certificate",
        description: "Dedicated canonical report/plan/diff certificate decoder with decode-encode-decode fixed-point invariant and expected-digest verification without panic",
        run: fuzz_certificate,
    },
];

/// Dormant fuzz targets registered per `fa-tre` with their activating beads.
/// All 16 planned fuzz targets are now live.
pub const DORMANT_TARGETS: &[DormantTarget] = &[];

/// Summary of a smoke run across one or all targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmokeSummary {
    pub targets_run: usize,
    pub corpus_inputs: usize,
    pub mutated_inputs: usize,
}

/// Deterministic xorshift64* PRNG for reproducible fuzz mutation campaigns.
#[derive(Clone, Debug)]
pub struct DetRng {
    state: u64,
}

impl DetRng {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9e37_79b9_7f4a_7c15
            } else {
                seed
            },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    /// Produce a mutated copy of `seed` using a stack of 1..=4 byte-level
    /// mutation operators (bit flip, byte replace, boundary integer splice,
    /// length-prefix inflation, truncation, insertion, or slice duplication).
    pub fn mutate_bytes(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        let steps = 1 + self.next_usize(4);
        for _ in 0..steps {
            let op = self.next_usize(7);
            match op {
                0 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    let bit = 1u8 << (self.next_usize(8) as u8);
                    out[idx] ^= bit;
                }
                1 if !out.is_empty() => {
                    const INTERESTING_U8: &[u8] = &[0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff];
                    let idx = self.next_usize(out.len());
                    out[idx] = INTERESTING_U8[self.next_usize(INTERESTING_U8.len())];
                }
                2 if out.len() >= 4 => {
                    const INTERESTING_U32: &[u32] = &[
                        0,
                        1,
                        2,
                        16,
                        255,
                        256,
                        4096,
                        65_535,
                        65_536,
                        0x0100_0000,
                        0x7fff_ffff,
                        0x8000_0000,
                        0xffff_fffe,
                        0xffff_ffff,
                    ];
                    let pos = self.next_usize(out.len() - 3);
                    let val = INTERESTING_U32[self.next_usize(INTERESTING_U32.len())].to_le_bytes();
                    out[pos..pos + 4].copy_from_slice(&val);
                }
                3 if !out.is_empty() => {
                    let new_len = self.next_usize(out.len());
                    out.truncate(new_len);
                }
                4 if out.len() < 8192 => {
                    let pos = self.next_usize(out.len() + 1);
                    let count = 1 + self.next_usize(16);
                    let fill = (self.next_u64() & 0xff) as u8;
                    out.splice(pos..pos, std::iter::repeat_n(fill, count));
                }
                5 if out.len() >= 2 => {
                    let start = self.next_usize(out.len());
                    let max_del = (out.len() - start).min(32);
                    let del = 1 + self.next_usize(max_del);
                    out.drain(start..start + del);
                }
                _ if !out.is_empty() && out.len() < 8192 => {
                    let start = self.next_usize(out.len());
                    let len = 1 + self.next_usize((out.len() - start).min(32));
                    let chunk = out[start..start + len].to_vec();
                    let insert_at = self.next_usize(out.len() + 1);
                    out.splice(insert_at..insert_at, chunk);
                }
                _ => {
                    out.push((self.next_u64() & 0xff) as u8);
                }
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Target 1: entry_codec
// ---------------------------------------------------------------------------

pub fn fuzz_entry_codec(bytes: &[u8]) {
    let decoded = Entry::decode(bytes);
    guided::record_result(100, &decoded);
    if let Ok(entry) = decoded {
        guided::record_count_bucket(101, entry.proposal.legs.len());
        guided::record_count_bucket(102, entry.proposal.unit_totals.len());
        let _ = guided::record_branch(103, entry.proposal.control.is_some());
        let _ = guided::record_branch(104, entry.proposal.base_totals.is_some());
        let _ = guided::record_branch(105, !entry.proposal.supersession.is_empty());
        let _ = guided::record_branch(106, entry.proposal.pending.is_some());
        let val = entry.proposal.validate();
        guided::record_result(107, &val);
        let _ = entry.proposal.proposal_digest();
        let cb = entry.proposal.canonical_bytes();
        guided::record_result(108, &cb);
        let enc = entry.encode();
        guided::record_result(109, &enc);
        if let Ok(reencoded) = enc {
            let redecoded =
                Entry::decode(&reencoded).expect("canonical Entry bytes must re-decode");
            assert_eq!(redecoded, entry, "Entry decode-encode-decode fixed point");
            let reencoded_twice = redecoded.encode().expect("re-decoded Entry must re-encode");
            assert_eq!(
                reencoded, reencoded_twice,
                "Entry canonical bytes idempotent"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Target 2: payload_decoders
// ---------------------------------------------------------------------------

pub fn fuzz_payload_decoders(bytes: &[u8]) {
    let r = Entry::decode(bytes);
    guided::record_result(200, &r);
    let r = UnitDefinition::decode(bytes);
    guided::record_result(201, &r);
    if let Ok(unit) = r
        && let Ok(re) = unit.canonical_bytes()
    {
        assert_eq!(UnitDefinition::decode(&re), Ok(unit));
    }
    let r = RedactedView::decode(bytes);
    guided::record_result_dbg(202, &r);
    if let Ok(view) = r
        && let Ok(re) = view.canonical_bytes()
    {
        assert_eq!(RedactedView::decode(&re), Ok(view));
    }
    let r = TransitionPlan::decode(bytes);
    guided::record_result_dbg(203, &r);
    if let Ok(plan) = r
        && let Ok(re) = plan.encode()
    {
        assert_eq!(TransitionPlan::decode(&re), Ok(plan));
    }
    let r = RunBody::decode(bytes);
    guided::record_result_dbg(204, &r);
    if let Ok(body) = r
        && let Ok(re) = body.canonical_bytes()
    {
        assert_eq!(RunBody::decode(&re).expect("re-decode RunBody"), body);
    }
    let r = PostIntent::decode(bytes);
    guided::record_result_dbg(205, &r);
    if let Ok(intent) = r
        && let Ok(re) = intent.canonical_bytes()
    {
        assert_eq!(
            PostIntent::decode(&re).expect("re-decode PostIntent"),
            intent
        );
    }
    let r = PlanCertificate::decode(bytes);
    guided::record_result_dbg(206, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(
            PlanCertificate::decode(&re).expect("re-decode PlanCertificate"),
            cert
        );
    }
    let r = PostPlan::decode(bytes);
    guided::record_result_dbg(207, &r);
    if let Ok(plan) = r
        && let Ok(re) = plan.canonical_bytes()
    {
        assert_eq!(PostPlan::decode(&re).expect("re-decode PostPlan"), plan);
    }
    let r = ReportCertificate::decode(bytes);
    guided::record_result_dbg(208, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(ReportCertificate::decode(&re), Ok(cert));
    }
    let r = SummaryCertificate::decode(bytes);
    guided::record_result_dbg(209, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(SummaryCertificate::decode(&re), Ok(cert));
    }
    let r = fa::QueryCertificate::decode(bytes);
    guided::record_result_dbg(210, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(fa::QueryCertificate::decode(&re), Ok(cert));
    }
    let r = RollForwardCertificate::decode(bytes);
    guided::record_result_dbg(211, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(RollForwardCertificate::decode(&re), Ok(cert));
    }
    let r = AgingCertificate::decode(bytes);
    guided::record_result_dbg(212, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(AgingCertificate::decode(&re), Ok(cert));
    }
    let r = AgingReconciliationCertificate::decode(bytes);
    guided::record_result_dbg(213, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(AgingReconciliationCertificate::decode(&re), Ok(cert));
    }
    let r = CashFlowCertificate::decode(bytes);
    guided::record_result_dbg(214, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(CashFlowCertificate::decode(&re), Ok(cert));
    }
    let r = IndirectCashFlowCertificate::decode(bytes);
    guided::record_result_dbg(215, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(IndirectCashFlowCertificate::decode(&re), Ok(cert));
    }
    let r = StatementDiffCertificate::decode(bytes);
    guided::record_result_dbg(216, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(StatementDiffCertificate::decode(&re), Ok(cert));
    }
    let r = ScenarioDiffCertificate::decode(bytes);
    guided::record_result_dbg(217, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(ScenarioDiffCertificate::decode(&re), Ok(cert));
    }
    let r = AllocationReview::decode(bytes);
    guided::record_result_dbg(218, &r);
    if let Ok(review) = r
        && let Ok(re) = review.canonical_bytes()
    {
        assert_eq!(
            AllocationReview::decode(&re).expect("re-decode AllocationReview"),
            review
        );
    }
    let r = BalanceAllocationReview::decode(bytes);
    guided::record_result_dbg(219, &r);
    if let Ok(review) = r
        && let Ok(re) = review.canonical_bytes()
    {
        assert_eq!(
            BalanceAllocationReview::decode(&re).expect("re-decode BalanceAllocationReview"),
            review
        );
    }
    let r = SettlementReview::decode(bytes);
    guided::record_result_dbg(220, &r);
    if let Ok(review) = r
        && let Ok(re) = review.canonical_bytes()
    {
        assert_eq!(
            SettlementReview::decode(&re).expect("re-decode SettlementReview"),
            review
        );
    }
    let r = SettlementGroupReview::decode(bytes);
    guided::record_result_dbg(221, &r);
    if let Ok(review) = r
        && let Ok(re) = review.canonical_bytes()
    {
        assert_eq!(
            SettlementGroupReview::decode(&re).expect("re-decode SettlementGroupReview"),
            review
        );
    }
}

// ---------------------------------------------------------------------------
// Target 3: notary_state_and_proofs
// ---------------------------------------------------------------------------

pub fn fuzz_notary_state_and_proofs(bytes: &[u8]) {
    let r = AccumulatorState::decode(bytes);
    guided::record_result_dbg(300, &r);
    if let Ok(state) = r
        && let Ok(re) = state.canonical_bytes()
    {
        assert_eq!(AccumulatorState::decode(&re), Ok(state));
    }
    let r = TransparencyCheckpoint::decode(bytes);
    guided::record_result_dbg(301, &r);
    if let Ok(cp) = r
        && let Ok(re) = cp.canonical_bytes()
    {
        assert_eq!(TransparencyCheckpoint::decode(&re), Ok(cp));
    }
    let r = ProductionReceipt::decode(bytes);
    guided::record_result(302, &r);
    if let Ok(receipt) = r
        && let Ok(re) = receipt.canonical_bytes()
    {
        assert_eq!(ProductionReceipt::decode(&re), Ok(receipt));
    }
    let r = fa_verify::Checkpoint::decode(bytes);
    guided::record_result(303, &r);
    if let Ok(cp) = r {
        let re = cp.encode();
        assert_eq!(fa_verify::Checkpoint::decode(&re), Ok(cp));
    }
    guided::record_result(304, &fa_verify::LeafEnvelope::decode(bytes));
    guided::record_result(305, &fa_verify::verify_state(bytes));
}

// ---------------------------------------------------------------------------
// Target 4: fa_verify_inputs
// ---------------------------------------------------------------------------

pub fn fuzz_fa_verify_inputs(bytes: &[u8]) {
    let golden = golden_seeds();
    let trusted_keys = [golden.public_key];
    let trusted_cp = &golden.verify_checkpoint;
    let signed_cp = &golden.signed_checkpoint;

    guided::record_result(400, &fa_verify::verify_checkpoint(bytes, &trusted_keys));
    guided::record_result(401, &fa_verify::verify_state(bytes));
    guided::record_result(402, &fa_verify::verify_inclusion(bytes, trusted_cp));
    guided::record_result(
        403,
        &fa_verify::verify_consistency(bytes, trusted_cp, trusted_cp),
    );
    guided::record_result(404, &fa_verify::verify_prefix(bytes, trusted_cp));
    guided::record_result(405, &fa_verify::verify_balance(bytes, trusted_cp));
    guided::record_result(
        406,
        &fa_verify::verify_scope(bytes, signed_cp, &golden.scope_claim, None),
    );
    let b = fa_verify::verify_bundle(bytes, &trusted_keys, None);
    guided::record_result(407, &b);
    if let Ok(rep) = &b {
        let _ = guided::record_branch(408, rep.verified());
    }
    if bytes.len() >= 2 {
        let split = (bytes[0] as usize) % bytes.len();
        let (left, right) = bytes.split_at(split);
        guided::record_result(
            409,
            &fa_verify::verify_bundle(left, &trusted_keys, Some(right)),
        );
    }
    guided::record_result(
        410,
        &fa_verify::redaction::verify_view_for(bytes, &golden.scope_root, &[0]),
    );
    guided::record_result(
        411,
        &fa_verify::disclosure::verify(bytes, &[0], &golden.scope_root),
    );
}

/// fa-verify ads over untrusted text: the bundle and receipt are the golden,
/// authentic ones, so the Chart_of_Accounts, GL_Detail, Trial_Balance and
/// certificate readers and the proven-selection matcher are reached, not
/// only the bundle check.
pub fn fuzz_ads_extract(bytes: &[u8]) {
    let g = golden_seeds();
    let text = String::from_utf8_lossy(bytes);
    let keys = [g.public_key];
    let receipt = Some(g.receipt_bytes.as_slice());
    let judge = |site: u32, certificate: &str, chart: &str, gl: &str, tb: &str| {
        let res =
            fa_verify::ads::verify_ads(certificate, chart, gl, tb, &g.bundle_bytes, &keys, receipt);
        guided::record_result(site, &res);
        if let Ok(rep) = res {
            let _ = guided::record_branch(site + 10, rep.verified());
            guided::record_count_bucket(site + 20, rep.failures.len());
            for fail in rep.failures.iter().take(4) {
                guided::record_err_template(site + 30, fail);
            }
        }
    };
    let ads = &g.ads_package;
    let chart = ads.chart_of_accounts.as_str();
    judge(450, &ads.certificate_toml, chart, &text, &ads.trial_balance);
    judge(451, &ads.certificate_toml, chart, &ads.gl_detail, &text);
    judge(452, &text, chart, &ads.gl_detail, &ads.trial_balance);
    judge(
        453,
        &ads.certificate_toml,
        &text,
        &ads.gl_detail,
        &ads.trial_balance,
    );
}

/// fa-yrhb: the interop readers an importer or an export's recipient feeds
/// untrusted text (plan §16.8): the ADS package (the text in place of each
/// of its four files), SAF-T, CSV GL, Beancount, hledger, the NDJSON GL
/// stream, the XBRL instance, taxonomy schema and calculation linkbase,
/// Concordance DAT load files and the fwc Plaid `transactions_sync` bank
/// feed, without panic.
pub fn fuzz_interop_readers(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let text = text.as_ref();
    if let Ok(units) = fa_formats::UnitCatalog::embedded() {
        let golden = &golden_seeds().ads_package;
        for slot in 0..4u32 {
            let mut package = golden.clone();
            let file = match slot {
                0 => &mut package.chart_of_accounts,
                1 => &mut package.gl_detail,
                2 => &mut package.trial_balance,
                _ => &mut package.certificate_toml,
            };
            text.clone_into(file);
            guided::record_result(
                500 + slot,
                &fa_formats::ads::read_ads_package(&package, &units),
            );
        }
        guided::record_result(504, &fa_formats::saft::read_saft_xml(text, &units));
        guided::record_result(505, &fa_formats::csv_gl::read_csv_gl(text, &units));
        guided::record_result(506, &fa_formats::beancount::read_beancount(text, &units));
        guided::record_result(507, &fa_formats::beancount::read_hledger(text, &units));
        guided::record_result(
            508,
            &fa_formats::fwc::parse_fwc_plaid_transactions_sync(text, &units),
        );
    }
    guided::record_result(509, &fa_formats::csv_gl::verify_ndjson_gl_stream(text));
    guided::record_result(510, &fa_formats::xbrl::read_xbrl_instance_xml(text));
    guided::record_result(511, &fa_formats::xbrl::parse_xbrl_taxonomy_schema_xml(text));
    guided::record_result(
        512,
        &fa_formats::xbrl::parse_xbrl_calculation_linkbase_xml(text),
    );
    guided::record_result(513, &fa_formats::xbrl::verify_format_journal_xbrl_xml(text));
    guided::record_result(514, &fa_formats::load_file::parse_concordance_dat(text));
    guided::record_result(515, &fa_formats::xbrl::read_xbrl_filing(text));
    let csv_layout = fa_formats::xbrl::CsvFilingLayout {
        delimiter: ',',
        has_header: true,
        concept_col: 0,
        period_col: 1,
        unit_col: Some(2),
        value_col: 3,
        decimals_col: Some(4),
        scale_col: Some(5),
        sign_col: Some(6),
        dimension_cols: vec![("axis".into(), 7)],
    };
    guided::record_result(516, &fa_formats::xbrl::read_csv_filing(text, &csv_layout));
}

// ---------------------------------------------------------------------------
// Target 5: registry_toml
// ---------------------------------------------------------------------------

pub fn fuzz_registry_toml(bytes: &[u8]) {
    let cow = String::from_utf8_lossy(bytes);
    let text = cow.as_ref();
    guided::record_result(550, &fa_registry::toml::parse(text));
    if let Ok(classes) = EntryClasses::embedded() {
        guided::record_result(551, &Admissibility::parse(&classes, text));
        guided::record_result(552, &EvidencePolicy::from_text(text, &classes));
        if let Ok(adm) = Admissibility::embedded(&classes) {
            guided::record_result(553, &SodPolicy::parse(text, &classes, &adm));
        }
    }
    guided::record_result(
        554,
        &fa_registry::reason_codes::ReasonCodes::from_text(text),
    );
    if let Ok(exits) = ExitCodes::embedded() {
        guided::record_result(
            555,
            &fa_registry::refusal_catalog::RefusalCatalog::from_text(text, &exits),
        );
    }
    if let Ok(policy) = EvidencePolicy::embedded() {
        guided::record_result(
            556,
            &fa_registry::redaction_contracts::RedactionContracts::from_text(text, &policy),
        );
    }
    guided::record_result(557, &fa_registry::procedures::Procedures::from_text(text));
    guided::record_result(558, &Topology::parse(text));
    if let (Ok(inv), Ok(refusals)) = (
        fa_registry::invariants::Invariants::embedded(),
        fa_registry::refusal_catalog::RefusalCatalog::embedded(),
    ) {
        guided::record_result(
            559,
            &fa_registry::threat_model::ThreatModel::parse(text, &inv, &refusals),
        );
        guided::record_result(
            560,
            &fa_registry::mutants::MutantLedger::parse(text, &inv, &refusals),
        );
    }
    guided::record_result(561, &fa_registry::invariants::Invariants::parse(text));
    guided::record_result(562, &fa_cli::verbs::Registry::parse(text));
}

// ---------------------------------------------------------------------------
// Target 6: cli_args
// ---------------------------------------------------------------------------

pub fn argv_from_bytes(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    if text.contains('\0') {
        text.split('\0').map(str::to_string).collect()
    } else {
        let mut out = Vec::new();
        for tok in text.split_whitespace() {
            if tok == "\"\"" {
                out.push(String::new());
            } else {
                out.push(tok.to_string());
            }
        }
        out
    }
}

pub fn fuzz_cli_args(bytes: &[u8]) {
    let argv = argv_from_bytes(bytes);
    if let Ok(reg) = fa_cli::verbs::registry() {
        match fa_cli::args::parse(&argv, &reg.value_flags(), &reg.switches()) {
            Ok(parsed) => {
                guided::record_loc(600, 1);
                guided::record_count_bucket(601, parsed.positional.len());
                guided::record_count_bucket(602, parsed.flags.len());
                guided::record_count_bucket(603, parsed.switches.len());
            }
            Err(err) => guided::record_err_template(600, &err.message),
        }
    }
    match fa_cli::cli::parse_cli_invocation(&argv) {
        Ok(parsed) => {
            guided::record_loc(604, 1);
            guided::record_count_bucket(605, parsed.positional.len());
        }
        Err(err) => guided::record_err_template(604, &err.message),
    }
}

/// fa-yrhb: the daemon wire, which `fad` reads from its socket before any
/// admission. Three parsers are driven without panic: the length-prefixed
/// frame decoder (fed in two pieces, split where the first byte says), the
/// canonical-JSON check, and the request and response decoders. Every frame
/// payload, and the input itself, is tried as a payload. A decoded request or
/// response survives re-encoding unchanged, and any payload `encode` frames
/// comes back out of a decoder exactly.
pub fn fuzz_daemon_wire(bytes: &[u8]) {
    use fa_cli::wire::{Decoder, Request, Response, canonical, encode};
    let Ok(reg) = fa_cli::verbs::registry() else {
        return;
    };
    let (max, protocol) = (reg.daemon.max_frame_bytes, reg.daemon.protocol);
    let drain = |decoder: &mut Decoder, frames: &mut Vec<Vec<u8>>| loop {
        match decoder.next_frame() {
            Ok(Some(frame)) => {
                guided::record_loc(650, 1);
                frames.push(frame);
            }
            Ok(None) => {
                guided::record_loc(650, 0);
                break;
            }
            Err(err) => {
                guided::record_err_template(650, &err.to_string());
                break;
            }
        }
    };
    let split = bytes
        .first()
        .map_or(0, |b| usize::from(*b) % bytes.len().max(1));
    let mut decoder = Decoder::new(max);
    let mut frames = Vec::new();
    decoder.push(&bytes[..split]);
    drain(&mut decoder, &mut frames);
    decoder.push(&bytes[split..]);
    drain(&mut decoder, &mut frames);
    guided::record_result(651, &decoder.finish());
    guided::record_count_bucket(652, frames.len());
    for payload in frames.iter().map(Vec::as_slice).chain([bytes]) {
        let can = canonical(payload);
        guided::record_result(653, &can);
        let Ok(value) = can else {
            continue;
        };
        let req = Request::from_json(&value, protocol);
        guided::record_result(654, &req);
        if let Ok(request) = req {
            let again = canonical(request.to_json(protocol).render().as_bytes())
                .and_then(|v| Request::from_json(&v, protocol));
            assert_eq!(again, Ok(request), "a request re-encodes without loss");
        }
        let resp = Response::from_json(&value, protocol);
        guided::record_result(655, &resp);
        if let Ok(response) = resp {
            let again = canonical(response.to_json(protocol).render().as_bytes())
                .and_then(|v| Response::from_json(&v, protocol));
            assert_eq!(again, Ok(response), "a response re-encodes without loss");
        }
    }
    let enc = encode(bytes, max);
    guided::record_result(656, &enc);
    if let Ok(frame) = enc {
        let mut decoder = Decoder::new(max);
        decoder.push(&frame);
        assert_eq!(decoder.next_frame(), Ok(Some(bytes.to_vec())));
        assert_eq!(decoder.finish(), Ok(()));
    }
}

// ---------------------------------------------------------------------------
// Target 7: chart_import_json
// ---------------------------------------------------------------------------

pub fn fuzz_chart_import_json(bytes: &[u8]) {
    let cow = String::from_utf8_lossy(bytes);
    let text = cow.as_ref();
    let parsed_res = fa_verbs::json::parse(text);
    guided::record_result_dbg(700, &parsed_res);
    if let Ok(parsed) = parsed_res {
        let rendered = parsed.render();
        let reparsed =
            fa_verbs::json::parse(&rendered).expect("rendered Json must re-parse cleanly");
        let rendered_twice = reparsed.render();
        assert_eq!(
            rendered_twice, rendered,
            "Json canonical render-parse-render fixed point"
        );
        let reparsed_twice = fa_verbs::json::parse(&rendered_twice)
            .expect("canonical rendered Json must re-parse cleanly");
        assert_eq!(
            reparsed_twice, reparsed,
            "Canonical Json parse-render-parse fixed point"
        );
    }
    if let Ok(units) = UnitRegistry::embedded()
        && let Some(usd) = units.lookup("USD")
    {
        let specs = fa_cli::cli::parse_chart_specs("fuzz.json", text, usd, &units);
        guided::record_result_dbg(701, &specs);
        if let Ok(list) = specs {
            guided::record_count_bucket(702, list.len());
        }
    }
}

/// Target 8 (`fa-qm4t`, `fa-2ek`, `fa-waow`): Legacy GL export readers (QuickBooks IIF/CSV,
/// Xero CSV, NetSuite CSV, Generic GL CSV, Beancount ledger), `LegacyColumnMap` parser, and bank statement parsers
/// (ISO 20022 `camt.053`/`camt.052`, BAI2, OFX/QBO, CSV, SWIFT MT940) on arbitrary bytes.
pub fn fuzz_legacy_gl_formats(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    guided::record_result(750, &fa_formats::legacy::LegacyColumnMap::parse_toml(&text));
    if let Ok(units) = fa_formats::UnitCatalog::embedded() {
        let mut map = fa_formats::legacy::AccountMap::new(["1000", "2000", "3000", "4000", "5000"]);
        map.insert("Checking", "1000");
        map.insert("Opening Equity", "3000");
        guided::record_result(
            751,
            &fa_formats::legacy::parse_quickbooks_iif(&text, &units, &map, "USD"),
        );
        guided::record_result(
            752,
            &fa_formats::legacy::parse_quickbooks_csv(&text, &units, &map, "USD"),
        );
        guided::record_result(
            753,
            &fa_formats::legacy::parse_xero_csv(&text, &units, &map, "USD"),
        );
        guided::record_result(
            754,
            &fa_formats::legacy::parse_netsuite_csv(&text, &units, &map, "USD"),
        );
        guided::record_result(
            755,
            &fa_formats::legacy::parse_beancount_ledger(&text, &units, &map),
        );
        guided::record_result(
            756,
            &fa_formats::legacy::parse_hledger_journal(&text, &units, &map),
        );
        guided::record_result(757, &fa_formats::bank::parse_camt053(&text, &units));
        guided::record_result(758, &fa_formats::bank::parse_camt052(&text, &units));
        guided::record_result(759, &fa_formats::bank::parse_bai2(&text, &units));
        guided::record_result(760, &fa_formats::bank::parse_ofx_qbo(&text, &units));
        guided::record_result(761, &fa_formats::bank::parse_bank_csv(&text, &units));
        guided::record_result(762, &fa_formats::bank::parse_mt940(&text, &units));
    }
}

// ---------------------------------------------------------------------------
// Target 9: gql_profile
// ---------------------------------------------------------------------------

/// Target 9 (`fa-5c1`): `fa query`'s profile rewriter on arbitrary text. The
/// rewrite is deterministic, a refusal's offset lies inside the statement,
/// and a compiled native read carries the resolved sequence.
pub fn fuzz_gql_profile(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    let compiled = fa::compile_query(&text);
    assert_eq!(
        compiled,
        fa::compile_query(&text),
        "the profile rewrite is deterministic"
    );
    match compiled {
        Ok(profiled) => {
            guided::record_loc(800, 1);
            if let fa::QuerySelection::Native(native) = &profiled.selection {
                guided::record_loc(801, 1);
                let statement = native.statement(u64::MAX);
                assert!(
                    statement.contains(" FOR SYSTEM_TIME AS OF SEQ 18446744073709551615 "),
                    "the resolved sequence is written into the native read: {statement}"
                );
            } else {
                guided::record_loc(801, 2);
            }
        }
        Err(refusal) => {
            guided::record_err_template(800, &format!("{refusal:?}"));
            guided::record_count_bucket(802, refusal.at);
            assert!(
                refusal.at <= text.len(),
                "a refusal's offset lies inside the statement"
            );
            let _ = fa::profile_refusal(&refusal);
        }
    }
}

// ---------------------------------------------------------------------------
// Target 10: canon_source
// ---------------------------------------------------------------------------

/// Canon (plan §10.3, §16.8): the compiler on the input as rule source, and
/// the IR decoder on the raw bytes. A rule source either compiles or names a
/// line and column inside it; a compiled rule compiles to the same IR again,
/// and its IR decodes back to itself. Bytes the decoder accepts are exactly
/// canonical IR.
pub fn fuzz_canon_source(bytes: &[u8]) {
    let units = UnitRegistry::with_defaults();
    let text = String::from_utf8_lossy(bytes);
    match fa_canon::compile(&text, &units) {
        Ok(rule) => {
            guided::record_loc(850, 1);
            guided::record_count_bucket(851, rule.ir().len());
            let again =
                fa_canon::compile(&text, &units).expect("a rule that compiled compiles again");
            assert_eq!(again.ir(), rule.ir(), "compilation is deterministic");
            let decoded = fa_canon::CompiledRule::decode(rule.ir(), &units)
                .expect("a compiled rule's IR decodes");
            assert_eq!(decoded.ir(), rule.ir(), "IR decodes to itself");
            assert_eq!(decoded.ir_digest(), rule.ir_digest());
        }
        Err(error) => {
            guided::record_err_template(850, &error.to_string());
            guided::record_count_bucket(852, usize::try_from(error.line).unwrap_or(usize::MAX));
            // The lexer counts lines from 1 at each '\n'.
            let last_line = text.matches('\n').count() + 1;
            assert!(
                usize::try_from(error.line).is_ok_and(|line| line <= last_line),
                "a compile error names a line inside the source: {error:?}"
            );
        }
    }
    let ir = fa_canon::CompiledRule::decode(bytes, &units);
    guided::record_result(853, &ir);
    if let Ok(rule) = ir {
        assert_eq!(rule.ir(), bytes, "the decoder accepts only canonical IR");
    }
}

// ---------------------------------------------------------------------------
// Golden seed synthesis + checked-in corpus loader
// ---------------------------------------------------------------------------

struct GoldenSeeds {
    public_key: [u8; 32],
    verify_checkpoint: fa_verify::Checkpoint,
    signed_checkpoint: fa_verify::SignedCheckpoint,
    scope_claim: fa_verify::ScopeClaim,
    scope_root: [u8; 32],
    entry_bytes: Vec<u8>,
    payload_bytes: Vec<u8>,
    unit_bytes: Vec<u8>,
    plan_bytes: Vec<u8>,
    report_cert_bytes: Vec<u8>,
    scenario_diff_cert_bytes: Vec<u8>,
    state_bytes: Vec<u8>,
    checkpoint_bytes: Vec<u8>,
    receipt_bytes: Vec<u8>,
    inclusion_proof: Vec<u8>,
    prefix_proof: Vec<u8>,
    balance_proof: Vec<u8>,
    bundle_bytes: Vec<u8>,
    /// The ADS package `fa export ads --with-proofs` writes beside
    /// `bundle_bytes`: the same book at the bundle's state.
    ads_package: fa_formats::ads::AdsPackage,
    /// The same journal in every other interop format the book exports
    /// (SAF-T, CSV GL, Beancount, hledger, NDJSON GL stream, XBRL).
    interop_exports: Vec<Vec<u8>>,
}

fn golden_seeds() -> &'static GoldenSeeds {
    static GOLDEN: OnceLock<GoldenSeeds> = OnceLock::new();
    GOLDEN.get_or_init(build_golden_seeds)
}

fn build_golden_seeds() -> GoldenSeeds {
    let book_id = Id128([0x11; 16]);
    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let who = VId(1);
    let units = UnitRegistry::embedded().expect("embedded units");
    let usd = units.lookup("USD").expect("USD unit");
    let usd_unit = units.get(usd).expect("USD unit definition").clone();
    let date = DateDay::from_ymd(2026, 3, 15).expect("valid date");

    let unit_def = UnitDefinition {
        id: usd,
        unit: usd_unit,
    };
    let unit_bytes = unit_def.canonical_bytes().expect("unit bytes");

    // Build an in-memory book for authentic entry, plan, certificate, checkpoint, proof, and bundle bytes.
    let calendar = FiscalCalendar::monthly("fiscal", 1, 1).expect("monthly calendar");
    let spec = BookSpec {
        book_id,
        name: "Fuzz Golden Co".to_string(),
        base_unit: usd,
        calendar,
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let keys = BookKeys::for_development(7);
    let mut book =
        Book::create_memory(keys, spec, Entropy::deterministic(7)).expect("create memory book");
    let chart = vec![
        AccountSpec {
            code: "1000".to_string(),
            name: "Cash".to_string(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4000".to_string(),
            name: "Revenue".to_string(),
            account_type: 4,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    book.install_chart(
        &chart,
        who,
        date,
        b"golden-chart",
        &Capability::embedded(who, &["schema_change"]).expect("schema cap"),
    )
    .expect("install chart")
    .expect("chart admitted");
    book.create_periods(
        2026,
        who,
        &Capability::embedded(who, &["schema_change"]).expect("schema cap"),
    )
    .expect("create periods")
    .expect("period creation admitted");
    let close_cap = Capability::embedded(who, &["close"]).expect("close cap");
    book.transition_period(
        "FY2026-P03",
        PeriodTransition::Open,
        who,
        1,
        b"open-p03",
        &close_cap,
    )
    .expect("transition")
    .expect("open admitted");

    let source_doc = Document {
        book_id,
        kind: 1,
        mime: "text/plain".to_string(),
        grade: 3,
        retrieved_by: who,
        bytes: b"INVOICE: Golden seed sale USD 150.00".to_vec(),
    };
    book.add_document(&source_doc)
        .expect("add doc")
        .expect("doc admitted");

    let legs = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 15_000)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, 15_000)),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: None,
        description: book.seal_text("Golden seed sale").expect("seal text"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).expect("unit totals"),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"golden-seed-1".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: who,
        session_ref: None,
        evidence: vec![source_doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let post_cap = Capability::embedded(who, &["post"]).expect("post cap");
    let intent = PostIntent::new(proposal, Vec::new()).expect("valid PostIntent");
    let plan = book
        .plan(intent, &post_cap)
        .expect("plan")
        .expect("plan admitted");
    let plan_bytes = plan.canonical_bytes().expect("plan bytes");
    let posted = book
        .commit_plan(plan, &post_cap)
        .expect("commit_plan")
        .expect("commit admitted");
    let entry_vid = posted.entry_ref().vid;
    let read_cap = Capability::embedded(who, &["read"]).expect("read cap");
    let (entry, _) = book
        .read_entry(&read_cap, entry_vid)
        .expect("read_entry")
        .expect("read admitted")
        .expect("entry present");
    let payload_bytes = entry.proposal.canonical_bytes().expect("payload bytes");
    let entry_bytes = entry.encode().expect("entry bytes");

    // Also post a second entry via direct post_request to exercise multi-entry states
    let legs2 = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 5_000)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, 5_000)),
    ];
    let proposal2 = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: None,
        description: book.seal_text("Golden seed sale 2").expect("seal text"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs2).expect("unit totals"),
        legs: legs2,
        control: None,
        base_totals: None,
        idempotency_key: b"golden-seed-2".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([2; 32]),
            intent_kind: 1,
        },
        principal_ref: who,
        session_ref: None,
        evidence: vec![source_doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    book.post(PostRequest {
        proposal: proposal2,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: post_cap,
    })
    .expect("post 2")
    .expect("post 2 admitted");

    let read_cap = Capability::embedded(who, &["read"]).expect("read cap");
    let cert_tb = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Periods(vec!["FY2026-P03".to_string()]),
            None,
        )
        .expect("certify tb")
        .expect("certify admitted");
    let report_cert_bytes = cert_tb
        .certificate
        .canonical_bytes()
        .expect("encode report cert");

    // A scenario forked at the head with one counterfactual sale run in it,
    // and its certified diff (fa-k07b), before any checkpoint, proof or
    // bundle exists for its materialization to replay.
    let scenario_cap = Capability::embedded(who, &["post"]).expect("post cap");
    book.open_scenario(
        scenario_cap.clone(),
        "golden",
        fa_journal::ScenarioFork {
            at: None,
            from: None,
            assumptions: Vec::new(),
        },
        date,
        "Golden counterfactual",
    )
    .expect("open scenario")
    .expect("scenario admitted");
    let legs3 = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 2_500)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, 2_500)),
    ];
    let proposal3 = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: None,
        description: book
            .seal_text("Golden counterfactual sale")
            .expect("seal text"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs3).expect("unit totals"),
        legs: legs3,
        control: None,
        base_totals: None,
        idempotency_key: b"golden-scenario-1".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([3; 32]),
            intent_kind: 1,
        },
        principal_ref: who,
        session_ref: None,
        evidence: vec![source_doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    book.run_in_scenario(
        scenario_cap,
        "golden",
        PostIntent::new(proposal3, Vec::new()).expect("valid PostIntent"),
    )
    .expect("run in scenario")
    .expect("scenario run admitted");
    let scenario_diff_cert_bytes = book
        .certify_scenario_diff(
            who,
            &Capability::embedded(who, &["read", "produce"]).expect("produce cap"),
            "golden",
            &["FY2026-P03".to_string()],
            false,
        )
        .expect("certify scenario diff")
        .expect("scenario diff admitted")
        .certificate
        .canonical_bytes()
        .expect("encode scenario diff certificate");

    let witness_cap = Capability::embedded(who, &["witness"]).expect("witness cap");
    let checkpointed = book
        .checkpoint(who, &witness_cap)
        .expect("checkpoint")
        .expect("checkpoint admitted");
    let state_bytes = checkpointed.stored.bytes.clone();
    let checkpoint_bytes = checkpointed.checkpoint.bytes.clone();
    let statement: Statement = checkpointed.stored.state.statement();
    let verify_checkpoint = fa_verify::Checkpoint {
        book_id: statement.book_id.0,
        branch_id: statement.branch_id.0,
        through_seq: statement.through_seq.0,
        leaf_count: statement.leaf_count,
        root: statement.root,
    };
    let scope_root = checkpointed.checkpoint.checkpoint.body.scope_index_root;
    let public_key = book.checkpoint_public_key();
    let signed_checkpoint =
        fa_verify::verify_checkpoint(&checkpoint_bytes, &[public_key]).expect("valid signed cp");
    let scope_claim = fa_verify::ScopeClaim {
        account: cash.0,
        from: date.0,
        to: date.0,
    };

    let produce_cap = Capability::embedded(who, &["read", "produce"]).expect("produce cap");
    let inclusion_proof = book
        .export_proof(
            who,
            &produce_cap,
            ProofRequest {
                state: Some(checkpointed.stored.oid),
                kind: ProofKind::Inclusion {
                    entry: entry_vid,
                    with_record: true,
                },
            },
        )
        .expect("prove inclusion")
        .expect("inclusion admitted")
        .bytes;
    let prefix_proof = book
        .export_proof(
            who,
            &produce_cap,
            ProofRequest {
                state: Some(checkpointed.stored.oid),
                kind: ProofKind::Prefix,
            },
        )
        .expect("prove prefix")
        .expect("prefix admitted")
        .bytes;
    let balance_proof = book
        .export_proof(
            who,
            &produce_cap,
            ProofRequest {
                state: Some(checkpointed.stored.oid),
                kind: ProofKind::Balance {
                    account: cash,
                    unit: usd,
                    effective_through: Some(date),
                },
            },
        )
        .expect("prove balance")
        .expect("balance admitted")
        .bytes;
    let produced_bundle = book
        .produce_bundle(
            who,
            &produce_cap,
            None,
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: vec![BalanceRequest {
                    account: cash,
                    unit: usd.0,
                    effective_through: Some(date.0),
                }],
                inline_documents: false,
            },
        )
        .expect("produce bundle")
        .expect("bundle admitted")
        .expect("bundle produced");
    let through = produced_bundle
        .checkpoint
        .checkpoint
        .body
        .statement
        .through_seq;
    let journal = book
        .format_journal(&produce_cap, date, Some(through))
        .expect("golden interop selection")
        .expect("golden interop admitted");
    let ads_package = fa_formats::ads::write_ads_package(&journal).expect("golden ADS package");
    let interop_exports = vec![
        fa_formats::saft::write_saft_xml(&journal).expect("golden SAF-T"),
        fa_formats::csv_gl::write_csv_gl(&journal),
        fa_formats::beancount::write_beancount(&journal).expect("golden Beancount"),
        fa_formats::beancount::write_hledger(&journal).expect("golden hledger"),
        fa_formats::csv_gl::write_ndjson_gl_stream(&journal).expect("golden NDJSON stream"),
        fa_formats::xbrl::write_format_journal_xbrl_xml(&journal).expect("golden XBRL"),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect();
    let bundle_bytes = produced_bundle.bundle.bytes;
    let receipt_bytes = produced_bundle.receipt;

    GoldenSeeds {
        public_key,
        verify_checkpoint,
        signed_checkpoint,
        scope_claim,
        scope_root,
        entry_bytes,
        payload_bytes,
        unit_bytes,
        plan_bytes,
        report_cert_bytes,
        scenario_diff_cert_bytes,
        state_bytes,
        checkpoint_bytes,
        receipt_bytes,
        inclusion_proof,
        prefix_proof,
        balance_proof,
        bundle_bytes,
        ads_package,
        interop_exports,
    }
}

/// Directory containing checked-in seed corpora for `target_name`.
#[must_use]
pub fn corpus_dir(target_name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target_name)
}

/// Read all checked-in corpus files for `target_name`, sorted by filename,
/// plus synthesized canonical golden seeds for that target.
pub fn seeds_for_target(target_name: &str) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let dir = corpus_dir(target_name);
    if let Ok(read_dir) = std::fs::read_dir(&dir) {
        let mut paths: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();
        for path in paths {
            if let Ok(bytes) = std::fs::read(&path) {
                seeds.push(bytes);
            }
        }
    }
    let g = golden_seeds();
    match target_name {
        "entry_codec" => {
            seeds.push(g.entry_bytes.clone());
            seeds.push(g.payload_bytes.clone());
        }
        "payload_decoders" => {
            seeds.push(g.entry_bytes.clone());
            seeds.push(g.payload_bytes.clone());
            seeds.push(g.unit_bytes.clone());
            seeds.push(g.plan_bytes.clone());
            seeds.push(g.report_cert_bytes.clone());
            seeds.push(g.scenario_diff_cert_bytes.clone());
        }
        "notary_state_and_proofs" => {
            seeds.push(g.state_bytes.clone());
            seeds.push(g.checkpoint_bytes.clone());
            seeds.push(g.receipt_bytes.clone());
            seeds.push(g.verify_checkpoint.encode());
        }
        "fa_verify_inputs" => {
            seeds.push(g.checkpoint_bytes.clone());
            seeds.push(g.state_bytes.clone());
            seeds.push(g.inclusion_proof.clone());
            seeds.push(g.prefix_proof.clone());
            seeds.push(g.balance_proof.clone());
            seeds.push(g.bundle_bytes.clone());
        }
        "ads_extract" => {
            seeds.push(g.ads_package.gl_detail.clone().into_bytes());
            seeds.push(g.ads_package.trial_balance.clone().into_bytes());
            seeds.push(g.ads_package.certificate_toml.clone().into_bytes());
        }
        "interop_readers" => {
            seeds.push(g.ads_package.chart_of_accounts.clone().into_bytes());
            seeds.push(g.ads_package.gl_detail.clone().into_bytes());
            seeds.extend(g.interop_exports.iter().cloned());
            seeds.push(
                fa_formats::fwc::FIXTURE_FWC_PLAID_TRANSACTIONS_SYNC_JSON
                    .as_bytes()
                    .to_vec(),
            );
        }
        "registry_toml" => {
            seeds.push(include_bytes!("../../../registries/units.toml").to_vec());
            seeds.push(include_bytes!("../../../registries/entry_classes.toml").to_vec());
            seeds.push(include_bytes!("../../../registries/admissibility.toml").to_vec());
            seeds.push(include_bytes!("../../../registries/sod_policy.toml").to_vec());
            seeds.push(include_bytes!("../../../registries/verbs.toml").to_vec());
        }
        "daemon_wire" => {
            use fa_cli::wire::{Op, Request, Response, encode};
            if let Ok(reg) = fa_cli::verbs::registry() {
                let (max, protocol) = (reg.daemon.max_frame_bytes, reg.daemon.protocol);
                let request = Request {
                    op: Op::Run,
                    argv: ["tb", "--period", "FY2026-P03", "--json"]
                        .map(str::to_string)
                        .to_vec(),
                    cwd: Some("/tmp".into()),
                    stdin: Some(b"{}".to_vec()),
                    token: Some(vec![0xfa; 8]),
                    work_witness: false,
                    files: None,
                }
                .to_json(protocol)
                .render()
                .into_bytes();
                let response = Response {
                    op: Op::Run,
                    exit: 3,
                    stdout: "{\"event\":\"error\"}\n".into(),
                    stderr: "refused\n".into(),
                }
                .to_json(protocol)
                .render()
                .into_bytes();
                let mut stream = Vec::new();
                for payload in [&request, &response] {
                    if let Ok(frame) = encode(payload, max) {
                        stream.extend(frame);
                    }
                }
                seeds.extend([request, response, stream]);
            }
        }
        "cli_args" => {
            seeds.push(b"tb --period FY2026-P03 --book /tmp/b --json".to_vec());
            seeds.push(b"period reopen FY2026-P03 --to soft-closed --reason 1 --dry-run".to_vec());
            seeds.push(b"robot-docs schema balance_explained --json".to_vec());
        }
        "chart_import_json" => {
            seeds.push(
                br#"{"accounts":[{"code":"1000","name":"Cash","type":"Asset","leaf":true,"unit":"base"}]}"#
                    .to_vec(),
            );
        }
        "gql_profile" => {
            seeds.push(
                b"MATCH (l:Leg) RETURN l.unit_id, SUM(l.amount) AS total ORDER BY total".to_vec(),
            );
            seeds.push(
                b"MATCH (a:Account {name: 'O''Brien \"x\"'}) // note\nRETURN a.code AS `c``d` AS KNOWN AT 3"
                    .to_vec(),
            );
        }
        "legacy_gl_formats" => {
            seeds.push(
                b"!TRNS\tTRNSID\tTRNSTYPE\tDATE\tACCNT\tAMOUNT\tMEMO\n!SPL\tSPLID\tTRNSTYPE\tDATE\tACCNT\tAMOUNT\tMEMO\n!ENDTRNS\nTRNS\t1\tGENERAL JOURNAL\t2025-12-15\tChecking\t100.00\tSeed\nSPL\t2\tGENERAL JOURNAL\t2025-12-15\tOpening Equity\t-100.00\tSeed\nENDTRNS\n"
                    .to_vec(),
            );
            seeds.push(
                b"Transaction ID,Date,Account,Debit,Credit,Currency,Memo/Description\n1,2025-12-15,1000,100.00,,USD,Seed\n1,2025-12-15,3000,,100.00,USD,Seed\n"
                    .to_vec(),
            );
        }
        "bundle" => {
            seeds.push(g.bundle_bytes.clone());
            seeds.push(g.receipt_bytes.clone());
        }
        "certificate" => {
            seeds.push(g.report_cert_bytes.clone());
            seeds.push(g.scenario_diff_cert_bytes.clone());
            seeds.push(g.plan_bytes.clone());
        }
        _ => {}
    }
    seeds
}

/// Run a single target over its seed corpus and `mutations_per_seed`
/// deterministic PRNG mutations.
pub fn run_target_smoke(target: &FuzzTarget, mutations_per_seed: usize) -> (usize, usize) {
    let seeds = seeds_for_target(target.name);
    let mut rng = DetRng::new(
        target
            .name
            .bytes()
            .fold(0x517c_c1b7_2722_0a95u64, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u64::from(b))
            }),
    );
    let mut mutated_count = 0usize;
    for seed in &seeds {
        (target.run)(seed);
        for _ in 0..mutations_per_seed {
            let mutated = rng.mutate_bytes(seed);
            (target.run)(&mutated);
            mutated_count += 1;
        }
    }
    // Always include boundary empty and single-byte inputs.
    (target.run)(&[]);
    (target.run)(&[0x00]);
    (target.run)(&[0xff]);
    (seeds.len(), mutated_count)
}

/// Whether `run` panics on `input`.
fn panics(run: fn(&[u8]), input: &[u8]) -> bool {
    std::panic::catch_unwind(|| run(input)).is_err()
}

/// A panicking `input` reduced by delta debugging (ddmin over byte chunks,
/// down to single bytes) to a shorter input on which `run` still panics,
/// within `budget` runs of the target. `None` when `input` does not panic.
/// The result is a reproducer for triage, not a proof of minimality: it is
/// 1-minimal only when the budget lasts.
pub fn minimize_crash(run: fn(&[u8]), input: &[u8], budget: usize) -> Option<Vec<u8>> {
    if !panics(run, input) {
        return None;
    }
    let mut current = input.to_vec();
    let mut parts = 2usize;
    let mut runs = 1usize;
    while current.len() >= 2 && runs < budget {
        let chunk = current.len().div_ceil(parts);
        let mut reduced = false;
        let mut start = 0;
        while start < current.len() && runs < budget {
            let end = start.saturating_add(chunk).min(current.len());
            let mut candidate = current[..start].to_vec();
            candidate.extend_from_slice(&current[end..]);
            runs += 1;
            if panics(run, &candidate) {
                current = candidate;
                parts = parts.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
            start = end;
        }
        if !reduced {
            if parts >= current.len() {
                break;
            }
            parts = parts.saturating_mul(2).min(current.len());
        }
    }
    Some(current)
}

/// A panic a campaign found: the input that panicked and its minimized
/// reproducer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crash {
    pub target: &'static str,
    pub input: Vec<u8>,
    pub minimized: Vec<u8>,
}

/// [`run_target_smoke`] that catches a panic instead of propagating it: the
/// first panicking input is minimized within `minimize_budget` runs and
/// returned as a [`Crash`], so a campaign leaves a reproducer to replay.
pub fn run_target_campaign(
    target: &FuzzTarget,
    mutations_per_seed: usize,
    minimize_budget: usize,
) -> Result<(usize, usize), Crash> {
    let seeds = seeds_for_target(target.name);
    let mut rng = DetRng::new(
        target
            .name
            .bytes()
            .fold(0x517c_c1b7_2722_0a95u64, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u64::from(b))
            }),
    );
    let crash = |input: &[u8]| Crash {
        target: target.name,
        input: input.to_vec(),
        minimized: minimize_crash(target.run, input, minimize_budget)
            .unwrap_or_else(|| input.to_vec()),
    };
    let mut mutated_count = 0usize;
    for seed in &seeds {
        if panics(target.run, seed) {
            return Err(crash(seed));
        }
        for _ in 0..mutations_per_seed {
            let mutated = rng.mutate_bytes(seed);
            mutated_count += 1;
            if panics(target.run, &mutated) {
                return Err(crash(&mutated));
            }
        }
    }
    let boundaries: [&[u8]; 3] = [&[], &[0x00], &[0xff]];
    for boundary in boundaries {
        if panics(target.run, boundary) {
            return Err(crash(boundary));
        }
    }
    Ok((seeds.len(), mutated_count))
}

/// Run the smoke campaign across all registered [`LIVE_TARGETS`].
pub fn run_all_smoke(mutations_per_seed: usize) -> SmokeSummary {
    let mut corpus_inputs = 0usize;
    let mut mutated_inputs = 0usize;
    for target in LIVE_TARGETS {
        let (c, m) = run_target_smoke(target, mutations_per_seed);
        corpus_inputs += c;
        mutated_inputs += m;
    }
    SmokeSummary {
        targets_run: LIVE_TARGETS.len(),
        corpus_inputs,
        mutated_inputs,
    }
}

fn mcp_registries() -> &'static (
    fa_mcp::registry::McpRegistry,
    &'static fa_cli::verbs::Registry,
) {
    static CACHE: OnceLock<(
        fa_mcp::registry::McpRegistry,
        &'static fa_cli::verbs::Registry,
    )> = OnceLock::new();
    CACHE.get_or_init(|| {
        let reg = fa_cli::verbs::registry().expect("embedded verbs.toml");
        let mcp = fa_mcp::registry::McpRegistry::embedded().expect("embedded verbs.toml [mcp]");
        (mcp, reg)
    })
}

/// Fuzz target 14: MCP tool JSON argument envelope parser, forbidden-argument /
/// host-path safety gates, CLI argv translation, mistake detectors (including
/// floating-point rejection on real wire JSON), and wire round-trip without panic.
pub fn fuzz_mcp_args(bytes: &[u8]) {
    let (mcp, reg) = mcp_registries();
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= 4096 {
        let tokens = fa_mcp::registry::shell_split(&text);
        guided::record_count_bucket(901, tokens.len());
        let calls = mcp.calls_in_text(reg, &text);
        guided::record_count_bucket(902, calls.len());
    }
    let wire_opt = fa_mcp::dispatch::parse_wire_json(&text);
    guided::record_option(903, &wire_opt);
    let wire = match wire_opt {
        Some(v) => v,
        None => {
            let parsed = fa_cli::json::parse(&text);
            guided::record_result_dbg(904, &parsed);
            let Ok(parsed) = parsed else {
                return;
            };
            fa_mcp::dispatch::to_wire(&parsed)
        }
    };
    let from_w = fa_mcp::dispatch::from_wire(&wire);
    guided::record_option(905, &from_w);
    if let Some(cli_json) = from_w {
        let _ = fa_mcp::dispatch::to_wire(&cli_json);
    }
    guided::record_option(906, &fa_mcp::registry::forbidden_argument(&wire));
    guided::record_option(907, &fa_mcp::detect::floats(&wire));

    if !mcp.tools.is_empty() {
        let selector = usize::from(bytes.first().copied().unwrap_or(0)) % mcp.tools.len();
        let tool = &mcp.tools[selector];
        guided::record_option(908, &tool.forbidden_path_argument(&wire));
        guided::record_result_dbg(909, &tool.invocation(mcp, reg, &wire));
        guided::record_option(910, &fa_mcp::detect::instants(tool, &wire));
        guided::record_option(911, &fa_mcp::detect::placeholders(tool, &wire));
        if let Some(post_tool) = mcp.tool_by_wire("fa_post_post") {
            guided::record_option(912, &post_tool.forbidden_path_argument(&wire));
            guided::record_result_dbg(913, &post_tool.invocation(mcp, reg, &wire));
        }
    }
    if !fa_mcp::registry::MACROS.is_empty() {
        let idx = usize::from(bytes.get(1).copied().unwrap_or(0)) % fa_mcp::registry::MACROS.len();
        guided::record_option(
            914,
            &fa_mcp::registry::MACROS[idx].forbidden_path_argument(&wire),
        );
    }
}

/// Fuzz target 15: dedicated `.fab` evidence and report bundle container verifier
/// across standalone bundles, detached receipts, and recipient-pinned checkpoints.
pub fn fuzz_bundle(bytes: &[u8]) {
    let golden = golden_seeds();
    let keys = [golden.public_key];
    guided::record_result(950, &fa_verify::verify_bundle(bytes, &keys, None));
    guided::record_result(
        951,
        &fa_verify::verify_bundle(bytes, &keys, Some(&golden.receipt_bytes)),
    );
    guided::record_result(
        952,
        &fa_verify::verify_bundle(&golden.bundle_bytes, &keys, Some(bytes)),
    );
    guided::record_result(
        953,
        &fa_verify::report::verify_report(bytes, &keys, None, None),
    );
    guided::record_result(
        954,
        &fa_verify::report::verify_report(
            bytes,
            &keys,
            Some(&golden.verify_checkpoint),
            Some(&golden.receipt_bytes),
        ),
    );
    if bytes.len() >= 2 {
        let split = (bytes[0] as usize) % bytes.len();
        let (left, right) = bytes.split_at(split);
        guided::record_result(955, &fa_verify::verify_bundle(left, &keys, Some(right)));
        guided::record_result(
            956,
            &fa_verify::report::verify_report(left, &keys, None, Some(right)),
        );
    }
}

/// Fuzz target 16: dedicated canonical certificate decoder across all report,
/// plan, aging, cash-flow, roll-forward, statement-diff, and scenario-diff
/// certificate families, asserting decode-encode-decode fixed point without panic.
pub fn fuzz_certificate(bytes: &[u8]) {
    let golden = golden_seeds();
    let keys = [golden.public_key];
    let r = PlanCertificate::decode(bytes);
    guided::record_result_dbg(970, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(
            PlanCertificate::decode(&re).expect("re-decode PlanCertificate"),
            cert
        );
    }
    let r = ReportCertificate::decode(bytes);
    guided::record_result_dbg(971, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(ReportCertificate::decode(&re), Ok(cert));
    }
    let r = SummaryCertificate::decode(bytes);
    guided::record_result_dbg(972, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(SummaryCertificate::decode(&re), Ok(cert));
    }
    let r = fa::QueryCertificate::decode(bytes);
    guided::record_result_dbg(973, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(fa::QueryCertificate::decode(&re), Ok(cert));
    }
    let r = RollForwardCertificate::decode(bytes);
    guided::record_result_dbg(974, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(RollForwardCertificate::decode(&re), Ok(cert));
    }
    let r = AgingCertificate::decode(bytes);
    guided::record_result_dbg(975, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(AgingCertificate::decode(&re), Ok(cert));
    }
    let r = AgingReconciliationCertificate::decode(bytes);
    guided::record_result_dbg(976, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(AgingReconciliationCertificate::decode(&re), Ok(cert));
    }
    let r = CashFlowCertificate::decode(bytes);
    guided::record_result_dbg(977, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(CashFlowCertificate::decode(&re), Ok(cert));
    }
    let r = IndirectCashFlowCertificate::decode(bytes);
    guided::record_result_dbg(978, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(IndirectCashFlowCertificate::decode(&re), Ok(cert));
    }
    let r = StatementDiffCertificate::decode(bytes);
    guided::record_result_dbg(979, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(StatementDiffCertificate::decode(&re), Ok(cert));
    }
    let r = ScenarioDiffCertificate::decode(bytes);
    guided::record_result_dbg(980, &r);
    if let Ok(cert) = r
        && let Ok(re) = cert.canonical_bytes()
    {
        assert_eq!(ScenarioDiffCertificate::decode(&re), Ok(cert));
    }
    guided::record_result(
        981,
        &fa_verify::report::verify_report_expected(
            bytes,
            &keys,
            Some(&golden.verify_checkpoint),
            None,
            Some(&[0x55; 32]),
        ),
    );
}

/// Planted defect harness for `bundle`: panics on an unchecked prefix slice
/// when a mutated `.fab` bundle header (`u32(12) || "fa:bundle:v1"`) is
/// truncated below 48 bytes.
pub fn buggy_bundle_verifier_with_planted_header_unwrap(bytes: &[u8]) {
    const BUNDLE_WIRE_PREFIX: &[u8] = b"\x0c\x00\x00\x00fa:bundle:v1";
    if bytes.starts_with(BUNDLE_WIRE_PREFIX) && bytes.len() < 48 {
        let _ = bytes.get(0..48).unwrap();
    }
    fuzz_bundle(bytes);
}

/// Planted defect harness for `certificate`: panics on an unchecked prefix
/// slice when a mutated `fa:report-certificate:` payload is truncated below
/// 64 bytes.
pub fn buggy_certificate_decoder_with_planted_header_unwrap(bytes: &[u8]) {
    if bytes.starts_with(b"fa:report-certificate:") && bytes.len() < 64 {
        let _ = bytes.get(0..64).unwrap();
    }
    fuzz_certificate(bytes);
}

/// Planted defect harness for `mcp_args`: panics if a forbidden authority
/// argument (`grant` / `yes` / `book`) slips through JSON parsing.
pub fn buggy_mcp_args_with_planted_forbidden_panic(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    if let Some(wire) = fa_mcp::dispatch::parse_wire_json(&text) {
        assert!(
            fa_mcp::registry::forbidden_argument(&wire).is_none(),
            "planted panic on forbidden MCP authority argument"
        );
    }
    fuzz_mcp_args(bytes);
}

// ---------------------------------------------------------------------------
// Planted defect harnesses (falsifiability proof required by bead fa-tre)
// ---------------------------------------------------------------------------

/// A scratch copy of the entry header decoder with an injected `.unwrap()` on
/// a length-prefixed slice read (simulating an unchecked length field).
/// The `entry_codec` mutation campaign must catch this panic within the smoke
/// budget.
pub fn buggy_entry_decoder_with_planted_unwrap(bytes: &[u8]) {
    if bytes.len() >= 8 {
        let claimed_len = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let _slice: &[u8] = bytes.get(8..8usize.saturating_add(claimed_len)).unwrap();
    }
    fuzz_entry_codec(bytes);
}

/// A scratch CLI parser wrapper with a planted panic on an empty `--book ""`
/// flag value. The `cli_args` corpus + mutation campaign must catch this panic
/// within the smoke budget.
pub fn buggy_cli_parser_with_planted_empty_book_panic(bytes: &[u8]) {
    let argv = argv_from_bytes(bytes);
    if let Ok(reg) = fa_cli::verbs::registry()
        && let Ok(parsed) = fa_cli::args::parse(&argv, &reg.value_flags(), &reg.switches())
        && let Some(book_val) = parsed.flag("--book")
    {
        assert!(!book_val.is_empty(), "planted panic on empty --book \"\"");
    }
    fuzz_cli_args(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_live_target_has_checked_in_corpus_and_passes_smoke_campaign() {
        for target in LIVE_TARGETS {
            let dir = corpus_dir(target.name);
            assert!(
                dir.is_dir(),
                "missing checked-in corpus directory for target `{}` at {}",
                target.name,
                dir.display()
            );
            let files: Vec<_> = std::fs::read_dir(&dir)
                .expect("read corpus dir")
                .filter_map(Result::ok)
                .filter(|e| e.path().is_file())
                .collect();
            assert!(
                !files.is_empty(),
                "corpus directory for `{}` must contain at least one seed file",
                target.name
            );
            let (seeds, mutated) = run_target_smoke(target, 64);
            assert!(seeds >= files.len());
            assert!(mutated >= 64);
        }
    }

    /// The scenario diff seed is a real certificate, so mutations start
    /// from a decodable container; a truncated one is refused, never a panic.
    #[test]
    fn the_scenario_diff_seed_is_a_canonical_certificate() {
        let bytes = &golden_seeds().scenario_diff_cert_bytes;
        let cert = ScenarioDiffCertificate::decode(bytes).expect("a scenario diff certificate");
        assert_eq!(&cert.canonical_bytes().expect("encodes"), bytes);
        assert_eq!(cert.name(), "golden");
        assert_eq!(cert.intents().len(), 1);
        assert!(seeds_for_target("payload_decoders").contains(bytes));
        assert!(ScenarioDiffCertificate::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// The daemon-wire target starts from frames fad accepts: a canonical
    /// request, a canonical response, and both framed in one stream.
    #[test]
    fn the_daemon_wire_seeds_are_accepted_frames() {
        use fa_cli::wire::{Decoder, Request, Response, canonical};
        let reg = fa_cli::verbs::registry().expect("verbs.toml");
        let protocol = reg.daemon.protocol;
        // The checked-in corpus comes first; the three golden seeds last.
        let seeds = seeds_for_target("daemon_wire");
        let [request_bytes, response_bytes, stream] = &seeds[seeds.len().saturating_sub(3)..]
        else {
            panic!("three golden seeds after the corpus: {}", seeds.len());
        };
        let request = canonical(request_bytes).expect("a canonical request");
        assert!(Request::from_json(&request, protocol).is_ok());
        let response = canonical(response_bytes).expect("a canonical response");
        assert!(Response::from_json(&response, protocol).is_ok());
        let mut decoder = Decoder::new(reg.daemon.max_frame_bytes);
        decoder.push(stream);
        assert_eq!(decoder.next_frame(), Ok(Some(request_bytes.clone())));
        assert_eq!(decoder.next_frame(), Ok(Some(response_bytes.clone())));
        assert_eq!(decoder.finish(), Ok(()));
    }

    /// The ADS target starts from a package that verifies against the
    /// golden bundle, so its mutations reach the readers and the matcher.
    #[test]
    fn the_golden_ads_package_verifies_against_the_golden_bundle() {
        let g = golden_seeds();
        let ads = &g.ads_package;
        let report = fa_verify::ads::verify_ads(
            &ads.certificate_toml,
            &ads.chart_of_accounts,
            &ads.gl_detail,
            &ads.trial_balance,
            &g.bundle_bytes,
            &[g.public_key],
            Some(&g.receipt_bytes),
        )
        .expect("a well-formed bundle");
        assert!(report.verified(), "{:?}", report.failures);
        assert!(report.entries >= 1 && report.tb_rows >= 1, "{report:?}");
        assert!(
            report.chart_rows.is_some_and(|rows| rows >= 1),
            "{report:?}"
        );
        assert!(seeds_for_target("ads_extract").contains(&ads.gl_detail.clone().into_bytes()));
        // Every interop seed is the golden journal itself, read back.
        let units = fa_formats::UnitCatalog::embedded().expect("units");
        fa_formats::ads::read_ads_package(ads, &units).expect("the golden ADS package reads");
        let text = |i: usize| std::str::from_utf8(&g.interop_exports[i]).expect("UTF-8 export");
        fa_formats::saft::read_saft_xml(text(0), &units).expect("golden SAF-T reads");
        fa_formats::csv_gl::read_csv_gl(text(1), &units).expect("golden CSV GL reads");
        fa_formats::beancount::read_beancount(text(2), &units).expect("golden Beancount reads");
        fa_formats::beancount::read_hledger(text(3), &units).expect("golden hledger reads");
        fa_formats::csv_gl::verify_ndjson_gl_stream(text(4)).expect("golden NDJSON verifies");
        fa_formats::xbrl::verify_format_journal_xbrl_xml(text(5)).expect("golden XBRL verifies");
        assert_eq!(g.interop_exports.len(), 6);
        // The bank-feed seed is a payload the Plaid reader accepts, so its
        // mutations start inside the parser rather than at its first check.
        let plaid = fa_formats::fwc::FIXTURE_FWC_PLAID_TRANSACTIONS_SYNC_JSON;
        assert!(seeds_for_target("interop_readers").contains(&plaid.as_bytes().to_vec()));
        let feed = fa_formats::fwc::parse_fwc_plaid_transactions_sync(plaid, &units)
            .expect("the Plaid fixture parses");
        assert_eq!(feed.extract.lines.len(), 2);
    }

    /// The canon_source seeds are rules that compile, so the target's
    /// determinism and IR round-trip assertions run on them; each one's IR
    /// is accepted by the decoder path, and one appended byte is refused.
    #[test]
    fn canon_seeds_compile_and_their_ir_round_trips() {
        let units = UnitRegistry::with_defaults();
        let seeds = seeds_for_target("canon_source");
        assert_eq!(seeds.len(), 4);
        for seed in &seeds {
            let text = core::str::from_utf8(seed).expect("seed rules are UTF-8");
            let rule =
                fa_canon::compile(text, &units).unwrap_or_else(|e| panic!("{e:?} in\n{text}"));
            fuzz_canon_source(seed);
            fuzz_canon_source(rule.ir());
            let mut padded = rule.ir().to_vec();
            padded.push(0);
            assert!(
                fa_canon::CompiledRule::decode(&padded, &units).is_err(),
                "trailing bytes are not canonical IR"
            );
        }
    }

    #[test]
    fn dormant_targets_name_their_activating_beads() {
        assert_eq!(LIVE_TARGETS.len(), 16);
        assert!(DORMANT_TARGETS.is_empty());
        for d in DORMANT_TARGETS {
            assert!(!d.name.is_empty());
            assert!(d.activating_bead.starts_with("fa-"));
            assert!(!d.description.is_empty());
        }
    }

    #[test]
    fn mcp_args_seeds_exercise_float_and_authority_detectors() {
        let seeds = seeds_for_target("mcp_args");
        let mut saw_float = false;
        let mut saw_forbidden = false;
        for seed in &seeds {
            if let Ok(text) = core::str::from_utf8(seed)
                && let Some(wire) = fa_mcp::dispatch::parse_wire_json(text)
            {
                if fa_mcp::detect::floats(&wire).is_some() {
                    saw_float = true;
                }
                if fa_mcp::registry::forbidden_argument(&wire).is_some() {
                    saw_forbidden = true;
                }
            }
        }
        assert!(
            saw_float,
            "mcp_args corpus must reach fa_mcp::detect::floats"
        );
        assert!(
            saw_forbidden,
            "mcp_args corpus must reach fa_mcp::registry::forbidden_argument"
        );
    }

    #[test]
    fn planted_panics_on_bundle_and_certificate_are_caught_within_smoke_budget() {
        for (target, harness) in [
            (
                "bundle",
                buggy_bundle_verifier_with_planted_header_unwrap as fn(&[u8]),
            ),
            (
                "certificate",
                buggy_certificate_decoder_with_planted_header_unwrap as fn(&[u8]),
            ),
        ] {
            let seeds = seeds_for_target(target);
            // Prove the unmutated corpus + golden seeds do not trivially trip the
            // planted truncation panic: the mutator itself must discover it.
            for seed in &seeds {
                assert!(
                    std::panic::catch_unwind(|| harness(seed)).is_ok(),
                    "unmutated {target} seed must not trivially trigger planted truncation panic"
                );
            }
            let mut rng = DetRng::new(0x000f_a77e_0004);
            let mut caught = false;
            'outer: for seed in &seeds {
                for _ in 0..256 {
                    let mutated = rng.mutate_bytes(seed);
                    if std::panic::catch_unwind(|| harness(&mutated)).is_err() {
                        caught = true;
                        break 'outer;
                    }
                }
            }
            assert!(
                caught,
                "{target} mutator campaign must catch planted truncation panic"
            );
        }
    }

    #[test]
    fn planted_panic_on_forbidden_mcp_grant_is_caught_within_smoke_budget() {
        let seeds = seeds_for_target("mcp_args");
        let mut rng = DetRng::new(0x000f_a77e_0003);
        let mut caught = false;
        'outer: for seed in &seeds {
            if std::panic::catch_unwind(|| buggy_mcp_args_with_planted_forbidden_panic(seed))
                .is_err()
            {
                caught = true;
                break;
            }
            for _ in 0..64 {
                let mutated = rng.mutate_bytes(seed);
                if std::panic::catch_unwind(|| {
                    buggy_mcp_args_with_planted_forbidden_panic(&mutated)
                })
                .is_err()
                {
                    caught = true;
                    break 'outer;
                }
            }
        }
        assert!(
            caught,
            "mcp_args smoke campaign must catch a planted panic on forbidden authority arguments"
        );
    }

    #[test]
    fn planted_unwrap_on_entry_length_field_is_caught_within_smoke_budget() {
        let seeds = seeds_for_target("entry_codec");
        let mut rng = DetRng::new(0x000f_a77e_0001);
        let mut caught = false;
        'outer: for seed in &seeds {
            if std::panic::catch_unwind(|| buggy_entry_decoder_with_planted_unwrap(seed)).is_err() {
                caught = true;
                break;
            }
            for _ in 0..64 {
                let mutated = rng.mutate_bytes(seed);
                if std::panic::catch_unwind(|| buggy_entry_decoder_with_planted_unwrap(&mutated))
                    .is_err()
                {
                    caught = true;
                    break 'outer;
                }
            }
        }
        assert!(
            caught,
            "entry_codec smoke campaign must catch an injected unwrap() on a length field"
        );
    }

    /// fa-yrhb crash minimization: a campaign over the planted entry-decoder
    /// bug returns a reproducer, ddmin shrinks it to exactly the eight bytes
    /// the bug needs (a length field at bytes 4..8 that overruns the rest),
    /// and the minimized input still panics. A clean input is not a crash,
    /// and a live target's campaign comes back clean.
    #[test]
    fn a_planted_crash_minimizes_to_the_eight_bytes_that_trigger_it() {
        let planted = FuzzTarget {
            name: "entry_codec",
            description: "planted unwrap on a length field",
            run: buggy_entry_decoder_with_planted_unwrap,
        };
        let crash = run_target_campaign(&planted, 64, 4096).expect_err("the planted bug is found");
        assert_eq!(crash.target, "entry_codec");
        assert!(crash.minimized.len() <= crash.input.len());
        assert_eq!(crash.minimized.len(), 8, "{:?}", crash.minimized);
        assert!(panics(
            buggy_entry_decoder_with_planted_unwrap,
            &crash.minimized
        ));
        assert_eq!(minimize_crash(fuzz_entry_codec, &[0u8; 4], 64), None);
        let cli = LIVE_TARGETS
            .iter()
            .find(|t| t.name == "cli_args")
            .expect("cli_args is live");
        assert!(run_target_campaign(cli, 4, 64).is_ok());
    }

    #[test]
    fn planted_panic_on_empty_book_flag_in_cli_parser_is_caught_within_smoke_budget() {
        let seeds = seeds_for_target("cli_args");
        let mut rng = DetRng::new(0x000f_a77e_0002);
        let mut caught = false;
        'outer: for seed in &seeds {
            if std::panic::catch_unwind(|| buggy_cli_parser_with_planted_empty_book_panic(seed))
                .is_err()
            {
                caught = true;
                break;
            }
            for _ in 0..64 {
                let mutated = rng.mutate_bytes(seed);
                if std::panic::catch_unwind(|| {
                    buggy_cli_parser_with_planted_empty_book_panic(&mutated)
                })
                .is_err()
                {
                    caught = true;
                    break 'outer;
                }
            }
        }
        assert!(
            caught,
            "cli_args smoke campaign must catch a planted panic on --book \"\""
        );
    }

    /// fa-yrhb (2026-12-22 requirement 2): for every decoder target that reads
    /// outside input, the coverage-guided retained corpus covers strictly more
    /// edges than its seed corpus alone, verified by independent replay; and
    /// two distinct garbage inputs hitting the same check produce identical
    /// edges (anti-tautology check).
    #[test]
    fn the_retained_corpus_covers_more_edges_than_its_seeds() {
        // Anti-tautology: two distinct malformed inputs that fail at the exact
        // same check in `entry_codec` must produce identical edge traces.
        let e1 = guided::with_edge_trace(|| fuzz_entry_codec(b"\xde\xad\xbe\xef"));
        let e2 = guided::with_edge_trace(|| fuzz_entry_codec(b"\xca\xfe\xba\xbe"));
        assert!(!e1.is_empty(), "entry_codec must emit real edges");
        assert_eq!(
            e1, e2,
            "distinct garbage inputs failing at the same check must emit identical edges"
        );

        let budget = guided::FuzzBudget::for_target_smoke(0xfa_2026_1222);
        for target in LIVE_TARGETS {
            let seeds = seeds_for_target(target.name);
            let seed_edges = guided::measure_corpus_edges(target.run, &seeds);
            let outcome = guided::run_target_guided(target, &budget);
            assert!(
                outcome.crash.is_none(),
                "live target `{}` unexpectedly crashed during guided campaign",
                target.name
            );
            let retained_edges = guided::measure_corpus_edges(target.run, &outcome.retained_corpus);
            assert_eq!(
                outcome.record.edges_before, seed_edges,
                "edges_before mismatch on `{}`",
                target.name
            );
            assert_eq!(
                outcome.record.edges_after, retained_edges,
                "edges_after mismatch on `{}`",
                target.name
            );
            assert!(
                retained_edges > seed_edges,
                "retained corpus for `{}` must cover strictly more edges than its seeds alone (before={seed_edges}, after={retained_edges}, execs={})",
                target.name,
                outcome.record.executions
            );
            assert!(
                outcome.retained_corpus.len() > seeds.len(),
                "retained corpus for `{}` must retain newly discovered edge-expanding inputs",
                target.name
            );
        }
    }

    /// fa-yrhb (2026-12-22 requirement 1): every target writes a parseable run
    /// record naming edges covered before and after, corpus size, executions,
    /// elapsed seconds, budgets, and tool identity/version; malformed records
    /// are refused.
    #[test]
    fn each_target_writes_a_run_record_with_edges_before_and_after() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("fa-fuzz-records-{}-{nanos}", std::process::id()));
        // Every target has to use up its executions, however slow or crowded
        // the machine is; time and memory only stop a campaign that ran away.
        let budget = guided::FuzzBudget {
            max_seconds: 600,
            max_rss_bytes: 16 * guided::DEFAULT_MAX_RSS_BYTES,
            ..guided::FuzzBudget::for_target_smoke(0xfa_2026_9001)
        };
        let outcomes = guided::write_all_target_run_records(&dir, &budget)
            .expect("write all target run records");
        assert_eq!(outcomes.len(), LIVE_TARGETS.len());

        let summary_text =
            std::fs::read_to_string(dir.join("summary.jsonl")).expect("summary.jsonl");
        let summary_lines: Vec<&str> = summary_text.lines().collect();
        assert_eq!(summary_lines.len(), LIVE_TARGETS.len());

        for (target, line) in LIVE_TARGETS.iter().zip(&summary_lines) {
            let path = dir.join(format!("{}.toml", target.name));
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("missing record {}: {e}", path.display()));
            let rec = guided::FuzzRunRecord::parse_toml(&text)
                .unwrap_or_else(|e| panic!("invalid record for `{}`: {e}", target.name));
            assert_eq!(rec.target, target.name);
            assert_eq!(rec.tool, guided::TOOL_NAME);
            assert_eq!(rec.tool_version, guided::TOOL_VERSION);
            assert!(rec.seed_count >= 1);
            assert!(rec.corpus_size > rec.seed_count);
            assert!(rec.edges_before >= 1);
            assert!(rec.edges_after > rec.edges_before);
            assert!(rec.executions >= budget.max_executions, "{rec:?}");
            assert!(rec.max_seconds > 0);
            assert!(rec.max_rss_bytes > 0);
            assert_eq!(rec.status, "ok");
            assert!(
                line.contains("\"event\":\"fuzz_run_record\"")
                    && line.contains(&format!("\"target\":\"{}\"", target.name))
                    && line.contains(&format!("\"edges_before\":{}", rec.edges_before))
                    && line.contains(&format!("\"edges_after\":{}", rec.edges_after)),
                "{line}"
            );
        }

        // Planted negatives: inverted edge counts and missing fields are refused.
        let bad_edges = "target = \"entry_codec\"\ntool = \"fa-fuzz-guided\"\ntool_version = \"0.0.1\"\nseed_count = 2\ncorpus_size = 3\nedges_before = 10\nedges_after = 5\nexecutions = 100\nelapsed_ms = 50\nseconds = \"0.050\"\nmax_seconds = 10\nmax_rss_bytes = 1024\ncorpus_bytes = 10\nstatus = \"ok\"\n";
        assert!(guided::FuzzRunRecord::parse_toml(bad_edges).is_err());
        let missing_tool = "target = \"entry_codec\"\nseed_count = 1\ncorpus_size = 1\n";
        assert!(guided::FuzzRunRecord::parse_toml(missing_tool).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// fa-yrhb (2026-12-22 requirement 3): a planted multi-step decoder fault
    /// behind four independent byte gates is NOT reached by unguided random
    /// mutation within the budget, and IS reached (and minimized) by
    /// coverage-guided search under the exact same seed, mutator, and budget.
    #[test]
    fn guided_search_reaches_a_planted_fault_that_random_input_does_not() {
        let seeds = vec![vec![0u8; 8]];
        let budget = guided::FuzzBudget {
            max_executions: 15_000,
            max_seconds: 15,
            max_rss_bytes: guided::DEFAULT_MAX_RSS_BYTES,
            max_corpus_entries: 128,
            seed: 0x000f_a77e_2026_0007,
            minimize_budget: 2048,
        };

        let unguided = guided::run_unguided_campaign(
            "planted_multi_step",
            guided::planted_multi_step_framed_decoder,
            &seeds,
            &budget,
        );
        assert!(
            unguided.crash.is_none(),
            "unguided random search must not reach the 4-step fault in {} execs",
            budget.max_executions
        );
        assert_eq!(unguided.record.executions, budget.max_executions);

        let guided_res = guided::run_guided_campaign(
            "planted_multi_step",
            guided::planted_multi_step_framed_decoder,
            &seeds,
            &budget,
        );
        let crash = guided_res
            .crash
            .as_ref()
            .expect("coverage-guided search must reach the 4-step fault within budget");
        assert!(
            guided_res.record.executions < budget.max_executions,
            "guided search should hit the fault well before budget exhaustion ({})",
            guided_res.record.executions
        );
        assert!(
            guided_res.record.edges_after > guided_res.record.edges_before,
            "guided search must expand edges across intermediate gates (before={}, after={})",
            guided_res.record.edges_before,
            guided_res.record.edges_after
        );
        assert_eq!(guided_res.record.status, "crash");
        assert!(
            panics(guided::planted_multi_step_framed_decoder, &crash.minimized),
            "minimized crash reproducer must still trigger the planted fault"
        );
    }
}
