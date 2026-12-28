//! A complete-prefix comparison with independently encoded source reports and
//! hand-calculated expectations. Repaired certificate/output hashes do not
//! excuse a false historical source or bridge.
use super::*;

#[path = "statement_trace.rs"]
mod trace;

struct Fixture {
    records: Vec<Record>,
    before: VerifiedStatement,
    after: VerifiedStatement,
    before_source: Vec<u8>,
    after_source: Vec<u8>,
    after_bundle: Vec<u8>,
    anchor: SignedCheckpoint,
    claim: VerifiedStatementDiff,
}

fn certificate_bytes(bundle: &[u8]) -> &[u8] {
    let mut r = Reader::new(bundle);
    r.bytes(64, "format").unwrap();
    r.u16("major").unwrap();
    r.u16("minor").unwrap();
    r.bytes(MAX_REPORT_BUNDLE_BYTES, "certificate").unwrap()
}

fn replace_certificate(bundle: &[u8], certificate: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(bundle);
    r.bytes(64, "format").unwrap();
    let major = r.u16("major").unwrap();
    r.u16("minor").unwrap();
    r.bytes(MAX_REPORT_BUNDLE_BYTES, "certificate").unwrap();
    let suffix = &bundle[bundle.len() - r.remaining()..];
    let mut w = Writer::default();
    w.bytes(REPORT_BUNDLE_FORMAT)
        .u16(major)
        .u16(0)
        .bytes(certificate)
        .fixed(suffix);
    w.buf
}

fn mapping(w: &mut Writer, value: &StatementMapping) {
    w.u128(value.account)
        .bytes(value.code.as_bytes())
        .bytes(value.name.as_bytes())
        .u8(value.account_type)
        .u8(u8::from(value.is_leaf))
        .bytes(value.line_code.as_bytes());
}

fn bridge_output(claim: &VerifiedStatementDiff) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(b"fa:statement-diff:v1")
        .fixed(&BOOK)
        .fixed(&[0; 16])
        .u64(claim.before_known_at)
        .u64(claim.after_known_at)
        .fixed(&claim.before_digest)
        .fixed(&claim.after_digest)
        .fixed(&claim.before.definition_digest)
        .count(claim.before.columns.len());
    for column in &claim.before.columns {
        w.bytes(column.label.as_bytes()).count(column.periods.len());
        for period in &column.periods {
            w.bytes(period.as_bytes());
        }
        w.u8(u8::from(column.effective_from.is_some()));
        if let Some(day) = column.effective_from {
            w.i32(day);
        }
        w.i32(column.effective_through);
    }
    w.count(claim.lines.len());
    for line in &claim.lines {
        w.bytes(line.code.as_bytes())
            .bytes(line.label.as_bytes())
            .u32(line.unit);
        for amounts in [&line.before, &line.after, &line.delta] {
            w.count(amounts.len());
            for amount in amounts {
                w.i128(*amount);
            }
        }
    }
    w.count(claim.mapping_changes.len());
    for change in &claim.mapping_changes {
        w.u128(change.account);
        for value in [&change.before, &change.after] {
            w.u8(u8::from(value.is_some()));
            if let Some(value) = value {
                mapping(&mut w, value);
            }
        }
    }
    w.buf
}

fn outer(before: &[u8], after: &[u8], output: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut w = Writer::default();
    w.bytes(b"fa:statement-diff-certificate:v1")
        .u128(PRINCIPAL)
        .fixed(&[8; 32])
        .bytes(before)
        .bytes(after)
        .bytes(output);
    let pin = hash_parts(
        b"fa:statement-diff-certificate-digest:v1",
        &[&(w.buf.len() as u32).to_le_bytes(), &w.buf],
    );
    w.fixed(&pin);
    (w.buf, pin)
}

impl Fixture {
    fn bundle_with(
        &self,
        before: &[u8],
        after: &[u8],
        claim: &VerifiedStatementDiff,
    ) -> (Vec<u8>, [u8; 32]) {
        let (outer, pin) = outer(before, after, &bridge_output(claim));
        (replace_certificate(&self.after_bundle, &outer), pin)
    }

    fn bundle(&self) -> (Vec<u8>, [u8; 32]) {
        self.bundle_with(&self.before_source, &self.after_source, &self.claim)
    }

    fn check(&self, bytes: &[u8], pin: [u8; 32]) -> Result<VerifiedReport, ReportError> {
        verify_statement_fixture(bytes, self.anchor.clone(), pin)
    }

    fn source(&self, statement: &VerifiedStatement, known_at: u64) -> Vec<u8> {
        let activity = statement.kind == "IncomeStatement";
        let definition = definition(activity);
        let docs = registries();
        let (bundle, _, _) = pack_at(
            &self.records,
            &definition,
            &output_bytes(statement, &definition, known_at),
            &docs,
            closure(&docs),
            known_at,
        );
        certificate_bytes(&bundle).to_vec()
    }
}

fn fixture(activity: bool) -> Fixture {
    let mut records = history();
    // Add a new zero-balance expense account, then retire another zero-balance
    // leaf into a summary. Both affect complete mapping coverage, not money.
    let mut chart = Writer::default();
    chart
        .count(1)
        .bytes(b"5002")
        .bytes(b"New zero expense")
        .u8(5)
        .u8(0)
        .u8(1)
        .fixed(&0i64.to_le_bytes())
        .u8(0);
    records.push(record(
        17,
        11,
        0,
        b"new-zero-leaf",
        0,
        Some((1, &chart.buf)),
        None,
        None,
    ));
    let mut promotion = Writer::default();
    promotion.bytes(b"5001").i32(0);
    records.push(record(
        17,
        12,
        0,
        b"zero-leaf-to-summary",
        0,
        Some((4, &promotion.buf)),
        None,
        None,
    ));
    records.push(make(
        1,
        13,
        40,
        b"after-both-frontiers",
        &[("1000", true, 200), ("4000", false, 200)],
        None,
    ));
    let before = expected(activity);
    let mut after = before.clone();
    for line in &mut after.lines {
        if line.unit != 0 {
            continue;
        }
        // The only new money at the later frontier is the literal 9,999 sale
        // at sequence 10. Closing and both reversal descendants are already
        // on the earlier side; they never enter income-statement activity.
        line.amounts[0] = match line.code.as_str() {
            "revenue" => 11_233,
            "net_income" => 10_999,
            "assets" | "total_equity" | "liabilities_and_equity" => 11_499,
            "unclosed_revenue" => 10_233,
            "unclosed_earnings" => 9_999,
            _ => line.amounts[0],
        };
    }
    let retired = after
        .mappings
        .iter()
        .find(|m| m.code == "5001")
        .unwrap()
        .clone();
    after.mappings.retain(|m| m.code != "5001");
    let added = StatementMapping {
        account: account_id("5002"),
        code: "5002".into(),
        name: "New zero expense".into(),
        account_type: 5,
        is_leaf: true,
        line_code: if activity {
            "expense"
        } else {
            "unclosed_expense"
        }
        .into(),
    };
    after.mappings.push(added.clone());
    let definition = definition(activity);
    let before_output = output_bytes(&before, &definition, 9);
    let after_output = output_bytes(&after, &definition, 12);
    let docs = registries();
    let (before_bundle, _, _) = pack_at(
        &records,
        &definition,
        &before_output,
        &docs,
        closure(&docs),
        9,
    );
    let (after_bundle, anchor, _) = pack_at(
        &records,
        &definition,
        &after_output,
        &docs,
        closure(&docs),
        12,
    );
    let mut mapping_changes = vec![
        StatementMappingChange {
            account: retired.account,
            before: Some(retired),
            after: None,
        },
        StatementMappingChange {
            account: added.account,
            before: None,
            after: Some(added),
        },
    ];
    mapping_changes.sort_by_key(|change| change.account);
    let lines = before
        .lines
        .iter()
        .zip(&after.lines)
        .map(|(old, new)| StatementLineChange {
            code: old.code.clone(),
            label: old.label.clone(),
            unit: old.unit,
            before: old.amounts.clone(),
            after: new.amounts.clone(),
            delta: vec![
                if old.unit == 0
                    && matches!(
                        old.code.as_str(),
                        "revenue"
                            | "net_income"
                            | "assets"
                            | "total_equity"
                            | "liabilities_and_equity"
                            | "unclosed_revenue"
                            | "unclosed_earnings"
                    )
                {
                    9_999
                } else {
                    0
                },
                0,
            ],
        })
        .collect();
    Fixture {
        records,
        before: before.clone(),
        after: after.clone(),
        before_source: certificate_bytes(&before_bundle).to_vec(),
        after_source: certificate_bytes(&after_bundle).to_vec(),
        after_bundle,
        anchor,
        claim: VerifiedStatementDiff {
            custom: None,
            valuation: StatementDiffValuation::Native,
            before_known_at: 9,
            after_known_at: 12,
            before_digest: hash_parts(
                b"fa:statement-diff-source:v1",
                &[&(before_output.len() as u32).to_le_bytes(), &before_output],
            ),
            after_digest: hash_parts(
                b"fa:statement-diff-source:v1",
                &[&(after_output.len() as u32).to_le_bytes(), &after_output],
            ),
            before,
            after,
            lines,
            mapping_changes,
        },
    }
}

#[test]
fn historical_statement_bridges_recompute_both_sources_and_zero_mapping_changes() {
    for activity in [false, true] {
        let f = fixture(activity);
        let (bundle, pin) = f.bundle();
        let verified = f.check(&bundle, pin).unwrap();
        assert_eq!(verified.statement_diff, Some(f.claim.clone()));
        assert!(verified.statement.is_none());
        assert_eq!(verified.output, bridge_output(&f.claim));
        assert_eq!(verified.certificate_digest, pin);
        assert_eq!(verified.known_at, 12);
        assert_eq!(verified.checkpoint.checkpoint.through_seq, 13);
        assert_eq!(verified.checked_records, 13);
        assert_eq!(verified.unit_universe_source, "authenticated-registry");
        assert!(f.claim.lines.iter().all(|line| line.delta[1] == 0));
        assert_eq!(f.claim.mapping_changes.len(), 2);
        assert!(
            f.claim
                .lines
                .iter()
                .any(|line| line.unit == 12 && line.delta == [0, 0])
        );
    }
}

#[test]
fn resealed_false_earlier_or_later_statement_cannot_supply_a_bridge() {
    let f = fixture(true);
    for before in [true, false] {
        let mut false_statement = if before {
            f.before.clone()
        } else {
            f.after.clone()
        };
        false_statement.lines[0].amounts[0] += 1;
        let source = f.source(&false_statement, if before { 9 } else { 12 });
        let (bundle, pin) = f.bundle_with(
            if before { &source } else { &f.before_source },
            if before { &f.after_source } else { &source },
            &f.claim,
        );
        assert_eq!(
            f.check(&bundle, pin).unwrap_err().predicate,
            "report_recomputation"
        );
    }
}

#[test]
fn resealed_deltas_source_commitments_zero_rows_columns_and_mappings_are_checked() {
    let f = fixture(false);
    for mutation in 0..9 {
        let mut claim = f.claim.clone();
        match mutation {
            0 => claim.lines[0].delta[0] += 1,
            1 => claim.lines[0].before[0] += 1,
            2 => claim.lines[0].after[0] += 1,
            3 => claim.before_digest[0] ^= 1,
            4 => claim.after_digest[0] ^= 1,
            5 => claim.lines.retain(|line| line.unit != 12),
            6 => claim.before.columns.swap(0, 1),
            7 => claim.mapping_changes.clear(),
            8 => claim.mapping_changes.swap(0, 1),
            _ => unreachable!(),
        }
        let (bundle, pin) = f.bundle_with(&f.before_source, &f.after_source, &claim);
        assert_eq!(
            f.check(&bundle, pin).unwrap_err().predicate,
            "statement_diff_recomputation",
            "mutation {mutation} must be rejected even after replacing the outer pin"
        );
    }
}

#[test]
fn comparison_commitments_require_length_framed_model_domain_hashes() {
    let f = fixture(false);
    let (bundle, _) = f.bundle();
    let mut encoded = certificate_bytes(&bundle).to_vec();
    let end = encoded.len() - 32;
    let unframed = hash_parts(
        b"fa:statement-diff-certificate-digest:v1",
        &[&encoded[..end]],
    );
    encoded[end..].copy_from_slice(&unframed);
    assert_eq!(
        f.check(&replace_certificate(&bundle, &encoded), unframed)
            .unwrap_err()
            .predicate,
        "certificate_digest"
    );

    for before in [true, false] {
        let mut claim = f.claim.clone();
        let (statement, known_at) = if before {
            (&f.before, claim.before_known_at)
        } else {
            (&f.after, claim.after_known_at)
        };
        let output = output_bytes(statement, &definition(false), known_at);
        let unframed = hash_parts(b"fa:statement-diff-source:v1", &[&output]);
        if before {
            claim.before_digest = unframed;
        } else {
            claim.after_digest = unframed;
        }
        let (bundle, pin) = f.bundle_with(&f.before_source, &f.after_source, &claim);
        assert_eq!(
            f.check(&bundle, pin).unwrap_err().predicate,
            "statement_diff_recomputation"
        );
    }
}

#[test]
fn equal_frontier_empty_bridge_still_authenticates_complete_sources() {
    let f = fixture(true);
    let mut claim = f.claim.clone();
    claim.after_known_at = claim.before_known_at;
    claim.after = claim.before.clone();
    claim.after_digest = claim.before_digest;
    claim.mapping_changes.clear();
    for line in &mut claim.lines {
        line.after = line.before.clone();
        line.delta.fill(0);
    }
    let (bundle, pin) = f.bundle_with(&f.before_source, &f.before_source, &claim);
    let verified = f.check(&bundle, pin).unwrap();
    assert_eq!(verified.statement_diff.unwrap(), claim);

    let mut missing = claim;
    missing.lines.clear();
    let (bundle, pin) = f.bundle_with(&f.before_source, &f.before_source, &missing);
    assert_eq!(
        f.check(&bundle, pin).unwrap_err().predicate,
        "statement_diff_recomputation"
    );

    let mut false_statement = f.before.clone();
    false_statement.lines[0].amounts[0] += 7;
    let false_source = f.source(&false_statement, 9);
    let (bundle, pin) = f.bundle_with(&false_source, &false_source, &missing);
    assert_eq!(
        f.check(&bundle, pin).unwrap_err().predicate,
        "report_recomputation"
    );
}

#[test]
fn reversed_frontiers_cross_epoch_and_another_statement_question_are_refused() {
    let f = fixture(true);
    let (bundle, pin) = f.bundle_with(&f.after_source, &f.before_source, &f.claim);
    assert_eq!(
        f.check(&bundle, pin).unwrap_err().predicate,
        "statement_diff_selection"
    );

    let other = fixture(false);
    let (bundle, pin) = f.bundle_with(&f.before_source, &other.after_source, &f.claim);
    assert_eq!(
        f.check(&bundle, pin).unwrap_err().predicate,
        "statement_diff_selection"
    );

    let mut other_epoch = f.before_source.clone();
    let registry = closure(&registries());
    let at = other_epoch
        .windows(32)
        .position(|bytes| bytes == registry)
        .unwrap();
    other_epoch[at] ^= 1;
    let end = other_epoch.len() - 32;
    let digest = hash_parts(STATEMENT_CERTIFICATE_FORMAT, &[&other_epoch[..end]]);
    other_epoch[end..].copy_from_slice(&digest);
    let (bundle, pin) = f.bundle_with(&other_epoch, &f.after_source, &f.claim);
    assert_eq!(
        f.check(&bundle, pin).unwrap_err().predicate,
        "registry_closure"
    );
}

#[test]
fn a_statement_comparison_requires_its_outer_pin_complete_prefix_and_registry_profile() {
    let f = fixture(true);
    let (bundle, pin) = f.bundle();
    let after_pin = super::super::super::certificate(&f.after_source)
        .unwrap()
        .digest;
    assert_eq!(
        f.check(&bundle, after_pin).unwrap_err().predicate,
        "recipient_certificate"
    );
    assert_eq!(
        verify_fixture(&bundle, f.anchor.clone())
            .unwrap_err()
            .predicate,
        "report_input_authority"
    );

    let mut old_profile = bundle.clone();
    let major_offset = 4 + REPORT_BUNDLE_FORMAT.len();
    old_profile[major_offset..major_offset + 2].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        f.check(&old_profile, pin).unwrap_err().predicate,
        "registry_closure"
    );

    let mut corrupted = bundle.clone();
    let last = f.records.last().unwrap();
    let at = corrupted
        .windows(last.bytes.len())
        .position(|bytes| bytes == last.bytes)
        .unwrap();
    corrupted[at + 40] ^= 1;
    assert_eq!(
        f.check(&corrupted, pin).unwrap_err().predicate,
        "record_derivation"
    );
}

#[test]
fn statement_diff_refuses_functional_sources_recursive_wrappers_and_noncanonical_bytes() {
    let f = fixture(true);
    let (bundle, pin) = f.bundle();
    let encoded = certificate_bytes(&bundle);
    let functional = {
        let mut r = Reader::new(encoded);
        r.bytes(64, "format").unwrap();
        let rest = &encoded[encoded.len() - r.remaining()..];
        let mut w = Writer::default();
        w.bytes(b"fa:functional-statement-diff-certificate:v1")
            .fixed(rest);
        w.buf
    };
    assert_eq!(
        f.check(&replace_certificate(&bundle, &functional), pin)
            .unwrap_err()
            .predicate,
        "supported_report"
    );
    for before in [functional.as_slice(), encoded] {
        let (nested, pin) = outer(before, &f.after_source, &bridge_output(&f.claim));
        assert_eq!(
            f.check(&replace_certificate(&bundle, &nested), pin)
                .unwrap_err()
                .predicate,
            "supported_report"
        );
    }
    for end in [0, 4, encoded.len() - 1] {
        assert!(
            f.check(&replace_certificate(&bundle, &encoded[..end]), pin)
                .is_err()
        );
    }
    let mut trailing = encoded.to_vec();
    trailing.push(0);
    assert_eq!(
        f.check(&replace_certificate(&bundle, &trailing), pin)
            .unwrap_err()
            .predicate,
        "canonical_encoding"
    );
}

// fa-caud: comparisons across the registration of a unit. XAU becomes unit 13
// at sequence 11, two accounts held only in XAU open at 12, and 1.250000 XAU
// of Gold sales is debited to Gold at 13, in P2.

const GOLD: [(&str, &str, u8); 2] = [("1200", "Gold", 1), ("4100", "Gold sales", 4)];

fn records_with_xau() -> Vec<Record> {
    let mut records = history();
    let mut definition = Writer::default();
    definition
        .fixed(b"FAU\0")
        .u16(1)
        .u16(0)
        .u32(13)
        .bytes(b"XAU")
        .u16(0)
        .u8(6)
        .u8(2)
        .u8(0)
        .u16(3);
    let mut unit = Writer::default();
    unit.fixed(b"FAUE")
        .u16(1)
        .u16(0)
        .bytes(&definition.buf)
        .u8(0);
    records.push(record(
        17,
        11,
        0,
        b"add-xau",
        0,
        Some((32, &unit.buf)),
        None,
        None,
    ));
    let mut chart = Writer::default();
    chart.count(GOLD.len());
    for (code, name, account_type) in GOLD {
        chart
            .bytes(code.as_bytes())
            .bytes(name.as_bytes())
            .u8(account_type)
            .u8(u8::from(account_type == 4))
            .u8(1)
            .fixed(&13i64.to_le_bytes())
            .u8(0);
    }
    records.push(record(
        17,
        12,
        0,
        b"gold-accounts",
        0,
        Some((1, &chart.buf)),
        None,
        None,
    ));
    records.push(make_in(
        13,
        1,
        13,
        45,
        b"gold-sale",
        &[("1200", true, 1_250_000), ("4100", false, 1_250_000)],
        None,
    ));
    records
}

/// The fixture's units document with XAU appended as unit 13, as the book
/// renders a newly registered commodity: every earlier row unchanged, then
/// XAU. The row count is the u64 at byte 98, after the format, the root
/// table, the empty named tables and the `unit` array's name.
fn units_with_xau(units: &[u8]) -> Vec<u8> {
    let mut later = units.to_vec();
    assert_eq!(&later[98..106], &13u64.to_le_bytes());
    later[98..106].copy_from_slice(&14u64.to_le_bytes());
    later.extend_from_slice(&6u64.to_le_bytes());
    later.extend(registry_text_field("code", "XAU"));
    later.extend(registry_field("id", 2, &13i128.to_le_bytes()));
    later.extend(registry_text_field("kind", "commodity"));
    later.extend(registry_field("rounding_default", 2, &3i128.to_le_bytes()));
    later.extend(registry_field("scale", 2, &6i128.to_le_bytes()));
    later.extend(registry_field("version", 2, &0i128.to_le_bytes()));
    later
}

type Documents = Vec<(String, Vec<u8>)>;

/// The registries before XAU and after it.
fn registries_around_xau() -> (Documents, Documents) {
    let earlier = registries();
    let later = earlier
        .iter()
        .map(|(name, bytes)| {
            let bytes = if name == "units" {
                units_with_xau(bytes)
            } else {
                bytes.clone()
            };
            (name.clone(), bytes)
        })
        .collect();
    (earlier, later)
}

/// The statement of `records_with_xau` at `known_at`, hand-calculated, with
/// a row for XAU when `lists_xau`.
fn xau_statement(activity: bool, known_at: u64, lists_xau: bool) -> VerifiedStatement {
    let mut statement = expected(activity);
    if lists_xau {
        statement.units.push(13);
    }
    let lines = std::mem::take(&mut statement.lines);
    statement.lines = lines
        .chunk_by(|a, b| a.code == b.code)
        .flat_map(|rows| {
            let xau = StatementLine {
                unit: 13,
                amounts: vec![0, 0],
                ..rows[0].clone()
            };
            rows.iter().cloned().chain(lists_xau.then_some(xau))
        })
        .collect();
    for line in &mut statement.lines {
        line.amounts[0] = match (line.unit, line.code.as_str()) {
            // The backdated 9,999 sale at sequence 10, as in `fixture`.
            (0, "revenue") if known_at >= 10 => 11_233,
            (0, "net_income") if known_at >= 10 => 10_999,
            (0, "assets" | "total_equity" | "liabilities_and_equity") if known_at >= 10 => 11_499,
            (0, "unclosed_revenue") if known_at >= 10 => 10_233,
            (0, "unclosed_earnings") if known_at >= 10 => 9_999,
            // 1.250000 XAU: revenue, unclosed in equity, and the Gold asset.
            (
                13,
                "revenue"
                | "net_income"
                | "assets"
                | "unclosed_revenue"
                | "unclosed_earnings"
                | "total_equity"
                | "liabilities_and_equity",
            ) if known_at >= 13 => 1_250_000,
            _ => continue,
        };
    }
    if known_at >= 12 {
        for (code, name, account_type) in GOLD {
            let line_code = match (activity, account_type) {
                (true, 4) => "revenue",
                (true, _) => continue,
                (false, 1) => "assets",
                (false, _) => "unclosed_revenue",
            };
            statement.mappings.push(StatementMapping {
                account: account_id(code),
                code: code.into(),
                name: name.into(),
                account_type,
                is_leaf: true,
                line_code: line_code.into(),
            });
        }
        statement.mappings.sort_by(|a, b| a.code.cmp(&b.code));
    }
    statement
}

/// The bridge from `before` to `after`, rows matched by line and unit. A unit
/// the earlier statement does not list starts from zero.
fn xau_comparison(
    activity: bool,
    (before, before_known_at): (&VerifiedStatement, u64),
    (after, after_known_at): (&VerifiedStatement, u64),
) -> VerifiedStatementDiff {
    let definition = definition(activity);
    let source = |statement: &VerifiedStatement, known_at: u64| {
        let bytes = output_bytes(statement, &definition, known_at);
        hash_parts(
            b"fa:statement-diff-source:v1",
            &[&(bytes.len() as u32).to_le_bytes(), &bytes],
        )
    };
    let lines = after
        .lines
        .iter()
        .map(|new| {
            let old = before
                .lines
                .iter()
                .find(|old| old.code == new.code && old.unit == new.unit)
                .map_or_else(|| vec![0; new.amounts.len()], |old| old.amounts.clone());
            StatementLineChange {
                code: new.code.clone(),
                label: new.label.clone(),
                unit: new.unit,
                delta: new
                    .amounts
                    .iter()
                    .zip(&old)
                    .map(|(new, old)| new - old)
                    .collect(),
                before: old,
                after: new.amounts.clone(),
            }
        })
        .collect();
    let mut mapping_changes: Vec<_> = after
        .mappings
        .iter()
        .filter(|mapping| !before.mappings.contains(mapping))
        .map(|mapping| StatementMappingChange {
            account: mapping.account,
            before: None,
            after: Some(mapping.clone()),
        })
        .collect();
    mapping_changes.sort_by_key(|change| change.account);
    VerifiedStatementDiff {
        custom: None,
        valuation: StatementDiffValuation::Native,
        before_known_at,
        after_known_at,
        before_digest: source(before, before_known_at),
        after_digest: source(after, after_known_at),
        before: before.clone(),
        after: after.clone(),
        lines,
        mapping_changes,
    }
}

/// The certificate of the statement at `known_at`, `lists_xau` or not, under
/// the registry closure of `documents`.
fn xau_source(
    activity: bool,
    known_at: u64,
    lists_xau: bool,
    documents: &[(String, Vec<u8>)],
) -> Vec<u8> {
    let definition = definition(activity);
    let statement = xau_statement(activity, known_at, lists_xau);
    let (bundle, _, _) = pack_at(
        &records_with_xau(),
        &definition,
        &output_bytes(&statement, &definition, known_at),
        documents,
        closure(documents),
        known_at,
    );
    certificate_bytes(&bundle).to_vec()
}

/// The comparison of the statement at 9, before XAU, with the one at 13,
/// after its registration and first sale. The later source and the bundle
/// have the registry closure with XAU; the earlier source keeps the one
/// without it. Answers the fixture and the earlier units document.
fn xau_fixture(activity: bool) -> (Fixture, Vec<u8>) {
    let (earlier, later) = registries_around_xau();
    let definition = definition(activity);
    let before = xau_statement(activity, 9, false);
    let after = xau_statement(activity, 13, true);
    let records = records_with_xau();
    let (after_bundle, anchor, _) = pack_at(
        &records,
        &definition,
        &output_bytes(&after, &definition, 13),
        &later,
        closure(&later),
        13,
    );
    let units = earlier.iter().find(|(name, _)| name == "units").unwrap();
    let fixture = Fixture {
        before_source: xau_source(activity, 9, false, &earlier),
        after_source: certificate_bytes(&after_bundle).to_vec(),
        claim: xau_comparison(activity, (&before, 9), (&after, 13)),
        records,
        before,
        after,
        after_bundle,
        anchor,
    };
    (fixture, units.1.clone())
}

/// `bundle`, of minor 0, with `certificate` in place of its own, minor
/// `minor`, and the earlier units documents `earlier` after its registries.
fn carrying(bundle: &[u8], certificate: &[u8], minor: u16, earlier: &[&[u8]]) -> Vec<u8> {
    let mut w = Writer::default();
    w.fixed(&replace_certificate(bundle, certificate))
        .count(earlier.len());
    for document in earlier {
        w.bytes(document);
    }
    let at = 4 + REPORT_BUNDLE_FORMAT.len() + 2;
    w.buf[at..at + 2].copy_from_slice(&minor.to_le_bytes());
    w.buf
}

#[test]
fn a_comparison_across_a_new_unit_verifies_offline() {
    for activity in [false, true] {
        let (f, earlier) = xau_fixture(activity);
        let (wrapped, pin) = outer(&f.before_source, &f.after_source, &bridge_output(&f.claim));
        let verified = f
            .check(&carrying(&f.after_bundle, &wrapped, 2, &[&earlier]), pin)
            .unwrap();
        assert_eq!(verified.statement_diff, Some(f.claim.clone()));
        assert_eq!(verified.output, bridge_output(&f.claim));
        assert_eq!(verified.known_at, 13);
        assert_eq!(verified.checked_records, 13);
        assert_eq!(
            (f.claim.before.units.len(), f.claim.after.units.len()),
            (13, 14)
        );
        let gold = f
            .claim
            .lines
            .iter()
            .find(|line| {
                line.unit == 13 && line.code == if activity { "revenue" } else { "assets" }
            })
            .unwrap();
        assert_eq!(
            (gold.before.as_slice(), gold.delta.as_slice()),
            ([0, 0].as_slice(), [1_250_000, 0].as_slice())
        );
        assert_eq!(f.claim.mapping_changes.len(), if activity { 1 } else { 2 });

        // A bridge that leaves XAU off is false, however it is resealed.
        let mut short = f.claim.clone();
        short.lines.retain(|line| line.unit != 13);
        let (wrapped, pin) = outer(&f.before_source, &f.after_source, &bridge_output(&short));
        assert!(
            f.check(&carrying(&f.after_bundle, &wrapped, 2, &[&earlier]), pin)
                .is_err()
        );
    }
}

#[test]
fn an_earlier_units_document_is_its_sources_exact_registry_and_nothing_else() {
    let (f, earlier) = xau_fixture(true);
    let (wrapped, pin) = outer(&f.before_source, &f.after_source, &bridge_output(&f.claim));
    let refused = |bundle: Vec<u8>| f.check(&bundle, pin).unwrap_err();
    // Without minor bit 2 nothing says what the earlier statement's units were.
    for bundle in [
        replace_certificate(&f.after_bundle, &wrapped),
        carrying(&f.after_bundle, &wrapped, 0, &[&earlier]),
    ] {
        assert_eq!(refused(bundle).predicate, "registry_closure");
    }
    // Bit 2 carries one document for each earlier closure, and nothing more.
    assert_eq!(
        refused(carrying(&f.after_bundle, &wrapped, 2, &[])).predicate,
        "supported_report"
    );
    refused(carrying(
        &f.after_bundle,
        &wrapped,
        2,
        &[&earlier, &earlier],
    ));
    let mut trailing = carrying(&f.after_bundle, &wrapped, 2, &[&earlier]);
    trailing.push(0);
    refused(trailing);
    // The document has fewer rows than the later one, and they are its first
    // rows unchanged.
    let mut renamed = earlier.clone();
    replace_registry_field(
        &mut renamed,
        &registry_text_field("code", "EUR"),
        &registry_text_field("code", "EUX"),
    );
    for document in [units_with_xau(&earlier), renamed] {
        let error = refused(carrying(&f.after_bundle, &wrapped, 2, &[&document]));
        assert_eq!(error.predicate, "registry_closure", "{error:?}");
    }
    // A shorter prefix, without EACH, is not the earlier source's registry.
    let shorter = without_each(&earlier);
    let error = refused(carrying(&f.after_bundle, &wrapped, 2, &[&shorter]));
    assert_eq!(error.predicate, "registry_closure", "{error:?}");
    assert!(error.detail.contains("binds"), "{error:?}");

    // Bit 2 is refused when every source has the report's closure.
    let equal = xau_comparison(true, (&f.after, 13), (&f.after, 13));
    let (wrapped, pin) = outer(&f.after_source, &f.after_source, &bridge_output(&equal));
    f.check(&replace_certificate(&f.after_bundle, &wrapped), pin)
        .unwrap();
    assert_eq!(
        f.check(&carrying(&f.after_bundle, &wrapped, 2, &[&earlier]), pin)
            .unwrap_err()
            .predicate,
        "supported_report"
    );
}

#[test]
fn a_comparison_source_lists_exactly_the_units_registered_by_its_frontier() {
    let (f, earlier) = xau_fixture(true);
    let (before_xau, after_xau) = registries_around_xau();
    let after = (&f.after, 13);
    // Known at 12, after XAU's registration: with XAU and the closure of the
    // later registries the comparison needs no earlier units.
    let at_12 = xau_statement(true, 12, true);
    let claim = xau_comparison(true, (&at_12, 12), after);
    let source = xau_source(true, 12, true, &after_xau);
    let (wrapped, pin) = outer(&source, &f.after_source, &bridge_output(&claim));
    let verified = f
        .check(&replace_certificate(&f.after_bundle, &wrapped), pin)
        .unwrap();
    assert_eq!(verified.statement_diff, Some(claim));
    assert!(verified.statement_diff.unwrap().mapping_changes.is_empty());

    // The same source without XAU, under the closure without it, leaves off
    // a unit its journal had registered.
    let at_12 = xau_statement(true, 12, false);
    let claim = xau_comparison(true, (&at_12, 12), after);
    let source = xau_source(true, 12, false, &before_xau);
    let (wrapped, pin) = outer(&source, &f.after_source, &bridge_output(&claim));
    let error = f
        .check(&carrying(&f.after_bundle, &wrapped, 2, &[&earlier]), pin)
        .unwrap_err();
    assert_eq!(error.predicate, "registry_closure", "{error:?}");
    assert!(error.detail.contains("journaled evolved unit"), "{error:?}");

    // Known at 9, before the registration, a source listing XAU under the
    // later closure lists a unit its journal had not registered.
    let at_9 = xau_statement(true, 9, true);
    let claim = xau_comparison(true, (&at_9, 9), after);
    let source = xau_source(true, 9, true, &after_xau);
    let (wrapped, pin) = outer(&source, &f.after_source, &bridge_output(&claim));
    let error = f
        .check(&replace_certificate(&f.after_bundle, &wrapped), pin)
        .unwrap_err();
    assert_eq!(error.predicate, "registry_closure", "{error:?}");
    assert!(error.detail.contains("list unit 13"), "{error:?}");

    // Known at 9, a source certified under a units document without EACH,
    // which the bundle carries, leaves off a unit of the genesis registry.
    let shorter = without_each(&earlier);
    let documents: Documents = before_xau
        .iter()
        .map(|(name, bytes)| {
            let bytes = if name == "units" {
                shorter.clone()
            } else {
                bytes.clone()
            };
            (name.clone(), bytes)
        })
        .collect();
    let mut at_9 = xau_statement(true, 9, false);
    at_9.units.retain(|unit| *unit != 12);
    at_9.lines.retain(|line| line.unit != 12);
    let definition = definition(true);
    let (bundle, _, _) = pack_at(
        &records_with_xau(),
        &definition,
        &output_bytes(&at_9, &definition, 9),
        &documents,
        closure(&documents),
        9,
    );
    let claim = xau_comparison(true, (&at_9, 9), after);
    let (wrapped, pin) = outer(
        certificate_bytes(&bundle),
        &f.after_source,
        &bridge_output(&claim),
    );
    let error = f
        .check(&carrying(&f.after_bundle, &wrapped, 2, &[&shorter]), pin)
        .unwrap_err();
    assert_eq!(error.predicate, "registry_closure", "{error:?}");
    assert!(error.detail.contains("leave off unit 12"), "{error:?}");
}

/// `units` without its last row, EACH (unit 12), whose first field is the
/// second `single_sided` balance policy, after the row's u64 field count.
fn without_each(units: &[u8]) -> Vec<u8> {
    let policy = registry_text_field("balance_policy", "single_sided");
    let each = units
        .windows(policy.len())
        .rposition(|bytes| bytes == policy)
        .unwrap()
        - 8;
    let mut shorter = units[..each].to_vec();
    shorter[98..106].copy_from_slice(&12u64.to_le_bytes());
    shorter
}
