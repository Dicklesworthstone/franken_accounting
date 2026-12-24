use super::*;
use crate::{
    Book, BookKeys, CertificateStatus, Entropy, ReportArtifact, ReportArtifactExpectation,
};
use fa_journal::{AccountSpec, BookSpec, UnitPolicy};
use fa_model::{AccountType, account_vid};
use fa_money::UnitRegistry;
use fa_time::FiscalCalendar;

const PRINCIPAL: VId = VId(151);

mod offline;

fn fixture() -> (Book, NativeSubledgerRequest, Capability) {
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let mut book = Book::create_memory(
        BookKeys::for_development(151),
        BookSpec {
            book_id: Id128([151; 16]),
            name: "Certified native subledger".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("native-cert", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(151),
    )
    .unwrap();
    let date = DateDay::from_ymd(2026, 3, 31).unwrap();
    let cap = Capability::embedded(PRINCIPAL, &["read", "produce", "schema_change"]).unwrap();
    book.install_chart(
        &[AccountSpec {
            code: "AR".into(),
            name: "Receivables".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        }],
        PRINCIPAL,
        date,
        b"chart",
        &cap,
    )
    .unwrap()
    .unwrap();
    let spec = NativeSubledgerSpec {
        code: "CUSTOMERS".into(),
        name: "Trade receivables".into(),
        kind: super::super::NativeSubledgerKind::Receivables,
        control_account: account_vid(book.context().book_id, "AR"),
    };
    book.create_native_subledger(&spec, PRINCIPAL, date, b"native", &cap)
        .unwrap()
        .unwrap();
    let request = NativeSubledgerRequest {
        code: spec.code,
        control_account: spec.control_account,
        effective_through: date,
        known_at: Some(book.head(&cap).unwrap().unwrap()),
    };
    (book, request, cap)
}

/// The bytes a producer of `version` retains over another registry digest.
fn retained_under(
    certificate: &NativeSubledgerCertificate,
    version: Version,
    registry: [u8; 32],
) -> Vec<u8> {
    let bytes = certificate.canonical_bytes().unwrap();
    let mut body = bytes[..bytes.len() - 32].to_vec();
    let format = version.format();
    body[4..4 + format.len()].copy_from_slice(format);
    let at = body
        .windows(32)
        .position(|window| window == certificate.registry)
        .unwrap();
    body[at..at + 32].copy_from_slice(&registry);
    let digest = version.digest(&body);
    body.extend_from_slice(&digest);
    body
}

fn registries() -> (&'static str, &'static str) {
    let [(_, control_payload), _, (_, symbols)]: [(&str, &str); 3] = REGISTRIES.try_into().unwrap();
    (control_payload, symbols)
}

/// `text` with its one occurrence of `from` replaced.
fn edited(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from}");
    text.replace(from, to)
}

/// Rows that ordinary feature work appends: none of them is a bound row. A
/// new relation or property is not among them: a book made before it was
/// added refuses the whole symbol table (`matches_label_prefix_digest`).
fn later_registries() -> (String, String) {
    let (control_payload, symbols) = registries();
    (
        format!(
            "{control_payload}\n[[decision]]\nfield = \"SchemaChange.kind=9001\"\ncode_type = \"a later kind\"\n"
        ),
        format!("{symbols}\n[[label]]\nid = 9001\nname = \"Later\"\n"),
    )
}

/// fa-xx1c: version 1 bound three whole registries, so any new label, control
/// kind or entry class made every certificate retained before it unreplayable.
#[test]
fn a_certificate_retained_before_an_unrelated_symbol_was_added_still_replays() {
    let (book, request, cap) = fixture();
    let certified = book
        .certify_native_subledger(PRINCIPAL, &cap, &request)
        .unwrap()
        .unwrap();
    let certificate = &certified.certificate;
    assert_eq!(certificate.version, Version::V2);
    let (control_payload, symbols) = later_registries();
    assert_eq!(
        bound_digest(&control_payload, &symbols).unwrap(),
        certificate.registry,
        "a later executable binds the same rows, so it admits this certificate"
    );

    // Certificates of the first format, one for every registry version that
    // was published while it was produced.
    for closure in V1_CLOSURES {
        let registry: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&closure[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let bytes = retained_under(certificate, Version::V1, registry.try_into().unwrap());
        let old = NativeSubledgerCertificate::decode(&bytes).unwrap();
        assert_eq!(old.version, Version::V1);
        assert_eq!(old.canonical_bytes().unwrap(), bytes, "bytes are kept");
        assert_eq!(
            ReportArtifact::decode(&bytes).unwrap().family(),
            crate::ReportArtifactFamily::NativeSubledger
        );
        assert_eq!(
            book.replay_native_subledger(PRINCIPAL, &cap, &old, &request)
                .unwrap()
                .unwrap(),
            certified.report,
            "{closure}"
        );
        // It may leave the book only with the documents it commits to.
        if whole_registry_digest().unwrap() != old.registry {
            assert_eq!(
                old.offline_registry_documents(Vec::new()).unwrap_err().code,
                crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE,
                "{closure}"
            );
        }
    }
}

#[test]
fn a_changed_meaning_of_a_bound_row_is_refused() {
    let (book, request, cap) = fixture();
    let certificate = book
        .certify_native_subledger(PRINCIPAL, &cap, &request)
        .unwrap()
        .unwrap()
        .certificate;
    let refused = |version, registry| {
        let bytes = retained_under(&certificate, version, registry);
        let refusal = NativeSubledgerCertificate::decode(&bytes).unwrap_err();
        assert_eq!(
            refusal.code,
            crate::certificate::code::CERTIFICATE_REGISTRY_UNAVAILABLE
        );
        assert_eq!(refusal.exit, exit::ENVIRONMENT);
    };
    let (control_payload, symbols) = registries();
    // Version 1 names only the files it was made with. It is readable while
    // this executable still binds the rows all of those files stated.
    let first: [u8; 32] =
        std::array::from_fn(|i| u8::from_str_radix(&V1_CLOSURES[0][2 * i..2 * i + 2], 16).unwrap());
    assert!(admits_v1(&first, &registry_digest().unwrap()));
    assert!(!admits_v1(&[7; 32], &registry_digest().unwrap()));
    let mut digests = std::collections::BTreeSet::from([certificate.registry]);
    for (from, to) in [
        ("name = \"ControlPayload\"", "name = \"OtherPayload\""),
        ("major = 1\n", "major = 2\n"),
        ("\"1:SchemaChange\"", "\"1:OtherChange\""),
        (
            "NativeSubledgerSpec; SchemaChange subkind 15",
            "OtherSpec; SchemaChange subkind 15",
        ),
    ] {
        let digest = bound_digest(&edited(control_payload, from, to), symbols).unwrap();
        assert!(digests.insert(digest), "{from}");
        assert!(!admits_v1(&first, &digest), "{from}");
        refused(Version::V2, digest);
    }
    // Two meanings of one tag, and a row without its text, bind nothing.
    for (from, to) in [
        ("\"1:SchemaChange\"", "\"1:SchemaChange\", \"1:Other\""),
        ("\"1:SchemaChange\"", "\"1:SchemaChange\", 1"),
    ] {
        let unclear = edited(control_payload, from, to);
        assert!(bound_digest(&unclear, symbols).is_err(), "{to}");
    }
    for (kind, id) in BOUND_SYMBOLS {
        let row = format!("[[{kind}]]\nid = {id}\nname = \"");
        let renamed = edited(symbols, &row, &format!("{row}Other"));
        let digest = bound_digest(control_payload, &renamed).unwrap();
        assert!(digests.insert(digest), "{row}");
        assert!(!admits_v1(&first, &digest), "{row}");
        refused(Version::V2, digest);
        // A row that is missing or stated twice has no meaning to bind.
        let missing = edited(symbols, &row, &format!("[[{kind}]]\nid = 9001\nname = \""));
        assert!(bound_digest(control_payload, &missing).is_err(), "{row}");
        let twice = format!("{symbols}\n{row}Twice\"\n");
        assert!(bound_digest(control_payload, &twice).is_err(), "{row}");
        let unnamed = format!("{symbols}\n[[{kind}]]\nid = {id}\n");
        assert!(bound_digest(control_payload, &unnamed).is_err(), "{row}");
    }
    // A closure nobody published, and one version's digest under the other.
    refused(Version::V1, [7; 32]);
    refused(Version::V1, certificate.registry);
    refused(Version::V2, whole_registry_digest().unwrap());
}

#[test]
fn repaired_outer_output_still_has_to_replay_the_original_native_source() {
    let (book, request, cap) = fixture();
    let original = book
        .certify_native_subledger(PRINCIPAL, &cap, &request)
        .unwrap()
        .unwrap();
    let mut forged = original.certificate.clone();
    *forged.output.last_mut().unwrap() ^= 1;
    forged.digest = forged.version.digest(&forged.body_bytes().unwrap());
    let bytes = forged.canonical_bytes().unwrap();
    let decoded = NativeSubledgerCertificate::decode(&bytes).unwrap();
    assert_eq!(
        book.replay_native_subledger(PRINCIPAL, &cap, &decoded, &request)
            .unwrap()
            .unwrap_err()
            .exit,
        exit::VERIFICATION,
        "a repaired checksum does not verify the reconciliation verdict"
    );
    assert_eq!(
        book.replay_report_artifact_for(
            PRINCIPAL,
            &cap,
            &bytes,
            Some(decoded.digest()),
            ReportArtifactExpectation::NativeSubledger(&request),
        )
        .unwrap()
        .unwrap_err()
        .exit,
        exit::VERIFICATION
    );
    assert_eq!(
        book.replay_native_subledger(PRINCIPAL, &cap, &original.certificate, &request)
            .unwrap()
            .unwrap(),
        original.report
    );
    let mut omitted = original.certificate.clone();
    let entry_input = omitted
        .source
        .inputs
        .iter()
        .position(|input| input.statement.contains("(n:Entry)"))
        .unwrap();
    omitted.source.inputs.remove(entry_input);
    assert!(
        omitted.body_bytes().is_err(),
        "declaration and party controls cannot be omitted"
    );
}

#[test]
fn explicit_scope_and_current_authority_are_required_before_retention() {
    let (mut book, request, cap) = fixture();
    let before = book.head(&cap).unwrap().unwrap();
    for denied in [
        Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
        Capability::embedded(PRINCIPAL, &["produce"]).unwrap(),
        Capability::embedded(PRINCIPAL, &["read", "produce"])
            .unwrap()
            .for_accounts(&["AR"])
            .unwrap(),
    ] {
        assert_eq!(
            book.certify_native_subledger(PRINCIPAL, &denied, &request)
                .unwrap()
                .unwrap_err()
                .code,
            fa_journal::refusal::code::CAPABILITY
        );
    }
    let certified = book
        .certify_native_subledger(PRINCIPAL, &cap, &request)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.head(&cap).unwrap().unwrap(),
        before,
        "certification itself publishes nothing"
    );
    let certificate = &certified.certificate;
    let bytes = certificate.canonical_bytes().unwrap();
    assert_eq!(
        ReportArtifact::decode(&bytes).unwrap().family(),
        crate::ReportArtifactFamily::NativeSubledger
    );
    assert!(
        book.replay_report_artifact_for(
            PRINCIPAL,
            &cap,
            &bytes,
            Some(certificate.digest()),
            ReportArtifactExpectation::AsSupplied,
        )
        .unwrap()
        .is_err()
    );
    let mut wrong = request.clone();
    wrong.code = "ANOTHER".into();
    assert!(
        book.replay_native_subledger(PRINCIPAL, &cap, certificate, &wrong)
            .unwrap()
            .is_err()
    );
    wrong = request.clone();
    wrong.control_account = VId(99);
    assert!(
        book.replay_native_subledger(PRINCIPAL, &cap, certificate, &wrong)
            .unwrap()
            .is_err()
    );
    wrong = request.clone();
    wrong.effective_through.0 += 1;
    assert!(
        book.replay_native_subledger(PRINCIPAL, &cap, certificate, &wrong)
            .unwrap()
            .is_err()
    );
    wrong = request.clone();
    wrong.known_at = None;
    assert!(
        book.replay_native_subledger(PRINCIPAL, &cap, certificate, &wrong)
            .unwrap()
            .is_err()
    );
    let retained = book
        .retain_report_artifact_for(
            PRINCIPAL,
            &cap,
            &bytes,
            Some(certificate.digest()),
            ReportArtifactExpectation::NativeSubledger(&request),
        )
        .unwrap()
        .unwrap();
    assert!(book.head(&cap).unwrap().unwrap() >= retained.recorded_at);
    assert!(
        matches!(
            book.native_subledger_certificate_status(PRINCIPAL, &cap, certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ),
        "retention metadata does not stale the accounting assertion"
    );
    let read = Capability::embedded(PRINCIPAL, &["read"])
        .unwrap()
        .known_at_most(certificate.known_at());
    assert_eq!(
        book.replay_native_subledger(PRINCIPAL, &read, certificate, &request)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert_eq!(
        book.native_subledger_certificate_status(PRINCIPAL, &read, certificate)
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::CAPABILITY,
        "HEAD freshness needs present scope"
    );
    let other = Capability::embedded(VId(152), &["read"]).unwrap();
    assert_eq!(
        book.replay_native_subledger(PRINCIPAL, &other, certificate, &request)
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::CAPABILITY
    );
}
