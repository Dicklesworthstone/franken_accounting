//! Unit tests for bank statement parsers and continuity verification.

use super::mt940::{mt940_amount, parse_mt940_balance};
use super::*;

// The ISO choices deliberately repeat `Dt` and `Id` at different depths.
// Transaction details also carry amounts, so an entry must select its own
// direct amount instead of the first descendant with the same local name.
const CAMT053: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <Stmt>
      <Id>STATEMENT-1</Id><ElctrncSeqNb>1</ElctrncSeqNb>
      <Acct><Id><IBAN>GB29NWBK60161331926819</IBAN></Id><Ccy>USD</Ccy></Acct>
      <Bal><Tp><CdOrPrtry><Cd>OPBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="USD">1000.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>
        <Dt><Dt>2026-01-01</Dt></Dt></Bal>
      <Bal><Tp><CdOrPrtry><Cd>CLBD</Cd></CdOrPrtry></Tp>
        <Amt Ccy="USD">1250.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>
        <Dt><Dt>2026-01-31</Dt></Dt></Bal>
      <!-- A comment mentioning <Ntry> is not an entry. -->
      <Ntry>
        <NtryDtls><TxDtls><AmtDtls><InstdAmt><Amt Ccy="USD">999.00</Amt></InstdAmt></AmtDtls>
          <RltdPties><Dbtr><Pty><Nm>Acme &amp; Co</Nm></Pty></Dbtr></RltdPties></TxDtls></NtryDtls>
        <Amt Ccy="USD">500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-01-10</Dt></BookgDt><ValDt><Dt>2026-01-11</Dt></ValDt>
        <AcctSvcrRef>INV-100</AcctSvcrRef>
      </Ntry>
      <Ntry>
        <Amt Ccy='USD' note='a > b'>250.00</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts>BOOK</Sts>
        <BookgDt><Dt>2026-01-15</Dt></BookgDt><ValDt><Dt>2026-01-16</Dt></ValDt>
        <AcctSvcrRef>BILL-200</AcctSvcrRef><Nm>Cloud Hosting</Nm>
      </Ntry>
    </Stmt>
  </BkToCstmrStmt>
</Document>"#;

#[test]
fn real_camt_choices_currency_attributes_and_namespace_prefixes_preserve_values() {
    let units = UnitCatalog::embedded().unwrap();
    let statement = parse_camt053(CAMT053, &units).unwrap();
    assert_eq!(statement.instrument_account_id, "GB29NWBK60161331926819");
    assert_eq!(statement.sequence_number, 1);
    assert_eq!(statement.statement_date.render(), "2026-01-31");
    assert_eq!(statement.opening_balance, 100_000);
    assert_eq!(statement.closing_balance, 125_000);
    assert_eq!(statement.lines.len(), 2);
    assert_eq!(statement.lines[0].amount.mantissa, 50_000);
    assert_eq!(statement.lines[0].side, Side::Credit);
    assert_eq!(statement.lines[0].booking_date.render(), "2026-01-10");
    assert_eq!(statement.lines[0].value_date.render(), "2026-01-11");
    assert_eq!(statement.lines[0].counterparty, "Acme & Co");
    assert_eq!(statement.lines[0].reference, "INV-100");
    assert_eq!(statement.lines[1].amount.mantissa, 25_000);
    assert_eq!(statement.lines[1].side, Side::Debit);
    assert_eq!(statement.lines[1].value_date.render(), "2026-01-16");

    // Equivalent qualified names must preserve bank-line identities.
    let prefixed = CAMT053
        .replace('<', "<c:")
        .replace("<c:/", "</c:")
        .replace("<c:?", "<?")
        .replace("<c:!", "<!")
        .replace("xmlns=", "xmlns:c=");
    assert_eq!(parse_camt053(&prefixed, &units).unwrap(), statement);

    let intraday = CAMT053
        .replace("camt.053", "camt.052")
        .replace("BkToCstmrStmt", "BkToCstmrAcctRpt")
        .replace("<Stmt>", "<Rpt>")
        .replace("</Stmt>", "</Rpt>")
        .replace("<Cd>CLBD</Cd>", "<Cd>ITBD</Cd>")
        .replace(
            "<IBAN>GB29NWBK60161331926819</IBAN>",
            "<Othr><Id>ACCT-001</Id><SchmeNm><Prtry>LOCAL</Prtry></SchmeNm></Othr>",
        );
    let report = parse_camt052(&intraday, &units).unwrap();
    assert_eq!(report.instrument_account_id, "ACCT-001");
    assert_eq!(report.closing_balance, statement.closing_balance);
    assert_eq!(report.lines[0].value_date, statement.lines[0].value_date);
}

fn camt_with_incoming_details(details: &str) -> String {
    let start = CAMT053.find("<NtryDtls>").unwrap();
    let end = start + CAMT053[start..].find("</NtryDtls>").unwrap() + "</NtryDtls>".len();
    format!("{}{}{}", &CAMT053[..start], details, &CAMT053[end..])
}

#[test]
fn camt_counterparty_uses_scoped_roles_in_both_directions() {
    let units = UnitCatalog::embedded().unwrap();
    for modern in [false, true] {
        for creditor_first in [false, true] {
            let role = |kind: &str, name: &str| {
                if modern {
                    format!("<{kind}><Pty><Nm>{name}</Nm></Pty></{kind}>")
                } else {
                    format!("<{kind}><Nm>{name}</Nm></{kind}>")
                }
            };
            let parties = |debtor: &str, creditor: &str| {
                let debtor = role("Dbtr", debtor);
                let creditor = role("Cdtr", creditor);
                let ordered = if creditor_first {
                    format!("{creditor}{debtor}")
                } else {
                    format!("{debtor}{creditor}")
                };
                format!(
                    "<RltdPties><InitgPty><Nm>Initiator</Nm></InitgPty>\
                     <DbtrAcct><Nm>Account label</Nm></DbtrAcct>\
                     <UltmtDbtr><Nm>Ultimate debtor</Nm></UltmtDbtr>\
                     <UltmtCdtr><Nm>Ultimate creditor</Nm></UltmtCdtr>\
                     {ordered}</RltdPties>"
                )
            };
            let incoming = parties("Acme &#xE9; &amp; &#x1F680;", "Our Company");
            let outgoing = parties("Our Company", "Payee &quot;Europe&quot; &#x20AC;");
            let details = |parties: &str| {
                format!(
                    "<NtryDtls><TxDtls>\
                     <RltdAgts><DbtrAgt><FinInstnId><Nm>Agent bank</Nm>\
                     </FinInstnId></DbtrAgt></RltdAgts>{parties}</TxDtls></NtryDtls>"
                )
            };
            let xml = camt_with_incoming_details(&details(&incoming))
                .replace("<Nm>Cloud Hosting</Nm>", &details(&outgoing));
            let parsed = parse_camt053(&xml, &units).unwrap();
            assert_eq!(parsed.lines.len(), 2);
            assert_eq!(parsed.lines[0].counterparty, "Acme é & 🚀");
            assert_eq!(parsed.lines[1].counterparty, "Payee \"Europe\" €");
            assert_eq!(parsed.lines[0].side, Side::Credit);
            assert_eq!(parsed.lines[1].side, Side::Debit);
            assert_eq!(parsed.lines[0].amount.mantissa, 50_000);
            assert_eq!(parsed.lines[1].amount.mantissa, 25_000);
            assert_eq!(parsed.opening_balance, 100_000);
            assert_eq!(parsed.closing_balance, 125_000);
            assert_eq!(parsed.lines[0].reference, "INV-100");
            assert_eq!(parsed.lines[1].reference, "BILL-200");

            let prefixed = xml
                .replace('<', "<c:")
                .replace("<c:/", "</c:")
                .replace("<c:?", "<?")
                .replace("<c:!", "<!")
                .replace("xmlns=", "xmlns:c=");
            assert_eq!(parse_camt053(&prefixed, &units).unwrap(), parsed);
            let intraday = xml
                .replace("camt.053", "camt.052")
                .replace("BkToCstmrStmt", "BkToCstmrAcctRpt")
                .replace("<Stmt>", "<Rpt>")
                .replace("</Stmt>", "</Rpt>")
                .replace("<Cd>CLBD</Cd>", "<Cd>ITBD</Cd>");
            let mut expected = parsed;
            expected.format_name = "iso20022_camt052";
            assert_eq!(parse_camt052(&intraday, &units).unwrap(), expected);
        }
    }
}

#[test]
fn camt_counterparty_missing_role_never_borrows_another_name() {
    let units = UnitCatalog::embedded().unwrap();
    for selected in [
        "",
        "<Dbtr><Pty><Id><OrgId><AnyBIC>ABCDEFGH</AnyBIC></OrgId></Id></Pty></Dbtr>",
        "<Dbtr><Agt><FinInstnId><Nm>Agent only</Nm></FinInstnId></Agt></Dbtr>",
    ] {
        let xml = camt_with_incoming_details(&format!(
            "<NtryDtls><TxDtls>\
             <RltdAgts><CdtrAgt><FinInstnId><Nm>Bank</Nm></FinInstnId></CdtrAgt></RltdAgts>\
             <RltdPties><Cdtr><Nm>Our Company</Nm></Cdtr>\
             <UltmtDbtr><Nm>Ultimate debtor</Nm></UltmtDbtr>\
             <DbtrAcct><Nm>Account name</Nm></DbtrAcct>{selected}</RltdPties>\
             <RmtInf><Ustrd>Unrelated text</Ustrd></RmtInf></TxDtls></NtryDtls>"
        ));
        let parsed = parse_camt053(&xml, &units).unwrap();
        assert_eq!(parsed.lines[0].counterparty, "");
        assert_eq!(parsed.lines[1].counterparty, "Cloud Hosting");
        assert_eq!(parsed.lines.len(), 2);
        assert_eq!(parsed.closing_balance, 125_000);
    }
    let unrelated = camt_with_incoming_details(
        "<NtryDtls><TxDtls><SplmtryData><RltdPties>\
         <Dbtr><Nm>Wrong scope</Nm></Dbtr></RltdPties></SplmtryData>\
         </TxDtls></NtryDtls>",
    );
    assert_eq!(
        parse_camt053(&unrelated, &units).unwrap().lines[0].counterparty,
        ""
    );
}

#[test]
fn camt_counterparty_legacy_name_requires_consistent_structured_attribution() {
    let units = UnitCatalog::embedded().unwrap();
    let details = "<NtryDtls><TxDtls><RltdPties><Dbtr><Nm>Acme &amp; Co</Nm>\
                   </Dbtr></RltdPties></TxDtls></NtryDtls>";
    let consistent = camt_with_incoming_details(&format!("<Nm>Acme &amp; Co</Nm>{details}"));
    let parsed = parse_camt053(&consistent, &units).unwrap();
    assert_eq!(parsed.lines[0].counterparty, "Acme & Co");
    assert_eq!(parsed.lines[1].counterparty, "Cloud Hosting");
    for invalid in [
        camt_with_incoming_details(&format!("<Nm>Different party</Nm>{details}")),
        camt_with_incoming_details(
            "<Nm>Guess</Nm><NtryDtls><TxDtls><RltdPties>\
             <Cdtr><Nm>Our Company</Nm></Cdtr></RltdPties></TxDtls></NtryDtls>",
        ),
        CAMT053.replace(
            "<Nm>Cloud Hosting</Nm>",
            "<Nm>Cloud Hosting</Nm><Nm>Other name</Nm>",
        ),
        camt_with_incoming_details(
            "<NtryDtls><TxDtls><RltdPties><Dbtr>\
             <Nm>Direct name</Nm><Pty><Nm>Wrapped name</Nm></Pty>\
             </Dbtr></RltdPties></TxDtls></NtryDtls>",
        ),
        camt_with_incoming_details(
            "<NtryDtls><TxDtls><RltdPties><Dbtr>\
             <Pty><Nm>Party</Nm></Pty><Agt><FinInstnId><Nm>Agent</Nm></FinInstnId></Agt>\
             </Dbtr></RltdPties></TxDtls></NtryDtls>",
        ),
    ] {
        assert!(parse_camt053(&invalid, &units).is_err());
    }
}

#[test]
fn camt_counterparty_homogeneous_batches_preserve_entry_amount_and_census() {
    let units = UnitCatalog::embedded().unwrap();
    let direct = "<TxDtls><CdtDbtInd>CRDT</CdtDbtInd><RltdPties>\
                  <Dbtr><Nm>Acme &amp; Co</Nm></Dbtr></RltdPties></TxDtls>";
    let modern = "<TxDtls><RltdPties><Dbtr><Pty><Nm>Acme &#38; Co</Nm></Pty>\
                  </Dbtr></RltdPties></TxDtls>";
    for details in [
        format!(
            "<NtryDtls><Btch><NbOfTxs>2</NbOfTxs><CdtDbtInd>CRDT</CdtDbtInd>\
             </Btch>{direct}{modern}</NtryDtls>"
        ),
        format!(
            "<NtryDtls><Btch><NbOfTxs>1</NbOfTxs></Btch>{direct}</NtryDtls>\
             <NtryDtls><Btch><NbOfTxs>1</NbOfTxs></Btch>{modern}</NtryDtls>"
        ),
    ] {
        let parsed = parse_camt053(&camt_with_incoming_details(&details), &units).unwrap();
        assert_eq!(parsed.lines.len(), 2, "one bank line per Ntry");
        assert_eq!(parsed.lines[0].counterparty, "Acme & Co");
        assert_eq!(parsed.lines[0].amount.mantissa, 50_000);
        assert_eq!(parsed.lines[1].amount.mantissa, 25_000);
        assert_eq!(parsed.closing_balance, 125_000);
    }
}

#[test]
fn camt_counterparty_refuses_partial_distinct_and_mixed_batches() {
    let units = UnitCatalog::embedded().unwrap();
    let named = "<TxDtls><RltdPties><Dbtr><Nm>Acme</Nm></Dbtr></RltdPties></TxDtls>";
    let other = named.replace("Acme", "Different party");
    for details in [
        format!("<NtryDtls>{named}{other}</NtryDtls>"),
        format!("<NtryDtls>{named}<TxDtls/></NtryDtls>"),
        "<NtryDtls><TxDtls/><TxDtls/></NtryDtls>".into(),
        format!("<NtryDtls>{named}</NtryDtls><NtryDtls/>"),
        format!(
            "<NtryDtls>{named}<TxDtls><CdtDbtInd>DBIT</CdtDbtInd>\
             <RltdPties><Dbtr><Nm>Acme</Nm></Dbtr></RltdPties></TxDtls></NtryDtls>"
        ),
        format!("<NtryDtls><Btch><CdtDbtInd>DBIT</CdtDbtInd></Btch>{named}</NtryDtls>"),
    ] {
        assert!(
            parse_camt053(&camt_with_incoming_details(&details), &units).is_err(),
            "ambiguous batch accepted: {details}"
        );
    }
    for count in ["0", "2", "+1", "one", "999999999999999999999999999999"] {
        let details =
            format!("<NtryDtls><Btch><NbOfTxs>{count}</NbOfTxs></Btch>{named}</NtryDtls>");
        assert!(
            parse_camt053(&camt_with_incoming_details(&details), &units).is_err(),
            "invalid or incomplete batch count accepted: {count}"
        );
    }
}

#[test]
fn camt_counterparty_refuses_returns_and_reversals_without_original_attribution() {
    let units = UnitCatalog::embedded().unwrap();
    let details = "<NtryDtls><TxDtls><RltdPties><Dbtr><Nm>Acme</Nm></Dbtr>\
                   <Cdtr><Nm>Our Company</Nm></Cdtr></RltdPties></TxDtls></NtryDtls>";
    let ordinary = camt_with_incoming_details(details);
    let expected = parse_camt053(&ordinary, &units).unwrap();
    for boolean in ["false", "0"] {
        let xml = camt_with_incoming_details(&format!("<RvslInd>{boolean}</RvslInd>{details}"));
        assert_eq!(parse_camt053(&xml, &units).unwrap(), expected);
    }
    for marker in [
        "<RvslInd>true</RvslInd>",
        "<RvslInd>1</RvslInd>",
        "<RvslInd>yes</RvslInd>",
        "<RvslInd>2</RvslInd>",
        "<RvslInd/>",
        "<RtrInf><Rsn><Cd>AC01</Cd></Rsn></RtrInf>",
        "<RvslInd>false</RvslInd><RtrInf/>",
    ] {
        let at_entry = camt_with_incoming_details(&format!("{marker}{details}"));
        let at_transaction =
            camt_with_incoming_details(&details.replace("<TxDtls>", &format!("<TxDtls>{marker}")));
        for xml in [at_entry, at_transaction] {
            assert!(parse_camt053(&xml, &units).is_err(), "accepted {marker}");
        }
    }
}

#[test]
fn camt_refuses_partial_ambiguous_or_semantically_invalid_sources() {
    let units = UnitCatalog::embedded().unwrap();
    let cases = [
        CAMT053.replace("</Stmt>", "</Stmt><Stmt/>"),
        format!("{CAMT053}<Ntry>"),
        CAMT053.replace("</ValDt>", "</BookgDt>"),
        CAMT053.replace(
            "<ValDt><Dt>2026-01-11</Dt></ValDt>",
            "<ValDt><Dt>2026-02-30</Dt></ValDt>",
        ),
        CAMT053.replace(
            "<ValDt><Dt>2026-01-11</Dt></ValDt>",
            "<ValDt><DtTm>2026-01-11T23:30:00-05:00</DtTm></ValDt>",
        ),
        CAMT053.replace(
            "<Amt Ccy=\"USD\">500.00</Amt>",
            "<Amt Ccy=\"EUR\">500.00</Amt>",
        ),
        CAMT053.replace(
            "<Amt Ccy=\"USD\">500.00</Amt>",
            "<Amt Ccy=\"USD\" Ccy=\"EUR\">500.00</Amt>",
        ),
        CAMT053.replace("</IBAN>", "</IBAN><Othr><Id>DIFFERENT-ACCOUNT</Id></Othr>"),
        CAMT053.replace("<Cd>OPBD</Cd>", "<Cd>CLBD</Cd>"),
        CAMT053.replace("<Bal><Tp>", "<Bal><Cd>OPBD</Cd><Tp>"),
        CAMT053.replace(
            "<Amt Ccy=\"USD\">500.00</Amt>",
            "<Amt Ccy=\"USD\">-500.00</Amt>",
        ),
        CAMT053.replace(
            "<Amt Ccy=\"USD\">500.00</Amt>",
            "<Amt Ccy=\"USD\">0.00</Amt>",
        ),
        CAMT053.replace("<Cd>BOOK</Cd>", "<Cd>PDNG</Cd>"),
        format!("<!DOCTYPE Document SYSTEM 'file:///not-loaded'>{CAMT053}"),
    ];
    for (index, xml) in cases.into_iter().enumerate() {
        assert!(parse_camt053(&xml, &units).is_err(), "invalid case {index}");
    }

    let absent_value_date = CAMT053.replace("<ValDt><Dt>2026-01-11</Dt></ValDt>", "");
    let statement = parse_camt053(&absent_value_date, &units).unwrap();
    assert_eq!(
        statement.lines[0].value_date,
        statement.lines[0].booking_date
    );
}

#[test]
fn bank_xml_character_references_preserve_values_and_invalid_entities_refuse() {
    let units = UnitCatalog::embedded().unwrap();
    let expected = parse_camt053(CAMT053, &units).unwrap();
    let encoded = CAMT053
        .replace("GB29", "GB&#x32;9")
        .replace("USD", "U&#83;D")
        .replace("2026-01-11", "2026&#45;01&#45;11")
        .replace("500.00", "5&#48;0.00")
        .replace("INV-100", "INV&#45;100")
        .replace("Acme &amp; Co", "Acme &#x26; Co");
    assert_eq!(parse_camt053(&encoded, &units).unwrap(), expected);
    assert_eq!(
        parse_camt053(&format!("\u{feff}{CAMT053}"), &units).unwrap(),
        expected
    );

    for entity in [
        "&unknown;",
        "&unfinished",
        "&#0;",
        "&#xD800;",
        "&#1114112;",
        "&#x110000;",
        "&#x;",
        "&#-1;",
        "raw&text",
        "&#x1;",
        "\u{0}",
    ] {
        let invalid = CAMT053.replace("Acme &amp; Co", entity);
        assert!(
            parse_camt053(&invalid, &units).is_err(),
            "accepted entity {entity:?}"
        );
    }
    assert!(
        parse_camt053(
            &CAMT053.replace("Ccy=\"USD\"", "Ccy=\"U&unknown;D\""),
            &units
        )
        .is_err()
    );
    assert!(parse_camt053(&format!("<!-->{CAMT053}"), &units).is_err());

    // XML decoding is one layer; an escaped ampersand must not turn the
    // subsequent literal character-reference text into a second decode.
    let once = CAMT053.replace("INV-100", "INV&amp;#45;100");
    assert_eq!(
        parse_camt053(&once, &units).unwrap().lines[0].reference,
        "INV&#45;100"
    );

    // Character references are decoded after raw XML whitespace is
    // stripped. Normalize the decoded date, without trimming names or
    // reference text as a side effect of stricter shared date parsing.
    let mut padded_dates = CAMT053.to_owned();
    for date in [
        "2026-01-01",
        "2026-01-31",
        "2026-01-10",
        "2026-01-11",
        "2026-01-15",
        "2026-01-16",
    ] {
        padded_dates = padded_dates.replace(date, &format!("&#32;&#x9;{date}&#x20;&#13;"));
    }
    assert_ne!(padded_dates, CAMT053);
    assert_eq!(parse_camt053(&padded_dates, &units).unwrap(), expected);
    for date in ["2026-01-31", "2026-01-10", "2026-01-11"] {
        let invalid = CAMT053.replace(date, "2026-+1-+5");
        assert!(matches!(
            parse_camt053(&invalid, &units),
            Err(FormatError::Parse { ref detail, .. })
                if detail.contains("invalid YYYY-MM-DD date")
        ));
    }
}

#[test]
fn public_balance_checks_refuse_invalid_magnitudes_currency_changes_and_overflow() {
    let units = UnitCatalog::embedded().unwrap();
    let statement = parse_camt053(CAMT053, &units).unwrap();
    for magnitude in [0, -1, i128::MIN] {
        let mut invalid = statement.clone();
        invalid.lines[0].side = Side::Debit;
        invalid.lines[0].amount.mantissa = magnitude;
        assert!(matches!(
            invalid.verify_internal_balance(),
            Err(FormatError::Parse { .. })
        ));
    }
    let mut overflow = statement.clone();
    overflow.opening_balance = i128::MAX;
    assert!(matches!(
        overflow.verify_internal_balance(),
        Err(FormatError::Overflow { .. })
    ));

    let mut prior = statement;
    prior.lines.clear();
    prior.opening_balance = 0;
    prior.closing_balance = 0;
    prior.sequence_number = u64::MAX;
    let mut next = prior.clone();
    next.sequence_number = 0;
    assert!(matches!(
        verify_statement_sequence_continuity(&[prior.clone(), next.clone()]),
        Err(FormatError::Overflow { .. })
    ));
    prior.sequence_number = 0;
    next.sequence_number = 1;
    next.currency = "EUR".to_owned();
    assert!(matches!(
        verify_statement_sequence_continuity(&[prior, next]),
        Err(FormatError::BankContinuity { .. })
    ));
    assert!(matches!(
        parse_mt940_balance("mt940_v1", "D|2026-01-01|USD|-1.00", &units),
        Err(FormatError::Parse { .. })
    ));
}

#[test]
fn legacy_bank_profiles_refuse_multiple_sources_and_partial_transactions() {
    let units = UnitCatalog::embedded().unwrap();
    let bai2 = "02,OWNER,BANK,1,2026-01-31,2359,USD,1/\n\
03,ACCT,USD,010,10000,015,10100/\n\
16,195,100,2026-01-15,REF,Customer/\n";
    assert_eq!(parse_bai2(bai2, &units).unwrap().closing_balance, 10_100);
    for invalid in [
        format!("{bai2}02,OWNER,BANK,1,2026-02-28,2359,USD,2/\n"),
        format!("{bai2}03,OTHER,USD,010,10000,015,10100/\n"),
        format!("{bai2}16,195/\n"),
        format!("{bai2}88,continued-data/\n"),
        bai2.replace("010,10000,015,10100", "010,10000,015,10100,015,10100"),
        bai2.replace("03,ACCT,USD,010,10000,015,10100/\n", ""),
        bai2.replace("16,195,", "16,999,"),
        bai2.replace("16,195,", "49,0/\n16,195,"),
    ] {
        assert!(
            parse_bai2(&invalid, &units).is_err(),
            "accepted BAI2 {invalid}"
        );
    }

    let mt940 = ":20:STATEMENT\n:25:ACCT\n:28C:1/1\n\
:60F:C|2026-01-01|USD|100.00\n\
:61:2026-01-15|C|1.00|REF|Customer\n\
:62F:C|2026-01-31|USD|101.00\n";
    assert_eq!(parse_mt940(mt940, &units).unwrap().closing_balance, 10_100);
    for invalid in [
        format!("{mt940}:25:OTHER\n"),
        format!("{mt940}:28C:2/1\n"),
        format!("{mt940}:60F:C|2026-01-01|USD|100.00\n"),
        format!("{mt940}:62F:C|2026-01-31|USD|101.00\n"),
        format!("{mt940}:62M:C|2026-01-31|USD|101.00\n"),
        format!("{mt940}:61:2026-01-31|C|1.00|LATE\n"),
        mt940.replace(":60F:", ":60M:"),
        mt940.replace(":25:ACCT\n", ""),
        mt940.replace(":28C:1/1\n", ""),
        mt940.replace("2026-01-31|USD|101.00", "2026-01-31|EUR|101.00"),
    ] {
        assert!(
            parse_mt940(&invalid, &units).is_err(),
            "accepted MT940 {invalid}"
        );
    }

    let ofx = "<OFX><TRNUID>1</TRNUID><CURDEF>USD</CURDEF><ACCTID>ACCT</ACCTID>\
<OPENBAL>100.00</OPENBAL>\
<STMTTRN><DTPOSTED>2026-01-15</DTPOSTED><TRNAMT>1.00</TRNAMT><FITID>REF</FITID><NAME>Customer</NAME></STMTTRN>\
<LEDGERBAL><BALAMT>101.00</BALAMT><DTASOF>2026-01-31</DTASOF></LEDGERBAL></OFX>";
    assert_eq!(parse_ofx_qbo(ofx, &units).unwrap().closing_balance, 10_100);
    for extra in [
        "<ACCTID>OTHER</ACCTID>",
        "<CURDEF>EUR</CURDEF>",
        "<OPENBAL>100.00</OPENBAL>",
        "<LEDGERBAL><BALAMT>101.00</BALAMT><DTASOF>2026-01-31</DTASOF></LEDGERBAL>",
        "<TRNUID>2</TRNUID>",
        "<STMTTRN><TRNAMT>1.00</TRNAMT>",
        "</STMTTRN>",
    ] {
        let invalid = ofx.replace("</OFX>", &format!("{extra}</OFX>"));
        assert!(
            parse_ofx_qbo(&invalid, &units).is_err(),
            "accepted OFX {invalid}"
        );
    }
    let duplicate_amount = ofx.replace(
        "<TRNAMT>1.00</TRNAMT>",
        "<TRNAMT>1.00</TRNAMT><TRNAMT>2.00</TRNAMT>",
    );
    assert!(parse_ofx_qbo(&duplicate_amount, &units).is_err());

    let fake_metadata = "<!--<TRNUID>9</TRNUID><CURDEF>EUR</CURDEF><ACCTID>OTHER</ACCTID>\
<OPENBAL>100.00</OPENBAL><LEDGERBAL><BALAMT>999.00</BALAMT><DTASOF>2027-01-31</DTASOF></LEDGERBAL>-->";
    let commented = ofx.replace("<OFX>", &format!("<OFX>{fake_metadata}"));
    assert_eq!(
        parse_ofx_qbo(&commented, &units).unwrap(),
        parse_ofx_qbo(ofx, &units).unwrap()
    );
    let imbalanced = ofx.replace("<OPENBAL>100.00</OPENBAL>", "<OPENBAL>999.00</OPENBAL>");
    let shadowed = imbalanced.replace("<OFX>", &format!("<OFX>{fake_metadata}"));
    assert!(matches!(
        parse_ofx_qbo(&shadowed, &units),
        Err(FormatError::BankContinuity { .. })
    ));

    let encoded = ofx
        .replace("ACCT</ACCTID>", "AC&#67;T</ACCTID>")
        .replace("<TRNAMT>1.00", "<TRNAMT>&#49;.00")
        .replace("<FITID>REF", "<FITID>R&#x45;F");
    assert_eq!(
        parse_ofx_qbo(&encoded, &units).unwrap(),
        parse_ofx_qbo(ofx, &units).unwrap()
    );
    assert!(parse_ofx_qbo(&ofx.replace("Customer", "Customer &unknown;"), &units).is_err());

    let expected = parse_ofx_qbo(ofx, &units).unwrap();
    for tag in ["DTASOF", "DTPOSTED"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let padded = ofx
            .replace(&open, &format!("{open}&#32;&#x9;"))
            .replace(&close, &format!("&#x20;&#13;{close}"));
        assert_ne!(padded, ofx);
        assert_eq!(parse_ofx_qbo(&padded, &units).unwrap(), expected);
        let date = ofx
            .split_once(&open)
            .unwrap()
            .1
            .split_once(&close)
            .unwrap()
            .0;
        let invalid = ofx.replace(date, "2026-+1-+5");
        assert!(matches!(
            parse_ofx_qbo(&invalid, &units),
            Err(FormatError::Parse { ref detail, .. })
                if detail.contains("invalid YYYY-MM-DD date")
        ));
    }

    // Only date scalars normalize decoded whitespace. Preserve the
    // existing exact decoded text of the statement's identity fields.
    let spaced_text = ofx
        .replace("<ACCTID>ACCT</ACCTID>", "<ACCTID>&#32;ACCT&#x20;</ACCTID>")
        .replace("<FITID>REF</FITID>", "<FITID>&#32;REF&#x20;</FITID>")
        .replace("<NAME>Customer</NAME>", "<NAME>&#32;Customer&#x20;</NAME>");
    let parsed = parse_ofx_qbo(&spaced_text, &units).unwrap();
    assert_eq!(parsed.instrument_account_id, " ACCT ");
    assert_eq!(parsed.lines[0].reference, " REF ");
    assert_eq!(parsed.lines[0].counterparty, " Customer ");
    assert_eq!(parsed.statement_date, expected.statement_date);
    assert_eq!(parsed.closing_balance, 10_100);
}

const CSV_HEADER: &str = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference";

fn csv_statement() -> String {
    format!(
        "{CSV_HEADER}\n1,ACCT-001,USD,2026-01-31,0.00,1.00,2026-01-10,2026-01-10,CRDT,1.00,Customer,INV-100\n"
    )
}

#[test]
fn bank_csv_preserves_quoted_fields_and_refuses_ambiguous_layouts() {
    let units = UnitCatalog::embedded().unwrap();
    let csv = format!(
        "\u{feff}{CSV_HEADER}\r\n1,ACCT-001,USD,2026-01-31,0.00,1.00,2026-01-10,2026-01-10,CRDT,1.00,\"Acme, \"\"Ltd\"\"\",\"invoice\n100\"\r\n"
    );
    let statement = parse_bank_csv(&csv, &units).unwrap();
    assert_eq!(statement.lines.len(), 1);
    assert_eq!(statement.lines[0].amount.mantissa, 100);
    assert_eq!(statement.lines[0].counterparty, "Acme, \"Ltd\"");
    assert_eq!(statement.lines[0].reference, "invoice\n100");
    for bad in [
        csv_statement().replace("side,amount", "amount,side"),
        csv_statement().replace("currency,statement_date", "currency,currency"),
        csv_statement().replacen("reference", "reference,ignored", 1),
        csv_statement().replace("Customer,INV-100", "Customer"),
        csv_statement().replace("Customer,INV-100", "Customer,INV-100,"),
        csv_statement().replace("Customer,INV-100", "Customer,INV-100,ignored"),
        csv_statement().replace("Customer,INV-100", "\"Customer,INV-100"),
        csv_statement().replace("Customer,INV-100", "\"Customer\"lost,INV-100"),
        csv_statement().replace("Customer,INV-100", "Cus\"tomer,INV-100"),
        csv_statement().replace("CRDT,1.00", "CRDT,1e0"),
        csv_statement().replace("ACCT-001", ""),
    ] {
        assert!(parse_bank_csv(&bad, &units).is_err(), "accepted {bad:?}");
    }
}

#[test]
fn a_banks_own_columns_need_a_layout_and_the_error_names_the_expected_ones() {
    let units = UnitCatalog::embedded().unwrap();
    for own in [
        "date,description,amount,balance\n2026-01-10,Customer,1.00,1.00\n".to_owned(),
        "\u{feff}Date;Description;Amount\r\n10/01/2026;Customer;1,00\r\n".to_owned(),
        // More columns than the twelve fail before the header is compared.
        format!("{CSV_HEADER},branch\n"),
    ] {
        assert!(bank_csv_needs_layout(&own), "{own:?}");
        assert!(parse_bank_csv(&own, &units).is_err(), "{own:?}");
    }
    for plain in [
        csv_statement(),
        csv_statement().replace("CRDT,1.00", "CRDT,1e0"),
        format!(
            "\u{feff}\"{}\"\r\n",
            CSV_HEADER.split(',').collect::<Vec<_>>().join("\",\"")
        ),
        String::new(),
    ] {
        assert!(!bank_csv_needs_layout(&plain), "{plain:?}");
    }
    assert!(matches!(
        parse_bank_csv("date,amount\n", &units),
        Err(FormatError::Parse { detail, .. })
            if detail.contains("[\"date\", \"amount\"]") && detail.contains("\"value_date\"")
    ));
}

#[test]
fn bank_csv_requires_one_consistent_statement_date() {
    let units = UnitCatalog::embedded().unwrap();
    let csv = format!(
        "{CSV_HEADER}\n1,ACCT-001,USD,2026-01-31,0.00,2.00,2026-01-10,2026-01-10,CRDT,1.00,A,1\n1,ACCT-001,USD,2026-02-28,0.00,2.00,2026-01-10,2026-01-10,CRDT,1.00,B,2\n"
    );
    assert!(matches!(
        parse_bank_csv(&csv, &units),
        Err(FormatError::Parse { detail, .. }) if detail.contains("header")
    ));
}

#[test]
fn bank_csv_mt940_and_camt052_parse_and_verify_continuity() {
    let units = UnitCatalog::embedded().unwrap();

    let csv = "\
sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference
1,ACCT-001,USD,2026-01-31,1000.00,1250.00,2026-01-10,2026-01-10,CRDT,500.00,Acme Customer,INV-100
1,ACCT-001,USD,2026-01-31,1000.00,1250.00,2026-01-15,2026-01-15,DBIT,250.00,Cloud Hosting,BILL-200
";
    let stmt_csv = parse_bank_csv(csv, &units).unwrap();
    assert_eq!(stmt_csv.lines.len(), 2);
    assert_eq!(stmt_csv.opening_balance, 100_000);
    assert_eq!(stmt_csv.closing_balance, 125_000);

    let mt940 = "\
:20:STMT202602
:25:ACCT-001
:28C:2/1
:60F:C|2026-02-01|USD|1250.00
:61:2026-02-05|C|300.00|INV-101|Beta Corp
:61:2026-02-12|D|50.00|FEE-02|Bank Service Fee
:62F:C|2026-02-28|USD|1500.00
";
    let stmt_mt = parse_mt940(mt940, &units).unwrap();
    assert_eq!(stmt_mt.lines.len(), 2);
    assert_eq!(stmt_mt.opening_balance, 125_000);
    assert_eq!(stmt_mt.closing_balance, 150_000);

    verify_statement_sequence_continuity(&[stmt_csv, stmt_mt]).unwrap();

    let camt052 = "\
<BkToCstmrAcctRpt>
  <Rpt>
    <ElctrncSeqNb>3</ElctrncSeqNb>
    <Acct><Id>ACCT-001</Id><Ccy>USD</Ccy></Acct>
    <Bal><Cd>OPBD</Cd><Amt>1500.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt>2026-03-01</Dt></Bal>
    <Bal><Cd>ITBD</Cd><Amt>1425.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Dt>2026-03-15</Dt></Bal>
    <Ntry>
      <Amt>75.00</Amt><CdtDbtInd>DBIT</CdtDbtInd>
      <BookgDt>2026-03-10</BookgDt><ValDt>2026-03-10</ValDt>
      <AcctSvcrRef>WIRE-301</AcctSvcrRef><Nm>Vendor Co</Nm>
    </Ntry>
  </Rpt>
</BkToCstmrAcctRpt>";
    let stmt_052 = parse_camt052(camt052, &units).unwrap();
    assert_eq!(stmt_052.lines.len(), 1);
    assert_eq!(stmt_052.closing_balance, 142_500);
}

const STANDARD_MT940: &str = "\
:20:REAL-STMT-1
:21:RELATED
:25:ACCT-001
:28C:00001/00001
:60F:C251231USD1000,
:61:2601020101CD500,25NTRFINV-100//BANK-001
:86:Acme Customer
Invoice 100
:61:2601050105D100,20FCHGNONREF
:86:Bank fee
:61:260106RCD25,05NTRFRETURN-1
:61:260107RD10,NTRFRETURN-2
:62F:C260131USD1385,
:64:C260131USD1300,
:65:C260202USD1400,
";

#[test]
fn swift_mt940_parses_sample() {
    let units = UnitCatalog::embedded().unwrap();
    let statement = parse_mt940(STANDARD_MT940, &units).unwrap();
    assert_eq!(statement.format_name, "swift_mt940");
    assert_eq!(statement.instrument_account_id, "ACCT-001");
    assert_eq!(statement.sequence_number, 1);
    assert_eq!(statement.currency, "USD");
    assert_eq!(statement.statement_date.render(), "2026-01-31");
    assert_eq!(statement.opening_balance, 100_000);
    assert_eq!(statement.closing_balance, 138_500);
    assert_eq!(statement.lines.len(), 4);
    statement.verify_internal_balance().unwrap();
}

#[test]
fn mt940_standard_records_round_trip_through_bank_csv() {
    let units = UnitCatalog::embedded().unwrap();
    let statement = parse_mt940(STANDARD_MT940, &units).unwrap();
    assert_eq!(statement.instrument_account_id, "ACCT-001");
    assert_eq!(statement.sequence_number, 1);
    assert_eq!(statement.currency, "USD");
    assert_eq!(statement.statement_date.render(), "2026-01-31");
    assert_eq!(statement.opening_balance, 100_000);
    assert_eq!(statement.closing_balance, 138_500);
    assert_eq!(statement.lines.len(), 4);
    assert_eq!(statement.lines[0].booking_date.render(), "2026-01-01");
    assert_eq!(statement.lines[0].value_date.render(), "2026-01-02");
    assert_eq!(statement.lines[0].reference, "INV-100//BANK-001");
    assert_eq!(
        statement.lines[0].counterparty,
        "Acme Customer\nInvoice 100"
    );
    assert_eq!(
        statement
            .lines
            .iter()
            .map(|line| (line.side, line.amount.mantissa))
            .collect::<Vec<_>>(),
        vec![
            (Side::Credit, 50_025),
            (Side::Debit, 10_020),
            (Side::Debit, 2_505),
            (Side::Credit, 1_000),
        ]
    );
    assert_eq!(
        parse_mt940(&STANDARD_MT940.replace('\n', "\r\n"), &units).unwrap(),
        statement
    );

    // Exercise every projected field through the independent CSV reader,
    // including quoted multiline narrative and exact integer amounts.
    let decimal = |mantissa: i128| format!("{}.{:02}", mantissa / 100, mantissa % 100);
    let mut csv = format!("{CSV_HEADER}\n");
    for line in &statement.lines {
        let side = if line.side == Side::Credit {
            "CRDT"
        } else {
            "DBIT"
        };
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},\"{}\",\"{}\"\n",
            statement.sequence_number,
            statement.instrument_account_id,
            statement.currency,
            statement.statement_date.render(),
            decimal(statement.opening_balance),
            decimal(statement.closing_balance),
            line.booking_date.render(),
            line.value_date.render(),
            side,
            decimal(line.amount.mantissa),
            line.counterparty.replace('"', "\"\""),
            line.reference.replace('"', "\"\""),
        ));
    }
    let mut round_trip = parse_bank_csv(&csv, &units).unwrap();
    round_trip.format_name = statement.format_name;
    assert_eq!(round_trip, statement);

    let year_boundary = STANDARD_MT940.replace("2601020101", "2512310101");
    let rolled = parse_mt940(&year_boundary, &units).unwrap();
    assert_eq!(rolled.lines[0].booking_date.render(), "2026-01-01");
    assert_eq!(rolled.lines[0].value_date.render(), "2025-12-31");
}

#[test]
fn mt940_standard_supports_overdrafts_integer_units_and_empty_statements() {
    let units = UnitCatalog::embedded().unwrap();
    let source = "\
:20:JPY-STMT
:25:JPY-ACCOUNT
:28C:1
:60F:D260101JPY100,
:61:260102CY25,S103REF
:62F:D260131JPY75,
";
    let statement = parse_mt940(source, &units).unwrap();
    assert_eq!(statement.opening_balance, -100);
    assert_eq!(statement.closing_balance, -75);
    assert_eq!(statement.lines[0].amount.mantissa, 25);
    assert_eq!(statement.lines[0].side, Side::Credit);
    let empty = source
        .replace(":61:260102CY25,S103REF\n", "")
        .replace("JPY75,", "JPY100,");
    assert!(parse_mt940(&empty, &units).unwrap().lines.is_empty());
    assert!(parse_mt940(&source.replace("25,", "25,0"), &units).is_err());
    assert!(mt940_amount("2,", 38).is_err());
    assert!(mt940_amount("0,", 39).is_err());
}

#[test]
fn mt940_final_statement_information_preserves_every_booked_field() {
    let units = UnitCatalog::embedded().unwrap();
    let expected = parse_mt940(STANDARD_MT940, &units).unwrap();
    let without_available = STANDARD_MT940
        .replace(":64:C260131USD1300,\n", "")
        .replace(":65:C260202USD1400,\n", "");
    let boundary_note = std::iter::repeat_n("x".repeat(65), 6)
        .collect::<Vec<_>>()
        .join("\n");
    for balances in [STANDARD_MT940, without_available.as_str()] {
        for note in [
            "Statement information",
            "NAME ACCOUNT OWNER: Demo\nACCOUNT DESCRIPTION: CURRENT ACCOUNT\nIBAN: ACCOUNT-1",
            boundary_note.as_str(),
        ] {
            let source = format!("{balances}:86:{note}\n");
            assert_eq!(parse_mt940(&source, &units).unwrap(), expected);
            assert_eq!(
                parse_mt940(&source.replace('\n', "\r\n"), &units).unwrap(),
                expected
            );
            let unbalanced = source.replace("C260131USD1385,", "C260131USD1386,");
            assert!(matches!(
                parse_mt940(&unbalanced, &units),
                Err(FormatError::BankContinuity { .. })
            ));
        }
    }
    let empty = ":20:EMPTY\n:25:ACCT-001\n:28C:2\n:60F:C260201USD1385,\n:62F:C260228USD1385,\n";
    assert_eq!(
        parse_mt940(&format!("{empty}:86:No activity\n"), &units).unwrap(),
        parse_mt940(empty, &units).unwrap()
    );
}

#[test]
fn mt940_information_keeps_valid_projection_and_line_endings() {
    let units = UnitCatalog::embedded().unwrap();
    let expected = parse_mt940(STANDARD_MT940, &units).unwrap();
    let padded = STANDARD_MT940.replace(
        ":86:Acme Customer\nInvoice 100\n",
        ":86:  Acme Customer  \n  Invoice 100  \n",
    );
    let boundary_line = format!(" {} ", "x".repeat(63));
    let boundary_note = std::iter::repeat_n(boundary_line.as_str(), 6)
        .collect::<Vec<_>>()
        .join("\n");
    let final_note = format!("{padded}:86:{boundary_note}\n");
    for source in [padded, final_note] {
        assert_eq!(parse_mt940(&source, &units).unwrap(), expected);
        assert_eq!(
            parse_mt940(&source.replace('\n', "\r\n"), &units).unwrap(),
            expected
        );
    }
    let transaction_note = STANDARD_MT940.replace(
        ":86:Acme Customer\nInvoice 100\n",
        &format!(":86:{boundary_note}\n"),
    );
    let mut expected = expected;
    expected.lines[0].counterparty = std::iter::repeat_n("x".repeat(63), 6)
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(parse_mt940(&transaction_note, &units).unwrap(), expected);
    assert_eq!(
        parse_mt940(&transaction_note.replace('\n', "\r\n"), &units).unwrap(),
        expected
    );
}

#[test]
fn mt940_information_checks_physical_lines_before_normalizing() {
    let units = UnitCatalog::embedded().unwrap();
    let invalid = [
        "\tFirst".to_owned(),
        "First\t".to_owned(),
        "First\n\tSecond".to_owned(),
        "First\nSecond\t".to_owned(),
        "\u{b}First".to_owned(),
        "First\u{85}".to_owned(),
        format!(" {}", "x".repeat(65)),
        format!("{} ", "x".repeat(65)),
        format!("First\n {}", "x".repeat(65)),
        format!("First\n{} ", "x".repeat(65)),
        "First\n\nSecond".to_owned(),
        "First\n   \nSecond".to_owned(),
        "First\n\t\nSecond".to_owned(),
        "1\n2\n3\n\n4\n5\n6".to_owned(),
        "First\n".to_owned(),
    ];
    let mut accepted = Vec::new();
    for (index, note) in invalid.iter().enumerate() {
        let transaction =
            STANDARD_MT940.replace(":86:Acme Customer\nInvoice 100\n", &format!(":86:{note}\n"));
        let final_note = format!("{STANDARD_MT940}:86:{note}\n");
        for (location, source) in [("transaction", transaction), ("final", final_note)] {
            for (ending, source) in [
                ("LF", source.clone()),
                ("CRLF", source.replace('\n', "\r\n")),
            ] {
                if parse_mt940(&source, &units).is_ok() {
                    accepted.push((index, location, ending));
                }
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted malformed physical information: {accepted:?}"
    );
}

#[test]
fn mt940_final_statement_information_refuses_invalid_text_and_record_order() {
    let units = UnitCatalog::embedded().unwrap();
    let valid = format!("{STANDARD_MT940}:86:Statement information\n");
    let invalid = [
        format!("{STANDARD_MT940}:86:\n"),
        format!("{STANDARD_MT940}:86:{}\n", "x".repeat(66)),
        format!("{STANDARD_MT940}:86:1\n2\n3\n4\n5\n6\n7\n"),
        format!("{STANDARD_MT940}:86:Bank\0note\n"),
        format!("{STANDARD_MT940}:86:Bank\tnote\n"),
        format!("{valid}:86:Duplicate statement note\n"),
        format!("{valid}:64:C260131USD1300,\n"),
        format!("{valid}:65:C260202USD1400,\n"),
        format!("{valid}:61:260131C1,NTRFLATE\n"),
        format!("{valid}:99:UNKNOWN\n"),
    ];
    for (index, source) in invalid.iter().enumerate() {
        assert!(
            parse_mt940(source, &units).is_err(),
            "accepted invalid final MT940 information case {index}"
        );
    }
}

#[test]
fn mt940_standard_refuses_malformed_ambiguous_and_partial_statements() {
    let units = UnitCatalog::embedded().unwrap();
    let invalid = [
        STANDARD_MT940.replace("2601020101", "2602300101"),
        STANDARD_MT940.replace("2601020101", "2601020230"),
        STANDARD_MT940.replace("2601020101", "260102010"),
        STANDARD_MT940.replace("CD500,25", "CX500,25"),
        STANDARD_MT940.replace("CD500,25", "CD-500,25"),
        STANDARD_MT940.replace("CD500,25", "CD+500,25"),
        STANDARD_MT940.replace("CD500,25", "CD0,"),
        STANDARD_MT940.replace("CD500,25", "CD500,250"),
        STANDARD_MT940.replace("CD500,25", "CD5e2"),
        STANDARD_MT940.replace("CD500,25", "CD500.25"),
        STANDARD_MT940.replace("CD500,25", "CD,25"),
        STANDARD_MT940.replace("CD500,25", "CD5,00,25"),
        STANDARD_MT940.replace("CD500,25", "CD170141183460469231731687303715884105728,"),
        STANDARD_MT940.replace("NTRFINV-100", "QTRFINV-100"),
        STANDARD_MT940.replace("NTRFINV-100", "STRFINV-100"),
        STANDARD_MT940.replace("INV-100//BANK-001", ""),
        STANDARD_MT940.replace("INV-100//BANK-001", "REFERENCE-IS-TOO-LONG"),
        STANDARD_MT940.replace("INV-100//BANK-001", "INV-100//BANK-001//EXTRA"),
        STANDARD_MT940.replace("INV-100//BANK-001", "INV-100//"),
        STANDARD_MT940.replace("C260131USD1385,", "C260131EUR1385,"),
        STANDARD_MT940.replace("C260131USD1385,", "C260131USD1386,"),
        STANDARD_MT940.replace("C251231USD1000,", "C270101USD1000,"),
        STANDARD_MT940.replace("C251231USD1000,", "C250101USD1000,"),
        STANDARD_MT940.replace("C251231USD1000,", "C251231ZZZ1000,"),
        STANDARD_MT940.replace(":20:REAL-STMT-1\n", ""),
        STANDARD_MT940.replace(":28C:00001/00001", ":28C:1/2"),
        STANDARD_MT940.replace(":28C:00001/00001", ":28C:1/1/1"),
        STANDARD_MT940.replace(":28C:00001/00001", ":28C:18446744073709551616"),
        STANDARD_MT940.replace(":60F:", ":60M:"),
        STANDARD_MT940.replace(":62F:", ":62M:"),
        STANDARD_MT940.replace(":62F:C260131USD1385,\n", ""),
        STANDARD_MT940.replace(":61:260102", ":86:ORPHAN\n:61:260102"),
        STANDARD_MT940.replace(":61:260102", ":99:UNKNOWN\n:61:260102"),
        STANDARD_MT940.replace(":61:260102", ":61BROKEN\n:61:260102"),
        STANDARD_MT940.replace("Invoice 100", "1\n2\n3\n4\n5\n6"),
        STANDARD_MT940.replace("Invoice 100", &"x".repeat(66)),
        STANDARD_MT940.replace(":62F:C260131USD1385,", ":62F:C|2026-01-31|USD|1385.00"),
        format!("{STANDARD_MT940}:61:260131C1,NTRFLATE\n"),
        format!("{STANDARD_MT940}:25:OTHER\n"),
        format!("{STANDARD_MT940}{STANDARD_MT940}"),
    ];
    for (index, source) in invalid.into_iter().enumerate() {
        assert!(
            parse_mt940(&source, &units).is_err(),
            "accepted malformed MT940 case {index}: {source}"
        );
    }
    // The continuity rule itself, not another check, refuses a booked
    // closing balance the opening balance and activity do not reach
    // (fa-d22b).
    let unreached = STANDARD_MT940.replace("C260131USD1385,", "C260131USD1386,");
    let refused = parse_mt940(&unreached, &units);
    assert!(
        matches!(refused, Err(FormatError::BankContinuity { .. })),
        "{refused:?}"
    );

    // An equal-and-opposite pair must not disappear just because the
    // statement's booked closing balance is unchanged.
    let balanced_pair = STANDARD_MT940.replace(
        ":62F:",
        ":61:260131C1,NTRFPAIR\n:61:260131D1,NTRFPAIR\n:62F:",
    );
    let statement = parse_mt940(&balanced_pair, &units).unwrap();
    assert_eq!(statement.lines.len(), 6);
    assert_eq!(statement.lines[4].line_ordinal, 5);
    assert_eq!(statement.lines[5].line_ordinal, 6);
    assert_ne!(
        statement.lines[4].line_digest,
        statement.lines[5].line_digest
    );
}

/// A standard BAI version 2 file: one 125.00 USD wire credit on the as-of
/// day, value dated by funds type V. Account control total = 03 amounts
/// (0 + 12500 + 12500) + the 16 amount (12500) = 37500 over 3 records.
const STANDARD_BAI2: &str = "01,BANKID,CUSTID,260305,0600,7,,,2/\n\
02,CUSTID,BANKID,1,260305,2359,USD,2/\n\
03,GB29NWBK60161331926819,USD,010,0,,,015,12500,,,100,12500,1,Z/\n\
16,195,12500,V,260305,,WIRE-125,CUST-125,Customer, Co/\n\
49,37500,3/\n\
98,37500,1,5/\n\
99,37500,1,7/\n";

#[test]
fn standard_bai2_reads_a_bank_file_with_its_control_totals() {
    let units = UnitCatalog::embedded().unwrap();
    let statement = parse_bai2(STANDARD_BAI2, &units).unwrap();
    assert_eq!(statement.format_name, "bai2_v2");
    assert_eq!(statement.instrument_account_id, "GB29NWBK60161331926819");
    assert_eq!(statement.sequence_number, 7);
    assert_eq!(statement.currency, "USD");
    assert_eq!(statement.statement_date.render(), "2026-03-05");
    assert_eq!(
        (statement.opening_balance, statement.closing_balance),
        (0, 12_500)
    );
    assert_eq!(statement.lines.len(), 1);
    let line = &statement.lines[0];
    assert_eq!(line.side, Side::Credit);
    assert_eq!(line.amount.mantissa, 12_500);
    assert_eq!(line.booking_date.render(), "2026-03-05");
    assert_eq!(line.value_date.render(), "2026-03-05");
    assert_eq!(line.reference, "WIRE-125");
    // The text keeps its comma: it runs to the end of the record.
    assert_eq!(line.counterparty, "Customer, Co");
    // CRLF line ends read the same.
    assert_eq!(
        parse_bai2(&STANDARD_BAI2.replace('\n', "\r\n"), &units).unwrap(),
        statement
    );

    // An 88 continues the 16's text and counts as a record.
    let continued = STANDARD_BAI2
        .replace("Customer, Co/\n", "Customer, Co\n88,Ltd/\n")
        .replace("49,37500,3/", "49,37500,4/")
        .replace("98,37500,1,5/", "98,37500,1,6/")
        .replace("99,37500,1,7/", "99,37500,1,8/");
    let statement = parse_bai2(&continued, &units).unwrap();
    assert_eq!(statement.lines[0].counterparty, "Customer, Co Ltd");

    // Distributed availability (S, D) and a debit with no text: the
    // availability amounts are not control-total amounts.
    let distributed = "01,BANKID,CUSTID,260305,0600,8,,,2/\n\
02,CUSTID,BANKID,1,260305,2359,,2/\n\
03,ACCT-1,,010,10000,,,015,7500,,/\n\
16,175,1000,S,1000,0,0,DEP-1,,Deposit/\n\
16,475,3000,D,2,1,2000,2,1000,CHK-1001,1001/\n\
16,475,500,0,FEE-1,/\n\
49,22000,5/\n\
98,22000,1,7/\n\
99,22000,1,9/\n";
    let statement = parse_bai2(distributed, &units).unwrap();
    assert_eq!(statement.currency, "USD", "a blank currency is USD");
    assert_eq!(
        statement
            .lines
            .iter()
            .map(|l| (l.side, l.amount.mantissa, l.reference.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (Side::Credit, 1_000, "DEP-1"),
            (Side::Debit, 3_000, "CHK-1001"),
            (Side::Debit, 500, "FEE-1"),
        ]
    );
}

/// Planted: each integrity rule refuses the file.
#[test]
fn standard_bai2_refuses_wrong_totals_counts_classes_and_continuity() {
    let units = UnitCatalog::embedded().unwrap();
    for (what, invalid) in [
        (
            "account control",
            STANDARD_BAI2.replace("49,37500,3/", "49,37501,3/"),
        ),
        (
            "account records",
            STANDARD_BAI2.replace("49,37500,3/", "49,37500,4/"),
        ),
        (
            "group control",
            STANDARD_BAI2.replace("98,37500,1,5/", "98,37400,1,5/"),
        ),
        (
            "group accounts",
            STANDARD_BAI2.replace("98,37500,1,5/", "98,37500,2,5/"),
        ),
        (
            "file records",
            STANDARD_BAI2.replace("99,37500,1,7/", "99,37500,1,8/"),
        ),
        (
            "group status",
            STANDARD_BAI2.replace("02,CUSTID,BANKID,1,", "02,CUSTID,BANKID,4,"),
        ),
        ("version", STANDARD_BAI2.replace(",,,2/\n02", ",,,3/\n02")),
        ("file id", STANDARD_BAI2.replace("0600,7,", "0600,X7,")),
        ("type class", STANDARD_BAI2.replace("16,195,", "16,799,")),
        (
            "funds type",
            STANDARD_BAI2.replace(",V,260305,", ",Q,260305,"),
        ),
        (
            "value date",
            STANDARD_BAI2.replace(",V,260305,", ",V,261305,"),
        ),
        (
            "distribution count overflow u64 max",
            STANDARD_BAI2.replace(",V,260305,,", ",D,18446744073709551615,0,0,"),
        ),
        (
            "distribution count overflow half usize",
            STANDARD_BAI2.replace(",V,260305,,", ",D,9223372036854775808,0,0,"),
        ),
        ("closing ledger", STANDARD_BAI2.replace("015,12500,,,", "")),
        (
            "orphan 88",
            STANDARD_BAI2.replace("49,37500,3/\n", "49,37500,3/\n88,more/\n"),
        ),
        (
            "second account",
            STANDARD_BAI2.replace("49,37500,3/\n", "49,37500,3/\n03,OTHER,USD,010,0,,/\n"),
        ),
        ("after trailer", format!("{STANDARD_BAI2}01,AGAIN/\n")),
    ] {
        assert!(
            parse_bai2(&invalid, &units).is_err(),
            "{what}: accepted {invalid}"
        );
    }
    // Opening + details != closing, with totals that agree with the
    // amounts: the continuity rule refuses it.
    let discontinuous = STANDARD_BAI2
        .replace("015,12500,", "015,12400,")
        .replace("49,37500,3/", "49,37400,3/")
        .replace("98,37500,1,5/", "98,37400,1,5/")
        .replace("99,37500,1,7/", "99,37400,1,7/");
    assert!(matches!(
        parse_bai2(&discontinuous, &units),
        Err(FormatError::BankContinuity { .. })
    ));
}
