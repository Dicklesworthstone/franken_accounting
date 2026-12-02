//! OECD SAF-T v2.0 XML audit file writer and round-trip reader with
//! coordinate certificate and `FA-INV-04` refold verification (plan §16.3,
//! bead `fa-npi`).

use fa_model::EntryClass;
use fa_money::{Amount, Side};

use crate::bank::camt_attribute;
use crate::{
    ExportCoordinate, FormatAccount, FormatAssertion, FormatEntry, FormatError, FormatJournal,
    FormatLeg, UnitCatalog, format_account_type, format_date_iso, format_dimension_set,
    format_exact_decimal, hex_decode, hex_encode, parse_account_type, parse_date_iso,
    parse_dimension_set, parse_exact_decimal,
};

const FMT: &str = "oecd_saft_v2";
const DIMENSION_NAMESPACE: &str = "urn:frankenaccounting:saft:extensions:v1";
const DIMENSION_ENCODING: &str = "fa-dimension-ids-v1";

/// Write a [`FormatJournal`] as a canonical OECD SAF-T v2.0 XML document.
pub fn write_saft_xml(journal: &FormatJournal) -> Result<String, FormatError> {
    journal.validate_dimensions()?;
    let dimensions = journal.has_dimensions();
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    if dimensions {
        xml.push_str(&format!(
            "<AuditFile xmlns=\"urn:OECD:StandardAuditFile-Taxation/2.00\" xmlns:fa=\"{DIMENSION_NAMESPACE}\">\n"
        ));
    } else {
        xml.push_str("<AuditFile xmlns=\"urn:OECD:StandardAuditFile-Taxation/2.00\">\n");
    }
    xml.push_str("  <Header>\n");
    xml.push_str("    <AuditFileVersion>2.00</AuditFileVersion>\n");
    xml.push_str(&format!(
        "    <CompanyName>{}</CompanyName>\n",
        xml_escape(&journal.coordinate.book_name)
    ));
    xml.push_str(&format!(
        "    <DefaultCurrencyCode>{}</DefaultCurrencyCode>\n",
        xml_escape(&journal.coordinate.base_unit_code)
    ));
    xml.push_str(&format!(
        "    <DefaultCurrencyScale>{}</DefaultCurrencyScale>\n",
        journal.coordinate.base_unit_scale
    ));
    xml.push_str(&format!(
        "    <SelectionEndDate>{}</SelectionEndDate>\n",
        format_date_iso(journal.coordinate.effective_through)
    ));
    xml.push_str(&format!(
        "    <KnownAtSeq>{}</KnownAtSeq>\n",
        journal.coordinate.known_at_seq
    ));
    xml.push_str(&format!(
        "    <ContentDigest>{}</ContentDigest>\n",
        hex_encode(&journal.coordinate.content_digest)
    ));
    xml.push_str(&format!(
        "    <CertificateDigest>{}</CertificateDigest>\n",
        hex_encode(&journal.coordinate.certificate_digest)
    ));
    if let Some(code) = &journal.coordinate.account_scope {
        xml.push_str(&format!(
            "    <AccountScope>{}</AccountScope>\n",
            xml_escape(code)
        ));
    }
    if dimensions {
        xml.push_str(&format!(
            "    <fa:DimensionEncoding>{DIMENSION_ENCODING}</fa:DimensionEncoding>\n"
        ));
    }
    xml.push_str("  </Header>\n");

    xml.push_str("  <MasterFiles>\n");
    xml.push_str("    <GeneralLedgerAccounts>\n");
    for acct in &journal.accounts {
        let side_str = match acct.normal_side {
            Side::Debit => "Debit",
            Side::Credit => "Credit",
        };
        xml.push_str("      <Account>\n");
        xml.push_str(&format!(
            "        <AccountID>{}</AccountID>\n",
            xml_escape(&acct.code)
        ));
        xml.push_str(&format!(
            "        <AccountDescription>{}</AccountDescription>\n",
            xml_escape(&acct.name)
        ));
        xml.push_str(&format!(
            "        <AccountType>{}</AccountType>\n",
            format_account_type(acct.account_type)
        ));
        xml.push_str(&format!("        <NormalSide>{side_str}</NormalSide>\n"));
        if !acct.roles.is_empty() {
            for role in &acct.roles {
                if role.is_empty() || role.contains(',') {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid account role {role:?} on account {}", acct.code),
                    });
                }
            }
            xml.push_str(&format!(
                "        <AccountRolesV1>{}</AccountRolesV1>\n",
                xml_escape(&acct.roles.join(",")),
            ));
        }
        xml.push_str("      </Account>\n");
    }
    xml.push_str("    </GeneralLedgerAccounts>\n");
    xml.push_str("    <BalanceAssertions>\n");
    for asrt in &journal.assertions {
        let side_str = match asrt.side {
            Side::Debit => "Debit",
            Side::Credit => "Credit",
        };
        let amt_str = format_exact_decimal(asrt.amount.mantissa, asrt.unit_scale);
        xml.push_str("      <Assertion>\n");
        xml.push_str(&format!(
            "        <AccountID>{}</AccountID>\n",
            xml_escape(&asrt.account_code)
        ));
        xml.push_str(&format!(
            "        <AsOfDate>{}</AsOfDate>\n",
            format_date_iso(asrt.as_of)
        ));
        xml.push_str(&format!("        <Side>{side_str}</Side>\n"));
        xml.push_str(&format!("        <Amount>{amt_str}</Amount>\n"));
        xml.push_str(&format!(
            "        <CurrencyCode>{}</CurrencyCode>\n",
            xml_escape(&asrt.unit_code)
        ));
        xml.push_str("      </Assertion>\n");
    }
    xml.push_str("    </BalanceAssertions>\n");
    xml.push_str("  </MasterFiles>\n");

    xml.push_str("  <GeneralLedgerEntries>\n");
    xml.push_str(&format!(
        "    <NumberOfEntries>{}</NumberOfEntries>\n",
        journal.entries.len()
    ));
    for entry in &journal.entries {
        xml.push_str("    <Transaction>\n");
        xml.push_str(&format!(
            "      <TransactionID>{}</TransactionID>\n",
            xml_escape(&entry.entry_id)
        ));
        xml.push_str(&format!(
            "      <TransactionDate>{}</TransactionDate>\n",
            format_date_iso(entry.effective_date)
        ));
        xml.push_str(&format!(
            "      <RecordedSeq>{}</RecordedSeq>\n",
            entry.recorded_seq
        ));
        xml.push_str(&format!(
            "      <EntryClass>{}</EntryClass>\n",
            entry.class.0
        ));
        xml.push_str(&format!(
            "      <Description>{}</Description>\n",
            xml_escape(&entry.description)
        ));
        if let Some(mig) = &entry.migrated_from {
            xml.push_str(&format!(
                "      <MigratedFrom>{}</MigratedFrom>\n",
                xml_escape(mig)
            ));
        }
        for (idx, leg) in entry.legs.iter().enumerate() {
            let side_tag = match leg.side {
                Side::Debit => "DebitAmount",
                Side::Credit => "CreditAmount",
            };
            let amt_str = format_exact_decimal(leg.amount.mantissa, leg.unit_scale);
            xml.push_str("      <Line>\n");
            xml.push_str(&format!("        <RecordID>{}</RecordID>\n", idx + 1));
            xml.push_str(&format!(
                "        <AccountID>{}</AccountID>\n",
                xml_escape(&leg.account_code)
            ));
            xml.push_str(&format!("        <{side_tag}>{amt_str}</{side_tag}>\n"));
            xml.push_str(&format!(
                "        <CurrencyCode>{}</CurrencyCode>\n",
                xml_escape(&leg.unit_code)
            ));
            if let Some(memo) = &leg.memo {
                xml.push_str(&format!("        <Memo>{}</Memo>\n", xml_escape(memo)));
            }
            if dimensions {
                xml.push_str(&format!(
                    "        <fa:DimensionSetV1>{}</fa:DimensionSetV1>\n",
                    format_dimension_set(&leg.dimensions)
                ));
            }
            xml.push_str("      </Line>\n");
        }
        xml.push_str("    </Transaction>\n");
    }
    xml.push_str("  </GeneralLedgerEntries>\n");
    xml.push_str("</AuditFile>\n");
    Ok(xml)
}

/// Read an OECD SAF-T v2.0 XML audit file back into a [`FormatJournal`],
/// verifying `<NumberOfEntries>`, per-entry balance (`FA-INV-01`), and the
/// coordinate certificate.
pub fn read_saft_xml(xml: &str, units: &UnitCatalog) -> Result<FormatJournal, FormatError> {
    let header_block = extract_first_block(FMT, xml, "Header")?;
    let encoding = extract_all_blocks(FMT, header_block, "fa:DimensionEncoding")?;
    let dimensions = match encoding.as_slice() {
        [] => false,
        [value] if *value == DIMENSION_ENCODING => true,
        _ => {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "duplicate or unsupported dimension encoding".into(),
            });
        }
    };
    // These identities are an explicit FrankenAccounting extension. Never
    // interpret a similarly named element in another namespace as a tag.
    if dimensions {
        // This reader accepts our canonical export profile. Its scalar
        // extractors must never mistake commented/CDATA markup for actual
        // dimension elements or accept a namespace shadow on a nested tag.
        // Literal source text is XML-escaped by the writer and stays valid.
        if xml.contains("<!")
            || xml.match_indices("<?").any(|(offset, _)| {
                offset != xml.len() - xml.trim_start().len() || !xml[offset..].starts_with("<?xml ")
            })
            || xml.matches("<fa:DimensionEncoding>").count() != 1
            || xml.matches("</fa:DimensionEncoding>").count() != 1
        {
            return Err(FormatError::Parse {
                format: FMT,
                detail: "dimension exports require literal canonical elements without comments, CDATA or extra processing instructions".into(),
            });
        }
        let root = xml
            .split_once("<AuditFile ")
            .and_then(|(_, rest)| xml_markup_prefix(rest))
            .ok_or_else(|| FormatError::Parse {
                format: FMT,
                detail: "dimension extension requires an AuditFile root".into(),
            })?;
        let namespace_refusal = || FormatError::Parse {
            format: FMT,
            detail: "dimension extension namespace is missing, different or rebound".into(),
        };
        let root_namespace =
            camt_attribute(FMT, root.trim(), Some("xmlns:fa")).map_err(|_| namespace_refusal())?;
        let mut namespace_declarations = 0_usize;
        for markup in xml.split('<').skip(1) {
            let tag = xml_markup_prefix(markup).ok_or_else(namespace_refusal)?;
            if tag.starts_with('/') || tag.starts_with('?') {
                continue;
            }
            let open = tag.trim_end().strip_suffix('/').unwrap_or(tag).trim_end();
            let split = open.find(char::is_whitespace).unwrap_or(open.len());
            let attributes = open[split..].trim();
            if camt_attribute(FMT, attributes, Some("xmlns:fa"))
                .map_err(|_| namespace_refusal())?
                .is_some()
            {
                namespace_declarations += 1;
            }
        }
        if root_namespace != Some(DIMENSION_NAMESPACE) || namespace_declarations != 1 {
            return Err(namespace_refusal());
        }
    } else if xml.split('<').skip(1).any(|markup| {
        let tag = xml_markup_prefix(markup).unwrap_or(markup);
        tag.contains("fa:DimensionSetV1") || tag.contains("fa:DimensionEncoding")
    }) {
        // Inspect markup, not XML-escaped field text that may name these
        // elements. Keep refusing undeclared names in tags and attributes.
        return Err(FormatError::Parse {
            format: FMT,
            detail: "dimension elements require the registered encoding in Header".into(),
        });
    }
    let book_name = xml_unescape(extract_first_block(FMT, header_block, "CompanyName")?);
    let base_unit_code = xml_unescape(extract_first_block(
        FMT,
        header_block,
        "DefaultCurrencyCode",
    )?);
    let base_unit_scale: u8 = extract_first_block(FMT, header_block, "DefaultCurrencyScale")?
        .trim()
        .parse()
        .map_err(|_| FormatError::Parse {
            format: FMT,
            detail: "invalid DefaultCurrencyScale".to_owned(),
        })?;
    let effective_through = parse_date_iso(
        FMT,
        extract_first_block(FMT, header_block, "SelectionEndDate")?.trim(),
    )?;
    let known_at_seq: u64 = extract_first_block(FMT, header_block, "KnownAtSeq")?
        .trim()
        .parse()
        .map_err(|_| FormatError::Parse {
            format: FMT,
            detail: "invalid KnownAtSeq".to_owned(),
        })?;
    let expected_content = hex_decode(
        FMT,
        extract_first_block(FMT, header_block, "ContentDigest")?,
    )?;
    let expected_cert = hex_decode(
        FMT,
        extract_first_block(FMT, header_block, "CertificateDigest")?,
    )?;
    let account_scope =
        extract_optional_block(FMT, header_block, "AccountScope")?.map(xml_unescape);

    let master_block = extract_first_block(FMT, xml, "MasterFiles")?;
    let gl_accts_block = extract_first_block(FMT, master_block, "GeneralLedgerAccounts")?;
    let mut accounts = Vec::new();
    for acct_block in extract_all_blocks(FMT, gl_accts_block, "Account")? {
        let code = xml_unescape(extract_first_block(FMT, acct_block, "AccountID")?);
        let name = xml_unescape(extract_first_block(FMT, acct_block, "AccountDescription")?);
        let account_type =
            parse_account_type(FMT, extract_first_block(FMT, acct_block, "AccountType")?)?;
        let normal_side = match extract_first_block(FMT, acct_block, "NormalSide")?.trim() {
            "Debit" => Side::Debit,
            "Credit" => Side::Credit,
            other => {
                return Err(FormatError::Parse {
                    format: FMT,
                    detail: format!("invalid NormalSide {other:?}"),
                });
            }
        };
        let roles = match extract_optional_block(FMT, acct_block, "AccountRolesV1")? {
            Some(text) => {
                let parsed: Vec<String> = text.split(',').map(xml_unescape).collect();
                if parsed.iter().any(String::is_empty) {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("empty role in <AccountRolesV1> on account {code}"),
                    });
                }
                parsed
            }
            None => Vec::new(),
        };
        accounts.push(FormatAccount {
            code,
            name,
            account_type,
            normal_side,
            roles,
        });
    }

    let mut assertions = Vec::new();
    if let Some(asrt_parent) = extract_optional_block(FMT, master_block, "BalanceAssertions")? {
        for ab in extract_all_blocks(FMT, asrt_parent, "Assertion")? {
            let account_code = xml_unescape(extract_first_block(FMT, ab, "AccountID")?);
            let as_of = parse_date_iso(FMT, extract_first_block(FMT, ab, "AsOfDate")?.trim())?;
            let side = match extract_first_block(FMT, ab, "Side")?.trim() {
                "Debit" => Side::Debit,
                "Credit" => Side::Credit,
                other => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("invalid Assertion Side {other:?}"),
                    });
                }
            };
            let unit_code = xml_unescape(extract_first_block(FMT, ab, "CurrencyCode")?);
            let (unit_id, unit_scale) =
                units
                    .lookup_code(&unit_code)
                    .ok_or_else(|| FormatError::UnknownUnit {
                        format: FMT,
                        unit: unit_code.clone(),
                    })?;
            let mantissa =
                parse_exact_decimal(FMT, extract_first_block(FMT, ab, "Amount")?, unit_scale)?;
            assertions.push(FormatAssertion {
                account_code,
                as_of,
                side,
                amount: Amount::new(unit_id, mantissa),
                unit_code,
                unit_scale,
            });
        }
    }

    let gl_entries_block = extract_first_block(FMT, xml, "GeneralLedgerEntries")?;
    let declared_count: usize = extract_first_block(FMT, gl_entries_block, "NumberOfEntries")?
        .trim()
        .parse()
        .map_err(|_| FormatError::Parse {
            format: FMT,
            detail: "invalid NumberOfEntries".to_owned(),
        })?;
    let mut entries = Vec::new();
    for tx_block in extract_all_blocks(FMT, gl_entries_block, "Transaction")? {
        let entry_id = xml_unescape(extract_first_block(FMT, tx_block, "TransactionID")?);
        let effective_date = parse_date_iso(
            FMT,
            extract_first_block(FMT, tx_block, "TransactionDate")?.trim(),
        )?;
        let recorded_seq: u64 = extract_first_block(FMT, tx_block, "RecordedSeq")?
            .trim()
            .parse()
            .map_err(|_| FormatError::Parse {
                format: FMT,
                detail: "invalid RecordedSeq".to_owned(),
            })?;
        let class_tag: u16 = extract_first_block(FMT, tx_block, "EntryClass")?
            .trim()
            .parse()
            .map_err(|_| FormatError::Parse {
                format: FMT,
                detail: "invalid EntryClass".to_owned(),
            })?;
        let description = xml_unescape(extract_first_block(FMT, tx_block, "Description")?);
        let migrated_from =
            extract_optional_block(FMT, tx_block, "MigratedFrom")?.map(xml_unescape);

        let mut legs = Vec::new();
        for line_block in extract_all_blocks(FMT, tx_block, "Line")? {
            let account_code = xml_unescape(extract_first_block(FMT, line_block, "AccountID")?);
            let unit_code = xml_unescape(extract_first_block(FMT, line_block, "CurrencyCode")?);
            let (unit_id, unit_scale) =
                units
                    .lookup_code(&unit_code)
                    .ok_or_else(|| FormatError::UnknownUnit {
                        format: FMT,
                        unit: unit_code.clone(),
                    })?;
            let dr = extract_optional_block(FMT, line_block, "DebitAmount")?;
            let cr = extract_optional_block(FMT, line_block, "CreditAmount")?;
            let (side, amt_str) = match (dr, cr) {
                (Some(dr), None) => (Side::Debit, dr),
                (None, Some(cr)) => (Side::Credit, cr),
                (Some(_), Some(_)) => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!(
                            "Line on {account_code} carries both DebitAmount and CreditAmount"
                        ),
                    });
                }
                (None, None) => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: format!("Line on {account_code} missing DebitAmount/CreditAmount"),
                    });
                }
            };
            let mantissa = parse_exact_decimal(FMT, amt_str, unit_scale)?;
            let memo = extract_optional_block(FMT, line_block, "Memo")?.map(xml_unescape);
            let dimension_fields = extract_all_blocks(FMT, line_block, "fa:DimensionSetV1")?;
            let dimension_set = match (dimensions, dimension_fields.as_slice()) {
                (false, []) => Vec::new(),
                (true, [value]) => parse_dimension_set(value)?,
                _ => {
                    return Err(FormatError::Parse {
                        format: FMT,
                        detail: "every extended Line requires exactly one dimension set".into(),
                    });
                }
            };
            legs.push(FormatLeg {
                account_code,
                side,
                amount: Amount::new(unit_id, mantissa),
                unit_code,
                unit_scale,
                memo,
                dimensions: dimension_set,
            });
        }
        entries.push(FormatEntry {
            entry_id,
            effective_date,
            recorded_seq,
            class: EntryClass(class_tag),
            description,
            migrated_from,
            legs,
        });
    }

    let leg_count = entries.iter().flat_map(|entry| &entry.legs).count();
    if dimensions
        && (xml.matches("<fa:DimensionSetV1>").count() != leg_count
            || xml.matches("</fa:DimensionSetV1>").count() != leg_count)
    {
        return Err(FormatError::Parse {
            format: FMT,
            detail: "dimension elements must occur exactly once on each posting Line".into(),
        });
    }
    if entries.len() != declared_count {
        return Err(FormatError::Parse {
            format: FMT,
            detail: format!(
                "NumberOfEntries mismatch: header declares {declared_count}, found {}",
                entries.len()
            ),
        });
    }

    let mut journal = FormatJournal::new(
        &book_name,
        &base_unit_code,
        base_unit_scale,
        effective_through,
        known_at_seq,
        accounts,
        entries,
        assertions,
    )?;
    if let Some(code) = account_scope.clone() {
        journal.apply_account_scope(FMT, code)?;
    }

    let expected_coord = ExportCoordinate {
        book_name,
        base_unit_code,
        base_unit_scale,
        effective_through,
        known_at_seq,
        entry_count: journal.entries.len() as u64,
        content_digest: expected_content,
        certificate_digest: expected_cert,
        account_scope,
    };
    expected_coord.verify(&journal.coordinate.content_digest)?;
    if journal.coordinate.certificate_digest != expected_cert {
        return Err(FormatError::CertificateMismatch {
            format: FMT,
            expected_hex: hex_encode(&expected_cert),
            observed_hex: hex_encode(&journal.coordinate.certificate_digest),
        });
    }
    Ok(journal)
}

// A literal '>' inside a quoted attribute does not end the markup. These
// scans inspect names and namespace declarations, not decoded scalar text.
fn xml_markup_prefix(markup: &str) -> Option<&str> {
    let mut quote = None;
    for (index, byte) in markup.bytes().enumerate() {
        if let Some(delimiter) = quote {
            if byte == delimiter {
                quote = None;
            }
        } else {
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'>' => return Some(&markup[..index]),
                _ => {}
            }
        }
    }
    None
}

pub(crate) fn extract_first_block<'a>(
    format: &'static str,
    src: &'a str,
    tag: &str,
) -> Result<&'a str, FormatError> {
    let mut blocks = extract_all_blocks(format, src, tag)?;
    match blocks.len() {
        0 => Err(FormatError::Parse {
            format,
            detail: format!("missing opening tag <{tag}>"),
        }),
        1 => Ok(blocks.remove(0)),
        _ => Err(FormatError::Parse {
            format,
            detail: format!("duplicate tag <{tag}>"),
        }),
    }
}

fn extract_optional_block<'a>(
    format: &'static str,
    src: &'a str,
    tag: &str,
) -> Result<Option<&'a str>, FormatError> {
    let mut blocks = extract_all_blocks(format, src, tag)?;
    match blocks.len() {
        0 => Ok(None),
        1 => Ok(Some(blocks.remove(0))),
        _ => Err(FormatError::Parse {
            format,
            detail: format!("duplicate tag <{tag}>"),
        }),
    }
}

pub(crate) fn extract_all_blocks<'a>(
    format: &'static str,
    src: &'a str,
    tag: &str,
) -> Result<Vec<&'a str>, FormatError> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(s) = rest.find(&open) {
        let after_open = &rest[s + open.len()..];
        let e = after_open.find(&close).ok_or_else(|| FormatError::Parse {
            format,
            detail: format!("unclosed tag <{tag}>"),
        })?;
        let body = &after_open[..e];
        if body.contains(&open) {
            return Err(FormatError::Parse {
                format,
                detail: format!("nested opening tag <{tag}>"),
            });
        }
        out.push(body);
        rest = &after_open[e + close.len()..];
    }
    Ok(out)
}

pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub(crate) fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_money::UnitId;
    use fa_time::DateDay;

    fn sample_saft() -> (FormatJournal, UnitCatalog, String) {
        let units = UnitCatalog::embedded().unwrap();
        let (usd, scale) = units.lookup_code("USD").unwrap();
        let accounts = vec![
            FormatAccount {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType(1),
                normal_side: Side::Debit,
                roles: Vec::new(),
            },
            FormatAccount {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType(4),
                normal_side: Side::Credit,
                roles: Vec::new(),
            },
        ];
        let entries = vec![FormatEntry {
            entry_id: "E-1".into(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            recorded_seq: 1,
            class: EntryClass::ORIGINAL,
            description: "Sale".into(),
            migrated_from: Some("legacy-1".into()),
            legs: vec![
                FormatLeg {
                    account_code: "1000".into(),
                    side: Side::Debit,
                    amount: Amount::new(usd, 10_000),
                    unit_code: "USD".into(),
                    unit_scale: scale,
                    memo: Some("cash leg".into()),
                    dimensions: Vec::new(),
                },
                FormatLeg {
                    account_code: "4000".into(),
                    side: Side::Credit,
                    amount: Amount::new(usd, 10_000),
                    unit_code: "USD".into(),
                    unit_scale: scale,
                    memo: None,
                    dimensions: Vec::new(),
                },
            ],
        }];
        let journal = FormatJournal::new(
            "TestBook",
            "USD",
            scale,
            DateDay::from_ymd(2026, 3, 31).unwrap(),
            1,
            accounts,
            entries,
            vec![FormatAssertion {
                account_code: "1000".into(),
                as_of: DateDay::from_ymd(2026, 3, 31).unwrap(),
                side: Side::Debit,
                amount: Amount::new(UnitId(usd.0), 10_000),
                unit_code: "USD".into(),
                unit_scale: scale,
            }],
        )
        .unwrap();
        let xml = write_saft_xml(&journal).unwrap();
        (journal, units, xml)
    }

    #[test]
    fn saft_refuses_ambiguous_debit_credit_lines_and_unclosed_or_duplicate_tags() {
        let (journal, units, xml) = sample_saft();
        assert_eq!(read_saft_xml(&xml, &units).unwrap(), journal);

        // A Line carrying both DebitAmount and CreditAmount must be refused.
        let both_sides = xml.replacen(
            "<DebitAmount>100.00</DebitAmount>",
            "<DebitAmount>100.00</DebitAmount><CreditAmount>50.00</CreditAmount>",
            1,
        );
        assert!(matches!(
            read_saft_xml(&both_sides, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("both DebitAmount and CreditAmount")
        ));

        // Duplicate DebitAmount on a single Line must be refused.
        let dup_debit = xml.replacen(
            "<DebitAmount>100.00</DebitAmount>",
            "<DebitAmount>100.00</DebitAmount><DebitAmount>10.00</DebitAmount>",
            1,
        );
        assert!(matches!(
            read_saft_xml(&dup_debit, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("duplicate tag <DebitAmount>")
        ));

        // Unclosed DebitAmount beside CreditAmount must not silently fall through to CreditAmount.
        let unclosed_debit = xml.replacen(
            "<CreditAmount>100.00</CreditAmount>",
            "<DebitAmount>50.00<CreditAmount>100.00</CreditAmount>",
            1,
        );
        assert!(matches!(
            read_saft_xml(&unclosed_debit, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("unclosed tag <DebitAmount>")
        ));

        // Unclosed optional or repeated elements must fail instead of silently truncating.
        for (needle, expected_tag) in [
            ("</Memo>", "Memo"),
            ("</MigratedFrom>", "MigratedFrom"),
            ("</BalanceAssertions>", "BalanceAssertions"),
            ("</Line>", "Line"),
            ("</Account>", "Account"),
            ("</Transaction>", "Transaction"),
        ] {
            let unclosed = xml.replacen(needle, "", 1);
            assert!(
                matches!(
                    read_saft_xml(&unclosed, &units),
                    Err(FormatError::Parse { ref detail, .. }) if detail.contains(expected_tag)
                ),
                "removing {needle} must report unclosed/nested {expected_tag}"
            );
        }

        // Duplicate required singleton tags or AccountRolesV1 must be refused rather than silently ignored/merged.
        for (needle, replacement, expected_tag) in [
            (
                "<CompanyName>TestBook</CompanyName>",
                "<CompanyName>TestBook</CompanyName><CompanyName>ShadowBook</CompanyName>",
                "CompanyName",
            ),
            (
                "<Amount>100.00</Amount>",
                "<Amount>100.00</Amount><Amount>999.00</Amount>",
                "Amount",
            ),
            (
                "<NormalSide>Debit</NormalSide>",
                "<NormalSide>Debit</NormalSide><AccountRolesV1>cash</AccountRolesV1><AccountRolesV1>cash</AccountRolesV1>",
                "AccountRolesV1",
            ),
        ] {
            let duplicated = xml.replacen(needle, replacement, 1);
            assert!(
                matches!(
                    read_saft_xml(&duplicated, &units),
                    Err(FormatError::Parse { ref detail, .. }) if detail.contains(&format!("duplicate tag <{expected_tag}>"))
                ),
                "duplicating {expected_tag} must be refused"
            );
        }
    }

    #[test]
    fn saft_round_trips_scoped_journals_and_validates_scope_and_roles() {
        let (mut journal, units, whole_xml) = sample_saft();
        assert!(!whole_xml.contains("<AccountScope>"));

        let scoped = journal.clone().scoped_to_account("1000").unwrap();
        let scoped_xml = write_saft_xml(&scoped).unwrap();
        assert!(scoped_xml.contains("<AccountScope>1000</AccountScope>"));
        assert_eq!(read_saft_xml(&scoped_xml, &units).unwrap(), scoped);

        // Stripping <AccountScope> must fail certificate verification.
        let stripped = scoped_xml.replace("    <AccountScope>1000</AccountScope>\n", "");
        assert!(matches!(
            read_saft_xml(&stripped, &units),
            Err(FormatError::CertificateMismatch { .. })
        ));

        // Duplicate <AccountScope> must be refused.
        let dup = scoped_xml.replace(
            "<AccountScope>1000</AccountScope>",
            "<AccountScope>1000</AccountScope><AccountScope>1000</AccountScope>",
        );
        assert!(matches!(
            read_saft_xml(&dup, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("duplicate tag <AccountScope>")
        ));

        // Out-of-scope entry smuggled into a scoped SAF-T file must be refused.
        let smuggled = scoped_xml
            .replace("<NumberOfEntries>1</NumberOfEntries>", "<NumberOfEntries>2</NumberOfEntries>")
            .replace(
                "  </GeneralLedgerEntries>",
                "    <Transaction>\n      <TransactionID>E-FOREIGN</TransactionID>\n      <TransactionDate>2026-03-16</TransactionDate>\n      <RecordedSeq>2</RecordedSeq>\n      <EntryClass>1</EntryClass>\n      <Description>Foreign</Description>\n      <Line>\n        <RecordID>1</RecordID>\n        <AccountID>4000</AccountID>\n        <DebitAmount>10.00</DebitAmount>\n        <CurrencyCode>USD</CurrencyCode>\n      </Line>\n      <Line>\n        <RecordID>2</RecordID>\n        <AccountID>4000</AccountID>\n        <CreditAmount>10.00</CreditAmount>\n        <CurrencyCode>USD</CurrencyCode>\n      </Line>\n    </Transaction>\n  </GeneralLedgerEntries>",
            );
        assert!(matches!(
            read_saft_xml(&smuggled, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("scoped to account 1000")
        ));

        // Malformed roles (empty or containing comma) must be refused on write, and empty <AccountRolesV1> on read.
        for bad_role in ["", "a,b"] {
            journal.accounts[0].roles = vec![bad_role.into()];
            assert!(
                write_saft_xml(&journal).is_err(),
                "write_saft_xml admitted malformed role {bad_role:?}"
            );
        }
        let empty_roles_xml = whole_xml.replacen(
            "<NormalSide>Debit</NormalSide>",
            "<NormalSide>Debit</NormalSide>\n        <AccountRolesV1></AccountRolesV1>",
            1,
        );
        assert!(matches!(
            read_saft_xml(&empty_roles_xml, &units),
            Err(FormatError::Parse { ref detail, .. }) if detail.contains("empty role")
        ));
    }
}
