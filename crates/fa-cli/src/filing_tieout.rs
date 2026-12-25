//! `fa procedure run tieout.filing` (plan §12.1, fa-r8zg.47): a filed report
//! compared fact by fact with certified statements of the book.
//!
//! Which statement line a filed concept means is the reviewer's judgment and
//! comes from their mapping file; nothing here guesses one. A difference is a
//! result, not an error: the command reports it and exits 0.

use std::collections::BTreeMap;

use fa::filing_tieout::{FilingTieOut, FilingTieOutRequest, FilingTieOutVersion};
use fa_formats::xbrl::{
    CsvFilingLayout, FilingDecimals, FilingDimension, FilingFactOutcome, FilingFactTieOut,
    FilingMappingRule, FilingMappingTarget, FilingPeriod, FilingValue,
};
use fa_model::Oid;
use fa_time::DateDay;

use crate::args::Args;
use crate::cli::{Ctx, Fail, Files, hex, parse_json, usage, write_new_output_file};
use crate::document;
use crate::fx::strict_object;
use crate::json::{Json, obj, s};
use crate::notary;

/// The name `procedure run` takes. It is not a row of `procedures.toml`: that
/// registry holds the statistical procedures over the journal alone.
pub(crate) const PROCEDURE: &str = "tieout.filing";

/// The flags only this procedure reads.
pub(crate) const FLAGS: &[&str] = &["--document", "--map", "--against"];

pub(crate) const EXAMPLE: &str = "fa procedure run tieout.filing --document <64-hex oid> --map mapping.json --against C:<oid> [--against C:<oid>]... [--certify] [--certificate-out <new-file>] --json";

const MAPPING_EXAMPLE: &str = r#"{"facts":[{"concept":"us-gaap:Assets","row":"balance-sheet/assets"},{"concept":"us-gaap:OperatingIncomeLoss","sum":[{"row":"income-statement/revenue"},{"row":"income-statement/expense","negate":true}]}]}"#;

/// Bounds the offline verifier also applies to a certificate's mapping.
const MAX_RULES: usize = 100_000;
const MAX_TERMS: usize = 256;
const MAX_DIMENSIONS: usize = 32;
const MAX_TEXT: usize = 4096;

/// The widest sheet a spreadsheet program saves.
const MAX_COLUMNS: i128 = 16_384;

fn refuse_other_flags(args: &Args) -> Result<(), Fail> {
    for flag in [
        "--known-at",
        "--effective-through",
        "--param",
        "--parameter",
        "--file",
        "--alpha-bps",
        "--delta-bps",
        "--policy-epoch",
        "--account",
        "--source",
        "--budget",
        "--power",
        "--power-seed",
        "--threshold-card",
        "--output",
    ] {
        if args.flag(flag).is_some() {
            return Err(usage(
                format!(
                    "{flag} does not apply to {PROCEDURE}, whose period and recorded sequence are those of the certificates it names"
                ),
                EXAMPLE,
            ));
        }
    }
    if args.switch("--require-tested") {
        return Err(usage(
            "--require-tested applies to a procedure over the journal",
            "read compared_facts_agree in the result: it is false when no fact was compared",
        ));
    }
    for flag in ["--document", "--map"] {
        if args.flag_all(flag).len() > 1 {
            return Err(usage(format!("{PROCEDURE} takes only one {flag}"), EXAMPLE));
        }
    }
    Ok(())
}

fn text_field<'a>(object: &'a Json, name: &str, what: &str) -> Result<&'a str, Fail> {
    object
        .get(name)
        .and_then(Json::as_str)
        .filter(|text| !text.trim().is_empty() && text.len() <= MAX_TEXT)
        .ok_or_else(|| {
            usage(
                format!("{what}: `{name}` must be a non-empty string"),
                MAPPING_EXAMPLE,
            )
        })
}

fn optional_text<'a>(object: &'a Json, name: &str, what: &str) -> Result<Option<&'a str>, Fail> {
    match object.get(name) {
        None => Ok(None),
        Some(_) => text_field(object, name, what).map(Some),
    }
}

fn flag_field(object: &Json, name: &str, what: &str) -> Result<bool, Fail> {
    match object.get(name) {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| {
            usage(
                format!("{what}: `{name}` must be true or false"),
                MAPPING_EXAMPLE,
            )
        }),
    }
}

fn period(text: &str, what: &str) -> Result<FilingPeriod, Fail> {
    let bad = || {
        usage(
            format!("{what}: `{text}` is not a filing period"),
            "a balance is dated 2025-12-31, an activity 2025-01-01..2025-12-31 (both days included)",
        )
    };
    let day = |text: &str| DateDay::parse(text).map_err(|_| bad());
    if text == "forever" {
        return Ok(FilingPeriod::Forever);
    }
    match text.split_once("..") {
        None => Ok(FilingPeriod::Instant {
            date: day(text)?.render(),
        }),
        Some((start, end)) => {
            let (start, end) = (day(start)?, day(end)?);
            if end < start {
                return Err(bad());
            }
            Ok(FilingPeriod::Duration {
                start_date: start.render(),
                end_date: end.render(),
            })
        }
    }
}

fn dimensions(rule: &Json, what: &str) -> Result<Vec<FilingDimension>, Fail> {
    let Some(value) = rule.get("dimensions") else {
        return Ok(Vec::new());
    };
    let items = value
        .as_arr()
        .filter(|items| items.len() <= MAX_DIMENSIONS)
        .ok_or_else(|| {
            usage(
                format!("{what}: `dimensions` must be an array of at most {MAX_DIMENSIONS}"),
                MAPPING_EXAMPLE,
            )
        })?;
    items
        .iter()
        .map(|item| {
            let what = format!("{what} dimension");
            strict_object(
                item,
                &["axis", "member", "typed_value"],
                &what,
                MAPPING_EXAMPLE,
            )?;
            Ok(FilingDimension {
                axis: text_field(item, "axis", &what)?.to_owned(),
                member: text_field(item, "member", &what)?.to_owned(),
                typed_value: optional_text(item, "typed_value", &what)?.map(str::to_owned),
            })
        })
        .collect()
}

fn sign(negate: bool) -> i8 {
    if negate { -1 } else { 1 }
}

fn target(rule: &Json, what: &str) -> Result<FilingMappingTarget, Fail> {
    match (rule.get("row"), rule.get("sum")) {
        (Some(_), None) => Ok(FilingMappingTarget::Row {
            row_key: text_field(rule, "row", what)?.to_owned(),
            sign: sign(flag_field(rule, "negate", what)?),
        }),
        (None, Some(sum)) => {
            if rule.get("negate").is_some() {
                return Err(usage(
                    format!("{what}: `negate` belongs to a single row or to a term of `sum`"),
                    MAPPING_EXAMPLE,
                ));
            }
            let terms = sum
                .as_arr()
                .filter(|terms| (1..=MAX_TERMS).contains(&terms.len()))
                .ok_or_else(|| {
                    usage(
                        format!("{what}: `sum` must be an array of 1 to {MAX_TERMS} rows"),
                        MAPPING_EXAMPLE,
                    )
                })?;
            let terms = terms
                .iter()
                .map(|term| {
                    let what = format!("{what} sum");
                    strict_object(term, &["row", "negate"], &what, MAPPING_EXAMPLE)?;
                    Ok((
                        sign(flag_field(term, "negate", &what)?),
                        text_field(term, "row", &what)?.to_owned(),
                    ))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            Ok(FilingMappingTarget::Formula { terms })
        }
        _ => Err(usage(
            format!("{what}: name one certified `row`, or a `sum` of rows"),
            MAPPING_EXAMPLE,
        )),
    }
}

/// The columns of a CSV filing, counted from 1 as a spreadsheet shows them.
fn csv_layout(csv: &Json) -> Result<CsvFilingLayout, Fail> {
    const WHAT: &str = "mapping csv";
    const FIX: &str = r#""csv":{"delimiter":",","header":true,"concept":1,"period":2,"unit":3,"value":4,"decimals":5,"dimensions":[{"axis":"us-gaap:StatementBusinessSegmentsAxis","column":6}]}"#;
    strict_object(
        csv,
        &[
            "delimiter",
            "header",
            "concept",
            "period",
            "unit",
            "value",
            "decimals",
            "scale",
            "sign",
            "dimensions",
        ],
        WHAT,
        FIX,
    )?;
    let column = |object: &Json, name: &str| -> Result<Option<usize>, Fail> {
        match object.get(name) {
            None => Ok(None),
            Some(value) => match value {
                Json::Int(number) => (1..=MAX_COLUMNS).position(|column| column == *number),
                _ => None,
            }
            .map(Some)
            .ok_or_else(|| {
                usage(
                    format!("{WHAT}: `{name}` must be a column number from 1 to {MAX_COLUMNS}"),
                    FIX,
                )
            }),
        }
    };
    let needed = |name: &str| {
        column(csv, name)?.ok_or_else(|| usage(format!("{WHAT}: `{name}` names no column"), FIX))
    };
    let delimiter = match csv.get("delimiter").map(Json::as_str) {
        None => ',',
        Some(text) => text
            .and_then(|text| {
                let mut characters = text.chars();
                characters
                    .next()
                    .filter(|c| c.is_ascii() && !matches!(c, '\0' | '"' | '\n' | '\r'))
                    .filter(|_| characters.next().is_none())
            })
            .ok_or_else(|| {
                usage(
                    format!("{WHAT}: `delimiter` must be one ASCII character"),
                    FIX,
                )
            })?,
    };
    let dimension_cols = match csv.get("dimensions") {
        None => Vec::new(),
        Some(value) => value
            .as_arr()
            .filter(|items| items.len() <= MAX_DIMENSIONS)
            .ok_or_else(|| usage(format!("{WHAT}: `dimensions` must be an array"), FIX))?
            .iter()
            .map(|item| {
                strict_object(item, &["axis", "column"], WHAT, FIX)?;
                let axis = text_field(item, "axis", WHAT)?.to_owned();
                let column = column(item, "column")?.ok_or_else(|| {
                    usage(format!("{WHAT}: axis `{axis}` names no `column`"), FIX)
                })?;
                Ok((axis, column))
            })
            .collect::<Result<Vec<_>, Fail>>()?,
    };
    Ok(CsvFilingLayout {
        delimiter,
        has_header: flag_field(csv, "header", WHAT)?,
        concept_col: needed("concept")?,
        period_col: needed("period")?,
        unit_col: column(csv, "unit")?,
        value_col: needed("value")?,
        decimals_col: column(csv, "decimals")?,
        scale_col: column(csv, "scale")?,
        sign_col: column(csv, "sign")?,
        dimension_cols,
    })
}

fn read_mapping(
    files: &Files,
    path: &str,
) -> Result<(Vec<FilingMappingRule>, Option<CsvFilingLayout>), Fail> {
    let document = parse_json(path, &files.read_text(path)?)?;
    strict_object(&document, &["facts", "csv"], "mapping", MAPPING_EXAMPLE)?;
    let facts = document
        .get("facts")
        .and_then(Json::as_arr)
        .filter(|facts| (1..=MAX_RULES).contains(&facts.len()))
        .ok_or_else(|| {
            usage(
                format!("mapping: `facts` must be an array of 1 to {MAX_RULES} rules"),
                MAPPING_EXAMPLE,
            )
        })?;
    let rules = facts
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let what = format!("mapping rule {}", index + 1);
            strict_object(
                rule,
                &[
                    "concept",
                    "period",
                    "unit",
                    "dimensions",
                    "row",
                    "negate",
                    "sum",
                ],
                &what,
                MAPPING_EXAMPLE,
            )?;
            Ok(FilingMappingRule {
                concept: text_field(rule, "concept", &what)?.to_owned(),
                period: optional_text(rule, "period", &what)?
                    .map(|text| period(text, &what))
                    .transpose()?,
                unit_code: optional_text(rule, "unit", &what)?.map(str::to_owned),
                dimensions: dimensions(rule, &what)?,
                target: target(rule, &what)?,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let csv = document.get("csv").map(csv_layout).transpose()?;
    Ok((rules, csv))
}

fn count(number: usize) -> Json {
    Json::Int(number as i128)
}

fn exact(value: Option<FilingValue>) -> Json {
    value.map_or(Json::Null, |value| s(value.format_exact()))
}

/// Text the filing's author wrote, marked as such (plan §9.3).
struct Filed(String);

impl Filed {
    fn text(&self, text: &str) -> Json {
        obj(vec![
            ("untrusted_content", s(text)),
            ("source", s(self.0.clone())),
        ])
    }

    fn unit(&self, unit: Option<&str>) -> Json {
        unit.map_or(Json::Null, |unit| self.text(unit))
    }

    fn dimension(&self, dimension: &FilingDimension) -> Json {
        self.text(&match &dimension.typed_value {
            Some(value) => format!("{}={} ({value})", dimension.axis, dimension.member),
            None => format!("{}={}", dimension.axis, dimension.member),
        })
    }

    fn fact(&self, fact: &FilingFactTieOut) -> Json {
        let missing: &[String] = match &fact.outcome {
            FilingFactOutcome::NoCertifiedRow { missing_row_keys } => missing_row_keys,
            _ => &[],
        };
        let difference = match &fact.outcome {
            FilingFactOutcome::AgreesAfterStatedRounding {
                delta_mantissa,
                delta_scale,
                ..
            }
            | FilingFactOutcome::Differs {
                delta_mantissa,
                delta_scale,
                ..
            } => Some(FilingValue {
                mantissa: *delta_mantissa,
                scale: *delta_scale,
            }),
            _ => None,
        };
        obj(vec![
            ("concept", self.text(&fact.concept)),
            ("context", self.text(&fact.context_ref)),
            (
                "period",
                fact.period
                    .as_ref()
                    .map_or(Json::Null, |period| s(period.render())),
            ),
            ("unit", self.unit(fact.unit_code.as_deref())),
            (
                "dimensions",
                Json::Arr(fact.dimensions.iter().map(|d| self.dimension(d)).collect()),
            ),
            ("line", count(fact.location.line)),
            ("column", count(fact.location.column)),
            ("filed", exact(fact.filed_value)),
            (
                "decimals",
                match fact.decimals {
                    None => Json::Null,
                    Some(FilingDecimals::Inf) => s("INF"),
                    Some(FilingDecimals::Finite(places)) => s(places.to_string()),
                },
            ),
            ("book", exact(fact.book_value)),
            ("difference", exact(difference)),
            ("rows", Json::Arr(fact.target_rows.iter().map(s).collect())),
            ("missing_rows", Json::Arr(missing.iter().map(s).collect())),
            ("outcome", s(fact.outcome.label())),
        ])
    }

    fn version(&self, version: &FilingTieOutVersion, certify: bool) -> Json {
        let report = &version.report;
        obj(vec![
            (
                "known_ats",
                Json::Arr(
                    report
                        .book_known_ats
                        .iter()
                        .map(|seq| Json::Int(i128::from(*seq)))
                        .collect(),
                ),
            ),
            (
                "certificates",
                Json::Arr(version.certificates.iter().map(|d| s(hex(d))).collect()),
            ),
            (
                "compared_facts_agree",
                Json::Bool(version.every_compared_fact_agrees()),
            ),
            ("facts", Json::Int(i128::from(report.total_facts))),
            ("mapped", Json::Int(i128::from(report.mapped_facts))),
            ("agrees", Json::Int(i128::from(report.agrees))),
            (
                "agrees_after_rounding",
                Json::Int(i128::from(report.agrees_after_rounding)),
            ),
            ("differs", Json::Int(i128::from(report.differs))),
            ("not_mapped", Json::Int(i128::from(report.not_mapped))),
            (
                "no_certified_row",
                Json::Int(i128::from(report.no_certified_row)),
            ),
            (
                "results",
                Json::Arr(report.fact_results.iter().map(|f| self.fact(f)).collect()),
            ),
            (
                "unreadable",
                Json::Arr(
                    report
                        .unreadable_facts
                        .iter()
                        .map(|fact| {
                            obj(vec![
                                ("concept", self.text(&fact.concept)),
                                ("reason", self.text(&fact.reason)),
                                ("line", count(fact.location.line)),
                                ("column", count(fact.location.column)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "conflicts",
                Json::Arr(
                    report
                        .conflicting_repeats
                        .iter()
                        .map(|repeat| {
                            obj(vec![
                                ("concept", self.text(&repeat.concept)),
                                ("context", self.text(&repeat.context_ref)),
                                ("first", s(repeat.first_value.format_exact())),
                                ("first_line", count(repeat.first_location.line)),
                                ("second", s(repeat.second_value.format_exact())),
                                ("second_line", count(repeat.second_location.line)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "rows_not_filed",
                Json::Arr(
                    report
                        .missing_filed_rows
                        .iter()
                        .map(|row| {
                            obj(vec![
                                ("row", s(&row.row_key)),
                                ("label", s(&row.label)),
                                ("period", s(row.period.render())),
                                (
                                    "amount",
                                    s(format!("{} {}", row.value.format_exact(), row.unit_code)),
                                ),
                                ("known_at", Json::Int(i128::from(row.known_at))),
                                ("certificate", s(hex(&row.certificate_digest))),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("digest", s(hex(&report.digest))),
            ("certificate_digest", s(hex(&version.certificate_digest))),
            (
                "certificate_bytes",
                if certify {
                    s(hex(&version.certificate))
                } else {
                    Json::Null
                },
            ),
        ])
    }
}

fn human(tieout: &FilingTieOut) -> String {
    let mut lines = Vec::new();
    for version in &tieout.versions {
        let report = &version.report;
        let known: Vec<String> = report.book_known_ats.iter().map(u64::to_string).collect();
        lines.push(format!(
            "filing D:{} ({}) against {} certificate(s) as known at {}",
            hex(&tieout.document.0),
            tieout.format.as_str(),
            version.certificates.len(),
            known.join(", ")
        ));
        lines.extend(report.log_lines());
        lines.extend(report.unreadable_facts.iter().map(|fact| {
            format!(
                "unreadable concept={} line={} column={}: {}",
                fact.concept, fact.location.line, fact.location.column, fact.reason
            )
        }));
        lines.extend(report.conflicting_repeats.iter().map(|repeat| {
            format!(
                "conflict concept={} context={}: {} at line {}, {} at line {}",
                repeat.concept,
                repeat.context_ref,
                repeat.first_value.format_exact(),
                repeat.first_location.line,
                repeat.second_value.format_exact(),
                repeat.second_location.line
            )
        }));
        lines.extend(report.missing_filed_rows.iter().map(|row| {
            format!(
                "not filed: {} {} {} {}",
                row.row_key,
                row.period.render(),
                row.value.format_exact(),
                row.unit_code
            )
        }));
        lines.push(format!(
            "{} fact(s): {} agree, {} agree after the filing's own rounding, {} differ, {} without a certified row, {} not mapped, {} unreadable; {} certified row(s) not in the filing",
            report.total_facts,
            report.agrees,
            report.agrees_after_rounding,
            report.differs,
            report.no_certified_row,
            report.not_mapped,
            report.unreadable_facts.len(),
            report.missing_filed_rows.len()
        ));
    }
    // The filing's own names are printed here; none may move the cursor.
    lines
        .iter()
        .map(|line| line.replace(char::is_control, "\u{fffd}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn run(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    refuse_other_flags(args)?;
    let document = Oid(document::hex32(
        args.require("--document", "<64-hex oid of the filing kept in this book>")?,
        "--document",
    )?);
    let map = args.require("--map", "<mapping.json>")?;
    let against = args.flag_all("--against");
    if against.is_empty() {
        return Err(usage(
            format!("{PROCEDURE} needs the certified statements the filing is compared with"),
            "certify them first, for example `fa statement balance-sheet --for FY2025 --certify --json`, and pass each as --against C:<oid>",
        ));
    }
    let from_stdin =
        against.iter().filter(|value| **value == "-").count() + usize::from(map == "-");
    if from_stdin > 1 {
        return Err(usage(
            "only one input can come from stdin",
            "pass the mapping or one certificate as `-`, and the others as files or C:<oid>",
        ));
    }
    let (mapping, csv_layout) = read_mapping(&ctx.files, map)?;

    let who = ctx.principal(args);
    let out_path = args.flag("--certificate-out");
    // The certificate carries the filing itself, so handing it out is a
    // production like any other certificate's.
    let certify = args.switch("--certify");
    let produce = certify || out_path.is_some();
    let capability = ctx.capability(
        args,
        if produce {
            &["read", "produce"]
        } else {
            &["read"]
        },
    )?;
    if produce {
        fa_policy::require(
            &capability,
            fa_policy::Op::Produce,
            "writing a filing tie-out certificate",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let mut book = ctx.books.open_admitted(args, |book| {
        let _ = book
            .read_scope(who, &capability)??
            .admit_whole_book(None)??;
        Ok(())
    })?;
    let certificates = against
        .iter()
        .map(|value| {
            notary::certificate_input(
                &book,
                &ctx.files,
                "--against",
                value,
                who,
                &capability,
                fa::ReportCertificate::decode,
            )
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let named: BTreeMap<[u8; 32], &str> = certificates
        .iter()
        .map(|certificate| certificate.digest)
        .zip(against.iter().copied())
        .collect();
    let tieout = book.tie_out_filing(
        &capability,
        &FilingTieOutRequest {
            document,
            mapping,
            csv_layout,
            certificates,
        },
    )??;
    if let Some(path) = out_path {
        let [version] = tieout.versions.as_slice() else {
            let versions: Vec<String> = tieout
                .versions
                .iter()
                .map(|version| {
                    version
                        .certificates
                        .iter()
                        .filter_map(|digest| named.get(digest))
                        .map(|value| format!("--against {value}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect();
            return Err(usage(
                "the certificates state the same rows as known at different times; one tie-out certificate file holds one version of the books",
                format!(
                    "use --certify to receive every version's certificate at once, or write one file per version, each with its own certificates: {}",
                    versions.join(" | ")
                ),
            ));
        };
        write_new_output_file(
            &ctx.files,
            path,
            &version.certificate,
            "certificate",
            "--certificate-out",
        )?;
    }
    let filed = Filed(format!("D:{}", hex(&tieout.document.0)));
    ctx.out.event(
        "filing_tieout",
        vec![
            ("document", s(hex(&tieout.document.0))),
            ("format", s(tieout.format.as_str())),
            (
                "versions",
                Json::Arr(
                    tieout
                        .versions
                        .iter()
                        .map(|version| filed.version(version, certify))
                        .collect(),
                ),
            ),
        ],
        &human(&tieout),
    );
    Ok(())
}
