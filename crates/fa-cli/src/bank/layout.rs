//! Explicit, bounded JSON declarations for bank CSV input.
use fa::bank::{BankCsvAmounts, BankCsvDateFormat, BankCsvLayout};
use fa_time::DateDay;

use crate::cli::{Fail, usage};
use crate::json::Json;

fn invalid(detail: impl Into<String>) -> Fail {
    usage(
        format!("bank CSV layout: {}", detail.into()),
        fa::bank::csv_layout_fix(),
    )
}

/// The fields a declaration lacks and the ones it should not have, in every
/// one of its objects. All are named at once: a writer told of one field at a
/// time needs one attempt per field.
#[derive(Default)]
struct Gaps {
    missing: Vec<String>,
    unknown: Vec<String>,
}

impl Gaps {
    /// Compare the object `name` with its fields; an absent object lacks all
    /// it requires. The declaration itself has the empty name.
    fn note(
        &mut self,
        value: Option<&Json>,
        name: &str,
        required: &[&str],
        optional: &[&str],
    ) -> Result<(), Fail> {
        let entries: &[(String, Json)] = match value {
            None => &[],
            Some(Json::Obj(entries)) => entries,
            Some(_) if name.is_empty() => {
                return Err(invalid("the declaration must be a JSON object"));
            }
            Some(_) => return Err(invalid(format!("'{name}' must be an object"))),
        };
        let path = |field: &str| {
            if name.is_empty() {
                field.to_owned()
            } else {
                format!("{name}.{field}")
            }
        };
        self.missing.extend(
            required
                .iter()
                .filter(|field| !entries.iter().any(|(key, _)| key == *field))
                .map(|field| path(field)),
        );
        self.unknown.extend(
            entries
                .iter()
                .filter(|(key, _)| {
                    !required.contains(&key.as_str()) && !optional.contains(&key.as_str())
                })
                .map(|(key, _)| path(key)),
        );
        Ok(())
    }
}

/// Refuse a declaration that lacks a field or has one no layout has.
fn check_fields(json: &Json) -> Result<(), Fail> {
    let mut gaps = Gaps::default();
    // `amount` and `statement` are required too: their own fields are named.
    gaps.note(
        Some(json),
        "",
        &["version", "name", "headers", "booking_date"],
        &[
            "delimiter",
            "decimal_separator",
            "date_format",
            "value_date",
            "counterparty",
            "reference",
            "amount",
            "statement",
        ],
    )?;
    let amount = json.get("amount");
    let names = |field: &str| amount.is_some_and(|amount| amount.get(field).is_some());
    let signed = names("column") || names("positive");
    let separate = names("debit") || names("credit");
    let columns: &[&str] = if separate && !signed {
        &["debit", "credit"]
    } else {
        &["column", "positive"]
    };
    gaps.note(amount, "amount", columns, &[])?;
    gaps.note(
        json.get("statement"),
        "statement",
        &[
            "instrument_id",
            "sequence_number",
            "currency",
            "statement_date",
            "opening_balance",
            "closing_balance",
        ],
        &[],
    )?;
    let mut problems = Vec::new();
    if !gaps.missing.is_empty() {
        let instead = if signed || separate {
            ""
        } else {
            " (or amount.debit and amount.credit in place of amount.column and amount.positive)"
        };
        problems.push(format!("missing {}{instead}", gaps.missing.join(", ")));
    }
    if !gaps.unknown.is_empty() {
        problems.push(format!("unknown {}", gaps.unknown.join(", ")));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(invalid(problems.join("; ")))
    }
}

fn string<'a>(value: &'a Json, key: &str) -> Result<&'a str, Fail> {
    value
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| invalid(format!("'{key}' must be a string")))
}

fn optional_string(value: &Json, key: &str) -> Result<Option<String>, Fail> {
    match value.get(key) {
        None => Ok(None),
        Some(Json::Str(text)) => Ok(Some(text.clone())),
        _ => Err(invalid(format!("'{key}' must be a string when supplied"))),
    }
}

pub(super) fn parse(text: &str) -> Result<BankCsvLayout, Fail> {
    if text.len() > fa_model::bank_csv::MAX_LAYOUT_BYTES {
        return Err(invalid("the JSON declaration exceeds 16384 bytes"));
    }
    let json = crate::json::parse(text).map_err(|error| invalid(error.to_string()))?;
    // A later version may have other fields, so its number is judged first.
    if json
        .get("version")
        .is_some_and(|version| version != &Json::Int(1))
    {
        return Err(invalid("'version' must be the integer 1"));
    }
    check_fields(&json)?;
    let headers = json
        .get("headers")
        .and_then(Json::as_arr)
        .ok_or_else(|| invalid("'headers' must be an array of exact column names"))?;
    if headers.len() > fa_model::bank_csv::MAX_COLUMNS {
        return Err(invalid("'headers' exceeds 32 columns"));
    }
    let headers = headers
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("every header must be a string"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let delimiter = match optional_string(&json, "delimiter")?
        .as_deref()
        .unwrap_or(",")
    {
        "," => b',',
        ";" => b';',
        "\t" => b'\t',
        _ => return Err(invalid("'delimiter' must be comma, semicolon or a tab")),
    };
    let decimal_separator = match optional_string(&json, "decimal_separator")?
        .as_deref()
        .unwrap_or(".")
    {
        "." => b'.',
        "," => b',',
        _ => return Err(invalid("'decimal_separator' must be '.' or ','")),
    };
    let date_format = match optional_string(&json, "date_format")?
        .as_deref()
        .unwrap_or("YYYY-MM-DD")
    {
        "YYYY-MM-DD" => BankCsvDateFormat::Iso,
        "MM/DD/YYYY" => BankCsvDateFormat::MonthDayYear,
        "DD/MM/YYYY" => BankCsvDateFormat::DayMonthYear,
        _ => {
            return Err(invalid(
                "'date_format' must be YYYY-MM-DD, MM/DD/YYYY or DD/MM/YYYY",
            ));
        }
    };
    let amount = json
        .get("amount")
        .ok_or_else(|| invalid("'amount' is required"))?;
    let amounts = if amount.get("column").is_some() {
        let positive_is_credit = match string(amount, "positive")? {
            "credit" => true,
            "debit" => false,
            _ => return Err(invalid("'positive' must explicitly be 'credit' or 'debit'")),
        };
        BankCsvAmounts::Signed {
            column: string(amount, "column")?.to_owned(),
            positive_is_credit,
        }
    } else {
        BankCsvAmounts::DebitCredit {
            debit: string(amount, "debit")?.to_owned(),
            credit: string(amount, "credit")?.to_owned(),
        }
    };
    let statement = json
        .get("statement")
        .ok_or_else(|| invalid("'statement' is required"))?;
    let sequence_number = match statement.get("sequence_number") {
        Some(Json::Int(value)) => u64::try_from(*value)
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| invalid("'sequence_number' must be an integer in 1..=u64::MAX"))?,
        _ => return Err(invalid("'sequence_number' must be a positive integer")),
    };
    let statement_date = DateDay::parse(string(statement, "statement_date")?)
        .map_err(|error| invalid(format!("'statement_date' must be YYYY-MM-DD: {error}")))?;
    let layout = BankCsvLayout {
        name: string(&json, "name")?.to_owned(),
        headers,
        delimiter,
        decimal_separator,
        date_format,
        booking_date: string(&json, "booking_date")?.to_owned(),
        value_date: optional_string(&json, "value_date")?,
        counterparty: optional_string(&json, "counterparty")?,
        reference: optional_string(&json, "reference")?,
        amounts,
        instrument_id: string(statement, "instrument_id")?.to_owned(),
        sequence_number,
        currency: string(statement, "currency")?.to_owned(),
        statement_date,
        opening_balance: string(statement, "opening_balance")?.to_owned(),
        closing_balance: string(statement, "closing_balance")?.to_owned(),
    };
    layout.validate().map_err(invalid)?;
    let bytes = layout
        .canonical_bytes()
        .map_err(|error| invalid(error.to_string()))?;
    if bytes.len() > fa_model::bank_csv::MAX_LAYOUT_BYTES {
        return Err(invalid("the canonical declaration exceeds 16384 bytes"));
    }
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAYOUT: &str = r#"{"version":1,"name":"download","headers":["Date","Amount"],"booking_date":"Date","amount":{"column":"Amount","positive":"credit"},"statement":{"instrument_id":"OPERATING","sequence_number":1,"currency":"USD","statement_date":"2026-03-31","opening_balance":"0.00","closing_balance":"12.34"}}"#;

    /// `parse`'s layout; `Fail` carries no `Debug`, so `unwrap` cannot name it.
    fn parsed(text: &str) -> BankCsvLayout {
        match parse(text) {
            Ok(layout) => layout,
            Err(_) => panic!("the layout declaration parses"),
        }
    }

    #[test]
    fn exact_layout_json_rejects_unknown_duplicate_and_coercible_fields() {
        let layout = parsed(LAYOUT);
        assert_eq!(layout.delimiter, b',');
        assert_eq!(layout.date_format, BankCsvDateFormat::Iso);
        assert_eq!(layout.currency, "USD");
        assert_eq!(
            BankCsvLayout::decode(&layout.canonical_bytes().unwrap()).unwrap(),
            layout
        );
        for invalid in [
            LAYOUT.replace("\"version\":1", "\"version\":2"),
            LAYOUT.replace("\"version\":1", "\"version\":1,\"version\":1"),
            LAYOUT.replace("\"version\":1", "\"version\":1,\"guess\":true"),
            LAYOUT.replace("\"positive\":\"credit\"", "\"positive\":\"automatic\""),
            LAYOUT.replace(
                "\"positive\":\"credit\"",
                "\"positive\":\"credit\",\"debit\":\"Amount\"",
            ),
            LAYOUT.replace("\"opening_balance\":\"0.00\"", "\"opening_balance\":0"),
            LAYOUT.replace("\"currency\":\"USD\"", "\"currency\":\"USD\",\"scale\":2"),
            LAYOUT.replace("\"sequence_number\":1", "\"sequence_number\":0"),
            LAYOUT.replace("\"Date\",\"Amount\"", "\"Date\",\"Date\""),
            LAYOUT.replace("\"booking_date\":\"Date\"", "\"booking_date\":\"Missing\""),
            LAYOUT.replace("\"2026-03-31\"", "\"03/31/2026\""),
            LAYOUT.replace(
                "\"booking_date\":\"Date\"",
                "\"booking_date\":\"Date\",\"value_date\":null",
            ),
        ] {
            assert!(parse(&invalid).is_err(), "{invalid}");
        }
    }

    /// The message and the fix of the usage error that refuses `text`.
    fn refused(text: &str) -> Option<(String, String)> {
        match parse(text) {
            Err(Fail::Usage(error)) => Some((error.message, error.fix)),
            _ => None,
        }
    }

    #[test]
    fn one_refusal_names_every_missing_and_every_unknown_field() {
        let (message, fix) = refused(
            r#"{"version":1,"columns":{"date":"Date"},"statement":{"currency":"USD","scale":2}}"#,
        )
        .unwrap();
        assert_eq!(
            message,
            "bank CSV layout: missing name, headers, booking_date, amount.column, \
             amount.positive, statement.instrument_id, statement.sequence_number, \
             statement.statement_date, statement.opening_balance, statement.closing_balance \
             (or amount.debit and amount.credit in place of amount.column and amount.positive); \
             unknown columns, statement.scale"
        );
        assert!(fix.contains(fa::bank::CSV_LAYOUT_EXAMPLE), "{fix}");

        // One of two separate columns asks for the other, not for a signed one.
        let (message, _) = refused(&LAYOUT.replace(
            r#"{"column":"Amount","positive":"credit"}"#,
            r#"{"credit":"Amount"}"#,
        ))
        .unwrap();
        assert_eq!(message, "bank CSV layout: missing amount.debit");

        let (message, _) = refused("[]").unwrap();
        assert_eq!(
            message,
            "bank CSV layout: the declaration must be a JSON object"
        );
    }

    #[test]
    fn the_layout_that_the_help_shows_is_complete() {
        let layout = parsed(fa::bank::CSV_LAYOUT_EXAMPLE);
        assert_eq!(
            layout.headers,
            ["Date", "Description", "Amount", "Balance"].map(str::to_owned)
        );
        let registry = crate::verbs::registry().expect("verbs.toml");
        let bank = registry.verb("bank").unwrap();
        assert!(
            bank.usage
                .iter()
                .any(|line| line.contains(fa::bank::CSV_LAYOUT_EXAMPLE)),
            "fa help bank shows the layout"
        );
    }

    #[test]
    fn layout_json_uses_exact_separate_amount_columns() {
        let text = LAYOUT
            .replace("[\"Date\",\"Amount\"]", "[\"Date\",\"Debit\",\"Credit\"]")
            .replace(
                "{\"column\":\"Amount\",\"positive\":\"credit\"}",
                "{\"debit\":\"Debit\",\"credit\":\"Credit\"}",
            );
        assert_eq!(
            parsed(&text).amounts,
            BankCsvAmounts::DebitCredit {
                debit: "Debit".into(),
                credit: "Credit".into(),
            }
        );
    }
}
