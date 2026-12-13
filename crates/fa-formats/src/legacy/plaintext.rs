//! Plain-text accounting readers (Beancount v3 and hledger journal subsets).

use super::*;

// ---------------------------------------------------------------------------
// 6. Beancount v3 ledger (`beancount_v3`)
// ---------------------------------------------------------------------------

/// Transaction flags Beancount accepts besides `txn`.
const BEANCOUNT_FLAGS: &str = "*!PSTCURM#?%&";

/// Dated directives that carry no postings; skipped with their metadata.
const BEANCOUNT_INERT: &[&str] = &[
    "open",
    "close",
    "commodity",
    "price",
    "note",
    "document",
    "event",
    "query",
    "custom",
    "balance",
];

/// A transaction while its postings are read.
struct BeancountTxn {
    line: usize,
    date: DateDay,
    description: String,
    legs: Vec<FormatLeg>,
    /// The mapped account of the one posting without an amount.
    elided: Option<String>,
}

/// Parse a Beancount v3 ledger into a `LegacyImportBatch` (plan §8.6, bead
/// `fa-waow`). Each transaction is one entry whose source id is `L<line>`,
/// its header's line number in the retained source; each posting is a leg on
/// its full account name, resolved through `account_map`. A positive amount
/// is a debit.
///
/// The subset maps a ledger without inference beyond Beancount's own:
/// - one posting per transaction may omit its amount; it takes the negated
///   remainder of each unit, one leg per unit that has one (Beancount's rule);
/// - a posting at cost (`{…}`) or price (`@`, `@@`) converts between units,
///   which a legacy leg cannot carry, so it is refused, as are arithmetic
///   amounts, `pad` (Beancount synthesizes its posting), `include` and
///   `plugin` (it may rewrite transactions): import the ledger as Beancount
///   prints it after processing instead;
/// - `option`, the tag and metadata stacks, tag and metadata lines, and the
///   directives that carry no postings are skipped; `balance` assertions are
///   not re-checked here (bean-check is the source's own checker);
/// - a zero posting moves nothing and is dropped.
pub fn parse_beancount_ledger(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
) -> Result<LegacyImportBatch, FormatError> {
    const FMT: &str = "beancount_v3";
    let refuse = |line: usize, detail: String| FormatError::Parse {
        format: FMT,
        detail: format!("line {line}: {detail}"),
    };
    let reprint = "import the ledger as Beancount prints it after processing";
    let mut chunks = Vec::new();
    let mut row_count = 0usize;
    let mut current: Option<BeancountTxn> = None;
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_beancount_comment(raw.trim_end_matches('\r'));
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let body = line.trim();
            // Metadata of a directive without postings, or a transaction's
            // metadata, tags and links.
            let Some(txn) = current.as_mut() else {
                continue;
            };
            if is_beancount_metadata(body) || body.starts_with(['#', '^']) {
                continue;
            }
            row_count += 1;
            beancount_posting(txn, body, line_no, units, account_map)?;
            continue;
        }
        if let Some(txn) = current.take() {
            chunks.push(finish_ledger_txn(txn, LegacyFormat::Beancount)?);
        }
        if line.starts_with('*') {
            // An org-mode heading.
            continue;
        }
        let line = line.trim_start();
        let mut words = line.split_whitespace();
        let first = words.next().unwrap_or_default();
        match first {
            "option" | "pushtag" | "poptag" | "pushmeta" | "popmeta" => continue,
            "include" => {
                return Err(refuse(
                    line_no,
                    format!("include names another file; {reprint}"),
                ));
            }
            "plugin" => {
                return Err(refuse(
                    line_no,
                    format!("a plugin may rewrite transactions; {reprint}"),
                ));
            }
            _ => {}
        }
        let date = parse_date_iso(FMT, &first.replace('/', "-")).map_err(|_| {
            refuse(
                line_no,
                format!("`{first}` is neither a dated directive nor a known keyword"),
            )
        })?;
        let keyword = words.next().unwrap_or_default();
        if BEANCOUNT_INERT.contains(&keyword) {
            continue;
        }
        if keyword == "pad" {
            return Err(refuse(
                line_no,
                format!(
                    "pad asks Beancount to synthesize a posting; {reprint}, where it is explicit"
                ),
            ));
        }
        let flag =
            keyword == "txn" || (keyword.chars().count() == 1 && BEANCOUNT_FLAGS.contains(keyword));
        if !flag {
            return Err(refuse(
                line_no,
                format!("unsupported directive `{keyword}`"),
            ));
        }
        let after_date = line[first.len()..].trim_start();
        let header = after_date[keyword.len()..].trim();
        let description =
            beancount_description(header).map_err(|detail| refuse(line_no, detail))?;
        current = Some(BeancountTxn {
            line: line_no,
            date,
            description,
            legs: Vec::new(),
            elided: None,
        });
    }
    if let Some(txn) = current.take() {
        chunks.push(finish_ledger_txn(txn, LegacyFormat::Beancount)?);
    }
    finalize_legacy_batch(
        LegacyFormat::Beancount,
        LegacyFormat::Beancount.default_source_system().to_owned(),
        src,
        row_count,
        chunks,
    )
}

/// The line up to a `;` outside a string.
fn strip_beancount_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => return &line[..i],
            _ => {}
        }
    }
    line
}

/// `key: value`, a key starting with a lowercase letter (an account starts
/// with a capital, a flagged posting with its flag).
fn is_beancount_metadata(body: &str) -> bool {
    body.split_once(':').is_some_and(|(key, _)| {
        key.starts_with(|c: char| c.is_ascii_lowercase())
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// A transaction header after its flag: `"payee" "narration"` or
/// `"narration"`, then only tags and links.
fn beancount_description(header: &str) -> Result<String, String> {
    let mut strings = Vec::new();
    let mut rest = header.trim_start();
    while let Some(body) = rest.strip_prefix('"') {
        let mut text = String::new();
        let mut escaped = false;
        let mut end = None;
        for (i, c) in body.char_indices() {
            if escaped {
                text.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                end = Some(i);
                break;
            } else {
                text.push(c);
            }
        }
        let end = end.ok_or_else(|| {
            "an unterminated string (a string spanning lines is not supported)".to_string()
        })?;
        strings.push(text);
        rest = body[end + 1..].trim_start();
    }
    if let Some(word) = rest.split_whitespace().find(|w| !w.starts_with(['#', '^'])) {
        return Err(format!("unexpected `{word}` in a transaction header"));
    }
    match strings.as_slice() {
        [] => Ok(String::new()),
        [narration] => Ok(narration.clone()),
        [payee, narration] => Ok(format!("{payee}: {narration}")),
        _ => Err("a transaction header takes at most a payee and a narration".into()),
    }
}

/// One posting of `txn`: `[flag] Account [amount unit]`.
fn beancount_posting(
    txn: &mut BeancountTxn,
    body: &str,
    line: usize,
    units: &UnitCatalog,
    account_map: &AccountMap,
) -> Result<(), FormatError> {
    const FMT: &str = "beancount_v3";
    let refuse = |detail: String| FormatError::Parse {
        format: FMT,
        detail: format!("line {line}: {detail}"),
    };
    let mut words: Vec<&str> = body.split_whitespace().collect();
    if words.len() > 1 && words[0].chars().count() == 1 && BEANCOUNT_FLAGS.contains(words[0]) {
        words.remove(0);
    }
    let account = words[0];
    if body.contains(['{', '@']) {
        return Err(refuse(format!(
            "the posting on {account} is at cost or price, which converts between units; a legacy leg carries one unit"
        )));
    }
    let account_code = account_map.resolve(FMT, account)?;
    match words[1..] {
        [] => {
            if txn.elided.is_some() {
                return Err(refuse(
                    "a second posting without an amount; Beancount infers at most one".into(),
                ));
            }
            txn.elided = Some(account_code);
            Ok(())
        }
        [number, unit] => {
            let (uid, scale) = units
                .lookup_code(unit)
                .ok_or_else(|| FormatError::UnknownUnit {
                    format: FMT,
                    unit: unit.to_owned(),
                })?;
            if !number
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b',' | b'-' | b'+'))
            {
                return Err(refuse(format!(
                    "`{number}` is an arithmetic amount; write it as one decimal"
                )));
            }
            let (negative, unsigned) = match number.as_bytes().first() {
                Some(b'-') => (true, &number[1..]),
                Some(b'+') => (false, &number[1..]),
                _ => (false, number),
            };
            if unsigned.is_empty() || unsigned.contains(['+', '-']) {
                return Err(refuse(format!(
                    "`{number}` is an arithmetic amount; write it as one decimal"
                )));
            }
            let plain = hledger_number(unsigned, false).ok_or_else(|| {
                refuse(format!(
                    "`{number}`: invalid digit groups or decimal mark; Beancount requires `.` decimal and 3-digit `,` groups"
                ))
            })?;
            let signed_plain = if negative { format!("-{plain}") } else { plain };
            let signed = parse_exact_decimal(FMT, &signed_plain, scale)?;
            let (side, mantissa) = match signed.cmp(&0) {
                std::cmp::Ordering::Equal => return Ok(()),
                std::cmp::Ordering::Greater => (Side::Debit, signed),
                std::cmp::Ordering::Less => (
                    Side::Credit,
                    signed.checked_neg().ok_or_else(|| FormatError::Overflow {
                        format: FMT,
                        detail: format!("line {line}: the amount overflows"),
                    })?,
                ),
            };
            txn.legs.push(FormatLeg {
                dimensions: Vec::new(),
                account_code,
                side,
                amount: Amount::new(uid, mantissa),
                unit_code: unit.to_owned(),
                unit_scale: scale,
                memo: None,
            });
            Ok(())
        }
        _ => Err(refuse(format!(
            "the posting on {account} is not `account amount unit`"
        ))),
    }
}

/// The transaction as an entry; its posting without an amount takes each
/// unit's remainder, negated (Beancount's and hledger's rule alike).
fn finish_ledger_txn(
    txn: BeancountTxn,
    format: LegacyFormat,
) -> Result<LegacyChunkEntry, FormatError> {
    let overflow = || FormatError::Overflow {
        format: format.registry_name(),
        detail: format!("line {}: the remainder overflows", txn.line),
    };
    let mut legs = txn.legs;
    if let Some(account_code) = txn.elided {
        let mut net: BTreeMap<(String, UnitId, u8), i128> = BTreeMap::new();
        for leg in &legs {
            let cell = net
                .entry((leg.unit_code.clone(), leg.amount.unit, leg.unit_scale))
                .or_insert(0);
            *cell = match leg.side {
                Side::Debit => cell.checked_add(leg.amount.mantissa),
                Side::Credit => cell.checked_sub(leg.amount.mantissa),
            }
            .ok_or_else(overflow)?;
        }
        for ((unit_code, unit, unit_scale), net) in net {
            let (side, mantissa) = match net.cmp(&0) {
                std::cmp::Ordering::Equal => continue,
                std::cmp::Ordering::Greater => (Side::Credit, net),
                std::cmp::Ordering::Less => (Side::Debit, net.checked_neg().ok_or_else(overflow)?),
            };
            legs.push(FormatLeg {
                dimensions: Vec::new(),
                account_code: account_code.clone(),
                side,
                amount: Amount::new(unit, mantissa),
                unit_code,
                unit_scale,
                memo: None,
            });
        }
    }
    Ok(LegacyChunkEntry {
        provenance: MigratedProvenance {
            source_system: format.default_source_system().to_owned(),
            source_id: format!("L{}", txn.line),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
        },
        effective_date: txn.date,
        description: txn.description,
        legs,
        leg_dimensions: BTreeMap::new(),
    })
}

/// Parse an hledger journal into a `LegacyImportBatch` (plan §8.6, bead
/// `fa-waow`). Each transaction is one entry whose source id is `L<line>`,
/// its header's line number in the retained source; each posting is a leg on
/// its full account name, resolved through `account_map`. A positive amount
/// is a debit.
///
/// The subset maps a journal without inference beyond hledger's own:
/// - a header is `DATE[=DATE2] [*|!] [(CODE)] DESCRIPTION`, the date
///   `YYYY-MM-DD`, `YYYY/MM/DD` or `YYYY.MM.DD`; a secondary date is not the
///   posting date and is dropped;
/// - a posting is `[*|!] ACCOUNT` then two spaces or a tab and its amount; one
///   posting per transaction may omit its amount and takes the negated
///   remainder of each unit;
/// - an amount names its commodity by a registered unit code, before or
///   after the number (`USD 100.00`, `-100.00 EUR`). A symbol such as `$`
///   is refused, since it names no one currency, and so is an amount without
///   a commodity;
/// - the decimal mark is `.` with `,` digit groups, or the reverse after
///   `decimal-mark ,`;
/// - a balance assertion (`= …`) is stripped and not re-checked (hledger is
///   the source's own checker). A cost or price (`@`, `@@`) converts between
///   units and is refused. So are virtual postings (`(…)`, `[…]`), `include`,
///   `alias` and `apply account` (they rewrite accounts), auto postings
///   (`=`), and a year directive (partial dates);
/// - comments (`;`, `#`, `*` and `%` lines, `comment … end comment` blocks,
///   `;` to the end of a line), `account`, `commodity`, `payee`, `tag`, `P`
///   and `D` directives, and periodic transactions (`~`, a forecast) are
///   skipped;
/// - a zero posting moves nothing and is dropped.
pub fn parse_hledger_journal(
    src: &str,
    units: &UnitCatalog,
    account_map: &AccountMap,
) -> Result<LegacyImportBatch, FormatError> {
    const FMT: &str = "hledger_journal";
    let refuse = |line: usize, detail: String| FormatError::Parse {
        format: FMT,
        detail: format!("line {line}: {detail}"),
    };
    let reprint = "import the journal as hledger prints it (hledger print)";
    let mut chunks = Vec::new();
    let mut row_count = 0usize;
    let mut current: Option<BeancountTxn> = None;
    let mut decimal_comma = false;
    let mut in_comment = false;
    let mut in_forecast = false;
    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx + 1;
        let raw = raw.trim_end_matches('\r');
        if in_comment {
            in_comment = raw.trim_end() != "end comment";
            continue;
        }
        if raw.starts_with([';', '#', '*', '%']) {
            continue;
        }
        let line = raw.split(';').next().unwrap_or_default();
        if raw.trim().is_empty() {
            continue;
        }
        if raw.starts_with([' ', '\t']) {
            // A posting, a comment of the transaction, or the indented body
            // of a directive or forecast.
            if in_forecast {
                continue;
            }
            let Some(txn) = current.as_mut() else {
                continue;
            };
            // A `date:` tag gives a posting a date of its own; a legacy entry
            // has one date.
            if let Some((_, comment)) = raw.split_once(';')
                && comment
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .any(|word| word.starts_with("date:"))
            {
                return Err(refuse(
                    line_no,
                    "a `date:` tag dates a posting apart from its transaction; split that posting into a transaction of its own date".into(),
                ));
            }
            if line.trim().is_empty() {
                continue;
            }
            row_count += 1;
            hledger_posting(txn, line.trim(), line_no, units, account_map, decimal_comma)?;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if let Some(txn) = current.take() {
            chunks.push(finish_ledger_txn(txn, LegacyFormat::Hledger)?);
        }
        in_forecast = false;
        let line = line.trim_end();
        let first = line.split_whitespace().next().unwrap_or_default();
        match first {
            "comment" => {
                in_comment = true;
                continue;
            }
            "account" | "commodity" | "payee" | "tag" | "P" | "D" => continue,
            "~" => {
                in_forecast = true;
                continue;
            }
            "decimal-mark" => {
                decimal_comma = match line[first.len()..].trim() {
                    "," => true,
                    "." => false,
                    other => {
                        return Err(refuse(
                            line_no,
                            format!("decimal-mark `{other}` is neither . nor ,"),
                        ));
                    }
                };
                continue;
            }
            "include" => {
                return Err(refuse(
                    line_no,
                    format!("include names another file; {reprint}"),
                ));
            }
            "alias" | "apply" | "end" => {
                return Err(refuse(
                    line_no,
                    format!("`{first}` rewrites account names; {reprint}"),
                ));
            }
            "=" => {
                return Err(refuse(
                    line_no,
                    format!("an auto posting rule adds postings; {reprint}"),
                ));
            }
            "Y" | "year" => {
                return Err(refuse(
                    line_no,
                    format!("a year directive completes partial dates; {reprint}"),
                ));
            }
            _ => {}
        }
        // hledger also writes 2025/3/5; the month and day take two digits.
        let primary = first
            .split('=')
            .next()
            .unwrap_or_default()
            .replace(['/', '.'], "-")
            .split('-')
            .enumerate()
            .map(|(i, part)| {
                if i > 0 && part.len() == 1 {
                    format!("0{part}")
                } else {
                    part.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("-");
        let date = Some(primary.as_str())
            .filter(|text| text.split('-').next().is_some_and(|year| year.len() == 4))
            .and_then(|text| parse_date_iso(FMT, text).ok())
            .ok_or_else(|| {
                refuse(
                    line_no,
                    format!(
                        "`{first}` is neither a dated transaction (YYYY-MM-DD) nor a known directive"
                    ),
                )
            })?;
        let mut header = line[first.len()..].trim_start();
        if let Some(rest) = header
            .strip_prefix('*')
            .or_else(|| header.strip_prefix('!'))
            .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        {
            header = rest.trim_start();
        }
        if header.starts_with('(')
            && let Some(close) = header.find(')')
        {
            header = header[close + 1..].trim_start();
        }
        current = Some(BeancountTxn {
            line: line_no,
            date,
            description: header.trim().to_string(),
            legs: Vec::new(),
            elided: None,
        });
    }
    if let Some(txn) = current.take() {
        chunks.push(finish_ledger_txn(txn, LegacyFormat::Hledger)?);
    }
    finalize_legacy_batch(
        LegacyFormat::Hledger,
        LegacyFormat::Hledger.default_source_system().to_owned(),
        src,
        row_count,
        chunks,
    )
}

/// `number` (digits, `.` and `,`) as a plain `123.45`, read under the
/// journal's decimal mark: at most one decimal mark, no digit-group mark
/// after it, and digit groups of three after a first group of one to three.
/// Anything else (`1,5` or `1.000,00` under `.`, `1,234.5` under `,`) has no
/// single reading and is `None`, never guessed: a misread mark scales an
/// amount by a power of ten.
fn hledger_number(number: &str, decimal_comma: bool) -> Option<String> {
    let (mark, group) = if decimal_comma {
        (',', '.')
    } else {
        ('.', ',')
    };
    let (whole, fraction) = match number.split_once(mark) {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (number, None),
    };
    if fraction.is_some_and(|f| f.contains([mark, group])) {
        return None;
    }
    if whole.contains(group) {
        let mut groups = whole.split(group);
        let first = groups.next().unwrap_or_default();
        if !(1..=3).contains(&first.len()) || groups.any(|g| g.len() != 3) {
            return None;
        }
    }
    let whole = whole.replace(group, "");
    Some(match fraction {
        Some(fraction) => format!("{whole}.{fraction}"),
        None => whole,
    })
}

/// One hledger posting: its account up to two spaces or a tab, then its
/// amount, if any.
fn hledger_posting(
    txn: &mut BeancountTxn,
    body: &str,
    line: usize,
    units: &UnitCatalog,
    account_map: &AccountMap,
    decimal_comma: bool,
) -> Result<(), FormatError> {
    const FMT: &str = "hledger_journal";
    let refuse = |detail: String| FormatError::Parse {
        format: FMT,
        detail: format!("line {line}: {detail}"),
    };
    let mut body = body;
    if let Some(rest) = body
        .strip_prefix('*')
        .or_else(|| body.strip_prefix('!'))
        .filter(|rest| rest.starts_with([' ', '\t']))
    {
        body = rest.trim_start();
    }
    let split = body
        .find('\t')
        .into_iter()
        .chain(body.find("  "))
        .min()
        .unwrap_or(body.len());
    let account = body[..split].trim();
    if account.starts_with(['(', '[']) {
        return Err(refuse(format!(
            "`{account}` is a virtual posting; a ledger leg is always real and balanced"
        )));
    }
    let account_code = account_map.resolve(FMT, account)?;
    let amount = body[split..].split('=').next().unwrap_or_default().trim();
    if amount.is_empty() {
        if txn.elided.is_some() {
            return Err(refuse(
                "a second posting without an amount; hledger infers at most one".into(),
            ));
        }
        txn.elided = Some(account_code);
        return Ok(());
    }
    if amount.contains('@') {
        return Err(refuse(format!(
            "the posting on {account} has a cost or price, which converts between units; a legacy leg carries one unit"
        )));
    }
    let (has_leading_sign, negative, unsigned) = match amount.strip_prefix('-') {
        Some(rest) => (true, true, rest.trim_start()),
        None => match amount.strip_prefix('+') {
            Some(rest) => (true, false, rest.trim_start()),
            None => (false, false, amount),
        },
    };
    let numeric = |c: char| c.is_ascii_digit() || c == '.' || c == ',';
    let (commodity, number) = if unsigned.starts_with(|c: char| c.is_ascii_digit()) {
        let end = unsigned
            .find(|c: char| !numeric(c))
            .unwrap_or(unsigned.len());
        (unsigned[end..].trim(), &unsigned[..end])
    } else {
        let start = unsigned
            .find(|c: char| c.is_ascii_digit() || c == '-' || c == '+')
            .unwrap_or(unsigned.len());
        (unsigned[..start].trim(), unsigned[start..].trim())
    };
    let (negative, number) = if has_leading_sign {
        (negative, number)
    } else if let Some(rest) = number.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = number.strip_prefix('+') {
        (false, rest)
    } else {
        (negative, number)
    };
    let commodity = commodity.trim_matches('"');
    if commodity.is_empty() {
        return Err(refuse(format!(
            "`{amount}` names no commodity; write the unit's code (100.00 USD)"
        )));
    }
    if number.is_empty() || !number.chars().all(numeric) {
        return Err(refuse(format!(
            "`{amount}` is not one decimal amount with its commodity"
        )));
    }
    let (uid, scale) = units
        .lookup_code(commodity)
        .ok_or_else(|| FormatError::UnknownUnit {
            format: FMT,
            unit: commodity.to_owned(),
        })?;
    let plain = hledger_number(number, decimal_comma).ok_or_else(|| {
        refuse(format!(
            "`{amount}`: its digit groups and decimal mark do not read as the journal's decimal mark `{}`; declare `decimal-mark ,` or `decimal-mark .` before it",
            if decimal_comma { ',' } else { '.' }
        ))
    })?;
    let magnitude = parse_exact_decimal(FMT, &plain, scale)?;
    if magnitude == 0 {
        return Ok(());
    }
    txn.legs.push(FormatLeg {
        dimensions: Vec::new(),
        account_code,
        side: if negative { Side::Credit } else { Side::Debit },
        amount: Amount::new(uid, magnitude),
        unit_code: commodity.to_owned(),
        unit_scale: scale,
        memo: None,
    });
    Ok(())
}
