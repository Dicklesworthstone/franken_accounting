//! One pure procedure between two ordinary native reads. This module only
//! splits and rewrites GQL; predicates, projections, ordering and limits
//! remain the substrate's, and accounting remains the historical journal fold.

use std::collections::{BTreeMap, BTreeSet};

use fa_time::{DateDay, EffectiveSelector};

use crate::lex::{Kind, Lexed};
use crate::{Law, Native, Refusal, Selectors, aggregate, clause_word, law, lex, native};

mod supersession;

const FIX: &str = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days WHERE age_days > 90 RETURN u.code, SUM(open) AS exposure EFFECTIVE AT '2026-03-31'";
const LINEAGE_FIX: &str = "MATCH (e:Entry)-[:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, net_legs FOR PERIOD 'FY2026-P03'";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Procedure {
    OpenAmount,
    LineageNet,
}

/// A bounded `fa.open_amount` stage. Source column zero is the Leg vertex;
/// the other source columns are the original pipeline's carried values.
/// Every value read from a graph property is projected at the source prefix,
/// so resuming the pipeline never substitutes a current property value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAmount {
    effective_through: DateDay,
    input_columns: usize,
    continuation: String,
    columns: Vec<String>,
}

impl OpenAmount {
    #[must_use]
    pub const fn effective_through(&self) -> DateDay {
        self.effective_through
    }

    /// Source columns, including column zero (the procedure's leg).
    #[must_use]
    pub const fn input_columns(&self) -> usize {
        self.input_columns
    }

    /// The one bounded list parameter the caller supplies. Each row is a
    /// map with `c0..cN`, `open` and `age_days` fields.
    #[must_use]
    pub const fn parameter(&self) -> &'static str {
        "__fa_rows"
    }

    /// Native continuation at the same recorded prefix as the source read.
    #[must_use]
    pub fn statement(&self, known_at: u64) -> String {
        continuation_statement(
            self.input_columns,
            &["open", "age_days"],
            &[],
            &self.continuation,
            known_at,
        )
    }

    /// Names as written by the caller, before internal carried-column names
    /// replaced their expressions. An amount aggregation carries its own
    /// output column names instead.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
}

/// A bounded `fa.lineage_net` stage. Source column zero is the Entry vertex;
/// the remaining columns carry values read at the same historical prefix.
/// The caller folds its complete connected correction component and yields
/// opaque, exact positions grouped by account, unit and dimensions. Source
/// period and effective selectors never truncate that component's fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageNet {
    input_columns: usize,
    continuation: String,
    columns: Vec<String>,
    supersessions: Vec<SupersessionMetadata>,
}

/// One journal-backed metadata projection for a named `SUPERSEDES` edge.
/// The source read carries its correction Entry, target Entry and edge
/// identity. The caller authenticates those identities against the historical
/// payload before supplying the two scalar fields to the continuation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupersessionMetadata {
    correction_column: usize,
    target_column: usize,
    edge_column: usize,
    kind_parameter: String,
    reason_code_parameter: String,
}

impl SupersessionMetadata {
    #[must_use]
    pub const fn correction_column(&self) -> usize {
        self.correction_column
    }

    #[must_use]
    pub const fn target_column(&self) -> usize {
        self.target_column
    }

    #[must_use]
    pub const fn edge_column(&self) -> usize {
        self.edge_column
    }

    /// Map field carrying the exact registered kind name as text.
    #[must_use]
    pub fn kind_parameter(&self) -> &str {
        &self.kind_parameter
    }

    /// Map field carrying the journal's literal u16 reason code as an integer.
    #[must_use]
    pub fn reason_code_parameter(&self) -> &str {
        &self.reason_code_parameter
    }
}

impl LineageNet {
    /// Source columns, including column zero (the procedure's entry).
    #[must_use]
    pub const fn input_columns(&self) -> usize {
        self.input_columns
    }

    /// The bounded list parameter supplied by the caller. Each row is a map
    /// with `c0..cN` fields and one opaque `net_legs` value.
    #[must_use]
    pub const fn parameter(&self) -> &'static str {
        "__fa_rows"
    }

    /// Metadata derived from immutable payloads, never from optional edge
    /// properties. The source row bound applies before any inline metadata
    /// filter is evaluated in the continuation.
    #[must_use]
    pub fn supersessions(&self) -> &[SupersessionMetadata] {
        &self.supersessions
    }

    /// Native row continuation at the source's recorded prefix.
    #[must_use]
    pub fn statement(&self, known_at: u64) -> String {
        continuation_statement(
            self.input_columns,
            &["net_legs"],
            &self.supersessions,
            &self.continuation,
            known_at,
        )
    }

    /// Caller-visible output names before carried expressions are rewritten.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
}

fn continuation_statement(
    input_columns: usize,
    yields: &[&str],
    supersessions: &[SupersessionMetadata],
    continuation: &str,
    known_at: u64,
) -> String {
    let mut carried = (0..input_columns)
        .map(|i| format!("__fa_row.c{i} AS __fa_c{i}"))
        .collect::<Vec<_>>();
    carried.extend(
        yields
            .iter()
            .map(|name| format!("__fa_row.{name} AS {name}")),
    );
    for metadata in supersessions {
        for field in [metadata.kind_parameter(), metadata.reason_code_parameter()] {
            carried.push(format!("__fa_row.{field} AS __fa_{field}"));
        }
    }
    format!(
        "UNWIND $__fa_rows AS __fa_row FOR SYSTEM_TIME AS OF SEQ {known_at} WITH {} {continuation}",
        carried.join(", "),
    )
}

fn refused(lexed: &Lexed<'_>, at: usize, message: &str) -> Refusal {
    let lineage =
        (0..lexed.tokens.len()).any(|i| lexed.word(i, "CALL") && lexed.word(i + 3, "lineage_net"));
    Refusal::new(
        Law::Profile,
        lexed.tokens.get(at).map_or(lexed.text.len(), |t| t.start),
        message,
        if lineage { LINEAGE_FIX } else { FIX },
    )
}

pub(crate) fn compile(
    lexed: &Lexed<'_>,
    selectors: &Selectors,
    call: usize,
) -> Result<Native, Refusal> {
    if !(lexed.word(call + 1, "fa")
        && lexed.punct(call + 2, '.')
        && lexed.punct(call + 4, '(')
        && lexed.kind(call + 5) == Some(Kind::Word)
        && lexed.punct(call + 6, ')')
        && lexed.word(call + 7, "YIELD"))
    {
        return Err(refused(
            lexed,
            call,
            "a pipeline CALL is exactly CALL fa.open_amount(<leg>) YIELD open, age_days or CALL fa.lineage_net(<entry>) YIELD net_legs",
        ));
    }
    let (procedure, input_label, yields, after): (Procedure, &str, &[&str], usize) = if lexed
        .word(call + 3, "open_amount")
        && lexed.str(call + 8) == "open"
        && lexed.punct(call + 9, ',')
        && lexed.str(call + 10) == "age_days"
    {
        (
            Procedure::OpenAmount,
            "Leg",
            &["open", "age_days"],
            call + 11,
        )
    } else if lexed.word(call + 3, "lineage_net") && lexed.str(call + 8) == "net_legs" {
        (Procedure::LineageNet, "Entry", &["net_legs"], call + 9)
    } else {
        return Err(refused(
            lexed,
            call,
            "a pipeline CALL is exactly CALL fa.open_amount(<leg>) YIELD open, age_days or CALL fa.lineage_net(<entry>) YIELD net_legs",
        ));
    };
    if !(lexed.word(after, "WHERE") || lexed.word(after, "RETURN")) {
        return Err(refused(
            lexed,
            after,
            "a pure pipeline CALL is followed by WHERE and RETURN, or RETURN",
        ));
    }
    let effective_through = match (procedure, &selectors.effective) {
        (Procedure::OpenAmount, Some(EffectiveSelector::AsOf(day))) => Some(*day),
        (Procedure::LineageNet, _) => None,
        (Procedure::OpenAmount, _) => {
            return Err(refused(
                lexed,
                call,
                "open_amount needs one explicit EFFECTIVE AT civil date for its open balance and age",
            ));
        }
    };
    for i in 1..call {
        if clause_word(lexed, i) && !(lexed.word(i, "MATCH") || lexed.word(i, "WHERE")) {
            return Err(refused(
                lexed,
                i,
                "before a pure pipeline CALL this build accepts MATCH patterns and WHERE filters",
            ));
        }
    }
    let mut returned = None;
    for i in after..lexed.tokens.len() {
        // A nested graph read after the fold would need a separate reach and
        // binding analysis. Keep this continuation purely row relational.
        if !crate::is_name_position(lexed, i)
            && (lexed.word(i, "MATCH") || lexed.word(i, "CALL") || lexed.word(i, "EXISTS"))
        {
            return Err(refused(
                lexed,
                i,
                "one pure pipeline CALL is followed only by row filters and a final projection",
            ));
        }
        if !clause_word(lexed, i) {
            continue;
        }
        if lexed.word(i, "RETURN") {
            if returned.replace(i).is_some() {
                return Err(refused(lexed, i, "a pipeline has one final RETURN"));
            }
        } else if !(lexed.word(i, "WHERE") && returned.is_none()
            || returned.is_some() && ["ORDER", "SKIP", "LIMIT"].iter().any(|w| lexed.word(i, w)))
        {
            return Err(refused(
                lexed,
                i,
                "after a pure pipeline CALL this build accepts WHERE, RETURN, ORDER BY, SKIP and LIMIT",
            ));
        }
    }
    let returned = returned.ok_or_else(|| refused(lexed, after, "the pipeline returns nothing"))?;
    let input = lexed.str(call + 5);
    let nodes = law::nodes(lexed, 0, call);
    if !nodes.iter().any(|n| {
        n.var.as_deref() == Some(input) && n.labels.iter().any(|label| label == input_label)
    }) {
        return Err(refused(
            lexed,
            call + 5,
            &format!(
                "{} takes an {input_label} variable bound by the preceding MATCH",
                lexed.str(call + 3)
            ),
        ));
    }
    let mut bindings = nodes
        .into_iter()
        .filter_map(|n| n.var)
        .collect::<BTreeSet<_>>();
    for i in 1..call {
        if lexed.root(i)
            && lexed.punct(i, '[')
            && lexed.kind(i + 1) == Some(Kind::Word)
            && (lexed.punct(i + 2, ':') || lexed.punct(i + 2, ']'))
        {
            bindings.insert(lexed.str(i + 1).to_string());
        }
    }
    if yields.iter().any(|name| bindings.contains(*name)) {
        return Err(refused(
            lexed,
            call,
            "procedure yields must be new bindings",
        ));
    }
    for i in returned + 1..lexed.tokens.len() {
        if !lexed.root(i) || !lexed.word(i, "AS") {
            continue;
        }
        if lexed.kind(i + 1) != Some(Kind::Word) {
            return Err(refused(
                lexed,
                i + 1,
                "a pipeline RETURN alias must be an unquoted name",
            ));
        }
        if bindings.contains(lexed.str(i + 1)) || yields.contains(&lexed.str(i + 1)) {
            return Err(refused(
                lexed,
                i + 1,
                "a RETURN alias must not shadow a carried MATCH binding or procedure yield",
            ));
        }
    }
    if procedure == Procedure::LineageNet {
        check_lineage_projection(lexed, after, returned)?;
    }
    let call_start = lexed.tokens[call].start;
    let after_start = lexed.tokens[after].start;
    let mut analyzed = lexed.text.to_string();
    analyzed.replace_range(
        call_start..after_start,
        &" ".repeat(after_start - call_start),
    );
    let analyzed = lex::lex(&analyzed)?;
    let amounts = match procedure {
        Procedure::OpenAmount => law::check_with_amount_aliases(&analyzed, &[("open", input)])?,
        Procedure::LineageNet => law::check(&analyzed)?,
    };
    let (continuation, aggregation) = if amounts.aggregated {
        let mut names = match procedure {
            Procedure::OpenAmount => vec!["open"],
            Procedure::LineageNet => Vec::new(),
        };
        names.extend(amounts.aliases.iter().map(String::as_str));
        let (cut, returned, plan) = aggregate::plan_with_amount_aliases(&analyzed, &[], &names)?;
        (
            format!("{} {returned}", lexed.text[after_start..cut].trim()),
            Some(plan),
        )
    } else if procedure == Procedure::LineageNet && lexed.punct(lexed.tokens.len() - 1, ';') {
        // Selectors are blanked in place. Do not retain their trailing gap
        // between the final expression and its statement terminator. The
        // older open_amount statement bytes remain unchanged for replay.
        let end = lexed.tokens[lexed.tokens.len() - 1].start;
        (format!("{};", lexed.text[after_start..end].trim()), None)
    } else {
        (lexed.text[after_start..].trim().to_string(), None)
    };
    let columns = output_columns(lexed, returned, procedure == Procedure::LineageNet)?;
    let mut inputs = vec![input.to_string()];
    let (prefix, continuation, supersessions) = if procedure == Procedure::LineageNet {
        supersession::prepare(lexed, call, &continuation, &mut inputs)?
    } else {
        (
            lexed.text[..call_start].trim().to_string(),
            continuation,
            Vec::new(),
        )
    };
    let continuation = carry(&continuation, &bindings, &mut inputs, procedure)?;
    let continuation = if (returned + 1..lexed.tokens.len())
        .any(|i| clause_word(lexed, i) && lexed.word(i, "ORDER"))
    {
        order_by_outputs(continuation)?
    } else {
        continuation
    };
    let source = format!(
        "{} RETURN {}",
        prefix,
        inputs
            .iter()
            .enumerate()
            .map(|(i, expression)| format!("{expression} AS __fa_c{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    // The original selectors were already blanked. The new source has new
    // offsets, so only their semantic values, never their old spans, apply.
    let source_selectors = Selectors {
        period: selectors.period.clone(),
        effective: selectors.effective.clone(),
        ..Selectors::default()
    };
    let mut source = native(
        &lex::lex(&source)?,
        &source_selectors,
        (procedure == Procedure::LineageNet).then_some(input),
    )?;
    source.aggregation = aggregation;
    if let Some(effective_through) = effective_through {
        source.open_amount = Some(OpenAmount {
            effective_through,
            input_columns: inputs.len(),
            continuation,
            columns,
        });
    } else {
        source.lineage_net = Some(Box::new(LineageNet {
            input_columns: inputs.len(),
            continuation,
            columns,
            supersessions,
        }));
    }
    Ok(source)
}

fn return_items(
    lexed: &Lexed<'_>,
    returned: usize,
    exclude_terminator: bool,
) -> Vec<std::ops::Range<usize>> {
    let mut end = (returned + 1..lexed.tokens.len())
        .find(|&i| clause_word(lexed, i))
        .unwrap_or(lexed.tokens.len());
    if exclude_terminator && end == lexed.tokens.len() && lexed.punct(end - 1, ';') {
        end -= 1;
    }
    let mut first = returned + 1;
    if lexed.word(first, "DISTINCT") {
        first += 1;
    }
    let mut ranges = Vec::new();
    let mut from = first;
    for i in first..end {
        if lexed.root(i) && lexed.punct(i, ',') {
            ranges.push(from..i);
            from = i + 1;
        }
    }
    ranges.push(from..end);
    ranges
}

/// A carried property becomes a scalar variable. Native ORDER BY resolves
/// bare variables against the RETURN schema, so a renamed scalar must use
/// its output name there. Keep the original name if it is also projected.
fn order_by_outputs(text: String) -> Result<String, Refusal> {
    let lexed = lex::lex(&text)?;
    let clause = |name: &str| {
        (0..lexed.tokens.len()).find(|&i| clause_word(&lexed, i) && lexed.word(i, name))
    };
    let (Some(returned), Some(order)) = (clause("RETURN"), clause("ORDER")) else {
        return Ok(text);
    };
    if order <= returned || !lexed.word(order + 1, "BY") {
        return Ok(text);
    }
    let mut names = BTreeMap::new();
    for item in return_items(&lexed, returned, true) {
        if lexed.kind(item.start) != Some(Kind::Word) {
            continue;
        }
        let source = lexed.str(item.start);
        if item.len() == 1 {
            names.insert(source, source);
        } else if item.len() == 3
            && lexed.word(item.start + 1, "AS")
            && lexed.kind(item.start + 2) == Some(Kind::Word)
        {
            names.entry(source).or_insert(lexed.str(item.start + 2));
        }
    }
    let mut result = String::new();
    let mut copied = 0;
    for i in order + 2..lexed.tokens.len() {
        if clause_word(&lexed, i) || lexed.punct(i, ';') {
            break;
        }
        if lexed.root(i)
            && (i == order + 2 || lexed.punct(i - 1, ','))
            && !lexed.punct(i + 1, '.')
            && let Some(&output) = names.get(lexed.str(i))
            && output != lexed.str(i)
        {
            result.push_str(&text[copied..lexed.tokens[i].start]);
            result.push_str(output);
            copied = lexed.tokens[i].end;
        }
    }
    result.push_str(&text[copied..]);
    Ok(result)
}

fn output_columns(
    lexed: &Lexed<'_>,
    returned: usize,
    exclude_terminator: bool,
) -> Result<Vec<String>, Refusal> {
    return_items(lexed, returned, exclude_terminator)
        .into_iter()
        .map(|r| {
            if r.is_empty() || (r.len() == 1 && lexed.punct(r.start, '*')) {
                return Err(refused(
                    lexed,
                    r.start,
                    "name the pipeline's RETURN expressions explicitly",
                ));
            }
            if r.len() >= 3
                && lexed.word(r.end - 2, "AS")
                && lexed.kind(r.end - 1) == Some(Kind::Word)
            {
                Ok(lexed.str(r.end - 1).to_string())
            } else {
                Ok(
                    lexed.text[lexed.tokens[r.start].start..lexed.tokens[r.end - 1].end]
                        .trim()
                        .to_string(),
                )
            }
        })
        .collect()
}

fn check_lineage_projection(
    lexed: &Lexed<'_>,
    after: usize,
    returned: usize,
) -> Result<(), Refusal> {
    let mut opaque = BTreeSet::from(["net_legs".to_string()]);
    let mut projected = BTreeSet::new();
    for item in return_items(lexed, returned, true) {
        if lexed.str(item.start) == "net_legs"
            && (item.len() == 1
                || item.len() == 3
                    && lexed.word(item.start + 1, "AS")
                    && lexed.kind(item.start + 2) == Some(Kind::Word))
        {
            projected.insert(item.start);
            if item.len() == 3 {
                opaque.insert(lexed.str(item.start + 2).to_string());
            }
        }
    }
    for i in after..lexed.tokens.len() {
        if lexed.kind(i) != Some(Kind::Word)
            || !opaque.contains(lexed.str(i))
            || projected.contains(&i)
        {
            continue;
        }
        let property_or_alias = i > 0
            && (lexed.punct(i - 1, '.')
                || (lexed.word(i - 1, "AS") && !(i >= 2 && lexed.punct(i - 2, '.'))));
        // A map key is a name, but a word after its colon is a value.
        // Using is_name_position here would let {positions: net_legs}
        // launder the opaque vector into an ordinary native expression.
        let map_key = lexed.punct(i + 1, ':')
            && lexed.tokens[i].parent.is_some_and(|parent| {
                lexed.punct(parent, '{') && (i == parent + 1 || lexed.punct(i - 1, ','))
            });
        if property_or_alias || map_key {
            continue;
        }
        return Err(Refusal::new(
            Law::Amount,
            lexed.tokens[i].start,
            "net_legs is an opaque exact position vector: return it directly, optionally AS an alias; native filters, ordering, arithmetic, aggregates and nested expressions cannot inspect it",
            LINEAGE_FIX,
        ));
    }
    Ok(())
}

fn carry(
    text: &str,
    bindings: &BTreeSet<String>,
    inputs: &mut Vec<String>,
    procedure: Procedure,
) -> Result<String, Refusal> {
    let lexed = lex::lex(text)?;
    let mut rewritten = String::new();
    let mut copied = 0;
    let mut i = 0;
    let mut in_order_by = false;
    while i < lexed.tokens.len() {
        if clause_word(&lexed, i) {
            in_order_by = lexed.word(i, "ORDER");
            i += 1;
            continue;
        }
        let name = lexed.str(i);
        let order_keyword = in_order_by
            && lexed.root(i)
            && !lexed.punct(i + 1, '.')
            && ((i > 0 && lexed.word(i - 1, "ORDER") && lexed.word(i, "BY"))
                || ((lexed.word(i, "DESC")
                    || lexed.word(i, "DESCENDING")
                    || lexed.word(i, "ASC")
                    || lexed.word(i, "ASCENDING"))
                    && i > 0
                    && !lexed.punct(i - 1, ',')
                    && !lexed.word(i - 1, "BY")
                    && (i + 1 == lexed.tokens.len()
                        || lexed.punct(i + 1, ',')
                        || clause_word(&lexed, i + 1))));
        let keyword_pos = order_keyword
            || (i > 0 && lexed.word(i - 1, "RETURN") && lexed.word(i, "DISTINCT"))
            || (lexed.word(i, "AS")
                && !lexed.punct(i + 1, '.')
                && lexed.kind(i + 1) == Some(Kind::Word));
        if lexed.kind(i) != Some(Kind::Word)
            || !bindings.contains(name)
            || (crate::is_name_position(&lexed, i)
                && !(procedure == Procedure::LineageNet && i > 0 && lexed.punct(i - 1, ':')))
            || keyword_pos
            || lexed.punct(i + 1, ':')
            || lexed.punct(i + 1, '(')
        {
            i += 1;
            continue;
        }
        let (expression, last) = if lexed.punct(i + 1, '.') {
            if lexed.kind(i + 2) != Some(Kind::Word) || lexed.punct(i + 3, '.') {
                return Err(refused(
                    &lexed,
                    i,
                    "a carried property is one binding.property",
                ));
            }
            (format!("{name}.{}", lexed.str(i + 2)), i + 2)
        } else {
            (name.to_string(), i)
        };
        let column = match inputs.iter().position(|input| input == &expression) {
            Some(column) => column,
            None => {
                inputs.push(expression);
                inputs.len() - 1
            }
        };
        rewritten.push_str(&text[copied..lexed.tokens[i].start]);
        rewritten.push_str(&format!("__fa_c{column}"));
        copied = lexed.tokens[last].end;
        i = last + 1;
    }
    rewritten.push_str(&text[copied..]);
    Ok(rewritten)
}
