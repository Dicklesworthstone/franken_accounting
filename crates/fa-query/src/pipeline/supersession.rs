//! Journal-backed properties of a bounded monetary SUPERSEDES binding.
//! Old native edges contain no properties. Lift inline metadata predicates
//! and complete metadata-bearing source WHERE clauses into the existing row
//! continuation instead of filtering those edges out
//! before their immutable Entry payloads can be read. Native GQL still owns
//! every predicate, projection, ordering and aggregation.

use std::collections::BTreeSet;
use std::ops::Range;

use crate::lex::{Kind, Lexed};
use crate::{Law, Refusal, clause_word, lex};

use super::SupersessionMetadata;

const FIELDS: &[&str] = &["kind", "reason_code"];
const FIX: &str = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) WHERE s.kind = 'Restates' CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.reason_code, net_legs; metadata predicates use only scalar row expressions; bind graph facts in the preceding MATCH; source and parameter bounds apply before metadata filtering";

fn refused(lexed: &Lexed<'_>, at: usize, message: &str) -> Refusal {
    Refusal::new(
        Law::Profile,
        lexed.tokens.get(at).map_or(lexed.text.len(), |t| t.start),
        message,
        FIX,
    )
}

struct Edge {
    open: usize,
    close: usize,
    name: Option<String>,
    map: Option<Range<usize>>,
}

/// Only top-level relationship patterns can supply an identity witness.
/// Broader SUPERSEDES walks are recognized here so that metadata access on
/// them is refused explicitly, never forwarded as a native property read.
fn edges(lexed: &Lexed<'_>, call: usize) -> Vec<Edge> {
    let mut edges = Vec::new();
    for open in 0..call {
        if !lexed.root(open) || !lexed.punct(open, '[') {
            continue;
        }
        let Some(close) = (open + 1..call).find(|&i| lexed.root(i) && lexed.punct(i, ']')) else {
            continue;
        };
        if !(open + 1..close).any(|i| {
            lexed.tokens[i].parent == Some(open)
                && lexed.str(i) == "SUPERSEDES"
                && (lexed.punct(i - 1, ':') || lexed.punct(i - 1, '|'))
        }) {
            continue;
        }
        let name = (lexed.kind(open + 1) == Some(Kind::Word) && lexed.punct(open + 2, ':'))
            .then(|| lexed.str(open + 1).to_string());
        let map = (open + 1..close)
            .find(|&i| lexed.tokens[i].parent == Some(open) && lexed.punct(i, '{'))
            .and_then(|start| {
                (start + 1..close)
                    .find(|&i| lexed.tokens[i].parent == Some(open) && lexed.punct(i, '}'))
                    .map(|end| start..end + 1)
            });
        edges.push(Edge {
            open,
            close,
            name,
            map,
        });
    }
    edges
}

fn accesses(lexed: &Lexed<'_>, name: &str, range: Range<usize>) -> Vec<usize> {
    range
        .filter(|&i| {
            lexed.kind(i) == Some(Kind::Word)
                && lexed.str(i) == name
                && lexed.punct(i + 1, '.')
                && lexed.kind(i + 2) == Some(Kind::Word)
                && FIELDS.contains(&lexed.str(i + 2))
        })
        .collect()
}

fn has_metadata_map(lexed: &Lexed<'_>, edge: &Edge) -> bool {
    edge.map.as_ref().is_some_and(|map| {
        (map.start + 1..map.end - 1).any(|i| {
            lexed.tokens[i].parent == Some(map.start)
                && FIELDS.contains(&lexed.str(i))
                && lexed.punct(i + 1, ':')
        })
    })
}

/// Exact local `(<name>:Entry [<native node map>])` witness. A label
/// alternative mentioning Entry does not establish an Entry identity.
fn entry_node(lexed: &Lexed<'_>, open: usize, close: usize) -> Option<String> {
    if !lexed.punct(open, '(')
        || !lexed.punct(close, ')')
        || lexed.kind(open + 1) != Some(Kind::Word)
        || !lexed.punct(open + 2, ':')
        || lexed.str(open + 3) != "Entry"
    {
        return None;
    }
    let after = open + 4;
    if after != close
        && !(lexed.punct(after, '{')
            && lexed.punct(close - 1, '}')
            && lexed.tokens[close - 1].parent == Some(open))
    {
        return None;
    }
    Some(lexed.str(open + 1).to_string())
}

fn endpoints(lexed: &Lexed<'_>, edge: &Edge, call: usize) -> Option<(String, String)> {
    let interior_end = edge.map.as_ref().map_or(edge.close, |map| map.start);
    if edge.name.is_none()
        || lexed.str(edge.open + 3) != "SUPERSEDES"
        || interior_end != edge.open + 4
        || edge.map.as_ref().is_some_and(|map| map.end != edge.close)
        || edge.open < 2
        || !lexed.punct(edge.open - 1, '-')
        || !lexed.punct(edge.close + 1, '-')
    {
        return None;
    }
    let incoming = lexed.punct(edge.open - 2, '<');
    let outgoing = lexed.punct(edge.close + 2, '>');
    if incoming == outgoing {
        return None;
    }
    let left_close = edge.open.checked_sub(if incoming { 3 } else { 2 })?;
    let left_open = (0..left_close)
        .rev()
        .find(|&i| lexed.root(i) && lexed.punct(i, '('))?;
    let right_open = edge.close + if outgoing { 3 } else { 2 };
    let right_close = (right_open + 1..call).find(|&i| lexed.root(i) && lexed.punct(i, ')'))?;
    let left = entry_node(lexed, left_open, left_close)?;
    let right = entry_node(lexed, right_open, right_close)?;
    Some(if outgoing {
        (left, right)
    } else {
        (right, left)
    })
}

fn inline_filters(lexed: &Lexed<'_>, edge: &Edge, index: usize) -> Result<Vec<String>, Refusal> {
    let Some(map) = &edge.map else {
        return Ok(Vec::new());
    };
    let close = map.end - 1;
    let mut at = map.start + 1;
    let mut names = BTreeSet::new();
    let mut predicates = Vec::new();
    while at < close {
        let name = lexed.str(at);
        if lexed.kind(at) != Some(Kind::Word)
            || !FIELDS.contains(&name)
            || !lexed.punct(at + 1, ':')
            || !names.insert(name)
        {
            return Err(refused(
                lexed,
                at,
                "a supersession metadata map has each of kind and reason_code at most once, with no other properties",
            ));
        }
        let value = at + 2;
        let end = (value..close)
            .find(|&i| lexed.tokens[i].parent == Some(map.start) && lexed.punct(i, ','))
            .unwrap_or(close);
        let literal = end == value + 1
            && match name {
                "kind" => lexed.kind(value) == Some(Kind::Quoted),
                "reason_code" => {
                    lexed.kind(value) == Some(Kind::Digits)
                        && lexed.str(value).parse::<u16>().is_ok()
                }
                _ => false,
            };
        if !literal {
            return Err(refused(
                lexed,
                value,
                "an inline supersession kind is one quoted text and reason_code is one u16 integer; put expressions in WHERE after CALL",
            ));
        }
        predicates.push(format!("__fa_s{index}_{name} = {}", lexed.str(value)));
        if end == close {
            break;
        }
        at = end + 1;
        if at == close {
            return Err(refused(
                lexed,
                end,
                "a supersession metadata map cannot end with a comma",
            ));
        }
    }
    Ok(predicates)
}

fn column(inputs: &mut Vec<String>, name: &str) -> usize {
    match inputs.iter().position(|input| input == name) {
        Some(column) => column,
        None => {
            inputs.push(name.to_string());
            inputs.len() - 1
        }
    }
}

fn replace_properties(text: &str, names: &[&str]) -> Result<String, Refusal> {
    let lexed = lex::lex(text)?;
    let mut replacements = Vec::new();
    for (index, name) in names.iter().enumerate() {
        for at in accesses(&lexed, name, 0..lexed.tokens.len()) {
            if (at > 0 && lexed.punct(at - 1, '.'))
                || lexed.punct(at + 3, '.')
                || lexed.punct(at + 3, '[')
            {
                return Err(refused(
                    &lexed,
                    at,
                    "supersession kind and reason_code are scalar fields, not nested properties or containers",
                ));
            }
            replacements.push((
                lexed.tokens[at].start..lexed.tokens[at + 2].end,
                format!("__fa_s{index}_{}", lexed.str(at + 2)),
            ));
        }
    }
    replacements.sort_unstable_by_key(|(range, _)| range.start);
    let mut text = text.to_string();
    for (range, replacement) in replacements.into_iter().rev() {
        text.replace_range(range, &replacement);
    }
    Ok(text)
}

fn append_filters(continuation: String, filters: &[String]) -> Result<String, Refusal> {
    if filters.is_empty() {
        return Ok(continuation);
    }
    let lexed = lex::lex(&continuation)?;
    let lifted = filters.join(" AND ");
    if !lexed.word(0, "WHERE") {
        return Ok(format!("WHERE {lifted} {continuation}"));
    }
    let returned = (1..lexed.tokens.len())
        .find(|&i| clause_word(&lexed, i) && lexed.word(i, "RETURN"))
        .ok_or_else(|| refused(&lexed, 0, "a metadata continuation requires RETURN"))?;
    let predicate = continuation[lexed.tokens[0].end..lexed.tokens[returned].start].trim();
    Ok(format!(
        "WHERE ({lifted}) AND ({predicate}) {}",
        &continuation[lexed.tokens[returned].start..],
    ))
}

/// Root WHERE clauses before the pure procedure. Inner MATCH stages only
/// accumulate bindings; moving a complete scalar predicate past those joins
/// preserves its boolean expression and row multiplicity.
fn source_predicates(lexed: &Lexed<'_>, call: usize) -> Vec<Range<usize>> {
    (0..call)
        .filter(|&at| clause_word(lexed, at) && lexed.word(at, "WHERE"))
        .map(|start| {
            let end = (start + 1..call)
                .find(|&at| clause_word(lexed, at))
                .unwrap_or(call);
            start..end
        })
        .collect()
}

fn source_bindings(lexed: &Lexed<'_>, before: usize) -> BTreeSet<String> {
    let mut bindings = crate::law::nodes(lexed, 0, before)
        .into_iter()
        .filter_map(|node| node.var)
        .collect::<BTreeSet<_>>();
    for at in 0..before {
        if lexed.root(at)
            && lexed.punct(at, '[')
            && lexed.kind(at + 1) == Some(Kind::Word)
            && (lexed.punct(at + 2, ':') || lexed.punct(at + 2, ']'))
        {
            bindings.insert(lexed.str(at + 1).to_string());
        }
    }
    bindings
}

fn predicate_name_position(lexed: &Lexed<'_>, at: usize) -> bool {
    (at > 0
        && (lexed.punct(at - 1, '.')
            || (lexed.word(at - 1, "AS") && !(at >= 2 && lexed.punct(at - 2, '.')))))
        || (lexed.punct(at + 1, ':')
            && lexed.tokens[at].parent.is_some_and(|parent| {
                lexed.punct(parent, '{') && (at == parent + 1 || lexed.punct(at - 1, ','))
            }))
}

/// A local iterator declaration must not shadow any carried MATCH binding:
/// lexical carrying would otherwise substitute the outer value in its body.
/// Fresh local names in an existing continuation retain their native scope
/// and statement bytes. Newly deferred source predicates use the narrower
/// scalar-only profile and refuse all local binders.
fn check_local_bindings(
    lexed: &Lexed<'_>,
    range: Range<usize>,
    protected: Option<&BTreeSet<String>>,
) -> Result<(), Refusal> {
    for at in range {
        if lexed.kind(at) != Some(Kind::Word) || predicate_name_position(lexed, at) {
            continue;
        }
        let mut locals = Vec::new();
        if lexed.word(at + 1, "IN")
            && lexed.tokens[at]
                .parent
                .is_some_and(|parent| lexed.punct(parent, '[') && at == parent + 1)
        {
            locals.push(at);
        }
        if lexed.punct(at + 1, '(')
            && ["ALL", "ANY", "NONE", "SINGLE", "FILTER", "REDUCE"]
                .iter()
                .any(|name| lexed.word(at, name))
        {
            if lexed.kind(at + 2) == Some(Kind::Word) {
                locals.push(at + 2);
            }
            if lexed.word(at, "REDUCE") {
                // REDUCE(acc = initial, item IN values | expression).
                // Only the name immediately after the argument comma is a
                // second binder; an IN in the initial scalar is membership.
                for item in at + 3..lexed.tokens.len() {
                    if lexed.tokens[item].parent == Some(at + 1)
                        && lexed.punct(item - 1, ',')
                        && lexed.kind(item) == Some(Kind::Word)
                        && lexed.word(item + 1, "IN")
                    {
                        locals.push(item);
                    }
                }
            }
        }
        for local in locals {
            if protected.is_none_or(|names| names.contains(lexed.str(local))) {
                return Err(refused(
                    lexed,
                    local,
                    if protected.is_some() {
                        "local iterator bindings in a metadata continuation cannot shadow MATCH bindings or procedure yields; choose fresh local names"
                    } else {
                        "a deferred metadata WHERE cannot introduce local iterator bindings or list comprehensions; use scalar expressions over the existing MATCH bindings"
                    },
                ));
            }
        }
    }
    Ok(())
}

fn check_deferred_predicate(
    lexed: &Lexed<'_>,
    predicate: &Range<usize>,
    all_bindings: &BTreeSet<String>,
) -> Result<(), Refusal> {
    check_local_bindings(lexed, predicate.start + 1..predicate.end, None)?;
    let before = source_bindings(lexed, predicate.start);
    for at in predicate.start + 1..predicate.end {
        let word = lexed.kind(at) == Some(Kind::Word) && !predicate_name_position(lexed, at);
        if word && lexed.str(at) == "net_legs" {
            return Err(refused(
                lexed,
                at,
                "a source metadata WHERE cannot observe net_legs before CALL yields it; return the opaque positions directly after CALL",
            ));
        }
        if word
            && !lexed.punct(at + 1, '.')
            && [
                "EXISTS", "MATCH", "CALL", "RETURN", "WITH", "UNION", "UNWIND", "OPTIONAL",
                "YIELD",
            ]
            .iter()
            .any(|keyword| lexed.word(at, keyword))
        {
            return Err(refused(
                lexed,
                at,
                "a metadata WHERE is deferred as one complete row predicate: nested graph reads and subqueries are unsupported; bind their graph facts in the preceding MATCH",
            ));
        }
        // Pattern predicates can read the graph without spelling MATCH.
        // Bracketed relationships and bare single-hop walks are not scalar
        // row expressions and cannot move across the accounting fold.
        let bracketed_walk = at > 0 && lexed.punct(at - 1, '-') && lexed.punct(at, '[');
        let bare_hop = (lexed.punct(at, '-')
            && lexed.punct(at + 1, '-')
            && (lexed.punct(at + 2, '>') || lexed.punct(at + 2, '(')))
            || (lexed.punct(at, '<')
                && lexed.punct(at + 1, '-')
                && lexed.punct(at + 2, '-')
                && lexed.punct(at + 3, '('));
        let bare_walk = at >= 2
            && lexed.punct(at - 1, ')')
            && bare_hop
            && (lexed.punct(at - 2, '(')
                || lexed.punct(at - 2, '}')
                || (at >= 3
                    && lexed.kind(at - 2) == Some(Kind::Word)
                    && (lexed.punct(at - 3, '(') || lexed.punct(at - 3, ':'))));
        if bracketed_walk || bare_walk {
            return Err(refused(
                lexed,
                at,
                "a metadata WHERE cannot defer a graph-pattern predicate; bind the relationship in the preceding MATCH",
            ));
        }
        if word
            && !lexed.punct(at + 1, '(')
            && all_bindings.contains(lexed.str(at))
            && !before.contains(lexed.str(at))
        {
            return Err(refused(
                lexed,
                at,
                "a deferred metadata WHERE cannot reference a graph binding introduced by a later MATCH; move WHERE after that binding",
            ));
        }
    }
    Ok(())
}

/// Returns the native source prefix, rewritten native continuation, and the
/// immutable identity columns needed to derive its additional scalar fields.
/// With no metadata access all original statement bytes remain unchanged.
pub(super) fn prepare(
    lexed: &Lexed<'_>,
    call: usize,
    continuation: &str,
    inputs: &mut Vec<String>,
) -> Result<(String, String, Vec<SupersessionMetadata>), Refusal> {
    let candidates = edges(lexed, call);
    let predicates = source_predicates(lexed, call);
    let mut metadata = Vec::new();
    let mut names = Vec::new();
    let mut filters = Vec::new();
    let mut removals = Vec::new();
    for edge in &candidates {
        let references = edge.name.as_ref().map_or_else(Vec::new, |name| {
            accesses(lexed, name, 0..lexed.tokens.len())
        });
        if !has_metadata_map(lexed, edge) && references.is_empty() {
            continue;
        }
        let Some((correction, target)) = endpoints(lexed, edge, call) else {
            return Err(refused(
                lexed,
                edge.open,
                "supersession metadata requires one named directed SUPERSEDES hop with explicit :Entry on both endpoints; alternatives, variable-length walks and anonymous bindings are unsupported",
            ));
        };
        let name = edge.name.as_deref().expect("endpoints requires a name");
        if (0..call)
            .filter(|&at| {
                lexed.root(at)
                    && lexed.punct(at, '[')
                    && lexed.str(at + 1) == name
                    && (lexed.punct(at + 2, ':') || lexed.punct(at + 2, ']'))
            })
            .count()
            != 1
            || crate::law::nodes(lexed, 0, call)
                .iter()
                .any(|node| node.var.as_deref() == Some(name))
        {
            return Err(refused(
                lexed,
                edge.open,
                "a metadata edge binding must name exactly one relationship pattern and cannot also name a vertex",
            ));
        }
        if let Some(&at) = references.iter().find(|&&at| {
            at < call && !predicates.iter().any(|predicate| predicate.contains(&at))
        }) {
            return Err(refused(
                lexed,
                at,
                "supersession metadata in the source is supported only by literal relationship maps or complete WHERE predicates, not other pattern expressions",
            ));
        }
        let index = metadata.len();
        filters.extend(inline_filters(lexed, edge, index)?);
        if let Some(map) = &edge.map {
            removals.push(lexed.tokens[edge.open + 3].end..lexed.tokens[map.end - 1].end);
        }
        metadata.push(SupersessionMetadata {
            correction_column: column(inputs, &correction),
            target_column: column(inputs, &target),
            edge_column: column(inputs, name),
            kind_parameter: format!("s{index}_kind"),
            reason_code_parameter: format!("s{index}_reason_code"),
        });
        names.push(name);
    }
    if !names.is_empty() {
        let mut all_bindings = source_bindings(lexed, call);
        for predicate in predicates {
            if !names.iter().any(|name| {
                !accesses(lexed, name, predicate.start + 1..predicate.end).is_empty()
            }) {
                continue;
            }
            check_deferred_predicate(lexed, &predicate, &all_bindings)?;
            let text = lexed.text
                [lexed.tokens[predicate.start].end..lexed.tokens[predicate.end].start]
                .trim();
            filters.push(format!("({})", replace_properties(text, &names)?));
            removals.push(
                lexed.tokens[predicate.start].start..lexed.tokens[predicate.end].start,
            );
        }
        all_bindings.insert("net_legs".to_string());
        let row_expression = lex::lex(continuation)?;
        check_local_bindings(
            &row_expression,
            0..row_expression.tokens.len(),
            Some(&all_bindings),
        )?;
    }
    let mut prefix = lexed.text[..lexed.tokens[call].start].to_string();
    removals.sort_unstable_by_key(|range| range.start);
    for range in removals.into_iter().rev() {
        prefix.replace_range(range, "");
    }
    let continuation = replace_properties(continuation, &names)?;
    Ok((
        prefix.trim().to_string(),
        append_filters(continuation, &filters)?,
        metadata,
    ))
}
