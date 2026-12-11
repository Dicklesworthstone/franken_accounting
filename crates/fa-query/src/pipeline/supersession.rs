//! Journal-backed properties of a bounded monetary SUPERSEDES binding.
//! Old native edges contain no properties. Lift inline metadata predicates
//! into the existing row continuation instead of filtering those edges out
//! before their immutable Entry payloads can be read. Native GQL still owns
//! every predicate, projection, ordering and aggregation.

use std::collections::BTreeSet;
use std::ops::Range;

use crate::lex::{Kind, Lexed};
use crate::{Law, Refusal, clause_word, lex};

use super::SupersessionMetadata;

const FIELDS: &[&str] = &["kind", "reason_code"];
const FIX: &str = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Restates'}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.reason_code, net_legs; use metadata WHERE filters after CALL; the source is bounded before metadata filtering";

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
        if let Some(&at) = references.iter().find(|&&at| at < call) {
            return Err(refused(
                lexed,
                at,
                "supersession metadata is derived after the native source: move kind/reason_code WHERE expressions after CALL fa.lineage_net; inline literal metadata maps are supported",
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
    let mut prefix = lexed.text[..lexed.tokens[call].start].to_string();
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
