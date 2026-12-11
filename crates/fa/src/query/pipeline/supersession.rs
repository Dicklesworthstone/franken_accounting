//! Journal-backed properties of monetary SUPERSEDES edges. Older books have
//! no stored edge-property mirrors, so every value comes from the canonical
//! Entry at the same recorded prefix as the native source. Raw migration
//! payloads may supply metadata without becoming visible accounting entries.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::refusal::KernelError;
use fa_model::symbols::relation;
use fa_model::{Entry, Id128, SupersessionKind};
use fa_query::{LineageNet, SupersessionMetadata};

use super::*;

fn vertex(row: &[QueryValue], column: usize, role: &str) -> Result<VId, Refusal> {
    match row.get(column) {
        Some(GraphAggregateValue::Value(GraphValue::Vertex(vid))) => Ok(*vid),
        _ => Err(invalid(format!(
            "SUPERSEDES metadata's {role} source is not an Entry vertex"
        ))),
    }
}

/// Authenticate each unique metadata endpoint's original publication. Read
/// omitted migration payloads separately: they stay outside the accounting
/// selector and therefore outside every lineage fold.
pub(super) fn authenticate_endpoints<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    procedure: &LineageNet,
    rows: &[Vec<QueryValue>],
    entries: &[(VId, Entry, CommitSeq)],
    seq: CommitSeq,
) -> Result<BTreeMap<VId, Entry>, BookError> {
    if procedure.supersessions().is_empty() {
        return Ok(BTreeMap::new());
    }
    let visible = entries
        .iter()
        .map(|(vid, _, _)| *vid)
        .collect::<BTreeSet<_>>();
    let mut requested = BTreeSet::new();
    for row in rows {
        for metadata in procedure.supersessions() {
            for column in [metadata.correction_column(), metadata.target_column()] {
                if let Some(GraphAggregateValue::Value(GraphValue::Vertex(vid))) = row.get(column) {
                    requested.insert(*vid);
                }
            }
        }
    }
    let mut additional = BTreeMap::new();
    for vid in requested {
        let Some(row) =
            fa_journal::op_witness::vertex_at(db, vid, seq).map_err(KernelError::from)?
        else {
            return Err(KernelError::Corrupt(
                "SUPERSEDES metadata endpoint disappeared from its selected prefix".into(),
            )
            .into());
        };
        if !fa_journal::entry_storage::is_original(db, &row)? {
            return Err(KernelError::Corrupt(
                "SUPERSEDES metadata endpoint was rewritten after its original publication".into(),
            )
            .into());
        }
        if visible.contains(&vid) {
            continue;
        }
        let entry = fa_journal::entry_storage::decode_at(db, &row, seq)?;
        if entry.proposal.book_id != book.book_id
            || entry.proposal.branch_id != Id128::TRUNK
            || !fa_journal::entry_storage::mirrors_match(&row, &entry)?
        {
            return Err(KernelError::Corrupt(
                "SUPERSEDES metadata endpoint differs from its historical book or payload".into(),
            )
            .into());
        }
        additional.insert(vid, entry);
    }
    Ok(additional)
}

/// Authenticate the graph's relationship against both canonical endpoint
/// payloads before yielding either virtual property. A graph edge alone is
/// not evidence of an accounting supersession kind or reason.
pub(super) fn fields(
    metadata: &SupersessionMetadata,
    row: &[QueryValue],
    entries: &BTreeMap<VId, &Entry>,
) -> Result<[(Box<str>, GraphValue); 2], Refusal> {
    let correction = vertex(row, metadata.correction_column(), "correction")?;
    let target = vertex(row, metadata.target_column(), "target")?;
    let Some(GraphAggregateValue::Value(GraphValue::Edge(edge))) = row.get(metadata.edge_column())
    else {
        return Err(invalid("SUPERSEDES metadata's source is not an edge"));
    };
    if *edge != fa_journal::rows::edge_id(relation::SUPERSEDES, correction, target) {
        return Err(invalid(
            "SUPERSEDES metadata's edge identity differs from its endpoints",
        ));
    }
    let correction = entries
        .get(&correction)
        .ok_or_else(|| invalid("SUPERSEDES correction is absent at the recorded prefix"))?;
    let target_entry = entries
        .get(&target)
        .ok_or_else(|| invalid("SUPERSEDES target is absent at the recorded prefix"))?;
    let mut matching = correction
        .proposal
        .supersession
        .iter()
        .filter(|supersession| supersession.target.vid == target);
    let supersession = matching.next().ok_or_else(|| {
        invalid("the selected SUPERSEDES edge has no canonical accounting supersession")
    })?;
    if matching.next().is_some() || supersession.target.entry_digest != target_entry.entry_digest {
        return Err(invalid(
            "SUPERSEDES metadata's target differs from the canonical entry reference",
        ));
    }
    let kind = match supersession.kind {
        SupersessionKind::Reverses => "Reverses",
        SupersessionKind::Replaces => "Replaces",
        SupersessionKind::Reclassifies => "Reclassifies",
        SupersessionKind::Revises => "Revises",
        SupersessionKind::Restates => "Restates",
        SupersessionKind::Resolves => "Resolves",
    };
    let kind = CanonicalScalar::ucs_basic_text(kind)
        .map_err(|error| invalid(format!("cannot encode supersession kind: {error}")))?;
    Ok([
        (metadata.kind_parameter().into(), GraphValue::Scalar(kind)),
        (
            metadata.reason_code_parameter().into(),
            GraphValue::Scalar(CanonicalScalar::Int(i64::from(supersession.reason_code))),
        ),
    ])
}
