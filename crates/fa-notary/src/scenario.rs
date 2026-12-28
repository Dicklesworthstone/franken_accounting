//! Transport for conditional additive scenario mathematics. The signed trunk
//! report and journaled Open/Plan records are evidence; hypothetical postings
//! remain assumptions. This format never claims native scratch admission or
//! independent membership of the substrate markers named by the SeqMap.

use fa_journal::{Refusal, exit};
use fa_model::{Id128, Oid, Writer};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

use crate::Bundle;

pub const SCENARIO_MATH_BUNDLE_FORMAT: &[u8] = b"fa:scenario-math-bundle:v1";
pub const NATIVE_ORIGINAL_ADDITIVE_METHOD: &str = "native-original-additive:v1";
pub const NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD: &str =
    "native-original-additive-dimensioned:v1";
/// A dimensionless scenario that assumes foreign money (fa-9wvf).
pub const NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD: &str = "native-original-additive-valued:v1";
pub const SCENARIO_DIMENSION_HISTORY_FORMAT: &[u8] = b"fa:scenario-dimension-history:v1";
pub const MAX_SCENARIO_MATH_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SCENARIO_DOCUMENTS: usize = 65_536;

/// Full bytes required by the Open assumptions or the selected Plan evidence.
/// Disclosure authority is checked by the facade before constructing these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDocument {
    pub oid: Oid,
    pub kind: u8,
    pub bytes: Vec<u8>,
}

/// One registered dimension value as declared and closed through `fork_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDimensionValue {
    pub dimension_id: u32,
    pub dimension: String,
    pub code: String,
    pub name: String,
    pub value_vid: VId,
    pub parent: Option<String>,
    pub valid_from: Option<i32>,
    pub valid_to: Option<i32>,
}

/// One active non-clear account dimension value policy at `fork_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDimensionConstraint {
    pub account: VId,
    pub dimension_id: u32,
    pub allowed: Option<Vec<String>>,
    pub forbidden: Vec<String>,
}

/// One journaled Party declaration at `fork_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPartyDefinition {
    pub code: String,
    pub party_vid: VId,
    pub value_vid: VId,
}

/// One dimensioned monetary leg in the authenticated native prefix (`<= fork_at`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPrefixDimensionAssociation {
    pub commit_seq: u64,
    pub entry_digest: [u8; 32],
    pub leg_ordinal: u16,
    pub dimensions: Vec<(u32, VId)>,
}

/// One dimensioned leg in a selected hypothetical Plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioPlanDimensionAssociation {
    pub plan_record: VId,
    pub leg_ordinal: u16,
    pub dimensions: Vec<(u32, VId)>,
}

/// Canonical dimension definitions and associations at the scenario fork, plus
/// every dimensioned leg of the selected hypothetical Plans.
///
/// The verifier never trusts these bytes on their own: it reconstructs the
/// exact same canonical closure from the checkpoint-authenticated journal
/// prefix through `fork_at` and the selected Plan records, and refuses any
/// missing, substituted or divergent dimension evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioDimensionHistory {
    pub book_id: Id128,
    pub fork_at: u64,
    pub values: Vec<ScenarioDimensionValue>,
    pub requirements: Vec<(VId, u32)>,
    pub constraints: Vec<ScenarioDimensionConstraint>,
    pub parties: Vec<ScenarioPartyDefinition>,
    pub subledger_controls: Vec<VId>,
    pub prefix_associations: Vec<ScenarioPrefixDimensionAssociation>,
    pub plan_associations: Vec<ScenarioPlanDimensionAssociation>,
}

impl ScenarioDimensionHistory {
    pub fn encode(&self) -> Result<Vec<u8>, Refusal> {
        if self.fork_at == 0 {
            return Err(refused(
                "dimension history requires a nonzero fork sequence",
            ));
        }
        if self.values.windows(2).any(|pair| {
            (pair[0].dimension_id, &pair[0].code) >= (pair[1].dimension_id, &pair[1].code)
        }) {
            return Err(refused(
                "dimension history values must be distinct and ascending",
            ));
        }
        if self.requirements.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(refused(
                "dimension history requirements must be distinct and ascending",
            ));
        }
        if self.constraints.windows(2).any(|pair| {
            (pair[0].account, pair[0].dimension_id) >= (pair[1].account, pair[1].dimension_id)
        }) || self.constraints.iter().any(|c| {
            (c.allowed.is_none() && c.forbidden.is_empty())
                || c.allowed
                    .as_ref()
                    .is_some_and(|allowed| allowed.windows(2).any(|pair| pair[0] >= pair[1]))
                || c.forbidden.windows(2).any(|pair| pair[0] >= pair[1])
        }) {
            return Err(refused(
                "dimension history constraints must be non-clear, distinct and ascending",
            ));
        }
        if self
            .parties
            .windows(2)
            .any(|pair| pair[0].code >= pair[1].code)
        {
            return Err(refused(
                "dimension history parties must be distinct and ascending",
            ));
        }
        if self
            .subledger_controls
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(refused(
                "dimension history subledger controls must be distinct and ascending",
            ));
        }
        if self.prefix_associations.windows(2).any(|pair| {
            (
                pair[0].commit_seq,
                pair[0].entry_digest,
                pair[0].leg_ordinal,
            ) >= (
                pair[1].commit_seq,
                pair[1].entry_digest,
                pair[1].leg_ordinal,
            )
        }) || self.prefix_associations.iter().any(|assoc| {
            assoc.dimensions.is_empty()
                || assoc
                    .dimensions
                    .windows(2)
                    .any(|pair| pair[0].0 >= pair[1].0)
        }) {
            return Err(refused(
                "prefix dimension associations must be nonempty, distinct and ascending",
            ));
        }
        let mut seen_plans = std::collections::BTreeSet::new();
        let mut last_plan: Option<(VId, u16)> = None;
        for assoc in &self.plan_associations {
            if assoc.dimensions.is_empty()
                || assoc
                    .dimensions
                    .windows(2)
                    .any(|pair| pair[0].0 >= pair[1].0)
            {
                return Err(refused(
                    "plan dimension associations must be nonempty with strictly ascending dimension ids",
                ));
            }
            match last_plan {
                Some((plan, ordinal)) if plan == assoc.plan_record => {
                    if assoc.leg_ordinal <= ordinal {
                        return Err(refused(
                            "plan dimension associations must have strictly ascending legs per plan",
                        ));
                    }
                }
                _ => {
                    if !seen_plans.insert(assoc.plan_record) {
                        return Err(refused(
                            "plan dimension associations must group each selected plan contiguously",
                        ));
                    }
                }
            }
            last_plan = Some((assoc.plan_record, assoc.leg_ordinal));
        }
        let mut w = Writer::new();
        w.fixed(SCENARIO_DIMENSION_HISTORY_FORMAT)
            .fixed(&self.book_id.0)
            .u64(self.fork_at)
            .list(&self.values, |w, value| {
                w.u32(value.dimension_id)
                    .str(&value.dimension)
                    .str(&value.code)
                    .str(&value.name)
                    .u128(value.value_vid.0)
                    .opt(value.parent.as_ref(), |w, parent| {
                        w.str(parent);
                    })
                    .opt(value.valid_from.as_ref(), |w, day| {
                        w.i32(*day);
                    })
                    .opt(value.valid_to.as_ref(), |w, day| {
                        w.i32(*day);
                    });
            })
            .list(&self.requirements, |w, &(account, dimension_id)| {
                w.u128(account.0).u32(dimension_id);
            })
            .list(&self.constraints, |w, constraint| {
                w.u128(constraint.account.0)
                    .u32(constraint.dimension_id)
                    .opt(constraint.allowed.as_ref(), |w, allowed| {
                        w.list(allowed, |w, code| {
                            w.str(code);
                        });
                    })
                    .list(&constraint.forbidden, |w, code| {
                        w.str(code);
                    });
            })
            .list(&self.parties, |w, party| {
                w.str(&party.code)
                    .u128(party.party_vid.0)
                    .u128(party.value_vid.0);
            })
            .list(&self.subledger_controls, |w, account| {
                w.u128(account.0);
            })
            .list(&self.prefix_associations, |w, assoc| {
                w.u64(assoc.commit_seq)
                    .fixed(&assoc.entry_digest)
                    .u16(assoc.leg_ordinal)
                    .list(&assoc.dimensions, |w, &(dim_id, value_vid)| {
                        w.u32(dim_id).u128(value_vid.0);
                    });
            })
            .list(&self.plan_associations, |w, assoc| {
                w.u128(assoc.plan_record.0).u16(assoc.leg_ordinal).list(
                    &assoc.dimensions,
                    |w, &(dim_id, value_vid)| {
                        w.u32(dim_id).u128(value_vid.0);
                    },
                );
            });
        let bytes = w.finish().map_err(|error| refused(error.to_string()))?;
        if bytes.len() > MAX_SCENARIO_MATH_BYTES {
            return Err(refused("scenario dimension history exceeds 64 MiB"));
        }
        Ok(bytes)
    }
}

fn refused(message: impl Into<String>) -> Refusal {
    Refusal::new(
        crate::code::SCOPE_UNSUPPORTED,
        exit::REFUSAL,
        message,
        "plan §13.3 / §15.2 (conditional scenario mathematics over complete authenticated inputs)",
        "retain the original v2 scenario certificate, its complete signed fork prefix and exact Open/Plan records, and disclose every assumption and cited document",
    )
}

/// Assemble an already replayed v2 scenario certificate and a complete native
/// trunk report bundle. Documents are the exact ascending union of assumptions
/// and selected intent evidence. The facade checks the supported posting profile
/// and source coverage; the independent verifier rederives both from the bytes.
///
/// Wire: bytes(format), bytes(method), bytes(scenario certificate),
/// bytes(trunk report bundle), bytes(SeqMap), list(oid[32], kind u8, bytes).
/// A detached ProductionReceipt signs this outer bundle's digest, never the
/// nested trunk report's digest. Empty changes still require the whole closure.
pub fn assemble(
    certificate: &[u8],
    trunk_bundle: &[u8],
    seq_map: &[u8],
    documents: &[ScenarioDocument],
) -> Result<Bundle, Refusal> {
    encode(
        NATIVE_ORIGINAL_ADDITIVE_METHOD,
        certificate,
        trunk_bundle,
        seq_map,
        documents,
        128,
        |_| {},
    )
}

/// Assemble a scenario that assumes foreign money
/// (`native-original-additive-valued:v1`, fa-9wvf).
///
/// Preserves the v1 wire layout and appends the trunk certificate's own
/// registry closure, list(str(name), bytes(canonical)), which states each
/// unit's scale, then bytes(BookSpec), the book's declared version-2
/// parameters. Each assumed value is recomputed offline from the Rates its
/// entry cites; those travel among the documents.
pub fn assemble_valued(
    certificate: &[u8],
    trunk_bundle: &[u8],
    seq_map: &[u8],
    documents: &[ScenarioDocument],
    registries: &[(String, Vec<u8>)],
    book_spec: &[u8],
) -> Result<Bundle, Refusal> {
    let expected = ["account_types", "entry_classes", "units", "foundations"];
    if registries
        .iter()
        .map(|(name, _)| name.as_str())
        .ne(expected)
        || registries
            .iter()
            .any(|(_, bytes)| bytes.len() > 1024 * 1024)
        || !book_spec.starts_with(&2u16.to_le_bytes())
        || book_spec.len() > crate::report::MAX_FUNCTIONAL_BOOK_BYTES
    {
        return Err(refused(
            "a scenario with foreign money needs its trunk certificate's four-registry closure and the book's version-2 parameters",
        ));
    }
    // v1's 128 bytes of framing, as the dimensioned method reserves them,
    // then the list and BookSpec prefixes.
    let mut tail = book_spec.len().saturating_add(192);
    for (name, bytes) in registries {
        tail = tail
            .saturating_add(8)
            .saturating_add(name.len())
            .saturating_add(bytes.len());
    }
    encode(
        NATIVE_ORIGINAL_ADDITIVE_VALUED_METHOD,
        certificate,
        trunk_bundle,
        seq_map,
        documents,
        tail,
        |w| {
            w.list(registries, |w, (name, canonical)| {
                w.str(name).bytes(canonical);
            })
            .bytes(book_spec);
        },
    )
}

/// The common wire: bytes(format), str(method), bytes(certificate),
/// bytes(trunk), bytes(SeqMap), list(document), then the method's `tail`.
/// `reserve` bounds the bytes beside the parts named here.
fn encode(
    method: &str,
    certificate: &[u8],
    trunk_bundle: &[u8],
    seq_map: &[u8],
    documents: &[ScenarioDocument],
    reserve: usize,
    tail: impl FnOnce(&mut Writer),
) -> Result<Bundle, Refusal> {
    if documents.len() > MAX_SCENARIO_DOCUMENTS
        || documents.windows(2).any(|pair| pair[0].oid >= pair[1].oid)
    {
        return Err(refused(
            "scenario documents must be bounded, distinct and ascending",
        ));
    }
    let mut size = certificate.len();
    for part in [trunk_bundle.len(), seq_map.len(), reserve] {
        size = size
            .checked_add(part)
            .ok_or_else(|| refused("scenario bundle size overflow"))?;
    }
    for document in documents {
        size = size
            .checked_add(document.bytes.len())
            .and_then(|n| n.checked_add(37))
            .ok_or_else(|| refused("scenario document closure size overflow"))?;
    }
    if size > MAX_SCENARIO_MATH_BYTES {
        return Err(refused("scenario mathematical closure exceeds 64 MiB"));
    }
    let mut w = Writer::new();
    w.bytes(SCENARIO_MATH_BUNDLE_FORMAT)
        .str(method)
        .bytes(certificate)
        .bytes(trunk_bundle)
        .bytes(seq_map)
        .list(documents, |w, document| {
            w.fixed(&document.oid.0)
                .u8(document.kind)
                .bytes(&document.bytes);
        });
    tail(&mut w);
    let bytes = w.finish().map_err(|error| refused(error.to_string()))?;
    if bytes.len() > MAX_SCENARIO_MATH_BYTES {
        return Err(refused("scenario mathematical closure exceeds 64 MiB"));
    }
    let mut digest = Hasher::new();
    digest.update(SCENARIO_MATH_BUNDLE_FORMAT);
    digest.update(&bytes);
    Ok(Bundle {
        bytes,
        digest: digest.finalize().0,
    })
}

/// Assemble a dimensioned conditional additive scenario bundle
/// (`native-original-additive-dimensioned:v1`).
///
/// Preserves the v1 prefix wire layout and appends the canonical
/// `fa:scenario-dimension-history:v1` closure. The outer bundle digest binds
/// every section, including the dimension history bytes.
pub fn assemble_dimensioned(
    certificate: &[u8],
    trunk_bundle: &[u8],
    seq_map: &[u8],
    documents: &[ScenarioDocument],
    dimension_history: &[u8],
) -> Result<Bundle, Refusal> {
    if !dimension_history.starts_with(SCENARIO_DIMENSION_HISTORY_FORMAT) {
        return Err(refused(
            "dimensioned scenario bundle requires a canonical dimension history closure",
        ));
    }
    encode(
        NATIVE_ORIGINAL_ADDITIVE_DIMENSIONED_METHOD,
        certificate,
        trunk_bundle,
        seq_map,
        documents,
        dimension_history.len().saturating_add(192),
        |w| {
            w.bytes(dimension_history);
        },
    )
}
