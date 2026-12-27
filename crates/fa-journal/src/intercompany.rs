//! Atomic reciprocal intercompany posting (plan §12.3, FA-INV-13, fa-22v5).
//!
//! Both reciprocal legs are declared in one complete entry:
//! - Pure base-unit entries require equal positive base-unit amounts on
//!   opposite sides across distinct legal entities and accounts (v1 wire).
//! - FX-valued entries (validated under a registered FX law and witnessed
//!   `Rate` documents) match in the book's base unit: either the signed base
//!   amounts sum to zero, or the pair names an explicit `difference_leg` on an
//!   account carrying the registered `intercompany_difference` role whose
//!   exact base-unit posting closes the difference to zero (v2 wire).
//!
//! Ordinary posting still enforces every per-entity native and base balance,
//! account, authority, FX and period law.
//!
//! A point-witnessed INTERCOMPANY_WITH edge claims each book-wide pair key in
//! the same transaction. Its endpoints and key are a projection of the
//! immutable approval-bound proposal, checked by verify_projections.

use fa_model::symbols::{property, relation};
use fa_model::{EntryClass, EntryPayload, Id128, domain_digest};
use fa_money::{Side, UnitId};
use fa_policy::Capability;
use fgdb::{Database, WriteTxn, WriteTxnError};
use fgdb_delta_types::PropertyKeyId;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, EId, VId};

use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{leg_vid, scalar_text};

/// Registered account role required on any declared intercompany FX difference
/// leg (`registries/account_roles.toml`, plan §12.3, FA-INV-13).
pub(crate) const INTERCOMPANY_DIFFERENCE_ROLE: &str = "intercompany_difference";

fn invalid_declaration(error: impl std::fmt::Display) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        error.to_string(),
        "plan §12.3, Appendix A (canonical intercompany pair declaration)",
        "supply strictly ordered, unique pair keys and two distinct in-range leg ordinals per pair (plus an optional distinct difference_leg for FX differences); each leg may occur only once",
    )
}

fn nonreciprocal_pair(message: impl Into<String>) -> Refusal {
    Refusal::new(
        code::INTERCOMPANY_PAIR,
        exit::REFUSAL,
        message,
        "plan §12.3, FA-INV-13 (declared intercompany pairs match under the FX law or post the exact difference to a registered intercompany_difference account)",
        "declare two distinct entities' opposite-side reciprocal legs in one complete Original/Adjusting entry; for FX differences, name an exact base-unit difference_leg on an account holding role `intercompany_difference` and balance each entity separately",
    )
}

fn signed_amount(side: Side, mantissa: i128) -> Option<i128> {
    match side {
        Side::Debit => Some(mantissa),
        Side::Credit => mantissa.checked_neg(),
    }
}

pub(crate) fn admit(
    proposal: &EntryPayload,
    base_unit: UnitId,
    entities: &[Option<String>],
) -> Result<(), Refusal> {
    let Some(pairs) = proposal.intercompany_pairs().map_err(invalid_declaration)? else {
        return Ok(());
    };
    pairs
        .validate_shape(proposal.legs.len())
        .map_err(invalid_declaration)?;
    let fx_valued = proposal.base_totals.is_some();
    if !fx_valued
        && proposal
            .legs
            .iter()
            .any(|leg| leg.amount.unit != base_unit || leg.base_amount.is_some())
    {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            "foreign-currency intercompany pairs require a registered FX law valuation (`base_totals` and per-leg `base_amount`)",
            "plan §12.3, FA-INV-13 (FX matching requires a declared executable FX law)",
            "value the foreign legs under a registered FX law with a witnessed Rate document, or post reciprocal base-unit legs",
        ));
    }
    // FX admission has already valued every money leg, so a leg without a
    // value is a quantity, which carries none (fa-grdf). Group readers take a
    // valued pair entry leg for leg in the book's currency.
    if fx_valued && proposal.legs.iter().any(|leg| leg.base_amount.is_none()) {
        return Err(Refusal::new(
            code::CLASS_NOT_IMPLEMENTED,
            exit::REFUSAL,
            "an entry with intercompany pairs values every leg, and a quantity such as shares or hours carries no value",
            "plan §12.3, FA-INV-13 (intercompany matching reads every leg of a valued entry in the book's currency)",
            "record what moves in shares or hours in an entry of its own, without intercompany pairs",
        ));
    }
    for pair in &pairs.pairs {
        let left = usize::from(pair.left_leg);
        let right = usize::from(pair.right_leg);
        let lhs = &proposal.legs[left];
        let rhs = &proposal.legs[right];
        if lhs.amount.mantissa <= 0
            || rhs.amount.mantissa <= 0
            || lhs.side == rhs.side
            || lhs.account_ref == rhs.account_ref
        {
            return Err(nonreciprocal_pair(
                "an intercompany pair requires distinct accounts, positive amounts and opposite debit/credit sides",
            )
            .at("pair_key", pair.pair_key.as_str())
            .at("left_leg", left)
            .at("right_leg", right));
        }
        let (Some(Some(left_entity)), Some(Some(right_entity))) =
            (entities.get(left), entities.get(right))
        else {
            return Err(nonreciprocal_pair(
                "both intercompany legs must belong to declared legal entities",
            )
            .at("pair_key", pair.pair_key.as_str()));
        };
        if left_entity == right_entity {
            return Err(nonreciprocal_pair(
                "intercompany counterpart legs must belong to different legal entities",
            )
            .at("pair_key", pair.pair_key.as_str()));
        }
        if !fx_valued {
            if pair.difference_leg.is_some() {
                return Err(nonreciprocal_pair(
                    "pure base-unit intercompany pairs must match exactly without a difference_leg",
                )
                .at("pair_key", pair.pair_key.as_str()));
            }
            if lhs.amount != rhs.amount {
                return Err(nonreciprocal_pair(
                    "an intercompany pair requires distinct accounts, equal positive amounts and opposite debit/credit sides",
                )
                .at("pair_key", pair.pair_key.as_str())
                .at("left_leg", left)
                .at("right_leg", right));
            }
            continue;
        }
        // FX-valued pair: both legs carry validated base-unit valuations.
        let (Some(lhs_base), Some(rhs_base)) = (lhs.base_amount, rhs.base_amount) else {
            return Err(nonreciprocal_pair(
                "FX-valued intercompany pair legs must both carry base-unit valuations",
            )
            .at("pair_key", pair.pair_key.as_str()));
        };
        if lhs_base.unit != base_unit
            || rhs_base.unit != base_unit
            || lhs_base.mantissa <= 0
            || rhs_base.mantissa <= 0
        {
            return Err(nonreciprocal_pair(
                "FX-valued intercompany pair legs must have positive base-unit valuations",
            )
            .at("pair_key", pair.pair_key.as_str()));
        }
        let Some(net_base) = signed_amount(lhs.side, lhs_base.mantissa).and_then(|a| {
            signed_amount(rhs.side, rhs_base.mantissa).and_then(|b| a.checked_add(b))
        }) else {
            return Err(nonreciprocal_pair(
                "intercompany FX base-unit matching overflowed exact i128 arithmetic",
            )
            .at("pair_key", pair.pair_key.as_str()));
        };
        match (net_base == 0, pair.difference_leg) {
            (true, None) => {}
            (true, Some(diff_ord)) => {
                return Err(nonreciprocal_pair(
                    "FX-valued intercompany pair matches exactly in base currency and must not attach a difference_leg",
                )
                .at("pair_key", pair.pair_key.as_str())
                .at("difference_leg", usize::from(diff_ord)));
            }
            (false, None) => {
                return Err(nonreciprocal_pair(
                    "FX-valued intercompany pair has a non-zero base-unit difference and requires an explicit difference_leg on an intercompany_difference account",
                )
                .at("pair_key", pair.pair_key.as_str())
                .at("difference_base_mantissa", net_base.unsigned_abs().to_string()));
            }
            (false, Some(diff_ord)) => {
                let diff_idx = usize::from(diff_ord);
                let diff = &proposal.legs[diff_idx];
                let Some(Some(diff_entity)) = entities.get(diff_idx) else {
                    return Err(nonreciprocal_pair(
                        "intercompany difference_leg must belong to a declared legal entity",
                    )
                    .at("pair_key", pair.pair_key.as_str())
                    .at("difference_leg", diff_idx));
                };
                if diff_entity != left_entity && diff_entity != right_entity {
                    return Err(nonreciprocal_pair(
                        "intercompany difference_leg must belong to one of the pair's two legal entities",
                    )
                    .at("pair_key", pair.pair_key.as_str())
                    .at("difference_leg", diff_idx));
                }
                if diff.account_ref == lhs.account_ref || diff.account_ref == rhs.account_ref {
                    return Err(nonreciprocal_pair(
                        "intercompany difference_leg must post to a distinct intercompany_difference account, not either reciprocal leg account",
                    )
                    .at("pair_key", pair.pair_key.as_str())
                    .at("difference_leg", diff_idx));
                }
                if diff.amount.unit != base_unit
                    || diff.amount.mantissa <= 0
                    || diff.base_amount != Some(diff.amount)
                {
                    return Err(nonreciprocal_pair(
                        "intercompany difference_leg must be a positive base-unit leg at par",
                    )
                    .at("pair_key", pair.pair_key.as_str())
                    .at("difference_leg", diff_idx));
                }
                let balanced = signed_amount(diff.side, diff.amount.mantissa)
                    .and_then(|d| net_base.checked_add(d))
                    == Some(0);
                if !balanced {
                    return Err(nonreciprocal_pair(
                        "intercompany difference_leg does not exactly absorb the FX base-unit difference between the pair legs",
                    )
                    .at("pair_key", pair.pair_key.as_str())
                    .at("difference_leg", diff_idx));
                }
            }
        }
    }
    Ok(())
}

/// Witness inside the posting transaction that every declared FX
/// `difference_leg` posts to an account currently holding the registered
/// `intercompany_difference` role (plan §12.3, FA-INV-13). Exact reversals
/// preserve their immutable target declaration and skip current-role gating.
pub(crate) fn validate_difference_roles_in_txn<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: &EntryPayload,
    capability: &Capability,
) -> Outcome<()> {
    if proposal.class == EntryClass::REVERSAL {
        return Ok(Ok(()));
    }
    let Some(pairs) = proposal.intercompany_pairs()? else {
        return Ok(Ok(()));
    };
    let diff_pairs: Vec<(&str, usize)> = pairs
        .pairs
        .iter()
        .filter_map(|p| {
            p.difference_leg
                .map(|ord| (p.pair_key.as_str(), usize::from(ord)))
        })
        .collect();
    if diff_pairs.is_empty() {
        return Ok(Ok(()));
    }
    if capability.is_scoped() {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            "intercompany FX difference declarations require an unscoped capability",
            "plan §4.5, §12.3 (authority precedes whole-book role observation)",
            "post this FX-matched intercompany pair with an unscoped operator capability",
        )));
    }
    ctx.query()
        .checkpoint()
        .map_err(WriteTxnError::Interrupted)?;
    let roles = crate::account_role::account_roles_at(db, book, txn.basis())?;
    for (pair_key, diff_idx) in diff_pairs {
        let leg = &proposal.legs[diff_idx];
        if !roles.holds(leg.account_ref, INTERCOMPANY_DIFFERENCE_ROLE) {
            return Ok(Err(Refusal::new(
                code::INTERCOMPANY_PAIR,
                exit::REFUSAL,
                format!(
                    "intercompany difference_leg {diff_idx} for pair `{pair_key}` targets account {:032x}, which does not hold the registered `{INTERCOMPANY_DIFFERENCE_ROLE}` role",
                    leg.account_ref.0
                ),
                "plan §12.3, FA-INV-13 (FX matching differences must post to a registered intercompany-difference account)",
                format!(
                    "assign the role with `fa chart role <account> {INTERCOMPANY_DIFFERENCE_ROLE}` or target an account already holding `{INTERCOMPANY_DIFFERENCE_ROLE}`"
                ),
            )
            .at("pair_key", pair_key)
            .at("difference_leg", diff_idx)));
        }
    }
    Ok(Ok(()))
}

/// Original claims remain spent after reversal. A reversal projects the
/// same declaration with its own derived identity and never frees the key.
pub(crate) fn pair_edge_id(book: Id128, key: &str, reversal: Option<VId>) -> EId {
    let digest = match reversal {
        None => domain_digest(b"fa:eid:intercompany-pair:v1", &[&book.0, key.as_bytes()]),
        Some(entry) => domain_digest(
            b"fa:eid:intercompany-pair-reversal:v1",
            &[&book.0, key.as_bytes(), &entry.0.to_le_bytes()],
        ),
    };
    let mut low = [0; 16];
    low.copy_from_slice(&digest[..16]);
    EId(u128::from_le_bytes(low))
}

pub(crate) fn witness_fresh<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    proposal: &EntryPayload,
    scoped: bool,
) -> Result<Result<(), Refusal>, KernelError> {
    if proposal.class == EntryClass::REVERSAL {
        return Ok(Ok(()));
    }
    let Some(pairs) = proposal.intercompany_pairs()? else {
        return Ok(Ok(()));
    };
    // Key identities span the whole book. Until the substrate provides a
    // metadata-only edge-existence witness, a confined writer must not read
    // the endpoints of a different pair's claim. Exact outcomes have already
    // been recognized; reversals never acquire a fresh original key.
    if scoped {
        return Ok(Err(Refusal::new(
            code::CAPABILITY,
            exit::SAFETY,
            "fresh intercompany pair declarations require an unscoped capability",
            "plan §4.5, §12.3 (authority precedes book-wide pair-key observation)",
            "have an authorized whole-book operator post this complete native pair; scoped retries and exact reversals still follow their ordinary target authorization",
        )));
    }
    for pair in pairs.pairs {
        // This read includes staged earlier members of the same atomic batch.
        // Absence is a first-committer-wins witness across concurrent writers.
        if txn
            .edge(db, pair_edge_id(proposal.book_id, &pair.pair_key, None))?
            .is_some()
        {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this book's intercompany pair_key already belongs to a recorded pair",
                "plan §12.3 (one economic intercompany pair per declared key)",
                "retry the original unchanged entry with its original idempotency key, or use a new pair_key for a different economic pair; a reversal does not release its key",
            )
            .at("pair_key", pair.pair_key)));
        }
    }
    Ok(Ok(()))
}

pub(crate) struct PairEdge {
    pub eid: EId,
    pub src: VId,
    pub dst: VId,
    pub props: Vec<(PropertyKeyId, CanonicalScalar)>,
    pub ordinal: u16,
}

pub(crate) fn projection_edges(
    entry_vid: VId,
    proposal: &EntryPayload,
) -> Result<Vec<PairEdge>, KernelError> {
    let Some(pairs) = proposal.intercompany_pairs()? else {
        return Ok(Vec::new());
    };
    let reversal = (proposal.class == EntryClass::REVERSAL).then_some(entry_vid);
    pairs
        .pairs
        .into_iter()
        .map(|pair| {
            Ok(PairEdge {
                eid: pair_edge_id(proposal.book_id, &pair.pair_key, reversal),
                src: leg_vid(entry_vid, pair.left_leg),
                dst: leg_vid(entry_vid, pair.right_leg),
                props: vec![(
                    property::CODE,
                    scalar_text("intercompany pair_key", &pair.pair_key)?,
                )],
                ordinal: pair.left_leg,
            })
        })
        .collect()
}

/// Stage from exactly the same authoritative inputs used by verification.
pub(crate) fn projection_batch(
    entry_vid: VId,
    proposal: &EntryPayload,
) -> Result<fgdb::WriteBatch, KernelError> {
    let mut batch = fgdb::WriteBatch::new(relation::INTERCOMPANY_WITH);
    for edge in projection_edges(entry_vid, proposal)? {
        batch.add_edge(edge.eid, edge.src, edge.dst, edge.props);
    }
    Ok(batch)
}
