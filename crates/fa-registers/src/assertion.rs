//! Balance assertions as attestations (plan §9.4; fa-g21 part 2, fa-doxv).
//!
//! A [`ClosingBalanceClaim`] (an account's balance at the end of a day, claim
//! tag 12) or a [`RegisterEquals`] claim (what one period moved one
//! per-entity cell by, claim tag 4), each bound to the fold digest at the
//! sequence it was evaluated at, becomes an immutable `Attestation` by the
//! principal that attests it, resting on the documents it cites (a bank
//! statement). The claims' bytes live in `fa_journal::attestation`; the law
//! that a claim may be recorded only if it is exactly what the book evaluates
//! at its own sequence lives here, beside the fold.
//!
//! [`record_closing_balance`] and [`record_register_equals`] decide authority
//! first (`reconcile`, before any read), then re-evaluate the cell at the
//! claim's sequence and refuse any difference — value, unit, as-of day,
//! sequence or fold digest — with FA-REF-140, then commit. [`assertion_holds`]
//! re-evaluates a stored claim the same way, so a claim written outside the
//! recorder is caught wherever it is relied on. A later entry never makes a
//! claim false: the claim names its sequence, and drift at head is a separate
//! comparison.

use fa_journal::Capability;
use fa_journal::attestation::{
    AttestationClaim, Attested, ClosingBalanceClaim, RegisterEqualsClaim, admit_reconciler,
    commit_closing_balance, commit_register_equals, read_attestation,
};
use fa_journal::genesis::BookContext;
use fa_journal::refusal::{KernelError, Refusal, code, exit};
use fa_journal::rows::AccountRow;
use fa_model::Oid;
use fa_money::{Amount, UnitId};
use fgdb::Database;
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;

use crate::RegisterError;
use crate::entity::{
    EntityCellKey, RegisterEquals, book_spec, closing_balance, moved_in_other_version,
    register_equals,
};

/// The attestation bytes of a claim.
#[must_use]
pub fn claim_of(r: &RegisterEquals) -> RegisterEqualsClaim {
    RegisterEqualsClaim {
        account: r.cell_key.account,
        unit_id: r.cell_key.unit_id,
        period: r.cell_key.period.clone(),
        entity: r.cell_key.entity.clone(),
        mantissa: r.amount.mantissa,
        as_of_effective: r.as_of_effective,
        evaluated_known_at: r.evaluated_known_at,
        fold_digest: r.fold_digest,
    }
}

/// The claim an attestation's bytes state (its unit is the cell's).
#[must_use]
pub fn register_equals_of(c: &RegisterEqualsClaim) -> RegisterEquals {
    RegisterEquals {
        cell_key: EntityCellKey {
            account: c.account,
            unit_id: c.unit_id,
            period: c.period.clone(),
            entity: c.entity.clone(),
        },
        amount: Amount::new(UnitId(c.unit_id), c.mantissa),
        as_of_effective: c.as_of_effective,
        evaluated_known_at: c.evaluated_known_at,
        fold_digest: c.fold_digest,
    }
}

fn claim_false(why: String) -> Refusal {
    Refusal::new(
        code::REGISTER_CLAIM_FALSE,
        exit::REFUSAL,
        why,
        "plan §9.4 (a RegisterEquals binds the cell's value and fold digest at the sequence it was evaluated at)",
        "evaluate the claim from the book (fa-registers register_equals) at the sequence you attest, and attest exactly that",
    )
}

/// What the book evaluates for `claim`'s cell at `claim`'s sequence, or why
/// that is not the claim.
fn differences<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    claim: &RegisterEquals,
) -> Result<Option<String>, RegisterError> {
    if claim.amount.unit != UnitId(claim.cell_key.unit_id) {
        return Ok(Some(format!(
            "the claim's amount is in {}, but the cell it names is in {}",
            book.unit_code(claim.amount.unit),
            book.unit_code(UnitId(claim.cell_key.unit_id))
        )));
    }
    let expected = match register_equals(db, book, &claim.cell_key, Some(claim.evaluated_known_at))
    {
        Ok(expected) => expected,
        Err(RegisterError::InvalidSelection(why)) => {
            return Ok(Some(format!("the claim cannot be evaluated: {why}")));
        }
        Err(RegisterError::Missing(refusal)) => {
            return Ok(Some(format!(
                "the claim cannot be evaluated: {}",
                refusal.message
            )));
        }
        Err(e) => return Err(e),
    };
    let mut diffs = Vec::new();
    if let (Some(entity), None) = (&expected.cell_key.entity, &claim.cell_key.entity) {
        diffs.push(format!(
            "it names no legal entity, and every posting belongs to {entity}"
        ));
    }
    if expected.amount != claim.amount {
        let difference = claim
            .amount
            .mantissa
            .checked_sub(expected.amount.mantissa)
            .map_or_else(String::new, |d| {
                format!(
                    " (off by {})",
                    Amount::new(expected.amount.unit, d).render(&book.units)
                )
            });
        diffs.push(format!(
            "the net (debits minus credits) is {}, not {}{difference}",
            expected.amount.render(&book.units),
            claim.amount.render(&book.units)
        ));
    }
    if expected.evaluated_known_at != claim.evaluated_known_at {
        diffs.push(format!(
            "the sequence resolves to {}, not {}",
            expected.evaluated_known_at.0, claim.evaluated_known_at.0
        ));
    }
    if expected.as_of_effective != claim.as_of_effective {
        diffs.push(format!(
            "the period ends on {}, not {}",
            expected.as_of_effective, claim.as_of_effective
        ));
    }
    if expected.fold_digest != claim.fold_digest {
        diffs.push("the fold digest at that sequence differs".into());
    }
    if diffs.is_empty() {
        return Ok(None);
    }
    let account = db
        .vertex_at(claim.cell_key.account, expected.evaluated_known_at)?
        .ok_or_else(|| KernelError::Corrupt("an evaluated cell names no account".into()))?;
    let account = AccountRow::decode(&account)?;
    Ok(Some(format!(
        "account {} {}{} in {} as known at {}: {}",
        account.code,
        account.name,
        expected
            .cell_key
            .entity
            .as_ref()
            .map_or_else(String::new, |entity| format!(" for {entity}")),
        claim.cell_key.period,
        claim.evaluated_known_at.0,
        diffs.join("; ")
    )))
}

/// Record `claim` as a `RegisterEquals` attestation by the capability's
/// holder, resting on `evidence` (documents this book holds, strictly
/// ascending): authority before any read, then the claim must be exactly
/// what the book evaluates at its sequence (else FA-REF-140), then the
/// commit (fa-journal: evidence held, identity per attester, cell and
/// sequence; the same claim again is its recorded outcome).
pub async fn record_register_equals<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn fa_policy::PrincipalSigner>,
    claim: &RegisterEquals,
    evidence: Vec<Oid>,
) -> Result<Result<Attested, Refusal>, RegisterError> {
    if let Err(r) = admit_claimant(db, book, capability)? {
        return Ok(Err(r));
    }
    if let Some(refusal) =
        moved_in_other_version(db, book, &claim.cell_key, claim.evaluated_known_at)?
    {
        return Ok(Err(refusal));
    }
    if let Some(why) = differences(db, book, claim)? {
        return Ok(Err(claim_false(why)));
    }
    Ok(
        commit_register_equals(db, ctx, book, capability, signer, claim_of(claim), evidence)
            .await?,
    )
}

/// Record `claim` as a `ClosingBalance` attestation, under the same laws as
/// [`record_register_equals`].
pub async fn record_closing_balance<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    capability: &Capability,
    signer: Option<&dyn fa_policy::PrincipalSigner>,
    claim: &ClosingBalanceClaim,
    evidence: Vec<Oid>,
) -> Result<Result<Attested, Refusal>, RegisterError> {
    if let Err(r) = admit_claimant(db, book, capability)? {
        return Ok(Err(r));
    }
    if let Some(why) = closing_differences(db, book, claim)? {
        let read = if book_spec(db, claim.evaluated_known_at)?.entities.len() > 1 {
            "assert exactly the balance named here (`fa tb` totals all legal entities)".to_string()
        } else {
            format!(
                "read the balance with `fa tb --as-of {}` and assert exactly that",
                claim.as_of_effective
            )
        };
        return Ok(Err(Refusal::new(
            code::REGISTER_CLAIM_FALSE,
            exit::REFUSAL,
            why,
            "plan §9.4 (a ClosingBalance binds the account's balance at the end of a day, as known at the sequence it was evaluated at)",
            format!("{read}; to assert what one period moved the account by, add --activity"),
        )));
    }
    Ok(commit_closing_balance(db, ctx, book, capability, signer, claim.clone(), evidence).await?)
}

/// `reconcile`, and currency (expiry, revocation, the books caveat), decided
/// before the refold: a claim's falsity names the cell's value, which a token
/// that is no longer current must not learn.
fn admit_claimant<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    capability: &Capability,
) -> Result<Result<(), Refusal>, RegisterError> {
    if let Err(r) = admit_reconciler(capability, book.book_id) {
        return Ok(Err(r));
    }
    Ok(fa_journal::policy::current_at(db, book, capability)?.map(|_| ()))
}

/// What the book evaluates for `claim`'s account, unit, entity and day at its
/// sequence, or why that is not the claim.
fn closing_differences<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    claim: &ClosingBalanceClaim,
) -> Result<Option<String>, RegisterError> {
    let at = claim.evaluated_known_at;
    let expected = match closing_balance(
        db,
        book,
        claim.account,
        claim.balance.unit,
        claim.entity.as_deref(),
        claim.as_of_effective,
        Some(at),
    ) {
        Ok(expected) => expected,
        Err(RegisterError::InvalidSelection(why)) => {
            return Ok(Some(format!("the claim cannot be evaluated: {why}")));
        }
        Err(RegisterError::Missing(refusal)) => {
            return Ok(Some(format!(
                "the claim cannot be evaluated: {}",
                refusal.message
            )));
        }
        Err(e) => return Err(e),
    };
    let mut diffs = Vec::new();
    if let (Some(entity), None) = (&expected.entity, &claim.entity) {
        diffs.push(format!(
            "it names no legal entity, and every posting belongs to {entity}"
        ));
    }
    if expected.balance != claim.balance {
        let difference = claim
            .balance
            .mantissa
            .checked_sub(expected.balance.mantissa)
            .map_or_else(String::new, |d| {
                format!(" (off by {})", book.shown(claim.balance.unit, d))
            });
        diffs.push(format!(
            "the balance (debits minus credits) is {}, not {}{difference}",
            book.shown(expected.balance.unit, expected.balance.mantissa),
            book.shown(claim.balance.unit, claim.balance.mantissa)
        ));
    }
    if expected.fold_digest != claim.fold_digest {
        diffs.push("the fold digest at that sequence differs".into());
    }
    if diffs.is_empty() {
        return Ok(None);
    }
    let account = db
        .vertex_at(claim.account, at)?
        .ok_or_else(|| KernelError::Corrupt("an evaluated claim names no account".into()))?;
    let account = AccountRow::decode(&account)?;
    Ok(Some(format!(
        "account {} {}{} at the end of {} as known at {}: {}",
        account.code,
        account.name,
        expected
            .entity
            .as_ref()
            .map_or_else(String::new, |entity| format!(" for {entity}")),
        claim.as_of_effective,
        at.0,
        diffs.join("; ")
    )))
}

/// A stored balance assertion, and whether it is exactly what the book
/// evaluates at the claim's own sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedAssertion {
    /// A `ClosingBalance` or a `RegisterEquals`.
    pub claim: AttestationClaim,
    pub holds: bool,
}

/// Re-evaluate the `ClosingBalance` or `RegisterEquals` attestation at `vid`
/// (`None` when there is no such attestation).
pub fn assertion_holds<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    vid: VId,
) -> Result<Option<CheckedAssertion>, RegisterError> {
    let Some((stored, _)) = read_attestation(db, vid)? else {
        return Ok(None);
    };
    let claim = stored.attestation.claim;
    let holds = match &claim {
        AttestationClaim::RegisterEquals(c) => differences(db, book, &register_equals_of(c))?,
        AttestationClaim::ClosingBalance(c) => closing_differences(db, book, c)?,
        _ => return Ok(None),
    }
    .is_none();
    Ok(Some(CheckedAssertion { claim, holds }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fa_time::DateDay;
    use fgdb_types::CommitSeq;

    #[test]
    fn claims_convert_both_ways_without_loss() {
        let r = RegisterEquals {
            cell_key: EntityCellKey {
                account: VId(42),
                unit_id: 1,
                period: "FY2026-P03".into(),
                entity: Some("US".into()),
            },
            amount: Amount::new(UnitId(1), -150_000),
            as_of_effective: DateDay(20_543),
            evaluated_known_at: CommitSeq(9),
            fold_digest: [7; 32],
        };
        assert_eq!(register_equals_of(&claim_of(&r)), r);
    }
}
