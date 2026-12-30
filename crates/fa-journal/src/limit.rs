//! Balance limits and reserved availability (plan §5.4 second half, §5.5;
//! Appendix H R-ESC interim posture).
//!
//! An account may carry a [`BalanceLimit`]: a lower and/or upper bound on its
//! net balance, in its single registered unit and in its normal-balance sign
//! (for a debit-normal account `net = debits_posted − credits_posted`, exactly
//! plan §5.4; a credit-normal account is the mirror image). Availability is
//! defined by equations, not by a head read:
//!
//! * an entry that moves `x` out (`ΔL < 0`, `L = net − pending_out`) is
//!   admissible iff `net′ − pending_out′ ≥ lower_bound`;
//! * an entry that moves `x` in against the cap (`ΔU > 0`,
//!   `U = net + pending_in`) is admissible iff `net′ + pending_in′ ≤ upper_bound`.
//!
//! Pending outflows reserve, pending inflows never finance, posted flows are
//! final, and a resolution releases its hold's full original legs, so a
//! `Posts`/`Voids` resolution never reduces availability. An entry is judged
//! by its aggregate movement on each limited account; an entry that does not
//! worsen a side is never refused on that side, even when the account sits
//! outside its bound (an account born with `lower_bound > 0`).
//!
//! **Interim posture (R-ESC).** Until FrankenGraphDB escrow domains land,
//! each limited account owns one `LimitCell` vertex carrying the four
//! TigerBeetle fields (posted and pending, each side) and a `generation`.
//! The kernel reads the cell through the posting transaction (a point-read
//! witness) and stages a compare-and-set on `generation`, so two
//! interleaved posts to one limited account are a first-committer-wins
//! conflict, never an overdraft. The cell is a witness, never truth: `fa
//! verify availability` refolds it from the journal, and a missing or
//! malformed cell is corruption to the kernel (fail closed), never a zero.
//!
//! **Budget caps (plan §5.5: "a budget cap ≡ upper bound on an expense
//! account's period cell").** A limit has a [`LimitScope`]: `Lifetime` judges
//! the account's whole history; `Period` judges one cell per fiscal period —
//! the entry's own period for posted and reserved legs, and the *hold's*
//! period for released legs (plan §5.4 keying), so a March encumbrance posted
//! in April releases March's cap and charges April's. Period cells are
//! created eagerly (chart install for existing periods, period creation for
//! limited accounts), so an absent cell is still corruption.
//!
//! **Balancing legs (plan §5.5, TigerBeetle `balancing_debit/credit`).**
//! [`balancing_proposal`] records the request — which leg balances and the
//! requested amount `R` — as entry extension `fa:balancing:v1`, and the
//! posting transaction itself ([`judge`], step 7d) resolves the two legs to
//! `min(R, admissible)` from the balancing leg's witnessed cell, so the
//! amount is computed under the same witness that commits it; the recorded
//! legs are what moved. When nothing is admissible the request stays at `R`
//! and the law refuses it with the shortfall — a balancing leg never invents
//! a zero posting. The identity binds the request, not the outcome: a retry
//! with the same key, `R`, and leg is the recorded outcome; another `R` or
//! leg under that key is a conflict ([`request_form`]).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as MapEntry;

use fa_model::entry::BALANCING_EXTENSION;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, ControlKind, ControlPayload, Entry, EntryClass, EntryOrigin, EntryPayload,
    EntryRef, Erasable, EvidenceRef, Id128, LegPayload, Reader, Writer, domain_digest,
    entry_mirrors, entry_vid, period_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::{Approval, Capability, Party};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::{DateDay, PeriodState, resolve_period};
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxn, WriteTxnError};
use fgdb_delta_types::PropertyKeyId;
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::genesis::{BookContext, UnitPolicy};
use crate::post::{Admission, CarriedHistory, PostRequest, Posted, post_admitted, read_entry};
use crate::refusal::{KernelError, Outcome, Refusal, code, exit};
use crate::rows::{
    AccountRow, PeriodRow, mantissa_scalar, prop, same_props, scalar_bytes, scalar_text,
};
use fa_escrow::{inflow_room, outflow_room};

pub use fa_escrow::{
    Breach, LimitScope, admissible_balancing_amount, availability_of, balancing_bytes,
    balancing_request, cell_vid, limit_cell_vid, period_cell_vid,
};

/// A per-account limit in the account's registered unit and normal-balance
/// sign. At least one bound is named, and `lower ≤ upper` when both are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BalanceLimit {
    pub lower: Option<i128>,
    pub upper: Option<i128>,
    pub scope: LimitScope,
}

impl BalanceLimit {
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match (self.lower, self.upper) {
            (None, None) => false,
            (Some(l), Some(u)) => l <= u,
            _ => true,
        }
    }

    /// The Account vertex properties that carry the bounds.
    pub fn props(&self) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
        let mut out = Vec::new();
        if let Some(l) = self.lower {
            out.push((property::LOWER_BOUND, mantissa_scalar("lower_bound", l)?));
        }
        if let Some(u) = self.upper {
            out.push((property::UPPER_BOUND, mantissa_scalar("upper_bound", u)?));
        }
        // Absent = Lifetime, so lifetime limits keep their d66413e properties.
        if self.scope == LimitScope::Period {
            out.push((property::LIMIT_SCOPE, CanonicalScalar::Int(1)));
        }
        Ok(out)
    }

    /// The limit an Account vertex carries; `None` when it names no bound.
    pub fn decode(row: &VertexRow) -> Result<Option<Self>, KernelError> {
        let scope = match prop(row, property::LIMIT_SCOPE) {
            None => LimitScope::Lifetime,
            Some(CanonicalScalar::Int(1)) => LimitScope::Period,
            other => {
                return Err(KernelError::Corrupt(format!(
                    "account {:032x}: limit_scope {other:?}",
                    row.vid.0
                )));
            }
        };
        let limit = Self {
            lower: i128_of(row, property::LOWER_BOUND, "account.lower_bound")?,
            upper: i128_of(row, property::UPPER_BOUND, "account.upper_bound")?,
            scope,
        };
        if limit.lower.is_none() && limit.upper.is_none() {
            if scope == LimitScope::Period {
                return Err(KernelError::Corrupt(format!(
                    "account {:032x}: a period limit scope without a bound",
                    row.vid.0
                )));
            }
            return Ok(None);
        }
        if !limit.is_well_formed() {
            return Err(KernelError::Corrupt(format!(
                "account {:032x}: lower bound above upper bound",
                row.vid.0
            )));
        }
        Ok(Some(limit))
    }
}

fn i128_of(row: &VertexRow, key: PropertyKeyId, what: &str) -> Result<Option<i128>, KernelError> {
    match prop(row, key) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(b)) => {
            let raw: [u8; 16] = b
                .as_slice()
                .try_into()
                .map_err(|_| KernelError::Corrupt(format!("{what}: width")))?;
            Ok(Some(i128::from_le_bytes(raw)))
        }
        other => Err(KernelError::Corrupt(format!("{what}: {other:?}"))),
    }
}

/// Per-cell `LIMIT_SCOPE` markers stored on a `LimitCell` vertex when a
/// mid-year `effective_from_period` change pins an earlier or closed period's
/// bound or when a `Lifetime <-> Period` scope switch deactivates the prior
/// scope's cell.
const CELL_SCOPE_PINNED: i64 = 1;
const CELL_SCOPE_UNBOUNDED: i64 = 2;
const CELL_SCOPE_DEACTIVATED: i64 = 3;

/// Effective bound state stored on one `LimitCell` vertex (`fa-r8zg.26`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellLimitState {
    /// Inherits the `Account` vertex's current [`BalanceLimit`] (`LIMIT_SCOPE` absent).
    Inherited(BalanceLimit),
    /// Pinned to a prior period-scoped [`BalanceLimit`] (`LIMIT_SCOPE == CELL_SCOPE_PINNED`).
    Pinned(BalanceLimit),
    /// Explicitly unbounded earlier or closed period (`LIMIT_SCOPE == CELL_SCOPE_UNBOUNDED`).
    Unbounded,
    /// Deactivated cell from an outgoing scope or cleared limit (`LIMIT_SCOPE == CELL_SCOPE_DEACTIVATED`).
    Deactivated,
}

impl CellLimitState {
    /// The effective [`BalanceLimit`] enforced by this cell, if any.
    #[must_use]
    pub const fn effective_limit(self) -> Option<BalanceLimit> {
        match self {
            Self::Inherited(limit) | Self::Pinned(limit) => Some(limit),
            Self::Unbounded | Self::Deactivated => None,
        }
    }
}

/// Decode the [`CellLimitState`] stored on a `LimitCell` vertex (`fa-r8zg.26`).
pub fn decode_cell_limit_state(
    row: &VertexRow,
    account_limit: BalanceLimit,
) -> Result<CellLimitState, KernelError> {
    let lower = i128_of(row, property::LOWER_BOUND, "limit_cell.lower_bound")?;
    let upper = i128_of(row, property::UPPER_BOUND, "limit_cell.upper_bound")?;
    match prop(row, property::LIMIT_SCOPE) {
        None => {
            if lower.is_some() || upper.is_some() {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: stray bound properties on inheriting cell",
                    row.vid.0
                )));
            }
            Ok(CellLimitState::Inherited(account_limit))
        }
        Some(CanonicalScalar::Int(CELL_SCOPE_PINNED)) => {
            let pinned = BalanceLimit {
                lower,
                upper,
                scope: LimitScope::Period,
            };
            if !pinned.is_well_formed() {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: pinned bounds are malformed",
                    row.vid.0
                )));
            }
            Ok(CellLimitState::Pinned(pinned))
        }
        Some(CanonicalScalar::Int(CELL_SCOPE_UNBOUNDED)) => {
            if lower.is_some() || upper.is_some() {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: stray bound properties on unbounded cell",
                    row.vid.0
                )));
            }
            Ok(CellLimitState::Unbounded)
        }
        Some(CanonicalScalar::Int(CELL_SCOPE_DEACTIVATED)) => {
            if lower.is_some() || upper.is_some() {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: stray bound properties on deactivated cell",
                    row.vid.0
                )));
            }
            Ok(CellLimitState::Deactivated)
        }
        other => Err(KernelError::Corrupt(format!(
            "limit cell {:032x}: unexpected limit_scope {other:?}",
            row.vid.0
        ))),
    }
}

/// Resolve the active [`BalanceLimit`] enforced on `row` (a witnessed
/// `LimitCell` vertex), honoring per-period pinned bounds and earlier/closed
/// unbounded periods created by `effective_from_period` (`fa-r8zg.26`).
fn cell_effective_limit(
    row: &VertexRow,
    account_limit: BalanceLimit,
) -> Result<Option<BalanceLimit>, KernelError> {
    match decode_cell_limit_state(row, account_limit)? {
        CellLimitState::Inherited(limit) | CellLimitState::Pinned(limit) => Ok(Some(limit)),
        CellLimitState::Unbounded => Ok(None),
        CellLimitState::Deactivated => Err(KernelError::Corrupt(format!(
            "limit cell {:032x} belongs to a deactivated limit scope; `fa verify availability` names it",
            row.vid.0
        ))),
    }
}

/// The period a stored cell claims (`effective_period`); `None` when absent.
pub fn cell_period(row: &VertexRow) -> Result<Option<String>, KernelError> {
    match prop(row, property::EFFECTIVE_PERIOD) {
        None => Ok(None),
        Some(CanonicalScalar::Text(t)) => core::str::from_utf8(t.as_bytes())
            .map(|p| Some(p.to_string()))
            .map_err(|_| {
                KernelError::Corrupt(format!(
                    "limit cell {:032x}: effective_period is not UTF-8",
                    row.vid.0
                ))
            }),
        other => Err(KernelError::Corrupt(format!(
            "limit cell {:032x}: effective_period {other:?}",
            row.vid.0
        ))),
    }
}

/// The period code an entry's effective date resolves to (plan §7.3).
pub fn period_code(book: &BookContext, p: &EntryPayload) -> Result<String, KernelError> {
    let fy = book.calendar.fiscal_year_of(p.effective_date)?;
    let periods = book.calendar.periods_for_year(fy)?;
    resolve_period(
        &periods,
        p.effective_date,
        p.effective_period.as_ref().map(|x| x.code.as_str()),
    )
    .map(|d| d.code.clone())
    .map_err(|e| KernelError::Corrupt(format!("entry period: {e:?}")))
}

/// The reservation cell of one limited account: monotone posted sums and
/// outstanding reservations per side, as mantissas in the account's unit,
/// and the number of admitted movements (entries or run activations).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LimitCell {
    pub debits_posted: i128,
    pub credits_posted: i128,
    pub debits_pending: i128,
    pub credits_pending: i128,
    pub generation: i64,
}

/// The account a stored cell claims (its `account_ref`); `None` when the
/// property is absent. A wrong type or width is corruption.
pub fn cell_account(row: &VertexRow) -> Result<Option<VId>, KernelError> {
    match prop(row, property::ACCOUNT_REF) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(b)) => {
            let raw: [u8; 16] = b.as_slice().try_into().map_err(|_| {
                KernelError::Corrupt(format!(
                    "limit cell {:032x}: account_ref width; `fa verify availability` names it",
                    row.vid.0
                ))
            })?;
            Ok(Some(VId(u128::from_le_bytes(raw))))
        }
        other => Err(KernelError::Corrupt(format!(
            "limit cell {:032x}: account_ref {other:?}; `fa verify availability` names it",
            row.vid.0
        ))),
    }
}

impl LimitCell {
    /// Decode the cell of `account` as the kernel witnesses it: the stored
    /// `account_ref` must be present and name `account` (the cell's identity
    /// is derived from it), then the sums decode as [`Self::decode`]. A cell
    /// bound to another account, or to none, is corruption: nothing is
    /// admitted on the account until `fa verify availability` is green again.
    /// [`Self::decode_for`] plus, for a period cell, the stored
    /// `effective_period` must name `period`: a cell found at a derived
    /// identity must also be bound to what that identity encodes.
    pub fn decode_bound(
        row: &VertexRow,
        account: VId,
        period: Option<&str>,
    ) -> Result<Self, KernelError> {
        let cell = Self::decode_for(row, account)?;
        match (period, cell_period(row)?) {
            (Some(p), Some(q)) if q == p => {}
            (None, None) => {}
            (Some(p), other) => {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x} of account {:032x} for period `{p}` is bound to period {other:?}; `fa verify availability` names it; nothing is admitted on the account in that period",
                    row.vid.0, account.0
                )));
            }
            (None, Some(other)) => {
                return Err(KernelError::Corrupt(format!(
                    "lifetime limit cell {:032x} of account {:032x} carries stray effective_period `{other}`; `fa verify availability` names it; nothing is admitted on the account",
                    row.vid.0, account.0
                )));
            }
        }
        Ok(cell)
    }

    pub fn decode_for(row: &VertexRow, account: VId) -> Result<Self, KernelError> {
        match cell_account(row)? {
            Some(a) if a == account => Self::decode(row),
            Some(a) => Err(KernelError::Corrupt(format!(
                "limit cell {:032x} of account {:032x} names account {:032x}; `fa verify availability` names it; nothing is admitted on the account",
                row.vid.0, account.0, a.0
            ))),
            None => Err(KernelError::Corrupt(format!(
                "limit cell {:032x} of account {:032x} has no account_ref; `fa verify availability` names it; nothing is admitted on the account",
                row.vid.0, account.0
            ))),
        }
    }

    /// Decode a stored cell's sums and generation (not its account binding:
    /// see [`Self::decode_for`]). A missing field, a negative sum, or a wrong
    /// width is corruption: the kernel admits nothing against such a cell
    /// and `fa verify availability` names it.
    pub fn decode(row: &VertexRow) -> Result<Self, KernelError> {
        let field = |key, what: &str| -> Result<i128, KernelError> {
            match i128_of(row, key, what)? {
                Some(v) if v >= 0 => Ok(v),
                Some(v) => Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: {what} is negative ({v}); `fa verify availability` names it",
                    row.vid.0
                ))),
                None => Err(KernelError::Corrupt(format!(
                    "limit cell {:032x} has no {what}; `fa verify availability` names it",
                    row.vid.0
                ))),
            }
        };
        let generation = match prop(row, property::GENERATION) {
            Some(CanonicalScalar::Int(g)) if *g >= 0 => *g,
            other => {
                return Err(KernelError::Corrupt(format!(
                    "limit cell {:032x}: generation {other:?}; `fa verify availability` names it",
                    row.vid.0
                )));
            }
        };
        Ok(Self {
            debits_posted: field(property::DEBITS_POSTED, "debits_posted")?,
            credits_posted: field(property::CREDITS_POSTED, "credits_posted")?,
            debits_pending: field(property::DEBITS_PENDING, "debits_pending")?,
            credits_pending: field(property::CREDITS_PENDING, "credits_pending")?,
            generation,
        })
    }

    /// The properties of a fresh cell for `account` (and, for a period
    /// cell, its period), sorted by key id.
    pub fn create_props(
        &self,
        account: VId,
        period: Option<&str>,
    ) -> Result<Vec<(PropertyKeyId, CanonicalScalar)>, KernelError> {
        let mut props = vec![
            (
                property::ACCOUNT_REF,
                scalar_bytes("account_ref", account.0.to_le_bytes().to_vec())?,
            ),
            (property::GENERATION, CanonicalScalar::Int(self.generation)),
        ];
        if let Some(p) = period {
            props.push((
                property::EFFECTIVE_PERIOD,
                scalar_text("effective_period", p)?,
            ));
        }
        props.extend(self.sums()?);
        props.sort_by_key(|(k, _)| k.0);
        Ok(props)
    }

    fn sums(&self) -> Result<[(PropertyKeyId, CanonicalScalar); 4], KernelError> {
        Ok([
            (
                property::DEBITS_POSTED,
                mantissa_scalar("debits_posted", self.debits_posted)?,
            ),
            (
                property::CREDITS_POSTED,
                mantissa_scalar("credits_posted", self.credits_posted)?,
            ),
            (
                property::DEBITS_PENDING,
                mantissa_scalar("debits_pending", self.debits_pending)?,
            ),
            (
                property::CREDITS_PENDING,
                mantissa_scalar("credits_pending", self.credits_pending)?,
            ),
        ])
    }

    /// Stage `self → next` inside the posting transaction: a compare-and-set
    /// on the witnessed generation (a mismatch aborts the write), then the
    /// four sums.
    pub fn stage(&self, next: &Self, cell: VId, batch: &mut WriteBatch) -> Result<(), KernelError> {
        batch.compare_and_set_vertex_property(
            cell,
            property::GENERATION,
            Some(CanonicalScalar::Int(self.generation)),
            CanonicalScalar::Int(next.generation),
            WriteMismatchPolicy::AbortWrite,
        );
        for (key, value) in next.sums()? {
            batch.set_vertex_property(cell, key, Some(value));
        }
        Ok(())
    }

    /// `(net, pending_out, pending_in)` in the normal-balance sign. A cell
    /// with a negative sum is corruption; otherwise every value fits `i128`.
    pub fn availability(&self, normal: Side) -> Result<(i128, i128, i128), KernelError> {
        availability_of(
            self.debits_posted,
            self.credits_posted,
            self.debits_pending,
            self.credits_pending,
            normal,
        )
        .map_err(KernelError::Corrupt)
    }
}

/// One entry's movement on one limited account: non-negative sums of the
/// legs it posts, the legs it reserves (a `Pending`), and the original
/// pending legs it releases (a `Resolution`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Movement {
    pub posted_debits: i128,
    pub posted_credits: i128,
    pub reserved_debits: i128,
    pub reserved_credits: i128,
    pub released_debits: i128,
    pub released_credits: i128,
}

impl Movement {
    fn add(slot: &mut i128, m: i128) -> Result<(), KernelError> {
        *slot = slot
            .checked_add(m)
            .filter(|v| *v >= 0 && m >= 0)
            .ok_or_else(|| {
                KernelError::Corrupt("an entry's per-account movement left the i128 domain".into())
            })?;
        Ok(())
    }

    pub fn post(&mut self, side: Side, m: i128) -> Result<(), KernelError> {
        match side {
            Side::Debit => Self::add(&mut self.posted_debits, m),
            Side::Credit => Self::add(&mut self.posted_credits, m),
        }
    }

    pub fn reserve(&mut self, side: Side, m: i128) -> Result<(), KernelError> {
        match side {
            Side::Debit => Self::add(&mut self.reserved_debits, m),
            Side::Credit => Self::add(&mut self.reserved_credits, m),
        }
    }

    pub fn release(&mut self, side: Side, m: i128) -> Result<(), KernelError> {
        match side {
            Side::Debit => Self::add(&mut self.released_debits, m),
            Side::Credit => Self::add(&mut self.released_credits, m),
        }
    }
}

/// The law: `before` moved by `m` under `limit`. `Ok(Ok(next))` is the cell
/// to stage; `Ok(Err(breach))` is a refusal; `Err` is corruption (a release
/// larger than what the cell holds reserved).
pub fn apply(
    before: &LimitCell,
    normal: Side,
    limit: &BalanceLimit,
    m: &Movement,
) -> Result<Result<LimitCell, Breach>, KernelError> {
    let pending = |held: i128,
                   reserved: i128,
                   released: i128|
     -> Result<Option<i128>, KernelError> {
        let Some(with) = held.checked_add(reserved) else {
            return Ok(None);
        };
        with.checked_sub(released)
            .filter(|v| *v >= 0)
            .map(Some)
            .ok_or_else(|| {
                KernelError::Corrupt(format!(
                    "the limit cell holds {held} reserved but a resolution releases {released}; `fa verify availability` names it"
                ))
            })
    };
    let next = (
        before.debits_posted.checked_add(m.posted_debits),
        before.credits_posted.checked_add(m.posted_credits),
        pending(before.debits_pending, m.reserved_debits, m.released_debits)?,
        pending(
            before.credits_pending,
            m.reserved_credits,
            m.released_credits,
        )?,
    );
    let (Some(dp), Some(cp), Some(dr), Some(cr)) = next else {
        return Ok(Err(Breach::Ceiling));
    };
    let generation = before
        .generation
        .checked_add(1)
        .ok_or_else(|| KernelError::Corrupt("limit cell generation overflow".into()))?;
    let next = LimitCell {
        debits_posted: dp,
        credits_posted: cp,
        debits_pending: dr,
        credits_pending: cr,
        generation,
    };
    // The movement's direction, in the normal-balance sign, as non-negative
    // u128 sums (two i128 sums of non-negatives never overflow u128).
    let (in_posted, out_posted, in_reserved, out_reserved, in_released, out_released) = match normal
    {
        Side::Debit => (
            m.posted_debits,
            m.posted_credits,
            m.reserved_debits,
            m.reserved_credits,
            m.released_debits,
            m.released_credits,
        ),
        Side::Credit => (
            m.posted_credits,
            m.posted_debits,
            m.reserved_credits,
            m.reserved_debits,
            m.released_credits,
            m.released_debits,
        ),
    };
    let u = |v: i128| v.unsigned_abs();
    // ΔL = in_posted + out_released − out_posted − out_reserved.
    let l_gain = u(in_posted) + u(out_released);
    let l_loss = u(out_posted) + u(out_reserved);
    // ΔU = in_posted + in_reserved − out_posted − in_released.
    let u_gain = u(in_posted) + u(in_reserved);
    let u_loss = u(out_posted) + u(in_released);
    let (net, pending_out, pending_in) = before.availability(normal)?;
    let (net_after, out_after, in_after) = next.availability(normal)?;
    if l_loss > l_gain
        && let Some(lower) = limit.lower
    {
        // net′ − pending_out′: net′ ∈ (−MAX, MAX) and pending_out′ ≥ 0, so a
        // checked underflow means a value below i128::MIN, below every bound.
        let after = net_after.checked_sub(out_after);
        if after.is_none_or(|a| a < lower) {
            return Ok(Err(Breach::Lower {
                bound: lower,
                net,
                pending_out,
                outflow: l_loss - l_gain,
                after,
            }));
        }
    }
    if u_gain > u_loss
        && let Some(upper) = limit.upper
    {
        // net′ + pending_in′: a checked overflow is above i128::MAX.
        let after = net_after.checked_add(in_after);
        if after.is_none_or(|a| a > upper) {
            return Ok(Err(Breach::Upper {
                bound: upper,
                net,
                pending_in,
                inflow: u_gain - u_loss,
                after,
            }));
        }
    }
    Ok(Ok(next))
}

/// One limit cell an entry moves: its identity, the witnessed state, and
/// the state to stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellMove {
    pub cell: VId,
    pub before: LimitCell,
    pub after: LimitCell,
}

/// What step 7d decided: the cells to stage and, for a balancing request,
/// the legs as resolved (the amounts that move, which the entry records).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    pub moves: Vec<CellMove>,
    pub resolved_legs: Option<Vec<LegPayload>>,
}

/// The request form of a balancing entry (identity, plan §5.5): its legs at
/// the requested amount, which is what the poster submitted and what a retry
/// resubmits. `None` for an entry without the extension.
pub fn request_form(p: &EntryPayload) -> Result<Option<EntryPayload>, KernelError> {
    let Some((_, requested)) = balancing_request(p).map_err(KernelError::Corrupt)? else {
        return Ok(None);
    };
    let mut q = p.clone();
    for l in &mut q.legs {
        l.amount = Amount::new(l.amount.unit, requested);
    }
    q.unit_totals = EntryPayload::fold_unit_totals(&q.legs)
        .map_err(|e| KernelError::Corrupt(format!("balancing request totals: {e:?}")))?;
    Ok(Some(q))
}

fn shape_refusal(why: String) -> Refusal {
    Refusal::new(
        code::BALANCING_SHAPE,
        exit::USAGE,
        why,
        "plan §5.5 (Balancing leg: the two-leg TigerBeetle option)",
        "post two legs of one unit and one positive amount (a debit and a credit on different accounts), class Original/Adjusting/Pending, and name leg 0 or 1 as balancing; an N-leg entry states its amounts",
    )
}

/// Step 7d of the posting pipeline (plan §5.4–5.5): judge every limited
/// account the entry moves, keyed by the cell its limit judges — in order
/// of first appearance (the entry's legs, then a resolved hold's legs).
/// Each cell is read through `txn` (a point-read witness) and must be bound
/// to its account (and period). Pending legs reserve, a resolution releases
/// the hold's full original legs (in the hold's period). Migration chunks
/// are staged without moving cells; their counted legs move together at
/// Finalize. Every other leg posts (in the entry's period).
pub fn judge<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    accounts: &[AccountRow],
    proposal: &EntryPayload,
    period: &str,
    hold: Option<&EntryPayload>,
) -> Result<Result<Judged, Refusal>, KernelError> {
    let hold_period = match hold {
        Some(h) => Some(period_code(book, h)?),
        None => None,
    };
    let mut rows: BTreeMap<VId, AccountRow> = accounts.iter().map(|a| (a.vid, a.clone())).collect();
    // A balancing request resolves its two legs to min(R, admissible) from
    // the balancing leg's cell, read here through the transaction — the
    // same witness the move below stages against.
    let resolved_legs = match balancing_request(proposal) {
        Err(why) => return Ok(Err(shape_refusal(why))),
        Ok(None) => None,
        Ok(Some((leg, requested))) => {
            if let Some(why) = balancing_shape(proposal, leg) {
                return Ok(Err(shape_refusal(why)));
            }
            if proposal.legs.iter().any(|l| l.amount.mantissa != requested) {
                return Ok(Err(shape_refusal(
                    "the legs carry the requested amount the fa:balancing:v1 extension names"
                        .into(),
                )));
            }
            let target = &proposal.legs[usize::from(leg)];
            let account = rows
                .get(&target.account_ref)
                .ok_or_else(|| KernelError::Corrupt("balancing leg account row".into()))?;
            let admissible_amount = match account.limit {
                None => None,
                Some(limit) => {
                    if !matches!(account.unit_policy, UnitPolicy::Single(u) if u == target.amount.unit)
                    {
                        return Err(KernelError::Corrupt(format!(
                            "balancing leg unit {} differs from limited account `{}` declared unit",
                            target.amount.unit.0, account.code
                        )));
                    }
                    let cell_period = match limit.scope {
                        LimitScope::Lifetime => None,
                        LimitScope::Period => Some(period),
                    };
                    let cvid = cell_vid(account.vid, cell_period);
                    let row = txn
                        .vertex(db, cvid)?
                        .filter(|r| r.labels.contains(&label::LIMIT_CELL))
                        .ok_or_else(|| {
                            KernelError::Corrupt(format!(
                                "limited account `{}` has no limit cell; `fa verify availability` names it; nothing is admitted on it",
                                account.code
                            ))
                        })?;
                    let cell = LimitCell::decode_bound(&row, account.vid, cell_period)?;
                    let normal = if account.normal_balance == 0 {
                        Side::Debit
                    } else {
                        Side::Credit
                    };
                    match cell_effective_limit(&row, limit)? {
                        Some(effective_limit) => {
                            admissible(&cell, normal, &effective_limit, target.side)?
                        }
                        None => None,
                    }
                }
            };
            let moved = match admissible_amount {
                Some(a) if a > 0 => a.min(requested),
                _ => requested,
            };
            Some(
                proposal
                    .legs
                    .iter()
                    .map(|l| LegPayload {
                        amount: Amount::new(l.amount.unit, moved),
                        ..l.clone()
                    })
                    .collect::<Vec<_>>(),
            )
        }
    };
    // A staged chunk is invisible. Its limits are judged only when the
    // authenticated run is activated, over the whole counted movement.
    // Keep this after balancing validation: Migration never gains an
    // implicit amount-changing exception to its declared trial balance.
    if proposal.class == EntryClass::MIGRATION {
        return Ok(Ok(Judged {
            moves: Vec::new(),
            resolved_legs: None,
        }));
    }
    let legs = resolved_legs.as_deref().unwrap_or(&proposal.legs);
    let mut moves: Vec<((VId, Option<String>), Movement)> = Vec::new();
    let effects = legs.iter().map(|l| (l, false)).chain(
        hold.into_iter()
            .flat_map(|h| h.legs.iter())
            .map(|l| (l, true)),
    );
    for (leg, is_release) in effects {
        let account = match rows.entry(leg.account_ref) {
            MapEntry::Occupied(o) => o.into_mut(),
            MapEntry::Vacant(v) => {
                let row = txn.vertex(db, leg.account_ref)?.ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "the hold's account {:032x} is missing",
                        leg.account_ref.0
                    ))
                })?;
                v.insert(AccountRow::decode(&row)?)
            }
        };
        let Some(limit) = account.limit else {
            continue;
        };
        if !matches!(account.unit_policy, UnitPolicy::Single(u) if u == leg.amount.unit) {
            return Err(KernelError::Corrupt(format!(
                "limited account `{}` received leg in unit {}, which differs from its declared unit",
                account.code, leg.amount.unit.0
            )));
        }
        let cell_period = match (limit.scope, is_release) {
            (LimitScope::Lifetime, _) => None,
            (LimitScope::Period, false) => Some(period.to_string()),
            (LimitScope::Period, true) => Some(
                hold_period
                    .clone()
                    .ok_or_else(|| KernelError::Corrupt("released legs without a hold".into()))?,
            ),
        };
        let key = (leg.account_ref, cell_period);
        let at = match moves.iter().position(|(k, _)| *k == key) {
            Some(at) => at,
            None => {
                moves.push((key, Movement::default()));
                moves.len() - 1
            }
        };
        let m = &mut moves[at].1;
        if is_release {
            m.release(leg.side, leg.amount.mantissa)?;
        } else if proposal.class == EntryClass::PENDING {
            m.reserve(leg.side, leg.amount.mantissa)?;
        } else {
            m.post(leg.side, leg.amount.mantissa)?;
        }
    }
    let mut out = Vec::with_capacity(moves.len());
    for ((account_vid, cell_period), m) in &moves {
        let account = rows
            .get(account_vid)
            .ok_or_else(|| KernelError::Corrupt("judged account row".into()))?;
        match judge_movement(txn, db, book, account, cell_period.as_deref(), m)? {
            Ok(movement) => out.push(movement),
            Err(refusal) => return Ok(Err(refusal)),
        }
    }
    Ok(Ok(Judged {
        moves: out,
        resolved_legs,
    }))
}

/// Counted migration chunks become one movement per account/period at
/// Finalize. Retain only account rows and exact totals, not every decoded
/// chunk. The caller authenticates the run/chunk set and applies the same
/// inclusion predicate as the register fold before adding a chunk.
#[derive(Default)]
pub(crate) struct MigrationActivation {
    accounts: BTreeMap<VId, AccountRow>,
    movements: BTreeMap<(VId, Option<String>), Movement>,
    order: Vec<(VId, Option<String>)>,
}

impl MigrationActivation {
    pub(crate) fn add<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        txn: &WriteTxn,
        db: &Database<V>,
        book: &BookContext,
        chunk: &EntryPayload,
    ) -> Outcome<()> {
        if chunk.class != EntryClass::MIGRATION {
            return Err(KernelError::Corrupt(
                "migration activation contains a non-Migration entry".into(),
            ));
        }
        let period = period_code(book, chunk)?;
        for leg in &chunk.legs {
            let account = match self.accounts.entry(leg.account_ref) {
                MapEntry::Occupied(row) => row.into_mut(),
                MapEntry::Vacant(slot) => {
                    let row = txn.vertex(db, leg.account_ref)?.ok_or_else(|| {
                        KernelError::Corrupt("a migration activation account is missing".into())
                    })?;
                    slot.insert(AccountRow::decode(&row)?)
                }
            };
            let Some(limit) = account.limit else {
                continue;
            };
            let UnitPolicy::Single(unit) = account.unit_policy else {
                return Err(KernelError::Corrupt(
                    "a limited migration account has no single unit".into(),
                ));
            };
            if unit != leg.amount.unit || leg.amount.mantissa <= 0 {
                return Err(KernelError::Corrupt(
                    "a counted migration leg differs from its admitted account unit or amount"
                        .into(),
                ));
            }
            let cell_period = match limit.scope {
                LimitScope::Lifetime => None,
                LimitScope::Period => Some(period.clone()),
            };
            let key = (leg.account_ref, cell_period.clone());
            let movement = match self.movements.entry(key.clone()) {
                MapEntry::Occupied(row) => row.into_mut(),
                MapEntry::Vacant(slot) => {
                    self.order.push(key);
                    slot.insert(Movement::default())
                }
            };
            let posted = match leg.side {
                Side::Debit => &mut movement.posted_debits,
                Side::Credit => &mut movement.posted_credits,
            };
            let Some(total) = posted.checked_add(leg.amount.mantissa) else {
                return Ok(Err(refusal(
                    &Breach::Ceiling,
                    &account.code,
                    cell_period.as_deref(),
                    unit,
                    &book.units,
                )));
            };
            *posted = total;
        }
        Ok(Ok(()))
    }

    pub(crate) fn judge<V: asupersync::fs::Vfs + Clone>(
        self,
        txn: &WriteTxn,
        db: &Database<V>,
        book: &BookContext,
    ) -> Outcome<Vec<CellMove>> {
        let mut out = Vec::with_capacity(self.movements.len());
        // Preserve ordinary posting's first-appearance refusal order: the
        // authenticated chunk order, then each chunk's original leg order.
        for (account, period) in self.order {
            let row = self.accounts.get(&account).ok_or_else(|| {
                KernelError::Corrupt("a migration activation lost its account row".into())
            })?;
            let movement = self
                .movements
                .get(&(account, period.clone()))
                .ok_or_else(|| {
                    KernelError::Corrupt("a migration activation lost its movement".into())
                })?;
            match judge_movement(txn, db, book, row, period.as_deref(), movement)? {
                Ok(movement) => out.push(movement),
                Err(refusal) => return Ok(Err(refusal)),
            }
        }
        Ok(Ok(out))
    }
}

/// Ordinary entries and run activation use the same witnessed cell law.
/// One aggregate movement produces one generation CAS, including a
/// movement whose debit and credit totals cancel in net balance.
fn judge_movement<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    book: &BookContext,
    account: &AccountRow,
    period: Option<&str>,
    movement: &Movement,
) -> Outcome<CellMove> {
    let limit = account
        .limit
        .ok_or_else(|| KernelError::Corrupt("judged account has no limit".into()))?;
    let cvid = cell_vid(account.vid, period);
    crate::op_witness::record_point_read(1);
    if movement.posted_debits != 0
        || movement.posted_credits != 0
        || movement.reserved_debits != 0
        || movement.reserved_credits != 0
    {
        crate::op_witness::record_witness(1);
    }
    let row = txn
        .vertex(db, cvid)?
        .filter(|r| r.labels.contains(&label::LIMIT_CELL))
        .ok_or_else(|| {
            KernelError::Corrupt(format!(
                "limited account `{}` has no limit cell{}; `fa verify availability` names it; nothing is admitted on it",
                account.code,
                period.map_or_else(String::new, |p| format!(" for period `{p}`"))
            ))
        })?;
    let before = LimitCell::decode_bound(&row, account.vid, period)?;
    let effective_limit = cell_effective_limit(&row, limit)?.unwrap_or(BalanceLimit {
        lower: None,
        upper: None,
        scope: limit.scope,
    });
    let normal = if account.normal_balance == 0 {
        Side::Debit
    } else {
        Side::Credit
    };
    match apply(&before, normal, &effective_limit, movement)? {
        Ok(after) => Ok(Ok(CellMove {
            cell: cvid,
            before,
            after,
        })),
        Err(breach) => {
            let UnitPolicy::Single(unit) = account.unit_policy else {
                return Err(KernelError::Corrupt(format!(
                    "limited account `{}` has no single unit",
                    account.code
                )));
            };
            Ok(Err(refusal(
                &breach,
                &account.code,
                period,
                unit,
                &book.units,
            )))
        }
    }
}

/// The largest amount one leg on `side` may move against `cell` under
/// `limit` (plan §5.5 Balancing): `None` when that direction is unbounded,
/// else `Some(a)` with `a ≥ 0` (`0` = nothing available). An outflow is
/// bounded by `net − pending_out − lower`, an inflow by `upper − net −
/// pending_in`; saturation at the `i128` edges is exact for any request,
/// which is itself an `i128`.
pub fn admissible(
    cell: &LimitCell,
    normal: Side,
    limit: &BalanceLimit,
    side: Side,
) -> Result<Option<i128>, KernelError> {
    let (net, pending_out, pending_in) = cell.availability(normal)?;
    Ok(admissible_balancing_amount(
        net,
        pending_out,
        pending_in,
        normal,
        side,
        limit.lower,
        limit.upper,
    ))
}

/// What a balancing post moved (plan §5.5): the requested amount and the
/// amount actually recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balanced {
    pub posted: Posted,
    pub requested: i128,
    pub moved: i128,
}

fn balancing_shape(p: &EntryPayload, leg: u16) -> Option<String> {
    if !matches!(
        p.class,
        EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::PENDING
    ) {
        return Some(format!(
            "a balancing leg posts an Original, Adjusting, or Pending, not a {}",
            p.class.name().unwrap_or("?")
        ));
    }
    let [a, b] = p.legs.as_slice() else {
        return Some(format!(
            "a balancing entry has exactly two legs, not {}",
            p.legs.len()
        ));
    };
    if leg > 1 {
        return Some(format!("the balancing leg is 0 or 1, not {leg}"));
    }
    if a.amount.unit != b.amount.unit || a.amount.mantissa != b.amount.mantissa {
        return Some("the two legs carry one amount in one unit".into());
    }
    if a.amount.mantissa <= 0 {
        return Some("the requested amount is positive".into());
    }
    if a.side == b.side || a.account_ref == b.account_ref {
        return Some("one debit and one credit on two different accounts".into());
    }
    // A legal entity is a leg's balancing dimension (plan §5.2): the two
    // legs may name theirs, and the per-entity law then judges the request
    // (a request across entities is unbalanced per entity, FA-REF-001).
    if [a, b].iter().any(|l| {
        !l.settles.is_empty()
            || l.base_amount.is_some()
            || l.dimension_set
                .iter()
                .any(|(d, _)| *d != fa_model::LEGAL_ENTITY_DIMENSION)
    }) {
        return Some(
            "balancing legs carry no settles, base amount, or dimensions other than the legal entity"
                .into(),
        );
    }
    None
}

/// Preserve a two-leg request for saturating execution by the posting kernel
/// (plan §5.5). This pure constructor validates the request shape and records
/// its original amount and balancing leg without reading availability or
/// changing either amount. Direct posts, portable plans, and fixed-fork
/// scenarios can therefore use the same request identity; the real posting
/// transaction resolves `min(requested, admissible)` and judges every law.
/// Approvals must bind that resolved proposal, including this request
/// extension, rather than approving an amount that may never move.
pub fn balancing_proposal(mut proposal: EntryPayload, leg: u16) -> Result<EntryPayload, Refusal> {
    if let Some(why) = balancing_shape(&proposal, leg) {
        return Err(shape_refusal(why));
    }
    if proposal
        .extensions
        .iter()
        .any(|(tag, _)| *tag == BALANCING_EXTENSION)
    {
        return Err(shape_refusal(
            "the request already carries a fa:balancing:v1 extension".into(),
        ));
    }
    let requested = proposal.legs[0].amount.mantissa;
    proposal.schema_minor = proposal.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
    proposal
        .extensions
        .push((BALANCING_EXTENSION, balancing_bytes(leg, requested)));
    proposal.extensions.sort_by_key(|(tag, _)| *tag);
    Ok(proposal)
}

/// Resolve the amounts of a balancing proposal for approval without publishing
/// or manufacturing an executable plan. The retained proposal keeps the original
/// request extension but carries the exact currently available amounts. Approvals
/// bind that resolved proposal digest. A caller restoring the review must submit
/// [`request_form`] through the ordinary posting planner and compare its resolved
/// proposal digest with the reviewed digest before committing.
///
/// Current posting authority and whole-book scope are admitted before reading
/// accounting state. The same transaction witnesses the accounts and limit cells
/// used by [`judge`], then aborts without staging anything. Period admission,
/// evidence, approvals and every other posting law still run when planning the
/// restored request; this availability review supplies no exemption from them.
pub fn review_balancing<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    proposal: EntryPayload,
    capability: fa_policy::Capability,
) -> Outcome<EntryPayload> {
    if let Err(denial) = fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None) {
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    let req = PostRequest {
        proposal,
        approvals: Vec::new(),
        capability,
        plan_certificate: None,
    };
    if let Err(refusal) =
        crate::post::authorize_request(db, book, &req, crate::post::Admission::Plan)?
    {
        return Ok(Err(refusal));
    }
    let Some((leg, _)) = (match balancing_request(&req.proposal) {
        Ok(request) => request,
        Err(why) => return Ok(Err(shape_refusal(why))),
    }) else {
        return Ok(Err(shape_refusal(
            "a balancing review must name its original request and selected leg".into(),
        )));
    };
    if let Some(why) = balancing_shape(&req.proposal, leg) {
        return Ok(Err(shape_refusal(why)));
    }
    let periods = match book
        .calendar
        .fiscal_year_of(req.proposal.effective_date)
        .and_then(|fy| book.calendar.periods_for_year(fy))
    {
        Ok(periods) => periods,
        Err(error) => {
            return Ok(Err(Refusal::new(
                code::PERIOD_RESOLVE,
                exit::REFUSAL,
                format!(
                    "balancing review effective date is outside every fiscal year calendar `{}` defines: {error}",
                    book.calendar.id
                ),
                "plan §7.2 (a fiscal calendar generates the periods of the years it defines)",
                "review a date inside a fiscal year the calendar defines; `fa calendar show --json` describes it",
            )));
        }
    };
    let period = match resolve_period(
        &periods,
        req.proposal.effective_date,
        req.proposal
            .effective_period
            .as_ref()
            .map(|p| p.code.as_str()),
    ) {
        Ok(period) => period,
        Err(error) => {
            return Ok(Err(Refusal::new(
                code::PERIOD_RESOLVE,
                exit::REFUSAL,
                format!(
                    "balancing review effective date does not resolve to one period: {error:?}"
                ),
                "plan §7.3 (effective_period discriminator)",
                "name the intended effective_period when its date belongs to multiple periods",
            )));
        }
    };
    let txn = db.begin(&ctx.txn())?;
    let reviewed = (|| {
        if let Err(refusal) =
            crate::policy::capability_authority_witness(&txn, db, book, &req.capability)?
        {
            return Ok(Err(refusal));
        }
        let accounts = match crate::post::admit_accounts(
            db,
            book,
            req.proposal.class,
            req.proposal.effective_date,
            &req.proposal.legs,
            |vid| Ok(txn.vertex(db, vid)?),
        )? {
            Ok(accounts) => accounts,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let judged = match judge(&txn, db, book, &accounts, &req.proposal, &period.code, None)? {
            Ok(judged) => judged,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut resolved = req.proposal.clone();
        resolved.legs = judged.resolved_legs.ok_or_else(|| {
            KernelError::Corrupt("balancing review lost its resolved legs".into())
        })?;
        resolved.unit_totals = EntryPayload::fold_unit_totals(&resolved.legs)
            .map_err(|error| KernelError::Corrupt(format!("balancing review totals: {error:?}")))?;
        Ok(Ok(resolved))
    })();
    txn.abort();
    reviewed
}

/// Post a two-leg single-unit entry with leg `leg` balancing (plan §5.5,
/// TigerBeetle's `balancing_debit/credit`). The request — `leg` and the
/// requested amount `R` the two legs carry — is recorded as the entry's
/// `fa:balancing:v1` extension; the posting transaction resolves the legs to
/// `min(R, admissible)` from that leg's witnessed cell (its period cell for a
/// budget limit) and runs the full law on them, so the other leg's account
/// is judged too and nothing is silently exceeded. The identity binds the
/// request: a retry with the same key, `R`, and leg returns the recorded
/// outcome whatever availability is now; another `R` or leg is a conflict.
/// Approvals bind the resolved proposal: its actual leg amounts and the
/// original `fa:balancing:v1` request extension. A different resolved amount
/// requires a new approval before it can be committed.
/// A resident owner may retain its verified committed history in `carried`;
/// the balancing amount still comes from the current transaction's limit cell.
pub async fn post_balancing<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    mut req: PostRequest,
    leg: u16,
    carried: Option<&mut CarriedHistory>,
) -> Outcome<Balanced> {
    req.proposal = match balancing_proposal(req.proposal, leg) {
        Ok(proposal) => proposal,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let requested = req.proposal.legs[0].amount.mantissa;
    let posted = match post_admitted(db, ctx, book, req, Admission::Commit, carried).await? {
        Ok(posted) => posted,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let (entry, _) = read_entry(db, posted.entry_ref().vid)?
        .ok_or_else(|| KernelError::Corrupt("the posted entry is not readable".into()))?;
    let moved = entry
        .proposal
        .legs
        .get(usize::from(leg))
        .map(|l| l.amount.mantissa)
        .ok_or_else(|| KernelError::Corrupt("the posted balancing entry lost a leg".into()))?;
    Ok(Ok(Balanced {
        posted,
        requested,
        moved,
    }))
}

/// An amount in `unit` at its registered scale (`"1.00 USD"`), so a refusal
/// names amounts the caller can post as written. A unit the registry does
/// not hold cannot be rendered; it is named, never panicked on.
fn render(units: &UnitRegistry, unit: UnitId, v: i128) -> String {
    if units.get(unit).is_some() {
        Amount::new(unit, v).render(units)
    } else {
        format!("{v} (mantissa of unregistered unit {})", unit.0)
    }
}

/// The typed refusal for a breach on account `account`, whose limit is in
/// `unit`: what failed, the bound, the net, the reservations, and the fix
/// with the exact admissible amount — every amount rendered at the unit's
/// scale.
#[must_use]
pub fn refusal(
    breach: &Breach,
    account: &str,
    period: Option<&str>,
    unit: UnitId,
    units: &UnitRegistry,
) -> Refusal {
    let show = |v: i128| render(units, unit, v);
    let account = &match period {
        None => format!("`{account}`"),
        Some(p) => format!("`{account}` in period `{p}`"),
    };
    let show_flow = |v: u128| {
        i128::try_from(v).map_or_else(|_| "an amount beyond the i128 domain".to_string(), show)
    };
    match breach {
        Breach::Lower {
            bound,
            net,
            pending_out,
            outflow,
            after,
        } => {
            let available = outflow_room(*bound, *net, *pending_out);
            let fix = match available {
                a if a > 0 => format!(
                    "move at most {} out of {account} (net − reserved outflows − lower bound), fund it first, or release one of its holds with a Resolution(Voids); a pending inflow never finances an outflow",
                    show(a)
                ),
                _ => format!(
                    "nothing above the lower bound is available on {account}: fund it with a posted inflow first, or release one of its holds with a Resolution(Voids)"
                ),
            };
            Refusal::new(
                code::AVAILABILITY_LOWER,
                exit::REFUSAL,
                format!(
                    "account {account}: this entry moves {} out; net {} − reserved outflows {} − {} = {} is below the lower bound {}",
                    show_flow(*outflow),
                    show(*net),
                    show(*pending_out),
                    show_flow(*outflow),
                    after.map_or_else(|| "a value below the i128 domain".to_string(), show),
                    show(*bound)
                ),
                "plan §5.4 reserved availability (net − pending_out − x ≥ lower_bound; FA-INV-15 availability)",
                fix,
            )
        }
        Breach::Upper {
            bound,
            net,
            pending_in,
            inflow,
            after,
        } => {
            let room = inflow_room(*bound, *net, *pending_in);
            let fix = match room {
                r if r > 0 => format!(
                    "move at most {} into {account} (upper bound − net − reserved inflows), or release one of its pending inflows with a Resolution(Voids) first",
                    show(r)
                ),
                _ => format!(
                    "{account} has no room under its upper bound: post an outflow first, or release one of its pending inflows with a Resolution(Voids)"
                ),
            };
            Refusal::new(
                code::AVAILABILITY_UPPER,
                exit::REFUSAL,
                format!(
                    "account {account}: this entry moves {} in; net {} + reserved inflows {} + {} = {} is above the upper bound {}",
                    show_flow(*inflow),
                    show(*net),
                    show(*pending_in),
                    show_flow(*inflow),
                    after.map_or_else(|| "a value above the i128 domain".to_string(), show),
                    show(*bound)
                ),
                "plan §5.4 reserved availability (net + pending_in + x ≤ upper_bound; FA-INV-15 availability)",
                fix,
            )
        }
        Breach::Ceiling => Refusal::new(
            code::LIMIT_CEILING,
            exit::REFUSAL,
            format!(
                "account {account}: a posted or reserved total would leave the i128 register ceiling"
            ),
            "plan §6.1 (checked exact arithmetic; the register ceiling)",
            format!(
                "split {account}'s activity across accounts; no total beyond the ceiling is representable"
            ),
        ),
    }
}

// =============================================================================
// Dual-controlled AccountLimitChange control with history (plan §5.5, fa-r8zg.26)
// =============================================================================

/// Schema-control kind tag for [`AccountLimitChangeSpec`] (`fa-r8zg.26`).
pub const SCHEMA_CHANGE_ACCOUNT_LIMIT: u16 = 33;
/// How many approvals a limit change takes. Its rule in `sod_policy.toml` is
/// the chart installation's, which asks no one.
pub(crate) const LIMIT_CHANGE_APPROVALS: u8 = 1;
/// Payload magic for the durable observation & existing-breach finding vertex
/// staged atomically alongside each `AccountLimitChange` control (`fa-r8zg.26`).
pub const ACCOUNT_LIMIT_OBSERVATION_MAGIC: &[u8; 16] = b"FA-LIMIT-OBS-V1\0";
const ACCOUNT_LIMIT_OBSERVATION_VERSION: u16 = 1;
const MAX_EXISTING_BREACH_FINDINGS: usize = 4096;
const ACCOUNT_LIMIT_CHANGE_FORMAT: &[u8] = b"fa:account-limit-change:v1";
const MAX_LIMIT_CHANGE_REASON_BYTES: usize = 512;
const MAX_LIMIT_CHANGE_PERIOD_BYTES: usize = 64;

/// Deterministic vertex identity for the immutable availability-observation and
/// existing-breach finding record committed atomically with `control_entry`.
#[must_use]
pub fn limit_observation_vid(book: Id128, control_entry: VId) -> VId {
    let digest = domain_digest(
        b"fa:vid:account-limit-observation:v1",
        &[&book.0, &control_entry.0.to_le_bytes()],
    );
    VId(u128::from_le_bytes(
        digest[..16].try_into().expect("16-byte vid"),
    ))
}

/// Durable observation & existing-breach finding record persisted atomically
/// with every `AccountLimitChange` control so retries, history reads, and
/// verifiers recover the exact pre-change balance, holds, and breach findings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLimitObservation {
    pub control_entry: VId,
    pub account: VId,
    pub observed_net: i128,
    pub observed_pending_out: i128,
    pub observed_pending_in: i128,
    pub existing_breaches: Vec<ExistingBreachFinding>,
}

impl AccountLimitObservation {
    pub fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut w = Writer::new();
        w.fixed(ACCOUNT_LIMIT_OBSERVATION_MAGIC)
            .u16(ACCOUNT_LIMIT_OBSERVATION_VERSION)
            .u16(0)
            .u128(self.control_entry.0)
            .u128(self.account.0)
            .fixed(&self.observed_net.to_le_bytes())
            .fixed(&self.observed_pending_out.to_le_bytes())
            .fixed(&self.observed_pending_in.to_le_bytes());
        let len = u32::try_from(self.existing_breaches.len())
            .map_err(|_| KernelError::Corrupt("existing breach finding count overflow".into()))?;
        w.u32(len);
        for b in &self.existing_breaches {
            w.opt(b.period.as_ref(), |w, p| {
                w.str(p);
            })
            .fixed(&b.net.to_le_bytes())
            .fixed(&b.pending_out.to_le_bytes())
            .fixed(&b.pending_in.to_le_bytes())
            .opt(b.breached_lower.as_ref(), |w, v| {
                w.fixed(&v.to_le_bytes());
            })
            .opt(b.breached_upper.as_ref(), |w, v| {
                w.fixed(&v.to_le_bytes());
            });
        }
        Ok(w.finish()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(bytes);
        let bad = |e: fa_model::DecodeError| {
            KernelError::Corrupt(format!("account limit observation: {e}"))
        };
        if r.fixed::<16>("limit_obs.magic").map_err(bad)? != *ACCOUNT_LIMIT_OBSERVATION_MAGIC
            || r.u16("limit_obs.version").map_err(bad)? != ACCOUNT_LIMIT_OBSERVATION_VERSION
            || r.u16("limit_obs.flags").map_err(bad)? != 0
        {
            return Err(KernelError::Corrupt(
                "account limit observation header invalid".into(),
            ));
        }
        let control_entry = VId(r.u128("limit_obs.control_entry").map_err(bad)?);
        let account = VId(r.u128("limit_obs.account").map_err(bad)?);
        let observed_net = i128::from_le_bytes(r.fixed::<16>("limit_obs.net").map_err(bad)?);
        let observed_pending_out =
            i128::from_le_bytes(r.fixed::<16>("limit_obs.pending_out").map_err(bad)?);
        let observed_pending_in =
            i128::from_le_bytes(r.fixed::<16>("limit_obs.pending_in").map_err(bad)?);
        let len = usize::try_from(r.u32("limit_obs.breaches.len").map_err(bad)?)
            .map_err(|_| KernelError::Corrupt("limit_obs breaches count".into()))?;
        if len > MAX_EXISTING_BREACH_FINDINGS {
            return Err(KernelError::Corrupt(
                "limit_obs breaches count exceeds bound".into(),
            ));
        }
        let mut existing_breaches = Vec::with_capacity(len);
        for _ in 0..len {
            let period = if r.bool("limit_obs.breach.has_period").map_err(bad)? {
                Some(
                    r.str(MAX_LIMIT_CHANGE_PERIOD_BYTES, "limit_obs.breach.period")
                        .map_err(bad)?
                        .to_string(),
                )
            } else {
                None
            };
            let net = i128::from_le_bytes(r.fixed::<16>("limit_obs.breach.net").map_err(bad)?);
            let pending_out =
                i128::from_le_bytes(r.fixed::<16>("limit_obs.breach.pending_out").map_err(bad)?);
            let pending_in =
                i128::from_le_bytes(r.fixed::<16>("limit_obs.breach.pending_in").map_err(bad)?);
            let breached_lower = if r.bool("limit_obs.breach.has_lower").map_err(bad)? {
                Some(i128::from_le_bytes(
                    r.fixed::<16>("limit_obs.breach.lower").map_err(bad)?,
                ))
            } else {
                None
            };
            let breached_upper = if r.bool("limit_obs.breach.has_upper").map_err(bad)? {
                Some(i128::from_le_bytes(
                    r.fixed::<16>("limit_obs.breach.upper").map_err(bad)?,
                ))
            } else {
                None
            };
            existing_breaches.push(ExistingBreachFinding {
                period,
                net,
                pending_out,
                pending_in,
                breached_lower,
                breached_upper,
            });
        }
        r.finish().map_err(bad)?;
        Ok(Self {
            control_entry,
            account,
            observed_net,
            observed_pending_out,
            observed_pending_in,
            existing_breaches,
        })
    }
}

/// Read the durable [`AccountLimitObservation`] recorded for `control_entry` at `at`.
pub fn read_limit_observation_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: Id128,
    control_entry: VId,
    at: CommitSeq,
) -> Result<Option<AccountLimitObservation>, KernelError> {
    let vid = limit_observation_vid(book, control_entry);
    let Some(row) = db.vertex_at(vid, at)? else {
        return Ok(None);
    };
    if row.labels.as_slice() != [label::INTENT_OUTCOME] {
        return Err(KernelError::Corrupt(format!(
            "account limit observation {:032x} has wrong labels",
            vid.0
        )));
    }
    let Some(CanonicalScalar::Bytes(raw)) = prop(&row, property::FA_PAYLOAD) else {
        return Err(KernelError::Corrupt(format!(
            "account limit observation {:032x} missing bytes payload",
            vid.0
        )));
    };
    let obs = AccountLimitObservation::decode(raw.as_slice())?;
    if obs.control_entry != control_entry {
        return Err(KernelError::Corrupt(format!(
            "account limit observation {:032x} names wrong control entry",
            vid.0
        )));
    }
    Ok(Some(obs))
}

/// Canonical payload of an immutable `AccountLimitChange` control (`fa-r8zg.26`).
///
/// Kept independent of `LimitCell`'s encoding so the same control maps cleanly
/// onto substrate escrow domains when R-ESC lands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLimitChangeSpec {
    pub account: VId,
    /// The bounds currently in force on `account` (`None` when adding a limit).
    pub old_limit: Option<BalanceLimit>,
    /// The new bounds (`None` clears the limit).
    pub new_limit: Option<BalanceLimit>,
    /// For period-scoped limits, the first fiscal period from which the change
    /// applies; never alters a Closed or Locked period.
    pub effective_from_period: Option<String>,
    /// When true, permits tightening below current availability, recording an
    /// [`ExistingBreachFinding`] while blocking further movement in the
    /// breaching direction.
    pub allow_existing_breach: bool,
    /// Non-empty business reason for the limit change.
    pub reason: String,
}

fn encode_opt_limit(w: &mut Writer, lim: Option<&BalanceLimit>) {
    w.opt(lim, |w, l| {
        w.opt(l.lower.as_ref(), |w, &v| {
            w.fixed(&v.to_le_bytes());
        })
        .opt(l.upper.as_ref(), |w, &v| {
            w.fixed(&v.to_le_bytes());
        })
        .u8(match l.scope {
            LimitScope::Lifetime => 0,
            LimitScope::Period => 1,
        });
    });
}

fn decode_opt_limit(
    r: &mut Reader<'_>,
    label: &'static str,
) -> Result<Option<BalanceLimit>, KernelError> {
    let bad = |e: fa_model::DecodeError| KernelError::Corrupt(format!("account limit change: {e}"));
    let present = r.bool(label).map_err(bad)?;
    if !present {
        return Ok(None);
    }
    let has_lower = r.bool("limit.has_lower").map_err(bad)?;
    let lower = if has_lower {
        Some(i128::from_le_bytes(
            r.fixed::<16>("limit.lower").map_err(bad)?,
        ))
    } else {
        None
    };
    let has_upper = r.bool("limit.has_upper").map_err(bad)?;
    let upper = if has_upper {
        Some(i128::from_le_bytes(
            r.fixed::<16>("limit.upper").map_err(bad)?,
        ))
    } else {
        None
    };
    let scope = match r.u8("limit.scope").map_err(bad)? {
        0 => LimitScope::Lifetime,
        1 => LimitScope::Period,
        t => {
            return Err(KernelError::Corrupt(format!(
                "account limit change: invalid scope tag {t}"
            )));
        }
    };
    let limit = BalanceLimit {
        lower,
        upper,
        scope,
    };
    if !limit.is_well_formed() {
        return Err(KernelError::Corrupt(
            "account limit change: malformed BalanceLimit".into(),
        ));
    }
    Ok(Some(limit))
}

impl AccountLimitChangeSpec {
    pub fn encode(&self) -> Result<Vec<u8>, fa_model::EncodeError> {
        let mut w = Writer::new();
        w.fixed(ACCOUNT_LIMIT_CHANGE_FORMAT).u128(self.account.0);
        encode_opt_limit(&mut w, self.old_limit.as_ref());
        encode_opt_limit(&mut w, self.new_limit.as_ref());
        w.opt(self.effective_from_period.as_ref(), |w, p| {
            w.str(p);
        })
        .bool(self.allow_existing_breach)
        .str(&self.reason);
        w.finish()
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, KernelError> {
        let mut r = Reader::new(encoded);
        let bad =
            |e: fa_model::DecodeError| KernelError::Corrupt(format!("account limit change: {e}"));
        if r.fixed::<{ ACCOUNT_LIMIT_CHANGE_FORMAT.len() }>("account limit change format")
            .map_err(bad)?
            .as_slice()
            != ACCOUNT_LIMIT_CHANGE_FORMAT
        {
            return Err(KernelError::Corrupt(
                "unknown account limit change encoding".into(),
            ));
        }
        let account = VId(r.u128("limit_change.account").map_err(bad)?);
        let old_limit = decode_opt_limit(&mut r, "limit_change.has_old")?;
        let new_limit = decode_opt_limit(&mut r, "limit_change.has_new")?;
        let effective_from_period = if r.bool("limit_change.has_period").map_err(bad)? {
            Some(
                r.str(MAX_LIMIT_CHANGE_PERIOD_BYTES, "limit_change.period")
                    .map_err(bad)?
                    .to_string(),
            )
        } else {
            None
        };
        let allow_existing_breach = r.bool("limit_change.allow_existing_breach").map_err(bad)?;
        let reason = r
            .str(MAX_LIMIT_CHANGE_REASON_BYTES, "limit_change.reason")
            .map_err(bad)?
            .to_string();
        r.finish().map_err(bad)?;
        if reason.trim().is_empty() {
            return Err(KernelError::Corrupt(
                "account limit change: empty reason".into(),
            ));
        }
        Ok(Self {
            account,
            old_limit,
            new_limit,
            effective_from_period,
            allow_existing_breach,
            reason,
        })
    }
}

/// A recorded existing-balance breach admitted explicitly via
/// `allow_existing_breach = true` (`fa-r8zg.26`). Further movement in the
/// breaching direction remains refused by [`apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingBreachFinding {
    pub period: Option<String>,
    pub net: i128,
    pub pending_out: i128,
    pub pending_in: i128,
    pub breached_lower: Option<i128>,
    pub breached_upper: Option<i128>,
}

/// One historical `AccountLimitChange` control event folded from the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountLimitEvent {
    pub entry: EntryRef,
    pub recorded_at: CommitSeq,
    pub spec: AccountLimitChangeSpec,
    pub principal: VId,
    pub approvers: Vec<VId>,
    pub observed_net: i128,
    pub observed_pending_out: i128,
    pub observed_pending_in: i128,
    pub existing_breaches: Vec<ExistingBreachFinding>,
}

/// Outcome of committing (or replaying an idempotent retry of) an
/// `AccountLimitChange` control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitChangeRecorded {
    pub event: AccountLimitEvent,
    pub account_code: String,
    pub unit: UnitId,
    pub observed_net: i128,
    pub observed_pending_out: i128,
    pub observed_pending_in: i128,
    pub existing_breaches: Vec<ExistingBreachFinding>,
    pub already_recorded: bool,
}

impl LimitChangeRecorded {
    /// Structured audit log line (account, old and new bounds, balance, holds,
    /// approvers, sequence, decision) per `fa-r8zg.26`.
    #[must_use]
    pub fn log_line(&self, units: &UnitRegistry) -> String {
        let fmt_lim = |l: Option<BalanceLimit>| match l {
            None => "none".to_string(),
            Some(b) => format!(
                "({:?}, {}, {})",
                b.scope,
                b.lower
                    .map_or_else(|| "-inf".to_string(), |v| render(units, self.unit, v)),
                b.upper
                    .map_or_else(|| "+inf".to_string(), |v| render(units, self.unit, v)),
            ),
        };
        let approvers: Vec<String> = self
            .event
            .approvers
            .iter()
            .map(|v| format!("{:032x}", v.0))
            .collect();
        let decision = if self.already_recorded {
            "already_recorded"
        } else if !self.existing_breaches.is_empty() {
            "admitted_with_existing_breach_finding"
        } else {
            "admitted"
        };
        format!(
            "account_limit_change account={} old={} new={} net={} pending_out={} pending_in={} approvers=[{}] seq={} decision={}",
            self.account_code,
            fmt_lim(self.event.spec.old_limit),
            fmt_lim(self.event.spec.new_limit),
            render(units, self.unit, self.observed_net),
            render(units, self.unit, self.observed_pending_out),
            render(units, self.unit, self.observed_pending_in),
            approvers.join(","),
            self.event.recorded_at.0,
            decision,
        )
    }
}

/// Request parameters for changing an account's balance limit under dual control.
#[derive(Clone, Debug)]
pub struct AccountLimitChangeRequest<'a> {
    pub spec: AccountLimitChangeSpec,
    pub principal: VId,
    pub key: &'a [u8],
    pub description: Erasable<String>,
    pub evidence: Vec<EvidenceRef>,
    pub approvals: Vec<ApprovalRef>,
    pub capability: Capability,
}

/// Build the exact `SchemaControl` proposal for `spec` so approvers can compute
/// and sign/bind its [`limit_change_digest`] before submission.
pub fn limit_change_proposal(
    book: &BookContext,
    spec: &AccountLimitChangeSpec,
    principal: VId,
    key: &[u8],
    mut evidence: Vec<EvidenceRef>,
    description: Erasable<String>,
) -> Result<EntryPayload, KernelError> {
    evidence.sort();
    evidence.dedup();
    let mut proposal = schema_control_proposal(
        book,
        SCHEMA_CHANGE_ACCOUNT_LIMIT,
        spec.encode()?,
        principal,
        DateDay(0),
        key,
        description,
    );
    proposal.evidence = evidence;
    Ok(proposal)
}

/// The proposal digest every dual-control [`ApprovalRef`] must bind for `spec`.
pub fn limit_change_digest(proposal: &EntryPayload) -> Result<[u8; 32], KernelError> {
    Ok(proposal.proposal_digest()?)
}

fn decode_approval_principal(row: &VertexRow, vid: VId) -> Result<VId, KernelError> {
    if !row.labels.contains(&label::APPROVAL) {
        return Err(KernelError::Corrupt(format!(
            "cited approval {:032x} does not carry Approval label",
            vid.0
        )));
    }
    let bytes = row
        .props
        .iter()
        .find_map(|(k, v)| match (*k == property::FA_PAYLOAD, v) {
            (true, CanonicalScalar::Bytes(b)) => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| {
            KernelError::Corrupt(format!("cited approval {:032x} missing _fa_payload", vid.0))
        })?;
    let (approval, _) = Approval::decode_record(bytes).map_err(|e| KernelError::Model(e.into()))?;
    Ok(approval.principal)
}

fn resolve_approver_principals_in<V: asupersync::fs::Vfs + Clone>(
    txn: &WriteTxn,
    db: &Database<V>,
    approvals: &[ApprovalRef],
) -> Result<Vec<VId>, KernelError> {
    let mut principals = Vec::with_capacity(approvals.len());
    for cited in approvals {
        let row = txn.vertex(db, cited.approval_vid)?.ok_or_else(|| {
            KernelError::Corrupt(format!(
                "authorized approval {:032x} missing in txn",
                cited.approval_vid.0
            ))
        })?;
        let principal = decode_approval_principal(&row, cited.approval_vid)?;
        if !principals.contains(&principal) {
            principals.push(principal);
        }
    }
    Ok(principals)
}

fn resolve_approver_principals_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    approvals: &[ApprovalRef],
    at: CommitSeq,
) -> Result<Vec<VId>, KernelError> {
    let mut principals = Vec::with_capacity(approvals.len());
    for cited in approvals {
        let row = db.vertex_at(cited.approval_vid, at)?.ok_or_else(|| {
            KernelError::Corrupt(format!(
                "recorded approval {:032x} missing at seq {}",
                cited.approval_vid.0, at.0
            ))
        })?;
        let principal = decode_approval_principal(&row, cited.approval_vid)?;
        if !principals.contains(&principal) {
            principals.push(principal);
        }
    }
    Ok(principals)
}

fn format_opt_limit(units: &UnitRegistry, unit: UnitId, lim: Option<BalanceLimit>) -> String {
    match lim {
        None => "none".to_string(),
        Some(l) => format!(
            "{:?} [{}, {}]",
            l.scope,
            l.lower
                .map_or_else(|| "-inf".to_string(), |v| render(units, unit, v)),
            l.upper
                .map_or_else(|| "+inf".to_string(), |v| render(units, unit, v)),
        ),
    }
}

/// Partition of all fiscal periods existing at one `AccountLimitChange`
/// snapshot into:
/// - `earlier`: periods starting strictly before `effective_from_period`;
/// - `closed_from_or_after`: `Closed`/`Locked` periods starting on or after
///   `effective_from_period` (treated just like `earlier` so closed periods
///   never silently adopt new bounds or lose their cell);
/// - `active_targets`: open/soft-closed/future periods starting on or after
///   `effective_from_period` that take `new_limit`.
#[derive(Clone, Debug)]
pub struct LimitChangePeriods {
    pub earlier: Vec<PeriodRow>,
    pub closed_from_or_after: Vec<PeriodRow>,
    pub active_targets: Vec<PeriodRow>,
}

impl LimitChangePeriods {
    /// All periods preserved at their prior bound (or marked unbounded when
    /// attaching a new period scope): both earlier periods AND closed/locked
    /// periods starting on or after `effective_from_period`.
    pub fn preserved(&self) -> impl Iterator<Item = &PeriodRow> {
        self.earlier.iter().chain(self.closed_from_or_after.iter())
    }
}

/// Partition `all_periods` consistently for both `prepare_account_limit_change`
/// and the shared journal fold [`fold_limit_cells_at`].
#[must_use]
pub fn partition_limit_change_periods(
    all_periods: &[PeriodRow],
    effective_from_start: Option<DateDay>,
) -> LimitChangePeriods {
    let mut earlier = Vec::new();
    let mut closed_from_or_after = Vec::new();
    let mut active_targets = Vec::new();
    for p in all_periods {
        let is_closed = matches!(p.state, PeriodState::Closed | PeriodState::Locked);
        match effective_from_start {
            Some(from_start) if p.start < from_start => earlier.push(p.clone()),
            _ if is_closed => closed_from_or_after.push(p.clone()),
            _ => active_targets.push(p.clone()),
        }
    }
    LimitChangePeriods {
        earlier,
        closed_from_or_after,
        active_targets,
    }
}

/// One cell refolded from the immutable journal: its exact sums/generation and
/// its expected [`CellLimitState`] (inherited, pinned, unbounded, deactivated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldedCell {
    pub cell: LimitCell,
    pub state: CellLimitState,
}

/// Shared authoritative journal fold for reserved availability and
/// `AccountLimitChange` history (`fa-r8zg.26`).
///
/// Used identically by BOTH [`prepare_account_limit_change`] (when attaching a
/// limit or switching scopes) AND `fa_registers::verify_availability`, so
/// generation counters, pinned/unbounded/deactivated bounds, zero-duration
/// holds, and finalized migrations cannot diverge across arbitrary sequences of
/// clears, re-attachments, scope switches, period creations, and reopens.
pub fn fold_limit_cells_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    accounts: &BTreeMap<VId, Option<BalanceLimit>>,
    at: CommitSeq,
) -> Result<BTreeMap<(VId, Option<String>), FoldedCell>, KernelError> {
    if accounts.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = crate::op_witness::vertices_at(db, at)?;
    let mut entries: Vec<(VId, Entry, CommitSeq)> = Vec::new();
    for row in &rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, row, at)?;
        if entry.proposal.book_id != book.book_id || entry.proposal.branch_id != Id128::TRUNK {
            return Err(KernelError::Corrupt(
                "entry coordinate does not belong to this trunk book".into(),
            ));
        }
        entries.push((row.vid, entry, row.created_at));
    }

    // Determine each account's initial limit (before its first AccountLimitChange).
    let mut first_limit_change: BTreeMap<VId, (CommitSeq, VId, Option<BalanceLimit>)> =
        BTreeMap::new();
    for (vid, entry, seq) in &entries {
        if let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACCOUNT_LIMIT,
            canonical_bytes,
        }) = &entry.proposal.control
        {
            let spec = AccountLimitChangeSpec::decode(canonical_bytes)?;
            if !accounts.contains_key(&spec.account) {
                continue;
            }
            let replace = first_limit_change
                .get(&spec.account)
                .is_none_or(|(s, v, _)| (*seq, *vid) < (*s, *v));
            if replace {
                first_limit_change.insert(spec.account, (*seq, *vid, spec.old_limit));
            }
        }
    }

    // Which cells a limit change finds depends on whether the period or the
    // account came first. A row's `created_at` dates its last change (a close,
    // a reopening, the account's newest limit), so a row changed after the
    // first limit change is asked for its first version. An older row was
    // there before any of them.
    let first_change = first_limit_change.values().map(|(seq, _, _)| *seq).min();
    let born = |row: &VertexRow| -> Result<CommitSeq, KernelError> {
        if first_change.is_none_or(|change| row.created_at <= change) {
            return Ok(row.created_at);
        }
        crate::rows::first_visible_at(db, row.vid, at)?.ok_or_else(|| {
            KernelError::Corrupt(format!("{:032x} has no version at {}", row.vid.0, at.0))
        })
    };
    let mut account_births: BTreeMap<VId, CommitSeq> = BTreeMap::new();
    let mut period_births: Vec<(CommitSeq, PeriodRow)> = Vec::new();
    for row in &rows {
        if row.labels.contains(&label::ACCOUNT) && accounts.contains_key(&row.vid) {
            account_births.insert(row.vid, born(row)?);
        } else if row.labels.contains(&label::PERIOD) {
            period_births.push((born(row)?, PeriodRow::decode(row)?));
        }
    }
    period_births.sort_by_key(|(seq, p)| (*seq, p.start, p.ordinal));

    let mut current_limit: BTreeMap<VId, Option<BalanceLimit>> = BTreeMap::new();
    let mut cells: BTreeMap<(VId, Option<String>), FoldedCell> = BTreeMap::new();
    for (&acct, &final_limit) in accounts {
        let init = first_limit_change
            .get(&acct)
            .map(|(_, _, old)| *old)
            .unwrap_or(final_limit);
        current_limit.insert(acct, init);
        let acct_born = account_births.get(&acct).copied().unwrap_or(CommitSeq(0));
        let life_state = match init {
            Some(l) if l.scope == LimitScope::Lifetime => CellLimitState::Inherited(l),
            _ => CellLimitState::Deactivated,
        };
        cells.insert(
            (acct, None),
            FoldedCell {
                cell: LimitCell::default(),
                state: life_state,
            },
        );
        for (p_born, p) in &period_births {
            let p_state = if *p_born <= acct_born {
                match init {
                    Some(l) if l.scope == LimitScope::Period => CellLimitState::Inherited(l),
                    _ => CellLimitState::Deactivated,
                }
            } else {
                CellLimitState::Deactivated
            };
            cells.insert(
                (acct, Some(p.code.clone())),
                FoldedCell {
                    cell: LimitCell::default(),
                    state: p_state,
                },
            );
        }
    }

    // Each hold's one valid resolution, for zero-duration holds.
    let resolved_at = crate::rows::resolutions(&entries)?;

    // Collect visible migration chunks grouped by run_ref, tracking BOTH lifetime
    // and per-period movements for every tracked account.
    let mut migration_cache = BTreeMap::new();
    let mut migration_by_run: BTreeMap<VId, BTreeMap<(VId, Option<String>), Movement>> =
        BTreeMap::new();
    for (_, entry, _) in &entries {
        if entry.proposal.class != EntryClass::MIGRATION {
            continue;
        }
        if !crate::migration::visible_at(db, entry, at, &mut migration_cache)? {
            continue;
        }
        let EntryOrigin::Migration { run_ref, .. } = &entry.proposal.origin else {
            continue;
        };
        let mut entry_period_cache: Option<String> = None;
        for leg in &entry.proposal.legs {
            if !accounts.contains_key(&leg.account_ref) {
                continue;
            }
            let pcode = match &entry_period_cache {
                Some(p) => p.clone(),
                None => {
                    let p = period_code(book, &entry.proposal)?;
                    entry_period_cache = Some(p.clone());
                    p
                }
            };
            let run_moves = migration_by_run.entry(*run_ref).or_default();
            run_moves
                .entry((leg.account_ref, None))
                .or_default()
                .post(leg.side, leg.amount.mantissa)?;
            run_moves
                .entry((leg.account_ref, Some(pcode)))
                .or_default()
                .post(leg.side, leg.amount.mantissa)?;
        }
    }

    let by_id: BTreeMap<VId, (&Entry, CommitSeq)> =
        entries.iter().map(|(v, e, s)| (*v, (e, *s))).collect();
    let mut ordered: Vec<&(VId, Entry, CommitSeq)> = entries.iter().collect();
    ordered.sort_by_key(|(v, e, s)| (*s, e.proposal.class != EntryClass::RESOLUTION, *v));

    let apply_cell_movement =
        |slot: &mut LimitCell, m: &Movement, zero_duration: bool| -> Result<(), KernelError> {
            slot.debits_posted = slot
                .debits_posted
                .checked_add(m.posted_debits)
                .ok_or_else(|| KernelError::Corrupt("account cell fold overflow".into()))?;
            slot.credits_posted = slot
                .credits_posted
                .checked_add(m.posted_credits)
                .ok_or_else(|| KernelError::Corrupt("account cell fold overflow".into()))?;
            if !zero_duration {
                slot.debits_pending = slot
                    .debits_pending
                    .checked_add(m.reserved_debits)
                    .and_then(|v| v.checked_sub(m.released_debits))
                    .filter(|&v| v >= 0)
                    .ok_or_else(|| {
                        KernelError::Corrupt("account cell fold pending underflow".into())
                    })?;
                slot.credits_pending = slot
                    .credits_pending
                    .checked_add(m.reserved_credits)
                    .and_then(|v| v.checked_sub(m.released_credits))
                    .filter(|&v| v >= 0)
                    .ok_or_else(|| {
                        KernelError::Corrupt("account cell fold pending underflow".into())
                    })?;
            }
            slot.generation = slot.generation.checked_add(1).ok_or_else(|| {
                KernelError::Corrupt("account cell fold generation overflow".into())
            })?;
            Ok(())
        };
    let apply_movements = |cells: &mut BTreeMap<(VId, Option<String>), FoldedCell>,
                           moves: BTreeMap<(VId, Option<String>), Movement>,
                           zero_duration: bool|
     -> Result<(), KernelError> {
        for (key, movement) in moves {
            if let Some(slot) = cells.get_mut(&key) {
                apply_cell_movement(&mut slot.cell, &movement, zero_duration)?;
            } else if accounts
                .get(&key.0)
                .copied()
                .flatten()
                .is_some_and(|limit| limit.scope == LimitScope::Period)
            {
                return Err(KernelError::Corrupt(format!(
                    "account {:032x} moved in period {:?}, which has no expected cell",
                    key.0.0, key.1
                )));
            }
        }
        Ok(())
    };

    // Helper to apply any period births with `p_born <= up_to` so newly created
    // periods inherit the account's active Period limit at the moment they are born.
    let mut next_period_birth = 0usize;
    let apply_period_births_up_to =
        |up_to: CommitSeq,
         next_idx: &mut usize,
         current_limit: &BTreeMap<VId, Option<BalanceLimit>>,
         cells: &mut BTreeMap<(VId, Option<String>), FoldedCell>| {
            while *next_idx < period_births.len() && period_births[*next_idx].0 <= up_to {
                let (p_born, ref p) = period_births[*next_idx];
                for (&acct, &cur_lim) in current_limit {
                    let acct_born = account_births.get(&acct).copied().unwrap_or(CommitSeq(0));
                    if p_born > acct_born
                        && let Some(lim) = cur_lim
                        && lim.scope == LimitScope::Period
                        && let Some(slot) = cells.get_mut(&(acct, Some(p.code.clone())))
                    {
                        slot.state = CellLimitState::Inherited(lim);
                    }
                }
                *next_idx += 1;
            }
        };

    for (vid, entry, recorded_at) in ordered {
        let p = &entry.proposal;
        let before_seq = CommitSeq(recorded_at.0.saturating_sub(1));
        apply_period_births_up_to(
            before_seq,
            &mut next_period_birth,
            &current_limit,
            &mut cells,
        );

        if let Some(ControlPayload::MigrationControl {
            run_ref,
            kind: crate::migration::kind::FINALIZE,
            ..
        }) = &p.control
            && let Some(moves) = migration_by_run.remove(run_ref)
        {
            apply_movements(&mut cells, moves, false)?;
            continue;
        }

        if let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACCOUNT_LIMIT,
            canonical_bytes,
        }) = &p.control
        {
            let spec = AccountLimitChangeSpec::decode(canonical_bytes)?;
            if !accounts.contains_key(&spec.account) {
                continue;
            }
            let old_scope = spec.old_limit.map(|l| l.scope);
            let new_scope = spec.new_limit.map(|l| l.scope);
            let scope_changed = old_scope.is_some() && old_scope != new_scope;

            let periods_then: Vec<PeriodRow> = if old_scope == Some(LimitScope::Period)
                || new_scope == Some(LimitScope::Period)
                || spec.effective_from_period.is_some()
            {
                let mut ps: Vec<PeriodRow> = crate::op_witness::vertices_at(db, before_seq)?
                    .into_iter()
                    .filter(|v| v.labels.contains(&label::PERIOD))
                    .map(|v| PeriodRow::decode(&v))
                    .collect::<Result<Vec<_>, _>>()?;
                ps.sort_by_key(|pr| (pr.start, pr.ordinal));
                ps
            } else {
                Vec::new()
            };
            let from_start = spec.effective_from_period.as_ref().and_then(|code| {
                periods_then
                    .iter()
                    .find(|pr| pr.code == *code)
                    .map(|pr| pr.start)
            });
            let partitioned = partition_limit_change_periods(&periods_then, from_start);

            // Step A: Deactivate outgoing scope cells and bump their generation.
            if scope_changed {
                let outgoing: Vec<Option<String>> = match old_scope {
                    Some(LimitScope::Lifetime) => vec![None],
                    Some(LimitScope::Period) => periods_then
                        .iter()
                        .map(|pr| Some(pr.code.clone()))
                        .collect(),
                    None => Vec::new(),
                };
                for out_p in outgoing {
                    if let Some(slot) = cells.get_mut(&(spec.account, out_p)) {
                        slot.cell.generation =
                            slot.cell.generation.checked_add(1).ok_or_else(|| {
                                KernelError::Corrupt("limit cell fold generation overflow".into())
                            })?;
                        slot.state = CellLimitState::Deactivated;
                    }
                }
            }

            // Step B: Preserve earlier AND closed/locked >= effective_from periods.
            if new_scope == Some(LimitScope::Period) {
                for ep in partitioned.preserved() {
                    if let Some(slot) = cells.get_mut(&(spec.account, Some(ep.code.clone()))) {
                        if old_scope == Some(LimitScope::Period) {
                            if let CellLimitState::Inherited(old_lim) = slot.state {
                                slot.state = CellLimitState::Pinned(old_lim);
                                slot.cell.generation =
                                    slot.cell.generation.checked_add(1).ok_or_else(|| {
                                        KernelError::Corrupt(
                                            "limit cell fold generation overflow".into(),
                                        )
                                    })?;
                            }
                        } else {
                            slot.state = CellLimitState::Unbounded;
                            slot.cell.generation =
                                slot.cell.generation.checked_add(1).ok_or_else(|| {
                                    KernelError::Corrupt(
                                        "limit cell fold generation overflow".into(),
                                    )
                                })?;
                        }
                    }
                }
            }

            // Step C: Activate/update target cells under `new_limit`.
            if let Some(new_lim) = spec.new_limit {
                let targets: Vec<Option<String>> = match new_lim.scope {
                    LimitScope::Lifetime => vec![None],
                    LimitScope::Period => partitioned
                        .active_targets
                        .iter()
                        .map(|pr| Some(pr.code.clone()))
                        .collect(),
                };
                for target_p in targets {
                    if let Some(slot) = cells.get_mut(&(spec.account, target_p)) {
                        slot.state = CellLimitState::Inherited(new_lim);
                        slot.cell.generation =
                            slot.cell.generation.checked_add(1).ok_or_else(|| {
                                KernelError::Corrupt("limit cell fold generation overflow".into())
                            })?;
                    }
                }
            }

            current_limit.insert(spec.account, spec.new_limit);
            continue;
        }

        if p.class.is_control() || p.class == EntryClass::MIGRATION {
            continue;
        }

        let mut moves: BTreeMap<(VId, Option<String>), Movement> = BTreeMap::new();
        let mut zero_duration = false;
        let mut entry_period_cache: Option<String> = None;
        let mut get_entry_period = || -> Result<String, KernelError> {
            match &entry_period_cache {
                Some(code) => Ok(code.clone()),
                None => {
                    let code = period_code(book, p)?;
                    entry_period_cache = Some(code.clone());
                    Ok(code)
                }
            }
        };

        match p.class {
            EntryClass::PENDING => {
                zero_duration = resolved_at.get(vid) == Some(recorded_at);
                for leg in &p.legs {
                    if !accounts.contains_key(&leg.account_ref) {
                        continue;
                    }
                    let pcode = get_entry_period()?;
                    moves
                        .entry((leg.account_ref, None))
                        .or_default()
                        .reserve(leg.side, leg.amount.mantissa)?;
                    moves
                        .entry((leg.account_ref, Some(pcode)))
                        .or_default()
                        .reserve(leg.side, leg.amount.mantissa)?;
                }
            }
            EntryClass::RESOLUTION => {
                let target = p
                    .pending
                    .as_ref()
                    .and_then(|x| x.resolution_of)
                    .ok_or_else(|| {
                        KernelError::Corrupt("resolution has no pending target".into())
                    })?;
                let (hold, held_at) = by_id
                    .get(&target.vid)
                    .ok_or_else(|| KernelError::Corrupt("resolution target is missing".into()))?;
                zero_duration = held_at == recorded_at;
                let mut hold_period_cache: Option<String> = None;
                for leg in &hold.proposal.legs {
                    if !accounts.contains_key(&leg.account_ref) {
                        continue;
                    }
                    let hp = match &hold_period_cache {
                        Some(code) => code.clone(),
                        None => {
                            let code = period_code(book, &hold.proposal)?;
                            hold_period_cache = Some(code.clone());
                            code
                        }
                    };
                    moves
                        .entry((leg.account_ref, None))
                        .or_default()
                        .release(leg.side, leg.amount.mantissa)?;
                    moves
                        .entry((leg.account_ref, Some(hp)))
                        .or_default()
                        .release(leg.side, leg.amount.mantissa)?;
                }
                for leg in &p.legs {
                    if !accounts.contains_key(&leg.account_ref) {
                        continue;
                    }
                    let pcode = get_entry_period()?;
                    moves
                        .entry((leg.account_ref, None))
                        .or_default()
                        .post(leg.side, leg.amount.mantissa)?;
                    moves
                        .entry((leg.account_ref, Some(pcode)))
                        .or_default()
                        .post(leg.side, leg.amount.mantissa)?;
                }
            }
            _ => {
                for leg in &p.legs {
                    if !accounts.contains_key(&leg.account_ref) {
                        continue;
                    }
                    let pcode = get_entry_period()?;
                    moves
                        .entry((leg.account_ref, None))
                        .or_default()
                        .post(leg.side, leg.amount.mantissa)?;
                    moves
                        .entry((leg.account_ref, Some(pcode)))
                        .or_default()
                        .post(leg.side, leg.amount.mantissa)?;
                }
            }
        }
        apply_movements(&mut cells, moves, zero_duration)?;
    }
    if !migration_by_run.is_empty() {
        return Err(KernelError::Corrupt(
            "visible migration chunk lacks a later finalization".into(),
        ));
    }
    apply_period_births_up_to(at, &mut next_period_birth, &current_limit, &mut cells);
    Ok(cells)
}

/// A prepared, staged, uncommitted `AccountLimitChange` transaction holding its
/// point-read witnesses and `LimitCell` CAS until [`Self::commit`] publishes it.
pub struct PreparedAccountLimitChange {
    txn: WriteTxn,
    entry_ref: EntryRef,
    spec: AccountLimitChangeSpec,
    principal: VId,
    approvers: Vec<VId>,
    account_code: String,
    unit: UnitId,
    observed_period: Option<String>,
    observed_net: i128,
    observed_pending_out: i128,
    observed_pending_in: i128,
    existing_breaches: Vec<ExistingBreachFinding>,
    capability: Capability,
    refresh_from_journal: bool,
}

impl PreparedAccountLimitChange {
    #[must_use]
    pub fn basis(&self) -> CommitSeq {
        self.txn.basis()
    }

    pub fn abort(self) {
        self.txn.abort();
    }

    pub async fn commit<V: asupersync::fs::Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
    ) -> Outcome<LimitChangeRecorded> {
        let Self {
            mut txn,
            entry_ref,
            spec,
            principal,
            approvers,
            account_code,
            unit,
            observed_period: _,
            observed_net,
            observed_pending_out,
            observed_pending_in,
            existing_breaches,
            capability,
            refresh_from_journal,
        } = self;
        if refresh_from_journal
            && let Err(refusal) = crate::post::check_aggregate_basis(txn.basis(), db.frontier()?)
        {
            txn.abort();
            return Ok(Err(refusal));
        }
        if let Err(denial) = fa_policy::current(&capability, db.frontier()?) {
            txn.abort();
            return Ok(Err(crate::policy::refusal(&denial)));
        }
        match txn.commit(db, &ctx.commit()).await {
            Ok(recorded_at) => Ok(Ok(LimitChangeRecorded {
                event: AccountLimitEvent {
                    entry: entry_ref,
                    recorded_at,
                    spec,
                    principal,
                    approvers,
                    observed_net,
                    observed_pending_out,
                    observed_pending_in,
                    existing_breaches: existing_breaches.clone(),
                },
                account_code,
                unit,
                observed_net,
                observed_pending_out,
                observed_pending_in,
                existing_breaches,
                already_recorded: false,
            })),
            Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!(
                        "a concurrent commit invalidated a limit-change witness on `{account_code}`: {detail}"
                    ),
                    "FG-LAW-FCW-01 (first committer wins; fa-r8zg.26)",
                    "re-plan the account limit change against the current frontier",
                )))
            }
            Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
                Ok(Err(Refusal::new(
                    code::CONFLICT,
                    exit::CONFLICT,
                    format!(
                        "a concurrent post or limit change modified the LimitCell of `{account_code}` before this change committed"
                    ),
                    "FG-LAW-FCW-01 (first committer wins; fa-r8zg.26)",
                    "re-plan the account limit change against the current frontier",
                )))
            }
            Err(WriteTxnError::Write(
                fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
            )) => Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "an account limit change collided on a derived identity",
                "FA-INV-09",
                "inspect the recorded limit change and retry with its original key or a new key",
            ))),
            Err(error) => Err(error.into()),
        }
    }
}

/// Result of [`prepare_account_limit_change`].
pub enum LimitChangePreparation {
    Prepared(Box<PreparedAccountLimitChange>),
    AlreadyRecorded(Box<LimitChangeRecorded>),
}

/// What an `AccountLimitChange` meets in the book before anyone approves it
/// (`fa-r8zg.26`). It carries no transaction and cannot be committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitChangePreview {
    pub basis: CommitSeq,
    pub account_code: String,
    pub unit: UnitId,
    /// The fiscal period the observation is about; `None` for the account's
    /// whole history.
    pub observed_period: Option<String>,
    pub observed_net: i128,
    pub observed_pending_out: i128,
    pub observed_pending_in: i128,
    /// Bounds the balance already breaks. Empty unless the change states
    /// `allow_existing_breach`; without it such a change is refused here.
    pub existing_breaches: Vec<ExistingBreachFinding>,
}

/// Judge `req` at the current head exactly as [`prepare_account_limit_change`]
/// does, except for its approvals, and stage nothing. A change the book would
/// refuse is refused here, before anyone is asked to sign it.
pub fn preview_account_limit_change<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: AccountLimitChangeRequest<'_>,
) -> Outcome<LimitChangePreview> {
    let prepared = match prepare_limit_change(db, ctx, book, req, false)? {
        Ok(LimitChangePreparation::Prepared(prepared)) => prepared,
        Ok(LimitChangePreparation::AlreadyRecorded(recorded)) => {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                format!(
                    "this key already recorded this limit change of `{}` at sequence {}",
                    recorded.account_code, recorded.event.recorded_at.0
                ),
                "FA-INV-09",
                format!(
                    "read it with `fa chart limit show {}`; use a new --key for another change",
                    recorded.account_code
                ),
            )));
        }
        Err(refusal) => return Ok(Err(refusal)),
    };
    let preview = LimitChangePreview {
        basis: prepared.basis(),
        account_code: prepared.account_code.clone(),
        unit: prepared.unit,
        observed_period: prepared.observed_period.clone(),
        observed_net: prepared.observed_net,
        observed_pending_out: prepared.observed_pending_out,
        observed_pending_in: prepared.observed_pending_in,
        existing_breaches: prepared.existing_breaches.clone(),
    };
    prepared.abort();
    Ok(Ok(preview))
}

/// Prepare and stage an `AccountLimitChange` control inside a serializable
/// `WriteTxn` without committing yet, so callers (and concurrency tests) can
/// inspect or interleave the transaction against concurrent posts.
pub fn prepare_account_limit_change<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: AccountLimitChangeRequest<'_>,
) -> Outcome<LimitChangePreparation> {
    prepare_limit_change(db, ctx, book, req, true)
}

/// `judge_approvals` is false only for [`preview_account_limit_change`], which
/// aborts what it gets.
fn prepare_limit_change<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: AccountLimitChangeRequest<'_>,
    judge_approvals: bool,
) -> Outcome<LimitChangePreparation> {
    if let Some(refusal) = admit_schema_change(db, book, req.principal, &req.capability)? {
        return Ok(Err(refusal));
    }
    if req.spec.reason.trim().is_empty() || req.spec.reason.len() > MAX_LIMIT_CHANGE_REASON_BYTES {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "account limit change requires a non-empty reason (<= 512 bytes)",
            "plan §5.5 (AccountLimitChange; fa-r8zg.26)",
            "supply --reason explaining the limit change",
        )));
    }
    if req.spec.old_limit == req.spec.new_limit {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "old_limit and new_limit are identical; nothing to change",
            "plan §5.5 (AccountLimitChange; fa-r8zg.26)",
            "state different bounds, or remove the limit with `fa chart limit clear`",
        )));
    }
    if let Some(new_lim) = req.spec.new_limit
        && !new_lim.is_well_formed()
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "new balance limit must specify at least one bound with lower <= upper",
            "plan §5.5 (BalanceLimit well-formedness)",
            "set lower <= upper with at least one bound, or pass None to clear",
        )));
    }
    if req
        .spec
        .new_limit
        .is_some_and(|l| l.scope == LimitScope::Period)
        && req.spec.effective_from_period.is_none()
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a period-scoped limit change must state effective_from_period",
            "plan §5.5 (period-scoped limits never alter closed periods; fa-r8zg.26)",
            "name an open or future fiscal period with --from-period",
        )));
    }
    if req
        .spec
        .new_limit
        .is_some_and(|l| l.scope == LimitScope::Lifetime)
        && req.spec.effective_from_period.is_some()
    {
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            "a lifetime-scoped limit applies across the account's full history and cannot carry effective_from_period",
            "plan §5.5 (AccountLimitChange; fa-r8zg.26)",
            "omit --from-period for a lifetime limit, or choose --scope period",
        )));
    }

    let proposal = limit_change_proposal(
        book,
        &req.spec,
        req.principal,
        req.key,
        req.evidence.clone(),
        req.description,
    )?;
    let proposal_digest = proposal.proposal_digest()?;
    let entry = proposal.clone().seal(req.approvals.clone(), None)?;
    let evid = entry_vid(book.book_id, &req.principal.0.to_le_bytes(), req.key);

    if let Err(refusal) = crate::policy::capability_admitted(db, book, &req.capability)? {
        return Ok(Err(refusal));
    }

    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, &req.capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, req.principal, req.key, evid)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // Idempotency retry check.
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, proposal.class) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        if stored.proposal_digest != entry.proposal_digest {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different account limit change",
                "FA-INV-09",
                "retry the original limit change or use a new idempotency key",
            )));
        }
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACCOUNT_LIMIT,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Err(KernelError::Corrupt(
                "retried limit-change key records another control".into(),
            ));
        };
        let stored_spec = AccountLimitChangeSpec::decode(canonical_bytes)?;
        let acct_row = db
            .vertex(stored_spec.account)?
            .ok_or_else(|| KernelError::Corrupt("limit-change account missing".into()))?;
        let acct = AccountRow::decode(&acct_row)?;
        let UnitPolicy::Single(unit) = acct.unit_policy else {
            return Err(KernelError::Corrupt(
                "limited account has no single unit".into(),
            ));
        };
        let obs = read_limit_observation_at(db, book.book_id, evid, row.created_at)?.ok_or_else(
            || {
                KernelError::Corrupt(
                    "recorded account limit change is missing its observation record".into(),
                )
            },
        )?;
        return Ok(Ok(LimitChangePreparation::AlreadyRecorded(Box::new(
            LimitChangeRecorded {
                event: AccountLimitEvent {
                    entry: stored.entry_ref(evid),
                    recorded_at: row.created_at,
                    spec: stored_spec,
                    principal: stored.proposal.principal_ref,
                    approvers: resolve_approver_principals_at(
                        db,
                        &stored.approvals,
                        row.created_at,
                    )?,
                    observed_net: obs.observed_net,
                    observed_pending_out: obs.observed_pending_out,
                    observed_pending_in: obs.observed_pending_in,
                    existing_breaches: obs.existing_breaches.clone(),
                },
                account_code: acct.code,
                unit,
                observed_net: obs.observed_net,
                observed_pending_out: obs.observed_pending_out,
                observed_pending_in: obs.observed_pending_in,
                existing_breaches: obs.existing_breaches,
                already_recorded: true,
            },
        ))));
    }
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }

    // Dual control (plan §5.5, §14.3, §14.5; fa-r8zg.26, fa-z46b):
    // enforce the shared SoD and signed-approval gate inside this serializable
    // transaction, requiring at least one independent Human approver distinct
    // from the author with a recorded, verified signing key.
    let sod_key = fa_policy::sod::control_key("SchemaControl", None, "ChartInstall");
    let preparer = Party::for_capability(proposal.principal_ref, &req.capability);
    if judge_approvals
        && let Err(refusal) = crate::policy::authorize_approvals(
            &txn,
            db,
            book,
            &req.approvals,
            &proposal_digest,
            epoch,
            &sod_key,
            LIMIT_CHANGE_APPROVALS,
            preparer,
        )?
    {
        txn.abort();
        return Ok(Err(refusal));
    }
    let approvers = resolve_approver_principals_in(&txn, db, &req.approvals)?;

    // Validate cited evidence documents if any were attached.
    let ev_policy = EvidencePolicy::embedded().map_err(|e| KernelError::Corrupt(e.to_string()))?;
    let resolved_evidence =
        match crate::evidence::resolve_evidence(&txn, db, &ev_policy, &proposal)? {
            Ok(res) => res,
            Err(refusal) => {
                txn.abort();
                return Ok(Err(refusal));
            }
        };

    // Witness the Account vertex and verify its current bounds equal `spec.old_limit`.
    let Some(acct_vertex) = txn.vertex(db, req.spec.account)? else {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::UNKNOWN_ACCOUNT,
            exit::REFUSAL,
            "the account does not exist",
            "plan §4.3 (chart of accounts)",
            "name an existing leaf account (`fa chart list`)",
        )));
    };
    if !acct_vertex.labels.contains(&label::ACCOUNT) {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::UNKNOWN_ACCOUNT,
            exit::REFUSAL,
            "the reference does not name an Account",
            "plan §4.3 (chart of accounts)",
            "name an existing leaf account",
        )));
    }
    let acct = AccountRow::decode(&acct_vertex)?;
    if !acct.is_leaf {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::NOT_A_LEAF,
            exit::REFUSAL,
            format!(
                "account `{}` is a summary; limits apply only to posting leaves",
                acct.code
            ),
            "plan §5.5 (balance limits)",
            "target a posting leaf account",
        )));
    }
    let UnitPolicy::Single(unit) = acct.unit_policy else {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::UNIT_POLICY,
            exit::REFUSAL,
            format!(
                "account `{}` is not single-unit; balance limits require a single registered unit",
                acct.code
            ),
            "plan §5.5 (balance limits require single-unit accounts)",
            "apply balance limits only to single-unit posting leaves",
        )));
    };
    if acct.limit != req.spec.old_limit {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "account `{}` current limit is {}, which does not match stated old_limit {}",
                acct.code,
                format_opt_limit(&book.units, unit, acct.limit),
                format_opt_limit(&book.units, unit, req.spec.old_limit),
            ),
            "plan §5.5 (AccountLimitChange stale or mismatched old bounds; fa-r8zg.26)",
            "re-read the account's current limit (`fa chart show`) and re-approve with the actual old bounds",
        )));
    }
    // Bounds are stated in the account's normal side: an approval given before
    // that side was corrected was given for the opposite direction.
    if req.spec.new_limit.is_some()
        && !req.approvals.is_empty()
        && let Some(turned) = crate::chart::last_side_correction(db, book, &acct.code, txn.basis())?
    {
        for cited in &req.approvals {
            let approval = txn
                .vertex(db, cited.approval_vid)?
                .ok_or_else(|| KernelError::Corrupt("an authorized approval is absent".into()))?;
            if approval.created_at < turned {
                txn.abort();
                return Ok(Err(Refusal::new(
                    code::PLAN_INVALIDATED,
                    exit::CONFLICT,
                    format!(
                        "the normal side of account `{}` was corrected after this limit was approved, so its bounds now mean the opposite",
                        acct.code
                    ),
                    "plan §4.3 / §5.5 (bounds are stated in the account's normal side)",
                    format!(
                        "state the bounds in the side the account has now, in a new review, and have that one approved: `fa chart limit set {} --lower <amount> --reason <text> --review-out <file>`",
                        crate::refusal::command_word(&acct.code)
                    ),
                )));
            }
        }
    }

    let old_scope = req.spec.old_limit.map(|l| l.scope);
    let new_scope = req.spec.new_limit.map(|l| l.scope);
    let scope_changed = old_scope.is_some() && old_scope != new_scope;

    let all_periods: Vec<PeriodRow> = if old_scope == Some(LimitScope::Period)
        || new_scope == Some(LimitScope::Period)
        || req.spec.effective_from_period.is_some()
    {
        let mut ps: Vec<PeriodRow> = crate::op_witness::vertices_at(db, txn.basis())?
            .into_iter()
            .filter(|v| v.labels.contains(&label::PERIOD))
            .map(|v| PeriodRow::decode(&v))
            .collect::<Result<Vec<_>, _>>()?;
        ps.sort_by_key(|p| (p.start, p.ordinal));
        ps
    } else {
        Vec::new()
    };

    // Validate `effective_from_period` if provided: refuse unknown or Closed/Locked periods!
    // Partition ALL periods exhaustively into `earlier`, `closed_from_or_after`, and `active_targets`.
    let effective_from_start = if let Some(ref pcode) = req.spec.effective_from_period {
        let pvid = period_vid(&book.calendar.id, pcode);
        let Some(prow_v) = txn.vertex(db, pvid)? else {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::PERIOD_UNKNOWN,
                exit::SAFETY,
                format!("period `{pcode}` does not exist in this book"),
                "plan §7.2 (periods)",
                "name a created fiscal period",
            )));
        };
        let prow = PeriodRow::decode(&prow_v)?;
        if matches!(prow.state, PeriodState::Closed | PeriodState::Locked) {
            txn.abort();
            return Ok(Err(Refusal::new(
                code::PERIOD_LAW,
                exit::SAFETY,
                format!(
                    "cannot backdate limit change on `{}` to period `{pcode}` because its state is {:?}",
                    acct.code, prow.state
                ),
                "plan §5.5 / §7.3 (period-scoped limits never alter closed periods; fa-r8zg.26)",
                "choose an Open, SoftClosed, or Future effective_from_period",
            )));
        }
        Some(prow.start)
    } else {
        None
    };
    let partitioned = partition_limit_change_periods(&all_periods, effective_from_start);
    // The periods are in date order, so this is the earliest one left without
    // a bound. A period nobody has opened yet counts: it can still be opened.
    if let Some(ref pcode) = req.spec.effective_from_period
        && (req.spec.new_limit.is_none() || old_scope == Some(LimitScope::Lifetime))
        && let Some(unbounded) = partitioned
            .earlier
            .iter()
            .find(|p| !matches!(p.state, PeriodState::Closed | PeriodState::Locked))
    {
        txn.abort();
        let verb = if req.spec.new_limit.is_none() {
            "clear limit"
        } else {
            "switch from Lifetime to Period limit"
        };
        return Ok(Err(Refusal::new(
            code::STRUCTURE,
            exit::USAGE,
            format!(
                "cannot {verb} on `{}` from `{pcode}`: the earlier period `{}` is {} and would have no bound",
                acct.code,
                unbounded.code,
                unbounded.state.name()
            ),
            "plan §5.5 (switching from Lifetime or clearing a limit cannot leave earlier open periods unbounded; fa-r8zg.26)",
            format!(
                "give --from-period {}, the earliest period that is not closed, or close every period before {pcode} first",
                unbounded.code
            ),
        )
        .at("period", unbounded.code.clone())));
    }
    let target_period_codes: Vec<String> = if new_scope == Some(LimitScope::Period) {
        partitioned
            .active_targets
            .iter()
            .map(|p| p.code.clone())
            .collect()
    } else {
        Vec::new()
    };

    let normal = if acct.normal_balance == 0 {
        Side::Debit
    } else {
        Side::Credit
    };

    let mut batch = WriteBatch::new(relation::IN_BOOK);
    let mut observed_period = None;
    let mut observed_net = 0i128;
    let mut observed_pending_out = 0i128;
    let mut observed_pending_in = 0i128;
    let mut existing_breaches = Vec::new();
    let refresh_from_journal = old_scope != new_scope;

    // When attaching a first limit or switching scopes, run the exact shared
    // journal fold ONCE at `txn.basis()` so sums and generations match
    // `verify_availability` identically across clears, re-attachments, and
    // scope round-trips (`fa-r8zg.26`).
    let folded_cells = if refresh_from_journal && new_scope.is_some() {
        let mut tracked = BTreeMap::new();
        tracked.insert(acct.vid, acct.limit);
        Some(fold_limit_cells_at(db, book, &tracked, txn.basis())?)
    } else {
        None
    };

    // Step A: When switching scopes (Lifetime <-> Period) or clearing a limit,
    // witness, CAS-bump, and explicitly deactivate all existing cells of the
    // outgoing scope so no stale cells remain live and concurrent posts conflict.
    if scope_changed {
        let outgoing_cells: Vec<Option<String>> = match old_scope {
            Some(LimitScope::Lifetime) => vec![None],
            Some(LimitScope::Period) => all_periods.iter().map(|p| Some(p.code.clone())).collect(),
            None => Vec::new(),
        };
        for (idx, out_p) in outgoing_cells.iter().enumerate() {
            let cvid = cell_vid(acct.vid, out_p.as_deref());
            let existing_row = txn
                .vertex(db, cvid)?
                .filter(|r| r.labels.contains(&label::LIMIT_CELL));
            match existing_row {
                Some(row) => {
                    let decoded = LimitCell::decode_bound(&row, acct.vid, out_p.as_deref())?;
                    if new_scope.is_none() && idx == 0 {
                        let (net, pout, pin) = decoded.availability(normal)?;
                        observed_period.clone_from(out_p);
                        observed_net = net;
                        observed_pending_out = pout;
                        observed_pending_in = pin;
                    }
                    let next_gen = decoded.generation.checked_add(1).ok_or_else(|| {
                        KernelError::Corrupt("limit cell generation overflow".into())
                    })?;
                    let next_cell = LimitCell {
                        generation: next_gen,
                        ..decoded
                    };
                    decoded.stage(&next_cell, cvid, &mut batch)?;
                    batch.set_vertex_property(
                        cvid,
                        property::LIMIT_SCOPE,
                        Some(CanonicalScalar::Int(CELL_SCOPE_DEACTIVATED)),
                    );
                    batch.set_vertex_property(cvid, property::LOWER_BOUND, None);
                    batch.set_vertex_property(cvid, property::UPPER_BOUND, None);
                }
                None if old_scope == Some(LimitScope::Lifetime) => {
                    txn.abort();
                    return Err(KernelError::Corrupt(format!(
                        "limited account `{}` has no lifetime limit cell; `fa verify availability` names it",
                        acct.code
                    )));
                }
                None => {}
            }
        }
    }

    // Step B: Preserve prior bounds (or mark unbounded) on ALL periods strictly
    // before `effective_from_period` AND ALL Closed/Locked periods on or after
    // `effective_from_period`, so neither earlier nor closed periods are ever
    // silently altered or left without a LimitCell.
    if new_scope == Some(LimitScope::Period) {
        for ep in partitioned.preserved() {
            let cvid = cell_vid(acct.vid, Some(&ep.code));
            let existing_row = txn
                .vertex(db, cvid)?
                .filter(|r| r.labels.contains(&label::LIMIT_CELL));
            if old_scope == Some(LimitScope::Period) {
                let Some(row) = existing_row else {
                    txn.abort();
                    return Err(KernelError::Corrupt(format!(
                        "limited account `{}` has no limit cell for period `{}`; `fa verify availability` names it",
                        acct.code, ep.code
                    )));
                };
                let old_lim = req.spec.old_limit.expect("old_scope is Period");
                if matches!(
                    decode_cell_limit_state(&row, old_lim)?,
                    CellLimitState::Inherited(_)
                ) {
                    let existing_cell = LimitCell::decode_bound(&row, acct.vid, Some(&ep.code))?;
                    let next_gen = existing_cell.generation.checked_add(1).ok_or_else(|| {
                        KernelError::Corrupt("limit cell generation overflow".into())
                    })?;
                    let next_cell = LimitCell {
                        generation: next_gen,
                        ..existing_cell
                    };
                    existing_cell.stage(&next_cell, cvid, &mut batch)?;
                    let old_lower = old_lim
                        .lower
                        .map(|v| mantissa_scalar("lower_bound", v))
                        .transpose()?;
                    let old_upper = old_lim
                        .upper
                        .map(|v| mantissa_scalar("upper_bound", v))
                        .transpose()?;
                    batch.set_vertex_property(
                        cvid,
                        property::LIMIT_SCOPE,
                        Some(CanonicalScalar::Int(CELL_SCOPE_PINNED)),
                    );
                    batch.set_vertex_property(cvid, property::LOWER_BOUND, old_lower);
                    batch.set_vertex_property(cvid, property::UPPER_BOUND, old_upper);
                }
            } else {
                let folded = folded_cells
                    .as_ref()
                    .and_then(|m| m.get(&(acct.vid, Some(ep.code.clone()))))
                    .map(|f| f.cell)
                    .unwrap_or_default();
                let next_gen = folded
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| KernelError::Corrupt("limit cell generation overflow".into()))?;
                let next_cell = LimitCell {
                    generation: next_gen,
                    ..folded
                };
                match existing_row {
                    Some(row) => {
                        let existing_cell =
                            LimitCell::decode_bound(&row, acct.vid, Some(&ep.code))?;
                        existing_cell.stage(&next_cell, cvid, &mut batch)?;
                    }
                    None => {
                        batch.create_vertex(
                            cvid,
                            vec![label::LIMIT_CELL],
                            next_cell.create_props(acct.vid, Some(&ep.code))?,
                        );
                    }
                }
                batch.set_vertex_property(
                    cvid,
                    property::LIMIT_SCOPE,
                    Some(CanonicalScalar::Int(CELL_SCOPE_UNBOUNDED)),
                );
                batch.set_vertex_property(cvid, property::LOWER_BOUND, None);
                batch.set_vertex_property(cvid, property::UPPER_BOUND, None);
            }
        }
    }

    // Step C: Witness, breach-check, and stage/create active target cells for
    // `new_limit`.
    let active_targets: Vec<Option<String>> = match new_scope {
        Some(LimitScope::Lifetime) => vec![None],
        Some(LimitScope::Period) => target_period_codes.into_iter().map(Some).collect(),
        None => Vec::new(),
    };

    for (idx, cell_p) in active_targets.iter().enumerate() {
        let cvid = cell_vid(acct.vid, cell_p.as_deref());
        let existing_row = txn
            .vertex(db, cvid)?
            .filter(|r| r.labels.contains(&label::LIMIT_CELL));
        let (cell_state, existing_cell_opt) = if refresh_from_journal {
            let folded = folded_cells
                .as_ref()
                .and_then(|m| m.get(&(acct.vid, cell_p.clone())))
                .map(|f| f.cell)
                .unwrap_or_default();
            let existing_cell_opt = match existing_row {
                Some(row) => Some(LimitCell::decode_bound(&row, acct.vid, cell_p.as_deref())?),
                None => None,
            };
            (folded, existing_cell_opt)
        } else {
            let Some(row) = existing_row else {
                txn.abort();
                return Err(KernelError::Corrupt(format!(
                    "limited account `{}` has no limit cell{}; `fa verify availability` names it",
                    acct.code,
                    cell_p
                        .as_deref()
                        .map_or_else(String::new, |p| format!(" for period `{p}`"))
                )));
            };
            let decoded = LimitCell::decode_bound(&row, acct.vid, cell_p.as_deref())?;
            (decoded, Some(decoded))
        };
        let (net, pending_out, pending_in) = cell_state.availability(normal)?;
        if idx == 0 {
            observed_period.clone_from(cell_p);
            observed_net = net;
            observed_pending_out = pending_out;
            observed_pending_in = pending_in;
        }
        if let Some(new_lim) = req.spec.new_limit {
            let breached_lower = new_lim
                .lower
                .filter(|&l| net.checked_sub(pending_out).is_none_or(|avail| avail < l));
            let breached_upper = new_lim
                .upper
                .filter(|&u| net.checked_add(pending_in).is_none_or(|avail| avail > u));
            if breached_lower.is_some() || breached_upper.is_some() {
                let label_acct = match cell_p.as_deref() {
                    None => format!("`{}`", acct.code),
                    Some(p) => format!("`{}` in period `{p}`", acct.code),
                };
                if let Some(lower) = breached_lower
                    && !req.spec.allow_existing_breach
                {
                    txn.abort();
                    let effective_avail = net.checked_sub(pending_out);
                    return Ok(Err(Refusal::new(
                        code::AVAILABILITY_LOWER,
                        exit::REFUSAL,
                        format!(
                            "cannot tighten lower bound of {label_acct} to {}: current net {} − reserved outflows {} = {} already breaches the new lower bound",
                            render(&book.units, unit, lower),
                            render(&book.units, unit, net),
                            render(&book.units, unit, pending_out),
                            effective_avail.map_or_else(
                                || "below i128::MIN".to_string(),
                                |v| render(&book.units, unit, v)
                            ),
                        ),
                        "plan §5.5 (lowering limit below current balance plus holds; fa-r8zg.26)",
                        "fund the account, release holds, choose a lower bound <= current available balance, or record the breach with --allow-existing-breach",
                    )));
                }
                if let Some(upper) = breached_upper
                    && !req.spec.allow_existing_breach
                {
                    txn.abort();
                    let effective_avail = net.checked_add(pending_in);
                    return Ok(Err(Refusal::new(
                        code::AVAILABILITY_UPPER,
                        exit::REFUSAL,
                        format!(
                            "cannot lower upper bound of {label_acct} to {}: current net {} + reserved inflows {} = {} already breaches the new upper bound",
                            render(&book.units, unit, upper),
                            render(&book.units, unit, net),
                            render(&book.units, unit, pending_in),
                            effective_avail.map_or_else(
                                || "above i128::MAX".to_string(),
                                |v| render(&book.units, unit, v)
                            ),
                        ),
                        "plan §5.5 (lowering limit below current balance plus holds; fa-r8zg.26)",
                        "reduce the balance, release pending inflows, choose an upper bound >= net + reserved inflows, or record the breach with --allow-existing-breach",
                    )));
                }
                existing_breaches.push(ExistingBreachFinding {
                    period: cell_p.clone(),
                    net,
                    pending_out,
                    pending_in,
                    breached_lower,
                    breached_upper,
                });
            }
        }
        let next_gen = cell_state
            .generation
            .checked_add(1)
            .ok_or_else(|| KernelError::Corrupt("limit cell generation overflow".into()))?;
        let next_cell = LimitCell {
            generation: next_gen,
            ..cell_state
        };
        if let Some(existing_cell) = existing_cell_opt {
            existing_cell.stage(&next_cell, cvid, &mut batch)?;
            batch.set_vertex_property(cvid, property::LIMIT_SCOPE, None);
            batch.set_vertex_property(cvid, property::LOWER_BOUND, None);
            batch.set_vertex_property(cvid, property::UPPER_BOUND, None);
        } else {
            batch.create_vertex(
                cvid,
                vec![label::LIMIT_CELL],
                next_cell.create_props(acct.vid, cell_p.as_deref())?,
            );
        }
    }

    // Update the Account vertex's limit properties atomically in the same transaction.
    let next_lower = req
        .spec
        .new_limit
        .and_then(|l| l.lower)
        .map(|v| mantissa_scalar("lower_bound", v))
        .transpose()?;
    let next_upper = req
        .spec
        .new_limit
        .and_then(|l| l.upper)
        .map(|v| mantissa_scalar("upper_bound", v))
        .transpose()?;
    let next_scope = if req
        .spec
        .new_limit
        .is_some_and(|l| l.scope == LimitScope::Period)
    {
        Some(CanonicalScalar::Int(1))
    } else {
        None
    };
    batch.set_vertex_property(acct.vid, property::LOWER_BOUND, next_lower);
    batch.set_vertex_property(acct.vid, property::UPPER_BOUND, next_upper);
    batch.set_vertex_property(acct.vid, property::LIMIT_SCOPE, next_scope);

    // Journal the immutable SchemaControl entry, its common-key IntentOutcome,
    // and its durable availability-observation & existing-breach finding record.
    batch.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut batch, &entry, evid)?;
    let obs = AccountLimitObservation {
        control_entry: evid,
        account: acct.vid,
        observed_net,
        observed_pending_out,
        observed_pending_in,
        existing_breaches: existing_breaches.clone(),
    };
    let obs_vid = limit_observation_vid(book.book_id, evid);
    batch.create_vertex(
        obs_vid,
        vec![label::INTENT_OUTCOME],
        vec![(
            property::FA_PAYLOAD,
            scalar_bytes("account limit observation", obs.encode()?)?,
        )],
    );

    let mut batches = vec![batch];
    batches.extend(crate::evidence::evidence_edges(evid, &resolved_evidence));
    if let Err(error) = txn.write_ordered(db, batches) {
        txn.abort();
        return Err(error.into());
    }

    Ok(Ok(LimitChangePreparation::Prepared(Box::new(
        PreparedAccountLimitChange {
            txn,
            entry_ref: entry.entry_ref(evid),
            spec: req.spec,
            principal: req.principal,
            approvers,
            account_code: acct.code,
            unit,
            observed_period,
            observed_net,
            observed_pending_out,
            observed_pending_in,
            existing_breaches,
            capability: req.capability,
            refresh_from_journal,
        },
    ))))
}

/// Prepare and commit a dual-controlled `AccountLimitChange` control (`fa-r8zg.26`).
pub async fn record_account_limit_change<V: asupersync::fs::Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: AccountLimitChangeRequest<'_>,
) -> Outcome<LimitChangeRecorded> {
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    match prepare_account_limit_change(db, ctx, book, req)? {
        Ok(LimitChangePreparation::Prepared(prepared)) => prepared.commit(db, ctx).await,
        Ok(LimitChangePreparation::AlreadyRecorded(recorded)) => Ok(Ok(*recorded)),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// The effective [`BalanceLimit`] in force on `account` for `period` (`None`
/// for the account's declared default/lifetime limit; `Some(code)` for a
/// specific fiscal period, honoring pinned earlier/closed bounds and unbounded
/// periods) at `known_at` (`fa-r8zg.26`).
pub fn account_limit_for_period_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    _book: &BookContext,
    account: VId,
    period: Option<&str>,
    at: CommitSeq,
) -> Result<Option<BalanceLimit>, KernelError> {
    if at > db.frontier()? {
        return Err(KernelError::Corrupt(
            "account_limit_for_period_at: known_at is beyond the book head".into(),
        ));
    }
    let Some(row) = db.vertex_at(account, at)? else {
        return Ok(None);
    };
    if !row.labels.contains(&label::ACCOUNT) {
        return Err(KernelError::Corrupt(
            "account_limit_for_period_at: vertex is not an Account".into(),
        ));
    }
    let Some(acct_limit) = BalanceLimit::decode(&row)? else {
        return Ok(None);
    };
    if acct_limit.scope == LimitScope::Period
        && let Some(pcode) = period
    {
        let Some(cell_row) = db
            .vertex_at(cell_vid(account, Some(pcode)), at)?
            .filter(|r| r.labels.contains(&label::LIMIT_CELL))
        else {
            return Err(KernelError::Corrupt(format!(
                "limited account {:032x} has no limit cell for period `{pcode}` at seq {}",
                account.0, at.0
            )));
        };
        return cell_effective_limit(&cell_row, acct_limit);
    }
    Ok(Some(acct_limit))
}

/// The active [`BalanceLimit`] in force on `account` at `known_at` (`fa-r8zg.26`).
pub fn account_limit_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    account: VId,
    at: CommitSeq,
) -> Result<Option<BalanceLimit>, KernelError> {
    account_limit_for_period_at(db, book, account, None, at)
}

/// Complete history of journaled `AccountLimitChange` controls on `account`
/// recorded up to `at`, in recorded order (`fa-r8zg.26`).
pub fn account_limit_history_at<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    account: VId,
    at: CommitSeq,
) -> Result<Vec<AccountLimitEvent>, KernelError> {
    if at > db.frontier()? {
        return Err(KernelError::Corrupt(
            "account_limit_history_at: known_at is beyond the book head".into(),
        ));
    }
    let rows = crate::op_witness::vertices_at(db, at)?;
    let mut events = Vec::new();
    for row in &rows {
        if !row.labels.contains(&label::ENTRY) {
            continue;
        }
        let entry = crate::entry_storage::decode_at(db, row, at)?;
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_ACCOUNT_LIMIT,
            canonical_bytes,
        }) = &entry.proposal.control
        else {
            continue;
        };
        if entry.proposal.book_id != book.book_id
            || entry.proposal.class != EntryClass::SCHEMA_CONTROL
            || entry.proposal.branch_id != Id128::TRUNK
            || !entry.proposal.legs.is_empty()
            || !matches!(
                entry.proposal.origin,
                EntryOrigin::Control {
                    control_kind: ControlKind::CHART_INSTALL,
                    ..
                }
            )
        {
            return Err(KernelError::Corrupt(
                "account limit change control has invalid class, branch, legs, or origin".into(),
            ));
        }
        let spec = AccountLimitChangeSpec::decode(canonical_bytes)?;
        if spec.account == account {
            let obs =
                read_limit_observation_at(db, book.book_id, row.vid, at)?.ok_or_else(|| {
                    KernelError::Corrupt(format!(
                        "account limit change {:032x} is missing its recorded observation",
                        row.vid.0
                    ))
                })?;
            events.push(AccountLimitEvent {
                entry: entry.entry_ref(row.vid),
                recorded_at: row.created_at,
                spec,
                principal: entry.proposal.principal_ref,
                approvers: resolve_approver_principals_at(db, &entry.approvals, row.created_at)?,
                observed_net: obs.observed_net,
                observed_pending_out: obs.observed_pending_out,
                observed_pending_in: obs.observed_pending_in,
                existing_breaches: obs.existing_breaches,
            });
        }
    }
    events.sort_by_key(|e| (e.recorded_at, e.entry.vid));
    Ok(events)
}

#[cfg(test)]
mod limit_change_test_harness {
    use super::*;
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::{AccountType, Oid, SealKey, SymbolTable, account_vid, domain_digest};
    use fa_time::{FiscalCalendar, PeriodTransition};
    use fgdb::DatabaseKeys;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{AccountSpec, BookSpec};
    use crate::post::{PostPreparation, post, prepare_post};

    pub const AUTHOR: VId = VId(701);
    pub const APPROVER: VId = VId(702);

    pub struct LimitHarness {
        pub runtime: asupersync::runtime::Runtime,
        pub ctx: PurposeContexts,
        pub db: Database<fgdb::MemVfs>,
        pub book: BookContext,
        pub usd: UnitId,
        pub cash: VId,
        pub rev: VId,
        pub unlimited: VId,
        pub day_p01: DateDay,
        pub day_p02: DateDay,
        pub cap_author: Capability,
        pub cap_approver: Capability,
        pub doc_ref: EvidenceRef,
    }

    impl LimitHarness {
        pub fn new(seed: u8) -> Self {
            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [seed; 32],
                DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
                [seed.wrapping_add(2); 32],
            );
            let mut db = runtime
                .block_on(Database::open_memory(&ctx.commit(), keys))
                .unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
            let symbols = SymbolTable::compiled();
            let opening = DateDay::from_ymd(2026, 1, 1).unwrap();
            let spec = BookSpec {
                book_id: Id128([seed.wrapping_add(3); 16]),
                name: "limit-change-test".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: None,
                entities: Vec::new(),
                opening_date: Some(opening),
            };
            runtime
                .block_on(crate::genesis::create_book(
                    &mut db, &ctx, &spec, &units, &symbols,
                ))
                .unwrap();
            let book = BookContext {
                book_id: spec.book_id,
                calendar,
                units,
                seal_key: SealKey([seed.wrapping_add(4); 32]),
                symbols,
            };
            let cap_author =
                Capability::embedded(AUTHOR, &["post", "schema_change", "close", "approve"])
                    .unwrap();
            let cap_approver = Capability::embedded(APPROVER, &["approve"]).unwrap();
            let accounts = vec![
                AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: Some(BalanceLimit {
                        lower: Some(0),
                        upper: Some(100_000),
                        scope: LimitScope::Lifetime,
                    }),
                },
                AccountSpec {
                    code: "2100".into(),
                    name: "Credit Line".into(),
                    account_type: AccountType::LIABILITY.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: Some(BalanceLimit {
                        lower: Some(0),
                        upper: Some(50_000),
                        scope: LimitScope::Lifetime,
                    }),
                },
                AccountSpec {
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "5100".into(),
                    name: "Operating Expense".into(),
                    account_type: AccountType::EXPENSE.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd),
                    parent_code: None,
                    limit: None,
                },
            ];
            let chart_desc = Erasable::seal(
                &"install chart".to_string(),
                None,
                &book.seal_key,
                [seed; 32],
                [seed; 24],
            );
            runtime
                .block_on(crate::genesis::install_chart(
                    &mut db,
                    &ctx,
                    &book,
                    &accounts,
                    AUTHOR,
                    opening,
                    b"limit-test:chart",
                    chart_desc,
                    &cap_author,
                ))
                .unwrap()
                .unwrap();
            let periods_desc = Erasable::seal(
                &"create 2026 periods".to_string(),
                None,
                &book.seal_key,
                [seed.wrapping_add(7); 32],
                [seed.wrapping_add(7); 24],
            );
            runtime
                .block_on(crate::period_creation::create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    AUTHOR,
                    periods_desc,
                    &cap_author,
                ))
                .unwrap()
                .unwrap();
            for pcode in ["FY2026-P01", "FY2026-P02"] {
                let d = Erasable::seal(
                    &format!("open {pcode}"),
                    None,
                    &book.seal_key,
                    [seed.wrapping_add(9); 32],
                    [seed.wrapping_add(9); 24],
                );
                runtime
                    .block_on(crate::period::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        pcode,
                        PeriodTransition::Open,
                        AUTHOR,
                        1,
                        format!("open:{pcode}").as_bytes(),
                        d,
                        &cap_author,
                        &[],
                    ))
                    .unwrap()
                    .unwrap();
            }
            let doc = crate::evidence::Document {
                book_id: book.book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: AUTHOR,
                bytes: format!("limit-test-evidence-{seed}").into_bytes(),
            };
            runtime
                .block_on(crate::evidence::add_document(&mut db, &ctx, &book, &doc))
                .unwrap()
                .unwrap();
            let doc_ref = doc.evidence_ref(1);
            let cash = account_vid(book.book_id, "1000");
            let rev = account_vid(book.book_id, "4000");
            let unlimited = account_vid(book.book_id, "5100");
            Self {
                runtime,
                ctx,
                db,
                book,
                usd,
                cash,
                rev,
                unlimited,
                day_p01: DateDay::from_ymd(2026, 1, 15).unwrap(),
                day_p02: DateDay::from_ymd(2026, 2, 15).unwrap(),
                cap_author,
                cap_approver,
                doc_ref,
            }
        }

        pub fn seal(&self, text: &str, nonce: u8) -> Erasable<String> {
            Erasable::seal(
                &text.to_string(),
                None,
                &self.book.seal_key,
                [nonce; 32],
                [nonce; 24],
            )
        }

        #[allow(clippy::too_many_arguments)]
        pub fn make_post_req(
            &self,
            class: EntryClass,
            debit_acct: VId,
            credit_acct: VId,
            mantissa: i128,
            day: DateDay,
            key: &[u8],
            nonce: u8,
        ) -> PostRequest {
            let legs = vec![
                LegPayload::simple(Side::Debit, debit_acct, Amount::new(self.usd, mantissa)),
                LegPayload::simple(Side::Credit, credit_acct, Amount::new(self.usd, mantissa)),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            let proposal = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class,
                effective_date: day,
                document_date: Some(day),
                description: self.seal("limit test entry", nonce),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid(domain_digest(b"fa:intent:v1", &[key])),
                    intent_kind: 1,
                },
                principal_ref: AUTHOR,
                session_ref: None,
                evidence: vec![self.doc_ref],
                supersession: Vec::new(),
                pending: (class == EntryClass::PENDING).then_some(fa_model::Pending {
                    resolution_of: None,
                    disposition: None,
                    timeout_ns: None,
                }),
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: self.cap_author.clone(),
                plan_certificate: None,
            }
        }

        pub fn post_entry(&mut self, req: PostRequest) -> Result<Posted, Refusal> {
            self.runtime
                .block_on(post(&mut self.db, &self.ctx, &self.book, req))
                .unwrap()
        }

        /// Reverse the entry `original` made as `target`, on its own date and
        /// with the right to post into a closed period.
        pub fn reverse_entry(
            &mut self,
            original: &PostRequest,
            target: EntryRef,
            key: &[u8],
            nonce: u8,
        ) -> Result<Posted, Refusal> {
            let mut proposal = original.proposal.clone();
            proposal.class = EntryClass::REVERSAL;
            for leg in &mut proposal.legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
            proposal.description = self.seal("limit test reversal", nonce);
            proposal.idempotency_key = key.to_vec();
            proposal.origin = EntryOrigin::Intent {
                intent_oid: Oid(domain_digest(b"fa:intent:v1", &[key])),
                intent_kind: 1,
            };
            proposal.supersession = vec![fa_model::Supersession {
                target,
                kind: fa_model::SupersessionKind::Reverses,
                reason_code: 1,
            }];
            self.post_entry(PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: Capability::embedded(AUTHOR, &["post", "post_closed"]).unwrap(),
                plan_certificate: None,
            })
        }

        pub fn move_period(&mut self, code: &str, to: PeriodTransition, nonce: u8) {
            let description = self.seal("move a period", nonce);
            self.runtime
                .block_on(crate::period::transition_period(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    code,
                    to,
                    AUTHOR,
                    1,
                    format!("move:{code}:{to:?}").as_bytes(),
                    description,
                    &self.cap_author,
                    &[],
                ))
                .unwrap()
                .unwrap();
        }

        /// Close the period of the opening balances, which a new book leaves
        /// unopened.
        pub fn close_opening_period(&mut self, nonce: u8) {
            for to in [
                PeriodTransition::Open,
                PeriodTransition::SoftClose,
                PeriodTransition::Close,
            ] {
                self.move_period("FY2026-OPEN", to, nonce);
            }
        }

        /// Lock the closed period of the opening balances: only then does it
        /// take migrated entries.
        pub fn lock_opening_period(&mut self, nonce: u8) {
            let key = b"move:FY2026-OPEN:Lock";
            let description = self.seal("lock the opening period", nonce);
            let period = crate::policy::calendar_period(&self.book, "FY2026-OPEN").unwrap();
            let digest = crate::period::transition_proposal(
                &self.book,
                &period,
                PeriodState::Closed,
                PeriodState::Locked,
                AUTHOR,
                1,
                key,
                description.clone(),
            )
            .proposal_digest()
            .unwrap();
            let approval = self
                .runtime
                .block_on(crate::signed_approval::approve(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    crate::policy::ApprovalRequest {
                        capability: self.cap_approver.clone(),
                        approved_proposal_digest: digest,
                        role: 0,
                    },
                    None,
                ))
                .unwrap()
                .unwrap()
                .approval();
            self.runtime
                .block_on(crate::period::transition_period(
                    &mut self.db,
                    &self.ctx,
                    &self.book,
                    "FY2026-OPEN",
                    PeriodTransition::Lock,
                    AUTHOR,
                    1,
                    key,
                    description,
                    &self.cap_author,
                    &[approval],
                ))
                .unwrap()
                .unwrap();
        }

        pub fn prepare_post_entry(&mut self, req: PostRequest) -> Result<PostPreparation, Refusal> {
            prepare_post(&mut self.db, &self.ctx, &self.book, req).unwrap()
        }

        pub fn make_limit_req<'a>(
            &mut self,
            spec: AccountLimitChangeSpec,
            key: &'a [u8],
            nonce: u8,
            approver_caps: &[Capability],
        ) -> AccountLimitChangeRequest<'a> {
            let desc = self.seal(&spec.reason, nonce);
            let proposal =
                limit_change_proposal(&self.book, &spec, AUTHOR, key, Vec::new(), desc.clone())
                    .unwrap();
            let digest = limit_change_digest(&proposal).unwrap();
            let mut approvals = Vec::with_capacity(approver_caps.len());
            for cap in approver_caps {
                let approved = self
                    .runtime
                    .block_on(crate::signed_approval::approve(
                        &mut self.db,
                        &self.ctx,
                        &self.book,
                        crate::policy::ApprovalRequest {
                            capability: cap.clone(),
                            approved_proposal_digest: digest,
                            role: 1,
                        },
                        None,
                    ))
                    .unwrap()
                    .unwrap();
                approvals.push(approved.approval());
            }
            AccountLimitChangeRequest {
                spec,
                principal: AUTHOR,
                key,
                description: desc,
                evidence: Vec::new(),
                approvals,
                capability: self.cap_author.clone(),
            }
        }
    }
}

/// Acceptance test for `fa-r8zg.26`: dual-controlled AccountLimitChange raises,
/// lowers, clears, and adds bounds; applies from its sequence while preserving
/// earlier `known_at` reads; and refuses single/self-approval, closed-period
/// backdating, and mismatched old bounds.
#[cfg(test)]
#[test]
fn dual_controlled_limit_change_applies_from_its_sequence() {
    use fa_time::PeriodTransition;
    use limit_change_test_harness::{APPROVER, AUTHOR, LimitHarness};

    let mut h = LimitHarness::new(11);
    let seq_initial = h.db.frontier().unwrap();
    let old_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, seq_initial).unwrap(),
        Some(old_cash)
    );

    // 1. A post of 1200.00 USD exceeds the 1000.00 USD upper bound and is refused.
    let big_inflow = h.make_post_req(
        EntryClass::ORIGINAL,
        h.cash,
        h.rev,
        120_000,
        h.day_p02,
        b"post:1200",
        21,
    );
    let ref_old = h.post_entry(big_inflow.clone()).unwrap_err();
    assert_eq!(ref_old.code, code::AVAILABILITY_UPPER);

    // 2a. Planted negative A0 (fa-r8zg.26 / fa-z46b): a fabricated, unrecorded
    //     ApprovalRef carrying the exact right proposal digest MUST be refused
    //     and MUST write nothing.
    let raised_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(250_000),
        scope: LimitScope::Lifetime,
    };
    let fake_spec = AccountLimitChangeSpec {
        account: h.cash,
        old_limit: Some(old_cash),
        new_limit: Some(raised_cash),
        effective_from_period: None,
        allow_existing_breach: false,
        reason: "fabricated approval must never commit".into(),
    };
    let fake_desc = h.seal(&fake_spec.reason, 21);
    let fake_prop = limit_change_proposal(
        &h.book,
        &fake_spec,
        AUTHOR,
        b"lim:fake",
        Vec::new(),
        fake_desc.clone(),
    )
    .unwrap();
    let fake_digest = limit_change_digest(&fake_prop).unwrap();
    let frontier_before_fake = h.db.frontier().unwrap();
    let fake_req = AccountLimitChangeRequest {
        spec: fake_spec,
        principal: AUTHOR,
        key: b"lim:fake",
        description: fake_desc,
        evidence: Vec::new(),
        approvals: vec![ApprovalRef {
            approval_vid: VId(999_999),
            approved_digest: fake_digest,
        }],
        capability: h.cap_author.clone(),
    };
    let err_fake = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, fake_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err_fake.code,
        fa_policy::denial::code::UNKNOWN_APPROVAL,
        "{err_fake}"
    );
    assert_eq!(
        h.db.frontier().unwrap(),
        frontier_before_fake,
        "fabricated approval must write nothing"
    );
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, h.db.frontier().unwrap()).unwrap(),
        Some(old_cash)
    );

    // 2b. Planted negative A1: zero approvals is refused and writes nothing.
    let no_appr_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(raised_cash),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "no approval".into(),
        },
        b"lim:none",
        21,
        &[],
    );
    let err_none = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db,
            &h.ctx,
            &h.book,
            no_appr_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err_none.code,
        fa_policy::denial::code::APPROVALS,
        "{err_none}"
    );
    assert_eq!(h.db.frontier().unwrap(), frontier_before_fake);

    // 2c. Planted negative A2: single/self-approver (author records a real signed
    //     approval of own change) is refused by SoD!
    let author_cap = h.cap_author.clone();
    let self_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(raised_cash),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "board increased cash cap".into(),
        },
        b"lim:self",
        22,
        &[author_cap],
    );
    let err_self = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, self_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_self.code, fa_policy::denial::code::SOD, "{err_self}");

    // 3. Planted negative B: mismatched stated old_limit is refused!
    let approver_cap = h.cap_approver.clone();
    let bad_old_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(BalanceLimit {
                lower: Some(0),
                upper: Some(99_999),
                scope: LimitScope::Lifetime,
            }),
            new_limit: Some(raised_cash),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "wrong old limit".into(),
        },
        b"lim:bad-old",
        23,
        std::slice::from_ref(&approver_cap),
    );
    let err_old = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db,
            &h.ctx,
            &h.book,
            bad_old_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_old.code, code::STRUCTURE);
    assert!(err_old.message.contains("does not match"), "{err_old}");

    // 4. Planted negative C: backdated period-scoped change into a Closed period is refused!
    let close_d2 = h.seal("close p01", 25);
    h.runtime
        .block_on(crate::period::transition_period(
            &mut h.db,
            &h.ctx,
            &h.book,
            "FY2026-P01",
            PeriodTransition::Close,
            AUTHOR,
            1,
            b"close:p01",
            close_d2,
            &h.cap_author,
            &[],
        ))
        .unwrap()
        .unwrap();
    let backdated_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.unlimited,
            old_limit: None,
            new_limit: Some(BalanceLimit {
                lower: None,
                upper: Some(50_000),
                scope: LimitScope::Period,
            }),
            effective_from_period: Some("FY2026-P01".into()),
            allow_existing_breach: false,
            reason: "backdated budget cap".into(),
        },
        b"lim:backdated",
        26,
        std::slice::from_ref(&approver_cap),
    );
    let err_closed = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db,
            &h.ctx,
            &h.book,
            backdated_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_closed.code, code::PERIOD_LAW);
    assert!(err_closed.message.contains("Closed"), "{err_closed}");

    // 5. Dual-controlled RAISE on Cash succeeds and admits the previously refused 1200.00 USD post!
    let raise_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(raised_cash),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "raise cash ceiling to 2500 USD".into(),
        },
        b"lim:raise-cash",
        27,
        std::slice::from_ref(&approver_cap),
    );
    let raised = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, raise_req,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(raised.event.approvers, vec![APPROVER]);
    let seq_raised = raised.event.recorded_at;
    let log = raised.log_line(&h.book.units);
    assert!(
        log.contains("account=1000") && log.contains("decision=admitted"),
        "{log}"
    );
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, seq_initial).unwrap(),
        Some(old_cash)
    );
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, seq_raised).unwrap(),
        Some(raised_cash)
    );
    // Previously refused post now commits!
    h.post_entry(big_inflow).unwrap();

    // 6. Dual-controlled LOWER (still above 1200.00 USD balance -> 1500.00 USD) succeeds.
    let lowered_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(150_000),
        scope: LimitScope::Lifetime,
    };
    let lower_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(raised_cash),
            new_limit: Some(lowered_cash),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "tighten ceiling to 1500 USD".into(),
        },
        b"lim:lower-cash",
        28,
        std::slice::from_ref(&approver_cap),
    );
    let lowered = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, lower_req,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, lowered.event.recorded_at).unwrap(),
        Some(lowered_cash)
    );

    // 7. Dual-controlled CLEAR removes the limit; a 5000.00 USD post then succeeds.
    let clear_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(lowered_cash),
            new_limit: None,
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "remove cash limit".into(),
        },
        b"lim:clear-cash",
        29,
        std::slice::from_ref(&approver_cap),
    );
    let cleared = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, clear_req,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, cleared.event.recorded_at).unwrap(),
        None
    );
    let huge_post = h.make_post_req(
        EntryClass::ORIGINAL,
        h.cash,
        h.rev,
        500_000,
        h.day_p02,
        b"post:5000",
        30,
    );
    h.post_entry(huge_post).unwrap();

    // 8. Dual-controlled ADD attaches a brand-new limit to previously unlimited account `5100`.
    let added_budget = BalanceLimit {
        lower: None,
        upper: Some(40_000),
        scope: LimitScope::Period,
    };
    let add_req = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.unlimited,
            old_limit: None,
            new_limit: Some(added_budget),
            effective_from_period: Some("FY2026-P02".into()),
            allow_existing_breach: false,
            reason: "set P02 expense budget".into(),
        },
        b"lim:add-5100",
        31,
        &[approver_cap],
    );
    let added = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, add_req,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.unlimited, seq_initial).unwrap(),
        None
    );
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.unlimited, added.event.recorded_at).unwrap(),
        Some(added_budget)
    );
    // History on Cash records all 3 transitions in exact recorded order!
    let history =
        account_limit_history_at(&h.db, &h.book, h.cash, h.db.frontier().unwrap()).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].approvers, vec![APPROVER]);
    assert_eq!(history[0].spec.new_limit, Some(raised_cash));
    assert_eq!(history[1].spec.new_limit, Some(lowered_cash));
    assert_eq!(history[2].spec.new_limit, None);

    // The chart every close, currency report and checkpoint starts from
    // replays each change, and reads the bounds in force at each sequence.
    for (at, cash, budget) in [
        (seq_initial, Some(old_cash), None),
        (seq_raised, Some(raised_cash), None),
        (lowered.event.recorded_at, Some(lowered_cash), None),
        (cleared.event.recorded_at, None, None),
        (added.event.recorded_at, None, Some(added_budget)),
        (h.db.frontier().unwrap(), None, Some(added_budget)),
    ] {
        let chart = crate::chart::read_at(&h.db, &h.book, at).unwrap();
        assert_eq!(chart.accounts()[&h.cash].limit, cash, "cash at {}", at.0);
        assert_eq!(
            chart.accounts()[&h.unlimited].limit,
            budget,
            "budget at {}",
            at.0
        );
    }
}

/// Acceptance test for `fa-r8zg.26`: a concurrent post and an AccountLimitChange
/// on the same limited account conflict via first-committer-wins in BOTH orders
/// (post commits first -> limit change conflicts; limit change commits first ->
/// post conflicts).
#[cfg(test)]
#[test]
fn limit_change_and_concurrent_post_conflict_in_both_orders() {
    use crate::post::PostPreparation;
    use limit_change_test_harness::LimitHarness;

    let old_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };
    let raised_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(200_000),
        scope: LimitScope::Lifetime,
    };

    // Order A: both prepare at the same frontier; POST commits first -> LIMIT CHANGE conflicts!
    {
        let mut h = LimitHarness::new(41);
        let approver_cap = h.cap_approver.clone();
        let lim_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.cash,
                old_limit: Some(old_cash),
                new_limit: Some(raised_cash),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "race A raise".into(),
            },
            b"race-a:lim",
            43,
            &[approver_cap],
        );
        let post_req = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            25_000,
            h.day_p01,
            b"race-a:post",
            42,
        );
        let prep_post = match h.prepare_post_entry(post_req).unwrap() {
            PostPreparation::Ready(p) => Some(p),
            PostPreparation::AlreadyRecorded(_) => None,
        };
        assert!(prep_post.is_some(), "expected prepared post");
        let Some(prep_post) = prep_post else {
            return;
        };
        let prep_lim = match prepare_account_limit_change(&mut h.db, &h.ctx, &h.book, lim_req)
            .unwrap()
            .unwrap()
        {
            LimitChangePreparation::Prepared(p) => Some(p),
            LimitChangePreparation::AlreadyRecorded(_) => None,
        };
        assert!(prep_lim.is_some(), "expected prepared limit change");
        let Some(prep_lim) = prep_lim else {
            return;
        };
        assert_eq!(prep_post.basis(), prep_lim.basis());

        h.runtime
            .block_on(prep_post.commit(&mut h.db, &h.ctx))
            .unwrap()
            .unwrap();
        let conflict = h
            .runtime
            .block_on(prep_lim.commit(&mut h.db, &h.ctx))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict.code, code::CONFLICT);
        assert_eq!(conflict.exit, exit::CONFLICT);
        assert_eq!(
            account_limit_at(&h.db, &h.book, h.cash, h.db.frontier().unwrap()).unwrap(),
            Some(old_cash)
        );
    }

    // Order B: both prepare at the same frontier; LIMIT CHANGE commits first -> POST conflicts!
    {
        let mut h = LimitHarness::new(51);
        let approver_cap = h.cap_approver.clone();
        let lim_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.cash,
                old_limit: Some(old_cash),
                new_limit: Some(raised_cash),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "race B raise".into(),
            },
            b"race-b:lim",
            53,
            &[approver_cap],
        );
        let post_req = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            25_000,
            h.day_p01,
            b"race-b:post",
            52,
        );
        let prep_post = match h.prepare_post_entry(post_req).unwrap() {
            PostPreparation::Ready(p) => Some(p),
            PostPreparation::AlreadyRecorded(_) => None,
        };
        assert!(prep_post.is_some(), "expected prepared post");
        let Some(prep_post) = prep_post else {
            return;
        };
        let prep_lim = match prepare_account_limit_change(&mut h.db, &h.ctx, &h.book, lim_req)
            .unwrap()
            .unwrap()
        {
            LimitChangePreparation::Prepared(p) => Some(p),
            LimitChangePreparation::AlreadyRecorded(_) => None,
        };
        assert!(prep_lim.is_some(), "expected prepared limit change");
        let Some(prep_lim) = prep_lim else {
            return;
        };
        assert_eq!(prep_post.basis(), prep_lim.basis());

        h.runtime
            .block_on(prep_lim.commit(&mut h.db, &h.ctx))
            .unwrap()
            .unwrap();
        let conflict = h
            .runtime
            .block_on(prep_post.commit(&mut h.db, &h.ctx))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict.code, code::CONFLICT);
        assert_eq!(conflict.exit, exit::CONFLICT);
        assert_eq!(
            account_limit_at(&h.db, &h.book, h.cash, h.db.frontier().unwrap()).unwrap(),
            Some(raised_cash)
        );
    }
}

/// Acceptance test for `fa-r8zg.26`: lowering a bound below current net balance
/// plus pending holds is refused naming the exact balance, holds, and bound;
/// passing `allow_existing_breach = true` admits the change, records the breach
/// finding, blocks further movement in the breaching direction, and still
/// permits movement back toward compliance.
#[cfg(test)]
#[test]
fn lowering_below_current_balance_is_refused_with_the_amount() {
    use limit_change_test_harness::LimitHarness;

    let mut h = LimitHarness::new(61);
    let approver_cap = h.cap_approver.clone();
    let old_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };

    // Fund Cash with 600.00 USD posted, and reserve a 200.00 USD pending outflow hold.
    // Net = 600.00 USD; pending_out = 200.00 USD; available = net - pending_out = 400.00 USD.
    let fund = h.make_post_req(
        EntryClass::ORIGINAL,
        h.cash,
        h.rev,
        60_000,
        h.day_p01,
        b"fund:600",
        62,
    );
    h.post_entry(fund).unwrap();
    let hold = h.make_post_req(
        EntryClass::PENDING,
        h.unlimited,
        h.cash,
        20_000,
        h.day_p01,
        b"hold:200",
        63,
    );
    h.post_entry(hold).unwrap();

    // 1. Tightening lower bound to 500.00 USD breaches because net (600) - pending_out (200) = 400 < 500!
    //    (Proves pending holds count toward the check!)
    let tighten_lower = BalanceLimit {
        lower: Some(50_000),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };
    let req_refused_lower = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(tighten_lower),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "raise floor to 500 USD".into(),
        },
        b"lim:tight-lower",
        64,
        std::slice::from_ref(&approver_cap),
    );
    let err_lower = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db,
            &h.ctx,
            &h.book,
            req_refused_lower,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_lower.code, code::AVAILABILITY_LOWER);
    assert!(
        err_lower.message.contains("600.00 USD")
            && err_lower.message.contains("200.00 USD")
            && err_lower.message.contains("400.00 USD")
            && err_lower.message.contains("500.00 USD"),
        "refusal must name net, holds, effective availability, and new bound: {err_lower}"
    );

    // 2. Lowering upper bound to 500.00 USD (below current posted 600.00 USD) is also refused with amounts.
    let lower_upper = BalanceLimit {
        lower: Some(0),
        upper: Some(50_000),
        scope: LimitScope::Lifetime,
    };
    let req_refused_upper = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(lower_upper),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: "lower cap to 500 USD".into(),
        },
        b"lim:lower-upper",
        65,
        std::slice::from_ref(&approver_cap),
    );
    let err_upper = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db,
            &h.ctx,
            &h.book,
            req_refused_upper,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err_upper.code, code::AVAILABILITY_UPPER);
    assert!(
        err_upper.message.contains("600.00 USD") && err_upper.message.contains("500.00 USD"),
        "refusal must name current balance and new upper bound: {err_upper}"
    );

    // 3. Re-submitting with allow_existing_breach = true succeeds, records the breach finding,
    //    blocks further inflows (breaching direction), and permits outflows back toward compliance!
    let req_allow = h.make_limit_req(
        AccountLimitChangeSpec {
            account: h.cash,
            old_limit: Some(old_cash),
            new_limit: Some(lower_upper),
            effective_from_period: None,
            allow_existing_breach: true,
            reason: "lower cap to 500 USD acknowledging existing breach".into(),
        },
        b"lim:allow-breach",
        66,
        &[approver_cap],
    );
    let recorded = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, req_allow,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(recorded.existing_breaches.len(), 1);
    assert_eq!(recorded.existing_breaches[0].net, 60_000);
    assert_eq!(recorded.existing_breaches[0].breached_upper, Some(50_000));
    assert!(
        recorded
            .log_line(&h.book.units)
            .contains("admitted_with_existing_breach_finding")
    );

    // Further inflow (1.00 USD) is blocked because it worsens the upper breach.
    let more_inflow = h.make_post_req(
        EntryClass::ORIGINAL,
        h.cash,
        h.rev,
        100,
        h.day_p01,
        b"post:breach-inflow",
        67,
    );
    assert_eq!(
        h.post_entry(more_inflow).unwrap_err().code,
        code::AVAILABILITY_UPPER
    );

    // An outflow (150.00 USD, leaving net 450.00 - pending_out 200.00 = 250.00 >= lower 0) IS permitted!
    let repay_outflow = h.make_post_req(
        EntryClass::ORIGINAL,
        h.unlimited,
        h.cash,
        15_000,
        h.day_p01,
        b"post:reduce-breach",
        68,
    );
    h.post_entry(repay_outflow).unwrap();
}

/// A reviewer sees what the commit will judge: the preview refuses what the
/// commit would refuse, shows the balance and holds, needs no approval and
/// writes nothing (`fa-r8zg.26`).
#[cfg(test)]
#[test]
fn a_preview_judges_the_change_before_anyone_signs_it() {
    use limit_change_test_harness::LimitHarness;

    let mut h = LimitHarness::new(81);
    let old_cash = BalanceLimit {
        lower: Some(0),
        upper: Some(100_000),
        scope: LimitScope::Lifetime,
    };
    let fund = h.make_post_req(
        EntryClass::ORIGINAL,
        h.cash,
        h.rev,
        60_000,
        h.day_p01,
        b"fund:600",
        82,
    );
    h.post_entry(fund).unwrap();
    let hold = h.make_post_req(
        EntryClass::PENDING,
        h.unlimited,
        h.cash,
        20_000,
        h.day_p01,
        b"hold:200",
        83,
    );
    h.post_entry(hold).unwrap();
    let head = h.db.frontier().unwrap();
    let cash = h.cash;
    let change = |upper: i128, allow_existing_breach: bool| AccountLimitChangeSpec {
        account: cash,
        old_limit: Some(old_cash),
        new_limit: Some(BalanceLimit {
            lower: Some(0),
            upper: Some(upper),
            scope: LimitScope::Lifetime,
        }),
        effective_from_period: None,
        allow_existing_breach,
        reason: "preview".into(),
    };

    // No approval exists, and none is asked for.
    let raise = h.make_limit_req(change(250_000, false), b"lim:preview", 84, &[]);
    let seen = preview_account_limit_change(&mut h.db, &h.ctx, &h.book, raise)
        .unwrap()
        .unwrap();
    assert_eq!(seen.basis, head);
    assert_eq!(seen.account_code, "1000");
    assert_eq!(seen.observed_period, None);
    assert_eq!(
        (
            seen.observed_net,
            seen.observed_pending_out,
            seen.observed_pending_in
        ),
        (60_000, 20_000, 0)
    );
    assert!(seen.existing_breaches.is_empty());

    // The same change is still refused at commit without an approval.
    let unsigned = h.make_limit_req(change(250_000, false), b"lim:preview", 84, &[]);
    let refused = h
        .runtime
        .block_on(record_account_limit_change(
            &mut h.db, &h.ctx, &h.book, unsigned,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, fa_policy::denial::code::APPROVALS);

    // A cap the balance already breaks is refused now, with the amounts.
    let lower = h.make_limit_req(change(50_000, false), b"lim:preview", 85, &[]);
    let refused = preview_account_limit_change(&mut h.db, &h.ctx, &h.book, lower)
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::AVAILABILITY_UPPER);
    assert!(
        refused.message.contains("600.00 USD") && refused.message.contains("500.00 USD"),
        "{refused}"
    );
    assert!(refused.fix.contains("--allow-existing-breach"), "{refused}");

    // Accepted on purpose, the breach is what the approver gets to see.
    let accepted = h.make_limit_req(change(50_000, true), b"lim:preview", 86, &[]);
    let seen = preview_account_limit_change(&mut h.db, &h.ctx, &h.book, accepted)
        .unwrap()
        .unwrap();
    assert_eq!(seen.existing_breaches.len(), 1);
    assert_eq!(seen.existing_breaches[0].breached_upper, Some(50_000));

    assert_eq!(h.db.frontier().unwrap(), head, "a preview writes nothing");
    assert_eq!(
        account_limit_at(&h.db, &h.book, h.cash, head).unwrap(),
        Some(old_cash)
    );
}

#[cfg(test)]
mod tests {
    use fa_time::PeriodTransition;

    use super::*;

    fn cell(dp: i128, cp: i128, dr: i128, cr: i128) -> LimitCell {
        LimitCell {
            debits_posted: dp,
            credits_posted: cp,
            debits_pending: dr,
            credits_pending: cr,
            generation: 0,
        }
    }

    const FLOOR: BalanceLimit = BalanceLimit {
        lower: Some(0),
        upper: None,
        scope: LimitScope::Lifetime,
    };

    /// The fa-ctf example: cash 100; a pending outflow of 80 blocks a second
    /// 80 and an unrelated posted 30; a pending inflow never finances.
    #[test]
    fn pending_outflows_reserve_and_pending_inflows_never_finance() {
        let funded = cell(100, 0, 0, 0);
        let mut hold = Movement::default();
        hold.reserve(Side::Credit, 80).unwrap();
        let held = apply(&funded, Side::Debit, &FLOOR, &hold).unwrap().unwrap();
        assert_eq!(
            held,
            LimitCell {
                credits_pending: 80,
                generation: 1,
                ..funded
            }
        );
        assert!(matches!(
            apply(&held, Side::Debit, &FLOOR, &hold).unwrap(),
            Err(Breach::Lower {
                bound: 0,
                net: 100,
                pending_out: 80,
                outflow: 80,
                after: Some(-60)
            })
        ));
        let mut spend = Movement::default();
        spend.post(Side::Credit, 30).unwrap();
        assert!(matches!(
            apply(&held, Side::Debit, &FLOOR, &spend).unwrap(),
            Err(Breach::Lower {
                outflow: 30,
                after: Some(-10),
                ..
            })
        ));
        let mut inflow_hold = Movement::default();
        inflow_hold.reserve(Side::Debit, 1_000).unwrap();
        let with_inflow = apply(&held, Side::Debit, &FLOOR, &inflow_hold)
            .unwrap()
            .unwrap();
        assert!(
            apply(&with_inflow, Side::Debit, &FLOOR, &spend)
                .unwrap()
                .is_err()
        );
        let mut twenty = Movement::default();
        twenty.post(Side::Credit, 20).unwrap();
        assert!(
            apply(&with_inflow, Side::Debit, &FLOOR, &twenty)
                .unwrap()
                .is_ok()
        );
    }

    /// Posting 60 of an 80 hold releases the full 80: pending −80, posted +60.
    #[test]
    fn a_resolution_releases_the_full_hold_and_never_reduces_availability() {
        let held = cell(100, 0, 0, 80);
        let mut posts = Movement::default();
        posts.release(Side::Credit, 80).unwrap();
        posts.post(Side::Credit, 60).unwrap();
        let next = apply(&held, Side::Debit, &FLOOR, &posts).unwrap().unwrap();
        assert_eq!((next.credits_posted, next.credits_pending), (60, 0));
        let mut over = Movement::default();
        over.release(Side::Credit, 81).unwrap();
        assert!(matches!(
            apply(&held, Side::Debit, &FLOOR, &over),
            Err(KernelError::Corrupt(_))
        ));
    }

    /// An entry that does not worsen a side is admitted on it even when the
    /// account sits outside the bound; an upper bound refuses only inflows.
    #[test]
    fn only_a_worsening_side_is_judged() {
        let floor_100 = BalanceLimit {
            lower: Some(100),
            upper: Some(150),
            scope: LimitScope::Lifetime,
        };
        let mut deposit = Movement::default();
        deposit.post(Side::Debit, 50).unwrap();
        let after = apply(&LimitCell::default(), Side::Debit, &floor_100, &deposit)
            .unwrap()
            .unwrap();
        let mut big = Movement::default();
        big.post(Side::Debit, 101).unwrap();
        assert!(matches!(
            apply(&after, Side::Debit, &floor_100, &big).unwrap(),
            Err(Breach::Upper {
                inflow: 101,
                after: Some(151),
                ..
            })
        ));
        let mut pending_in = Movement::default();
        pending_in.reserve(Side::Debit, 101).unwrap();
        assert!(
            apply(&after, Side::Debit, &floor_100, &pending_in)
                .unwrap()
                .is_err()
        );
        // Credit-normal: a loan facility capped at 500 drawn.
        let facility = BalanceLimit {
            lower: None,
            upper: Some(500),
            scope: LimitScope::Lifetime,
        };
        let mut draw = Movement::default();
        draw.post(Side::Credit, 500).unwrap();
        let drawn = apply(&LimitCell::default(), Side::Credit, &facility, &draw)
            .unwrap()
            .unwrap();
        let mut one = Movement::default();
        one.post(Side::Credit, 1).unwrap();
        assert!(
            apply(&drawn, Side::Credit, &facility, &one)
                .unwrap()
                .is_err()
        );
        let mut repay = Movement::default();
        repay.post(Side::Debit, 1).unwrap();
        assert!(
            apply(&drawn, Side::Credit, &facility, &repay)
                .unwrap()
                .is_ok()
        );
    }

    /// Plan §6.1 / review D2: a refusal renders amounts at the unit's scale,
    /// never a raw mantissa as whole units; the fix is postable as written.
    #[test]
    fn refusals_render_amounts_at_the_units_scale() {
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let held = cell(100, 0, 0, 80);
        let mut spend = Movement::default();
        spend.post(Side::Credit, 30).unwrap();
        let breach = apply(&held, Side::Debit, &FLOOR, &spend)
            .unwrap()
            .unwrap_err();
        let r = refusal(&breach, "1000", None, usd, &units);
        assert_eq!(r.code, "FA-REF-090");
        assert!(r.message.contains("moves 0.30 USD out"), "{r}");
        assert!(r.message.contains("net 1.00 USD"), "{r}");
        assert!(r.message.contains("reserved outflows 0.80 USD"), "{r}");
        assert!(r.message.contains("= -0.10 USD"), "{r}");
        assert!(r.message.contains("lower bound 0.00 USD"), "{r}");
        assert!(r.fix.contains("at most 0.20 USD"), "{r}");
        let unregistered = refusal(&breach, "1000", None, UnitId(u32::MAX), &units);
        assert!(
            unregistered.fix.contains("mantissa of unregistered unit"),
            "{unregistered}"
        );
    }

    /// Plan §5.5 Balancing: an outflow may move `net − pending_out − lower`,
    /// an inflow `upper − net − pending_in`; an unbounded direction is
    /// `None`; nothing available is `0`, never negative.
    #[test]
    fn admissible_is_the_room_on_the_legs_side() {
        let cap = BalanceLimit {
            lower: Some(0),
            upper: Some(1_000),
            scope: LimitScope::Period,
        };
        let held = cell(100, 0, 500, 80);
        assert_eq!(
            admissible(&held, Side::Debit, &cap, Side::Credit).unwrap(),
            Some(20)
        );
        assert_eq!(
            admissible(&held, Side::Debit, &cap, Side::Debit).unwrap(),
            Some(400)
        );
        assert_eq!(
            admissible(&cell(0, 0, 0, 80), Side::Debit, &cap, Side::Credit).unwrap(),
            Some(0)
        );
        assert_eq!(
            admissible(&held, Side::Debit, &FLOOR, Side::Debit).unwrap(),
            None
        );
        // Credit-normal: a facility drawn 500 of 500 has no room to draw.
        let facility = BalanceLimit {
            lower: None,
            upper: Some(500),
            scope: LimitScope::Lifetime,
        };
        assert_eq!(
            admissible(&cell(0, 500, 0, 0), Side::Credit, &facility, Side::Credit).unwrap(),
            Some(0)
        );
        assert_eq!(
            admissible(&cell(0, 500, 0, 0), Side::Credit, &facility, Side::Debit).unwrap(),
            None
        );
        // The i128 edges saturate exactly: a floor of i128::MIN is room for
        // any request.
        let low = BalanceLimit {
            lower: Some(i128::MIN),
            upper: None,
            scope: LimitScope::Lifetime,
        };
        assert_eq!(
            admissible(&cell(i128::MAX, 0, 0, 0), Side::Debit, &low, Side::Credit).unwrap(),
            Some(i128::MAX)
        );
        // Bounded overflow leaves no room; it must never become the None
        // that the posting kernel interprets as an unbounded direction.
        assert_eq!(
            admissible(
                &cell(0, i128::MAX, 0, i128::MAX),
                Side::Debit,
                &low,
                Side::Credit
            )
            .unwrap(),
            Some(0)
        );
        let high = BalanceLimit {
            lower: None,
            upper: Some(i128::MAX),
            scope: LimitScope::Lifetime,
        };
        assert_eq!(
            admissible(&cell(i128::MAX, 0, 1, 0), Side::Debit, &high, Side::Debit).unwrap(),
            Some(0)
        );
        assert_ne!(
            period_cell_vid(VId(1), "P01"),
            period_cell_vid(VId(1), "P02")
        );
        assert_ne!(period_cell_vid(VId(1), "P01"), limit_cell_vid(VId(1)));
    }

    #[test]
    fn upper_refusal_names_the_exact_room_after_reserved_inflows() {
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let upper = BalanceLimit {
            lower: None,
            upper: Some(i128::MAX),
            scope: LimitScope::Lifetime,
        };
        // Upper - net would overflow, although subtracting the reserved
        // inflows afterwards gives MAX - 10, a representable capacity.
        let before = cell(0, 10, 20, 0);
        let room = i128::MAX - 10;
        assert_eq!(
            admissible(&before, Side::Debit, &upper, Side::Debit).unwrap(),
            Some(room)
        );
        let mut too_much = Movement::default();
        too_much.post(Side::Debit, room + 1).unwrap();
        let breach = apply(&before, Side::Debit, &upper, &too_much)
            .unwrap()
            .unwrap_err();
        assert!(matches!(breach, Breach::Upper { .. }));
        let refusal = refusal(&breach, "cash", None, usd, &units);
        assert!(refusal.fix.contains(&format!(
            "move at most {} into `cash`",
            Amount::new(usd, room).render(&units)
        )));
        // The amount the refusal names is actually admissible, with the
        // resulting net plus reservations exactly equal to the bound.
        let mut corrected = Movement::default();
        corrected.post(Side::Debit, room).unwrap();
        let after = apply(&before, Side::Debit, &upper, &corrected)
            .unwrap()
            .unwrap();
        let (net, _, pending_in) = after.availability(Side::Debit).unwrap();
        assert_eq!(net.checked_add(pending_in), Some(i128::MAX));
    }

    #[test]
    fn the_i128_edges_are_exact() {
        let max = i128::MAX;
        let mut spend = Movement::default();
        spend.post(Side::Credit, max).unwrap();
        let low = BalanceLimit {
            lower: Some(i128::MIN),
            upper: None,
            scope: LimitScope::Lifetime,
        };
        // net 0 − pending max − max is below i128::MIN, below the lowest bound.
        assert!(matches!(
            apply(&cell(0, 0, 0, max), Side::Debit, &low, &spend).unwrap(),
            Err(Breach::Lower { after: None, .. })
        ));
        assert!(matches!(
            apply(&cell(0, max, 0, 0), Side::Debit, &low, &spend).unwrap(),
            Err(Breach::Ceiling)
        ));
        assert_ne!(limit_cell_vid(VId(1)), limit_cell_vid(VId(2)));
        assert!(
            !BalanceLimit {
                lower: None,
                upper: None,
                scope: LimitScope::Period,
            }
            .is_well_formed()
        );
        assert!(
            !BalanceLimit {
                lower: Some(2),
                upper: Some(1),
                scope: LimitScope::Lifetime,
            }
            .is_well_formed()
        );
    }

    #[test]
    fn decode_bound_rejects_stray_or_mismatched_effective_period() {
        let account = VId(42);
        let lifetime = LimitCell::default();
        let make_row = |vid: VId, props: Vec<(PropertyKeyId, CanonicalScalar)>| VertexRow {
            vid,
            birth_ordinal: 0,
            created_at: fgdb_types::CommitSeq(1),
            retired_at: None,
            labels: vec![label::LIMIT_CELL],
            props,
        };

        // Positive controls: matching lifetime and period cells decode cleanly.
        let lifetime_row = make_row(
            limit_cell_vid(account),
            lifetime.create_props(account, None).unwrap(),
        );
        assert_eq!(
            LimitCell::decode_bound(&lifetime_row, account, None).unwrap(),
            lifetime
        );
        let period_row = make_row(
            period_cell_vid(account, "2026-01"),
            lifetime.create_props(account, Some("2026-01")).unwrap(),
        );
        assert_eq!(
            LimitCell::decode_bound(&period_row, account, Some("2026-01")).unwrap(),
            lifetime
        );

        // Negative controls: lifetime cell carrying a stray effective_period
        // (valid text or corrupt type) is refused as Corrupt, matching
        // `fa verify availability`.
        let mut stray_text_props = lifetime.create_props(account, None).unwrap();
        stray_text_props.push((
            property::EFFECTIVE_PERIOD,
            scalar_text("effective_period", "2026-01").unwrap(),
        ));
        let stray_text = make_row(limit_cell_vid(account), stray_text_props);
        assert!(matches!(
            LimitCell::decode_bound(&stray_text, account, None),
            Err(KernelError::Corrupt(msg)) if msg.contains("stray effective_period")
        ));

        let mut stray_int_props = lifetime.create_props(account, None).unwrap();
        stray_int_props.push((property::EFFECTIVE_PERIOD, CanonicalScalar::Int(1)));
        let stray_int = make_row(limit_cell_vid(account), stray_int_props);
        assert!(matches!(
            LimitCell::decode_bound(&stray_int, account, None),
            Err(KernelError::Corrupt(_))
        ));

        // Period cell with missing or wrong effective_period is still refused.
        assert!(matches!(
            LimitCell::decode_bound(&lifetime_row, account, Some("2026-01")),
            Err(KernelError::Corrupt(_))
        ));
        assert!(matches!(
            LimitCell::decode_bound(&period_row, account, Some("2026-02")),
            Err(KernelError::Corrupt(_))
        ));
    }

    #[test]
    fn effective_from_period_keeps_prior_bound_on_earlier_open_periods() {
        use limit_change_test_harness::LimitHarness;

        let mut h = LimitHarness::new(131);
        let approver_cap = h.cap_approver.clone();

        // 1. Attach Period limit (upper = 100.00 USD) starting from FY2026-P02 while FY2026-P01 is STILL OPEN.
        let p02_cap = BalanceLimit {
            lower: None,
            upper: Some(10_000),
            scope: LimitScope::Period,
        };
        let add_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(p02_cap),
                effective_from_period: Some("FY2026-P02".into()),
                allow_existing_breach: false,
                reason: "cap expense starting in P02".into(),
            },
            b"eff:add-p02",
            132,
            std::slice::from_ref(&approver_cap),
        );
        h.runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, add_req,
            ))
            .unwrap()
            .unwrap();

        // Posting 200.00 USD in still-open P01 MUST succeed (P01 predates effective_from_period).
        let p01_ok = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            20_000,
            h.day_p01,
            b"eff:p01-unbounded",
            133,
        );
        h.post_entry(p01_ok)
            .expect("earlier open period P01 must remain unbounded before effective_from_period");

        // Posting 200.00 USD in P02 MUST be refused under P02's 100.00 USD cap.
        let p02_bad = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            20_000,
            h.day_p02,
            b"eff:p02-breach",
            134,
        );
        let err_p02 = h
            .post_entry(p02_bad)
            .expect_err("P02 must enforce its new 100 USD cap");
        assert_eq!(err_p02.code, code::AVAILABILITY_UPPER);

        // 2. Now open FY2026-P03 and raise the Period limit to 500.00 USD effective from FY2026-P03.
        let open_p03 = h.seal("open P03", 135);
        h.runtime
            .block_on(crate::period::transition_period(
                &mut h.db,
                &h.ctx,
                &h.book,
                "FY2026-P03",
                PeriodTransition::Open,
                limit_change_test_harness::AUTHOR,
                1,
                b"open:p03-eff",
                open_p03,
                &h.cap_author,
                &[],
            ))
            .unwrap()
            .unwrap();
        let p03_cap = BalanceLimit {
            lower: None,
            upper: Some(50_000),
            scope: LimitScope::Period,
        };
        let raise_p03 = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: Some(p02_cap),
                new_limit: Some(p03_cap),
                effective_from_period: Some("FY2026-P03".into()),
                allow_existing_breach: false,
                reason: "raise budget to 500 USD from P03".into(),
            },
            b"eff:raise-p03",
            136,
            &[approver_cap],
        );
        h.runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, raise_p03,
            ))
            .unwrap()
            .unwrap();

        // Still-open P02 MUST still enforce its prior 100.00 USD bound (NOT retroactively raised to 500.00 USD!).
        let p02_still_capped = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            20_000,
            h.day_p02,
            b"eff:p02-still-100",
            137,
        );
        let err_p02_again = h
            .post_entry(p02_still_capped)
            .expect_err("P02 must retain prior 100 USD bound after P03 raise");
        assert_eq!(err_p02_again.code, code::AVAILABILITY_UPPER);

        // P03 enforces the new 500.00 USD bound: 200.00 USD succeeds!
        let p03_ok = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            20_000,
            DateDay::from_ymd(2026, 3, 15).unwrap(),
            b"eff:p03-ok",
            138,
        );
        h.post_entry(p03_ok)
            .expect("P03 must admit 200 USD under new 500 USD cap");
    }

    #[test]
    fn scope_change_between_lifetime_and_period_deactivates_old_cells_and_refreshes_new_scope() {
        use limit_change_test_harness::LimitHarness;

        let mut h = LimitHarness::new(141);
        h.close_opening_period(140);
        let approver_cap = h.cap_approver.clone();
        let old_life = BalanceLimit {
            lower: Some(0),
            upper: Some(100_000),
            scope: LimitScope::Lifetime,
        };
        let p1 = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            30_000,
            h.day_p01,
            b"scope:p01-300",
            142,
        );
        h.post_entry(p1).unwrap();

        let per_lim = BalanceLimit {
            lower: Some(0),
            upper: Some(50_000),
            scope: LimitScope::Period,
        };
        // Item 14.4: switching Lifetime -> Period from P02 while earlier P01 is
        // still open would leave P01 unbounded and MUST be refused.
        let to_period_open_p01 = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.cash,
                old_limit: Some(old_life),
                new_limit: Some(per_lim),
                effective_from_period: Some("FY2026-P02".into()),
                allow_existing_breach: false,
                reason: "switch cash to period cap while P01 open".into(),
            },
            b"scope:to-period-refused",
            143,
            std::slice::from_ref(&approver_cap),
        );
        let err_open_p01 = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db,
                &h.ctx,
                &h.book,
                to_period_open_p01,
            ))
            .unwrap()
            .expect_err("Lifetime -> Period with open earlier period must be refused");
        assert_eq!(err_open_p01.code, code::STRUCTURE, "{err_open_p01}");
        assert!(
            err_open_p01.message.contains("`FY2026-P01` is Open"),
            "{err_open_p01}"
        );
        assert!(
            err_open_p01.fix.contains("--from-period FY2026-P01"),
            "{err_open_p01}"
        );

        // Close P01 first, then Lifetime -> Period from P02 succeeds!
        for tr in [PeriodTransition::SoftClose, PeriodTransition::Close] {
            h.move_period("FY2026-P01", tr, 143);
        }

        let to_period = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.cash,
                old_limit: Some(old_life),
                new_limit: Some(per_lim),
                effective_from_period: Some("FY2026-P02".into()),
                allow_existing_breach: false,
                reason: "switch cash to period cap".into(),
            },
            b"scope:to-period",
            143,
            std::slice::from_ref(&approver_cap),
        );
        h.runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, to_period,
            ))
            .unwrap()
            .unwrap();

        let life_row = h.db.vertex(cell_vid(h.cash, None)).unwrap().unwrap();
        assert_eq!(
            prop(&life_row, property::LIMIT_SCOPE),
            Some(&CanonicalScalar::Int(CELL_SCOPE_DEACTIVATED))
        );

        let p2_bad = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            60_000,
            h.day_p02,
            b"scope:p02-600",
            144,
        );
        assert_eq!(
            h.post_entry(p2_bad).unwrap_err().code,
            code::AVAILABILITY_UPPER
        );
        let p2_ok = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            40_000,
            h.day_p02,
            b"scope:p02-400",
            145,
        );
        h.post_entry(p2_ok).unwrap();

        let back_life = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.cash,
                old_limit: Some(per_lim),
                new_limit: Some(old_life),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "switch cash back to lifetime".into(),
            },
            b"scope:back-life",
            146,
            &[approver_cap],
        );
        let rec = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, back_life,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(rec.observed_net, 70_000);
        let p02_row =
            h.db.vertex(cell_vid(h.cash, Some("FY2026-P02")))
                .unwrap()
                .unwrap();
        assert_eq!(
            prop(&p02_row, property::LIMIT_SCOPE),
            Some(&CanonicalScalar::Int(CELL_SCOPE_DEACTIVATED))
        );

        let over_life = h.make_post_req(
            EntryClass::ORIGINAL,
            h.cash,
            h.rev,
            40_000,
            h.day_p02,
            b"scope:over-life",
            147,
        );
        assert_eq!(
            h.post_entry(over_life).unwrap_err().code,
            code::AVAILABILITY_UPPER
        );
    }

    #[test]
    fn attaching_limit_folds_finalized_migration_balances_into_new_cell() {
        use crate::migration::{
            RunBody, RunControlRequest, RunMode, TrialBalanceLine, open_proposal, open_run,
            plan_run_transition, transition_run,
        };
        use fa_model::PeriodRef;
        use limit_change_test_harness::{APPROVER, AUTHOR, LimitHarness};

        let mut h = LimitHarness::new(151);
        h.close_opening_period(150);
        h.lock_opening_period(149);
        let opening = DateDay::from_ymd(2026, 1, 1).unwrap();
        let cap_approver2 = Capability::embedded(VId(703), &["approve"]).unwrap();

        let tb_doc = crate::evidence::Document {
            book_id: h.book.book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: AUTHOR,
            bytes: b"legacy-tb-opening-800".to_vec(),
        };
        h.runtime
            .block_on(crate::evidence::add_document(
                &mut h.db, &h.ctx, &h.book, &tb_doc,
            ))
            .unwrap()
            .unwrap();
        let tb_ev = tb_doc.evidence_ref(1);
        let body = RunBody {
            book_id: h.book.book_id,
            run_key: "limit-mig-opening".into(),
            source_system: "legacy-gl".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: tb_doc.oid(),
            opening_date: opening,
            lines: vec![
                TrialBalanceLine {
                    account_code: "4000".into(),
                    unit: h.usd,
                    mantissa: -80_000,
                },
                TrialBalanceLine {
                    account_code: "5100".into(),
                    unit: h.usd,
                    mantissa: 80_000,
                },
            ],
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let mig_cap = Capability::embedded(AUTHOR, &["read", "post", "migrate"]).unwrap();
        let open_prop = open_proposal(
            &h.book,
            AUTHOR,
            &body,
            vec![tb_ev],
            b"mig:open",
            h.seal("open migration", 153),
        )
        .unwrap();
        h.runtime
            .block_on(open_run(
                &mut h.db,
                &h.ctx,
                &h.book,
                &body,
                RunControlRequest {
                    proposal: open_prop,
                    capability: mig_cap.clone(),
                    approvals: Vec::new(),
                },
            ))
            .unwrap()
            .unwrap();

        let legs = vec![
            LegPayload::simple(Side::Debit, h.unlimited, Amount::new(h.usd, 80_000)),
            LegPayload::simple(Side::Credit, h.rev, Amount::new(h.usd, 80_000)),
        ];
        let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
        let chunk_prop = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::MIGRATION,
            effective_date: opening,
            document_date: Some(opening),
            description: h.seal("migrated 5100 balance", 154),
            effective_period: Some(PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: "FY2026-OPEN".into(),
            }),
            legs,
            control: None,
            unit_totals,
            base_totals: None,
            idempotency_key: b"mig:chunk:1".to_vec(),
            origin: EntryOrigin::Migration {
                run_ref: body.vid(),
                source_system: body.source_system.clone(),
                source_id: h.seal("legacy-1", 155),
                source_recorded_at_ns: None,
                source_entered_by: None,
                source_approved_by: None,
                batch_oid: tb_doc.oid(),
            },
            principal_ref: AUTHOR,
            session_ref: None,
            evidence: vec![tb_ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let chunk_digest = chunk_prop.proposal_digest().unwrap();
        let chunk_apprs: Vec<_> = [&h.cap_approver, &cap_approver2]
            .into_iter()
            .map(|cap| {
                h.runtime
                    .block_on(crate::signed_approval::approve(
                        &mut h.db,
                        &h.ctx,
                        &h.book,
                        crate::policy::ApprovalRequest {
                            capability: cap.clone(),
                            approved_proposal_digest: chunk_digest,
                            role: 1,
                        },
                        None,
                    ))
                    .unwrap()
                    .unwrap()
                    .approval()
            })
            .collect();
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &h.ctx,
                &h.book,
                crate::post::PostRequest {
                    proposal: chunk_prop,
                    approvals: chunk_apprs,
                    capability: mig_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        let fin_prop = plan_run_transition(
            &h.db,
            &h.book,
            body.vid(),
            crate::migration::kind::FINALIZE,
            AUTHOR,
            b"mig:finalize",
            h.seal("finalize migration", 156),
        )
        .unwrap()
        .unwrap();
        let fin_digest = fin_prop.proposal_digest().unwrap();
        let fin_apprs: Vec<_> = [&h.cap_approver, &cap_approver2]
            .into_iter()
            .map(|cap| {
                h.runtime
                    .block_on(crate::signed_approval::approve(
                        &mut h.db,
                        &h.ctx,
                        &h.book,
                        crate::policy::ApprovalRequest {
                            capability: cap.clone(),
                            approved_proposal_digest: fin_digest,
                            role: 1,
                        },
                        None,
                    ))
                    .unwrap()
                    .unwrap()
                    .approval()
            })
            .collect();
        h.runtime
            .block_on(transition_run(
                &mut h.db,
                &h.ctx,
                &h.book,
                RunControlRequest {
                    proposal: fin_prop,
                    capability: mig_cap,
                    approvals: fin_apprs,
                },
            ))
            .unwrap()
            .unwrap();

        let approver_cap = h.cap_approver.clone();
        let too_low_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(BalanceLimit {
                    lower: None,
                    upper: Some(50_000),
                    scope: LimitScope::Lifetime,
                }),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "too low cap ignoring migration".into(),
            },
            b"mig:lim-too-low",
            157,
            std::slice::from_ref(&approver_cap),
        );
        let err = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db,
                &h.ctx,
                &h.book,
                too_low_req,
            ))
            .unwrap()
            .expect_err("attaching 500 USD cap must see 800 USD finalized migration balance");
        assert_eq!(err.code, code::AVAILABILITY_UPPER, "{err}");

        let ok_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(BalanceLimit {
                    lower: None,
                    upper: Some(100_000),
                    scope: LimitScope::Lifetime,
                }),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "cap 5100 at 1000 USD".into(),
            },
            b"mig:lim-1000",
            158,
            &[approver_cap],
        );
        let rec = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, ok_req,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(rec.observed_net, 80_000);
        assert_eq!(rec.event.approvers, vec![APPROVER]);

        let over = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            30_000,
            h.day_p01,
            b"mig:post-300",
            159,
        );
        assert_eq!(
            h.post_entry(over).unwrap_err().code,
            code::AVAILABILITY_UPPER
        );
        let fits = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            20_000,
            h.day_p01,
            b"mig:post-200",
            160,
        );
        h.post_entry(fits).expect("800 + 200 = 1000 USD must fit");
    }

    #[test]
    fn a_closed_later_period_keeps_its_prior_bound_when_an_entry_in_it_is_reversed() {
        use limit_change_test_harness::LimitHarness;

        let mut h = LimitHarness::new(161);
        h.close_opening_period(160);
        let approver_cap = h.cap_approver.clone();

        // In P03, while the account has no limit: 250 USD spent, 200 USD of it
        // taken back. Then P03 is Closed behind Open P02.
        let day_p03 = DateDay::from_ymd(2026, 3, 15).unwrap();
        h.move_period("FY2026-P03", PeriodTransition::Open, 162);
        let spent = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            25_000,
            day_p03,
            b"closed-later:p03-spent",
            168,
        );
        h.post_entry(spent).unwrap();
        let refund = h.make_post_req(
            EntryClass::ORIGINAL,
            h.rev,
            h.unlimited,
            20_000,
            day_p03,
            b"closed-later:p03-refund",
            169,
        );
        let refunded = h.post_entry(refund.clone()).unwrap();
        for tr in [PeriodTransition::SoftClose, PeriodTransition::Close] {
            h.move_period("FY2026-P03", tr, 162);
        }

        // Attach Period limit (upper = 100 USD) on `h.unlimited` effective from P02 while P03 is Closed.
        // P03 must receive an UNBOUNDED cell (never missing, never silently capped at 100 USD!).
        let lim100 = BalanceLimit {
            lower: None,
            upper: Some(10_000),
            scope: LimitScope::Period,
        };
        let add = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(lim100),
                effective_from_period: Some("FY2026-P02".into()),
                allow_existing_breach: false,
                reason: "cap from P02 while P03 closed".into(),
            },
            b"closed-later:add",
            163,
            std::slice::from_ref(&approver_cap),
        );
        h.runtime
            .block_on(record_account_limit_change(&mut h.db, &h.ctx, &h.book, add))
            .unwrap()
            .unwrap();

        let head1 = h.db.frontier().unwrap();
        assert_eq!(
            account_limit_for_period_at(&h.db, &h.book, h.unlimited, Some("FY2026-P01"), head1)
                .unwrap(),
            None
        );
        assert_eq!(
            account_limit_for_period_at(&h.db, &h.book, h.unlimited, Some("FY2026-P02"), head1)
                .unwrap(),
            Some(lim100)
        );
        assert_eq!(
            account_limit_for_period_at(&h.db, &h.book, h.unlimited, Some("FY2026-P03"), head1)
                .unwrap(),
            None,
            "closed P03 behind open P02 must remain unbounded"
        );

        // Taking the refund back leaves 250 USD in P03, above the 100 USD cap
        // that starts in P02. P03 was closed when the cap came, so it has none.
        h.reverse_entry(
            &refund,
            refunded.entry_ref(),
            b"closed-later:p03-refund-back",
            164,
        )
        .expect("closed P03 has an unbounded cell and admits the reversal");

        // P02 has the cap, and a reversal there is held to it like any other
        // entry: 90 USD spent, 50 taken back, 60 more spent.
        let p02_spent = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            9_000,
            h.day_p02,
            b"closed-later:p02-spent",
            165,
        );
        h.post_entry(p02_spent).unwrap();
        let p02_refund = h.make_post_req(
            EntryClass::ORIGINAL,
            h.rev,
            h.unlimited,
            5_000,
            h.day_p02,
            b"closed-later:p02-refund",
            170,
        );
        let p02_refunded = h.post_entry(p02_refund.clone()).unwrap();
        let p02_more = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            6_000,
            h.day_p02,
            b"closed-later:p02-more",
            171,
        );
        h.post_entry(p02_more).unwrap();
        let capped = h
            .reverse_entry(
                &p02_refund,
                p02_refunded.entry_ref(),
                b"closed-later:p02-refund-back",
                172,
            )
            .expect_err("P02 stands at its cap of 100 USD");
        assert_eq!(capped.code, code::AVAILABILITY_UPPER, "{capped}");

        // Now test modifying an EXISTING Period limit while P04 is Closed behind open P02:
        // P04 starts inheriting lim100, then is Closed, then limit is raised to 500 USD from P02 ->
        // P04 MUST be pinned at lim100 (NOT silently raised to 500 USD!).
        for (key, tr) in [
            (b"p04:open".as_slice(), PeriodTransition::Open),
            (b"p04:soft".as_slice(), PeriodTransition::SoftClose),
            (b"p04:close".as_slice(), PeriodTransition::Close),
        ] {
            let d = h.seal("transition P04", 166);
            h.runtime
                .block_on(crate::period::transition_period(
                    &mut h.db,
                    &h.ctx,
                    &h.book,
                    "FY2026-P04",
                    tr,
                    limit_change_test_harness::AUTHOR,
                    1,
                    key,
                    d,
                    &h.cap_author,
                    &[],
                ))
                .unwrap()
                .unwrap();
        }
        let lim500 = BalanceLimit {
            lower: None,
            upper: Some(50_000),
            scope: LimitScope::Period,
        };
        let raise = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: Some(lim100),
                new_limit: Some(lim500),
                effective_from_period: Some("FY2026-P02".into()),
                allow_existing_breach: false,
                reason: "raise to 500 from P02 while P04 closed".into(),
            },
            b"closed-later:raise",
            167,
            &[approver_cap],
        );
        h.runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, raise,
            ))
            .unwrap()
            .unwrap();
        let head2 = h.db.frontier().unwrap();
        assert_eq!(
            account_limit_for_period_at(&h.db, &h.book, h.unlimited, Some("FY2026-P04"), head2)
                .unwrap(),
            Some(lim100),
            "closed P04 must remain pinned at prior 100 USD bound"
        );
        assert_eq!(
            account_limit_for_period_at(&h.db, &h.book, h.unlimited, Some("FY2026-P02"), head2)
                .unwrap(),
            Some(lim500)
        );
    }

    #[test]
    fn first_limit_prepare_commit_conflicts_with_interleaved_post_and_rejects_lifetime_period_and_persists_breach_on_retry()
     {
        use limit_change_test_harness::LimitHarness;

        let mut h = LimitHarness::new(171);
        let approver_cap = h.cap_approver.clone();

        // 1. Item 14.5: Lifetime limit with effective_from_period MUST be refused.
        let bad_life = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(BalanceLimit {
                    lower: None,
                    upper: Some(10_000),
                    scope: LimitScope::Lifetime,
                }),
                effective_from_period: Some("FY2026-P01".into()),
                allow_existing_breach: false,
                reason: "lifetime cannot name period".into(),
            },
            b"first-lim:bad-life",
            172,
            std::slice::from_ref(&approver_cap),
        );
        let err_life = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, bad_life,
            ))
            .unwrap()
            .expect_err("Lifetime limit with effective_from_period must be refused");
        assert_eq!(err_life.code, code::STRUCTURE, "{err_life}");

        // 2. Item 14.3: First limit on an unlimited account prepared before a concurrent
        //    post commits MUST conflict at commit so the post cannot slip past the new cell!
        let first_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(BalanceLimit {
                    lower: None,
                    upper: Some(10_000),
                    scope: LimitScope::Lifetime,
                }),
                effective_from_period: None,
                allow_existing_breach: false,
                reason: "attach first cap 100 USD".into(),
            },
            b"first-lim:race",
            173,
            std::slice::from_ref(&approver_cap),
        );
        let prep = match prepare_account_limit_change(&mut h.db, &h.ctx, &h.book, first_req)
            .unwrap()
            .unwrap()
        {
            LimitChangePreparation::Prepared(p) => p,
            LimitChangePreparation::AlreadyRecorded(_) => panic!("expected fresh preparation"),
        };
        let concurrent_post = h.make_post_req(
            EntryClass::ORIGINAL,
            h.unlimited,
            h.rev,
            25_000,
            h.day_p01,
            b"first-lim:interleaved-post",
            174,
        );
        h.post_entry(concurrent_post)
            .expect("concurrent post on still-unlimited account commits first");
        let race_err = h
            .runtime
            .block_on(prep.commit(&mut h.db, &h.ctx))
            .unwrap()
            .expect_err(
                "prepared first limit must conflict after concurrent post advances frontier",
            );
        // The first limit is folded from the whole journal, so any commit in
        // between makes it stale (plan §5.10).
        assert_eq!(
            (race_err.code, race_err.exit),
            (code::PLAN_INVALIDATED, exit::CONFLICT),
            "{race_err}"
        );

        // 3. Item 14.6: Tightening with allow_existing_breach = true durably records the
        //    observed balance and ExistingBreachFinding, returned identically on retry
        //    AND via account_limit_history_at!
        let breach_req = h.make_limit_req(
            AccountLimitChangeSpec {
                account: h.unlimited,
                old_limit: None,
                new_limit: Some(BalanceLimit {
                    lower: None,
                    upper: Some(10_000),
                    scope: LimitScope::Lifetime,
                }),
                effective_from_period: None,
                allow_existing_breach: true,
                reason: "attach 100 USD cap acknowledging existing 250 USD balance".into(),
            },
            b"first-lim:breach-record",
            175,
            &[approver_cap],
        );
        let first_recorded = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db,
                &h.ctx,
                &h.book,
                breach_req.clone(),
            ))
            .unwrap()
            .unwrap();
        assert!(!first_recorded.already_recorded);
        assert_eq!(first_recorded.observed_net, 25_000);
        assert_eq!(first_recorded.existing_breaches.len(), 1);
        assert_eq!(first_recorded.existing_breaches[0].net, 25_000);
        assert_eq!(
            first_recorded.existing_breaches[0].breached_upper,
            Some(10_000)
        );

        // Idempotent retry MUST return the exact recorded balance and breaches (NOT 0 / empty!).
        let retried = h
            .runtime
            .block_on(record_account_limit_change(
                &mut h.db, &h.ctx, &h.book, breach_req,
            ))
            .unwrap()
            .unwrap();
        assert!(retried.already_recorded);
        assert_eq!(retried.observed_net, 25_000);
        assert_eq!(retried.existing_breaches, first_recorded.existing_breaches);

        let history =
            account_limit_history_at(&h.db, &h.book, h.unlimited, h.db.frontier().unwrap())
                .unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].observed_net, 25_000);
        assert_eq!(
            history[0].existing_breaches,
            first_recorded.existing_breaches
        );
    }
}
