//! Number sequences (plan §11.3): gaps in the numeric tail of external ids,
//! per system and prefix — the completeness assertion's mechanical half.
//! External ids are erasable; the finding cites the two entries bounding a
//! gap and reports its size, never the ids themselves.

use std::collections::BTreeMap;

use fa_journal::KernelError;
use fa_journal::genesis::BookContext;
use fgdb_types::VId;

use crate::amount::amount_share_bps;
use crate::jet::{finding, ordinal, procedure_boilerplate};
use crate::{
    Cite, Finding, LanternError, MAX_CITES, Meter, Params, Procedure, Severity, Snapshot, Statistic,
};

/// The most bytes an external id is opened to.
pub const MAX_EXTERNAL_ID_BYTES: usize = 256;

/// Split `id` into its non-numeric prefix and its numeric tail (at most 18
/// digits, so it fits a `u64`); `None` when there is no tail or it is too
/// long.
#[must_use]
pub fn split_sequence(id: &str) -> Option<(&str, u64)> {
    let tail_start = id
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_digit())
        .last()
        .map(|(i, _)| i)?;
    let (prefix, digits) = id.split_at(tail_start);
    if digits.len() > 18 {
        return None;
    }
    digits.parse().ok().map(|n| (prefix, n))
}

/// `numbers.sequence_gaps`.
pub struct SequenceGaps {
    params: Params,
}
procedure_boilerplate!(SequenceGaps, "numbers.sequence_gaps");

impl Procedure for SequenceGaps {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let mut sequences: BTreeMap<(String, String), Vec<(u64, VId)>> = BTreeMap::new();
        let mut population = 0u64;
        for e in snapshot.live_postings()? {
            work.entry()?;
            for ext in &e.entry.proposal.external_ids {
                let Ok(id) = ext.id.open(&book.seal_key, MAX_EXTERNAL_ID_BYTES) else {
                    continue;
                };
                let Some((prefix, number)) = split_sequence(&id) else {
                    continue;
                };
                population += 1;
                sequences
                    .entry((ext.system.clone(), prefix.to_string()))
                    .or_default()
                    .push((number, e.vid));
            }
        }
        let mut out = Vec::new();
        for ((system, _), list) in sequences.iter_mut() {
            list.sort_unstable();
            work.compare(list.len() as u64)?;
            for pair in list.windows(2) {
                let (prev, next) = (pair[0], pair[1]);
                let missing = next.0.saturating_sub(prev.0).saturating_sub(1);
                if missing == 0 {
                    continue;
                }
                let mut cites = vec![prev.1, next.1];
                cites.sort_unstable();
                cites.dedup();
                out.push(finding(
                    Self::ID,
                    if missing <= 2 {
                        Severity::Low
                    } else {
                        Severity::Medium
                    },
                    Statistic::count("missing_numbers", missing, population),
                    cites.into_iter().map(Cite::Entry).collect(),
                    format!(
                        "system `{system}`: {missing} number(s) missing between two cited entries"
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `numbers.relative_size_factor`: ratio of the largest to the second-largest
/// live debit leg magnitude per party (or account) and unit (Nigrini RSF).
pub struct RelativeSizeFactor {
    params: Params,
}
procedure_boilerplate!(RelativeSizeFactor, "numbers.relative_size_factor");

impl Procedure for RelativeSizeFactor {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        _book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let min_rsf_bps = i128::from(self.params.get_u32("min_rsf_bps")?);
        let min_subset_size = self.params.get_u32("min_subset_size")? as usize;
        if min_subset_size < 2 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "min_subset_size".into(),
                message: "must be at least 2".into(),
            });
        }
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| e.vid);
        let mut groups: BTreeMap<(u8, u128, fa_money::UnitId), Vec<(i128, VId)>> = BTreeMap::new();
        let mut population = 0u64;
        for e in &live {
            work.entry()?;
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                if leg.side != fa_money::Side::Debit || leg.amount.mantissa <= 0 {
                    continue;
                }
                population += 1;
                let party_val = leg
                    .dimension_set
                    .iter()
                    .find(|(d, _)| *d == fa_model::PARTY_DIMENSION)
                    .map(|(_, v)| v.0);
                let key = match party_val {
                    Some(p) => (1u8, p, leg.amount.unit),
                    None => (0u8, leg.account_ref.0, leg.amount.unit),
                };
                groups
                    .entry(key)
                    .or_default()
                    .push((leg.amount.mantissa, e.vid));
            }
        }
        let mut out = Vec::new();
        for ((kind, id_raw, _unit), mut list) in groups {
            work.compare(list.len() as u64)?;
            if list.len() < min_subset_size {
                continue;
            }
            list.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let (top_mag, top_vid) = list[0];
            let (second_mag, second_vid) = list[1];
            if second_mag <= 0 {
                continue;
            }
            let rsf_bps = amount_share_bps(top_mag, second_mag, "rsf numerator")?;
            if rsf_bps >= min_rsf_bps {
                let mut cites = vec![Cite::Entry(top_vid)];
                if second_vid != top_vid {
                    cites.push(Cite::Entry(second_vid));
                }
                if kind == 0 && snapshot.accounts.contains_key(&VId(id_raw)) {
                    cites.push(Cite::Account(VId(id_raw)));
                }
                let severity = if min_rsf_bps
                    .checked_mul(2)
                    .is_some_and(|high| rsf_bps >= high)
                {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(finding(
                    Self::ID,
                    severity,
                    Statistic {
                        name: "rsf_bps".into(),
                        value: rsf_bps,
                        scale: 0,
                        population,
                    },
                    cites,
                    format!(
                        "largest debit {top_mag} vs second-largest {second_mag} across {} postings yields RSF {rsf_bps} bps (min_rsf_bps {min_rsf_bps})",
                        list.len()
                    ),
                ));
            }
        }
        Ok(out)
    }
}

/// `numbers.threshold_splitting`: regulatory and approval threshold splitting
/// (including 31 CFR 1010.311 $10,000.00 USD CTR rule).
pub struct ThresholdSplitting {
    params: Params,
}
procedure_boilerplate!(ThresholdSplitting, "numbers.threshold_splitting");

impl Procedure for ThresholdSplitting {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let threshold = self.params.get("threshold")?;
        let floor = self.params.get("floor")?;
        if floor <= 0 || floor >= threshold {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "floor".into(),
                message: "must be positive and strictly below threshold".into(),
            });
        }
        let window_days = i64::from(self.params.get_u32("window_days")?);
        let min_count = self.params.get_u32("min_count")? as usize;
        if min_count < 2 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "min_count".into(),
                message: "must be at least 2".into(),
            });
        }
        let currency = u16::try_from(self.params.get_u32("currency_iso4217")?).map_err(|_| {
            LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "currency_iso4217".into(),
                message: "must be in 1..=999".into(),
            }
        })?;
        if !(1..=999).contains(&currency) {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "currency_iso4217".into(),
                message: "must be in 1..=999".into(),
            });
        }
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| (e.entry.proposal.effective_date, e.vid));
        let population = live.len() as u64;
        type Key = (u8, u128, u128, u8);
        type Series = Vec<(fa_time::DateDay, i128, VId)>;
        let mut by_key: BTreeMap<Key, Series> = BTreeMap::new();
        for e in &live {
            work.entry()?;
            let mut by_scale: BTreeMap<u8, (i128, Option<u128>, Vec<u128>)> = BTreeMap::new();
            for leg in &e.entry.proposal.legs {
                work.leg()?;
                let Some(unit) = book.units.get(leg.amount.unit) else {
                    return Err(
                        KernelError::Corrupt("a leg names an unregistered unit".into()).into(),
                    );
                };
                if !matches!(unit.kind, fa_money::UnitKind::Currency { iso4217 } if iso4217 == currency)
                {
                    continue;
                }
                let slot = by_scale
                    .entry(unit.scale)
                    .or_insert_with(|| (0, None, Vec::new()));
                if let Some((_, v)) = leg
                    .dimension_set
                    .iter()
                    .find(|(d, _)| *d == fa_model::PARTY_DIMENSION)
                {
                    slot.1 = Some(slot.1.map_or(v.0, |prev| prev.min(v.0)));
                }
                slot.2.push(leg.account_ref.0);
                if leg.side == fa_money::Side::Debit {
                    slot.0 = slot
                        .0
                        .checked_add(leg.amount.mantissa)
                        .ok_or(LanternError::Overflow("threshold_splitting debit sum"))?;
                }
            }
            for (scale, (total_debit, party_dim, mut accts)) in by_scale {
                if total_debit >= floor && total_debit < threshold {
                    accts.sort_unstable();
                    accts.dedup();
                    let key = match party_dim {
                        Some(p) => (1u8, p, 0u128, scale),
                        None => {
                            let a0 = accts.first().copied().unwrap_or(0);
                            let a1 = accts.last().copied().unwrap_or(0);
                            (0u8, a0, a1, scale)
                        }
                    };
                    by_key.entry(key).or_default().push((
                        e.entry.proposal.effective_date,
                        total_debit,
                        e.vid,
                    ));
                }
            }
        }
        let mut out = Vec::new();
        for ((_kind, _k0, _k1, scale), list) in by_key {
            work.compare(list.len() as u64)?;
            if list.len() < min_count {
                continue;
            }
            // Candidate amounts are positive. Keep the whole date window's
            // sum while advancing either boundary only forwards; restarting
            // the scan at every failed anchor made negative runs quadratic.
            // Retain the original greedy full-window groups and work record.
            let (mut i, mut j, mut sum) = (0, 0, 0i128);
            while i < list.len() {
                work.checkpoint()?;
                let start_date = list[i].0;
                while j < list.len()
                    && i64::from(list[j].0.0) - i64::from(start_date.0) <= window_days
                {
                    work.checkpoint()?;
                    sum = sum
                        .checked_add(list[j].1)
                        .ok_or(LanternError::Overflow("split window sum"))?;
                    j += 1;
                }
                if j - i >= min_count && sum >= threshold {
                    let mut vids: Vec<_> = list[i..j].iter().map(|item| item.2).collect();
                    vids.sort_unstable();
                    vids.dedup();
                    let total_vids = vids.len();
                    let cited = if total_vids > MAX_CITES {
                        format!(" (the first {MAX_CITES} by entry id cited)")
                    } else {
                        String::new()
                    };
                    vids.truncate(MAX_CITES);
                    out.push(finding(
                        Self::ID,
                        Severity::High,
                        Statistic {
                            name: "split_total".into(),
                            value: sum,
                            scale,
                            population,
                        },
                        vids.iter().copied().map(Cite::Entry).collect(),
                        format!(
                            "{total_vids} sub-threshold postings in [{floor}, {threshold}) within {window_days} day(s) sum to {sum} (>= threshold {threshold}; 31 CFR 1010.311 CTR / threshold rule){cited}",
                        ),
                    ));
                    i = j;
                    sum = 0;
                } else {
                    sum = sum
                        .checked_sub(list[i].1)
                        .ok_or(LanternError::Overflow("split window sum"))?;
                    i += 1;
                }
            }
        }
        Ok(out)
    }
}

/// The excess of an account's round legs over the book's rate, as the
/// squared binomial z statistic's two sides: `(x * total - n * round)^2`
/// and `n * round * (total - round)`. `None` when the account is not above
/// the book's rate, or the book has no round leg or only round legs.
fn round_excess(
    x: u64,
    n: u64,
    round: u64,
    total: u64,
) -> Result<Option<(u128, u128)>, LanternError> {
    let overflow = || LanternError::Overflow("round amount density");
    let observed = u128::from(x)
        .checked_mul(u128::from(total))
        .ok_or_else(overflow)?;
    let expected = u128::from(n)
        .checked_mul(u128::from(round))
        .ok_or_else(overflow)?;
    if round == 0 || round == total || observed <= expected {
        return Ok(None);
    }
    let excess = observed.checked_sub(expected).ok_or_else(overflow)?;
    let squared = excess.checked_mul(excess).ok_or_else(overflow)?;
    let non_round = total.checked_sub(round).ok_or_else(overflow)?;
    let variance = expected
        .checked_mul(u128::from(non_round))
        .ok_or_else(overflow)?;
    Ok(Some((squared, variance)))
}

/// `numbers.round_amount_density`: accounts whose share of round legs (a
/// magnitude that is a whole multiple of 10^round_power units) exceeds the
/// book's own share by at least z, where `z^2 = z_squared`, under the
/// binomial approximation: `(x N - n X)^2 >= z_squared * n X (N - X)` with
/// `x N > n X`, for an account's x round legs of n and the book's X of N.
/// Exact integers throughout.
pub struct RoundAmountDensity {
    params: Params,
}
procedure_boilerplate!(RoundAmountDensity, "numbers.round_amount_density");

impl Procedure for RoundAmountDensity {
    fn id(&self) -> &'static str {
        Self::ID
    }
    fn version(&self) -> u16 {
        1
    }
    fn params(&self) -> &Params {
        &self.params
    }
    fn run(
        &self,
        snapshot: &Snapshot,
        book: &BookContext,
        work: &mut Meter<'_>,
    ) -> Result<Vec<Finding>, LanternError> {
        let power = self.params.get_u32("round_power")?;
        if power > 30 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "round_power".into(),
                message: "must be at most 30".into(),
            });
        }
        let factor = 10i128
            .checked_pow(power)
            .ok_or(LanternError::Overflow("round factor"))?;
        let min_legs = u64::from(self.params.get_u32("min_legs")?);
        let z_squared = u128::from(self.params.get_u32("z_squared")?);
        if z_squared == 0 {
            return Err(LanternError::Parameter {
                procedure: Self::ID.into(),
                name: "z_squared".into(),
                message: "must be at least 1".into(),
            });
        }
        // Per account: (round legs, legs, the round legs' citations).
        let mut accounts: BTreeMap<VId, (u64, u64, Vec<Cite>)> = BTreeMap::new();
        let (mut round, mut total) = (0u64, 0u64);
        let mut live = snapshot.live_postings()?;
        live.sort_by_key(|e| (e.recorded_at, e.vid));
        for e in &live {
            work.entry()?;
            for (i, leg) in e.entry.proposal.legs.iter().enumerate() {
                work.leg()?;
                let m = leg.amount.mantissa;
                if m == 0 {
                    continue;
                }
                let Some(unit) = book.units.get(leg.amount.unit) else {
                    return Err(
                        KernelError::Corrupt("a leg names an unregistered unit".into()).into(),
                    );
                };
                let base = unit
                    .one()
                    .checked_mul(factor)
                    .ok_or(LanternError::Overflow("round base"))?;
                let is_round = m.checked_rem(base) == Some(0);
                total += 1;
                let slot = accounts.entry(leg.account_ref).or_default();
                slot.1 += 1;
                if is_round {
                    round += 1;
                    slot.0 += 1;
                    if slot.2.len() < MAX_CITES - 1 {
                        slot.2.push(Cite::Leg {
                            entry: e.vid,
                            ordinal: ordinal(i)?,
                        });
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (account, (x, n, legs)) in accounts {
            work.compare(1)?;
            if n < min_legs {
                continue;
            }
            let Some((squared, variance)) = round_excess(x, n, round, total)? else {
                continue;
            };
            let overflow = || LanternError::Overflow("round amount density");
            let threshold = variance.checked_mul(z_squared).ok_or_else(overflow)?;
            if squared < threshold {
                continue;
            }
            // Twice the z threshold is four times its square.
            let severity = if threshold.checked_mul(4).is_some_and(|high| squared >= high) {
                Severity::High
            } else {
                Severity::Medium
            };
            let mut cites = vec![Cite::Account(account)];
            cites.extend(legs);
            out.push(finding(
                Self::ID,
                severity,
                Statistic::count("round_legs", x, n),
                cites,
                format!(
                    "{x} of {n} legs on this account are whole multiples of 10^{power} units, against {round} of {total} across the book (z^2 >= {z_squared})"
                ),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{round_excess, split_sequence};

    #[test]
    fn round_excess_is_the_exact_binomial_z_squared() {
        // 10 of 20 round against 24 of 120: (10*120 - 20*24)^2 = 720^2 over
        // 20*24*(120-24) = 46_080, so z^2 = 518_400 / 46_080 = 11.25.
        assert_eq!(
            round_excess(10, 20, 24, 120).unwrap(),
            Some((518_400, 46_080))
        );
        // At the book's own rate, or below it, there is no excess.
        assert_eq!(round_excess(12, 60, 24, 120).unwrap(), None);
        assert_eq!(round_excess(2, 40, 24, 120).unwrap(), None);
        // No round leg anywhere, or only round legs: no baseline to exceed.
        assert_eq!(round_excess(0, 20, 0, 120).unwrap(), None);
        assert_eq!(round_excess(20, 20, 120, 120).unwrap(), None);
        // Counts at u64::MAX overflow u128 in the square: refused, not wrapped.
        assert!(round_excess(u64::MAX, u64::MAX, 1, u64::MAX).is_err());
    }

    #[test]
    fn sequences_split_at_the_numeric_tail() {
        assert_eq!(split_sequence("INV-000123"), Some(("INV-", 123)));
        assert_eq!(split_sequence("7"), Some(("", 7)));
        assert_eq!(split_sequence("INV-"), None);
        assert_eq!(split_sequence(""), None);
        assert_eq!(split_sequence("A1B"), None);
        assert_eq!(split_sequence("X9999999999999999999"), None, "19 digits");
    }
}
