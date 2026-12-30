//! Journaled unit registration and precision-version evolution (plan §4.4,
//! `FA-INV-02.unit-version`, beads `fa-thp`, `fa-waow`).
//!
//! A `UnitId` and its scale are immutable once journaled. Extending a book
//! with a new unit (`add_unit`) or a higher-precision version of an existing
//! unit (`version_unit`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4 effective
//! `2026-04-01`) commits an authorized, idempotent `SchemaControl` entry
//! (`ControlPayload::SchemaChange { kind: SCHEMA_CHANGE_UNIT_REGISTER }`)
//! together with the new immutable `Unit` vertex, its `IN_BOOK` edge, its
//! `SUPERSEDES` edge (for version upgrades), and a compare-and-set update of
//! `Book.unit_table_digest` in one atomic `WriteTxn`.
//!
//! Historical mantissas are never touched or reinterpreted. On the hot posting
//! path, checking whether a leg's unit version is superseded on `effective_date`
//! is a single O(1) point read of `unit_vid(book_id, "{code}@v{version + 1}")`
//! inside the posting `WriteTxn` (giving SSI race protection against a
//! concurrent `version_unit`), followed by verifying the authoritative
//! `SchemaControl` payload referenced by `TARGET_REF`.

use std::collections::{BTreeMap, BTreeSet};

use asupersync::fs::Vfs;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ControlPayload, Entry, EntryClass, EntryPayload, Erasable, Id128, SCHEMA_CHANGE_UNIT_REGISTER,
    ScaleConversionLaw, UnitDefinition, UnitEvolutionSpec, UnitVersionCutover, entry_mirrors,
    entry_vid, unit_vid,
};
use fa_money::{RoundingLaw, Unit, UnitId, UnitKind, UnitRegistry};
use fa_policy::Capability;
use fa_time::DateDay;
use fgdb::{Database, VertexRow, WriteBatch, WriteMismatchPolicy, WriteTxnError};
use fgdb_types::context::PurposeContexts;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

use crate::chart::{admit_schema_change, schema_control_proposal};
use crate::genesis::BookContext;
use crate::refusal::{KernelError, Outcome, Refusal, Why, code, exit};
use crate::rows::{
    ScalarReads, book_root, bytes, edge_id, int, prop, same_props, scalar_bytes, scalar_text, text,
};

/// Request to register a brand-new book unit at version 0 (`fa unit add`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddUnitRequest {
    pub code: String,
    pub scale: u8,
    pub kind: UnitKind,
    pub rounding_default: RoundingLaw,
}

/// Request to register the next lossless precision version of an existing
/// book unit (`fa unit version`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionUnitRequest {
    pub code: String,
    pub new_scale: u8,
    pub effective_from: DateDay,
    pub rounding_default: Option<RoundingLaw>,
    pub law: ScaleConversionLaw,
}

/// One journaled precision-version cutover linking `previous_unit_id` to
/// `successor_unit_id` starting on `effective_from` under a lossless
/// `ScaleConversionLaw`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitVersionCutoverRecord {
    pub previous_unit_id: UnitId,
    pub previous_code: String,
    pub previous_version: u16,
    pub previous_scale: u8,
    pub successor_unit_id: UnitId,
    pub successor_version: u16,
    pub successor_scale: u8,
    pub effective_from: DateDay,
    pub law: ScaleConversionLaw,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
}

/// Complete journaled unit table and precision-version cutover graph at a
/// recorded frontier.
#[derive(Clone, Debug)]
pub struct UnitEvolutionState {
    pub units: UnitRegistry,
    /// Map from superseded `UnitId` to its immediate precision successor record.
    pub cutovers: BTreeMap<UnitId, UnitVersionCutoverRecord>,
    /// Map from successor `UnitId` back to the `UnitId` it immediately supersedes.
    pub predecessor_of: BTreeMap<UnitId, UnitId>,
    /// Map from post-genesis `UnitId` to `(control_entry_vid, recorded_at)`.
    pub added_by: BTreeMap<UnitId, (VId, CommitSeq)>,
}

impl UnitEvolutionState {
    /// If `unit_id` has a registered successor whose cutover date is on or
    /// before `effective_date`, return that cutover record.
    #[must_use]
    pub fn effective_successor(
        &self,
        unit_id: UnitId,
        effective_date: DateDay,
    ) -> Option<&UnitVersionCutoverRecord> {
        let cut = self.cutovers.get(&unit_id)?;
        (cut.effective_from <= effective_date).then_some(cut)
    }

    /// Resolve a bare unit code on `effective_date`: begins at version 0 of
    /// `code` and walks forward across cutovers whose `effective_from <= effective_date`.
    #[must_use]
    pub fn active_unit_for_code_on(&self, code: &str, effective_date: DateDay) -> Option<UnitId> {
        active_unit_for_code_on(&self.units, &self.cutovers, code, effective_date)
    }

    /// Parse an exact decimal amount string (`"100.00 USD"` or `"100.00 USD@v0"`),
    /// resolving bare unit codes to the version active on `effective_date`.
    pub fn parse_amount_on(
        &self,
        text: &str,
        effective_date: DateDay,
    ) -> Result<fa_money::Amount, fa_money::AmountError> {
        parse_amount_on(&self.units, &self.cutovers, text, effective_date)
    }

    /// Walk forward along precision successors to the latest version in
    /// `start`'s chain.
    #[must_use]
    pub fn latest_in_chain(&self, mut start: UnitId) -> UnitId {
        while let Some(cut) = self.cutovers.get(&start) {
            start = cut.successor_unit_id;
        }
        start
    }

    /// Compute the exact lossless integer scale factor `10^k` and the ordered
    /// list of cutover records converting `from` upward to `to` along the
    /// precision chain. Returns `None` if `to` is not reachable from `from`
    /// along registered lossless scale conversions or if `10^k` overflows `i128`.
    #[must_use]
    pub fn scale_chain(
        &self,
        from: UnitId,
        to: UnitId,
    ) -> Option<(i128, Vec<&UnitVersionCutoverRecord>)> {
        if from == to {
            return Some((1, Vec::new()));
        }
        let mut cur = from;
        let mut factor: i128 = 1;
        let mut chain = Vec::new();
        while cur != to {
            let cut = self.cutovers.get(&cur)?;
            let step = cut.law.factor(cut.previous_scale, cut.successor_scale)?;
            factor = factor.checked_mul(step)?;
            chain.push(cut);
            cur = cut.successor_unit_id;
        }
        Some((factor, chain))
    }
}

/// Resolve the active `UnitId` for a bare unit code on `effective_date` by
/// walking from version 0 along registered cutovers whose
/// `effective_from <= effective_date` (`FA-INV-02.unit-version`, `fa-thp`).
#[must_use]
pub fn active_unit_for_code_on(
    units: &UnitRegistry,
    cutovers: &BTreeMap<UnitId, UnitVersionCutoverRecord>,
    code: &str,
    effective_date: DateDay,
) -> Option<UnitId> {
    let mut current = units.lookup(&format!("{code}@v0"))?;
    while let Some(cut) = cutovers
        .get(&current)
        .filter(|cut| cut.effective_from <= effective_date)
    {
        current = cut.successor_unit_id;
    }
    Some(current)
}

/// The versions of `code` that entries effective through `last_day` can be
/// in, oldest first: version 0 and every successor whose cutover has come by
/// then. No entry of any class is in a version on a day before it began
/// (`check_unit_begun_with`), so none is left out. Only versions `units`
/// holds count, so a table read at an earlier recorded sequence gives the
/// versions of that time. Empty for an unknown code and for a spelling that
/// pins a version.
#[must_use]
pub fn unit_versions_through(
    units: &UnitRegistry,
    cutovers: &BTreeMap<UnitId, UnitVersionCutoverRecord>,
    code: &str,
    last_day: DateDay,
) -> Vec<UnitId> {
    let mut versions = Vec::new();
    let mut next = units.lookup(&format!("{code}@v0"));
    while let Some(unit) = next {
        versions.push(unit);
        next = cutovers
            .get(&unit)
            .filter(|cut| cut.effective_from <= last_day)
            .map(|cut| cut.successor_unit_id)
            .filter(|unit| units.get(*unit).is_some());
    }
    versions
}

/// Parse an exact decimal amount string (`"100.00 USD"` or `"100.00 USD@v0"`)
/// using the unit version active on `effective_date` when the unit token omits
/// an explicit `@v<N>` suffix (plan §4.4, `FA-INV-02.unit-version`, `fa-thp`).
///
/// Explicit `@v<N>` spellings are always honored verbatim via `Amount::parse`
/// so cutover refusals (`FA-REF-214`) stay explicit and exact.
pub fn parse_amount_on(
    units: &UnitRegistry,
    cutovers: &BTreeMap<UnitId, UnitVersionCutoverRecord>,
    text: &str,
    effective_date: DateDay,
) -> Result<fa_money::Amount, fa_money::AmountError> {
    if cutovers.is_empty() {
        return fa_money::Amount::parse(text, units);
    }
    let trimmed = text.trim();
    let Some((num, unit_s)) = trimmed.rsplit_once(' ') else {
        return fa_money::Amount::parse(text, units);
    };
    let unit_token = unit_s.trim();
    if unit_token.contains("@v") {
        return fa_money::Amount::parse(text, units);
    }
    let Some(resolved_id) = active_unit_for_code_on(units, cutovers, unit_token, effective_date)
    else {
        return fa_money::Amount::parse(text, units);
    };
    let Some(resolved_unit) = units.get(resolved_id) else {
        return fa_money::Amount::parse(text, units);
    };
    let pinned = format!("{num} {}@v{}", resolved_unit.code, resolved_unit.version);
    fa_money::Amount::parse(&pinned, units)
}

/// Result of a committed (or idempotently retried) `add_unit` or `version_unit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitRegistered {
    pub spec: UnitEvolutionSpec,
    pub control_entry: VId,
    pub recorded_at: CommitSeq,
    pub unit_table_digest: [u8; 32],
    /// True when an identical retry of the same key returned the recorded control.
    pub already_recorded: bool,
}

/// Maximum number of affected accounts or items named inline in a
/// unit-versioning containment refusal or `fa doctor` diagnostic (`fa-r8zg.18`).
pub const MAX_CUTOVER_AFFECTED_ITEMS: usize = 8;

/// One unsupported unit-versioning condition detected either at `version_unit`
/// admission time or by `fa doctor` on a book with an existing cutover
/// (`fa-r8zg.18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsupportedUnitCutover {
    pub unit_code: String,
    pub condition: &'static str,
    pub affected: Vec<String>,
    pub total_affected: usize,
    pub effective_from: DateDay,
    pub detail: String,
}

fn format_affected_items(items: &BTreeSet<String>) -> (Vec<String>, usize, String) {
    let total = items.len();
    let bounded: Vec<String> = items
        .iter()
        .take(MAX_CUTOVER_AFFECTED_ITEMS)
        .cloned()
        .collect();
    let mut rendered = bounded.join(", ");
    if total > bounded.len() {
        rendered.push_str(&format!(" (+{} more)", total - bounded.len()));
    }
    (bounded, total, rendered)
}

fn unit_ref_matches_code(unit_ref: &str, code: &str) -> bool {
    unit_ref == code
        || unit_ref
            .strip_prefix(code)
            .is_some_and(|rest| rest.starts_with("@v"))
}

/// Inspect a book's vertices at one consistent snapshot (either inside an
/// active `WriteTxn` via `txn_vertices` or at a read frontier via
/// `vertices_at`) for every condition that makes versioning `unit_code` at
/// `effective_from` unsupported until unit-lineage support lands (`fa-r8zg.18`).
///
/// Checked conditions (in deterministic order):
/// 1. `base_unit` — `unit_code` is the book's `BookSpec.base_unit`;
/// 2. `balance_limited_account` — a balance-limited account is denominated in `unit_code`;
/// 3. `open_items` — an unsettled open item is denominated in `unit_code`;
/// 4. `pending_hold` — an unresolved `Pending` hold is denominated in `unit_code`;
/// 5. `active_asset_schedule` — an active asset schedule with remaining depreciable cost uses `unit_code`;
/// 6. `active_recurring_template` — an uncancelled recurring schedule active on/after `effective_from` uses `unit_code`;
/// 7. `active_canon_rule` — an activated Canon rule in force at/after `effective_from` references `unit_code`.
///
/// (`ReversalSchedule` emits `EntryClass::REVERSAL`, which `post/accounts.rs`
/// admits in a superseded version because reversals mirror their target
/// entry's exact `UnitId`.)
#[allow(clippy::too_many_arguments)]
fn inspect_unit_cutover_blockers_with(
    book: &BookContext,
    units: &UnitRegistry,
    unit_code: &str,
    effective_from: DateDay,
    book_root_row: &VertexRow,
    all_rows: &[VertexRow],
    mut decode_entry: impl FnMut(&VertexRow) -> Result<Entry, KernelError>,
    mut read_rule_version: impl FnMut(
        &VertexRow,
    ) -> Result<Option<crate::rule::RuleVersionRow>, KernelError>,
) -> Result<Vec<UnsupportedUnitCutover>, KernelError> {
    let family_ids: BTreeSet<UnitId> = units
        .iter()
        .filter(|(_, u)| u.code == unit_code)
        .map(|(id, _)| id)
        .collect();
    let mut findings = Vec::new();

    // 1. Book's base currency.
    let book_spec = crate::genesis::BookSpec::decode(&bytes(
        book_root_row,
        property::FA_PAYLOAD,
        "book._fa_payload",
    )?)?;
    if let Some(base_unit) = units.get(book_spec.base_unit)
        && base_unit.code == unit_code
    {
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "base_unit",
            affected: vec![base_unit.spelling()],
            total_affected: 1,
            effective_from,
            detail: format!(
                "unit `{unit_code}` is the book's base currency (`{}`)",
                base_unit.spelling()
            ),
        });
    }

    // Collect accounts, subledgers, Canon rules, and trunk entries in one scan.
    let mut accounts_by_vid: BTreeMap<VId, crate::rows::AccountRow> = BTreeMap::new();
    let mut limited_accounts: BTreeSet<String> = BTreeSet::new();
    let mut subledger_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut rule_names: Vec<crate::rule::RuleNameRow> = Vec::new();
    let mut rule_versions: BTreeMap<[u8; 32], crate::rule::RuleVersionRow> = BTreeMap::new();
    let mut entries: Vec<(VId, CommitSeq, Entry)> = Vec::new();

    for row in all_rows {
        if row.labels.contains(&label::ACCOUNT) {
            let acct = crate::rows::AccountRow::decode(row)?;
            if acct.limit.is_some()
                && matches!(
                    acct.unit_policy,
                    crate::genesis::UnitPolicy::Single(u) if family_ids.contains(&u)
                )
            {
                limited_accounts.insert(acct.code.clone());
            }
            accounts_by_vid.insert(row.vid, acct);
        } else if row.labels.contains(&label::SUBLEDGER) {
            let spec = crate::subledger::NativeSubledgerSpec::decode(&bytes(
                row,
                property::FA_PAYLOAD,
                "subledger._fa_payload",
            )?)?;
            subledger_accounts.insert(spec.control_account);
        } else if row.labels.contains(&label::RULE_NAME) {
            if let Some(rn) = crate::rule::RuleNameRow::decode(row)? {
                rule_names.push(rn);
            }
        } else if row.labels.contains(&label::RULE_VERSION) {
            if let Some(rv) = read_rule_version(row)? {
                rule_versions.insert(rv.rule.ir_digest(), rv);
            }
        } else if row.labels.contains(&label::ENTRY) {
            let entry = decode_entry(row)?;
            if entry.proposal.book_id == book.book_id && entry.proposal.branch_id == Id128::TRUNK {
                entries.push((row.vid, row.created_at, entry));
            }
        }
    }

    // 2. Balance-limited accounts denominated in `unit_code`.
    if !limited_accounts.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&limited_accounts);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "balance_limited_account",
            affected,
            total_affected,
            effective_from,
            detail: format!("balance-limited account(s) denominated in `{unit_code}`: {rendered}"),
        });
    }

    // Fold account roles, reversal-chain parity liveness, resolutions,
    // cancellations, settlements, and asset lifecycle events (`fa-r8zg.18`).
    entries.sort_by_key(|(vid, seq, _)| (*seq, *vid));
    let roles = crate::account_role::AccountRoles::fold(
        entries.iter().map(|(vid, seq, entry)| (*vid, entry, *seq)),
    )?;
    let mut reversals_of: BTreeMap<VId, Vec<VId>> = BTreeMap::new();
    for (vid, _, entry) in &entries {
        for sup in &entry.proposal.supersession {
            if sup.kind == fa_model::SupersessionKind::Reverses {
                reversals_of.entry(sup.target.vid).or_default().push(*vid);
            }
        }
    }
    let mut liveness_cache: BTreeMap<VId, bool> = BTreeMap::new();
    let mut live_entries: BTreeSet<VId> = BTreeSet::new();
    for (vid, _, _) in &entries {
        fn compute_live(
            vid: VId,
            reversals_of: &BTreeMap<VId, Vec<VId>>,
            cache: &mut BTreeMap<VId, bool>,
            visiting: &mut BTreeSet<VId>,
        ) -> Result<bool, KernelError> {
            if let Some(&v) = cache.get(&vid) {
                return Ok(v);
            }
            if !visiting.insert(vid) {
                return Err(corrupt(
                    "cyclic reversal lineage during unit cutover inspection",
                ));
            }
            let mut reversed_by_live = false;
            if let Some(revs) = reversals_of.get(&vid) {
                for &r in revs {
                    if compute_live(r, reversals_of, cache, visiting)? {
                        reversed_by_live = true;
                        break;
                    }
                }
            }
            visiting.remove(&vid);
            let live = !reversed_by_live;
            cache.insert(vid, live);
            Ok(live)
        }
        let mut visiting = BTreeSet::new();
        if compute_live(*vid, &reversals_of, &mut liveness_cache, &mut visiting)? {
            live_entries.insert(*vid);
        }
    }

    let mut resolved_holds: BTreeSet<VId> = BTreeSet::new();
    let mut cancelled_recurring: BTreeSet<VId> = BTreeSet::new();
    let mut applied_in: BTreeMap<(VId, u16), i128> = BTreeMap::new();
    let mut applied_out: BTreeMap<(VId, u16), i128> = BTreeMap::new();
    let mut settlement_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut entries_by_vid: BTreeMap<VId, &Entry> = BTreeMap::new();

    #[derive(Clone, Debug)]
    struct AssetScheduleProgress {
        name: String,
        acquisition: VId,
        accumulated_account: VId,
        unit: UnitId,
        active_cost: i128,
        active_salvage: i128,
        unimpaired_salvage: i128,
        recognized: i128,
        retired: bool,
    }
    let mut asset_schedules: BTreeMap<VId, AssetScheduleProgress> = BTreeMap::new();

    for (vid, _, entry) in &entries {
        entries_by_vid.insert(*vid, entry);
        let is_live = live_entries.contains(vid);
        if entry.proposal.class == EntryClass::SCHEMA_CONTROL
            && let Some(ControlPayload::SchemaChange {
                kind: fa_model::asset_cost::SCHEMA_CHANGE_ASSET_SCHEDULE,
                canonical_bytes,
            }) = &entry.proposal.control
        {
            let spec = fa_model::asset_cost::AssetScheduleSpec::decode(canonical_bytes)
                .map_err(|e| corrupt(e.to_string()))?;
            if let Some(acq) = entries_by_vid.get(&spec.acquisition.vid)
                && let Some(orig_leg) = acq.proposal.legs.get(usize::from(spec.acquisition_ordinal))
                && family_ids.contains(&orig_leg.amount.unit)
            {
                let taken_over = spec
                    .accumulated_ordinal
                    .and_then(|ordinal| acq.proposal.legs.get(usize::from(ordinal)))
                    .map_or(0, |leg| leg.amount.mantissa);
                asset_schedules.insert(
                    *vid,
                    AssetScheduleProgress {
                        name: spec.name,
                        acquisition: spec.acquisition.vid,
                        accumulated_account: spec.accumulated_account,
                        unit: orig_leg.amount.unit,
                        active_cost: orig_leg.amount.mantissa,
                        active_salvage: spec.salvage.mantissa,
                        unimpaired_salvage: spec.salvage.mantissa,
                        recognized: taken_over,
                        retired: false,
                    },
                );
            }
        }
        if !is_live {
            continue;
        }
        if entry.proposal.class == EntryClass::RESOLUTION
            && let Some(target) = entry
                .proposal
                .pending
                .as_ref()
                .and_then(|p| p.resolution_of)
        {
            resolved_holds.insert(target.vid);
        }
        if let Some(ControlPayload::ScheduleCancelled { schedule_ref, .. }) =
            &entry.proposal.control
        {
            cancelled_recurring.insert(*schedule_ref);
        }
        if entry.proposal.class != EntryClass::REVERSAL {
            if let Some(basis) = entry
                .proposal
                .asset_charge_basis()
                .map_err(|e| corrupt(e.to_string()))?
                && let Some(st) = asset_schedules.get_mut(&basis.schedule.vid)
                && let Some(leg) = entry.proposal.legs.get(1)
            {
                let delta = if leg.side == fa_money::Side::Credit {
                    leg.amount.mantissa
                } else {
                    leg.amount
                        .mantissa
                        .checked_neg()
                        .ok_or_else(|| corrupt("asset charge negation overflow"))?
                };
                st.recognized = st
                    .recognized
                    .checked_add(delta)
                    .ok_or_else(|| corrupt("asset charge recognized overflow"))?;
            }
            if let Some(disp) = entry
                .proposal
                .asset_disposal()
                .map_err(|e| corrupt(e.to_string()))?
                && let Some(st) = asset_schedules.get_mut(&disp.schedule.vid)
            {
                if disp.fraction.is_full() {
                    st.retired = true;
                    st.active_cost = 0;
                    st.active_salvage = 0;
                    st.unimpaired_salvage = 0;
                    st.recognized = 0;
                } else {
                    let mut final_dep = 0i128;
                    for leg in &entry.proposal.legs {
                        if leg.account_ref == st.accumulated_account
                            && leg.side == fa_money::Side::Credit
                        {
                            final_dep = final_dep
                                .checked_add(leg.amount.mantissa)
                                .ok_or_else(|| corrupt("disposal final depreciation overflow"))?;
                        }
                    }
                    let accum_before_split = st
                        .recognized
                        .checked_add(final_dep)
                        .ok_or_else(|| corrupt("disposal accumulated overflow"))?;
                    let split = fa_model::asset_cost::split_asset_balances(
                        fa_money::Amount::new(st.unit, st.active_cost),
                        fa_money::Amount::new(st.unit, accum_before_split),
                        fa_money::Amount::new(st.unit, st.active_salvage),
                        disp.fraction,
                        disp.rounding_law,
                    )
                    .ok_or_else(|| corrupt("partial asset disposal split overflow"))?;
                    let unimpaired_split = fa_model::asset_cost::split_nonnegative_amount(
                        fa_money::Amount::new(st.unit, st.unimpaired_salvage),
                        disp.fraction,
                        disp.rounding_law,
                    )
                    .ok_or_else(|| corrupt("partial asset disposal salvage split overflow"))?;
                    st.active_cost = split.cost.remaining.mantissa;
                    st.active_salvage = split.salvage.remaining.mantissa;
                    st.unimpaired_salvage = unimpaired_split.remaining.mantissa;
                    st.recognized = split.accumulated.remaining.mantissa;
                }
            }
            if let Some(imp) = entry
                .proposal
                .asset_impairment()
                .map_err(|e| corrupt(e.to_string()))?
                && let Some(st) = asset_schedules.get_mut(&imp.schedule.vid)
                && let Some(first_leg) = entry.proposal.legs.first()
            {
                let amount = first_leg.amount.mantissa;
                if !imp.is_reversal {
                    st.recognized = st
                        .recognized
                        .checked_add(amount)
                        .ok_or_else(|| corrupt("impairment recognized overflow"))?;
                    st.active_salvage = st.active_salvage.min(imp.recoverable_amount.mantissa);
                } else {
                    st.recognized = st
                        .recognized
                        .checked_sub(amount)
                        .ok_or_else(|| corrupt("impairment reversal recognized underflow"))?;
                    let new_carrying = st
                        .active_cost
                        .checked_sub(st.recognized)
                        .ok_or_else(|| corrupt("impairment reversal carrying underflow"))?;
                    st.active_salvage = st.unimpaired_salvage.min(new_carrying);
                }
            }
        }
        if !entry.proposal.class.is_book_scoped_control()
            && entry.proposal.class != EntryClass::REVERSAL
        {
            for (idx, leg) in entry.proposal.legs.iter().enumerate() {
                if leg.settles.is_empty() {
                    continue;
                }
                settlement_accounts.insert(leg.account_ref);
                let ord = u16::try_from(idx)
                    .map_err(|_| corrupt("settlement leg ordinal exceeds u16"))?;
                for s in &leg.settles {
                    let out_slot = applied_out.entry((*vid, ord)).or_insert(0);
                    *out_slot = out_slot
                        .checked_add(s.amount.mantissa)
                        .ok_or_else(|| corrupt("applied_out overflow during cutover inspection"))?;
                    let in_slot = applied_in.entry((s.target.vid, s.ordinal)).or_insert(0);
                    *in_slot = in_slot
                        .checked_add(s.amount.mantissa)
                        .ok_or_else(|| corrupt("applied_in overflow during cutover inspection"))?;
                }
            }
        }
    }

    // 3. Unsettled open items denominated in `unit_code`.
    let mut open_items: BTreeSet<String> = BTreeSet::new();
    // 4. Unresolved Pending holds denominated in `unit_code`.
    let mut pending_holds: BTreeSet<String> = BTreeSet::new();
    // 5. Active asset schedules with remaining depreciable cost in `unit_code`.
    let mut active_asset_schedules: BTreeSet<String> = BTreeSet::new();
    for st in asset_schedules.values() {
        if !live_entries.contains(&st.acquisition) || st.retired {
            continue;
        }
        let remaining = st
            .active_cost
            .checked_sub(st.active_salvage)
            .and_then(|v| v.checked_sub(st.recognized))
            .ok_or_else(|| corrupt("asset schedule remaining basis underflow"))?;
        if remaining > 0 {
            active_asset_schedules.insert(st.name.clone());
        }
    }
    // 6. Active recurring schedule templates producing entries on/after `effective_from` in `unit_code`.
    let mut active_recurring: BTreeSet<String> = BTreeSet::new();
    // 8. Accounts with an active FX revaluation route denominated in `unit_code`.
    let mut fx_routed_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut fx_route_blockers: BTreeSet<String> = BTreeSet::new();
    // 9. Lot-tracked accounts with open lot quantities denominated in `unit_code`.
    let mut lot_tracked_accounts: BTreeSet<VId> = BTreeSet::new();
    let mut lot_open_qty: BTreeMap<(VId, UnitId), i128> = BTreeMap::new();
    let mut open_lot_blockers: BTreeSet<String> = BTreeSet::new();

    for (_, _, entry) in &entries {
        if entry.proposal.class != EntryClass::SCHEMA_CONTROL {
            continue;
        }
        if let Some(ControlPayload::SchemaChange {
            kind: crate::chart::SCHEMA_CHANGE_FX_REVALUATION_ROUTES,
            canonical_bytes,
        }) = &entry.proposal.control
        {
            for src in decode_fx_revaluation_route_sources(canonical_bytes)? {
                fx_routed_accounts.insert(src);
            }
        } else if let Some(ControlPayload::SchemaChange {
            kind: crate::chart::lots::SCHEMA_CHANGE_LOT_POLICY,
            canonical_bytes,
        }) = &entry.proposal.control
        {
            let policy =
                fa_model::LotPolicy::decode(canonical_bytes).map_err(|e| corrupt(e.to_string()))?;
            lot_tracked_accounts.insert(policy.account);
        }
    }
    for src in &fx_routed_accounts {
        if let Some(acct) = accounts_by_vid.get(src)
            && matches!(
                acct.unit_policy,
                crate::genesis::UnitPolicy::Single(u) if family_ids.contains(&u)
            )
        {
            fx_route_blockers.insert(acct.code.clone());
        }
    }

    for (vid, _, entry) in &entries {
        // Additive net balances (lot open quantities) fold all posted entries
        // including reversals and undo-reversals so exact cancellations sum to 0.
        if !entry.proposal.class.is_book_scoped_control()
            && entry.proposal.class != EntryClass::PENDING
        {
            for leg in &entry.proposal.legs {
                if !family_ids.contains(&leg.amount.unit) {
                    continue;
                }
                if live_entries.contains(vid)
                    && fx_routed_accounts.contains(&leg.account_ref)
                    && let Some(acct) = accounts_by_vid.get(&leg.account_ref)
                {
                    fx_route_blockers.insert(acct.code.clone());
                }
                if lot_tracked_accounts.contains(&leg.account_ref) {
                    let normal_debit = accounts_by_vid
                        .get(&leg.account_ref)
                        .is_none_or(|a| a.normal_balance == 0);
                    let signed = match (normal_debit, leg.side) {
                        (true, fa_money::Side::Debit) | (false, fa_money::Side::Credit) => {
                            leg.amount.mantissa
                        }
                        _ => leg
                            .amount
                            .mantissa
                            .checked_neg()
                            .ok_or_else(|| corrupt("lot open quantity negation overflow"))?,
                    };
                    let slot = lot_open_qty
                        .entry((leg.account_ref, leg.amount.unit))
                        .or_insert(0);
                    *slot = slot
                        .checked_add(signed)
                        .ok_or_else(|| corrupt("lot open quantity sum overflow"))?;
                }
            }
        }
        if !live_entries.contains(vid) {
            continue;
        }
        if entry.proposal.class == EntryClass::PENDING
            && !resolved_holds.contains(vid)
            && entry
                .proposal
                .legs
                .iter()
                .any(|l| family_ids.contains(&l.amount.unit))
        {
            pending_holds.insert(format!("pending@{:032x}", vid.0));
        }

        if entry.proposal.class == EntryClass::SCHEDULE_CONTROL
            && let Some(ControlPayload::LifecycleTransition {
                from: 0,
                to: 1,
                object_ref,
                ..
            }) = &entry.proposal.control
            && !cancelled_recurring.contains(object_ref)
            && let Some((_, body_bytes)) = entry
                .proposal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::RECURRING_SCHEDULE_EXTENSION)
        {
            let (spec, _) = crate::recurring::decode_body(body_bytes)?;
            if spec.end.is_none_or(|end| end >= effective_from)
                && spec
                    .template
                    .legs
                    .iter()
                    .any(|l| family_ids.contains(&l.amount.unit))
            {
                active_recurring.insert(spec.name);
            }
        }

        if entry.proposal.class.carries_open_items()
            && !entry.proposal.class.is_book_scoped_control()
        {
            let maturity_ordinals: BTreeSet<u16> = entry
                .proposal
                .extensions
                .iter()
                .find(|(tag, _)| *tag == fa_model::entry::OBLIGATION_MATURITY_EXTENSION)
                .map(|(_, ext_bytes)| {
                    fa_model::obligation::InlineObligationTerms::decode_list(ext_bytes)
                        .map_err(|e| corrupt(format!("obligation terms: {e}")))
                })
                .transpose()?
                .map(|terms| terms.into_iter().map(|t| t.ordinal).collect())
                .unwrap_or_default();

            for (idx, leg) in entry.proposal.legs.iter().enumerate() {
                if !family_ids.contains(&leg.amount.unit) {
                    continue;
                }
                let ord =
                    u16::try_from(idx).map_err(|_| corrupt("open item leg ordinal exceeds u16"))?;
                let is_open_item_leg = subledger_accounts.contains(&leg.account_ref)
                    || roles.holds(leg.account_ref, "receivable")
                    || roles.holds(leg.account_ref, "payable")
                    || roles.holds(leg.account_ref, "suspense")
                    || leg
                        .dimension_set
                        .iter()
                        .any(|(kind, _)| *kind == fa_model::PARTY_DIMENSION)
                    || maturity_ordinals.contains(&ord)
                    || settlement_accounts.contains(&leg.account_ref);
                if !is_open_item_leg {
                    continue;
                }
                let in_amt = applied_in.get(&(*vid, ord)).copied().unwrap_or(0);
                let out_amt = applied_out.get(&(*vid, ord)).copied().unwrap_or(0);
                let remaining = leg
                    .amount
                    .mantissa
                    .checked_sub(in_amt)
                    .and_then(|v| v.checked_sub(out_amt))
                    .ok_or_else(|| corrupt("open item remaining balance underflow"))?;
                if remaining > 0 {
                    let acct_code = accounts_by_vid
                        .get(&leg.account_ref)
                        .map_or("?", |a| a.code.as_str());
                    open_items.insert(format!("{acct_code}@{:032x}[{idx}]", vid.0));
                }
            }
        }
    }

    if !open_items.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&open_items);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "open_items",
            affected,
            total_affected,
            effective_from,
            detail: format!("unsettled open item(s) denominated in `{unit_code}`: {rendered}"),
        });
    }
    if !pending_holds.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&pending_holds);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "pending_hold",
            affected,
            total_affected,
            effective_from,
            detail: format!("unresolved pending hold(s) denominated in `{unit_code}`: {rendered}"),
        });
    }
    if !active_asset_schedules.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&active_asset_schedules);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "active_asset_schedule",
            affected,
            total_affected,
            effective_from,
            detail: format!("active asset schedule(s) denominated in `{unit_code}`: {rendered}"),
        });
    }
    if !active_recurring.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&active_recurring);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "active_recurring_template",
            affected,
            total_affected,
            effective_from,
            detail: format!(
                "active recurring template(s) denominated in `{unit_code}`: {rendered}"
            ),
        });
    }

    for ((acct_vid, _), qty) in &lot_open_qty {
        if *qty != 0 {
            let code = accounts_by_vid
                .get(acct_vid)
                .map_or("?", |a| a.code.as_str());
            open_lot_blockers.insert(code.to_string());
        }
    }
    if !fx_route_blockers.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&fx_route_blockers);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "fx_revaluation_route",
            affected,
            total_affected,
            effective_from,
            detail: format!(
                "account(s) with an FX revaluation route denominated in `{unit_code}`: {rendered}"
            ),
        });
    }
    if !open_lot_blockers.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&open_lot_blockers);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "open_lots",
            affected,
            total_affected,
            effective_from,
            detail: format!("lot-tracked account(s) with open lots in `{unit_code}`: {rendered}"),
        });
    }

    // 7. Activated Canon rules in force on or after `effective_from` referencing `unit_code`.
    let mut active_rules: BTreeSet<String> = BTreeSet::new();
    for rn in &rule_names {
        let mut active_digests: BTreeSet<[u8; 32]> = BTreeSet::new();
        if let Some(d) = rn.bindings.in_force(effective_from) {
            active_digests.insert(d);
        }
        for b in &rn.bindings.0 {
            if b.effective_from >= effective_from {
                active_digests.insert(b.ir_digest);
            }
        }
        for digest in active_digests {
            if let Some(rv) = rule_versions.get(&digest)
                && rv
                    .rule
                    .dependencies()
                    .units
                    .iter()
                    .any(|u| unit_ref_matches_code(u, unit_code))
            {
                active_rules.insert(rn.name.clone());
                break;
            }
        }
    }
    if !active_rules.is_empty() {
        let (affected, total_affected, rendered) = format_affected_items(&active_rules);
        findings.push(UnsupportedUnitCutover {
            unit_code: unit_code.to_string(),
            condition: "active_canon_rule",
            affected,
            total_affected,
            effective_from,
            detail: format!("activated Canon rule(s) denominated in `{unit_code}`: {rendered}"),
        });
    }

    Ok(findings)
}

fn unsupported_cutover_refusal(finding: &UnsupportedUnitCutover) -> Refusal {
    let affected_list = finding.affected.join(", ");
    let fix = match finding.condition {
        "base_unit" => format!(
            "keep `{}` at its current scale until unit-lineage support lands; non-base units without balance-limited accounts, unsettled open items, pending holds, active schedules, or activated Canon rules can still be versioned with `fa unit version`",
            finding.unit_code
        ),
        "balance_limited_account" => format!(
            "do not version `{}` while balance-limited accounts ({affected_list}) are denominated in it; non-base units without balance limits, open items, pending holds, active schedules, or activated Canon rules can still be versioned",
            finding.unit_code
        ),
        "open_items" => format!(
            "settle or reverse the unsettled open items in `{}` ({affected_list}) before retrying `fa unit version`; non-base units without open items, balance limits, pending holds, active schedules, or activated Canon rules can still be versioned",
            finding.unit_code
        ),
        "pending_hold" => format!(
            "resolve or reverse the pending holds in `{}` ({affected_list}) before retrying `fa unit version`; non-base units without pending holds or other active dependents can still be versioned",
            finding.unit_code
        ),
        "active_asset_schedule" => format!(
            "complete or reverse the active asset schedules in `{}` ({affected_list}) before retrying `fa unit version`; non-base units without active schedules can still be versioned",
            finding.unit_code
        ),
        "active_recurring_template" => format!(
            "cancel the active recurring templates in `{}` ({affected_list}) or choose --effective-from strictly after their end date before retrying `fa unit version`",
            finding.unit_code
        ),
        "fx_revaluation_route" => format!(
            "do not version `{}` while account(s) ({affected_list}) carry an FX revaluation route in it; non-base units without FX routes, balance limits, open items, open lots, pending holds, active schedules, or activated Canon rules can still be versioned",
            finding.unit_code
        ),
        "open_lots" => format!(
            "dispose or reverse the open lots on account(s) ({affected_list}) in `{}` before retrying `fa unit version`; non-base units without open lots or other active dependents can still be versioned",
            finding.unit_code
        ),
        _ => format!(
            "withdraw (`fa rule withdraw`) or supersede the Canon rules referencing `{}` ({affected_list}) before retrying `fa unit version`; non-base units without active Canon rules can still be versioned",
            finding.unit_code
        ),
    };
    Refusal::new(
        code::UNIT_SUPERSEDED,
        exit::REFUSAL,
        format!(
            "refused versioning `{}` effective {}: {} (condition: {}; non-base units without limits, open items, pending holds, active schedules, or activated Canon rules still support versioning)",
            finding.unit_code, finding.effective_from, finding.detail, finding.condition
        ),
        "plan §4.4; FA-INV-02.unit-version / fa-r8zg.18 (versioning a unit with unsupported readers or active dependents is refused until unit-lineage support lands)",
        fix,
    )
    .at("unit", finding.unit_code.clone())
    .at("condition", finding.condition)
    .at("affected", affected_list)
    .at("affected_count", finding.total_affected)
    .at("effective_from", finding.effective_from.to_string())
    .because(Why::Law("FA-INV-02.unit-version".to_string()))
}

/// Audit an already-committed book at `at` for any journaled precision cutover
/// that violates the `fa-r8zg.18` containment rules (for `fa doctor` to flag
/// books created by earlier binaries before this guard landed).
///
/// Each cutover is audited against the exact pre-cutover prefix immediately
/// preceding its commit (`cut.recorded_at - 1`), so legitimate post-cutover
/// activity posted in the successor version (e.g. `XAU@v1` open items, lots,
/// holds, schedules, or Canon rules) never causes `fa doctor` to fail a healthy
/// book.
pub fn audit_unsupported_unit_cutovers<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    at: CommitSeq,
) -> Result<Vec<UnsupportedUnitCutover>, KernelError> {
    let state = read_unit_evolution_at(db, book.book_id, &book.units, at)?;
    if state.cutovers.is_empty() {
        return Ok(Vec::new());
    }
    let mut cuts: Vec<&UnitVersionCutoverRecord> = state.cutovers.values().collect();
    cuts.sort_by_key(|c| (c.recorded_at, c.previous_unit_id));

    let mut all_findings = Vec::new();
    for cut in cuts {
        if cut.recorded_at.0 == 0 {
            continue;
        }
        let pre_cutover = CommitSeq(cut.recorded_at.0 - 1);
        let state_before = read_unit_evolution_at(db, book.book_id, &book.units, pre_cutover)?;
        let Some(root_row) = db.vertex_at(book_root(), pre_cutover)? else {
            return Err(corrupt("book root missing during unit cutover audit"));
        };
        let all_rows = crate::op_witness::vertices_at(db, pre_cutover)?;
        let evolved_book = BookContext {
            units: state_before.units.clone(),
            ..book.clone()
        };
        let findings = inspect_unit_cutover_blockers_with(
            &evolved_book,
            &state_before.units,
            &cut.previous_code,
            cut.effective_from,
            &root_row,
            &all_rows,
            |row| crate::entry_storage::decode_at(db, row, pre_cutover),
            |row| crate::rule::RuleVersionRow::read_at(db, row, &evolved_book, pre_cutover),
        )?;
        all_findings.extend(findings);
    }
    Ok(all_findings)
}

#[cfg(test)]
fn inspect_unit_cutover_blockers_at<V: Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    unit_code: &str,
    effective_from: DateDay,
    at: CommitSeq,
) -> Result<Vec<UnsupportedUnitCutover>, KernelError> {
    let state = read_unit_evolution_at(db, book.book_id, &book.units, at)?;
    let Some(root_row) = db.vertex_at(book_root(), at)? else {
        return Err(corrupt("book root missing during unit cutover inspection"));
    };
    let all_rows = crate::op_witness::vertices_at(db, at)?;
    let evolved_book = BookContext {
        units: state.units.clone(),
        ..book.clone()
    };
    inspect_unit_cutover_blockers_with(
        &evolved_book,
        &state.units,
        unit_code,
        effective_from,
        &root_row,
        &all_rows,
        |row| crate::entry_storage::decode_at(db, row, at),
        |row| crate::rule::RuleVersionRow::read_at(db, row, &evolved_book, at),
    )
}

fn usage_refusal(message: String, fix: impl Into<String>) -> Refusal {
    Refusal::new(
        code::STRUCTURE,
        exit::USAGE,
        message,
        "plan §4.4 (immutable Unit versions and exact ScaleConversion laws)",
        fix,
    )
}

fn corrupt(message: impl Into<String>) -> KernelError {
    KernelError::Corrupt(format!("unit evolution: {}", message.into()))
}

/// Decode routed source-account `VId`s from a canonical
/// `SCHEMA_CHANGE_FX_REVALUATION_ROUTES` payload (`FA-FX-ROUTES\0` v1).
fn decode_fx_revaluation_route_sources(raw: &[u8]) -> Result<Vec<VId>, KernelError> {
    let mut r = fa_model::Reader::new(raw);
    if r.fixed::<13>("fx_routes.magic")
        .map_err(|e| corrupt(e.to_string()))?
        != *b"FA-FX-ROUTES\0"
        || r.u16("fx_routes.version")
            .map_err(|e| corrupt(e.to_string()))?
            != 1
    {
        return Err(corrupt("unsupported fx_routes header"));
    }
    let _effective_from = r
        .i32("fx_routes.effective_from")
        .map_err(|e| corrupt(e.to_string()))?;
    let _base_unit = r
        .u32("fx_routes.base_unit")
        .map_err(|e| corrupt(e.to_string()))?;
    let sources = r
        .list(
            crate::chart::MAX_FX_REVALUATION_ROUTES,
            "fx_routes.routes",
            |r| {
                let src = VId(r.u128("fx_routes.source")?);
                let _val = r.u128("fx_routes.valuation")?;
                let _unr = r.u128("fx_routes.unrealized")?;
                Ok(src)
            },
        )
        .map_err(|e| corrupt(e.to_string()))?;
    r.finish().map_err(|e| corrupt(e.to_string()))?;
    Ok(sources)
}

/// Extract the authoritative `SchemaControl` entry VID stored in a post-genesis
/// `Unit` vertex's `TARGET_REF` property.
pub(crate) fn unit_control_vid(row: &VertexRow) -> Result<Option<VId>, KernelError> {
    match prop(row, property::TARGET_REF) {
        None => Ok(None),
        Some(CanonicalScalar::Bytes(raw)) => {
            let arr: [u8; 16] = raw
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("unit.target_ref must be 16 bytes"))?;
            Ok(Some(VId(u128::from_le_bytes(arr))))
        }
        Some(_) => Err(corrupt("unit.target_ref must be bytes")),
    }
}

/// Decode and validate a post-genesis `Unit` vertex against its authoritative
/// `SchemaControl` entry at `at` (`FA-INV-04`, `FA-INV-02.unit-version`).
pub(crate) fn verify_evolved_unit_vertex<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    unit_vid_expected: VId,
    row: &VertexRow,
    at: CommitSeq,
) -> Result<(UnitEvolutionSpec, VId, CommitSeq), KernelError> {
    let Some(ctrl_vid) = unit_control_vid(row)? else {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} lacks its authoritative SchemaControl reference",
            unit_vid_expected.0
        )));
    };
    let Some(ctrl_row) = db.vertex_at(ctrl_vid, at)? else {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} references absent SchemaControl {:032x}",
            unit_vid_expected.0, ctrl_vid.0
        )));
    };
    if !ctrl_row.labels.contains(&label::ENTRY) {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} is not an Entry vertex",
            ctrl_vid.0
        )));
    }
    if ctrl_row.created_at != row.created_at {
        return Err(corrupt(format!(
            "post-genesis unit {:032x} created at {} disagrees with SchemaControl {} at {}",
            unit_vid_expected.0, row.created_at.0, ctrl_vid.0, ctrl_row.created_at.0
        )));
    }
    let stored = crate::entry_storage::decode_at(db, &ctrl_row, at)?;
    if stored.proposal.book_id != book_id || stored.proposal.class != EntryClass::SCHEMA_CONTROL {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} has wrong book or class",
            ctrl_vid.0
        )));
    }
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_UNIT_REGISTER,
        canonical_bytes,
    }) = &stored.proposal.control
    else {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} does not carry SCHEMA_CHANGE_UNIT_REGISTER",
            ctrl_vid.0
        )));
    };
    let spec = UnitEvolutionSpec::decode(canonical_bytes)
        .map_err(|e| corrupt(format!("SchemaControl {:032x}: {e}", ctrl_vid.0)))?;
    let payload = match prop(row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice(),
        _ => return Err(corrupt("evolved unit vertex lacks _fa_payload bytes")),
    };
    let vertex_def = UnitDefinition::decode(payload)
        .map_err(|e| corrupt(format!("evolved unit {:032x}: {e}", unit_vid_expected.0)))?;
    if vertex_def != spec.definition {
        return Err(corrupt(format!(
            "evolved unit {:032x} payload disagrees with authoritative SchemaControl {:032x}",
            unit_vid_expected.0, ctrl_vid.0
        )));
    }
    let id = spec.definition.id;
    let unit = &spec.definition.unit;
    if bytes(row, property::BOOK_ID, "unit.book_id")? != book_id.0
        || int(row, property::UNIT_ID, "unit.unit_id")? != i64::from(id.0)
        || text(row, property::CODE, "unit.code")? != unit.code
        || int(row, property::VERSION, "unit.version")? != i64::from(unit.version)
        || int(row, property::SCALE, "unit.scale")? != i64::from(unit.scale)
        || unit_vid_expected != unit_vid(book_id, &format!("{}@v{}", unit.code, unit.version))
    {
        return Err(corrupt(format!(
            "evolved unit {} ({}@v{}) mirrors disagree with its journaled definition",
            id.0, unit.code, unit.version
        )));
    }
    match &spec.supersedes {
        None => {
            if prop(row, property::FA_EFFECTIVE_DAY).is_some() {
                return Err(corrupt(format!(
                    "v0 unit {} ({}) unexpectedly carries _fa_effective_day",
                    id.0, unit.code
                )));
            }
        }
        Some(cut) => {
            if prop(row, property::FA_EFFECTIVE_DAY)
                != Some(&CanonicalScalar::Int(i64::from(cut.effective_from.0)))
            {
                return Err(corrupt(format!(
                    "versioned unit {} ({}@v{}) _fa_effective_day mirror disagrees with cutover",
                    id.0, unit.code, unit.version
                )));
            }
        }
    }
    Ok((spec, ctrl_vid, row.created_at))
}

/// Reconstruct the complete journaled unit table and precision-version cutover
/// graph at `known_at` (`FA-INV-02.unit-version`, `fa-thp`).
pub fn read_unit_evolution_at<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    supported: &UnitRegistry,
    at: CommitSeq,
) -> Result<UnitEvolutionState, KernelError> {
    let pre_payload = |what: &str| {
        KernelError::Corrupt(format!(
            "pre-payload unit table: {what}; this binary cannot infer missing unit facts, and no backfill exists before 1.0: keep the book unchanged and open it with its creating binary"
        ))
    };
    let root = db
        .vertex_at(book_root(), at)?
        .ok_or_else(|| KernelError::Corrupt("unit table has no Book root".into()))?;
    let expected_digest = match prop(&root, property::UNIT_TABLE_DIGEST) {
        None => return Err(pre_payload("Book.unit_table_digest is absent")),
        Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice().len() == 32 => {
            bytes.as_slice().to_vec()
        }
        _ => {
            return Err(KernelError::Corrupt(
                "Book.unit_table_digest must contain 32 bytes".into(),
            ));
        }
    };
    let genesis = db
        .vertex_at(book_root(), CommitSeq(1))?
        .filter(|birth| {
            birth.birth_ordinal == root.birth_ordinal && birth.labels.contains(&label::BOOK)
        })
        .ok_or_else(|| KernelError::Corrupt("unit table has no original Book root".into()))?;
    if bytes(&genesis, property::BOOK_ID, "genesis book.book_id")? != book_id.0 {
        return Err(KernelError::Corrupt(
            "journaled unit table does not belong to the genesis book".into(),
        ));
    }
    let genesis_digest = match prop(&genesis, property::UNIT_TABLE_DIGEST) {
        None => return Err(pre_payload("Book.unit_table_digest is absent at genesis")),
        Some(CanonicalScalar::Bytes(bytes)) if bytes.as_slice().len() == 32 => bytes.as_slice(),
        _ => {
            return Err(KernelError::Corrupt(
                "genesis Book.unit_table_digest must contain 32 bytes".into(),
            ));
        }
    };

    let mut genesis_defs: BTreeMap<UnitId, Unit> = BTreeMap::new();
    let mut evolved_defs: BTreeMap<UnitId, (UnitEvolutionSpec, VId, CommitSeq)> = BTreeMap::new();

    for vid in db.in_neighbours_at(book_root(), relation::IN_BOOK, at)? {
        let Some(row) = db.vertex_at(vid, at)? else {
            continue;
        };
        if !row.labels.contains(&label::UNIT) {
            continue;
        }
        let payload = match prop(&row, property::FA_PAYLOAD) {
            None => {
                return Err(pre_payload(&format!(
                    "unit {vid:?} has no canonical payload"
                )));
            }
            Some(CanonicalScalar::Bytes(bytes)) => bytes.as_slice(),
            _ => {
                return Err(KernelError::Corrupt(format!(
                    "unit {vid:?}._fa_payload must be bytes"
                )));
            }
        };
        if unit_control_vid(&row)?.is_some() {
            if row.created_at <= CommitSeq(1) {
                return Err(corrupt(format!(
                    "genesis unit {:032x} unexpectedly carries a post-genesis control reference",
                    vid.0
                )));
            }
            let (spec, ctrl_vid, seq) = verify_evolved_unit_vertex(db, book_id, vid, &row, at)?;
            let id = spec.definition.id;
            if evolved_defs.insert(id, (spec, ctrl_vid, seq)).is_some() {
                return Err(KernelError::Corrupt(format!(
                    "duplicate journaled evolved unit id {}",
                    id.0
                )));
            }
        } else {
            let definition = UnitDefinition::decode(payload)
                .map_err(|e| KernelError::Corrupt(format!("unit {vid:?}: {e}")))?;
            let id = definition.id;
            let unit = &definition.unit;
            let mismatch = |field: &str| {
                KernelError::Corrupt(format!(
                    "unit {} ({}@v{}) {field} differs from its journaled definition; refuse reinterpretation of historical amounts",
                    id.0, unit.code, unit.version
                ))
            };
            if bytes(&row, property::BOOK_ID, "unit.book_id")? != book_id.0 {
                return Err(mismatch("book_id mirror"));
            }
            if int(&row, property::UNIT_ID, "unit.unit_id")? != i64::from(id.0) {
                return Err(mismatch("id mirror"));
            }
            if text(&row, property::CODE, "unit.code")? != unit.code {
                return Err(mismatch("code mirror"));
            }
            if int(&row, property::VERSION, "unit.version")? != i64::from(unit.version) {
                return Err(mismatch("version mirror"));
            }
            if int(&row, property::SCALE, "unit.scale")? != i64::from(unit.scale) {
                return Err(mismatch("scale mirror"));
            }
            if vid != unit_vid(book_id, &format!("{}@v{}", unit.code, unit.version)) {
                return Err(mismatch("vertex identity"));
            }
            let Some(binary) = supported.get(id) else {
                return Err(mismatch("binary registry id (unsupported unit)"));
            };
            if binary.code != unit.code {
                return Err(mismatch("binary code"));
            }
            if binary.version != unit.version {
                return Err(mismatch("binary version"));
            }
            if binary.scale != unit.scale {
                return Err(mismatch("binary scale"));
            }
            if binary.kind != unit.kind {
                return Err(mismatch("binary kind/ISO 4217"));
            }
            if binary.rounding_default != unit.rounding_default {
                return Err(mismatch("binary default rounding law"));
            }
            if row.created_at != CommitSeq(1) {
                return Err(mismatch("genesis commit sequence"));
            }
            if genesis_defs.insert(id, definition.unit).is_some() {
                return Err(KernelError::Corrupt(format!(
                    "duplicate journaled unit id {}",
                    id.0
                )));
            }
        }
    }

    if evolved_defs.is_empty() && expected_digest.as_slice() != genesis_digest {
        return Err(KernelError::Corrupt(
            "Book.unit_table_digest differs from the genesis commitment to the unit table".into(),
        ));
    }
    if genesis_defs.is_empty() {
        return Err(KernelError::Corrupt("journaled unit table is empty".into()));
    }

    let mut units = UnitRegistry::empty();
    for (id, unit) in genesis_defs {
        if usize::try_from(id.0).ok() != Some(units.len()) {
            return Err(KernelError::Corrupt(format!(
                "journaled unit table has a gap before id {}",
                id.0
            )));
        }
        let assigned = units
            .register(unit)
            .map_err(|e| KernelError::Corrupt(format!("journaled unit {}: {e}", id.0)))?;
        if assigned != id {
            return Err(KernelError::Corrupt(format!(
                "duplicate journaled unit definition at id {}",
                id.0
            )));
        }
    }
    let actual_genesis_digest = fa_model::unit::unit_table_digest(&units)
        .map_err(|e| KernelError::Corrupt(format!("genesis unit table: {e}")))?;
    if actual_genesis_digest.as_slice() != genesis_digest {
        return Err(KernelError::Corrupt(
            "journaled genesis unit table differs from the genesis commitment to the unit table"
                .into(),
        ));
    }

    let mut cutovers: BTreeMap<UnitId, UnitVersionCutoverRecord> = BTreeMap::new();
    let mut predecessor_of: BTreeMap<UnitId, UnitId> = BTreeMap::new();
    let mut added_by: BTreeMap<UnitId, (VId, CommitSeq)> = BTreeMap::new();

    for (id, (spec, ctrl_vid, seq)) in evolved_defs {
        if usize::try_from(id.0).ok() != Some(units.len()) {
            return Err(KernelError::Corrupt(format!(
                "journaled evolved unit table has a gap before id {}",
                id.0
            )));
        }
        if let Some(cut) = spec.supersedes {
            let Some(prev) = units.get(cut.previous_unit_id).cloned() else {
                return Err(corrupt(format!(
                    "unit {} supersedes unknown unit id {}",
                    id.0, cut.previous_unit_id.0
                )));
            };
            if prev.code != spec.definition.unit.code
                || prev.kind != spec.definition.unit.kind
                || prev.scale != cut.previous_scale
                || spec.definition.unit.version != prev.version.saturating_add(1)
            {
                return Err(corrupt(format!(
                    "unit {} ({}@v{}) does not validly supersede {} ({}@v{})",
                    id.0,
                    spec.definition.unit.code,
                    spec.definition.unit.version,
                    cut.previous_unit_id.0,
                    prev.code,
                    prev.version
                )));
            }
            if cutovers.contains_key(&cut.previous_unit_id) {
                return Err(corrupt(format!(
                    "unit id {} is superseded more than once",
                    cut.previous_unit_id.0
                )));
            }
            cutovers.insert(
                cut.previous_unit_id,
                UnitVersionCutoverRecord {
                    previous_unit_id: cut.previous_unit_id,
                    previous_code: prev.code,
                    previous_version: prev.version,
                    previous_scale: prev.scale,
                    successor_unit_id: id,
                    successor_version: spec.definition.unit.version,
                    successor_scale: spec.definition.unit.scale,
                    effective_from: cut.effective_from,
                    law: cut.law,
                    control_entry: ctrl_vid,
                    recorded_at: seq,
                },
            );
            predecessor_of.insert(id, cut.previous_unit_id);
        }
        let assigned = units
            .register(spec.definition.unit)
            .map_err(|e| KernelError::Corrupt(format!("journaled evolved unit {}: {e}", id.0)))?;
        if assigned != id {
            return Err(KernelError::Corrupt(format!(
                "duplicate journaled evolved unit definition at id {}",
                id.0
            )));
        }
        added_by.insert(id, (ctrl_vid, seq));
    }

    let actual_digest = fa_model::unit::unit_table_digest(&units)
        .map_err(|e| KernelError::Corrupt(format!("unit table: {e}")))?;
    if expected_digest.as_slice() != actual_digest.as_slice() {
        return Err(KernelError::Corrupt(
            "journaled unit table differs from Book.unit_table_digest; a definition or membership is missing or changed".into(),
        ));
    }

    Ok(UnitEvolutionState {
        units,
        cutovers,
        predecessor_of,
        added_by,
    })
}

/// Reconstruct the complete journaled unit evolution state at the book's HEAD.
pub fn read_unit_evolution<V: Vfs + Clone>(
    db: &Database<V>,
    book_id: Id128,
    supported: &UnitRegistry,
) -> Result<UnitEvolutionState, KernelError> {
    let head = db.frontier()?;
    read_unit_evolution_at(db, book_id, supported, head)
}

fn decode_unit_control_spec(
    spelling: &str,
    row: &VertexRow,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<(UnitEvolutionSpec, UnitVersionCutover), KernelError> {
    if !row.labels.contains(&label::UNIT) {
        return Err(corrupt(format!("unit vertex {spelling} lacks Unit label")));
    }
    let Some(ctrl_vid) = unit_control_vid(row)? else {
        return Err(corrupt(format!(
            "unit {spelling} lacks authoritative SchemaControl reference"
        )));
    };
    let Some(ctrl_row) = read_vertex(ctrl_vid)? else {
        return Err(corrupt(format!(
            "unit {spelling} references absent SchemaControl {:032x}",
            ctrl_vid.0
        )));
    };
    let payload_bytes = match prop(&ctrl_row, property::FA_PAYLOAD) {
        Some(CanonicalScalar::Bytes(b)) => b.as_slice(),
        _ => {
            return Err(corrupt(format!(
                "unit SchemaControl {:032x} lacks inline _fa_payload bytes",
                ctrl_vid.0
            )));
        }
    };
    let stored = Entry::decode(payload_bytes)?;
    let Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_UNIT_REGISTER,
        canonical_bytes,
    }) = &stored.proposal.control
    else {
        return Err(corrupt(format!(
            "unit SchemaControl {:032x} does not carry SCHEMA_CHANGE_UNIT_REGISTER",
            ctrl_vid.0
        )));
    };
    let spec = UnitEvolutionSpec::decode(canonical_bytes)
        .map_err(|e| corrupt(format!("unit SchemaControl {:032x}: {e}", ctrl_vid.0)))?;
    let Some(cut) = spec.supersedes else {
        return Err(corrupt(format!(
            "unit {spelling} SchemaControl lacks cutover metadata"
        )));
    };
    Ok((spec, cut))
}

/// Refuse a precision version on a day before it began: `effective_date <
/// cut.effective_from` of the version's own cutover. This binds every class,
/// so no balance through an earlier day can hold the newer version. Zero
/// reads for version 0, one Unit vertex (`{code}@v{version}`) for the others.
///
/// `dictated` is an entry that must keep its source entry's unit (a Reversal,
/// a Resolution, a year-end Closing): for that one only another date helps.
pub(crate) fn check_unit_begun_with(
    book: &BookContext,
    unit_id: UnitId,
    leg_index: usize,
    effective_date: DateDay,
    dictated: bool,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<Refusal>, KernelError> {
    let Some(unit) = book.units.get(unit_id).filter(|unit| unit.version > 0) else {
        return Ok(None);
    };
    let spelling = format!("{}@v{}", unit.code, unit.version);
    let Some(row) = read_vertex(unit_vid(book.book_id, &spelling))? else {
        return Err(corrupt(format!(
            "registered unit {spelling} vertex is absent"
        )));
    };
    let (_, cut) = decode_unit_control_spec(&spelling, &row, &mut read_vertex)?;
    let begins = cut.effective_from;
    if effective_date >= begins {
        return Ok(None);
    }
    let predecessor = format!("{}@v{}", unit.code, unit.version.saturating_sub(1));
    let message = format!(
        "leg {leg_index}: unit `{spelling}` (scale {}) is effective from {begins} and cannot be posted on {effective_date}",
        unit.scale
    );
    let (message, instead) = if dictated {
        (
            format!("{message}; this entry keeps the unit of the entry it answers"),
            String::new(),
        )
    } else {
        (
            format!(
                "{message}; use `{predecessor}` (scale {}) for dates before {begins}",
                cut.previous_scale
            ),
            format!("post using `{predecessor}` for dates before {begins} or "),
        )
    };
    let refusal = Refusal::new(
        code::UNIT_SUPERSEDED,
        exit::REFUSAL,
        message,
        "plan §4.4; FA-INV-02.unit-version (a precision version is valid only on or after its journaled effective_from cutover)",
        format!(
            "run fa unit list --json to inspect active unit versions and cutovers, then {instead}choose an effective date on or after {begins}"
        ),
    )
    .at("leg", leg_index)
    .at("unit", spelling);
    let refusal = if dictated {
        refusal.or_field_change("effective", vec![begins.to_string()])
    } else {
        refusal
            .at("predecessor", predecessor.clone())
            .or_field_change(format!("legs[{leg_index}].unit"), vec![predecessor])
    };
    Ok(Some(
        refusal
            .at("effective_from", begins.to_string())
            .because(Why::Law("FA-INV-02.unit-version".to_string())),
    ))
}

/// O(1) point-read cutover guard on the hot posting path (`post/accounts.rs`).
///
/// 1. Forward check: witnesses `unit_vid(book_id, "{code}@v{version + 1}")`
///    inside the posting `WriteTxn`. When present and `effective_date >=
///    cut.effective_from`, refuses with `FA-REF-214 UNIT_SUPERSEDED` naming
///    the successor version.
/// 2. Backward check: [`check_unit_begun_with`].
pub(crate) fn check_unit_cutover_with(
    book: &BookContext,
    unit_id: UnitId,
    leg_index: usize,
    effective_date: DateDay,
    mut read_vertex: impl FnMut(VId) -> Result<Option<VertexRow>, KernelError>,
) -> Result<Option<Refusal>, KernelError> {
    let Some(unit) = book.units.get(unit_id) else {
        return Ok(None);
    };
    let cur_spelling = format!("{}@v{}", unit.code, unit.version);

    // 1. Refuse a newer version posted strictly before its cutover date.
    let early = check_unit_begun_with(
        book,
        unit_id,
        leg_index,
        effective_date,
        false,
        &mut read_vertex,
    )?;
    if early.is_some() {
        return Ok(early);
    }

    // 2. Refuse a superseded version posted on or after its successor's cutover date.
    let Some(next_version) = unit.version.checked_add(1) else {
        return Ok(None);
    };
    let next_spelling = format!("{}@v{next_version}", unit.code);
    let next_vid = unit_vid(book.book_id, &next_spelling);
    let Some(succ_row) = read_vertex(next_vid)? else {
        return Ok(None);
    };
    let (spec, cut) = decode_unit_control_spec(&next_spelling, &succ_row, &mut read_vertex)?;
    if cut.previous_unit_id != unit_id {
        return Err(corrupt(format!(
            "successor unit {next_spelling} supersedes unit id {}, not {}",
            cut.previous_unit_id.0, unit_id.0
        )));
    }
    if effective_date >= cut.effective_from {
        return Ok(Some(
            Refusal::new(
                code::UNIT_SUPERSEDED,
                exit::REFUSAL,
                format!(
                    "leg {leg_index}: unit `{cur_spelling}` (scale {}) was superseded on {} by `{next_spelling}` (scale {}, law {})",
                    unit.scale,
                    cut.effective_from,
                    spec.definition.unit.scale,
                    cut.law.name()
                ),
                "plan §4.4; FA-INV-02.unit-version (posting into a superseded unit version on or after its successor's effective date is refused)",
                format!(
                    "run fa unit list --json to inspect active unit versions and cutovers, then post using the successor unit version `{next_spelling}` (effective {}) or choose an effective date before {}",
                    cut.effective_from, cut.effective_from
                ),
            )
            .at("leg", leg_index)
            .at("unit", cur_spelling)
            .at("successor", next_spelling.clone())
            .at("effective_from", cut.effective_from.to_string())
            .because(Why::Law("FA-INV-02.unit-version".to_string()))
            .or_field_change(format!("legs[{leg_index}].unit"), vec![next_spelling]),
        ));
    }
    Ok(None)
}

/// Journal a brand-new book unit at version 0 (`fa unit add`).
#[allow(clippy::too_many_arguments)]
pub async fn add_unit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &AddUnitRequest,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if !fa_registry::is_valid_unit_code(&req.code) {
        return Ok(Err(usage_refusal(
            format!(
                "invalid unit code `{}`: must be 1..=64 bytes with no whitespace or `@v`",
                req.code
            ),
            "fa unit add <code> --scale <0..=38> --kind currency|commodity|share|time|count|custom",
        )));
    }
    if req.scale > 38 {
        return Ok(Err(usage_refusal(
            format!("unit scale {} exceeds maximum 38", req.scale),
            "choose an integer scale in 0..=38",
        )));
    }
    let unit = Unit {
        code: req.code.clone(),
        scale: req.scale,
        version: 0,
        kind: req.kind,
        rounding_default: req.rounding_default,
    };
    commit_unit_evolution(
        db,
        ctx,
        book,
        unit,
        None,
        principal,
        key,
        description,
        capability,
    )
    .await
}

/// Journal the next lossless precision version of an existing book unit
/// (`fa unit version`, e.g. `USD@v0` scale 2 → `USD@v1` scale 4 effective `2026-04-01`).
#[allow(clippy::too_many_arguments)]
pub async fn version_unit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &VersionUnitRequest,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if let Some(refusal) = admit_schema_change(db, book, principal, capability)? {
        return Ok(Err(refusal));
    }
    if !fa_registry::is_valid_unit_code(&req.code) {
        return Ok(Err(usage_refusal(
            format!("invalid unit code `{}`", req.code),
            "fa unit version <code> --scale <0..=38> --effective-from YYYY-MM-DD",
        )));
    }
    if req.new_scale > 38 {
        return Ok(Err(usage_refusal(
            format!("unit scale {} exceeds maximum 38", req.new_scale),
            "choose an integer scale in 0..=38 strictly greater than the current version's scale",
        )));
    }
    if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(usage_refusal(
            "idempotency key must be 1..=256 bytes".into(),
            "pass a non-empty --key (at most 256 bytes)",
        )));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    let current_state = read_unit_evolution(db, book.book_id, &book.units)?;
    // Check idempotent retry on the named key BEFORE resolving the current
    // highest version of `req.code`: after a first `version_unit` commits
    // `USD@v1` (scale 4), retrying the identical request with the same key
    // sees `USD@v1` as latest and must return `already_recorded = true`
    // rather than refusing `4 -> 4` as non-increasing (FA-INV-09).
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    if let Some(row) = db.vertex(evid)? {
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEMA_CONTROL) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UNIT_REGISTER,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different control",
                "FA-INV-09",
                "use a fresh idempotency key",
            )));
        };
        let existing_spec = UnitEvolutionSpec::decode(canonical_bytes)
            .map_err(|e| corrupt(format!("retried unit version control: {e}")))?;
        let rounding_matches = match req.rounding_default {
            Some(r) => existing_spec.definition.unit.rounding_default == r,
            None => existing_spec
                .supersedes
                .and_then(|c| current_state.units.get(c.previous_unit_id))
                .is_some_and(|p| {
                    p.rounding_default == existing_spec.definition.unit.rounding_default
                }),
        };
        let matches_req = stored.proposal.principal_ref == principal
            && existing_spec.definition.unit.code == req.code
            && existing_spec.definition.unit.scale == req.new_scale
            && rounding_matches
            && existing_spec
                .supersedes
                .is_some_and(|c| c.effective_from == req.effective_from && c.law == req.law);
        if !matches_req {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different unit version",
                "FA-INV-09",
                "retry the original unit version parameters or use a new key",
            )));
        }
        let digest = fa_model::unit::unit_table_digest(&current_state.units)
            .map_err(|e| corrupt(format!("unit table digest: {e}")))?;
        return Ok(Ok(UnitRegistered {
            spec: existing_spec,
            control_entry: evid,
            recorded_at: row.created_at,
            unit_table_digest: digest,
            already_recorded: true,
        }));
    }
    let Some(prev_id) = current_state.units.lookup(&req.code) else {
        return Ok(Err(usage_refusal(
            format!(
                "unit `{}` is not registered in this book; add it first before versioning",
                req.code
            ),
            format!("fa unit add {} --scale <scale> --kind <kind>", req.code),
        )));
    };
    let prev = current_state
        .units
        .get(prev_id)
        .ok_or_else(|| corrupt("lookup returned missing unit"))?
        .clone();
    if req.law.factor(prev.scale, req.new_scale).is_none() {
        return Ok(Err(usage_refusal(
            format!(
                "precision upgrade of `{}`@v{} (scale {}) to scale {} is not a lossless ExactPowerOfTen scale increase (scale must strictly increase within 0..=38; economic redenomination requires a distinct unit and Rate document)",
                prev.code, prev.version, prev.scale, req.new_scale
            ),
            format!(
                "choose --scale strictly greater than {} (up to 38) under law ExactPowerOfTen",
                prev.scale
            ),
        )));
    }
    let Some(next_version) = prev.version.checked_add(1) else {
        return Ok(Err(usage_refusal(
            format!("unit `{}` exhausted its u16 version counter", prev.code),
            "register a distinct unit code",
        )));
    };
    if let Some(prev_pred_id) = current_state.predecessor_of.get(&prev_id)
        && let Some(prev_cut) = current_state.cutovers.get(prev_pred_id)
        && req.effective_from <= prev_cut.effective_from
    {
        return Ok(Err(usage_refusal(
            format!(
                "cutover date {} must be strictly after previous version cutover {}",
                req.effective_from, prev_cut.effective_from
            ),
            format!(
                "choose --effective-from strictly after {}",
                prev_cut.effective_from
            ),
        )));
    }
    let unit = Unit {
        code: prev.code.clone(),
        scale: req.new_scale,
        version: next_version,
        kind: prev.kind,
        rounding_default: req.rounding_default.unwrap_or(prev.rounding_default),
    };
    let cutover = UnitVersionCutover {
        previous_unit_id: prev_id,
        previous_scale: prev.scale,
        effective_from: req.effective_from,
        law: req.law,
    };
    commit_unit_evolution(
        db,
        ctx,
        book,
        unit,
        Some(cutover),
        principal,
        key,
        description,
        capability,
    )
    .await
}

/// A staged unit-evolution write holding its `WriteTxn` witnesses at one
/// prefix before publication, enabling deterministic two-order FCW tests
/// alongside [`crate::post::PreparedPost`].
#[cfg(test)]
pub(crate) struct PreparedUnitEvolution {
    txn: fgdb::WriteTxn,
    spec: UnitEvolutionSpec,
    control_entry: VId,
    unit_table_digest: [u8; 32],
    capability: Capability,
}

#[cfg(test)]
impl PreparedUnitEvolution {
    pub(crate) async fn commit<V: Vfs + Clone>(
        self,
        db: &mut Database<V>,
        ctx: &PurposeContexts,
    ) -> Outcome<UnitRegistered> {
        commit_prepared_unit_evolution(
            db,
            ctx,
            self.txn,
            self.spec,
            self.control_entry,
            self.unit_table_digest,
            &self.capability,
        )
        .await
    }
}

struct PreparedUnitEvolutionStage {
    txn: fgdb::WriteTxn,
    spec: UnitEvolutionSpec,
    control_entry: VId,
    unit_table_digest: [u8; 32],
}

enum UnitEvolutionStage {
    AlreadyRecorded(UnitRegistered),
    Prepared(Box<PreparedUnitEvolutionStage>),
}

#[allow(clippy::too_many_arguments)]
async fn stage_unit_evolution<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    unit: Unit,
    supersedes: Option<UnitVersionCutover>,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitEvolutionStage> {
    if key.is_empty() || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES {
        return Ok(Err(usage_refusal(
            "idempotency key must be 1..=256 bytes".into(),
            "pass a non-empty --key (at most 256 bytes)",
        )));
    }
    if let Err(refusal) = crate::policy::capability_admitted(db, book, capability)? {
        return Ok(Err(refusal));
    }
    if let Err(refusal) = crate::scratch::ensure_history(db, ctx).await? {
        return Ok(Err(refusal));
    }
    let evid = entry_vid(book.book_id, &principal.0.to_le_bytes(), key);
    let spelling = format!("{}@v{}", unit.code, unit.version);
    let uvid = unit_vid(book.book_id, &spelling);

    // Load current journaled unit state before opening the WriteTxn to allocate
    // the exact next contiguous UnitId; the WriteTxn CAS on Book.unit_table_digest
    // guarantees strict serializability against concurrent unit registrations.
    let current_state = read_unit_evolution(db, book.book_id, &book.units)?;

    let mut txn = db.begin(&ctx.txn())?;
    if let Err(refusal) = crate::policy::capability_witness(&txn, db, book, capability)? {
        txn.abort();
        return Ok(Err(refusal));
    }
    let _epoch = crate::policy::epoch_witness(&txn, db)?;
    if let Err(refusal) =
        crate::outcome::witness_named_key(&txn, db, book.book_id, principal, key, evid)?
    {
        txn.abort();
        return Ok(Err(refusal));
    }

    // Idempotent retry check against an existing control entry under this key.
    if let Some(row) = txn.vertex(db, evid)? {
        txn.abort();
        if !crate::entry_storage::has_class_mirror(&row, EntryClass::SCHEMA_CONTROL) {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let stored = crate::entry_storage::decode_at(db, &row, db.frontier()?)?;
        if row.labels.as_slice() != [label::ENTRY]
            || !same_props(&row.props, &entry_mirrors(&stored)?)
            || !stored.approvals.is_empty()
            || stored.plan_certificate.is_some()
            || !crate::outcome::verify_control_recorded(db, &row, &stored)?
        {
            return Ok(Err(crate::outcome::key_conflict()));
        }
        let Some(ControlPayload::SchemaChange {
            kind: SCHEMA_CHANGE_UNIT_REGISTER,
            canonical_bytes,
        }) = &stored.proposal.control
        else {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different control",
                "FA-INV-09",
                "use a fresh idempotency key",
            )));
        };
        let existing_spec = UnitEvolutionSpec::decode(canonical_bytes)
            .map_err(|e| corrupt(format!("retried unit control: {e}")))?;
        let matches_content = existing_spec.definition.unit == unit
            && existing_spec.supersedes == supersedes
            && stored.proposal.principal_ref == principal;
        if !matches_content {
            return Ok(Err(Refusal::new(
                code::IDEMPOTENCY_CONFLICT,
                exit::CONFLICT,
                "this idempotency key already records a different unit registration",
                "FA-INV-09",
                "retry the original unit parameters or use a new key",
            )));
        }
        let digest = fa_model::unit::unit_table_digest(&current_state.units)
            .map_err(|e| corrupt(format!("unit table digest: {e}")))?;
        return Ok(Ok(UnitEvolutionStage::AlreadyRecorded(UnitRegistered {
            spec: existing_spec,
            control_entry: evid,
            recorded_at: row.created_at,
            unit_table_digest: digest,
            already_recorded: true,
        })));
    }

    // Refuse duplicate unit code (for v0 add) or duplicate version vertex.
    if supersedes.is_none() && current_state.units.lookup(&unit.code).is_some() {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!(
                "unit `{}` is already registered in this book; use `fa unit version` for a precision upgrade",
                unit.code
            ),
            format!(
                "fa unit version {} --scale <higher-scale> --effective-from YYYY-MM-DD",
                unit.code
            ),
        )));
    }
    if txn.vertex(db, uvid)?.is_some() {
        txn.abort();
        return Ok(Err(usage_refusal(
            format!("unit `{spelling}` already exists in this book"),
            "fa unit list --book <path> shows registered unit versions",
        )));
    }

    // Refuse unsupported cutovers (`fa-r8zg.18`) and backdated cutovers over
    // already-committed entries, reading every witness inside this `WriteTxn`
    // (`txn_vertices` sets `scanned_vertices = true`, so a concurrent commit
    // creating an open item, limited account, hold, schedule, or entry
    // conflicts cleanly under FCW).
    if let Some(cut) = supersedes {
        let basis = txn.basis();
        let Some(root_row) = txn.vertex(db, book_root())? else {
            txn.abort();
            return Err(corrupt("book root missing during unit version admission"));
        };
        let all_rows = crate::op_witness::txn_vertices(&txn, db)?;
        let evolved_book = BookContext {
            units: current_state.units.clone(),
            ..book.clone()
        };
        let blockers = inspect_unit_cutover_blockers_with(
            &evolved_book,
            &current_state.units,
            &unit.code,
            cut.effective_from,
            &root_row,
            &all_rows,
            |row| crate::entry_storage::decode_at(db, row, basis),
            |row| crate::rule::RuleVersionRow::read_staged(&txn, db, row, &evolved_book),
        )?;
        if let Some(first_blocker) = blockers.first() {
            txn.abort();
            return Ok(Err(unsupported_cutover_refusal(first_blocker)));
        }

        let mut latest_conflict: Option<DateDay> = None;
        for row in &all_rows {
            if !row.labels.contains(&label::ENTRY) {
                continue;
            }
            let entry = crate::entry_storage::decode_at(db, row, basis)?;
            if entry.proposal.book_id != book.book_id
                || entry.proposal.branch_id != Id128::TRUNK
                || entry.proposal.class.is_book_scoped_control()
                || entry.proposal.legs.is_empty()
            {
                continue;
            }
            let eff = entry.proposal.effective_date;
            if eff >= cut.effective_from
                && entry
                    .proposal
                    .legs
                    .iter()
                    .any(|leg| leg.amount.unit == cut.previous_unit_id)
            {
                latest_conflict = Some(latest_conflict.map_or(eff, |d| d.max(eff)));
            }
        }
        if let Some(conflict_day) = latest_conflict {
            txn.abort();
            let prev = current_state
                .units
                .get(cut.previous_unit_id)
                .ok_or_else(|| corrupt("superseded unit missing"))?;
            return Ok(Err(Refusal::new(
                code::UNIT_SUPERSEDED,
                exit::REFUSAL,
                format!(
                    "cannot cut over `{}@v{}` on {}: committed entries in `{}@v{}` already exist through {}",
                    prev.code, prev.version, cut.effective_from, prev.code, prev.version, conflict_day
                ),
                "plan §4.4; FA-INV-02.unit-version (a unit cutover cannot be backdated over already-committed postings in the superseded unit)",
                format!(
                    "choose --effective-from strictly after {conflict_day}"
                ),
            )
            .at("unit", format!("{}@v{}", prev.code, prev.version))
            .at("effective_from", cut.effective_from.to_string())
            .at("latest_existing_entry", conflict_day.to_string())
            .because(Why::Law("FA-INV-02.unit-version".to_string()))));
        }
    }

    let next_id = UnitId(
        u32::try_from(current_state.units.len())
            .map_err(|_| corrupt("unit registry exhausted u32 ids"))?,
    );
    let mut updated_units = current_state.units.clone();
    let assigned = updated_units
        .register(unit.clone())
        .map_err(|e| corrupt(format!("register evolved unit: {e}")))?;
    if assigned != next_id {
        txn.abort();
        return Err(corrupt(format!(
            "allocated unit id {} disagrees with expected {}",
            assigned.0, next_id.0
        )));
    }
    let next_digest = fa_model::unit::unit_table_digest(&updated_units)
        .map_err(|e| corrupt(format!("updated unit table digest: {e}")))?;

    let spec = UnitEvolutionSpec {
        definition: UnitDefinition { id: next_id, unit },
        supersedes,
    };
    let spec_bytes = spec
        .canonical_bytes()
        .map_err(|e| corrupt(format!("encode unit evolution spec: {e}")))?;
    let proposal: EntryPayload = schema_control_proposal(
        book,
        SCHEMA_CHANGE_UNIT_REGISTER,
        spec_bytes,
        principal,
        DateDay(0),
        key,
        description,
    );
    if let Err(refusal) = crate::outcome::require_unused_legacy_key(
        &txn,
        db,
        book,
        crate::outcome::entry_outcome_vid(&proposal),
    )? {
        txn.abort();
        return Ok(Err(refusal));
    }

    let witnessed_digest = txn.vertex_scalar(db, book_root(), property::UNIT_TABLE_DIGEST)?;
    let expected_prev_digest = fa_model::unit::unit_table_digest(&current_state.units)
        .map_err(|e| corrupt(format!("current unit table digest: {e}")))?;
    let expected_prev_scalar = Some(scalar_bytes(
        "unit_table_digest",
        expected_prev_digest.to_vec(),
    )?);
    if witnessed_digest != expected_prev_scalar {
        txn.abort();
        return Ok(Err(Refusal::new(
            code::CONFLICT,
            exit::CONFLICT,
            "the book's unit table changed concurrently before commit",
            "FG-LAW-FCW-01",
            "re-read the unit table and retry with the current frontier",
        )));
    }

    let entry = proposal.seal(Vec::new(), None)?;
    let root = book_root();
    let def_payload = spec
        .definition
        .canonical_bytes()
        .map_err(|e| corrupt(format!("encode unit definition: {e}")))?;
    let mut unit_props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("unit._fa_payload", def_payload)?,
        ),
        (
            property::BOOK_ID,
            scalar_bytes("book_id", book.book_id.0.to_vec())?,
        ),
        (
            property::CODE,
            scalar_text("code", &spec.definition.unit.code)?,
        ),
        (
            property::SCALE,
            CanonicalScalar::Int(i64::from(spec.definition.unit.scale)),
        ),
        (
            property::VERSION,
            CanonicalScalar::Int(i64::from(spec.definition.unit.version)),
        ),
        (
            property::UNIT_ID,
            CanonicalScalar::Int(i64::from(spec.definition.id.0)),
        ),
        (
            property::TARGET_REF,
            scalar_bytes("unit.target_ref", evid.0.to_le_bytes().to_vec())?,
        ),
    ];
    if let Some(cut) = spec.supersedes {
        unit_props.push((
            property::FA_EFFECTIVE_DAY,
            CanonicalScalar::Int(i64::from(cut.effective_from.0)),
        ));
    }
    unit_props.sort_by_key(|(k, _)| k.0);

    let mut in_book = WriteBatch::new(relation::IN_BOOK);
    in_book.create_vertex(evid, vec![label::ENTRY], entry_mirrors(&entry)?);
    crate::outcome::stage_control(&mut in_book, &entry, evid)?;
    in_book.create_vertex(uvid, vec![label::UNIT], unit_props);
    in_book.add_edge(edge_id(relation::IN_BOOK, uvid, root), uvid, root, vec![]);
    in_book.compare_and_set_vertex_property(
        root,
        property::UNIT_TABLE_DIGEST,
        witnessed_digest,
        scalar_bytes("unit_table_digest", next_digest.to_vec())?,
        WriteMismatchPolicy::AbortWrite,
    );

    let mut batches = vec![in_book];
    if let Some(cut) = spec.supersedes {
        let prev = current_state
            .units
            .get(cut.previous_unit_id)
            .ok_or_else(|| corrupt("superseded unit missing"))?;
        let prev_vid = unit_vid(book.book_id, &format!("{}@v{}", prev.code, prev.version));
        let mut supersedes_batch = WriteBatch::new(relation::SUPERSEDES);
        supersedes_batch.add_edge(
            edge_id(relation::SUPERSEDES, uvid, prev_vid),
            uvid,
            prev_vid,
            vec![],
        );
        batches.push(supersedes_batch);
    }

    if let Err(error) = txn.write_ordered(db, batches) {
        txn.abort();
        return Err(error.into());
    }
    Ok(Ok(UnitEvolutionStage::Prepared(Box::new(
        PreparedUnitEvolutionStage {
            txn,
            spec,
            control_entry: evid,
            unit_table_digest: next_digest,
        },
    ))))
}

async fn commit_prepared_unit_evolution<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    mut txn: fgdb::WriteTxn,
    spec: UnitEvolutionSpec,
    control_entry: VId,
    unit_table_digest: [u8; 32],
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    if let Err(denial) = fa_policy::current(capability, db.frontier()?) {
        txn.abort();
        return Ok(Err(crate::policy::refusal(&denial)));
    }
    match txn.commit(db, &ctx.commit()).await {
        Ok(recorded_at) => Ok(Ok(UnitRegistered {
            spec,
            control_entry,
            recorded_at,
            unit_table_digest,
            already_recorded: false,
        })),
        Err(WriteTxnError::Write(fgdb::WriteError::FirstCommitterWins { detail, .. })) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                format!("a unit registration witness changed concurrently: {detail}"),
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(fgdb::WriteError::CompareAndSetMismatch(_))) => {
            Ok(Err(Refusal::new(
                code::CONFLICT,
                exit::CONFLICT,
                "the book's unit table changed concurrently before commit",
                "FG-LAW-FCW-01",
                "retry against the current frontier",
            )))
        }
        Err(WriteTxnError::Write(
            fgdb::WriteError::AlreadyLive { .. } | fgdb::WriteError::IdentitySpent { .. },
        )) => Ok(Err(Refusal::new(
            code::IDEMPOTENCY_CONFLICT,
            exit::CONFLICT,
            "this unit registration collided on a derived identity",
            "FA-INV-09",
            "retry the original key or use a fresh key",
        ))),
        Err(error) => Err(error.into()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn commit_unit_evolution<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    unit: Unit,
    supersedes: Option<UnitVersionCutover>,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<UnitRegistered> {
    match stage_unit_evolution(
        db,
        ctx,
        book,
        unit,
        supersedes,
        principal,
        key,
        description,
        capability,
    )
    .await?
    {
        Ok(UnitEvolutionStage::AlreadyRecorded(registered)) => Ok(Ok(registered)),
        Ok(UnitEvolutionStage::Prepared(prepared)) => {
            let PreparedUnitEvolutionStage {
                txn,
                spec,
                control_entry,
                unit_table_digest,
            } = *prepared;
            commit_prepared_unit_evolution(
                db,
                ctx,
                txn,
                spec,
                control_entry,
                unit_table_digest,
                capability,
            )
            .await
        }
        Err(refusal) => Ok(Err(refusal)),
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare_version_unit<V: Vfs + Clone>(
    db: &mut Database<V>,
    ctx: &PurposeContexts,
    book: &BookContext,
    req: &VersionUnitRequest,
    principal: VId,
    key: &[u8],
    description: Erasable<String>,
    capability: &Capability,
) -> Outcome<PreparedUnitEvolution> {
    let current_state = read_unit_evolution(db, book.book_id, &book.units)?;
    let prev_id = current_state
        .units
        .lookup(&req.code)
        .ok_or_else(|| corrupt("prepare_version_unit: unknown unit"))?;
    let prev = current_state
        .units
        .get(prev_id)
        .ok_or_else(|| corrupt("prepare_version_unit: missing unit"))?
        .clone();
    let unit = Unit {
        code: prev.code.clone(),
        scale: req.new_scale,
        version: prev.version.saturating_add(1),
        kind: prev.kind,
        rounding_default: req.rounding_default.unwrap_or(prev.rounding_default),
    };
    let cutover = UnitVersionCutover {
        previous_unit_id: prev_id,
        previous_scale: prev.scale,
        effective_from: req.effective_from,
        law: req.law,
    };
    match stage_unit_evolution(
        db,
        ctx,
        book,
        unit,
        Some(cutover),
        principal,
        key,
        description,
        capability,
    )
    .await?
    {
        Ok(UnitEvolutionStage::Prepared(prepared)) => {
            let PreparedUnitEvolutionStage {
                txn,
                spec,
                control_entry,
                unit_table_digest,
            } = *prepared;
            Ok(Ok(PreparedUnitEvolution {
                txn,
                spec,
                control_entry,
                unit_table_digest,
                capability: capability.clone(),
            }))
        }
        Ok(UnitEvolutionStage::AlreadyRecorded(_)) => {
            Err(corrupt("prepare_version_unit: unexpected already_recorded"))
        }
        Err(refusal) => Ok(Err(refusal)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::{Runtime, RuntimeBuilder};
    use asupersync::{Budget, Cx};
    use fa_model::{
        AccountType, EntryOrigin, EvidenceRef, LegPayload, Oid, SealKey, SymbolTable, account_vid,
    };
    use fa_money::{Amount, Side};
    use fa_policy::{Op, Profile};
    use fa_time::FiscalCalendar;
    use fgdb::{DatabaseKeys, MemVfs};
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    pub(super) const PRINCIPAL: VId = VId(7);
    const SEAL_KEY: [u8; 32] = [0x84; 32];

    /// Seal `text` under the harness book's key. A free function, so a call
    /// that already borrows `h.db` mutably can take it as an argument.
    pub(super) fn desc(text: &str) -> Erasable<String> {
        Erasable::seal(
            &text.to_string(),
            None,
            &SealKey(SEAL_KEY),
            [0x22; 32],
            [0x33; 24],
        )
    }

    pub(super) struct Harness {
        pub(super) runtime: Runtime,
        root: Cx,
        pub(super) db: Database<MemVfs>,
        pub(super) book: BookContext,
        pub(super) cash: VId,
        pub(super) revenue: VId,
        pub(super) evidence: EvidenceRef,
    }

    impl Harness {
        pub(super) fn new() -> Self {
            let runtime = RuntimeBuilder::new().build().unwrap();
            let root = runtime.request_cx_with_budget(Budget::INFINITE);
            let ctx = PurposeContexts::narrow_runtime_root(&root);
            let keys = DatabaseKeys::new(
                [0x81; 32],
                DatabaseSecurityNamespaceId([0x82; 32]),
                [0x83; 32],
            );
            let mut db = runtime
                .block_on(Database::open_memory(&ctx.commit(), keys))
                .unwrap();
            let units = UnitRegistry::with_defaults();
            let usd = units.lookup("USD").unwrap();
            let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
            let symbols = SymbolTable::compiled();
            let spec = crate::genesis::BookSpec {
                book_id: Id128([0x44; 16]),
                name: "Unit evolution test".into(),
                base_unit: usd,
                calendar: calendar.clone(),
                time_zone_policy: Some(crate::genesis::TimeZonePolicy::Utc),
                entities: Vec::new(),
                opening_date: None,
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
                seal_key: SealKey(SEAL_KEY),
                symbols,
            };
            let schema_cap = Capability::new(
                PRINCIPAL,
                Profile::Human,
                &[Op::Read, Op::SchemaChange, Op::Close, Op::Post],
                PRINCIPAL,
            )
            .unwrap();
            let accounts = vec![
                crate::genesis::AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    limit: None,
                },
                crate::genesis::AccountSpec {
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(usd),
                    limit: None,
                },
            ];
            runtime
                .block_on(crate::genesis::install_chart_undated(
                    &mut db,
                    &ctx,
                    &book,
                    &accounts,
                    PRINCIPAL,
                    b"chart",
                    desc("install chart"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap();
            runtime
                .block_on(crate::period_creation::create_periods(
                    &mut db,
                    &ctx,
                    &book,
                    2026,
                    PRINCIPAL,
                    desc("fy2026"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap();
            for p in ["FY2026-P03", "FY2026-P04"] {
                runtime
                    .block_on(crate::period::transition_period(
                        &mut db,
                        &ctx,
                        &book,
                        p,
                        fa_time::PeriodTransition::Open,
                        PRINCIPAL,
                        1,
                        format!("open-{p}").as_bytes(),
                        desc("open"),
                        &schema_cap,
                        &[],
                    ))
                    .unwrap()
                    .unwrap();
            }
            let source = crate::evidence::Document {
                book_id: book.book_id,
                kind: 1,
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"invoice".to_vec(),
            };
            let evidence = source.evidence_ref(1);
            runtime
                .block_on(crate::evidence::add_document(&mut db, &ctx, &book, &source))
                .unwrap()
                .unwrap();
            let cash = account_vid(book.book_id, "1000");
            let revenue = account_vid(book.book_id, "4000");
            Self {
                runtime,
                root,
                db,
                book,
                cash,
                revenue,
                evidence,
            }
        }

        pub(super) fn cx(&self) -> PurposeContexts {
            PurposeContexts::narrow_runtime_root(&self.root)
        }

        pub(super) fn cap(&self, ops: &[Op]) -> Capability {
            Capability::new(PRINCIPAL, Profile::Human, ops, PRINCIPAL).unwrap()
        }

        pub(super) fn refresh_units(&mut self) {
            let state = read_unit_evolution(&self.db, self.book.book_id, &self.book.units).unwrap();
            self.book.units = state.units;
        }

        fn post_two_leg(
            &mut self,
            day: DateDay,
            unit: UnitId,
            mantissa: i128,
            key: &[u8],
            cap: &Capability,
        ) -> Result<crate::post::Posted, Refusal> {
            let legs = vec![
                LegPayload::simple(Side::Debit, self.cash, Amount::new(unit, mantissa)),
                LegPayload::simple(Side::Credit, self.revenue, Amount::new(unit, mantissa)),
            ];
            let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id: self.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: Some(day),
                description: desc("sale"),
                effective_period: None,
                legs,
                control: None,
                unit_totals,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x55; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![self.evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let cx = self.cx();
            self.runtime
                .block_on(crate::post::post(
                    &mut self.db,
                    &cx,
                    &self.book,
                    crate::post::PostRequest {
                        proposal,
                        approvals: Vec::new(),
                        capability: cap.clone(),
                        plan_certificate: None,
                    },
                ))
                .unwrap()
        }
    }

    #[test]
    fn unit_add_version_cutover_and_invariance_hold_and_negatives_refuse() {
        let mut h = Harness::new();
        let cx = h.cx();
        let schema_cap = h.cap(&[Op::Read, Op::SchemaChange]);
        let post_cap = h.cap(&[Op::Read, Op::Post]);

        // Add non-base commodity unit XAU@v0 (scale 2) and XAU accounts (1100, 4100).
        let xau_add = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "XAU".into(),
                    scale: 2,
                    kind: UnitKind::Commodity,
                    rounding_default: RoundingLaw::HalfEven,
                },
                PRINCIPAL,
                b"add-xau-base",
                desc("add XAU"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        let xau_v0 = xau_add.spec.definition.id;
        h.refresh_units();
        let xau_asset = account_vid(h.book.book_id, "1100");
        let xau_rev = account_vid(h.book.book_id, "4100");
        for (code_s, name, acct_type, norm) in [
            ("1100", "Gold Vault", AccountType::ASSET.0, 0),
            ("4100", "Gold Revenue", AccountType::REVENUE.0, 1),
        ] {
            h.runtime
                .block_on(crate::chart::open_account(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &crate::genesis::AccountSpec {
                        code: code_s.into(),
                        name: name.into(),
                        account_type: acct_type,
                        normal_balance: norm,
                        is_leaf: true,
                        parent_code: None,
                        unit_policy: crate::genesis::UnitPolicy::Single(xau_v0),
                        limit: None,
                    },
                    DateDay::parse("2026-01-01").unwrap(),
                    None,
                    PRINCIPAL,
                    DateDay::parse("2026-01-01").unwrap(),
                    format!("open-{code_s}").as_bytes(),
                    desc("open xau account"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap();
        }
        h.cash = xau_asset;
        h.revenue = xau_rev;

        // 1. Historical pre-cutover entry in XAU@v0 (100.00 XAU = 10_000 mantissa).
        let march_day = DateDay::parse("2026-03-15").unwrap();
        let crate::post::Posted::Committed {
            entry_ref: march_ref,
            ..
        } = h
            .post_two_leg(march_day, xau_v0, 10_000, b"march-1", &post_cap)
            .unwrap()
        else {
            panic!("expected committed march post");
        };
        let seq_before_evolution = h.db.frontier().unwrap();
        let march_row_before = h.db.vertex(march_ref.vid).unwrap().unwrap();
        let march_entry_before =
            crate::entry_storage::decode_at(&h.db, &march_row_before, seq_before_evolution)
                .unwrap();

        // 2. Unauthorized add_unit (lacks SchemaChange) is refused with zero writes.
        let unauth = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "XAG".into(),
                    scale: 6,
                    kind: UnitKind::Commodity,
                    rounding_default: RoundingLaw::HalfEven,
                },
                PRINCIPAL,
                b"add-xag-unauth",
                desc("unauth"),
                &post_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(unauth.exit, exit::SAFETY);
        assert_eq!(h.db.frontier().unwrap(), seq_before_evolution);

        // 3. Authorized add_unit("XAG", scale 6, Commodity) + idempotent retry.
        let add_req = AddUnitRequest {
            code: "XAG".into(),
            scale: 6,
            kind: UnitKind::Commodity,
            rounding_default: RoundingLaw::HalfEven,
        };
        let added = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &add_req,
                PRINCIPAL,
                b"add-xag",
                desc("add XAG"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!added.already_recorded);
        assert_eq!(added.spec.definition.unit.code, "XAG");
        assert_eq!(added.spec.definition.unit.version, 0);
        assert_eq!(added.spec.definition.unit.scale, 6);
        let retry_add = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &add_req,
                PRINCIPAL,
                b"add-xag",
                desc("add XAG"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(retry_add.already_recorded);
        assert_eq!(retry_add.control_entry, added.control_entry);

        // Duplicate add_unit("USD") is refused.
        let dup = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "USD".into(),
                    scale: 2,
                    kind: UnitKind::Currency { iso4217: 840 },
                    rounding_default: RoundingLaw::HalfEven,
                },
                PRINCIPAL,
                b"dup-usd",
                desc("dup"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(dup.exit, exit::USAGE);

        // 4. Non-increasing scale on version_unit is refused.
        let cutover_day = DateDay::parse("2026-04-01").unwrap();
        for bad_scale in [0u8, 1, 2] {
            let bad = h
                .runtime
                .block_on(version_unit(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &VersionUnitRequest {
                        code: "XAU".into(),
                        new_scale: bad_scale,
                        effective_from: cutover_day,
                        rounding_default: None,
                        law: ScaleConversionLaw::ExactPowerOfTen,
                    },
                    PRINCIPAL,
                    format!("bad-scale-{bad_scale}").as_bytes(),
                    desc("bad scale"),
                    &schema_cap,
                ))
                .unwrap()
                .unwrap_err();
            assert_eq!(bad.exit, exit::USAGE);
        }

        // 5. Authorized version_unit("XAU", scale 4, 2026-04-01, ExactPowerOfTen) + retry + conflict.
        let ver_req = VersionUnitRequest {
            code: "XAU".into(),
            new_scale: 4,
            effective_from: cutover_day,
            rounding_default: None,
            law: ScaleConversionLaw::ExactPowerOfTen,
        };
        let versioned = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &ver_req,
                PRINCIPAL,
                b"ver-xau-v1",
                desc("XAU@v1"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(!versioned.already_recorded);
        let xau_v1 = versioned.spec.definition.id;
        assert_eq!(versioned.spec.definition.unit.version, 1);
        assert_eq!(versioned.spec.definition.unit.scale, 4);

        let retry_ver = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &ver_req,
                PRINCIPAL,
                b"ver-xau-v1",
                desc("XAU@v1"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        assert!(retry_ver.already_recorded);
        assert_eq!(retry_ver.control_entry, versioned.control_entry);

        let conflict_ver = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &VersionUnitRequest {
                    new_scale: 6,
                    ..ver_req.clone()
                },
                PRINCIPAL,
                b"ver-xau-v1",
                desc("XAU@v1 conflict"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict_ver.code, code::IDEMPOTENCY_CONFLICT);
        assert_eq!(conflict_ver.exit, exit::CONFLICT);

        h.refresh_units();
        let state = read_unit_evolution(&h.db, h.book.book_id, &h.book.units).unwrap();
        assert_eq!(
            state.active_unit_for_code_on("XAU", DateDay::parse("2026-03-31").unwrap()),
            Some(xau_v0)
        );
        assert_eq!(
            state.active_unit_for_code_on("XAU", cutover_day),
            Some(xau_v1)
        );
        // A list through a day before the cutover can hold version 0 only, one
        // through the cutover day or later both. A spelling that pins a
        // version is not a code.
        let through = |code: &str, day: &str| {
            unit_versions_through(
                &state.units,
                &state.cutovers,
                code,
                DateDay::parse(day).unwrap(),
            )
        };
        assert_eq!(through("XAU", "2026-03-31"), [xau_v0]);
        assert_eq!(through("XAU", "2026-04-01"), [xau_v0, xau_v1]);
        assert_eq!(through("XAU", "2026-12-31"), [xau_v0, xau_v1]);
        assert!(through("XAU@v0", "2026-12-31").is_empty());
        assert!(through("XPT", "2026-12-31").is_empty());
        assert_eq!(
            state
                .parse_amount_on("100.00 XAU", DateDay::parse("2026-03-31").unwrap())
                .unwrap(),
            fa_money::Amount::new(xau_v0, 10_000)
        );
        assert!(
            state
                .parse_amount_on("50.1234 XAU", DateDay::parse("2026-03-31").unwrap())
                .is_err()
        );
        assert_eq!(
            state.parse_amount_on("100.00 XAU", cutover_day).unwrap(),
            fa_money::Amount::new(xau_v1, 1_000_000)
        );
        assert_eq!(
            state
                .parse_amount_on("50.1234 XAU", DateDay::parse("2026-04-05").unwrap())
                .unwrap(),
            fa_money::Amount::new(xau_v1, 501_234)
        );
        // Explicit @vN always stays pinned to the named version so cutover refusals remain exact.
        assert_eq!(
            state.parse_amount_on("50.00 XAU@v0", cutover_day).unwrap(),
            fa_money::Amount::new(xau_v0, 5_000)
        );
        assert_eq!(
            state
                .parse_amount_on("50.0000 XAU@v1", DateDay::parse("2026-03-31").unwrap())
                .unwrap(),
            fa_money::Amount::new(xau_v1, 500_000)
        );
        assert_eq!(state.scale_chain(xau_v0, xau_v1).map(|(f, _)| f), Some(100));

        // Historical prefix before evolution still reconstructs exact pre-cutover units.
        let state_before =
            read_unit_evolution_at(&h.db, h.book.book_id, &h.book.units, seq_before_evolution)
                .unwrap();
        assert!(state_before.units.lookup("XAG").is_none());
        assert!(state_before.units.lookup("XAU@v1").is_none());
        assert!(state_before.cutovers.is_empty());
        // The unit table of that time beside today's cutovers names no version
        // that was not registered yet.
        assert_eq!(
            unit_versions_through(&state_before.units, &state.cutovers, "XAU", cutover_day),
            [xau_v0]
        );

        // 6. Posting XAU@v0 on/after 2026-04-01 is refused with FA-REF-214 and zero writes.
        let before_refusal = h.db.frontier().unwrap();
        for day_s in ["2026-04-01", "2026-04-05"] {
            let day = DateDay::parse(day_s).unwrap();
            let err = h
                .post_two_leg(
                    day,
                    xau_v0,
                    5_000,
                    format!("old-xau-{day_s}").as_bytes(),
                    &post_cap,
                )
                .unwrap_err();
            assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err:?}");
            assert_eq!(err.exit, exit::REFUSAL);
            assert!(err.message.contains("XAU@v1"), "{}", err.message);
            assert!(err.message.contains("2026-04-01"), "{}", err.message);
            assert_eq!(h.db.frontier().unwrap(), before_refusal);
        }

        // 7. Posting XAU@v0 strictly BEFORE cutover (2026-03-20) is STILL admitted.
        let pre_cutover_day = DateDay::parse("2026-03-20").unwrap();
        h.post_two_leg(pre_cutover_day, xau_v0, 2_500, b"march-2", &post_cap)
            .unwrap();

        // 8. Posting XAU@v1 on 2026-04-05 into UnitPolicy::Single(XAU@v0) accounts is ADMITTED.
        let april_day = DateDay::parse("2026-04-05").unwrap();
        h.post_two_leg(april_day, xau_v1, 501_234, b"april-1", &post_cap)
            .unwrap();

        // 9. Historical XAU@v0 entry payload and mantissa are bit-for-bit identical after evolution.
        let head = h.db.frontier().unwrap();
        let march_row_after = h.db.vertex(march_ref.vid).unwrap().unwrap();
        let march_entry_after =
            crate::entry_storage::decode_at(&h.db, &march_row_after, head).unwrap();
        assert_eq!(march_entry_after, march_entry_before);
        assert_eq!(march_entry_after.proposal.legs[0].amount.unit, xau_v0);
        assert_eq!(march_entry_after.proposal.legs[0].amount.mantissa, 10_000);

        // Chart replay tolerates SCHEMA_CHANGE_UNIT_REGISTER controls.
        crate::chart::read_at(&h.db, &h.book, head).unwrap();

        // 10. Question 1: posting XAU@v1 strictly BEFORE its cutover (2026-03-20 < 2026-04-01)
        // is refused with FA-REF-214 naming XAU@v0 and zero writes.
        let before_q1 = h.db.frontier().unwrap();
        let early_v1 = h
            .post_two_leg(
                DateDay::parse("2026-03-20").unwrap(),
                xau_v1,
                100_000,
                b"early-v1",
                &post_cap,
            )
            .unwrap_err();
        assert_eq!(early_v1.code, code::UNIT_SUPERSEDED, "{early_v1:?}");
        assert_eq!(early_v1.exit, exit::REFUSAL);
        assert!(early_v1.message.contains("XAU@v0"), "{}", early_v1.message);
        assert!(
            early_v1.message.contains("2026-04-01"),
            "{}",
            early_v1.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_q1);

        // 11. Question 2: backdating a cutover over already-committed XAU@v1 entries
        // (we posted XAU@v1 on 2026-04-05) is refused with zero writes.
        let before_q2 = h.db.frontier().unwrap();
        let backdated = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &VersionUnitRequest {
                    code: "XAU".into(),
                    new_scale: 6,
                    effective_from: DateDay::parse("2026-04-02").unwrap(),
                    rounding_default: None,
                    law: ScaleConversionLaw::ExactPowerOfTen,
                },
                PRINCIPAL,
                b"ver-xau-v2-backdated",
                desc("backdated v2"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(backdated.code, code::UNIT_SUPERSEDED, "{backdated:?}");
        assert_eq!(backdated.exit, exit::REFUSAL);
        assert!(
            backdated.message.contains("2026-04-05"),
            "{}",
            backdated.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_q2);

        // 12. Blocker 1: a balance-limited Single(XAU@v0) account REFUSES XAU@v1
        // so LimitCell bounds (in XAU@v0 mantissas) can never mix scales or allow overdrafts.
        let limited_spec = crate::genesis::AccountSpec {
            code: "1050".into(),
            name: "Restricted Gold".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            parent_code: None,
            unit_policy: crate::genesis::UnitPolicy::Single(xau_v0),
            limit: Some(crate::limit::BalanceLimit {
                lower: Some(0),
                upper: None,
                scope: crate::limit::LimitScope::Lifetime,
            }),
        };
        let limited_vid = account_vid(h.book.book_id, "1050");
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &limited_spec,
                DateDay::parse("2026-01-01").unwrap(),
                None,
                PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                b"open-1050",
                desc("open restricted gold"),
                &schema_cap,
            ))
            .unwrap()
            .unwrap();
        let before_lim = h.db.frontier().unwrap();
        let limited_legs = vec![
            LegPayload::simple(Side::Debit, limited_vid, Amount::new(xau_v1, 10_000)),
            LegPayload::simple(Side::Credit, h.revenue, Amount::new(xau_v1, 10_000)),
        ];
        let lim_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("v1 into limited v0 account"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&limited_legs).unwrap(),
            legs: limited_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"lim-v1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x56; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let lim_err = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: lim_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(lim_err.code, code::UNIT_POLICY, "{lim_err:?}");
        assert_eq!(lim_err.exit, exit::REFUSAL);
        assert!(
            lim_err.message.contains("balance-limited"),
            "{}",
            lim_err.message
        );
        assert_eq!(h.db.frontier().unwrap(), before_lim);

        // 13. Blocker 2A: exact side-swap REVERSAL of a March XAU@v0 entry dated AFTER
        // the 2026-04-01 cutover (2026-04-05) is ADMITTED.
        let rev_legs = vec![
            LegPayload::simple(Side::Credit, h.cash, Amount::new(xau_v0, 10_000)),
            LegPayload::simple(Side::Debit, h.revenue, Amount::new(xau_v0, 10_000)),
        ];
        let rev_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::REVERSAL,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("reverse march sale in april"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&rev_legs).unwrap(),
            legs: rev_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"rev-march-in-april".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x57; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: vec![fa_model::Supersession {
                target: march_ref,
                kind: fa_model::SupersessionKind::Reverses,
                reason_code: 1,
            }],
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: rev_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        // 14. Blocker 2B: resolving a March XAU@v0 Pending hold ON 2026-04-05 (after cutover)
        // is ADMITTED.
        let hold_legs = vec![
            LegPayload::simple(Side::Debit, h.cash, Amount::new(xau_v0, 1_500)),
            LegPayload::simple(Side::Credit, h.revenue, Amount::new(xau_v0, 1_500)),
        ];
        let hold_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::PENDING,
            effective_date: pre_cutover_day,
            document_date: Some(pre_cutover_day),
            description: desc("march hold"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs.clone(),
            control: None,
            base_totals: None,
            idempotency_key: b"march-hold".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x58; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::Posted::Committed {
            entry_ref: hold_ref,
            ..
        } = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: hold_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
        else {
            panic!("expected committed pending hold");
        };
        let res_proposal = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::RESOLUTION,
            effective_date: april_day,
            document_date: Some(april_day),
            description: desc("resolve march hold in april"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"resolve-march-hold".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x59; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: Some(hold_ref),
                disposition: Some(fa_model::Disposition::Posts {
                    source_ordinals: vec![0, 1],
                }),
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: res_proposal,
                    approvals: Vec::new(),
                    capability: post_cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();

        // 15. Blocker 3: year-end close spans BOTH EUR@v0 (100.00 EUR@v0)
        // AND EUR@v1 (50.1234 EUR@v1) valued foreign-currency revenue balances
        // and commits cleanly at year-end (closing admits Currency units only).
        {
            let mut c = Harness::new();
            let ccx = c.cx();
            let close_cap = c.cap(&[Op::Read, Op::SchemaChange, Op::Close, Op::Post]);
            let usd = c.book.units.lookup("USD").unwrap();
            let eur_v0 = c.book.units.lookup("EUR").unwrap();
            let spec = crate::genesis::read_book_spec(&c.db).unwrap().unwrap();
            for (code_s, name, acct_type, norm) in [
                ("1100", "EUR Cash", AccountType::ASSET.0, 0),
                ("4100", "EUR Revenue", AccountType::REVENUE.0, 1),
                ("3100", "Retained Earnings EUR", AccountType::EQUITY.0, 1),
            ] {
                c.runtime
                    .block_on(crate::chart::open_account(
                        &mut c.db,
                        &ccx,
                        &c.book,
                        &crate::genesis::AccountSpec {
                            code: code_s.into(),
                            name: name.into(),
                            account_type: acct_type,
                            normal_balance: norm,
                            is_leaf: true,
                            parent_code: None,
                            unit_policy: crate::genesis::UnitPolicy::Single(eur_v0),
                            limit: None,
                        },
                        DateDay::parse("2026-01-01").unwrap(),
                        None,
                        PRINCIPAL,
                        DateDay::parse("2026-01-01").unwrap(),
                        format!("open-eur-{code_s}").as_bytes(),
                        desc(name),
                        &close_cap,
                    ))
                    .unwrap()
                    .unwrap();
            }
            let eur_cash = account_vid(c.book.book_id, "1100");
            let eur_rev = account_vid(c.book.book_id, "4100");
            let retained_vid = account_vid(c.book.book_id, "3100");

            let post_valued_eur =
                |c: &mut Harness, day: DateDay, unit: UnitId, mantissa: i128, key: &[u8]| {
                    let rate = crate::fx::FxRateDocument::new(
                        crate::fx::FxRateTerms {
                            base_unit: usd,
                            quote_unit: unit,
                            rate_num: 110,
                            rate_den: 100,
                            rounding: RoundingLaw::HalfEven,
                        },
                        day,
                        1_000,
                        crate::fx::FxRatePurpose::SpotClose,
                        "ecb-unit-evolution-test",
                    )
                    .unwrap();
                    let rate_doc = crate::evidence::Document {
                        book_id: c.book.book_id,
                        kind: crate::fx::RATE_DOCUMENT_KIND,
                        mime: "application/octet-stream".into(),
                        grade: 3,
                        retrieved_by: PRINCIPAL,
                        bytes: rate.canonical_bytes().unwrap(),
                    };
                    let cx_inner = c.cx();
                    c.runtime
                        .block_on(crate::evidence::add_document(
                            &mut c.db, &cx_inner, &c.book, &rate_doc,
                        ))
                        .unwrap()
                        .unwrap();
                    let legs = vec![
                        LegPayload::simple(Side::Debit, eur_cash, Amount::new(unit, mantissa)),
                        LegPayload::simple(Side::Credit, eur_rev, Amount::new(unit, mantissa)),
                    ];
                    let raw = EntryPayload {
                        schema_minor: fa_model::entry::SCHEMA_MINOR,
                        book_id: c.book.book_id,
                        branch_id: Id128::TRUNK,
                        class: EntryClass::ORIGINAL,
                        effective_date: day,
                        document_date: Some(day),
                        description: desc("valued EUR sale"),
                        effective_period: None,
                        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                        legs,
                        control: None,
                        base_totals: None,
                        idempotency_key: key.to_vec(),
                        origin: EntryOrigin::Intent {
                            intent_oid: Oid([0x5B; 32]),
                            intent_kind: 1,
                        },
                        principal_ref: PRINCIPAL,
                        session_ref: None,
                        evidence: vec![c.evidence],
                        supersession: Vec::new(),
                        pending: None,
                        external_ids: Vec::new(),
                        extensions: Vec::new(),
                        tags: Vec::new(),
                    };
                    let stripped = asupersync::Cx::detached_cancel_context();
                    let mut budget = fa_money::rate::ArithmeticBudget::new(
                        &stripped,
                        fa_money::rate::BudgetLimits::uniform(1_000_000, 0),
                        4096,
                    );
                    let valued = crate::fx::value_proposal(
                        &mut budget,
                        raw,
                        &spec,
                        &c.book.units,
                        crate::fx::FxLawId::SpotClose,
                        std::slice::from_ref(&rate),
                    )
                    .unwrap();
                    c.runtime
                        .block_on(crate::post::post(
                            &mut c.db,
                            &cx_inner,
                            &c.book,
                            crate::post::PostRequest {
                                proposal: valued,
                                approvals: Vec::new(),
                                capability: close_cap.clone(),
                                plan_certificate: None,
                            },
                        ))
                        .unwrap()
                        .unwrap();
                };

            post_valued_eur(&mut c, march_day, eur_v0, 10_000, b"eur-march-1");
            let eur_ver = c
                .runtime
                .block_on(version_unit(
                    &mut c.db,
                    &ccx,
                    &c.book,
                    &VersionUnitRequest {
                        code: "EUR".into(),
                        new_scale: 4,
                        effective_from: cutover_day,
                        rounding_default: None,
                        law: ScaleConversionLaw::ExactPowerOfTen,
                    },
                    PRINCIPAL,
                    b"ver-eur-v1",
                    desc("EUR@v1"),
                    &close_cap,
                ))
                .unwrap()
                .unwrap();
            let eur_v1 = eur_ver.spec.definition.id;
            c.refresh_units();
            post_valued_eur(&mut c, april_day, eur_v1, 501_234, b"eur-april-1");

            c.runtime
                .block_on(crate::chart::set_closing_routes(
                    &mut c.db,
                    &ccx,
                    &c.book,
                    &close_cap,
                    crate::chart::ClosingRoutesRequest {
                        principal: PRINCIPAL,
                        effective_from: DateDay::parse("2026-01-01").unwrap(),
                        routes: BTreeMap::from([(eur_rev, retained_vid)]),
                        idempotency_key: b"routes-2026".to_vec(),
                        description: desc("close EUR revenue to retained earnings"),
                    },
                ))
                .unwrap()
                .unwrap();
            let closing_code = c
                .book
                .calendar
                .periods_for_year(2026)
                .unwrap()
                .into_iter()
                .find(|p| p.kind == fa_time::PeriodKind::Closing)
                .expect("FY2026 Closing period")
                .code;
            c.runtime
                .block_on(crate::period::transition_period(
                    &mut c.db,
                    &ccx,
                    &c.book,
                    &closing_code,
                    fa_time::PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-closing",
                    desc("open closing period"),
                    &close_cap,
                    &[],
                ))
                .unwrap()
                .unwrap();
            let close_wp = crate::evidence::Document {
                book_id: c.book.book_id,
                kind: 21, // Workpaper (required by evidence_policy.toml for Closing)
                mime: "text/plain".into(),
                grade: 3,
                retrieved_by: PRINCIPAL,
                bytes: b"FY2026 year-end close workpaper across EUR@v0 and EUR@v1".to_vec(),
            };
            let close_ev = close_wp.evidence_ref(1);
            c.runtime
                .block_on(crate::evidence::add_document(
                    &mut c.db, &ccx, &c.book, &close_wp,
                ))
                .unwrap()
                .unwrap();
            let prepared = crate::closing::prepare_year_end_close(
                &c.db,
                &ccx,
                &c.book,
                &close_cap,
                &crate::closing::YearEndCloseRequest {
                    fiscal_year: 2026,
                    closing_period: closing_code.clone(),
                },
            )
            .unwrap()
            .unwrap();
            assert!(
                prepared.legs().iter().any(|l| l.amount.unit == eur_v0),
                "closing must include EUR@v0 legs: {:?}",
                prepared.legs()
            );
            assert!(
                prepared.legs().iter().any(|l| l.amount.unit == eur_v1),
                "closing must include EUR@v1 legs: {:?}",
                prepared.legs()
            );
            for res in prepared.residuals() {
                assert_eq!(
                    res.base_unit, usd,
                    "valued foreign close residual base_unit must be book base USD: {res:?}"
                );
            }
            let close_day = prepared.closing_date();
            let close_template = EntryPayload {
                schema_minor: fa_model::entry::EXTENSIONS_MINOR,
                book_id: c.book.book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::CLOSING,
                effective_date: close_day,
                document_date: Some(close_day),
                description: desc("FY2026 year-end close across EUR@v0 and EUR@v1"),
                effective_period: Some(fa_model::PeriodRef {
                    calendar: c.book.calendar.id.clone(),
                    code: closing_code,
                }),
                legs: Vec::new(),
                control: None,
                unit_totals: Vec::new(),
                base_totals: None,
                idempotency_key: b"ye-close-2026".to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x5A; 32]),
                    intent_kind: 1,
                },
                principal_ref: PRINCIPAL,
                session_ref: None,
                evidence: vec![close_ev],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let close_proposal = prepared.proposal(close_template).unwrap();
            c.runtime
                .block_on(crate::post::post(
                    &mut c.db,
                    &ccx,
                    &c.book,
                    crate::post::PostRequest {
                        proposal: close_proposal,
                        approvals: Vec::new(),
                        capability: close_cap,
                        plan_certificate: None,
                    },
                ))
                .unwrap()
                .unwrap();
        }

        // 16. Planted tamper on evolved UNIT vertex (SCALE mirror mismatch) is refused as Corrupt.
        let xau_v1_vid = unit_vid(h.book.book_id, "XAU@v1");
        let mut tamper = WriteBatch::new(relation::IN_BOOK);
        tamper.set_vertex_property(xau_v1_vid, property::SCALE, Some(CanonicalScalar::Int(6)));
        h.runtime
            .block_on(h.db.write(&cx.commit(), tamper))
            .unwrap();
        let err = read_unit_evolution(&h.db, h.book.book_id, &h.book.units).unwrap_err();
        assert!(matches!(err, KernelError::Corrupt(_)), "{err:?}");
    }
}

/// Acceptance test (`fa-r8zg.18`): versioning the book's base currency is
/// refused with `FA-REF-214`, names `base_unit`, leaves the book frontier
/// unchanged, and still permits versioning a clean non-base unit.
#[cfg(test)]
#[test]
fn versioning_the_base_unit_is_refused_and_leaves_the_book_unchanged() {
    use fa_money::{RoundingLaw, UnitKind};
    use fa_policy::Op;
    let mut h = tests::Harness::new();
    let cx = h.cx();
    let schema_cap = h.cap(&[Op::Read, Op::SchemaChange]);
    let before = h.db.frontier().unwrap();

    let err = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &VersionUnitRequest {
                code: "USD".into(),
                new_scale: 4,
                effective_from: DateDay::parse("2026-04-01").unwrap(),
                rounding_default: None,
                law: ScaleConversionLaw::ExactPowerOfTen,
            },
            tests::PRINCIPAL,
            b"ver-base-usd",
            tests::desc("try versioning USD base"),
            &schema_cap,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err:?}");
    assert_eq!(err.exit, exit::REFUSAL);
    assert!(err.message.contains("base_unit"), "{}", err.message);
    assert!(err.message.contains("USD"), "{}", err.message);
    assert_eq!(h.db.frontier().unwrap(), before);
    let state = read_unit_evolution(&h.db, h.book.book_id, &h.book.units).unwrap();
    assert!(state.cutovers.is_empty());

    // A clean non-base unit still versions normally.
    let added = h
        .runtime
        .block_on(add_unit(
            &mut h.db,
            &cx,
            &h.book,
            &AddUnitRequest {
                code: "XAU".into(),
                scale: 2,
                kind: UnitKind::Commodity,
                rounding_default: RoundingLaw::HalfEven,
            },
            tests::PRINCIPAL,
            b"add-xau-clean",
            tests::desc("add XAU"),
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(added.spec.definition.unit.code, "XAU");
    h.refresh_units();
    let versioned = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &VersionUnitRequest {
                code: "XAU".into(),
                new_scale: 4,
                effective_from: DateDay::parse("2026-04-01").unwrap(),
                rounding_default: None,
                law: ScaleConversionLaw::ExactPowerOfTen,
            },
            tests::PRINCIPAL,
            b"ver-xau-clean",
            tests::desc("version XAU"),
            &schema_cap,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(versioned.spec.definition.unit.version, 1);
    assert_eq!(versioned.spec.definition.unit.scale, 4);
    let audit = audit_unsupported_unit_cutovers(&h.db, &h.book, h.db.frontier().unwrap()).unwrap();
    assert!(
        audit.is_empty(),
        "clean non-base cutover had findings: {audit:?}"
    );
}

/// Acceptance test (`fa-r8zg.18`): versioning a non-base unit is refused when
/// any of balance-limited accounts, unsettled open items, unresolved pending
/// holds, active asset schedules, active recurring templates, or activated
/// Canon rules are denominated in that unit; clearing the blocker re-admits
/// versioning; and a concurrent invoice conflicts with `version_unit` in BOTH
/// commit orders under FCW.
#[cfg(test)]
#[test]
fn versioning_a_unit_with_limits_or_open_items_is_refused() {
    use fa_model::{AccountType, EntryOrigin, LegPayload, Oid, Settlement, account_vid};
    use fa_money::{Amount, RoundingLaw, Side, UnitKind};
    use fa_policy::{Capability, Op, Profile};

    let setup_xau_book = || {
        let mut h = tests::Harness::new();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post, Op::RuleChange]);
        let added = h
            .runtime
            .block_on(add_unit(
                &mut h.db,
                &cx,
                &h.book,
                &AddUnitRequest {
                    code: "XAU".into(),
                    scale: 2,
                    kind: UnitKind::Commodity,
                    rounding_default: RoundingLaw::HalfEven,
                },
                tests::PRINCIPAL,
                b"add-xau",
                tests::desc("add XAU"),
                &cap,
            ))
            .unwrap()
            .unwrap();
        let xau = added.spec.definition.id;
        h.refresh_units();
        for (code_s, name, acct_type, norm) in [
            ("1100", "Gold Vault", AccountType::ASSET.0, 0),
            ("1200", "Gold Receivable", AccountType::ASSET.0, 0),
            ("1600", "Gold Equipment", AccountType::ASSET.0, 0),
            ("1690", "Accum Depr Gold", AccountType::ASSET.0, 1),
            ("4100", "Gold Revenue", AccountType::REVENUE.0, 1),
            ("5100", "Gold Depr Expense", AccountType::EXPENSE.0, 0),
        ] {
            h.runtime
                .block_on(crate::chart::open_account(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &crate::genesis::AccountSpec {
                        code: code_s.into(),
                        name: name.into(),
                        account_type: acct_type,
                        normal_balance: norm,
                        is_leaf: true,
                        parent_code: None,
                        unit_policy: crate::genesis::UnitPolicy::Single(xau),
                        limit: None,
                    },
                    DateDay::parse("2026-01-01").unwrap(),
                    None,
                    tests::PRINCIPAL,
                    DateDay::parse("2026-01-01").unwrap(),
                    format!("open-{code_s}").as_bytes(),
                    tests::desc("open xau account"),
                    &cap,
                ))
                .unwrap()
                .unwrap();
        }
        let ar = account_vid(h.book.book_id, "1200");
        h.runtime
            .block_on(crate::account_role::record_account_role(
                &mut h.db,
                &cx,
                &h.book,
                &crate::account_role::AccountRoleSpec {
                    account: ar,
                    role: "receivable".into(),
                    assigned: true,
                },
                tests::PRINCIPAL,
                b"role-1200",
                tests::desc("assign receivable role"),
                &cap,
            ))
            .unwrap()
            .unwrap();
        (h, xau)
    };

    let cutover_req = VersionUnitRequest {
        code: "XAU".into(),
        new_scale: 4,
        effective_from: DateDay::parse("2026-04-01").unwrap(),
        rounding_default: None,
        law: ScaleConversionLaw::ExactPowerOfTen,
    };

    // 1. Balance-limited account denominated in XAU refuses versioning.
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange]);
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: "1050".into(),
                    name: "Limited Gold".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    parent_code: None,
                    unit_policy: crate::genesis::UnitPolicy::Single(xau),
                    limit: Some(crate::limit::BalanceLimit {
                        lower: Some(0),
                        upper: None,
                        scope: crate::limit::LimitScope::Lifetime,
                    }),
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                tests::PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                b"open-1050-lim",
                tests::desc("open limited gold"),
                &cap,
            ))
            .unwrap()
            .unwrap();
        let before = h.db.frontier().unwrap();
        let err = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-lim",
                tests::desc("version XAU"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err:?}");
        assert_eq!(err.exit, exit::REFUSAL);
        assert!(
            err.message.contains("balance_limited_account") && err.message.contains("1050"),
            "{}",
            err.message
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }

    // 2. Unsettled open item in XAU refuses versioning; full settlement re-admits it.
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let ar = account_vid(h.book.book_id, "1200");
        let cash = account_vid(h.book.book_id, "1100");
        let rev = account_vid(h.book.book_id, "4100");
        let march = DateDay::parse("2026-03-15").unwrap();
        let inv_legs = vec![
            LegPayload::simple(Side::Debit, ar, Amount::new(xau, 5_000)),
            LegPayload::simple(Side::Credit, rev, Amount::new(xau, 5_000)),
        ];
        let inv_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: march,
            document_date: Some(march),
            description: tests::desc("march XAU invoice"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
            legs: inv_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"inv-xau-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x61; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::Posted::Committed {
            entry_ref: inv_ref, ..
        } = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: inv_prop,
                    approvals: Vec::new(),
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
        else {
            panic!("expected committed invoice");
        };

        let before = h.db.frontier().unwrap();
        let err = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-open-refused",
                tests::desc("version XAU with open item"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err:?}");
        assert!(
            err.message.contains("open_items") && err.message.contains("1200@"),
            "{}",
            err.message
        );
        assert_eq!(h.db.frontier().unwrap(), before);

        // Fully settle the XAU invoice in March -> versioning XAU is now admitted!
        let mut settle_ar = LegPayload::simple(Side::Credit, ar, Amount::new(xau, 5_000));
        settle_ar.settles.push(Settlement {
            target: inv_ref,
            ordinal: 0,
            amount: Amount::new(xau, 5_000),
        });
        let rcpt_legs = vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(xau, 5_000)),
            settle_ar,
        ];
        let rcpt_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::parse("2026-03-20").unwrap(),
            document_date: Some(DateDay::parse("2026-03-20").unwrap()),
            description: tests::desc("settle XAU invoice"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&rcpt_legs).unwrap(),
            legs: rcpt_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"rcpt-xau-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x62; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: rcpt_prop,
                    approvals: Vec::new(),
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();
        let ok = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-after-settle",
                tests::desc("version XAU after settlement"),
                &cap,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(ok.spec.definition.unit.version, 1);
    }

    // 3. Unresolved pending hold in XAU refuses versioning; resolving it re-admits it.
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let cash = account_vid(h.book.book_id, "1100");
        let rev = account_vid(h.book.book_id, "4100");
        let hold_legs = vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(xau, 900)),
            LegPayload::simple(Side::Credit, rev, Amount::new(xau, 900)),
        ];
        let hold_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::PENDING,
            effective_date: DateDay::parse("2026-03-18").unwrap(),
            document_date: Some(DateDay::parse("2026-03-18").unwrap()),
            description: tests::desc("pending XAU hold"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs.clone(),
            control: None,
            base_totals: None,
            idempotency_key: b"hold-xau-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x63; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::Posted::Committed {
            entry_ref: hold_ref,
            ..
        } = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: hold_prop,
                    approvals: Vec::new(),
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
        else {
            panic!("expected committed pending hold");
        };
        let err = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-pending",
                tests::desc("version XAU with pending hold"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::UNIT_SUPERSEDED);
        assert!(err.message.contains("pending_hold"), "{}", err.message);

        // Resolve the hold -> versioning succeeds.
        let res_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::RESOLUTION,
            effective_date: DateDay::parse("2026-03-19").unwrap(),
            document_date: Some(DateDay::parse("2026-03-19").unwrap()),
            description: tests::desc("resolve hold"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&hold_legs).unwrap(),
            legs: hold_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"res-hold-xau-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x64; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: Some(hold_ref),
                disposition: Some(fa_model::Disposition::Posts {
                    source_ordinals: vec![0, 1],
                }),
            }),
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        h.runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: res_prop,
                    approvals: Vec::new(),
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap();
        h.runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-after-resolve",
                tests::desc("version XAU after resolve"),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }

    // 4. Active asset schedule is detected by the cutover blocker audit
    // (asset schedules currently admit only base-currency acquisitions per
    // `asset_cost.rs`, so we commit a real USD asset schedule and verify the
    // blocker inspector reports both `base_unit` and `active_asset_schedule`).
    {
        let mut h = tests::Harness::new();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let usd = h.book.units.lookup("USD").unwrap();
        for (code_s, name, acct_type, norm) in [
            ("1600", "Equipment", AccountType::ASSET.0, 0),
            ("1690", "Accum Depr", AccountType::ASSET.0, 1),
            ("5100", "Depr Expense", AccountType::EXPENSE.0, 0),
        ] {
            h.runtime
                .block_on(crate::chart::open_account(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &crate::genesis::AccountSpec {
                        code: code_s.into(),
                        name: name.into(),
                        account_type: acct_type,
                        normal_balance: norm,
                        is_leaf: true,
                        parent_code: None,
                        unit_policy: crate::genesis::UnitPolicy::Single(usd),
                        limit: None,
                    },
                    DateDay::parse("2026-01-01").unwrap(),
                    None,
                    tests::PRINCIPAL,
                    DateDay::parse("2026-01-01").unwrap(),
                    format!("open-usd-{code_s}").as_bytes(),
                    tests::desc("open usd asset account"),
                    &cap,
                ))
                .unwrap()
                .unwrap();
        }
        let equip = account_vid(h.book.book_id, "1600");
        let accum = account_vid(h.book.book_id, "1690");
        let cash = account_vid(h.book.book_id, "1000");
        let depr = account_vid(h.book.book_id, "5100");
        let acq_legs = vec![
            LegPayload::simple(Side::Debit, equip, Amount::new(usd, 12_000)),
            LegPayload::simple(Side::Credit, cash, Amount::new(usd, 12_000)),
            // A second asset, which earlier books depreciated to the end.
            LegPayload::simple(Side::Debit, equip, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, accum, Amount::new(usd, 5_000)),
        ];
        let acq_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::parse("2026-03-01").unwrap(),
            document_date: Some(DateDay::parse("2026-03-01").unwrap()),
            description: tests::desc("buy equipment"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&acq_legs).unwrap(),
            legs: acq_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"acq-usd-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x65; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::Posted::Committed {
            entry_ref: acq_ref, ..
        } = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: acq_prop,
                    approvals: Vec::new(),
                    capability: cap.clone(),
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap()
        else {
            panic!("expected committed acquisition");
        };
        let sched_spec = fa_model::asset_cost::AssetScheduleSpec {
            name: "smelter-depr".into(),
            kind: fa_model::asset_cost::AssetCostKind::Depreciation,
            acquisition: acq_ref,
            acquisition_ordinal: 0,
            accumulated_ordinal: None,
            first_period: fa_model::PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: "FY2026-P03".into(),
            },
            useful_life_periods: 12,
            salvage: Amount::new(usd, 0),
            expense_account: depr,
            accumulated_account: accum,
            rounding_law: RoundingLaw::HalfEven,
        };
        let worn_out = fa_model::asset_cost::AssetScheduleSpec {
            name: "worn-out-press".into(),
            acquisition_ordinal: 2,
            accumulated_ordinal: Some(3),
            useful_life_periods: 1,
            ..sched_spec.clone()
        };
        for spec in [sched_spec, worn_out] {
            let idempotency_key = format!("sched-usd-{}", spec.name).into_bytes();
            h.runtime
                .block_on(crate::asset_cost::create_asset_schedule(
                    &mut h.db,
                    &cx,
                    &h.book,
                    &cap,
                    crate::asset_cost::AssetScheduleRequest {
                        spec,
                        principal: tests::PRINCIPAL,
                        effective_date: DateDay::parse("2026-03-01").unwrap(),
                        idempotency_key,
                        description: tests::desc("depreciation schedule"),
                        approvals: Vec::new(),
                    },
                ))
                .unwrap()
                .unwrap();
        }
        let blockers = inspect_unit_cutover_blockers_at(
            &h.db,
            &h.book,
            "USD",
            cutover_req.effective_from,
            h.db.frontier().unwrap(),
        )
        .unwrap();
        assert!(
            blockers.iter().any(|b| b.condition == "base_unit"),
            "expected base_unit finding: {blockers:?}"
        );
        // Nothing is left to depreciate on the other asset, so it is no blocker.
        assert!(
            blockers
                .iter()
                .any(|b| b.condition == "active_asset_schedule" && b.affected == ["smelter-depr"]),
            "expected active_asset_schedule finding naming smelter-depr alone: {blockers:?}"
        );
    }

    // 5. Activated Canon rule referencing XAU refuses versioning.
    {
        let (mut h, _xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::RuleChange]);
        let rule_src = r#"
rule xau_sale v1 for event Sale {
  inputs { as_of: date, amt: amount("XAU") }
  debit "1100" amt
  credit "4100" amt
  effective as_of
}
"#;
        let rec = h
            .runtime
            .block_on(crate::rule::propose_rule_version(
                &mut h.db,
                &cx,
                &h.book,
                rule_src,
                tests::PRINCIPAL,
                b"prop-xau-rule",
                tests::desc("propose xau rule"),
                &cap,
            ))
            .unwrap()
            .unwrap();
        let plan = crate::rule::plan_rule_activation(
            &h.db,
            &h.book,
            &cap,
            &rec.version.rule.ir_digest(),
            DateDay::parse("2026-03-01").unwrap(),
            b"act-xau-rule",
            tests::desc("activate xau rule"),
        )
        .unwrap()
        .unwrap();
        let plan_prop = plan.proposal(&h.book);
        let app_a = h
            .runtime
            .block_on(crate::signed_approval::approve(
                &mut h.db,
                &cx,
                &h.book,
                crate::policy::ApprovalRequest {
                    capability: Capability::new(VId(21), Profile::Human, &[Op::Approve], VId(21))
                        .unwrap(),
                    approved_proposal_digest: plan_prop.proposal_digest().unwrap(),
                    role: 1,
                },
                Some(&plan_prop),
            ))
            .unwrap()
            .unwrap()
            .approval();
        let app_b = h
            .runtime
            .block_on(crate::signed_approval::approve(
                &mut h.db,
                &cx,
                &h.book,
                crate::policy::ApprovalRequest {
                    capability: Capability::new(VId(22), Profile::Human, &[Op::Approve], VId(22))
                        .unwrap(),
                    approved_proposal_digest: plan_prop.proposal_digest().unwrap(),
                    role: 1,
                },
                Some(&plan_prop),
            ))
            .unwrap()
            .unwrap()
            .approval();
        h.runtime
            .block_on(crate::rule::activate_rule_version(
                &mut h.db,
                &cx,
                &h.book,
                &cap,
                plan,
                vec![app_a, app_b],
            ))
            .unwrap()
            .unwrap();
        let err = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-canon-rule",
                tests::desc("version XAU with active rule"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::UNIT_SUPERSEDED);
        assert!(
            err.message.contains("active_canon_rule") && err.message.contains("xau_sale"),
            "{}",
            err.message
        );
    }

    // 5b. Active recurring schedule denominated in XAU refuses versioning;
    // cancelling it re-admits versioning.
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let cash = account_vid(h.book.book_id, "1100");
        let rev = account_vid(h.book.book_id, "4100");
        let tmpl_legs = vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(xau, 750)),
            LegPayload::simple(Side::Credit, rev, Amount::new(xau, 750)),
        ];
        let tmpl = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::parse("2026-03-01").unwrap(),
            document_date: None,
            description: tests::desc("monthly XAU royalty"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&tmpl_legs).unwrap(),
            legs: tmpl_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"rec-xau-template".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x68; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let rplan = crate::recurring::plan_recurring(
            &h.db,
            &cx,
            &h.book,
            &cap,
            crate::recurring::RecurringSpec {
                name: "xau-monthly".into(),
                template: tmpl,
                every_months: 1,
                month_end: fa_time::MonthEndPolicy::ClampToMonthEnd,
                end: None,
            },
        )
        .unwrap()
        .unwrap();
        let rdigest = rplan.proposal_digest().unwrap();
        let rapp = h
            .runtime
            .block_on(crate::signed_approval::approve(
                &mut h.db,
                &cx,
                &h.book,
                crate::policy::ApprovalRequest {
                    capability: Capability::new(VId(23), Profile::Human, &[Op::Approve], VId(23))
                        .unwrap(),
                    approved_proposal_digest: rdigest,
                    role: 1,
                },
                None,
            ))
            .unwrap()
            .unwrap()
            .approval();
        h.runtime
            .block_on(crate::recurring::create_recurring(
                &mut h.db,
                &cx,
                &h.book,
                &cap,
                rplan,
                vec![rapp],
            ))
            .unwrap()
            .unwrap();
        let err = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-recurring",
                tests::desc("version XAU with recurring template"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code, code::UNIT_SUPERSEDED);
        assert!(
            err.message.contains("active_recurring_template")
                && err.message.contains("xau-monthly"),
            "{}",
            err.message
        );
        // Cancelling the recurring schedule clears the blocker and allows versioning.
        h.runtime
            .block_on(crate::recurring::cancel_recurring(
                &mut h.db,
                &cx,
                &h.book,
                &cap,
                "xau-monthly",
                tests::desc("cancel xau-monthly before cutover"),
            ))
            .unwrap()
            .unwrap();
        h.runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"ver-after-cancel",
                tests::desc("version XAU after recurring cancel"),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }

    // 6. Concurrent invoice vs `version_unit` conflicts in BOTH commit orders (FCW).
    // Order A: invoice commits first -> staged `version_unit` fails with CONFLICT,
    // and retry refuses FA-REF-214 (`open_items`).
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let ar = account_vid(h.book.book_id, "1200");
        let rev = account_vid(h.book.book_id, "4100");
        let inv_legs = vec![
            LegPayload::simple(Side::Debit, ar, Amount::new(xau, 3_000)),
            LegPayload::simple(Side::Credit, rev, Amount::new(xau, 3_000)),
        ];
        let inv_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::parse("2026-03-15").unwrap(),
            document_date: Some(DateDay::parse("2026-03-15").unwrap()),
            description: tests::desc("concurrent march invoice"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
            legs: inv_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"race-inv-a".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x66; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::PostPreparation::Ready(prep_inv) = crate::post::prepare_post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: inv_prop,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        )
        .unwrap()
        .unwrap() else {
            panic!("expected ready post");
        };
        let prep_ver = h
            .runtime
            .block_on(prepare_version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"race-ver-a",
                tests::desc("concurrent version"),
                &cap,
            ))
            .unwrap()
            .unwrap();

        // Commit invoice first.
        h.runtime
            .block_on(prep_inv.commit(&mut h.db, &cx))
            .unwrap()
            .unwrap();
        // Committing the concurrently prepared version_unit MUST conflict under FCW.
        let conflict = h
            .runtime
            .block_on(prep_ver.commit(&mut h.db, &cx))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict.code, code::CONFLICT, "{conflict:?}");
        assert_eq!(conflict.exit, exit::CONFLICT);
        // Retrying against the new frontier refuses on `open_items`.
        let refused = h
            .runtime
            .block_on(version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"race-ver-a-retry",
                tests::desc("retry version"),
                &cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::UNIT_SUPERSEDED, "{refused:?}");
        assert!(
            refused.message.contains("open_items"),
            "{}",
            refused.message
        );
    }

    // Order B: `version_unit` commits first -> staged post on `>= cutover` fails
    // with CONFLICT under FCW (absence witness on `XAU@v1`), and retry refuses FA-REF-214.
    {
        let (mut h, xau) = setup_xau_book();
        let cx = h.cx();
        let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
        let ar = account_vid(h.book.book_id, "1200");
        let rev = account_vid(h.book.book_id, "4100");
        let inv_legs = vec![
            LegPayload::simple(Side::Debit, ar, Amount::new(xau, 3_000)),
            LegPayload::simple(Side::Credit, rev, Amount::new(xau, 3_000)),
        ];
        let inv_prop = EntryPayload {
            schema_minor: 0,
            book_id: h.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::parse("2026-04-05").unwrap(),
            document_date: Some(DateDay::parse("2026-04-05").unwrap()),
            description: tests::desc("concurrent april invoice"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
            legs: inv_legs,
            control: None,
            base_totals: None,
            idempotency_key: b"race-inv-b".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x67; 32]),
                intent_kind: 1,
            },
            principal_ref: tests::PRINCIPAL,
            session_ref: None,
            evidence: vec![h.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let crate::post::PostPreparation::Ready(prep_inv) = crate::post::prepare_post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: inv_prop.clone(),
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        )
        .unwrap()
        .unwrap() else {
            panic!("expected ready post");
        };
        let prep_ver = h
            .runtime
            .block_on(prepare_version_unit(
                &mut h.db,
                &cx,
                &h.book,
                &cutover_req,
                tests::PRINCIPAL,
                b"race-ver-b",
                tests::desc("concurrent version"),
                &cap,
            ))
            .unwrap()
            .unwrap();

        // Commit version_unit first.
        h.runtime
            .block_on(prep_ver.commit(&mut h.db, &cx))
            .unwrap()
            .unwrap();
        // Committing the concurrently prepared April invoice MUST conflict under FCW.
        let conflict = h
            .runtime
            .block_on(prep_inv.commit(&mut h.db, &cx))
            .unwrap()
            .unwrap_err();
        assert_eq!(conflict.code, code::CONFLICT, "{conflict:?}");
        assert_eq!(conflict.exit, exit::CONFLICT);
        // Retrying against the new frontier refuses as superseded.
        h.refresh_units();
        let refused = h
            .runtime
            .block_on(crate::post::post(
                &mut h.db,
                &cx,
                &h.book,
                crate::post::PostRequest {
                    proposal: inv_prop,
                    approvals: Vec::new(),
                    capability: cap,
                    plan_certificate: None,
                },
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.code, code::UNIT_SUPERSEDED, "{refused:?}");
    }
}

#[cfg(test)]
#[test]
fn versioning_unit_with_fx_revaluation_route_is_refused() {
    use crate::chart::{FxRevaluationRoute, FxRevaluationRoutesRequest, set_fx_revaluation_routes};
    use fa_model::{AccountType, account_vid};
    use fa_money::RoundingLaw;
    use fa_policy::Op;

    let mut h = tests::Harness::new();
    let cx = h.cx();
    let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();

    for (code_s, name, acct_type, norm, policy) in [
        (
            "1200",
            "AR EUR",
            AccountType::ASSET.0,
            0,
            crate::genesis::UnitPolicy::Single(eur),
        ),
        (
            "1205",
            "AR EUR Val",
            AccountType::ASSET.0,
            0,
            crate::genesis::UnitPolicy::Single(usd),
        ),
        (
            "7100",
            "Unrealized FX",
            AccountType::REVENUE.0,
            1,
            crate::genesis::UnitPolicy::Single(usd),
        ),
    ] {
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: code_s.into(),
                    name: name.into(),
                    account_type: acct_type,
                    normal_balance: norm,
                    is_leaf: true,
                    unit_policy: policy,
                    parent_code: None,
                    limit: None,
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                tests::PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                format!("acct:{code_s}").as_bytes(),
                tests::desc(name),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }
    let mut routes = BTreeMap::new();
    routes.insert(
        account_vid(h.book.book_id, "1200"),
        FxRevaluationRoute {
            valuation_account: account_vid(h.book.book_id, "1205"),
            unrealized_account: account_vid(h.book.book_id, "7100"),
        },
    );
    h.runtime
        .block_on(set_fx_revaluation_routes(
            &mut h.db,
            &cx,
            &h.book,
            &cap,
            FxRevaluationRoutesRequest {
                principal: tests::PRINCIPAL,
                effective_from: DateDay::parse("2026-01-01").unwrap(),
                routes,
                idempotency_key: b"fx-route:eur".to_vec(),
                description: tests::desc("install EUR route"),
            },
        ))
        .unwrap()
        .unwrap();

    let err = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &VersionUnitRequest {
                code: "EUR".into(),
                new_scale: 4,
                effective_from: DateDay::parse("2026-04-01").unwrap(),
                rounding_default: Some(RoundingLaw::HalfEven),
                law: ScaleConversionLaw::ExactPowerOfTen,
            },
            tests::PRINCIPAL,
            b"ver-eur-routed",
            tests::desc("must refuse EUR with FX route"),
            &cap,
        ))
        .unwrap()
        .expect_err("versioning EUR with an active FX revaluation route must be refused");
    assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err}");
    assert!(err.message.contains("fx_revaluation_route"), "{err}");
}

#[cfg(test)]
#[test]
fn versioning_unit_with_open_lots_is_refused_until_lots_are_disposed() {
    use crate::chart::lots::{LotPolicy, LotPolicyRequest, set_lot_policy};
    use fa_model::{
        AccountType, EntryOrigin, LegPayload, Oid, Supersession, SupersessionKind, account_vid,
    };
    use fa_money::{AccountingRegime, Amount, LotLaw, RoundingLaw, UnitKind};
    use fa_policy::Op;

    let mut h = tests::Harness::new();
    let cx = h.cx();
    let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
    let added = h
        .runtime
        .block_on(add_unit(
            &mut h.db,
            &cx,
            &h.book,
            &AddUnitRequest {
                code: "XAU".into(),
                scale: 2,
                kind: UnitKind::Commodity,
                rounding_default: RoundingLaw::HalfEven,
            },
            tests::PRINCIPAL,
            b"add-xau-lot",
            tests::desc("add XAU"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let xau = added.spec.definition.id;
    h.refresh_units();

    for (code_s, name, acct_type, norm) in [
        ("1400", "Gold Inventory", AccountType::ASSET.0, 0),
        ("3100", "Commodity Offset", AccountType::EQUITY.0, 1),
    ] {
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: code_s.into(),
                    name: name.into(),
                    account_type: acct_type,
                    normal_balance: norm,
                    is_leaf: true,
                    unit_policy: crate::genesis::UnitPolicy::AnyUnit,
                    parent_code: None,
                    limit: None,
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                tests::PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                format!("lot-acct:{code_s}").as_bytes(),
                tests::desc(name),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }
    let gold_inv = account_vid(h.book.book_id, "1400");
    let offset = account_vid(h.book.book_id, "3100");
    h.runtime
        .block_on(set_lot_policy(
            &mut h.db,
            &cx,
            &h.book,
            &cap,
            LotPolicyRequest {
                principal: tests::PRINCIPAL,
                policy: LotPolicy {
                    account: gold_inv,
                    law: LotLaw::Fifo,
                    regime: AccountingRegime::UsGaap,
                    rounding_law: RoundingLaw::HalfEven,
                },
                effective_date: DateDay::parse("2026-01-01").unwrap(),
                idempotency_key: b"lot-pol:gold".to_vec(),
                description: tests::desc("FIFO lot policy on gold"),
                approvals: Vec::new(),
            },
        ))
        .unwrap()
        .unwrap();

    // Post governed purchase of 10.00 XAU (cost $500.00 USD) creating an open lot on `1400`.
    let usd = h.book.units.lookup("USD").unwrap();
    let legs = crate::disposal::capitalized_lot_acquisition_legs(
        gold_inv,
        offset,
        Amount::new(xau, 1_000),
        h.cash,
        Amount::new(usd, 50_000),
        &[],
        &[],
    )
    .unwrap();
    let buy = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::parse("2026-03-10").unwrap(),
        document_date: Some(DateDay::parse("2026-03-10").unwrap()),
        description: tests::desc("buy 10 XAU"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"lot:buy-xau".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x71; 32]),
            intent_kind: 1,
        },
        principal_ref: tests::PRINCIPAL,
        session_ref: None,
        evidence: vec![h.evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let posted_buy = h
        .runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: buy.clone(),
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    // Versioning XAU while open lots exist MUST be refused with condition `open_lots`.
    let ver_req = VersionUnitRequest {
        code: "XAU".into(),
        new_scale: 4,
        effective_from: DateDay::parse("2026-04-01").unwrap(),
        rounding_default: None,
        law: ScaleConversionLaw::ExactPowerOfTen,
    };
    let err = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &ver_req,
            tests::PRINCIPAL,
            b"ver-xau-open-lot",
            tests::desc("must refuse open lot"),
            &cap,
        ))
        .unwrap()
        .expect_err("versioning XAU with open lots must be refused");
    assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err}");
    assert!(err.message.contains("open_lots"), "{err}");

    // Reverse the lot purchase -> open lot qty drops to 0 -> versioning succeeds!
    let rev_legs: Vec<LegPayload> = buy
        .legs
        .iter()
        .map(|l| LegPayload {
            side: l.side.flipped(),
            ..l.clone()
        })
        .collect();
    let rev = EntryPayload {
        class: EntryClass::REVERSAL,
        unit_totals: EntryPayload::fold_unit_totals(&rev_legs).unwrap(),
        legs: rev_legs,
        idempotency_key: b"lot:rev-xau".to_vec(),
        supersession: vec![Supersession {
            target: posted_buy.entry_ref(),
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        ..buy
    };
    h.runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: rev,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &ver_req,
            tests::PRINCIPAL,
            b"ver-xau-after-lot-clear",
            tests::desc("version XAU after lots cleared"),
            &cap,
        ))
        .unwrap()
        .expect("versioning XAU must succeed once open lots are cleared");
}

#[cfg(test)]
#[test]
fn doctor_audit_passes_healthy_book_after_valid_unit_cutover_with_post_cutover_activity() {
    use fa_model::{AccountType, EntryOrigin, LegPayload, Oid, account_vid};
    use fa_money::{Amount, RoundingLaw, Side, UnitKind};
    use fa_policy::Op;

    let mut h = tests::Harness::new();
    let cx = h.cx();
    let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
    let added = h
        .runtime
        .block_on(add_unit(
            &mut h.db,
            &cx,
            &h.book,
            &AddUnitRequest {
                code: "XAU".into(),
                scale: 2,
                kind: UnitKind::Commodity,
                rounding_default: RoundingLaw::HalfEven,
            },
            tests::PRINCIPAL,
            b"add-xau-doc",
            tests::desc("add XAU"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let _xau_v0 = added.spec.definition.id;
    h.refresh_units();

    for (code_s, name, acct_type, norm) in [
        ("1220", "AR Gold", AccountType::ASSET.0, 0),
        ("4220", "Gold Sales", AccountType::REVENUE.0, 1),
    ] {
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: code_s.into(),
                    name: name.into(),
                    account_type: acct_type,
                    normal_balance: norm,
                    is_leaf: true,
                    unit_policy: crate::genesis::UnitPolicy::AnyUnit,
                    parent_code: None,
                    limit: None,
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                tests::PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                format!("doc-acct:{code_s}").as_bytes(),
                tests::desc(name),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }

    // Valid clean cutover XAU@v0 -> XAU@v1 effective 2026-04-01.
    let versioned = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &VersionUnitRequest {
                code: "XAU".into(),
                new_scale: 4,
                effective_from: DateDay::parse("2026-04-01").unwrap(),
                rounding_default: None,
                law: ScaleConversionLaw::ExactPowerOfTen,
            },
            tests::PRINCIPAL,
            b"ver-xau-doc",
            tests::desc("valid XAU cutover"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let xau_v1 = versioned.spec.definition.id;
    h.refresh_units();

    // Post legitimate post-cutover activity in the successor unit XAU@v1:
    // an open AR item (with declared Party dimension) AND a Pending hold.
    let ar = account_vid(h.book.book_id, "1220");
    let rev = account_vid(h.book.book_id, "4220");
    h.runtime
        .block_on(crate::rea::create_party(
            &mut h.db,
            &cx,
            &h.book,
            &fa_model::PartySpec {
                code: "acme-gold".into(),
                kind: fa_model::PartyKind::Customer,
                name: tests::desc("Acme Gold"),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            tests::PRINCIPAL,
            DateDay::parse("2026-01-01").unwrap(),
            b"doc-party:acme-gold",
            tests::desc("create acme-gold party"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let party_vid = fa_model::party_value_vid(h.book.book_id, "acme-gold");
    let inv_legs = vec![
        LegPayload {
            dimension_set: vec![(fa_model::PARTY_DIMENSION, party_vid)],
            ..LegPayload::simple(Side::Debit, ar, Amount::new(xau_v1, 25_000))
        },
        LegPayload::simple(Side::Credit, rev, Amount::new(xau_v1, 25_000)),
    ];
    let inv = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::parse("2026-04-05").unwrap(),
        document_date: Some(DateDay::parse("2026-04-05").unwrap()),
        description: tests::desc("post-cutover XAU@v1 open invoice"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
        legs: inv_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"doc:post-cutover-inv".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x72; 32]),
            intent_kind: 1,
        },
        principal_ref: tests::PRINCIPAL,
        session_ref: None,
        evidence: vec![h.evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    h.runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: inv,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    // `fa doctor` (`audit_unsupported_unit_cutovers`) MUST report ZERO findings on this healthy book!
    let findings =
        audit_unsupported_unit_cutovers(&h.db, &h.book, h.db.frontier().unwrap()).unwrap();
    assert!(
        findings.is_empty(),
        "healthy book with valid cutover + post-cutover XAU@v1 activity must pass doctor audit: {findings:?}"
    );
}

#[cfg(test)]
#[test]
fn versioning_unit_respects_undone_reversal_parity_on_open_item() {
    use fa_model::{
        AccountType, EntryOrigin, LegPayload, Oid, Supersession, SupersessionKind, account_vid,
    };
    use fa_money::{Amount, RoundingLaw, Side, UnitKind};
    use fa_policy::Op;

    let mut h = tests::Harness::new();
    let cx = h.cx();
    let cap = h.cap(&[Op::Read, Op::SchemaChange, Op::Post]);
    let added = h
        .runtime
        .block_on(add_unit(
            &mut h.db,
            &cx,
            &h.book,
            &AddUnitRequest {
                code: "XAG".into(),
                scale: 2,
                kind: UnitKind::Commodity,
                rounding_default: RoundingLaw::HalfEven,
            },
            tests::PRINCIPAL,
            b"add-xag-parity",
            tests::desc("add XAG"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let xag = added.spec.definition.id;
    h.refresh_units();

    for (code_s, name, acct_type, norm) in [
        ("1230", "AR Silver", AccountType::ASSET.0, 0),
        ("4230", "Silver Sales", AccountType::REVENUE.0, 1),
    ] {
        h.runtime
            .block_on(crate::chart::open_account(
                &mut h.db,
                &cx,
                &h.book,
                &crate::genesis::AccountSpec {
                    code: code_s.into(),
                    name: name.into(),
                    account_type: acct_type,
                    normal_balance: norm,
                    is_leaf: true,
                    unit_policy: crate::genesis::UnitPolicy::AnyUnit,
                    parent_code: None,
                    limit: None,
                },
                DateDay::parse("2026-01-01").unwrap(),
                None,
                tests::PRINCIPAL,
                DateDay::parse("2026-01-01").unwrap(),
                format!("par-acct:{code_s}").as_bytes(),
                tests::desc(name),
                &cap,
            ))
            .unwrap()
            .unwrap();
    }
    let ar = account_vid(h.book.book_id, "1230");
    let rev = account_vid(h.book.book_id, "4230");
    h.runtime
        .block_on(crate::rea::create_party(
            &mut h.db,
            &cx,
            &h.book,
            &fa_model::PartySpec {
                code: "silver-buyer".into(),
                kind: fa_model::PartyKind::Customer,
                name: tests::desc("Silver Buyer"),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            tests::PRINCIPAL,
            DateDay::parse("2026-01-01").unwrap(),
            b"par-party:silver-buyer",
            tests::desc("create silver-buyer party"),
            &cap,
        ))
        .unwrap()
        .unwrap();
    let party_vid = fa_model::party_value_vid(h.book.book_id, "silver-buyer");
    let inv_legs = vec![
        LegPayload {
            dimension_set: vec![(fa_model::PARTY_DIMENSION, party_vid)],
            ..LegPayload::simple(Side::Debit, ar, Amount::new(xag, 5_000))
        },
        LegPayload::simple(Side::Credit, rev, Amount::new(xag, 5_000)),
    ];
    let inv = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::parse("2026-03-10").unwrap(),
        document_date: Some(DateDay::parse("2026-03-10").unwrap()),
        description: tests::desc("XAG open invoice"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
        legs: inv_legs.clone(),
        control: None,
        base_totals: None,
        idempotency_key: b"par:inv".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x73; 32]),
            intent_kind: 1,
        },
        principal_ref: tests::PRINCIPAL,
        session_ref: None,
        evidence: vec![h.evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let posted_inv = h
        .runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: inv.clone(),
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    // Reverse the invoice, then UNDO the reversal (reinstating the open item!).
    let rev1_legs: Vec<LegPayload> = inv_legs
        .iter()
        .map(|l| LegPayload {
            side: l.side.flipped(),
            ..l.clone()
        })
        .collect();
    let rev1 = EntryPayload {
        class: EntryClass::REVERSAL,
        unit_totals: EntryPayload::fold_unit_totals(&rev1_legs).unwrap(),
        legs: rev1_legs,
        idempotency_key: b"par:rev1".to_vec(),
        supersession: vec![Supersession {
            target: posted_inv.entry_ref(),
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        ..inv.clone()
    };
    let posted_rev1 = h
        .runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: rev1,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    let undo = EntryPayload {
        class: EntryClass::REVERSAL,
        unit_totals: EntryPayload::fold_unit_totals(&inv_legs).unwrap(),
        legs: inv_legs,
        idempotency_key: b"par:undo".to_vec(),
        supersession: vec![Supersession {
            target: posted_rev1.entry_ref(),
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }],
        ..inv
    };
    h.runtime
        .block_on(crate::post::post(
            &mut h.db,
            &cx,
            &h.book,
            crate::post::PostRequest {
                proposal: undo,
                approvals: Vec::new(),
                capability: cap.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();

    // Because the reversal was undone, the open item is LIVE again and MUST block versioning!
    let err = h
        .runtime
        .block_on(version_unit(
            &mut h.db,
            &cx,
            &h.book,
            &VersionUnitRequest {
                code: "XAG".into(),
                new_scale: 4,
                effective_from: DateDay::parse("2026-04-01").unwrap(),
                rounding_default: None,
                law: ScaleConversionLaw::ExactPowerOfTen,
            },
            tests::PRINCIPAL,
            b"ver-xag-reinstated",
            tests::desc("must refuse reinstated open item"),
            &cap,
        ))
        .unwrap()
        .expect_err("undone reversal must keep open item blocking unit versioning");
    assert_eq!(err.code, code::UNIT_SUPERSEDED, "{err}");
    assert!(err.message.contains("open_items"), "{err}");
}
