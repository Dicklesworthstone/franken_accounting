//! Single-account totals-only balance index and proofs (`fa-r8zg.55`).
//!
//! Proves one account's balance in one unit code on civil day `D` without
//! disclosing any other account, amount, or entry from the book.
//!
//! Beside the scope index, a minor-1 checkpoint commits `totals_index_root`,
//! the root of a balanced RFC 9162 Merkle tree over salted interval leaves
//! sorted by their leaf hash:
//! ```text
//! K_c        = keyed(K_book, "fa:totals-checkpoint-key:v1" | book[16] | branch[16] | through_seq u64 | journal_root[32] | fold_version u16)
//! salt       = keyed(K_c,    "fa:totals-salt:v1"           | kind u8 | account u128 | len_str(unit_code) | from i32)
//!              kinds: 0 tag (from = 0), 1 dates, 2 net, 3 gross
//! tag part   = H("fa:totals-tag:v1"   | salt[32] | account u128 | len_str(account_code) | len_str(unit_code) | scale u8)
//! dates part = H("fa:totals-dates:v1" | salt[32] | from i32 | until i32)
//! net part   = H("fa:totals-net:v1"   | salt[32] | net i128)
//! gross part = H("fa:totals-gross:v1" | salt[32] | debits i128 | credits i128)
//! leaf       = H("fa:totals-leaf:v1"  | tag[32] | dates[32] | net[32] | gross[32])
//! node       = H("fa:totals-node:v1"  | left[32] | right[32])
//! units      = H("fa:totals-units:v1" | count u32 | (len_str(unit_code) | scale u8)*)
//! root       = H("fa:totals-root:v1"  | fold_version u16 | leaf_count u64 | unit_table_digest[32] | tree_root[32])
//! ```
//!
//! The index is derived from the prefix on demand and never stored.

use std::collections::{BTreeMap, BTreeSet};

use fa_journal::KernelError;
use fa_journal::genesis::{BookContext, UnitPolicy};
use fa_journal::refusal::{Refusal, exit};
use fa_model::{
    ControlPayload, EncodeError, Entry, EntryClass, Id128, Writer, account_vid, unit_vid,
};
use fa_money::{Side, UnitId};
use fa_time::{DateDay, UtcInstant};
use fgdb::Database;
use fgdb_crypto::{Hasher, keyed_hash};
use fgdb_types::{CommitSeq, VId};

use crate::journal::{Journal, Leaf, Record};
use crate::state::StoredCheckpoint;
use crate::tree::{Digest, Tree};

pub const TOTALS_CHECKPOINT_KEY_DOMAIN: &[u8] = b"fa:totals-checkpoint-key:v1";
pub const TOTALS_SALT_DOMAIN: &[u8] = b"fa:totals-salt:v1";
pub const TOTALS_TAG_DOMAIN: &[u8] = b"fa:totals-tag:v1";
pub const TOTALS_DATES_DOMAIN: &[u8] = b"fa:totals-dates:v1";
pub const TOTALS_NET_DOMAIN: &[u8] = b"fa:totals-net:v1";
pub const TOTALS_GROSS_DOMAIN: &[u8] = b"fa:totals-gross:v1";
pub const TOTALS_LEAF_DOMAIN: &[u8] = b"fa:totals-leaf:v1";
pub const TOTALS_NODE_DOMAIN: &[u8] = b"fa:totals-node:v1";
pub const TOTALS_UNITS_DOMAIN: &[u8] = b"fa:totals-units:v1";
pub const TOTALS_ROOT_DOMAIN: &[u8] = b"fa:totals-root:v1";
pub const TOTALS_PROOF_FORMAT: &[u8] = b"fa:totals-proof:v1";
pub const TOTALS_BUNDLE_FORMAT: &[u8] = b"fa:totals-bundle:v1";
pub const TOTALS_FOLD_VERSION: u16 = 1;

pub const SALT_KIND_TAG: u8 = 0;
pub const SALT_KIND_DATES: u8 = 1;
pub const SALT_KIND_NET: u8 = 2;
pub const SALT_KIND_GROSS: u8 = 3;

fn hash(domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut h = Hasher::new();
    h.update(domain);
    for p in parts {
        h.update(p);
    }
    h.finalize().0
}

fn keyed_parts(key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> Digest {
    let mut cap = domain.len();
    for p in parts {
        cap = cap.saturating_add(p.len());
    }
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(p);
    }
    keyed_hash(key, &buf).0
}

/// Derive per-checkpoint totals key `K_c` from the book key `K_book`.
#[must_use]
pub fn derive_checkpoint_key(
    k_book: &[u8; 32],
    book_id: Id128,
    branch_id: Id128,
    through_seq: u64,
    journal_root: &Digest,
    fold_version: u16,
) -> Digest {
    keyed_parts(
        k_book,
        TOTALS_CHECKPOINT_KEY_DOMAIN,
        &[
            &book_id.0,
            &branch_id.0,
            &through_seq.to_le_bytes(),
            journal_root,
            &fold_version.to_le_bytes(),
        ],
    )
}

/// Derive one per-part salt from `K_c`.
#[must_use]
pub fn derive_salt(k_c: &[u8; 32], kind: u8, account: u128, unit_code: &str, from: i32) -> Digest {
    let mut w = Writer::with_capacity(1 + 16 + 4 + unit_code.len() + 4);
    w.u8(kind).u128(account).str(unit_code).i32(from);
    let body = w.finish().expect("salt encoding fits in memory");
    keyed_parts(k_c, TOTALS_SALT_DOMAIN, &[&body])
}

#[must_use]
pub fn tag_part_hash(
    salt: &Digest,
    account: u128,
    account_code: &str,
    unit_code: &str,
    scale: u8,
) -> Digest {
    let mut w = Writer::with_capacity(32 + 16 + 8 + account_code.len() + unit_code.len() + 1);
    w.fixed(salt)
        .u128(account)
        .str(account_code)
        .str(unit_code)
        .u8(scale);
    let body = w.finish().expect("tag encoding fits in memory");
    hash(TOTALS_TAG_DOMAIN, &[&body])
}

#[must_use]
pub fn dates_part_hash(salt: &Digest, from: i32, until: i32) -> Digest {
    let mut w = Writer::with_capacity(40);
    w.fixed(salt).i32(from).i32(until);
    let body = w.finish().expect("dates encoding fits in memory");
    hash(TOTALS_DATES_DOMAIN, &[&body])
}

#[must_use]
pub fn net_part_hash(salt: &Digest, net: i128) -> Digest {
    let mut w = Writer::with_capacity(48);
    w.fixed(salt).i128(net);
    let body = w.finish().expect("net encoding fits in memory");
    hash(TOTALS_NET_DOMAIN, &[&body])
}

#[must_use]
pub fn gross_part_hash(salt: &Digest, debits: i128, credits: i128) -> Digest {
    let mut w = Writer::with_capacity(64);
    w.fixed(salt).i128(debits).i128(credits);
    let body = w.finish().expect("gross encoding fits in memory");
    hash(TOTALS_GROSS_DOMAIN, &[&body])
}

#[must_use]
pub fn leaf_hash(tag: &Digest, dates: &Digest, net: &Digest, gross: &Digest) -> Digest {
    hash(TOTALS_LEAF_DOMAIN, &[tag, dates, net, gross])
}

#[must_use]
pub fn unit_table_digest(unit_scales: &BTreeMap<String, u8>) -> Digest {
    let mut w = Writer::new();
    let pairs: Vec<(&str, u8)> = unit_scales.iter().map(|(k, &v)| (k.as_str(), v)).collect();
    w.list(&pairs, |w, (code, scale)| {
        w.str(code).u8(*scale);
    });
    let body = w.finish().expect("unit table encoding fits in memory");
    hash(TOTALS_UNITS_DOMAIN, &[&body])
}

#[must_use]
pub fn totals_root(
    fold_version: u16,
    leaf_count: u64,
    units_digest: &Digest,
    tree_root: &Digest,
) -> Digest {
    let mut w = Writer::with_capacity(74);
    w.u16(fold_version)
        .u64(leaf_count)
        .fixed(units_digest)
        .fixed(tree_root);
    let body = w.finish().expect("totals root encoding fits in memory");
    hash(TOTALS_ROOT_DOMAIN, &[&body])
}

/// Unit version definition entering the totals fold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsUnitDef {
    pub unit_id: UnitId,
    pub code: String,
    pub scale: u8,
}

/// Account metadata at or before the checkpoint frontier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsAccountMeta {
    pub code: String,
    /// True if this account was EVER a posting leaf at or before `through_seq`
    /// (including closed accounts and accounts later converted to summary).
    pub ever_posting: bool,
    /// Policy units named by this account (ignoring balance limits).
    pub unit_policy: UnitPolicy,
}

/// One posted entry entering the totals fold (already filtered to `<= through_seq`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsEntryInput {
    pub class: EntryClass,
    pub effective_day: i32,
    /// True iff this entry is visible in the balance fold (e.g. non-Pending and
    /// admitted under migration visibility rules).
    pub visible: bool,
    pub legs: Vec<TotalsLegInput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotalsLegInput {
    pub account_vid: u128,
    pub unit_id: UnitId,
    pub side: Side,
    pub mantissa: i128,
}

/// One salted interval leaf inside [`TotalsIndex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsLeaf {
    pub leaf_hash: Digest,
    pub account_vid: u128,
    pub account_code: String,
    pub unit_code: String,
    pub scale: u8,
    pub from: i32,
    pub until: i32,
    pub debits: i128,
    pub credits: i128,
    pub net: i128,
    pub tag_salt: Digest,
    pub dates_salt: Digest,
    pub net_salt: Digest,
    pub gross_salt: Digest,
    pub tag_part: Digest,
    pub dates_part: Digest,
    pub net_part: Digest,
    pub gross_part: Digest,
}

/// Reason a single-account balance proof could not be produced at this checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotalsProofError {
    AccountNotInCheckpoint(String),
    UnitNotCovered { account: String, unit: String },
    Overflow(String),
    Encoding(String),
    Kernel(String),
}

impl std::fmt::Display for TotalsProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccountNotInCheckpoint(code) => {
                write!(f, "account `{code}` is not in this checkpoint")
            }
            Self::UnitNotCovered { account, unit } => write!(
                f,
                "account `{account}` has no leg in `{unit}` up to this checkpoint; this proof cannot show a zero here"
            ),
            Self::Overflow(msg) => write!(f, "totals arithmetic overflow: {msg}"),
            Self::Encoding(msg) => write!(f, "totals encoding error: {msg}"),
            Self::Kernel(msg) => write!(f, "totals journal read error: {msg}"),
        }
    }
}

impl From<KernelError> for TotalsProofError {
    fn from(e: KernelError) -> Self {
        Self::Kernel(e.to_string())
    }
}

impl std::error::Error for TotalsProofError {}

impl From<EncodeError> for TotalsProofError {
    fn from(e: EncodeError) -> Self {
        Self::Encoding(e.to_string())
    }
}

/// One account's debits or credits, added over every version of a unit at its
/// finest scale, are past `i128`. The kernel bounds each version by itself.
fn too_large(account: &str, unit: &str, side: &str) -> TotalsProofError {
    TotalsProofError::Overflow(format!(
        "the {side} of account `{account}` in `{unit}` add up to more than the totals index can hold"
    ))
}

/// What the totals index counts of one journal prefix, before a checkpoint's
/// salts: posted debits and credits per account, unit version and day.
///
/// The next checkpoint adds its new entries with [`Self::advance`], so an open
/// book reads its chart and its earlier entries once, not at every checkpoint.
#[derive(Clone, Debug)]
pub struct TotalsFold {
    /// Every unit version with its code and scale.
    units: BTreeMap<UnitId, (String, u8)>,
    /// Every account id with its code.
    accounts: BTreeMap<u128, String>,
    /// The account and unit code pairs that have a leaf before any leg.
    covered: BTreeSet<(u128, String)>,
    days: BTreeMap<(u128, UnitId), BTreeMap<i32, (i128, i128)>>,
    /// The vertices the unit versions were read from.
    unit_vids: BTreeSet<VId>,
    /// How many leaves of the journal are counted.
    leaves: usize,
    /// An entry was left out because its migration run is still open.
    /// Finalizing the run makes it count.
    awaits_run: bool,
}

impl TotalsFold {
    fn new(book_id: Id128, units: &[TotalsUnitDef], accounts: &[TotalsAccountMeta]) -> Self {
        let units: BTreeMap<_, _> = units
            .iter()
            .map(|unit| (unit.unit_id, (unit.code.clone(), unit.scale)))
            .collect();
        let mut codes = BTreeMap::new();
        let mut covered = BTreeSet::new();
        for account in accounts {
            let vid = account_vid(book_id, &account.code).0;
            codes.insert(vid, account.code.clone());
            match &account.unit_policy {
                UnitPolicy::Single(unit) => {
                    if account.ever_posting
                        && let Some((code, _)) = units.get(unit)
                    {
                        covered.insert((vid, code.clone()));
                    }
                }
                // Names no unit code: a leaf appears only with a counted leg.
                UnitPolicy::AnyCurrency | UnitPolicy::AnyUnit => {}
            }
        }
        Self {
            units,
            accounts: codes,
            covered,
            days: BTreeMap::new(),
            unit_vids: BTreeSet::new(),
            leaves: 0,
            awaits_run: false,
        }
    }

    /// Read the chart and the unit table at `through_seq` and count every
    /// entry of `leaves`, the journal's complete prefix at that sequence.
    pub fn read<V: asupersync::fs::Vfs + Clone>(
        db: &Database<V>,
        book: &BookContext,
        through_seq: CommitSeq,
        leaves: &[Leaf],
    ) -> Result<Self, TotalsProofError> {
        let chart = fa_journal::chart::read_at(db, book, through_seq)?;
        let evolution = fa_journal::unit_evolution::read_unit_evolution_at(
            db,
            book.book_id,
            &book.units,
            through_seq,
        )?;
        let units: Vec<TotalsUnitDef> = evolution
            .units
            .iter()
            .map(|(unit_id, unit)| TotalsUnitDef {
                unit_id,
                code: unit.code.clone(),
                scale: unit.scale,
            })
            .collect();
        let accounts: Vec<TotalsAccountMeta> = chart
            .accounts()
            .iter()
            .map(|(&vid, account)| TotalsAccountMeta {
                code: account.code.clone(),
                ever_posting: account.is_leaf || chart.is_promoted(vid),
                unit_policy: account.unit_policy,
            })
            .collect();
        let mut fold = Self::new(book.book_id, &units, &accounts);
        fold.unit_vids = evolution
            .units
            .iter()
            .map(|(_, unit)| unit_vid(book.book_id, &format!("{}@v{}", unit.code, unit.version)))
            .collect();
        fold.count(db, through_seq, leaves)?;
        Ok(fold)
    }

    /// Count the entries `leaves` holds beyond this fold, up to `through_seq`.
    /// `None` asks for a complete [`Self::read`]: the chart or the unit table
    /// changed, or an entry left out earlier may count by now.
    pub fn advance<V: asupersync::fs::Vfs + Clone>(
        mut self,
        db: &Database<V>,
        through_seq: CommitSeq,
        leaves: &[Leaf],
    ) -> Result<Option<Self>, TotalsProofError> {
        if self.awaits_run {
            return Ok(None);
        }
        let Some(new) = leaves.get(self.leaves..) else {
            return Ok(None);
        };
        // Only a schema control changes accounts or units, and an entry after
        // it may already post to what it declared.
        if new.iter().any(|leaf| {
            leaf.envelope.is_entry() && leaf.envelope.class == EntryClass::SCHEMA_CONTROL
        }) {
            return Ok(None);
        }
        self.count(db, through_seq, new)?;
        Ok(Some(self))
    }

    /// Whether the fold was read from this account or unit vertex, so that a
    /// change to it asks for a new reading.
    #[must_use]
    pub fn rests_on(&self, vid: VId) -> bool {
        self.accounts.contains_key(&vid.0) || self.unit_vids.contains(&vid)
    }

    fn count<V: asupersync::fs::Vfs + Clone>(
        &mut self,
        db: &Database<V>,
        through_seq: CommitSeq,
        leaves: &[Leaf],
    ) -> Result<(), TotalsProofError> {
        let mut runs = BTreeMap::new();
        for leaf in leaves {
            if !leaf.envelope.is_entry() {
                continue;
            }
            let Some(Record::Entry(entry)) = leaf.authenticated_record()? else {
                return Err(TotalsProofError::Encoding(
                    "entry leaf disagrees with its authenticated journal record".into(),
                ));
            };
            if entry.proposal.class == EntryClass::PENDING || entry.proposal.legs.is_empty() {
                continue;
            }
            self.add(&TotalsEntryInput {
                class: entry.proposal.class,
                effective_day: entry.proposal.effective_date.0,
                visible: fa_journal::migration::visible_at(db, &entry, through_seq, &mut runs)?,
                legs: entry
                    .proposal
                    .legs
                    .iter()
                    .map(|leg| TotalsLegInput {
                        account_vid: leg.account_ref.0,
                        unit_id: leg.amount.unit,
                        side: leg.side,
                        mantissa: leg.amount.mantissa,
                    })
                    .collect(),
            })?;
        }
        self.awaits_run |= runs.values().any(|run| run.is_open());
        self.leaves += leaves.len();
        Ok(())
    }

    /// Add one entry's legs, each in its own unit version.
    fn add(&mut self, entry: &TotalsEntryInput) -> Result<(), TotalsProofError> {
        if !entry.visible || entry.class == EntryClass::PENDING {
            return Ok(());
        }
        for leg in &entry.legs {
            let Some((unit, _)) = self.units.get(&leg.unit_id) else {
                return Err(TotalsProofError::Encoding(format!(
                    "leg references unknown unit id {}",
                    leg.unit_id.0
                )));
            };
            let Some(account) = self.accounts.get(&leg.account_vid) else {
                return Err(TotalsProofError::Encoding(format!(
                    "leg references unknown account vid {:032x}",
                    leg.account_vid
                )));
            };
            // A damaged journal, not a large one: it must stop a checkpoint.
            if leg.mantissa < 0 {
                return Err(TotalsProofError::Encoding(format!(
                    "account `{account}` has a leg with the negative mantissa {}",
                    leg.mantissa
                )));
            }
            let day = self
                .days
                .entry((leg.account_vid, leg.unit_id))
                .or_default()
                .entry(entry.effective_day)
                .or_insert((0, 0));
            let (sum, side) = match leg.side {
                Side::Debit => (&mut day.0, "debits"),
                Side::Credit => (&mut day.1, "credits"),
            };
            *sum = sum
                .checked_add(leg.mantissa)
                .ok_or_else(|| too_large(account, unit, side))?;
        }
        Ok(())
    }

    /// The finest scale of every unit code, over all its versions.
    fn finest_scales(&self) -> BTreeMap<String, u8> {
        let mut scales = BTreeMap::new();
        for (code, scale) in self.units.values() {
            scales
                .entry(code.clone())
                .and_modify(|finest: &mut u8| *finest = (*finest).max(*scale))
                .or_insert(*scale);
        }
        scales
    }

    /// The day sums per account and unit code, every version lifted to the
    /// code's finest scale.
    fn series(&self, scales: &BTreeMap<String, u8>) -> Result<TotalsSeries, TotalsProofError> {
        let mut series: TotalsSeries = self
            .covered
            .iter()
            .map(|pair| (pair.clone(), BTreeMap::new()))
            .collect();
        for ((vid, unit), days) in &self.days {
            let (account, (code, scale)) = (&self.accounts[vid], &self.units[unit]);
            let factor = 10i128.checked_pow(u32::from(scales[code] - scale));
            let lift = |to: i128, sum: i128, side: &str| {
                factor
                    .and_then(|factor| sum.checked_mul(factor))
                    .and_then(|lifted| to.checked_add(lifted))
                    .ok_or_else(|| too_large(account, code, side))
            };
            let slots = series.entry((*vid, code.clone())).or_default();
            for (day, (debits, credits)) in days {
                let slot = slots.entry(*day).or_insert((0, 0));
                *slot = (
                    lift(slot.0, *debits, "debits")?,
                    lift(slot.1, *credits, "credits")?,
                );
            }
        }
        Ok(series)
    }

    /// Salt this fold for the checkpoint at `through_seq`. Every leaf is
    /// hashed again, because each checkpoint has its own salts; nothing is
    /// read from the book.
    pub fn index(
        &self,
        k_book: &[u8; 32],
        book_id: Id128,
        branch_id: Id128,
        through_seq: u64,
        journal_root: &Digest,
        fold_version: u16,
    ) -> Result<TotalsIndex, TotalsProofError> {
        let k_c = derive_checkpoint_key(
            k_book,
            book_id,
            branch_id,
            through_seq,
            journal_root,
            fold_version,
        );
        let scales = self.finest_scales();

        // Build salted interval leaves for every (account, unit_code) series.
        let mut leaves = Vec::new();
        for ((vid, unit_code), day_map) in self.series(&scales)? {
            let account_code = &self.accounts[&vid];
            let scale = scales[&unit_code];
            let tag_salt = derive_salt(&k_c, SALT_KIND_TAG, vid, &unit_code, 0);
            let tag_part = tag_part_hash(&tag_salt, vid, account_code, &unit_code, scale);

            let days: Vec<i32> = day_map.keys().copied().collect();
            let mut push_leaf = |from: i32,
                                 until: i32,
                                 debits: i128,
                                 credits: i128|
             -> Result<(), TotalsProofError> {
                let net = debits
                    .checked_sub(credits)
                    .ok_or_else(|| TotalsProofError::Overflow("net balance overflow".into()))?;
                let dates_salt = derive_salt(&k_c, SALT_KIND_DATES, vid, &unit_code, from);
                let net_salt = derive_salt(&k_c, SALT_KIND_NET, vid, &unit_code, from);
                let gross_salt = derive_salt(&k_c, SALT_KIND_GROSS, vid, &unit_code, from);
                let dates_part = dates_part_hash(&dates_salt, from, until);
                let net_part = net_part_hash(&net_salt, net);
                let gross_part = gross_part_hash(&gross_salt, debits, credits);
                let lh = leaf_hash(&tag_part, &dates_part, &net_part, &gross_part);
                leaves.push(TotalsLeaf {
                    leaf_hash: lh,
                    account_vid: vid,
                    account_code: account_code.clone(),
                    unit_code: unit_code.clone(),
                    scale,
                    from,
                    until,
                    debits,
                    credits,
                    net,
                    tag_salt,
                    dates_salt,
                    net_salt,
                    gross_salt,
                    tag_part,
                    dates_part,
                    net_part,
                    gross_part,
                });
                Ok(())
            };

            if days.is_empty() {
                push_leaf(i32::MIN, i32::MAX, 0, 0)?;
            } else {
                if days[0] > i32::MIN {
                    push_leaf(i32::MIN, days[0], 0, 0)?;
                }
                let mut cum_d = 0i128;
                let mut cum_c = 0i128;
                for (i, &d) in days.iter().enumerate() {
                    let (dd, dc) = day_map[&d];
                    cum_d = cum_d
                        .checked_add(dd)
                        .ok_or_else(|| too_large(account_code, &unit_code, "debits"))?;
                    cum_c = cum_c
                        .checked_add(dc)
                        .ok_or_else(|| too_large(account_code, &unit_code, "credits"))?;
                    let until = if i + 1 < days.len() {
                        days[i + 1]
                    } else {
                        i32::MAX
                    };
                    push_leaf(d, until, cum_d, cum_c)?;
                }
            }
        }

        // Order strictly by leaf hash so leaf index leaks zero account identity.
        leaves.sort_by_key(|a| a.leaf_hash);
        let mut tree = Tree::with_node_domain(TOTALS_NODE_DOMAIN);
        for leaf in &leaves {
            tree.push(leaf.leaf_hash);
        }

        Ok(TotalsIndex {
            book_id,
            branch_id,
            through_seq,
            fold_version,
            checkpoint_key: k_c,
            unit_table_digest: unit_table_digest(&scales),
            unit_scales: scales,
            known_accounts: self.accounts.values().cloned().collect(),
            leaves,
            tree,
        })
    }
}

/// Debits and credits per day, for every account id and unit code.
type TotalsSeries = BTreeMap<(u128, String), BTreeMap<i32, (i128, i128)>>;

/// Complete derived totals index at one checkpoint frontier.
#[derive(Clone, Debug)]
pub struct TotalsIndex {
    pub book_id: Id128,
    pub branch_id: Id128,
    pub through_seq: u64,
    pub fold_version: u16,
    pub checkpoint_key: Digest,
    pub unit_scales: BTreeMap<String, u8>,
    pub unit_table_digest: Digest,
    pub known_accounts: BTreeSet<String>,
    /// Sorted ascending by `leaf_hash` so position leaks nothing about account identity.
    pub leaves: Vec<TotalsLeaf>,
    tree: Tree,
}

impl TotalsIndex {
    /// Derive the complete totals index directly from a real [`Database`] and
    /// its verified [`Journal`] prefix (`fa-r8zg.55`), reconstructing the chart,
    /// unit evolution table, and FA-INV-07 migration visibility at
    /// `journal.through_seq`.
    pub fn from_journal<V: asupersync::fs::Vfs + Clone>(
        db: &Database<V>,
        book: &BookContext,
        journal: &Journal,
        k_book: &[u8; 32],
        fold_version: u16,
    ) -> Result<Self, TotalsProofError> {
        TotalsFold::read(db, book, journal.through_seq, &journal.leaves)?.index(
            k_book,
            journal.book_id,
            journal.branch_id,
            journal.through_seq.0,
            &journal.root(),
            fold_version,
        )
    }

    /// The index of a book given as plain values.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn build(
        k_book: &[u8; 32],
        book_id: Id128,
        branch_id: Id128,
        through_seq: u64,
        journal_root: &Digest,
        fold_version: u16,
        units: &[TotalsUnitDef],
        accounts: &[TotalsAccountMeta],
        entries: &[TotalsEntryInput],
    ) -> Result<Self, TotalsProofError> {
        let mut fold = TotalsFold::new(book_id, units, accounts);
        for entry in entries {
            fold.add(entry)?;
        }
        fold.index(
            k_book,
            book_id,
            branch_id,
            through_seq,
            journal_root,
            fold_version,
        )
    }

    #[must_use]
    pub fn root(&self) -> Digest {
        let tree_root = if self.leaves.is_empty() {
            [0u8; 32]
        } else {
            self.tree.root()
        };
        totals_root(
            self.fold_version,
            self.leaves.len() as u64,
            &self.unit_table_digest,
            &tree_root,
        )
    }

    /// Encode a single-account balance proof (`fa:totals-proof:v1`) for
    /// `(account_code, unit_code, day)`. When `with_movements` is false, the
    /// gross turnover part stays hidden behind its 32-byte salted hash.
    pub fn prove(
        &self,
        account_code: &str,
        unit_code: &str,
        day: i32,
        with_movements: bool,
    ) -> Result<Vec<u8>, TotalsProofError> {
        if !self.known_accounts.contains(account_code) {
            return Err(TotalsProofError::AccountNotInCheckpoint(
                account_code.to_string(),
            ));
        }
        let Some((pos, leaf)) = self.leaves.iter().enumerate().find(|(_, l)| {
            l.account_code == account_code
                && l.unit_code == unit_code
                && l.from <= day
                && day < l.until
        }) else {
            return Err(TotalsProofError::UnitNotCovered {
                account: account_code.to_string(),
                unit: unit_code.to_string(),
            });
        };
        let path = self
            .tree
            .inclusion_path(pos, self.leaves.len())
            .ok_or_else(|| {
                TotalsProofError::Encoding("inclusion path outside totals tree".into())
            })?;
        let mut w = Writer::with_capacity(512);
        w.bytes(TOTALS_PROOF_FORMAT)
            .u16(self.fold_version)
            .u64(self.leaves.len() as u64)
            .fixed(&self.unit_table_digest)
            .u64(pos as u64)
            .str(&leaf.account_code)
            .str(&leaf.unit_code)
            .u8(leaf.scale)
            .fixed(&leaf.tag_salt)
            .i32(leaf.from)
            .i32(leaf.until)
            .fixed(&leaf.dates_salt)
            .i128(leaf.net)
            .fixed(&leaf.net_salt);
        if with_movements {
            w.u8(1)
                .i128(leaf.debits)
                .i128(leaf.credits)
                .fixed(&leaf.gross_salt);
        } else {
            w.u8(0).fixed(&leaf.gross_part);
        }
        w.list(&path, |w, node| {
            w.fixed(node);
        });
        Ok(w.finish()?)
    }
}

/// Authenticated `TimeEvidence` record carried inside a totals-only bundle:
/// the ONE journal entry permitted in the bundle so the verifier can check
/// whether day `D` was over by the book's own clock without seeing any other
/// entry (`fa-r8zg.55`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsTimeEvidence {
    pub leaf_index: u64,
    pub envelope_bytes: Vec<u8>,
    pub proposal_len: u32,
    pub entry_bytes: Vec<u8>,
    pub inclusion_path: Vec<Digest>,
}

/// Self-contained totals-only proof bundle (`fa:totals-bundle:v1`): carries
/// ONLY the signed minor-1 checkpoint, optional `TimeEvidence` entry with its
/// inclusion proof, the single-account `TotalsBalanceProof`, and the manifest
/// listing what the outsider learns. Contains zero other entries, payloads,
/// account codes, amounts, or document digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsOnlyBundle {
    pub checkpoint_bytes: Vec<u8>,
    pub time_evidence: Option<TotalsTimeEvidence>,
    pub proof_bytes: Vec<u8>,
    pub manifest: String,
}

impl TotalsOnlyBundle {
    pub fn encode(&self) -> Result<Vec<u8>, TotalsProofError> {
        let mut w = Writer::with_capacity(
            self.checkpoint_bytes.len() + self.proof_bytes.len() + self.manifest.len() + 256,
        );
        w.bytes(TOTALS_BUNDLE_FORMAT)
            .bytes(&self.checkpoint_bytes)
            .opt(self.time_evidence.as_ref(), |w, te| {
                w.u64(te.leaf_index)
                    .bytes(&te.envelope_bytes)
                    .u32(te.proposal_len)
                    .bytes(&te.entry_bytes)
                    .list(&te.inclusion_path, |w, node| {
                        w.fixed(node);
                    });
            })
            .bytes(&self.proof_bytes)
            .str(&self.manifest);
        Ok(w.finish()?)
    }
}

/// `BLAKE3("fa:totals-bundle:v1" ‖ bundle)`: what a production receipt over a
/// totals-only bundle signs. An evidence bundle's digest has its own domain.
#[must_use]
pub fn totals_bundle_digest(bundle: &[u8]) -> Digest {
    hash(TOTALS_BUNDLE_FORMAT, &[bundle])
}

/// When civil day `day` is over in every time zone, in Unix nanoseconds:
/// 12:00 UTC on the next day. A recipient of a totals-only bundle asks for a
/// clock record at or after it.
fn over_everywhere_ns(day: i32) -> i128 {
    ((i128::from(day) + 1) * 86_400 + 43_200) * 1_000_000_000
}

/// Assemble a self-contained single-account totals-only bundle
/// (`fa:totals-bundle:v1`, `fa-r8zg.55`) against a verified journal prefix and
/// its stored minor-1 checkpoint. Refuses older minor-0 checkpoints explicitly
/// naming the next step (`fa checkpoint`), refuses any root mismatch, refuses
/// a day the checkpoint's clock record does not show to be over (a recipient
/// rejects such a bundle), and includes zero out-of-scope entries, accounts,
/// amounts, or documents.
#[allow(clippy::too_many_arguments)]
pub fn produce_totals_only_bundle<V: asupersync::fs::Vfs + Clone>(
    db: &Database<V>,
    book: &BookContext,
    journal: &Journal,
    checkpoint: &StoredCheckpoint,
    k_book: &[u8; 32],
    account_code: &str,
    unit_code: &str,
    day: i32,
    with_movements: bool,
) -> Result<Result<TotalsOnlyBundle, Refusal>, KernelError> {
    // Judged before the missing root: a book whose amounts the index cannot hold
    // gets no root from a new checkpoint either, so that advice would not help.
    let idx = match TotalsIndex::from_journal(db, book, journal, k_book, TOTALS_FOLD_VERSION) {
        Ok(idx) => idx,
        Err(TotalsProofError::Overflow(msg)) => {
            return Ok(Err(Refusal::new(
                crate::code::TOTALS_OVERFLOW,
                exit::REFUSAL,
                msg,
                "fa-r8zg.55 (totals arithmetic and scale lifting must not overflow)",
                "repeat this command without `--totals-only`: the complete bundle proves one balance by recomputing it from the entries",
            )));
        }
        Err(TotalsProofError::Kernel(msg) | TotalsProofError::Encoding(msg)) => {
            return Err(KernelError::Corrupt(msg));
        }
        Err(other) => {
            return Ok(Err(Refusal::new(
                crate::code::SCOPE_UNSUPPORTED,
                exit::REFUSAL,
                other.to_string(),
                "fa-r8zg.55 (totals-only balance proof requires a covered (account, unit) leaf)",
                "check the account code, unit code, and checkpoint sequence",
            )));
        }
    };
    let Some(expected_totals_root) = checkpoint.checkpoint.body.totals_index_root else {
        return Ok(Err(Refusal::new(
            crate::code::CHECKPOINT_NO_TOTALS_INDEX,
            exit::REFUSAL,
            format!(
                "checkpoint through sequence {} is schema minor 0 and does not commit a totals_index_root",
                checkpoint.checkpoint.body.statement.through_seq.0
            ),
            "fa-r8zg.55 (a minor-0 checkpoint cannot prove a single-account balance without disclosing the book)",
            "make a new checkpoint (`fa checkpoint create --grant witness`) and produce the `--totals-only` bundle against the new checkpoint",
        )));
    };
    if idx.root() != expected_totals_root {
        return Ok(Err(Refusal::new(
            crate::code::CHECKPOINT_INVALID,
            exit::VERIFICATION,
            format!(
                "recomputed totals_index_root does not match the signed checkpoint through sequence {}",
                checkpoint.checkpoint.body.statement.through_seq.0
            ),
            "FA-INV-14 (a checkpoint's totals_index_root is recomputed from the journal and book key)",
            "run `fa verify accumulator` and preserve the store for investigation",
        )));
    }
    let proof_bytes = match idx.prove(account_code, unit_code, day, with_movements) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Ok(Err(Refusal::new(
                crate::code::SCOPE_UNSUPPORTED,
                exit::REFUSAL,
                err.to_string(),
                "fa-r8zg.55 (only accounts and units covered in this checkpoint can be proved)",
                "check the account code, unit code, or make a newer checkpoint after posting",
            )));
        }
    };
    let leaf = idx
        .leaves
        .iter()
        .find(|l| {
            l.account_code == account_code
                && l.unit_code == unit_code
                && l.from <= day
                && day < l.until
        })
        .expect("prove succeeded so matching interval leaf exists");
    let mut clock_ns = None;
    let time_evidence = if let Some(te_oid) = checkpoint.checkpoint.body.time_evidence_oid {
        let Some((leaf_index, te_leaf)) = journal
            .leaves
            .iter()
            .enumerate()
            .find(|(_, l)| l.envelope.is_entry() && l.envelope.record_digest == te_oid.0)
        else {
            return Err(KernelError::Corrupt(
                "checkpoint time_evidence_oid is absent from its journal prefix".into(),
            ));
        };
        let Some(ControlPayload::TimeTick {
            observed_utc_ns, ..
        }) = Entry::decode(&te_leaf.payload)?.proposal.control
        else {
            return Err(KernelError::Corrupt(
                "checkpoint time_evidence_oid does not name a clock record".into(),
            ));
        };
        clock_ns = Some(observed_utc_ns);
        let inclusion_path = journal.leaf_path(leaf_index).ok_or_else(|| {
            KernelError::Corrupt("failed to build inclusion path for TimeEvidence leaf".into())
        })?;
        Some(TotalsTimeEvidence {
            leaf_index: leaf_index as u64,
            envelope_bytes: te_leaf.envelope_bytes.clone(),
            proposal_len: u32::try_from(te_leaf.proposal_len).map_err(|_| {
                KernelError::Corrupt("TimeEvidence proposal_len exceeds u32".into())
            })?,
            entry_bytes: te_leaf.payload.clone(),
            inclusion_path,
        })
    } else {
        None
    };
    if clock_ns.is_none_or(|ns| i128::from(ns) < over_everywhere_ns(day)) {
        let (asked, next) = (DateDay(day), DateDay(day.saturating_add(1)));
        let last = clock_ns.map_or_else(
            || "no clock record precedes this checkpoint".to_string(),
            |ns| {
                format!(
                    "the last clock record before this checkpoint is {}",
                    UtcInstant::from_unix_ns(ns)
                )
            },
        );
        return Ok(Err(Refusal::new(
            crate::code::TOTALS_DAY_NOT_OVER,
            exit::REFUSAL,
            format!(
                "the book's clock does not show that {asked} is over everywhere (12:00 UTC on {next}): {last}"
            ),
            "fa-r8zg.55 (a balance is proved for a day the book's own clock shows to be over; the recipient's verifier rejects any other)",
            format!(
                "after 12:00 UTC on {next}, run `fa sweep now`, which records the clock and carries out what is due, then `fa checkpoint create --grant witness`, and repeat this command with that checkpoint as --state"
            ),
        )));
    }
    let manifest = format!(
        "scope=totals_only account={account_code} unit={unit_code} day={day} interval=[{},{}) with_movements={with_movements} book_leaves={} through_seq={} record_count={} time_evidence={}",
        leaf.from,
        leaf.until,
        idx.leaves.len(),
        checkpoint.checkpoint.body.statement.through_seq.0,
        checkpoint.checkpoint.body.statement.leaf_count,
        time_evidence.is_some(),
    );
    Ok(Ok(TotalsOnlyBundle {
        checkpoint_bytes: checkpoint.bytes.clone(),
        time_evidence,
        proof_bytes,
        manifest,
    }))
}

/// Encode a checkpoint body at minor version 0 (when `totals_index_root` is `None`)
/// or minor version 1 (when `totals_index_root` is `Some(root)`), preserving minor 0
/// byte-for-byte (`fa-r8zg.55` item 2).
#[cfg(test)]
fn encode_checkpoint_body_with_totals(
    body: &crate::checkpoint::CheckpointBody,
    totals_index_root: Option<Digest>,
) -> Result<Vec<u8>, KernelError> {
    let mut updated = body.clone();
    updated.totals_index_root = totals_index_root;
    updated
        .canonical_bytes()
        .map_err(|e| KernelError::Model(fa_model::EntryError::Encode(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Statement;
    use crate::checkpoint::{CheckpointBody, TransparencyCheckpoint};
    use crate::sign::SigningKey;
    use fa_model::Oid;
    use fa_verify::totals::{
        TotalsIndexDerivation, TotalsProofExpectation, day_over_cutoff_ns, verify_totals_proof,
    };
    use fgdb_types::CommitSeq;

    /// Independent plain-sum trial balance oracle over the same entries and units.
    fn plain_sum_trial_balance(
        book_id: Id128,
        units: &[TotalsUnitDef],
        entries: &[TotalsEntryInput],
        account_code: &str,
        unit_code: &str,
        day: i32,
    ) -> (i128, i128, i128) {
        let target_vid = account_vid(book_id, account_code).0;
        let max_scale = units
            .iter()
            .filter(|u| u.code == unit_code)
            .map(|u| u.scale)
            .max()
            .unwrap();
        let mut debits = 0i128;
        let mut credits = 0i128;
        for e in entries {
            if !e.visible || e.class == EntryClass::PENDING || e.effective_day > day {
                continue;
            }
            for leg in &e.legs {
                if leg.account_vid != target_vid {
                    continue;
                }
                let u = units.iter().find(|u| u.unit_id == leg.unit_id).unwrap();
                if u.code != unit_code {
                    continue;
                }
                let lifted = leg.mantissa * 10i128.pow(u32::from(max_scale - u.scale));
                match leg.side {
                    Side::Debit => debits += lifted,
                    Side::Credit => credits += lifted,
                }
            }
        }
        (debits, credits, debits - credits)
    }

    /// Acceptance test 1 for `fa-r8zg.55`:
    /// Every account, unit, and day equals the plain trial balance, including:
    /// - a late entry with an old effective date,
    /// - a migrated history (both finalized/visible and staged/invisible),
    /// - a unit whose precision was raised (scale 2 -> scale 4),
    /// - an account limited to one version (Single(usd_v1)),
    /// - a summary account that once was a posting account,
    /// - a closed account,
    /// - an open hold (EntryClass::PENDING — excluded from posted totals),
    /// - an AnyCurrency account (refused before its first leg in a unit, proved once active),
    /// - an account not yet in the checkpoint (refused as "not in this checkpoint").
    #[test]
    fn every_balance_equals_the_reference_trial_balance_on_every_day() {
        let book_id = Id128([0x12; 16]);
        let branch_id = Id128::TRUNK;
        let k_book = [0x34u8; 32];
        let usd_v1 = UnitId(1);
        let usd_v2 = UnitId(2);
        let eur = UnitId(3);

        let units = vec![
            TotalsUnitDef {
                unit_id: usd_v1,
                code: "USD".into(),
                scale: 2,
            },
            TotalsUnitDef {
                unit_id: usd_v2,
                code: "USD".into(),
                scale: 4,
            },
            TotalsUnitDef {
                unit_id: eur,
                code: "EUR".into(),
                scale: 2,
            },
        ];

        let accounts = vec![
            // Active multi-version cash account
            TotalsAccountMeta {
                code: "1000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::AnyCurrency,
            },
            // Account limited to one unit version (usd_v1 only)
            TotalsAccountMeta {
                code: "1010".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd_v1),
            },
            // Closed account (still ever_posting = true)
            TotalsAccountMeta {
                code: "1020".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd_v1),
            },
            // Summary account that once was a posting account
            TotalsAccountMeta {
                code: "1030".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd_v1),
            },
            // Idle account with policy Single(eur) -> 0 proved cleanly
            TotalsAccountMeta {
                code: "1040".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(eur),
            },
            // AnyCurrency account (has EUR leg on day 12, NO USD leg -> USD refuses)
            TotalsAccountMeta {
                code: "1050".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::AnyCurrency,
            },
            // Revenue counterpart
            TotalsAccountMeta {
                code: "4000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::AnyCurrency,
            },
        ];

        let vid = |code: &str| account_vid(book_id, code).0;
        let entries = vec![
            // Visible finalized migration entry on day 20_400
            TotalsEntryInput {
                class: EntryClass::MIGRATION,
                effective_day: 20_400,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 50_000, // 500.00 USD
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 50_000,
                    },
                ],
            },
            // Invisible staged migration entry (MUST be excluded)
            TotalsEntryInput {
                class: EntryClass::MIGRATION,
                effective_day: 20_401,
                visible: false,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 999_999,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 999_999,
                    },
                ],
            },
            // Activity on limited-version account 1010, closed 1020, former-leaf summary 1030 on day 20_410
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_410,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1010"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 12_500,
                    },
                    TotalsLegInput {
                        account_vid: vid("1020"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 3_000,
                    },
                    TotalsLegInput {
                        account_vid: vid("1030"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 4_500,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 20_000,
                    },
                ],
            },
            // Higher-precision usd_v2 entry on day 20_415 (+12.3456 USD)
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_415,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v2,
                        side: Side::Debit,
                        mantissa: 123_456,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v2,
                        side: Side::Credit,
                        mantissa: 123_456,
                    },
                ],
            },
            // Late entry recorded later with an OLD effective date (day 20_405)
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_405,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 10_000, // -100.00 USD
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 10_000,
                    },
                ],
            },
            // Open hold (EntryClass::PENDING) on day 20_412 — MUST NOT affect posted balance!
            TotalsEntryInput {
                class: EntryClass::PENDING,
                effective_day: 20_412,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 77_700,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 77_700,
                    },
                ],
            },
            // AnyCurrency account 1050 receives EUR on day 20_412
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_412,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1050"),
                        unit_id: eur,
                        side: Side::Debit,
                        mantissa: 8_800,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: eur,
                        side: Side::Credit,
                        mantissa: 8_800,
                    },
                ],
            },
        ];

        let idx = TotalsIndex::build(
            &k_book,
            book_id,
            branch_id,
            42,
            &[0x99u8; 32],
            TOTALS_FOLD_VERSION,
            &units,
            &accounts,
            &entries,
        )
        .expect("build totals index");
        let root = idx.root();

        let check_pairs = [
            ("1000", "USD"),
            ("1010", "USD"),
            ("1020", "USD"),
            ("1030", "USD"),
            ("1040", "EUR"),
            ("1050", "EUR"),
            ("4000", "USD"),
            ("4000", "EUR"),
        ];
        for day in [
            20_399, 20_400, 20_404, 20_405, 20_410, 20_412, 20_415, 20_500,
        ] {
            // The producer refuses exactly the days the verifier would.
            assert_eq!(over_everywhere_ns(day), day_over_cutoff_ns(day, None));
            let tick_ok = u64::try_from(day_over_cutoff_ns(day, None)).unwrap();
            for (acct, unit) in check_pairs {
                let (exp_d, exp_c, exp_net) =
                    plain_sum_trial_balance(book_id, &units, &entries, acct, unit, day);
                for with_movements in [false, true] {
                    let proof_bytes = idx.prove(acct, unit, day, with_movements).unwrap();
                    let expect = TotalsProofExpectation {
                        book_id: book_id.0,
                        account_code: acct.into(),
                        unit_code: unit.into(),
                        day,
                        expected_totals_root: root,
                        expected_through_seq: 42,
                        signed_by: vec![[0xAAu8; 32]],
                        utc_offset_seconds: None,
                        tick_instant_ns: Some(tick_ok),
                    };
                    let verified = verify_totals_proof(&proof_bytes, &expect)
                        .unwrap_or_else(|e| panic!("verify ({acct}, {unit}, {day}): {e}"));
                    assert_eq!(
                        verified.net, exp_net,
                        "net mismatch ({acct}, {unit}, {day})"
                    );
                    if with_movements {
                        assert_eq!(verified.debits, Some(exp_d));
                        assert_eq!(verified.credits, Some(exp_c));
                    } else {
                        assert_eq!(verified.debits, None);
                        assert_eq!(verified.credits, None);
                    }
                    assert!(matches!(
                        verified.index_derivation,
                        TotalsIndexDerivation::Signed { .. }
                    ));
                }
            }
        }

        // AnyCurrency account 1050 with 0 USD legs refuses honestly.
        let err = idx
            .prove("1050", "USD", 20_415, false)
            .expect_err("AnyCurrency without leg in unit must refuse");
        assert!(
            err.to_string()
                .contains("no leg in `USD` up to this checkpoint")
        );

        // Account not in this checkpoint refuses honestly.
        let err = idx
            .prove("9999", "USD", 20_415, false)
            .expect_err("unknown account must refuse");
        assert!(err.to_string().contains("not in this checkpoint"));
    }

    /// Acceptance test 2 for `fa-r8zg.55`:
    /// Two checkpoints of one book (before and after a late entry), and two fold
    /// versions over one prefix: NO salt, part hash, or leaf hash repeats between them.
    #[test]
    fn no_salt_or_part_hash_repeats_between_two_checkpoints() {
        let book_id = Id128([0x21; 16]);
        let branch_id = Id128::TRUNK;
        let k_book = [0x43u8; 32];
        let usd = UnitId(1);
        let units = vec![TotalsUnitDef {
            unit_id: usd,
            code: "USD".into(),
            scale: 2,
        }];
        let accounts = vec![
            TotalsAccountMeta {
                code: "1000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd),
            },
            TotalsAccountMeta {
                code: "1010".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd),
            },
            TotalsAccountMeta {
                code: "4000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd),
            },
        ];
        let vid = |c: &str| account_vid(book_id, c).0;
        let e1 = TotalsEntryInput {
            class: EntryClass::ORIGINAL,
            effective_day: 20_500,
            visible: true,
            legs: vec![
                TotalsLegInput {
                    account_vid: vid("1000"),
                    unit_id: usd,
                    side: Side::Debit,
                    mantissa: 432_100,
                },
                TotalsLegInput {
                    account_vid: vid("4000"),
                    unit_id: usd,
                    side: Side::Credit,
                    mantissa: 432_100,
                },
            ],
        };
        let e2_late = TotalsEntryInput {
            class: EntryClass::ORIGINAL,
            effective_day: 20_495,
            visible: true,
            legs: vec![
                TotalsLegInput {
                    account_vid: vid("1000"),
                    unit_id: usd,
                    side: Side::Debit,
                    mantissa: 10_000,
                },
                TotalsLegInput {
                    account_vid: vid("4000"),
                    unit_id: usd,
                    side: Side::Credit,
                    mantissa: 10_000,
                },
            ],
        };

        let cp1 = TotalsIndex::build(
            &k_book,
            book_id,
            branch_id,
            10,
            &[0x01; 32],
            1,
            &units,
            &accounts,
            std::slice::from_ref(&e1),
        )
        .unwrap();
        let cp2 = TotalsIndex::build(
            &k_book,
            book_id,
            branch_id,
            11,
            &[0x02; 32],
            1,
            &units,
            &accounts,
            &[e1.clone(), e2_late],
        )
        .unwrap();
        let cp1_v2 = TotalsIndex::build(
            &k_book,
            book_id,
            branch_id,
            10,
            &[0x01; 32],
            2,
            &units,
            &accounts,
            &[e1],
        )
        .unwrap();

        let collect_all =
            |idx: &TotalsIndex| -> (BTreeSet<Digest>, BTreeSet<Digest>, BTreeSet<Digest>) {
                let mut salts = BTreeSet::new();
                let mut parts = BTreeSet::new();
                let mut leaves = BTreeSet::new();
                for l in &idx.leaves {
                    salts.insert(l.tag_salt);
                    salts.insert(l.dates_salt);
                    salts.insert(l.net_salt);
                    salts.insert(l.gross_salt);
                    parts.insert(l.tag_part);
                    parts.insert(l.dates_part);
                    parts.insert(l.net_part);
                    parts.insert(l.gross_part);
                    leaves.insert(l.leaf_hash);
                }
                (salts, parts, leaves)
            };

        let (s1, p1, l1) = collect_all(&cp1);
        let (s2, p2, l2) = collect_all(&cp2);
        let (sv2, pv2, lv2) = collect_all(&cp1_v2);

        assert!(
            s1.is_disjoint(&s2),
            "salts must never repeat across checkpoints"
        );
        assert!(
            p1.is_disjoint(&p2),
            "part hashes must never repeat across checkpoints"
        );
        assert!(
            l1.is_disjoint(&l2),
            "leaf hashes must never repeat across checkpoints"
        );
        assert!(
            s1.is_disjoint(&sv2),
            "salts must never repeat across fold versions"
        );
        assert!(
            p1.is_disjoint(&pv2),
            "part hashes must never repeat across fold versions"
        );
        assert!(
            l1.is_disjoint(&lv2),
            "leaf hashes must never repeat across fold versions"
        );
    }

    /// Acceptance test 3 for `fa-r8zg.55`:
    /// A book with an older minor-0 checkpoint makes a new minor-1 checkpoint
    /// carrying `totals_index_root`, and BOTH checkpoints verify cleanly.
    #[test]
    fn a_book_with_an_older_checkpoint_makes_a_new_one_and_both_verify() {
        let signer = SigningKey::from_seed(&[0x5Au8; 32]);
        let pk = signer.public_key();
        let book_id = Id128([0x66; 16]);
        let branch_id = Id128::TRUNK;

        // 1. Older minor-0 checkpoint (no totals_index_root) encodes and verifies unchanged.
        let old_body = CheckpointBody {
            statement: Statement {
                book_id,
                branch_id,
                through_seq: CommitSeq(10),
                leaf_count: 10,
                root: [0x11; 32],
            },
            state_oid: Oid([0x22; 32]),
            scope_index_root: [0x33; 32],
            substrate_chain_commitment: [0x44; 32],
            witness_policy_oid: None,
            time_evidence_oid: None,
            totals_index_root: None,
        };
        let old_cp = TransparencyCheckpoint::sign(old_body.clone(), &[&signer]).unwrap();
        let old_bytes = old_cp.canonical_bytes().unwrap();
        assert_eq!(
            old_bytes[2..4],
            0u16.to_le_bytes(),
            "older checkpoint is minor 0"
        );
        assert_eq!(
            encode_checkpoint_body_with_totals(&old_body, None).unwrap(),
            old_body.canonical_bytes().unwrap(),
            "minor 0 body bytes must remain bit-for-bit identical"
        );
        let old_verified = fa_verify::verify_checkpoint(&old_bytes, &[pk])
            .expect("older minor-0 checkpoint verifies");
        assert_eq!(old_verified.checkpoint.through_seq, 10);

        // 2. New minor-1 checkpoint carries totals_index_root and signs with the same key.
        let usd = UnitId(1);
        let units = vec![TotalsUnitDef {
            unit_id: usd,
            code: "USD".into(),
            scale: 2,
        }];
        let accounts = vec![TotalsAccountMeta {
            code: "1000".into(),
            ever_posting: true,
            unit_policy: UnitPolicy::Single(usd),
        }];
        let totals = TotalsIndex::build(
            &[0x77; 32],
            book_id,
            branch_id,
            15,
            &[0x55; 32],
            TOTALS_FOLD_VERSION,
            &units,
            &accounts,
            &[],
        )
        .unwrap();
        let totals_root = totals.root();
        let new_body = CheckpointBody {
            statement: Statement {
                book_id,
                branch_id,
                through_seq: CommitSeq(15),
                leaf_count: 15,
                root: [0x55; 32],
            },
            state_oid: Oid([0x66; 32]),
            scope_index_root: [0x77; 32],
            substrate_chain_commitment: [0x88; 32],
            witness_policy_oid: None,
            time_evidence_oid: None,
            totals_index_root: Some(totals_root),
        };
        let new_cp = TransparencyCheckpoint::sign(new_body.clone(), &[&signer]).unwrap();
        let new_cp_bytes = new_cp.canonical_bytes().unwrap();
        assert_eq!(
            new_cp_bytes[2..4],
            1u16.to_le_bytes(),
            "new checkpoint is minor 1"
        );
        assert_eq!(
            TransparencyCheckpoint::decode(&new_cp_bytes).unwrap(),
            new_cp
        );
        let new_verified = fa_verify::verify_checkpoint(&new_cp_bytes, &[pk])
            .expect("new minor-1 checkpoint verifies");
        assert_eq!(new_verified.checkpoint.through_seq, 15);
        assert_eq!(new_verified.totals_index_root, Some(totals_root));
        assert_eq!(old_verified.totals_index_root, None);

        // 3. End-to-end on a live fgdb book: publish a minor-0 checkpoint first,
        //    then publish a minor-1 checkpoint via `checkpoint_with_totals`, and
        //    verify BOTH checkpoints on the chain via `verify_accumulator_with_totals`!
        let runtime = asupersync::runtime::RuntimeBuilder::new()
            .build()
            .expect("runtime");
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open_memory(
                &ctx.commit(),
                fgdb::DatabaseKeys::new(
                    [0x71; 32],
                    fgdb_types::ids::DatabaseSecurityNamespaceId([0x72; 32]),
                    [0x73; 32],
                ),
            ))
            .expect("db");
        let reg = fa_money::UnitRegistry::with_defaults();
        let usd_id = reg.lookup("USD").expect("USD");
        let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("cal");
        let spec = fa_journal::genesis::BookSpec {
            book_id,
            name: "Minor Upgrade Test".into(),
            base_unit: usd_id,
            calendar: calendar.clone(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let symbols = fa_model::SymbolTable::compiled();
        runtime
            .block_on(fa_journal::create_book(
                &mut db, &ctx, &spec, &reg, &symbols,
            ))
            .expect("create_book");
        let book = BookContext {
            book_id,
            calendar,
            units: reg,
            seal_key: fa_model::SealKey([0x74; 32]),
            symbols,
        };
        // One account: the index of a book without any holds nothing that
        // depends on the key.
        let installer = fgdb_types::VId(1);
        runtime
            .block_on(fa_journal::genesis::install_chart(
                &mut db,
                &ctx,
                &book,
                &[fa_journal::genesis::AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: fa_model::AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(usd_id),
                    parent_code: None,
                    limit: None,
                }],
                installer,
                fa_time::DateDay::from_ymd(2026, 1, 1).expect("date"),
                b"chart",
                fa_model::Erasable::seal(
                    &"chart".to_string(),
                    None,
                    &book.seal_key,
                    [0x76; 32],
                    [0x77; 24],
                ),
                &fa_journal::Capability::embedded(installer, &["schema_change"]).expect("cap"),
            ))
            .expect("kernel")
            .expect("chart installed");
        let k_book = [0x75u8; 32];

        let legacy_cp = runtime
            .block_on(crate::state::checkpoint(&mut db, &ctx, &book, &signer))
            .expect("legacy kernel")
            .expect("legacy checkpoint admitted");
        assert_eq!(legacy_cp.checkpoint.checkpoint.body.totals_index_root, None);
        assert_eq!(
            legacy_cp.checkpoint.bytes[2..4],
            crate::checkpoint::CHECKPOINT_SCHEMA_MINOR.to_le_bytes()
        );

        let upgraded_cp = runtime
            .block_on(crate::state::checkpoint_with_totals(
                &mut db, &ctx, &book, &signer, &k_book,
            ))
            .expect("upgraded kernel")
            .expect("upgraded checkpoint admitted");
        assert!(
            upgraded_cp
                .checkpoint
                .checkpoint
                .body
                .totals_index_root
                .is_some(),
            "new checkpoint commits totals_index_root"
        );
        assert_eq!(
            upgraded_cp.checkpoint.bytes[2..4],
            crate::checkpoint::CHECKPOINT_SCHEMA_MINOR_TOTALS.to_le_bytes()
        );

        // Both checkpoints verify cleanly with the book's totals key.
        let verified_chain =
            crate::state::verify_accumulator_with_totals(&db, &ctx, &book, &signer, Some(&k_book))
                .expect("verify chain");
        assert!(verified_chain.is_green(), "{verified_chain:?}");
        assert_eq!(verified_chain.states.len(), 2);

        // Independent verifier accepts both checkpoints.
        let v_old = fa_verify::verify_checkpoint(&legacy_cp.checkpoint.bytes, &[pk]).unwrap();
        let v_new = fa_verify::verify_checkpoint(&upgraded_cp.checkpoint.bytes, &[pk]).unwrap();
        assert_eq!(v_old.totals_index_root, None);
        assert_eq!(
            v_new.totals_index_root,
            upgraded_cp.checkpoint.checkpoint.body.totals_index_root
        );

        // Negative controls: verifying with wrong K_book or without K_book MUST NOT pass green.
        let wrong_key = [0x99u8; 32];
        let bad_key_verify = crate::state::verify_accumulator_with_totals(
            &db,
            &ctx,
            &book,
            &signer,
            Some(&wrong_key),
        )
        .expect("verify wrong key");
        assert!(!bad_key_verify.is_green(), "wrong K_book must fail");
        let missing_key_verify =
            crate::state::verify_accumulator(&db, &ctx, &book, &signer).expect("verify no key");
        assert!(
            !missing_key_verify.is_green(),
            "missing K_book must fail closed on minor-1 checkpoint"
        );

        // Requesting a totals-only bundle against the older minor-0 checkpoint refuses and names `fa checkpoint`.
        let legacy_journal = Journal::read_with_boundaries(
            &db,
            &book,
            Some(legacy_cp.stored.state.through_seq),
            legacy_cp.stored.state.evidence_after,
            legacy_cp.stored.state.access_after,
        )
        .unwrap()
        .unwrap();
        let legacy_refusal = produce_totals_only_bundle(
            &db,
            &book,
            &legacy_journal,
            &legacy_cp.checkpoint,
            &k_book,
            "1000",
            "USD",
            20_520,
            false,
        )
        .unwrap()
        .expect_err("minor-0 checkpoint must refuse totals-only bundle");
        assert_eq!(legacy_refusal.code, crate::code::CHECKPOINT_NO_TOTALS_INDEX);
        assert!(
            legacy_refusal.fix.contains("fa checkpoint"),
            "refusal must name the next step: {}",
            legacy_refusal.fix
        );
    }

    /// Acceptance test 4 for `fa-r8zg.55`:
    /// A unit with two versions (e.g. USD scale 2 and USD scale 4) produces ONE
    /// combined total at the finer scale (4) with zero double-counting.
    #[test]
    fn a_unit_with_two_versions_has_one_total_at_the_finer_scale() {
        let book_id = Id128([0x91; 16]);
        let branch_id = Id128::TRUNK;
        let k_book = [0x92u8; 32];
        let usd_v1 = UnitId(1);
        let usd_v2 = UnitId(2);
        let units = vec![
            TotalsUnitDef {
                unit_id: usd_v1,
                code: "USD".into(),
                scale: 2,
            },
            TotalsUnitDef {
                unit_id: usd_v2,
                code: "USD".into(),
                scale: 4,
            },
        ];
        let accounts = vec![
            TotalsAccountMeta {
                code: "1000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd_v1),
            },
            TotalsAccountMeta {
                code: "4000".into(),
                ever_posting: true,
                unit_policy: UnitPolicy::Single(usd_v1),
            },
        ];
        let vid = |c: &str| account_vid(book_id, c).0;
        let entries = vec![
            // 10.25 USD at scale 2 (= 102_500 at scale 4)
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_600,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v1,
                        side: Side::Debit,
                        mantissa: 1_025,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v1,
                        side: Side::Credit,
                        mantissa: 1_025,
                    },
                ],
            },
            // 0.0075 USD at scale 4 (= 75 at scale 4) -> combined = 10.2575 USD = 102_575 at scale 4
            TotalsEntryInput {
                class: EntryClass::ORIGINAL,
                effective_day: 20_605,
                visible: true,
                legs: vec![
                    TotalsLegInput {
                        account_vid: vid("1000"),
                        unit_id: usd_v2,
                        side: Side::Debit,
                        mantissa: 75,
                    },
                    TotalsLegInput {
                        account_vid: vid("4000"),
                        unit_id: usd_v2,
                        side: Side::Credit,
                        mantissa: 75,
                    },
                ],
            },
        ];

        let idx = TotalsIndex::build(
            &k_book,
            book_id,
            branch_id,
            25,
            &[0x93; 32],
            TOTALS_FOLD_VERSION,
            &units,
            &accounts,
            &entries,
        )
        .unwrap();

        // Only ONE set of leaves for ("1000", "USD"), all at scale 4!
        let cash_leaves: Vec<&TotalsLeaf> = idx
            .leaves
            .iter()
            .filter(|l| l.account_code == "1000" && l.unit_code == "USD")
            .collect();
        assert_eq!(cash_leaves.len(), 3); // [MIN, 20600), [20600, 20605), [20605, MAX)
        assert!(cash_leaves.iter().all(|l| l.scale == 4));

        let day = 20_610;
        let tick_ok = u64::try_from(day_over_cutoff_ns(day, None)).unwrap();
        let proof_bytes = idx.prove("1000", "USD", day, true).unwrap();
        let verified = verify_totals_proof(
            &proof_bytes,
            &TotalsProofExpectation {
                book_id: book_id.0,
                account_code: "1000".into(),
                unit_code: "USD".into(),
                day,
                expected_totals_root: idx.root(),
                expected_through_seq: 25,
                signed_by: vec![[0xDD; 32]],
                utc_offset_seconds: None,
                tick_instant_ns: Some(tick_ok),
            },
        )
        .expect("combined two-version USD balance verifies at finer scale 4");
        assert_eq!(verified.scale, 4);
        assert_eq!(verified.net, 102_575);
        assert_eq!(verified.debits, Some(102_575));
        assert_eq!(verified.credits, Some(0));

        // The kernel bounds each version by itself, so a lawful amount of the
        // older version can be past the bound at the finer scale. The refusal
        // names an account it is too large for; here both legs are. A negative
        // leg is damage, never a large amount.
        let build = |mantissa: i128| {
            let mut entries = entries.clone();
            for leg in &mut entries[0].legs {
                leg.mantissa = mantissa;
            }
            TotalsIndex::build(
                &k_book,
                book_id,
                branch_id,
                25,
                &[0x93; 32],
                TOTALS_FOLD_VERSION,
                &units,
                &accounts,
                &entries,
            )
        };
        let Err(TotalsProofError::Overflow(message)) = build(i128::MAX / 10) else {
            panic!("an amount past the bound at the finer scale is refused as too large");
        };
        assert!(
            message.contains("debits of account `1000` in `USD`")
                || message.contains("credits of account `4000` in `USD`"),
            "the account, its side and the unit are named: {message}"
        );
        assert!(matches!(build(-1), Err(TotalsProofError::Encoding(_))));
    }
}
