//! Independent offline verifier for single-account totals-only balance proofs
//! (`fa-r8zg.55`).
//!
//! Verifies a single-account balance on civil day `D` against a checkpoint's
//! signed `totals_index_root` without disclosing any other account, amount, or
//! entry from the book.
//!
//! Exact domain-separated layout (all integers little-endian; variable-length
//! strings prefixed with `u32` LE byte length):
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
//! No-claim boundary: a single totals-only proof verifies ONLY against the
//! signed `totals_index_root` (`TotalsIndexDerivation::Signed { by }`); it never
//! claims `Recomputed` unless the verifier independently recomputes the whole
//! index from the complete prefix and `K_c`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::ads::account_vid;
use crate::blake3::{hash_parts, keyed_hash_parts};
use crate::checkpoint::{SignedCheckpoint, verify_checkpoint};
use crate::codec::{DecodeError, Reader, Writer};
use crate::envelope::{KIND_ENTRY, LeafEnvelope, envelope_of_entry, proposal_after_legs};
use crate::tree::{
    Digest, leaf_hash as acc_leaf_hash, root_from_inclusion, root_from_inclusion_with, root_of_with,
};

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

const MAX_CODE_BYTES: usize = 128;
const MAX_PROOF_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsError {
    pub predicate: &'static str,
    pub reason: String,
}

impl fmt::Display for TotalsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.predicate, self.reason)
    }
}

impl std::error::Error for TotalsError {}

fn fail(predicate: &'static str, reason: impl Into<String>) -> TotalsError {
    TotalsError {
        predicate,
        reason: reason.into(),
    }
}

impl From<DecodeError> for TotalsError {
    fn from(e: DecodeError) -> Self {
        fail("format", e.to_string())
    }
}

/// Interior node hash for the totals Merkle tree (`"fa:totals-node:v1"`).
#[must_use]
pub fn totals_node_hash(left: &Digest, right: &Digest) -> Digest {
    hash_parts(TOTALS_NODE_DOMAIN, &[left, right])
}

/// Derive the per-checkpoint totals key `K_c`.
#[must_use]
pub fn derive_checkpoint_key(
    k_book: &[u8; 32],
    book_id: &[u8; 16],
    branch_id: &[u8; 16],
    through_seq: u64,
    journal_root: &Digest,
    fold_version: u16,
) -> Digest {
    keyed_hash_parts(
        k_book,
        TOTALS_CHECKPOINT_KEY_DOMAIN,
        &[
            book_id,
            branch_id,
            &through_seq.to_le_bytes(),
            journal_root,
            &fold_version.to_le_bytes(),
        ],
    )
}

/// Derive one per-part salt from `K_c`.
#[must_use]
pub fn derive_salt(k_c: &[u8; 32], kind: u8, account: u128, unit_code: &str, from: i32) -> Digest {
    let mut buf = Writer::default();
    buf.u8(kind)
        .u128(account)
        .bytes(unit_code.as_bytes())
        .i32(from);
    keyed_hash_parts(k_c, TOTALS_SALT_DOMAIN, &[&buf.buf])
}

#[must_use]
pub fn tag_part_hash(
    salt: &Digest,
    account: u128,
    account_code: &str,
    unit_code: &str,
    scale: u8,
) -> Digest {
    let mut buf = Writer::default();
    buf.fixed(salt)
        .u128(account)
        .bytes(account_code.as_bytes())
        .bytes(unit_code.as_bytes())
        .u8(scale);
    hash_parts(TOTALS_TAG_DOMAIN, &[&buf.buf])
}

#[must_use]
pub fn dates_part_hash(salt: &Digest, from: i32, until: i32) -> Digest {
    let mut buf = Writer::default();
    buf.fixed(salt).i32(from).i32(until);
    hash_parts(TOTALS_DATES_DOMAIN, &[&buf.buf])
}

#[must_use]
pub fn net_part_hash(salt: &Digest, net: i128) -> Digest {
    let mut buf = Writer::default();
    buf.fixed(salt).i128(net);
    hash_parts(TOTALS_NET_DOMAIN, &[&buf.buf])
}

#[must_use]
pub fn gross_part_hash(salt: &Digest, debits: i128, credits: i128) -> Digest {
    let mut buf = Writer::default();
    buf.fixed(salt).i128(debits).i128(credits);
    hash_parts(TOTALS_GROSS_DOMAIN, &[&buf.buf])
}

#[must_use]
pub fn leaf_hash(tag: &Digest, dates: &Digest, net: &Digest, gross: &Digest) -> Digest {
    hash_parts(TOTALS_LEAF_DOMAIN, &[tag, dates, net, gross])
}

/// Digest of the canonical sorted `(unit_code, max_scale)` table.
#[must_use]
pub fn unit_table_digest(unit_scales: &BTreeMap<String, u8>) -> Digest {
    let mut buf = Writer::default();
    buf.count(unit_scales.len());
    for (code, &scale) in unit_scales {
        buf.bytes(code.as_bytes()).u8(scale);
    }
    hash_parts(TOTALS_UNITS_DOMAIN, &[&buf.buf])
}

/// Root committed in a minor-1 checkpoint body.
#[must_use]
pub fn totals_root(
    fold_version: u16,
    leaf_count: u64,
    units_digest: &Digest,
    tree_root: &Digest,
) -> Digest {
    let mut buf = Writer::default();
    buf.u16(fold_version)
        .u64(leaf_count)
        .fixed(units_digest)
        .fixed(tree_root);
    hash_parts(TOTALS_ROOT_DOMAIN, &[&buf.buf])
}

/// Whether the gross turnover part (`debits`, `credits`) is hidden (default)
/// or opened (`--with-movements`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrossOpening {
    Hidden(Digest),
    Opened {
        debits: i128,
        credits: i128,
        salt: Digest,
    },
}

/// Decoded single-account totals-only balance proof (`fa:totals-proof:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsBalanceProof {
    pub fold_version: u16,
    pub leaf_count: u64,
    pub unit_table_digest: Digest,
    pub leaf_index: u64,
    pub account_code: String,
    pub unit_code: String,
    pub scale: u8,
    pub tag_salt: Digest,
    pub from: i32,
    pub until: i32,
    pub dates_salt: Digest,
    pub net: i128,
    pub net_salt: Digest,
    pub gross: GrossOpening,
    pub path: Vec<Digest>,
}

impl TotalsBalanceProof {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(TOTALS_PROOF_FORMAT)
            .u16(self.fold_version)
            .u64(self.leaf_count)
            .fixed(&self.unit_table_digest)
            .u64(self.leaf_index)
            .bytes(self.account_code.as_bytes())
            .bytes(self.unit_code.as_bytes())
            .u8(self.scale)
            .fixed(&self.tag_salt)
            .i32(self.from)
            .i32(self.until)
            .fixed(&self.dates_salt)
            .i128(self.net)
            .fixed(&self.net_salt);
        match self.gross {
            GrossOpening::Hidden(h) => {
                w.u8(0).fixed(&h);
            }
            GrossOpening::Opened {
                debits,
                credits,
                salt,
            } => {
                w.u8(1).i128(debits).i128(credits).fixed(&salt);
            }
        }
        w.count(self.path.len());
        for node in &self.path {
            w.fixed(node);
        }
        w.buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TotalsError> {
        let mut r = Reader::new(bytes);
        let fmt = r.bytes(64, "totals_proof.format")?;
        if fmt != TOTALS_PROOF_FORMAT {
            return Err(fail("format", "unexpected totals proof format header"));
        }
        let fold_version = r.u16("totals_proof.fold_version")?;
        let leaf_count = r.u64("totals_proof.leaf_count")?;
        let unit_table_digest = r.fixed("totals_proof.unit_table_digest")?;
        let leaf_index = r.u64("totals_proof.leaf_index")?;
        let account_code = std::str::from_utf8(r.bytes(MAX_CODE_BYTES, "totals_proof.account")?)
            .map_err(|_| fail("format", "account code is not valid UTF-8"))?
            .to_string();
        let unit_code = std::str::from_utf8(r.bytes(MAX_CODE_BYTES, "totals_proof.unit")?)
            .map_err(|_| fail("format", "unit code is not valid UTF-8"))?
            .to_string();
        let scale = r.u8("totals_proof.scale")?;
        let tag_salt = r.fixed("totals_proof.tag_salt")?;
        let from = r.i32("totals_proof.from")?;
        let until = r.i32("totals_proof.until")?;
        let dates_salt = r.fixed("totals_proof.dates_salt")?;
        let net = r.i128("totals_proof.net")?;
        let net_salt = r.fixed("totals_proof.net_salt")?;
        let gross = match r.u8("totals_proof.gross_tag")? {
            0 => GrossOpening::Hidden(r.fixed("totals_proof.gross_hash")?),
            1 => GrossOpening::Opened {
                debits: r.i128("totals_proof.debits")?,
                credits: r.i128("totals_proof.credits")?,
                salt: r.fixed("totals_proof.gross_salt")?,
            },
            tag => {
                return Err(fail("format", format!("unknown gross opening tag {tag}")));
            }
        };
        let path_len = r.count(MAX_PROOF_DEPTH, 32, "totals_proof.path")?;
        let mut path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            path.push(r.fixed("totals_proof.path.node")?);
        }
        r.finish("totals proof")?;
        Ok(Self {
            fold_version,
            leaf_count,
            unit_table_digest,
            leaf_index,
            account_code,
            unit_code,
            scale,
            tag_salt,
            from,
            until,
            dates_salt,
            net,
            net_salt,
            gross,
            path,
        })
    }
}

/// Whether the book's own `TimeEvidence` tick proves that civil day `D` was over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DayOverStatus {
    Over {
        cutoff_ns: i128,
        tick_ns: u64,
        message: String,
    },
    NotShown {
        cutoff_ns: i128,
        tick_ns: Option<u64>,
        message: String,
    },
}

/// Compute the Unix-nanosecond instant at which civil day `day` (days since
/// 1970-01-01) is over:
/// - With `utc_offset_seconds = None`: 12:00 UTC on `day + 1` (over everywhere
///   on Earth, through UTC-12).
/// - With `utc_offset_seconds = Some(offset)`: 00:00 local time on `day + 1`.
#[must_use]
pub fn day_over_cutoff_ns(day: i32, utc_offset_seconds: Option<i32>) -> i128 {
    let next_day_utc_sec = (i128::from(day) + 1) * 86_400;
    let cutoff_sec = match utc_offset_seconds {
        None => next_day_utc_sec + 43_200,
        Some(offset) => next_day_utc_sec - i128::from(offset),
    };
    cutoff_sec * 1_000_000_000
}

#[must_use]
pub fn check_day_over(
    day: i32,
    utc_offset_seconds: Option<i32>,
    tick_instant_ns: Option<u64>,
) -> DayOverStatus {
    let cutoff_ns = day_over_cutoff_ns(day, utc_offset_seconds);
    match tick_instant_ns {
        Some(tick_ns) if i128::from(tick_ns) >= cutoff_ns => DayOverStatus::Over {
            cutoff_ns,
            tick_ns,
            message: format!("by the book's own clock, day {day} was over"),
        },
        other => DayOverStatus::NotShown {
            cutoff_ns,
            tick_ns: other,
            message: format!("not shown that day {day} was over"),
        },
    }
}

/// Premise label for a verified totals-only balance proof.
/// Single-proof verification ALWAYS produces `Signed { by }`, never `Recomputed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotalsIndexDerivation {
    Signed { by: Vec<Digest> },
    Recomputed,
}

/// What the recipient asks to verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsProofExpectation {
    pub book_id: [u8; 16],
    pub account_code: String,
    pub unit_code: String,
    pub day: i32,
    pub expected_totals_root: Digest,
    pub expected_through_seq: u64,
    pub signed_by: Vec<Digest>,
    pub utc_offset_seconds: Option<i32>,
    pub tick_instant_ns: Option<u64>,
}

/// Result of offline totals-only verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTotalsBalance {
    pub account_code: String,
    pub account_vid: u128,
    pub unit_code: String,
    pub scale: u8,
    pub day: i32,
    pub from: i32,
    pub until: i32,
    pub net: i128,
    pub debits: Option<i128>,
    pub credits: Option<i128>,
    pub fold_version: u16,
    pub leaf_count: u64,
    pub leaf_index: u64,
    pub unit_table_digest: Digest,
    pub totals_root: Digest,
    pub through_seq: u64,
    pub index_derivation: TotalsIndexDerivation,
    pub day_over: DayOverStatus,
    pub after_seq_notice: String,
}

/// Independently verify one totals-only balance proof against `expect`.
pub fn verify_totals_proof(
    proof_bytes: &[u8],
    expect: &TotalsProofExpectation,
) -> Result<VerifiedTotalsBalance, TotalsError> {
    let proof = TotalsBalanceProof::decode(proof_bytes)?;
    if proof.fold_version != TOTALS_FOLD_VERSION {
        return Err(fail(
            "fold_version",
            format!("unsupported totals fold version {}", proof.fold_version),
        ));
    }
    if proof.leaf_count == 0 {
        return Err(fail("leaf_count", "totals proof cannot have 0 leaves"));
    }
    if proof.leaf_index >= proof.leaf_count {
        return Err(fail(
            "leaf_index",
            format!(
                "leaf index {} out of bounds for leaf count {}",
                proof.leaf_index, proof.leaf_count
            ),
        ));
    }
    if proof.account_code != expect.account_code {
        return Err(fail(
            "account_mismatch",
            format!(
                "proof is for account `{}`, requested `{}`",
                proof.account_code, expect.account_code
            ),
        ));
    }
    if proof.unit_code != expect.unit_code {
        return Err(fail(
            "unit_mismatch",
            format!(
                "proof is for unit `{}`, requested `{}`",
                proof.unit_code, expect.unit_code
            ),
        ));
    }
    if proof.from >= proof.until || !(proof.from <= expect.day && expect.day < proof.until) {
        return Err(fail(
            "interval_mismatch",
            format!(
                "proof interval [{}..{}) does not cover requested day {}",
                proof.from, proof.until, expect.day
            ),
        ));
    }

    // Never trust a supplied account id: recompute from (book_id, account_code).
    let derived_vid = account_vid(&expect.book_id, &proof.account_code);

    let tag_h = tag_part_hash(
        &proof.tag_salt,
        derived_vid,
        &proof.account_code,
        &proof.unit_code,
        proof.scale,
    );
    let dates_h = dates_part_hash(&proof.dates_salt, proof.from, proof.until);
    let net_h = net_part_hash(&proof.net_salt, proof.net);
    let (gross_h, debits, credits) = match proof.gross {
        GrossOpening::Hidden(h) => (h, None, None),
        GrossOpening::Opened {
            debits,
            credits,
            salt,
        } => {
            if debits < 0 || credits < 0 {
                return Err(fail(
                    "gross_inconsistent",
                    "gross debits and credits must be non-negative",
                ));
            }
            if debits.checked_sub(credits) != Some(proof.net) {
                return Err(fail(
                    "gross_inconsistent",
                    format!(
                        "gross debits ({debits}) - credits ({credits}) != net ({})",
                        proof.net
                    ),
                ));
            }
            (
                gross_part_hash(&salt, debits, credits),
                Some(debits),
                Some(credits),
            )
        }
    };

    let leaf = leaf_hash(&tag_h, &dates_h, &net_h, &gross_h);
    let Some(tree_root) = root_from_inclusion_with(
        totals_node_hash,
        proof.leaf_index,
        proof.leaf_count,
        &leaf,
        &proof.path,
    ) else {
        return Err(fail(
            "merkle_path",
            "inclusion path shape does not match leaf index and leaf count",
        ));
    };
    let computed_root = totals_root(
        proof.fold_version,
        proof.leaf_count,
        &proof.unit_table_digest,
        &tree_root,
    );
    if computed_root != expect.expected_totals_root {
        return Err(fail(
            "root_mismatch",
            "recomputed totals root does not match the signed checkpoint totals_index_root",
        ));
    }

    let day_over = check_day_over(
        expect.day,
        expect.utc_offset_seconds,
        expect.tick_instant_ns,
    );
    if let DayOverStatus::NotShown { ref message, .. } = day_over {
        return Err(fail("day_not_over", message.clone()));
    }

    Ok(VerifiedTotalsBalance {
        account_code: proof.account_code,
        account_vid: derived_vid,
        unit_code: proof.unit_code,
        scale: proof.scale,
        day: expect.day,
        from: proof.from,
        until: proof.until,
        net: proof.net,
        debits,
        credits,
        fold_version: proof.fold_version,
        leaf_count: proof.leaf_count,
        leaf_index: proof.leaf_index,
        unit_table_digest: proof.unit_table_digest,
        totals_root: computed_root,
        through_seq: expect.expected_through_seq,
        index_derivation: TotalsIndexDerivation::Signed {
            by: expect.signed_by.clone(),
        },
        day_over,
        after_seq_notice: format!(
            "entries recorded after sequence {} are not included",
            expect.expected_through_seq
        ),
    })
}

/// One `(account_code, unit_code)` series for independent full-prefix
/// recomputation by a witness holding the complete prefix and `K_c`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecomputeSeries {
    pub account_code: String,
    pub unit_code: String,
    /// Per-day `(day, day_debits, day_credits)` already lifted to `unit_scales[unit_code]`.
    pub daily_activity: BTreeMap<i32, (i128, i128)>,
}

/// Recompute the complete totals index root independently from the unit table,
/// series inputs, and per-checkpoint key `K_c`, catching dropped entries and
/// duplicate account/unit leaves.
pub fn recompute_totals_root(
    k_c: &[u8; 32],
    book_id: &[u8; 16],
    fold_version: u16,
    unit_scales: &BTreeMap<String, u8>,
    series: &[RecomputeSeries],
) -> Result<(Digest, u64), TotalsError> {
    if fold_version != TOTALS_FOLD_VERSION {
        return Err(fail("fold_version", "unsupported fold version"));
    }
    let mut seen_pairs: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut leaf_hashes: Vec<Digest> = Vec::new();

    for s in series {
        if !seen_pairs.insert((s.account_code.as_str(), s.unit_code.as_str())) {
            return Err(fail(
                "duplicate_account_leaf",
                format!(
                    "duplicate totals series for account `{}` unit `{}`",
                    s.account_code, s.unit_code
                ),
            ));
        }
        let Some(&scale) = unit_scales.get(&s.unit_code) else {
            return Err(fail(
                "unit_mismatch",
                format!("unit `{}` missing from unit table", s.unit_code),
            ));
        };
        let vid = account_vid(book_id, &s.account_code);
        let tag_salt = derive_salt(k_c, SALT_KIND_TAG, vid, &s.unit_code, 0);
        let tag_h = tag_part_hash(&tag_salt, vid, &s.account_code, &s.unit_code, scale);

        let days: Vec<i32> = s.daily_activity.keys().copied().collect();
        let mut emit =
            |from: i32, until: i32, debits: i128, credits: i128| -> Result<(), TotalsError> {
                if debits < 0 || credits < 0 {
                    return Err(fail("gross_inconsistent", "negative debits or credits"));
                }
                let net = debits
                    .checked_sub(credits)
                    .ok_or_else(|| fail("gross_inconsistent", "net balance overflow"))?;
                let ds = derive_salt(k_c, SALT_KIND_DATES, vid, &s.unit_code, from);
                let ns = derive_salt(k_c, SALT_KIND_NET, vid, &s.unit_code, from);
                let gs = derive_salt(k_c, SALT_KIND_GROSS, vid, &s.unit_code, from);
                let lh = leaf_hash(
                    &tag_h,
                    &dates_part_hash(&ds, from, until),
                    &net_part_hash(&ns, net),
                    &gross_part_hash(&gs, debits, credits),
                );
                leaf_hashes.push(lh);
                Ok(())
            };

        if days.is_empty() {
            emit(i32::MIN, i32::MAX, 0, 0)?;
        } else {
            if days[0] > i32::MIN {
                emit(i32::MIN, days[0], 0, 0)?;
            }
            let mut cum_d = 0i128;
            let mut cum_c = 0i128;
            for (idx, &d) in days.iter().enumerate() {
                let (dd, dc) = s.daily_activity[&d];
                if dd < 0 || dc < 0 {
                    return Err(fail("gross_inconsistent", "negative daily debits/credits"));
                }
                cum_d = cum_d
                    .checked_add(dd)
                    .ok_or_else(|| fail("gross_inconsistent", "debit overflow"))?;
                cum_c = cum_c
                    .checked_add(dc)
                    .ok_or_else(|| fail("gross_inconsistent", "credit overflow"))?;
                let until = if idx + 1 < days.len() {
                    days[idx + 1]
                } else {
                    i32::MAX
                };
                emit(d, until, cum_d, cum_c)?;
            }
        }
    }

    leaf_hashes.sort_unstable();
    let leaf_count = leaf_hashes.len() as u64;
    let tree_root = if leaf_hashes.is_empty() {
        [0u8; 32]
    } else {
        root_of_with(totals_node_hash, &leaf_hashes)
    };
    let units_digest = unit_table_digest(unit_scales);
    Ok((
        totals_root(fold_version, leaf_count, &units_digest, &tree_root),
        leaf_count,
    ))
}

/// Recipient expectation when verifying a self-contained totals-only bundle
/// (`fa:totals-bundle:v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotalsBundleExpectation {
    pub account_code: String,
    pub unit_code: String,
    pub day: i32,
    pub utc_offset_seconds: Option<i32>,
}

/// Verified result of a self-contained totals-only bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTotalsBundle {
    pub checkpoint: SignedCheckpoint,
    pub balance: VerifiedTotalsBalance,
    pub manifest: String,
}

fn extract_time_tick_ns(
    payload: &[u8],
    proposal_len: usize,
    envelope: &LeafEnvelope,
) -> Result<u64, TotalsError> {
    if envelope.kind != KIND_ENTRY || envelope.class != 19 {
        return Err(fail(
            "time_evidence",
            "bundle time evidence record must be a TimeControl (class 19) entry",
        ));
    }
    if proposal_len > payload.len() {
        return Err(fail(
            "time_evidence",
            "time evidence proposal_len exceeds payload length",
        ));
    }
    let proposal = &payload[..proposal_len];
    let mut r = proposal_after_legs(proposal)?;
    if !r.present("entry.control")? {
        return Err(fail(
            "time_evidence",
            "TimeControl entry lacks a control payload",
        ));
    }
    let tag = r.u8("control.tag")?;
    if tag != 4 {
        return Err(fail(
            "time_evidence",
            format!("expected TimeTick control tag 4, got {tag}"),
        ));
    }
    let observed_utc_ns = r.u64("control.observed_utc_ns")?;
    let source = r.u8("control.source")?;
    let monotonic_ok = r.present("control.monotonic_ok")?;
    if source > 4 || (source == 4 && !monotonic_ok) {
        return Err(fail(
            "time_evidence",
            format!("unsupported TimeTick source {source}"),
        ));
    }
    Ok(observed_utc_ns)
}

/// `BLAKE3("fa:totals-bundle:v1" ‖ bundle)`: what a production receipt over a
/// totals-only bundle signs. An evidence bundle's digest has its own domain.
#[must_use]
pub fn totals_bundle_digest(bundle: &[u8]) -> [u8; 32] {
    hash_parts(TOTALS_BUNDLE_FORMAT, &[bundle])
}

/// Verify a self-contained `fa:totals-bundle:v1` bundle against `trusted_keys`
/// and the recipient's requested `(account_code, unit_code, day)`.
pub fn verify_totals_bundle(
    bundle_bytes: &[u8],
    trusted_keys: &[[u8; 32]],
    expect: &TotalsBundleExpectation,
) -> Result<VerifiedTotalsBundle, TotalsError> {
    let mut r = Reader::new(bundle_bytes);
    if r.bytes(64, "totals_bundle.format")? != TOTALS_BUNDLE_FORMAT {
        return Err(fail("format", "unexpected totals bundle format header"));
    }
    let cp_bytes = r.bytes(65_536, "totals_bundle.checkpoint")?;
    let checkpoint =
        verify_checkpoint(cp_bytes, trusted_keys).map_err(|e| fail("checkpoint", e.to_string()))?;
    let Some(expected_totals_root) = checkpoint.totals_index_root else {
        return Err(fail(
            "checkpoint_minor",
            "checkpoint predates the totals index (minor 0); make a new checkpoint first",
        ));
    };

    let tick_instant_ns = if r.present("totals_bundle.time_evidence")? {
        let leaf_index = r.u64("totals_bundle.time.leaf_index")?;
        let env_bytes = r.bytes(16_384, "totals_bundle.time.envelope")?;
        let proposal_len = r.u32("totals_bundle.time.proposal_len")? as usize;
        let entry_bytes = r.bytes(262_144, "totals_bundle.time.entry")?;
        let path_len = r.count(MAX_PROOF_DEPTH, 32, "totals_bundle.time.path")?;
        let mut path = Vec::with_capacity(path_len);
        for _ in 0..path_len {
            path.push(r.fixed("totals_bundle.time.path.node")?);
        }
        let env = LeafEnvelope::decode(env_bytes)?;
        let recomputed_env = envelope_of_entry(
            entry_bytes,
            proposal_len,
            env.commit_seq,
            env.within_commit_ordinal,
        )
        .map_err(|e| fail("time_evidence", format!("entry payload mismatch: {e:?}")))?;
        if recomputed_env != env {
            return Err(fail(
                "time_evidence",
                "time evidence envelope disagrees with authenticated entry payload",
            ));
        }
        if checkpoint.time_evidence_oid != Some(env.record_digest) {
            return Err(fail(
                "time_evidence",
                "time evidence entry digest does not match checkpoint time_evidence_oid",
            ));
        }
        let acc_leaf = acc_leaf_hash(env_bytes);
        let Some(computed_acc_root) = root_from_inclusion(
            leaf_index,
            checkpoint.checkpoint.leaf_count,
            &acc_leaf,
            &path,
        ) else {
            return Err(fail(
                "time_evidence",
                "time evidence accumulator inclusion path is invalid",
            ));
        };
        if computed_acc_root != checkpoint.checkpoint.root {
            return Err(fail(
                "time_evidence",
                "time evidence accumulator inclusion proof does not match checkpoint root",
            ));
        }
        Some(extract_time_tick_ns(entry_bytes, proposal_len, &env)?)
    } else {
        None
    };

    let proof_bytes = r.bytes(65_536, "totals_bundle.proof")?;
    let manifest = std::str::from_utf8(r.bytes(16_384, "totals_bundle.manifest")?)
        .map_err(|_| fail("format", "manifest is not valid UTF-8"))?
        .to_string();
    r.finish("totals bundle")?;

    let balance = verify_totals_proof(
        proof_bytes,
        &TotalsProofExpectation {
            book_id: checkpoint.checkpoint.book_id,
            account_code: expect.account_code.clone(),
            unit_code: expect.unit_code.clone(),
            day: expect.day,
            expected_totals_root,
            expected_through_seq: checkpoint.checkpoint.through_seq,
            signed_by: checkpoint.signed_by.clone(),
            utc_offset_seconds: expect.utc_offset_seconds,
            tick_instant_ns,
        },
    )?;

    Ok(VerifiedTotalsBundle {
        checkpoint,
        balance,
        manifest,
    })
}
