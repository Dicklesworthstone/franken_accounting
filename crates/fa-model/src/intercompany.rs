//! Atomic native intercompany declarations (plan §12.3).
//!
//! A declaration names both reciprocal legs of one immutable entry. Accounts,
//! entities, signs and amounts remain in those legs and are approval-bound by
//! the proposal digest. The kernel claims each key with the complete entry.

use std::collections::BTreeSet;

use crate::limits::{MAX_EXTENSION_BYTES, MAX_IDEMPOTENCY_KEY_BYTES, MAX_LEGS_PER_ENTRY};
use crate::{DecodeError, EntryClass, EntryError, EntryOrigin, EntryPayload, Reader, Writer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyPair {
    /// Book-wide identity of this economic pair. Exact reversals retain it;
    /// another original posting may never reuse it.
    pub pair_key: String,
    /// Ascending leg ordinals, independent of debit/credit parity.
    pub left_leg: u16,
    pub right_leg: u16,
    /// Optional base-unit leg posting an exact FX-matching difference to a
    /// registered `intercompany_difference` account (plan §12.3, FA-INV-13).
    /// `None` for pure base-unit pairs and exact-match FX pairs (v1 wire).
    pub difference_leg: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntercompanyPairs {
    /// Strictly ascending keys; a leg belongs to at most one pair.
    pub pairs: Vec<IntercompanyPair>,
}

fn invalid(why: &'static str) -> EntryError {
    EntryError::Invalid {
        what: "extensions.intercompany_pairs",
        why,
    }
}

impl IntercompanyPairs {
    pub fn validate_shape(&self, leg_count: usize) -> Result<(), EntryError> {
        if self.pairs.is_empty() || self.pairs.len() > MAX_LEGS_PER_ENTRY / 2 {
            return Err(invalid(
                "pairs require 1..=max_legs_per_entry/2 declarations",
            ));
        }
        let mut previous: Option<&str> = None;
        let mut legs = BTreeSet::new();
        for pair in &self.pairs {
            if pair.pair_key.trim().is_empty()
                || pair.pair_key.len() > MAX_IDEMPOTENCY_KEY_BYTES
                || previous.is_some_and(|key| key >= pair.pair_key.as_str())
            {
                return Err(invalid(
                    "pair keys must be nonempty, strictly ascending and within max_idempotency_key_bytes",
                ));
            }
            if pair.left_leg >= pair.right_leg
                || usize::from(pair.right_leg) >= leg_count
                || !legs.insert(pair.left_leg)
                || !legs.insert(pair.right_leg)
            {
                return Err(invalid(
                    "each pair needs two ascending in-range leg ordinals, with no leg reused",
                ));
            }
            if let Some(diff) = pair.difference_leg
                && (usize::from(diff) >= leg_count || !legs.insert(diff))
            {
                return Err(invalid(
                    "difference_leg must be an in-range leg ordinal distinct from all paired legs",
                ));
            }
            previous = Some(&pair.pair_key);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, EntryError> {
        self.validate_shape(MAX_LEGS_PER_ENTRY)?;
        let has_difference = self.pairs.iter().any(|p| p.difference_leg.is_some());
        let mut writer = Writer::new();
        if has_difference {
            writer.u16(2).list(&self.pairs, |writer, pair| {
                writer
                    .str(&pair.pair_key)
                    .u16(pair.left_leg)
                    .u16(pair.right_leg);
                match pair.difference_leg {
                    None => {
                        writer.u8(0);
                    }
                    Some(diff) => {
                        writer.u8(1).u16(diff);
                    }
                }
            });
        } else {
            writer.u16(1).list(&self.pairs, |writer, pair| {
                writer
                    .str(&pair.pair_key)
                    .u16(pair.left_leg)
                    .u16(pair.right_leg);
            });
        }
        let bytes = writer.finish()?;
        if bytes.len() > MAX_EXTENSION_BYTES {
            return Err(invalid("pair declarations exceed max_extension_bytes"));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        if bytes.len() > MAX_EXTENSION_BYTES {
            return Err(reader.invalid("intercompany.version"));
        }
        let version = reader.u16("intercompany.version")?;
        if version != 1 && version != 2 {
            return Err(reader.invalid("intercompany.version"));
        }
        let count = reader.count(MAX_LEGS_PER_ENTRY / 2, "intercompany.pairs")?;
        let mut pairs = Vec::with_capacity(count);
        for _ in 0..count {
            let pair_key = reader
                .str(MAX_IDEMPOTENCY_KEY_BYTES, "intercompany.pair_key")?
                .to_string();
            let left_leg = reader.u16("intercompany.left_leg")?;
            let right_leg = reader.u16("intercompany.right_leg")?;
            let difference_leg = if version == 2 {
                match reader.u8("intercompany.has_difference_leg")? {
                    0 => None,
                    1 => Some(reader.u16("intercompany.difference_leg")?),
                    _ => return Err(reader.invalid("intercompany.has_difference_leg")),
                }
            } else {
                None
            };
            pairs.push(IntercompanyPair {
                pair_key,
                left_leg,
                right_leg,
                difference_leg,
            });
        }
        reader.finish()?;
        if version == 2 && pairs.iter().all(|p| p.difference_leg.is_none()) {
            return Err(Reader::new(bytes).invalid("intercompany.version"));
        }
        let decoded = Self { pairs };
        decoded
            .validate_shape(MAX_LEGS_PER_ENTRY)
            .map_err(|_| Reader::new(bytes).invalid("intercompany.pairs"))?;
        Ok(decoded)
    }
}

pub(crate) fn validate_entry(entry: &EntryPayload) -> Result<(), EntryError> {
    let Some((_, bytes)) = entry
        .extensions
        .iter()
        .find(|(tag, _)| *tag == crate::entry::INTERCOMPANY_PAIRS_EXTENSION)
    else {
        return Ok(());
    };
    if entry.schema_minor < crate::entry::INTERCOMPANY_PAIRS_SCHEMA_MINOR
        || !matches!(
            entry.class,
            EntryClass::ORIGINAL | EntryClass::ADJUSTING | EntryClass::REVERSAL
        )
        || (entry.class != EntryClass::REVERSAL
            && !matches!(&entry.origin, EntryOrigin::Intent { .. }))
    {
        return Err(invalid(
            "requires an Original/Adjusting Intent or its exact Reversal at schema minor 12 or later",
        ));
    }
    IntercompanyPairs::decode(bytes)?.validate_shape(entry.legs.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(key: &str, left_leg: u16, right_leg: u16) -> IntercompanyPair {
        IntercompanyPair {
            pair_key: key.into(),
            left_leg,
            right_leg,
            difference_leg: None,
        }
    }

    #[test]
    fn canonical_pairs_refuse_duplicate_keys_reused_legs_and_truncation() {
        let valid = IntercompanyPairs {
            pairs: vec![pair("loan-1", 0, 2), pair("loan-2", 1, 3)],
        };
        let bytes = valid.encode().unwrap();
        assert_eq!(&bytes[..2], &1u16.to_le_bytes());
        assert_eq!(IntercompanyPairs::decode(&bytes).unwrap(), valid);
        for end in 0..bytes.len() {
            assert!(IntercompanyPairs::decode(&bytes[..end]).is_err());
        }
        for pairs in [
            vec![],
            vec![pair("loan-1", 0, 2), pair("loan-1", 1, 3)],
            vec![pair("loan-2", 0, 2), pair("loan-1", 1, 3)],
            vec![pair("loan-1", 0, 2), pair("loan-2", 2, 3)],
            vec![pair("loan-1", 2, 0)],
            vec![pair(" ", 0, 1)],
            vec![pair(&"x".repeat(MAX_IDEMPOTENCY_KEY_BYTES + 1), 0, 1)],
        ] {
            assert!(IntercompanyPairs { pairs }.encode().is_err());
        }
        assert!(valid.validate_shape(3).is_err());

        // V2 encoding carries optional difference_leg and refuses reuse or non-canonical v2.
        let with_diff = IntercompanyPairs {
            pairs: vec![
                IntercompanyPair {
                    pair_key: "fx-1".into(),
                    left_leg: 1,
                    right_leg: 2,
                    difference_leg: Some(4),
                },
                pair("fx-2", 5, 6),
            ],
        };
        let v2_bytes = with_diff.encode().unwrap();
        assert_eq!(&v2_bytes[..2], &2u16.to_le_bytes());
        assert_eq!(IntercompanyPairs::decode(&v2_bytes).unwrap(), with_diff);
        for end in 0..v2_bytes.len() {
            assert!(IntercompanyPairs::decode(&v2_bytes[..end]).is_err());
        }
        assert!(with_diff.validate_shape(7).is_ok());
        assert!(with_diff.validate_shape(4).is_err());
        // Overlapping difference_leg is refused.
        assert!(
            IntercompanyPairs {
                pairs: vec![IntercompanyPair {
                    pair_key: "fx-overlap".into(),
                    left_leg: 1,
                    right_leg: 2,
                    difference_leg: Some(1),
                }],
            }
            .encode()
            .is_err()
        );
        // Non-canonical v2 carrying all None difference_leg is refused.
        let mut non_canonical = Writer::new();
        non_canonical.u16(2).list(&[pair("fx-none", 0, 1)], |w, p| {
            w.str(&p.pair_key).u16(p.left_leg).u16(p.right_leg).u8(0);
        });
        assert!(IntercompanyPairs::decode(&non_canonical.finish().unwrap()).is_err());
    }
}
