//! Typed document-number and rule-event claim identities and place actions
//! (bead `fa-r8zg.38`).
//!
//! A numbered document (or `(book, event, rule_name)` rule derivation) owns an
//! ordered sequence of *places* on a book. Each place holds at most one live
//! entry at a time:
//! - `Plain`: claims place 0 once across all principals.
//! - `InAdditionTo { target }`: opens one additional place following `target`'s
//!   place (each place can be followed at most once, by anyone, while live).
//! - `AfterReversal { reversal }`: refills the empty place cleared by
//!   `reversal` (at most once).
//! - `KeepPlace { replaced }`: a replacement preserves the exact same document
//!   identity and occupies the same place.
//! - `UndoReversal { reversal }`: reversing a reversal takes its place back iff
//!   the place is still empty.

use fgdb_types::VId;

use crate::canon::{DecodeError, EncodeError, Reader, Writer};
use crate::{EntryRef, Erasable, EraseError, Id128, SealKey, domain_digest};

/// Canonical format tag for [`DocumentClaimExtension`].
pub const DOCUMENT_CLAIM_FORMAT: &[u8] = b"fa:document-claim:v1";

/// Maximum byte length of a document number or entity code.
pub const MAX_DOCUMENT_FIELD_BYTES: usize = 128;

/// Maximum byte length of a stored `--no-number` or `--allow-duplicate` reason.
pub const MAX_DOCUMENT_REASON_BYTES: usize = 512;

/// Maximum encoded size of a [`DocumentClaimExtension`].
pub const MAX_DOCUMENT_CLAIM_BYTES: usize = 1536;

/// Document family for numbered-document claims (`fa-r8zg.38`). Whoever
/// assigned the number decides what it is unique within: see
/// [`Self::party_counts`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocumentKind {
    /// A sales invoice, numbered by the legal entity that issues it.
    Invoice,
    /// A vendor's bill, numbered by the vendor.
    Bill,
    /// A customer's payment, under the customer's cheque or wire reference.
    Receipt,
    /// A payment to a vendor, numbered by the legal entity that pays.
    Payment,
    /// A credit note to a customer, numbered by the legal entity that issues it.
    CustomerCredit,
    /// A vendor's credit note, numbered by the vendor.
    VendorCredit,
}

impl DocumentKind {
    pub const ALL: [Self; 6] = [
        Self::Invoice,
        Self::Bill,
        Self::Receipt,
        Self::Payment,
        Self::CustomerCredit,
        Self::VendorCredit,
    ];

    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Invoice => 1,
            Self::Bill => 2,
            Self::Receipt => 3,
            Self::Payment => 4,
            Self::CustomerCredit => 5,
            Self::VendorCredit => 6,
        }
    }

    #[must_use]
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.id() == id)
    }

    /// The kind an intent names (`document.kind`), by [`Self::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Invoice => "invoice",
            Self::Bill => "bill",
            Self::Receipt => "receipt",
            Self::Payment => "payment",
            Self::CustomerCredit => "customer_credit",
            Self::VendorCredit => "vendor_credit",
        }
    }

    /// Whether the counterparty (`party`) is part of the canonical document
    /// identity: it is when the number is the counterparty's own, as on
    /// bills, receipts and vendor credits. Invoices, payments and customer
    /// credits carry a number of the book's own legal entity, so one number
    /// for two customers is one number used twice (`fa-r8zg.38` item 1).
    #[must_use]
    pub const fn party_counts(self) -> bool {
        matches!(self, Self::Bill | Self::Receipt | Self::VendorCredit)
    }
}

/// The spaces of a document number. The number's digest is stored, so this is
/// a list of its own: `char::is_whitespace` follows the Unicode version of
/// the compiler, and one changed character would lose every number that has it.
const fn is_number_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// The first character of a document number that nobody can see: a control
/// character, a zero-width or direction mark, a filler, a variation selector
/// or a tag. A number copied from a PDF or a web page may carry one, and
/// would then differ from the same number without it, with nothing to show
/// why.
#[must_use]
pub fn unseen_in_number(raw: &str) -> Option<char> {
    raw.chars().find(|&ch| {
        !is_number_space(ch)
            && matches!(
                ch,
                '\0'..='\u{1f}'
                    | '\u{7f}'..='\u{9f}'
                    | '\u{ad}'
                    | '\u{34f}'
                    | '\u{61c}'
                    | '\u{115f}'..='\u{1160}'
                    | '\u{17b4}'..='\u{17b5}'
                    | '\u{180b}'..='\u{180f}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{3164}'
                    | '\u{fe00}'..='\u{fe0f}'
                    | '\u{feff}'
                    | '\u{ffa0}'
                    | '\u{fff0}'..='\u{fffb}'
                    | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

/// Whether a stored text is nothing but [`is_number_space`]: whether a claim
/// decodes must not follow the compiler's Unicode version either.
#[must_use]
pub fn is_blank(text: &str) -> bool {
    text.chars().all(is_number_space)
}

/// Normalize a document number per `fa-r8zg.38` item 1: drop leading and
/// trailing spaces ([`is_number_space`]), collapse inner runs of them to a
/// single one, and fold ASCII lowercase to uppercase. Punctuation such as
/// hyphens (`B-77` vs `B77`) is preserved.
#[must_use]
pub fn normalize_document_number(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut space_before = false;
    for ch in raw.chars() {
        if is_number_space(ch) {
            space_before = !out.is_empty();
        } else {
            if space_before {
                out.push(' ');
                space_before = false;
            }
            out.push(ch.to_ascii_uppercase());
        }
    }
    out
}

/// Typed identity of a document or rule derivation (`fa-r8zg.38`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DocumentIdentity {
    /// A numbered commercial document (invoice, bill, receipt, payment, memo).
    /// `raw_number` stores the exact caller-typed string; canonical comparison
    /// uses [`normalize_document_number`].
    Numbered {
        kind: DocumentKind,
        /// Resolved legal entity code (when the book declares entities),
        /// exactly as the book declares it.
        legal_entity: Option<String>,
        /// The party dimension value its legs carry (`party_value_vid`);
        /// part of the canonical identity iff `kind.party_counts()`.
        party: Option<VId>,
        raw_number: String,
    },
    /// A Canon rule derivation from one REA event (`event_vid`) under one
    /// rule name (`rule_name_vid`), whichever version of the rule ran. The
    /// address stands for the name, which a confined preparer may not read.
    RuleDerivation { event: VId, rule: VId },
    /// An explicitly unnumbered document carrying a stored `--no-number <reason>`.
    /// The reason is sealed like every free text of an entry (plan §8.5).
    Unnumbered {
        kind: DocumentKind,
        legal_entity: Option<String>,
        party: Option<VId>,
        reason: Erasable<String>,
    },
    /// An entry that names no document. The extension then exists only to
    /// store why a possible duplicate was allowed.
    Undeclared,
}

impl DocumentIdentity {
    /// Whether this identity owns a claim vertex and place sequence.
    #[must_use]
    pub const fn has_claim_place(&self) -> bool {
        matches!(self, Self::Numbered { .. } | Self::RuleDerivation { .. })
    }

    /// Canonical key digest binding `(book_id, identity)` for claim lookup and
    /// cross-entry equality, or `None` for an identity without a place. Only
    /// the document number is normalized: an entity code is the book's own
    /// registered name and compares exactly.
    #[must_use]
    pub fn identity_digest(&self, book_id: Id128) -> Option<[u8; 32]> {
        match self {
            Self::Numbered {
                kind,
                legal_entity,
                party,
                raw_number,
            } => {
                let norm_num = normalize_document_number(raw_number);
                if norm_num.is_empty() {
                    return None;
                }
                let party_bytes = if kind.party_counts() {
                    party.map_or(0u128, |p| p.0).to_le_bytes()
                } else {
                    0u128.to_le_bytes()
                };
                let kind_byte = [kind.id()];
                let present = [
                    u8::from(legal_entity.is_some()),
                    u8::from(kind.party_counts() && party.is_some()),
                ];
                Some(domain_digest(
                    b"fa:document-identity:numbered:v1",
                    &[
                        &book_id.0,
                        &kind_byte,
                        &present,
                        legal_entity.as_deref().unwrap_or_default().as_bytes(),
                        &party_bytes,
                        norm_num.as_bytes(),
                    ],
                ))
            }
            Self::RuleDerivation { event, rule } => Some(domain_digest(
                b"fa:document-identity:rule:v1",
                &[&book_id.0, &event.0.to_le_bytes(), &rule.0.to_le_bytes()],
            )),
            Self::Unnumbered { .. } | Self::Undeclared => None,
        }
    }

    /// How a person names this document: `bill B-77`, `this rule's entry for
    /// event <vid>`. The party, the entity and the rule's name are left to
    /// whoever may read them.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Numbered {
                kind, raw_number, ..
            } => format!("{} {}", kind.name().replace('_', " "), raw_number.trim()),
            Self::RuleDerivation { event, .. } => {
                format!("this rule's entry for event {:032x}", event.0)
            }
            Self::Unnumbered { kind, .. } => {
                format!("{} without a number", kind.name().replace('_', " "))
            }
            Self::Undeclared => "no document".to_string(),
        }
    }

    /// Deterministic claim vertex id for this identity on `book_id`, or `None`
    /// for an identity without a place.
    #[must_use]
    pub fn claim_vertex_vid(&self, book_id: Id128) -> Option<VId> {
        let id_digest = self.identity_digest(book_id)?;
        let vid_hash = domain_digest(b"fa:vid:document-claim:v1", &[&book_id.0, &id_digest]);
        let mut low = [0u8; 16];
        low.copy_from_slice(&vid_hash[..16]);
        Some(VId(u128::from_le_bytes(low)))
    }

    /// Whether two identities name the exact same canonical claim on `book_id`.
    #[must_use]
    pub fn same_claim(&self, other: &Self, book_id: Id128) -> bool {
        match (
            self.identity_digest(book_id),
            other.identity_digest(book_id),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    fn validate(&self) -> bool {
        match self {
            Self::Numbered {
                legal_entity,
                raw_number,
                ..
            } => {
                if raw_number.len() > MAX_DOCUMENT_FIELD_BYTES
                    || normalize_document_number(raw_number).is_empty()
                    || unseen_in_number(raw_number).is_some()
                {
                    return false;
                }
                if let Some(ent) = legal_entity
                    && (ent.len() > MAX_DOCUMENT_FIELD_BYTES || is_blank(ent))
                {
                    return false;
                }
                true
            }
            Self::Unnumbered {
                legal_entity,
                reason,
                ..
            } => {
                if !reason.fits(MAX_DOCUMENT_REASON_BYTES) {
                    return false;
                }
                if let Some(ent) = legal_entity
                    && (ent.len() > MAX_DOCUMENT_FIELD_BYTES || is_blank(ent))
                {
                    return false;
                }
                true
            }
            Self::RuleDerivation { .. } | Self::Undeclared => true,
        }
    }
}

/// Place-law action declared on a document-claiming entry (`fa-r8zg.38` item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocumentPlaceAction {
    /// Claim place 0 (fails if place 0 already exists).
    Plain,
    /// Open one new place following `target`'s place (`--in-addition-to <entry>`).
    InAdditionTo { target: EntryRef },
    /// Refill the empty place cleared by `reversal` (`--after-reversal <rev>`).
    AfterReversal { reversal: EntryRef },
    /// Keep the exact place of `replaced` (`fa replace`).
    KeepPlace { replaced: EntryRef },
    /// Reclaim the empty place cleared by `reversal` when undoing a reversal.
    UndoReversal { reversal: EntryRef },
}

impl DocumentPlaceAction {
    /// How a command names this place: the intent field and its entry. `None`
    /// for a place no command names.
    #[must_use]
    pub const fn named(self) -> Option<(&'static str, VId)> {
        match self {
            Self::InAdditionTo { target } => Some(("in_addition_to", target.vid)),
            Self::AfterReversal { reversal } => Some(("after_reversal", reversal.vid)),
            Self::Plain | Self::KeepPlace { .. } | Self::UndoReversal { .. } => None,
        }
    }
}

/// The default idempotency key of a command that names a place
/// ([`DocumentPlaceAction::named`]), from the key the same command has
/// without one: naming an entry makes another request, and repeating the
/// command finds its own entry again.
#[must_use]
pub fn placed_document_key(base: &[u8], place: &str, named: VId) -> [u8; 32] {
    domain_digest(
        b"fa:placed-document-key:v1",
        &[base, place.as_bytes(), &named.0.to_le_bytes()],
    )
}

/// Extension 48 payload (`fa:document-claim:v1`) stored on entries that carry
/// a document identity, place action, or stored `--allow-duplicate` reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentClaimExtension {
    pub identity: DocumentIdentity,
    pub action: DocumentPlaceAction,
    /// Stored `--allow-duplicate <reason>` (general warning acknowledgment;
    /// never opens or fills a place), sealed like every free text of an entry.
    pub duplicate_reason: Option<Erasable<String>>,
}

impl DocumentClaimExtension {
    /// Whether every reason given says something. Its text is sealed, so
    /// [`Self::decode`] cannot tell: a writer that holds the key asks here.
    pub fn reasons_say_something(&self, key: &SealKey) -> Result<bool, EraseError> {
        let no_number = match &self.identity {
            DocumentIdentity::Unnumbered { reason, .. } => Some(reason),
            _ => None,
        };
        for reason in no_number.into_iter().chain(&self.duplicate_reason) {
            if is_blank(&reason.open(key, MAX_DOCUMENT_REASON_BYTES)?) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn validate(&self) -> bool {
        if !self.identity.validate() {
            return false;
        }
        if let Some(reason) = &self.duplicate_reason
            && !reason.fits(MAX_DOCUMENT_REASON_BYTES)
        {
            return false;
        }
        if !self.identity.has_claim_place() && !matches!(self.action, DocumentPlaceAction::Plain) {
            return false;
        }
        // Without a document the extension says one thing or nothing at all.
        self.identity != DocumentIdentity::Undeclared || self.duplicate_reason.is_some()
    }

    /// The canonical bytes. [`Self::decode`] is the one judge of a claim, and
    /// `ProposedEntry::set_document_claim` decodes what it is about to store.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        self.write(|w, reason| reason.encode(w))
    }

    /// The claim with each reason written by `text`: sealed in the canonical
    /// bytes, opened when a repeated request is compared with the recorded one.
    pub(crate) fn write(
        &self,
        mut text: impl FnMut(&mut Writer, &Erasable<String>),
    ) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.bytes(DOCUMENT_CLAIM_FORMAT);
        match &self.identity {
            DocumentIdentity::Numbered {
                kind,
                legal_entity,
                party,
                raw_number,
            } => {
                w.u8(1)
                    .u8(kind.id())
                    .opt(legal_entity.as_ref(), |w, s| {
                        w.str(s);
                    })
                    .opt(party.as_ref(), |w, p| {
                        w.u128(p.0);
                    })
                    .str(raw_number);
            }
            DocumentIdentity::RuleDerivation { event, rule } => {
                w.u8(2).u128(event.0).u128(rule.0);
            }
            DocumentIdentity::Unnumbered {
                kind,
                legal_entity,
                party,
                reason,
            } => {
                w.u8(3)
                    .u8(kind.id())
                    .opt(legal_entity.as_ref(), |w, s| {
                        w.str(s);
                    })
                    .opt(party.as_ref(), |w, p| {
                        w.u128(p.0);
                    });
                text(&mut w, reason);
            }
            DocumentIdentity::Undeclared => {
                w.u8(4);
            }
        }
        match self.action {
            DocumentPlaceAction::Plain => {
                w.u8(1);
            }
            DocumentPlaceAction::InAdditionTo { target } => {
                w.u8(2);
                target.encode(&mut w);
            }
            DocumentPlaceAction::AfterReversal { reversal } => {
                w.u8(3);
                reversal.encode(&mut w);
            }
            DocumentPlaceAction::KeepPlace { replaced } => {
                w.u8(4);
                replaced.encode(&mut w);
            }
            DocumentPlaceAction::UndoReversal { reversal } => {
                w.u8(5);
                reversal.encode(&mut w);
            }
        }
        w.opt(self.duplicate_reason.as_ref(), text);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        if bytes.len() > MAX_DOCUMENT_CLAIM_BYTES
            || r.bytes(64, "document_claim.format")? != DOCUMENT_CLAIM_FORMAT
        {
            return Err(r.invalid("document_claim.format"));
        }
        let identity = match r.u8("document_claim.identity_tag")? {
            1 => {
                let kind = DocumentKind::from_id(r.u8("document_claim.kind")?)
                    .ok_or_else(|| r.invalid("document_claim.kind"))?;
                let legal_entity = r.opt("document_claim.entity", |r| {
                    Ok(
                        r.str(MAX_DOCUMENT_FIELD_BYTES, "document_claim.entity.val")?
                            .to_string(),
                    )
                })?;
                let party = r.opt("document_claim.party", |r| {
                    Ok(VId(r.u128("document_claim.party.vid")?))
                })?;
                let raw_number = r
                    .str(MAX_DOCUMENT_FIELD_BYTES, "document_claim.number")?
                    .to_string();
                DocumentIdentity::Numbered {
                    kind,
                    legal_entity,
                    party,
                    raw_number,
                }
            }
            2 => DocumentIdentity::RuleDerivation {
                event: VId(r.u128("document_claim.event")?),
                rule: VId(r.u128("document_claim.rule")?),
            },
            3 => {
                let kind = DocumentKind::from_id(r.u8("document_claim.kind")?)
                    .ok_or_else(|| r.invalid("document_claim.kind"))?;
                let legal_entity = r.opt("document_claim.entity", |r| {
                    Ok(
                        r.str(MAX_DOCUMENT_FIELD_BYTES, "document_claim.entity.val")?
                            .to_string(),
                    )
                })?;
                let party = r.opt("document_claim.party", |r| {
                    Ok(VId(r.u128("document_claim.party.vid")?))
                })?;
                let reason = Erasable::decode(&mut r, MAX_DOCUMENT_REASON_BYTES)?;
                DocumentIdentity::Unnumbered {
                    kind,
                    legal_entity,
                    party,
                    reason,
                }
            }
            4 => DocumentIdentity::Undeclared,
            _ => return Err(r.invalid("document_claim.identity_tag")),
        };
        let action = match r.u8("document_claim.action_tag")? {
            1 => DocumentPlaceAction::Plain,
            2 => DocumentPlaceAction::InAdditionTo {
                target: EntryRef::decode(&mut r)?,
            },
            3 => DocumentPlaceAction::AfterReversal {
                reversal: EntryRef::decode(&mut r)?,
            },
            4 => DocumentPlaceAction::KeepPlace {
                replaced: EntryRef::decode(&mut r)?,
            },
            5 => DocumentPlaceAction::UndoReversal {
                reversal: EntryRef::decode(&mut r)?,
            },
            _ => return Err(r.invalid("document_claim.action_tag")),
        };
        let duplicate_reason = r.opt("document_claim.duplicate_reason", |r| {
            Erasable::decode(r, MAX_DOCUMENT_REASON_BYTES)
        })?;
        let ext = Self {
            identity,
            action,
            duplicate_reason,
        };
        if !ext.validate() {
            return Err(r.invalid("document_claim.invalid"));
        }
        r.finish()?;
        Ok(ext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: SealKey = SealKey([7; 32]);

    fn sealed(text: &str) -> Erasable<String> {
        Erasable::seal(&text.to_string(), None, &KEY, [1; 32], [2; 24])
    }

    #[test]
    fn number_normalization_folds_case_and_whitespace_but_keeps_punctuation() {
        assert_eq!(normalize_document_number("  b-77  "), "B-77");
        assert_eq!(normalize_document_number("B-77"), "B-77");
        assert_eq!(normalize_document_number("b   77"), "B 77");
        assert!(
            crate::entry::KNOWN_EXTENSION_TAGS.contains(&crate::entry::ASSET_DISPOSAL_EXTENSION)
        );
        assert!(
            crate::entry::KNOWN_EXTENSION_TAGS.contains(&crate::entry::ASSET_IMPAIRMENT_EXTENSION)
        );
        assert!(
            crate::entry::KNOWN_EXTENSION_TAGS.contains(&crate::entry::DOCUMENT_CLAIM_EXTENSION)
        );
        assert_ne!(
            normalize_document_number("B-77"),
            normalize_document_number("B77")
        );
        assert_eq!(normalize_document_number(" \u{a0}\t "), "");
    }

    /// The spaces are the 25 characters that Unicode gave White_Space when
    /// this format was fixed. A compiler that knows others must not move a
    /// stored number.
    #[test]
    fn the_spaces_of_a_number_are_a_fixed_list_and_what_cannot_be_seen_is_refused() {
        let spaces: Vec<char> = ('\0'..=char::MAX)
            .filter(|&ch| is_number_space(ch))
            .collect();
        assert_eq!(spaces.len(), 25);
        for space in spaces {
            assert_eq!(
                normalize_document_number(&format!("{space}b{space}{space}7{space}")),
                "B 7",
                "{space:?}"
            );
            assert_eq!(unseen_in_number(&format!("B{space}7")), None, "{space:?}");
        }
        let numbered = |number: &str| DocumentIdentity::Numbered {
            kind: DocumentKind::Invoice,
            legal_entity: None,
            party: None,
            raw_number: number.into(),
        };
        for unseen in [
            '\0',
            '\u{1b}',
            '\u{7f}',
            '\u{ad}',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0020}',
        ] {
            let number = format!("INV-7{unseen}");
            assert_eq!(unseen_in_number(&number), Some(unseen), "{unseen:?}");
            assert!(!numbered(&number).validate(), "{unseen:?}");
        }
        for seen in [
            "INV-7",
            "Nº 7/2026",
            "請求書 12",
            "ФАКТУРА-3",
            "A\u{2011}7",
            "№ 5",
        ] {
            assert_eq!(unseen_in_number(seen), None, "{seen}");
            assert!(numbered(seen).validate(), "{seen}");
        }
    }

    /// A purchase that names its bill or its due date is still an ordinary
    /// source. A tag added later computes something until it is listed here.
    #[test]
    fn naming_a_document_does_not_make_an_entry_compute_anything() {
        assert_eq!(crate::entry::DESCRIPTIVE_EXTENSIONS, [6, 32, 33, 48]);
        for tag in crate::entry::DESCRIPTIVE_EXTENSIONS {
            assert!(crate::entry::KNOWN_EXTENSION_TAGS.contains(&tag), "{tag}");
        }
    }

    #[test]
    fn what_makes_two_documents_the_same_document() {
        let book = Id128([7; 16]);
        let id =
            |kind, entity: Option<&str>, party: u128, number: &str| DocumentIdentity::Numbered {
                kind,
                legal_entity: entity.map(str::to_string),
                party: Some(VId(party)),
                raw_number: number.into(),
            };
        // The party counts exactly when the number is the party's own.
        for (kind, party_counts) in [
            (DocumentKind::Invoice, false),
            (DocumentKind::Bill, true),
            (DocumentKind::Receipt, true),
            (DocumentKind::Payment, false),
            (DocumentKind::CustomerCredit, false),
            (DocumentKind::VendorCredit, true),
        ] {
            assert_eq!(kind.party_counts(), party_counts, "{kind:?}");
            assert_eq!(DocumentKind::from_id(kind.id()), Some(kind));
            assert_eq!(DocumentKind::from_name(kind.name()), Some(kind));
            let one = id(kind, Some("ACME"), 1, "N-7");
            assert!(
                one.same_claim(&id(kind, Some("ACME"), 1, "  n-7 "), book),
                "{kind:?}: spaces and letter case do not make another number"
            );
            assert_eq!(
                one.same_claim(&id(kind, Some("ACME"), 2, "N-7"), book),
                !party_counts,
                "{kind:?}: the same number for another party"
            );
            for other in [
                id(kind, Some("ACME"), 1, "N7"),
                // Two registered entity codes are two entities, whatever
                // their letter case, and naming one differs from none.
                id(kind, Some("acme"), 1, "N-7"),
                id(kind, None, 1, "N-7"),
            ] {
                assert!(!one.same_claim(&other, book), "{kind:?}: {other:?}");
            }
            assert!(
                one.identity_digest(book) != one.identity_digest(Id128([8; 16])),
                "{kind:?}: each book has its own numbers"
            );
        }
        for (at, a) in DocumentKind::ALL.into_iter().enumerate() {
            for b in DocumentKind::ALL.into_iter().skip(at + 1) {
                assert!(!id(a, None, 1, "N-7").same_claim(&id(b, None, 1, "N-7"), book));
            }
        }
        let rule = |event: u128, name: &str| DocumentIdentity::RuleDerivation {
            event: VId(event),
            rule: crate::rule_name_vid(book, name),
        };
        assert!(rule(9, "sale").same_claim(&rule(9, "sale"), book));
        assert!(!rule(9, "sale").same_claim(&rule(8, "sale"), book));
        assert!(!rule(9, "sale").same_claim(&rule(9, "Sale"), book));
        // Without a number there is no place to hold.
        let unnumbered = DocumentIdentity::Unnumbered {
            kind: DocumentKind::Bill,
            legal_entity: None,
            party: Some(VId(1)),
            reason: sealed("a parking ticket"),
        };
        for none in [unnumbered, DocumentIdentity::Undeclared] {
            assert!(!none.has_claim_place());
            assert!(!none.same_claim(&none, book));
        }
    }

    #[test]
    fn an_extension_that_says_nothing_or_moves_a_place_it_has_not_is_refused() {
        let target = EntryRef {
            vid: VId(10),
            entry_digest: [0xaa; 32],
        };
        let judged = |identity: DocumentIdentity, action, duplicate_reason: Option<&str>| {
            DocumentClaimExtension::decode(
                &DocumentClaimExtension {
                    identity,
                    action,
                    duplicate_reason: duplicate_reason.map(sealed),
                }
                .encode()
                .expect("encode"),
            )
            .is_ok()
        };
        let plain = DocumentPlaceAction::Plain;
        let follows = DocumentPlaceAction::InAdditionTo { target };
        assert!(judged(
            DocumentIdentity::Undeclared,
            plain,
            Some("a second fee")
        ));
        assert!(!judged(DocumentIdentity::Undeclared, plain, None));
        assert!(!judged(
            DocumentIdentity::Undeclared,
            follows,
            Some("a second fee")
        ));
        let longest = "x".repeat(MAX_DOCUMENT_REASON_BYTES);
        assert!(judged(DocumentIdentity::Undeclared, plain, Some(&longest)));
        assert!(!judged(
            DocumentIdentity::Undeclared,
            plain,
            Some(&format!("{longest}x"))
        ));
        let unnumbered = |reason: &str| DocumentIdentity::Unnumbered {
            kind: DocumentKind::Bill,
            legal_entity: None,
            party: None,
            reason: sealed(reason),
        };
        assert!(judged(unnumbered("a parking ticket"), plain, None));
        assert!(!judged(unnumbered("a parking ticket"), follows, None));

        // Sealed text is read by the holder of its key, and by nobody else.
        let says = |no_number: &str, allowed: Option<&str>, key: &SealKey| {
            DocumentClaimExtension {
                identity: unnumbered(no_number),
                action: plain,
                duplicate_reason: allowed.map(sealed),
            }
            .reasons_say_something(key)
        };
        assert_eq!(says("a parking ticket", None, &KEY), Ok(true));
        assert_eq!(says("a parking ticket", Some("two"), &KEY), Ok(true));
        assert_eq!(says(" \t", None, &KEY), Ok(false));
        assert_eq!(says("a parking ticket", Some("  "), &KEY), Ok(false));
        assert_eq!(
            says("a parking ticket", None, &SealKey([0; 32])),
            Err(EraseError::Sealed)
        );
    }

    /// The longest claim there can be still decodes.
    #[test]
    fn a_claim_with_every_field_at_its_limit_fits() {
        let reason = Erasable::seal(
            &"x".repeat(MAX_DOCUMENT_REASON_BYTES),
            Some(VId(3)),
            &KEY,
            [1; 32],
            [2; 24],
        );
        let claim = DocumentClaimExtension {
            identity: DocumentIdentity::Unnumbered {
                kind: DocumentKind::Bill,
                legal_entity: Some("E".repeat(MAX_DOCUMENT_FIELD_BYTES)),
                party: Some(VId(9)),
                reason: reason.clone(),
            },
            action: DocumentPlaceAction::Plain,
            duplicate_reason: Some(reason),
        };
        let bytes = claim.encode().expect("encode");
        assert!(bytes.len() <= MAX_DOCUMENT_CLAIM_BYTES, "{}", bytes.len());
        assert_eq!(DocumentClaimExtension::decode(&bytes), Ok(claim));
    }

    #[test]
    fn claim_extension_round_trips_every_variant() {
        let target = EntryRef {
            vid: VId(10),
            entry_digest: [0xaa; 32],
        };
        let cases = [
            DocumentClaimExtension {
                identity: DocumentIdentity::Numbered {
                    kind: DocumentKind::Invoice,
                    legal_entity: Some("US".into()),
                    party: Some(VId(5)),
                    raw_number: "INV-42".into(),
                },
                action: DocumentPlaceAction::Plain,
                duplicate_reason: Some(sealed("second monthly retainer")),
            },
            DocumentClaimExtension {
                identity: DocumentIdentity::RuleDerivation {
                    event: VId(0x11),
                    rule: VId(0x12),
                },
                action: DocumentPlaceAction::InAdditionTo { target },
                duplicate_reason: None,
            },
            DocumentClaimExtension {
                identity: DocumentIdentity::Unnumbered {
                    kind: DocumentKind::Bill,
                    legal_entity: None,
                    party: Some(VId(9)),
                    reason: sealed("cash parking receipt with no printed number"),
                },
                action: DocumentPlaceAction::Plain,
                duplicate_reason: None,
            },
            DocumentClaimExtension {
                identity: DocumentIdentity::Undeclared,
                action: DocumentPlaceAction::Plain,
                duplicate_reason: Some(sealed("two equal monthly fees")),
            },
        ];
        for ext in cases {
            let enc = ext.encode().expect("encode");
            let dec = DocumentClaimExtension::decode(&enc).expect("decode");
            assert_eq!(dec, ext);
        }
    }
}
