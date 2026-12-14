//! Journaled Principal records (plan §4.6, §14.3, Appendix A `Principal`, bead fa-651f).
//!
//! A `Principal` is a human, a service, or an agent carrying its declared
//! `program`, `model_family`, and `parent_session` lineage. Every generation
//! encodes canonically (`fa:principal:v1`, no serde) and hashes under its own
//! domain so the journal can store each generation immutably and witness
//! `model_family` inside commit-time SoD transactions.
//!
//! Rules enforced by [`PrincipalRecord::validate`]:
//! - `display_name` is non-empty (trimmed), 1..=256 bytes, and `principal`
//!   must equal `fa_model::principal_vid(&display_name)`;
//! - `Agent` principals MUST declare a non-empty `model_family` (an agent
//!   cannot evade `model_family` SoD by leaving its model family blank);
//! - `Human` principals MUST NOT declare a `model_family`;
//! - `Service` principals may optionally declare a `model_family` (e.g. an
//!   AI-backed service) or omit it;
//! - generations are strictly monotonic (`0, 1, … < MAX_PRINCIPAL_GENERATIONS`)
//!   over an immutable `(book_id, principal, display_name)` identity.

use std::fmt;

use fa_model::{DecodeError, EncodeError, Id128, Reader, Writer, domain_digest, principal_vid};
use fgdb_types::VId;

/// Format version of `fa:principal:v1`.
pub const PRINCIPAL_FORMAT_VERSION: u16 = 1;
/// Domain prefix for `PrincipalRecord::record_digest`.
pub const PRINCIPAL_DIGEST_DOMAIN: &[u8] = b"fa:principal:v1";
/// Maximum number of append-only metadata generations for one principal in a book.
pub const MAX_PRINCIPAL_GENERATIONS: u32 = 64;
/// Maximum byte length of `display_name`, `program`, and `parent_session`.
pub const MAX_PRINCIPAL_TEXT_BYTES: usize = 256;
/// Maximum byte length of `model_family`.
pub const MAX_MODEL_FAMILY_BYTES: usize = 128;

/// Actor class of a journaled Principal (plan §4.6, Appendix A `Principal.kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrincipalKind {
    Human,
    Service,
    Agent,
}

impl PrincipalKind {
    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Service => "service",
            Self::Agent => "agent",
        }
    }

    /// Parse a principal kind name (`human` | `service` | `agent`, case-insensitive).
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "human" => Some(Self::Human),
            "service" => Some(Self::Service),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    /// Wire discriminant (`1` Human, `2` Service, `3` Agent).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Human => 1,
            Self::Service => 2,
            Self::Agent => 3,
        }
    }

    /// Decode a wire discriminant.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Human),
            2 => Some(Self::Service),
            3 => Some(Self::Agent),
            _ => None,
        }
    }
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure for a [`PrincipalRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalError {
    EmptyDisplayName,
    DisplayNameTooLong {
        len: usize,
    },
    PrincipalVidMismatch {
        expected: VId,
        got: VId,
    },
    EmptyOptionalField {
        field: &'static str,
    },
    FieldTooLong {
        field: &'static str,
        len: usize,
        max: usize,
    },
    AgentRequiresModelFamily,
    HumanForbidsModelFamily,
    GenerationLimit {
        limit: u32,
    },
    GenerationMismatch {
        expected: u32,
        got: u32,
    },
    IdentityChanged {
        field: &'static str,
    },
}

impl fmt::Display for PrincipalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDisplayName => write!(f, "principal display_name must be non-empty"),
            Self::DisplayNameTooLong { len } => write!(
                f,
                "principal display_name is {len} bytes (max {MAX_PRINCIPAL_TEXT_BYTES})"
            ),
            Self::PrincipalVidMismatch { expected, got } => write!(
                f,
                "principal VId {:032x} does not match principal_vid(display_name) {:032x}",
                got.0, expected.0
            ),
            Self::EmptyOptionalField { field } => {
                write!(f, "principal `{field}` cannot be empty when supplied")
            }
            Self::FieldTooLong { field, len, max } => {
                write!(f, "principal `{field}` is {len} bytes (max {max})")
            }
            Self::AgentRequiresModelFamily => {
                write!(
                    f,
                    "agent principals must declare a non-empty `model_family`"
                )
            }
            Self::HumanForbidsModelFamily => {
                write!(f, "human principals cannot declare a `model_family`")
            }
            Self::GenerationLimit { limit } => {
                write!(f, "principal generation limit ({limit}) reached")
            }
            Self::GenerationMismatch { expected, got } => write!(
                f,
                "principal generation {got} does not match expected next generation {expected}"
            ),
            Self::IdentityChanged { field } => {
                write!(f, "principal rotation cannot change immutable `{field}`")
            }
        }
    }
}

impl std::error::Error for PrincipalError {}

/// One immutable generation of a book's journaled Principal metadata (plan §4.6, fa-651f).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalRecord {
    pub book_id: Id128,
    pub principal: VId,
    pub kind: PrincipalKind,
    pub display_name: String,
    pub program: Option<String>,
    pub model_family: Option<String>,
    pub parent_session: Option<String>,
    pub generation: u32,
}

impl PrincipalRecord {
    /// Construct a generation-0 (or explicit generation) record deriving
    /// `principal` from `display_name`.
    #[must_use]
    pub fn new(
        book_id: Id128,
        kind: PrincipalKind,
        display_name: impl Into<String>,
        program: Option<String>,
        model_family: Option<String>,
        parent_session: Option<String>,
        generation: u32,
    ) -> Self {
        let display_name = display_name.into();
        let principal = principal_vid(&display_name);
        Self {
            book_id,
            principal,
            kind,
            display_name,
            program,
            model_family,
            parent_session,
            generation,
        }
    }

    /// Validate all structural and policy-level invariants of this record.
    pub fn validate(&self) -> Result<(), PrincipalError> {
        let trimmed = self.display_name.trim();
        if trimmed.is_empty() || trimmed != self.display_name {
            return Err(PrincipalError::EmptyDisplayName);
        }
        if self.display_name.len() > MAX_PRINCIPAL_TEXT_BYTES {
            return Err(PrincipalError::DisplayNameTooLong {
                len: self.display_name.len(),
            });
        }
        let expected = principal_vid(&self.display_name);
        if self.principal != expected {
            return Err(PrincipalError::PrincipalVidMismatch {
                expected,
                got: self.principal,
            });
        }
        if let Some(program) = &self.program {
            validate_opt_field("program", program, MAX_PRINCIPAL_TEXT_BYTES)?;
        }
        if let Some(family) = &self.model_family {
            validate_opt_field("model_family", family, MAX_MODEL_FAMILY_BYTES)?;
        }
        if let Some(session) = &self.parent_session {
            validate_opt_field("parent_session", session, MAX_PRINCIPAL_TEXT_BYTES)?;
        }
        match self.kind {
            PrincipalKind::Agent if self.model_family.is_none() => {
                return Err(PrincipalError::AgentRequiresModelFamily);
            }
            PrincipalKind::Human if self.model_family.is_some() => {
                return Err(PrincipalError::HumanForbidsModelFamily);
            }
            _ => {}
        }
        if self.generation >= MAX_PRINCIPAL_GENERATIONS {
            return Err(PrincipalError::GenerationLimit {
                limit: MAX_PRINCIPAL_GENERATIONS,
            });
        }
        Ok(())
    }

    /// Verify chain continuity against the currently active generation count and
    /// prior record (if any).
    pub fn check(
        &self,
        expected_generation: u32,
        previous: Option<&Self>,
    ) -> Result<(), PrincipalError> {
        self.validate()?;
        if expected_generation >= MAX_PRINCIPAL_GENERATIONS {
            return Err(PrincipalError::GenerationLimit {
                limit: MAX_PRINCIPAL_GENERATIONS,
            });
        }
        if self.generation != expected_generation {
            return Err(PrincipalError::GenerationMismatch {
                expected: expected_generation,
                got: self.generation,
            });
        }
        if let Some(prev) = previous {
            if prev.book_id != self.book_id {
                return Err(PrincipalError::IdentityChanged { field: "book_id" });
            }
            if prev.principal != self.principal {
                return Err(PrincipalError::IdentityChanged { field: "principal" });
            }
            if prev.display_name != self.display_name {
                return Err(PrincipalError::IdentityChanged {
                    field: "display_name",
                });
            }
        }
        Ok(())
    }

    /// Canonical binary encoding (`fa:principal:v1`, version 1).
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        w.u16(PRINCIPAL_FORMAT_VERSION)
            .fixed(&self.book_id.0)
            .u128(self.principal.0)
            .u8(self.kind.tag())
            .str(&self.display_name)
            .opt(self.program.as_ref(), |w, s| {
                w.str(s);
            })
            .opt(self.model_family.as_ref(), |w, s| {
                w.str(s);
            })
            .opt(self.parent_session.as_ref(), |w, s| {
                w.str(s);
            })
            .u32(self.generation);
        w.finish()
    }

    /// Decode a canonical `fa:principal:v1` payload and validate its invariants.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let version = r.u16("principal.version")?;
        if version != PRINCIPAL_FORMAT_VERSION {
            return Err(r.invalid("principal.version"));
        }
        let book_id = Id128(r.fixed("principal.book_id")?);
        let principal = VId(r.u128("principal.vid")?);
        let kind_tag = r.u8("principal.kind")?;
        let kind = PrincipalKind::from_tag(kind_tag)
            .ok_or_else(|| r.bad_tag("principal.kind", kind_tag))?;
        let display_name = r
            .str(MAX_PRINCIPAL_TEXT_BYTES, "principal.display_name")?
            .to_string();
        let program = r.opt("principal.program", |r| {
            Ok(r.str(MAX_PRINCIPAL_TEXT_BYTES, "principal.program")?
                .to_string())
        })?;
        let model_family = r.opt("principal.model_family", |r| {
            Ok(r.str(MAX_MODEL_FAMILY_BYTES, "principal.model_family")?
                .to_string())
        })?;
        let parent_session = r.opt("principal.parent_session", |r| {
            Ok(r.str(MAX_PRINCIPAL_TEXT_BYTES, "principal.parent_session")?
                .to_string())
        })?;
        let generation = r.u32("principal.generation")?;
        let invalid_record = r.invalid("principal.invariants");
        r.finish()?;
        let record = Self {
            book_id,
            principal,
            kind,
            display_name,
            program,
            model_family,
            parent_session,
            generation,
        };
        record.validate().map_err(|_| invalid_record)?;
        Ok(record)
    }

    /// Domain-separated commitment over the canonical bytes:
    /// `BLAKE3("fa:principal:v1" ‖ canonical_bytes)`.
    pub fn record_digest(&self) -> Result<[u8; 32], EncodeError> {
        let bytes = self.canonical_bytes()?;
        Ok(domain_digest(PRINCIPAL_DIGEST_DOMAIN, &[&bytes]))
    }
}

fn validate_opt_field(field: &'static str, value: &str, max: usize) -> Result<(), PrincipalError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return Err(PrincipalError::EmptyOptionalField { field });
    }
    if value.len() > max {
        return Err(PrincipalError::FieldTooLong {
            field,
            len: value.len(),
            max,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOK: Id128 = Id128([0x42; 16]);

    #[test]
    fn principal_record_round_trips_for_human_service_and_agent() {
        let cases = [
            PrincipalRecord::new(BOOK, PrincipalKind::Human, "alice", None, None, None, 0),
            PrincipalRecord::new(
                BOOK,
                PrincipalKind::Service,
                "close-bot",
                Some("fad".into()),
                Some("claude-4".into()),
                Some("sess-01".into()),
                0,
            ),
            PrincipalRecord::new(
                BOOK,
                PrincipalKind::Agent,
                "agent-claude",
                Some("claude-code".into()),
                Some("claude-4".into()),
                Some("root-sess".into()),
                1,
            ),
        ];
        for record in cases {
            record.validate().expect("valid");
            let bytes = record.canonical_bytes().expect("encode");
            let decoded = PrincipalRecord::decode(&bytes).expect("decode");
            assert_eq!(decoded, record);
            assert_eq!(
                decoded.record_digest().unwrap(),
                record.record_digest().unwrap()
            );
        }
    }

    #[test]
    fn principal_record_refuses_missing_agent_family_human_family_and_bad_bytes() {
        let missing_family = PrincipalRecord::new(
            BOOK,
            PrincipalKind::Agent,
            "untagged-agent",
            Some("cli".into()),
            None,
            None,
            0,
        );
        assert_eq!(
            missing_family.validate(),
            Err(PrincipalError::AgentRequiresModelFamily)
        );
        let invalid = missing_family.canonical_bytes().unwrap();
        let error = PrincipalRecord::decode(&invalid).unwrap_err();
        assert_eq!(error.what, "principal.invariants");
        assert_eq!(error.offset, invalid.len());

        let human_family = PrincipalRecord::new(
            BOOK,
            PrincipalKind::Human,
            "bob",
            None,
            Some("gpt-5".into()),
            None,
            0,
        );
        assert_eq!(
            human_family.validate(),
            Err(PrincipalError::HumanForbidsModelFamily)
        );
        let mut invalid = human_family.canonical_bytes().unwrap();
        assert_eq!(
            PrincipalRecord::decode(&invalid).unwrap_err().what,
            "principal.invariants"
        );
        // Check framing before the semantic error, even for an invalid kind/family pair.
        invalid.push(0);
        assert_eq!(
            PrincipalRecord::decode(&invalid).unwrap_err().what,
            "payload"
        );

        let mut bad_vid =
            PrincipalRecord::new(BOOK, PrincipalKind::Human, "carol", None, None, None, 0);
        bad_vid.principal = VId(99);
        assert!(matches!(
            bad_vid.validate(),
            Err(PrincipalError::PrincipalVidMismatch { .. })
        ));

        let valid = PrincipalRecord::new(
            BOOK,
            PrincipalKind::Agent,
            "agent-a",
            None,
            Some("claude-4".into()),
            None,
            0,
        );
        let mut bytes = valid.canonical_bytes().unwrap();
        assert!(PrincipalRecord::decode(&bytes[..bytes.len() - 1]).is_err());
        bytes.push(0);
        assert!(PrincipalRecord::decode(&bytes).is_err());

        // Monotonic generation check.
        let g1 = PrincipalRecord::new(
            BOOK,
            PrincipalKind::Agent,
            "agent-a",
            None,
            Some("gpt-5".into()),
            None,
            1,
        );
        assert!(g1.check(1, Some(&valid)).is_ok());
        assert_eq!(
            g1.check(0, Some(&valid)),
            Err(PrincipalError::GenerationMismatch {
                expected: 0,
                got: 1
            })
        );
    }
}
