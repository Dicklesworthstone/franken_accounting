//! Typed denials: the lawful "no" of the laws layer.
//!
//! A [`Denial`] carries everything the kernel's refusal envelope needs —
//! the catalog code, the exit class, what failed, the policy row or clause
//! cited, and the exact fix — so the kernel maps it one-to-one and never
//! re-words a policy decision. Codes this crate owns are listed in [`code`];
//! `FA-REF-011`/`012` are the kernel's existing capability/approval-count
//! codes, reused so a client sees one code per failure kind.

use fa_money::UnitId;
use fgdb_types::{CommitSeq, VId};

use crate::capability::Profile;
use crate::op::Op;

/// Refusal codes. The kernel's `refusal::code` module and the reference
/// oracle keep their own copies; tests assert they agree.
pub mod code {
    /// Segregation of duties: self-approval, a duplicate or shared-key approver, an
    /// approver outside the rule's profiles or op, too few Human approvers
    /// of agent-prepared work, or an exclusion this slice cannot decide.
    pub const SOD: &str = "FA-REF-008";
    /// The capability lacks the op, or is not the acting principal's.
    pub const CAPABILITY: &str = "FA-REF-011";
    /// Fewer valid approvals than the matrix cell and the SoD rule require.
    pub const APPROVALS: &str = "FA-REF-012";
    /// An Agent-profile capability tried to write trunk.
    pub const AGENT_TRUNK: &str = "FA-REF-013";
    /// The capability's declared expiry bound has passed at the admission point.
    pub const EXPIRED: &str = "FA-REF-014";
    /// A leg exceeds the capability's amount ceiling for its unit, or names
    /// a unit a ceiling-bearing capability does not bound.
    pub const CEILING: &str = "FA-REF-015";
    /// An `ApprovalRef` binds a digest other than this proposal's.
    pub const APPROVAL_BINDING: &str = "FA-REF-016";
    /// An `ApprovalRef` names no recorded approval of this book.
    pub const UNKNOWN_APPROVAL: &str = "FA-REF-017";
    /// The approval was recorded under a security policy epoch that is no
    /// longer current. (FA-REF-018 is plan Appendix D's "daemon holds the
    /// writer lease"; this code moved off it, review D-I1.)
    pub const STALE_APPROVAL: &str = "FA-REF-022";
    /// A policy activation names policy content this build does not embed,
    /// so it could journal rules the kernel would not enforce.
    pub const UNSUPPORTED_POLICY: &str = "FA-REF-019";
    /// The capability was revoked by a journaled `CapabilityEvent`.
    pub const REVOKED: &str = "FA-REF-023";
}

/// Exit classes (`registries/exit_codes.toml`); `tests/policy.rs` checks them.
pub mod exit {
    pub const USAGE: u8 = 2;
    pub const CONFLICT: u8 = 6;
    pub const SAFETY: u8 = 7;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    /// The capability is held by someone other than the acting principal.
    NotHolder {
        holder: VId,
        principal: VId,
    },
    /// The capability lacks `op`; `what` names the act that needed it.
    MissingOp {
        op: Op,
        what: String,
    },
    /// An Agent-profile capability writes only to its draft (plan §14.4).
    AgentOnTrunk,
    Expired {
        expires_at: CommitSeq,
        at: CommitSeq,
    },
    CeilingExceeded {
        leg: usize,
        unit: UnitId,
        mantissa: i128,
        ceiling: i128,
    },
    /// A ceiling-bearing capability met a unit it does not bound.
    UnboundedUnit {
        leg: usize,
        unit: UnitId,
    },
    SelfApproval {
        rule: String,
        approver: VId,
    },
    DuplicateApprover {
        rule: String,
        approver: VId,
    },
    /// Distinct principal names do not establish independent approval when
    /// the two ever registered the same key, in any generation: `approver`
    /// and `other`, another approver or a preparer the policy excludes.
    SharedSigningKey {
        rule: String,
        approver: VId,
        other: VId,
    },
    /// The approver prepared an entry in the case the approved work belongs
    /// to (the `case_preparer` exclusion).
    CasePreparer {
        rule: String,
        approver: VId,
    },
    /// The approver's authority lineage holds `issuer`, a preparer of the
    /// work or another of its approvers (the `session_lineage` exclusion):
    /// its capability was issued, directly or through earlier issuances,
    /// by a party to the work it approves.
    SharedSessionLineage {
        rule: String,
        approver: VId,
        issuer: VId,
    },
    /// The approver shares a declared AI/model family with the preparer or
    /// another approver of the same work (the `model_family` exclusion,
    /// plan §14.3, fa-651f).
    SharedModelFamily {
        rule: String,
        approver: VId,
        family: String,
    },
    ApproverProfile {
        rule: String,
        approver: VId,
        profile: Profile,
        allowed: Vec<String>,
    },
    ApproverOp {
        rule: String,
        approver: VId,
        recorded: Op,
        required: String,
    },
    HumanApproversRequired {
        rule: String,
        required: u8,
        supplied: usize,
    },
    /// The rule names an exclusion this slice cannot decide (fail closed).
    UnsupportedExclusion {
        rule: String,
        exclusion: String,
    },
    TooFewApprovals {
        rule: String,
        required: u8,
        supplied: usize,
    },
    ApprovalBinding {
        index: usize,
    },
    UnknownApproval {
        index: usize,
        approval: VId,
    },
    StaleApproval {
        index: usize,
        recorded_epoch: u64,
        current_epoch: u64,
    },
    /// The activation names a policy digest other than the one this build
    /// enforces (`Steward::policy_oid`).
    UnsupportedPolicy {
        cited: [u8; 32],
        enforced: [u8; 32],
    },
    /// A caveat (`books`, …) confines the capability elsewhere.
    OutOfScope {
        caveat: &'static str,
        value: String,
    },
    /// A journaled revocation names this capability's commitment.
    Revoked {
        revoked_at: CommitSeq,
    },
}

impl Denial {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotHolder { .. } | Self::MissingOp { .. } | Self::OutOfScope { .. } => {
                code::CAPABILITY
            }
            Self::AgentOnTrunk => code::AGENT_TRUNK,
            Self::Expired { .. } => code::EXPIRED,
            Self::CeilingExceeded { .. } | Self::UnboundedUnit { .. } => code::CEILING,
            Self::SelfApproval { .. }
            | Self::DuplicateApprover { .. }
            | Self::SharedSigningKey { .. }
            | Self::CasePreparer { .. }
            | Self::SharedSessionLineage { .. }
            | Self::SharedModelFamily { .. }
            | Self::ApproverProfile { .. }
            | Self::ApproverOp { .. }
            | Self::HumanApproversRequired { .. }
            | Self::UnsupportedExclusion { .. } => code::SOD,
            Self::TooFewApprovals { .. } => code::APPROVALS,
            Self::ApprovalBinding { .. } => code::APPROVAL_BINDING,
            Self::UnknownApproval { .. } => code::UNKNOWN_APPROVAL,
            Self::StaleApproval { .. } => code::STALE_APPROVAL,
            Self::UnsupportedPolicy { .. } => code::UNSUPPORTED_POLICY,
            Self::Revoked { .. } => code::REVOKED,
        }
    }

    /// A stable machine-readable discriminator, finer than the code (the
    /// SoD oracle differential compares on it).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::NotHolder { .. } => "not_holder",
            Self::MissingOp { .. } => "missing_op",
            Self::AgentOnTrunk => "agent_on_trunk",
            Self::Expired { .. } => "expired",
            Self::CeilingExceeded { .. } => "ceiling",
            Self::UnboundedUnit { .. } => "unbounded_unit",
            Self::SelfApproval { .. } => "self_approval",
            Self::DuplicateApprover { .. } => "duplicate_approver",
            Self::SharedSigningKey { .. } => "shared_signing_key",
            Self::CasePreparer { .. } => "case_preparer",
            Self::SharedSessionLineage { .. } => "session_lineage",
            Self::SharedModelFamily { .. } => "model_family",
            Self::ApproverProfile { .. } => "approver_profile",
            Self::ApproverOp { .. } => "approver_op",
            Self::HumanApproversRequired { .. } => "human_approvers",
            Self::UnsupportedExclusion { .. } => "unsupported_exclusion",
            Self::TooFewApprovals { .. } => "too_few_approvals",
            Self::ApprovalBinding { .. } => "approval_binding",
            Self::UnknownApproval { .. } => "unknown_approval",
            Self::StaleApproval { .. } => "stale_approval",
            Self::UnsupportedPolicy { .. } => "unsupported_policy",
            Self::OutOfScope { .. } => "out_of_scope",
            Self::Revoked { .. } => "revoked",
        }
    }

    #[must_use]
    pub fn exit(&self) -> u8 {
        match self {
            Self::StaleApproval { .. } => exit::CONFLICT,
            _ => exit::SAFETY,
        }
    }

    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::NotHolder { holder, principal } => format!(
                "the capability is held by principal {:032x}, but the intent acts as {:032x}",
                holder.0, principal.0
            ),
            Self::MissingOp { op, what } => {
                format!("{what} requires capability op `{op}`, which the principal does not hold")
            }
            Self::AgentOnTrunk => "an Agent-profile capability cannot write to trunk".to_string(),
            // The bound is part of the caller's token. The current book head
            // is private once that token can no longer admit a read.
            Self::Expired { expires_at, .. } => {
                format!("the capability expired at commit sequence {}", expires_at.0)
            }
            Self::CeilingExceeded {
                leg,
                unit,
                mantissa,
                ceiling,
            } => format!(
                "leg {leg} carries mantissa {mantissa} in unit {}, above the capability's ceiling {ceiling}",
                unit.0
            ),
            Self::UnboundedUnit { leg, unit } => format!(
                "leg {leg} is in unit {}, which this ceiling-bearing capability does not bound",
                unit.0
            ),
            Self::SelfApproval { approver, .. } => format!(
                "principal {:032x} prepared this entry and cannot approve it",
                approver.0
            ),
            Self::DuplicateApprover { approver, .. } => format!(
                "principal {:032x} approves more than once; approvers are distinct principals",
                approver.0
            ),
            Self::SharedSigningKey {
                approver, other, ..
            } => format!(
                "approver {:032x} has registered the same signing key as principal {:032x}, a preparer or another approver of this work, now or before a rotation; different names do not establish independent approval",
                approver.0, other.0
            ),
            Self::CasePreparer { approver, .. } => format!(
                "principal {:032x} prepared an entry in this case and cannot approve its work",
                approver.0
            ),
            Self::SharedSessionLineage {
                approver, issuer, ..
            } => format!(
                "approver {:032x} acts under authority issued by principal {:032x}, a preparer or another approver of this work, so the two share a session lineage",
                approver.0, issuer.0
            ),
            Self::SharedModelFamily {
                approver, family, ..
            } => format!(
                "approver {:032x} shares model family `{family}` with the preparer or another approver of this work",
                approver.0
            ),
            Self::ApproverProfile {
                approver, profile, ..
            } => format!(
                "approver {:032x} acted under a {profile}-profile capability, which this rule does not admit",
                approver.0
            ),
            Self::ApproverOp {
                approver,
                recorded,
                required,
                ..
            } => format!(
                "approver {:032x} recorded its approval under `{recorded}`; this rule requires `{required}`",
                approver.0
            ),
            Self::HumanApproversRequired {
                required, supplied, ..
            } => format!(
                "agent-prepared work requires {required} Human approver(s); {supplied} supplied"
            ),
            Self::UnsupportedExclusion { exclusion, .. } => format!(
                "the rule's `{exclusion}` exclusion cannot be decided by this slice, so the entry is refused"
            ),
            Self::TooFewApprovals {
                required, supplied, ..
            } => format!("requires {required} approval(s); {supplied} valid approval(s) supplied"),
            Self::ApprovalBinding { index } => {
                format!("approval {index} binds a different proposal digest than this entry's")
            }
            Self::UnknownApproval { index, approval } => format!(
                "approval {index} names {:032x}, which is not a recorded approval of this book",
                approval.0
            ),
            Self::StaleApproval {
                index,
                recorded_epoch,
                current_epoch,
            } => format!(
                "approval {index} was recorded under security policy epoch {recorded_epoch}; the book is at epoch {current_epoch}"
            ),
            Self::UnsupportedPolicy { cited, enforced } => format!(
                "the activation names policy {}, but this build enforces only policy {}",
                hex(cited),
                hex(enforced)
            ),
            Self::OutOfScope { caveat, value } => {
                format!("the capability's `{caveat}` caveat does not admit {value}")
            }
            Self::Revoked { revoked_at } => format!(
                "the capability was revoked at commit sequence {}",
                revoked_at.0
            ),
        }
    }

    #[must_use]
    pub fn cite(&self) -> String {
        match self {
            Self::NotHolder { .. } => "plan §14.2 (a capability authorizes its holder only)".into(),
            Self::MissingOp { .. } => "plan §14.2 (capability caveats)".into(),
            Self::AgentOnTrunk => {
                "plan §14.4 Agent profile (branch-confined); drafts and promotion: fa-s7x".into()
            }
            Self::Expired { .. } => {
                "plan §14.2 (authority is evaluated against current policy)".into()
            }
            Self::CeilingExceeded { .. } | Self::UnboundedUnit { .. } => {
                "plan §14.2 (`amount ≤ A` bounds every leg's mantissa in its unit)".into()
            }
            Self::SelfApproval { rule, .. }
            | Self::DuplicateApprover { rule, .. }
            | Self::SharedSigningKey { rule, .. }
            | Self::CasePreparer { rule, .. }
            | Self::SharedSessionLineage { rule, .. }
            | Self::SharedModelFamily { rule, .. }
            | Self::ApproverProfile { rule, .. }
            | Self::ApproverOp { rule, .. }
            | Self::HumanApproversRequired { rule, .. }
            | Self::UnsupportedExclusion { rule, .. }
            | Self::TooFewApprovals { rule, .. } => format!("sod_policy.toml#{rule}"),
            Self::ApprovalBinding { .. } | Self::UnknownApproval { .. } => {
                "FA-INV-10 approval-binds-proposal".into()
            }
            Self::StaleApproval { .. } => "FA-INV-10 current-policy".into(),
            Self::UnsupportedPolicy { .. } => {
                "plan §14.2 (authority is evaluated against current policy); a journaled activation must name the rules the kernel enforces".into()
            }
            Self::OutOfScope { .. } => {
                "plan §14.2 (caveats are conjunctive and attenuable only)".into()
            }
            Self::Revoked { .. } => {
                "plan §14.2 (revocation is a journaled control entry; authority is evaluated against current policy at commit)".into()
            }
        }
    }

    #[must_use]
    pub fn fix(&self) -> String {
        match self {
            Self::NotHolder { .. } => {
                "act as the capability's holder (--as <holder>), or obtain a capability issued to this principal".into()
            }
            Self::MissingOp { op, .. } => format!(
                "obtain `{op}` from the book's steward (embedded posture: --grant {op})"
            ),
            Self::AgentOnTrunk => {
                "plan the intent into a draft (fa draft new <name>, then the same command with --draft <name>) for a Human principal holding approve to promote with fa draft promote <name>; or rehearse it with --dry-run (an Agent's plan commits for no one)".into()
            }
            Self::Expired { .. } => {
                "obtain a fresh capability; an expired token is never extended".into()
            }
            Self::CeilingExceeded { ceiling, unit, .. } => format!(
                "split the work so each leg's mantissa in unit {} is at most {ceiling}, or have a principal with a higher ceiling post it",
                unit.0
            ),
            Self::UnboundedUnit { .. } => {
                "obtain a capability whose ceilings name this unit".into()
            }
            Self::SelfApproval { .. } | Self::DuplicateApprover { .. } => {
                "collect the approval from a different principal, acting as the approver: `fa approve --proposal <digest> --as <approver> --sign-key <key-file> --json` over this proposal digest".into()
            }
            Self::SharedSigningKey { .. } => {
                "collect an approval signed by an independent principal's registered key (`fa approve --proposal <digest> --as <approver> --sign-key <key-file> --json`); that principal must never have registered a key that a preparer or another approver registered, and rotating a shared key does not separate the two".into()
            }
            Self::CasePreparer { .. } => {
                "collect the approval from a principal who planned none of the case's entries (`fa case approve <case> --dry-run` lists them as preparers)".into()
            }
            Self::SharedSessionLineage { .. } => {
                "collect the approval from a principal whose capability none of the work's preparers or approvers issued, directly or through earlier issuances (one issued by the book's steward, not by a party to the work); nothing was written".into()
            }
            Self::SharedModelFamily { family, .. } => format!(
                "collect the approval from an independent Human principal or a principal outside model family `{family}`; nothing was written"
            ),
            Self::ApproverProfile { allowed, .. } => format!(
                "collect the approval from a principal acting under one of: {}",
                allowed.join(", ")
            ),
            Self::ApproverOp { required, .. } => format!(
                "re-approve under a capability holding `{required}`"
            ),
            Self::HumanApproversRequired { .. } => {
                "add approvals from Human principals over the same proposal digest".into()
            }
            Self::UnsupportedExclusion { exclusion, .. } if exclusion == "case_preparer" => {
                "only a restatement case's own records decide this exclusion, and only `fa case approve`, `fa case post` and a period reopen planned with `--case <case>` carry them; outside a case this is refused; nothing was written. To correct what a closed period reports, open a case: `fa case open --kind Restatement --periods <code> --determined-on <YYYY-MM-DD> --authority <document-oid>`".into()
            }
            Self::UnsupportedExclusion { exclusion, .. } if exclusion == "session_lineage" => {
                "the posting kernel decides this exclusion from each approval's journaled capability issuance chain; a chain it cannot read to its end (deeper than the registered bound) is refused: collect the approval under a capability issued closer to the book's steward; nothing was written".into()
            }
            Self::UnsupportedExclusion { exclusion, .. } if exclusion == "model_family" => {
                "the posting kernel decides `model_family` only when the preparer's and every approver's declared model-family metadata are witnessed; nothing was written".into()
            }
            Self::UnsupportedExclusion { .. } => {
                "the rule names an exclusion, approver operation or approver profile this build does not decide (it decides preparer, duplicate, case_preparer, session_lineage and model_family), so it fails closed and nothing was written: activate the policy this build enforces (`fa capabilities --json` capability.policy_oid)".into()
            }
            Self::TooFewApprovals { .. } => {
                "approve this proposal digest once per distinct approver (`fa approve --proposal <digest> --as <approver> --sign-key <key-file> --json`; --plan-out prints the digest of a planned change, --review-out that of a correction or posting under review) and resubmit citing each approval vid (--approval <vid>)".into()
            }
            Self::ApprovalBinding { .. } => {
                "approve this proposal's digest; an approval never transfers to another proposal".into()
            }
            Self::UnknownApproval { .. } => {
                "record the approval first (`fa approve --proposal <digest> --as <approver> --sign-key <key-file> --json`), then cite the approval vid it prints".into()
            }
            Self::StaleApproval { .. } => {
                "the security policy changed after the approval; re-approve under the current epoch and resubmit".into()
            }
            Self::UnsupportedPolicy { enforced, .. } => format!(
                "activate the policy this build enforces ({}, `fa capabilities --json` capability.policy_oid); different rules need a build that embeds them",
                hex(enforced)
            ),
            Self::OutOfScope { caveat, .. } => match *caveat {
                "requires_dry_run" => "rehearse a posting with `fa post --intent <intent> --dry-run`, then commit its verified plan with the same token; control writes remain unavailable under this caveat until their verified rehearsal protocol is supported".into(),
                "known_at" => "select a recorded frontier at or below the pin (--as-known-at <seq>); a pinned capability reads and never writes".into(),
                "branch" => "act on the draft the capability names (fa draft plan <name> --intent <file>, or the same post with --draft <name>); its work reaches trunk only when a principal holding approve who is not the draft's owner promotes it (fa draft promote <name> --as <approver> --yes)".into(),
                "accounts" => "name only accounts inside the capability's subtrees; an act on the whole book (a tick, sweep, approval, attestation, checkpoint or full fold) needs a capability without an `accounts` caveat".into(),
                "periods" | "effective" => format!(
                    "name only periods and effective dates inside the capability's `{caveat}` caveat; an act on the whole book needs a capability without one"
                ),
                _ => format!("use a capability whose `{caveat}` caveat names this target"),
            },
            Self::Revoked { .. } => {
                "ask the book's steward to issue a new capability (`fa capability issue --holder <principal>`); a revoked one is never reinstated".into()
            }
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl core::fmt::Display for Denial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} (exit {}): {} [{}] fix: {}",
            self.code(),
            self.exit(),
            self.message(),
            self.cite(),
            self.fix()
        )
    }
}
