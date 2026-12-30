//! Launch-bound command admission, host-path containment, dangerous-operation
//! confirmation gates, and flag validation (extracted from `cli.rs`, `fa-r8zg.5`).

use std::borrow::Cow;
use std::path::Path;

use fa_journal::{Capability, Refusal, exit};
use fa_model::EntryClass;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::authority::LaunchAuthority;
use crate::verbs::{Condition, Dangerous, Registry, Verb};

use super::{CONFIRMATION_REQUIRED, Ctx, Fail, FiscalSelection, Out, registry, usage};

/// The current period planner returns before every publication. Only this
/// concrete handler path may bypass dangerous-commit gating; an arbitrary
/// `--plan` or `--plan-out` argument is never an MCP confirmation.
pub(super) fn period_plan_only(verb: &str, args: &Args) -> bool {
    verb == "period"
        && matches!(
            args.positional.get(1).map(String::as_str),
            Some("open" | "soft-close" | "close" | "lock" | "reopen")
        )
        && (args.flag("--plan-out").is_some() || args.switch("--dry-run"))
        && args.flag("--plan").is_none()
        && args.flag("--confirm-plan").is_none()
        && args.flag_all("--approval").is_empty()
}

/// Only the concrete close-task period planner can bypass publication
/// confirmation. It returns its exact native plan before any task executes.
pub(super) fn close_task_plan_only(verb: &str, args: &Args) -> bool {
    verb == "close"
        && args.positional.get(1).map(String::as_str) == Some("step")
        && (args.flag("--plan-out").is_some() || args.switch("--dry-run"))
        && args.flag("--plan").is_none()
        && args.flag("--confirm-plan").is_none()
        && args.flag_all("--approval").is_empty()
}

pub(super) fn draft_preview_only(verb: &str, args: &Args) -> bool {
    verb == "draft"
        && args.positional.get(1).is_some_and(|sub| sub == "plan")
        && args.flag("--intent").is_none()
}

/// These concrete handlers prepare and abort the real posting transaction.
/// No other verb may use a dry-run flag to bypass its confirmation gate.
pub(super) fn post_plan_only(verb: &str, args: &Args) -> bool {
    (matches!(
        verb,
        "post"
            | "asset"
            | "dispose"
            | "allocate"
            | "settle"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || (verb == "close" && args.positional.get(1).map(String::as_str) == Some("year-end"))
        || (verb == "schedule"
            && args.positional.get(1).map(String::as_str) == Some("recognize")
            && args.switch("--dry-run"))
        || (verb == "fx" && args.positional.get(1).map(String::as_str) == Some("revalue"))
        || (verb == "recon" && args.positional.get(1).map(String::as_str) == Some("post"))
        || (verb == "rule"
            && args.positional.get(1).map(String::as_str) == Some("derive")
            && args.flag_all("--rule").len() <= 1
            && args.switch("--dry-run")
            && args.flag("--plan").is_none()
            && args.flag_all("--approval").is_empty()))
        && (args.switch("--dry-run")
            || args.switch("--review-only")
            || args.flag("--review-out").is_some())
}

/// A dedicated correction draft appends only its retained intent-log control.
/// Both monetary members remain unpublished until independent promotion. The
/// handler validates all mode conflicts before observing inputs or appending.
fn correction_draft_only(verb: &str, args: &Args) -> bool {
    args.flag("--draft").is_some()
        && (verb == "replace"
            || (verb == "reverse"
                && (args.flag("--replace-with").is_some() || args.flag("--review").is_some())))
}

/// A restored intrinsic close can append a retained intent to its owner's
/// otherwise empty draft or case scenario. This control-only append does not
/// publish the close; promotion or approved case Post independently admits it.
/// The handler validates the review, digest and incompatible modes before it
/// plans anything, and the kernel admits only a complete singleton close.
/// With `--scenario` the handler only ever appends to that scenario, reviewed
/// or derived (`fa-r8zg.39`): nothing to confirm, and no clock tick on trunk.
pub(super) fn closing_draft_only(verb: &str, args: &Args) -> bool {
    verb == "close"
        && args.positional.get(1).map(String::as_str) == Some("year-end")
        && (args.flag("--scenario").is_some()
            || (args.flag("--draft").is_some()
                && args.flag("--review").is_some()
                && args.flag("--digest").is_some()))
}

/// A retained FX review can only append to a draft of its planner's own.
/// This exception reaches the typed handler, which rejects selector overrides
/// and native plan/confirmation modes before reading the review. It never
/// supplies permission to publish the revaluation itself.
fn revaluation_draft_only(verb: &str, args: &Args) -> bool {
    verb == "fx"
        && args.positional.get(1).map(String::as_str) == Some("revalue")
        && args.flag("--draft").is_some()
        && args.flag("--review").is_some()
        && args.flag("--digest").is_some()
}

/// Restoring an allocation with a draft target appends only a Plan control.
fn allocation_draft_only(verb: &str, args: &Args) -> bool {
    verb == "allocate"
        && args.positional.len() == 1
        && !args.switch("--approve")
        && args.flag("--draft").is_some()
        && args.flag("--review").is_some()
        && args.flag("--digest").is_some()
}

/// `fa recover <target> --dry-run` derives and releases its prepared changes
/// without publishing; only publication needs confirmation.
fn recovery_preview_only(verb: &str, args: &Args) -> bool {
    verb == "recover" && args.switch("--dry-run")
}

/// The capability operations a launch-bound session (MCP, `fa --token`, fad
/// tokens) must hold to run this command: the first `[[bound]]` rule of
/// `registries/verbs.toml` that decides it (plan §15.1: one verb registry
/// drives every surface; fa-mg2j). `None`: no rule does, so the command is
/// not admitted on the bound route.
#[must_use]
pub fn bound_command_ops(verb: &str, args: &Args) -> Option<&'static [fa_policy::Op]> {
    bound_command_rule(verb, args).map(|(ops, _)| ops)
}

/// The deciding `[[bound]]` rule's ops, and whether the command judges the
/// session's scope caveats against what it reaches (`reach = "judged"`).
pub(crate) fn bound_command_rule(
    verb: &str,
    args: &Args,
) -> Option<(&'static [fa_policy::Op], bool)> {
    if verb == "query"
        && let Ok(Some(invocation)) = crate::query::procedure_invocation(args)
    {
        return bound_command_rule(invocation.positional.first()?.as_str(), &invocation);
    }
    let reg = crate::verbs::registry().ok()?;
    let present = |flag: &str| args.switch(flag) || !args.flag_all(flag).is_empty();
    let value = |flag: &str| args.flag(flag).map(str::to_string);
    let subcommand = args.positional.get(1).map(String::as_str);
    let argument = args.positional.get(2).map(String::as_str).map(|argument| {
        if matches!(
            (verb, subcommand),
            ("procedure", Some("run")) | ("finding", Some("record"))
        ) {
            // Authority belongs to the procedure across all retained versions.
            // Match before access logging opens the book; the handler still
            // validates the complete selector and refuses malformed versions.
            argument.split_once('@').map_or(argument, |(id, _)| id)
        } else {
            argument
        }
    });
    let (index, rule) = reg.bound_rule(verb, subcommand, argument, &present, &value)?;
    Some((bound_rule_ops().get(index)?.as_deref()?, rule.judged))
}

/// A bound command that reads a book and does not judge its own reach
/// reaches the whole book (doctrine 8, fa-0x0). Admission uses HEAD unless
/// a native read selects an explicit recorded sequence. Coordinate caveats
/// and any known payload class are judged before opening the book.
pub(super) fn bound_scope_refusal(
    capability: &Capability,
    ops: &[fa_policy::Op],
    judged: bool,
    class: Option<EntryClass>,
    command: &str,
    args: &Args,
) -> Result<(), Refusal> {
    if ops.is_empty() {
        return Ok(());
    }
    if judged {
        // Confined `branch = Draft(id)` readers inspect only their own draft
        // container; unbranched scoped tokens still reach the whole book on
        // `draft list` and `draft show` and are refused before opening the book.
        let unbranched_draft_read = matches!(command, "fa draft list" | "fa draft show")
            && (capability.branch().is_none()
                || capability.branch() == Some(fa_model::Id128::TRUNK)
                || capability.known_at_pin().is_some());
        let invalid_draft_promote = command == "fa draft promote"
            && (capability
                .branch()
                .is_some_and(|b| b != fa_model::Id128::TRUNK)
                || capability.known_at_pin().is_some());
        // Account-subtree capabilities judge their own scoped period-activity
        // certificate reach inside `notary::replay`; tokens without an
        // `accounts` caveat still reach whole-book HEAD and refuse pre-open.
        // Tokens combining `accounts` with `entities` or `dimensions` refuse
        // pre-open naming the unsupported entity/dimension caveat directly.
        if args.positional.first().map(String::as_str) == Some("replay")
            && capability.accounts().is_some()
        {
            if capability.entities().is_some() {
                return Err(fa_journal::policy::refusal(
                    &fa_policy::Denial::OutOfScope {
                        caveat: "entities",
                        value: "scoped certificate replay does not project legal-entity scope; refused before observation".into(),
                    },
                ));
            }
            if capability.dimensions().is_some() {
                return Err(fa_journal::policy::refusal(
                    &fa_policy::Denial::OutOfScope {
                        caveat: "dimensions",
                        value: "scoped certificate replay does not project dimension scope; refused before observation".into(),
                    },
                ));
            }
        }
        let non_account_replay = args.positional.first().map(String::as_str) == Some("replay")
            && capability.accounts().is_none();
        if !unbranched_draft_read && !invalid_draft_promote && !non_account_replay {
            return Ok(());
        }
    }
    let mut reach = fa_policy::Reach::whole_book(true);
    if capability.known_at_pin().is_some() {
        // Only the review of a specific statement can use this path. Keep
        // inventory-wide history (even with --account) behind HEAD admission.
        // The manifest does not narrow whole-book scope. Both readers recheck
        // current Read + Reconcile and the prefix around history hydration.
        let statement_metadata = matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "bank" && matches!(subcommand.as_str(), "history" | "reconciliation"))
            && matches!(args.flag_all("--import").as_slice(), [oid]
                if crate::document::hex32(oid, "--import").is_ok());
        let functional_registers = matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "verify" && subcommand == "registers")
            && args.switch("--functional");
        let principal_show = matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "principal" && subcommand == "show");
        let checkpoint_policy_show = matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "checkpoint" && subcommand == "policy-show");
        let document_external_policy_show = matches!(args.positional.as_slice(), [verb, subcommand]
            if verb == "document" && subcommand == "external-policy-show");
        reach.observes = if matches!(args.positional.as_slice(), [verb] if verb == "jet" || verb == "benford")
            && let Ok(Some(selection)) = FiscalSelection::parse(args, "--known-at")
        {
            // Only the fiscal execution path guarantees this exact prefix
            // for every member. Keep all other whole-book caveats intact.
            fa_policy::Observes::At(selection.request.known_at)
        } else if (statement_metadata
            || functional_registers
            || principal_show
            || checkpoint_policy_show
            || document_external_policy_show)
            && let [value] = args.flag_all("--as-known-at").as_slice()
            && value.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(sequence) = value.parse::<u64>()
        {
            // Only a single explicit numeric selector binds the snapshot.
            // Resolving an instant would require HEAD for TimeEvidence.
            fa_policy::Observes::At(CommitSeq(sequence))
        } else {
            crate::query::bound_observation(args)
        };
    }
    let admission = match class {
        Some(class) => fa_policy::reach_class(capability, &reach, None, class),
        None => fa_policy::reach(capability, &reach, None),
    };
    admission.map_err(|denial| {
        let known_class_refusal = class.is_some()
            && matches!(
                &denial,
                fa_policy::Denial::OutOfScope {
                    caveat: "classes",
                    ..
                }
            );
        let mut refusal = fa_journal::policy::refusal(&denial);
        let frontier = match reach.observes {
            fa_policy::Observes::Head => "its head".to_string(),
            fa_policy::Observes::At(seq) => format!("recorded sequence {}", seq.0),
        };
        refusal.message = format!(
            "`{command}` reaches the whole book at {frontier}: {}",
            refusal.message
        );
        if !known_class_refusal && reach.observes == fa_policy::Observes::Head {
            let covers = match &denial {
                fa_policy::Denial::OutOfScope { caveat, .. } => capability.scope_in_words(caveat),
                _ => None,
            };
            let verb = args.positional.first().map_or("", String::as_str);
            refusal.fix = format!(
                "ask the book's steward for a capability without that scope{}; a scoped capability runs only commands that check their own reach: {}",
                covers.map_or_else(String::new, |covers| format!(" (this one covers {covers})")),
                commands_judging_reach(verb).join(", ")
            );
        }
        refusal
    })
}

/// The commands a scoped capability may run, without the `fa` in front, so
/// that none reads as the fix's own command. `verb` is the refused one: its
/// judged forms are named with the subcommand or flags that make them so.
fn commands_judging_reach(verb: &str) -> Vec<String> {
    let Ok(reg) = crate::verbs::registry() else {
        return Vec::new();
    };
    let mut commands = std::collections::BTreeSet::new();
    for rule in reg.bound.iter().filter(|rule| rule.judged) {
        for judged in &rule.verbs {
            if judged != verb {
                commands.insert(judged.clone());
                continue;
            }
            let flags: String = rule
                .when_all
                .iter()
                .map(|flag| format!(" {flag}"))
                .collect();
            if rule.subcommands.is_empty() && !flags.is_empty() {
                commands.insert(format!("{verb}{flags}"));
            }
            commands.extend(
                rule.subcommands
                    .iter()
                    .map(|sub| format!("{verb} {sub}{flags}")),
            );
        }
    }
    commands.into_iter().collect()
}

/// These handlers always construct their registered control payload. Naming its class
/// narrows no other coordinate: the front door still judges whole-book reach
/// before the handler reads the book to derive defaults or validate state.
fn bound_payload_class(verb: &str, args: &Args) -> Option<EntryClass> {
    let sub = args.positional.get(1).map(String::as_str);
    let sub2 = args.positional.get(2).map(String::as_str);
    match (verb, sub) {
        ("period", Some("open" | "soft-close" | "close" | "lock" | "reopen")) => {
            Some(EntryClass::PERIOD_CONTROL)
        }
        ("period", Some("add")) => Some(EntryClass::SCHEMA_CONTROL),
        ("chart", Some("import" | "open" | "close" | "promote" | "side" | "role")) => {
            Some(EntryClass::SCHEMA_CONTROL)
        }
        ("chart", Some("lot-policy")) if sub2 == Some("set") => Some(EntryClass::SCHEMA_CONTROL),
        ("chart", Some("limit")) if matches!(sub2, Some("set" | "clear")) => {
            Some(EntryClass::SCHEMA_CONTROL)
        }
        ("rule", Some("propose")) => Some(EntryClass::SCHEMA_CONTROL),
        ("cash-policy", Some("define" | "activate"))
        | ("rule", Some("activate" | "withdraw"))
        | ("statement", Some("define" | "activate"))
        | ("capability", Some("issue" | "revoke"))
        | ("checkpoint", Some("policy-set"))
        | ("close", Some("map")) => Some(EntryClass::POLICY_CONTROL),
        ("document", Some("retention")) if sub2 == Some("activate") => {
            Some(EntryClass::POLICY_CONTROL)
        }
        ("document", Some("external-policy-set")) => Some(EntryClass::POLICY_CONTROL),
        ("principal", Some("register")) => Some(EntryClass::POLICY_CONTROL),
        ("principal", Some("key")) if matches!(sub2, Some("add" | "retire")) => {
            Some(EntryClass::POLICY_CONTROL)
        }
        ("statement", Some("issue")) => Some(EntryClass::ISSUANCE_CONTROL),
        ("hold", Some("place" | "release")) => Some(EntryClass::HOLD_CONTROL),
        ("document", Some("hold")) if matches!(sub2, Some("place" | "release")) => {
            Some(EntryClass::HOLD_CONTROL)
        }
        (
            "case",
            Some("open" | "determine" | "rehearse" | "approve" | "post" | "disclose" | "close"),
        ) => Some(EntryClass::CASE_CONTROL),
        ("schedule", Some("cancel")) => Some(EntryClass::SCHEDULE_CONTROL),
        ("schedule", Some("recurring")) if matches!(sub2, Some("create" | "cancel")) => {
            Some(EntryClass::SCHEDULE_CONTROL)
        }
        ("schedule", Some("asset")) if sub2 == Some("create") => Some(EntryClass::SCHEMA_CONTROL),
        ("scenario", Some("open" | "discard")) => Some(EntryClass::SCENARIO_CONTROL),
        ("engagement", Some("open" | "file" | "complete" | "carry-forward" | "draw")) => {
            Some(EntryClass::ENGAGEMENT_CONTROL)
        }
        ("close", Some("start" | "step" | "run")) => Some(EntryClass::CLOSE_CONTROL),
        _ => None,
    }
}

/// Each `[[bound]]` rule's ops as `fa_policy::Op`s, resolved once. A rule
/// naming an op this build lacks resolves to `None`: its command is refused,
/// never admitted on a partial set.
fn bound_rule_ops() -> &'static [Option<Vec<fa_policy::Op>>] {
    static OPS: std::sync::OnceLock<Vec<Option<Vec<fa_policy::Op>>>> = std::sync::OnceLock::new();
    OPS.get_or_init(|| {
        crate::verbs::registry().map_or_else(
            |_| Vec::new(),
            |reg| {
                reg.bound
                    .iter()
                    .map(|rule| {
                        rule.ops
                            .iter()
                            .map(|name| fa_policy::Op::from_name(name))
                            .collect()
                    })
                    .collect()
            },
        )
    })
}

/// Whether a concrete command is admissible under `authority` on the
/// launch-bound surface (including dangerous-operation confirmation gating and
/// Agent trunk-monetary restrictions).
pub fn bound_command_admissible(
    reg: &Registry,
    verb: &str,
    args: &Args,
    authority: &LaunchAuthority,
) -> Result<&'static [fa_policy::Op], String> {
    let sub = reg
        .verb(verb)
        .filter(|v| !v.subcommands.is_empty())
        .and_then(|_| args.positional.get(1).map(String::as_str));
    if !period_plan_only(verb, args)
        && !close_task_plan_only(verb, args)
        && !post_plan_only(verb, args)
        && !correction_draft_only(verb, args)
        && !closing_draft_only(verb, args)
        && !revaluation_draft_only(verb, args)
        && !allocation_draft_only(verb, args)
        && !recovery_preview_only(verb, args)
        && !(authority.can_confirm() && confirmed(args))
    {
        for d in reg.dangerous_for(verb, sub) {
            let applies = match &d.condition {
                Condition::Always => true,
                Condition::Grant(op) => {
                    fa_policy::Op::from_name(op).is_some_and(|op| authority.capability().holds(op))
                }
                Condition::Voids | Condition::ExistingCells => false,
            };
            if applies {
                return Err(if authority.can_confirm() {
                    format!(
                        "`{}` requires confirmation with --yes or its reviewed --plan (FA-REF-007)",
                        command_name(verb, sub)
                    )
                } else {
                    format!(
                        "`{}` requires independent confirmation unavailable over MCP (FA-REF-007)",
                        command_name(verb, sub)
                    )
                });
            }
        }
    }
    let Some((required, judged)) = bound_command_rule(verb, args) else {
        return Err(format!(
            "`{}` is not admitted by the launch-bound MCP command surface",
            command_name(verb, sub)
        ));
    };
    for op in required {
        if !authority.capability().holds(*op) {
            return Err(format!(
                "`{}` requires `{op}`, which the launch capability does not hold",
                command_name(verb, sub)
            ));
        }
    }
    if let Err(refusal) = bound_scope_refusal(
        authority.capability(),
        required,
        judged,
        bound_payload_class(verb, args),
        &command_name(verb, sub),
        args,
    ) {
        return Err(format!("{} ({})", refusal.message, refusal.code));
    }
    // The typed documents (fa invoice, bill, receipt, payment) post through
    // fa post's own path, so they are trunk posts like it. So does a
    // reclassification or an external-feed summary.
    let external_feed = verb == "subledger" && sub == Some("feed");
    let is_monetary_trunk_post = matches!(
        verb,
        "post"
            | "asset"
            | "dispose"
            | "commit"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || external_feed
        || (matches!(verb, "allocate" | "settle")
            && sub != Some("approve")
            && !args.switch("--approve"));
    // An Agent may rehearse a trunk post (plan §15.3): the kernel admits the
    // dry run and its plan binds the Agent's capability, so no one can commit
    // it. Allocation and settlement plans keep their own planners and
    // remain refused.
    // It may also plan the post into its draft (plan §15.2): a draft record
    // is not a trunk entry, and only a Human holding `approve` promotes it.
    // Or run it in a scenario, which never posts to trunk at all.
    let agent_rehearsal = (matches!(
        verb,
        "post"
            | "asset"
            | "reverse"
            | "reclass"
            | "reserve"
            | "resolve"
            | "invoice"
            | "bill"
            | "receipt"
            | "payment"
            | "accrue"
            | "defer"
            | "batch"
            | "post-reserve"
            | "void-reserve"
            | "replace"
    ) || external_feed)
        && (args.switch("--dry-run")
            || args.flag("--draft").is_some()
            || args.flag("--scenario").is_some());
    let agent_correction_review = (verb == "replace"
        || (verb == "reverse" && args.flag("--replace-with").is_some()))
        && (args.switch("--review-only") || args.flag("--review-out").is_some());
    // This mode derives a proposal only after the handler resolves the
    // capability's own open draft. It cannot restore or publish a review.
    let agent_disposal_review = verb == "dispose"
        && authority.capability().branch().is_some()
        && (args.switch("--review-only") || args.flag("--review-out").is_some())
        && args.flag("--review").is_none()
        && args.flag("--digest").is_none()
        && !args.switch("--dry-run")
        && args.flag("--plan-out").is_none();
    if authority.profile() == crate::authority::LaunchProfile::Agent
        && is_monetary_trunk_post
        && !agent_rehearsal
        && !allocation_draft_only(verb, args)
        && !agent_correction_review
        && !agent_disposal_review
    {
        return Err(format!(
            "`{}` writes or plans monetary entries on trunk, which the Agent profile cannot perform (FA-REF-013)",
            command_name(verb, sub)
        ));
    }
    Ok(required)
}

/// Admit the concrete operation before handlers read input files or the
/// book. Legacy facade mutations without a caller capability remain owner
/// operations. Report certificates and derived register caches are metadata,
/// not accounting entries; their actual dangerous rewrites are gated too.
pub(super) fn admit_bound_command(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(authority) = &ctx.authority else {
        return Ok(());
    };
    let sub = args.positional.get(1).map(String::as_str);
    let translated = if verb.name == "query" {
        crate::query::procedure_invocation(args)?
    } else {
        None
    };
    let admission_args = translated.as_ref().unwrap_or(args);
    let Some((required, judged)) = bound_command_rule(&verb.name, args) else {
        return Err(Refusal::new(
            fa_journal::refusal::code::CAPABILITY,
            exit::SAFETY,
            format!(
                "`{}` is not admitted by the launch-bound MCP command surface",
                command_name(&verb.name, sub)
            ),
            "plan §14.2–§14.4; fa-23r (authority before observation)",
            "ask the operator to perform this owner operation; document intake derives provenance grade from the launch capability (fa-vwf), and period lock/reopen can be prepared with --plan-out",
        )
        .into());
    };
    for op in required {
        fa_policy::require(authority.capability(), *op, &command_name(&verb.name, sub))
            .map_err(|denial| {
                let mut refusal = fa_journal::policy::refusal(&denial);
                refusal.fix = "this session's identity and authority are fixed by its token or its server; ask the book's steward for one with the profile and operations you need".into();
                Fail::Refusal(refusal)
            })?;
    }
    // A timed daemon uses this admission before recording a command tick.
    // CloseControl publishes only through the direct-write admission path.
    if verb.name == "close"
        && matches!(sub, Some("step" | "run"))
        && !close_task_plan_only(&verb.name, args)
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    // Certifying these reports retains an immutable certificate. Refuse an
    // unsupported rehearsal prerequisite before opening the book, including
    // the AccessEvent a bound read would otherwise publish on its first open.
    if required.contains(&fa_policy::Op::Produce)
        && (admission_args.switch("--certify")
            || admission_args.flag("--certificate-out").is_some())
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    let preview_or_branch = admission_args.switch("--dry-run")
        || admission_args.switch("--review-only")
        || admission_args.flag("--review-out").is_some()
        || admission_args.flag("--draft").is_some()
        || admission_args.flag("--scenario").is_some();
    let sub2 = args.positional.get(2).map(String::as_str);
    let direct_trunk_review_or_write = !preview_or_branch
        && ((verb.name == "post" && admission_args.flag("--review").is_some())
            || (verb.name == "close" && matches!(sub, Some("map" | "year-end")))
            || matches!(
                verb.name.as_str(),
                "allocate" | "settle" | "approve" | "asset" | "dispose" | "depreciate" | "amortize"
            )
            || (verb.name == "fx"
                && (sub == Some("revalue") || (sub == Some("routes") && sub2 == Some("set"))))
            || (verb.name == "chart" && sub == Some("lot-policy") && sub2 == Some("set"))
            || (verb.name == "chart"
                && sub == Some("limit")
                && matches!(sub2, Some("set" | "clear")))
            || (verb.name == "checkpoint" && sub == Some("policy-set"))
            || (verb.name == "document" && sub == Some("external-policy-set"))
            || (verb.name == "schedule"
                && matches!(sub, Some("asset" | "recurring"))
                && sub2 == Some("create"))
            || (matches!(verb.name.as_str(), "reverse" | "replace")
                && admission_args.flag("--review").is_some())
            || (verb.name == "event" && sub == Some("record")));
    if direct_trunk_review_or_write {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        if !matches!(verb.name.as_str(), "reverse" | "replace")
            && authority.capability().profile() == fa_policy::Profile::Agent
        {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
    }
    if admission_args.flag("--draft").is_some()
        && (matches!(verb.name.as_str(), "depreciate" | "amortize")
            || (verb.name == "fx" && matches!(sub, Some("revalue" | "purchase")))
            || (verb.name == "close" && matches!(sub, Some("stage-fx" | "stage-assets"))))
    {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if verb.name == "finding" && matches!(sub, Some("record" | "review")) {
        fa_policy::admit_direct_write(authority.capability())
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if verb.name == "commit" && authority.capability().profile() == fa_policy::Profile::Agent {
        return Err(Fail::Refusal(fa_journal::policy::refusal(
            &fa_policy::Denial::AgentOnTrunk,
        )));
    }
    bound_scope_refusal(
        authority.capability(),
        required,
        judged,
        bound_payload_class(&verb.name, args),
        &command_name(&verb.name, sub),
        args,
    )?;
    Ok(())
}

/// What a command does with a host path one of its arguments names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HostPath {
    /// A new file the command writes; its leaf may not exist yet.
    Output,
    /// Content a flag reads from the file (`--intent`, `--plan`, `--policy`,
    /// `--audited`, `--file`, `--replace-with`, `--issuer-token`,
    /// `--privilege`).
    Content,
    /// A review event read from the file.
    Review,
    /// A bank import layout. Stdin is reserved for the statement.
    BankLayout,
    /// An input file of `fa document import run`.
    ImportRun,
    /// An input file: a positional chart, account, party, instrument, entity,
    /// deposit profile, statement, document, certificate, rule or export, a
    /// saved-certificate source flag (`--before-certificate`,
    /// `--after-certificate`, `--from-diff`, `--from-source`,
    /// `--aging-certificate`, `--control-certificate`, a bundle's
    /// `--certificate`, a warehouse export's `--report`), a scenario package's
    /// `--expect-request`, or a rule's golden corpus (`--golden`, a file or
    /// directory).
    Input,
    /// One of the fixed files read by `verify export ads|part370`.
    PackageMember,
}

/// Whether a certificate argument names one the book retains, not a file.
fn names_retained_certificate(value: &str) -> bool {
    let digits = value.strip_prefix("C:").unwrap_or(value);
    digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Every host path a command line names, in argument order within each kind.
/// Both containment checks (a launch-bound session's `--files` root and
/// fad's `--files-root`) walk this one list, so a file argument cannot be
/// confined on one route and read unconfined on the other. Stdin (`-`), a
/// review given as inline hex and a retained `C:<oid>` are not paths and are
/// left out; an output flag is listed whatever its value. The unit test
/// `every_declared_file_argument_is_confined_or_exempt` reads the usage lines
/// and names the arguments that stay out, with the reason for each.
pub(super) fn host_path_arguments<'a>(
    verb: &str,
    args: &'a Args,
) -> Vec<(&'static str, Cow<'a, str>, HostPath)> {
    let mut paths = Vec::new();
    if verb == "close"
        && let Some(value) = args.flag("--tasks")
        && value != "-"
        && !crate::closing::inline_task_input(value)
    {
        paths.push(("--tasks", value.into(), HostPath::Content));
    }
    for flag in [
        "--plan-out",
        "--certificate-out",
        "--request-out",
        "--out",
        "--output",
        "--workpaper-out",
        "--review-out",
        "--receipt-out",
        "--csv-out",
        "--applications-csv-out",
        "--privilege-manifest-out",
    ] {
        if let Some(value) = args.flag(flag) {
            paths.push((flag, value.into(), HostPath::Output));
        }
    }
    for flag in [
        "--intent",
        "--from-json",
        "--plan",
        "--policy",
        "--audited",
        "--file",
        "--replace-with",
        "--issuer-token",
        "--privilege",
        "--equity-request",
        "--secret",
    ] {
        for value in args.flag_all(flag) {
            if value != "-" {
                paths.push((flag, value.into(), HostPath::Content));
            }
        }
    }
    for flag in [
        "--before-certificate",
        "--after-certificate",
        "--from-diff",
        "--from-source",
        "--aging-certificate",
        "--control-certificate",
        "--golden",
    ] {
        for value in args.flag_all(flag) {
            if value != "-" && !names_retained_certificate(value) {
                paths.push((flag, value.into(), HostPath::Input));
            }
        }
    }
    for value in args.flag_all("--review") {
        if value != "-" && !super::plan_commit::inline_review_hex(value) {
            paths.push(("--review", value.into(), HostPath::Review));
        }
    }
    let sub = args.positional.get(1).map(String::as_str);
    let detail = args.positional.get(2).map(String::as_str);
    if (verb, sub) == ("bank", Some("import")) {
        for value in args.flag_all("--layout") {
            if value != "-" && !crate::bank::inline_layout(value) {
                paths.push(("--layout", value.into(), HostPath::BankLayout));
            }
        }
    }
    if (verb, sub, detail)
        == (
            "procedure",
            Some("run"),
            Some(crate::filing_tieout::PROCEDURE),
        )
    {
        for value in args.flag_all("--map") {
            if value != "-" {
                paths.push(("--map", value.into(), HostPath::Content));
            }
        }
        for value in args.flag_all("--against") {
            if value != "-" && !names_retained_certificate(value) {
                paths.push(("--against", value.into(), HostPath::Input));
            }
        }
    }
    // Flags that read a host file only under one verb (elsewhere the same
    // spelling names something else, e.g. `capability issue --template`).
    let scoped: &[&'static str] = match (verb, sub, detail) {
        ("subledger", Some("detail" | "feed" | "manifest"), _) => &["--input"],
        ("schedule", Some("recurring"), Some("create")) => &["--template"],
        ("case", Some("rehearse"), _) => &["--certificate"],
        ("checkpoint", Some("witness"), _) => &["--key", "--previous", "--onto"],
        ("bundle", Some("produce"), _) => &["--expect-request"],
        _ => &[],
    };
    for &flag in scoped {
        for value in args.flag_all(flag) {
            if value != "-" {
                paths.push((flag, value.into(), HostPath::Input));
            }
        }
    }
    // The report these two carry is a retained `C:<oid>` or a saved file.
    let report = match (verb, sub) {
        ("bundle", Some("produce")) => Some("--certificate"),
        ("export", Some("warehouse")) => Some("--report"),
        _ => None,
    };
    if let Some(flag) = report {
        for value in args.flag_all(flag) {
            if value != "-" && !names_retained_certificate(value) {
                paths.push((flag, value.into(), HostPath::Input));
            }
        }
    }
    // A custom calendar's period list (`fa case` uses --periods for period
    // codes, so only book create reads it as a file).
    if verb == "book"
        && sub == Some("create")
        && let Some(value) = args.flag("--periods")
        && value != "-"
    {
        paths.push(("--periods", value.into(), HostPath::Content));
    }
    if (verb, sub, detail) == ("document", Some("import"), Some("run")) {
        for p in args.positional.iter().skip(3) {
            if p != "-" {
                paths.push(("file", p.as_str().into(), HostPath::ImportRun));
            }
        }
    }
    let input = match (verb, sub) {
        ("bank", Some("import")) if args.positional.len() == 4 => args.positional.get(3),
        ("chart" | "bank", Some("import"))
        | ("document", Some("add" | "add-by-reference"))
        | ("chart", Some("open"))
        | ("party" | "instrument" | "entity", Some("add"))
        | ("instrument", Some("profile"))
        | ("entity", Some("acquisition-allocation"))
        | ("certificate", Some("status"))
        | ("finding", Some("replay"))
        // A Canon rule's source (fa-c34).
        | ("rule", Some("check" | "propose" | "eval" | "backtest" | "test")) => {
            args.positional.get(2)
        }
        ("replay", _) => args.positional.get(1),
        ("verify", Some("export")) => args.positional.get(3),
        _ => None,
    };
    if let Some(input) = input {
        let digits = input.strip_prefix("C:").unwrap_or(input);
        let retained = matches!(verb, "replay" | "certificate")
            && digits.len() == 64
            && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
        if input != "-" && !retained {
            let package: Option<(&str, &[&str])> = match (verb, sub, detail) {
                ("verify", Some("export"), Some("ads")) => {
                    Some(("ADS package file", &crate::export::ADS_FILES))
                }
                ("verify", Some("export"), Some("part370")) => {
                    Some(("Part 370 package file", &crate::export::PART370_FILES))
                }
                _ => None,
            };
            if let Some((label, members)) = package {
                for name in members {
                    paths.push((
                        label,
                        format!("{input}/{name}").into(),
                        HostPath::PackageMember,
                    ));
                }
            } else {
                paths.push(("file", input.as_str().into(), HostPath::Input));
            }
        }
    }
    paths
}

/// `--fmd-bin` names a program to start, so a session confined to a few reads,
/// or any client of fad, could run whatever the host has, under the account
/// that holds the book's keys (fa-6rbf). A path inside the files root is no
/// safer: the session may write there. Only a direct, unbound command chooses
/// its renderer; the built-in one writes every format.
pub(super) fn refuse_chosen_program(ctx: &Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let confined = ctx.authority.is_some() || ctx.daemon_files.is_some();
    if !confined || args.flag("--fmd-bin").is_none() {
        return Ok(());
    }
    Err(usage(
        "--fmd-bin names a program to start; a launch-bound session and a command routed through fad start none",
        "leave --fmd-bin out: the built-in renderer writes every format",
    ))
}

/// Bound hosts receive content through forwarded stdin unless launched with an
/// explicit `--files <dir>` containment root. Caller paths outside `--files`
/// never become host reads or writes; the configured book and keys are
/// separate, trusted launch inputs.
pub(super) fn admit_bound_files(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(authority) = &ctx.authority else {
        return Ok(());
    };
    confine_to_launch_files(authority, &verb.name, args)
}

/// `fa document attest manual --intent` prints no plan bytes and takes no
/// approval, whose digest the next preparation changes. An entry that needs
/// one, or whose caller can write no file, is asserted over a sealed review.
pub(crate) const ASSERT_OVER_REVIEW: &str = "seal the entry with `fa post --intent <entry.json> --review-only` and have its proposal_digest approved where the policy asks for it; when no document supports it, pass the sealed bytes and review_digest to `fa document attest manual --review <hex> --digest <review_digest>`; then post them with `fa post --review <hex> --digest <review_digest>` and each --approval <vid>";

fn asserts_without_document(verb: &str, args: &Args) -> bool {
    verb == "document"
        && args.positional.get(1).map(String::as_str) == Some("attest")
        && args.positional.get(2).map(String::as_str) == Some("manual")
}

/// Every host path `args` names, judged against the session's own launch
/// `--files` root: a session launched without one names no host path. The
/// bound dispatcher asks it, and so does a session about to forward a request
/// to fad (`super::refuse_unrooted_host_paths`).
pub(super) fn confine_to_launch_files(
    authority: &LaunchAuthority,
    verb: &str,
    args: &Args,
) -> Result<(), Fail> {
    let check_path = |argument: &str, value: &str, allow_missing_leaf: bool, fix: &str| {
        if authority.files().is_none() {
            let message = match authority.files_withheld() {
                Some(reason) => format!("{argument} cannot name a host filesystem path: {reason}"),
                None => format!(
                    "{argument} cannot name a host filesystem path in a launch-bound request"
                ),
            };
            return Err(usage(message, fix));
        }
        authority
            .resolve_in_files_root(value, allow_missing_leaf)
            .map(|_| ())
            .map_err(|reason| {
                usage(
                    format!(
                        "{argument} path `{value}` is outside the launch --files root: {reason}"
                    ),
                    "paths must stay within the launch --files root without `..`, symlinks, absolute paths, book directories or key files; keep key files outside the root (fa-yha, fa-1ws6)",
                )
            })
    };
    for (argument, value, kind) in host_path_arguments(verb, args) {
        let fix = match kind {
            HostPath::Output if asserts_without_document(verb, args) => ASSERT_OVER_REVIEW,
            HostPath::Output => {
                "use --dry-run for inline plan bytes, --review-only for inline review bytes, or --certify for a retained certificate; MCP accepts no output paths (fa-yha)"
            }
            HostPath::Content => {
                "forward the complete content on stdin with -; MCP takes the inline intent, plan, or policy property, never a file path (fa-yha)"
            }
            HostPath::Review => {
                "pass the review event's complete bytes hex string in review, or forward it on stdin with -; MCP accepts no host file paths (fa-yha)"
            }
            HostPath::BankLayout => "pass the complete bank CSV layout as inline JSON",
            HostPath::ImportRun => {
                "forward the complete input on stdin with -; MCP accepts no host file paths (fa-yha)"
            }
            HostPath::Input => {
                "forward the complete input on stdin with -; report replay also accepts a retained C:<oid>. MCP uses inline chart, text, or certificate properties (fa-yha)"
            }
            HostPath::PackageMember => "place the package under a configured --files root (fa-yha)",
        };
        check_path(argument, &value, kind == HostPath::Output, fix)?;
    }
    Ok(())
}

/// Commands routed through `fad` may only read or write host files inside the
/// daemon's configured `--files-root <dir>` containment directory (excluding
/// the book directory itself), or use forwarded stdin (`-`) / inline bytes (`fa-udti`).
pub(super) fn admit_daemon_files(ctx: &Ctx<'_>, verb: &Verb, args: &Args) -> Result<(), Fail> {
    let Some(daemon_files) = &ctx.daemon_files else {
        return Ok(());
    };
    if args.flag("--keys").is_some() {
        return Err(usage(
            "--keys is set when fad starts; a command routed through fad cannot replace the daemon's key material",
            "restart fad with --keys <file>, or run with --via direct",
        ));
    }
    let check_path = |argument: &str, value: &str, allow_missing_leaf: bool, fix: &str| {
        let Some(root) = &daemon_files.files_root else {
            return Err(usage(
                format!(
                    "{argument} cannot name a host filesystem path (`{value}`) when fad serves without --files-root"
                ),
                format!(
                    "{fix}; or start the daemon with `fad serve --book <dir> --files-root <dir>` (fa-udti)"
                ),
            ));
        };
        let path_obj = Path::new(value);
        let has_parent_dir = path_obj
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir));
        let candidate = if path_obj.is_relative() && !has_parent_dir {
            ctx.files.cwd.as_ref().map_or_else(
                || value.to_string(),
                |base| base.join(path_obj).to_string_lossy().into_owned(),
            )
        } else {
            value.to_string()
        };
        crate::authority::resolve_in_daemon_files_root(
            root,
            &daemon_files.book_dir,
            &candidate,
            allow_missing_leaf,
        )
        .map(|_| ())
        .map_err(|reason| {
            usage(
                format!("{argument} path `{value}` is outside the daemon --files-root: {reason}"),
                "paths over fad must stay within the daemon --files-root without `..`, symlinks, book directories or key files; keep key files outside the root (fa-udti, fa-1ws6)",
            )
        })
    };
    for (argument, value, kind) in host_path_arguments(&verb.name, args) {
        // An empty output value or `-` asks for the bytes inline on stdout.
        if kind == HostPath::Output && (value.is_empty() || value == "-") {
            continue;
        }
        let fix = match kind {
            HostPath::Output if asserts_without_document(&verb.name, args) => ASSERT_OVER_REVIEW,
            HostPath::Output => {
                "omit the output path to receive inline bytes on stdout, or run with --via direct"
            }
            HostPath::Content => "forward the complete content on stdin with -",
            HostPath::Review => {
                "pass the review event's complete bytes hex string in --review, or forward it on stdin with -"
            }
            HostPath::BankLayout => "pass the complete bank CSV layout as inline JSON",
            HostPath::ImportRun => "forward the complete input on stdin with -",
            HostPath::Input => {
                "forward the complete input on stdin with -; report replay also accepts a retained C:<oid>"
            }
            HostPath::PackageMember => "place the package under the daemon's configured files root",
        };
        check_path(argument, &value, kind == HostPath::Output, fix)?;
    }
    Ok(())
}

/// Whether the command line confirms an operation that cannot be undone in
/// practice: `--yes`, or a `--plan` file (whose exact proposal the kernel
/// checks at commit).
pub(crate) fn confirmed(args: &Args) -> bool {
    args.switch("--yes") || args.flag("--plan").is_some()
}

/// Validate `--confirm-plan <64-lowercase-hex>` syntax from argv alone
/// (zero storage observation). Returns `Ok(None)` when omitted.
pub(crate) fn confirm_plan_digest(args: &Args) -> Result<Option<&str>, Fail> {
    let values = args.flag_all("--confirm-plan");
    if values.len() > 1 {
        return Err(usage(
            "--confirm-plan may be supplied only once",
            "pass one 64-character lowercase hex certificate digest from a successful --dry-run",
        ));
    }
    let Some(&digest) = values.first() else {
        return Ok(None);
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(usage(
            "--confirm-plan must be a 64-character lowercase hex certificate digest",
            "pass data.certificate_digest (or data.proposal_digest for a period plan) from a successful --dry-run",
        ));
    }
    Ok(Some(digest))
}

/// Enforce optional `--confirm-plan <digest>` against the decoded plan's
/// authenticated digest before any book write (plan §15.3, Appendix B/D
/// FA-REF-007, `fa-we7`). Mismatch refuses `FA-REF-007` (exit 7) with zero
/// writes.
pub(crate) fn verify_confirm_plan(
    args: &Args,
    actual_digest: &str,
    what: &str,
) -> Result<(), Fail> {
    let Some(expected) = confirm_plan_digest(args)? else {
        return Ok(());
    };
    if expected == actual_digest {
        return Ok(());
    }
    Err(Fail::Refusal(Refusal::new(
        CONFIRMATION_REQUIRED,
        exit::SAFETY,
        format!(
            "--confirm-plan `{expected}` does not match this {what}'s certificate digest `{actual_digest}`; nothing was written"
        ),
        "plan §15.3 (typed confirmation plans) · Appendix B/D FA-REF-007 · fa-we7",
        "rerun with --dry-run to inspect the current plan and pass its exact certificate_digest to --confirm-plan",
    )))
}

pub(crate) fn quoted_argument(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// `value` as one shell word: as it is when it is plainly safe, else quoted.
pub(crate) fn shell_word(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:+@".contains(&byte))
    {
        value.to_string()
    } else {
        quoted_argument(value)
    }
}

/// The typed command as one shell line: its first `taken` words, then `added`,
/// then the flags and switches it came with. The book, the identity and the
/// output format are global and stay the caller's to repeat.
pub(crate) fn command_again(args: &Args, taken: usize, added: &[&str]) -> String {
    let global = |name: &String| {
        registry()
            .is_ok_and(|reg| reg.global.flags.contains(name) || reg.global.switches.contains(name))
    };
    let mut words: Vec<String> = vec!["fa".into()];
    let typed = args.positional.iter().take(taken).map(String::as_str);
    words.extend(typed.chain(added.iter().copied()).map(shell_word));
    for (name, values) in args.flags.iter().filter(|(name, _)| !global(name)) {
        for value in values {
            words.extend([name.clone(), shell_word(value)]);
        }
    }
    words.extend(args.switches.iter().filter(|name| !global(name)).cloned());
    words.join(" ")
}

/// The usage error for one word more than the `taken` words a command takes.
/// A word with a digit in it is the value of `flag`, left out by someone who
/// types `fa tb FY2026-P03`: the fix is the same command with the flag in its
/// place, followed by `needs`, what it still lacks. Any other word gets
/// `usage_line`.
pub(super) fn stray_word(
    args: &Args,
    taken: usize,
    what: &str,
    flag: Option<&str>,
    needs: &str,
    usage_line: &str,
) -> Fail {
    let stray = args.positional.get(taken..).unwrap_or_default();
    let fix = match (stray, flag) {
        ([word], Some(flag)) if word.bytes().any(|byte| byte.is_ascii_digit()) => {
            command_again(args, taken, &[flag, word]) + needs
        }
        _ => usage_line.to_string(),
    };
    usage(
        format!("unexpected {what} argument `{}`", stray.join(" ")),
        fix,
    )
}

/// The token file is deliberately absent from bound argv and daemon frames.
/// A literal placeholder fails closed until the holder supplies that same file;
/// omitting --token could silently fall back to embedded-owner authority.
pub(super) fn operator_command(args: &Args, command: &str) -> String {
    let mut command = format!("fa --token '<same-token-file>' {command}");
    for flag in ["--book", "--keys"] {
        if let Some(value) = args.flag(flag) {
            command.push_str(&format!(" {flag} {}", quoted_argument(value)));
        }
    }
    command.push_str(" --json");
    command
}

/// The `--grant` arguments with which `fa commit`, which always holds `post`,
/// rebuilds the capability a plan was admitted under. A plan binds that
/// capability's commitment, so the suggested commit names exactly the planned
/// operations: one missing or one extra is refused as a different capability.
fn commit_grants(planned: &Capability) -> String {
    planned
        .ops()
        .iter()
        .filter(|op| **op != fa::Op::Post)
        .map(|op| format!(" --grant {}", quoted_argument(op.name())))
        .collect()
}

/// The command that commits the plan this command wrote to `--plan-out`, or
/// printed: a bound MCP caller's tool, a token holder's command, or the
/// owner's, which repeats the book, keys and principal and the operations
/// (the verb's implied ones and every --grant) the plan was admitted under.
pub(crate) fn commit_plan_command(out: &Out, args: &Args, planned: &Capability) -> String {
    if !out.can_confirm() {
        return "fa_post_commit_plan".to_string();
    }
    let commit = format!(
        "commit --plan {}",
        quoted_argument(args.flag("--plan-out").unwrap_or("-"))
    );
    if out.is_bound() {
        return operator_command(args, &commit);
    }
    let mut command = format!("fa {commit}");
    for flag in ["--book", "--keys", "--as"] {
        if let Some(value) = args.flag(flag) {
            command.push_str(&format!(" {flag} {}", quoted_argument(value)));
        }
    }
    command.push_str(&commit_grants(planned));
    command.push_str(" --json");
    command
}

pub(super) const OPERATOR_PLAN_GUIDANCE: &str = "replace <same-token-file> with the original token file; reuse the same holder capability and forward data.bytes on stdin when --plan is -; attach the required independent approvals";

fn command_name(verb: &str, subcommand: Option<&str>) -> String {
    match subcommand {
        Some(sub) => format!("fa {verb} {sub}"),
        None => format!("fa {verb}"),
    }
}

/// The FA-REF-007 refusal for an unconfirmed dangerous operation: what it
/// is, that nothing was written, and its safe alternative (verbs.toml).
/// A dangerous row's safe-alternative template with this command's target
/// in place of `<code>` / `<name>` (the period, draft or register named on
/// the command line), so the refusal names a command that can be run.
fn safe_for(template: &str, args: &Args) -> String {
    let target = args
        .flag("--period")
        .or_else(|| args.positional.get(2).map(String::as_str));
    match target {
        Some(t) => template.replace("<code>", t).replace("<name>", t),
        None => template.to_string(),
    }
}

fn unconfirmed(d: &Dangerous, args: &Args) -> Fail {
    let when = match &d.condition {
        Condition::Always => String::new(),
        Condition::Grant(op) => format!(" with --grant {op}"),
        Condition::Voids => " voiding a hold".to_string(),
        Condition::ExistingCells => " over cells already materialized".to_string(),
    };
    Fail::Refusal(Refusal::new(
        CONFIRMATION_REQUIRED,
        exit::SAFETY,
        format!(
            "`{}`{when} cannot be undone in practice and was not confirmed; nothing was written",
            command_name(&d.verb, d.subcommand.as_deref())
        ),
        "plan §15.3 (dangerous operations are gated and name a safe alternative) · Appendix D FA-REF-007",
        format!(
            "{}; or, when this is intended, rerun the same command with --yes",
            safe_for(&d.safe, args)
        ),
    )
    .rerun_with(vec!["--yes".to_string()]))
}

fn unconfirmed_bound(d: &Dangerous, args: &Args) -> Fail {
    let alternative = if d.verb == "period"
        && matches!(d.subcommand.as_deref(), Some("lock" | "reopen" | "close"))
    {
        safe_for(
            &format!(
                "prepare the operation with `fa period {} <code> --dry-run`; an independent operator must review and commit it",
                d.subcommand.as_deref().unwrap_or("lock")
            ),
            args,
        )
    } else {
        safe_for(&d.safe, args)
    };
    Refusal::new(
        CONFIRMATION_REQUIRED,
        exit::SAFETY,
        format!("`{}` requires independent confirmation; MCP cannot commit this dangerous operation until confirm_plan is implemented", command_name(&d.verb, d.subcommand.as_deref())),
        "plan §15.3; fa-23r; fa-we7 (typed confirmation plans)",
        alternative,
    ).into()
}

/// The dangerous operations the command line alone shows (verbs.toml
/// `[[dangerous]]`: `always`, `grant:<op>`) are refused unless confirmed,
/// before the handler opens the book. A confirmation on a command with no
/// dangerous row is a warning, never a silent no-op.
pub(super) fn gate_from_argv(
    out: &Out,
    reg: &Registry,
    verb: &Verb,
    args: &Args,
    authority: Option<&LaunchAuthority>,
) -> Result<(), Fail> {
    let sub = if verb.subcommands.is_empty() {
        None
    } else {
        args.positional.get(1).map(String::as_str)
    };
    // Pure argv syntax check for `--confirm-plan` before opening any book.
    let _ = confirm_plan_digest(args)?;
    let mut rows = reg.dangerous_for(&verb.name, sub).peekable();
    // Planning commits nothing: the commit from the plan is what confirms.
    if period_plan_only(&verb.name, args)
        || close_task_plan_only(&verb.name, args)
        || post_plan_only(&verb.name, args)
        || correction_draft_only(&verb.name, args)
        || closing_draft_only(&verb.name, args)
        || revaluation_draft_only(&verb.name, args)
        || allocation_draft_only(&verb.name, args)
        || recovery_preview_only(&verb.name, args)
    {
        return Ok(());
    }
    if out.can_confirm() && confirmed(args) {
        // `--plan` is a file argument wherever it appears; only a bare
        // `--yes` can confirm nothing.
        if rows.peek().is_none() && args.switch("--yes") {
            out.warn(format!(
                "--yes confirms nothing here: `{}` is not an operation that needs confirmation",
                command_name(&verb.name, sub)
            ));
        }
        return Ok(());
    }
    for d in rows {
        let applies = match &d.condition {
            Condition::Always => true,
            Condition::Grant(op) => match authority {
                Some(authority) => {
                    fa_policy::Op::from_name(op).is_some_and(|op| authority.capability().holds(op))
                }
                None => args.flag_all("--grant").contains(&op.as_str()),
            },
            Condition::Voids | Condition::ExistingCells => false,
        };
        if applies {
            return Err(if out.can_confirm() {
                unconfirmed(d, args)
            } else {
                unconfirmed_bound(d, args)
            });
        }
    }
    Ok(())
}

/// A handler-decided dangerous operation (`disposition:voids`,
/// `existing-cells`) that applies: refused unless confirmed, before any
/// write. A handler gating an operation verbs.toml does not list is a
/// parity defect.
pub(crate) fn gate(
    out: &Out,
    args: &Args,
    verb: &str,
    subcommand: Option<&str>,
    condition: &Condition,
) -> Result<(), Fail> {
    if (out.can_confirm() && confirmed(args)) || post_plan_only(verb, args) {
        return Ok(());
    }
    let reg = registry()?;
    match reg
        .dangerous_for(verb, subcommand)
        .find(|d| d.condition == *condition)
    {
        Some(d) => Err(if out.can_confirm() {
            unconfirmed(d, args)
        } else {
            unconfirmed_bound(d, args)
        }),
        None => Err(Fail::Internal(format!(
            "`{}` gates `{}`, which verbs.toml [[dangerous]] does not list",
            command_name(verb, subcommand),
            condition.text()
        ))),
    }
}

/// Every supplied flag must be global or belong to the command: a subcommand
/// takes the flags its own synopsis names (verbs.toml). A handler never reads
/// another subcommand's flag, so `fa recon post --draft` would post to the
/// trunk as if the flag were not there. `typed` holds the command words before
/// an alias was expanded: the refusal names that command, the flags of its
/// synopsis, and the subcommands that do take the flag. Every command takes
/// `--grant`, and not every handler asks for a right, so a right that does not
/// exist is refused here too.
pub(super) fn check_flags(
    reg: &Registry,
    verb: Option<&Verb>,
    args: &Args,
    typed: &[String],
) -> Result<(), Fail> {
    let supplied = args.flags.keys().chain(args.switches.iter());
    let sub = args.positional.get(1).map(String::as_str);
    for flag in supplied {
        let global = reg.global.flags.contains(flag) || reg.global.switches.contains(flag);
        if global || verb.is_some_and(|v| v.takes(sub, flag)) {
            continue;
        }
        return Err(match verb {
            None => usage(
                format!("{flag} needs a command"),
                "fa --help lists the commands; e.g. fa tb --period FY2026-P03 --book <dir>",
            ),
            Some(v) => {
                let command = reg.typed_command(typed);
                let registered = |sub: &str| v.subcommands.iter().any(|s| s == sub);
                let (of, flags) = match sub.map(|sub| (sub, v.flags_of(sub))) {
                    Some((sub, own)) if registered(sub) || !own.is_empty() => {
                        (command.as_str(), own)
                    }
                    _ => (
                        v.name.as_str(),
                        v.flags
                            .iter()
                            .chain(&v.switches)
                            .map(String::as_str)
                            .collect(),
                    ),
                };
                let owners: Vec<&str> = v
                    .subcommands
                    .iter()
                    .map(String::as_str)
                    .filter(|owner| v.takes(Some(owner), flag))
                    .collect();
                usage(
                    if owners.is_empty() {
                        format!("{flag} is not a flag of `fa {command}`")
                    } else {
                        format!(
                            "{flag} is not a flag of `fa {command}`; it belongs to {} {}",
                            v.name,
                            owners.join("|")
                        )
                    },
                    if flags.is_empty() {
                        format!(
                            "`fa {command}` takes only the global flags; see `fa {command} --help`"
                        )
                    } else {
                        format!(
                            "flags of `fa {of}`: {}; see `fa {command} --help`",
                            flags.join(", ")
                        )
                    },
                )
            }
        });
    }
    granted(VId(0), &args.flag_all("--grant")).map(drop)
}

/// The capability of an owner at the keyboard: `holder` with the rights `ops`,
/// by their registered names.
pub(super) fn granted(holder: VId, ops: &[&str]) -> Result<Capability, Fail> {
    Capability::embedded(holder, ops).map_err(|e| {
        usage(
            e.to_string(),
            "--grant takes a registered op name; `fa capabilities --json` lists them",
        )
    })
}

/// A subcommand the registry admitted but this handler does not implement:
/// a parity defect between verbs.toml and the binary, never a usage error.
pub(crate) fn unhandled(verb: &str, sub: Option<&str>) -> Fail {
    Fail::Internal(format!(
        "registered subcommand `{verb} {}` has no handler in this build",
        sub.unwrap_or("")
    ))
}
