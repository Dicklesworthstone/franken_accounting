//! Review-artifact approval dispatch, allocation method/target/bracket/dimension
//! parsers, and reviewed-allocation emission (extracted from `cli.rs`, `fa-r8zg.5`).

use std::path::{Path, PathBuf};

use fa::book::Book;
use fa::{
    AllocationMethod, AllocationPosting, AllocationReview, AllocationTarget,
    BalanceAllocationReview, PostIntent, SettlementGroupReview, SettlementReview,
};
use fa_journal::Capability;
use fa_model::{EntryPayload, Id128, Oid, account_vid};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::fx::strict_object;
use crate::json::{Json, obj, s};

use super::{
    ApprovalContent, ApprovalNeed, Completion, Ctx, Fail, Files, Out, RetainedReview,
    approval_content, bound_scope_refusal, emit_approved, hex, optional_str, parse_vid,
    render_amount, req_str, side_name, steps_text, usage, write_new_output_file, write_review_file,
};

pub(super) fn approve_any_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    if bytes.starts_with(b"FA-INTENT\0") {
        return approve_post_review_bytes(ctx, args, bytes, digest);
    }
    // Only a native entry review has a class-aware approval path here.
    // Preserve the prior whole-book admission for specialized reviews.
    // They keep their own source and allocation checks; this dispatcher
    // never unwraps them into an ordinary entry review.
    if let Some(authority) = ctx.authority() {
        bound_scope_refusal(
            authority.capability(),
            &[fa_policy::Op::Read, fa_policy::Op::Approve],
            false,
            None,
            "fa approve",
            args,
        )?;
    }
    if bytes.starts_with(b"FA-BAL-REVIEW\0") || bytes.starts_with(b"FA-ALLOC-REVIEW\0") {
        approve_allocation_review_bytes(ctx, args, bytes, digest)
    } else if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0")
        || bytes.starts_with(b"FA-SETTLEMENT-REVIEW\0")
    {
        approve_settlement_review_bytes(ctx, args, bytes, digest)
    } else if bytes.starts_with(fa::SchemaControlReview::MAGIC) {
        approve_schema_review_bytes(ctx, args, bytes, digest)
    } else {
        Err(usage(
            "unrecognized review artifact format",
            "supply a review exported by `fa post --review-out`, `fa close year-end --review-out`, `fa allocate --review-out`, `fa settle --review-out`, `fa chart lot-policy set --review-out` or `fa chart limit set --review-out`",
        ))
    }
}

/// Approve a reviewed schema control: a lot policy, an asset schedule or an
/// account limit. The approver's copy must be the exact bytes `digest` names
/// before the proposal they state is signed.
fn approve_schema_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    let internal = |error: fa::IntentError| Fail::Internal(error.to_string());
    let review = fa::SchemaControlReview::decode(bytes).map_err(|error| {
        usage(
            format!("invalid schema review: {error}"),
            "supply the unchanged review saved with --review-out",
        )
    })?;
    if review.digest().map_err(internal)? != digest {
        return Err(usage(
            "schema review digest does not match",
            "supply the unchanged review with its independently retained review_digest, not its proposal_digest",
        ));
    }
    let proposal = review.reviewed();
    let proposal_digest = proposal
        .proposal_digest()
        .map_err(|error| Fail::Internal(error.to_string()))?;
    let capability = ctx.capability(args, &["read", "approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    let files = &ctx.files;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| {
            fa_policy::require(
                &capability,
                fa_policy::Op::Read,
                "approving a schema review",
            )
        })
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        if proposal.book_id != book.context().book_id {
            return Err(usage(
                "the schema review was prepared for another book",
                "name the review's own book with --book",
            ));
        }
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let approved = match &key {
        Some(key) => book.approve_signed(capability, proposal_digest, key)??,
        None => book.approve(capability, proposal_digest)??,
    };
    emit_approved(&ctx.out, &book, approved, ApprovalContent::SchemaControl)
}

/// Validate the portable, approval-free entry and the independently held
/// review digest before deriving the proposal a direct or remote caller signs.
pub(crate) fn checked_entry_approval_review(
    bytes: &[u8],
    expected_digest: [u8; 32],
) -> Result<PostIntent, Fail> {
    let review = PostIntent::decode_review(bytes).map_err(|error| {
        usage(
            format!("invalid entry approval review: {error}"),
            "supply the unchanged canonical entry review and its independently retained review_digest",
        )
    })?;
    if review
        .digest()
        .map_err(|error| Fail::Internal(format!("entry approval review digest: {error}")))?
        != expected_digest
    {
        return Err(usage(
            "entry approval review digest does not match",
            "supply the unchanged review with its independently retained review_digest, not its proposal_digest",
        ));
    }
    if !review.approvals().is_empty() {
        return Err(usage(
            "an entry approval review must contain no prior approvals",
            "approve the original unapproved review; supply each returned approval only when restoring it for posting",
        ));
    }
    Ok(review)
}

/// Approve the exact sealed entry, without reconstructing its description,
/// replacing its evidence or deriving a class from a caller-supplied flag.
/// This is an approval of a supplied proposal, not a posting rehearsal or
/// a claim that its source observations or accounting laws still hold.
fn approve_post_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    expected_digest: [u8; 32],
) -> Result<(), Fail> {
    let review = checked_entry_approval_review(bytes, expected_digest)?;
    let capability = ctx.capability(args, &["read", "approve"])?;
    // Judge the supplied proposal's actor, operation, book and class before
    // opening storage. Amount ceilings (named in the book's units), account
    // subtrees and calendar periods are resolved by the native preflight
    // before a signing-key file is read.
    fa_policy::admit_base(
        &capability,
        &fa_policy::Intent {
            principal: capability.holder(),
            trunk: true,
            op: fa_policy::Op::Approve,
            book: review.proposal().book_id,
            legs: &[],
        },
    )
    .and_then(|()| fa_policy::require_class(&capability, Some(review.proposal().class)))
    .map_err(|denial| fa_journal::policy::refusal(&denial))?;
    let routed_through_daemon = ctx.routed_through_daemon();
    let files = &ctx.files;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        book.admit_entry_approval(&capability, review.proposal())??;
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let content = approval_content(&book, &capability, review.proposal())?;
    let approved = match &key {
        Some(key) => book.approve_entry_signed(capability, review.proposal(), key)??,
        None => book.approve_entry(capability, review.proposal())??,
    };
    emit_approved(&ctx.out, &book, approved, content)
}

pub(super) fn approve_allocation_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["read", "approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    enum DecodedAllocationReview {
        Balance(Box<BalanceAllocationReview>),
        Explicit(Box<AllocationReview>),
    }
    let files = &ctx.files;
    let mut decoded = None;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| {
            fa_policy::require(
                &capability,
                fa_policy::Op::Read,
                "approving an allocation review",
            )
        })
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        decoded = Some(if bytes.starts_with(b"FA-BAL-REVIEW\0") {
            DecodedAllocationReview::Balance(Box::new(
                BalanceAllocationReview::decode(bytes).map_err(|e| {
                    usage(
                        format!("invalid balance allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?,
            ))
        } else {
            DecodedAllocationReview::Explicit(Box::new(AllocationReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                },
            )?))
        });
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let decoded =
        decoded.ok_or_else(|| Fail::Internal("decoded allocation review is missing".into()))?;
    if let Some(key) = key {
        book.sign_with_principal_key(key);
    }
    let proposal = match &decoded {
        DecodedAllocationReview::Balance(review) => review.review().proposal(),
        DecodedAllocationReview::Explicit(review) => review.proposal(),
    };
    let content = approval_content(&book, &capability, proposal)?;
    let approved = match &decoded {
        DecodedAllocationReview::Balance(review) => {
            book.approve_balance_allocation(review, digest, &capability)??
        }
        DecodedAllocationReview::Explicit(review) => {
            book.approve_allocation_review(review, digest, &capability)??
        }
    };
    emit_approved(&ctx.out, &book, approved, content)
}

pub(super) fn approve_settlement_review_bytes(
    ctx: &mut Ctx<'_>,
    args: &Args,
    bytes: &[u8],
    digest: [u8; 32],
) -> Result<(), Fail> {
    let capability = ctx.capability(args, &["read", "approve"])?;
    let routed_through_daemon = ctx.routed_through_daemon();
    enum DecodedSettlementReview {
        Group(Box<SettlementGroupReview>),
        Single(Box<SettlementReview>),
    }
    let files = &ctx.files;
    let mut decoded = None;
    let mut key = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        fa_policy::admit_base(
            &capability,
            &fa_policy::Intent {
                principal: capability.holder(),
                trunk: true,
                op: fa_policy::Op::Approve,
                book: book.context().book_id,
                legs: &[],
            },
        )
        .and_then(|()| {
            fa_policy::require(
                &capability,
                fa_policy::Op::Read,
                "approving a settlement review",
            )
        })
        .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
        .and_then(|()| fa_policy::require_class(&capability, None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.admit_current(&capability)??;
        decoded = Some(if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0") {
            DecodedSettlementReview::Group(Box::new(SettlementGroupReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid settlement group review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                },
            )?))
        } else {
            DecodedSettlementReview::Single(Box::new(SettlementReview::decode(bytes).map_err(
                |e| {
                    usage(
                        format!("invalid settlement review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                },
            )?))
        });
        key = crate::principal::load_principal_key_from_files(
            files,
            routed_through_daemon,
            args,
            "--sign-key",
        )?;
        Ok(())
    })?;
    let decoded =
        decoded.ok_or_else(|| Fail::Internal("decoded settlement review is missing".into()))?;
    if let Some(key) = key {
        book.sign_with_principal_key(key);
    }
    let proposal = match &decoded {
        DecodedSettlementReview::Group(review) => review.proposal(),
        DecodedSettlementReview::Single(review) => review.proposal(),
    };
    let content = approval_content(&book, &capability, proposal)?;
    let approved = match &decoded {
        DecodedSettlementReview::Group(review) => {
            book.approve_settlement_group_review(review, digest, &capability)??
        }
        DecodedSettlementReview::Single(review) => {
            book.approve_settlement_review(review, digest, &capability)??
        }
    };
    emit_approved(&ctx.out, &book, approved, content)
}

/// An allocation reads the book and posts to it: the presented capability
/// is the principal's and is current (not expired or revoked) before
/// anything is read or written.
pub(super) fn admit_allocation(book: &Book, who: VId, capability: &Capability) -> Result<(), Fail> {
    let _ = book.read_scope(who, capability)??;
    Ok(())
}

/// A saved handoff must match its original authority and independent digest
/// before the native plan can prepare its driver Workpaper.
pub(super) fn admit_allocation_restore(
    book: &Book,
    capability: &Capability,
    proposal: &fa_model::EntryPayload,
    verify: impl FnOnce() -> Result<(), fa::AllocationReviewError>,
) -> Result<(), Fail> {
    let legs: Vec<_> = proposal
        .legs
        .iter()
        .map(|leg| (leg.amount.unit, leg.amount.mantissa))
        .collect();
    fa_policy::admit_for_post(
        capability,
        &fa_policy::Intent {
            principal: proposal.principal_ref,
            trunk: true,
            op: fa_policy::Op::Post,
            book: book.context().book_id,
            legs: &legs,
        },
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal_in(book.context(), &denial)))?;
    if proposal.book_id != book.context().book_id || proposal.branch_id != Id128::TRUNK {
        return Err(usage(
            "the saved allocation review belongs to a different book or branch",
            "restore the original review in its source book",
        ));
    }
    verify().map_err(allocation_review_refusal)
}

pub(super) fn allocation_review_refusal(error: fa::AllocationReviewError) -> Fail {
    Fail::Refusal(fa_journal::Refusal::new(
        fa_journal::refusal::code::PLAN_INVALIDATED,
        fa_journal::refusal::exit::CONFLICT,
        error.to_string(),
        "plan §6.3 / §10.4 (exact allocation review)",
        "use the unchanged saved review and its independently retained digest",
    ))
}

/// Adds the allocation's driver evidence to the caller's, keeping the list
/// strictly ascending as the entry codec requires (`EntryPayload::validate`,
/// fa-model). The driver's oid depends on the book id, so appending it
/// unsorted refused about half of all `fa allocate --evidence` calls.
pub(super) fn with_driver_evidence(
    evidence: &mut Vec<fa_model::EvidenceRef>,
    driver: fa_model::EvidenceRef,
) {
    if !evidence.contains(&driver) {
        evidence.push(driver);
        evidence.sort_unstable();
    }
}

fn parse_rounding_law(name: &str) -> Result<fa_money::RoundingLaw, Fail> {
    match name {
        "HalfEven" | "half_even" | "half-even" => Ok(fa_money::RoundingLaw::HalfEven),
        "HalfUp" | "half_up" | "half-up" => Ok(fa_money::RoundingLaw::HalfUp),
        "HalfDown" | "half_down" | "half-down" => Ok(fa_money::RoundingLaw::HalfDown),
        "HalfAwayFromZero" | "half_away_from_zero" => Ok(fa_money::RoundingLaw::HalfAwayFromZero),
        "HalfTowardZero" | "half_toward_zero" => Ok(fa_money::RoundingLaw::HalfTowardZero),
        "Down" | "down" | "TowardZero" | "toward_zero" => Ok(fa_money::RoundingLaw::TowardZero),
        "Up" | "up" | "AwayFromZero" | "away_from_zero" => Ok(fa_money::RoundingLaw::AwayFromZero),
        "Floor" | "floor" | "TowardNegativeInfinity" => Ok(fa_money::RoundingLaw::Floor),
        "Ceiling" | "ceiling" | "TowardPositiveInfinity" => Ok(fa_money::RoundingLaw::Ceiling),
        other => Err(usage(
            format!("unknown rounding law `{other}`"),
            "rounding: HalfEven|HalfUp|HalfDown|HalfAwayFromZero|HalfTowardZero|TowardZero|AwayFromZero|Floor|Ceiling",
        )),
    }
}

/// Refuses a document that states one value under two of its accepted names:
/// only one of them would be read.
fn one_name(doc: &Json, names: &[&str], what: &str) -> Result<(), Fail> {
    let given: Vec<&str> = names
        .iter()
        .copied()
        .filter(|name| doc.get(name).is_some())
        .collect();
    if let [first, second, ..] = given.as_slice() {
        return Err(usage(
            format!("{what}: `{first}` and `{second}` name the same field"),
            format!("keep `{first}` or `{second}`, not both"),
        ));
    }
    Ok(())
}

pub(super) fn parse_allocation_method(
    doc: &Json,
    book_id: Id128,
) -> Result<AllocationMethod, Fail> {
    const WHAT: &str = "allocation intent";
    one_name(doc, &["method", "law"], WHAT)?;
    one_name(doc, &["recipient", "residual_account"], WHAT)?;
    let method_name = match optional_str(doc, "method", WHAT)? {
        Some(name) => name,
        None => optional_str(doc, "law", WHAT)?.unwrap_or("largest_remainder"),
    };
    if doc.get("brackets").is_some() && !matches!(method_name, "tiered" | "Tiered") {
        return Err(usage(
            "only method tiered accepts a bracket schedule",
            "select method: tiered, or remove brackets",
        ));
    }
    if !matches!(
        method_name,
        "pro_rata_residual_to_named" | "ProRataResidualToNamed" | "pro_rata"
    ) && let Some(field) = ["rounding", "recipient", "residual_account"]
        .into_iter()
        .find(|field| doc.get(field).is_some())
    {
        return Err(usage(
            format!("allocation method `{method_name}` does not use `{field}`"),
            format!("select method: pro_rata_residual_to_named, or remove `{field}`"),
        ));
    }
    match method_name {
        "largest_remainder" | "LargestRemainder" | "hamilton" => {
            Ok(AllocationMethod::LargestRemainder)
        }
        "waterfall" | "Waterfall" => Ok(AllocationMethod::Waterfall),
        "tiered" | "Tiered" => Ok(AllocationMethod::Tiered {
            // Bounds in amount notation are resolved after the source unit.
            brackets: Vec::new(),
        }),
        "equal_split_residual_first" | "EqualSplitResidualFirst" | "equal_split" => {
            Ok(AllocationMethod::EqualSplitResidualFirst)
        }
        "by_units_then_value" | "ByUnitsThenValue" => {
            // Read both exact keys together with the ordered destinations.
            Ok(AllocationMethod::ByUnitsThenValue { values: Vec::new() })
        }
        "pro_rata_residual_to_named" | "ProRataResidualToNamed" | "pro_rata" => {
            let rounding = match optional_str(doc, "rounding", WHAT)? {
                Some(r) => parse_rounding_law(r)?,
                None => fa_money::RoundingLaw::HalfEven,
            };
            let recipient = doc
                .get("recipient")
                .or_else(|| doc.get("residual_account"))
                .ok_or_else(|| {
                    usage(
                        "allocation method pro_rata requires a residual recipient",
                        "recipient: \"6099\", or {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}}",
                    )
                })?;
            let recipient_code = match recipient {
                Json::Str(code) => code.as_str(),
                Json::Obj(_) => {
                    strict_object(
                        recipient,
                        &["account", "dimensions", "dims"],
                        "allocation recipient",
                        "recipient: {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}}",
                    )?;
                    req_str(recipient, "account", "allocation recipient")?
                }
                _ => {
                    return Err(usage(
                        "allocation recipient must name an account or a complete target cell",
                        "recipient: \"6099\", or {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}}",
                    ));
                }
            };
            // Dimensional destinations are resolved after the ordered target
            // list is parsed, so an ambiguous account never selects a cell.
            let recipient = account_vid(book_id, recipient_code).0;
            Ok(AllocationMethod::ProRataResidualToNamed {
                rounding,
                recipient,
            })
        }
        other => Err(usage(
            format!("unknown allocation method `{other}`"),
            "method: largest_remainder|pro_rata_residual_to_named|waterfall|tiered|equal_split_residual_first|by_units_then_value",
        )),
    }
}

fn allocation_method_name(method: &AllocationMethod) -> &'static str {
    match method {
        AllocationMethod::LargestRemainder => "largest_remainder",
        AllocationMethod::ProRataResidualToNamed { .. } => "pro_rata_residual_to_named",
        AllocationMethod::Waterfall => "waterfall",
        AllocationMethod::Tiered { .. } => "tiered",
        AllocationMethod::EqualSplitResidualFirst => "equal_split_residual_first",
        AllocationMethod::ByUnitsThenValue { .. } => "by_units_then_value",
    }
}

fn parse_allocation_integer(value: Option<&Json>, what: &str, key: &str) -> Result<u128, Fail> {
    let parsed = match value {
        Some(Json::Int(value)) => u128::try_from(*value).ok(),
        Some(Json::Str(value))
            if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            value.parse::<u128>().ok()
        }
        _ => None,
    };
    parsed.ok_or_else(|| {
        usage(
            format!("{what}: `{key}` must be an explicit non-negative integer"),
            "by_units_then_value targets require basis (quantity) and value; use integer JSON numbers or unsigned decimal strings through u128::MAX",
        )
    })
}

pub(super) struct ParsedAllocationTargets {
    pub(super) method: AllocationMethod,
    pub(super) targets: Vec<AllocationTarget>,
    pub(super) cells: Vec<fa::AllocationTargetCell>,
}

pub(super) fn parse_allocation_targets(
    doc: &Json,
    book: &Book,
    effective_date: DateDay,
    method: AllocationMethod,
    unit: fa_money::UnitId,
    source_dimensions: &[(u32, VId)],
) -> Result<ParsedAllocationTargets, Fail> {
    let book_id = book.context().book_id;
    let units = &book.context().units;
    let entity = crate::dimension::intent_entity(doc, "allocation intent", book_id)?;
    let targets_arr = doc
        .get("targets")
        .and_then(Json::as_arr)
        .ok_or_else(|| {
            usage(
                "allocation intent requires a `targets` array",
                "targets: [{\"account\": \"5100\", \"basis\": 60}, {\"account\": \"5200\", \"basis\": 40}]",
            )
        })?;
    if targets_arr.len() > fa_journal::allocation::MAX_POSTING_TARGETS {
        return Err(usage(
            "allocation has more than 1024 targets",
            "split the allocation into separately reviewed postings",
        ));
    }
    let recipient = doc.get("recipient").or_else(|| doc.get("residual_account"));
    let dimensional = targets_arr
        .iter()
        .any(|target| target.get("dimensions").is_some() || target.get("dims").is_some())
        || matches!(recipient, Some(Json::Obj(_)));
    let mut out = Vec::with_capacity(targets_arr.len());
    let mut cells = Vec::new();
    let two_key = matches!(&method, AllocationMethod::ByUnitsThenValue { .. });
    let mut values = Vec::new();
    for (i, item) in targets_arr.iter().enumerate() {
        let what = format!("targets[{i}]");
        strict_object(
            item,
            &[
                "account",
                "basis",
                "weight",
                "cap",
                "value",
                "dimensions",
                "dims",
            ],
            &what,
            "targets: [{\"account\": \"5100\", \"basis\": 60, \"dimensions\": {\"cost_center\": \"SALES\"}}]",
        )?;
        if item.get("value").is_some() && !two_key {
            return Err(usage(
                format!("{what}: only by_units_then_value accepts a secondary `value`"),
                "select method: by_units_then_value and supply basis and value for every target",
            ));
        }
        if two_key {
            if item.get("weight").is_some() || item.get("cap").is_some() {
                return Err(usage(
                    format!("{what}: by_units_then_value requires quantity in `basis`"),
                    "remove weight and cap; supply explicit basis and value for every target",
                ));
            }
            values.push(parse_allocation_integer(item.get("value"), &what, "value")?);
        }
        one_name(item, &["basis", "weight", "cap"], &what)?;
        let account_code = req_str(item, "account", &what)?;
        let account = account_vid(book_id, account_code);
        let id = if dimensional {
            let cell = fa::AllocationTargetCell {
                account,
                dimensions: if item.get("dimensions").is_some() || item.get("dims").is_some() {
                    parse_allocation_dimensions(item, &what, book_id, entity)?
                } else {
                    source_dimensions.to_vec()
                },
            };
            let id = cell.identity()?;
            cells.push(cell);
            id
        } else {
            account.0
        };
        let basis_val = item
            .get("basis")
            .or_else(|| item.get("weight"))
            .or_else(|| item.get("cap"));
        let basis = if two_key {
            parse_allocation_integer(item.get("basis"), &what, "basis")?
        } else {
            match basis_val {
                Some(Json::Int(n)) => u128::try_from(*n).map_err(|_| {
                    usage(
                        format!("{what}: basis must be a non-negative integer"),
                        "basis: non-negative integer weight or cap",
                    )
                })?,
                Some(Json::Str(text)) => {
                    if let Ok(n) = text.parse::<u128>() {
                        n
                    } else {
                        let amt = fa_journal::parse_amount_on(
                            units,
                            book.unit_cutovers(),
                            text,
                            effective_date,
                        )
                        .map_err(|e| {
                            usage(
                                format!("{what}: basis `{text}`: {e:?}"),
                                "basis: non-negative integer weight, or exact amount string for waterfall cap",
                            )
                        })?;
                        if amt.unit != unit || amt.mantissa < 0 {
                            return Err(usage(
                                format!(
                                    "{what}: basis amount must be non-negative in the allocation unit"
                                ),
                                "use the same unit as the allocation source",
                            ));
                        }
                        amt.mantissa.unsigned_abs()
                    }
                }
                Some(_) => {
                    return Err(usage(
                        format!("{what}: basis must be a non-negative integer"),
                        "basis: 100",
                    ));
                }
                None if matches!(
                    method,
                    AllocationMethod::EqualSplitResidualFirst | AllocationMethod::Tiered { .. }
                ) =>
                {
                    1
                }
                None => {
                    return Err(usage(
                        format!("{what}: missing `basis` (or `weight`/`cap`)"),
                        "targets: [{\"account\": \"5100\", \"basis\": 1}]",
                    ));
                }
            }
        };
        out.push(AllocationTarget { id, basis });
    }
    let method = match method {
        AllocationMethod::ByUnitsThenValue { .. } => AllocationMethod::ByUnitsThenValue { values },
        AllocationMethod::Tiered { .. } => AllocationMethod::Tiered {
            brackets: parse_allocation_brackets(doc, book, effective_date, unit, out.len())?,
        },
        AllocationMethod::ProRataResidualToNamed {
            rounding,
            recipient: account,
        } if dimensional => {
            let matches: Vec<_> = match recipient {
                Some(recipient_doc @ Json::Obj(_)) => {
                    let cell = fa::AllocationTargetCell {
                        account: VId(account),
                        dimensions: if recipient_doc.get("dimensions").is_some()
                            || recipient_doc.get("dims").is_some()
                        {
                            parse_allocation_dimensions(
                                recipient_doc,
                                "recipient",
                                book_id,
                                entity,
                            )?
                        } else {
                            source_dimensions.to_vec()
                        },
                    };
                    cells
                        .iter()
                        .enumerate()
                        .filter(|(_, target)| **target == cell)
                        .map(|(i, _)| i)
                        .collect()
                }
                _ => cells
                    .iter()
                    .enumerate()
                    .filter(|(_, cell)| cell.account.0 == account)
                    .map(|(i, _)| i)
                    .collect(),
            };
            let [index] = matches.as_slice() else {
                return Err(usage(
                    "allocation residual recipient must identify exactly one declared target cell",
                    "use recipient: {\"account\":\"6100\",\"dimensions\":{\"cost_center\":\"SALES\"}} when an account has multiple targets",
                ));
            };
            AllocationMethod::ProRataResidualToNamed {
                rounding,
                recipient: out[*index].id,
            }
        }
        method => method,
    };
    Ok(ParsedAllocationTargets {
        method,
        targets: out,
        cells,
    })
}

fn parse_allocation_brackets(
    doc: &Json,
    book: &Book,
    effective_date: DateDay,
    unit: fa_money::UnitId,
    target_count: usize,
) -> Result<Vec<fa::AllocationBracket>, Fail> {
    let units = &book.context().units;
    let rows = doc.get("brackets").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            "tiered allocation requires an ordered brackets array",
            "brackets: [{\"upper_bound\":\"100.00 USD\",\"weights\":[9,1]}, {\"upper_bound\":\"unbounded\",\"weights\":[8,2]}]",
        )
    })?;
    if rows.is_empty()
        || rows.len() > fa_money::allocation::MAX_ALLOCATION_BRACKETS
        || target_count == 0
        || rows
            .len()
            .checked_mul(target_count)
            .is_none_or(|cells| cells > fa_money::allocation::MAX_ALLOCATION_BRACKET_WEIGHTS)
    {
        return Err(usage(
            "tiered allocation requires 1 through 64 brackets and at most 4096 bracket weights",
            "supply a complete bounded schedule over the declared targets",
        ));
    }
    let mut brackets = Vec::with_capacity(rows.len());
    let mut lower = 0;
    for (index, row) in rows.iter().enumerate() {
        let what = format!("brackets[{index}]");
        let Json::Obj(fields) = row else {
            return Err(usage(
                format!("{what}: bracket must be an object"),
                "provide upper_bound and weights",
            ));
        };
        if fields.len() != 2
            || fields
                .iter()
                .any(|(name, _)| !matches!(name.as_str(), "upper_bound" | "weights"))
        {
            return Err(usage(
                format!("{what}: a bracket has exactly upper_bound and weights"),
                "remove unknown fields and retain every band's explicit bound and weights",
            ));
        }
        let upper_bound = match row.get("upper_bound") {
            Some(Json::Int(value)) => u128::try_from(*value).map_err(|_| {
                usage(
                    format!("{what}: upper_bound must be positive"),
                    "use a cumulative native-mantissa bound",
                )
            })?,
            Some(Json::Str(value)) if value == "unbounded" => u128::MAX,
            Some(Json::Str(value)) => match value.parse::<u128>() {
                Ok(value) => value,
                Err(_) => {
                    let amount = fa_journal::parse_amount_on(
                        units,
                        book.unit_cutovers(),
                        value,
                        effective_date,
                    )
                    .map_err(|error| {
                        usage(format!("{what}: upper_bound `{value}`: {error:?}"), "use an exact amount in the source unit, an integer magnitude or unbounded")
                    })?;
                    if amount.unit != unit || amount.mantissa < 0 {
                        return Err(usage(
                            format!("{what}: upper_bound must be nonnegative in the source unit"),
                            "use the allocation's native unit",
                        ));
                    }
                    amount.mantissa.unsigned_abs()
                }
            },
            _ => {
                return Err(usage(
                    format!("{what}: missing or invalid upper_bound"),
                    "provide a cumulative amount or unbounded",
                ));
            }
        };
        if upper_bound <= lower {
            return Err(usage(
                format!("{what}: cumulative upper bounds must be positive and strictly increasing"),
                "order marginal bands by their upper bounds; unbounded can only be last",
            ));
        }
        let weights = row.get("weights").and_then(Json::as_arr).ok_or_else(|| {
            usage(
                format!("{what}: missing weights array"),
                "give one nonnegative integer weight for each target, in target order",
            )
        })?;
        if weights.len() != target_count {
            return Err(usage(
                format!("{what}: weights must match all {target_count} targets"),
                "retain zero weights and the declared target order",
            ));
        }
        let weights = weights
            .iter()
            .map(|weight| {
                match weight {
                    Json::Int(value) => u128::try_from(*value).ok(),
                    Json::Str(value) => value.parse::<u128>().ok(),
                    _ => None,
                }
                .ok_or_else(|| {
                    usage(
                        format!("{what}: each weight must be a nonnegative integer"),
                        "use an integer or an unsigned integer string",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if weights.iter().all(|weight| *weight == 0) {
            return Err(usage(
                format!("{what}: weights sum to zero"),
                "give at least one target a positive weight in every bracket",
            ));
        }
        brackets.push(fa::AllocationBracket {
            upper_bound,
            weights,
        });
        lower = upper_bound;
    }
    Ok(brackets)
}

/// The dimensions of one allocation cell. `entity` is the company the intent
/// names: an entry balances per company, so it holds for the source and for
/// every target, whatever else a cell names.
pub(super) fn parse_allocation_dimensions(
    doc: &Json,
    what: &str,
    book_id: Id128,
    entity: Option<(u32, VId)>,
) -> Result<Vec<(u32, VId)>, Fail> {
    if doc.get("dimensions").is_some() && doc.get("dims").is_some() {
        return Err(usage(
            format!("{what}: dimensions and dims name the same field"),
            "supply just one dimension set",
        ));
    }
    let Some(dims) = doc.get("dimensions").or_else(|| doc.get("dims")) else {
        return Ok(entity.into_iter().collect());
    };
    if matches!(dims, Json::Obj(_)) {
        let wrapper = obj(vec![("dimensions", dims.clone())]);
        let mut dimensions = crate::dimension::leg_dimensions(&wrapper, what, book_id)?;
        dimensions.extend(entity);
        dimensions.sort_by_key(|(id, _)| *id);
        return Ok(dimensions);
    }
    let Some(arr) = dims.as_arr() else {
        return Err(usage(
            format!(
                "{what}: dimensions must be an object of value codes or an array of dimension identities"
            ),
            "dimensions: {\"cost_center\":\"ENG\"}, or [{\"dimension\": 1, \"value\": \"<32-hex-vid>\"}]",
        ));
    };
    let mut out: Vec<(u32, VId)> = entity.into_iter().collect();
    for (i, item) in arr.iter().enumerate() {
        let what = format!("{what}.dimensions[{i}]");
        strict_object(
            item,
            &["dimension", "value"],
            &what,
            "dimensions: [{\"dimension\": 1, \"value\": \"<32-hex-vid>\"}]",
        )?;
        let dim = match item.get("dimension") {
            Some(Json::Int(n)) => u32::try_from(*n).map_err(|_| {
                usage(
                    format!("{what}: dimension id out of u32 range"),
                    "dimension: 1",
                )
            })?,
            _ => {
                return Err(usage(
                    format!("{what}: missing integer `dimension`"),
                    "dimension: 1",
                ));
            }
        };
        let val_s = req_str(item, "value", &what)?;
        let vid = parse_vid(val_s, &format!("{what}.value"))?;
        out.push((dim, vid));
    }
    out.sort_by_key(|(id, _)| *id);
    if out.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(usage(
            format!("{what}: dimensions names a dimension twice"),
            "an allocation cell carries one value of each dimension; dimension 1 is the company that `entity` names",
        ));
    }
    Ok(out)
}

pub(crate) fn plan_dimensions_json(dimensions: &[(u32, VId)]) -> Json {
    Json::Arr(
        dimensions
            .iter()
            .map(|(dimension, value)| {
                obj(vec![
                    ("dimension", Json::Int(i128::from(*dimension))),
                    ("value", s(format!("{:032x}", value.0))),
                ])
            })
            .collect(),
    )
}

pub(super) fn plan_dimensions_text(dimensions: &[(u32, VId)]) -> String {
    if dimensions.is_empty() {
        return String::new();
    }
    format!(
        " [{}]",
        dimensions
            .iter()
            .map(|(dimension, value)| format!(
                "{}={:032x}",
                crate::dimension::code_of(*dimension),
                value.0
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub(super) fn render_proposal_legs(
    book: &Book,
    capability: &Capability,
    proposal: &EntryPayload,
) -> Result<(Vec<Json>, Vec<String>), Fail> {
    let accounts: std::collections::BTreeMap<_, _> = book
        .accounts(capability)??
        .into_iter()
        .map(|a| (a.vid, a))
        .collect();
    let mut human_legs = Vec::new();
    let legs = proposal
        .legs
        .iter()
        .enumerate()
        .map(|(ordinal, leg)| {
            let account = accounts.get(&leg.account_ref).ok_or_else(|| {
                usage(
                    format!(
                        "allocation/settlement leg {ordinal} names an unknown account {:032x}",
                        leg.account_ref.0
                    ),
                    "fa chart list shows the installed account codes",
                )
            })?;
            let amount = render_amount(leg.amount, &book.context().units)?;
            let side = side_name(leg.side);
            human_legs.push(format!(
                "  {ordinal}: {side} {} ({}) {amount}{}",
                account.code,
                account.name,
                plan_dimensions_text(&leg.dimension_set)
            ));
            Ok(obj(vec![
                ("ordinal", Json::Int(ordinal as i128)),
                ("account", s(&account.code)),
                ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
                ("side", s(side)),
                ("amount", s(amount)),
                ("dimensions", plan_dimensions_json(&leg.dimension_set)),
            ]))
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    Ok((legs, human_legs))
}

fn allocation_export_target(files: &Files, path: &str, flag: &str) -> Result<PathBuf, Fail> {
    let target = files.resolve(path);
    let unavailable = |reason: &str| {
        usage(
            format!("cannot create {flag} file {path}: {reason}"),
            format!("choose a new path for {flag} in an existing directory"),
        )
    };
    let name = target.file_name().filter(|name| {
        path != "-"
            && !path.is_empty()
            && target
                .as_os_str()
                .as_encoded_bytes()
                .ends_with(name.as_encoded_bytes())
    });
    let name = name.ok_or_else(|| unavailable("expected a file name"))?;
    let parent = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|error| unavailable(&format!("cannot resolve output directory: {error}")))?;
    if !parent.is_dir() {
        return Err(unavailable("output directory is not a directory"));
    }
    let resolved = parent.join(name);
    match std::fs::symlink_metadata(&resolved) {
        Ok(_) => Err(unavailable("destination already exists")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(unavailable(&error.to_string())),
    }
}

fn same_allocation_export_directory(review: &Path, workpaper: &Path) -> bool {
    if review == workpaper {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Canonicalization can preserve different case spellings of one directory.
        std::fs::metadata(review)
            .ok()
            .zip(std::fs::metadata(workpaper).ok())
            .is_some_and(|(review, workpaper)| {
                review.dev() == workpaper.dev() && review.ino() == workpaper.ino()
            })
    }
    #[cfg(not(unix))]
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_allocation_reviewed(
    out: &Out,
    book: &Book,
    capability: &Capability,
    files: &Files,
    args: &Args,
    kind: &str,
    source_code: &str,
    source_period: Option<&str>,
    source_digest: Option<[u8; 32]>,
    posting: &AllocationPosting,
    proposal: &EntryPayload,
    review_digest: [u8; 32],
    proposal_digest: [u8; 32],
    driver_oid: Oid,
    bytes: &[u8],
) -> Result<(), Fail> {
    crate::fx::admit_reviewed(book, proposal)?;
    let review_out = args.flag("--review-out");
    let workpaper = args
        .flag("--workpaper-out")
        .map(|path| -> Result<_, Fail> {
            let driver_target = allocation_export_target(files, path, "--workpaper-out")?;
            if let Some(review_path) = review_out {
                let review_target = allocation_export_target(files, review_path, "--review-out")?;
                let review_name = review_target.file_name();
                let driver_name = driver_target.file_name();
                // Reject ASCII case aliases even on case-sensitive filesystems.
                if review_name.zip(driver_name).is_some_and(|(review, driver)| {
                    review
                        .as_encoded_bytes()
                        .eq_ignore_ascii_case(driver.as_encoded_bytes())
                }) && review_target
                    .parent()
                    .zip(driver_target.parent())
                    .is_some_and(|(review, driver)| same_allocation_export_directory(review, driver))
                {
                    let message = if review_name == driver_name {
                        "--review-out and --workpaper-out name the same file"
                    } else {
                        "--review-out and --workpaper-out differ only by ASCII case in the same directory"
                    };
                    return Err(usage(
                        message,
                        "choose distinct new output files for the review and its Workpaper",
                    ));
                }
            }
            Ok((path, posting.basis_bytes()?))
        })
        .transpose()?;
    if let Some(path) = review_out {
        write_review_file(files, path, bytes)?;
    }
    if let Some((path, basis)) = workpaper {
        write_new_output_file(
            files,
            path,
            &basis,
            "allocation Workpaper",
            "--workpaper-out",
        )?;
    }
    out.at_book(book)?;
    let (legs, human_legs) = render_proposal_legs(book, capability, proposal)?;
    let total_str = render_amount(posting.request.total, &book.context().units)?;
    let method_str = allocation_method_name(&posting.request.method);
    let side_str = side_name(posting.source_side);
    let review_hex = hex(&review_digest);
    let proposal_hex = hex(&proposal_digest);
    let driver_hex = hex(&driver_oid.0);
    let encoded = hex(bytes);
    let (two_key_basis, basis_text) = match &posting.request.method {
        AllocationMethod::ByUnitsThenValue { values } => {
            let mut rows = Vec::with_capacity(values.len());
            let mut lines = Vec::with_capacity(values.len());
            for (target, value) in posting.request.targets.iter().zip(values) {
                let target_id = format!("{:032x}", target.id);
                rows.push(obj(vec![
                    ("target_id", s(&target_id)),
                    ("quantity", s(target.basis.to_string())),
                    ("value", s(value.to_string())),
                ]));
                lines.push(format!(
                    "  {target_id}: quantity {}, secondary value {value}",
                    target.basis
                ));
            }
            (
                Json::Arr(rows),
                format!(
                    "\nBasis in target order (value breaks equal remainder ties):\n{}",
                    lines.join("\n")
                ),
            )
        }
        _ => (Json::Null, String::new()),
    };
    let steps = Completion {
        record: "fa allocate",
        options: "",
        approval: ApprovalNeed::IfAsked,
    }
    .steps(args, &review_hex);
    let human = format!(
        "Reviewed {kind} allocation from {source_code} ({side_str} {total_str}, {method_str})\nReview digest: {review_hex}\nProposal digest: {proposal_hex}\nDriver workpaper: {driver_hex}\n{}{basis_text}{}",
        human_legs.join("\n"),
        steps_text(&steps)
    );
    out.event_with_actions(
        "allocation_reviewed",
        vec![
            ("kind", s(kind)),
            ("source", s(source_code)),
            ("source_period", source_period.map_or(Json::Null, s)),
            (
                "source_digest",
                source_digest.map_or(Json::Null, |d| s(hex(&d))),
            ),
            ("source_side", s(side_str)),
            ("total", s(total_str)),
            ("method", s(method_str)),
            ("two_key_basis", two_key_basis),
            ("review_digest", s(review_hex)),
            ("proposal_digest", s(proposal_hex)),
            ("driver_document_oid", s(driver_hex)),
            ("legs", Json::Arr(legs)),
            ("bytes", s(encoded)),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &human,
        &steps,
    );
    Ok(())
}
