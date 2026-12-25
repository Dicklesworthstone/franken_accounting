//! `fa allocate` and `fa settle` command handlers and review-stage helpers
//! (plan §5.7, §6.3, §10.4; extracted from `cli.rs` in Wave 6, `fa-r8zg.5`).

use fa::book::Book;
use fa::{
    AllocationPosting, AllocationRequest, AllocationReview, BalanceAllocationRequest,
    BalanceAllocationReview, PostIntent, SettlementGroupRequest, SettlementGroupReview,
    SettlementLegSelection, SettlementPostRequest, SettlementReview,
};
use fa_journal::{Refusal, exit};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, Id128, Oid, PeriodRef, account_vid};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::document;
use crate::fx::strict_object;
use crate::json::{Json, obj, s};

use super::{
    Ctx, Fail, Files, Out, admit_allocation, admit_allocation_restore, allocation_review_refusal,
    approve_allocation_review_bytes, approve_settlement_review_bytes, batch_plan,
    build_proposal_from_intent, check_post_planning_options, emit_allocation_reviewed,
    emit_draft_intent_planned, emit_post_plan, emit_posted, hex, optional_str,
    parse_allocation_dimensions, parse_allocation_method, parse_allocation_targets, parse_digest,
    parse_json, parse_vid, plan_intent_into_draft, read_review_bytes, render_amount,
    render_proposal_legs, req_str, resolve_unit_on, usage, with_driver_evidence, write_review_file,
};

fn stage_allocation_review(ctx: &mut Ctx<'_>, args: &Args, draft: &str) -> Result<(), Fail> {
    const EXAMPLE: &str = "fa allocate --review <file|-|hex> --digest <review_digest> --draft <name> [--approval <vid>]...";
    if args.positional.len() != 1
        || args.flag_all("--draft").len() != 1
        || args.flag_all("--review").len() != 1
        || args.flag_all("--digest").len() != 1
        || args.flag("--intent").is_some()
        || args.flag("--period").is_some()
        || args.flag("--evidence").is_some()
        || args.flag("--review-out").is_some()
        || args.flag("--plan-out").is_some()
        || args.switch("--approve")
        || args.switch("--dry-run")
        || args.switch("--review-only")
        || args
            .flag("--branch")
            .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "an allocation draft requires one unchanged review and digest, with no request or mode overrides",
            EXAMPLE,
        ));
    }
    let capability = ctx.capability(args, &["read", "post"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Read,
        "restoring an allocation review",
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let review_arg = args.require("--review", "<file|-|hex>")?;
    let digest = parse_digest(
        args.require("--digest", "<64-hex review_digest>")?,
        "--digest",
    )?;
    let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
    let (review, source) = if bytes.starts_with(b"FA-BAL-REVIEW\0") {
        let balance = BalanceAllocationReview::decode(&bytes).map_err(|e| {
            usage(
                format!("invalid balance allocation review: {e}"),
                "supply the unchanged review exported by fa allocate --review-out",
            )
        })?;
        balance
            .verify_for(&digest)
            .map_err(allocation_review_refusal)?;
        (
            balance.review().clone(),
            Some(fa_journal::allocation::BalanceSource {
                period: balance.source_period().to_string(),
                digest: balance.source_digest(),
            }),
        )
    } else {
        let review = AllocationReview::decode(&bytes).map_err(|e| {
            usage(
                format!("invalid allocation review: {e}"),
                "supply the unchanged review exported by fa allocate --review-out",
            )
        })?;
        review
            .verify_for(&digest)
            .map_err(allocation_review_refusal)?;
        (review, None)
    };
    let proposal_digest = review
        .proposal_digest()
        .map_err(allocation_review_refusal)?;
    let approvals = args
        .flag_all("--approval")
        .into_iter()
        .map(|value| {
            Ok(fa_model::ApprovalRef {
                approval_vid: parse_vid(value, "--approval")?,
                approved_digest: proposal_digest,
            })
        })
        .collect::<Result<Vec<_>, Fail>>()?;
    let intent = PostIntent::new(review.proposal().clone(), approvals)
        .map_err(|e| usage(format!("invalid reviewed allocation intent: {e}"), EXAMPLE))?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.admit_current(&capability)??;
        Ok(())
    })?;
    // Native Plan admission checks ownership, the retained driver, the
    // exact reviewed legs and the current posting laws in one rehearsal.
    if let Some(source) = source {
        let entry = batch_plan::proposal_vid(intent.proposal())?;
        let planned =
            book.plan_balance_allocation_into_draft(capability, draft, intent, source)??;
        emit_draft_intent_planned(&ctx.out, &book, draft, entry, &planned)
    } else {
        plan_intent_into_draft(&ctx.out, &mut book, capability, draft, intent)
    }
}

pub(super) fn allocate_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    if let Some(driver_path) = args.flag("--workpaper-out")
        && (args.flag_all("--workpaper-out").len() != 1
            || driver_path.is_empty()
            || driver_path == "-"
            || args.positional.len() != 1
            || args.flag("--review").is_some()
            || args.flag("--draft").is_some()
            || args.switch("--approve")
            || !(args.flag("--review-out").is_some() || args.switch("--review-only"))
            || args.flag("--review-out") == Some(driver_path))
    {
        return Err(usage(
            "--workpaper-out requires a fresh allocation review and a distinct output file",
            "fa allocate --intent <file.json|-> --review-out <review> --workpaper-out <new-file>",
        ));
    }
    if let Some(draft) = args.flag("--draft") {
        return stage_allocation_review(ctx, args, draft);
    }
    let sub = args.positional.get(1).map(String::as_str);
    if let Some(other) = sub.filter(|s| *s != "approve") {
        return Err(usage(
            format!("`fa allocate` has no subcommand `{other}`"),
            "fa allocate --intent <file.json|->, fa allocate --review <file|-|hex> --digest <64-hex>, or fa allocate approve --review <file|-|hex> --digest <64-hex> --sign-key <key file>",
        ));
    }
    if sub == Some("approve") || args.switch("--approve") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
            || args.switch("--dry-run")
        {
            return Err(usage(
                "allocate approve takes only --review <file|-|hex>, --digest <64-hex> and --sign-key <key file>",
                "fa allocate approve --review <file|-|hex> --digest <review_digest> --sign-key <key file>",
            ));
        }
        let review_arg = args.require("--review", "<file|-|hex>")?;
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving an allocation review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_allocation_review_bytes(ctx, args, &bytes, digest);
    }

    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let dry_run = args.switch("--dry-run");
    let review_mode = args.flag("--review-out").is_some() || args.switch("--review-only");

    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
        {
            return Err(usage(
                "--review cannot be combined with --intent, --review-out, or --review-only",
                "fa allocate --review <file|-|hex> --digest <64-hex> [--approval <vid>]... [--dry-run]",
            ));
        }
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
            fa_policy::require(&capability, op, "restoring an allocation review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if !dry_run {
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        ctx.books.admit_current_before_input(args, &capability)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, out.is_bound())?;
        enum RestoredAllocation {
            Balance(Box<BalanceAllocationReview>, Vec<fa_model::ApprovalRef>),
            Explicit(Box<AllocationReview>, Vec<fa_model::ApprovalRef>),
        }
        let mut restored = None;
        // Current authority (holder, book, expiry, revocation) and review
        // integrity are admitted before the book is observed or logged.
        let mut book = ctx.books.open_admitted(args, |book| {
            admit_allocation(book, who, &capability)?;
            restored = Some(if bytes.starts_with(b"FA-BAL-REVIEW\0") {
                let review = BalanceAllocationReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid balance allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?;
                admit_allocation_restore(book, &capability, review.review().proposal(), || {
                    review.verify_for(&digest)
                })?;
                let prop_digest = review.review().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid allocation review proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                RestoredAllocation::Balance(Box::new(review), approvals)
            } else {
                let review = AllocationReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid allocation review: {e}"),
                        "supply the unchanged review exported by `fa allocate --review-out`",
                    )
                })?;
                admit_allocation_restore(book, &capability, review.proposal(), || {
                    review.verify_for(&digest)
                })?;
                let prop_digest = review.proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid allocation review proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                RestoredAllocation::Explicit(Box::new(review), approvals)
            });
            Ok(())
        })?;
        let restored = restored
            .ok_or_else(|| Fail::Internal("restored allocation review is missing".into()))?;
        let plan = match restored {
            RestoredAllocation::Balance(review, approvals) => {
                book.plan_balance_allocation_with_driver(&review, digest, approvals, &capability)??
            }
            RestoredAllocation::Explicit(review, approvals) => {
                book.plan_allocation_with_driver(&review, digest, approvals, &capability)??
            }
        };
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        return emit_posted(out, posted, "Allocation", false, None, None);
    }

    if review_mode && dry_run {
        return Err(usage(
            "cannot combine --review-out/--review-only with --dry-run",
            "export the review first, or omit --review-out/--review-only to rehearse a PostPlan with --dry-run",
        ));
    }
    let path = args.require("--intent", "allocation.json (or - for stdin)")?;
    for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
        fa_policy::require(&capability, op, "posting an allocation")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if !review_mode && !dry_run {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    strict_object(
        &doc,
        &[
            "source",
            "source_side",
            "source_period",
            "total",
            "unit",
            "dimensions",
            "dims",
            "effective_date",
            "effective_period",
            "idempotency_key",
            "description",
            "method",
            "law",
            "rounding",
            "recipient",
            "residual_account",
            "brackets",
            "targets",
            "evidence",
        ],
        "allocation intent",
        "an allocation has source, source_period (or total and source_side), effective_date, idempotency_key, method and targets: fa robot-docs examples",
    )?;
    let mut book = ctx
        .books
        .open_admitted(args, |book| admit_allocation(book, who, &capability))?;
    let book_ctx = book.context().clone();
    let source_code = req_str(&doc, "source", "allocation intent")?;
    let source_vid = account_vid(book_ctx.book_id, source_code);
    let date_s = req_str(&doc, "effective_date", "allocation intent")?;
    let effective_date = DateDay::parse(date_s).map_err(|e| {
        usage(
            format!("effective_date `{date_s}`: {e:?}"),
            "effective_date: \"YYYY-MM-DD\"",
        )
    })?;
    let effective_period =
        optional_str(&doc, "effective_period", "allocation intent")?.map(|c| PeriodRef {
            calendar: book_ctx.calendar.id.clone(),
            code: c.to_string(),
        });
    let key = req_str(&doc, "idempotency_key", "allocation intent")?;
    let description = optional_str(&doc, "description", "allocation intent")?.unwrap_or("");
    let method = parse_allocation_method(&doc, book_ctx.book_id)?;
    let dimensions = parse_allocation_dimensions(&doc, "allocation intent", book_ctx.book_id)?;

    let source_period = optional_str(&doc, "source_period", "allocation intent")?
        .or_else(|| args.flag("--period"))
        .map(str::to_string);

    if let Some(period) = source_period {
        if doc.get("total").is_some() {
            return Err(usage(
                "supply either `total` (explicit allocation) or `source_period`/`--period` (journal-derived balance allocation), not both",
                "remove `total` to derive the balance from the journal period, or remove `source_period`/`--period`",
            ));
        }
        let unit = match optional_str(&doc, "unit", "allocation intent")? {
            Some(code) => resolve_unit_on(&book, code, effective_date)
                .or_else(|| book_ctx.units.lookup(code))
                .ok_or_else(|| {
                    usage(
                        format!("unknown unit `{code}`"),
                        "use a registered unit code such as USD",
                    )
                })?,
            // An account kept in one unit is allocated in that unit. Only a
            // source that may hold several falls back to the base unit.
            None => {
                let accounts = book.accounts(&capability)??;
                let source = accounts.iter().find(|row| row.vid == source_vid);
                let unit = match source.map(|row| row.unit_policy) {
                    Some(fa_journal::UnitPolicy::Single(unit)) => unit,
                    _ => book.base_unit(),
                };
                book_ctx
                    .units
                    .get(unit)
                    .and_then(|u| resolve_unit_on(&book, &u.code, effective_date))
                    .unwrap_or(unit)
            }
        };
        let parsed =
            parse_allocation_targets(&doc, &book, effective_date, method, unit, &dimensions)?;
        let bal_req = BalanceAllocationRequest {
            source: source_vid,
            period: period.clone(),
            unit,
            dimensions,
            method: parsed.method,
            targets: parsed.targets,
            target_cells: parsed.cells,
        };
        let prepared = book.prepare_balance_allocation(&bal_req, &capability)??;
        let driver_ev = prepared.posting().driver_evidence(book_ctx.book_id)?;
        let mut evidence = document::parse_evidence(&doc, args, &mut book)?;
        with_driver_evidence(&mut evidence, driver_ev);
        let template = EntryPayload {
            schema_minor: 0,
            book_id: book_ctx.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ALLOCATION,
            effective_date,
            document_date: None,
            description: book.seal_text(description)?,
            effective_period,
            legs: Vec::new(),
            control: None,
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid(fa_model::domain_digest(
                    b"fa:intent:v1",
                    &[&book_ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
                )),
                intent_kind: 1,
            },
            principal_ref: who,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let review = BalanceAllocationReview::new(&prepared, template).map_err(|e| {
            usage(
                format!("cannot build balance allocation review: {e}"),
                "check the allocation targets and template fields",
            )
        })?;
        let review_digest = review
            .digest()
            .map_err(|e| Fail::Internal(format!("balance allocation review digest: {e}")))?;
        let proposal_digest = review
            .review()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("balance allocation proposal digest: {e}")))?;
        let bytes = review
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("balance allocation review bytes: {e}")))?;
        if review_mode {
            return emit_allocation_reviewed(
                out,
                &book,
                &capability,
                &ctx.files,
                args,
                "balance",
                source_code,
                Some(&period),
                Some(review.source_digest()),
                review.review().posting(),
                review.review().proposal(),
                review_digest,
                proposal_digest,
                driver_ev.document_oid,
                &bytes,
            );
        }
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: proposal_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book.plan_balance_allocation_with_driver(
            &review,
            review_digest,
            approvals,
            &capability,
        )??;
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, "Allocation", false, None, None)
    } else {
        let total_s = req_str(
            &doc,
            "total",
            "explicit allocation intent (or supply source_period/--period)",
        )?;
        let total = fa_journal::parse_amount_on(
            &book_ctx.units,
            book.unit_cutovers(),
            total_s,
            effective_date,
        )
        .map_err(|e| {
            usage(
                format!("total `{total_s}`: {e:?}"),
                "total: \"100.00 USD\" (positive amount in a registered unit)",
            )
        })?;
        let source_side = match req_str(&doc, "source_side", "explicit allocation intent")? {
            "debit" | "dr" | "Debit" => Side::Debit,
            "credit" | "cr" | "Credit" => Side::Credit,
            other => {
                return Err(usage(
                    format!("source_side `{other}`"),
                    "source_side: debit|credit (the side posted to the source account)",
                ));
            }
        };
        let parsed =
            parse_allocation_targets(&doc, &book, effective_date, method, total.unit, &dimensions)?;
        let posting = AllocationPosting {
            source: source_vid,
            source_side,
            dimensions,
            target_cells: parsed.cells,
            request: AllocationRequest {
                total,
                method: parsed.method,
                targets: parsed.targets,
            },
        };
        // Compute before importing any durable driver or evidence. In
        // particular, a well-formed progressive schedule may not cover the
        // requested total; that refusal must leave the book unchanged.
        posting.request.execute().map_err(|error| {
            usage(
                format!("cannot compute allocation: {error}"),
                "check that the selected law and complete allocation basis cover the total",
            )
        })?;
        let driver_ev = posting.driver_evidence(book_ctx.book_id)?;
        let mut evidence = document::parse_evidence(&doc, args, &mut book)?;
        with_driver_evidence(&mut evidence, driver_ev);
        let template = EntryPayload {
            schema_minor: 0,
            book_id: book_ctx.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ALLOCATION,
            effective_date,
            document_date: None,
            description: book.seal_text(description)?,
            effective_period,
            legs: Vec::new(),
            control: None,
            unit_totals: Vec::new(),
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid(fa_model::domain_digest(
                    b"fa:intent:v1",
                    &[&book_ctx.book_id.0, &who.0.to_le_bytes(), key.as_bytes()],
                )),
                intent_kind: 1,
            },
            principal_ref: who,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let review = AllocationReview::new(posting, template).map_err(|e| {
            usage(
                format!("cannot build allocation review: {e}"),
                "check the allocation total, source_side, and targets",
            )
        })?;
        let review_digest = review
            .digest()
            .map_err(|e| Fail::Internal(format!("allocation review digest: {e}")))?;
        let proposal_digest = review
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("allocation proposal digest: {e}")))?;
        let bytes = review
            .canonical_bytes()
            .map_err(|e| Fail::Internal(format!("allocation review bytes: {e}")))?;
        if review_mode {
            return emit_allocation_reviewed(
                out,
                &book,
                &capability,
                &ctx.files,
                args,
                "explicit",
                source_code,
                None,
                None,
                review.posting(),
                review.proposal(),
                review_digest,
                proposal_digest,
                driver_ev.document_oid,
                &bytes,
            );
        }
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: proposal_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan =
            book.plan_allocation_with_driver(&review, review_digest, approvals, &capability)??;
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, "Allocation", false, None, None)
    }
}

fn parse_settlement_targets(item: &Json, what: &str) -> Result<Vec<(VId, u16)>, Fail> {
    let arr = item.get("targets").and_then(Json::as_arr).ok_or_else(|| {
        usage(
            format!("{what}: missing `targets` array"),
            "targets: [{\"entry\": \"<32-hex-vid>\", \"ordinal\": 0}]",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, t) in arr.iter().enumerate() {
        let twhat = format!("{what}.targets[{i}]");
        strict_object(
            t,
            &["entry", "ordinal"],
            &twhat,
            "targets: [{\"entry\": \"<32-hex-vid>\", \"ordinal\": 0}]",
        )?;
        let vid_s = req_str(t, "entry", &twhat)?;
        let vid = parse_vid(vid_s, &format!("{twhat}.entry"))?;
        let ordinal = match t.get("ordinal") {
            Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
                usage(
                    format!("{twhat}: ordinal {n} is out of u16 range"),
                    "ordinal: 0-based leg index on the target entry",
                )
            })?,
            None => 0,
            _ => {
                return Err(usage(
                    format!("{twhat}: ordinal must be a non-negative integer"),
                    "ordinal: 0",
                ));
            }
        };
        out.push((vid, ordinal));
    }
    Ok(out)
}

fn parse_payment_leg(item: &Json, what: &str) -> Result<u16, Fail> {
    match item.get("payment_leg") {
        Some(Json::Int(n)) => u16::try_from(*n).map_err(|_| {
            usage(
                format!("{what}: payment_leg {n} is out of u16 range"),
                "payment_leg: 0-based index of the applying leg in `legs`",
            )
        }),
        _ => Err(usage(
            format!("{what}: missing integer `payment_leg`"),
            "payment_leg: 0 (the 0-based index of the applying leg in `legs`)",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_settlement_reviewed(
    out: &Out,
    book: &Book,
    capability: &fa_policy::Capability,
    files: &Files,
    args: &Args,
    kind: &str,
    known_at: CommitSeq,
    proposal: &EntryPayload,
    applications: Vec<Json>,
    review_digest: [u8; 32],
    proposal_digest: [u8; 32],
    bytes: &[u8],
) -> Result<(), Fail> {
    if let Some(path) = args.flag("--review-out") {
        write_review_file(files, path, bytes)?;
    }
    out.at_book(book)?;
    out.known_at(known_at);
    let (legs, human_legs) = render_proposal_legs(book, capability, proposal)?;
    let review_hex = hex(&review_digest);
    let proposal_hex = hex(&proposal_digest);
    let encoded = hex(bytes);
    let human = format!(
        "Reviewed {kind} settlement at sequence {}\nReview digest: {review_hex}\nProposal digest: {proposal_hex}\n{}",
        known_at.0,
        human_legs.join("\n")
    );
    out.event(
        "settlement_reviewed",
        vec![
            ("kind", s(kind)),
            ("known_at", Json::Int(i128::from(known_at.0))),
            ("review_digest", s(review_hex)),
            ("proposal_digest", s(proposal_hex)),
            ("applications", Json::Arr(applications)),
            ("legs", Json::Arr(legs)),
            ("bytes", s(encoded)),
            ("file", args.flag("--review-out").map_or(Json::Null, s)),
        ],
        &human,
    );
    Ok(())
}

pub(super) fn settle_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    check_post_planning_options(args)?;
    let sub = args.positional.get(1).map(String::as_str);
    if let Some(other) = sub.filter(|s| *s != "approve") {
        return Err(usage(
            format!("`fa settle` has no subcommand `{other}`"),
            "fa settle --intent <file.json|->, fa settle --review <file|-|hex> [--digest <64-hex>], or fa settle approve --review <file|-|hex> --digest <64-hex> --sign-key <key file>",
        ));
    }
    if sub == Some("approve") || args.switch("--approve") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
            || args.switch("--dry-run")
        {
            return Err(usage(
                "settle approve takes only --review <file|-|hex>, --digest <64-hex> and --sign-key <key file>",
                "fa settle approve --review <file|-|hex> --digest <review_digest> --sign-key <key file>",
            ));
        }
        let review_arg = args.require("--review", "<file|-|hex>")?;
        let digest_text = args.require("--digest", "<64-hex review_digest>")?;
        let digest = parse_digest(digest_text, "--digest")?;
        let preflight_cap = ctx.capability(args, &["read", "approve"])?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Approve] {
            fa_policy::require(&preflight_cap, op, "approving a settlement review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if preflight_cap.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&preflight_cap)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        ctx.books.admit_current_before_input(args, &preflight_cap)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, ctx.out.is_bound())?;
        return approve_settlement_review_bytes(ctx, args, &bytes, digest);
    }

    let who = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let out = &ctx.out;
    let dry_run = args.switch("--dry-run");
    let review_mode = args.flag("--review-out").is_some() || args.switch("--review-only");

    if let Some(review_arg) = args.flag("--review") {
        if args.flag("--intent").is_some()
            || args.flag("--review-out").is_some()
            || args.switch("--review-only")
        {
            return Err(usage(
                "--review cannot be combined with --intent, --review-out, or --review-only",
                "fa settle --review <file|-|hex> [--digest <64-hex>] [--approval <vid>]... [--dry-run]",
            ));
        }
        let expected_digest = args
            .flag("--digest")
            .map(|t| parse_digest(t, "--digest"))
            .transpose()?;
        for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
            fa_policy::require(&capability, op, "restoring a settlement review")
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        if !dry_run {
            if capability.profile() == fa_policy::Profile::Agent {
                return Err(Fail::Refusal(fa_journal::policy::refusal(
                    &fa_policy::Denial::AgentOnTrunk,
                )));
            }
            fa_policy::admit_direct_write(&capability)
                .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        ctx.books.admit_current_before_input(args, &capability)?;
        let bytes = read_review_bytes(&ctx.files, review_arg, out.is_bound())?;
        enum RestoredSettlement {
            Group(
                Box<SettlementGroupReview>,
                Vec<fa_model::ApprovalRef>,
                String,
            ),
            Single(Box<SettlementReview>, Vec<fa_model::ApprovalRef>, String),
        }
        let mut restored = None;
        let mut book = ctx.books.open_admitted(args, |book| {
            book.read_scope(who, &capability)??;
            restored = Some(if bytes.starts_with(b"FA-SETTLEMENT-GROUP-REVIEW\0") {
                let review = SettlementGroupReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid settlement group review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                })?;
                if let Some(expected) = expected_digest {
                    let actual = review.digest().map_err(|e| {
                        usage(
                            format!("invalid settlement group review: {e}"),
                            "supply an unchanged review",
                        )
                    })?;
                    if actual != expected {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            "settlement group review digest does not match --digest",
                            "fa:settlement-group-review:v1; plan §5.7 / §10.4",
                            "supply the unchanged review and its matching --digest",
                        )
                        .into());
                    }
                }
                let prop_digest = review.proposal().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid settlement proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                let class_name = review
                    .proposal()
                    .class
                    .name()
                    .unwrap_or("Original")
                    .to_string();
                RestoredSettlement::Group(Box::new(review), approvals, class_name)
            } else {
                let review = SettlementReview::decode(&bytes).map_err(|e| {
                    usage(
                        format!("invalid settlement review: {e}"),
                        "supply the unchanged review exported by `fa settle --review-out`",
                    )
                })?;
                if let Some(expected) = expected_digest {
                    let actual = review.digest().map_err(|e| {
                        usage(
                            format!("invalid settlement review: {e}"),
                            "supply an unchanged review",
                        )
                    })?;
                    if actual != expected {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            "settlement review digest does not match --digest",
                            "fa:settlement-review:v1; plan §5.7 / §10.4",
                            "supply the unchanged review and its matching --digest",
                        )
                        .into());
                    }
                }
                let prop_digest = review.proposal().proposal_digest().map_err(|e| {
                    usage(
                        format!("invalid settlement proposal: {e}"),
                        "supply an unchanged review",
                    )
                })?;
                let approvals = args
                    .flag_all("--approval")
                    .iter()
                    .map(|v| {
                        Ok(fa_model::ApprovalRef {
                            approval_vid: parse_vid(v, "--approval")?,
                            approved_digest: prop_digest,
                        })
                    })
                    .collect::<Result<Vec<_>, Fail>>()?;
                let class_name = review
                    .proposal()
                    .class
                    .name()
                    .unwrap_or("Original")
                    .to_string();
                RestoredSettlement::Single(Box::new(review), approvals, class_name)
            });
            Ok(())
        })?;
        let restored = restored
            .ok_or_else(|| Fail::Internal("restored settlement review is missing".into()))?;
        let (plan, class_name) = match restored {
            RestoredSettlement::Group(review, approvals, class_name) => {
                let group_plan =
                    book.plan_settlement_group_review(&review, approvals, &capability)??;
                (group_plan.into_post_plan(), class_name)
            }
            RestoredSettlement::Single(review, approvals, class_name) => {
                let single_plan =
                    book.plan_settlement_review(&review, approvals, &capability)??;
                (single_plan.into_post_plan(), class_name)
            }
        };
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        return emit_posted(out, posted, &class_name, false, None, None);
    }

    if review_mode && dry_run {
        return Err(usage(
            "cannot combine --review-out/--review-only with --dry-run",
            "export the review first, or omit --review-out/--review-only to rehearse a PostPlan with --dry-run",
        ));
    }
    let path = args.require("--intent", "settlement.json (or - for stdin)")?;
    for op in [fa_policy::Op::Read, fa_policy::Op::Post] {
        fa_policy::require(&capability, op, "posting a settlement")
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    if !review_mode && !dry_run {
        if capability.profile() == fa_policy::Profile::Agent {
            return Err(Fail::Refusal(fa_journal::policy::refusal(
                &fa_policy::Denial::AgentOnTrunk,
            )));
        }
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    }
    ctx.books.admit_current_before_input(args, &capability)?;
    let text = ctx.files.read_text(path)?;
    let doc = parse_json(path, &text)?;
    let Json::Obj(fields) = &doc else {
        return Err(usage(
            "settlement intent must be a JSON object",
            "fa settle --help",
        ));
    };

    let carrying_group = crate::fx::is_carrying_group(&doc);
    let base_fields: Vec<(String, Json)> = fields
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "payment_leg" | "targets" | "payments" | "applications"
            ) && !(carrying_group && k == "fx")
        })
        .cloned()
        .collect();
    let base_doc = Json::Obj(base_fields);

    let mut book = ctx.books.open_admitted(args, |book| {
        if carrying_group {
            crate::fx::admit_intent_sources(book, &capability, &doc)?;
        } else {
            book.read_scope(who, &capability)??;
        }
        Ok(())
    })?;
    let proposal =
        build_proposal_from_intent(out, &mut book, args, &base_doc, who, capability.clone())?;
    let class_name = proposal.class.name().unwrap_or("Original").to_string();
    let accounts: std::collections::BTreeMap<_, _> = book
        .accounts(&capability)??
        .into_iter()
        .map(|a| (a.vid, a))
        .collect();

    if let Some(payments_val) = doc.get("payments").or_else(|| doc.get("applications")) {
        if doc.get("payment_leg").is_some() || doc.get("targets").is_some() {
            return Err(usage(
                "supply either `payments` (multi-leg group) or `payment_leg` + `targets` (single-leg), not both",
                "put each leg selection inside `payments: [{\"payment_leg\": 0, \"targets\": [...]}]`",
            ));
        }
        let payments_arr = payments_val.as_arr().ok_or_else(|| {
            usage(
                "`payments` must be an array of leg selections",
                "payments: [{\"payment_leg\": 0, \"targets\": [{\"entry\": \"<vid>\", \"ordinal\": 0}]}]",
            )
        })?;
        let mut payments = Vec::with_capacity(payments_arr.len());
        for (i, p) in payments_arr.iter().enumerate() {
            let what = format!("payments[{i}]");
            strict_object(
                p,
                &["payment_leg", "targets"],
                &what,
                "payments: [{\"payment_leg\": 0, \"targets\": [{\"entry\": \"<vid>\", \"ordinal\": 0}]}]",
            )?;
            let payment_leg = parse_payment_leg(p, &what)?;
            let targets = parse_settlement_targets(p, &what)?;
            payments.push(SettlementLegSelection {
                payment_leg,
                targets,
            });
        }
        let req = SettlementGroupRequest { proposal, payments };
        let prepared = crate::fx::prepare_group_intent(&mut book, &capability, &doc, req)?;
        if review_mode {
            let review = prepared.export_review().map_err(|e| {
                usage(
                    format!("cannot export settlement group review: {e}"),
                    "check the settlement group proposal and targets",
                )
            })?;
            let review_digest = review
                .digest()
                .map_err(|e| Fail::Internal(format!("settlement group review digest: {e}")))?;
            let proposal_digest = review
                .proposal()
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("settlement group proposal digest: {e}")))?;
            let bytes = review
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("settlement group review bytes: {e}")))?;
            let apps = review
                .allocations()
                .iter()
                .map(|part| {
                    let code = accounts
                        .get(&part.allocation.request.account)
                        .map_or("?", |a| a.code.as_str());
                    let unapplied = render_amount(
                        Amount::new(
                            fa_money::UnitId(part.allocation.request.unit_id),
                            part.allocation.unapplied,
                        ),
                        &book.context().units,
                    )?;
                    Ok(obj(vec![
                        ("payment_leg", Json::Int(i128::from(part.payment_leg))),
                        ("account", s(code)),
                        (
                            "applied_count",
                            Json::Int(part.allocation.allocations.len() as i128),
                        ),
                        ("unapplied", s(unapplied)),
                    ]))
                })
                .collect::<Result<Vec<_>, Fail>>()?;
            return emit_settlement_reviewed(
                out,
                &book,
                &capability,
                &ctx.files,
                args,
                "group",
                review.known_at(),
                review.proposal(),
                apps,
                review_digest,
                proposal_digest,
                &bytes,
            );
        }
        let prop_digest = prepared
            .proposal()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("settlement group proposal digest: {e}")))?;
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: prop_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book
            .plan_prepared_settlement_group(prepared, approvals, &capability)??
            .into_post_plan();
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, &class_name, false, None, None)
    } else {
        let payment_leg = parse_payment_leg(&doc, "settlement intent")?;
        let targets = parse_settlement_targets(&doc, "settlement intent")?;
        let req = SettlementPostRequest {
            proposal,
            payment_leg,
            targets,
        };
        let prepared = book.prepare_settlement(req, &capability)??;
        if review_mode {
            let review = prepared.export_review().map_err(|e| {
                usage(
                    format!("cannot export settlement review: {e}"),
                    "check the settlement proposal and targets",
                )
            })?;
            let review_digest = review
                .digest()
                .map_err(|e| Fail::Internal(format!("settlement review digest: {e}")))?;
            let proposal_digest = review
                .proposal()
                .proposal_digest()
                .map_err(|e| Fail::Internal(format!("settlement proposal digest: {e}")))?;
            let bytes = review
                .canonical_bytes()
                .map_err(|e| Fail::Internal(format!("settlement review bytes: {e}")))?;
            let alloc = review.allocation();
            let code = accounts
                .get(&alloc.request.account)
                .map_or("?", |a| a.code.as_str());
            let unapplied = render_amount(
                Amount::new(fa_money::UnitId(alloc.request.unit_id), alloc.unapplied),
                &book.context().units,
            )?;
            let apps = vec![obj(vec![
                ("payment_leg", Json::Int(i128::from(review.payment_leg()))),
                ("account", s(code)),
                ("applied_count", Json::Int(alloc.allocations.len() as i128)),
                ("unapplied", s(unapplied)),
            ])];
            return emit_settlement_reviewed(
                out,
                &book,
                &capability,
                &ctx.files,
                args,
                "single",
                alloc.known_at,
                review.proposal(),
                apps,
                review_digest,
                proposal_digest,
                &bytes,
            );
        }
        let prop_digest = prepared
            .proposal()
            .proposal_digest()
            .map_err(|e| Fail::Internal(format!("settlement proposal digest: {e}")))?;
        let approvals = args
            .flag_all("--approval")
            .iter()
            .map(|v| {
                Ok(fa_model::ApprovalRef {
                    approval_vid: parse_vid(v, "--approval")?,
                    approved_digest: prop_digest,
                })
            })
            .collect::<Result<Vec<_>, Fail>>()?;
        let plan = book
            .plan_prepared_settlement(prepared, approvals, &capability)??
            .into_post_plan();
        if args.switch("--dry-run") {
            return emit_post_plan(out, &book, &ctx.files, args, &plan, &capability);
        }
        let posted = book.commit_plan(plan, &capability)??;
        out.at_book(&book)?;
        emit_posted(out, posted, &class_name, false, None, None)
    }
}
