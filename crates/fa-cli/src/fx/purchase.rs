//! CLI surface for ASC 830-20 foreign-currency purchase bases (`fa-txgy.4` / `fa-txgy.7`):
//! - `fa fx customs-basis`: duty-bearing valuation basis from a retained Rate document
//!   (never posts or sets book carrying value);
//! - `fa fx purchase`: foreign-currency prepayment (`kind: "prepayment"`) and
//!   inventory purchase recognition (`kind: "recognition"`, unpaid / partially prepaid /
//!   fully prepaid), supporting preview, `--dry-run [--plan-out]`, and post-only
//!   branch-confined `--draft <name>`.

use fa::{
    Book, ForeignPrepaymentRequest, ForeignPurchaseRecognitionRequest, PostIntent,
    PrepaymentApplication,
};
use fa_journal::Capability;
use fa_model::entry::EvidenceRef;
use fa_model::{EntryClass, EntryOrigin, EntryPayload, EntryRef, Id128, Oid, account_vid};
use fa_money::{Amount, Side};
use fa_time::DateDay;
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{
    Ctx, Fail, check_post_planning_options, emit_post_plan, hex, parse_json,
    plan_intent_into_draft, registered_unit_code, render_amount, usage,
};
use crate::json::{Json, obj, s};

const CUSTOMS_USAGE: &str = r#"fa fx customs-basis --from-json <customs.json|->   (JSON: {"foreign_invoice":"10000.00 EUR","rate":"D:<64-hex>"}; derives a duty-bearing basis only and never sets book carrying value)"#;
const PURCHASE_USAGE: &str = r#"fa fx purchase --from-json <purchase.json|-> [--dry-run [--plan-out <new-file>] | --draft <name>]   (JSON: kind="prepayment" | "recognition", exact decimal amounts and retained D:<64-hex> Rate documents)"#;

fn parse_hex32(text: &str, what: &str, fix: &str) -> Result<[u8; 32], Fail> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(usage(format!("{what} must be 64 hex characters"), fix));
    }
    let (chunks, rem) = text.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || chunks.len() != 32 {
        return Err(usage(format!("{what} must be 64 hex characters"), fix));
    }
    let mut out = [0_u8; 32];
    for (pair, slot) in chunks.iter().zip(out.iter_mut()) {
        let pair_str = core::str::from_utf8(pair)
            .map_err(|_| usage(format!("{what} must be 64 hex characters"), fix))?;
        *slot = u8::from_str_radix(pair_str, 16)
            .map_err(|_| usage(format!("{what} must be 64 hex characters"), fix))?;
    }
    Ok(out)
}

fn parse_doc_oid(raw: &str, what: &str, fix: &str) -> Result<Oid, Fail> {
    let digits = raw.strip_prefix("D:").ok_or_else(|| {
        usage(
            format!("{what} must be a retained D:<64-hex> document reference"),
            fix,
        )
    })?;
    Ok(Oid(parse_hex32(digits, what, fix)?))
}

fn parse_entry_vid(raw: &str, what: &str, fix: &str) -> Result<VId, Fail> {
    let digits = raw.strip_prefix("E:").unwrap_or(raw);
    if digits.len() != 32 {
        return Err(usage(
            format!("{what} must be a 32-hex entry VID (optionally prefixed with E:)"),
            fix,
        ));
    }
    let value = u128::from_str_radix(digits, 16).map_err(|_| {
        usage(
            format!("{what} must be a 32-hex entry VID (optionally prefixed with E:)"),
            fix,
        )
    })?;
    Ok(VId(value))
}

fn admit_whole_book_fx(
    book: &Book,
    capability: &Capability,
    require_post: bool,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, capability.holder(), book.context().book_id)
        .and_then(|()| {
            if require_post {
                fa_policy::require(
                    capability,
                    fa_policy::Op::Post,
                    "planning a foreign-currency purchase entry",
                )
            } else {
                Ok(())
            }
        })
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    book.read_scope(capability.holder(), capability)??;
    Ok(())
}

pub(super) fn customs_basis(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    crate::fx_revaluation::options(args, &["--from-json"], &[])?;
    if args.flag_all("--from-json").len() != 1 {
        return Err(usage(
            "supply exactly one --from-json source",
            CUSTOMS_USAGE,
        ));
    }
    let path = args.require("--from-json", "customs.json (or - for stdin)")?;
    let capability = ctx.capability(args, &["read"])?;
    // Doctrine 8: admit whole-book Read before opening or reading the JSON input,
    // and parse/validate the input before recording an AccessEvent.
    let mut parsed_basis = None;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_whole_book_fx(book, &capability, false)?;
        let source = ctx.files.read_text(path)?;
        let doc = parse_json(path, &source)?;
        super::strict_object(
            &doc,
            &["foreign_invoice", "rate"],
            "customs_basis",
            CUSTOMS_USAGE,
        )?;
        let foreign_text =
            super::required_string(&doc, "foreign_invoice", "customs_basis", CUSTOMS_USAGE)?;
        let foreign_invoice =
            Amount::parse(foreign_text, &book.context().units).map_err(|error| {
                usage(
                    format!("customs_basis.foreign_invoice: {error}"),
                    CUSTOMS_USAGE,
                )
            })?;
        let rate_text = super::required_string(&doc, "rate", "customs_basis", CUSTOMS_USAGE)?;
        let rate_oid = parse_doc_oid(rate_text, "customs_basis.rate", CUSTOMS_USAGE)?;
        parsed_basis = Some((foreign_invoice, rate_oid));
        Ok(())
    })?;
    let (foreign_invoice, rate_oid) = parsed_basis
        .ok_or_else(|| Fail::Internal("parsed customs-basis inputs are missing".into()))?;
    let basis = book.derive_customs_basis(&capability, foreign_invoice, rate_oid)??;

    let foreign_unit = registered_unit_code(basis.foreign_amount.unit, &book.context().units)?;
    let customs_unit = registered_unit_code(basis.customs_value.unit, &book.context().units)?;
    let foreign_rendered = render_amount(basis.foreign_amount, &book.context().units)?;
    let customs_rendered = render_amount(basis.customs_value, &book.context().units)?;
    let oid_hex = hex(&basis.rate_document_oid.0);

    ctx.out.at_book(&book)?;
    ctx.out.event(
        "fx_customs_basis",
        vec![
            ("foreign_unit", s(&foreign_unit)),
            ("foreign_amount", s(&foreign_rendered)),
            ("customs_unit", s(&customs_unit)),
            ("customs_value", s(&customs_rendered)),
            ("rate_document_oid", s(&oid_hex)),
            ("as_of", s(basis.as_of.render())),
            ("rate_num", s(basis.rate_num.to_string())),
            ("rate_den", s(basis.rate_den.to_string())),
            ("rounding", s(basis.rounding.name())),
            ("sets_book_carrying_value", Json::Bool(false)),
        ],
        &format!(
            "customs basis {customs_rendered} from {foreign_rendered} at {}/{} ({}) via D:{oid_hex} as of {} (duty basis only; does not set book carrying value)",
            basis.rate_num,
            basis.rate_den,
            basis.rounding.name(),
            basis.as_of.render(),
        ),
    );
    Ok(())
}

fn empty_original_template(
    book: &Book,
    principal: VId,
    effective_date: DateDay,
    key: &str,
    description: &str,
    evidence: Vec<EvidenceRef>,
) -> Result<EntryPayload, Fail> {
    let book_id = book.context().book_id;
    Ok(EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date,
        document_date: None,
        description: book.seal_text(description)?,
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: None,
        base_totals: None,
        idempotency_key: key.as_bytes().to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid(fa_model::domain_digest(
                b"fa:intent:v1",
                &[&book_id.0, &principal.0.to_le_bytes(), key.as_bytes()],
            )),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    })
}

fn render_proposal_legs(book: &Book, proposal: &EntryPayload) -> Result<Vec<Json>, Fail> {
    let units = &book.context().units;
    let mut legs = Vec::with_capacity(proposal.legs.len());
    for leg in &proposal.legs {
        let unit = registered_unit_code(leg.amount.unit, units)?;
        let rendered = render_amount(leg.amount, units)?;
        let side = match leg.side {
            Side::Debit => "debit",
            Side::Credit => "credit",
        };
        let base_amount = match leg.base_amount {
            Some(base) => s(render_amount(base, units)?),
            None => Json::Null,
        };
        legs.push(obj(vec![
            ("side", s(side)),
            ("account_vid", s(format!("{:032x}", leg.account_ref.0))),
            ("unit", s(&unit)),
            ("amount", s(&rendered)),
            ("base_amount", base_amount),
        ]));
    }
    Ok(legs)
}

pub(super) fn purchase(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    crate::fx_revaluation::options(
        args,
        &["--from-json", "--draft", "--plan-out", "--evidence"],
        &["--dry-run"],
    )?;
    check_post_planning_options(args)?;
    let draft = args.flag("--draft");
    if let Some(name) = draft {
        if name.is_empty() {
            return Err(usage(
                "--draft requires a non-empty draft name",
                PURCHASE_USAGE,
            ));
        }
        if args.switch("--dry-run") || args.flag("--plan-out").is_some() {
            return Err(usage(
                "--draft cannot be combined with --dry-run or --plan-out",
                PURCHASE_USAGE,
            ));
        }
    }
    if args.flag_all("--from-json").len() != 1 {
        return Err(usage(
            "supply exactly one --from-json source",
            PURCHASE_USAGE,
        ));
    }
    let path = args.require("--from-json", "purchase.json (or - for stdin)")?;

    // Doctrine 8: admit authority BEFORE reading the caller's JSON file or stdin,
    // and parse the input before recording an AccessEvent.
    let mut parsed_doc = None;
    let (capability, mut book) = if let Some(draft_name) = draft {
        let capability = ctx.capability(args, &["read", "post"])?;
        let book = ctx.books.open_admitted(args, |book| {
            fa_policy::admit_draft_container(
                &capability,
                capability.holder(),
                fa_policy::Op::Post,
                book.context().book_id,
                fa_model::draft_branch(book.context().book_id, draft_name),
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            if capability.branch().is_some() {
                book.admit_draft_sources(&capability, draft_name)??;
            } else {
                admit_whole_book_fx(book, &capability, true)?;
            }
            let source = ctx.files.read_text(path)?;
            parsed_doc = Some(parse_json(path, &source)?);
            Ok(())
        })?;
        (capability, book)
    } else {
        let capability = ctx.capability(args, &["read", "post"])?;
        let book = ctx.books.open_admitted(args, |book| {
            admit_whole_book_fx(book, &capability, true)?;
            let source = ctx.files.read_text(path)?;
            parsed_doc = Some(parse_json(path, &source)?);
            Ok(())
        })?;
        (capability, book)
    };

    let doc = parsed_doc
        .ok_or_else(|| Fail::Internal("parsed foreign-purchase JSON is missing".into()))?;
    let kind = super::required_string(&doc, "kind", "purchase", PURCHASE_USAGE)?;
    let book_id = book.context().book_id;
    let confined_draft = draft.filter(|_| capability.branch().is_some());

    match kind {
        "prepayment" => {
            super::strict_object(
                &doc,
                &[
                    "kind",
                    "date",
                    "key",
                    "description",
                    "evidence",
                    "prepayment_account",
                    "foreign_cash_account",
                    "conversion_account",
                    "foreign_amount",
                    "rate",
                    "entity",
                    "dimensions",
                ],
                "purchase(prepayment)",
                PURCHASE_USAGE,
            )?;
            let date_str = super::required_string(&doc, "date", "purchase", PURCHASE_USAGE)?;
            let effective_date = DateDay::parse(date_str)
                .map_err(|error| usage(format!("purchase.date: {error}"), PURCHASE_USAGE))?;
            let key = super::required_string(&doc, "key", "purchase", PURCHASE_USAGE)?;
            let description =
                super::required_string(&doc, "description", "purchase", PURCHASE_USAGE)?;
            let evidence = crate::document::parse_evidence(&doc, args, &mut book)?;
            let prepayment_account = account_vid(
                book_id,
                super::required_string(&doc, "prepayment_account", "purchase", PURCHASE_USAGE)?,
            );
            let foreign_cash_account = account_vid(
                book_id,
                super::required_string(&doc, "foreign_cash_account", "purchase", PURCHASE_USAGE)?,
            );
            let conversion_account = account_vid(
                book_id,
                super::required_string(&doc, "conversion_account", "purchase", PURCHASE_USAGE)?,
            );
            let foreign_amount = fa_journal::parse_amount_on(
                &book.context().units,
                book.unit_cutovers(),
                super::required_string(&doc, "foreign_amount", "purchase", PURCHASE_USAGE)?,
                effective_date,
            )
            .map_err(|error| usage(format!("purchase.foreign_amount: {error}"), PURCHASE_USAGE))?;
            let rate_oid = parse_doc_oid(
                super::required_string(&doc, "rate", "purchase", PURCHASE_USAGE)?,
                "purchase.rate",
                PURCHASE_USAGE,
            )?;
            let dimensions = crate::dimension::intent_dimensions(&doc, "purchase", book_id)?;
            let template = empty_original_template(
                &book,
                capability.holder(),
                effective_date,
                key,
                description,
                evidence,
            )?;
            let request = ForeignPrepaymentRequest {
                prepayment_account,
                foreign_cash_account,
                conversion_account,
                foreign_amount,
                dimensions,
            };
            let planned = match confined_draft {
                Some(draft_name) => book.plan_foreign_prepayment_in_draft(
                    &capability,
                    draft_name,
                    template,
                    &request,
                    rate_oid,
                )??,
                None => {
                    book.plan_foreign_prepayment(&capability, template, &request, rate_oid)??
                }
            };

            if let Some(draft_name) = draft {
                let intent = PostIntent::new(planned.proposal, Vec::new()).map_err(|error| {
                    Fail::Internal(format!("planned FX prepayment intent: {error}"))
                })?;
                return plan_intent_into_draft(&ctx.out, &mut book, capability, draft_name, intent);
            }
            if args.switch("--dry-run") {
                let intent = PostIntent::new(planned.proposal, Vec::new()).map_err(|error| {
                    Fail::Internal(format!("planned FX prepayment intent: {error}"))
                })?;
                let plan = book.plan(intent, &capability)??;
                return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
            }

            let foreign_unit =
                registered_unit_code(planned.foreign_amount.unit, &book.context().units)?;
            let foreign_rendered = render_amount(planned.foreign_amount, &book.context().units)?;
            let base_unit =
                registered_unit_code(planned.historical_base.unit, &book.context().units)?;
            let base_rendered = render_amount(planned.historical_base, &book.context().units)?;
            let proposal_digest = hex(&planned
                .proposal
                .proposal_digest()
                .map_err(|error| Fail::Internal(format!("proposal digest: {error}")))?);
            let legs = render_proposal_legs(&book, &planned.proposal)?;

            ctx.out.at_book(&book)?;
            ctx.out.event(
                "fx_purchase_planned",
                vec![
                    ("kind", s("prepayment")),
                    ("foreign_unit", s(&foreign_unit)),
                    ("foreign_amount", s(&foreign_rendered)),
                    ("base_unit", s(&base_unit)),
                    ("carrying_base", s(&base_rendered)),
                    ("prepaid_base", s(&base_rendered)),
                    ("unpaid_foreign", Json::Null),
                    ("unpaid_base", Json::Null),
                    (
                        "prepayment_leg_ordinal",
                        Json::Int(i128::from(planned.prepayment_leg_ordinal)),
                    ),
                    ("payable_leg_ordinal", Json::Null),
                    ("proposal_digest", s(&proposal_digest)),
                    ("legs_count", Json::Int(legs.len() as i128)),
                    ("legs", Json::Arr(legs)),
                ],
                &format!(
                    "planned foreign prepayment: {foreign_rendered} -> historical basis {base_rendered} (proposal {proposal_digest}, writes nothing)"
                ),
            );
            Ok(())
        }
        "recognition" => {
            super::strict_object(
                &doc,
                &[
                    "kind",
                    "date",
                    "key",
                    "description",
                    "evidence",
                    "lot_account",
                    "payable_account",
                    "conversion_account",
                    "total_foreign_invoice",
                    "rate",
                    "prepayment",
                    "entity",
                    "dimensions",
                ],
                "purchase(recognition)",
                PURCHASE_USAGE,
            )?;
            let date_str = super::required_string(&doc, "date", "purchase", PURCHASE_USAGE)?;
            let effective_date = DateDay::parse(date_str)
                .map_err(|error| usage(format!("purchase.date: {error}"), PURCHASE_USAGE))?;
            let key = super::required_string(&doc, "key", "purchase", PURCHASE_USAGE)?;
            let description =
                super::required_string(&doc, "description", "purchase", PURCHASE_USAGE)?;
            let evidence = crate::document::parse_evidence(&doc, args, &mut book)?;
            let lot_account = account_vid(
                book_id,
                super::required_string(&doc, "lot_account", "purchase", PURCHASE_USAGE)?,
            );
            let payable_account = account_vid(
                book_id,
                super::required_string(&doc, "payable_account", "purchase", PURCHASE_USAGE)?,
            );
            let conversion_account = account_vid(
                book_id,
                super::required_string(&doc, "conversion_account", "purchase", PURCHASE_USAGE)?,
            );
            let total_foreign_invoice = fa_journal::parse_amount_on(
                &book.context().units,
                book.unit_cutovers(),
                super::required_string(&doc, "total_foreign_invoice", "purchase", PURCHASE_USAGE)?,
                effective_date,
            )
            .map_err(|error| {
                usage(
                    format!("purchase.total_foreign_invoice: {error}"),
                    PURCHASE_USAGE,
                )
            })?;
            let rate_oid = match doc.get("rate") {
                None | Some(Json::Null) => None,
                Some(Json::Str(raw)) if !raw.is_empty() => {
                    Some(parse_doc_oid(raw, "purchase.rate", PURCHASE_USAGE)?)
                }
                _ => {
                    return Err(usage(
                        "purchase.rate must be null or a retained D:<64-hex> document reference",
                        PURCHASE_USAGE,
                    ));
                }
            };
            let prepayment = match doc.get("prepayment") {
                None | Some(Json::Null) => None,
                Some(prepay_doc) => {
                    super::strict_object(
                        prepay_doc,
                        &[
                            "prepayment_entry",
                            "prepayment_entry_digest",
                            "prepayment_leg_ordinal",
                            "prepayment_account",
                            "foreign_covered",
                            "historical_base",
                            "prepayment_rate_oid",
                        ],
                        "purchase.prepayment",
                        PURCHASE_USAGE,
                    )?;
                    let prepayment_vid = parse_entry_vid(
                        super::required_string(
                            prepay_doc,
                            "prepayment_entry",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                        "purchase.prepayment.prepayment_entry",
                        PURCHASE_USAGE,
                    )?;
                    let prepayment_digest = parse_hex32(
                        super::required_string(
                            prepay_doc,
                            "prepayment_entry_digest",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                        "purchase.prepayment.prepayment_entry_digest",
                        PURCHASE_USAGE,
                    )?;
                    let prepayment_leg_ordinal = match prepay_doc.get("prepayment_leg_ordinal") {
                        Some(Json::Int(n)) => u16::try_from(*n).ok(),
                        _ => None,
                    }
                    .ok_or_else(|| {
                        usage(
                            "purchase.prepayment.prepayment_leg_ordinal must be a u16 integer",
                            PURCHASE_USAGE,
                        )
                    })?;
                    let prepayment_account = account_vid(
                        book_id,
                        super::required_string(
                            prepay_doc,
                            "prepayment_account",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                    );
                    let foreign_covered = fa_journal::parse_amount_on(
                        &book.context().units,
                        book.unit_cutovers(),
                        super::required_string(
                            prepay_doc,
                            "foreign_covered",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                        effective_date,
                    )
                    .map_err(|error| {
                        usage(
                            format!("purchase.prepayment.foreign_covered: {error}"),
                            PURCHASE_USAGE,
                        )
                    })?;
                    let historical_base = fa_journal::parse_amount_on(
                        &book.context().units,
                        book.unit_cutovers(),
                        super::required_string(
                            prepay_doc,
                            "historical_base",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                        effective_date,
                    )
                    .map_err(|error| {
                        usage(
                            format!("purchase.prepayment.historical_base: {error}"),
                            PURCHASE_USAGE,
                        )
                    })?;
                    let prepay_rate_oid = parse_doc_oid(
                        super::required_string(
                            prepay_doc,
                            "prepayment_rate_oid",
                            "purchase.prepayment",
                            PURCHASE_USAGE,
                        )?,
                        "purchase.prepayment.prepayment_rate_oid",
                        PURCHASE_USAGE,
                    )?;
                    let doc_commit = book
                        .document_commitment(&prepay_rate_oid)?
                        .unwrap_or([0_u8; 32]);
                    let policy = fa_registry::evidence_policy::EvidencePolicy::embedded().map_err(
                        |error| Fail::Internal(format!("embedded evidence policy: {error}")),
                    )?;
                    let role = policy
                        .role_by_name("Rate")
                        .ok_or_else(|| {
                            Fail::Internal("missing Rate role in evidence_policy".into())
                        })?
                        .tag;
                    Some(PrepaymentApplication {
                        prepayment_entry: EntryRef {
                            vid: prepayment_vid,
                            entry_digest: prepayment_digest,
                        },
                        prepayment_ordinal: prepayment_leg_ordinal,
                        prepayment_account,
                        foreign_covered,
                        historical_base,
                        prepayment_rate_evidence: EvidenceRef {
                            document_oid: prepay_rate_oid,
                            doc_commit,
                            role,
                        },
                    })
                }
            };
            let dimensions = crate::dimension::intent_dimensions(&doc, "purchase", book_id)?;
            let template = empty_original_template(
                &book,
                capability.holder(),
                effective_date,
                key,
                description,
                evidence,
            )?;
            let request = ForeignPurchaseRecognitionRequest {
                lot_account,
                payable_account,
                conversion_account,
                total_foreign_invoice,
                prepayment,
                dimensions,
            };
            let planned = match confined_draft {
                Some(draft_name) => book.plan_foreign_purchase_recognition_in_draft(
                    &capability,
                    draft_name,
                    template,
                    &request,
                    rate_oid,
                )??,
                None => book.plan_foreign_purchase_recognition(
                    &capability,
                    template,
                    &request,
                    rate_oid,
                )??,
            };

            if let Some(draft_name) = draft {
                let intent = PostIntent::new(planned.proposal, Vec::new()).map_err(|error| {
                    Fail::Internal(format!("planned FX purchase intent: {error}"))
                })?;
                return plan_intent_into_draft(&ctx.out, &mut book, capability, draft_name, intent);
            }
            if args.switch("--dry-run") {
                let intent = PostIntent::new(planned.proposal, Vec::new()).map_err(|error| {
                    Fail::Internal(format!("planned FX purchase intent: {error}"))
                })?;
                let plan = book.plan(intent, &capability)??;
                return emit_post_plan(&ctx.out, &book, &ctx.files, args, &plan, &capability);
            }

            let foreign_unit =
                registered_unit_code(total_foreign_invoice.unit, &book.context().units)?;
            let foreign_rendered = render_amount(total_foreign_invoice, &book.context().units)?;
            let base_unit =
                registered_unit_code(planned.lot_carrying_base.unit, &book.context().units)?;
            let carrying_rendered =
                render_amount(planned.lot_carrying_base, &book.context().units)?;
            let prepaid_rendered = render_amount(planned.prepaid_base, &book.context().units)?;
            let unpaid_foreign_rendered =
                render_amount(planned.unpaid_foreign, &book.context().units)?;
            let unpaid_base_rendered = render_amount(planned.unpaid_base, &book.context().units)?;
            let proposal_digest = hex(&planned
                .proposal
                .proposal_digest()
                .map_err(|error| Fail::Internal(format!("proposal digest: {error}")))?);
            let legs = render_proposal_legs(&book, &planned.proposal)?;

            ctx.out.at_book(&book)?;
            ctx.out.event(
                "fx_purchase_planned",
                vec![
                    ("kind", s("recognition")),
                    ("foreign_unit", s(&foreign_unit)),
                    ("foreign_amount", s(&foreign_rendered)),
                    ("base_unit", s(&base_unit)),
                    ("carrying_base", s(&carrying_rendered)),
                    ("prepaid_base", s(&prepaid_rendered)),
                    ("unpaid_foreign", s(&unpaid_foreign_rendered)),
                    ("unpaid_base", s(&unpaid_base_rendered)),
                    ("prepayment_leg_ordinal", Json::Null),
                    (
                        "payable_leg_ordinal",
                        planned
                            .payable_leg_ordinal
                            .map_or(Json::Null, |ord| Json::Int(i128::from(ord))),
                    ),
                    ("proposal_digest", s(&proposal_digest)),
                    ("legs_count", Json::Int(legs.len() as i128)),
                    ("legs", Json::Arr(legs)),
                ],
                &format!(
                    "planned foreign purchase recognition: {foreign_rendered} -> carrying {carrying_rendered} (prepaid {prepaid_rendered}, unpaid {unpaid_foreign_rendered} = {unpaid_base_rendered}; proposal {proposal_digest}, writes nothing)"
                ),
            );
            Ok(())
        }
        other => Err(usage(
            format!("purchase.kind `{other}` must be `prepayment` or `recognition`"),
            PURCHASE_USAGE,
        )),
    }
}
