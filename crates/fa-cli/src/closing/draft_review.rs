//! Period asset discovery and atomic review of an existing draft.

use std::collections::{BTreeMap, BTreeSet};

use fa::{PostBatch, PostIntent};
use fa_model::{EntryRef, EvidenceRef, Oid, domain_digest};
use fa_money::{Amount, UnitId};
use fa_policy::{Capability, Op};
use fgdb_types::CommitSeq;

use super::{known_at, options, required};
use crate::args::Args;
use crate::cli::{
    Ctx, Fail, Out, hex, parse_digest, parse_vid, plan_batch_into_draft, render_amount,
    trial_balance_rows, usage,
};
use crate::json::{Json, obj, s};

const EXAMPLE: &str = "fa close dry-run --period FY2026-P12 --draft close-12 [--as-known-at <seq>] [--certify] --json";
const ASSET_EXAMPLE: &str = "fa close dry-run --period FY2026-P12 [--as-known-at <seq>] --json";
pub(super) const RECURRING_EXAMPLE: &str = "fa close dry-run --include-recurring --period FY2026-P12 --as-known-at <seq> [--staged-draft NAME]... --json";
const STAGE_EXAMPLE: &str = "fa close stage-assets --period FY2026-P12 --as-known-at <seq> --draft <name> --key <batch-key> [--schedule-entry <vid>] --evidence <schedule-entry>=D:<oid>";

pub(super) fn discover_assets(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(args, &["--period", "--as-known-at"], &[])?;
    let period = required(args, "--period")?;
    let known_at = known_at(args)?;
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    let mut admitted = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::reach(
            &capability,
            &fa_policy::Reach {
                observes: known_at.map_or(fa_policy::Observes::Head, fa_policy::Observes::At),
                ..fa_policy::Reach::whole_book(true)
            },
            None,
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let seq = book
            .read_scope(principal, &capability)??
            .admit_whole_book(known_at)??;
        if known_at.is_some() {
            require_recorded_prefix(book, &capability, seq, ASSET_EXAMPLE)?;
        }
        admitted = Some(seq);
        Ok(())
    })?;
    let seq = admitted.ok_or_else(|| Fail::Internal("asset charge prefix is missing".into()))?;
    let report = book.period_asset_charges(period, seq, &capability)??;
    render_assets(&ctx.out, &book, period, &report)
}

fn require_recorded_prefix(
    book: &fa::Book,
    capability: &Capability,
    seq: CommitSeq,
    example: &str,
) -> Result<(), Fail> {
    // A bound access receipt may advance the frontier after admission.
    if seq.0 == 0 || book.is_future_recorded_seq(capability, seq)?? {
        return Err(usage(
            "--as-known-at must name an already recorded sequence",
            example,
        ));
    }
    Ok(())
}

fn entry_reference(entry: &EntryRef) -> Json {
    obj(vec![
        ("entry", s(format!("{:032x}", entry.vid.0))),
        ("digest", s(hex(&entry.entry_digest))),
    ])
}

pub(super) fn run_recurring(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--period", "--as-known-at", "--staged-draft"],
        &["--include-recurring"],
    )?;
    if args
        .flag("--branch")
        .is_some_and(|branch| branch != "trunk")
    {
        return Err(usage(
            "recurring close rehearsal requires a trunk prefix",
            RECURRING_EXAMPLE,
        ));
    }
    let period = required(args, "--period")?;
    let seq = known_at(args)?.ok_or_else(|| {
        usage(
            "recurring close rehearsal requires a recorded sequence",
            RECURRING_EXAMPLE,
        )
    })?;
    let drafts = args
        .flag_all("--staged-draft")
        .into_iter()
        .map(str::to_owned)
        .collect();
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read"])?;
    fa_policy::reach(
        &capability,
        &fa_policy::Reach {
            observes: fa_policy::Observes::At(seq),
            ..fa_policy::Reach::whole_book(true)
        },
        None,
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        book.read_scope(principal, &capability)??;
        require_recorded_prefix(book, &capability, seq, RECURRING_EXAMPLE)
    })?;
    let report = book.rehearse_recurring_close_with_drafts(&capability, period, seq, drafts)??;
    let inputs = &report.recurring.inputs;
    if inputs.occurrences.len() != report.recurring.entries.len() {
        return Err(Fail::Internal(
            "recurring rehearsal returned a different number of sources and effects".into(),
        ));
    }
    let recurring = inputs
        .occurrences
        .iter()
        .zip(&report.recurring.entries)
        .map(|(source, entry)| {
            obj(vec![
                ("schedule", s(&source.schedule_name)),
                ("creation", entry_reference(&source.creation)),
                ("index", Json::Int(i128::from(source.index))),
                ("date", s(source.date.render())),
                ("proposal_digest", s(hex(&source.proposal_digest))),
                ("effect", entry_reference(entry)),
            ])
        })
        .collect();
    let staged = report
        .drafts
        .iter()
        .map(|draft| {
            obj(vec![
                ("name", s(&draft.source.body.name)),
                ("open", entry_reference(&draft.source.open.entry_ref)),
                (
                    "plans",
                    Json::Arr(
                        draft
                            .source
                            .plans
                            .iter()
                            .map(|plan| entry_reference(&plan.entry_ref))
                            .collect(),
                    ),
                ),
                (
                    "scratch_seq",
                    Json::Int(i128::from(draft.batch.recorded_at.0)),
                ),
                (
                    "effects",
                    Json::Arr(draft.batch.entries.iter().map(entry_reference).collect()),
                ),
            ])
        })
        .collect();
    let units = crate::cli::units_at_known_at(&book, seq);
    let rows = trial_balance_rows(&report.trial_balance, &units)?;
    let out = &ctx.out;
    let mut human = format!(
        "Hypothetical close for {period} from sequence {} with {} recurring occurrences and {} staged drafts",
        seq.0,
        inputs.occurrences.len(),
        report.drafts.len(),
    );
    for row in &rows {
        use std::fmt::Write;
        let field = |key| row.get(key).and_then(Json::as_str).unwrap_or_default();
        let _ = write!(
            human,
            "\n{}  {}  {}",
            field("code"),
            field("name"),
            field("net")
        );
    }
    out.at_prefix(&book, seq);
    out.effective(format!("period:{period}"));
    out.event(
        "close_recurring_rehearsal",
        vec![
            ("period", s(&inputs.period)),
            ("source_known_at", Json::Int(i128::from(seq.0))),
            (
                "scratch_known_at",
                Json::Int(i128::from(report.trial_balance.known_at.0)),
            ),
            ("through", s(inputs.through.render())),
            (
                "time_evidence",
                inputs
                    .time_evidence
                    .as_ref()
                    .map_or(Json::Null, entry_reference),
            ),
            ("recurring", Json::Arr(recurring)),
            ("drafts", Json::Arr(staged)),
            ("rows", Json::Arr(rows)),
        ],
        &human,
    );
    Ok(())
}

pub(super) fn stage_assets(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &[
            "--period",
            "--as-known-at",
            "--draft",
            "--key",
            "--schedule-entry",
            "--evidence",
        ],
        &[],
    )?;
    let period = required(args, "--period")?;
    let name = required(args, "--draft")?;
    let key = required(args, "--key")?.as_bytes();
    let selected = match args.flag_all("--schedule-entry").as_slice() {
        [] => None,
        [schedule] => Some(parse_vid(schedule, "asset schedule entry")?),
        _ => {
            return Err(usage(
                "select only one --schedule-entry per draft batch",
                STAGE_EXAMPLE,
            ));
        }
    };
    let at = known_at(args)?.ok_or_else(|| {
        usage(
            "--as-known-at must select the asset checklist's recorded sequence",
            STAGE_EXAMPLE,
        )
    })?;
    let mut bindings = BTreeMap::new();
    for binding in args.flag_all("--evidence") {
        let (schedule, document) = binding.split_once("=D:").ok_or_else(|| {
            usage(
                "--evidence must bind <schedule-entry>=D:<oid>",
                STAGE_EXAMPLE,
            )
        })?;
        let schedule = parse_vid(schedule, "asset schedule entry")?;
        let document = Oid(parse_digest(document, "asset evidence document oid")?);
        if !bindings
            .entry(schedule)
            .or_insert_with(BTreeSet::new)
            .insert(document)
        {
            return Err(usage(
                "duplicate evidence binding for an asset schedule",
                STAGE_EXAMPLE,
            ));
        }
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "post"])?;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_direct_write(&capability)
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        crate::asset::admit(book, &capability, Op::Post)?;
        book.read_scope(principal, &capability)??
            .admit_whole_book(Some(at))??;
        require_recorded_prefix(book, &capability, at, STAGE_EXAMPLE)
    })?;

    let mut report = book.period_asset_charges(period, at, &capability)??;
    if let Some(schedule) = selected {
        report
            .charges
            .retain(|charge| charge.schedule().entry.vid == schedule);
        if report.charges.is_empty() {
            return Err(usage(
                format!(
                    "schedule {:032x} has no due charge at that prefix",
                    schedule.0
                ),
                STAGE_EXAMPLE,
            ));
        }
    }
    for charge in &report.charges {
        if !bindings.contains_key(&charge.schedule().entry.vid) {
            return Err(usage(
                format!(
                    "missing evidence for due schedule {:032x}",
                    charge.schedule().entry.vid.0
                ),
                STAGE_EXAMPLE,
            ));
        }
    }
    if bindings.len() != report.charges.len() {
        return Err(usage(
            "evidence names a schedule with no due charge at this prefix",
            STAGE_EXAMPLE,
        ));
    }
    if report.charges.is_empty() {
        return render_assets(&ctx.out, &book, period, &report);
    }

    // Bind the immutable commitments visible in this same source prefix.
    // Ordinary native draft planning then checks the evidence law, the
    // current source basis, and every member's admissibility atomically.
    let documents: BTreeMap<_, _> = book
        .documents(&capability, Some(at))??
        .into_iter()
        .map(|doc| (doc.oid, doc.doc_commit))
        .collect();
    let role = fa_registry::evidence_policy::EvidencePolicy::embedded()
        .map_err(|error| Fail::Internal(error.to_string()))?
        .role_by_name("Source")
        .ok_or_else(|| Fail::Internal("the Source evidence role is missing".into()))?
        .tag;
    let mut intents = Vec::with_capacity(report.charges.len());
    for charge in report.charges {
        let schedule = charge.schedule().entry.vid;
        let mut evidence = Vec::new();
        for oid in &bindings[&schedule] {
            let doc_commit = *documents.get(oid).ok_or_else(|| {
                usage(
                    format!("evidence D:{} was absent at sequence {}", hex(&oid.0), at.0),
                    STAGE_EXAMPLE,
                )
            })?;
            evidence.push(EvidenceRef {
                document_oid: *oid,
                doc_commit,
                role,
            });
        }
        let member_key = domain_digest(
            b"fa:close-asset-member:v1",
            &[name.as_bytes(), key, &schedule.0.to_le_bytes()],
        );
        let template = crate::asset::charge_template(
            &book,
            principal,
            period,
            charge.effective_date(),
            member_key.to_vec(),
            "Finite straight-line asset-cost charge",
            evidence,
        )?;
        intents.push(
            PostIntent::new(charge.proposal(template)?, Vec::new())
                .map_err(|error| usage(format!("asset charge: {error}"), STAGE_EXAMPLE))?,
        );
    }
    let batch = PostBatch::new(key.to_vec(), intents)
        .map_err(|error| usage(format!("asset batch: {error}"), STAGE_EXAMPLE))?;
    plan_batch_into_draft(&ctx.out, &mut book, capability, name, batch)
}

fn render_assets(
    out: &Out,
    book: &fa::Book,
    period: &str,
    report: &fa::PeriodAssetCharges,
) -> Result<(), Fail> {
    let mut human = vec![format!(
        "Asset charges due for {period} at sequence {}. Review each charge with its evidence.",
        report.known_at.0
    )];
    let mut charges = Vec::with_capacity(report.charges.len());
    for charge in &report.charges {
        let schedule = charge.schedule();
        let verb = match schedule.spec.kind {
            fa::AssetCostKind::Depreciation => "depreciate",
            fa::AssetCostKind::Amortization => "amortize",
        };
        let amount = render_amount(charge.delta(), &book.context().units)?;
        human.push(format!("{verb} {}: {amount}", schedule.spec.name));
        charges.push(obj(vec![
            ("schedule", s(&schedule.spec.name)),
            (
                "schedule_entry",
                s(format!("{:032x}", schedule.entry.vid.0)),
            ),
            ("verb", s(verb)),
            ("amount", s(amount)),
            ("evidence_required", Json::Bool(true)),
        ]));
    }
    out.at_prefix(book, report.known_at);
    out.effective(format!("period:{period}"));
    out.event(
        "close_asset_charges",
        vec![
            ("period", s(period)),
            ("effective_date", s(report.effective_date.to_string())),
            ("known_at", Json::Int(i128::from(report.known_at.0))),
            ("charges", Json::Arr(charges)),
        ],
        &human.join("\n"),
    );
    Ok(())
}

pub(super) fn run(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    options(
        args,
        &["--draft", "--period", "--as-known-at", "--certificate-out"],
        &["--certify"],
    )?;
    let name = required(args, "--draft")?;
    let period = required(args, "--period")?;
    let known_at = known_at(args)?;
    if let Some(path) = args.flag("--certificate-out")
        && (path.is_empty() || path == "-")
    {
        return Err(usage(
            "--certificate-out names a new file; use --certify for complete inline bytes",
            EXAMPLE,
        ));
    }
    let certify = args.switch("--certify") || args.flag("--certificate-out").is_some();
    let principal = ctx.principal(args);
    let ops: &[&str] = if certify {
        &["read", "produce"]
    } else {
        &["read"]
    };
    let capability = ctx.capability(args, ops)?;
    let files = &ctx.files;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(principal, &capability)??;
        if certify {
            fa_policy::require(
                &capability,
                Op::Produce,
                "certifying or retaining a draft diff",
            )
            .and_then(|()| fa_policy::admit_direct_write(&capability))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        }
        let seq = scope.admit_whole_book(known_at)??;
        if known_at.is_some() {
            require_recorded_prefix(book, &capability, seq, EXAMPLE)?;
        }
        if let Some(path) = args.flag("--certificate-out")
            && files.resolve(path).exists()
        {
            return Err(usage(
                format!(
                    "certificate file {path} already exists; an existing path is never overwritten"
                ),
                "choose a new --certificate-out path",
            ));
        }
        Ok(())
    })?;
    if let Some(seq) = known_at {
        ctx.out.at_prefix(&book, seq);
    } else {
        ctx.out.at_book(&book)?;
    }
    if !certify {
        let diff = book.draft_diff_at(principal, &capability, name, period, known_at)??;
        ctx.out.at_prefix(&book, diff.source_known_at);
        return render_draft_diff(&ctx.out, &book, &diff, None);
    }
    let certified =
        book.certify_draft_diff_at(principal, &capability, name, period, known_at)??;
    let retained = book.retain_draft_diff(principal, &capability, &certified.certificate)??;
    let artifact = fa::ReportArtifact::try_from(&certified.certificate)?;
    let bytes = artifact.canonical_bytes()?;
    if let Some(path) = args.flag("--certificate-out") {
        crate::cli::write_new_output_file(
            &ctx.files,
            path,
            &bytes,
            "certificate",
            "--certificate-out",
        )?;
    }
    ctx.out.at_prefix(&book, certified.report.source_known_at);
    let digest = hex(artifact.digest());
    render_draft_diff(&ctx.out, &book, &certified.report, Some(&digest))?;
    crate::notary::emit_report_artifact(
        &ctx.out,
        args,
        &artifact,
        fa::DRAFT_DIFF_OUTPUT_FORMAT,
        &bytes,
        &retained,
    );
    Ok(())
}

pub(crate) fn render_draft_diff(
    out: &Out,
    book: &fa::Book,
    diff: &fa::DraftDiff,
    certificate: Option<&str>,
) -> Result<(), Fail> {
    let units = crate::cli::units_at_known_at(book, diff.source_known_at);
    let money =
        |unit: u32, mantissa: i128| render_amount(Amount::new(UnitId(unit), mantissa), &units);
    let mut rows = Vec::with_capacity(diff.rows.len());
    let mut human = vec![format!(
        "draft {}: {} planned entries rehearsed atomically at trunk sequence {} for {}; {} changed balance rows",
        diff.name,
        diff.plans,
        diff.source_known_at.0,
        diff.period,
        diff.rows.len(),
    )];
    for row in &diff.rows {
        let delta = money(row.unit_id, row.delta)?;
        let pending_delta = money(row.unit_id, row.pending_delta)?;
        human.push(format!(
            "  {:<12} {:>20}  {} (pending change: {pending_delta})",
            row.code, delta, row.name,
        ));
        rows.push(obj(vec![
            ("account", s(format!("{:032x}", row.account.0))),
            ("code", s(&row.code)),
            ("name", s(&row.name)),
            ("unit_id", Json::Int(i128::from(row.unit_id))),
            ("trunk_debits", s(money(row.unit_id, row.trunk_debits)?)),
            ("trunk_credits", s(money(row.unit_id, row.trunk_credits)?)),
            ("draft_debits", s(money(row.unit_id, row.draft_debits)?)),
            ("draft_credits", s(money(row.unit_id, row.draft_credits)?)),
            ("delta", s(delta)),
            (
                "trunk_debits_pending",
                s(money(row.unit_id, row.trunk_debits_pending)?),
            ),
            (
                "trunk_credits_pending",
                s(money(row.unit_id, row.trunk_credits_pending)?),
            ),
            (
                "draft_debits_pending",
                s(money(row.unit_id, row.draft_debits_pending)?),
            ),
            (
                "draft_credits_pending",
                s(money(row.unit_id, row.draft_credits_pending)?),
            ),
            ("pending_delta", s(pending_delta)),
        ]));
    }
    let entries = diff
        .entries
        .iter()
        .map(|entry| {
            obj(vec![
                ("vid", s(format!("{:032x}", entry.vid.0))),
                ("digest", s(hex(&entry.entry_digest))),
            ])
        })
        .collect();
    out.known_at(diff.source_known_at);
    out.effective(format!("period:{}", diff.period));
    out.event_with_certificate(
        "draft_diff",
        vec![
            ("draft", s(format!("{:032x}", diff.draft.0))),
            ("name", s(&diff.name)),
            ("owner", s(format!("{:032x}", diff.owner.0))),
            ("period", s(&diff.period)),
            (
                "source_known_at",
                Json::Int(i128::from(diff.source_known_at.0)),
            ),
            ("source_digest", s(hex(&diff.source_digest))),
            ("plans", Json::Int(diff.plans as i128)),
            ("seq_map_digest", s(hex(&diff.seq_map_digest))),
            (
                "rehearsal_known_at",
                Json::Int(i128::from(diff.rehearsal_known_at.0)),
            ),
            ("batch_outcome", s(format!("{:032x}", diff.batch_outcome.0))),
            ("entries", Json::Arr(entries)),
            ("rows", Json::Arr(rows)),
        ],
        &human.join("\n"),
        certificate,
    );
    Ok(())
}
