//! Forecast a prepayment earned evenly by service day, or prepare its exact
//! native batch plan. Only the ordinary commit command publishes that plan.
use fa::{PostBatch, PostIntent};
use fa_model::{
    AccountType, EntryClass, EntryPayload, LegPayload, Settlement, account_vid, domain_digest,
    limits::MAX_IDEMPOTENCY_KEY_BYTES,
    service_recognition::{
        MAX_SERVICE_PERIODS, ServiceRelease, daily_releases, first_unreleased, releases_due_through,
    },
};
use fa_money::{Amount, RoundingLaw, Side, UnitKind};
use fa_time::{DateDay, PeriodKind};
use fgdb_types::VId;

use crate::args::Args;
use crate::cli::{Ctx, Fail, hex, parse_vid, render_amount, usage};
use crate::json::{Json, obj, s};

const USAGE: &str = "fa schedule recognize --account <deferred revenue liability> --source <funding entry VID> --leg <ordinal> --start <first service date> --end <last service date, inclusive> [--rounding-law HalfEven] [[--progress --revenue <code>] [--as-known-at SEQ] | --revenue <code> --key <batch key> --dry-run [--through-period <code>] [--plan-out <new file>]]";

const TERM_TAG: &str = "fa.service_term.v1";

// The identity is independent of the selected close, batch key and operator.
// The retained entry digest binds the original amount, dimensions and evidence.
fn term_digest(
    target: fa_model::EntryRef,
    ordinal: u16,
    revenue: VId,
    rounding: RoundingLaw,
    calendar: &str,
    schedule: &[ServiceRelease],
) -> [u8; 32] {
    let mut digest = domain_digest(
        b"fa:service-term:v1",
        &[
            &target.vid.0.to_le_bytes(),
            &target.entry_digest,
            &ordinal.to_le_bytes(),
            &revenue.0.to_le_bytes(),
            rounding.name().as_bytes(),
            calendar.as_bytes(),
        ],
    );
    for row in schedule {
        digest = domain_digest(
            b"fa:service-term:period:v1",
            &[
                &digest,
                row.period.as_bytes(),
                &row.start.0.to_le_bytes(),
                &row.end.0.to_le_bytes(),
                &row.charge.mantissa.to_le_bytes(),
            ],
        );
    }
    digest
}

/// An application of the right amount might be a refund. Authenticate its
/// service terms and both sides of the actual entry before counting progress.
struct ServiceTerm<'a> {
    digest: [u8; 32],
    target: fa_model::EntryRef,
    ordinal: u16,
    source: &'a LegPayload,
    revenue: VId,
    calendar: &'a str,
}

impl ServiceTerm<'_> {
    fn matches_release(
        &self,
        book: &fa::Book,
        posted: &EntryPayload,
        row: &ServiceRelease,
    ) -> bool {
        let [debit, credit] = posted.legs.as_slice() else {
            return false;
        };
        let amount: Amount = row.charge.into();
        let mut stamps = posted.tags.iter().filter(|tag| tag.key == TERM_TAG);
        let Some(tag) = stamps.next() else {
            return false;
        };
        stamps.next().is_none()
            && matches!(tag.value.open(&book.context().seal_key, self.digest.len()),
                Ok(fa_model::TagValue::Bytes(bytes)) if bytes.as_slice() == self.digest)
            && posted.class == EntryClass::ADJUSTING
            && posted.effective_date.add_days(1).ok() == Some(row.end)
            && posted
                .effective_period
                .as_ref()
                .is_some_and(|period| period.code == row.period && period.calendar == self.calendar)
            && debit.side == Side::Debit
            && credit.side == Side::Credit
            && debit.amount == amount
            && credit.amount == amount
            && debit.account_ref == self.source.account_ref
            && credit.account_ref == self.revenue
            && debit.dimension_set == self.source.dimension_set
            && credit.dimension_set == self.source.dimension_set
            && debit.settles.as_slice()
                == [Settlement {
                    target: self.target,
                    ordinal: self.ordinal,
                    amount,
                }]
            && credit.settles.is_empty()
    }
}

pub(super) fn forecast(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.as_slice() != ["schedule", "recognize"] {
        return Err(usage(
            "recognize takes named funding and service selectors",
            USAGE,
        ));
    }
    for (name, values) in &args.flags {
        if !matches!(
            name.as_str(),
            "--account"
                | "--source"
                | "--leg"
                | "--start"
                | "--end"
                | "--rounding-law"
                | "--as-known-at"
                | "--revenue"
                | "--through-period"
                | "--key"
                | "--plan-out"
                | "--book"
                | "--keys"
                | "--as"
                | "--via"
                | "--format"
                | "--token"
                | "--grant"
        ) || (values.len() != 1 && name != "--grant")
        {
            return Err(usage(
                format!("unexpected or repeated recognition option {name}"),
                USAGE,
            ));
        }
    }
    if args.switches.iter().any(|name| {
        !matches!(
            name.as_str(),
            "--json" | "--no-color" | "--help" | "--version" | "--dry-run" | "--progress"
        )
    }) {
        return Err(usage("unsupported recognition switch", USAGE));
    }
    crate::cli::check_post_planning_options(args)?;
    let through = args.flag("--through-period");
    let progress = args.switch("--progress");
    if progress {
        if args.switch("--dry-run")
            || args.flag("--key").is_some()
            || args.flag("--plan-out").is_some()
            || through.is_some()
        {
            return Err(usage(
                "--progress is a read-only reconciliation of the complete service term",
                USAGE,
            ));
        }
        args.require("--revenue", "<credit-normal revenue account>")?;
    }
    if through.is_some() && !args.switch("--dry-run") {
        return Err(usage(
            "--through-period selects the end of a release plan and requires --dry-run",
            USAGE,
        ));
    }
    let plan = if args.switch("--dry-run") {
        if args.flag("--as-known-at").is_some() {
            return Err(usage(
                "a release plan requires current funding and period state, not a historical prefix",
                USAGE,
            ));
        }
        let revenue = args.require("--revenue", "<credit-normal revenue account>")?;
        let key = args.require("--key", "<batch idempotency key>")?;
        if revenue.trim().is_empty()
            || key.trim().is_empty()
            || key.len() > MAX_IDEMPOTENCY_KEY_BYTES
        {
            return Err(usage(
                format!(
                    "release planning needs a revenue account and a nonblank batch key of at most {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
                ),
                USAGE,
            ));
        }
        Some((revenue, key))
    } else {
        if !progress && (args.flag("--revenue").is_some() || args.flag("--key").is_some()) {
            return Err(usage(
                "--revenue and --key require --dry-run to prepare a release plan",
                USAGE,
            ));
        }
        None
    };
    let code = args.require("--account", "<deferred revenue liability account>")?;
    let source = args.require("--source", "<32-hex funding entry VID>")?;
    if source.len() != 32 || !source.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage("--source must be a 32-hex funding entry VID", USAGE));
    }
    let entry = parse_vid(source, "--source")?;
    let ordinal = args
        .require("--leg", "<funding credit ordinal>")?
        .parse::<u16>()
        .map_err(|_| usage("--leg requires an unsigned entry ordinal", USAGE))?;
    let date = |name| {
        DateDay::parse(args.require(name, "YYYY-MM-DD")?)
            .map_err(|error| usage(format!("{name}: {error}"), USAGE))
    };
    let start = date("--start")?;
    let last = date("--end")?;
    let end = last
        .add_days(1)
        .map_err(|error| usage(error.to_string(), USAGE))?;
    if end <= start {
        return Err(usage(
            "the last service day must not precede the first",
            USAGE,
        ));
    }
    let rounding = RoundingLaw::from_name(args.flag("--rounding-law").unwrap_or("HalfEven"))
        .ok_or_else(|| usage("choose a registered rounding law", USAGE))?;
    let cap = if plan.is_some() {
        let cap = ctx.capability(args, &["read", "post"])?;
        fa_policy::require(
            &cap,
            fa_policy::Op::Post,
            "planning service revenue releases",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        cap
    } else {
        ctx.capability(args, &["read"])?
    };
    let who = cap.holder();
    let (mut book, selected) = ctx.books.open_whole_book_at(args, &ctx.out, &cap)?;
    // Opening a bound session records an AccessEvent after admitting the
    // report prefix. Current-only plans must observe the prefix that now
    // includes that event, just as the native batch rehearsal will.
    let at = if plan.is_some() {
        book.read_scope(who, &cap)??.admit_whole_book(None)??
    } else {
        selected
    };
    book.prepare_report_history(who, &cap, Some(at))??;
    let account = account_vid(book.context().book_id, code);
    let funding = book.open_items_report(&cap, Some(account), Some(at))??;
    let leaf = funding
        .accounts
        .get(&account)
        .ok_or_else(|| usage("funding account is absent at the book prefix", USAGE))?;
    if !leaf.is_leaf || leaf.account_type != AccountType::LIABILITY.0 || leaf.normal_balance != 1 {
        return Err(usage(
            "funding must be held on a credit-normal liability leaf",
            USAGE,
        ));
    }
    let item = funding
        .items
        .iter()
        .find(|item| item.entry == entry && item.ordinal == ordinal)
        .ok_or_else(|| {
            usage(
                "funding leg is absent or reversed at the book prefix",
                USAGE,
            )
        })?;
    let unit = fa_money::UnitId(item.unit_id);
    if item.side != Side::Credit
        || item.original <= 0
        || item.open < 0
        || (!progress && item.open == 0)
        || (!progress && through.is_none() && (item.open != item.original || item.applied != 0))
        || item.applied_out != 0
        || item.effective_date > start
    {
        return Err(usage(
            "funding must be a live credit dated on or before service starts with unapplied consideration available",
            USAGE,
        ));
    }
    // An unallocated debit may have released or refunded this consideration
    // without a SETTLES link. Its destination cannot establish which contract.
    if funding.items.iter().any(|leg| {
        leg.unit_id == item.unit_id && leg.side == Side::Debit && leg.applied_out != leg.original
    }) {
        return Err(usage(
            "the liability contains a debit that cannot be attributed to individual funding items",
            USAGE,
        ));
    }
    let scope = book.read_scope(who, &cap)??;
    let (retained, recorded) = scope
        .read_entry(entry, Some(at))??
        .ok_or_else(|| usage("funding entry is absent at this recorded prefix", USAGE))?;
    if !matches!(
        retained.proposal.class,
        EntryClass::ORIGINAL | EntryClass::ADJUSTING
    ) || recorded != item.recorded_at
    {
        return Err(usage(
            "funding must come from an ordinary Original or Adjusting entry at this prefix",
            USAGE,
        ));
    }
    let spec = scope
        .spec_at(Some(at))??
        .ok_or_else(|| usage("book spec is absent at the recorded prefix", USAGE))?;
    let units = &book.context().units;
    if unit != spec.base_unit
        || !units
            .get(unit)
            .is_some_and(|u| matches!(u.kind, UnitKind::Currency { .. }))
    {
        return Err(usage(
            "funding must use the book's functional currency",
            USAGE,
        ));
    }
    // Never amortize a remaining balance over the original dates. Rebuild
    // every target from the original consideration, including future periods.
    let amount = Amount::new(unit, item.original);
    let calendar = &spec.calendar;
    let first_year = calendar
        .fiscal_year_of(start)
        .map_err(|e| usage(e.to_string(), USAGE))?;
    let last_year = calendar
        .fiscal_year_of(last)
        .map_err(|e| usage(e.to_string(), USAGE))?;
    if i64::from(last_year) - i64::from(first_year) >= MAX_SERVICE_PERIODS as i64 {
        return Err(usage(
            "service term exceeds 1200 normal fiscal periods",
            USAGE,
        ));
    }
    let mut periods = Vec::new();
    for year in first_year..=last_year {
        for period in calendar
            .periods_for_year(year)
            .map_err(|e| usage(e.to_string(), USAGE))?
        {
            if period.kind != PeriodKind::Normal || period.start >= end || period.end <= start {
                continue;
            }
            if periods.len() == MAX_SERVICE_PERIODS {
                return Err(usage(
                    "service term exceeds 1200 normal fiscal periods",
                    USAGE,
                ));
            }
            periods.push(period);
        }
    }
    periods.sort_by_key(|period| period.start);
    let required = if let Some(code) = through {
        periods
            .iter()
            .position(|period| period.code == code)
            .ok_or_else(|| {
                usage(
                    "--through-period must name a normal period in the service term",
                    USAGE,
                )
            })?
            + 1
    } else {
        periods.len()
    };
    // A future year may be defined by the calendar but not yet materialized.
    // Every period relied on for this close still needs its actual book row.
    for period in &periods[..required] {
        let Some(actual) = scope.period_at(&period.code, Some(at))?? else {
            if progress {
                // A contract may extend beyond the last materialized year.
                // Only projected rows are allowed to lack a journal period.
                continue;
            }
            return Err(usage(
                format!(
                    "period {} has not been materialized at this prefix",
                    period.code
                ),
                USAGE,
            ));
        };
        if actual.calendar_id != calendar.id
            || actual.start != period.start
            || actual.end != period.end
            || actual.kind != PeriodKind::Normal
        {
            return Err(usage(
                "materialized period differs from the book calendar",
                USAGE,
            ));
        }
    }
    let releases = daily_releases(amount.into(), start, end, rounding, periods)
        .map_err(|error| usage(error, USAGE))?;
    if let Some(revenue_code) = args.flag("--revenue") {
        let revenue = account_vid(book.context().book_id, revenue_code);
        if !scope.accounts_at(at)??.iter().any(|row| {
            row.vid == revenue
                && row.is_leaf
                && row.account_type == AccountType::REVENUE.0
                && row.normal_balance == 1
        }) {
            return Err(usage(
                "--revenue must name a credit-normal revenue leaf in this book",
                USAGE,
            ));
        }
        let source = retained
            .proposal
            .legs
            .get(usize::from(ordinal))
            .ok_or_else(|| {
                Fail::Internal("funding leg disappeared from its retained entry".into())
            })?;
        let target = retained.entry_ref(entry);
        let term = ServiceTerm {
            digest: term_digest(target, ordinal, revenue, rounding, &calendar.id, &releases),
            target,
            ordinal,
            source,
            revenue,
            calendar: &calendar.id,
        };
        let mut posted = Vec::new();
        let mut receipts = std::collections::BTreeMap::new();
        if through.is_some() || progress {
            let by_period: std::collections::BTreeMap<_, _> = releases
                .iter()
                .map(|row| (row.period.as_str(), row))
                .collect();
            let conflict = || {
                usage(
                    "funding has a live application that does not match the original service term and revenue posting",
                    USAGE,
                )
            };
            for application in item.applications.iter().filter(|a| a.live) {
                if posted.len() >= releases.len() || application.ordinal != 0 {
                    return Err(conflict());
                }
                let (prior, recorded) = scope
                    .read_entry(application.entry, Some(at))??
                    .ok_or_else(conflict)?;
                let row = prior
                    .proposal
                    .effective_period
                    .as_ref()
                    .and_then(|period| by_period.get(period.code.as_str()))
                    .ok_or_else(conflict)?;
                if recorded != application.recorded_at
                    || row.charge.mantissa != application.amount
                    || prior.proposal.evidence != retained.proposal.evidence
                    || !term.matches_release(&book, &prior.proposal, row)
                    || (progress && scope.period_at(&row.period, Some(at))??.is_none())
                {
                    return Err(conflict());
                }
                posted.push((row.period.clone(), application.amount));
                receipts.insert(
                    row.period.as_str(),
                    (prior.entry_ref(application.entry), recorded),
                );
            }
        }
        if progress {
            first_unreleased(&releases, &posted).map_err(|error| usage(error, USAGE))?;
            let recognized = render_amount(Amount::new(unit, item.applied), units)?;
            let remaining = render_amount(Amount::new(unit, item.open), units)?;
            let mut human = vec![format!(
                "Service revenue on {revenue_code} through sequence {}. Recognized {recognized}, remaining on {code} {remaining}.",
                at.0
            )];
            let mut rows = Vec::with_capacity(releases.len());
            for part in &releases {
                let receipt = receipts.get(part.period.as_str());
                let status = if receipt.is_some() {
                    "posted"
                } else if part.charge.mantissa == 0 {
                    "zero"
                } else {
                    "outstanding"
                };
                let charge = render_amount(part.charge.into(), units)?;
                let reference = receipt.map(|(entry, _)| format!("{:032x}", entry.vid.0));
                human.push(format!(
                    "  {}  {status}  {charge}  {}",
                    part.period,
                    reference.as_deref().unwrap_or("")
                ));
                rows.push(obj(vec![
                    ("period", s(&part.period)),
                    ("service_start", s(part.start.render())),
                    ("service_end_exclusive", s(part.end.render())),
                    ("days", Json::Int(i128::from(part.days))),
                    ("release", s(charge)),
                    ("remaining", s(render_amount(part.remaining.into(), units)?)),
                    ("status", s(status)),
                    ("entry", reference.map_or(Json::Null, s)),
                    (
                        "entry_digest",
                        receipt.map_or(Json::Null, |(entry, _)| s(hex(&entry.entry_digest))),
                    ),
                    (
                        "recorded_at",
                        receipt.map_or(Json::Null, |(_, seq)| Json::Int(i128::from(seq.0))),
                    ),
                ]));
            }
            ctx.out.known_at(at);
            ctx.out.event(
                "service_recognition_progress",
                vec![
                    ("known_at", Json::Int(i128::from(at.0))),
                    ("account", s(code)),
                    ("revenue", s(revenue_code)),
                    ("funding_entry", s(format!("{:032x}", entry.0))),
                    ("funding_ordinal", Json::Int(i128::from(ordinal))),
                    ("funding_digest", s(hex(&target.entry_digest))),
                    ("term_digest", s(hex(&term.digest))),
                    ("rounding_law", s(rounding.name())),
                    ("service_start", s(start.render())),
                    ("service_end", s(last.render())),
                    ("original_funding", s(render_amount(amount, units)?)),
                    ("recognized", s(recognized)),
                    ("remaining", s(remaining)),
                    ("periods", Json::Arr(rows)),
                ],
                &human.join("\n"),
            );
            return Ok(());
        }
        let Some((_, key)) = plan else {
            return Err(usage("a release requires --dry-run and a batch key", USAGE));
        };
        let due = if let Some(cutoff) = through {
            releases_due_through(&releases, cutoff, &posted).map_err(|error| usage(error, USAGE))?
        } else {
            releases.as_slice()
        };
        let mut members = Vec::with_capacity(due.len());
        for part in due {
            // Rounding can defer a whole period's earnings to the next one.
            // A zero target difference has no monetary effect to publish.
            if part.charge.mantissa == 0 {
                continue;
            }
            let charge: Amount = part.charge.into();
            let mut debit = LegPayload::simple(Side::Debit, account, charge);
            debit.dimension_set = source.dimension_set.clone();
            debit.settles.push(Settlement {
                target,
                ordinal,
                amount: charge,
            });
            let mut credit = LegPayload::simple(Side::Credit, revenue, charge);
            credit.dimension_set = source.dimension_set.clone();
            let member_key = domain_digest(
                b"fa:service-recognition:member:v1",
                &[
                    key.as_bytes(),
                    &target.vid.0.to_le_bytes(),
                    &target.entry_digest,
                    &ordinal.to_le_bytes(),
                    &revenue.0.to_le_bytes(),
                    &start.0.to_le_bytes(),
                    &end.0.to_le_bytes(),
                    rounding.name().as_bytes(),
                    part.period.as_bytes(),
                ],
            );
            let effective = part
                .end
                .pred()
                .map_err(|error| usage(error.to_string(), USAGE))?;
            let description = format!(
                "Service revenue from {start} through {last}, {} service days in {} ({})",
                part.days,
                part.period,
                rounding.name(),
            );
            let mut proposal = crate::asset::charge_template(
                &book,
                who,
                &part.period,
                effective,
                hex(&member_key).into_bytes(),
                &description,
                retained.proposal.evidence.clone(),
            )?;
            proposal
                .tags
                .push(book.service_recognition_basis_tag(at, &cap)?);
            proposal.tags.push(fa_model::Tag {
                key: TERM_TAG.into(),
                value: book.seal_tag_bytes(term.digest.to_vec())?,
            });
            proposal.legs = vec![debit, credit];
            proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs)
                .map_err(|error| usage(error.to_string(), USAGE))?;
            members.push(
                PostIntent::new(proposal, Vec::new())
                    .map_err(|error| usage(error.to_string(), USAGE))?,
            );
        }
        let batch = PostBatch::new(key.as_bytes().to_vec(), members)
            .map_err(|error| usage(error.to_string(), USAGE))?;
        // Every settlement is against the same authenticated funding leg.
        // Native staging sees preceding applications and checks all periods
        // together. The resulting certificate binds the exact book prefix.
        let prepared = book.plan_batch(batch, &cap)??;
        return crate::cli::emit_batch_plan(&ctx.out, &book, &ctx.files, args, &prepared, &cap);
    }
    let mut rows = Vec::with_capacity(releases.len());
    for part in releases {
        rows.push(obj(vec![
            ("period", s(&part.period)),
            ("service_start", s(part.start.render())),
            ("service_end_exclusive", s(part.end.render())),
            ("days", Json::Int(i128::from(part.days))),
            ("release", s(render_amount(part.charge.into(), units)?)),
            ("remaining", s(render_amount(part.remaining.into(), units)?)),
        ]));
    }
    let formatted = render_amount(amount, units)?;
    ctx.out.known_at(at);
    ctx.out.event("service_recognition_forecast",vec![
        ("known_at",Json::Int(i128::from(at.0))),
        ("account",s(code)),
        ("funding_entry",s(format!("{:032x}",entry.0))),
        ("funding_ordinal",Json::Int(i128::from(ordinal))),
        ("funding_date",s(item.effective_date.render())),
        ("funding_recorded_at",Json::Int(i128::from(recorded.0))),
        ("funding_digest",s(hex(&retained.entry_digest))),
        ("rounding_law",s(rounding.name())),
        ("unapplied_funding",s(&formatted)),
        ("service_start",s(start.render())),
        ("service_end",s(last.render())),
        ("periods",Json::Arr(rows)),
    ],&format!("Daily service forecast for {formatted} of unapplied funding on {code}, {start} through {last}."));
    Ok(())
}
