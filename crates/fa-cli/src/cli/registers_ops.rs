//! `fa registers advance|materialize`, `fa verify registers --functional`,
//! `fa recover projections|outcomes`, and `fa entry show|lookup`
//! (plan §4.2, §5.3, §15.3; extracted from `cli.rs` in Wave 6, `fa-r8zg.5`).

use fa::book::{Book, BookError};
use fa_journal::{Capability, Refusal, exit};
use fa_model::principal_vid;
use fa_money::Side;
use fa_registry::reason_codes::ReasonCodes;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::verbs::Condition;

use super::{
    Ctx, Fail, admit_whole_book_read, gate, hex, known_at_read_flag, lineage_json,
    outcome_recovery, periods_selector, registered_unit_code, reject_future_functional_prefix,
    render_amount, selected_periods, selected_periods_at, unhandled, untrusted_text_json, usage,
};

pub(super) fn side_name(side: Side) -> &'static str {
    if side == Side::Debit {
        "debit"
    } else {
        "credit"
    }
}

/// A period's register cells fold every account of the book, and
/// maintaining them publishes: current whole-book `read` and `verify`
/// authority on trunk is admitted before the book is observed, exactly as
/// `fa verify periods` admits it, so a revoked, expired or scoped token
/// neither reads a fold nor advances the cache.
pub(super) fn admit_registers(
    book: &Book,
    principal: VId,
    capability: &Capability,
    what: &str,
) -> Result<(), Fail> {
    fa_policy::admit_read(capability, principal, book.context().book_id)
        .and_then(|()| fa_policy::require(capability, fa_policy::Op::Verify, what))
        .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let _ = book.read_scope(principal, capability)??;
    Ok(())
}

pub(super) fn verify_functional_registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2 || args.positional.get(1).map(String::as_str) != Some("registers")
    {
        return Err(usage(
            "--functional selects functional registers; verify book already checks their integrity",
            "fa verify registers --functional --period <code> [--as-known-at <sequence>] [--require-materialized]",
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let mut resolved = None;
    let out = &ctx.out;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        let scope = book.read_scope(principal, &capability)??;
        fa_policy::require(
            &capability,
            fa_policy::Op::Verify,
            "verifying functional registers",
        )
        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        let (selected, _) = known_at_read_flag(args, book, out, &capability)?;
        let at = scope.admit_whole_book(selected)??;
        reject_future_functional_prefix(book, &capability, selected)?;
        resolved = Some((selected, at));
        Ok(())
    })?;
    let (selected, at) =
        resolved.ok_or_else(|| Fail::Internal("functional verify coordinate is missing".into()))?;
    ctx.out.at_prefix(&book, at);
    let periods = selected_periods_at(args, &mut book, principal, &capability, selected)?;
    let period_refs: Vec<_> = periods.iter().map(String::as_str).collect();
    let verified =
        book.verify_functional_registers_each(principal, &capability, &period_refs, Some(at))??;
    let mut details = Vec::new();
    let mut failing = Vec::new();
    let mut lagging = Vec::new();
    for (period, verified) in periods.iter().zip(verified) {
        if !verified.is_green() {
            failing.push(period.as_str());
        } else if !verified.available || verified.stale {
            lagging.push(period.as_str());
        }
        details.push(obj(vec![
            ("period", s(period)),
            (
                "status",
                s(if !verified.is_green() {
                    "drift"
                } else if verified.available {
                    "verified_prefix"
                } else {
                    "absent"
                }),
            ),
            ("available", Json::Bool(verified.available)),
            ("stale", Json::Bool(verified.stale)),
            ("lag_entries", Json::Int(verified.lag_entries as i128)),
            (
                "through",
                verified
                    .through
                    .map_or(Json::Null, |seq| Json::Int(i128::from(seq.0))),
            ),
            (
                "findings",
                Json::Arr(verified.drift.iter().map(s).collect()),
            ),
        ]));
    }
    ctx.out.at_prefix(&book, at);
    ctx.out.effective(periods_selector(&periods));
    if !failing.is_empty() {
        return Err(Fail::Verification {
            message: format!("functional register prefixes differ from the journal in {}", failing.join(", ")),
            detail: Json::Arr(details),
            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
            fix: Some("retain the finding; explicit recovery is `fa registers materialize --functional --period <code> --yes`".into()),
        });
    }
    if args.switch("--require-materialized") && !lagging.is_empty() {
        return Err(Fail::Verification {
            message: format!(
                "functional registers are uninitialized or have unread journal entries in {}",
                lagging.join(", "),
            ),
            detail: Json::Arr(details),
            cite: Some("plan §5.3 (materialized registers follow journal activity)".into()),
            fix: Some(format!(
                "advance the selected caches with `fa registers advance --functional {} --json` using the same --book, then rerun verification",
                lagging
                    .iter()
                    .map(|period| format!("--period {period}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            )),
        });
    }
    ctx.out.event(
        "functional_registers_verified",
        vec![("known_at", Json::Int(i128::from(at.0))), ("periods", Json::Arr(details))],
        &format!("functional cached prefixes checked against the journal for {}; {} uninitialized or lagging caches; absent caches make no verification claim", periods.join(", "), lagging.len()),
    );
    Ok(())
}

fn functional_registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let rebuild = match args.positional.get(1).map(String::as_str) {
        Some("advance") => false,
        Some("materialize") => {
            if !args.switch("--yes") {
                return Err(usage(
                    "rebuilding functional registers requires --yes",
                    "fa registers materialize --functional --period <code> --yes",
                ));
            }
            true
        }
        _ => {
            return Err(usage(
                "functional registers require advance or materialize",
                "fa registers advance --functional --period <code>",
            ));
        }
    };
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
    fa_policy::require(
        &capability,
        fa_policy::Op::Maintain,
        "maintaining functional registers",
    )
    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
    let mut book = ctx.books.open_admitted(args, |book| {
        admit_registers(
            book,
            principal,
            &capability,
            "maintaining functional registers",
        )
    })?;
    let periods = selected_periods(args, &book, &capability)?;
    for period in &periods {
        let advanced = if rebuild {
            book.rebuild_functional_registers(principal, &capability, period)
        } else {
            book.advance_functional_registers(principal, &capability, period)
        };
        let advanced = match advanced {
            Ok(value) => value?,
            Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(why))) => {
                return Err(Fail::Verification {
                    message: format!("functional register cache drift in {period}: {why}"),
                    detail: obj(vec![("period", s(period)), ("problem", s(&why))]),
                    cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                    fix: Some(format!(
                        "retain the finding; to rebuild from the authoritative journal, run `fa registers materialize --functional --period {period} --yes --json` with the same --book"
                    )),
                });
            }
            Err(error) => return Err(error.into()),
        };
        let fold = &advanced.fold;
        ctx.out.at_book(&book)?;
        ctx.out.effective(format!("period:{period}"));
        ctx.out.event(
            "functional_registers_advanced",
            vec![
                ("period", s(period)),
                ("base_unit", s(registered_unit_code(fold.base_unit, &book.context().units)?)),
                ("from", Json::Int(i128::from(advanced.from.0))),
                ("through", Json::Int(i128::from(advanced.through.0))),
                ("recorded_at", if advanced.wrote { Json::Int(i128::from(advanced.published_at.0)) } else { Json::Null }),
                ("entries_decoded", Json::Int(advanced.entries_decoded as i128)),
                ("legs_folded", Json::Int(i128::from(advanced.legs_folded))),
                ("rebuilt", Json::Bool(advanced.rebuilt)),
                ("wrote", Json::Bool(advanced.wrote)),
                ("checkpoint_through", advanced.checkpoint.as_ref().map_or(Json::Null, |c| Json::Int(i128::from(c.through.0)))),
                ("checkpoint_digest", advanced.checkpoint.as_ref().map_or(Json::Null, |c| s(hex(&c.body_digest)))),
                ("cells", Json::Int(fold.cells.len() as i128)),
                ("pending_cells", Json::Int(fold.pending.len() as i128)),
                ("entries", Json::Int(i128::from(fold.entries))),
                ("watermark", fold.watermark.map_or(Json::Null, |seq| Json::Int(i128::from(seq.0)))),
                ("fold_digest", s(hex(&fold.fold_digest))),
            ],
            &format!(
                "{period}: functional registers through {}, {} entries decoded, {} legs folded, {} posted cells, {} pending cells ({})",
                advanced.through.0, advanced.entries_decoded, advanced.legs_folded,
                fold.cells.len(), fold.pending.len(),
                if !advanced.wrote { "already current" } else if advanced.rebuilt { "rebuilt from journal" } else { "advanced" },
            ),
        );
    }
    Ok(())
}

pub(super) fn registers_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.switch("--functional") {
        return functional_registers_cmd(ctx, args);
    }
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some("advance") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
            fa_policy::require(
                &capability,
                fa_policy::Op::Maintain,
                "maintaining derived registers",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "maintaining derived registers",
                )
            })?;
            let periods = selected_periods(args, &book, &capability)?;
            for p in &periods {
                out.effective(format!("period:{p}"));
                let advanced = match book.advance_registers(principal, &capability, p) {
                    Ok(advanced) => advanced?,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(
                        why,
                    ))) => {
                        return Err(Fail::Verification {
                            message: format!("register cache drift in {p}: {why}"),
                            detail: obj(vec![("period", s(p)), ("problem", s(&why))]),
                            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                            fix: Some(format!(
                                "run `fa verify registers --period {p} --json` with the same --book and retain the finding; if repair is intended, run `fa registers materialize --period {p} --yes --json`"
                            )),
                        });
                    }
                    Err(error) => return Err(error.into()),
                };
                let fold = &advanced.fold;
                out.at_book(&book)?;
                out.event(
                    "registers_advanced",
                    vec![
                        ("period", s(p)),
                        ("from", Json::Int(i128::from(advanced.from.0))),
                        ("through", Json::Int(i128::from(advanced.through.0))),
                        (
                            "recorded_at",
                            if advanced.wrote {
                                Json::Int(i128::from(advanced.published_at.0))
                            } else {
                                Json::Null
                            },
                        ),
                        ("entries_decoded", Json::Int(advanced.entries_decoded as i128)),
                        ("rebuilt", Json::Bool(advanced.rebuilt)),
                        ("wrote", Json::Bool(advanced.wrote)),
                        (
                            "checkpoint_through",
                            advanced.checkpoint.map_or(Json::Null, |checkpoint| {
                                Json::Int(i128::from(checkpoint.through.0))
                            }),
                        ),
                        (
                            "checkpoint_digest",
                            advanced.checkpoint.map_or(Json::Null, |checkpoint| {
                                s(hex(&checkpoint.body_digest))
                            }),
                        ),
                        (
                            "checkpoint_cadence",
                            Json::Int(i128::from(advanced.checkpoint_cadence)),
                        ),
                        (
                            "recovered_from",
                            advanced
                                .recovered_from
                                .map_or(Json::Null, |through| Json::Int(i128::from(through.0))),
                        ),
                        ("cells", Json::Int(fold.cells.len() as i128)),
                        ("pending_cells", Json::Int(fold.pending.len() as i128)),
                        ("entries", Json::Int(fold.entries as i128)),
                        (
                            "watermark",
                            fold.watermark
                                .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                        ),
                        ("fold_digest", s(hex(&fold.fold_digest))),
                    ],
                    &format!(
                        "{p}: registers through {}, {} entries decoded, {} posted cells, {} pending cells ({})",
                        advanced.through.0,
                        advanced.entries_decoded,
                        fold.cells.len(),
                        fold.pending.len(),
                        if !advanced.wrote {
                            "already current"
                        } else if advanced.rebuilt {
                            "rebuilt from journal"
                        } else if advanced.recovered_from.is_some() {
                            "recovered from checkpoint"
                        } else {
                            "advanced"
                        }
                    ),
                );
            }
            Ok(())
        }
        Some("materialize") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "maintain"])?;
            fa_policy::require(
                &capability,
                fa_policy::Op::Maintain,
                "materializing derived registers",
            )
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "materializing derived registers",
                )
            })?;
            let periods = selected_periods(args, &book, &capability)?;
            // Rematerializing over cells a period already has rewrites them
            // (verbs.toml [[dangerous]]): every period is checked, and the
            // whole command refused, before anything is written.
            let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
            for v in book.verify_registers_each(&capability, &codes)?? {
                let v = match v {
                    Ok(v) => v,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(_)))
                    | Err(BookError::Registers(fa_registers::RegisterError::Kernel(
                        fa_journal::KernelError::Corrupt(_),
                    ))) => {
                        // Malformed derived values still require explicit
                        // replacement authorization. The rebuild below must
                        // independently fold valid journal payloads.
                        gate(
                            out,
                            args,
                            "registers",
                            Some("materialize"),
                            &Condition::ExistingCells,
                        )?;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let existing = v.stored_digest.is_some()
                    || v.drift
                        .iter()
                        .chain(&v.pending_drift)
                        .any(|d| d.stored.is_some());
                if existing {
                    gate(
                        out,
                        args,
                        "registers",
                        Some("materialize"),
                        &Condition::ExistingCells,
                    )?;
                }
            }
            let materialized =
                book.materialize_registers_each(principal, &capability, &codes)??;
            for (p, result) in periods.iter().zip(materialized) {
                let (fold, seq) = result?;
                // Every period is published before the first event, so each
                // event names the frontier its own period left.
                out.at_book(&book)?;
                out.known_at(seq);
                out.effective(format!("period:{p}"));
                out.event(
                    "registers_materialized",
                    vec![
                        ("period", s(p)),
                        ("cells", Json::Int(fold.cells.len() as i128)),
                        ("pending_cells", Json::Int(fold.pending.len() as i128)),
                        ("entries", Json::Int(fold.entries as i128)),
                        (
                            "watermark",
                            fold.watermark
                                .map_or(Json::Null, |w| Json::Int(i128::from(w.0))),
                        ),
                        ("fold_digest", s(hex(&fold.fold_digest))),
                        ("recorded_at", Json::Int(i128::from(seq.0))),
                    ],
                    &format!(
                        "{p}: {} posted cells from {} posting entries, {} pending cells (fold digest {})",
                        fold.cells.len(),
                        fold.entries,
                        fold.pending.len(),
                        hex(&fold.fold_digest[..8])
                    ),
                );
            }
            Ok(())
        }
        other => Err(unhandled("registers", other)),
    }
}

/// Explicit recovery from verified native history. A dry run previews the
/// exact changes; publishing needs --yes (gated from argv by verbs.toml
/// [[dangerous]] before this handler runs) and rechecks the reviewed basis.
pub(super) fn recover_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    match args.positional.get(1).map(String::as_str) {
        Some("outcomes") => outcome_recovery::recover(ctx, args),
        Some("projections") => {
            let out = &ctx.out;
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected recover projections argument",
                    "fa recover projections --dry-run --book <dir> --json",
                ));
            }
            let dry_run = args.switch("--dry-run");
            if args.flag_all("--basis").len() > 1 {
                return Err(usage(
                    "--basis may be supplied only once",
                    "fa recover projections --yes --basis <the dry run's basis> --json",
                ));
            }
            let basis = args
                .flag("--basis")
                .map(|text| {
                    text.parse::<u64>().map(CommitSeq).map_err(|_| {
                        usage(
                            "--basis is the recorded sequence a dry run previewed",
                            "fa recover projections --yes --basis <the dry run's basis> --json",
                        )
                    })
                })
                .transpose()?;
            if dry_run && (args.switch("--yes") || basis.is_some()) {
                return Err(usage(
                    "--dry-run previews and writes nothing; --yes and --basis publish",
                    "fa recover projections --dry-run --json, then fa recover projections --yes --basis <its basis> --json",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify", "schema_change"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                if capability.profile() == fa_policy::Profile::Agent {
                    return Err(Fail::Refusal(fa_journal::policy::refusal(
                        &fa_policy::Denial::AgentOnTrunk,
                    )));
                }
                if !dry_run {
                    fa_policy::admit_direct_write(&capability)
                        .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                }
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify, fa_policy::Op::SchemaChange],
                    "rebuilding leg projections",
                )
            })?;
            let before = book.head(&capability)??;
            let outcome = if dry_run {
                book.prepare_projection_rebuild(principal, &capability)
                    .map(|prepared| prepared.map(|p| p.preview().clone()))
            } else if let Some(basis) = basis {
                // The publication is the previewed repair: prepared again
                // at the head, refused unless that head is the preview's.
                match book.prepare_projection_rebuild(principal, &capability) {
                    Ok(Ok(prepared)) if prepared.preview().basis != basis => {
                        return Err(Refusal::new(
                            fa_journal::refusal::code::PLAN_INVALIDATED,
                            exit::CONFLICT,
                            format!(
                                "the head moved from the previewed basis {} to {}; this is not the repair that was previewed",
                                basis.0,
                                prepared.preview().basis.0
                            ),
                            "plan §4.2, FA-INV-16 (a recovery publishes the repair it previewed)",
                            "preview again with fa recover projections --dry-run --json, retain it, and publish with --yes --basis <its basis>",
                        )
                        .into());
                    }
                    Ok(Ok(prepared)) => {
                        book.publish_projection_rebuild(principal, &capability, prepared)
                    }
                    Ok(Err(refusal)) => Ok(Err(refusal)),
                    Err(error) => Err(error),
                }
            } else {
                book.rebuild_projections(principal, &capability)
            };
            let report = match outcome {
                Ok(report) => report?,
                // The repair was published, but the independent checks still
                // find drift: report the commit, never "nothing was repaired".
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem)))
                    if book.head(&capability)?? != before =>
                {
                    let published = book.head(&capability)??;
                    return Err(Fail::Verification {
                        message: format!(
                            "the repair was published at sequence {}, but projections or open items still do not verify: {problem}",
                            published.0
                        ),
                        detail: obj(vec![
                            ("problem", s(&problem)),
                            ("basis", Json::Int(i128::from(before.0))),
                            ("recorded_at", Json::Int(i128::from(published.0))),
                        ]),
                        cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                        fix: Some("do not post; retain fa verify projections --json and fa verify open-items --json at this head and preserve the book for inspection".into()),
                    });
                }
                // Orphans, occupied identities, incompatible endpoints: nothing
                // is repaired around them, and nothing was published.
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!("leg projections cannot be recovered from the journal: {problem}"),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                        fix: Some("retain this finding with fa verify projections --json and fa verify open-items --json; preserve the book, since the journal does not determine this repair".into()),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            out.at_book(&book)?;
            let changes = report.legs_created
                + report.legs_repaired
                + report.edges_created
                + report.edges_repaired
                + report.edges_retired;
            out.event(
                "projections_rebuilt",
                vec![
                    ("dry_run", Json::Bool(dry_run)),
                    ("basis", Json::Int(i128::from(report.basis.0))),
                    (
                        "recorded_at",
                        if report.wrote {
                            Json::Int(i128::from(report.published_at.0))
                        } else {
                            Json::Null
                        },
                    ),
                    ("wrote", Json::Bool(report.wrote)),
                    ("entries_checked", Json::Int(report.entries_checked as i128)),
                    ("legs_checked", Json::Int(report.legs_checked as i128)),
                    ("legs_created", Json::Int(report.legs_created as i128)),
                    ("legs_repaired", Json::Int(report.legs_repaired as i128)),
                    ("edges_created", Json::Int(report.edges_created as i128)),
                    ("edges_repaired", Json::Int(report.edges_repaired as i128)),
                    ("edges_retired", Json::Int(report.edges_retired as i128)),
                ],
                &format!(
                    "{} {} projection changes over {} entries and {} legs at {}{}",
                    if dry_run {
                        "would publish"
                    } else {
                        "published"
                    },
                    changes,
                    report.entries_checked,
                    report.legs_checked,
                    report.basis.0,
                    if report.wrote {
                        format!(" (recorded at {})", report.published_at.0)
                    } else if dry_run && changes > 0 {
                        format!(
                            "; publish exactly this repair with fa recover projections --yes --basis {}",
                            report.basis.0
                        )
                    } else {
                        "; projections already equal the journal".to_string()
                    }
                ),
            );
            Ok(())
        }
        other => Err(unhandled("recover", other)),
    }
}

/// A posting principal identifies the original namespace. The current
/// capability alone grants visibility of the resulting complete entry.
enum EntrySelector<'a> {
    Vid(&'a str, VId),
    /// The digest that ledger lines, certificates and refusals print.
    Digest(&'a str, [u8; 32]),
    PostingKey {
        principal: VId,
        key: &'a str,
    },
}

pub(super) fn entry_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let out = &ctx.out;
    match args.positional.get(1).map(String::as_str) {
        Some(command @ ("show" | "lookup")) => {
            let selector = if command == "lookup" {
                const EXAMPLE: &str = "fa entry lookup <original-posting-principal> <idempotency-key> --book <dir> --json";
                let [_, _, principal, key] = args.positional.as_slice() else {
                    return Err(usage(
                        "entry lookup requires the posting principal and exact key",
                        EXAMPLE,
                    ));
                };
                if principal.is_empty()
                    || key.is_empty()
                    || key.len() > fa_model::limits::MAX_IDEMPOTENCY_KEY_BYTES
                {
                    return Err(usage(
                        "supply a nonempty principal and a bounded posting key",
                        EXAMPLE,
                    ));
                }
                EntrySelector::PostingKey {
                    principal: principal_vid(principal),
                    key,
                }
            } else {
                let named = args.positional.get(2).ok_or_else(|| {
                    usage(
                        "entry show needs an entry: its vid (32 hex) or its entry_digest (64 hex)",
                        "fa entry show <vid> --book <dir>",
                    )
                })?;
                let neither = || {
                    usage(
                        format!("`{named}` is neither a 32-hex vid nor a 64-hex entry_digest"),
                        "use the `vid` from the posted event, or the `entry_digest` a ledger line or certificate prints",
                    )
                };
                if named.len() == 64 {
                    let digest =
                        crate::document::hex32(named, "entry_digest").map_err(|_| neither())?;
                    EntrySelector::Digest(named, digest)
                } else {
                    let vid = u128::from_str_radix(named, 16).map_err(|_| neither())?;
                    EntrySelector::Vid(named, VId(vid))
                }
            };
            let who = ctx.principal(args);
            let capability = ctx.capability(args, &["read"])?;
            let mut scoped_entry = None;
            let mut keyed_entry = None;
            let book = ctx.books.open_admitted(args, |book| {
                match selector {
                    EntrySelector::PostingKey { principal, key } => {
                        keyed_entry = book.lookup_posted_entry_at_head(
                            who,
                            &capability,
                            principal,
                            key.as_bytes(),
                        )??;
                    }
                    EntrySelector::Vid(_, vid) if capability.is_scoped() => {
                        scoped_entry =
                            Some(book.read_entry_scoped_at_head(who, &capability, vid)??);
                    }
                    EntrySelector::Vid(..) | EntrySelector::Digest(..) => {
                        book.read_scope(who, &capability)??
                            .admit_whole_book(None)??;
                    }
                }
                Ok(())
            })?;
            let units = &book.context().units;
            let seal_key = &book.context().seal_key;
            let canonical_vid;
            let (vid_s, selected) = match selector {
                EntrySelector::Vid(text, vid) => (
                    text,
                    match scoped_entry {
                        Some(entry) => entry,
                        None => book
                            .read_scope(who, &capability)??
                            .read_entry(vid, None)??,
                    },
                ),
                EntrySelector::Digest(text, digest) => {
                    let scope = book.read_scope(who, &capability)??;
                    match scope.entry_by_digest(&digest)?? {
                        Some(vid) => {
                            canonical_vid = format!("{:032x}", vid.0);
                            (canonical_vid.as_str(), scope.read_entry(vid, None)??)
                        }
                        None => (text, None),
                    }
                }
                EntrySelector::PostingKey { .. } => {
                    let Some((vid, entry, at)) = keyed_entry else {
                        out.event(
                            "entry_lookup_unknown",
                            vec![("status", s("Unknown"))],
                            "No matching posting is visible. The publication outcome remains unknown.",
                        );
                        return Ok(());
                    };
                    canonical_vid = format!("{:032x}", vid.0);
                    (canonical_vid.as_str(), Some((entry, at)))
                }
            };
            match selected {
                None => {
                    // Every field is always present; absence is spelled null.
                    let mut fields = vec![("found", Json::Bool(false)), ("vid", s(vid_s))];
                    for absent in [
                        "class",
                        "effective_date",
                        "document_date",
                        "recorded_at",
                        "entry_digest",
                        "proposal_digest",
                        "description",
                        "approvals",
                        "legs",
                        "supersedes",
                        "application",
                        "fx_differences",
                        "document",
                    ] {
                        fields.push((absent, Json::Null));
                    }
                    out.event("entry", fields, &format!("no entry {vid_s}"));
                    Ok(())
                }
                Some((entry, seq)) => {
                    let reasons = ReasonCodes::embedded()
                        .map_err(|e| Fail::Internal(format!("reason_codes.toml: {e}")))?;
                    let description = untrusted_text_json(
                        entry
                            .proposal
                            .description
                            .open(seal_key, fa_model::limits::MAX_DESCRIPTION_BYTES)
                            .ok(),
                        format!("E:{vid_s}"),
                    );
                    let legs: Vec<Json> = entry
                        .proposal
                        .legs
                        .iter()
                        .enumerate()
                        .map(|(idx, l)| {
                            let memo = untrusted_text_json(
                                l.memo.as_ref().and_then(|m| {
                                    m.open(seal_key, fa_model::limits::MAX_MEMO_BYTES).ok()
                                }),
                                format!("E:{vid_s}:L{idx}"),
                            );
                            Ok(obj(vec![
                                (
                                    "side",
                                    s(if l.side == Side::Debit {
                                        "debit"
                                    } else {
                                        "credit"
                                    }),
                                ),
                                ("account", s(format!("{:032x}", l.account_ref.0))),
                                ("amount", s(render_amount(l.amount, units)?)),
                                (
                                    "base_amount",
                                    match l.base_amount {
                                        Some(base) => s(render_amount(base, units)?),
                                        None => Json::Null,
                                    },
                                ),
                                ("memo", memo),
                                (
                                    "dimensions",
                                    Json::Arr(
                                        l.dimension_set
                                            .iter()
                                            .map(|(dimension, value)| {
                                                obj(vec![
                                                    (
                                                        "dimension",
                                                        s(crate::dimension::code_of(*dimension)),
                                                    ),
                                                    ("value", s(format!("{:032x}", value.0))),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                            ]))
                        })
                        .collect::<Result<_, Fail>>()?;
                    let (application, application_lines) =
                        crate::application::review(&entry.proposal)?;
                    let (fx_differences, fx_difference_lines) =
                        crate::fx::settlement_difference_review(&entry.proposal)?;
                    let (document, document_lines) =
                        super::document_claim::shown(&entry.proposal, vid_s, seal_key)?;
                    let fields = vec![
                        ("found", Json::Bool(true)),
                        ("vid", s(vid_s)),
                        ("class", s(entry.proposal.class.name().unwrap_or("?"))),
                        ("effective_date", s(entry.proposal.effective_date.render())),
                        (
                            "document_date",
                            entry
                                .proposal
                                .document_date
                                .map_or(Json::Null, |day| s(day.render())),
                        ),
                        ("recorded_at", Json::Int(i128::from(seq.0))),
                        ("entry_digest", s(hex(&entry.entry_digest))),
                        ("proposal_digest", s(hex(&entry.proposal_digest))),
                        ("description", description),
                        ("approvals", Json::Int(entry.approvals.len() as i128)),
                        ("legs", Json::Arr(legs)),
                        ("application", application),
                        ("fx_differences", fx_differences),
                        ("document", document),
                        (
                            "supersedes",
                            Json::Arr(
                                entry
                                    .proposal
                                    .supersession
                                    .iter()
                                    .map(|l| lineage_json(l, &reasons))
                                    .collect(),
                            ),
                        ),
                    ];
                    let mut human = format!(
                        "{} {} recorded at {} · {} legs · entry_digest {}",
                        entry.proposal.class.name().unwrap_or("?"),
                        entry.proposal.effective_date.render(),
                        seq.0,
                        entry.proposal.legs.len(),
                        hex(&entry.entry_digest)
                    );
                    if let Some(day) = entry.proposal.document_date {
                        human.push_str(&format!("\ndocument dated {}", day.render()));
                    }
                    for line in &document_lines {
                        human.push('\n');
                        human.push_str(line);
                    }
                    if !application_lines.is_empty() {
                        human.push('\n');
                        human.push_str(&application_lines.join("\n"));
                    }
                    if !fx_difference_lines.is_empty() {
                        human.push('\n');
                        human.push_str(&fx_difference_lines.join("\n"));
                    }
                    for link in &entry.proposal.supersession {
                        let reason = reasons
                            .get("supersession", link.reason_code)
                            .map_or("unregistered historical reason", |r| r.name.as_str());
                        human.push_str(&format!(
                            "\n{:?} {:032x} · reason {} ({reason})",
                            link.kind, link.target.vid.0, link.reason_code
                        ));
                    }
                    out.event("entry", fields, &human);
                    Ok(())
                }
            }
        }
        other => Err(unhandled("entry", other)),
    }
}
