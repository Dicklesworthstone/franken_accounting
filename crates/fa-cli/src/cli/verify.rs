//! `fa verify book|registers|projections|availability|open-items|schedules|periods|approvals|usage|fx-conversion|entities|replay|...`
//! (plan §15.3, §16; extracted from `cli.rs` in Wave 6, `fa-r8zg.5`).

use std::collections::BTreeSet;

use fa::book::{Book, BookError, BookKeys, Entropy};
use fa_journal::{Capability, UnitPolicy};
use fa_money::Amount;
use fgdb_types::{CommitSeq, VId};

use crate::args::Args;
use crate::json::{Json, obj, s};
use crate::notary;

use super::{
    BookRef, BookSource, Ctx, Fail, Out, admit_registers, admit_whole_book_read, hex, kind_name,
    known_at_flag, periods_selector, reject_future_functional_prefix, render_amount,
    selected_periods, side_name, unhandled, usage, verify_functional_registers_cmd,
    verify_retention, verify_search,
};

fn drift_json(drifts: &[fa_registers::Drift]) -> Vec<Json> {
    drifts
        .iter()
        .map(|d| {
            obj(vec![
                ("account", s(format!("{:032x}", d.key.account.0))),
                ("unit_id", Json::Int(i128::from(d.key.unit_id))),
                (
                    "stored",
                    d.stored.map_or(Json::Null, |(dd, cc, n)| {
                        obj(vec![
                            ("debits", Json::Int(dd)),
                            ("credits", Json::Int(cc)),
                            ("entry_count", Json::Int(i128::from(n))),
                        ])
                    }),
                ),
                (
                    "refolded",
                    obj(vec![
                        ("debits", Json::Int(d.refolded.0)),
                        ("credits", Json::Int(d.refolded.1)),
                        ("entry_count", Json::Int(i128::from(d.refolded.2))),
                    ]),
                ),
            ])
        })
        .collect()
}

/// The `availability_verified` fields (also the detail of a failed
/// verification): each limited account in its unit, and each drift row with
/// the account its stored cell claims.
pub(super) fn availability_fields(
    v: &fa_registers::AvailabilityVerification,
    amount: &dyn Fn(&str, i128) -> Result<Json, Fail>,
) -> Result<Vec<(&'static str, Json)>, Fail> {
    let cell = |c: &fa_journal::LimitCell| {
        obj(vec![
            ("debits_posted", Json::Int(c.debits_posted)),
            ("credits_posted", Json::Int(c.credits_posted)),
            ("debits_pending", Json::Int(c.debits_pending)),
            ("credits_pending", Json::Int(c.credits_pending)),
            ("generation", Json::Int(i128::from(c.generation))),
        ])
    };
    let mut accounts = Vec::with_capacity(v.accounts.len());
    for a in &v.accounts {
        accounts.push(obj(vec![
            ("account", s(&a.code)),
            ("period", a.period.as_ref().map_or(Json::Null, s)),
            ("normal", s(side_name(a.normal))),
            (
                "lower_bound",
                a.limit
                    .lower
                    .map_or(Ok(Json::Null), |m| amount(&a.code, m))?,
            ),
            (
                "upper_bound",
                a.limit
                    .upper
                    .map_or(Ok(Json::Null), |m| amount(&a.code, m))?,
            ),
            ("net", amount(&a.code, a.net)?),
            ("pending_out", amount(&a.code, a.pending_out)?),
            ("pending_in", amount(&a.code, a.pending_in)?),
            ("generation", Json::Int(i128::from(a.cell.generation))),
        ]));
    }
    let drift: Vec<Json> = v
        .drift
        .iter()
        .map(|d| {
            obj(vec![
                ("account", s(&d.code)),
                ("period", d.period.as_ref().map_or(Json::Null, s)),
                (
                    "stored_period",
                    d.stored_period.as_ref().map_or(Json::Null, s),
                ),
                ("stored", d.stored.as_ref().map_or(Json::Null, cell)),
                ("refolded", cell(&d.refolded)),
                (
                    "stored_account",
                    d.stored_account
                        .map_or(Json::Null, |a| s(format!("{:032x}", a.0))),
                ),
                (
                    "stored_account_code",
                    d.stored_account_code.as_ref().map_or(Json::Null, s),
                ),
            ])
        })
        .collect();
    Ok(vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("accounts_checked", Json::Int(v.accounts_checked as i128)),
        ("cells_checked", Json::Int(v.cells_checked as i128)),
        ("accounts", Json::Arr(accounts)),
        ("drift", Json::Arr(drift)),
    ])
}

fn usage_fields(v: &fa_journal::UsageVerification) -> Vec<(&'static str, Json)> {
    vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("charges_checked", Json::Int(v.charges_checked as i128)),
        ("cells_checked", Json::Int(v.cells_checked as i128)),
        ("drift", Json::Arr(v.drift.iter().map(s).collect())),
    ]
}

fn verify_usage_at(
    book: &mut Book,
    capability: &Capability,
    known_at: Option<CommitSeq>,
) -> Result<fa_journal::UsageVerification, Fail> {
    let verified = match book.verify_usage(capability, known_at) {
        Ok(result) => result?,
        Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
            return Err(Fail::Verification {
                message: format!("daily usage verification failed: {problem}"),
                detail: obj(vec![("problem", s(&problem))]),
                cite: Some("FA-INV-10.ceiling / FA-INV-04 (daily usage refolds from immutable admission history)".into()),
                fix: Some("retain this finding with fa verify usage --json and the same --book and --as-known-at; preserve the original native history".into()),
            });
        }
        Err(error) => return Err(error.into()),
    };
    if !verified.is_green() {
        return Err(Fail::Verification {
            message: format!("daily usage differs from its immutable admission history: {}", verified.drift.join("; ")),
            detail: obj(usage_fields(&verified)),
            cite: Some("FA-INV-10.ceiling / FA-INV-04 (daily usage is a verified projection)".into()),
            fix: Some("retain this finding with fa verify usage --json; preserve the original book history and do not reset a cell or replace a quota to bypass its spent capacity".into()),
        });
    }
    Ok(verified)
}

/// The targets `fa verify book` runs, cheapest first (plan §15.3 Proofs;
/// fa-waow). Fiscal-year closing and external export verification require
/// their own selected year or artifact.
const BOOK_VERIFY_TARGETS: [&str; 18] = [
    "projections",
    "periods",
    "approvals",
    "schedules",
    "assets",
    "accumulator",
    "rules",
    "documents",
    "open-items",
    "availability",
    "usage",
    "fx-conversion",
    "retention",
    "entities",
    "registers",
    "functional-registers",
    "search",
    "replay",
];

/// Whether a target of `fa verify book` checks the periods it is given.
fn by_period(target: &str) -> bool {
    matches!(target, "entities" | "registers" | "functional-registers")
}

/// The command that runs one target of `fa verify book` alone. `periods`
/// selects the periods for a target that takes them.
fn alone(target: &str, periods: &str) -> String {
    let command = if target == "functional-registers" {
        "fa verify registers --functional".to_string()
    } else {
        format!("fa verify {target}")
    };
    if by_period(target) {
        format!("{command} {periods}")
    } else {
        command
    }
}

/// What to run instead of a `fa verify book` that found no time to finish:
/// its targets, each a request of its own. `book` is a shell word.
pub(crate) fn one_check_at_a_time(book: &str) -> String {
    let (whole, periodic): (Vec<&str>, Vec<&str>) = BOOK_VERIFY_TARGETS
        .into_iter()
        .partition(|target| !by_period(target));
    let (first, others) = whole.split_first().map_or(("", &[][..]), |(f, o)| (*f, o));
    let periodic: Vec<String> = periodic
        .into_iter()
        .map(|target| format!("`{}`", alone(target, "--fiscal-year <year>")))
        .collect();
    format!(
        "run its checks one at a time, each with the whole time limit to itself: `{} --book {book} --json`, then the same with {}; and for each fiscal year {}",
        alone(first, ""),
        others.join(", "),
        periodic.join(", ")
    )
}

/// `fa verify book`: every book-level verify target in one call, entities
/// and registers over every period. Each target emits its own event; then
/// `book_verification` names each target's verdict. Any target's
/// verification failure is exit 8; otherwise the first other failure (a
/// refusal, an I/O error) is returned as itself, after the remaining
/// targets ran.
fn verify_book(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    if args.positional.len() != 2
        || args.flag("--period").is_some()
        || args.flag("--fiscal-year").is_some()
    {
        return Err(usage(
            "verify book runs every target over the whole book and takes no positional argument or period filter",
            "fa verify book --book <dir> --json",
        ));
    }
    let (periods, years): (Vec<String>, BTreeSet<i32>) = {
        let principal = ctx.principal(args);
        let capability = ctx.capability(args, &["read", "verify"])?;
        let book = ctx.books.open_admitted(args, |book| {
            admit_registers(book, principal, &capability, "verifying the book")
        })?;
        book.periods(&capability)??
            .into_iter()
            .map(|p| (p.code, p.fiscal_year))
            .unzip()
    };
    let mut targets = Vec::new();
    let mut human = Vec::new();
    let mut failed = Vec::new();
    let mut first_error = None;
    for target in BOOK_VERIFY_TARGETS {
        let (verdict, detail) = if by_period(target) && periods.is_empty() {
            ("skipped", "the book has no periods".to_string())
        } else {
            let mut sub = args.clone();
            sub.positional = vec![
                "verify".to_string(),
                if target == "functional-registers" {
                    "registers".to_string()
                } else {
                    target.to_string()
                },
            ];
            if target == "functional-registers" {
                sub.switches.push("--functional".to_string());
            }
            // The existing whole-book strict mode requires native caches.
            // Functional caches are optional; explicitly select them with
            // `verify registers --functional --require-materialized`.
            if target != "registers" {
                sub.switches.retain(|s| s != "--require-materialized");
            }
            if by_period(target) {
                sub.flags.insert("--period".to_string(), periods.clone());
            }
            match verify_cmd(ctx, &sub) {
                Ok(()) => ("pass", String::new()),
                Err(fail) => {
                    let detail = crate::triage::describe(&fail);
                    // The document reader and certificate replay can report
                    // verification failures through their typed refusal/error.
                    let verification_failure = match &fail {
                        Fail::Verification { .. } => true,
                        Fail::Refusal(r) => r.exit == fa_journal::exit::VERIFICATION,
                        Fail::RefusalDetail(boxed) => {
                            boxed.0.exit == fa_journal::exit::VERIFICATION
                        }
                        Fail::Book(e) => e.exit() == fa_journal::exit::VERIFICATION,
                        _ => false,
                    };
                    if verification_failure {
                        failed.push(target);
                        ("fail", detail)
                    } else {
                        first_error.get_or_insert(fail);
                        ("error", detail)
                    }
                }
            }
        };
        human.push(if detail.is_empty() {
            format!("{target:<13} {verdict}")
        } else {
            format!("{target:<13} {verdict}: {detail}")
        });
        targets.push(obj(vec![
            ("target", s(target)),
            ("verdict", s(verdict)),
            ("detail", s(&detail)),
        ]));
    }
    let green = failed.is_empty() && first_error.is_none();
    ctx.out.event(
        "book_verification",
        vec![
            ("green", Json::Bool(green)),
            ("targets", Json::Arr(targets.clone())),
        ],
        &human.join("\n"),
    );
    if !failed.is_empty() {
        let mut commands = Vec::new();
        for target in &failed {
            let strict = if *target == "registers" && args.switch("--require-materialized") {
                " --require-materialized"
            } else {
                ""
            };
            if by_period(target) {
                commands.extend(years.iter().map(|year| {
                    let command = alone(target, &format!("--fiscal-year {year}"));
                    format!("{command}{strict} --json")
                }));
            } else {
                commands.push(format!("{} --json", alone(target, "")));
            }
        }
        return Err(Fail::Verification {
            message: format!("book verification failed: {}", failed.join(", ")),
            detail: Json::Arr(targets),
            cite: Some(
                "plan §16: the journal is the truth; every derived structure refolds to it".into(),
            ),
            fix: Some(format!(
                "run each failing target alone for its finding: {}",
                commands.join("; ")
            )),
        });
    }
    first_error.map_or(Ok(()), Err)
}

/// `fa verify fx-conversion [--as-known-at HEAD|<seq>|<RFC3339>]` (plan §6.4,
/// §15.3; FA-INV-01 `base`, `base-residual`, `realized-fx`): every FX-valued
/// entry recorded at the selected prefix, recomputed from the Rate documents
/// it cites under the law it names. Current whole-book read and verify are
/// admitted before the book is read; exit 8 on any drift.
fn verify_fx_conversion(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa verify fx-conversion --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]";
    if args.positional.len() > 2 {
        return Err(usage(
            "verify fx-conversion takes no extra positional arguments",
            EXAMPLE,
        ));
    }
    if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
        return Err(usage(
            "verify fx-conversion checks every valued entry at the selected prefix; it takes no period filter",
            EXAMPLE,
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let out = &ctx.out;
    let mut resolved_known_at = None;
    let mut book = ctx.books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_read(&capability, principal, book.context().book_id)
            .and_then(|()| {
                fa_policy::require(
                    &capability,
                    fa_policy::Op::Verify,
                    "verifying FX conversions",
                )
            })
            .and_then(|()| fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, &capability)??;
        let (known_at, _) = known_at_flag(args, book, out, &capability)?;
        reject_future_functional_prefix(book, &capability, known_at)?;
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    let v = book.verify_fx_conversions_with_history(&capability, known_at)??;
    out.at_prefix(&book, v.known_at);
    let valued: u64 = v.checked.values().sum();
    let unvalued = book.unvalued_foreign_entries(&capability, Some(v.known_at))??;
    let first_unvalued = unvalued.first.map(|(vid, _)| format!("{:032x}", vid.0));
    let fields = vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("valued_entries", Json::Int(i128::from(valued))),
        (
            "unvalued_foreign_entries",
            Json::Int(i128::from(unvalued.entries)),
        ),
        (
            "first_unvalued_entry",
            first_unvalued.as_ref().map_or(Json::Null, s),
        ),
        (
            "by_law",
            Json::Obj(
                v.checked
                    .iter()
                    .map(|(law, n)| (law.clone(), Json::Int(i128::from(*n))))
                    .collect(),
            ),
        ),
        (
            "drift",
            Json::Arr(
                v.drift
                    .iter()
                    .map(|d| {
                        obj(vec![
                            ("entry", s(format!("{:032x}", d.entry.0))),
                            ("recorded_at", Json::Int(i128::from(d.recorded_at.0))),
                            ("law", s(&d.law)),
                            ("problem", s(&d.problem)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    if v.is_green() {
        let mut human = format!(
            "{valued} FX-valued entr{} recompute from their Rate documents at sequence {}",
            if valued == 1 { "y" } else { "ies" },
            v.known_at.0
        );
        if let Some(first) = &first_unvalued {
            human.push_str(&format!(
                "; {} in foreign money carr{} no value, first {first}: no report in the book's currency can cover {}",
                unvalued.entries,
                if unvalued.entries == 1 { "ies" } else { "y" },
                if unvalued.entries == 1 { "it" } else { "them" },
            ));
        }
        out.event("fx_conversion_verified", fields, &human);
        Ok(())
    } else {
        Err(Fail::Verification {
            message: format!(
                "{} of {valued} FX-valued entries do not recompute: {}",
                v.drift.len(),
                v.drift
                    .iter()
                    .map(|d| format!("{:032x} ({}): {}", d.entry.0, d.law, d.problem))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            detail: obj(fields),
            cite: Some(
                "FA-INV-01 (`base`, `base-residual`, `realized-fx`: functional valuations recompute from the cited Rate documents under the named law)".into(),
            ),
            fix: Some(
                "retain this finding with fa verify fx-conversion --json and the same --book and --as-known-at; correct a mis-valued entry with a Reversal and a Replacement, never in place".into(),
            ),
        })
    }
}

/// Admit current whole-book read and verify authority on trunk before branch
/// selection, timestamp resolution or native history loading, then open the
/// book at the prefix `--as-known-at` selects, at or before its head.
fn open_history_prefix<'b>(
    books: &'b mut BookSource<'_>,
    out: &Out,
    args: &Args,
    principal: VId,
    capability: &Capability,
    what: &str,
) -> Result<(BookRef<'b>, Option<CommitSeq>), Fail> {
    let mut resolved_known_at = None;
    let book = books.open_admitted_unstamped(args, |book| {
        fa_policy::admit_read(capability, principal, book.context().book_id)
            .and_then(|()| fa_policy::require(capability, fa_policy::Op::Verify, what))
            .and_then(|()| fa_policy::reach(capability, &fa_policy::Reach::whole_book(true), None))
            .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
        book.read_scope(principal, capability)??;
        let (known_at, _) = known_at_flag(args, book, out, capability)?;
        if let Some(seq) = known_at
            && let super::RecordedSeqCheck::BeyondHead(head) =
                super::check_recorded_seq_not_future(book, capability, seq)?
        {
            let (msg, fix) = match head {
                Some(head) => (
                    format!(
                        "verification prefix {} exceeds the book head {}",
                        seq.0, head.0
                    ),
                    format!("verify at or before {}", head.0),
                ),
                None => (
                    format!("verification prefix {} exceeds the book head", seq.0),
                    "verify at or before the current book head".to_string(),
                ),
            };
            return Err(Fail::Refusal(fa_journal::Refusal::new(
                fa_journal::refusal::code::STRUCTURE,
                fa_journal::exit::USAGE,
                msg,
                "plan §7.1 (recorded prefixes)",
                fix,
            )));
        }
        resolved_known_at = Some(known_at);
        Ok(())
    })?;
    let known_at = resolved_known_at.flatten();
    if let Some(seq) = known_at {
        out.at_prefix(&book, seq);
    } else {
        out.at_book(&book)?;
    }
    Ok((book, known_at))
}

/// What the journal alone does not show about the approvals judged, for a
/// reader; empty when it shows everything.
fn approvals_not_shown(approvals: &fa_journal::ApprovalsJudged) -> String {
    let mut said = String::new();
    if approvals.unsigned != 0 {
        said.push_str(&format!(
            "; {} approval(s) carry no signature: they name an approver, and nothing shows that this principal approved",
            approvals.unsigned
        ));
    }
    if approvals.unissued != 0 {
        said.push_str(&format!(
            "; the capability behind {} approval(s) was never journaled: that it could approve is the approval's own word",
            approvals.unissued
        ));
    }
    if approvals.preparer_unknown != 0 {
        said.push_str(&format!(
            "; {} entry(s) have the approvals they need if a person prepared them, and not if an agent did: the journal does not record which",
            approvals.preparer_unknown
        ));
    }
    said
}

/// `fa verify approvals [--as-known-at HEAD|<seq>|<RFC3339>]` (plan §14.3,
/// FA-INV-10): the approvals recorded with every posting and book control,
/// judged again as a commit judges them, over the immutable history of one
/// recorded prefix. `verify periods` judges those of the period transitions.
fn verify_approvals(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    const EXAMPLE: &str =
        "fa verify approvals --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]";
    if args.positional.len() > 2 {
        return Err(usage(
            "verify approvals takes no extra positional arguments",
            EXAMPLE,
        ));
    }
    if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
        return Err(usage(
            "verify approvals checks every posting and book control at the selected prefix; it takes no period filter",
            EXAMPLE,
        ));
    }
    let principal = ctx.principal(args);
    let capability = ctx.capability(args, &["read", "verify"])?;
    let out = &ctx.out;
    let (mut book, known_at) = open_history_prefix(
        &mut ctx.books,
        out,
        args,
        principal,
        &capability,
        "verifying recorded approvals",
    )?;
    let verified = match book.verify_entry_approvals_with_history(principal, &capability, known_at)
    {
        Ok(result) => result?,
        Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
            return Err(Fail::Verification {
                message: format!("the history the approvals belong to does not verify: {problem}"),
                detail: obj(vec![("problem", s(&problem))]),
                cite: Some("FA-INV-02 (immutable journal history)".into()),
                fix: Some(
                    "retain this finding with fa verify approvals --json and the same --book and --as-known-at; preserve the original native history".into(),
                ),
            });
        }
        Err(error) => return Err(error.into()),
    };
    let history = verified.history;
    let v = verified.entries;
    let approvals = v.approvals;
    out.at_prefix(&book, v.known_at);
    let fields = vec![
        ("known_at", Json::Int(i128::from(v.known_at.0))),
        ("entries_checked", Json::Int(v.entries_checked as i128)),
        (
            "history_commits_checked",
            Json::Int(i128::from(history.commits_checked)),
        ),
        (
            "history_entries_checked",
            Json::Int(history.entries_checked as i128),
        ),
        ("approvals_checked", Json::Int(approvals.checked as i128)),
        ("unsigned_approvals", Json::Int(approvals.unsigned as i128)),
        ("unissued_approvals", Json::Int(approvals.unissued as i128)),
        (
            "preparer_unknown_entries",
            Json::Int(approvals.preparer_unknown as i128),
        ),
        ("drift", Json::Arr(v.drift.iter().map(s).collect())),
    ];
    if v.is_green() {
        out.event(
            "approvals_verified",
            fields,
            &format!(
                "approvals verified through native history: {} commits, {} posting(s) and book control(s) with {} approval(s), each entry authorized as recorded at {}{}",
                history.commits_checked,
                v.entries_checked,
                approvals.checked,
                v.known_at.0,
                approvals_not_shown(&approvals)
            ),
        );
        Ok(())
    } else {
        Err(Fail::Verification {
            message: format!(
                "{} recorded entry(s) without the approvals they need: {}",
                v.drift.len(),
                v.drift.join("; ")
            ),
            detail: obj(fields),
            cite: Some("FA-INV-10 (an entry stands on the approvals its period and its rule ask for, each bound to what was recorded)".into()),
            fix: Some(
                "retain this finding with fa verify approvals --json and the same --book and --as-known-at; read each entry with fa entry show <vid>, and correct a posting nobody approved with a Reversal, never in place".into(),
            ),
        })
    }
}

pub(super) fn verify_cmd(ctx: &mut Ctx<'_>, args: &Args) -> Result<(), Fail> {
    let target = args.positional.get(1).map(String::as_str);
    if let Some(flag) = args.flags.keys().find(|flag| flag.starts_with("--expect-"))
        && (target != Some("export")
            || args.positional.get(2).map(String::as_str) != Some("part370")
            || args.switch("--functional"))
    {
        return Err(usage(
            format!("{flag} applies only to verify export part370"),
            "fa verify export part370 <dir> --book <dir> --json",
        ));
    }
    if args.switch("--functional") {
        return verify_functional_registers_cmd(ctx, args);
    }
    let out = &ctx.out;
    if args.switch("--require-materialized") && !matches!(target, Some("book" | "registers")) {
        return Err(usage(
            "--require-materialized is supported only by verify book and verify registers",
            "fa verify book --require-materialized, or fa verify registers --period <code> --require-materialized",
        ));
    }
    if args.flag("--as-known-at").is_some()
        && !matches!(
            target,
            Some(
                "periods" | "approvals" | "close" | "usage" | "fx-conversion" | "search" | "assets"
            )
        )
    {
        return Err(usage(
            "--as-known-at is supported only by verify periods, verify approvals, verify close, verify usage, verify fx-conversion, verify search and verify assets",
            "select periods, approvals, close, usage, fx-conversion, search or assets for historical verification, or omit --as-known-at",
        ));
    }
    match target {
        Some("book") => verify_book(ctx, args),
        Some("approvals") => verify_approvals(ctx, args),
        Some("assets") => crate::asset::verify_assets(ctx, args),
        Some("export") => crate::export::verify_export(ctx, args),
        Some("fx-conversion") => verify_fx_conversion(ctx, args),
        Some("search") => verify_search(ctx, args),
        Some("retention") => verify_retention(ctx, args),
        Some("accumulator") => notary::verify_accumulator(ctx, args),
        Some("close") => crate::closing::verify_close(ctx, args),
        Some("usage") => {
            if args.positional.len() != 2
                || args.flag("--period").is_some()
                || args.flag("--fiscal-year").is_some()
            {
                return Err(usage(
                    "verify usage checks every root, day and unit at one recorded prefix and takes no period filter",
                    "fa verify usage [--as-known-at HEAD|<seq>|<RFC3339>] --book <dir> --json",
                ));
            }
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut resolved_known_at = None;
            let mut book = ctx.books.open_admitted_unstamped(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying daily usage",
                )?;
                let (known_at, _) = known_at_flag(args, book, out, &capability)?;
                if let Some(seq) = known_at
                    && let super::RecordedSeqCheck::BeyondHead(head) =
                        super::check_recorded_seq_not_future(book, &capability, seq)?
                {
                    let (msg, fix) = match head {
                        Some(head) => (
                            format!(
                                "usage verification prefix {} exceeds the current head {}",
                                seq.0, head.0
                            ),
                            format!("select a recorded sequence at or before {}", head.0),
                        ),
                        None => (
                            format!(
                                "usage verification prefix {} exceeds the current head",
                                seq.0
                            ),
                            "select a recorded sequence at or before the current head".to_string(),
                        ),
                    };
                    return Err(Fail::Refusal(fa_journal::Refusal::new(
                        fa_journal::refusal::code::STRUCTURE,
                        fa_journal::exit::USAGE,
                        msg,
                        "plan §7.1 / §14.2 (usage is checked at one recorded prefix)",
                        fix,
                    )));
                }
                resolved_known_at = Some(known_at);
                Ok(())
            })?;
            let known_at = resolved_known_at.flatten();
            if let Some(seq) = known_at {
                out.at_prefix(&book, seq);
            } else {
                out.at_book(&book)?;
            }
            let verified = verify_usage_at(&mut book, &capability, known_at)?;
            out.at_prefix(&book, verified.known_at);
            out.event(
                "usage_verified",
                usage_fields(&verified),
                &format!(
                    "daily usage verified from immutable history: {} charges, {} cells agree at {}",
                    verified.charges_checked, verified.cells_checked, verified.known_at.0
                ),
            );
            Ok(())
        }
        Some("entities") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "verify entities takes no positional argument",
                    "fa verify entities (--period <code>)... | --fiscal-year N --book <dir> --json",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_registers(
                    book,
                    principal,
                    &capability,
                    "verifying per-entity registers",
                )
            })?;
            let periods = selected_periods(args, &book, &capability)?;
            out.effective(periods_selector(&periods));
            let mut details = Vec::new();
            let mut findings = Vec::new();
            let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
            for (p, v) in periods
                .iter()
                .zip(book.verify_entities_each(&capability, &codes)??)
            {
                let v = v?;
                findings.extend(v.findings.iter().map(|f| format!("{p}: {f}")));
                details.push(obj(vec![
                    ("period", s(p)),
                    ("green", Json::Bool(v.is_green())),
                    ("known_at", Json::Int(i128::from(v.known_at.0))),
                    ("cells_checked", Json::Int(v.cells_checked as i128)),
                    ("entries_checked", Json::Int(v.entries_checked as i128)),
                    ("fold_digest", s(hex(&v.fold_digest))),
                    ("findings", Json::Arr(v.findings.iter().map(s).collect())),
                ]));
            }
            if findings.is_empty() {
                out.event(
                    "entities_verified",
                    vec![("periods", Json::Arr(details))],
                    &format!(
                        "per-entity registers verified by refold: {} green",
                        periods.join(", ")
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "per-entity registers differ from the journal: {}",
                        findings.join("; ")
                    ),
                    detail: Json::Arr(details),
                    cite: Some(
                        "FA-INV-01.per-entity (entity cells sum to the plain fold; every entry balances per unit and entity)"
                            .into(),
                    ),
                    fix: Some(
                        "retain this finding: the journal is the truth and derived registers are rebuilt from it (fa registers materialize --period <code> --yes)"
                            .into(),
                    ),
                })
            }
        }
        Some("registers") => {
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_registers(book, principal, &capability, "verifying derived registers")
            })?;
            let periods = selected_periods(args, &book, &capability)?;
            verify_usage_at(&mut book, &capability, None)?;
            out.effective(periods_selector(&periods));
            let mut all_green = true;
            let mut details = Vec::new();
            let mut diagnostics = Vec::new();
            let mut actions = Vec::new();
            let mut repairs = Vec::new();
            let mut failing: Vec<&str> = Vec::new();
            let mut maintenance: Vec<&str> = Vec::new();
            let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
            for (p, v) in periods
                .iter()
                .zip(book.verify_registers_each(&capability, &codes)??)
            {
                let v = match v {
                    Ok(v) => v,
                    Err(BookError::Registers(fa_registers::RegisterError::ProjectionDrift(
                        why,
                    )))
                    | Err(BookError::Registers(fa_registers::RegisterError::Kernel(
                        fa_journal::KernelError::Corrupt(why),
                    ))) => {
                        return Err(Fail::Verification {
                            message: format!("register verification failed in {p}: {why}"),
                            detail: obj(vec![("period", s(p)), ("problem", s(&why))]),
                            cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                            fix: Some(format!(
                                "retain this finding (`fa verify registers --period {p} --json`); if repair is intended, run `fa registers materialize --period {p} --yes --json`"
                            )),
                        });
                    }
                    Err(error) => return Err(error.into()),
                };
                diagnostics.extend(v.projection_errors.iter().map(|e| format!("{p}: {e}")));
                if !v.drift.is_empty() {
                    diagnostics.push(format!("{p}: {} posted cells differ", v.drift.len()));
                }
                if !v.pending_drift.is_empty() {
                    diagnostics.push(format!(
                        "{p}: {} pending cells differ",
                        v.pending_drift.len()
                    ));
                }
                all_green &= v.is_green();
                if !v.is_green() {
                    failing.push(p.as_str());
                    repairs.push(format!("--period {p}"));
                }
                if args.switch("--require-materialized")
                    && v.is_green()
                    && (v.cache_status != fa_registers::CacheStatus::Verified || v.stale)
                {
                    maintenance.push(p.as_str());
                }
                if v.is_green() && v.stale {
                    if v.cache_status == fa_registers::CacheStatus::Verified {
                        out.warn(format!(
                            "{p}: verified cache has {} unread journal entries; run fa registers advance --period {p} --json",
                            v.lag_entries
                        ));
                    }
                    actions.push((
                        format!("fa registers advance --period {p} --json"),
                        "consume unread journal entries after the verified cache prefix".into(),
                    ));
                }
                if v.cache_status == fa_registers::CacheStatus::Uninitialized {
                    // An absent cache is lag, never drift (fa-0hs4.5).
                    let unread = if v.lag_entries == 0 {
                        String::new()
                    } else {
                        format!(" ({} journal entries unread)", v.lag_entries)
                    };
                    out.warn(format!(
                        "{p}: register cache is uninitialized; no processed prefix is certified; initialize it with fa registers advance --period {p} --json{unread}"
                    ));
                }
                details.push(obj(vec![
                    ("period", s(p)),
                    ("green", Json::Bool(v.is_green())),
                    (
                        "cache_status",
                        s(match v.cache_status {
                            fa_registers::CacheStatus::Uninitialized => "uninitialized",
                            fa_registers::CacheStatus::Verified => "verified",
                            fa_registers::CacheStatus::Corrupt => "corrupt",
                        }),
                    ),
                    (
                        "verified_through",
                        v.verified_through
                            .map_or(Json::Null, |s| Json::Int(i128::from(s.0))),
                    ),
                    ("stale", Json::Bool(v.stale)),
                    ("lag_entries", Json::Int(v.lag_entries as i128)),
                    ("cells_checked", Json::Int(v.cells_checked as i128)),
                    ("refold_digest", s(hex(&v.refold_digest))),
                    (
                        "stored_digest",
                        v.stored_digest.map_or(Json::Null, |d| s(hex(&d))),
                    ),
                    ("drift", Json::Arr(drift_json(&v.drift))),
                    ("pending_drift", Json::Arr(drift_json(&v.pending_drift))),
                    (
                        "projection_errors",
                        Json::Arr(v.projection_errors.iter().map(s).collect()),
                    ),
                ]));
            }
            if all_green && !maintenance.is_empty() {
                return Err(Fail::Verification {
                    message: format!(
                        "register caches are uninitialized or stale in {}",
                        maintenance.join(", ")
                    ),
                    detail: Json::Arr(details),
                    cite: Some(
                        "--require-materialized (operator requires initialized, current register caches)"
                            .into(),
                    ),
                    fix: Some(format!(
                        "initialize or advance the selected caches with the same --book: {}",
                        maintenance
                            .iter()
                            .map(|p| format!("fa registers advance --period {p} --json"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    )),
                });
            }
            if all_green {
                out.event_with_actions(
                    "registers_verified",
                    vec![("periods", Json::Arr(details))],
                    &format!("registers verified by refold: {} green", periods.join(", ")),
                    &actions,
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "stored registers differ from the refold in {}{}",
                        failing.join(", "),
                        if diagnostics.is_empty() {
                            String::new()
                        } else {
                            format!("; {}", diagnostics.join("; "))
                        }
                    ),
                    detail: Json::Arr(details),
                    cite: Some("FA-INV-04 (registers are derived from the journal)".into()),
                    fix: Some(format!(
                        "retain this verification finding; if repair is intended, run fa registers materialize {} --yes --json with the same --book",
                        repairs.join(" ")
                    )),
                })
            }
        }
        Some("projections") => {
            if args.positional.len() != 2 {
                return Err(usage(
                    "unexpected verify projections argument",
                    "fa verify projections --book <dir> [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify projections checks every entry at the current head and takes no period filter",
                    "fa verify projections --book <dir> [--json]",
                ));
            }
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying leg projections",
                )
            })?;
            let v = book.verify_projections(&capability, None)??;
            out.known_at(v.known_at);
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("entries_checked", Json::Int(v.entries_checked as i128)),
                ("legs_checked", Json::Int(v.legs_checked as i128)),
                ("edges_checked", Json::Int(v.edges_checked as i128)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "projections_verified",
                    fields,
                    &format!(
                        "leg projections verified against canonical payloads: {} entries, {} legs, {} edges at {}",
                        v.entries_checked, v.legs_checked, v.edges_checked, v.known_at.0
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "leg projections differ from canonical entry payloads: {}",
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-16 (leg projections equal entry payloads)".into()),
                    fix: Some(
                        "retain this finding with fa verify projections --json and the same --book; then preview the repair from the journal with fa recover projections --dry-run --json, and publish it with --yes if intended".into(),
                    ),
                })
            }
        }
        Some("availability") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying availability",
                )
            })?;
            let v = book.verify_availability(&capability)??;
            let units = &book.context().units;
            let unit_of: std::collections::BTreeMap<String, fa_money::UnitId> = book
                .accounts(&capability)??
                .into_iter()
                .filter_map(|a| match a.unit_policy {
                    UnitPolicy::Single(u) => Some((a.code, u)),
                    _ => None,
                })
                .collect();
            let amount = |code: &str, m: i128| -> Result<Json, Fail> {
                let unit = unit_of.get(code).ok_or_else(|| {
                    Fail::Internal(format!("limited account `{code}` has no single unit"))
                })?;
                Ok(s(render_amount(Amount::new(*unit, m), units)?))
            };
            let fields = availability_fields(&v, &amount)?;
            if v.is_green() {
                out.event(
                    "availability_verified",
                    fields,
                    &format!(
                        "availability verified by refold: {} limited accounts, {} cells, stored cells agree",
                        v.accounts_checked, v.cells_checked
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} limited accounts' stored cells differ from the refold",
                        v.drift.len()
                    ),
                    detail: obj(fields),
                    cite: None,
                    fix: None,
                })
            }
        }
        Some("rules") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying the rules' timelines",
                )
            })?;
            let (known_at, v) = match book.verify_rule_timelines(&capability) {
                Ok(result) => result?,
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!(
                            "the record of which rule versions are in force differs from the journal: {problem}"
                        ),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some(
                            "FA-INV-04 (a rule's timeline rebuilds from its recorded activations and withdrawals; bead fa-w0nf)"
                                .into(),
                        ),
                        fix: Some(
                            "keep this finding (fa verify rules --json) and the book as it is, and derive nothing with the rule it names; the recorded activations and withdrawals are the record"
                                .into(),
                        ),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            out.event(
                "rules_verified",
                vec![
                    ("known_at", Json::Int(i128::from(known_at.0))),
                    ("rules", Json::Int(v.names as i128)),
                    ("changes", Json::Int(v.changes as i128)),
                ],
                &format!(
                    "rule timelines verified: {} rule(s) rebuild from {} recorded activations and withdrawals",
                    v.names, v.changes
                ),
            );
            Ok(())
        }
        Some("documents") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying which documents are entered",
                )
            })?;
            let (known_at, v) = match book.verify_document_claims(&capability) {
                Ok(result) => result?,
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!(
                            "the record of which documents are entered differs from the journal: {problem}"
                        ),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some(
                            "FA-INV-04 (document claims refold from the immutable entries; bead fa-r8zg.38)"
                                .into(),
                        ),
                        fix: Some(
                            "keep this finding (fa verify documents --json) and the book as it is; the entries themselves are the record"
                                .into(),
                        ),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            out.event(
                "documents_verified",
                vec![
                    ("known_at", Json::Int(i128::from(known_at.0))),
                    ("documents", Json::Int(v.claims_verified as i128)),
                    ("places", Json::Int(v.total_places as i128)),
                    ("live_entries", Json::Int(v.total_live_entries as i128)),
                ],
                &format!(
                    "documents verified by refold: {} numbered documents and rule derivations, {} live entries",
                    v.claims_verified, v.total_live_entries
                ),
            );
            Ok(())
        }
        Some("open-items") => {
            let capability = ctx.capability(args, &["read", "verify"])?;
            let book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &capability,
                    &[fa_policy::Op::Verify],
                    "verifying open items",
                )
            })?;
            let v = book.verify_open_items(&capability)??;
            let drift: Vec<Json> = v
                .drift
                .iter()
                .map(|d| {
                    obj(vec![
                        ("entry", s(format!("{:032x}", d.entry.0))),
                        ("ordinal", Json::Int(i128::from(d.ordinal))),
                        ("stored", d.stored.map_or(Json::Null, Json::Int)),
                        ("refolded", Json::Int(d.refolded)),
                    ])
                })
                .collect();
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("legs_checked", Json::Int(v.legs_checked as i128)),
                ("drift", Json::Arr(drift)),
            ];
            if v.is_green() {
                out.event(
                    "open_items_verified",
                    fields,
                    &format!(
                        "open items verified by refold: {} legs, applied mirrors agree",
                        v.legs_checked
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} applied mirrors differ from the open-item fold",
                        v.drift.len()
                    ),
                    detail: obj(fields),
                    cite: Some(
                        "FA-INV-04.open-amount (an applied mirror is the fold of SETTLES and UNSETTLES over the lineage)".into(),
                    ),
                    fix: Some(
                        "retain this finding with fa verify open-items --json and the same --book; the leg-projection recovery rebuilds applied mirrors from the journal: preview it with fa recover projections --dry-run --json, and publish it with --yes if intended".into(),
                    ),
                })
            }
        }
        Some("schedules") => {
            if args.positional.len() > 2 {
                return Err(usage(
                    "verify schedules takes no extra positional arguments",
                    "fa verify schedules --book <dir> [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify schedules checks every Schedule vertex at the current head and takes no period filter",
                    "fa verify schedules --book <dir> [--json]",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                fa_policy::admit_read(&capability, principal, book.context().book_id)
                    .and_then(|()| {
                        fa_policy::require(
                            &capability,
                            fa_policy::Op::Verify,
                            "verifying schedules",
                        )
                    })
                    .and_then(|()| {
                        fa_policy::reach(&capability, &fa_policy::Reach::whole_book(true), None)
                    })
                    .map_err(|denial| Fail::Refusal(fa_journal::policy::refusal(&denial)))?;
                book.read_scope(principal, &capability)??;
                Ok(())
            })?;
            let v = book.verify_schedules_with_history(&capability)??;
            let fields = vec![
                ("schedules_checked", Json::Int(v.schedules_checked as i128)),
                ("executed", Json::Int(v.executed as i128)),
                ("cancelled", Json::Int(v.cancelled as i128)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "schedules_verified",
                    fields,
                    &format!(
                        "schedules verified by refold: {} schedules ({} executed, {} cancelled), mirrors agree",
                        v.schedules_checked, v.executed, v.cancelled
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} schedule mirrors differ from the journal fold: {}",
                        v.drift.len(),
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-04 (schedules and SCHEDULED_BY mirrors are derived from the journal)".into()),
                    fix: Some(
                        "retain this finding with fa verify schedules --json and the same --book".into(),
                    ),
                })
            }
        }
        Some("periods") => {
            if args.positional.len() > 2 {
                return Err(usage(
                    "verify periods takes no extra positional arguments",
                    "fa verify periods --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]",
                ));
            }
            if args.flag("--period").is_some() || args.flag("--fiscal-year").is_some() {
                return Err(usage(
                    "verify periods checks complete journal history and every Period at the selected prefix; it takes no period filter",
                    "fa verify periods --book <dir> [--as-known-at HEAD|<seq>|<RFC3339>] [--json]",
                ));
            }
            let principal = ctx.principal(args);
            let capability = ctx.capability(args, &["read", "verify"])?;
            let (mut book, known_at) = open_history_prefix(
                &mut ctx.books,
                out,
                args,
                principal,
                &capability,
                "verifying complete period history",
            )?;
            let verified = match book.verify_periods_with_history(principal, &capability, known_at)
            {
                Ok(result) => result?,
                Err(BookError::Kernel(fa_journal::KernelError::Corrupt(problem))) => {
                    return Err(Fail::Verification {
                        message: format!("period history verification failed: {problem}"),
                        detail: obj(vec![("problem", s(&problem))]),
                        cite: Some("FA-INV-02 (immutable journal history and rebuildable period state)".into()),
                        fix: Some(
                            "retain this finding with fa verify periods --json and the same --book and --as-known-at; preserve the original native history".into(),
                        ),
                    });
                }
                Err(error) => return Err(error.into()),
            };
            let history = verified.history;
            let v = verified.periods;
            let approvals = verified.approvals;
            out.at_prefix(&book, v.known_at);
            let periods: Vec<Json> = v
                .periods
                .iter()
                .map(|p| {
                    obj(vec![
                        ("code", s(&p.code)),
                        ("fiscal_year", Json::Int(i128::from(p.fiscal_year))),
                        ("ordinal", Json::Int(i128::from(p.ordinal))),
                        ("kind", s(kind_name(p.kind))),
                        ("born_state", s(p.born_state.name())),
                        (
                            "stored_state",
                            p.stored_state.map_or(Json::Null, |st| s(st.name())),
                        ),
                        ("refolded_state", s(p.refolded_state.name())),
                        ("transitions", Json::Int(p.transitions as i128)),
                        ("green", Json::Bool(p.green)),
                    ])
                })
                .collect();
            let fields = vec![
                ("known_at", Json::Int(i128::from(v.known_at.0))),
                ("periods_checked", Json::Int(v.periods_checked as i128)),
                ("legacy_periods", Json::Int(v.legacy_periods as i128)),
                (
                    "history_commits_checked",
                    Json::Int(i128::from(history.commits_checked)),
                ),
                (
                    "history_entries_checked",
                    Json::Int(history.entries_checked as i128),
                ),
                (
                    "transitions_checked",
                    Json::Int(v.transitions_checked as i128),
                ),
                ("approvals_checked", Json::Int(approvals.checked as i128)),
                ("unsigned_approvals", Json::Int(approvals.unsigned as i128)),
                ("unissued_approvals", Json::Int(approvals.unissued as i128)),
                ("periods", Json::Arr(periods)),
                ("drift", Json::Arr(v.drift.iter().map(s).collect())),
            ];
            if v.is_green() {
                out.event(
                    "periods_verified",
                    fields,
                    &format!(
                        "periods verified through native history: {} commits, {} immutable entries, {} periods, {} transition(s) with {} approval(s); state mirrors agree at {}{}{}",
                        history.commits_checked, history.entries_checked,
                        v.periods_checked, v.transitions_checked, approvals.checked, v.known_at.0,
                        if v.legacy_periods == 0 { String::new() } else {
                            format!("; {} legacy period(s) use the calendar baseline without journaled creation provenance", v.legacy_periods)
                        },
                        approvals_not_shown(&approvals)
                    ),
                );
                Ok(())
            } else {
                Err(Fail::Verification {
                    message: format!(
                        "{} period state or mirror discrepancy(s) found: {}",
                        v.drift.len(),
                        v.drift.join("; ")
                    ),
                    detail: obj(fields),
                    cite: Some("FA-INV-02 (period state is a rebuildable projection of immutable birth declarations and PeriodControl transitions); FA-INV-10 (a lock or a reopen stands on the approvals its rule asks for)".into()),
                    fix: Some(
                        "retain this finding with fa verify periods --json and the same --book and --as-known-at".into(),
                    ),
                })
            }
        }
        Some("replay") => {
            // Replay verification (plan §15.2, §16): every accounting
            // commit's recorded rows are replayed into a fresh scratch book
            // and checked against the source pair by pair, entry by entry and
            // fold by fold. It proves the retained history reproduces the
            // book's accounting state; it does not re-perform the posting
            // laws (rows are copied, not re-posted, and both sides fold with
            // the same code).
            if args.positional.len() != 2
                || args.flag("--period").is_some()
                || args.flag("--fiscal-year").is_some()
                || args
                    .flag("--branch")
                    .is_some_and(|branch| branch != "trunk")
            {
                return Err(usage(
                    "verify replay checks the whole trunk history and takes no argument or branch filter",
                    "fa verify replay --book <dir> [--json]",
                ));
            }
            let reader = ctx.capability(args, &["read", "verify"])?;
            let mut book = ctx.books.open_admitted(args, |book| {
                admit_whole_book_read(
                    book,
                    &reader,
                    &[fa_policy::Op::Verify],
                    "verifying a book replay",
                )
            })?;
            let keys = BookKeys::generate(&Entropy::production())?;
            let (scratch, map) =
                book.replay_into_scratch(&reader, None, keys, Entropy::production())??;
            let v = book.verify_replay(&reader, &scratch, &map)??;
            out.known_at(map.source_prefix);
            out.event(
                "replay_verified",
                vec![
                    ("source_prefix", Json::Int(i128::from(map.source_prefix.0))),
                    ("commits", Json::Int(map.pairs.len() as i128)),
                    ("pairs_checked", Json::Int(v.pairs_checked as i128)),
                    ("entries_checked", Json::Int(v.entries_checked as i128)),
                    ("folds_checked", Json::Int(v.folds_checked as i128)),
                    ("seq_map_digest", s(hex(&v.seq_map_digest))),
                ],
                &format!(
                    "history through {} replayed into a fresh scratch book: {} commits, {} entries and {} period folds agree with the source",
                    map.source_prefix.0, v.pairs_checked, v.entries_checked, v.folds_checked
                ),
            );
            Ok(())
        }
        other => Err(unhandled("verify", other)),
    }
}
